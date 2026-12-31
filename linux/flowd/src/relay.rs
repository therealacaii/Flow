//! User-owned loopback clients only. Classify the original socket before
//! opening the authenticated connection to the private engine listener.
use crate::{identity, Result};
use flow_history::Budget;
use flow_policy::{Action, CompiledPolicy, Policy, Query};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

mod datagram;
pub mod managed;

const MAX_CLIENTS: usize = 96;
const MAX_NAMES: usize = 256;
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

#[derive(Clone, Default, Serialize)]
pub struct Usage {
    rx: u64,
    tx: u64,
    // Eligible payload only. The IPC view keeps the independent live totals.
    #[serde(skip)]
    archived: (u64, u64),
    connections: u64,
    rejected: u64,
    last_action: Action,
    last_rule: Option<usize>,
    last_server: Option<String>,
    last_group: Option<String>,
    last_generation: u64,
    last_at: u64,
    last_outcome: &'static str,
}

#[derive(Default)]
struct Measurements {
    usage: Mutex<BTreeMap<String, Usage>>,
    // Odd generations are active. A pause and resume cannot restore the
    // generation held by a write that started before the pause.
    monitor: AtomicU64,
    archive: AtomicU64,
}

#[derive(Clone, Copy)]
struct Sample {
    monitor: u64,
    archive: u64,
}

#[derive(Clone, Default)]
pub struct Counters(Arc<Measurements>);

#[derive(Clone, PartialEq)]
struct Route {
    generation: u64,
    action: Action,
    rule: Option<usize>,
    server: Option<String>,
    group: Option<String>,
}

impl Route {
    fn user(&self) -> io::Result<String> {
        match (self.action, self.server.as_deref()) {
            (Action::Proxy, Some(key)) => Ok(format!("flow-via-{key}")),
            (Action::Proxy, None) => Ok("flow-proxy".into()),
            (Action::Direct, None) => Ok("flow-direct".into()),
            _ => Err(io::ErrorKind::PermissionDenied.into()),
        }
    }

    fn record(&self, usage: &mut Usage, outcome: &'static str) {
        usage.last_action = self.action;
        usage.last_rule = self.rule;
        usage.last_server.clone_from(&self.server);
        usage.last_group = self.group.as_ref().filter(|name| !name.is_empty()).cloned();
        usage.last_generation = self.generation;
        usage.last_outcome = outcome;
        usage.last_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
    }
}

struct Meter<'a> {
    name: &'a str,
    route: &'a Route,
    seen: AtomicU64,
}

struct StreamMeter<'a> {
    original: Meter<'a>,
    unknown: Meter<'a>,
    observed: Option<identity::Observation<'a>>,
    detached: AtomicBool,
}

impl StreamMeter<'_> {
    fn current(&self, s: &Shared) -> &Meter<'_> {
        if s.needs_owner() || !s.counts.enabled() {
            return &self.original;
        }
        if !self.detached.load(Ordering::Acquire)
            && self.observed.as_ref().is_some_and(|o| o.current())
        {
            &self.original
        } else {
            self.detached.store(true, Ordering::Release);
            &self.unknown
        }
    }
}

impl Counters {
    // Change the generation and take the final eligible totals while holding
    // the same lock as publication. Never hold it over a socket operation.
    pub fn configure(&self, monitor: bool, archive: bool) -> BTreeMap<String, (u64, u64)> {
        let mut map = self.0.usage.lock().unwrap();
        let monitoring_changed = self.enabled() != monitor;
        let recording_changed = (self.0.archive.load(Ordering::Acquire) & 1 != 0) != archive;
        if !monitoring_changed && !recording_changed {
            return BTreeMap::new();
        }
        let final_counts = Self::eligible(&map);
        if recording_changed {
            self.0.archive.fetch_add(1, Ordering::Release);
        }
        if monitoring_changed {
            self.0.monitor.fetch_add(1, Ordering::Release);
            map.clear();
        } else {
            for usage in map.values_mut() {
                usage.archived = (0, 0);
            }
        }
        final_counts
    }

    fn eligible(map: &BTreeMap<String, Usage>) -> BTreeMap<String, (u64, u64)> {
        map.iter()
            .filter(|(_, u)| u.archived != (0, 0))
            .map(|(name, u)| (name.clone(), u.archived))
            .collect()
    }

    pub fn history_totals(&self) -> BTreeMap<String, (u64, u64)> {
        Self::eligible(&self.0.usage.lock().unwrap())
    }

    pub(crate) fn enabled(&self) -> bool {
        self.0.monitor.load(Ordering::Acquire) & 1 != 0
    }

    fn sample(&self) -> Option<Sample> {
        let monitor = self.0.monitor.load(Ordering::Acquire);
        (monitor & 1 != 0).then(|| Sample {
            monitor,
            archive: self.0.archive.load(Ordering::Acquire),
        })
    }

    fn update(&self, name: &str, f: impl FnOnce(&mut Usage)) {
        self.publish(self.sample(), name, |usage, _| f(usage));
    }

    fn publish(&self, sample: Option<Sample>, name: &str, f: impl FnOnce(&mut Usage, Sample)) {
        let Some(sample) = sample else { return };
        let mut map = self.0.usage.lock().unwrap();
        if sample.monitor != self.0.monitor.load(Ordering::Acquire) {
            return;
        }
        if let Some(usage) = map.get_mut(name) {
            f(usage, sample);
            return;
        }
        let name = if map.len() >= MAX_NAMES { "" } else { name };
        f(map.entry(name.to_string()).or_default(), sample);
    }

    pub fn snapshot(&self) -> BTreeMap<String, Usage> {
        self.0.usage.lock().unwrap().clone()
    }

    pub fn totals(&self) -> BTreeMap<String, (u64, u64)> {
        self.0
            .usage
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, usage)| usage.connections > 0)
            .map(|(name, usage)| (name.clone(), (usage.rx, usage.tx)))
            .collect()
    }

    fn account(&self, connection: &Meter<'_>, download: bool, bytes: u64) {
        self.account_at(self.sample(), connection, download, bytes);
    }

    fn account_at(
        &self,
        sample: Option<Sample>,
        connection: &Meter<'_>,
        download: bool,
        bytes: u64,
    ) {
        self.publish(sample, connection.name, |usage, sample| {
            if connection.seen.swap(sample.monitor, Ordering::AcqRel) != sample.monitor {
                usage.connections += 1;
                connection.route.record(usage, "accepted");
            }
            // A late completion may still belong to the live view. Persist
            // only writes entirely inside a single opt-in interval.
            let record =
                sample.archive & 1 != 0 && sample.archive == self.0.archive.load(Ordering::Acquire);
            if download {
                usage.rx += bytes;
                if record {
                    usage.archived.0 += bytes;
                }
            } else {
                usage.tx += bytes;
                if record {
                    usage.archived.1 += bytes;
                }
            }
        });
    }
}

pub struct Endpoint {
    pub generation: u64,
    pub port: u16,
    pub secret: Zeroizing<String>,
    pub pid: u32,
}

impl Endpoint {
    fn connect(&self) -> io::Result<TcpStream> {
        TcpStream::connect_timeout(
            &SocketAddr::from((LOCAL, self.port)),
            Duration::from_secs(2),
        )
    }

    fn login(&self, sock: &mut TcpStream, user: &str) -> io::Result<()> {
        identity::verify_child_accept(sock, self.pid)
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        sock.set_read_timeout(Some(Duration::from_secs(8)))?;
        sock.set_write_timeout(Some(Duration::from_secs(8)))?;
        sock.set_nodelay(true)?;
        sock.write_all(&[5, 1, 2])?;
        if read::<2>(sock)? != [5, 2] {
            return Err(invalid());
        }
        let mut auth = Zeroizing::new(vec![1, user.len() as u8]);
        auth.extend_from_slice(user.as_bytes());
        auth.push(self.secret.len() as u8);
        auth.extend_from_slice(self.secret.as_bytes());
        sock.write_all(&auth)?;
        if read::<2>(sock)? != [1, 0] {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn authenticate(&self, user: &str) -> io::Result<()> {
        self.login(&mut self.connect()?, user)
    }
}

#[derive(Default)]
struct Live {
    owners: Arc<identity::UdpLookups>,
    stopped: bool,
    peers: HashMap<RawFd, TcpStream>,
}

// Keep a cancellable duplicate for exactly the lifetime of each stream,
// including authentication. UDP associations replace channels as they age.
struct Registration {
    live: Arc<Mutex<Live>>,
    fd: RawFd,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.live.lock().unwrap().peers.remove(&self.fd);
    }
}

struct Shared {
    owners: Arc<identity::UdpLookups>,
    live: Arc<Mutex<Live>>,
    endpoint: Endpoint,
    policy: CompiledPolicy,
    app_rules: bool,
    budget: Budget,
    unlimited: bool,
    app_limits: bool,
    group_limits: bool,
    udp: bool,
    counts: Counters,
    groups: identity::Groups,
}

impl Shared {
    fn needs_owner(&self) -> bool {
        self.app_rules || self.app_limits || self.group_limits
    }

    // Unknown and ordinary launches must remain distinct even if no routing
    // rule references a group. A lost registration cannot bypass a quota.
    fn group_allowed(&self, group: Option<&str>) -> bool {
        !self.group_limits
            || group.is_some()
            || self.budget.group_limits().is_ok_and(|limits| {
                limits
                    .values()
                    .all(|l| l.quota == 0 && l.rate == 0 && l.upload_rate == 0)
            })
    }

    fn reject_unknown(&self) {
        let route = Route {
            generation: self.endpoint.generation,
            action: Action::Block,
            rule: None,
            server: None,
            group: None,
        };
        self.fail("", &route, true);
    }

    fn fail(&self, name: &str, route: &Route, denied: bool) {
        self.counts.update(name, |m| {
            m.rejected = m.rejected.saturating_add(1);
            route.record(m, if denied { "rejected" } else { "failed" });
        });
    }

    fn route(&self, query: &Query) -> Route {
        let decision = self.policy.evaluate(query).ok();
        Route {
            generation: self.endpoint.generation,
            action: decision
                .as_ref()
                .and_then(|d| d.action)
                .unwrap_or(Action::Block),
            rule: decision.as_ref().and_then(|d| d.index),
            server: decision.and_then(|d| d.server),
            group: query.launch_group.clone(),
        }
    }

    fn dial(&self, user: &str) -> io::Result<(TcpStream, Registration)> {
        let mut socket = self.endpoint.connect()?;
        let registration = register(&self.live, &socket)?;
        self.endpoint.login(&mut socket, user)?;
        Ok((socket, registration))
    }
}

pub struct Relay {
    wake: UnixStream,
    accept: Option<thread::JoinHandle<()>>,
    live: Arc<Mutex<Live>>,
}

impl Relay {
    pub fn start(
        listener: TcpListener,
        endpoint: Endpoint,
        policy: Policy,
        budget: Budget,
        counts: Counters,
        groups: identity::Groups,
        udp: bool,
    ) -> Result<Self> {
        let live = Arc::new(Mutex::new(Live::default()));
        // The coordinator only edits limits when the entire session is
        // stopped. Never cache an expired policy as unlimited: the clock
        // might move back into its effective interval.
        let limits = budget.snapshot().map_err(|_| "budget_unavailable")?;
        let group_limits = !limits.groups.is_empty();
        let global = limits.global;
        let app_limits = !limits.apps.is_empty();
        let unlimited = !app_limits
            && !group_limits
            && global.expires == 0
            && global.rate == 0
            && global.upload_rate == 0
            && global.quota == 0;
        let shared = Shared {
            owners: live.lock().unwrap().owners.clone(),
            live: live.clone(),
            endpoint,
            app_rules: policy
                .rules
                .iter()
                .any(|r| r.app.is_some() || r.launch_group.is_some()),
            groups,
            policy: policy.compile().map_err(|_| "invalid_policy")?,
            budget,
            unlimited,
            app_limits,
            group_limits,
            counts,
            udp,
        };
        Self::listen(listener, live, move |client| serve(&shared, client))
    }

    /// Only a live socket of our child can use a transport or the Xray bridge.
    /// The caller retains the listening fd until the child has been reaped.
    pub fn bridge(
        listener: TcpListener,
        pid: u32,
        dial: impl Fn() -> io::Result<TcpStream> + Send + Sync + 'static,
    ) -> Result<Self> {
        let live = Arc::new(Mutex::new(Live::default()));
        let registry = live.clone();
        Self::listen(listener, live, move |client| {
            identity::verify_peer(&client, pid)?;
            let remote = dial()?;
            let _remote = register(&registry, &remote)?;
            client.set_nodelay(true)?;
            remote.set_nodelay(true)?;
            let pipe = |mut from: &TcpStream, mut to: &TcpStream| {
                let result = io::copy(&mut from, &mut to);
                let _ = to.shutdown(if result.is_ok() {
                    Shutdown::Write
                } else {
                    Shutdown::Both
                });
                if result.is_err() {
                    let _ = from.shutdown(Shutdown::Both);
                }
                result
            };
            thread::scope(|scope| {
                let up = thread::Builder::new()
                    .name("flow-bridge".into())
                    .spawn_scoped(scope, || pipe(&client, &remote))?;
                let down = pipe(&remote, &client);
                up.join().map_err(|_| invalid())??;
                down.map(|_| ())
            })
        })
    }

    fn listen(
        listener: TcpListener,
        live: Arc<Mutex<Live>>,
        handle: impl Fn(TcpStream) -> io::Result<()> + Send + Sync + 'static,
    ) -> Result<Self> {
        let handle = Arc::new(handle);
        let (wake, reader) = UnixStream::pair().map_err(|_| "relay_unavailable")?;
        listener
            .set_nonblocking(true)
            .map_err(|_| "relay_unavailable")?;
        let ctx = live.clone();
        let accept = thread::Builder::new()
            .name("flow-accept".into())
            .spawn(move || {
                let mut fd = [
                    libc::pollfd {
                        fd: listener.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: reader.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
                loop {
                    // SAFETY: both descriptors and the complete two-element array
                    // live until this thread has left its accept loop.
                    let ready = unsafe { libc::poll(fd.as_mut_ptr(), 2, -1) };
                    if ready < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
                    {
                        continue;
                    }
                    if ready < 0 || fd[1].revents != 0 || fd[0].revents != libc::POLLIN {
                        break;
                    }
                    let Ok((client, _)) = listener.accept() else {
                        continue;
                    };
                    workers.retain(|t| !t.is_finished());
                    if workers.len() >= MAX_CLIENTS {
                        continue;
                    }
                    let registration = match register(&ctx, &client) {
                        Ok(guard) => guard,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => break,
                        Err(_) => continue,
                    };
                    let handle = handle.clone();
                    let task = thread::Builder::new()
                        .name("flow-tcp".into())
                        .spawn(move || {
                            let _client = registration;
                            let _ = handle(client);
                        });
                    if let Ok(t) = task {
                        workers.push(t);
                    }
                }
                drop(listener);
                close_clients(&ctx);
                for worker in workers {
                    let _ = worker.join();
                }
            })
            .map_err(|_| "relay_unavailable")?;
        Ok(Self {
            wake,
            accept: Some(accept),
            live,
        })
    }
    pub fn alive(&self) -> bool {
        self.accept.as_ref().is_some_and(|t| !t.is_finished()) && !self.live.lock().unwrap().stopped
    }
}

fn register(live: &Arc<Mutex<Live>>, stream: &TcpStream) -> io::Result<Registration> {
    let mut state = live.lock().unwrap();
    if state.stopped {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let socket = stream.try_clone()?;
    let fd = socket.as_raw_fd();
    state.peers.insert(fd, socket);
    Ok(Registration {
        live: live.clone(),
        fd,
    })
}

fn close_clients(s: &Mutex<Live>) {
    let mut live = s.lock().unwrap();
    live.stopped = true;
    live.owners.stop();
    for socket in live.peers.values() {
        let _ = socket.shutdown(Shutdown::Both);
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        close_clients(&self.live);
        let _ = self.wake.shutdown(Shutdown::Both);
        if let Some(t) = self.accept.take() {
            let _ = t.join();
        }
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn read<const N: usize>(r: &mut impl Read) -> io::Result<[u8; N]> {
    let mut b = [0; N];
    r.read_exact(&mut b)?;
    Ok(b)
}

fn address(r: &mut impl Read) -> io::Result<String> {
    match read::<1>(r)?[0] {
        1 => Ok(Ipv4Addr::from(read::<4>(r)?).to_string()),
        4 => Ok(Ipv6Addr::from(read::<16>(r)?).to_string()),
        3 => {
            let mut buf = vec![0; read::<1>(r)?[0] as usize];
            r.read_exact(&mut buf)?;
            String::from_utf8(buf).map_err(|_| invalid())
        }
        _ => Err(invalid()),
    }
}

enum Request {
    Connect {
        socks: bool,
        host: String,
        port: u16,
    },
    Associate {
        host: String,
        port: u16,
    },
}

fn request(r: &mut TcpStream) -> io::Result<Request> {
    let first = read::<1>(r)?[0];
    if first == 5 {
        let mut methods = vec![0; read::<1>(r)?[0] as usize];
        r.read_exact(&mut methods)?;
        if !methods.contains(&0) {
            r.write_all(&[5, 255])?;
            return Err(invalid());
        }
        r.write_all(&[5, 0])?;
        let command = read::<3>(r)?;
        if !matches!(command, [5, 1 | 3, 0]) {
            r.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0])?;
            return Err(invalid());
        }
        let host = address(r)?;
        let port = u16::from_be_bytes(read::<2>(r)?);
        if command[1] == 3 {
            Ok(Request::Associate { host, port })
        } else {
            Ok(Request::Connect {
                socks: true,
                host,
                port,
            })
        }
    } else if first == b'C' {
        let mut headers = vec![first];
        let deadline = Instant::now() + Duration::from_secs(8);
        while !headers.ends_with(b"\r\n\r\n") {
            if headers.len() > 8192 || Instant::now() > deadline {
                return Err(invalid());
            }
            headers.push(read::<1>(r)?[0]);
        }
        let line = std::str::from_utf8(&headers)
            .map_err(|_| invalid())?
            .lines()
            .next()
            .ok_or_else(invalid)?;
        let tokens: Vec<_> = line.split_ascii_whitespace().collect();
        let ["CONNECT", authority, "HTTP/1.1" | "HTTP/1.0"] = tokens.as_slice() else {
            return Err(invalid());
        };
        let (host, port) = authority.rsplit_once(':').ok_or_else(invalid)?;
        let host = host
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .unwrap_or(host);
        Ok(Request::Connect {
            socks: false,
            host: host.into(),
            port: port.parse().map_err(|_| invalid())?,
        })
    } else {
        Err(invalid())
    }
}

fn reply(client: &mut TcpStream, socks: bool, status: u8) -> io::Result<()> {
    if socks {
        client.write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0])
    } else if status == 0 {
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    } else if status == 2 {
        client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
    } else {
        client.write_all(
            b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        )
    }
}

fn open(s: &Shared, host: &str, port: u16, route: &Route) -> io::Result<(TcpStream, Registration)> {
    let (mut engine, registration) = s.dial(&route.user()?)?;
    let mut connect = vec![5, 1, 0];
    write_target(&mut connect, host, port)?;
    engine.write_all(&connect)?;
    if read::<3>(&mut engine)? != [5, 0, 0] {
        return Err(invalid());
    }
    address(&mut engine)?;
    read::<2>(&mut engine)?;
    Ok((engine, registration))
}

fn write_target(connect: &mut Vec<u8>, host: &str, port: u16) -> io::Result<()> {
    match host.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V4(a)) => {
            connect.push(1);
            connect.extend_from_slice(&a.octets());
        }
        Ok(IpAddr::V6(a)) => {
            connect.push(4);
            connect.extend_from_slice(&a.octets());
        }
        Err(_) => {
            connect.extend_from_slice(&[3, host.len().try_into().map_err(|_| invalid())?]);
            connect.extend_from_slice(host.as_bytes());
        }
    }
    connect.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

fn serve(s: &Shared, mut client: TcpStream) -> io::Result<()> {
    client.set_nodelay(true)?;
    client.set_read_timeout(Some(Duration::from_secs(8)))?;
    client.set_write_timeout(Some(Duration::from_secs(8)))?;
    let sensitive = s.needs_owner();
    let owner = identity::identify(&client, s.counts.enabled() || sensitive)?;
    let app = owner.app.as_ref();
    let (socks, host, port) = match request(&mut client)? {
        Request::Connect { socks, host, port } => (socks, host, port),
        Request::Associate { host, port } => {
            if !s.udp || !matches!(host.as_str(), "0.0.0.0" | "127.0.0.1" | "::") {
                reply(&mut client, true, 7)?;
                return Ok(());
            }
            let owner = match app {
                Some(_) => owner,
                None => identity::identify(&client, true)?,
            };
            if owner.app.is_none() || owner.confirm().is_err() {
                s.reject_unknown();
                reply(&mut client, true, 2)?;
                return Ok(());
            }
            return datagram::associate(s, client, port, owner);
        }
    };
    if datagram::reserved(&host) {
        reply(&mut client, socks, 2)?;
        return Ok(());
    }
    let launch_group = app.and_then(|owner| s.groups.resolve(owner));
    let confirm = || -> io::Result<()> {
        if sensitive {
            owner.confirm()?;
            if app.and_then(|owner| s.groups.resolve(owner)) != launch_group
                || !s.group_allowed(launch_group.as_deref())
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        Ok(())
    };
    if confirm().is_err() {
        s.reject_unknown();
        reply(&mut client, socks, 2)?;
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    let q = Query {
        domain: ip.is_none().then(|| host.clone()),
        ip: ip.map(|i| i.to_string()),
        launch_group: launch_group.clone(),
        app: app.map(|owner| owner.path.clone()),
        network: Some("tcp".into()),
        port: Some(port),
    };
    let route = s.route(&q);
    let name = q.app.as_deref().unwrap_or("");
    let (engine, _registration) = match open(s, &host, port, &route) {
        Ok(socket) => socket,
        Err(e) => {
            s.fail(name, &route, route.action == Action::Block);
            let status = if route.action == Action::Block {
                2
            } else if e.kind() == io::ErrorKind::PermissionDenied {
                1
            } else if e.kind() == io::ErrorKind::ConnectionRefused {
                5
            } else {
                4
            };
            reply(&mut client, socks, status)?;
            return Err(e);
        }
    };
    confirm()?;
    reply(&mut client, socks, 0)?;
    for sock in [&client, &engine] {
        sock.set_read_timeout(None)?;
        sock.set_write_timeout(Some(Duration::from_secs(60)))?;
    }
    let unknown_route = Route {
        group: None,
        ..route.clone()
    };
    let meter = StreamMeter {
        original: Meter {
            name,
            route: &route,
            seen: AtomicU64::new(u64::MAX),
        },
        unknown: Meter {
            name: "",
            route: &unknown_route,
            seen: AtomicU64::new(u64::MAX),
        },
        observed: if sensitive { None } else { owner.observation() },
        detached: AtomicBool::new(false),
    };
    s.counts.account(meter.current(s), false, 0);
    thread::scope(|scope| {
        let up = thread::Builder::new()
            .name("flow-up".into())
            .spawn_scoped(scope, || copy(s, &client, &engine, false, &meter, &confirm))?;
        let down = copy(s, &engine, &client, true, &meter, &confirm);
        up.join().map_err(|_| invalid())??;
        down
    })
}

fn forward<T>(
    to: &mut impl Write,
    mut bytes: &[u8],
    prepare: &impl Fn() -> io::Result<T>,
    mut account: impl FnMut(T, u64),
) -> io::Result<()> {
    // A write can complete only part of an already admitted block. Publish
    // successful bytes even if a later write fails, without reserving twice.
    while !bytes.is_empty() {
        // The reader can close its last fd as soon as the write wakes it.
        // Sample attribution before each attempt, including partial retries.
        let meter = prepare()?;
        match to.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                account(meter, n as u64);
                bytes = &bytes[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn copy(
    s: &Shared,
    mut from: &TcpStream,
    mut to: &TcpStream,
    download: bool,
    stream: &StreamMeter<'_>,
    confirm: &impl Fn() -> io::Result<()>,
) -> io::Result<()> {
    let result = (|| {
        // Grow only a saturated, unrestricted stream. Keep each admission
        // and each security-sensitive owner check bounded to the old size.
        let mut data = vec![0u8; 32 * 1024];
        let can_grow = s.unlimited && !s.needs_owner();
        let prepare = || {
            confirm()?;
            Ok(s.counts.sample().map(|sample| (sample, stream.current(s))))
        };
        let account = |meter: Option<(Sample, &Meter<'_>)>, bytes| {
            if let Some((sample, meter)) = meter {
                s.counts.account_at(Some(sample), meter, download, bytes);
            }
        };
        loop {
            let n = from.read(&mut data)?;
            if n == 0 {
                return Ok(());
            }
            if s.unlimited {
                // Both sockets are registered before the worker starts.
                // Shutdown interrupts a blocked write in either direction.
                forward(&mut to, &data[..n], &prepare, account)?;
                if can_grow && n == data.len() && n < 128 * 1024 {
                    data.resize(n * 2, 0);
                }
                continue;
            }
            let mut pos = 0;
            while pos < n {
                if s.live.lock().unwrap().stopped {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                // Permission and credit both belong to the original owner.
                // An admission can wait for disk or the next rate allowance.
                confirm()?;
                let meter = stream.current(s);
                let name = meter.name;
                let count = match s.budget.admit_scoped(
                    (!name.is_empty()).then_some(name),
                    meter.route.group.as_deref(),
                    n - pos,
                    download,
                ) {
                    Ok(grant) if grant > 0 && grant <= n - pos => grant,
                    Err(msg) if msg == flow_history::RETRY => continue,
                    _ => {
                        s.fail(name, meter.route, true);
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                };
                if s.live.lock().unwrap().stopped {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                forward(&mut to, &data[pos..pos + count], &prepare, account)?;
                pos += count;
            }
        }
    })();
    if result.is_err() {
        let _ = from.shutdown(Shutdown::Both);
        let _ = to.shutdown(Shutdown::Both);
    } else {
        let _ = to.shutdown(Shutdown::Write);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unverified_listener_receives_no_greeting_or_credentials() -> io::Result<()> {
        let listener = TcpListener::bind((LOCAL, 0))?;
        let endpoint = Endpoint {
            generation: 1,
            port: listener.local_addr()?.port(),
            secret: Zeroizing::new("fixture".to_owned()),
            pid: u32::MAX,
        };
        let error = endpoint.authenticate("flow-proxy").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        listener.set_nonblocking(true)?;
        let (mut client, _) = listener.accept()?;
        client.set_read_timeout(Some(Duration::from_secs(1)))?;
        assert_eq!(client.read(&mut [0u8; 1])?, 0);
        Ok(())
    }

    #[test]
    fn partial_write_keeps_transferred_bytes_and_rechecks_before_retry() {
        let mut dst = [0; 3];
        let mut written = 0;
        let checks = std::cell::Cell::new(0);
        let result = forward(
            &mut &mut dst[..],
            b"abcdef",
            &|| {
                checks.set(checks.get() + 1);
                Ok(())
            },
            |(), n| written += n,
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WriteZero);
        assert_eq!(&dst, b"abc");
        assert_eq!(written, 3);
        assert_eq!(checks.get(), 2);
    }

    #[test]
    fn monitor_samples_before_write_and_observes_handoff_on_next_attempt() {
        use std::cell::Cell;
        struct Handoff<'a>(&'a Cell<bool>);
        impl Write for Handoff<'_> {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.0.set(false);
                Ok(1)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let attached = Cell::new(true);
        let mut totals = Vec::new();
        forward(
            &mut Handoff(&attached),
            b"ab",
            &|| Ok(attached.get()),
            |known, n| totals.push((known, n)),
        )
        .unwrap();
        assert_eq!(totals, [(true, 1), (false, 1)]);
    }

    fn test_route() -> Route {
        Route {
            generation: 35,
            action: Action::Direct,
            rule: Some(1),
            server: None,
            group: None,
        }
    }

    #[test]
    fn delayed_write_cannot_create_history_after_opt_in() {
        let dir =
            std::env::temp_dir().join(format!("flow-opt-{}", flow_protocol::nonce().unwrap()));
        flow_protocol::private_dir(&dir).unwrap();
        let path = dir.join("history.sqlite");
        let mut archive = crate::archive::Archive::open(&path).unwrap();
        let c = Counters::default();
        c.configure(true, false);
        let meter = Meter {
            name: "/private-app",
            route: &test_route(),
            seen: AtomicU64::new(u64::MAX),
        };
        let mut sink = Vec::new();
        forward(&mut sink, b"second", &|| Ok(c.sample()), |stamp, bytes| {
            // The socket write succeeded, then the user enabled history
            // before the relay worker could publish its result.
            c.configure(true, true);
            archive.reset();
            c.account_at(stamp, &meter, true, bytes);
        })
        .unwrap();
        assert_eq!(sink, b"second");
        assert_eq!(c.totals()[meter.name], (6, 0));
        assert!(c.history_totals().is_empty());
        archive.capture(false, Some(&c));
        let flush = |archive: &crate::archive::Archive| {
            assert!(archive
                .barrier()
                .unwrap()
                .recv_timeout(Duration::from_secs(3))
                .unwrap());
        };
        flush(&archive);
        let reader = flow_history::History::reader(&path).unwrap();
        assert!(reader.payload_apps().unwrap().is_empty());
        assert!(reader.payload_history(3600, None).unwrap().is_empty());

        c.account(&meter, true, 5);
        archive.capture(false, Some(&c));
        flush(&archive);
        let prior = c.sample();
        c.account(&meter, false, 9);
        archive.record(false, Some(c.configure(true, false)));
        archive.reset();
        c.configure(true, true);
        c.account_at(prior, &meter, false, 11);
        c.account(&meter, true, 2);
        archive.capture(false, Some(&c));
        flush(&archive);
        assert_eq!(c.totals()[meter.name], (13, 20));
        assert_eq!(c.history_totals()[meter.name], (2, 0));
        assert_eq!(reader.payload_apps().unwrap(), [meter.name]);
        for app in [None, Some(meter.name)] {
            let rows = reader.payload_history(3600, app).unwrap();
            assert_eq!(rows.iter().map(|b| b.rx).sum::<u64>(), 7);
            assert_eq!(rows.iter().map(|b| b.tx).sum::<u64>(), 9);
        }
        drop(reader);
        archive.close_for_test();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn delayed_samples_cannot_cross_monitor_or_archive_epochs() {
        let meter = Meter {
            name: "/app",
            route: &test_route(),
            seen: AtomicU64::new(u64::MAX),
        };
        let c = Counters::default();
        c.configure(true, true);
        let active = c.sample();
        c.account(&meter, false, 10);
        assert_eq!(c.configure(false, true)[meter.name], (0, 10));
        let paused = c.sample();
        c.configure(true, true);
        c.account_at(active, &meter, true, 6);
        c.account_at(paused, &meter, false, 7);
        assert!(c.snapshot().is_empty());
        assert!(c.history_totals().is_empty());
        let old_archive = c.sample();
        c.configure(true, false);
        let inactive = c.sample();
        c.configure(true, true);
        c.account_at(old_archive, &meter, true, 9);
        c.account_at(inactive, &meter, false, 12);
        assert_eq!(c.totals()[meter.name], (9, 12));
        assert!(c.history_totals().is_empty());
        c.account(&meter, false, 8);
        assert!(c.configure(true, true).is_empty());
        let ipc = serde_json::to_value(c.snapshot()).unwrap();
        assert!(ipc[meter.name].get("archived").is_none());
        assert_eq!(ipc[meter.name]["tx"], 20);
        assert_eq!(c.configure(false, false)[meter.name], (0, 8));
    }

    #[test]
    fn resume_tracks_one_existing_connection_and_preserves_its_route() {
        let c = Counters::default();
        let m = Meter {
            name: "/test",
            route: &test_route(),
            seen: AtomicU64::new(u64::MAX),
        };
        c.configure(true, true);
        c.account(&m, false, 200);
        assert_eq!(c.configure(false, true).get("/test"), Some(&(0, 200)));
        c.account(&m, true, 10);
        assert!(c.snapshot().is_empty());
        c.configure(true, true);
        c.account(&m, true, 100);
        c.account(&m, false, 60);
        let stats = c.snapshot();
        assert_eq!(stats["/test"].last_generation, 35);
        assert_eq!(stats["/test"].last_outcome, "accepted");
        assert!(stats["/test"].last_at > 0);
        let u = &stats["/test"];
        assert_eq!(
            (u.connections, u.last_action, u.rx, u.tx),
            (1, Action::Direct, 100, 60)
        );
    }
}
