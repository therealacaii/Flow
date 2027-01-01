use crate::{
    catalog::Targets,
    changes::{Changes, Event},
    identity, net,
    relay::{managed, Counters, Endpoint, Relay},
    Code, Result,
};
use flow_formats::Profile;
use flow_history::Budget;
use flow_policy::{Action, Policy};
use flow_protocol::nonce;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicU64, AtomicU8, Ordering},
    mpsc, Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const CORE: &str = "/usr/libexec/flow/sing-box";
const XRAY: &str = "/usr/libexec/flow/xray";
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Proxy,
    Tunnel,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Offline,
    Starting,
    Proxy,
    Tunnel,
    Unverified,
    Blocked,
    Stopping,
    Failed,
}

pub fn installed() -> bool {
    trusted(CORE)
}

pub fn has_xray() -> bool {
    trusted(XRAY)
}

fn bind_xray_transport(outbound: &mut Value, profile: &Profile, port: u16) -> Result<()> {
    let endpoint = outbound
        .get_mut("settings")
        .and_then(Value::as_object_mut)
        .ok_or("invalid_profile")?;
    if endpoint.get("address").and_then(Value::as_str) != Some(profile.server.as_str())
        || endpoint.get("port").and_then(Value::as_u64) != Some(u64::from(profile.port))
        || endpoint.contains_key("servers")
        || endpoint.contains_key("vnext")
        || port == 0
    {
        return Err("invalid_profile");
    }
    endpoint["address"] = json!("127.0.0.1");
    endpoint["port"] = json!(port);
    Ok(())
}

pub fn updating() -> bool {
    !matches!(std::fs::symlink_metadata("/run/flow-package"),Err(e) if e.kind()==io::ErrorKind::NotFound)
}

pub fn udp_supported(profile: &Profile) -> bool {
    profile.xray.is_none()
        && match profile.kind.as_str() {
            "socks" => profile.outbound["version"] == "5",
            "http" => false,
            "vless" | "vmess" | "trojan" | "hysteria2" | "tuic" | "anytls" | "shadowsocks" => true,
            _ => false,
        }
}

fn trusted(path: &str) -> bool {
    let exe = Path::new(path);
    exe.ancestors().all(|p| {
        std::fs::symlink_metadata(p).is_ok_and(|m| {
            m.uid() == 0
                && m.mode() & 0o022 == 0
                && if p == exe {
                    m.is_file() && m.mode() & 0o6111 == 0o111
                } else {
                    m.is_dir()
                }
        })
    })
}

fn secret() -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(format!(
        "{:016x}{:016x}",
        nonce().map_err(|_| "random_unavailable")?,
        nonce().map_err(|_| "random_unavailable")?
    )))
}

fn free_port() -> Result<u16> {
    TcpListener::bind((LOCAL, 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .map_err(|_| "port_unavailable")
}

// SAFETY: only in the forked child, before exec. Rust still needs its error
// pipe if exec fails, so mark descriptors instead of closing them here.
unsafe fn prepare_engine_fds(tun: Option<libc::c_int>) -> io::Result<()> {
    if libc::syscall(
        libc::SYS_close_range,
        3u32,
        u32::MAX,
        libc::CLOSE_RANGE_CLOEXEC,
    ) != 0
    {
        return Err(io::Error::last_os_error());
    }
    if let Some(fd) = tun {
        // dup2(3, 3) is a no-op, so clear CLOEXEC explicitly in both cases.
        if libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

struct Process(Child);
impl Process {
    fn launch(config: Value, xray: bool, tun: Option<&OwnedFd>) -> Result<Self> {
        if updating() {
            return Err("package_in_progress");
        }
        let exe = if xray { XRAY } else { CORE };
        if !trusted(exe) {
            return Err("engine_unavailable");
        }
        let bytes = Zeroizing::new(serde_json::to_vec(&config).map_err(|_| "invalid_profile")?);
        if bytes.len() > 1024 * 1024 {
            return Err("config_too_large");
        }
        let parent = std::process::id();
        let fd = tun.map(AsRawFd::as_raw_fd);
        let mut cmd = Command::new(exe);
        cmd.args(if xray {
            ["run", "-config", "stdin:"]
        } else {
            ["run", "-c", "stdin"]
        })
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        // SAFETY: this is the long-lived session owner thread. The post-fork
        // closure only performs system calls; no allocation or Rust locks.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                    || libc::getppid() as u32 != parent
                {
                    return Err(io::Error::from_raw_os_error(libc::ECHILD));
                }
                prepare_engine_fds(fd)
            });
        }
        let mut child = Self(cmd.spawn().map_err(|_| "engine_launch_failed")?);
        let mut input = child.0.stdin.take().ok_or("config_delivery_failed")?;
        // A core that never reads stdin must not hold Disconnect indefinitely.
        let fd = input.as_raw_fd();
        // SAFETY: input owns the write end of the pipe throughout this call.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err("config_delivery_failed");
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut todo = &bytes[..];
        while !todo.is_empty() {
            match input.write(todo) {
                Ok(0) => return Err("config_delivery_failed"),
                Ok(n) => todo = &todo[n..],
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(_) => return Err("config_delivery_failed"),
            }
        }
        Ok(child)
    }

    fn alive(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }
    fn ready(&mut self, port: u16, stop: &AtomicU8) -> Result<()> {
        let until = Instant::now() + Duration::from_secs(9);
        while Instant::now() < until && stop.load(Ordering::Acquire) == 0 {
            if !self.alive() {
                return Err("engine_rejected_configuration");
            }
            if identity::verify_listener(port, self.0.id()).is_ok() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(25));
        }
        Err("engine_not_ready")
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        if self.alive() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

fn config(
    mut outbound: Value,
    policy: &Policy,
    targets: &Targets,
    port: u16,
    auth: &str,
    tunnel: bool,
    managed_tag: Option<&str>,
) -> Result<Value> {
    if managed_tag.is_some() && !tunnel {
        return Err("managed_unavailable");
    }
    outbound["tag"] = json!("proxy");
    let mut inbounds = vec![json!({"type":"socks","tag":"private","listen":"127.0.0.1",
        "listen_port":port,"users":[{"username":"flow-proxy","password":auth},
                                   {"username":"flow-direct","password":auth}]})];
    let mut outbounds = vec![outbound];
    let mut rules = Vec::new();
    let mut resolver = json!({"type":"local","tag":"dns"});
    if tunnel {
        inbounds.push(
            json!({"type":"tun","tag":"tunnel","interface_name":"flowtun0","mtu":1400,
            "address":["172.30.254.1/30","fd42:666c:6f77::1/126"],"stack":"gvisor",
            "dns_mode":"disabled","auto_route":false,"auto_redirect":false}),
        );
        resolver = json!({"type":"https","tag":"dns","server":"1.1.1.1","server_port":443,
            "tls":{"enabled":true,"server_name":"cloudflare-dns.com"},"detour":"proxy"});
        if policy.fallback != Action::Proxy || !targets.is_empty() {
            return Err("tunnel_unsupported_rule");
        }
        let compiled = if let Some(tag) = managed_tag {
            net::check_managed_policy(policy)?;
            // A core without the admission hook must fail at config parsing.
            // It must never take the ordinary TUN path on an upgrade mismatch.
            inbounds[1]["type"] = json!("flow-managed-tun");
            inbounds[1]["tag"] = json!(tag);
            inbounds[1]["udp_mapping"] = json!("address_and_port_dependent");
            inbounds[1]["udp_filtering"] = json!("address_and_port_dependent");
            // The controller evaluates the original address, sniffed name,
            // application and group in a single ordered decision.
            vec![]
        } else {
            // A port or IP block that matches the actual DNS packet takes
            // precedence over capture. No user policy gets a silent DNS override.
            let compiled = policy.sing_box_rules().map_err(|_| "invalid_policy")?;
            for (r, entry) in policy.rules.iter().zip(&compiled) {
                if r.action == Action::Block && r.domain.is_none() {
                    rules.push(json!({"type":"logical","mode":"and","action":"reject",
                        "rules":[{"port":53},predicate(entry)]}));
                }
            }
            compiled
        };
        if managed_tag.is_some() {
            rules.push(json!({"ip_cidr":"172.30.254.2/32","port":53,"action":"hijack-dns"}));
            rules.push(json!({"port":53,"action":"reject"}));
        } else {
            rules.push(json!({"port":53,"action":"hijack-dns"}));
        }
        rules.push(json!({"action":"sniff"}));
        rules.extend(compiled);
    } else {
        // The relay evaluated the *client* socket metadata; re-evaluating the
        // engine's connection here would match flowd instead of the application.
        outbounds.push(json!({"type":"direct","tag":"direct"}));
        rules.push(json!({"auth_user":["flow-direct"],"action":"route","outbound":"direct"}));
        rules.push(json!({"auth_user":["flow-proxy"],"action":"route","outbound":"proxy"}));
        for (binding, target) in targets {
            if target.xray.is_some() {
                return Err("rule_server_unsupported");
            }
            let tag = format!("flow-via-{binding}");
            let mut outbound = target.outbound.clone();
            outbound["tag"] = json!(tag);
            outbounds.push(outbound);
            let users = inbounds[0]["users"]
                .as_array_mut()
                .ok_or("invalid_policy")?;
            users.push(json!({"username":tag,"password":auth}));
            rules.push(json!({"auth_user":[tag],"action":"route","outbound":tag}));
        }
        rules.push(json!({"network":["tcp","udp"],"action":"reject"}));
    }
    Ok(json!({"log":{"disabled":true},"dns":{"servers":[resolver]},
              "inbounds":inbounds,"outbounds":outbounds,
              "route":{"rules":rules,"default_domain_resolver":"dns","final":"proxy"}}))
}

fn predicate(rule: &Value) -> Value {
    let mut clause = rule.clone();
    if let Some(fields) = clause.as_object_mut() {
        fields.remove("action");
        fields.remove("outbound");
    }
    clause
}

struct Running {
    gate: Option<managed::Gate>,
    relay: Option<Relay>,
    core: Process,
    bridge: Option<Process>,
    links: Vec<Relay>,
}

impl Running {
    fn alive(&mut self) -> bool {
        self.core.alive()
            && self.gate.as_ref().is_none_or(managed::Gate::alive)
            && self.bridge.as_mut().is_none_or(Process::alive)
            && self.relay.as_ref().is_none_or(Relay::alive)
            && self.links.iter().all(Relay::alive)
    }
}

pub struct Launch {
    pub id: u64,
    pub profile: Profile,
    pub targets: Targets,
    pub policy: Policy,
    pub mode: Mode,
    pub managed: bool,
    pub port: u16,
    pub budget: Budget,
    pub counts: Counters,
    pub groups: identity::Groups,
}

impl Launch {
    fn start(
        &self,
        tun: Option<&OwnedFd>,
        net: Option<&net::Net>,
        stop: &Arc<AtomicU8>,
        generation: u64,
        network_generation: &Arc<AtomicU64>,
    ) -> Result<Running> {
        let listener = if self.mode == Mode::Proxy {
            Some(TcpListener::bind((LOCAL, self.port)).map_err(|_| "port_unavailable")?)
        } else {
            None
        };
        if tun.is_some() != net.is_some() {
            return Err("network_unconfirmed");
        }
        let mut outbound = self.profile.outbound.clone();
        let mut xray = self.profile.xray.clone();
        let mut links = vec![];
        let mut transport = None;
        if let Some(n) = net {
            let server = SocketAddr::new(
                self.profile
                    .server
                    .parse()
                    .map_err(|_| "tunnel_requires_ip")?,
                self.profile.port,
            );
            let listener = TcpListener::bind((LOCAL, 0)).map_err(|_| "port_unavailable")?;
            let local = listener.local_addr().map_err(|_| "port_unavailable")?;
            if let Some(value) = xray.as_mut() {
                bind_xray_transport(value, &self.profile, local.port())?;
            } else {
                if outbound["tls"]["enabled"] == true && outbound["tls"]["server_name"].is_null() {
                    outbound["tls"]["server_name"] = json!(self.profile.server);
                }
                outbound["server"] = json!("127.0.0.1");
                outbound["server_port"] = json!(local.port());
            }
            transport = Some((listener, n.clone(), server));
        }
        let mut bridge = None;
        let mut internal = None;
        let proxy = if let Some(xray) = xray {
            let auth = secret()?;
            let port = free_port()?;
            let cfg = json!({"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":port,
                "protocol":"socks","settings":{"auth":"password","udp":true,
                "accounts":[{"user":"flow","pass":auth.as_str()}]}}],"outbounds":[xray]});
            let mut child = Process::launch(cfg, true, None)?;
            child.ready(port, stop)?;
            let listener = TcpListener::bind((LOCAL, 0)).map_err(|_| "port_unavailable")?;
            let local = listener.local_addr().map_err(|_| "port_unavailable")?;
            internal = Some((listener, child.0.id(), port));
            bridge = Some(child);
            json!({"type":"socks","server":"127.0.0.1","server_port":local.port(),
                   "version":"5","username":"flow","password":auth.as_str()})
        } else {
            outbound
        };
        if stop.load(Ordering::Acquire) != 0 {
            return Err("cancelled");
        }
        let port = free_port()?;
        let auth = secret()?;
        let pending = self.managed.then(managed::Pending::bind).transpose()?;
        let cfg = config(
            proxy,
            &self.policy,
            &self.targets,
            port,
            &auth,
            tun.is_some(),
            pending.as_ref().map(|p| p.tag.as_str()),
        )?;
        let mut core = Process::launch(cfg, false, tun)?;
        let gate = pending
            .map(|listener| {
                listener.start(core.0.id(), self, network_generation.clone(), stop.clone())
            })
            .transpose()?;
        if let Some((listener, n, server)) = transport {
            let id = self.id;
            let cancel = stop.clone();
            let pid = bridge.as_ref().map_or_else(|| core.0.id(), |p| p.0.id());
            links.push(Relay::bridge(listener, pid, move || {
                n.transport(id, server, || cancel.load(Ordering::Acquire) != 0)
            })?);
        }
        if let Some((listener, pid, port)) = internal {
            links.push(Relay::bridge(listener, core.0.id(), move || {
                let peer = TcpStream::connect_timeout(
                    &SocketAddr::from((LOCAL, port)),
                    Duration::from_secs(2),
                )?;
                identity::verify_child_accept(&peer, pid)?;
                Ok(peer)
            })?);
        }
        core.ready(port, stop)?;
        if gate.as_ref().is_some_and(|g| !g.alive()) {
            return Err("managed_unavailable");
        }
        let endpoint = Endpoint {
            port,
            secret: auth,
            pid: core.0.id(),
            generation,
        };
        endpoint
            .authenticate("flow-proxy")
            .map_err(|_| "engine_handshake_failed")?;
        if stop.load(Ordering::Acquire) != 0 {
            return Err("cancelled");
        }
        let relay = listener
            .map(|l| {
                Relay::start(
                    l,
                    endpoint,
                    self.policy.clone(),
                    self.budget.clone(),
                    self.counts.clone(),
                    self.groups.clone(),
                    udp_supported(&self.profile) && self.targets.values().all(udp_supported),
                )
            })
            .transpose()?;
        Ok(Running {
            gate,
            relay,
            core,
            bridge,
            links,
        })
    }
}

pub type State = (Phase, Option<Code>);
const DISCONNECT: u8 = 1;
const EXIT: u8 = 2;

// D-Bus futures can leave an unpark token on the session thread. A wakeup
// alone is neither a cancellation nor evidence that the backoff elapsed.
fn wait_for_retry(stop: &AtomicU8, until: Instant) {
    while stop.load(Ordering::Acquire) == 0 {
        let Some(remaining) = until.checked_duration_since(Instant::now()) else {
            break;
        };
        thread::park_timeout(remaining);
    }
}

struct Confirmation {
    expected: u64,
    reply: mpsc::Sender<bool>,
}

#[derive(Default)]
struct Progress {
    pending: Mutex<Option<net::Net>>,
    guard: Mutex<Option<net::Guard>>,
    generation: Arc<AtomicU64>,
    checks: Mutex<Option<mpsc::Sender<Confirmation>>>,
}

impl Progress {
    fn guarded(&self) -> bool {
        self.guard
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(net::Guard::quiet)
    }

    fn arm(&self, net: &net::Net, id: u64, stop: &AtomicU8) -> Result<()> {
        // Do not block a status read behind a D-Bus call. A new subscription
        // cannot vouch for the previous generation, even on a healthy table.
        self.generation.store(0, Ordering::Release);
        let started = Instant::now();
        for attempt in 0..=4 {
            if stop.load(Ordering::Acquire) != 0 {
                return Err("network_unconfirmed");
            }
            if let Ok(guard) = net.watch_guard(id) {
                *self.guard.lock().unwrap() = Some(guard);
                return Ok(());
            }
            // Multiple nft commits can invalidate a reply in flight. Retry
            // short bursts without retaining the old generation or spinning
            // on a stalled or missing helper.
            if attempt == 4 || started.elapsed() >= Duration::from_secs(1) {
                break;
            }
            wait_for_retry(stop, Instant::now() + Duration::from_millis(40 << attempt));
        }
        Err("network_unconfirmed")
    }

    // A burst can outlast the first subscription window. Only an already
    // running, still healthy session may try once more. Neither health check
    // restores the proof: TunnelWatch still requires a quiet feed and a new
    // check of the session before publishing a generation.
    fn rearm(&self, net: &net::Net, id: u64, stop: &AtomicU8) -> Result<()> {
        let started = Instant::now();
        if self.arm(net, id, stop).is_ok() {
            return Ok(());
        }
        if stop.load(Ordering::Acquire) != 0
            || started.elapsed() >= Duration::from_secs(1)
            || net.check()? != "active"
            || net.session()? != id
            || started.elapsed() >= Duration::from_secs(2)
        {
            return Err("network_unconfirmed");
        }
        self.arm(net, id, stop)
    }

    fn current(&self) -> u64 {
        let guard = self.guard.lock().unwrap();
        if guard.as_ref().is_some_and(|g| !g.quiet()) {
            self.generation.store(0, Ordering::Release);
        }
        self.generation.load(Ordering::Acquire)
    }

    fn matches(&self, expected: u64) -> bool {
        expected != 0 && self.current() == expected
    }
}

#[derive(Default)]
enum Feed {
    #[default]
    Starting,
    Unavailable,
    Settling(Instant),
    Ready,
}

#[derive(Default)]
struct TunnelWatch {
    feed: Feed,
    checked: Option<Instant>,
}

impl TunnelWatch {
    fn observe(&mut self, event: Event, progress: &Progress, tx: &mpsc::Sender<State>) {
        let (next, error, notify) = match event {
            Event::Quiet => return,
            Event::Unavailable => (
                Feed::Unavailable,
                "route_watch_unavailable",
                !matches!(self.feed, Feed::Unavailable),
            ),
            Event::Changed => (
                Feed::Settling(Instant::now()),
                "network_changed",
                // Keep Starting/engine_retry until the first usable generation.
                matches!(self.feed, Feed::Ready | Feed::Unavailable),
            ),
        };
        progress.generation.store(0, Ordering::Release);
        self.feed = next;
        if notify {
            let _ = tx.send((Phase::Unverified, Some(error)));
        }
    }

    fn tick(
        &mut self,
        progress: &Progress,
        tx: &mpsc::Sender<State>,
        expected: Option<u64>,
        mut poll: impl FnMut() -> Event,
        check: impl FnOnce() -> Result<()>,
    ) -> Result<bool> {
        self.observe(poll(), progress, tx);
        let settled =
            matches!(self.feed, Feed::Settling(at) if at.elapsed() >= Duration::from_millis(400));
        let confirm =
            matches!(self.feed, Feed::Ready) && expected.is_some_and(|id| progress.matches(id));
        // Netlink outages and notification storms must not starve guard checks.
        let due = self
            .checked
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(5));
        if !due && !settled && !confirm {
            return Ok(false);
        }
        self.checked = Some(Instant::now());
        if let Err(error) = check() {
            // Teardown may wait for child processes. Retire the proof first.
            progress.generation.store(0, Ordering::Release);
            return Err(error);
        }
        let next = if settled {
            Some(nonce().map_err(|_| "random_unavailable")?)
        } else {
            None
        };
        // Both helper calls may block. A queued change, failed read, or
        // suspend during either one invalidates even a successful reply.
        let event = poll();
        self.observe(event, progress, tx);
        if event != Event::Quiet {
            return Ok(false);
        }
        if let Some(generation) = next {
            progress.generation.store(generation, Ordering::Release);
            self.feed = Feed::Ready;
            let _ = tx.send((Phase::Unverified, Some("verify_exit")));
        }
        Ok(confirm)
    }
}

#[derive(Clone)]
pub struct Witness(Arc<Progress>);

impl Witness {
    pub fn generation(&self) -> u64 {
        self.0.current()
    }
    pub fn guard(&self) -> Option<net::Guard> {
        self.0.guard.lock().unwrap().clone()
    }
    pub fn confirm(&self, expected: u64) -> bool {
        if !self.0.matches(expected) {
            return false;
        }
        let (tx, rx) = mpsc::channel();
        let request = self.0.checks.lock().unwrap().clone();
        request.is_some_and(|request| {
            request
                .send(Confirmation {
                    expected,
                    reply: tx,
                })
                .is_ok()
        }) && rx.recv_timeout(Duration::from_secs(4)) == Ok(true)
            && self.generation() == expected
    }
}

pub struct Session {
    stop: Arc<AtomicU8>,
    rx: mpsc::Receiver<State>,
    task: Option<thread::JoinHandle<State>>,
    pub mode: Mode,
    pub witness: Witness,
}

impl Session {
    fn spawn(
        mode: Mode,
        work: impl FnOnce(Arc<AtomicU8>, mpsc::Sender<State>, Arc<Progress>) -> State + Send + 'static,
    ) -> Result<Self> {
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicU8::new(0));
        let control = stop.clone();
        let progress = Arc::new(Progress::default());
        let witness = Witness(progress.clone());
        let task = thread::Builder::new()
            .name("flow-session".into())
            .spawn(move || {
                let outcome = work(control, tx, progress.clone());
                progress.generation.store(0, Ordering::Release);
                outcome
            })
            .map_err(|_| "session_unavailable")?;
        Ok(Self {
            stop,
            rx,
            task: Some(task),
            mode,
            witness,
        })
    }
    pub fn connect(plan: Launch) -> Result<Self> {
        Self::spawn(plan.mode, move |stop, tx, progress| {
            run(plan, &stop, tx, &progress)
        })
    }
    pub fn release(id: u64) -> Result<Self> {
        Self::spawn(Mode::Tunnel, move |_, _, _| {
            match net::Net::open().and_then(|n| n.release(id)) {
                Ok(issue) => (Phase::Offline, issue),
                Err(e) => (Phase::Unverified, Some(e)),
            }
        })
    }
    pub fn cancel(&self) {
        self.stop.store(DISCONNECT, Ordering::Release);
        self.interrupt();
    }
    fn interrupt(&self) {
        if let Some(n) = self.witness.0.pending.lock().unwrap().take() {
            n.close();
        }
        if let Some(t) = &self.task {
            t.thread().unpark();
        }
    }
    pub fn update(&mut self) -> Option<State> {
        let latest = self.rx.try_iter().last();
        if self.task.as_ref().is_some_and(|t| t.is_finished()) {
            return Some(self.task.take().unwrap().join().unwrap_or_else(|_| {
                (
                    if self.mode == Mode::Tunnel {
                        Phase::Unverified
                    } else {
                        Phase::Failed
                    },
                    Some("session_lost"),
                )
            }));
        }
        if self.stop.load(Ordering::Acquire) != 0 {
            None
        } else {
            latest
        }
    }
    pub fn finished(&self) -> bool {
        self.task.is_none()
    }

    // Signal shutdown without waiting on a network call or a relay join.
    // This leaves the archive a chance to drain before systemd's stop limit.
    pub fn begin_exit(&self) {
        // Unexpected loss of flowd must never authenticate a firewall release.
        let _ = self
            .stop
            .compare_exchange(0, EXIT, Ordering::AcqRel, Ordering::Acquire);
        if let Some(task) = &self.task {
            task.thread().unpark();
        }
    }

    pub fn worker_done(&self) -> bool {
        self.task
            .as_ref()
            .is_none_or(thread::JoinHandle::is_finished)
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.begin_exit();
        self.interrupt();
        if let Some(t) = self.task.take() {
            let _ = t.join();
        }
    }
}

fn run(plan: Launch, stop: &Arc<AtomicU8>, tx: mpsc::Sender<State>, progress: &Progress) -> State {
    let mut net = None;
    let mut descriptor = None;
    let mut requested_acquire = false;
    let mut work = || -> Result<()> {
        if stop.load(Ordering::Acquire) != 0 {
            return Ok(());
        }
        if plan.mode == Mode::Tunnel {
            net = Some(net::Net::open()?);
            let n = net.as_ref().unwrap();
            if n.check()? != "idle" {
                return Err("network_in_use");
            }
            if stop.load(Ordering::Acquire) != 0 {
                return Ok(());
            }
            *progress.pending.lock().unwrap() = Some(n.clone());
            if stop.load(Ordering::Acquire) != 0 {
                return Ok(());
            }
            requested_acquire = true;
            descriptor = Some(n.acquire(&plan.profile, plan.id)?);
            progress.arm(n, plan.id, stop)?;
            progress.pending.lock().unwrap().take();
        }
        let mut failures = 0;
        loop {
            if let Some(n) = &net {
                // A restart may follow several seconds of backoff. Do not
                // start a new router on a stale firewall or routing snapshot.
                if failures > 0 && stop.load(Ordering::Acquire) == 0 {
                    if !progress.guarded() {
                        progress.arm(n, plan.id, stop)?;
                    }
                    if n.check()? != "active" || n.session()? != plan.id || !progress.guarded() {
                        return Err("network_unconfirmed");
                    }
                }
            }
            if stop.load(Ordering::Acquire) != 0 {
                return Ok(());
            }
            // Associate observations with the exact relay even if its listener
            // accepts a client before the coordinator consumes the event.
            let generation = nonce().map_err(|_| "random_unavailable")?;
            let mut processes = plan.start(
                descriptor.as_ref(),
                net.as_ref(),
                stop,
                generation,
                &progress.generation,
            )?;
            let (send_check, checks) = mpsc::channel::<Confirmation>();
            *progress.checks.lock().unwrap() = Some(send_check);
            let mut changes = net.as_ref().map(|_| Changes::new());
            let mut watch = TunnelWatch::default();
            if net.is_none() {
                progress.generation.store(generation, Ordering::Release);
                let _ = tx.send((Phase::Proxy, None));
            }
            let started = Instant::now();
            while processes.alive() {
                if stop.load(Ordering::Acquire) != 0 {
                    return Ok(());
                }
                // Bound work per tick even if several diagnostics finish together.
                let request = checks.try_recv().ok();
                let verified = if let (Some(n), Some(feed)) = (&net, &mut changes) {
                    if !progress.guarded() {
                        watch.observe(Event::Changed, progress, &tx);
                        progress.rearm(n, plan.id, stop)?;
                        watch.checked = None;
                    }
                    watch.tick(
                        progress,
                        &tx,
                        request.as_ref().map(|r| r.expected),
                        || {
                            if progress.guarded() {
                                feed.poll()
                            } else {
                                Event::Changed
                            }
                        },
                        || {
                            if n.check()? != "active" || n.session()? != plan.id {
                                return Err("network_unconfirmed");
                            }
                            Ok(())
                        },
                    )?
                } else {
                    true
                };
                if let Some(request) = request {
                    let live = verified && processes.alive();
                    if live {
                        if let Some(feed) = &mut changes {
                            watch.observe(feed.poll(), progress, &tx);
                        }
                    }
                    let _ = request.reply.send(
                        live && progress.matches(request.expected)
                            && stop.load(Ordering::Acquire) == 0,
                    );
                }
                thread::park_timeout(Duration::from_millis(125));
            }
            progress.generation.store(0, Ordering::Release);
            drop(processes);
            if stop.load(Ordering::Acquire) != 0 {
                return Ok(());
            }
            if started.elapsed() > Duration::from_secs(90) {
                failures = 0;
            }
            if failures >= 3 {
                return Err("engine_stopped");
            }
            if let Some(n) = &net {
                if n.check()? != "active" {
                    return Err("network_unconfirmed");
                }
                let _ = tx.send((Phase::Blocked, Some("engine_retry")));
            } else {
                let _ = tx.send((Phase::Starting, Some("engine_retry")));
            }
            for _ in 0..(8 << failures) {
                if stop.load(Ordering::Acquire) != 0 {
                    return Ok(());
                }
                thread::park_timeout(Duration::from_millis(125));
            }
            failures += 1;
        }
    };
    let outcome = work();
    progress.generation.store(0, Ordering::Release);
    progress.pending.lock().unwrap().take();
    drop(descriptor);
    let requested = stop.load(Ordering::Acquire) == DISCONNECT;
    if let Some(n) = net {
        if requested && requested_acquire {
            // Cancel during the polkit prompt closes the original connection.
            // Reconcile a lost fd/reply by session id before releasing anything.
            let release = if n.check().is_ok() {
                n.release(plan.id)
            } else {
                net::Net::open().and_then(|n| n.release(plan.id))
            };
            return match release {
                Ok(issue) => (Phase::Offline, issue),
                Err(e) => (Phase::Unverified, Some(e)),
            };
        }
        match n.check().as_deref() {
            Ok("idle" | "busy" | "conflict") => {}
            Ok("held" | "active") => {
                return (Phase::Blocked, Some(outcome.err().unwrap_or("guard_held")))
            }
            _ => return (Phase::Unverified, Some("network_unconfirmed")),
        }
    }
    if requested {
        return (Phase::Offline, None);
    }
    (Phase::Failed, outcome.err().or(Some("engine_stopped")))
}

/// Never put probe URLs or raw curl errors into status, history or the journal.
pub fn diagnostic(host: &str, mode: Mode, port: u16) -> Result<Value> {
    let h = host.trim();
    if h.len() > 253
        || h.split('.').any(|l| {
            l.is_empty()
                || l.len() > 63
                || l.starts_with('-')
                || l.ends_with('-')
                || !l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err("invalid_host");
    }
    let started = Instant::now();
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.env_clear()
        .args([
            "-q",
            "--silent",
            "--proto",
            "=https",
            "--connect-timeout",
            "5",
            "--max-time",
            "12",
            "--head",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    match mode {
        Mode::Proxy => cmd.args([
            "--proxy",
            &format!("socks5h://127.0.0.1:{port}"),
            "--noproxy",
            "",
        ]),
        Mode::Tunnel => cmd.args(["--interface", "if!flowtun0", "--noproxy", "*"]),
    };
    let mut child = cmd
        .args(["--config", "-"])
        .spawn()
        .map_err(|_| "probe_unavailable")?;
    let sent = writeln!(child.stdin.take().unwrap(), "url = \"https://{h}/\"").is_ok();
    let result = child.wait_with_output().map_err(|_| "probe_failed")?;
    if !sent {
        return Err("probe_failed");
    }
    let http = std::str::from_utf8(&result.stdout)
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|n| (100..=599).contains(n) && result.status.success());
    let stage = match (http, result.status.code()) {
        (Some(_), _) => "https",
        (_, Some(6)) => "dns",
        (_, Some(7)) => "tcp",
        (_, Some(28)) => "timeout",
        (_, Some(35 | 51 | 60 | 77)) => "tls",
        (_, Some(97)) => "proxy",
        _ => "failed",
    };
    Ok(json!({"stage":stage,"http":http,"ms":started.elapsed().as_millis()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_xray_rewrites_only_the_validated_remote_socket() {
        let profile = flow_formats::parse(
            "vless://11111111-2222-4333-8444-555555555555@192.0.2.1:443?type=xhttp&path=%2Ftest&security=tls&sni=front.invalid",
        )
        .unwrap()
        .remove(0);
        let initial = profile.xray.clone().unwrap();
        let mut candidate = initial.clone();
        bind_xray_transport(&mut candidate, &profile, 23456).unwrap();
        let mut expected = initial.clone();
        expected["settings"]["address"] = json!("127.0.0.1");
        expected["settings"]["port"] = json!(23456);
        assert_eq!(candidate, expected);
        for (field, invalid) in [
            ("address", json!("192.0.2.2")),
            ("port", json!(8443)),
            ("vnext", json!([])),
            ("servers", json!([])),
        ] {
            let mut candidate = initial.clone();
            candidate["settings"][field] = invalid;
            let original = candidate.clone();
            assert_eq!(
                bind_xray_transport(&mut candidate, &profile, 23456),
                Err("invalid_profile")
            );
            assert_eq!(candidate, original);
        }
    }

    #[test]
    fn engine_inherits_only_stdio_and_optional_tun() {
        let dummy = std::fs::File::open("/dev/null").unwrap();
        let source = dummy.as_raw_fd();
        for target in [None, Some(3), Some(4)] {
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.arg("--list").stdout(Stdio::null());
            // SAFETY: only the forked child changes descriptor flags. Simulate
            // an extra inheritable fd without changing the test runner.
            unsafe {
                cmd.pre_exec(move || {
                    let extra = libc::fcntl(source, libc::F_DUPFD, 4);
                    if extra < 0 || libc::dup2(source, 3) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let tun = target.map(|fd| if fd == 3 { 3 } else { extra });
                    prepare_engine_fds(tun)?;
                    if libc::fcntl(extra, libc::F_GETFD) != libc::FD_CLOEXEC
                        || libc::fcntl(3, libc::F_GETFD)
                            != if tun.is_some() { 0 } else { libc::FD_CLOEXEC }
                    {
                        return Err(io::Error::from_raw_os_error(libc::EINVAL));
                    }
                    Ok(())
                });
            }
            assert!(cmd.status().unwrap().success());
        }
    }

    #[test]
    fn guard_retry_ignores_pending_wakeup() {
        let stop = AtomicU8::new(0);
        let deadline = Instant::now() + Duration::from_millis(40);
        thread::current().unpark();
        wait_for_retry(&stop, deadline);
        assert!(Instant::now() >= deadline);
    }

    #[test]
    fn disconnect_interrupts_guard_retry() {
        let stop = Arc::new(AtomicU8::new(0));
        let worker_stop = stop.clone();
        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            wait_for_retry(&worker_stop, Instant::now() + Duration::from_secs(30));
            tx.send(worker_stop.load(Ordering::Acquire)).unwrap();
        });
        stop.store(DISCONNECT, Ordering::Release);
        worker.thread().unpark();
        assert_eq!(rx.recv_timeout(Duration::from_secs(3)), Ok(DISCONNECT));
        worker.join().unwrap();
    }

    #[test]
    fn lost_watch_revokes_proof_but_keeps_checking_guard() {
        let progress = Arc::new(Progress::default());
        let witness = Witness(progress.clone());
        progress.generation.store(17, Ordering::Release);
        let (tx, rx) = mpsc::channel();
        let mut watch = TunnelWatch {
            feed: Feed::Ready,
            checked: Some(Instant::now()),
        };
        assert!(!watch
            .tick(
                &progress,
                &tx,
                Some(17),
                || Event::Unavailable,
                || panic!("stale request")
            )
            .unwrap());
        assert_eq!(witness.generation(), 0);
        assert!(!witness.confirm(17));
        assert!(!witness.confirm(0));
        assert_eq!(
            rx.try_recv().unwrap(),
            (Phase::Unverified, Some("route_watch_unavailable"))
        );
        watch.checked = Some(Instant::now() - Duration::from_secs(5));
        let mut calls = 0;
        assert!(!watch
            .tick(
                &progress,
                &tx,
                Some(17),
                || Event::Unavailable,
                || {
                    calls += 1;
                    Ok(())
                }
            )
            .unwrap());
        assert_eq!(calls, 1);
        assert_eq!(witness.generation(), 0);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn resubscription_requires_quiet_period_and_fresh_session_check() {
        let progress = Progress::default();
        let (tx, rx) = mpsc::channel();
        let mut watch = TunnelWatch::default();
        assert!(!watch
            .tick(&progress, &tx, None, || Event::Unavailable, || Ok(()))
            .unwrap());
        assert_eq!(
            rx.try_recv().unwrap(),
            (Phase::Unverified, Some("route_watch_unavailable"))
        );
        assert!(!watch
            .tick(&progress, &tx, None, || Event::Changed, || Ok(()))
            .unwrap());
        assert_eq!(
            rx.try_recv().unwrap(),
            (Phase::Unverified, Some("network_changed"))
        );
        assert_eq!(progress.generation.load(Ordering::Acquire), 0);
        watch.feed = Feed::Settling(Instant::now() - Duration::from_secs(1));
        let mut checked = false;
        assert!(!watch
            .tick(
                &progress,
                &tx,
                Some(17),
                || Event::Quiet,
                || {
                    checked = true;
                    Ok(())
                }
            )
            .unwrap());
        assert!(checked);
        let generation = progress.generation.load(Ordering::Acquire);
        assert_ne!(generation, 0);
        assert_eq!(
            rx.try_recv().unwrap(),
            (Phase::Unverified, Some("verify_exit"))
        );
        assert!(watch
            .tick(&progress, &tx, Some(generation), || Event::Quiet, || Ok(()))
            .unwrap());
        assert!(!watch
            .tick(
                &progress,
                &tx,
                Some(generation.wrapping_add(1)),
                || Event::Quiet,
                || Ok(())
            )
            .unwrap());
    }

    #[test]
    fn changed_session_or_lost_feed_during_reconciliation_never_issues_proof() {
        let progress = Progress::default();
        let (tx, rx) = mpsc::channel();
        let mut watch = TunnelWatch {
            feed: Feed::Settling(Instant::now() - Duration::from_secs(1)),
            checked: None,
        };
        assert_eq!(
            watch.tick(
                &progress,
                &tx,
                None,
                || Event::Quiet,
                || Err("network_unconfirmed")
            ),
            Err("network_unconfirmed")
        );
        assert_eq!(progress.generation.load(Ordering::Acquire), 0);
        assert!(rx.try_recv().is_err());
        let mut events = [Event::Quiet, Event::Unavailable].into_iter();
        assert!(!watch
            .tick(&progress, &tx, None, || events.next().unwrap(), || Ok(()))
            .unwrap());
        assert_eq!(progress.generation.load(Ordering::Acquire), 0);
        assert_eq!(
            rx.try_recv().unwrap(),
            (Phase::Unverified, Some("route_watch_unavailable"))
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn route_change_or_read_error_during_confirm_rejects_old_generation() {
        for (event, reason) in [
            (Event::Changed, "network_changed"),
            (Event::Unavailable, "route_watch_unavailable"),
        ] {
            let progress = Progress::default();
            progress.generation.store(17, Ordering::Release);
            let (tx, rx) = mpsc::channel();
            let mut watch = TunnelWatch {
                feed: Feed::Ready,
                checked: Some(Instant::now()),
            };
            let mut events = [Event::Quiet, event].into_iter();
            assert!(!watch
                .tick(
                    &progress,
                    &tx,
                    Some(17),
                    || events.next().unwrap(),
                    || Ok(())
                )
                .unwrap());
            assert_eq!(progress.generation.load(Ordering::Acquire), 0);
            assert_eq!(rx.try_recv().unwrap(), (Phase::Unverified, Some(reason)));
        }
    }

    #[test]
    fn no_probe_url_or_option_injection() {
        for s in [
            "a/b",
            "--help",
            "foo.test\r\nproxy=bad",
            "127.0.0.1:123",
            "https://example.test",
            "",
        ] {
            assert!(diagnostic(s, Mode::Proxy, 0).is_err());
        }
    }
    #[test]
    fn managed_tun_requires_a_compatible_controller_and_pins_udp_destinations() {
        let policy: Policy =
            serde_json::from_value(json!({"rules":[{"action":"block","app":"/opt/App"}]})).unwrap();
        let tag = "flow-gate-v3-12345678901234567890123456789012";
        let build = |tun| {
            config(
                json!({"type":"socks"}),
                &policy,
                &Targets::new(),
                19815,
                "synthetic",
                tun,
                Some(tag),
            )
        };
        assert!(build(false).is_err());
        let cfg = build(true).unwrap();
        assert_eq!(cfg["inbounds"][1]["type"], "flow-managed-tun");
        assert_eq!(cfg["inbounds"][1]["tag"], tag);
        assert_eq!(
            cfg["inbounds"][1]["udp_mapping"],
            "address_and_port_dependent"
        );
        assert_eq!(cfg["inbounds"][1]["auto_route"], false);
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 1);
        assert!(!cfg.to_string().contains("/opt/App"));
    }

    #[test]
    fn system_tunnel_does_not_configure_network_or_open_a_direct_outbound() {
        let cfg = config(
            json!({"type":"socks"}),
            &Policy::default(),
            &Targets::new(),
            19815,
            "synthetic",
            true,
            None,
        )
        .unwrap();
        assert_eq!(cfg["inbounds"][1]["auto_route"], false);
        assert_eq!(cfg["inbounds"][1]["dns_mode"], "disabled");
        assert_eq!(cfg["dns"]["servers"][0]["detour"], "proxy");
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 1);
    }
}
