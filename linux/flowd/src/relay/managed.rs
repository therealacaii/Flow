//! Experimental per-flow admission for a single-user, full Linux TUN.
//! The inherited-TUN core supplies original tuples, never app IDs or paths.
//! Only the parent issues credit. No payload traverses this control socket.
use super::*;
use crate::identity::TunnelOwner;
use serde::Deserialize;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener};
use std::sync::atomic::AtomicU8;

const REJECT: u32 = 0;
const RETRY: u32 = u32::MAX;
const UNAVAILABLE: &str = "managed_unavailable";

#[derive(Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Network {
    Hello,
    Tcp,
    Udp,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u8,
    network: Network,
    source: Option<SocketAddr>,
    destination: Option<SocketAddr>,
}

fn header(input: &mut impl Read) -> io::Result<Header> {
    let len = u32::from_be_bytes(read(input)?) as usize;
    if !(1..=1024).contains(&len) {
        return Err(invalid());
    }
    let mut body = [0; 1024];
    input.read_exact(&mut body[..len])?;
    let h: Header = serde_json::from_slice(&body[..len]).map_err(|_| invalid())?;
    let valid = match h.network {
        Network::Hello => h.source.is_none() && h.destination.is_none(),
        _ => {
            h.source.is_some_and(|s| s.port() != 0)
                && h.destination.is_some_and(|s| !matches!(s.port(), 0 | 53))
        }
    };
    if h.version != 3 || !valid {
        return Err(invalid());
    }
    Ok(h)
}

fn read_request(input: &mut impl Read, udp: bool, expected: u64) -> io::Result<(bool, usize)> {
    let [direction, a, b, c, d] = read(input)?;
    let count = u32::from_be_bytes([a, b, c, d]) as usize;
    if expected == 0
        || u64::from_be_bytes(read(input)?) != expected
        || !matches!(direction, 1 | 2)
        || !(1..=if udp { 65535 } else { 32768 }).contains(&count)
    {
        return Err(invalid());
    }
    Ok((direction == 2, count))
}

struct Controller {
    ready: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    stop: Arc<AtomicU8>,
    policy: CompiledPolicy,
    budget: Budget,
    groups: identity::Groups,
    counts: Counters,
}

impl Controller {
    fn current(&self, generation: u64) -> bool {
        generation != 0
            && self.ready.load(Ordering::Acquire)
            && self.generation.load(Ordering::Acquire) == generation
            && self.stop.load(Ordering::Acquire) == 0
    }

    fn reject(&self, name: &str, route: &Route) {
        self.counts.update(name, |usage| {
            usage.rejected = usage.rejected.saturating_add(1);
            route.record(usage, "rejected");
        });
    }

    fn confirm(&self, owner: &TunnelOwner, route: &Route) -> io::Result<()> {
        owner.confirm()?;
        if self.groups.resolve(&owner.app) != route.group || !self.current(route.generation) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn serve(&self, stream: &mut UnixStream, generation: u64) -> io::Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let h = header(stream)?;
        if h.network == Network::Hello {
            if self.ready.swap(true, Ordering::AcqRel) {
                return Err(invalid());
            }
            return stream.write_all(&[1]);
        }
        // Use the generation captured at accept, even if a network change
        // or initial readiness transition took place while reading the header.
        if !self.current(generation) {
            return Err(invalid());
        }
        let udp = h.network == Network::Udp;
        let destination = h.destination.ok_or_else(invalid)?;
        let owner = match identity::tunnel_owner(h.source.ok_or_else(invalid)?, destination, udp) {
            Ok(owner) => owner,
            Err(error) => {
                self.reject(
                    "",
                    &Route {
                        generation,
                        action: Action::Block,
                        rule: None,
                        server: None,
                        group: None,
                    },
                );
                return Err(error);
            }
        };
        let group = self.groups.resolve(&owner.app);
        // The private core may now complete its *local* TCP handshake and
        // inspect a bounded prefix. Do not select or contact an upstream yet.
        stream.write_all(&[1])?;
        let len = read::<1>(stream)?[0] as usize;
        if len > 253 {
            return Err(invalid());
        }
        let mut name_bytes = vec![0; len];
        stream.read_exact(&mut name_bytes)?;
        let domain = if len == 0 {
            None
        } else {
            Some(String::from_utf8(name_bytes).map_err(|_| invalid())?)
        };
        let query = Query {
            domain,
            ip: Some(destination.ip().to_canonical().to_string()),
            port: Some(destination.port()),
            network: Some(if udp { "udp" } else { "tcp" }.into()),
            app: Some(owner.app.path.clone()),
            launch_group: group,
        };
        let decision = self.policy.evaluate(&query).ok();
        let route = Route {
            generation,
            group: query.launch_group,
            action: decision
                .as_ref()
                .and_then(|d| d.action)
                .unwrap_or(Action::Block),
            rule: decision.as_ref().and_then(|d| d.index),
            server: decision.and_then(|d| d.server),
        };
        let name = owner.app.path.as_str();
        if route.action != Action::Proxy
            || route.server.is_some()
            || (route.group.is_none()
                && !self.budget.group_limits().is_ok_and(|limits| {
                    limits
                        .values()
                        .all(|l| l.quota == 0 && l.rate == 0 && l.upload_rate == 0)
                }))
            || self.confirm(&owner, &route).is_err()
        {
            self.reject(name, &route);
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // This authorizes the upstream handshake, not a byte of app payload.
        stream.write_all(&[1])?;
        stream.set_read_timeout(None)?;
        let meter = Meter {
            name,
            route: &route,
            seen: AtomicU64::new(u64::MAX),
        };
        self.counts.account(&meter, false, 0);
        let mut sequence = 0u64;
        loop {
            sequence = sequence.checked_add(1).ok_or_else(invalid)?;
            let (down, bytes) = read_request(stream, udp, sequence)?;
            if self.confirm(&owner, &route).is_err() {
                self.reject(name, &route);
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let group = route.group.as_deref();
            let result = if udp {
                self.budget
                    .admit_datagram_scoped(Some(name), group, bytes, down)
                    .map(|ok| if ok { bytes } else { 0 })
            } else {
                self.budget.admit_scoped(Some(name), group, bytes, down)
            };
            let count = match result {
                Ok(n) if n <= bytes && (!udp || n == 0 || n == bytes) => n as u32,
                Err(e) if e == flow_history::RETRY && !udp => RETRY,
                _ => {
                    self.reject(name, &route);
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
            };
            match count {
                RETRY => {}
                REJECT => self.reject(name, &route),
                n => {
                    // A quota commit or pacing delay can outlive a session or
                    // an owner. Never restore spent credit on an ambiguous reply.
                    self.confirm(&owner, &route)?;
                    self.counts.account(&meter, down, u64::from(n));
                }
            }
            let mut reply = [0; 12];
            reply[..8].copy_from_slice(&sequence.to_be_bytes());
            reply[8..].copy_from_slice(&count.to_be_bytes());
            stream.write_all(&reply)?;
            if count == REJECT && !udp {
                return Ok(());
            }
        }
    }
}

pub struct Pending {
    listener: UnixListener,
    pub tag: String,
}

impl Pending {
    pub fn bind() -> Result<Self> {
        let tag = format!(
            "flow-gate-v3-{:016x}{:016x}",
            flow_protocol::nonce().map_err(|_| UNAVAILABLE)?,
            flow_protocol::nonce().map_err(|_| UNAVAILABLE)?
        );
        let addr = UnixAddr::from_abstract_name(tag.as_bytes()).map_err(|_| UNAVAILABLE)?;
        let listener = UnixListener::bind_addr(&addr).map_err(|_| UNAVAILABLE)?;
        listener.set_nonblocking(true).map_err(|_| UNAVAILABLE)?;
        Ok(Self { listener, tag })
    }

    pub fn start(
        self,
        pid: u32,
        launch: &crate::engine::Launch,
        generation: Arc<AtomicU64>,
        stop: Arc<AtomicU8>,
    ) -> Result<Gate> {
        let (wake, reader) = UnixStream::pair().map_err(|_| UNAVAILABLE)?;
        let ready = Arc::new(AtomicBool::new(false));
        let controller = Arc::new(Controller {
            ready: ready.clone(),
            generation,
            stop,
            policy: launch.policy.compile().map_err(|_| "invalid_policy")?,
            budget: launch.budget.clone(),
            groups: launch.groups.clone(),
            counts: launch.counts.clone(),
        });
        let task = thread::Builder::new()
            .name("flow-gate".into())
            .spawn(move || listen(self.listener, reader, controller, pid))
            .map_err(|_| UNAVAILABLE)?;
        Ok(Gate {
            ready,
            wake,
            task: Some(task),
        })
    }
}

fn listen(listener: UnixListener, reader: UnixStream, controller: Arc<Controller>, pid: u32) {
    let mut clients: Vec<(UnixStream, thread::JoinHandle<()>, u64)> = vec![];
    let mut polls = [listener.as_raw_fd(), reader.as_raw_fd()].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    loop {
        let timeout = if clients.is_empty() { -1 } else { 700 };
        // SAFETY: the two owned fds remain valid throughout the call.
        let n = unsafe { libc::poll(polls.as_mut_ptr(), 2, timeout) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        clients.retain(|(fd, worker, at)| {
            if worker.is_finished() {
                return false;
            }
            if *at != 0 && !controller.current(*at) {
                let _ = fd.shutdown(Shutdown::Both);
            }
            true
        });
        if n == 0 {
            continue;
        }
        if n < 0 || polls[1].revents != 0 || polls[0].revents != libc::POLLIN {
            break;
        }
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(_) => break,
        };
        if flow_protocol::peer_pid(&stream).ok() != Some(pid) {
            continue;
        }
        if clients.len() >= MAX_CLIENTS {
            continue;
        }
        let Ok(guard) = stream.try_clone() else {
            continue;
        };
        let client = controller.clone();
        let at = controller.generation.load(Ordering::Acquire);
        let job = thread::Builder::new()
            .name("flow-admission".into())
            .spawn(move || {
                let _ = client.serve(&mut stream, at);
                let _ = stream.shutdown(Shutdown::Both);
            });
        if let Ok(task) = job {
            clients.push((guard, task, at));
        }
    }
    controller.ready.store(false, Ordering::Release);
    for (stream, _, _) in &clients {
        let _ = stream.shutdown(Shutdown::Both);
    }
    for (_, task, _) in clients {
        let _ = task.join();
    }
}

pub struct Gate {
    ready: Arc<AtomicBool>,
    wake: UnixStream,
    task: Option<thread::JoinHandle<()>>,
}

impl Gate {
    pub fn alive(&self) -> bool {
        self.ready.load(Ordering::Acquire) && self.task.as_ref().is_some_and(|t| !t.is_finished())
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.ready.store(false, Ordering::Release);
        let _ = self.wake.shutdown(Shutdown::Both);
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_bounded_original_tuple_is_accepted() {
        let frame = |text: &str| {
            let mut input = (text.len() as u32).to_be_bytes().to_vec();
            input.extend_from_slice(text.as_bytes());
            header(&mut input.as_slice())
        };
        assert!(frame(r#"{"version":3,"network":"hello"}"#).is_ok());
        assert!(frame(r#"{"version":3,"network":"tcp","source":"192.0.2.1:4123","destination":"198.51.100.1:443"}"#).is_ok());
        assert!(frame(r#"{"version":1,"network":"hello"}"#).is_err());
        assert!(frame(r#"{"version":2,"network":"hello"}"#).is_err());
        assert!(frame(r#"{"version":3,"network":"udp","source":"[2001:db8::1]:1521","destination":"[2001:db8::2]:53"}"#).is_err());
        assert!(frame(r#"{"version":3,"network":"hello","app":"/tmp/test"}"#).is_err());
        assert!(header(&mut &1025u32.to_be_bytes()[..]).is_err());
        let request = |bytes: [u8; 5], udp, expected| {
            let mut data = bytes.to_vec();
            data.extend_from_slice(&1u64.to_be_bytes());
            read_request(&mut &data[..], udp, expected)
        };
        for bytes in [[0, 0, 0, 0, 1], [1, 0, 0, 0, 0], [2, 0, 0, 128, 1]] {
            assert!(request(bytes, false, 1).is_err());
        }
        assert_eq!(
            request([1, 0, 0, 255, 255], true, 1).unwrap(),
            (false, 65535)
        );
        assert!(request([1, 0, 0, 255, 255], true, 2).is_err());
    }

    #[test]
    fn a_delayed_header_cannot_claim_a_new_network_generation() {
        let controller = Controller {
            ready: Arc::new(AtomicBool::new(true)),
            generation: Arc::new(AtomicU64::new(0)),
            stop: Arc::new(AtomicU8::new(0)),
            policy: Policy::default().compile().unwrap(),
            budget: Budget::open(std::path::Path::new(":memory:")).unwrap(),
            groups: identity::Groups::default(),
            counts: Counters::default(),
        };
        for at in [0, 17] {
            controller.generation.store(at, Ordering::Release);
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let generation = controller.generation.load(Ordering::Acquire);
            controller.generation.store(23, Ordering::Release);
            let body = br#"{"version":3,"network":"tcp","source":"192.0.2.1:4123","destination":"198.51.100.1:443"}"#;
            client
                .write_all(&(body.len() as u32).to_be_bytes())
                .unwrap();
            client.write_all(body).unwrap();
            assert_eq!(
                controller
                    .serve(&mut server, generation)
                    .unwrap_err()
                    .kind(),
                invalid().kind()
            );
            controller.generation.store(0, Ordering::Release);
            drop(server);
            assert_eq!(client.read(&mut [0]).unwrap(), 0);
            assert!(controller.counts.snapshot().is_empty());
        }
    }
}
