use crate::Result;
use flow_formats::Profile;
use flow_policy::{Action, Policy};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zbus::{block_on, connection::Builder, Connection};

const SERVICE: &str = "org.flowvpn.Net1";
const OBJECT: &str = "/org/flowvpn/Net1";

pub fn installed() -> bool {
    [
        "/usr/libexec/flow/flow-netd",
        "/run/dbus/system_bus_socket",
        "/dev/net/tun",
        "/usr/sbin/nft",
        "/usr/bin/pkcheck",
    ]
    .iter()
    .all(|p| Path::new(p).exists())
}

pub fn check_plan(p: &Profile, policy: &Policy) -> Result<()> {
    check_policy(policy)?;
    check_transport(p)
}

pub fn check_managed(p: &Profile, policy: &Policy) -> Result<()> {
    check_managed_policy(policy)?;
    check_transport(p)
}

pub fn check_managed_policy(policy: &Policy) -> Result<()> {
    if !policy.supports_managed_tunnel() {
        return Err("managed_unsupported_rule");
    }
    Ok(())
}

fn check_transport(p: &Profile) -> Result<()> {
    // The guard has exactly one numeric transport exception. A hostname could
    // change between authorization and dial, so it is not an acceptable plan.
    let supported = match p.server.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            !matches!(ip.octets()[0], 0 | 127 | 224..=255)
                && !ip.is_link_local()
                && (u32::from(ip) & !3) != 0xac1efe00
        }
        Ok(IpAddr::V6(ip)) => ip.octets()[0] & 0xe0 == 0x20,
        Err(_) => false,
    };
    if !supported || matches!(p.port, 0 | 53 | 853) {
        return Err("tunnel_requires_ip");
    }
    // This first broker handles TCP transports. The tunneled application
    // payload may still contain UDP if carried inside the encrypted stream.
    if !matches!(
        p.kind.as_str(),
        "vless" | "vmess" | "trojan" | "anytls" | "http" | "socks"
    ) {
        return Err("tunnel_unsupported_transport");
    }
    Ok(())
}

pub fn check_policy(policy: &Policy) -> Result<()> {
    // This mode uses a mandatory protected resolver. Do not silently override
    // a user's port-53 policy or change the order of arbitrary rules.
    if policy.fallback != Action::Proxy
        || policy.rules.iter().any(|r| {
            r.action == Action::Direct
                || r.server.is_some()
                || r.app.is_some()
                || r.launch_group.is_some()
                || r.blocks_tunnel_resolver()
                || (r.action == Action::Block
                    && r.domain.is_none()
                    && r.ports.as_deref().is_none_or(covers_dns)
                    && (r.cidr.is_none() || policy.rules.iter().any(|r| r.action == Action::Proxy)))
        })
    {
        return Err("tunnel_unsupported_rule");
    }
    Ok(())
}

fn covers_dns(value: &str) -> bool {
    let mut parts = value
        .split(['-', ':', '–'])
        .map(|s| s.trim().parse::<u16>());
    let Some(Ok(low)) = parts.next() else {
        return true;
    };
    let Ok(high) = parts.next().unwrap_or(Ok(low)) else {
        return true;
    };
    (low..=high).contains(&53)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_only_accepts_a_live_read_endpoint_and_revokes_all_copies() {
        let (reader, writer) = std::io::pipe().unwrap();
        assert!(Guard::new(writer.into()).is_err());
        assert!(Guard::new(reader.into()).is_err());
        assert!(Guard::new(std::fs::File::open("/dev/null").unwrap().into()).is_err());
        let (reader, writer) = std::io::pipe().unwrap();
        let guard = Guard::new(reader.into()).unwrap();
        let second = guard.clone();
        assert!(guard.quiet());
        drop(writer);
        assert!(!guard.quiet() && !second.quiet());
    }

    #[test]
    fn input_never_authorizes_a_guard_even_if_drained_elsewhere() {
        use std::io::{Read, Write};
        let (mut reader, mut writer) = std::io::pipe().unwrap();
        let guard = Guard::new(reader.try_clone().unwrap().into()).unwrap();
        writer.write_all(b"x").unwrap();
        assert!(!guard.quiet());
        reader.read_exact(&mut [0]).unwrap();
        assert!(!guard.quiet());
    }
    #[test]
    fn managed_rules_never_create_a_second_transport_or_skip_service_dns() {
        let profile = flow_formats::parse("socks5://192.0.2.2:443")
            .unwrap()
            .pop()
            .unwrap();
        let policy: Policy = serde_json::from_value(serde_json::json!({"rules":[
            {"action":"block","app":"/opt/app","launch_group":"work","cidr":"198.51.100.0/24"}
        ]}))
        .unwrap();
        assert!(check_plan(&profile, &policy).is_err());
        assert!(check_managed(&profile, &policy).is_ok());
        for rule in [
            serde_json::json!({"action":"direct","app":"/opt/app"}),
            serde_json::json!({"action":"proxy","app":"/opt/app","server":"fixture"}),
            serde_json::json!({"action":"block","ports":"53"}),
            serde_json::json!({"action":"block","app":"/opt/app","cidr":"172.30.254.2/32","ports":"53"}),
            serde_json::json!({"action":"block","launch_group":"work","cidr":"172.30.254.0/30","ports":"53"}),
            serde_json::json!({"action":"block","cidr":"1.1.1.1/32"}),
            serde_json::json!({"action":"block","domain":"cloudflare-dns.com"}),
        ] {
            let policy = serde_json::from_value(serde_json::json!({"rules":[rule]})).unwrap();
            assert_eq!(
                check_managed(&profile, &policy),
                Err("managed_unsupported_rule")
            );
        }
    }
    #[test]
    fn policies_cannot_silently_block_or_bypass_the_protected_resolver() {
        let profile = flow_formats::parse("socks5://192.0.2.2:443")
            .unwrap()
            .pop()
            .unwrap();
        for rule in [
            serde_json::json!({"action":"block","cidr":"172.30.254.2/32"}),
            serde_json::json!({"action":"block","cidr":"172.30.0.0/16","network":"udp","ports":"52-55"}),
            serde_json::json!({"action":"block","cidr":"::ffff:172.30.254.2/128","network":"tcp"}),
            serde_json::json!({"action":"block","cidr":"1.1.1.0/24","ports":"443"}),
            serde_json::json!({"action":"block","domain":"cloudflare-dns.com","network":"tcp"}),
        ] {
            let policy = serde_json::from_value(serde_json::json!({"rules":[rule]})).unwrap();
            assert_eq!(
                check_plan(&profile, &policy),
                Err("tunnel_unsupported_rule")
            );
        }
        let other = serde_json::from_value(
            serde_json::json!({"rules":[{"action":"block","cidr":"198.51.100.0/24"}]}),
        )
        .unwrap();
        assert_eq!(check_plan(&profile, &other), Ok(()));
    }
    #[test]
    fn only_numeric_transports_with_a_routable_address_family() {
        let valid = |host: &str, port: u16| {
            let profile = flow_formats::parse(&format!("socks5://{host}:{port}"))
                .unwrap()
                .pop()
                .unwrap();
            check_plan(&profile, &Policy::default())
        };
        for server in ["192.0.2.2", "[2001:db8:7::2]"] {
            assert!(valid(server, 14443).is_ok());
            for port in [53, 853] {
                assert_eq!(valid(server, port), Err("tunnel_requires_ip"));
            }
        }
        for server in [
            "[::]",
            "[::1]",
            "[fe80::2]",
            "[ff02::1]",
            "[::ffff:192.0.2.2]",
            "[fd42:666c:6f77::1]",
            "127.0.0.1",
            "169.254.12.34",
            "172.30.254.2",
            "239.1.1.2",
            "example.test",
        ] {
            assert_eq!(valid(server, 443), Err("tunnel_requires_ip"), "{server}");
        }
    }
}

// A read-only pipe is live only until the helper's first netfilter event.
// The helper never shares its privileged kernel socket or sends payloads.
#[derive(Clone)]
pub struct Guard(Arc<GuardSignal>);

struct GuardSignal {
    fd: OwnedFd,
    stale: AtomicBool,
}

impl Guard {
    pub fn descriptor(&self) -> libc::c_int {
        self.0.fd.as_raw_fd()
    }

    fn new(fd: OwnedFd) -> Result<Self> {
        // SAFETY: fd stays owned, and fstat initializes stat on success.
        let valid = unsafe {
            let mut stat: libc::stat = std::mem::zeroed();
            libc::fstat(fd.as_raw_fd(), &mut stat) == 0
                && stat.st_mode & libc::S_IFMT == libc::S_IFIFO
                && libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) & libc::O_ACCMODE == libc::O_RDONLY
        };
        let guard = Self(Arc::new(GuardSignal {
            fd,
            stale: AtomicBool::new(false),
        }));
        if valid && guard.quiet() {
            Ok(guard)
        } else {
            Err("network_unconfirmed")
        }
    }

    pub fn quiet(&self) -> bool {
        if self.0.stale.load(Ordering::Acquire) {
            return false;
        }
        let mut fd = libc::pollfd {
            fd: self.descriptor(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the guard owns fd throughout this non-blocking poll.
        // EOF, input, and errors can only invalidate an observation.
        if unsafe { libc::poll(&mut fd, 1, 0) } != 0 {
            self.0.stale.store(true, Ordering::Release);
        }
        !self.0.stale.load(Ordering::Acquire)
    }
}

pub fn capability() -> (Option<String>, Option<u64>, Option<Guard>) {
    if !installed() {
        return (None, None, None);
    }
    let Ok(connection) = Net::open() else {
        return (None, None, None);
    };
    let state = connection.check().ok();
    let session = match state.as_deref() {
        Some("held" | "unknown") => connection.session().ok().filter(|id| *id != 0),
        // As in release(), conflict alone does not confirm absence of a session.
        Some("conflict") => match connection.session() {
            Ok(0) => None,
            Ok(id) => return (Some("unknown".into()), Some(id), None),
            Err(_) => return (None, None, None),
        },
        _ => None,
    };
    if let (Some("held"), Some(id)) = (state.as_deref(), session) {
        return match connection.watch_guard(id) {
            Ok(guard) => (state, session, Some(guard)),
            Err(_) => (Some("unknown".into()), session, None),
        };
    }
    (state, session, None)
}

#[derive(Clone)]
pub struct Net(Connection);

impl Net {
    pub fn open() -> Result<Self> {
        // Do not honor DBUS_SYSTEM_BUS_ADDRESS from an invoking shell.
        let c = block_on(
            Builder::address("unix:path=/run/dbus/system_bus_socket")
                .method_timeout(Duration::from_secs(85))
                .build(),
        )
        .map_err(|_| "system_bus_unavailable")?;
        Ok(Self(c))
    }

    fn interactive<B: serde::Serialize + zbus::DynamicType>(
        &self,
        method: &str,
        body: &B,
    ) -> zbus::Result<zbus::Message> {
        block_on(
            self.0
                .call_method(Some(SERVICE), OBJECT, Some(SERVICE), method, body),
        )
    }

    pub fn check(&self) -> Result<String> {
        self.bounded("Check", &())?
            .body()
            .deserialize()
            .map_err(|_| "helper_unavailable")
    }

    // Interactive polkit requests have their own deadline. Ordinary status
    // checks and transport allocations must not queue behind a prompt for 85s.
    fn bounded<B: serde::Serialize + zbus::DynamicType>(
        &self,
        method: &str,
        body: &B,
    ) -> Result<zbus::Message> {
        block_on(futures_lite::future::or(
            async {
                self.0
                    .call_method(Some(SERVICE), OBJECT, Some(SERVICE), method, body)
                    .await
                    .map_err(|_| "helper_unavailable")
            },
            async {
                async_io::Timer::after(Duration::from_secs(2)).await;
                Err("helper_timeout")
            },
        ))
    }

    pub fn close(self) {
        let _ = block_on(self.0.close());
    }

    pub fn session(&self) -> Result<u64> {
        self.bounded("GetSession", &())?
            .body()
            .deserialize()
            .map_err(|_| "helper_unavailable")
    }

    pub fn acquire(&self, profile: &Profile, id: u64) -> Result<OwnedFd> {
        let fd: zbus::OwnedFd = self
            .interactive(
                // A helper predating WatchGuard must refuse the initial call
                // before changing the machine's network configuration.
                "AcquireWatched",
                &(profile.server.as_str(), profile.port, false, id),
            )
            .map_err(|_| "authorization_or_network_failed")?
            .body()
            .deserialize()
            .map_err(|_| "authorization_or_network_failed")?;
        Ok(fd.into())
    }

    pub fn watch_guard(&self, id: u64) -> Result<Guard> {
        let fd: zbus::OwnedFd = self
            .bounded("WatchGuard", &(id,))
            .map_err(|_| "network_unconfirmed")?
            .body()
            .deserialize()
            .map_err(|_| "network_unconfirmed")?;
        Guard::new(fd.into())
    }

    pub fn transport(
        &self,
        id: u64,
        expected: SocketAddr,
        stopped: impl Fn() -> bool,
    ) -> io::Result<TcpStream> {
        if stopped() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let fd: zbus::OwnedFd = self
            .bounded("OpenTransport", &(id,))
            .map_err(io::Error::other)?
            .body()
            .deserialize()
            .map_err(|_| io::ErrorKind::ConnectionRefused)?;
        let sock = TcpStream::from(OwnedFd::from(fd));
        let mut poll = libc::pollfd {
            fd: sock.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        let limit = Instant::now() + Duration::from_millis(6500);
        loop {
            if stopped() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if Instant::now() >= limit {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // SAFETY: the pollfd and its owned socket stay alive until return.
            match unsafe { libc::poll(&mut poll, 1, 100) } {
                0 => continue,
                n if n < 0 => return Err(io::Error::last_os_error()),
                _ => break,
            }
        }
        if let Some(e) = sock.take_error()? {
            return Err(e);
        }
        if sock.peer_addr()? != expected {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        sock.set_nonblocking(false)?;
        Ok(sock)
    }

    // A competing policy can forbid the next acquisition without keeping
    // this user's session or guard. Distinguish that case from a failed undo.
    pub fn release(&self, id: u64) -> Result<Option<crate::Code>> {
        match self.check()?.as_str() {
            "idle" => return Ok(None),
            "conflict" if self.session()? == 0 => return Ok(Some("network_in_use")),
            _ => (),
        }
        if id == 0 || self.session()? != id {
            return Err("stale_session");
        }
        self.interactive("Release", &(id,))
            .map_err(|_| "release_failed")?
            .body()
            .deserialize::<()>()
            .map_err(|_| "release_failed")?;
        match self.check()?.as_str() {
            "idle" => Ok(None),
            "conflict" if self.session()? == 0 => Ok(Some("network_in_use")),
            _ => Err("release_unconfirmed"),
        }
    }
}
