//! Attribution for a tuple reported by the system TUN. Unlike a loopback
//! proxy there is no accepted socket or control stream to anchor the lookup.
use super::{
    denied, link_matches, parse, parse_stamp, process_owner, Budget, ProcessOwner, Row,
    ESTABLISHED, TABLE_BYTES, UDP_UNCONNECTED,
};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

const SYN_SENT: u8 = 0x02;
const FIN_WAIT1: u8 = 0x04;
const FIN_WAIT2: u8 = 0x05;
const CLOSE_WAIT: u8 = 0x08;

#[derive(Clone, Copy)]
struct Flow {
    source: SocketAddr,
    destination: SocketAddr,
    udp: bool,
}

// Keep the table family and actual UDP binding, not just its inode. A
// disconnect/reconnect may change an existing socket's binding in place.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Binding {
    inode: u64,
    v6: bool,
    local: SocketAddr,
    remote: SocketAddr,
}

fn canonical(addr: SocketAddr) -> io::Result<SocketAddr> {
    if matches!(addr, SocketAddr::V6(v) if v.scope_id() != 0 || v.flowinfo() != 0) {
        return Err(denied());
    }
    let ip = addr.ip().to_canonical();
    if addr.port() == 0
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || matches!(ip, IpAddr::V4(v) if v.is_broadcast() || v.is_link_local())
        || matches!(ip, IpAddr::V6(v) if v.is_unicast_link_local())
    {
        return Err(denied());
    }
    Ok(SocketAddr::new(ip, addr.port()))
}

impl Flow {
    fn new(source: SocketAddr, destination: SocketAddr, udp: bool) -> io::Result<Self> {
        let source = canonical(source)?;
        let destination = canonical(destination)?;
        if source.is_ipv4() != destination.is_ipv4() || source == destination {
            return Err(denied());
        }
        Ok(Self {
            source,
            destination,
            udp,
        })
    }

    fn consider(
        self,
        row: Row,
        v6: bool,
        uid: u32,
        confirming: bool,
        found: &mut Option<Binding>,
    ) -> io::Result<()> {
        if row.local.port() != self.source.port() {
            return Ok(());
        }
        if self.udp {
            // sendto can override a connected destination. Any other binding
            // on this port, even on another address or family, vetoes admission.
            // procfs does not expose IPV6_V6ONLY: never infer a v4 owner from ::.
            let wildcard = row.local.ip().is_unspecified()
                && row.local.is_ipv6() == v6
                && self.source.is_ipv6() == v6;
            let compatible = match row.state {
                ESTABLISHED => row.local == self.source && row.remote == self.destination,
                UDP_UNCONNECTED => {
                    (row.local == self.source || wildcard)
                        && row.remote.ip().is_unspecified()
                        && row.remote.is_ipv6() == v6
                        && row.remote.port() == 0
                }
                _ => false,
            };
            if !compatible {
                return Err(denied());
            }
        } else {
            if row.local != self.source || row.remote != self.destination {
                return Ok(());
            }
            // Permit shutdown(SHUT_WR) only on an already attributed stream.
            let half_closed = matches!(row.state, FIN_WAIT1 | FIN_WAIT2 | CLOSE_WAIT);
            // Before sniffing, the managed engine has not answered the SYN.
            // A pending socket can be pinned but cannot yet authorize data.
            let pending = !confirming && row.state == SYN_SENT;
            if row.state != ESTABLISHED && !(confirming && half_closed) && !pending {
                return Err(denied());
            }
        }
        if row.uid != uid || row.inode == 0 || found.is_some() {
            return Err(denied());
        }
        *found = Some(Binding {
            inode: row.inode,
            v6,
            local: row.local,
            remote: row.remote,
        });
        Ok(())
    }

    fn binding(self, uid: u32, confirming: bool, budget: &mut Budget) -> io::Result<Binding> {
        let tables = if self.udp {
            ["/proc/self/net/udp", "/proc/self/net/udp6"]
        } else {
            ["/proc/self/net/tcp", "/proc/self/net/tcp6"]
        };
        self.lookup(uid, confirming, budget, |v6| {
            File::open(tables[usize::from(v6)])
        })
    }

    fn lookup<R: Read>(
        self,
        uid: u32,
        confirming: bool,
        budget: &mut Budget,
        mut open: impl FnMut(bool) -> io::Result<R>,
    ) -> io::Result<Binding> {
        let mut found = None;
        for v6 in [false, true] {
            budget.step()?;
            let mut reader = BufReader::new(open(v6)?.take(TABLE_BYTES));
            let mut line = String::new();
            reader.read_line(&mut line)?;
            if !line.ends_with('\n') || !line.contains("local_address") || !line.contains("inode") {
                return Err(denied());
            }
            loop {
                budget.step()?;
                line.clear();
                if reader.read_line(&mut line)? == 0 {
                    break;
                }
                if !line.ends_with('\n') {
                    return Err(denied());
                }
                let port = line
                    .split_ascii_whitespace()
                    .nth(1)
                    .and_then(|field| field.rsplit_once(':'))
                    .and_then(|(_, port)| u16::from_str_radix(port, 16).ok())
                    .ok_or_else(denied)?;
                if port == self.source.port() {
                    let row = parse(&line, v6).ok_or_else(denied)?;
                    self.consider(row, v6, uid, confirming, &mut found)?;
                }
            }
            if reader.get_ref().limit() == 0 {
                return Err(denied());
            }
        }
        budget.step()?;
        found.ok_or_else(denied)
    }
}

#[derive(Debug, Eq, PartialEq)]
struct Holder {
    app: ProcessOwner,
    fd: PathBuf,
}

fn check_namespace(namespace: &File, path: &Path) -> io::Result<()> {
    let expected = namespace.metadata()?;
    let current = fs::metadata(path)?;
    if (expected.dev(), expected.ino()) != (current.dev(), current.ino()) {
        return Err(denied());
    }
    Ok(())
}

fn check_daemon(namespace: &File, uid: u32) -> io::Result<()> {
    if flow_protocol::uid() != uid {
        return Err(denied());
    }
    check_namespace(namespace, Path::new("/proc/self/ns/net"))?;
    check_namespace(namespace, Path::new("/proc/thread-self/ns/net"))
}

fn process_path(pid: u32) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}"))
}

impl Holder {
    fn check(&self, namespace: &File, uid: u32, inode: u64, stat: &File) -> io::Result<()> {
        let process = process_path(self.app.pid);
        check_namespace(namespace, &process.join("ns/net"))?;
        let meta = fs::metadata(&self.fd)?;
        if !meta.file_type().is_socket()
            || meta.ino() != inode
            || fs::metadata(&process)?.uid() != uid
            || process_owner(&process)? != self.app
            || !link_matches(&self.fd, Path::new(&format!("socket:[{inode}]")))?
        {
            return Err(denied());
        }
        // A stat handle opened at attribution cannot follow PID reuse, even
        // if the replacement started in the same clock tick.
        let mut buf = [0; 1024];
        let n = stat.read_at(&mut buf, 0)?;
        if n == buf.len()
            || !buf[..n].ends_with(b"\n")
            || parse_stamp(&buf[..n])? != (self.app.session, self.app.started)
        {
            return Err(denied());
        }
        Ok(())
    }
}

fn holder(inode: u64, uid: u32, namespace: &File, budget: &mut Budget) -> io::Result<Holder> {
    let socket = PathBuf::from(format!("socket:[{inode}]"));
    let mut found = None;
    for entry in fs::read_dir("/proc")? {
        budget.step()?;
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let process = entry.path();
        let descriptors = match fs::metadata(&process).and_then(|m| {
            if m.uid() == uid {
                fs::read_dir(process.join("fd")).map(Some)
            } else {
                Ok(None)
            }
        }) {
            Ok(Some(fds)) => fds,
            Ok(None) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !process.try_exists()? => continue,
            Err(e) => return Err(e),
        };
        for fd in descriptors {
            budget.step()?;
            let fd = fd?.path();
            if link_matches(&fd, &socket)? {
                // Even dup() leaves no way to tell which descriptor originated
                // the packet. Refuse shared ownership, including across netns.
                if found.is_some() {
                    return Err(denied());
                }
                check_namespace(namespace, &process.join("ns/net"))?;
                found = Some(Holder {
                    app: process_owner(&process)?,
                    fd,
                });
            }
        }
    }
    budget.step()?;
    found.ok_or_else(denied)
}

pub struct TunnelOwner {
    pub app: ProcessOwner,
    flow: Flow,
    binding: Binding,
    holder: Holder,
    uid: u32,
    namespace: File,
    stat: File,
}

/// Attribute the original outbound tuple, before any address translation.
/// procfs describes current ownership, not the sender at packet creation.
pub fn tunnel_owner(
    source: SocketAddr,
    destination: SocketAddr,
    udp: bool,
) -> io::Result<TunnelOwner> {
    let flow = Flow::new(source, destination, udp)?;
    let mut budget = Budget::new();
    let uid = flow_protocol::uid();
    let namespace = File::open("/proc/self/ns/net")?;
    check_daemon(&namespace, uid)?;
    let binding = flow.binding(uid, false, &mut budget)?;
    let holder = holder(binding.inode, uid, &namespace, &mut budget)?;
    let stat = File::open(process_path(holder.app.pid).join("stat"))?;
    let owner = TunnelOwner {
        app: holder.app.clone(),
        flow,
        binding,
        holder,
        uid,
        namespace,
        stat,
    };
    owner.finish(&mut budget, false)?;
    Ok(owner)
}

impl TunnelOwner {
    /// Call on each admission and again after any pause, before forwarding.
    /// Never replace a failed proof with a fresh owner for the same flow.
    pub fn confirm(&self) -> io::Result<()> {
        let mut budget = Budget::new();
        check_daemon(&self.namespace, self.uid)?;
        self.holder
            .check(&self.namespace, self.uid, self.binding.inode, &self.stat)?;
        if self.app != self.holder.app
            || self.flow.binding(self.uid, true, &mut budget)? != self.binding
            || holder(self.binding.inode, self.uid, &self.namespace, &mut budget)? != self.holder
        {
            return Err(denied());
        }
        self.finish(&mut budget, true)
    }

    fn finish(&self, budget: &mut Budget, confirming: bool) -> io::Result<()> {
        let check = || {
            self.holder
                .check(&self.namespace, self.uid, self.binding.inode, &self.stat)
        };
        check()?;
        if self.flow.binding(self.uid, confirming, budget)? != self.binding {
            return Err(denied());
        }
        check()?;
        check_daemon(&self.namespace, self.uid)?;
        budget.step()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: &str = "192.0.2.10:49153";
    const TO4: &str = "198.51.100.8:443";
    const V6: &str = "[2001:db8::10]:49153";
    const TO6: &str = "[2001:db8:1::8]:443";
    const MAPPED: &str = "[::ffff:192.0.2.10]:49153";
    const TO_MAPPED: &str = "[::ffff:198.51.100.8]:443";
    const HEADER: &str = "  sl  local_address rem_address st tx_queue rx_queue uid inode\n";

    fn flow(src: &str, dst: &str, udp: bool) -> Flow {
        Flow::new(src.parse().unwrap(), dst.parse().unwrap(), udp).unwrap()
    }

    // Generate the native-endian 32-bit words printed by Linux on each ISA.
    fn field(addr: &str) -> String {
        let addr: SocketAddr = addr.parse().unwrap();
        let octets = match addr.ip() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        let mut out = String::new();
        for word in octets.chunks_exact(4) {
            let value = u32::from_ne_bytes(word.try_into().unwrap());
            out.push_str(&format!("{value:08X}"));
        }
        format!("{out}:{:04X}", addr.port())
    }

    fn row(src: &str, dst: &str, state: u8, uid: u32, inode: u64) -> String {
        format!(
            "  5: {} {} {state:02X} 00000000:00000000 00:00000000 00000000 {uid} 0 {inode} 2\n",
            field(src),
            field(dst)
        )
    }

    fn lookup(flow: Flow, v4: &str, v6: &str, confirming: bool) -> io::Result<Binding> {
        flow.lookup(1000, confirming, &mut Budget::new(), |ipv6| {
            Ok(io::Cursor::new(format!(
                "{HEADER}{}",
                if ipv6 { v6 } else { v4 }
            )))
        })
    }

    #[test]
    fn connected_tuples_require_exact_addresses_ports_uid_and_one_live_inode() {
        for udp in [false, true] {
            let f = flow(V4, TO4, udp);
            let v4 = row(V4, TO4, ESTABLISHED, 1000, 42);
            let mapped = row(MAPPED, TO_MAPPED, ESTABLISHED, 1000, 42);
            let v6 = row(V6, TO6, ESTABLISHED, 1000, 43);
            let native = lookup(f, &v4, "", false).unwrap();
            assert_eq!(native.inode, 42);
            assert_ne!(native, lookup(f, "", &mapped, false).unwrap());
            assert_eq!(
                lookup(flow(MAPPED, TO_MAPPED, udp), &v4, "", false).unwrap(),
                native
            );
            assert_eq!(
                lookup(flow(V6, TO6, udp), "", &v6, false).unwrap().inode,
                43
            );
            assert!(lookup(f, &v4, &mapped, false).is_err());
            assert!(lookup(f, "", &v6, false).is_err());
            assert!(lookup(flow(V6, TO6, udp), "", &mapped, false).is_err());
            for bad in [
                row(TO4, V4, ESTABLISHED, 1000, 42),
                row("192.0.2.11:49153", TO4, ESTABLISHED, 1000, 42),
                row("192.0.2.10:49152", TO4, ESTABLISHED, 1000, 42),
                row(V4, "198.51.100.9:443", ESTABLISHED, 1000, 42),
                row(V4, "198.51.100.8:80", ESTABLISHED, 1000, 42),
                row(V4, TO4, ESTABLISHED, 1001, 42),
                row(V4, TO4, ESTABLISHED, 1000, 0),
                format!("{v4}{v4}"),
                v4.trim_end().to_owned(),
                " 5: 0011:C001 malformed\n".into(),
            ] {
                assert!(lookup(f, &bad, "", true).is_err(), "{bad}");
            }
        }
    }

    #[test]
    fn only_a_confirmed_tcp_flow_can_be_half_closed() {
        let tcp = flow(V4, TO4, false);
        let open = row(V4, TO4, ESTABLISHED, 1000, 91);
        let original = lookup(tcp, &open, "", false).unwrap();
        let pending = row(V4, TO4, SYN_SENT, 1000, 91);
        assert_eq!(lookup(tcp, &pending, "", false).unwrap(), original);
        assert!(lookup(tcp, &pending, "", true).is_err());
        for state in [FIN_WAIT1, FIN_WAIT2, CLOSE_WAIT] {
            let half = row(V4, TO4, state, 1000, 91);
            assert!(lookup(tcp, &half, "", false).is_err());
            assert_eq!(lookup(tcp, &half, "", true).unwrap(), original);
            assert!(lookup(flow(V4, TO4, true), &half, "", true).is_err());
        }
        for state in [2, 3, 6, 7, 9, 10, 11] {
            assert!(lookup(tcp, &row(V4, TO4, state, 1000, 91), "", true).is_err());
        }
        let replacement = row(V4, TO4, ESTABLISHED, 1000, 92);
        assert_ne!(lookup(tcp, &replacement, "", true).unwrap(), original);
        assert!(lookup(tcp, "", "", true).is_err());
    }

    #[test]
    fn udp_wildcard_requires_native_family_and_exclusive_port() {
        let udp = flow(V4, TO4, true);
        let any4 = row("0.0.0.0:49153", "0.0.0.0:0", UDP_UNCONNECTED, 1000, 7);
        let any6 = row("[::]:49153", "[::]:0", UDP_UNCONNECTED, 1000, 8);
        let original = lookup(udp, &any4, "", false).unwrap();
        assert_eq!(original.inode, 7);
        assert_eq!(
            lookup(flow(V6, TO6, true), "", &any6, false).unwrap().inode,
            8
        );
        assert!(lookup(udp, "", &any6, false).is_err());
        assert!(lookup(flow(V6, TO6, true), &any4, "", false).is_err());
        assert!(lookup(udp, &any4, &any6, true).is_err());
        let mapped = row(MAPPED, "[::]:0", UDP_UNCONNECTED, 1000, 9);
        assert_eq!(lookup(udp, "", &mapped, false).unwrap().inode, 9);
        assert!(lookup(udp, &any4, &mapped, true).is_err());
        for competing in [
            row(V4, "0.0.0.0:0", UDP_UNCONNECTED, 1000, 8),
            row("192.0.2.11:49153", "0.0.0.0:0", UDP_UNCONNECTED, 1001, 9),
            row(V4, "198.51.100.8:53", ESTABLISHED, 1000, 10),
            row(V4, TO4, ESTABLISHED, 1000, 11),
        ] {
            assert!(lookup(udp, &format!("{any4}{competing}"), "", true).is_err());
            assert!(lookup(udp, &format!("{competing}{any4}"), "", true).is_err());
        }
        let connected = row(V4, TO4, ESTABLISHED, 1000, 7);
        assert_ne!(lookup(udp, &connected, "", true).unwrap(), original);
        let bad = row("0.0.0.0:49153", TO4, UDP_UNCONNECTED, 1000, 7);
        assert!(lookup(udp, &bad, "", false).is_err());
    }

    #[test]
    fn invalid_tuples_and_incomplete_dumps_fail_closed() {
        for src in [
            "0.0.0.0:1",
            "127.0.0.1:1",
            "[::ffff:127.0.0.1]:1",
            "192.0.2.1:0",
            V6,
            TO4,
        ] {
            assert!(Flow::new(src.parse().unwrap(), TO4.parse().unwrap(), true).is_err());
        }
        let f = flow(V4, TO4, false);
        let v4 = format!("{HEADER}{}", row(V4, TO4, ESTABLISHED, 1000, 42));
        let mut budget = Budget::new();
        assert!(f
            .lookup(1000, false, &mut budget, |v6| {
                if v6 {
                    Err(denied())
                } else {
                    Ok(v4.as_bytes())
                }
            })
            .is_err());
        budget.entries = 1;
        assert_eq!(
            f.lookup(1000, false, &mut budget, |_| Ok(v4.as_bytes()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn original_holder_includes_descriptor_pid_stamp_session_and_executable() {
        let make = || Holder {
            fd: "/proc/12/fd/6".into(),
            app: ProcessOwner {
                pid: 12,
                session: 11,
                started: 100,
                path: "/app".into(),
                device: 1,
                inode: 20,
            },
        };
        let original = make();
        for field in 0..7 {
            let mut other = make();
            match field {
                0 => other.fd = "/proc/12/fd/7".into(),
                1 => other.app.pid += 1,
                2 => other.app.started += 1,
                3 => other.app.session += 1,
                4 => other.app.path.push('2'),
                5 => other.app.device += 1,
                _ => other.app.inode += 1,
            }
            assert_ne!(other, original);
        }
    }
}
