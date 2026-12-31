//! Linux TCP and UDP ownership. Only the optional executable lookup enumerates PIDs.
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::time::{Duration, Instant};

mod association;
pub use association::UdpLookups;
mod tunnel;
pub use tunnel::{tunnel_owner, TunnelOwner};

const ESTABLISHED: u8 = 0x01;
const LISTEN: u8 = 0x0a;
const UDP_UNCONNECTED: u8 = 0x07;
const TABLE_BYTES: u64 = 8 * 1024 * 1024;

#[track_caller]
fn denied() -> io::Error {
    #[cfg(test)]
    let detail = format!(
        "unverified socket owner at {}",
        std::panic::Location::caller()
    );
    #[cfg(not(test))]
    let detail = "unverified socket owner";
    io::Error::new(io::ErrorKind::PermissionDenied, detail)
}

struct Budget {
    deadline: Instant,
    entries: usize,
}

impl Budget {
    fn new() -> Self {
        Self {
            deadline: Instant::now() + Duration::from_millis(250),
            entries: 65_536,
        }
    }

    fn step(&mut self) -> io::Result<()> {
        if self.entries == 0 || Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.entries -= 1;
        Ok(())
    }
}

// procfs prints each 32-bit address word in host byte order, even for IPv6.
fn endpoint(field: &str, v6: bool) -> Option<SocketAddr> {
    let (address, port) = field.split_once(':')?;
    let width = if v6 { 32 } else { 8 };
    if address.len() != width || !address.is_ascii() || port.len() != 4 {
        return None;
    }
    let port = u16::from_str_radix(port, 16).ok()?;
    let mut bytes = [0; 16];
    for offset in (0..width).step_by(8) {
        let word = u32::from_str_radix(&address[offset..offset + 8], 16).ok()?;
        bytes[offset / 2..offset / 2 + 4].copy_from_slice(&word.to_ne_bytes());
    }
    if !v6 {
        return Some(SocketAddr::from((
            [bytes[0], bytes[1], bytes[2], bytes[3]],
            port,
        )));
    }
    let ip = Ipv6Addr::from(bytes);
    Some(match ip.to_ipv4_mapped() {
        Some(v4) => SocketAddr::from((v4, port)),
        None => SocketAddr::from((ip, port)),
    })
}

struct Row {
    local: SocketAddr,
    remote: SocketAddr,
    state: u8,
    uid: u32,
    inode: u64,
}

fn parse(line: &str, v6: bool) -> Option<Row> {
    let mut fields = line.split_ascii_whitespace();
    fields.next()?.strip_suffix(':')?.parse::<u32>().ok()?;
    Some(Row {
        local: endpoint(fields.next()?, v6)?,
        remote: endpoint(fields.next()?, v6)?,
        state: u8::from_str_radix(fields.next()?, 16).ok()?,
        // Skip tx:rx, timer:expiry and retransmits.
        uid: fields.nth(3)?.parse().ok()?,
        inode: fields.nth(1)?.parse().ok()?,
    })
}

#[derive(Clone, Copy)]
enum Target {
    Client {
        peer: SocketAddr,
        server: SocketAddr,
    },
    Listener(SocketAddr),
    Datagram {
        peer: SocketAddr,
        local: SocketAddr,
    },
}

impl Target {
    fn consider(self, row: Row, uid: u32, found: &mut Option<u64>) -> io::Result<()> {
        match self {
            Self::Client { peer, server } => {
                if row.local != peer || row.remote != server {
                    return Ok(());
                }
                if row.state != ESTABLISHED {
                    return Err(denied());
                }
            }
            Self::Listener(addr) => {
                if row.state != LISTEN || row.local.port() != addr.port() {
                    return Ok(());
                }
                // tcp6 does not tell us whether a wildcard accepts IPv4.
                if row.local.ip().is_unspecified() {
                    return Err(denied());
                }
                if row.local != addr {
                    return Ok(());
                }
                if !row.remote.ip().is_unspecified() || row.remote.port() != 0 {
                    return Err(denied());
                }
            }
            Self::Datagram { peer, local } => {
                if row.local.port() != peer.port() {
                    return Ok(());
                }
                // sendto can override a connected UDP destination. A conflicting
                // binding on the source port must not make another row look unique.
                let source = row.local == peer || row.local.ip().is_unspecified();
                let destination = match row.state {
                    ESTABLISHED => row.remote == local,
                    UDP_UNCONNECTED => row.remote.ip().is_unspecified() && row.remote.port() == 0,
                    _ => false,
                };
                if !source || !destination || row.inode == 0 {
                    return Err(denied());
                }
            }
        }
        // A queued connection may have neither a socket inode nor its final UID
        // until accept(). Keep the zero as a match for duplicate detection only.
        if row.inode != 0 && row.uid != uid {
            return Err(denied());
        }
        if let Some(previous) = *found {
            // seq_file can repeat a row when other sockets open or close
            // between reads. Never accept that dump. Retry from scratch
            // only when the two records describe the very same inode.
            if previous == row.inode {
                return Err(io::ErrorKind::Interrupted.into());
            }
            return Err(denied());
        }
        *found = Some(row.inode);
        Ok(())
    }

    fn inode(self, uid: u32) -> io::Result<u64> {
        self.complete_lookup(uid, &mut Budget::new())?
            .ok_or_else(denied)
    }

    fn complete_lookup(self, uid: u32, budget: &mut Budget) -> io::Result<Option<u64>> {
        // A seq_file dump can repeat a row when unrelated TCP streams
        // change. Restart the entire lookup within the *same* time budget.
        loop {
            match self.lookup(uid, budget) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => return result,
            }
        }
    }

    fn lookup(self, uid: u32, budget: &mut Budget) -> io::Result<Option<u64>> {
        budget.step()?;
        let mut found = None;
        let tables = match self {
            Self::Datagram { .. } => [("/proc/net/udp", false), ("/proc/net/udp6", true)],
            _ => [("/proc/net/tcp", false), ("/proc/net/tcp6", true)],
        };
        for (file, v6) in tables {
            let mut reader = BufReader::new(File::open(file)?.take(TABLE_BYTES));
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
                // UDP attribution runs per datagram. Decode full addresses and
                // ownership only for the source port, without caching an old owner.
                if let Self::Datagram { peer, .. } = self {
                    let port = line
                        .split_ascii_whitespace()
                        .nth(1)
                        .and_then(|field| field.rsplit_once(':'))
                        .and_then(|(_, port)| u16::from_str_radix(port, 16).ok())
                        .ok_or_else(denied)?;
                    if port != peer.port() {
                        continue;
                    }
                }
                self.consider(parse(&line, v6).ok_or_else(denied)?, uid, &mut found)?;
            }
            if reader.get_ref().limit() == 0 {
                return Err(denied());
            }
        }
        budget.step()?;
        Ok(found.filter(|&inode| inode != 0))
    }
}

// A descriptor can disappear between readdir and readlink.
fn link_matches(path: &Path, socket: &Path) -> io::Result<bool> {
    match fs::read_link(path) {
        Ok(link) => Ok(link == socket),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn holds(process: &Path, uid: u32, socket: &Path, budget: &mut Budget) -> io::Result<bool> {
    if fs::metadata(process)?.uid() != uid {
        return Ok(false);
    }
    for entry in fs::read_dir(process.join("fd"))? {
        budget.step()?;
        if link_matches(&entry?.path(), socket)? {
            return Ok(fs::metadata(process)?.uid() == uid);
        }
    }
    Ok(false)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessOwner {
    pub path: String,
    pid: u32,
    session: u32,
    started: u64,
    device: u64,
    inode: u64,
}

fn process_owner(process: &Path) -> io::Result<ProcessOwner> {
    let exe = process.join("exe");
    let meta = fs::metadata(&exe)?;
    let path = fs::read_link(&exe)?;
    let name = path.to_str().ok_or_else(denied)?;
    if !path.is_absolute()
        || name.ends_with(" (deleted)")
        || !meta.is_file()
        || name.len() > 4095
        || name.trim() != name
        || name.chars().any(char::is_control)
    {
        return Err(denied());
    }
    let (session, started) = process_stamp(process)?;
    let pid = process
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|v| v.parse().ok())
        .ok_or_else(denied)?;
    Ok(ProcessOwner {
        path: name.to_owned(),
        pid,
        session,
        started,
        device: meta.dev(),
        inode: meta.ino(),
    })
}

fn process_stamp(process: &Path) -> io::Result<(u32, u64)> {
    parse_stamp(&fs::read(process.join("stat"))?)
}

fn stat_fields(stat: &[u8]) -> io::Result<&str> {
    // comm can contain spaces, parentheses and arbitrary non-UTF8 bytes.
    // The part following its last ')' starts with field 3. starttime is 22.
    stat.iter()
        .rposition(|&b| b == b')')
        .and_then(|offset| std::str::from_utf8(&stat[offset + 1..]).ok())
        .ok_or_else(denied)
}

fn exited_without_threads(stat: &[u8]) -> bool {
    // A zombie leader may still have live workers sharing the socket.
    // Field 20 counts the entire thread group, including the leader.
    let Ok(fields) = stat_fields(stat) else {
        return false;
    };
    let mut fields = fields.split_ascii_whitespace();
    stat.ends_with(b"\n")
        && fields.next() == Some("Z")
        && fields.nth(16) == Some("1")
        && fields
            .nth(1)
            .is_some_and(|start| start.parse::<u64>().is_ok())
}

// Linux may close /proc/PID/fd to readers before it publishes Z. A process
// can also be reaped between those observations. Never treat EACCES itself
// as evidence of exit, or allow an unreadable live process to be skipped.
// A procfs lookup can also return ESRCH or ENOENT before reaping finishes.
fn departed(process: &Path, error: &io::Error, budget: &mut Budget) -> bool {
    if !matches!(
        error.raw_os_error(),
        Some(libc::EACCES | libc::ESRCH | libc::ENOENT)
    ) {
        return false;
    }
    let stat = process.join("stat");
    confirm_exit(|| fs::read(&stat), || pid_gone(process), budget)
}

fn pid_gone(process: &Path) -> bool {
    let Some(pid) = process
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|&p| p > 0)
    else {
        return false;
    };
    if !matches!(process.try_exists(), Ok(false)) {
        return false;
    }
    // SAFETY: for a positive PID signal zero only checks existence and
    // permissions. EPERM or a visible PID is never an exit.
    unsafe {
        libc::kill(pid, 0) == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }
}

fn confirm_exit(
    mut read_stat: impl FnMut() -> io::Result<Vec<u8>>,
    gone: impl Fn() -> bool,
    budget: &mut Budget,
) -> bool {
    for micros in [0, 100, 400, 1000, 2000, 4000] {
        if budget.step().is_err() {
            return false;
        }
        if micros != 0 {
            let delay = Duration::from_micros(micros);
            if budget.deadline.saturating_duration_since(Instant::now()) <= delay {
                return false;
            }
            std::thread::sleep(delay);
        }
        if Instant::now() >= budget.deadline {
            return false;
        }
        match read_stat() {
            Ok(s) if exited_without_threads(&s) => return true,
            Ok(s) if parse_stamp(&s).is_ok() => continue,
            // During reaping procfs can still return X or a final Z with
            // zero threads. Neither snapshot alone proves disappearance.
            Ok(s) if reaping(&s) => continue,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {
                if gone() {
                    return true;
                }
            }
            _ => return false,
        }
    }
    false
}

fn reaping(stat: &[u8]) -> bool {
    let Ok(fields) = stat_fields(stat) else {
        return false;
    };
    let mut fields = fields.split_ascii_whitespace();
    stat.ends_with(b"\n")
        && matches!(fields.next(), Some("X" | "x" | "Z"))
        && matches!(fields.nth(16), Some("0" | "1"))
        && fields
            .nth(1)
            .is_some_and(|start| start.parse::<u64>().is_ok())
}

fn parse_stamp(stat: &[u8]) -> io::Result<(u32, u64)> {
    let fields = stat_fields(stat)?;
    if matches!(
        fields.split_ascii_whitespace().next(),
        None | Some("Z" | "X" | "x")
    ) {
        return Err(denied());
    }
    let session = fields
        .split_ascii_whitespace()
        .nth(3)
        .and_then(|v| v.parse().ok())
        .ok_or_else(denied)?;
    let started = fields
        .split_ascii_whitespace()
        .nth(19)
        .and_then(|v| v.parse().ok())
        .ok_or_else(denied)?;
    Ok((session, started))
}

type SessionLeaders = std::collections::BTreeMap<u32, (ProcessOwner, String)>;

#[derive(Default, Clone)]
pub struct Groups(std::sync::Arc<std::sync::Mutex<SessionLeaders>>);

fn leader(pid: u32) -> io::Result<ProcessOwner> {
    let process = std::path::PathBuf::from(format!("/proc/{pid}"));
    if pid <= 1 || fs::metadata(&process)?.uid() != flow_protocol::uid() {
        return Err(denied());
    }
    let info = process_owner(&process)?;
    if info.session != pid {
        return Err(denied());
    }
    Ok(info)
}

fn supervised(pid: u32) -> io::Result<bool> {
    let address = flow_protocol::launch_marker(pid)?;
    match UnixDatagram::unbound()?.connect_addr(&address) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(false),
        Err(e) => Err(e),
    }
}

impl Groups {
    // The PID comes from SO_PEERCRED, never from a message or the environment.
    // The CLI stays as session leader, so exec and PID reuse invalidate it.
    pub fn register(&self, pid: u32, name: String) -> crate::Result<()> {
        if !flow_policy::valid_launch_group(&name) {
            return Err("invalid_launch_group");
        }
        let owner = leader(pid).map_err(|_| "invalid_group_owner")?;
        if !matches!(supervised(pid), Ok(true)) {
            return Err("invalid_group_owner");
        }
        let mut map = self.0.lock().map_err(|_| "invalid_group_owner")?;
        // A dead leader no longer authorizes any descendant. resolve() keeps
        // returning unknown for orphaned sessions even after this collection.
        if map.len() >= 32 || map.contains_key(&pid) {
            map.retain(|pid, (old, _)| {
                let path = format!("/proc/{pid}");
                match process_stamp(Path::new(&path)) {
                    Ok((sid, start)) => sid == *pid && start == old.started,
                    Err(e) => e.kind() != io::ErrorKind::NotFound,
                }
            });
        }
        if map.contains_key(&pid) || map.len() >= 256 {
            return Err("group_registration_unavailable");
        }
        map.insert(pid, (owner, name));
        Ok(())
    }

    pub fn resolve(&self, owner: &ProcessOwner) -> Option<String> {
        let pid = owner.session;
        if pid == 0 {
            return None;
        }
        let entry = self.0.lock().ok()?.get(&pid).cloned();
        match entry {
            None => {
                // A missing leader (including a zombie) or a supervised
                // session from a previous daemon is not an ordinary launch.
                let path = format!("/proc/{pid}");
                let (sid, start) = process_stamp(Path::new(&path)).ok()?;
                (sid == pid && start <= owner.started && !supervised(pid).ok()?).then(String::new)
            }
            Some((expected, label)) => (leader(pid).ok()? == expected
                && expected.started <= owner.started
                && supervised(pid).ok()?)
            .then_some(label),
        }
    }
}

fn executable(inode: u64, uid: u32) -> io::Result<Option<ProcessOwner>> {
    let socket = format!("socket:[{inode}]");
    let mut budget = Budget::new();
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
        match holds(&process, uid, socket.as_ref(), &mut budget) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) if departed(&process, &e, &mut budget) => continue,
            Err(e) => return Err(e),
        }
        // Even two instances of the same executable may have different
        // credentials and lifetimes. Do not assign a shared descriptor.
        if found.is_some() {
            return Ok(None);
        }
        let owner = process_owner(&process)?;
        if !holds(&process, uid, socket.as_ref(), &mut budget)? || process_owner(&process)? != owner
        {
            return Ok(None);
        }
        found = Some(owner);
    }
    budget.step()?;
    Ok(found)
}

pub struct TcpOwner {
    inode: u64,
    pub app: Option<ProcessOwner>,
}

/// Advisory accounting only. Never use this cheaper single-owner check to
/// grant a route or a per-application budget. Those require confirm().
pub struct Observation<'a> {
    owner: &'a ProcessOwner,
    fd: std::path::PathBuf,
    stat: File,
    exe: std::path::PathBuf,
    socket: std::path::PathBuf,
}

impl Observation<'_> {
    pub fn current(&self) -> bool {
        // Keep a handle to the original process, never cache its contents.
        // Both copy directions can read the fresh stamp at offset zero
        // without sharing a cursor or following a recycled PID.
        let mut bytes = [0; 1024];
        link_matches(&self.fd, &self.socket).unwrap_or(false)
            && fs::metadata(&self.exe)
                .is_ok_and(|m| m.ino() == self.owner.inode && m.dev() == self.owner.device)
            && fs::read_link(&self.exe).is_ok_and(|p| p == Path::new(&self.owner.path))
            && self.stat.read_at(&mut bytes, 0).is_ok_and(|n| {
                n < bytes.len()
                    && bytes[..n].ends_with(b"\n")
                    && parse_stamp(&bytes[..n])
                        .is_ok_and(|s| s == (self.owner.session, self.owner.started))
            })
    }
}

impl TcpOwner {
    pub fn observation(&self) -> Option<Observation<'_>> {
        let owner = self.app.as_ref()?;
        let process = std::path::PathBuf::from(format!("/proc/{}", owner.pid));
        let socket = std::path::PathBuf::from(format!("socket:[{}]", self.inode));
        let mut budget = Budget::new();
        for entry in fs::read_dir(process.join("fd")).ok()? {
            budget.step().ok()?;
            let fd = entry.ok()?.path();
            if link_matches(&fd, &socket).ok()? {
                return Some(Observation {
                    owner,
                    fd,
                    exe: process.join("exe"),
                    stat: File::open(process.join("stat")).ok()?,
                    socket,
                });
            }
        }
        None
    }

    /// Also detects an exec, a shared descriptor, or handoff to a different
    /// PID running the same program. Keep half-closed sockets usable: the
    /// original client still owns the inode after shutdown(SHUT_WR).
    pub fn confirm(&self) -> io::Result<()> {
        let expected = self.app.as_ref().ok_or_else(denied)?;
        if executable(self.inode, flow_protocol::uid())?.as_ref() != Some(expected) {
            return Err(denied());
        }
        Ok(())
    }
}

pub fn identify(stream: &TcpStream, need_path: bool) -> io::Result<TcpOwner> {
    let server = stream.local_addr()?;
    let peer = stream.peer_addr()?;
    if server.ip() != Ipv4Addr::LOCALHOST || !peer.is_ipv4() || !peer.ip().is_loopback() {
        return Err(denied());
    }
    let target = Target::Client { peer, server };
    let uid = flow_protocol::uid();
    let mut check = PeerCheck {
        target,
        uid,
        awaiting_accept: false,
        use_diag: peer.ip() == Ipv4Addr::LOCALHOST,
        observed: None,
    };
    let mut budget = Budget::new();
    let mut lookup = || loop {
        match check.lookup(&mut budget) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue
            }
            result => break result?.ok_or_else(denied),
        }
    };
    let id = lookup()?;
    let inode = id.inode;
    if !need_path {
        return Ok(TcpOwner { inode, app: None });
    }
    // Unavailable process metadata loses attribution, never the socket UID check.
    let path = executable(inode, uid).unwrap_or(None);
    if lookup()? != id {
        return Err(denied());
    }
    Ok(TcpOwner { inode, app: path })
}

/// Attribute a received datagram to the current source binding. The caller must
/// also tie the inode to the TCP association; procfs is not a packet timestamp.
pub fn udp_sender(
    peer: SocketAddr,
    local: SocketAddr,
    need_path: bool,
) -> io::Result<(u64, Option<ProcessOwner>)> {
    let peer = loopback(peer)?;
    let local = loopback(local)?;
    if peer.port() == 0 || local.port() == 0 || peer == local {
        return Err(denied());
    }
    let target = Target::Datagram { peer, local };
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let inode = target.inode(uid)?;
    if !need_path {
        return Ok((inode, None));
    }
    let path = executable(inode, uid).unwrap_or(None);
    if target.inode(uid)? != inode {
        return Err(denied());
    }
    Ok((inode, path))
}

pub fn verify_listener(port: u16, pid: u32) -> io::Result<()> {
    if port == 0 || pid == 0 {
        return Err(denied());
    }
    let target = Target::Listener(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into());
    // SAFETY: geteuid takes no arguments and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let inode = target.inode(uid)?;
    let process = format!("/proc/{pid}");
    let socket = format!("socket:[{inode}]");
    if !holds(process.as_ref(), uid, socket.as_ref(), &mut Budget::new())?
        || target.inode(uid)? != inode
    {
        return Err(denied());
    }
    Ok(())
}

fn loopback(addr: SocketAddr) -> io::Result<SocketAddr> {
    let ip = match addr {
        SocketAddr::V4(v4) => *v4.ip(),
        SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().ok_or_else(denied)?,
    };
    if ip != Ipv4Addr::LOCALHOST {
        return Err(denied());
    }
    Ok(SocketAddr::from((ip, addr.port())))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PeerId {
    inode: u64,
    cookie: Option<[u8; 8]>,
}

#[cfg(target_os = "linux")]
mod diag {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const BY_FAMILY: u16 = 20; // SOCK_DIAG_BY_FAMILY
    const SEQ: u32 = 1; // One request per private, unsubscribed netlink socket.

    // linux/inet_diag.h: nlmsghdr (16), inet_diag_req_v2 (56).
    // Only the addresses and ports use network byte order.
    fn request(peer: u16, local: u16, cookie: Option<[u8; 8]>) -> [u8; 72] {
        let mut buf = [0; 72];
        buf[..4].copy_from_slice(&72u32.to_ne_bytes());
        buf[4..6].copy_from_slice(&BY_FAMILY.to_ne_bytes());
        buf[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
        buf[8..12].copy_from_slice(&SEQ.to_ne_bytes());
        buf[16] = libc::AF_INET as u8;
        buf[17] = libc::IPPROTO_TCP as u8;
        buf[20..24].copy_from_slice(&(1u32 << ESTABLISHED).to_ne_bytes());
        buf[24..26].copy_from_slice(&peer.to_be_bytes());
        buf[26..28].copy_from_slice(&local.to_be_bytes());
        buf[28..32].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
        buf[44..48].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
        buf[64..72].copy_from_slice(&cookie.unwrap_or([0xff; 8]));
        buf
    }

    fn exchange(request: &[u8], reply: &mut [u8]) -> io::Result<usize> {
        // SAFETY: socket returns a new descriptor, transferred once to OwnedFd.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_SOCK_DIAG,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is valid and uniquely owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: zero is valid for all fields; port ID 0 addresses the kernel.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as _;
        let size = std::mem::size_of_val(&addr) as libc::socklen_t;
        // SAFETY: both input buffers remain valid for the specified sizes.
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                request.as_ptr().cast(),
                request.len(),
                0,
                std::ptr::addr_of!(addr).cast(),
                size,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent as usize != request.len() {
            return Err(denied());
        }
        // Exact diagnostic requests are handled synchronously. Never block
        // waiting for an answer; the caller owns the single retry deadline.
        let mut len = size;
        // SAFETY: both writable buffers have the supplied lengths.
        let n = unsafe {
            libc::recvfrom(
                fd.as_raw_fd(),
                reply.as_mut_ptr().cast(),
                reply.len(),
                libc::MSG_TRUNC,
                std::ptr::addr_of_mut!(addr).cast(),
                &mut len,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n as usize > reply.len()
            || len != size
            || addr.nl_family != libc::AF_NETLINK as libc::sa_family_t
            || addr.nl_pid != 0
            || addr.nl_groups != 0
        {
            return Err(denied());
        }
        Ok(n as usize)
    }

    // nlmsghdr followed by exactly one inet_diag_msg (72 bytes) and optional attributes.
    pub(super) fn decode(buf: &[u8], peer: u16, local: u16) -> io::Result<Option<(u32, PeerId)>> {
        if buf.len() < 20
            || buf[..4] != (buf.len() as u32).to_ne_bytes()
            || buf[8..12] != SEQ.to_ne_bytes()
            || u16::from_ne_bytes([buf[6], buf[7]]) & (libc::NLM_F_MULTI as u16) != 0
        {
            return Err(denied());
        }
        let kind = u16::from_ne_bytes([buf[4], buf[5]]);
        if kind == libc::NLMSG_ERROR as u16 {
            let code = i32::from_ne_bytes(buf[16..20].try_into().unwrap());
            if !(-4095..0).contains(&code) {
                return Err(denied());
            }
            return Err(io::Error::from_raw_os_error(-code));
        }
        if kind != BY_FAMILY
            || buf.len() < 88
            || buf[17] != ESTABLISHED
            || buf[20..22] != peer.to_be_bytes()
            || buf[22..24] != local.to_be_bytes()
        {
            return Err(denied());
        }
        let matches = |ip: &[u8]| match i32::from(buf[16]) {
            libc::AF_INET => ip[..4] == Ipv4Addr::LOCALHOST.octets(),
            libc::AF_INET6 => ip == Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets(),
            _ => false,
        };
        if !matches(&buf[24..40]) || !matches(&buf[40..56]) {
            return Err(denied());
        }
        let inode = u32::from_ne_bytes(buf[84..88].try_into().unwrap());
        if inode == 0 {
            return Ok(None); // Still queued for accept; never an ownership proof.
        }
        let cookie: [u8; 8] = buf[60..68].try_into().unwrap();
        if cookie == [0xff; 8] || cookie == [0; 8] {
            return Err(denied());
        }
        let owner = u32::from_ne_bytes(buf[80..84].try_into().unwrap());
        Ok(Some((
            owner,
            PeerId {
                inode: inode.into(),
                cookie: Some(cookie),
            },
        )))
    }

    pub(super) fn checked(
        uid: u32,
        cookie: Option<[u8; 8]>,
        awaiting_accept: bool,
        mut query: impl FnMut(Option<[u8; 8]>) -> io::Result<Option<(u32, PeerId)>>,
    ) -> io::Result<Option<PeerId>> {
        let Some((owner, id)) = query(cookie)? else {
            return Ok(None);
        };
        if cookie.is_some() && id.cookie != cookie {
            return Err(denied());
        }
        if owner == uid {
            return Ok(Some(id));
        }
        // On the accepting side inet_diag can report UID 0 alongside a
        // newly installed inode. Never authorize that observation. Only for
        // our outbound dial to a child, request the SAME socket once more.
        // An error here must not trigger procfs fallback or a fresh lookup.
        if !awaiting_accept || cookie.is_some() || owner != 0 || id.cookie.is_none() {
            return Err(denied());
        }
        if query(id.cookie).map_err(|_| denied())? != Some((uid, id)) {
            return Err(denied());
        }
        // PeerCheck still requires the child's FD and a post-FD lookup.
        Ok(Some(id))
    }

    pub(super) fn lookup(
        peer: u16,
        local: u16,
        uid: u32,
        cookie: Option<[u8; 8]>,
        awaiting_accept: bool,
    ) -> io::Result<Option<PeerId>> {
        let mut reply = [0; 4096];
        checked(uid, cookie, awaiting_accept, |pin| {
            let n = exchange(&request(peer, local, pin), &mut reply)?;
            decode(&reply[..n], peer, local)
        })
    }
}

struct PeerCheck {
    target: Target,
    uid: u32,
    awaiting_accept: bool,
    use_diag: bool,
    observed: Option<PeerId>,
}

impl PeerCheck {
    fn lookup(&mut self, budget: &mut Budget) -> io::Result<Option<PeerId>> {
        budget.step()?;
        #[cfg(target_os = "linux")]
        if self.use_diag {
            let Target::Client { peer, server } = self.target else {
                return Err(denied());
            };
            let cookie = self.observed.and_then(|id| id.cookie);
            match diag::lookup(
                peer.port(),
                server.port(),
                self.uid,
                cookie,
                self.awaiting_accept,
            ) {
                Ok(current) => return self.record(current),
                // Restricted containers, missing diagnostic handler, or a
                // mapped socket not found by the IPv4 handler. Never downgrade
                // after seeing an inode or on an invalid/mismatched reply.
                Err(e)
                    if self.observed.is_none()
                        && matches!(
                            e.raw_os_error(),
                            Some(
                                libc::EPERM
                                    | libc::EACCES
                                    | libc::EAFNOSUPPORT
                                    | libc::EPROTONOSUPPORT
                                    | libc::EOPNOTSUPP
                                    | libc::ENOENT
                                    | libc::ENOSYS
                                    | libc::EINVAL
                            )
                        ) =>
                {
                    self.use_diag = false
                }
                Err(e) => return Err(e),
            }
        }
        let current = self
            .target
            .complete_lookup(self.uid, budget)?
            .map(|inode| PeerId {
                inode,
                cookie: None,
            });
        self.record(current)
    }

    fn record(&mut self, current: Option<PeerId>) -> io::Result<Option<PeerId>> {
        if self.observed.is_some() && self.observed != current {
            return Err(denied());
        }
        self.observed = current;
        Ok(current)
    }

    fn verified(&mut self, process: &Path, budget: &mut Budget) -> io::Result<bool> {
        let Some(id) = self.lookup(budget)? else {
            return Ok(false);
        };
        let socket = format!("socket:[{}]", id.inode);
        if !holds(process, self.uid, socket.as_ref(), budget)? {
            return Ok(false); // accept may not have installed the fd yet.
        }
        if self.lookup(budget)? != Some(id) {
            return Err(denied());
        }
        budget.step()?;
        Ok(true)
    }
}

/// Verify an incoming stream before forwarding it on behalf of the child.
pub fn verify_peer(stream: &TcpStream, pid: u32) -> io::Result<()> {
    verify_child(stream, pid, false)
}

/// Check a newly dialed child before writing any credentials, even when
/// the listener was verified. The child may still be in accept().
pub fn verify_child_accept(stream: &TcpStream, pid: u32) -> io::Result<()> {
    verify_child(stream, pid, true)
}

fn verify_child(stream: &TcpStream, pid: u32, awaiting_accept: bool) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_millis(350);
    let local = loopback(stream.local_addr()?)?;
    let peer = loopback(stream.peer_addr()?)?;
    if pid == 0 || peer == local {
        return Err(denied());
    }
    let target = Target::Client {
        peer,
        server: local,
    };
    let process = format!("/proc/{pid}");
    let process = Path::new(&process);
    // SAFETY: geteuid takes no arguments and cannot fail.
    let uid = unsafe { libc::geteuid() };
    if fs::metadata(process)?.uid() != uid {
        return Err(denied());
    }
    let mut check = PeerCheck {
        target,
        uid,
        awaiting_accept,
        use_diag: cfg!(target_os = "linux"),
        observed: None,
    };
    loop {
        // Bound each pass independently so pending accepts cannot exhaust the
        // next scan's entry allowance. All passes share the original deadline.
        let mut budget = Budget {
            deadline,
            ..Budget::new()
        };
        match check.verified(process, &mut budget) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) || e.raw_os_error() == Some(libc::ENOBUFS) => {}
            Err(e) => return Err(e),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(remaining.min(Duration::from_millis(5)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_zombie_without_other_threads_can_be_ignored() {
        for (state, threads, exited) in [("Z", 1, true), ("Z", 2, false), ("S", 1, false)] {
            let stat = format!(
                "77 (fake) Z 1) {state} 1 77 19 0 0 1 0 0 0 0 0 0 0 0 0 0 {threads} 0 12345 888\n"
            );
            assert_eq!(exited_without_threads(stat.as_bytes()), exited);
            assert!(!exited_without_threads(stat.trim_end().as_bytes()));
        }
        assert!(!exited_without_threads(b"77 (app) Z 1 2 3"));
    }

    #[test]
    fn stamp_keeps_session_and_start_time_even_with_complex_comm() {
        let raw = b"77 (app)\xff  ) S 1 77 19 0 0 1 0 0 0 0 0 0 0 0 0 0 1 0 12345 888\n";
        assert_eq!(parse_stamp(raw).unwrap(), (19, 12345));
        assert!(parse_stamp(&raw[..23]).is_err());
        assert!(parse_stamp(b"77 (app) Z 1 2 3").is_err());
    }

    fn udp_target() -> Target {
        Target::Datagram {
            peer: "127.0.0.1:54321".parse().unwrap(),
            local: "127.0.0.1:48879".parse().unwrap(),
        }
    }

    #[test]
    fn udp_wildcard_mapped_and_connected_rows() {
        let mapped = "0000000000000000FFFF00000100007F";
        let any6 = "00000000000000000000000000000000";
        for (src, dst, state, port) in [
            ("00000000", "00000000", "07", "0000"),
            ("0100007F", "00000000", "07", "0000"),
            ("0100007F", "0100007F", "01", "BEEF"),
            (any6, any6, "07", "0000"),
            (mapped, any6, "07", "0000"),
            (mapped, mapped, "01", "BEEF"),
        ] {
            let line = format!(" 1387: {src}:D431 {dst}:{port} {state} 00000000:00000000 00:00000000 00000000 1001 0 9123456789 2 0000000000000000 0");
            let row = parse(&line, src.len() == 32).unwrap();
            let mut found = None;
            udp_target().consider(row, 1001, &mut found).unwrap();
            assert_eq!(found, Some(9123456789));
        }
    }

    #[test]
    fn udp_requires_one_compatible_owner() {
        let row = || Row {
            local: "0.0.0.0:54321".parse().unwrap(),
            remote: "0.0.0.0:0".parse().unwrap(),
            state: UDP_UNCONNECTED,
            uid: 1001,
            inode: 42,
        };
        let target = udp_target();
        let mut found = None;
        target
            .consider(
                Row {
                    local: "127.0.0.1:54322".parse().unwrap(),
                    ..row()
                },
                1001,
                &mut found,
            )
            .unwrap();
        assert_eq!(found, None);
        for invalid in [
            Row { uid: 1002, ..row() },
            Row { inode: 0, ..row() },
            Row {
                local: "127.0.0.2:54321".parse().unwrap(),
                ..row()
            },
            Row {
                state: ESTABLISHED,
                remote: "127.0.0.1:48878".parse().unwrap(),
                ..row()
            },
            Row {
                remote: "127.0.0.1:48879".parse().unwrap(),
                ..row()
            },
            Row {
                state: LISTEN,
                ..row()
            },
        ] {
            assert!(target.consider(invalid, 1001, &mut None).is_err());
        }
        target.consider(row(), 1001, &mut found).unwrap();
        assert_eq!(
            target.consider(row(), 1001, &mut found).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        let other = Row { inode: 43, ..row() };
        assert_eq!(
            target.consider(other, 1001, &mut found).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn udp_received_datagram_matches_sender_fd() -> io::Result<()> {
        use std::net::UdpSocket;
        use std::os::fd::AsRawFd;

        let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        relay.set_read_timeout(Some(Duration::from_secs(2)))?;
        let local = relay.local_addr()?;
        let sender = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        let inode = fs::metadata(format!("/proc/self/fd/{}", sender.as_raw_fd()))?.ino();
        for connected in [false, true] {
            if connected {
                sender.connect(local)?;
                sender.send(b"x")?;
            } else {
                sender.send_to(b"x", local)?;
            }
            let (_, peer) = relay.recv_from(&mut [0])?;
            assert_eq!(udp_sender(peer, local, false)?, (inode, None));
            if connected {
                let (confirmed, path) = udp_sender(peer, local, true)?;
                assert_eq!(confirmed, inode);
                if let Some(path) = path {
                    assert_eq!(Path::new(&path.path), fs::read_link("/proc/self/exe")?);
                    assert_eq!(path.pid, std::process::id());
                }
                let other =
                    SocketAddr::from((Ipv4Addr::LOCALHOST, if local.port() == 1 { 2 } else { 1 }));
                assert!(udp_sender(peer, other, false).is_err());
            }
        }
        Ok(())
    }

    const CLIENT: &str = "  5: 0100007F:C001 0100007F:0438 01 00000000:00000000 00:00000000 00000000 1000 0 12345678901 1";
    const MAPPED: &str = "  6: 0000000000000000FFFF00000100007F:C001 0000000000000000FFFF00000100007F:0438 01 0:0 00:0 0 1000 0 77";

    #[test]
    fn reverse_tuple_and_mapped_ipv4() {
        let target = Target::Client {
            peer: "127.0.0.1:49153".parse().unwrap(),
            server: "127.0.0.1:1080".parse().unwrap(),
        };
        let mut found = None;
        let mut accepted = parse(CLIENT, false).unwrap();
        std::mem::swap(&mut accepted.local, &mut accepted.remote);
        target.consider(accepted, 1000, &mut found).unwrap();
        assert_eq!(found, None);
        target
            .consider(parse(CLIENT, false).unwrap(), 1000, &mut found)
            .unwrap();
        assert_eq!(found, Some(12345678901));
        assert!(target
            .consider(parse(MAPPED, true).unwrap(), 1000, &mut found)
            .is_err());
        assert!(parse(CLIENT, true).is_none());
        assert!(parse("5: 0100007F:C001", false).is_none());
    }

    #[test]
    fn reject_foreign_closed_and_duplicate_pending_inode() {
        let row = parse(CLIENT, false).unwrap();
        let target = Target::Client {
            peer: row.local,
            server: row.remote,
        };
        assert!(target.consider(row, 1001, &mut None).is_err());
        let mut row = parse(CLIENT, false).unwrap();
        row.state = 6;
        assert!(target.consider(row, 1000, &mut None).is_err());
        let mut row = parse(CLIENT, false).unwrap();
        row.inode = 0;
        let mut pending = None;
        target.consider(row, 1000, &mut pending).unwrap();
        assert_eq!(pending, Some(0));
        assert!(target
            .consider(parse(CLIENT, false).unwrap(), 1000, &mut pending)
            .is_err());
    }

    #[test]
    fn listener_must_be_unique_and_specific() {
        let addr = "127.0.0.1:1080".parse().unwrap();
        let target = Target::Listener(addr);
        let listener = |local| Row {
            local,
            remote: "0.0.0.0:0".parse().unwrap(),
            state: LISTEN,
            uid: 1000,
            inode: 42,
        };
        let mut found = None;
        target.consider(listener(addr), 1000, &mut found).unwrap();
        assert_eq!(found, Some(42));
        assert!(target.consider(listener(addr), 1000, &mut found).is_err());
        for wildcard in ["0.0.0.0:1080", "[::]:1080"] {
            assert!(target
                .consider(listener(wildcard.parse().unwrap()), 1000, &mut None)
                .is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_peer_checks() -> io::Result<()> {
        const WORKERS: usize = 8;
        let start = std::sync::Barrier::new(WORKERS);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..WORKERS)
                .map(|_| {
                    scope.spawn(|| -> io::Result<()> {
                        start.wait();
                        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
                        let pid = std::process::id();
                        for _ in 0..8 {
                            let client = TcpStream::connect(listener.local_addr()?)?;
                            let (accepted, _) = listener.accept()?;
                            verify_child_accept(&client, pid)?;
                            verify_peer(&accepted, pid)?;
                        }
                        Ok(())
                    })
                })
                .collect();
            for worker in workers {
                worker.join().unwrap()?;
            }
            Ok(())
        })
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn procfs_peer_recheck_rejects_closed_socket() -> io::Result<()> {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (accepted, _) = listener.accept()?;
        let mut check = PeerCheck {
            target: Target::Client {
                peer: client.peer_addr()?,
                server: client.local_addr()?,
            },
            // SAFETY: geteuid has no preconditions.
            uid: unsafe { libc::geteuid() },
            awaiting_accept: true,
            use_diag: false,
            observed: None,
        };
        assert!(check.verified(Path::new("/proc/self"), &mut Budget::new())?);
        drop(accepted);
        assert_eq!((&client).read(&mut [0])?, 0);
        assert!(check
            .verified(Path::new("/proc/self"), &mut Budget::new())
            .is_err());
        assert!(verify_peer(&client, std::process::id()).is_err());
        Ok(())
    }

    #[test]
    fn confirmed_identity_cannot_disappear_change_or_downgrade() {
        let id = PeerId {
            inode: 12,
            cookie: Some([1; 8]),
        };
        let mut check = PeerCheck {
            target: Target::Client {
                peer: "127.0.0.1:49153".parse().unwrap(),
                server: "127.0.0.1:1080".parse().unwrap(),
            },
            uid: 1000,
            awaiting_accept: true,
            use_diag: true,
            observed: None,
        };
        assert_eq!(check.record(None).unwrap(), None);
        assert_eq!(check.record(Some(id)).unwrap(), Some(id));
        for invalid in [
            None,
            Some(PeerId { inode: 13, ..id }),
            Some(PeerId {
                cookie: Some([2; 8]),
                ..id
            }),
            Some(PeerId { cookie: None, ..id }),
        ] {
            assert!(check.record(invalid).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn diag_requires_exact_established_peer_and_owner() {
        let mut msg = [0u8; 88];
        msg[..4].copy_from_slice(&88u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&20u16.to_ne_bytes());
        msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
        msg[16] = libc::AF_INET as u8;
        msg[17] = ESTABLISHED;
        msg[20..22].copy_from_slice(&1080u16.to_be_bytes());
        msg[22..24].copy_from_slice(&49153u16.to_be_bytes());
        msg[24..28].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
        msg[40..44].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
        msg[60..68].fill(1);
        msg[80..84].copy_from_slice(&1000u32.to_ne_bytes());
        let decode =
            |buf: &[u8]| diag::checked(1000, None, false, |_| diag::decode(buf, 1080, 49153));
        assert_eq!(decode(&msg).unwrap(), None);
        msg[84..88].copy_from_slice(&42u32.to_ne_bytes());
        let expected = Some(PeerId {
            inode: 42,
            cookie: Some([1; 8]),
        });
        assert_eq!(decode(&msg).unwrap(), expected);
        let mut queued = msg;
        queued[80..84].fill(0);
        assert!(decode(&queued).is_err());
        let confirmed = diag::checked(1000, None, true, |pin| {
            let reply = if pin.is_some() { &msg } else { &queued };
            diag::decode(reply, 1080, 49153)
        });
        assert_eq!(confirmed.unwrap(), expected);
        assert!(decode(&msg[..87]).is_err());
        for offset in [4, 8, 17, 20, 22, 24, 40, 80] {
            let mut bad = msg;
            bad[offset] ^= 1;
            assert!(decode(&bad).is_err(), "offset {offset}");
        }
        msg[16] = libc::AF_INET6 as u8;
        let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets();
        msg[24..40].copy_from_slice(&mapped);
        msg[40..56].copy_from_slice(&mapped);
        assert_eq!(decode(&msg).unwrap(), expected);
        msg[60..68].fill(0xff);
        assert!(decode(&msg).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn child_accept_rechecks_zero_uid_once_on_the_same_socket() {
        let id = PeerId {
            inode: 17,
            cookie: Some([9; 8]),
        };
        let mut calls = vec![];
        let result = diag::checked(1000, None, true, |cookie| {
            calls.push(cookie);
            Ok(Some((if cookie.is_some() { 1000 } else { 0 }, id)))
        });
        assert_eq!(calls, [None, id.cookie]);
        assert_eq!(result.unwrap(), Some(id));

        // Client attribution, incoming bridges, previously seen sockets and
        // real foreign owners never get the accept-time readback.
        for (outbound, pin, owner) in [
            (false, None, 0),
            (true, id.cookie, 0),
            (true, None, 1001),
            (true, Some([8; 8]), 1000),
        ] {
            let mut calls = 0;
            let result = diag::checked(1000, pin, outbound, |_| {
                calls += 1;
                Ok(Some((owner, id)))
            });
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(calls, 1);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn child_accept_never_downgrades_or_rebinds_after_partial_identity() {
        let id = PeerId {
            inode: 17,
            cookie: Some([9; 8]),
        };
        let changed = PeerId {
            cookie: Some([8; 8]),
            ..id
        };
        for second in [
            Ok(None),
            Ok(Some((0, id))),
            Ok(Some((1001, id))),
            Ok(Some((1000, PeerId { inode: 18, ..id }))),
            Ok(Some((1000, changed))),
            Ok(Some((1000, PeerId { cookie: None, ..id }))),
            Err(io::Error::from_raw_os_error(libc::ENOENT)),
            Err(io::Error::from_raw_os_error(libc::EPERM)),
            Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
            Err(io::ErrorKind::Interrupted.into()),
        ] {
            let mut replies = [Ok(Some((0, id))), second].into_iter();
            let error = diag::checked(1000, None, true, |pin| {
                assert_eq!(pin, if replies.len() == 2 { None } else { id.cookie });
                replies.next().unwrap()
            })
            .unwrap_err();
            assert_eq!(replies.len(), 0);
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            // A raw ENOENT/EPERM could trigger fallback. A transient failure
            // could let the caller retry without the pin.
            assert_eq!(error.raw_os_error(), None);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_peer_waits_for_accept_and_checks_both_directions() -> io::Result<()> {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let pid = std::process::id();
        let accept = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            listener.accept()
        });
        let verified = verify_child_accept(&client, pid);
        let (accepted, _) = accept.join().unwrap()?;
        verified?;
        verify_peer(&accepted, pid)?;
        assert!(verify_child_accept(&client, u32::MAX).is_err());
        assert!(verify_peer(&accepted, u32::MAX).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn listener_ownership_does_not_prove_acceptance() -> io::Result<()> {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let pid = std::process::id();
        verify_listener(listener.local_addr()?.port(), pid)?;
        assert_eq!(
            verify_child_accept(&client, pid).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        Ok(())
    }

    #[test]
    fn peer_addresses_require_exact_ipv4_loopback() {
        let expected: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        assert_eq!(
            loopback("[::ffff:127.0.0.1]:1080".parse().unwrap()).unwrap(),
            expected
        );
        for addr in ["127.0.0.2:1080", "[::1]:1080", "[::ffff:192.0.2.1]:1080"] {
            assert!(loopback(addr.parse().unwrap()).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn local_client_and_listener() -> io::Result<()> {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        verify_listener(addr.port(), std::process::id())?;
        assert!(verify_listener(addr.port(), u32::MAX).is_err());
        let client = TcpStream::connect(addr)?;
        let (accepted, _) = listener.accept()?;
        assert_eq!(identify(&accepted, false)?.app, None);
        // Same-UID processes may restrict procfs access on a shared host.
        if let Some(path) = identify(&accepted, true)?.app {
            assert_eq!(Path::new(&path.path), fs::read_link("/proc/self/exe")?);
            assert_eq!(path.pid, std::process::id());
        }
        client.shutdown(std::net::Shutdown::Write)?;
        assert_eq!((&accepted).read(&mut [0])?, 0);
        assert!(identify(&accepted, false).is_err());
        Ok(())
    }
}
