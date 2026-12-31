//! One length-delimited request per connection. Never send a profile to a
//! socket until the enclosing directories and the peer UID have been checked.
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const MAJOR: u16 = 1;
pub const MINOR: u16 = 5;
pub const PACKAGE_VERSION: &str = match option_env!("FLOW_PACKAGE_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

pub fn supports_history_range(status: &Value) -> bool {
    status["ipc"]["major"] == MAJOR
        && status["ipc"]["minor"].as_u64().is_some_and(|n| n >= 5)
        && status["capabilities"]["history_range"] == true
}

/// First local minute of today's date and exclusive end of the current
/// minute. Searching in Unix minutes handles short/long days and a skipped
/// midnight without assuming the current UTC offset also applied at midnight.
pub fn history_today(at: u64) -> Result<(u64, u64), &'static str> {
    fn date(minute: u64) -> Result<(i32, i32), &'static str> {
        let time = libc::time_t::try_from(minute * 60).map_err(|_| "invalid_period")?;
        let mut local = std::mem::MaybeUninit::<libc::tm>::uninit();
        // SAFETY: localtime_r fills the caller-owned tm on success.
        let local = unsafe {
            if libc::localtime_r(&time, local.as_mut_ptr()).is_null() {
                return Err("invalid_period");
            }
            local.assume_init()
        };
        Ok((local.tm_year, local.tm_yday))
    }
    let mut high = at / 60;
    let end = (high * 60).checked_add(60).ok_or("invalid_period")?;
    let today = date(high)?;
    let mut low = high.saturating_sub(48 * 60);
    while low < high {
        let mid = low + (high - low) / 2;
        if date(mid)? == today {
            high = mid;
        } else {
            low = mid + 1;
        }
    }
    Ok((low * 60, end))
}

/// Older clients may keep using the ordinary tunnel. An explicit request
/// for application control must never fall back to that mode.
pub fn supports_managed(status: &Value) -> bool {
    let caps = &status["capabilities"];
    status["ipc"]["major"] == MAJOR
        && status["ipc"]["minor"].as_u64().is_some_and(|n| n >= 4)
        && caps["managed_tunnel"] == true
        && matches!(
            caps.get("managed_error"),
            Some(Value::Null | Value::String(_))
        )
}
pub const MAX_FRAME: usize = 4 * 1024 * 1024;
// Full replies can include 4,096 names, a settings document, three maps
// of executable paths, and two history intervals. Keep the smaller limit
// for all requests, including when a peer claims to be an older client.
const MAX_REPLY: usize = 12 * 1024 * 1024;
pub const MAX_IMPORT: usize = 2 * 1024 * 1024;
const SERVICE: &str = "flowd.service";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request<T> {
    pub major: u16,
    pub id: u64,
    pub body: T,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub major: u16,
    pub id: u64,
    pub result: Result<Value, String>,
}

pub fn nonce() -> io::Result<u64> {
    let mut bytes = [0; 8];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(u64::from_ne_bytes(bytes).max(1))
}

pub fn uid() -> u32 {
    // SAFETY: geteuid has no parameters or failure case.
    unsafe { libc::geteuid() }
}

pub fn check_private_dir(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if !dir.is_absolute() || !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub fn private_dir(dir: &Path) -> io::Result<()> {
    match DirBuilder::new().recursive(true).mode(0o700).create(dir) {
        Ok(_) => check_private_dir(dir),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => check_private_dir(dir),
        Err(e) => Err(e),
    }
}

pub fn runtime_dir() -> io::Result<PathBuf> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .ok_or(io::ErrorKind::NotFound)?;
    check_private_dir(&runtime)?;
    Ok(runtime.join("flow"))
}

/// This socket has no protocol and no data. Only the launch supervisor holds
/// it, until exit. A restarted daemon can tell an unregistered normal session
/// from a launch whose verified registration it has lost. The marker alone
/// can only withhold a route, never authorize one.
#[cfg(target_os = "linux")]
pub fn launch_marker(pid: u32) -> io::Result<std::os::unix::net::SocketAddr> {
    use std::os::linux::net::SocketAddrExt;
    std::os::unix::net::SocketAddr::from_abstract_name(
        format!("io.flowvpn.Flow.launch.{}.{}", uid(), pid).as_bytes(),
    )
}

/// Match the path reported by /proc/PID/exe. Never execute the input.
pub fn executable(path: &str) -> io::Result<String> {
    fn valid(s: &str) -> bool {
        s.starts_with('/')
            && s.len() <= 4095
            && s.trim() == s
            && !s.chars().any(char::is_control)
            && !s[1..].split('/').any(|p| matches!(p, "" | "." | ".."))
    }
    if !valid(path) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let target = Path::new(path).canonicalize()?;
    let info = target.metadata()?;
    let target = target
        .to_str()
        .filter(|s| valid(s))
        .ok_or(io::ErrorKind::InvalidInput)?;
    if !info.is_file() || info.mode() & 0o111 == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Scripts appear in procfs as their interpreter. An executable bit on
    // the script itself is insufficient to identify its network traffic.
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(target)?;
    let opened = file.metadata()?;
    let mut ident = [0; 16];
    if opened.dev() != info.dev()
        || opened.ino() != info.ino()
        || !opened.is_file()
        || file.read_exact(&mut ident).is_err()
        || &ident[..4] != b"\x7fELF"
        || !matches!(ident[4], 1 | 2)
        || ident[5] != 1
        || ident[6] != 1
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(target.to_owned())
}

#[cfg(target_os = "linux")]
pub fn check_peer(stream: &UnixStream) -> io::Result<()> {
    peer_pid(stream).map(drop)
}

#[cfg(target_os = "linux")]
pub fn peer_pid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the kernel writes into the supplied ucred; check size before use.
    unsafe {
        if libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            cred.as_mut_ptr().cast(),
            &mut len,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if len as usize != std::mem::size_of::<libc::ucred>() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let peer = cred.assume_init();
        if peer.uid != uid() || peer.pid <= 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(peer.pid as u32)
    }
}

#[cfg(target_os = "macos")]
pub fn check_peer(stream: &UnixStream) -> io::Result<()> {
    let (mut user, mut group) = (0, 0);
    // SAFETY: getpeereid writes two uid_t/gid_t results into valid references.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut user, &mut group) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if user != uid() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn remaining(end: Instant) -> io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|t| !t.is_zero())
        .ok_or(io::ErrorKind::TimedOut.into())
}

fn read_until(mut stream: &UnixStream, mut buffer: &mut [u8], end: Instant) -> io::Result<()> {
    while !buffer.is_empty() {
        stream.set_read_timeout(Some(remaining(end)?))?;
        match stream.read(buffer)? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => buffer = &mut buffer[n..],
        }
    }
    Ok(())
}

pub fn receive<T: DeserializeOwned>(stream: &UnixStream, timeout: Duration) -> io::Result<T> {
    receive_bounded(stream, timeout, MAX_FRAME)
}

fn receive_bounded<T: DeserializeOwned>(
    stream: &UnixStream,
    timeout: Duration,
    limit: usize,
) -> io::Result<T> {
    let end = Instant::now() + timeout;
    let mut header = [0; 4];
    read_until(stream, &mut header, end)?;
    let len = u32::from_be_bytes(header) as usize;
    if !(1..=limit).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; len];
    read_until(stream, &mut bytes, end)?;
    serde_json::from_slice(&bytes).map_err(|_| io::ErrorKind::InvalidData.into())
}

pub fn send<T: Serialize>(stream: &UnixStream, data: &T) -> io::Result<()> {
    send_bounded(stream, data, MAX_FRAME)
}

pub fn send_reply(stream: &UnixStream, reply: &Reply) -> io::Result<()> {
    send_bounded(stream, reply, MAX_REPLY)
}

fn send_bounded<T: Serialize>(mut stream: &UnixStream, data: &T, limit: usize) -> io::Result<()> {
    let bytes = serde_json::to_vec(data).map_err(|_| io::ErrorKind::InvalidInput)?;
    if bytes.len() > limit {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let end = Instant::now() + Duration::from_secs(3);
    for mut pending in [&(bytes.len() as u32).to_be_bytes()[..], &bytes[..]] {
        while !pending.is_empty() {
            stream.set_write_timeout(Some(remaining(end)?))?;
            match stream.write(pending)? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                n => pending = &pending[n..],
            }
        }
    }
    Ok(())
}

fn dial(dir: &Path) -> io::Result<UnixStream> {
    check_private_dir(dir)?;
    let path = dir.join("control.sock");
    let info = fs::symlink_metadata(&path)?;
    if !info.file_type().is_socket() || info.uid() != uid() || info.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let stream = UnixStream::connect(&path)?;
    check_peer(&stream)?;
    Ok(stream)
}

fn activate(dir: &Path) -> io::Result<UnixStream> {
    match dial(dir) {
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) => {}
        other => return other,
    }
    // Only the installed user unit can be activated. It never connects a VPN on boot.
    if !Path::new("/usr/lib/systemd/user/flowd.service").is_file() {
        return Err(io::ErrorKind::NotConnected.into());
    }
    let status = Command::new("/usr/bin/timeout")
        .args([
            "3",
            "/usr/bin/systemctl",
            "--user",
            "--no-block",
            "start",
            SERVICE,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(40));
            if let Ok(stream) = dial(dir) {
                return Ok(stream);
            }
        }
    }
    Err(io::ErrorKind::NotConnected.into())
}

pub fn call(body: Value) -> Result<Value, String> {
    if uid() == 0 {
        return Err("unprivileged_user_required".into());
    }
    let dir = runtime_dir().map_err(|_| "private_runtime_required")?;
    let socket = activate(&dir).map_err(|_| "service_unavailable")?;
    let id = nonce().map_err(|_| "random_unavailable")?;
    send(
        &socket,
        &Request {
            major: MAJOR,
            id,
            body,
        },
    )
    .map_err(|_| "request_failed")?;
    let reply: Reply = receive_bounded(&socket, Duration::from_secs(35), MAX_REPLY)
        .map_err(|_| "response_failed")?;
    if reply.id != id || reply.major != MAJOR {
        return Err("incompatible_service".into());
    }
    reply.result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framed_socket_checks_peer_and_request_identity() {
        let (a, b) = UnixStream::pair().unwrap();
        check_peer(&a).unwrap();
        check_peer(&b).unwrap();
        let id = nonce().unwrap();
        send(
            &a,
            &Request {
                major: MAJOR,
                id,
                body: "status",
            },
        )
        .unwrap();
        let got: Request<String> = receive(&b, Duration::from_secs(1)).unwrap();
        assert_eq!((got.id, got.body.as_str()), (id, "status"));
    }
    #[test]
    fn refuses_oversized_empty_and_stalled_requests() {
        for size in [0u32, MAX_FRAME as u32 + 1, u32::MAX, 10] {
            let (mut a, b) = UnixStream::pair().unwrap();
            a.write_all(&size.to_be_bytes()).unwrap();
            assert!(receive::<Value>(&b, Duration::from_millis(40)).is_err());
        }
    }

    #[test]
    fn larger_status_does_not_expand_the_request_limit() {
        let reply = Reply {
            major: MAJOR,
            id: 2,
            result: Ok(Value::String("x".repeat(MAX_FRAME))),
        };
        let (a, b) = UnixStream::pair().unwrap();
        assert_eq!(
            send(&a, &reply).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        std::thread::scope(|scope| {
            let sender = scope.spawn(|| send_reply(&a, &reply));
            let got: Reply = receive_bounded(&b, Duration::from_secs(10), MAX_REPLY).unwrap();
            sender.join().unwrap().unwrap();
            assert_eq!(got.result.unwrap().as_str().unwrap().len(), MAX_FRAME);
        });
        for len in [0u32, MAX_REPLY as u32 + 1, u32::MAX] {
            let (mut a, b) = UnixStream::pair().unwrap();
            a.write_all(&len.to_be_bytes()).unwrap();
            assert_eq!(
                receive_bounded::<Value>(&b, Duration::from_millis(100), MAX_REPLY)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
