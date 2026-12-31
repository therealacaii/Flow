//! Read-only network change notifications. They can invalidate a connectivity
//! check, never authorize a route, session, or firewall change.
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

// linux/rtnetlink.h numbers groups from one. Unlike IPv4, IPv6 policy
// rules have no legacy RTMGRP_* mask in libc.
const RTNLGRP_IPV6_RULE: u32 = 19;
const GROUPS: u32 = (libc::RTMGRP_LINK
    | libc::RTMGRP_IPV4_IFADDR
    | libc::RTMGRP_IPV6_IFADDR
    | libc::RTMGRP_IPV4_ROUTE
    | libc::RTMGRP_IPV6_ROUTE
    | libc::RTMGRP_IPV4_RULE) as u32
    | (1 << (RTNLGRP_IPV6_RULE - 1));
const RETRY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Unavailable,
    Changed,
    Quiet,
}

pub struct Changes {
    socket: Option<OwnedFd>,
    retry_at: Instant,
    awake: Instant,
    boot: Option<Duration>,
}

fn boottime() -> Option<Duration> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: Linux writes one initialized timespec on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } == 0 {
        Some(Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
    } else {
        None
    }
}

fn listen() -> io::Result<OwnedFd> {
    // SAFETY: transfer ownership once and bind a fully initialized sockaddr_nl.
    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = OwnedFd::from_raw_fd(fd);
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as _;
        addr.nl_groups = GROUPS;
        if libc::bind(
            fd,
            std::ptr::addr_of!(addr).cast(),
            std::mem::size_of_val(&addr) as _,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(socket)
    }
}

fn resumed(awake: Duration, boot: Option<Duration>) -> bool {
    // CLOCK_BOOTTIME includes suspend. A process stopped by its user also
    // needs a fresh proof even if the kernel itself never went to sleep.
    awake >= Duration::from_secs(5)
        || boot.is_some_and(|time| time.saturating_sub(awake) >= Duration::from_secs(1))
}

impl Changes {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            socket: None,
            retry_at: now,
            awake: now,
            boot: boottime(),
        }
    }

    pub fn poll(&mut self) -> Event {
        self.poll_with(Instant::now(), boottime(), listen, drain)
    }

    fn poll_with(
        &mut self,
        now: Instant,
        boot: Option<Duration>,
        subscribe: impl FnOnce() -> io::Result<OwnedFd>,
        read: impl FnOnce(&OwnedFd) -> io::Result<bool>,
    ) -> Event {
        let mut dirty = resumed(
            now.duration_since(self.awake),
            self.boot.zip(boot).and_then(|(a, b)| b.checked_sub(a)),
        );
        self.awake = now;
        self.boot = boot;
        if self.socket.is_none() {
            if now < self.retry_at {
                return Event::Unavailable;
            }
            self.retry_at = now + RETRY;
            let Ok(socket) = subscribe() else {
                return Event::Unavailable;
            };
            self.socket = Some(socket);
            // A new subscription cannot attest to events before bind.
            dirty = true;
        }
        match read(self.socket.as_ref().unwrap()) {
            Ok(false) if !dirty => Event::Quiet,
            Ok(_) => Event::Changed,
            Err(_) => {
                self.socket = None;
                self.retry_at = now + RETRY;
                Event::Unavailable
            }
        }
    }
}

fn drain(socket: &OwnedFd) -> io::Result<bool> {
    let mut dirty = false;
    for _ in 0..64 {
        let mut first = 0_u8;
        // SAFETY: socket is owned and first is writable for exactly one byte.
        let n = unsafe {
            libc::recv(
                socket.as_raw_fd(),
                std::ptr::addr_of_mut!(first).cast(),
                1,
                libc::MSG_TRUNC,
            )
        };
        if n > 0 {
            dirty = true;
        } else if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        } else {
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::WouldBlock => return Ok(dirty),
                io::ErrorKind::Interrupted => continue,
                // Overflow loses events too. Re-establish the subscription
                // before accepting another proof.
                _ => return Err(e),
            }
        }
    }
    // A full batch or repeated EINTR never proves the queue is empty.
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor() -> io::Result<OwnedFd> {
        std::fs::File::open("/dev/null").map(Into::into)
    }

    #[test]
    fn bind_mask_includes_both_policy_rule_families() {
        // Linux UAPI group 19 occupies bit 18 of sockaddr_nl.nl_groups.
        assert_ne!(GROUPS & 0x0004_0000, 0);
        assert_ne!(GROUPS & 0x80, 0);
    }

    #[test]
    fn failed_bind_is_rate_limited_and_recovery_invalidates() {
        let mut feed = Changes::new();
        let start = Instant::now();
        let fail = || Err(io::Error::from(io::ErrorKind::PermissionDenied));
        for at in [start, start + RETRY] {
            assert_eq!(
                feed.poll_with(at, None, fail, |_| unreachable!()),
                Event::Unavailable
            );
            assert_eq!(
                feed.poll_with(
                    at + RETRY / 2,
                    None,
                    || panic!("early bind"),
                    |_| unreachable!()
                ),
                Event::Unavailable
            );
        }
        let rebound = start + RETRY * 2;
        assert_eq!(
            feed.poll_with(rebound, None, descriptor, |_| Ok(false)),
            Event::Changed
        );
        assert_eq!(
            feed.poll_with(rebound, None, || panic!("duplicate bind"), |_| Ok(false)),
            Event::Quiet
        );
    }

    #[test]
    fn read_failure_closes_subscription_and_recovers_after_delay() {
        for errno in [libc::EBADF, libc::ENOBUFS] {
            let mut feed = Changes::new();
            let start = Instant::now();
            assert_eq!(
                feed.poll_with(start, None, descriptor, |_| Ok(false)),
                Event::Changed
            );
            let lost = start + RETRY * 3;
            assert_eq!(
                feed.poll_with(
                    lost,
                    None,
                    || unreachable!(),
                    |_| Err(io::Error::from_raw_os_error(errno))
                ),
                Event::Unavailable
            );
            assert!(feed.socket.is_none());
            assert_eq!(
                feed.poll_with(lost, None, || panic!("immediate bind"), |_| unreachable!()),
                Event::Unavailable
            );
            assert_eq!(
                feed.poll_with(lost + RETRY, None, descriptor, |_| Ok(false)),
                Event::Changed
            );
        }
    }

    #[test]
    fn quiet_socket_still_invalidates_after_sleep_or_sigstop() {
        let mut feed = Changes::new();
        let start = Instant::now();
        let short = Duration::from_millis(125);
        let boot = Duration::from_secs(60);
        let mut poll = |at, boot| feed.poll_with(at, Some(boot), descriptor, |_| Ok(false));
        assert_eq!(poll(start, boot), Event::Changed);
        assert_eq!(poll(start + short, boot + short), Event::Quiet);
        assert_eq!(poll(start + short * 2, boot * 2), Event::Changed);
        assert_eq!(poll(start + short * 2 + boot, boot * 3), Event::Changed);
    }

    #[test]
    fn suspend_and_paused_process_invalidate_old_checks() {
        let short = Duration::from_millis(125);
        assert!(!resumed(short, Some(short)));
        assert!(!resumed(short, None));
        assert!(resumed(short, Some(Duration::from_secs(90))));
        assert!(resumed(Duration::from_secs(8), None));
    }
}
