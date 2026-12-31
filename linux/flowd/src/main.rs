//! Session coordinator. The system service never receives an engine config.
mod activity;
mod archive;
mod catalog;
mod changes;
mod daemon;
mod deployment;
mod engine;
mod identity;
mod net;
mod relay;
mod store;

type Code = &'static str;
type Result<T> = std::result::Result<T, Code>;

fn main() -> std::process::ExitCode {
    // SAFETY: single-threaded startup. No socket activation or inherited TUN;
    // the session receives its own TUN later over D-Bus.
    if unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) } != 0 {
        return std::process::ExitCode::FAILURE;
    }
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!(
            "flowd {} (IPC {}.{})",
            flow_protocol::PACKAGE_VERSION,
            flow_protocol::MAJOR,
            flow_protocol::MINOR
        );
        return std::process::ExitCode::SUCCESS;
    }
    if flow_protocol::uid() == 0 {
        eprintln!("flowd: unprivileged_user_required");
        return std::process::ExitCode::FAILURE;
    }
    // SAFETY: single-threaded startup, before any file or child is created.
    unsafe {
        libc::umask(0o077);
        let no_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &no_core) != 0
            || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
        {
            return std::process::ExitCode::FAILURE;
        }
    }
    match daemon::serve() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(code) => {
            eprintln!("flowd: {code}");
            std::process::ExitCode::FAILURE
        }
    }
}
