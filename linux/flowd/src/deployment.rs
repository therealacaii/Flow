//! A shared lock for all user services, independent of /proc visibility.
//! The package pre-script first closes the gate, then probes this same
//! root-owned directory for an exclusive lock. No lock file is user-writable.
use crate::{engine, Result};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const BUSY: &str = "package_in_progress";

pub fn acquire() -> Result<File> {
    let path = Path::new("/usr/libexec/flow");
    let directory = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "installation_unavailable")?;
    let meta = directory
        .metadata()
        .map_err(|_| "installation_unavailable")?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err("installation_unavailable");
    }
    // SAFETY: the caller keeps the directory open until shutdown completes.
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        return Err(BUSY);
    }
    let current = fs::symlink_metadata(path).map_err(|_| BUSY)?;
    if !current.is_dir()
        || (current.dev(), current.ino()) != (meta.dev(), meta.ino())
        || engine::updating()
        || fs::read_link("/proc/self/exe")
            .map_err(|_| BUSY)?
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(b" (deleted)")
    {
        return Err(BUSY);
    }
    Ok(directory)
}
