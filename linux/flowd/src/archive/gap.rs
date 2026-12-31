//! A fixed, pre-written record outside SQLite. No executable names or routes.
//! The inode mtime also records a loss if a full filesystem refuses a data
//! rewrite (e.g. copy-on-write). Normal captures never touch this file.
use std::{
    fs::{File, Metadata, OpenOptions},
    io::{self, ErrorKind},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};

const MAGIC: &[u8; 8] = b"FLOWGAP1";
const SIZE: usize = 24;

fn record(at: u64) -> [u8; SIZE] {
    let mut bytes = [0; SIZE];
    bytes[..8].copy_from_slice(MAGIC);
    bytes[8..16].copy_from_slice(&at.to_le_bytes());
    bytes[16..].copy_from_slice(&(!at).to_le_bytes());
    bytes
}

#[test]
fn marker_remains_private_and_detects_replacement_and_torn_writes() {
    use std::{fs, os::unix::fs::symlink};

    let dir = std::env::temp_dir().join(format!("flow-gap-{}", flow_protocol::nonce().unwrap()));
    flow_protocol::private_dir(&dir).unwrap();
    let db = dir.join("history.sqlite");
    let mut marker = Marker::open(&db).unwrap();
    assert_eq!(marker.saved, 0);
    assert_eq!(marker.file.metadata().unwrap().mode() & 0o777, 0o600);
    marker.persist(20).unwrap();
    assert!(Marker::open(&db).unwrap().saved >= 20);
    let first = dir.join("original");
    fs::rename(&marker.path, &first).unwrap();
    symlink(&first, &marker.path).unwrap();
    assert!(Marker::open(&db).is_err());
    assert!(marker.persist(u64::MAX).is_err());
    fs::remove_file(&marker.path).unwrap();
    fs::hard_link(&first, &marker.path).unwrap();
    assert!(Marker::open(&db).is_err());
    fs::remove_file(&first).unwrap();
    marker.file.write_all_at(&[3; 4], 8).unwrap();
    assert!(Marker::open(&db).is_err());
    drop(marker);
    fs::remove_dir_all(dir).unwrap();
}

fn check(meta: &Metadata) -> io::Result<()> {
    if !meta.is_file()
        || meta.uid() != flow_protocol::uid()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub(super) struct Marker {
    path: PathBuf,
    file: File,
    pub(super) saved: u64,
}

impl Marker {
    pub(super) fn open(database: &Path) -> io::Result<Self> {
        let parent = database.parent().ok_or(ErrorKind::InvalidInput)?;
        flow_protocol::check_private_dir(parent)?;
        let mut path = database.as_os_str().to_owned();
        path.push(".gap");
        let path = PathBuf::from(path);
        let fresh = match path.symlink_metadata() {
            Ok(meta) => {
                check(&meta)?;
                false
            }
            Err(e) if e.kind() == ErrorKind::NotFound => true,
            Err(e) => return Err(e),
        };
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(fresh)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)?;
        let mut marker = Self {
            path,
            file,
            saved: 0,
        };
        let meta = marker.metadata()?;
        if fresh {
            if meta.len() != 0 {
                return Err(ErrorKind::InvalidData.into());
            }
            marker.file.write_all_at(&record(0), 0)?;
            marker.file.set_modified(UNIX_EPOCH)?;
            marker.file.sync_all()?;
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(parent)?
                .sync_all()?;
        }
        marker.saved = marker.read()?;
        Ok(marker)
    }

    fn metadata(&self) -> io::Result<Metadata> {
        let file = self.file.metadata()?;
        let path = self.path.symlink_metadata()?;
        check(&file)?;
        check(&path)?;
        if (file.dev(), file.ino()) != (path.dev(), path.ino()) {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(file)
    }

    fn read(&self) -> io::Result<u64> {
        let meta = self.metadata()?;
        if meta.len() != SIZE as u64 || meta.mtime() < 0 {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut data = [0; SIZE];
        self.file.read_exact_at(&mut data, 0)?;
        let at = u64::from_le_bytes(data[8..16].try_into().unwrap());
        if data != record(at) {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(at.max(meta.mtime() as u64))
    }

    pub(super) fn persist(&mut self, at: u64) -> io::Result<()> {
        if at <= self.saved {
            return Ok(());
        }
        // Check the open descriptor and its directory entry before every
        // mutation. A torn, linked or replaced file needs operator attention.
        let existing = self.read()?;
        if existing < self.saved {
            return Err(ErrorKind::InvalidData.into());
        }
        if existing < at {
            if let Err(e) = self.file.write_all_at(&record(at), 0) {
                if e.raw_os_error() != Some(libc::ENOSPC) && e.raw_os_error() != Some(libc::EDQUOT)
                {
                    return Err(e);
                }
                self.read()?;
                let stamp = UNIX_EPOCH
                    .checked_add(Duration::from_secs(at))
                    .ok_or(ErrorKind::InvalidData)?;
                self.file.set_modified(stamp)?;
            }
        }
        self.file.sync_all()?;
        let stored = self.read()?;
        if stored < at {
            return Err(ErrorKind::InvalidData.into());
        }
        self.saved = stored;
        Ok(())
    }
}
