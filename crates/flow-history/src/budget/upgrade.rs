//! Strict, file-backed startup for flowd. The caller protects the directory
//! and the external establishment marker. Nothing here restores a snapshot.
use super::{check_path, err, Owner, GROUP_DAILY, GROUP_POLICY, MAX_APPS, SCHEMA_ERROR};
use rusqlite::{
    params_from_iter,
    types::{Value, ValueRef},
    Connection, OpenFlags, TransactionBehavior,
};
use std::{
    fs::{self, Metadata, OpenOptions},
    io::{ErrorKind, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::Duration,
};

const SNAPSHOT: &str = "quota-before-v1.sqlite";
const V1_SNAPSHOT: &str = "quota-before-v2.sqlite";
const FILE_ERROR: &str = "missing or unsafe persistent budget file";
const COPY_ERROR: &str = "budget snapshot is unsafe, incomplete or does not match";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    New,
    Global,
    Apps,
    V1,
    Current,
}

// Keep the v0 definitions independent of future migrations. Never execute SQL
// taken from a database file. Tables have stable primary keys and no blobs.
const V0: [(&str, &str); 4] = [
    (
        "policy",
        "CREATE TABLE policy(id INTEGER PRIMARY KEY CHECK(id=1),
        rate INTEGER NOT NULL, quota INTEGER NOT NULL, expires INTEGER NOT NULL)",
    ),
    (
        "daily",
        "CREATE TABLE daily(day INTEGER PRIMARY KEY, used INTEGER NOT NULL)",
    ),
    (
        "app_policy",
        "CREATE TABLE app_policy(app TEXT PRIMARY KEY, rate INTEGER NOT NULL,
        quota INTEGER NOT NULL, expires INTEGER NOT NULL) WITHOUT ROWID",
    ),
    (
        "app_daily",
        "CREATE TABLE app_daily(app TEXT NOT NULL, day INTEGER NOT NULL,
        used INTEGER NOT NULL, PRIMARY KEY(app,day)) WITHOUT ROWID",
    ),
];

const V1: [(&str, &str); 4] = [
    (
        "policy",
        "CREATE TABLE policy(id INTEGER PRIMARY KEY CHECK(id=1),
        rate INTEGER NOT NULL, quota INTEGER NOT NULL, expires INTEGER NOT NULL,
        upload_rate INTEGER NOT NULL DEFAULT 0, period TEXT NOT NULL DEFAULT 'day')",
    ),
    V0[1],
    (
        "app_policy",
        "CREATE TABLE app_policy(app TEXT PRIMARY KEY, rate INTEGER NOT NULL,
        quota INTEGER NOT NULL, expires INTEGER NOT NULL, upload_rate INTEGER NOT NULL DEFAULT 0,
        period TEXT NOT NULL DEFAULT 'day') WITHOUT ROWID",
    ),
    V0[3],
];

impl Layout {
    fn legacy_tables(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Global => &V0[..2],
            Self::Apps => &V0,
            Self::V1 => &V1,
            _ => &[],
        }
    }
}

fn canonical(sql: &str) -> String {
    // Whitespace around punctuation is insignificant, but never merge
    // separate SQL tokens (INTEGER NOT NULL is not the type INTEGERNOTNULL).
    let mut result = sql
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    for token in ["(", ")", ",", "="] {
        result = result
            .replace(&format!(" {token}"), token)
            .replace(&format!("{token} "), token);
    }
    result
}

fn inspect(db: &Connection, fresh: bool) -> Result<Layout, String> {
    let version: i64 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(err)?;
    let app_id: i64 = db
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .map_err(err)?;
    let count: i64 = db
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' OR name NOT GLOB 'sqlite_*'",
            [],
            |r| r.get(0),
        )
        .map_err(err)?;
    if app_id != 0 {
        return Err(SCHEMA_ERROR.into());
    }
    let layout = match (fresh, version, count) {
        (true, 0, 0) => return Ok(Layout::New),
        (false, 0, 2) => Layout::Global,
        (false, 0, 4) => Layout::Apps,
        (false, 1, 4) => Layout::V1,
        (false, 2, 6) => Layout::Current,
        _ => return Err(SCHEMA_ERROR.into()),
    };
    let current = [
        V1[0],
        V1[1],
        V1[2],
        V1[3],
        ("group_policy", GROUP_POLICY),
        ("group_daily", GROUP_DAILY),
    ];
    let tables = if layout == Layout::Current {
        &current[..]
    } else {
        layout.legacy_tables()
    };
    for &(table, ddl) in tables {
        let actual: String = db
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",
                [table],
                |r| r.get(0),
            )
            .map_err(|_| SCHEMA_ERROR)?;
        if canonical(&actual) != canonical(ddl) {
            return Err(SCHEMA_ERROR.into());
        }
    }
    let valid: bool = db
        .query_row("SELECT count(*)=1 AND min(id)=1 FROM policy", [], |r| {
            r.get(0)
        })
        .map_err(err)?;
    if !valid {
        return Err(SCHEMA_ERROR.into());
    }
    Ok(layout)
}

fn quick_check(db: &Connection) -> Result<(), String> {
    let result: String = db
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .map_err(err)?;
    if result != "ok" {
        return Err(SCHEMA_ERROR.into());
    }
    Ok(())
}

fn connect(path: &Path, write: bool) -> Result<Connection, String> {
    if rusqlite::version_number() < 3_031_000 {
        return Err(FILE_ERROR.into());
    }
    let access = if write {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    // SQLITE_OPEN_NOFOLLOW, without CREATE, URI or a shared page cache.
    let flags = access
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
        | OpenFlags::from_bits_retain(0x0100_0000);
    let db = Connection::open_with_flags(path, flags).map_err(|_| FILE_ERROR)?;
    db.busy_timeout(Duration::from_millis(50)).map_err(err)?;
    db.execute_batch("PRAGMA trusted_schema=OFF;")
        .map_err(err)?;
    if write {
        super::configure_writer(&db)?;
    } else {
        db.execute_batch("PRAGMA query_only=ON;").map_err(err)?;
    }
    Ok(db)
}

fn create(path: &Path) -> std::io::Result<Metadata> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.metadata()
}

fn metadata(path: &Path) -> Result<Metadata, String> {
    let m = path.symlink_metadata().map_err(|_| FILE_ERROR)?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(FILE_ERROR.into());
    }
    Ok(m)
}

fn same_file(path: &Path, expected: &Metadata) -> Result<(), String> {
    let actual = metadata(path)?;
    if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
        return Err(FILE_ERROR.into());
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), String> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| FILE_ERROR.into())
}

fn no_sidecars(path: &Path) -> Result<(), String> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        match fs::symlink_metadata(sidecar) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            _ => return Err(COPY_ERROR.into()),
        }
    }
    Ok(())
}

fn values(row: &rusqlite::Row<'_>, columns: usize) -> Result<Vec<Value>, String> {
    (0..columns)
        .map(|i| match row.get_ref(i).map_err(err)? {
            ValueRef::Integer(n) => Ok(Value::Integer(n)),
            ValueRef::Text(s) => Ok(Value::Text(
                std::str::from_utf8(s).map_err(|_| SCHEMA_ERROR)?.to_owned(),
            )),
            _ => Err(SCHEMA_ERROR.into()),
        })
        .collect()
}

// Stream a logical copy under the *source* exclusive transaction. The target
// has a separate connection and rollback journal; no ATTACH, no WAL dependency
// and no gap in ownership while VACUUM would require leaving the transaction.
fn legacy_rows(
    src: &Connection,
    dst: &Connection,
    layout: Layout,
    copying: bool,
) -> Result<(), String> {
    for &(table, ddl) in layout.legacy_tables() {
        let sql = format!("SELECT * FROM {table} ORDER BY 1,2");
        let mut source = src.prepare(&sql).map_err(err)?;
        let columns = source.column_count();
        let mut rows = source.query([]).map_err(err)?;
        if copying {
            dst.execute_batch(ddl).map_err(err)?;
        }
        let mut target = if copying {
            let marks = vec!["?"; columns].join(",");
            dst.prepare(&format!("INSERT INTO {table} VALUES({marks})"))
                .map_err(err)?
        } else {
            dst.prepare(&sql).map_err(err)?
        };
        let mut seen = 0usize;
        if copying {
            while let Some(row) = rows.next().map_err(err)? {
                let data = values(row, columns)?;
                validate_row(table, &data, seen)?;
                if target.execute(params_from_iter(data.iter())).map_err(err)? != 1 {
                    return Err(COPY_ERROR.into());
                }
                seen += 1;
            }
        } else {
            let mut other = target.query([]).map_err(err)?;
            while let Some(row) = rows.next().map_err(err)? {
                let data = values(row, columns)?;
                validate_row(table, &data, seen)?;
                let copied = other.next().map_err(err)?.ok_or(COPY_ERROR)?;
                if data != values(copied, columns)? {
                    return Err(COPY_ERROR.into());
                }
                seen += 1;
            }
            if other.next().map_err(err)?.is_some() {
                return Err(COPY_ERROR.into());
            }
        }
    }
    Ok(())
}

fn validate_row(table: &str, data: &[Value], seen: usize) -> Result<(), String> {
    // v1 policies append upload_rate and period to the four v0 columns.
    let data = match data {
        [_, _, _, _, _, Value::Text(period)]
            if matches!(table, "policy" | "app_policy")
                && matches!(period.as_str(), "day" | "month") =>
        {
            &data[..5]
        }
        [_, _, _, _, _, _] => return Err(SCHEMA_ERROR.into()),
        _ => data,
    };
    let numbers = if table.starts_with("app_") {
        let Some(Value::Text(path)) = data.first() else {
            return Err(SCHEMA_ERROR.into());
        };
        check_path(path)?;
        if table == "app_policy"
            && (seen >= MAX_APPS
                || matches!(
                    &data[1..],
                    [Value::Integer(0), Value::Integer(0), _]
                        | [Value::Integer(0), Value::Integer(0), _, Value::Integer(0)]
                ))
        {
            return Err(SCHEMA_ERROR.into());
        }
        &data[1..]
    } else {
        data
    };
    if numbers
        .iter()
        .any(|v| !matches!(v, Value::Integer(n) if *n >= 0))
    {
        return Err(SCHEMA_ERROR.into());
    }
    Ok(())
}

fn verify(src: &Connection, path: &Path, layout: Layout, uid: u32) -> Result<(), String> {
    no_sidecars(path)?;
    let m = metadata(path)?;
    if m.uid() != uid || m.mode() & 0o7777 != 0o600 || m.len() < 512 {
        return Err(COPY_ERROR.into());
    }
    // Refuse WAL format before SQLite could create auxiliary files next to
    // an unrelated candidate. Never write to an existing snapshot.
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| COPY_ERROR)?;
    let mut header = [0; 20];
    file.read_exact(&mut header).map_err(|_| COPY_ERROR)?;
    if &header[..16] != b"SQLite format 3\0" || header[18..] != [1, 1] {
        return Err(COPY_ERROR.into());
    }
    let db = connect(path, false)?;
    same_file(path, &m)?;
    let tx = db.unchecked_transaction().map_err(err)?;
    if inspect(&tx, false)? != layout {
        return Err(COPY_ERROR.into());
    }
    let page_size: u64 = tx
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .map_err(err)?;
    let page_count: u64 = tx
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .map_err(err)?;
    if page_size.checked_mul(page_count) != Some(m.len()) {
        return Err(COPY_ERROR.into());
    }
    quick_check(&tx)?;
    legacy_rows(src, &tx, layout, false)?;
    tx.commit().map_err(err)?;
    db.close().map_err(|(_, e)| err(e))?;
    same_file(path, &m)?;
    no_sidecars(path)?;
    file.sync_all().map_err(|_| COPY_ERROR.into())
}

fn snapshot(src: &Connection, path: &Path, layout: Layout, uid: u32) -> Result<(), String> {
    no_sidecars(path)?;
    match create(path) {
        Ok(m) => {
            let mut dst = connect(path, true)?;
            same_file(path, &m)?;
            super::require_rollback_journal(&dst)?;
            let tx = dst
                .transaction_with_behavior(TransactionBehavior::Exclusive)
                .map_err(err)?;
            legacy_rows(src, &tx, layout, true)?;
            if layout == Layout::V1 {
                tx.execute_batch("PRAGMA user_version=1;").map_err(err)?;
            }
            tx.commit().map_err(err)?;
            dst.close().map_err(|(_, e)| err(e))?;
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(_) => return Err(COPY_ERROR.into()),
    }
    verify(src, path, layout, uid)?;
    sync_dir(path.parent().ok_or(FILE_ERROR)?)
}

#[cfg(test)]
fn open(path: &Path, established: bool) -> Result<Owner, String> {
    open_versioned(path, if established { 2 } else { 0 })
}

pub(super) fn open_versioned(path: &Path, established: u32) -> Result<Owner, String> {
    if established > 2 || path == Path::new(":memory:") || path.file_name().is_none() {
        return Err(FILE_ERROR.into());
    }
    let path = std::path::absolute(path).map_err(|_| FILE_ERROR)?;
    let dir = path.parent().ok_or(FILE_ERROR)?;
    if path == dir.join(SNAPSHOT) || path == dir.join(V1_SNAPSHOT) {
        return Err(FILE_ERROR.into());
    }
    let (fresh, original) = match path.symlink_metadata() {
        Ok(_) => (false, metadata(&path)?),
        Err(e) if established == 0 && e.kind() == ErrorKind::NotFound => {
            no_sidecars(&path)?;
            for name in [SNAPSHOT, V1_SNAPSHOT] {
                let candidate = dir.join(name);
                no_sidecars(&candidate)?;
                if !matches!(candidate.symlink_metadata(), Err(e) if e.kind() == ErrorKind::NotFound)
                {
                    return Err(FILE_ERROR.into());
                }
            }
            (true, create(&path).map_err(|_| FILE_ERROR)?)
        }
        Err(_) => return Err(FILE_ERROR.into()),
    };
    if !fresh && (original.len() < 512 || original.len() % 512 != 0) {
        return Err(FILE_ERROR.into());
    }
    let mut db = connect(&path, true)?;
    same_file(&path, &original)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Exclusive)
        .map_err(err)?;
    let layout = inspect(&tx, fresh)?;
    let version = match layout {
        Layout::Current => 2,
        Layout::V1 => 1,
        _ => 0,
    };
    if version < established {
        return Err(SCHEMA_ERROR.into());
    }
    let copy = dir.join(if layout == Layout::V1 {
        V1_SNAPSHOT
    } else {
        SNAPSHOT
    });
    if !fresh {
        let page_size: u64 = tx
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .map_err(err)?;
        if page_size == 0 || original.len() % page_size != 0 {
            return Err(FILE_ERROR.into());
        }
        quick_check(&tx)?;
    }
    if !layout.legacy_tables().is_empty() {
        snapshot(&tx, &copy, layout, original.uid())?;
    }
    tx.commit().map_err(err)?;
    // Changing journal_mode is only legal outside a transaction. Keep the
    // exclusive connection and revalidate under the actual migration lock.
    super::require_rollback_journal(&db)?;
    let owner = Owner::load_checked(db, |db| {
        same_file(&path, &original)?;
        if inspect(db, fresh)? != layout {
            return Err(SCHEMA_ERROR.into());
        }
        if !layout.legacy_tables().is_empty() {
            verify(db, &copy, layout, original.uid())?;
        }
        Ok(())
    })?;
    same_file(&path, &original)?;
    sync_dir(dir)?;
    Ok(owner)
}

#[cfg(test)]
mod tests {
    use super::super::{Budget, Grant, Limit, Request, DAY};
    use super::*;
    use std::{
        os::unix::fs::{symlink, DirBuilderExt},
        path::PathBuf,
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            mpsc, Arc,
        },
        time::{Instant, SystemTime, UNIX_EPOCH},
    };

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "flow-budget-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn db(&self) -> PathBuf {
            self.0.join("quota.sqlite")
        }
        fn copy(&self) -> PathBuf {
            self.0.join(SNAPSHOT)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            for name in ["quota.sqlite", SNAPSHOT, V1_SNAPSHOT, "other.sqlite"] {
                for suffix in ["", "-wal", "-shm", "-journal"] {
                    let _ = fs::remove_file(self.0.join(format!("{name}{suffix}")));
                }
            }
            let _ = fs::remove_dir(&self.0);
        }
    }

    fn legacy(path: &Path, apps: bool) {
        create(path).unwrap();
        let db = Connection::open(path).unwrap();
        let layout = if apps { Layout::Apps } else { Layout::Global };
        for &(_, sql) in layout.legacy_tables() {
            db.execute_batch(sql).unwrap();
        }
        db.execute_batch(
            "INSERT INTO policy VALUES(1,0,100,0);
             INSERT INTO daily VALUES(18,10),(19,85);",
        )
        .unwrap();
        if apps {
            db.execute_batch(
                "INSERT INTO app_policy VALUES('/a',0,50,0);
                 INSERT INTO app_daily VALUES('/a',19,43),('/removed',18,12);",
            )
            .unwrap();
        }
    }

    fn assert_legacy(path: &Path, apps: bool) {
        let db = connect(path, false).unwrap();
        quick_check(&db).unwrap();
        assert!(inspect(&db, false).unwrap() == if apps { Layout::Apps } else { Layout::Global });
        assert_eq!(
            db.query_row("SELECT used FROM daily WHERE day=19", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            85
        );
    }

    fn v1(path: &Path) {
        legacy(path, true);
        Connection::open(path)
            .unwrap()
            .execute_batch(
                "ALTER TABLE policy ADD COLUMN upload_rate INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE policy ADD COLUMN period TEXT NOT NULL DEFAULT 'day';
             ALTER TABLE app_policy ADD COLUMN upload_rate INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE app_policy ADD COLUMN period TEXT NOT NULL DEFAULT 'day';
             UPDATE policy SET upload_rate=500, period='month';
             UPDATE app_policy SET upload_rate=400, period='month';
             INSERT INTO app_policy VALUES('/upload',0,0,0,123,'day');
             PRAGMA user_version=1;",
            )
            .unwrap();
    }

    fn debit(bytes: usize) -> Request {
        Request {
            app: None,
            group: None,
            bytes,
            download: false,
            datagram: false,
            deadline: Instant::now() + Duration::from_secs(60),
            claim: Arc::new(AtomicBool::new(false)),
            reply: mpsc::channel().0,
        }
    }

    fn assert_main_used(f: &Fixture, expected: u64) {
        // Copy only the main file while the owner is idle but still open.
        // Closing the owner first could hide a WAL dependency.
        let copy = f.0.join("other.sqlite");
        fs::copy(f.db(), &copy).unwrap();
        no_sidecars(&copy).unwrap();
        let db = connect(&copy, false).unwrap();
        quick_check(&db).unwrap();
        let used: u64 = db
            .query_row("SELECT used FROM daily WHERE day=19", [], |r| r.get(0))
            .unwrap();
        assert_eq!(used, expected);
    }

    #[test]
    fn confirmed_debit_is_in_main_file_before_close() {
        for strict in [true, false] {
            let f = Fixture::new();
            let mut owner = if strict {
                open_versioned(&f.db(), 0).unwrap()
            } else {
                Owner::open(&f.db()).unwrap()
            };
            let sync: i64 = owner
                .db
                .query_row("PRAGMA synchronous", [], |r| r.get(0))
                .unwrap();
            assert_eq!(sync, 3);
            let time = 19 * DAY;
            owner
                .configure(
                    Limit {
                        quota: 200,
                        ..Limit::default()
                    },
                    time,
                )
                .unwrap();
            for bytes in [120, 70] {
                assert!(matches!(owner.batch(&[debit(bytes)], time).unwrap()[0],
                    Grant::Bytes(n, 19) if n == bytes));
            }
            assert!(open_versioned(&f.db(), 2).is_err());
            assert_main_used(&f, 190);
        }
    }

    #[test]
    fn recovered_wal_is_folded_into_main_before_new_grants() {
        let source = Fixture::new();
        drop(open_versioned(&source.db(), 0).unwrap());
        let old = Connection::open(source.db()).unwrap();
        old.execute_batch(
            "UPDATE policy SET quota=200;
             INSERT INTO daily VALUES(19,120);
             PRAGMA locking_mode=EXCLUSIVE;
             PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             UPDATE daily SET used=190 WHERE day=19;",
        )
        .unwrap();
        // Freeze the crash image without a clean close or a shared-memory index.
        let f = Fixture::new();
        fs::copy(source.db(), f.db()).unwrap();
        let frames = fs::copy(
            source.0.join("quota.sqlite-wal"),
            f.0.join("quota.sqlite-wal"),
        )
        .unwrap();
        assert!(frames > 32);
        drop(old);
        let mut owner = open_versioned(&f.db(), 2).unwrap();
        assert_eq!(owner.refresh(19 * DAY).unwrap().used, 190);
        assert!(open_versioned(&f.db(), 2).is_err());
        assert_main_used(&f, 190);
        assert!(matches!(
            owner.batch(&[debit(70)], 19 * DAY).unwrap()[0],
            Grant::Bytes(10, 19)
        ));
        assert_main_used(&f, 200);
        owner.db.execute_batch("PRAGMA query_only=ON;").unwrap();
        assert!(owner.batch(&[debit(1)], 20 * DAY).is_err());
        assert_eq!(owner.refresh(20 * DAY).unwrap().used, 0);
    }

    #[test]
    fn blocked_wal_conversion_refuses_ownership_without_losing_debits() {
        let f = Fixture::new();
        drop(open_versioned(&f.db(), 0).unwrap());
        let old = Connection::open(f.db()).unwrap();
        old.execute_batch(
            "PRAGMA journal_mode=WAL;
             INSERT INTO daily VALUES(19,190);
             BEGIN; SELECT * FROM daily;",
        )
        .unwrap();
        assert!(open_versioned(&f.db(), 2).is_err());
        assert!(Owner::open(&f.db()).is_err());
        let contender = Connection::open(f.db()).unwrap();
        contender.busy_timeout(Duration::ZERO).unwrap();
        assert!(super::super::require_rollback_journal(&contender).is_err());
        drop(contender);
        drop(old);
        let mut owner = open_versioned(&f.db(), 2).unwrap();
        assert_eq!(owner.refresh(19 * DAY).unwrap().used, 190);
        // SQLite reports success but returns 'memory' for a nonconvertible DB.
        assert!(
            super::super::require_rollback_journal(&Connection::open_in_memory().unwrap()).is_err()
        );
    }

    #[test]
    fn versioned_open_checks_marker_before_creation_or_migration() {
        let f = Fixture::new();
        for marker in [1, 2, 3] {
            assert!(Budget::open_versioned(&f.db(), marker).is_err());
            assert!(!f.db().exists());
        }
        legacy(&f.db(), true);
        assert!(open_versioned(&f.db(), 1).is_err());
        assert!(!f.copy().exists());
        assert_legacy(&f.db(), true);
        let fresh = Fixture::new();
        let owner = open_versioned(&fresh.db(), 0).unwrap();
        assert!(inspect(&owner.db, false).unwrap() == Layout::Current);
        assert!(!fresh.copy().exists() && !fresh.0.join(V1_SNAPSHOT).exists());
    }

    #[test]
    fn v1_upgrade_preserves_both_ledgers_and_rejects_restored_v1_after_v2_marker() {
        for marker in [0, 1] {
            let f = Fixture::new();
            v1(&f.db());
            let copy = f.0.join(V1_SNAPSHOT);
            assert!(Budget::open_persistent(&f.db(), true).is_err());
            assert!(!copy.exists());
            let mut owner = open_versioned(&f.db(), marker).unwrap();
            assert!(inspect(&owner.db, false).unwrap() == Layout::Current);
            assert!(!f.copy().exists());
            assert!(owner.group_limits(19 * DAY).unwrap().is_empty());
            let global = owner.refresh(19 * DAY).unwrap();
            assert_eq!((global.used, global.upload_rate), (95, 500));
            let apps = owner.app_limits(19 * DAY).unwrap();
            assert_eq!((apps["/a"].used, apps["/a"].upload_rate), (43, 400));
            assert_eq!(apps["/upload"].upload_rate, 123);
            assert_eq!(
                owner
                    .used(Some("/removed"), 18, super::super::Period::Day)
                    .unwrap(),
                12
            );
            assert_eq!(metadata(&copy).unwrap().mode() & 0o7777, 0o600);
            no_sidecars(&copy).unwrap();
            {
                let snapshot = connect(&copy, false).unwrap();
                assert!(inspect(&snapshot, false).unwrap() == Layout::V1);
                legacy_rows(&owner.db, &snapshot, Layout::V1, false).unwrap();
            }
            drop(owner);
            drop(open_versioned(&f.db(), 2).unwrap());
            // Simulate replacement of a confirmed v2 file with the exact v1 snapshot.
            fs::copy(&copy, f.db()).unwrap();
            assert!(Budget::open_versioned(&f.db(), 2).is_err());
            assert!(inspect(&connect(&f.db(), false).unwrap(), false).unwrap() == Layout::V1);
        }
    }

    #[test]
    fn v1_snapshot_reuse_requires_matching_version_all_rows_and_no_sidecars() {
        for mutation in [
            "UPDATE policy SET period='day'",
            "UPDATE app_policy SET upload_rate=1",
            "DELETE FROM app_daily WHERE app='/removed'",
            "UPDATE daily SET used=86 WHERE day=19",
            "PRAGMA user_version=2",
        ] {
            let f = Fixture::new();
            v1(&f.db());
            let copy = f.0.join(V1_SNAPSHOT);
            v1(&copy);
            Connection::open(&copy)
                .unwrap()
                .execute_batch(mutation)
                .unwrap();
            let before = fs::read(&copy).unwrap();
            assert!(open_versioned(&f.db(), 1).is_err());
            assert_eq!(fs::read(&copy).unwrap(), before);
            assert!(inspect(&connect(&f.db(), false).unwrap(), false).unwrap() == Layout::V1);
        }
        let f = Fixture::new();
        v1(&f.db());
        let copy = f.0.join(V1_SNAPSHOT);
        v1(&copy);
        let before = metadata(&copy).unwrap();
        drop(open_versioned(&f.db(), 1).unwrap());
        same_file(&copy, &before).unwrap();
        let stale = Fixture::new();
        v1(&stale.db());
        create(&stale.0.join(format!("{V1_SNAPSHOT}-wal"))).unwrap();
        assert!(open_versioned(&stale.db(), 1).is_err());
        assert!(!stale.0.join(V1_SNAPSHOT).exists());
    }

    #[test]
    fn established_requires_existing_nonempty_current_database() {
        let f = Fixture::new();
        assert!(Budget::open_persistent(&f.db(), true).is_err());
        assert!(!f.db().exists());
        create(&f.db()).unwrap();
        for established in [false, true] {
            assert!(open(&f.db(), established).is_err());
            assert_eq!(f.db().metadata().unwrap().len(), 0);
        }
        let fresh = Fixture::new();
        drop(open(&fresh.db(), false).unwrap());
        assert!(!fresh.copy().exists());
        drop(open(&fresh.db(), true).unwrap());
        let file = OpenOptions::new().write(true).open(fresh.db()).unwrap();
        file.set_len(file.metadata().unwrap().len() - 1).unwrap();
        drop(file);
        assert!(open(&fresh.db(), true).is_err());
        assert!(!fresh.copy().exists());
        let missing_policy = Fixture::new();
        let owner = open(&missing_policy.db(), false).unwrap();
        owner.db.execute("DELETE FROM policy", []).unwrap();
        drop(owner);
        assert!(open(&missing_policy.db(), true).is_err());
        assert!(open(&missing_policy.db(), false).is_err());
    }

    #[test]
    fn legacy_snapshot_is_independent_and_reopening_never_restores_credit() {
        for apps in [false, true] {
            let f = Fixture::new();
            legacy(&f.db(), apps);
            assert!(open(&f.db(), true).is_err());
            assert!(!f.copy().exists());
            assert_legacy(&f.db(), apps);
            let mut owner = open(&f.db(), false).unwrap();
            assert!(inspect(&owner.db, false).unwrap() == Layout::Current);
            assert!(!f.0.join(V1_SNAPSHOT).exists());
            assert_eq!(metadata(&f.copy()).unwrap().mode() & 0o7777, 0o600);
            no_sidecars(&f.copy()).unwrap();
            assert_legacy(&f.copy(), apps);
            assert!(open(&f.db(), true).is_err());
            assert_eq!(owner.refresh(19 * DAY).unwrap().used, 85);
            let request = Request {
                app: Some("/a".into()),
                group: None,
                bytes: 100,
                download: false,
                datagram: false,
                deadline: Instant::now() + Duration::from_secs(60),
                claim: Arc::new(AtomicBool::new(false)),
                reply: mpsc::channel().0,
            };
            let grant = owner.batch(&[request], 19 * DAY).unwrap()[0];
            let remaining = if apps { 7 } else { 15 };
            assert!(matches!(grant, Grant::Bytes(n, 19) if n == remaining));
            drop(owner);
            for established in [false, true] {
                let mut reopened = open(&f.db(), established).unwrap();
                assert_eq!(
                    reopened.refresh(19 * DAY).unwrap().used,
                    85 + remaining as u64
                );
                if apps {
                    assert_eq!(reopened.app_limits(19 * DAY).unwrap()["/a"].used, 50);
                }
            }
            assert_legacy(&f.copy(), apps);
        }
    }

    #[test]
    fn restart_reuses_only_an_exact_complete_legacy_snapshot() {
        for mutation in [
            "UPDATE daily SET used=86 WHERE day=19",
            "UPDATE policy SET quota=90",
            "UPDATE app_policy SET rate=1",
            "DELETE FROM app_daily WHERE app='/removed'",
            "INSERT INTO daily VALUES(20,1)",
            "ALTER TABLE app_policy ADD COLUMN extra TEXT",
        ] {
            let f = Fixture::new();
            legacy(&f.db(), true);
            legacy(&f.copy(), true);
            Connection::open(f.copy())
                .unwrap()
                .execute_batch(mutation)
                .unwrap();
            let bytes = fs::read(f.copy()).unwrap();
            assert!(open(&f.db(), false).is_err());
            assert_eq!(fs::read(f.copy()).unwrap(), bytes);
            assert_legacy(&f.db(), true);
        }
        let f = Fixture::new();
        legacy(&f.db(), true);
        legacy(&f.copy(), true);
        let before = metadata(&f.copy()).unwrap();
        drop(open(&f.db(), false).unwrap());
        same_file(&f.copy(), &before).unwrap();
        assert_legacy(&f.copy(), true);
    }

    #[test]
    fn collisions_links_and_unknown_schema_fail_without_repair() {
        let f = Fixture::new();
        legacy(&f.db(), false);
        create(&f.copy()).unwrap();
        assert!(open(&f.db(), false).is_err());
        assert_eq!(f.copy().metadata().unwrap().len(), 0);
        assert_legacy(&f.db(), false);
        let unsafe_mode = Fixture::new();
        legacy(&unsafe_mode.db(), true);
        legacy(&unsafe_mode.copy(), true);
        fs::set_permissions(unsafe_mode.copy(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open(&unsafe_mode.db(), false).is_err());
        assert_eq!(metadata(&unsafe_mode.copy()).unwrap().mode() & 0o777, 0o644);
        assert_legacy(&unsafe_mode.db(), true);
        let stale = Fixture::new();
        legacy(&stale.db(), true);
        create(&stale.0.join(format!("{SNAPSHOT}-journal"))).unwrap();
        assert!(open(&stale.db(), false).is_err());
        assert!(!stale.copy().exists());
        assert_legacy(&stale.db(), true);
        let link = Fixture::new();
        legacy(&link.db(), false);
        let other = link.0.join("other.sqlite");
        legacy(&other, false);
        symlink(&other, link.copy()).unwrap();
        assert!(open(&link.db(), false).is_err());
        assert_legacy(&link.db(), false);
        assert_legacy(&other, false);
        let primary = Fixture::new();
        symlink(&other, primary.db()).unwrap();
        assert!(open(&primary.db(), false).is_err());
        assert!(open(&primary.db(), true).is_err());
        assert!(!primary.copy().exists());
        let foreign = Fixture::new();
        legacy(&foreign.db(), false);
        Connection::open(foreign.db())
            .unwrap()
            .execute_batch("ALTER TABLE policy ADD COLUMN unknown INTEGER;")
            .unwrap();
        let bytes = fs::read(foreign.db()).unwrap();
        assert!(open(&foreign.db(), false).is_err());
        assert!(!foreign.copy().exists());
        assert_eq!(fs::read(foreign.db()).unwrap(), bytes);
    }
}
