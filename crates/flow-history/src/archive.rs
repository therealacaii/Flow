use crate::{err, now, Bucket, History, MONTH};
use rusqlite::{params, Connection, OpenFlags};
use std::{collections::HashSet, path::Path, time::Duration};

const SCHEMA_ERROR: &str = "unsupported or incomplete history database";
const VERSION: i64 = 1;
const MAX_ROWS: usize = 257;
// Real owners receive positive integer keys. Do not copy long executable
// paths into the primary key and retention index of every minute.
const ALL: i64 = -1;
const UNKNOWN: i64 = 0;

const TRAFFIC: &str = "
    CREATE TABLE traffic(
        name TEXT NOT NULL, minute INTEGER NOT NULL,
        rx INTEGER NOT NULL, tx INTEGER NOT NULL, mask INTEGER NOT NULL,
        PRIMARY KEY(name,minute)) WITHOUT ROWID;
    CREATE INDEX retention ON traffic(minute);";

const PAYLOAD: &str = "
    CREATE TABLE payload_owner(
        id INTEGER PRIMARY KEY CHECK(id>0),
        app TEXT NOT NULL UNIQUE CHECK(length(app)>0));
    CREATE TABLE payload(
        owner INTEGER NOT NULL CHECK(owner>=-1),
        minute INTEGER NOT NULL CHECK(minute>=0 AND minute%60=0),
        rx INTEGER NOT NULL CHECK(typeof(rx)='integer' AND rx>=0),
        tx INTEGER NOT NULL CHECK(typeof(tx)='integer' AND tx>=0),
        mask INTEGER NOT NULL CHECK(mask>0 AND mask<(1<<60)),
        PRIMARY KEY(owner,minute)) WITHOUT ROWID;
    CREATE INDEX payload_retention ON payload(minute);
    PRAGMA user_version=1;";

fn connect(path: &Path, read_only: bool) -> Result<Connection, String> {
    let access = if read_only {
        if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return Err("history file unavailable".into());
        }
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE
    };
    // SQLITE_OPEN_NOFOLLOW (SQLite >= 3.31). No URI interpretation, including
    // mode=memory or immutable=1, which could bypass the live WAL.
    let flags = access | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::from_bits_retain(0x0100_0000);
    let db = Connection::open_with_flags(path, flags).map_err(err)?;
    db.busy_timeout(Duration::from_millis(50)).map_err(err)?;
    db.execute_batch("PRAGMA trusted_schema=OFF;")
        .map_err(err)?;
    Ok(db)
}

#[derive(Clone, Copy, PartialEq)]
enum Schema {
    Empty,
    Interfaces,
    Current,
}

fn schema(db: &Connection) -> Result<Schema, String> {
    let version: i64 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(err)?;
    let objects: String = db
        .query_row(
            "SELECT coalesce(group_concat(kind,','),'') FROM
         (SELECT type||':'||name AS kind FROM sqlite_master
          WHERE name NOT GLOB 'sqlite_*' ORDER BY name)",
            [],
            |r| r.get(0),
        )
        .map_err(err)?;
    let layout = match (version, objects.as_str()) {
        (0, "") => return Ok(Schema::Empty),
        (0, "index:retention,table:traffic") => Schema::Interfaces,
        (VERSION, "table:payload,table:payload_owner,index:payload_retention,index:retention,table:traffic") => Schema::Current,
        _ => return Err(SCHEMA_ERROR.into()),
    };
    for (table, expected) in [
        (
            "traffic",
            "name:TEXT:1,minute:INTEGER:2,rx:INTEGER:0,tx:INTEGER:0,mask:INTEGER:0",
        ),
        (
            "payload",
            "owner:INTEGER:1,minute:INTEGER:2,rx:INTEGER:0,tx:INTEGER:0,mask:INTEGER:0",
        ),
        ("payload_owner", "id:INTEGER:1,app:TEXT:0"),
    ] {
        if layout == Schema::Interfaces && table != "traffic" {
            break;
        }
        let actual: String = db
            .query_row(
                "SELECT group_concat(name||':'||upper(type)||':'||pk,',') FROM
             (SELECT name,type,pk FROM pragma_table_xinfo(?1) ORDER BY cid)",
                [table],
                |r| r.get(0),
            )
            .map_err(err)?;
        if actual != expected {
            return Err(SCHEMA_ERROR.into());
        }
    }
    Ok(layout)
}

pub fn check_app(app: &str) -> Result<(), String> {
    if !app.is_empty()
        && (app.len() > 4095
            || !app.starts_with('/')
            || app.trim() != app
            || app.chars().any(char::is_control)
            || app.split('/').skip(1).any(|s| matches!(s, "" | "." | "..")))
    {
        return Err("expected a canonical absolute executable path".into());
    }
    Ok(())
}

pub(super) fn minute_end(at: u64) -> Result<u64, String> {
    (at / 60 * 60)
        .checked_add(60)
        .filter(|end| *end <= i64::MAX as u64)
        .ok_or_else(|| "time overflow".into())
}

/// Validated half-open interval and its optional equal-length predecessor.
pub struct HistoryRange {
    start: u64,
    end: u64,
    previous: Option<u64>,
    bucket: u64,
}

impl HistoryRange {
    pub fn new(seconds: u64, end: Option<u64>) -> Result<Self, String> {
        Self::at(now()?, seconds, end)
    }

    pub(super) fn at(at: u64, seconds: u64, end: Option<u64>) -> Result<Self, String> {
        let latest = minute_end(at)?;
        let cutoff = latest.saturating_sub(MONTH);
        let end = end.unwrap_or(latest);
        if !(60..=MONTH).contains(&seconds)
            || !seconds.is_multiple_of(60)
            || !end.is_multiple_of(60)
            || end > latest
        {
            return Err("invalid history interval".into());
        }
        let start = end
            .checked_sub(seconds)
            .filter(|s| *s >= cutoff)
            .ok_or("history outside retention")?;
        Ok(Self {
            start,
            end,
            previous: start.checked_sub(seconds).filter(|p| *p >= cutoff),
            bucket: if seconds > 86400 { 3600 } else { 60 },
        })
    }

    pub fn start(&self) -> u64 {
        self.start
    }

    pub fn end(&self) -> u64 {
        self.end
    }

    pub fn bucket(&self) -> u64 {
        self.bucket
    }

    pub fn comparable(&self) -> bool {
        self.previous.is_some()
    }
}

pub(super) fn prune_all(db: &Connection, at: u64) -> Result<(), String> {
    let cutoff = minute_end(at)?.saturating_sub(MONTH);
    db.execute("DELETE FROM traffic WHERE minute<?1", [cutoff])
        .map_err(err)?;
    prune_payload(db, cutoff)
}

fn prune_payload(db: &Connection, cutoff: u64) -> Result<(), String> {
    db.execute("DELETE FROM payload WHERE minute<?1", [cutoff])
        .map_err(err)?;
    db.execute(
        "DELETE FROM payload_owner WHERE NOT EXISTS(
            SELECT 1 FROM payload WHERE owner=payload_owner.id)",
        [],
    )
    .map_err(err)?;
    Ok(())
}

impl History {
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut db = connect(path, false)?;
        schema(&db)?; // Reject foreign databases before changing their journal mode.
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
            .map_err(err)?;
        let tx = db.transaction().map_err(err)?;
        let layout = schema(&tx)?;
        if layout == Schema::Empty {
            tx.execute_batch(TRAFFIC).map_err(err)?;
        }
        if layout != Schema::Current {
            tx.execute_batch(PAYLOAD).map_err(err)?;
        }
        prune_payload(&tx, minute_end(now()?)?.saturating_sub(MONTH))?;
        tx.commit().map_err(err)?;
        Ok(Self::connected(db, false, true))
    }

    /// Dedicated background connection. Never creates or migrates the database.
    /// SQLite may still need its shared WAL sidecars. A legacy interface-only
    /// database has no application results.
    pub fn reader(path: &Path) -> Result<Self, String> {
        let db = connect(path, true)?;
        db.execute_batch("PRAGMA query_only=ON;").map_err(err)?;
        let snapshot = db.unchecked_transaction().map_err(err)?;
        let layout = schema(&snapshot)?;
        snapshot.commit().map_err(err)?;
        if layout == Schema::Empty {
            return Err(SCHEMA_ERROR.into());
        }
        Ok(Self::connected(db, true, layout == Schema::Current))
    }

    fn connected(db: Connection, read_only: bool, has_payload: bool) -> Self {
        Self {
            db,
            previous: None,
            last_cleanup: None,
            payload_cleanup: None,
            read_only,
            has_payload,
        }
    }

    /// Call once per minute even while sampling is paused. This never changes
    /// the interface baseline or creates observations for the elapsed time.
    pub fn expire(&mut self) -> Result<(), String> {
        self.expire_at(now()?)
    }

    pub(super) fn expire_at(&mut self, at: u64) -> Result<(), String> {
        if self.read_only {
            return Err("history is read-only".into());
        }
        let tx = self.db.transaction().map_err(err)?;
        prune_all(&tx, at)?;
        tx.commit().map_err(err)?;
        self.last_cleanup = Some(at);
        self.payload_cleanup = Some(at / 60);
        Ok(())
    }

    /// Opt-in only: the caller supplies previously measured payload deltas.
    /// Each call is additive. Repeated seconds share one coverage bit.
    pub fn record_payload(&mut self, at: u64, delta: &[(String, u64, u64)]) -> Result<(), String> {
        if delta.is_empty() {
            return Ok(());
        }
        if self.read_only {
            return Err("history is read-only".into());
        }
        if delta.len() > MAX_ROWS || at > i64::MAX as u64 {
            return Err("invalid payload frame size or timestamp".into());
        }
        let mut names = HashSet::with_capacity(delta.len());
        let (mut rx, mut tx) = (0u64, 0u64);
        for (app, r, t) in delta {
            check_app(app)?;
            if !names.insert(app.as_str()) {
                return Err("duplicate payload owner".into());
            }
            rx = rx.checked_add(*r).ok_or("receive total overflow")?;
            tx = tx.checked_add(*t).ok_or("send total overflow")?;
        }
        if rx.max(tx) > i64::MAX as u64 {
            return Err("payload frame exceeds SQLite integer range".into());
        }
        let minute = at / 60 * 60;
        let mask = 1i64 << (at % 60);
        // Use the writer's UTC clock for retention, not the timestamp of a
        // delayed frame. Never persist expired owner names even transiently.
        let wall = now()?;
        let cutoff = minute_end(wall)?.saturating_sub(MONTH);
        let cleanup = self.payload_cleanup != Some(wall / 60);
        if minute < cutoff && !cleanup {
            return Ok(());
        }
        let transaction = self.db.transaction().map_err(err)?;
        if minute >= cutoff {
            let mut add = transaction
                .prepare_cached(
                    "INSERT INTO payload_owner(app) VALUES(?1) ON CONFLICT(app) DO NOTHING",
                )
                .map_err(err)?;
            let mut owner = transaction
                .prepare_cached("SELECT id FROM payload_owner WHERE app=?1")
                .map_err(err)?;
            let mut insert = transaction
                .prepare_cached(
                    "INSERT INTO payload(owner,minute,rx,tx,mask) VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(owner,minute) DO UPDATE SET
                    rx=rx+excluded.rx, tx=tx+excluded.tx, mask=mask|excluded.mask
                 WHERE rx<=9223372036854775807-excluded.rx
                   AND tx<=9223372036854775807-excluded.tx",
                )
                .map_err(err)?;
            let mut write = |key: i64, r: u64, t: u64| -> Result<(), String> {
                if insert
                    .execute(params![key, minute, r, t, mask])
                    .map_err(err)?
                    != 1
                {
                    return Err("payload minute overflow or incomplete write".into());
                }
                Ok(())
            };
            for (app, r, t) in delta {
                let key = if app.is_empty() {
                    UNKNOWN
                } else {
                    add.execute([app]).map_err(err)?;
                    let id: i64 = owner.query_row([app], |row| row.get(0)).map_err(err)?;
                    if id <= 0 {
                        return Err(SCHEMA_ERROR.into());
                    }
                    id
                };
                write(key, *r, *t)?;
            }
            write(ALL, rx, tx)?;
        }
        if cleanup {
            prune_payload(&transaction, cutoff)?;
        }
        transaction.commit().map_err(err)?;
        if cleanup {
            self.payload_cleanup = Some(wall / 60);
        }
        Ok(())
    }

    /// None selects the rollup; Some("") selects only unidentified owners.
    pub fn payload_history(&self, seconds: u64, app: Option<&str>) -> Result<Vec<Bucket>, String> {
        let end = minute_end(now()?)?;
        let length = seconds.min(MONTH).div_ceil(60) * 60;
        let width = if seconds > 86400 { 3600 } else { 60 };
        self.series(end.saturating_sub(length), end, width, true, app, None)
    }

    pub fn payload_apps(&self) -> Result<Vec<String>, String> {
        if !self.has_payload {
            return Ok(Vec::new());
        }
        let end = minute_end(now()?)?;
        let mut query = self
            .db
            .prepare_cached(
                "SELECT app FROM payload_owner WHERE EXISTS(
                SELECT 1 FROM payload WHERE owner=payload_owner.id AND minute>=?1 AND minute<?2)
             ORDER BY app LIMIT 256",
            )
            .map_err(err)?;
        let mut rows = query
            .query(params![end.saturating_sub(MONTH), end])
            .map_err(err)?;
        let mut apps = Vec::new();
        while let Some(row) = rows.next().map_err(err)? {
            let app: String = row.get(0).map_err(err)?;
            if app.is_empty() {
                return Err(SCHEMA_ERROR.into());
            }
            check_app(&app)?;
            apps.push(app);
        }
        Ok(apps)
    }

    /// Two adjacent minute-aligned windows in one SELECT, hence one snapshot.
    /// Both intervals are half-open and the current one includes this minute.
    pub fn compare(
        &self,
        seconds: u64,
        payload: bool,
        name: Option<&str>,
    ) -> Result<(Vec<Bucket>, Vec<Bucket>), String> {
        self.compare_at(now()?, seconds, payload, name)
    }

    pub(super) fn compare_at(
        &self,
        at: u64,
        seconds: u64,
        payload: bool,
        name: Option<&str>,
    ) -> Result<(Vec<Bucket>, Vec<Bucket>), String> {
        self.compare_range(&HistoryRange::at(at, seconds, None)?, payload, name)
    }

    /// One ordered SELECT keeps both sparse series in the same SQLite snapshot.
    pub fn compare_range(
        &self,
        range: &HistoryRange,
        payload: bool,
        name: Option<&str>,
    ) -> Result<(Vec<Bucket>, Vec<Bucket>), String> {
        let mut rows = self.series(
            range.previous.unwrap_or(range.start),
            range.end,
            range.bucket,
            payload,
            name,
            Some(range.start),
        )?;
        if !range.comparable() {
            return Ok((rows, Vec::new()));
        }
        let current = rows.split_off(rows.partition_point(|b| b.time < range.start));
        Ok((current, rows))
    }
}
