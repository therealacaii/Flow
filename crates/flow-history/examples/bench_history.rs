//! Linux container only. Run explicitly with:
//! cargo run --release -p flow-history --example bench_history -- [--smoke]
//! Uses synthetic data only. No sampling, user paths or cache eviction.

use flow_history::{Bucket, History, HistoryRange};
use rusqlite::{params, Connection};
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    sync::Barrier,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const DAY: u64 = 86_400;
const MONTH: u64 = 30 * DAY;
const LOW: u64 = (1 << 30) - 1;
const HIGH: u64 = LOW << 30;

struct Scratch(PathBuf);

impl Scratch {
    #[cfg(target_os = "linux")]
    fn new() -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        // Atomic mkdir, never reuse a pre-existing directory or follow TMPDIR.
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = PathBuf::from(format!("/tmp/flow-l7-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    #[cfg(not(target_os = "linux"))]
    fn new() -> Result<Self> {
        Err("run this example in a disposable Linux container".into())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        for name in [
            "archive.db-wal",
            "archive.db-shm",
            "archive.db-journal",
            "archive.db",
        ] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

fn unix() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

struct Link {
    name: String,
    weight: u64,
    mask: u64,
}

struct Fixture {
    count: u64,
    minutes: u64,
    last: u64,
    links: Vec<Link>,
}

impl Fixture {
    fn new(count: u64, minutes: u64) -> Result<Self> {
        // Odd/even interfaces cover opposite halves of the same minute.
        // The extra row is the union, never another physical interface.
        let mut links: Vec<_> = (1..=count)
            .map(|i| Link {
                name: format!("eth{i:03}"),
                weight: i,
                mask: if i % 2 == 1 { LOW } else { HIGH },
            })
            .collect();
        links.push(Link {
            name: String::new(),
            weight: links.iter().map(|l| l.weight).sum(),
            mask: links.iter().fold(0, |mask, l| mask | l.mask),
        });
        Ok(Self {
            count,
            minutes,
            last: unix()? / 60 * 60,
            links,
        })
    }

    fn first(&self) -> u64 {
        self.last - (self.minutes - 1) * 60
    }

    fn seed(&self, db: &mut Connection) -> Result<()> {
        // Bound the dirty working set and WAL growth during fixture creation.
        for base in (0..self.minutes).step_by(1440) {
            let tx = db.transaction()?;
            {
                let mut insert = tx.prepare_cached(
                    "INSERT INTO traffic(name,minute,rx,tx,mask) VALUES(?1,?2,?3,?4,?5)",
                )?;
                for m in base..(base + 1440).min(self.minutes) {
                    for l in &self.links {
                        insert.execute(params![
                            l.name,
                            self.first() + m * 60,
                            1000 * l.weight,
                            37 * l.weight,
                            l.mask
                        ])?;
                    }
                }
            }
            tx.commit()?;
        }
        let busy: i64 = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        assert_eq!(busy, 0, "seed checkpoint blocked");
        Ok(())
    }

    fn write(&self, db: &mut Connection) -> Result<Span> {
        let start = Instant::now();
        let tx = db.transaction()?;
        {
            // Same UPSERT as History::record. Repeat covered observations
            // at seconds 0 and 30; only byte totals may grow.
            let mut upsert = tx.prepare_cached(
                "INSERT INTO traffic VALUES (?1,?2,?3,?4,?5)
                 ON CONFLICT(name,minute) DO UPDATE SET
                 rx=rx+excluded.rx, tx=tx+excluded.tx, mask=mask|excluded.mask",
            )?;
            for l in &self.links {
                upsert.execute(params![
                    l.name,
                    self.last,
                    l.weight,
                    2 * l.weight,
                    l.mask & (1 | (1 << 30))
                ])?;
            }
        }
        tx.commit()?;
        Ok(Span {
            start,
            end: Instant::now(),
        })
    }

    // Check the entire fixture even when the rolling API window has advanced
    // since seeding. Keep this table scan outside the timing series.
    fn check_totals(&self, db: &Connection, version: u64) -> Result<()> {
        let weight = self.count * (self.count + 1) / 2;
        let rx = weight * (1000 * self.minutes + version);
        let tx = weight * (37 * self.minutes + 2 * version);
        let mut statement =
            db.prepare("SELECT count(*),sum(rx),sum(tx) FROM traffic WHERE (name='')=?1")?;
        for (union, rows) in [(false, self.count * self.minutes), (true, self.minutes)] {
            let actual: (u64, u64, u64) =
                statement.query_row([union], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            assert_eq!(actual, (rows, rx, tx), "incorrect physical or union totals");
        }
        println!(
            "verified_full_rows={} rx={rx} tx={tx}",
            (self.count + 1) * self.minutes
        );
        Ok(())
    }

    // Validate the actual exclusive end chosen before the SELECT. A slow
    // seed or reader may cross a minute; never infer its bounds from its rows.
    fn verify(&self, read: &Read, seconds: u64, id: u64, versions: std::ops::RangeInclusive<u64>) {
        assert!(
            read.before >= self.last && read.after >= read.before,
            "clock moved backwards"
        );
        let end = read.range.end();
        let start = end - seconds;
        assert!(end.is_multiple_of(60));
        assert!((read.before / 60 + 1..=read.after / 60 + 1).contains(&(end / 60)));
        assert_eq!(read.range.start(), start);
        assert!(
            start <= self.last,
            "fixture aged out of the selected period"
        );
        assert_eq!(read.range.bucket(), if seconds == DAY { 60 } else { 3600 });
        assert_eq!(read.range.comparable(), seconds == DAY);
        self.verify_period(&read.rows, start..end, id, &versions);
        if seconds == DAY {
            self.verify_period(&read.previous, start - seconds..start, id, &versions);
        } else {
            assert!(read.previous.is_empty(), "previous month outside retention");
        }
    }

    fn verify_period(
        &self,
        rows: &[Bucket],
        period: std::ops::Range<u64>,
        id: u64,
        versions: &std::ops::RangeInclusive<u64>,
    ) {
        let weight = if id == 0 {
            self.count * (self.count + 1) / 2
        } else {
            id
        };
        let coverage = if id == 0 { 60 } else { 30 };
        let width = if period.end - period.start == DAY {
            60
        } else {
            3600
        };
        let first = self.first().max(period.start);
        let end = (self.last + 60).min(period.end);
        if first >= end {
            assert!(rows.is_empty(), "unexpected coverage outside fixture");
            return;
        }
        let mut time = period.start + (first - period.start) / width * width;
        assert_eq!(rows.len() as u64, (end - time).div_ceil(width));
        for row in rows {
            assert_eq!(row.time, time, "missing or duplicated bucket");
            let minutes = ((time + width).min(end) - time.max(first)) / 60;
            assert_eq!(row.samples, minutes * coverage, "double-counted coverage");
            let version = if (time..time + width).contains(&self.last) {
                let v = row.rx / weight - minutes * 1000;
                assert!(versions.contains(&v), "stale or uncommitted version {v}");
                v
            } else {
                0
            };
            assert_eq!(row.rx, weight * (1000 * minutes + version));
            assert_eq!(row.tx, weight * (37 * minutes + 2 * version));
            time += width;
        }
    }
}

struct Span {
    start: Instant,
    end: Instant,
}

impl Span {
    fn elapsed(&self) -> Duration {
        self.end - self.start
    }
}

struct Read {
    before: u64,
    after: u64,
    span: Span,
    range: HistoryRange,
    rows: Vec<Bucket>,
    previous: Vec<Bucket>,
}

fn query(history: &History, seconds: u64, name: Option<&str>) -> Result<Read> {
    let before = unix()?;
    let start = Instant::now();
    let range = HistoryRange::new(seconds, None)?;
    let (rows, previous) = history.compare_range(&range, false, name)?;
    let span = Span {
        start,
        end: Instant::now(),
    };
    Ok(Read {
        before,
        after: unix()?,
        span,
        range,
        rows,
        previous,
    })
}

fn report(label: &str, mut values: Vec<Duration>) {
    let raw: Vec<_> = values.iter().map(Duration::as_nanos).collect();
    println!("raw_ns {label} {raw:?}");
    values.sort_unstable();
    let n = values.len();
    let ms = |p: usize| values[(p * n).div_ceil(100) - 1].as_secs_f64() * 1000.0;
    println!(
        "{label} n={n} p50_ms={:.4} p95_ms={:.4} p99_ms={:.4} min_ms={:.4} max_ms={:.4}",
        ms(50),
        ms(95),
        ms(99),
        values[0].as_secs_f64() * 1000.0,
        ms(100)
    );
}

fn writer(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.busy_timeout(Duration::from_millis(50))?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY;",
    )?;
    Ok(db)
}

fn run(count: u64, minutes: u64, repeats: usize) -> Result<()> {
    let scratch = Scratch::new()?;
    let path = scratch.0.join("archive.db");
    drop(History::open(&path)?); // schema comes from the production crate
    let mut db = writer(&path)?;
    let fixture = Fixture::new(count, minutes)?;
    let seed_start = Instant::now();
    fixture.seed(&mut db)?;
    println!(
        "interfaces={count} minutes={minutes} physical_rows={} union_rows={minutes} db_bytes={} seed_s={:.3}",
        count * minutes, fs::metadata(&path)?.len(), seed_start.elapsed().as_secs_f64()
    );
    let history = History::reader(&path)?;
    for (period, seconds) in [("day", DAY), ("month", MONTH)] {
        for (scope, name, id) in [("union", None, 0), ("one", Some("eth001"), 1)] {
            let label = format!("{period}/{scope}");
            let first = query(&history, seconds, name)?;
            fixture.verify(&first, seconds, id, 0..=0);
            println!(
                "{label} first_ns={} shift_minutes={} buckets={} rx={} tx={} samples={} previous_buckets={} previous_samples={}",
                first.span.elapsed().as_nanos(),
                (first.range.end() - fixture.last - 60) / 60,
                first.rows.len(),
                first.rows.iter().map(|b| b.rx).sum::<u64>(),
                first.rows.iter().map(|b| b.tx).sum::<u64>(),
                first.rows.iter().map(|b| b.samples).sum::<u64>(),
                first.previous.len(),
                first.previous.iter().map(|b| b.samples).sum::<u64>()
            );
            let mut times = Vec::with_capacity(repeats);
            for _ in 0..repeats {
                let read = query(&history, seconds, name)?;
                fixture.verify(&read, seconds, id, 0..=0);
                times.push(read.span.elapsed());
            }
            report(&format!("{label}/repeat"), times);
        }
    }

    let mut version = 0;
    let mut writes = Vec::with_capacity(repeats);
    for _ in 0..repeats {
        writes.push(fixture.write(&mut db)?.elapsed());
        version += 1;
    }
    report("writer/alone", writes);

    // A real WAL snapshot stays open through each commit. Independently
    // measure how often the public query actually overlaps the writer.
    let mut observer = Connection::open(&path)?;
    let latest = |db: &Connection| {
        db.query_row(
            "SELECT rx FROM traffic WHERE name='' AND minute=?1",
            [fixture.last],
            |r| r.get::<_, u64>(0),
        )
    };
    for (period, seconds) in [("day", DAY), ("month", MONTH)] {
        let mut reads = Vec::with_capacity(repeats);
        let mut writes = Vec::with_capacity(repeats);
        let mut overlap = 0;
        for _ in 0..repeats {
            let snapshot = observer.transaction()?;
            let old = latest(&snapshot)?;
            let barrier = Barrier::new(2);
            let (read, write) = thread::scope(|s| -> Result<_> {
                let worker = s.spawn(|| {
                    barrier.wait();
                    fixture.write(&mut db)
                });
                barrier.wait();
                let read = query(&history, seconds, None)?;
                let write = worker.join().map_err(|_| "writer panicked")??;
                Ok((read, write))
            })?;
            if write.start < read.span.end && read.span.start < write.end {
                overlap += 1;
            }
            assert_eq!(latest(&snapshot)?, old, "reader saw a partial commit");
            snapshot.commit()?;
            assert_eq!(latest(&observer)?, old + count * (count + 1) / 2);
            fixture.verify(&read, seconds, 0, version..=version + 1);
            version += 1;
            reads.push(read.span.elapsed());
            writes.push(write.elapsed());
        }
        println!("{period} pinned_snapshots={repeats} api_overlap={overlap}/{repeats}");
        report(&format!("{period}/union/concurrent"), reads);
        report(&format!("{period}/writer/concurrent"), writes);
    }

    // Reopen and check all physical series independently, outside timings.
    drop(observer);
    drop(history);
    drop(db);
    fixture.check_totals(&Connection::open(&path)?, version)?;
    let reopened = History::reader(&path)?;
    for id in 0..=count {
        let name = (id != 0).then(|| format!("eth{id:03}"));
        let read = query(&reopened, MONTH, name.as_deref())?;
        fixture.verify(&read, MONTH, id, version..=version);
    }
    println!(
        "verified interfaces={count} committed_frames={version} db_bytes={}",
        fs::metadata(&path)?.len()
    );
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (minutes, repeats) = match args.as_slice() {
        [] => (43_200, 101),
        [arg] if arg == "--smoke" => (180, 3),
        _ => return Err("usage: bench_history [--smoke]".into()),
    };
    println!(
        "arch={} sqlite={} minutes={minutes} repeats={repeats} quantile=nearest-rank api=compare_range",
        std::env::consts::ARCH,
        rusqlite::version()
    );
    for count in [12, 100] {
        run(count, minutes, repeats)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn retention_boundary_and_previous_day() -> Result<()> {
    // Anchor the data to the selected minute so the checks are deterministic
    // even if the machine takes over a minute to populate the database.
    for (seconds, shift) in [(MONTH, 0), (MONTH, 1), (MONTH, 60), (DAY, 1), (DAY, 2)] {
        let range = HistoryRange::new(seconds, None)?;
        let minute = range.end() - 60;
        let mut fixture = Fixture::new(2, MONTH / 60)?;
        fixture.last = minute - shift * 60;
        let scratch = Scratch::new()?;
        let path = scratch.0.join("archive.db");
        drop(History::open(&path)?);
        fixture.seed(&mut writer(&path)?)?;
        let reader = History::reader(&path)?;
        let (rows, previous) = reader.compare_range(&range, false, None)?;
        let now = Instant::now();
        let mut read = Read {
            before: minute,
            after: minute + 60,
            span: Span {
                start: now,
                end: now,
            },
            range,
            rows,
            previous,
        };
        fixture.verify(&read, seconds, 0, 0..=0);
        read.before = minute + 59;
        fixture.verify(&read, seconds, 0, 0..=0);
        assert_eq!(
            read.rows.iter().map(|r| r.samples).sum::<u64>(),
            seconds - shift * 60
        );
        assert_eq!(read.previous.len(), if seconds == DAY { 1440 } else { 0 });
    }
    Ok(())
}
