mod archive;
mod budget;
mod counters;
#[cfg(test)]
mod tests;

pub use archive::{check_app as check_history_app, HistoryRange};
pub use budget::{Budget, BudgetSnapshot, Limit, Period, RETRY};
use counters::Counter;
use rusqlite::{params, Connection};
use serde::Serialize;
#[cfg(test)]
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|e| e.to_string())
}

fn err(e: rusqlite::Error) -> String {
    e.to_string()
}

#[derive(Clone, Debug, Serialize)]
pub struct Interface {
    pub name: String,
    /// Kernel totals, including bytes preceding the monitoring session.
    pub rx: u64,
    pub tx: u64,
    pub rx_rate: u64,
    pub tx_rate: u64,
    /// Both rates come from a valid counter pair, including measured idle time.
    pub rate_valid: bool,
}

/// A missing source cannot supply a counter pair. A write failure instead
/// loses a measured delta, even when the next transaction succeeds.
#[derive(Debug)]
pub enum SampleError {
    Source(String),
    Write(String),
}

#[derive(Debug, Serialize)]
pub struct Bucket {
    /// Unix seconds at the start of this bucket. Comparisons use a separate
    /// grid per interval; the last bucket stops at its exclusive end.
    pub time: u64,
    pub rx: u64,
    pub tx: u64,
    /// Distinct seconds with valid observations, including idle samples.
    pub samples: u64,
}

const MONTH: u64 = 30 * 86400;
struct Frame {
    time: u64,
    tick: Instant,
    links: Vec<Counter>,
}

pub struct History {
    db: Connection,
    previous: Option<Frame>,
    last_cleanup: Option<u64>,
    payload_cleanup: Option<u64>,
    read_only: bool,
    has_payload: bool,
}

impl History {
    pub fn pause(&mut self) {
        self.previous = None;
    }

    pub fn sample(&mut self) -> Result<Vec<Interface>, String> {
        self.sample_classified().map_err(|error| match error {
            SampleError::Source(message) | SampleError::Write(message) => message,
        })
    }

    pub fn sample_classified(&mut self) -> Result<Vec<Interface>, SampleError> {
        if self.read_only {
            return Err(SampleError::Source("history is read-only".into()));
        }
        self.capture(counters::snapshot())
    }

    fn capture(
        &mut self,
        snapshot: Result<Vec<Counter>, String>,
    ) -> Result<Vec<Interface>, SampleError> {
        let links = snapshot
            .map_err(SampleError::Source)
            .inspect_err(|_| self.pause())?;
        if links.is_empty() {
            self.pause();
            return Err(SampleError::Source("no eligible network interface".into()));
        }
        let time = now()
            .map_err(SampleError::Source)
            .inspect_err(|_| self.pause())?;
        self.record(Frame {
            time,
            tick: Instant::now(),
            links,
        })
    }

    fn record(&mut self, frame: Frame) -> Result<Vec<Interface>, SampleError> {
        self.record_frame(frame)
            .map_err(SampleError::Write)
            .inspect_err(|_| self.pause())
    }

    fn record_frame(&mut self, frame: Frame) -> Result<Vec<Interface>, String> {
        let prev = self.previous.replace(frame);
        let current = self.previous.as_ref().unwrap();
        let valid = prev.as_ref().and_then(|p| {
            let dt = current.tick.checked_duration_since(p.tick)?;
            let wall = current.time.checked_sub(p.time)?;
            (!dt.is_zero()
                && dt <= Duration::from_secs(3)
                && (wall as f64 - dt.as_secs_f64()).abs() <= 1.0)
                .then_some((p, dt))
        });
        let mut output = Vec::new();
        let mut rows = Vec::new();
        let (mut rx, mut tx) = (0u64, 0u64);
        for link in &current.links {
            let mut item = Interface {
                name: link.name.clone(),
                rx: link.rx,
                tx: link.tx,
                rx_rate: 0,
                tx_rate: 0,
                rate_valid: false,
            };
            if let Some((p, dt)) = valid {
                if let Some(old) = p
                    .links
                    .iter()
                    .find(|c| c.index == link.index && c.name == link.name)
                {
                    if let (Some(r), Some(t)) =
                        (link.rx.checked_sub(old.rx), link.tx.checked_sub(old.tx))
                    {
                        item.rx_rate = (r as f64 / dt.as_secs_f64()).round() as u64;
                        item.tx_rate = (t as f64 / dt.as_secs_f64()).round() as u64;
                        item.rate_valid = true;
                        rows.push((link.name.as_str(), r, t));
                        rx = rx.checked_add(r).ok_or("receive total overflow")?;
                        tx = tx.checked_add(t).ok_or("send total overflow")?;
                    }
                }
            }
            output.push(item);
        }
        if !rows.is_empty() {
            // Empty name is reserved for the union, counted once per observation.
            rows.push(("", rx, tx));
            let time = current.time;
            let cleanup = self
                .last_cleanup
                .is_none_or(|last| time.saturating_sub(last) >= 3600);
            let transaction = self.db.transaction().map_err(err)?;
            {
                let mut insert = transaction
                    .prepare_cached(
                        "INSERT INTO traffic VALUES (?1,?2,?3,?4,?5)
                     ON CONFLICT(name,minute) DO UPDATE SET
                     rx=rx+excluded.rx, tx=tx+excluded.tx, mask=mask|excluded.mask
                     WHERE rx<=9223372036854775807-excluded.rx
                       AND tx<=9223372036854775807-excluded.tx",
                    )
                    .map_err(err)?;
                for (name, r, t) in rows {
                    let written = insert
                        .execute(params![name, time / 60 * 60, r, t, 1i64 << (time % 60)])
                        .map_err(err)?;
                    if written != 1 {
                        return Err("traffic minute overflow or incomplete write".into());
                    }
                }
            }
            if cleanup {
                archive::prune_all(&transaction, time)?;
            }
            transaction.commit().map_err(err)?;
            if cleanup {
                self.last_cleanup = Some(time);
            }
        }
        Ok(output)
    }

    /// Sparse, minute-aligned range including the current minute. Missing
    /// buckets indicate gaps; valid zero-byte observations have samples > 0.
    pub fn history(&self, seconds: u64, interface: Option<&str>) -> Result<Vec<Bucket>, String> {
        self.range(now()?, seconds, interface)
    }

    fn range(
        &self,
        end: u64,
        seconds: u64,
        interface: Option<&str>,
    ) -> Result<Vec<Bucket>, String> {
        if seconds == 0 {
            return Ok(vec![]);
        }
        let cutoff = archive::minute_end(end)?.saturating_sub(MONTH);
        let start = (end.saturating_sub(seconds - 1) / 60 * 60).max(cutoff);
        let width = if seconds > 86400 { 3600 } else { 60 };
        self.series(
            start,
            end.checked_add(1).ok_or("time overflow")?,
            width,
            false,
            interface,
            None,
        )
    }

    fn series(
        &self,
        start: u64,
        end: u64,
        width: u64,
        payload: bool,
        name: Option<&str>,
        split: Option<u64>,
    ) -> Result<Vec<Bucket>, String> {
        let sql = if payload {
            if let Some(app) = name {
                archive::check_app(app)?;
            }
            if !self.has_payload {
                return Ok(Vec::new());
            }
            "SELECT minute,rx,tx,mask FROM payload
             WHERE owner=CASE WHEN ?1 IS NULL THEN -1 WHEN ?1='' THEN 0
                  ELSE (SELECT id FROM payload_owner WHERE app=?1) END
             AND minute>=?2 AND minute<?3 ORDER BY minute"
        } else {
            "SELECT minute,rx,tx,mask FROM traffic
             WHERE name=coalesce(?1,'') AND minute>=?2 AND minute<?3 ORDER BY minute"
        };
        let mut query = self.db.prepare_cached(sql).map_err(err)?;
        let mut rows = query.query(params![name, start, end]).map_err(err)?;
        let mut result: Vec<Bucket> = Vec::new();
        while let Some(row) = rows.next().map_err(err)? {
            let minute = row.get::<_, u64>(0).map_err(err)?;
            let mask = row.get::<_, u64>(3).map_err(err)?;
            if !(start..end).contains(&minute)
                || !minute.is_multiple_of(60)
                || mask == 0
                || mask >= 1 << 60
            {
                return Err("invalid history observation".into());
            }
            // Split raw minutes before aggregation, even when both sides of
            // the boundary fall within the same UTC hour.
            let origin = match split {
                Some(boundary) if minute >= boundary => boundary,
                Some(_) => start,
                None => 0,
            };
            let time = origin + (minute - origin) / width * width;
            if result.last().is_none_or(|b| b.time != time) {
                result.push(Bucket {
                    time,
                    rx: 0,
                    tx: 0,
                    samples: 0,
                });
            }
            let bucket = result.last_mut().unwrap();
            bucket.rx = bucket
                .rx
                .checked_add(row.get(1).map_err(err)?)
                .ok_or("receive total overflow")?;
            bucket.tx = bucket
                .tx
                .checked_add(row.get(2).map_err(err)?)
                .ok_or("send total overflow")?;
            bucket.samples += mask.count_ones() as u64;
        }
        Ok(result)
    }
}
