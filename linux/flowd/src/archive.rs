//! A single bounded writer, separate from the control queue and strict quota
//! ledger. A slow filesystem must not hold Disconnect behind a history query.
mod gap;
#[cfg(test)]
mod shutdown_tests;
#[cfg(test)]
mod tests;

use crate::relay::Counters;
use flow_history::{History, Interface, SampleError};
use gap::Marker;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Rollup = BTreeMap<String, (u64, u64)>;
const RETENTION: u64 = 30 * 86400;

fn timestamp() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|t| t.as_secs())
}

fn recent(at: u64, now: Option<u64>) -> bool {
    at != 0 && now.is_none_or(|t| t.saturating_sub(at) < RETENTION)
}

struct Frame {
    epoch: u64,
    at: u64,
    links: bool,
    expire: bool,
    delta: Vec<(String, u64, u64)>,
}

enum Job {
    Capture(Frame),
    Persist,
    Flush {
        reply: mpsc::Sender<bool>,
        dropped: bool,
    },
}

struct Update {
    epoch: u64,
    links: Option<Result<Vec<Interface>, SampleError>>,
    apps: Option<Vec<String>>,
    maintenance_error: Option<bool>,
}

pub struct Archive {
    queue: SyncSender<Job>,
    updates: Receiver<Update>,
    epoch: u64,
    previous: Rollup,
    pending: usize,
    started: Instant,
    maintenance: Instant,
    maintenance_error: bool,
    last_loss: Arc<AtomicU64>,
    marker: Arc<Mutex<Marker>>,
    unsaved: Arc<AtomicUsize>,
    dropped: bool,
    pub apps: Vec<String>,
    pub gap: bool,
}

impl Archive {
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::open_with_sampler(path, History::sample_classified)
    }

    fn open_with_sampler(
        path: &Path,
        mut sample_links: impl FnMut(&mut History) -> Result<Vec<Interface>, SampleError>
            + Send
            + 'static,
    ) -> Result<Self, String> {
        // Reserve the marker before SQLite can exhaust the available space.
        // A missing reservation or unsafe existing marker disables the archive.
        let marker = Marker::open(path).map_err(|_| "history gap marker unavailable")?;
        let mut history = History::open(path)?;
        let maintenance_error = history.expire().is_err();
        let apps = history.payload_apps()?;
        let gap = recent(marker.saved, timestamp()) || maintenance_error;
        let last_loss = Arc::new(AtomicU64::new(marker.saved));
        let loss = last_loss.clone();
        let marker = Arc::new(Mutex::new(marker));
        let writer_marker = marker.clone();
        let unsaved = Arc::new(AtomicUsize::new(0));
        let outstanding = unsaved.clone();
        let (queue, rx) = mpsc::sync_channel(3);
        let (send, updates) = mpsc::channel();
        std::thread::Builder::new()
            .name("flow-history".into())
            .spawn(move || {
                let persist = || {
                    writer_marker
                        .lock()
                        .is_ok_and(|mut m| m.persist(loss.load(Ordering::Acquire)).is_ok())
                };
                let mut active = 0;
                let mut known = std::collections::BTreeSet::<String>::new();
                let mut failed = false;
                while let Ok(job) = rx.recv() {
                    // Queue overflows cannot enqueue a reliable notification.
                    // Inspect the shared timestamp even on ordinary jobs.
                    let durable = persist();
                    let sample = match job {
                        Job::Persist => continue,
                        Job::Flush { reply, dropped } => {
                            // A history read is not an acknowledgement of loss.
                            // Include this writer's losses until retention
                            // expires. Earlier runs affect the gap flag only.
                            let incomplete = (failed || dropped)
                                && recent(loss.load(Ordering::Acquire), timestamp());
                            let complete = !incomplete && durable;
                            let _ = reply.send(complete);
                            continue;
                        }
                        Job::Capture(sample) => sample,
                    };
                    if sample.epoch != active {
                        history.pause();
                        active = sample.epoch;
                        known.clear();
                    }
                    let links = sample.links.then(|| sample_links(&mut history));
                    let link_loss = matches!(&links, Some(Err(SampleError::Write(_))));
                    // A missing physical interface says nothing about the
                    // availability of application payload measurements.
                    let mut maintenance_error = sample.expire.then(|| history.expire().is_err());
                    let saved = sample.delta.is_empty()
                        || (timestamp()
                            .is_some_and(|now| now / 60 < sample.at / 60 + RETENTION / 60)
                            && history.record_payload(sample.at, &sample.delta).is_ok());
                    if link_loss || !saved {
                        failed = true;
                        let at = timestamp().unwrap_or(u64::MAX).max(sample.at).max(1);
                        loss.fetch_max(at, Ordering::AcqRel);
                        // On error the timestamp remains pending for the next
                        // job/barrier. Never put application paths in the marker.
                        persist();
                    }
                    if sample.links || !sample.delta.is_empty() {
                        outstanding.fetch_sub(1, Ordering::Release);
                    }
                    let new_names =
                        saved && sample.delta.iter().any(|(app, _, _)| !known.contains(app));
                    let apps = if new_names || sample.expire {
                        match history.payload_apps() {
                            Ok(rows) => {
                                known = rows.iter().cloned().collect();
                                known.insert(String::new());
                                Some(rows)
                            }
                            Err(_) => {
                                maintenance_error = Some(true);
                                None
                            }
                        }
                    } else {
                        None
                    };
                    let _ = send.send(Update {
                        epoch: active,
                        links,
                        apps,
                        maintenance_error,
                    });
                }
                persist();
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            queue,
            updates,
            epoch: 1,
            previous: Rollup::new(),
            pending: 0,
            started: Instant::now(),
            maintenance: Instant::now(),
            maintenance_error,
            last_loss,
            marker,
            unsaved,
            dropped: false,
            apps,
            gap,
        })
    }

    pub fn pause_interfaces(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
    }

    pub fn reset(&mut self) {
        self.previous.clear();
    }

    #[cfg(test)]
    pub(crate) fn close_for_test(self) {
        drop(self.queue);
        loop {
            match self.updates.recv_timeout(Duration::from_secs(3)) {
                Ok(_) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
                Err(mpsc::RecvTimeoutError::Timeout) => panic!("archive writer did not stop"),
            }
        }
    }

    pub fn capture(&mut self, links: bool, counts: Option<&Counters>) {
        self.record(links, counts.map(Counters::history_totals));
    }

    fn lost(&mut self, at: u64) {
        self.dropped = true;
        self.last_loss.fetch_max(at.max(1), Ordering::AcqRel);
        self.gap = true;
        // If full, the writer is already guaranteed to inspect last_loss.
        let _ = self.queue.try_send(Job::Persist);
    }

    pub fn record(&mut self, links: bool, next: Option<Rollup>) {
        self.record_until(links, next, None);
    }

    fn enqueue(&self, mut job: Job, deadline: Option<Instant>) -> crate::Result<()> {
        loop {
            if deadline.is_some_and(|end| Instant::now() >= end) {
                return Err("history_unavailable");
            }
            match self.queue.try_send(job) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Disconnected(_)) => return Err("history_unavailable"),
                Err(TrySendError::Full(returned)) => job = returned,
            }
            let remaining = deadline
                .ok_or("history_unavailable")?
                .saturating_duration_since(Instant::now());
            std::thread::sleep(remaining.min(Duration::from_millis(5)));
        }
    }

    fn record_until(&mut self, links: bool, next: Option<Rollup>, deadline: Option<Instant>) {
        let expire = deadline.is_none() && self.maintenance.elapsed() >= Duration::from_secs(60);
        if !links && next.is_none() && !expire {
            return;
        }
        let mut delta = Vec::new();
        let mut reset = false;
        if let Some(rows) = next.as_ref() {
            for (name, &(rx, tx)) in rows {
                let (base_rx, base_tx) = self.previous.get(name).copied().unwrap_or_default();
                if let (Some(r), Some(t)) = (rx.checked_sub(base_rx), tx.checked_sub(base_tx)) {
                    // Counters retain closed applications. Never send their
                    // unchanged names across the archive boundary, even once.
                    if r != 0 || t != 0 {
                        delta.push((name.clone(), r, t));
                    }
                } else {
                    reset = true;
                }
            }
        }
        let measuring = links || !delta.is_empty();
        let Some(at) = timestamp() else {
            if measuring || reset {
                self.lost(u64::MAX);
            }
            return;
        };
        if reset {
            self.lost(at);
        }
        if !links && delta.is_empty() && !expire {
            if let Some(next) = next {
                self.previous = next;
            }
            return;
        }
        let frame = Frame {
            epoch: self.epoch,
            at,
            links,
            expire,
            delta,
        };
        // Count before publishing: the writer may finish before try_send returns.
        // Maintenance alone never puts measurements at risk.
        if measuring {
            self.unsaved.fetch_add(1, Ordering::Relaxed);
        }
        if self.enqueue(Job::Capture(frame), deadline).is_err() {
            if measuring {
                self.unsaved.fetch_sub(1, Ordering::Relaxed);
                self.lost(at);
            }
            return;
        }
        if let Some(next) = next {
            self.previous = next;
        }
        if expire {
            self.maintenance = Instant::now();
        }
        if self.pending == 0 {
            self.started = Instant::now();
        }
        self.pending += 1;
    }

    pub fn barrier(&self) -> crate::Result<Receiver<bool>> {
        self.barrier_until(None)
    }

    fn barrier_until(&self, deadline: Option<Instant>) -> crate::Result<Receiver<bool>> {
        let (tx, rx) = mpsc::channel();
        self.enqueue(
            Job::Flush {
                reply: tx,
                dropped: self.dropped,
            },
            deadline,
        )?;
        Ok(rx)
    }

    pub fn finish_session(
        &mut self,
        counts: Option<&Counters>,
        deadline: Instant,
        stopped: impl Fn() -> bool,
    ) -> crate::Result<()> {
        if counts.is_some() {
            let budget = deadline.saturating_duration_since(Instant::now());
            let wait_until = deadline - budget / 3;
            while !stopped() {
                let remaining = wait_until.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    // Pending writes can outlive the last snapshot. Record an
                    // explicit gap, even if the snapshot itself gets saved.
                    self.lost(timestamp().unwrap_or(u64::MAX));
                    break;
                }
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
            }
        }
        self.finish(counts.map(Counters::history_totals), deadline)
    }

    fn finish(&mut self, counts: Option<Rollup>, deadline: Instant) -> crate::Result<()> {
        // Leave time for an independent fsync if the sampler never returns.
        let budget = deadline.saturating_duration_since(Instant::now());
        let drain = deadline - (budget / 4).min(Duration::from_millis(100));
        self.record_until(false, counts, Some(drain));
        let reply = self.barrier_until(Some(drain)).ok().and_then(|rx| {
            rx.recv_timeout(drain.saturating_duration_since(Instant::now()))
                .ok()
        });
        if reply == Some(true) {
            return Ok(());
        }
        if reply.is_none() && self.unsaved.load(Ordering::Acquire) != 0 {
            self.lost(timestamp().unwrap_or(u64::MAX));
        }
        // Don't extend an earlier run's gap just because a barrier failed.
        let at = self.last_loss.load(Ordering::Acquire);
        if at != 0 {
            let marker = self.marker.clone();
            let (done, wait) = mpsc::channel();
            let _ = std::thread::Builder::new()
                .name("flow-history-gap".into())
                .spawn(move || {
                    if let Ok(mut marker) = marker.lock() {
                        let _ = marker.persist(at);
                    }
                    let _ = done.send(());
                });
            let _ = wait.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        }
        Err("history_unavailable")
    }

    pub fn pending(&self) -> bool {
        self.pending != 0
    }
    pub fn poll(&mut self, traffic: &mut Vec<Interface>, error: &mut bool) -> bool {
        let mut changed = false;
        for update in self.updates.try_iter() {
            self.pending = self.pending.saturating_sub(1);
            if let Some(problem) = update.maintenance_error {
                self.maintenance_error = problem;
            }
            if let Some(names) = update.apps {
                self.apps = names;
            }
            if let Some(links) = update.links.filter(|_| self.epoch == update.epoch) {
                *error = links.is_err();
                *traffic = links.unwrap_or_default();
            }
            changed = true;
        }
        let stalled = self.pending > 0 && self.started.elapsed() >= Duration::from_secs(3);
        if stalled && !*error {
            *error = true;
            traffic.clear();
            changed = true;
        }
        let gap = recent(self.last_loss.load(Ordering::Acquire), timestamp())
            || self.maintenance_error
            || stalled;
        changed |= gap != self.gap;
        self.gap = gap;
        changed
    }
}

#[test]
fn rollback_and_missing_wall_time_do_not_hide_a_gap() {
    assert!(!recent(0, None));
    assert!(recent(100, None));
    assert!(recent(100, Some(90)));
    assert!(recent(100, Some(100 + RETENTION - 1)));
    assert!(!recent(100, Some(100 + RETENTION)));
}
