//! A UDP association checks two sockets in order, sometimes twice per packet.
//! Unrelated calls already waiting for a scan may share the same /proc reads.
//! Each call needs a scan started after it arrived. A scan is never cached.
use super::*;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, OnceLock};

const MAX_WALKS: usize = 2;
// A descheduled consumer must not act on an old uniqueness check. Make it
// lead another scan, with its remaining time and entry budget. As with other
// procfs observations this is not an atomic guarantee against fd transfers.
// Only the delay from scan completion to a *different thread* receiving
// its answer. The full lookup still has the original 250 ms budget.
const MAX_HANDOFF: Duration = Duration::from_millis(4);

pub struct UdpLookups {
    uid: u32,
    queue: Mutex<Queue>,
    changed: Condvar,
    #[cfg(test)]
    arrived: Condvar,
}

impl Default for UdpLookups {
    fn default() -> Self {
        Self {
            uid: flow_protocol::uid(),
            queue: Mutex::default(),
            changed: Condvar::new(),
            #[cfg(test)]
            arrived: Condvar::new(),
        }
    }
}

#[derive(Default)]
struct Queue {
    active: usize,
    retries: usize,
    stopped: bool,
    pending: Vec<Arc<Request>>,
}

struct Request {
    socket: PathBuf,
    deadline: Instant,
    lead_only: bool,
    result: OnceLock<Result<Answer, io::ErrorKind>>,
}

impl Request {
    fn new(inode: u64, deadline: Instant, lead_only: bool) -> Arc<Self> {
        Arc::new(Self {
            socket: format!("socket:[{inode}]").into(),
            deadline,
            lead_only,
            result: OnceLock::new(),
        })
    }
}

struct Answer {
    holder: Arc<Holder>,
    remaining: usize,
    finished: Instant,
}

struct Holder {
    owner: ProcessOwner,
    fd: PathBuf,
}

enum Found {
    Absent,
    Unique(Arc<Holder>),
    Ambiguous,
}

type Candidates = HashMap<PathBuf, Found>;

fn inspect(
    process: &Path,
    uid: u32,
    candidates: &mut Candidates,
    budget: &mut Budget,
) -> io::Result<()> {
    if fs::metadata(process)?.uid() != uid {
        return Ok(());
    }
    let mut stamp = None;
    let mut missing = candidates.len();
    let single = if missing == 1 {
        candidates.keys().next().cloned()
    } else {
        None
    };
    for entry in fs::read_dir(process.join("fd"))? {
        budget.step()?;
        let fd = entry?.path();
        let link = match fs::read_link(&fd) {
            Ok(link) => link,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if single.as_ref().is_some_and(|s| s != &link) {
            continue;
        }
        let Some(slot) = candidates.get_mut(&link) else {
            continue;
        };
        let observed = stamp.get_or_insert_with(|| process_owner(process).ok());
        match (&*slot, observed.as_ref()) {
            (Found::Absent, Some(owner)) => {
                *slot = Found::Unique(Arc::new(Holder {
                    owner: owner.clone(),
                    fd,
                }));
                missing -= 1;
            }
            (Found::Unique(seen), Some(owner)) if &seen.owner == owner => {}
            _ => *slot = Found::Ambiguous,
        }
        // Only stop inspecting this process. A later one may share a socket.
        if missing == 0 {
            break;
        }
    }
    Ok(())
}

fn walk(requests: &[Arc<Request>], uid: u32, budget: &mut Budget) -> io::Result<Candidates> {
    let mut candidates = requests
        .iter()
        .map(|r| (r.socket.clone(), Found::Absent))
        .collect();
    for entry in fs::read_dir("/proc")? {
        budget.step()?;
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let process = entry.path();
        match inspect(&process, uid, &mut candidates, budget) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound && !process.try_exists()? => {}
            Err(e) if departed(&process, &e, budget) => {}
            Err(e) => return Err(e),
        }
    }
    budget.step()?;
    Ok(candidates)
}

impl Answer {
    fn ready(&self, led: bool, now: Instant) -> bool {
        led || now.saturating_duration_since(self.finished) <= MAX_HANDOFF
    }

    fn current(
        &self,
        request: &Request,
        uid: u32,
        owner: &ProcessOwner,
        budget: &mut Budget,
    ) -> io::Result<()> {
        budget.entries = budget.entries.min(self.remaining);
        budget.step()?;
        if &self.holder.owner != owner || uid != flow_protocol::uid() {
            return Err(denied());
        }
        let process = PathBuf::from(format!("/proc/{}", owner.pid));
        if fs::metadata(&process)?.uid() != uid
            || !(link_matches(&self.holder.fd, &request.socket)?
                || holds(&process, uid, &request.socket, budget)?)
            || process_owner(&process)? != *owner
            || fs::metadata(&process)?.uid() != uid
        {
            return Err(denied());
        }
        budget.step()
    }
}

struct Walk<'a> {
    pool: &'a UdpLookups,
    requests: Vec<Arc<Request>>,
}

impl Walk<'_> {
    fn publish(self, budget: &mut Budget) {
        let results = walk(&self.requests, self.pool.uid, budget);
        self.finish(results, budget.entries, Instant::now());
    }

    fn finish(self, results: io::Result<Candidates>, remaining: usize, finished: Instant) {
        for request in &self.requests {
            let result = match &results {
                Ok(map) => match map.get(&request.socket) {
                    Some(Found::Unique(holder)) => Ok(Answer {
                        holder: holder.clone(),
                        remaining,
                        finished,
                    }),
                    _ => Err(io::ErrorKind::PermissionDenied),
                },
                Err(e) => Err(e.kind()),
            };
            let _ = request.result.set(result);
        }
    }
}

impl Drop for Walk<'_> {
    fn drop(&mut self) {
        for request in &self.requests {
            let _ = request.result.set(Err(io::ErrorKind::Interrupted));
        }
        if let Ok(mut q) = self.pool.queue.lock() {
            q.active -= 1;
            if self.requests.first().is_some_and(|r| r.lead_only) {
                q.retries -= 1;
            }
            self.pool.changed.notify_all();
        }
    }
}

impl Queue {
    fn take(&mut self, ticket: &Arc<Request>, now: Instant) -> Option<Vec<Arc<Request>>> {
        if self.stopped || self.active >= MAX_WALKS {
            return None;
        }
        self.pending.retain(|r| r.deadline > now);
        if !self.pending.iter().any(|r| Arc::ptr_eq(r, ticket)) {
            return None;
        }
        // When both classes are waiting, reserve one slot for each. Either
        // class can use both slots if the other has no work.
        let regular = self.active - self.retries;
        if ticket.lead_only {
            let reserve = usize::from(regular == 0 && self.pending.iter().any(|r| !r.lead_only));
            let slots = MAX_WALKS - self.active - reserve;
            if !self
                .pending
                .iter()
                .filter(|r| r.lead_only)
                .take(slots)
                .any(|r| Arc::ptr_eq(r, ticket))
            {
                return None;
            }
            self.retries += 1;
        } else if regular > 0 && self.pending.iter().any(|r| r.lead_only) {
            return None;
        }
        // A leader with little time left must not shorten a newer deadline.
        // A delayed caller doing its final scan only spends its own budget.
        let (batch, later) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|r| {
                Arc::ptr_eq(r, ticket)
                    || (!ticket.lead_only && !r.lead_only && r.deadline <= ticket.deadline)
            });
        self.pending = later;
        self.active += 1;
        Some(batch)
    }
}

impl UdpLookups {
    pub fn stop(&self) {
        if let Ok(mut q) = self.queue.lock() {
            q.stopped = true;
            q.pending.clear();
            self.changed.notify_all();
        }
    }

    fn wait(&self, ticket: &Arc<Request>, budget: &mut Budget) -> io::Result<bool> {
        let mut q = self.queue.lock().map_err(|_| denied())?;
        if q.stopped {
            return Err(io::ErrorKind::Interrupted.into());
        }
        q.pending.push(ticket.clone());
        #[cfg(test)]
        self.arrived.notify_all();
        let mut led = false;
        loop {
            if q.stopped {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let now = Instant::now();
            if now >= ticket.deadline {
                q.pending.retain(|r| !Arc::ptr_eq(r, ticket));
                self.changed.notify_all();
                return Err(io::ErrorKind::TimedOut.into());
            }
            if ticket.result.get().is_some() {
                return Ok(led);
            }
            if let Some(requests) = q.take(ticket, now) {
                if q.active < MAX_WALKS && !q.pending.is_empty() {
                    self.changed.notify_all();
                }
                drop(q);
                led = true;
                Walk {
                    pool: self,
                    requests,
                }
                .publish(budget);
                q = self.queue.lock().map_err(|_| denied())?;
            } else {
                q = self
                    .changed
                    .wait_timeout(q, ticket.deadline - now)
                    .map_err(|_| denied())?
                    .0;
            }
        }
    }

    fn confirm(&self, inode: u64, owner: &ProcessOwner) -> io::Result<()> {
        self.confirm_with_budget(inode, owner, &mut Budget::new())
    }

    fn confirm_with_budget(
        &self,
        inode: u64,
        owner: &ProcessOwner,
        budget: &mut Budget,
    ) -> io::Result<()> {
        if inode == 0 || self.uid != flow_protocol::uid() {
            return Err(denied());
        }
        for lead_only in [false, true] {
            let ticket = Request::new(inode, budget.deadline, lead_only);
            let led = self.wait(&ticket, budget)?;
            let received = Instant::now();
            let answer = ticket
                .result
                .get()
                .ok_or_else(denied)?
                .as_ref()
                .map_err(|kind| io::Error::from(*kind))?;
            answer.current(&ticket, self.uid, owner, budget)?;
            if answer.ready(led, received) {
                return Ok(());
            }
        }
        Err(denied())
    }

    pub fn control(&self, proof: &TcpOwner) -> io::Result<()> {
        self.confirm(proof.inode, proof.app.as_ref().ok_or_else(denied)?)
    }

    pub fn datagram(
        &self,
        peer: SocketAddr,
        local: SocketAddr,
        inode: u64,
        owner: &ProcessOwner,
    ) -> io::Result<()> {
        let peer = loopback(peer)?;
        let local = loopback(local)?;
        if peer.port() == 0 || local.port() == 0 || peer == local {
            return Err(denied());
        }
        let target = Target::Datagram { peer, local };
        if target.inode(self.uid)? != inode {
            return Err(denied());
        }
        self.confirm(inode, owner)?;
        if target.inode(self.uid)? != inode {
            return Err(denied());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
