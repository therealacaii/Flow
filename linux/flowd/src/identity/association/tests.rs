use super::*;
use std::net::UdpSocket;
use std::os::fd::AsRawFd;

fn socket() -> io::Result<(UdpSocket, u64, ProcessOwner)> {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let inode = fs::metadata(format!("/proc/self/fd/{}", sock.as_raw_fd()))?.ino();
    let owner = process_owner(Path::new(&format!("/proc/{}", std::process::id())))?;
    Ok((sock, inode, owner))
}

fn begin<'a>(pool: &'a UdpLookups, ticket: &Arc<Request>) -> Walk<'a> {
    let mut queue = pool.queue.lock().unwrap();
    queue.pending.push(ticket.clone());
    Walk {
        pool,
        requests: queue.take(ticket, Instant::now()).unwrap(),
    }
}

#[test]
fn no_join_after_start_or_reuse_of_an_earlier_walk() {
    let pool = UdpLookups::default();
    let deadline = Instant::now() + Duration::from_secs(2);
    let a = Request::new(1, deadline, false);
    let b = Request::new(2, deadline, false);
    let first = begin(&pool, &a);
    let second = begin(&pool, &b);
    let later = Request::new(1, deadline, false);
    {
        let mut queue = pool.queue.lock().unwrap();
        queue.pending.push(later.clone());
        assert!(queue.take(&later, Instant::now()).is_none());
    }
    // The second walk fails before the first one finishes.
    second.publish(&mut Budget {
        entries: 0,
        deadline,
    });
    assert!(matches!(b.result.get(), Some(Err(io::ErrorKind::TimedOut))));
    assert!(a.result.get().is_none() && later.result.get().is_none());
    drop(first);
    assert!(matches!(
        a.result.get(),
        Some(Err(io::ErrorKind::Interrupted))
    ));
    let mut queue = pool.queue.lock().unwrap();
    assert_eq!(queue.active, 0);
    let new = queue.take(&later, Instant::now()).unwrap();
    assert_eq!(new.len(), 1);
    assert!(Arc::ptr_eq(&new[0], &later) && later.result.get().is_none());
}

#[test]
fn expired_waiters_are_removed_and_short_deadlines_do_not_shorten_newer_ones() {
    let now = Instant::now();
    let first = now + Duration::from_millis(1);
    let second = first + Duration::from_secs(1);
    let expired = Request::new(1, now, false);
    let a = Request::new(2, first, false);
    let same = Request::new(2, first, false);
    let newer = Request::new(3, second, false);
    let mut q = Queue::default();
    q.pending
        .extend([expired.clone(), a.clone(), same.clone(), newer.clone()]);
    assert!(q.take(&expired, now).is_none());
    let batch = q.take(&a, now).unwrap();
    assert_eq!(batch.len(), 2);
    assert!(Arc::ptr_eq(&batch[1], &same));
    assert_eq!(q.pending.len(), 1);
    assert!(Arc::ptr_eq(&q.pending[0], &newer));
    assert!(q.take(&same, now).is_none());
    assert_eq!(q.take(&newer, first).unwrap().len(), 1);
}

#[test]
fn fresh_arrivals_cannot_starve_rechecks() {
    let now = Instant::now();
    let end = now + Duration::from_secs(1);
    let mut q = Queue::default();
    let oldest = Request::new(1, end, true);
    let next = Request::new(2, end, true);
    let fresh = Request::new(3, end, false);
    let other = Request::new(4, end, false);
    q.pending
        .extend([oldest.clone(), next.clone(), fresh.clone()]);
    assert_eq!(q.take(&fresh, now).unwrap().len(), 1);
    q.pending.push(other.clone());
    assert!(q.take(&next, now).is_none());
    assert!(q.take(&other, now).is_none());
    assert_eq!(q.take(&oldest, now).unwrap().len(), 1);
    q.active -= 1;
    q.retries -= 1;
    assert!(q.take(&other, now).is_none());
    assert_eq!(q.take(&next, now).unwrap().len(), 1);
    q.active -= 1;
    assert_eq!(q.take(&other, now).unwrap().len(), 1);
}

#[test]
fn two_rechecks_can_wake_in_reverse_order_and_leave_room_for_new_work() {
    let now = Instant::now();
    let end = now + Duration::from_secs(2);
    let mut q = Queue::default();
    let early = Request::new(1, end, true);
    let late = Request::new(2, end, true);
    let third = Request::new(3, end, true);
    let fresh = Request::new(4, end, false);
    q.pending
        .extend([early.clone(), late.clone(), third.clone()]);
    assert!(q.take(&third, now).is_none());
    assert_eq!(q.take(&late, now).unwrap().len(), 1);
    assert_eq!(q.take(&early, now).unwrap().len(), 1);
    q.pending.push(fresh.clone());
    q.active -= 1;
    q.retries -= 1;
    assert!(q.take(&third, now).is_none());
    assert_eq!(q.take(&fresh, now).unwrap().len(), 1);
    assert_eq!((q.active, q.retries), (2, 1));
}

#[test]
fn permission_denial_needs_positive_evidence_of_exit() -> io::Result<()> {
    let mut child = std::process::Command::new("/bin/sh")
        .args(["-c", "read value || exit 0"])
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    let path = PathBuf::from(format!("/proc/{}", child.id()));
    let e = io::Error::from_raw_os_error(libc::EACCES);
    for errno in [libc::EACCES, libc::ESRCH, libc::ENOENT] {
        let error = io::Error::from_raw_os_error(errno);
        assert!(!departed(&path, &error, &mut Budget::new()));
    }
    drop(child.stdin.take());
    assert!(child.wait()?.success());
    for errno in [libc::EACCES, libc::ESRCH, libc::ENOENT] {
        let error = io::Error::from_raw_os_error(errno);
        assert!(departed(&path, &error, &mut Budget::new()));
    }
    assert!(!departed(
        &path,
        &io::Error::from_raw_os_error(libc::EPERM),
        &mut Budget::new()
    ));
    let mut empty = Budget {
        entries: 0,
        ..Budget::new()
    };
    assert!(!departed(&path, &e, &mut empty));
    Ok(())
}

#[test]
fn permission_denial_never_skips_an_unverified_process() {
    let stat = |state: char, threads: u32| {
        format!("77 (child) {state} 1 77 19 0 0 1 0 0 0 0 0 0 0 0 0 0 {threads} 0 12345 888\n")
            .into_bytes()
    };
    let mut reads = [stat('R', 1), stat('Z', 1)].into_iter();
    assert!(confirm_exit(
        || Ok(reads.next().unwrap()),
        || false,
        &mut Budget::new()
    ));
    assert!(reads.next().is_none());
    for (state, threads) in [('X', 1), ('X', 0), ('x', 0), ('Z', 0)] {
        let mut first = Some(stat(state, threads));
        assert!(confirm_exit(
            || first
                .take()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT)),
            || true,
            &mut Budget::new()
        ));
        assert!(!confirm_exit(
            || Ok(stat(state, threads)),
            || true,
            &mut Budget::new()
        ));
    }
    let reaped = std::cell::Cell::new(false);
    assert!(confirm_exit(
        || Err(io::Error::from_raw_os_error(libc::ESRCH)),
        || reaped.replace(true),
        &mut Budget::new()
    ));
    for (state, threads) in [('Z', 2), ('R', 1), ('S', 3)] {
        assert!(!confirm_exit(
            || Ok(stat(state, threads)),
            || true,
            &mut Budget::new()
        ));
    }
    for (errno, absent, expected) in [
        (libc::ENOENT, true, true),
        (libc::ESRCH, true, true),
        (libc::ENOENT, false, false),
        (libc::EACCES, true, false),
    ] {
        assert_eq!(
            confirm_exit(
                || Err(io::Error::from_raw_os_error(errno)),
                || absent,
                &mut Budget::new()
            ),
            expected
        );
    }
    let mut short = Budget {
        entries: 1,
        ..Budget::new()
    };
    let mut reads = [stat('R', 1), stat('Z', 1)].into_iter();
    assert!(!confirm_exit(
        || Ok(reads.next().unwrap()),
        || true,
        &mut short
    ));
    assert_eq!(reads.len(), 1);
}

#[test]
fn failure_unwinds_both_waiters_and_returns_the_slot() -> io::Result<()> {
    let (_socket, inode, owner) = socket()?;
    let pool = UdpLookups::default();
    let deadline = Instant::now() + Duration::from_secs(1);
    let a = Request::new(inode, deadline, false);
    let b = Request::new(inode, deadline, false);
    pool.queue.lock().unwrap().pending.push(a.clone());
    let panic = std::panic::catch_unwind(|| {
        let _walk = begin(&pool, &b);
        panic!("fixture: unwind outside the queue lock");
    });
    assert!(panic.is_err());
    for request in [&a, &b] {
        assert!(matches!(
            request.result.get(),
            Some(Err(io::ErrorKind::Interrupted))
        ));
    }
    assert_eq!(pool.queue.lock().unwrap().active, 0);
    pool.confirm(inode, &owner)
}

#[test]
fn stop_discards_pending_and_blocks_published_answers() -> io::Result<()> {
    let (_socket, inode, owner) = socket()?;
    let pool = UdpLookups::default();
    let deadline = Instant::now() + Duration::from_secs(1);
    let a = Request::new(inode, deadline, false);
    let b = Request::new(inode, deadline, false);
    let c = Request::new(inode, deadline, false);
    let x = begin(&pool, &a);
    let y = begin(&pool, &b);
    pool.queue.lock().unwrap().pending.push(c.clone());
    pool.stop();
    x.publish(&mut Budget::new());
    drop(y);
    assert!(matches!(a.result.get(), Some(Ok(_))));
    assert!(c.result.get().is_none());
    for ticket in [&a, &b, &c] {
        assert_eq!(
            pool.wait(ticket, &mut Budget::new()).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }
    assert_eq!(
        pool.confirm(inode, &owner).unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    let q = pool.queue.lock().unwrap();
    assert!(q.pending.is_empty() && q.active == 0);
    Ok(())
}

#[test]
fn no_late_result_even_if_the_scan_succeeded() -> io::Result<()> {
    let (_socket, inode, owner) = socket()?;
    let pool = UdpLookups::default();
    let mut budget = Budget::new();
    let ticket = Request::new(inode, budget.deadline, false);
    begin(&pool, &ticket).publish(&mut budget);
    let result = ticket.result.get().unwrap().as_ref().unwrap();
    let beyond = result.finished + MAX_HANDOFF + Duration::from_nanos(1);
    assert!(!result.ready(false, beyond));
    assert!(result.ready(false, result.finished));
    let retry = Request::new(inode, budget.deadline, true);
    let another = Request::new(inode, budget.deadline, false);
    let mut queue = Queue::default();
    queue.pending.extend([retry.clone(), another.clone()]);
    assert_eq!(queue.take(&another, result.finished).unwrap().len(), 1);
    assert!(Arc::ptr_eq(&queue.pending[0], &retry));
    assert_eq!(queue.take(&retry, result.finished).unwrap().len(), 1);
    budget.deadline = Instant::now();
    assert_eq!(
        result
            .current(&ticket, pool.uid, &owner, &mut budget)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    let expired = Request::new(inode, budget.deadline, false);
    assert_eq!(
        pool.wait(&expired, &mut budget).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(pool.queue.lock().unwrap().pending.is_empty());
    Ok(())
}

#[test]
fn fd_can_change_number_but_not_owner_or_inode() -> io::Result<()> {
    let (first, inode, owner) = socket()?;
    let pool = UdpLookups::default();
    let mut budget = Budget::new();
    let ticket = Request::new(inode, budget.deadline, false);
    begin(&pool, &ticket).publish(&mut budget);
    let answer = ticket.result.get().unwrap().as_ref().unwrap();
    let copy = first.try_clone()?;
    drop(first);
    let mut other = owner.clone();
    other.started = other.started.wrapping_add(1);
    assert!(answer
        .current(&ticket, pool.uid, &other, &mut budget)
        .is_err());
    assert!(answer
        .current(&ticket, pool.uid ^ 1, &owner, &mut budget)
        .is_err());
    let mut exhausted = Budget {
        entries: 1,
        ..Budget::new()
    };
    assert_eq!(
        answer
            .current(&ticket, pool.uid, &owner, &mut exhausted)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    answer.current(&ticket, pool.uid, &owner, &mut budget)?;
    drop(copy);
    let (_other_socket, _, _) = socket()?;
    assert!(answer
        .current(&ticket, pool.uid, &owner, &mut budget)
        .is_err());
    assert!(pool.confirm(inode, &owner).is_err());
    Ok(())
}

#[test]
fn several_inodes_and_duplicate_requests_have_independent_outcomes() -> io::Result<()> {
    let (a, inode, owner) = socket()?;
    let (_b, second, _) = socket()?;
    let _dup = a.try_clone()?;
    let pool = UdpLookups::default();
    let mut budget = Budget::new();
    let requests = [inode, second, inode, 0].map(|i| Request::new(i, budget.deadline, false));
    pool.queue
        .lock()
        .unwrap()
        .pending
        .extend_from_slice(&requests[..3]);
    let group = begin(&pool, &requests[3]);
    assert_eq!(group.requests.len(), 4);
    group.publish(&mut budget);
    for request in &requests[..3] {
        let answer = request.result.get().unwrap().as_ref().unwrap();
        answer.current(request, pool.uid, &owner, &mut budget)?;
    }
    assert!(matches!(
        requests[3].result.get(),
        Some(Err(io::ErrorKind::PermissionDenied))
    ));
    assert_eq!(pool.queue.lock().unwrap().active, 0);
    Ok(())
}

fn other_holder(sock: &UdpSocket) -> io::Result<std::process::Child> {
    use std::os::fd::OwnedFd;
    use std::process::{Command, Stdio};
    let mut child = Command::new("/bin/sh")
        .args(["-c", "echo ready >&2; read value || exit 0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::from(OwnedFd::from(sock.try_clone()?)))
        .stderr(Stdio::piped())
        .spawn()?;
    let mut ready = String::new();
    BufReader::new(child.stderr.take().unwrap()).read_line(&mut ready)?;
    assert_eq!(ready, "ready\n");
    Ok(child)
}

#[test]
fn a_second_process_invalidates_only_the_socket_it_shares() -> io::Result<()> {
    let (sock, inode, owner) = socket()?;
    let (_other, separate, _) = socket()?;
    let pool = UdpLookups::default();
    let mut child = other_holder(&sock)?;
    let mut budget = Budget::new();
    let shared = Request::new(inode, budget.deadline, false);
    let other = Request::new(separate, budget.deadline, false);
    pool.queue.lock().unwrap().pending.push(shared.clone());
    begin(&pool, &other).publish(&mut budget);
    assert!(matches!(
        shared.result.get(),
        Some(Err(io::ErrorKind::PermissionDenied))
    ));
    other
        .result
        .get()
        .unwrap()
        .as_ref()
        .unwrap()
        .current(&other, pool.uid, &owner, &mut budget)?;
    drop(child.stdin.take());
    assert!(child.wait()?.success());
    pool.confirm(inode, &owner)
}

fn pending(pool: &UdpLookups) -> std::sync::MutexGuard<'_, Queue> {
    let (q, _) = pool
        .arrived
        .wait_timeout_while(pool.queue.lock().unwrap(), Duration::from_secs(3), |q| {
            q.pending.is_empty()
        })
        .unwrap();
    assert_eq!(q.pending.len(), 1);
    q
}

#[test]
fn stop_wakes_a_thread_waiting_for_a_slot() -> io::Result<()> {
    let (_sock, inode, owner) = socket()?;
    let pool = UdpLookups::default();
    let deadline = Instant::now() + Duration::from_secs(10);
    let a = begin(&pool, &Request::new(1, deadline, false));
    let b = begin(&pool, &Request::new(2, deadline, false));
    std::thread::scope(|s| {
        let worker = s.spawn(|| {
            pool.confirm_with_budget(
                inode,
                &owner,
                &mut Budget {
                    deadline,
                    ..Budget::new()
                },
            )
        });
        drop(pending(&pool));
        let start = Instant::now();
        pool.stop();
        assert_eq!(
            worker.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    });
    drop((a, b));
    let queue = pool.queue.lock().unwrap();
    assert!(queue.pending.is_empty() && queue.active == 0);
    Ok(())
}

#[test]
fn delayed_follower_rescans_new_holder_with_the_original_budget() -> io::Result<()> {
    delayed_handoff(false)
}

#[test]
fn delayed_follower_cannot_replenish_the_entry_budget() -> io::Result<()> {
    delayed_handoff(true)
}

fn delayed_handoff(exhausted: bool) -> io::Result<()> {
    use std::io::Write;
    use std::os::fd::OwnedFd;
    use std::process::{Command, Stdio};

    // Both worker threads must inspect the same external process. Some
    // user-mode translators synthesize self stat fields per calling thread.
    let (sock, inode, _) = socket()?;
    let script = r#"
        echo "$$" >&2
        read share || exit 1
        /bin/sh -c 'echo "$$" >&2; read finish || exit 0'
        exit "$?"
    "#;
    let mut child = Command::new("/bin/sh")
        .args(["-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::from(OwnedFd::from(sock)))
        .stderr(Stdio::piped())
        .spawn()?;
    let mut ready = BufReader::new(child.stderr.take().unwrap());
    let mut pid = String::new();
    ready.read_line(&mut pid)?;
    assert_eq!(pid.trim(), child.id().to_string());
    let process = PathBuf::from(format!("/proc/{}", child.id()));
    let owner = process_owner(&process)?;
    let pool = UdpLookups::default();
    let mut budget = Budget {
        deadline: Instant::now() + Duration::from_secs(10),
        ..Budget::new()
    };
    let original = budget.deadline;
    let held = begin(&pool, &Request::new(1, original, false));
    // Reserve the other slot so the worker must enter wait() before we lead.
    pool.queue.lock().unwrap().active += 1;
    let left = std::thread::scope(|s| -> io::Result<usize> {
        let worker = s.spawn(|| pool.confirm_with_budget(inode, &owner, &mut budget));
        let mut q = pending(&pool);
        q.active -= 1;
        let leader = Request::new(inode, original, false);
        q.pending.push(leader.clone());
        let requests = q.take(&leader, Instant::now()).unwrap();
        assert_eq!(requests.len(), 2);
        drop(q);
        let mut first = Budget::new();
        let results = walk(&requests, pool.uid, &mut first)?;
        assert!(matches!(
            results.get(&leader.socket),
            Some(Found::Unique(_))
        ));
        child.stdin.as_mut().unwrap().write_all(b"share\n")?;
        pid.clear();
        ready.read_line(&mut pid)?;
        let other: u32 = pid.trim().parse().unwrap();
        assert_ne!(other, child.id());
        assert_eq!(process_owner(&process)?, owner);
        assert!(holds(
            Path::new(&format!("/proc/{other}")),
            pool.uid,
            &leader.socket,
            &mut Budget::new()
        )?);
        let left = if exhausted { 2 } else { first.entries };
        // Model a delayed notification without relying on scheduler timing.
        Walk {
            pool: &pool,
            requests,
        }
        .finish(Ok(results), left, Instant::now() - MAX_HANDOFF * 2);
        let result = worker.join().unwrap();
        drop(child.stdin.take());
        assert!(child.wait()?.success());
        let expected = if exhausted {
            io::ErrorKind::TimedOut
        } else {
            io::ErrorKind::PermissionDenied
        };
        assert_eq!(result.unwrap_err().kind(), expected);
        Ok(left)
    })?;
    assert_eq!(budget.deadline, original);
    if exhausted {
        assert_eq!(budget.entries, 0);
    } else {
        assert!(budget.entries < left - 2);
    }
    drop(held);
    let q = pool.queue.lock().unwrap();
    assert!(q.pending.is_empty() && q.active == 0);
    Ok(())
}
