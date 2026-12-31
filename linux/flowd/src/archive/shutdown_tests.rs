use super::*;
use std::path::PathBuf;

const WAIT: Duration = Duration::from_secs(3);

fn database() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("flow-drain-{}", flow_protocol::nonce().unwrap()));
    flow_protocol::private_dir(&dir).unwrap();
    dir.join("history.sqlite")
}

fn stopped(path: &Path) -> (Archive, mpsc::Sender<()>) {
    let (entered, ready) = mpsc::channel();
    let (resume, gate) = mpsc::channel();
    let mut first = true;
    let mut archive = Archive::open_with_sampler(path, move |_| {
        if first {
            first = false;
            entered.send(()).unwrap();
            gate.recv_timeout(WAIT * 2).unwrap();
        }
        Ok(Vec::new())
    })
    .unwrap();
    archive.capture(true, None);
    ready.recv_timeout(WAIT).unwrap();
    (archive, resume)
}

fn counts(n: u64) -> Rollup {
    Rollup::from([("/app".into(), (n, 2 * n))])
}

fn verify(path: &Path, gap: bool, bytes: u64) {
    let mut reopened = Archive::open(path).unwrap();
    assert_eq!(reopened.gap, gap);
    reopened.finish(None, Instant::now() + WAIT).unwrap();
    reopened.close_for_test();
    let reader = History::reader(path).unwrap();
    let rows = reader.payload_history(3600, None).unwrap();
    assert_eq!(rows.iter().map(|b| b.rx).sum::<u64>(), bytes);
    assert_eq!(rows.iter().map(|b| b.tx).sum::<u64>(), 2 * bytes);
    drop(reader);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn full_queue_drains_accepted_and_final_bytes_after_sampler_resumes() {
    for final_bytes in [None, Some(41)] {
        let path = database();
        let (mut archive, resume) = stopped(&path);
        for n in [3, 5, 11] {
            archive.record(false, Some(counts(n)));
        }
        assert!(archive.barrier().is_err());
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            resume.send(()).unwrap();
        });
        archive
            .finish(final_bytes.map(counts), Instant::now() + WAIT)
            .unwrap();
        release.join().unwrap();
        archive.close_for_test();
        verify(&path, false, final_bytes.unwrap_or(11));
    }
}

#[test]
fn timeout_marks_loss_before_sampler_returns_even_without_final_payload() {
    // Cover a blocked acknowledgement, a full queue blocking the barrier,
    // and a full queue blocking the final capture.
    for (queued, final_bytes) in [(1, None), (3, None), (3, Some(41))] {
        let path = database();
        let (mut archive, resume) = stopped(&path);
        for n in 1..=queued {
            archive.record(false, Some(counts(n)));
        }
        let start = Instant::now();
        assert_eq!(
            archive.finish(final_bytes.map(counts), start + Duration::from_millis(400)),
            Err("history_unavailable")
        );
        assert!(start.elapsed() >= Duration::from_millis(250));
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(recent(Marker::open(&path).unwrap().saved, timestamp()));
        resume.send(()).unwrap();
        archive.close_for_test();
        verify(&path, true, queued);
    }
}

#[test]
fn interface_only_overflow_persists_but_disabled_sources_and_boundaries_do_not() {
    for overflow in [false, true] {
        let path = database();
        let (mut archive, resume) = stopped(&path);
        for _ in 0..3 {
            archive.capture(true, None);
        }
        archive.pause_interfaces();
        archive.reset();
        archive.maintenance -= Duration::from_secs(61);
        archive.capture(false, None);
        archive.record(false, Some(Rollup::new()));
        assert!(!archive.gap);
        if overflow {
            archive.capture(true, None);
            assert!(archive.gap);
        }
        resume.send(()).unwrap();
        assert_eq!(
            archive.finish(None, Instant::now() + WAIT).is_err(),
            overflow
        );
        archive.close_for_test();
        verify(&path, overflow, 0);
    }
}

#[test]
fn expired_marker_is_not_refreshed_by_a_clean_shutdown() {
    let path = database();
    let old = timestamp().unwrap() - RETENTION - 60;
    let mut marker = Marker::open(&path).unwrap();
    marker.persist(old).unwrap();
    // persist also updates mtime. Age both parts of the marker.
    std::fs::File::options()
        .write(true)
        .open(path.with_extension("sqlite.gap"))
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(old))
        .unwrap();
    drop(marker);
    let mut archive = Archive::open(&path).unwrap();
    assert!(!archive.gap);
    archive
        .finish(Some(counts(9)), Instant::now() + WAIT)
        .unwrap();
    archive.close_for_test();
    assert_eq!(Marker::open(&path).unwrap().saved, old);
    verify(&path, false, 9);
}

#[test]
fn slow_session_shutdown_records_a_gap_before_waiting_for_network_cleanup() {
    for (apps, stopped) in [(true, false), (true, true), (false, false)] {
        let path = database();
        let mut archive = Archive::open(&path).unwrap();
        let current = Counters::default();
        archive.record(false, Some(counts(11)));
        archive.reset();
        let result = archive.finish_session(
            apps.then_some(&current),
            Instant::now() + Duration::from_millis(450),
            || stopped,
        );
        assert_eq!(result.is_err(), apps && !stopped);
        archive.close_for_test();
        verify(&path, apps && !stopped, 11);
    }
}
