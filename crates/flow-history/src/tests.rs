use super::*;

#[test]
fn paused_expiration_is_atomic_and_matches_comparison_cutoff() {
    let mut h = History::open(Path::new(":memory:")).unwrap();
    h.pause();
    let at = MONTH + 119; // current minute [MONTH+60, MONTH+120); keep minute 120
    h.db.execute_batch(
        "INSERT INTO traffic VALUES('',60,11,12,1),('eth0',60,11,12,1),
           ('',120,13,14,1),('eth0',120,13,14,1);
         INSERT INTO payload_owner VALUES(1,'/expired'),(2,'/retained'),(3,'/orphan');
         INSERT INTO payload VALUES(-1,60,8,2,1),(0,60,1,1,1),(1,60,3,1,1),
           (2,60,4,0,1),(-1,120,7,9,1),(2,120,7,9,1);
         CREATE TEMP TRIGGER fail_expiry BEFORE DELETE ON payload_owner
         BEGIN SELECT RAISE(ABORT,'cleanup failed'); END;",
    )
    .unwrap();
    let counts = |h: &History| -> (i64, i64, i64) {
        h.db.query_row(
            "SELECT (SELECT count(*) FROM traffic),
            (SELECT count(*) FROM payload),(SELECT count(*) FROM payload_owner)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    };
    assert!(h.expire_at(at).is_err());
    assert_eq!(counts(&h), (4, 6, 3));
    assert!(h.last_cleanup.is_none() && h.payload_cleanup.is_none());
    h.db.execute_batch("DROP TRIGGER fail_expiry").unwrap();
    h.expire_at(at).unwrap();
    assert_eq!(counts(&h), (2, 2, 1));
    for (payload, expected) in [(false, 13), (true, 7)] {
        let (current, previous) = h.compare_at(at, MONTH, payload, None).unwrap();
        assert!(previous.is_empty());
        assert_eq!(current.len(), 1);
        assert_eq!((current[0].rx, current[0].samples), (expected, 1));
    }
    h.expire_at(at + 1).unwrap();
    assert_eq!(counts(&h), (0, 0, 0));
    h.expire().unwrap();
    assert_eq!(counts(&h), (0, 0, 0));
    assert!(h.previous.is_none());
}

#[test]
fn payload_unknown_idle_gaps_and_interface_history_are_independent() {
    let mut h = History::open(Path::new(":memory:")).unwrap();
    let t = now().unwrap() / 60 * 60 - 180;
    let path = "/opt/Моя программа/bin";
    h.db.execute("INSERT INTO traffic VALUES('',?1,800,400,1)", [t])
        .unwrap();
    h.db.execute("INSERT INTO traffic VALUES('eth0',?1,800,400,1)", [t])
        .unwrap();
    h.record_payload(t, &[(path.into(), 7, 9), ("".into(), 5, 2)])
        .unwrap();
    h.record_payload(t, &[(path.into(), 1, 0)]).unwrap();
    h.record_payload(t + 1, &[("/idle".into(), 0, 0)]).unwrap();
    h.record_payload(t + 60, &[]).unwrap();
    h.record_payload(t + 120, &[(path.into(), 0, 3)]).unwrap();
    let total = h.payload_history(3600, None).unwrap();
    assert_eq!(total.len(), 2);
    assert_eq!(
        (total[0].time, total[0].rx, total[0].tx, total[0].samples),
        (t, 13, 11, 2)
    );
    assert_eq!((total[1].time, total[1].tx), (t + 120, 3));
    let known = h.payload_history(3600, Some(path)).unwrap();
    assert_eq!((known[0].rx, known[0].tx, known[0].samples), (8, 9, 1));
    let unknown = h.payload_history(3600, Some("")).unwrap();
    assert_eq!(
        (unknown[0].rx, unknown[0].tx, unknown[0].samples),
        (5, 2, 1)
    );
    let idle = h.payload_history(3600, Some("/idle")).unwrap();
    assert_eq!((idle[0].rx, idle[0].tx, idle[0].samples), (0, 0, 1));
    assert_eq!(h.payload_apps().unwrap(), vec!["/idle", path]);
    assert!(h
        .payload_history(3600, Some("/missing"))
        .unwrap()
        .is_empty());
    assert!(h.payload_history(0, None).unwrap().is_empty());
    assert!(h.history(3600, Some(path)).unwrap().is_empty());
    assert_eq!(h.history(3600, None).unwrap()[0].rx, 800);
}

#[test]
fn compare_windows_share_no_boundary_minute_or_extra_month() {
    let mut h = History::open(Path::new(":memory:")).unwrap();
    let end = now().unwrap() / 60 * 60;
    let start = end - 900;
    for (minute, bytes) in [
        (start - 960, 1000u64),
        (start - 900, 10),
        (start - 60, 20),
        (start, 30),
        (end - 60, 40),
        (end, 5000),
    ] {
        h.db.execute(
            "INSERT INTO traffic VALUES('',?1,?2,0,1)",
            params![minute, bytes],
        )
        .unwrap();
        h.record_payload(minute, &[("".into(), 0, bytes)]).unwrap();
    }
    for (payload, name) in [(false, None), (true, None), (true, Some(""))] {
        let (current, previous) = h.compare_at(end - 1, 900, payload, name).unwrap();
        assert_eq!((current.len(), previous.len()), (2, 2));
        assert_eq!((current[0].time, current[1].time), (start, end - 60));
        assert_eq!(
            (previous[0].time, previous[1].time),
            (start - 900, start - 60)
        );
        let sum = |rows: &[Bucket]| {
            rows.iter()
                .map(|b| if payload { b.tx } else { b.rx })
                .sum::<u64>()
        };
        assert_eq!((sum(&current), sum(&previous)), (70, 30));
        let (month, older) = h.compare(MONTH, payload, name).unwrap();
        assert_eq!(sum(&month), 6100);
        assert!(older.is_empty());
        for seconds in [3600, 86400] {
            let (current, previous) = h.compare(seconds, payload, name).unwrap();
            assert_eq!(sum(&current), 6100);
            assert!(previous.is_empty());
        }
    }
    assert!(h.compare(899, false, None).is_err());
}

#[test]
fn history_range_grids_restart_at_the_boundary_for_both_layers() {
    let h = History::open(Path::new(":memory:")).unwrap();
    let start = 2 * MONTH + 17 * 60;
    let seconds = 86400 + 17 * 60;
    let end = start + seconds;
    let previous = start - seconds;
    let range = HistoryRange::at(end + 3600, seconds, Some(end)).unwrap();
    assert_eq!(
        (range.start(), range.end(), range.bucket()),
        (start, end, 3600)
    );
    assert!(range.comparable());
    h.db.execute_batch("INSERT INTO payload_owner VALUES(1,'/bin/test');")
        .unwrap();
    for (minute, bytes) in [
        (previous - 60, 1024),
        (previous, 1),
        (start - 60, 2),
        (start, 4),
        (start + 59 * 60, 8),
        (start + 3600, 16),
        (end - 60, 32),
        (end, 2048),
    ] {
        h.db.execute(
            "INSERT INTO traffic VALUES('eth0',?1,?2,0,3)",
            params![minute, bytes],
        )
        .unwrap();
        h.db.execute(
            "INSERT INTO payload VALUES(1,?1,?2,0,3)",
            params![minute, bytes],
        )
        .unwrap();
    }
    for (payload, name) in [(false, "eth0"), (true, "/bin/test")] {
        let (current, older) = h.compare_range(&range, payload, Some(name)).unwrap();
        let points = |rows: &[Bucket]| {
            rows.iter()
                .map(|b| (b.time, b.rx, b.samples))
                .collect::<Vec<_>>()
        };
        assert_eq!(points(&older), [(previous, 1, 2), (previous + 86400, 2, 2)]);
        assert_eq!(
            points(&current),
            [
                (start, 12, 4),
                (start + 3600, 16, 2),
                (start + 86400, 32, 2)
            ]
        );
    }
}

#[test]
fn history_range_rejects_overflow_and_never_returns_a_partial_predecessor() {
    let h = History::open(Path::new(":memory:")).unwrap();
    let latest = 3 * MONTH;
    let at = latest - 1;
    let cutoff = latest - MONTH;
    let week = HistoryRange::at(at, 604800, None).unwrap();
    assert_eq!(
        (week.end(), week.bucket(), week.comparable()),
        (latest, 3600, true)
    );
    let month = HistoryRange::at(at, MONTH, None).unwrap();
    assert_eq!((month.start(), month.comparable()), (cutoff, false));
    h.db.execute("INSERT INTO traffic VALUES('',?1,5,0,1)", [cutoff])
        .unwrap();
    let partial = HistoryRange::at(at, 120, Some(cutoff + 180)).unwrap();
    assert!(!partial.comparable());
    assert!(h.compare_range(&partial, false, None).unwrap().1.is_empty());
    let exact = HistoryRange::at(at, 120, Some(cutoff + 240)).unwrap();
    assert!(exact.comparable());
    assert_eq!(h.compare_range(&exact, false, None).unwrap().1[0].rx, 5);
    for seconds in [0, 1, 59, 61, MONTH + 60, u64::MAX] {
        assert!(HistoryRange::at(at, seconds, None).is_err());
    }
    for end in [0, cutoff, latest - 1, latest + 60, u64::MAX] {
        assert!(HistoryRange::at(at, 60, Some(end)).is_err());
    }
    for invalid in [i64::MAX as u64, u64::MAX] {
        assert!(HistoryRange::at(invalid, 60, None).is_err());
    }
    let first = HistoryRange::at(0, 60, None).unwrap();
    assert_eq!(
        (first.start(), first.end(), first.comparable()),
        (0, 60, false)
    );
    assert_eq!(h.range(latest - 60, MONTH, None).unwrap()[0].rx, 5);
    assert!(h.range(latest, MONTH, None).unwrap().is_empty());
}

#[test]
fn history_range_checks_sql_values_and_hourly_overflow() {
    let h = History::open(Path::new(":memory:")).unwrap();
    let range = HistoryRange::at(MONTH - 1, MONTH, None).unwrap();
    for (minute, rx, mask) in [(0, -1, 1), (0, 1, 0), (0, 1, 1i64 << 60), (1, 1, 1)] {
        h.db.execute(
            "INSERT OR REPLACE INTO traffic VALUES('bad',?1,?2,0,?3)",
            params![minute, rx, mask],
        )
        .unwrap();
        assert!(h.compare_range(&range, false, Some("bad")).is_err());
    }
    h.db.execute_batch(
        "INSERT INTO traffic VALUES('',0,9223372036854775807,0,1),
        ('',60,9223372036854775807,0,1),('',120,2,0,1);",
    )
    .unwrap();
    assert!(h.compare_range(&range, false, None).is_err());
}

#[test]
fn invalid_or_incomplete_payload_frames_rollback_owners_and_totals() {
    let mut h = History::open(Path::new(":memory:")).unwrap();
    let t = now().unwrap() - 60;
    for bad in [
        "relative", "/a ", "/a/..", "/a//b", "/a\nb", "/a/", "/./x", "/",
    ] {
        assert!(h
            .record_payload(t, &[("/first".into(), 1, 1), (bad.into(), 1, 1)])
            .is_err());
        assert!(h.payload_history(60, Some(bad)).is_err());
    }
    assert!(h
        .record_payload(t, &[("".into(), 1, 1), ("".into(), 2, 2)])
        .is_err());
    assert!(h
        .record_payload(t, &[("/a".into(), u64::MAX, 1), ("/b".into(), 1, 0)])
        .is_err());
    assert!(h.record_payload(t, &[("/a".into(), 0, u64::MAX)]).is_err());
    assert!(h.record_payload(u64::MAX, &[("/a".into(), 1, 1)]).is_err());
    h.db.execute_batch(
        "CREATE TEMP TRIGGER skip_union BEFORE INSERT ON payload
         WHEN NEW.owner=-1 BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    assert!(h.record_payload(t, &[("/a".into(), 4, 5)]).is_err());
    h.db.execute_batch("DROP TRIGGER skip_union;").unwrap();
    assert!(h.payload_apps().unwrap().is_empty());
    assert!(h.payload_history(3600, None).unwrap().is_empty());
    let max = i64::MAX as u64;
    h.record_payload(t, &[("/full".into(), 5, max)]).unwrap();
    assert!(h.record_payload(t, &[("/other".into(), 5, 1)]).is_err());
    assert!(h.record_payload(t, &[("/full".into(), 2, 1)]).is_err());
    assert_eq!(h.payload_apps().unwrap(), vec!["/full"]);
    let after = h.payload_history(3600, None).unwrap();
    assert_eq!((after[0].rx, after[0].tx), (5, max));
}

#[test]
fn payload_owner_and_retention_limits() {
    let mut h = History::open(Path::new(":memory:")).unwrap();
    let t = now().unwrap();
    h.db.execute_batch("INSERT INTO payload_owner VALUES(1,'/stale');")
        .unwrap();
    h.db.execute(
        "INSERT INTO payload VALUES(1,?1,10,20,1),(-1,?1,10,20,1)",
        [(t - MONTH - 120) / 60 * 60],
    )
    .unwrap();
    assert!(h.payload_apps().unwrap().is_empty());
    assert!(h.payload_history(MONTH, None).unwrap().is_empty());
    let mut frame: Vec<_> = (0..258).map(|i| (format!("/app{i:03}"), 1, 2)).collect();
    assert!(h.record_payload(t, &frame).is_err());
    frame.pop();
    h.record_payload(t, &frame).unwrap();
    h.record_payload(t - MONTH - 120, &[("/expired".into(), 50, 20)])
        .unwrap();
    assert!(h
        .payload_history(MONTH, Some("/expired"))
        .unwrap()
        .is_empty());
    assert_eq!(
        h.db.query_row(
            "SELECT count(*) FROM payload_owner WHERE app IN ('/expired','/stale')",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(h.payload_apps().unwrap().len(), 256);
    let all = h.payload_history(u64::MAX, None).unwrap();
    assert_eq!((all[0].rx, all[0].tx, all[0].samples), (257, 514, 1));
}

#[cfg(unix)]
#[test]
fn reader_never_creates_migrates_or_writes_and_sees_commits() {
    use std::os::unix::fs::{symlink, DirBuilderExt};
    let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "flow-archive-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let path = dir.join("history.db");
    assert!(History::reader(&path).is_err());
    assert!(!path.exists());
    let legacy = Connection::open(&path).unwrap();
    legacy
        .execute_batch(
            "CREATE TABLE traffic(name TEXT NOT NULL, minute INTEGER NOT NULL,
         rx INTEGER NOT NULL, tx INTEGER NOT NULL, mask INTEGER NOT NULL,
         PRIMARY KEY(name,minute)) WITHOUT ROWID;
         CREATE INDEX retention ON traffic(minute);",
        )
        .unwrap();
    let t = now().unwrap();
    legacy
        .execute("INSERT INTO traffic VALUES('',?1,9,10,1)", [t / 60 * 60])
        .unwrap();
    drop(legacy);
    let reader = History::reader(&path).unwrap();
    assert_eq!(reader.history(3600, None).unwrap()[0].rx, 9);
    assert!(reader.payload_apps().unwrap().is_empty());
    assert_eq!(
        reader
            .db
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(reader);
    let mut writer = History::open(&path).unwrap();
    let mut reader = History::reader(&path).unwrap();
    assert!(reader.expire().is_err());
    assert!(reader.record_payload(t, &[("/a".into(), 10, 11)]).is_err());
    assert!(reader.db.execute("DELETE FROM traffic", []).is_err());
    writer.record_payload(t, &[("/a".into(), 7, 3)]).unwrap();
    assert_eq!(reader.payload_history(3600, None).unwrap()[0].rx, 7);
    writer.record_payload(t, &[("/a".into(), 2, 4)]).unwrap();
    assert_eq!(reader.payload_history(3600, Some("/a")).unwrap()[0].tx, 7);
    drop(reader);
    drop(writer);
    let reopened = History::open(&path).unwrap();
    assert_eq!(reopened.payload_apps().unwrap(), vec!["/a"]);
    assert_eq!(reopened.history(3600, None).unwrap()[0].tx, 10);
    let link = dir.join("link");
    symlink(&path, &link).unwrap();
    assert!(History::reader(&link).is_err());
    reopened
        .db
        .execute_batch("PRAGMA user_version=999;")
        .unwrap();
    drop(reopened);
    assert!(History::reader(&path).is_err());
    assert!(History::open(&path).is_err());
    std::fs::remove_file(link).unwrap();
    for file in ["history.db-wal", "history.db-shm", "history.db"] {
        let _ = std::fs::remove_file(dir.join(file));
    }
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn failed_interface_transaction_rolls_back_and_requires_a_new_baseline() {
    let mut h = History::open(Path::new(":memory:")).unwrap();
    let start = Instant::now();
    let frame = |s, rx| Frame {
        time: 600 + s,
        tick: start + Duration::from_secs(s),
        links: vec![Counter {
            index: 2,
            name: "eth0".into(),
            rx,
            tx: 0,
        }],
    };
    assert!(!h.record(frame(0, 10)).unwrap()[0].rate_valid);
    // Fail on the rollup, after the interface row has already been inserted.
    h.db.execute_batch(
        "CREATE TEMP TRIGGER fail_union BEFORE INSERT ON traffic WHEN NEW.name=''
         BEGIN SELECT RAISE(ABORT,'one failed frame'); END;",
    )
    .unwrap();
    assert!(matches!(h.record(frame(1, 25)), Err(SampleError::Write(_))));
    assert!(h.previous.is_none());
    h.db.execute_batch("DROP TRIGGER fail_union").unwrap();
    for name in [None, Some("eth0")] {
        assert!(h.range(603, 60, name).unwrap().is_empty());
    }
    assert!(!h.record(frame(2, 100)).unwrap()[0].rate_valid);
    assert!(h.record(frame(3, 107)).unwrap()[0].rate_valid);
    for name in [None, Some("eth0")] {
        let rows = h.range(603, 60, name).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].rx, rows[0].samples), (7, 1));
    }
}

#[test]
fn rejected_snapshots_break_the_baseline_without_creating_idle_samples() {
    let mut h = History::open(Path::new(":memory:")).unwrap();
    let links = |rx| {
        vec![Counter {
            index: 2,
            name: "eth0".into(),
            rx,
            tx: 0,
        }]
    };
    assert!(!h.capture(Ok(links(12))).unwrap()[0].rate_valid);
    for rejected in [Err("incomplete link snapshot".to_string()), Ok(vec![])] {
        assert!(matches!(h.capture(rejected), Err(SampleError::Source(_))));
        assert!(h.previous.is_none());
        assert!(!h.capture(Ok(links(100))).unwrap()[0].rate_valid);
    }
    assert!(h.history(3600, None).unwrap().is_empty());
}

#[test]
fn idle_reset_pause_replacement_and_partial_coverage() {
    let mut h = History::open(Path::new(":memory:")).unwrap();
    let start = Instant::now();
    let frame = |s, index, rx| Frame {
        time: 600 + s,
        tick: start + Duration::from_secs(s),
        links: vec![
            Counter {
                name: "eth0".into(),
                index,
                rx,
                tx: rx * 2,
            },
            Counter {
                name: "eth1".into(),
                index: 3,
                rx: 100,
                tx: 0,
            },
        ],
    };
    let initial = h.record(frame(0, 1, 200)).unwrap();
    assert!(initial.iter().all(|i| !i.rate_valid));
    assert_eq!(
        serde_json::to_value(&initial[1]).unwrap()["rate_valid"],
        false
    );
    let sample = h.record(frame(1, 1, 323)).unwrap();
    assert!(sample.iter().all(|i| i.rate_valid));
    assert_eq!(sample[0].rx_rate, 123);
    assert_eq!((sample[1].rx_rate, sample[1].tx_rate), (0, 0));
    assert_eq!(
        serde_json::to_value(&sample[1]).unwrap()["rate_valid"],
        true
    );
    let reset = h.record(frame(2, 1, 0)).unwrap();
    assert!(!reset[0].rate_valid && reset[1].rate_valid);
    let replaced = h.record(frame(3, 2, 500)).unwrap();
    assert!(!replaced[0].rate_valid && replaced[1].rate_valid);
    h.pause();
    let resumed = h.record(frame(4, 2, 700)).unwrap();
    assert!(resumed.iter().all(|i| !i.rate_valid));
    let gap = h.record(frame(60, 2, 900)).unwrap();
    assert!(gap.iter().all(|i| !i.rate_valid));
    let all = h.range(660, 120, None).unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!((all[0].rx, all[0].tx, all[0].samples), (123, 246, 3));
    let first = h.range(660, 120, Some("eth0")).unwrap();
    assert_eq!(first[0].samples, 1);
    let idle = h.range(660, 120, Some("eth1")).unwrap();
    assert_eq!((idle[0].rx, idle[0].samples), (0, 3));
    assert!(h.range(660, 60, Some("unknown")).unwrap().is_empty());
    let recovered = h.record(frame(61, 2, 900)).unwrap();
    assert!(recovered.iter().all(|i| i.rate_valid));
    let mut tx_reset = frame(62, 2, 901);
    tx_reset.links[0].tx = 0;
    assert!(!h.record(tx_reset).unwrap()[0].rate_valid);
}

#[test]
fn application_paths_use_utf8_byte_length_and_preserve_internal_spaces() {
    let budget = Budget::open(Path::new(":memory:")).unwrap();
    let longest = format!("/{}", "я".repeat(2047));
    let oversized = format!("{longest}a");
    for path in [longest.as_str(), "/opt/Моя программа/bin"] {
        budget.configure_app(path, 0, 2, 0).unwrap();
        assert_eq!(budget.admit_for(Some(path), 1, true).unwrap(), 1);
        assert_eq!(budget.app_limits().unwrap()[path].used, 1);
    }
    for path in [
        oversized.as_str(),
        " /a",
        "/a ",
        "/a\u{a0}",
        "/a\u{85}b",
        "//a",
        "/a/.",
        "/a/..",
    ] {
        assert!(budget.configure_app(path, 0, 2, 0).is_err());
        assert!(budget.admit_for(Some(path), 1, true).is_err());
    }
}

#[test]
fn thirty_days_preserve_bytes_and_coverage() {
    let h = History::open(Path::new(":memory:")).unwrap();
    h.db.execute_batch(
        "WITH RECURSIVE m(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM m WHERE i<43200)
         INSERT INTO traffic SELECT '',i*60,10,20,7 FROM m;",
    )
    .unwrap();
    let hours = h.range(MONTH + 59, MONTH, None).unwrap();
    assert_eq!(hours.iter().map(|b| b.rx).sum::<u64>(), 432000);
    assert_eq!(hours.iter().map(|b| b.samples).sum::<u64>(), 129600);
    assert_eq!(hours[0].tx, 59 * 20);
    assert_eq!(hours.last().unwrap().tx, 20);
}

#[test]
fn concurrent_directions_cannot_overdraw() {
    let budget = Budget::open(Path::new(":memory:")).unwrap();
    budget.configure(0, 100_003, 0).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(16));
    let workers: Vec<_> = (0..16)
        .map(|id| {
            let b = budget.clone();
            let ready = barrier.clone();
            std::thread::spawn(move || {
                ready.wait();
                (0..12)
                    .map(|_| b.admit(1200, id % 2 == 0).unwrap())
                    .sum::<usize>()
            })
        })
        .collect();
    assert_eq!(
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .sum::<usize>(),
        100_003
    );
    assert_eq!(budget.status().unwrap().used, 100_003);
    assert_eq!(budget.admit(1, true).unwrap(), 0);
    budget.configure(0, 100_004, 0).unwrap();
    assert_eq!(budget.admit(16, false).unwrap(), 1);
}
