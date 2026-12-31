use super::*;

fn flush(archive: &Archive) -> bool {
    archive
        .barrier()
        .unwrap()
        .recv_timeout(Duration::from_secs(3))
        .unwrap()
}

#[test]
fn interface_loss_survives_recovery_reads_and_reopening() {
    let dir = std::env::temp_dir().join(format!("flow-links-{}", flow_protocol::nonce().unwrap()));
    flow_protocol::private_dir(&dir).unwrap();
    let path = dir.join("history.sqlite");
    let mut samples = [
        Err(SampleError::Source("unavailable".into())),
        Ok(vec![Interface {
            name: "eth0".into(),
            rx: 50,
            tx: 30,
            rx_rate: 0,
            tx_rate: 0,
            rate_valid: false,
        }]),
        Err(SampleError::Write("transaction failed".into())),
        Ok(vec![Interface {
            name: "eth0".into(),
            rx: 100,
            tx: 50,
            rx_rate: 7,
            tx_rate: 1,
            rate_valid: true,
        }]),
    ]
    .into_iter();
    let mut archive = Archive::open_with_sampler(&path, move |_| samples.next().unwrap()).unwrap();
    let mut traffic = Vec::new();
    let mut error = false;
    for (complete, link_error, gap) in [
        (true, true, false),
        (true, false, false),
        (false, true, true),
        (false, false, true),
    ] {
        if link_error && gap {
            // This frame loses only its interface transaction.
            archive.record(true, Some(Rollup::from([("/valid".into(), (11, 0))])));
        } else {
            archive.capture(true, None);
        }
        assert_eq!(flush(&archive), complete);
        assert!(archive.poll(&mut traffic, &mut error));
        assert_eq!((error, archive.gap), (link_error, gap));
    }
    assert_eq!(traffic[0].rx_rate, 7);
    assert!(!flush(&archive));
    archive.close_for_test();
    let reopened = Archive::open(&path).unwrap();
    assert!(reopened.gap);
    assert_eq!(reopened.apps, ["/valid"]);
    assert!(flush(&reopened)); // No new writes lost by the new writer.
    reopened.close_for_test();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn reading_history_cannot_acknowledge_a_failed_write_for_shutdown() {
    let dir = std::env::temp_dir().join(format!("flow-flush-{}", flow_protocol::nonce().unwrap()));
    flow_protocol::private_dir(&dir).unwrap();
    let path = dir.join("history.sqlite");
    let mut archive = Archive::open(&path).unwrap();
    archive.record(false, Some(Rollup::from([("/bad/../path".into(), (1, 0))])));
    assert!(!flush(&archive));
    archive.record(false, Some(Rollup::from([("/valid".into(), (7, 0))])));
    assert!(!flush(&archive));
    assert!(!flush(&archive));
    let reader = History::reader(&path).unwrap();
    assert_eq!(reader.payload_history(3600, None).unwrap()[0].rx, 7);
    drop(reader);
    archive.close_for_test();
    std::fs::remove_dir_all(dir).unwrap();
}
