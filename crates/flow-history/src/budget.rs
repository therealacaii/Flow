#[cfg(unix)]
mod upgrade;

use crate::{err, now};
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::mpsc::{self, Receiver, SyncSender},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

const DAY: u64 = 86400;
const WAIT: Duration = Duration::from_millis(250);
const STOPPED: &str = "budget worker unavailable";
const MAX_APPS: usize = 128;
const MAX_GROUPS: usize = 128;
const UNKNOWN_GROUP: &str = "cannot identify the launch group while group limits are active";
const GROUP_POLICY: &str = "CREATE TABLE group_policy(
    name TEXT PRIMARY KEY, rate INTEGER NOT NULL, quota INTEGER NOT NULL,
    expires INTEGER NOT NULL, upload_rate INTEGER NOT NULL DEFAULT 0,
    period TEXT NOT NULL DEFAULT 'day') WITHOUT ROWID";
const GROUP_DAILY: &str = "CREATE TABLE group_daily(
    name TEXT NOT NULL, day INTEGER NOT NULL, used INTEGER NOT NULL,
    PRIMARY KEY(name,day)) WITHOUT ROWID";
const UNKNOWN: &str = "cannot identify the application while application limits are active";
const UNCERTAIN: &str = "reservation may have been charged; stop forwarding this payload";
pub const RETRY: &str = "budget temporarily busy; retry admission";

// The relay resolves the executable. Do not execute, expand or follow paths
// here: stored policy identities must also work when the program is offline.
fn check_path(path: &str) -> Result<(), String> {
    if path.len() > 4095
        || !path.starts_with('/')
        || path.trim() != path
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .skip(1)
            .any(|s| matches!(s, "" | "." | ".."))
    {
        return Err("expected a canonical absolute executable path".into());
    }
    Ok(())
}

// Keep in sync with flow_policy::valid_launch_group.
fn check_group(name: &str) -> Result<(), String> {
    if (1..=48).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    {
        Ok(())
    } else {
        Err("invalid launch group".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(download: bool) -> Request {
        Request {
            app: None,
            group: None,
            download,
            bytes: 1000,
            datagram: false,
            deadline: Instant::now() + Duration::from_secs(60),
            claim: Arc::new(AtomicBool::new(false)),
            reply: mpsc::channel().0,
        }
    }

    fn from(app: &str, download: bool) -> Request {
        Request {
            app: Some(app.to_owned()),
            ..request(download)
        }
    }

    fn udp(app: &str, bytes: usize, download: bool) -> Request {
        Request {
            datagram: true,
            bytes,
            ..from(app, download)
        }
    }

    fn work(request: Request) -> Request {
        Request {
            group: Some("work".into()),
            ..request
        }
    }

    #[test]
    fn a_lost_acknowledgment_after_commit_does_not_restore_credit() {
        let budget = Budget::open(Path::new(":memory:")).unwrap();
        let limit = Limit {
            quota: 6,
            ..Limit::default()
        };
        budget.configure_limit(None, limit).unwrap();
        budget.configure_limit(Some("/fixture"), limit).unwrap();
        budget.configure_group("work", limit).unwrap();
        // request() deliberately drops the receive half of its reply. The
        // subsequent snapshot is a barrier on the very same owner thread.
        let mut debit = work(from("/fixture", false));
        debit.bytes = 6;
        budget.0.send(Command::Admit(debit)).unwrap();
        assert_eq!(budget.status().unwrap().used, 6);
        assert_eq!(budget.app_limits().unwrap()["/fixture"].used, 6);
        assert_eq!(budget.group_limits().unwrap()["work"].used, 6);
        assert_eq!(
            budget
                .admit_scoped(Some("/fixture"), Some("work"), 6, true)
                .unwrap(),
            0
        );
    }

    #[test]
    fn snapshots_observe_one_commit_and_one_utc_instant() {
        let b = Budget::open(Path::new(":memory:")).unwrap();
        let rule = Limit {
            quota: 100_000,
            ..Limit::default()
        };
        b.configure_limit(None, rule).unwrap();
        b.configure_limit(Some("/app"), rule).unwrap();
        b.configure_group("work", rule).unwrap();
        thread::scope(|scope| {
            let run = scope.spawn(|| {
                for i in 0..250 {
                    if i % 2 == 0 {
                        assert_eq!(
                            b.admit_scoped(Some("/app"), Some("work"), 8, false)
                                .unwrap(),
                            8
                        );
                    } else {
                        assert!(b
                            .admit_datagram_scoped(Some("/app"), Some("work"), 8, true)
                            .unwrap());
                    }
                }
            });
            for _ in 0..250 {
                let state = b.snapshot().unwrap();
                assert_eq!(state.global.used, state.apps["/app"].used);
                assert_eq!(state.global.used, state.groups["work"].used);
            }
            run.join().unwrap();
        });
        assert_eq!(b.snapshot().unwrap().groups["work"].used, 2000);
    }

    #[test]
    fn mixed_group_reserves_only_the_final_payload_across_three_accounts() {
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        let policy = Limit {
            quota: 100,
            ..Limit::default()
        };
        owner.configure(policy, 1).unwrap();
        owner
            .configure_app(
                "/a".into(),
                Limit {
                    quota: 40,
                    ..policy
                },
                1,
            )
            .unwrap();
        owner.configure_app("/b".into(), policy, 1).unwrap();
        owner
            .configure_group(
                "work".into(),
                Limit {
                    rate: 400,
                    upload_rate: 300,
                    quota: 70,
                    ..policy
                },
                1,
            )
            .unwrap();
        let grants = owner
            .batch(
                &[
                    work(udp("/b", 31, false)), // too large for the shared upload bucket
                    work(from("/a", true)),
                    work(udp("/b", 31, false)), // too large for the remaining quota
                    work(udp("/b", 30, false)),
                    work(from("/b", true)),
                    Request {
                        group: Some("".into()),
                        ..from("/b", true)
                    },
                ],
                1,
            )
            .unwrap();
        assert!(matches!(
            grants.as_slice(),
            [
                Grant::Bytes(0, _),
                Grant::Bytes(40, _),
                Grant::Bytes(0, _),
                Grant::Bytes(30, _),
                Grant::Bytes(0, _),
                Grant::Bytes(30, _)
            ]
        ));
        let mut owner = Owner::load(owner.db).unwrap();
        assert_eq!(owner.refresh(1).unwrap().used, 100);
        assert_eq!(owner.app_limits(1).unwrap()["/a"].used, 40);
        assert_eq!(owner.app_limits(1).unwrap()["/b"].used, 60);
        assert_eq!(owner.group_limits(1).unwrap()["work"].used, 70);
        owner
            .configure_group("work".into(), Limit::default(), 1)
            .unwrap();
        owner.configure_group("work".into(), policy, 1).unwrap();
        assert_eq!(owner.group_limits(1).unwrap()["work"].used, 70);
    }

    #[test]
    fn scoped_api_checks_unknown_ordinary_and_registered_launches() {
        let b = Budget::open(Path::new(":memory:")).unwrap();
        let app = Some("/a");
        let limit = Limit {
            quota: 3,
            used: 500,
            ..Limit::default()
        };
        for invalid in ["", "-a", ".g", "a/b", "a b", "a\n", "ё", &"x".repeat(49)] {
            assert!(b.configure_group(invalid, limit).is_err());
        }
        let name = "a_Z-0.work";
        b.configure_group(name, limit).unwrap();
        assert_eq!(b.admit_for(app, 1, true), Err(UNKNOWN_GROUP.into()));
        assert_eq!(
            b.admit_datagram_for(app, 0, true),
            Err(UNKNOWN_GROUP.into())
        );
        assert!(b.admit_scoped(app, Some("-bad"), 1, true).is_err());
        assert_eq!(b.admit_scoped(app, Some(""), 9, true).unwrap(), 9);
        assert!(b
            .admit_datagram_scoped(app, Some("other"), 9, true)
            .unwrap());
        assert!(!b.admit_datagram_scoped(app, Some(name), 4, true).unwrap());
        assert_eq!(b.admit_scoped(app, Some(name), 4, false).unwrap(), 3);
        assert_eq!(b.group_limits().unwrap()[name].used, 3);
        for i in 1..MAX_GROUPS {
            b.configure_group(&format!("g{i}"), limit).unwrap();
        }
        assert!(b.configure_group("extra", limit).is_err());
        b.configure_group(name, Limit::default()).unwrap();
        b.configure_group("extra", limit).unwrap();
        assert_eq!(b.group_limits().unwrap().len(), MAX_GROUPS);
        assert!(b.app_limits().unwrap().is_empty());
    }

    #[test]
    fn concurrent_apps_share_one_group_only_ledger() {
        let b = Budget::open(Path::new(":memory:")).unwrap();
        let limit = Limit {
            quota: 4_003,
            ..Limit::default()
        };
        b.configure_group("work", limit).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let workers: Vec<_> = (0..8)
            .map(|i| {
                let budget = b.clone();
                let ready = barrier.clone();
                thread::spawn(move || {
                    let app = format!("/app{i}");
                    ready.wait();
                    budget
                        .admit_scoped(Some(&app), Some("work"), 1000, i % 2 == 0)
                        .unwrap()
                })
            })
            .collect();
        assert_eq!(
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .sum::<usize>(),
            4_003
        );
        assert_eq!(b.status().unwrap().used, 0);
        b.configure_group("work", Limit::default()).unwrap();
        b.configure_group("work", limit).unwrap();
        assert_eq!(b.group_limits().unwrap()["work"].used, 4_003);
        assert!(!b
            .admit_datagram_scoped(Some("/a"), Some("work"), 1, true)
            .unwrap());
    }

    #[test]
    fn group_expiry_and_utc_rollover_are_checked_at_delivery_and_after_rollback() {
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        let t = 14 * DAY - 2;
        let month = Limit {
            period: Period::Month,
            quota: 100,
            expires: t + 10,
            ..Limit::default()
        };
        owner.configure(month, t).unwrap();
        owner
            .configure_app(
                "/a".into(),
                Limit {
                    expires: t + 9,
                    ..month
                },
                t,
            )
            .unwrap();
        owner
            .configure_group(
                "work".into(),
                Limit {
                    period: Period::Day,
                    expires: t + 1,
                    ..month
                },
                t,
            )
            .unwrap();
        let grants = owner
            .batch(&[work(udp("/a", 30, true)), from("/a", true)], t)
            .unwrap();
        assert!(matches!(grants[1], Grant::UnknownGroup));
        let d = owner.decision(Some("/a"), Some("work"), grants[0], t, 3);
        assert_eq!(d.deadlines, [t + 10, t + 9, t + 1]);
        assert_eq!(d.quota_end_day, Some(14));
        assert_eq!(d.deliver(t + 1, 3).unwrap_err(), UNCERTAIN);
        assert!(matches!(
            owner.batch(&[udp("/a", 10, false)], t + 1).unwrap()[0],
            Grant::Bytes(10, _)
        ));
        assert_eq!(owner.group_limits(t + 1).unwrap()["work"].quota, 0);
        assert_eq!(owner.group_limits(t + 2).unwrap()["work"].used, 0);
        assert_eq!(owner.refresh(t + 2).unwrap().used, 40);
        assert_eq!(owner.group_limits(t).unwrap()["work"].used, 30);
        assert!(matches!(
            owner.batch(&[from("/a", true)], t).unwrap()[0],
            Grant::UnknownGroup
        ));
        owner.configure_group("work".into(), month, t).unwrap();
        owner.batch(&[work(udp("/a", 20, false))], t + 2).unwrap();
        assert_eq!(owner.group_limits(t).unwrap()["work"].used, 50);
        assert_eq!(owner.group_used("work", 14, Period::Day).unwrap(), 20);
        assert_eq!(owner.group_limits(31 * DAY).unwrap()["work"].used, 0);
    }

    #[test]
    fn queued_timeouts_skip_both_ledgers_and_pacers_without_shifting_replies() {
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        let policy = Limit {
            rate: 100,
            upload_rate: 200,
            quota: 100,
            ..Limit::default()
        };
        owner.configure(policy, 1).unwrap();
        owner.configure_app("/a".into(), policy, 1).unwrap();
        // Simulate a stalled previous transaction without sleeping. The first
        // receiver hasn't run yet. The third already won cancellation.
        let expired = Request {
            deadline: Instant::now(),
            ..from("/a", true)
        };
        let cancelled = udp("/a", 20, false);
        assert_eq!(Request::timeout(&cancelled.claim), RETRY);
        let group = [expired, udp("/a", 10, true), cancelled, from("/a", false)];
        let grants = owner.batch(&group, 1).unwrap();
        assert!(matches!(
            grants.as_slice(),
            [
                Grant::Cancelled,
                Grant::Bytes(10, _),
                Grant::Cancelled,
                Grant::Bytes(20, _)
            ]
        ));
        assert_eq!(owner.used(None, 0, Period::Day).unwrap(), 30);
        assert_eq!(owner.used(Some("/a"), 0, Period::Day).unwrap(), 30);
        assert_eq!(Request::timeout(&group[0].claim), RETRY);
        assert_eq!(Request::timeout(&group[1].claim), UNCERTAIN);
        assert_eq!(Request::timeout(&group[3].claim), UNCERTAIN);
        // A claimed request cannot be spent again even if its answer was lost.
        let repeated = owner.batch(&group, 1).unwrap();
        assert!(repeated.iter().all(|g| matches!(g, Grant::Cancelled)));
        assert_eq!(owner.refresh(1).unwrap().used, 30);
        assert_eq!(owner.app_limits(1).unwrap()["/a"].used, 30);
    }

    #[test]
    fn delivery_uses_only_applicable_utc_quota_boundaries() {
        const FEB29: u64 = 1_709_164_800; // midnight entering leap day, 2024 UTC
        const MAR1: u64 = FEB29 + DAY;
        const JAN1: u64 = 1_735_689_600; // midnight entering 2025 UTC
        let policies = [None, Some(Period::Day), Some(Period::Month)];
        let policy = |period: Option<Period>| Limit {
            rate: 1000,
            upload_rate: 1000,
            quota: if period.is_some() { 100 } else { 0 },
            period: period.unwrap_or_default(),
            ..Limit::default()
        };
        for boundary in [FEB29, MAR1, JAN1] {
            let before = boundary - 1;
            let continues = |p| p == Some(Period::Month) && boundary == FEB29;
            for global in policies {
                for app in policies {
                    let mut owner = Owner::open(Path::new(":memory:")).unwrap();
                    owner.configure(policy(global), before).unwrap();
                    owner
                        .configure_app("/a".into(), policy(app), before)
                        .unwrap();
                    let group = [
                        udp("/a", 30, true),
                        Request {
                            bytes: 20,
                            ..from("/a", false)
                        },
                    ];
                    let grants = owner.batch(&group, before).unwrap();
                    let allowed = [global, app]
                        .into_iter()
                        .all(|p| p.is_none() || continues(p));
                    for (grant, size) in grants.into_iter().zip([30, 20]) {
                        let decision = owner.decision(Some("/a"), None, grant, before, 4);
                        assert!(decision.valid(before, 4));
                        assert!(!decision.valid(before - 1, 4));
                        assert!(!decision.valid(boundary, 5));
                        let result = decision.deliver(boundary, 4);
                        if allowed {
                            assert!(matches!(result, Ok(Grant::Bytes(n, _)) if n == size));
                        } else {
                            assert_eq!(result.unwrap_err(), UNCERTAIN);
                        }
                    }
                    // Delivery never reserves again, including when a stale
                    // grant is discarded on just one of the two accounts.
                    assert_eq!(
                        owner.refresh(boundary).unwrap().used,
                        if continues(global) { 50 } else { 0 }
                    );
                    assert_eq!(
                        owner.app_limits(boundary).unwrap()["/a"].used,
                        if continues(app) { 50 } else { 0 }
                    );
                    for (name, period) in [(None, global), (Some("/a"), app)] {
                        assert_eq!(
                            owner.used(name, before / DAY, Period::Day).unwrap(),
                            if period.is_some() { 50 } else { 0 }
                        );
                        assert_eq!(owner.used(name, boundary / DAY, Period::Day).unwrap(), 0);
                    }
                }
            }
        }
    }

    #[test]
    fn one_app_reset_does_not_invalidate_another_grant_in_the_same_batch() {
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        let day = Limit {
            quota: 40,
            ..Limit::default()
        };
        let month = Limit {
            quota: 100,
            period: Period::Month,
            ..Limit::default()
        };
        let t = 14 * DAY - 1;
        owner.configure(month, t).unwrap();
        owner.configure_app("/daily".into(), day, t).unwrap();
        owner.configure_app("/monthly".into(), month, t).unwrap();
        let grants = owner
            .batch(&[from("/daily", true), udp("/monthly", 60, false)], t)
            .unwrap();
        let daily = owner.decision(Some("/daily"), None, grants[0], t, 3);
        let monthly = owner.decision(Some("/monthly"), None, grants[1], t, 3);
        assert_eq!(daily.deliver(t + 1, 3).unwrap_err(), UNCERTAIN);
        assert!(matches!(monthly.deliver(t + 1, 3), Ok(Grant::Bytes(60, _))));
        assert!(matches!(
            owner.batch(&[from("/daily", false)], t + 1).unwrap()[0],
            Grant::Bytes(0, _)
        ));
        assert_eq!(owner.refresh(t).unwrap().used, 100);
        assert_eq!(owner.app_limits(t).unwrap()["/daily"].used, 40);
    }

    #[test]
    fn public_config_uses_ledger_and_serializes_period() {
        assert_eq!(Period::default(), Period::Day);
        assert_eq!(
            serde_json::from_str::<Period>("\"month\"").unwrap(),
            Period::Month
        );
        assert!(serde_json::from_str::<Period>("\"week\"").is_err());
        let b = Budget::open(Path::new(":memory:")).unwrap();
        let limit = Limit {
            upload_rate: 1000,
            quota: 70,
            used: u64::MAX,
            period: Period::Month,
            ..Limit::default()
        };
        b.configure_limit(None, limit).unwrap();
        b.configure_limit(Some("/a"), limit).unwrap();
        assert_eq!(b.admit_for(Some("/a"), 45, false).unwrap(), 45);
        b.configure_limit(None, Limit { used: 0, ..limit }).unwrap();
        b.configure_limit(Some("/a"), Limit { used: 0, ..limit })
            .unwrap();
        assert_eq!(b.status().unwrap().used, 45);
        let app = serde_json::to_value(b.app_limits().unwrap()["/a"]).unwrap();
        assert_eq!(app["used"], 45);
        assert_eq!(app["upload_rate"], 1000);
        assert_eq!(app["period"], "month");
        assert!(b
            .configure_limit(
                None,
                Limit {
                    upload_rate: u64::MAX,
                    ..limit
                }
            )
            .is_err());
        b.configure(0, 100, 0).unwrap();
        assert_eq!(b.status().unwrap().period, Period::Day);
        assert_eq!(b.status().unwrap().upload_rate, 0);
        b.configure_limit(
            Some("/a"),
            Limit {
                upload_rate: 1,
                ..Limit::default()
            },
        )
        .unwrap();
        assert_eq!(b.admit(1, false), Err(UNKNOWN.into()));
        assert!(!b.admit_datagram_for(Some("/a"), 2, false).unwrap());
    }

    #[test]
    fn monthly_deltas_survive_leap_day_policy_changes_restart_and_rollback() {
        const FEB28: u64 = 1_709_078_400;
        const FEB29: u64 = FEB28 + DAY;
        const MAR1: u64 = FEB29 + DAY;
        const JAN1: u64 = 1_735_689_600; // 2025-01-01 UTC
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        let global = Limit {
            quota: 100,
            period: Period::Month,
            ..Limit::default()
        };
        let app = Limit {
            quota: 90,
            upload_rate: 100_000,
            ..global
        };
        owner.configure(global, FEB28).unwrap();
        owner.configure_app("/a".into(), app, FEB28).unwrap();
        for (t, n) in [(FEB28, 40), (FEB29, 30)] {
            assert!(matches!(owner.batch(&[udp("/a", n, false)], t).unwrap()[0],
                Grant::Bytes(bytes, _) if bytes == n));
        }
        assert_eq!(owner.refresh(FEB29).unwrap().used, 70);
        owner
            .configure(
                Limit {
                    period: Period::Day,
                    ..global
                },
                FEB29,
            )
            .unwrap();
        assert_eq!(owner.refresh(FEB29).unwrap().used, 30);
        assert_eq!(owner.app_limits(FEB29).unwrap()["/a"].used, 70);
        owner.batch(&[udp("/a", 10, true)], FEB29).unwrap();
        owner.configure(global, FEB29).unwrap();
        assert_eq!(owner.refresh(FEB28).unwrap().used, 80);
        assert!(matches!(
            owner.batch(&[from("/a", true)], FEB28).unwrap()[0],
            Grant::Bytes(10, _)
        ));
        owner
            .configure_app("/a".into(), Limit::default(), FEB28)
            .unwrap();
        owner.configure_app("/a".into(), app, FEB28).unwrap();
        assert_eq!(owner.app_limits(FEB28).unwrap()["/a"].used, 90);
        assert_eq!(owner.used(None, FEB28 / DAY, Period::Day).unwrap(), 50);
        assert_eq!(
            owner.used(Some("/a"), FEB29 / DAY, Period::Day).unwrap(),
            40
        );
        assert_eq!(owner.refresh(MAR1).unwrap().used, 0);
        owner.batch(&[udp("/a", 25, true)], MAR1).unwrap();
        // Reload from the database, discarding all in-memory policy and credit.
        let mut owner = Owner::load(owner.db).unwrap();
        assert_eq!(owner.refresh(MAR1).unwrap().used, 25);
        assert_eq!(
            owner.app_limits(MAR1).unwrap()["/a"].upload_rate,
            app.upload_rate
        );
        assert_eq!(owner.refresh(FEB29).unwrap().used, 90);
        assert!(matches!(
            owner.batch(&[from("/a", false)], FEB29).unwrap()[0],
            Grant::Bytes(0, _)
        ));
        owner.batch(&[udp("/a", 20, true)], JAN1 - 1).unwrap();
        assert_eq!(owner.refresh(JAN1).unwrap().used, 0);
        assert_eq!(owner.app_limits(JAN1).unwrap()["/a"].used, 0);
        assert_eq!(owner.refresh(JAN1 - 1).unwrap().used, 20);
    }

    #[test]
    fn independent_directional_credit_in_mixed_batch() {
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        let global = Limit {
            rate: 100,
            upload_rate: 200,
            quota: 100,
            ..Limit::default()
        };
        let app = Limit {
            rate: 40,
            upload_rate: 70,
            expires: 5,
            ..global
        };
        owner.configure(global, 1).unwrap();
        owner.configure_app("/a".into(), app, 1).unwrap();
        let grants = owner
            .batch(
                &[
                    udp("/a", 8, false),
                    from("/a", false),
                    from("/a", true),
                    udp("/a", 1, false),
                    udp("/b", 14, false),
                    from("/b", false),
                    from("/b", true),
                    from("/b", false),
                    from("/a", true),
                ],
                1,
            )
            .unwrap();
        assert!(matches!(
            grants.as_slice(),
            [
                Grant::Bytes(0, _),
                Grant::Bytes(7, _),
                Grant::Bytes(4, _),
                Grant::Bytes(0, _),
                Grant::Bytes(0, _),
                Grant::Bytes(13, _),
                Grant::Bytes(6, _),
                Grant::Wait(_),
                Grant::Wait(_)
            ]
        ));
        assert_eq!(owner.refresh(1).unwrap().used, 30);
        assert_eq!(owner.app_limits(1).unwrap()["/a"].used, 11);
        assert_eq!(owner.app_limits(5).unwrap()["/a"].upload_rate, 0);
    }

    #[test]
    fn deferred_commit_failure_preserves_all_balances_and_pacers() {
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        let limit = Limit {
            quota: 200,
            rate: 100,
            upload_rate: 200,
            period: Period::Month,
            ..Limit::default()
        };
        owner.configure(limit, 1).unwrap();
        owner.configure_app("/a".into(), limit, 1).unwrap();
        owner.configure_group("work".into(), limit, 1).unwrap();
        owner
            .db
            .execute_batch(
                "PRAGMA foreign_keys=ON;
             CREATE TABLE parent(id INTEGER PRIMARY KEY);
             CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
              CREATE TRIGGER reject_commit AFTER INSERT ON group_daily
             BEGIN INSERT INTO child VALUES(1); END;",
            )
            .unwrap();
        let group = [work(udp("/a", 10, true)), work(from("/a", false))];
        let result = owner.batch(&group, 1);
        assert!(result.unwrap_err().contains("FOREIGN KEY"));
        for request in &group {
            assert_eq!(Request::timeout(&request.claim), UNCERTAIN);
        }
        for account in [owner.global, owner.apps["/a"], owner.groups["work"]] {
            assert_eq!(account.limit.used, 0);
            assert_eq!(account.download.credit, Pacer::capacity(100));
            assert_eq!(account.upload.credit, Pacer::capacity(200));
        }
        assert_eq!(owner.used(None, 0, Period::Month).unwrap(), 0);
        assert_eq!(owner.used(Some("/a"), 0, Period::Month).unwrap(), 0);
        assert_eq!(owner.group_used("work", 0, Period::Month).unwrap(), 0);
    }

    #[test]
    fn upgrade_preserves_legacy_app_ledger_and_tightened_quota() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE policy(id INTEGER PRIMARY KEY CHECK(id=1), rate INTEGER NOT NULL,
                quota INTEGER NOT NULL, expires INTEGER NOT NULL);
             CREATE TABLE daily(day INTEGER PRIMARY KEY, used INTEGER NOT NULL);
             CREATE TABLE app_policy(app TEXT PRIMARY KEY, rate INTEGER NOT NULL,
                quota INTEGER NOT NULL, expires INTEGER NOT NULL) WITHOUT ROWID;
             CREATE TABLE app_daily(app TEXT NOT NULL, day INTEGER NOT NULL,
                used INTEGER NOT NULL, PRIMARY KEY(app,day)) WITHOUT ROWID;
             INSERT INTO policy VALUES(1,0,500,0);
             INSERT INTO daily VALUES(1,40),(2,30);
             INSERT INTO app_policy VALUES('/a',100,60,0);
             INSERT INTO app_daily VALUES('/a',1,35),('/a',2,30);",
        )
        .unwrap();
        let mut owner = Owner::load(db).unwrap();
        let old = owner.app_limits(2 * DAY).unwrap()["/a"];
        assert_eq!(
            (old.period, old.rate, old.upload_rate, old.used),
            (Period::Day, 100, 0, 30)
        );
        owner
            .configure_app(
                "/a".into(),
                Limit {
                    period: Period::Month,
                    ..old
                },
                2 * DAY,
            )
            .unwrap();
        assert!(matches!(
            owner.batch(&[from("/a", false)], 2 * DAY).unwrap()[0],
            Grant::Bytes(0, _)
        ));
        assert_eq!(owner.app_limits(2 * DAY).unwrap()["/a"].used, 65);
        assert_eq!(owner.refresh(2 * DAY).unwrap().used, 30);
    }

    #[test]
    fn schema_rejects_unknown_versions_invalid_rules_and_old_open_sequence() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA user_version=99;").unwrap();
        assert!(Owner::load(db).is_err());
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE policy(id INTEGER PRIMARY KEY);")
            .unwrap();
        assert!(Owner::load(db).is_err());
        for mutation in [
            "UPDATE policy SET period='week'",
            "UPDATE policy SET upload_rate=-1",
            "INSERT INTO daily VALUES(1,-1)",
            "INSERT INTO app_daily VALUES('relative',1,10)",
            "INSERT INTO group_daily VALUES('bad/name',1,10)",
            "INSERT INTO group_daily VALUES('work',1,-1)",
            "INSERT INTO group_policy VALUES('',0,1,0,0,'day')",
            "DROP TABLE group_policy",
            "ALTER TABLE policy ADD COLUMN unknown INTEGER",
        ] {
            let owner = Owner::open(Path::new(":memory:")).unwrap();
            assert!(owner
                .db
                .execute_batch("INSERT OR IGNORE INTO policy VALUES(1,0,0,0)")
                .is_err());
            owner.db.execute_batch(mutation).unwrap();
            assert!(Owner::load(owner.db).is_err());
        }
    }

    #[test]
    fn stalled_status_and_full_queue_return_errors() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let budget = Budget(sender, Arc::new(AtomicU64::new(0)));
        assert_eq!(budget.status().unwrap_err(), "budget status timed out");
        assert_eq!(budget.app_limits().unwrap_err(), "budget queue full");
        drop(receiver);
    }

    #[test]
    fn datagram_size_identity_and_both_quota_boundaries() {
        let b = Budget::open(Path::new(":memory:")).unwrap();
        let path = Some("/a");
        assert!(b.admit_datagram_for(None, 0, true).is_err());
        assert!(b.admit_datagram_for(None, 1, false).is_err());
        assert!(b.admit_datagram_for(path, 65_536, true).is_err());
        b.configure(0, 65_535, 0).unwrap();
        b.configure_app("/a", 0, 65_534, 0).unwrap();
        assert!(b.admit_datagram_for(path, 0, true).unwrap());
        assert!(!b.admit_datagram_for(path, 65_535, false).unwrap());
        assert_eq!(b.status().unwrap().used, 0);
        assert_eq!(b.app_limits().unwrap()["/a"].used, 0);
        b.configure_app("/a", 0, 70_000, 0).unwrap();
        assert!(b.admit_datagram_for(path, 65_535, true).unwrap());
        assert!(!b.admit_datagram_for(path, 1, false).unwrap());
        assert_eq!(b.status().unwrap().used, 65_535);
        assert_eq!(b.app_limits().unwrap()["/a"].used, 65_535);
    }

    #[test]
    fn udp_never_enlarges_a_slow_download_bucket() {
        let b = Budget::open(Path::new(":memory:")).unwrap();
        b.configure(1, 10, 0).unwrap();
        b.configure_app("/a", 1, 10, 0).unwrap();
        assert!(!b.admit_datagram_for(Some("/a"), 2, true).unwrap());
        assert!(b.admit_datagram_for(Some("/a"), 1, true).unwrap());
        assert!(b.admit_datagram_for(Some("/a"), 2, false).unwrap());
        assert_eq!(b.status().unwrap().used, 3);
        assert_eq!(b.app_limits().unwrap()["/a"].used, 3);
    }

    #[test]
    fn mixed_group_shares_rate_credit_and_never_charges_dropped_packets() {
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        let global = Limit {
            rate: 1000,
            quota: 150,
            expires: 4,
            ..Limit::default()
        };
        owner.configure(global, 1).unwrap();
        owner
            .configure_app(
                "/a".into(),
                Limit {
                    rate: 400,
                    quota: 60,
                    expires: 3,
                    ..Limit::default()
                },
                1,
            )
            .unwrap();
        let group = [
            udp("/a", 41, true), // app has 40 bytes of rate credit
            udp("/a", 40, true),
            udp("/a", 1, true),   // no app credit
            udp("/b", 61, true),  // global has 60 bytes of rate credit
            from("/b", true),     // TCP can take the remaining 60
            udp("/b", 1, true),   // no global credit
            udp("/a", 21, false), // app has 20 bytes of daily quota
            from("/a", false),    // TCP can take those 20
            udp("/b", 31, false), // global has 30 bytes of daily quota
        ];
        assert!(matches!(
            owner.batch(&group, 1).unwrap().as_slice(),
            [
                Grant::Bytes(0, _),
                Grant::Bytes(40, _),
                Grant::Bytes(0, _),
                Grant::Bytes(0, _),
                Grant::Bytes(60, _),
                Grant::Bytes(0, _),
                Grant::Bytes(0, _),
                Grant::Bytes(20, _),
                Grant::Bytes(0, _)
            ]
        ));
        assert_eq!(owner.refresh(1).unwrap().used, 120);
        assert_eq!(owner.app_limits(1).unwrap()["/a"].used, 60);
        assert!(matches!(
            owner.batch(&[udp("/a", 30, false)], 3).unwrap()[0],
            Grant::Bytes(30, _)
        ));
        assert_eq!(owner.refresh(3).unwrap().used, 150);
        assert_eq!(owner.app_limits(3).unwrap()["/a"].used, 60);
        assert!(matches!(
            owner.batch(&[udp("/a", 1000, true)], 4).unwrap()[0],
            Grant::Bytes(1000, _)
        ));
    }

    #[test]
    fn concurrent_apps_and_directions_charge_only_the_final_grants() {
        let b = Budget::open(Path::new(":memory:")).unwrap();
        b.configure(0, 50_003, 0).unwrap();
        b.configure_app("/a", 0, 22_001, 0).unwrap();
        b.configure_app("/b", 0, 22_002, 0).unwrap();
        assert_eq!(b.admit(1000, true), Err(UNKNOWN.into()));
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let workers: Vec<_> = (0..16)
            .map(|id| {
                let budget = b.clone();
                let ready = barrier.clone();
                thread::spawn(move || {
                    ready.wait();
                    let path = if id < 8 { "/a" } else { "/b" };
                    (0..5)
                        .map(|_| budget.admit_for(Some(path), 1000, id % 2 == 0).unwrap())
                        .sum::<usize>()
                })
            })
            .collect();
        assert_eq!(
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .sum::<usize>(),
            44_003
        );
        assert_eq!(b.status().unwrap().used, 44_003);
        assert_eq!(b.app_limits().unwrap()["/a"].used, 22_001);
        b.configure_app("/a", 0, 0, 1).unwrap();
        assert!(!b.app_limits().unwrap().contains_key("/a"));
        b.configure_app("/a", 0, 40_000, 0).unwrap();
        assert_eq!(b.admit_for(Some("/a"), 10_000, true).unwrap(), 6_000);
        assert_eq!(b.app_limits().unwrap()["/a"].used, 28_001);
        assert_eq!(b.admit_for(Some("/other"), 1, false).unwrap(), 0);
    }

    #[test]
    fn app_write_failure_rolls_back_global_and_other_app() {
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        let limit = Limit {
            quota: 5000,
            ..Limit::default()
        };
        owner.configure(limit, 1).unwrap();
        for app in ["/a", "/b"] {
            owner.configure_app(app.into(), limit, 1).unwrap();
        }
        owner
            .db
            .execute_batch(
                "CREATE TRIGGER stop_b BEFORE INSERT ON app_daily WHEN NEW.app='/b'
             BEGIN SELECT RAISE(ABORT,'write failure'); END;",
            )
            .unwrap();
        assert!(owner
            .batch(&[from("/a", true), udp("/b", 1000, false)], 1)
            .is_err());
        assert_eq!(owner.refresh(1).unwrap().used, 0);
        assert_eq!(owner.app_limits(1).unwrap()["/a"].used, 0);
        assert_eq!(
            owner
                .db
                .query_row(
                    "SELECT (SELECT count(*) FROM daily)+(SELECT count(*) FROM app_daily)",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
    }

    #[test]
    fn app_rate_does_not_consume_unused_global_credit() {
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        owner
            .configure(
                Limit {
                    rate: 1000,
                    ..Limit::default()
                },
                1,
            )
            .unwrap();
        owner
            .configure_app(
                "/a".into(),
                Limit {
                    rate: 100,
                    quota: 1000,
                    expires: 3,
                    ..Limit::default()
                },
                1,
            )
            .unwrap();
        let group = [
            request(true),
            from("/a", true),
            from("/a", true),
            from("/b", true),
            from("/a", false),
        ];
        assert!(matches!(
            owner.batch(&group, 1).unwrap().as_slice(),
            [
                Grant::Unknown,
                Grant::Bytes(10, _),
                Grant::Wait(_),
                Grant::Bytes(90, _),
                Grant::Bytes(990, _)
            ]
        ));
        let expired = owner.app_limits(3).unwrap()["/a"];
        assert_eq!(
            (expired.rate, expired.quota, expired.used, expired.expires),
            (0, 0, 1000, 3)
        );
        assert!(matches!(
            owner.batch(&[request(false)], 3).unwrap()[0],
            Grant::Bytes(1000, _)
        ));
        let decision = Decision {
            grant: Grant::Bytes(10, 0),
            quota_end_day: Some(1),
            version: 4,
            time: 2,
            deadlines: [0, 3, 0],
        };
        assert!(!decision.valid(2, 5));
        assert!(!decision.valid(3, 4));
        assert!(decision.valid(2, 4));
    }

    #[test]
    fn rate_only_expiry_preserves_an_already_paced_grant() {
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        let speed = Limit {
            rate: 100,
            upload_rate: 200,
            expires: 10,
            ..Limit::default()
        };
        owner.configure(speed, 1).unwrap();
        owner
            .configure_app(
                "/a".into(),
                Limit {
                    expires: 11,
                    ..speed
                },
                1,
            )
            .unwrap();
        let grant = owner.batch(&[from("/a", true)], 9).unwrap()[0];
        let decision = owner.decision(Some("/a"), None, grant, 9, 4);
        assert!(matches!(decision.grant, Grant::Bytes(10, _)));
        assert_eq!(decision.quota_end_day, None);
        assert!(decision.valid(10, 4));
        assert!(decision.valid(11, 4));
        assert!(!decision.valid(10, 5));
        assert!(!decision.valid(8, 4));
        assert!(decision.valid(DAY, 4));
        // Even a still-active quota on the *other* account makes a stale
        // grant unsafe to retry after the speed policy expires.
        owner
            .configure_app(
                "/a".into(),
                Limit {
                    quota: 100,
                    ..Limit::default()
                },
                9,
            )
            .unwrap();
        let grant = owner.batch(&[from("/a", false)], 9).unwrap()[0];
        let charged = owner.decision(Some("/a"), None, grant, 9, 5);
        assert_eq!(charged.quota_end_day, Some(1));
        assert!(charged.valid(9, 5));
        assert!(!charged.valid(10, 5));
    }

    #[test]
    fn bounded_canonical_policy_keys_and_checked_sql_values() {
        let budget = Budget::open(Path::new(":memory:")).unwrap();
        for bad in [
            "", "/", "./a", "/a/", "/a//b", "/a/../b", "/./b", "/a\0", "/a\nb",
        ] {
            assert!(budget.configure_app(bad, 1, 0, 0).is_err());
            assert!(budget.admit_for(Some(bad), 1, true).is_err());
        }
        assert!(budget.configure_app("/a", u64::MAX, 0, 0).is_err());
        assert!(budget.configure_app("/a", 0, u64::MAX, 0).is_err());
        assert!(budget.configure_app("/a", 0, 1, u64::MAX).is_err());
        for i in 0..MAX_APPS {
            budget.configure_app(&format!("/app{i}"), 0, 1, 0).unwrap();
        }
        assert!(budget.configure_app("/extra", 0, 1, 0).is_err());
        budget.configure_app("/app0", 0, 2, 0).unwrap();
        budget.configure_app("/app1", 0, 0, 0).unwrap();
        budget.configure_app("/extra", 0, 1, 0).unwrap();
        assert_eq!(budget.app_limits().unwrap().len(), MAX_APPS);
    }

    #[test]
    fn utc_rollback_expiry_and_restart() {
        let path = std::env::temp_dir().join(format!(
            "flow-history-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let start = DAY * 20 - 1;
        // Opening a pre-app database must leave its policy and ledger intact.
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE policy(id INTEGER PRIMARY KEY CHECK(id=1), rate INTEGER NOT NULL,
                quota INTEGER NOT NULL, expires INTEGER NOT NULL);
             CREATE TABLE daily(day INTEGER PRIMARY KEY, used INTEGER NOT NULL);
             INSERT INTO policy VALUES(1,0,500,0);
             INSERT INTO daily VALUES(18,345);",
            )
            .unwrap();
        let mut owner = Owner::open(&path).unwrap();
        let legacy = owner.refresh(start - DAY).unwrap();
        assert_eq!((legacy.quota, legacy.used), (500, 345));
        assert!(owner.app_limits(start).unwrap().is_empty());
        let policy = Limit {
            quota: 77,
            expires: start + 2,
            ..Limit::default()
        };
        owner.configure(policy, start).unwrap();
        owner
            .configure_app(
                "/a".into(),
                Limit {
                    quota: 99,
                    ..policy
                },
                start,
            )
            .unwrap();
        assert!(owner.configure(policy, start + 2).is_err());
        assert!(matches!(
            owner.batch(&[from("/a", false)], start).unwrap()[0],
            Grant::Bytes(77, 19)
        ));
        assert!(matches!(
            owner.batch(&[from("/a", true)], start + 1).unwrap()[0],
            Grant::Bytes(77, 20)
        ));
        assert!(matches!(
            owner.batch(&[request(true)], start + 2).unwrap()[0],
            Grant::Bytes(1000, 20)
        ));
        assert!(Owner::open(&path).is_err());
        drop(owner);
        let mut again = Owner::open(&path).unwrap();
        assert_eq!(again.app_limits(start + 1).unwrap()["/a"].used, 77);
        assert_eq!(again.app_limits(start).unwrap()["/a"].used, 77);
        assert_eq!(again.refresh(start).unwrap().used, 77);
        assert!(matches!(
            again.batch(&[from("/a", true)], start).unwrap()[0],
            Grant::Bytes(0, 19)
        ));
    }

    #[test]
    fn failed_write_does_not_grant_or_change_policy() {
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        owner
            .configure(
                Limit {
                    quota: 100,
                    ..Limit::default()
                },
                1,
            )
            .unwrap();
        owner.db.execute_batch("PRAGMA query_only=ON;").unwrap();
        assert!(owner.batch(&[request(true), request(false)], 1).is_err());
        assert!(owner.configure(Limit::default(), 1).is_err());
        let current = owner.refresh(1).unwrap();
        assert_eq!((current.used, current.quota), (0, 100));
    }

    #[test]
    fn sqlite_full_rolls_back_the_whole_group() {
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        owner
            .configure(
                Limit {
                    quota: 1500,
                    ..Limit::default()
                },
                1,
            )
            .unwrap();
        owner
            .db
            .execute_batch(
                "CREATE TABLE padding(value BLOB);
             CREATE TRIGGER consume_space AFTER INSERT ON daily
             BEGIN INSERT INTO padding VALUES(zeroblob(262144)); END;
             PRAGMA max_page_count=8;",
            )
            .unwrap();
        let error = owner
            .batch(&[request(false), request(true)], 1)
            .unwrap_err();
        assert!(error.contains("full"), "{error}");
        assert_eq!(owner.refresh(1).unwrap().used, 0);
        assert_eq!(
            owner
                .db
                .query_row("SELECT count(*) FROM daily", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn one_pacer_for_downloads_uploads_only_spend_quota() {
        let mut owner = Owner::open(Path::new(":memory:")).unwrap();
        owner
            .configure(
                Limit {
                    rate: 100,
                    quota: 500,
                    ..Limit::default()
                },
                1,
            )
            .unwrap();
        let grants = owner
            .batch(&[request(true), request(true), request(false)], 1)
            .unwrap();
        assert!(matches!(
            grants.as_slice(),
            [Grant::Bytes(10, _), Grant::Wait(_), Grant::Bytes(490, _)]
        ));
        let tick = Instant::now();
        let mut p = Pacer::new(1, tick);
        assert_eq!(p.available(1, tick, 20), Ok(1));
        p.credit -= Pacer::UNIT;
        assert_eq!(
            p.available(1, tick + Duration::from_millis(750), 20),
            Err(Duration::from_millis(250))
        );
        assert_eq!(p.available(1, tick + Duration::from_secs(1), 20), Ok(1));
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Period {
    #[default]
    Day,
    Month,
}

impl Period {
    fn key(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Month => "month",
        }
    }

    fn bounds(self, db: &Connection, day: u64) -> Result<(u64, u64), String> {
        match self {
            Self::Day => Ok((day, day + 1)),
            // SQLite's unixepoch is UTC unless the localtime modifier is used.
            // Include the whole month: a clock rollback must not hide later debits.
            Self::Month => db.prepare_cached(
                "SELECT CAST(strftime('%s',?1,'unixepoch','start of month') AS INTEGER)/86400,
                        CAST(strftime('%s',?1,'unixepoch','start of month','+1 month') AS INTEGER)/86400"
            ).map_err(err)?.query_row([day * DAY], |r| Ok((r.get(0)?, r.get(1)?))).map_err(err),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Limit {
    pub rate: u64,
    pub upload_rate: u64,
    pub quota: u64,
    pub used: u64,
    pub expires: u64,
    pub period: Period,
}

impl Limit {
    fn active(self, time: u64) -> bool {
        self.expires == 0 || time < self.expires
    }

    fn effective(mut self, time: u64) -> Self {
        if !self.active(time) {
            self.rate = 0;
            self.upload_rate = 0;
            self.quota = 0;
        }
        self
    }

    fn validate(self, time: u64) -> Result<(), String> {
        if !self.active(time) {
            return Err("limit deadline has passed".into());
        }
        if self
            .rate
            .max(self.upload_rate)
            .max(self.quota)
            .max(self.expires)
            > i64::MAX as u64
        {
            return Err("limit exceeds SQLite integer range".into());
        }
        Ok(())
    }

    fn disabled(self) -> bool {
        self.rate == 0 && self.upload_rate == 0 && self.quota == 0
    }
}

/// One SQLite owner per relay. Share clones between directions and connections.
#[derive(Clone)]
pub struct Budget(SyncSender<Command>, Arc<AtomicU64>);

/// One observation of the three accounts, ordered against every admission.
pub struct BudgetSnapshot {
    pub global: Limit,
    pub apps: BTreeMap<String, Limit>,
    pub groups: BTreeMap<String, Limit>,
}

impl BudgetSnapshot {
    pub fn has_active_limits(&self) -> bool {
        !self.global.disabled()
            || self
                .apps
                .values()
                .chain(self.groups.values())
                .any(|l| !l.disabled())
    }
}

type Reply<T> = mpsc::Sender<Result<T, String>>;
enum Command {
    Snapshot(Reply<BudgetSnapshot>),
    Status(Reply<Limit>),
    Apps(Reply<BTreeMap<String, Limit>>),
    Groups(Reply<BTreeMap<String, Limit>>),
    Configure(Target, Limit, Reply<()>),
    Admit(Request),
}

enum Target {
    Global,
    App(String),
    Group(String),
}

struct Request {
    app: Option<String>,
    group: Option<String>,
    bytes: usize,
    download: bool,
    datagram: bool,
    deadline: Instant,
    // Exactly one side wins: the owner starts accounting, or the caller
    // cancels while queued and can safely retry the same bytes.
    claim: Arc<AtomicBool>,
    reply: Reply<Decision>,
}

impl Request {
    fn start(&self, tick: Instant) -> bool {
        tick < self.deadline && !self.claim.swap(true, Ordering::AcqRel)
    }

    fn timeout(claim: &AtomicBool) -> &'static str {
        if claim.swap(true, Ordering::AcqRel) {
            UNCERTAIN
        } else {
            RETRY
        }
    }
}

struct Decision {
    grant: Grant,
    // Exclusive UTC day at which the earliest applicable quota resets.
    // The day used for the ledger key is not itself a delivery deadline.
    quota_end_day: Option<u64>,
    version: u64,
    time: u64,
    deadlines: [u64; 3],
}

impl Decision {
    fn valid(&self, time: u64, version: u64) -> bool {
        if self.version != version
            || time < self.time
            || self.quota_end_day.is_some_and(|end| time / DAY >= end)
            || matches!(self.grant, Grant::Bytes(_, day) if day != self.time / DAY)
        {
            return false;
        }
        let expired = self
            .deadlines
            .iter()
            .any(|&end| self.time < end && end <= time);
        // With unchanged policy and forward time the only possible change
        // is relaxation. Deliver a previously paced, uncharged grant once.
        !expired
            || (self.quota_end_day.is_none() && matches!(self.grant, Grant::Bytes(n, _) if n > 0))
    }

    fn deliver(self, time: u64, version: u64) -> Result<Grant, String> {
        if !self.valid(time, version) {
            return Err(match self.grant {
                Grant::Bytes(n, _) if n > 0 => UNCERTAIN,
                _ => RETRY,
            }
            .into());
        }
        Ok(self.grant)
    }
}

#[derive(Clone, Copy, Debug)]
enum Grant {
    Bytes(usize, u64),
    Wait(Duration),
    Unknown,
    UnknownGroup,
    Cancelled,
}

impl Budget {
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::start(Owner::open(path)?)
    }

    /// Persistent service database in a private, caller-verified directory.
    /// Once the external establishment marker exists, opening requires an
    /// intact current database; no creation, migration or recovery from a snapshot.
    #[cfg(unix)]
    pub fn open_persistent(path: &Path, established: bool) -> Result<Self, String> {
        Self::open_versioned(path, if established { 2 } else { 0 })
    }

    /// Minimum schema established by the caller's durable marker.
    /// Only zero permits creation. Snapshots are never restored automatically.
    #[cfg(unix)]
    pub fn open_versioned(path: &Path, established: u32) -> Result<Self, String> {
        Self::start(upgrade::open_versioned(path, established)?)
    }

    fn start(owner: Owner) -> Result<Self, String> {
        let (send, receive) = mpsc::sync_channel(256);
        let version = Arc::new(AtomicU64::new(0));
        let shared = version.clone();
        thread::Builder::new()
            .name("flow-budget".into())
            .spawn(move || owner.run(receive, shared))
            .map_err(|e| e.to_string())?;
        Ok(Self(send, version))
    }

    pub fn status(&self) -> Result<Limit, String> {
        self.inspect(Command::Status)
    }

    pub fn snapshot(&self) -> Result<BudgetSnapshot, String> {
        self.inspect(Command::Snapshot)
    }

    pub fn app_limits(&self) -> Result<BTreeMap<String, Limit>, String> {
        self.inspect(Command::Apps)
    }

    pub fn group_limits(&self) -> Result<BTreeMap<String, Limit>, String> {
        self.inspect(Command::Groups)
    }

    fn inspect<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> Result<T, String> {
        let (tx, rx) = mpsc::channel();
        self.0.try_send(command(tx)).map_err(|e| match e {
            mpsc::TrySendError::Full(_) => "budget queue full",
            mpsc::TrySendError::Disconnected(_) => STOPPED,
        })?;
        rx.recv_timeout(WAIT).map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => "budget status timed out",
            mpsc::RecvTimeoutError::Disconnected => STOPPED,
        })?
    }

    /// Bytes/second, daily payload bytes, Unix deadline. Zero disables each
    /// setting independently. Edits never replenish today's spent credit.
    pub fn configure(&self, rate: u64, quota: u64, expires: u64) -> Result<(), String> {
        self.configure_limit(
            None,
            Limit {
                rate,
                quota,
                expires,
                ..Limit::default()
            },
        )
    }

    pub fn configure_app(
        &self,
        app: &str,
        rate: u64,
        quota: u64,
        expires: u64,
    ) -> Result<(), String> {
        self.configure_limit(
            Some(app),
            Limit {
                rate,
                quota,
                expires,
                ..Limit::default()
            },
        )
    }

    /// Replace the policy. Only committed daily ledger entries determine usage.
    pub fn configure_limit(&self, app: Option<&str>, limit: Limit) -> Result<(), String> {
        if let Some(path) = app {
            check_path(path)?;
        }
        self.configure_target(app.map_or(Target::Global, |p| Target::App(p.into())), limit)
    }

    pub fn configure_group(&self, name: &str, limit: Limit) -> Result<(), String> {
        check_group(name)?;
        self.configure_target(Target::Group(name.into()), limit)
    }

    fn configure_target(&self, target: Target, mut limit: Limit) -> Result<(), String> {
        limit.used = 0;
        // Check the storage range even for a removal with an old deadline.
        // The owner checks actual expiry when applying an enabled rule.
        limit.validate(0)?;
        let (tx, rx) = mpsc::channel();
        self.0
            .send(Command::Configure(target, limit, tx))
            .map_err(|_| STOPPED)?;
        rx.recv().map_err(|_| STOPPED)?
    }

    /// Reserve before forwarding. For nonempty input only quota exhaustion
    /// returns zero. RETRY means keep the payload and call admit again.
    /// A timeout during COMMIT may conservatively spend undelivered credit.
    pub fn admit(&self, bytes: usize, download: bool) -> Result<usize, String> {
        self.admit_for(None, bytes, download)
    }

    /// `app` must come from the relay's trusted identity lookup, not the TCP peer.
    pub fn admit_for(
        &self,
        app: Option<&str>,
        bytes: usize,
        download: bool,
    ) -> Result<usize, String> {
        self.admit_scoped(app, None, bytes, download)
    }

    /// Use only verified identities. None means unknown, Some("") a verified
    /// ordinary launch, and a nonempty name a registered launch group.
    pub fn admit_scoped(
        &self,
        app: Option<&str>,
        group: Option<&str>,
        bytes: usize,
        download: bool,
    ) -> Result<usize, String> {
        reserve(self, app, group, bytes, download, false)
    }

    /// Reserve one UDP payload (0..=65535 bytes) for a verified executable.
    /// Each direction must fit all applicable token buckets without waiting. Each
    /// enabled rate caps its burst at max(1, floor(rate / 10)) bytes, so a
    /// larger datagram is always dropped until that rate changes or expires.
    /// Only `Ok(true)` authorizes forwarding. Never retry an ambiguous charge.
    pub fn admit_datagram_for(
        &self,
        app: Option<&str>,
        bytes: usize,
        download: bool,
    ) -> Result<bool, String> {
        self.admit_datagram_scoped(app, None, bytes, download)
    }

    /// Same identity semantics as admit_scoped; UDP always requires an app.
    pub fn admit_datagram_scoped(
        &self,
        app: Option<&str>,
        group: Option<&str>,
        bytes: usize,
        download: bool,
    ) -> Result<bool, String> {
        let path = app.ok_or("cannot identify the application for UDP admission")?;
        if bytes > u16::MAX as usize {
            return Err("UDP payload exceeds 65535 bytes".into());
        }
        reserve(self, Some(path), group, bytes, download, true).map(|n| n == bytes)
    }
}

fn reserve(
    budget: &Budget,
    app: Option<&str>,
    group: Option<&str>,
    bytes: usize,
    download: bool,
    datagram: bool,
) -> Result<usize, String> {
    if let Some(path) = app {
        check_path(path)?;
    }
    if let Some(name) = group.filter(|s| !s.is_empty()) {
        check_group(name)?;
    }
    let deadline = Instant::now() + WAIT;
    loop {
        if Instant::now() >= deadline {
            return Err(RETRY.into());
        }
        let (reply, rx) = mpsc::channel();
        let claim = Arc::new(AtomicBool::new(false));
        budget
            .0
            .try_send(Command::Admit(Request {
                app: app.map(str::to_owned),
                group: group.map(str::to_owned),
                bytes,
                download,
                datagram,
                deadline,
                claim: claim.clone(),
                reply,
            }))
            .map_err(|e| match e {
                mpsc::TrySendError::Full(_) => RETRY,
                mpsc::TrySendError::Disconnected(_) => STOPPED,
            })?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let decision = rx.recv_timeout(remaining).map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => Request::timeout(&claim),
            mpsc::RecvTimeoutError::Disconnected => STOPPED,
        })??;
        match decision.deliver(now()?, budget.1.load(Ordering::Acquire))? {
            Grant::Unknown => return Err(UNKNOWN.into()),
            Grant::UnknownGroup => return Err(UNKNOWN_GROUP.into()),
            Grant::Cancelled => return Err(RETRY.into()),
            Grant::Bytes(n, _) => return Ok(n),
            Grant::Wait(delay) => {
                thread::sleep(delay.min(deadline.saturating_duration_since(Instant::now())));
                if Instant::now() >= deadline {
                    return Err(RETRY.into());
                }
            }
        }
    }
}

// Nanobytes retain fractional credit at low rates. Limit accumulated credit
// to 100 ms of traffic (at least one byte), shared by flows in one direction.
#[derive(Clone, Copy)]
struct Pacer {
    tick: Instant,
    credit: u128,
}

impl Pacer {
    const UNIT: u128 = 1_000_000_000;

    fn new(rate: u64, tick: Instant) -> Self {
        Self {
            tick,
            credit: Self::capacity(rate),
        }
    }

    fn capacity(rate: u64) -> u128 {
        (rate as u128 * 100_000_000).max(Self::UNIT)
    }

    fn available(&mut self, rate: u64, tick: Instant, bytes: u64) -> Result<u64, Duration> {
        let earned = tick.duration_since(self.tick).as_nanos().min(Self::UNIT) * rate as u128;
        self.credit = (self.credit + earned).min(Self::capacity(rate));
        self.tick = tick;
        if self.credit < Self::UNIT {
            let target = bytes.min((rate / 100).max(1)) as u128 * Self::UNIT;
            return Err(Duration::from_nanos(
                (target - self.credit).div_ceil(rate as u128) as u64,
            ));
        }
        Ok(bytes.min((self.credit / Self::UNIT) as u64))
    }
}

#[derive(Clone, Copy)]
struct Account {
    limit: Limit,
    download: Pacer,
    upload: Pacer,
}

impl Account {
    fn new(limit: Limit) -> Self {
        let tick = Instant::now();
        Self {
            limit,
            download: Pacer::new(limit.rate, tick),
            upload: Pacer::new(limit.upload_rate, tick),
        }
    }

    fn replace(&mut self, limit: Limit) {
        let tick = Instant::now();
        if limit.rate != self.limit.rate {
            self.download = Pacer::new(limit.rate, tick);
        }
        if limit.upload_rate != self.limit.upload_rate {
            self.upload = Pacer::new(limit.upload_rate, tick);
        }
        self.limit = limit;
    }

    fn direction(&mut self, time: u64, download: bool) -> (u64, &mut Pacer) {
        let limit = self.limit.effective(time);
        if download {
            (limit.rate, &mut self.download)
        } else {
            (limit.upload_rate, &mut self.upload)
        }
    }

    fn remaining(&self, time: u64) -> u64 {
        if self.limit.active(time) && self.limit.quota != 0 {
            self.limit.quota.saturating_sub(self.limit.used)
        } else {
            u64::MAX
        }
    }

    fn available(
        &mut self,
        time: u64,
        tick: Instant,
        download: bool,
        bytes: u64,
    ) -> Result<u64, Duration> {
        let (rate, pacer) = self.direction(time, download);
        if rate == 0 {
            return Ok(bytes);
        }
        pacer.available(rate, tick, bytes)
    }

    // Called only after all applicable accounts have offered at least this much.
    fn debit(&mut self, time: u64, download: bool, bytes: u64) -> Result<(), String> {
        let limit = self.limit.effective(time);
        if limit.quota != 0 {
            self.limit.used = limit.used.checked_add(bytes).ok_or("quota overflow")?;
        }
        let (rate, pacer) = self.direction(time, download);
        if rate != 0 {
            pacer.credit = pacer
                .credit
                .checked_sub(bytes as u128 * Pacer::UNIT)
                .ok_or("rate credit underflow")?;
        }
        Ok(())
    }
}

struct Owner {
    db: Connection,
    global: Account,
    apps: BTreeMap<String, Account>,
    groups: BTreeMap<String, Account>,
    day: u64,
    month: (u64, u64),
}

const SCHEMA_ERROR: &str = "unsupported or damaged budget database";

// Accept the original global-only and global+app layouts. Do not repair a
// partially missing policy or ledger by silently creating an empty replacement.
fn migrate(db: &Connection) -> Result<(), String> {
    let version: i64 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(err)?;
    let names: String = db
        .query_row(
            "SELECT coalesce(group_concat(name,','),'') FROM
             (SELECT name FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' ORDER BY name)",
            [],
            |r| r.get(0),
        )
        .map_err(err)?;
    let empty = names.is_empty();
    let legacy = names == "daily,policy";
    let full = names == "app_daily,app_policy,daily,policy";
    let current = names == "app_daily,app_policy,daily,group_daily,group_policy,policy";
    let supported = match version {
        0 => empty || legacy || full,
        1 => full,
        2 => current,
        _ => false,
    };
    if !supported {
        return Err(SCHEMA_ERROR.into());
    }
    if version == 0 {
        if empty {
            db.execute_batch(
                "CREATE TABLE policy(
                    id INTEGER PRIMARY KEY CHECK(id=1), rate INTEGER NOT NULL,
                    quota INTEGER NOT NULL, expires INTEGER NOT NULL);
                 CREATE TABLE daily(day INTEGER PRIMARY KEY, used INTEGER NOT NULL);
                 INSERT INTO policy VALUES(1,0,0,0);",
            )
            .map_err(err)?;
        }
        if empty || legacy {
            db.execute_batch(
                "CREATE TABLE app_policy(
                    app TEXT PRIMARY KEY, rate INTEGER NOT NULL, quota INTEGER NOT NULL,
                    expires INTEGER NOT NULL) WITHOUT ROWID;
                 CREATE TABLE app_daily(
                    app TEXT NOT NULL, day INTEGER NOT NULL, used INTEGER NOT NULL,
                    PRIMARY KEY(app,day)) WITHOUT ROWID;",
            )
            .map_err(err)?;
        }
        // v0.1.0 starts with INSERT OR IGNORE INTO policy VALUES(1,0,0,0).
        // Changing the arity makes that binary fail closed even for app-only
        // upload/month rules, rather than silently treating them as daily limits.
        db.execute_batch(
            "ALTER TABLE policy ADD COLUMN upload_rate INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE policy ADD COLUMN period TEXT NOT NULL DEFAULT 'day';
             ALTER TABLE app_policy ADD COLUMN upload_rate INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE app_policy ADD COLUMN period TEXT NOT NULL DEFAULT 'day';",
        )
        .map_err(err)?;
    }
    if version < 2 {
        db.execute_batch(GROUP_POLICY).map_err(err)?;
        db.execute_batch(GROUP_DAILY).map_err(err)?;
        db.execute_batch("PRAGMA user_version=2;").map_err(err)?;
    }
    for (name, expected) in [
        ("policy", "id:INTEGER:1,rate:INTEGER:0,quota:INTEGER:0,expires:INTEGER:0,upload_rate:INTEGER:0,period:TEXT:0"),
        ("app_policy", "app:TEXT:1,rate:INTEGER:0,quota:INTEGER:0,expires:INTEGER:0,upload_rate:INTEGER:0,period:TEXT:0"),
        ("daily", "day:INTEGER:1,used:INTEGER:0"),
        ("app_daily", "app:TEXT:1,day:INTEGER:2,used:INTEGER:0"),
        ("group_policy", "name:TEXT:1,rate:INTEGER:0,quota:INTEGER:0,expires:INTEGER:0,upload_rate:INTEGER:0,period:TEXT:0"),
        ("group_daily", "name:TEXT:1,day:INTEGER:2,used:INTEGER:0"),
    ] {
        let columns: String = db.query_row(
            "SELECT group_concat(name||':'||upper(type)||':'||pk,',') FROM
             (SELECT name,type,pk FROM pragma_table_xinfo(?1) ORDER BY cid)",
            [name], |r| r.get(0)
        ).map_err(err)?;
        if columns != expected { return Err(SCHEMA_ERROR.into()); }
    }
    let invalid: bool = db
        .query_row(
            "SELECT (SELECT count(*) FROM policy) != 1
           OR EXISTS(SELECT 1 FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'
                     AND (type!='table' OR lower(sql) LIKE '%collate%'))
           OR EXISTS(SELECT 1 FROM daily WHERE typeof(day)!='integer' OR day<0
                     OR typeof(used)!='integer' OR used<0)
           OR EXISTS(SELECT 1 FROM app_daily WHERE typeof(day)!='integer' OR day<0
                     OR typeof(used)!='integer' OR used<0 OR typeof(app)!='text')
           OR EXISTS(SELECT 1 FROM group_daily WHERE typeof(day)!='integer' OR day<0
                     OR typeof(used)!='integer' OR used<0 OR typeof(name)!='text')",
            [],
            |r| r.get(0),
        )
        .map_err(err)?;
    if invalid {
        return Err(SCHEMA_ERROR.into());
    }
    let mut keys = db
        .prepare("SELECT DISTINCT app FROM app_daily")
        .map_err(err)?;
    let mut rows = keys.query([]).map_err(err)?;
    while let Some(row) = rows.next().map_err(err)? {
        check_path(&row.get::<_, String>(0).map_err(err)?)?;
    }
    let mut keys = db
        .prepare("SELECT DISTINCT name FROM group_daily")
        .map_err(err)?;
    let mut rows = keys.query([]).map_err(err)?;
    while let Some(row) = rows.next().map_err(err)? {
        check_group(&row.get::<_, String>(0).map_err(err)?)?;
    }
    Ok(())
}

fn stored_limit(row: &rusqlite::Row<'_>) -> rusqlite::Result<Limit> {
    let period = match row.get::<_, String>("period")?.as_str() {
        "day" => Period::Day,
        "month" => Period::Month,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(Limit {
        rate: row.get("rate")?,
        upload_rate: row.get("upload_rate")?,
        quota: row.get("quota")?,
        expires: row.get("expires")?,
        period,
        used: 0,
    })
}

// Set EXCLUSIVE before the first database read, including recovery of an old
// WAL. Keep the lock for the entire lifetime of the cached balances.
fn configure_writer(db: &Connection) -> Result<(), String> {
    let locking: String = db
        .query_row("PRAGMA locking_mode=EXCLUSIVE", [], |r| r.get(0))
        .map_err(err)?;
    db.execute_batch("PRAGMA synchronous=EXTRA;").map_err(err)?;
    let sync: i64 = db
        .query_row("PRAGMA synchronous", [], |r| r.get(0))
        .map_err(err)?;
    if locking != "exclusive" || sync != 3 {
        return Err("cannot enforce exclusive synchronous budget writes".into());
    }
    Ok(())
}

// Outside a transaction SQLite checkpoints any existing WAL before switching.
// A successful PRAGMA can still return the old mode. Never grant against it.
fn require_rollback_journal(db: &Connection) -> Result<(), String> {
    let mode: String = db
        .query_row("PRAGMA main.journal_mode=DELETE", [], |r| r.get(0))
        .map_err(err)?;
    if mode != "delete" {
        return Err("cannot enable budget rollback journal".into());
    }
    Ok(())
}

impl Owner {
    fn open(path: &Path) -> Result<Self, String> {
        let db = Connection::open(path).map_err(err)?;
        db.busy_timeout(Duration::from_millis(50)).map_err(err)?;
        configure_writer(&db)?;
        if path != Path::new(":memory:") {
            require_rollback_journal(&db)?;
        }
        Self::load(db)
    }

    fn load(db: Connection) -> Result<Self, String> {
        Self::load_checked(db, |_| Ok(()))
    }

    fn load_checked(
        mut db: Connection,
        before_migration: impl FnOnce(&Connection) -> Result<(), String>,
    ) -> Result<Self, String> {
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .map_err(err)?;
        // Check again under the ownership lock: another connection could
        // have changed the file format before BEGIN EXCLUSIVE.
        let mode: String = tx
            .query_row("PRAGMA main.journal_mode", [], |r| r.get(0))
            .map_err(err)?;
        if mode != "delete" && mode != "memory" {
            return Err("unexpected budget journal mode".into());
        }
        before_migration(&tx)?;
        migrate(&tx)?;
        let limit = tx
            .query_row("SELECT * FROM policy WHERE id=1", [], stored_limit)
            .map_err(err)?;
        let mut apps = BTreeMap::new();
        let mut groups = BTreeMap::new();
        for (sql, accounts, maximum, validate) in [
            (
                "SELECT * FROM app_policy",
                &mut apps,
                MAX_APPS,
                check_path as fn(&str) -> Result<(), String>,
            ),
            (
                "SELECT * FROM group_policy",
                &mut groups,
                MAX_GROUPS,
                check_group,
            ),
        ] {
            let mut query = tx.prepare(sql).map_err(err)?;
            let mut rows = query.query([]).map_err(err)?;
            while let Some(row) = rows.next().map_err(err)? {
                let key: String = row.get(0).map_err(err)?;
                validate(&key)?;
                let policy = stored_limit(row).map_err(err)?;
                if accounts.len() >= maximum || policy.disabled() {
                    return Err(SCHEMA_ERROR.into());
                }
                accounts.insert(key, Account::new(policy));
            }
        }
        tx.commit().map_err(err)?;
        let mut owner = Self {
            db,
            global: Account::new(limit),
            apps,
            groups,
            day: u64::MAX,
            month: (0, 0),
        };
        owner.refresh(now()?)?;
        Ok(owner)
    }

    fn refresh(&mut self, time: u64) -> Result<Limit, String> {
        let day = time / DAY;
        if self.day != day {
            if !(self.month.0..self.month.1).contains(&day) {
                // If a ledger read fails below, never pair the old day with
                // the new month's boundary after a subsequent clock rollback.
                self.day = u64::MAX;
                self.month = Period::Month.bounds(&self.db, day)?;
            }
            let used = self.used(None, day, self.global.limit.period)?;
            let mut apps = self.apps.clone();
            for (app, account) in &mut apps {
                account.limit.used = self.used(Some(app), day, account.limit.period)?;
            }
            let mut groups = self.groups.clone();
            for (name, account) in &mut groups {
                account.limit.used = self.group_used(name, day, account.limit.period)?;
            }
            self.global.limit.used = used;
            self.apps = apps;
            self.groups = groups;
            self.day = day;
        }
        Ok(self.global.limit.effective(time))
    }

    fn bounds(&self, day: u64, period: Period) -> Result<(u64, u64), String> {
        if period == Period::Month && (self.month.0..self.month.1).contains(&day) {
            Ok(self.month)
        } else {
            period.bounds(&self.db, day)
        }
    }

    fn group_used(&self, name: &str, day: u64, period: Period) -> Result<u64, String> {
        let (start, end) = self.bounds(day, period)?;
        self.db.prepare_cached(
            "SELECT coalesce(sum(used),0) FROM group_daily WHERE name=?1 AND day>=?2 AND day<?3"
        ).map_err(err)?.query_row(params![name, start, end], |r| r.get(0)).map_err(err)
    }

    fn used(&self, app: Option<&str>, day: u64, period: Period) -> Result<u64, String> {
        let (start, end) = self.bounds(day, period)?;
        match app {
            Some(app) => self.db.prepare_cached(
                "SELECT coalesce(sum(used),0) FROM app_daily WHERE app=?1 AND day>=?2 AND day<?3"
            ).map_err(err)?.query_row(params![app, start, end], |r| r.get(0)),
            None => self.db.prepare_cached(
                "SELECT coalesce(sum(used),0) FROM daily WHERE day>=?1 AND day<?2"
            ).map_err(err)?.query_row([start, end], |r| r.get(0)),
        }.map_err(err)
    }

    fn app_limits(&mut self, time: u64) -> Result<BTreeMap<String, Limit>, String> {
        self.refresh(time)?;
        Ok(Self::limits(&self.apps, time))
    }

    fn group_limits(&mut self, time: u64) -> Result<BTreeMap<String, Limit>, String> {
        self.refresh(time)?;
        Ok(Self::limits(&self.groups, time))
    }

    fn limits(accounts: &BTreeMap<String, Account>, time: u64) -> BTreeMap<String, Limit> {
        accounts
            .iter()
            .map(|(name, a)| (name.clone(), a.limit.effective(time)))
            .collect()
    }

    fn snapshot(&mut self, time: u64) -> Result<BudgetSnapshot, String> {
        Ok(BudgetSnapshot {
            global: self.refresh(time)?,
            apps: Self::limits(&self.apps, time),
            groups: Self::limits(&self.groups, time),
        })
    }

    fn configure_group(&mut self, name: String, mut limit: Limit, time: u64) -> Result<(), String> {
        check_group(&name)?;
        if limit.disabled() {
            self.db
                .execute("DELETE FROM group_policy WHERE name=?1", [&name])
                .map_err(err)?;
            self.groups.remove(&name);
            return Ok(());
        }
        limit.validate(time)?;
        if self.groups.len() >= MAX_GROUPS && !self.groups.contains_key(&name) {
            return Err("at most 128 group limits may be configured".into());
        }
        self.refresh(time)?;
        limit.used = self.group_used(&name, self.day, limit.period)?;
        self.db.execute(
            "INSERT INTO group_policy(name,rate,quota,expires,upload_rate,period) VALUES(?1,?2,?3,?4,?5,?6)
             ON CONFLICT(name) DO UPDATE SET rate=excluded.rate,quota=excluded.quota,
                expires=excluded.expires,upload_rate=excluded.upload_rate,period=excluded.period",
            params![name, limit.rate, limit.quota, limit.expires, limit.upload_rate, limit.period.key()]
        ).map_err(err)?;
        self.groups
            .entry(name)
            .and_modify(|a| a.replace(limit))
            .or_insert_with(|| Account::new(limit));
        Ok(())
    }

    fn configure_app(&mut self, app: String, mut limit: Limit, time: u64) -> Result<(), String> {
        if limit.disabled() {
            self.db
                .execute("DELETE FROM app_policy WHERE app=?1", [&app])
                .map_err(err)?;
            self.apps.remove(&app);
            return Ok(());
        }
        limit.validate(time)?;
        if self.apps.len() >= MAX_APPS && !self.apps.contains_key(&app) {
            return Err("at most 128 application limits may be configured".into());
        }
        self.refresh(time)?;
        limit.used = self.used(Some(&app), self.day, limit.period)?;
        self.db.execute(
            "INSERT INTO app_policy(app,rate,quota,expires,upload_rate,period) VALUES(?1,?2,?3,?4,?5,?6)
             ON CONFLICT(app) DO UPDATE SET rate=excluded.rate,quota=excluded.quota,
                expires=excluded.expires,upload_rate=excluded.upload_rate,period=excluded.period",
            params![app, limit.rate, limit.quota, limit.expires, limit.upload_rate, limit.period.key()]
        ).map_err(err)?;
        self.apps
            .entry(app)
            .and_modify(|a| a.replace(limit))
            .or_insert_with(|| Account::new(limit));
        Ok(())
    }

    fn configure(&mut self, mut limit: Limit, time: u64) -> Result<(), String> {
        limit.validate(time)?;
        self.refresh(time)?;
        limit.used = self.used(None, self.day, limit.period)?;
        self.db
            .execute(
                "UPDATE policy SET rate=?1,quota=?2,expires=?3,upload_rate=?4,period=?5 WHERE id=1",
                params![
                    limit.rate,
                    limit.quota,
                    limit.expires,
                    limit.upload_rate,
                    limit.period.key()
                ],
            )
            .map_err(err)?;
        self.global.replace(limit);
        Ok(())
    }

    fn batch(&mut self, requests: &[Request], time: u64) -> Result<Vec<Grant>, String> {
        self.refresh(time)?;
        let mut global = self.global;
        let mut touched = BTreeMap::new();
        let mut touched_groups = BTreeMap::new();
        let tick = Instant::now();
        let mut grants = Vec::with_capacity(requests.len());
        for request in requests {
            // Check after any blocking ledger refresh, and before any
            // account or pacer is touched. Keep indices aligned with replies.
            if !request.start(Instant::now()) {
                grants.push(Grant::Cancelled);
                continue;
            }
            let mut group = match request.group.as_deref() {
                Some("") => None,
                Some(name) => self
                    .groups
                    .get(name)
                    .map(|a| touched_groups.entry(name).or_insert(*a)),
                None if self.groups.values().any(|a| a.limit.active(time)) => {
                    grants.push(Grant::UnknownGroup);
                    continue;
                }
                None => None,
            };
            let mut account = match request.app.as_deref() {
                Some(app) => self.apps.get(app).map(|a| touched.entry(app).or_insert(*a)),
                None if self.apps.values().any(|a| a.limit.active(time)) => {
                    grants.push(Grant::Unknown);
                    continue;
                }
                None => None,
            };
            let mut n = (request.bytes as u64).min(global.remaining(time));
            if let Some(app) = &account {
                n = n.min(app.remaining(time));
            }
            if let Some(g) = &group {
                n = n.min(g.remaining(time));
            }
            if n > 0 {
                let offer = global
                    .available(time, tick, request.download, n)
                    .and_then(|bytes| match &mut account {
                        Some(app) => app.available(time, tick, request.download, bytes),
                        None => Ok(bytes),
                    })
                    .and_then(|bytes| match &mut group {
                        Some(g) => g.available(time, tick, request.download, bytes),
                        None => Ok(bytes),
                    });
                match offer {
                    Ok(bytes) => n = bytes,
                    Err(_) if request.datagram => n = 0,
                    Err(delay) => {
                        grants.push(Grant::Wait(delay));
                        continue;
                    }
                }
            }
            // All offers are provisional. A rejected packet spends neither
            // quota nor rate credit, even in a mixed TCP/UDP batch.
            if request.datagram && n != request.bytes as u64 {
                grants.push(Grant::Bytes(0, self.day));
                continue;
            }
            global.debit(time, request.download, n)?;
            if let Some(app) = account {
                app.debit(time, request.download, n)?;
            }
            if let Some(g) = group {
                g.debit(time, request.download, n)?;
            }
            grants.push(Grant::Bytes(n as usize, self.day));
        }
        let global_changed = global.limit.used != self.global.limit.used;
        let mut changed = touched
            .iter()
            .filter(|(app, a)| self.apps[**app].limit.used != a.limit.used)
            .peekable();
        let mut group_changed = touched_groups
            .iter()
            .filter(|(name, a)| self.groups[**name].limit.used != a.limit.used)
            .peekable();
        if global_changed || changed.peek().is_some() || group_changed.peek().is_some() {
            // Cached usage may span a month. Only add this batch's delta to
            // today's ledger entry; never overwrite it with the period total.
            let tx = self.db.transaction().map_err(err)?;
            if global_changed {
                let delta = global
                    .limit
                    .used
                    .checked_sub(self.global.limit.used)
                    .ok_or("quota regression")?;
                tx.prepare_cached(
                    "INSERT INTO daily VALUES(?1,?2)
                 ON CONFLICT(day) DO UPDATE SET used=daily.used+excluded.used",
                )
                .map_err(err)?
                .execute(params![self.day, delta])
                .map_err(err)?;
            }
            for (app, account) in changed {
                let delta = account
                    .limit
                    .used
                    .checked_sub(self.apps[*app].limit.used)
                    .ok_or("quota regression")?;
                tx.prepare_cached(
                    "INSERT INTO app_daily VALUES(?1,?2,?3)
                     ON CONFLICT(app,day) DO UPDATE SET used=app_daily.used+excluded.used",
                )
                .map_err(err)?
                .execute(params![app, self.day, delta])
                .map_err(err)?;
            }
            for (name, account) in group_changed {
                let delta = account
                    .limit
                    .used
                    .checked_sub(self.groups[*name].limit.used)
                    .ok_or("quota regression")?;
                tx.prepare_cached(
                    "INSERT INTO group_daily VALUES(?1,?2,?3)
                     ON CONFLICT(name,day) DO UPDATE SET used=group_daily.used+excluded.used",
                )
                .map_err(err)?
                .execute(params![name, self.day, delta])
                .map_err(err)?;
            }
            tx.commit().map_err(err)?;
        }
        self.global = global;
        for (app, account) in touched {
            *self.apps.get_mut(app).unwrap() = account;
        }
        for (name, account) in touched_groups {
            *self.groups.get_mut(name).unwrap() = account;
        }
        Ok(grants)
    }

    // Called after commit, before the owner processes any policy edits.
    fn decision(
        &self,
        path: Option<&str>,
        name: Option<&str>,
        grant: Grant,
        time: u64,
        version: u64,
    ) -> Decision {
        let app = path.and_then(|p| self.apps.get(p)).map(|a| a.limit);
        let group = name.and_then(|g| self.groups.get(g)).map(|a| a.limit);
        let global = self.global.limit;
        let quota_end_day = [Some(global), app, group]
            .into_iter()
            .flatten()
            .filter(|limit| limit.effective(time).quota != 0)
            .map(|limit| match limit.period {
                Period::Day => self.day + 1,
                Period::Month => self.month.1,
            })
            .min();
        Decision {
            grant,
            quota_end_day,
            version,
            time,
            deadlines: [
                global.expires,
                app.map_or(0, |l| l.expires),
                group.map_or(0, |l| l.expires),
            ],
        }
    }

    fn run(mut self, rx: Receiver<Command>, version: Arc<AtomicU64>) {
        let mut next = None;
        while let Some(cmd) = next.take().or_else(|| rx.recv().ok()) {
            match cmd {
                Command::Snapshot(reply) => {
                    let _ = reply.send(now().and_then(|t| self.snapshot(t)));
                }
                Command::Status(reply) => {
                    let _ = reply.send(now().and_then(|t| self.refresh(t)));
                }
                Command::Apps(reply) => {
                    let _ = reply.send(now().and_then(|t| self.app_limits(t)));
                }
                Command::Groups(reply) => {
                    let _ = reply.send(now().and_then(|t| self.group_limits(t)));
                }
                Command::Configure(target, limit, reply) => {
                    let result = now().and_then(|t| match target {
                        Target::App(app) => self.configure_app(app, limit, t),
                        Target::Group(name) => self.configure_group(name, limit, t),
                        Target::Global => self.configure(limit, t),
                    });
                    if result.is_ok() {
                        version.fetch_add(1, Ordering::Release);
                    }
                    let _ = reply.send(result);
                }
                Command::Admit(request) => {
                    let mut group = vec![request];
                    while group.len() < 16 {
                        match rx.try_recv() {
                            Ok(Command::Admit(r)) => group.push(r),
                            Ok(other) => {
                                next = Some(other);
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    let generation = version.load(Ordering::Relaxed);
                    let result = now().and_then(|t| self.batch(&group, t).map(|v| (v, t)));
                    for (i, request) in group.into_iter().enumerate() {
                        let _ = request.reply.send(
                            result
                                .as_ref()
                                .map(|(g, time)| {
                                    self.decision(
                                        request.app.as_deref(),
                                        request.group.as_deref(),
                                        g[i],
                                        *time,
                                        generation,
                                    )
                                })
                                .map_err(Clone::clone),
                        );
                    }
                    // After an ambiguous I/O failure, rebuild from durable state
                    // on restart. Never reuse a possibly stale balance.
                    if result.is_err() {
                        break;
                    }
                }
            }
        }
    }
}
