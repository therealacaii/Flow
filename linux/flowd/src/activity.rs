//! Short-lived per-process rates for the traffic page. No database or timer
//! of its own: sample the session counters on the existing one-second tick.
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

type Totals = BTreeMap<String, (u64, u64)>;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Rate {
    rx_per_sec: u64,
    tx_per_sec: u64,
}

#[derive(Default)]
pub struct Activity {
    baseline: Option<(u64, Instant, Totals)>,
    rates: Option<BTreeMap<String, Rate>>,
}

impl Activity {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn sample(&mut self, generation: u64, now: Instant, totals: Totals) {
        self.rates = None;
        if generation == 0 {
            self.reset();
            return;
        }
        if let Some((id, at, before)) = &self.baseline {
            let elapsed = now.saturating_duration_since(*at);
            if *id == generation
                && (Duration::from_secs(1)..=Duration::from_secs(3)).contains(&elapsed)
            {
                let per_second = |bytes: u64| {
                    let nanos = elapsed.as_nanos();
                    ((u128::from(bytes) * 1_000_000_000 + nanos / 2) / nanos) as u64
                };
                self.rates = Some(
                    totals
                        .iter()
                        .filter_map(|(name, (rx, tx))| {
                            // A first transfer after a valid baseline started at zero.
                            // On a counter reset the interval is unknown.
                            let (old_rx, old_tx) = before.get(name).copied().unwrap_or_default();
                            Some((
                                name.clone(),
                                Rate {
                                    rx_per_sec: per_second(rx.checked_sub(old_rx)?),
                                    tx_per_sec: per_second(tx.checked_sub(old_tx)?),
                                },
                            ))
                        })
                        .collect(),
                );
            }
        }
        self.baseline = Some((generation, now, totals));
    }

    pub fn rates(&self, generation: u64, now: Instant) -> Option<&BTreeMap<String, Rate>> {
        let (id, at, _) = self.baseline.as_ref()?;
        if generation == 0
            || *id != generation
            || now.saturating_duration_since(*at) > Duration::from_secs(3)
        {
            return None;
        }
        self.rates.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_use_elapsed_time_and_never_cross_resets_or_generation_changes() {
        let mut a = Activity::default();
        let start = Instant::now();
        let t = |ms| start + Duration::from_millis(ms);
        let sample = |rx, tx| BTreeMap::from([("/opt/one".into(), (rx, tx))]);
        a.sample(5, t(0), sample(400, 200));
        assert!(a.rates(5, t(0)).is_none());
        a.sample(5, t(1250), sample(500, 205));
        assert_eq!(
            a.rates(5, t(1250)).unwrap()["/opt/one"],
            Rate {
                rx_per_sec: 80,
                tx_per_sec: 4
            }
        );
        assert!(a.rates(6, t(1250)).is_none());
        assert!(a.rates(5, t(4300)).is_none());
        a.sample(5, t(5000), sample(700, 800));
        assert!(a.rates(5, t(5000)).is_none());
        a.sample(5, t(6000), sample(1, 2000));
        assert!(!a.rates(5, t(6000)).unwrap().contains_key("/opt/one"));
        a.sample(5, t(7000), sample(1, 2000));
        assert_eq!(
            a.rates(5, t(7000)).unwrap()["/opt/one"],
            Rate {
                rx_per_sec: 0,
                tx_per_sec: 0
            }
        );
        a.sample(6, t(8000), sample(10, 3000));
        assert!(a.rates(6, t(8000)).is_none());
        a.reset();
        a.sample(6, t(9000), sample(120, 3300));
        assert!(a.rates(6, t(9000)).is_none());
        a.sample(0, t(10000), sample(125, 3500));
        assert!(a.rates(0, t(10000)).is_none());
    }
}
