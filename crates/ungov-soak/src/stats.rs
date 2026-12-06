//! Latency histograms and the run's schedule.

use std::time::Duration;

/// Log-scale histogram of milliseconds: about 5% resolution up to two hours.
#[derive(Clone)]
pub struct Hist {
    buckets: Vec<u64>,
    max: u64,
    n: u64,
}

const BUCKETS: usize = 400;

fn bucket(ms: u64) -> usize {
    (((ms + 1) as f64).ln() / 1.05f64.ln()) as usize
}

fn lower(b: usize) -> u64 {
    (1.05f64.powi(b as i32) - 1.0).ceil() as u64
}

impl Default for Hist {
    fn default() -> Self {
        Self {
            buckets: vec![0; BUCKETS],
            max: 0,
            n: 0,
        }
    }
}

impl Hist {
    pub fn add(&mut self, d: Duration) {
        let ms = d.as_millis() as u64;
        self.buckets[bucket(ms).min(BUCKETS - 1)] += 1;
        self.max = self.max.max(ms);
        self.n += 1;
    }

    pub fn merge(&mut self, o: &Hist) {
        for (a, b) in self.buckets.iter_mut().zip(&o.buckets) {
            *a += b;
        }
        self.max = self.max.max(o.max);
        self.n += o.n;
    }

    pub fn count(&self) -> u64 {
        self.n
    }

    /// The `q` quantile in milliseconds (lower edge of its bucket); 0 when empty.
    pub fn quantile(&self, q: f64) -> u64 {
        if self.n == 0 {
            return 0;
        }
        let want = ((self.n as f64) * q).ceil().max(1.0) as u64;
        let mut seen = 0;
        for (i, c) in self.buckets.iter().enumerate() {
            seen += c;
            if seen >= want {
                return lower(i).min(self.max);
            }
        }
        self.max
    }

    pub fn max(&self) -> u64 {
        self.max
    }

    /// `buckets` as written to the summary, so `report` can merge runs exactly.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({"n": self.n, "max": self.max, "buckets": self.buckets})
    }

    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let buckets: Vec<u64> = serde_json::from_value(v.get("buckets")?.clone()).ok()?;
        let (max, n) = (v.get("max")?.as_u64()?, v.get("n")?.as_u64()?);
        (buckets.len() == BUCKETS).then_some(Self { buckets, max, n })
    }
}

/// Where a run is in its repeating cycle: baseline (half the cycle), peak (a sixth),
/// hostile (a twelfth), quiet (the last quarter). With the 6-hour cycle: 3 h, 1 h, 30 min,
/// 1 h 30 min.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Baseline,
    Peak,
    Hostile,
    Quiet,
}

impl Phase {
    pub fn at(elapsed: Duration, cycle: Duration) -> Self {
        let t = (elapsed.as_secs_f64() % cycle.as_secs_f64()) / cycle.as_secs_f64();
        match t {
            t if t < 0.5 => Self::Baseline,
            t if t < 0.5 + 1.0 / 6.0 => Self::Peak,
            t if t < 0.75 => Self::Hostile,
            _ => Self::Quiet,
        }
    }

    /// Activity of honest users relative to the baseline.
    pub fn activity(self) -> f64 {
        match self {
            Self::Baseline | Self::Hostile => 1.0,
            Self::Peak => 2.5,
            Self::Quiet => 0.3,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Peak => "peak",
            Self::Hostile => "hostile",
            Self::Quiet => "quiet",
        }
    }

    /// When the current phase ends, as elapsed time since the start.
    pub fn ends(elapsed: Duration, cycle: Duration) -> Duration {
        let c = cycle.as_secs_f64();
        let start = (elapsed.as_secs_f64() / c).floor() * c;
        let t = (elapsed.as_secs_f64() - start) / c;
        let edge = [0.5, 0.5 + 1.0 / 6.0, 0.75, 1.0]
            .into_iter()
            .find(|e| t < *e)
            .unwrap_or(1.0);
        Duration::from_secs_f64(start + edge * c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_quantiles_are_within_five_percent() {
        let mut h = Hist::default();
        for ms in 1..=1000u64 {
            h.add(Duration::from_millis(ms));
        }
        let p50 = h.quantile(0.5) as f64;
        let p99 = h.quantile(0.99) as f64;
        assert!((p50 - 500.0).abs() / 500.0 < 0.06, "{p50}");
        assert!((p99 - 990.0).abs() / 990.0 < 0.06, "{p99}");
        assert_eq!(h.max(), 1000);
        let back = Hist::from_json(&h.to_json()).unwrap();
        assert_eq!(back.quantile(0.5), h.quantile(0.5));
    }

    #[test]
    fn schedule_has_its_four_phases_in_order() {
        let cycle = Duration::from_secs(6 * 3600);
        let at = |m: u64| Phase::at(Duration::from_secs(m * 60), cycle);
        assert_eq!(at(0), Phase::Baseline);
        assert_eq!(at(179), Phase::Baseline);
        assert_eq!(at(181), Phase::Peak);
        assert_eq!(at(241), Phase::Hostile);
        assert_eq!(at(271), Phase::Quiet);
        assert_eq!(at(361), Phase::Baseline);
        assert_eq!(
            Phase::ends(Duration::from_secs(200 * 60), cycle),
            Duration::from_secs(240 * 60)
        );
    }
}
