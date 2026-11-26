//! Dev only (INV-11): frame intervals, for the phase 5 target of 16 ms per frame at the 95th
//! percentile. Subscribing to frames redraws on every one, so each frame runs update, view,
//! layout and draw: a worst case. Gaps over `IDLE` are pauses, not frames, and are left out.

use std::sync::Mutex;
use std::time::{Duration, Instant};

const IDLE: Duration = Duration::from_millis(250);
const REPORT_EVERY: usize = 600;

static FRAMES: Mutex<(Option<Instant>, Vec<Duration>)> = Mutex::new((None, Vec::new()));

pub fn tick(now: Instant) {
    let Ok(mut f) = FRAMES.lock() else {
        return;
    };
    let (last, gaps) = &mut *f;
    if let Some(gap) = last.map(|l| now - l).filter(|g| *g < IDLE) {
        gaps.push(gap);
    }
    *last = Some(now);
    if gaps.len() >= REPORT_EVERY {
        eprintln!("{}", report(gaps));
        gaps.clear();
    }
}

fn report(gaps: &mut [Duration]) -> String {
    gaps.sort_unstable();
    let at = |p: f64| gaps[((gaps.len() - 1) as f64 * p).round() as usize].as_secs_f64() * 1e3;
    format!(
        "frames: {} p50 {:.1} ms, p95 {:.1} ms, p99 {:.1} ms, max {:.1} ms",
        gaps.len(),
        at(0.50),
        at(0.95),
        at(0.99),
        at(1.0)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles() {
        let mut g: Vec<Duration> = (1..=100).map(Duration::from_millis).collect();
        assert_eq!(
            report(&mut g),
            "frames: 100 p50 51.0 ms, p95 95.0 ms, p99 99.0 ms, max 100.0 ms"
        );
    }
}
