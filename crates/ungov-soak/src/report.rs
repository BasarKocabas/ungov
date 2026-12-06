//! PASS/FAIL of a soak run, from the files the other subcommands and `scripts/soak.sh`
//! wrote (guide phase 9 task 4; criteria in the plan recorded in DECISIONS).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::stats::Hist;

#[derive(clap::Args)]
pub struct Args {
    /// The run's directory.
    #[arg(long)]
    pub dir: PathBuf,
    #[arg(long, default_value_t = 21_600)]
    pub cycle_secs: u64,
    /// Samples before this are left out of the memory trend.
    #[arg(long, default_value_t = 7_200)]
    pub warmup_secs: u64,
}

/// A CSV file as columns by header name.
struct Csv {
    cols: HashMap<String, usize>,
    rows: Vec<Vec<String>>,
}

impl Csv {
    fn read(path: &Path) -> Option<Self> {
        let text = std::fs::read_to_string(path).ok()?;
        let mut lines = text.lines();
        let cols = lines
            .next()?
            .split(',')
            .enumerate()
            .map(|(i, c)| (c.to_owned(), i))
            .collect();
        let rows = lines
            .map(|l| l.split(',').map(str::to_owned).collect())
            .collect();
        Some(Self { cols, rows })
    }

    /// `(t, value)` of the rows where both parse.
    fn series(&self, col: &str) -> Vec<(f64, f64)> {
        let (Some(&t), Some(&c)) = (self.cols.get("t"), self.cols.get(col)) else {
            return Vec::new();
        };
        self.rows
            .iter()
            .filter_map(|r| Some((r.get(t)?.parse().ok()?, r.get(c)?.parse().ok()?)))
            .collect()
    }
}

/// Least-squares growth over the series, relative to its mean.
fn growth(s: &[(f64, f64)]) -> Option<f64> {
    if s.len() < 3 {
        return None;
    }
    let n = s.len() as f64;
    let (mt, mv) = (
        s.iter().map(|p| p.0).sum::<f64>() / n,
        s.iter().map(|p| p.1).sum::<f64>() / n,
    );
    let cov: f64 = s.iter().map(|(t, v)| (t - mt) * (v - mv)).sum();
    let var: f64 = s.iter().map(|(t, _)| (t - mt).powi(2)).sum();
    if var == 0.0 || mv == 0.0 {
        return None;
    }
    let span = s.last()?.0 - s.first()?.0;
    Some(cov / var * span / mv)
}

/// Growth of a resource: with three or more whole cycles after the warm-up, the last
/// cycle's mean against the first whole one's (the phases repeat, so like is compared with
/// like); otherwise the least-squares trend after the warm-up.
fn trend(s: &[(f64, f64)], warmup: f64, cycle: f64) -> Option<(f64, &'static str)> {
    let after: Vec<(f64, f64)> = s.iter().copied().filter(|p| p.0 >= warmup).collect();
    let last_t = s.last()?.0;
    let first_cycle = (warmup / cycle).ceil();
    let whole = (last_t / cycle).floor() - first_cycle;
    if whole >= 3.0 {
        let mean = |k: f64| {
            let v: Vec<f64> = s
                .iter()
                .filter(|p| p.0 >= k * cycle && p.0 < (k + 1.0) * cycle)
                .map(|p| p.1)
                .collect();
            (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64)
        };
        let (a, b) = (mean(first_cycle)?, mean(first_cycle + whole - 1.0)?);
        return (a > 0.0).then(|| ((b - a) / a, "last cycle vs first whole cycle"));
    }
    growth(&after).map(|g| (g, "trend after warm-up"))
}

struct Out {
    fails: usize,
}

impl Out {
    fn check(&mut self, ok: bool, what: &str) {
        println!("{} {what}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            self.fails += 1;
        }
    }
}

fn hist(v: &Value, path: &[&str]) -> Option<Hist> {
    let mut x = v;
    for p in path {
        x = x.get(p)?;
    }
    Hist::from_json(x)
}

pub fn run(a: &Args) -> Result<bool, Box<dyn std::error::Error>> {
    let mut out = Out { fails: 0 };
    let cycle = a.cycle_secs as f64;
    let samples = Csv::read(&a.dir.join("samples.csv")).ok_or("no samples.csv")?;
    let summary: Value = std::fs::read(a.dir.join("load-summary.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    let secs = samples.series("relay_rss_kb").last().map_or(0.0, |p| p.0);
    println!(
        "run: {:.1} h of samples, cycle {:.1} h",
        secs / 3600.0,
        cycle / 3600.0
    );

    // 1. Nothing died.
    let events = std::fs::read_to_string(a.dir.join("drive/events.log")).unwrap_or_default();
    let exits = std::fs::read_to_string(a.dir.join("exits.log")).unwrap_or_default();
    let unexpected = events.lines().filter(|l| l.contains("unexpected")).count();
    let relay_gaps = samples
        .rows
        .iter()
        .filter(|r| {
            samples
                .cols
                .get("relay_rss_kb")
                .and_then(|&c| r.get(c))
                .is_none_or(String::is_empty)
        })
        .count();
    out.check(
        unexpected == 0 && exits.trim().is_empty() && relay_gaps == 0,
        &format!(
            "no process exited (daemon exits {unexpected}, other exits {}, minutes without the relay {relay_gaps})",
            exits.lines().count()
        ),
    );
    for l in exits.lines().take(5) {
        println!("     {l}");
    }

    // 2. Relay memory and file descriptors do not grow.
    let warm = (a.warmup_secs as f64).min(secs / 4.0);
    for (col, what) in [("relay_rss_kb", "relay RSS"), ("relay_fds", "relay fds")] {
        let s = samples.series(col);
        let max = s.iter().map(|p| p.1).fold(0.0, f64::max);
        match trend(&s, warm, cycle) {
            Some((g, how)) => out.check(
                g < 0.10,
                &format!("{what} growth {:+.1}% ({how}; max {max:.0})", g * 100.0),
            ),
            None => println!("n/a  {what}: too few samples"),
        }
    }
    for who in ["tor", "a", "b", "c", "d"] {
        let s = samples.series(&format!("{who}_rss_kb"));
        if let Some((g, how)) = trend(&s, warm, cycle) {
            let max = s.iter().map(|p| p.1).fold(0.0, f64::max);
            println!(
                "info {who} RSS growth {:+.1}% ({how}; max {:.0} MiB)",
                g * 100.0,
                max / 1024.0
            );
        }
    }

    // 3. Live delivery latency.
    let calm = |k: &str| hist(&summary, &["calm", k]);
    if let Some(h) = calm("live_cc") {
        out.check(
            h.count() > 0 && h.quantile(0.99) <= 2_000,
            &format!(
                "control live delivery p99 {} ms outside the hostile phase (p50 {}, n {})",
                h.quantile(0.99),
                h.quantile(0.5),
                h.count()
            ),
        );
    } else {
        out.check(false, "control live delivery: no data");
    }
    for k in ["live_ct", "live_tc", "live_tt"] {
        if let Some(h) = calm(k).filter(|h| h.count() > 0) {
            out.check(
                h.quantile(0.99) <= 30_000,
                &format!(
                    "{k} p99 {} ms (p50 {}, max {}, n {})",
                    h.quantile(0.99),
                    h.quantile(0.5),
                    h.max(),
                    h.count()
                ),
            );
        }
    }
    for k in ["live_cc", "live_tt"] {
        if let Some(h) = hist(&summary, &["hostile", k]).filter(|h| h.count() > 0) {
            println!(
                "info hostile phase {k}: p50 {} ms, p99 {} ms, n {}",
                h.quantile(0.5),
                h.quantile(0.99),
                h.count()
            );
        }
    }

    // 4. No honest user cut off as a slow reader.
    let c = |route: &str, k: &str| summary[route][k].as_u64().unwrap_or(0);
    out.check(
        c("tor", "cutoffs") == 0 && c("control", "cutoffs") == 0,
        &format!(
            "honest users cut off as slow readers: tor {}, control {} (hostile cut off: {})",
            c("tor", "cutoffs"),
            c("control", "cutoffs"),
            summary["hostile_cutoffs"]
        ),
    );

    // 5. Re-mining kept up with the adaptive minimum.
    for route in ["tor", "control"] {
        let (refused, failed) = (c(route, "refused_pow"), c(route, "remine_failed"));
        let rate = if refused == 0 {
            0.0
        } else {
            failed as f64 / refused as f64
        };
        out.check(
            rate <= 0.01,
            &format!(
                "{route}: re-mine failures {failed} of {refused} pow refusals ({:.2}%), re-mined {}",
                rate * 100.0,
                c(route, "remined")
            ),
        );
    }

    // 6. The adaptive minimum is back to the base at the end of each quiet phase.
    let bits = samples.series("relay_pow_extra_bits");
    let peak = bits.iter().map(|p| p.1).fold(0.0, f64::max);
    let mut held = Vec::new();
    let mut k = 1.0;
    while k * cycle <= secs {
        // The quiet phase ends at the cycle boundary; allow the sampler's one-minute step.
        if let Some(p) = bits.iter().rev().find(|p| p.0 <= k * cycle + 90.0)
            && p.1 > 0.0
        {
            held.push(format!("{:.1} h: +{}", k * cycle / 3600.0, p.1));
        }
        k += 1.0;
    }
    out.check(
        held.is_empty(),
        &format!(
            "adaptive PoW back to base after each quiet phase (highest extra {peak} bits; still raised at {})",
            if held.is_empty() {
                "none".into()
            } else {
                held.join(", ")
            }
        ),
    );

    // 7. Every daemon item arrived.
    if let Some(d) = Csv::read(&a.dir.join("drive/deliveries.csv")) {
        let lat = d.cols.get("latency_ms").copied().unwrap_or(5);
        let item = d.cols.get("item").copied().unwrap_or(1);
        let mut per: HashMap<String, (u64, u64, Vec<u64>)> = HashMap::new();
        for r in &d.rows {
            let (Some(it), Some(l)) = (r.get(item), r.get(lat).and_then(|l| l.parse::<i64>().ok()))
            else {
                continue;
            };
            let e = per.entry(it.clone()).or_default();
            if l < 0 {
                e.1 += 1;
            } else {
                e.0 += 1;
                e.2.push(l as u64);
            }
        }
        let missed: u64 = per.values().map(|v| v.1).sum();
        let got: u64 = per.values().map(|v| v.0).sum();
        out.check(
            got > 0 && missed == 0,
            &format!("daemon items delivered: {got}, missed {missed}"),
        );
        let mut items: Vec<_> = per.into_iter().collect();
        items.sort_by(|a, b| a.0.cmp(&b.0));
        for (it, (_, miss, mut l)) in items {
            l.sort_unstable();
            let q = |f: f64| {
                l.get(((l.len() as f64 - 1.0) * f) as usize)
                    .copied()
                    .unwrap_or(0)
            };
            println!(
                "info {it}: median {:.1} s, p95 {:.1} s, max {:.1} s, missed {miss}",
                q(0.5) as f64 / 1000.0,
                q(0.95) as f64 / 1000.0,
                l.last().copied().unwrap_or(0) as f64 / 1000.0
            );
        }
    } else {
        out.check(false, "daemon deliveries: no drive/deliveries.csv");
    }

    // 8. The relay logged no error.
    let log = std::fs::read_to_string(a.dir.join("relay.log")).unwrap_or_default();
    let errors: Vec<&str> = log.lines().filter(|l| l.contains("ERROR")).collect();
    out.check(
        errors.is_empty(),
        &format!("relay log has no ERROR ({} found)", errors.len()),
    );
    for l in errors.iter().take(5) {
        println!("     {l}");
    }

    // Figures for the record.
    let last = |col: &str| samples.series(col).last().map_or(0.0, |p| p.1);
    let max = |col: &str| samples.series(col).iter().map(|p| p.1).fold(0.0, f64::max);
    println!(
        "info relay: max RSS {:.0} MiB, max connections {:.0}, max live subscriptions {:.0}, max writer queue {:.0}, events accepted {:.0}, rejected {:.0}, db {:.0} MiB, CPU {:.0} s",
        max("relay_rss_kb") / 1024.0,
        max("relay_connections"),
        max("relay_live_subscriptions"),
        max("relay_writer_queue"),
        last("relay_events_accepted"),
        last("relay_events_rejected"),
        last("relay_db_bytes") / 1048576.0,
        last("relay_cpu_s")
    );
    for route in ["tor", "control"] {
        println!(
            "info {route}: connects {}, failed connects {}, sent {}, accepted {}, rate-limited {}, other refusals {}, no OK {}, NIP-42 ok/failed {}/{}, NIP-77 ok/failed {}/{}, GB {:.2}",
            c(route, "connects"),
            c(route, "connect_fail"),
            c(route, "sent"),
            c(route, "accepted"),
            c(route, "refused_rate"),
            c(route, "refused_other"),
            c(route, "no_ok"),
            c(route, "auth_ok"),
            c(route, "auth_fail"),
            c(route, "neg_ok"),
            c(route, "neg_err"),
            c(route, "bytes") as f64 / 1e9
        );
    }
    println!(
        "info mining jobs dropped (pool full) {}, hostile messages {}",
        summary["mine_drops"], summary["hostile_sent"]
    );
    println!("soak: {} failure(s)", out.fails);
    Ok(out.fails == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn growth_sees_a_rising_series_and_not_a_cycling_one() {
        let rising: Vec<(f64, f64)> = (0..100).map(|t| (t as f64, 100.0 + t as f64)).collect();
        assert!(growth(&rising).unwrap() > 0.5);
        // Four cycles of the same shape: no growth, compared cycle against cycle.
        let cycling: Vec<(f64, f64)> = (0..400)
            .map(|t| (t as f64, 100.0 + 50.0 * ((t % 100) as f64 / 100.0)))
            .collect();
        let (g, how) = trend(&cycling, 0.0, 100.0).unwrap();
        assert!(g.abs() < 0.01, "{g} {how}");
    }
}
