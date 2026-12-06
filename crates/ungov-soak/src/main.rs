//! `ungov-soak`: the 24-hour soak test of guide phase 9 task 4, run by `scripts/soak.sh`.
//!
//! - `probe`: one subscription round trip to the relay (through tor or its Unix socket).
//! - `load`: synthetic users (most through tor's SOCKS socket on a few dozen isolated
//!   circuits, a control group on the relay's Unix socket) on a repeating schedule of
//!   baseline, peak, hostile and quiet phases.
//! - `drive`: four real `ungov-cored` daemons (two with embedded Arti, two hardened through
//!   tor's SOCKS socket) posting, messaging and checking delivery over IPC.
//! - `sample`: the relay's `relayctl stats` and `/proc` figures of every process, each minute.
//! - `report`: PASS/FAIL against the criteria, from what the others wrote.
//!
//! A test tool that sends hostile traffic: development builds only (INV-11).

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("INV-11: the `dev` feature must never be enabled in a release build");

#[cfg(not(feature = "dev"))]
fn main() {
    eprintln!("ungov-soak is a test tool: build it with --features dev");
    std::process::exit(2);
}

#[cfg(feature = "dev")]
mod client;
#[cfg(feature = "dev")]
mod drive;
#[cfg(feature = "dev")]
mod load;
#[cfg(feature = "dev")]
mod report;
#[cfg(feature = "dev")]
mod sample;
#[cfg(feature = "dev")]
mod stats;

#[cfg(feature = "dev")]
#[derive(clap::Parser)]
#[command(about = "Soak test of a relay and real daemons (development builds only)")]
enum Cmd {
    Probe(client::Target),
    Load(load::Args),
    Drive(drive::Args),
    Sample(sample::Args),
    Report(report::Args),
}

#[cfg(feature = "dev")]
fn main() -> std::process::ExitCode {
    use clap::Parser;
    let cmd = Cmd::parse();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let r: Result<bool, Box<dyn std::error::Error>> = rt.block_on(async {
        match cmd {
            Cmd::Probe(t) => client::probe(&t).await.map(|()| true),
            Cmd::Load(a) => load::run(a).await.map(|()| true),
            Cmd::Drive(a) => {
                // On SIGTERM or Ctrl-C, dropping the run drops the daemons' `Child`ren
                // (`kill_on_drop`): none outlives the driver.
                use tokio::signal::unix::{SignalKind, signal};
                let mut term = signal(SignalKind::terminate())?;
                tokio::select! {
                    r = drive::run(a) => r.map(|()| true),
                    _ = term.recv() => Ok(true),
                    _ = tokio::signal::ctrl_c() => Ok(true),
                }
            }
            Cmd::Sample(a) => sample::run(a).await.map(|()| true),
            Cmd::Report(a) => report::run(&a),
        }
    });
    match r {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::FAILURE,
        Err(e) => {
            eprintln!("ungov-soak: {e}");
            std::process::ExitCode::from(2)
        }
    }
}
