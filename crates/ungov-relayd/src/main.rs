//! Relay binary and relayctl admin tool.

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("INV-11: the `dev` feature must never be enabled in a release build");

fn main() {}
