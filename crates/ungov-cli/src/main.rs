//! Command-line client of the IPC API.

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("INV-11: the `dev` feature must never be enabled in a release build");

#[cfg(feature = "dev")]
mod dev;

#[cfg(feature = "dev")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    dev::main()
}

#[cfg(not(feature = "dev"))]
fn main() {
    eprintln!("ungov-cli: no commands yet; the IPC API arrives in phase 3");
    std::process::exit(2);
}
