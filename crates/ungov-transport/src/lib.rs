//! Transport trait and its Arti, SOCKS and (dev-only) loopback backends.

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("INV-11: the `dev` feature must never be enabled in a release build");
