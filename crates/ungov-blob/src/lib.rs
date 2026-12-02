//! Onion Blossom blob server library (`docs/MEDIA_DESIGN.md` §4):
//! BUD-01/02/06/11/12 HTTP/1.1 over Unix/transport streams, streaming SHA-256 disk storage,
//! SQLite metadata, operator limits, and `blobctl` admin protocol.

pub mod admin;
pub mod auth;
pub mod config;
pub mod http;
pub mod server;
pub mod store;
