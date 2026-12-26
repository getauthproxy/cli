//! AuthProxy CLI — a thin, manifest-driven client for the AuthProxy control plane.
//!
//! Everything is hand-written on the standard library except TLS, which uses a
//! pure-Rust stack (rustls + ring) with CA roots embedded in the binary — so a
//! static musl build needs no system packages (no `curl`, no OpenSSL) — and
//! signal handling (ctrlc). See the module docs and `README.md`.

pub mod args;
pub mod cli;
pub mod config;
pub mod error;
pub mod fixtures;
pub mod help;
pub mod httpcore;
pub mod json;
pub mod manifest;
pub mod notice;
pub mod oauth;
pub mod output;
pub mod proxy;
pub mod session;
pub mod share;
pub mod store;
pub mod term;
pub mod tls;
pub mod trust;
pub mod tunnel;
pub mod update;
pub mod urlenc;

#[cfg(test)]
pub mod testutil;

use std::time::{SystemTime, UNIX_EPOCH};

/// Wall-clock milliseconds since the Unix epoch (the real clock; tests inject
/// their own via `cli::Deps`).
pub fn clock_now_ms() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i128)
        .unwrap_or(0)
}
