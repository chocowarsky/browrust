#![forbid(unsafe_code)]

//! Shared warm browser daemon for `browrust`.
//!
//! Multiple concurrent MCP server processes share a single authenticated
//! loopback daemon holding pooled HTTP/2 connections, LRU page cache, domain
//! tier ledger, delta-snapshot history, and one lazily-launched headless Chrome
//! process with per-session `BrowserContext` isolation.

pub mod auth;
pub mod client;
pub mod server;

pub use auth::{default_state_dir, generate_token, verify_token_ct, DaemonEndpoint};
pub use client::DaemonClient;
pub use server::{run_daemon, DaemonConfig};
