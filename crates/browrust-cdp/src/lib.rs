#![forbid(unsafe_code)]

//! Tier 2 pure-Rust direct Chrome DevTools Protocol (CDP) engine with shared
//! warm browser daemon support, isolated `BrowserContext`s, resource blocking,
//! CDP-level SSRF/Scope interception, shadow-DOM/modal extraction, and batched
//! atomic action pipelines.

pub mod actions;
pub mod dom_extract;
pub mod launcher;
pub mod session;
pub mod transport;

pub use launcher::{find_browser_binary, ChromeInstance};
pub use session::{BrowserManager, BrowserSession};
pub use transport::CdpTransport;
