#![forbid(unsafe_code)]

//! Tier 0 & Tier 1 native HTTP/2 engine with SSRF-pinned DNS resolution,
//! redirect hop validation, conditional LRU caching, and bounded parallel batching.

pub mod fetcher;
pub mod resolver;

pub use fetcher::{FetchOutcome, HttpEngine, HttpEngineConfig};
pub use resolver::SafeDnsResolver;
