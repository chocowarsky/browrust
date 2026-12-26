#![forbid(unsafe_code)]

//! Core domain types, security defenses, HTML/SSR extraction, escalation routing,
//! caching, and delta-snapshot diffing for `browrust`.

pub mod cache;
pub mod error;
pub mod extract;
pub mod protocol;
pub mod security;

pub use cache::{CachedPage, PageCache};
pub use error::{BrowError, Result};
pub use extract::{
    delta::{DeltaEngine, DeltaResult, Snapshot},
    escalate::{DomainTier, DomainTierLedger, EscalationDecision, EscalationDetector},
    html::{ExtractedPage, InteractiveElement, StructuredPayload},
};
pub use protocol::{
    ActionKind, ActionStep, BrowseMode, BrowseRequest, BrowseResponse, DaemonCommand, DaemonReply,
    DaemonStats, InteractRequest, InteractResponse, PageResult,
};
pub use security::{
    redact::SecretRedactor,
    sanitize::{ContentSanitizer, SanitizedOutput},
    scope::ScopeGate,
    ssrf::{SsrfGuard, SsrfPolicy},
};
