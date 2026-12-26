#![forbid(unsafe_code)]

//! Core domain types, security defenses, HTML/SSR extraction, escalation routing,
//! caching, and delta-snapshot diffing for `browrust`.

pub mod cache;
pub mod error;
pub mod extract;
pub mod profile;
pub mod protocol;
pub mod security;

pub use cache::{CachedPage, PageCache};
pub use error::{BrowError, Result};
pub use extract::{
    delta::{DeltaEngine, DeltaResult, Snapshot},
    escalate::{DomainTier, DomainTierLedger, EscalationDecision, EscalationDetector},
    html::{ExtractedPage, InteractiveElement, StructuredPayload},
};
pub use profile::{validate_profile_name, ProfileManager, ProfileMeta, ProfileSummary};
pub use protocol::{
    ActionKind, ActionStep, AuthNotice, BrowseMode, BrowseRequest, BrowseResponse, DaemonCommand,
    DaemonReply, DaemonStats, DiagnosticEntry, InteractRequest, InteractResponse, PageResult,
    TabInfo,
};
pub use security::{
    redact::SecretRedactor,
    sanitize::{ContentSanitizer, SanitizedOutput},
    scope::ScopeGate,
    ssrf::{SsrfGuard, SsrfPolicy},
};
