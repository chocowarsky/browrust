use thiserror::Error;

pub type Result<T> = std::result::Result<T, BrowError>;

#[derive(Debug, Error)]
pub enum BrowError {
    #[error("SSRF policy blocked URL '{url}': {reason}")]
    SsrfBlocked { url: String, reason: String },

    #[error("Scope gate denied host '{host}': {reason}")]
    ScopeDenied { host: String, reason: String },

    #[error("Safe mode blocked action '{action}' on target '{target}': {reason}")]
    SafeModeBlocked {
        action: String,
        target: String,
        reason: String,
    },

    #[error("HTTP error: {0}")]
    Http(String),

    #[error("CDP error: {0}")]
    Cdp(String),

    #[error("Chrome launch error: {0}")]
    ChromeLaunch(String),

    #[error("Daemon IPC error: {0}")]
    Daemon(String),

    #[error("Authentication failed: {0}")]
    Auth(String),

    #[error("Operation timed out: {0}")]
    Timeout(String),

    #[error("Invalid action: {0}")]
    InvalidAction(String),

    #[error("Invalid URL '{0}': {1}")]
    InvalidUrl(String, String),

    #[error("Parse error: {0}")]
    Parse(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
