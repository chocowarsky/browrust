use crate::extract::escalate::DomainTier;
use crate::extract::html::InteractiveElement;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowseMode {
    #[default]
    Semantic,
    Markdown,
    Links,
    Forms,
    Structured,
    Screenshot,
    Diagnostics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowseRequest {
    pub urls: Vec<String>,
    #[serde(default = "default_session_id")]
    pub session_id: String,
    #[serde(default)]
    pub mode: BrowseMode,
    #[serde(default)]
    pub force_browser: bool,
    #[serde(default = "default_true")]
    pub delta: bool,
    #[serde(default = "default_true")]
    pub cache: bool,
    #[serde(default)]
    pub include_raw_headers: bool,
    #[serde(default)]
    pub include_diagnostics: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TabInfo {
    pub index: usize,
    pub title: String,
    pub url: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticEntry {
    pub kind: String,
    pub level: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthNotice {
    pub kind: String,
    pub message: String,
}

fn default_session_id() -> String {
    "default".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageResult {
    pub requested_url: String,
    pub final_url: String,
    pub status: u16,
    pub tier_used: DomainTier,
    pub escalated_reason: Option<String>,
    pub cache_hit: bool,
    pub title: String,
    pub canonical_url: Option<String>,
    pub content: String,
    pub content_is_delta: bool,
    pub delta_saved_pct: Option<f32>,
    pub raw_bytes: usize,
    pub output_bytes: usize,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interactive: Vec<InteractiveElement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_json: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_modal: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tabs: Vec<TabInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dialogs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<DiagnosticEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_notice: Option<AuthNotice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowseResponse {
    pub session_id: String,
    pub total_duration_ms: u64,
    pub total_raw_bytes: usize,
    pub total_output_bytes: usize,
    pub pages: Vec<PageResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Click,
    DoubleClick,
    Hover,
    Fill,
    Type,
    Select,
    Press,
    Check,
    Focus,
    Scroll,
    ScrollIntoView,
    UploadFile,
    Screenshot,
    WaitForSelector,
    WaitForText,
    WaitForUrl,
    WaitMs,
    Navigate,
    Back,
    Forward,
    Reload,
    NewTab,
    SwitchTab,
    CloseTab,
    ListTabs,
    HandleDialog,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionStep {
    pub action: ActionKind,
    /// Target element reference (e.g., "@e3") or CSS selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Value to fill, option to select, key to press, URL to navigate, or text to wait for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Optional numeric parameter (e.g., milliseconds for wait_ms, pixel delta for scroll).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<i64>,
    /// Optional expected state check for `check` action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InteractRequest {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub actions: Vec<ActionStep>,
    #[serde(default = "default_true")]
    pub delta: bool,
    #[serde(default)]
    pub safe_mode: Option<bool>,
    #[serde(default)]
    pub include_diagnostics: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionExecutionLog {
    pub index: usize,
    pub action: ActionKind,
    pub target: Option<String>,
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InteractResponse {
    pub session_id: String,
    pub steps_executed: usize,
    pub steps_succeeded: usize,
    pub action_logs: Vec<ActionExecutionLog>,
    pub page: PageResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStats {
    pub daemon_pid: u32,
    pub chrome_pid: Option<u32>,
    pub chrome_running: bool,
    pub active_sessions: usize,
    pub total_browse_requests: u64,
    pub total_interact_requests: u64,
    pub page_cache_hits: u64,
    pub page_cache_misses: u64,
    pub tier_ledger_entries: usize,
    pub allow_loopback: bool,
    pub safe_mode: bool,
    pub uptime_secs: u64,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub persistent: bool,
    #[serde(default)]
    pub attached_cdp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DaemonCommand {
    Auth { token: String },
    Ping,
    Stats,
    Browse { request: BrowseRequest },
    Interact { request: InteractRequest },
    CloseSession { session_id: String },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DaemonReply {
    Ok { message: String },
    Stats { stats: DaemonStats },
    Browse { response: BrowseResponse },
    Interact { response: Box<InteractResponse> },
    Error { message: String },
}
