use crate::dom_extract::DOM_EXTRACT_JS;
use crate::launcher::{ChromeInstance, ChromeLaunchOptions};
use crate::transport::{CdpEvent, CdpTransport};
use base64::Engine;
use browrust_core::{
    extract::html::InteractiveElement, security::sanitize::ContentSanitizer, ActionStep,
    AuthNotice, BrowError, BrowseMode, DeltaEngine, DiagnosticEntry, DomainTier, DomainTierLedger,
    PageResult, Result, ScopeGate, SecretRedactor, SsrfGuard, TabInfo,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, Mutex};
use tracing::{debug, info, warn};

const BLOCKED_RESOURCE_URLS: &[&str] = &[
    "*.woff", "*.woff2", "*.ttf", "*.otf", "*.eot", "*.mp4", "*.webm", "*.mp3", "*.wav", "*.png",
    "*.jpg", "*.jpeg", "*.gif", "*.webp", "*.ico", "*.svg",
];

const MAX_DIAGNOSTICS: usize = 30;
const MAX_DIALOGS: usize = 16;

/// Policy governing how JavaScript `alert()`/`confirm()`/`prompt()` dialogs are auto-handled.
#[derive(Debug, Clone, Default)]
pub enum DialogPolicy {
    #[default]
    AutoDismiss,
    AcceptOnce(Option<String>),
    DismissOnce,
}

#[derive(Debug, Deserialize)]
struct DomExtractPayload {
    url: String,
    title: String,
    canonical_url: Option<String>,
    markdown: String,
    interactive: Vec<InteractiveElement>,
    active_modal: Option<String>,
    #[serde(default)]
    auth_notice: Option<AuthNotice>,
    structured_json: Option<Value>,
}

/// One open browser tab attached inside a `BrowserSession`.
pub struct TabSlot {
    pub target_id: String,
    pub cdp_session_id: String,
    guard_task: tokio::task::JoinHandle<()>,
}

impl TabSlot {
    fn abort_guard(&self) {
        self.guard_task.abort();
    }
}

/// A browser session holding either an isolated ephemeral `BrowserContext`
/// OR tabs inside the persistent Chrome profile's default context.
pub struct BrowserSession {
    pub session_id: String,
    /// `Some(id)` for isolated ephemeral contexts; `None` for persistent profile default context.
    pub browser_context_id: Option<String>,
    pub tabs: Vec<TabSlot>,
    pub active_tab_idx: usize,
    pub transport: Arc<CdpTransport>,
    pub headed: bool,
    pub last_used: Instant,
    pub dialogs: Arc<StdMutex<Vec<String>>>,
    pub diagnostics: Arc<StdMutex<Vec<DiagnosticEntry>>>,
    pub dialog_policy: Arc<StdMutex<DialogPolicy>>,
    pub screenshot_dir: PathBuf,
    pub last_screenshot: Option<(String, String)>,
}

impl BrowserSession {
    #[must_use]
    pub fn active_cdp_session_id(&self) -> &str {
        self.tabs[self.active_tab_idx].cdp_session_id.as_str()
    }

    #[must_use]
    pub fn active_target_id(&self) -> &str {
        self.tabs[self.active_tab_idx].target_id.as_str()
    }

    /// Opens a new tab inside this session's context and makes it active.
    pub async fn new_tab(
        &mut self,
        url: &str,
        ssrf: &SsrfGuard,
        scope: &ScopeGate,
    ) -> Result<usize> {
        let parsed = if url == "about:blank" || url.is_empty() {
            None
        } else {
            let p = ssrf.validate_url_with_dns(url).await?;
            scope.check_url(&p)?;
            Some(p)
        };

        let slot = create_tab_slot(
            Arc::clone(&self.transport),
            self.browser_context_id.as_deref(),
            Arc::new(ssrf.clone()),
            Arc::new(scope.clone()),
            self.headed,
            Arc::clone(&self.dialogs),
            Arc::clone(&self.diagnostics),
            Arc::clone(&self.dialog_policy),
        )
        .await?;

        self.tabs.push(slot);
        self.active_tab_idx = self.tabs.len() - 1;
        let idx = self.active_tab_idx;

        if self.headed {
            let _ = self
                .transport
                .send_session(self.active_cdp_session_id(), "Page.bringToFront", json!({}))
                .await;
        }

        if let Some(u) = parsed {
            self.transport
                .send_session(
                    self.active_cdp_session_id(),
                    "Page.navigate",
                    json!({ "url": u.as_str() }),
                )
                .await?;
            self.wait_for_settle(Duration::from_secs(10)).await;
        }

        self.last_used = Instant::now();
        Ok(idx)
    }

    /// Lists all open tabs inside this session with title, redacted URL, and active indicator.
    pub async fn list_tabs(&self) -> Vec<TabInfo> {
        let mut out = Vec::with_capacity(self.tabs.len());
        for (index, tab) in self.tabs.iter().enumerate() {
            let mut title = String::new();
            let mut url = String::from("about:blank");
            if let Ok(res) = self
                .transport
                .send_session(
                    &tab.cdp_session_id,
                    "Runtime.evaluate",
                    json!({
                        "expression": "JSON.stringify({title: document.title || '', url: location.href || ''})",
                        "returnByValue": true
                    }),
                )
                .await
            {
                if let Some(s) = res.pointer("/result/value").and_then(Value::as_str) {
                    if let Ok(v) = serde_json::from_str::<Value>(s) {
                        title = v
                            .get("title")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        url = v
                            .get("url")
                            .and_then(Value::as_str)
                            .unwrap_or("about:blank")
                            .to_string();
                    }
                }
            }
            out.push(TabInfo {
                index,
                title,
                url: SecretRedactor::redact_url(&url),
                active: index == self.active_tab_idx,
            });
        }
        out
    }

    /// Switches the active tab by zero-based index.
    pub async fn switch_tab(&mut self, index: usize) -> Result<()> {
        if index >= self.tabs.len() {
            return Err(BrowError::InvalidAction(format!(
                "tab index {index} out of range (open tabs: {})",
                self.tabs.len()
            )));
        }
        self.active_tab_idx = index;
        if self.headed {
            let _ = self
                .transport
                .send_session(self.active_cdp_session_id(), "Page.bringToFront", json!({}))
                .await;
        }
        self.last_used = Instant::now();
        Ok(())
    }

    /// Closes a tab by index (or the active tab if `None`). Refuses to close the last remaining tab.
    pub async fn close_tab(&mut self, index: Option<usize>) -> Result<usize> {
        if self.tabs.len() <= 1 {
            return Err(BrowError::InvalidAction(
                "cannot close the last remaining tab in a session".to_string(),
            ));
        }
        let target_idx = index.unwrap_or(self.active_tab_idx);
        if target_idx >= self.tabs.len() {
            return Err(BrowError::InvalidAction(format!(
                "tab index {target_idx} out of range"
            )));
        }
        let tab = self.tabs.remove(target_idx);
        tab.abort_guard();
        let _ = self
            .transport
            .send("Target.closeTarget", json!({ "targetId": tab.target_id }))
            .await;

        if self.active_tab_idx >= self.tabs.len() {
            self.active_tab_idx = self.tabs.len() - 1;
        }
        self.last_used = Instant::now();
        Ok(target_idx)
    }

    /// Captures a PNG screenshot of the active tab, writes it to `screenshot_dir`,
    /// and returns `(saved_file_path, base64_png)`.
    pub async fn capture_screenshot(
        &self,
        full_page: bool,
        custom_name: Option<&str>,
    ) -> Result<(String, String)> {
        let params = json!({
            "format": "png",
            "captureBeyondViewport": full_page,
            "fromSurface": true
        });
        let res = self
            .transport
            .send_session(
                self.active_cdp_session_id(),
                "Page.captureScreenshot",
                params,
            )
            .await?;

        let data_b64 = res
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| BrowError::Cdp("Page.captureScreenshot returned no data".into()))?
            .to_string();

        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&data_b64)
            .map_err(|e| BrowError::Parse(format!("invalid screenshot base64: {e}")))?;

        tokio::fs::create_dir_all(&self.screenshot_dir).await?;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let safe_name = custom_name
            .map(|n| {
                n.chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .take(40)
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("snap-{ts}"));
        let file_path = self.screenshot_dir.join(format!("{safe_name}.png"));
        tokio::fs::write(&file_path, &bytes).await?;

        Ok((file_path.display().to_string(), data_b64))
    }

    /// Drains captured JS dialog messages for inclusion in `PageResult`.
    pub fn take_dialogs(&self) -> Vec<String> {
        self.dialogs
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    /// Returns a snapshot of captured redacted console/log/network diagnostics.
    pub fn read_diagnostics(&self) -> Vec<DiagnosticEntry> {
        self.diagnostics
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Clears captured diagnostics (e.g. on fresh top-level navigation).
    pub fn clear_diagnostics(&self) {
        if let Ok(mut g) = self.diagnostics.lock() {
            g.clear();
        }
    }

    /// Navigates to `url` after SSRF/Scope validation, waits for JS/DOM settle,
    /// and returns a sanitized semantic snapshot (with optional delta diff).
    #[allow(clippy::too_many_arguments)]
    pub async fn navigate_and_extract(
        &mut self,
        url: &str,
        ssrf: &SsrfGuard,
        scope: &ScopeGate,
        delta: &DeltaEngine,
        sanitizer: &ContentSanitizer,
        ledger: &DomainTierLedger,
        mode: BrowseMode,
        use_delta: bool,
    ) -> Result<PageResult> {
        let start = Instant::now();
        let parsed = ssrf.validate_url_with_dns(url).await?;
        scope.check_url(&parsed)?;

        self.last_used = Instant::now();
        self.clear_diagnostics();

        let nav_res = self
            .transport
            .send_session(
                self.active_cdp_session_id(),
                "Page.navigate",
                json!({ "url": parsed.as_str() }),
            )
            .await?;

        if let Some(err_text) = nav_res.get("errorText").and_then(Value::as_str) {
            if !err_text.is_empty() {
                return Err(BrowError::Cdp(format!(
                    "navigation failed for '{url}': {err_text}"
                )));
            }
        }

        self.wait_for_settle(Duration::from_secs(10)).await;

        if mode == BrowseMode::Screenshot {
            match self.capture_screenshot(false, None).await {
                Ok(shot) => self.last_screenshot = Some(shot),
                Err(e) => warn!("screenshot capture failed: {e}"),
            }
        }

        let include_diag = mode == BrowseMode::Diagnostics;
        let page = self
            .extract_snapshot(url, delta, sanitizer, mode, use_delta, include_diag, start)
            .await?;

        if let Some(host) = parsed.host_str() {
            ledger.record(host, DomainTier::Tier2Browser);
        }

        Ok(page)
    }

    /// Waits until `document.readyState === 'complete'` and the DOM stops mutating rapidly.
    pub async fn wait_for_settle(&self, max_wait: Duration) {
        let deadline = Instant::now() + max_wait;
        let mut last_len: Option<usize> = None;
        let mut stable_ticks = 0u8;

        while Instant::now() < deadline {
            let probe = self
                .transport
                .send_session(
                    self.active_cdp_session_id(),
                    "Runtime.evaluate",
                    json!({
                        "expression": "JSON.stringify({ready: document.readyState, len: (document.body ? document.body.innerText.length : 0)})",
                        "returnByValue": true
                    }),
                )
                .await;

            if let Ok(val) = probe {
                if let Some(s) = val.pointer("/result/value").and_then(Value::as_str) {
                    if let Ok(info) = serde_json::from_str::<Value>(s) {
                        let ready = info.get("ready").and_then(Value::as_str).unwrap_or("");
                        let len = info.get("len").and_then(Value::as_u64).unwrap_or(0) as usize;

                        if ready == "complete" && last_len == Some(len) {
                            stable_ticks += 1;
                            if stable_ticks >= 2 && (len > 0 || stable_ticks >= 4) {
                                return;
                            }
                        } else {
                            stable_ticks = 0;
                        }
                        last_len = Some(len);
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    }

    /// Runs the DOM extractor JS in the active tab and converts it into a `PageResult`.
    #[allow(clippy::too_many_arguments)]
    pub async fn extract_snapshot(
        &mut self,
        requested_url: &str,
        delta: &DeltaEngine,
        sanitizer: &ContentSanitizer,
        mode: BrowseMode,
        use_delta: bool,
        include_diagnostics: bool,
        start: Instant,
    ) -> Result<PageResult> {
        let eval = self
            .transport
            .send_session(
                self.active_cdp_session_id(),
                "Runtime.evaluate",
                json!({
                    "expression": DOM_EXTRACT_JS,
                    "returnByValue": true,
                    "awaitPromise": false
                }),
            )
            .await?;

        if let Some(ex) = eval.get("exceptionDetails") {
            return Err(BrowError::Cdp(format!("DOM extract exception: {ex}")));
        }

        let value = eval
            .pointer("/result/value")
            .cloned()
            .ok_or_else(|| BrowError::Cdp("DOM extract returned empty value".to_string()))?;

        let mut payload: DomExtractPayload = serde_json::from_value(value)
            .map_err(|e| BrowError::Parse(format!("failed to decode DOM extract payload: {e}")))?;

        // Symmetrically scrub secrets from DOM fields, interactive refs, URLs, and structured JSON.
        payload.title = SecretRedactor::redact_text(&payload.title);
        payload.canonical_url = payload
            .canonical_url
            .map(|u| SecretRedactor::redact_url(&u));
        for el in &mut payload.interactive {
            el.name = SecretRedactor::redact_text(&el.name);
            el.value = el.value.take().map(|v| SecretRedactor::redact_text(&v));
            el.href = el.href.take().map(|h| SecretRedactor::redact_url(&h));
        }
        payload.structured_json = payload.structured_json.and_then(|val| {
            serde_json::to_string(&val)
                .ok()
                .map(|s| SecretRedactor::redact_text(&s))
                .and_then(|s| serde_json::from_str(&s).ok())
        });

        let diagnostics = if include_diagnostics || mode == BrowseMode::Diagnostics {
            self.read_diagnostics()
        } else {
            Vec::new()
        };
        let dialogs = self.take_dialogs();
        let tabs = if self.tabs.len() > 1 {
            self.list_tabs().await
        } else {
            Vec::new()
        };
        let (screenshot_path, screenshot_base64) = match self.last_screenshot.take() {
            Some((p, b)) => (Some(p), Some(b)),
            None => (None, None),
        };

        let formatted = if mode == BrowseMode::Diagnostics {
            if diagnostics.is_empty() {
                "(no console errors or failed HTTP responses recorded)".to_string()
            } else {
                diagnostics
                    .iter()
                    .map(|d| format!("[{}:{}] {}", d.kind, d.level, d.text))
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        } else {
            format_dom_payload(&payload, mode)
        };

        let redacted = SecretRedactor::redact_text(&formatted);
        let sanitized = sanitizer.sanitize(&redacted);
        let delta_res =
            delta.compute_and_update(&self.session_id, &payload.url, &sanitized.text, use_delta);
        let wrapped = sanitizer.wrap_untrusted(&delta_res.text);

        Ok(PageResult {
            requested_url: requested_url.to_string(),
            final_url: SecretRedactor::redact_url(&payload.url),
            status: 200,
            tier_used: DomainTier::Tier2Browser,
            escalated_reason: None,
            cache_hit: false,
            title: payload.title,
            canonical_url: payload.canonical_url,
            output_bytes: wrapped.len(),
            content: wrapped,
            content_is_delta: delta_res.is_delta,
            delta_saved_pct: delta_res.saved_pct,
            raw_bytes: payload.markdown.len(),
            duration_ms: start.elapsed().as_millis() as u64,
            interactive: payload.interactive,
            structured_json: payload.structured_json,
            headers: None,
            active_modal: payload.active_modal,
            security_warnings: sanitized.warnings,
            tabs,
            dialogs,
            diagnostics,
            auth_notice: payload.auth_notice,
            screenshot_path,
            screenshot_base64,
            error: None,
        })
    }

    pub async fn close(&self) {
        for tab in &self.tabs {
            tab.abort_guard();
            let _ = self
                .transport
                .send("Target.closeTarget", json!({ "targetId": tab.target_id }))
                .await;
        }
        // Only dispose synthetic BrowserContexts; NEVER dispose the persistent default context.
        if let Some(ref ctx_id) = self.browser_context_id {
            let _ = self
                .transport
                .send(
                    "Target.disposeBrowserContext",
                    json!({ "browserContextId": ctx_id }),
                )
                .await;
        }
    }

    /// Executes an atomic batch of actions in this session (implemented in `actions.rs`).
    pub async fn execute_actions(
        &mut self,
        actions: &[ActionStep],
        ssrf: &SsrfGuard,
        scope: &ScopeGate,
        safe_mode: bool,
    ) -> Vec<browrust_core::protocol::ActionExecutionLog> {
        crate::actions::execute_action_pipeline(self, actions, ssrf, scope, safe_mode).await
    }
}

fn format_dom_payload(payload: &DomExtractPayload, mode: BrowseMode) -> String {
    match mode {
        BrowseMode::Markdown => payload.markdown.clone(),
        BrowseMode::Links => {
            let lines: Vec<String> = payload
                .interactive
                .iter()
                .filter_map(|el| {
                    el.href
                        .as_ref()
                        .map(|h| format!("[{}] {} -> {h}", el.r#ref, el.name))
                })
                .collect();
            if lines.is_empty() {
                "(no links found)".to_string()
            } else {
                lines.join("\n")
            }
        }
        BrowseMode::Forms => {
            let lines: Vec<String> = payload
                .interactive
                .iter()
                .filter(|el| {
                    matches!(el.tag.as_str(), "input" | "select" | "textarea" | "button")
                        || matches!(el.role.as_str(), "button" | "textbox" | "combobox")
                })
                .map(|el| {
                    let mut p = format!("[{}] <{}>", el.r#ref, el.tag);
                    if let Some(ref ty) = el.input_type {
                        p.push_str(&format!(" type={ty}"));
                    }
                    if !el.name.is_empty() {
                        p.push_str(&format!(" name=\"{}\"", el.name));
                    }
                    if let Some(ref val) = el.value {
                        p.push_str(&format!(" value=\"{val}\""));
                    }
                    p
                })
                .collect();
            if lines.is_empty() {
                "(no form controls found)".to_string()
            } else {
                lines.join("\n")
            }
        }
        BrowseMode::Structured => payload
            .structured_json
            .as_ref()
            .and_then(|v| serde_json::to_string_pretty(v).ok())
            .unwrap_or_else(|| payload.markdown.clone()),
        BrowseMode::Semantic | BrowseMode::Screenshot | BrowseMode::Diagnostics => {
            let mut out = String::new();
            if !payload.title.is_empty() {
                out.push_str("# ");
                out.push_str(&payload.title);
                out.push('\n');
            }
            if let Some(ref notice) = payload.auth_notice {
                out.push_str("[AUTH_NOTICE:");
                out.push_str(&notice.kind);
                out.push_str("] ");
                out.push_str(&notice.message);
                out.push('\n');
            }
            if let Some(ref modal) = payload.active_modal {
                out.push_str("[ACTIVE_MODAL] ");
                out.push_str(modal);
                out.push('\n');
            }
            if !payload.markdown.is_empty() {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(&payload.markdown);
                out.push('\n');
            }
            if !payload.interactive.is_empty() {
                out.push_str("\n## Interactive\n");
                for el in &payload.interactive {
                    out.push_str(&el.r#ref);
                    out.push(' ');
                    out.push_str(&el.role);
                    if !el.name.is_empty() {
                        out.push_str(" \"");
                        out.push_str(&el.name);
                        out.push('"');
                    }
                    if let Some(ref href) = el.href {
                        out.push_str(" -> ");
                        out.push_str(href);
                    }
                    if let Some(ref ty) = el.input_type {
                        out.push_str(" [");
                        out.push_str(ty);
                        out.push(']');
                    }
                    if let Some(ref val) = el.value {
                        if !val.is_empty() {
                            out.push_str(" val=\"");
                            out.push_str(val);
                            out.push('"');
                        }
                    }
                    if el.disabled {
                        out.push_str(" (disabled)");
                    }
                    if el.in_modal {
                        out.push_str(" [modal]");
                    }
                    out.push('\n');
                }
            }
            out.trim_end().to_string()
        }
    }
}

/// Manages a lazily-launched shared `ChromeInstance` and isolated (or persistent) sessions.
pub struct BrowserManager {
    ssrf: Arc<SsrfGuard>,
    scope: Arc<ScopeGate>,
    chrome_opts: ChromeLaunchOptions,
    screenshot_dir: PathBuf,
    state: Mutex<BrowserManagerState>,
}

struct BrowserManagerState {
    chrome: Option<ChromeInstance>,
    transport: Option<Arc<CdpTransport>>,
    sessions: HashMap<String, BrowserSession>,
}

impl BrowserManager {
    #[must_use]
    pub fn new(ssrf: Arc<SsrfGuard>, scope: Arc<ScopeGate>) -> Self {
        Self::new_with_mode(ssrf, scope, false)
    }

    #[must_use]
    pub fn new_with_mode(ssrf: Arc<SsrfGuard>, scope: Arc<ScopeGate>, headed: bool) -> Self {
        Self::new_with_config(
            ssrf,
            scope,
            ChromeLaunchOptions {
                headed,
                ..ChromeLaunchOptions::default()
            },
            std::env::temp_dir().join("browrust-screenshots"),
        )
    }

    #[must_use]
    pub fn new_with_config(
        ssrf: Arc<SsrfGuard>,
        scope: Arc<ScopeGate>,
        chrome_opts: ChromeLaunchOptions,
        screenshot_dir: PathBuf,
    ) -> Self {
        Self {
            ssrf,
            scope,
            chrome_opts,
            screenshot_dir,
            state: Mutex::new(BrowserManagerState {
                chrome: None,
                transport: None,
                sessions: HashMap::new(),
            }),
        }
    }

    async fn ensure_chrome(
        state: &mut BrowserManagerState,
        opts: &ChromeLaunchOptions,
    ) -> Result<Arc<CdpTransport>> {
        if let Some(ref transport) = state.transport {
            return Ok(Arc::clone(transport));
        }
        let chrome = ChromeInstance::launch_with_config(opts.clone()).await?;
        let transport = CdpTransport::connect(chrome.ws_url()).await?;
        info!(
            chrome_pid = chrome.pid(),
            headed = opts.headed,
            persistent = chrome.is_persistent(),
            attached = chrome.is_attached(),
            "shared Chrome CDP transport connected"
        );
        state.chrome = Some(chrome);
        state.transport = Some(Arc::clone(&transport));
        Ok(transport)
    }

    /// Takes ownership of the `BrowserSession` for `session_id`, lazily launching Chrome on first use.
    pub async fn acquire_session(&self, session_id: &str) -> Result<BrowserSession> {
        let mut state = self.state.lock().await;
        if let Some(existing) = state.sessions.remove(session_id) {
            return Ok(existing);
        }
        let transport = Self::ensure_chrome(&mut state, &self.chrome_opts).await?;
        let use_persistent_ctx = (self.chrome_opts.user_data_dir.is_some()
            || self.chrome_opts.cdp_url.is_some())
            && !session_id.starts_with("incognito:")
            && !session_id.starts_with("ephemeral:");

        create_browser_session(
            session_id,
            transport,
            Arc::clone(&self.ssrf),
            Arc::clone(&self.scope),
            self.chrome_opts.headed,
            use_persistent_ctx,
            self.screenshot_dir.clone(),
        )
        .await
    }

    /// Returns a session to the warm pool, evicting the oldest idle session once limit is reached.
    pub async fn release_session(&self, session: BrowserSession, err: Option<&BrowError>) {
        const MAX_ACTIVE_SESSIONS: usize = 4;

        let dead_transport = matches!(
            err,
            Some(BrowError::Cdp(msg)) if msg.contains("connection closed") || msg.contains("channel closed")
        );
        if dead_transport {
            warn!("CDP transport disconnected; dropping broken session");
            session.close().await;
            let mut state = self.state.lock().await;
            state.transport = None;
            if let Some(mut chrome) = state.chrome.take() {
                chrome.shutdown().await;
            }
            return;
        }
        let evicted = {
            let mut state = self.state.lock().await;
            state.sessions.insert(session.session_id.clone(), session);
            if state.sessions.len() > MAX_ACTIVE_SESSIONS {
                let oldest_key = state
                    .sessions
                    .iter()
                    .min_by_key(|(_, s)| s.last_used)
                    .map(|(k, _)| k.clone());
                oldest_key.and_then(|k| state.sessions.remove(&k))
            } else {
                None
            }
        };
        if let Some(old) = evicted {
            debug!(session_id = %old.session_id, "evicting oldest idle BrowserSession");
            old.close().await;
        }
    }

    /// Exports all cookies from the active Chrome profile in Playwright-compatible `storageState` JSON format.
    pub async fn export_storage_state(&self) -> Result<Value> {
        let mut state = self.state.lock().await;
        let transport = Self::ensure_chrome(&mut state, &self.chrome_opts).await?;
        let res = transport.send("Storage.getCookies", json!({})).await?;
        let cookies = res.get("cookies").cloned().unwrap_or_else(|| json!([]));
        Ok(json!({
            "cookies": cookies,
            "origins": []
        }))
    }

    /// Imports Playwright-compatible `storageState` cookies into the active Chrome profile.
    pub async fn import_storage_state(&self, storage_state: &Value) -> Result<usize> {
        let cookies = storage_state
            .get("cookies")
            .and_then(Value::as_array)
            .ok_or_else(|| BrowError::Parse("storageState JSON missing 'cookies' array".into()))?;
        if cookies.is_empty() {
            return Ok(0);
        }
        let mut state = self.state.lock().await;
        let transport = Self::ensure_chrome(&mut state, &self.chrome_opts).await?;
        let session = create_browser_session(
            "__import_state",
            Arc::clone(&transport),
            Arc::clone(&self.ssrf),
            Arc::clone(&self.scope),
            false,
            true,
            self.screenshot_dir.clone(),
        )
        .await?;

        let set_res = transport
            .send_session(
                session.active_cdp_session_id(),
                "Network.setCookies",
                json!({ "cookies": cookies }),
            )
            .await;
        session.close().await;
        set_res?;
        Ok(cookies.len())
    }

    pub async fn close_session(&self, session_id: &str) {
        let session = self.state.lock().await.sessions.remove(session_id);
        if let Some(s) = session {
            s.close().await;
        }
    }

    pub async fn stats(&self) -> (Option<u32>, bool, usize, bool, bool) {
        let state = self.state.lock().await;
        let pid = state.chrome.as_ref().map(ChromeInstance::pid);
        let running = state.chrome.is_some();
        let persistent = self.chrome_opts.user_data_dir.is_some()
            || state
                .chrome
                .as_ref()
                .is_some_and(ChromeInstance::is_persistent);
        let attached = self.chrome_opts.cdp_url.is_some()
            || state
                .chrome
                .as_ref()
                .is_some_and(ChromeInstance::is_attached);
        let sessions = state.sessions.len();
        (pid, running, sessions, persistent, attached)
    }

    pub async fn shutdown(&self) {
        let (sessions, transport, chrome) = {
            let mut state = self.state.lock().await;
            let t = state.transport.take();
            let s: Vec<BrowserSession> = state.sessions.drain().map(|(_, v)| v).collect();
            (s, t, state.chrome.take())
        };
        for s in sessions {
            s.close().await;
        }
        if let Some(ref c) = chrome {
            if c.is_attached() {
                return;
            }
        }
        if let Some(t) = transport {
            // Request graceful shutdown so Chrome flushes persistent cookies/LocalStorage to disk.
            let _ = t
                .send_with_timeout("Browser.close", json!({}), None, Duration::from_secs(2))
                .await;
        }
        if let Some(mut c) = chrome {
            c.shutdown().await;
        }
    }
}

async fn create_browser_session(
    session_id: &str,
    transport: Arc<CdpTransport>,
    ssrf: Arc<SsrfGuard>,
    scope: Arc<ScopeGate>,
    headed: bool,
    use_persistent_context: bool,
    screenshot_dir: PathBuf,
) -> Result<BrowserSession> {
    let browser_context_id = if use_persistent_context {
        None
    } else {
        let ctx_res = transport
            .send(
                "Target.createBrowserContext",
                json!({ "disposeOnDetach": true }),
            )
            .await?;
        let id = ctx_res
            .get("browserContextId")
            .and_then(Value::as_str)
            .ok_or_else(|| BrowError::Cdp("missing browserContextId".to_string()))?
            .to_string();
        Some(id)
    };

    let dialogs = Arc::new(StdMutex::new(Vec::new()));
    let diagnostics = Arc::new(StdMutex::new(Vec::new()));
    let dialog_policy = Arc::new(StdMutex::new(DialogPolicy::AutoDismiss));

    let slot = create_tab_slot(
        Arc::clone(&transport),
        browser_context_id.as_deref(),
        ssrf,
        scope,
        headed,
        Arc::clone(&dialogs),
        Arc::clone(&diagnostics),
        Arc::clone(&dialog_policy),
    )
    .await?;

    if headed {
        let _ = transport
            .send_session(&slot.cdp_session_id, "Page.bringToFront", json!({}))
            .await;
        // Close the leftover default about:blank startup window so only 1 clean Chrome window shows.
        if let Ok(targets_res) = transport.send("Target.getTargets", json!({})).await {
            if let Some(infos) = targets_res.get("targetInfos").and_then(Value::as_array) {
                for info in infos {
                    let t_type = info.get("type").and_then(Value::as_str).unwrap_or("");
                    let t_url = info.get("url").and_then(Value::as_str).unwrap_or("");
                    let t_id = info.get("targetId").and_then(Value::as_str).unwrap_or("");
                    if t_type == "page"
                        && t_url == "about:blank"
                        && !t_id.is_empty()
                        && t_id != slot.target_id
                    {
                        let _ = transport
                            .send("Target.closeTarget", json!({ "targetId": t_id }))
                            .await;
                    }
                }
            }
        }
    }

    Ok(BrowserSession {
        session_id: session_id.to_string(),
        browser_context_id,
        tabs: vec![slot],
        active_tab_idx: 0,
        transport,
        headed,
        last_used: Instant::now(),
        dialogs,
        diagnostics,
        dialog_policy,
        screenshot_dir,
        last_screenshot: None,
    })
}

#[allow(clippy::too_many_arguments)]
async fn create_tab_slot(
    transport: Arc<CdpTransport>,
    browser_context_id: Option<&str>,
    ssrf: Arc<SsrfGuard>,
    scope: Arc<ScopeGate>,
    headed: bool,
    dialogs: Arc<StdMutex<Vec<String>>>,
    diagnostics: Arc<StdMutex<Vec<DiagnosticEntry>>>,
    dialog_policy: Arc<StdMutex<DialogPolicy>>,
) -> Result<TabSlot> {
    let mut create_params = json!({ "url": "about:blank" });
    if let Some(ctx_id) = browser_context_id {
        create_params["browserContextId"] = Value::String(ctx_id.to_string());
    }
    let target_res = transport.send("Target.createTarget", create_params).await?;
    let target_id = target_res
        .get("targetId")
        .and_then(Value::as_str)
        .ok_or_else(|| BrowError::Cdp("missing targetId".to_string()))?
        .to_string();

    let attach_res = transport
        .send(
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
        )
        .await?;
    let cdp_session_id = attach_res
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or_else(|| BrowError::Cdp("missing flattened sessionId".to_string()))?
        .to_string();

    transport
        .send_session(&cdp_session_id, "Page.enable", json!({}))
        .await?;
    transport
        .send_session(&cdp_session_id, "Network.enable", json!({}))
        .await?;
    let _ = transport
        .send_session(&cdp_session_id, "Runtime.enable", json!({}))
        .await;
    let _ = transport
        .send_session(&cdp_session_id, "Log.enable", json!({}))
        .await;

    if !headed {
        let _ = transport
            .send_session(
                &cdp_session_id,
                "Network.setBlockedURLs",
                json!({ "urls": BLOCKED_RESOURCE_URLS }),
            )
            .await;
    }

    let mut rx: broadcast::Receiver<CdpEvent> = transport.subscribe();
    let guard_transport = Arc::clone(&transport);
    let guard_sid = cdp_session_id.clone();

    let guard_task = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(evt) if evt.session_id.as_deref() == Some(guard_sid.as_str()) => {
                    match evt.method.as_str() {
                        "Fetch.requestPaused" => {
                            let req_id = match evt.params.get("requestId").and_then(Value::as_str) {
                                Some(id) => id.to_string(),
                                None => continue,
                            };
                            let req_url = evt
                                .params
                                .pointer("/request/url")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();

                            let t = Arc::clone(&guard_transport);
                            let sid = guard_sid.clone();
                            let ssrf_c = Arc::clone(&ssrf);
                            let scope_c = Arc::clone(&scope);

                            tokio::spawn(async move {
                                let allowed = if req_url.starts_with("about:") {
                                    true
                                } else {
                                    match ssrf_c.validate_url_with_dns(&req_url).await {
                                        Ok(parsed) => scope_c.check_url(&parsed).is_ok(),
                                        Err(_) => false,
                                    }
                                };

                                if allowed {
                                    let _ = t
                                        .send_session(
                                            &sid,
                                            "Fetch.continueRequest",
                                            json!({ "requestId": req_id }),
                                        )
                                        .await;
                                } else {
                                    debug!(url = %req_url, "CDP Fetch interceptor blocked disallowed URL");
                                    let _ = t
                                        .send_session(
                                            &sid,
                                            "Fetch.failRequest",
                                            json!({
                                                "requestId": req_id,
                                                "errorReason": "BlockedByClient"
                                            }),
                                        )
                                        .await;
                                }
                            });
                        }
                        "Page.javascriptDialogOpening" => {
                            let dtype = evt
                                .params
                                .get("type")
                                .and_then(Value::as_str)
                                .unwrap_or("alert");
                            let msg = evt
                                .params
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let clean_msg = SecretRedactor::redact_text(msg);
                            push_bounded(
                                &dialogs,
                                format!("[dialog:{dtype}] {clean_msg}"),
                                MAX_DIALOGS,
                            );

                            let (accept, prompt_text) = match dialog_policy.lock() {
                                Ok(mut policy) => match *policy {
                                    DialogPolicy::AcceptOnce(ref txt) => {
                                        let out = (true, txt.clone());
                                        *policy = DialogPolicy::AutoDismiss;
                                        out
                                    }
                                    DialogPolicy::DismissOnce => {
                                        *policy = DialogPolicy::AutoDismiss;
                                        (false, None)
                                    }
                                    DialogPolicy::AutoDismiss => (false, None),
                                },
                                Err(_) => (false, None),
                            };

                            let t = Arc::clone(&guard_transport);
                            let sid = guard_sid.clone();
                            tokio::spawn(async move {
                                let mut params = json!({ "accept": accept });
                                if let Some(pt) = prompt_text {
                                    params["promptText"] = Value::String(pt);
                                }
                                let _ = t
                                    .send_session(&sid, "Page.handleJavaScriptDialog", params)
                                    .await;
                            });
                        }
                        "Runtime.consoleAPICalled" => {
                            let level =
                                evt.params.get("type").and_then(Value::as_str).unwrap_or("");
                            if level == "error" || level == "warning" {
                                let text = evt
                                    .params
                                    .get("args")
                                    .and_then(Value::as_array)
                                    .map(|args| {
                                        args.iter()
                                            .filter_map(|a| {
                                                a.get("value")
                                                    .and_then(Value::as_str)
                                                    .map(str::to_string)
                                                    .or_else(|| {
                                                        a.get("description")
                                                            .and_then(Value::as_str)
                                                            .map(str::to_string)
                                                    })
                                            })
                                            .collect::<Vec<_>>()
                                            .join(" ")
                                    })
                                    .unwrap_or_default();
                                if !text.is_empty() {
                                    push_bounded(
                                        &diagnostics,
                                        DiagnosticEntry {
                                            kind: "console".to_string(),
                                            level: level.to_string(),
                                            text: truncate_chars(
                                                &SecretRedactor::redact_text(&text),
                                                240,
                                            ),
                                        },
                                        MAX_DIAGNOSTICS,
                                    );
                                }
                            }
                        }
                        "Log.entryAdded" => {
                            let level = evt
                                .params
                                .pointer("/entry/level")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            if level == "error" {
                                let text = evt
                                    .params
                                    .pointer("/entry/text")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                if !text.is_empty() {
                                    push_bounded(
                                        &diagnostics,
                                        DiagnosticEntry {
                                            kind: "log".to_string(),
                                            level: level.to_string(),
                                            text: truncate_chars(
                                                &SecretRedactor::redact_text(text),
                                                240,
                                            ),
                                        },
                                        MAX_DIAGNOSTICS,
                                    );
                                }
                            }
                        }
                        "Network.responseReceived" => {
                            let status = evt
                                .params
                                .pointer("/response/status")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                            if status >= 400 {
                                let url = evt
                                    .params
                                    .pointer("/response/url")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                push_bounded(
                                    &diagnostics,
                                    DiagnosticEntry {
                                        kind: "network".to_string(),
                                        level: "error".to_string(),
                                        text: format!(
                                            "HTTP {status} {}",
                                            truncate_chars(&SecretRedactor::redact_url(url), 200)
                                        ),
                                    },
                                    MAX_DIAGNOSTICS,
                                );
                            }
                        }
                        _ => {}
                    }
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    transport
        .send_session(
            &cdp_session_id,
            "Fetch.enable",
            json!({
                "patterns": [
                    { "urlPattern": "http://*", "requestStage": "Request" },
                    { "urlPattern": "https://*", "requestStage": "Request" },
                    { "urlPattern": "file://*", "requestStage": "Request" },
                    { "urlPattern": "ftp://*", "requestStage": "Request" }
                ]
            }),
        )
        .await?;

    Ok(TabSlot {
        target_id,
        cdp_session_id,
        guard_task,
    })
}

fn push_bounded<T>(buf: &StdMutex<Vec<T>>, item: T, max: usize) {
    if let Ok(mut g) = buf.lock() {
        if g.len() >= max {
            g.remove(0);
        }
        g.push(item);
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}
