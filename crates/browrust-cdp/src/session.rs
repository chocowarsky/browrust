use crate::dom_extract::DOM_EXTRACT_JS;
use crate::launcher::ChromeInstance;
use crate::transport::{CdpEvent, CdpTransport};
use browrust_core::{
    extract::html::InteractiveElement, security::sanitize::ContentSanitizer, ActionStep, BrowError,
    BrowseMode, DeltaEngine, DomainTier, DomainTierLedger, PageResult, Result, ScopeGate,
    SecretRedactor, SsrfGuard,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, Mutex};
use tracing::{debug, info, warn};

const BLOCKED_RESOURCE_URLS: &[&str] = &[
    "*.woff", "*.woff2", "*.ttf", "*.otf", "*.eot", "*.mp4", "*.webm", "*.mp3", "*.wav", "*.png",
    "*.jpg", "*.jpeg", "*.gif", "*.webp", "*.ico", "*.svg",
];

#[derive(Debug, Deserialize)]
struct DomExtractPayload {
    url: String,
    title: String,
    canonical_url: Option<String>,
    markdown: String,
    interactive: Vec<InteractiveElement>,
    active_modal: Option<String>,
    structured_json: Option<Value>,
}

/// An isolated Chrome tab inside its own `BrowserContext` (separate cookies/storage/cache).
pub struct BrowserSession {
    pub session_id: String,
    pub browser_context_id: String,
    pub target_id: String,
    pub cdp_session_id: String,
    pub transport: Arc<CdpTransport>,
    pub headed: bool,
    pub last_used: Instant,
    _guard_task: tokio::task::JoinHandle<()>,
}

impl BrowserSession {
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
        let parsed = ssrf.validate_url(url)?;
        scope.check_url(&parsed)?;

        self.last_used = Instant::now();

        let nav_res = self
            .transport
            .send_session(
                &self.cdp_session_id,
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

        let page = self
            .extract_snapshot(url, delta, sanitizer, mode, use_delta, start)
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
                    &self.cdp_session_id,
                    "Runtime.evaluate",
                    json!({
                        "expression": "JSON.stringify({ready: document.readyState, len: (document.body ? document.body.innerText.length : 0), hasRoot: !!document.querySelector('#root,#app,#__next')})",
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
                            // Require at least 2 consecutive stable polls (or immediate if meaningful content exists).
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
    pub async fn extract_snapshot(
        &self,
        requested_url: &str,
        delta: &DeltaEngine,
        sanitizer: &ContentSanitizer,
        mode: BrowseMode,
        use_delta: bool,
        start: Instant,
    ) -> Result<PageResult> {
        let eval = self
            .transport
            .send_session(
                &self.cdp_session_id,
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

        let payload: DomExtractPayload = serde_json::from_value(value)
            .map_err(|e| BrowError::Parse(format!("failed to decode DOM extract payload: {e}")))?;

        let formatted = format_dom_payload(&payload, mode);
        let sanitized = sanitizer.sanitize(&formatted);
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
            error: None,
        })
    }

    pub async fn close(&self) {
        self._guard_task.abort();
        let _ = self
            .transport
            .send("Target.closeTarget", json!({ "targetId": self.target_id }))
            .await;
        let _ = self
            .transport
            .send(
                "Target.disposeBrowserContext",
                json!({ "browserContextId": self.browser_context_id }),
            )
            .await;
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
                        || el.role == "button"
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
        BrowseMode::Semantic => {
            let mut out = String::new();
            if !payload.title.is_empty() {
                out.push_str("# ");
                out.push_str(&payload.title);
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

/// Manages a lazily-launched shared `ChromeInstance` and isolated per-session `BrowserContext`s.
pub struct BrowserManager {
    ssrf: Arc<SsrfGuard>,
    scope: Arc<ScopeGate>,
    headed: bool,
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
        Self {
            ssrf,
            scope,
            headed,
            state: Mutex::new(BrowserManagerState {
                chrome: None,
                transport: None,
                sessions: HashMap::new(),
            }),
        }
    }

    async fn ensure_chrome(
        state: &mut BrowserManagerState,
        headed: bool,
    ) -> Result<Arc<CdpTransport>> {
        if let Some(ref transport) = state.transport {
            return Ok(Arc::clone(transport));
        }
        let chrome = ChromeInstance::launch_with_options(headed).await?;
        let transport = CdpTransport::connect(chrome.ws_url()).await?;
        info!(
            chrome_pid = chrome.pid(),
            headed, "shared Chrome CDP transport connected"
        );
        state.chrome = Some(chrome);
        state.transport = Some(Arc::clone(&transport));
        Ok(transport)
    }

    /// Takes ownership of the isolated `BrowserSession` for `session_id`,
    /// lazily launching the shared Chrome daemon and creating a fresh `BrowserContext` on first use.
    /// Call `release_session` when the operation finishes.
    pub async fn acquire_session(&self, session_id: &str) -> Result<BrowserSession> {
        let mut state = self.state.lock().await;
        if let Some(existing) = state.sessions.remove(session_id) {
            return Ok(existing);
        }
        let transport = Self::ensure_chrome(&mut state, self.headed).await?;
        create_isolated_session(
            session_id,
            transport,
            Arc::clone(&self.ssrf),
            Arc::clone(&self.scope),
            self.headed,
        )
        .await
    }

    /// Returns a session to the warm pool, evicting the oldest idle `BrowserContext`
    /// once `MAX_ACTIVE_SESSIONS` is reached so abandoned tabs never bloat memory.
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
            debug!(session_id = %old.session_id, "evicting oldest idle BrowserContext");
            old.close().await;
        }
    }

    pub async fn close_session(&self, session_id: &str) {
        let session = self.state.lock().await.sessions.remove(session_id);
        if let Some(s) = session {
            s.close().await;
        }
    }

    pub async fn stats(&self) -> (Option<u32>, bool, usize) {
        let state = self.state.lock().await;
        let pid = state.chrome.as_ref().map(ChromeInstance::pid);
        let running = state.chrome.is_some();
        let sessions = state.sessions.len();
        (pid, running, sessions)
    }

    pub async fn shutdown(&self) {
        let (sessions, chrome) = {
            let mut state = self.state.lock().await;
            state.transport = None;
            let s: Vec<BrowserSession> = state.sessions.drain().map(|(_, v)| v).collect();
            (s, state.chrome.take())
        };
        for s in sessions {
            s.close().await;
        }
        if let Some(mut c) = chrome {
            c.shutdown().await;
        }
    }
}

async fn create_isolated_session(
    session_id: &str,
    transport: Arc<CdpTransport>,
    ssrf: Arc<SsrfGuard>,
    scope: Arc<ScopeGate>,
    headed: bool,
) -> Result<BrowserSession> {
    let ctx_res = transport
        .send(
            "Target.createBrowserContext",
            json!({ "disposeOnDetach": true }),
        )
        .await?;
    let browser_context_id = ctx_res
        .get("browserContextId")
        .and_then(Value::as_str)
        .ok_or_else(|| BrowError::Cdp("missing browserContextId".to_string()))?
        .to_string();

    let target_res = transport
        .send(
            "Target.createTarget",
            json!({
                "url": "about:blank",
                "browserContextId": browser_context_id
            }),
        )
        .await?;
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

    // Enable core domains.
    transport
        .send_session(&cdp_session_id, "Page.enable", json!({}))
        .await?;
    transport
        .send_session(&cdp_session_id, "Network.enable", json!({}))
        .await?;

    // Block heavy non-semantic resources in headless mode; keep full visuals in headed mode.
    if headed {
        let _ = transport
            .send_session(&cdp_session_id, "Page.bringToFront", json!({}))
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
                        && t_id != target_id
                    {
                        let _ = transport
                            .send("Target.closeTarget", json!({ "targetId": t_id }))
                            .await;
                    }
                }
            }
        }
    } else {
        let _ = transport
            .send_session(
                &cdp_session_id,
                "Network.setBlockedURLs",
                json!({ "urls": BLOCKED_RESOURCE_URLS }),
            )
            .await;
    }

    // Install CDP-level Fetch interceptor to block SSRF redirects, IMDS, and out-of-scope fetches.
    let mut rx: broadcast::Receiver<CdpEvent> = transport.subscribe();
    let guard_transport = Arc::clone(&transport);
    let guard_sid = cdp_session_id.clone();
    let guard_task = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(evt) if evt.method == "Fetch.requestPaused" => {
                    if evt.session_id.as_deref() != Some(guard_sid.as_str()) {
                        continue;
                    }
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
                            match ssrf_c.validate_url(&req_url) {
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
                    { "urlPattern": "https://*", "requestStage": "Request" }
                ]
            }),
        )
        .await?;

    Ok(BrowserSession {
        session_id: session_id.to_string(),
        browser_context_id,
        target_id,
        cdp_session_id,
        transport,
        headed,
        last_used: Instant::now(),
        _guard_task: guard_task,
    })
}
