use crate::auth::{
    default_state_dir, endpoint_file_path, generate_token, verify_token_ct, write_endpoint,
    DaemonEndpoint,
};
use browrust_cdp::{BrowserManager, ChromeLaunchOptions};
use browrust_core::{
    BrowError, BrowseMode, BrowseRequest, BrowseResponse, ContentSanitizer, DaemonCommand,
    DaemonReply, DaemonStats, DeltaEngine, DomainTier, DomainTierLedger, InteractRequest,
    InteractResponse, PageResult, ProfileManager, Result, ScopeGate, SecretRedactor, SsrfGuard,
    SsrfPolicy,
};
use browrust_http::{FetchOutcome, HttpEngine, HttpEngineConfig};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tracing::{debug, info, warn};

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub profile: String,
    pub state_dir: PathBuf,
    pub allow_loopback: bool,
    pub allow_private: bool,
    pub safe_mode: bool,
    pub headed: bool,
    pub persist: bool,
    pub cdp_url: Option<String>,
    pub allow_hosts: Vec<String>,
    pub deny_hosts: Vec<String>,
    pub idle_timeout: Duration,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            profile: "default".to_string(),
            state_dir: default_state_dir(),
            allow_loopback: false,
            allow_private: false,
            safe_mode: false,
            headed: false,
            persist: false,
            cdp_url: None,
            allow_hosts: Vec::new(),
            deny_hosts: Vec::new(),
            idle_timeout: Duration::from_secs(600),
        }
    }
}

struct DaemonState {
    profile: String,
    token: String,
    allow_loopback: bool,
    safe_mode: bool,
    ssrf: Arc<SsrfGuard>,
    scope: Arc<ScopeGate>,
    http: Arc<HttpEngine>,
    browser: Arc<BrowserManager>,
    ledger: Arc<DomainTierLedger>,
    delta: Arc<DeltaEngine>,
    sanitizer: Arc<ContentSanitizer>,
    browse_count: AtomicU64,
    interact_count: AtomicU64,
    started_at: Instant,
    last_activity_ms: AtomicU64,
    shutdown: Arc<Notify>,
}

impl DaemonState {
    fn touch(&self) {
        self.last_activity_ms.store(
            self.started_at.elapsed().as_millis() as u64,
            Ordering::Relaxed,
        );
    }

    async fn handle_browse(&self, req: BrowseRequest) -> BrowseResponse {
        self.browse_count.fetch_add(1, Ordering::Relaxed);
        self.touch();
        let start = Instant::now();

        let mut pages: Vec<PageResult> = Vec::with_capacity(req.urls.len());
        let mut to_browser: Vec<(usize, String, Option<PageResult>)> = Vec::new();
        let mut http_urls: Vec<(usize, String)> = Vec::new();

        for (idx, raw_url) in req.urls.iter().enumerate() {
            let parsed = match self.ssrf.validate_url(raw_url) {
                Ok(u) => u,
                Err(e) => {
                    pages.push(make_err_page(raw_url, e));
                    continue;
                }
            };
            if let Err(e) = self.scope.check_url(&parsed) {
                pages.push(make_err_page(raw_url, e));
                continue;
            }

            let known_browser = parsed
                .host_str()
                .and_then(|h| self.ledger.get(h))
                .is_some_and(|t| t == DomainTier::Tier2Browser);

            // Placeholder slot to preserve request URL order.
            pages.push(make_err_page(raw_url, BrowError::Daemon("pending".into())));

            if req.force_browser
                || matches!(req.mode, BrowseMode::Screenshot | BrowseMode::Diagnostics)
                || (known_browser && !req.cache)
            {
                to_browser.push((idx, raw_url.clone(), None));
            } else {
                http_urls.push((idx, raw_url.clone()));
            }
        }

        // Parallel Tier 0 / Tier 1 HTTP/2 batch.
        if !http_urls.is_empty() {
            let url_list: Vec<String> = http_urls.iter().map(|(_, u)| u.clone()).collect();
            let outcomes = self
                .http
                .fetch_batch(
                    &url_list,
                    &req.session_id,
                    req.mode,
                    req.cache,
                    req.delta,
                    req.include_raw_headers,
                )
                .await;

            for ((idx, _), outcome) in http_urls.into_iter().zip(outcomes) {
                match outcome {
                    FetchOutcome::Complete(p) => pages[idx] = p,
                    FetchOutcome::Escalate {
                        requested_url,
                        reason,
                        fallback,
                    } => {
                        debug!(url = %requested_url, reason = %reason, "escalating Tier 0 -> Tier 2");
                        to_browser.push((idx, requested_url, Some(fallback)));
                    }
                }
            }
        }

        // Tier 2 shared warm Chrome daemon for escalated or forced URLs.
        for (idx, url, fallback) in to_browser {
            let sid = req.session_id.clone();
            let mode = req.mode;
            let use_delta = req.delta;
            let ssrf = Arc::clone(&self.ssrf);
            let scope = Arc::clone(&self.scope);
            let delta = Arc::clone(&self.delta);
            let sanitizer = Arc::clone(&self.sanitizer);
            let ledger = Arc::clone(&self.ledger);

            let res = match self.browser.acquire_session(&sid).await {
                Ok(mut session) => {
                    let mut out = session
                        .navigate_and_extract(
                            &url, &ssrf, &scope, &delta, &sanitizer, &ledger, mode, use_delta,
                        )
                        .await;
                    if let Ok(ref mut page) = out {
                        if req.include_diagnostics && page.diagnostics.is_empty() {
                            page.diagnostics = session.read_diagnostics();
                        }
                    }
                    self.browser
                        .release_session(session, out.as_ref().err())
                        .await;
                    out
                }
                Err(e) => Err(e),
            };

            match res {
                Ok(mut p) => {
                    if let Some(fb) = fallback {
                        p.escalated_reason = fb.escalated_reason;
                    }
                    pages[idx] = p;
                }
                Err(e) => {
                    if let Some(mut fb) = fallback {
                        fb.security_warnings.push(format!(
                            "Tier 2 escalation failed, returning HTTP fallback: {e}"
                        ));
                        pages[idx] = fb;
                    } else {
                        pages[idx] = make_err_page(&url, e);
                    }
                }
            }
        }

        let total_raw_bytes = pages.iter().map(|p| p.raw_bytes).sum();
        let total_output_bytes = pages.iter().map(|p| p.output_bytes).sum();

        BrowseResponse {
            session_id: req.session_id,
            total_duration_ms: start.elapsed().as_millis() as u64,
            total_raw_bytes,
            total_output_bytes,
            pages,
        }
    }

    async fn handle_interact(&self, req: InteractRequest) -> Result<InteractResponse> {
        self.interact_count.fetch_add(1, Ordering::Relaxed);
        self.touch();
        let start = Instant::now();
        let safe_mode = req.safe_mode.unwrap_or(self.safe_mode);

        let ssrf = Arc::clone(&self.ssrf);
        let scope = Arc::clone(&self.scope);
        let delta = Arc::clone(&self.delta);
        let sanitizer = Arc::clone(&self.sanitizer);
        let ledger = Arc::clone(&self.ledger);

        let sid = req.session_id.clone();
        let nav_url = req.url.clone();
        let actions = req.actions;
        let use_delta = req.delta;

        let include_diag = req.include_diagnostics;

        let mut session = self.browser.acquire_session(&sid).await?;
        let nav_res = if let Some(ref url) = nav_url {
            session
                .navigate_and_extract(
                    url,
                    &ssrf,
                    &scope,
                    &delta,
                    &sanitizer,
                    &ledger,
                    BrowseMode::Semantic,
                    false,
                )
                .await
        } else {
            Ok(make_err_page("", BrowError::Daemon("no-op".into())))
        };

        let (logs, page) = match nav_res {
            Ok(_) => {
                let logs = session
                    .execute_actions(&actions, &ssrf, &scope, safe_mode)
                    .await;
                let snap = session
                    .extract_snapshot(
                        nav_url.as_deref().unwrap_or(""),
                        &delta,
                        &sanitizer,
                        BrowseMode::Semantic,
                        use_delta,
                        include_diag,
                        start,
                    )
                    .await;
                self.browser
                    .release_session(session, snap.as_ref().err())
                    .await;
                (logs, snap?)
            }
            Err(e) => {
                self.browser.release_session(session, Some(&e)).await;
                return Err(e);
            }
        };

        let steps_executed = logs.len();
        let steps_succeeded = logs.iter().filter(|l| l.ok).count();

        Ok(InteractResponse {
            session_id: req.session_id,
            steps_executed,
            steps_succeeded,
            action_logs: logs,
            page,
        })
    }

    async fn stats(&self) -> DaemonStats {
        let (chrome_pid, chrome_running, active_sessions, persistent, attached_cdp) =
            self.browser.stats().await;
        DaemonStats {
            daemon_pid: std::process::id(),
            chrome_pid,
            chrome_running,
            active_sessions,
            total_browse_requests: self.browse_count.load(Ordering::Relaxed),
            total_interact_requests: self.interact_count.load(Ordering::Relaxed),
            page_cache_hits: self.http.cache().hits(),
            page_cache_misses: self.http.cache().misses(),
            tier_ledger_entries: self.ledger.len(),
            allow_loopback: self.allow_loopback,
            safe_mode: self.safe_mode,
            uptime_secs: self.started_at.elapsed().as_secs(),
            profile: self.profile.clone(),
            persistent,
            attached_cdp,
        }
    }
}

/// Runs the shared warm `browrust` daemon on `127.0.0.1:0` until shutdown or idle timeout.
pub async fn run_daemon(config: DaemonConfig) -> Result<()> {
    let mut allow_hosts = config.allow_hosts.clone();
    let mut deny_hosts = config.deny_hosts.clone();
    let mut effective_safe_mode = config.safe_mode;

    let user_data_dir = if config.persist && config.cdp_url.is_none() {
        let mgr = ProfileManager::new(config.state_dir.join("profiles"));
        let (meta, chrome_dir) = mgr.get_or_create(&config.profile)?;
        if allow_hosts.is_empty() && !meta.allow_hosts.is_empty() {
            allow_hosts = meta.allow_hosts;
        }
        // Deny-wins union between explicit CLI flags and profile policy.
        for d in meta.deny_hosts {
            if !deny_hosts.contains(&d) {
                deny_hosts.push(d);
            }
        }
        if let Some(p_safe) = meta.safe_mode {
            effective_safe_mode = effective_safe_mode || p_safe;
        }
        Some(chrome_dir)
    } else {
        None
    };

    let ssrf = Arc::new(SsrfGuard::new(
        SsrfPolicy::default()
            .with_loopback(config.allow_loopback)
            .with_private(config.allow_private),
    ));
    let scope = Arc::new(ScopeGate::from_patterns(&allow_hosts, &deny_hosts)?);
    let ledger = Arc::new(DomainTierLedger::new());
    let delta = Arc::new(DeltaEngine::new());
    let sanitizer = Arc::new(ContentSanitizer::new());
    let http = Arc::new(HttpEngine::new(
        Arc::clone(&ssrf),
        Arc::clone(&scope),
        Arc::clone(&ledger),
        Arc::clone(&delta),
        Arc::clone(&sanitizer),
        HttpEngineConfig::default(),
    )?);
    let browser = Arc::new(BrowserManager::new_with_config(
        Arc::clone(&ssrf),
        Arc::clone(&scope),
        ChromeLaunchOptions {
            headed: config.headed,
            user_data_dir,
            cdp_url: config.cdp_url.clone(),
            login_mode: false,
        },
        config.state_dir.join("screenshots"),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let token = generate_token();

    let ep_path = endpoint_file_path(&config.state_dir, &config.profile);
    let endpoint = DaemonEndpoint {
        port,
        token: token.clone(),
        pid: std::process::id(),
        allow_loopback: config.allow_loopback,
        safe_mode: effective_safe_mode,
        headed: config.headed,
        persist: config.persist,
        cdp_url: config.cdp_url.clone(),
    };
    write_endpoint(&ep_path, &endpoint)?;

    let state = Arc::new(DaemonState {
        profile: config.profile.clone(),
        token,
        allow_loopback: config.allow_loopback,
        safe_mode: effective_safe_mode,
        ssrf,
        scope,
        http,
        browser,
        ledger,
        delta,
        sanitizer,
        browse_count: AtomicU64::new(0),
        interact_count: AtomicU64::new(0),
        started_at: Instant::now(),
        last_activity_ms: AtomicU64::new(0),
        shutdown: Arc::new(Notify::new()),
    });

    info!(
        pid = std::process::id(),
        port,
        profile = %config.profile,
        persist = config.persist,
        attached_cdp = config.cdp_url.is_some(),
        allow_loopback = config.allow_loopback,
        safe_mode = effective_safe_mode,
        "browrust daemon listening on loopback"
    );

    let idle_limit = config.idle_timeout;
    let idle_state = Arc::clone(&state);
    let idle_task = tokio::spawn(async move {
        let check_interval = Duration::from_secs(30);
        loop {
            tokio::time::sleep(check_interval).await;
            let last = idle_state.last_activity_ms.load(Ordering::Relaxed);
            let now = idle_state.started_at.elapsed().as_millis() as u64;
            if Duration::from_millis(now.saturating_sub(last)) >= idle_limit {
                info!("browrust daemon idle timeout reached; shutting down");
                idle_state.shutdown.notify_waiters();
                break;
            }
        }
    });

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            if let Err(e) = handle_connection(stream, st).await {
                                debug!("daemon client disconnected: {e}");
                            }
                        });
                    }
                    Err(e) => warn!("daemon accept error: {e}"),
                }
            }
            () = state.shutdown.notified() => {
                info!("browrust daemon shutdown signal received");
                break;
            }
        }
    }

    idle_task.abort();
    state.browser.shutdown().await;
    let _ = tokio::fs::remove_file(&ep_path).await;
    Ok(())
}

async fn handle_connection(stream: TcpStream, state: Arc<DaemonState>) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let mut authenticated = false;

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let cmd: DaemonCommand = match serde_json::from_str(line.trim()) {
            Ok(c) => c,
            Err(e) => {
                send_reply(
                    &mut write_half,
                    &DaemonReply::Error {
                        message: format!("invalid command JSON: {e}"),
                    },
                )
                .await?;
                continue;
            }
        };

        if !authenticated {
            match cmd {
                DaemonCommand::Auth { token } => {
                    if verify_token_ct(&state.token, &token) {
                        authenticated = true;
                        send_reply(
                            &mut write_half,
                            &DaemonReply::Ok {
                                message: "authenticated".to_string(),
                            },
                        )
                        .await?;
                    } else {
                        send_reply(
                            &mut write_half,
                            &DaemonReply::Error {
                                message: "authentication failed".to_string(),
                            },
                        )
                        .await?;
                        return Err(BrowError::Auth("invalid daemon bearer token".to_string()));
                    }
                }
                _ => {
                    send_reply(
                        &mut write_half,
                        &DaemonReply::Error {
                            message: "authentication required as first message".to_string(),
                        },
                    )
                    .await?;
                    return Err(BrowError::Auth(
                        "unauthenticated daemon command".to_string(),
                    ));
                }
            }
            continue;
        }

        let reply = match cmd {
            DaemonCommand::Auth { .. } => DaemonReply::Ok {
                message: "already authenticated".to_string(),
            },
            DaemonCommand::Ping => DaemonReply::Ok {
                message: "pong".to_string(),
            },
            DaemonCommand::Stats => DaemonReply::Stats {
                stats: state.stats().await,
            },
            DaemonCommand::Browse { request } => DaemonReply::Browse {
                response: state.handle_browse(request).await,
            },
            DaemonCommand::Interact { request } => match state.handle_interact(request).await {
                Ok(response) => DaemonReply::Interact {
                    response: Box::new(response),
                },
                Err(e) => DaemonReply::Error {
                    message: e.to_string(),
                },
            },
            DaemonCommand::CloseSession { session_id } => {
                state.browser.close_session(&session_id).await;
                state.delta.clear_session(&session_id);
                DaemonReply::Ok {
                    message: format!("closed session '{session_id}'"),
                }
            }
            DaemonCommand::Shutdown => {
                let _ = send_reply(
                    &mut write_half,
                    &DaemonReply::Ok {
                        message: "shutting down".to_string(),
                    },
                )
                .await;
                state.shutdown.notify_waiters();
                return Ok(());
            }
        };

        send_reply(&mut write_half, &reply).await?;
    }

    Ok(())
}

async fn send_reply(
    write_half: &mut tokio::net::tcp::OwnedWriteHalf,
    reply: &DaemonReply,
) -> Result<()> {
    let mut encoded = serde_json::to_string(reply)
        .map_err(|e| BrowError::Daemon(format!("failed to encode reply: {e}")))?;
    encoded.push('\n');
    write_half.write_all(encoded.as_bytes()).await?;
    write_half.flush().await?;
    Ok(())
}

fn make_err_page(url: &str, err: BrowError) -> PageResult {
    PageResult {
        requested_url: url.to_string(),
        final_url: SecretRedactor::redact_url(url),
        status: 0,
        tier_used: DomainTier::Tier0Http,
        escalated_reason: None,
        cache_hit: false,
        title: String::new(),
        canonical_url: None,
        content: String::new(),
        content_is_delta: false,
        delta_saved_pct: None,
        raw_bytes: 0,
        output_bytes: 0,
        duration_ms: 0,
        interactive: Vec::new(),
        structured_json: None,
        headers: None,
        active_modal: None,
        security_warnings: Vec::new(),
        tabs: Vec::new(),
        dialogs: Vec::new(),
        diagnostics: Vec::new(),
        auth_notice: None,
        screenshot_path: None,
        screenshot_base64: None,
        error: Some(err.to_string()),
    }
}
