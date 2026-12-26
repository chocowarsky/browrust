use crate::resolver::SafeDnsResolver;
use browrust_core::{
    extract::html::extract_html, security::sanitize::ContentSanitizer, BrowError, BrowseMode,
    CachedPage, DeltaEngine, DomainTier, DomainTierLedger, EscalationDecision, EscalationDetector,
    PageCache, PageResult, Result, ScopeGate, SecretRedactor, SsrfGuard,
};
use reqwest::{header, redirect::Policy, Client};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const MAX_REDIRECTS: usize = 8;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB safety cap per page.

#[derive(Debug, Clone)]
pub struct HttpEngineConfig {
    pub timeout: Duration,
    pub max_batch_concurrency: usize,
    pub cache_capacity: usize,
    pub cache_ttl: Duration,
    pub user_agent: String,
}

impl Default for HttpEngineConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(15),
            max_batch_concurrency: 16,
            cache_capacity: 256,
            cache_ttl: Duration::from_secs(120),
            user_agent: "browrust/0.2 (+https://github.com/chocowarsky/browrust)".to_string(),
        }
    }
}

/// Outcome of a Tier 0/1 HTTP fetch.
#[derive(Debug, Clone)]
pub enum FetchOutcome {
    Complete(PageResult),
    Escalate {
        requested_url: String,
        reason: String,
        fallback: PageResult,
    },
}

/// Connection-pooled HTTP/2 fetcher with IP-pinned SSRF defense, redirect validation,
/// conditional ETag caching, and adaptive Tier 0/1 -> Tier 2 escalation detection.
pub struct HttpEngine {
    client: Client,
    ssrf: Arc<SsrfGuard>,
    scope: Arc<ScopeGate>,
    cache: Arc<PageCache>,
    ledger: Arc<DomainTierLedger>,
    delta: Arc<DeltaEngine>,
    sanitizer: Arc<ContentSanitizer>,
    batch_sem: Arc<Semaphore>,
}

impl HttpEngine {
    pub fn new(
        ssrf: Arc<SsrfGuard>,
        scope: Arc<ScopeGate>,
        ledger: Arc<DomainTierLedger>,
        delta: Arc<DeltaEngine>,
        sanitizer: Arc<ContentSanitizer>,
        config: HttpEngineConfig,
    ) -> Result<Self> {
        let resolver = SafeDnsResolver::new(Arc::clone(&ssrf), Arc::clone(&scope));
        let redirect_ssrf = Arc::clone(&ssrf);
        let redirect_scope = Arc::clone(&scope);

        let redirect_policy = Policy::custom(move |attempt| {
            if attempt.previous().len() >= MAX_REDIRECTS {
                return attempt.error("too many redirects (max 8)");
            }
            let next_url = attempt.url();
            if let Err(err) = redirect_ssrf.validate_parsed_url(next_url) {
                return attempt.error(err.to_string());
            }
            if let Err(err) = redirect_scope.check_url(next_url) {
                return attempt.error(err.to_string());
            }
            attempt.follow()
        });

        let client = Client::builder()
            .user_agent(&config.user_agent)
            .timeout(config.timeout)
            .connect_timeout(Duration::from_secs(8))
            .pool_max_idle_per_host(8)
            .gzip(true)
            .brotli(true)
            .deflate(true)
            .redirect(redirect_policy)
            .dns_resolver(Arc::new(resolver))
            .build()
            .map_err(|e| BrowError::Http(format!("failed to build HTTP client: {e}")))?;

        let concurrency = config.max_batch_concurrency.clamp(1, 32);

        Ok(Self {
            client,
            ssrf,
            scope,
            cache: Arc::new(PageCache::new(config.cache_capacity, config.cache_ttl)),
            ledger,
            delta,
            sanitizer,
            batch_sem: Arc::new(Semaphore::new(concurrency)),
        })
    }

    #[must_use]
    pub fn cache(&self) -> &Arc<PageCache> {
        &self.cache
    }

    /// Fetches a single URL via Tier 0/1 HTTP/2, returning `Escalate` when JS/WAF/SPA is detected.
    pub async fn fetch_one(
        &self,
        raw_url: &str,
        session_id: &str,
        mode: BrowseMode,
        use_cache: bool,
        use_delta: bool,
        include_raw_headers: bool,
    ) -> FetchOutcome {
        let start = Instant::now();

        let parsed = match self.ssrf.validate_url(raw_url) {
            Ok(u) => u,
            Err(e) => return FetchOutcome::Complete(error_result(raw_url, e, start)),
        };

        if let Err(e) = self.scope.check_url(&parsed) {
            return FetchOutcome::Complete(error_result(raw_url, e, start));
        }

        let canonical_req = parsed.as_str().to_string();

        // Check fresh LRU cache first.
        if use_cache {
            if let Some(cached) = self.cache.get_fresh(&canonical_req) {
                let page = self.build_page_result(
                    raw_url,
                    &cached.final_url,
                    cached.status,
                    &cached.body,
                    cached.raw_bytes,
                    None,
                    true,
                    session_id,
                    mode,
                    use_delta,
                    start.elapsed().as_millis() as u64,
                );
                return page;
            }
        }

        let mut req = self.client.get(parsed.clone()).header(
            header::ACCEPT,
            "text/html,application/xhtml+xml,application/json;q=0.9,text/plain;q=0.8,*/*;q=0.5",
        );

        let stale_entry = if use_cache {
            self.cache.get(&canonical_req)
        } else {
            None
        };
        if let Some(ref stale) = stale_entry {
            if let Some(ref etag) = stale.etag {
                req = req.header(header::IF_NONE_MATCH, etag);
            }
            if let Some(ref lm) = stale.last_modified {
                req = req.header(header::IF_MODIFIED_SINCE, lm);
            }
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let err = BrowError::Http(e.to_string());
                return FetchOutcome::Complete(error_result(raw_url, err, start));
            }
        };

        let status = resp.status().as_u16();
        let final_url = resp.url().as_str().to_string();

        // Conditional 304 Not Modified fast-path.
        if status == 304 {
            if let Some(cached) = self.cache.refresh_timestamp(&canonical_req) {
                return self.build_page_result(
                    raw_url,
                    &cached.final_url,
                    cached.status,
                    &cached.body,
                    cached.raw_bytes,
                    None,
                    true,
                    session_id,
                    mode,
                    use_delta,
                    start.elapsed().as_millis() as u64,
                );
            }
        }

        let headers_map = if include_raw_headers {
            let raw: BTreeMap<String, String> = resp
                .headers()
                .iter()
                .map(|(k, v)| {
                    (
                        k.as_str().to_string(),
                        v.to_str().unwrap_or("<binary>").to_string(),
                    )
                })
                .collect();
            Some(SecretRedactor::redact_headers(&raw))
        } else {
            None
        };

        let etag = resp
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let last_modified = resp
            .headers()
            .get(header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("text/html")
            .to_string();

        let bytes = match resp.bytes().await {
            Ok(b) => {
                if b.len() > MAX_BODY_BYTES {
                    b.slice(..MAX_BODY_BYTES)
                } else {
                    b
                }
            }
            Err(e) => {
                return FetchOutcome::Complete(error_result(
                    raw_url,
                    BrowError::Http(format!("body read error: {e}")),
                    start,
                ));
            }
        };

        let raw_bytes = bytes.len();
        let body = String::from_utf8_lossy(&bytes).into_owned();

        // Handle JSON / plain-text endpoints directly without HTML parsing.
        if !content_type.to_ascii_lowercase().contains("html") {
            let sanitized = self.sanitizer.sanitize(&SecretRedactor::redact_text(&body));
            let delta =
                self.delta
                    .compute_and_update(session_id, &final_url, &sanitized.text, use_delta);
            let wrapped = self.sanitizer.wrap_untrusted(&delta.text);
            let result = PageResult {
                requested_url: raw_url.to_string(),
                final_url: SecretRedactor::redact_url(&final_url),
                status,
                tier_used: DomainTier::Tier0Http,
                escalated_reason: None,
                cache_hit: false,
                title: String::new(),
                canonical_url: None,
                output_bytes: wrapped.len(),
                content: wrapped,
                content_is_delta: delta.is_delta,
                delta_saved_pct: delta.saved_pct,
                raw_bytes,
                duration_ms: start.elapsed().as_millis() as u64,
                interactive: Vec::new(),
                structured_json: if content_type.contains("json") {
                    serde_json::from_str(&body).ok()
                } else {
                    None
                },
                headers: headers_map,
                active_modal: None,
                security_warnings: sanitized.warnings,
                tabs: Vec::new(),
                dialogs: Vec::new(),
                diagnostics: Vec::new(),
                auth_notice: None,
                screenshot_path: None,
                screenshot_base64: None,
                error: None,
            };
            return FetchOutcome::Complete(result);
        }

        if use_cache && (200..300).contains(&status) {
            self.cache.insert(
                canonical_req,
                CachedPage {
                    final_url: final_url.clone(),
                    status,
                    content_type,
                    body: body.clone(),
                    raw_bytes,
                    etag,
                    last_modified,
                    fetched_at: Instant::now(),
                },
            );
        }

        self.build_page_result(
            raw_url,
            &final_url,
            status,
            &body,
            raw_bytes,
            headers_map,
            false,
            session_id,
            mode,
            use_delta,
            start.elapsed().as_millis() as u64,
        )
    }

    /// Bounded-parallel batch fetch across multiple URLs.
    pub async fn fetch_batch(
        self: &Arc<Self>,
        urls: &[String],
        session_id: &str,
        mode: BrowseMode,
        use_cache: bool,
        use_delta: bool,
        include_raw_headers: bool,
    ) -> Vec<FetchOutcome> {
        let mut handles = Vec::with_capacity(urls.len());
        for url in urls {
            let engine = Arc::clone(self);
            let u = url.clone();
            let sid = session_id.to_string();
            let sem = Arc::clone(&self.batch_sem);
            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire().await.ok();
                engine
                    .fetch_one(&u, &sid, mode, use_cache, use_delta, include_raw_headers)
                    .await
            }));
        }

        let mut results = Vec::with_capacity(handles.len());
        for handle in handles {
            match handle.await {
                Ok(outcome) => results.push(outcome),
                Err(e) => results.push(FetchOutcome::Complete(error_result(
                    "",
                    BrowError::Http(format!("batch task failed: {e}")),
                    Instant::now(),
                ))),
            }
        }
        results
    }

    #[allow(clippy::too_many_arguments)]
    fn build_page_result(
        &self,
        requested_url: &str,
        final_url: &str,
        status: u16,
        body: &str,
        raw_bytes: usize,
        headers: Option<BTreeMap<String, String>>,
        cache_hit: bool,
        session_id: &str,
        mode: BrowseMode,
        use_delta: bool,
        duration_ms: u64,
    ) -> FetchOutcome {
        let mut extracted = extract_html(body, final_url);
        extracted.title = SecretRedactor::redact_text(&extracted.title);
        extracted.canonical_url = extracted
            .canonical_url
            .map(|u| SecretRedactor::redact_url(&u));
        for el in &mut extracted.interactive {
            el.name = SecretRedactor::redact_text(&el.name);
            el.value = el.value.take().map(|v| SecretRedactor::redact_text(&v));
            el.href = el.href.take().map(|h| SecretRedactor::redact_url(&h));
        }

        let decision =
            EscalationDetector::evaluate_with_url(status, body, &extracted, Some(final_url));

        let formatted = SecretRedactor::redact_text(&extracted.format_for_mode(mode));
        let sanitized = self.sanitizer.sanitize(&formatted);
        let delta =
            self.delta
                .compute_and_update(session_id, final_url, &sanitized.text, use_delta);
        let wrapped = self.sanitizer.wrap_untrusted(&delta.text);

        let host = url::Url::parse(final_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string));

        let structured_json = if extracted.structured.is_empty() {
            None
        } else {
            Some(extracted.structured.to_json_value())
        };

        let make_result = |tier: DomainTier, esc_reason: Option<String>| PageResult {
            requested_url: requested_url.to_string(),
            final_url: SecretRedactor::redact_url(final_url),
            status,
            tier_used: tier,
            escalated_reason: esc_reason,
            cache_hit,
            title: extracted.title.clone(),
            canonical_url: extracted.canonical_url.clone(),
            output_bytes: wrapped.len(),
            content: wrapped.clone(),
            content_is_delta: delta.is_delta,
            delta_saved_pct: delta.saved_pct,
            raw_bytes,
            duration_ms,
            interactive: extracted.interactive.clone(),
            structured_json: structured_json.clone(),
            headers: headers.clone(),
            active_modal: extracted.active_modal.clone(),
            security_warnings: sanitized.warnings.clone(),
            tabs: Vec::new(),
            dialogs: Vec::new(),
            diagnostics: Vec::new(),
            auth_notice: None,
            screenshot_path: None,
            screenshot_base64: None,
            error: None,
        };

        match decision {
            EscalationDecision::Keep(tier) => {
                if let Some(ref h) = host {
                    self.ledger.record(h, tier);
                }
                FetchOutcome::Complete(make_result(tier, None))
            }
            EscalationDecision::EscalateToBrowser { reason } => {
                if let Some(ref h) = host {
                    self.ledger.record(h, DomainTier::Tier2Browser);
                }
                let fallback = make_result(DomainTier::Tier0Http, Some(reason.clone()));
                FetchOutcome::Escalate {
                    requested_url: requested_url.to_string(),
                    reason,
                    fallback,
                }
            }
        }
    }
}

fn error_result(url: &str, err: BrowError, start: Instant) -> PageResult {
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
        duration_ms: start.elapsed().as_millis() as u64,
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
