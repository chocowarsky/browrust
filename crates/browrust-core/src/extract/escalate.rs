use crate::extract::html::ExtractedPage;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::RwLock;

/// Execution tier selected by `browrust`'s 3-tier adaptive router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainTier {
    /// Tier 0: Fast native HTTP/2 + semantic HTML extraction.
    Tier0Http,
    /// Tier 1: Structured SSR payload extraction (JSON-LD / `__NEXT_DATA__` / `__NUXT__`).
    Tier1Ssr,
    /// Tier 2: Shared warm headless Chrome daemon over direct CDP.
    Tier2Browser,
}

impl std::fmt::Display for DomainTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tier0Http => write!(f, "tier0_http"),
            Self::Tier1Ssr => write!(f, "tier1_ssr"),
            Self::Tier2Browser => write!(f, "tier2_browser"),
        }
    }
}

/// Result of evaluating whether a Tier 0 HTTP fetch should escalate to Tier 2 Browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscalationDecision {
    Keep(DomainTier),
    EscalateToBrowser { reason: String },
}

/// Heuristics to detect SPA empty shells, JS walls, meta-refresh, and anti-bot challenges.
pub struct EscalationDetector;

impl EscalationDetector {
    #[must_use]
    pub fn evaluate(status: u16, raw_body: &str, extracted: &ExtractedPage) -> EscalationDecision {
        Self::evaluate_with_url(status, raw_body, extracted, None)
    }

    #[must_use]
    pub fn evaluate_with_url(
        status: u16,
        raw_body: &str,
        extracted: &ExtractedPage,
        final_url: Option<&str>,
    ) -> EscalationDecision {
        let lower = raw_body.to_ascii_lowercase();

        // Auth wall redirects (401 or identity-provider sign-in pages) may succeed immediately
        // inside a persistent Tier 2 browser session carrying logged-in cookies.
        if status == 401 {
            return EscalationDecision::EscalateToBrowser {
                reason: "HTTP 401 authentication required (retry in Tier 2 session)".to_string(),
            };
        }
        if let Some(url) = final_url {
            let u = url.to_ascii_lowercase();
            let auth_markers = [
                "accounts.google.com",
                "login.microsoftonline.com",
                "/login",
                "/signin",
                "/oauth",
            ];
            if auth_markers.iter().any(|m| u.contains(m)) {
                return EscalationDecision::EscalateToBrowser {
                    reason: "redirected to authentication wall".to_string(),
                };
            }
        }

        // Anti-bot / JS challenge gates on 403 / 429 / 503.
        if matches!(status, 403 | 429 | 503) {
            let challenge_markers = [
                "cf-browser-verification",
                "just a moment",
                "checking your browser",
                "enable javascript and cookies",
                "__cf_chl",
                "js_challenge",
                "x-browrust-challenge",
                "document.cookie",
                "ddos-guard",
            ];
            if challenge_markers.iter().any(|m| lower.contains(m)) || extracted.script_count > 0 {
                return EscalationDecision::EscalateToBrowser {
                    reason: format!("HTTP {status} with JS/challenge gate"),
                };
            }
        }

        if extracted.has_noscript_js_warning && extracted.visible_text_len < 200 {
            return EscalationDecision::EscalateToBrowser {
                reason: "noscript JavaScript requirement detected".to_string(),
            };
        }

        if extracted.has_empty_spa_root {
            return EscalationDecision::EscalateToBrowser {
                reason: "empty SPA mount container (#root/#app/#__next) detected".to_string(),
            };
        }

        if extracted.has_meta_refresh && extracted.visible_text_len < 120 {
            return EscalationDecision::EscalateToBrowser {
                reason: "meta-refresh redirect shell detected".to_string(),
            };
        }

        // Dynamic hydration heuristic: script-heavy page with almost no readable text.
        if extracted.script_count >= 2
            && extracted.visible_text_len < 40
            && extracted.structured.is_empty()
        {
            return EscalationDecision::EscalateToBrowser {
                reason: "script-heavy page with near-zero SSR text".to_string(),
            };
        }

        // Tier 1 SSR fast-path if structured payloads are present.
        if !extracted.structured.is_empty() {
            return EscalationDecision::Keep(DomainTier::Tier1Ssr);
        }

        EscalationDecision::Keep(DomainTier::Tier0Http)
    }
}

/// Thread-safe per-host ledger remembering which tier works best for each domain.
#[derive(Debug, Default)]
pub struct DomainTierLedger {
    entries: RwLock<HashMap<String, DomainTier>>,
}

impl DomainTierLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn get(&self, host: &str) -> Option<DomainTier> {
        let key = host.to_ascii_lowercase();
        self.entries.read().ok()?.get(&key).copied()
    }

    pub fn record(&self, host: &str, tier: DomainTier) {
        if let Ok(mut guard) = self.entries.write() {
            guard.insert(host.to_ascii_lowercase(), tier);
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::html::extract_html;

    #[test]
    fn escalates_403_challenge_and_empty_spa() {
        let html_403 = "<html><body><h1>Checking your browser</h1><script>document.cookie='ok=1';</script></body></html>";
        let ex = extract_html(html_403, "https://example.com/");
        assert!(matches!(
            EscalationDetector::evaluate(403, html_403, &ex),
            EscalationDecision::EscalateToBrowser { .. }
        ));

        let html_spa =
            r#"<html><body><div id="root"></div><script src="/bundle.js"></script></body></html>"#;
        let ex_spa = extract_html(html_spa, "https://example.com/");
        assert!(matches!(
            EscalationDetector::evaluate(200, html_spa, &ex_spa),
            EscalationDecision::EscalateToBrowser { .. }
        ));
    }

    #[test]
    fn keeps_ssr_and_plain_html_without_browser() {
        let html_ssr = r#"<html><body><script type="application/ld+json">{"@type":"Article"}</script><p>Hello world this is a full server-rendered article.</p></body></html>"#;
        let ex = extract_html(html_ssr, "https://example.com/");
        assert_eq!(
            EscalationDetector::evaluate(200, html_ssr, &ex),
            EscalationDecision::Keep(DomainTier::Tier1Ssr)
        );
    }

    #[test]
    fn ledger_remembers_host_tier() {
        let ledger = DomainTierLedger::new();
        assert_eq!(ledger.get("example.com"), None);
        ledger.record("Example.COM", DomainTier::Tier2Browser);
        assert_eq!(ledger.get("example.com"), Some(DomainTier::Tier2Browser));
        assert_eq!(ledger.len(), 1);
    }

    #[test]
    fn escalates_401_and_auth_wall_redirects() {
        let html = "<html><body><p>Sign in to continue</p></body></html>";
        let ex = extract_html(html, "https://accounts.google.com/v3/signin");
        assert!(matches!(
            EscalationDetector::evaluate_with_url(401, html, &ex, Some("https://app.example.com/")),
            EscalationDecision::EscalateToBrowser { .. }
        ));
        assert!(matches!(
            EscalationDetector::evaluate_with_url(
                200,
                html,
                &ex,
                Some("https://accounts.google.com/v3/signin")
            ),
            EscalationDecision::EscalateToBrowser { .. }
        ));
    }
}
