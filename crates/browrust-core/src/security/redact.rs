use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use url::Url;

/// Scrubs credentials, session cookies, tokens, and sensitive query parameters.
#[derive(Debug, Default, Clone)]
pub struct SecretRedactor;

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-session-token",
    "x-csrf-token",
];

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "auth",
    "sig",
    "signature",
    "x-amz-signature",
    "x-amz-security-token",
];

impl SecretRedactor {
    #[must_use]
    pub fn redact_text(input: &str) -> String {
        let mut text = input.to_string();
        for (replacement, regex) in redaction_rules() {
            text = regex.replace_all(&text, *replacement).into_owned();
        }
        text
    }

    #[must_use]
    pub fn redact_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        headers
            .iter()
            .map(|(k, v)| {
                let lower = k.to_ascii_lowercase();
                if SENSITIVE_HEADERS.contains(&lower.as_str()) {
                    (k.clone(), "[REDACTED]".to_string())
                } else {
                    (k.clone(), Self::redact_text(v))
                }
            })
            .collect()
    }

    #[must_use]
    pub fn redact_url(raw_url: &str) -> String {
        let Ok(mut url) = Url::parse(raw_url) else {
            return Self::redact_text(raw_url);
        };
        if url.query().is_none() {
            return raw_url.to_string();
        }
        let mut modified = false;
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| {
                if SENSITIVE_QUERY_KEYS.contains(&k.to_ascii_lowercase().as_str()) {
                    modified = true;
                    (k.into_owned(), "[REDACTED]".to_string())
                } else {
                    (k.into_owned(), v.into_owned())
                }
            })
            .collect();
        if !modified {
            return raw_url.to_string();
        }
        url.query_pairs_mut().clear().extend_pairs(pairs);
        url.to_string().replace("%5BREDACTED%5D", "[REDACTED]")
    }
}

fn redaction_rules() -> &'static [(&'static str, Regex)] {
    static RULES: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    RULES.get_or_init(|| {
        let defs = [
            // Authorization Bearer headers
            ("Bearer [REDACTED]", r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"),
            // JWTs (3 base64url segments starting with eyJ)
            (
                "[REDACTED_JWT]",
                r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            ),
            // AWS Access Key ID
            ("[REDACTED_AWS_KEY]", r"\bAKIA[0-9A-Z]{16}\b"),
            // GitHub Tokens
            (
                "[REDACTED_GH_TOKEN]",
                r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b",
            ),
            ("[REDACTED_GH_PAT]", r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
            // Slack Tokens
            (
                "[REDACTED_SLACK_TOKEN]",
                r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
            ),
            // OpenAI-style secret keys
            ("[REDACTED_API_KEY]", r"\bsk-[A-Za-z0-9_-]{20,}\b"),
        ];
        defs.into_iter()
            .filter_map(|(rep, pat)| Regex::new(pat).ok().map(|r| (rep, r)))
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_and_secrets_in_text_headers_and_urls() {
        let sample = "Authorization: Bearer abc.def.ghi token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue12345 aws=AKIAIOSFODNN7EXAMPLE gh=ghp_1234567890abcdefghij123456";
        let out = SecretRedactor::redact_text(sample);
        assert!(out.contains("Bearer [REDACTED]"));
        assert!(out.contains("[REDACTED_JWT]"));
        assert!(out.contains("[REDACTED_AWS_KEY]"));
        assert!(out.contains("[REDACTED_GH_TOKEN]"));
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!out.contains("ghp_1234567890"));

        let mut hdrs = BTreeMap::new();
        hdrs.insert(
            "Set-Cookie".to_string(),
            "sid=secret123; HttpOnly".to_string(),
        );
        hdrs.insert("Content-Type".to_string(), "text/html".to_string());
        let cleaned = SecretRedactor::redact_headers(&hdrs);
        assert_eq!(
            cleaned.get("Set-Cookie").map(String::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            cleaned.get("Content-Type").map(String::as_str),
            Some("text/html")
        );

        let url = "https://example.com/cb?code=ok&access_token=supersecret&api_key=abc123";
        let rurl = SecretRedactor::redact_url(url);
        assert!(rurl.contains("code=ok"));
        assert!(!rurl.contains("supersecret"));
        assert!(!rurl.contains("abc123"));
        assert!(rurl.contains("[REDACTED]"));
    }
}
