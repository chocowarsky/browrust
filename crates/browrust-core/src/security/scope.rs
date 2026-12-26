use crate::error::{BrowError, Result};
use ipnet::IpNet;
use std::net::IpAddr;
use url::Url;

#[derive(Debug, Clone)]
enum HostRule {
    Exact(String),
    WildcardSubdomain(String),
    Cidr(IpNet),
}

impl HostRule {
    fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if trimmed.is_empty() {
            return Err(BrowError::InvalidUrl(
                raw.to_string(),
                "empty scope rule".to_string(),
            ));
        }
        if let Ok(net) = trimmed.parse::<IpNet>() {
            return Ok(Self::Cidr(net));
        }
        if let Some(suffix) = trimmed.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') {
                return Err(BrowError::InvalidUrl(
                    raw.to_string(),
                    "invalid wildcard host pattern".to_string(),
                ));
            }
            return Ok(Self::WildcardSubdomain(suffix.to_string()));
        }
        Ok(Self::Exact(trimmed))
    }

    fn matches(&self, host_lower: &str, ip: Option<IpAddr>) -> bool {
        match self {
            Self::Exact(exact) => host_lower == exact,
            // Matches example.com and sub.example.com, never evil-example.com.
            Self::WildcardSubdomain(suffix) => {
                host_lower == suffix
                    || (host_lower.len() > suffix.len()
                        && host_lower.ends_with(suffix.as_str())
                        && host_lower.as_bytes()[host_lower.len() - suffix.len() - 1] == b'.')
            }
            Self::Cidr(net) => ip.is_some_and(|addr| net.contains(&addr)),
        }
    }
}

/// Deterministic deny-wins scope gate.
///
/// Rules:
/// - Denylist ALWAYS takes precedence over allowlist.
/// - If allowlist is empty, any non-denied host is allowed (subject to SSRF policy).
/// - If allowlist is non-empty, only hosts matching at least one allow rule (and no deny rule) are permitted.
#[derive(Debug, Clone, Default)]
pub struct ScopeGate {
    allow: Vec<HostRule>,
    deny: Vec<HostRule>,
}

impl ScopeGate {
    pub fn from_patterns(allow_patterns: &[String], deny_patterns: &[String]) -> Result<Self> {
        let mut allow = Vec::with_capacity(allow_patterns.len());
        for p in allow_patterns {
            allow.push(HostRule::parse(p)?);
        }
        let mut deny = Vec::with_capacity(deny_patterns.len());
        for p in deny_patterns {
            deny.push(HostRule::parse(p)?);
        }
        Ok(Self { allow, deny })
    }

    #[must_use]
    pub fn allow_all() -> Self {
        Self::default()
    }

    pub fn check_url(&self, url: &Url) -> Result<()> {
        if !url.username().is_empty() || url.password().is_some() {
            return Err(BrowError::ScopeDenied {
                host: url.host_str().unwrap_or("").to_string(),
                reason: "userinfo spoofing in URL is rejected".to_string(),
            });
        }
        let host = url.host_str().unwrap_or("");
        self.check_host(host)
    }

    pub fn check_host(&self, host: &str) -> Result<()> {
        let clean = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if clean.is_empty() {
            return Err(BrowError::ScopeDenied {
                host: host.to_string(),
                reason: "empty host".to_string(),
            });
        }
        let parsed_ip = clean.parse::<IpAddr>().ok();

        for rule in &self.deny {
            if rule.matches(&clean, parsed_ip) {
                return Err(BrowError::ScopeDenied {
                    host: clean,
                    reason: "matched explicit denylist rule (deny-wins)".to_string(),
                });
            }
        }

        if self.allow.is_empty() {
            return Ok(());
        }

        if self.allow.iter().any(|r| r.matches(&clean, parsed_ip)) {
            return Ok(());
        }

        Err(BrowError::ScopeDenied {
            host: clean,
            reason: "host not present in allowlist".to_string(),
        })
    }

    #[must_use]
    pub fn is_restricted(&self) -> bool {
        !self.allow.is_empty() || !self.deny.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_wins_over_allow() {
        let gate = ScopeGate::from_patterns(
            &["*.example.com".to_string()],
            &["admin.example.com".to_string()],
        )
        .expect("valid rules");

        assert!(gate.check_host("example.com").is_ok());
        assert!(gate.check_host("api.example.com").is_ok());
        assert!(gate.check_host("admin.example.com").is_err());
        assert!(gate.check_host("evil-example.com").is_err());
        assert!(gate.check_host("other.org").is_err());
    }

    #[test]
    fn supports_cidr_and_rejects_userinfo_spoof() {
        let gate = ScopeGate::from_patterns(
            &["93.184.216.0/24".to_string()],
            &["93.184.216.34/32".to_string()],
        )
        .expect("valid rules");

        assert!(gate.check_host("93.184.216.10").is_ok());
        assert!(gate.check_host("93.184.216.34").is_err());

        let spoof = Url::parse("https://93.184.216.10@evil.com/").expect("valid url");
        assert!(gate.check_url(&spoof).is_err());
    }
}
