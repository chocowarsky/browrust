use crate::error::{BrowError, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use url::{Host, Url};

const BLOCKED_METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
    "metadata.azure.internal",
];

/// Configurable SSRF defense policy.
#[derive(Debug, Clone, Default)]
pub struct SsrfPolicy {
    /// When `false` (the secure default), loopback addresses (`127.0.0.0/8`, `::1`, `localhost`) are blocked.
    pub allow_loopback: bool,
    /// When `false` (the secure default), RFC1918 / ULA / CGNAT / link-local addresses are blocked.
    pub allow_private: bool,
}

impl SsrfPolicy {
    #[must_use]
    pub fn with_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    #[must_use]
    pub fn with_private(mut self, allow: bool) -> Self {
        self.allow_private = allow;
        self
    }
}

/// Enforces URL-scheme, hostname, IP-literal, and DNS-resolved IP SSRF protections.
#[derive(Debug, Clone)]
pub struct SsrfGuard {
    policy: SsrfPolicy,
}

impl SsrfGuard {
    #[must_use]
    pub fn new(policy: SsrfPolicy) -> Self {
        Self { policy }
    }

    #[must_use]
    pub fn policy(&self) -> &SsrfPolicy {
        &self.policy
    }

    /// Parses and validates a URL string against scheme, userinfo, metadata-host, and IP-range rules.
    pub fn validate_url(&self, raw_url: &str) -> Result<Url> {
        let trimmed = raw_url.trim();
        let url = Url::parse(trimmed)
            .map_err(|e| BrowError::InvalidUrl(trimmed.to_string(), e.to_string()))?;

        self.validate_parsed_url(&url)?;
        Ok(url)
    }

    /// Validates an already-parsed URL.
    pub fn validate_parsed_url(&self, url: &Url) -> Result<()> {
        match url.scheme() {
            "http" | "https" => {}
            other => {
                return Err(BrowError::SsrfBlocked {
                    url: url.as_str().to_string(),
                    reason: format!("disallowed URL scheme '{other}' (only http/https permitted)"),
                });
            }
        }

        if !url.username().is_empty() || url.password().is_some() {
            return Err(BrowError::SsrfBlocked {
                url: url.as_str().to_string(),
                reason: "URL userinfo (user:pass@host) is forbidden to prevent host confusion"
                    .to_string(),
            });
        }

        let Some(host) = url.host() else {
            return Err(BrowError::SsrfBlocked {
                url: url.as_str().to_string(),
                reason: "missing host".to_string(),
            });
        };

        match host {
            Host::Ipv4(ip) => self.validate_ip(IpAddr::V4(ip), url.as_str()),
            Host::Ipv6(ip) => self.validate_ip(IpAddr::V6(ip), url.as_str()),
            Host::Domain(domain) => self.validate_domain(domain, url.as_str()),
        }
    }

    /// Parses, validates syntax/policy, AND resolves DNS to reject split-answer rebinding
    /// and wildcard-DNS SSRF tricks (e.g. `169.254.169.254.nip.io`, `localtest.me`).
    pub async fn validate_url_with_dns(&self, raw_url: &str) -> Result<Url> {
        let url = self.validate_url(raw_url)?;
        if let Some(Host::Domain(domain)) = url.host() {
            let port = url.port_or_known_default().unwrap_or(80);
            self.resolve_and_validate(domain, port).await?;
        }
        Ok(url)
    }

    /// Validates a domain name (blocking cloud metadata hostnames and disguised numeric IP literals).
    pub fn validate_domain(&self, domain: &str, url_ctx: &str) -> Result<()> {
        let lower = domain.trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty() {
            return Err(BrowError::SsrfBlocked {
                url: url_ctx.to_string(),
                reason: "empty hostname".to_string(),
            });
        }

        if BLOCKED_METADATA_HOSTS.contains(&lower.as_str())
            || lower.ends_with(".metadata.google.internal")
        {
            return Err(BrowError::SsrfBlocked {
                url: url_ctx.to_string(),
                reason: format!("cloud metadata hostname '{lower}' is blocked"),
            });
        }

        if lower == "localhost" || lower.ends_with(".localhost") {
            if self.policy.allow_loopback {
                return Ok(());
            }
            return Err(BrowError::SsrfBlocked {
                url: url_ctx.to_string(),
                reason: "loopback hostname 'localhost' is blocked (enable --allow-loopback for local testing)".to_string(),
            });
        }

        // Catch alternate IPv4 encodings (decimal integer, hex 0x7f000001, octal 0177.0.0.1, shorthand 127.1).
        if let Some(decoded) = parse_nonstandard_ipv4(&lower) {
            return self.validate_ip(IpAddr::V4(decoded), url_ctx);
        }

        Ok(())
    }

    /// Validates a resolved or literal IP address against SSRF rules.
    pub fn validate_ip(&self, ip: IpAddr, url_ctx: &str) -> Result<()> {
        // Always unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1 or ::ffff:169.254.169.254).
        let canonical = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 => v4,
        };

        let blocked_reason = match canonical {
            IpAddr::V4(v4) => check_ipv4(v4, &self.policy),
            IpAddr::V6(v6) => check_ipv6(v6, &self.policy),
        };

        if let Some(reason) = blocked_reason {
            return Err(BrowError::SsrfBlocked {
                url: url_ctx.to_string(),
                reason: format!("IP {ip} blocked: {reason}"),
            });
        }
        Ok(())
    }

    /// Resolves `host:port` using OS DNS and returns ONLY validated `SocketAddr`s.
    /// Rejects the entire resolution if ANY returned IP violates the SSRF policy
    /// (prevents split-answer DNS rebinding).
    pub async fn resolve_and_validate(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.validate_domain(host, host)?;

        // Fast-path if already an IP literal.
        let clean = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            self.validate_ip(ip, host)?;
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((clean, port))
            .await
            .map_err(|e| BrowError::Http(format!("DNS resolution failed for '{clean}': {e}")))?
            .collect();

        if addrs.is_empty() {
            return Err(BrowError::Http(format!(
                "DNS returned no addresses for '{clean}'"
            )));
        }

        for addr in &addrs {
            self.validate_ip(addr.ip(), host)?;
        }

        Ok(addrs)
    }
}

fn check_ipv4(ip: Ipv4Addr, policy: &SsrfPolicy) -> Option<&'static str> {
    let octets = ip.octets();
    if ip.is_unspecified() {
        return Some("unspecified address 0.0.0.0/8");
    }
    if octets[0] == 0 {
        return Some("this-network range 0.0.0.0/8");
    }
    if ip.is_loopback() {
        return if policy.allow_loopback {
            None
        } else {
            Some("loopback range 127.0.0.0/8")
        };
    }
    if ip.is_link_local() {
        // Always block 169.254.0.0/16 (includes AWS/GCP/Azure IMDS 169.254.169.254).
        return Some("link-local / cloud metadata range 169.254.0.0/16");
    }
    if ip.is_multicast() {
        return Some("multicast range 224.0.0.0/4");
    }
    if ip.is_broadcast() {
        return Some("broadcast address");
    }
    if octets[0] >= 240 {
        return Some("reserved range 240.0.0.0/4");
    }
    // CGNAT 100.64.0.0/10 (includes Alibaba Cloud metadata 100.100.100.200).
    if octets[0] == 100 && (64..=127).contains(&octets[1]) {
        return if policy.allow_private {
            None
        } else {
            Some("CGNAT / shared address space 100.64.0.0/10")
        };
    }
    if ip.is_private() {
        return if policy.allow_private {
            None
        } else {
            Some("private RFC1918 range")
        };
    }
    None
}

fn check_ipv6(ip: Ipv6Addr, policy: &SsrfPolicy) -> Option<&'static str> {
    if ip.is_unspecified() {
        return Some("unspecified IPv6 address ::");
    }
    if ip.is_loopback() {
        return if policy.allow_loopback {
            None
        } else {
            Some("loopback IPv6 address ::1")
        };
    }
    let seg0 = ip.segments()[0];
    // Link-local fe80::/10
    if (seg0 & 0xffc0) == 0xfe80 {
        return Some("link-local IPv6 range fe80::/10");
    }
    // Unique local fc00::/7
    if (seg0 & 0xfe00) == 0xfc00 {
        return if policy.allow_private {
            None
        } else {
            Some("unique-local IPv6 range fc00::/7")
        };
    }
    // Multicast ff00::/8
    if (seg0 & 0xff00) == 0xff00 {
        return Some("multicast IPv6 range ff00::/8");
    }
    // IPv4-compatible legacy ::a.b.c.d
    if let Some(v4) = ip.to_ipv4() {
        return check_ipv4(v4, policy);
    }
    None
}

/// Decodes non-standard numeric IPv4 literals (single decimal/hex/octal u32 or dotted octal/hex/shorthand).
fn parse_nonstandard_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }

    let mut nums = Vec::with_capacity(parts.len());
    for part in &parts {
        if part.is_empty() {
            return None;
        }
        let val = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).ok()?
        } else if part.len() > 1
            && part.starts_with('0')
            && part.chars().all(|c| ('0'..='7').contains(&c))
        {
            u64::from_str_radix(part, 8).ok()?
        } else if part.chars().all(|c| c.is_ascii_digit()) {
            part.parse::<u64>().ok()?
        } else {
            return None;
        };
        nums.push(val);
    }

    let addr_u32: u32 = match nums.as_slice() {
        [a] => u32::try_from(*a).ok()?,
        [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => ((*a as u32) << 24) | (*b as u32),
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => {
            ((*a as u32) << 24) | ((*b as u32) << 16) | (*c as u32)
        }
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            ((*a as u32) << 24) | ((*b as u32) << 16) | ((*c as u32) << 8) | (*d as u32)
        }
        _ => return None,
    };

    Some(Ipv4Addr::from(addr_u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_dangerous_schemes_and_userinfo() {
        let guard = SsrfGuard::new(SsrfPolicy::default());
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "chrome://settings",
            "devtools://devtools/bundled/inspector.html",
            "gopher://127.0.0.1:6379/_INFO",
            "ftp://example.com/file",
            "data:text/html,<script>alert(1)</script>",
            "https://allowed.com@evil.com/path",
        ] {
            assert!(guard.validate_url(bad).is_err(), "should block {bad}");
        }
    }

    #[test]
    fn blocks_loopback_private_imds_and_ipv4_mapped_ipv6() {
        let guard = SsrfGuard::new(SsrfPolicy::default());
        for bad in [
            "http://127.0.0.1:8080/",
            "http://localhost/",
            "http://sub.localhost/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://0.0.0.0/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "http://2130706433/", // decimal 127.0.0.1
            "http://0x7f000001/", // hex 127.0.0.1
            "http://0177.0.0.1/", // octal 127.0.0.1
            "http://127.1/",      // shorthand 127.0.0.1
            "http://2852039166/", // decimal 169.254.169.254
        ] {
            assert!(guard.validate_url(bad).is_err(), "should block {bad}");
        }
    }

    #[test]
    fn allows_public_https_and_optional_loopback() {
        let strict = SsrfGuard::new(SsrfPolicy::default());
        assert!(strict.validate_url("https://example.com/page").is_ok());
        assert!(strict.validate_url("http://93.184.216.34/").is_ok());
        assert!(strict.validate_url("http://127.0.0.1:3000/").is_err());

        let local = SsrfGuard::new(SsrfPolicy::default().with_loopback(true));
        assert!(local.validate_url("http://127.0.0.1:3000/").is_ok());
        assert!(local.validate_url("http://localhost:8080/").is_ok());
        assert!(local.validate_url("http://[::1]:8080/").is_ok());
        // IMDS remains blocked even when loopback is enabled.
        assert!(local
            .validate_url("http://169.254.169.254/latest/meta-data/")
            .is_err());
        assert!(local.validate_url("http://10.0.0.1/").is_err());
    }

    #[tokio::test]
    async fn validate_url_with_dns_enforces_loopback_policy() {
        let strict = SsrfGuard::new(SsrfPolicy::default());
        assert!(strict
            .validate_url_with_dns("http://localhost/")
            .await
            .is_err());
        assert!(strict
            .validate_url_with_dns("http://169.254.169.254/")
            .await
            .is_err());

        let local = SsrfGuard::new(SsrfPolicy::default().with_loopback(true));
        assert!(local
            .validate_url_with_dns("http://localhost:8080/")
            .await
            .is_ok());
        assert!(local
            .validate_url_with_dns("http://169.254.169.254/")
            .await
            .is_err());
    }
}
