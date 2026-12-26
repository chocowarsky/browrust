use browrust_core::{ScopeGate, SsrfGuard};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::SocketAddr;
use std::sync::Arc;

/// Custom `reqwest` DNS resolver that enforces both the deny-wins `ScopeGate`
/// and the `SsrfGuard` on every hostname lookup, pinning the validated IPs
/// directly into the TCP connection (defeating TOCTOU / DNS rebinding attacks).
#[derive(Clone)]
pub struct SafeDnsResolver {
    ssrf: Arc<SsrfGuard>,
    scope: Arc<ScopeGate>,
}

impl SafeDnsResolver {
    #[must_use]
    pub fn new(ssrf: Arc<SsrfGuard>, scope: Arc<ScopeGate>) -> Self {
        Self { ssrf, scope }
    }
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let ssrf = Arc::clone(&self.ssrf);
        let scope = Arc::clone(&self.scope);

        Box::pin(async move {
            scope
                .check_host(&host)
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            let addrs: Vec<SocketAddr> = ssrf
                .resolve_and_validate(&host, 0)
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}
