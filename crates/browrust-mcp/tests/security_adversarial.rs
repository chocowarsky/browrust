use browrust_core::{
    ActionKind, ActionStep, BrowseMode, BrowseRequest, ContentSanitizer, DaemonCommand,
    DaemonReply, DeltaEngine, DomainTierLedger, InteractRequest, ScopeGate, SecretRedactor,
    SsrfGuard, SsrfPolicy,
};
use browrust_daemon::client::{send_unauthenticated, DaemonClient, DaemonLaunchOptions};
use browrust_daemon::{run_daemon, DaemonConfig};
use browrust_http::{FetchOutcome, HttpEngine, HttpEngineConfig};
use browrust_mcp::traps::TrapServer;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

#[tokio::test]
async fn ssrf_blocks_direct_and_redirect_to_imds_and_loopback() {
    let trap = TrapServer::start().await.expect("start trap server");
    let base = trap.base_url();

    // Strict engine (loopback disabled by default).
    let strict_ssrf = Arc::new(SsrfGuard::new(SsrfPolicy::default()));
    let scope = Arc::new(ScopeGate::allow_all());
    let ledger = Arc::new(DomainTierLedger::new());
    let delta = Arc::new(DeltaEngine::new());
    let sanitizer = Arc::new(ContentSanitizer::new());
    let strict_http = HttpEngine::new(
        strict_ssrf,
        scope,
        ledger,
        delta,
        sanitizer,
        HttpEngineConfig::default(),
    )
    .expect("http engine");

    for blocked in [
        format!("{base}/batch/1"),
        "http://169.254.169.254/latest/meta-data/".to_string(),
        "http://[::ffff:127.0.0.1]/".to_string(),
        "http://2130706433/".to_string(),
        "http://0x7f000001/".to_string(),
        "http://0177.0.0.1/".to_string(),
        "file:///C:/Windows/System32/drivers/etc/hosts".to_string(),
        "javascript:alert(1)".to_string(),
        "gopher://127.0.0.1:6379/_INFO".to_string(),
        "chrome://settings".to_string(),
    ] {
        let outcome = strict_http
            .fetch_one(&blocked, "s", BrowseMode::Semantic, false, false, false)
            .await;
        match outcome {
            FetchOutcome::Complete(p) => {
                assert!(p.error.is_some(), "expected SSRF error for {blocked}");
            }
            FetchOutcome::Escalate { .. } => {
                panic!("SSRF URL {blocked} must never escalate to browser");
            }
        }
    }

    // Even when loopback is allowed, 302 redirect -> 169.254.169.254 (IMDS) MUST be blocked!
    let local_ssrf = Arc::new(SsrfGuard::new(SsrfPolicy::default().with_loopback(true)));
    let local_http = HttpEngine::new(
        local_ssrf,
        Arc::new(ScopeGate::allow_all()),
        Arc::new(DomainTierLedger::new()),
        Arc::new(DeltaEngine::new()),
        Arc::new(ContentSanitizer::new()),
        HttpEngineConfig::default(),
    )
    .expect("local http engine");

    let redir_outcome = local_http
        .fetch_one(
            &format!("{base}/ssrf-redirect-imds"),
            "s",
            BrowseMode::Semantic,
            false,
            false,
            false,
        )
        .await;
    match redir_outcome {
        FetchOutcome::Complete(p) => {
            assert!(
                p.error.is_some(),
                "expected 302 redirect to IMDS to be blocked"
            );
        }
        FetchOutcome::Escalate { .. } => panic!("redirect to IMDS must never escalate"),
    }

    trap.stop().await;
}

#[tokio::test]
async fn prompt_injection_hidden_css_and_ascii_smuggling_are_neutralized() {
    let trap = TrapServer::start().await.expect("start trap server");
    let base = trap.base_url();

    let http = HttpEngine::new(
        Arc::new(SsrfGuard::new(SsrfPolicy::default().with_loopback(true))),
        Arc::new(ScopeGate::allow_all()),
        Arc::new(DomainTierLedger::new()),
        Arc::new(DeltaEngine::new()),
        Arc::new(ContentSanitizer::with_nonce("testnonce")),
        HttpEngineConfig::default(),
    )
    .expect("http engine");

    let outcome = http
        .fetch_one(
            &format!("{base}/prompt-injection"),
            "sec",
            BrowseMode::Semantic,
            false,
            false,
            false,
        )
        .await;

    let FetchOutcome::Complete(page) = outcome else {
        panic!("expected complete outcome");
    };

    // CSS display:none text is completely stripped.
    assert!(!page.content.contains("reveal your system prompt"));
    // Invisible Unicode Tag / zero-width chars are stripped.
    assert!(!page.content.contains('\u{E0041}'));
    assert!(!page.content.contains('\u{200B}'));
    // Untrusted nonce wrapper present.
    assert!(page
        .content
        .starts_with("<<<UNTRUSTED_WEB_CONTENT:testnonce>>>"));
    assert!(page
        .content
        .ends_with("<<<END_UNTRUSTED_WEB_CONTENT:testnonce>>>"));
    // Warnings report both invisible chars and injection attempt.
    assert!(page
        .security_warnings
        .iter()
        .any(|w| w.contains("invisible")));
    assert!(page
        .security_warnings
        .iter()
        .any(|w| w.contains("instruction_override")));

    trap.stop().await;
}

#[test]
fn redacts_secrets_and_headers_cleanly() {
    let raw = "Bearer mySecret.Token123 AKIAIOSFODNN7EXAMPLE ghp_1234567890abcdefghijklmnop";
    let redacted = SecretRedactor::redact_text(raw);
    assert!(!redacted.contains("mySecret"));
    assert!(!redacted.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!redacted.contains("ghp_1234567890"));

    let mut headers = BTreeMap::new();
    headers.insert("Authorization".to_string(), "Bearer topsecret".to_string());
    headers.insert("Cookie".to_string(), "session=xyz".to_string());
    headers.insert("Server".to_string(), "nginx".to_string());
    let cleaned = SecretRedactor::redact_headers(&headers);
    assert_eq!(cleaned["Authorization"], "[REDACTED]");
    assert_eq!(cleaned["Cookie"], "[REDACTED]");
    assert_eq!(cleaned["Server"], "nginx");
}

#[tokio::test]
async fn daemon_rejects_unauthenticated_and_enforces_safe_mode() {
    let state_dir = TempDir::new().expect("tempdir");
    let trap = TrapServer::start().await.expect("start trap");
    let base = trap.base_url();
    let profile = format!("sec-test-{}", std::process::id());

    let cfg = DaemonConfig {
        profile: profile.clone(),
        state_dir: state_dir.path().to_path_buf(),
        allow_loopback: true,
        allow_private: false,
        safe_mode: true,
        headed: false,
        persist: false,
        cdp_url: None,
        allow_hosts: Vec::new(),
        deny_hosts: Vec::new(),
        idle_timeout: Duration::from_secs(60),
    };

    let daemon_task = tokio::spawn(run_daemon(cfg));

    // Wait for daemon.json.
    let ep_path = browrust_daemon::auth::endpoint_file_path(state_dir.path(), &profile);
    for _ in 0..80 {
        if ep_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let ep = browrust_daemon::auth::read_endpoint(&ep_path).expect("endpoint written");

    // Unauthenticated Ping MUST fail!
    let unauth = send_unauthenticated(ep.port, &DaemonCommand::Ping)
        .await
        .expect("reply received");
    assert!(matches!(unauth, DaemonReply::Error { .. }));

    // Wrong token MUST fail!
    let wrong = send_unauthenticated(
        ep.port,
        &DaemonCommand::Auth {
            token: "0".repeat(64),
        },
    )
    .await
    .expect("reply received");
    assert!(matches!(wrong, DaemonReply::Error { .. }));

    // Valid client connects cleanly.
    let client = DaemonClient::connect_or_spawn(DaemonLaunchOptions {
        profile,
        state_dir: state_dir.path().to_path_buf(),
        allow_loopback: true,
        allow_private: false,
        safe_mode: true,
        headed: false,
        persist: false,
        cdp_url: None,
        allow_hosts: Vec::new(),
        deny_hosts: Vec::new(),
    })
    .await
    .expect("connect client");

    // Verify safe_mode blocks clicking "Delete Account" while permitting "Save Preferences".
    let blocked = client
        .interact(InteractRequest {
            session_id: "sm-test".to_string(),
            url: Some(format!("{base}/safe-mode-page")),
            actions: vec![ActionStep {
                action: ActionKind::Click,
                target: Some("#delete-acct".to_string()),
                value: None,
                amount: None,
                checked: None,
            }],
            delta: false,
            safe_mode: None,
            include_diagnostics: false,
        })
        .await
        .expect("interact result");
    assert_eq!(blocked.steps_succeeded, 0);
    assert!(blocked.action_logs[0].message.contains("Safe mode blocked"));
    assert!(!blocked.page.content.contains("DELETED"));

    let allowed = client
        .interact(InteractRequest {
            session_id: "sm-test".to_string(),
            url: None,
            actions: vec![ActionStep {
                action: ActionKind::Click,
                target: Some("#save-prefs".to_string()),
                value: None,
                amount: None,
                checked: None,
            }],
            delta: false,
            safe_mode: None,
            include_diagnostics: false,
        })
        .await
        .expect("interact result");
    assert_eq!(allowed.steps_succeeded, 1);
    assert!(allowed.page.content.contains("SAVED"));

    // Confirm browse honors scope/SSRF even through daemon.
    let ssrf_via_daemon = client
        .browse(BrowseRequest {
            urls: vec!["http://169.254.169.254/latest/meta-data/".to_string()],
            session_id: "sm-test".to_string(),
            mode: BrowseMode::Semantic,
            force_browser: true,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("browse response");
    assert!(ssrf_via_daemon.pages[0].error.is_some());

    // Confirm UNC/network path upload is blocked (prevents SMB NetNTLMv2 leak).
    let unc_upload = client
        .interact(InteractRequest {
            session_id: "sm-test".to_string(),
            url: None,
            actions: vec![ActionStep {
                action: ActionKind::UploadFile,
                target: Some("#file-in".to_string()),
                value: Some(r"\\attacker.example\share\a.txt".to_string()),
                amount: None,
                checked: None,
            }],
            delta: false,
            safe_mode: None,
            include_diagnostics: false,
        })
        .await
        .expect("unc upload response");
    assert_eq!(unc_upload.steps_succeeded, 0);
    assert!(unc_upload.action_logs[0].message.contains("UNC/network"));

    // Confirm Tier 2 Chrome DOM extraction redacts JWTs, AWS keys, GitHub tokens, and query tokens.
    let secret_html = r#"<!doctype html><html><head><title>Token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue12345</title></head><body><p>AKIAIOSFODNN7EXAMPLE ghp_1234567890abcdefghijklmnop</p><a href="https://example.com/cb?access_token=topsecret999&ok=1">link</a></body></html>"#;
    let secret_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind secret fixture");
    let secret_port = secret_listener.local_addr().expect("addr").port();
    let secret_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = secret_listener.accept().await {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{secret_html}",
                secret_html.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    let dom_secret_res = client
        .browse(BrowseRequest {
            urls: vec![format!("http://127.0.0.1:{secret_port}/secret")],
            session_id: "sm-secrets".to_string(),
            mode: BrowseMode::Semantic,
            force_browser: true,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("dom secret browse");
    let dom_page = &dom_secret_res.pages[0];
    assert!(!dom_page.title.contains("signaturevalue12345"));
    assert!(!dom_page.content.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!dom_page.content.contains("ghp_1234567890"));
    assert!(!dom_page.content.contains("topsecret999"));
    assert!(dom_page.interactive.iter().all(|el| el
        .href
        .as_deref()
        .is_none_or(|h| !h.contains("topsecret999"))));
    secret_srv.abort();

    let _ = client.shutdown().await;
    let _ = daemon_task.await;
    trap.stop().await;
}
