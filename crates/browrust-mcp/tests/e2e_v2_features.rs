use browrust_core::{ActionKind, ActionStep, BrowseMode, BrowseRequest, InteractRequest};
use browrust_daemon::client::{DaemonClient, DaemonLaunchOptions};
use browrust_daemon::{run_daemon, DaemonConfig};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct V2FixtureServer {
    port: u16,
    shutdown: tokio::sync::oneshot::Sender<()>,
}

impl V2FixtureServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { break };
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            let n = stream.read(&mut buf).await.unwrap_or(0);
                            if n == 0 { return; }
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let path = req
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("/");
                            let (status, body) = match path {
                                "/set-cookie" => (
                                    "200 OK",
                                    r#"<!doctype html><html><head><title>Set Cookie</title></head><body><script>document.cookie = 'browrust_persist=hello_v2; path=/; max-age=86400';</script><p id="out">COOKIE_WRITTEN</p></body></html>"#,
                                ),
                                "/read-cookie" => (
                                    "200 OK",
                                    r#"<!doctype html><html><head><title>Read Cookie</title></head><body><p id="out"></p><script>document.getElementById('out').innerText = 'COOKIES:' + document.cookie;</script></body></html>"#,
                                ),
                                "/rich" => (
                                    "200 OK",
                                    r#"<!doctype html><html><head><title>Rich Controls</title></head><body>
                                    <div id="hover-box" onmouseenter="document.getElementById('h-out').innerText='HOVERED'">Hover me</div>
                                    <p id="h-out"></p>
                                    <button id="dbl-btn" ondblclick="document.getElementById('d-out').innerText='DBL_CLICKED'">Double Click</button>
                                    <p id="d-out"></p>
                                    <div id="editor" contenteditable="true" style="min-height:24px;border:1px solid #999"></div>
                                    <button id="dlg-btn" onclick="alert('hi'); const ok = confirm('proceed?'); document.getElementById('dlg-out').innerText='DLG:' + ok;">Trigger Dialog</button>
                                    <p id="dlg-out"></p>
                                    <input id="file-in" type="file" />
                                    <a id="next-link" href="/page2">Go Page 2</a>
                                    <script>console.error('TEST_CONSOLE_ERR_123');</script>
                                    <img src="/missing-404" />
                                    </body></html>"#,
                                ),
                                "/page2" => (
                                    "200 OK",
                                    r#"<!doctype html><html><head><title>Page Two</title></head><body><h1>PAGE_TWO_OK</h1></body></html>"#,
                                ),
                                "/auth-wall" => (
                                    "200 OK",
                                    r#"<!doctype html><html><head><title>Sign In</title></head><body><h1>Sign in</h1><input type="password" name="pw" /></body></html>"#,
                                ),
                                "/missing-404" => ("404 Not Found", "not found"),
                                _ => ("200 OK", "<!doctype html><html><head><title>Root</title></head><body>ok</body></html>"),
                            };
                            let resp = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        });
                    }
                }
            }
        });

        Self { port, shutdown: tx }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn stop(self) {
        let _ = self.shutdown.send(());
    }
}

fn step(
    action: ActionKind,
    target: Option<&str>,
    value: Option<&str>,
    amount: Option<i64>,
) -> ActionStep {
    ActionStep {
        action,
        target: target.map(str::to_string),
        value: value.map(str::to_string),
        amount,
        checked: None,
    }
}

async fn start_daemon(
    state_dir: &std::path::Path,
    profile: &str,
    persist: bool,
    safe_mode: bool,
) -> (
    tokio::task::JoinHandle<browrust_core::Result<()>>,
    DaemonClient,
) {
    let cfg = DaemonConfig {
        profile: profile.to_string(),
        state_dir: state_dir.to_path_buf(),
        allow_loopback: true,
        allow_private: false,
        safe_mode,
        headed: false,
        persist,
        cdp_url: None,
        allow_hosts: Vec::new(),
        deny_hosts: Vec::new(),
        idle_timeout: Duration::from_secs(60),
    };
    let task = tokio::spawn(run_daemon(cfg));

    let ep_path = browrust_daemon::auth::endpoint_file_path(state_dir, profile);
    for _ in 0..80 {
        if ep_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let client = DaemonClient::connect_or_spawn(DaemonLaunchOptions {
        profile: profile.to_string(),
        state_dir: state_dir.to_path_buf(),
        allow_loopback: true,
        allow_private: false,
        safe_mode,
        headed: false,
        persist,
        cdp_url: None,
        allow_hosts: Vec::new(),
        deny_hosts: Vec::new(),
    })
    .await
    .expect("connect daemon");

    (task, client)
}

#[tokio::test]
async fn persistent_profile_keeps_cookies_across_daemon_restarts() {
    let state_dir = TempDir::new().expect("tempdir");
    let srv = V2FixtureServer::start().await;
    let base = srv.base_url();
    let profile = format!("persist-e2e-{}", std::process::id());

    // Lifecycle #1: write cookie in persistent Chrome profile and shut down cleanly.
    let (t1, c1) = start_daemon(state_dir.path(), &profile, true, false).await;
    let stats1 = c1.stats().await.expect("stats1");
    assert!(stats1.persistent);
    let r1 = c1
        .browse(BrowseRequest {
            urls: vec![format!("{base}/set-cookie")],
            session_id: "acct".into(),
            mode: BrowseMode::Semantic,
            force_browser: true,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("set cookie");
    assert!(r1.pages[0].content.contains("COOKIE_WRITTEN"));
    // Give Chrome a short moment to flush its cookie DB before shutting down.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let _ = c1.shutdown().await;
    let _ = t1.await;

    // Lifecycle #2: brand-new daemon + Chrome on the SAME profile must still have the cookie!
    let (t2, c2) = start_daemon(state_dir.path(), &profile, true, false).await;
    let r2 = c2
        .browse(BrowseRequest {
            urls: vec![format!("{base}/read-cookie")],
            session_id: "acct".into(),
            mode: BrowseMode::Semantic,
            force_browser: true,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("read cookie");
    assert!(
        r2.pages[0].content.contains("browrust_persist=hello_v2"),
        "expected persisted cookie across daemon restart, got:\n{}",
        r2.pages[0].content
    );

    let _ = c2.shutdown().await;
    let _ = t2.await;
    srv.stop();
}

#[tokio::test]
async fn human_actions_tabs_dialogs_screenshots_diagnostics_and_auth_notice() {
    let state_dir = TempDir::new().expect("tempdir");
    let srv = V2FixtureServer::start().await;
    let base = srv.base_url();
    let profile = format!("v2-feat-{}", std::process::id());

    let (task, client) = start_daemon(state_dir.path(), &profile, false, true).await;

    // 1. Hover, double-click, contenteditable type, dialog accept (must not hang), screenshot, diagnostics.
    let res = client
        .interact(InteractRequest {
            session_id: "rich".into(),
            url: Some(format!("{base}/rich")),
            actions: vec![
                step(ActionKind::Hover, Some("#hover-box"), None, None),
                step(ActionKind::DoubleClick, Some("#dbl-btn"), None, None),
                step(
                    ActionKind::Type,
                    Some("#editor"),
                    Some("hello rich editor"),
                    None,
                ),
                step(ActionKind::HandleDialog, None, Some("accept"), None),
                step(ActionKind::Click, Some("#dlg-btn"), None, None),
                step(ActionKind::Screenshot, None, Some("v2-test-shot"), Some(0)),
            ],
            delta: false,
            safe_mode: Some(false),
            include_diagnostics: true,
        })
        .await
        .expect("rich interact");

    assert_eq!(res.steps_succeeded, 6, "logs: {:?}", res.action_logs);
    assert!(res.page.content.contains("HOVERED"));
    assert!(res.page.content.contains("DBL_CLICKED"));
    assert!(
        res.page.content.contains("hello rich editor")
            || res.page.interactive.iter().any(|el| el
                .value
                .as_deref()
                .is_some_and(|v| v.contains("hello rich editor"))),
        "expected typed contenteditable text in snapshot, got:\n{}\ninteractive: {:?}",
        res.page.content,
        res.page.interactive
    );
    assert!(!res.page.dialogs.is_empty(), "expected captured dialog");
    assert!(res.page.screenshot_base64.is_some());
    assert!(res
        .page
        .screenshot_path
        .as_deref()
        .is_some_and(|p| std::path::Path::new(p).exists()));
    assert!(
        res.page
            .diagnostics
            .iter()
            .any(|d| d.text.contains("TEST_CONSOLE_ERR_123")),
        "expected console error diagnostic, got: {:?}",
        res.page.diagnostics
    );

    // 2. Navigate -> Back -> Forward -> Reload + Multi-tab lifecycle.
    let nav_res = client
        .interact(InteractRequest {
            session_id: "rich".into(),
            url: None,
            actions: vec![
                step(ActionKind::Click, Some("#next-link"), None, None),
                step(
                    ActionKind::WaitForText,
                    None,
                    Some("PAGE_TWO_OK"),
                    Some(4000),
                ),
                step(ActionKind::Back, None, None, None),
                step(ActionKind::Forward, None, None, None),
                step(ActionKind::Reload, None, None, None),
                step(
                    ActionKind::NewTab,
                    None,
                    Some(&format!("{base}/page2")),
                    None,
                ),
                step(ActionKind::ListTabs, None, None, None),
                step(ActionKind::SwitchTab, None, None, Some(0)),
                step(ActionKind::CloseTab, None, None, Some(1)),
            ],
            delta: false,
            safe_mode: Some(false),
            include_diagnostics: false,
        })
        .await
        .expect("tabs/nav interact");
    assert_eq!(
        nav_res.steps_succeeded, 9,
        "logs: {:?}",
        nav_res.action_logs
    );
    assert!(nav_res.page.content.contains("PAGE_TWO_OK"));

    // 3. Safe mode MUST block uploading `.env` credential file.
    let secret_env = state_dir.path().join(".env");
    std::fs::write(&secret_env, "API_KEY=do_not_upload").unwrap();
    let blocked_upload = client
        .interact(InteractRequest {
            session_id: "rich".into(),
            url: Some(format!("{base}/rich")),
            actions: vec![step(
                ActionKind::UploadFile,
                Some("#file-in"),
                Some(&secret_env.display().to_string()),
                None,
            )],
            delta: false,
            safe_mode: Some(true),
            include_diagnostics: false,
        })
        .await
        .expect("blocked upload");
    assert_eq!(blocked_upload.steps_succeeded, 0);
    assert!(blocked_upload.action_logs[0]
        .message
        .contains("Safe mode blocked upload_file"));

    // 4. Auth wall detection returns `auth_notice`.
    let auth_res = client
        .browse(BrowseRequest {
            urls: vec![format!("{base}/auth-wall")],
            session_id: "auth-check".into(),
            mode: BrowseMode::Semantic,
            force_browser: true,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("auth wall browse");
    assert_eq!(
        auth_res.pages[0]
            .auth_notice
            .as_ref()
            .map(|n| n.kind.as_str()),
        Some("login_wall")
    );

    // 5. Screenshot browse mode returns PNG base64.
    let shot_res = client
        .browse(BrowseRequest {
            urls: vec![format!("{base}/page2")],
            session_id: "shot-check".into(),
            mode: BrowseMode::Screenshot,
            force_browser: true,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("screenshot browse");
    assert!(shot_res.pages[0].screenshot_base64.is_some());

    let _ = client.shutdown().await;
    let _ = task.await;
    srv.stop();
}
