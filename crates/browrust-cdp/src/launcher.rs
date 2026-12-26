use browrust_core::{BrowError, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tracing::{debug, info};
use url::Url;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Configuration options for launching or attaching to a Chrome/Chromium instance.
#[derive(Debug, Clone, Default)]
pub struct ChromeLaunchOptions {
    pub headed: bool,
    /// When `Some(dir)`, Chrome uses this persistent user-data directory (keeps cookies/logins).
    /// When `None`, a temporary directory is created and deleted on shutdown.
    pub user_data_dir: Option<PathBuf>,
    /// When `Some(url)`, attaches to an already-running Chrome CDP endpoint instead of spawning.
    pub cdp_url: Option<String>,
    /// Launches a clean human-interactive Chrome window for manual account sign-in.
    pub login_mode: bool,
}

/// Discovers a local Chrome / Chromium / Edge / Brave executable across Windows, macOS, and Linux.
#[must_use]
pub fn find_browser_binary() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("BROWRUST_CHROME_PATH") {
        let p = PathBuf::from(custom);
        if p.exists() {
            return Some(p);
        }
    }

    let mut candidates: Vec<PathBuf> = Vec::new();

    #[cfg(windows)]
    {
        for env_key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(env_key) {
                let b = PathBuf::from(base);
                candidates.push(b.join("Google/Chrome/Application/chrome.exe"));
                candidates.push(b.join("Chromium/Application/chrome.exe"));
                candidates.push(b.join("Microsoft/Edge/Application/msedge.exe"));
                candidates.push(b.join("BraveSoftware/Brave-Browser/Application/brave.exe"));
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        candidates.push(PathBuf::from(
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        ));
        candidates.push(PathBuf::from(
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ));
        candidates.push(PathBuf::from(
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ));
        candidates.push(PathBuf::from(
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ));
    }

    #[cfg(target_os = "linux")]
    {
        for p in [
            "/usr/bin/google-chrome",
            "/usr/bin/google-chrome-stable",
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/snap/bin/chromium",
            "/usr/bin/microsoft-edge",
            "/usr/bin/brave-browser",
        ] {
            candidates.push(PathBuf::from(p));
        }
    }

    candidates.into_iter().find(|p| p.exists())
}

/// Manages the lifecycle of a shared Chrome process or an attached external CDP endpoint.
pub struct ChromeInstance {
    child: Option<Child>,
    ws_url: String,
    pid: u32,
    owned: bool,
    persistent: bool,
    attached: bool,
    _temp_profile_dir: Option<TempDir>,
}

impl ChromeInstance {
    /// Launches a hardened, minimal-RSS headless Chrome instance bound strictly to loopback.
    pub async fn launch() -> Result<Self> {
        Self::launch_with_config(ChromeLaunchOptions::default()).await
    }

    /// Launches a hardened Chrome instance bound strictly to loopback.
    /// When `headed` is `true`, opens a normal visible window on the desktop.
    pub async fn launch_with_options(headed: bool) -> Result<Self> {
        Self::launch_with_config(ChromeLaunchOptions {
            headed,
            ..ChromeLaunchOptions::default()
        })
        .await
    }

    /// Launches a Chrome instance with persistent profile support or attaches to an existing CDP URL.
    pub async fn launch_with_config(opts: ChromeLaunchOptions) -> Result<Self> {
        if let Some(ref raw_cdp) = opts.cdp_url {
            let ws_url = resolve_cdp_ws_url(raw_cdp).await?;
            info!(ws_url = %ws_url, "attached to external Chrome CDP endpoint");
            return Ok(Self {
                child: None,
                ws_url,
                pid: 0,
                owned: false,
                persistent: true,
                attached: true,
                _temp_profile_dir: None,
            });
        }

        let bin = find_browser_binary().ok_or_else(|| {
            BrowError::ChromeLaunch(
                "No Chrome/Chromium/Edge binary found. Set BROWRUST_CHROME_PATH.".to_string(),
            )
        })?;

        let (profile_path, temp_dir, persistent) = match opts.user_data_dir {
            Some(dir) => {
                ensure_private_dir(&dir)?;
                (dir, None, true)
            }
            None => {
                let tmp = TempDir::new().map_err(|e| {
                    BrowError::ChromeLaunch(format!("failed to create temp profile dir: {e}"))
                })?;
                let p = tmp.path().to_path_buf();
                (p, Some(tmp), false)
            }
        };

        let mut cmd = Command::new(&bin);
        if opts.headed || opts.login_mode {
            cmd.arg("--new-window");
        } else {
            cmd.arg("--headless=new")
                .arg("--disable-gpu")
                .arg("--disable-software-rasterizer")
                .arg("--disable-site-isolation-trials");
        }

        if persistent || opts.login_mode {
            cmd.arg("--disable-blink-features=AutomationControlled");
        }

        cmd.arg("--disable-background-networking")
            .arg("--disable-background-timer-throttling")
            .arg("--disable-backgrounding-occluded-windows")
            .arg("--disable-renderer-backgrounding")
            .arg("--disable-breakpad")
            .arg("--disable-crash-reporter")
            .arg("--no-crash-upload")
            .arg("--disable-component-update")
            .arg("--disable-default-apps")
            .arg("--disable-domain-reliability")
            .arg("--disable-ipc-flooding-protection")
            .arg("--disable-popup-blocking")
            .arg("--disable-prompt-on-repost")
            .arg("--disable-sync")
            .arg("--disable-dev-shm-usage")
            .arg("--metrics-recording-only")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--window-size=1280,900")
            .arg("--remote-debugging-address=127.0.0.1")
            .arg("--remote-debugging-port=0")
            .arg(format!("--user-data-dir={}", profile_path.display()));

        if !opts.login_mode {
            cmd.arg("--disable-extensions")
                .arg("--renderer-process-limit=1")
                .arg("--js-flags=--max-old-space-size=128")
                .arg("--disable-features=AudioServiceOutOfProcess,IsolateOrigins,site-per-process,Translate,BackForwardCache,OptimizationHints,MediaRouter,DialMediaRouteProvider,CalculateNativeWinOcclusion,InterestFeedContentSuggestions,AutofillServerCommunication")
                .arg("--mute-audio");
        }

        // Preserve OS-native cookie encryption (Windows DPAPI / macOS Keychain) for persistent
        // profiles so logged-in cookies remain valid across daemon restarts.
        let linux_headless = cfg!(target_os = "linux") && !opts.headed && !opts.login_mode;
        if !persistent || linux_headless {
            cmd.arg("--password-store=basic").arg("--use-mock-keychain");
        }

        cmd.arg("about:blank")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        // Allow explicit sandbox opt-out only in container CI environments that require it.
        if std::env::var("BROWRUST_CHROME_NO_SANDBOX").as_deref() == Ok("1") {
            cmd.arg("--no-sandbox");
        }

        #[cfg(windows)]
        {
            if !opts.headed && !opts.login_mode {
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
        }

        info!(
            binary = %bin.display(),
            headed = opts.headed,
            persistent,
            "launching shared Chrome daemon"
        );
        let mut child = cmd
            .spawn()
            .map_err(|e| BrowError::ChromeLaunch(format!("failed to spawn Chrome: {e}")))?;

        let pid = child.id().unwrap_or(0);
        let stderr = child.stderr.take().ok_or_else(|| {
            BrowError::ChromeLaunch("failed to capture Chrome stderr".to_string())
        })?;

        let ws_url = tokio::time::timeout(Duration::from_secs(15), read_ws_url(stderr))
            .await
            .map_err(|_| {
                BrowError::ChromeLaunch(
                    "timed out waiting for Chrome DevTools endpoint".to_string(),
                )
            })??;

        debug!(pid, ws_url = %ws_url, persistent, "Chrome DevTools WebSocket ready");

        Ok(Self {
            child: Some(child),
            ws_url,
            pid,
            owned: true,
            persistent,
            attached: false,
            _temp_profile_dir: temp_dir,
        })
    }

    #[must_use]
    pub fn ws_url(&self) -> &str {
        &self.ws_url
    }

    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    #[must_use]
    pub fn is_persistent(&self) -> bool {
        self.persistent
    }

    #[must_use]
    pub fn is_attached(&self) -> bool {
        self.attached
    }

    pub async fn shutdown(&mut self) {
        if !self.owned {
            // Never terminate an external browser attached via `--cdp-url`.
            return;
        }
        if let Some(ref mut child) = self.child {
            // Give Chrome a brief grace window to flush persistent cookie/storage SQLite DBs
            // after `Browser.close` before force-killing.
            if tokio::time::timeout(Duration::from_secs(3), child.wait())
                .await
                .is_err()
            {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }
    }
}

/// Launches a clean, human-interactive Chrome window pointed at a persistent profile directory
/// and waits until the user closes it. Used by `browrust profile login`.
pub async fn launch_login_window(user_data_dir: &Path, initial_url: &str) -> Result<()> {
    let bin = find_browser_binary().ok_or_else(|| {
        BrowError::ChromeLaunch(
            "No Chrome/Chromium/Edge binary found. Set BROWRUST_CHROME_PATH.".to_string(),
        )
    })?;
    ensure_private_dir(user_data_dir)?;

    let mut cmd = Command::new(&bin);
    cmd.arg("--new-window")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-blink-features=AutomationControlled")
        .arg(format!("--user-data-dir={}", user_data_dir.display()))
        .arg(initial_url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    info!(
        binary = %bin.display(),
        profile_dir = %user_data_dir.display(),
        url = %initial_url,
        "launching clean login browser window"
    );

    let mut child = cmd
        .spawn()
        .map_err(|e| BrowError::ChromeLaunch(format!("failed to spawn login Chrome: {e}")))?;

    let status = child
        .wait()
        .await
        .map_err(|e| BrowError::ChromeLaunch(format!("failed waiting for login Chrome: {e}")))?;
    debug!(?status, "login Chrome window closed");
    Ok(())
}

fn validate_loopback_cdp_url(raw: &str, allowed_schemes: &[&str]) -> Result<Url> {
    let parsed = Url::parse(raw.trim())
        .map_err(|e| BrowError::InvalidUrl(raw.to_string(), e.to_string()))?;

    if !allowed_schemes.contains(&parsed.scheme()) {
        return Err(BrowError::InvalidUrl(
            raw.to_string(),
            format!("unsupported CDP scheme '{}'", parsed.scheme()),
        ));
    }

    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let allow_remote = std::env::var("BROWRUST_ALLOW_REMOTE_CDP").as_deref() == Ok("1");
    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1");
    if !is_loopback && !allow_remote {
        return Err(BrowError::SsrfBlocked {
            url: raw.to_string(),
            reason: "CDP attach URL must be loopback (set BROWRUST_ALLOW_REMOTE_CDP=1 to override)"
                .to_string(),
        });
    }
    Ok(parsed)
}

async fn resolve_cdp_ws_url(raw: &str) -> Result<String> {
    let parsed = validate_loopback_cdp_url(raw, &["ws", "wss", "http"])?;
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();

    match parsed.scheme() {
        "ws" | "wss" => Ok(parsed.as_str().to_string()),
        "http" => {
            let port = parsed.port().unwrap_or(9222);
            let connect_host = if host == "[::1]" || host == "::1" {
                "::1"
            } else if host == "localhost" {
                "127.0.0.1"
            } else {
                &host
            };
            let addr = format!("{connect_host}:{port}");
            let mut stream =
                tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr))
                    .await
                    .map_err(|_| BrowError::Cdp(format!("timed out connecting to CDP {addr}")))?
                    .map_err(|e| BrowError::Cdp(format!("failed connecting to CDP {addr}: {e}")))?;

            let req = format!(
                "GET /json/version HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;

            let mut buf = Vec::with_capacity(2048);
            stream.take(65_536).read_to_end(&mut buf).await?;
            let resp_text = String::from_utf8_lossy(&buf);
            let body = resp_text
                .split("\r\n\r\n")
                .nth(1)
                .ok_or_else(|| BrowError::Cdp("invalid HTTP response from CDP endpoint".into()))?;
            let v: Value = serde_json::from_str(body.trim())
                .map_err(|e| BrowError::Cdp(format!("invalid /json/version JSON: {e}")))?;
            let ws_raw = v
                .get("webSocketDebuggerUrl")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    BrowError::Cdp("missing webSocketDebuggerUrl in /json/version".into())
                })?;
            // Re-validate the returned WebSocket URL against loopback & scheme rules.
            let validated_ws = validate_loopback_cdp_url(ws_raw, &["ws", "wss"])?;
            Ok(validated_ws.as_str().to_string())
        }
        other => Err(BrowError::InvalidUrl(
            raw.to_string(),
            format!("unsupported CDP scheme '{other}'"),
        )),
    }
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

async fn read_ws_url(stderr: tokio::process::ChildStderr) -> Result<String> {
    let mut lines = BufReader::new(stderr).lines();
    let mut captured = Vec::new();
    while let Ok(Some(line)) = lines.next_line().await {
        if let Some(pos) = line.find("ws://127.0.0.1:") {
            let ws = line[pos..].trim().to_string();
            return Ok(ws);
        }
        if captured.len() < 12 {
            captured.push(line);
        }
    }
    Err(BrowError::ChromeLaunch(format!(
        "Chrome exited before exposing DevTools WebSocket. stderr: {}",
        captured.join(" | ")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_loopback_and_bad_scheme_cdp_urls() {
        assert!(
            validate_loopback_cdp_url("http://evil.example:9222", &["ws", "wss", "http"]).is_err()
        );
        assert!(
            validate_loopback_cdp_url("ws://169.254.169.254:9222/devtools", &["ws", "wss"])
                .is_err()
        );
        assert!(validate_loopback_cdp_url("file:///etc/passwd", &["ws", "wss", "http"]).is_err());
        assert!(validate_loopback_cdp_url("http://127.0.0.1:9222", &["ws", "wss", "http"]).is_ok());
        assert!(validate_loopback_cdp_url(
            "ws://localhost:9222/devtools/browser/abc",
            &["ws", "wss"]
        )
        .is_ok());
    }
}
