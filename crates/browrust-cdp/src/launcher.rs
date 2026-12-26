use browrust_core::{BrowError, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tracing::{debug, info};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Discovers a local Chrome / Chromium / Edge executable across Windows, macOS, and Linux.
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
                let b = Path::new(&base);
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
        ] {
            candidates.push(PathBuf::from(p));
        }
    }

    candidates.into_iter().find(|p| p.exists())
}

/// Manages the lifecycle of a single shared headless Chrome process.
pub struct ChromeInstance {
    child: Child,
    ws_url: String,
    pid: u32,
    _profile_dir: TempDir,
}

impl ChromeInstance {
    /// Launches a hardened, minimal-RSS headless Chrome instance bound strictly to loopback.
    pub async fn launch() -> Result<Self> {
        Self::launch_with_options(false).await
    }

    /// Launches a hardened Chrome instance bound strictly to loopback.
    /// When `headed` is `true`, opens a normal visible window on the desktop.
    pub async fn launch_with_options(headed: bool) -> Result<Self> {
        let bin = find_browser_binary().ok_or_else(|| {
            BrowError::ChromeLaunch(
                "No Chrome/Chromium/Edge binary found. Set BROWRUST_CHROME_PATH.".to_string(),
            )
        })?;

        let profile_dir = TempDir::new().map_err(|e| {
            BrowError::ChromeLaunch(format!("failed to create temp profile dir: {e}"))
        })?;

        let mut cmd = Command::new(&bin);
        if headed {
            cmd.arg("--new-window");
        } else {
            cmd.arg("--headless=new")
                .arg("--disable-gpu")
                .arg("--disable-software-rasterizer")
                .arg("--disable-site-isolation-trials");
        }

        cmd.arg("--disable-extensions")
            .arg("--disable-background-networking")
            .arg("--disable-background-timer-throttling")
            .arg("--disable-backgrounding-occluded-windows")
            .arg("--disable-renderer-backgrounding")
            .arg("--disable-breakpad")
            .arg("--disable-crash-reporter")
            .arg("--no-crash-upload")
            .arg("--disable-component-update")
            .arg("--disable-default-apps")
            .arg("--disable-domain-reliability")
            .arg("--renderer-process-limit=1")
            .arg("--js-flags=--max-old-space-size=128")
            .arg("--disable-features=AudioServiceOutOfProcess,IsolateOrigins,site-per-process,Translate,BackForwardCache,OptimizationHints,MediaRouter,DialMediaRouteProvider,CalculateNativeWinOcclusion,InterestFeedContentSuggestions,AutofillServerCommunication")
            .arg("--disable-ipc-flooding-protection")
            .arg("--disable-popup-blocking")
            .arg("--disable-prompt-on-repost")
            .arg("--disable-sync")
            .arg("--disable-dev-shm-usage")
            .arg("--metrics-recording-only")
            .arg("--mute-audio")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--password-store=basic")
            .arg("--use-mock-keychain")
            .arg("--window-size=1280,900")
            .arg("--remote-debugging-address=127.0.0.1")
            .arg("--remote-debugging-port=0")
            .arg(format!("--user-data-dir={}", profile_dir.path().display()))
            .arg("about:blank")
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
            if !headed {
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
        }

        info!(binary = %bin.display(), headed, "launching shared Chrome daemon");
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

        debug!(pid, ws_url = %ws_url, "Chrome DevTools WebSocket ready");

        Ok(Self {
            child,
            ws_url,
            pid,
            _profile_dir: profile_dir,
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

    pub async fn shutdown(&mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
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
