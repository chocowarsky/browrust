use crate::auth::{default_state_dir, endpoint_file_path, read_endpoint, DaemonEndpoint};
use browrust_core::{
    BrowError, BrowseRequest, BrowseResponse, DaemonCommand, DaemonReply, DaemonStats,
    InteractRequest, InteractResponse, Result,
};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;

#[derive(Debug, Clone)]
pub struct DaemonLaunchOptions {
    pub profile: String,
    pub state_dir: PathBuf,
    pub allow_loopback: bool,
    pub allow_private: bool,
    pub safe_mode: bool,
    pub headed: bool,
    pub persist: bool,
    pub cdp_url: Option<String>,
    pub allow_hosts: Vec<String>,
    pub deny_hosts: Vec<String>,
}

impl Default for DaemonLaunchOptions {
    fn default() -> Self {
        Self {
            profile: "default".to_string(),
            state_dir: default_state_dir(),
            allow_loopback: false,
            allow_private: false,
            safe_mode: false,
            headed: false,
            persist: false,
            cdp_url: None,
            allow_hosts: Vec::new(),
            deny_hosts: Vec::new(),
        }
    }
}

/// Authenticated client connecting multiple concurrent MCP servers to 1 shared daemon.
pub struct DaemonClient {
    options: DaemonLaunchOptions,
    endpoint: DaemonEndpoint,
}

impl DaemonClient {
    /// Connects to an already-running compatible daemon, or spawns one lazily and waits for readiness.
    pub async fn connect_or_spawn(options: DaemonLaunchOptions) -> Result<Self> {
        let ep_path = endpoint_file_path(&options.state_dir, &options.profile);

        if let Ok(ep) = read_endpoint(&ep_path) {
            if ep.allow_loopback == options.allow_loopback
                && ep.safe_mode == options.safe_mode
                && ep.headed == options.headed
                && ep.persist == options.persist
                && ep.cdp_url == options.cdp_url
                && ping_endpoint(&ep).await.is_ok()
            {
                return Ok(Self {
                    options,
                    endpoint: ep,
                });
            }
        }

        spawn_daemon(&options)?;

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(ep) = read_endpoint(&ep_path) {
                if ping_endpoint(&ep).await.is_ok() {
                    return Ok(Self {
                        options,
                        endpoint: ep,
                    });
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        Err(BrowError::Daemon(
            "timed out waiting for browrust daemon to start".to_string(),
        ))
    }

    #[must_use]
    pub fn endpoint(&self) -> &DaemonEndpoint {
        &self.endpoint
    }

    pub async fn send(&self, cmd: &DaemonCommand) -> Result<DaemonReply> {
        match send_once(&self.endpoint, cmd).await {
            Ok(reply) => Ok(reply),
            Err(_) => {
                // Retry once by checking the endpoint file (handles daemon restart).
                let ep_path = endpoint_file_path(&self.options.state_dir, &self.options.profile);
                if let Ok(ep) = read_endpoint(&ep_path) {
                    return send_once(&ep, cmd).await;
                }
                Err(BrowError::Daemon(
                    "lost connection to browrust daemon".to_string(),
                ))
            }
        }
    }

    pub async fn browse(&self, request: BrowseRequest) -> Result<BrowseResponse> {
        match self.send(&DaemonCommand::Browse { request }).await? {
            DaemonReply::Browse { response } => Ok(response),
            DaemonReply::Error { message } => Err(BrowError::Daemon(message)),
            other => Err(BrowError::Daemon(format!("unexpected reply: {other:?}"))),
        }
    }

    pub async fn interact(&self, request: InteractRequest) -> Result<InteractResponse> {
        match self.send(&DaemonCommand::Interact { request }).await? {
            DaemonReply::Interact { response } => Ok(*response),
            DaemonReply::Error { message } => Err(BrowError::Daemon(message)),
            other => Err(BrowError::Daemon(format!("unexpected reply: {other:?}"))),
        }
    }

    pub async fn stats(&self) -> Result<DaemonStats> {
        match self.send(&DaemonCommand::Stats).await? {
            DaemonReply::Stats { stats } => Ok(stats),
            DaemonReply::Error { message } => Err(BrowError::Daemon(message)),
            other => Err(BrowError::Daemon(format!("unexpected reply: {other:?}"))),
        }
    }

    pub async fn shutdown(&self) -> Result<()> {
        let _ = send_once(&self.endpoint, &DaemonCommand::Shutdown).await?;
        Ok(())
    }
}

/// Sends a raw command WITHOUT authentication (used in adversarial security tests).
pub async fn send_unauthenticated(port: u16, cmd: &DaemonCommand) -> Result<DaemonReply> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    write_json_line(&mut write_half, cmd).await?;
    read_reply_line(&mut reader).await
}

async fn ping_endpoint(ep: &DaemonEndpoint) -> Result<()> {
    match send_once(ep, &DaemonCommand::Ping).await? {
        DaemonReply::Ok { .. } => Ok(()),
        DaemonReply::Error { message } => Err(BrowError::Auth(message)),
        _ => Err(BrowError::Daemon("unexpected ping reply".to_string())),
    }
}

async fn send_once(ep: &DaemonEndpoint, cmd: &DaemonCommand) -> Result<DaemonReply> {
    let stream = TcpStream::connect(("127.0.0.1", ep.port)).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    // Mandatory first-message bearer token authentication.
    write_json_line(
        &mut write_half,
        &DaemonCommand::Auth {
            token: ep.token.clone(),
        },
    )
    .await?;
    let auth_reply = read_reply_line(&mut reader).await?;
    if !matches!(auth_reply, DaemonReply::Ok { .. }) {
        return Err(BrowError::Auth(format!(
            "daemon auth rejected: {auth_reply:?}"
        )));
    }

    write_json_line(&mut write_half, cmd).await?;
    read_reply_line(&mut reader).await
}

async fn write_json_line(
    write_half: &mut tokio::net::tcp::OwnedWriteHalf,
    cmd: &DaemonCommand,
) -> Result<()> {
    let mut payload =
        serde_json::to_string(cmd).map_err(|e| BrowError::Daemon(format!("encode failed: {e}")))?;
    payload.push('\n');
    write_half.write_all(payload.as_bytes()).await?;
    write_half.flush().await?;
    Ok(())
}

async fn read_reply_line(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<DaemonReply> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Err(BrowError::Daemon("daemon closed connection".to_string()));
    }
    serde_json::from_str(line.trim())
        .map_err(|e| BrowError::Daemon(format!("invalid daemon reply: {e}")))
}

fn spawn_daemon(options: &DaemonLaunchOptions) -> Result<()> {
    let exe = std::env::current_exe()
        .map_err(|e| BrowError::Daemon(format!("cannot locate current executable: {e}")))?;

    let mut cmd = std::process::Command::new(exe);
    cmd.arg("daemon")
        .arg("--profile")
        .arg(&options.profile)
        .arg("--state-dir")
        .arg(&options.state_dir);

    if options.allow_loopback {
        cmd.arg("--allow-loopback");
    }
    if options.allow_private {
        cmd.arg("--allow-private");
    }
    if options.safe_mode {
        cmd.arg("--safe-mode");
    }
    if options.headed {
        cmd.arg("--headed");
    }
    if options.persist {
        cmd.arg("--persist");
    }
    if let Some(ref cdp_url) = options.cdp_url {
        cmd.arg("--cdp-url").arg(cdp_url);
    }
    for h in &options.allow_hosts {
        cmd.arg("--allow-host").arg(h);
    }
    for h in &options.deny_hosts {
        cmd.arg("--deny-host").arg(h);
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }

    cmd.spawn()
        .map_err(|e| BrowError::Daemon(format!("failed to spawn browrust daemon: {e}")))?;
    Ok(())
}
