use browrust_cdp::{launch_login_window, BrowserManager, ChromeLaunchOptions};
use browrust_core::{ProfileManager, ScopeGate, SsrfGuard, SsrfPolicy};
use browrust_daemon::auth::{endpoint_file_path, read_endpoint};
use browrust_daemon::client::{DaemonClient, DaemonLaunchOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Lists all persistent profiles stored under `state_dir/profiles`.
pub fn cmd_list(state_dir: &Path, json_out: bool) -> anyhow::Result<()> {
    let mgr = ProfileManager::new(state_dir.join("profiles"));
    let profiles = mgr.list()?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&profiles)?);
        return Ok(());
    }
    if profiles.is_empty() {
        println!(
            "No persistent profiles found in {}",
            mgr.root_dir().display()
        );
        println!("Create one with: browrust profile create work --description \"Work account\"");
        return Ok(());
    }
    println!(
        "{:<18} {:<10} {:<10} {:<10} DESCRIPTION",
        "NAME", "COOKIES", "SAFE_MODE", "SIZE_MB"
    );
    for p in profiles {
        let cookies = if p.has_cookies_db { "yes" } else { "empty" };
        let safe = match p.meta.safe_mode {
            Some(true) => "on",
            Some(false) => "off",
            None => "inherit",
        };
        let mb = p.size_bytes as f64 / (1024.0 * 1024.0);
        let desc = p.meta.description.unwrap_or_default();
        println!(
            "{:<18} {:<10} {:<10} {:<10.2} {}",
            p.meta.name, cookies, safe, mb, desc
        );
    }
    Ok(())
}

/// Creates a new persistent profile with optional per-profile security policy.
pub fn cmd_create(
    state_dir: &Path,
    name: &str,
    description: Option<String>,
    safe_mode: Option<bool>,
    allow_hosts: Vec<String>,
    deny_hosts: Vec<String>,
) -> anyhow::Result<()> {
    let mgr = ProfileManager::new(state_dir.join("profiles"));
    let meta = mgr.create(name, description, safe_mode, allow_hosts, deny_hosts)?;
    let chrome_dir = mgr.chrome_user_data_dir(&meta.name)?;
    println!("Created persistent profile '{}'", meta.name);
    println!("  Data dir : {}", chrome_dir.display());
    println!(
        "  Next step: browrust profile login {} https://accounts.google.com",
        meta.name
    );
    Ok(())
}

/// Stops any active daemon holding the profile lock and opens a clean visible Chrome window
/// so the owner can sign into Google, GitHub, Notion, etc. once manually.
pub async fn cmd_login(state_dir: &Path, name: &str, url: &str) -> anyhow::Result<()> {
    let mgr = ProfileManager::new(state_dir.join("profiles"));
    let (meta, chrome_dir) = mgr.get_or_create(name)?;

    stop_daemon_for_profile(state_dir, &meta.name).await;

    println!(
        "Opening clean Chrome window for profile '{}' -> {url}",
        meta.name
    );
    println!("Sign in manually (including any 2FA/CAPTCHA), then close the Chrome window.");
    launch_login_window(&chrome_dir, url).await?;

    let has_cookies = chrome_dir.join("Default/Network/Cookies").exists()
        || chrome_dir.join("Default/Cookies").exists();
    println!("Profile '{}' sign-in window closed.", meta.name);
    println!(
        "  Cookies DB present: {}",
        if has_cookies { "yes" } else { "no" }
    );
    println!(
        "  Reuse with CLI    : browrust fetch --persist --profile {} <url>",
        meta.name
    );
    println!(
        "  Reuse with MCP    : browrust setup --client auto --persist --profile {}",
        meta.name
    );
    Ok(())
}

/// Exports cookies from a persistent profile as Playwright-compatible `storageState` JSON.
pub async fn cmd_export_state(state_dir: &Path, name: &str, out: &Path) -> anyhow::Result<()> {
    let mgr = ProfileManager::new(state_dir.join("profiles"));
    let (meta, chrome_dir) = mgr.get_or_create(name)?;
    stop_daemon_for_profile(state_dir, &meta.name).await;

    let browser = build_temp_manager(state_dir, chrome_dir);
    let state = browser.export_storage_state().await?;
    browser.shutdown().await;

    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }
    let encoded = serde_json::to_string_pretty(&state)?;
    tokio::fs::write(out, encoded).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600)).await;
    }

    let count = state
        .get("cookies")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    println!(
        "Exported {count} cookie(s) from profile '{}' to {}",
        meta.name,
        out.display()
    );
    Ok(())
}

/// Imports Playwright-compatible `storageState` cookies into a persistent profile.
pub async fn cmd_import_state(state_dir: &Path, name: &str, input: &Path) -> anyhow::Result<()> {
    let raw = tokio::fs::read_to_string(input).await?;
    let state: serde_json::Value = serde_json::from_str(&raw)?;

    let mgr = ProfileManager::new(state_dir.join("profiles"));
    let (meta, chrome_dir) = mgr.get_or_create(name)?;
    stop_daemon_for_profile(state_dir, &meta.name).await;

    let browser = build_temp_manager(state_dir, chrome_dir);
    let count = browser.import_storage_state(&state).await?;
    browser.shutdown().await;

    println!("Imported {count} cookie(s) into profile '{}'", meta.name);
    Ok(())
}

/// Stops any active daemon for `name` and deletes its persistent profile directory.
pub async fn cmd_delete(state_dir: &Path, name: &str, yes: bool) -> anyhow::Result<()> {
    if !yes {
        anyhow::bail!("Refusing to delete profile '{name}' without --yes confirmation.");
    }
    let mgr = ProfileManager::new(state_dir.join("profiles"));
    let _ = mgr.profile_dir(name)?;
    stop_daemon_for_profile(state_dir, name).await;
    mgr.delete(name)?;
    println!("Deleted persistent profile '{name}'.");
    Ok(())
}

async fn stop_daemon_for_profile(state_dir: &Path, profile: &str) {
    let ep_path = endpoint_file_path(state_dir, profile);
    if let Ok(ep) = read_endpoint(&ep_path) {
        if let Ok(client) = DaemonClient::connect_or_spawn(DaemonLaunchOptions {
            profile: profile.to_string(),
            state_dir: state_dir.to_path_buf(),
            allow_loopback: ep.allow_loopback,
            safe_mode: ep.safe_mode,
            headed: ep.headed,
            persist: ep.persist,
            cdp_url: ep.cdp_url,
            ..DaemonLaunchOptions::default()
        })
        .await
        {
            let _ = client.shutdown().await;
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    }
}

fn build_temp_manager(state_dir: &Path, chrome_dir: PathBuf) -> BrowserManager {
    let ssrf = Arc::new(SsrfGuard::new(SsrfPolicy::default()));
    let scope = Arc::new(ScopeGate::allow_all());
    BrowserManager::new_with_config(
        ssrf,
        scope,
        ChromeLaunchOptions {
            headed: false,
            user_data_dir: Some(chrome_dir),
            cdp_url: None,
            login_mode: false,
        },
        state_dir.join("screenshots"),
    )
}
