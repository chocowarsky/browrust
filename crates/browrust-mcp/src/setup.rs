use browrust_cdp::find_browser_binary;
use browrust_core::ProfileManager;
use browrust_daemon::auth::{endpoint_file_path, read_endpoint};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

/// Embedded Agent Skill shipped right inside the `browrust` binary for zero-friction setup.
const EMBEDDED_SKILL_MD: &str = include_str!("../../../skills/browrust/SKILL.md");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientTarget {
    Antigravity,
    ClaudeCode,
    ClaudeDesktop,
    Cursor,
    Windsurf,
    GeminiCli,
    Codex,
}

impl ClientTarget {
    fn id(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::ClaudeCode => "claude-code",
            Self::ClaudeDesktop => "claude-desktop",
            Self::Cursor => "cursor",
            Self::Windsurf => "windsurf",
            Self::GeminiCli => "gemini-cli",
            Self::Codex => "codex",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Antigravity => "Antigravity",
            Self::ClaudeCode => "Claude Code",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::Cursor => "Cursor",
            Self::Windsurf => "Windsurf",
            Self::GeminiCli => "Gemini CLI",
            Self::Codex => "Codex CLI",
        }
    }

    fn all() -> &'static [ClientTarget] {
        &[
            Self::Antigravity,
            Self::ClaudeCode,
            Self::ClaudeDesktop,
            Self::Cursor,
            Self::Windsurf,
            Self::GeminiCli,
            Self::Codex,
        ]
    }
}

#[derive(Debug, Clone)]
pub struct SetupOptions {
    pub client: String,
    pub profile: String,
    pub persist: bool,
    pub headed: bool,
    pub safe_mode: bool,
    pub dry_run: bool,
    pub no_skill: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub version: String,
    pub binary_path: String,
    pub checks: Vec<DoctorCheck>,
    pub all_ok: bool,
}

/// Automatically configures MCP client config files and installs `SKILL.md`.
/// Never touches `~/.gemini/config/config.json`.
pub fn cmd_setup(opts: SetupOptions) -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let exe_str = exe.display().to_string();
    let targets = resolve_targets(&opts.client)?;

    if targets.is_empty() {
        println!("No known AI clients detected automatically.");
        println!("Specify one explicitly, e.g.: browrust setup --client antigravity");
        println!("Or add this MCP entry manually:");
        println!(
            "{}",
            serde_json::to_string_pretty(&build_mcp_entry(&exe_str, &opts))?
        );
        return Ok(());
    }

    let entry = build_mcp_entry(&exe_str, &opts);
    let mut configured = 0usize;

    for target in targets {
        if let Some(cfg_path) = client_config_path(target) {
            let result = if target == ClientTarget::Codex {
                update_codex_toml(&cfg_path, &exe_str, &opts)
            } else {
                merge_mcp_json(&cfg_path, &entry, opts.dry_run)
            };

            match result {
                Ok(action) => {
                    println!(
                        "[{}] {:<15} {} ({})",
                        if opts.dry_run { "DRY" } else { "OK " },
                        target.label(),
                        cfg_path.display(),
                        action
                    );
                    configured += 1;
                }
                Err(e) => {
                    println!("[ERR] {:<15} {}: {e}", target.label(), cfg_path.display());
                }
            }
        }

        if !opts.no_skill {
            if let Some(skill_path) = client_skill_path(target) {
                if opts.dry_run {
                    println!(
                        "[DRY] {:<15} {} (would write SKILL.md)",
                        format!("{} skill", target.label()),
                        skill_path.display()
                    );
                } else {
                    if let Some(parent) = skill_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&skill_path, EMBEDDED_SKILL_MD)?;
                    println!(
                        "[OK ] {:<15} {} (installed SKILL.md)",
                        format!("{} skill", target.label()),
                        skill_path.display()
                    );
                }
            }
        }
    }

    if !opts.dry_run && configured > 0 {
        println!("\nbrowrust MCP configured for {configured} client(s).");
        println!("Reload/restart your AI client if needed, then run: browrust doctor");
    }
    Ok(())
}

/// Runs a complete local health check covering binary, browser, profiles, daemon,
/// live MCP stdio handshake (`initialize` + `tools/list`), and installed AI clients.
pub async fn cmd_doctor(state_dir: &Path, profile: &str, json_out: bool) -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let mut checks = Vec::new();

    // 1. Binary check
    checks.push(DoctorCheck {
        name: "binary".to_string(),
        ok: true,
        detail: format!(
            "browrust v{} at {}",
            env!("CARGO_PKG_VERSION"),
            exe.display()
        ),
    });

    // 2. Chrome/Chromium binary check
    match find_browser_binary() {
        Some(bin) => checks.push(DoctorCheck {
            name: "browser".to_string(),
            ok: true,
            detail: format!("found {}", bin.display()),
        }),
        None => checks.push(DoctorCheck {
            name: "browser".to_string(),
            ok: false,
            detail: "no Chrome/Chromium/Edge/Brave found (set BROWRUST_CHROME_PATH)".to_string(),
        }),
    }

    // 3. Profiles check
    let mgr = ProfileManager::new(state_dir.join("profiles"));
    match mgr.list() {
        Ok(list) => {
            let names: Vec<String> = list.iter().map(|p| p.meta.name.clone()).collect();
            let detail = if names.is_empty() {
                format!(
                    "state dir ready ({}), 0 persistent profiles",
                    state_dir.display()
                )
            } else {
                format!(
                    "{} persistent profile(s): {}",
                    names.len(),
                    names.join(", ")
                )
            };
            checks.push(DoctorCheck {
                name: "profiles".to_string(),
                ok: true,
                detail,
            });
        }
        Err(e) => checks.push(DoctorCheck {
            name: "profiles".to_string(),
            ok: false,
            detail: format!("failed listing profiles: {e}"),
        }),
    }

    // 4. Active daemon check (informational)
    let ep_path = endpoint_file_path(state_dir, profile);
    let daemon_detail = match read_endpoint(&ep_path) {
        Ok(ep) => format!(
            "running (pid={}, port={}, persist={}, safe_mode={})",
            ep.pid, ep.port, ep.persist, ep.safe_mode
        ),
        Err(_) => "idle (spawns lazily on first browse/interact call)".to_string(),
    };
    checks.push(DoctorCheck {
        name: "daemon".to_string(),
        ok: true,
        detail: daemon_detail,
    });

    // 5. Live MCP stdio handshake self-test
    match mcp_self_test(&exe).await {
        Ok(detail) => checks.push(DoctorCheck {
            name: "mcp_handshake".to_string(),
            ok: true,
            detail,
        }),
        Err(e) => checks.push(DoctorCheck {
            name: "mcp_handshake".to_string(),
            ok: false,
            detail: format!("failed: {e}"),
        }),
    }

    // 6. Client configs & SKILL.md check
    let mut configured_clients = Vec::new();
    for t in ClientTarget::all() {
        if let Some(p) = client_config_path(*t) {
            if let Ok(raw) = tokio::fs::read_to_string(&p).await {
                if raw.contains("\"browrust\"") || raw.contains("[mcp_servers.browrust]") {
                    configured_clients.push(t.id().to_string());
                }
            }
        }
    }
    checks.push(DoctorCheck {
        name: "clients".to_string(),
        ok: true,
        detail: if configured_clients.is_empty() {
            "none yet (run: browrust setup --client auto)".to_string()
        } else {
            format!("configured: {}", configured_clients.join(", "))
        },
    });

    let all_ok = checks.iter().all(|c| c.ok);
    let report = DoctorReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        binary_path: exe.display().to_string(),
        checks,
        all_ok,
    };

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("browrust doctor (v{})", report.version);
        println!("------------------------------------------------------------");
        for c in &report.checks {
            let tag = if c.ok { "OK  " } else { "FAIL" };
            println!("[{tag}] {:<14} {}", c.name, c.detail);
        }
        println!("------------------------------------------------------------");
        if all_ok {
            println!("All checks passed.");
        } else {
            println!("Some checks failed. See details above.");
        }
    }

    if !all_ok {
        std::process::exit(1);
    }
    Ok(())
}

async fn mcp_self_test(exe: &Path) -> anyhow::Result<String> {
    let mut child = Command::new(exe)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("missing stdin"))?;
    let mut stdout = BufReader::new(
        child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("missing stdout"))?,
    );

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "browrust-doctor", "version": env!("CARGO_PKG_VERSION") }
        }
    });
    stdin.write_all(format!("{init_req}\n").as_bytes()).await?;
    stdin.flush().await?;
    let mut line = String::new();
    stdout.read_line(&mut line).await?;
    let init_resp: Value = serde_json::from_str(line.trim())?;
    let server_name = init_resp
        .pointer("/result/serverInfo/name")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();

    let list_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
    stdin.write_all(format!("{list_req}\n").as_bytes()).await?;
    stdin.flush().await?;
    line.clear();
    stdout.read_line(&mut line).await?;
    let list_resp: Value = serde_json::from_str(line.trim())?;
    let tool_names: Vec<String> = list_resp
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|t| t.get("name").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    drop(stdin);
    let _ = child.kill().await;
    let _ = child.wait().await;

    if tool_names.len() != 2 {
        anyhow::bail!("expected 2 frozen tools, got {:?}", tool_names);
    }
    Ok(format!(
        "server={server_name}, tools={}",
        tool_names.join(", ")
    ))
}

fn build_mcp_entry(exe: &str, opts: &SetupOptions) -> Value {
    let mut args = vec!["mcp".to_string()];
    if opts.safe_mode {
        args.push("--safe-mode".to_string());
    }
    if opts.persist {
        args.push("--persist".to_string());
        if opts.profile != "default" {
            args.push("--profile".to_string());
            args.push(opts.profile.clone());
        }
    }
    if opts.headed {
        args.push("--headed".to_string());
    }
    json!({
        "command": exe,
        "args": args
    })
}

fn resolve_targets(raw: &str) -> anyhow::Result<Vec<ClientTarget>> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => {
            let mut found = Vec::new();
            for t in ClientTarget::all() {
                if let Some(p) = client_config_path(*t) {
                    if p.exists() || p.parent().is_some_and(Path::exists) {
                        found.push(*t);
                    }
                }
            }
            Ok(found)
        }
        "all" => Ok(ClientTarget::all().to_vec()),
        "antigravity" => Ok(vec![ClientTarget::Antigravity]),
        "claude-code" | "claude_code" => Ok(vec![ClientTarget::ClaudeCode]),
        "claude-desktop" | "claude_desktop" => Ok(vec![ClientTarget::ClaudeDesktop]),
        "cursor" => Ok(vec![ClientTarget::Cursor]),
        "windsurf" => Ok(vec![ClientTarget::Windsurf]),
        "gemini-cli" | "gemini" => Ok(vec![ClientTarget::GeminiCli]),
        "codex" => Ok(vec![ClientTarget::Codex]),
        other => anyhow::bail!(
            "unknown client '{other}'. Expected one of: auto, all, antigravity, claude-code, claude-desktop, cursor, windsurf, gemini-cli, codex"
        ),
    }
}

fn client_config_path(target: ClientTarget) -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    match target {
        ClientTarget::Antigravity => Some(home.join(".gemini/config/mcp_config.json")),
        ClientTarget::ClaudeCode => Some(home.join(".claude.json")),
        ClientTarget::ClaudeDesktop => {
            #[cfg(windows)]
            {
                dirs::config_dir().map(|d| d.join("Claude/claude_desktop_config.json"))
            }
            #[cfg(target_os = "macos")]
            {
                Some(home.join("Library/Application Support/Claude/claude_desktop_config.json"))
            }
            #[cfg(target_os = "linux")]
            {
                dirs::config_dir().map(|d| d.join("Claude/claude_desktop_config.json"))
            }
        }
        ClientTarget::Cursor => Some(home.join(".cursor/mcp.json")),
        ClientTarget::Windsurf => Some(home.join(".codeium/windsurf/mcp_config.json")),
        ClientTarget::GeminiCli => Some(home.join(".gemini/settings.json")),
        ClientTarget::Codex => Some(home.join(".codex/config.toml")),
    }
}

fn client_skill_path(target: ClientTarget) -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    match target {
        ClientTarget::Antigravity => Some(home.join(".gemini/config/skills/browrust/SKILL.md")),
        ClientTarget::ClaudeCode => Some(home.join(".claude/skills/browrust/SKILL.md")),
        _ => None,
    }
}

/// Safely merges `mcpServers.browrust` into a JSON config file without altering sibling entries.
pub fn merge_mcp_json(path: &Path, entry: &Value, dry_run: bool) -> anyhow::Result<String> {
    let (mut root, existed) = if path.exists() {
        let raw = std::fs::read_to_string(path)?;
        let parsed: Value = if raw.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&raw)?
        };
        (parsed, true)
    } else {
        (json!({}), false)
    };

    let obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("config root is not a JSON object"))?;
    if !obj.contains_key("mcpServers") {
        obj.insert("mcpServers".to_string(), Value::Object(Map::new()));
    }
    let servers = obj
        .get_mut("mcpServers")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| anyhow::anyhow!("'mcpServers' is not a JSON object"))?;
    let updated = servers.contains_key("browrust");
    servers.insert("browrust".to_string(), entry.clone());

    if !dry_run {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let encoded = serde_json::to_string_pretty(&root)?;
        std::fs::write(path, format!("{encoded}\n"))?;
    }

    Ok(match (existed, updated) {
        (false, _) => "created".to_string(),
        (true, true) => "updated".to_string(),
        (true, false) => "added".to_string(),
    })
}

fn update_codex_toml(path: &Path, exe: &str, opts: &SetupOptions) -> anyhow::Result<String> {
    let mut args = vec!["\"mcp\"".to_string()];
    if opts.safe_mode {
        args.push("\"--safe-mode\"".to_string());
    }
    if opts.persist {
        args.push("\"--persist\"".to_string());
        if opts.profile != "default" {
            args.push("\"--profile\"".to_string());
            args.push(format!("\"{}\"", opts.profile));
        }
    }
    if opts.headed {
        args.push("\"--headed\"".to_string());
    }
    let escaped_exe = exe.replace('\\', "\\\\");
    let block = format!(
        "\n[mcp_servers.browrust]\ncommand = \"{escaped_exe}\"\nargs = [{}]\n",
        args.join(", ")
    );

    let existing = if path.exists() {
        std::fs::read_to_string(path)?
    } else {
        String::new()
    };

    let (next, action) = if let Some(start) = existing.find("[mcp_servers.browrust]") {
        let tail = &existing[start + "[mcp_servers.browrust]".len()..];
        let end = tail.find("\n[").map_or(existing.len(), |i| {
            start + "[mcp_servers.browrust]".len() + i
        });
        let mut s = String::new();
        s.push_str(existing[..start].trim_end());
        s.push('\n');
        s.push_str(&block);
        s.push_str(&existing[end..]);
        (s, "updated".to_string())
    } else {
        let mut s = existing;
        s.push_str(&block);
        (
            s,
            if path.exists() { "added" } else { "created" }.to_string(),
        )
    };

    if !opts.dry_run {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, next)?;
    }
    Ok(action)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn merge_mcp_json_preserves_existing_servers() {
        let tmp = TempDir::new().unwrap();
        let cfg = tmp.path().join("mcp_config.json");
        std::fs::write(
            &cfg,
            r#"{
  "mcpServers": {
    "other": { "command": "other-bin", "args": ["--flag"] }
  }
}"#,
        )
        .unwrap();

        let entry = json!({ "command": "browrust", "args": ["mcp", "--safe-mode"] });
        let action_dry = merge_mcp_json(&cfg, &entry, true).unwrap();
        assert_eq!(action_dry, "added");
        assert!(!std::fs::read_to_string(&cfg).unwrap().contains("browrust"));

        let action = merge_mcp_json(&cfg, &entry, false).unwrap();
        assert_eq!(action, "added");

        let parsed: Value = serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(parsed["mcpServers"]["other"]["command"], "other-bin");
        assert_eq!(parsed["mcpServers"]["browrust"]["command"], "browrust");
    }
}
