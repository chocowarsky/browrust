use browrust_core::{BrowseMode, BrowseRequest};
use browrust_daemon::{
    auth::default_state_dir,
    client::{DaemonClient, DaemonLaunchOptions},
    run_daemon, DaemonConfig,
};
use browrust_mcp::{bench, demo, mcp, profile_cmd, setup};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "browrust",
    version,
    about = "Security-hardened, 3-tier adaptive Rust MCP browser engine for AI agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the frozen 2-tool MCP server over stdio.
    Mcp {
        #[arg(long, default_value = "default")]
        profile: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        allow_loopback: bool,
        #[arg(long)]
        allow_private: bool,
        #[arg(long)]
        safe_mode: bool,
        #[arg(long)]
        headed: bool,
        /// Use a persistent Chrome profile directory so cookies & logins survive restarts.
        #[arg(long)]
        persist: bool,
        /// Attach to an already-running Chrome DevTools endpoint (loopback validated).
        #[arg(long)]
        cdp_url: Option<String>,
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        #[arg(long = "deny-host")]
        deny_hosts: Vec<String>,
    },
    /// Run the shared warm browser daemon (spawned automatically by `browrust mcp`).
    Daemon {
        #[arg(long, default_value = "default")]
        profile: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        allow_loopback: bool,
        #[arg(long)]
        allow_private: bool,
        #[arg(long)]
        safe_mode: bool,
        #[arg(long)]
        headed: bool,
        #[arg(long)]
        persist: bool,
        #[arg(long)]
        cdp_url: Option<String>,
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        #[arg(long = "deny-host")]
        deny_hosts: Vec<String>,
        #[arg(long, default_value_t = 600)]
        idle_secs: u64,
    },
    /// Fetch one or more URLs directly via the shared daemon and print semantic output.
    Fetch {
        urls: Vec<String>,
        #[arg(long, default_value = "default")]
        profile: String,
        #[arg(long, default_value = "cli")]
        session: String,
        #[arg(long)]
        force_browser: bool,
        #[arg(long)]
        allow_loopback: bool,
        #[arg(long)]
        safe_mode: bool,
        #[arg(long)]
        headed: bool,
        #[arg(long)]
        persist: bool,
        #[arg(long)]
        cdp_url: Option<String>,
        #[arg(long)]
        include_diagnostics: bool,
        #[arg(long)]
        json: bool,
    },
    /// Manage persistent browser profiles, cookies, and manual account sign-ins.
    Profile {
        #[command(subcommand)]
        action: ProfileCommands,
    },
    /// Auto-configure AI clients (Antigravity, Claude Code, Cursor, Windsurf, Gemini CLI, Codex) and install SKILL.md.
    Setup {
        #[arg(long, default_value = "auto")]
        client: String,
        #[arg(long, default_value = "default")]
        profile: String,
        #[arg(long)]
        persist: bool,
        #[arg(long)]
        headed: bool,
        #[arg(long)]
        no_safe_mode: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        no_skill: bool,
    },
    /// Run health checks (binary, browser, profiles, daemon, live MCP handshake, clients).
    Doctor {
        #[arg(long, default_value = "default")]
        profile: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run a visible live Chrome demo clicking links and navigating back.
    Demo {
        url: String,
        #[arg(long, default_value_t = 2)]
        cycles: usize,
        #[arg(long, default_value_t = 1800)]
        delay_ms: u64,
        #[arg(long)]
        allow_loopback: bool,
        #[arg(long)]
        safe_mode: bool,
    },
    /// Run the real local 8-trap & multi-server RSS benchmark suite.
    Bench {
        #[arg(long)]
        json: bool,
    },
    /// Gracefully shut down the running daemon and its shared Chrome process.
    Shutdown {
        #[arg(long, default_value = "default")]
        profile: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum ProfileCommands {
    /// List all persistent profiles.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create a named persistent browser profile with optional security policy.
    Create {
        name: String,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        safe_mode: Option<bool>,
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        #[arg(long = "deny-host")]
        deny_hosts: Vec<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Open a clean visible Chrome window so the owner signs into Google/GitHub/etc. once.
    Login {
        name: String,
        #[arg(default_value = "https://accounts.google.com")]
        url: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Export cookies as Playwright-compatible storageState JSON.
    ExportState {
        name: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Import Playwright-compatible storageState JSON cookies into a profile.
    ImportState {
        name: String,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Delete a persistent profile and all stored browser data.
    Delete {
        name: String,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // MCP uses stdout strictly for JSON-RPC frames, so logs always go to stderr.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .try_init();

    match cli.command {
        Commands::Mcp {
            profile,
            state_dir,
            allow_loopback,
            allow_private,
            safe_mode,
            headed,
            persist,
            cdp_url,
            allow_hosts,
            deny_hosts,
        } => {
            mcp::run_mcp_stdio(DaemonLaunchOptions {
                profile,
                state_dir: state_dir.unwrap_or_else(default_state_dir),
                allow_loopback,
                allow_private,
                safe_mode,
                headed,
                persist,
                cdp_url,
                allow_hosts,
                deny_hosts,
            })
            .await?;
        }
        Commands::Daemon {
            profile,
            state_dir,
            allow_loopback,
            allow_private,
            safe_mode,
            headed,
            persist,
            cdp_url,
            allow_hosts,
            deny_hosts,
            idle_secs,
        } => {
            run_daemon(DaemonConfig {
                profile,
                state_dir: state_dir.unwrap_or_else(default_state_dir),
                allow_loopback,
                allow_private,
                safe_mode,
                headed,
                persist,
                cdp_url,
                allow_hosts,
                deny_hosts,
                idle_timeout: Duration::from_secs(idle_secs),
            })
            .await?;
        }
        Commands::Fetch {
            urls,
            profile,
            session,
            force_browser,
            allow_loopback,
            safe_mode,
            headed,
            persist,
            cdp_url,
            include_diagnostics,
            json,
        } => {
            let client = DaemonClient::connect_or_spawn(DaemonLaunchOptions {
                profile,
                allow_loopback,
                safe_mode,
                headed,
                persist,
                cdp_url,
                ..DaemonLaunchOptions::default()
            })
            .await?;
            let resp = client
                .browse(BrowseRequest {
                    urls,
                    session_id: session,
                    mode: BrowseMode::Semantic,
                    force_browser,
                    delta: true,
                    cache: true,
                    include_raw_headers: false,
                    include_diagnostics,
                })
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                for p in &resp.pages {
                    println!(
                        "=== {} [{}] ({} ms) ===",
                        p.final_url, p.tier_used, p.duration_ms
                    );
                    if let Some(ref e) = p.error {
                        println!("ERROR: {e}");
                    } else {
                        println!("{}", p.content);
                    }
                }
            }
        }
        Commands::Profile { action } => match action {
            ProfileCommands::List { state_dir, json } => {
                profile_cmd::cmd_list(&state_dir.unwrap_or_else(default_state_dir), json)?;
            }
            ProfileCommands::Create {
                name,
                description,
                safe_mode,
                allow_hosts,
                deny_hosts,
                state_dir,
            } => {
                profile_cmd::cmd_create(
                    &state_dir.unwrap_or_else(default_state_dir),
                    &name,
                    description,
                    safe_mode,
                    allow_hosts,
                    deny_hosts,
                )?;
            }
            ProfileCommands::Login {
                name,
                url,
                state_dir,
            } => {
                profile_cmd::cmd_login(&state_dir.unwrap_or_else(default_state_dir), &name, &url)
                    .await?;
            }
            ProfileCommands::ExportState {
                name,
                out,
                state_dir,
            } => {
                profile_cmd::cmd_export_state(
                    &state_dir.unwrap_or_else(default_state_dir),
                    &name,
                    &out,
                )
                .await?;
            }
            ProfileCommands::ImportState {
                name,
                input,
                state_dir,
            } => {
                profile_cmd::cmd_import_state(
                    &state_dir.unwrap_or_else(default_state_dir),
                    &name,
                    &input,
                )
                .await?;
            }
            ProfileCommands::Delete {
                name,
                yes,
                state_dir,
            } => {
                profile_cmd::cmd_delete(&state_dir.unwrap_or_else(default_state_dir), &name, yes)
                    .await?;
            }
        },
        Commands::Setup {
            client,
            profile,
            persist,
            headed,
            no_safe_mode,
            dry_run,
            no_skill,
        } => {
            setup::cmd_setup(setup::SetupOptions {
                client,
                profile,
                persist,
                headed,
                safe_mode: !no_safe_mode,
                dry_run,
                no_skill,
            })?;
        }
        Commands::Doctor {
            profile,
            state_dir,
            json,
        } => {
            setup::cmd_doctor(&state_dir.unwrap_or_else(default_state_dir), &profile, json).await?;
        }
        Commands::Demo {
            url,
            cycles,
            delay_ms,
            allow_loopback,
            safe_mode,
        } => {
            demo::run_live_demo(&url, cycles, delay_ms, allow_loopback, safe_mode).await?;
        }
        Commands::Bench { json } => {
            let report = bench::run_benchmark().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                bench::print_report(&report);
            }
            if report.traps_passed != report.traps_total || report.total_misclicks > 0 {
                std::process::exit(1);
            }
        }
        Commands::Shutdown { profile, state_dir } => {
            let opts = DaemonLaunchOptions {
                profile,
                state_dir: state_dir.unwrap_or_else(default_state_dir),
                ..DaemonLaunchOptions::default()
            };
            let ep_path = browrust_daemon::auth::endpoint_file_path(&opts.state_dir, &opts.profile);
            if let Ok(ep) = browrust_daemon::auth::read_endpoint(&ep_path) {
                let _ =
                    browrust_daemon::client::DaemonClient::connect_or_spawn(DaemonLaunchOptions {
                        allow_loopback: ep.allow_loopback,
                        safe_mode: ep.safe_mode,
                        headed: ep.headed,
                        persist: ep.persist,
                        cdp_url: ep.cdp_url,
                        ..opts
                    })
                    .await?
                    .shutdown()
                    .await;
                println!("browrust daemon stopped");
            } else {
                println!("no active browrust daemon found");
            }
        }
    }

    Ok(())
}
