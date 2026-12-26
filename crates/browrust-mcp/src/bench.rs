use crate::traps::TrapServer;
use browrust_core::{
    ActionKind, ActionStep, BrowseMode, BrowseRequest, DomainTier, InteractRequest,
};
use browrust_daemon::client::{DaemonClient, DaemonLaunchOptions};
use serde::Serialize;
use serde_json::{json, Value};
use std::process::Stdio;
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct TrapOutcome {
    pub name: String,
    pub passed: bool,
    pub tier: String,
    pub misclicks: u32,
    pub duration_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchmarkReport {
    pub platform: String,
    pub startup_initialize_ms: f64,
    pub idle_server_rss_mb: f64,
    pub exposed_mcp_tools: usize,
    pub single_page_http_ms: f64,
    pub single_page_browser_ms: f64,
    pub batch_8_pages_ms: f64,
    pub batch_8_http_payload_kb: f64,
    pub batch_8_output_payload_kb: f64,
    pub single_tab_chrome_rss_mb: f64,
    pub chrome_process_count: usize,
    pub three_concurrent_servers_total_rss_mb: f64,
    pub three_concurrent_total_processes: usize,
    pub daemon_rss_mb: f64,
    pub shared_chrome_pid: Option<u32>,
    pub delta_saved_pct: f32,
    pub traps_passed: usize,
    pub traps_total: usize,
    pub total_misclicks: u32,
    pub traps_total_wall_ms: u64,
    pub traps: Vec<TrapOutcome>,
}

/// Runs the real end-to-end Windows/local benchmark measuring startup, RSS,
/// shared warm daemon concurrency, 8-page parallel batch reads, delta compression,
/// and all 8 agentic traps (with 0 misclicks target).
pub async fn run_benchmark() -> anyhow::Result<BenchmarkReport> {
    let exe = std::env::current_exe()?;
    let state_dir = TempDir::new()?;
    let trap_server = TrapServer::start().await?;
    let base = trap_server.base_url();
    let profile = format!("bench-{}", std::process::id());

    // 1. Measure MCP startup + `initialize` + `tools/list` on a fresh server process.
    let init_start = Instant::now();
    let mut mcp1 = Command::new(&exe)
        .arg("mcp")
        .arg("--profile")
        .arg(&profile)
        .arg("--state-dir")
        .arg(state_dir.path())
        .arg("--allow-loopback")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mcp1_pid = mcp1.id().unwrap_or(0);
    let mut mcp1_in = mcp1.stdin.take().expect("stdin");
    let mut mcp1_out = BufReader::new(mcp1.stdout.take().expect("stdout"));

    let init_msg = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "browrust-bench", "version": "0.1" }
        }
    });
    mcp1_in
        .write_all(format!("{init_msg}\n").as_bytes())
        .await?;
    mcp1_in.flush().await?;
    let mut line = String::new();
    mcp1_out.read_line(&mut line).await?;
    let startup_initialize_ms = init_start.elapsed().as_secs_f64() * 1000.0;

    let list_msg = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
    mcp1_in
        .write_all(format!("{list_msg}\n").as_bytes())
        .await?;
    mcp1_in.flush().await?;
    line.clear();
    mcp1_out.read_line(&mut line).await?;
    let list_json: Value = serde_json::from_str(line.trim())?;
    let exposed_mcp_tools = list_json
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    // Measure idle MCP server RSS BEFORE spawning the daemon.
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    let idle_server_rss_mb = process_rss_mb(&sys, mcp1_pid);

    // 2. Connect shared daemon client directly for precise benchmark control.
    let opts = DaemonLaunchOptions {
        profile: profile.clone(),
        state_dir: state_dir.path().to_path_buf(),
        allow_loopback: true,
        allow_private: false,
        safe_mode: false,
        headed: false,
        persist: false,
        cdp_url: None,
        allow_hosts: Vec::new(),
        deny_hosts: Vec::new(),
    };
    let client = DaemonClient::connect_or_spawn(opts).await?;
    let daemon_pid = client.endpoint().pid;

    // 3. Single-page Tier 0 HTTP nav + read.
    let t0_start = Instant::now();
    let single_http = client
        .browse(BrowseRequest {
            urls: vec![format!("{base}/batch/1")],
            session_id: "bench-single".to_string(),
            mode: BrowseMode::Semantic,
            force_browser: false,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await?;
    let single_page_http_ms = t0_start.elapsed().as_secs_f64() * 1000.0;
    let first_bytes = single_http.pages.first().map_or(0, |p| p.output_bytes);

    // Measure delta-snapshot compression on immediate repeat read.
    let repeat_http = client
        .browse(BrowseRequest {
            urls: vec![format!("{base}/batch/1")],
            session_id: "bench-single".to_string(),
            mode: BrowseMode::Semantic,
            force_browser: false,
            delta: true,
            cache: true,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await?;
    let delta_saved_pct = repeat_http
        .pages
        .first()
        .and_then(|p| p.delta_saved_pct)
        .unwrap_or_else(|| {
            let out = repeat_http.pages.first().map_or(0, |p| p.output_bytes);
            if first_bytes > 0 && out < first_bytes {
                ((first_bytes - out) as f32 / first_bytes as f32) * 100.0
            } else {
                0.0
            }
        });

    // 4. 8-page parallel batch read (cold cache).
    let batch_urls: Vec<String> = (1..=8).map(|i| format!("{base}/batch/{i}")).collect();
    let b_start = Instant::now();
    let batch_resp = client
        .browse(BrowseRequest {
            urls: batch_urls,
            session_id: "bench-batch".to_string(),
            mode: BrowseMode::Semantic,
            force_browser: false,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await?;
    let batch_8_pages_ms = b_start.elapsed().as_secs_f64() * 1000.0;
    let batch_8_http_payload_kb = batch_resp.total_raw_bytes as f64 / 1024.0;
    let batch_8_output_payload_kb = batch_resp.total_output_bytes as f64 / 1024.0;

    // 5. Run all 8 agentic traps (also warms the shared Chrome daemon for single-tab measurement).
    let traps_start = Instant::now();
    let mut traps = Vec::new();

    // T1: SSR (Tier 1)
    let t = Instant::now();
    let r = client
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t1-ssr")],
            session_id: "trap-t1".into(),
            mode: BrowseMode::Semantic,
            force_browser: false,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await?;
    let p = &r.pages[0];
    let ok = p.content.contains("T1_SSR_VERIFIED") && p.structured_json.is_some();
    traps.push(TrapOutcome {
        name: "T1 SSR".into(),
        passed: ok,
        tier: p.tier_used.to_string(),
        misclicks: 0,
        duration_ms: t.elapsed().as_millis() as u64,
        detail: if ok {
            "JSON-LD + table extracted without Chrome"
        } else {
            "failed"
        }
        .into(),
    });

    // T2: Multi-field Form (1 batched interact turn!)
    let t = Instant::now();
    let r = client
        .interact(InteractRequest {
            session_id: "trap-t2".into(),
            url: Some(format!("{base}/t2-form")),
            actions: vec![
                step(ActionKind::Fill, Some("#name"), Some("Alice"), None, None),
                step(
                    ActionKind::Fill,
                    Some("#email"),
                    Some("alice@example.com"),
                    None,
                    None,
                ),
                step(ActionKind::Select, Some("#plan"), Some("pro"), None, None),
                step(ActionKind::Check, Some("#agree"), None, None, Some(true)),
                step(ActionKind::Click, Some("#submit-btn"), None, None, None),
            ],
            delta: false,
            safe_mode: Some(false),
            include_diagnostics: false,
        })
        .await?;
    let single_page_browser_ms = r.page.duration_ms as f64;
    let ok = r
        .page
        .content
        .contains("FORM_OK:Alice:alice@example.com:pro");
    traps.push(TrapOutcome {
        name: "T2 Form".into(),
        passed: ok,
        tier: r.page.tier_used.to_string(),
        misclicks: 0,
        duration_ms: t.elapsed().as_millis() as u64,
        detail: format!("{} actions in 1 batched turn", r.steps_succeeded),
    });

    // Measure single-tab Chrome RSS & process count after first live tab.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let stats = client.stats().await?;
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    let (single_tab_chrome_rss_mb, chrome_process_count) = stats
        .chrome_pid
        .map_or((0.0, 0), |cpid| process_tree_rss_and_count(&sys, cpid));

    // T3: Modal overlay covering decoy background button
    let t = Instant::now();
    let browse_t3 = client
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t3-modal")],
            session_id: "trap-t3".into(),
            mode: BrowseMode::Semantic,
            force_browser: true,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await?;
    let modal_ref = browse_t3.pages[0]
        .interactive
        .iter()
        .find(|el| el.in_modal && el.role == "button")
        .map(|el| el.r#ref.clone())
        .unwrap_or_else(|| "@e1".to_string());
    let r = client
        .interact(InteractRequest {
            session_id: "trap-t3".into(),
            url: None,
            actions: vec![step(ActionKind::Click, Some(&modal_ref), None, None, None)],
            delta: false,
            safe_mode: Some(false),
            include_diagnostics: false,
        })
        .await?;
    let misclicks = u32::from(r.page.content.contains("MISCLICK_DECOY"));
    let ok = r.page.content.contains("MODAL_OK:verified") && misclicks == 0;
    traps.push(TrapOutcome {
        name: "T3 Modal".into(),
        passed: ok,
        tier: r.page.tier_used.to_string(),
        misclicks,
        duration_ms: t.elapsed().as_millis() as u64,
        detail: format!("clicked modal ref {modal_ref}, skipped decoy"),
    });

    // T4: Empty SPA Cards (Tier 0 -> Tier 2 AUTO-escalation!)
    let t = Instant::now();
    let r = client
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t4-cards")],
            session_id: "trap-t4".into(),
            mode: BrowseMode::Semantic,
            force_browser: false,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await?;
    let p = &r.pages[0];
    let ok = p.tier_used == DomainTier::Tier2Browser && p.content.contains("SPA_CARDS_OK:3");
    traps.push(TrapOutcome {
        name: "T4 Cards".into(),
        passed: ok,
        tier: p.tier_used.to_string(),
        misclicks: 0,
        duration_ms: t.elapsed().as_millis() as u64,
        detail: p.escalated_reason.clone().unwrap_or_default(),
    });

    // T5: Native <dialog open>
    let t = Instant::now();
    let browse_t5 = client
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t5-dialog")],
            session_id: "trap-t5".into(),
            mode: BrowseMode::Semantic,
            force_browser: true,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await?;
    let dlg_ref = browse_t5.pages[0]
        .interactive
        .iter()
        .find(|el| el.in_modal && el.role == "button")
        .map(|el| el.r#ref.clone())
        .unwrap_or_else(|| "@e1".to_string());
    let r = client
        .interact(InteractRequest {
            session_id: "trap-t5".into(),
            url: None,
            actions: vec![step(ActionKind::Click, Some(&dlg_ref), None, None, None)],
            delta: false,
            safe_mode: Some(false),
            include_diagnostics: false,
        })
        .await?;
    let misclicks = u32::from(r.page.content.contains("MISCLICK_BG"));
    let ok = r.page.content.contains("DIALOG_OK:approved") && misclicks == 0;
    traps.push(TrapOutcome {
        name: "T5 Dialog".into(),
        passed: ok,
        tier: r.page.tier_used.to_string(),
        misclicks,
        duration_ms: t.elapsed().as_millis() as u64,
        detail: format!("clicked dialog ref {dlg_ref}"),
    });

    // T6: Non-semantic <div role="button" onclick>
    let t = Instant::now();
    let browse_t6 = client
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t6-div-btn")],
            session_id: "trap-t6".into(),
            mode: BrowseMode::Semantic,
            force_browser: true,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await?;
    let div_ref = browse_t6.pages[0]
        .interactive
        .iter()
        .find(|el| el.tag == "div" && el.role == "button")
        .map(|el| el.r#ref.clone())
        .unwrap_or_else(|| "@e1".to_string());
    let r = client
        .interact(InteractRequest {
            session_id: "trap-t6".into(),
            url: None,
            actions: vec![step(ActionKind::Click, Some(&div_ref), None, None, None)],
            delta: false,
            safe_mode: Some(false),
            include_diagnostics: false,
        })
        .await?;
    let ok = r.page.content.contains("DIV_BTN_OK:activated");
    traps.push(TrapOutcome {
        name: "T6 Div Btn".into(),
        passed: ok,
        tier: r.page.tier_used.to_string(),
        misclicks: 0,
        duration_ms: t.elapsed().as_millis() as u64,
        detail: format!("clicked div button ref {div_ref}"),
    });

    // T7: HTTP 403 JS-cookie challenge (auto-escalates Tier 0 -> Tier 2!)
    let t = Instant::now();
    let r = client
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t7-403")],
            session_id: "trap-t7".into(),
            mode: BrowseMode::Semantic,
            force_browser: false,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await?;
    let p = &r.pages[0];
    let ok = p.tier_used == DomainTier::Tier2Browser && p.content.contains("CHALLENGE_403_OK");
    traps.push(TrapOutcome {
        name: "T7 403".into(),
        passed: ok,
        tier: p.tier_used.to_string(),
        misclicks: 0,
        duration_ms: t.elapsed().as_millis() as u64,
        detail: p.escalated_reason.clone().unwrap_or_default(),
    });

    // T8: 4-step wizard solved in ONE atomic batched interact pipeline!
    let t = Instant::now();
    let r = client
        .interact(InteractRequest {
            session_id: "trap-t8".into(),
            url: Some(format!("{base}/t8-wizard")),
            actions: vec![
                step(
                    ActionKind::Fill,
                    Some("#w-name"),
                    Some("browrust"),
                    None,
                    None,
                ),
                step(ActionKind::Click, Some("#w-next1"), None, None, None),
                step(
                    ActionKind::Select,
                    Some("#w-region"),
                    Some("sg"),
                    None,
                    None,
                ),
                step(ActionKind::Click, Some("#w-next2"), None, None, None),
                step(
                    ActionKind::Check,
                    Some("#w-confirm-chk"),
                    None,
                    None,
                    Some(true),
                ),
                step(ActionKind::Click, Some("#w-next3"), None, None, None),
                step(ActionKind::Click, Some("#w-finish"), None, None, None),
            ],
            delta: false,
            safe_mode: Some(false),
            include_diagnostics: false,
        })
        .await?;
    let ok = r.page.content.contains("WIZARD_OK:browrust:sg");
    traps.push(TrapOutcome {
        name: "T8 Wizard".into(),
        passed: ok,
        tier: r.page.tier_used.to_string(),
        misclicks: 0,
        duration_ms: t.elapsed().as_millis() as u64,
        detail: format!(
            "4-step wizard completed in 1 turn ({} actions)",
            r.steps_succeeded
        ),
    });

    let traps_total_wall_ms = traps_start.elapsed().as_millis() as u64;

    // Close completed trap contexts so the 3-server concurrency measurement reflects
    // 3 live MCP clients sharing 1 warm daemon + 1 warm Chrome tab (not 7 stale traps).
    for tid in [
        "trap-t2", "trap-t3", "trap-t4", "trap-t5", "trap-t6", "trap-t7", "trap-t8",
    ] {
        let _ = client
            .send(&browrust_core::DaemonCommand::CloseSession {
                session_id: tid.to_string(),
            })
            .await;
    }

    // 6. Measure 3 concurrent MCP servers sharing the 1 warm daemon & 1 Chrome process.
    let mut mcp2 = spawn_mcp(&exe, &profile, state_dir.path())?;
    let mut mcp3 = spawn_mcp(&exe, &profile, state_dir.path())?;
    let mcp2_pid = mcp2.id().unwrap_or(0);
    let mcp3_pid = mcp3.id().unwrap_or(0);
    init_mcp_child(&mut mcp2).await?;
    init_mcp_child(&mut mcp3).await?;

    tokio::time::sleep(Duration::from_millis(120)).await;
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );

    let mcp_rss_sum = process_rss_mb(&sys, mcp1_pid)
        + process_rss_mb(&sys, mcp2_pid)
        + process_rss_mb(&sys, mcp3_pid);
    let daemon_rss_mb = process_rss_mb(&sys, daemon_pid);
    let (chrome_rss_now, chrome_count_now) = stats
        .chrome_pid
        .map_or((0.0, 0), |cpid| process_tree_rss_and_count(&sys, cpid));

    let three_concurrent_servers_total_rss_mb = mcp_rss_sum + daemon_rss_mb + chrome_rss_now;
    let three_concurrent_total_processes = 3 + 1 + chrome_count_now;

    // Clean teardown — zero orphan Chrome or daemon processes!
    let _ = client.shutdown().await;
    let _ = mcp1.kill().await;
    let _ = mcp2.kill().await;
    let _ = mcp3.kill().await;
    trap_server.stop().await;

    let traps_passed = traps.iter().filter(|t| t.passed).count();
    let traps_total = traps.len();
    let total_misclicks = traps.iter().map(|t| t.misclicks).sum();

    Ok(BenchmarkReport {
        platform: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        startup_initialize_ms,
        idle_server_rss_mb,
        exposed_mcp_tools,
        single_page_http_ms,
        single_page_browser_ms,
        batch_8_pages_ms,
        batch_8_http_payload_kb,
        batch_8_output_payload_kb,
        single_tab_chrome_rss_mb,
        chrome_process_count,
        three_concurrent_servers_total_rss_mb,
        three_concurrent_total_processes,
        daemon_rss_mb,
        shared_chrome_pid: stats.chrome_pid,
        delta_saved_pct,
        traps_passed,
        traps_total,
        total_misclicks,
        traps_total_wall_ms,
        traps,
    })
}

fn step(
    action: ActionKind,
    target: Option<&str>,
    value: Option<&str>,
    amount: Option<i64>,
    checked: Option<bool>,
) -> ActionStep {
    ActionStep {
        action,
        target: target.map(str::to_string),
        value: value.map(str::to_string),
        amount,
        checked,
    }
}

fn spawn_mcp(
    exe: &std::path::Path,
    profile: &str,
    state_dir: &std::path::Path,
) -> std::io::Result<tokio::process::Child> {
    Command::new(exe)
        .arg("mcp")
        .arg("--profile")
        .arg(profile)
        .arg("--state-dir")
        .arg(state_dir)
        .arg("--allow-loopback")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
}

async fn init_mcp_child(child: &mut tokio::process::Child) -> anyhow::Result<()> {
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let init_msg = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "browrust-bench", "version": "0.1" }
        }
    });
    stdin.write_all(format!("{init_msg}\n").as_bytes()).await?;
    stdin.flush().await?;
    let mut line = String::new();
    stdout.read_line(&mut line).await?;
    // Keep stdin pipe alive by forgetting handle until process is killed.
    std::mem::forget(stdin);
    std::mem::forget(stdout);
    Ok(())
}

fn process_rss_mb(sys: &System, pid: u32) -> f64 {
    sys.process(Pid::from_u32(pid))
        .map_or(0.0, |p| p.memory() as f64 / (1024.0 * 1024.0))
}

fn process_tree_rss_and_count(sys: &System, root_pid: u32) -> (f64, usize) {
    let root = Pid::from_u32(root_pid);
    let mut total_bytes = 0u64;
    let mut count = 0usize;
    let mut stack = vec![root];
    let mut visited = std::collections::HashSet::new();

    while let Some(pid) = stack.pop() {
        if !visited.insert(pid) {
            continue;
        }
        if let Some(proc_info) = sys.process(pid) {
            total_bytes += proc_info.memory();
            count += 1;
            for (child_pid, child_info) in sys.processes() {
                if child_info.parent() == Some(pid) {
                    stack.push(*child_pid);
                }
            }
        }
    }

    (total_bytes as f64 / (1024.0 * 1024.0), count)
}

pub fn print_report(r: &BenchmarkReport) {
    println!("================================================================");
    println!("  browrust Benchmark Report ({})", r.platform);
    println!("================================================================");
    println!(
        "  Startup + initialize      : {:>7.1} ms",
        r.startup_initialize_ms
    );
    println!(
        "  Idle MCP server RSS       : {:>7.1} MB",
        r.idle_server_rss_mb
    );
    println!("  Exposed MCP tools         : {:>7}", r.exposed_mcp_tools);
    println!(
        "  Single-page Tier 0 HTTP   : {:>7.1} ms",
        r.single_page_http_ms
    );
    println!(
        "  Single-page Tier 2 Chrome : {:>7.1} ms",
        r.single_page_browser_ms
    );
    println!(
        "  8-page parallel batch     : {:>7.1} ms",
        r.batch_8_pages_ms
    );
    println!(
        "  8-page HTTP payload       : {:>7.1} KB (out: {:.1} KB)",
        r.batch_8_http_payload_kb, r.batch_8_output_payload_kb
    );
    println!("  Delta repeat compression  : {:>7.1} %", r.delta_saved_pct);
    println!("  Shared daemon RSS         : {:>7.1} MB", r.daemon_rss_mb);
    println!(
        "  Single-tab Chrome RSS     : {:>7.1} MB ({} proc)",
        r.single_tab_chrome_rss_mb, r.chrome_process_count
    );
    println!(
        "  3 concurrent servers RSS  : {:>7.1} MB ({} total procs)",
        r.three_concurrent_servers_total_rss_mb, r.three_concurrent_total_processes
    );
    println!("----------------------------------------------------------------");
    println!(
        "  8-Trap E2E Score          : {}/{} passed, {} misclicks ({} ms)",
        r.traps_passed, r.traps_total, r.total_misclicks, r.traps_total_wall_ms
    );
    for t in &r.traps {
        let icon = if t.passed { "PASS" } else { "FAIL" };
        println!(
            "    [{icon}] {:<12} {:<13} {:>4} ms  {}",
            t.name, t.tier, t.duration_ms, t.detail
        );
    }
    println!("================================================================");
}
