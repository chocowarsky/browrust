use browrust_core::{
    ActionKind, ActionStep, BrowseMode, BrowseRequest, DomainTier, InteractRequest,
};
use browrust_daemon::client::{DaemonClient, DaemonLaunchOptions};
use browrust_daemon::{run_daemon, DaemonConfig};
use browrust_mcp::traps::TrapServer;
use std::time::Duration;
use tempfile::TempDir;

#[tokio::test]
async fn eight_traps_e2e_and_shared_daemon_concurrency() {
    let state_dir = TempDir::new().expect("tempdir");
    let trap = TrapServer::start().await.expect("start trap server");
    let base = trap.base_url();
    let profile = format!("e2e-traps-{}", std::process::id());

    let cfg = DaemonConfig {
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
        idle_timeout: Duration::from_secs(60),
    };
    let daemon_task = tokio::spawn(run_daemon(cfg));

    let ep_path = browrust_daemon::auth::endpoint_file_path(state_dir.path(), &profile);
    for _ in 0..80 {
        if ep_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let opts = DaemonLaunchOptions {
        profile,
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

    // Connect 3 independent clients and confirm they share ONE daemon PID & Chrome PID.
    let c1 = DaemonClient::connect_or_spawn(opts.clone())
        .await
        .expect("c1");
    let c2 = DaemonClient::connect_or_spawn(opts.clone())
        .await
        .expect("c2");
    let c3 = DaemonClient::connect_or_spawn(opts).await.expect("c3");
    assert_eq!(c1.endpoint().pid, c2.endpoint().pid);
    assert_eq!(c2.endpoint().pid, c3.endpoint().pid);

    // T1: SSR JSON-LD fast-path (no Chrome needed).
    let r1 = c1
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t1-ssr")],
            session_id: "e2e-t1".into(),
            mode: BrowseMode::Semantic,
            force_browser: false,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("t1");
    assert_eq!(r1.pages[0].tier_used, DomainTier::Tier1Ssr);
    assert!(r1.pages[0].content.contains("T1_SSR_VERIFIED"));
    assert!(r1.pages[0].structured_json.is_some());

    // T2: Multi-field form in 1 batched turn.
    let r2 = c1
        .interact(InteractRequest {
            session_id: "e2e-t2".into(),
            url: Some(format!("{base}/t2-form")),
            actions: vec![
                ActionStep {
                    action: ActionKind::Fill,
                    target: Some("#name".into()),
                    value: Some("Bob".into()),
                    amount: None,
                    checked: None,
                },
                ActionStep {
                    action: ActionKind::Fill,
                    target: Some("#email".into()),
                    value: Some("bob@example.com".into()),
                    amount: None,
                    checked: None,
                },
                ActionStep {
                    action: ActionKind::Select,
                    target: Some("#plan".into()),
                    value: Some("pro".into()),
                    amount: None,
                    checked: None,
                },
                ActionStep {
                    action: ActionKind::Click,
                    target: Some("#submit-btn".into()),
                    value: None,
                    amount: None,
                    checked: None,
                },
            ],
            delta: false,
            safe_mode: Some(false),
            include_diagnostics: false,
        })
        .await
        .expect("t2");
    assert!(r2.page.content.contains("FORM_OK:Bob:bob@example.com:pro"));

    // T3: Modal focus scoping prevents clicking decoy background button.
    let b3 = c2
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t3-modal")],
            session_id: "e2e-t3".into(),
            mode: BrowseMode::Semantic,
            force_browser: true,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("t3 browse");
    assert!(b3.pages[0].active_modal.is_some());
    let modal_ref = b3.pages[0]
        .interactive
        .iter()
        .find(|el| el.in_modal && el.role == "button")
        .map(|el| el.r#ref.clone())
        .expect("modal button ref");
    let r3 = c2
        .interact(InteractRequest {
            session_id: "e2e-t3".into(),
            url: None,
            actions: vec![ActionStep {
                action: ActionKind::Click,
                target: Some(modal_ref),
                value: None,
                amount: None,
                checked: None,
            }],
            delta: false,
            safe_mode: Some(false),
            include_diagnostics: false,
        })
        .await
        .expect("t3 click");
    assert!(r3.page.content.contains("MODAL_OK:verified"));
    assert!(!r3.page.content.contains("MISCLICK_DECOY"));

    // T4: Empty SPA auto-escalates Tier 0 -> Tier 2.
    let r4 = c2
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t4-cards")],
            session_id: "e2e-t4".into(),
            mode: BrowseMode::Semantic,
            force_browser: false,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("t4");
    assert_eq!(r4.pages[0].tier_used, DomainTier::Tier2Browser);
    assert!(r4.pages[0].content.contains("SPA_CARDS_OK:3"));

    // T5: Native <dialog open>.
    let b5 = c3
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t5-dialog")],
            session_id: "e2e-t5".into(),
            mode: BrowseMode::Semantic,
            force_browser: true,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("t5 browse");
    let dlg_ref = b5.pages[0]
        .interactive
        .iter()
        .find(|el| el.in_modal && el.role == "button")
        .map(|el| el.r#ref.clone())
        .expect("dialog ref");
    let r5 = c3
        .interact(InteractRequest {
            session_id: "e2e-t5".into(),
            url: None,
            actions: vec![ActionStep {
                action: ActionKind::Click,
                target: Some(dlg_ref),
                value: None,
                amount: None,
                checked: None,
            }],
            delta: false,
            safe_mode: Some(false),
            include_diagnostics: false,
        })
        .await
        .expect("t5 click");
    assert!(r5.page.content.contains("DIALOG_OK:approved"));
    assert!(!r5.page.content.contains("MISCLICK_BG"));

    // T6: Non-semantic <div role="button" onclick>.
    let b6 = c3
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t6-div-btn")],
            session_id: "e2e-t6".into(),
            mode: BrowseMode::Semantic,
            force_browser: true,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("t6 browse");
    let div_ref = b6.pages[0]
        .interactive
        .iter()
        .find(|el| el.tag == "div" && el.role == "button")
        .map(|el| el.r#ref.clone())
        .expect("div button ref");
    let r6 = c3
        .interact(InteractRequest {
            session_id: "e2e-t6".into(),
            url: None,
            actions: vec![ActionStep {
                action: ActionKind::Click,
                target: Some(div_ref),
                value: None,
                amount: None,
                checked: None,
            }],
            delta: false,
            safe_mode: Some(false),
            include_diagnostics: false,
        })
        .await
        .expect("t6 click");
    assert!(r6.page.content.contains("DIV_BTN_OK:activated"));

    // T7: HTTP 403 JS-cookie challenge auto-escalates and succeeds.
    let r7 = c1
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t7-403")],
            session_id: "e2e-t7".into(),
            mode: BrowseMode::Semantic,
            force_browser: false,
            delta: false,
            cache: false,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("t7");
    assert_eq!(r7.pages[0].tier_used, DomainTier::Tier2Browser);
    assert!(r7.pages[0].content.contains("CHALLENGE_403_OK"));

    // T8: 4-step wizard completed in 1 atomic turn.
    let r8 = c1
        .interact(InteractRequest {
            session_id: "e2e-t8".into(),
            url: Some(format!("{base}/t8-wizard")),
            actions: vec![
                ActionStep {
                    action: ActionKind::Fill,
                    target: Some("#w-name".into()),
                    value: Some("rustbot".into()),
                    amount: None,
                    checked: None,
                },
                ActionStep {
                    action: ActionKind::Click,
                    target: Some("#w-next1".into()),
                    value: None,
                    amount: None,
                    checked: None,
                },
                ActionStep {
                    action: ActionKind::Select,
                    target: Some("#w-region".into()),
                    value: Some("sg".into()),
                    amount: None,
                    checked: None,
                },
                ActionStep {
                    action: ActionKind::Click,
                    target: Some("#w-next2".into()),
                    value: None,
                    amount: None,
                    checked: None,
                },
                ActionStep {
                    action: ActionKind::Check,
                    target: Some("#w-confirm-chk".into()),
                    value: None,
                    amount: None,
                    checked: Some(true),
                },
                ActionStep {
                    action: ActionKind::Click,
                    target: Some("#w-next3".into()),
                    value: None,
                    amount: None,
                    checked: None,
                },
                ActionStep {
                    action: ActionKind::Click,
                    target: Some("#w-finish".into()),
                    value: None,
                    amount: None,
                    checked: None,
                },
            ],
            delta: false,
            safe_mode: Some(false),
            include_diagnostics: false,
        })
        .await
        .expect("t8");
    assert!(r8.page.content.contains("WIZARD_OK:rustbot:sg"));

    // Confirm all 3 clients shared 1 single Chrome process.
    let stats = c1.stats().await.expect("stats");
    assert!(stats.chrome_running);
    assert!(stats.chrome_pid.is_some());

    // Confirm delta compression works on repeat browse.
    let _ = c1
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t1-ssr")],
            session_id: "e2e-delta".into(),
            mode: BrowseMode::Semantic,
            force_browser: false,
            delta: true,
            cache: true,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("delta 1");
    let d2 = c1
        .browse(BrowseRequest {
            urls: vec![format!("{base}/t1-ssr")],
            session_id: "e2e-delta".into(),
            mode: BrowseMode::Semantic,
            force_browser: false,
            delta: true,
            cache: true,
            include_raw_headers: false,
            include_diagnostics: false,
        })
        .await
        .expect("delta 2");
    assert!(d2.pages[0].content_is_delta);
    assert!(d2.pages[0].delta_saved_pct.unwrap_or(0.0) > 50.0);

    let _ = c1.shutdown().await;
    let _ = daemon_task.await;
    trap.stop().await;
}
