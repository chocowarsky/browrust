use browrust_cdp::BrowserManager;
use browrust_core::{
    ActionKind, ActionStep, BrowseMode, ContentSanitizer, DeltaEngine, DomainTierLedger,
    InteractiveElement, ScopeGate, SsrfGuard, SsrfPolicy,
};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Runs a visible, step-by-step live Chrome demo (`--headed`) that navigates to `url`,
/// highlights and clicks on-domain content links, goes back via CDP history, and repeats.
pub async fn run_live_demo(
    url: &str,
    cycles: usize,
    delay_ms: u64,
    allow_loopback: bool,
    safe_mode: bool,
) -> anyhow::Result<()> {
    let ssrf = Arc::new(SsrfGuard::new(
        SsrfPolicy::default().with_loopback(allow_loopback),
    ));
    let scope = Arc::new(ScopeGate::allow_all());
    let ledger = Arc::new(DomainTierLedger::new());
    let delta = Arc::new(DeltaEngine::new());
    let sanitizer = Arc::new(ContentSanitizer::new());

    let parsed_start = ssrf.validate_url(url)?;
    let start_host = parsed_start.host_str().unwrap_or("").to_ascii_lowercase();

    let manager = BrowserManager::new_with_mode(Arc::clone(&ssrf), Arc::clone(&scope), true);
    let mut session = manager.acquire_session("live-demo").await?;

    let demo_result: anyhow::Result<()> = async {
        println!("[browrust demo] Opening visible Chrome -> {}", parsed_start.as_str());
        let mut page = session
            .navigate_and_extract(
                parsed_start.as_str(),
                &ssrf,
                &scope,
                &delta,
                &sanitizer,
                &ledger,
                BrowseMode::Semantic,
                false,
            )
            .await?;

        println!(
            "[browrust demo] Loaded: \"{}\" ({}) · {} interactive elements detected",
            page.title,
            page.final_url,
            page.interactive.len()
        );
        for el in page.interactive.iter().take(6) {
            println!("    {} {} \"{}\"", el.r#ref, el.role, el.name);
        }

        tokio::time::sleep(Duration::from_millis(delay_ms)).await;

        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(normalize_href(&page.final_url));

        for step_num in 1..=cycles {
            let Some(candidate) = pick_demo_link(&page.interactive, &start_host, &visited) else {
                println!(
                    "[Step {step_num}/{cycles}] No more distinct on-domain links found to click."
                );
                break;
            };

            let target_ref = candidate.r#ref.clone();
            let target_name = candidate.name.clone();
            let target_href = candidate.href.clone().unwrap_or_default();
            visited.insert(normalize_href(&target_href));

            println!(
                "[Step {step_num}/{cycles}] Clicking {target_ref} \"{target_name}\" -> {target_href}"
            );
            let logs = session
                .execute_actions(
                    &[ActionStep {
                        action: ActionKind::Click,
                        target: Some(target_ref.clone()),
                        value: None,
                        amount: None,
                        checked: None,
                    }],
                    &ssrf,
                    &scope,
                    safe_mode,
                )
                .await;

            for log in &logs {
                println!(
                    "    -> {} ({})",
                    if log.ok { "OK" } else { "BLOCKED/ERR" },
                    log.message
                );
            }

            // Wait briefly for navigation/hydration to settle visibly.
            tokio::time::sleep(Duration::from_millis(800)).await;
            session.wait_for_settle(Duration::from_secs(6)).await;

            let after_click = session
                .extract_snapshot(
                    &target_href,
                    &delta,
                    &sanitizer,
                    BrowseMode::Semantic,
                    false,
                    false,
                    Instant::now(),
                )
                .await?;
            println!(
                "    Now at: \"{}\" ({})",
                after_click.title, after_click.final_url
            );
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;

            // Only go Back if this tab actually navigated away from the start URL
            // (avoids popping to about:blank if a link opened in a new tab).
            if normalize_href(&after_click.final_url) != normalize_href(parsed_start.as_str()) {
                println!(
                    "[Step {step_num}/{cycles}] Going BACK -> {}",
                    parsed_start.as_str()
                );
                let back_logs = session
                    .execute_actions(
                        &[ActionStep {
                            action: ActionKind::Back,
                            target: None,
                            value: None,
                            amount: None,
                            checked: None,
                        }],
                        &ssrf,
                        &scope,
                        safe_mode,
                    )
                    .await;
                for log in &back_logs {
                    println!(
                        "    -> {} ({})",
                        if log.ok { "OK" } else { "ERR" },
                        log.message
                    );
                }
                session.wait_for_settle(Duration::from_secs(6)).await;
            } else {
                println!(
                    "[Step {step_num}/{cycles}] Current tab stayed on start URL (likely opened in new tab); skipping BACK."
                );
            }
            page = session
                .extract_snapshot(
                    parsed_start.as_str(),
                    &delta,
                    &sanitizer,
                    BrowseMode::Semantic,
                    false,
                    false,
                    Instant::now(),
                )
                .await?;
            println!("    Back at: \"{}\" ({})", page.title, page.final_url);
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }

        println!("[browrust demo] Done! Closing visible Chrome cleanly.");
        Ok(())
    }
    .await;

    manager.release_session(session, None).await;
    manager.shutdown().await;
    demo_result
}

fn pick_demo_link<'a>(
    elements: &'a [InteractiveElement],
    start_host: &str,
    visited: &HashSet<String>,
) -> Option<&'a InteractiveElement> {
    let skip_terms = [
        "login",
        "log in",
        "sign up",
        "signup",
        "register",
        "cookie",
        "privacy",
        "terms",
        "download",
        "api",
        "advertise",
        "career",
        "telegram",
        "twitter",
        "discord",
        "reddit",
        "youtube",
    ];
    let preferred_paths = [
        "/currencies/",
        "/rankings/",
        "/trending-cryptocurrencies",
        "/exchanges/",
        "/new/",
        "/gainers-losers",
        "/community/",
    ];

    let eligible: Vec<&InteractiveElement> = elements
        .iter()
        .filter(|el| el.role == "link" && !el.disabled)
        .filter(|el| {
            let name = el.name.trim();
            if name.len() < 3 {
                return false;
            }
            let lower = name.to_ascii_lowercase();
            if skip_terms.iter().any(|t| lower.contains(t)) {
                return false;
            }
            let Some(ref href) = el.href else {
                return false;
            };
            let norm = normalize_href(href);
            if visited.contains(&norm) {
                return false;
            }
            let Ok(u) = url::Url::parse(href) else {
                return false;
            };
            if u.scheme() != "http" && u.scheme() != "https" {
                return false;
            }
            let host = u.host_str().unwrap_or("").to_ascii_lowercase();
            host == start_host
        })
        .collect();

    if let Some(best) = eligible.iter().find(|el| {
        el.name.chars().any(|c| c.is_ascii_alphabetic())
            && el
                .href
                .as_deref()
                .is_some_and(|h| preferred_paths.iter().any(|p| h.contains(p)))
    }) {
        return Some(*best);
    }

    if let Some(best) = eligible.iter().find(|el| {
        el.href
            .as_deref()
            .is_some_and(|h| preferred_paths.iter().any(|p| h.contains(p)))
    }) {
        return Some(*best);
    }

    eligible.into_iter().next()
}

fn normalize_href(raw: &str) -> String {
    raw.split('#')
        .next()
        .unwrap_or(raw)
        .trim_end_matches('/')
        .to_ascii_lowercase()
}
