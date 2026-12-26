use crate::session::{BrowserSession, DialogPolicy};
use browrust_core::{
    protocol::{ActionExecutionLog, ActionKind, ActionStep},
    security::{check_safe_mode_label, check_safe_upload_path},
    ScopeGate, SsrfGuard,
};
use serde_json::{json, Value};
use std::path::Path;
use std::time::{Duration, Instant};

/// Executes an atomic batched pipeline of UI actions inside a live Chrome tab.
///
/// Supports `@eN` ref targets (bound via `data-browrust-ref`) and arbitrary CSS selectors,
/// real CDP mouse/keyboard events, `contenteditable` editors, multi-tab management,
/// safe file uploads, screenshots, JS dialog policy control, and `--safe-mode` enforcement.
pub async fn execute_action_pipeline(
    session: &mut BrowserSession,
    actions: &[ActionStep],
    ssrf: &SsrfGuard,
    scope: &ScopeGate,
    safe_mode: bool,
) -> Vec<ActionExecutionLog> {
    let mut logs = Vec::with_capacity(actions.len());

    for (index, step) in actions.iter().enumerate() {
        let (ok, message) = execute_single_step(session, step, ssrf, scope, safe_mode).await;
        logs.push(ActionExecutionLog {
            index,
            action: step.action,
            target: step.target.clone(),
            ok,
            message,
        });
        if !ok {
            break;
        }
    }

    session.wait_for_settle(Duration::from_secs(5)).await;
    logs
}

async fn execute_single_step(
    session: &mut BrowserSession,
    step: &ActionStep,
    ssrf: &SsrfGuard,
    scope: &ScopeGate,
    safe_mode: bool,
) -> (bool, String) {
    match step.action {
        ActionKind::Navigate => {
            let Some(url) = step.value.as_ref().or(step.target.as_ref()) else {
                return (
                    false,
                    "navigate requires 'value' or 'target' URL".to_string(),
                );
            };
            let parsed = match ssrf.validate_url_with_dns(url).await {
                Ok(u) => u,
                Err(e) => return (false, e.to_string()),
            };
            if let Err(e) = scope.check_url(&parsed) {
                return (false, e.to_string());
            }
            session.clear_diagnostics();
            match session
                .transport
                .send_session(
                    session.active_cdp_session_id(),
                    "Page.navigate",
                    json!({ "url": parsed.as_str() }),
                )
                .await
            {
                Ok(_) => {
                    session.wait_for_settle(Duration::from_secs(8)).await;
                    (true, format!("navigated to {}", parsed.as_str()))
                }
                Err(e) => (false, e.to_string()),
            }
        }
        ActionKind::Back => navigate_history(session, -1).await,
        ActionKind::Forward => navigate_history(session, 1).await,
        ActionKind::Reload => match session
            .transport
            .send_session(session.active_cdp_session_id(), "Page.reload", json!({}))
            .await
        {
            Ok(_) => {
                session.wait_for_settle(Duration::from_secs(8)).await;
                (true, "reloaded page".to_string())
            }
            Err(e) => (false, e.to_string()),
        },
        ActionKind::WaitMs => {
            let ms = step.amount.unwrap_or(200).clamp(0, 10_000) as u64;
            tokio::time::sleep(Duration::from_millis(ms)).await;
            (true, format!("waited {ms}ms"))
        }
        ActionKind::WaitForSelector => {
            let Some(ref target) = step.target else {
                return (false, "wait_for_selector requires 'target'".to_string());
            };
            let selector = target_to_selector(target);
            let deadline = Instant::now()
                + Duration::from_millis(step.amount.unwrap_or(5000).clamp(100, 15000) as u64);
            let js = format!(
                "(() => !!document.querySelector({}))()",
                serde_json::to_string(&selector).unwrap_or_else(|_| "\"\"".to_string())
            );
            while Instant::now() < deadline {
                if let Ok(val) = session
                    .transport
                    .send_session(
                        session.active_cdp_session_id(),
                        "Runtime.evaluate",
                        json!({ "expression": js, "returnByValue": true }),
                    )
                    .await
                {
                    if val.pointer("/result/value").and_then(Value::as_bool) == Some(true) {
                        return (true, format!("selector '{target}' appeared"));
                    }
                }
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
            (false, format!("timed out waiting for selector '{target}'"))
        }
        ActionKind::WaitForText => {
            let Some(ref needle) = step.value else {
                return (false, "wait_for_text requires 'value'".to_string());
            };
            let deadline = Instant::now()
                + Duration::from_millis(step.amount.unwrap_or(5000).clamp(100, 15000) as u64);
            let js = format!(
                "(() => (document.body ? document.body.innerText : '').includes({}))()",
                serde_json::to_string(needle).unwrap_or_else(|_| "\"\"".to_string())
            );
            while Instant::now() < deadline {
                if let Ok(val) = session
                    .transport
                    .send_session(
                        session.active_cdp_session_id(),
                        "Runtime.evaluate",
                        json!({ "expression": js, "returnByValue": true }),
                    )
                    .await
                {
                    if val.pointer("/result/value").and_then(Value::as_bool) == Some(true) {
                        return (true, format!("text '{needle}' appeared"));
                    }
                }
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
            (false, format!("timed out waiting for text '{needle}'"))
        }
        ActionKind::WaitForUrl => {
            let Some(ref needle) = step.value else {
                return (false, "wait_for_url requires 'value'".to_string());
            };
            let deadline = Instant::now()
                + Duration::from_millis(step.amount.unwrap_or(5000).clamp(100, 15000) as u64);
            while Instant::now() < deadline {
                if let Ok(val) = session
                    .transport
                    .send_session(
                        session.active_cdp_session_id(),
                        "Runtime.evaluate",
                        json!({ "expression": "location.href", "returnByValue": true }),
                    )
                    .await
                {
                    if val
                        .pointer("/result/value")
                        .and_then(Value::as_str)
                        .is_some_and(|u| u.contains(needle.as_str()))
                    {
                        return (true, format!("URL matched '{needle}'"));
                    }
                }
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
            (false, format!("timed out waiting for URL '{needle}'"))
        }
        ActionKind::Scroll => {
            let dy = step.amount.unwrap_or(600);
            let js = format!(
                "(() => {{ window.scrollBy(0, {dy}); return {{ok: true, msg: 'scrolled ' + {dy} + 'px'}}; }})()"
            );
            unpack_js_result(eval_json(session, &js).await)
        }
        ActionKind::ScrollIntoView => {
            let Some(ref target) = step.target else {
                return (false, "scroll_into_view requires 'target'".to_string());
            };
            let sel_json = selector_json(target);
            let js = format!(
                "(() => {{ const el = document.querySelector({sel_json}); if (!el) return {{ok: false, msg: 'element not found: ' + {sel_json}}}; el.scrollIntoView({{block: 'center', inline: 'center'}}); return {{ok: true, msg: 'scrolled into view'}}; }})()"
            );
            unpack_js_result(eval_json(session, &js).await)
        }
        ActionKind::Focus => {
            let Some(ref target) = step.target else {
                return (false, "focus requires 'target'".to_string());
            };
            let sel_json = selector_json(target);
            let js = format!(
                "(() => {{ const el = document.querySelector({sel_json}); if (!el) return {{ok: false, msg: 'element not found: ' + {sel_json}}}; el.scrollIntoView({{block: 'center'}}); if (typeof el.focus === 'function') el.focus(); return {{ok: true, msg: 'focused element'}}; }})()"
            );
            unpack_js_result(eval_json(session, &js).await)
        }
        ActionKind::Click => perform_mouse_click(session, step, safe_mode, 1).await,
        ActionKind::DoubleClick => perform_mouse_click(session, step, safe_mode, 2).await,
        ActionKind::Hover => {
            let Some(ref target) = step.target else {
                return (false, "hover requires 'target'".to_string());
            };
            let sel_json = selector_json(target);
            let info_js = format!(
                r#"(() => {{
                    const el = document.querySelector({sel_json});
                    if (!el) return {{ok: false, msg: 'element not found: ' + {sel_json}}};
                    el.scrollIntoView({{block: 'center', inline: 'center'}});
                    const r = el.getBoundingClientRect();
                    el.dispatchEvent(new MouseEvent('mouseenter', {{bubbles: true}}));
                    el.dispatchEvent(new MouseEvent('mouseover', {{bubbles: true}}));
                    return {{ok: true, x: r.left + r.width / 2, y: r.top + r.height / 2, tag: el.tagName}};
                }})()"#
            );
            match eval_json(session, &info_js).await {
                Ok(v) if v.get("ok").and_then(Value::as_bool) == Some(true) => {
                    let x = v.get("x").and_then(Value::as_f64).unwrap_or(0.0);
                    let y = v.get("y").and_then(Value::as_f64).unwrap_or(0.0);
                    let _ = session
                        .transport
                        .send_session(
                            session.active_cdp_session_id(),
                            "Input.dispatchMouseEvent",
                            json!({ "type": "mouseMoved", "x": x, "y": y }),
                        )
                        .await;
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    (true, format!("hovered {target}"))
                }
                Ok(v) => (
                    false,
                    v.get("msg")
                        .and_then(Value::as_str)
                        .unwrap_or("hover failed")
                        .to_string(),
                ),
                Err(e) => (false, e),
            }
        }
        ActionKind::Fill => {
            let Some(ref target) = step.target else {
                return (false, "fill requires 'target'".to_string());
            };
            let value = step.value.as_deref().unwrap_or("");
            let sel_json = selector_json(target);
            let val_json = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string());

            let js = format!(
                r#"(() => {{
                    const el = document.querySelector({sel_json});
                    if (!el) return {{ok: false, msg: 'element not found: ' + {sel_json}}};
                    el.scrollIntoView({{block: 'center'}});
                    el.focus();
                    const ce = el.getAttribute('contenteditable');
                    if (ce === '' || ce === 'true' || ce === 'plaintext-only') {{
                        el.innerText = {val_json};
                        el.dispatchEvent(new InputEvent('input', {{bubbles: true, inputType: 'insertText', data: {val_json}}}));
                        el.dispatchEvent(new Event('change', {{bubbles: true}}));
                        return {{ok: true, msg: 'filled contenteditable'}};
                    }}
                    const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
                    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
                    if (setter) setter.call(el, {val_json});
                    else el.value = {val_json};
                    el.dispatchEvent(new Event('input', {{bubbles: true}}));
                    el.dispatchEvent(new Event('change', {{bubbles: true}}));
                    return {{ok: true, msg: 'filled value'}};
                }})()"#
            );
            unpack_js_result(eval_json(session, &js).await)
        }
        ActionKind::Type => {
            let text = step.value.as_deref().unwrap_or("");
            if let Some(ref target) = step.target {
                let sel_json = selector_json(target);
                let focus_js = format!(
                    "(() => {{ const el = document.querySelector({sel_json}); if (!el) return {{ok: false, msg: 'element not found: ' + {sel_json}}}; el.scrollIntoView({{block: 'center'}}); el.focus(); return {{ok: true, msg: 'focused'}}; }})()"
                );
                let (ok, msg) = unpack_js_result(eval_json(session, &focus_js).await);
                if !ok {
                    return (false, msg);
                }
            }
            match session
                .transport
                .send_session(
                    session.active_cdp_session_id(),
                    "Input.insertText",
                    json!({ "text": text }),
                )
                .await
            {
                Ok(_) => {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    (true, format!("typed {} char(s)", text.chars().count()))
                }
                Err(e) => (false, e.to_string()),
            }
        }
        ActionKind::Select => {
            let Some(ref target) = step.target else {
                return (false, "select requires 'target'".to_string());
            };
            let value = step.value.as_deref().unwrap_or("");
            let sel_json = selector_json(target);
            let val_json = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string());

            let js = format!(
                r#"(() => {{
                    const el = document.querySelector({sel_json});
                    if (!el || el.tagName !== 'SELECT') return {{ok: false, msg: 'select element not found: ' + {sel_json}}};
                    let matched = false;
                    for (const opt of el.options) {{
                        if (opt.value === {val_json} || opt.text.trim() === {val_json}) {{
                            el.value = opt.value;
                            matched = true;
                            break;
                        }}
                    }}
                    if (!matched) el.value = {val_json};
                    el.dispatchEvent(new Event('input', {{bubbles: true}}));
                    el.dispatchEvent(new Event('change', {{bubbles: true}}));
                    return {{ok: true, msg: 'selected ' + el.value}};
                }})()"#
            );
            unpack_js_result(eval_json(session, &js).await)
        }
        ActionKind::Check => {
            let Some(ref target) = step.target else {
                return (false, "check requires 'target'".to_string());
            };
            let desired = step.checked.unwrap_or(true);
            let sel_json = selector_json(target);

            let js = format!(
                r#"(() => {{
                    const el = document.querySelector({sel_json});
                    if (!el) return {{ok: false, msg: 'checkbox not found: ' + {sel_json}}};
                    if (!!el.checked !== {desired}) el.click();
                    return {{ok: true, msg: 'checked=' + el.checked}};
                }})()"#
            );
            unpack_js_result(eval_json(session, &js).await)
        }
        ActionKind::Press => {
            let key = step.value.as_deref().unwrap_or("Enter");
            let down = session
                .transport
                .send_session(
                    session.active_cdp_session_id(),
                    "Input.dispatchKeyEvent",
                    json!({ "type": "keyDown", "key": key }),
                )
                .await;
            if let Err(e) = down {
                return (false, e.to_string());
            }
            let _ = session
                .transport
                .send_session(
                    session.active_cdp_session_id(),
                    "Input.dispatchKeyEvent",
                    json!({ "type": "keyUp", "key": key }),
                )
                .await;
            tokio::time::sleep(Duration::from_millis(60)).await;
            (true, format!("pressed {key}"))
        }
        ActionKind::UploadFile => {
            let Some(ref target) = step.target else {
                return (false, "upload_file requires 'target'".to_string());
            };
            let Some(ref file_path_raw) = step.value else {
                return (
                    false,
                    "upload_file requires 'value' (file path)".to_string(),
                );
            };
            // Always reject Windows UNC / network paths (SMB NetNTLMv2 leak risk).
            if file_path_raw.starts_with("\\\\") || file_path_raw.starts_with("//") {
                return (
                    false,
                    format!(
                        "Blocked upload_file for UNC/network path '{file_path_raw}' (NTLM leak risk)"
                    ),
                );
            }
            let path = Path::new(file_path_raw);
            if safe_mode {
                if let Some(rule) = check_safe_upload_path(path) {
                    return (
                        false,
                        format!(
                            "Safe mode blocked upload_file for sensitive path '{file_path_raw}' (matched '{rule}')"
                        ),
                    );
                }
            }
            if !path.is_file() {
                return (
                    false,
                    format!("upload_file path does not exist or is not a file: '{file_path_raw}'"),
                );
            }
            let canonical = tokio::fs::canonicalize(path)
                .await
                .unwrap_or_else(|_| path.to_path_buf());
            if safe_mode {
                // Re-check canonical path so symlinks pointing to `.env`, SSH keys, or Cookies are blocked.
                if let Some(rule) = check_safe_upload_path(&canonical) {
                    return (
                        false,
                        format!(
                            "Safe mode blocked upload_file symlink target '{}' (matched '{rule}')",
                            canonical.display()
                        ),
                    );
                }
            }
            let abs_path = canonical.display().to_string();
            let selector = target_to_selector(target);
            let doc = match session
                .transport
                .send_session(
                    session.active_cdp_session_id(),
                    "DOM.getDocument",
                    json!({}),
                )
                .await
            {
                Ok(d) => d,
                Err(e) => return (false, e.to_string()),
            };
            let root_id = doc
                .pointer("/root/nodeId")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let q = match session
                .transport
                .send_session(
                    session.active_cdp_session_id(),
                    "DOM.querySelector",
                    json!({ "nodeId": root_id, "selector": selector }),
                )
                .await
            {
                Ok(v) => v,
                Err(e) => return (false, e.to_string()),
            };
            let node_id = q.get("nodeId").and_then(Value::as_i64).unwrap_or(0);
            if node_id == 0 {
                return (false, format!("file input not found: '{target}'"));
            }
            match session
                .transport
                .send_session(
                    session.active_cdp_session_id(),
                    "DOM.setFileInputFiles",
                    json!({ "files": [abs_path], "nodeId": node_id }),
                )
                .await
            {
                Ok(_) => (true, format!("uploaded file to '{target}'")),
                Err(e) => (false, e.to_string()),
            }
        }
        ActionKind::Screenshot => {
            let full_page = step.amount.unwrap_or(0) > 0;
            match session
                .capture_screenshot(full_page, step.value.as_deref())
                .await
            {
                Ok((path, b64)) => {
                    session.last_screenshot = Some((path.clone(), b64));
                    (true, format!("screenshot saved to {path}"))
                }
                Err(e) => (false, e.to_string()),
            }
        }
        ActionKind::NewTab => {
            let url = step.value.as_deref().unwrap_or("about:blank");
            match session.new_tab(url, ssrf, scope).await {
                Ok(idx) => (true, format!("opened tab {idx}")),
                Err(e) => (false, e.to_string()),
            }
        }
        ActionKind::SwitchTab => {
            let idx = step.amount.unwrap_or(0).max(0) as usize;
            match session.switch_tab(idx).await {
                Ok(()) => (true, format!("switched to tab {idx}")),
                Err(e) => (false, e.to_string()),
            }
        }
        ActionKind::CloseTab => {
            let idx = step.amount.map(|a| a.max(0) as usize);
            match session.close_tab(idx).await {
                Ok(closed) => (true, format!("closed tab {closed}")),
                Err(e) => (false, e.to_string()),
            }
        }
        ActionKind::ListTabs => {
            let tabs = session.list_tabs().await;
            (true, format!("{} open tab(s)", tabs.len()))
        }
        ActionKind::HandleDialog => {
            let raw_val = step.value.as_deref().unwrap_or("dismiss");
            let lower = raw_val.to_ascii_lowercase();
            let next_policy = if lower == "accept" {
                DialogPolicy::AcceptOnce(None)
            } else if raw_val.len() >= 7
                && raw_val.is_char_boundary(7)
                && lower.starts_with("accept:")
            {
                DialogPolicy::AcceptOnce(Some(raw_val[7..].to_string()))
            } else {
                DialogPolicy::DismissOnce
            };
            if let Ok(mut g) = session.dialog_policy.lock() {
                *g = next_policy;
            }
            (true, format!("armed dialog policy: {raw_val}"))
        }
    }
}

async fn perform_mouse_click(
    session: &BrowserSession,
    step: &ActionStep,
    safe_mode: bool,
    click_count: u8,
) -> (bool, String) {
    let Some(ref target) = step.target else {
        return (false, "click requires 'target'".to_string());
    };
    let sel_json = selector_json(target);

    if safe_mode {
        let probe_js = format!(
            "(() => {{ const el = document.querySelector({sel_json}); if (!el) return null; return (el.getAttribute('aria-label') || el.innerText || el.value || el.title || '').trim(); }})()"
        );
        if let Ok(val) = session
            .transport
            .send_session(
                session.active_cdp_session_id(),
                "Runtime.evaluate",
                json!({ "expression": probe_js, "returnByValue": true }),
            )
            .await
        {
            if let Some(label) = val.pointer("/result/value").and_then(Value::as_str) {
                if let Some(verb) = check_safe_mode_label(label) {
                    return (
                        false,
                        format!(
                            "Safe mode blocked click on '{target}' (label='{label}' matched forbidden verb '{verb}')"
                        ),
                    );
                }
            }
        }
    }

    if session.headed {
        let hl_js = format!(
            r#"(() => {{
                const el = document.querySelector({sel_json});
                if (!el) return {{ok: false, msg: 'element not found: ' + {sel_json}}};
                el.scrollIntoView({{block: 'center', inline: 'center'}});
                window.__browrustPrevOutline = el.style.outline;
                window.__browrustPrevShadow = el.style.boxShadow;
                el.style.outline = '4px solid #f97316';
                el.style.outlineOffset = '2px';
                el.style.boxShadow = '0 0 18px rgba(249,115,22,0.85)';
                return {{ok: true, msg: 'highlighted'}};
            }})()"#
        );
        let _ = eval_json(session, &hl_js).await;
        tokio::time::sleep(Duration::from_millis(380)).await;
    }

    // Compute element center and verify `elementFromPoint` hits it; otherwise fall back to `el.click()`.
    let geo_js = format!(
        r#"(() => {{
            const el = document.querySelector({sel_json});
            if (!el) return {{ok: false, msg: 'element not found: ' + {sel_json}}};
            el.scrollIntoView({{block: 'center', inline: 'center'}});
            if (window.__browrustPrevOutline !== undefined) {{
                el.style.outline = window.__browrustPrevOutline;
                el.style.boxShadow = window.__browrustPrevShadow || '';
                delete window.__browrustPrevOutline;
                delete window.__browrustPrevShadow;
            }}
            const r = el.getBoundingClientRect();
            const cx = r.left + r.width / 2;
            const cy = r.top + r.height / 2;
            const hit = (r.width > 0 && r.height > 0) ? document.elementFromPoint(cx, cy) : null;
            const hitOk = !!(hit && (hit === el || el.contains(hit) || hit.contains(el)));
            if (typeof el.focus === 'function') el.focus();
            if (!hitOk) {{
                el.click();
                return {{ok: true, usedFallback: true, tag: el.tagName || 'element'}};
            }}
            return {{ok: true, usedFallback: false, x: cx, y: cy, tag: el.tagName || 'element'}};
        }})()"#
    );

    let geo = match eval_json(session, &geo_js).await {
        Ok(v) => v,
        Err(e) => return (false, e),
    };
    if geo.get("ok").and_then(Value::as_bool) != Some(true) {
        return (
            false,
            geo.get("msg")
                .and_then(Value::as_str)
                .unwrap_or("click failed")
                .to_string(),
        );
    }
    let tag = geo
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or("element")
        .to_string();

    if geo.get("usedFallback").and_then(Value::as_bool) == Some(true) {
        tokio::time::sleep(Duration::from_millis(60)).await;
        return (true, format!("clicked {tag}"));
    }

    let x = geo.get("x").and_then(Value::as_f64).unwrap_or(0.0);
    let y = geo.get("y").and_then(Value::as_f64).unwrap_or(0.0);
    let sid = session.active_cdp_session_id();
    let _ = session
        .transport
        .send_session(
            sid,
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseMoved", "x": x, "y": y }),
        )
        .await;

    for count in 1..=click_count {
        let _ = session
            .transport
            .send_session(
                sid,
                "Input.dispatchMouseEvent",
                json!({ "type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": count }),
            )
            .await;
        let _ = session
            .transport
            .send_session(
                sid,
                "Input.dispatchMouseEvent",
                json!({ "type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": count }),
            )
            .await;
    }

    tokio::time::sleep(Duration::from_millis(60)).await;
    let verb = if click_count == 2 {
        "double-clicked"
    } else {
        "clicked"
    };
    (true, format!("{verb} {tag}"))
}

async fn navigate_history(session: &BrowserSession, delta: isize) -> (bool, String) {
    let label = if delta < 0 { "back" } else { "forward" };
    if let Ok(hist) = session
        .transport
        .send_session(
            session.active_cdp_session_id(),
            "Page.getNavigationHistory",
            json!({}),
        )
        .await
    {
        let cur_idx = hist
            .get("currentIndex")
            .and_then(Value::as_u64)
            .unwrap_or(0) as isize;
        let target_idx = cur_idx + delta;
        if target_idx >= 0 {
            if let Some(entry_id) = hist
                .get("entries")
                .and_then(Value::as_array)
                .and_then(|arr| arr.get(target_idx as usize))
                .and_then(|e| e.get("id"))
                .and_then(Value::as_i64)
            {
                match session
                    .transport
                    .send_session(
                        session.active_cdp_session_id(),
                        "Page.navigateToHistoryEntry",
                        json!({ "entryId": entry_id }),
                    )
                    .await
                {
                    Ok(_) => {
                        session.wait_for_settle(Duration::from_secs(6)).await;
                        return (true, format!("navigated {label} via CDP history"));
                    }
                    Err(e) => return (false, e.to_string()),
                }
            }
        }
    }
    let fallback_js = if delta < 0 {
        "history.back(); ({ok: true, msg: 'navigated back'})"
    } else {
        "history.forward(); ({ok: true, msg: 'navigated forward'})"
    };
    let res = unpack_js_result(eval_json(session, fallback_js).await);
    session.wait_for_settle(Duration::from_secs(6)).await;
    res
}

fn target_to_selector(target: &str) -> String {
    let trimmed = target.trim();
    if let Some(id) = trimmed.strip_prefix('@') {
        format!("[data-browrust-ref=\"{id}\"]")
    } else {
        trimmed.to_string()
    }
}

fn selector_json(target: &str) -> String {
    serde_json::to_string(&target_to_selector(target)).unwrap_or_else(|_| "\"\"".to_string())
}

async fn eval_json(session: &BrowserSession, expression: &str) -> Result<Value, String> {
    let res = session
        .transport
        .send_session(
            session.active_cdp_session_id(),
            "Runtime.evaluate",
            json!({ "expression": expression, "returnByValue": true }),
        )
        .await
        .map_err(|e| e.to_string())?;
    if let Some(ex) = res.get("exceptionDetails") {
        return Err(format!("JS exception: {ex}"));
    }
    Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
}

fn unpack_js_result(res: Result<Value, String>) -> (bool, String) {
    match res {
        Ok(val) => {
            let ok = val.get("ok").and_then(Value::as_bool).unwrap_or(false);
            let msg = val
                .get("msg")
                .and_then(Value::as_str)
                .unwrap_or(if ok { "ok" } else { "failed" })
                .to_string();
            (ok, msg)
        }
        Err(e) => (false, e),
    }
}
