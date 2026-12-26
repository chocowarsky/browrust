use crate::session::BrowserSession;
use browrust_core::{
    protocol::{ActionExecutionLog, ActionKind, ActionStep},
    security::check_safe_mode_label,
    ScopeGate, SsrfGuard,
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

/// Executes an atomic batched pipeline of UI actions inside a live Chrome tab.
///
/// Supports `@eN` ref targets (bound via `data-browrust-ref`) and arbitrary CSS selectors,
/// enforces `--safe-mode` destructive action-verb blocking before clicks, and waits briefly
/// for DOM updates between steps so multi-field forms and wizards finish in **1 LLM turn**.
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
    session: &BrowserSession,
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
            let parsed = match ssrf.validate_url(url) {
                Ok(u) => u,
                Err(e) => return (false, e.to_string()),
            };
            if let Err(e) = scope.check_url(&parsed) {
                return (false, e.to_string());
            }
            match session
                .transport
                .send_session(
                    &session.cdp_session_id,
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
        ActionKind::Back => {
            let res = eval_json(
                session,
                "history.back(); ({ok: true, msg: 'navigated back'})",
            )
            .await;
            tokio::time::sleep(Duration::from_millis(120)).await;
            unpack_js_result(res)
        }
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
                        &session.cdp_session_id,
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
                        &session.cdp_session_id,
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
        ActionKind::Scroll => {
            let dy = step.amount.unwrap_or(600);
            let js = format!(
                "(() => {{ window.scrollBy(0, {dy}); return {{ok: true, msg: 'scrolled ' + {dy} + 'px'}}; }})()"
            );
            unpack_js_result(eval_json(session, &js).await)
        }
        ActionKind::Click => {
            let Some(ref target) = step.target else {
                return (false, "click requires 'target'".to_string());
            };
            let selector = target_to_selector(target);
            let sel_json = serde_json::to_string(&selector).unwrap_or_else(|_| "\"\"".to_string());

            if safe_mode {
                let probe_js = format!(
                    "(() => {{ const el = document.querySelector({sel_json}); if (!el) return null; return (el.getAttribute('aria-label') || el.innerText || el.value || el.title || '').trim(); }})()"
                );
                if let Ok(val) = session
                    .transport
                    .send_session(
                        &session.cdp_session_id,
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

            let js = format!(
                r#"(() => {{
                    const el = document.querySelector({sel_json});
                    if (!el) return {{ok: false, msg: 'element not found: ' + {sel_json}}};
                    el.scrollIntoView({{block: 'center', inline: 'center'}});
                    if (typeof el.focus === 'function') el.focus();
                    el.click();
                    return {{ok: true, msg: 'clicked ' + (el.tagName || 'element')}};
                }})()"#
            );
            let out = unpack_js_result(eval_json(session, &js).await);
            tokio::time::sleep(Duration::from_millis(60)).await;
            out
        }
        ActionKind::Fill => {
            let Some(ref target) = step.target else {
                return (false, "fill requires 'target'".to_string());
            };
            let value = step.value.as_deref().unwrap_or("");
            let selector = target_to_selector(target);
            let sel_json = serde_json::to_string(&selector).unwrap_or_else(|_| "\"\"".to_string());
            let val_json = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string());

            let js = format!(
                r#"(() => {{
                    const el = document.querySelector({sel_json});
                    if (!el) return {{ok: false, msg: 'element not found: ' + {sel_json}}};
                    el.scrollIntoView({{block: 'center'}});
                    el.focus();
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
        ActionKind::Select => {
            let Some(ref target) = step.target else {
                return (false, "select requires 'target'".to_string());
            };
            let value = step.value.as_deref().unwrap_or("");
            let selector = target_to_selector(target);
            let sel_json = serde_json::to_string(&selector).unwrap_or_else(|_| "\"\"".to_string());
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
            let selector = target_to_selector(target);
            let sel_json = serde_json::to_string(&selector).unwrap_or_else(|_| "\"\"".to_string());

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
                    &session.cdp_session_id,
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
                    &session.cdp_session_id,
                    "Input.dispatchKeyEvent",
                    json!({ "type": "keyUp", "key": key }),
                )
                .await;
            tokio::time::sleep(Duration::from_millis(60)).await;
            (true, format!("pressed {key}"))
        }
    }
}

fn target_to_selector(target: &str) -> String {
    let trimmed = target.trim();
    if let Some(id) = trimmed.strip_prefix('@') {
        format!("[data-browrust-ref=\"{id}\"]")
    } else {
        trimmed.to_string()
    }
}

async fn eval_json(session: &BrowserSession, expression: &str) -> Result<Value, String> {
    let res = session
        .transport
        .send_session(
            &session.cdp_session_id,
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
