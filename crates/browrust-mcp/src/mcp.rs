use crate::tools::mcp_tools_schema;
use browrust_core::{BrowseRequest, InteractRequest};
use browrust_daemon::client::{DaemonClient, DaemonLaunchOptions};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing::{debug, error};

const PROTOCOL_VERSION: &str = "2024-11-05";

/// Runs the strict JSON-RPC 2.0 MCP server over stdio.
/// Lazily connects to (or spawns) the shared warm daemon on the first `tools/call`
/// so `startup + initialize` stays ultra-fast (~single-digit ms) and idle RSS stays tiny.
pub async fn run_mcp_stdio(options: DaemonLaunchOptions) -> anyhow::Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);
    let mut line = String::new();
    let mut daemon: Option<DaemonClient> = None;

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                write_msg(&mut stdout, &err_resp).await?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        // Notifications have no `id` and expect no reply.
        if id.is_none() {
            debug!(method, "received MCP notification");
            continue;
        }
        let req_id = id.unwrap_or(Value::Null);

        let response = match method {
            "initialize" => {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {
                            "tools": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "browrust",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }
                })
            }
            "ping" => {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {}
                })
            }
            "tools/list" => {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": mcp_tools_schema()
                    }
                })
            }
            "tools/call" => {
                let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));

                if daemon.is_none() {
                    match DaemonClient::connect_or_spawn(options.clone()).await {
                        Ok(c) => daemon = Some(c),
                        Err(e) => {
                            error!("failed to connect to daemon: {e}");
                            write_msg(&mut stdout, &tool_error_resp(req_id, &e.to_string()))
                                .await?;
                            continue;
                        }
                    }
                }
                let client = daemon.as_ref().expect("daemon initialized");

                match tool_name {
                    "browse" => match serde_json::from_value::<BrowseRequest>(args) {
                        Ok(browse_req) => match client.browse(browse_req).await {
                            Ok(mut resp) => {
                                let mut images = Vec::new();
                                for p in &mut resp.pages {
                                    if let Some(b64) = p.screenshot_base64.take() {
                                        images.push(b64);
                                    }
                                }
                                let text = serde_json::to_string_pretty(&resp)
                                    .unwrap_or_else(|_| "{}".to_string());
                                tool_ok_resp(req_id, text, images)
                            }
                            Err(e) => tool_error_resp(req_id, &e.to_string()),
                        },
                        Err(e) => {
                            tool_error_resp(req_id, &format!("Invalid browse arguments: {e}"))
                        }
                    },
                    "interact" => match serde_json::from_value::<InteractRequest>(args) {
                        Ok(interact_req) => match client.interact(interact_req).await {
                            Ok(mut resp) => {
                                let mut images = Vec::new();
                                if let Some(b64) = resp.page.screenshot_base64.take() {
                                    images.push(b64);
                                }
                                let text = serde_json::to_string_pretty(&resp)
                                    .unwrap_or_else(|_| "{}".to_string());
                                tool_ok_resp(req_id, text, images)
                            }
                            Err(e) => tool_error_resp(req_id, &format!("Interact error: {e}")),
                        },
                        Err(e) => {
                            tool_error_resp(req_id, &format!("Invalid interact arguments: {e}"))
                        }
                    },
                    other => json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32602, "message": format!("Unknown tool: {other}") }
                    }),
                }
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32601, "message": format!("Method not found: {other}") }
            }),
        };

        write_msg(&mut stdout, &response).await?;
    }

    Ok(())
}

fn tool_ok_resp(id: Value, text: String, images: Vec<String>) -> Value {
    let mut content = vec![json!({ "type": "text", "text": text })];
    for data in images {
        content.push(json!({
            "type": "image",
            "data": data,
            "mimeType": "image/png"
        }));
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": content,
            "isError": false
        }
    })
}

fn tool_error_resp(id: Value, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": message }],
            "isError": true
        }
    })
}

async fn write_msg(stdout: &mut tokio::io::Stdout, msg: &Value) -> anyhow::Result<()> {
    let mut line = serde_json::to_string(msg)?;
    line.push('\n');
    stdout.write_all(line.as_bytes()).await?;
    stdout.flush().await?;
    Ok(())
}
