use serde_json::{json, Value};

/// Returns the frozen, deterministic 2-tool MCP schema (`browse`, `interact`).
///
/// Keeping the tool list strictly at 2 tools with stable JSON key ordering minimizes
/// system-prompt token overhead and maximizes LLM KV-cache hit rates.
#[must_use]
pub fn mcp_tools_schema() -> Value {
    json!([
        {
            "name": "browse",
            "description": "Fetch and read one or more HTTP/HTTPS URLs using browrust's 3-tier adaptive engine (Tier 0 HTTP/2 batch -> Tier 1 SSR JSON-LD/__NEXT_DATA__ -> Tier 2 shared warm Chrome CDP with optional persistent profiles). Returns sanitized semantic text with deterministic @eN element refs, auth/CAPTCHA notices, optional screenshots (native MCP image block), console/network diagnostics, delta diffs, and automatic SPA/401/403 escalation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "urls": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": 32,
                        "description": "One or more http/https URLs to read in parallel."
                    },
                    "session_id": {
                        "type": "string",
                        "description": "Stable session identifier for KV-cache friendliness, delta snapshots, and tab continuity. Prefix with 'incognito:' or 'ephemeral:' to force an isolated clean context even when persistent profiles are enabled."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["semantic", "markdown", "links", "forms", "structured", "screenshot", "diagnostics"],
                        "description": "Output format (default: semantic). 'screenshot' captures a PNG returned as an MCP image block; 'diagnostics' returns redacted console errors and HTTP >=400 responses."
                    },
                    "force_browser": {
                        "type": "boolean",
                        "description": "Bypass Tier 0/1 HTTP fast-path and render directly in Tier 2 Chrome."
                    },
                    "delta": {
                        "type": "boolean",
                        "description": "Return compact structural diff when re-reading the same URL in a session (default: true)."
                    },
                    "cache": {
                        "type": "boolean",
                        "description": "Allow conditional ETag/LRU HTTP cache (default: true)."
                    },
                    "include_raw_headers": {
                        "type": "boolean",
                        "description": "Include redacted HTTP response headers (default: false)."
                    },
                    "include_diagnostics": {
                        "type": "boolean",
                        "description": "Attach redacted console/network error diagnostics when rendered in Tier 2 Chrome (default: false)."
                    }
                },
                "required": ["urls"],
                "additionalProperties": false
            }
        },
        {
            "name": "interact",
            "description": "Execute an atomic batched pipeline of human-like browser actions inside a warm Chrome session (persistent profile or isolated context). Supports click, double_click, hover, fill (incl. contenteditable), type, select, check, press, focus, scroll, scroll_into_view, upload_file (safe_mode blocks credential files), screenshot (native MCP image block), multi-tab (new_tab/switch_tab/close_tab/list_tabs), handle_dialog, waits, navigate, back, forward, and reload. Targets @eN refs from browse or CSS selectors and returns an updated snapshot in 1 turn.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {
                        "type": "string",
                        "description": "Session identifier matching prior browse call."
                    },
                    "url": {
                        "type": "string",
                        "description": "Optional URL to navigate to before running actions."
                    },
                    "actions": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 32,
                        "items": {
                            "type": "object",
                            "properties": {
                                "action": {
                                    "type": "string",
                                    "enum": [
                                        "click", "double_click", "hover", "fill", "type",
                                        "select", "press", "check", "focus", "scroll",
                                        "scroll_into_view", "upload_file", "screenshot",
                                        "wait_for_selector", "wait_for_text", "wait_for_url",
                                        "wait_ms", "navigate", "back", "forward", "reload",
                                        "new_tab", "switch_tab", "close_tab", "list_tabs",
                                        "handle_dialog"
                                    ]
                                },
                                "target": {
                                    "type": "string",
                                    "description": "Element ref (e.g. '@e1') or CSS selector."
                                },
                                "value": {
                                    "type": "string",
                                    "description": "Input text, select value, key name, wait text/URL, file path for upload_file, screenshot name, tab URL, or dialog policy ('accept', 'accept:<text>', 'dismiss')."
                                },
                                "amount": {
                                    "type": "integer",
                                    "description": "Milliseconds for wait_*, pixel delta for scroll, tab index for switch_tab/close_tab, or 1 for full-page screenshot."
                                },
                                "checked": {
                                    "type": "boolean",
                                    "description": "Target boolean state for check action."
                                }
                            },
                            "required": ["action"],
                            "additionalProperties": false
                        }
                    },
                    "delta": {
                        "type": "boolean",
                        "description": "Return compact structural delta snapshot after actions (default: true)."
                    },
                    "safe_mode": {
                        "type": "boolean",
                        "description": "Override daemon safe_mode to block destructive/financial clicks and sensitive file uploads."
                    },
                    "include_diagnostics": {
                        "type": "boolean",
                        "description": "Attach redacted console/network error diagnostics to the returned snapshot (default: false)."
                    }
                },
                "required": ["session_id", "actions"],
                "additionalProperties": false
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_exactly_two_frozen_tools() {
        let tools = mcp_tools_schema();
        let arr = tools.as_array().expect("tools array");
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["name"], "browse");
        assert_eq!(arr[1]["name"], "interact");
    }
}
