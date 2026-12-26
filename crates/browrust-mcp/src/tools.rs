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
            "description": "Fetch and read one or more HTTP/HTTPS URLs using browrust's 3-tier adaptive engine (Tier 0 HTTP/2 batch -> Tier 1 SSR JSON-LD/__NEXT_DATA__ -> Tier 2 shared warm Chrome CDP). Returns sanitized semantic text with deterministic @eN element refs, optional structural delta diffs, and automatic SPA/403 escalation.",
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
                        "description": "Stable session identifier for isolated cookies, KV-cache friendliness, and delta snapshots."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["semantic", "markdown", "links", "forms", "structured"],
                        "description": "Output format (default: semantic)."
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
                    }
                },
                "required": ["urls"],
                "additionalProperties": false
            }
        },
        {
            "name": "interact",
            "description": "Execute an atomic batched pipeline of browser actions (navigate, fill, click, select, check, press, scroll, wait_for_selector, wait_for_text, wait_ms, back) inside an isolated warm Chrome session. Targets @eN refs from browse or CSS selectors, handles modals/dialogs/shadow-DOM/div-buttons, enforces optional safe_mode, and returns an updated semantic or delta snapshot in 1 turn.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {
                        "type": "string",
                        "description": "Isolated session identifier matching prior browse call."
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
                                    "enum": ["click", "fill", "select", "press", "check", "scroll", "wait_for_selector", "wait_for_text", "wait_ms", "navigate", "back"]
                                },
                                "target": {
                                    "type": "string",
                                    "description": "Element ref (e.g. '@e1') or CSS selector."
                                },
                                "value": {
                                    "type": "string",
                                    "description": "Input text, select value, key name, wait text, or URL."
                                },
                                "amount": {
                                    "type": "integer",
                                    "description": "Milliseconds for wait_* or pixel delta for scroll."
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
                        "description": "Override daemon safe_mode to block destructive/financial clicks."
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
