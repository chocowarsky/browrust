# `browrust` Architecture (`v0.2.0`)

`browrust` is a security-hardened, 3-tier adaptive Rust MCP browser engine designed for AI agents, supporting both ephemeral isolated sessions and persistent logged-in browser profiles.

## System Topology

```mermaid
flowchart LR
    subgraph Agents["AI Agent Processes (N concurrent)"]
        M1["browrust mcp #1"]
        M2["browrust mcp #2"]
        M3["browrust mcp #3"]
    end

    subgraph Daemon["Shared Warm Daemon (127.0.0.1, 256-bit Bearer Auth)"]
        AUTH["Constant-Time Auth Gate"]
        ROUTER["3-Tier Adaptive Router + Domain Tier Ledger"]
        DELTA["Delta-Snapshot Engine"]
        SAN["Prompt-Injection Sanitizer & Secret Redactor"]
        T0["Tier 0: reqwest HTTP/2 + IP-Pinned DNS + ETag LRU"]
        T1["Tier 1: JSON-LD / __NEXT_DATA__ / __NUXT__ / OG"]
        T2["Tier 2: Direct CDP (tokio-tungstenite)"]
    end

    subgraph Chrome["1 Shared Chrome (Persistent Profile or Ephemeral)"]
        C1["Default Context (persisted cookies/logins)"]
        C2["BrowserContext (incognito: session)"]
        C3["Multi-tab slots + Diagnostics + Dialog guard"]
    end

    M1 --> AUTH
    M2 --> AUTH
    M3 --> AUTH
    AUTH --> ROUTER
    ROUTER --> T0
    T0 --> T1
    ROUTER -->|SPA / 401 / 403 / JS wall| T2
    T0 --> SAN
    T1 --> SAN
    T2 --> SAN
    SAN --> DELTA
    T2 --> C1
    T2 --> C2
    T2 --> C3
```

## Workspace Crates

| Crate | Responsibility |
| --- | --- |
| `browrust-core` | Domain types, `ProfileManager` (validated persistent profile metadata & policies), `SsrfGuard`, deny-wins `ScopeGate`, `ContentSanitizer`, `SecretRedactor`, `check_safe_upload_path`, HTML5 semantic & Tier 1 SSR extraction, `EscalationDetector` (incl. 401/auth-wall redirects), `DomainTierLedger`, `DeltaEngine`, `PageCache`, IPC protocol |
| `browrust-http` | Tier 0/1 connection-pooled HTTP/2 engine (`native-tls` SChannel on Windows, `rustls-tls` on Unix), IP-pinned `SafeDnsResolver`, per-hop redirect validator, bounded parallel batch fetching (up to 32 URLs) |
| `browrust-cdp` | Tier 2 pure-Rust direct CDP client: hardened Chrome launcher (ephemeral, persistent `--user-data-dir`, clean login window, loopback `--cdp-url` attach), graceful `Browser.close` cookie flush, multiplexed WebSocket JSON-RPC transport, multi-tab management, JS dialog auto-handling, redacted console/network diagnostics, PNG screenshots, Shadow-DOM/iframe/contenteditable/auth-wall extractor, real mouse/keyboard batched action pipelines |
| `browrust-daemon` | Shared loopback daemon with 256-bit random bearer token validated via `subtle::ConstantTimeEq`, per-profile policy merging (deny-wins), lazy Chrome startup, idle shutdown timer, and auto-spawning client |
| `browrust-mcp` | Frozen 2-tool MCP stdio server (`browse`, `interact`) with native multimodal PNG `image` blocks, CLI (`mcp`, `daemon`, `fetch`, `profile`, `setup`, `doctor`, `demo`, `bench`, `shutdown`), embedded `SKILL.md`, 8-trap fixture server, and E2E test suites |

## Key Design Decisions

### 1. Frozen 2-Tool Schema for Maximum KV-Cache Reuse
Exposing only `browse` and `interact` with deterministic JSON key ordering keeps the tool prefix tiny and invariant across turns, avoiding the context bloat and cache busting typical of 20–30 tool wrappers. All 26 human-like actions and 7 read modes live cleanly inside those 2 tools.

### 2. Persistent Accounts Without Compromising Security
- `browrust profile create <name>` creates a validated profile directory under `<state_dir>/profiles/<name>/chrome-data` plus a `meta.json` policy file.
- `browrust profile login <name> [url]` stops any running daemon for that profile, launches a clean visible Chrome window (`--disable-blink-features=AutomationControlled`, OS-native cookie encryption on Windows/macOS), lets the owner sign in manually (including 2FA/CAPTCHA), and closes cleanly.
- `--persist --profile <name>` reuses that exact cookie/storage state across restarts. Graceful CDP `Browser.close` ensures SQLite cookie DBs flush cleanly on shutdown.
- Prefixing `session_id` with `"incognito:"` or `"ephemeral:"` forces a throwaway isolated `BrowserContext` even when persistence is enabled.
- `--cdp-url http://127.0.0.1:9222` (or `ws://...`) attaches to an already-running browser without ever killing it on exit.

### 3. 3-Tier Adaptive Routing with Auth-Wall Awareness
- **Tier 0 (HTTP/2 Fast-Path)**: Docs, news, blogs, and APIs complete in single-digit ms without Chrome.
- **Tier 1 (Structured SSR Fast-Path)**: Extracts `application/ld+json`, `__NEXT_DATA__`, `__NUXT__`, and OpenGraph directly from SSR HTML.
- **Tier 2 (Shared Warm Chrome CDP)**: Auto-escalates on empty SPA shells (`#root`, `#app`, `#__next`), `<noscript>` JS requirements, meta-refresh shells, `401` responses, auth-wall redirects (`accounts.google.com`, `/login`, `/signin`, `/oauth`), and `403`/`429`/`503` JS challenges.

### 4. Multimodal Output, Dialog Guard & Diagnostics
- `mode: "screenshot"` and `ActionKind::Screenshot` save PNGs under `<state_dir>/screenshots/` and emit native MCP `{ "type": "image", "data": "<b64>", "mimeType": "image/png" }` blocks so vision-capable LLMs can inspect rendered UIs directly.
- `Page.javascriptDialogOpening` events are auto-handled (dismiss by default, or armed via `handle_dialog`) so `alert()`/`confirm()`/`prompt()` never hang agent loops.
- Redacted console warnings/errors, log errors, and HTTP ≥ 400 responses are captured in a bounded ring buffer and returned via `mode: "diagnostics"` or `include_diagnostics: true`.

### 5. Zero-Friction Agent Setup (`browrust setup` & `doctor`)
`skills/browrust/SKILL.md` is embedded right inside the `browrust` binary via `include_str!`. Running `browrust setup --client auto` safely merges `mcpServers.browrust` into detected clients (Antigravity, Claude Code, Claude Desktop, Cursor, Windsurf, Gemini CLI, Codex) without overwriting sibling entries and installs `SKILL.md`. `browrust doctor` performs a live MCP stdio handshake self-test.
