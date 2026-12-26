# `browrust` Architecture

`browrust` is a security-hardened, 3-tier adaptive Rust MCP browser engine designed for AI agents.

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

    subgraph Chrome["1 Shared Headless Chrome"]
        C1["BrowserContext (session A)"]
        C2["BrowserContext (session B)"]
        C3["BrowserContext (session C)"]
    end

    M1 --> AUTH
    M2 --> AUTH
    M3 --> AUTH
    AUTH --> ROUTER
    ROUTER --> T0
    T0 --> T1
    ROUTER -->|SPA / 403 / JS wall| T2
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
| `browrust-core` | Domain types, `SsrfGuard`, deny-wins `ScopeGate`, `ContentSanitizer`, `SecretRedactor`, HTML5 semantic & Tier 1 SSR extraction, `EscalationDetector`, `DomainTierLedger`, `DeltaEngine`, `PageCache`, IPC protocol structs |
| `browrust-http` | Tier 0/1 connection-pooled HTTP/2 engine (`rustls-tls`), custom IP-pinned `SafeDnsResolver`, per-hop redirect validator, bounded parallel batch fetching (up to 32 URLs) |
| `browrust-cdp` | Tier 2 pure-Rust direct Chrome DevTools Protocol client: hardened Chrome launcher, multiplexed WebSocket JSON-RPC transport, isolated `BrowserContext` sessions, resource blocking, `Fetch.requestPaused` SSRF/Scope interceptor, Shadow-DOM & modal-aware extractor, batched atomic action pipeline executor |
| `browrust-daemon` | Shared loopback daemon with 256-bit random bearer token validated via `subtle::ConstantTimeEq`, lazy Chrome startup, per-session context reuse, idle shutdown timer, and auto-spawning client |
| `browrust-mcp` | Frozen 2-tool MCP stdio server (`browse`, `interact`), CLI (`fetch`, `daemon`, `bench`, `shutdown`), built-in 8-trap HTTP fixture server, and real Windows benchmark harness |

## Key Design Decisions

### 1. Frozen 2-Tool Schema for Maximum KV-Cache Reuse
Exposing only `browse` and `interact` with deterministic JSON key ordering keeps the tool prefix tiny and invariant across turns, avoiding the context bloat and cache busting typical of 20–30 tool Playwright MCP wrappers.

### 2. 3-Tier Adaptive Routing with Automatic Escalation
- **Tier 0 (HTTP/2 Fast-Path)**: Most documentation, news, blogs, and API endpoints complete in single-digit milliseconds with zero Chrome overhead.
- **Tier 1 (Structured SSR Fast-Path)**: Extracts `application/ld+json`, `__NEXT_DATA__`, `__NUXT__`, and OpenGraph metadata directly from SSR HTML.
- **Tier 2 (Shared Warm Chrome CDP)**: Escalates automatically when `EscalationDetector` detects empty SPA shells (`#root`, `#app`, `#__next`), `<noscript>` JS requirements, meta-refresh shells, or `403`/`429`/`503` JS challenge gates. The `DomainTierLedger` caches each host's effective tier.

### 3. Delta-Snapshot Engine
Every `(session_id, url)` tracks its last canonical snapshot. Repeat reads emit compact structural diffs (`[DELTA: unchanged]` or `+`/`-` line diffs) whenever doing so saves at least 30% of output bytes.

### 4. Atomic Batched Action Pipelines
`interact` executes up to 32 ordered steps (`navigate`, `fill`, `select`, `check`, `click`, `press`, `scroll`, `wait_for_selector`, `wait_for_text`, `wait_ms`, `back`) in a single MCP tool call, letting agents finish multi-field forms and multi-step wizards in **1 LLM turn**.

### 5. Modal Focus Scoping & 0-Misclick Refs
The live DOM extractor detects `<dialog open>`, `[aria-modal="true"]`, and high-`z-index` fixed modal overlays, scoping emitted `@e1..@eN` refs strictly inside the active modal and tagging nodes with `data-browrust-ref` attributes.
