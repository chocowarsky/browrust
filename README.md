# `browrust`

A **security-hardened, 3-tier adaptive Rust MCP browser engine** for AI agents.

Built with **zero `unsafe` Rust** (`#![forbid(unsafe_code)]`), zero Node.js/Playwright overhead, a frozen **2-tool MCP schema** for maximum LLM KV-cache reuse, **atomic batched action pipelines**, **incremental structural delta snapshots**, and **defense-in-depth adversarial hardening** at both the HTTP and Chrome CDP layers.

---

## Architecture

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

---

## Key Capabilities

- **3-Tier Adaptive Execution Router**
  - **Tier 0 (`tier0_http`)**: Pooled HTTP/2 fetcher with ETag/If-None-Match LRU caching and bounded-parallel batch reads (up to 32 URLs). Uses Windows SChannel (`native-tls`) on Windows (zero C compiler needed) and `rustls-tls` on Linux/macOS.
  - **Tier 1 (`tier1_ssr`)**: Extracts `application/ld+json`, `__NEXT_DATA__`, `__NUXT__`, and OpenGraph metadata directly without launching Chrome.
  - **Tier 2 (`tier2_browser`)**: Pure-Rust direct Chrome DevTools Protocol (CDP) over WebSocket. Auto-escalates empty SPA shells (`#root`/`#app`/`#__next`), `<noscript>` JS walls, meta-refresh redirects, and `403`/`429`/`503` JS challenge gates.
- **Frozen 2-Tool MCP Schema (`browse`, `interact`)**
  - Keeps tool definitions compact and invariant for high LLM KV-cache hit rates.
- **Delta-Snapshot Engine**
  - Tracks canonical page snapshots per `(session_id, url)` and returns compact `[DELTA]` diffs on repeat reads whenever doing so saves ≥30% of output bytes.
- **Atomic Batched Action Pipelines**
  - `interact` executes up to 32 actions (`navigate`, `fill`, `select`, `check`, `click`, `press`, `scroll`, `wait_for_selector`, `wait_for_text`, `wait_ms`, `back`) in **1 LLM turn** with modal/dialog focus scoping, Shadow-DOM piercing, and non-semantic `<div role="button">` targeting.
- **Security-by-Design (BugHunter Hardened)**
  - **SSRF & DNS Rebinding Guard**: Enforced in both Tier 0/1 (`SafeDnsResolver` IP pinning + redirect validation) and Tier 2 (`Fetch.requestPaused`). Blocks loopback, RFC1918, CGNAT, link-local/IMDS (`169.254.169.254`), IPv4-mapped IPv6, decimal/hex/octal IPs, metadata hostnames, and dangerous schemes (`file:`, `javascript:`, `chrome:`, `gopher:`, `data:`).
  - **Deny-Wins Scope Gate**: Host, boundary-safe wildcard (`*.example.com`), and IP CIDR allow/deny rules.
  - **Prompt Injection Defense (OWASP LLM01)**: Strips Unicode Tag smuggling chars (`U+E0000..U+E007F`), zero-width/bidi chars, and CSS-hidden elements; wraps output in per-session randomized nonce boundaries.
  - **Secret Redaction**: Scrubs Bearer tokens, JWTs, AWS keys, GitHub tokens, Slack tokens, sensitive headers, and sensitive query parameters.
  - **Authenticated Local Daemon IPC**: Strict `127.0.0.1` binding with a 256-bit CSPRNG bearer token checked in constant time (`subtle::ConstantTimeEq`).
  - **Safe Mode (`--safe-mode`)**: Blocks clicking destructive/financial verbs (`delete`, `refund`, `payout`, `transfer`, `purchase`, `reset password`, etc.).

---

## Real Windows Benchmark Snapshot

Measured directly with `.\target\release\browrust.exe bench` on `windows x86_64` (see [docs/benchmarks.md](docs/benchmarks.md) for full details and methodology notes):

| Metric | Measured Value |
| --- | --- |
| Startup + MCP `initialize` | **15.9 ms** |
| Idle MCP server RSS | **9.1 MB** |
| Exposed MCP tools | **2** |
| Single-page Tier 0 HTTP | **4.0 ms** |
| 8-page parallel batch | **1.5 ms** (`2.2 KB` payload) |
| Delta repeat compression | **80.1%** |
| Shared daemon RSS | **14.5 MB** |
| 8-Trap E2E accuracy | **8/8 passed, 0 misclicks** (`3,688 ms`) |

> Note: On Windows, peak multi-context Chrome WorkingSet during the benchmark (with 7 trap `BrowserContext`s left open simultaneously) was `1,825.2 MB` across `38` total processes (`sysinfo` includes shared `chrome.dll` pages across subprocesses). See [docs/benchmarks.md](docs/benchmarks.md).

---

## Quickstart

### Build
```bash
cargo build --release --bin browrust
```

### Run Tests & Benchmark
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
./target/release/browrust bench
```

### CLI Usage
```bash
# Fetch one or more URLs directly via the shared warm daemon
browrust fetch https://example.com https://news.ycombinator.com

# Run the MCP server over stdio (default: loopback & private IPs blocked)
browrust mcp

# Enable safe mode and restrict scope to specific domains
browrust mcp --safe-mode --allow-host "*.example.com" --deny-host "admin.example.com"

# Allow localhost/127.0.0.1 for local dev testing (IMDS & RFC1918 remain blocked)
browrust mcp --allow-loopback

# Gracefully stop the shared daemon and headless Chrome
browrust shutdown
```

### MCP Client Configuration (Antigravity / Claude / Cursor)

```json
{
  "mcpServers": {
    "browrust": {
      "command": "C:\\path\\to\\browrust.exe",
      "args": ["mcp", "--safe-mode"]
    }
  }
}
```

---

## Workspace Layout

```text
browrust/
├── crates/
│   ├── browrust-core/     # Security guards, SSR/HTML extraction, delta engine, cache, protocol
│   ├── browrust-http/     # Tier 0/1 HTTP/2 engine with IP-pinned DNS & parallel batching
│   ├── browrust-cdp/      # Tier 2 direct CDP engine, Chrome launcher, modal extractor, actions
│   ├── browrust-daemon/   # Shared authenticated warm daemon & auto-spawning client
│   └── browrust-mcp/      # Frozen 2-tool MCP stdio server, CLI, 8-trap server, benchmark & tests
├── docs/
│   ├── architecture.md
│   ├── security-audit.md
│   └── benchmarks.md
└── sonar-project.properties
```

## Documentation
- [Architecture](docs/architecture.md)
- [Security Audit & Threat Matrix](docs/security-audit.md)
- [Benchmarks](docs/benchmarks.md)

## License
MIT — see [LICENSE](LICENSE).
