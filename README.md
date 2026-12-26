<div align="center">

# `browrust`

**Security-hardened, 3-tier adaptive Rust MCP browser engine for AI agents.**

Zero Node.js. Zero Playwright. Zero `unsafe` Rust. One shared warm Chrome daemon.

[![Rust](https://img.shields.io/badge/Rust-1.101%2B-orange?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![Unsafe](https://img.shields.io/badge/unsafe-forbid-10b981?style=flat-square)](docs/security-audit.md)
[![Tests](https://img.shields.io/badge/tests-25%2F25%20passed-10b981?style=flat-square)](docs/security-audit.md)
[![Traps](https://img.shields.io/badge/UI%20traps-8%2F8%20%C2%B7%200%20misclicks-f97316?style=flat-square)](docs/benchmarks.md)
[![Secrets](https://img.shields.io/badge/SonarQube%20secrets-0-10b981?style=flat-square)](docs/security-audit.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

</div>

---

## Proof: Head-to-Head vs `@playwright/mcp 0.0.88`

Measured directly on `windows x86_64` against the **exact same Chrome `159.0.8154.113` binary** and local loopback fixtures using [`scripts/bench_compare.mjs`](scripts/bench_compare.mjs):

![browrust vs Playwright MCP Resource and Latency Benchmark](assets/bench-resource-comparison.svg)

| Metric | `browrust 0.1.0` | `@playwright/mcp 0.0.88` | Delta |
| --- | ---: | ---: | --- |
| **Startup + MCP `initialize`** | **16.4 ms** | 376.1 ms | **22.9× faster** |
| **Idle MCP server RSS (Private WS)** | **1.6 MB** *(WS: 9.0 MB)* | 67.6 MB *(WS: 97.7 MB)* | **42.2× less** *(WS: 10.9×)* |
| **Exposed MCP tools** | **2 tools** | 25 tools | **−92% tools** |
| **Single-page read (Tier 0 warm)** | **5.2 ms** | 468.3 ms | **90.8× faster** |
| **Single-tab Chrome (Private WS)** | **164.0 MB** | 180.7 MB | **1.10× less** |
| **8-page read (batch, cold)** | **5.0 ms** | 345.4 ms | **69.1× faster** |
| **3 concurrent servers (Private WS)** | **283.9 MB** *(WS: 1,023 MB)* | 578.4 MB *(WS: 1,623 MB)* | **2.04× less** *(WS: 1.59×)* |
| **3 concurrent Chrome / total procs** | **19 / 23** | 24 / 27 | **−20.8% / −14.8%** |

> *Honesty note:* Full methodology, raw JSON ([`docs/bench-results.json`](docs/bench-results.json)), and Working Set vs Private Working Set explanations are documented in [docs/benchmarks.md](docs/benchmarks.md).

---

## 8-Trap E2E Accuracy & Token Efficiency

Atomic batched action pipelines (`interact`) execute multi-field forms and 4-step wizards in **1 LLM turn**, while the delta-snapshot engine cuts repeat snapshot bytes by **80.1%**.

![browrust 8-Trap E2E Accuracy and Batched Turn Efficiency](assets/bench-traps-and-efficiency.svg)

---

## Security Scorecard (BugHunter Hardened)

Every crate enforces `#![forbid(unsafe_code)]`, and SSRF / scope / prompt-injection defenses apply symmetrically across both HTTP/2 (Tier 0/1) and Chrome CDP (Tier 2).

![browrust Adversarial Security Scorecard](assets/security-scorecard.svg)

---

## Architecture

![browrust 3-Tier Adaptive Architecture Diagram](assets/architecture-diagram.svg)

### Why `browrust`?
- **3-Tier Adaptive Router**: Serves static pages over pooled HTTP/2 (`Tier 0`), extracts `application/ld+json`, `__NEXT_DATA__`, `__NUXT__`, and OpenGraph directly (`Tier 1`), and auto-escalates to shared warm Chrome CDP (`Tier 2`) only when JS hydration, empty SPA shells, or `403` JS challenges appear.
- **Frozen 2-Tool MCP Schema (`browse`, `interact`)**: Eliminates tool-bloat overhead and keeps prompt prefixes invariant for high LLM KV-cache hit rates.
- **Bounded Session Pool**: Isolates each `session_id` in its own CDP `BrowserContext` (separate cookies/storage) and caps idle contexts at `4`, evicting the oldest automatically.
- **Zero-C Windows TLS**: Uses Windows SChannel (`native-tls`) on Windows and `rustls-tls` on Linux/macOS.

---

## Quickstart

### Build
```bash
cargo build --release --bin browrust
```

### Verify & Reproduce Benchmarks / Charts
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Built-in 8-trap & resource benchmark
./target/release/browrust bench

# Head-to-head comparison vs @playwright/mcp & regenerate README SVG charts
node scripts/bench_compare.mjs
python scripts/render_charts.py
```

### CLI Usage
```bash
# Fetch one or more URLs via the shared warm daemon
browrust fetch https://example.com https://news.ycombinator.com

# Run the frozen 2-tool MCP server over stdio (loopback & private IPs blocked by default)
browrust mcp

# Enable safe mode and restrict scope to explicit domains
browrust mcp --safe-mode --allow-host "*.example.com" --deny-host "admin.example.com"

# Allow localhost/127.0.0.1 for local testing (IMDS & RFC1918 remain blocked)
browrust mcp --allow-loopback

# Watch browrust operate live in a visible Chrome window (orange click highlight + CDP back)
browrust demo https://coinmarketcap.com --cycles 2 --delay-ms 1800

# Run fetch/mcp with a visible Chrome window
browrust fetch --force-browser --headed https://example.com

# Gracefully stop the shared daemon and Chrome process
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
├── assets/                # Editorial dark-mode SVG proof charts (generated from real benchmarks)
├── crates/
│   ├── browrust-core/     # Security guards, SSR/HTML extraction, delta engine, cache, protocol
│   ├── browrust-http/     # Tier 0/1 HTTP/2 engine with IP-pinned DNS & parallel batching
│   ├── browrust-cdp/      # Tier 2 direct CDP engine, lean Chrome launcher, modal extractor, actions
│   ├── browrust-daemon/   # Shared authenticated warm daemon & auto-spawning client
│   └── browrust-mcp/      # Frozen 2-tool MCP stdio server, CLI, 8-trap server, benchmark & tests
├── docs/
│   ├── architecture.md
│   ├── benchmarks.md
│   ├── bench-results.json
│   └── security-audit.md
└── scripts/
    ├── bench_compare.mjs  # Head-to-head harness vs @playwright/mcp
    └── render_charts.py   # Zero-dependency SVG chart generator
```

## Documentation
- [Architecture](docs/architecture.md)
- [Benchmarks & Methodology](docs/benchmarks.md)
- [Security Audit & Threat Matrix](docs/security-audit.md)

## License
MIT — see [LICENSE](LICENSE).
