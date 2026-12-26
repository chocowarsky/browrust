<div align="center">

<img src="assets/logo.svg" width="84" alt="browrust logo" />

# `browrust`

**AI-native, security-hardened, 3-tier adaptive Rust MCP browser engine.**

Zero Node.js. Zero Playwright. Zero `unsafe` Rust. Persistent accounts. 2 frozen MCP tools.

[![CI](https://github.com/chocowarsky/browrust/actions/workflows/ci.yml/badge.svg)](https://github.com/chocowarsky/browrust/actions/workflows/ci.yml)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=chocowarsky_browrust&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=chocowarsky_browrust)
[![Release](https://img.shields.io/github/v/release/chocowarsky/browrust?style=flat-square&color=f97316)](https://github.com/chocowarsky/browrust/releases)
[![Rust](https://img.shields.io/badge/Rust-1.101%2B-orange?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![Unsafe](https://img.shields.io/badge/unsafe-forbid-10b981?style=flat-square)](docs/security-audit.md)
[![Tests](https://img.shields.io/badge/tests-34%2F34%20passed-10b981?style=flat-square)](docs/security-audit.md)
[![Traps](https://img.shields.io/badge/UI%20traps-8%2F8%20%C2%B7%200%20misclicks-f97316?style=flat-square)](docs/benchmarks.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

</div>

---

## Give This Repo to Your AI Agent (1-Link Setup)

Hand **`https://github.com/chocowarsky/browrust`** to any coding agent (Antigravity, Claude Code, Cursor, Windsurf, Gemini CLI, Codex, or OpenBot) with:

> *"Install and connect `https://github.com/chocowarsky/browrust` using `AI_INSTALL.md`, then verify with `browrust doctor`."*

Or run the **1-line installer** directly (downloads prebuilt binary from GitHub Releases, verifies SHA-256, auto-wires MCP configs, installs `SKILL.md`, and runs `browrust doctor`):

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/chocowarsky/browrust/main/install.ps1 | iex
```

```sh
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/chocowarsky/browrust/main/install.sh | sh
```

```sh
# Or build from source with Cargo
cargo install --git https://github.com/chocowarsky/browrust --bin browrust
browrust setup --client auto
browrust doctor
```

---

## Persistent Profiles & Logged-In Accounts

Give your AI agent access to authenticated sites (Google, GitHub, Notion, X, etc.) **without ever pasting passwords or cookies into chat**:

```sh
# 1. Create a named persistent profile (with optional per-profile safety policy)
browrust profile create work --description "Work Google & GitHub" --safe-mode

# 2. Sign in once yourself in a clean, visible Chrome window (handles 2FA/CAPTCHA naturally)
browrust profile login work https://accounts.google.com

# 3. Auto-wire your AI client(s) to reuse that logged-in profile
browrust setup --client auto --persist --profile work
```

**More session modes:**
- **Attach to your already-open Chrome** (loopback-validated): `browrust mcp --cdp-url http://127.0.0.1:9222`
- **Mix logged-in & clean browsing**: prefix `session_id` with `"incognito:"` or `"ephemeral:"` to isolate a single call even when `--persist` is on.
- **Portable cookie state**: `browrust profile export-state work --out state.json` / `import-state work --in state.json` (Playwright-compatible `storageState` JSON).
- **Anti-exfiltration by design**: Raw cookies and OS-encrypted DBs (Windows DPAPI / macOS Keychain) stay inside Chrome and are **never** exposed to the LLM. If a page hits a login wall, 2FA prompt, or CAPTCHA, `browrust` emits a read-only `auth_notice` so the agent pauses and asks the owner to sign in.

---

## Competitive Landscape

![browrust v0.2.0 Competitive Landscape Matrix](assets/competitor-comparison.svg)

| Engine | Core | 3-Tier HTTP→SSR→CDP | Frozen 2-Tool MCP | Persistent Profiles | One-Cmd Login | SSRF + Injection Guard | Safe Uploads / Clicks | Multimodal PNG + Diag | 1-Link Setup + Doctor |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`browrust v0.2.0`** | **Rust** | ✅ | ✅ (`2`) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `agent-browser` | Rust/TS | — | — | ✅ | ~ | — | — | ✅ | ~ |
| `@playwright/mcp` | Node.js | — | `25` tools | ~ | — | — | — | ✅ | — |
| `chrome-devtools-mcp` | Node.js | — | `26+` tools | attach | — | — | — | ✅ | — |
| `PinchTab` | Go | — | ~ | ✅ | — | — | — | ~ | — |
| `Lightpanda` | Zig | — | ~ | — | — | — | — | — | — |
| `browser-use` | Python | — | framework | ~ | — | — | — | ✅ | — |

---

## Proof: Head-to-Head vs `@playwright/mcp 0.0.88`

Measured directly on `windows x86_64` against the **exact same Chrome `159.0.8154.113` binary** and local loopback fixtures using [`scripts/bench_compare.mjs`](scripts/bench_compare.mjs):

![browrust vs Playwright MCP Resource and Latency Benchmark](assets/bench-resource-comparison.svg)

| Metric | `browrust 0.2.0` | `@playwright/mcp 0.0.88` | Delta |
| --- | ---: | ---: | --- |
| **Startup + MCP `initialize`** | **11.6 ms** | 301.9 ms | **26.0× faster** |
| **Idle MCP server RSS (Private WS)** | **1.6 MB** *(WS: 9.1 MB)* | 67.8 MB *(WS: 97.9 MB)* | **42.4× less** *(WS: 10.8×)* |
| **Exposed MCP tools** | **2 tools** | 25 tools | **−92% tools** |
| **Single-page read (Tier 0 warm)** | **3.5 ms** | 389.6 ms | **110.7× faster** |
| **Single-tab Chrome (Private WS)** | **171.6 MB** | 184.4 MB | **1.07× less** |
| **8-page read (batch, cold)** | **3.7 ms** | 365.7 ms | **98.8× faster** |
| **3 concurrent servers (Private WS)** | **294.0 MB** *(WS: 1,035 MB)* | 575.2 MB *(WS: 1,619 MB)* | **1.96× less** *(WS: 1.56×)* |
| **3 concurrent Chrome / total procs** | **19 / 23** | 24 / 27 | **−20.8% / −14.8%** |

> *Honesty note:* Full methodology, raw JSON ([`docs/bench-results.json`](docs/bench-results.json)), and Working Set vs Private Working Set explanations are documented in [docs/benchmarks.md](docs/benchmarks.md).

---

## 8-Trap E2E Accuracy & Token Efficiency

Atomic batched action pipelines (`interact`) execute multi-field forms and 4-step wizards in **1 LLM turn**, while the delta-snapshot engine cuts repeat snapshot bytes by **80.1%**.

![browrust 8-Trap E2E Accuracy and Batched Turn Efficiency](assets/bench-traps-and-efficiency.svg)

---

## Security Scorecard (BugHunter Hardened)

Every crate enforces `#![forbid(unsafe_code)]`, and SSRF / scope / prompt-injection / secret-upload defenses apply symmetrically across both HTTP/2 (Tier 0/1) and Chrome CDP (Tier 2).

![browrust Adversarial Security Scorecard](assets/security-scorecard.svg)

---

## Architecture

![browrust 3-Tier Adaptive Architecture Diagram](assets/architecture-diagram.svg)

### Frozen 2-Tool Human-Like MCP Surface
- **`browse`**: Parallel HTTP/2 batching (up to 32 URLs), SSR JSON-LD/`__NEXT_DATA__`/`__NUXT__`, semantic Markdown + `@eN` refs, `mode: "screenshot"` (native MCP PNG `image` block), `mode: "diagnostics"` (redacted console errors & HTTP ≥ 400), `auth_notice` detection, delta diffs, and automatic SPA/401/403 escalation.
- **`interact`**: 26 atomic actions executed in 1 turn — `click` (real CDP mouse events + `elementFromPoint` check), `double_click`, `hover`, `fill` (supports `contenteditable`), `type`, `select`, `check`, `press`, `focus`, `scroll`, `scroll_into_view`, `upload_file` (`safe_mode` blocks `.env`/keys/cookies), `screenshot`, `wait_for_selector`, `wait_for_text`, `wait_for_url`, `wait_ms`, `navigate`, `back`, `forward`, `reload`, `new_tab`, `switch_tab`, `close_tab`, `list_tabs`, and `handle_dialog`.

---

## CLI Quick Reference

```bash
# Fetch URLs via the shared warm daemon
browrust fetch https://example.com https://news.ycombinator.com

# Persistent account workflows
browrust profile list
browrust profile create work --description "Work account" --safe-mode
browrust profile login work https://accounts.google.com
browrust fetch --persist --profile work https://mail.google.com
browrust profile export-state work --out state.json
browrust profile import-state work --in state.json

# Setup & diagnostics
browrust setup --client auto [--persist --profile work] [--dry-run]
browrust doctor

# Live visible Chrome demo (orange click highlight + CDP history back)
browrust demo https://coinmarketcap.com --cycles 2 --delay-ms 1800

# Stop shared daemon cleanly (flushes persistent SQLite cookies via Browser.close)
browrust shutdown [--profile work]
```

## Documentation
- [AI_INSTALL.md](AI_INSTALL.md) — Automated installation runbook for AI agents
- [llms.txt](llms.txt) — Machine-readable summary for LLM ingestion
- [skills/browrust/SKILL.md](skills/browrust/SKILL.md) — Embedded Agent Skill
- [docs/architecture.md](docs/architecture.md) — System topology & design decisions
- [docs/benchmarks.md](docs/benchmarks.md) — Benchmark methodology & raw results
- [docs/security-audit.md](docs/security-audit.md) — Threat matrix & verification log

## License
MIT — see [LICENSE](LICENSE).
