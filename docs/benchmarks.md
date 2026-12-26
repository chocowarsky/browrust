# `browrust` Benchmarks

All figures below were measured directly on this machine using the compiled release binary (`cargo build --release --bin browrust`, `.\target\release\browrust.exe bench`).

## Environment
- **OS / Arch**: `windows x86_64`
- **Rust Toolchain**: `1.101.0` (`stable-x86_64-pc-windows-gnu`, WinLibs POSIX MSVCRT)
- **Browser**: Local Google Chrome (`--headless=new`)
- **Profile**: Release (`lto = "thin"`, `codegen-units = 1`, `opt-level = 3`, `strip = true`, `panic = "abort"`)

## Raw Measured Results

| Metric | Measured Value | Notes |
| --- | --- | --- |
| Startup + MCP `initialize` | **15.9 ms** | Cold spawn + JSON-RPC `initialize` handshake |
| Idle MCP server RSS | **9.1 MB** | Before daemon/Chrome launch |
| Exposed MCP tools | **2** | Frozen schema (`browse`, `interact`) |
| Single-page Tier 0 HTTP | **4.0 ms** | Loopback HTTP + semantic extraction |
| Single-page Tier 2 Chrome | **821.0 ms** | Includes initial page load + batched 5-action form + extract |
| 8-page parallel batch | **1.5 ms** | Cold cache, 8 URLs concurrently |
| 8-page HTTP payload | **2.2 KB** | Semantic output: **2.2 KB** |
| Delta repeat compression | **80.1%** | Repeat read of same URL in same session |
| Shared daemon RSS | **14.5 MB** | Single loopback daemon serving all MCP clients |
| Single-tab Chrome RSS | **670.4 MB** (`14` procs) | `sysinfo` Windows WorkingSet (includes shared `chrome.dll` pages across subprocesses) |
| 3 concurrent MCP servers + daemon + Chrome RSS | **1,825.2 MB** (`38` total procs) | Measured with all 7 trap `BrowserContext`s still open (no `CloseSession` between traps) |

> **Measurement Note (Memory Honesty):** `sysinfo::Process::memory()` on Windows reports `WorkingSetSize`, which double-counts shared read-only pages (such as `chrome.dll`) across Chrome child processes. In addition, the benchmark left `T2`–`T8` browser contexts open simultaneously when sampling the 3-server total, reflecting peak multi-context load rather than an idle single-tab footprint.

## 8-Trap E2E Accuracy Suite

**Score: `8/8 passed`, `0 misclicks`, `3,688 ms` total wall-clock time**

| Trap | Result | Execution Tier | Latency | Detail |
| --- | --- | --- | --- | --- |
| `T1 SSR` | PASS | `tier1_ssr` | `0 ms` | JSON-LD + table extracted without Chrome |
| `T2 Form` | PASS | `tier2_browser` | `822 ms` | 5 actions executed in 1 batched `interact` turn |
| `T3 Modal` | PASS | `tier2_browser` | `473 ms` | Clicked modal ref `@e1`, skipped decoy button |
| `T4 Cards` | PASS | `tier2_browser` | `251 ms` | Empty SPA root auto-escalated Tier 0 → Tier 2 |
| `T5 Dialog` | PASS | `tier2_browser` | `468 ms` | Clicked native `<dialog open>` ref `@e1` |
| `T6 Div Btn` | PASS | `tier2_browser` | `466 ms` | Clicked non-semantic `<div role="button">` ref `@e1` |
| `T7 403` | PASS | `tier2_browser` | `328 ms` | HTTP 403 JS-cookie challenge auto-escalated Tier 0 → Tier 2 |
| `T8 Wizard` | PASS | `tier2_browser` | `713 ms` | 4-step wizard completed in 1 turn (7 actions) |

## Reproducing Locally

```powershell
cargo build --release --bin browrust
.\target\release\browrust.exe bench
.\target\release\browrust.exe bench --json
```
