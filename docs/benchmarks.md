# `browrust` Benchmarks & Methodology (`v0.2.0`)

All charts in [`README.md`](../README.md) are generated directly from [`docs/bench-results.json`](bench-results.json) via [`scripts/render_charts.py`](../scripts/render_charts.py).

## Environment
- **OS / Arch**: `windows x86_64`
- **Rust Toolchain**: `1.101.0` (`stable-x86_64-pc-windows-gnu`, WinLibs POSIX MSVCRT)
- **Browser**: System Google Chrome `159.0.8154.113` (`--headless=new`)
- **Baseline**: `@playwright/mcp 0.0.88` (`--headless --isolated --executable-path <same chrome.exe>`)
- **Release Profile**: `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`

## Head-to-Head Results (`scripts/bench_compare.mjs`)

| Metric | `browrust 0.2.0` | `@playwright/mcp 0.0.88` | Delta |
| --- | ---: | ---: | --- |
| Startup + MCP `initialize` (median of 3) | **11.6 ms** | 301.9 ms | **26.0× faster** |
| Idle server Private Working Set | **1.6 MB** | 67.8 MB | **42.4× less** |
| Idle server Working Set | **9.1 MB** | 97.9 MB | **10.8× less** |
| Exposed MCP tools | **2 tools** | 25 tools | **−92% tools** |
| Single-page Tier 0 HTTP (cold daemon spawn) | **53.4 ms** | — | — |
| Single-page Tier 0 HTTP (warm daemon) | **3.5 ms** | 389.6 ms | **110.7× faster** |
| Single-page Tier 2 Chrome nav + extract | 496.5 ms | **389.6 ms** | Playwright faster on single cold tab |
| 8-page read (parallel batch vs sequential) | **3.7 ms** | 365.7 ms | **98.8× faster** |
| 8-page MCP output payload | 8.03 KB *(full JSON + `@eN` refs + nonce)* | **2.18 KB** *(snapshot summary)* | Note below |
| Single-tab Chrome Private Working Set | **171.6 MB** | 184.4 MB | **1.07× less** |
| Single-tab Chrome Working Set | 636.4 MB *(14 procs)* | **526.6 MB** *(9 procs)* | Shared DLL pages counted |
| 3 concurrent servers Private Working Set | **294.0 MB** | 575.2 MB | **1.96× less** |
| 3 concurrent servers Working Set | **1,035.1 MB** | 1,618.7 MB | **1.56× less** |
| 3 concurrent Chrome subprocesses | **19 procs** | 24 procs | **−20.8%** |
| 3 concurrent total processes | **23 procs** | 27 procs | **−14.8%** |

### Honest Methodology Notes
1. **Private Working Set vs Working Set**: On Windows, `WorkingSetSize` counts shared read-only pages (such as `chrome.dll`) in every subprocess. `WorkingSetPrivate` (via `Win32_PerfRawData_PerfProc_Process`) isolates true unshared physical memory consumed by each process tree. Both are reported above.
2. **8-page payload**: `browrust`'s JSON MCP response (`8.03 KB`) returns structured metadata, deterministic `@eN` element refs, and randomized untrusted-content nonce wrappers for all 8 pages simultaneously (the extracted content payload itself in `browrust bench` is `2.23 KB`). `@playwright/mcp` returns a compact YAML snapshot string per `browser_navigate`.
3. **Why Tier 2 cold single-tab is slightly slower on first call**: `browrust` enables a CDP `Fetch.requestPaused` SSRF/Scope interceptor, `Runtime`/`Log` diagnostic capture, dialog auto-handling, and polls `wait_for_settle` across 2 consecutive DOM-stability ticks (~120 ms safety window) to avoid premature extraction on hydrating SPAs.

## 8-Trap E2E Accuracy Suite (`browrust bench --json`)

**Score: `8/8 passed`, `0 misclicks`, `3,497 ms` total wall-clock time**
- **Delta repeat compression**: **80.1%** bytes saved
- **Daemon RSS**: **15.0 MB**
- **Built-in 3-server RSS (after closing trap contexts)**: **547.6 MB** (`14` total procs)

| Trap | Result | Tier | Latency | Tool Turns (`browrust` vs 1-action-per-turn) | Detail |
| --- | --- | --- | ---: | ---: | --- |
| `T1 SSR` | PASS | `tier1_ssr` | `0 ms` | `1` vs `1` | JSON-LD + table extracted without Chrome |
| `T2 Form` | PASS | `tier2_browser` | `754 ms` | `1` vs `5` | 5 actions in 1 batched turn |
| `T3 Modal` | PASS | `tier2_browser` | `432 ms` | `2` vs `2` | Clicked modal ref `@e1`, skipped decoy |
| `T4 Cards` | PASS | `tier2_browser` | `234 ms` | `1` vs `1` | Empty SPA root auto-escalated Tier 0 → Tier 2 |
| `T5 Dialog` | PASS | `tier2_browser` | `467 ms` | `2` vs `2` | Clicked native `<dialog open>` ref `@e1` |
| `T6 Div Btn` | PASS | `tier2_browser` | `441 ms` | `2` vs `2` | Clicked non-semantic `<div role="button">` ref `@e1` |
| `T7 403` | PASS | `tier2_browser` | `304 ms` | `1` vs `2` | HTTP 403 JS-cookie challenge auto-escalated |
| `T8 Wizard` | PASS | `tier2_browser` | `699 ms` | `1` vs `7` | 4-step wizard completed in 1 turn (7 actions) |

## Reproducing Locally

```powershell
cargo build --release --bin browrust
node scripts/bench_compare.mjs
python scripts/render_charts.py
```
