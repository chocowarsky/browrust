# `browrust` Security Model & Adversarial Hardening

`browrust` is built with `#![forbid(unsafe_code)]` across all workspace crates and applies defense-in-depth inspired by BugHunter offensive/defensive methodology.

## Threat Matrix & Mitigations

| Threat Class | Mitigation | Enforcement Layer |
| --- | --- | --- |
| **SSRF (IPv4/IPv6/IMDS)** | Blocks loopback (`127.0.0.0/8`, `::1`, `localhost`), RFC1918, CGNAT (`100.64.0.0/10`), link-local/IMDS (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0`, `::`), multicast, ULA (`fc00::/7`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), metadata hostnames (`metadata.google.internal`, etc.) | Tier 0/1 (`SsrfGuard`) + Tier 2 (`Fetch.requestPaused`) |
| **Alternate IP Encodings** | Decodes decimal (`2130706433`), hex (`0x7f000001`), octal (`0177.0.0.1`), and shorthand (`127.1`) IPv4 literals before policy checks | `SsrfGuard::validate_domain` |
| **DNS Rebinding (TOCTOU)** | Custom `reqwest::dns::Resolve` validates *every* resolved IP (rejecting split-answer responses) and pins validated `SocketAddr`s into the connection | `SafeDnsResolver` |
| **Redirect Chain SSRF** | Custom redirect policy validates every 3xx hop (max 8 hops) against both `SsrfGuard` and `ScopeGate`; Chrome-level `Fetch.requestPaused` blocks browser redirects and subresource fetches | `HttpEngine` + `BrowserSession` |
| **Dangerous URL Schemes & Host Confusion** | Permits only `http:` and `https:`; blocks `file:`, `javascript:`, `chrome:`, `devtools:`, `gopher:`, `ftp:`, `data:`, and URL userinfo (`allowed.com@evil.com`) | `SsrfGuard` + `ScopeGate` |
| **Scope Escape** | Deterministic deny-wins `ScopeGate` supporting exact hosts, boundary-safe wildcards (`*.example.com` never matches `evil-example.com`), and IP CIDRs | Both HTTP & CDP layers |
| **Prompt Injection (OWASP LLM01)** | Strips Unicode Tag chars (`U+E0000..U+E007F`), zero-width chars, bidi overrides, and CSS-hidden elements (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `aria-hidden="true"`, offscreen fixed/abs elements); wraps content in per-session randomized nonce boundaries and flags suspicious directives | `ContentSanitizer` + HTML/DOM extractors |
| **Secret / PII Leakage** | Deterministic redaction for Bearer tokens, JWTs, AWS keys (`AKIA...`), GitHub tokens (`ghp_`, `github_pat_`), Slack tokens, OpenAI-style keys, sensitive HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, etc.), and sensitive query parameters | `SecretRedactor` |
| **Unauthorized Local Daemon Control** | Binds strictly to `127.0.0.1:0`, requires 256-bit cryptographically random bearer token on first message, validated with constant-time comparison (`subtle::ConstantTimeEq`) | `browrust-daemon::auth` & `server` |
| **Destructive Agent Clicks** | Optional `--safe-mode` blocks clicking controls matching destructive/financial action verbs (`delete`, `refund`, `payout`, `transfer`, `purchase`, `place order`, `reset password`, etc.) | `browrust-cdp::actions` |
| **Cross-Session Contamination** | Each `session_id` runs inside its own CDP `BrowserContext` (isolated cookies, storage, and cache) | `BrowserManager` |

## Residual Risk Notes
- `BROWRUST_CHROME_NO_SANDBOX=1` disables Chrome's OS sandbox and should only be used inside isolated CI containers where user namespaces are unavailable. By default, Chrome runs **with** its sandbox enabled.
- `--allow-loopback` permits `127.0.0.0/8` / `::1` / `localhost` for local development and benchmarking while keeping link-local/IMDS (`169.254.169.254`) and RFC1918 blocked.

## Verification & Scan Results (2026-12-27)

### Automated Adversarial & Security Tests (`cargo test --workspace`)
- **25/25 tests passed** (`0` failed):
  - `browrust-core` (18/18): SSRF schemes/userinfo/loopback/RFC1918/IMDS/IPv4-mapped IPv6/decimal/hex/octal IPs, deny-wins `ScopeGate` & CIDR, `ContentSanitizer` Unicode Tag/zero-width/bidi stripping & delimiter-breakout protection, `SecretRedactor`, safe-mode verb detection, HTML hidden-CSS trap stripping, escalation heuristics, delta engine, LRU cache TTL/eviction.
  - `browrust-daemon` (1/1): 256-bit random bearer token generation & constant-time verification.
  - `browrust-mcp` (1/1): Frozen 2-tool schema invariant.
  - `tests/security_adversarial.rs` (4/4): Direct & HTTP 302 redirect to `169.254.169.254` blocked; hidden CSS + Unicode Tag + zero-width prompt injection neutralized with randomized nonce boundaries; secret/header redaction verified; unauthenticated & wrong-token daemon commands rejected; `--safe-mode` blocked clicking `Delete Account` while allowing `Save Preferences`.
  - `tests/e2e_traps.rs` (1/1): Live Chrome E2E across all 8 traps (`8/8`, `0` misclicks) with 3 independent clients sharing 1 daemon PID & 1 Chrome PID.
- **Static Quality**: `cargo clippy --workspace --all-targets -- -D warnings` passed with **0 errors and 0 warnings**.
- **Orphan Process Audit**: Verified zero leftover `browrust.exe` or benchmark `chrome.exe` processes after test and benchmark teardown.

### SonarQube CLI Scans (`sonar-cli` v1.14.0)
- `sonar analyze secrets crates docs README.md Cargo.toml sonar-project.properties` — **`✅ No secrets found · 627ms` (`exit 0`)**.
- `sonar analyze dependency-risks` — project `chocowarsky_browrust` is not yet registered on SonarCloud (`Project 'chocowarsky_browrust' could not be found or is not accessible`).
- `sonar analyze agentic --file crates/browrust-core/src/security/ssrf.rs` — `Vortex analysis is not available on this connection.`
