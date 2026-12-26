# `browrust` Security Model & Adversarial Hardening (`v0.2.0`)

`browrust` enforces `#![forbid(unsafe_code)]` across all 5 workspace crates and applies symmetric defense-in-depth across Tier 0/1 HTTP/2 and Tier 2 Chrome CDP.

## Threat Matrix & Mitigations

| Threat Class | Mitigation | Enforcement Layer |
| --- | --- | --- |
| **SSRF (IPv4/IPv6/IMDS)** | Blocks loopback (`127.0.0.0/8`, `::1`, `localhost`), RFC1918, CGNAT (`100.64.0.0/10`), link-local/IMDS (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0`, `::`), multicast, ULA (`fc00::/7`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), metadata hostnames (`metadata.google.internal`, etc.) | Tier 0/1 (`SsrfGuard`) + Tier 2 (`Fetch.requestPaused`) |
| **Alternate IP Encodings** | Decodes decimal (`2130706433`), hex (`0x7f000001`), octal (`0177.0.0.1`), and shorthand (`127.1`) IPv4 literals before policy checks | `SsrfGuard::validate_domain` |
| **DNS Rebinding (TOCTOU)** | Custom `reqwest::dns::Resolve` validates *every* resolved IP (rejecting split-answer responses) and pins validated `SocketAddr`s into the connection | `SafeDnsResolver` |
| **Redirect Chain SSRF** | Custom redirect policy validates every 3xx hop (max 8 hops) against both `SsrfGuard` and `ScopeGate`; Chrome-level `Fetch.requestPaused` blocks browser redirects and subresource fetches | `HttpEngine` + `BrowserSession` |
| **Dangerous URL Schemes & Host Confusion** | Permits only `http:` and `https:`; blocks `file:`, `javascript:`, `chrome:`, `devtools:`, `gopher:`, `ftp:`, `data:`, and URL userinfo (`allowed.com@evil.com`) | `SsrfGuard` + `ScopeGate` |
| **Scope Escape** | Deterministic deny-wins `ScopeGate` supporting exact hosts, boundary-safe wildcards (`*.example.com` never matches `evil-example.com`), and IP CIDRs; per-profile `deny_hosts` always union with CLI flags | Both HTTP & CDP layers + `ProfileManager` |
| **Prompt Injection (OWASP LLM01)** | Strips Unicode Tag chars (`U+E0000..U+E007F`), zero-width chars, bidi overrides, and CSS-hidden elements (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `aria-hidden="true"`, offscreen fixed/abs elements); wraps content in per-session randomized nonce boundaries and flags suspicious directives | `ContentSanitizer` + HTML/DOM extractors |
| **Secret / PII Leakage** | Deterministic redaction for Bearer tokens, JWTs, AWS keys (`AKIA...`), GitHub tokens (`ghp_`, `github_pat_`), Slack tokens, OpenAI-style keys, sensitive HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, etc.), sensitive query parameters, console errors, and dialog messages | `SecretRedactor` |
| **Persistent Profile Cookie Isolation** | Raw cookies and OS-encrypted DBs stay strictly inside Chrome (`0o700`/`0o600` on Unix) and are **never** returned to the LLM. Profile names reject path traversal (`..`, `/`, `\`), reserved OS device names, and `ephemeral`. External `--cdp-url` attach is restricted to loopback by default. | `ProfileManager` + `ChromeInstance` |
| **Sensitive File Upload Exfiltration** | Under `--safe-mode`, `upload_file` blocks `.env`, `.env.*`, `.ssh`, `id_rsa`, `id_ed25519`, `.aws`, `credentials`, `.npmrc`, `.netrc`, `.git-credentials`, `mcp_config.json`, `daemon.json`, browser `Cookies`/`Login Data`/`Local State`, and `*.pem`/`*.key`/`*.pfx`/`*.p12` | `check_safe_upload_path` (`browrust-cdp::actions`) |
| **HITL Auth-Wall & CAPTCHA Safety** | Read-only detector surfaces `auth_notice` (`login_wall`, `two_factor`, `captcha_detected`) so agents pause and hand off to the owner (`browrust profile login`) instead of requesting passwords or attempting to bypass challenges | `DOM_EXTRACT_JS` (`browrust-cdp`) |
| **Unauthorized Local Daemon Control** | Binds strictly to `127.0.0.1:0`, requires 256-bit cryptographically random bearer token on first message, validated with constant-time comparison (`subtle::ConstantTimeEq`) | `browrust-daemon::auth` & `server` |
| **Destructive Agent Clicks** | Optional `--safe-mode` blocks clicking controls matching destructive/financial action verbs (`delete`, `refund`, `payout`, `transfer`, `purchase`, `place order`, `reset password`, etc.) | `browrust-cdp::actions` |

## Residual Risk Notes
- `BROWRUST_CHROME_NO_SANDBOX=1` disables Chrome's OS sandbox and should only be used inside isolated CI containers where user namespaces are unavailable. By default, Chrome runs **with** its sandbox enabled.
- `BROWRUST_ALLOW_REMOTE_CDP=1` relaxes the loopback-only restriction for `--cdp-url` and should only be enabled over trusted encrypted tunnels.
- `--allow-loopback` permits `127.0.0.0/8` / `::1` / `localhost` for local development and benchmarking while keeping link-local/IMDS (`169.254.169.254`) and RFC1918 blocked.
- Persistent profiles (`--persist`) share Chrome's default context so real account cookies survive restarts. Prefix `session_id` with `incognito:` whenever running untrusted browsing alongside logged-in accounts.

## Verification Summary (`v0.2.0`)
- **Automated Tests**: `cargo test --workspace` — **32/32 passed** (`0` failed):
  - `browrust-core` (22/22): SSRF, ScopeGate, ContentSanitizer, SecretRedactor, safe-mode verbs, safe-upload path guard, profile validation & lifecycle, HTML/SSR extraction, 401/auth-wall escalation, delta engine, LRU cache.
  - `browrust-daemon` (1/1): 256-bit random token & constant-time verification.
  - `browrust-mcp` (2/2): Frozen 2-tool schema invariant + safe MCP JSON config merge preserving sibling entries.
  - `tests/security_adversarial.rs` (4/4): Direct & 302 IMDS SSRF, hidden CSS + Unicode Tag prompt injection, secret/header redaction, unauthenticated daemon rejection & safe-mode click blocking.
  - `tests/e2e_traps.rs` (1/1): Live Chrome E2E across all 8 traps (`8/8`, `0` misclicks) with real CDP mouse events and 3 clients sharing 1 daemon + 1 Chrome.
  - `tests/e2e_v2_features.rs` (2/2): Persistent cookies surviving full daemon + Chrome restart; hover, double-click, `contenteditable` typing, dialog auto-handling, screenshot PNG capture, console/network diagnostics, multi-tab management, back/forward/reload, `.env` upload block in safe mode, and `login_wall` detection.
- **Static Quality**: `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass with **0 warnings**.
