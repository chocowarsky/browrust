# `browrust` Security Model & Adversarial Hardening (`v0.2.0`)

`browrust` enforces `#![forbid(unsafe_code)]` across all 5 workspace crates and applies symmetric defense-in-depth across Tier 0/1 HTTP/2 and Tier 2 Chrome CDP.

## Threat Matrix & Mitigations

| Threat Class | Mitigation | Enforcement Layer |
| --- | --- | --- |
| **SSRF (IPv4/IPv6/IMDS)** | Blocks loopback (`127.0.0.0/8`, `::1`, `localhost`), RFC1918, CGNAT (`100.64.0.0/10`), link-local/IMDS (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0`, `::`), multicast, ULA (`fc00::/7`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), metadata hostnames (`metadata.google.internal`, etc.) | Tier 0/1 (`SsrfGuard`) + Tier 2 (`Fetch.requestPaused`) |
| **Alternate IP Encodings** | Decodes decimal (`2130706433`), hex (`0x7f000001`), octal (`0177.0.0.1`), and shorthand (`127.1`) IPv4 literals before policy checks | `SsrfGuard::validate_domain` |
| **DNS Rebinding & Tier 2 SSRF** | Custom `reqwest::dns::Resolve` validates *every* resolved IP and pins `SocketAddr`s; Tier 2 Chrome validates `validate_url_with_dns` on navigation, `new_tab`, and `Fetch.requestPaused` (blocking `nip.io`/wildcard DNS, `file://`, and `ftp://`) | `SafeDnsResolver` + `SsrfGuard` + `Fetch.requestPaused` |
| **Redirect Chain SSRF** | Custom redirect policy validates every 3xx hop (max 8 hops) against both `SsrfGuard` and `ScopeGate`; Chrome-level `Fetch.requestPaused` blocks browser redirects and subresource fetches | `HttpEngine` + `BrowserSession` |
| **Dangerous URL Schemes & Host Confusion** | Permits only `http:` and `https:`; blocks `file:`, `javascript:`, `chrome:`, `devtools:`, `gopher:`, `ftp:`, `data:`, and URL userinfo (`allowed.com@evil.com`) | `SsrfGuard` + `ScopeGate` |
| **Scope Escape** | Deterministic deny-wins `ScopeGate` supporting exact hosts, boundary-safe wildcards (`*.example.com` never matches `evil-example.com`), and IP CIDRs; per-profile `deny_hosts` always union with CLI flags | Both HTTP & CDP layers + `ProfileManager` |
| **Prompt Injection (OWASP LLM01:2025 / ASI01)** | Strips Unicode Tag chars (`U+E0000..U+E007F`), zero-width chars, bidi overrides, and CSS-hidden elements; detects `markdown_image_exfil` & `json_role_hijack`; wraps content in per-session randomized nonce boundaries | `ContentSanitizer` + HTML/DOM extractors |
| **Secret / PII Leakage** | Deterministic redaction for Bearer tokens, JWTs, AWS keys (`AKIA...`), GitHub tokens (`ghp_`, `github_pat_`), Slack tokens, OpenAI-style keys, sensitive HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, etc.), sensitive query parameters, console errors, and dialog messages | `SecretRedactor` |
| **Persistent Profile Cookie Isolation** | Raw cookies and OS-encrypted DBs stay strictly inside Chrome (`0o700`/`0o600` on Unix) and are **never** returned to the LLM. Profile names reject path traversal (`..`, `/`, `\`), reserved OS device names, and `ephemeral`. External `--cdp-url` attach is restricted to loopback by default. | `ProfileManager` + `ChromeInstance` |
| **Sensitive File Upload & NTLM Leak Guard** | Always rejects Windows UNC/network paths (`\\host\share`, SMB NetNTLMv2 risk). Under `--safe-mode`, `upload_file` checks both raw and canonical symlink-resolved paths against `.env`, `.ssh`, `id_rsa`, `id_ed25519`, `.aws`, `credentials`, `.npmrc`, `.netrc`, `.git-credentials`, `mcp_config.json`, `daemon.json`, browser `Cookies`/`Login Data`/`Local State`, and `*.pem`/`*.key`/`*.pfx`/`*.p12` | `check_safe_upload_path` (`browrust-cdp::actions`) |
| **HITL Auth-Wall & CAPTCHA Safety** | Read-only detector surfaces `auth_notice` (`login_wall`, `two_factor`, `captcha_detected`) so agents pause and hand off to the owner (`browrust profile login`) instead of requesting passwords or attempting to bypass challenges | `DOM_EXTRACT_JS` (`browrust-cdp`) |
| **Unauthorized Local Daemon Control** | Binds strictly to `127.0.0.1:0`, requires 256-bit cryptographically random bearer token on first message, validated with constant-time comparison (`subtle::ConstantTimeEq`) | `browrust-daemon::auth` & `server` |
| **Destructive Agent Clicks** | Optional `--safe-mode` blocks clicking controls matching destructive/financial action verbs (`delete`, `refund`, `payout`, `transfer`, `purchase`, `place order`, `reset password`, etc.) | `browrust-cdp::actions` |

## Residual Risk Notes
- `BROWRUST_CHROME_NO_SANDBOX=1` disables Chrome's OS sandbox and should only be used inside isolated CI containers where user namespaces are unavailable. By default, Chrome runs **with** its sandbox enabled.
- `BROWRUST_ALLOW_REMOTE_CDP=1` relaxes the loopback-only restriction for `--cdp-url` and should only be enabled over trusted encrypted tunnels.
- `--allow-loopback` permits `127.0.0.0/8` / `::1` / `localhost` for local development and benchmarking while keeping link-local/IMDS (`169.254.169.254`) and RFC1918 blocked.
- Persistent profiles (`--persist`) share Chrome's default context so real account cookies survive restarts. Prefix `session_id` with `incognito:` whenever running untrusted browsing alongside logged-in accounts.

## Verification Summary (`v0.2.0`)
- **Automated Tests**: `cargo test --workspace` — **34/34 passed** (`0` failed):
  - `browrust-core` (23/23): SSRF (incl. `validate_url_with_dns`), ScopeGate, ContentSanitizer (incl. `markdown_image_exfil` & `json_role_hijack`), SecretRedactor, safe-mode verbs, safe-upload path & UNC guard, profile validation & lifecycle, HTML/SSR extraction, 401/auth-wall escalation, delta engine, LRU cache.
  - `browrust-cdp` (1/1): External `--cdp-url` loopback & scheme re-validation.
  - `browrust-daemon` (1/1): 256-bit random token & constant-time verification.
  - `browrust-mcp` (2/2): Frozen 2-tool schema invariant + safe MCP JSON config merge preserving sibling entries.
  - `tests/security_adversarial.rs` (4/4): Direct & 302 IMDS SSRF, hidden CSS + Unicode Tag prompt injection, secret/header/DOM/URL redaction, unauthenticated daemon rejection, safe-mode click blocking, and UNC upload blocking.
  - `tests/e2e_traps.rs` (1/1): Live Chrome E2E across all 8 traps (`8/8`, `0` misclicks) with real CDP mouse events and 3 clients sharing 1 daemon + 1 Chrome.
  - `tests/e2e_v2_features.rs` (2/2): Persistent cookies surviving full daemon + Chrome restart; hover, double-click, `contenteditable` typing, dialog auto-handling, screenshot PNG capture, console/network diagnostics, multi-tab management, back/forward/reload, `.env` upload block in safe mode, and `login_wall` detection.
- **Static Quality**: `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass with **0 warnings**.
- **BugHunter Red-Team Fixes Applied in `v0.2.0`**:
  1. Tier 2 Chrome DNS-resolved SSRF defense (`validate_url_with_dns`) + `file://`/`ftp://` Fetch interception.
  2. Symmetric secret redaction across Tier 0/1 & Tier 2 DOM titles, `interactive` refs/values/hrefs, `structured_json`, and sensitive input suppression (`autocomplete`/name/id).
  3. Symlink canonicalization re-check + Windows UNC/network path blocking (SMB NetNTLMv2 leak defense) in `upload_file`.
  4. Loopback & WebSocket scheme re-validation on `/json/version`'s `webSocketDebuggerUrl` for `--cdp-url`.
  5. OWASP LLM01:2025 / ASI01 `markdown_image_exfil` and `json_role_hijack` detection patterns.
- **SonarQube / SonarCloud Remediation**: Resolved all 21 initial SonarCloud findings (`rust:S7493` async `tokio::fs` I/O across 5 files, `githubactions:S8233` job-scoped write permissions, `githubactions:S7637` SHA-pinned actions, `githubactions:S8549` `--locked` cargo builds, `shell:S6506` HTTPS-enforced `curl`, `javascript:S7773` `Number.parseInt`, `javascript:S4036` absolute Windows system binary paths).

### Live SonarCloud Quality Gate (`chocowarsky_browrust`)
- **Quality Gate**: **`OK`** (all 5 new-code conditions passed)
- **Reliability**: **`A` (`1.0`)** — `0` bugs
- **Security**: **`A` (`1.0`)** — `0` vulnerabilities, `0` security hotspots (`100.0%` reviewed)
- **Maintainability**: **`A` (`1.0`)** — `0` code smells
- **Duplicated Lines**: **`1.8%`** (`0.0%` on new code)
- **Lines of Code (NCLOC)**: **`11,896`**
- **Local Secrets Scan (`sonar analyze secrets`)**: **`0` secrets found** (`exit 0`)
