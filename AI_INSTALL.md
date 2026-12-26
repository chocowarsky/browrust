# AI Agent Auto-Install Guide for `browrust`

If your owner gave you `https://github.com/chocowarsky/browrust` and asked you to install or connect `browrust`, follow these exact steps.

## 1. Install the binary + auto-wire MCP + install `SKILL.md`

### Windows (PowerShell)
```powershell
irm https://raw.githubusercontent.com/chocowarsky/browrust/main/install.ps1 | iex
```

### macOS / Linux
```sh
curl -fsSL https://raw.githubusercontent.com/chocowarsky/browrust/main/install.sh | sh
```

### Fallback (if GitHub Release binary isn't available for your arch)
```sh
cargo install --git https://github.com/chocowarsky/browrust --bin browrust
browrust setup --client auto
```

## 2. Verify everything works
```sh
browrust doctor
```
All core checks should report `[OK]`:
- Binary version (`browrust 0.2.x`)
- Local Chrome/Chromium/Edge/Brave detected
- Live MCP stdio handshake returning **2 tools**: `browse`, `interact`
- Client MCP config(s) & `SKILL.md` installed

## 3. Optional: Persistent Account Profile (Google, GitHub, Notion, etc.)
If the owner wants you to reuse a logged-in account:
1. Create a profile:
   ```sh
   browrust profile create work --description "Work account" --safe-mode
   ```
2. Ask the **owner** to run (or open for them) the clean sign-in window:
   ```sh
   browrust profile login work https://accounts.google.com
   ```
   Do **not** ask the owner for passwords or raw cookie strings in chat.
3. Re-wire MCP to reuse that profile:
   ```sh
   browrust setup --client auto --persist --profile work
   ```

## 4. Available Client Targets for `browrust setup`
```sh
browrust setup --client <auto|all|antigravity|claude-code|claude-desktop|cursor|windsurf|gemini-cli|codex>
```
Pass `--dry-run` first if you want to preview every config file change without writing.

## 5. First Test Prompt
Once connected (or after reloading your MCP client), call:
- `browse` with `{ "urls": ["https://example.com"] }`
- Or `browse` with `{ "urls": ["https://example.com"], "mode": "screenshot" }` to verify multimodal PNG return.
