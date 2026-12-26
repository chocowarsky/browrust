#!/usr/bin/env node
/**
 * Reproducible head-to-head benchmark harness: browrust vs @playwright/mcp
 *
 * Drives BOTH MCP servers over standard JSON-RPC stdio against the exact same
 * local loopback HTTP server and Chrome executable, measuring identical Windows
 * process-tree memory metrics (Private Working Set + Working Set) and cleaning
 * up all child processes on exit.
 */

import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, execFileSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const BROWRUST_BIN = path.join(REPO_ROOT, "target", "release", process.platform === "win32" ? "browrust.exe" : "browrust");
const PW_PKG_DIR = path.join(os.tmpdir(), "browrust-pw-bench");
const CHROME_PATH = process.env.BROWRUST_CHROME_PATH || findChrome();
const OUT_JSON = path.join(REPO_ROOT, "docs", "bench-results.json");

function findChrome() {
  const candidates = [
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error("Chrome executable not found. Set BROWRUST_CHROME_PATH.");
}

function ensurePlaywrightMcp() {
  const pkgPath = path.join(PW_PKG_DIR, "node_modules", "@playwright", "mcp", "cli.js");
  if (!fs.existsSync(pkgPath)) {
    fs.mkdirSync(PW_PKG_DIR, { recursive: true });
    console.log("Installing @playwright/mcp into temp dir (outside repo)...");
    execFileSync(
      process.platform === "win32" ? "npm.cmd" : "npm",
      ["install", "--no-save", "--prefix", PW_PKG_DIR, "@playwright/mcp"],
      { stdio: "inherit", shell: process.platform === "win32" }
    );
  }
  const pkgJson = JSON.parse(
    fs.readFileSync(path.join(PW_PKG_DIR, "node_modules", "@playwright", "mcp", "package.json"), "utf8")
  );
  return { cliPath: pkgPath, version: pkgJson.version };
}

const WIN_SYSTEM_ROOT = process.env.SystemRoot || "C:\\Windows";
const WIN_POWERSHELL = path.join(WIN_SYSTEM_ROOT, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
const WIN_TASKKILL = path.join(WIN_SYSTEM_ROOT, "System32", "taskkill.exe");

function startLocalServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const urlPath = req.url || "/";
      if (urlPath.startsWith("/batch/")) {
        const num = Number.parseInt(urlPath.slice(7), 10) || 1;
        const html = `<!doctype html><html><head><title>Batch Item ${num}</title></head><body><h1>Catalog Item ${num}</h1><p>Deterministic benchmark document #${num} served over loopback HTTP.</p><table><tr><th>SKU</th><th>Price</th></tr><tr><td>BR-${String(num).padStart(3, "0")}</td><td>$${num * 19}</td></tr></table><a href="/batch/1">Home</a></body></html>`;
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", ETag: `"batch-${num}-v1"` });
        res.end(html);
        return;
      }
      if (urlPath === "/t1-ssr") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html><html><head><title>T1 SSR Catalog</title><script type="application/ld+json">{"@type":"Product","name":"BrowRust Engine","sku":"BR-9000"}</script></head><body><h1>Product Catalog</h1><table><tr><th>Item</th><th>Code</th></tr><tr><td>BrowRust Core</td><td>BR-CORE-101</td></tr></table><p>T1_SSR_VERIFIED</p></body></html>`);
        return;
      }
      res.writeHead(404);
      res.end("Not Found");
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function killTree(pid) {
  if (!pid) return;
  try {
    if (process.platform === "win32") {
      execFileSync(WIN_TASKKILL, ["/F", "/T", "/PID", String(pid)], { stdio: "ignore" });
    } else {
      process.kill(pid, "SIGKILL");
    }
  } catch {
    // already exited
  }
}

/**
 * Returns { count, workingSetMb, privateMb } for all given root PIDs and their descendants.
 */
function measureProcessTrees(rootPids) {
  const valid = rootPids.filter((p) => Number.isInteger(p) && p > 0);
  if (valid.length === 0) return { count: 0, workingSetMb: 0, privateMb: 0 };

  if (process.platform === "win32") {
    const pidList = valid.join(",");
    const ps = `
      $roots = @(${pidList})
      $all = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, WorkingSetSize
      $perf = @{}
      Get-CimInstance Win32_PerfRawData_PerfProc_Process | ForEach-Object { $perf[[int]$_.IDProcess] = [double]$_.WorkingSetPrivate }
      $children = @{}
      foreach ($p in $all) {
        $pp = [int]$p.ParentProcessId
        if (-not $children.ContainsKey($pp)) { $children[$pp] = New-Object System.Collections.Generic.List[int] }
        $children[$pp].Add([int]$p.ProcessId)
      }
      $seen = New-Object System.Collections.Generic.HashSet[int]
      $stack = New-Object System.Collections.Generic.Stack[int]
      foreach ($r in $roots) { $stack.Push([int]$r) }
      while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        if ($seen.Add($cur)) {
          if ($children.ContainsKey($cur)) {
            foreach ($ch in $children[$cur]) { $stack.Push($ch) }
          }
        }
      }
      $ws = 0.0; $priv = 0.0; $cnt = 0
      foreach ($p in $all) {
        $id = [int]$p.ProcessId
        if ($seen.Contains($id)) {
          $cnt++
          $ws += [double]$p.WorkingSetSize
          if ($perf.ContainsKey($id)) { $priv += $perf[$id] } else { $priv += [double]$p.WorkingSetSize }
        }
      }
      @{ count = $cnt; workingSetMb = [math]::Round($ws / 1MB, 1); privateMb = [math]::Round($priv / 1MB, 1) } | ConvertTo-Json -Compress
    `;
    const out = execFileSync(WIN_POWERSHELL, ["-NoProfile", "-Command", ps], { encoding: "utf8" }).trim();
    return JSON.parse(out);
  }
  return { count: valid.length, workingSetMb: 0, privateMb: 0 };
}

class McpClient {
  constructor(command, args) {
    this.proc = spawn(command, args, { stdio: ["pipe", "pipe", "ignore"] });
    this.nextId = 1;
    this.pending = new Map();
    this.buf = "";
    this.proc.stdout.on("data", (chunk) => {
      this.buf += chunk.toString("utf8");
      let nl;
      while ((nl = this.buf.indexOf("\n")) !== -1) {
        const line = this.buf.slice(0, nl).trim();
        this.buf = this.buf.slice(nl + 1);
        if (!line) continue;
        try {
          const msg = JSON.parse(line);
          if (msg.id !== undefined && this.pending.has(msg.id)) {
            const { resolve, reject } = this.pending.get(msg.id);
            this.pending.delete(msg.id);
            if (msg.error) reject(new Error(JSON.stringify(msg.error)));
            else resolve(msg.result);
          }
        } catch {
          // ignore non-JSON lines
        }
      }
    });
  }

  get pid() {
    return this.proc.pid;
  }

  request(method, params = {}, timeoutMs = 45000) {
    const id = this.nextId++;
    const payload = JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n";
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Timeout waiting for ${method}`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (v) => {
          clearTimeout(timer);
          resolve(v);
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        },
      });
      this.proc.stdin.write(payload);
    });
  }

  async initialize() {
    return this.request("initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "browrust-compare", version: "1.0" },
    });
  }

  close() {
    killTree(this.proc.pid);
  }
}

function median(arr) {
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
}

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function readDaemonPid(stateDir, profile) {
  try {
    const p = path.join(stateDir, `daemon-${profile}.json`);
    if (fs.existsSync(p)) {
      return JSON.parse(fs.readFileSync(p, "utf8")).pid;
    }
  } catch {
    // ignore
  }
  return null;
}

async function benchmarkBrowrust(baseUrl) {
  const profile = `cmp-${Date.now()}`;
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "br-cmp-"));
  const args = ["mcp", "--profile", profile, "--state-dir", stateDir, "--allow-loopback"];

  // Startup + initialize (median of 3)
  const startups = [];
  for (let i = 0; i < 3; i++) {
    const t0 = performance.now();
    const c = new McpClient(BROWRUST_BIN, args);
    await c.initialize();
    startups.push(performance.now() - t0);
    c.close();
  }

  // Main live server
  const c1 = new McpClient(BROWRUST_BIN, args);
  const activeClients = [c1];
  try {
    await c1.initialize();
    const toolsRes = await c1.request("tools/list");
    const exposedTools = toolsRes.tools.length;
    await sleep(150);
    const idleMem = measureProcessTrees([c1.pid]);

    // Single-page Tier 0 HTTP nav + read
    const t0Http = performance.now();
    await c1.request("tools/call", {
      name: "browse",
      arguments: { urls: [`${baseUrl}/batch/1`], session_id: "s-http", cache: false, delta: false },
    });
    const singlePageHttpMs = performance.now() - t0Http;

    // 8-page parallel batch read (cold)
    const batchUrls = Array.from({ length: 8 }, (_, i) => `${baseUrl}/batch/${i + 1}`);
    const t0Batch = performance.now();
    const batchRes = await c1.request("tools/call", {
      name: "browse",
      arguments: { urls: batchUrls, session_id: "s-batch", cache: false, delta: false },
    });
    const batch8Ms = performance.now() - t0Batch;
    const batch8PayloadBytes = Buffer.byteLength(batchRes.content[0].text, "utf8");

    // Single-page Tier 2 Chrome nav + read
    const t0Browser = performance.now();
    await c1.request("tools/call", {
      name: "browse",
      arguments: { urls: [`${baseUrl}/batch/1`], session_id: "s-c1", force_browser: true, cache: false, delta: false },
    });
    const singlePageBrowserMs = performance.now() - t0Browser;
    await sleep(250);
    const daemonPid = readDaemonPid(stateDir, profile);
    const singleTabMem = measureProcessTrees(daemonPid ? [daemonPid] : [c1.pid]);

    // 3 concurrent MCP servers sharing 1 warm daemon + 1 Chrome
    const c2 = new McpClient(BROWRUST_BIN, args);
    const c3 = new McpClient(BROWRUST_BIN, args);
    activeClients.push(c2, c3);
    await Promise.all([c2.initialize(), c3.initialize()]);
    await Promise.all([
      c2.request("tools/call", {
        name: "browse",
        arguments: { urls: [`${baseUrl}/batch/2`], session_id: "s-c2", force_browser: true, cache: false, delta: false },
      }),
      c3.request("tools/call", {
        name: "browse",
        arguments: { urls: [`${baseUrl}/batch/3`], session_id: "s-c3", force_browser: true, cache: false, delta: false },
      }),
    ]);
    await sleep(250);
    const roots = [c1.pid, c2.pid, c3.pid, ...(daemonPid ? [daemonPid] : [])];
    const threeMem = measureProcessTrees(roots);

    // Count Chrome child procs specifically from daemon
    const chromeOnly = daemonPid ? measureProcessTrees([daemonPid]) : { count: 0 };

    return {
      engine: "browrust",
      version: "0.2.0",
      startup_initialize_ms: Number(median(startups).toFixed(1)),
      idle_server_ws_mb: idleMem.workingSetMb,
      idle_server_priv_mb: idleMem.privateMb,
      exposed_mcp_tools: exposedTools,
      single_page_http_ms: Number(singlePageHttpMs.toFixed(1)),
      single_page_browser_ms: Number(singlePageBrowserMs.toFixed(1)),
      batch_8_pages_ms: Number(batch8Ms.toFixed(1)),
      batch_8_payload_kb: Number((batch8PayloadBytes / 1024).toFixed(2)),
      single_tab_ws_mb: singleTabMem.workingSetMb,
      single_tab_priv_mb: singleTabMem.privateMb,
      single_tab_procs: singleTabMem.count,
      three_concurrent_ws_mb: threeMem.workingSetMb,
      three_concurrent_priv_mb: threeMem.privateMb,
      three_concurrent_procs: threeMem.count,
      chrome_tree_procs_3_servers: Math.max(0, chromeOnly.count - 1),
    };
  } finally {
    try {
      execFileSync(BROWRUST_BIN, ["shutdown", "--profile", profile, "--state-dir", stateDir], { stdio: "ignore" });
    } catch {
      // ignore
    }
    const dpid = readDaemonPid(stateDir, profile);
    if (dpid) killTree(dpid);
    for (const c of activeClients) c.close();
    try {
      fs.rmSync(stateDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

async function benchmarkPlaywright(baseUrl, pwInfo) {
  const args = [pwInfo.cliPath, "--headless", "--isolated", "--executable-path", CHROME_PATH];

  // Startup + initialize (median of 3)
  const startups = [];
  for (let i = 0; i < 3; i++) {
    const t0 = performance.now();
    const c = new McpClient(process.execPath, args);
    await c.initialize();
    startups.push(performance.now() - t0);
    c.close();
  }

  const c1 = new McpClient(process.execPath, args);
  const activeClients = [c1];
  try {
    await c1.initialize();
    const toolsRes = await c1.request("tools/list");
    const exposedTools = toolsRes.tools.length;
    await sleep(150);
    const idleMem = measureProcessTrees([c1.pid]);

    // Single-page nav + snapshot
    const t0Single = performance.now();
    await c1.request("tools/call", {
      name: "browser_navigate",
      arguments: { url: `${baseUrl}/batch/1` },
    });
    const singlePageMs = performance.now() - t0Single;
    await sleep(250);
    const singleTabMem = measureProcessTrees([c1.pid]);

    // 8-page read (sequential browser_navigate, standard Playwright MCP workflow)
    const t0Batch = performance.now();
    let batchBytes = 0;
    for (let i = 1; i <= 8; i++) {
      const r = await c1.request("tools/call", {
        name: "browser_navigate",
        arguments: { url: `${baseUrl}/batch/${i}` },
      });
      batchBytes += Buffer.byteLength(JSON.stringify(r.content || ""), "utf8");
    }
    const batch8Ms = performance.now() - t0Batch;

    // 3 concurrent MCP servers (each spawns its own isolated Chrome)
    const c2 = new McpClient(process.execPath, args);
    const c3 = new McpClient(process.execPath, args);
    activeClients.push(c2, c3);
    await Promise.all([c2.initialize(), c3.initialize()]);
    await Promise.all([
      c2.request("tools/call", { name: "browser_navigate", arguments: { url: `${baseUrl}/batch/2` } }),
      c3.request("tools/call", { name: "browser_navigate", arguments: { url: `${baseUrl}/batch/3` } }),
    ]);
    await sleep(300);
    const threeMem = measureProcessTrees([c1.pid, c2.pid, c3.pid]);

    return {
      engine: "@playwright/mcp",
      version: pwInfo.version,
      startup_initialize_ms: Number(median(startups).toFixed(1)),
      idle_server_ws_mb: idleMem.workingSetMb,
      idle_server_priv_mb: idleMem.privateMb,
      exposed_mcp_tools: exposedTools,
      single_page_browser_ms: Number(singlePageMs.toFixed(1)),
      batch_8_pages_ms: Number(batch8Ms.toFixed(1)),
      batch_8_payload_kb: Number((batchBytes / 1024).toFixed(2)),
      single_tab_ws_mb: singleTabMem.workingSetMb,
      single_tab_priv_mb: singleTabMem.privateMb,
      single_tab_procs: singleTabMem.count,
      three_concurrent_ws_mb: threeMem.workingSetMb,
      three_concurrent_priv_mb: threeMem.privateMb,
      three_concurrent_procs: threeMem.count,
      chrome_tree_procs_3_servers: Math.max(0, threeMem.count - 3),
    };
  } finally {
    for (const c of activeClients) c.close();
  }
}

async function main() {
  if (!fs.existsSync(BROWRUST_BIN)) {
    throw new Error(`Release binary not found at ${BROWRUST_BIN}. Run cargo build --release first.`);
  }
  const pwInfo = ensurePlaywrightMcp();
  const chromeVer = execFileSync(WIN_POWERSHELL, [
    "-NoProfile",
    "-Command",
    `(Get-Item '${CHROME_PATH}').VersionInfo.ProductVersion`,
  ], { encoding: "utf8" }).trim();

  console.log(`Benchmarking browrust 0.2.0 vs @playwright/mcp ${pwInfo.version} (Chrome ${chromeVer})...`);
  const { server, baseUrl } = await startLocalServer();
  try {
    const browrust = await benchmarkBrowrust(baseUrl);
    console.log("browrust done:", JSON.stringify(browrust));

    const playwright = await benchmarkPlaywright(baseUrl, pwInfo);
    console.log("playwright done:", JSON.stringify(playwright));

    console.log("Running browrust 8-trap E2E suite...");
    const trapsRaw = execFileSync(BROWRUST_BIN, ["bench", "--json"], { encoding: "utf8" });
    const trapsReport = JSON.parse(trapsRaw);

    const results = {
      timestamp: new Date().toISOString(),
      platform: "windows x86_64",
      chrome_version: chromeVer,
      browrust,
      playwright,
      traps_report: trapsReport,
    };
    fs.mkdirSync(path.dirname(OUT_JSON), { recursive: true });
    fs.writeFileSync(OUT_JSON, JSON.stringify(results, null, 2) + "\n", "utf8");
    console.log(`Saved benchmark results to ${OUT_JSON}`);
  } finally {
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
