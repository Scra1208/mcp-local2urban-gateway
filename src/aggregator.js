#!/usr/bin/env node
"use strict";

/**
 * Generic Multi-Server stdio MCP Aggregator (Zero external dependencies, Node.js 18+).
 *
 * Exposes:
 *   - /mcp/local   : Loopback-only local endpoint (OpenCode, Cursor, Claude Code, local agents)
 *   - /mcp/remote  : Shared-secret-protected upstream for the OAuth 2.1 reverse proxy
 *   - /ui          : Local-only lightweight management dashboard (Status, Usage, Config, Guard)
 *   - /api/*       : Local-only management JSON API
 *   - /health      : Health & backend readiness summary
 */

const { spawn } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const readline = require("node:readline");
const {
  timingSafeEqualStr,
  expandEnvVars,
  readBody,
  sendJson,
  sendHtml,
  deepMerge,
  nowDateDir,
  nowStamp,
  utf8CutEnd,
  utf8CutStart,
  saveOverflowFile,
} = require("./shared");

const PKG_VERSION = require("../package.json").version;

const READ_ONLY_TOOL_RE =
  /(status|list|credits|models|capabilities|doctor|songs|sessions|playlists|spaces|downloads|info|get_|check|version|help)/i;

const DEFAULT_MEDIA_EXT_RE =
  /\.(wav|mp3|m4a|flac|ogg|aac|mp4|webm|mov|png|jpg|jpeg|webp|pdf|svg)$/i;

function defaultConfig(baseDir) {
  return {
    listen: { host: "127.0.0.1", port: 6768 },
    output: {
      defaultDir: path.join(baseDir, "outputs"),
      overflowDir: path.join(baseDir, "overflow"),
    },
    guard: {
      enabled: false,
      remoteKillSwitch: false,
      remoteAllowResources: false,
      remoteDenyTools: [],
      argCaps: {},
    },
    limits: {
      remoteMaxOutputBytes: 65536,
      localMaxOutputBytes: 262144,
      overflowMaxFiles: 50,
      overflowMaxBytes: 100 * 1024 * 1024,
      requestTimeoutMs: 300000,
    },
    backends: {},
  };
}

function isJsonMediaType(contentType) {
  return String(contentType || "").split(";")[0].trim().toLowerCase() === "application/json";
}

function loadConfigFile(configPath, baseDir, fallbackCfg = null) {
  const def = defaultConfig(baseDir);
  if (!fs.existsSync(configPath)) {
    if (fallbackCfg) {
      console.error(`[mcp-aggregator] Config file missing during reload (${configPath}); keeping previous active config.`);
      return fallbackCfg;
    }
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify(def, null, 2), "utf8");
    return def;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(configPath, "utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Config root must be a JSON object");
    }
    return deepMerge(def, parsed);
  } catch (err) {
    console.error(`[mcp-aggregator] Failed to parse ${configPath}: ${err.message}`);
    return fallbackCfg || def;
  }
}

function saveConfigFile(configPath, cfg) {
  const tmp = `${configPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(cfg, null, 2), { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmp, configPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {}
    throw err;
  }
}

function ensureProxySecret(secretFile, envSecret) {
  if (envSecret && envSecret.trim()) return envSecret.trim();
  if (fs.existsSync(secretFile)) {
    return fs.readFileSync(secretFile, "utf8").trim();
  }
  fs.mkdirSync(path.dirname(secretFile), { recursive: true });
  const secret = crypto.randomBytes(24).toString("base64url");
  fs.writeFileSync(secretFile, secret, { mode: 0o600 });
  return secret;
}

function extractCreditsHint(result) {
  try {
    const text = JSON.stringify(result);
    const m =
      text.match(/credits_remaining["\\:\s]+(\d+)/i) ||
      text.match(/remaining["\\:\s]+(\d+)/i) ||
      text.match(/balance["\\:\s]+(\d+)/i);
    return m ? Number(m[1]) : null;
  } catch {
    return null;
  }
}

/**
 * Managed stdio JSON-RPC 2.0 MCP backend client with auto-restart and serialized mutation queue.
 */
class StdioMcpBackend {
  constructor(name, getBackendConfig, getTimeoutMs, onToolsUpdated, quiet = false) {
    this.name = name;
    this.getBackendConfig = getBackendConfig;
    this.getTimeoutMs = getTimeoutMs;
    this.onToolsUpdated = onToolsUpdated;
    this.quiet = quiet;
    this.proc = null;
    this.rl = null;
    this.state = "stopped";
    this.lastError = null;
    this.pid = null;
    this.startedAt = null;
    this.nextId = 1;
    this.pending = new Map();
    this.tools = [];
    this.resources = [];
    this.restartAttempts = 0;
    this.restartTimer = null;
    this.stopping = false;
    this.mutationChain = Promise.resolve();
    this.stderrTail = [];
  }

  start() {
    if (this.stopping || this.proc) return;
    clearTimeout(this.restartTimer);
    this.state = "starting";
    this.lastError = null;

    const bcfg = this.getBackendConfig();
    if (!bcfg || !bcfg.command) {
      this.state = "error";
      this.lastError = "Backend command not configured";
      return;
    }

    const command = expandEnvVars(bcfg.command);
    const args = (bcfg.args || []).map((a) => expandEnvVars(String(a)));
    const env = { ...process.env };
    for (const [k, v] of Object.entries(bcfg.env || {})) {
      env[k] = expandEnvVars(String(v));
    }
    const cwd = bcfg.cwd ? expandEnvVars(String(bcfg.cwd)) : undefined;

    if (!this.quiet) {
      console.log(`[mcp-aggregator:${this.name}] Spawning: ${command} ${args.join(" ")}`);
    }
    try {
      this.proc = spawn(command, args, {
        stdio: ["pipe", "pipe", "pipe"],
        env,
        cwd,
        windowsHide: true,
      });
    } catch (err) {
      this.state = "error";
      this.lastError = `Spawn failed: ${err.message}`;
      if (!this.quiet) console.error(`[mcp-aggregator:${this.name}] ${this.lastError}`);
      this._scheduleRestart();
      return;
    }

    this.pid = this.proc.pid;
    if (this.proc.stdin) this.proc.stdin.on("error", () => {});
    this.startedAt = new Date().toISOString();

    this.rl = readline.createInterface({ input: this.proc.stdout });
    this.rl.on("line", (line) => this._onStdoutLine(line));

    this.proc.stderr.on("data", (chunk) => {
      const text = chunk.toString("utf8").trim();
      if (!text) return;
      for (const l of text.split(/\r?\n/)) {
        this.stderrTail.push(`[${new Date().toISOString()}] ${l}`);
        if (this.stderrTail.length > 40) this.stderrTail.shift();
      }
      if (!this.quiet) {
        console.error(`[mcp-aggregator:${this.name}:stderr] ${text.slice(0, 400)}`);
      }
    });

    this.proc.on("error", (err) => {
      this.lastError = err.message;
      if (!this.quiet) console.error(`[mcp-aggregator:${this.name}] Process error: ${err.message}`);
    });

    this.proc.on("exit", (code, signal) => {
      const reason = new Error(`Backend ${this.name} exited (code=${code}, signal=${signal})`);
      this._rejectAllPending(reason);
      this.proc = null;
      this.rl = null;
      this.pid = null;
      if (!this.stopping) {
        this.state = "error";
        this.lastError = reason.message;
        this._scheduleRestart();
      } else {
        this.state = "stopped";
      }
    });

    this._handshake().catch((err) => {
      this.state = "error";
      this.lastError = `Handshake failed: ${err.message}`;
      if (!this.quiet) console.error(`[mcp-aggregator:${this.name}] ${this.lastError}`);
      if (this.proc) {
        try {
          this.proc.kill();
        } catch {}
      }
    });
  }

  async restart() {
    this.stopping = true;
    clearTimeout(this.restartTimer);
    if (this.proc) {
      const p = this.proc;
      await new Promise((resolve) => {
        const t = setTimeout(() => {
          try {
            p.kill("SIGKILL");
          } catch {}
          resolve();
        }, 3000);
        p.once("exit", () => {
          clearTimeout(t);
          resolve();
        });
        try {
          p.kill();
        } catch {
          clearTimeout(t);
          resolve();
        }
      });
    }
    this.stopping = false;
    this.restartAttempts = 0;
    this.start();
  }

  stop() {
    this.stopping = true;
    clearTimeout(this.restartTimer);
    const p = this.proc;
    if (!p) return Promise.resolve();
    return new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(t);
        resolve();
      };
      const t = setTimeout(() => {
        try {
          p.kill("SIGKILL");
        } catch {}
        finish();
      }, 2000);
      if (t.unref) t.unref();
      p.once("exit", finish);
      try {
        p.kill();
      } catch {
        finish();
      }
    });
  }

  _scheduleRestart() {
    if (this.stopping) return;
    this.restartAttempts += 1;
    const delayMs = Math.min(30000, 1000 * Math.pow(2, Math.min(5, this.restartAttempts - 1)));
    this.restartTimer = setTimeout(() => this.start(), delayMs);
    this.restartTimer.unref();
  }

  _rejectAllPending(err) {
    for (const [, p] of this.pending.entries()) {
      clearTimeout(p.timer);
      p.reject(err);
    }
    this.pending.clear();
  }

  _onStdoutLine(line) {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      return;
    }
    if (msg && msg.id !== undefined && msg.id !== null) {
      const key = String(msg.id);
      const entry = this.pending.get(key);
      if (entry) {
        clearTimeout(entry.timer);
        this.pending.delete(key);
        if (msg.error) {
          entry.reject(
            Object.assign(new Error(msg.error.message || "RPC error"), { rpcError: msg.error })
          );
        } else {
          entry.resolve(msg.result);
        }
      }
    }
  }

  _sendRaw(payload) {
    if (!this.proc || !this.proc.stdin.writable) {
      throw new Error(`Backend ${this.name} stdin is not writable`);
    }
    this.proc.stdin.write(JSON.stringify(payload) + "\n");
  }

  request(method, params, timeoutOverrideMs) {
    return new Promise((resolve, reject) => {
      if (!this.proc || !this.proc.stdin.writable) {
        reject(new Error(`Backend ${this.name} is not running (state=${this.state})`));
        return;
      }
      const id = this.nextId++;
      const timeoutMs = timeoutOverrideMs || this.getTimeoutMs();
      const timer = setTimeout(() => {
        this.pending.delete(String(id));
        reject(new Error(`Backend ${this.name} timed out after ${timeoutMs}ms on ${method}`));
      }, timeoutMs);

      this.pending.set(String(id), { resolve, reject, timer });
      try {
        this._sendRaw({ jsonrpc: "2.0", id, method, ...(params !== undefined ? { params } : {}) });
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(String(id));
        reject(err);
      }
    });
  }

  notify(method, params) {
    this._sendRaw({ jsonrpc: "2.0", method, ...(params !== undefined ? { params } : {}) });
  }

  async _handshake() {
    await this.request(
      "initialize",
      {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "mcp-local2urban-gateway", version: PKG_VERSION },
      },
      30000
    );
    this.notify("notifications/initialized");

    const toolsRes = await this.request("tools/list", {}, 30000);
    this.tools = Array.isArray(toolsRes?.tools) ? toolsRes.tools : [];

    try {
      const resList = await this.request("resources/list", {}, 15000);
      this.resources = Array.isArray(resList?.resources) ? resList.resources : [];
    } catch {
      this.resources = [];
    }

    this.state = "ready";
    this.restartAttempts = 0;
    if (!this.quiet) {
      console.log(
        `[mcp-aggregator:${this.name}] Ready: ${this.tools.length} tools, ${this.resources.length} resources`
      );
    }
    this.onToolsUpdated();
  }

  callTool(toolName, args) {
    const isReadOnly = READ_ONLY_TOOL_RE.test(toolName);
    if (isReadOnly) {
      return this.request("tools/call", { name: toolName, arguments: args || {} });
    }
    const run = () => this.request("tools/call", { name: toolName, arguments: args || {} });
    const next = this.mutationChain.then(run, run);
    this.mutationChain = next.catch(() => {});
    return next;
  }

  getInfo() {
    return {
      name: this.name,
      state: this.state,
      pid: this.pid,
      startedAt: this.startedAt,
      toolsCount: this.tools.length,
      resourcesCount: this.resources.length,
      lastError: this.lastError,
      stderrTail: this.stderrTail.slice(-10),
    };
  }
}

/**
 * Truncate large MCP tool results to prevent remote client hangs, saving full output to overflowDir.
 */
function truncateToolResult(result, maxBytes, overflowDir, toolName, overflowOpts = {}) {
  const raw = JSON.stringify(result);
  const byteLen = Buffer.byteLength(raw, "utf8");
  if (byteLen <= maxBytes) return result;

  let savedPath = null;
  if (overflowDir) {
    try {
      savedPath = saveOverflowFile(Buffer.from(raw, "utf8"), {
        overflowDir,
        maxFiles: overflowOpts.maxFiles ?? 50,
        maxBytes: overflowOpts.maxBytes ?? 100 * 1024 * 1024,
      });
    } catch (err) {
      console.error(`[mcp-aggregator] overflow save error (${toolName}): ${err.message}`);
    }
  }

  const headLimit = Math.min(8192, Math.floor(maxBytes * 0.2));
  const tailLimit = Math.min(40960, Math.floor(maxBytes * 0.6));
  const textContent =
    Array.isArray(result?.content) && result.content.every((c) => c.type === "text")
      ? result.content.map((c) => c.text).join("\n")
      : raw;
  const buf = Buffer.from(textContent, "utf8");
  const headEnd = utf8CutEnd(buf, Math.min(headLimit, buf.length));
  const tailStart = utf8CutStart(buf, Math.max(headEnd, buf.length - tailLimit));
  const head = buf.subarray(0, headEnd).toString("utf8");
  const tail = buf.subarray(tailStart).toString("utf8");
  const note = `\n\n... [TRUNCATED by mcp-local2urban-gateway: original ${byteLen} bytes > limit ${maxBytes} bytes${
    savedPath ? `; full output saved at ${savedPath}` : ""
  }] ...\n\n`;

  return {
    content: [{ type: "text", text: head + note + tail }],
    isError: Boolean(result?.isError),
  };
}

/**
 * Generic default output path injection controlled by backend.argDefaults.
 */
function applyArgDefaults(backendKey, backendCfg, toolDef, args, cfg) {
  const ad = backendCfg?.argDefaults;
  if (!ad || !ad.enabled) return args;
  const outRoot = expandEnvVars(String(cfg.output?.defaultDir || "")).trim();
  if (!outRoot) return args;

  const props = toolDef?.inputSchema?.properties || {};
  const nextArgs = { ...(args || {}) };
  const subdir = ad.subdir || backendKey;
  const fileKeys = ad.fileKeys || ["out_file", "output_file", "output_path", "out"];
  const dirKeys = ad.dirKeys || ["out_dir", "output_dir", "directory"];

  const outFileKey = fileKeys.find((k) => k in props);
  const outDirKey = dirKeys.find((k) => k in props);

  if (outFileKey && !nextArgs[outFileKey] && !(outDirKey && nextArgs[outDirKey])) {
    const dir = path.join(outRoot, subdir, nowDateDir());
    try {
      fs.mkdirSync(dir, { recursive: true });
      const propDesc = String(props[outFileKey]?.description || "").toLowerCase();
      if (outFileKey === "out" && propDesc.includes("dir")) {
        nextArgs[outFileKey] = dir;
      } else {
        const ext = /video|t2v|i2v|r2v|assemble|chain|movie/i.test(toolDef.name)
          ? ".mp4"
          : /tts|voice|audio|sound/i.test(toolDef.name)
          ? ".mp3"
          : ".png";
        nextArgs[outFileKey] = path.join(dir, `${toolDef.name}_${nowStamp()}${ext}`);
      }
    } catch {}
  } else if (outDirKey && !nextArgs[outDirKey]) {
    const dir = path.join(outRoot, subdir, nowDateDir());
    try {
      fs.mkdirSync(dir, { recursive: true });
      nextArgs[outDirKey] = dir;
    } catch {}
  }

  return nextArgs;
}

/**
 * Generic output file mirroring controlled by backend.outputMirror (supports Windows & POSIX paths).
 */
function applyOutputMirror(backendKey, backendCfg, result, cfg) {
  const om = backendCfg?.outputMirror;
  const outRoot = expandEnvVars(String(cfg.output?.defaultDir || "")).trim();
  if (!om || !om.enabled || !outRoot) {
    return { result, mirrored: [] };
  }
  const serialized = JSON.stringify(result);
  const unescaped = serialized.replace(/\\+/g, "\\");
  const winRe =
    /[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]+\.(?:wav|mp3|m4a|flac|ogg|aac|mp4|webm|mov|png|jpg|jpeg|webp|pdf|svg)/gi;
  const posixRe =
    /\/(?:[^/\s"'<>|:\r\n]+\/)+[^/\s"'<>|:\r\n]+\.(?:wav|mp3|m4a|flac|ogg|aac|mp4|webm|mov|png|jpg|jpeg|webp|pdf|svg)/gi;

  const matches = new Set();
  for (const re of [winRe, posixRe]) {
    let m;
    while ((m = re.exec(unescaped)) !== null) {
      const candidate = m[0];
      if (DEFAULT_MEDIA_EXT_RE.test(candidate) && fs.existsSync(candidate)) {
        matches.add(candidate);
      }
    }
  }

  if (matches.size === 0) return { result, mirrored: [] };

  const normPath = (p) => {
    const abs = path.resolve(p);
    let cur = abs;
    const tail = [];
    while (true) {
      try {
        const real = fs.realpathSync(cur);
        const joined = tail.length ? path.join(real, ...tail.reverse()) : real;
        return process.platform === "win32" ? joined.toLowerCase() : joined;
      } catch {
        const parent = path.dirname(cur);
        if (parent === cur) {
          return process.platform === "win32" ? abs.toLowerCase() : abs;
        }
        tail.push(path.basename(cur));
        cur = parent;
      }
    }
  };
  const isInsideDir = (fileNorm, dirNorm) => {
    const prefix = dirNorm.endsWith(path.sep) ? dirNorm : dirNorm + path.sep;
    return fileNorm === dirNorm || fileNorm.startsWith(prefix);
  };

  const subdir = String(om.subdir || backendKey);
  const destDir = path.resolve(outRoot, subdir, nowDateDir());
  const resolvedOutRoot = normPath(outRoot);
  if (!isInsideDir(normPath(destDir), resolvedOutRoot)) {
    console.warn(`[mcp-aggregator] Output mirror skipped: subdir escapes output.defaultDir (${subdir})`);
    return { result, mirrored: [] };
  }
  // Check existing ancestors strictly inside outRoot before mkdirSync so intermediate symlinks cannot escape outRoot
  const absOutRoot = path.resolve(outRoot);
  let probe = destDir;
  while (probe && probe !== absOutRoot && probe !== path.dirname(probe)) {
    if (fs.existsSync(probe)) {
      if (!isInsideDir(normPath(probe), resolvedOutRoot)) {
        console.warn(`[mcp-aggregator] Output mirror skipped: ancestor symlink escapes output.defaultDir (${subdir})`);
        return { result, mirrored: [] };
      }
      break;
    }
    probe = path.dirname(probe);
  }
  const allowedSourceDirs = Array.isArray(om.allowedSourceDirs) && om.allowedSourceDirs.length > 0
    ? om.allowedSourceDirs.map((d) => normPath(expandEnvVars(String(d))))
    : null;
  if (!allowedSourceDirs && !applyOutputMirror._warnedNoAllowlist) {
    applyOutputMirror._warnedNoAllowlist = true;
    console.warn("[mcp-aggregator] Warning: outputMirror is enabled without allowedSourceDirs; set outputMirror.allowedSourceDirs to restrict mirrored source paths.");
  }
  const mirrored = [];
  try {
    fs.mkdirSync(destDir, { recursive: true });
    const resolvedDestDir = normPath(destDir);
    if (!isInsideDir(resolvedDestDir, resolvedOutRoot)) {
      console.warn(`[mcp-aggregator] Output mirror skipped: resolved destDir escapes output.defaultDir`);
      return { result, mirrored: [] };
    }
    for (const src of matches) {
      const realSrc = normPath(src);
      if (isInsideDir(realSrc, resolvedOutRoot)) continue;
      if (allowedSourceDirs && !allowedSourceDirs.some((dir) => isInsideDir(realSrc, dir))) {
        continue;
      }
      let st;
      try {
        st = fs.statSync(realSrc);
      } catch {
        continue;
      }
      if (!st.isFile()) continue;
      const dest = path.join(destDir, path.basename(realSrc));
      if (!isInsideDir(normPath(dest), resolvedDestDir)) continue;
      let destLstat = null;
      try {
        destLstat = fs.lstatSync(dest);
      } catch {}
      if (destLstat && destLstat.isSymbolicLink()) continue;
      if (!destLstat || destLstat.size !== st.size) {
        fs.copyFileSync(realSrc, dest);
      }
      mirrored.push(dest);
    }
  } catch (err) {
    console.error(`[mcp-aggregator] Output mirror failed: ${err.message}`);
  }

  if (mirrored.length === 0) return { result, mirrored: [] };

  const nextResult = structuredClone(result);
  const note = `\n[Output Mirror] Saved to:\n${mirrored.map((p) => `- ${p}`).join("\n")}`;
  if (Array.isArray(nextResult.content)) {
    nextResult.content.push({ type: "text", text: note });
  }
  return { result: nextResult, mirrored };
}

function renderDashboardHtml(listenHost, listenPort) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MCP Local Gateway Control Center</title>
<style>
  :root { color-scheme: dark; --bg:#0b1220; --card:#111a2e; --border:#24324d; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --err:#ef4444; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; background:var(--bg); color:var(--text); padding:20px; }
  .wrap { max-width: 1180px; margin: 0 auto; display: grid; gap: 16px; }
  header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
  h1 { margin:0; font-size:1.35rem; }
  .sub { color:var(--muted); font-size:0.85rem; }
  .grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap:14px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; }
  .card h2 { margin:0 0 10px; font-size:1rem; display:flex; justify-content:space-between; align-items:center; }
  .badge { padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:600; }
  .ready { background:#14532d; color:#86efac; }
  .error, .stopped { background:#7f1d1d; color:#fca5a5; }
  .starting { background:#78350f; color:#fcd34d; }
  button { background:#1e293b; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:6px 12px; cursor:pointer; font-size:0.85rem; }
  button:hover { border-color:var(--accent); }
  button.primary { background:#0284c7; border-color:#0284c7; color:#fff; }
  label { display:block; font-size:0.82rem; color:var(--muted); margin:10px 0 4px; }
  input[type=text], input[type=number] { width:100%; background:#0b1220; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:7px 9px; font-family: ui-monospace, monospace; font-size:0.85rem; }
  .row { display:flex; gap:12px; align-items:center; flex-wrap:wrap; margin-top:8px; }
  table { width:100%; border-collapse:collapse; font-size:0.82rem; }
  th, td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { color:var(--muted); font-weight:600; }
  code { background:#0b1220; padding:2px 5px; border-radius:4px; font-size:0.8rem; }
  .mono { font-family: ui-monospace, monospace; }
  .toast { font-size:0.82rem; color:var(--ok); min-height:1.1em; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>MCP Local Gateway Control Center</h1>
      <div class="sub">Local: <code>http://${listenHost}:${listenPort}/mcp/local</code> | Remote Upstream: <code>/mcp/remote</code></div>
    </div>
    <div class="row">
      <button class="primary" onclick="refreshAll()">Refresh</button>
    </div>
  </header>

  <div class="grid" id="backendsGrid"></div>

  <div class="card">
    <h2>Configuration <span id="saveToast" class="toast"></span></h2>
    <div class="grid">
      <div>
        <label>Default Output Directory (read-only; edit config.json)</label>
        <input id="cfgDefaultDir" type="text" readonly style="opacity:0.7;cursor:not-allowed">
        <div class="row">
          <label style="margin:0"><input id="cfgGuardEnabled" type="checkbox"> Enable Arg-Cap Guard</label>
        </div>
        <div class="row">
          <label style="margin:0;color:#fca5a5"><input id="cfgKillSwitch" type="checkbox"> Remote Kill Switch (/mcp/remote)</label>
        </div>
      </div>
      <div>
        <label>Remote Deny Tools (comma-separated)</label>
        <input id="cfgDenyTools" type="text" placeholder="e.g. music_login, dangerous_tool">
        <label>Max Output Bytes (Remote / Local)</label>
        <div class="row">
          <input id="cfgRemoteMax" type="number" style="width:48%">
          <input id="cfgLocalMax" type="number" style="width:48%">
        </div>
      </div>
    </div>
    <div class="row" style="margin-top:14px">
      <button class="primary" onclick="saveCfg()">Save Config (Hot-Reload)</button>
    </div>
  </div>

  <div class="card">
    <h2>Recent Tool Invocations (Last 50)</h2>
    <div id="usageSummary" class="sub" style="margin-bottom:8px"></div>
    <div style="overflow-x:auto">
      <table>
        <thead><tr><th>Time</th><th>Channel</th><th>Backend</th><th>Tool</th><th>Duration</th><th>Status</th><th>Details</th></tr></thead>
        <tbody id="usageBody"></tbody>
      </table>
    </div>
  </div>
</div>

<script>
let currentCfg = null;

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

async function api(url, opts) {
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error_description || data.error || ('HTTP ' + res.status));
  }
  return data;
}

async function refreshAll() {
  const [st, cfg, usage] = await Promise.all([
    api('/api/status'),
    api('/api/config'),
    api('/api/usage?limit=50')
  ]);
  currentCfg = cfg;
  renderBackends(st);
  renderConfig(cfg);
  renderUsage(usage);
}

function renderBackends(st) {
  const grid = document.getElementById('backendsGrid');
  const list = Object.values(st.backends || {});
  if (list.length === 0) {
    grid.innerHTML = '<div class="card"><div class="sub">No backends configured. Edit config.json to add stdio MCP servers.</div></div>';
    return;
  }
  grid.innerHTML = list.map(b => \`
    <div class="card">
      <h2>\${esc(b.name)} <span class="badge \${esc(b.state)}">\${esc(b.state)}</span></h2>
      <div class="sub">PID: \${esc(b.pid ?? '-')} / Tools: <b>\${esc(b.toolsCount)}</b> / Resources: \${esc(b.resourcesCount)}</div>
      \${b.lastError ? \`<div style="color:#fca5a5;font-size:0.8rem;margin-top:6px">\${esc(b.lastError)}</div>\` : ''}
      <div class="row">
        <button data-backend="\${esc(b.name)}" onclick="restartBackend(this.dataset.backend)">Restart</button>
      </div>
    </div>
  \`).join('');
}

function renderConfig(cfg) {
  document.getElementById('cfgDefaultDir').value = cfg.output?.defaultDir || '';
  document.getElementById('cfgGuardEnabled').checked = !!cfg.guard?.enabled;
  document.getElementById('cfgKillSwitch').checked = !!cfg.guard?.remoteKillSwitch;
  document.getElementById('cfgDenyTools').value = (cfg.guard?.remoteDenyTools || []).join(', ');
  document.getElementById('cfgRemoteMax').value = cfg.limits?.remoteMaxOutputBytes ?? 65536;
  document.getElementById('cfgLocalMax').value = cfg.limits?.localMaxOutputBytes ?? 262144;
}

function renderUsage(data) {
  const items = data.items || [];
  const total = items.length;
  const remoteCnt = items.filter(x => x.channel === 'remote').length;
  const localCnt = items.filter(x => x.channel === 'local').length;
  document.getElementById('usageSummary').textContent =
    \`Showing \${total} entries (Local: \${localCnt} / Remote: \${remoteCnt})\`;
  document.getElementById('usageBody').innerHTML = items.map(x => \`
    <tr>
      <td class="mono">\${esc((x.ts || '').replace('T',' ').slice(0,19))}</td>
      <td><code>\${esc(x.channel)}</code></td>
      <td>\${esc(x.backend)}</td>
      <td class="mono">\${esc(x.tool)}</td>
      <td>\${esc(x.durationMs)}ms</td>
      <td style="color:\${x.ok ? '#86efac' : '#fca5a5'}">\${x.ok ? 'OK' : 'ERR'}</td>
      <td class="mono" style="font-size:0.75rem">\${esc(x.error ? x.error : (x.mirroredFiles?.join(', ') || (x.creditsHint != null ? 'credits=' + x.creditsHint : '')))}</td>
    </tr>
  \`).join('');
}

async function saveCfg() {
  if (!currentCfg) return;
  const toast = document.getElementById('saveToast');
  const patch = {
    guard: {
      enabled: document.getElementById('cfgGuardEnabled').checked,
      remoteKillSwitch: document.getElementById('cfgKillSwitch').checked,
      remoteDenyTools: document.getElementById('cfgDenyTools').value
        .split(',').map(s => s.trim()).filter(Boolean),
    },
    limits: {
      remoteMaxOutputBytes: Number(document.getElementById('cfgRemoteMax').value) || 65536,
      localMaxOutputBytes: Number(document.getElementById('cfgLocalMax').value) || 262144,
    },
  };
  try {
    await api('/api/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    toast.style.color = 'var(--ok)';
    toast.textContent = 'Saved (' + new Date().toLocaleTimeString() + ')';
    refreshAll();
  } catch (err) {
    toast.style.color = 'var(--err)';
    toast.textContent = 'Save failed: ' + err.message;
  }
}

async function restartBackend(name) {
  await api('/api/restart/' + encodeURIComponent(name), { method: 'POST' });
  setTimeout(refreshAll, 1000);
}

refreshAll();
setInterval(refreshAll, 15000);
</script>
</body>
</html>`;
}

function createAggregatorServer(options = {}) {
  const baseDir = options.baseDir || process.cwd();
  const configPath =
    options.configPath || process.env.MCP_GW_CONFIG || path.join(baseDir, "config.json");
  const usageLogPath = options.usageLogPath || path.join(baseDir, "usage.jsonl");
  const secretFile =
    options.proxySecretFile ||
    process.env.MCP_GW_PROXY_SECRET_FILE ||
    path.join(baseDir, ".proxy-secret");
  const quiet = Boolean(options.quiet);

  let cfg = loadConfigFile(configPath, baseDir);
  if (options.host) cfg.listen.host = options.host;
  if (options.port !== undefined) cfg.listen.port = Number(options.port);

  const proxySecret = ensureProxySecret(
    secretFile,
    options.proxySecret ?? process.env.MCP_GW_PROXY_SECRET
  );

  let mergedTools = [];
  let toolRoute = new Map();
  let mergedResources = [];
  let resourceRoute = new Map();
  const backends = {};
  const activeSseTimers = new Set();
  const activeSseResponses = new Set();

  function appendUsage(record) {
    try {
      fs.mkdirSync(path.dirname(usageLogPath), { recursive: true });
      fs.appendFileSync(usageLogPath, JSON.stringify(record) + "\n", "utf8");
    } catch {}
  }

  function readUsage(limit = 100) {
    if (!fs.existsSync(usageLogPath)) return [];
    try {
      const lines = fs.readFileSync(usageLogPath, "utf8").split(/\r?\n/).filter(Boolean);
      return lines
        .slice(-limit)
        .reverse()
        .map((l) => {
          try {
            return JSON.parse(l);
          } catch {
            return null;
          }
        })
        .filter(Boolean);
    } catch {
      return [];
    }
  }

  const rebuildCatalog = () => {
    const nextTools = [];
    const nextRoute = new Map();
    const seen = new Map();

    for (const backend of Object.values(backends)) {
      for (const t of backend.tools) {
        seen.set(t.name, (seen.get(t.name) || 0) + 1);
      }
    }

    const usedPrefixes = new Map();
    for (const [bKey, backend] of Object.entries(backends)) {
      const basePrefix = bKey.replace(/[^a-zA-Z0-9_]/g, "_");
      const count = (usedPrefixes.get(basePrefix) || 0) + 1;
      usedPrefixes.set(basePrefix, count);
      const prefix = count > 1 ? `${basePrefix}_${count}` : basePrefix;
      if (count > 1 && !quiet) {
        console.warn(`[mcp-aggregator] Sanitized backend prefix collision for "${bKey}"; using "${prefix}"`);
      }
      for (const t of backend.tools) {
        const exposedName = seen.get(t.name) > 1 ? `${prefix}__${t.name}` : t.name;
        const toolDef = { ...t, name: exposedName };
        nextTools.push(toolDef);
        nextRoute.set(exposedName, { backendKey: bKey, origName: t.name, toolDef });
      }
    }

    const nextResources = [];
    const nextResRoute = new Map();
    for (const [bKey, backend] of Object.entries(backends)) {
      for (const r of backend.resources) {
        nextResources.push(r);
        nextResRoute.set(r.uri, bKey);
      }
    }

    mergedTools = nextTools;
    toolRoute = nextRoute;
    mergedResources = nextResources;
    resourceRoute = nextResRoute;
  };

  for (const bKey of Object.keys(cfg.backends || {})) {
    backends[bKey] = new StdioMcpBackend(
      bKey,
      () => cfg.backends[bKey],
      () => cfg.limits?.requestTimeoutMs || 300000,
      rebuildCatalog,
      quiet
    );
  }

  let watcher = null;
  let reloadTimer = null;

  const listenHost = cfg.listen?.host || "127.0.0.1";
  let actualPort = Number(cfg.listen?.port ?? 6768);

  function getAllowedHosts() {
    const h = String(listenHost || "127.0.0.1").toLowerCase();
    const hostFmt = h.includes(":") && !h.startsWith("[") ? `[${h}]` : h;
    return new Set([
      `${hostFmt}:${actualPort}`,
      `localhost:${actualPort}`,
      `127.0.0.1:${actualPort}`,
      `[::1]:${actualPort}`,
    ]);
  }

  function checkLocalSecurity(req, res) {
    const host = String(req.headers.host || "").toLowerCase();
    if (!getAllowedHosts().has(host)) {
      sendJson(res, 403, { error: "forbidden_host", host });
      return false;
    }
    const origin = req.headers.origin;
    if (origin) {
      try {
        const u = new URL(origin);
        const okProto = u.protocol === "http:" || u.protocol === "https:";
        const okHost =
          u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
        const originPort = u.port || (u.protocol === "https:" ? "443" : "80");
        if (!okProto || !okHost || originPort !== String(actualPort)) {
          sendJson(res, 403, { error: "forbidden_origin", origin });
          return false;
        }
      } catch {
        sendJson(res, 403, { error: "invalid_origin" });
        return false;
      }
    }
    return true;
  }

  async function handleJsonRpc(msg, channel) {
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
      return {
        jsonrpc: "2.0",
        id: msg?.id ?? null,
        error: { code: -32600, message: "Invalid Request" },
      };
    }

    const { id, method, params } = msg;
    const isNotification = id === undefined || id === null;

    if (method === "notifications/initialized" || method === "notifications/cancelled") {
      return null;
    }

    if (method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: params?.protocolVersion || "2024-11-05",
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: false, listChanged: false },
          },
          serverInfo: {
            name: "mcp-local2urban-gateway",
            version: PKG_VERSION,
          },
        },
      };
    }

    const isToolDeniedRemote = (exposedName, routeEntry) => {
      const denyList = (cfg.guard?.remoteDenyTools || [])
        .map((s) => String(s || "").trim().toLowerCase())
        .filter(Boolean);
      if (denyList.length === 0) return false;
      const denySet = new Set(denyList);
      const candidates = [String(exposedName || "").trim().toLowerCase()];
      if (routeEntry) {
        const orig = String(routeEntry.origName || "").trim().toLowerCase();
        const rawKey = String(routeEntry.backendKey || "").trim().toLowerCase();
        const bKey = rawKey.replace(/[^a-zA-Z0-9_]/g, "_");
        if (orig) {
          candidates.push(orig);
          if (rawKey) candidates.push(`${rawKey}__${orig}`);
          if (bKey && bKey !== rawKey) candidates.push(`${bKey}__${orig}`);
        }
      }
      return candidates.some((c) => denySet.has(c));
    };

    if (method === "tools/list") {
      const tools =
        channel === "remote"
          ? mergedTools.filter((t) => !isToolDeniedRemote(t.name, toolRoute.get(t.name)))
          : mergedTools;
      return { jsonrpc: "2.0", id, result: { tools } };
    }

    if (method === "resources/list") {
      if (channel === "remote" && !cfg.guard?.remoteAllowResources) {
        return { jsonrpc: "2.0", id, result: { resources: [] } };
      }
      return { jsonrpc: "2.0", id, result: { resources: mergedResources } };
    }

    if (method === "resources/read") {
      if (channel === "remote" && !cfg.guard?.remoteAllowResources) {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32002, message: "Resource access is disabled on remote endpoint." },
        };
      }
      const uri = params?.uri;
      const bKey = resourceRoute.get(uri);
      const backend = bKey ? backends[bKey] : null;
      if (!backend) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: `Unknown resource URI: ${uri || ""}` } };
      }
      try {
        const rawRes = await backend.request("resources/read", params);
        const maxBytes =
          channel === "remote"
            ? Number(cfg.limits?.remoteMaxOutputBytes || 65536)
            : Number(cfg.limits?.localMaxOutputBytes || 262144);
        const overflowDir = expandEnvVars(
          String(cfg.output?.overflowDir || path.join(baseDir, "overflow"))
        );
        const result = truncateToolResult(rawRes, maxBytes, overflowDir, "resources_read", {
          maxFiles: cfg.limits?.overflowMaxFiles,
          maxBytes: cfg.limits?.overflowMaxBytes,
        });
        return { jsonrpc: "2.0", id, result };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          error: err.rpcError || { code: -32000, message: err.message },
        };
      }
    }

    if (method === "tools/call") {
      const toolName = String(params?.name || "");
      let toolArgs =
        params?.arguments && typeof params.arguments === "object" ? { ...params.arguments } : {};

      const route = toolRoute.get(toolName);
      if (channel === "remote") {
        if (cfg.guard?.remoteKillSwitch) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32001, message: "Remote MCP endpoint is paused via kill switch." },
          };
        }
        if (isToolDeniedRemote(toolName, route)) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32002, message: `Tool '${toolName}' is disabled on remote endpoint.` },
          };
        }
      }
      if (!route) {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Unknown tool: ${toolName}` },
        };
      }

      // Generic numeric argument caps per backend (active only when guard.enabled is true)
      if (cfg.guard?.enabled) {
        const caps = cfg.guard?.argCaps?.[route.backendKey] || {};
        const props = route.toolDef?.inputSchema?.properties || {};
        for (const [argName, capVal] of Object.entries(caps)) {
          if (!Object.prototype.hasOwnProperty.call(props, argName)) continue;
          const cap = Number(capVal);
          if (!Number.isFinite(cap) || cap < 0) continue;
          if (toolArgs[argName] === undefined || toolArgs[argName] === null) {
            toolArgs[argName] = cap;
          } else {
            const rawVal = toolArgs[argName];
            const num =
              typeof rawVal === "number" || (typeof rawVal === "string" && rawVal.trim() !== "")
                ? Number(rawVal)
                : NaN;
            if (!Number.isFinite(num) || num < 0 || num > cap) {
              return {
                jsonrpc: "2.0",
                id,
                error: {
                  code: -32003,
                  message: `Guard blocked: ${argName}=${String(rawVal)} must be a number in [0, ${cap}].`,
                },
              };
            }
            toolArgs[argName] = num;
          }
        }
      }

      const bCfg = cfg.backends?.[route.backendKey] || {};
      toolArgs = applyArgDefaults(route.backendKey, bCfg, route.toolDef, toolArgs, cfg);

      const backend = backends[route.backendKey];
      const started = Date.now();
      try {
        let result = await backend.callTool(route.origName, toolArgs);
        const mirroredOut = applyOutputMirror(route.backendKey, bCfg, result, cfg);
        result = mirroredOut.result;

        const maxBytes =
          channel === "remote"
            ? Number(cfg.limits?.remoteMaxOutputBytes || 65536)
            : Number(cfg.limits?.localMaxOutputBytes || 262144);
        const overflowDir = expandEnvVars(
          String(cfg.output?.overflowDir || path.join(baseDir, "overflow"))
        );
        const finalResult = truncateToolResult(result, maxBytes, overflowDir, toolName, {
          maxFiles: cfg.limits?.overflowMaxFiles,
          maxBytes: cfg.limits?.overflowMaxBytes,
        });

        appendUsage({
          ts: new Date().toISOString(),
          channel,
          backend: route.backendKey,
          tool: toolName,
          durationMs: Date.now() - started,
          ok: !finalResult?.isError,
          mirroredFiles: mirroredOut.mirrored,
          creditsHint: extractCreditsHint(result),
        });

        return isNotification ? null : { jsonrpc: "2.0", id, result: finalResult };
      } catch (err) {
        appendUsage({
          ts: new Date().toISOString(),
          channel,
          backend: route.backendKey,
          tool: toolName,
          durationMs: Date.now() - started,
          ok: false,
          error: err.message,
        });
        return isNotification
          ? null
          : {
              jsonrpc: "2.0",
              id,
              error: err.rpcError || { code: -32000, message: err.message },
            };
      }
    }

    return isNotification
      ? null
      : {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Method not found: ${method}` },
        };
  }

  async function handleMcpHttp(req, res, channel) {
    if (channel === "remote") {
      const provided = String(req.headers["x-proxy-secret"] || "").trim();
      if (!provided || !timingSafeEqualStr(provided, proxySecret)) {
        sendJson(res, 403, { error: "forbidden", error_description: "Invalid proxy secret" });
        return;
      }
      if (cfg.guard?.remoteKillSwitch && req.method === "POST") {
        sendJson(res, 503, {
          error: "service_unavailable",
          error_description: "Remote kill switch is ON",
        });
        return;
      }
    } else {
      if (!checkLocalSecurity(req, res)) return;
    }

    const sessionId = String(req.headers["mcp-session-id"] || crypto.randomUUID());

    if (req.method === "GET") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
        "X-Accel-Buffering": "no",
        "Mcp-Session-Id": sessionId,
      });
      res.write(": connected\n\n");
      const timer = setInterval(() => {
        if (!res.writableEnded && !res.destroyed) res.write(": keep-alive\n\n");
      }, 20000);
      timer.unref();
      activeSseTimers.add(timer);
      activeSseResponses.add(res);
      const cleanupSse = () => {
        clearInterval(timer);
        activeSseTimers.delete(timer);
        activeSseResponses.delete(res);
      };
      req.on("close", cleanupSse);
      res.on("close", cleanupSse);
      res.on("error", cleanupSse);
      return;
    }

    if (req.method === "DELETE") {
      res.writeHead(204, { "Mcp-Session-Id": sessionId });
      res.end();
      return;
    }

    if (req.method !== "POST") {
      sendJson(res, 405, { error: "method_not_allowed" });
      return;
    }

    if (channel === "local") {
      if (!isJsonMediaType(req.headers["content-type"])) {
        sendJson(res, 415, {
          error: "unsupported_media_type",
          error_description: "Content-Type must be application/json",
        });
        return;
      }
    }

    let body;
    try {
      const raw = await readBody(req);
      body = JSON.parse(raw.toString("utf8") || "{}");
    } catch (err) {
      sendJson(res, 400, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: `Parse error: ${err.message}` },
      });
      return;
    }

    if (Array.isArray(body)) {
      if (body.length > 50) {
        sendJson(res, 400, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Batch size exceeds maximum of 50 requests." },
        });
        return;
      }
      const responses = [];
      for (const item of body) {
        const r = await handleJsonRpc(item, channel);
        if (r) responses.push(r);
      }
      if (responses.length === 0) {
        res.writeHead(202, { "Mcp-Session-Id": sessionId });
        res.end();
        return;
      }
      sendJson(res, 200, responses, { "Mcp-Session-Id": sessionId });
      return;
    }

    const reply = await handleJsonRpc(body, channel);
    if (!reply) {
      res.writeHead(202, { "Mcp-Session-Id": sessionId });
      res.end();
      return;
    }
    sendJson(res, 200, reply, { "Mcp-Session-Id": sessionId });
  }

  const server = http.createServer(async (req, res) => {
    try {
    let parsed;
    try {
      parsed = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    } catch {
      sendJson(res, 400, { error: "invalid_request", error_description: "Malformed URL or Host header" });
      return;
    }
    const pathname = parsed.pathname;

    if (req.method === "GET" && pathname === "/health") {
      const backendValues = Object.values(backends);
      const allReady = backendValues.every((b) => b.state === "ready");
      sendJson(res, 200, {
        ok: allReady,
        toolsCount: mergedTools.length,
        remoteKillSwitch: Boolean(cfg.guard?.remoteKillSwitch),
        backends: Object.fromEntries(Object.entries(backends).map(([k, b]) => [k, b.state])),
      });
      return;
    }

    if (pathname === "/mcp/local" || pathname === "/mcp/local/") {
      await handleMcpHttp(req, res, "local");
      return;
    }

    if (pathname === "/mcp/remote" || pathname === "/mcp/remote/") {
      await handleMcpHttp(req, res, "remote");
      return;
    }

    if (pathname === "/ui" || pathname === "/") {
      if (!checkLocalSecurity(req, res)) return;
      sendHtml(res, 200, renderDashboardHtml(listenHost, actualPort), {
        "Content-Security-Policy":
          "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
      });
      return;
    }

    if (pathname.startsWith("/api/")) {
      if (!checkLocalSecurity(req, res)) return;

      if (req.method === "GET" && pathname === "/api/status") {
        sendJson(res, 200, {
          toolsCount: mergedTools.length,
          resourcesCount: mergedResources.length,
          backends: Object.fromEntries(Object.entries(backends).map(([k, b]) => [k, b.getInfo()])),
        });
        return;
      }

      const sanitizeConfigForApi = (c) => {
        const clone = structuredClone(c);
        if (clone.backends && typeof clone.backends === "object") {
          for (const b of Object.values(clone.backends)) {
            if (b && b.env && typeof b.env === "object") {
              const redacted = {};
              for (const k of Object.keys(b.env)) redacted[k] = "[REDACTED]";
              b.env = redacted;
            }
          }
        }
        return clone;
      };

      if (req.method === "GET" && pathname === "/api/config") {
        sendJson(res, 200, sanitizeConfigForApi(cfg));
        return;
      }

      if (req.method === "PUT" && pathname === "/api/config") {
        if (!isJsonMediaType(req.headers["content-type"])) {
          sendJson(res, 415, { error: "unsupported_media_type", error_description: "Content-Type must be application/json" });
          return;
        }
        try {
          const raw = await readBody(req, 256 * 1024);
          const next = JSON.parse(raw.toString("utf8"));
          // Security: only safe runtime guard & numeric limit sub-keys are editable via HTTP API.
          // Filesystem paths (output.defaultDir / output.overflowDir), backends, and listen must be edited in config.json.
          const allowedPatch = {};
          if (next && typeof next === "object") {
            if (next.guard && typeof next.guard === "object") {
              const g = {};
              if (typeof next.guard.enabled === "boolean") g.enabled = next.guard.enabled;
              if (typeof next.guard.remoteKillSwitch === "boolean") g.remoteKillSwitch = next.guard.remoteKillSwitch;
              if (typeof next.guard.remoteAllowResources === "boolean") g.remoteAllowResources = next.guard.remoteAllowResources;
              if (Array.isArray(next.guard.remoteDenyTools)) {
                g.remoteDenyTools = next.guard.remoteDenyTools.map((s) => String(s).trim()).filter(Boolean);
              }
              if (next.guard.argCaps !== undefined) {
                if (!next.guard.argCaps || typeof next.guard.argCaps !== "object" || Array.isArray(next.guard.argCaps)) {
                  throw new Error("guard.argCaps must be an object");
                }
                const sanitizedCaps = {};
                const bannedKeys = new Set(["__proto__", "constructor", "prototype"]);
                for (const [toolKey, capsObj] of Object.entries(next.guard.argCaps)) {
                  if (bannedKeys.has(toolKey)) {
                    throw new Error(`Disallowed key in guard.argCaps: ${toolKey}`);
                  }
                  if (!capsObj || typeof capsObj !== "object" || Array.isArray(capsObj)) {
                    throw new Error(`guard.argCaps.${toolKey} must be an object`);
                  }
                  const cleanToolCaps = {};
                  for (const [argKey, capVal] of Object.entries(capsObj)) {
                    if (bannedKeys.has(argKey)) {
                      throw new Error(`Disallowed key in guard.argCaps.${toolKey}: ${argKey}`);
                    }
                    if (typeof capVal !== "number" || !Number.isFinite(capVal) || capVal < 0) {
                      throw new Error(`guard.argCaps.${toolKey}.${argKey} must be a non-negative finite number`);
                    }
                    cleanToolCaps[argKey] = capVal;
                  }
                  sanitizedCaps[toolKey] = cleanToolCaps;
                }
                g.argCaps = sanitizedCaps;
              }
              if (Object.keys(g).length > 0) allowedPatch.guard = g;
            }
            if (next.limits && typeof next.limits === "object") {
              const l = {};
              const checkInt = (v, min) => {
                if (typeof v !== "number" || !Number.isFinite(v) || v < min) {
                  throw new Error(`Limit value must be a finite number >= ${min}`);
                }
                return Math.floor(v);
              };
              if (next.limits.remoteMaxOutputBytes !== undefined) l.remoteMaxOutputBytes = checkInt(next.limits.remoteMaxOutputBytes, 1024);
              if (next.limits.localMaxOutputBytes !== undefined) l.localMaxOutputBytes = checkInt(next.limits.localMaxOutputBytes, 1024);
              if (next.limits.overflowMaxFiles !== undefined) l.overflowMaxFiles = checkInt(next.limits.overflowMaxFiles, 1);
              if (next.limits.overflowMaxBytes !== undefined) l.overflowMaxBytes = checkInt(next.limits.overflowMaxBytes, 1024 * 1024);
              if (next.limits.requestTimeoutMs !== undefined) l.requestTimeoutMs = checkInt(next.limits.requestTimeoutMs, 1000);
              if (Object.keys(l).length > 0) allowedPatch.limits = l;
            }
          }
          cfg = deepMerge(cfg, allowedPatch);
          saveConfigFile(configPath, cfg);
          sendJson(res, 200, { ok: true, config: sanitizeConfigForApi(cfg) });
        } catch (err) {
          sendJson(res, 400, { error: err.message });
        }
        return;
      }

      if (req.method === "GET" && pathname === "/api/usage") {
        const limit = Math.min(500, Math.max(1, Number(parsed.searchParams.get("limit") || 50)));
        sendJson(res, 200, { items: readUsage(limit) });
        return;
      }

      if (req.method === "POST" && pathname.startsWith("/api/restart/")) {
        let name;
        try {
          name = decodeURIComponent(pathname.slice("/api/restart/".length));
        } catch {
          sendJson(res, 400, { error: "invalid_backend_name" });
          return;
        }
        const backend = backends[name];
        if (!backend) {
          sendJson(res, 404, { error: "unknown_backend" });
          return;
        }
        backend.restart().catch(() => {});
        sendJson(res, 200, { ok: true, restarting: name });
        return;
      }

      sendJson(res, 404, { error: "not_found" });
      return;
    }

    sendJson(res, 404, { error: "not_found" });
    } catch (err) {
      if (!quiet) console.error(`[mcp-aggregator] Unhandled request error: ${err?.message || err}`);
      if (!res.headersSent) {
        sendJson(res, 500, { error: "server_error", error_description: "Internal server error" });
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  });

  server.requestTimeout = 0;
  server.headersTimeout = 60000;

  function start() {
    for (const b of Object.values(backends)) b.start();
    try {
      const cfgDir = path.dirname(configPath);
      const cfgBase = path.basename(configPath);
      watcher = fs.watch(cfgDir, (_eventType, filename) => {
        if (filename && String(filename) !== cfgBase) return;
        clearTimeout(reloadTimer);
        reloadTimer = setTimeout(() => {
          const nextCfg = loadConfigFile(configPath, baseDir, cfg);
          if (nextCfg !== cfg) {
            cfg = nextCfg;
            if (!quiet) console.log("[mcp-aggregator] Config hot-reloaded");
          }
        }, 200);
        reloadTimer.unref();
      });
      watcher.on("error", () => {});
    } catch {}

    return new Promise((resolve) => {
      server.listen(actualPort, listenHost, () => {
        const addr = server.address();
        actualPort = typeof addr === "object" && addr ? addr.port : actualPort;
        if (!quiet) {
          console.log(`[mcp-aggregator] Listening on http://${listenHost}:${actualPort}`);
          console.log(`[mcp-aggregator] Local MCP : http://${listenHost}:${actualPort}/mcp/local`);
          console.log(`[mcp-aggregator] Remote MCP: http://${listenHost}:${actualPort}/mcp/remote`);
          console.log(`[mcp-aggregator] Dashboard : http://${listenHost}:${actualPort}/ui`);
          console.log(`[mcp-aggregator] Config    : ${configPath}`);
        }
        resolve({ host: listenHost, port: actualPort, proxySecret, backends, server });
      });
    });
  }

  function stop() {
    if (watcher) {
      try {
        watcher.close();
      } catch {}
    }
    clearTimeout(reloadTimer);
    for (const t of activeSseTimers) clearInterval(t);
    activeSseTimers.clear();
    for (const r of activeSseResponses) {
      try {
        if (!r.writableEnded) r.end();
      } catch {}
    }
    activeSseResponses.clear();
    return Promise.all(Object.values(backends).map((b) => b.stop())).then(
      () =>
        new Promise((resolve) => {
          server.close(() => resolve());
          if (typeof server.closeIdleConnections === "function") server.closeIdleConnections();
          if (typeof server.closeAllConnections === "function") server.closeAllConnections();
        })
    );
  }

  return { server, backends, proxySecret, start, stop, getConfig: () => cfg };
}

module.exports = {
  createAggregatorServer,
  StdioMcpBackend,
  truncateToolResult,
  applyArgDefaults,
  applyOutputMirror,
};
