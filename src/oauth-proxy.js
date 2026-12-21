#!/usr/bin/env node
"use strict";

/**
 * Hardened OAuth 2.1 + MCP Reverse Proxy (Zero external dependencies, Node.js 18+).
 *
 * Security & Protocol Highlights:
 * - RFC 9728 Protected Resource Metadata
 * - RFC 8414 Authorization Server Metadata
 * - Authorization Code + PKCE (S256) + Refresh Token Rotation + RFC 9207 `iss`
 * - Dynamic Client Registration (RFC 7591) DISABLED by default (403); use CLI pre-registration
 * - Double-Submit CSRF Cookie on /oauth/authorize (HttpOnly; SameSite=Lax; Secure on HTTPS)
 * - Global lockout + exponential backoff on login failures (never trusts unverified X-Forwarded-For)
 * - No wildcard CORS (`Access-Control-Allow-Origin: *` removed)
 * - Short-lived Access Tokens (1h default) with 90d Refresh Tokens
 * - Gemini App / Streamable HTTP compatibility: authenticated GET -> 200 text/event-stream keep-alive
 * - Optional proxy-layer large-output truncation + overflow file dump + hybrid SSE-to-JSON conversion
 *   (protects cloud clients when proxying direct HTTP MCP servers such as Paseo or T3 Code)
 * - Optional self-keepalive to keep Tailscale Funnel ingress warm
 */

const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const path = require("node:path");
const {
  HOP_BY_HOP_HEADERS,
  randomToken,
  shortHash,
  sha256Base64Url,
  timingSafeEqualStr,
  escapeHtml,
  readBody,
  sendJson,
  sendHtml,
  parseCookies,
  truncateMcpJsonRpcPayload,
} = require("./shared");

const DEFAULT_ACCESS_TOKEN_TTL_MS = 60 * 60 * 1000; // 1 hour
const DEFAULT_REFRESH_TOKEN_TTL_MS = 90 * 24 * 60 * 60 * 1000; // 90 days
const DEFAULT_AUTH_CODE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const DEFAULT_MAX_LOGIN_FAILURES = 5;
const DEFAULT_LOGIN_LOCKOUT_MS = 60 * 1000; // 60 seconds
const DEFAULT_HEAD_BYTES = 8192;
const DEFAULT_TAIL_BYTES = 40960;
const DEFAULT_OVERFLOW_MAX_FILES = 50;
const DEFAULT_OVERFLOW_MAX_BYTES = 100 * 1024 * 1024;
const DEFAULT_MAX_JSON_BYTES = 4 * 1024 * 1024;
const DEFAULT_MAX_SSE_BUFFER = 8 * 1024 * 1024;
const DEFAULT_SSE_GRACE_MS = 1200;

function makeCsrfCookie(token, maxAge, isSecure) {
  const parts = [
    `mcp_oauth_csrf=${token}`,
    "HttpOnly",
    "SameSite=Lax",
    "Path=/oauth/authorize",
    `Max-Age=${maxAge}`,
  ];
  if (isSecure) parts.push("Secure");
  return parts.join("; ");
}

function getPublicOrigin(req, configuredPublicUrl, trustProxyHeaders = false) {
  if (configuredPublicUrl) return configuredPublicUrl.replace(/\/+$/, "");
  if (trustProxyHeaders) {
    const proto = String(req.headers["x-forwarded-proto"] || "https").split(",")[0].trim();
    const host = String(req.headers["x-forwarded-host"] || req.headers.host || "localhost")
      .split(",")[0]
      .trim();
    return `${proto}://${host}`;
  }
  const host = String(req.headers.host || "localhost").split(",")[0].trim();
  return `http://${host}`;
}

function hashToken(rawToken) {
  return sha256Base64Url(`tok:${String(rawToken || "")}`);
}

function normalizeResourceUri(uri) {
  const s = String(uri || "").trim();
  if (!s) return "";
  if (s.includes("#")) return "__invalid_resource__";
  try {
    const u = new URL(s);
    const proto = u.protocol.toLowerCase();
    const host = u.hostname.toLowerCase();
    const isDefaultPort =
      (proto === "https:" && u.port === "443") || (proto === "http:" && u.port === "80");
    const portPart = u.port && !isDefaultPort ? `:${u.port}` : "";
    const pathname = u.pathname.replace(/\/+$/, "");
    return `${proto}//${host}${portPart}${pathname}${u.search}`;
  } catch {
    return s.replace(/\/+$/, "");
  }
}

function parseRpcId(rawBody) {
  if (!rawBody || rawBody.length === 0) return null;
  try {
    const parsed = JSON.parse(rawBody.toString("utf8"));
    return parsed && parsed.id !== undefined ? parsed.id : null;
  } catch {
    return null;
  }
}

const MAX_PENDING_AUTHS = 512;
const MAX_REDIRECT_URIS = 16;
const MAX_CLIENTS = 256;
const MAX_STATE_LEN = 1024;
const MAX_SCOPE_LEN = 256;
const MAX_CODE_CHALLENGE_LEN = 128;
const MAX_CODE_VERIFIER_LEN = 256;
const MAX_RESOURCE_LEN = 512;

function isPlainObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function isJsonMediaType(contentType) {
  return String(contentType || "").split(";")[0].trim().toLowerCase() === "application/json";
}

function isLoopbackHost(hostname) {
  const h = String(hostname || "").toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
}

function isValidRedirectUri(uri, { requireHttps = false } = {}) {
  if (typeof uri !== "string" || !uri || uri !== uri.trim() || uri.length > 2048) return false;
  if (uri.includes("#") || /^[a-z]+:\/\/[^/?#]*@/i.test(uri)) return false;
  try {
    const u = new URL(uri);
    if (u.hash || u.username || u.password) return false;
    if (u.protocol === "https:") return true;
    if (!requireHttps && u.protocol === "http:" && isLoopbackHost(u.hostname)) return true;
    return false;
  } catch {
    return false;
  }
}

class StateStore {
  constructor(filePath, opts = {}) {
    this.filePath = filePath;
    this.maxLoginFailures = opts.maxLoginFailures ?? DEFAULT_MAX_LOGIN_FAILURES;
    this.loginLockoutMs = opts.loginLockoutMs ?? DEFAULT_LOGIN_LOCKOUT_MS;
    this.clients = new Map();
    this.accessTokens = new Map();
    this.refreshTokens = new Map();
    this.authCodes = new Map();
    this.pendingAuths = new Map();
    this.loginFailures = new Map();
    this._load();
  }

  _load() {
    try {
      if (!fs.existsSync(this.filePath)) return;
      const raw = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
      const now = Date.now();
      for (const [k, v] of Object.entries(raw.clients || {})) this.clients.set(k, v);
      for (const [k, v] of Object.entries(raw.accessTokens || {})) {
        if (v && v.expiresAt > now) this.accessTokens.set(k, v);
      }
      for (const [k, v] of Object.entries(raw.refreshTokens || {})) {
        if (v && v.expiresAt > now) this.refreshTokens.set(k, v);
      }
    } catch (err) {
      console.error(`[mcp-oauth-proxy] Warning: failed to load state file: ${err.message}`);
    }
  }

  save() {
    const now = Date.now();
    for (const [k, v] of this.accessTokens.entries()) {
      if (v.expiresAt <= now) this.accessTokens.delete(k);
    }
    for (const [k, v] of this.refreshTokens.entries()) {
      if (v.expiresAt <= now) this.refreshTokens.delete(k);
    }
    const data = {
      clients: Object.fromEntries(this.clients),
      accessTokens: Object.fromEntries(this.accessTokens),
      refreshTokens: Object.fromEntries(this.refreshTokens),
    };
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
    const tmpPath = `${this.filePath}.${process.pid}.${randomToken(4)}.tmp`;
    try {
      fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), { mode: 0o600 });
      fs.renameSync(tmpPath, this.filePath);
    } catch (err) {
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {}
      throw err;
    }
  }

  addClient({ clientId, clientName, redirectUris, clientSecret = "" }) {
    const uris = Array.isArray(redirectUris) ? redirectUris : [redirectUris];
    if (uris.length === 0 || uris.length > MAX_REDIRECT_URIS || !uris.every((u) => isValidRedirectUri(u))) {
      throw new Error(`Invalid redirect_uri: must be 1..${MAX_REDIRECT_URIS} valid HTTPS (or loopback HTTP) URL(s) without fragments or userinfo`);
    }
    const id = clientId || `client_${randomToken(12)}`;
    const record = {
      client_id: id,
      client_name: clientName || "MCP Client",
      redirect_uris: uris,
      ...(clientSecret ? { client_secret: clientSecret } : {}),
      created_at: new Date().toISOString(),
    };
    this.clients.set(id, record);
    this.save();
    return record;
  }

  removeClient(clientId) {
    const existed = this.clients.delete(clientId);
    if (existed) {
      for (const [k, v] of this.accessTokens.entries()) {
        if (v.clientId === clientId) this.accessTokens.delete(k);
      }
      for (const [k, v] of this.refreshTokens.entries()) {
        if (v.clientId === clientId) this.refreshTokens.delete(k);
      }
      this.save();
    }
    return existed;
  }

  listClients() {
    return [...this.clients.values()];
  }

  isLockedOut(key) {
    const rec = this.loginFailures.get(key);
    if (!rec) return false;
    if (rec.until && Date.now() < rec.until) return true;
    if (rec.until && Date.now() >= rec.until) {
      rec.until = 0;
      this.loginFailures.set(key, rec);
    }
    return false;
  }

  recordFailure(key) {
    const rec = this.loginFailures.get(key) || { count: 0, strikes: 0, until: 0 };
    rec.count += 1;
    if (rec.count >= this.maxLoginFailures) {
      rec.strikes = (rec.strikes || 0) + 1;
      rec.count = 0;
      const backoff = this.loginLockoutMs * Math.min(30, Math.pow(2, rec.strikes - 1));
      rec.until = Date.now() + backoff;
    }
    this.loginFailures.set(key, rec);
    return rec;
  }

  setAccessToken(rawToken, rec) {
    this.accessTokens.set(hashToken(rawToken), rec);
  }

  getAccessToken(rawToken) {
    if (!rawToken) return null;
    const hashed = hashToken(rawToken);
    return this.accessTokens.get(hashed) || this.accessTokens.get(rawToken) || null;
  }

  deleteAccessToken(rawToken) {
    this.accessTokens.delete(hashToken(rawToken));
    this.accessTokens.delete(rawToken);
  }

  setRefreshToken(rawToken, rec) {
    this.refreshTokens.set(hashToken(rawToken), rec);
  }

  getRefreshToken(rawToken) {
    if (!rawToken) return null;
    const hashed = hashToken(rawToken);
    return this.refreshTokens.get(hashed) || this.refreshTokens.get(rawToken) || null;
  }

  deleteRefreshToken(rawToken) {
    this.refreshTokens.delete(hashToken(rawToken));
    this.refreshTokens.delete(rawToken);
  }

  sweepExpired() {
    const now = Date.now();
    for (const [k, v] of this.authCodes.entries()) {
      if (!v || v.expiresAt <= now) this.authCodes.delete(k);
    }
    for (const [k, v] of this.pendingAuths.entries()) {
      if (!v || v.expiresAt <= now) this.pendingAuths.delete(k);
    }
  }

  setPendingAuth(csrfToken, rec) {
    this.sweepExpired();
    while (this.pendingAuths.size >= MAX_PENDING_AUTHS) {
      const oldestKey = this.pendingAuths.keys().next().value;
      if (oldestKey === undefined) break;
      this.pendingAuths.delete(oldestKey);
    }
    this.pendingAuths.set(csrfToken, rec);
  }

  clearFailures(key) {
    this.loginFailures.delete(key);
  }
}

function renderAuthorizePage({ title, clientName, redirectUri, scope, hiddenFields, errorMessage }) {
  const hiddenInputs = Object.entries(hiddenFields)
    .filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`)
    .join("\n");

  const errorBlock = errorMessage ? `<p class="err">${escapeHtml(errorMessage)}</p>` : "";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>${escapeHtml(title || "Authorize MCP Gateway")}</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; display: grid; place-items: center; min-height: 100vh; margin: 0; padding: 16px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px; max-width: 440px; width: 100%; box-sizing: border-box; }
    h1 { font-size: 1.2rem; margin: 0 0 12px; }
    p { font-size: 0.92rem; color: #cbd5e1; line-height: 1.5; margin: 8px 0; }
    code { background: #0f172a; padding: 2px 6px; border-radius: 4px; word-break: break-all; font-size: 0.85rem; }
    label { display: block; margin-top: 16px; font-size: 0.9rem; font-weight: 600; }
    input[type="password"] { width: 100%; box-sizing: border-box; margin-top: 6px; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 1rem; }
    .actions { display: flex; gap: 10px; margin-top: 18px; }
    button { flex: 1; padding: 10px 14px; border-radius: 8px; border: 0; font-size: 0.95rem; font-weight: 600; cursor: pointer; }
    .allow { background: #3b82f6; color: #fff; }
    .deny { background: #334155; color: #e2e8f0; }
    .err { color: #fca5a5; background: #450a0a; border: 1px solid #7f1d1d; padding: 8px 10px; border-radius: 6px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>${escapeHtml(title || "Authorize MCP Gateway Access")}</h1>
    <p>Client: <strong>${escapeHtml(clientName || "MCP Client")}</strong></p>
    <p>Redirect: <code>${escapeHtml(redirectUri)}</code></p>
    <p>Scope: <code>${escapeHtml(scope || "mcp:tools")}</code></p>
    ${errorBlock}
    <form method="POST" action="/oauth/authorize">
      ${hiddenInputs}
      <label for="password">Gateway Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
      <div class="actions">
        <button type="submit" name="decision" value="allow" class="allow">Approve</button>
        <button type="submit" name="decision" value="deny" class="deny" formnovalidate>Deny</button>
      </div>
    </form>
  </div>
</body>
</html>`;
}

function parseFormOrJson(rawBody, contentType) {
  const text = rawBody.toString("utf8");
  if (isJsonMediaType(contentType)) {
    const parsed = JSON.parse(text || "{}");
    if (!isPlainObject(parsed)) {
      throw new Error("JSON body must be a plain object");
    }
    return parsed;
  }
  const params = new URLSearchParams(text);
  const obj = Object.create(null);
  for (const [k, v] of params.entries()) obj[k] = v;
  return obj;
}

function extractClientAuth(req, params) {
  let clientId = params.client_id || "";
  let clientSecret = params.client_secret || "";
  const auth = req.headers.authorization || "";
  if (auth.startsWith("Basic ")) {
    try {
      const decoded = Buffer.from(auth.slice(6).trim(), "base64").toString("utf8");
      const idx = decoded.indexOf(":");
      if (idx !== -1) {
        clientId = decodeURIComponent(decoded.slice(0, idx));
        clientSecret = decodeURIComponent(decoded.slice(idx + 1));
      }
    } catch {}
  }
  return { clientId, clientSecret };
}

function createOAuthProxyServer(options = {}) {
  const listenHost = options.host || process.env.MCP_GW_PROXY_HOST || "127.0.0.1";
  const listenPort = Number(
    options.port !== undefined ? options.port : process.env.MCP_GW_PROXY_PORT || 6790
  );
  const upstreamHost = options.upstreamHost || process.env.MCP_GW_UPSTREAM_HOST || "127.0.0.1";
  const upstreamPort = Number(
    options.upstreamPort !== undefined ? options.upstreamPort : process.env.MCP_GW_UPSTREAM_PORT || 6768
  );
  const upstreamPath = options.upstreamPath || process.env.MCP_GW_UPSTREAM_PATH || "/mcp/remote";
  const publicUrl = String(options.publicUrl ?? process.env.MCP_GW_PUBLIC_URL ?? "")
    .trim()
    .replace(/\/+$/, "");
  const publicPath =
    (options.publicPath || process.env.MCP_GW_PUBLIC_PATH || "/mcp").replace(/\/+$/, "") || "/mcp";
  const nonEmpty = (v) => (v !== undefined && v !== null && String(v).trim() !== "" ? String(v).trim() : "");
  const passwordFile = nonEmpty(options.passwordFile) || nonEmpty(process.env.MCP_GW_PASSWORD_FILE);
  let passwordFromFile = "";
  if (passwordFile) {
    if (!fs.existsSync(passwordFile)) {
      throw new Error(`Password file not found: ${passwordFile}`);
    }
    passwordFromFile = fs.readFileSync(passwordFile, "utf8").trim();
  }
  const password = nonEmpty(options.password) || nonEmpty(process.env.MCP_GW_PASSWORD) || passwordFromFile;
  const stateFile =
    options.stateFile || process.env.MCP_GW_STATE_FILE || path.resolve(process.cwd(), "oauth_state.json");
  const timeoutMs = Math.max(10, Number(options.timeout ?? process.env.MCP_GW_TIMEOUT ?? 300)) * 1000;
  const proxySecretStatic = String(options.proxySecret ?? process.env.MCP_GW_PROXY_SECRET ?? "").trim();
  const proxySecretFile = String(
    options.proxySecretFile ?? process.env.MCP_GW_PROXY_SECRET_FILE ?? ""
  ).trim();
  const upstreamBearerFile =
    nonEmpty(options.upstreamBearerFile) || nonEmpty(process.env.MCP_GW_UPSTREAM_BEARER_FILE);
  if (upstreamBearerFile && !fs.existsSync(upstreamBearerFile)) {
    throw new Error(`Upstream bearer file not found: ${upstreamBearerFile}`);
  }
  const trustProxyHeaders =
    options.trustProxyHeaders !== undefined
      ? Boolean(options.trustProxyHeaders)
      : String(process.env.MCP_GW_TRUST_PROXY_HEADERS || "false").toLowerCase() === "true";
  const allowDcr =
    options.allowDcr !== undefined
      ? Boolean(options.allowDcr)
      : String(process.env.MCP_GW_ALLOW_DCR || "false").toLowerCase() === "true";
  const serviceTitle = options.title || process.env.MCP_GW_TITLE || "Authorize MCP Gateway Access";
  const accessTokenTtlMs = options.accessTokenTtlMs ?? DEFAULT_ACCESS_TOKEN_TTL_MS;
  const refreshTokenTtlMs = options.refreshTokenTtlMs ?? DEFAULT_REFRESH_TOKEN_TTL_MS;
  const authCodeTtlMs = options.authCodeTtlMs ?? DEFAULT_AUTH_CODE_TTL_MS;
  const maxLoginFailures = options.maxLoginFailures ?? DEFAULT_MAX_LOGIN_FAILURES;
  const loginLockoutMs = options.loginLockoutMs ?? DEFAULT_LOGIN_LOCKOUT_MS;
  const envKeepalive = process.env.MCP_GW_KEEPALIVE;
  const enableKeepalive =
    options.enableKeepalive !== undefined
      ? Boolean(options.enableKeepalive)
      : envKeepalive !== undefined
      ? String(envKeepalive).toLowerCase() !== "false"
      : Boolean(publicUrl.startsWith("https://"));
  const quiet = Boolean(options.quiet);

  // Optional proxy-layer large-output truncation & hybrid SSE-to-JSON conversion.
  // Disabled (0) by default for transparent pass-through; set > 0 (e.g. 65536) for direct HTTP MCPs.
  const maxTextBytes = Math.max(
    0,
    Number(options.maxTextBytes ?? process.env.MCP_GW_MAX_TEXT_BYTES ?? 0) || 0
  );
  const headBytes = Math.max(
    0,
    Number(options.headBytes ?? process.env.MCP_GW_HEAD_BYTES ?? DEFAULT_HEAD_BYTES)
  );
  const tailBytes = Math.max(
    0,
    Number(options.tailBytes ?? process.env.MCP_GW_TAIL_BYTES ?? DEFAULT_TAIL_BYTES)
  );
  const rawOverflowDir =
    options.overflowDir !== undefined
      ? options.overflowDir
      : process.env.MCP_GW_OVERFLOW_DIR !== undefined
      ? process.env.MCP_GW_OVERFLOW_DIR
      : path.join(path.dirname(stateFile), "overflow");
  const overflowDir =
    rawOverflowDir && String(rawOverflowDir).toLowerCase() !== "none"
      ? String(rawOverflowDir)
      : "";
  const overflowMaxFiles = Math.max(
    1,
    Number(options.overflowMaxFiles ?? process.env.MCP_GW_OVERFLOW_MAX_FILES ?? DEFAULT_OVERFLOW_MAX_FILES)
  );
  const overflowMaxBytes = Math.max(
    1024,
    Number(options.overflowMaxBytes ?? process.env.MCP_GW_OVERFLOW_MAX_BYTES ?? DEFAULT_OVERFLOW_MAX_BYTES)
  );
  const maxJsonBytes = Math.max(
    1024,
    Number(options.maxJsonBytes ?? process.env.MCP_GW_MAX_JSON_BYTES ?? DEFAULT_MAX_JSON_BYTES)
  );
  const maxSseBuffer = Math.max(
    4096,
    Number(options.maxSseBuffer ?? process.env.MCP_GW_MAX_SSE_BUFFER ?? DEFAULT_MAX_SSE_BUFFER)
  );
  const sseGraceMs = Math.max(
    50,
    Number(options.sseGraceMs ?? process.env.MCP_GW_SSE_GRACE_MS ?? DEFAULT_SSE_GRACE_MS)
  );

  const truncationOpts = {
    maxTextBytes,
    headBytes,
    tailBytes,
    overflowDir,
    overflowMaxFiles,
    overflowMaxBytes,
  };

  if (password.length < 12) {
    throw new Error("MCP_GW_PASSWORD (or --password) must be at least 12 characters.");
  }

  function getProxySecret() {
    if (proxySecretStatic) return proxySecretStatic;
    if (proxySecretFile && fs.existsSync(proxySecretFile)) {
      return fs.readFileSync(proxySecretFile, "utf8").trim();
    }
    return "";
  }

  function getUpstreamBearer() {
    if (upstreamBearerFile && fs.existsSync(upstreamBearerFile)) {
      return fs.readFileSync(upstreamBearerFile, "utf8").trim();
    }
    return "";
  }

  const store = new StateStore(stateFile, { maxLoginFailures, loginLockoutMs });
  const activeSseTimers = new Set();
  const activeSseResponses = new Set();

  function buildSafeForwardHeaders(upstreamHeadersObj) {
    const out = {};
    for (const [k, v] of Object.entries(upstreamHeadersObj)) {
      const lower = k.toLowerCase();
      if (HOP_BY_HOP_HEADERS.has(lower) || v === undefined) continue;
      out[k] = v;
    }
    return out;
  }

  function sendProcessedJsonPayload(res, statusCode, baseHeaders, payloadObj, fallbackRpcId) {
    const { modified, info, payload } = truncateMcpJsonRpcPayload(payloadObj, truncationOpts);
    if (modified && info && !quiet) {
      console.log(
        `[truncate] text ${info.originalBytes}B -> ${Buffer.byteLength(info.text, "utf8")}B (omitted ${info.omitted}B${info.fullPath ? `, full=${info.fullPath}` : ""})`
      );
    }

    const body = Buffer.from(JSON.stringify(payload), "utf8");
    if (body.length > maxJsonBytes) {
      sendJson(res, 200, {
        jsonrpc: "2.0",
        id: payload && payload.id !== undefined ? payload.id : fallbackRpcId,
        error: {
          code: -32000,
          message: `Response too large (${body.length} bytes > ${maxJsonBytes}). Narrow the request (e.g. limit, start/end, scrollback).`,
        },
      });
      return;
    }

    const headers = { ...baseHeaders };
    for (const k of Object.keys(headers)) {
      const lower = k.toLowerCase();
      if (lower === "content-type" || lower === "content-length" || lower === "cache-control") {
        delete headers[k];
      }
    }
    headers["Content-Type"] = "application/json; charset=utf-8";
    headers["Content-Length"] = String(body.length);
    headers["Cache-Control"] = "no-store";
    res.writeHead(statusCode || 200, headers);
    res.end(body);
  }

  function forwardToUpstream(req, res, rawBody) {
    const rpcId = parseRpcId(rawBody);
    const upstreamHeaders = {
      host: `${upstreamHost}:${upstreamPort}`,
      "accept-encoding": "identity",
    };

    for (const [k, v] of Object.entries(req.headers)) {
      const lower = k.toLowerCase();
      if (HOP_BY_HOP_HEADERS.has(lower) || lower === "origin" || v === undefined) continue;
      upstreamHeaders[lower] = v;
    }

    const secret = getProxySecret();
    if (secret) upstreamHeaders["x-proxy-secret"] = secret;

    const bearer = getUpstreamBearer();
    if (bearer) upstreamHeaders.authorization = `Bearer ${bearer}`;

    if (rawBody.length > 0 || ["POST", "PUT", "PATCH"].includes(req.method || "")) {
      upstreamHeaders["content-length"] = String(rawBody.length);
    }

    const upstreamReq = http.request(
      {
        hostname: upstreamHost,
        port: upstreamPort,
        path: upstreamPath,
        method: req.method,
        headers: upstreamHeaders,
        timeout: timeoutMs,
      },
      (upstreamRes) => {
        const resHeaders = buildSafeForwardHeaders(upstreamRes.headers);
        const ct = String(upstreamRes.headers["content-type"] || "").toLowerCase();

        // Transparent pass-through when proxy-layer truncation is disabled
        if (maxTextBytes <= 0) {
          upstreamRes.on("error", () => {
            if (!res.writableEnded) res.end();
          });
          if (upstreamRes.headers["content-length"]) {
            resHeaders["Content-Length"] = upstreamRes.headers["content-length"];
          }
          res.writeHead(upstreamRes.statusCode || 502, upstreamRes.statusMessage, resHeaders);
          res.flushHeaders();
          upstreamRes.pipe(res);
          return;
        }

        // Proxy-layer truncation for JSON responses
        if (ct.includes("application/json")) {
          const chunks = [];
          let size = 0;
          let aborted = false;

          upstreamRes.on("data", (c) => {
            if (aborted) return;
            size += c.length;
            if (size > maxSseBuffer) {
              aborted = true;
              try {
                upstreamRes.destroy();
              } catch {}
              if (!res.headersSent) {
                sendJson(res, 200, {
                  jsonrpc: "2.0",
                  id: rpcId,
                  error: {
                    code: -32000,
                    message: `Response exceeded ${maxSseBuffer} bytes and was aborted. Narrow the request.`,
                  },
                });
              }
              return;
            }
            chunks.push(c);
          });

          upstreamRes.on("end", () => {
            if (aborted || res.headersSent) return;
            const raw = Buffer.concat(chunks);
            let parsed = null;
            try {
              parsed = JSON.parse(raw.toString("utf8"));
            } catch {
              parsed = null;
            }
            if (parsed !== null) {
              sendProcessedJsonPayload(res, upstreamRes.statusCode || 200, resHeaders, parsed, rpcId);
            } else {
              resHeaders["Content-Length"] = String(raw.length);
              res.writeHead(upstreamRes.statusCode || 200, resHeaders);
              res.end(raw);
            }
          });

          upstreamRes.on("error", () => {
            if (!res.headersSent) {
              sendJson(res, 502, { error: "bad_gateway", error_description: "Upstream stream error" });
            } else if (!res.writableEnded) {
              res.end();
            }
          });
          return;
        }

        // Hybrid SSE handling when proxy-layer truncation is enabled:
        // - Fast single-event SSE responses are converted to plain JSON and truncated if oversized
        //   (avoids client crashes on very long SSE `data:` lines).
        // - Long-running SSE streams still open past `sseGraceMs` fall back to live streaming.
        if (ct.includes("text/event-stream")) {
          const chunks = [];
          let size = 0;
          let settled = false;
          let grace = null;

          const sseHeaders = () => {
            const h = { ...resHeaders };
            for (const k of Object.keys(h)) {
              const lower = k.toLowerCase();
              if (lower === "content-type" || lower === "content-length" || lower === "cache-control") {
                delete h[k];
              }
            }
            h["Content-Type"] = "text/event-stream; charset=utf-8";
            h["Cache-Control"] = "no-cache";
            h["X-Accel-Buffering"] = "no";
            return h;
          };

          const fallbackToStream = () => {
            if (settled) return;
            settled = true;
            if (grace) clearTimeout(grace);
            try {
              upstreamRes.pause();
            } catch {}
            upstreamRes.removeListener("data", onData);
            res.writeHead(upstreamRes.statusCode || 200, sseHeaders());
            res.flushHeaders();
            if (chunks.length) res.write(Buffer.concat(chunks));
            upstreamRes.pipe(res);
          };

          const overflowError = () => {
            if (settled) return;
            settled = true;
            if (grace) clearTimeout(grace);
            upstreamRes.removeListener("data", onData);
            try {
              upstreamRes.destroy();
            } catch {}
            if (!res.headersSent) {
              sendJson(res, 200, {
                jsonrpc: "2.0",
                id: rpcId,
                error: {
                  code: -32000,
                  message: `Response exceeded ${maxSseBuffer} bytes and was not returned. Narrow the request (e.g. limit, start/end, scrollback).`,
                },
              });
            }
          };

          const onData = (c) => {
            size += c.length;
            if (settled) return;
            if (size <= maxSseBuffer) {
              chunks.push(c);
            } else {
              overflowError();
            }
          };

          grace = setTimeout(fallbackToStream, sseGraceMs);
          if (grace.unref) grace.unref();
          upstreamRes.on("data", onData);

          upstreamRes.on("end", () => {
            if (settled) return;
            settled = true;
            if (grace) clearTimeout(grace);
            upstreamRes.removeListener("data", onData);

            const raw = Buffer.concat(chunks).toString("utf8");
            const blocks = raw.split(/\r?\n\r?\n/).filter((b) => b.trim().length > 0);
            const parsedBlocks = blocks.map((block) => {
              const lines = block.split(/\r?\n/);
              const otherLines = [];
              const dataLines = [];
              for (const line of lines) {
                if (line.startsWith("data:")) {
                  dataLines.push(line.slice(5).replace(/^ /, ""));
                } else {
                  otherLines.push(line);
                }
              }
              let json = null;
              if (dataLines.length > 0) {
                try {
                  json = JSON.parse(dataLines.join("\n"));
                } catch {
                  json = null;
                }
              }
              return { raw: block, otherLines, json };
            });

            const jsonBlocks = parsedBlocks.filter((b) => b.json !== null);
            if (parsedBlocks.length === 1 && jsonBlocks.length === 1) {
              sendProcessedJsonPayload(res, upstreamRes.statusCode || 200, resHeaders, jsonBlocks[0].json, rpcId);
            } else if (jsonBlocks.length > 0) {
              const rebuilt = parsedBlocks
                .map((b) => {
                  if (b.json === null) return b.raw;
                  const { modified, info, payload } = truncateMcpJsonRpcPayload(b.json, truncationOpts);
                  if (modified && info && !quiet) {
                    console.log(
                      `[truncate] sse text ${info.originalBytes}B -> ${Buffer.byteLength(info.text, "utf8")}B (omitted ${info.omitted}B${info.fullPath ? `, full=${info.fullPath}` : ""})`
                    );
                  }
                  const prefix = b.otherLines.length > 0 ? b.otherLines.join("\n") + "\n" : "";
                  return `${prefix}data: ${JSON.stringify(payload)}`;
                })
                .join("\n\n") + "\n\n";
              const body = Buffer.from(rebuilt, "utf8");
              if (body.length > maxJsonBytes) {
                sendJson(res, 200, {
                  jsonrpc: "2.0",
                  id: rpcId,
                  error: {
                    code: -32000,
                    message: `Response too large (${body.length} bytes > ${maxJsonBytes}). Narrow the request.`,
                  },
                });
                return;
              }
              const h = sseHeaders();
              h["Content-Length"] = String(body.length);
              res.writeHead(upstreamRes.statusCode || 200, h);
              res.end(body);
            } else {
              const body = Buffer.from(raw, "utf8");
              const h = sseHeaders();
              h["Content-Length"] = String(body.length);
              res.writeHead(upstreamRes.statusCode || 200, h);
              res.end(body);
            }
          });

          upstreamRes.on("error", () => {
            if (grace) clearTimeout(grace);
            if (!res.headersSent) {
              sendJson(res, 502, { error: "bad_gateway", error_description: "Upstream SSE error" });
            } else if (!res.writableEnded) {
              res.end();
            }
          });
          return;
        }

        // Other content types: pass through directly
        upstreamRes.on("error", () => {
          if (!res.writableEnded) res.end();
        });
        if (upstreamRes.headers["content-length"]) {
          resHeaders["Content-Length"] = upstreamRes.headers["content-length"];
        }
        res.writeHead(upstreamRes.statusCode || 502, upstreamRes.statusMessage, resHeaders);
        res.flushHeaders();
        upstreamRes.pipe(res);
      }
    );

    upstreamReq.on("timeout", () => upstreamReq.destroy(new Error("Upstream MCP timed out")));
    upstreamReq.on("error", (err) => {
      if (res.headersSent) {
        res.end();
        return;
      }
      sendJson(res, 502, {
        error: "bad_gateway",
        error_description: `Cannot reach upstream MCP at http://${upstreamHost}:${upstreamPort}${upstreamPath}: ${err.message}`,
      });
    });

    res.on("close", () => {
      if (!res.writableEnded) upstreamReq.destroy();
    });

    if (rawBody.length > 0) upstreamReq.write(rawBody);
    upstreamReq.end();
  }

  const server = http.createServer(async (req, res) => {
    try {
    let parsedUrl;
    try {
      parsedUrl = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    } catch {
      sendJson(res, 400, { error: "invalid_request", error_description: "Malformed URL or Host header" });
      return;
    }
    const pathname = parsedUrl.pathname;
    const origin = getPublicOrigin(req, publicUrl, trustProxyHeaders);
    const isSecureOrigin = origin.startsWith("https://");
    // Do not trust unverified X-Forwarded-For behind reverse proxies / Tailscale Funnel.
    const lockoutKey = "global";

    const reqStartedAt = Date.now();
    res.on("finish", () => {
      if (!quiet) {
        console.log(
          `[req] ${new Date().toISOString()} ${req.method} ${pathname} -> ${res.statusCode} ${Date.now() - reqStartedAt}ms`
        );
      }
    });

    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
        "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, Mcp-Session-Id, Last-Event-ID",
        "Access-Control-Expose-Headers": "Mcp-Session-Id, WWW-Authenticate",
        "Content-Length": "0",
      });
      res.end();
      return;
    }

    if (
      req.method === "GET" &&
      (pathname === "/.well-known/oauth-protected-resource" ||
        pathname.startsWith("/.well-known/oauth-protected-resource/"))
    ) {
      sendJson(res, 200, {
        resource: `${origin}${publicPath}`,
        authorization_servers: [origin],
        bearer_methods_supported: ["header"],
        scopes_supported: ["mcp:tools"],
      });
      return;
    }

    if (
      req.method === "GET" &&
      (pathname === "/.well-known/oauth-authorization-server" ||
        pathname === "/.well-known/openid-configuration")
    ) {
      const meta = {
        issuer: origin,
        authorization_endpoint: `${origin}/oauth/authorize`,
        token_endpoint: `${origin}/oauth/token`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
        code_challenge_methods_supported: ["S256"],
        scopes_supported: ["mcp:tools"],
      };
      if (allowDcr) meta.registration_endpoint = `${origin}/oauth/register`;
      sendJson(res, 200, meta);
      return;
    }

    if (req.method === "POST" && pathname === "/oauth/register") {
      if (!allowDcr) {
        sendJson(res, 403, {
          error: "registration_disabled",
          error_description:
            "Dynamic client registration is disabled. Pre-register clients via CLI.",
        });
        return;
      }
      let body;
      try {
        const raw = await readBody(req, 64 * 1024);
        body = JSON.parse(raw.toString("utf8") || "{}");
        if (!isPlainObject(body)) throw new Error("Body must be a JSON object");
      } catch {
        sendJson(res, 400, { error: "invalid_client_metadata" });
        return;
      }
      const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
      if (
        redirectUris.length === 0 ||
        redirectUris.length > MAX_REDIRECT_URIS ||
        !redirectUris.every((u) => isValidRedirectUri(u, { requireHttps: true }))
      ) {
        sendJson(res, 400, {
          error: "invalid_redirect_uri",
          error_description: "redirect_uris must be non-empty HTTPS URLs",
        });
        return;
      }
      if (store.clients.size >= MAX_CLIENTS) {
        sendJson(res, 429, {
          error: "too_many_clients",
          error_description: `Maximum registered clients (${MAX_CLIENTS}) reached`,
        });
        return;
      }
      const rec = store.addClient({
        clientName: String(body.client_name || "Dynamic MCP Client").slice(0, 120),
        redirectUris,
      });
      sendJson(res, 201, {
        client_id: rec.client_id,
        client_name: rec.client_name,
        redirect_uris: rec.redirect_uris,
        token_endpoint_auth_method: "none",
      });
      return;
    }

    if (pathname === "/oauth/authorize" && req.method === "GET") {
      const q = parsedUrl.searchParams;
      const clientId = q.get("client_id") || "";
      const redirectUri = q.get("redirect_uri") || "";
      const responseType = q.get("response_type") || "";
      const state = q.get("state") || "";
      const scope = q.get("scope") || "mcp:tools";
      const codeChallenge = q.get("code_challenge") || "";
      const codeChallengeMethod = q.get("code_challenge_method") || "";
      const resource = q.get("resource") || "";

      const expectedResource = normalizeResourceUri(`${origin}${publicPath}`);
      const normResource = normalizeResourceUri(resource);
      const client = store.clients.get(clientId);
      if (
        !client ||
        !client.redirect_uris.includes(redirectUri) ||
        !isValidRedirectUri(redirectUri) ||
        responseType !== "code" ||
        !codeChallenge ||
        codeChallengeMethod !== "S256" ||
        state.length > MAX_STATE_LEN ||
        scope.length > MAX_SCOPE_LEN ||
        codeChallenge.length > MAX_CODE_CHALLENGE_LEN ||
        resource.length > MAX_RESOURCE_LEN ||
        (normResource && normResource !== expectedResource)
      ) {
        sendHtml(res, 400, "<p>Invalid authorization request.</p>");
        return;
      }

      const csrfToken = randomToken(32);
      store.setPendingAuth(csrfToken, {
        clientId,
        redirectUri,
        state,
        scope,
        codeChallenge,
        codeChallengeMethod,
        resource,
        expiresAt: Date.now() + 10 * 60 * 1000,
      });
      sendHtml(
        res,
        200,
        renderAuthorizePage({
          title: serviceTitle,
          clientName: client.client_name,
          redirectUri,
          scope,
          hiddenFields: {
            csrf_token: csrfToken,
          },
        }),
        { "Set-Cookie": makeCsrfCookie(csrfToken, 600, isSecureOrigin) }
      );
      return;
    }

    if (pathname === "/oauth/authorize" && req.method === "POST") {
      let form;
      try {
        const raw = await readBody(req, 64 * 1024);
        form = parseFormOrJson(raw, req.headers["content-type"]);
      } catch {
        sendHtml(res, 400, "<p>Invalid form submission.</p>");
        return;
      }

      const decision = String(form.decision || "");

      const cookies = parseCookies(req);
      const cookieCsrf = String(cookies.mcp_oauth_csrf || "");
      const formCsrf = String(form.csrf_token || "");
      if (!cookieCsrf || !formCsrf || !timingSafeEqualStr(cookieCsrf, formCsrf)) {
        sendHtml(
          res,
          403,
          "<p>Invalid or missing CSRF token. Please reload the authorization page.</p>"
        );
        return;
      }

      store.sweepExpired();
      const pending = store.pendingAuths.get(formCsrf);
      store.pendingAuths.delete(formCsrf);
      if (!pending || pending.expiresAt <= Date.now()) {
        sendHtml(
          res,
          403,
          "<p>Authorization session expired or already used. Please restart authorization.</p>"
        );
        return;
      }

      // Security: always use server-bound authorization parameters from GET, never tampered POST fields.
      const { clientId, redirectUri, state, scope, codeChallenge, codeChallengeMethod, resource } = pending;
      const expectedResource = normalizeResourceUri(`${origin}${publicPath}`);
      const normResource = normalizeResourceUri(resource);
      const client = store.clients.get(clientId);
      if (
        !client ||
        !client.redirect_uris.includes(redirectUri) ||
        codeChallengeMethod !== "S256" ||
        !codeChallenge ||
        (normResource && normResource !== expectedResource)
      ) {
        sendHtml(res, 400, "<p>Invalid client, redirect_uri, PKCE, or resource.</p>");
        return;
      }

      if (decision !== "allow") {
        let redir;
        try {
          redir = new URL(redirectUri);
        } catch {
          sendHtml(res, 400, "<p>Invalid redirect_uri.</p>");
          return;
        }
        redir.searchParams.set("error", "access_denied");
        if (state) redir.searchParams.set("state", state);
        redir.searchParams.set("iss", origin);
        res.writeHead(302, {
          Location: redir.toString(),
          "Set-Cookie": makeCsrfCookie("", 0, isSecureOrigin),
        });
        res.end();
        return;
      }

      if (store.isLockedOut(lockoutKey)) {
        const nextCsrf = randomToken(32);
        store.setPendingAuth(nextCsrf, { ...pending });
        sendHtml(
          res,
          429,
          renderAuthorizePage({
            title: serviceTitle,
            clientName: client.client_name,
            redirectUri,
            scope,
            hiddenFields: { csrf_token: nextCsrf },
            errorMessage: "Too many failed attempts. Please wait and try again.",
          }),
          { "Set-Cookie": makeCsrfCookie(nextCsrf, 600, isSecureOrigin) }
        );
        return;
      }

      const submittedPassword = String(form.password || "").trim();
      if (!timingSafeEqualStr(submittedPassword, password)) {
        store.recordFailure(lockoutKey);
        const nextCsrf = randomToken(32);
        store.setPendingAuth(nextCsrf, { ...pending });
        sendHtml(
          res,
          401,
          renderAuthorizePage({
            title: serviceTitle,
            clientName: client.client_name,
            redirectUri,
            scope,
            hiddenFields: { csrf_token: nextCsrf },
            errorMessage: "Incorrect password.",
          }),
          { "Set-Cookie": makeCsrfCookie(nextCsrf, 600, isSecureOrigin) }
        );
        return;
      }

      store.clearFailures(lockoutKey);
      const code = randomToken(32);
      store.authCodes.set(code, {
        clientId,
        redirectUri,
        scope,
        codeChallenge,
        resource,
        expiresAt: Date.now() + authCodeTtlMs,
      });

      let redir;
      try {
        redir = new URL(redirectUri);
      } catch {
        sendHtml(res, 400, "<p>Invalid redirect_uri.</p>");
        return;
      }
      redir.searchParams.set("code", code);
      if (state) redir.searchParams.set("state", state);
      redir.searchParams.set("iss", origin);
      if (!quiet) {
        console.log(`[auth] approve ok: client=${clientId} state_hash=${shortHash(state)} iss=${origin}`);
      }
      res.writeHead(302, {
        Location: redir.toString(),
        "Set-Cookie": makeCsrfCookie("", 0, isSecureOrigin),
      });
      res.end();
      return;
    }

    if (pathname === "/oauth/token" && req.method === "POST") {
      let params;
      try {
        const raw = await readBody(req, 64 * 1024);
        params = parseFormOrJson(raw, req.headers["content-type"]);
      } catch {
        sendJson(res, 400, { error: "invalid_request" });
        return;
      }

      store.sweepExpired();
      const grantType = String(params.grant_type || "");
      if (
        String(params.code_verifier || "").length > MAX_CODE_VERIFIER_LEN ||
        String(params.resource || "").length > MAX_RESOURCE_LEN
      ) {
        sendJson(res, 400, { error: "invalid_request", error_description: "Parameter length exceeded" });
        return;
      }
      const { clientId, clientSecret } = extractClientAuth(req, params);
      const client = store.clients.get(clientId);
      if (!client || (client.client_secret && !timingSafeEqualStr(clientSecret, client.client_secret))) {
        sendJson(res, 401, { error: "invalid_client" });
        return;
      }

      if (grantType === "authorization_code") {
        const code = String(params.code || "");
        const redirectUri = String(params.redirect_uri || "");
        const codeVerifier = String(params.code_verifier || "");
        const tokenResource = normalizeResourceUri(params.resource);
        const expectedResource = normalizeResourceUri(`${origin}${publicPath}`);
        const rec = store.authCodes.get(code);
        store.authCodes.delete(code);
        if (
          !rec ||
          rec.expiresAt < Date.now() ||
          rec.clientId !== clientId ||
          rec.redirectUri !== redirectUri ||
          !codeVerifier ||
          !timingSafeEqualStr(sha256Base64Url(codeVerifier), rec.codeChallenge)
        ) {
          sendJson(res, 400, { error: "invalid_grant" });
          return;
        }
        const recResource = normalizeResourceUri(rec.resource);
        if (
          (tokenResource && tokenResource !== expectedResource) ||
          (tokenResource && recResource && tokenResource !== recResource)
        ) {
          sendJson(res, 400, { error: "invalid_target", error_description: "Resource mismatch" });
          return;
        }
        const accessToken = randomToken(32);
        const refreshToken = randomToken(32);
        const now = Date.now();
        const boundResource = tokenResource || recResource || expectedResource;
        store.setAccessToken(accessToken, {
          clientId,
          scope: rec.scope,
          resource: boundResource,
          expiresAt: now + accessTokenTtlMs,
        });
        store.setRefreshToken(refreshToken, {
          clientId,
          scope: rec.scope,
          resource: boundResource,
          expiresAt: now + refreshTokenTtlMs,
        });
        store.save();
        sendJson(res, 200, {
          access_token: accessToken,
          token_type: "Bearer",
          expires_in: Math.floor(accessTokenTtlMs / 1000),
          refresh_token: refreshToken,
          scope: rec.scope,
        });
        return;
      }

      if (grantType === "refresh_token") {
        const rt = String(params.refresh_token || "");
        const rec = store.getRefreshToken(rt);
        if (!rec || rec.expiresAt < Date.now() || rec.clientId !== clientId) {
          sendJson(res, 400, { error: "invalid_grant" });
          return;
        }
        const expectedResource = normalizeResourceUri(`${origin}${publicPath}`);
        const reqResource = normalizeResourceUri(params.resource);
        const recResource = normalizeResourceUri(rec.resource);
        if (
          (reqResource && reqResource !== expectedResource) ||
          (reqResource && recResource && reqResource !== recResource)
        ) {
          sendJson(res, 400, { error: "invalid_target", error_description: "Resource mismatch" });
          return;
        }
        store.deleteRefreshToken(rt);
        const accessToken = randomToken(32);
        const newRefreshToken = randomToken(32);
        const now = Date.now();
        const boundResource = reqResource || recResource || expectedResource;
        store.setAccessToken(accessToken, {
          clientId,
          scope: rec.scope,
          resource: boundResource,
          expiresAt: now + accessTokenTtlMs,
        });
        store.setRefreshToken(newRefreshToken, {
          clientId,
          scope: rec.scope,
          resource: boundResource,
          expiresAt: now + refreshTokenTtlMs,
        });
        store.save();
        sendJson(res, 200, {
          access_token: accessToken,
          token_type: "Bearer",
          expires_in: Math.floor(accessTokenTtlMs / 1000),
          refresh_token: newRefreshToken,
          scope: rec.scope,
        });
        return;
      }

      sendJson(res, 400, { error: "unsupported_grant_type" });
      return;
    }

    if (req.method === "GET" && pathname === "/health") {
      sendJson(res, 200, {
        ok: true,
        service: "mcp-local2urban-gateway-oauth-proxy",
        truncationEnabled: maxTextBytes > 0,
        ...(maxTextBytes > 0 ? { maxTextBytes } : {}),
      });
      return;
    }

    if (pathname === publicPath || pathname === `${publicPath}/`) {
      const auth = req.headers.authorization || "";
      const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
      const tokenRec = token ? store.getAccessToken(token) : null;
      const expectedResource = normalizeResourceUri(`${origin}${publicPath}`);
      const tokenResource = normalizeResourceUri(tokenRec?.resource);
      if (!tokenRec || tokenRec.expiresAt <= Date.now() || (tokenResource && tokenResource !== expectedResource)) {
        if (tokenRec && tokenRec.expiresAt <= Date.now()) store.deleteAccessToken(token);
        sendJson(
          res,
          401,
          { error: "unauthorized", error_description: "Valid Bearer token required" },
          {
            "WWW-Authenticate": `Bearer realm="mcp-gateway", resource_metadata="${origin}/.well-known/oauth-protected-resource"`,
          }
        );
        return;
      }

      // Streamable HTTP / Gemini App compatibility: authenticated GET returns 200 SSE keep-alive
      if (req.method === "GET") {
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
          "X-Accel-Buffering": "no",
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

      let rawBody;
      try {
        rawBody = await readBody(req);
      } catch (err) {
        sendJson(res, 400, { error: "invalid_request", error_description: err.message });
        return;
      }

      forwardToUpstream(req, res, rawBody);
      return;
    }

    sendJson(res, 404, { error: "not_found" });
    } catch (err) {
      if (!quiet) console.error(`[mcp-oauth-proxy] Unhandled request error: ${err?.message || err}`);
      if (!res.headersSent) {
        sendJson(res, 500, { error: "server_error", error_description: "Internal server error" });
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  });

  let warmTimer = null;

  function start() {
    return new Promise((resolve) => {
      server.listen(listenPort, listenHost, () => {
        const addr = server.address();
        const actualPort = typeof addr === "object" && addr ? addr.port : listenPort;
        if (!quiet) {
          console.log(`[mcp-oauth-proxy] Listening on http://${listenHost}:${actualPort}`);
          console.log(
            `[mcp-oauth-proxy] Forwarding ${publicPath} -> http://${upstreamHost}:${upstreamPort}${upstreamPath}`
          );
          if (maxTextBytes > 0) {
            console.log(
              `[mcp-oauth-proxy] Proxy-layer truncation ON: maxTextBytes=${maxTextBytes}, head=${headBytes}, tail=${tailBytes}, overflowDir=${overflowDir || "(disabled)"}`
            );
          }
          if (publicUrl) {
            console.log(`[mcp-oauth-proxy] Public URL: ${publicUrl}${publicPath}`);
          }
        }
        if (enableKeepalive && publicUrl.startsWith("https://")) {
          const warm = () => {
            const warmReq = https.get(`${publicUrl}/health`, { timeout: 8000 }, (r) => r.resume());
            warmReq.on("error", () => {});
            warmReq.on("timeout", () => warmReq.destroy());
          };
          warmTimer = setInterval(warm, 10000);
          warmTimer.unref();
          warm();
        }
        resolve({ host: listenHost, port: actualPort, store, server });
      });
    });
  }

  function stop() {
    if (warmTimer) clearInterval(warmTimer);
    for (const t of activeSseTimers) clearInterval(t);
    activeSseTimers.clear();
    for (const r of activeSseResponses) {
      try {
        if (!r.writableEnded) r.end();
      } catch {}
    }
    activeSseResponses.clear();
    return new Promise((resolve) => {
      server.close(() => resolve());
      if (typeof server.closeIdleConnections === "function") server.closeIdleConnections();
      if (typeof server.closeAllConnections === "function") server.closeAllConnections();
    });
  }

  return { server, store, start, stop };
}

module.exports = {
  StateStore,
  createOAuthProxyServer,
  DEFAULT_ACCESS_TOKEN_TTL_MS,
  DEFAULT_REFRESH_TOKEN_TTL_MS,
};
