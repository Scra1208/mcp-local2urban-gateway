"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
  "authorization",
]);

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString("base64url");
}

function shortHash(input) {
  return crypto.createHash("sha256").update(String(input), "utf8").digest("hex").slice(0, 8);
}

function sha256Base64Url(input) {
  return crypto.createHash("sha256").update(String(input), "utf8").digest("base64url");
}

function timingSafeEqualStr(a, b) {
  const hashA = crypto.createHash("sha256").update(String(a), "utf8").digest();
  const hashB = crypto.createHash("sha256").update(String(b), "utf8").digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Expand both POSIX (${VAR}) and Windows (%VAR%) environment variables.
 */
function expandEnvVars(str, envObj = process.env) {
  if (typeof str !== "string") return str;
  let out = str.replace(/%([^%]+)%/g, (orig, name) =>
    envObj[name] !== undefined ? String(envObj[name]) : orig
  );
  out = out.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (orig, name) =>
    envObj[name] !== undefined ? String(envObj[name]) : orig
  );
  return out;
}

function readBody(req, maxBytes = 10 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on("data", (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks));
      }
    });
    req.on("error", (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": String(body.length),
    ...extraHeaders,
  });
  res.end(body);
}

function sendHtml(res, status, html, extraHeaders = {}) {
  const body = Buffer.from(html, "utf8");
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": String(body.length),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy":
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:",
    ...extraHeaders,
  });
  res.end(body);
}

function parseCookies(req) {
  const out = {};
  const raw = String(req.headers.cookie || "");
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) {
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  }
  return out;
}

function deepMerge(base, patch) {
  if (patch === undefined || patch === null) return base;
  if (typeof patch !== "object" || Array.isArray(patch)) return patch;
  const out = { ...(base && typeof base === "object" && !Array.isArray(base) ? base : {}) };
  for (const [k, v] of Object.entries(patch)) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    if (
      v &&
      typeof v === "object" &&
      !Array.isArray(v) &&
      out[k] &&
      typeof out[k] === "object" &&
      !Array.isArray(out[k])
    ) {
      out[k] = deepMerge(out[k], v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

function nowDateDir() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function nowStamp() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  return (
    `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}_` +
    `${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`
  );
}

// ---- UTF-8 safe byte slicing (never splits a multi-byte character) ----
function utf8CutEnd(buf, end) {
  const e = Math.min(Math.max(0, end), buf.length);
  if (e >= buf.length) return buf.length;
  let i = e;
  while (i > 0 && (buf[i - 1] & 0xc0) === 0x80) i--;
  if (i === 0) return 0;
  const lead = buf[i - 1];
  let need = 1;
  if ((lead & 0xe0) === 0xc0) need = 2;
  else if ((lead & 0xf0) === 0xe0) need = 3;
  else if ((lead & 0xf8) === 0xf0) need = 4;
  return i - 1 + need <= e ? e : i - 1;
}

function utf8CutStart(buf, start) {
  let s = Math.max(0, Math.min(start, buf.length));
  while (s < buf.length && (buf[s] & 0xc0) === 0x80) s++;
  return s;
}

function cleanupOverflowDir(overflowDir, maxFiles = 50, maxBytes = 100 * 1024 * 1024) {
  if (!overflowDir) return;
  const safeMaxFiles = Math.max(1, Number(maxFiles) || 50);
  const safeMaxBytes = Math.max(1024, Number(maxBytes) || 100 * 1024 * 1024);
  try {
    const entries = fs
      .readdirSync(overflowDir)
      .map((name) => {
        const full = path.join(overflowDir, name);
        try {
          const st = fs.statSync(full);
          return st.isFile() ? { full, size: st.size, mtime: st.mtimeMs } : null;
        } catch {
          return null;
        }
      })
      .filter(Boolean)
      .sort((a, b) => a.mtime - b.mtime);

    let total = entries.reduce((sum, e) => sum + e.size, 0);
    while (entries.length > safeMaxFiles || total > safeMaxBytes) {
      const oldest = entries.shift();
      if (!oldest) break;
      try {
        fs.unlinkSync(oldest.full);
        total -= oldest.size;
      } catch {}
    }
  } catch {}
}

function saveOverflowFile(buf, { overflowDir, maxFiles = 50, maxBytes = 100 * 1024 * 1024 } = {}) {
  if (!overflowDir) return "";
  fs.mkdirSync(overflowDir, { recursive: true, mode: 0o700 });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const full = path.join(overflowDir, `${stamp}-${randomToken(6)}.txt`);
  fs.writeFileSync(full, buf, { mode: 0o600 });
  cleanupOverflowDir(overflowDir, maxFiles, maxBytes);
  return full;
}

function truncateTextWithOverflow(text, opts = {}) {
  const maxTextBytes = Number(opts.maxTextBytes || 0);
  if (!maxTextBytes || maxTextBytes <= 0) {
    return { truncated: false, text };
  }
  const buf = Buffer.from(String(text), "utf8");
  if (buf.length <= maxTextBytes) {
    return { truncated: false, text };
  }

  let headLimit = opts.headBytes !== undefined ? Math.max(0, Number(opts.headBytes)) : 8192;
  let tailLimit = opts.tailBytes !== undefined ? Math.max(0, Number(opts.tailBytes)) : 40960;
  // Ensure head + tail does not exceed maxTextBytes when users set small custom limits
  if (headLimit + tailLimit >= maxTextBytes) {
    headLimit = Math.floor(maxTextBytes * 0.25);
    tailLimit = Math.max(0, Math.floor(maxTextBytes * 0.65));
  }

  const headEnd = utf8CutEnd(buf, Math.min(headLimit, buf.length));
  const tailStart = utf8CutStart(buf, Math.max(headEnd, buf.length - tailLimit));
  const head = buf.subarray(0, headEnd).toString("utf8");
  const tail = buf.subarray(tailStart).toString("utf8");
  const tailBytes = buf.length - tailStart;
  const omitted = buf.length - headEnd - tailBytes;

  let fullPath = "";
  if (opts.overflowDir) {
    fullPath = saveOverflowFile(buf, {
      overflowDir: opts.overflowDir,
      maxFiles: opts.overflowMaxFiles ?? 50,
      maxBytes: opts.overflowMaxBytes ?? 100 * 1024 * 1024,
    });
  }

  const fullPathLine = fullPath ? `[full output: ${fullPath}]\n\n` : "\n";
  const marker =
    `\n\n...[truncated ${omitted} bytes; showing first ${headEnd}B + last ${tailBytes}B]...\n` +
    fullPathLine;

  return {
    truncated: true,
    text: head + marker + tail,
    fullPath,
    originalBytes: buf.length,
    omitted,
  };
}

function truncateMcpJsonRpcPayload(payloadObj, opts = {}) {
  if (!payloadObj || typeof payloadObj !== "object") {
    return { modified: false, info: null, payload: payloadObj };
  }
  const content =
    payloadObj.result && Array.isArray(payloadObj.result.content)
      ? payloadObj.result.content
      : null;
  if (!content) {
    return { modified: false, info: null, payload: payloadObj };
  }

  let truncatedInfo = null;
  for (const item of content) {
    if (item && item.type === "text" && typeof item.text === "string") {
      const res = truncateTextWithOverflow(item.text, opts);
      if (res.truncated) {
        item.text = res.text;
        truncatedInfo = res;
      }
    }
  }

  if (truncatedInfo && payloadObj.result.structuredContent) {
    payloadObj.result.structuredContent = {
      truncated: true,
      note: "structuredContent omitted because the text output exceeded the proxy limit",
      ...(truncatedInfo.fullPath ? { fullOutputPath: truncatedInfo.fullPath } : {}),
    };
  }

  return { modified: Boolean(truncatedInfo), info: truncatedInfo, payload: payloadObj };
}

module.exports = {
  HOP_BY_HOP_HEADERS,
  randomToken,
  shortHash,
  sha256Base64Url,
  timingSafeEqualStr,
  escapeHtml,
  expandEnvVars,
  readBody,
  sendJson,
  sendHtml,
  parseCookies,
  deepMerge,
  nowDateDir,
  nowStamp,
  utf8CutEnd,
  utf8CutStart,
  cleanupOverflowDir,
  saveOverflowFile,
  truncateTextWithOverflow,
  truncateMcpJsonRpcPayload,
};
