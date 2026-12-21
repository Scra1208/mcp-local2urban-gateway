#!/usr/bin/env node
"use strict";

/**
 * Thin stdio-to-HTTP(S) bridge for stdio-only local MCP clients.
 * Forwards NDJSON JSON-RPC 2.0 lines from stdin sequentially to the local aggregator endpoint.
 */

const http = require("node:http");
const https = require("node:https");
const readline = require("node:readline");

const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 300000;

function startBridge(options = {}) {
  const targetStr =
    options.url || process.env.MCP_GW_LOCAL_URL || "http://127.0.0.1:6768/mcp/local";
  const targetUrl = new URL(targetStr);
  if (targetUrl.protocol !== "http:" && targetUrl.protocol !== "https:") {
    throw new Error(`Unsupported bridge URL protocol: ${targetUrl.protocol}`);
  }
  const transport = targetUrl.protocol === "https:" ? https : http;
  const timeoutMs = Math.max(1000, Number(options.timeoutMs ?? DEFAULT_TIMEOUT_MS));
  const maxResponseBytes = Math.max(4096, Number(options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES));
  const inputStream = options.input || process.stdin;
  const outputStream = options.output || process.stdout;
  let sessionId = null;

  function postJsonRpc(line) {
    return new Promise((resolve, reject) => {
      const body = Buffer.from(line, "utf8");
      const headers = {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "Content-Length": String(body.length),
        Host: targetUrl.host,
      };
      if (sessionId) headers["Mcp-Session-Id"] = sessionId;

      const req = transport.request(
        {
          hostname: targetUrl.hostname,
          port: Number(targetUrl.port || (targetUrl.protocol === "https:" ? 443 : 80)),
          path: targetUrl.pathname + (targetUrl.search || ""),
          method: "POST",
          headers,
          timeout: timeoutMs,
        },
        (res) => {
          if (res.headers["mcp-session-id"]) {
            sessionId = String(res.headers["mcp-session-id"]);
          }
          const chunks = [];
          let total = 0;
          let overflowed = false;
          res.on("data", (c) => {
            if (overflowed) return;
            total += c.length;
            if (total > maxResponseBytes) {
              overflowed = true;
              res.destroy();
              reject(new Error(`Bridge response exceeded ${maxResponseBytes} bytes`));
              return;
            }
            chunks.push(c);
          });
          res.on("end", () => {
            if (overflowed) return;
            const text = Buffer.concat(chunks).toString("utf8").trim();
            resolve({ status: res.statusCode || 500, text });
          });
          res.on("error", reject);
        }
      );
      req.on("timeout", () => req.destroy(new Error(`Bridge request timed out after ${timeoutMs}ms`)));
      req.on("error", reject);
      req.write(body);
      req.end();
    });
  }

  outputStream.on("error", () => {});
  const writeLine = (str) =>
    new Promise((resolve) => {
      if (outputStream.destroyed || outputStream.writableEnded) return resolve();
      if (outputStream.write(str)) return resolve();
      outputStream.once("drain", resolve);
    });
  let chain = Promise.resolve();
  const rl = readline.createInterface({ input: inputStream });

  rl.on("line", (line) => {
    if (Buffer.byteLength(line, "utf8") > maxResponseBytes) return;
    const trimmed = line.trim();
    if (!trimmed) return;
    chain = chain.then(async () => {
      let id = null;
      try {
        id = JSON.parse(trimmed).id ?? null;
      } catch {}

      try {
        const { status, text } = await postJsonRpc(trimmed);
        if (status === 202 || !text) return;
        if (status < 200 || status >= 300) {
          if (id !== null) {
            await writeLine(
              JSON.stringify({
                jsonrpc: "2.0",
                id,
                error: { code: -32000, message: `Bridge HTTP ${status}: ${text.slice(0, 300)}` },
              }) + "\n"
            );
          }
          return;
        }
        try {
          const parsed = JSON.parse(text);
          await writeLine(JSON.stringify(parsed) + "\n");
        } catch {
          if (id !== null) {
            await writeLine(
              JSON.stringify({
                jsonrpc: "2.0",
                id,
                error: { code: -32000, message: `Bridge received non-JSON response (HTTP ${status})` },
              }) + "\n"
            );
          }
        }
      } catch (err) {
        if (id !== null) {
          await writeLine(
            JSON.stringify({
              jsonrpc: "2.0",
              id,
              error: { code: -32000, message: `Bridge error: ${err.message}` },
            }) + "\n"
          );
        }
      }
    });
  });

  return { rl, waitIdle: () => chain };
}

if (require.main === module) {
  startBridge();
}

module.exports = { startBridge };
