#!/usr/bin/env node
"use strict";

const path = require("node:path");
const { parseArgs } = require("node:util");
const { createAggregatorServer } = require("../src/aggregator");
const { createOAuthProxyServer, StateStore } = require("../src/oauth-proxy");
const { startBridge } = require("../src/stdio-bridge");

function printUsage() {
  console.log(`mcp-local2Urban-gateway — Zero-dependency OAuth 2.1 Gateway & Multi-Server MCP Aggregator

Usage:
  mcp-local2Urban-gateway aggregator [--config ./config.json] [--host 127.0.0.1] [--port 6768] [--secret-file ./.proxy-secret]
  mcp-local2Urban-gateway proxy      [--host 127.0.0.1] [--port 6790]
                               [--upstream-host 127.0.0.1] [--upstream-port 6768] [--upstream-path /mcp/remote]
                               [--public-url https://...] [--public-path /mcp] [--password-file ./.password]
                               [--state-file ./oauth_state.json] [--secret-file ./.proxy-secret]
                               [--upstream-bearer-file ./.upstream-bearer] [--title "Authorize MCP Gateway"]
                               [--max-text-bytes 65536] [--head-bytes 8192] [--tail-bytes 40960]
                               [--overflow-dir ./overflow] [--overflow-max-files 50] [--overflow-max-bytes 104857600]
                               [--sse-grace-ms 1200] [--timeout 300] [--allow-dcr] [--trust-proxy-headers] [--no-keepalive]
  mcp-local2Urban-gateway bridge     [--url http://127.0.0.1:6768/mcp/local]
  mcp-local2Urban-gateway client add    --name "Gemini App" --redirect-uri "https://..." [--state-file ./oauth_state.json]
  mcp-local2Urban-gateway client list   [--state-file ./oauth_state.json]
  mcp-local2Urban-gateway client remove --id <client_id> [--state-file ./oauth_state.json]
`);
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === "-v" || cmd === "--version") {
    const pkg = require("../package.json");
    console.log(pkg.version);
    process.exit(0);
  }
  if (!cmd || cmd === "-h" || cmd === "--help") {
    printUsage();
    process.exit(0);
  }

  if (cmd === "aggregator") {
    const { values } = parseArgs({
      args: rest,
      options: {
        config: { type: "string" },
        host: { type: "string" },
        port: { type: "string" },
        "secret-file": { type: "string" },
      },
      strict: false,
    });
    const configPath = values.config
      ? path.resolve(values.config)
      : process.env.MCP_GW_CONFIG || path.resolve(process.cwd(), "config.json");
    const agg = createAggregatorServer({
      baseDir: path.dirname(configPath),
      configPath,
      host: values.host,
      port: values.port !== undefined ? Number(values.port) : undefined,
      proxySecretFile: values["secret-file"],
    });
    await agg.start();
    const shutdown = async () => {
      await agg.stop();
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return;
  }

  if (cmd === "proxy") {
    const { values } = parseArgs({
      args: rest,
      options: {
        host: { type: "string" },
        port: { type: "string" },
        "upstream-host": { type: "string" },
        "upstream-port": { type: "string" },
        "upstream-path": { type: "string" },
        "public-url": { type: "string" },
        "public-path": { type: "string" },
        password: { type: "string" },
        "password-file": { type: "string" },
        "state-file": { type: "string" },
        "secret-file": { type: "string" },
        "upstream-bearer-file": { type: "string" },
        title: { type: "string" },
        timeout: { type: "string" },
        "allow-dcr": { type: "boolean" },
        "trust-proxy-headers": { type: "boolean" },
        "no-keepalive": { type: "boolean" },
        "max-text-bytes": { type: "string" },
        "head-bytes": { type: "string" },
        "tail-bytes": { type: "string" },
        "overflow-dir": { type: "string" },
        "overflow-max-files": { type: "string" },
        "overflow-max-bytes": { type: "string" },
        "sse-grace-ms": { type: "string" },
      },
      strict: false,
    });
    if (values.password) {
      console.warn("[mcp-local2Urban-gateway] Warning: passing --password via CLI exposes it in process listings; prefer MCP_GW_PASSWORD or --password-file.");
    }
    const proxy = createOAuthProxyServer({
      host: values.host,
      port: values.port !== undefined ? Number(values.port) : undefined,
      upstreamHost: values["upstream-host"],
      upstreamPort: values["upstream-port"] !== undefined ? Number(values["upstream-port"]) : undefined,
      upstreamPath: values["upstream-path"],
      publicUrl: values["public-url"],
      publicPath: values["public-path"],
      password: values.password,
      passwordFile: values["password-file"],
      stateFile: values["state-file"],
      proxySecretFile: values["secret-file"],
      upstreamBearerFile: values["upstream-bearer-file"],
      title: values.title,
      timeout: values.timeout !== undefined ? Number(values.timeout) : undefined,
      allowDcr: values["allow-dcr"],
      trustProxyHeaders: values["trust-proxy-headers"],
      enableKeepalive: values["no-keepalive"] ? false : undefined,
      maxTextBytes: values["max-text-bytes"] !== undefined ? Number(values["max-text-bytes"]) : undefined,
      headBytes: values["head-bytes"] !== undefined ? Number(values["head-bytes"]) : undefined,
      tailBytes: values["tail-bytes"] !== undefined ? Number(values["tail-bytes"]) : undefined,
      overflowDir: values["overflow-dir"],
      overflowMaxFiles:
        values["overflow-max-files"] !== undefined ? Number(values["overflow-max-files"]) : undefined,
      overflowMaxBytes:
        values["overflow-max-bytes"] !== undefined ? Number(values["overflow-max-bytes"]) : undefined,
      sseGraceMs: values["sse-grace-ms"] !== undefined ? Number(values["sse-grace-ms"]) : undefined,
    });
    await proxy.start();
    const shutdown = async () => {
      await proxy.stop();
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return;
  }

  if (cmd === "bridge") {
    const { values } = parseArgs({
      args: rest,
      options: { url: { type: "string" } },
      strict: false,
    });
    startBridge({ url: values.url });
    return;
  }

  if (cmd === "client") {
    const [sub, ...subArgs] = rest;
    const { values } = parseArgs({
      args: subArgs,
      options: {
        "state-file": {
          type: "string",
          default: process.env.MCP_GW_STATE_FILE || path.resolve(process.cwd(), "oauth_state.json"),
        },
        name: { type: "string" },
        id: { type: "string" },
        "redirect-uri": { type: "string", multiple: true },
        secret: { type: "string" },
      },
      strict: false,
    });
    const store = new StateStore(path.resolve(values["state-file"]));

    if (sub === "add") {
      const uris = values["redirect-uri"] || [];
      if (uris.length === 0) {
        console.error("ERROR: Provide at least one --redirect-uri");
        process.exit(1);
      }
      const rec = store.addClient({
        clientId: values.id,
        clientName: values.name || "Pre-registered MCP Client",
        redirectUris: uris,
        clientSecret: values.secret || "",
      });
      console.log(JSON.stringify(rec, null, 2));
      return;
    }

    if (sub === "list") {
      console.log(JSON.stringify(store.listClients(), null, 2));
      return;
    }

    if (sub === "remove") {
      if (!values.id) {
        console.error("ERROR: --id is required");
        process.exit(1);
      }
      const removed = store.removeClient(values.id);
      console.log(JSON.stringify({ removed, client_id: values.id }));
      return;
    }

    printUsage();
    process.exit(1);
  }

  printUsage();
  process.exit(1);
}

main().catch((err) => {
  console.error(`[mcp-local2Urban-gateway] Fatal: ${err.message}`);
  process.exit(1);
});
