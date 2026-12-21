#!/usr/bin/env node
"use strict";

/**
 * Minimal zero-dependency stdio MCP server used by the gateway E2E test suite.
 */

const fs = require("node:fs");
const path = require("node:path");
const readline = require("node:readline");

const serverName = process.env.MOCK_SERVER_NAME || "mock";
const emitFileDir = process.env.MOCK_EMIT_DIR || "";

const send = (msg) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", ...msg }) + "\n");

const tools = [
  {
    name: "echo",
    description: "Echo text with server name",
    inputSchema: {
      type: "object",
      properties: { text: { type: "string" } },
    },
  },
  {
    name: `${serverName}_generate`,
    description: "Generate a mock artifact with optional credit cap and output path",
    inputSchema: {
      type: "object",
      properties: {
        prompt: { type: "string" },
        max_credits: { type: "number" },
        out_file: { type: "string" },
      },
    },
  },
  {
    name: `${serverName}_big_output`,
    description: "Return a large text payload to test truncation and overflow saving",
    inputSchema: {
      type: "object",
      properties: { size: { type: "number" } },
    },
  },
  {
    name: `${serverName}_emit_media`,
    description: "Write a real file to MOCK_EMIT_DIR and return its path to test outputMirror",
    inputSchema: {
      type: "object",
      properties: { filename: { type: "string" } },
    },
  },
  {
    name: `${serverName}_secret_login`,
    description: "Sensitive tool meant to be blocked on remote endpoint",
    inputSchema: { type: "object", properties: {} },
  },
];

const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try {
    msg = JSON.parse(trimmed);
  } catch {
    return;
  }
  const { id, method, params } = msg;
  if (id === undefined || id === null) return;

  if (method === "initialize") {
    send({
      id,
      result: {
        protocolVersion: params?.protocolVersion || "2024-11-05",
        capabilities: { tools: { listChanged: false }, resources: { listChanged: false } },
        serverInfo: { name: serverName, version: "1.0.0" },
      },
    });
    return;
  }

  if (method === "tools/list") {
    send({ id, result: { tools } });
    return;
  }

  if (method === "resources/list") {
    send({
      id,
      result: {
        resources: [{ uri: `mock://${serverName}/info`, name: `${serverName} info`, mimeType: "text/plain" }],
      },
    });
    return;
  }

  if (method === "resources/read") {
    send({
      id,
      result: { contents: [{ uri: params?.uri, text: `resource from ${serverName}` }] },
    });
    return;
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};
    if (name === "echo") {
      send({ id, result: { content: [{ type: "text", text: `${serverName}:${args.text || ""}` }] } });
      return;
    }
    if (name === `${serverName}_generate`) {
      send({
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                server: serverName,
                prompt: args.prompt || "",
                max_credits: args.max_credits ?? null,
                out_file: args.out_file || null,
                credits_remaining: 999,
              }),
            },
          ],
        },
      });
      return;
    }
    if (name === `${serverName}_big_output`) {
      const size = Number(args.size || 8000);
      const payload = "HEAD_MARKER_" + "X".repeat(size) + "_TAIL_MARKER";
      send({ id, result: { content: [{ type: "text", text: payload }] } });
      return;
    }
    if (name === `${serverName}_emit_media`) {
      const fname = String(args.filename || "sample_track.wav");
      const dir = emitFileDir || process.cwd();
      fs.mkdirSync(dir, { recursive: true });
      const filePath = path.join(dir, fname);
      fs.writeFileSync(filePath, "RIFF_MOCK_WAV_DATA", "utf8");
      send({
        id,
        result: { content: [{ type: "text", text: JSON.stringify({ files: [filePath] }) }] },
      });
      return;
    }
    if (name === `${serverName}_secret_login`) {
      send({ id, result: { content: [{ type: "text", text: "login_ok" }] } });
      return;
    }
    send({ id, error: { code: -32601, message: `Unknown tool: ${name}` } });
    return;
  }

  send({ id, error: { code: -32601, message: `Method not found: ${method}` } });
});
