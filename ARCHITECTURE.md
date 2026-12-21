# Architecture Overview

`mcp-local2urban-gateway` separates **OAuth 2.1 external authentication & transport protection** (`src/oauth-proxy.js`) from **multi-server stdio aggregation & policy enforcement** (`src/aggregator.js`), allowing you to run Pattern A, Pattern B, or both simultaneously on a single host.

![Architecture Overview](./docs/ARCHITECTURE_OVERVIEW.png)

## Supported Topologies

### Pattern A: Multi-Server `stdio` Stack (Aggregator + OAuth Proxy)

```
Remote Cloud AI (Gemini App / Claude)
   │ HTTPS (TLS via Tailscale Funnel :443)
   ▼
OAuth 2.1 Proxy (127.0.0.1:6790, /mcp)
   │ HTTP + X-Proxy-Secret (loopback only)
   ▼
Multi-Server Aggregator (127.0.0.1:6768)
   ├── /mcp/remote  ──► Guard (deny-list, argCaps, kill switch, truncation)
   ├── /mcp/local   ──◄ Local Agents via stdio-bridge (unrestricted)
   ├── /ui          ──◄ Loopback-only Control Panel (unreachable via Proxy)
   └── Child stdio MCPs (e.g. gflow-cli, flow-music-mcp)
```

### Pattern B: Direct HTTP MCP Coding Agents (OAuth Proxy Only)

```
Remote Cloud AI (Gemini App / Claude)
   │ HTTPS (TLS via Tailscale Funnel :443)
   ▼
OAuth 2.1 Proxy (127.0.0.1:6789 or :6791, /mcp)
   ├── OAuth 2.1 + PKCE (S256), CSRF Cookie, Global Lockout
   ├── Injects Upstream Bearer Token (--upstream-bearer-file, 0600)
   ├── Optional Proxy-Layer Truncation (--max-text-bytes 65536)
   │     ├── UTF-8 safe head (8 KB) + tail (40 KB) slicing
   │     ├── Full output saved to rotated 0600 overflow dir (50 files / 100 MB)
   │     └── Hybrid SSE-to-JSON (fast single-event SSE -> JSON; slow SSE -> live pipe)
   ▼
Local HTTP MCP Server (127.0.0.1:6767 Paseo /mcp or 127.0.0.1:3773 T3 Code /mcp)
```

## Hybrid SSE-to-JSON & Proxy-Layer Truncation Lifecycle

When `--max-text-bytes` (`MCP_GW_MAX_TEXT_BYTES`) is set to a positive integer on `mcp-local2urban-gateway proxy`:

1. **`application/json` responses**: Buffered up to `maxSseBuffer`, parsed as JSON-RPC, and any `result.content[].text` exceeding `maxTextBytes` is sliced at UTF-8 character boundaries (head + tail). The full text is saved to `overflowDir` (`0700` directory, `0600` file, oldest files pruned automatically). If `result.structuredContent` was present alongside truncated text, it is replaced with a compact metadata notice containing `fullOutputPath`.
2. **`text/event-stream` responses**: Buffered for up to `sseGraceMs` (default `1200ms`).
   - If the upstream closes within `sseGraceMs` and contains a single JSON-RPC `data:` payload, the proxy applies the same UTF-8 truncation and returns plain `application/json` (preserving `Mcp-Session-Id`). This prevents remote MCP clients from crashing on oversized single-line SSE frames.
   - If the stream remains open past `sseGraceMs`, the proxy flushes buffered bytes and pipes the live SSE stream directly to the client so long-running streaming tool calls never hang.
   - If buffered bytes exceed `maxSseBuffer` before streaming fallback, the upstream request is aborted and a clean JSON-RPC `-32000` error is returned.

## Simultaneous Multi-Instance Isolation

When running Pattern A and Pattern B simultaneously, run one `proxy` process per security domain with separate:
- `MCP_GW_PROXY_PORT` (e.g. `6790` media, `6789` Paseo, `6791` T3 Code)
- `MCP_GW_STATE_FILE` (never shared across concurrent proxy processes)
- `MCP_GW_PASSWORD` and `MCP_GW_OVERFLOW_DIR`
- Tailscale Funnel ingress (e.g. primary `tailscaled` node + secondary userspace `tailscaled` node)
