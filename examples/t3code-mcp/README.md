# Example (Pattern B2): T3 Code HTTP MCP over OAuth 2.1 + Tailscale Funnel

This example exposes [T3 Code's HTTP MCP endpoint](https://github.com/pingdotgg/t3code/issues/345) (`/mcp`) to remote cloud AI clients through `mcp-local2Urban-gateway proxy`.

## Why Proxy T3 Code Through `mcp-local2Urban-gateway`?

- **OAuth 2.1 + PKCE (S256)** in front of a local-only T3 Code HTTP MCP endpoint.
- **Read-Only-First Defense in Depth**: Start T3 Code with read-only / scoped MCP permissions (and keep automation policies such as `webhookTasks: false` unless explicitly needed) before escalating write capabilities.
- **Proxy-Layer Truncation (`MCP_GW_MAX_TEXT_BYTES=65536`)**: Prevents large git diffs, search results, or build logs from overflowing remote LLM context or breaking SSE parsers.

## Quick Setup

1. **Enable T3 Code's local HTTP MCP server** and verify its local host/port/path (adjust `MCP_GW_UPSTREAM_PORT` and `MCP_GW_UPSTREAM_PATH` in `t3code-proxy.env` to match your T3 Code configuration; if T3 Code requires a static Bearer token, store it in `./.t3code-bearer` with `chmod 600`).
2. **Copy and edit the proxy environment file**:
   ```bash
   cp examples/t3code-mcp/proxy.env.example ./t3code-proxy.env
   chmod 600 ./t3code-proxy.env
   ```
3. **Pre-register your OAuth client**:
   ```bash
   node ./bin/mcp-gateway.js client add \
     --name "Gemini App (T3 Code)" \
     --redirect-uri "https://your-client.example/oauth/callback" \
     --state-file ./t3code_oauth_state.json
   ```
4. **Start the proxy**:
   ```bash
   set -a && source ./t3code-proxy.env && set +a
   node ./bin/mcp-gateway.js proxy
   ```
5. **Expose via Tailscale Funnel** (on a dedicated Tailscale node or separate Funnel port/path—see [`../combined-media-and-agent-stack/`](../combined-media-and-agent-stack/) if running alongside Paseo or Media MCP).

> **Note:** T3 Code's MCP interface is under active development. Check [pingdotgg/t3code](https://github.com/pingdotgg/t3code) for current port defaults, authentication headers, and permission flags.
