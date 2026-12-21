# Example (Pattern B1): Paseo External MCP over OAuth 2.1 + Tailscale Funnel

This example exposes [Paseo's External HTTP MCP server](https://github.com/getpaseo/paseo/blob/main/public-docs/mcp.md) (`/mcp`) to remote cloud AI clients (such as Gemini App or Claude) through `mcp-local2Urban-gateway proxy`.

Because Paseo already speaks Streamable HTTP MCP natively, you **do not need the stdio aggregator**. Instead, `mcp-local2Urban-gateway proxy` sits directly in front of Paseo to provide:

1. **OAuth 2.1 + PKCE (S256)** with pre-registered clients (DCR disabled by default) and CSRF-protected password approval.
2. **Upstream Bearer Token Injection** (`--upstream-bearer-file`) so Paseo's per-app token never leaves `127.0.0.1`.
3. **Proxy-Layer Large-Output Truncation (`--max-text-bytes 65536`)** + **Hybrid SSE-to-JSON conversion**: long terminal/agent logs are UTF-8 safely trimmed to head (8 KB) + tail (40 KB), full logs are saved to a rotated `0600` overflow directory, and fast single-event SSE responses are converted to plain JSON to avoid client SSE line-length crashes.

## Quick Setup

1. **Enable Paseo External MCP** following [Paseo's MCP docs](https://github.com/getpaseo/paseo/blob/main/public-docs/mcp.md) and confirm it listens locally (default `http://127.0.0.1:6767/mcp`).
2. **Save Paseo's per-app Bearer token** into a `0600` file (never commit it):
   ```bash
   umask 077
   printf '%s\n' 'PASTE_PASEO_APP_BEARER_TOKEN' > ./.paseo-bearer
   ```
3. **Copy and edit the proxy environment file**:
   ```bash
   cp examples/paseo-agent-mcp/proxy.env.example ./paseo-proxy.env
   chmod 600 ./paseo-proxy.env
   ```
4. **Pre-register your OAuth client** (isolated state file for Paseo):
   ```bash
   node ./bin/mcp-gateway.js client add \
     --name "Gemini App (Paseo)" \
     --redirect-uri "https://your-client.example/oauth/callback" \
     --state-file ./paseo_oauth_state.json
   ```
5. **Start the proxy**:
   ```bash
   set -a && source ./paseo-proxy.env && set +a
   node ./bin/mcp-gateway.js proxy
   ```
6. **Expose via Tailscale Funnel**:
   ```bash
   tailscale funnel --bg 6789
   ```

## Security Notes

- Paseo can execute commands and manage workspaces on your machine. Keep `MCP_GW_ALLOW_DCR=false`, use a 24+ character `MCP_GW_PASSWORD`, and review Paseo's own permission/approval policies.
- Keep `MCP_GW_OVERFLOW_DIR` readable only by your user (`0700` dir, `0600` files — enforced automatically by the proxy).
