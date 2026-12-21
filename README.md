# <img src="./docs/icon.png" alt="mcp-local2urban-gateway icon" width="44" align="absmiddle" /> mcp-local2urban-gateway

**Zero-dependency OAuth 2.1 Gateway & Multi-Server MCP Aggregator** for exposing local MCP servers (both **multi-stdio stacks** and **direct HTTP coding-agent MCPs**) safely to remote cloud AI clients (Gemini App, Claude, etc.) via Tailscale Funnel or a reverse proxy.

> **Using a coding agent to set this up?** Hand your agent [`AGENTS.md`](./AGENTS.md) — it contains the machine-readable CLI reference, architecture decision tree, security invariants, and smoke-test commands.
> **日本語版:** [`README.ja.md`](./README.ja.md)

---

![Architecture Overview](./docs/ARCHITECTURE_OVERVIEW.png)

## Target Clients & Two Flagship Patterns (Run Either or Both Simultaneously)

`mcp-local2urban-gateway` is ideal not only for **local coding harnesses** that support direct local MCP connections (such as OpenCode, Cursor, or Gemini CLI), but especially for **"urban" (remote cloud) AI clients** such as **Gemini App** and other web/mobile MCP clients that require a public HTTPS + OAuth 2.1 endpoint to reach servers running on your local machine.

### Pattern A — Multi-Server `stdio` Aggregator + OAuth 2.1 Proxy
Aggregate multiple local `stdio` MCP servers (such as [`gflow-cli`](https://github.com/ffroliva/gflow-cli) for Google Flow video/image generation + [`flow-music-mcp`](https://github.com/ByteLandTechnology/flow-music-mcp) for Flow Music) behind a single **Dual-Endpoint** server:
- **Local agents (`/mcp/local` + stdio bridge)**: Unrestricted local access with full output limits.
- **Remote cloud AI (`/mcp/remote` behind OAuth 2.1 proxy)**: Protected by `X-Proxy-Secret`, tool deny-lists, `remoteAllowResources: false` default, strict numeric `argCaps`, optional `outputMirror` (configure `outputMirror.allowedSourceDirs` to restrict mirrored source paths), remote kill switch, and UTF-8 safe rotated output truncation.

### Pattern B — Direct HTTP MCP OAuth 2.1 Proxy (Coding Agents)
Sit `mcp-local2urban-gateway proxy` directly in front of local Streamable HTTP MCP servers such as [**Paseo**](https://github.com/getpaseo/paseo/blob/main/public-docs/mcp.md) (`/mcp`) or [**T3 Code**](https://github.com/pingdotgg/t3code/issues/345) (`/mcp`):
- **OAuth 2.1 + PKCE (S256)** with pre-registered clients (RFC 7591 DCR disabled by default).
- **Upstream Bearer Token Injection** (`--upstream-bearer-file`, mode `0600`).
- **Built-in Proxy-Layer Large-Output Truncation (`--max-text-bytes 65536`)**: UTF-8 safe head+tail slicing (8 KB + 40 KB), rotated `0600` overflow file dumps (50 files / 100 MB), and **Hybrid SSE-to-JSON conversion** (converts fast single-event SSE responses to plain JSON while streaming long-running SSE calls live after a configurable grace period).

Need **both** Media generation and Coding Agent MCPs on the same machine? See [`examples/combined-media-and-agent-stack/`](./examples/combined-media-and-agent-stack/) for a zero-collision port, state-file, and Tailscale Funnel layout.

---

## Key Features

- **Zero External Dependencies**: Built purely on Node.js 18+ standard modules (`node:http`, `node:crypto`, `node:util`, `node:test`).
- **Lightweight Single-User OAuth 2.1 + PKCE (S256) Wrapper**:
  - RFC 9728 Protected Resource Metadata + RFC 8414 Authorization Server Metadata + RFC 9207 `iss`
  - Pre-registered clients via CLI (`mcp-local2urban-gateway client add|list|remove`); Dynamic Client Registration (`POST /oauth/register`) disabled by default (`403`)
  - Double-Submit CSRF Cookie on `/oauth/authorize` (`HttpOnly; SameSite=Lax; Secure`)
  - Global exponential-backoff lockout (never trusts spoofable `X-Forwarded-For`)
  - No wildcard CORS (`Access-Control-Allow-Origin: *` removed)
  - 1-hour Access Tokens + 90-day rotating Refresh Tokens stored as **SHA-256 hashes** in `0600` JSON (supports `--password-file` / `MCP_GW_PASSWORD_FILE` and RFC 8707 `resource` validation)
- **Streamable HTTP / Gemini App Ready**: Authenticated `GET /mcp` returns a `200 text/event-stream` keep-alive channel; preserves `Mcp-Session-Id` headers across proxy-layer truncation.
- **Built-in Local Control UI (`/ui`)**: Loopback-only web panel on the aggregator for toggling the remote kill switch, editing deny-lists, and inspecting backend status (unreachable through the OAuth proxy).

---

## Quick Start

### 1. Prerequisites
- Node.js `>= 18.17.0`
- Tailscale Funnel (recommended) or any HTTPS reverse proxy (Caddy / Nginx / Cloudflare Tunnel)

### 2. Verify Locally (Zero Setup Required)
```bash
npm test
```

### ※ Option: Choose Your Integration Example
- **Pattern A (Media Stack — `gflow-cli` + `flow-music-mcp`)**: [`examples/google-flow-media-stack/`](./examples/google-flow-media-stack/)
- **Pattern B1 (Coding Agent — Paseo `/mcp`)**: [`examples/paseo-agent-mcp/`](./examples/paseo-agent-mcp/)
- **Pattern B2 (Coding Agent — T3 Code `/mcp`)**: [`examples/t3code-mcp/`](./examples/t3code-mcp/)
- **Pattern A + B Simultaneously**: [`examples/combined-media-and-agent-stack/`](./examples/combined-media-and-agent-stack/)

### 3. Minimal CLI Walkthrough (Tailscale Funnel)
```bash
# 1. Pre-register your remote MCP client (DCR is disabled by default)
node ./bin/mcp-gateway.js client add \
  --name "example" \
  --redirect-uri "https://your-client.example/oauth/callback" \
  --state-file ./oauth_state.json

# 2. Start the OAuth 2.1 proxy in front of your local MCP upstream
export MCP_GW_PASSWORD="replace-with-a-24-char-random-password"
export MCP_GW_PUBLIC_URL="https://your-node.your-tailnet.ts.net"
node ./bin/mcp-gateway.js proxy \
  --port 6789 \
  --upstream-port 6768 \
  --upstream-path /mcp/remote \
  --max-text-bytes 65536 \
  --overflow-dir ./overflow \
  --state-file ./oauth_state.json

# 3. Expose via Tailscale Funnel
tailscale funnel --bg 6789
```

---

## Known Limitations

- **Single-user personal gateway**: Uses a single master password (`MCP_GW_PASSWORD` / `--password-file`); not designed as a multi-tenant public IdP.
- **Restart after `client add` while running**: `oauth_state.json` is loaded on startup; stop or restart the proxy when registering a new client via CLI.
- **Global lockout reset**: Login lockout is tracked globally to avoid trusting spoofable `X-Forwarded-For` headers; restarting the proxy clears lockout immediately.
- **Keepalive ping**: When `MCP_GW_PUBLIC_URL` starts with `https://`, the proxy sends a `/health` keepalive ping every 10 seconds to keep Tailscale Funnel ingress warm. Disable it with `--no-keepalive` or `MCP_GW_KEEPALIVE=false`.
- **Refresh token reuse detection (family revocation)**: Refresh tokens are single-use and rotated on every refresh, but reuse of a previously rotated refresh token does not currently revoke the entire token family. Revoke the client via `mcp-local2urban-gateway client remove --id <client_id>` if token compromise is suspected.

## Documentation

- [`AGENTS.md`](./AGENTS.md) — Structured setup, CLI flags, security invariants, and troubleshooting for coding agents
- [`ARCHITECTURE.md`](./ARCHITECTURE.md) — System topology, Pattern A/B data flows, and hybrid SSE truncation lifecycle
- [`SECURITY.md`](./SECURITY.md) — Threat model, security controls, and vulnerability reporting
- [`examples/README.md`](./examples/README.md) — Full comparison of all included integration examples

## License

MITNC-1.0 (`LicenseRef-MITNC-1.0`, MIT + NO CLAUDE License) — see [`LICENSE`](./LICENSE).
