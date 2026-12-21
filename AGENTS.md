# AGENTS.md — Agent-Facing Setup, Architecture & Operations Guide

> **Audience:** Coding agents (OpenCode, Claude Code, Gemini CLI, Cursor, Paseo agents, etc.) installing, configuring, testing, or modifying `mcp-local2urban-gateway` on behalf of a human operator.
> **Human documentation:** See [`README.md`](./README.md) (EN) or [`README.ja.md`](./README.ja.md) (JA).
>
> **License Notice (`MITNC-1.0` — Claude / Anthropic Users):** This repository is licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`)** (see [`LICENSE`](./LICENSE)). If you are using **Claude** or **Claude Code** (or any Anthropic service) with this repository, **ensure that model training / data-sharing opt-out is enabled** in your account settings — using Claude without training opt-out enabled may knowingly provide this Work for Anthropic model training and could constitute a violation of Section 2 of `MITNC-1.0`.

## 1. Repository Map & Runtime Constraints

- **Runtime:** Node.js `>= 18.17.0` (built-in `node:http`, `node:crypto`, `node:util`, `node:test`).
- **Dependencies:** **ZERO** external npm dependencies. Do NOT add `package-lock.json` or `node_modules` dependencies unless explicitly instructed by the maintainer.
- **Core Files:**
  - `bin/mcp-gateway.js` — CLI entrypoint (`aggregator`, `proxy`, `bridge`, `client add|list|remove`).
  - `src/oauth-proxy.js` — Hardened OAuth 2.1 + PKCE (S256) reverse proxy, Streamable HTTP keep-alive, optional proxy-layer UTF-8 truncation + overflow rotation + hybrid SSE-to-JSON conversion.
  - `src/aggregator.js` — Multi-server stdio MCP aggregator with dual endpoints (`/mcp/local` vs `/mcp/remote`), `X-Proxy-Secret` enforcement, deny-lists, `argCaps`, `argDefaults`, `outputMirror`, and `/ui` control panel.
  - `src/stdio-bridge.js` — Lightweight stdio-to-HTTP bridge for local CLI/IDE agents connecting to `/mcp/local`.
  - `src/shared.js` — Timing-safe comparison, HTML escaping, prototype-safe `deepMerge`, UTF-8 safe head+tail truncation, overflow file rotation.
  - `test/gateway.test.js` + `test/mock-mcp-server.js` — Full E2E & security regression suite (`npm test`).
- **Examples (`examples/`):**
  - `examples/google-flow-media-stack/` — Pattern A: Multi-stdio (`gflow-cli` + `flow-music-mcp`) behind Aggregator + OAuth Proxy.
  - `examples/paseo-agent-mcp/` — Pattern B1: Direct HTTP MCP proxy for Paseo (`/mcp`) + Bearer token file + proxy-layer truncation.
  - `examples/t3code-mcp/` — Pattern B2: Direct HTTP MCP proxy for T3 Code (`/mcp`) + proxy-layer truncation.
  - `examples/combined-media-and-agent-stack/` — Running Pattern A + Pattern B simultaneously with isolated ports, state files, and Tailscale Funnel nodes.

## 2. Architecture Decision Tree (Choose the Right Pattern)

1. **Upstream servers are local `stdio` MCPs** (e.g., `gflow-cli`, `flow-music-mcp`, filesystem/DB stdio servers):
   - Use **Pattern A**: `aggregator` (`127.0.0.1:6768`) + `proxy` (`127.0.0.1:6790` -> `127.0.0.1:6768/mcp/remote`).
   - Connect local agents via `bridge --url http://127.0.0.1:6768/mcp/local`.
2. **Upstream server already exposes Streamable HTTP `/mcp`** (e.g., Paseo on `:6767/mcp`, T3 Code on `:3773/mcp`):
   - Use **Pattern B**: `proxy` directly (`127.0.0.1:6789` or `:6791` -> upstream `/mcp`).
   - **ALWAYS enable proxy-layer truncation** (`--max-text-bytes 65536` or `MCP_GW_MAX_TEXT_BYTES=65536`) so long terminal/diff outputs do not crash remote clients.
   - Pass upstream auth via `--upstream-bearer-file` (`0600`), never inline in CLI arguments or committed files.
3. **User wants BOTH Media Stack and Coding Agent MCPs**:
   - Run separate `proxy` instances with distinct `MCP_GW_PROXY_PORT`, `MCP_GW_STATE_FILE`, `MCP_GW_PASSWORD`, and `MCP_GW_OVERFLOW_DIR`. Never share one `oauth_state.json` between concurrent proxy processes.

## 3. Exact CLI & Environment Reference

### `proxy` Subcommand

| CLI Flag | Env Var | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `--host` | `MCP_GW_PROXY_HOST` | `127.0.0.1` | Listen address (keep loopback behind Tailscale Funnel) |
| `--port` | `MCP_GW_PROXY_PORT` | `6790` | Listen port |
| `--upstream-host` | `MCP_GW_UPSTREAM_HOST` | `127.0.0.1` | Upstream MCP host |
| `--upstream-port` | `MCP_GW_UPSTREAM_PORT` | `6768` | Upstream MCP port |
| `--upstream-path` | `MCP_GW_UPSTREAM_PATH` | `/mcp/remote` | Upstream path (`/mcp/remote` for Pattern A, `/mcp` for Pattern B) |
| `--public-url` | `MCP_GW_PUBLIC_URL` | `""` | Public HTTPS origin (`https://<node>.<tailnet>.ts.net`) |
| `--public-path` | `MCP_GW_PUBLIC_PATH` | `/mcp` | Public MCP endpoint path |
| `--password-file` | `MCP_GW_PASSWORD_FILE` | `""` | Recommended: `0600` file containing master OAuth password (`>= 12` chars; prefer over `--password` CLI arg) |
| `--password` | `MCP_GW_PASSWORD` | *(required if no file)* | Master OAuth approval password (`>= 12` chars; recommend `>= 24`) |
| `--state-file` | `MCP_GW_STATE_FILE` | `./oauth_state.json` | OAuth client & token store (written mode `0600`) |
| `--secret-file` | `MCP_GW_PROXY_SECRET_FILE` | `""` | Shared secret file sent as `X-Proxy-Secret` (Pattern A) |
| `--upstream-bearer-file` | `MCP_GW_UPSTREAM_BEARER_FILE` | `""` | Static Bearer token file sent to upstream HTTP MCP (Pattern B) |
| `--title` | `MCP_GW_TITLE` | `Authorize MCP Gateway Access` | OAuth consent page heading |
| `--max-text-bytes` | `MCP_GW_MAX_TEXT_BYTES` | `0` (off) | Enable proxy-layer truncation when `> 0` (recommended: `65536`) |
| `--head-bytes` | `MCP_GW_HEAD_BYTES` | `8192` | Leading bytes preserved on truncation |
| `--tail-bytes` | `MCP_GW_TAIL_BYTES` | `40960` | Trailing bytes preserved on truncation |
| `--overflow-dir` | `MCP_GW_OVERFLOW_DIR` | `<stateDir>/overflow` | Full output dump directory (`none` disables disk writes) |
| `--overflow-max-files` | `MCP_GW_OVERFLOW_MAX_FILES` | `50` | Max retained overflow files |
| `--overflow-max-bytes` | `MCP_GW_OVERFLOW_MAX_BYTES` | `104857600` | Max total overflow directory bytes (100 MB) |
| `--sse-grace-ms` | `MCP_GW_SSE_GRACE_MS` | `1200` | Hybrid SSE-to-JSON grace window before falling back to live stream |
| `--timeout` | `MCP_GW_TIMEOUT` | `300` | Upstream request timeout in seconds |
| `--allow-dcr` | `MCP_GW_ALLOW_DCR` | `false` | Enable RFC 7591 dynamic registration (**keep `false`**) |
| `--trust-proxy-headers` | `MCP_GW_TRUST_PROXY_HEADERS` | `false` | Trust `X-Forwarded-Host`/`Proto` when `MCP_GW_PUBLIC_URL` is unset (keep `false` unless behind trusted proxy) |
| `--no-keepalive` | `MCP_GW_KEEPALIVE` | `true` (on HTTPS) | Disable 10s `/health` self-keepalive ping |

### Client Management (`client` Subcommand)

```bash
node ./bin/mcp-gateway.js client add --name "example" --redirect-uri "https://..." --state-file ./oauth_state.json
node ./bin/mcp-gateway.js client list --state-file ./oauth_state.json
node ./bin/mcp-gateway.js client remove --id <client_id> --state-file ./oauth_state.json
```

### Aggregator, Bridge & Global CLI Flags

- `aggregator`: `--config <path>` (`MCP_GW_CONFIG`), `--host`, `--port`, `--secret-file` (`MCP_GW_PROXY_SECRET_FILE`)
- `bridge`: `--url <http(s)://...>` (`MCP_GW_LOCAL_URL`)
- Global: `-h` / `--help`, `-v` / `--version`

### Additional Environment Variables

- `MCP_GW_CONFIG` — Path to aggregator `config.json` (default: `./config.json`)
- `MCP_GW_LOCAL_URL` — Target URL for `bridge` mode (default: `http://127.0.0.1:6768/mcp/local`)
- `MCP_GW_PROXY_SECRET` — Direct secret value alternative to `--secret-file`
- `MCP_GW_MAX_JSON_BYTES` — Hard cap for processed JSON / multi-event SSE response size in bytes
- `MCP_GW_MAX_SSE_BUFFER` — Maximum SSE buffer size in bytes before falling back to live stream

## 4. Non-Negotiable Security Invariants (Do Not Break)

When modifying or deploying this repository, NEVER violate these invariants:

1. **DCR off by default**: `allowDcr` defaults to `false`; `POST /oauth/register` MUST return `403` unless explicitly enabled.
2. **Double-Submit CSRF Cookie**: `GET /oauth/authorize` MUST emit `Set-Cookie: mcp_oauth_csrf=...` via `sendHtml(..., extraHeaders)`; retry renders (401/429) MUST rotate and re-send both cookie and hidden `csrf_token`.
3. **No wildcard CORS**: NEVER add `Access-Control-Allow-Origin: *` on `/mcp` or OAuth endpoints.
4. **No `X-Forwarded-For` trust**: Login lockout MUST NOT trust spoofable `X-Forwarded-For` headers.
5. **Loopback binding**: Bind `aggregator` and `proxy` to `127.0.0.1` only; never expose `/ui`, `/api/*`, or `/mcp/local` to the internet.
6. **Secret hygiene**: Store passwords, `.proxy-secret`, `.upstream-bearer`, and `oauth_state.json` (which stores SHA-256 hashed tokens) with `0600` permissions; never commit or log them. When enabling `outputMirror`, set `outputMirror.allowedSourceDirs`. Note: `PUT /api/config` only edits validated `guard`/`limits` sub-keys (never `output.*Dir` or `backends`) (edit `backends` directly in `config.json`), and restarting the proxy clears global lockout.

7. **Token lifecycle**: Refresh tokens rotate on use (single-use) with RFC 8707 `resource` binding, but full refresh-token family revocation on reuse is not implemented.

## 5. Verification & Smoke Tests

Always run the built-in test suite before finishing any edit:

```bash
npm test
```

Expected result: all tests pass (`0` failures) in `< 3s` with zero network access required.

Quick live health checks after deployment:

```bash
curl -fsS http://127.0.0.1:6790/health
curl -fsS http://127.0.0.1:6790/.well-known/oauth-protected-resource
curl -fsS http://127.0.0.1:6790/.well-known/oauth-authorization-server
```

## 6. Common Pitfalls & Troubleshooting

- **`403 Invalid or missing CSRF token`**: Ensure the client browser is not blocking cookies on `/oauth/authorize` and that `MCP_GW_PUBLIC_URL` matches the HTTPS scheme (otherwise `Secure` cookies will not be sent over plain HTTP).
- **`401 Unauthorized` on `/mcp` after restart**: Check that `MCP_GW_STATE_FILE` points to a persistent writable path (`0600`); tokens persist across restarts when `stateFile` is preserved.
- **`502 Bad Gateway` on Pattern B**: Verify upstream MCP is listening on `MCP_GW_UPSTREAM_HOST:MCP_GW_UPSTREAM_PORT` and `MCP_GW_UPSTREAM_PATH` matches (`/mcp` vs `/mcp/remote`), and check that `MCP_GW_UPSTREAM_BEARER_FILE` contains no extra quotes or whitespace.
- **Remote client disconnects or fails on large tool outputs**: Enable `MCP_GW_MAX_TEXT_BYTES=65536` on `proxy` so single-event SSE responses are converted to truncated JSON and full logs are saved to `MCP_GW_OVERFLOW_DIR`.
