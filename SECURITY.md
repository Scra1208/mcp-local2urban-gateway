# Security Policy

## Scope & Intended Deployment Model

`mcp-local2urban-gateway` is designed for **single-user, self-hosted personal environments** fronted by an HTTPS terminating tunnel such as **Tailscale Funnel** (bound to `127.0.0.1` locally). It is **not** intended as a multi-tenant public SaaS identity provider.

## Built-In Hardening Controls

| Control | Implementation | Threat Mitigated |
|---|---|---|
| **Disabled DCR by Default** | `POST /oauth/register` returns `403` and is omitted from discovery metadata unless `MCP_GW_ALLOW_DCR=true` | Unauthenticated client registration & disk exhaustion |
| **CSRF Double-Submit Cookie** | `mcp_oauth_csrf` (`HttpOnly; SameSite=Lax; Secure` on HTTPS) verified via `timingSafeEqual` on `POST /oauth/authorize` and rotated on retry | Cross-Site Request Forgery on approval form |
| **Global Lockout + Exponential Backoff** | Tracks failures globally (ignoring untrusted `X-Forwarded-For`); backoff scales `60s * min(30, 2^(strikes-1))`. *(Trade-off: if a `client_id` leaks, repeated wrong passwords lock out the owner too; restarting the proxy service clears lockout immediately.)* | Brute-force password guessing via spoofed `X-Forwarded-For` |
| **PKCE S256, RFC 8707 & Hashed Token Store** | Mandatory S256 code challenge, RFC 8707 `resource` validation, 1h Access Token TTL, single-use rotating Refresh Tokens, and SHA-256 hashed tokens in `oauth_state.json` (`0600`) | Code/resource interception, replay, and offline token theft from state backups |
| **No Wildcard CORS** | `Access-Control-Allow-Origin: *` is never emitted | Unauthorized cross-origin browser reads |
| **Strict Upstream & Config Separation** | Proxy forwards only to configured upstream path with `X-Proxy-Secret` or `--upstream-bearer-file`; `/ui` and `/api/*` return `404` externally; `PUT /api/config` only allows validated `guard`/`limits` sub-keys (blocking `output.*Dir`, `backends`, and `listen`) (blocks `backends` command mutation) and `GET /api/config` redacts `backends.*.env` | Remote admin exposure and local HTTP-to-RCE / env secret leakage |
| **Remote Guardrails** | `remoteDenyTools`, `remoteAllowResources` (default `false`), strict finite non-negative `argCaps`, UTF-8 safe truncation + `0600` rotated overflow dumps, and optional `outputMirror.allowedSourceDirs` | Unintended remote resource reads, NaN/negative cap bypass, disk exhaustion, and unintended file mirroring |
| **Loopback Host/Origin Checks** | `/mcp/local`, `/ui`, and `/api/*` enforce strict loopback `Host` and `Origin` allowlists | DNS rebinding attacks from malicious web pages |

## Operational Recommendations

1. Use a high-entropy random password (at least 24 characters) via `MCP_GW_PASSWORD` or `--password-file` (`0600`) rather than `--password` CLI arguments.
2. Keep `MCP_GW_ALLOW_DCR=false` and pre-register only known client redirect URIs via `mcp-local2urban-gateway client add`.
3. Never bind either the aggregator or the OAuth proxy to `0.0.0.0`.
4. Add interactive login or destructive tools (e.g., `music_login`) to `guard.remoteDenyTools`, and keep `guard.remoteAllowResources: false` unless needed.
5. When enabling `outputMirror`, configure `outputMirror.allowedSourceDirs` so only files inside expected backend output directories can be mirrored.
6. Never commit `.env`, `.proxy-secret`, `.upstream-bearer`, `config.json`, or `oauth_state.json`.

## Known Security Limitations

- **Refresh token family revocation**: Refresh tokens rotate on every use and preserve RFC 8707 `resource` binding, but reuse of an already-rotated token does not automatically revoke active sibling tokens. Use `mcp-local2urban-gateway client remove --id <client_id>` to revoke all tokens for a client.

## Reporting a Vulnerability

Please report security issues privately via [GitHub Security Advisories](https://github.com/Scra1208/mcp-local2urban-gateway/security/advisories/new) rather than opening a public issue.
