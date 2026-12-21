# Combined Stack: Running Pattern A (Media) + Pattern B (Paseo / T3 Code) Simultaneously

You can run **Pattern A** (Multi-stdio Media Aggregator) and **Pattern B** (Direct HTTP Coding Agent MCPs like Paseo and/or T3 Code) on the same host at the same time with zero port, OAuth state, or Tailscale conflicts.

## Recommended Port & Isolation Map

| Component | Pattern | Bind Address | Upstream | OAuth State File | Overflow Dir |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **Media Aggregator** (`gflow-cli` + `flow-music-mcp`) | A | `127.0.0.1:6768` | Local stdio children | N/A (`/.proxy-secret`) | `./overflow/media` |
| **Media OAuth Proxy** | A | `127.0.0.1:6790` | `127.0.0.1:6768/mcp/remote` | `./media_oauth_state.json` | (handled by agg) |
| **Paseo OAuth Proxy** | B1 | `127.0.0.1:6789` | `127.0.0.1:6767/mcp` | `./paseo_oauth_state.json` | `./overflow/paseo` |
| **T3 Code OAuth Proxy** | B2 | `127.0.0.1:6791` | `127.0.0.1:3773/mcp` | `./t3code_oauth_state.json` | `./overflow/t3code` |

## Why Separate Proxy Instances per Domain?

1. **Blast-Radius Isolation**: Compromising or revoking a media client token never grants access to your coding agent (Paseo / T3 Code), and vice versa.
2. **Independent Restarts**: Updating or restarting the media stack never interrupts an active coding agent session.
3. **Clean OAuth Metadata**: Each public HTTPS origin serves its own `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server` metadata pointing to its dedicated `/mcp` endpoint—required by strict OAuth 2.1 MCP clients.

## Exposing Multiple Gateways via Tailscale Funnel

Tailscale Funnel exposes one root origin (`https://<node>.<tailnet>.ts.net`) per `tailscaled` node on port `443`. To expose **both** Pattern A and Pattern B cleanly on `:443`:

- **Primary `tailscaled` node** (`https://agent-node.your-tailnet.ts.net/mcp`) → `127.0.0.1:6789` (Paseo)
- **Secondary userspace `tailscaled` node** (`https://media-node.your-tailnet.ts.net/mcp`) → `127.0.0.1:6790` (Media Stack; see `examples/google-flow-media-stack/systemd/tailscaled-mcp.service.example`)
- **Optional 3rd node or Tailscale Funnel port `:8443`** → `127.0.0.1:6791` (T3 Code)

> **Important:** Always give each proxy instance its own `MCP_GW_STATE_FILE`, `MCP_GW_PASSWORD`, and `MCP_GW_OVERFLOW_DIR`. Never share a single `oauth_state.json` between two concurrent proxy processes.
