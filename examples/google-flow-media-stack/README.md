# Example Recipe: Unified Media MCP Stack (`gflow-cli` + `flow-music-mcp`)

This recipe shows how to combine two popular local stdio MCP servers behind `mcp-local2Urban-gateway`:

1. **[`gflow-cli`](https://github.com/ffroliva/gflow-cli)** — Video & image generation MCP server
2. **[`flow-music-mcp`](https://github.com/ByteLandTechnology/flow-music-mcp)** — Music generation & stem-splitting MCP server

With this setup:
- **Local agents** (OpenCode, Cursor, Claude Code) call both servers via `http://127.0.0.1:6768/mcp/local`
- **Remote cloud AI clients** (e.g., Gemini App on mobile) call the exact same combined toolset over HTTPS via `https://<your-node>.<your-tailnet>.ts.net/mcp` protected by OAuth 2.1 + PKCE
- Generated files are automatically routed to a unified output folder (such as a synced Google Drive directory) using `argDefaults` and `outputMirror` — **with zero vendor-specific code inside `mcp-local2Urban-gateway` core**.

> **Important Disclaimer & Upstream Support Boundary**
> - `gflow-cli` and `flow-music-mcp` are independent third-party open-source projects.
> - You are solely responsible for complying with the Terms of Service of any upstream web services.
> - Because both servers interact with authenticated browser sessions, **keep `MCP_GW_ALLOW_DCR=false`**, use a strong random `MCP_GW_PASSWORD`, and add interactive login tools (such as `music_login`) to `guard.remoteDenyTools`.
> - For issues with media generation, browser login, or upstream API changes, open issues on the respective upstream repositories.

## Step 1: Install & Sign In to Upstream Servers Locally

Install both upstream tools according to their official documentation and complete their initial interactive browser sign-in locally before starting the aggregator.

## Step 2: Configure the Aggregator

Copy `config.example.json` and replace placeholder paths with your own paths:

```bash
cp examples/google-flow-media-stack/config.example.json ./config.json
```

Key generic features used in this recipe:
- `guard.argCaps.gflow.max_credits`: Optional numeric cap when `guard.enabled` is toggled on.
- `guard.remoteDenyTools`: Blocks interactive login tools (`music_login`) on `/mcp/remote` while keeping them accessible on `/mcp/local`.
- `backends.gflow.argDefaults`: Automatically injects `<defaultDir>/gflow/<YYYY-MM-DD>/...` when output path arguments are omitted.
- `backends.flowMusic.outputMirror`: Automatically copies generated audio files into `<defaultDir>/flow-music/<YYYY-MM-DD>/` and appends the mirrored path to the MCP response.

Start the aggregator:

```bash
node ./bin/mcp-gateway.js aggregator --config ./config.json
```

## Step 3: Start the Hardened OAuth 2.1 Proxy + Dedicated Tailscale Node

If you run WSL2 or Linux and want a dedicated Funnel hostname separate from your main machine node, see the templates in `systemd/`:
- `systemd/tailscaled-mcp.service.example` (userspace-networking secondary Tailscale daemon)
- `systemd/mcp-oauth-proxy.service.example` (OAuth 2.1 proxy service)

Pre-register your remote client first:

```bash
node ./bin/mcp-gateway.js client add \
  --name "Remote AI Client" \
  --redirect-uri "https://oauth-redirect.googleusercontent.com/r/your-app" \
  --state-file /path/to/oauth_state.json
```

Then configure `proxy.env.example` -> `proxy.env` (`chmod 600`) and start the proxy + `tailscale funnel --bg 6790`.

## Step 4: Connect Local Agents (Example: OpenCode)

```json
{
  "mcp": {
    "media": {
      "type": "remote",
      "url": "http://127.0.0.1:6768/mcp/local"
    }
  }
}
```
