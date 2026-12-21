# Integration Examples

`mcp-local2urban-gateway` core is 100% vendor-neutral and zero-dependency. This directory provides ready-to-adapt configurations for real-world MCP stacks—individually or **running side-by-side simultaneously**.

| Example | Pattern | Upstream MCPs | Proxy Port | Proxy-Layer Truncation |
| :--- | :--- | :--- | :---: | :---: |
| [`google-flow-media-stack/`](./google-flow-media-stack/) | **Pattern A** (Multi-stdio Aggregator + OAuth Proxy) | [`gflow-cli`](https://github.com/ffroliva/gflow-cli) + [`flow-music-mcp`](https://github.com/ByteLandTechnology/flow-music-mcp) | `6790` (upstream agg `6768`) | Aggregator-side (`remoteMaxOutputBytes`) |
| [`paseo-agent-mcp/`](./paseo-agent-mcp/) | **Pattern B1** (Direct HTTP MCP OAuth Proxy) | [`Paseo`](https://github.com/getpaseo/paseo/blob/main/public-docs/mcp.md) (`/mcp`) | `6789` (upstream `6767`) | **ON** (`MCP_GW_MAX_TEXT_BYTES=65536`) |
| [`t3code-mcp/`](./t3code-mcp/) | **Pattern B2** (Direct HTTP MCP OAuth Proxy) | [`T3 Code`](https://github.com/pingdotgg/t3code/issues/345) (`/mcp`) | `6791` (upstream `3773`) | **ON** (`MCP_GW_MAX_TEXT_BYTES=65536`) |
| [`combined-media-and-agent-stack/`](./combined-media-and-agent-stack/) | **Pattern A + B Simultaneously** | Media Stack + Paseo / T3 Code on one host | `6790` + `6789` (+ `6791`) | Both layers enabled |

> **Third-Party Disclaimer:** All upstream projects referenced in `examples/` are independent third-party open-source tools. You are responsible for reviewing their licenses, upstream protocol changes, and applicable service Terms of Service.
