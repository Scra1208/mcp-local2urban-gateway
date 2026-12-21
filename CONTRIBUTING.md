# Contributing to mcp-local2urban-gateway

## Core Design Principles

1. **Zero external runtime dependencies**: Keep `src/` and `bin/` strictly on Node.js 18+ built-in modules.
2. **Keep core backend-agnostic**: Never hardcode third-party MCP server names, paths, or vendor-specific API logic inside `src/`. Backend-specific workflows belong under `examples/` as declarative configs and documentation.
3. **Security regressions must have tests**: Any change to OAuth, CSRF, lockout, CORS, or Host/Origin validation must include a regression test in `test/gateway.test.js`.

## Running Tests

```bash
npm test
```
