# Changelog

All notable changes to `mcp-local2urban-gateway` are documented in this file.

## [0.4.3] - 2026-12-21
### Security & Robustness
- Explicitly reject bare `#` fragments and empty `@` userinfo in `isValidRedirectUri`, and reject `#` fragments in RFC 8707 `normalizeResourceUri` (§2 compliance).
- Cap total DCR-registered clients (`MAX_CLIENTS = 256`, returning `429 too_many_clients`).
- Disambiguate sanitized backend prefix collisions in `rebuildCatalog()` (e.g. `my-backend` vs `my_backend`) instead of silently overwriting `toolRoute`.
- Register `res.on("close")` / `res.on("error")` and check `!res.destroyed` in SSE keep-alive loops; use `Object.create(null)` in `parseFormOrJson`; enforce strict `typeof === "number"` on `PUT /api/config` `limits`; add stdout backpressure handling in `stdio-bridge.js`; and move `Additional Environment Variables` + CLI flags under `## 3.` in `AGENTS.md`.

## [0.4.2] - 2026-12-21
### Security & Robustness
- Reject non-object JSON bodies (`null`, arrays, primitives) with `400` in OAuth endpoints and wrap both HTTP server handlers with outer `try/catch` to prevent `unhandledRejection` crashes.
- Make `fs.watch` config hot-reload fail-closed: invalid or partially written `config.json` preserves the last active configuration instead of resetting to defaults.
- Cap DCR / `addClient` `redirect_uris` to 16 entries and enforce RFC 6749 §3.1.2 / OAuth 2.1 checks (no fragments, no userinfo, no surrounding whitespace, HTTPS or loopback HTTP only).
- Enforce exact `Content-Type` media-type matching (`application/json`), strict numeric `guard.argCaps` validation (rejecting `__proto__`/non-numbers with `400`), pre-`mkdirSync` ancestor symlink checks in `applyOutputMirror`, multi-event SSE `maxJsonBytes` cap, RFC 8707 `normalizeResourceUri` canonicalization, and non-destructive `401` on resource mismatch.
- Add `--version` / `-v` CLI flag, refresh unified architecture diagram (`docs/ARCHITECTURE_OVERVIEW.png`) with Markdown embeds, and fix timezone handling in mirror symlink tests.

## [0.4.1] - 2026-12-21
- Bounded `pendingAuths` (max 512) and OAuth query parameter length caps.
- Matched raw hyphenated/dotted `backendKey` in `remoteDenyTools`; enforced `415` on `POST /mcp/local`.
- Added destination symlink & `subdir` traversal checks in `applyOutputMirror`, `/ui` readonly `defaultDir` + error toasts, PID+random `.tmp` files, parent-dir `fs.watch`, SSE `stop()` cleanup, NDJSON single-line normalization in `stdio-bridge.js`, `UMask=0077`, multi-event SSE truncation, and RFC 8707 token `resource` binding.

## [0.4.0] - 2026-12-21
- Crash-safe URL/Host/percent-encoding handling, strict `PUT /api/config` allowlist, collision-safe `remoteDenyTools`, server-bound `POST /oauth/authorize` parameters, `--trust-proxy-headers` opt-in, loopback port + IPv6 `[::1]` Origin checks, symlink-safe `outputMirror`, and `0755` CLI permissions.

## [0.3.0] - 2026-12-20
- Added SHA-256 hashed token storage, `--password-file`, RFC 8707 `resource` validation, `remoteAllowResources: false` default, optional `outputMirror.allowedSourceDirs`, and GitHub Actions CI.

## [0.2.0] - 2026-12-20
- Added core proxy-layer large-output truncation (`--max-text-bytes`), overflow rotation, hybrid SSE-to-JSON conversion, Pattern B examples (Paseo, T3 Code), combined A+B example, and `AGENTS.md`.

## [0.1.0] - 2026-12-20
- Initial zero-dependency OAuth 2.1 proxy, multi-server stdio MCP aggregator, and Google Flow media stack example.
