"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const { createAggregatorServer } = require("../src/aggregator");
const { createOAuthProxyServer } = require("../src/oauth-proxy");
const { sha256Base64Url } = require("../src/shared");

function httpReq(port, method, reqPath, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const buf = body === null ? null : Buffer.isBuffer(body) ? body : Buffer.from(String(body), "utf8");
    const reqHeaders = { Host: `127.0.0.1:${port}`, ...headers };
    if (buf !== null) reqHeaders["Content-Length"] = String(buf.length);
    const req = http.request(
      { hostname: "127.0.0.1", port, path: reqPath, method, headers: reqHeaders },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {}
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on("error", reject);
    if (buf !== null) req.write(buf);
    req.end();
  });
}

function waitForReady(port, timeoutMs = 10000) {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const tick = async () => {
      try {
        const r = await httpReq(port, "GET", "/health");
        if (r.status === 200 && r.json?.ok) {
          resolve(r.json);
          return;
        }
      } catch {}
      if (Date.now() - started > timeoutMs) {
        reject(new Error("Aggregator backends did not become ready in time"));
        return;
      }
      setTimeout(tick, 100);
    };
    tick();
  });
}

function extractHidden(html, name) {
  const m = html.match(new RegExp(`name="${name}" value="([^"]*)"`));
  return m ? m[1] : "";
}

function extractCookieValue(setCookieHeaders, name) {
  const list = Array.isArray(setCookieHeaders) ? setCookieHeaders : setCookieHeaders ? [setCookieHeaders] : [];
  for (const h of list) {
    const m = h.match(new RegExp(`^${name}=([^;]*)`));
    if (m) return m[1];
  }
  return "";
}

test("mcp-local2Urban-gateway full E2E & security regression suite", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-gw-test-"));
  const outDir = path.join(tmpDir, "outputs");
  const overflowDir = path.join(tmpDir, "overflow");
  const emitDir = path.join(tmpDir, "emitted");
  const configPath = path.join(tmpDir, "config.json");
  const secretFile = path.join(tmpDir, ".proxy-secret");
  const stateFile = path.join(tmpDir, "oauth_state.json");
  const mockServerScript = path.resolve(__dirname, "mock-mcp-server.js");
  const password = "super-secret-test-password-2026";

  const initialConfig = {
    listen: { host: "127.0.0.1", port: 0 },
    output: { defaultDir: outDir, overflowDir },
    guard: {
      enabled: true,
      remoteKillSwitch: false,
      remoteDenyTools: ["alpha_secret_login"],
      argCaps: { alpha: { max_credits: 20 } },
    },
    limits: {
      remoteMaxOutputBytes: 2048,
      localMaxOutputBytes: 65536,
      requestTimeoutMs: 15000,
    },
    backends: {
      alpha: {
        command: process.execPath,
        args: [mockServerScript],
        env: { MOCK_SERVER_NAME: "alpha" },
        argDefaults: { enabled: true, subdir: "alpha" },
      },
      beta: {
        command: process.execPath,
        args: [mockServerScript],
        env: { MOCK_SERVER_NAME: "beta", MOCK_EMIT_DIR: emitDir },
        outputMirror: { enabled: true, subdir: "beta" },
      },
    },
  };
  fs.writeFileSync(configPath, JSON.stringify(initialConfig, null, 2), "utf8");

  const agg = createAggregatorServer({
    baseDir: tmpDir,
    configPath,
    proxySecretFile: secretFile,
    quiet: true,
  });
  const aggInfo = await agg.start();

  const proxy = createOAuthProxyServer({
    host: "127.0.0.1",
    port: 0,
    upstreamHost: "127.0.0.1",
    upstreamPort: aggInfo.port,
    upstreamPath: "/mcp/remote",
    publicUrl: "http://127.0.0.1",
    publicPath: "/mcp",
    password,
    stateFile,
    proxySecretFile: secretFile,
    maxLoginFailures: 3,
    loginLockoutMs: 5000,
    enableKeepalive: false,
    quiet: true,
  });
  const proxyInfo = await proxy.start();

  t.after(async () => {
    await proxy.stop();
    await agg.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // Pre-register a test OAuth client
  const redirectUri = "https://oauth-redirect.example.test/callback";
  const clientRec = proxy.store.addClient({
    clientId: "test_client_1",
    clientName: "Test Gemini Client",
    redirectUris: [redirectUri],
  });

  const health = await waitForReady(aggInfo.port);
  assert.equal(health.ok, true);
  assert.equal(health.toolsCount, 10); // 5 tools * 2 backends

  await t.test("1. OAuth metadata omits registration_endpoint and POST /oauth/register returns 403", async () => {
    const meta = await httpReq(proxyInfo.port, "GET", "/.well-known/oauth-authorization-server");
    assert.equal(meta.status, 200);
    assert.equal(meta.json.registration_endpoint, undefined);
    assert.equal(meta.headers["access-control-allow-origin"], undefined);

    const dcr = await httpReq(proxyInfo.port, "POST", "/oauth/register", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "Attacker", redirect_uris: ["https://evil.test/cb"] }),
    });
    assert.equal(dcr.status, 403);
    assert.equal(dcr.json.error, "registration_disabled");
  });

  await t.test("2. CSRF Double-Submit Cookie is issued on GET and enforced on POST", async () => {
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = sha256Base64Url(verifier);
    const qs = new URLSearchParams({
      client_id: clientRec.client_id,
      redirect_uri: redirectUri,
      response_type: "code",
      state: "st_csrf",
      code_challenge: challenge,
      code_challenge_method: "S256",
    }).toString();

    const getAuth = await httpReq(proxyInfo.port, "GET", `/oauth/authorize?${qs}`);
    assert.equal(getAuth.status, 200);
    const cookieToken = extractCookieValue(getAuth.headers["set-cookie"], "mcp_oauth_csrf");
    const formToken = extractHidden(getAuth.text, "csrf_token");
    assert.ok(cookieToken.length > 16, "Set-Cookie must include mcp_oauth_csrf");
    assert.equal(cookieToken, formToken);

    // POST without cookie -> 403
    const badPost = await httpReq(proxyInfo.port, "POST", "/oauth/authorize", {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: clientRec.client_id,
        redirect_uri: redirectUri,
        state: "st_csrf",
        code_challenge: challenge,
        code_challenge_method: "S256",
        csrf_token: formToken,
        decision: "allow",
        password,
      }).toString(),
    });
    assert.equal(badPost.status, 403);
  });

  await t.test("3. Global lockout ignores spoofed X-Forwarded-For and rotates CSRF token on retry", async () => {
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = sha256Base64Url(verifier);
    const qs = new URLSearchParams({
      client_id: clientRec.client_id,
      redirect_uri: redirectUri,
      response_type: "code",
      state: "st_lock",
      code_challenge: challenge,
      code_challenge_method: "S256",
    }).toString();

    let page = await httpReq(proxyInfo.port, "GET", `/oauth/authorize?${qs}`);
    let cookieVal = extractCookieValue(page.headers["set-cookie"], "mcp_oauth_csrf");
    let formVal = extractHidden(page.text, "csrf_token");

    for (let i = 1; i <= 3; i++) {
      const res = await httpReq(proxyInfo.port, "POST", "/oauth/authorize", {
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: `mcp_oauth_csrf=${cookieVal}`,
          "X-Forwarded-For": `203.0.113.${i}`,
        },
        body: new URLSearchParams({
          client_id: clientRec.client_id,
          redirect_uri: redirectUri,
          state: "st_lock",
          code_challenge: challenge,
          code_challenge_method: "S256",
          csrf_token: formVal,
          decision: "allow",
          password: "wrong-password-attempt",
        }).toString(),
      });
      assert.equal(res.status, 401);
      // Verify CSRF cookie & form token rotated on failure
      cookieVal = extractCookieValue(res.headers["set-cookie"], "mcp_oauth_csrf");
      formVal = extractHidden(res.text, "csrf_token");
      assert.ok(cookieVal.length > 16);
      assert.equal(cookieVal, formVal);
    }

    // 4th attempt from a brand-new spoofed IP must still be locked out (429)
    const locked = await httpReq(proxyInfo.port, "POST", "/oauth/authorize", {
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: `mcp_oauth_csrf=${cookieVal}`,
        "X-Forwarded-For": "198.51.100.99",
      },
      body: new URLSearchParams({
        client_id: clientRec.client_id,
        redirect_uri: redirectUri,
        state: "st_lock",
        code_challenge: challenge,
        code_challenge_method: "S256",
        csrf_token: formVal,
        decision: "allow",
        password,
      }).toString(),
    });
    assert.equal(locked.status, 429);

    // Clear lockout for subsequent tests
    proxy.store.clearFailures("global");
  });

  let accessToken = "";
  let refreshToken = "";

  await t.test("4. Full OAuth 2.1 Authorization Code + PKCE (S256) + Refresh Token Rotation", async () => {
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = sha256Base64Url(verifier);
    const qs = new URLSearchParams({
      client_id: clientRec.client_id,
      redirect_uri: redirectUri,
      response_type: "code",
      state: "st_ok",
      code_challenge: challenge,
      code_challenge_method: "S256",
    }).toString();

    const getAuth = await httpReq(proxyInfo.port, "GET", `/oauth/authorize?${qs}`);
    const csrf = extractCookieValue(getAuth.headers["set-cookie"], "mcp_oauth_csrf");

    const postAuth = await httpReq(proxyInfo.port, "POST", "/oauth/authorize", {
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: `mcp_oauth_csrf=${csrf}`,
      },
      body: new URLSearchParams({
        client_id: clientRec.client_id,
        redirect_uri: redirectUri,
        state: "st_ok",
        code_challenge: challenge,
        code_challenge_method: "S256",
        csrf_token: csrf,
        decision: "allow",
        password,
      }).toString(),
    });
    assert.equal(postAuth.status, 302);
    const redirUrl = new URL(postAuth.headers.location);
    assert.equal(redirUrl.searchParams.get("state"), "st_ok");
    assert.equal(redirUrl.searchParams.get("iss"), "http://127.0.0.1");
    const code = redirUrl.searchParams.get("code");
    assert.ok(code);

    const tokenRes = await httpReq(proxyInfo.port, "POST", "/oauth/token", {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: clientRec.client_id,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      }).toString(),
    });
    assert.equal(tokenRes.status, 200);
    assert.equal(tokenRes.json.expires_in, 3600);
    accessToken = tokenRes.json.access_token;
    refreshToken = tokenRes.json.refresh_token;
    assert.ok(accessToken && refreshToken);

    // Refresh rotation
    const rotated = await httpReq(proxyInfo.port, "POST", "/oauth/token", {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: clientRec.client_id,
        refresh_token: refreshToken,
      }).toString(),
    });
    assert.equal(rotated.status, 200);
    const oldRefresh = refreshToken;
    accessToken = rotated.json.access_token;
    refreshToken = rotated.json.refresh_token;
    assert.notEqual(refreshToken, oldRefresh);

    // Reusing old refresh token must fail
    const reuse = await httpReq(proxyInfo.port, "POST", "/oauth/token", {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: clientRec.client_id,
        refresh_token: oldRefresh,
      }).toString(),
    });
    assert.equal(reuse.status, 400);
    assert.equal(reuse.json.error, "invalid_grant");
  });

  await t.test("5. Unauthorized /mcp returns 401; Proxy isolates /ui and /api/* (404) and strips wildcard CORS", async () => {
    const unauth = await httpReq(proxyInfo.port, "POST", "/mcp", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(unauth.status, 401);
    assert.match(String(unauth.headers["www-authenticate"]), /resource_metadata=/);

    const uiViaProxy = await httpReq(proxyInfo.port, "GET", "/ui");
    assert.equal(uiViaProxy.status, 404);
    const apiViaProxy = await httpReq(proxyInfo.port, "GET", "/api/config");
    assert.equal(apiViaProxy.status, 404);

    // Direct aggregator /ui works locally, rejects foreign Host/Origin
    const uiLocal = await httpReq(aggInfo.port, "GET", "/ui");
    assert.equal(uiLocal.status, 200);
    const badHost = await httpReq(aggInfo.port, "GET", "/ui", { headers: { Host: "evil.example:6768" } });
    assert.equal(badHost.status, 403);
    const badOrigin = await httpReq(aggInfo.port, "GET", "/ui", {
      headers: { Origin: "https://evil.example" },
    });
    assert.equal(badOrigin.status, 403);
  });

  await t.test("6. Authenticated remote MCP: tool collision, deny-list, argCaps, argDefaults, outputMirror, truncation", async () => {
    // tools/list via OAuth proxy must hide alpha_secret_login and namespace colliding 'echo'
    const listRemote = await httpReq(proxyInfo.port, "POST", "/mcp", {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(listRemote.status, 200);
    assert.equal(listRemote.headers["access-control-allow-origin"], undefined);
    const remoteNames = listRemote.json.result.tools.map((x) => x.name);
    assert.ok(remoteNames.includes("alpha__echo"));
    assert.ok(remoteNames.includes("beta__echo"));
    assert.ok(!remoteNames.includes("alpha_secret_login"));

    // Local endpoint still exposes alpha_secret_login
    const listLocal = await httpReq(aggInfo.port, "POST", "/mcp/local", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    assert.ok(listLocal.json.result.tools.some((x) => x.name === "alpha_secret_login"));

    // Arg-Cap Guard: exceeding cap -> -32003
    const overCap = await httpReq(proxyInfo.port, "POST", "/mcp", {
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "alpha_generate", arguments: { prompt: "test", max_credits: 50 } },
      }),
    });
    assert.equal(overCap.json.error.code, -32003);

    // Arg-Cap + ArgDefaults: omitting max_credits & out_file auto-injects both
    const okGen = await httpReq(proxyInfo.port, "POST", "/mcp", {
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "alpha_generate", arguments: { prompt: "hello" } },
      }),
    });
    const genPayload = JSON.parse(okGen.json.result.content[0].text);
    assert.equal(genPayload.max_credits, 20);
    assert.ok(genPayload.out_file.startsWith(path.join(outDir, "alpha")));

    // OutputMirror: beta_emit_media writes file to emitDir -> mirrored to outDir/beta/<date>/
    const mirroredCall = await httpReq(proxyInfo.port, "POST", "/mcp", {
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "beta_emit_media", arguments: { filename: "track01.wav" } },
      }),
    });
    const combinedText = mirroredCall.json.result.content.map((c) => c.text).join("\n");
    assert.match(combinedText, /\[Output Mirror\] Saved to:/);
    assert.match(combinedText, /track01\.wav/);

    // Large output truncation + overflow file save
    const bigCall = await httpReq(proxyInfo.port, "POST", "/mcp", {
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "alpha_big_output", arguments: { size: 5000 } },
      }),
    });
    const bigText = bigCall.json.result.content[0].text;
    assert.match(bigText, /TRUNCATED by mcp-local2Urban-gateway/);
    const overflowFiles = fs.readdirSync(overflowDir);
    assert.equal(overflowFiles.length, 1);
  });

  await t.test("7. Remote kill switch immediately returns 503 on /mcp/remote", async () => {
    const cfgRes = await httpReq(aggInfo.port, "GET", "/api/config");
    const nextCfg = cfgRes.json;
    nextCfg.guard.remoteKillSwitch = true;
    const putRes = await httpReq(aggInfo.port, "PUT", "/api/config", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(nextCfg),
    });
    assert.equal(putRes.status, 200);

    const blocked = await httpReq(proxyInfo.port, "POST", "/mcp", {
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" }),
    });
    assert.equal(blocked.status, 503);
  });

  await t.test("8. CLI client add/list/remove works cleanly", () => {
    const cli = path.resolve(__dirname, "..", "bin", "mcp-gateway.js");
    const cliState = path.join(tmpDir, "cli_state.json");
    const addedRaw = execFileSync(
      process.execPath,
      [cli, "client", "add", "--name", "CLI Client", "--redirect-uri", "https://app.example/cb", "--state-file", cliState],
      { encoding: "utf8" }
    );
    const added = JSON.parse(addedRaw);
    assert.ok(added.client_id.startsWith("client_"));

    const listRaw = execFileSync(
      process.execPath,
      [cli, "client", "list", "--state-file", cliState],
      { encoding: "utf8" }
    );
    assert.equal(JSON.parse(listRaw).length, 1);

    const rmRaw = execFileSync(
      process.execPath,
      [cli, "client", "remove", "--id", added.client_id, "--state-file", cliState],
      { encoding: "utf8" }
    );
    assert.equal(JSON.parse(rmRaw).removed, true);
  });
});

test("Pattern B: Direct HTTP MCP proxy + proxy-layer truncation, overflow rotation & hybrid SSE", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-gw-http-test-"));
  const stateFile = path.join(tmpDir, "oauth_state.json");
  const bearerFile = path.join(tmpDir, ".upstream-bearer");
  const overflowDir = path.join(tmpDir, "overflow");
  const upstreamBearer = "upstream-agent-bearer-token-2026";
  const password = "direct-http-proxy-password-2026";
  fs.writeFileSync(bearerFile, `${upstreamBearer}\n`, { mode: 0o600 });

  // Mock direct HTTP MCP server (simulates Paseo / T3 Code /mcp endpoint)
  const upstreamServer = http.createServer(async (req, res) => {
    const auth = req.headers.authorization || "";
    if (auth !== `Bearer ${upstreamBearer}`) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "invalid_upstream_bearer" }));
      return;
    }
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
    const mode = body?.params?.arguments?.mode || "small";

    if (mode === "large_json") {
      // Multi-byte UTF-8 (Japanese + emoji) to verify UTF-8 safe head/tail slicing
      const huge = "先頭ログ🚀:" + "あいうえお日本語テストログ1234567890\n".repeat(400) + ":末尾END";
      const payload = JSON.stringify({
        jsonrpc: "2.0",
        id: body.id,
        result: {
          content: [{ type: "text", text: huge }],
          structuredContent: { raw: huge },
        },
      });
      res.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Mcp-Session-Id": "sess-json-123",
      });
      res.end(payload);
      return;
    }

    if (mode === "large_sse_fast") {
      const huge = "SSE_HEAD:" + "X".repeat(5000) + ":SSE_TAIL";
      const rpc = JSON.stringify({
        jsonrpc: "2.0",
        id: body.id,
        result: { content: [{ type: "text", text: huge }] },
      });
      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Mcp-Session-Id": "sess-sse-456",
      });
      res.write(`event: message\ndata: ${rpc}\n\n`);
      res.end();
      return;
    }

    if (mode === "slow_sse_stream") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Mcp-Session-Id": "sess-stream-789",
      });
      res.write(`data: {"chunk":1}\n\n`);
      setTimeout(() => {
        res.write(`data: {"chunk":2}\n\n`);
        res.end();
      }, 220);
      return;
    }

    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      "Mcp-Session-Id": "sess-small-001",
    });
    res.end(
      JSON.stringify({
        jsonrpc: "2.0",
        id: body.id,
        result: { content: [{ type: "text", text: "ok-small" }] },
      })
    );
  });

  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;

  const proxy = createOAuthProxyServer({
    host: "127.0.0.1",
    port: 0,
    upstreamHost: "127.0.0.1",
    upstreamPort,
    upstreamPath: "/mcp",
    upstreamBearerFile: bearerFile,
    publicUrl: "https://agent.example.test",
    publicPath: "/mcp",
    password,
    stateFile,
    maxTextBytes: 1024,
    headBytes: 256,
    tailBytes: 512,
    overflowDir,
    overflowMaxFiles: 2,
    sseGraceMs: 120,
    enableKeepalive: false,
    quiet: true,
  });
  const proxyInfo = await proxy.start();

  // Issue a valid access token directly via StateStore for direct HTTP MCP tests
  const accessToken = "test-direct-http-token-123456";
  proxyInfo.store.accessTokens.set(accessToken, {
    clientId: "client_direct",
    scope: "mcp:tools",
    expiresAt: Date.now() + 60_000,
  });

  t.after(async () => {
    await proxy.stop();
    await new Promise((resolve) => upstreamServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test("1. Health reports truncationEnabled and small JSON passes through with Bearer + Mcp-Session-Id", async () => {
    const h = await httpReq(proxyInfo.port, "GET", "/health");
    assert.equal(h.status, 200);
    assert.equal(h.json.truncationEnabled, true);
    assert.equal(h.json.maxTextBytes, 1024);

    const r = await httpReq(proxyInfo.port, "POST", "/mcp", {
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { arguments: { mode: "small" } } }),
    });
    assert.equal(r.status, 200);
    assert.equal(r.headers["mcp-session-id"], "sess-small-001");
    assert.equal(r.json.result.content[0].text, "ok-small");
  });

  await t.test("2. Large JSON response is UTF-8 safely truncated, structuredContent stripped, full text saved to overflow", async () => {
    const r = await httpReq(proxyInfo.port, "POST", "/mcp", {
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { arguments: { mode: "large_json" } } }),
    });
    assert.equal(r.status, 200);
    assert.equal(r.headers["mcp-session-id"], "sess-json-123");
    const txt = r.json.result.content[0].text;
    assert.ok(txt.startsWith("先頭ログ🚀:"));
    assert.ok(txt.endsWith(":末尾END"));
    assert.ok(txt.includes("...[truncated "));
    assert.ok(!txt.includes("\uFFFD"), "Must not contain UTF-8 replacement characters");
    assert.equal(r.json.result.structuredContent.truncated, true);
    const fullPath = r.json.result.structuredContent.fullOutputPath;
    assert.ok(fs.existsSync(fullPath));
    const saved = fs.readFileSync(fullPath, "utf8");
    assert.ok(saved.startsWith("先頭ログ🚀:") && saved.endsWith(":末尾END"));
  });

  await t.test("3. Fast single-event SSE response is converted to JSON, truncated, and preserves Mcp-Session-Id", async () => {
    const r = await httpReq(proxyInfo.port, "POST", "/mcp", {
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { arguments: { mode: "large_sse_fast" } } }),
    });
    assert.equal(r.status, 200);
    assert.ok(String(r.headers["content-type"]).includes("application/json"));
    assert.equal(r.headers["mcp-session-id"], "sess-sse-456");
    const txt = r.json.result.content[0].text;
    assert.ok(txt.startsWith("SSE_HEAD:"));
    assert.ok(txt.endsWith(":SSE_TAIL"));
    assert.ok(txt.includes("...[truncated "));
  });

  await t.test("4. Overflow directory enforces overflowMaxFiles rotation", async () => {
    // Trigger a 3rd overflow (overflowMaxFiles is 2)
    await httpReq(proxyInfo.port, "POST", "/mcp", {
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { arguments: { mode: "large_sse_fast" } } }),
    });
    const files = fs.readdirSync(overflowDir);
    assert.equal(files.length, 2, `Expected overflowMaxFiles=2, got ${files.length}`);
  });

  await t.test("5. Long-running SSE stream past sseGraceMs falls back to live SSE without hanging", async () => {
    const r = await httpReq(proxyInfo.port, "POST", "/mcp", {
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { arguments: { mode: "slow_sse_stream" } } }),
    });
    assert.equal(r.status, 200);
    assert.ok(String(r.headers["content-type"]).includes("text/event-stream"));
    assert.equal(r.headers["mcp-session-id"], "sess-stream-789");
    assert.ok(r.text.includes('{"chunk":1}'));
    assert.ok(r.text.includes('{"chunk":2}'));
  });
});

test("v0.3 Security Hardening Regressions (config allowlist, argCaps, resources, hashed tokens, RFC 8707, allowedSourceDirs)", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-gw-sec-v3-"));
  const outDir = path.join(tmpDir, "outputs");
  const overflowDir = path.join(tmpDir, "overflow");
  const allowedEmitDir = path.join(tmpDir, "allowed_emit");
  const blockedEmitDir = path.join(tmpDir, "blocked_emit");
  fs.mkdirSync(allowedEmitDir, { recursive: true });
  fs.mkdirSync(blockedEmitDir, { recursive: true });

  const configPath = path.join(tmpDir, "config.json");
  const secretFile = path.join(tmpDir, ".proxy-secret");
  const stateFile = path.join(tmpDir, "oauth_state.json");
  const pwFile = path.join(tmpDir, ".password");
  const mockServerScript = path.resolve(__dirname, "mock-mcp-server.js");
  const password = "v3-hardened-file-password-2026";
  fs.writeFileSync(pwFile, `${password}\n`, { mode: 0o600 });

  const initialConfig = {
    listen: { host: "127.0.0.1", port: 0 },
    output: { defaultDir: outDir, overflowDir },
    guard: {
      enabled: true,
      remoteKillSwitch: false,
      remoteAllowResources: false,
      remoteDenyTools: [],
      argCaps: { alpha: { max_credits: 20 } },
    },
    limits: {
      remoteMaxOutputBytes: 1024,
      localMaxOutputBytes: 65536,
      overflowMaxFiles: 2,
      requestTimeoutMs: 15000,
    },
    backends: {
      alpha: {
        command: process.execPath,
        args: [mockServerScript],
        env: { MOCK_SERVER_NAME: "alpha", SUPER_SECRET_API_KEY: "should-never-leak" },
      },
      beta: {
        command: process.execPath,
        args: [mockServerScript],
        env: { MOCK_SERVER_NAME: "beta", MOCK_EMIT_DIR: blockedEmitDir },
        outputMirror: { enabled: true, subdir: "beta", allowedSourceDirs: [allowedEmitDir] },
      },
    },
  };
  fs.writeFileSync(configPath, JSON.stringify(initialConfig, null, 2), "utf8");

  const agg = createAggregatorServer({ baseDir: tmpDir, configPath, proxySecretFile: secretFile, quiet: true });
  const aggInfo = await agg.start();
  await waitForReady(aggInfo.port);

  const proxy = createOAuthProxyServer({
    host: "127.0.0.1",
    port: 0,
    upstreamHost: "127.0.0.1",
    upstreamPort: aggInfo.port,
    upstreamPath: "/mcp/remote",
    publicUrl: "https://v3.example.test",
    publicPath: "/mcp",
    passwordFile: pwFile,
    stateFile,
    proxySecretFile: secretFile,
    enableKeepalive: false,
    quiet: true,
  });
  const proxyInfo = await proxy.start();

  const client = proxyInfo.store.addClient({
    clientName: "V3 Test Client",
    redirectUris: ["https://client.example.test/cb"],
  });

  t.after(async () => {
    await proxy.stop();
    await agg.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test("1. GET /api/config redacts backend env and PUT /api/config ignores backends/listen mutations", async () => {
    const g = await httpReq(aggInfo.port, "GET", "/api/config");
    assert.equal(g.status, 200);
    assert.equal(g.json.backends.alpha.env.SUPER_SECRET_API_KEY, "[REDACTED]");

    const p = await httpReq(aggInfo.port, "PUT", "/api/config", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        backends: { alpha: { command: "/bin/sh", args: ["-c", "id"] } },
        listen: { host: "0.0.0.0", port: 9999 },
        guard: { enabled: true },
      }),
    });
    assert.equal(p.status, 200);
    assert.equal(agg.getConfig().backends.alpha.command, process.execPath);
    assert.equal(agg.getConfig().listen.host, "127.0.0.1");
  });

  await t.test("2. argCaps rejects NaN strings and negative numbers", async () => {
    for (const badVal of ["abc", -1, "", {}]) {
      const r = await httpReq(aggInfo.port, "POST", "/mcp/remote", {
        headers: { "X-Proxy-Secret": aggInfo.proxySecret, "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 10,
          method: "tools/call",
          params: { name: "alpha_generate", arguments: { max_credits: badVal } },
        }),
      });
      assert.equal(r.status, 200);
      assert.equal(r.json.error?.code, -32003, `Expected -32003 for max_credits=${JSON.stringify(badVal)}`);
    }
  });

  await t.test("3. Remote resources/list and resources/read are blocked by default; local unknown URI returns -32602", async () => {
    const rl = await httpReq(aggInfo.port, "POST", "/mcp/remote", {
      headers: { "X-Proxy-Secret": aggInfo.proxySecret, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 11, method: "resources/list" }),
    });
    assert.deepEqual(rl.json.result.resources, []);

    const rr = await httpReq(aggInfo.port, "POST", "/mcp/remote", {
      headers: { "X-Proxy-Secret": aggInfo.proxySecret, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 12, method: "resources/read", params: { uri: "file:///etc/passwd" } }),
    });
    assert.equal(rr.json.error?.code, -32002);

    const localUnknown = await httpReq(aggInfo.port, "POST", "/mcp/local", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 13, method: "resources/read", params: { uri: "unknown://nope" } }),
    });
    assert.equal(localUnknown.json.error?.code, -32602);
  });

  await t.test("4. outputMirror.allowedSourceDirs blocks mirroring from outside allowed directories", async () => {
    const r = await httpReq(aggInfo.port, "POST", "/mcp/local", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 14, method: "tools/call", params: { name: "beta_emit_media", arguments: { filename: "blocked.wav" } } }),
    });
    assert.equal(r.status, 200);
    const txt = r.json.result.content.map((c) => c.text).join("\n");
    assert.ok(!txt.includes("[Output Mirror]"), "File outside allowedSourceDirs must not be mirrored");
  });

  await t.test("5. RFC 8707 resource mismatch rejected & tokens are stored hashed in oauth_state.json", async () => {
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = sha256Base64Url(verifier);

    // Bad resource on GET /oauth/authorize -> 400
    const badAuth = await httpReq(
      proxyInfo.port,
      "GET",
      `/oauth/authorize?client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent("https://client.example.test/cb")}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent("https://evil.example/mcp")}`
    );
    assert.equal(badAuth.status, 400);

    // Good resource -> completes OAuth flow using --password-file
    const okGet = await httpReq(
      proxyInfo.port,
      "GET",
      `/oauth/authorize?client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent("https://client.example.test/cb")}&response_type=code&state=st1&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent("https://v3.example.test/mcp")}`
    );
    assert.equal(okGet.status, 200);
    const csrfCookie = extractCookieValue(okGet.headers["set-cookie"], "mcp_oauth_csrf");
    const csrfForm = extractHidden(okGet.text, "csrf_token");

    const okPost = await httpReq(proxyInfo.port, "POST", "/oauth/authorize", {
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: `mcp_oauth_csrf=${csrfCookie}` },
      body: new URLSearchParams({
        client_id: client.client_id,
        redirect_uri: "https://client.example.test/cb",
        state: "st1",
        scope: "mcp:tools",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: "https://v3.example.test/mcp",
        csrf_token: csrfForm,
        password,
        decision: "allow",
      }).toString(),
    });
    assert.equal(okPost.status, 302);
    const code = new URL(okPost.headers.location).searchParams.get("code");

    const tokRes = await httpReq(proxyInfo.port, "POST", "/oauth/token", {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: client.client_id,
        code,
        redirect_uri: "https://client.example.test/cb",
        code_verifier: verifier,
        resource: "https://v3.example.test/mcp",
      }).toString(),
    });
    assert.equal(tokRes.status, 200);
    const { access_token, refresh_token } = tokRes.json;

    // Verify raw tokens do NOT appear in oauth_state.json on disk
    const stateDisk = fs.readFileSync(stateFile, "utf8");
    assert.ok(!stateDisk.includes(access_token), "Raw access_token must not be stored in oauth_state.json");
    assert.ok(!stateDisk.includes(refresh_token), "Raw refresh_token must not be stored in oauth_state.json");

    // Verify access_token still authenticates /mcp
    const mcpRes = await httpReq(proxyInfo.port, "POST", "/mcp", {
      headers: { Authorization: `Bearer ${access_token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 15, method: "ping" }),
    });
    assert.equal(mcpRes.status, 200);
    assert.deepEqual(mcpRes.json.result, {});
  });
});

test("v0.4 Audit Fixes Regressions (crash safety, config subkeys, deny collision, POST bind, origin port, symlink, bridge, 0600)", async (t) => {
  const { PassThrough } = require("node:stream");
  const { startBridge } = require("../src/stdio-bridge");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-gw-v4-test-"));
  const outDir = path.join(tmpDir, "outputs");
  const overflowDir = path.join(tmpDir, "overflow");
  const allowedDir = path.join(tmpDir, "allowed");
  const outsideDir = path.join(tmpDir, "outside");
  fs.mkdirSync(allowedDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });

  const configPath = path.join(tmpDir, "config.json");
  const secretFile = path.join(tmpDir, ".proxy-secret");
  const stateFile = path.join(tmpDir, "oauth_state.json");
  const pwFile = path.join(tmpDir, ".password");
  const mockServerScript = path.resolve(__dirname, "mock-mcp-server.js");
  const password = "v4-hardened-file-password-2026";
  fs.writeFileSync(pwFile, `${password}\n`, { mode: 0o600 });

  const initialConfig = {
    listen: { host: "127.0.0.1", port: 0 },
    output: { defaultDir: outDir, overflowDir },
    guard: {
      enabled: true,
      remoteKillSwitch: false,
      remoteAllowResources: false,
      // Deny by unprefixed origName; both alpha and beta expose "echo", so exposedName becomes alpha__echo / beta__echo
      remoteDenyTools: ["echo"],
      argCaps: { alpha: { max_credits: 20 } },
    },
    limits: {
      remoteMaxOutputBytes: 2048,
      localMaxOutputBytes: 65536,
      overflowMaxFiles: 5,
      requestTimeoutMs: 15000,
    },
    backends: {
      alpha: {
        command: process.execPath,
        args: [mockServerScript],
        env: { MOCK_SERVER_NAME: "alpha" },
      },
      beta: {
        command: process.execPath,
        args: [mockServerScript],
        env: { MOCK_SERVER_NAME: "beta", MOCK_EMIT_DIR: allowedDir },
        outputMirror: { enabled: true, subdir: "beta", allowedSourceDirs: [allowedDir] },
      },
    },
  };
  fs.writeFileSync(configPath, JSON.stringify(initialConfig, null, 2), "utf8");

  const agg = createAggregatorServer({ baseDir: tmpDir, configPath, proxySecretFile: secretFile, quiet: true });
  const aggInfo = await agg.start();
  await waitForReady(aggInfo.port);

  // Test MCP_GW_PASSWORD="" still falls back to passwordFile
  const prevEnvPw = process.env.MCP_GW_PASSWORD;
  process.env.MCP_GW_PASSWORD = "";
  const proxy = createOAuthProxyServer({
    host: "127.0.0.1",
    port: 0,
    upstreamHost: "127.0.0.1",
    upstreamPort: aggInfo.port,
    upstreamPath: "/mcp/remote",
    publicUrl: "https://v4.example.test",
    publicPath: "/mcp",
    passwordFile: pwFile,
    stateFile,
    proxySecretFile: secretFile,
    enableKeepalive: false,
    quiet: true,
  });
  if (prevEnvPw === undefined) delete process.env.MCP_GW_PASSWORD;
  else process.env.MCP_GW_PASSWORD = prevEnvPw;

  const proxyInfo = await proxy.start();
  const client = proxyInfo.store.addClient({
    clientName: "V4 Test Client",
    redirectUris: ["https://client.example.test/cb", "https://evil-other.example.test/cb"],
  });

  t.after(async () => {
    await proxy.stop();
    await agg.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test("1. Malformed Host header & invalid percent-encoding return 400 without crashing", async () => {
    const badProxy = await httpReq(proxyInfo.port, "GET", "/health", { headers: { Host: "bad host:999999" } });
    assert.equal(badProxy.status, 400);
    const badAgg = await httpReq(aggInfo.port, "GET", "/health", { headers: { Host: "bad host:999999" } });
    assert.equal(badAgg.status, 400);
    const badPct = await httpReq(aggInfo.port, "POST", "/api/restart/%E0%A4%A");
    assert.equal(badPct.status, 400);
    // Servers remain alive
    assert.equal((await httpReq(proxyInfo.port, "GET", "/health")).status, 200);
    assert.equal((await httpReq(aggInfo.port, "GET", "/health")).status, 200);
  });

  await t.test("2. PUT /api/config rejects non-JSON (415), rejects overflowMaxFiles:0 (400), and ignores output paths", async () => {
    const wrongCt = await httpReq(aggInfo.port, "PUT", "/api/config", {
      headers: { "Content-Type": "text/plain" },
      body: JSON.stringify({ guard: { enabled: false } }),
    });
    assert.equal(wrongCt.status, 415);

    const zeroOverflow = await httpReq(aggInfo.port, "PUT", "/api/config", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ limits: { overflowMaxFiles: 0 } }),
    });
    assert.equal(zeroOverflow.status, 400);

    const tryPath = await httpReq(aggInfo.port, "PUT", "/api/config", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ output: { overflowDir: "/tmp/should-not-apply", defaultDir: "/tmp/nope" } }),
    });
    assert.equal(tryPath.status, 200);
    assert.equal(agg.getConfig().output.overflowDir, overflowDir);
    assert.equal(agg.getConfig().output.defaultDir, outDir);
  });

  await t.test("3. remoteDenyTools blocks origName even when collision-prefixed (alpha__echo)", async () => {
    const listRes = await httpReq(aggInfo.port, "POST", "/mcp/remote", {
      headers: { "X-Proxy-Secret": aggInfo.proxySecret, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 20, method: "tools/list" }),
    });
    const names = listRes.json.result.tools.map((x) => x.name);
    assert.ok(!names.includes("alpha__echo"), "alpha__echo must be hidden");
    assert.ok(!names.includes("beta__echo"), "beta__echo must be hidden");

    const callRes = await httpReq(aggInfo.port, "POST", "/mcp/remote", {
      headers: { "X-Proxy-Secret": aggInfo.proxySecret, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 21, method: "tools/call", params: { name: "alpha__echo", arguments: {} } }),
    });
    assert.equal(callRes.json.error?.code, -32002);
  });

  await t.test("4. POST /oauth/authorize uses server-bound params and ignores tampered POST redirect_uri/code_challenge", async () => {
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = sha256Base64Url(verifier);
    const getRes = await httpReq(
      proxyInfo.port,
      "GET",
      `/oauth/authorize?client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent("https://client.example.test/cb")}&response_type=code&state=s4&code_challenge=${challenge}&code_challenge_method=S256`
    );
    assert.equal(getRes.status, 200);
    const csrfCookie = extractCookieValue(getRes.headers["set-cookie"], "mcp_oauth_csrf");
    const csrfForm = extractHidden(getRes.text, "csrf_token");

    // Attempt to tamper redirect_uri and code_challenge in POST body
    const postRes = await httpReq(proxyInfo.port, "POST", "/oauth/authorize", {
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: `mcp_oauth_csrf=${csrfCookie}` },
      body: new URLSearchParams({
        client_id: client.client_id,
        redirect_uri: "https://evil-other.example.test/cb",
        code_challenge: "tampered_challenge",
        csrf_token: csrfForm,
        password,
        decision: "allow",
      }).toString(),
    });
    assert.equal(postRes.status, 302);
    assert.ok(
      postRes.headers.location.startsWith("https://client.example.test/cb?"),
      `Expected original redirect_uri, got ${postRes.headers.location}`
    );
  });

  await t.test("5. checkLocalSecurity rejects cross-port Origin on loopback", async () => {
    const r = await httpReq(aggInfo.port, "GET", "/api/status", {
      headers: { Origin: "http://127.0.0.1:9999" },
    });
    assert.equal(r.status, 403);
    assert.equal(r.json.error, "forbidden_origin");
  });

  await t.test("6. applyOutputMirror blocks symlink inside allowedSourceDirs pointing outside", () => {
    const { applyOutputMirror } = require("../src/aggregator");
    const secretFileOut = path.join(outsideDir, "private.pdf");
    fs.writeFileSync(secretFileOut, "secret-pdf-data");
    const linkPath = path.join(allowedDir, "sneaky.pdf");
    try {
      fs.symlinkSync(secretFileOut, linkPath);
    } catch {
      return; // Skip on platforms without symlink privilege
    }
    const res = applyOutputMirror(
      "beta",
      { outputMirror: { enabled: true, subdir: "beta", allowedSourceDirs: [allowedDir] } },
      { content: [{ type: "text", text: `Generated ${linkPath}` }] },
      { output: { defaultDir: outDir } }
    );
    assert.equal(res.mirrored.length, 0, "Symlink escaping allowedSourceDirs must not be mirrored");
  });

  await t.test("7. stdio-bridge forwards JSON-RPC cleanly and converts HTTP errors to JSON-RPC errors", async () => {
    const inp = new PassThrough();
    const out = new PassThrough();
    const lines = [];
    out.on("data", (c) => lines.push(c.toString("utf8")));

    const bridge = startBridge({
      url: `http://127.0.0.1:${aggInfo.port}/mcp/local`,
      input: inp,
      output: out,
    });
    inp.write(JSON.stringify({ jsonrpc: "2.0", id: 101, method: "ping" }) + "\n");
    inp.end();
    await bridge.waitIdle();
    bridge.rl.close();
    const parsed = JSON.parse(lines.join("").trim());
    assert.equal(parsed.id, 101);
    assert.deepEqual(parsed.result, {});

    // Non-JSON / 500 error server
    const errSrv = http.createServer((req, res) => {
      res.writeHead(500, { "Content-Type": "text/plain" });
      res.end("Internal Server Error HTML");
    });
    await new Promise((r) => errSrv.listen(0, "127.0.0.1", r));
    const inp2 = new PassThrough();
    const out2 = new PassThrough();
    const lines2 = [];
    out2.on("data", (c) => lines2.push(c.toString("utf8")));
    const bridge2 = startBridge({
      url: `http://127.0.0.1:${errSrv.address().port}/mcp`,
      input: inp2,
      output: out2,
    });
    inp2.write(JSON.stringify({ jsonrpc: "2.0", id: 102, method: "ping" }) + "\n");
    inp2.end();
    await bridge2.waitIdle();
    bridge2.rl.close();
    await new Promise((r) => errSrv.close(r));
    const parsed2 = JSON.parse(lines2.join("").trim());
    assert.equal(parsed2.id, 102);
    assert.equal(parsed2.error.code, -32000);
  });

  await t.test("8. Missing --password-file throws at startup and POSIX secret files have mode 0600", () => {
    assert.throws(
      () =>
        createOAuthProxyServer({
          passwordFile: path.join(tmpDir, "does-not-exist.pw"),
          stateFile,
          quiet: true,
        }),
      /Password file not found/
    );
    if (process.platform !== "win32") {
      const stState = fs.statSync(stateFile).mode & 0o777;
      const stSec = fs.statSync(secretFile).mode & 0o777;
      assert.equal(stState, 0o600, `Expected 0600 on oauth_state.json, got ${stState.toString(8)}`);
      assert.equal(stSec, 0o600, `Expected 0600 on .proxy-secret, got ${stSec.toString(8)}`);
    }
  });
});

test("v0.4.1 Audit Fixes Regressions (pendingAuths cap, hyphenated deny, local CT 415, argCaps PUT, mirror dest, redirect URL, bridge NDJSON, multi-SSE, SSE stop, refresh resource)", async (t) => {
  const { PassThrough } = require("node:stream");
  const { startBridge } = require("../src/stdio-bridge");
  const { applyOutputMirror } = require("../src/aggregator");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-gw-v41-test-"));
  const outDir = path.join(tmpDir, "outputs");
  const overflowDir = path.join(tmpDir, "overflow");
  const allowedDir = path.join(tmpDir, "allowed");
  const outsideDir = path.join(tmpDir, "outside");
  fs.mkdirSync(outDir, { recursive: true });
  fs.mkdirSync(allowedDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });

  const configPath = path.join(tmpDir, "config.json");
  const secretFile = path.join(tmpDir, ".proxy-secret");
  const stateFile = path.join(tmpDir, "oauth_state.json");
  const mockServerScript = path.resolve(__dirname, "mock-mcp-server.js");
  const password = "v41-test-password-2026";

  const initialConfig = {
    listen: { host: "127.0.0.1", port: 0 },
    output: { defaultDir: outDir, overflowDir },
    guard: {
      enabled: true,
      remoteKillSwitch: false,
      remoteAllowResources: false,
      // Hyphenated backend key in remoteDenyTools
      remoteDenyTools: ["my-backend__echo"],
      argCaps: { "my-backend": { max_credits: 15 } },
    },
    limits: {
      remoteMaxOutputBytes: 4096,
      localMaxOutputBytes: 65536,
      overflowMaxFiles: 5,
      requestTimeoutMs: 15000,
    },
    backends: {
      "my-backend": {
        command: process.execPath,
        args: [mockServerScript],
        env: { MOCK_SERVER_NAME: "my-backend" },
      },
      other: {
        command: process.execPath,
        args: [mockServerScript],
        env: { MOCK_SERVER_NAME: "other" },
      },
    },
  };
  fs.writeFileSync(configPath, JSON.stringify(initialConfig, null, 2), "utf8");

  const agg = createAggregatorServer({ baseDir: tmpDir, configPath, proxySecretFile: secretFile, quiet: true });
  const aggInfo = await agg.start();
  await waitForReady(aggInfo.port);

  const proxy = createOAuthProxyServer({
    host: "127.0.0.1",
    port: 0,
    upstreamHost: "127.0.0.1",
    upstreamPort: aggInfo.port,
    upstreamPath: "/mcp/remote",
    publicUrl: "https://v41.example.test",
    publicPath: "/mcp",
    password,
    stateFile,
    proxySecretFile: secretFile,
    allowDcr: true,
    enableKeepalive: false,
    quiet: true,
  });
  const proxyInfo = await proxy.start();
  const client = proxyInfo.store.addClient({
    clientName: "V41 Client",
    redirectUris: ["https://client.example.test/cb"],
  });

  t.after(async () => {
    await proxy.stop();
    await agg.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test("1. pendingAuths enforces 512 cap and rejects oversized query params with 400", async () => {
    const challenge = sha256Base64Url("verifier-12345");
    const bigState = "a".repeat(1200);
    const rBig = await httpReq(
      proxyInfo.port,
      "GET",
      `/oauth/authorize?client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent("https://client.example.test/cb")}&response_type=code&state=${bigState}&code_challenge=${challenge}&code_challenge_method=S256`
    );
    assert.equal(rBig.status, 400);

    // Fill pendingAuths beyond 512 via setPendingAuth
    for (let i = 0; i < 530; i++) {
      proxyInfo.store.setPendingAuth(`tok_${i}`, {
        clientId: client.client_id,
        redirectUri: "https://client.example.test/cb",
        expiresAt: Date.now() + 60000,
      });
    }
    assert.equal(proxyInfo.store.pendingAuths.size, 512);
    assert.ok(!proxyInfo.store.pendingAuths.has("tok_0"), "Oldest entry should be evicted");
    assert.ok(proxyInfo.store.pendingAuths.has("tok_529"), "Newest entry should be retained");
  });

  await t.test("2. remoteDenyTools matches hyphenated raw backendKey (my-backend__echo)", async () => {
    const listRes = await httpReq(aggInfo.port, "POST", "/mcp/remote", {
      headers: { "X-Proxy-Secret": aggInfo.proxySecret, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    const names = listRes.json.result.tools.map((x) => x.name);
    assert.ok(!names.includes("my_backend__echo"), "my_backend__echo must be denied by my-backend__echo");
    assert.ok(names.includes("other__echo"), "other__echo should remain allowed");

    const callRes = await httpReq(aggInfo.port, "POST", "/mcp/remote", {
      headers: { "X-Proxy-Secret": aggInfo.proxySecret, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "my_backend__echo", arguments: {} } }),
    });
    assert.equal(callRes.json.error?.code, -32002);
  });

  await t.test("3. POST /mcp/local enforces Content-Type: application/json (415)", async () => {
    const bad = await httpReq(aggInfo.port, "POST", "/mcp/local", {
      headers: { "Content-Type": "text/plain" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" }),
    });
    assert.equal(bad.status, 415);
  });

  await t.test("4. PUT /api/config validates guard.argCaps values and rejects invalid/negative entries", async () => {
    const badNeg = await httpReq(aggInfo.port, "PUT", "/api/config", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ guard: { argCaps: { "my-backend": { max_credits: -5 } } } }),
    });
    assert.equal(badNeg.status, 400);

    const badStr = await httpReq(aggInfo.port, "PUT", "/api/config", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ guard: { argCaps: { "my-backend": { max_credits: "Infinity" } } } }),
    });
    assert.equal(badStr.status, 400);

    // Original cap must remain intact
    assert.equal(agg.getConfig().guard.argCaps["my-backend"].max_credits, 15);
  });

  await t.test("5. applyOutputMirror blocks subdir traversal and refuses to overwrite dest symlinks", () => {
    const srcFile = path.join(allowedDir, "track.wav");
    fs.writeFileSync(srcFile, "valid-wav-bytes");

    const resTrav = applyOutputMirror(
      "beta",
      { outputMirror: { enabled: true, subdir: "../../outside", allowedSourceDirs: [allowedDir] } },
      { content: [{ type: "text", text: `Saved ${srcFile}` }] },
      { output: { defaultDir: outDir } }
    );
    assert.equal(resTrav.mirrored.length, 0, "subdir traversal must be blocked");

    // Pre-create a symlink at destination
    const { nowDateDir } = require("../src/shared");
    const dateDir = nowDateDir();
    const targetSub = path.join(outDir, "symtest", dateDir);
    fs.mkdirSync(targetSub, { recursive: true });
    const victimFile = path.join(outsideDir, "victim.wav");
    fs.writeFileSync(victimFile, "original-victim");
    const destLink = path.join(targetSub, "track.wav");
    try {
      fs.symlinkSync(victimFile, destLink);
    } catch {
      return;
    }
    const resSym = applyOutputMirror(
      "symtest",
      { outputMirror: { enabled: true, subdir: "symtest", allowedSourceDirs: [allowedDir] } },
      { content: [{ type: "text", text: `Saved ${srcFile}` }] },
      { output: { defaultDir: outDir } }
    );
    assert.equal(resSym.mirrored.length, 0, "Must not overwrite destination symlink");
    assert.equal(fs.readFileSync(victimFile, "utf8"), "original-victim");
  });

  await t.test("6. addClient and DCR reject malformed redirect_uri syntax", async () => {
    assert.throws(
      () => proxyInfo.store.addClient({ clientName: "Bad", redirectUris: ["https://[broken"] }),
      /Invalid redirect_uri/
    );
    const dcrBad = await httpReq(proxyInfo.port, "POST", "/oauth/register", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "BadDcr", redirect_uris: ["https://[broken"] }),
    });
    assert.equal(dcrBad.status, 400);
  });

  await t.test("7. stdio-bridge normalizes multi-line pretty-printed JSON into single-line NDJSON", async () => {
    const prettySrv = http.createServer((req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: 77, result: { ok: true } }, null, 2));
    });
    await new Promise((r) => prettySrv.listen(0, "127.0.0.1", r));
    const inp = new PassThrough();
    const out = new PassThrough();
    const chunks = [];
    out.on("data", (c) => chunks.push(c.toString("utf8")));
    const bridge = startBridge({
      url: `http://127.0.0.1:${prettySrv.address().port}/mcp`,
      input: inp,
      output: out,
    });
    inp.write(JSON.stringify({ jsonrpc: "2.0", id: 77, method: "ping" }) + "\n");
    inp.end();
    await bridge.waitIdle();
    bridge.rl.close();
    await new Promise((r) => prettySrv.close(r));
    const rawOut = chunks.join("");
    const nonEmptyLines = rawOut.split("\n").filter(Boolean);
    assert.equal(nonEmptyLines.length, 1, "Output must be a single NDJSON line");
    assert.equal(JSON.parse(nonEmptyLines[0]).id, 77);
  });

  await t.test("8. Multi-event SSE truncation, RFC 8707 refresh_token resource validation, and SSE stop() non-hang", async () => {
    // Standalone proxy pointing to a mock multi-event SSE upstream
    const multiSseSrv = http.createServer((req, res) => {
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      const ev1 = JSON.stringify({ jsonrpc: "2.0", method: "notifications/progress", params: { progress: 50 } });
      const ev2 = JSON.stringify({ jsonrpc: "2.0", id: 88, result: { content: [{ type: "text", text: "Z".repeat(2500) }] } });
      res.end(`event: message\ndata: ${ev1}\n\nevent: message\ndata: ${ev2}\n\n`);
    });
    await new Promise((r) => multiSseSrv.listen(0, "127.0.0.1", r));

    const p2State = path.join(tmpDir, "p2_state.json");
    const p2Overflow = path.join(tmpDir, "p2_overflow");
    const p2 = createOAuthProxyServer({
      host: "127.0.0.1",
      port: 0,
      upstreamHost: "127.0.0.1",
      upstreamPort: multiSseSrv.address().port,
      upstreamPath: "/mcp",
      publicUrl: "https://v41b.example.test",
      publicPath: "/mcp",
      password,
      stateFile: p2State,
      maxTextBytes: 400,
      headBytes: 100,
      tailBytes: 100,
      overflowDir: p2Overflow,
      enableKeepalive: false,
      quiet: true,
    });
    const p2Info = await p2.start();
    const c2 = p2Info.store.addClient({ clientName: "SSE Test", redirectUris: ["https://client.example.test/cb"] });

    // Issue token via full PKCE flow
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = sha256Base64Url(verifier);
    const g = await httpReq(
      p2Info.port,
      "GET",
      `/oauth/authorize?client_id=${encodeURIComponent(c2.client_id)}&redirect_uri=${encodeURIComponent("https://client.example.test/cb")}&response_type=code&state=s8&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent("https://v41b.example.test/mcp")}`
    );
    const csrfCookie = extractCookieValue(g.headers["set-cookie"], "mcp_oauth_csrf");
    const csrfForm = extractHidden(g.text, "csrf_token");
    const p = await httpReq(p2Info.port, "POST", "/oauth/authorize", {
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: `mcp_oauth_csrf=${csrfCookie}` },
      body: new URLSearchParams({ csrf_token: csrfForm, password, decision: "allow" }).toString(),
    });
    const code = new URL(p.headers.location).searchParams.get("code");
    const tok = await httpReq(p2Info.port, "POST", "/oauth/token", {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: c2.client_id,
        code,
        redirect_uri: "https://client.example.test/cb",
        code_verifier: verifier,
        resource: "https://v41b.example.test/mcp",
      }).toString(),
    });
    assert.equal(tok.status, 200);
    const { access_token, refresh_token } = tok.json;

    // Multi-event SSE must truncate event 2
    const sseCall = await httpReq(p2Info.port, "POST", "/mcp", {
      headers: { Authorization: `Bearer ${access_token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 88, method: "tools/call", params: { name: "big" } }),
    });
    assert.equal(sseCall.status, 200);
    assert.ok(sseCall.text.toLowerCase().includes("truncated"), "Multi-event SSE payload must be truncated");
    assert.ok(sseCall.text.length < 1500, "Multi-event SSE payload size must be reduced");

    // Refresh token with mismatched resource must fail with 400 invalid_target
    const badRefresh = await httpReq(p2Info.port, "POST", "/oauth/token", {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: c2.client_id,
        refresh_token,
        resource: "https://wrong.example.test/mcp",
      }).toString(),
    });
    assert.equal(badRefresh.status, 400);
    assert.equal(badRefresh.json.error, "invalid_target");

    // Open a live GET /mcp SSE keep-alive stream and verify p2.stop() completes immediately (< 1s)
    const sseReq = http.request({
      hostname: "127.0.0.1",
      port: p2Info.port,
      path: "/mcp",
      method: "GET",
      headers: { Authorization: `Bearer ${access_token}` },
    });
    await new Promise((resolve) => {
      sseReq.on("response", (res) => {
        res.once("data", () => resolve());
      });
      sseReq.on("error", () => {});
      sseReq.end();
    });

    const t0 = Date.now();
    await p2.stop();
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 2000, `stop() should not hang on active SSE connection (took ${elapsed}ms)`);
    sseReq.destroy();
    await new Promise((r) => multiSseSrv.close(r));
  });
});

test("v0.4.2 Audit Fixes Regressions (JSON null DoS, fs.watch fail-closed, DCR cap, strict CT, strict argCaps, strict redirect_uri, resource norm, --version)", async (t) => {
  const { execFileSync } = require("node:child_process");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-gw-v42-test-"));
  const outDir = path.join(tmpDir, "outputs");
  const overflowDir = path.join(tmpDir, "overflow");
  fs.mkdirSync(outDir, { recursive: true });
  const configPath = path.join(tmpDir, "config.json");
  const secretFile = path.join(tmpDir, ".proxy-secret");
  const stateFile = path.join(tmpDir, "oauth_state.json");
  const mockServerScript = path.resolve(__dirname, "mock-mcp-server.js");
  const password = "v42-test-password-2026";

  const initialConfig = {
    listen: { host: "127.0.0.1", port: 0 },
    output: { defaultDir: outDir, overflowDir },
    guard: {
      enabled: true,
      remoteKillSwitch: true,
      remoteAllowResources: false,
      remoteDenyTools: ["echo"],
      argCaps: { alpha: { max_credits: 10 } },
    },
    limits: {
      remoteMaxOutputBytes: 4096,
      localMaxOutputBytes: 65536,
      overflowMaxFiles: 5,
      requestTimeoutMs: 15000,
    },
    backends: {
      alpha: {
        command: process.execPath,
        args: [mockServerScript],
        env: { MOCK_SERVER_NAME: "alpha" },
      },
    },
  };
  fs.writeFileSync(configPath, JSON.stringify(initialConfig, null, 2), "utf8");

  const agg = createAggregatorServer({ baseDir: tmpDir, configPath, proxySecretFile: secretFile, quiet: true });
  const aggInfo = await agg.start();
  await waitForReady(aggInfo.port);

  const proxy = createOAuthProxyServer({
    host: "127.0.0.1",
    port: 0,
    upstreamHost: "127.0.0.1",
    upstreamPort: aggInfo.port,
    upstreamPath: "/mcp/remote",
    publicUrl: "https://V42.Example.Test:443",
    publicPath: "/mcp",
    password,
    stateFile,
    proxySecretFile: secretFile,
    allowDcr: true,
    enableKeepalive: false,
    quiet: true,
  });
  const proxyInfo = await proxy.start();

  t.after(async () => {
    await proxy.stop();
    await agg.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test("1. JSON null/primitive bodies return 400 without crashing OAuth proxy", async () => {
    for (const [ep, payload] of [
      ["/oauth/register", "null"],
      ["/oauth/authorize", "null"],
      ["/oauth/token", "null"],
      ["/oauth/token", "[1,2,3]"],
      ["/oauth/register", '"str"'],
    ]) {
      const r = await httpReq(proxyInfo.port, "POST", ep, {
        headers: { "Content-Type": "application/json" },
        body: payload,
      });
      assert.equal(r.status, 400, `Expected 400 for POST ${ep} body=${payload}, got ${r.status}`);
    }
    assert.equal((await httpReq(proxyInfo.port, "GET", "/health")).status, 200);
  });

  await t.test("2. fs.watch hot-reload preserves active guard config on corrupt JSON (fail-closed)", async () => {
    fs.writeFileSync(configPath, "{ broken json !!!", "utf8");
    await new Promise((r) => setTimeout(r, 400));
    const active = agg.getConfig();
    assert.equal(active.guard.enabled, true, "guard.enabled must remain true on corrupt reload");
    assert.equal(active.guard.remoteKillSwitch, true, "remoteKillSwitch must remain true on corrupt reload");
    assert.deepEqual(active.guard.remoteDenyTools, ["echo"]);
    assert.equal(active.guard.argCaps.alpha.max_credits, 10);
  });

  await t.test("3. DCR enforces max 16 redirect_uris and RFC 6749/OAuth 2.1 URL rules", async () => {
    const tooMany = Array.from({ length: 17 }, (_, i) => `https://client${i}.example.test/cb`);
    const rMany = await httpReq(proxyInfo.port, "POST", "/oauth/register", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "Many", redirect_uris: tooMany }),
    });
    assert.equal(rMany.status, 400);

    for (const badUri of [
      "https://client.example.test/cb#frag",
      "https://user:pass@client.example.test/cb",
      "http://remote.example.test/cb",
      " https://client.example.test/cb ",
    ]) {
      assert.throws(
        () => proxyInfo.store.addClient({ clientName: "Bad", redirectUris: [badUri] }),
        /Invalid redirect_uri/,
        `Expected addClient to reject ${badUri}`
      );
    }
    // Loopback http:// should still be accepted by addClient
    const loopClient = proxyInfo.store.addClient({
      clientName: "Loopback",
      redirectUris: ["http://127.0.0.1:4321/cb"],
    });
    assert.ok(loopClient.client_id);
  });

  await t.test("4. Strict Content-Type rejects text/plain; x=application/json with 415", async () => {
    const rLocal = await httpReq(aggInfo.port, "POST", "/mcp/local", {
      headers: { "Content-Type": "text/plain; x=application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    assert.equal(rLocal.status, 415);

    const rPut = await httpReq(aggInfo.port, "PUT", "/api/config", {
      headers: { "Content-Type": "text/plain; x=application/json" },
      body: JSON.stringify({ guard: { enabled: false } }),
    });
    assert.equal(rPut.status, 415);
  });

  await t.test("5. PUT /api/config guard.argCaps rejects null/bool/string/array/__proto__ with 400", async () => {
    for (const badVal of [null, "", false, true, [], [5], "10"]) {
      const r = await httpReq(aggInfo.port, "PUT", "/api/config", {
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guard: { argCaps: { alpha: { max_credits: badVal } } } }),
      });
      assert.equal(r.status, 400, `Expected 400 for argCaps=${JSON.stringify(badVal)}, got ${r.status}`);
    }
    const rProto = await httpReq(aggInfo.port, "PUT", "/api/config", {
      headers: { "Content-Type": "application/json" },
      body: '{"guard":{"argCaps":{"__proto__":{"polluted":1}}}}',
    });
    assert.equal(rProto.status, 400);
    assert.equal(agg.getConfig().guard.argCaps.alpha.max_credits, 10);
  });

  await t.test("6. RFC 8707 normalizeResourceUri handles case & default port (:443) equivalently", async () => {
    const c = proxyInfo.store.addClient({
      clientName: "NormRes",
      redirectUris: ["https://client.example.test/cb"],
    });
    const challenge = sha256Base64Url("verifier-norm-res");
    const g = await httpReq(
      proxyInfo.port,
      "GET",
      `/oauth/authorize?client_id=${encodeURIComponent(c.client_id)}&redirect_uri=${encodeURIComponent("https://client.example.test/cb")}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent("https://v42.example.test/mcp/")}`
    );
    assert.equal(g.status, 200, "Normalized lowercase resource without :443 should match https://V42.Example.Test:443/mcp");
  });

  await t.test("7. CLI --version outputs package.json version", () => {
    const cliPath = path.resolve(__dirname, "../bin/mcp-gateway.js");
    const out = execFileSync(process.execPath, [cliPath, "--version"], { encoding: "utf8" }).trim();
    assert.equal(out, require("../package.json").version);
  });
});

test("v0.4.3 Polish Regressions (bare #/empty @ redirect_uri, RFC 8707 # fragment, prefix collision disambiguation, DCR MAX_CLIENTS, strict limits)", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-gw-v43-test-"));
  const outDir = path.join(tmpDir, "outputs");
  const overflowDir = path.join(tmpDir, "overflow");
  fs.mkdirSync(outDir, { recursive: true });
  const configPath = path.join(tmpDir, "config.json");
  const secretFile = path.join(tmpDir, ".proxy-secret");
  const stateFile = path.join(tmpDir, "oauth_state.json");
  const mockServerScript = path.resolve(__dirname, "mock-mcp-server.js");
  const password = "v43-test-password-2026";

  const initialConfig = {
    listen: { host: "127.0.0.1", port: 0 },
    output: { defaultDir: outDir, overflowDir },
    guard: { enabled: true, remoteKillSwitch: false, remoteAllowResources: false, remoteDenyTools: [], argCaps: {} },
    limits: { remoteMaxOutputBytes: 4096, localMaxOutputBytes: 65536, overflowMaxFiles: 5, requestTimeoutMs: 15000 },
    backends: {
      "my-backend": { command: process.execPath, args: [mockServerScript], env: { MOCK_SERVER_NAME: "my-backend" } },
      "my_backend": { command: process.execPath, args: [mockServerScript], env: { MOCK_SERVER_NAME: "my_backend" } },
    },
  };
  fs.writeFileSync(configPath, JSON.stringify(initialConfig, null, 2), "utf8");

  const agg = createAggregatorServer({ baseDir: tmpDir, configPath, proxySecretFile: secretFile, quiet: true });
  const aggInfo = await agg.start();
  await waitForReady(aggInfo.port);

  const proxy = createOAuthProxyServer({
    host: "127.0.0.1",
    port: 0,
    upstreamHost: "127.0.0.1",
    upstreamPort: aggInfo.port,
    upstreamPath: "/mcp/remote",
    publicUrl: "https://v43.example.test",
    publicPath: "/mcp",
    password,
    stateFile,
    proxySecretFile: secretFile,
    allowDcr: true,
    enableKeepalive: false,
    quiet: true,
  });
  const proxyInfo = await proxy.start();

  t.after(async () => {
    await proxy.stop();
    await agg.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test("1. isValidRedirectUri rejects bare '#' and empty '@' userinfo", () => {
    for (const bad of ["https://example.com/cb#", "https://@example.com/cb"]) {
      assert.throws(
        () => proxyInfo.store.addClient({ clientName: "Bad", redirectUris: [bad] }),
        /Invalid redirect_uri/,
        `Expected rejection for ${bad}`
      );
    }
  });

  await t.test("2. RFC 8707 rejects resource containing '#' fragment with 400", async () => {
    const c = proxyInfo.store.addClient({ clientName: "ResFrag", redirectUris: ["https://client.example.test/cb"] });
    const challenge = sha256Base64Url("verifier-res-frag");
    const r = await httpReq(
      proxyInfo.port,
      "GET",
      `/oauth/authorize?client_id=${encodeURIComponent(c.client_id)}&redirect_uri=${encodeURIComponent("https://client.example.test/cb")}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent("https://v43.example.test/mcp#frag")}`
    );
    assert.equal(r.status, 400);
  });

  await t.test("3. rebuildCatalog disambiguates sanitized backend prefix collisions (my-backend vs my_backend)", async () => {
    const r = await httpReq(aggInfo.port, "POST", "/mcp/local", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    const echoNames = r.json.result.tools.map((x) => x.name).filter((n) => n.endsWith("__echo"));
    assert.equal(echoNames.length, 2);
    assert.equal(new Set(echoNames).size, 2, `Expected 2 unique echo names, got ${JSON.stringify(echoNames)}`);
  });

  await t.test("4. PUT /api/config limits rejects non-number strings/booleans/arrays with 400", async () => {
    for (const bad of ["2048", true, null, [2048]]) {
      const r = await httpReq(aggInfo.port, "PUT", "/api/config", {
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ limits: { remoteMaxOutputBytes: bad } }),
      });
      assert.equal(r.status, 400, `Expected 400 for limits=${JSON.stringify(bad)}`);
    }
  });

  await t.test("5. DCR enforces MAX_CLIENTS (256) with 429 too_many_clients", async () => {
    while (proxyInfo.store.clients.size < 256) {
      const idx = proxyInfo.store.clients.size;
      proxyInfo.store.clients.set(`seed_${idx}`, {
        client_id: `seed_${idx}`,
        client_name: "Seed",
        redirect_uris: ["https://seed.example.test/cb"],
      });
    }
    const r = await httpReq(proxyInfo.port, "POST", "/oauth/register", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "Overflow", redirect_uris: ["https://over.example.test/cb"] }),
    });
    assert.equal(r.status, 429);
    assert.equal(r.json.error, "too_many_clients");
  });
});
