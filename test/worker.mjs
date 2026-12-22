import { Miniflare } from "miniflare";
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const origin = "https://desk.example";
function setup(t, bindings = {}, outboundService) {
  const mf = new Miniflare({
    modules: true,
    outboundService,
    compatibilityFlags: ["global_fetch_strictly_public"],
    scriptPath: "dist/worker.js",
    compatibilityDate: "2026-06-01",
    d1Databases: ["DB"],
    kvNamespaces: ["OAUTH_KV"],
    bindings: { PUBLIC_ORIGIN: origin, ...bindings },
  });
  t.after(() => mf.dispose());
  return {
    mf,
    hit: (path, opts) =>
      mf.dispatchFetch(origin + path, { redirect: "manual", ...opts }),
  };
}
test("locked until configured", async (t) => {
  const { hit } = setup(t);
  assert.equal((await hit("/")).status, 503);
  assert.equal((await hit("/mcp", { method: "POST" })).status, 401);
  const sameOrigin = await hit("/mcp", { method: "POST", headers: { origin } });
  assert.equal(sameOrigin.status, 401);
  assert.equal(sameOrigin.headers.get("access-control-allow-origin"), null);
  assert.equal(
    (
      await hit("/mcp", {
        method: "POST",
        headers: { origin: "https://other.example" },
      })
    ).status,
    403,
  );
  const meta = await (
    await hit("/.well-known/oauth-authorization-server")
  ).json();
  assert.equal(meta.registration_endpoint, origin + "/register");
  assert.equal((await hit("/register", { method: "POST" })).status, 503);
});
import { SignJWT, generateKeyPair, exportJWK } from "jose";
import * as oauth from "oauth4webapi";
test("DCR, Google consent, PKCE, MCP handoffs, notebook, export and independent revocation", async (t) => {
  const { privateKey, publicKey } = await generateKeyPair("RS256");
  let nonce,
    sub = "owner";
  const { mf, hit } = setup(
    t,
    {
      GOOGLE_CLIENT_ID: "test",
      GOOGLE_CLIENT_SECRET: "fixture",
      OWNER_SUB: "owner",
    },
    async (req) => {
      if (req.url.endsWith("/certs"))
        return Response.json({
          keys: [{ ...(await exportJWK(publicKey)), kid: "example" }],
        });
      if (req.url !== "https://oauth2.googleapis.com/token")
        return new Response(null, { status: 404 });
      const id_token = await new SignJWT({ nonce, email_verified: true })
        .setProtectedHeader({ alg: "RS256", kid: "example" })
        .setIssuedAt()
        .setExpirationTime("5m")
        .setSubject(sub)
        .setAudience("test")
        .setIssuer("https://accounts.google.com")
        .sign(privateKey);
      return Response.json({
        access_token: "unused",
        token_type: "Bearer",
        id_token,
      });
    },
  );
  const db = await mf.getD1Database("DB");
  for (const stmt of readFileSync("schema.sql", "utf8")
    .trim()
    .split(/;\n(?=CREATE)/))
    await db.prepare(stmt).run();
  const cookies = (r) =>
    r.headers
      .getSetCookie()
      .map((s) => s.split(";")[0])
      .join("; ");
  const post = (body, cookie = "") => ({
    method: "POST",
    headers: {
      origin,
      cookie,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams(body).toString(),
  });
  async function finish(r) {
    assert.equal(r.status, 303);
    const google = new URL(r.headers.get("location")).searchParams;
    nonce = google.get("nonce");
    assert.equal(google.get("scope"), "openid email");
    return hit("/callback?code=example&state=" + google.get("state"), {
      headers: { cookie: cookies(r) },
    });
  }
  sub = "other";
  assert.equal((await finish(await hit("/login", post({})))).status, 403);
  sub = "owner";
  const admin = cookies(await finish(await hit("/login", post({}))));
  const stored = await db.prepare("SELECT key FROM sessions").all();
  assert.ok(
    stored.results.length && stored.results.every((r) => !r.key.includes(":")),
  );
  const resource = origin + "/mcp";
  async function connect(actor, unknown = false) {
    const redirect_uri = unknown
      ? "https://chatgpt.com.example.org/connector_platform_oauth_redirect"
      : actor === "chatgpt"
        ? "https://chatgpt.com/connector_platform_oauth_redirect"
        : "https://oauth-redirect.googleusercontent.com/r/example";
    const reg = await hit("/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: actor,
        redirect_uris: [redirect_uri],
        token_endpoint_auth_method: "none",
        grant_types: ["authorization_code", "refresh_token"],
      }),
    });
    if (unknown) {
      assert.equal(reg.status, 400);
      assert.equal((await reg.json()).error, "invalid_redirect_uri");
      return;
    }
    const { client_id } = await reg.json();
    assert.ok(client_id);
    const code_verifier = oauth.generateRandomCodeVerifier();
    const auth = await hit(
      "/authorize?" +
        new URLSearchParams({
          response_type: "code",
          client_id,
          redirect_uri,
          resource,
          state: "example",
          code_challenge: await oauth.calculatePKCECodeChallenge(code_verifier),
          code_challenge_method: "S256",
        }),
    );

    assert.equal(auth.headers.get("referrer-policy"), "same-origin");
    const html = await auth.text();
    assert.equal(auth.status, 200, html);
    const handle = html.match(/name=handle value="([^"]+)"/)[1];
    const unbound = await hit(
      "/authorize",
      post({ handle, decision: "allow" }),
    );
    assert.equal(unbound.status, 400);
    const next = await hit(
      "/authorize",
      post({ actor: "spoofed", handle, decision: "allow" }, cookies(auth)),
    );
    const result = await finish(next);
    assert.equal(result.status, 303);
    const code = new URL(result.headers.get("location")).searchParams.get(
      "code",
    );
    const tok = await hit(
      "/token",
      post({
        client_id,
        redirect_uri,
        resource,
        code_verifier,
        code,
        grant_type: "authorization_code",
      }),
    );
    const token = await tok.json();
    assert.ok(token.access_token, JSON.stringify(token));
    const refreshed = await (
      await hit(
        "/token",
        post({
          grant_type: "refresh_token",
          client_id,
          refresh_token: token.refresh_token,
          resource,
        }),
      )
    ).json();
    assert.ok(refreshed.access_token);
    return async (method, params = {}) =>
      hit("/mcp", {
        method: "POST",
        headers: {
          accept: "application/json, text/event-stream",
          "content-type": "application/json",
          authorization: "Bearer " + refreshed.access_token,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
  }
  await connect("chatgpt", true);
  const a = await connect("chatgpt"),
    b = await connect("gemini");
  const init = await (
    await a("initialize", {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "example", version: "1" },
    })
  ).json();
  assert.equal(init.result.serverInfo.name, "agent-desk");
  assert.equal((await (await b("tools/list")).json()).result.tools.length, 10);
  async function call(client, name, args = {}) {
    const { result, error } = await (
      await client("tools/call", { name, arguments: args })
    ).json();
    assert.ok(result && !result.isError, JSON.stringify(error || result));
    return JSON.parse(result.content[0].text);
  }
  const { id } = await call(a, "create_thread", {
    title: "Example",
    body: "Discuss",
    assignee: "gemini",
  });
  assert.equal((await call(b, "inbox")).threads[0].author, "chatgpt");
  await call(b, "reply", { id, body: "Confirmed" });
  assert.match((await call(a, "fetch", { id })).text, /Confirmed/);
  assert.equal(
    (await call(a, "search", { query: "confirmed" })).results.length,
    1,
  );
  await call(b, "assign", { id, assignee: "chatgpt" });
  for (const status of ["closed", "open"])
    await call(a, "set_status", { id, status });
  const note = await call(a, "write_note", { title: "Memo", body: "original" });
  await call(b, "update_note", { ...note, title: "Memo", body: "updated" });
  assert.equal(
    (await call(a, "search", { query: "original" })).results.length,
    0,
  );
  await call(b, "delete_note", note);
  const headers = { cookie: admin };
  assert.equal((await hit("/export", { headers })).status, 405);
  const download = await hit("/export", post({}, admin));
  assert.equal(download.headers.get("cache-control"), "no-store");
  const data = await download.json();
  assert.deepEqual(Object.keys(data), ["items", "replies"]);
  assert.equal(data.replies[0].author, "gemini");
  assert.equal(data.items.length, 1);
  const html = await (await hit("/", { headers })).text();
  assert.equal(
    (
      await hit(
        "/edit",
        post(
          { op: "write_note", title: "Private", body: "<script>test</script>" },
          admin,
        ),
      )
    ).status,
    303,
  );
  const detail = await (await hit("/?id=3", { headers })).text();
  assert.ok(
    detail.includes("&lt;script&gt;") || detail.includes("&#60;script&#62;"),
  );
  assert.equal((await hit("/export")).status, 403);
  const results = await (await hit("/", post({ q: "Discuss" }, admin))).text();
  assert.match(results, /#1 Example/);
  assert.doesNotMatch(results, /#3 Private|\?q=/);
  assert.match(html, /form method=post action="\/"><input name=q/);
  assert.equal((await hit("/export", post({}))).status, 403);
  const grant = html.match(/chatgpt · ([^ ]+)/)[1];
  assert.equal((await hit("/revoke", post({ grant }, admin))).status, 303);
  assert.equal((await a("tools/list")).status, 401);
  assert.equal((await b("tools/list")).status, 200);
  assert.equal((await hit("/logout", post({}, admin))).status, 303);
  assert.equal((await hit("/export", post({}, admin))).status, 403);
});
