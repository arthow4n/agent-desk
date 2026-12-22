import OAuthProvider, {
  type OAuthHelpers,
} from "@cloudflare/workers-oauth-provider";
import * as oidc from "oauth4webapi";
import { desk, mcp } from "./desk";

interface Env {
  DB: D1Database;
  OAUTH_KV: KVNamespace;
  OAUTH_PROVIDER: OAuthHelpers;
  PUBLIC_ORIGIN: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  OWNER_SUB?: string;
}

const google = {
  issuer: "https://accounts.google.com",
  token_endpoint: "https://oauth2.googleapis.com/token",
  jwks_uri: "https://www.googleapis.com/oauth2/v3/certs",
};
const escape = (s: unknown) =>
  String(s).replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");
const deny = () => new Response("Access denied", { status: 403 });
function page(body: string, headers = new Headers()) {
  headers.set("Content-Type", "text/html; charset=utf-8");
  headers.set(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
  );
  return new Response(
    `<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Agent Desk</title>
 <style>body{font:17px/1.5 system-ui;color:#12333a;background:#f5f6ef;margin:5vh auto;padding:0 20px;max-width:760px;overflow-wrap:anywhere}h1{letter-spacing:-.05em}a{color:#006e65}article,details{background:white;padding:16px;border:1px solid #d5ded8;border-radius:10px;margin:12px 0}button,input,textarea,select{padding:9px;font:inherit;border:1px solid #bbccc4;border-radius:6px;max-width:100%;box-sizing:border-box;margin:4px}textarea{width:98%}button{background:#005949;color:white;cursor:pointer}pre{white-space:pre-wrap}summary{cursor:pointer}</style>
 <h1>Agent Desk</h1>${body}`,
    { headers },
  );
}
function redirect(url: string, headers = new Headers()) {
  headers.set("Location", url);
  return new Response(null, { status: 303, headers });
}
const cookie = (key: string, value: string, ttl = 600) =>
  "__Host-" +
  key +
  "=" +
  value +
  "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=" +
  ttl;
// Only store lookup digests of the random browser credentials in D1.
async function sessionKey(value: string) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value),
  );
  return btoa(String.fromCharCode(...new Uint8Array(digest)));
}
const random = oidc.generateRandomState;
type Flow = { nonce: string; verifier: string; actor?: string };

// Never derive authorship from a DCR client name or tool argument.
function identity(uri: string) {
  const url = new URL(uri);
  if (url.username || url.password || url.hash) return;
  if (
    url.origin === "https://chatgpt.com" &&
    (url.pathname === "/connector_platform_oauth_redirect" ||
      /^\/connector\/oauth\/[^/]+$/.test(url.pathname))
  )
    return "chatgpt";
  if (
    /^https:\/\/oauth-redirect(-sandbox|-test)?\.googleusercontent\.com$/.test(
      url.origin,
    ) &&
    /^\/[ar]\/.+/.test(url.pathname)
  )
    return "gemini";
}

async function browser(req: Request, e: Env) {
  const { origin, pathname: path, searchParams: p } = new URL(req.url);
  const post = req.method === "POST";
  if (post ? req.headers.get("Origin") !== origin : req.method !== "GET")
    return deny();
  const api = e.OAUTH_PROVIDER;
  const key = (name: string) =>
    req.headers
      .get("cookie")
      ?.split(/;\s*/)
      .find((x) => x.startsWith("__Host-" + name + "="))
      ?.split("=")[1] || "";
  const save = async (k: string, data: unknown) => {
    await e.DB.batch([
      e.DB.prepare("DELETE FROM sessions WHERE expires<=unixepoch()"),
      e.DB.prepare("INSERT INTO sessions VALUES(?,?,unixepoch()+600)").bind(
        await sessionKey(k),
        JSON.stringify(data),
      ),
    ]);
  };
  const client = {
    client_id: e.GOOGLE_CLIENT_ID!,
    id_token_signed_response_alg: "RS256",
  };
  const callback = origin + "/callback";
  if (path === "/authorize" || path === "/login") {
    const flow: Flow = {
      nonce: oidc.generateRandomNonce(),
      verifier: oidc.generateRandomCodeVerifier(),
    };
    let state = random(),
      headers = new Headers();
    if (path === "/authorize") {
      if (!e.OWNER_SUB) return deny();
      if (!post) {
        const auth = await api.parseAuthRequest(req);
        const d = await api.describeConsent(auth);
        const actor = identity(auth.redirectUri);
        if (
          !actor ||
          !auth.codeChallenge ||
          auth.codeChallengeMethod !== "S256"
        )
          return deny();
        const c = await api.beginConsent(auth);
        return page(
          `<article><h2>Connect ${escape(d.clientName)}?</h2>Client names are unverified. Only continue if you initiated this connection and recognize the exact destination.<p>Destination <strong>${escape(d.redirectHost)}</strong><br>${escape(auth.redirectUri)}</p>Grant full read, write and delete access to all threads and notes. No administration.<p>Requested scopes · ${escape(d.scope.join(" ") || "default")}</p>
 <form method=post action=/authorize><input type=hidden name=handle value="${escape(c.handle)}">Record actions as <strong>${actor}</strong>.<button name=decision value=allow>Continue with Google</button><button formnovalidate>Deny</button></form></article>`,
          c.headers,
        );
      }
      const f = await req.formData(),
        handle = String(f.get("handle"));
      if (f.get("decision") !== "allow") {
        const denied = await api.denyConsent(req, handle);
        return redirect(denied.redirectTo, denied.headers);
      }
      const approval = await api.approveConsent(req, handle);
      flow.actor = identity(approval.request.redirectUri);
      if (!flow.actor) return deny();
      ({ state, headers } = await api.beginUpstream(approval.request, {
        data: flow,
        headers: approval.headers,
      }));
    } else {
      if (!post) return redirect("/");
      const binding = random();
      state = "admin-" + state;
      await save(state + ":" + binding, flow);
      headers.append("Set-Cookie", cookie("binding", binding));
    }
    const query = new URLSearchParams({
      client_id: client.client_id,
      redirect_uri: callback,
      response_type: "code",
      scope: "openid email",
      state,
      nonce: flow.nonce,
      code_challenge: await oidc.calculatePKCECodeChallenge(flow.verifier),
      code_challenge_method: "S256",
    });
    return redirect(
      "https://accounts.google.com/o/oauth2/v2/auth?" + query,
      headers,
    );
  }
  if (path === "/callback" && !post) {
    const state = p.get("state") || "";
    const upstream = state.startsWith("admin-")
      ? null
      : await api.finishUpstream<Flow>(req);
    const stored = upstream
      ? null
      : await e.DB.prepare(
          "DELETE FROM sessions WHERE key=? AND expires>unixepoch() RETURNING data",
        )
          .bind(await sessionKey(state + ":" + key("binding")))
          .first<string>("data");
    const flow: Flow = upstream?.data ?? JSON.parse(stored || "null");
    if (!flow) return deny();
    const params = oidc.validateAuthResponse(google, client, p, state);
    const response = await oidc.authorizationCodeGrantRequest(
      google,
      client,
      oidc.ClientSecretPost(e.GOOGLE_CLIENT_SECRET!),
      params,
      callback,
      flow.verifier,
    );
    const tokens = await oidc.processAuthorizationCodeResponse(
      google,
      client,
      response,
      { expectedNonce: flow.nonce, requireIdToken: true },
    );
    await oidc.validateApplicationLevelSignature(google, response);
    const claims = oidc.getValidatedIdTokenClaims(tokens);
    if (!claims?.sub || claims.email_verified !== true) return deny();
    if (!e.OWNER_SUB && !upstream)
      return page(
        "Your verified Google subject is <code>" +
          escape(claims.sub) +
          "</code>. Save it as OWNER_SUB in Worker secrets. Access is still locked.",
      );
    if (claims.sub !== e.OWNER_SUB) return deny();
    if (upstream) {
      const { redirectTo } = await api.completeAuthorization({
        request: upstream.request,
        userId: claims.sub,
        scope: upstream.request.scope,
        metadata: { actor: flow.actor },
        props: { actor: flow.actor, sub: claims.sub },
        revokeExistingGrants: false,
      });
      return redirect(redirectTo, upstream.headers);
    }
    const session = random();
    await save("owner:" + session, claims.sub);
    return redirect(
      "/",
      new Headers({ "Set-Cookie": cookie("session", session) }),
    );
  }
  if (!["/", "/export", "/revoke", "/logout", "/edit"].includes(path))
    return new Response(null, { status: 404 });
  const session = await sessionKey("owner:" + key("session"));
  if (
    !e.OWNER_SUB ||
    !(await e.DB.prepare(
      "SELECT 1 FROM sessions WHERE key=? AND data=? AND expires>unixepoch()",
    )
      .bind(session, JSON.stringify(e.OWNER_SUB))
      .first())
  )
    return path === "/"
      ? page(
          "<form method=post action=/login><button>Sign in with Google</button></form>",
        )
      : deny();
  const tools = desk(e.DB, "owner", origin);
  if (post && path !== "/" && path !== "/export") {
    const f = await req.formData();
    if (path === "/logout")
      await e.DB.prepare("DELETE FROM sessions WHERE key=?")
        .bind(session)
        .run();
    else if (path === "/revoke")
      await api.revokeGrant(String(f.get("grant")), e.OWNER_SUB);
    else if (path === "/edit") {
      const op = String(f.get("op"));
      f.delete("op");
      if (!Object.hasOwn(tools, op)) return deny();
      await tools[op as keyof typeof tools].call(Object.fromEntries(f));
    } else return deny();
    return redirect(
      "/",
      path === "/logout"
        ? new Headers({ "Set-Cookie": cookie("session", "", 0) })
        : undefined,
    );
  }
  if (path === "/export") {
    if (!post)
      return new Response(null, { status: 405, headers: { Allow: "POST" } });
    const [items, replies] = await e.DB.batch(
      ["items", "replies"].map((t) => e.DB.prepare("SELECT * FROM " + t)),
    );
    return Response.json(
      { items: items.results, replies: replies.results },
      {
        headers: {
          "Content-Disposition": "attachment; filename=agent-desk.json",
        },
      },
    );
  }
  if (path !== "/") return deny();
  const search = post ? await req.formData() : null;
  const query = String(search?.get("q") || "");
  const offset = Number(search?.get("offset") || 0);
  const grants = await api.listUserGrants(e.OWNER_SUB, {
    cursor: p.get("cursor") || undefined,
  });
  const rows = (await tools.search.call({
    query,
    offset,
  })) as { results: { id: string; title: string }[] };
  const item = p.has("id")
    ? ((await tools.fetch.call({ id: p.get("id") })) as { text: string })
    : null;
  const select =
    "<select name=assignee><option>chatgpt</option><option>gemini</option><option>owner</option></select>";
  const fields =
    "<input name=title placeholder=Title required><textarea name=body placeholder=Details required></textarea>";
  const form = (op: string, inputs: string) =>
    `<form action=/edit method=post>${inputs}<button name=op value="${op}">${op.replace("_", " ")}</button></form>`;
  const ref = '<input type=hidden name=id value="' + escape(p.get("id")) + '">';
  const record = item && JSON.parse(item.text);
  return page(`<form action=/logout method=post><a href=/>Recent</a> · <button formaction=/export>Export all as JSON</button> <button>Sign out</button></form>
 <p>All notes and threads are shared with every connected app. Apps can edit content and delete notes. Assignment does not limit access. Exports contain all content in plain text.</p>
 ${item ? "<article><pre>" + escape(JSON.stringify(record, null, 2)) + "</pre>" + (record.kind === "thread" ? form("reply", ref + "<textarea name=body required></textarea>") + form("assign", ref + select) + form("set_status", ref + "<select name=status><option>closed</option><option>open</option></select>") : form("update_note", ref + '<input required name=title value="' + escape(record.title) + '"><textarea name=body required>' + escape(record.body) + "</textarea>") + form("delete_note", ref + "<label><input required type=checkbox>Confirm deletion from the notebook</label>")) + "</article>" : ""}
 <details><summary>New handoff</summary>${form("create_thread", fields + select)}</details><details><summary>New note</summary>${form("write_note", fields)}</details>
 <form method=post action="/"><input name=q maxlength=200 placeholder="Search everything" value="${escape(query)}"><button>Search</button></form>
 ${rows.results.map((r) => '<article><a href="/?id=' + r.id + '">#' + r.id + " " + escape(r.title) + "</a></article>").join("") || "No results"}
 ${rows.results.length === 25 ? '<form method=post action="/"><input type=hidden name=q value="' + escape(query) + '"><button name=offset value="' + (offset + 25) + '">Next page</button></form>' : ""}
 <h2>Authorizations</h2>${grants.items.map((g) => `<form method=post action=/revoke>${escape(g.metadata.actor)} · ${escape(g.id)} <button name=grant value="${escape(g.id)}">Revoke</button></form>`).join("") || "None"}
 ${grants.cursor ? '<a href="/?cursor=' + encodeURIComponent(grants.cursor) + '">More grants</a>' : ""}`);
}

export default {
  async fetch(req: Request, e: Env, ctx: ExecutionContext) {
    const { origin, pathname } = new URL(req.url);
    if (origin !== e.PUBLIC_ORIGIN) return deny();
    if (
      pathname.startsWith("/mcp") &&
      (pathname !== "/mcp" ||
        (req.headers.has("Origin") && req.headers.get("Origin") !== origin))
    )
      return deny();
    const ready = e.GOOGLE_CLIENT_ID && e.GOOGLE_CLIENT_SECRET;
    if (!ready && !pathname.startsWith("/.well-known/") && pathname !== "/mcp")
      return new Response("Agent Desk · setup required", { status: 503 });
    if (!e.OWNER_SUB && ["/register", "/token"].includes(pathname))
      return deny();
    const provider = new OAuthProvider<Env>({
      apiRoute: "/mcp",
      resourceMetadata: { resource: origin + "/mcp" },
      authorizeEndpoint: "/authorize",
      tokenEndpoint: "/token",
      clientRegistrationEndpoint: "/register",
      // Avoid the provider's default logging of OAuth error descriptions.
      onError: () => {},
      clientRegistrationCallback({ clientMetadata }) {
        const redirects = clientMetadata.redirect_uris;
        if (
          !Array.isArray(redirects) ||
          !redirects.length ||
          !redirects.every(
            (uri) =>
              typeof uri === "string" && URL.canParse(uri) && identity(uri),
          )
        ) {
          return {
            code: "invalid_redirect_uri",
            description: "Unsupported callback.",
          };
        }
      },
      allowTokenExchangeGrant: false,
      clientIdMetadataDocumentEnabled: false,
      scopesSupported: ["desk"],
      accessTokenTTL: 900,
      refreshTokenTTL: 2592000,
      defaultHandler: { fetch: browser },
      apiHandler: {
        async fetch(req, e, ctx) {
          const props = ctx.props as { actor: string; sub: string };
          if (
            !ready ||
            !e.OWNER_SUB ||
            props.sub !== e.OWNER_SUB ||
            !["gemini", "chatgpt"].includes(props.actor)
          )
            return deny();
          return mcp(req, e.DB, props.actor);
        },
      },
    });
    try {
      const res = await provider.fetch(req, e, ctx);
      const headers = new Headers(res.headers);
      headers.set("Cache-Control", "no-store");
      // Keep Origin on same-site form POSTs. Never forward the OAuth URL externally.
      headers.set(
        "Referrer-Policy",
        headers.get("Content-Type")?.startsWith("text/html") &&
          ["/", "/authorize"].includes(pathname)
          ? "same-origin"
          : "no-referrer",
      );
      headers.set("X-Content-Type-Options", "nosniff");
      if (pathname === "/mcp") {
        for (const name of [...headers.keys()])
          if (name.startsWith("access-control-")) headers.delete(name);
      }
      return new Response(res.body, { status: res.status, headers });
    } catch {
      return new Response(
        "Request failed. Check configuration or restart sign-in.",
        { status: 400 },
      );
    }
  },
} satisfies ExportedHandler<Env>;
