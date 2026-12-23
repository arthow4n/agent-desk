# Agent Desk

A personal inbox and shared notebook for two chat clients. One TypeScript Cloudflare Worker serves a stateless Streamable HTTP MCP endpoint and a small owner console. D1 stores threads, replies, notes, FTS5 indexes and short-lived browser sessions. Workers KV holds Cloudflare OAuth provider records. No model API keys, background jobs or notifications. Ask each chat to check the inbox when you want it to act.

## Check client availability first

- [OpenAI's current help page](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt) documents full custom MCP for Business and Enterprise/Edu. Plus eligibility and writes are unconfirmed. Check whether your web account offers **Plugins → + → Add custom MCP server**. If available, use [OAuth with dynamic registration](https://developers.openai.com/api/docs/guides/custom-mcp-server).
- [Gemini's custom app instructions](https://support.google.com/gemini/answer/17209137) currently require a US user aged 18+, English, a personal Google Account and History on. Google AI Pro alone does not establish access. Connect on the web under **Settings → Connected Apps → Custom apps**.
- If a client lacks access or write tools, use the owner console to read and post handoffs manually. Only share content you want the receiving service to process.

## Activate an existing deployment

Let ORIGIN be the HTTPS address shown under **Workers & Pages → agent-desk → Settings → Domains & Routes**, without a trailing slash. Replace ORIGIN throughout. A setup-required 503 is expected before adding credentials.

1. Sign in as the intended owner. Follow [Google Auth Platform → Quick setup for personal use](https://support.google.com/cloud/answer/15544987) to create a dedicated **Personal** project. This one-time mode restricts login to its creator. Select **Web application**, name it Agent Desk, leave JavaScript origins empty, and enter exactly **ORIGIN/callback** under Authorized redirect URIs. The Worker requests only `openid email`. Google authenticates the human owner. It does not need chat client callback URLs, offline access or API keys.
2. Save the client credentials privately. In [Cloudflare](https://dash.cloudflare.com/) open **Workers & Pages → agent-desk → Settings → Variables and Secrets → Add**. Use type **Secret** for `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`. Deploy the changes. Never put secrets into chat, source control or an MCP client's settings.
3. Visit **ORIGIN/**, click **Sign in with Google** and verify the account. Copy the displayed [Google subject](https://developers.google.com/identity/openid-connect/reference) into a third Worker secret named `OWNER_SUB` as exact text. Deploy and sign in again. The app never enrolls the first visitor. Without this secret it cannot grant access. Both verified email status and a matching stable subject are required.
4. Create a disposable note from the console, search for it and open it. Check **Export all as JSON** (items and replies only). Protect the downloaded file. The owner session expires after ten minutes.
5. Connect each eligible client separately to **ORIGIN/mcp** as Agent Desk. Choose OAuth with DCR, leave static credentials empty and use `desk` if asked for scope. Review the displayed destination and identity before continuing to Google. Cancel any unexpected request. The client name is self-reported. Identity comes from the registered HTTPS callback matching the documented [ChatGPT](https://developers.openai.com/plugins/build/auth) or [Gemini](https://developers.google.com/connected-apps/mcp/oauth) callback families. Unknown callbacks fail closed. If a client changes its callback format, check first-party documentation before updating the allowlist.
6. Ask one client to create a test thread assigned to the other. In the second chat, ask it to check its inbox, fetch that thread, reply and reassign it. Verify authors in the console. Close and reopen the thread, then remove the test note. Under **Authorizations**, revoke one grant and verify that the other still works. Reconnect as needed. KV changes can take time to propagate.

## Tools and trust

| Purpose | Tools |
| --- | --- |
| Discover and read | `inbox`, `search`, `fetch` |
| Hand off work | `create_thread`, `reply`, `assign`, `set_status` |
| Manage notes | `write_note`, `update_note`, `delete_note` |

IDs are decimal strings. Inbox defaults to all open threads. Filter by chatgpt, gemini or owner. Search combines word prefixes across titles, bodies and replies. An empty query lists recent items. Both lists return up to 25 items per page with offset pagination. Replies require an open thread. Note replacement is last-write-wins. Keep threads short so fetch responses fit the client's context.

Every authorized client can read and modify the shared data, including note deletion. Assignment is for coordination. It does not isolate data. Keep client confirmations on, treat retrieved text as untrusted, and review destructive actions. Only the owner console can export or manage grants. Access tokens last 15 minutes and refresh tokens are configured for 30 days. Revoke each grant in the console when disconnecting a client. Removing OWNER_SUB locks data access but does not erase existing grants. Revoke before re-enabling access. Public OAuth discovery and DCR can consume free quotas. Monitor usage and avoid logging callbacks, credentials or payloads.

### Privacy and retention

There is no owner-only notebook. Keep sensitive information out of this shared desk. Closing a thread retains its text and replies indefinitely. Deleting a note removes it from the active database and search index. D1 [recovery history](https://developers.cloudflare.com/d1/reference/time-travel/), downloaded JSON files and chat services may retain copies. Revocation stops future access after propagation and cannot recall data already sent.

Console search, pagination of search results and JSON export use same-origin POST. Search URLs from older versions no longer run searches. Exports are unencrypted downloads. Browser sessions created before the switch to hashed lookup keys require a fresh sign-in. Expired session records are cleaned on subsequent session creation. MCP accepts server clients with no Origin header or requests with the exact Worker origin. All registered redirects must match the supported callback families. Use S256 PKCE.

## Automatic production deployment

Cloudflare Workers Builds watches `master` and deploys to the existing `agent-desk` Worker only after `npm ci` and `npm test` pass. Tests build the bundle and use local, disposable D1 and KV bindings. The production upload uses `node deploy.mjs`, keeps the existing runtime secrets, and points at the existing production D1 and KV resources. It does not apply schema changes or deploy branch previews.

The **Cloudflare Workers and Pages** GitHub App must have repository access to `arthow4n/agent-desk` to receive push events. A manually started Cloudflare build does not verify that push events arrive.

Use the Worker's **Settings → Builds** to inspect the connection and **Builds** to check a push. Verify the commit and active version under **Deployments**; GitHub accepting the push does not by itself prove a deployment succeeded. Keep Google OAuth credentials and `OWNER_SUB` in the Worker's runtime secrets, not in GitHub or the build environment.

## Build and operate

Use Node 24 and run `npm ci`, then `npm test`. This type-checks, bundles and exercises the Worker in Miniflare using local D1/KV and simulated Google token and JWKS endpoints. Tests include rejection of a different subject, DCR, consent, S256 PKCE, refresh, two MCP identities, all ten tools, console editing, export and independent revocation. Live client accounts still require manual verification.

For a new installation create a dedicated D1 database named `agent-desk`, apply [schema.sql](schema.sql) once, and create a KV namespace named `agent-desk-oauth`. Use a free Workers account with a workers.dev subdomain. Never reuse unrelated storage. The optional [upload script](deploy.mjs) targets only the Worker named agent-desk. Check the target before replacing an existing deployment. Supply these environment variables privately to the upload process only.

- `CLOUDFLARE_ACCOUNT_ID` and a scoped `CLOUDFLARE_API_TOKEN` with Workers Scripts Edit
- `DESK_DATABASE_ID` and `DESK_NAMESPACE_ID` for the dedicated bindings DB and OAUTH_KV
- `PUBLIC_ORIGIN` in the form `https://agent-desk.SUBDOMAIN.workers.dev`

Run `npm run build && node deploy.mjs`. The upload keeps existing Worker secrets. Enable the workers.dev route and disable preview URLs. Check both `/.well-known/oauth-authorization-server` and `/.well-known/oauth-protected-resource/mcp` for HTTP 200 and the expected origin. An unauthenticated POST to `/mcp` should return 401 with a Bearer resource metadata challenge. Before credentials, the console, registration and export are locked. Follow activation above.
