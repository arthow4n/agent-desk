// Re-deploy an existing Agent Desk Worker. Provision dedicated storage once first.
import { readFile } from "node:fs/promises";
function required(name) {
  if (!process.env[name]) throw Error("Missing " + name);
  return process.env[name];
}
const account = required("CLOUDFLARE_ACCOUNT_ID");
const origin = required("PUBLIC_ORIGIN");
if (!/^https:\/\/agent-desk\.[a-z0-9-]+\.workers\.dev$/.test(origin))
  throw Error("Expected Agent Desk workers.dev origin");
const metadata = {
  main_module: "worker.js",
  compatibility_date: "2026-06-01",
  compatibility_flags: ["global_fetch_strictly_public"],
  observability: { enabled: false },
  keep_bindings: ["secret_text"],
  bindings: [
    { name: "DB", type: "d1", id: required("DESK_DATABASE_ID") },
    {
      name: "OAUTH_KV",
      type: "kv_namespace",
      namespace_id: required("DESK_NAMESPACE_ID"),
    },
    { name: "PUBLIC_ORIGIN", type: "plain_text", text: origin },
  ],
};
const form = new FormData();
form.append(
  "metadata",
  new Blob([JSON.stringify(metadata)], { type: "application/json" }),
);
form.append(
  "worker.js",
  new Blob([await readFile("dist/worker.js")], {
    type: "application/javascript+module",
  }),
  "worker.js",
);
const response = await fetch(
  "https://api.cloudflare.com/client/v4/accounts/" +
    encodeURIComponent(account) +
    "/workers/scripts/agent-desk",
  {
    method: "PUT",
    headers: { Authorization: "Bearer " + required("CLOUDFLARE_API_TOKEN") },
    body: form,
  },
);
if (!response.ok || !(await response.json()).success)
  throw Error("Worker upload failed, HTTP " + response.status);
console.log("Uploaded agent-desk to " + origin);
