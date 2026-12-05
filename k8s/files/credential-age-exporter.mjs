// Credential ages in Prometheus (owner's decision, 2026-11-29): every hour, sign
// in to Vault with this pod's Kubernetes service account token (role
// credential-age, policy credential-age-policy: list and read on
// secret/metadata/* only, so no secret value is readable) and publish when each
// KV secret was last written. There is no age limit, so no alert; Grafana and
// ./install.sh --credential-age show the ages. Never reads or logs a value.
import { createServer } from "node:http";
import { realpathSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const vault = (process.env.VAULT_ADDR || "http://127.0.0.1:8200").replace(/\/$/, "");
const mount = process.env.KV_MOUNT || "secret";
const role = process.env.VAULT_ROLE || "credential-age";
const tokenPath = process.env.SERVICE_ACCOUNT_TOKEN || "/var/run/secrets/vault/token";
const interval = Number(process.env.REFRESH_SECONDS || 3600) * 1000;
const port = Number(process.env.METRICS_PORT ?? 9465);
let state = { secrets: [], lastRun: 0, lastSuccess: 0, error: "" };

async function call(path, { token, method = "GET", body } = {}) {
  const response = await fetch(`${vault}/v1/${path}`, {
    method, body: body && JSON.stringify(body), signal: AbortSignal.timeout(15000),
    headers: { ...(token ? { "X-Vault-Token": token } : {}), ...(body ? { "Content-Type": "application/json" } : {}) },
  });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`${method} ${path.split("?")[0]}: HTTP ${response.status}`);
  return response.json();
}

export async function login() {
  const jwt = (await readFile(tokenPath, "utf8")).trim();
  const answer = await call("auth/kubernetes/login", { method: "POST", body: { role, jwt } });
  return answer.auth.client_token;
}

const encodePath = (path) => path.split("/").map(encodeURIComponent).join("/");

// Every key under the mount, depth first, through metadata LIST only.
export async function walk(token, prefix = "") {
  const listing = await call(`${mount}/metadata/${encodePath(prefix)}?list=true`, { token });
  const found = await Promise.all((listing?.data?.keys ?? []).map((key) =>
    key.endsWith("/") ? walk(token, prefix + key) : [prefix + key]));
  return found.flat();
}

export async function collect(token) {
  const secrets = await Promise.all((await walk(token)).map(async (path) => {
    const metadata = (await call(`${mount}/metadata/${encodePath(path)}`, { token }))?.data;
    if (!metadata) return null;
    const written = Date.parse(metadata.updated_time || metadata.created_time);
    return { path: `${mount}/${path}`, version: Number(metadata.current_version) || 0,
             written: Number.isFinite(written) ? written / 1000 : null };
  }));
  return secrets.filter(Boolean);
}

const label = (value) => String(value).replaceAll("\\", String.raw`\\`).replaceAll('"', String.raw`\"`).replaceAll("\n", String.raw`\n`);

export function render({ secrets, lastRun, lastSuccess, error }) {
  const lines = [
    "# HELP swirl_cloud_vault_secret_last_written_timestamp_seconds When the Vault KV secret's current version was written.",
    "# TYPE swirl_cloud_vault_secret_last_written_timestamp_seconds gauge",
    ...secrets.filter((s) => s.written !== null)
      .map((s) => `swirl_cloud_vault_secret_last_written_timestamp_seconds{path="${label(s.path)}"} ${s.written}`),
    "# HELP swirl_cloud_vault_secret_version Current version of the Vault KV secret.",
    "# TYPE swirl_cloud_vault_secret_version gauge",
    ...secrets.map((s) => `swirl_cloud_vault_secret_version{path="${label(s.path)}"} ${s.version}`),
    "# HELP swirl_cloud_credential_age_last_run_timestamp_seconds Last listing of the Vault metadata.",
    "# TYPE swirl_cloud_credential_age_last_run_timestamp_seconds gauge",
    `swirl_cloud_credential_age_last_run_timestamp_seconds ${lastRun}`,
    "# HELP swirl_cloud_credential_age_last_success_timestamp_seconds Last complete listing of the Vault metadata.",
    "# TYPE swirl_cloud_credential_age_last_success_timestamp_seconds gauge",
    `swirl_cloud_credential_age_last_success_timestamp_seconds ${lastSuccess}`,
    "# HELP swirl_cloud_credential_age_up Whether the last listing succeeded.",
    "# TYPE swirl_cloud_credential_age_up gauge",
    `swirl_cloud_credential_age_up ${error ? 0 : 1}`,
  ];
  return lines.join("\n") + "\n";
}

export async function refresh() {
  const now = Date.now() / 1000;
  try {
    const token = await login();
    state = { secrets: await collect(token), lastRun: now, lastSuccess: now, error: "" };
    // The token is short-lived; give it back at once.
    await call("auth/token/revoke-self", { token, method: "POST" }).catch(() => {});
  } catch (error) {
    // Keep the last listing so the ages stay visible while Vault is sealed.
    state = { ...state, lastRun: now, error: error.message };
    console.error(`credential age: ${error.message}`);
  }
  return state;
}

if (process.env.EXPORTER_ONCE === "true") {
  process.stdout.write(render(await refresh()));
// Run as the pod's command. The ConfigMap mounts the script through a symlink and
// Node names the module by its real path, so compare real paths.
} else if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  createServer((request, response) => {
    if (request.url === "/healthz") return response.end("ok\n");
    if (request.url !== "/metrics") { response.statusCode = 404; return response.end(); }
    response.setHeader("Content-Type", "text/plain; version=0.0.4");
    response.end(render(state));
  }).listen(port);
  await refresh();
  setInterval(refresh, interval);
}
