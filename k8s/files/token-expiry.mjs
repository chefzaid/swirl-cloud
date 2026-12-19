// Platform GitLab tokens expire (at most a year) and the jobs that use them then
// fail. Once a day, ask GitLab when each token expires and raise
// PlatformTokenExpiring in Alertmanager 30 days ahead (critical within 7 days,
// or when GitLab no longer accepts it). It also raises PlatformDateExpiring for the
// dates recorded in k8s/files/expiry-dates.json. Token values never leave this process.
import { existsSync, readFileSync } from "node:fs";

const gitlab = process.env.GITLAB_API_URL;
const alertmanager = process.env.ALERTMANAGER_URL;
const runbooks = process.env.RUNBOOK_BASE_URL;
const now = Date.now();
const DAY = 86400000;

// Each token comes from an environment variable TOKEN_<NAME>; a missing one is skipped.
const tokens = Object.entries(process.env)
  .filter(([key, value]) => key.startsWith("TOKEN_") && value)
  .map(([key, value]) => ({ name: key.slice(6).toLowerCase().replaceAll("_", "-"), value }));

async function check({ name, value }) {
  const response = await fetch(`${gitlab}/personal_access_tokens/self`, {
    headers: { "PRIVATE-TOKEN": value },
    signal: AbortSignal.timeout(15000),
  });
  if (response.status === 401) return { name, days: null, state: "rejected by GitLab (expired or revoked)" };
  if (!response.ok) throw new Error(`${name}: GitLab answered ${response.status}`);
  const token = await response.json();
  if (!token.active || token.revoked) return { name, days: null, state: "no longer active" };
  if (!token.expires_at) return { name, days: Infinity, state: "never expires" };
  const days = Math.floor((Date.parse(`${token.expires_at}T00:00:00Z`) - now) / DAY);
  return { name, days, state: `expires ${token.expires_at}` };
}

// Recorded dates (k8s/files/expiry-dates.json) for what no API here can read:
// the domain registration, provider tokens, contracts.
function recordedDates() {
  if (!process.env.DATES_FILE || !existsSync(process.env.DATES_FILE)) return [];
  const { dates = [] } = JSON.parse(readFileSync(process.env.DATES_FILE, "utf8"));
  return dates.map((entry) => {
    const expires = Date.parse(`${entry.expires}T00:00:00Z`);
    if (!entry.name || Number.isNaN(expires)) throw new Error(`expiry-dates.json: unreadable entry ${JSON.stringify(entry)}`);
    return { ...entry, days: Math.floor((expires - now) / DAY) };
  });
}

// A new pod's address reaches the network policies of the services it calls a
// moment after it starts (K3s's policy controller), and GitLab may be restarting:
// wait up to about 30 seconds for it to answer at all, so a late policy does not
// fail the run. An HTTP error is an answer.
for (let attempt = 1; tokens.length && attempt <= 15; attempt += 1) {
  try { await fetch(`${gitlab}/version`, { signal: AbortSignal.timeout(5000) }); break; }
  catch { await new Promise((resolve) => setTimeout(resolve, 2000)); }
}

const results = [];
const failures = [];
for (const outcome of await Promise.allSettled(tokens.map(check))) {
  if (outcome.status === "fulfilled") results.push(outcome.value);
  else failures.push(outcome.reason.message);
}
const alerts = results.filter((result) => result.days === null || result.days <= 30).map((result) => ({
  labels: { alertname: "PlatformTokenExpiring", severity: result.days === null || result.days <= 7 ? "critical" : "warning",
            token: result.name, owner: "platform", source: "token-expiry" },
  annotations: {
    summary: "A platform GitLab token expires soon",
    description: result.days === null ? `The ${result.name} token is ${result.state}; the job that uses it fails until it is replaced.`
      : `The ${result.name} token ${result.state} (${result.days} days); rerun scripts/configure-gitlab-ci.sh to replace it.`,
    runbook_url: `${runbooks}#platformtokenexpiring` },
  // Until the next daily run, with an hour to spare.
  startsAt: new Date(now).toISOString(), endsAt: new Date(now + 25 * 3600000).toISOString() }));
let dates = [];
try {
  dates = recordedDates();
} catch (error) {
  failures.push(error.message);
}
for (const entry of dates.filter((item) => item.days <= 30)) {
  alerts.push({
    labels: { alertname: "PlatformDateExpiring", severity: entry.days <= 7 ? "critical" : "warning", item: entry.name,
              owner: "platform", source: "token-expiry" },
    annotations: {
      summary: "Something the platform needs expires soon",
      description: entry.days < 0 ? `${entry.name} expired on ${entry.expires}. ${entry.renew || ""}`.trim()
        : `${entry.name} expires on ${entry.expires} (${entry.days} days). ${entry.renew || ""}`.trim(),
      runbook_url: `${runbooks}#platformdateexpiring` },
    startsAt: new Date(now).toISOString(), endsAt: new Date(now + 25 * 3600000).toISOString() });
}
if (alerts.length) {
  const response = await fetch(`${alertmanager}/api/v2/alerts`, { method: "POST",
    headers: { "Content-Type": "application/json" }, body: JSON.stringify(alerts),
    signal: AbortSignal.timeout(15000) });
  if (!response.ok) failures.push(`Alertmanager: HTTP ${response.status}`);
}
for (const result of results) console.log(`${result.name}: ${result.state}`);
for (const entry of dates) console.log(`${entry.name}: expires ${entry.expires} (${entry.days} days)`);
if (failures.length) {
  console.error(failures.join("\n"));
  process.exit(1);
}
