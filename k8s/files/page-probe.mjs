// Page probe: loads the page behind every Ingress host and path as a browser
// would, and fails when the page is empty, cut off or an error. The availability
// probes only check that an address answers, so they count a sign-in redirect at
// the edge as healthy whatever lies behind it: Vault's interface served an empty
// page for 19 days in 2026 that way.
//
// Prometheus discovers the Ingresses and calls /probe?host=&path= for each one.
// The probe enters through Traefik inside the cluster, so the edge's own sign-in
// does not stand in the way, and follows redirects on the same host. Where a
// sign-in inside the cluster still hides the page, the Ingress says where a page
// loads without a session, in two annotations Prometheus passes on:
//   swirl-cloud.io/page-probe-backend  service:port in the Ingress's namespace,
//                                      read directly, past a sign-in at Traefik
//   swirl-cloud.io/page-probe-path     paths to try instead, separated by commas
//                                      (a tool that signs in by itself usually
//                                      still serves its login page or its shell)
// It sends no credentials and exports no page content.
import { createServer, request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { createGunzip } from "node:zlib";

const entry = new URL(process.env.PAGE_PROBE_ENTRY || "https://traefik.infra.svc.cluster.local:443");
const clusterDomain = process.env.CLUSTER_DOMAIN || "cluster.local";
const budget = Number(process.env.PROBE_TIMEOUT_SECONDS || 12) * 1000;
const maxKept = 4 * 1024 * 1024;
const maxHops = 6;
const agentName = "swirl-cloud-page-probe";

class Failure extends Error {}

function origin(url) {
  const tls = url.protocol === "https:";
  return { tls, address: url.hostname, port: Number(url.port || (tls ? 443 : 80)) };
}

// One GET, read to the end. Resolves with the status, the headers, the decoded
// start of the body and whether the whole answer arrived.
function fetchOnce(via, host, path, cookie, deadline) {
  return new Promise((resolve, reject) => {
    const headers = { Host: host, "User-Agent": agentName, Accept: "text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Encoding": "gzip" };
    if (cookie) headers.Cookie = cookie;
    const send = via.tls ? httpsRequest : httpRequest;
    // The certificate is the edge's business (the availability probes check it);
    // inside the cluster Traefik may present its default one.
    const req = send({ host: via.address, port: via.port, path, method: "GET", headers, agent: false,
      ...(via.tls ? { servername: host, rejectUnauthorized: false } : {}) });
    let settled = false;
    const finish = (action, value) => { if (!settled) { settled = true; clearTimeout(timer); action(value); } };
    const timer = setTimeout(() => { finish(reject, new Failure("timed out")); req.destroy(); }, Math.max(1, deadline - Date.now()));
    req.on("error", () => finish(reject, new Failure("connection failed")));
    req.on("response", (res) => {
      const chunks = [];
      let kept = 0;
      let bytes = 0;
      const answer = (cutOff) => finish(resolve, {
        status: res.statusCode, headers: res.headers, bytes, cutOff, text: Buffer.concat(chunks).toString("utf8"),
      });
      const zipped = String(res.headers["content-encoding"] || "").toLowerCase() === "gzip";
      const body = zipped ? res.pipe(createGunzip()) : res;
      body.on("data", (chunk) => {
        bytes += chunk.length;
        if (kept < maxKept) { chunks.push(chunk); kept += chunk.length; }
      });
      body.on("end", () => answer(!res.complete));
      body.on("error", () => answer(true));
      res.on("error", () => answer(true));
      // A server that announces more than it sends closes without an end.
      res.on("close", () => { if (!res.complete) answer(true); });
    });
    req.end();
  });
}

function cookieJar() {
  const cookies = new Map();
  return {
    header() { return [...cookies].map(([name, value]) => `${name}=${value}`).join("; ") || undefined; },
    store(headers) {
      for (const line of headers["set-cookie"] || []) {
        const [pair] = line.split(";");
        const index = pair.indexOf("=");
        if (index > 0) cookies.set(pair.slice(0, index).trim(), pair.slice(index + 1).trim());
      }
    },
  };
}

const signInTarget = /\/oauth2\/|\/realms\/|\/cdn-cgi\/access|\/login|\/sign_in|\/signin/i;

function classifyRedirect(res, host, path) {
  let target;
  try { target = new URL(res.headers.location, `https://${host}${path}`); } catch {
    return { done: true, result: { outcome: "failed", status: res.status, bytes: res.bytes, reason: "a redirect with no usable address" } };
  }
  if (target.hostname === host) return { done: false, nextPath: target.pathname + target.search };
  const hidden = signInTarget.test(target.pathname) || target.search.includes(encodeURIComponent(host)) || target.search.includes(host);
  return { done: true, result: { outcome: hidden ? "sign-in" : "redirect", status: res.status, bytes: res.bytes } };
}

function classifyBody(res) {
  const { status, bytes } = res;
  if (status === 401 || status === 403) return { outcome: "refused", status, bytes };
  if (status >= 400) return { outcome: "answered", status, bytes };
  const type = String(res.headers["content-type"] || "").toLowerCase();
  if (!type.includes("text/html")) return { outcome: "page", status, bytes };
  if (bytes === 0) return { outcome: "failed", status, bytes: 0, reason: "an empty page" };
  if (/<html[\s>]|<!doctype html/i.test(res.text) && bytes <= maxKept && !/<\/(html|body)\s*>/i.test(res.text)) {
    return { outcome: "failed", status, bytes, reason: "the page stops before its end" };
  }
  return { outcome: "page", status, bytes };
}

// Follows the path through one origin. Outcomes: page (read in full), answered
// (a 4xx that is no page), redirect (to another host), sign-in or refused (the
// page is hidden), failed.
async function walk(via, host, firstPath, deadline) {
  const cookies = cookieJar();
  let path = firstPath;
  for (let hop = 0; hop < maxHops; hop += 1) {
    const res = await fetchOnce(via, host, path, cookies.header(), deadline);
    cookies.store(res.headers);
    if (res.cutOff) return { outcome: "failed", status: res.status, bytes: res.bytes, reason: "the connection closed before the whole answer arrived" };
    if (res.status >= 500) return { outcome: "failed", status: res.status, bytes: res.bytes, reason: `HTTP ${res.status}` };
    if ([301, 302, 303, 307, 308].includes(res.status) && res.headers.location) {
      const step = classifyRedirect(res, host, path);
      if (step.done) return step.result;
      path = step.nextPath;
      continue;
    }
    return classifyBody(res);
  }
  return { outcome: "failed", status: 0, bytes: 0, reason: "too many redirects" };
}

const dnsLabel = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

// The backend an Ingress names: a Service and port in the Ingress's own namespace.
function backendOrigin(namespace, backend) {
  const [service, port] = String(backend).split(":");
  if (!dnsLabel.test(namespace || "") || !dnsLabel.test(service || "") || !/^\d{1,5}$/.test(port || "")) return null;
  const portNumber = Number(port);
  if (portNumber < 1 || portNumber > 65535) return null;
  return { tls: false, address: `${service}.${namespace}.svc.${clusterDomain}`, port: portNumber };
}

async function probeBehindSignIn(initial, { host, path, namespace, backend, pages }, deadline) {
  const via = backend ? backendOrigin(namespace, backend) : origin(entry);
  if (!via) return { outcome: "failed", status: 0, bytes: 0, reason: "the page-probe-backend annotation is not service:port" };
  const candidates = pages.length ? pages : [path];
  // The first path that gives a page or a failure decides; otherwise the page stays hidden.
  for (const page of candidates) {
    const other = await walk(via, host, page, deadline);
    if (["page", "failed"].includes(other.outcome)) return other;
  }
  return initial;
}

export async function probe({ host, path, namespace, backend, pages = [] }) {
  const started = Date.now();
  const deadline = started + budget;
  let result;
  let through = "entry";
  try {
    result = await walk(origin(entry), host, path, deadline);
    if (["sign-in", "refused"].includes(result.outcome) && (backend || pages.length)) {
      through = backend ? "backend" : "entry";
      result = await probeBehindSignIn(result, { host, path, namespace, backend, pages }, deadline);
    }
  } catch (error) {
    result = { outcome: "failed", status: 0, bytes: 0, reason: error instanceof Failure ? error.message : "request failed" };
  }
  const hidden = ["sign-in", "refused"].includes(result.outcome);
  if (result.outcome === "failed") console.log(JSON.stringify({ host, path, through, success: false, status: result.status, reason: result.reason }));
  return { ...result, through, hidden, duration: (Date.now() - started) / 1000 };
}

export function metrics(result) {
  return [
    "# HELP swirl_page_probe_success Whether the address answered without an empty, cut-off or error page (1 or 0).",
    "# TYPE swirl_page_probe_success gauge",
    `swirl_page_probe_success ${result.outcome === "failed" ? 0 : 1}`,
    "# HELP swirl_page_probe_page_seen Whether the probe read a page in full (1), or only a redirect, a refusal or an error (0).",
    "# TYPE swirl_page_probe_page_seen gauge",
    `swirl_page_probe_page_seen ${result.outcome === "page" ? 1 : 0}`,
    "# HELP swirl_page_probe_hidden Whether a sign-in or a refusal hid the page from the probe (1 or 0).",
    "# TYPE swirl_page_probe_hidden gauge",
    `swirl_page_probe_hidden ${result.hidden ? 1 : 0}`,
    "# HELP swirl_page_probe_status_code The last HTTP status the probe received (0 for none).",
    "# TYPE swirl_page_probe_status_code gauge",
    `swirl_page_probe_status_code ${result.status || 0}`,
    "# HELP swirl_page_probe_body_bytes The size of the last body the probe read, decoded.",
    "# TYPE swirl_page_probe_body_bytes gauge",
    `swirl_page_probe_body_bytes ${result.bytes || 0}`,
    "# HELP swirl_page_probe_duration_seconds How long the probe took.",
    "# TYPE swirl_page_probe_duration_seconds gauge",
    `swirl_page_probe_duration_seconds ${result.duration}`,
  ].join("\n") + "\n";
}

const hostName = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/i;

function parameters(url) {
  const query = new URL(url, "http://probe").searchParams;
  const host = query.get("host") || "";
  const path = query.get("path") || "/";
  if (!hostName.test(host) || !path.startsWith("/") || /[\s\\]/.test(path)) return null;
  const pages = (query.get("pages") || "").split(",").map((page) => page.trim()).filter((page) => page.startsWith("/") && !/[\s\\]/.test(page));
  return { host, path, namespace: query.get("namespace") || "", backend: query.get("backend") || "", pages };
}

// One round for tests and audits: PROBE_ONCE holds a JSON list of targets.
if (process.env.PROBE_ONCE) {
  for (const target of JSON.parse(process.env.PROBE_ONCE)) {
    const result = await probe({ path: "/", ...target });
    console.log(JSON.stringify({ ...target, outcome: result.outcome, through: result.through, status: result.status, bytes: result.bytes }));
  }
} else {
  createServer(async (req, res) => {
    if (req.url === "/healthz") { res.writeHead(200); res.end("ok\n"); return; }
    if (req.url.startsWith("/probe?")) {
      const target = parameters(req.url);
      if (!target) { res.writeHead(400); res.end("host and path are required\n"); return; }
      try {
        const result = await probe(target);
        res.writeHead(200, { "Content-Type": "text/plain; version=0.0.4" });
        res.end(metrics(result));
      } catch (error) {
        console.error(`page probe error: ${error?.message || error}`);
        if (!res.headersSent) res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("probe error\n");
      }
      return;
    }
    res.writeHead(404); res.end();
  }).listen(Number(process.env.METRICS_PORT || 9465));
}
