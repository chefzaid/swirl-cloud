#!/usr/bin/env python3
"""Headless Node.js DOM E2E execution test for Swirl Cloud Web Console (TODO §67).

Boots a live in-process `cloud-api.py` server serving both `/v1/*` and rendered
`/console/*` assets, then executes the real `console.js` inside Node.js with a
zero-dependency DOM shim across ALL 15 sidebar views plus resource creation and
all 5 Resource Detail Drawer tabs, asserting zero runtime JS exceptions.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402

spec_api = importlib.util.spec_from_file_location("cloud_api_e2e", ROOT / "scripts/cloud-api.py")
cloud_api = importlib.util.module_from_spec(spec_api)
assert spec_api.loader is not None
spec_api.loader.exec_module(cloud_api)

spec_sync = importlib.util.spec_from_file_location("sync_e2e", ROOT / "scripts/sync-cloud-control-plane-bundle.py")
sync_mod = importlib.util.module_from_spec(spec_sync)
assert spec_sync.loader is not None
spec_sync.loader.exec_module(sync_mod)


NODE_HARNESS = r"""
const baseUrl = process.env.CONSOLE_BASE_URL;
const token = process.env.CONSOLE_TOKEN;
const jsPath = process.env.CONSOLE_JS_PATH;
const fs = require("fs");
const vm = require("vm");

class FakeClassList {
  constructor(el) { this.el = el; this.set = new Set(); }
  add(...cs) { cs.forEach((c) => c && this.set.add(c)); this.el.className = [...this.set].join(" "); }
  remove(...cs) { cs.forEach((c) => this.set.delete(c)); this.el.className = [...this.set].join(" "); }
  toggle(c, force) {
    if (force === true) this.set.add(c);
    else if (force === false) this.set.delete(c);
    else if (this.set.has(c)) this.set.delete(c);
    else this.set.add(c);
    this.el.className = [...this.set].join(" ");
  }
  contains(c) { return this.set.has(c); }
}

class FakeNode {
  constructor(tag) {
    this.tagName = String(tag || "DIV").toUpperCase();
    this.attributes = {};
    this.style = { setProperty: () => {} };
    this.dataset = {};
    this.childNodes = [];
    this.listeners = {};
    this.classList = new FakeClassList(this);
    this.id = "";
    this.className = "";
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.title = "";
    this._text = "";
    this.parentNode = null;
  }
  get textContent() {
    if (this.childNodes.length) return this.childNodes.map((c) => c.textContent || "").join("");
    return this._text;
  }
  set textContent(v) {
    this.childNodes = [];
    this._text = String(v == null ? "" : v);
  }
  appendChild(child) {
    if (!child) return child;
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  remove() {
    if (this.parentNode) {
      this.parentNode.childNodes = this.parentNode.childNodes.filter((c) => c !== this);
      this.parentNode = null;
    }
  }
  setAttribute(k, v) {
    this.attributes[k] = String(v);
    if (k === "id") this.id = String(v);
    if (k === "class") {
      this.className = String(v);
      this.classList.set = new Set(String(v).split(/\s+/).filter(Boolean));
    }
    if (k === "value") this.value = String(v);
  }
  getAttribute(k) { return this.attributes[k] || null; }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  dispatchEvent(ev) {
    const fns = this.listeners[ev.type] || [];
    fns.forEach((fn) => fn(ev));
  }
  focus() {}
  click() { if (typeof this.onclick === "function") this.onclick({ preventDefault() {}, stopPropagation() {} }); }
  querySelectorAll(sel) {
    const out = [];
    const walk = (n) => {
      if (n.className && sel.startsWith(".") && n.className.split(/\s+/).includes(sel.slice(1))) out.push(n);
      if (sel.startsWith("#") && n.id === sel.slice(1)) out.push(n);
      if (n.tagName && n.tagName.toLowerCase() === sel.toLowerCase()) out.push(n);
      (n.childNodes || []).forEach(walk);
    };
    walk(this);
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

const byId = {};
const ids = [
  "app-shell", "brand-sub", "btn-new-proj", "cmd-trigger", "cmd-trigger-label",
  "content", "drawer-root", "help-toggle", "modal-root", "mode-banner",
  "mode-pill", "org-select", "project-select", "session-badge",
  "sidebar-nav", "sidebar-toggle", "theme-toggle", "toast-stack",
];
ids.forEach((id) => {
  const n = new FakeNode(id.endsWith("-select") ? "select" : "div");
  n.id = id;
  byId[id] = n;
});

const store = {};
const bodyNode = new FakeNode("body");
const docEl = new FakeNode("html");
docEl.dataset.apiBase = "/v1";
docEl.dataset.defaultOrg = "acme";
docEl.dataset.defaultProject = "web";
const document = {
  documentElement: docEl,
  body: bodyNode,
  getElementById: (id) => byId[id] || null,
  createElement: (tag) => new FakeNode(tag),
  createElementNS: (_ns, tag) => new FakeNode(tag),
  createTextNode: (t) => { const n = new FakeNode("#text"); n._text = String(t); return n; },
  createDocumentFragment: () => new FakeNode("#fragment"),
  addEventListener: () => {},
  querySelector: (sel) => bodyNode.querySelector(sel),
  querySelectorAll: (sel) => bodyNode.querySelectorAll(sel),
};

const errors = [];
process.on("unhandledRejection", (err) => errors.push("UnhandledRejection: " + (err && err.stack || err)));
process.on("uncaughtException", (err) => { console.error("FATAL:", err && err.stack || err); process.exit(1); });

const windowObj = {
  document,
  innerWidth: 1440,
  location: { pathname: "/console/", search: "", hash: "", origin: baseUrl },
  history: { pushState: () => {}, replaceState: () => {} },
  localStorage: {
    getItem: (k) => (k in store ? store[k] : null),
    setItem: (k, v) => { store[k] = String(v); },
    removeItem: (k) => { delete store[k]; },
  },
  navigator: { clipboard: { writeText: async () => {} } },
  addEventListener: () => {},
  fetch: (url, opts = {}) => {
    if (String(url).includes("/v1/v1/")) errors.push("Double /v1/v1/ API prefix detected: " + url);
    const full = url.startsWith("http") ? url : baseUrl + url;
    const headers = Object.assign({ Authorization: "Bearer " + token }, opts.headers || {});
    return globalThis.fetch(full, Object.assign({}, opts, { headers }));
  },
  EventSource: class { constructor() {} addEventListener() {} close() {} },
  URL: { createObjectURL: () => "blob:fake", revokeObjectURL: () => {} },
  Blob: globalThis.Blob,
  setTimeout,
  clearTimeout,
  setInterval: () => 1,
  clearInterval: () => {},
};
windowObj.window = windowObj;

const context = vm.createContext(Object.assign({}, windowObj, {
  Node: FakeNode,
  console,
  URLSearchParams,
  encodeURIComponent,
  decodeURIComponent,
  JSON, Math, Date, Object, Array, String, Number, Boolean, RegExp, Set, Map, Error, Promise,
}));

// Expose internal console helpers for E2E verification without mutating shipped code
const src = fs.readFileSync(jsPath, "utf8") + "\n;globalThis.__E2E__ = { state, navigate, openResourceDrawer, openCommandPalette, openHelpDrawer, openLivePodDetailModal, openLivePodLogsModal, openLivePodExecModal, openLiveDeploymentLogsModal, openLiveWorkloadDetailModal, openLiveAppTimelineModal, openLiveArgocdDetailsModal, renderTrendChartCard, downloadLiveDiagnosticsSnapshot, downloadCsv, renderView, refreshCoreData, apiGet };\n";
vm.runInContext(src, context);

(async () => {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  await sleep(300);
  const api = context.__E2E__;
  if (!api || !api.state) throw new Error("Console did not initialize __E2E__ hooks");

  const views = [
    "overview", "directory", "resources", "topology", "firewalls", "vpn",
    "storage-drains", "vmware", "org-exit", "snapshots", "peerings", "hosts",
    "apps", "config-webhooks", "dev-studio", "ai-hub", "finops", "approvals",
    "keys", "compliance", "security-trust", "partner", "audit",
    "transparency", "regions", "docs", "recycle",
  ];
  const rendered = {};
  for (const v of views) {
    api.navigate(v);
    await sleep(90);
    const len = (byId["content"].textContent || "").trim().length;
    rendered[v] = len;
    if (len < 20) errors.push(`View ${v} rendered unexpectedly empty content (${len} chars)`);
  }

  // Test Resource Detail Drawer across all 5 tabs on a real seeded resource
  if (api.state.resources && api.state.resources.length > 0) {
    const res = api.state.resources[0];
    for (const tab of ["overview", "yaml", "tofu", "ops", "audit"]) {
      await api.openResourceDrawer(res, tab);
      await sleep(60);
      const dlen = (byId["drawer-root"].textContent || "").trim().length;
      if (dlen < 15) errors.push(`Drawer tab ${tab} rendered empty (${dlen} chars)`);
    }
  } else {
    errors.push("Expected at least 1 seeded resource in state.resources");
  }

  // Verify /v1 prefix normalization (apiGet('/v1/live/...') must NEVER double-prefix to /v1/v1/...)
  try {
    const invCheck = await api.apiGet("/v1/live/finops/invoices");
    if (!Array.isArray(invCheck.invoices)) errors.push("Expected /v1/live/finops/invoices to return invoices array");
    const waitForText = async (needle, timeoutMs = 2000) => {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        if (String(byId["content"].textContent || "").includes(needle)) return true;
        await sleep(30);
      }
      return String(byId["content"].textContent || "").includes(needle);
    };
    for (const ftab of ["live-metering", "rightsizing", "office-hours", "rate-card"]) {
      api.state.finopsTab = ftab;
      api.navigate("finops");
      await sleep(70);
    }
    await waitForText("vm-burstable-1");
    const rateCardText = byId["content"].textContent || "";
    if (!rateCardText.includes("Enterprise Rate Card") || !rateCardText.includes("vm-burstable-1")) {
      errors.push("Expected the FinOps Rate Card tab to render the rate card and its size prices");
    }
    // Exercise all 10 Live Cluster Ops tabs + Live IAM + 3 Audit modes + Live-enabled Overview cleanly
    const origMe = Object.assign({}, api.state.me);
    api.state.me = Object.assign({}, origMe, {
      live_k8s: true,
      live_vault: true,
      live_keycloak: true,
      live_gitlab: true,
    });
    api.navigate("overview");
    await waitForText("Live Sovereign Platform Control Plane");
    if (!String(byId["content"].textContent || "").includes("Live Sovereign Platform Control Plane")) {
      errors.push("Live-enabled overview did not render Live Sovereign Platform Control Plane card");
    }
    for (const ltab of ["apps360", "workloads", "cronjobs", "routing", "alerts", "cves", "datastores", "pipelines", "argocd", "backups", "db-access", "nodes"]) {
      api.state.liveTab = ltab;
      api.navigate("live-cluster");
      await sleep(50);
    }
    api.navigate("live-iam");
    await sleep(50);
    for (const amode of ["live", "project", "agents"]) {
      api.state.auditMode = amode;
      api.navigate("audit");
      await sleep(50);
    }
    for (const liveView of ["compliance", "security-trust", "config-webhooks", "topology", "hosts", "snapshots", "firewalls"]) {
      api.navigate(liveView);
      await sleep(50);
    }
    api.state.devTab = "api-explorer";
    api.navigate("dev-studio");
    await sleep(60);
    // Exercise live modals, live-aware Cmd+K, CSV exporter, and redacted diagnostic download helper
    api.openCommandPalette();
    await sleep(40);
    api.openLivePodDetailModal({ namespace: "apps-int", name: "demo-0", containers: ["app"] });
    await sleep(30);
    api.openLivePodLogsModal({ namespace: "apps-int", name: "demo-0", containers: ["app"] });
    await sleep(30);
    api.openLivePodExecModal({ namespace: "apps-int", name: "demo-0", containers: ["app"] });
    await sleep(20);
    await api.openLiveArgocdDetailsModal("swirl-cloud");
    await sleep(20);
    api.openLiveDeploymentLogsModal("apps-int", "demo-api");
    await sleep(20);
    await api.openLiveWorkloadDetailModal("apps-int", "deployment", "demo-api");
    await sleep(20);
    await api.openLiveAppTimelineModal("swirl-cloud");
    await sleep(20);
    api.renderTrendChartCard({ label: "CPU", unit: "%", color: "#e8650f", current: 42, min: 10, max: 60, avg: 35, points: [[1, 10], [2, 42], [3, 60]] });
    api.downloadCsv("test.csv", ["A", "B"], [["hello, \"world\"", 42]]);
    await api.downloadLiveDiagnosticsSnapshot();
    api.state.me = origMe;
  } catch (err) {
    errors.push(`Live Console tab E2E check failed: ${err.message}`);
  }

  // Exercise Command Palette, Contextual Help Drawer, and Guided Provisioner
  api.openCommandPalette();
  api.openHelpDrawer("overview");
  api.state.createOpen = true;
  for (const kind of ["vm", "postgres", "volume", "bucket", "network"]) {
    api.state.createKind = kind;
    api.navigate("resources");
    await sleep(30);
  }
  api.state.createOpen = false;

  if (errors.length) {
    console.error("E2E ERRORS:\n" + errors.join("\n"));
    process.exit(1);
  }
  console.log(JSON.stringify({ ok: true, views_verified: Object.keys(rendered).length, rendered }));
})().catch((err) => {
  console.error("ASYNC FATAL:", err && err.stack || err);
  process.exit(1);
});
"""


class CloudConsoleE2ETests(unittest.TestCase):
    def test_all_27_views_and_drawer_tabs_execute_cleanly_in_node(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node binary not installed")

        with tempfile.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            db_path = td / "cloud.db"
            console_dir = td / "console"
            docs_dir = td / "docs"
            docs_dir.mkdir()

            # Build docs/catalogues JSON so every studio loads real data
            docs_cm = sync_mod.build_docs_configmap()
            for fname, content in docs_cm["data"].items():
                (docs_dir / fname).write_text(content, encoding="utf-8")

            # Render console static assets
            r = subprocess.run(
                [sys.executable, str(ROOT / "scripts/render-cloud-console.py"), "--output", str(console_dir)],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(0, r.returncode)

            # Seed org/project + a Postgres resource in SQLite control plane
            plane = cp.CloudControlPlane(db_path)
            plane.create_resource(org_id="acme", project_id="web", kind="postgres", name="orders-db", size="pg-hobby-1", region="eu-west-1", actor="admin", role="admin")
            plane.reconcile_all()

            tokens = {"e2e-admin-tok": {"actor": "admin@example.eu", "role": "admin", "org_id": None, "project_id": None}}
            handler = cloud_api.make_handler(
                plane,
                tokens=tokens,
                rate_limiter=cloud_api.RateLimiter(max_requests=0),
                console_dir=console_dir,
                docs_dir=docs_dir,
            )
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                env = {
                    "PATH": "/usr/local/bin:/usr/bin:/bin",
                    "CONSOLE_BASE_URL": f"http://127.0.0.1:{port}",
                    "CONSOLE_TOKEN": "e2e-admin-tok",
                    "CONSOLE_JS_PATH": str(console_dir / "console.js"),
                }
                proc = subprocess.run(
                    [node, "-e", NODE_HARNESS],
                    env=env, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(0, proc.returncode, f"Node E2E failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}")
                out = json.loads(proc.stdout.strip().splitlines()[-1])
                self.assertTrue(out["ok"])
                self.assertEqual(27, out["views_verified"])

                # Verify HTTP gzip compression & ETag 304 caching on static console assets and OpenAPI JSON
                import gzip as _gzip  # noqa: PLC0415
                from urllib.error import HTTPError as _HTTPError  # noqa: PLC0415
                from urllib.request import Request as _Request, urlopen as _urlopen  # noqa: PLC0415

                raw_js_len = (console_dir / "console.js").stat().st_size
                with _urlopen(_Request(f"http://127.0.0.1:{port}/console/console.js", headers={"Accept-Encoding": "gzip"})) as r_js:
                    self.assertEqual("gzip", r_js.headers.get("Content-Encoding"))
                    etag = r_js.headers.get("ETag")
                    self.assertTrue(etag and etag.startswith('"'))
                    gz_body = r_js.read()
                    self.assertLess(len(gz_body) * 3, raw_js_len, "Expected >3x gzip compression on console.js")
                    self.assertEqual(raw_js_len, len(_gzip.decompress(gz_body)))

                with self.assertRaises(_HTTPError) as ctx304:
                    _urlopen(_Request(f"http://127.0.0.1:{port}/console/console.js", headers={"If-None-Match": etag}))
                self.assertEqual(304, ctx304.exception.code)

                with _urlopen(_Request(f"http://127.0.0.1:{port}/v1/openapi.json", headers={"Accept-Encoding": "gzip"})) as r_oa:
                    self.assertEqual("gzip", r_oa.headers.get("Content-Encoding"))
                    oa_doc = json.loads(_gzip.decompress(r_oa.read()).decode("utf-8"))
                    self.assertGreaterEqual(len(oa_doc.get("paths") or {}), 230)
            finally:
                server.shutdown()
                server.server_close()
                plane.close()


if __name__ == "__main__":
    unittest.main()
