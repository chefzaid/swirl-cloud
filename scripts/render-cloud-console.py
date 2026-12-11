#!/usr/bin/env python3
"""Zero-CDN, CSP-strict static Swirl Cloud Web Console generator (TODO §54, §56, §61).

Emits a self-contained static console bundle (index.html, console.css, console.js)
that drives the live /v1 HTTP API with zero external CDNs, zero trackers,
white-label branding inputs, EN/FR i18n, automatic Keycloak ForwardAuth session
detection (/v1/me), interactive VM/VPC/DB/K8s/bucket spawning with pre-order EUR
price display, and DOM-XSS-safe rendering (`textContent`).

Views included:
  - Resources, Quotas & Interactive Provisioner (/v1/projects/{org}/{project}/resources & /quotas)
  - Agent Actions Audit Trail (/v1/projects/{org}/{project}/events?role=agent)
  - Operator Transparency Log (/v1/orgs/{org}/transparency-log)
  - Published Price Promise & Sizes (/v1/sizes & /v1/price-promise)
  - Sovereign EU Regions (/v1/regions)
"""

from __future__ import annotations

import argparse
import html
import json
import pathlib
import re

HEX_RE = re.compile(r"^#[0-9a-fA-F]{6}$")


def render_console_bundle(
    output_dir: str | pathlib.Path,
    *,
    brand_name: str = "Swirl Cloud",
    primary_color: str = "#5b21b6",
    api_base: str = "/v1",
    default_org: str = "demo",
    default_project: str = "sandbox",
    lang: str = "en",
) -> dict:
    if not HEX_RE.match(primary_color):
        raise ValueError(f"primary_color must be #RRGGBB, got {primary_color!r}")
    if lang not in ("en", "fr"):
        raise ValueError(f"lang must be 'en' or 'fr', got {lang!r}")
    out = pathlib.Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    safe_brand = html.escape(brand_name)
    safe_api = html.escape(api_base.rstrip("/"))
    safe_org = html.escape(default_org)
    safe_proj = html.escape(default_project)

    css = (
        f":root {{ --primary: {primary_color}; --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #f8fafc; --muted: #94a3b8; --ok: #10b981; --warn: #f59e0b; --err: #ef4444; }}\n"
        "@media (prefers-color-scheme: light) { :root { --bg: #f8fafc; --card: #ffffff; --border: #e2e8f0; --text: #0f172a; --muted: #475569; } }\n"
        "body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }\n"
        "header { background: var(--primary); color: #fff; padding: 1rem 1.5rem; display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }\n"
        ".hdr-meta { display: flex; align-items: center; gap: .75rem; font-size: .9rem; }\n"
        "main { max-width: 1180px; margin: 1.5rem auto; padding: 0 1rem; }\n"
        "nav { display: flex; gap: .5rem; flex-wrap: wrap; margin-bottom: 1rem; }\n"
        "button.tab, button.btn { border: 1px solid var(--border); background: var(--card); color: var(--text); padding: .5rem .9rem; border-radius: 6px; cursor: pointer; font-weight: 600; }\n"
        "button.tab.active, button.btn-primary { background: var(--primary); color: #fff; border-color: var(--primary); }\n"
        "button.btn-sm { padding: .25rem .55rem; font-size: .82rem; margin-right: .3rem; }\n"
        "button.btn-danger { border-color: var(--err); color: var(--err); }\n"
        "section.card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; }\n"
        ".controls, .form-grid { display: flex; gap: .6rem; flex-wrap: wrap; align-items: center; }\n"
        ".controls input, .form-grid input, .form-grid select { padding: .45rem .6rem; border: 1px solid var(--border); border-radius: 6px; background: var(--bg); color: var(--text); }\n"
        ".quota-bar { display: flex; gap: 1rem; flex-wrap: wrap; font-size: .88rem; color: var(--muted); margin-bottom: .75rem; }\n"
        ".price-preview { font-weight: 700; color: var(--ok); padding: .35rem .65rem; border: 1px solid var(--border); border-radius: 6px; }\n"
        "table { width: 100%; border-collapse: collapse; font-size: .9rem; }\n"
        "th, td { border-bottom: 1px solid var(--border); padding: .5rem; text-align: left; }\n"
        "pre.status { background: var(--bg); border: 1px solid var(--border); padding: .75rem; border-radius: 6px; overflow-x: auto; font-size: .85rem; }\n"
        ".hidden { display: none; }\n"
    )

    js = r'''"use strict";
const API_BASE = document.documentElement.dataset.apiBase || "/v1";
const I18N = {
  en: {
    subtitle: "Self-Hosted Sovereign Cloud Console",
    tabResources: "Resources & Create",
    tabAgent: "Agent Actions",
    tabTransparency: "Operator Transparency Log",
    tabPrice: "Price Promise",
    tabRegions: "EU Regions",
    spawnTitle: "Spawn Cloud Resource",
    createBtn: "Create Resource",
    priceLabel: "Fixed price",
    perMonth: "EUR/mo",
    signedIn: "Signed in",
    tokenFallback: "Keycloak SSO active (optional API key override)",
    loading: "Loading...",
    created: "Created",
    start: "Start",
    stop: "Stop",
    yaml: "YAML",
    del: "Delete",
  },
  fr: {
    subtitle: "Console Cloud Souverain Auto-Hébergé",
    tabResources: "Ressources & Créer",
    tabAgent: "Actions Agents IA",
    tabTransparency: "Journal de Transparence",
    tabPrice: "Promesse Tarifaire",
    tabRegions: "Régions UE",
    spawnTitle: "Créer une Ressource Cloud",
    createBtn: "Créer la Ressource",
    priceLabel: "Prix fixe",
    perMonth: "EUR/mois",
    signedIn: "Connecté",
    tokenFallback: "SSO Keycloak actif (clé API optionnelle)",
    loading: "Chargement...",
    created: "Créé",
    start: "Démarrer",
    stop: "Arrêter",
    yaml: "YAML",
    del: "Supprimer",
  },
};

let currentLang = document.documentElement.lang === "fr" ? "fr" : "en";
const urlLang = new URLSearchParams(window.location.search).get("lang");
if (urlLang === "fr" || urlLang === "en") currentLang = urlLang;

let activeTab = "resources";
let sizesCache = {};
let regionsCache = {};

function t(key) { return (I18N[currentLang] || I18N.en)[key] || key; }

function applyLang() {
  document.documentElement.lang = currentLang;
  document.getElementById("subtitle").textContent = t("subtitle");
  document.getElementById("lang-toggle").textContent = currentLang === "en" ? "FR" : "EN";
  document.querySelector('[data-tab="resources"]').textContent = t("tabResources");
  document.querySelector('[data-tab="agent-audit"]').textContent = t("tabAgent");
  document.querySelector('[data-tab="transparency"]').textContent = t("tabTransparency");
  document.querySelector('[data-tab="price-promise"]').textContent = t("tabPrice");
  document.querySelector('[data-tab="regions"]').textContent = t("tabRegions");
  document.getElementById("spawn-heading").textContent = t("spawnTitle");
  document.getElementById("btn-create").textContent = t("createBtn");
  updatePricePreview();
}

function authHeaders(extra) {
  const h = Object.assign({}, extra || {});
  const tok = document.getElementById("token").value.trim();
  if (tok) h.Authorization = "Bearer " + tok;
  return h;
}

async function apiRequest(method, path, body, extraHeaders) {
  const opts = { method, headers: authHeaders(extraHeaders), credentials: "same-origin" };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const r = await fetch(API_BASE + path, opts);
  const data = await r.json();
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}

function apiGet(path) { return apiRequest("GET", path); }

function showStatus(msg) {
  const el = document.getElementById("action-status");
  el.textContent = msg;
  el.classList.toggle("hidden", !msg);
}

function renderTable(container, headers, rows) {
  container.textContent = "";
  const tbl = document.createElement("table");
  const thead = document.createElement("thead");
  const trH = document.createElement("tr");
  headers.forEach((h) => { const th = document.createElement("th"); th.textContent = h; trH.appendChild(th); });
  thead.appendChild(trH);
  tbl.appendChild(thead);
  const tbody = document.createElement("tbody");
  rows.forEach((row) => {
    const tr = document.createElement("tr");
    row.forEach((cell) => {
      const td = document.createElement("td");
      if (cell instanceof Node) td.appendChild(cell);
      else td.textContent = String(cell ?? "");
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  });
  tbl.appendChild(tbody);
  container.appendChild(tbl);
}

function currentScope() {
  const org = document.getElementById("org").value.trim() || "demo";
  const project = document.getElementById("project").value.trim() || "sandbox";
  return { org, project, base: `/projects/${encodeURIComponent(org)}/${encodeURIComponent(project)}` };
}

function populateSizesForKind() {
  const kind = document.getElementById("res-kind").value;
  const sel = document.getElementById("res-size");
  sel.textContent = "";
  const list = sizesCache[kind] || [{ name: "standard", monthlyEur: 0 }];
  list.forEach((entry) => {
    const opt = document.createElement("option");
    opt.value = entry.name;
    opt.dataset.eur = String(entry.monthlyEur ?? 0);
    opt.textContent = `${entry.name} (${Number(entry.monthlyEur ?? 0).toFixed(2)} ${t("perMonth")})`;
    sel.appendChild(opt);
  });
  document.getElementById("res-cidr").classList.toggle("hidden", kind !== "network");
  document.getElementById("res-image").classList.toggle("hidden", kind !== "vm");
  updatePricePreview();
}

function updatePricePreview() {
  const sel = document.getElementById("res-size");
  const opt = sel.options[sel.selectedIndex];
  const eur = opt ? Number(opt.dataset.eur || 0) : 0;
  document.getElementById("price-preview").textContent = `${t("priceLabel")}: ${eur.toFixed(2)} ${t("perMonth")}`;
}

async function initCatalogueAndSession() {
  try {
    const [sz, rg] = await Promise.all([apiGet("/sizes"), apiGet("/regions")]);
    sizesCache = sz.sizes || {};
    regionsCache = rg.regions || {};
    const regSel = document.getElementById("res-region");
    regSel.textContent = "";
    Object.entries(regionsCache).forEach(([rid, meta]) => {
      const opt = document.createElement("option");
      opt.value = rid;
      opt.textContent = `${rid} (${meta.name})`;
      regSel.appendChild(opt);
    });
    populateSizesForKind();
  } catch (_) {
    populateSizesForKind();
  }
  try {
    const me = await apiGet("/me");
    document.getElementById("session-badge").textContent = `${t("signedIn")}: ${me.actor} (${me.role})`;
    if (me.auth_mode === "forward-auth") {
      document.getElementById("token").placeholder = t("tokenFallback");
    }
  } catch (_) {
    document.getElementById("session-badge").textContent = "";
  }
}

async function runResourceAction(resId, action) {
  const { base } = currentScope();
  try {
    if (action === "yaml") {
      const doc = await apiGet(`${base}/resources/${encodeURIComponent(resId)}/manifests`);
      showStatus(doc.yaml || "");
      return;
    }
    if (action === "delete") {
      await apiRequest("DELETE", `${base}/resources/${encodeURIComponent(resId)}`);
    } else {
      await apiRequest("POST", `${base}/resources/${encodeURIComponent(resId)}/${action}`, {});
    }
    await apiRequest("POST", `${base}/reconcile`, {});
    showStatus(`${resId}: ${action} OK`);
    await loadTab("resources");
  } catch (err) {
    showStatus("Error: " + err.message);
  }
}

function makeActionCell(resId, kind) {
  const wrap = document.createElement("span");
  if (kind === "vm") {
    [["start", t("start")], ["stop", t("stop")]].forEach(([act, label]) => {
      const b = document.createElement("button");
      b.className = "btn btn-sm";
      b.type = "button";
      b.textContent = label;
      b.addEventListener("click", () => runResourceAction(resId, act));
      wrap.appendChild(b);
    });
  }
  const y = document.createElement("button");
  y.className = "btn btn-sm";
  y.type = "button";
  y.textContent = t("yaml");
  y.addEventListener("click", () => runResourceAction(resId, "yaml"));
  wrap.appendChild(y);

  const d = document.createElement("button");
  d.className = "btn btn-sm btn-danger";
  d.type = "button";
  d.textContent = t("del");
  d.addEventListener("click", () => runResourceAction(resId, "delete"));
  wrap.appendChild(d);
  return wrap;
}

async function loadTab(tab) {
  activeTab = tab;
  const { org, base } = currentScope();
  const view = document.getElementById("view");
  const spawnCard = document.getElementById("spawn-card");
  spawnCard.classList.toggle("hidden", tab !== "resources");
  view.textContent = t("loading");
  try {
    if (tab === "resources") {
      const [res, quota] = await Promise.all([apiGet(`${base}/resources`), apiGet(`${base}/quotas`)]);
      const qb = document.getElementById("quota-bar");
      const u = quota.used || {};
      const l = quota.limits || {};
      qb.textContent = `vCPU: ${u.vcpu ?? 0}/${l.vcpu ?? 0} | RAM: ${u.memory_mib ?? 0}/${l.memory_mib ?? 0} MiB | Volumes: ${u.volume_gib ?? 0}/${l.volume_gib ?? 0} GiB | Spend: ${Number(u.monthly_eur ?? 0).toFixed(2)}/${Number(l.monthly_ceiling_eur ?? 0).toFixed(2)} ${t("perMonth")}`;
      renderTable(view, ["ID", "Kind", "Name", "Size", "Region", "State", "EUR/mo", "Actions"],
        (res.items || []).map((x) => [x.id, x.kind, x.name, x.size, x.region, x.actual_state, x.monthly_eur, makeActionCell(x.id, x.kind)]));
    } else if (tab === "agent-audit") {
      const res = await apiGet(`${base}/events?role=agent`);
      renderTable(view, ["Timestamp", "Actor", "Action", "Result", "Reason"],
        (res.items || []).map((e) => [e.timestamp, e.actor, e.action, e.result, e.reason]));
    } else if (tab === "transparency") {
      const doc = await apiGet(`/orgs/${encodeURIComponent(org)}/transparency-log`);
      renderTable(view, ["Seq", "Timestamp", "Operator", "Action", "Target", "Ticket/Reason", "Hash"],
        (doc.entries || []).map((e) => [e.seq, e.timestamp, e.operator, e.action, e.target_resource, e.reason_or_ticket, String(e.entry_hash || "").slice(0, 12)]));
    } else if (tab === "price-promise") {
      const pp = await apiGet("/price-promise");
      const rows = Object.entries(pp.history || {}).map(([k, v]) => [k, v[v.length - 1].monthlyEur, v[v.length - 1].effectiveDate, v[v.length - 1].note]);
      renderTable(view, ["Size", "EUR/mo", "Effective Date", "Note"], rows);
    } else if (tab === "regions") {
      const rg = await apiGet("/regions");
      const rows = Object.entries(rg.regions || {}).map(([k, v]) => [k, v.name, v.country, v.secnumcloud_qualified ? "SecNumCloud Partner" : "EU Sovereign"]);
      renderTable(view, ["Region ID", "Location", "Country", "Qualification"], rows);
    }
  } catch (err) {
    const pre = document.createElement("pre");
    pre.className = "status";
    pre.textContent = "Error: " + err.message;
    view.textContent = "";
    view.appendChild(pre);
  }
}

document.getElementById("spawn-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const { base } = currentScope();
  const kind = document.getElementById("res-kind").value;
  const name = document.getElementById("res-name").value.trim();
  const size = document.getElementById("res-size").value;
  const region = document.getElementById("res-region").value || "eu-west-1";
  const spec = {};
  if (kind === "network") {
    const cidr = document.getElementById("res-cidr").value.trim();
    if (cidr) spec.cidr = cidr;
  }
  if (kind === "vm") {
    const img = document.getElementById("res-image").value.trim();
    if (img) spec.image = img;
  }
  try {
    const idem = `console-${kind}-${name}-${Date.now()}`;
    const created = await apiRequest(
      "POST",
      `${base}/resources`,
      { kind, name, size, region, spec, reconcile: true },
      { "Idempotency-Key": idem },
    );
    showStatus(`${t("created")}: ${created.resource.id} (${created.resource.kind} / ${created.resource.actual_state})`);
    document.getElementById("res-name").value = "";
    await loadTab("resources");
  } catch (err) {
    showStatus("Error: " + err.message);
  }
});

document.getElementById("res-kind").addEventListener("change", populateSizesForKind);
document.getElementById("res-size").addEventListener("change", updatePricePreview);
document.getElementById("lang-toggle").addEventListener("click", () => {
  currentLang = currentLang === "en" ? "fr" : "en";
  applyLang();
  populateSizesForKind();
  loadTab(activeTab);
});
document.querySelectorAll("button.tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("button.tab").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    loadTab(btn.dataset.tab);
  });
});

applyLang();
initCatalogueAndSession().then(() => loadTab("resources"));
'''

    index_html = (
        '<!doctype html>\n'
        f'<html lang="{lang}" data-api-base="{safe_api}">\n'
        '<head>\n'
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width,initial-scale=1">\n'
        '  <meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'; style-src \'self\'; connect-src \'self\' http://127.0.0.1:* http://localhost:*; object-src \'none\'; base-uri \'none\'">\n'
        f'  <title>{safe_brand} Console</title>\n'
        '  <link rel="stylesheet" href="./console.css">\n'
        '</head>\n'
        '<body>\n'
        f'  <header><strong>{safe_brand}</strong><div class="hdr-meta"><span id="subtitle">Self-Hosted Sovereign Cloud Console</span><span id="session-badge"></span><button id="lang-toggle" class="btn btn-sm" type="button">FR</button></div></header>\n'
        '  <main>\n'
        '    <section class="card controls">\n'
        f'      <input id="org" placeholder="Organization (e.g. demo)" value="{safe_org}">\n'
        f'      <input id="project" placeholder="Project (e.g. sandbox)" value="{safe_proj}">\n'
        '      <input id="token" type="password" placeholder="API Key or Keycloak OIDC JWT (kept in memory only)">\n'
        '    </section>\n'
        '    <nav>\n'
        '      <button class="tab active" data-tab="resources">Resources &amp; Create</button>\n'
        '      <button class="tab" data-tab="agent-audit">Agent Actions</button>\n'
        '      <button class="tab" data-tab="transparency">Operator Transparency Log</button>\n'
        '      <button class="tab" data-tab="price-promise">Price Promise</button>\n'
        '      <button class="tab" data-tab="regions">EU Regions</button>\n'
        '    </nav>\n'
        '    <section id="spawn-card" class="card">\n'
        '      <h3 id="spawn-heading">Spawn Cloud Resource</h3>\n'
        '      <div id="quota-bar" class="quota-bar"></div>\n'
        '      <form id="spawn-form" class="form-grid">\n'
        '        <select id="res-kind">\n'
        '          <option value="vm">Virtual Machine (KubeVirt)</option>\n'
        '          <option value="network">Private VPC (Kube-OVN)</option>\n'
        '          <option value="volume">Block Volume</option>\n'
        '          <option value="postgres">Managed PostgreSQL (CNPG)</option>\n'
        '          <option value="kubernetes">Managed Kubernetes (Kamaji)</option>\n'
        '          <option value="bucket">S3 Bucket</option>\n'
        '          <option value="valkey">Managed Valkey</option>\n'
        '          <option value="clickhouse">Managed ClickHouse</option>\n'
        '          <option value="runner">VM CI Runner</option>\n'
        '          <option value="loadbalancer">Load Balancer</option>\n'
        '          <option value="public_ip">Public IP (OvnEip)</option>\n'
        '        </select>\n'
        '        <input id="res-name" required placeholder="Resource name (e.g. app-vm-01)">\n'
        '        <select id="res-size"></select>\n'
        '        <select id="res-region"></select>\n'
        '        <input id="res-cidr" class="hidden" placeholder="CIDR (e.g. 10.60.0.0/24)">\n'
        '        <input id="res-image" placeholder="VM Image (e.g. ubuntu-24.04-lts)" value="ubuntu-24.04-lts">\n'
        '        <span id="price-preview" class="price-preview"></span>\n'
        '        <button id="btn-create" class="btn btn-primary" type="submit">Create Resource</button>\n'
        '      </form>\n'
        '      <pre id="action-status" class="status hidden"></pre>\n'
        '    </section>\n'
        '    <section class="card"><div id="view"></div></section>\n'
        '  </main>\n'
        '  <script src="./console.js"></script>\n'
        '</body>\n'
        '</html>\n'
    )

    (out / "index.html").write_text(index_html, encoding="utf-8")
    (out / "console.css").write_text(css, encoding="utf-8")
    (out / "console.js").write_text(js, encoding="utf-8")
    return {
        "outputDir": str(out),
        "brandName": brand_name,
        "apiBase": api_base,
        "lang": lang,
        "files": ["index.html", "console.css", "console.js"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="Output directory for static console bundle")
    parser.add_argument("--brand-name", default="Swirl Cloud")
    parser.add_argument("--primary-color", default="#5b21b6")
    parser.add_argument("--api-base", default="/v1")
    parser.add_argument("--default-org", default="demo")
    parser.add_argument("--default-project", default="sandbox")
    parser.add_argument("--lang", choices=("en", "fr"), default="en")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    res = render_console_bundle(
        args.output,
        brand_name=args.brand_name,
        primary_color=args.primary_color,
        api_base=args.api_base,
        default_org=args.default_org,
        default_project=args.default_project,
        lang=args.lang,
    )
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(f"Rendered {res['brandName']} console to {res['outputDir']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
