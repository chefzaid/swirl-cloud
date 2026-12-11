#!/usr/bin/env python3
"""Zero-CDN, CSP-strict static Swirl Cloud Web Console generator (TODO §54, §56, §61).

Emits a self-contained static console bundle (index.html, console.css, console.js)
that drives the live /v1 HTTP API with zero external CDNs, zero trackers,
white-label branding inputs, and DOM-XSS-safe rendering (`textContent`).

Views included:
  - Project Resources & Quotas (/v1/projects/{org}/{project}/resources & /quotas)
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
    primary_color: str = "#0F4C81",
    api_base: str = "/v1",
) -> dict:
    if not HEX_RE.match(primary_color):
        raise ValueError(f"primary_color must be #RRGGBB, got {primary_color!r}")
    out = pathlib.Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    safe_brand = html.escape(brand_name)
    safe_api = html.escape(api_base.rstrip("/"))

    css = (
        f":root {{ --primary: {primary_color}; --bg: #f8fafc; --card: #ffffff; --text: #0f172a; --muted: #475569; }}\n"
        "body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }\n"
        "header { background: var(--primary); color: #fff; padding: 1rem 1.5rem; display: flex; justify-content: space-between; align-items: center; }\n"
        "main { max-width: 1120px; margin: 1.5rem auto; padding: 0 1rem; }\n"
        "nav { display: flex; gap: .5rem; flex-wrap: wrap; margin-bottom: 1rem; }\n"
        "button.tab { border: 1px solid #cbd5e1; background: var(--card); padding: .5rem .9rem; border-radius: 6px; cursor: pointer; font-weight: 600; }\n"
        "button.tab.active { background: var(--primary); color: #fff; border-color: var(--primary); }\n"
        "section.card { background: var(--card); border: 1px solid #e2e8f0; border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; }\n"
        ".controls { display: flex; gap: .5rem; flex-wrap: wrap; margin-bottom: 1rem; }\n"
        ".controls input { padding: .45rem .6rem; border: 1px solid #cbd5e1; border-radius: 6px; }\n"
        "table { width: 100%; border-collapse: collapse; font-size: .92rem; }\n"
        "th, td { border-bottom: 1px solid #e2e8f0; padding: .5rem; text-align: left; }\n"
        "pre.status { background: #f1f5f9; padding: .75rem; border-radius: 6px; overflow-x: auto; }\n"
    )

    js = (
        '"use strict";\n'
        'const API_BASE = document.documentElement.dataset.apiBase || "/v1";\n'
        'const tabs = ["resources", "agent-audit", "transparency", "price-promise", "regions"];\n'
        'function authHeaders() {\n'
        '  const tok = document.getElementById("token").value.trim();\n'
        '  return tok ? { Authorization: "Bearer " + tok } : {};\n'
        '}\n'
        'async function apiGet(path) {\n'
        '  const r = await fetch(API_BASE + path, { headers: authHeaders() });\n'
        '  const data = await r.json();\n'
        '  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));\n'
        '  return data;\n'
        '}\n'
        'function renderTable(container, headers, rows) {\n'
        '  container.textContent = "";\n'
        '  const tbl = document.createElement("table");\n'
        '  const thead = document.createElement("thead");\n'
        '  const trH = document.createElement("tr");\n'
        '  headers.forEach((h) => { const th = document.createElement("th"); th.textContent = h; trH.appendChild(th); });\n'
        '  thead.appendChild(trH);\n'
        '  tbl.appendChild(thead);\n'
        '  const tbody = document.createElement("tbody");\n'
        '  rows.forEach((row) => {\n'
        '    const tr = document.createElement("tr");\n'
        '    row.forEach((cell) => { const td = document.createElement("td"); td.textContent = String(cell ?? ""); tr.appendChild(td); });\n'
        '    tbody.appendChild(tr);\n'
        '  });\n'
        '  tbl.appendChild(tbody);\n'
        '  container.appendChild(tbl);\n'
        '}\n'
        'async function loadTab(tab) {\n'
        '  const org = document.getElementById("org").value.trim() || "demo";\n'
        '  const project = document.getElementById("project").value.trim() || "sandbox";\n'
        '  const view = document.getElementById("view");\n'
        '  view.textContent = "Loading...";\n'
        '  try {\n'
        '    if (tab === "resources") {\n'
        '      const res = await apiGet(`/projects/${encodeURIComponent(org)}/${encodeURIComponent(project)}/resources`);\n'
        '      renderTable(view, ["ID", "Kind", "Name", "Size", "Region", "State", "EUR/mo"],\n'
        '        (res.items || []).map((x) => [x.id, x.kind, x.name, x.size, x.region, x.actual_state, x.monthly_eur]));\n'
        '    } else if (tab === "agent-audit") {\n'
        '      const res = await apiGet(`/projects/${encodeURIComponent(org)}/${encodeURIComponent(project)}/events?role=agent`);\n'
        '      renderTable(view, ["Timestamp", "Actor", "Action", "Result", "Reason"],\n'
        '        (res.items || []).map((e) => [e.timestamp, e.actor, e.action, e.result, e.reason]));\n'
        '    } else if (tab === "transparency") {\n'
        '      const doc = await apiGet(`/orgs/${encodeURIComponent(org)}/transparency-log`);\n'
        '      renderTable(view, ["Seq", "Timestamp", "Operator", "Action", "Target", "Ticket/Reason", "Hash"],\n'
        '        (doc.entries || []).map((e) => [e.seq, e.timestamp, e.operator, e.action, e.target_resource, e.reason_or_ticket, String(e.entry_hash || "").slice(0, 12)]));\n'
        '    } else if (tab === "price-promise") {\n'
        '      const pp = await apiGet("/price-promise");\n'
        '      const rows = Object.entries(pp.history || {}).map(([k, v]) => [k, v[v.length - 1].monthlyEur, v[v.length - 1].effectiveDate, v[v.length - 1].note]);\n'
        '      renderTable(view, ["Size", "EUR/mo", "Effective Date", "Note"], rows);\n'
        '    } else if (tab === "regions") {\n'
        '      const rg = await apiGet("/regions");\n'
        '      const rows = Object.entries(rg.regions || {}).map(([k, v]) => [k, v.name, v.country, v.secnumcloud_qualified ? "SecNumCloud Partner" : "EU Sovereign"]);\n'
        '      renderTable(view, ["Region ID", "Location", "Country", "Qualification"], rows);\n'
        '    }\n'
        '  } catch (err) {\n'
        '    const pre = document.createElement("pre");\n'
        '    pre.className = "status";\n'
        '    pre.textContent = "Error: " + err.message;\n'
        '    view.textContent = "";\n'
        '    view.appendChild(pre);\n'
        '  }\n'
        '}\n'
        'document.querySelectorAll("button.tab").forEach((btn) => {\n'
        '  btn.addEventListener("click", () => {\n'
        '    document.querySelectorAll("button.tab").forEach((b) => b.classList.remove("active"));\n'
        '    btn.classList.add("active");\n'
        '    loadTab(btn.dataset.tab);\n'
        '  });\n'
        '});\n'
        'loadTab("price-promise");\n'
    )

    index_html = (
        '<!doctype html>\n'
        f'<html lang="en" data-api-base="{safe_api}">\n'
        '<head>\n'
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width,initial-scale=1">\n'
        '  <meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'; style-src \'self\'; connect-src \'self\' http://127.0.0.1:* http://localhost:*; object-src \'none\'; base-uri \'none\'">\n'
        f'  <title>{safe_brand} Console</title>\n'
        '  <link rel="stylesheet" href="./console.css">\n'
        '</head>\n'
        '<body>\n'
        f'  <header><strong>{safe_brand}</strong><span>Self-Hosted Sovereign Console</span></header>\n'
        '  <main>\n'
        '    <section class="card controls">\n'
        '      <input id="org" placeholder="Organization (e.g. demo)" value="demo">\n'
        '      <input id="project" placeholder="Project (e.g. sandbox)" value="sandbox">\n'
        '      <input id="token" type="password" placeholder="API Key or Keycloak OIDC JWT (kept in memory only)">\n'
        '    </section>\n'
        '    <nav>\n'
        '      <button class="tab" data-tab="resources">Resources</button>\n'
        '      <button class="tab" data-tab="agent-audit">Agent Actions</button>\n'
        '      <button class="tab" data-tab="transparency">Operator Transparency Log</button>\n'
        '      <button class="tab active" data-tab="price-promise">Price Promise</button>\n'
        '      <button class="tab" data-tab="regions">EU Regions</button>\n'
        '    </nav>\n'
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
        "files": ["index.html", "console.css", "console.js"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="Output directory for static console bundle")
    parser.add_argument("--brand-name", default="Swirl Cloud")
    parser.add_argument("--primary-color", default="#0F4C81")
    parser.add_argument("--api-base", default="/v1")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    res = render_console_bundle(
        args.output,
        brand_name=args.brand_name,
        primary_color=args.primary_color,
        api_base=args.api_base,
    )
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(f"Rendered {res['brandName']} console to {res['outputDir']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
