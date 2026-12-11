#!/usr/bin/env python3
"""Read-only ISO/IEC 27001 / NIS2 / DORA Auditor's Room & Governance Registers (TODO §65).

Assembles the non-infrastructure half of an audit (versioned policy acceptances,
people joiner/leaver compliance, supplier register, risk register) alongside all 27
mapped controls from `k8s/files/compliance-controls.yaml` into a zero-CDN, strictly
HTML-escaped read-only Auditor's Room bundle with a SHA-256 manifest.
"""

from __future__ import annotations

from datetime import date
import hashlib
import html
import json
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CATALOG_PATH = ROOT / "k8s/files/compliance-controls.yaml"


class AuditorRoomError(ValueError):
    pass


def load_control_catalog(path: str | Path = DEFAULT_CATALOG_PATH) -> dict:
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    data = yaml.safe_load(raw) if yaml is not None else json.loads(raw)
    if not isinstance(data, dict) or not data.get("controls"):
        raise AuditorRoomError(f"Invalid control catalog at {p}")
    return data


def evaluate_governance_registers(
    *,
    as_of: str,
    policies: list[dict],
    people: dict,
    suppliers: list[dict],
    risks: list[dict],
) -> dict:
    """Validate policy acceptance, JML SLAs, supplier reviews, and risk ownership."""
    ref_date = date.fromisoformat(as_of)
    findings: list[str] = []

    policy_rows = []
    for pol in policies:
        total = int(pol.get("total_staff", 0))
        accepted = int(pol.get("accepted_staff", 0))
        if total <= 0 or accepted < 0 or accepted > total:
            raise AuditorRoomError(f"Invalid acceptance counts on policy {pol.get('id')!r}")
        rate = round(accepted / total, 4)
        if rate < 1.0:
            findings.append(f"Policy {pol['id']} v{pol['version']} acceptance at {rate:.0%} (<100%)")
        policy_rows.append(
            {
                "id": str(pol["id"]),
                "title": str(pol["title"]),
                "version": str(pol["version"]),
                "approved_by": str(pol.get("approved_by", "")),
                "acceptance_rate": rate,
            }
        )

    leaver_sla_hours = float(people.get("leaver_revocation_sla_hours", 4.0))
    max_observed = float(people.get("max_observed_leaver_hours", 0.0))
    joiners_trained_pct = float(people.get("joiners_trained_pct", 100.0))
    if max_observed > leaver_sla_hours:
        findings.append(
            f"Leaver revocation exceeded SLA: max {max_observed}h > target {leaver_sla_hours}h"
        )
    if joiners_trained_pct < 100.0:
        findings.append(f"Joiner security training incomplete ({joiners_trained_pct:.1f}%)")

    supplier_rows = []
    for sup in suppliers:
        due = date.fromisoformat(str(sup["review_due_date"]))
        overdue = due < ref_date
        if overdue:
            findings.append(f"Supplier review overdue: {sup['name']} (due {due.isoformat()})")
        supplier_rows.append(
            {
                "name": str(sup["name"]),
                "data_class": str(sup.get("data_class", "internal")),
                "certificate": str(sup.get("certificate", "none")),
                "review_due_date": due.isoformat(),
                "overdue": overdue,
            }
        )

    risk_rows = []
    for r in risks:
        owner = str(r.get("owner", "")).strip()
        due = date.fromisoformat(str(r["review_due_date"]))
        overdue = due < ref_date
        if not owner:
            findings.append(f"Risk {r['id']} has no assigned owner")
        if overdue:
            findings.append(f"Risk review overdue: {r['id']} (due {due.isoformat()})")
        risk_rows.append(
            {
                "id": str(r["id"]),
                "title": str(r["title"]),
                "owner": owner,
                "treatment": str(r.get("treatment", "mitigate")),
                "review_due_date": due.isoformat(),
                "overdue": overdue,
            }
        )

    return {
        "as_of": ref_date.isoformat(),
        "audit_ready": not findings,
        "findings": findings,
        "policies": policy_rows,
        "people": {
            "joiners_trained_pct": joiners_trained_pct,
            "leaver_revocation_sla_hours": leaver_sla_hours,
            "max_observed_leaver_hours": max_observed,
        },
        "suppliers": supplier_rows,
        "risks": risk_rows,
    }


def render_auditor_room(
    *,
    output_dir: str | Path,
    organization: str,
    framework: str = "iso27001",
    as_of: str,
    policies: list[dict],
    people: dict,
    suppliers: list[dict],
    risks: list[dict],
    qa_portal_url: str = "https://support.example.eu/auditor-qa",
    catalog_path: str | Path = DEFAULT_CATALOG_PATH,
) -> dict:
    """Build a zero-CDN read-only Auditor's Room HTML + JSON bundle with SHA-256 manifest."""
    if not qa_portal_url.startswith("https://"):
        raise AuditorRoomError("qa_portal_url must use https://")

    catalog = load_control_catalog(catalog_path)
    frameworks = catalog.get("frameworks") or {}
    if framework not in frameworks:
        raise AuditorRoomError(f"Unknown framework {framework!r}; available: {sorted(frameworks)}")

    gov = evaluate_governance_registers(
        as_of=as_of, policies=policies, people=people, suppliers=suppliers, risks=risks
    )

    mapped_controls = []
    for ctrl in catalog["controls"]:
        reqs = (ctrl.get("frameworks") or {}).get(framework) or []
        if reqs:
            mapped_controls.append(
                {
                    "id": ctrl["id"],
                    "title": ctrl["title"],
                    "requirements": [str(x) for x in reqs],
                    "automated_checks": len(ctrl.get("checks") or []),
                    "manual_evidence": list(ctrl.get("manual") or []),
                }
            )

    bundle = {
        "organization": organization,
        "framework": framework,
        "framework_name": frameworks[framework],
        "read_only": True,
        "qa_portal_url": qa_portal_url,
        "governance": gov,
        "controls_count": len(mapped_controls),
        "controls": mapped_controls,
    }

    esc = html.escape
    ctrl_rows = "\n".join(
        f"<tr><td><code>{esc(c['id'])}</code></td><td>{esc(c['title'])}</td>"
        f"<td>{esc(', '.join(c['requirements']))}</td><td>{c['automated_checks']}</td></tr>"
        for c in mapped_controls
    )
    pol_rows = "\n".join(
        f"<tr><td>{esc(p['title'])}</td><td>{esc(p['version'])}</td><td>{p['acceptance_rate']:.0%}</td></tr>"
        for p in gov["policies"]
    )
    finding_items = (
        "".join(f"<li>{esc(f)}</li>" for f in gov["findings"])
        if gov["findings"]
        else "<li>None — all governance registers current.</li>"
    )

    html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Auditor Room — {esc(organization)} ({esc(frameworks[framework])})</title>
<style>body{{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#111}}table{{width:100%;border-collapse:collapse;margin:1rem 0}}th,td{{border:1px solid #ddd;padding:.5rem;text-align:left}}.badge{{display:inline-block;padding:.2rem .6rem;background:#eef;border-radius:4px;font-weight:600}}</style>
</head>
<body>
<h1>{esc(organization)} — Read-Only Auditor Room</h1>
<p><span class="badge">READ-ONLY</span> Framework: <strong>{esc(frameworks[framework])}</strong> | As of: <code>{esc(gov['as_of'])}</code> | Audit ready: <strong>{esc(str(gov['audit_ready']))}</strong></p>
<p>Auditor questions: <a href="{esc(qa_portal_url)}">{esc(qa_portal_url)}</a></p>
<h2>Governance Findings</h2>
<ul>{finding_items}</ul>
<h2>Policy Library</h2>
<table><thead><tr><th>Policy</th><th>Version</th><th>Staff Acceptance</th></tr></thead><tbody>{pol_rows}</tbody></table>
<h2>Mapped Controls ({len(mapped_controls)})</h2>
<table><thead><tr><th>Control ID</th><th>Title</th><th>Requirements</th><th>Automated Checks</th></tr></thead><tbody>{ctrl_rows}</tbody></table>
</body>
</html>
"""

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    html_path = out / "index.html"
    json_path = out / "auditor-room.json"
    html_path.write_text(html_doc, encoding="utf-8")
    json_bytes = (json.dumps(bundle, indent=2, sort_keys=True) + "\n").encode("utf-8")
    json_path.write_bytes(json_bytes)

    manifest = {
        "as_of": gov["as_of"],
        "framework": framework,
        "files": {
            "index.html": hashlib.sha256(html_path.read_bytes()).hexdigest(),
            "auditor-room.json": hashlib.sha256(json_bytes).hexdigest(),
        },
    }
    (out / "MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"bundle": bundle, "manifest": manifest, "output_dir": str(out)}
