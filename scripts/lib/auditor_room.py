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
import math
import os
from pathlib import Path
import re
from urllib.parse import urlparse

try:
    import yaml
except ImportError:
    yaml = None

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CATALOG_PATH = ROOT / "k8s/files/compliance-controls.yaml"


class AuditorRoomError(ValueError):
    pass


def _safe_write_bytes(path: Path, data: bytes) -> None:
    if path.is_symlink():
        raise AuditorRoomError(f"Refusing to write Auditor's Room artifact through symlink: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def load_control_catalog(path: str | Path = DEFAULT_CATALOG_PATH) -> dict:
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    data = yaml.safe_load(raw) if yaml is not None else json.loads(raw)
    if not isinstance(data, dict) or not data.get("controls"):
        raise AuditorRoomError(f"Invalid control catalog at {p}")
    return data


def _finite_metric(raw, label: str, *, lo: float | None = None, hi: float | None = None) -> float:
    if isinstance(raw, bool):
        raise AuditorRoomError(f"{label} must be a finite number, not boolean")
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise AuditorRoomError(f"{label} must be a number, got {raw!r}") from exc
    if not math.isfinite(val):
        raise AuditorRoomError(f"{label} must be finite, got {raw!r}")
    if lo is not None and val < lo:
        raise AuditorRoomError(f"{label} must be >= {lo}, got {raw!r}")
    if hi is not None and val > hi:
        raise AuditorRoomError(f"{label} must be <= {hi}, got {raw!r}")
    return val


def _evaluate_policy_register(policies: list[dict], findings: list[str]) -> list[dict]:
    rows = []
    for pol in policies:
        raw_total = pol.get("total_staff", 0)
        raw_acc = pol.get("accepted_staff", 0)
        if isinstance(raw_total, bool) or isinstance(raw_acc, bool):
            raise AuditorRoomError(f"Invalid boolean acceptance counts on policy {pol.get('id')!r}")
        total = int(raw_total)
        accepted = int(raw_acc)
        if total <= 0 or accepted < 0 or accepted > total:
            raise AuditorRoomError(f"Invalid acceptance counts on policy {pol.get('id')!r}")
        rate = round(accepted / total, 4)
        if rate < 1.0:
            findings.append(f"Policy {pol['id']} v{pol['version']} acceptance at {rate:.0%} (<100%)")
        rows.append({
            "id": str(pol["id"]),
            "title": str(pol["title"]),
            "version": str(pol["version"]),
            "approved_by": str(pol.get("approved_by", "")),
            "acceptance_rate": rate,
        })
    return rows


def _evaluate_supplier_register(suppliers: list[dict], ref_date: date, findings: list[str]) -> list[dict]:
    rows = []
    for sup in suppliers:
        due = date.fromisoformat(str(sup["review_due_date"]))
        overdue = due < ref_date
        if overdue:
            findings.append(f"Supplier review overdue: {sup['name']} (due {due.isoformat()})")
        rows.append({
            "name": str(sup["name"]),
            "data_class": str(sup.get("data_class", "internal")),
            "certificate": str(sup.get("certificate", "none")),
            "review_due_date": due.isoformat(),
            "overdue": overdue,
        })
    return rows


def _evaluate_risk_register(risks: list[dict], ref_date: date, findings: list[str]) -> list[dict]:
    rows = []
    for r in risks:
        owner = str(r.get("owner", "")).strip()
        due = date.fromisoformat(str(r["review_due_date"]))
        overdue = due < ref_date
        if not owner:
            findings.append(f"Risk {r['id']} has no assigned owner")
        if overdue:
            findings.append(f"Risk review overdue: {r['id']} (due {due.isoformat()})")
        rows.append({
            "id": str(r["id"]),
            "title": str(r["title"]),
            "owner": owner,
            "treatment": str(r.get("treatment", "mitigate")),
            "review_due_date": due.isoformat(),
            "overdue": overdue,
        })
    return rows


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

    policy_rows = _evaluate_policy_register(policies, findings)

    leaver_sla_hours = _finite_metric(people.get("leaver_revocation_sla_hours", 4.0), "leaver_revocation_sla_hours", lo=0.01)
    max_observed = _finite_metric(people.get("max_observed_leaver_hours", 0.0), "max_observed_leaver_hours", lo=0.0)
    joiners_trained_pct = _finite_metric(people.get("joiners_trained_pct", 100.0), "joiners_trained_pct", lo=0.0, hi=100.0)
    if max_observed > leaver_sla_hours:
        findings.append(
            f"Leaver revocation exceeded SLA: max {max_observed}h > target {leaver_sla_hours}h"
        )
    if joiners_trained_pct < 100.0:
        findings.append(f"Joiner security training incomplete ({joiners_trained_pct:.1f}%)")

    supplier_rows = _evaluate_supplier_register(suppliers, ref_date, findings)
    risk_rows = _evaluate_risk_register(risks, ref_date, findings)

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


def _render_auditor_room_html(
    *,
    organization: str,
    framework_name: str,
    qa_portal_url: str,
    gov: dict,
    mapped_controls: list[dict],
) -> str:
    esc = html.escape
    ctrl_rows = "\n".join(
        f"<tr><td><code>{esc(c['id'])}</code></td><td>{esc(c['title'])}</td>"
        f"<td>{esc(', '.join(c['requirements']))}</td><td>{c['automated_checks']}</td></tr>"
        for c in mapped_controls
    )
    pol_rows = (
        "\n".join(
            f"<tr><td>{esc(p['title'])}</td><td>{esc(p['version'])}</td><td>{p['acceptance_rate']:.0%}</td></tr>"
            for p in gov["policies"]
        )
        or "<tr><td colspan=\"3\">No policies registered.</td></tr>"
    )
    people_info = gov["people"]
    supplier_rows = (
        "\n".join(
            f"<tr><td>{esc(s['name'])}</td><td>{esc(s['data_class'])}</td>"
            f"<td>{esc(s['certificate'])}</td><td><code>{esc(s['review_due_date'])}</code></td>"
            f"<td>{'Overdue' if s['overdue'] else 'Current'}</td></tr>"
            for s in gov["suppliers"]
        )
        or "<tr><td colspan=\"5\">No suppliers registered.</td></tr>"
    )
    risk_rows = (
        "\n".join(
            f"<tr><td><code>{esc(r['id'])}</code></td><td>{esc(r['title'])}</td>"
            f"<td>{esc(r['owner'] or 'Unassigned')}</td><td>{esc(r['treatment'])}</td>"
            f"<td><code>{esc(r['review_due_date'])}</code></td>"
            f"<td>{'Overdue' if r['overdue'] else 'Current'}</td></tr>"
            for r in gov["risks"]
        )
        or "<tr><td colspan=\"6\">No risks registered.</td></tr>"
    )
    finding_items = (
        "".join(f"<li>{esc(f)}</li>" for f in gov["findings"])
        if gov["findings"]
        else "<li>None — all governance registers current.</li>"
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Auditor Room — {esc(organization)} ({esc(framework_name)})</title>
<style>body{{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#111}}table{{width:100%;border-collapse:collapse;margin:1rem 0}}th,td{{border:1px solid #ddd;padding:.5rem;text-align:left}}.badge{{display:inline-block;padding:.2rem .6rem;background:#eef;border-radius:4px;font-weight:600}}</style>
</head>
<body>
<h1>{esc(organization)} — Read-Only Auditor Room</h1>
<p><span class="badge">READ-ONLY</span> Framework: <strong>{esc(framework_name)}</strong> | As of: <code>{esc(gov['as_of'])}</code> | Audit ready: <strong>{esc(str(gov['audit_ready']))}</strong></p>
<p>Auditor questions: <a href="{esc(qa_portal_url)}">{esc(qa_portal_url)}</a></p>
<h2>Governance Findings</h2>
<ul>{finding_items}</ul>
<h2>Policy Library</h2>
<table><thead><tr><th>Policy</th><th>Version</th><th>Staff Acceptance</th></tr></thead><tbody>{pol_rows}</tbody></table>
<h2>People (Joiner / Leaver Compliance)</h2>
<table><thead><tr><th>Metric</th><th>Value</th></tr></thead><tbody>
<tr><td>Joiner Security Training</td><td>{people_info['joiners_trained_pct']:.1f}%</td></tr>
<tr><td>Leaver Revocation SLA</td><td>{people_info['leaver_revocation_sla_hours']:g}h</td></tr>
<tr><td>Max Observed Leaver Revocation</td><td>{people_info['max_observed_leaver_hours']:g}h</td></tr>
</tbody></table>
<h2>Supplier Register</h2>
<table><thead><tr><th>Supplier</th><th>Data Class</th><th>Certificate</th><th>Review Due</th><th>Status</th></tr></thead><tbody>{supplier_rows}</tbody></table>
<h2>Risk Register</h2>
<table><thead><tr><th>Risk ID</th><th>Title</th><th>Owner</th><th>Treatment</th><th>Review Due</th><th>Status</th></tr></thead><tbody>{risk_rows}</tbody></table>
<h2>Mapped Controls ({len(mapped_controls)})</h2>
<table><thead><tr><th>Control ID</th><th>Title</th><th>Requirements</th><th>Automated Checks</th></tr></thead><tbody>{ctrl_rows}</tbody></table>
</body>
</html>
"""


def _validate_qa_portal_url(qa_portal_url: str) -> str:
    qa_clean = str(qa_portal_url or "").strip()
    qa_parsed = urlparse(qa_clean)
    if (
        not qa_clean.startswith("https://")
        or not qa_parsed.hostname
        or qa_parsed.username is not None
        or qa_parsed.password is not None
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in qa_clean)
    ):
        raise AuditorRoomError("qa_portal_url must be a credential-free https:// URL without whitespace or control characters")
    return qa_clean


def _write_auditor_room_bundle(output_dir: str | Path, bundle: dict, html_doc: str, framework: str, as_of: str) -> tuple[Path, dict]:
    out = Path(output_dir)
    if out.is_symlink():
        raise AuditorRoomError(f"Refusing to write Auditor's Room bundle through symlinked directory: {out}")
    out.mkdir(parents=True, exist_ok=True)
    html_bytes = html_doc.encode("utf-8")
    _safe_write_bytes(out / "index.html", html_bytes)
    json_bytes = (json.dumps(bundle, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _safe_write_bytes(out / "auditor-room.json", json_bytes)
    manifest = {
        "as_of": as_of,
        "framework": framework,
        "files": {
            "index.html": hashlib.sha256(html_bytes).hexdigest(),
            "auditor-room.json": hashlib.sha256(json_bytes).hexdigest(),
        },
    }
    _safe_write_bytes(out / "MANIFEST.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return out, manifest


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
    qa_portal_url = _validate_qa_portal_url(qa_portal_url)
    catalog = load_control_catalog(catalog_path)
    frameworks = catalog.get("frameworks") or {}
    if framework not in frameworks:
        raise AuditorRoomError(f"Unknown framework {framework!r}; available: {sorted(frameworks)}")

    gov = evaluate_governance_registers(
        as_of=as_of, policies=policies, people=people, suppliers=suppliers, risks=risks
    )
    mapped_controls = [
        {
            "id": ctrl["id"],
            "title": ctrl["title"],
            "requirements": [str(x) for x in reqs],
            "automated_checks": len(ctrl.get("checks") or []),
            "manual_evidence": list(ctrl.get("manual") or []),
        }
        for ctrl in catalog["controls"]
        if (reqs := (ctrl.get("frameworks") or {}).get(framework) or [])
    ]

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
    html_doc = _render_auditor_room_html(
        organization=organization,
        framework_name=frameworks[framework],
        qa_portal_url=qa_portal_url,
        gov=gov,
        mapped_controls=mapped_controls,
    )
    out, manifest = _write_auditor_room_bundle(output_dir, bundle, html_doc, framework, gov["as_of"])
    return {"bundle": bundle, "manifest": manifest, "output_dir": str(out)}


# ----------------------------------------------------------------------
# Live Token-Scoped Read-Only Auditor's Room Tokens & Q&A (TODO §67 B)
# ----------------------------------------------------------------------
AUDITOR_ROOM_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS auditor_room_tokens (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    label TEXT NOT NULL,
    auditor_email TEXT NOT NULL,
    token_sha256 TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auditor_room_qa (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    token_id TEXT NOT NULL,
    asked_by TEXT NOT NULL,
    question TEXT NOT NULL,
    answer TEXT,
    answered_by TEXT,
    created_at TEXT NOT NULL,
    answered_at TEXT
);
"""


def ensure_auditor_schema(plane) -> None:
    plane.conn.executescript(AUDITOR_ROOM_SCHEMA_SQL)
    plane.conn.commit()


def create_auditor_token(plane, *, org_id: str, label: str, auditor_email: str, ttl_days: int = 14, actor: str = "admin") -> dict:
    import datetime as _dt  # noqa: PLC0415
    import secrets as _secrets  # noqa: PLC0415
    import uuid as _uuid  # noqa: PLC0415

    ensure_auditor_schema(plane)
    lbl = (label or "").strip()
    mail = (auditor_email or "").strip().lower()
    if not lbl:
        raise ValueError("Auditor token label is required")
    if not re.fullmatch(r"[^@\s]+@[^@\s.]+\.[^@\s]+", mail):
        raise ValueError(f"Valid auditor email required, got {mail!r}")
    if isinstance(ttl_days, bool):
        raise ValueError("ttl_days must be an integer, not boolean")
    days = max(1, min(int(ttl_days), 30))
    now = _dt.datetime.now(_dt.timezone.utc)
    exp = now + _dt.timedelta(days=days)
    raw_token = f"swirl_aud_{_secrets.token_hex(24)}"
    tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    tok_id = f"audtok-{_uuid.uuid4().hex[:10]}"
    now_s = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    exp_s = exp.strftime("%Y-%m-%dT%H:%M:%SZ")
    plane.conn.execute(
        """
        INSERT INTO auditor_room_tokens (id, org_id, label, auditor_email, token_sha256, expires_at, revoked_at, created_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)
        """,
        (tok_id, org_id, lbl, mail, tok_hash, exp_s, actor, now_s),
    )
    plane.conn.commit()
    return {
        "id": tok_id,
        "org_id": org_id,
        "label": lbl,
        "auditor_email": mail,
        "token": raw_token,
        "portal_path": f"/v1/auditor-portal/{raw_token}",
        "expires_at": exp_s,
        "created_at": now_s,
    }


def list_auditor_tokens(plane, *, org_id: str) -> list[dict]:
    import datetime as _dt  # noqa: PLC0415

    ensure_auditor_schema(plane)
    now_s = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = plane.conn.execute(
        """
        SELECT id, label, auditor_email, expires_at, revoked_at, created_by, created_at
        FROM auditor_room_tokens
        WHERE org_id = ?
        ORDER BY created_at DESC
        """,
        (org_id,),
    ).fetchall()
    return [
        {
            "id": r[0],
            "label": r[1],
            "auditor_email": r[2],
            "expires_at": r[3],
            "revoked_at": r[4],
            "created_by": r[5],
            "created_at": r[6],
            "status": "revoked" if r[4] else ("expired" if r[3] < now_s else "active"),
        }
        for r in rows
    ]


def revoke_auditor_token(plane, *, org_id: str, token_id: str) -> dict:
    import datetime as _dt  # noqa: PLC0415

    ensure_auditor_schema(plane)
    now_s = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cur = plane.conn.execute(
        "UPDATE auditor_room_tokens SET revoked_at = ? WHERE id = ? AND org_id = ?",
        (now_s, token_id, org_id),
    )
    plane.conn.commit()
    if cur.rowcount == 0:
        raise KeyError(f"Auditor token {token_id!r} not found")
    return {"revoked": True, "id": token_id, "revoked_at": now_s}


def verify_auditor_token(plane, raw_token: str) -> dict | None:
    import datetime as _dt  # noqa: PLC0415

    ensure_auditor_schema(plane)
    tok = (raw_token or "").strip()
    if not tok.startswith("swirl_aud_"):
        return None
    tok_hash = hashlib.sha256(tok.encode("utf-8")).hexdigest()
    row = plane.conn.execute(
        "SELECT id, org_id, label, auditor_email, expires_at, revoked_at FROM auditor_room_tokens WHERE token_sha256 = ?",
        (tok_hash,),
    ).fetchone()
    if not row or row[5] is not None:
        return None
    now_s = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if row[4] < now_s:
        return None
    return {"id": row[0], "org_id": row[1], "label": row[2], "auditor_email": row[3], "expires_at": row[4]}


def list_qa(plane, *, org_id: str) -> list[dict]:
    ensure_auditor_schema(plane)
    rows = plane.conn.execute(
        """
        SELECT id, token_id, asked_by, question, answer, answered_by, created_at, answered_at
        FROM auditor_room_qa
        WHERE org_id = ?
        ORDER BY created_at DESC LIMIT 500
        """,
        (org_id,),
    ).fetchall()
    return [
        {
            "id": r[0],
            "token_id": r[1],
            "asked_by": r[2],
            "question": r[3],
            "answer": r[4],
            "answered_by": r[5],
            "created_at": r[6],
            "answered_at": r[7],
        }
        for r in rows
    ]


def add_question(plane, *, org_id: str, token_id: str, asked_by: str, question: str) -> dict:
    import datetime as _dt  # noqa: PLC0415
    import uuid as _uuid  # noqa: PLC0415

    ensure_auditor_schema(plane)
    q = (question or "").strip()
    if len(q) < 4 or len(q) > 2000:
        raise ValueError("Question must be between 4 and 2000 characters")
    qid = f"qa-{_uuid.uuid4().hex[:10]}"
    now_s = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    plane.conn.execute(
        "INSERT INTO auditor_room_qa (id, org_id, token_id, asked_by, question, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (qid, org_id, token_id, asked_by, q, now_s),
    )
    plane.conn.commit()
    return {"id": qid, "org_id": org_id, "asked_by": asked_by, "question": q, "created_at": now_s}


def answer_question(plane, *, org_id: str, qa_id: str, answer: str, answered_by: str) -> dict:
    import datetime as _dt  # noqa: PLC0415

    ensure_auditor_schema(plane)
    ans = (answer or "").strip()
    if not ans or len(ans) > 4000:
        raise ValueError("Answer must be between 1 and 4000 characters")
    now_s = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cur = plane.conn.execute(
        "UPDATE auditor_room_qa SET answer = ?, answered_by = ?, answered_at = ? WHERE id = ? AND org_id = ?",
        (ans, answered_by, now_s, qa_id, org_id),
    )
    plane.conn.commit()
    if cur.rowcount == 0:
        raise KeyError(f"Auditor question {qa_id!r} not found")
    return {"id": qa_id, "answer": ans, "answered_by": answered_by, "answered_at": now_s}
