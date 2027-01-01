#!/usr/bin/env python3
"""Data-driven demo account lifecycle manager and lossless paid conversion (TODO §55).

Enforces config/demo-terms.yaml without requiring a code release:
- One demo per verified email (stored as SHA-256 hash) and per company
- Shared CPU only, no GPU, no public IPv4, no outbound mail
- Idle auto-suspension, expiry stop, grace-period deletion, operator extension
- Lossless conversion to a paying organization (keeps all VMs, DBs and buckets running)
- Tracker-free demo funnel summary
"""

from datetime import timedelta
import hashlib
import json
from pathlib import Path
import re

try:
    import yaml
except ImportError:
    yaml = None

import cloud_control_plane as cp
import cloud_sizes

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DEMO_TERMS_PATH = ROOT / "config/demo-terms.yaml"

DEMO_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS demo_accounts (
    org_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    email_hash TEXT NOT NULL UNIQUE,
    company_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_activity_at TEXT NOT NULL,
    extended_count INTEGER NOT NULL DEFAULT 0,
    converted_at TEXT,
    expiry_reason TEXT
);
"""


class DemoPolicyError(cp.ControlPlaneError):
    """Raised when a demo account request violates config/demo-terms.yaml."""


def ensure_demo_schema(plane):
    plane.conn.executescript(DEMO_SCHEMA_SQL)


def load_demo_terms(path=DEFAULT_DEMO_TERMS_PATH):
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json" or yaml is None:
        data = json.loads(raw)
    else:
        data = yaml.safe_load(raw)
    if not isinstance(data, dict) or data.get("schemaVersion") != 1:
        raise DemoPolicyError(f"Invalid demo terms file {p}")
    return data


def _hash_email(email):
    norm = str(email or "").strip().lower()
    if "@" not in norm or "." not in norm.split("@", 1)[1]:
        raise DemoPolicyError("A verified email address is required for a demo account")
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def _normalize_company(company):
    slug = re.sub(r"[^a-z0-9]+", "-", str(company or "").strip().lower()).strip("-")
    if len(slug) < 2:
        raise DemoPolicyError("Company identifier is required for a demo account")
    return slug


def provision_demo_account(plane, *, email, company, org_id, project_id="demo",
                           terms=None, actor="demo-signup", now=None):
    """Provision a bounded demo org/project with one-per-email and one-per-company enforcement."""
    ensure_demo_schema(plane)
    cfg = terms if terms is not None else load_demo_terms()
    email_hash = _hash_email(email)
    company_key = _normalize_company(company)
    current = cp.utcnow(now)
    ts = cp.iso(current)
    expires = cp.iso(current + timedelta(days=int(cfg["durationDays"])))

    existing = plane.conn.execute(
        "SELECT org_id, email_hash, company_key FROM demo_accounts WHERE email_hash=? OR company_key=? OR org_id=?",
        (email_hash, company_key, org_id),
    ).fetchone()
    if existing is not None:
        raise DemoPolicyError("Only one demo account is allowed per verified email address and per company")

    plane.set_quota(org_id, project_id, cfg["quota"], actor=actor, role="admin", now=current)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO demo_accounts
               (org_id, project_id, email_hash, company_key, status,
                started_at, expires_at, last_activity_at, extended_count, converted_at, expiry_reason)
               VALUES (?, ?, ?, ?, 'active', ?, ?, ?, 0, NULL, NULL)""",
            (org_id, project_id, email_hash, company_key, ts, expires, ts),
        )
        account = dict(plane.conn.execute("SELECT * FROM demo_accounts WHERE org_id=?", (org_id,)).fetchone())
        plane._record_audit(
            actor, "admin", "demo.provision", org_id, project_id, org_id,
            None, {"org_id": org_id, "expires_at": expires, "pool": cfg.get("demoHostPool", "demo")},
            "allowed", "demo account provisioned", current,
        )
        plane.conn.execute("COMMIT")
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise

    api_key = plane.create_api_key(
        org_id=org_id,
        project_id=project_id,
        name="demo-default",
        role="developer",
        expires_days=max(1, int(cfg["durationDays"])),
        actor=actor,
        actor_role="admin",
        now=current,
    )
    return {"account": account, "api_key": api_key, "quota": plane.get_quota(org_id, project_id)}


def _validate_demo_size_policy(plane, cfg: dict, kind: str, size: str) -> None:
    allowed_map = cfg.get("allowedSizes") or {}
    if kind not in allowed_map or size not in allowed_map[kind]:
        raise DemoPolicyError(f"Size {size!r} for {kind!r} is not permitted on demo accounts")
    if kind in cloud_sizes.CATEGORIES:
        entry = cloud_sizes.get_size(kind, size, path=plane.catalog_path)
        if not cfg.get("allowDedicatedCpu", False) and entry.get("cpuClass") == "dedicated":
            raise DemoPolicyError(f"Demo accounts allow shared CPU only; {size!r} uses dedicated CPU")
        if not cfg.get("allowGpu", False) and int(entry.get("gpus", 0)) > 0:
            raise DemoPolicyError("Demo accounts cannot allocate GPUs")


def validate_demo_resource_request(plane, org_id, *, kind, size, spec=None, terms=None):
    """Enforce demo-tier constraints (shared CPU only, no GPU, no IPv4, allowed sizes)."""
    ensure_demo_schema(plane)
    row = plane.conn.execute("SELECT * FROM demo_accounts WHERE org_id=?", (org_id,)).fetchone()
    if row is None or row["status"] == "converted":
        return {"is_demo": False, "allowed": True}
    if row["status"] != "active":
        raise DemoPolicyError(f"Demo account {org_id!r} is {row['status']} and cannot create resources")

    cfg = terms if terms is not None else load_demo_terms()
    spec = dict(spec or {})
    if kind == "public_ip" and not cfg.get("allowPublicIpv4", False):
        raise DemoPolicyError("Demo accounts cannot allocate public IPv4 addresses (use IPv6 or demo ingress)")
    if spec.get("allowSmtpPort25") and not cfg.get("allowOutboundMail", False):
        raise DemoPolicyError("Demo accounts cannot enable outbound SMTP mail")
    _validate_demo_size_policy(plane, cfg, kind, size)
    return {"is_demo": True, "allowed": True, "pool": cfg.get("demoHostPool", "demo")}


def create_demo_resource(plane, *, org_id, project_id="demo", kind, name, size="standard",
                         region="eu-west-1", spec=None, tags=None, terms=None,
                         actor="demo-user", role="developer", now=None):
    """Validate demo terms, then create the resource and update last_activity_at."""
    validate_demo_resource_request(plane, org_id, kind=kind, size=size, spec=spec, terms=terms)
    merged_tags = {**dict(tags or {}), "tier": "demo"}
    res, job = plane.create_resource(
        org_id=org_id, project_id=project_id, kind=kind, name=name, size=size,
        region=region, spec=spec, tags=merged_tags, actor=actor, role=role, now=now,
    )
    plane.conn.execute("UPDATE demo_accounts SET last_activity_at=? WHERE org_id=?", (cp.iso(now), org_id))
    plane.conn.commit()
    return res, job


def record_demo_activity(plane, org_id, *, now=None):
    """Refresh last_activity_at for an active demo org so idle-suspension skips active users."""
    ensure_demo_schema(plane)
    plane.conn.execute(
        "UPDATE demo_accounts SET last_activity_at=? WHERE org_id=? AND status='active'",
        (cp.iso(now), org_id),
    )
    plane.conn.commit()


def extend_demo_account(plane, org_id, *, extra_days, actor="operator", role="admin", now=None):
    """Operator extends a demo account's expiry date."""
    ensure_demo_schema(plane)
    plane._enforce(actor, role, "quota.set", org_id, "platform", now=now)
    row = plane.conn.execute("SELECT * FROM demo_accounts WHERE org_id=?", (org_id,)).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Demo account {org_id!r} not found")
    if row["status"] == "converted":
        raise DemoPolicyError(f"Organization {org_id!r} has already converted to paid")
    if extra_days < 1 or extra_days > 60:
        raise DemoPolicyError("extra_days must be between 1 and 60")
    new_exp = cp.iso(cp.parse_iso(row["expires_at"]) + timedelta(days=int(extra_days)))
    plane.conn.execute(
        "UPDATE demo_accounts SET expires_at=?, extended_count=extended_count+1, status='active' WHERE org_id=?",
        (new_exp, org_id),
    )
    plane.conn.commit()
    return dict(plane.conn.execute("SELECT * FROM demo_accounts WHERE org_id=?", (org_id,)).fetchone())


def sweep_demo_accounts(plane, *, now=None, terms=None):
    """Apply idle auto-suspend, expiry stop, and post-grace deletion across demo accounts."""
    ensure_demo_schema(plane)
    cfg = terms if terms is not None else load_demo_terms()
    current = cp.utcnow(now)
    idle_delta = timedelta(hours=int(cfg["idleSuspendHours"]))
    grace_delta = timedelta(days=int(cfg["gracePeriodDays"]))
    actions = {"idle_suspended": [], "expired": [], "purged": []}

    rows = plane.conn.execute(
        "SELECT * FROM demo_accounts WHERE status IN ('active', 'idle_suspended', 'expired')"
    ).fetchall()
    for row in rows:
        org_id = row["org_id"]
        expires_dt = cp.parse_iso(row["expires_at"])
        last_act_dt = cp.parse_iso(row["last_activity_at"])

        if row["status"] == "expired" and current >= expires_dt + grace_delta:
            res_rows = plane.conn.execute(
                "SELECT id FROM resources WHERE org_id=? AND deleted_at IS NULL", (org_id,)
            ).fetchall()
            for r in res_rows:
                plane.delete_resource(r["id"], retention_days=0, actor="demo-sweeper", role="admin", now=current)
            plane.conn.execute("UPDATE demo_accounts SET status='deleted' WHERE org_id=?", (org_id,))
            plane.conn.commit()
            actions["purged"].append(org_id)
            continue

        if row["status"] in ("active", "idle_suspended") and current >= expires_dt:
            vms = plane.conn.execute(
                "SELECT id FROM resources WHERE org_id=? AND kind='vm' AND desired_state='running' AND deleted_at IS NULL",
                (org_id,),
            ).fetchall()
            for v in vms:
                plane.set_resource_state(v["id"], "stopped", actor="demo-sweeper", role="admin", now=current)
            plane.conn.execute(
                "UPDATE api_keys SET revoked_at=? WHERE org_id=? AND revoked_at IS NULL", (cp.iso(current), org_id)
            )
            plane.conn.execute("UPDATE demo_accounts SET status='expired' WHERE org_id=?", (org_id,))
            plane.conn.commit()
            actions["expired"].append(org_id)
            continue

        if row["status"] == "active" and current >= last_act_dt + idle_delta:
            vms = plane.conn.execute(
                "SELECT id FROM resources WHERE org_id=? AND kind='vm' AND desired_state='running' AND deleted_at IS NULL",
                (org_id,),
            ).fetchall()
            for v in vms:
                plane.set_resource_state(v["id"], "stopped", actor="demo-sweeper", role="admin", now=current)
            plane.conn.execute("UPDATE demo_accounts SET status='idle_suspended' WHERE org_id=?", (org_id,))
            plane.conn.commit()
            actions["idle_suspended"].append(org_id)

    return actions


def convert_demo_to_paid(plane, org_id, *, new_quota, target_host_id=None,
                         actor="billing-owner", role="admin", now=None):
    """Losslessly convert a demo org to a paying org while keeping all resources running."""
    ensure_demo_schema(plane)
    row = plane.conn.execute("SELECT * FROM demo_accounts WHERE org_id=?", (org_id,)).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Demo account {org_id!r} not found")
    if row["status"] == "deleted":
        raise DemoPolicyError("Cannot convert a deleted demo account")

    current = cp.utcnow(now)
    ts = cp.iso(current)
    plane.set_quota(org_id, row["project_id"], new_quota, actor=actor, role=role, now=current)

    kept_ids = []
    migrated_ids = []
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        res_rows = plane.conn.execute(
            "SELECT id, host_id, tags_json FROM resources WHERE org_id=? AND deleted_at IS NULL", (org_id,)
        ).fetchall()
        for r in res_rows:
            kept_ids.append(r["id"])
            tags = json.loads(r["tags_json"])
            tags["tier"] = "paid"
            new_host = target_host_id if (target_host_id and r["host_id"] is not None) else r["host_id"]
            if target_host_id and r["host_id"] is not None and new_host != r["host_id"]:
                migrated_ids.append(r["id"])
            plane.conn.execute(
                "UPDATE resources SET tags_json=?, host_id=?, updated_at=? WHERE id=?",
                (json.dumps(tags, sort_keys=True), new_host, ts, r["id"]),
            )
        plane.conn.execute(
            "UPDATE demo_accounts SET status='converted', converted_at=? WHERE org_id=?",
            (ts, org_id),
        )
        plane._record_audit(
            actor, role, "demo.convert_paid", org_id, row["project_id"], org_id,
            {"status": row["status"]},
            {"status": "converted", "kept_resources": kept_ids, "migrated_resources": migrated_ids},
            "allowed", "demo converted to paying account", current,
        )
        plane.conn.execute("COMMIT")
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise

    return {
        "org_id": org_id,
        "status": "converted",
        "converted_at": ts,
        "kept_resources": kept_ids,
        "migrated_resources": migrated_ids,
        "quota": plane.get_quota(org_id, row["project_id"]),
    }


def demo_funnel_summary(plane):
    """Tracker-free demo conversion funnel counts computed directly from the control-plane DB."""
    ensure_demo_schema(plane)
    rows = plane.conn.execute("SELECT status, COUNT(*) AS n FROM demo_accounts GROUP BY status").fetchall()
    counts = {r["status"]: r["n"] for r in rows}
    total = sum(counts.values())
    converted = counts.get("converted", 0)
    return {
        "total": total,
        "active": counts.get("active", 0),
        "idle_suspended": counts.get("idle_suspended", 0),
        "expired": counts.get("expired", 0),
        "deleted": counts.get("deleted", 0),
        "converted": converted,
        "conversion_rate_pct": round((converted / total) * 100.0, 2) if total else 0.0,
    }
