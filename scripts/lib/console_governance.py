#!/usr/bin/env python3
"""Durable SQLite backing for Swirl Cloud Web Console governance & app config studios (TODO §67).

Persists four zero-trust platform features directly in CloudControlPlane's SQLite database
using 100% Python standard library:
1. Hierarchical Config & Write-Only Secrets (project < environment < application)
2. Signed HMAC-SHA256 Deployment Webhooks (anti-SSRF, dry-run signed test-ping)
3. Customer-Approved Time-Limited Support Access (<=8h, Vault/HYOK forbidden, no self-approve)
4. Hold Your Own Key (HYOK) External Customer KMS Bindings & Kill-Switch
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import re

import cloud_control_plane as cp
import cloud_validation as cv
import deployment_webhooks as dw
import support_access_broker as sab
import team_config_store as tcs

ALLOWED_KMS_PROVIDERS = frozenset({"vault", "openbao", "hsm-kmip"})

GOVERNANCE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS project_config_entries (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    env TEXT NOT NULL,
    app TEXT NOT NULL,
    cfg_key TEXT NOT NULL,
    is_secret INTEGER NOT NULL,
    value_plain TEXT,
    secret_sha256 TEXT,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, project_id, scope, env, app, cfg_key)
);

CREATE TABLE IF NOT EXISTS project_webhooks (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    secret_sha256 TEXT NOT NULL,
    events_json TEXT NOT NULL,
    environments_json TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (org_id, project_id, name)
);

CREATE TABLE IF NOT EXISTS support_access_grants (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    vendor_engineer TEXT NOT NULL,
    ticket_ref TEXT NOT NULL,
    scope TEXT NOT NULL,
    ttl_minutes INTEGER NOT NULL,
    status TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    approved_by TEXT,
    approved_at TEXT,
    expires_at TEXT,
    revoked_by TEXT,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS hyok_bindings (
    org_id TEXT PRIMARY KEY,
    provider_type TEXT NOT NULL,
    kms_endpoint TEXT NOT NULL,
    key_ref TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_ssh_keys (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    name TEXT NOT NULL,
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (actor, name)
);

CREATE TABLE IF NOT EXISTS project_deployments (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    app_name TEXT NOT NULL,
    env TEXT NOT NULL,
    revision INTEGER NOT NULL,
    git_sha TEXT NOT NULL,
    image_digest TEXT NOT NULL,
    trivy_status TEXT NOT NULL,
    argocd_sync TEXT NOT NULL,
    state TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ephemeral_previews (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    app_name TEXT NOT NULL,
    mr_number INTEGER NOT NULL,
    branch TEXT NOT NULL,
    preview_url TEXT NOT NULL,
    status TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
"""


def ensure_governance_schema(plane: cp.CloudControlPlane) -> None:
    plane.conn.executescript(GOVERNANCE_SCHEMA_SQL)


def _validate_config_entry_inputs(
    scope: str, key: str, env: str, app: str, role: str, is_secret: object,
) -> tuple[str, str, bool]:
    if scope not in tcs.SCOPES:
        raise ValueError(f"Invalid scope {scope!r}; expected {tcs.SCOPES}")
    if scope in ("environment", "application") and not env.strip():
        raise ValueError(f"Scope {scope!r} requires env")
    if scope == "application" and not app.strip():
        raise ValueError("Scope 'application' requires app")
    tcs._validate_key(key)
    norm_env = env.strip().lower() if scope != "project" else ""
    norm_app = app.strip().lower() if scope == "application" else ""
    if norm_env == "prod" and role not in ("admin", "owner", "operator"):
        raise cp.AuthorizationError("Only org owners/admins may modify production config or secrets")
    if not isinstance(is_secret, bool):
        raise ValueError("is_secret must be a boolean")
    auto_secret = is_secret or bool(tcs.SECRET_NAME_RE.search(key))
    return norm_env, norm_app, auto_secret


# ---------- 1. Hierarchical Config & Write-Only Secrets ----------
def set_config_entry(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    project_id: str,
    scope: str,
    key: str,
    value: str,
    env: str = "",
    app: str = "",
    is_secret: bool = False,
    actor: str = "developer",
    role: str = "developer",
) -> dict:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.create", org_id, project_id)
    norm_env, norm_app, auto_secret = _validate_config_entry_inputs(scope, key, env, app, role, is_secret)
    sec_hash = hashlib.sha256(str(value).encode("utf-8")).hexdigest() if auto_secret else None
    plain = None if auto_secret else str(value)
    ts = cp.iso(None)
    cid = cp.new_id("cfg")

    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO project_config_entries
               (id, org_id, project_id, scope, env, app, cfg_key, is_secret, value_plain, secret_sha256, updated_by, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(org_id, project_id, scope, env, app, cfg_key) DO UPDATE SET
                 is_secret=excluded.is_secret,
                 value_plain=excluded.value_plain,
                 secret_sha256=excluded.secret_sha256,
                 updated_by=excluded.updated_by,
                 updated_at=excluded.updated_at""",
            (cid, org_id, project_id, scope, norm_env, norm_app, key, 1 if auto_secret else 0, plain, sec_hash, actor, ts),
        )
        row = dict(plane.conn.execute(
            """SELECT id, org_id, project_id, scope, env, app, cfg_key, is_secret, value_plain, secret_sha256, updated_by, updated_at
               FROM project_config_entries
               WHERE org_id=? AND project_id=? AND scope=? AND env=? AND app=? AND cfg_key=?""",
            (org_id, project_id, scope, norm_env, norm_app, key),
        ).fetchone())
        out = {
            "id": row["id"],
            "scope": row["scope"],
            "env": row["env"],
            "app": row["app"],
            "key": row["cfg_key"],
            "is_secret": bool(row["is_secret"]),
            "value": tcs.MASKED_VALUE if row["is_secret"] else row["value_plain"],
            "secret_sha256": row["secret_sha256"],
            "updated_by": row["updated_by"],
            "updated_at": row["updated_at"],
        }
        plane._record_audit(
            actor, role, "config.set", org_id, project_id, row["id"],
            None, {k: v for k, v in out.items() if k != "value" or not out["is_secret"]},
            "allowed", f"Set {scope} key {key}", None,
        )
        plane.conn.execute("COMMIT")
        return out
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def import_dotenv_entries(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    project_id: str,
    dotenv_text: str,
    scope: str = "environment",
    env: str = "int",
    app: str = "",
    actor: str = "developer",
    role: str = "developer",
) -> list[dict]:
    imported = []
    for raw_line in str(dotenv_text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        imported.append(set_config_entry(
            plane, org_id=org_id, project_id=project_id,
            scope=scope, key=k, value=v, env=env, app=app,
            is_secret=bool(tcs.SECRET_NAME_RE.search(k)),
            actor=actor, role=role,
        ))
    return imported


def list_and_resolve_config(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    project_id: str,
    env: str = "int",
    app: str = "",
    actor: str = "viewer",
    role: str = "viewer",
) -> dict:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.list", org_id, project_id)
    rows = plane.conn.execute(
        """SELECT id, scope, env, app, cfg_key, is_secret, value_plain, secret_sha256, updated_by, updated_at
           FROM project_config_entries
           WHERE org_id=? AND project_id=?
           ORDER BY cfg_key ASC, scope ASC""",
        (org_id, project_id),
    ).fetchall()
    entries = []
    resolved: dict[str, dict] = {}
    precedence = {"project": 1, "environment": 2, "application": 3}
    norm_env = (env or "").strip().lower()
    norm_app = (app or "").strip().lower()

    for r in rows:
        item = {
            "id": r["id"],
            "scope": r["scope"],
            "env": r["env"],
            "app": r["app"],
            "key": r["cfg_key"],
            "is_secret": bool(r["is_secret"]),
            "value": tcs.MASKED_VALUE if r["is_secret"] else r["value_plain"],
            "secret_sha256": r["secret_sha256"],
            "updated_by": r["updated_by"],
            "updated_at": r["updated_at"],
        }
        entries.append(item)
        applies = (
            r["scope"] == "project"
            or (r["scope"] == "environment" and r["env"] == norm_env)
            or (r["scope"] == "application" and r["env"] == norm_env and r["app"] == norm_app)
        )
        if applies:
            cur = resolved.get(r["cfg_key"])
            if cur is None or precedence[r["scope"]] >= precedence[cur["scope"]]:
                resolved[r["cfg_key"]] = item

    checksum = hashlib.sha256(
        json.dumps(
            {k: (v["secret_sha256"] if v["is_secret"] else v["value"]) for k, v in sorted(resolved.items())},
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()[:16]

    return {
        "env": norm_env,
        "app": norm_app,
        "checksum": checksum,
        "entries": entries,
        "resolved": [resolved[k] for k in sorted(resolved)],
    }


def delete_config_entry(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    project_id: str,
    entry_id: str,
    actor: str = "developer",
    role: str = "developer",
) -> dict:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.delete", org_id, project_id)
    row = plane.conn.execute(
        "SELECT * FROM project_config_entries WHERE id=? AND org_id=? AND project_id=?",
        (entry_id, org_id, project_id),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Config entry {entry_id!r} not found")
    if row["env"] == "prod" and role not in ("admin", "owner", "operator"):
        raise cp.AuthorizationError("Only org owners/admins may delete production config or secrets")
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute("DELETE FROM project_config_entries WHERE id=?", (entry_id,))
        plane._record_audit(
            actor, role, "config.delete", org_id, project_id, entry_id,
            {"scope": row["scope"], "env": row["env"], "key": row["cfg_key"]}, None,
            "allowed", f"Deleted config key {row['cfg_key']}", None,
        )
        plane.conn.execute("COMMIT")
        return {"deleted": entry_id, "key": row["cfg_key"]}
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


# ---------- 2. Signed HMAC-SHA256 Deployment Webhooks ----------
def create_webhook(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    project_id: str,
    name: str,
    url: str,
    secret: str,
    events: list[str] | None = None,
    environments: list[str] | None = None,
    actor: str = "developer",
    role: str = "developer",
) -> dict:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.create", org_id, project_id)
    sub = dw.validate_subscription(
        name=name, url=url, secret=secret,
        projects=[project_id], environments=environments, events=events,
    )
    wid = cp.new_id("whk")
    ts = cp.iso(None)
    sec_hash = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO project_webhooks
               (id, org_id, project_id, name, url, secret_sha256, events_json, environments_json, created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (wid, org_id, project_id, sub["name"], sub["url"], sec_hash,
             json.dumps(sorted(sub["events"])), json.dumps(sorted(sub["environments"])), actor, ts),
        )
        out = {
            "id": wid,
            "org_id": org_id,
            "project_id": project_id,
            "name": sub["name"],
            "url": sub["url"],
            "events": sorted(sub["events"]),
            "environments": sorted(sub["environments"]),
            "secret_sha256_prefix": sec_hash[:12],
            "created_by": actor,
            "created_at": ts,
        }
        plane._record_audit(actor, role, "webhook.create", org_id, project_id, wid, None, out, "allowed", f"Created webhook {sub['name']}", None)
        plane.conn.execute("COMMIT")
        return out
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def list_webhooks(plane: cp.CloudControlPlane, *, org_id: str, project_id: str, actor: str = "viewer", role: str = "viewer") -> list[dict]:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.list", org_id, project_id)
    rows = plane.conn.execute(
        "SELECT * FROM project_webhooks WHERE org_id=? AND project_id=? ORDER BY name ASC",
        (org_id, project_id),
    ).fetchall()
    return [
        {
            "id": r["id"],
            "org_id": r["org_id"],
            "project_id": r["project_id"],
            "name": r["name"],
            "url": r["url"],
            "events": json.loads(r["events_json"]),
            "environments": json.loads(r["environments_json"]),
            "secret_sha256_prefix": r["secret_sha256"][:12],
            "created_by": r["created_by"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def delete_webhook(plane: cp.CloudControlPlane, *, org_id: str, project_id: str, webhook_id: str, actor: str = "developer", role: str = "developer") -> dict:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.delete", org_id, project_id)
    row = plane.conn.execute(
        "SELECT id, name FROM project_webhooks WHERE id=? AND org_id=? AND project_id=?",
        (webhook_id, org_id, project_id),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Webhook {webhook_id!r} not found")
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute("DELETE FROM project_webhooks WHERE id=?", (webhook_id,))
        plane._record_audit(actor, role, "webhook.delete", org_id, project_id, webhook_id, dict(row), None, "allowed", f"Deleted webhook {row['name']}", None)
        plane.conn.execute("COMMIT")
        return {"deleted": webhook_id, "name": row["name"]}
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def build_webhook_test_ping(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    project_id: str,
    webhook_id: str,
    signing_secret: str = "test-preview-signing-key",
    actor: str = "developer",
    role: str = "developer",
) -> dict:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.list", org_id, project_id)
    row = plane.conn.execute(
        "SELECT * FROM project_webhooks WHERE id=? AND org_id=? AND project_id=?",
        (webhook_id, org_id, project_id),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Webhook {webhook_id!r} not found")
    event = {
        "event": "deployment.succeeded",
        "org": org_id,
        "project": project_id,
        "env": "int",
        "app": f"{project_id}-web",
        "revision": "preview-sha-01",
        "actor": actor,
        "timestamp": cp.iso(None),
    }
    body_bytes = cv.canonical_json(event).encode("utf-8")
    sig = dw.sign_payload(body_bytes, signing_secret)
    return {
        "webhook": row["name"],
        "url": row["url"],
        "headers": {"Content-Type": "application/json", "X-Swirl-Signature-256": sig},
        "payload": event,
        "grafana_annotation": dw.build_grafana_annotation(event),
    }


# ---------- 3. Customer-Approved Support Access Grants (<=8h) ----------
def request_support_grant(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    vendor_engineer: str,
    ticket_ref: str,
    scope: str,
    ttl_minutes: int = 120,
    actor: str = "operator",
    role: str = "operator",
    allowed_actions=None,
) -> dict:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.create", org_id, "platform", allowed_actions=allowed_actions)
    if scope in sab.FORBIDDEN_SCOPES:
        raise cp.AuthorizationError(
            f"Scope {scope!r} is strictly forbidden: customer always retains exclusive control of Vault/HYOK keys"
        )
    if scope not in sab.ALLOWED_SCOPES:
        raise ValueError(f"Unknown support scope {scope!r}; choose from {sorted(sab.ALLOWED_SCOPES)}")
    if isinstance(ttl_minutes, bool) or not (15 <= int(ttl_minutes) <= sab.MAX_TTL_MINUTES):
        raise ValueError(f"ttl_minutes must be between 15 and {sab.MAX_TTL_MINUTES} (8 hours max)")
    if not str(vendor_engineer or "").strip() or not str(ticket_ref or "").strip():
        raise ValueError("vendor_engineer and ticket_ref are required")

    gid = cp.new_id("sup")
    ts = cp.iso(None)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO support_access_grants
               (id, org_id, vendor_engineer, ticket_ref, scope, ttl_minutes, status, requested_at)
               VALUES (?, ?, ?, ?, ?, ?, 'pending_customer_approval', ?)""",
            (gid, org_id, vendor_engineer.strip(), ticket_ref.strip(), scope, int(ttl_minutes), ts),
        )
        row = dict(plane.conn.execute("SELECT * FROM support_access_grants WHERE id=?", (gid,)).fetchone())
        plane._record_audit(actor, role, "support_access.request", org_id, "platform", gid, None, row, "allowed", f"Ticket {ticket_ref}", None)
        plane.conn.execute("COMMIT")
        return row
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def list_support_grants(plane: cp.CloudControlPlane, *, org_id: str, actor: str = "viewer", role: str = "viewer", allowed_actions=None) -> list[dict]:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "audit.read", org_id, "platform", allowed_actions=allowed_actions)
    rows = plane.conn.execute(
        "SELECT * FROM support_access_grants WHERE org_id=? ORDER BY requested_at DESC",
        (org_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def approve_support_grant(plane: cp.CloudControlPlane, *, org_id: str, grant_id: str, actor: str, role: str, allowed_actions=None) -> dict:
    ensure_governance_schema(plane)
    if role not in ("admin", "owner"):
        raise cp.AuthorizationError("Only an organization owner or admin may approve vendor support access")
    plane._enforce(actor, role, "order.approve", org_id, "platform", resource_id=grant_id, allowed_actions=allowed_actions)
    row = plane.conn.execute(
        "SELECT * FROM support_access_grants WHERE id=? AND org_id=?",
        (grant_id, org_id),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Support grant {grant_id!r} not found")
    if actor.strip().lower() == str(row["vendor_engineer"] or "").strip().lower():
        raise cp.AuthorizationError("Vendor engineer cannot self-approve customer support access")
    if row["status"] != "pending_customer_approval":
        raise ValueError(f"Grant {grant_id!r} is already in state {row['status']!r}")

    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(minutes=int(row["ttl_minutes"]))
    ts = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    exp_s = exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        cur = plane.conn.execute(
            """UPDATE support_access_grants
               SET status='active', approved_by=?, approved_at=?, expires_at=?
               WHERE id=? AND org_id=? AND status='pending_customer_approval'""",
            (actor, ts, exp_s, grant_id, org_id),
        )
        if cur.rowcount != 1:
            raise ValueError(f"Grant {grant_id!r} is no longer pending approval")
        updated = dict(plane.conn.execute("SELECT * FROM support_access_grants WHERE id=?", (grant_id,)).fetchone())
        plane._record_audit(actor, role, "support_access.approve", org_id, "platform", grant_id, dict(row), updated, "allowed", f"Approved until {exp_s}", None)
        plane.conn.execute("COMMIT")
        return updated
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def revoke_support_grant(plane: cp.CloudControlPlane, *, org_id: str, grant_id: str, actor: str, role: str, allowed_actions=None) -> dict:
    ensure_governance_schema(plane)
    if role not in ("admin", "owner", "operator"):
        raise cp.AuthorizationError("Insufficient permissions to revoke support access")
    if allowed_actions is not None and not (set(allowed_actions) & {"order.approve", "resource.delete"}):
        raise cp.AuthorizationError("API key allowed_actions does not permit revoking support access grants")
    row = plane.conn.execute(
        "SELECT * FROM support_access_grants WHERE id=? AND org_id=?",
        (grant_id, org_id),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Support grant {grant_id!r} not found")
    ts = cp.iso(None)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            "UPDATE support_access_grants SET status='revoked', revoked_by=?, revoked_at=? WHERE id=? AND org_id=?",
            (actor, ts, grant_id, org_id),
        )
        updated = dict(plane.conn.execute("SELECT * FROM support_access_grants WHERE id=?", (grant_id,)).fetchone())
        plane._record_audit(actor, role, "support_access.revoke", org_id, "platform", grant_id, dict(row), updated, "allowed", "Revoked support grant", None)
        plane.conn.execute("COMMIT")
        return updated
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


# ---------- 4. HYOK External Customer KMS Custody & Kill-Switch ----------
def get_hyok_binding(plane: cp.CloudControlPlane, *, org_id: str, actor: str = "viewer", role: str = "viewer", allowed_actions=None) -> dict | None:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "quota.read", org_id, "platform", allowed_actions=allowed_actions)
    row = plane.conn.execute("SELECT * FROM hyok_bindings WHERE org_id=?", (org_id,)).fetchone()
    return dict(row) if row else None


def bind_hyok_kms(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    provider_type: str,
    kms_endpoint: str,
    key_ref: str,
    actor: str,
    role: str,
    allowed_actions=None,
) -> dict:
    ensure_governance_schema(plane)
    if role not in ("admin", "owner"):
        raise cp.AuthorizationError("Only organization owners/admins may configure HYOK KMS bindings")
    plane._enforce(actor, role, "org_policy.set", org_id, "platform", allowed_actions=allowed_actions)
    if provider_type not in ALLOWED_KMS_PROVIDERS:
        raise ValueError(f"Unsupported KMS provider_type {provider_type!r}; choose from {sorted(ALLOWED_KMS_PROVIDERS)}")
    clean_ep = str(kms_endpoint or "").strip()
    cv.validate_https_url_no_ssrf(clean_ep, label="KMS endpoint", error_cls=ValueError)
    if not str(key_ref or "").strip():
        raise ValueError("key_ref is required")
    ts = cp.iso(None)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO hyok_bindings (org_id, provider_type, kms_endpoint, key_ref, status, created_at, updated_at)
               VALUES (?, ?, ?, ?, 'active', ?, ?)
               ON CONFLICT(org_id) DO UPDATE SET
                 provider_type=excluded.provider_type,
                 kms_endpoint=excluded.kms_endpoint,
                 key_ref=excluded.key_ref,
                 status='active',
                 updated_at=excluded.updated_at""",
            (org_id, provider_type, clean_ep, str(key_ref).strip(), ts, ts),
        )
        row = dict(plane.conn.execute("SELECT * FROM hyok_bindings WHERE org_id=?", (org_id,)).fetchone())
        plane._record_audit(actor, role, "hyok.bind", org_id, "platform", org_id, None, row, "allowed", f"Bound HYOK {provider_type} key {key_ref}", None)
        plane.conn.execute("COMMIT")
        return row
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def set_hyok_status(plane: cp.CloudControlPlane, *, org_id: str, new_status: str, reason: str, actor: str, role: str, allowed_actions=None) -> dict:
    ensure_governance_schema(plane)
    if role not in ("admin", "owner"):
        raise cp.AuthorizationError("Only organization owners/admins may operate the HYOK kill-switch")
    plane._enforce(actor, role, "org_policy.set", org_id, "platform", allowed_actions=allowed_actions)
    if new_status not in ("active", "withdrawn"):
        raise ValueError(f"Invalid HYOK status {new_status!r}")
    row = plane.conn.execute("SELECT * FROM hyok_bindings WHERE org_id=?", (org_id,)).fetchone()
    if row is None:
        raise cp.NotFoundError(f"No HYOK KMS binding configured for org {org_id!r}")
    if row["status"] == "destroyed":
        raise ValueError(f"HYOK binding for org {org_id!r} has been cryptographically destroyed and cannot be modified")
    ts = cp.iso(None)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        cur = plane.conn.execute(
            "UPDATE hyok_bindings SET status=?, updated_at=? WHERE org_id=? AND status != 'destroyed'",
            (new_status, ts, org_id),
        )
        if cur.rowcount != 1:
            raise ValueError(f"HYOK binding for org {org_id!r} has been cryptographically destroyed and cannot be modified")
        updated = dict(plane.conn.execute("SELECT * FROM hyok_bindings WHERE org_id=?", (org_id,)).fetchone())
        action = "hyok.kill_switch.withdraw" if new_status == "withdrawn" else "hyok.kill_switch.restore"
        plane._record_audit(actor, role, action, org_id, "platform", org_id, dict(row), updated, "allowed", reason or action, None)
        plane.conn.execute("COMMIT")
        return updated
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


# ---------- 5. Personal SSH Public Keys (selectable in VM wizard) ----------
ALLOWED_SSH_PREFIXES = ("ssh-ed25519 ", "ecdsa-sha2-nistp256 ", "ecdsa-sha2-nistp384 ", "ssh-rsa ")


def add_user_ssh_key(plane: cp.CloudControlPlane, *, actor: str, name: str, public_key: str) -> dict:
    ensure_governance_schema(plane)
    clean_name = str(name or "").strip()
    clean_key = str(public_key or "").strip()
    if not clean_name or len(clean_name) > 64:
        raise ValueError("SSH key name must be 1..64 characters")
    if (
        len(clean_key) > 8192
        or "PRIVATE KEY" in clean_key.upper()
        or any(ch in clean_key for ch in ("\n", "\r", "\0"))
        or not clean_key.startswith(ALLOWED_SSH_PREFIXES)
    ):
        raise ValueError("Public key must be a single-line OpenSSH key (ssh-ed25519, ecdsa-sha2-*, or ssh-rsa)")
    key_parts = clean_key.split()
    if len(key_parts) < 2 or not re.fullmatch(r"[A-Za-z0-9+/=]{16,8192}", key_parts[1]):
        raise ValueError("Public key material must be valid base64 OpenSSH key data")
    fp = "SHA256:" + hashlib.sha256(key_parts[1].encode("ascii", errors="ignore")).hexdigest()[:24]
    kid = cp.new_id("ssh")
    ts = cp.iso(None)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO user_ssh_keys (id, actor, name, public_key, fingerprint, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (kid, actor, clean_name, clean_key, fp, ts),
        )
        row = dict(plane.conn.execute("SELECT * FROM user_ssh_keys WHERE id=?", (kid,)).fetchone())
        plane.conn.execute("COMMIT")
        return row
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def list_user_ssh_keys(plane: cp.CloudControlPlane, *, actor: str) -> list[dict]:
    ensure_governance_schema(plane)
    rows = plane.conn.execute(
        "SELECT * FROM user_ssh_keys WHERE actor=? ORDER BY created_at DESC",
        (actor,),
    ).fetchall()
    return [dict(r) for r in rows]


def delete_user_ssh_key(plane: cp.CloudControlPlane, *, actor: str, key_id: str) -> dict:
    ensure_governance_schema(plane)
    row = plane.conn.execute("SELECT id, name FROM user_ssh_keys WHERE id=? AND actor=?", (key_id, actor)).fetchone()
    if row is None:
        raise cp.NotFoundError(f"SSH key {key_id!r} not found")
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute("DELETE FROM user_ssh_keys WHERE id=?", (key_id,))
        plane.conn.execute("COMMIT")
        return {"deleted": key_id, "name": row["name"]}
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


# ---------- 6. Signed Application Deployments, Rollback & Sleep ----------
def _validate_deployment_inputs(
    org_id: str, project_id: str, app_name: str, env: str, git_sha: str, image_digest: str, trivy_status: str, role: str
) -> tuple[str, str, str, str]:
    app = str(app_name or "").strip().lower()
    env_n = str(env or "dev").strip().lower()
    if not app or len(app) > 64:
        raise ValueError("app_name is required (1..64 chars)")
    if env_n not in ("dev", "staging", "prod"):
        raise ValueError("env must be one of dev, staging, prod")
    if env_n == "prod" and role not in ("admin", "owner", "operator"):
        raise cp.AuthorizationError("Only admins/owners/operators may record production deployments")
    if trivy_status not in ("passed", "blocked"):
        raise ValueError("trivy_status must be passed or blocked")
    if trivy_status == "blocked":
        raise ValueError("Deployment blocked by Trivy CVE gate (HIGH/CRITICAL findings)")
    sha_clean = str(git_sha or "a1b2c3d").strip()[:40]
    digest = str(image_digest or "").strip() or f"sha256:{hashlib.sha256(f'{org_id}/{project_id}/{app}/{sha_clean}'.encode()).hexdigest()}"
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("image_digest must be pinned by a valid 64-hex sha256: digest")
    return app, env_n, sha_clean, digest


def record_deployment(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    project_id: str,
    app_name: str,
    env: str = "dev",
    git_sha: str = "HEAD",
    image_digest: str = "",
    trivy_status: str = "passed",
    actor: str = "developer",
    role: str = "developer",
) -> dict:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.create", org_id, project_id)
    app, env_n, sha_clean, digest = _validate_deployment_inputs(
        org_id, project_id, app_name, env, git_sha, image_digest, trivy_status, role
    )
    dep_id = cp.new_id("dep")
    ts = cp.iso(None)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        freeze = plane.conn.execute(
            "SELECT reason FROM release_freezes WHERE org_id=? AND project_id=? AND env IN (?, 'all') LIMIT 1",
            (org_id, project_id, env_n),
        ).fetchone()
        if freeze is not None:
            raise cp.ControlPlaneError(f"Release freeze active for {env_n}: {freeze['reason']}")
        cur_max = plane.conn.execute(
            "SELECT COALESCE(MAX(revision), 0) AS mx FROM project_deployments WHERE org_id=? AND project_id=? AND app_name=? AND env=?",
            (org_id, project_id, app, env_n),
        ).fetchone()["mx"]
        plane.conn.execute(
            """INSERT INTO project_deployments
               (id, org_id, project_id, app_name, env, revision, git_sha, image_digest, trivy_status, argocd_sync, state, created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (dep_id, org_id, project_id, app, env_n, int(cur_max) + 1, sha_clean, digest, trivy_status, "Synced", "running", actor, ts),
        )
        row = dict(plane.conn.execute("SELECT * FROM project_deployments WHERE id=?", (dep_id,)).fetchone())
        plane._record_audit(actor, role, "deployment.create", org_id, project_id, dep_id, None, row, "allowed", f"Deployed {app} ({env_n}) rev {row['revision']}", None)
        plane.conn.execute("COMMIT")
        return row
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def list_deployments(plane: cp.CloudControlPlane, *, org_id: str, project_id: str, actor: str = "viewer", role: str = "viewer") -> list[dict]:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.list", org_id, project_id)
    rows = plane.conn.execute(
        "SELECT * FROM project_deployments WHERE org_id=? AND project_id=? ORDER BY created_at DESC LIMIT 50",
        (org_id, project_id),
    ).fetchall()
    return [dict(r) for r in rows]


def rollback_deployment(plane: cp.CloudControlPlane, *, org_id: str, project_id: str, deployment_id: str, actor: str = "developer", role: str = "developer") -> dict:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.update", org_id, project_id)
    target = plane.conn.execute(
        "SELECT * FROM project_deployments WHERE id=? AND org_id=? AND project_id=?",
        (deployment_id, org_id, project_id),
    ).fetchone()
    if target is None:
        raise cp.NotFoundError(f"Deployment {deployment_id!r} not found")
    if target["env"] == "prod" and role not in ("admin", "owner", "operator"):
        raise cp.AuthorizationError("Only admins/owners/operators may roll back production deployments")
    dep_id = cp.new_id("dep")
    ts = cp.iso(None)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        cur_max = plane.conn.execute(
            "SELECT COALESCE(MAX(revision), 0) AS mx FROM project_deployments WHERE org_id=? AND project_id=? AND app_name=? AND env=?",
            (org_id, project_id, target["app_name"], target["env"]),
        ).fetchone()["mx"]
        plane.conn.execute(
            """INSERT INTO project_deployments
               (id, org_id, project_id, app_name, env, revision, git_sha, image_digest, trivy_status, argocd_sync, state, created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (dep_id, org_id, project_id, target["app_name"], target["env"], int(cur_max) + 1,
             target["git_sha"], target["image_digest"], "passed", "Synced", "rolled_back", actor, ts),
        )
        row = dict(plane.conn.execute("SELECT * FROM project_deployments WHERE id=?", (dep_id,)).fetchone())
        plane._record_audit(actor, role, "deployment.rollback", org_id, project_id, dep_id, {"target_rev": target["revision"]}, row, "allowed", f"Rolled back {target['app_name']} to rev {target['revision']}", None)
        plane.conn.execute("COMMIT")
        return row
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def deployment_lifecycle_action(plane: cp.CloudControlPlane, *, org_id: str, project_id: str, deployment_id: str, action: str, actor: str = "developer", role: str = "developer") -> dict:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.update", org_id, project_id)
    if action not in ("restart", "sleep", "wake"):
        raise ValueError("action must be one of restart, sleep, wake")
    row = plane.conn.execute(
        "SELECT * FROM project_deployments WHERE id=? AND org_id=? AND project_id=?",
        (deployment_id, org_id, project_id),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Deployment {deployment_id!r} not found")
    if row["env"] == "prod" and role not in ("admin", "owner", "operator"):
        raise cp.AuthorizationError("Only admins/owners/operators may operate production deployments")
    if action == "sleep" and row["env"] == "prod":
        raise ValueError("Refusing to sleep a production deployment (only non-prod dev/staging apps may sleep)")
    new_state = "sleeping" if action == "sleep" else "running"
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute("UPDATE project_deployments SET state=? WHERE id=?", (new_state, deployment_id))
        updated = dict(plane.conn.execute("SELECT * FROM project_deployments WHERE id=?", (deployment_id,)).fetchone())
        plane._record_audit(actor, role, f"deployment.{action}", org_id, project_id, deployment_id, {"state": row["state"]}, {"state": new_state}, "allowed", f"{action} {row['app_name']}", None)
        plane.conn.execute("COMMIT")
        return updated
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


# ---------- 7. Ephemeral MR Previews with Expiry Countdowns ----------
def create_ephemeral_preview(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    project_id: str,
    app_name: str,
    mr_number: int,
    branch: str,
    ttl_hours: int = 48,
    actor: str = "developer",
    role: str = "developer",
    allowed_actions: set[str] | None = None,
) -> dict:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
    app = cv.validate_slug(str(app_name or "").strip().lower(), "app_name", error_cls=ValueError)
    if isinstance(mr_number, bool) or isinstance(ttl_hours, bool):
        raise ValueError("mr_number and ttl_hours must be integers, not booleans")
    mr = int(mr_number)
    br = str(branch or f"mr-{mr}").strip()[:64]
    ttl = int(ttl_hours)
    if mr <= 0:
        raise ValueError("app_name and positive mr_number are required")
    if ttl < 1 or ttl > 168:
        raise ValueError("ttl_hours must be between 1 and 168 (7 days max)")
    pid = cp.new_id("prv")
    now = datetime.now(timezone.utc)
    ts = cp.iso(now)
    exp = cp.iso(now + timedelta(hours=ttl))
    url = f"https://mr-{mr}.{app}.preview.{project_id}.swirl.internal"
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO ephemeral_previews
               (id, org_id, project_id, app_name, mr_number, branch, preview_url, status, created_by, created_at, expires_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (pid, org_id, project_id, app, mr, br, url, "active", actor, ts, exp),
        )
        row = dict(plane.conn.execute("SELECT * FROM ephemeral_previews WHERE id=?", (pid,)).fetchone())
        plane._record_audit(actor, role, "preview.create", org_id, project_id, pid, None, row, "allowed", f"Created MR !{mr} preview", None)
        plane.conn.execute("COMMIT")
        return row
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def list_ephemeral_previews(plane: cp.CloudControlPlane, *, org_id: str, project_id: str, actor: str = "viewer", role: str = "viewer") -> list[dict]:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.list", org_id, project_id)
    rows = plane.conn.execute(
        "SELECT * FROM ephemeral_previews WHERE org_id=? AND project_id=? ORDER BY created_at DESC",
        (org_id, project_id),
    ).fetchall()
    return [dict(r) for r in rows]


def delete_ephemeral_preview(plane: cp.CloudControlPlane, *, org_id: str, project_id: str, preview_id: str, actor: str = "developer", role: str = "developer") -> dict:
    ensure_governance_schema(plane)
    plane._enforce(actor, role, "resource.delete", org_id, project_id)
    row = plane.conn.execute(
        "SELECT * FROM ephemeral_previews WHERE id=? AND org_id=? AND project_id=?",
        (preview_id, org_id, project_id),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Preview {preview_id!r} not found")
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute("DELETE FROM ephemeral_previews WHERE id=?", (preview_id,))
        plane._record_audit(actor, role, "preview.delete", org_id, project_id, preview_id, dict(row), None, "allowed", f"Destroyed MR !{row['mr_number']} preview", None)
        plane.conn.execute("COMMIT")
        return {"deleted": preview_id, "mr_number": row["mr_number"]}
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise
