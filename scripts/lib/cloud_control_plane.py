#!/usr/bin/env python3
"""Ubicloud-inspired durable cloud control plane over Cozystack primitives (ADR 0043).

Provides:
  - Relational resource store (SQLite WAL; schema directly portable to PostgreSQL)
  - Typed resource IDs (vm_, net_, vol_, pg_, k8s_, bkt_, fw_, run_)
  - Atomic per-project quota & monthly spending-ceiling enforcement
  - Idempotency keys for safe API retries
  - Single policy decision point (owner/admin/developer/viewer/billing/agent + tag rules)
  - Append-only audit events (including denied requests)
  - Exact relational resource-hour metering (never estimated from Prometheus)
  - Transactional lease-based durable job engine ("strands") with crash-safe resume
  - Drift sweep comparing desired DB state against driver live state
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets
import sqlite3

import cloud_sizes
import cozystack_driver

PREFIXES = {
    "vm": "vm",
    "network": "net",
    "volume": "vol",
    "postgres": "pg",
    "kubernetes": "k8s",
    "bucket": "bkt",
    "firewall": "fw",
    "runner": "run",
}

ROLES = ("owner", "admin", "developer", "viewer", "billing", "agent")
MUTATING_ROLES = {"owner", "admin", "developer"}
READ_ACTIONS = {"resource.read", "resource.list", "quota.read", "audit.read", "metering.read", "size.list"}
WRITE_ACTIONS = {"resource.create", "resource.delete", "resource.update"}
ADMIN_ACTIONS = {"quota.set", "drift.sweep"}

DEFAULT_QUOTA = {
    "vcpu": 16,
    "memory_mib": 32768,
    "volume_gib": 500,
    "bucket_gib": 1000,
    "resources": 50,
    "monthly_ceiling_eur": 500.0,
}

PROVISION_STEPS = {
    "vm": ["validate_dependencies", "apply_driver", "verify_driver"],
    "network": ["apply_driver", "verify_driver"],
    "volume": ["apply_driver", "verify_driver"],
    "firewall": ["validate_dependencies", "apply_driver", "verify_driver"],
    "postgres": ["apply_driver", "verify_driver"],
    "kubernetes": ["apply_driver", "verify_driver"],
    "bucket": ["apply_driver", "verify_driver"],
    "runner": ["apply_driver", "verify_driver"],
}

HOURS_PER_MONTH = 730.0


class ControlPlaneError(RuntimeError):
    """Base error for cloud control plane operations."""


class AuthorizationError(ControlPlaneError):
    """Raised when the policy decision point refuses an action."""


class QuotaExceededError(ControlPlaneError):
    """Raised when a project quota or monthly EUR ceiling would be exceeded."""


class NotFoundError(ControlPlaneError):
    """Raised when a resource or job does not exist."""


def utcnow(now=None):
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def iso(dt):
    return utcnow(dt).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def new_id(prefix):
    return f"{prefix}_{secrets.token_hex(6)}"


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS project_quotas (
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    vcpu INTEGER NOT NULL,
    memory_mib INTEGER NOT NULL,
    volume_gib INTEGER NOT NULL,
    bucket_gib INTEGER NOT NULL,
    resources INTEGER NOT NULL,
    monthly_ceiling_eur REAL NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (org_id, project_id)
);

CREATE TABLE IF NOT EXISTS resources (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    region TEXT NOT NULL,
    size TEXT NOT NULL,
    monthly_eur REAL NOT NULL,
    desired_state TEXT NOT NULL,
    actual_state TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    conditions_json TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    idempotency_key TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT,
    purge_after TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_resources_idempotency
    ON resources (org_id, project_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS durable_jobs (
    id TEXT PRIMARY KEY,
    resource_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    steps_json TEXT NOT NULL,
    status TEXT NOT NULL,
    lease_owner TEXT,
    lease_expires_at TEXT,
    attempts INTEGER NOT NULL,
    max_attempts INTEGER NOT NULL,
    next_run_at TEXT NOT NULL,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS metering_intervals (
    id TEXT PRIMARY KEY,
    resource_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    size TEXT NOT NULL,
    monthly_eur REAL NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    resource_id TEXT,
    before_json TEXT,
    after_json TEXT,
    result TEXT NOT NULL,
    reason TEXT
);
"""


def authorize(role, action, tags=None, tag_scope=None, allowed_actions=None):
    """Single policy decision point shared by HTTP API, CLI, OpenTofu and MCP."""
    if role not in ROLES:
        return False, f"Unknown role {role!r}"
    if allowed_actions is not None and action not in allowed_actions:
        return False, f"Token scope does not allow action {action!r}"

    if action in READ_ACTIONS:
        return True, "allowed"
    if action in ADMIN_ACTIONS:
        if role in ("owner", "admin"):
            return True, "allowed"
        return False, f"Role {role!r} cannot perform administrative action {action!r}"
    if action in WRITE_ACTIONS:
        if role == "agent":
            # Agent tokens are read-only by default unless explicitly scoped and non-prod.
            if allowed_actions is None or action not in allowed_actions:
                return False, "Agent tokens are read-only by default"
            if (tags or {}).get("env") == "prod":
                return False, "Agent tokens cannot mutate prod-tagged resources"
            return True, "allowed"
        if role not in MUTATING_ROLES:
            return False, f"Role {role!r} is not permitted to mutate resources"
        if tag_scope:
            resource_tags = tags or {}
            for key, expected in tag_scope.items():
                if resource_tags.get(key) != expected:
                    return False, f"Tag policy requires {key}={expected}"
        return True, "allowed"
    return False, f"Unknown action {action!r}"


class CloudControlPlane:
    """Durable relational control plane for cloud resources and jobs."""

    def __init__(self, db_path, driver=None, catalog_path=cloud_sizes.DEFAULT_CATALOG_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.catalog_path = Path(catalog_path)
        self.catalog = cloud_sizes.load_catalogue(self.catalog_path)
        self.driver = driver if driver is not None else cozystack_driver.InMemoryCozystackDriver()
        self.conn = sqlite3.connect(str(self.db_path), isolation_level=None, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA_SQL)

    def close(self):
        self.conn.close()

    def _size_entry(self, kind, size_name):
        if kind in ("network", "firewall"):
            return {"name": size_name or "standard", "monthlyEur": 0.0}
        return cloud_sizes.get_size(kind, size_name, path=self.catalog_path)

    def _footprint(self, kind, size_entry):
        if kind in ("network", "firewall"):
            return {"vcpu": 0, "memory_mib": 0, "volume_gib": 0, "bucket_gib": 0, "resources": 1}
        return cloud_sizes.quota_footprint(kind, size_entry)

    def _record_audit(self, actor, role, action, org_id, project_id, resource_id, before, after, result, reason, now):
        self.conn.execute(
            """INSERT INTO audit_events
               (id, timestamp, actor, role, action, org_id, project_id, resource_id,
                before_json, after_json, result, reason)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (new_id("evt"), iso(now), actor, role, action, org_id, project_id, resource_id,
             json.dumps(before, sort_keys=True) if before is not None else None,
             json.dumps(after, sort_keys=True) if after is not None else None,
             result, reason),
        )

    def _enforce(self, actor, role, action, org_id, project_id, *, resource_id=None,
                 tags=None, tag_scope=None, allowed_actions=None, now=None):
        ok, reason = authorize(role, action, tags=tags, tag_scope=tag_scope, allowed_actions=allowed_actions)
        if not ok:
            self._record_audit(actor, role, action, org_id, project_id, resource_id,
                               None, None, "denied", reason, now)
            raise AuthorizationError(reason)

    def _row_to_resource(self, row):
        return {
            "id": row["id"],
            "kind": row["kind"],
            "org_id": row["org_id"],
            "project_id": row["project_id"],
            "name": row["name"],
            "region": row["region"],
            "size": row["size"],
            "monthly_eur": row["monthly_eur"],
            "desired_state": row["desired_state"],
            "actual_state": row["actual_state"],
            "spec": json.loads(row["spec_json"]),
            "conditions": json.loads(row["conditions_json"]),
            "tags": json.loads(row["tags_json"]),
            "idempotency_key": row["idempotency_key"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "deleted_at": row["deleted_at"],
            "purge_after": row["purge_after"],
        }

    def get_quota(self, org_id, project_id):
        row = self.conn.execute(
            "SELECT * FROM project_quotas WHERE org_id=? AND project_id=?", (org_id, project_id)
        ).fetchone()
        limits = dict(DEFAULT_QUOTA) if row is None else {
            "vcpu": row["vcpu"], "memory_mib": row["memory_mib"], "volume_gib": row["volume_gib"],
            "bucket_gib": row["bucket_gib"], "resources": row["resources"],
            "monthly_ceiling_eur": row["monthly_ceiling_eur"],
        }
        used = {"vcpu": 0, "memory_mib": 0, "volume_gib": 0, "bucket_gib": 0,
                "resources": 0, "monthly_eur": 0.0}
        active = self.conn.execute(
            "SELECT kind, size, monthly_eur FROM resources WHERE org_id=? AND project_id=? AND deleted_at IS NULL",
            (org_id, project_id),
        ).fetchall()
        for item in active:
            entry = self._size_entry(item["kind"], item["size"])
            fp = self._footprint(item["kind"], entry)
            for key in ("vcpu", "memory_mib", "volume_gib", "bucket_gib", "resources"):
                used[key] += fp[key]
            used["monthly_eur"] = round(used["monthly_eur"] + item["monthly_eur"], 2)
        return {"limits": limits, "used": used}

    def set_quota(self, org_id, project_id, limits, *, actor="system", role="admin", now=None):
        self._enforce(actor, role, "quota.set", org_id, project_id, now=now)
        merged = {**DEFAULT_QUOTA, **limits}
        ts = iso(now)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO project_quotas
                   (org_id, project_id, vcpu, memory_mib, volume_gib, bucket_gib, resources,
                    monthly_ceiling_eur, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(org_id, project_id) DO UPDATE SET
                     vcpu=excluded.vcpu, memory_mib=excluded.memory_mib,
                     volume_gib=excluded.volume_gib, bucket_gib=excluded.bucket_gib,
                     resources=excluded.resources, monthly_ceiling_eur=excluded.monthly_ceiling_eur,
                     updated_at=excluded.updated_at""",
                (org_id, project_id, int(merged["vcpu"]), int(merged["memory_mib"]),
                 int(merged["volume_gib"]), int(merged["bucket_gib"]), int(merged["resources"]),
                 float(merged["monthly_ceiling_eur"]), ts),
            )
            self._record_audit(actor, role, "quota.set", org_id, project_id, None,
                               None, merged, "allowed", "quota updated", now)
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise
        return self.get_quota(org_id, project_id)

    def create_resource(self, *, org_id, project_id, kind, name, size="standard", region="eu-west-1",
                        spec=None, tags=None, idempotency_key=None, actor="system", role="developer",
                        tag_scope=None, allowed_actions=None, now=None):
        if kind not in PREFIXES:
            raise ControlPlaneError(f"Unknown resource kind {kind!r}")
        tags = dict(tags or {})
        spec = dict(spec or {})
        self._enforce(actor, role, "resource.create", org_id, project_id,
                      tags=tags, tag_scope=tag_scope, allowed_actions=allowed_actions, now=now)
        size_entry = self._size_entry(kind, size)
        footprint = self._footprint(kind, size_entry)
        monthly_eur = float(size_entry["monthlyEur"])
        ts = iso(now)

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            if idempotency_key:
                existing = self.conn.execute(
                    "SELECT * FROM resources WHERE org_id=? AND project_id=? AND idempotency_key=?",
                    (org_id, project_id, idempotency_key),
                ).fetchone()
                if existing is not None:
                    job = self.conn.execute(
                        "SELECT id, status FROM durable_jobs WHERE resource_id=? ORDER BY created_at DESC LIMIT 1",
                        (existing["id"],),
                    ).fetchone()
                    self.conn.execute("COMMIT")
                    return self._row_to_resource(existing), (dict(job) if job else None)

            quota = self.get_quota(org_id, project_id)
            for key in ("vcpu", "memory_mib", "volume_gib", "bucket_gib", "resources"):
                if quota["used"][key] + footprint[key] > quota["limits"][key]:
                    raise QuotaExceededError(
                        f"Quota exceeded for {key}: used={quota['used'][key]} + requested={footprint[key]} "
                        f"> limit={quota['limits'][key]}"
                    )
            if quota["used"]["monthly_eur"] + monthly_eur > quota["limits"]["monthly_ceiling_eur"]:
                raise QuotaExceededError(
                    f"Monthly spending ceiling exceeded: used={quota['used']['monthly_eur']:.2f} + "
                    f"requested={monthly_eur:.2f} > ceiling={quota['limits']['monthly_ceiling_eur']:.2f} EUR"
                )

            res_id = new_id(PREFIXES[kind])
            conditions = [{"type": "Accepted", "status": "True", "timestamp": ts}]
            self.conn.execute(
                """INSERT INTO resources
                   (id, kind, org_id, project_id, name, region, size, monthly_eur,
                    desired_state, actual_state, spec_json, conditions_json, tags_json,
                    idempotency_key, created_at, updated_at, deleted_at, purge_after)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)""",
                (res_id, kind, org_id, project_id, name, region, size_entry["name"], monthly_eur,
                 "running", "provisioning", json.dumps(spec, sort_keys=True),
                 json.dumps(conditions), json.dumps(tags, sort_keys=True),
                 idempotency_key, ts, ts),
            )
            job_id = new_id("job")
            steps = PROVISION_STEPS[kind]
            self.conn.execute(
                """INSERT INTO durable_jobs
                   (id, resource_id, operation, step_index, steps_json, status,
                    lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                    last_error, created_at, updated_at)
                   VALUES (?, ?, 'provision', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
                (job_id, res_id, json.dumps(steps), ts, ts, ts),
            )
            self.conn.execute(
                """INSERT INTO metering_intervals
                   (id, resource_id, org_id, project_id, kind, size, monthly_eur, started_at, ended_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)""",
                (new_id("mtr"), res_id, org_id, project_id, kind, size_entry["name"], monthly_eur, ts),
            )
            created = self._row_to_resource(
                self.conn.execute("SELECT * FROM resources WHERE id=?", (res_id,)).fetchone()
            )
            self._record_audit(actor, role, "resource.create", org_id, project_id, res_id,
                               None, created, "allowed", "resource queued", now)
            self.conn.execute("COMMIT")
            return created, {"id": job_id, "status": "queued"}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def delete_resource(self, resource_id, *, retention_days=7, actor="system", role="developer",
                        tag_scope=None, allowed_actions=None, now=None):
        row = self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Resource {resource_id!r} not found")
        before = self._row_to_resource(row)
        self._enforce(actor, role, "resource.delete", before["org_id"], before["project_id"],
                      resource_id=resource_id, tags=before["tags"],
                      tag_scope=tag_scope, allowed_actions=allowed_actions, now=now)
        current_dt = utcnow(now)
        ts = iso(current_dt)
        purge = iso(current_dt + timedelta(days=retention_days))

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """UPDATE resources SET desired_state='deleted', actual_state='deleting',
                   deleted_at=?, purge_after=?, updated_at=? WHERE id=?""",
                (ts, purge, ts, resource_id),
            )
            self.conn.execute(
                "UPDATE metering_intervals SET ended_at=? WHERE resource_id=? AND ended_at IS NULL",
                (ts, resource_id),
            )
            job_id = new_id("job")
            self.conn.execute(
                """INSERT INTO durable_jobs
                   (id, resource_id, operation, step_index, steps_json, status,
                    lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                    last_error, created_at, updated_at)
                   VALUES (?, ?, 'delete', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
                (job_id, resource_id, json.dumps(["delete_driver", "finalize_delete"]), ts, ts, ts),
            )
            after = self._row_to_resource(
                self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone()
            )
            self._record_audit(actor, role, "resource.delete", before["org_id"], before["project_id"],
                               resource_id, before, after, "allowed", "deletion queued", now)
            self.conn.execute("COMMIT")
            return after, {"id": job_id, "status": "queued"}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def get_resource(self, resource_id, *, actor="system", role="viewer", now=None):
        row = self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Resource {resource_id!r} not found")
        res = self._row_to_resource(row)
        self._enforce(actor, role, "resource.read", res["org_id"], res["project_id"],
                      resource_id=resource_id, tags=res["tags"], now=now)
        return res

    def list_resources(self, org_id, project_id, *, kind=None, include_deleted=False,
                       actor="system", role="viewer", now=None):
        self._enforce(actor, role, "resource.list", org_id, project_id, now=now)
        clauses = ["org_id=?", "project_id=?"]
        params = [org_id, project_id]
        if kind:
            clauses.append("kind=?")
            params.append(kind)
        if not include_deleted:
            clauses.append("deleted_at IS NULL")
        rows = self.conn.execute(
            f"SELECT * FROM resources WHERE {' AND '.join(clauses)} ORDER BY created_at ASC",
            params,
        ).fetchall()
        return [self._row_to_resource(r) for r in rows]

    def list_audit_events(self, org_id, project_id, *, actor="system", role="viewer", now=None):
        self._enforce(actor, role, "audit.read", org_id, project_id, now=now)
        rows = self.conn.execute(
            "SELECT * FROM audit_events WHERE org_id=? AND project_id=? ORDER BY timestamp ASC",
            (org_id, project_id),
        ).fetchall()
        return [dict(r) for r in rows]

    def metering_report(self, org_id, project_id, *, as_of=None, actor="system", role="billing"):
        self._enforce(actor, role, "metering.read", org_id, project_id, now=as_of)
        cutoff = utcnow(as_of)
        rows = self.conn.execute(
            "SELECT * FROM metering_intervals WHERE org_id=? AND project_id=? ORDER BY started_at ASC",
            (org_id, project_id),
        ).fetchall()
        items = []
        total_eur = 0.0
        for row in rows:
            start = parse_iso(row["started_at"])
            end = parse_iso(row["ended_at"]) if row["ended_at"] else cutoff
            hours = max(0.0, (end - start).total_seconds() / 3600.0)
            cost = round(hours * (row["monthly_eur"] / HOURS_PER_MONTH), 4)
            total_eur += cost
            items.append({
                "resource_id": row["resource_id"],
                "kind": row["kind"],
                "size": row["size"],
                "hours": round(hours, 4),
                "monthly_eur": row["monthly_eur"],
                "accrued_eur": cost,
            })
        return {"org_id": org_id, "project_id": project_id, "as_of": iso(cutoff),
                "total_accrued_eur": round(total_eur, 4), "items": items}

    def render_resource_manifests(self, resource_id):
        row = self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Resource {resource_id!r} not found")
        res = self._row_to_resource(row)
        return cozystack_driver.render_manifests(res, self._size_entry(res["kind"], res["size"]))

    def _validate_dependencies(self, resource):
        spec = resource["spec"]
        for dep_key, expected_kind in (("networkId", "network"), ("targetResourceId", None)):
            dep_id = spec.get(dep_key)
            if not dep_id:
                continue
            dep = self.conn.execute("SELECT * FROM resources WHERE id=? AND deleted_at IS NULL", (dep_id,)).fetchone()
            if dep is None:
                raise ControlPlaneError(f"Dependency {dep_key}={dep_id!r} not found")
            if dep["org_id"] != resource["org_id"] or dep["project_id"] != resource["project_id"]:
                raise AuthorizationError(f"Cross-project dependency {dep_id!r} is forbidden")
            if expected_kind and dep["kind"] != expected_kind:
                raise ControlPlaneError(f"Dependency {dep_key} must be kind {expected_kind!r}")
        for vol_id in spec.get("volumeIds") or []:
            vol = self.conn.execute("SELECT * FROM resources WHERE id=? AND deleted_at IS NULL", (vol_id,)).fetchone()
            if vol is None or vol["kind"] != "volume":
                raise ControlPlaneError(f"Attached volume {vol_id!r} not found")
            if vol["org_id"] != resource["org_id"] or vol["project_id"] != resource["project_id"]:
                raise AuthorizationError(f"Cross-project volume {vol_id!r} is forbidden")

    def claim_next_job(self, worker_id, *, lease_seconds=60, now=None):
        """Transactionally claim one runnable or expired-lease job."""
        current = utcnow(now)
        ts = iso(current)
        lease_until = iso(current + timedelta(seconds=lease_seconds))
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                """SELECT * FROM durable_jobs
                   WHERE (status='queued' AND next_run_at <= ?)
                      OR (status='running' AND lease_expires_at <= ?)
                   ORDER BY created_at ASC LIMIT 1""",
                (ts, ts),
            ).fetchone()
            if row is None:
                self.conn.execute("COMMIT")
                return None
            self.conn.execute(
                """UPDATE durable_jobs
                   SET status='running', lease_owner=?, lease_expires_at=?,
                       attempts=attempts+1, updated_at=?
                   WHERE id=?""",
                (worker_id, lease_until, ts, row["id"]),
            )
            claimed = dict(self.conn.execute("SELECT * FROM durable_jobs WHERE id=?", (row["id"],)).fetchone())
            self.conn.execute("COMMIT")
            return claimed
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def run_job_step(self, job, worker_id, *, now=None, fail_on_step=None):
        """Execute steps of a claimed durable job; supports simulated crash injection."""
        steps = json.loads(job["steps_json"])
        step_index = job["step_index"]
        resource_row = self.conn.execute("SELECT * FROM resources WHERE id=?", (job["resource_id"],)).fetchone()
        if resource_row is None:
            raise NotFoundError(f"Resource {job['resource_id']!r} missing for job {job['id']}")
        resource = self._row_to_resource(resource_row)
        size_entry = self._size_entry(resource["kind"], resource["size"])

        while step_index < len(steps):
            step = steps[step_index]
            if fail_on_step and step == fail_on_step:
                raise RuntimeError(f"Simulated worker crash during step {step!r}")
            try:
                if step == "validate_dependencies":
                    self._validate_dependencies(resource)
                elif step == "apply_driver":
                    self.driver.apply(resource, size_entry)
                elif step == "verify_driver":
                    if not self.driver.verify(resource):
                        raise ControlPlaneError(f"Driver did not confirm {resource['id']} ready")
                elif step == "delete_driver":
                    self.driver.delete(resource["id"])
                elif step == "finalize_delete":
                    pass
                else:
                    raise ControlPlaneError(f"Unknown job step {step!r}")
            except Exception as exc:
                ts = iso(now)
                backoff = min(300, 2 ** min(job["attempts"], 8))
                next_run = iso(utcnow(now) + timedelta(seconds=backoff))
                failed_permanently = job["attempts"] >= job["max_attempts"]
                self.conn.execute(
                    """UPDATE durable_jobs SET status=?, lease_owner=NULL, lease_expires_at=NULL,
                       next_run_at=?, last_error=?, updated_at=? WHERE id=?""",
                    ("failed" if failed_permanently else "queued", next_run, str(exc), ts, job["id"]),
                )
                if failed_permanently:
                    self.conn.execute(
                        "UPDATE resources SET actual_state='failed', updated_at=? WHERE id=?",
                        (ts, resource["id"]),
                    )
                raise

            step_index += 1
            ts = iso(now)
            self.conn.execute(
                "UPDATE durable_jobs SET step_index=?, updated_at=? WHERE id=? AND lease_owner=?",
                (step_index, ts, job["id"], worker_id),
            )

        ts = iso(now)
        final_state = "deleted" if job["operation"] == "delete" else "running"
        conditions = list(resource["conditions"])
        conditions.append({"type": "Ready" if final_state == "running" else "Deleted", "status": "True", "timestamp": ts})
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                "UPDATE durable_jobs SET status='completed', lease_owner=NULL, lease_expires_at=NULL, updated_at=? WHERE id=?",
                (ts, job["id"]),
            )
            self.conn.execute(
                "UPDATE resources SET actual_state=?, conditions_json=?, updated_at=? WHERE id=?",
                (final_state, json.dumps(conditions), ts, resource["id"]),
            )
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise
        return final_state

    def reconcile_all(self, worker_id="worker-1", *, now=None):
        """Drain all runnable durable jobs."""
        processed = []
        while True:
            job = self.claim_next_job(worker_id, now=now)
            if job is None:
                break
            state = self.run_job_step(job, worker_id, now=now)
            processed.append((job["id"], job["resource_id"], state))
        return processed

    def list_stuck_jobs(self, *, now=None):
        ts = iso(now)
        rows = self.conn.execute(
            """SELECT * FROM durable_jobs
               WHERE status='failed' OR (status='running' AND lease_expires_at <= ?)
               ORDER BY updated_at ASC""",
            (ts,),
        ).fetchall()
        return [dict(r) for r in rows]

    def reconcile_drift(self, *, actor="system", role="admin", now=None):
        """Compare DB desired running resources against live driver state."""
        self._enforce(actor, role, "drift.sweep", "platform", "platform", now=now)
        desired = {
            row["id"] for row in self.conn.execute(
                "SELECT id FROM resources WHERE desired_state='running' AND actual_state='running' AND deleted_at IS NULL"
            ).fetchall()
        }
        live = self.driver.live_resource_ids()
        return {
            "missing_in_driver": sorted(desired - live),
            "orphaned_in_driver": sorted(live - desired),
            "in_sync": desired == live,
        }
