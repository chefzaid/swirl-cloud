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
import hashlib
import json
import math
from pathlib import Path
import re
import secrets
import sqlite3
import threading

import cloud_placement
import cloud_rate_card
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
    "loadbalancer": "lb",
    "public_ip": "ip",
    "valkey": "vk",
    "clickhouse": "ch",
    "mariadb": "mdb",
    "kafka": "kfk",
    "rabbitmq": "rmq",
    "nats": "nts",
    "opensearch": "os",
    "qdrant": "qd",
    "ferretdb": "fdb",
}

ROLES = ("owner", "admin", "developer", "viewer", "billing", "agent")
MUTATING_ROLES = {"owner", "admin", "developer"}
READ_ACTIONS = {"resource.read", "resource.list", "quota.read", "audit.read", "metering.read", "size.list", "api_key.list", "host.list", "peering.list", "snapshot.list", "order.list"}
WRITE_ACTIONS = {"resource.create", "resource.delete", "resource.update", "peering.request", "snapshot.create", "snapshot.restore", "snapshot.delete", "order.request"}
ADMIN_ACTIONS = {"quota.set", "drift.sweep", "api_key.create", "api_key.revoke", "host.enroll", "host.drain", "host.retire", "peering.approve", "org.suspend", "org.unsuspend", "org_policy.set", "order.approve"}

QUOTA_KEYS = ("vcpu", "memory_mib", "volume_gib", "bucket_gib", "public_ips", "loadbalancers", "gpus", "resources")

DEFAULT_QUOTA = {
    "vcpu": 16,
    "memory_mib": 32768,
    "volume_gib": 500,
    "bucket_gib": 1000,
    "public_ips": 5,
    "loadbalancers": 5,
    "gpus": 4,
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
    "loadbalancer": ["apply_driver", "verify_driver"],
    "public_ip": ["apply_driver", "verify_driver"],
    "valkey": ["apply_driver", "verify_driver"],
    "clickhouse": ["apply_driver", "verify_driver"],
    "mariadb": ["apply_driver", "verify_driver"],
    "kafka": ["apply_driver", "verify_driver"],
    "rabbitmq": ["apply_driver", "verify_driver"],
    "nats": ["apply_driver", "verify_driver"],
    "opensearch": ["apply_driver", "verify_driver"],
    "qdrant": ["apply_driver", "verify_driver"],
    "ferretdb": ["apply_driver", "verify_driver"],
}

HOURS_PER_MONTH = 730.0


class ControlPlaneError(RuntimeError):
    """Base error for cloud control plane operations."""


class AuthorizationError(ControlPlaneError):
    """Raised when the policy decision point refuses an action."""


class QuotaExceededError(ControlPlaneError):
    """Raised when a project or organization quota or monthly EUR ceiling would be exceeded."""


class ApprovalRequiredError(ControlPlaneError):
    """Raised when an order exceeds the organization's dual-approval threshold."""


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
    public_ips INTEGER NOT NULL DEFAULT 5,
    loadbalancers INTEGER NOT NULL DEFAULT 5,
    gpus INTEGER NOT NULL DEFAULT 4,
    resources INTEGER NOT NULL,
    monthly_ceiling_eur REAL NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (org_id, project_id)
);

CREATE TABLE IF NOT EXISTS hosts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    region TEXT NOT NULL,
    zone TEXT NOT NULL,
    arch TEXT NOT NULL,
    total_vcpu REAL NOT NULL,
    total_memory_mib INTEGER NOT NULL,
    total_disk_gib INTEGER NOT NULL,
    total_gpus INTEGER NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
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
    host_id TEXT,
    spec_json TEXT NOT NULL,
    conditions_json TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    endpoints_json TEXT NOT NULL DEFAULT '{}',
    live_conditions_json TEXT NOT NULL DEFAULT '[]',
    last_synced_at TEXT,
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

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL,
    allowed_actions_json TEXT,
    tag_scope_json TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS org_suspensions (
    org_id TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    suspended_by TEXT NOT NULL,
    suspended_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS release_freezes (
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    env TEXT NOT NULL,
    reason TEXT NOT NULL,
    set_by TEXT NOT NULL,
    set_at TEXT NOT NULL,
    PRIMARY KEY (org_id, project_id, env)
);

CREATE TABLE IF NOT EXISTS org_order_policies (
    org_id TEXT PRIMARY KEY,
    monthly_ceiling_eur REAL,
    dual_approval_threshold_eur REAL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS order_approvals (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    size TEXT NOT NULL,
    region TEXT NOT NULL,
    monthly_eur REAL NOT NULL,
    spec_json TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    approved_by TEXT,
    status TEXT NOT NULL,
    resource_id TEXT,
    reason TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT
);

CREATE TABLE IF NOT EXISTS snapshots (
    id TEXT PRIMARY KEY,
    source_resource_id TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    snapshot_class TEXT NOT NULL,
    size TEXT NOT NULL,
    region TEXT NOT NULL,
    source_spec_json TEXT NOT NULL,
    status TEXT NOT NULL,
    retention_days INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE TABLE IF NOT EXISTS peerings (
    id TEXT PRIMARY KEY,
    source_network_id TEXT NOT NULL,
    target_network_id TEXT NOT NULL,
    source_org_id TEXT NOT NULL,
    source_project_id TEXT NOT NULL,
    target_org_id TEXT NOT NULL,
    target_project_id TEXT NOT NULL,
    endpoint_resource_id TEXT,
    endpoint_port INTEGER,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    approved_at TEXT
);

CREATE TABLE IF NOT EXISTS projects_directory (
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    environment TEXT NOT NULL DEFAULT 'dev',
    default_region TEXT NOT NULL DEFAULT 'eu-west-1',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (org_id, project_id)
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


def hash_api_key(plaintext):
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def principal_from_oidc_claims(claims, org_id, project_id):
    """Map verified Keycloak OIDC JWT claims to a control-plane principal.

    Refuses tokens that carry no recognized group or realm role.
    """
    actor = claims.get("preferred_username") or claims.get("email") or claims.get("sub")
    if not actor:
        raise AuthorizationError("OIDC token missing subject/username claim")
    raw_groups = set(claims.get("groups") or [])
    groups = {g.lstrip("/") for g in raw_groups}
    realm_roles = set((claims.get("realm_access") or {}).get("roles") or [])
    all_claims = groups | realm_roles

    if "platform-admins" in all_claims or f"org-{org_id}-admin" in all_claims:
        return {"actor": actor, "role": "admin", "org_id": org_id, "project_id": project_id}
    if f"project-{project_id}-owner" in all_claims:
        return {"actor": actor, "role": "owner", "org_id": org_id, "project_id": project_id}
    if f"project-{project_id}-developer" in all_claims or f"project-{project_id}-dev" in all_claims:
        return {"actor": actor, "role": "developer", "org_id": org_id, "project_id": project_id}
    if f"project-{project_id}-billing" in all_claims:
        return {"actor": actor, "role": "billing", "org_id": org_id, "project_id": project_id}
    if "platform-readers" in all_claims or f"project-{project_id}-viewer" in all_claims:
        return {"actor": actor, "role": "viewer", "org_id": org_id, "project_id": project_id}
    raise AuthorizationError(f"OIDC user {actor!r} has no access group for {org_id}/{project_id}")


def authorize(role, action, tags=None, tag_scope=None, allowed_actions=None,
              release_frozen=False, freeze_reason=None):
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
            if release_frozen:
                env_name = (tags or {}).get("env", "prod")
                return False, f"Release freeze active for env={env_name}: {freeze_reason or 'frozen'}"
            return True, "allowed"
        if role not in MUTATING_ROLES:
            return False, f"Role {role!r} is not permitted to mutate resources"
        if tag_scope:
            resource_tags = tags or {}
            for key, expected in tag_scope.items():
                if resource_tags.get(key) != expected:
                    return False, f"Tag policy requires {key}={expected}"
        if release_frozen:
            env_name = (tags or {}).get("env", "prod")
            return False, f"Release freeze active for env={env_name}: {freeze_reason or 'frozen'}"
        return True, "allowed"
    return False, f"Unknown action {action!r}"


class _BufferedCursor:
    """Thread-safe materialized cursor snapshot returned by _ThreadSafeConnection."""

    def __init__(self, rows, rowcount, lastrowid, description):
        self._rows = rows
        self._idx = 0
        self.rowcount = rowcount
        self.lastrowid = lastrowid
        self.description = description

    def fetchone(self):
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return row

    def fetchall(self):
        rest = self._rows[self._idx:]
        self._idx = len(self._rows)
        return rest

    def fetchmany(self, size=1):
        end = min(self._idx + max(int(size), 0), len(self._rows))
        chunk = self._rows[self._idx:end]
        self._idx = end
        return chunk

    def __iter__(self):
        return iter(self.fetchall())


class _ThreadSafeConnection:
    """Serialize SQLite C-API calls and explicit BEGIN..COMMIT/ROLLBACK transactions across worker threads."""

    def __init__(self, raw_conn):
        self._raw = raw_conn
        self._lock = threading.RLock()
        self._tx_depth = 0

    def execute(self, sql, parameters=()):
        head = sql.lstrip().upper()
        is_begin = head.startswith("BEGIN")
        is_end = head.startswith(("COMMIT", "ROLLBACK"))
        if is_begin:
            self._lock.acquire()
            try:
                cur = self._raw.execute(sql, parameters)
                self._tx_depth += 1
                rows = cur.fetchall() if cur.description is not None else []
                return _BufferedCursor(rows, cur.rowcount, cur.lastrowid, cur.description)
            except Exception:
                self._lock.release()
                raise
        with self._lock:
            try:
                cur = self._raw.execute(sql, parameters)
                rows = cur.fetchall() if cur.description is not None else []
                return _BufferedCursor(rows, cur.rowcount, cur.lastrowid, cur.description)
            finally:
                if is_end and self._tx_depth > 0:
                    self._tx_depth -= 1
                    self._lock.release()

    def executemany(self, sql, seq_of_parameters):
        with self._lock:
            cur = self._raw.executemany(sql, seq_of_parameters)
            return _BufferedCursor([], cur.rowcount, cur.lastrowid, cur.description)

    def executescript(self, sql_script):
        with self._lock:
            return self._raw.executescript(sql_script)

    def commit(self):
        with self._lock:
            return self._raw.commit()

    def rollback(self):
        with self._lock:
            return self._raw.rollback()

    def backup(self, target, *args, **kwargs):
        with self._lock:
            raw_target = getattr(target, "_raw", target)
            return self._raw.backup(raw_target, *args, **kwargs)

    def close(self):
        with self._lock:
            return self._raw.close()

    def __enter__(self):
        self._lock.acquire()
        return self._raw.__enter__()

    def __exit__(self, exc_type, exc, tb):
        try:
            return self._raw.__exit__(exc_type, exc, tb)
        finally:
            self._lock.release()

    def __getattr__(self, name):
        return getattr(self._raw, name)


class CloudControlPlane:
    """Durable relational control plane for cloud resources and jobs."""

    def __init__(self, db_path, driver=None, catalog_path=cloud_sizes.DEFAULT_CATALOG_PATH, *, pg_conn=None):
        self.catalog_path = Path(catalog_path)
        self.catalog = cloud_sizes.load_catalogue(self.catalog_path)
        self.driver = driver if driver is not None else cozystack_driver.InMemoryCozystackDriver()
        self._last_drift = None
        if pg_conn is not None or (isinstance(db_path, str) and db_path.strip().lower().startswith(("postgresql://", "postgres://"))):
            import cloud_pg_adapter
            import cloud_pg_schema
            self.db_path = Path("postgresql")
            self.db_backend = "postgresql"
            self.conn = pg_conn if pg_conn is not None else cloud_pg_adapter.PostgresConnection(db_path.strip())
            self.conn.executescript(cloud_pg_schema.generate_postgres_ddl())
        else:
            self.db_path = Path(db_path)
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self.db_backend = "sqlite"
            raw_conn = sqlite3.connect(str(self.db_path), isolation_level=None, check_same_thread=False)
            raw_conn.row_factory = sqlite3.Row
            self.conn = _ThreadSafeConnection(raw_conn)
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.executescript(SCHEMA_SQL)
            cloud_rate_card.ensure_schema(self.conn)
            cols = {row["name"] for row in self.conn.execute("PRAGMA table_info(resources)").fetchall()}
            if "host_id" not in cols:
                self.conn.execute("ALTER TABLE resources ADD COLUMN host_id TEXT")
            if "endpoints_json" not in cols:
                self.conn.execute("ALTER TABLE resources ADD COLUMN endpoints_json TEXT NOT NULL DEFAULT '{}'")
            if "live_conditions_json" not in cols:
                self.conn.execute("ALTER TABLE resources ADD COLUMN live_conditions_json TEXT NOT NULL DEFAULT '[]'")
            if "last_synced_at" not in cols:
                self.conn.execute("ALTER TABLE resources ADD COLUMN last_synced_at TEXT")
            qcols = {row["name"] for row in self.conn.execute("PRAGMA table_info(project_quotas)").fetchall()}
            for col_name, default_val in (("public_ips", 5), ("loadbalancers", 5), ("gpus", 4)):
                if col_name not in qcols:
                    self.conn.execute(f"ALTER TABLE project_quotas ADD COLUMN {col_name} INTEGER NOT NULL DEFAULT {default_val}")

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def _size_entry(self, kind, size_name):
        if kind in ("network", "firewall"):
            return {"name": size_name or "standard", "monthlyEur": 0.0}
        # The operator's rate card prices new orders, approvals and resizes; existing
        # resources keep the monthly_eur locked when they were ordered.
        return cloud_rate_card.apply_to_entry(
            self.conn, kind, cloud_sizes.get_size(kind, size_name, path=self.catalog_path))

    def _require_driver_capability(self, kind):
        """Refuse an order the live driver cannot provision (its operator API is not installed)."""
        capabilities = getattr(self.driver, "capabilities", None)
        if not callable(capabilities):
            return
        info = capabilities().get(kind)
        if info and not info["available"]:
            raise ControlPlaneError(
                f"This cluster cannot provision {kind!r} yet: it does not serve {', '.join(info['missing'])}"
            )

    def _footprint(self, kind, size_entry, spec=None):
        if kind in ("network", "firewall"):
            return {k: (1 if k == "resources" else 0) for k in QUOTA_KEYS}
        fp = cloud_sizes.quota_footprint(kind, size_entry)
        if spec and "gpus" in spec and spec["gpus"] is not None:
            raw_gpus = spec["gpus"]
            if isinstance(raw_gpus, bool) or not isinstance(raw_gpus, int) or raw_gpus < 0:
                raise ControlPlaneError(f"spec.gpus must be a non-negative integer, got {raw_gpus!r}")
            if raw_gpus > fp["gpus"]:
                fp = {**fp, "gpus": raw_gpus}
        return fp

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

    def set_release_freeze(self, org_id, project_id, *, env="prod", frozen=True,
                           reason="scheduled release freeze", actor="system", role="admin",
                           allowed_actions=None, now=None):
        """Enable or clear a release freeze for (org, project, env), enforced by authorize()."""
        if not isinstance(frozen, bool):
            raise ControlPlaneError("frozen must be a boolean")
        if not isinstance(env, str) or not env.strip() or len(env.strip()) > 64:
            raise ControlPlaneError("env must be a non-empty string (<= 64 chars)")
        env = env.strip()
        self._enforce(actor, role, "org_policy.set", org_id, project_id, allowed_actions=allowed_actions, now=now)
        ts = iso(now)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            if frozen:
                self.conn.execute(
                    """INSERT INTO release_freezes (org_id, project_id, env, reason, set_by, set_at)
                       VALUES (?, ?, ?, ?, ?, ?)
                       ON CONFLICT(org_id, project_id, env) DO UPDATE SET
                         reason=excluded.reason, set_by=excluded.set_by, set_at=excluded.set_at""",
                    (org_id, project_id, env, reason, actor, ts),
                )
            else:
                self.conn.execute(
                    "DELETE FROM release_freezes WHERE org_id=? AND project_id=? AND env=?",
                    (org_id, project_id, env),
                )
            state = {"env": env, "frozen": bool(frozen), "reason": reason if frozen else None}
            self._record_audit(actor, role, "release_freeze.set", org_id, project_id, f"{project_id}:{env}",
                               None, state, "allowed", reason if frozen else "freeze lifted", now)
            self.conn.execute("COMMIT")
            return state
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def get_release_freeze(self, org_id, project_id, env="prod"):
        row = self.conn.execute(
            "SELECT * FROM release_freezes WHERE org_id=? AND project_id=? AND env=?",
            (org_id, project_id, env),
        ).fetchone()
        if row is None:
            return {"env": env, "frozen": False, "reason": None}
        return {"env": row["env"], "frozen": True, "reason": row["reason"], "set_by": row["set_by"], "set_at": row["set_at"]}

    def _enforce(self, actor, role, action, org_id, project_id, *, resource_id=None,
                 tags=None, tag_scope=None, allowed_actions=None, now=None):
        release_frozen = False
        freeze_reason = None
        if action in WRITE_ACTIONS:
            env_tag = (tags or {}).get("env")
            if env_tag:
                f_row = self.conn.execute(
                    "SELECT reason FROM release_freezes WHERE org_id=? AND project_id=? AND env=?",
                    (org_id, project_id, env_tag),
                ).fetchone()
                if f_row is not None:
                    release_frozen = True
                    freeze_reason = f_row["reason"]
        ok, reason = authorize(
            role, action, tags=tags, tag_scope=tag_scope, allowed_actions=allowed_actions,
            release_frozen=release_frozen, freeze_reason=freeze_reason,
        )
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
            "host_id": row["host_id"],
            "spec": json.loads(row["spec_json"]),
            "conditions": json.loads(row["conditions_json"]),
            "tags": json.loads(row["tags_json"]),
            "endpoints": json.loads(row["endpoints_json"] or "{}"),
            "live_conditions": json.loads(row["live_conditions_json"] or "[]"),
            "last_synced_at": row["last_synced_at"],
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
            "bucket_gib": row["bucket_gib"], "public_ips": row["public_ips"],
            "loadbalancers": row["loadbalancers"], "gpus": row["gpus"],
            "resources": row["resources"], "monthly_ceiling_eur": row["monthly_ceiling_eur"],
        }
        used = dict.fromkeys(QUOTA_KEYS, 0)
        used["monthly_eur"] = 0.0
        active = self.conn.execute(
            "SELECT kind, size, monthly_eur, spec_json FROM resources WHERE org_id=? AND project_id=? AND deleted_at IS NULL",
            (org_id, project_id),
        ).fetchall()
        for item in active:
            entry = self._size_entry(item["kind"], item["size"])
            fp = self._footprint(item["kind"], entry, json.loads(item["spec_json"]))
            for key in QUOTA_KEYS:
                used[key] += fp[key]
            used["monthly_eur"] = round(used["monthly_eur"] + item["monthly_eur"], 2)
        return {"limits": limits, "used": used}

    def get_org_quota_rollup(self, org_id):
        """Aggregate active resource consumption across every project in an organization."""
        totals = dict.fromkeys(QUOTA_KEYS, 0)
        totals["monthly_eur"] = 0.0
        by_project = {}
        active = self.conn.execute(
            "SELECT project_id, kind, size, monthly_eur, spec_json FROM resources WHERE org_id=? AND deleted_at IS NULL",
            (org_id,),
        ).fetchall()
        for item in active:
            pid = item["project_id"]
            if pid not in by_project:
                by_project[pid] = {**dict.fromkeys(QUOTA_KEYS, 0), "monthly_eur": 0.0}
            entry = self._size_entry(item["kind"], item["size"])
            fp = self._footprint(item["kind"], entry, json.loads(item["spec_json"]))
            for key in QUOTA_KEYS:
                totals[key] += fp[key]
                by_project[pid][key] += fp[key]
            totals["monthly_eur"] = round(totals["monthly_eur"] + item["monthly_eur"], 2)
            by_project[pid]["monthly_eur"] = round(by_project[pid]["monthly_eur"] + item["monthly_eur"], 2)
        org_pol = self.get_org_order_policy(org_id)
        return {
            "org_id": org_id,
            "currency": cloud_rate_card.currency(self.conn),
            "monthly_ceiling_eur": org_pol["monthly_ceiling_eur"],
            "totals": totals,
            "projects": by_project,
        }

    def set_quota(self, org_id, project_id, limits, *, actor="system", role="admin", allowed_actions=None, now=None):
        self._enforce(actor, role, "quota.set", org_id, project_id, allowed_actions=allowed_actions, now=now)
        if not isinstance(limits, dict):
            raise ControlPlaneError("Quota limits must be a JSON object")
        merged = {**DEFAULT_QUOTA, **limits}
        for qk in QUOTA_KEYS:
            val = merged[qk]
            if isinstance(val, bool) or not math.isfinite(float(val)) or int(val) < 0:
                raise ControlPlaneError(f"Quota limit {qk!r} must be a non-negative integer")
        raw_ceil = merged["monthly_ceiling_eur"]
        if isinstance(raw_ceil, bool) or not math.isfinite(float(raw_ceil)) or float(raw_ceil) < 0:
            raise ControlPlaneError("Quota limit 'monthly_ceiling_eur' must be a finite number >= 0")
        ts = iso(now)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO project_quotas
                   (org_id, project_id, vcpu, memory_mib, volume_gib, bucket_gib,
                    public_ips, loadbalancers, gpus, resources, monthly_ceiling_eur, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(org_id, project_id) DO UPDATE SET
                     vcpu=excluded.vcpu, memory_mib=excluded.memory_mib,
                     volume_gib=excluded.volume_gib, bucket_gib=excluded.bucket_gib,
                     public_ips=excluded.public_ips, loadbalancers=excluded.loadbalancers,
                     gpus=excluded.gpus, resources=excluded.resources,
                     monthly_ceiling_eur=excluded.monthly_ceiling_eur,
                     updated_at=excluded.updated_at""",
                (org_id, project_id, int(merged["vcpu"]), int(merged["memory_mib"]),
                 int(merged["volume_gib"]), int(merged["bucket_gib"]),
                 int(merged["public_ips"]), int(merged["loadbalancers"]), int(merged["gpus"]),
                 int(merged["resources"]), float(merged["monthly_ceiling_eur"]), ts),
            )
            self._record_audit(actor, role, "quota.set", org_id, project_id, None,
                               None, merged, "allowed", "quota updated", now)
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise
        return self.get_quota(org_id, project_id)

    def enroll_host(self, *, name, region="eu-west-1", zone="a", arch="x86_64",
                    total_vcpu, total_memory_mib, total_disk_gib, total_gpus=0,
                    actor="system", role="admin", allowed_actions=None, now=None):
        self._enforce(actor, role, "host.enroll", "platform", "platform", allowed_actions=allowed_actions, now=now)
        if arch not in ("x86_64", "arm64"):
            raise ControlPlaneError(f"Unsupported host architecture {arch!r}")
        for label, val in (("total_vcpu", total_vcpu), ("total_memory_mib", total_memory_mib),
                           ("total_disk_gib", total_disk_gib), ("total_gpus", total_gpus)):
            try:
                if isinstance(val, bool) or not math.isfinite(float(val)):
                    raise ControlPlaneError(f"{label} must be a finite numeric value")
            except (TypeError, ValueError):
                raise ControlPlaneError(f"{label} must be a finite numeric value") from None
        tv, tm, td, tg = float(total_vcpu), int(total_memory_mib), int(total_disk_gib), int(total_gpus)
        if tv <= 0 or tm <= 0 or td <= 0 or tg < 0:
            raise ControlPlaneError("Host capacity values must be positive (gpus >= 0)")
        ts = iso(now)
        host_id = new_id("host")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO hosts
                   (id, name, region, zone, arch, total_vcpu, total_memory_mib, total_disk_gib,
                    total_gpus, status, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ready', ?, ?)""",
                (host_id, name, region, zone, arch, float(total_vcpu), int(total_memory_mib),
                 int(total_disk_gib), int(total_gpus), ts, ts),
            )
            host = dict(self.conn.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone())
            self._record_audit(actor, role, "host.enroll", "platform", "platform", host_id,
                               None, host, "allowed", "host enrolled", now)
            self.conn.execute("COMMIT")
            return host
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def _host_usage_map(self):
        usage = {}
        rows = self.conn.execute(
            "SELECT host_id, kind, size, spec_json FROM resources WHERE host_id IS NOT NULL AND deleted_at IS NULL"
        ).fetchall()
        for r in rows:
            entry = self._size_entry(r["kind"], r["size"])
            demand = cloud_placement.effective_demand(r["kind"], entry, json.loads(r["spec_json"]))
            acc = usage.setdefault(r["host_id"], {"vcpu": 0.0, "memory_mib": 0, "disk_gib": 0, "gpus": 0})
            acc["vcpu"] = round(acc["vcpu"] + demand["vcpu"], 4)
            acc["memory_mib"] += demand["memory_mib"]
            acc["disk_gib"] += demand["disk_gib"]
            acc["gpus"] += demand["gpus"]
        return usage

    def list_hosts(self, *, region=None, actor="system", role="viewer", allowed_actions=None, now=None):
        self._enforce(actor, role, "host.list", "platform", "platform", allowed_actions=allowed_actions, now=now)
        query = "SELECT * FROM hosts"
        params = []
        if region:
            query += " WHERE region=?"
            params.append(region)
        query += " ORDER BY region ASC, zone ASC, name ASC"
        usage = self._host_usage_map()
        hosts = []
        for row in self.conn.execute(query, params).fetchall():
            h = dict(row)
            h["used"] = usage.get(h["id"], {"vcpu": 0.0, "memory_mib": 0, "disk_gib": 0, "gpus": 0})
            hosts.append(h)
        return hosts

    def drain_host(self, host_id, *, actor="system", role="admin", allowed_actions=None, now=None):
        """Enter maintenance mode and evacuate active resources onto ready peer hosts in the same region."""
        self._enforce(actor, role, "host.drain", "platform", "platform", resource_id=host_id,
                      allowed_actions=allowed_actions, now=now)
        row = self.conn.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Host {host_id!r} not found")
        if row["status"] == "retired":
            raise ControlPlaneError(f"Host {host_id!r} is already retired")
        ts = iso(now)

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            cur = self.conn.execute(
                "UPDATE hosts SET status='maintenance', updated_at=? WHERE id=? AND status != 'retired'",
                (ts, host_id),
            )
            if cur.rowcount != 1:
                raise ControlPlaneError(f"Host {host_id!r} is already retired")
            all_hosts = [dict(h) for h in self.conn.execute("SELECT * FROM hosts ORDER BY name ASC").fetchall()]
            usage = self._host_usage_map()
            to_move = self.conn.execute(
                "SELECT * FROM resources WHERE host_id=? AND deleted_at IS NULL ORDER BY created_at ASC",
                (host_id,),
            ).fetchall()
            migrations = []
            for res_row in to_move:
                res = self._row_to_resource(res_row)
                size_entry = self._size_entry(res["kind"], res["size"])
                demand = cloud_placement.effective_demand(res["kind"], size_entry, res["spec"])
                arch = res["spec"].get("arch", row["arch"])
                target = cloud_placement.select_host(
                    all_hosts, usage, region=res["region"], arch=arch, demand=demand,
                    exclude_host_ids={host_id},
                )
                acc = usage.setdefault(target["id"], {"vcpu": 0.0, "memory_mib": 0, "disk_gib": 0, "gpus": 0})
                acc["vcpu"] = round(acc["vcpu"] + demand["vcpu"], 4)
                acc["memory_mib"] += demand["memory_mib"]
                acc["disk_gib"] += demand["disk_gib"]
                acc["gpus"] += demand["gpus"]
                migrations.append((res, target["id"]))

            plan = []
            for res, target_host_id in migrations:
                self.conn.execute(
                    "UPDATE resources SET host_id=?, updated_at=? WHERE id=?",
                    (target_host_id, ts, res["id"]),
                )
                job_id = new_id("job")
                self.conn.execute(
                    """INSERT INTO durable_jobs
                       (id, resource_id, operation, step_index, steps_json, status,
                        lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                        last_error, created_at, updated_at)
                       VALUES (?, ?, 'migrate', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
                    (job_id, res["id"], json.dumps(["apply_driver", "verify_driver"]), ts, ts, ts),
                )
                plan.append({"resource_id": res["id"], "from_host": host_id, "to_host": target_host_id, "job_id": job_id})
            self._record_audit(actor, role, "host.drain", "platform", "platform", host_id,
                               {"status": row["status"]}, {"status": "maintenance", "migrations": plan},
                               "allowed", "host drained", now)
            self.conn.execute("COMMIT")
            return {"host_id": host_id, "status": "maintenance", "migrations": plan}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def retire_host(self, host_id, *, actor="system", role="admin", allowed_actions=None, now=None):
        self._enforce(actor, role, "host.retire", "platform", "platform", resource_id=host_id,
                      allowed_actions=allowed_actions, now=now)
        row = self.conn.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Host {host_id!r} not found")
        remaining = self.conn.execute(
            "SELECT count(*) FROM resources WHERE host_id=? AND deleted_at IS NULL", (host_id,)
        ).fetchone()[0]
        if remaining > 0:
            raise ControlPlaneError(f"Host {host_id!r} still hosts {remaining} active resource(s); drain it first")
        ts = iso(now)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute("UPDATE hosts SET status='retired', updated_at=? WHERE id=?", (ts, host_id))
            self._record_audit(actor, role, "host.retire", "platform", "platform", host_id,
                               {"status": row["status"]}, {"status": "retired"}, "allowed", "host retired", now)
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise
        return {"host_id": host_id, "status": "retired"}

    def suspend_organization(self, org_id, *, reason, actor="system", role="admin", allowed_actions=None, now=None):
        """Operator abuse suspension: blocks new orders, halts VMs/runners and revokes active API keys."""
        self._enforce(actor, role, "org.suspend", org_id, "platform", allowed_actions=allowed_actions, now=now)
        ts = iso(now)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO org_suspensions (org_id, reason, suspended_by, suspended_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(org_id) DO UPDATE SET reason=excluded.reason, suspended_by=excluded.suspended_by, suspended_at=excluded.suspended_at""",
                (org_id, reason, actor, ts),
            )
            running = self.conn.execute(
                "SELECT id FROM resources WHERE org_id=? AND kind IN ('vm','runner') AND desired_state='running' AND deleted_at IS NULL",
                (org_id,),
            ).fetchall()
            stopped_ids = []
            for r in running:
                self.conn.execute(
                    "UPDATE resources SET desired_state='stopped', actual_state='stopping', updated_at=? WHERE id=?",
                    (ts, r["id"]),
                )
                self.conn.execute(
                    """INSERT INTO durable_jobs
                       (id, resource_id, operation, step_index, steps_json, status,
                        lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                        last_error, created_at, updated_at)
                       VALUES (?, ?, 'stop', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
                    (new_id("job"), r["id"], json.dumps(["apply_driver", "verify_driver"]), ts, ts, ts),
                )
                stopped_ids.append(r["id"])
            revoked = self.conn.execute(
                "UPDATE api_keys SET revoked_at=? WHERE org_id=? AND revoked_at IS NULL", (ts, org_id)
            ).rowcount
            self._record_audit(actor, role, "org.suspend", org_id, "platform", org_id,
                               None, {"reason": reason, "stopped": stopped_ids, "revoked_keys": revoked},
                               "allowed", "organization suspended", now)
            self.conn.execute("COMMIT")
            return {"org_id": org_id, "suspended": True, "reason": reason,
                    "stopped_resources": stopped_ids, "revoked_keys": revoked}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def unsuspend_organization(self, org_id, *, actor="system", role="admin", allowed_actions=None, now=None):
        self._enforce(actor, role, "org.unsuspend", org_id, "platform", allowed_actions=allowed_actions, now=now)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute("DELETE FROM org_suspensions WHERE org_id=?", (org_id,))
            self._record_audit(actor, role, "org.unsuspend", org_id, "platform", org_id,
                               {"suspended": True}, {"suspended": False}, "allowed", "organization unsuspended", now)
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise
        return {"org_id": org_id, "suspended": False}

    def _check_not_suspended(self, org_id):
        row = self.conn.execute("SELECT reason FROM org_suspensions WHERE org_id=?", (org_id,)).fetchone()
        if row is not None:
            raise AuthorizationError(f"Organization {org_id!r} is suspended: {row['reason']}")

    def get_org_order_policy(self, org_id):
        row = self.conn.execute("SELECT * FROM org_order_policies WHERE org_id=?", (org_id,)).fetchone()
        used_row = self.conn.execute(
            "SELECT COALESCE(SUM(monthly_eur), 0.0) AS total FROM resources WHERE org_id=? AND deleted_at IS NULL",
            (org_id,),
        ).fetchone()
        return {
            "org_id": org_id,
            "monthly_ceiling_eur": row["monthly_ceiling_eur"] if row else None,
            "dual_approval_threshold_eur": row["dual_approval_threshold_eur"] if row else None,
            "org_monthly_eur_used": round(float(used_row["total"]), 2),
            "updated_at": row["updated_at"] if row else None,
        }

    def set_org_order_policy(self, org_id, *, monthly_ceiling_eur=None, dual_approval_threshold_eur=None,
                             actor="system", role="admin", allowed_actions=None, now=None):
        """Set organization-wide monthly spending ceiling and/or two-person approval threshold (TODO §57)."""
        self._enforce(actor, role, "org_policy.set", org_id, "platform", allowed_actions=allowed_actions, now=now)
        if monthly_ceiling_eur is not None:
            if isinstance(monthly_ceiling_eur, bool) or not math.isfinite(float(monthly_ceiling_eur)) or float(monthly_ceiling_eur) < 0:
                raise ControlPlaneError("monthly_ceiling_eur must be a finite non-negative number")
        if dual_approval_threshold_eur is not None:
            if isinstance(dual_approval_threshold_eur, bool) or not math.isfinite(float(dual_approval_threshold_eur)) or float(dual_approval_threshold_eur) < 0:
                raise ControlPlaneError("dual_approval_threshold_eur must be a finite non-negative number")
        before = self.get_org_order_policy(org_id)
        ts = iso(now)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO org_order_policies (org_id, monthly_ceiling_eur, dual_approval_threshold_eur, updated_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(org_id) DO UPDATE SET
                     monthly_ceiling_eur=excluded.monthly_ceiling_eur,
                     dual_approval_threshold_eur=excluded.dual_approval_threshold_eur,
                     updated_at=excluded.updated_at""",
                (org_id,
                 float(monthly_ceiling_eur) if monthly_ceiling_eur is not None else None,
                 float(dual_approval_threshold_eur) if dual_approval_threshold_eur is not None else None,
                 ts),
            )
            after = self.get_org_order_policy(org_id)
            self._record_audit(actor, role, "org_policy.set", org_id, "platform", org_id,
                               before, after, "allowed", "organization order policy updated", now)
            self.conn.execute("COMMIT")
            return after
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def request_order_approval(self, *, org_id, project_id, kind, name, size="standard", region="eu-west-1",
                               spec=None, tags=None, actor="developer", role="developer", now=None):
        """Submit a high-value order for second-person approval."""
        self._check_not_suspended(org_id)
        self._enforce(actor, role, "order.request", org_id, project_id, now=now)
        size_entry = self._size_entry(kind, size)
        monthly_eur = float(size_entry["monthlyEur"])
        ts = iso(now)
        appr_id = new_id("appr")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO order_approvals
                   (id, org_id, project_id, kind, name, size, region, monthly_eur,
                    spec_json, tags_json, requested_by, approved_by, status, resource_id, reason, created_at, decided_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'pending', NULL, NULL, ?, NULL)""",
                (appr_id, org_id, project_id, kind, name, size_entry["name"], region, monthly_eur,
                 json.dumps(spec or {}, sort_keys=True), json.dumps(tags or {}, sort_keys=True),
                 actor, ts),
            )
            rec = dict(self.conn.execute("SELECT * FROM order_approvals WHERE id=?", (appr_id,)).fetchone())
            self._record_audit(actor, role, "order.request", org_id, project_id, appr_id,
                               None, rec, "allowed", "order submitted for dual approval", now)
            self.conn.execute("COMMIT")
            return rec
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def list_order_approvals(self, org_id, project_id, *, actor="system", role="viewer", now=None):
        self._enforce(actor, role, "order.list", org_id, project_id, now=now)
        rows = self.conn.execute(
            "SELECT * FROM order_approvals WHERE org_id=? AND project_id=? ORDER BY created_at ASC",
            (org_id, project_id),
        ).fetchall()
        return [dict(r) for r in rows]

    def approve_order(self, approval_id, *, org_id=None, project_id=None,
                      actor="owner", role="owner", now=None):
        """Second-person approval of a pending high-value order; refuses self-approval."""
        row = self.conn.execute("SELECT * FROM order_approvals WHERE id=?", (approval_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Order approval {approval_id!r} not found")
        if (org_id is not None and row["org_id"] != org_id) or (
            project_id is not None and row["project_id"] != project_id
        ):
            raise NotFoundError("Order approval not in project")
        if row["status"] != "pending":
            raise ControlPlaneError(f"Order approval {approval_id!r} is already {row['status']}")
        if not str(actor or "").strip() or str(actor).strip().casefold() == str(row["requested_by"] or "").strip().casefold():
            raise AuthorizationError("Two-person approval rule forbids self-approval of your own order")
        self._enforce(actor, role, "order.approve", row["org_id"], row["project_id"], resource_id=approval_id, now=now)

        # Atomically claim the pending approval before provisioning so concurrent
        # approvals cannot provision duplicate resources for the same approval_id.
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            claimed = self.conn.execute(
                "UPDATE order_approvals SET status='approving', approved_by=? WHERE id=? AND status='pending'",
                (actor, approval_id),
            ).rowcount
            if claimed != 1:
                raise ControlPlaneError(f"Order approval {approval_id!r} is no longer pending")
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

        try:
            created, job = self.create_resource(
                org_id=row["org_id"],
                project_id=row["project_id"],
                kind=row["kind"],
                name=row["name"],
                size=row["size"],
                region=row["region"],
                spec=json.loads(row["spec_json"]),
                tags={**json.loads(row["tags_json"]), "approved_by": actor},
                actor=actor,
                role=role,
                approval_id=approval_id,
                now=now,
            )
        except Exception:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute(
                    "UPDATE order_approvals SET status='pending', approved_by=NULL WHERE id=? AND status='approving'",
                    (approval_id,),
                )
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
            raise
        ts = iso(now)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                "UPDATE order_approvals SET status='executed', approved_by=?, resource_id=?, decided_at=? WHERE id=? AND status='approving'",
                (actor, created["id"], ts, approval_id),
            )
            after = dict(self.conn.execute("SELECT * FROM order_approvals WHERE id=?", (approval_id,)).fetchone())
            self._record_audit(actor, role, "order.approve", row["org_id"], row["project_id"], approval_id,
                               dict(row), after, "allowed", "order approved and provisioned", now)
            self.conn.execute("COMMIT")
            return {"approval": after, "resource": created, "operation": job}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def reject_order(self, approval_id, *, reason="rejected", org_id=None, project_id=None,
                     actor="owner", role="owner", now=None):
        row = self.conn.execute("SELECT * FROM order_approvals WHERE id=?", (approval_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Order approval {approval_id!r} not found")
        if (org_id is not None and row["org_id"] != org_id) or (
            project_id is not None and row["project_id"] != project_id
        ):
            raise NotFoundError("Order approval not in project")
        if row["status"] != "pending":
            raise ControlPlaneError(f"Order approval {approval_id!r} is already {row['status']}")
        self._enforce(actor, role, "order.approve", row["org_id"], row["project_id"], resource_id=approval_id, now=now)
        ts = iso(now)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            cur = self.conn.execute(
                "UPDATE order_approvals SET status='rejected', approved_by=?, reason=?, decided_at=? WHERE id=? AND status='pending'",
                (actor, reason, ts, approval_id),
            )
            if cur.rowcount != 1:
                raise ControlPlaneError(f"Order approval {approval_id!r} is no longer pending")
            after = dict(self.conn.execute("SELECT * FROM order_approvals WHERE id=?", (approval_id,)).fetchone())
            self._record_audit(actor, role, "order.reject", row["org_id"], row["project_id"], approval_id,
                               dict(row), after, "allowed", reason, now)
            self.conn.execute("COMMIT")
            return after
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def create_resource(self, *, org_id, project_id, kind, name, size="standard", region="eu-west-1",
                        spec=None, tags=None, idempotency_key=None, actor="system", role="developer",
                        tag_scope=None, allowed_actions=None, approval_id=None, now=None):
        if kind not in PREFIXES:
            raise ControlPlaneError(f"Unknown resource kind {kind!r}")
        if tags is not None and not isinstance(tags, dict):
            raise ControlPlaneError("Resource tags must be a JSON object")
        if spec is not None and not isinstance(spec, dict):
            raise ControlPlaneError("Resource spec must be a JSON object")
        tags = dict(tags or {})
        spec = dict(spec or {})
        self._check_not_suspended(org_id)
        # Abuse limit (TODO §54): port 25 is closed by default unless explicitly granted by an admin.
        allow_smtp = spec.get("allowSmtpPort25") is True and role in ("owner", "admin")
        if kind == "loadbalancer":
            raw_ports = spec.get("ports")
            if raw_ports is not None and not isinstance(raw_ports, list):
                raise ControlPlaneError("Loadbalancer ports must be a list of port objects")
            for port_cfg in raw_ports or []:
                if not isinstance(port_cfg, dict):
                    raise ControlPlaneError("Loadbalancer port entry must be an object")
                raw_p = port_cfg.get("port", 0)
                if isinstance(raw_p, bool):
                    raise ControlPlaneError("Loadbalancer port must be an integer, not boolean")
                if int(raw_p) == 25 and not allow_smtp:
                    raise AuthorizationError("Abuse policy blocks port 25 unless explicitly granted by an administrator")
        if kind == "firewall":
            raw_egress = spec.get("egress")
            if raw_egress is not None and not isinstance(raw_egress, list):
                raise ControlPlaneError("Firewall egress rules must be a list of rule objects")
            for rule in raw_egress or []:
                if not isinstance(rule, dict):
                    raise ControlPlaneError("Firewall egress rule must be an object")
                raw_p = rule.get("port", 0)
                raw_end = rule.get("endPort", raw_p)
                if isinstance(raw_p, bool) or isinstance(raw_end, bool):
                    raise ControlPlaneError("Firewall port must be an integer, not boolean")
                start_p = int(raw_p)
                end_p = int(raw_end) if raw_end is not None else start_p
                if start_p <= 25 <= end_p and not allow_smtp:
                    raise AuthorizationError("Abuse policy blocks outbound port 25 unless explicitly granted by an administrator")
        if kind == "postgres":
            raw_exts = spec.get("extensions")
            if raw_exts is not None and not isinstance(raw_exts, list):
                raise ControlPlaneError("PostgreSQL extensions must be a list of extension names")
            disallowed = [e for e in (raw_exts or []) if e not in cozystack_driver.ALLOWED_PG_EXTENSIONS]
            if disallowed:
                raise ControlPlaneError(f"Disallowed PostgreSQL extension(s): {', '.join(disallowed)}")
        self._enforce(actor, role, "resource.create", org_id, project_id,
                      tags=tags, tag_scope=tag_scope, allowed_actions=allowed_actions, now=now)
        self._require_driver_capability(kind)
        size_entry = self._size_entry(kind, size)
        footprint = self._footprint(kind, size_entry, spec)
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
            for key in QUOTA_KEYS:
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
            org_pol = self.get_org_order_policy(org_id)
            if org_pol["monthly_ceiling_eur"] is not None:
                if org_pol["org_monthly_eur_used"] + monthly_eur > org_pol["monthly_ceiling_eur"]:
                    raise QuotaExceededError(
                        f"Organization monthly spending ceiling exceeded: org_used={org_pol['org_monthly_eur_used']:.2f} + "
                        f"requested={monthly_eur:.2f} > org_ceiling={org_pol['monthly_ceiling_eur']:.2f} EUR"
                    )
            if org_pol["dual_approval_threshold_eur"] is not None and monthly_eur > org_pol["dual_approval_threshold_eur"]:
                if not approval_id:
                    raise ApprovalRequiredError(
                        f"Order of {monthly_eur:.2f} EUR/mo exceeds dual-approval threshold "
                        f"({org_pol['dual_approval_threshold_eur']:.2f} EUR/mo); submit via order approvals"
                    )
                appr = self.conn.execute(
                    "SELECT * FROM order_approvals WHERE id=? AND org_id=? AND project_id=? AND status='approving' AND approved_by=?",
                    (approval_id, org_id, project_id, actor),
                ).fetchone()
                if appr is None:
                    raise ApprovalRequiredError(f"Invalid or unapproved approval_id {approval_id!r}")

            host_id = None
            demand = cloud_placement.effective_demand(kind, size_entry, spec)
            region_hosts = [dict(h) for h in self.conn.execute(
                "SELECT * FROM hosts WHERE region=? ORDER BY name ASC", (region,)
            ).fetchall()]
            if region_hosts and (demand["vcpu"] > 0 or demand["memory_mib"] > 0 or demand["disk_gib"] > 0):
                usage = self._host_usage_map()
                group = tags.get("anti_affinity_group")
                avoid = set()
                if group:
                    peers = self.conn.execute(
                        "SELECT host_id, tags_json FROM resources WHERE org_id=? AND project_id=? AND host_id IS NOT NULL AND deleted_at IS NULL",
                        (org_id, project_id),
                    ).fetchall()
                    avoid = {p["host_id"] for p in peers if json.loads(p["tags_json"]).get("anti_affinity_group") == group}
                else:
                    peers = self.conn.execute(
                        "SELECT host_id FROM resources WHERE org_id=? AND project_id=? AND kind=? AND host_id IS NOT NULL AND deleted_at IS NULL",
                        (org_id, project_id, kind),
                    ).fetchall()
                    avoid = {p["host_id"] for p in peers}
                chosen = cloud_placement.select_host(
                    region_hosts, usage, region=region, arch=spec.get("arch", "x86_64"),
                    demand=demand, avoid_host_ids=avoid,
                )
                host_id = chosen["id"]

            res_id = new_id(PREFIXES[kind])
            conditions = [{"type": "Accepted", "status": "True", "timestamp": ts}]
            self.conn.execute(
                """INSERT INTO resources
                   (id, kind, org_id, project_id, name, region, size, monthly_eur,
                    desired_state, actual_state, host_id, spec_json, conditions_json, tags_json,
                    idempotency_key, created_at, updated_at, deleted_at, purge_after)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)""",
                (res_id, kind, org_id, project_id, name, region, size_entry["name"], monthly_eur,
                 "running", "provisioning", host_id, json.dumps(spec, sort_keys=True),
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

    def set_resource_state(self, resource_id, desired_state, *, actor="system", role="developer",
                           tag_scope=None, allowed_actions=None, now=None):
        """Start or stop a resource (e.g., KubeVirt VM runStrategy Always <-> Halted)."""
        if desired_state not in ("running", "stopped"):
            raise ControlPlaneError(f"Unsupported target state {desired_state!r}")
        row = self.conn.execute("SELECT * FROM resources WHERE id=? AND deleted_at IS NULL", (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Resource {resource_id!r} not found")
        before = self._row_to_resource(row)
        self._enforce(actor, role, "resource.update", before["org_id"], before["project_id"],
                      resource_id=resource_id, tags=before["tags"],
                      tag_scope=tag_scope, allowed_actions=allowed_actions, now=now)
        ts = iso(now)
        op = "stop" if desired_state == "stopped" else "start"
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            cur = self.conn.execute(
                "UPDATE resources SET desired_state=?, actual_state=?, updated_at=? WHERE id=? AND deleted_at IS NULL",
                (desired_state, "stopping" if desired_state == "stopped" else "starting", ts, resource_id),
            )
            if cur.rowcount != 1:
                raise NotFoundError(f"Resource {resource_id!r} not found")
            job_id = new_id("job")
            self.conn.execute(
                """INSERT INTO durable_jobs
                   (id, resource_id, operation, step_index, steps_json, status,
                    lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                    last_error, created_at, updated_at)
                   VALUES (?, ?, ?, 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
                (job_id, resource_id, op, json.dumps(["apply_driver", "verify_driver"]), ts, ts, ts),
            )
            after = self._row_to_resource(self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone())
            self._record_audit(actor, role, "resource.update", before["org_id"], before["project_id"],
                               resource_id, before, after, "allowed", f"state -> {desired_state}", now)
            self.conn.execute("COMMIT")
            return after, {"id": job_id, "status": "queued"}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def resize_resource(self, resource_id, new_size, *, actor="system", role="developer",
                        tag_scope=None, allowed_actions=None, now=None):
        """Resize a resource atomically: checks non-shrinking disk, quota/ceiling delta, host capacity and splits metering."""
        row = self.conn.execute("SELECT * FROM resources WHERE id=? AND deleted_at IS NULL", (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Resource {resource_id!r} not found")
        before = self._row_to_resource(row)
        self._enforce(actor, role, "resource.update", before["org_id"], before["project_id"],
                      resource_id=resource_id, tags=before["tags"],
                      tag_scope=tag_scope, allowed_actions=allowed_actions, now=now)
        old_entry = self._size_entry(before["kind"], before["size"])
        new_entry = self._size_entry(before["kind"], new_size)
        old_fp = self._footprint(before["kind"], old_entry)
        new_fp = self._footprint(before["kind"], new_entry)
        if new_fp["volume_gib"] < old_fp["volume_gib"]:
            raise ControlPlaneError(
                f"Volumes never shrink: {before['size']} ({old_fp['volume_gib']} GiB) -> "
                f"{new_size} ({new_fp['volume_gib']} GiB)"
            )
        new_price = float(new_entry["monthlyEur"])
        ts = iso(now)

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            quota = self.get_quota(before["org_id"], before["project_id"])
            for key in ("vcpu", "memory_mib", "volume_gib", "bucket_gib"):
                delta = new_fp[key] - old_fp[key]
                if quota["used"][key] + delta > quota["limits"][key]:
                    raise QuotaExceededError(
                        f"Resize exceeds quota for {key}: used={quota['used'][key]} + delta={delta} > limit={quota['limits'][key]}"
                    )
            price_delta = round(new_price - float(before["monthly_eur"]), 2)
            if quota["used"]["monthly_eur"] + price_delta > quota["limits"]["monthly_ceiling_eur"]:
                raise QuotaExceededError(
                    f"Resize exceeds monthly ceiling: {quota['used']['monthly_eur'] + price_delta:.2f} > "
                    f"{quota['limits']['monthly_ceiling_eur']:.2f} EUR"
                )

            host_id = before["host_id"]
            if host_id:
                usage = self._host_usage_map()
                old_demand = cloud_placement.effective_demand(before["kind"], old_entry, before["spec"])
                new_demand = cloud_placement.effective_demand(before["kind"], new_entry, before["spec"])
                if host_id in usage:
                    usage[host_id]["vcpu"] = max(0.0, round(usage[host_id]["vcpu"] - old_demand["vcpu"], 4))
                    usage[host_id]["memory_mib"] = max(0, usage[host_id]["memory_mib"] - old_demand["memory_mib"])
                    usage[host_id]["disk_gib"] = max(0, usage[host_id]["disk_gib"] - old_demand["disk_gib"])
                region_hosts = [dict(h) for h in self.conn.execute(
                    "SELECT * FROM hosts WHERE region=? ORDER BY name ASC", (before["region"],)
                ).fetchall()]
                chosen = cloud_placement.select_host(
                    region_hosts, usage, region=before["region"],
                    arch=before["spec"].get("arch", "x86_64"), demand=new_demand,
                )
                host_id = chosen["id"]

            self.conn.execute(
                "UPDATE resources SET size=?, monthly_eur=?, host_id=?, actual_state='resizing', updated_at=? WHERE id=?",
                (new_entry["name"], new_price, host_id, ts, resource_id),
            )
            self.conn.execute(
                "UPDATE metering_intervals SET ended_at=? WHERE resource_id=? AND ended_at IS NULL",
                (ts, resource_id),
            )
            self.conn.execute(
                """INSERT INTO metering_intervals
                   (id, resource_id, org_id, project_id, kind, size, monthly_eur, started_at, ended_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)""",
                (new_id("mtr"), resource_id, before["org_id"], before["project_id"],
                 before["kind"], new_entry["name"], new_price, ts),
            )
            job_id = new_id("job")
            self.conn.execute(
                """INSERT INTO durable_jobs
                   (id, resource_id, operation, step_index, steps_json, status,
                    lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                    last_error, created_at, updated_at)
                   VALUES (?, ?, 'resize', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
                (job_id, resource_id, json.dumps(["apply_driver", "verify_driver"]), ts, ts, ts),
            )
            after = self._row_to_resource(self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone())
            self._record_audit(actor, role, "resource.update", before["org_id"], before["project_id"],
                               resource_id, before, after, "allowed", f"resize {before['size']} -> {new_entry['name']}", now)
            self.conn.execute("COMMIT")
            return after, {"id": job_id, "status": "queued"}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def rebuild_vm(self, resource_id, new_image, *, ssh_public_key=None, actor="system", role="developer",
                   tag_scope=None, allowed_actions=None, catalog_path=None, now=None):
        """Rebuild a VM's root disk from a verified official or custom image while keeping volumes/network intact."""
        import cloud_images

        row = self.conn.execute(
            "SELECT * FROM resources WHERE id=? AND kind='vm' AND deleted_at IS NULL",
            (resource_id,),
        ).fetchone()
        if row is None:
            raise NotFoundError(f"VM {resource_id!r} not found")
        before = self._row_to_resource(row)
        self._check_not_suspended(before["org_id"])
        self._enforce(actor, role, "resource.update", before["org_id"], before["project_id"],
                      resource_id=resource_id, tags=before["tags"],
                      tag_scope=tag_scope, allowed_actions=allowed_actions, now=now)

        arch = before["spec"].get("arch", "x86_64")
        resolved = cloud_images.resolve_image(
            self,
            org_id=before["org_id"],
            project_id=before["project_id"],
            image_id=new_image,
            arch=arch,
            catalog_path=catalog_path or cloud_images.DEFAULT_VM_IMAGES_PATH,
        )

        new_spec = dict(before["spec"])
        previous_image = new_spec.get("image", "")
        new_spec["image"] = resolved["id"]
        new_spec["imageSha256"] = resolved["sha256"]
        new_spec["rebuildCount"] = int(new_spec.get("rebuildCount") or 0) + 1
        if ssh_public_key:
            new_spec["sshPublicKey"] = ssh_public_key

        ts = iso(now)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                "UPDATE resources SET spec_json=?, desired_state='running', actual_state='rebuilding', updated_at=? WHERE id=?",
                (json.dumps(new_spec, sort_keys=True), ts, resource_id),
            )
            job_id = new_id("job")
            self.conn.execute(
                """INSERT INTO durable_jobs
                   (id, resource_id, operation, step_index, steps_json, status,
                    lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                    last_error, created_at, updated_at)
                   VALUES (?, ?, 'rebuild', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
                (job_id, resource_id, json.dumps(["apply_driver", "verify_driver"]), ts, ts, ts),
            )
            after = self._row_to_resource(self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone())
            self._record_audit(
                actor, role, "resource.update", before["org_id"], before["project_id"],
                resource_id, before, after, "allowed",
                f"rebuild image {previous_image!r} -> {resolved['id']!r}", now,
            )
            self.conn.execute("COMMIT")
            return after, {"id": job_id, "status": "queued", "image": resolved}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def reboot_vm(self, resource_id, *, force=False, actor="system", role="developer",
                  tag_scope=None, allowed_actions=None, now=None):
        """Trigger a graceful or forced reboot of a running KubeVirt VM."""
        row = self.conn.execute("SELECT * FROM resources WHERE id=? AND kind='vm' AND deleted_at IS NULL",
                                (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"VM {resource_id!r} not found")
        before = self._row_to_resource(row)
        self._enforce(actor, role, "resource.update", before["org_id"], before["project_id"],
                      resource_id=resource_id, tags=before["tags"], tag_scope=tag_scope,
                      allowed_actions=allowed_actions, now=now)
        ts = iso(now)
        new_spec = dict(before["spec"])
        new_spec["rebootCount"] = int(new_spec.get("rebootCount") or 0) + 1
        new_spec["lastRebootAt"] = ts
        job_id = new_id("job")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                "UPDATE resources SET spec_json=?, desired_state='running', updated_at=? WHERE id=?",
                (json.dumps(new_spec, sort_keys=True), ts, resource_id),
            )
            self.conn.execute(
                """INSERT INTO durable_jobs
                   (id, resource_id, operation, step_index, steps_json, status,
                    lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                    last_error, created_at, updated_at)
                   VALUES (?, ?, 'reboot', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
                (job_id, resource_id, json.dumps(["apply_driver", "verify_driver"]), ts, ts, ts),
            )
            after = self._row_to_resource(self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone())
            self._record_audit(
                actor, role, "resource.update", before["org_id"], before["project_id"],
                resource_id, before, after, "allowed",
                f"reboot vm (force={bool(force)})", now,
            )
            self.conn.execute("COMMIT")
            return after, {"id": job_id, "status": "queued", "force": bool(force)}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def attach_vm_volume(self, resource_id, volume_id, *, actor="system", role="developer",
                         tag_scope=None, allowed_actions=None, now=None):
        """Hot-attach a project block volume to a KubeVirt VM."""
        row = self.conn.execute("SELECT * FROM resources WHERE id=? AND kind='vm' AND deleted_at IS NULL",
                                (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"VM {resource_id!r} not found")
        before = self._row_to_resource(row)
        vol_row = self.conn.execute(
            "SELECT * FROM resources WHERE id=? AND kind='volume' AND org_id=? AND project_id=? AND deleted_at IS NULL",
            (volume_id, before["org_id"], before["project_id"]),
        ).fetchone()
        if vol_row is None:
            raise NotFoundError(f"Volume {volume_id!r} not found in project {before['org_id']}/{before['project_id']}")
        self._enforce(actor, role, "resource.update", before["org_id"], before["project_id"],
                      resource_id=resource_id, tags=before["tags"], tag_scope=tag_scope,
                      allowed_actions=allowed_actions, now=now)
        new_spec = dict(before["spec"])
        vols = list(new_spec.get("volumeIds") or [])
        if volume_id in vols:
            raise ControlPlaneError(f"Volume {volume_id!r} is already attached to VM {resource_id!r}")
        vols.append(volume_id)
        new_spec["volumeIds"] = vols
        ts = iso(now)
        job_id = new_id("job")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                "UPDATE resources SET spec_json=?, updated_at=? WHERE id=?",
                (json.dumps(new_spec, sort_keys=True), ts, resource_id),
            )
            self.conn.execute(
                """INSERT INTO durable_jobs
                   (id, resource_id, operation, step_index, steps_json, status,
                    lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                    last_error, created_at, updated_at)
                   VALUES (?, ?, 'attach_volume', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
                (job_id, resource_id, json.dumps(["apply_driver", "verify_driver"]), ts, ts, ts),
            )
            after = self._row_to_resource(self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone())
            self._record_audit(
                actor, role, "resource.update", before["org_id"], before["project_id"],
                resource_id, before, after, "allowed", f"attach volume {volume_id}", now,
            )
            self.conn.execute("COMMIT")
            return after, {"id": job_id, "status": "queued", "volume_id": volume_id}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def detach_vm_volume(self, resource_id, volume_id, *, actor="system", role="developer",
                         tag_scope=None, allowed_actions=None, now=None):
        """Hot-detach a block volume from a KubeVirt VM."""
        row = self.conn.execute("SELECT * FROM resources WHERE id=? AND kind='vm' AND deleted_at IS NULL",
                                (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"VM {resource_id!r} not found")
        before = self._row_to_resource(row)
        self._enforce(actor, role, "resource.update", before["org_id"], before["project_id"],
                      resource_id=resource_id, tags=before["tags"], tag_scope=tag_scope,
                      allowed_actions=allowed_actions, now=now)
        new_spec = dict(before["spec"])
        vols = list(new_spec.get("volumeIds") or [])
        if volume_id not in vols:
            raise ControlPlaneError(f"Volume {volume_id!r} is not attached to VM {resource_id!r}")
        vols.remove(volume_id)
        new_spec["volumeIds"] = vols
        ts = iso(now)
        job_id = new_id("job")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                "UPDATE resources SET spec_json=?, updated_at=? WHERE id=?",
                (json.dumps(new_spec, sort_keys=True), ts, resource_id),
            )
            self.conn.execute(
                """INSERT INTO durable_jobs
                   (id, resource_id, operation, step_index, steps_json, status,
                    lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                    last_error, created_at, updated_at)
                   VALUES (?, ?, 'detach_volume', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
                (job_id, resource_id, json.dumps(["apply_driver", "verify_driver"]), ts, ts, ts),
            )
            after = self._row_to_resource(self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone())
            self._record_audit(
                actor, role, "resource.update", before["org_id"], before["project_id"],
                resource_id, before, after, "allowed", f"detach volume {volume_id}", now,
            )
            self.conn.execute("COMMIT")
            return after, {"id": job_id, "status": "queued", "volume_id": volume_id}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def restore_postgres_pitr(self, source_pg_id, *, new_name, target_time,
                              actor="system", role="developer", tag_scope=None, allowed_actions=None, now=None):
        """Provision a new Managed PostgreSQL cluster recovered via Barman WAL archiving to target_time."""
        row = self.conn.execute("SELECT * FROM resources WHERE id=? AND kind='postgres' AND deleted_at IS NULL",
                                (source_pg_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"PostgreSQL cluster {source_pg_id!r} not found")
        src = self._row_to_resource(row)
        backup_path = src["spec"].get("backupDestinationPath")
        if not backup_path:
            raise ControlPlaneError(f"PostgreSQL cluster {source_pg_id!r} has no PITR backupDestinationPath configured")
        # Validate ISO-8601 UTC timestamp cleanly before queuing.
        try:
            parse_iso(target_time)
        except ValueError as exc:
            raise ControlPlaneError(f"target_time must be ISO-8601 UTC (YYYY-MM-DDTHH:MM:SSZ), got {target_time!r}") from exc
        restore_spec = {
            "sourceBackupPath": backup_path,
            "sourceBackupSecret": src["spec"].get("backupSecret", f"{cozystack_driver._k8s_name(source_pg_id)}-backup-s3"),
            "pitrTargetTime": target_time,
            "extensions": list(src["spec"].get("extensions") or []),
            "backupDestinationPath": f"{backup_path.rstrip('/')}-restored-{new_name}",
        }
        return self.create_resource(
            org_id=src["org_id"],
            project_id=src["project_id"],
            kind="postgres",
            name=new_name,
            size=src["size"],
            region=src["region"],
            spec=restore_spec,
            tags={"restored_from_pg": source_pg_id, "pitr_target": target_time},
            actor=actor,
            role=role,
            tag_scope=tag_scope,
            allowed_actions=allowed_actions,
            now=now,
        )

    def scale_postgres_replicas(self, source_pg_id, *, count=None, standalone=False, name=None, size=None,
                                actor="system", role="developer", tag_scope=None, allowed_actions=None, now=None):
        """Scale in-cluster CNPG read replicas (+ ro Pooler) or spawn a standalone streaming replica cluster."""
        row = self.conn.execute("SELECT * FROM resources WHERE id=? AND kind='postgres' AND deleted_at IS NULL",
                                (source_pg_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"PostgreSQL cluster {source_pg_id!r} not found")
        src = self._row_to_resource(row)
        if standalone:
            replica_name = str(name or f"{src['name']}-replica").strip()
            replica_spec = {
                "replicaOf": cozystack_driver._k8s_name(source_pg_id),
                "extensions": list(src["spec"].get("extensions") or []),
                "pgVersion": src["spec"].get("pgVersion", "18"),
            }
            if src["spec"].get("imageName"):
                replica_spec["imageName"] = src["spec"]["imageName"]
            return self.create_resource(
                org_id=src["org_id"],
                project_id=src["project_id"],
                kind="postgres",
                name=replica_name,
                size=size or src["size"],
                region=src["region"],
                spec=replica_spec,
                tags={"replica_of": source_pg_id},
                actor=actor,
                role=role,
                tag_scope=tag_scope,
                allowed_actions=allowed_actions,
                now=now,
            )
        if isinstance(count, bool) or not isinstance(count, int) or not (0 <= count <= 5):
            raise ControlPlaneError(f"read replica count must be an integer 0..5, got {count!r}")
        self._enforce(actor, role, "resource.update", src["org_id"], src["project_id"],
                      resource_id=source_pg_id, tags=src["tags"], tag_scope=tag_scope,
                      allowed_actions=allowed_actions, now=now)
        ts = iso(now)
        new_spec = dict(src["spec"])
        new_spec["readReplicas"] = count
        job_id = new_id("job")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                "UPDATE resources SET spec_json=?, updated_at=? WHERE id=? AND deleted_at IS NULL",
                (json.dumps(new_spec, sort_keys=True), ts, source_pg_id),
            )
            self.conn.execute(
                """INSERT INTO durable_jobs
                   (id, resource_id, operation, step_index, steps_json, status,
                    lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                    last_error, created_at, updated_at)
                   VALUES (?, ?, 'scale_replicas', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
                (job_id, source_pg_id, json.dumps(["apply_driver", "verify_driver"]), ts, ts, ts),
            )
            after = self._row_to_resource(self.conn.execute("SELECT * FROM resources WHERE id=?", (source_pg_id,)).fetchone())
            self._record_audit(
                actor, role, "resource.update", src["org_id"], src["project_id"],
                source_pg_id, src, after, "allowed",
                f"scaled postgres readReplicas -> {count}", now,
            )
            self.conn.execute("COMMIT")
            return after, {"id": job_id, "status": "queued", "readReplicas": count}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def upgrade_postgres_major(self, source_pg_id, *, target_version, image_name=None, dry_run=False,
                               actor="system", role="developer", tag_scope=None, allowed_actions=None, now=None):
        """Preflight and trigger a CloudNativePG major PostgreSQL version upgrade (16 -> 17 -> 18)."""
        row = self.conn.execute("SELECT * FROM resources WHERE id=? AND kind='postgres' AND deleted_at IS NULL",
                                (source_pg_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"PostgreSQL cluster {source_pg_id!r} not found")
        src = self._row_to_resource(row)
        self._enforce(actor, role, "resource.update", src["org_id"], src["project_id"],
                      resource_id=source_pg_id, tags=src["tags"], tag_scope=tag_scope,
                      allowed_actions=allowed_actions, now=now)
        supported = ("16", "17", "18")
        target = str(target_version or "").strip()
        if target not in supported:
            raise ControlPlaneError(f"Unsupported PostgreSQL target_version {target!r}; supported: {', '.join(supported)}")
        current = str(
            src["spec"].get("pgVersion")
            or src["spec"].get("postgresVersion")
            or src["spec"].get("majorVersion")
            or "18"
        ).strip()
        if current not in supported:
            current = "18"
        if int(target) < int(current):
            raise ControlPlaneError(f"Cannot downgrade PostgreSQL from {current} to {target}")
        if int(target) == int(current) and not image_name:
            raise ControlPlaneError(f"PostgreSQL cluster is already on major version {current}")
        resolved_image = str(image_name or cozystack_driver.DEFAULT_CNPG_POSTGRES_IMAGE).strip()
        if not cozystack_driver.DIGEST_IMAGE_RE.fullmatch(resolved_image):
            raise ControlPlaneError(f"Upgrade image_name must be pinned by @sha256 digest: {resolved_image!r}")
        size_entry = self._size_entry("postgres", src["size"])
        preflight = {
            "resourceId": source_pg_id,
            "currentVersion": current,
            "targetVersion": target,
            "imageName": resolved_image,
            "zeroDowntimeHa": bool(size_entry.get("ha")),
            "pitrConfigured": bool(src["spec"].get("backupDestinationPath")),
            "extensions": list(src["spec"].get("extensions") or []),
            "ready": True,
        }
        if dry_run:
            return src, {"status": "preflight", "preflight": preflight}
        ts = iso(now)
        new_spec = dict(src["spec"])
        new_spec["pgVersion"] = target
        new_spec["imageName"] = resolved_image
        job_id = new_id("job")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                "UPDATE resources SET spec_json=?, updated_at=? WHERE id=? AND deleted_at IS NULL",
                (json.dumps(new_spec, sort_keys=True), ts, source_pg_id),
            )
            self.conn.execute(
                """INSERT INTO durable_jobs
                   (id, resource_id, operation, step_index, steps_json, status,
                    lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                    last_error, created_at, updated_at)
                   VALUES (?, ?, 'upgrade', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
                (job_id, source_pg_id, json.dumps(["apply_driver", "verify_driver"]), ts, ts, ts),
            )
            after = self._row_to_resource(self.conn.execute("SELECT * FROM resources WHERE id=?", (source_pg_id,)).fetchone())
            self._record_audit(
                actor, role, "resource.update", src["org_id"], src["project_id"],
                source_pg_id, src, after, "allowed",
                f"major upgrade postgres {current} -> {target}", now,
            )
            self.conn.execute("COMMIT")
            return after, {"id": job_id, "status": "queued", "preflight": preflight}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def fork_postgres(self, source_pg_id, *, new_name, size=None, snapshot_name=None, target_time=None,
                      actor="system", role="developer", tag_scope=None, allowed_actions=None, now=None):
        """Create an instant copy-on-write fork (CSI VolumeSnapshot) or PITR clone of a PostgreSQL cluster."""
        if target_time:
            return self.restore_postgres_pitr(
                source_pg_id, new_name=new_name, target_time=target_time,
                actor=actor, role=role, tag_scope=tag_scope, allowed_actions=allowed_actions, now=now,
            )
        row = self.conn.execute("SELECT * FROM resources WHERE id=? AND kind='postgres' AND deleted_at IS NULL",
                                (source_pg_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"PostgreSQL cluster {source_pg_id!r} not found")
        src = self._row_to_resource(row)
        snap = str(snapshot_name or f"{cozystack_driver._k8s_name(source_pg_id)}-snap-latest").strip()
        fork_spec = {
            "forkFromSnapshot": snap,
            "extensions": list(src["spec"].get("extensions") or []),
            "pgVersion": src["spec"].get("pgVersion", "18"),
        }
        if src["spec"].get("imageName"):
            fork_spec["imageName"] = src["spec"]["imageName"]
        if src["spec"].get("storageClass"):
            fork_spec["storageClass"] = src["spec"]["storageClass"]
        return self.create_resource(
            org_id=src["org_id"],
            project_id=src["project_id"],
            kind="postgres",
            name=new_name,
            size=size or src["size"],
            region=src["region"],
            spec=fork_spec,
            tags={"forked_from_pg": source_pg_id, "fork_snapshot": snap},
            actor=actor,
            role=role,
            tag_scope=tag_scope,
            allowed_actions=allowed_actions,
            now=now,
        )

    def create_snapshot(self, resource_id, *, name, snapshot_class="longhorn-snapshot",
                        retention_days=14, actor="system", role="developer", now=None):
        """Create a VM or Volume snapshot record and render its KubeVirt/CSI snapshot manifest."""
        row = self.conn.execute("SELECT * FROM resources WHERE id=? AND deleted_at IS NULL", (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Resource {resource_id!r} not found")
        src = self._row_to_resource(row)
        if src["kind"] not in ("vm", "volume"):
            raise ControlPlaneError(f"Snapshots are supported for vm and volume resources, not {src['kind']!r}")
        self._enforce(actor, role, "snapshot.create", src["org_id"], src["project_id"],
                      resource_id=resource_id, tags=src["tags"], now=now)
        if isinstance(retention_days, bool) or not isinstance(retention_days, int) or not (1 <= retention_days <= 3650):
            raise ControlPlaneError("retention_days must be an integer between 1 and 3650")
        current = utcnow(now)
        ts = iso(current)
        expires = iso(current + timedelta(days=int(retention_days)))
        snap_id = new_id("snap")

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO snapshots
                   (id, source_resource_id, source_kind, org_id, project_id, name, snapshot_class,
                    size, region, source_spec_json, status, retention_days, created_at, expires_at, deleted_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ready', ?, ?, ?, NULL)""",
                (snap_id, src["id"], src["kind"], src["org_id"], src["project_id"], name, snapshot_class,
                 src["size"], src["region"], json.dumps(src["spec"], sort_keys=True),
                 int(retention_days), ts, expires),
            )
            snap = dict(self.conn.execute("SELECT * FROM snapshots WHERE id=?", (snap_id,)).fetchone())
            if hasattr(self.driver, "apply_snapshot"):
                manifest = self.driver.apply_snapshot(snap, src)
            else:
                manifest = cozystack_driver.render_snapshot_manifest(snap, src)
            self._record_audit(actor, role, "snapshot.create", src["org_id"], src["project_id"], snap_id,
                               None, snap, "allowed", f"snapshot of {resource_id}", now)
            self.conn.execute("COMMIT")
            return {"snapshot": snap, "manifest": manifest}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def list_snapshots(self, org_id, project_id, *, actor="system", role="viewer", now=None):
        self._enforce(actor, role, "snapshot.list", org_id, project_id, now=now)
        rows = self.conn.execute(
            "SELECT * FROM snapshots WHERE org_id=? AND project_id=? AND deleted_at IS NULL ORDER BY created_at ASC",
            (org_id, project_id),
        ).fetchall()
        return [dict(r) for r in rows]

    def restore_snapshot(self, snapshot_id, *, new_name, actor="system", role="developer", now=None):
        """Restore or clone a snapshot into a brand-new VM or Volume inside the same project."""
        row = self.conn.execute("SELECT * FROM snapshots WHERE id=? AND deleted_at IS NULL", (snapshot_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Snapshot {snapshot_id!r} not found")
        snap = dict(row)
        self._enforce(actor, role, "snapshot.restore", snap["org_id"], snap["project_id"],
                      resource_id=snapshot_id, now=now)
        spec = json.loads(snap["source_spec_json"])
        spec["restoredFromSnapshotId"] = snapshot_id
        return self.create_resource(
            org_id=snap["org_id"],
            project_id=snap["project_id"],
            kind=snap["source_kind"],
            name=new_name,
            size=snap["size"],
            region=snap["region"],
            spec=spec,
            tags={"restored_from": snapshot_id},
            actor=actor,
            role=role,
            now=now,
        )

    def request_peering(self, source_network_id, target_network_id, *, endpoint_resource_id=None,
                        endpoint_port=None, actor="system", role="developer", now=None):
        """Request VPC peering or a private service endpoint between two project networks (dual-owner approval)."""
        src = self.conn.execute("SELECT * FROM resources WHERE id=? AND kind='network' AND deleted_at IS NULL",
                                (source_network_id,)).fetchone()
        dst = self.conn.execute("SELECT * FROM resources WHERE id=? AND kind='network' AND deleted_at IS NULL",
                                (target_network_id,)).fetchone()
        if src is None or dst is None:
            raise NotFoundError("Both source and target networks must exist")
        if source_network_id == target_network_id:
            raise ControlPlaneError("Cannot peer a network with itself")
        if endpoint_port is not None:
            if isinstance(endpoint_port, bool) or not isinstance(endpoint_port, int) or not (1 <= endpoint_port <= 65535):
                raise ControlPlaneError("endpoint_port must be an integer between 1 and 65535")
        self._enforce(actor, role, "peering.request", src["org_id"], src["project_id"], now=now)
        if endpoint_resource_id:
            ep = self.conn.execute("SELECT * FROM resources WHERE id=? AND deleted_at IS NULL",
                                   (endpoint_resource_id,)).fetchone()
            if ep is None or ep["org_id"] != dst["org_id"] or ep["project_id"] != dst["project_id"]:
                raise ControlPlaneError("Private endpoint resource must belong to the target network's project")
        ts = iso(now)
        peer_id = new_id("peer")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO peerings
                   (id, source_network_id, target_network_id, source_org_id, source_project_id,
                    target_org_id, target_project_id, endpoint_resource_id, endpoint_port,
                    status, created_at, approved_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, NULL)""",
                (peer_id, source_network_id, target_network_id, src["org_id"], src["project_id"],
                 dst["org_id"], dst["project_id"], endpoint_resource_id,
                 int(endpoint_port) if endpoint_port is not None else None, ts),
            )
            peering = dict(self.conn.execute("SELECT * FROM peerings WHERE id=?", (peer_id,)).fetchone())
            self._record_audit(actor, role, "peering.request", src["org_id"], src["project_id"], peer_id,
                               None, peering, "allowed", "peering requested", now)
            self.conn.execute("COMMIT")
            return peering
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def approve_peering(self, peering_id, *, actor="system", role="owner",
                        approver_org_id=None, approver_project_id=None, now=None):
        """Approve a pending peering as the target project's owner/admin and render its NetworkPolicy."""
        row = self.conn.execute("SELECT * FROM peerings WHERE id=?", (peering_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Peering {peering_id!r} not found")
        if approver_org_id and (approver_org_id != row["target_org_id"] or approver_project_id != row["target_project_id"]):
            raise AuthorizationError("Only the target project's owner or admin may approve a peering")
        self._enforce(actor, role, "peering.approve", row["target_org_id"], row["target_project_id"],
                      resource_id=peering_id, now=now)
        ts = iso(now)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute("UPDATE peerings SET status='active', approved_at=? WHERE id=?", (ts, peering_id))
            peering = dict(self.conn.execute("SELECT * FROM peerings WHERE id=?", (peering_id,)).fetchone())
            src_net = self._row_to_resource(self.conn.execute("SELECT * FROM resources WHERE id=?", (peering["source_network_id"],)).fetchone())
            dst_net = self._row_to_resource(self.conn.execute("SELECT * FROM resources WHERE id=?", (peering["target_network_id"],)).fetchone())
            if hasattr(self.driver, "apply_peering"):
                policy = self.driver.apply_peering(peering, src_net, dst_net)
            else:
                policy = cozystack_driver.render_peering_policy(peering, src_net, dst_net)
            self._record_audit(actor, role, "peering.approve", row["target_org_id"], row["target_project_id"],
                               peering_id, dict(row), peering, "allowed", "peering approved", now)
            self.conn.execute("COMMIT")
            return {"peering": peering, "policy": policy}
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
        if isinstance(retention_days, bool) or not isinstance(retention_days, int) or not (0 <= retention_days <= 365):
            raise ControlPlaneError("retention_days must be an integer between 0 and 365")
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

    def get_resource(self, resource_id, *, actor="system", role="viewer", allowed_actions=None, now=None):
        row = self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Resource {resource_id!r} not found")
        res = self._row_to_resource(row)
        self._enforce(actor, role, "resource.read", res["org_id"], res["project_id"],
                      resource_id=resource_id, tags=res["tags"], allowed_actions=allowed_actions, now=now)
        return res

    def create_api_key(self, *, org_id, project_id, name, role, allowed_actions=None,
                       tag_scope=None, expires_days=90, actor="system", actor_role="admin",
                       caller_allowed_actions=None, now=None):
        """Create a scoped project API key; stores only its SHA-256 hash and returns plaintext once."""
        self._enforce(actor, actor_role, "api_key.create", org_id, project_id,
                      allowed_actions=caller_allowed_actions, now=now)
        if role not in ROLES:
            raise ControlPlaneError(f"Unknown key role {role!r}")
        if role == "owner" and actor_role != "owner":
            raise AuthorizationError("Only an owner may mint an owner-role API key")
        if allowed_actions is not None and not isinstance(allowed_actions, (list, tuple, set, frozenset)):
            raise ControlPlaneError("allowed_actions must be a list of action names")
        if tag_scope is not None and not isinstance(tag_scope, dict):
            raise ControlPlaneError("tag_scope must be a JSON object")
        if caller_allowed_actions is not None:
            caller_set = set(caller_allowed_actions)
            if allowed_actions is None or not set(allowed_actions).issubset(caller_set):
                raise AuthorizationError("Cannot mint an API key with broader allowed_actions than the caller")
        if isinstance(expires_days, bool) or not isinstance(expires_days, int) or expires_days < 1 or expires_days > 365:
            raise ControlPlaneError("expires_days must be between 1 and 365")
        current = utcnow(now)
        ts = iso(current)
        expires = iso(current + timedelta(days=expires_days))
        key_id = new_id("key")
        plaintext = f"swirl_k_{secrets.token_hex(24)}"
        prefix = plaintext[:14]
        digest = hash_api_key(plaintext)
        actions_json = json.dumps(sorted(allowed_actions)) if allowed_actions is not None else None
        scope_json = json.dumps(tag_scope, sort_keys=True) if tag_scope is not None else None

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO api_keys
                   (id, org_id, project_id, name, key_prefix, key_hash, role,
                    allowed_actions_json, tag_scope_json, created_at, expires_at,
                    last_used_at, revoked_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)""",
                (key_id, org_id, project_id, name, prefix, digest, role,
                 actions_json, scope_json, ts, expires),
            )
            meta = {"id": key_id, "org_id": org_id, "project_id": project_id, "name": name,
                    "key_prefix": prefix, "role": role, "created_at": ts, "expires_at": expires,
                    "allowed_actions": sorted(allowed_actions) if allowed_actions is not None else None,
                    "tag_scope": tag_scope}
            self._record_audit(actor, actor_role, "api_key.create", org_id, project_id, key_id,
                               None, meta, "allowed", "api key created", now)
            self.conn.execute("COMMIT")
            return {"key": meta, "token": plaintext}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def authenticate_api_key(self, plaintext, *, now=None):
        """Validate a bearer API key by SHA-256 hash, expiry and revocation; updates last_used_at."""
        if not plaintext or not plaintext.startswith("swirl_k_"):
            return None
        digest = hash_api_key(plaintext)
        row = self.conn.execute("SELECT * FROM api_keys WHERE key_hash=?", (digest,)).fetchone()
        if row is None or row["revoked_at"] is not None:
            return None
        current = utcnow(now)
        if parse_iso(row["expires_at"]) <= current:
            return None
        self.conn.execute("UPDATE api_keys SET last_used_at=? WHERE id=?", (iso(current), row["id"]))
        return {
            "actor": f"key:{row['name']}",
            "role": row["role"],
            "org_id": row["org_id"],
            "project_id": row["project_id"],
            "key_id": row["id"],
            "allowed_actions": set(json.loads(row["allowed_actions_json"])) if row["allowed_actions_json"] else None,
            "tag_scope": json.loads(row["tag_scope_json"]) if row["tag_scope_json"] else None,
        }

    def list_api_keys(self, org_id, project_id, *, actor="system", role="viewer", allowed_actions=None, now=None):
        self._enforce(actor, role, "api_key.list", org_id, project_id, allowed_actions=allowed_actions, now=now)
        rows = self.conn.execute(
            """SELECT id, org_id, project_id, name, key_prefix, role, allowed_actions_json,
                      tag_scope_json, created_at, expires_at, last_used_at, revoked_at
               FROM api_keys WHERE org_id=? AND project_id=? ORDER BY created_at ASC""",
            (org_id, project_id),
        ).fetchall()
        return [{
            "id": r["id"], "org_id": r["org_id"], "project_id": r["project_id"], "name": r["name"],
            "key_prefix": r["key_prefix"], "role": r["role"],
            "allowed_actions": json.loads(r["allowed_actions_json"]) if r["allowed_actions_json"] else None,
            "tag_scope": json.loads(r["tag_scope_json"]) if r["tag_scope_json"] else None,
            "created_at": r["created_at"], "expires_at": r["expires_at"],
            "last_used_at": r["last_used_at"], "revoked_at": r["revoked_at"],
        } for r in rows]

    def revoke_api_key(self, key_id, *, org_id=None, project_id=None, actor="system", role="admin",
                       allowed_actions=None, now=None):
        row = self.conn.execute("SELECT * FROM api_keys WHERE id=?", (key_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"API key {key_id!r} not found")
        if (org_id is not None and row["org_id"] != org_id) or (
            project_id is not None and row["project_id"] != project_id
        ):
            raise NotFoundError("API key not in project")
        self._enforce(actor, role, "api_key.revoke", row["org_id"], row["project_id"],
                      resource_id=key_id, allowed_actions=allowed_actions, now=now)
        ts = iso(now)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute("UPDATE api_keys SET revoked_at=? WHERE id=?", (ts, key_id))
            self._record_audit(actor, role, "api_key.revoke", row["org_id"], row["project_id"], key_id,
                               {"id": key_id, "revoked_at": row["revoked_at"]},
                               {"id": key_id, "revoked_at": ts}, "allowed", "api key revoked", now)
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise
        return {"id": key_id, "revoked_at": ts}

    def list_resources(self, org_id, project_id, *, kind=None, include_deleted=False,
                       limit=None, offset=0, actor="system", role="viewer", allowed_actions=None, now=None):
        self._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions, now=now)
        clauses = ["org_id=?", "project_id=?"]
        params = [org_id, project_id]
        if kind:
            clauses.append("kind=?")
            params.append(kind)
        if not include_deleted:
            clauses.append("deleted_at IS NULL")
        query = f"SELECT * FROM resources WHERE {' AND '.join(clauses)} ORDER BY created_at ASC, id ASC"
        if limit is not None:
            bounded = max(1, min(int(limit), 200))
            query += " LIMIT ? OFFSET ?"
            params.extend([bounded, max(0, int(offset))])
        rows = self.conn.execute(query, params).fetchall()
        return [self._row_to_resource(r) for r in rows]

    def count_resources(self, org_id, project_id, *, kind=None, include_deleted=False):
        clauses = ["org_id=?", "project_id=?"]
        params = [org_id, project_id]
        if kind:
            clauses.append("kind=?")
            params.append(kind)
        if not include_deleted:
            clauses.append("deleted_at IS NULL")
        return self.conn.execute(f"SELECT count(*) FROM resources WHERE {' AND '.join(clauses)}", params).fetchone()[0]

    def list_audit_events(self, org_id, project_id, *, limit=None, offset=0,
                          role_filter=None, actor="system", role="viewer", allowed_actions=None, now=None):
        self._enforce(actor, role, "audit.read", org_id, project_id, allowed_actions=allowed_actions, now=now)
        clauses = ["org_id=?", "project_id=?"]
        params = [org_id, project_id]
        if role_filter:
            clauses.append("role=?")
            params.append(role_filter)
        query = f"SELECT * FROM audit_events WHERE {' AND '.join(clauses)} ORDER BY timestamp ASC, id ASC"
        if limit is not None:
            bounded = max(1, min(int(limit), 200))
            query += " LIMIT ? OFFSET ?"
            params.extend([bounded, max(0, int(offset))])
        rows = self.conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def prometheus_metrics(self, *, now=None):
        """Render Prometheus exposition metrics for resources, jobs, stuck jobs and monthly EUR."""
        lines = [
            "# HELP swirl_cloud_cp_resources Current cloud control-plane resources by project, kind and state.",
            "# TYPE swirl_cloud_cp_resources gauge",
        ]
        for r in self.conn.execute(
            """SELECT org_id, project_id, kind, actual_state, count(*) AS cnt
               FROM resources WHERE deleted_at IS NULL
               GROUP BY org_id, project_id, kind, actual_state
               ORDER BY org_id, project_id, kind, actual_state"""
        ).fetchall():
            lines.append(
                f'swirl_cloud_cp_resources{{org="{r["org_id"]}",project="{r["project_id"]}",'
                f'kind="{r["kind"]}",state="{r["actual_state"]}"}} {r["cnt"]}'
            )
        lines.extend([
            "# HELP swirl_cloud_cp_monthly_eur Committed fixed monthly EUR by project.",
            "# TYPE swirl_cloud_cp_monthly_eur gauge",
        ])
        for r in self.conn.execute(
            """SELECT org_id, project_id, round(sum(monthly_eur), 2) AS total
               FROM resources WHERE deleted_at IS NULL
               GROUP BY org_id, project_id ORDER BY org_id, project_id"""
        ).fetchall():
            lines.append(f'swirl_cloud_cp_monthly_eur{{org="{r["org_id"]}",project="{r["project_id"]}"}} {r["total"]}')
        lines.extend([
            "# HELP swirl_cloud_cp_jobs Durable jobs by status.",
            "# TYPE swirl_cloud_cp_jobs gauge",
        ])
        for r in self.conn.execute("SELECT status, count(*) AS cnt FROM durable_jobs GROUP BY status ORDER BY status").fetchall():
            lines.append(f'swirl_cloud_cp_jobs{{status="{r["status"]}"}} {r["cnt"]}')
        stuck = len(self.list_stuck_jobs(now=now))
        lines.extend([
            "# HELP swirl_cloud_cp_stuck_jobs Failed or lease-expired durable jobs.",
            "# TYPE swirl_cloud_cp_stuck_jobs gauge",
            f"swirl_cloud_cp_stuck_jobs {stuck}",
        ])
        if self._last_drift is not None:
            d = self._last_drift
            lines.extend([
                "# HELP swirl_cloud_cp_drift_in_sync 1 when live driver state matches desired running resources, 0 on drift.",
                "# TYPE swirl_cloud_cp_drift_in_sync gauge",
                f"swirl_cloud_cp_drift_in_sync {1 if d['in_sync'] else 0}",
                "# HELP swirl_cloud_cp_drift_missing_resources Running resources missing in the live driver.",
                "# TYPE swirl_cloud_cp_drift_missing_resources gauge",
                f"swirl_cloud_cp_drift_missing_resources {len(d['missing_in_driver'])}",
                "# HELP swirl_cloud_cp_drift_orphaned_resources Driver objects with no matching running control-plane resource.",
                "# TYPE swirl_cloud_cp_drift_orphaned_resources gauge",
                f"swirl_cloud_cp_drift_orphaned_resources {len(d['orphaned_in_driver'])}",
                "# HELP swirl_cloud_cp_drift_last_check_timestamp_seconds Unix timestamp of the last control-plane drift sweep.",
                "# TYPE swirl_cloud_cp_drift_last_check_timestamp_seconds gauge",
                f"swirl_cloud_cp_drift_last_check_timestamp_seconds {int(d['checked_at'])}",
            ])
        return "\n".join(lines) + "\n"

    def metering_report(self, org_id, project_id, *, as_of=None, actor="system", role="billing", allowed_actions=None):
        self._enforce(actor, role, "metering.read", org_id, project_id, allowed_actions=allowed_actions, now=as_of)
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
                "currency": cloud_rate_card.currency(self.conn),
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
        if getattr(self, "db_backend", "sqlite") == "postgresql" and hasattr(self.conn, "execute_pg"):
            import cloud_pg_schema
            row = self.conn.execute_pg(
                cloud_pg_schema.PG_CLAIM_JOB_SQL,
                {"worker_id": worker_id, "lease_seconds": int(lease_seconds)},
            ).fetchone()
            return dict(row) if row is not None else None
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
                    proj_quota = self.get_quota(resource["org_id"], resource["project_id"])["limits"]
                    self.driver.apply(resource, size_entry, quota=proj_quota)
                    if job["operation"] == "migrate" and resource["kind"] == "vm" and hasattr(self.driver, "trigger_live_migration"):
                        self.driver.trigger_live_migration(resource, migration_id=job["id"])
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
        if job["operation"] == "delete":
            final_state = "deleted"
        elif job["operation"] == "stop":
            final_state = "stopped"
        else:
            final_state = "running"
        conditions = list(resource["conditions"])
        cond_type = "Deleted" if final_state == "deleted" else ("Stopped" if final_state == "stopped" else "Ready")
        conditions.append({"type": cond_type, "status": "True", "timestamp": ts})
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

    def list_stuck_jobs(self, *, org_id=None, project_id=None, now=None):
        ts = iso(now)
        if org_id is not None and project_id is not None:
            rows = self.conn.execute(
                """SELECT j.* FROM durable_jobs j
                   JOIN resources r ON r.id = j.resource_id
                   WHERE r.org_id=? AND r.project_id=? AND r.deleted_at IS NULL
                     AND (j.status='failed' OR (j.status='running' AND j.lease_expires_at <= ?))
                   ORDER BY j.updated_at ASC""",
                (org_id, project_id, ts),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """SELECT j.* FROM durable_jobs j
                   JOIN resources r ON r.id = j.resource_id
                   WHERE r.deleted_at IS NULL
                     AND (j.status='failed' OR (j.status='running' AND j.lease_expires_at <= ?))
                   ORDER BY j.updated_at ASC""",
                (ts,),
            ).fetchall()
        return [dict(r) for r in rows]

    def reconcile_drift(self, *, actor="system", role="admin", allowed_actions=None, now=None):
        """Compare DB desired running resources against live driver state."""
        self._enforce(actor, role, "drift.sweep", "platform", "platform", allowed_actions=allowed_actions, now=now)
        desired = {
            row["id"] for row in self.conn.execute(
                "SELECT id FROM resources WHERE desired_state='running' AND actual_state='running' AND deleted_at IS NULL"
            ).fetchall()
        }
        live = self.driver.live_resource_ids()
        report = {
            "missing_in_driver": sorted(desired - live),
            "orphaned_in_driver": sorted(live - desired),
            "in_sync": desired == live,
        }
        ts_dt = utcnow(now)
        self._last_drift = {
            **report,
            "checked_at": ts_dt.timestamp(),
            "checked_at_iso": iso(ts_dt),
        }
        return report

    def last_drift_status(self):
        """Return the most recent cached drift sweep result, or None if not yet run."""
        if self._last_drift is None:
            return None
        return {
            "missing_in_driver": list(self._last_drift["missing_in_driver"]),
            "orphaned_in_driver": list(self._last_drift["orphaned_in_driver"]),
            "in_sync": bool(self._last_drift["in_sync"]),
            "checked_at": self._last_drift["checked_at_iso"],
        }

    def upsert_project(self, org_id, project_id, *, display_name=None, description="",
                       environment="dev", default_region="eu-west-1",
                       actor="system", role="owner", allowed_actions=None, now=None):
        """Register or update an organization/project entry for console directory pickers."""
        slug_re = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}\Z")
        if not isinstance(org_id, str) or not isinstance(project_id, str) or not slug_re.match(org_id) or not slug_re.match(project_id):
            raise ControlPlaneError("org_id and project_id must match ^[a-z0-9][a-z0-9-]{0,47}$")
        if project_id == "platform":
            raise ControlPlaneError("'platform' is a reserved internal project slug")
        env_clean = str(environment or "dev").strip().lower()
        if not slug_re.match(env_clean):
            raise ControlPlaneError("environment must be a lowercase slug (e.g. int, uat, prod, dev)")
        import cloud_regions
        if default_region not in cloud_regions.EU_REGIONS:
            raise ControlPlaneError(f"Unknown EU region: {default_region!r}")
        self._enforce(actor, role, "resource.create", org_id, project_id,
                      allowed_actions=allowed_actions, now=now)
        ts = iso(now)
        label = (display_name or project_id).strip()[:80]
        desc = str(description or "").strip()[:300]
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            existing = self.conn.execute(
                "SELECT * FROM projects_directory WHERE org_id=? AND project_id=?",
                (org_id, project_id),
            ).fetchone()
            before = dict(existing) if existing else None
            if existing:
                self.conn.execute(
                    """UPDATE projects_directory
                       SET display_name=?, description=?, environment=?, default_region=?, updated_at=?
                       WHERE org_id=? AND project_id=?""",
                    (label, desc, env_clean, default_region, ts, org_id, project_id),
                )
            else:
                self.conn.execute(
                    """INSERT INTO projects_directory
                       (org_id, project_id, display_name, description, environment, default_region,
                        created_by, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (org_id, project_id, label, desc, env_clean, default_region, actor, ts, ts),
                )
            after = dict(self.conn.execute(
                "SELECT * FROM projects_directory WHERE org_id=? AND project_id=?",
                (org_id, project_id),
            ).fetchone())
            self._record_audit(actor, role, "project.upsert", org_id, project_id,
                               f"{org_id}/{project_id}", before, after, "allowed",
                               "project directory updated", now)
            self.conn.execute("COMMIT")
            return after
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def list_directory(self, *, org_id=None, project_id=None, actor="system", role="viewer",
                       allowed_actions=None, now=None):
        """Return known organizations and projects with resource counts and monthly spend."""
        scope_org = org_id or "platform"
        scope_proj = project_id or "platform"
        self._enforce(actor, role, "resource.list", scope_org, scope_proj,
                      allowed_actions=allowed_actions, now=now)
        entries = {}
        for row in self.conn.execute("SELECT * FROM projects_directory").fetchall():
            rec = dict(row)
            entries[(rec["org_id"], rec["project_id"])] = rec

        discovered_queries = (
            "SELECT DISTINCT org_id, project_id FROM resources",
            "SELECT DISTINCT org_id, project_id FROM project_quotas",
            "SELECT DISTINCT org_id, project_id FROM audit_events WHERE project_id != 'platform'",
        )
        for q in discovered_queries:
            for row in self.conn.execute(q).fetchall():
                key = (row["org_id"], row["project_id"])
                if key[1] == "platform" or key in entries:
                    continue
                entries[key] = {
                    "org_id": key[0],
                    "project_id": key[1],
                    "display_name": key[1],
                    "description": "",
                    "environment": "prod" if key[1] == "prod" else "dev",
                    "default_region": "eu-west-1",
                    "created_by": "discovered",
                    "created_at": "",
                    "updated_at": "",
                }

        suspended = {
            row["org_id"]: dict(row)
            for row in self.conn.execute("SELECT * FROM org_suspensions").fetchall()
        }
        stats = {}
        for row in self.conn.execute(
            """SELECT org_id, project_id,
                      SUM(CASE WHEN deleted_at IS NULL THEN 1 ELSE 0 END) AS active_count,
                      SUM(CASE WHEN deleted_at IS NOT NULL THEN 1 ELSE 0 END) AS deleted_count,
                      COALESCE(SUM(CASE WHEN deleted_at IS NULL THEN monthly_eur ELSE 0 END), 0.0) AS monthly_eur
               FROM resources GROUP BY org_id, project_id"""
        ).fetchall():
            stats[(row["org_id"], row["project_id"])] = {
                "active_resources": int(row["active_count"] or 0),
                "deleted_resources": int(row["deleted_count"] or 0),
                "monthly_eur": round(float(row["monthly_eur"] or 0.0), 2),
            }

        orgs = {}
        for (o, p), meta in sorted(entries.items()):
            if org_id and o != org_id:
                continue
            if project_id and p != project_id:
                continue
            st = stats.get((o, p), {"active_resources": 0, "deleted_resources": 0, "monthly_eur": 0.0})
            proj_item = {**meta, **st}
            org_rec = orgs.setdefault(o, {
                "org_id": o,
                "suspended": o in suspended,
                "suspension_reason": suspended[o]["reason"] if o in suspended else None,
                "projects": [],
                "active_resources": 0,
                "monthly_eur": 0.0,
            })
            org_rec["projects"].append(proj_item)
            org_rec["active_resources"] += st["active_resources"]
            org_rec["monthly_eur"] = round(org_rec["monthly_eur"] + st["monthly_eur"], 2)

        return {"organizations": list(orgs.values())}

    def list_peerings(self, org_id, project_id, *, actor="system", role="viewer",
                      allowed_actions=None, now=None):
        """List outgoing and incoming VPC peerings for a project."""
        self._enforce(actor, role, "resource.list", org_id, project_id,
                      allowed_actions=allowed_actions, now=now)
        rows = self.conn.execute(
            """SELECT * FROM peerings
               WHERE (source_org_id=? AND source_project_id=?)
                  OR (target_org_id=? AND target_project_id=?)
               ORDER BY created_at DESC""",
            (org_id, project_id, org_id, project_id),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            if d["source_org_id"] == org_id and d["source_project_id"] == project_id:
                d["direction"] = "self" if (d["target_org_id"] == org_id and d["target_project_id"] == project_id) else "outgoing"
            else:
                d["direction"] = "incoming"
            out.append(d)
        return out

    def restore_deleted_resource(self, resource_id, *, actor="system", role="developer",
                                 tag_scope=None, allowed_actions=None, now=None):
        """Restore a soft-deleted resource from the Recycle Bin before purge_after."""
        row = self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Resource {resource_id!r} not found")
        before = self._row_to_resource(row)
        if not before.get("deleted_at"):
            raise ControlPlaneError(f"Resource {resource_id!r} is not deleted")
        current_dt = utcnow(now)
        if before.get("purge_after") and parse_iso(before["purge_after"]) < current_dt:
            raise ControlPlaneError(f"Resource {resource_id!r} passed its retention purge deadline")
        self._check_not_suspended(before["org_id"])
        self._enforce(actor, role, "resource.create", before["org_id"], before["project_id"],
                      resource_id=resource_id, tags=before["tags"],
                      tag_scope=tag_scope, allowed_actions=allowed_actions, now=now)

        size_entry = self._size_entry(before["kind"], before["size"])
        fp = self._footprint(before["kind"], size_entry, before["spec"])
        quota = self.get_quota(before["org_id"], before["project_id"])
        for metric, limit_key in (
            ("vcpu", "vcpu"), ("memory_mib", "memory_mib"),
            ("volume_gib", "volume_gib"), ("bucket_gib", "bucket_gib"),
            ("public_ips", "public_ips"), ("loadbalancers", "loadbalancers"),
            ("gpus", "gpus"), ("resources", "resources"),
        ):
            if quota["used"][metric] + fp[metric] > quota["limits"][limit_key]:
                raise QuotaExceededError(
                    f"Restoring {resource_id!r} exceeds project quota '{limit_key}'"
                )
        if quota["used"]["monthly_eur"] + before["monthly_eur"] > quota["limits"]["monthly_ceiling_eur"]:
            raise QuotaExceededError(f"Restoring {resource_id!r} exceeds project monthly EUR ceiling")

        ts = iso(current_dt)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """UPDATE resources
                   SET desired_state='running', actual_state='provisioning',
                       deleted_at=NULL, purge_after=NULL, updated_at=?
                   WHERE id=?""",
                (ts, resource_id),
            )
            self.conn.execute(
                """INSERT INTO metering_intervals
                   (id, resource_id, org_id, project_id, kind, size, monthly_eur, started_at, ended_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)""",
                (new_id("mtr"), resource_id, before["org_id"], before["project_id"],
                 before["kind"], before["size"], before["monthly_eur"], ts),
            )
            job_id = new_id("job")
            self.conn.execute(
                """INSERT INTO durable_jobs
                   (id, resource_id, operation, step_index, steps_json, status,
                    lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                    last_error, created_at, updated_at)
                   VALUES (?, ?, 'create', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
                (job_id, resource_id, json.dumps(["validate", "apply_driver", "mark_running"]), ts, ts, ts),
            )
            after = self._row_to_resource(
                self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone()
            )
            self._record_audit(actor, role, "resource.restore", before["org_id"], before["project_id"],
                               resource_id, before, after, "allowed", "restored from recycle bin", now)
            self.conn.execute("COMMIT")
            return after, {"id": job_id, "status": "queued"}
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def list_operations(self, org_id, project_id, *, limit=50, actor="system", role="viewer",
                        allowed_actions=None, now=None):
        """List recent durable provisioning jobs for a project."""
        self._enforce(actor, role, "resource.list", org_id, project_id,
                      allowed_actions=allowed_actions, now=now)
        bounded = max(1, min(int(limit), 200))
        rows = self.conn.execute(
            """SELECT j.*, r.name AS resource_name, r.kind AS resource_kind
               FROM durable_jobs j
               JOIN resources r ON r.id = j.resource_id
               WHERE r.org_id=? AND r.project_id=?
               ORDER BY j.updated_at DESC
               LIMIT ?""",
            (org_id, project_id, bounded),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["steps"] = json.loads(d.pop("steps_json", "[]"))
            out.append(d)
        return out
