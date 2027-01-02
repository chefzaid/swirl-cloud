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

from datetime import datetime, timezone
import hashlib
import secrets
import threading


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


def _check_tag_scope(tags, tag_scope):
    resource_tags = tags or {}
    for key, expected in tag_scope.items():
        if resource_tags.get(key) != expected:
            return False, f"Tag policy requires {key}={expected}"
    return True, "allowed"


def _authorize_agent_write(action, tags, allowed_actions):
    # Agent tokens are read-only by default unless explicitly scoped and non-prod.
    if allowed_actions is None or action not in allowed_actions:
        return False, "Agent tokens are read-only by default"
    if (tags or {}).get("env") == "prod":
        return False, "Agent tokens cannot mutate prod-tagged resources"
    return True, "allowed"


def _authorize_write(role, action, tags, tag_scope, allowed_actions, release_frozen, freeze_reason):
    if role == "agent":
        ok, reason = _authorize_agent_write(action, tags, allowed_actions)
        if not ok:
            return False, reason
    elif role not in MUTATING_ROLES:
        return False, f"Role {role!r} is not permitted to mutate resources"
    elif tag_scope:
        ok, reason = _check_tag_scope(tags, tag_scope)
        if not ok:
            return False, reason
    if release_frozen:
        env_name = (tags or {}).get("env", "prod")
        return False, f"Release freeze active for env={env_name}: {freeze_reason or 'frozen'}"
    return True, "allowed"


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
        return _authorize_write(role, action, tags, tag_scope, allowed_actions, release_frozen, freeze_reason)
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


