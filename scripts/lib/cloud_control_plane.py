#!/usr/bin/env python3
"""Ubicloud-inspired durable cloud control plane over Cozystack primitives (ADR 0043).

Provides a clean backward-compatible facade over the modular `cloud_cp` package:
  - `cloud_cp.common`: SQLite schema, thread-safe connection, RBAC/policy, errors
  - `cloud_cp.governance`: hosts, quotas, org policies, approvals, freezes, directory
  - `cloud_cp.resources`: resource CRUD, VM/Postgres lifecycle, snapshots, peerings
  - `cloud_cp.runtime`: API keys, audit log, metering, Prometheus metrics, durable jobs, drift
"""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3

import cloud_rate_card
import cloud_sizes
import cozystack_driver
try:
    import cloud_cp as _cloud_cp_check  # noqa: F401
except ModuleNotFoundError:
    import _swirl_pkg_xz  # type: ignore[import-not-found]
    _swirl_pkg_xz.register()

from cloud_cp import (
    ADMIN_ACTIONS,
    ApprovalRequiredError,
    AuthorizationError,
    ControlPlaneError,
    DEFAULT_QUOTA,
    GovernanceMixin,
    HOURS_PER_MONTH,
    MUTATING_ROLES,
    NotFoundError,
    PREFIXES,
    PROVISION_STEPS,
    QUOTA_KEYS,
    QuotaExceededError,
    READ_ACTIONS,
    ROLES,
    ResourcesMixin,
    RuntimeMixin,
    SCHEMA_SQL,
    WRITE_ACTIONS,
    _BufferedCursor,
    _ThreadSafeConnection,
    authorize,
    hash_api_key,
    iso,
    new_id,
    parse_iso,
    principal_from_oidc_claims,
    utcnow,
)


class CloudControlPlane(GovernanceMixin, ResourcesMixin, RuntimeMixin):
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
