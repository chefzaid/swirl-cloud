#!/usr/bin/env python3
"""API keys, audit log, Prometheus metrics, metering, durable jobs, and drift."""

from __future__ import annotations

from datetime import timedelta
import json
import secrets

import cloud_rate_card
from cloud_cp.common import (
    AuthorizationError,
    ControlPlaneError,
    HOURS_PER_MONTH,
    NotFoundError,
    ROLES,
    hash_api_key,
    iso,
    new_id,
    parse_iso,
    utcnow,
)


class RuntimeMixin:
    """API keys, audit log, Prometheus metrics, metering, durable jobs, and drift."""

    @staticmethod
    def _validate_api_key_inputs(role, actor_role, allowed_actions, tag_scope, caller_allowed_actions, expires_days):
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

    def create_api_key(self, *, org_id, project_id, name, role, allowed_actions=None,
                       tag_scope=None, expires_days=90, actor="system", actor_role="admin",
                       caller_allowed_actions=None, now=None):
        """Create a scoped project API key; stores only its SHA-256 hash and returns plaintext once."""
        self._enforce(actor, actor_role, "api_key.create", org_id, project_id,
                      allowed_actions=caller_allowed_actions, now=now)
        self._validate_api_key_inputs(role, actor_role, allowed_actions, tag_scope, caller_allowed_actions, expires_days)
        current = utcnow(now)
        ts = iso(current)
        expires = iso(current + timedelta(days=expires_days))
        key_id = new_id("key")
        plaintext = f"swirl_k_{secrets.token_hex(24)}"
        prefix = plaintext[:14]
        digest = hash_api_key(plaintext)
        sorted_actions = sorted(allowed_actions) if allowed_actions is not None else None
        actions_json = json.dumps(sorted_actions) if sorted_actions is not None else None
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
                    "allowed_actions": sorted_actions,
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

    def _execute_job_step(self, step, job, resource, size_entry):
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

    def _fail_job_attempt(self, job, resource, exc, now):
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
                self._execute_job_step(step, job, resource, size_entry)
            except Exception as exc:
                self._fail_job_attempt(job, resource, exc, now)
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
