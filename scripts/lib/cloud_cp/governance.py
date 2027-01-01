#!/usr/bin/env python3
"""Host capacity, quotas, org policies, approvals, freezes, and project directory."""

from __future__ import annotations

import json
import math
import re

import cloud_placement
import cloud_rate_card
from cloud_cp.common import (
    AuthorizationError,
    ControlPlaneError,
    DEFAULT_QUOTA,
    NotFoundError,
    QUOTA_KEYS,
    iso,
    new_id,
)


_PROJECT_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}\Z")


class GovernanceMixin:
    """Host capacity, quotas, org policies, approvals, freezes, and project directory."""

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

    def _validate_and_claim_approval(self, approval_id, *, org_id, project_id, actor, role, now):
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
        return row

    def approve_order(self, approval_id, *, org_id=None, project_id=None,
                      actor="owner", role="owner", now=None):
        """Second-person approval of a pending high-value order; refuses self-approval."""
        row = self._validate_and_claim_approval(
            approval_id, org_id=org_id, project_id=project_id, actor=actor, role=role, now=now
        )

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

    def upsert_project(self, org_id, project_id, *, display_name=None, description="",
                       environment="dev", default_region="eu-west-1",
                       actor="system", role="owner", allowed_actions=None, now=None):
        """Register or update an organization/project entry for console directory pickers."""
        if not isinstance(org_id, str) or not isinstance(project_id, str) or not _PROJECT_SLUG_RE.match(org_id) or not _PROJECT_SLUG_RE.match(project_id):
            raise ControlPlaneError("org_id and project_id must match ^[a-z0-9][a-z0-9-]{0,47}$")
        if project_id == "platform":
            raise ControlPlaneError("'platform' is a reserved internal project slug")
        env_clean = str(environment or "dev").strip().lower()
        if not _PROJECT_SLUG_RE.match(env_clean):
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

    def _discover_directory_entries(self):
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
        return entries

    def list_directory(self, *, org_id=None, project_id=None, actor="system", role="viewer",
                       allowed_actions=None, now=None):
        """Return known organizations and projects with resource counts and monthly spend."""
        scope_org = org_id or "platform"
        scope_proj = project_id or "platform"
        self._enforce(actor, role, "resource.list", scope_org, scope_proj,
                      allowed_actions=allowed_actions, now=now)
        entries = self._discover_directory_entries()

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
