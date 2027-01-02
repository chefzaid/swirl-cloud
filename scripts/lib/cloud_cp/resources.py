#!/usr/bin/env python3
"""Cloud resource lifecycle, VM/Postgres ops, snapshots, peerings, and manifests."""

from __future__ import annotations

from datetime import timedelta
import json

import cloud_placement
import cozystack_driver
from cloud_cp.common import (
    ApprovalRequiredError,
    AuthorizationError,
    ControlPlaneError,
    NotFoundError,
    PREFIXES,
    PROVISION_STEPS,
    QUOTA_KEYS,
    QuotaExceededError,
    iso,
    new_id,
    parse_iso,
    utcnow,
)


class ResourcesMixin:
    """Cloud resource lifecycle, VM/Postgres ops, snapshots, peerings, and manifests."""

    @staticmethod
    def _validate_lb_ports(raw_ports, allow_smtp):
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

    @staticmethod
    def _validate_firewall_egress(raw_egress, allow_smtp):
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

    @staticmethod
    def _validate_pg_extensions(raw_exts):
        if raw_exts is not None and not isinstance(raw_exts, list):
            raise ControlPlaneError("PostgreSQL extensions must be a list of extension names")
        disallowed = [e for e in (raw_exts or []) if e not in cozystack_driver.ALLOWED_PG_EXTENSIONS]
        if disallowed:
            raise ControlPlaneError(f"Disallowed PostgreSQL extension(s): {', '.join(disallowed)}")

    @classmethod
    def _validate_resource_create_spec(cls, kind, spec, role):
        # Abuse limit (TODO §54): port 25 is closed by default unless explicitly granted by an admin.
        allow_smtp = spec.get("allowSmtpPort25") is True and role in ("owner", "admin")
        if kind == "loadbalancer":
            cls._validate_lb_ports(spec.get("ports"), allow_smtp)
        elif kind == "firewall":
            cls._validate_firewall_egress(spec.get("egress"), allow_smtp)
        elif kind == "postgres":
            cls._validate_pg_extensions(spec.get("extensions"))

    def _enforce_org_order_policy(self, org_id, project_id, monthly_eur, actor, approval_id):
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

    def _enforce_order_quotas_and_approvals(self, org_id, project_id, footprint, monthly_eur, actor, approval_id):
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
        self._enforce_org_order_policy(org_id, project_id, monthly_eur, actor, approval_id)

    def _select_resource_host(self, org_id, project_id, kind, region, size_entry, spec, tags):
        demand = cloud_placement.effective_demand(kind, size_entry, spec)
        region_hosts = [dict(h) for h in self.conn.execute(
            "SELECT * FROM hosts WHERE region=? ORDER BY name ASC", (region,)
        ).fetchall()]
        if not (region_hosts and (demand["vcpu"] > 0 or demand["memory_mib"] > 0 or demand["disk_gib"] > 0)):
            return None
        usage = self._host_usage_map()
        group = tags.get("anti_affinity_group")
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
        return chosen["id"]

    def _insert_created_resource_and_job(
        self, *, org_id, project_id, kind, name, region, size_name, monthly_eur,
        host_id, spec, tags, idempotency_key, actor, role, ts, now,
    ):
        res_id = new_id(PREFIXES[kind])
        conditions = [{"type": "Accepted", "status": "True", "timestamp": ts}]
        self.conn.execute(
            """INSERT INTO resources
               (id, kind, org_id, project_id, name, region, size, monthly_eur,
                desired_state, actual_state, host_id, spec_json, conditions_json, tags_json,
                idempotency_key, created_at, updated_at, deleted_at, purge_after)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)""",
            (res_id, kind, org_id, project_id, name, region, size_name, monthly_eur,
             "running", "provisioning", host_id, json.dumps(spec, sort_keys=True),
             json.dumps(conditions), json.dumps(tags, sort_keys=True),
             idempotency_key, ts, ts),
        )
        job_id = new_id("job")
        self.conn.execute(
            """INSERT INTO durable_jobs
               (id, resource_id, operation, step_index, steps_json, status,
                lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                last_error, created_at, updated_at)
               VALUES (?, ?, 'provision', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
            (job_id, res_id, json.dumps(PROVISION_STEPS[kind]), ts, ts, ts),
        )
        self.conn.execute(
            """INSERT INTO metering_intervals
               (id, resource_id, org_id, project_id, kind, size, monthly_eur, started_at, ended_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)""",
            (new_id("mtr"), res_id, org_id, project_id, kind, size_name, monthly_eur, ts),
        )
        created = self._row_to_resource(
            self.conn.execute("SELECT * FROM resources WHERE id=?", (res_id,)).fetchone()
        )
        self._record_audit(actor, role, "resource.create", org_id, project_id, res_id,
                           None, created, "allowed", "resource queued", now)
        return created, {"id": job_id, "status": "queued"}

    def _find_idempotent_resource(self, org_id, project_id, idempotency_key):
        existing = self.conn.execute(
            "SELECT * FROM resources WHERE org_id=? AND project_id=? AND idempotency_key=?",
            (org_id, project_id, idempotency_key),
        ).fetchone()
        if existing is None:
            return None
        job = self.conn.execute(
            "SELECT id, status FROM durable_jobs WHERE resource_id=? ORDER BY created_at DESC LIMIT 1",
            (existing["id"],),
        ).fetchone()
        return self._row_to_resource(existing), (dict(job) if job else None)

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
        self._validate_resource_create_spec(kind, spec, role)
        self._enforce(actor, role, "resource.create", org_id, project_id,
                      tags=tags, tag_scope=tag_scope, allowed_actions=allowed_actions, now=now)
        self._require_driver_capability(kind)
        size_entry = self._size_entry(kind, size)
        footprint = self._footprint(kind, size_entry, spec)
        monthly_eur = float(size_entry["monthlyEur"])
        ts = iso(now)

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            existing_pair = self._find_idempotent_resource(org_id, project_id, idempotency_key) if idempotency_key else None
            if existing_pair is not None:
                self.conn.execute("COMMIT")
                return existing_pair

            self._enforce_order_quotas_and_approvals(org_id, project_id, footprint, monthly_eur, actor, approval_id)
            host_id = self._select_resource_host(org_id, project_id, kind, region, size_entry, spec, tags)
            created, job_info = self._insert_created_resource_and_job(
                org_id=org_id, project_id=project_id, kind=kind, name=name, region=region,
                size_name=size_entry["name"], monthly_eur=monthly_eur, host_id=host_id,
                spec=spec, tags=tags, idempotency_key=idempotency_key,
                actor=actor, role=role, ts=ts, now=now,
            )
            self.conn.execute("COMMIT")
            return created, job_info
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

    def _check_resize_quotas(self, before, old_fp, new_fp, new_price):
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

    def _select_resize_host(self, before, old_entry, new_entry):
        host_id = before["host_id"]
        if not host_id:
            return host_id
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
        return chosen["id"]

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
            self._check_resize_quotas(before, old_fp, new_fp, new_price)
            host_id = self._select_resize_host(before, old_entry, new_entry)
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

    @staticmethod
    def _validate_pg_major_upgrade(src, target_version, image_name):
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
        return current, target, resolved_image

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
        current, target, resolved_image = self._validate_pg_major_upgrade(src, target_version, image_name)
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

    def _validate_peering_request(self, source_network_id, target_network_id, endpoint_resource_id,
                                  endpoint_port, actor, role, now):
        src = self.conn.execute("SELECT * FROM resources WHERE id=? AND kind='network' AND deleted_at IS NULL",
                                (source_network_id,)).fetchone()
        dst = self.conn.execute("SELECT * FROM resources WHERE id=? AND kind='network' AND deleted_at IS NULL",
                                (target_network_id,)).fetchone()
        if src is None or dst is None:
            raise NotFoundError("Both source and target networks must exist")
        if source_network_id == target_network_id:
            raise ControlPlaneError("Cannot peer a network with itself")
        if endpoint_port is not None and (isinstance(endpoint_port, bool) or not isinstance(endpoint_port, int) or not (1 <= endpoint_port <= 65535)):
            raise ControlPlaneError("endpoint_port must be an integer between 1 and 65535")
        self._enforce(actor, role, "peering.request", src["org_id"], src["project_id"], now=now)
        if endpoint_resource_id:
            ep = self.conn.execute("SELECT * FROM resources WHERE id=? AND deleted_at IS NULL",
                                   (endpoint_resource_id,)).fetchone()
            if ep is None or ep["org_id"] != dst["org_id"] or ep["project_id"] != dst["project_id"]:
                raise ControlPlaneError("Private endpoint resource must belong to the target network's project")
        return src, dst

    def request_peering(self, source_network_id, target_network_id, *, endpoint_resource_id=None,
                        endpoint_port=None, actor="system", role="developer", now=None):
        """Request VPC peering or a private service endpoint between two project networks (dual-owner approval)."""
        src, dst = self._validate_peering_request(
            source_network_id, target_network_id, endpoint_resource_id, endpoint_port, actor, role, now,
        )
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

    def render_resource_manifests(self, resource_id):
        row = self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Resource {resource_id!r} not found")
        res = self._row_to_resource(row)
        return cozystack_driver.render_manifests(res, self._size_entry(res["kind"], res["size"]))

    def _validate_attached_volumes(self, resource, volume_ids):
        for vol_id in volume_ids:
            vol = self.conn.execute("SELECT * FROM resources WHERE id=? AND deleted_at IS NULL", (vol_id,)).fetchone()
            if vol is None or vol["kind"] != "volume":
                raise ControlPlaneError(f"Attached volume {vol_id!r} not found")
            if vol["org_id"] != resource["org_id"] or vol["project_id"] != resource["project_id"]:
                raise AuthorizationError(f"Cross-project volume {vol_id!r} is forbidden")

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
        self._validate_attached_volumes(resource, spec.get("volumeIds") or [])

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

    def _check_restore_quotas(self, before, resource_id):
        size_entry = self._size_entry(before["kind"], before["size"])
        fp = self._footprint(before["kind"], size_entry, before["spec"])
        quota = self.get_quota(before["org_id"], before["project_id"])
        exceeded = next(
            (lk for m, lk in (
                ("vcpu", "vcpu"), ("memory_mib", "memory_mib"),
                ("volume_gib", "volume_gib"), ("bucket_gib", "bucket_gib"),
                ("public_ips", "public_ips"), ("loadbalancers", "loadbalancers"),
                ("gpus", "gpus"), ("resources", "resources"),
            ) if quota["used"][m] + fp[m] > quota["limits"][lk]),
            None,
        )
        if exceeded is not None:
            raise QuotaExceededError(f"Restoring {resource_id!r} exceeds project quota '{exceeded}'")
        if quota["used"]["monthly_eur"] + before["monthly_eur"] > quota["limits"]["monthly_ceiling_eur"]:
            raise QuotaExceededError(f"Restoring {resource_id!r} exceeds project monthly EUR ceiling")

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
        self._check_restore_quotas(before, resource_id)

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
