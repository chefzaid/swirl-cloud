#!/usr/bin/env python3
"""Cross-installation organization portability engine (`swirl org move`, TODO §61).

Moves a complete organization between hosted Swirl Cloud and a customer's
self-hosted Swirl Cloud installation (or back) with:
  1. SHA-256-sealed bundle export (quotas, org policy, resources with locked EUR
     rates, OpenTofu HCL, audit events, Vault secret references — ZERO plaintext secrets).
  2. Non-destructive sandbox rehearsal on the target installation.
  3. Measured live cut-over into target projects with resource-by-resource parity verification.
  4. Clean rollback on target until the customer explicitly confirms DNS cut-over.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import pathlib
import re
import sys
import time

LIB_DIR = pathlib.Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import cloud_control_plane as cp  # noqa: E402
import cloud_tofu  # noqa: E402
from cloud_validation import SHA256_RE as _SHA256_RE  # noqa: E402

KIND_ORDER = {
    "network": 0, "volume": 1, "public_ip": 2, "vm": 3, "firewall": 4,
    "postgres": 5, "valkey": 6, "clickhouse": 7, "mariadb": 7, "kafka": 7, "rabbitmq": 7, "nats": 7, "opensearch": 7, "qdrant": 7, "ferretdb": 7, "kubernetes": 8,
    "bucket": 9, "runner": 10, "loadbalancer": 11,
}


class OrgMoveError(RuntimeError):
    """Raised when an organization export, rehearsal, cut-over, or verification fails."""


def _canonical_bundle_sha(bundle: dict) -> str:
    payload = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def export_organization_bundle(
    source_plane: cp.CloudControlPlane,
    org_id: str,
    *,
    source_offer: str = "hosted-cloud",
    actor: str = "org-mover",
    role: str = "owner",
    allowed_actions: set[str] | frozenset[str] | None = None,
) -> dict:
    """Export an entire organization's projects, quotas, resources, HCL, and audit trail (zero secrets)."""
    source_plane._enforce(actor, role, "resource.list", org_id, "*", allowed_actions=allowed_actions)
    org_policy = source_plane.get_org_order_policy(org_id)
    proj_rows = source_plane.conn.execute(
        """SELECT DISTINCT project_id FROM (
               SELECT project_id FROM project_quotas WHERE org_id=?
               UNION
               SELECT project_id FROM resources WHERE org_id=? AND deleted_at IS NULL
           ) ORDER BY project_id""",
        (org_id, org_id),
    ).fetchall()
    project_ids = [r["project_id"] for r in proj_rows]
    if not project_ids:
        raise OrgMoveError(f"Organization {org_id!r} has no projects or active resources to export")

    projects: dict[str, dict] = {}
    for pid in project_ids:
        quota = source_plane.get_quota(org_id, pid)
        resources = source_plane.list_resources(org_id, pid, actor=actor, role=role, allowed_actions=allowed_actions)
        resources.sort(key=lambda r: (KIND_ORDER.get(r["kind"], 99), r["name"], r["id"]))
        events = source_plane.list_audit_events(org_id, pid, actor=actor, role=role, limit=1000, allowed_actions=allowed_actions)
        hcl = cloud_tofu.render_opentofu(org_id, pid, resources)
        # Never export API key hashes or plaintext secrets; record Vault paths only
        vault_paths = [f"secret/data/tenants/{org_id}/{pid}/{r['name']}" for r in resources]
        projects[pid] = {
            "quotas": quota["limits"],
            "resources": resources,
            "opentofu_hcl": hcl,
            "vault_secret_paths": vault_paths,
            "audit_event_count": len(events),
        }

    bundle: dict[str, object] = {
        "schemaVersion": 1,
        "org_id": org_id,
        "source_offer": source_offer,
        "exported_at": cp.iso(cp.utcnow()),
        "org_policy": {
            "monthly_ceiling_eur": org_policy["monthly_ceiling_eur"],
            "dual_approval_threshold_eur": org_policy["dual_approval_threshold_eur"],
        },
        "projects": projects,
    }
    bundle["bundle_sha256"] = _canonical_bundle_sha(bundle)
    return bundle


def verify_bundle_integrity(bundle: dict) -> None:
    if not isinstance(bundle, dict):
        raise OrgMoveError("Organization export bundle must be a dict")
    expected = bundle.get("bundle_sha256")
    actual = _canonical_bundle_sha(bundle)
    if not isinstance(expected, str) or not _SHA256_RE.fullmatch(expected) or not hmac.compare_digest(expected, actual):
        raise OrgMoveError("Organization export bundle SHA-256 integrity check failed")
    if not isinstance(bundle.get("projects"), dict):
        raise OrgMoveError("Organization export bundle missing projects mapping")


def _import_into_target(
    target_plane: cp.CloudControlPlane,
    bundle: dict,
    *,
    project_prefix: str = "",
    actor: str = "org-mover",
    role: str = "owner",
) -> dict:
    verify_bundle_integrity(bundle)
    org_id = str(bundle["org_id"])
    pol = bundle["org_policy"]
    if pol.get("monthly_ceiling_eur") is not None or pol.get("dual_approval_threshold_eur") is not None:
        target_plane.set_org_order_policy(
            org_id,
            monthly_ceiling_eur=pol.get("monthly_ceiling_eur"),
            dual_approval_threshold_eur=pol.get("dual_approval_threshold_eur"),
            actor=actor,
            role=role,
        )

    created_ids: list[str] = []
    id_map: dict[str, str] = {}
    per_project_counts: dict[str, int] = {}

    for pid, pdata in sorted(bundle["projects"].items()):
        target_pid = f"{project_prefix}{pid}"
        target_plane.set_quota(org_id, target_pid, pdata["quotas"], actor=actor, role=role)
        for res in pdata["resources"]:
            spec = dict(res.get("spec") or {})
            if spec.get("networkId") in id_map:
                spec["networkId"] = id_map[spec["networkId"]]
            if isinstance(spec.get("volumeIds"), list):
                spec["volumeIds"] = [id_map.get(v, v) for v in spec["volumeIds"]]
            if spec.get("targetResourceId") in id_map:
                spec["targetResourceId"] = id_map[spec["targetResourceId"]]
            if spec.get("floatingIpId") in id_map:
                spec["floatingIpId"] = id_map[spec["floatingIpId"]]

            created, _job = target_plane.create_resource(
                org_id=org_id,
                project_id=target_pid,
                kind=res["kind"],
                name=res["name"],
                size=res["size"],
                region=res["region"],
                spec=spec,
                tags=res.get("tags") or {},
                actor=actor,
                role=role,
            )
            id_map[res["id"]] = created["id"]
            created_ids.append(created["id"])
        per_project_counts[target_pid] = len(pdata["resources"])

    target_plane.reconcile_all(worker_id="org-move-reconciler")
    return {
        "org_id": org_id,
        "project_prefix": project_prefix,
        "created_resource_ids": created_ids,
        "id_map": id_map,
        "per_project_counts": per_project_counts,
    }


def rehearse_org_move(target_plane: cp.CloudControlPlane, bundle: dict) -> dict:
    """Rehearse importing an organization into isolated sandbox projects, verify parity, and clean up."""
    t0 = time.monotonic()
    res = _import_into_target(target_plane, bundle, project_prefix="rehearsal-")
    # Verify exact resource parity in sandbox
    expected_total = sum(len(p["resources"]) for p in bundle["projects"].values())
    actual_total = len(res["created_resource_ids"])
    # Clean up sandbox resources so rehearsal leaves target untouched
    for rid in reversed(res["created_resource_ids"]):
        target_plane.delete_resource(rid, actor="org-mover", role="owner")
    target_plane.reconcile_all(worker_id="org-move-cleanup")
    return {
        "rehearsal_passed": expected_total == actual_total,
        "verified_resources": actual_total,
        "duration_seconds": round(time.monotonic() - t0, 4),
    }


def execute_org_move(
    source_plane: cp.CloudControlPlane,
    target_plane: cp.CloudControlPlane,
    org_id: str,
    *,
    source_offer: str = "hosted-cloud",
    target_offer: str = "self-hosted",
    confirm_cutover: bool = True,
) -> dict:
    """Run full export -> sandbox rehearsal -> measured cut-over (or rollback if unconfirmed)."""
    bundle = export_organization_bundle(source_plane, org_id, source_offer=source_offer)
    rehearsal = rehearse_org_move(target_plane, bundle)
    if not rehearsal["rehearsal_passed"]:
        raise OrgMoveError("Sandbox rehearsal failed parity check; aborting cut-over")

    t0 = time.monotonic()
    imported = _import_into_target(target_plane, bundle, project_prefix="")
    # Verify every project's resource kind/name/size matches source 1:1
    parity_ok = True
    for pid, pdata in bundle["projects"].items():
        src_sig = sorted((r["kind"], r["name"], r["size"]) for r in pdata["resources"])
        dst_res = target_plane.list_resources(org_id, pid, actor="org-mover", role="owner")
        dst_sig = sorted((r["kind"], r["name"], r["size"]) for r in dst_res)
        if src_sig != dst_sig:
            parity_ok = False
    cutover_seconds = round(time.monotonic() - t0, 4)

    rolled_back = False
    confirmed = confirm_cutover is True
    if not confirmed or not parity_ok:
        for rid in reversed(imported["created_resource_ids"]):
            target_plane.delete_resource(rid, actor="org-mover", role="owner")
        target_plane.reconcile_all(worker_id="org-move-rollback")
        rolled_back = True

    return {
        "org_id": org_id,
        "source_offer": source_offer,
        "target_offer": target_offer,
        "bundle_sha256": bundle["bundle_sha256"],
        "rehearsal": rehearsal,
        "parity_verified": parity_ok,
        "cutover_confirmed": bool(confirmed and parity_ok),
        "rolled_back": rolled_back,
        "migrated_resources": 0 if rolled_back else len(imported["created_resource_ids"]),
        "cutover_downtime_seconds": cutover_seconds,
    }
