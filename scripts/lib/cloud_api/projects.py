#!/usr/bin/env python3
"""Project-scoped IaaS/PaaS resource lifecycle and service endpoints (/v1/projects/*)."""

from __future__ import annotations
import base64
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import shlex
import time
from urllib.parse import parse_qs
import ai_model_catalogue
import ai_training_queue
import api_gateway_service
import app_deployment_order
import app_edge_rules
import app_exec_broker
import app_jobs_compiler
import cloud_ai_gateway
import cloud_billing
import cloud_buckets
import cloud_catalog_packages
import cloud_console_session
import cloud_control_plane as cp
import cloud_dev_workspace
import cloud_firewall
import cloud_images
import cloud_imds
import cloud_k8s_clusters
import cloud_rag
import cloud_runner_cache
import cloud_tofu
import cloud_vpn
import console_governance
import cozystack_driver
import env_clone
import live_webhook_worker
import project_drains
import rag_acl_index
import ransomware_backup_policy
import shared_volumes
import tenant_observability
from cloud_api.common import (
    prom_val,
    SOVEREIGN_MARKETPLACE_APPS,
    _strict_bool,
    _strict_float,
    _strict_int,
    _strict_str_set,
)


def _proj_quotas_route(plane, self, method, org_id, project_id, actor, role, allowed_actions) -> bool:
    if method == "GET":
        plane._enforce(actor, role, "quota.read", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(200, plane.get_quota(org_id, project_id))
    if method == "PUT":
        body = self._read_json()
        return self._send(200, plane.set_quota(
            org_id, project_id, body, actor=actor, role=role, allowed_actions=allowed_actions,
        ))
    return False


def _proj_keys_quotas(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor = principal["actor"]
    role = principal["role"]
    allowed_actions = principal.get("allowed_actions")
    if section == "keys" and len(parts) == 5:
        if method == "GET":
            return self._send(200, {"items": plane.list_api_keys(
                org_id, project_id, actor=actor, role=role, allowed_actions=allowed_actions,
            )})
        if method == "POST":
            body = self._read_json()
            created = plane.create_api_key(
                org_id=org_id, project_id=project_id, name=body["name"], role=body["role"],
                allowed_actions=_strict_str_set(body, "allowed_actions"),
                tag_scope=body.get("tag_scope"), expires_days=_strict_int(body, "expires_days", 90),
                actor=actor, actor_role=role, caller_allowed_actions=allowed_actions,
            )
            return self._send(201, created)
    if section == "keys" and len(parts) == 6 and method == "DELETE":
        return self._send(
            200,
            plane.revoke_api_key(
                parts[5], org_id=org_id, project_id=project_id, actor=actor, role=role,
                allowed_actions=allowed_actions,
            ),
        )
    if section == "quotas" and len(parts) == 5:
        return _proj_quotas_route(plane, self, method, org_id, project_id, actor, role, allowed_actions)
    return False


def _get_project_resource(plane, res_id, org_id, project_id, actor, role, *, allowed_actions=None, pass_allowed=True, kind=None, not_found_msg="Resource not in project"):
    kw = {"actor": actor, "role": role}
    if pass_allowed:
        kw["allowed_actions"] = allowed_actions
    res = plane.get_resource(res_id, **kw)
    if res["org_id"] != org_id or res["project_id"] != project_id or (kind and res["kind"] != kind):
        raise cp.NotFoundError(not_found_msg)
    return res


def _proj_resource_metrics(ctx, self, org_id, project_id, res_id, principal):
    plane, prom_base = ctx.plane, ctx.prom_base
    res = _get_project_resource(plane, res_id, org_id, project_id, principal["actor"], principal["role"], allowed_actions=principal.get("allowed_actions"))
    ns = cozystack_driver.tenant_namespace(org_id, project_id)
    kname = cozystack_driver._k8s_name(res_id)
    metrics_data = {
        "resourceId": res_id, "kind": res["kind"], "namespace": ns, "clusterName": kname,
        "endpoints": res.get("endpoints") or {
            "rwHost": f"{kname}-rw.{ns}.svc", "roHost": f"{kname}-ro.{ns}.svc",
            "poolerHost": f"{kname}-pooler.{ns}.svc", "roPoolerHost": f"{kname}-pooler-ro.{ns}.svc", "port": 5432,
        },
        "prometheusAvailable": bool(prom_base), "metrics": {},
    }
    if prom_base:
        pod_sel = f'namespace="{ns}",pod=~"{kname}.*"'
        generic_q = {
            "cpuCores": f'sum(rate(container_cpu_usage_seconds_total{{{pod_sel},container!=""}}[5m]))',
            "memoryMiB": f'sum(container_memory_working_set_bytes{{{pod_sel},container!=""}}) / 1048576',
            "restarts": f'sum(kube_pod_container_status_restarts_total{{{pod_sel}}})',
            "pvcUsedBytes": f'sum(kubelet_volume_stats_used_bytes{{namespace="{ns}",persistentvolumeclaim=~".*{kname}.*"}})',
            "networkRxBytesPerSec": f'sum(rate(container_network_receive_bytes_total{{{pod_sel}}}[5m]))',
            "networkTxBytesPerSec": f'sum(rate(container_network_transmit_bytes_total{{{pod_sel}}}[5m]))',
        }
        if res["kind"] == "postgres":
            sel = f'namespace="{ns}",cluster="{kname}"'
            generic_q.update({
                "backends": f"sum(cnpg_backends_total{{{sel}}})",
                "commitsPerSec": f"sum(rate(cnpg_pg_stat_database_xact_commit{{{sel}}}[5m]))",
                "cacheHitRatio": (
                    f"sum(cnpg_pg_stat_database_blks_hit{{{sel}}}) / "
                    f"clamp_min(sum(cnpg_pg_stat_database_blks_hit{{{sel}}}) + sum(cnpg_pg_stat_database_blks_read{{{sel}}}), 1)"
                ),
                "replicationLagSeconds": f"max(cnpg_pg_replication_lag{{{sel}}})",
                "databaseSizeBytes": f"sum(cnpg_pg_database_size_bytes{{{sel}}})",
            })
        for mkey, expr in generic_q.items():
            try:
                rows = ctx.query_prom_instant(expr) or []
                if rows:
                    val = prom_val(rows[0])
                    if math.isfinite(val):
                        metrics_data["metrics"][mkey] = round(val, 4)
            except Exception:  # noqa: BLE001
                pass
    return self._send(200, metrics_data)


def _proj_resource_imds(self, parsed, res) -> bool:
    doc = cloud_imds.build_vm_imds_document(res)
    subpath = (parse_qs(parsed.query).get("path") or [""])[0]
    if not subpath:
        return self._send(200, doc)
    try:
        _, text_val = cloud_imds.lookup_imds_path(doc, subpath)
        return self._send(200, {"path": subpath, "value": text_val.strip()})
    except KeyError as exc:
        return self._send(404, {"error": str(exc)})


def _proj_resource_get_sub(ctx, self, parsed, org_id, project_id, res_id, sub, principal) -> bool:
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if sub == "manifests":
        _get_project_resource(plane, res_id, org_id, project_id, actor, role, allowed_actions=allowed_actions)
        docs = plane.render_resource_manifests(res_id)
        return self._send(200, {"resource_id": res_id, "manifests": docs, "yaml": "---\n".join(cozystack_driver._dump_doc(d) for d in docs)})
    if sub == "imds":
        res = _get_project_resource(plane, res_id, org_id, project_id, actor, role, allowed_actions=allowed_actions, kind="vm", not_found_msg="Virtual machine not in project")
        return _proj_resource_imds(self, parsed, res)
    if sub == "kubeconfig":
        res = _get_project_resource(plane, res_id, org_id, project_id, actor, role, allowed_actions=allowed_actions, kind="kubernetes", not_found_msg="Managed Kubernetes cluster not found in project")
        issuer = str(
            res["spec"].get("oidcIssuerUrl")
            or f"{os.environ.get('KEYCLOAK_URL', 'https://keycloak.local/auth').rstrip('/')}/realms/{os.environ.get('KEYCLOAK_REALM', org_id)}"
        )
        rendered_kc = cloud_k8s_clusters.render_oidc_kubeconfig(res, issuer_url=issuer)
        return self._send(200, {"cluster": res["name"], "auth_mode": "keycloak-oidc-short-lived", "static_admin_certs": False, "kubeconfig_yaml": rendered_kc["yaml"], **rendered_kc})
    if sub == "addons":
        res = _get_project_resource(plane, res_id, org_id, project_id, actor, role, allowed_actions=allowed_actions, kind="kubernetes", not_found_msg="Managed Kubernetes cluster not found in project")
        return self._send(200, cloud_k8s_clusters.render_tenant_addons(res))
    if sub == "tofu":
        res = _get_project_resource(plane, res_id, org_id, project_id, actor, role, allowed_actions=allowed_actions)
        cli = (
            f"python3 scripts/swirl-cli.py --org {shlex.quote(str(org_id))} --project {shlex.quote(str(project_id))} "
            f"create --kind {shlex.quote(str(res['kind']))} --name {shlex.quote(str(res['name']))} "
            f"--size {shlex.quote(str(res['size']))} --region {shlex.quote(str(res['region']))}"
        )
        return self._send(200, {"resource_id": res_id, "hcl": cloud_tofu.render_opentofu(org_id, project_id, [res]), "cli": cli})
    if sub == "node-pools":
        _get_project_resource(plane, res_id, org_id, project_id, actor, role, allowed_actions=allowed_actions, kind="kubernetes", not_found_msg="Kubernetes cluster not in project")
        return self._send(200, {"items": cloud_k8s_clusters.list_node_pools(plane, res_id)})
    return False


def _proj_resource_db_action(plane, self, res_id, action, auth_kw) -> bool:
    if action == "replicas":
        body = self._read_json()
        after, job = plane.scale_postgres_replicas(res_id, count=body.get("count"), standalone=bool(body.get("standalone", False)), name=body.get("name"), size=body.get("size"), **auth_kw)
        return self._send(202, {"resource": after, "operation": job})
    if action == "upgrade":
        body = self._read_json()
        after, job = plane.upgrade_postgres_major(res_id, target_version=body["target_version"], image_name=body.get("image_name"), dry_run=bool(body.get("dry_run", False)), **auth_kw)
        return self._send(200 if body.get("dry_run") else 202, {"resource": after, "operation": job})
    if action == "fork":
        body = self._read_json()
        after, job = plane.fork_postgres(res_id, new_name=body["name"], size=body.get("size"), snapshot_name=body.get("snapshot_name"), target_time=body.get("target_time"), **auth_kw)
        return self._send(202, {"resource": after, "operation": job})
    if action == "pitr":
        body = self._read_json()
        after, job = plane.restore_postgres_pitr(res_id, new_name=body["name"], target_time=body["target_time"], **auth_kw)
        return self._send(202, {"resource": after, "operation": job})
    return False


def _proj_resource_vm_action(plane, self, res_id: str, action: str, auth_kw: dict) -> bool:
    if action == "rebuild":
        body = self._read_json()
        sibling = Path(plane.catalog_path).with_name("vm-images.json")
        img_path = sibling if sibling.is_file() else cloud_images.DEFAULT_VM_IMAGES_PATH
        after, job = plane.rebuild_vm(res_id, body["image"], ssh_public_key=body.get("ssh_public_key"), catalog_path=img_path, **auth_kw)
        return self._send(202, {"resource": after, "operation": job})
    if action == "reboot":
        after, job = plane.reboot_vm(res_id, force=bool(self._read_json().get("force", False)), **auth_kw)
        return self._send(202, {"resource": after, "operation": job})
    if action == "attach-volume":
        after, job = plane.attach_vm_volume(res_id, self._read_json()["volume_id"], **auth_kw)
        return self._send(202, {"resource": after, "operation": job})
    if action == "detach-volume":
        after, job = plane.detach_vm_volume(res_id, self._read_json()["volume_id"], **auth_kw)
        return self._send(202, {"resource": after, "operation": job})
    return False


def _proj_resource_post_action(ctx, self, org_id, project_id, res_id, action, principal) -> bool:
    plane = ctx.plane
    actor, role = principal["actor"], principal["role"]
    allowed_actions, tag_scope = principal.get("allowed_actions"), principal.get("tag_scope")
    auth_kw = {"actor": actor, "role": role, "tag_scope": tag_scope, "allowed_actions": allowed_actions}
    _get_project_resource(plane, res_id, org_id, project_id, actor, role, pass_allowed=False)
    if _proj_resource_db_action(plane, self, res_id, action, auth_kw) or _proj_resource_vm_action(plane, self, res_id, action, auth_kw):
        return True
    if action == "console-session":
        body = self._read_json()
        return self._send(201, cloud_console_session.open_console_session(
            plane, res_id, protocol=body.get("protocol", "serial"), ttl_seconds=_strict_int(body, "ttl_seconds", 600), **auth_kw,
        ))
    if action == "k8s-upgrade":
        after, job = cloud_k8s_clusters.upgrade_k8s_cluster(plane, res_id, self._read_json()["target_version"], **auth_kw)
        return self._send(202, {"resource": after, "operation": job})
    if action in ("stop", "start"):
        after, job = plane.set_resource_state(res_id, ("running", "stopped")[action == "stop"], **auth_kw)
        return self._send(202, {"resource": after, "operation": job})
    if action == "resize":
        after, job = plane.resize_resource(res_id, self._read_json()["size"], **auth_kw)
        return self._send(202, {"resource": after, "operation": job})
    if action == "restore":
        after, job = plane.restore_deleted_resource(res_id, **auth_kw)
        return self._send(202, {"resource": after, "operation": job})
    return False


def _proj_resources_collection(plane, self, method, parsed, org_id, project_id, principal) -> bool:
    actor, role = principal["actor"], principal["role"]
    allowed_actions, tag_scope = principal.get("allowed_actions"), principal.get("tag_scope")
    if method == "GET":
        query = parse_qs(parsed.query)
        kind = query.get("kind", [None])[0]
        include_deleted = query.get("include_deleted", ["false"])[0].lower() == "true"
        limit = max(1, min(500, int(query["limit"][0]))) if "limit" in query else 50
        offset = max(0, int(query["offset"][0])) if "offset" in query else 0
        items = plane.list_resources(org_id, project_id, kind=kind, include_deleted=include_deleted, limit=limit, offset=offset, actor=actor, role=role, allowed_actions=allowed_actions)
        total = plane.count_resources(org_id, project_id, kind=kind, include_deleted=include_deleted)
        return self._send(200, {"items": items, "total": total, "limit": limit, "offset": offset})
    if method == "POST":
        body = self._read_json()
        resource, job = plane.create_resource(
            org_id=org_id, project_id=project_id, kind=body["kind"], name=body["name"],
            size=body.get("size", "standard"), region=body.get("region", "eu-west-1"),
            spec=body.get("spec"), tags=body.get("tags"),
            idempotency_key=self.headers.get("Idempotency-Key") or body.get("idempotency_key"),
            actor=actor, role=role, tag_scope=tag_scope, allowed_actions=allowed_actions,
        )
        if body.get("reconcile"):
            plane.reconcile_all()
            resource = plane.get_resource(resource["id"], actor=actor, role=role)
        return self._send(202, {"resource": resource, "operation": job})
    return False


def _proj_resource_subroute(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor, role = principal["actor"], principal["role"]
    allowed_actions, tag_scope = principal.get("allowed_actions"), principal.get("tag_scope")
    res_id, sub = parts[5], parts[6]
    if sub == "metrics" and method == "GET":
        return _proj_resource_metrics(ctx, self, org_id, project_id, res_id, principal)
    if section == "resources" and sub == "node-pools" and method == "POST":
        _get_project_resource(plane, res_id, org_id, project_id, actor, role, allowed_actions=allowed_actions, kind="kubernetes", not_found_msg="Kubernetes cluster not in project")
        body = self._read_json()
        after, job = cloud_k8s_clusters.upsert_node_pool(
            plane, res_id, name=body["name"], vm_size=body.get("vm_size", "vm-standard-2"),
            replicas=_strict_int(body, "replicas", 2), gpus=_strict_int(body, "gpus", 0),
            labels=body.get("labels"), taints=body.get("taints"),
            actor=actor, role=role, tag_scope=tag_scope, allowed_actions=allowed_actions,
        )
        return self._send(202, {"resource": after, "operation": job})
    if section == "resources" and method == "GET":
        return _proj_resource_get_sub(ctx, self, parsed, org_id, project_id, res_id, sub, principal)
    if method == "POST":
        if sub == "console-session" and section != "resources":
            return False
        return _proj_resource_post_action(ctx, self, org_id, project_id, res_id, sub, principal)
    return False


def _proj_resource_item(plane, self, method, res_id, org_id, project_id, principal) -> bool:
    actor, role = principal["actor"], principal["role"]
    allowed_actions, tag_scope = principal.get("allowed_actions"), principal.get("tag_scope")
    if method == "GET":
        res = _get_project_resource(plane, res_id, org_id, project_id, actor, role, allowed_actions=allowed_actions)
        return self._send(200, {"resource": res})
    if method == "DELETE":
        _get_project_resource(plane, res_id, org_id, project_id, actor, role, pass_allowed=False)
        after, job = plane.delete_resource(res_id, actor=actor, role=role, tag_scope=tag_scope, allowed_actions=allowed_actions)
        return self._send(202, {"resource": after, "operation": job})
    return False


def _proj_resources_admin_ops(plane, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if section == "reconcile" and len(parts) == 5 and method == "POST":
        plane._enforce(actor, role, "resource.update", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(200, {"reconciled": plane.reconcile_all()})
    if section == "operations" and len(parts) == 5 and method == "GET":
        query = parse_qs(parsed.query)
        limit = max(1, min(500, int(query["limit"][0]))) if "limit" in query else 50
        return self._send(200, {
            "items": plane.list_operations(org_id, project_id, limit=limit, actor=actor, role=role, allowed_actions=allowed_actions),
            "stuck": plane.list_stuck_jobs(org_id=org_id, project_id=project_id),
        })
    if section == "drift" and len(parts) == 5 and method == "POST":
        if principal.get("org_id"):
            raise cp.AuthorizationError("Project-scoped API keys cannot trigger platform-wide drift sweeps")
        return self._send(200, plane.reconcile_drift(actor=actor, role=role, allowed_actions=allowed_actions))
    if section == "manifests" and len(parts) == 6 and method == "GET":
        _get_project_resource(plane, parts[5], org_id, project_id, actor, role, allowed_actions=allowed_actions)
        return self._send(200, {"manifests": plane.render_resource_manifests(parts[5])})
    return False


def _proj_resources(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor, role = principal["actor"], principal["role"]
    allowed_actions, tag_scope = principal.get("allowed_actions"), principal.get("tag_scope")
    if section in ("reconcile", "operations", "drift", "manifests"):
        return _proj_resources_admin_ops(plane, self, method, parsed, parts, principal, org_id, project_id, section)
    if section == "resources" and len(parts) == 5:
        return _proj_resources_collection(plane, self, method, parsed, org_id, project_id, principal)
    if section == "resources" and len(parts) == 6:
        return _proj_resource_item(plane, self, method, parts[5], org_id, project_id, principal)
    if section == "resources" and len(parts) == 8 and parts[6] == "node-pools" and method == "DELETE":
        res_id, pool_name = parts[5], parts[7]
        _get_project_resource(plane, res_id, org_id, project_id, actor, role, allowed_actions=allowed_actions, kind="kubernetes", not_found_msg="Kubernetes cluster not in project")
        after, job = cloud_k8s_clusters.delete_node_pool(plane, res_id, pool_name, actor=actor, role=role, tag_scope=tag_scope, allowed_actions=allowed_actions)
        return self._send(202, {"resource": after, "operation": job})
    if section in ("resources", "postgres") and len(parts) == 7:
        return _proj_resource_subroute(ctx, self, method, parsed, parts, principal, org_id, project_id, section)
    return False


def _proj_packages(plane, self, method, parts, actor, role, allowed_actions, org_id, project_id) -> bool:
    if len(parts) == 5:
        if method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, {"items": cloud_catalog_packages.list_installs(plane.conn, org_id, project_id)})
        if method == "POST":
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            try:
                inst = cloud_catalog_packages.install_package(
                    plane.conn, org_id=org_id, project_id=project_id,
                    slug=body["slug"], release_name=body.get("release_name"),
                    values=body.get("values"), actor=actor,
                )
                return self._send(201, {"install": inst})
            except cloud_catalog_packages.CatalogPackageError as exc:
                return self._send(400, {"error": str(exc)})
    if len(parts) == 6 and method == "DELETE":
        plane._enforce(actor, role, "resource.delete", org_id, project_id, allowed_actions=allowed_actions)
        try:
            out = cloud_catalog_packages.uninstall_package(
                plane.conn, org_id=org_id, project_id=project_id, release_name=parts[5],
            )
            return self._send(200, out)
        except cloud_catalog_packages.CatalogPackageError as exc:
            return self._send(404, {"error": str(exc)})
    return False


def _proj_rag(ctx, plane, self, method, parts, actor, role, allowed_actions, org_id, project_id) -> bool:
    if len(parts) == 6:
        rag_op = parts[5]
        if rag_op == "documents" and method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, {"items": cloud_rag.list_documents(plane.conn, org_id=org_id, project_id=project_id)})
        if rag_op == "ingest" and method == "POST":
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            cat_doc = ctx.load_bundle_json("ai-models.json", "config/ai-models.yaml") or {}
            gw = cloud_ai_gateway.SovereignAiGateway(catalogue=cat_doc.get("models") or [])
            doc = cloud_rag.ingest_document(
                plane.conn, org_id=org_id, project_id=project_id,
                title=str(body.get("title") or ""), content=str(body.get("content") or ""),
                source_uri=str(body.get("source_uri") or ""),
                embedding_model=str(body.get("embedding_model") or "local-trigram-v1"),
                actor=actor, gateway=gw,
            )
            return self._send(201, {"document": doc})
        if rag_op == "query" and method == "POST":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            cat_doc = ctx.load_bundle_json("ai-models.json", "config/ai-models.yaml") or {}
            gw = cloud_ai_gateway.SovereignAiGateway(catalogue=cat_doc.get("models") or [])
            res = cloud_rag.query_rag(
                plane.conn, org_id=org_id, project_id=project_id,
                question=str(body.get("question") or ""), actor=actor,
                top_k=_strict_int(body, "top_k", 3), model=str(body.get("model") or ""), gateway=gw,
            )
            return self._send(200, res)
    if len(parts) == 7 and parts[5] == "documents" and method == "DELETE":
        plane._enforce(actor, role, "resource.delete", org_id, project_id, allowed_actions=allowed_actions)
        deleted = cloud_rag.delete_document(plane.conn, org_id=org_id, project_id=project_id, document_id=parts[6])
        if not deleted:
            return self._send(404, {"error": "RAG document not found"})
        return self._send(200, {"deleted": parts[6]})
    return False


def _proj_packages_rag(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if section == "packages":
        return _proj_packages(plane, self, method, parts, actor, role, allowed_actions, org_id, project_id)
    if section == "rag":
        return _proj_rag(ctx, plane, self, method, parts, actor, role, allowed_actions, org_id, project_id)
    return False


def _proj_snapshots(plane, self, method, parts, principal, org_id, project_id) -> bool:
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if len(parts) == 5:
        if method == "GET":
            plane._enforce(actor, role, "snapshot.list", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, {"items": plane.list_snapshots(org_id, project_id, actor=actor, role=role)})
        if method == "POST":
            plane._enforce(actor, role, "snapshot.create", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            src = plane.get_resource(body["resource_id"], actor=actor, role=role)
            if src["org_id"] != org_id or src["project_id"] != project_id:
                raise cp.NotFoundError("Resource not in project")
            snap = plane.create_snapshot(
                body["resource_id"], name=body["name"],
                retention_days=_strict_int(body, "retention_days", 14), actor=actor, role=role,
            )
            return self._send(201, snap)
    if len(parts) == 7 and parts[6] == "restore" and method == "POST":
        plane._enforce(actor, role, "snapshot.restore", org_id, project_id, allowed_actions=allowed_actions)
        snap_id = parts[5]
        snap_row = plane.conn.execute("SELECT org_id, project_id FROM snapshots WHERE id=?", (snap_id,)).fetchone()
        if snap_row is None or snap_row["org_id"] != org_id or snap_row["project_id"] != project_id:
            raise cp.NotFoundError("Snapshot not in project")
        res, job = plane.restore_snapshot(snap_id, new_name=self._read_json()["name"], actor=actor, role=role)
        return self._send(202, {"resource": res, "operation": job})
    return False


def _proj_peerings(plane, self, method, parts, principal, org_id, project_id) -> bool:
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if len(parts) == 5:
        if method == "GET":
            return self._send(200, {"items": plane.list_peerings(org_id, project_id, actor=actor, role=role, allowed_actions=allowed_actions)})
        if method == "POST":
            plane._enforce(actor, role, "peering.request", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            src = plane.get_resource(body["source_network_id"], actor=actor, role=role)
            if src["org_id"] != org_id or src["project_id"] != project_id:
                raise cp.NotFoundError("Source network not in project")
            peer = plane.request_peering(
                body["source_network_id"], body["target_network_id"],
                endpoint_resource_id=body.get("endpoint_resource_id"),
                endpoint_port=body.get("endpoint_port"), actor=actor, role=role,
            )
            return self._send(201, {"peering": peer})
    if len(parts) == 7 and parts[6] == "approve" and method == "POST":
        plane._enforce(actor, role, "peering.approve", org_id, project_id, allowed_actions=allowed_actions)
        approved = plane.approve_peering(parts[5], actor=actor, role=role, approver_org_id=org_id, approver_project_id=project_id)
        return self._send(200, approved)
    return False


def _proj_snapshots_and_peerings(plane, self, method, parts, principal, org_id, project_id, section) -> bool:
    if section == "snapshots":
        return _proj_snapshots(plane, self, method, parts, principal, org_id, project_id)
    if section == "peerings":
        return _proj_peerings(plane, self, method, parts, principal, org_id, project_id)
    return False


def _proj_approvals(plane, self, method, parts, principal, org_id, project_id) -> bool:
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if len(parts) == 5:
        if method == "GET":
            plane._enforce(actor, role, "order.list", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, {"items": plane.list_order_approvals(org_id, project_id, actor=actor, role=role)})
        if method == "POST":
            plane._enforce(actor, role, "order.request", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            rec = plane.request_order_approval(
                org_id=org_id, project_id=project_id,
                kind=body["kind"], name=body["name"], size=body.get("size", "standard"),
                region=body.get("region", "eu-west-1"), spec=body.get("spec"),
                tags=body.get("tags"), actor=actor, role=role,
            )
            return self._send(201, {"approval": rec})
    if len(parts) == 7 and parts[6] == "approve" and method == "POST":
        plane._enforce(actor, role, "order.approve", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(202, plane.approve_order(parts[5], org_id=org_id, project_id=project_id, actor=actor, role=role))
    if len(parts) == 7 and parts[6] == "reject" and method == "POST":
        plane._enforce(actor, role, "order.approve", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        rejected = plane.reject_order(parts[5], reason=body.get("reason", "rejected"), org_id=org_id, project_id=project_id, actor=actor, role=role)
        return self._send(200, {"approval": rejected})
    return False


def _proj_freeze(plane, self, method, parsed, principal, org_id, project_id) -> bool:
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    env_name = parse_qs(parsed.query).get("env", ["prod"])[0]
    if method == "GET":
        plane._enforce(actor, role, "quota.read", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(200, plane.get_release_freeze(org_id, project_id, env=env_name))
    if method == "PUT":
        body = self._read_json()
        return self._send(200, plane.set_release_freeze(
            org_id, project_id,
            env=body.get("env", env_name),
            frozen=_strict_bool(body, "frozen", True),
            reason=body.get("reason", "scheduled release freeze"),
            actor=actor, role=role, allowed_actions=allowed_actions,
        ))
    return False


def _proj_governance(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if section in ("snapshots", "peerings"):
        return _proj_snapshots_and_peerings(plane, self, method, parts, principal, org_id, project_id, section)
    if section == "approvals":
        return _proj_approvals(plane, self, method, parts, principal, org_id, project_id)
    if section == "freeze" and len(parts) == 5:
        return _proj_freeze(plane, self, method, parsed, principal, org_id, project_id)
    if section == "events" and len(parts) == 5 and method == "GET":
        query = parse_qs(parsed.query)
        limit = max(1, min(500, int(query["limit"][0]))) if "limit" in query else 100
        offset = max(0, int(query["offset"][0])) if "offset" in query else 0
        role_filter = query.get("role", [None])[0]
        return self._send(200, {"items": plane.list_audit_events(
            org_id, project_id, limit=limit, offset=offset,
            role_filter=role_filter, actor=actor, role=role, allowed_actions=allowed_actions,
        ), "limit": limit, "offset": offset})
    return False


def _proj_sse_stream(plane, self, parsed, principal, org_id, project_id) -> bool:
    actor, role = principal["actor"], principal["role"]
    plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=principal.get("allowed_actions"))
    query = parse_qs(parsed.query)
    once = query.get("once", ["false"])[0].lower() == "true"

    def _snap():
        items = plane.list_resources(org_id, project_id, actor=actor, role=role)
        evts = plane.list_audit_events(org_id, project_id, limit=1, actor=actor, role=role)
        return {
            "org_id": org_id,
            "project_id": project_id,
            "resource_count": len(items),
            "running_count": sum(1 for r in items if r.get("actual_state") == "running"),
            "latest_event_id": evts[0]["id"] if evts else None,
            "latest_action": evts[0]["action"] if evts else None,
            "timestamp": cp.iso(None),
        }

    self.send_response(200)
    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
    self.send_header("Cache-Control", "no-cache")
    self.send_header("X-Accel-Buffering", "no")
    self.end_headers()
    try:
        last = _snap()
        self.wfile.write(f"event: snapshot\ndata: {json.dumps(last)}\n\n".encode("utf-8"))
        self.wfile.flush()
        if once:
            return True
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            time.sleep(2.5)
            cur = _snap()
            if (
                cur["latest_event_id"] != last["latest_event_id"]
                or cur["resource_count"] != last["resource_count"]
                or cur["running_count"] != last["running_count"]
            ):
                last = cur
                self.wfile.write(f"event: update\ndata: {json.dumps(cur)}\n\n".encode("utf-8"))
            else:
                self.wfile.write(b": heartbeat\n\n")
            self.wfile.flush()
    except OSError:
        pass
    return True


def _proj_monthly_invoice(plane, self, parsed, principal, org_id, project_id):
    actor, role = principal["actor"], principal["role"]
    plane._enforce(actor, role, "metering.read", org_id, project_id, allowed_actions=principal.get("allowed_actions"))
    query = parse_qs(parsed.query)
    now_utc = cp.utcnow()
    try:
        year = int(query.get("year", [str(now_utc.year)])[0])
        month = int(query.get("month", [str(now_utc.month)])[0])
    except ValueError:
        return self._send(400, {"error": "year and month must be valid integers"})
    country = query.get("country", ["FR"])[0]
    eu_vat = query.get("eu_vat_valid", ["false"])[0].lower() == "true"
    avail_raw = query.get("availability_pct", [None])[0]
    if avail_raw is not None:
        try:
            avail = float(avail_raw)
        except ValueError:
            return self._send(400, {"error": "availability_pct must be a finite number"})
        if not math.isfinite(avail) or avail < 0.0 or avail > 100.0:
            return self._send(400, {"error": "availability_pct must be between 0 and 100"})
    else:
        avail = None
    inv = cloud_billing.generate_monthly_invoice(
        plane, org_id, year, month,
        customer_country=country, eu_vat_valid=eu_vat,
        measured_availability_pct=avail,
    )
    return self._send(200, inv)


def _proj_billing_stream(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    if len(parts) != 5 or method != "GET":
        return False
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if section == "metering":
        return self._send(200, plane.metering_report(org_id, project_id, actor=actor, role=role, allowed_actions=allowed_actions))
    if section == "focus":
        cloud_bill_quote = ctx.cloud_bill_quote
        if cloud_bill_quote is None:
            raise cp.NotFoundError("cloud-bill-quote module unavailable")
        plane._enforce(actor, role, "metering.read", org_id, project_id, allowed_actions=allowed_actions)
        records = cloud_bill_quote.export_focus_records(plane, org_id, project_id)
        return self._send(200, {
            "schema": "FOCUS-1.0",
            "columns": cloud_bill_quote.FOCUS_COLUMNS,
            "records": records,
            "csv": cloud_bill_quote.format_focus_csv(records),
        })
    if section == "stream":
        return _proj_sse_stream(plane, self, parsed, principal, org_id, project_id)
    if section == "invoice":
        return _proj_monthly_invoice(plane, self, parsed, principal, org_id, project_id)
    return False


def _dump_yaml(docs: list[dict]) -> str:
    return "---\n".join(cozystack_driver._dump_doc(d) for d in docs)


def _apply_live_tenant_manifests(
    plane, self, org_id, project_id, principal, docs, *,
    driver_error: str, audit_action: str, resource_id: str,
    audit_meta: dict, audit_reason: str,
    enforce_create: bool = True, required_apis: tuple[str, ...] | None = None,
) -> bool | None:
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if enforce_create:
        plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
    if not isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver):
        self._send(400, {"error": driver_error})
        return None
    quota_info = plane.get_quota(org_id, project_id)
    apply_kw = {"quota": quota_info.get("limits")}
    if required_apis is not None:
        apply_kw["required_apis"] = required_apis
    plane.driver.apply_tenant_manifests(org_id, project_id, docs, **apply_kw)
    plane._record_audit(
        actor, role, audit_action, org_id, project_id, resource_id,
        None, audit_meta, "allowed", audit_reason, None,
    )
    plane.conn.commit()
    return True


def _proj_create_drain(plane, self, principal, org_id, project_id) -> bool:
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    body = self._read_json()
    created = project_drains.create_project_drain(
        plane, org_id=org_id, project_id=project_id,
        name=body["name"], drain_type=body["drain_type"], endpoint_url=body["endpoint_url"],
        allowed_egress_hosts=body.get("allowed_egress_hosts") or [],
        signals=body.get("signals") or ["logs"],
        actor=actor, role=role, allowed_actions=allowed_actions,
    )
    docs = project_drains.render_project_drain_manifests(created)
    applied_live = False
    if body.get("apply"):
        ok = _apply_live_tenant_manifests(
            plane, self, org_id, project_id, principal, docs,
            driver_error="Live telemetry drain apply requires --driver kubectl",
            audit_action="drain.apply", resource_id=created["id"],
            audit_meta={"drain": created["name"], "manifests": len(docs)},
            audit_reason="Project telemetry drain reconciled live",
            enforce_create=False, required_apis=("external-secrets.io/v1",),
        )
        if ok is None:
            return True
        applied_live = True
    return self._send(201, {
        "drain": created, "applied": applied_live,
        "applied_count": len(docs) if applied_live else 0,
        "manifests": docs, "yaml": _dump_yaml(docs),
    })


def _proj_drains(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if len(parts) == 5:
        if method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, {"items": project_drains.list_project_drains(plane, org_id, project_id)})
        if method == "POST":
            return _proj_create_drain(plane, self, principal, org_id, project_id)
    if len(parts) == 7 and parts[6] == "manifests" and method == "GET":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        match = next((d for d in project_drains.list_project_drains(plane, org_id, project_id) if d["id"] == parts[5]), None)
        if not match:
            raise cp.NotFoundError("Telemetry drain not found in project")
        docs = project_drains.render_project_drain_manifests(match)
        return self._send(200, {"drain": match, "manifests": docs, "yaml": _dump_yaml(docs)})
    return False


def _proj_firewalls(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    if not (len(parts) == 6 and parts[5] == "compile" and method == "POST"):
        return False
    plane = ctx.plane
    plane._enforce(principal["actor"], principal["role"], "resource.list", org_id, project_id, allowed_actions=principal.get("allowed_actions"))
    body = self._read_json()
    netpol = cloud_firewall.compile_security_group(
        org=org_id, project=project_id, name=body.get("name") or "default-fw",
        target_type=body.get("target_type", "network"), target_value=body.get("target_value") or "default-vpc",
        ingress_rules=body.get("ingress_rules") or [], egress_rules=body.get("egress_rules") or [],
        allow_world_admin=_strict_bool(body, "allow_world_admin", False),
        justification=str(body.get("justification") or ""),
        allow_smtp_port_25=_strict_bool(body, "allow_smtp_port_25", False),
    )
    applied_live = False
    if body.get("apply"):
        fw_name = netpol["metadata"]["name"]
        ok = _apply_live_tenant_manifests(
            plane, self, org_id, project_id, principal, [netpol],
            driver_error="Live firewall apply requires --driver kubectl",
            audit_action="firewall.apply", resource_id=fw_name,
            audit_meta={"firewall": fw_name, "target_type": body.get("target_type", "network")},
            audit_reason="Cloud firewall NetworkPolicy reconciled live",
        )
        if ok is None:
            return True
        applied_live = True
    return self._send(200, {
        "applied": applied_live, "applied_count": 1 if applied_live else 0,
        "manifest": netpol, "yaml": cozystack_driver._dump_doc(netpol),
    })


def _proj_vpn(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    if not (len(parts) == 6 and parts[5] == "compile" and method == "POST"):
        return False
    plane = ctx.plane
    plane._enforce(principal["actor"], principal["role"], "resource.list", org_id, project_id, allowed_actions=principal.get("allowed_actions"))
    body = self._read_json()
    vpn_name = body.get("name") or "office-vpn"
    local_pk = (body.get("local_public_key") or "").strip()
    if not local_pk:
        local_pk = base64.b64encode(hashlib.sha256(f"{org_id}/{project_id}/{vpn_name}/v1".encode("utf-8")).digest()).decode("ascii")
    remotes = body.get("remote_cidrs") or []
    if isinstance(remotes, str):
        remotes = [r.strip() for r in remotes.split(",") if r.strip()]
    tun_cidr = body.get("tunnel_cidr") or "169.254.250.0/30"
    listen_port = _strict_int(body, "listen_port", 51820)
    mtu = _strict_int(body, "mtu", 1420)
    keepalive = _strict_int(body, "persistent_keepalive", 25)
    key_gen = _strict_int(body, "key_generation", 1)
    manifests = cloud_vpn.render_site_to_site_vpn(
        org=org_id, project=project_id, name=vpn_name,
        project_cidr=body.get("project_cidr") or "10.42.0.0/24",
        remote_cidrs=remotes, peer_public_key=body.get("peer_public_key") or "",
        peer_endpoint=body.get("peer_endpoint") or "", local_public_key=local_pk,
        tunnel_cidr=tun_cidr, listen_port=listen_port, mtu=mtu,
        persistent_keepalive=keepalive, key_generation=key_gen,
        allow_default_route=_strict_bool(body, "allow_default_route", False),
    )
    cm_data = manifests[1]["data"]
    tun_net = ipaddress.IPv4Network(tun_cidr, strict=True)
    office_ip = f"{list(tun_net.hosts())[1]}/{tun_net.prefixlen}"
    office_snippet = "\n".join([
        "# Remote office WireGuard peer configuration (fill in your office PrivateKey)",
        "[Interface]", f"Address = {office_ip}", f"MTU = {mtu}", "PrivateKey = <YOUR_OFFICE_PRIVATE_KEY>",
        "", "[Peer]", f"PublicKey = {local_pk}", "PresharedKey = <VAULT_PRESHARED_KEY>",
        f"Endpoint = vpn-{vpn_name}.{org_id}.cloud.example:{listen_port}",
        f"AllowedIPs = {cm_data['project-cidr']}", f"PersistentKeepalive = {keepalive}",
    ]) + "\n"
    applied_live = False
    if body.get("apply"):
        ok = _apply_live_tenant_manifests(
            plane, self, org_id, project_id, principal, manifests,
            driver_error="Live WireGuard VPN apply requires --driver kubectl",
            audit_action="vpn.apply", resource_id=f"vpn-{vpn_name}",
            audit_meta={"name": vpn_name, "manifests": len(manifests), "key_generation": key_gen},
            audit_reason="WireGuard VPN gateway reconciled live",
            required_apis=("external-secrets.io/v1",),
        )
        if ok is None:
            return True
        applied_live = True
    return self._send(200, {
        "applied": applied_live, "applied_count": len(manifests) if applied_live else 0,
        "local_public_key": local_pk, "local_fingerprint": cm_data["local-key-fingerprint"],
        "peer_fingerprint": cm_data["peer-key-fingerprint"],
        "vault_secret_path": f"cloud/{org_id}/{project_id}/vpn/{vpn_name}/v{key_gen}",
        "manifests": manifests, "yaml": _dump_yaml(manifests), "office_peer_conf": office_snippet,
    })


def _proj_bucket_keys(plane, self, method, principal, org_id, project_id) -> bool:
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if method == "GET":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(200, {"items": cloud_buckets.list_bucket_access_keys(
            plane, org_id=org_id, project_id=project_id, actor=actor, role=role, allowed_actions=allowed_actions,
        )})
    if method == "POST":
        plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        return self._send(201, cloud_buckets.create_bucket_access_key(
            plane, org_id=org_id, project_id=project_id, bucket_name=body["bucket_name"],
            permissions=body.get("permissions", "read-write"), actor=actor, role=role, allowed_actions=allowed_actions,
        ))
    return False


def _proj_buckets_post(plane, self, sub, org_id, project_id, actor, role, allowed_actions) -> bool:
    if sub == "policy":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        policy = cloud_buckets.compile_bucket_policy(
            org_id=org_id, project_id=project_id, bucket_name=body["bucket_name"],
            public_read=_strict_bool(body, "public_read", False),
        )
        lifecycle = cloud_buckets.compile_lifecycle_rules(body["lifecycle_rules"]) if body.get("lifecycle_rules") else None
        return self._send(200, {"bucket_name": body["bucket_name"], "policy": policy, "lifecycle": lifecycle})
    if sub == "worm":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        return self._send(200, {
            "bucket_name": body["bucket_name"],
            "object_lock": ransomware_backup_policy.render_object_lock_config(
                retention_days=_strict_int(body, "retention_days", 35),
                legal_archive=_strict_bool(body, "legal_archive", False),
            ),
            "append_only_writer_policy": ransomware_backup_policy.render_append_only_writer_policy(
                body["bucket_name"], prefix=str(body.get("prefix") or ""),
            ),
        })
    if sub == "presign":
        plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        http_method = str(body.get("method", "GET")).upper()
        expires = _strict_int(body, "expires_seconds", 900)
        url = cloud_buckets.generate_presigned_url(
            endpoint=body.get("endpoint") or f"https://s3.{org_id}.cloud.example",
            bucket_name=body["bucket_name"], object_key=body["object_key"],
            access_key_id=body["access_key_id"], secret_access_key=body["secret_access_key"],
            region=body.get("region", "eu-west-1"), method=http_method, expires_seconds=expires,
        )
        return self._send(200, {
            "bucket_name": body["bucket_name"], "object_key": body["object_key"],
            "method": http_method, "expires_seconds": expires, "url": url,
        })
    return False


def _proj_buckets(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if len(parts) == 6 and parts[5] == "keys":
        return _proj_bucket_keys(plane, self, method, principal, org_id, project_id)
    if len(parts) == 8 and parts[5] == "keys" and parts[7] == "revoke" and method == "POST":
        plane._enforce(actor, role, "resource.delete", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(200, {"key": cloud_buckets.revoke_bucket_access_key(
            plane, org_id=org_id, project_id=project_id, key_id=parts[6], actor=actor, role=role, allowed_actions=allowed_actions,
        )})
    if len(parts) == 6 and method == "POST":
        return _proj_buckets_post(plane, self, parts[5], org_id, project_id, actor, role, allowed_actions)
    return False


def _proj_alerts(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    if not (len(parts) == 6 and parts[5] == "compile" and method == "POST"):
        return False
    ctx.plane._enforce(principal["actor"], principal["role"], "resource.list", org_id, project_id, allowed_actions=principal.get("allowed_actions"))
    body = self._read_json()
    rule_doc = tenant_observability.render_tenant_prometheus_rule(
        org=org_id, project=project_id, thresholds=body.get("thresholds") or None, custom_rules=body.get("custom_rules") or None,
    )
    return self._send(200, {"manifest": rule_doc, "yaml": cozystack_driver._dump_doc(rule_doc)})


def _proj_ai_deploy_model(ctx, self, principal, org_id, project_id):
    plane, docs_root = ctx.plane, ctx.docs_root
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
    body = self._read_json()
    if docs_root and (docs_root / "ai-models.json.gz").is_file():
        ai_path = docs_root / "ai-models.json.gz"
    elif docs_root and (docs_root / "ai-models.json").is_file():
        ai_path = docs_root / "ai-models.json"
    else:
        ai_path = ai_model_catalogue.DEFAULT_AI_MODELS_PATH
    docs = ai_model_catalogue.render_airgapped_model_deployment(
        body["model_id"], org_id=org_id, project_id=project_id,
        quantization=body.get("quantization", "q4_k_m"),
        commercial_project=_strict_bool(body, "commercial_project", True),
        available_vram_gib=body.get("available_vram_gib"),
        air_gapped=_strict_bool(body, "air_gapped", True),
        local_mirror_s3_uri=body.get("local_mirror_s3_uri"), path=ai_path,
    )
    applied_live = False
    if body.get("apply"):
        ok = _apply_live_tenant_manifests(
            plane, self, org_id, project_id, principal, docs,
            driver_error="Live AI model serving apply requires --driver kubectl",
            audit_action="ai.model.apply", resource_id=docs[0]["metadata"]["name"],
            audit_meta={"model_id": body["model_id"], "quantization": body.get("quantization", "q4_k_m"), "manifests": len(docs)},
            audit_reason="Air-gapped vLLM serving deployment reconciled live",
        )
        if ok is None:
            return True
        applied_live = True
    return self._send(200, {
        "applied": applied_live, "applied_count": len(docs) if applied_live else 0,
        "manifests": docs, "yaml": _dump_yaml(docs),
    })


def _proj_ai_training_compile(ctx, self, principal, org_id, project_id):
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    body = self._read_json()
    apply_live = _strict_bool(body, "apply", False)
    plane._enforce(actor, role, "resource.create" if apply_live else "resource.list", org_id, project_id, allowed_actions=allowed_actions)
    dataset_uri = str(body.get("dataset_uri") or "")
    if not dataset_uri.startswith("s3://"):
        raise ValueError("dataset_uri must reference a tenant S3 bucket (s3://...)")
    job = {
        "id": cp.new_id("trn"), "org_id": org_id, "project_id": project_id,
        "name": str(body.get("name") or "finetune-run"), "base_model": str(body["base_model"]),
        "image": str(body.get("image") or "ghcr.io/swirl-cloud/trainer:1.0.0@sha256:0000000000000000000000000000000000000000000000000000000000002000"),
        "dataset_uri": dataset_uri, "gpus": _strict_int(body, "gpus", 1),
        "max_hours": _strict_float(body, "max_hours", 4.0), "checkpoint_uri": body.get("checkpoint_uri") or None,
    }
    docs = ai_training_queue.render_kueue_manifests(job, cluster_gpu_quota=_strict_int(body, "cluster_gpu_quota", 8))
    yaml_text = _dump_yaml(docs)
    applied_live, applied_count, skipped_cluster = False, 0, []
    if apply_live:
        if not isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver):
            return self._send(409, {
                "error": "Live Kueue GPU training apply requires --driver kubectl (currently running in sandbox driver mode).",
                "applied": False, "job": job, "manifests": docs, "yaml": yaml_text,
            })
        tenant_docs = [d for d in docs if (d.get("metadata") or {}).get("namespace")]
        skipped_cluster = [f"{d.get('kind')}/{(d.get('metadata') or {}).get('name')}" for d in docs if not (d.get("metadata") or {}).get("namespace")]
        _apply_live_tenant_manifests(
            plane, self, org_id, project_id, principal, tenant_docs,
            driver_error="", audit_action="ai.training.apply", resource_id=job["name"],
            audit_meta={"job_id": job["id"], "base_model": job["base_model"], "gpus": job["gpus"], "manifests": len(tenant_docs), "skipped_cluster_scoped": skipped_cluster},
            audit_reason="Kueue GPU training job reconciled live",
            enforce_create=False, required_apis=("kueue.x-k8s.io/v1beta1",),
        )
        applied_live, applied_count = True, len(tenant_docs)
    return self._send(200, {
        "applied": applied_live, "applied_count": applied_count,
        "skipped_cluster_scoped": skipped_cluster, "job": job, "manifests": docs, "yaml": yaml_text,
    })


def _proj_ai_rag_simulate(ctx, self, principal, org_id, project_id):
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
    body = self._read_json()
    idx = rag_acl_index.RagAclIndex()
    idx.ingest_document(
        org_id=org_id, project_id=project_id, doc_id="hr-handbook",
        source_type="bucket", source_uri="s3://corp/hr/handbook.md",
        text="Executive salary bands and confidential HR compensation review procedures for directors.",
        allowed_groups={"hr-admins"},
    )
    idx.ingest_document(
        org_id=org_id, project_id=project_id, doc_id="eng-runbook",
        source_type="gitlab-wiki", source_uri="gitlab://platform/runbooks/postgres",
        text="PostgreSQL HA failover and Barman WAL PITR restore runbook for platform engineers.",
        allowed_groups={"engineering", "platform-admins"},
    )
    caller_groups = _strict_str_set(body, "caller_groups", ["engineering"])
    query_text = str(body.get("query") or "PostgreSQL PITR salary")
    res = idx.query(org_id=org_id, project_id=project_id, question=query_text, user_groups=caller_groups, top_k=5)
    return self._send(200, {
        "caller_groups": sorted(caller_groups), "query": query_text,
        "hits": res["hits"], "citations": res["citations"], "pgvector_ddl": rag_acl_index.PGVECTOR_SCHEMA_SQL,
    })


def _proj_ai(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    if method != "POST":
        return False
    if len(parts) == 6 and parts[5] == "deploy-model":
        return _proj_ai_deploy_model(ctx, self, principal, org_id, project_id)
    if len(parts) == 7 and parts[5] == "training" and parts[6] == "compile":
        return _proj_ai_training_compile(ctx, self, principal, org_id, project_id)
    if len(parts) == 7 and parts[5] == "rag" and parts[6] == "simulate":
        return _proj_ai_rag_simulate(ctx, self, principal, org_id, project_id)
    return False


def _proj_config(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if len(parts) == 5 and method == "GET":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        query = parse_qs(parsed.query)
        return self._send(200, console_governance.list_and_resolve_config(
            plane, org_id=org_id, project_id=project_id,
            env=query.get("env", ["int"])[0], app=query.get("app", [""])[0], actor=actor, role=role,
        ))
    if len(parts) == 5 and method == "POST":
        plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        if "dotenv_text" in body:
            imported = console_governance.import_dotenv_entries(
                plane, org_id=org_id, project_id=project_id, dotenv_text=body["dotenv_text"],
                scope=body.get("scope", "environment"), env=body.get("env", "int"),
                app=body.get("app", ""), actor=actor, role=role,
            )
            return self._send(201, {"imported": imported, "count": len(imported)})
        entry = console_governance.set_config_entry(
            plane, org_id=org_id, project_id=project_id, scope=body.get("scope", "project"),
            key=body["key"], value=body["value"], env=body.get("env", ""), app=body.get("app", ""),
            is_secret=_strict_bool(body, "is_secret", False), actor=actor, role=role,
        )
        return self._send(201, {"entry": entry})
    if len(parts) == 6 and method == "DELETE":
        plane._enforce(actor, role, "resource.delete", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(200, console_governance.delete_config_entry(
            plane, org_id=org_id, project_id=project_id, entry_id=parts[5], actor=actor, role=role,
        ))
    return False


def _proj_webhook_test(ctx, self, parts, principal, org_id, project_id) -> bool:
    plane, webhook_transport = ctx.plane, ctx.webhook_transport
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    body = self._read_json()
    if body.get("live"):
        plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
        hook = next((h for h in console_governance.list_webhooks(plane, org_id=org_id, project_id=project_id, actor=actor, role=role) if h["id"] == parts[5]), None)
        if not hook:
            raise cp.NotFoundError(f"Webhook {parts[5]!r} not found")
        delivery = live_webhook_worker.deliver_webhook_now(
            plane, webhook_id=hook["id"], org_id=org_id, project_id=project_id,
            event=str(body.get("event") or "deployment.succeeded"), url=hook["url"],
            signing_secret=str(body.get("signing_secret") or "swirl-live-test-signing-key"),
            payload={"org": org_id, "project": project_id, "app": str(body.get("app") or f"{project_id}-web"), "env": str(body.get("env") or "int"), "actor": actor, "message": "Live signed webhook delivery test from Swirl Cloud Console"},
            actor=actor, transport=webhook_transport, skip_ssrf_for_test=bool(webhook_transport is not None),
        )
        plane._record_audit(
            actor, role, "webhook.live_test", org_id, project_id, hook["id"], None,
            {"http_status": delivery["http_status"], "ok": delivery["ok"], "duration_ms": delivery["duration_ms"]},
            "allowed", "dispatched real signed webhook POST", None,
        )
        plane.conn.commit()
        return self._send(200, {"live": True, "delivery": delivery})
    plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
    return self._send(200, console_governance.build_webhook_test_ping(
        plane, org_id=org_id, project_id=project_id, webhook_id=parts[5],
        signing_secret=body.get("signing_secret") or "test-preview-signing-key", actor=actor, role=role,
    ))


def _proj_webhook_item_subroute(ctx, self, method, parts, principal, org_id, project_id) -> bool:
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if parts[6] == "deliveries" and method == "GET":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(200, {"items": live_webhook_worker.list_webhook_deliveries(plane, org_id=org_id, project_id=project_id, webhook_id=parts[5])})
    if parts[6] == "retries" and method == "GET":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(200, {"items": live_webhook_worker.list_retry_queue(plane, org_id=org_id, project_id=project_id, webhook_id=parts[5])})
    if parts[6] == "test" and method == "POST":
        return _proj_webhook_test(ctx, self, parts, principal, org_id, project_id)
    return False


def _proj_webhooks(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane, webhook_transport = ctx.plane, ctx.webhook_transport
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if len(parts) == 5 and method == "GET":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(200, {"items": console_governance.list_webhooks(plane, org_id=org_id, project_id=project_id, actor=actor, role=role)})
    if len(parts) == 5 and method == "POST":
        plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        return self._send(201, {"webhook": console_governance.create_webhook(
            plane, org_id=org_id, project_id=project_id, name=body["name"], url=body["url"], secret=body["secret"],
            events=body.get("events"), environments=body.get("environments"), actor=actor, role=role,
        )})
    if len(parts) == 6 and method == "DELETE":
        plane._enforce(actor, role, "resource.delete", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(200, console_governance.delete_webhook(plane, org_id=org_id, project_id=project_id, webhook_id=parts[5], actor=actor, role=role))
    if len(parts) == 6 and parts[5] == "process-retries" and method == "POST":
        plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
        return self._send(200, live_webhook_worker.process_due_retries(
            plane, transport=webhook_transport, force_all=_strict_bool(body, "force", True), org_id=org_id, project_id=project_id,
        ))
    if len(parts) == 7:
        return _proj_webhook_item_subroute(ctx, self, method, parts, principal, org_id, project_id)
    return False


def _proj_edge_rules(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    if not (len(parts) == 6 and parts[5] == "compile" and method == "POST"):
        return False
    ctx.plane._enforce(principal["actor"], principal["role"], "resource.list", org_id, project_id, allowed_actions=principal.get("allowed_actions"))
    body = self._read_json()
    compiled = app_edge_rules.compile_edge_rules(
        app_name=body.get("app_name") or f"{project_id}-web",
        namespace=body.get("namespace") or f"tenant-{org_id}-{project_id}",
        env=body.get("env", "prod"), ip_allowlist=body.get("ip_allowlist") or None,
        rate_limit=body.get("rate_limit") or None, max_body_bytes=body.get("max_body_bytes"),
        cors=body.get("cors") or None, staff_gate=body.get("staff_gate"),
        allow_public_preview=_strict_bool(body, "allow_public_preview", False),
        sticky_sessions=_strict_bool(body, "sticky_sessions", False),
        grpc_backend=_strict_bool(body, "grpc_backend", False),
    )
    return self._send(200, {**compiled, "yaml": _dump_yaml(compiled.get("manifests") or [])})


def _proj_jobs(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    if not (len(parts) == 6 and parts[5] == "compile" and method == "POST"):
        return False
    ctx.plane._enforce(principal["actor"], principal["role"], "resource.list", org_id, project_id, allowed_actions=principal.get("allowed_actions"))
    body = self._read_json()
    docs = app_jobs_compiler.compile_scheduled_job(
        app_name=body.get("app_name") or f"{project_id}-web",
        namespace=body.get("namespace") or f"tenant-{org_id}-{project_id}",
        job_name=body.get("job_name") or "nightly-cleanup",
        schedule=body.get("schedule") or "0 3 * * *",
        image=body.get("image") or "ghcr.io/swirl-cloud/worker:1.0.0@sha256:0000000000000000000000000000000000000000000000000000000000001000",
        command=body.get("command") or ["/bin/sh", "-c", "echo cleanup"],
        timezone_name=body.get("timezone") or "Europe/Paris",
        concurrency_policy=body.get("concurrency_policy") or "Forbid",
        secret_name=body.get("secret_name") or None,
    )
    return self._send(200, {"manifests": docs, "yaml": _dump_yaml(docs)})


def _proj_workspaces(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    if not (len(parts) == 6 and parts[5] == "compile" and method == "POST"):
        return False
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
    body = self._read_json()
    docs = cloud_dev_workspace.compile_dev_workspace(
        org=org_id, project=project_id,
        developer=body.get("developer") or actor.split("@")[0].replace(".", "-").lower(),
        repo_url=body.get("repo_url") or "https://git.example.eu/acme/app.git",
        size=body.get("size") or "medium",
        idle_timeout_minutes=_strict_int(body, "idle_timeout_minutes", 30),
        allowed_egress_cidrs=body.get("allowed_egress_cidrs") or None,
    )
    applied_live = False
    if body.get("apply"):
        ws_id = docs[1]["metadata"]["name"]
        ok = _apply_live_tenant_manifests(
            plane, self, org_id, project_id, principal, docs,
            driver_error="Live dev workspace apply requires --driver kubectl",
            audit_action="dev_workspace.apply", resource_id=ws_id,
            audit_meta={"workspace": ws_id, "manifests": len(docs), "size": body.get("size") or "medium"},
            audit_reason="Cloud dev workspace reconciled live",
            required_apis=("external-secrets.io/v1",),
        )
        if ok is None:
            return True
        applied_live = True
    return self._send(200, {
        "applied": applied_live, "applied_count": len(docs) if applied_live else 0,
        "manifests": docs, "yaml": _dump_yaml(docs),
    })


def _proj_clones(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    if not (len(parts) == 6 and parts[5] == "plan" and method == "POST"):
        return False
    ctx.plane._enforce(principal["actor"], principal["role"], "resource.list", org_id, project_id, allowed_actions=principal.get("allowed_actions"))
    body = self._read_json()
    services = body.get("services") or [
        {"name": "db-migrate", "stage": "jobs", "depends_on": []},
        {"name": "api", "stage": "backends", "depends_on": ["db-migrate"]},
        {"name": "web", "stage": "frontends", "depends_on": ["api"]},
    ]
    return self._send(200, env_clone.plan_environment_clone(
        project=project_id, source_env=body.get("source_env", "uat"),
        clone_name=body.get("clone_name", "mr-42"), base_domain=body.get("base_domain", "apps.example.eu"),
        services=services, volumes=body.get("volumes") or ["uploads"],
        databases=body.get("databases") or ["appdb"],
        source_custom_domains=body.get("source_custom_domains") or ["shop.example.eu"],
        anonymize_sql_path=body.get("anonymize_sql_path") or None, ttl_days=_strict_int(body, "ttl_days", 7),
    ))


def _proj_exec_verify_jit_grant(plane, org_id: str, project_id: str, raw_jit):
    if raw_jit is None:
        return None
    gid = str(raw_jit.get("grant_id") or "").strip() if isinstance(raw_jit, dict) else str(raw_jit).strip()
    if not gid:
        raise cp.AuthorizationError("Invalid production JIT grant: missing grant_id")
    row = plane.conn.execute(
        "SELECT after_json FROM audit_events "
        "WHERE action='exec.jit_grant' AND org_id=? AND project_id=? AND resource_id=? "
        "ORDER BY timestamp DESC LIMIT 1",
        (org_id, project_id, gid),
    ).fetchone()
    if row is None or not row["after_json"]:
        raise cp.AuthorizationError("Unrecognized or unverified production JIT grant; obtain an approved grant via /exec/jit-grant")
    return json.loads(row["after_json"])


def _proj_exec_jit_grant(plane, self, principal, org_id, project_id) -> bool:
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if role not in ("admin", "owner", "operator"):
        raise cp.AuthorizationError("Only admins/owners/operators may issue production JIT grants")
    if allowed_actions is not None and "order.approve" not in allowed_actions:
        raise cp.AuthorizationError("API key allowed_actions does not permit issuing production JIT grants")
    body = self._read_json()
    try:
        grant = app_exec_broker.issue_prod_jit_grant(
            grantee=body["grantee"], approver=actor, project=project_id,
            reason=body.get("reason", ""), ttl_minutes=_strict_int(body, "ttl_minutes", 60),
        )
    except app_exec_broker.ExecBrokerAuthError as exc:
        raise cp.AuthorizationError(str(exc)) from exc
    plane._record_audit(actor, role, "exec.jit_grant", org_id, project_id, grant["grant_id"], None, grant, "allowed", grant["reason"], None)
    plane.conn.commit()
    return self._send(201, {"grant": grant})


def _proj_exec(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    if not (len(parts) == 6 and method == "POST"):
        return False
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if parts[5] == "jit-grant":
        return _proj_exec_jit_grant(plane, self, principal, org_id, project_id)
    if parts[5] == "session":
        body = self._read_json()
        req_action = str(body.get("action") or "logs").strip().lower()
        plane._enforce(actor, role, "resource.list" if req_action == "logs" else "resource.update", org_id, project_id, allowed_actions=allowed_actions)
        verified_jit = _proj_exec_verify_jit_grant(plane, org_id, project_id, body.get("jit_grant"))
        try:
            sess = app_exec_broker.AppExecBroker().start_session(
                actor=actor, role=role, caller_projects=[project_id],
                action=body.get("action", "logs"), project=project_id,
                env=body.get("env", "int"), target=body.get("target", f"{project_id}-web"),
                target_kind="database" if body.get("is_database") else "pod",
                personal_ephemeral_login=_strict_bool(body, "personal_db_login", False),
                jit_grant=verified_jit,
            )
        except app_exec_broker.ExecBrokerAuthError as exc:
            raise cp.AuthorizationError(str(exc)) from exc
        plane._record_audit(actor, role, f"exec.{sess['action']}", org_id, project_id, sess["session_id"], None, sess, "allowed", f"{sess['env']}/{sess['target']}", None)
        cli_cmd = f"swirl {sess['action']} --org {org_id} --project {project_id} --env {sess['env']} --target {sess['target']} --session {sess['session_id']}"
        return self._send(200, {"session": sess, "cli": cli_cmd})
    return False


def _proj_runners(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if len(parts) == 6 and parts[5] == "parse-label" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        return self._send(200, cloud_runner_cache.parse_github_runs_on(body.get("label", ""), catalog_path=plane.catalog_path))
    if len(parts) == 7 and parts[6] == "debug-ssh" and method == "POST":
        plane._enforce(actor, role, "resource.update", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        return self._send(201, {"grant": cloud_runner_cache.grant_failed_job_ssh(
            plane, org_id=org_id, project_id=project_id, runner_id=parts[5],
            ttl_minutes=body.get("ttl_minutes", 30), actor=actor, role=role, allowed_actions=allowed_actions,
        )})
    return False


def _proj_volumes(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    if not (len(parts) == 6 and parts[5] == "shared-rwx" and method == "POST"):
        return False
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
    body = self._read_json()
    compiled = shared_volumes.render_shared_volume_claim(
        plane, org_id=org_id, project_id=project_id, name=str(body.get("name") or ""),
        size_gib=_strict_int(body, "size_gib", 20),
        storage_class=str(body.get("storage_class") or "longhorn-rwx"),
        backup_group=str(body.get("backup_group") or "default"),
    )
    compiled["yaml"] = cozystack_driver._dump_doc(compiled["pvc"])
    plane._record_audit(actor, role, "volume.shared_rwx.plan", org_id, project_id, compiled["pvc"]["metadata"]["name"], None, {"storage_class": compiled["storageClass"], "size_gib": compiled["sizeGiB"]}, "allowed", "compiled RWX PVC", None)
    return self._send(200, compiled)


def _build_marketplace_install_docs(org_id: str, project_id: str, ns: str, rel_name: str, app_id: str, app_meta: dict) -> list[dict]:
    return [
        {
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": rel_name, "namespace": ns, "labels": {"app.kubernetes.io/name": app_id, "swirl-cloud.io/marketplace": "signed", "swirl-cloud.io/org": org_id, "swirl-cloud.io/project": project_id}},
            "spec": {
                "replicas": 1, "selector": {"matchLabels": {"app.kubernetes.io/instance": rel_name}},
                "template": {
                    "metadata": {"labels": {"app.kubernetes.io/instance": rel_name}},
                    "spec": {
                        "hostUsers": False, "automountServiceAccountToken": False,
                        "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                        "containers": [{
                            "name": app_id,
                            "image": f"registry.swirl.local/marketplace/{app_id}@sha256:0000000000000000000000000000000000000000000000000000000000000000",
                            "resources": {"requests": {"cpu": "100m", "memory": f"{app_meta['memoryMiB']}Mi"}, "limits": {"memory": f"{app_meta['memoryMiB']}Mi"}},
                            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                        }],
                    },
                },
            },
        },
        {
            "apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret",
            "metadata": {"name": f"{rel_name}-oidc", "namespace": ns},
            "spec": {"secretStoreRef": {"name": "vault-backend", "kind": "ClusterSecretStore"}, "target": {"name": f"{rel_name}-oidc"}, "dataFrom": [{"extract": {"key": f"apps/{org_id}/{project_id}/{rel_name}/oidc"}}]},
        },
        *[
            {"apiVersion": "swirl.cloud/v1alpha1", "kind": "AddonClaim", "metadata": {"name": f"{rel_name}-{ad}", "namespace": ns},
             "spec": {"addon": ad, "backupPolicy": app_meta["backup"], "deletePolicy": "soft-delete-7d"}}
            for ad in app_meta["addons"]
        ],
    ]


def _proj_marketplace(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    if not (len(parts) == 6 and parts[5] == "install-plan" and method == "POST"):
        return False
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
    body = self._read_json()
    app_id = str(body.get("app_id") or "").strip().lower()
    app_meta = next((a for a in SOVEREIGN_MARKETPLACE_APPS if a["id"] == app_id), None)
    if not app_meta:
        raise cp.NotFoundError(f"Unknown marketplace application {app_id!r}")
    rel_name = str(body.get("release_name") or f"{app_id}-{project_id}").strip().lower()
    if not shared_volumes.SLUG_RE.match(rel_name):
        raise ValueError(f"Invalid release_name {rel_name!r}")
    ns = f"tenant-{org_id}-{project_id}"
    docs = _build_marketplace_install_docs(org_id, project_id, ns, rel_name, app_id, app_meta)
    plane._record_audit(actor, role, "marketplace.install_plan", org_id, project_id, rel_name, None, {"app_id": app_id, "addons": app_meta["addons"]}, "allowed", "compiled signed install plan", None)
    return self._send(200, {
        "app": app_meta, "release_name": rel_name, "namespace": ns,
        "resources": [f"{d['kind']}/{d['metadata']['name']}" for d in docs],
        "upgrade_policy": "Snapshot-first PVC/DB backup before rolling update; automatic health-check rollback on failed readiness probe.",
        "uninstall_policy": "Zero-leftover cleanup of Deployment, Service, Ingress, ExternalSecret, and soft-deleted AddonClaims (7-day Recycle Bin).",
        "manifests": docs, "yaml": _dump_yaml(docs),
    })


def _proj_deployments(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if len(parts) == 5:
        if method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, {"items": console_governance.list_deployments(plane, org_id=org_id, project_id=project_id, actor=actor, role=role)})
        if method == "POST":
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            return self._send(201, {"deployment": console_governance.record_deployment(
                plane, org_id=org_id, project_id=project_id, app_name=body.get("app_name", ""),
                env=body.get("env", "dev"), git_sha=body.get("git_sha", "HEAD"),
                image_digest=body.get("image_digest", ""), trivy_status=body.get("trivy_status", "passed"),
                actor=actor, role=role,
            )})
    if len(parts) == 6 and parts[5] == "plan-waves" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        plan = app_deployment_order.plan_deployment_waves(body.get("services") or [])
        return self._send(200, {"plan": plan, "simulation": app_deployment_order.simulate_staged_deploy(plan, failing_services=_strict_str_set(body, "failing_services", []))})
    if len(parts) == 7 and parts[6] == "rollback" and method == "POST":
        plane._enforce(actor, role, "resource.update", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(201, {"deployment": console_governance.rollback_deployment(plane, org_id=org_id, project_id=project_id, deployment_id=parts[5], actor=actor, role=role)})
    if len(parts) == 7 and parts[6] == "action" and method == "POST":
        plane._enforce(actor, role, "resource.update", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        return self._send(200, {"deployment": console_governance.deployment_lifecycle_action(plane, org_id=org_id, project_id=project_id, deployment_id=parts[5], action=str(body.get("action") or ""), actor=actor, role=role)})
    return False


def _proj_previews(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if len(parts) == 5:
        if method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, {"items": console_governance.list_ephemeral_previews(plane, org_id=org_id, project_id=project_id, actor=actor, role=role)})
        if method == "POST":
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            return self._send(201, {"preview": console_governance.create_ephemeral_preview(
                plane, org_id=org_id, project_id=project_id, app_name=body.get("app_name", ""),
                mr_number=_strict_int(body, "mr_number", 0), branch=body.get("branch", ""),
                ttl_hours=_strict_int(body, "ttl_hours", 48), actor=actor, role=role,
            )})
    if len(parts) == 6 and method == "DELETE":
        plane._enforce(actor, role, "resource.delete", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(200, console_governance.delete_ephemeral_preview(plane, org_id=org_id, project_id=project_id, preview_id=parts[5], actor=actor, role=role))
    return False


def _proj_gateways(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    if not (len(parts) == 7 and parts[6] == "consumers" and method == "POST"):
        return False
    plane = ctx.plane
    plane._enforce(principal["actor"], principal["role"], "api_key.create", org_id, project_id, allowed_actions=principal.get("allowed_actions"))
    body = self._read_json()
    return self._send(201, api_gateway_service.create_consumer_key(
        plane, org_id=org_id, project_id=project_id, api_name=parts[5],
        consumer_name=body["consumer_name"], rate_limit_rpm=_strict_int(body, "rate_limit_rpm", 60),
        monthly_quota=_strict_int(body, "monthly_quota", 100000), allowed_paths=body.get("allowed_paths"),
    ))


_SECTION_HANDLERS = {
    "keys": _proj_keys_quotas,
    "quotas": _proj_keys_quotas,
    "resources": _proj_resources,
    "postgres": _proj_resources,
    "reconcile": _proj_resources,
    "operations": _proj_resources,
    "drift": _proj_resources,
    "manifests": _proj_resources,
    "packages": _proj_packages_rag,
    "rag": _proj_packages_rag,
    "snapshots": _proj_governance,
    "peerings": _proj_governance,
    "approvals": _proj_governance,
    "freeze": _proj_governance,
    "events": _proj_governance,
    "metering": _proj_billing_stream,
    "focus": _proj_billing_stream,
    "stream": _proj_billing_stream,
    "invoice": _proj_billing_stream,
    "drains": _proj_drains,
    "firewalls": _proj_firewalls,
    "vpn": _proj_vpn,
    "buckets": _proj_buckets,
    "alerts": _proj_alerts,
    "ai": _proj_ai,
    "config": _proj_config,
    "webhooks": _proj_webhooks,
    "edge-rules": _proj_edge_rules,
    "jobs": _proj_jobs,
    "workspaces": _proj_workspaces,
    "clones": _proj_clones,
    "exec": _proj_exec,
    "runners": _proj_runners,
    "volumes": _proj_volumes,
    "marketplace": _proj_marketplace,
    "deployments": _proj_deployments,
    "previews": _proj_previews,
    "gateways": _proj_gateways,
}


def dispatch_projects(ctx, self, method, parsed, parts, principal) -> bool:
    org_id, project_id, section = parts[2], parts[3], parts[4]
    if principal.get("org_id") and (principal["org_id"] != org_id or principal["project_id"] != project_id):
        raise cp.AuthorizationError("API key is scoped to another organization/project")
    handler_fn = _SECTION_HANDLERS.get(section)
    if handler_fn is None:
        return False
    return bool(handler_fn(ctx, self, method, parsed, parts, principal, org_id, project_id, section))
