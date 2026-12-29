#!/usr/bin/env python3
"""Project-scoped IaaS/PaaS resource lifecycle and service endpoints (/v1/projects/*)."""

from __future__ import annotations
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
        if method == "GET":
            plane._enforce(actor, role, "quota.read", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, plane.get_quota(org_id, project_id))
        if method == "PUT":
            body = self._read_json()
            return self._send(200, plane.set_quota(
                org_id, project_id, body, actor=actor, role=role, allowed_actions=allowed_actions,
            ))
    return False


def _proj_resources(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    prom_base = ctx.prom_base
    _query_prom_instant = ctx.query_prom_instant
    actor = principal["actor"]
    role = principal["role"]
    allowed_actions = principal.get("allowed_actions")
    tag_scope = principal.get("tag_scope")
    if section == "resources" and len(parts) == 5:
        if method == "GET":
            query = parse_qs(parsed.query)
            kind = query.get("kind", [None])[0]
            include_deleted = query.get("include_deleted", ["false"])[0].lower() == "true"
            limit = max(1, min(500, int(query["limit"][0]))) if "limit" in query else 50
            offset = max(0, int(query["offset"][0])) if "offset" in query else 0
            items = plane.list_resources(
                org_id, project_id, kind=kind, include_deleted=include_deleted,
                limit=limit, offset=offset, actor=actor, role=role,
                allowed_actions=allowed_actions,
            )
            total = plane.count_resources(org_id, project_id, kind=kind, include_deleted=include_deleted)
            return self._send(200, {"items": items, "total": total, "limit": limit, "offset": offset})
        if method == "POST":
            body = self._read_json()
            idem = self.headers.get("Idempotency-Key") or body.get("idempotency_key")
            resource, job = plane.create_resource(
                org_id=org_id,
                project_id=project_id,
                kind=body["kind"],
                name=body["name"],
                size=body.get("size", "standard"),
                region=body.get("region", "eu-west-1"),
                spec=body.get("spec"),
                tags=body.get("tags"),
                idempotency_key=idem,
                actor=actor,
                role=role,
                tag_scope=tag_scope,
                allowed_actions=allowed_actions,
            )
            if body.get("reconcile"):
                plane.reconcile_all()
                resource = plane.get_resource(resource["id"], actor=actor, role=role)
            return self._send(202, {"resource": resource, "operation": job})
    if section == "reconcile" and len(parts) == 5 and method == "POST":
        plane._enforce(actor, role, "resource.update", org_id, project_id, allowed_actions=allowed_actions)
        ran = plane.reconcile_all()
        return self._send(200, {"reconciled": ran})
    if section == "resources" and len(parts) == 7 and parts[6] == "manifests" and method == "GET":
        res_id = parts[5]
        res = plane.get_resource(res_id, actor=actor, role=role, allowed_actions=allowed_actions)
        if res["org_id"] != org_id or res["project_id"] != project_id:
            raise cp.NotFoundError("Resource not in project")
        docs = plane.render_resource_manifests(res_id)
        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
        return self._send(200, {"resource_id": res_id, "manifests": docs, "yaml": yaml_text})
    if section == "resources" and len(parts) == 7 and parts[6] == "console-session" and method == "POST":
        res_id = parts[5]
        res = plane.get_resource(res_id, actor=actor, role=role)
        if res["org_id"] != org_id or res["project_id"] != project_id:
            raise cp.NotFoundError("Resource not in project")
        body = self._read_json()
        sess = cloud_console_session.open_console_session(
            plane, res_id,
            protocol=body.get("protocol", "serial"),
            ttl_seconds=_strict_int(body, "ttl_seconds", 600),
            actor=actor, role=role,
            tag_scope=tag_scope, allowed_actions=allowed_actions,
        )
        return self._send(201, sess)
    if section == "resources" and len(parts) == 7 and parts[6] == "imds" and method == "GET":
        res_id = parts[5]
        res = plane.get_resource(res_id, actor=actor, role=role, allowed_actions=allowed_actions)
        if res["org_id"] != org_id or res["project_id"] != project_id or res["kind"] != "vm":
            raise cp.NotFoundError("Virtual machine not in project")
        doc = cloud_imds.build_vm_imds_document(res)
        subpath = (parse_qs(parsed.query).get("path") or [""])[0]
        if subpath:
            try:
                _, text_val = cloud_imds.lookup_imds_path(doc, subpath)
                return self._send(200, {"path": subpath, "value": text_val.strip()})
            except KeyError as exc:
                return self._send(404, {"error": str(exc)})
        return self._send(200, doc)
    if section == "resources" and len(parts) == 7 and parts[6] == "kubeconfig" and method == "GET":
        res_id = parts[5]
        res = plane.get_resource(res_id, actor=actor, role=role, allowed_actions=allowed_actions)
        if res["org_id"] != org_id or res["project_id"] != project_id or res["kind"] != "kubernetes":
            raise cp.NotFoundError("Managed Kubernetes cluster not found in project")
        issuer = str(
            res["spec"].get("oidcIssuerUrl")
            or (f"{os.environ.get('KEYCLOAK_URL', 'https://keycloak.local/auth').rstrip('/')}/realms/{os.environ.get('KEYCLOAK_REALM', org_id)}")
        )
        rendered_kc = cloud_k8s_clusters.render_oidc_kubeconfig(res, issuer_url=issuer)
        return self._send(200, {
            "cluster": res["name"],
            "auth_mode": "keycloak-oidc-short-lived",
            "static_admin_certs": False,
            "kubeconfig_yaml": rendered_kc["yaml"],
            **rendered_kc,
        })
    if section == "resources" and len(parts) == 7 and parts[6] == "addons" and method == "GET":
        res_id = parts[5]
        res = plane.get_resource(res_id, actor=actor, role=role, allowed_actions=allowed_actions)
        if res["org_id"] != org_id or res["project_id"] != project_id or res["kind"] != "kubernetes":
            raise cp.NotFoundError("Managed Kubernetes cluster not found in project")
        return self._send(200, cloud_k8s_clusters.render_tenant_addons(res))
    if section == "resources" and len(parts) == 7 and parts[6] == "tofu" and method == "GET":
        res_id = parts[5]
        res = plane.get_resource(res_id, actor=actor, role=role, allowed_actions=allowed_actions)
        if res["org_id"] != org_id or res["project_id"] != project_id:
            raise cp.NotFoundError("Resource not in project")
        hcl = cloud_tofu.render_opentofu(org_id, project_id, [res])
        cli = (
            f"python3 scripts/swirl-cli.py --org {shlex.quote(str(org_id))} --project {shlex.quote(str(project_id))} "
            f"create --kind {shlex.quote(str(res['kind']))} --name {shlex.quote(str(res['name']))} "
            f"--size {shlex.quote(str(res['size']))} --region {shlex.quote(str(res['region']))}"
        )
        return self._send(200, {"resource_id": res_id, "hcl": hcl, "cli": cli})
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
        return self._send(200, plane.reconcile_drift(
            actor=actor, role=role, allowed_actions=allowed_actions,
        ))
    if section == "resources" and len(parts) == 6:
        res_id = parts[5]
        if method == "GET":
            res = plane.get_resource(res_id, actor=actor, role=role, allowed_actions=allowed_actions)
            if res["org_id"] != org_id or res["project_id"] != project_id:
                raise cp.NotFoundError("Resource not in project")
            return self._send(200, {"resource": res})
        if method == "DELETE":
            res = plane.get_resource(res_id, actor=actor, role=role)
            if res["org_id"] != org_id or res["project_id"] != project_id:
                raise cp.NotFoundError("Resource not in project")
            after, job = plane.delete_resource(
                res_id, actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(202, {"resource": after, "operation": job})
    if section == "resources" and len(parts) == 7 and parts[6] == "node-pools":
        res_id = parts[5]
        res = plane.get_resource(res_id, actor=actor, role=role, allowed_actions=allowed_actions)
        if res["org_id"] != org_id or res["project_id"] != project_id or res["kind"] != "kubernetes":
            raise cp.NotFoundError("Kubernetes cluster not in project")
        if method == "GET":
            return self._send(200, {"items": cloud_k8s_clusters.list_node_pools(plane, res_id)})
        if method == "POST":
            body = self._read_json()
            after, job = cloud_k8s_clusters.upsert_node_pool(
                plane, res_id,
                name=body["name"],
                vm_size=body.get("vm_size", "vm-standard-2"),
                replicas=_strict_int(body, "replicas", 2),
                gpus=_strict_int(body, "gpus", 0),
                labels=body.get("labels"),
                taints=body.get("taints"),
                actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(202, {"resource": after, "operation": job})
    if section == "resources" and len(parts) == 8 and parts[6] == "node-pools" and method == "DELETE":
        res_id, pool_name = parts[5], parts[7]
        res = plane.get_resource(res_id, actor=actor, role=role, allowed_actions=allowed_actions)
        if res["org_id"] != org_id or res["project_id"] != project_id or res["kind"] != "kubernetes":
            raise cp.NotFoundError("Kubernetes cluster not in project")
        after, job = cloud_k8s_clusters.delete_node_pool(
            plane, res_id, pool_name,
            actor=actor, role=role,
            tag_scope=tag_scope, allowed_actions=allowed_actions,
        )
        return self._send(202, {"resource": after, "operation": job})
    if section in ("resources", "postgres") and len(parts) == 7 and parts[6] == "metrics" and method == "GET":
        res_id = parts[5]
        res = plane.get_resource(res_id, actor=actor, role=role, allowed_actions=allowed_actions)
        if res["org_id"] != org_id or res["project_id"] != project_id:
            raise cp.NotFoundError("Resource not in project")
        ns = cozystack_driver.tenant_namespace(org_id, project_id)
        kname = cozystack_driver._k8s_name(res_id)
        metrics_data = {
            "resourceId": res_id,
            "kind": res["kind"],
            "namespace": ns,
            "clusterName": kname,
            "endpoints": res.get("endpoints") or {
                "rwHost": f"{kname}-rw.{ns}.svc",
                "roHost": f"{kname}-ro.{ns}.svc",
                "poolerHost": f"{kname}-pooler.{ns}.svc",
                "roPoolerHost": f"{kname}-pooler-ro.{ns}.svc",
                "port": 5432,
            },
            "prometheusAvailable": bool(prom_base),
            "metrics": {},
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
                    rows = _query_prom_instant(expr) or []
                    if rows:
                        val = prom_val(rows[0])
                        if math.isfinite(val):
                            metrics_data["metrics"][mkey] = round(val, 4)
                except Exception:  # noqa: BLE001
                    pass
        return self._send(200, metrics_data)
    if section in ("resources", "postgres") and len(parts) == 7 and method == "POST":
        res_id, action = parts[5], parts[6]
        res = plane.get_resource(res_id, actor=actor, role=role)
        if res["org_id"] != org_id or res["project_id"] != project_id:
            raise cp.NotFoundError("Resource not in project")
        if action == "k8s-upgrade":
            body = self._read_json()
            after, job = cloud_k8s_clusters.upgrade_k8s_cluster(
                plane, res_id, body["target_version"],
                actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(202, {"resource": after, "operation": job})
        if action == "replicas":
            body = self._read_json()
            after, job = plane.scale_postgres_replicas(
                res_id,
                count=body.get("count"),
                standalone=bool(body.get("standalone", False)),
                name=body.get("name"),
                size=body.get("size"),
                actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(202, {"resource": after, "operation": job})
        if action == "upgrade":
            body = self._read_json()
            after, job = plane.upgrade_postgres_major(
                res_id,
                target_version=body["target_version"],
                image_name=body.get("image_name"),
                dry_run=bool(body.get("dry_run", False)),
                actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(200 if body.get("dry_run") else 202, {"resource": after, "operation": job})
        if action == "fork":
            body = self._read_json()
            after, job = plane.fork_postgres(
                res_id,
                new_name=body["name"],
                size=body.get("size"),
                snapshot_name=body.get("snapshot_name"),
                target_time=body.get("target_time"),
                actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(202, {"resource": after, "operation": job})
        if action == "stop":
            after, job = plane.set_resource_state(
                res_id, "stopped", actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(202, {"resource": after, "operation": job})
        if action == "start":
            after, job = plane.set_resource_state(
                res_id, "running", actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(202, {"resource": after, "operation": job})
        if action == "resize":
            body = self._read_json()
            after, job = plane.resize_resource(
                res_id, body["size"], actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(202, {"resource": after, "operation": job})
        if action == "restore":
            after, job = plane.restore_deleted_resource(
                res_id, actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(202, {"resource": after, "operation": job})
        if action == "rebuild":
            body = self._read_json()
            sibling = Path(plane.catalog_path).with_name("vm-images.json")
            img_path = sibling if sibling.is_file() else cloud_images.DEFAULT_VM_IMAGES_PATH
            after, job = plane.rebuild_vm(
                res_id, body["image"],
                ssh_public_key=body.get("ssh_public_key"),
                actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
                catalog_path=img_path,
            )
            return self._send(202, {"resource": after, "operation": job})
        if action == "reboot":
            body = self._read_json()
            after, job = plane.reboot_vm(
                res_id, force=bool(body.get("force", False)),
                actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(202, {"resource": after, "operation": job})
        if action == "attach-volume":
            body = self._read_json()
            after, job = plane.attach_vm_volume(
                res_id, body["volume_id"],
                actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(202, {"resource": after, "operation": job})
        if action == "detach-volume":
            body = self._read_json()
            after, job = plane.detach_vm_volume(
                res_id, body["volume_id"],
                actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(202, {"resource": after, "operation": job})
        if action == "pitr":
            body = self._read_json()
            after, job = plane.restore_postgres_pitr(
                res_id,
                new_name=body["name"],
                target_time=body["target_time"],
                actor=actor, role=role,
                tag_scope=tag_scope, allowed_actions=allowed_actions,
            )
            return self._send(202, {"resource": after, "operation": job})
    if section == "manifests" and len(parts) == 6 and method == "GET":
        res = plane.get_resource(parts[5], actor=actor, role=role, allowed_actions=allowed_actions)
        if res["org_id"] != org_id or res["project_id"] != project_id:
            raise cp.NotFoundError("Resource not in project")
        return self._send(200, {"manifests": plane.render_resource_manifests(parts[5])})
    return False


def _proj_packages_rag(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    _load_bundle_json = ctx.load_bundle_json
    actor = principal["actor"]
    role = principal["role"]
    allowed_actions = principal.get("allowed_actions")
    if section == "packages" and len(parts) == 5:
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
    if section == "packages" and len(parts) == 6 and method == "DELETE":
        plane._enforce(actor, role, "resource.delete", org_id, project_id, allowed_actions=allowed_actions)
        try:
            out = cloud_catalog_packages.uninstall_package(
                plane.conn, org_id=org_id, project_id=project_id, release_name=parts[5],
            )
            return self._send(200, out)
        except cloud_catalog_packages.CatalogPackageError as exc:
            return self._send(404, {"error": str(exc)})
    if section == "rag" and len(parts) == 6:
        rag_op = parts[5]
        if rag_op == "documents" and method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, {"items": cloud_rag.list_documents(plane.conn, org_id=org_id, project_id=project_id)})
        if rag_op == "ingest" and method == "POST":
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            cat_doc = _load_bundle_json("ai-models.json", "config/ai-models.yaml") or {}
            gw = cloud_ai_gateway.SovereignAiGateway(catalogue=cat_doc.get("models") or [])
            doc = cloud_rag.ingest_document(
                plane.conn,
                org_id=org_id,
                project_id=project_id,
                title=str(body.get("title") or ""),
                content=str(body.get("content") or ""),
                source_uri=str(body.get("source_uri") or ""),
                embedding_model=str(body.get("embedding_model") or "local-trigram-v1"),
                actor=actor,
                gateway=gw,
            )
            return self._send(201, {"document": doc})
        if rag_op == "query" and method == "POST":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            cat_doc = _load_bundle_json("ai-models.json", "config/ai-models.yaml") or {}
            gw = cloud_ai_gateway.SovereignAiGateway(catalogue=cat_doc.get("models") or [])
            res = cloud_rag.query_rag(
                plane.conn,
                org_id=org_id,
                project_id=project_id,
                question=str(body.get("question") or ""),
                actor=actor,
                top_k=_strict_int(body, "top_k", 3),
                model=str(body.get("model") or ""),
                gateway=gw,
            )
            return self._send(200, res)
    if section == "rag" and len(parts) == 7 and parts[5] == "documents" and method == "DELETE":
        plane._enforce(actor, role, "resource.delete", org_id, project_id, allowed_actions=allowed_actions)
        deleted = cloud_rag.delete_document(plane.conn, org_id=org_id, project_id=project_id, document_id=parts[6])
        if not deleted:
            return self._send(404, {"error": "RAG document not found"})
        return self._send(200, {"deleted": parts[6]})
    return False


def _proj_governance(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor = principal["actor"]
    role = principal["role"]
    allowed_actions = principal.get("allowed_actions")
    if section == "snapshots" and len(parts) == 5:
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
                retention_days=_strict_int(body, "retention_days", 14),
                actor=actor, role=role,
            )
            return self._send(201, snap)
    if section == "snapshots" and len(parts) == 7 and parts[6] == "restore" and method == "POST":
        plane._enforce(actor, role, "snapshot.restore", org_id, project_id, allowed_actions=allowed_actions)
        snap_id = parts[5]
        snap_row = plane.conn.execute("SELECT org_id, project_id FROM snapshots WHERE id=?", (snap_id,)).fetchone()
        if snap_row is None or snap_row["org_id"] != org_id or snap_row["project_id"] != project_id:
            raise cp.NotFoundError("Snapshot not in project")
        body = self._read_json()
        res, job = plane.restore_snapshot(snap_id, new_name=body["name"], actor=actor, role=role)
        return self._send(202, {"resource": res, "operation": job})
    if section == "peerings" and len(parts) == 5:
        if method == "GET":
            return self._send(200, {
                "items": plane.list_peerings(org_id, project_id, actor=actor, role=role, allowed_actions=allowed_actions),
            })
        if method == "POST":
            plane._enforce(actor, role, "peering.request", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            src = plane.get_resource(body["source_network_id"], actor=actor, role=role)
            if src["org_id"] != org_id or src["project_id"] != project_id:
                raise cp.NotFoundError("Source network not in project")
            peer = plane.request_peering(
                body["source_network_id"], body["target_network_id"],
                endpoint_resource_id=body.get("endpoint_resource_id"),
                endpoint_port=body.get("endpoint_port"),
                actor=actor, role=role,
            )
            return self._send(201, {"peering": peer})
    if section == "peerings" and len(parts) == 7 and parts[6] == "approve" and method == "POST":
        plane._enforce(actor, role, "peering.approve", org_id, project_id, allowed_actions=allowed_actions)
        approved = plane.approve_peering(
            parts[5], actor=actor, role=role,
            approver_org_id=org_id, approver_project_id=project_id,
        )
        return self._send(200, approved)
    if section == "approvals" and len(parts) == 5:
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
    if section == "approvals" and len(parts) == 7 and parts[6] == "approve" and method == "POST":
        plane._enforce(actor, role, "order.approve", org_id, project_id, allowed_actions=allowed_actions)
        approved = plane.approve_order(
            parts[5], org_id=org_id, project_id=project_id, actor=actor, role=role
        )
        return self._send(202, approved)
    if section == "approvals" and len(parts) == 7 and parts[6] == "reject" and method == "POST":
        plane._enforce(actor, role, "order.approve", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        rejected = plane.reject_order(
            parts[5], reason=body.get("reason", "rejected"),
            org_id=org_id, project_id=project_id, actor=actor, role=role,
        )
        return self._send(200, {"approval": rejected})
    if section == "freeze" and len(parts) == 5:
        query = parse_qs(parsed.query)
        env_name = query.get("env", ["prod"])[0]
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


def _proj_billing_stream(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    cloud_bill_quote = ctx.cloud_bill_quote
    actor = principal["actor"]
    role = principal["role"]
    allowed_actions = principal.get("allowed_actions")
    if section == "metering" and len(parts) == 5 and method == "GET":
        return self._send(200, plane.metering_report(org_id, project_id, actor=actor, role=role, allowed_actions=allowed_actions))
    if section == "focus" and len(parts) == 5 and method == "GET":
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
    if section == "stream" and len(parts) == 5 and method == "GET":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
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
    if section == "invoice" and len(parts) == 5 and method == "GET":
        plane._enforce(actor, role, "metering.read", org_id, project_id, allowed_actions=allowed_actions)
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
    return False


def _proj_net_storage(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor = principal["actor"]
    role = principal["role"]
    allowed_actions = principal.get("allowed_actions")
    if section == "drains" and len(parts) == 5:
        if method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, {"items": project_drains.list_project_drains(plane, org_id, project_id)})
        if method == "POST":
            body = self._read_json()
            created = project_drains.create_project_drain(
                plane,
                org_id=org_id,
                project_id=project_id,
                name=body["name"],
                drain_type=body["drain_type"],
                endpoint_url=body["endpoint_url"],
                allowed_egress_hosts=body.get("allowed_egress_hosts") or [],
                signals=body.get("signals") or ["logs"],
                actor=actor,
                role=role,
                allowed_actions=allowed_actions,
            )
            docs = project_drains.render_project_drain_manifests(created)
            yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
            applied_live = False
            if body.get("apply"):
                if not isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver):
                    return self._send(400, {"error": "Live telemetry drain apply requires --driver kubectl"})
                quota_info = plane.get_quota(org_id, project_id)
                plane.driver.apply_tenant_manifests(
                    org_id, project_id, docs,
                    required_apis=("external-secrets.io/v1",),
                    quota=quota_info.get("limits"),
                )
                plane._record_audit(
                    actor, role, "drain.apply", org_id, project_id, created["id"],
                    None, {"drain": created["name"], "manifests": len(docs)},
                    "allowed", "Project telemetry drain reconciled live", None,
                )
                plane.conn.commit()
                applied_live = True
            return self._send(201, {
                "drain": created,
                "applied": applied_live,
                "applied_count": len(docs) if applied_live else 0,
                "manifests": docs,
                "yaml": yaml_text,
            })
    if section == "drains" and len(parts) == 7 and parts[6] == "manifests" and method == "GET":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        drains = project_drains.list_project_drains(plane, org_id, project_id)
        match = next((d for d in drains if d["id"] == parts[5]), None)
        if not match:
            raise cp.NotFoundError("Telemetry drain not found in project")
        docs = project_drains.render_project_drain_manifests(match)
        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
        return self._send(200, {"drain": match, "manifests": docs, "yaml": yaml_text})
    if section == "firewalls" and len(parts) == 6 and parts[5] == "compile" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        netpol = cloud_firewall.compile_security_group(
            org=org_id,
            project=project_id,
            name=body.get("name") or "default-fw",
            target_type=body.get("target_type", "network"),
            target_value=body.get("target_value") or "default-vpc",
            ingress_rules=body.get("ingress_rules") or [],
            egress_rules=body.get("egress_rules") or [],
            allow_world_admin=_strict_bool(body, "allow_world_admin", False),
            justification=str(body.get("justification") or ""),
            allow_smtp_port_25=_strict_bool(body, "allow_smtp_port_25", False),
        )
        applied_live = False
        if body.get("apply"):
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            if not isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver):
                return self._send(400, {"error": "Live firewall apply requires --driver kubectl"})
            quota_info = plane.get_quota(org_id, project_id)
            plane.driver.apply_tenant_manifests(
                org_id, project_id, [netpol],
                quota=quota_info.get("limits"),
            )
            fw_name = netpol["metadata"]["name"]
            plane._record_audit(
                actor, role, "firewall.apply", org_id, project_id, fw_name,
                None, {"firewall": fw_name, "target_type": body.get("target_type", "network")},
                "allowed", "Cloud firewall NetworkPolicy reconciled live", None,
            )
            plane.conn.commit()
            applied_live = True
        return self._send(200, {
            "applied": applied_live,
            "applied_count": 1 if applied_live else 0,
            "manifest": netpol,
            "yaml": cozystack_driver._dump_doc(netpol),
        })
    if section == "vpn" and len(parts) == 6 and parts[5] == "compile" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        import base64 as _b64  # noqa: PLC0415
        import hashlib as _hl  # noqa: PLC0415
        import ipaddress as _ip  # noqa: PLC0415
        vpn_name = body.get("name") or "office-vpn"
        local_pk = (body.get("local_public_key") or "").strip()
        if not local_pk:
            seed = _hl.sha256(f"{org_id}/{project_id}/{vpn_name}/v1".encode("utf-8")).digest()
            local_pk = _b64.b64encode(seed).decode("ascii")
        remotes = body.get("remote_cidrs") or []
        if isinstance(remotes, str):
            remotes = [r.strip() for r in remotes.split(",") if r.strip()]
        tun_cidr = body.get("tunnel_cidr") or "169.254.250.0/30"
        listen_port = _strict_int(body, "listen_port", 51820)
        mtu = _strict_int(body, "mtu", 1420)
        keepalive = _strict_int(body, "persistent_keepalive", 25)
        key_gen = _strict_int(body, "key_generation", 1)
        manifests = cloud_vpn.render_site_to_site_vpn(
            org=org_id,
            project=project_id,
            name=vpn_name,
            project_cidr=body.get("project_cidr") or "10.42.0.0/24",
            remote_cidrs=remotes,
            peer_public_key=body.get("peer_public_key") or "",
            peer_endpoint=body.get("peer_endpoint") or "",
            local_public_key=local_pk,
            tunnel_cidr=tun_cidr,
            listen_port=listen_port,
            mtu=mtu,
            persistent_keepalive=keepalive,
            key_generation=key_gen,
            allow_default_route=_strict_bool(body, "allow_default_route", False),
        )
        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in manifests)
        cm_data = manifests[1]["data"]
        tun_net = _ip.IPv4Network(tun_cidr, strict=True)
        tun_hosts = list(tun_net.hosts())
        office_ip = f"{tun_hosts[1]}/{tun_net.prefixlen}"
        office_snippet = "\n".join([
            "# Remote office WireGuard peer configuration (fill in your office PrivateKey)",
            "[Interface]",
            f"Address = {office_ip}",
            f"MTU = {mtu}",
            "PrivateKey = <YOUR_OFFICE_PRIVATE_KEY>",
            "",
            "[Peer]",
            f"PublicKey = {local_pk}",
            "PresharedKey = <VAULT_PRESHARED_KEY>",
            f"Endpoint = vpn-{vpn_name}.{org_id}.cloud.example:{listen_port}",
            f"AllowedIPs = {cm_data['project-cidr']}",
            f"PersistentKeepalive = {keepalive}",
        ]) + "\n"
        applied_live = False
        if body.get("apply"):
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            if not isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver):
                return self._send(400, {"error": "Live WireGuard VPN apply requires --driver kubectl"})
            quota_info = plane.get_quota(org_id, project_id)
            plane.driver.apply_tenant_manifests(
                org_id, project_id, manifests,
                required_apis=("external-secrets.io/v1",),
                quota=quota_info.get("limits"),
            )
            plane._record_audit(
                actor, role, "vpn.apply", org_id, project_id, f"vpn-{vpn_name}",
                None, {"name": vpn_name, "manifests": len(manifests), "key_generation": key_gen},
                "allowed", "WireGuard VPN gateway reconciled live", None,
            )
            plane.conn.commit()
            applied_live = True
        return self._send(200, {
            "applied": applied_live,
            "applied_count": len(manifests) if applied_live else 0,
            "local_public_key": local_pk,
            "local_fingerprint": cm_data["local-key-fingerprint"],
            "peer_fingerprint": cm_data["peer-key-fingerprint"],
            "vault_secret_path": f"cloud/{org_id}/{project_id}/vpn/{vpn_name}/v{key_gen}",
            "manifests": manifests,
            "yaml": yaml_text,
            "office_peer_conf": office_snippet,
        })
    if section == "buckets" and len(parts) == 6 and parts[5] == "keys":
        if method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, {
                "items": cloud_buckets.list_bucket_access_keys(
                    plane,
                    org_id=org_id,
                    project_id=project_id,
                    actor=actor,
                    role=role,
                    allowed_actions=allowed_actions,
                )
            })
        if method == "POST":
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            issued = cloud_buckets.create_bucket_access_key(
                plane,
                org_id=org_id,
                project_id=project_id,
                bucket_name=body["bucket_name"],
                permissions=body.get("permissions", "read-write"),
                actor=actor,
                role=role,
                allowed_actions=allowed_actions,
            )
            return self._send(201, issued)
    if section == "buckets" and len(parts) == 8 and parts[5] == "keys" and parts[7] == "revoke" and method == "POST":
        plane._enforce(actor, role, "resource.delete", org_id, project_id, allowed_actions=allowed_actions)
        revoked = cloud_buckets.revoke_bucket_access_key(
            plane,
            org_id=org_id,
            project_id=project_id,
            key_id=parts[6],
            actor=actor,
            role=role,
            allowed_actions=allowed_actions,
        )
        return self._send(200, {"key": revoked})
    if section == "buckets" and len(parts) == 6 and parts[5] == "policy" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        policy = cloud_buckets.compile_bucket_policy(
            org_id=org_id,
            project_id=project_id,
            bucket_name=body["bucket_name"],
            public_read=_strict_bool(body, "public_read", False),
        )
        lifecycle = None
        if body.get("lifecycle_rules"):
            lifecycle = cloud_buckets.compile_lifecycle_rules(body["lifecycle_rules"])
        return self._send(200, {
            "bucket_name": body["bucket_name"],
            "policy": policy,
            "lifecycle": lifecycle,
        })
    if section == "buckets" and len(parts) == 6 and parts[5] == "worm" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        lock_cfg = ransomware_backup_policy.render_object_lock_config(
            retention_days=_strict_int(body, "retention_days", 35),
            legal_archive=_strict_bool(body, "legal_archive", False),
        )
        writer_pol = ransomware_backup_policy.render_append_only_writer_policy(
            body["bucket_name"], prefix=str(body.get("prefix") or ""),
        )
        return self._send(200, {
            "bucket_name": body["bucket_name"],
            "object_lock": lock_cfg,
            "append_only_writer_policy": writer_pol,
        })
    if section == "buckets" and len(parts) == 6 and parts[5] == "presign" and method == "POST":
        plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        url = cloud_buckets.generate_presigned_url(
            endpoint=body.get("endpoint") or f"https://s3.{org_id}.cloud.example",
            bucket_name=body["bucket_name"],
            object_key=body["object_key"],
            access_key_id=body["access_key_id"],
            secret_access_key=body["secret_access_key"],
            region=body.get("region", "eu-west-1"),
            method=str(body.get("method", "GET")).upper(),
            expires_seconds=_strict_int(body, "expires_seconds", 900),
        )
        return self._send(200, {
            "bucket_name": body["bucket_name"],
            "object_key": body["object_key"],
            "method": str(body.get("method", "GET")).upper(),
            "expires_seconds": _strict_int(body, "expires_seconds", 900),
            "url": url,
        })
    if section == "alerts" and len(parts) == 6 and parts[5] == "compile" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        rule_doc = tenant_observability.render_tenant_prometheus_rule(
            org=org_id,
            project=project_id,
            thresholds=body.get("thresholds") or None,
            custom_rules=body.get("custom_rules") or None,
        )
        return self._send(200, {
            "manifest": rule_doc,
            "yaml": cozystack_driver._dump_doc(rule_doc),
        })
    return False


def _proj_ai_config(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    docs_root = ctx.docs_root
    webhook_transport = ctx.webhook_transport
    actor = principal["actor"]
    role = principal["role"]
    allowed_actions = principal.get("allowed_actions")
    if section == "ai" and len(parts) == 6 and parts[5] == "deploy-model" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        if docs_root and (docs_root / "ai-models.json.gz").is_file():
            ai_path = docs_root / "ai-models.json.gz"
        elif docs_root and (docs_root / "ai-models.json").is_file():
            ai_path = docs_root / "ai-models.json"
        else:
            ai_path = ai_model_catalogue.DEFAULT_AI_MODELS_PATH
        docs = ai_model_catalogue.render_airgapped_model_deployment(
            body["model_id"],
            org_id=org_id,
            project_id=project_id,
            quantization=body.get("quantization", "q4_k_m"),
            commercial_project=_strict_bool(body, "commercial_project", True),
            available_vram_gib=body.get("available_vram_gib"),
            air_gapped=_strict_bool(body, "air_gapped", True),
            local_mirror_s3_uri=body.get("local_mirror_s3_uri"),
            path=ai_path,
        )
        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
        applied_live = False
        if body.get("apply"):
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            if not isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver):
                return self._send(400, {"error": "Live AI model serving apply requires --driver kubectl"})
            quota_info = plane.get_quota(org_id, project_id)
            plane.driver.apply_tenant_manifests(
                org_id, project_id, docs,
                quota=quota_info.get("limits"),
            )
            model_dep = docs[0]["metadata"]["name"]
            plane._record_audit(
                actor, role, "ai.model.apply", org_id, project_id, model_dep,
                None, {"model_id": body["model_id"], "quantization": body.get("quantization", "q4_k_m"), "manifests": len(docs)},
                "allowed", "Air-gapped vLLM serving deployment reconciled live", None,
            )
            plane.conn.commit()
            applied_live = True
        return self._send(200, {
            "applied": applied_live,
            "applied_count": len(docs) if applied_live else 0,
            "manifests": docs,
            "yaml": yaml_text,
        })
    if section == "ai" and len(parts) == 7 and parts[5] == "training" and parts[6] == "compile" and method == "POST":
        body = self._read_json()
        apply_live = _strict_bool(body, "apply", False)
        plane._enforce(
            actor, role, "resource.create" if apply_live else "resource.list",
            org_id, project_id, allowed_actions=allowed_actions,
        )
        dataset_uri = str(body.get("dataset_uri") or "")
        if not dataset_uri.startswith("s3://"):
            raise ValueError("dataset_uri must reference a tenant S3 bucket (s3://...)")
        job = {
            "id": cp.new_id("trn"),
            "org_id": org_id,
            "project_id": project_id,
            "name": str(body.get("name") or "finetune-run"),
            "base_model": str(body["base_model"]),
            "image": str(body.get("image") or "ghcr.io/swirl-cloud/trainer:1.0.0@sha256:0000000000000000000000000000000000000000000000000000000000002000"),
            "dataset_uri": dataset_uri,
            "gpus": _strict_int(body, "gpus", 1),
            "max_hours": _strict_float(body, "max_hours", 4.0),
            "checkpoint_uri": body.get("checkpoint_uri") or None,
        }
        docs = ai_training_queue.render_kueue_manifests(job, cluster_gpu_quota=_strict_int(body, "cluster_gpu_quota", 8))
        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
        applied_live = False
        applied_count = 0
        skipped_cluster: list[str] = []
        if apply_live:
            if not isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver):
                return self._send(409, {
                    "error": "Live Kueue GPU training apply requires --driver kubectl (currently running in sandbox driver mode).",
                    "applied": False,
                    "job": job,
                    "manifests": docs,
                    "yaml": yaml_text,
                })
            tenant_docs = [d for d in docs if (d.get("metadata") or {}).get("namespace")]
            skipped_cluster = [
                f"{d.get('kind')}/{(d.get('metadata') or {}).get('name')}"
                for d in docs if not (d.get("metadata") or {}).get("namespace")
            ]
            quota_info = plane.get_quota(org_id, project_id)
            plane.driver.apply_tenant_manifests(
                org_id, project_id, tenant_docs,
                required_apis=("kueue.x-k8s.io/v1beta1",),
                quota=quota_info.get("limits"),
            )
            plane._record_audit(
                actor, role, "ai.training.apply", org_id, project_id, job["name"],
                None, {
                    "job_id": job["id"],
                    "base_model": job["base_model"],
                    "gpus": job["gpus"],
                    "manifests": len(tenant_docs),
                    "skipped_cluster_scoped": skipped_cluster,
                }, "allowed", "Kueue GPU training job reconciled live", None,
            )
            plane.conn.commit()
            applied_live = True
            applied_count = len(tenant_docs)
        return self._send(200, {
            "applied": applied_live,
            "applied_count": applied_count,
            "skipped_cluster_scoped": skipped_cluster,
            "job": job,
            "manifests": docs,
            "yaml": yaml_text,
        })
    if section == "ai" and len(parts) == 7 and parts[5] == "rag" and parts[6] == "simulate" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        idx = rag_acl_index.RagAclIndex()
        idx.ingest_document(
            org_id=org_id, project_id=project_id,
            doc_id="hr-handbook", source_type="bucket", source_uri="s3://corp/hr/handbook.md",
            text="Executive salary bands and confidential HR compensation review procedures for directors.",
            allowed_groups={"hr-admins"},
        )
        idx.ingest_document(
            org_id=org_id, project_id=project_id,
            doc_id="eng-runbook", source_type="gitlab-wiki", source_uri="gitlab://platform/runbooks/postgres",
            text="PostgreSQL HA failover and Barman WAL PITR restore runbook for platform engineers.",
            allowed_groups={"engineering", "platform-admins"},
        )
        caller_groups = _strict_str_set(body, "caller_groups", ["engineering"])
        query_text = str(body.get("query") or "PostgreSQL PITR salary")
        res = idx.query(
            org_id=org_id, project_id=project_id,
            question=query_text, user_groups=caller_groups, top_k=5,
        )
        return self._send(200, {
            "caller_groups": sorted(caller_groups),
            "query": query_text,
            "hits": res["hits"],
            "citations": res["citations"],
            "pgvector_ddl": rag_acl_index.PGVECTOR_SCHEMA_SQL,
        })
    if section == "config":
        if len(parts) == 5 and method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            query = parse_qs(parsed.query)
            return self._send(200, console_governance.list_and_resolve_config(
                plane, org_id=org_id, project_id=project_id,
                env=query.get("env", ["int"])[0],
                app=query.get("app", [""])[0],
                actor=actor, role=role,
            ))
        if len(parts) == 5 and method == "POST":
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            if "dotenv_text" in body:
                imported = console_governance.import_dotenv_entries(
                    plane, org_id=org_id, project_id=project_id,
                    dotenv_text=body["dotenv_text"],
                    scope=body.get("scope", "environment"),
                    env=body.get("env", "int"),
                    app=body.get("app", ""),
                    actor=actor, role=role,
                )
                return self._send(201, {"imported": imported, "count": len(imported)})
            entry = console_governance.set_config_entry(
                plane, org_id=org_id, project_id=project_id,
                scope=body.get("scope", "project"),
                key=body["key"],
                value=body["value"],
                env=body.get("env", ""),
                app=body.get("app", ""),
                is_secret=_strict_bool(body, "is_secret", False),
                actor=actor, role=role,
            )
            return self._send(201, {"entry": entry})
        if len(parts) == 6 and method == "DELETE":
            plane._enforce(actor, role, "resource.delete", org_id, project_id, allowed_actions=allowed_actions)
            res = console_governance.delete_config_entry(
                plane, org_id=org_id, project_id=project_id,
                entry_id=parts[5], actor=actor, role=role,
            )
            return self._send(200, res)
    if section == "webhooks":
        if len(parts) == 5 and method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, {"items": console_governance.list_webhooks(plane, org_id=org_id, project_id=project_id, actor=actor, role=role)})
        if len(parts) == 5 and method == "POST":
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            wh = console_governance.create_webhook(
                plane, org_id=org_id, project_id=project_id,
                name=body["name"], url=body["url"], secret=body["secret"],
                events=body.get("events"), environments=body.get("environments"),
                actor=actor, role=role,
            )
            return self._send(201, {"webhook": wh})
        if len(parts) == 6 and method == "DELETE":
            plane._enforce(actor, role, "resource.delete", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, console_governance.delete_webhook(plane, org_id=org_id, project_id=project_id, webhook_id=parts[5], actor=actor, role=role))
        if len(parts) == 7 and parts[6] == "deliveries" and method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            items = live_webhook_worker.list_webhook_deliveries(
                plane, org_id=org_id, project_id=project_id, webhook_id=parts[5],
            )
            return self._send(200, {"items": items})
        if len(parts) == 7 and parts[6] == "retries" and method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            items = live_webhook_worker.list_retry_queue(
                plane, org_id=org_id, project_id=project_id, webhook_id=parts[5],
            )
            return self._send(200, {"items": items})
        if len(parts) == 6 and parts[5] == "process-retries" and method == "POST":
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
            res = live_webhook_worker.process_due_retries(
                plane,
                transport=webhook_transport,
                force_all=_strict_bool(body, "force", True),
                org_id=org_id,
                project_id=project_id,
            )
            return self._send(200, res)
        if len(parts) == 7 and parts[6] == "test" and method == "POST":
            body = self._read_json()
            if body.get("live"):
                plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
                hooks = console_governance.list_webhooks(plane, org_id=org_id, project_id=project_id, actor=actor, role=role)
                hook = next((h for h in hooks if h["id"] == parts[5]), None)
                if not hook:
                    raise cp.NotFoundError(f"Webhook {parts[5]!r} not found")
                delivery = live_webhook_worker.deliver_webhook_now(
                    plane,
                    webhook_id=hook["id"],
                    org_id=org_id,
                    project_id=project_id,
                    event=str(body.get("event") or "deployment.succeeded"),
                    url=hook["url"],
                    signing_secret=str(body.get("signing_secret") or "swirl-live-test-signing-key"),
                    payload={
                        "org": org_id,
                        "project": project_id,
                        "app": str(body.get("app") or f"{project_id}-web"),
                        "env": str(body.get("env") or "int"),
                        "actor": actor,
                        "message": "Live signed webhook delivery test from Swirl Cloud Console",
                    },
                    actor=actor,
                    transport=webhook_transport,
                    skip_ssrf_for_test=bool(webhook_transport is not None),
                )
                plane._record_audit(
                    actor, role, "webhook.live_test", org_id, project_id, hook["id"], None,
                    {"http_status": delivery["http_status"], "ok": delivery["ok"], "duration_ms": delivery["duration_ms"]},
                    "allowed", "dispatched real signed webhook POST", None,
                )
                plane.conn.commit()
                return self._send(200, {"live": True, "delivery": delivery})
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            ping = console_governance.build_webhook_test_ping(
                plane, org_id=org_id, project_id=project_id,
                webhook_id=parts[5],
                signing_secret=body.get("signing_secret") or "test-preview-signing-key",
                actor=actor, role=role,
            )
            return self._send(200, ping)
    return False


def _proj_paas_workloads(ctx, self, method, parsed, parts, principal, org_id, project_id, section) -> bool:
    plane = ctx.plane
    actor = principal["actor"]
    role = principal["role"]
    allowed_actions = principal.get("allowed_actions")
    if section == "edge-rules" and len(parts) == 6 and parts[5] == "compile" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        compiled = app_edge_rules.compile_edge_rules(
            app_name=body.get("app_name") or f"{project_id}-web",
            namespace=body.get("namespace") or f"tenant-{org_id}-{project_id}",
            env=body.get("env", "prod"),
            ip_allowlist=body.get("ip_allowlist") or None,
            rate_limit=body.get("rate_limit") or None,
            max_body_bytes=body.get("max_body_bytes"),
            cors=body.get("cors") or None,
            staff_gate=body.get("staff_gate"),
            allow_public_preview=_strict_bool(body, "allow_public_preview", False),
            sticky_sessions=_strict_bool(body, "sticky_sessions", False),
            grpc_backend=_strict_bool(body, "grpc_backend", False),
        )
        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in (compiled.get("manifests") or []))
        return self._send(200, {**compiled, "yaml": yaml_text})
    if section == "jobs" and len(parts) == 6 and parts[5] == "compile" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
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
        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
        return self._send(200, {"manifests": docs, "yaml": yaml_text})
    if section == "workspaces" and len(parts) == 6 and parts[5] == "compile" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        docs = cloud_dev_workspace.compile_dev_workspace(
            org=org_id,
            project=project_id,
            developer=body.get("developer") or actor.split("@")[0].replace(".", "-").lower(),
            repo_url=body.get("repo_url") or "https://git.example.eu/acme/app.git",
            size=body.get("size") or "medium",
            idle_timeout_minutes=_strict_int(body, "idle_timeout_minutes", 30),
            allowed_egress_cidrs=body.get("allowed_egress_cidrs") or None,
        )
        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
        applied_live = False
        if body.get("apply"):
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            if not isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver):
                return self._send(400, {"error": "Live dev workspace apply requires --driver kubectl"})
            quota_info = plane.get_quota(org_id, project_id)
            plane.driver.apply_tenant_manifests(
                org_id, project_id, docs,
                required_apis=("external-secrets.io/v1",),
                quota=quota_info.get("limits"),
            )
            ws_id = docs[1]["metadata"]["name"]
            plane._record_audit(
                actor, role, "dev_workspace.apply", org_id, project_id, ws_id,
                None, {"workspace": ws_id, "manifests": len(docs), "size": body.get("size") or "medium"},
                "allowed", "Cloud dev workspace reconciled live", None,
            )
            plane.conn.commit()
            applied_live = True
        return self._send(200, {
            "applied": applied_live,
            "applied_count": len(docs) if applied_live else 0,
            "manifests": docs,
            "yaml": yaml_text,
        })
    if section == "clones" and len(parts) == 6 and parts[5] == "plan" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        services = body.get("services") or [
            {"name": "db-migrate", "stage": "jobs", "depends_on": []},
            {"name": "api", "stage": "backends", "depends_on": ["db-migrate"]},
            {"name": "web", "stage": "frontends", "depends_on": ["api"]},
        ]
        plan = env_clone.plan_environment_clone(
            project=project_id,
            source_env=body.get("source_env", "uat"),
            clone_name=body.get("clone_name", "mr-42"),
            base_domain=body.get("base_domain", "apps.example.eu"),
            services=services,
            volumes=body.get("volumes") or ["uploads"],
            databases=body.get("databases") or ["appdb"],
            source_custom_domains=body.get("source_custom_domains") or ["shop.example.eu"],
            anonymize_sql_path=body.get("anonymize_sql_path") or None,
            ttl_days=_strict_int(body, "ttl_days", 7),
        )
        return self._send(200, plan)
    if section == "exec" and len(parts) == 6 and parts[5] == "jit-grant" and method == "POST":
        if role not in ("admin", "owner", "operator"):
            raise cp.AuthorizationError("Only admins/owners/operators may issue production JIT grants")
        if allowed_actions is not None and "order.approve" not in allowed_actions:
            raise cp.AuthorizationError("API key allowed_actions does not permit issuing production JIT grants")
        body = self._read_json()
        try:
            grant = app_exec_broker.issue_prod_jit_grant(
                grantee=body["grantee"],
                approver=actor,
                project=project_id,
                reason=body.get("reason", ""),
                ttl_minutes=_strict_int(body, "ttl_minutes", 60),
            )
        except app_exec_broker.ExecBrokerAuthError as exc:
            raise cp.AuthorizationError(str(exc)) from exc
        plane._record_audit(actor, role, "exec.jit_grant", org_id, project_id, grant["grant_id"], None, grant, "allowed", grant["reason"], None)
        plane.conn.commit()
        return self._send(201, {"grant": grant})
    if section == "exec" and len(parts) == 6 and parts[5] == "session" and method == "POST":
        body = self._read_json()
        req_action = str(body.get("action") or "logs").strip().lower()
        plane._enforce(
            actor, role,
            "resource.list" if req_action == "logs" else "resource.update",
            org_id, project_id, allowed_actions=allowed_actions,
        )
        raw_jit = body.get("jit_grant")
        verified_jit = None
        if raw_jit is not None:
            gid = (
                str(raw_jit.get("grant_id") or "").strip()
                if isinstance(raw_jit, dict)
                else str(raw_jit).strip()
            )
            if not gid:
                raise cp.AuthorizationError("Invalid production JIT grant: missing grant_id")
            row = plane.conn.execute(
                "SELECT after_json FROM audit_events "
                "WHERE action='exec.jit_grant' AND org_id=? AND project_id=? AND resource_id=? "
                "ORDER BY timestamp DESC LIMIT 1",
                (org_id, project_id, gid),
            ).fetchone()
            if row is None or not row["after_json"]:
                raise cp.AuthorizationError(
                    "Unrecognized or unverified production JIT grant; obtain an approved grant via /exec/jit-grant"
                )
            verified_jit = json.loads(row["after_json"])
        broker = app_exec_broker.AppExecBroker()
        try:
            sess = broker.start_session(
                actor=actor,
                role=role,
                caller_projects=[project_id],
                action=body.get("action", "logs"),
                project=project_id,
                env=body.get("env", "int"),
                target=body.get("target", f"{project_id}-web"),
                target_kind="database" if body.get("is_database") else "pod",
                personal_ephemeral_login=_strict_bool(body, "personal_db_login", False),
                jit_grant=verified_jit,
            )
        except app_exec_broker.ExecBrokerAuthError as exc:
            raise cp.AuthorizationError(str(exc)) from exc
        plane._record_audit(actor, role, f"exec.{sess['action']}", org_id, project_id, sess["session_id"], None, sess, "allowed", f"{sess['env']}/{sess['target']}", None)
        cli_cmd = f"swirl {sess['action']} --org {org_id} --project {project_id} --env {sess['env']} --target {sess['target']} --session {sess['session_id']}"
        return self._send(200, {"session": sess, "cli": cli_cmd})
    if section == "runners" and len(parts) == 6 and parts[5] == "parse-label" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        mapped = cloud_runner_cache.parse_github_runs_on(body.get("label", ""), catalog_path=plane.catalog_path)
        return self._send(200, mapped)
    if section == "runners" and len(parts) == 7 and parts[6] == "debug-ssh" and method == "POST":
        plane._enforce(actor, role, "resource.update", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        grant = cloud_runner_cache.grant_failed_job_ssh(
            plane, org_id=org_id, project_id=project_id,
            runner_id=parts[5], ttl_minutes=body.get("ttl_minutes", 30),
            actor=actor, role=role, allowed_actions=allowed_actions,
        )
        return self._send(201, {"grant": grant})
    if section == "volumes" and len(parts) == 6 and parts[5] == "shared-rwx" and method == "POST":
        plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        compiled = shared_volumes.render_shared_volume_claim(
            plane,
            org_id=org_id,
            project_id=project_id,
            name=str(body.get("name") or ""),
            size_gib=_strict_int(body, "size_gib", 20),
            storage_class=str(body.get("storage_class") or "longhorn-rwx"),
            backup_group=str(body.get("backup_group") or "default"),
        )
        compiled["yaml"] = cozystack_driver._dump_doc(compiled["pvc"])
        plane._record_audit(actor, role, "volume.shared_rwx.plan", org_id, project_id, compiled["pvc"]["metadata"]["name"], None, {"storage_class": compiled["storageClass"], "size_gib": compiled["sizeGiB"]}, "allowed", "compiled RWX PVC", None)
        return self._send(200, compiled)
    if section == "marketplace" and len(parts) == 6 and parts[5] == "install-plan" and method == "POST":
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
        docs = [
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": rel_name, "namespace": ns, "labels": {"app.kubernetes.io/name": app_id, "swirl-cloud.io/marketplace": "signed", "swirl-cloud.io/org": org_id, "swirl-cloud.io/project": project_id}},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app.kubernetes.io/instance": rel_name}},
                    "template": {
                        "metadata": {"labels": {"app.kubernetes.io/instance": rel_name}},
                        "spec": {
                            "hostUsers": False,
                            "automountServiceAccountToken": False,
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
                "apiVersion": "external-secrets.io/v1",
                "kind": "ExternalSecret",
                "metadata": {"name": f"{rel_name}-oidc", "namespace": ns},
                "spec": {"secretStoreRef": {"name": "vault-backend", "kind": "ClusterSecretStore"}, "target": {"name": f"{rel_name}-oidc"}, "dataFrom": [{"extract": {"key": f"apps/{org_id}/{project_id}/{rel_name}/oidc"}}]},
            },
        ]
        for ad in app_meta["addons"]:
            docs.append({
                "apiVersion": "swirl.cloud/v1alpha1",
                "kind": "AddonClaim",
                "metadata": {"name": f"{rel_name}-{ad}", "namespace": ns},
                "spec": {"addon": ad, "backupPolicy": app_meta["backup"], "deletePolicy": "soft-delete-7d"},
            })
        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
        plane._record_audit(actor, role, "marketplace.install_plan", org_id, project_id, rel_name, None, {"app_id": app_id, "addons": app_meta["addons"]}, "allowed", "compiled signed install plan", None)
        return self._send(200, {
            "app": app_meta,
            "release_name": rel_name,
            "namespace": ns,
            "resources": [f"{d['kind']}/{d['metadata']['name']}" for d in docs],
            "upgrade_policy": "Snapshot-first PVC/DB backup before rolling update; automatic health-check rollback on failed readiness probe.",
            "uninstall_policy": "Zero-leftover cleanup of Deployment, Service, Ingress, ExternalSecret, and soft-deleted AddonClaims (7-day Recycle Bin).",
            "manifests": docs,
            "yaml": yaml_text,
        })
    if section == "deployments" and len(parts) == 5:
        if method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, {"items": console_governance.list_deployments(plane, org_id=org_id, project_id=project_id, actor=actor, role=role)})
        if method == "POST":
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            dep = console_governance.record_deployment(
                plane, org_id=org_id, project_id=project_id,
                app_name=body.get("app_name", ""), env=body.get("env", "dev"),
                git_sha=body.get("git_sha", "HEAD"), image_digest=body.get("image_digest", ""),
                trivy_status=body.get("trivy_status", "passed"), actor=actor, role=role,
            )
            return self._send(201, {"deployment": dep})
    if section == "deployments" and len(parts) == 6 and parts[5] == "plan-waves" and method == "POST":
        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        plan = app_deployment_order.plan_deployment_waves(body.get("services") or [])
        sim = app_deployment_order.simulate_staged_deploy(plan, failing_services=_strict_str_set(body, "failing_services", []))
        return self._send(200, {"plan": plan, "simulation": sim})
    if section == "deployments" and len(parts) == 7 and parts[6] == "rollback" and method == "POST":
        plane._enforce(actor, role, "resource.update", org_id, project_id, allowed_actions=allowed_actions)
        dep = console_governance.rollback_deployment(plane, org_id=org_id, project_id=project_id, deployment_id=parts[5], actor=actor, role=role)
        return self._send(201, {"deployment": dep})
    if section == "deployments" and len(parts) == 7 and parts[6] == "action" and method == "POST":
        plane._enforce(actor, role, "resource.update", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        dep = console_governance.deployment_lifecycle_action(plane, org_id=org_id, project_id=project_id, deployment_id=parts[5], action=str(body.get("action") or ""), actor=actor, role=role)
        return self._send(200, {"deployment": dep})
    if section == "previews" and len(parts) == 5:
        if method == "GET":
            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
            return self._send(200, {"items": console_governance.list_ephemeral_previews(plane, org_id=org_id, project_id=project_id, actor=actor, role=role)})
        if method == "POST":
            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
            body = self._read_json()
            prv = console_governance.create_ephemeral_preview(
                plane, org_id=org_id, project_id=project_id,
                app_name=body.get("app_name", ""), mr_number=_strict_int(body, "mr_number", 0),
                branch=body.get("branch", ""), ttl_hours=_strict_int(body, "ttl_hours", 48),
                actor=actor, role=role,
            )
            return self._send(201, {"preview": prv})
    if section == "previews" and len(parts) == 6 and method == "DELETE":
        plane._enforce(actor, role, "resource.delete", org_id, project_id, allowed_actions=allowed_actions)
        return self._send(200, console_governance.delete_ephemeral_preview(plane, org_id=org_id, project_id=project_id, preview_id=parts[5], actor=actor, role=role))
    if section == "gateways" and len(parts) == 7 and parts[6] == "consumers" and method == "POST":
        plane._enforce(actor, role, "api_key.create", org_id, project_id, allowed_actions=allowed_actions)
        body = self._read_json()
        created = api_gateway_service.create_consumer_key(
            plane,
            org_id=org_id,
            project_id=project_id,
            api_name=parts[5],
            consumer_name=body["consumer_name"],
            rate_limit_rpm=_strict_int(body, "rate_limit_rpm", 60),
            monthly_quota=_strict_int(body, "monthly_quota", 100000),
            allowed_paths=body.get("allowed_paths"),
        )
        return self._send(201, created)
    return False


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
    "drains": _proj_net_storage,
    "firewalls": _proj_net_storage,
    "vpn": _proj_net_storage,
    "buckets": _proj_net_storage,
    "alerts": _proj_net_storage,
    "ai": _proj_ai_config,
    "config": _proj_ai_config,
    "webhooks": _proj_ai_config,
    "edge-rules": _proj_paas_workloads,
    "jobs": _proj_paas_workloads,
    "workspaces": _proj_paas_workloads,
    "clones": _proj_paas_workloads,
    "exec": _proj_paas_workloads,
    "runners": _proj_paas_workloads,
    "volumes": _proj_paas_workloads,
    "marketplace": _proj_paas_workloads,
    "deployments": _proj_paas_workloads,
    "previews": _proj_paas_workloads,
    "gateways": _proj_paas_workloads,
}


def dispatch_projects(ctx, self, method, parsed, parts, principal) -> bool:
    org_id, project_id, section = parts[2], parts[3], parts[4]
    if principal.get("org_id") and (principal["org_id"] != org_id or principal["project_id"] != project_id):
        raise cp.AuthorizationError("API key is scoped to another organization/project")
    handler_fn = _SECTION_HANDLERS.get(section)
    if handler_fn is None:
        return False
    return bool(handler_fn(ctx, self, method, parsed, parts, principal, org_id, project_id, section))
