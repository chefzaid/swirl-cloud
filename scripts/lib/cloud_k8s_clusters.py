#!/usr/bin/env python3
"""Managed Kubernetes (Kamaji + CAPI) lifecycle helpers (Phase 3).

Implements:
  - Keycloak OIDC kubeconfig rendering (zero embedded static admin secrets)
  - Multi-node-pool CRUD (add/scale/delete CAPI MachineDeployments with GPU/taint support)
  - Rolling minor/patch Kubernetes control-plane & worker version upgrades with skew enforcement
"""

from __future__ import annotations

import json
import re

import cloud_control_plane as cp
import cloud_sizes
import cozystack_driver

POOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]\Z")
K8S_VER_RE = re.compile(r"^v(1)\.(\d+)\.(\d+)\Z")


def parse_k8s_version(version: str) -> tuple[int, int, int]:
    m = K8S_VER_RE.fullmatch(str(version or "").strip())
    if not m:
        raise cp.ControlPlaneError(f"Invalid Kubernetes version {version!r}; expected v1.<minor>.<patch>")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def render_oidc_kubeconfig(
    resource: dict,
    *,
    issuer_url: str,
    client_id: str = "swirl-k8s-oidc",
    endpoint: str | None = None,
) -> dict:
    """Render a zero-secret Keycloak OIDC kubeconfig for a Kamaji TenantControlPlane."""
    ns = cozystack_driver.tenant_namespace(resource["org_id"], resource["project_id"])
    kname = cozystack_driver._k8s_name(resource["id"])
    ep = (
        endpoint
        or (resource.get("endpoints") or {}).get("controlPlaneEndpoint")
        or f"{kname}.{ns}.svc.cluster.local:6443"
    )
    server_url = ep if ep.startswith("https://") else f"https://{ep}"
    ctx_name = f"swirl-{resource['org_id']}-{resource['project_id']}-{resource['name']}"
    doc = {
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": ctx_name,
        "clusters": [{
            "name": ctx_name,
            "cluster": {
                "server": server_url,
            },
        }],
        "contexts": [{
            "name": ctx_name,
            "context": {
                "cluster": ctx_name,
                "user": f"{ctx_name}-oidc",
                "namespace": "default",
            },
        }],
        "users": [{
            "name": f"{ctx_name}-oidc",
            "user": {
                "exec": {
                    "apiVersion": "client.authentication.k8s.io/v1beta1",
                    "command": "kubectl",
                    "args": [
                        "oidc-login", "get-token",
                        f"--oidc-issuer-url={issuer_url}",
                        f"--oidc-client-id={client_id}",
                        "--oidc-extra-scope=email",
                        "--oidc-extra-scope=groups",
                    ],
                }
            },
        }],
    }
    return {
        "cluster_id": resource["id"],
        "context": ctx_name,
        "server": server_url,
        "oidc_issuer": issuer_url,
        "kubeconfig": doc,
        "yaml": cozystack_driver._dump_doc(doc),
    }


def list_node_pools(plane: cp.CloudControlPlane, cluster_id: str) -> list[dict]:
    row = plane.conn.execute(
        "SELECT * FROM resources WHERE id=? AND kind='kubernetes' AND deleted_at IS NULL",
        (cluster_id,),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Kubernetes cluster {cluster_id!r} not found")
    res = plane._row_to_resource(row)
    return list(res["spec"].get("nodePools") or [])


def upsert_node_pool(
    plane: cp.CloudControlPlane,
    cluster_id: str,
    *,
    name: str,
    vm_size: str = "vm-standard-2",
    replicas: int = 2,
    gpus: int = 0,
    labels: dict | None = None,
    taints: list[dict] | None = None,
    actor: str = "system",
    role: str = "developer",
    tag_scope=None,
    allowed_actions=None,
    now=None,
) -> tuple[dict, dict]:
    """Add or update a worker MachineDeployment node pool on a managed Kubernetes cluster."""
    row = plane.conn.execute(
        "SELECT * FROM resources WHERE id=? AND kind='kubernetes' AND deleted_at IS NULL",
        (cluster_id,),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Kubernetes cluster {cluster_id!r} not found")
    before = plane._row_to_resource(row)
    plane._enforce(
        actor, role, "resource.update", before["org_id"], before["project_id"],
        resource_id=cluster_id, tags=before["tags"], tag_scope=tag_scope,
        allowed_actions=allowed_actions, now=now,
    )
    pname = str(name or "").strip().lower()
    if not POOL_NAME_RE.fullmatch(pname):
        raise cp.ControlPlaneError(f"Invalid node pool name {pname!r}")
    if isinstance(replicas, bool) or not isinstance(replicas, int) or not (0 <= replicas <= 100):
        raise cp.ControlPlaneError(f"Node pool replicas must be an integer 0..100, got {replicas!r}")
    if isinstance(gpus, bool) or not isinstance(gpus, int) or not (0 <= gpus <= 8):
        raise cp.ControlPlaneError(f"Node pool gpus must be an integer 0..8, got {gpus!r}")
    vm_entry = cloud_sizes.get_size("vm", vm_size, path=plane.catalog_path)

    pool_spec = {
        "name": pname,
        "vmSize": vm_entry["name"],
        "vcpu": vm_entry["vcpu"],
        "memoryMiB": vm_entry["memoryMiB"],
        "replicas": replicas,
        "gpus": gpus,
        "labels": dict(labels or {}),
        "taints": list(taints or []),
    }
    new_spec = dict(before["spec"])
    pools = [p for p in (new_spec.get("nodePools") or []) if p.get("name") != pname]
    pools.append(pool_spec)
    new_spec["nodePools"] = pools

    ts = cp.iso(now)
    job_id = cp.new_id("job")
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            "UPDATE resources SET spec_json=?, updated_at=? WHERE id=? AND deleted_at IS NULL",
            (json.dumps(new_spec, sort_keys=True), ts, cluster_id),
        )
        plane.conn.execute(
            """INSERT INTO durable_jobs
               (id, resource_id, operation, step_index, steps_json, status,
                lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                last_error, created_at, updated_at)
               VALUES (?, ?, 'node_pool_upsert', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
            (job_id, cluster_id, json.dumps(["apply_driver", "verify_driver"]), ts, ts, ts),
        )
        after = plane._row_to_resource(plane.conn.execute("SELECT * FROM resources WHERE id=?", (cluster_id,)).fetchone())
        plane._record_audit(
            actor, role, "resource.update", before["org_id"], before["project_id"],
            cluster_id, before, after, "allowed", f"upsert node pool {pname} (replicas={replicas})", now,
        )
        plane.conn.execute("COMMIT")
        return after, {"id": job_id, "status": "queued", "pool": pool_spec}
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def delete_node_pool(
    plane: cp.CloudControlPlane,
    cluster_id: str,
    pool_name: str,
    *,
    actor: str = "system",
    role: str = "developer",
    tag_scope=None,
    allowed_actions=None,
    now=None,
) -> tuple[dict, dict]:
    row = plane.conn.execute(
        "SELECT * FROM resources WHERE id=? AND kind='kubernetes' AND deleted_at IS NULL",
        (cluster_id,),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Kubernetes cluster {cluster_id!r} not found")
    before = plane._row_to_resource(row)
    plane._enforce(
        actor, role, "resource.update", before["org_id"], before["project_id"],
        resource_id=cluster_id, tags=before["tags"], tag_scope=tag_scope,
        allowed_actions=allowed_actions, now=now,
    )
    pools = list(before["spec"].get("nodePools") or [])
    remaining = [p for p in pools if p.get("name") != pool_name]
    if len(remaining) == len(pools):
        raise cp.NotFoundError(f"Node pool {pool_name!r} not found on cluster {cluster_id!r}")
    new_spec = dict(before["spec"])
    new_spec["nodePools"] = remaining
    ts = cp.iso(now)
    job_id = cp.new_id("job")
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            "UPDATE resources SET spec_json=?, updated_at=? WHERE id=? AND deleted_at IS NULL",
            (json.dumps(new_spec, sort_keys=True), ts, cluster_id),
        )
        plane.conn.execute(
            """INSERT INTO durable_jobs
               (id, resource_id, operation, step_index, steps_json, status,
                lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                last_error, created_at, updated_at)
               VALUES (?, ?, 'node_pool_delete', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
            (job_id, cluster_id, json.dumps(["apply_driver", "verify_driver"]), ts, ts, ts),
        )
        after = plane._row_to_resource(plane.conn.execute("SELECT * FROM resources WHERE id=?", (cluster_id,)).fetchone())
        plane._record_audit(
            actor, role, "resource.update", before["org_id"], before["project_id"],
            cluster_id, before, after, "allowed", f"deleted node pool {pool_name}", now,
        )
        plane.conn.execute("COMMIT")
        return after, {"id": job_id, "status": "queued", "deleted_pool": pool_name}
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def upgrade_k8s_cluster(
    plane: cp.CloudControlPlane,
    cluster_id: str,
    target_version: str,
    *,
    actor: str = "system",
    role: str = "developer",
    tag_scope=None,
    allowed_actions=None,
    now=None,
) -> tuple[dict, dict]:
    """Validate Kubernetes minor-version skew (+1 minor max, no downgrade) and queue rolling upgrade."""
    row = plane.conn.execute(
        "SELECT * FROM resources WHERE id=? AND kind='kubernetes' AND deleted_at IS NULL",
        (cluster_id,),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Kubernetes cluster {cluster_id!r} not found")
    before = plane._row_to_resource(row)
    plane._enforce(
        actor, role, "resource.update", before["org_id"], before["project_id"],
        resource_id=cluster_id, tags=before["tags"], tag_scope=tag_scope,
        allowed_actions=allowed_actions, now=now,
    )
    cur_ver = str(before["spec"].get("version") or "v1.36.4")
    c_maj, c_min, c_pat = parse_k8s_version(cur_ver)
    t_maj, t_min, t_pat = parse_k8s_version(target_version)
    if (t_maj, t_min, t_pat) <= (c_maj, c_min, c_pat):
        raise cp.ControlPlaneError(f"Cannot downgrade or re-apply same Kubernetes version ({cur_ver} -> {target_version})")
    if t_min - c_min > 1:
        raise cp.ControlPlaneError(
            f"Kubernetes version skew violation: cannot skip minor versions ({cur_ver} -> {target_version}; upgrade one minor at a time)"
        )
    new_spec = dict(before["spec"])
    new_spec["version"] = target_version
    ts = cp.iso(now)
    job_id = cp.new_id("job")
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            "UPDATE resources SET spec_json=?, updated_at=? WHERE id=? AND deleted_at IS NULL",
            (json.dumps(new_spec, sort_keys=True), ts, cluster_id),
        )
        plane.conn.execute(
            """INSERT INTO durable_jobs
               (id, resource_id, operation, step_index, steps_json, status,
                lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                last_error, created_at, updated_at)
               VALUES (?, ?, 'k8s_upgrade', 0, ?, 'queued', NULL, NULL, 0, 5, ?, NULL, ?, ?)""",
            (job_id, cluster_id, json.dumps(["apply_driver", "verify_driver"]), ts, ts, ts),
        )
        after = plane._row_to_resource(plane.conn.execute("SELECT * FROM resources WHERE id=?", (cluster_id,)).fetchone())
        plane._record_audit(
            actor, role, "resource.update", before["org_id"], before["project_id"],
            cluster_id, before, after, "allowed", f"rolling k8s upgrade {cur_ver} -> {target_version}", now,
        )
        plane.conn.execute("COMMIT")
        return after, {"id": job_id, "status": "queued", "from": cur_ver, "to": target_version}
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def render_tenant_addons(resource: dict) -> dict:
    """Render Cozystack/Ubicloud tenant cluster bootstrap add-ons (KubeVirt CSI StorageClass,
    host-backed CCM config, Keycloak OIDC RBAC bindings, and default-deny NetworkPolicy)."""
    org = str(resource["org_id"])
    proj = str(resource["project_id"])
    ns = cozystack_driver.tenant_namespace(org, proj)
    kname = cozystack_driver._k8s_name(resource["id"])
    infra_sc = str((resource.get("spec") or {}).get("storageClass") or "longhorn")
    docs = [
        {
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {
                "name": "swirl-block",
                "annotations": {"storageclass.kubernetes.io/is-default-class": "true"},
                "labels": {"app.kubernetes.io/managed-by": "swirl-cloud-control-plane"},
            },
            "provisioner": "csi.kubevirt.io",
            "allowVolumeExpansion": True,
            "volumeBindingMode": "WaitForFirstConsumer",
            "parameters": {
                "infraStorageClassName": infra_sc,
                "bus": "scsi",
            },
        },
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "swirl-cloud-ccm-config",
                "namespace": "kube-system",
                "labels": {"app.kubernetes.io/managed-by": "swirl-cloud-control-plane"},
            },
            "data": {
                "infraNamespace": ns,
                "clusterName": kname,
                "loadBalancerMode": "host-metallb-delegation",
                "orgId": org,
                "projectId": proj,
            },
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": f"swirl-oidc-{org}-admins"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [{"kind": "Group", "apiGroup": "rbac.authorization.k8s.io", "name": f"{org}-admins"}],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": f"swirl-oidc-{org}-developers"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "edit"},
            "subjects": [{"kind": "Group", "apiGroup": "rbac.authorization.k8s.io", "name": f"{org}-developers"}],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": f"swirl-oidc-{org}-viewers"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "view"},
            "subjects": [{"kind": "Group", "apiGroup": "rbac.authorization.k8s.io", "name": f"{org}-viewers"}],
        },
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {
                "name": "default-deny-ingress",
                "namespace": "default",
                "labels": {"app.kubernetes.io/managed-by": "swirl-cloud-control-plane"},
            },
            "spec": {"podSelector": {}, "policyTypes": ["Ingress"]},
        },
    ]
    yaml_text = "\n---\n".join(cozystack_driver._dump_doc(d) for d in docs) + "\n"
    return {
        "cluster_id": resource["id"],
        "cluster": resource["name"],
        "infra_namespace": ns,
        "addons": ["kubevirt-csi-storageclass", "swirl-cloud-ccm-config", "keycloak-oidc-rbac", "default-deny-netpol"],
        "manifests": docs,
        "yaml": yaml_text,
        "apply_command": f"kubectl --kubeconfig {resource['name']}-oidc-kubeconfig.yaml apply -f {resource['name']}-addons.yaml",
    }
