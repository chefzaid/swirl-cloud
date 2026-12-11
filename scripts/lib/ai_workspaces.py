#!/usr/bin/env python3
"""Data-work JupyterHub (BSD-3-Clause) Notebook Workspace compiler with Keycloak OIDC,
Vault credential mounts, strict egress NetworkPolicy, and idle culling (TODO §58).
"""

from __future__ import annotations

import pathlib
import re
import sys

LIB_DIR = pathlib.Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import cloud_control_plane as cp  # noqa: E402

WORKSPACE_SIZES = {
    "nb-cpu-small": {"cpu": "2", "memory": "4Gi", "gpus": 0},
    "nb-cpu-large": {"cpu": "4", "memory": "16Gi", "gpus": 0},
    "nb-gpu-l4": {"cpu": "4", "memory": "16Gi", "gpus": 1},
    "nb-gpu-l40s": {"cpu": "8", "memory": "32Gi", "gpus": 1},
}

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
CIDR_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$")


class WorkspaceError(ValueError):
    """Raised when a notebook workspace request violates size, egress, or security rules."""


def compile_notebook_workspace(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    project_id: str,
    username: str,
    size: str = "nb-cpu-small",
    image: str = "registry.eu.internal/swirl/jupyter-scipy@sha256:" + "0" * 64,
    idle_cull_minutes: int = 30,
    egress_allow_cidrs: list[str] | None = None,
    mount_bucket: str | None = None,
    mount_postgres: str | None = None,
    keycloak_issuer_url: str = "https://auth.example.eu/realms/swirl",
) -> dict:
    """Compile a hardened JupyterHub notebook workspace bound to project Vault secrets and egress allowlist."""
    if not SLUG_RE.match(username):
        raise WorkspaceError(f"Invalid username slug {username!r}")
    if size not in WORKSPACE_SIZES:
        raise WorkspaceError(f"Unknown workspace size {size!r}; choose from {sorted(WORKSPACE_SIZES)}")
    if "@sha256:" not in image:
        raise WorkspaceError("Workspace image must be pinned by @sha256 digest")
    if not (5 <= int(idle_cull_minutes) <= 240):
        raise WorkspaceError("idle_cull_minutes must be between 5 and 240")

    spec = WORKSPACE_SIZES[size]
    if spec["gpus"] > 0:
        quota = plane.get_quota(org_id, project_id)
        if spec["gpus"] > int(quota["limits"].get("gpus", 0)):
            raise cp.QuotaExceededError("Requested GPU workspace exceeds project GPU quota")

    allow_cidrs = list(egress_allow_cidrs or [])
    for c in allow_cidrs:
        if c == "0.0.0.0/0":
            raise WorkspaceError("Wildcard 0.0.0.0/0 egress is forbidden for data-work notebooks; specify explicit allowlist CIDRs")
        if not CIDR_RE.match(c):
            raise WorkspaceError(f"Invalid egress CIDR {c!r}")

    ns = f"tenant-{org_id}-{project_id}"
    ws_name = f"nb-{username}"
    resources_limits: dict[str, object] = {"cpu": spec["cpu"], "memory": spec["memory"]}
    if spec["gpus"] > 0:
        resources_limits["nvidia.com/gpu"] = spec["gpus"]

    secret_data = []
    if mount_bucket:
        secret_data.extend([
            {"secretKey": "S3_ACCESS_KEY", "remoteRef": {"key": f"tenants/{org_id}/{project_id}/buckets/{mount_bucket}", "property": "access_key"}},
            {"secretKey": "S3_SECRET_KEY", "remoteRef": {"key": f"tenants/{org_id}/{project_id}/buckets/{mount_bucket}", "property": "secret_key"}},
        ])
    if mount_postgres:
        secret_data.append(
            {"secretKey": "DATABASE_URL", "remoteRef": {"key": f"tenants/{org_id}/{project_id}/postgres/{mount_postgres}", "property": "uri"}}
        )

    manifests: list[dict] = []
    if secret_data:
        manifests.append({
            "apiVersion": "external-secrets.io/v1beta1",
            "kind": "ExternalSecret",
            "metadata": {"name": f"{ws_name}-creds", "namespace": ns},
            "spec": {
                "refreshInterval": "1h",
                "secretStoreRef": {"name": "vault-backend", "kind": "ClusterSecretStore"},
                "target": {"name": f"{ws_name}-creds", "creationPolicy": "Owner"},
                "data": secret_data,
            },
        })

    egress_rules: list[dict] = [
        # DNS + intra-project data stores only by default
        {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}], "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
        {"to": [{"podSelector": {}}]},
    ]
    for cidr in allow_cidrs:
        egress_rules.append({"to": [{"ipBlock": {"cidr": cidr}}], "ports": [{"protocol": "TCP", "port": 443}]})

    manifests.append({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": f"{ws_name}-egress", "namespace": ns},
        "spec": {
            "podSelector": {"matchLabels": {"swirl.cloud/workspace": ws_name}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "jupyterhub-proxy"}}}], "ports": [{"protocol": "TCP", "port": 8888}]}],
            "egress": egress_rules,
        },
    })

    env_from = [{"secretRef": {"name": f"{ws_name}-creds"}}] if secret_data else []
    manifests.append({
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {
            "name": ws_name,
            "namespace": ns,
            "labels": {"swirl.cloud/workspace": ws_name, "swirl.cloud/size": size},
        },
        "spec": {
            "serviceName": ws_name,
            "replicas": 1,
            "selector": {"matchLabels": {"swirl.cloud/workspace": ws_name}},
            "template": {
                "metadata": {"labels": {"swirl.cloud/workspace": ws_name}},
                "spec": {
                    "automountServiceAccountToken": False,
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "fsGroup": 1000, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [
                        {
                            "name": "notebook",
                            "image": image,
                            "ports": [{"containerPort": 8888}],
                            "env": [
                                {"name": "JUPYTERHUB_OIDC_ISSUER", "value": keycloak_issuer_url},
                                {"name": "JUPYTER_IDLE_CULL_SECONDS", "value": str(int(idle_cull_minutes) * 60)},
                            ],
                            "envFrom": env_from,
                            "resources": {"limits": resources_limits, "requests": {"cpu": "500m", "memory": "1Gi"}},
                            "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                        }
                    ],
                },
            },
        },
    })

    return {
        "workspace": ws_name,
        "namespace": ns,
        "size": size,
        "gpus": spec["gpus"],
        "idleCullMinutes": int(idle_cull_minutes),
        "manifests": manifests,
    }
