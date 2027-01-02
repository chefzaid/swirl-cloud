#!/usr/bin/env python3
"""Data-work JupyterHub (BSD-3-Clause) Notebook Workspace compiler with Keycloak OIDC,
Vault credential mounts, strict egress NetworkPolicy, and idle culling (TODO §58).
"""

from __future__ import annotations

import pathlib
import re
import sys
from urllib.parse import urlparse

LIB_DIR = pathlib.Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import cloud_control_plane as cp  # noqa: E402
import cloud_validation as cv  # noqa: E402

WORKSPACE_SIZES = {
    "nb-cpu-small": {"cpu": "2", "memory": "4Gi", "gpus": 0},
    "nb-cpu-large": {"cpu": "4", "memory": "16Gi", "gpus": 0},
    "nb-gpu-l4": {"cpu": "4", "memory": "16Gi", "gpus": 1},
    "nb-gpu-l40s": {"cpu": "8", "memory": "32Gi", "gpus": 1},
}

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}\Z")
DIGEST_IMAGE_RE = cv.DIGEST_IMAGE_RE


class WorkspaceError(ValueError):
    """Raised when a notebook workspace request violates size, egress, or security rules."""


def _build_notebook_manifests(
    *, ws_name: str, ns: str, size: str, spec: dict, image: str,
    idle_cull_minutes: int, keycloak_issuer_url: str,
    allow_cidrs: list[str], secret_data: list[dict],
) -> list[dict]:
    resources_limits: dict[str, object] = {"cpu": spec["cpu"], "memory": spec["memory"]}
    if spec["gpus"] > 0:
        resources_limits["nvidia.com/gpu"] = spec["gpus"]
    manifests: list[dict] = []
    if secret_data:
        manifests.append({
            "apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret",
            "metadata": {"name": f"{ws_name}-creds", "namespace": ns},
            "spec": {
                "refreshInterval": "1h", "secretStoreRef": {"name": "vault-backend", "kind": "ClusterSecretStore"},
                "target": {"name": f"{ws_name}-creds", "creationPolicy": "Owner"}, "data": secret_data,
            },
        })
    egress_rules: list[dict] = [
        {
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}, "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
        },
        {"to": [{"podSelector": {}}]},
        *[{"to": [{"ipBlock": {"cidr": cidr}}], "ports": [{"protocol": "TCP", "port": 443}]} for cidr in allow_cidrs],
    ]
    manifests.append({
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": f"{ws_name}-egress", "namespace": ns},
        "spec": {
            "podSelector": {"matchLabels": {"swirl.cloud/workspace": ws_name}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "jupyterhub-proxy"}}}], "ports": [{"protocol": "TCP", "port": 8888}]}],
            "egress": egress_rules,
        },
    })
    manifests.append({
        "apiVersion": "apps/v1", "kind": "StatefulSet",
        "metadata": {"name": ws_name, "namespace": ns, "labels": {"swirl.cloud/workspace": ws_name, "swirl.cloud/size": size}},
        "spec": {
            "serviceName": ws_name, "replicas": 1,
            "selector": {"matchLabels": {"swirl.cloud/workspace": ws_name}},
            "template": {
                "metadata": {"labels": {"swirl.cloud/workspace": ws_name}},
                "spec": {
                    "automountServiceAccountToken": False, "hostUsers": False,
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "fsGroup": 1000, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "notebook", "image": image, "ports": [{"containerPort": 8888}],
                        "env": [
                            {"name": "JUPYTERHUB_OIDC_ISSUER", "value": keycloak_issuer_url},
                            {"name": "JUPYTER_IDLE_CULL_SECONDS", "value": str(int(idle_cull_minutes) * 60)},
                        ],
                        "envFrom": [{"secretRef": {"name": f"{ws_name}-creds"}}] if secret_data else [],
                        "resources": {"limits": resources_limits, "requests": {"cpu": "500m", "memory": "1Gi"}},
                        "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                    }],
                },
            },
        },
    })
    return manifests


def _validate_notebook_issuer(keycloak_issuer_url: str) -> str:
    raw_issuer = str(keycloak_issuer_url or "").strip() if isinstance(keycloak_issuer_url, str) else ""
    parsed_issuer = urlparse(raw_issuer)
    if (
        parsed_issuer.scheme != "https" or not parsed_issuer.hostname
        or parsed_issuer.username is not None or parsed_issuer.password is not None
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_issuer)
    ):
        raise WorkspaceError("keycloak_issuer_url must be a credential-free https:// URL with a valid hostname")
    return raw_issuer


def _validate_notebook_inputs(
    *,
    org_id: str,
    project_id: str,
    username: str,
    size: str,
    image: str,
    idle_cull_minutes: int,
    mount_bucket: str | None,
    mount_postgres: str | None,
    keycloak_issuer_url: str,
) -> str:
    if not SLUG_RE.fullmatch(str(org_id or "")) or not SLUG_RE.fullmatch(str(project_id or "")):
        raise WorkspaceError(f"Invalid org_id or project_id slug ({org_id!r}, {project_id!r})")
    if not SLUG_RE.fullmatch(str(username or "")):
        raise WorkspaceError(f"Invalid username slug {username!r}")
    if mount_bucket is not None and not SLUG_RE.fullmatch(str(mount_bucket)):
        raise WorkspaceError(f"Invalid mount_bucket slug {mount_bucket!r}")
    if mount_postgres is not None and not SLUG_RE.fullmatch(str(mount_postgres)):
        raise WorkspaceError(f"Invalid mount_postgres slug {mount_postgres!r}")
    if size not in WORKSPACE_SIZES:
        raise WorkspaceError(f"Unknown workspace size {size!r}; choose from {sorted(WORKSPACE_SIZES)}")
    cv.validate_digest_image(image, label="Workspace image", error_cls=WorkspaceError)
    if isinstance(idle_cull_minutes, bool) or not (5 <= int(idle_cull_minutes) <= 240):
        raise WorkspaceError("idle_cull_minutes must be between 5 and 240")
    return _validate_notebook_issuer(keycloak_issuer_url)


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
    raw_issuer = _validate_notebook_inputs(
        org_id=org_id, project_id=project_id, username=username, size=size, image=image,
        idle_cull_minutes=idle_cull_minutes, mount_bucket=mount_bucket,
        mount_postgres=mount_postgres, keycloak_issuer_url=keycloak_issuer_url,
    )

    spec = WORKSPACE_SIZES[size]
    if spec["gpus"] > 0:
        quota = plane.get_quota(org_id, project_id)
        if spec["gpus"] > int(quota["limits"].get("gpus", 0)):
            raise cp.QuotaExceededError("Requested GPU workspace exceeds project GPU quota")

    allow_cidrs = cv.validate_public_egress_cidrs(egress_allow_cidrs, label="Data-work notebook egress allowlist", error_cls=WorkspaceError)
    secret_data = []
    if mount_bucket:
        secret_data.extend([
            {"secretKey": "S3_ACCESS_KEY", "remoteRef": {"key": f"tenants/{org_id}/{project_id}/buckets/{mount_bucket}", "property": "access_key"}},
            {"secretKey": "S3_SECRET_KEY", "remoteRef": {"key": f"tenants/{org_id}/{project_id}/buckets/{mount_bucket}", "property": "secret_key"}},
        ])
    if mount_postgres:
        secret_data.append({"secretKey": "DATABASE_URL", "remoteRef": {"key": f"tenants/{org_id}/{project_id}/postgres/{mount_postgres}", "property": "uri"}})

    ns, ws_name = f"tenant-{org_id}-{project_id}", f"nb-{username}"
    return {
        "workspace": ws_name, "namespace": ns, "size": size, "gpus": spec["gpus"],
        "idleCullMinutes": int(idle_cull_minutes),
        "manifests": _build_notebook_manifests(
            ws_name=ws_name, ns=ns, size=size, spec=spec, image=image,
            idle_cull_minutes=idle_cull_minutes, keycloak_issuer_url=raw_issuer,
            allow_cidrs=allow_cidrs, secret_data=secret_data,
        ),
    }
