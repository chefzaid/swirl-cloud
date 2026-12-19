#!/usr/bin/env python3
"""Data-work JupyterHub (BSD-3-Clause) Notebook Workspace compiler with Keycloak OIDC,
Vault credential mounts, strict egress NetworkPolicy, and idle culling (TODO §58).
"""

from __future__ import annotations

import ipaddress
import pathlib
import re
import sys
from urllib.parse import urlparse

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

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}\Z")
DIGEST_IMAGE_RE = re.compile(r"^[^\s\x00-\x1f]+@sha256:[0-9a-f]{64}\Z")
_CLUSTER_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)
_CLUSTER_PRIVATE_V6_NETS = (
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
)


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
    if not isinstance(image, str) or not DIGEST_IMAGE_RE.fullmatch(image):
        raise WorkspaceError("Workspace image must be pinned by a valid 64-hex @sha256 digest without whitespace")
    if isinstance(idle_cull_minutes, bool) or not (5 <= int(idle_cull_minutes) <= 240):
        raise WorkspaceError("idle_cull_minutes must be between 5 and 240")
    raw_issuer = str(keycloak_issuer_url or "").strip() if isinstance(keycloak_issuer_url, str) else ""
    parsed_issuer = urlparse(raw_issuer)
    if (
        parsed_issuer.scheme != "https"
        or not parsed_issuer.hostname
        or parsed_issuer.username is not None
        or parsed_issuer.password is not None
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_issuer)
    ):
        raise WorkspaceError("keycloak_issuer_url must be a credential-free https:// URL with a valid hostname")
    keycloak_issuer_url = raw_issuer

    spec = WORKSPACE_SIZES[size]
    if spec["gpus"] > 0:
        quota = plane.get_quota(org_id, project_id)
        if spec["gpus"] > int(quota["limits"].get("gpus", 0)):
            raise cp.QuotaExceededError("Requested GPU workspace exceeds project GPU quota")

    if egress_allow_cidrs is not None and not isinstance(egress_allow_cidrs, (list, tuple)):
        raise WorkspaceError("egress_allow_cidrs must be a list of CIDRs")
    allow_cidrs = []
    for c in list(egress_allow_cidrs or []):
        try:
            net = ipaddress.ip_network(str(c), strict=False)
        except ValueError as exc:
            raise WorkspaceError(f"Invalid egress CIDR {c!r}: {exc}") from None
        if net.prefixlen <= 1:
            raise WorkspaceError("Wildcard 0.0.0.0/0 or split-world (/0 or /1) egress is forbidden for data-work notebooks; specify explicit allowlist CIDRs")
        if net.is_loopback or net.is_link_local or net.is_unspecified or net.is_multicast:
            raise WorkspaceError(f"Forbidden loopback/link-local egress CIDR {c!r}")
        if net.version == 4 and any(net.overlaps(priv) for priv in _CLUSTER_PRIVATE_NETS):
            raise WorkspaceError(f"Forbidden internal/private cluster egress CIDR {c!r}")
        if net.version == 6 and any(net.overlaps(priv) for priv in _CLUSTER_PRIVATE_V6_NETS):
            raise WorkspaceError(f"Forbidden internal/private IPv6 egress CIDR {c!r}")
        allow_cidrs.append(str(net))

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
            "apiVersion": "external-secrets.io/v1",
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
        {
            "to": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
            }],
            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
        },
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
                    "hostUsers": False,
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
