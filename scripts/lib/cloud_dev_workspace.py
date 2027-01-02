#!/usr/bin/env python3
"""Cloud Development Environment (code-server / Coder) golden-path compiler (TODO §45).

Compiles a per-developer browser/IDE workspace into PSS-restricted Kubernetes
manifests (`StatefulSet`, `Service`, Vault `ExternalSecret`, strict egress
`NetworkPolicy`) with Keycloak OIDC gate, bounded CPU/RAM quotas, and automatic
idle shutdown so new developers are productive on day one without local setup.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

import cloud_validation as cv

_VAULT_SEG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}\Z")
_DIGEST_IMAGE_RE = cv.DIGEST_IMAGE_RE

DEFAULT_IMAGE = "ghcr.io/swirl-cloud/code-server:4.96.2@sha256:0000000000000000000000000000000000000000000000000000000000008443"

WORKSPACE_SIZES = {
    "small": {"cpu": "2", "memory": "4Gi", "storage": "20Gi"},
    "medium": {"cpu": "4", "memory": "8Gi", "storage": "50Gi"},
    "large": {"cpu": "8", "memory": "16Gi", "storage": "100Gi"},
}


class DevWorkspaceError(ValueError):
    pass


def _slug(value: str, label: str) -> str:
    return cv.validate_slug(value, label, max_length=42, error_cls=DevWorkspaceError)


def _validate_workspace_egress(allowed_egress_cidrs: list[str] | None) -> list[str]:
    return cv.validate_public_egress_cidrs(allowed_egress_cidrs, label="Dev workspace egress allowlist", error_cls=DevWorkspaceError)


def _validate_workspace_vault_path(org: str, project: str, developer: str, vault_secret_path: str) -> str:
    secret_path = str(vault_secret_path or f"cloud/{org}/{project}/workspaces/{developer}").strip()
    segs = secret_path.split("/")
    if (
        len(segs) < 4 or segs[0] != "cloud" or segs[1] != org or segs[2] != project
        or any(not _VAULT_SEG_RE.fullmatch(s) or s in (".", "..") for s in segs[3:])
    ):
        raise DevWorkspaceError(f"vault_secret_path {secret_path!r} must stay strictly under 'cloud/{org}/{project}/'")
    return secret_path


def _build_workspace_statefulset(
    *, ws_name: str, ns: str, labels: dict, repo_url: str, idle_timeout_minutes: int,
    image: str, secret_name: str, sz: dict, storage_class: str,
) -> dict:
    return {
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {
            "name": ws_name, "namespace": ns, "labels": labels,
            "annotations": {
                "swirl-cloud.io/idle-timeout-minutes": str(int(idle_timeout_minutes)),
                "swirl-cloud.io/keycloak-oidc-required": "true",
                "swirl-cloud.io/repo-url": repo_url,
            },
        },
        "spec": {
            "serviceName": ws_name, "replicas": 1,
            "selector": {"matchLabels": {"app.kubernetes.io/instance": ws_name}},
            "template": {
                "metadata": {"labels": labels},
                "spec": {
                    "automountServiceAccountToken": False, "hostUsers": False,
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "fsGroup": 1000, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "code-server", "image": image,
                        "ports": [{"name": "http", "containerPort": 8080, "protocol": "TCP"}],
                        "env": [
                            {"name": "SWIRL_REPO_URL", "value": repo_url},
                            {"name": "SWIRL_IDLE_TIMEOUT_MINUTES", "value": str(int(idle_timeout_minutes))},
                            {"name": "AUTH", "value": "none"},  # Enforced by Keycloak OAuth2 Proxy
                        ],
                        "envFrom": [{"secretRef": {"name": secret_name}}],
                        "resources": {
                            "requests": {"cpu": sz["cpu"], "memory": sz["memory"]},
                            "limits": {"cpu": sz["cpu"], "memory": sz["memory"]},
                        },
                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                        "volumeMounts": [
                            {"name": "workspace", "mountPath": "/home/coder/project"},
                            {"name": "tmp", "mountPath": "/tmp"},
                        ],
                    }],
                    "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "2Gi"}}],
                },
            },
            "volumeClaimTemplates": [{
                "metadata": {"name": "workspace"},
                "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": storage_class, "resources": {"requests": {"storage": sz["storage"]}}},
            }],
        },
    }


def _build_workspace_netpol(ws_name: str, ns: str, labels: dict, validated_cidrs: list[str]) -> dict:
    egress_rules = [
        {
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}, "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
        },
        {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "infra"}}}], "ports": [{"protocol": "TCP", "port": 443}]},
        *[{"to": [{"ipBlock": {"cidr": cidr}}], "ports": [{"protocol": "TCP", "port": 443}]} for cidr in validated_cidrs],
    ]
    return {
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": f"{ws_name}-netpol", "namespace": ns, "labels": labels},
        "spec": {
            "podSelector": {"matchLabels": {"app.kubernetes.io/instance": ws_name}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [{
                "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "infra"}}, "podSelector": {"matchLabels": {"app.kubernetes.io/name": "traefik"}}}],
                "ports": [{"protocol": "TCP", "port": 8080}],
            }],
            "egress": egress_rules,
        },
    }


def _validate_dev_workspace_inputs(org, project, developer, repo_url, size, idle_timeout_minutes, image, storage_class):
    org, project, developer = _slug(org, "org"), _slug(project, "project"), _slug(developer, "developer")
    if size not in WORKSPACE_SIZES:
        raise DevWorkspaceError(f"Unknown workspace size {size!r}; allowed: {sorted(WORKSPACE_SIZES)}")
    if not isinstance(repo_url, str) or not repo_url.startswith("https://") or any(ord(c) < 32 or ord(c) == 127 for c in repo_url):
        raise DevWorkspaceError("repo_url must use https:// without control characters")
    parsed_repo = urlparse(repo_url)
    if not parsed_repo.hostname or parsed_repo.username or parsed_repo.password:
        raise DevWorkspaceError("repo_url must be a credential-free https:// URL")
    if isinstance(idle_timeout_minutes, bool) or not (5 <= int(idle_timeout_minutes) <= 480):
        raise DevWorkspaceError("idle_timeout_minutes must be between 5 and 480")
    cv.validate_digest_image(image, label="Workspace container image", error_cls=DevWorkspaceError)
    return org, project, developer, cv.validate_slug(storage_class, "storage_class", error_cls=DevWorkspaceError)


def compile_dev_workspace(
    *,
    org: str,
    project: str,
    developer: str,
    repo_url: str,
    size: str = "medium",
    idle_timeout_minutes: int = 30,
    allowed_egress_cidrs: list[str] | None = None,
    vault_secret_path: str = "",
    storage_class: str = "longhorn",
    image: str = DEFAULT_IMAGE,
) -> list[dict]:
    """Compile a hardened, idle-culled cloud dev workspace for a developer."""
    org, project, developer, storage_class = _validate_dev_workspace_inputs(
        org, project, developer, repo_url, size, idle_timeout_minutes, image, storage_class,
    )
    validated_cidrs = _validate_workspace_egress(allowed_egress_cidrs)
    secret_path = _validate_workspace_vault_path(org, project, developer, vault_secret_path)
    ns, ws_name = f"tenant-{org}-{project}", f"cde-{developer}"
    secret_name = f"{ws_name}-env"
    labels = {
        "app.kubernetes.io/name": "swirl-dev-workspace", "app.kubernetes.io/instance": ws_name,
        "app.kubernetes.io/managed-by": "swirl-cloud-control-plane",
        "swirl-cloud.io/org": org, "swirl-cloud.io/project": project, "swirl-cloud.io/developer": developer,
    }
    external_secret = {
        "apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret",
        "metadata": {"name": secret_name, "namespace": ns, "labels": labels},
        "spec": {
            "refreshInterval": "1h", "secretStoreRef": {"name": "vault-backend", "kind": "ClusterSecretStore"},
            "target": {"name": secret_name, "creationPolicy": "Owner"},
            "dataFrom": [{"extract": {"key": secret_path}}],
        },
    }
    stateful_set = _build_workspace_statefulset(
        ws_name=ws_name, ns=ns, labels=labels, repo_url=repo_url, idle_timeout_minutes=idle_timeout_minutes,
        image=image, secret_name=secret_name, sz=WORKSPACE_SIZES[size], storage_class=storage_class,
    )
    service = {
        "apiVersion": "v1", "kind": "Service", "metadata": {"name": ws_name, "namespace": ns, "labels": labels},
        "spec": {"type": "ClusterIP", "selector": {"app.kubernetes.io/instance": ws_name}, "ports": [{"name": "http", "port": 8080, "targetPort": 8080, "protocol": "TCP"}]},
    }
    return [external_secret, stateful_set, service, _build_workspace_netpol(ws_name, ns, labels, validated_cidrs)]
