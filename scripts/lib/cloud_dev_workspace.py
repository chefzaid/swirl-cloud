#!/usr/bin/env python3
"""Cloud Development Environment (code-server / Coder) golden-path compiler (TODO §45).

Compiles a per-developer browser/IDE workspace into PSS-restricted Kubernetes
manifests (`StatefulSet`, `Service`, Vault `ExternalSecret`, strict egress
`NetworkPolicy`) with Keycloak OIDC gate, bounded CPU/RAM quotas, and automatic
idle shutdown so new developers are productive on day one without local setup.
"""

from __future__ import annotations

import re

SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,40}[a-z0-9])?$")
DEFAULT_IMAGE = "ghcr.io/swirl-cloud/code-server:4.96.2@sha256:0000000000000000000000000000000000000000000000000000000000008443"

WORKSPACE_SIZES = {
    "small": {"cpu": "2", "memory": "4Gi", "storage": "20Gi"},
    "medium": {"cpu": "4", "memory": "8Gi", "storage": "50Gi"},
    "large": {"cpu": "8", "memory": "16Gi", "storage": "100Gi"},
}


class DevWorkspaceError(ValueError):
    pass


def _slug(value: str, label: str) -> str:
    if not isinstance(value, str) or not SLUG_RE.match(value):
        raise DevWorkspaceError(f"Invalid {label}: {value!r}")
    return value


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
    org = _slug(org, "org")
    project = _slug(project, "project")
    developer = _slug(developer, "developer")
    if size not in WORKSPACE_SIZES:
        raise DevWorkspaceError(f"Unknown workspace size {size!r}; allowed: {sorted(WORKSPACE_SIZES)}")
    if not isinstance(repo_url, str) or not repo_url.startswith("https://"):
        raise DevWorkspaceError("repo_url must use https://")
    if not (5 <= int(idle_timeout_minutes) <= 480):
        raise DevWorkspaceError("idle_timeout_minutes must be between 5 and 480")
    if "@sha256:" not in image:
        raise DevWorkspaceError("Workspace container image must be pinned by @sha256 digest")

    for cidr in allowed_egress_cidrs or []:
        if cidr in ("0.0.0.0/0", "::/0"):
            raise DevWorkspaceError("Dev workspace egress allowlist may not use 0.0.0.0/0 or ::/0")

    ns = f"tenant-{org}-{project}"
    ws_name = f"cde-{developer}"
    sz = WORKSPACE_SIZES[size]
    secret_name = f"{ws_name}-env"
    secret_path = vault_secret_path or f"cloud/{org}/{project}/workspaces/{developer}"

    labels = {
        "app.kubernetes.io/name": "swirl-dev-workspace",
        "app.kubernetes.io/instance": ws_name,
        "swirl-cloud.io/org": org,
        "swirl-cloud.io/project": project,
        "swirl-cloud.io/developer": developer,
    }

    external_secret = {
        "apiVersion": "external-secrets.io/v1beta1",
        "kind": "ExternalSecret",
        "metadata": {"name": secret_name, "namespace": ns, "labels": labels},
        "spec": {
            "refreshInterval": "1h",
            "secretStoreRef": {"name": "vault-backend", "kind": "ClusterSecretStore"},
            "target": {"name": secret_name, "creationPolicy": "Owner"},
            "dataFrom": [{"extract": {"key": secret_path}}],
        },
    }

    stateful_set = {
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {
            "name": ws_name,
            "namespace": ns,
            "labels": labels,
            "annotations": {
                "swirl-cloud.io/idle-timeout-minutes": str(int(idle_timeout_minutes)),
                "swirl-cloud.io/keycloak-oidc-required": "true",
                "swirl-cloud.io/repo-url": repo_url,
            },
        },
        "spec": {
            "serviceName": ws_name,
            "replicas": 1,
            "selector": {"matchLabels": {"app.kubernetes.io/instance": ws_name}},
            "template": {
                "metadata": {"labels": labels},
                "spec": {
                    "automountServiceAccountToken": False,
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 1000,
                        "fsGroup": 1000,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [
                        {
                            "name": "code-server",
                            "image": image,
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
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]},
                            },
                            "volumeMounts": [
                                {"name": "workspace", "mountPath": "/home/coder/project"},
                                {"name": "tmp", "mountPath": "/tmp"},
                            ],
                        }
                    ],
                    "volumes": [
                        {"name": "tmp", "emptyDir": {"sizeLimit": "2Gi"}},
                    ],
                },
            },
            "volumeClaimTemplates": [
                {
                    "metadata": {"name": "workspace"},
                    "spec": {
                        "accessModes": ["ReadWriteOnce"],
                        "storageClassName": storage_class,
                        "resources": {"requests": {"storage": sz["storage"]}},
                    },
                }
            ],
        },
    }

    service = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": ws_name, "namespace": ns, "labels": labels},
        "spec": {
            "type": "ClusterIP",
            "selector": {"app.kubernetes.io/instance": ws_name},
            "ports": [{"name": "http", "port": 8080, "targetPort": 8080, "protocol": "TCP"}],
        },
    }

    egress_rules = [
        {
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}],
            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
        },
        {
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "infra"}}}],
            "ports": [{"protocol": "TCP", "port": 443}],
        },
    ]
    for cidr in allowed_egress_cidrs or []:
        egress_rules.append({"to": [{"ipBlock": {"cidr": cidr}}], "ports": [{"protocol": "TCP", "port": 443}]})

    netpol = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": f"{ws_name}-netpol", "namespace": ns, "labels": labels},
        "spec": {
            "podSelector": {"matchLabels": {"app.kubernetes.io/instance": ws_name}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [
                {
                    "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "infra"}}}],
                    "ports": [{"protocol": "TCP", "port": 8080}],
                }
            ],
            "egress": egress_rules,
        },
    }

    return [external_secret, stateful_set, service, netpol]
