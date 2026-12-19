#!/usr/bin/env python3
"""Claimable Feature Flags (Unleash) project environment compiler and audit logger (TODO §35 / ADR 0062).

Maps an application's installation environments (`int`/`uat`/`prod` or custom
topologies) onto Unleash project environments, renders Vault ExternalSecret
manifests for per-environment SDK keys, and produces structured change records
for every flag toggle.
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from urllib.parse import urlparse

DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
FLAG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,80}\Z")


class FeatureFlagError(ValueError):
    """Raised when feature-flag project or toggle specifications are invalid."""


def compile_feature_flag_claim(
    *,
    app_name: str,
    environments: list[str] | None = None,
    unleash_url: str = "http://unleash.infra.svc.cluster.local:4242/api",
) -> dict:
    """Compile Unleash project/environment bindings and Vault ExternalSecrets for an application."""
    app = str(app_name or "").strip().lower()
    if not DNS_LABEL_RE.fullmatch(app):
        raise FeatureFlagError(f"Invalid application name {app!r}")
    url = str(unleash_url or "").strip()
    parsed_url = urlparse(url)
    if parsed_url.scheme not in ("http", "https") or not parsed_url.hostname or any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise FeatureFlagError(f"Invalid unleash_url {unleash_url!r}")
    if environments is not None and not isinstance(environments, (list, tuple)):
        raise FeatureFlagError("environments must be a list of environment names")
    raw_envs = list(environments or ["int", "uat", "prod"])
    envs = [str(env).strip().lower() for env in raw_envs]
    if not envs or len(set(envs)) != len(envs):
        raise FeatureFlagError("environments must be a non-empty list of unique environment names")

    bindings = []
    external_secrets = []
    for e in envs:
        if not DNS_LABEL_RE.fullmatch(e):
            raise FeatureFlagError(f"Invalid environment name {e!r}")
        vault_path = f"apps/{app}/{e}/feature-flags"
        ns = f"apps-{app}-{e}"
        sec_name = f"{app}-feature-flags"
        bindings.append({
            "environment": e,
            "unleashEnvironment": f"{app}-{e}",
            "vaultPath": vault_path,
            "sdkApiUrl": url,
            "evaluationMode": "local-in-memory",
        })
        external_secrets.append({
            "apiVersion": "external-secrets.io/v1",
            "kind": "ExternalSecret",
            "metadata": {
                "name": sec_name,
                "namespace": ns,
                "labels": {
                    "app.kubernetes.io/name": app,
                    "app.kubernetes.io/managed-by": "swirl-feature-flags",
                    "swirl.cloud/environment": e,
                },
            },
            "spec": {
                "refreshInterval": "1h",
                "secretStoreRef": {"kind": "ClusterSecretStore", "name": f"vault-backend-{e}"},
                "target": {"name": sec_name, "creationPolicy": "Owner"},
                "dataFrom": [{"extract": {"key": vault_path}}],
            },
        })

    return {
        "provider": "unleash",
        "licence": "Apache-2.0",
        "projectId": app,
        "environments": bindings,
        "externalSecrets": external_secrets,
    }


def record_flag_change(
    *,
    actor: str,
    project: str,
    environment: str,
    flag_name: str,
    before_enabled: bool,
    after_enabled: bool,
    rollout_percent: int = 100,
    reason: str = "",
) -> dict:
    """Create a structured change-management audit record for a feature-flag toggle (§46)."""
    if not str(actor or "").strip():
        raise FeatureFlagError("actor is required for feature-flag change records")
    if not FLAG_NAME_RE.fullmatch(str(flag_name or "").strip()):
        raise FeatureFlagError(f"Invalid feature flag name {flag_name!r}")
    if isinstance(rollout_percent, bool):
        raise FeatureFlagError("rollout_percent must be an integer in 0..100, not bool")
    pct = int(rollout_percent)
    if pct < 0 or pct > 100:
        raise FeatureFlagError(f"rollout_percent must be 0..100, got {pct}")
    if str(environment or "").strip().lower() in ("prod", "production") and not str(reason or "").strip():
        raise FeatureFlagError("Production feature-flag changes require a non-empty reason")
    return {
        "kind": "change_record",
        "action": "feature_flag.toggle",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "actor": str(actor).strip(),
        "project": str(project).strip(),
        "environment": str(environment).strip(),
        "flag": str(flag_name).strip(),
        "before": {"enabled": bool(before_enabled)},
        "after": {"enabled": bool(after_enabled), "rollout_percent": pct},
        "reason": str(reason).strip(),
    }
