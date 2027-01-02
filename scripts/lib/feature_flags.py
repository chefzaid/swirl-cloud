#!/usr/bin/env python3
"""Claimable Feature Flags (Unleash) project environment compiler and audit logger (TODO §35 / ADR 0062).

Maps an application's installation environments (`int`/`uat`/`prod` or custom
topologies) onto Unleash project environments, renders Vault ExternalSecret
manifests for per-environment SDK keys, and produces structured change records
for every flag toggle.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

import cloud_validation as cv

DNS_LABEL_RE = cv.DNS_LABEL_RE
FLAG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,80}\Z")


class FeatureFlagError(ValueError):
    """Raised when feature-flag project or toggle specifications are invalid."""


def _build_flag_env_binding(app: str, env_name: str, url: str) -> tuple[dict, dict]:
    if not DNS_LABEL_RE.fullmatch(env_name):
        raise FeatureFlagError(f"Invalid environment name {env_name!r}")
    vault_path, ns, sec_name = f"apps/{app}/{env_name}/feature-flags", f"apps-{app}-{env_name}", f"{app}-feature-flags"
    binding = {"environment": env_name, "unleashEnvironment": f"{app}-{env_name}", "vaultPath": vault_path, "sdkApiUrl": url, "evaluationMode": "local-in-memory"}
    ext_secret = {
        "apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret",
        "metadata": {
            "name": sec_name, "namespace": ns,
            "labels": {"app.kubernetes.io/name": app, "app.kubernetes.io/managed-by": "swirl-feature-flags", "swirl.cloud/environment": env_name},
        },
        "spec": {
            "refreshInterval": "1h", "secretStoreRef": {"kind": "ClusterSecretStore", "name": f"vault-backend-{env_name}"},
            "target": {"name": sec_name, "creationPolicy": "Owner"}, "dataFrom": [{"extract": {"key": vault_path}}],
        },
    }
    return binding, ext_secret


def compile_feature_flag_claim(
    *, app_name: str, environments: list[str] | None = None, unleash_url: str = "http://unleash.infra.svc.cluster.local:4242/api",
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
    envs = [str(env).strip().lower() for env in list(environments or ["int", "uat", "prod"])]
    if not envs or len(set(envs)) != len(envs):
        raise FeatureFlagError("environments must be a non-empty list of unique environment names")
    pairs = [_build_flag_env_binding(app, e, url) for e in envs]
    return {
        "provider": "unleash", "licence": "Apache-2.0", "projectId": app,
        "environments": [b for b, _ in pairs], "externalSecrets": [s for _, s in pairs],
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
        "timestamp": cv.utc_now_iso(),
        "actor": str(actor).strip(),
        "project": str(project).strip(),
        "environment": str(environment).strip(),
        "flag": str(flag_name).strip(),
        "before": {"enabled": bool(before_enabled)},
        "after": {"enabled": bool(after_enabled), "rollout_percent": pct},
        "reason": str(reason).strip(),
    }
