#!/usr/bin/env python3
"""Installation-chosen custom deployment environment topology validator (TODO §52).

Replaces fixed `int`/`uat`/`prod` assumptions with declarative environment lists
where behavior follows the environment `kind` (`development`, `testing`, `staging`,
`production`, `preview`) rather than its DNS name, preserving default `int`/`uat`/`prod`
backward compatibility while admitting topologies like `dev -> qa -> staging -> prod`.
"""

from __future__ import annotations

import re

DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\Z")
KINDS = frozenset({"development", "testing", "staging", "production"})
ALL_KINDS = KINDS | {"preview"}
RESERVED_PLATFORM_NAMESPACES = frozenset({
    "default", "infra", "corp", "host-agents", "kube-system", "kube-public",
    "kube-node-lease", "longhorn-system", "trivy-system", "gitlab-runners",
    "cert-manager", "monitoring", "ingress-nginx", "argocd", "cnpg-system", "velero",
})

DEFAULT_ENVIRONMENTS = [
    {"name": "int", "kind": "development", "namespace": "apps-int", "target": "local"},
    {"name": "uat", "kind": "staging", "namespace": "apps-uat", "target": "local"},
    {"name": "prod", "kind": "production", "namespace": "apps", "target": "local"},
]


class CustomEnvironmentError(ValueError):
    pass


def _validate_env_namespace(name: str, kind: str, entry: dict, seen_namespaces: set[str]) -> str:
    # Preserve legacy default namespaces for int/uat/prod; derive deterministic namespace otherwise
    default_ns = "apps" if (name == "prod" and kind == "production") else f"apps-{name}"
    namespace = str(entry.get("namespace") or default_ns).strip()
    if not DNS_LABEL_RE.fullmatch(namespace):
        raise CustomEnvironmentError(f"Invalid namespace {namespace!r} for environment {name!r}")
    if namespace in RESERVED_PLATFORM_NAMESPACES:
        raise CustomEnvironmentError(
            f"Namespace {namespace!r} is reserved for platform infrastructure and cannot be assigned to environment {name!r}"
        )
    if namespace in seen_namespaces:
        raise CustomEnvironmentError(
            f"Duplicate namespace {namespace!r}: each deployment environment must have an isolated namespace"
        )
    seen_namespaces.add(namespace)
    return namespace


def _validate_single_environment(
    idx: int,
    entry: dict,
    seen: set[str],
    seen_namespaces: set[str],
) -> dict:
    if not isinstance(entry, dict):
        raise CustomEnvironmentError(f"Environment entry at index {idx} must be a mapping")
    name = str(entry.get("name", "")).strip()
    kind = str(entry.get("kind", "")).strip().lower()
    target = str(entry.get("target", "local")).strip()
    if not DNS_LABEL_RE.fullmatch(name):
        raise CustomEnvironmentError(f"Environment name {name!r} must be a valid lowercase DNS label")
    if name in seen:
        raise CustomEnvironmentError(f"Duplicate environment name {name!r}")
    if kind not in KINDS:
        raise CustomEnvironmentError(
            f"Environment {name!r} has invalid kind {kind!r}; expected one of {sorted(KINDS)}"
        )
    seen.add(name)

    namespace = _validate_env_namespace(name, kind, entry, seen_namespaces)
    return {
        "name": name,
        "kind": kind,
        "order": idx,
        "namespace": namespace,
        "target": target,
        "behavior": behavior_for_kind(kind),
    }


def validate_environment_topology(environments: list[dict] | None = None) -> list[dict]:
    """Validate an ordered list of installation environments (at least one `production`)."""
    raw = DEFAULT_ENVIRONMENTS if environments is None else environments
    if not raw:
        raise CustomEnvironmentError("At least one deployment environment is required")

    seen: set[str] = set()
    seen_namespaces: set[str] = set()
    validated = [_validate_single_environment(idx, entry, seen, seen_namespaces) for idx, entry in enumerate(raw)]

    if not any(env["kind"] == "production" for env in validated):
        raise CustomEnvironmentError("Topology must include at least one environment of kind 'production'")

    # Production environments must come after non-production environments in promotion order
    seen_prod = False
    for env in validated:
        if env["kind"] == "production":
            seen_prod = True
        elif seen_prod:
            raise CustomEnvironmentError(
                f"Non-production environment {env['name']!r} cannot follow a production environment in promotion order"
            )

    return validated


def behavior_for_kind(kind: str) -> dict:
    """Derive platform behavior strictly from environment kind, never from name."""
    k = str(kind).strip().lower()
    if k not in ALL_KINDS:
        raise CustomEnvironmentError(f"Unknown environment kind {kind!r}")
    is_prod = k == "production"
    return {
        "gitlab_tier": "production" if is_prod else ("staging" if k == "staging" else ("testing" if k == "testing" else "development")),
        "priority_class": "production" if is_prod else ("preproduction" if k == "staging" else "integration"),
        "protected_release_runner": is_prod,
        "require_release_promotion": k in ("staging", "production"),
        "mail_catcher_enabled": not is_prod,
        "trace_sample_rate": 0.1 if is_prod else 1.0,
        "require_test_data_masking": not is_prod,
    }


def validate_promotion_step(
    topology: list[dict],
    *,
    target_env: str,
    completed_envs: set[str] | list[str],
    app_environments: list[str] | None = None,
) -> dict:
    """Verify a release may promote into target_env without skipping prior stages."""
    if isinstance(completed_envs, (str, bytes)):
        raise CustomEnvironmentError("completed_envs must be a list or set of environment names, not a string")
    if app_environments is not None and isinstance(app_environments, (str, bytes)):
        raise CustomEnvironmentError("app_environments must be a list or set of environment names, not a string")
    active_list = [
        e for e in topology
        if app_environments is None or e["name"] in set(app_environments)
    ]
    names = [e["name"] for e in active_list]
    if target_env not in names:
        raise CustomEnvironmentError(f"Target environment {target_env!r} is not enabled for this application")

    target_idx = names.index(target_env)
    done = set(completed_envs)
    missing_prior = [n for n in names[:target_idx] if n not in done]
    if missing_prior:
        raise CustomEnvironmentError(
            f"Cannot promote to {target_env!r} before completing prior environment(s): {', '.join(missing_prior)}"
        )
    return {
        "allowed": True,
        "target_env": target_env,
        "kind": active_list[target_idx]["kind"],
        "namespace": active_list[target_idx]["namespace"],
    }
