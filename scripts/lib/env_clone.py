#!/usr/bin/env python3
"""Temporary expiring environment clone planner with prod-masking & secret stripping (TODO §52).

Plans one-command clones of an existing environment (`int`, `uat`, `prod`) into an
expiring temporary environment (`1..30` days), reusing staged deployment waves,
stripping custom domains and production Vault secrets, and requiring SQL data
anonymization whenever `source_env == 'prod'`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re

import app_deployment_order as ado
import cloud_validation as cv

SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,30}[a-z0-9])?\Z")
DOMAIN_RE = cv.DOMAIN_RE


class EnvCloneError(ValueError):
    pass


def _validate_anonymize_sql_path(source_env: str, anonymize_sql_path: str | None) -> tuple[bool, str]:
    is_prod_source = source_env.lower() in ("prod", "production")
    clean_sql_path = str(anonymize_sql_path or "").strip()
    if is_prod_source and not clean_sql_path:
        raise EnvCloneError(
            "Cloning from 'prod' strictly requires anonymize_sql_path (GDPR Art. 5(1)(c))"
        )
    if clean_sql_path and (
        clean_sql_path.startswith("/")
        or "\\" in clean_sql_path
        or ".." in clean_sql_path.split("/")
        or any(ord(c) < 32 or ord(c) == 127 for c in clean_sql_path)
        or not clean_sql_path.endswith(".sql")
    ):
        raise EnvCloneError(
            f"anonymize_sql_path must be a clean repository-relative .sql path, got {anonymize_sql_path!r}"
        )
    return is_prod_source, clean_sql_path


def _validate_clone_inputs(
    *,
    project: str,
    source_env: str,
    clone_name: str,
    base_domain: str,
    anonymize_sql_path: str | None,
    ttl_days: int,
) -> tuple[str, bool, str]:
    for label, val in (("project", project), ("source_env", source_env), ("clone_name", clone_name)):
        if not isinstance(val, str) or not SLUG_RE.fullmatch(val):
            raise EnvCloneError(f"Invalid {label}: {val!r}")
    clean_domain = str(base_domain or "").strip().lstrip(".").lower()
    if not DOMAIN_RE.fullmatch(clean_domain):
        raise EnvCloneError(f"Invalid base_domain: {base_domain!r}")
    if clone_name == source_env:
        raise EnvCloneError("clone_name must differ from source_env")
    if isinstance(ttl_days, bool) or not (1 <= int(ttl_days) <= 30):
        raise EnvCloneError("Clone ttl_days must be between 1 and 30")
    is_prod_source, clean_sql_path = _validate_anonymize_sql_path(source_env, anonymize_sql_path)
    return clean_domain, is_prod_source, clean_sql_path


def _build_clone_steps(
    *,
    source_env: str,
    clone_name: str,
    target_ns: str,
    clone_vault_path: str,
    expires_dt: datetime,
    volumes: list[str] | None,
    databases: list[str] | None,
    is_prod_source: bool,
    clean_sql_path: str,
    start_waves: list,
) -> list[dict]:
    steps: list[dict] = [{
        "step": "create_namespace",
        "namespace": target_ns,
        "labels": {
            "swirl-cloud.io/clone-of": source_env,
            "swirl-cloud.io/expires-at": expires_dt.strftime("%Y-%m-%d"),
        },
    }]
    for vol in volumes or []:
        steps.append({
            "step": "snapshot_and_clone_volume",
            "source_pvc": vol,
            "target_pvc": f"{vol}-{clone_name}",
            "target_namespace": target_ns,
        })
    for db in databases or []:
        target_db = f"{db}_{clone_name.replace('-', '_')}"
        steps.append({
            "step": "copy_database",
            "source_db": db,
            "target_db": target_db,
            "credentials_vault_path": f"{clone_vault_path}/db/{db}",
        })
        if is_prod_source:
            steps.append({
                "step": "anonymize_database",
                "target_db": target_db,
                "sql_path": clean_sql_path,
                "verify_zero_unmasked_pii": True,
            })
    steps.append({
        "step": "deploy_staged_waves",
        "target_namespace": target_ns,
        "waves": start_waves,
    })
    return steps


def plan_environment_clone(
    *,
    project: str,
    source_env: str,
    clone_name: str,
    base_domain: str,
    services: list[dict],
    volumes: list[str] | None = None,
    databases: list[str] | None = None,
    source_custom_domains: list[str] | None = None,
    source_vault_path: str = "",
    anonymize_sql_path: str | None = None,
    ttl_days: int = 7,
    now: datetime | None = None,
) -> dict:
    """Build a complete, GDPR-safe environment clone plan."""
    clean_domain, is_prod_source, clean_sql_path = _validate_clone_inputs(
        project=project, source_env=source_env, clone_name=clone_name,
        base_domain=base_domain, anonymize_sql_path=anonymize_sql_path, ttl_days=ttl_days,
    )
    wave_plan = ado.plan_deployment_waves(services)
    created_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires_dt = created_dt + timedelta(days=int(ttl_days))

    target_ns = f"apps-clone-{project}-{clone_name}"[:63].rstrip("-")
    clone_vault_path = f"apps/{project}/clones/{clone_name}"
    steps = _build_clone_steps(
        source_env=source_env, clone_name=clone_name, target_ns=target_ns,
        clone_vault_path=clone_vault_path, expires_dt=expires_dt,
        volumes=volumes, databases=databases, is_prod_source=is_prod_source,
        clean_sql_path=clean_sql_path, start_waves=wave_plan["start_waves"],
    )
    return {
        "project": project,
        "source_env": source_env,
        "clone_name": clone_name,
        "target_namespace": target_ns,
        "clone_hostname": f"{clone_name}.{project}.preview.{clean_domain}",
        "stripped_custom_domains": list(source_custom_domains or []),
        "source_vault_path_copied": False,
        "clone_vault_path": clone_vault_path,
        "anonymization_required": is_prod_source,
        "created_at": cv.utc_now_iso(created_dt),
        "expires_at": cv.utc_now_iso(expires_dt),
        "steps": steps,
    }
