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

SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,30}[a-z0-9])?\Z")
DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")


class EnvCloneError(ValueError):
    pass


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

    is_prod_source = source_env.lower() in ("prod", "production")
    clean_sql_path = str(anonymize_sql_path or "").strip()
    if is_prod_source and not clean_sql_path:
        raise EnvCloneError(
            "Cloning from 'prod' strictly requires anonymize_sql_path (GDPR Art. 5(1)(c))"
        )
    if clean_sql_path:
        if (
            clean_sql_path.startswith("/")
            or "\\" in clean_sql_path
            or ".." in clean_sql_path.split("/")
            or any(ord(c) < 32 or ord(c) == 127 for c in clean_sql_path)
            or not clean_sql_path.endswith(".sql")
        ):
            raise EnvCloneError(
                f"anonymize_sql_path must be a clean repository-relative .sql path, got {anonymize_sql_path!r}"
            )

    wave_plan = ado.plan_deployment_waves(services)
    created_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires_dt = created_dt + timedelta(days=int(ttl_days))

    target_ns = f"apps-clone-{project}-{clone_name}"[:63].rstrip("-")
    clone_hostname = f"{clone_name}.{project}.preview.{clean_domain}"
    clone_vault_path = f"apps/{project}/clones/{clone_name}"

    steps: list[dict] = [
        {
            "step": "create_namespace",
            "namespace": target_ns,
            "labels": {
                "swirl-cloud.io/clone-of": source_env,
                "swirl-cloud.io/expires-at": expires_dt.strftime("%Y-%m-%d"),
            },
        }
    ]
    for vol in volumes or []:
        steps.append(
            {
                "step": "snapshot_and_clone_volume",
                "source_pvc": vol,
                "target_pvc": f"{vol}-{clone_name}",
                "target_namespace": target_ns,
            }
        )
    for db in databases or []:
        steps.append(
            {
                "step": "copy_database",
                "source_db": db,
                "target_db": f"{db}_{clone_name.replace('-', '_')}",
                "credentials_vault_path": f"{clone_vault_path}/db/{db}",
            }
        )
        if is_prod_source:
            steps.append(
                {
                    "step": "anonymize_database",
                    "target_db": f"{db}_{clone_name.replace('-', '_')}",
                    "sql_path": str(anonymize_sql_path).strip(),
                    "verify_zero_unmasked_pii": True,
                }
            )

    steps.append(
        {
            "step": "deploy_staged_waves",
            "target_namespace": target_ns,
            "waves": wave_plan["start_waves"],
        }
    )

    return {
        "project": project,
        "source_env": source_env,
        "clone_name": clone_name,
        "target_namespace": target_ns,
        "clone_hostname": clone_hostname,
        "stripped_custom_domains": list(source_custom_domains or []),
        "source_vault_path_copied": False,
        "clone_vault_path": clone_vault_path,
        "anonymization_required": is_prod_source,
        "created_at": created_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": expires_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "steps": steps,
    }
