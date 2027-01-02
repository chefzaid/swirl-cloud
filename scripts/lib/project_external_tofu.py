#!/usr/bin/env python3
"""Project-declared external infrastructure OpenTofu pipeline compiler (TODO §52).

Compiles an application's declared `externalInfrastructure` resources (DNS
zone, provider S3 bucket, external managed service) into:
  - Encrypted platform-hosted OpenTofu HTTP state backend config (GitLab
    Terraform/OpenTofu state API — zero external SaaS state).
  - Merge-request `tofu-plan` + default-branch `tofu-apply` CI jobs.
  - Strict Vault output handoff scoped exclusively to `apps/<app>/<env>/external`.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

_APP_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,40}[a-z0-9])?\Z")
_ENV_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,20}[a-z0-9])?\Z")
_VAULT_SEG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}\Z")
APPROVED_PROVIDERS = {
    "ovhcloud": {"GRA", "SBG", "RBX", "DE1", "WAW1", "EU-WEST-PAR"},
    "hetzner": {"fsn1", "nbg1", "hel1"},
    "scaleway": {"fr-par", "nl-ams", "pl-waw"},
}
ALLOWED_RESOURCE_KINDS = ("dns_zone", "provider_bucket", "managed_service")


def _validate_external_vault_and_gitlab(
    *,
    app_name: str,
    environment: str,
    gitlab_project_api_url: str,
    vault_output_path: str | None,
) -> tuple[str, str]:
    expected_vault_path = f"apps/{app_name}/{environment}/external"
    target_vault_path = str(vault_output_path or expected_vault_path).strip()
    segs = target_vault_path.split("/")
    if (
        len(segs) < 4
        or segs[0] != "apps"
        or segs[1] != app_name
        or segs[2] != environment
        or any(not _VAULT_SEG_RE.fullmatch(s) or s in (".", "..") for s in segs[3:])
    ):
        raise PermissionError(
            f"Vault output path {target_vault_path!r} escapes project/environment scope 'apps/{app_name}/{environment}/'"
        )
    gl_url = str(gitlab_project_api_url or "").strip()
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in gl_url):
        raise ValueError("gitlab_project_api_url must not contain whitespace or control characters")
    parsed_gl = urlparse(gl_url)
    if parsed_gl.scheme != "https" or not parsed_gl.hostname or parsed_gl.username or parsed_gl.password:
        raise ValueError(f"gitlab_project_api_url must be a credential-free https:// URL, got {gitlab_project_api_url!r}")
    return target_vault_path, gl_url


def _validate_external_tofu_inputs(
    *,
    app_name: str,
    environment: str,
    provider: str,
    region: str,
    resources: list[dict[str, Any]],
    gitlab_project_api_url: str,
    vault_output_path: str | None,
) -> tuple[str, str]:
    if not isinstance(app_name, str) or not _APP_RE.fullmatch(app_name) or not isinstance(environment, str) or not _ENV_RE.fullmatch(environment):
        raise ValueError(f"Invalid app_name ({app_name!r}) or environment ({environment!r})")
    if provider not in APPROVED_PROVIDERS:
        raise ValueError(f"Provider {provider!r} is not an approved EU provider ({sorted(APPROVED_PROVIDERS)})")
    if region not in APPROVED_PROVIDERS[provider]:
        raise ValueError(
            f"Region {region!r} is not an approved EU region for {provider} ({sorted(APPROVED_PROVIDERS[provider])})"
        )
    if not resources:
        raise ValueError("Declare at least one external infrastructure resource")
    for res in resources:
        if res.get("kind") not in ALLOWED_RESOURCE_KINDS:
            raise ValueError(f"Unsupported external resource kind {res.get('kind')!r}")
    return _validate_external_vault_and_gitlab(
        app_name=app_name,
        environment=environment,
        gitlab_project_api_url=gitlab_project_api_url,
        vault_output_path=vault_output_path,
    )


def _build_external_tofu_ci_jobs(environment: str, state_name: str, state_address: str, target_vault_path: str) -> dict[str, Any]:
    return {
        f"tofu-plan-{environment}": {
            "stage": "validate",
            "variables": {
                "TF_STATE_NAME": state_name,
                "TF_HTTP_ADDRESS": state_address,
                "TF_HTTP_LOCK_ADDRESS": f"{state_address}/lock",
                "TF_HTTP_UNLOCK_ADDRESS": f"{state_address}/lock",
            },
            "script": ["tofu init -input=false", "tofu plan -input=false -out=plan.tfplan"],
            "rules": [{"if": '$CI_PIPELINE_SOURCE == "merge_request_event"'}],
        },
        f"tofu-apply-{environment}": {
            "stage": "deploy-int" if environment != "prod" else "promote-prod",
            "variables": {"TF_STATE_NAME": state_name, "TF_HTTP_ADDRESS": state_address, "VAULT_OUTPUT_PATH": target_vault_path},
            "script": [
                "tofu init -input=false",
                "tofu apply -input=false -auto-approve",
                "tofu output -json > tofu-outputs.json",
                f'echo "Writing external infra outputs to Vault path {target_vault_path}"',
            ],
            "rules": [{"if": "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH"}],
        },
    }


def compile_project_external_tofu(
    *,
    app_name: str,
    environment: str,
    provider: str,
    region: str,
    resources: list[dict[str, Any]],
    gitlab_project_api_url: str,
    vault_output_path: str | None = None,
) -> dict[str, Any]:
    """Compile encrypted-state OpenTofu CI jobs and Vault handoff for a project."""
    target_vault_path, gl_url = _validate_external_tofu_inputs(
        app_name=app_name, environment=environment, provider=provider, region=region,
        resources=resources, gitlab_project_api_url=gitlab_project_api_url, vault_output_path=vault_output_path,
    )
    state_name = f"{app_name}-{environment}-external"
    state_address = f"{gl_url.rstrip('/')}/terraform/state/{state_name}"
    return {
        "appName": app_name,
        "environment": environment,
        "provider": provider,
        "region": region,
        "stateBackend": {"type": "http-gitlab-encrypted", "address": state_address, "encryptedAtRest": True},
        "vaultOutputPath": target_vault_path,
        "resourceCount": len(resources),
        "ciJobs": _build_external_tofu_ci_jobs(environment, state_name, state_address, target_vault_path),
    }
