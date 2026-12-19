#!/usr/bin/env python3
"""GitLab Pages configuration & private-docs access-control compiler (TODO §48).

Generates the Omnibus Ruby block, Traefik ingress metadata, and golden-path CI
`pages` job snippet for self-hosted GitLab Pages with mandatory GitLab OAuth
access control so private project documentation refuses non-members.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}\Z")


@dataclass(frozen=True)
class GitLabPagesConfig:
    public_domain: str
    pages_subdomain: str = "pages"
    listen_port: int = 8090
    access_control: bool = True
    require_private_docs_auth: bool = True
    max_site_size_mb: int = 100
    pages_unique_domain_enabled: bool = True

    def validate(self) -> None:
        if not isinstance(self.public_domain, str) or not _DOMAIN_RE.fullmatch(self.public_domain):
            raise ValueError(f"Invalid public_domain: {self.public_domain!r}")
        if not isinstance(self.pages_subdomain, str) or not _LABEL_RE.fullmatch(self.pages_subdomain):
            raise ValueError(f"Invalid pages_subdomain: {self.pages_subdomain!r}")
        if isinstance(self.listen_port, bool) or not (1024 <= int(self.listen_port) <= 65535):
            raise ValueError(f"listen_port must be unprivileged (1024..65535), got {self.listen_port}")
        if self.require_private_docs_auth and not self.access_control:
            raise ValueError(
                "GitLab Pages access_control must remain enabled so private project docs refuse non-members"
            )
        if isinstance(self.max_site_size_mb, bool) or self.max_site_size_mb < 1 or self.max_site_size_mb > 1024:
            raise ValueError(f"max_site_size_mb out of bounds (1..1024): {self.max_site_size_mb}")

    @property
    def pages_host(self) -> str:
        return f"{self.pages_subdomain}.{self.public_domain}"


def render_omnibus_pages_config(cfg: GitLabPagesConfig) -> str:
    """Return the GitLab Omnibus Ruby snippet enabling Pages behind Traefik."""
    cfg.validate()
    lines = [
        f"pages_external_url 'https://{cfg.pages_host}'",
        "gitlab_pages['enable'] = true",
        f"gitlab_pages['listen_proxy'] = '0.0.0.0:{cfg.listen_port}'",
        "gitlab_pages['inplace_chroot'] = true",
        f"gitlab_pages['access_control'] = {'true' if cfg.access_control else 'false'}",
        "gitlab_pages['auth_redirect_uri'] = "
        f"'https://projects.{cfg.pages_host}/auth'",
        "gitlab_pages['propagate_correlation_id'] = true",
        "gitlab_pages['metrics_address'] = '127.0.0.1:9235'",
        "pages_nginx['enable'] = false",
        "gitlab_rails['pages_path'] = '/var/opt/gitlab/gitlab-rails/shared/pages'",
    ]
    return "\n".join(lines) + "\n"


def render_ci_pages_job(
    build_cmd: str = "mkdir -p public && cp -r docs/site/* public/",
    image: str = "registry.example.test/platform/docs-builder:1.0",
    default_branch: str = "main",
) -> dict[str, Any]:
    """Return a declarative GitLab CI `pages` job definition."""
    if not build_cmd.strip():
        raise ValueError("build_cmd must be non-empty")
    if not isinstance(default_branch, str) or not _BRANCH_RE.fullmatch(default_branch) or ".." in default_branch:
        raise ValueError(f"Invalid default_branch: {default_branch!r}")
    return {
        "pages": {
            "stage": "deploy",
            "image": image,
            "script": [build_cmd],
            "artifacts": {
                "paths": ["public"],
                "expire_in": "1 week",
            },
            "rules": [
                {"if": f'$CI_COMMIT_BRANCH == "{default_branch}"'},
            ],
        }
    }


def evaluate_pages_access(
    *,
    project_visibility: str,
    pages_access_level: str,
    requester_is_project_member: bool,
    access_control_enabled: bool,
) -> dict[str, Any]:
    """Evaluate whether a visitor may read a GitLab Pages site.

    Mirrors GitLab Pages access-control enforcement for verification tests:
    - `private` projects or `pages_access_level == "private"` refuse non-members
      with HTTP 404/302-to-OAuth when `access_control_enabled` is True.
    """
    is_restricted = project_visibility == "private" or pages_access_level == "private"
    if not is_restricted:
        return {"allowed": True, "httpStatus": 200, "reason": "public-pages"}
    if access_control_enabled is not True:
        return {
            "allowed": False,
            "httpStatus": 500,
            "reason": "misconfigured-access-control-disabled",
        }
    if requester_is_project_member is True:
        return {"allowed": True, "httpStatus": 200, "reason": "authenticated-member"}
    return {"allowed": False, "httpStatus": 403, "reason": "non-member-refused"}
