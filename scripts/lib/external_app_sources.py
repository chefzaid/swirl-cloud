#!/usr/bin/env python3
"""Allowlisted external Helm chart & prebuilt OCI image source compiler (TODO §52).

Extends the application contract so teams can deploy approved third-party
software (a Helm chart from an administrator-allowlisted repository, or a
prebuilt container image from an allowlisted registry) while preserving Swirl
Cloud's application policy pack:
  - Every upstream image is mirrored into the internal platform Registry and
    pinned by `@sha256:` digest before deployment.
  - Every mirrored image is scanned by the platform Trivy server.
  - Unallowlisted repos/registries, HTTP URLs, and `:latest` tags are refused.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$")
_APP_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,40}[a-z0-9])?$")
_NS_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_CHART_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$")
_RESERVED_PLATFORM_NAMESPACES = frozenset({
    "default", "infra", "kube-system", "kube-public", "kube-node-lease",
    "longhorn-system", "host-agents", "cert-manager", "external-secrets",
})


def _extract_registry(image_ref: str) -> str:
    first = image_ref.split("/", 1)[0]
    if "." in first or ":" in first:
        return first.lower()
    return "docker.io"


def _strip_tag_and_digest(image_ref: str) -> tuple[str, str | None, str | None]:
    digest = None
    ref = image_ref
    if "@" in ref:
        ref, digest = ref.rsplit("@", 1)
    tag = None
    last_slash = ref.rfind("/")
    last_colon = ref.rfind(":")
    if last_colon > last_slash:
        ref, tag = ref[:last_colon], ref[last_colon + 1 :]
    return ref, tag, digest


def compile_prebuilt_image_source(
    *,
    app_name: str,
    upstream_image: str,
    internal_registry: str,
    internal_group: str,
    allowed_registries: set[str],
    resolved_digest: str | None = None,
) -> dict[str, Any]:
    """Validate an allowlisted prebuilt image and emit mirror + Trivy + manifest plan."""
    if not _APP_RE.match(app_name):
        raise ValueError(f"Invalid app_name: {app_name!r}")
    if not isinstance(upstream_image, str) or not upstream_image.strip() or ".." in upstream_image or any(ch.isspace() or ord(ch) < 32 for ch in upstream_image):
        raise ValueError(f"Invalid upstream_image reference: {upstream_image!r}")
    registry = _extract_registry(upstream_image)
    if registry not in {r.lower() for r in allowed_registries}:
        raise ValueError(f"Upstream registry {registry!r} is not on the administrator allowlist")

    base_path, tag, inline_digest = _strip_tag_and_digest(upstream_image)
    if tag == "latest" or (tag is None and inline_digest is None):
        raise ValueError("Prebuilt image must specify an immutable version tag or @sha256 digest (not :latest)")

    digest = inline_digest or resolved_digest
    if not digest or not _DIGEST_RE.match(digest):
        raise ValueError("A verified sha256 digest is required to pin the mirrored image")

    # Strip upstream registry host prefix to build clean internal path
    parts = base_path.split("/")
    rel_path = "/".join(parts[1:]) if ("." in parts[0] or ":" in parts[0]) else base_path
    internal_repo = f"{internal_registry.rstrip('/')}/{internal_group.strip('/')}/mirrors/{rel_path}"
    pinned_internal = f"{internal_repo}@{digest}"

    return {
        "sourceType": "prebuilt-image",
        "appName": app_name,
        "upstreamImage": upstream_image,
        "upstreamRegistry": registry,
        "internalImageRef": pinned_internal,
        "mirrorCommand": ["crane", "copy", f"{base_path}@{digest}", pinned_internal],
        "trivyScanCommand": [
            "trivy",
            "image",
            "--severity",
            "CRITICAL,HIGH",
            "--ignore-unfixed",
            pinned_internal,
        ],
        "policyCompliant": True,
    }


def compile_helm_chart_source(
    *,
    app_name: str,
    namespace: str,
    chart_repo_url: str,
    chart_name: str,
    chart_version: str,
    values_file: str,
    project_repo_url: str,
    allowed_chart_repos: set[str],
    internal_registry: str,
    internal_group: str,
    images: list[dict[str, str]],
    allowed_registries: set[str],
) -> dict[str, Any]:
    """Validate an allowlisted Helm chart source and mirror all chart images internally."""
    if not _APP_RE.match(app_name):
        raise ValueError(f"Invalid app_name: {app_name!r}")
    ns_clean = str(namespace or "").strip().lower()
    if not _NS_RE.fullmatch(ns_clean) or ns_clean in _RESERVED_PLATFORM_NAMESPACES:
        raise ValueError(f"Invalid or reserved target namespace {namespace!r}")
    if not _CHART_NAME_RE.fullmatch(str(chart_name or "")):
        raise ValueError(f"Invalid chart_name: {chart_name!r}")
    parsed_proj = urlparse(str(project_repo_url or ""))
    if parsed_proj.scheme != "https" or not parsed_proj.netloc:
        raise ValueError("project_repo_url must use https://")
    parsed_repo = urlparse(chart_repo_url)
    if parsed_repo.scheme != "https" or not parsed_repo.netloc:
        raise ValueError("chart_repo_url must use https://")
    normalized_repo = chart_repo_url.rstrip("/")
    if normalized_repo not in {u.rstrip("/") for u in allowed_chart_repos}:
        raise ValueError(f"Helm repository {normalized_repo!r} is not on the administrator allowlist")
    if not _SEMVER_RE.match(chart_version):
        raise ValueError(f"chart_version must be pinned semver, got {chart_version!r}")
    if ".." in values_file or values_file.startswith("/"):
        raise ValueError(f"values_file must be a clean repository-relative path, got {values_file!r}")
    if not images:
        raise ValueError("Helm chart source must declare all container images to mirror by digest")

    mirrored_images = [
        compile_prebuilt_image_source(
            app_name=app_name,
            upstream_image=img["upstream"],
            resolved_digest=img.get("digest"),
            internal_registry=internal_registry,
            internal_group=internal_group,
            allowed_registries=allowed_registries,
        )
        for img in images
    ]

    argocd_app = {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": {"name": f"{app_name}-{namespace}", "namespace": "infra"},
        "spec": {
            "project": f"project-{app_name}",
            "sources": [
                {
                    "repoURL": normalized_repo,
                    "chart": chart_name,
                    "targetRevision": chart_version,
                    "helm": {
                        "valueFiles": [f"$values/{values_file}"],
                        "parameters": [
                            {
                                "name": "global.imageRegistry",
                                "value": internal_registry.rstrip("/"),
                            }
                        ],
                    },
                },
                {
                    "repoURL": project_repo_url,
                    "targetRevision": "HEAD",
                    "ref": "values",
                },
            ],
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": namespace,
            },
        },
    }

    return {
        "sourceType": "helm-chart",
        "appName": app_name,
        "chart": {"repoURL": normalized_repo, "name": chart_name, "version": chart_version},
        "mirroredImages": mirrored_images,
        "argocdApplication": argocd_app,
    }
