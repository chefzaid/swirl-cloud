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

import cloud_validation as cv

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?\Z")
_APP_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,40}[a-z0-9])?\Z")
_NS_RE = cv.DNS_LABEL_RE
_CHART_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?\Z")
_RESERVED_PLATFORM_NAMESPACES = frozenset({
    "default", "infra", "corp", "kube-system", "kube-public", "kube-node-lease",
    "longhorn-system", "host-agents", "cert-manager", "external-secrets",
    "argocd", "monitoring", "ingress-nginx", "cnpg-system", "trivy-system",
    "velero", "gitlab-runners",
})


def _validate_clean_token(value: str, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or value.strip().startswith("-")
        or ".." in value
        or any(ch.isspace() or ord(ch) < 32 for ch in value)
    ):
        raise ValueError(f"Invalid {label}: {value!r}")
    return value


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
    if not isinstance(app_name, str) or not _APP_RE.fullmatch(app_name):
        raise ValueError(f"Invalid app_name: {app_name!r}")
    _validate_clean_token(upstream_image, "upstream_image reference")
    _validate_clean_token(internal_registry, "internal_registry")
    _validate_clean_token(internal_group, "internal_group")
    if isinstance(allowed_registries, (str, bytes)):
        raise ValueError("allowed_registries must be a collection of registry hostnames, not a string")
    registry = _extract_registry(upstream_image)
    if registry not in {r.lower() for r in allowed_registries}:
        raise ValueError(f"Upstream registry {registry!r} is not on the administrator allowlist")

    base_path, tag, inline_digest = _strip_tag_and_digest(upstream_image)
    if (tag is not None and tag.lower() == "latest") or (tag is None and inline_digest is None):
        raise ValueError("Prebuilt image must specify an immutable version tag or @sha256 digest (not :latest)")

    digest = inline_digest or resolved_digest
    if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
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


def _validate_clean_https_url(url_val: object, url_lbl: str) -> None:
    if not isinstance(url_val, str) or any(ch.isspace() or ord(ch) < 32 for ch in url_val):
        raise ValueError(f"{url_lbl} must be a clean https:// URL")
    parsed_u = urlparse(url_val)
    if parsed_u.scheme != "https" or not parsed_u.hostname or parsed_u.username is not None or parsed_u.password is not None:
        raise ValueError(f"{url_lbl} must use https:// without embedded credentials")


def _validate_helm_chart_allowlist_and_files(
    *,
    chart_repo_url: str,
    chart_version: str,
    values_file: str,
    allowed_chart_repos: set[str],
    images: list[dict[str, str]],
) -> str:
    if isinstance(allowed_chart_repos, (str, bytes)):
        raise ValueError("allowed_chart_repos must be a collection of repository URLs, not a string")
    if isinstance(images, (str, bytes)):
        raise ValueError("images must be a list of image specs, not a string")
    normalized_repo = chart_repo_url.rstrip("/")
    if normalized_repo not in {u.rstrip("/") for u in allowed_chart_repos}:
        raise ValueError(f"Helm repository {normalized_repo!r} is not on the administrator allowlist")
    if not isinstance(chart_version, str) or not _SEMVER_RE.fullmatch(chart_version):
        raise ValueError(f"chart_version must be pinned semver, got {chart_version!r}")
    if (
        not isinstance(values_file, str)
        or not values_file.strip()
        or ".." in values_file.split("/")
        or "\\" in values_file
        or values_file.startswith("/")
        or any(ch.isspace() or ord(ch) < 32 for ch in values_file)
    ):
        raise ValueError(f"values_file must be a clean repository-relative path, got {values_file!r}")
    if not images:
        raise ValueError("Helm chart source must declare all container images to mirror by digest")
    return normalized_repo


def _validate_helm_chart_source(
    *,
    app_name: str,
    namespace: str,
    chart_repo_url: str,
    chart_name: str,
    chart_version: str,
    values_file: str,
    project_repo_url: str,
    allowed_chart_repos: set[str],
    images: list[dict[str, str]],
) -> tuple[str, str]:
    if not isinstance(app_name, str) or not _APP_RE.fullmatch(app_name):
        raise ValueError(f"Invalid app_name: {app_name!r}")
    ns_clean = str(namespace or "").strip().lower()
    if not _NS_RE.fullmatch(ns_clean) or ns_clean in _RESERVED_PLATFORM_NAMESPACES:
        raise ValueError(f"Invalid or reserved target namespace {namespace!r}")
    if not isinstance(chart_name, str) or not _CHART_NAME_RE.fullmatch(chart_name):
        raise ValueError(f"Invalid chart_name: {chart_name!r}")
    _validate_clean_https_url(project_repo_url, "project_repo_url")
    _validate_clean_https_url(chart_repo_url, "chart_repo_url")
    normalized_repo = _validate_helm_chart_allowlist_and_files(
        chart_repo_url=chart_repo_url,
        chart_version=chart_version,
        values_file=values_file,
        allowed_chart_repos=allowed_chart_repos,
        images=images,
    )
    return ns_clean, normalized_repo


def _build_helm_argocd_app(
    app_name: str, ns_clean: str, normalized_repo: str, chart_name: str,
    chart_version: str, values_file: str, project_repo_url: str, internal_registry: str,
) -> dict[str, Any]:
    return {
        "apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
        "metadata": {"name": f"{app_name}-{ns_clean}", "namespace": "infra"},
        "spec": {
            "project": f"project-{app_name}",
            "sources": [
                {
                    "repoURL": normalized_repo, "chart": chart_name, "targetRevision": chart_version,
                    "helm": {
                        "valueFiles": [f"$values/{values_file}"],
                        "parameters": [{"name": "global.imageRegistry", "value": internal_registry.rstrip("/")}],
                    },
                },
                {"repoURL": project_repo_url, "targetRevision": "HEAD", "ref": "values"},
            ],
            "destination": {"server": "https://kubernetes.default.svc", "namespace": ns_clean},
        },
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
    ns_clean, normalized_repo = _validate_helm_chart_source(
        app_name=app_name, namespace=namespace, chart_repo_url=chart_repo_url,
        chart_name=chart_name, chart_version=chart_version, values_file=values_file,
        project_repo_url=project_repo_url, allowed_chart_repos=allowed_chart_repos, images=images,
    )
    mirrored_images = [
        compile_prebuilt_image_source(
            app_name=app_name, upstream_image=img["upstream"], resolved_digest=img.get("digest"),
            internal_registry=internal_registry, internal_group=internal_group, allowed_registries=allowed_registries,
        )
        for img in images
    ]
    return {
        "sourceType": "helm-chart", "appName": app_name,
        "chart": {"repoURL": normalized_repo, "name": chart_name, "version": chart_version},
        "mirroredImages": mirrored_images,
        "argocdApplication": _build_helm_argocd_app(
            app_name, ns_clean, normalized_repo, chart_name, chart_version, values_file, project_repo_url, internal_registry,
        ),
    }
