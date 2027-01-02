#!/usr/bin/env python3
"""Build package proxy (Pulp 3) allowlist and CI client configuration compiler (TODO §48 / ADR 0058).

Generates strict upstream-allowlisted Pulp remote definitions and offline-safe
client configuration files (pip.conf, .npmrc, Maven settings.xml, APT sources)
so CI runners and dev workspaces build cleanly with public registry egress closed.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

DEFAULT_ALLOWED_UPSTREAMS = {
    "pypi": "https://pypi.org/simple/",
    "npm": "https://registry.npmjs.org/",
    "maven": "https://repo1.maven.org/maven2/",
    "apt": "https://archive.ubuntu.com/ubuntu/",
}

SUPPORTED_ECOSYSTEMS = tuple(DEFAULT_ALLOWED_UPSTREAMS.keys())
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z")


class PackageProxyError(ValueError):
    """Raised when package proxy configuration violates allowlist or TLS rules."""


def _validate_https_url(url: str, label: str) -> str:
    if not isinstance(url, str):
        raise PackageProxyError(f"{label} must be a string URL, got {url!r}")
    clean = url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in '<>&"\' \t' for ch in clean):
        raise PackageProxyError(f"{label} contains forbidden whitespace, control, or XML characters: {url!r}")
    parsed = urlparse(clean)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or ".." in parsed.path.split("/")
    ):
        raise PackageProxyError(f"{label} must be a clean, credential-free HTTPS URL, got {url!r}")
    if not HOST_RE.fullmatch(parsed.hostname.lower()):
        raise PackageProxyError(f"{label} hostname is invalid: {parsed.hostname!r}")
    return clean.rstrip("/") + "/"


def _resolve_allowed_upstream_hosts(allowed_hosts: set[str] | list[str] | None) -> set[str]:
    if allowed_hosts is None:
        return {urlparse(u).hostname.lower() for u in DEFAULT_ALLOWED_UPSTREAMS.values()}
    if isinstance(allowed_hosts, (str, bytes)) or not isinstance(allowed_hosts, (list, tuple, set, frozenset)):
        raise PackageProxyError("allowed_hosts must be a list or set of hostnames")
    return {str(h).lower().strip() for h in allowed_hosts}


def compile_pulp_remotes(
    upstreams: dict[str, str] | None = None,
    *,
    allowed_hosts: set[str] | list[str] | None = None,
) -> list[dict]:
    """Build deterministic Pulp 3 remote specs, refusing any upstream outside the allowlist."""
    chosen = dict(DEFAULT_ALLOWED_UPSTREAMS)
    if upstreams:
        for eco, url in upstreams.items():
            if eco not in SUPPORTED_ECOSYSTEMS:
                raise PackageProxyError(
                    f"Unsupported package ecosystem {eco!r}; expected one of {', '.join(SUPPORTED_ECOSYSTEMS)}"
                )
            chosen[eco] = url

    allow_set = _resolve_allowed_upstream_hosts(allowed_hosts)

    remotes = []
    for eco in sorted(chosen.keys()):
        url = _validate_https_url(chosen[eco], f"upstream.{eco}")
        host = urlparse(url).hostname.lower()
        if host not in allow_set:
            raise PackageProxyError(
                f"Upstream host {host!r} for {eco} is not in the approved upstream allowlist: {sorted(allow_set)}"
            )
        remotes.append({
            "name": f"swirl-{eco}-proxy",
            "ecosystem": eco,
            "url": url,
            "policy": "on_demand",
            "tls_validation": True,
            "allowed_host": host,
        })
    return remotes


def render_ci_client_configs(proxy_base_url: str) -> dict[str, str]:
    """Render pip.conf, .npmrc, Maven settings.xml, and APT sources pointing exclusively to Pulp."""
    base = _validate_https_url(proxy_base_url, "proxy_base_url").rstrip("/")
    parsed = urlparse(base)
    host = parsed.hostname

    pip_conf = (
        "[global]\n"
        f"index-url = {base}/pulp/content/swirl-pypi/simple/\n"
        f"trusted-host = {host}\n"
        "no-cache-dir = false\n"
    )
    npmrc = (
        f"registry={base}/pulp/content/swirl-npm/\n"
        "strict-ssl=true\n"
        "audit=false\n"
    )
    maven_settings = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0">\n'
        "  <mirrors>\n"
        "    <mirror>\n"
        "      <id>swirl-pulp-maven</id>\n"
        "      <name>Swirl Cloud Pulp Maven Cache</name>\n"
        f"      <url>{base}/pulp/content/swirl-maven/</url>\n"
        "      <mirrorOf>*</mirrorOf>\n"
        "    </mirror>\n"
        "  </mirrors>\n"
        "</settings>\n"
    )
    apt_sources = (
        "Types: deb\n"
        f"URIs: {base}/pulp/content/swirl-apt/\n"
        "Suites: resolute resolute-updates resolute-security\n"
        "Components: main universe\n"
        "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n"
    )
    return {
        "pip.conf": pip_conf,
        ".npmrc": npmrc,
        "settings.xml": maven_settings,
        "ubuntu.sources": apt_sources,
    }
