#!/usr/bin/env python3
"""Shared validation primitives for Swirl Cloud compilers and webhook/observability services.

Centralizes DNS-label slug validation, strict CIDR parsing, UTC ISO-8601
timestamps, and anti-SSRF HTTPS URL checks so every module enforces identical
security invariants without duplicating regexes or host blocklists.
"""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import re
import urllib.parse

BLOCKED_INTERNAL_SUFFIXES = (".svc", ".cluster.local", ".local")


def utc_now_iso(now: datetime | None = None) -> str:
    """Return an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`)."""
    dt = now or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_slug(
    value: str,
    label: str,
    *,
    max_length: int = 63,
    min_length: int = 1,
    error_cls: type[Exception] = ValueError,
) -> str:
    """Validate a lowercase RFC 1123 DNS-label slug."""
    if not isinstance(value, str) or not (min_length <= len(value) <= max_length):
        raise error_cls(f"Invalid {label}: {value!r}")
    if len(value) == 1:
        if not re.match(r"^[a-z0-9]$", value):
            raise error_cls(f"Invalid {label}: {value!r}")
    elif not re.match(r"^[a-z0-9][a-z0-9-]*[a-z0-9]$", value):
        raise error_cls(f"Invalid {label}: {value!r}")
    return value


def validate_cidr(
    raw: str,
    *,
    label: str = "CIDR",
    strict: bool = True,
    error_cls: type[Exception] = ValueError,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Parse and validate an IPv4 or IPv6 CIDR block."""
    try:
        return ipaddress.ip_network(raw, strict=strict)
    except ValueError as exc:
        raise error_cls(f"Invalid {label} {raw!r}: {exc}") from exc


def validate_https_url_no_ssrf(
    url: str,
    *,
    label: str = "URL",
    error_cls: type[Exception] = ValueError,
) -> str:
    """Enforce HTTPS and reject localhost, cluster-internal, private, link-local, or loopback hosts."""
    if not isinstance(url, str) or not url.startswith("https://"):
        raise error_cls(f"{label} must use https://")
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise error_cls(f"{label} is missing a valid hostname")
    if host == "localhost" or any(host.endswith(suf) for suf in BLOCKED_INTERNAL_SUFFIXES):
        raise error_cls(f"{label} may not target internal host {host!r}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return url
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        raise error_cls(f"{label} may not target non-public IP address {host!r}")
    return url
