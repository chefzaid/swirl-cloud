#!/usr/bin/env python3
"""Shared validation primitives for Swirl Cloud compilers and webhook/observability services.

Centralizes DNS-label slug validation, strict CIDR parsing, UTC ISO-8601
timestamps, and anti-SSRF HTTPS URL checks so every module enforces identical
security invariants without duplicating regexes or host blocklists.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import urllib.parse

BLOCKED_INTERNAL_SUFFIXES = (".svc", ".cluster.local", ".local", ".internal", ".localhost")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")
EMAIL_RE = re.compile(r"^[^@\s\x00-\x08\x0e-\x1f\x7f]+@[^@\s.\x00-\x08\x0e-\x1f\x7f]+(?:\.[^@\s.\x00-\x08\x0e-\x1f\x7f]+)+\Z")
DIGEST_IMAGE_RE = re.compile(r"^[^\s\x00-\x1f]+@sha256:[0-9a-f]{64}\Z")
CLUSTER_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    _CGNAT_NET,
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)
CLUSTER_PRIVATE_V6_NETS = (
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
)


def utc_datetime(now: datetime | None = None) -> datetime:
    """Return a timezone-aware UTC datetime, defaulting to the current UTC time."""
    dt = now or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def utc_now_iso(now: datetime | None = None) -> str:
    """Return an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`)."""
    return utc_datetime(now).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(
    ts: object,
    *,
    label: str = "ISO-8601",
    error_cls: type[Exception] = ValueError,
    to_utc: bool = False,
) -> datetime:
    """Parse an ISO-8601 timestamp (handling trailing 'Z'), defaulting naive values to UTC."""
    if not isinstance(ts, str) or not ts.strip():
        raise error_cls(f"{label} must be an ISO-8601 UTC timestamp")
    raw = ts.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise error_cls(f"Invalid {label} timestamp {ts!r}: {exc}") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc) if to_utc else dt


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
        if not re.match(r"^[a-z0-9]\Z", value):
            raise error_cls(f"Invalid {label}: {value!r}")
    elif not re.match(r"^[a-z0-9][a-z0-9-]*[a-z0-9]\Z", value):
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
    if not isinstance(raw, str):
        raise error_cls(f"Invalid {label} {raw!r}: must be a CIDR string")
    try:
        return ipaddress.ip_network(raw, strict=strict)
    except ValueError as exc:
        raise error_cls(f"Invalid {label} {raw!r}: {exc}") from exc


def validate_digest_image(
    image: object,
    *,
    label: str = "Container image",
    error_cls: type[Exception] = ValueError,
) -> str:
    """Enforce a control-char/whitespace-free image reference pinned by a 64-hex @sha256 digest."""
    if not isinstance(image, str) or not DIGEST_IMAGE_RE.fullmatch(image):
        raise error_cls(f"{label} must be pinned by a valid 64-hex @sha256 digest without whitespace")
    return image


def validate_public_egress_cidrs(
    cidrs: object,
    *,
    label: str = "Egress allowlist",
    error_cls: type[Exception] = ValueError,
) -> list[str]:
    """Validate an egress CIDR allowlist, rejecting wildcards (/0, /1), loopback/link-local, and internal cluster CIDRs."""
    if cidrs is not None and not isinstance(cidrs, (list, tuple)):
        raise error_cls(f"{label} must be a list of CIDRs")
    validated: list[str] = []
    for raw in cidrs or []:
        try:
            net = ipaddress.ip_network(str(raw), strict=False)
        except ValueError as exc:
            raise error_cls(f"Invalid egress CIDR {raw!r}: {exc}") from None
        if net.prefixlen <= 1:
            raise error_cls(f"{label} may not use 0.0.0.0/0, ::/0, or /1 split-world CIDRs")
        if net.is_loopback or net.is_link_local or net.is_unspecified or net.is_multicast:
            raise error_cls(f"{label} may not target loopback/link-local CIDR {raw!r}")
        priv_nets, fam = {4: (CLUSTER_PRIVATE_NETS, "cluster"), 6: (CLUSTER_PRIVATE_V6_NETS, "IPv6")}[net.version]
        if any(net.overlaps(priv) for priv in priv_nets):
            raise error_cls(f"{label} may not target internal {fam} CIDR {raw!r}")
        validated.append(str(net))
    return validated


def _is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_non_public_ip(ip.ipv4_mapped)
        if ip.sixtofour is not None and _is_non_public_ip(ip.sixtofour):
            return True
        if ip.teredo is not None and (_is_non_public_ip(ip.teredo[0]) or _is_non_public_ip(ip.teredo[1])):
            return True
    elif ip in _CGNAT_NET:
        return True
    return bool(
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_reserved
    )


def validate_public_host_no_ssrf(
    host: str,
    *,
    label: str = "Host",
    error_cls: type[Exception] = ValueError,
) -> str:
    """Reject localhost, cluster-internal, single-label, private, link-local, or loopback hosts."""
    if not isinstance(host, str):
        raise error_cls(f"{label} is missing a valid hostname")
    clean = host.strip().lower().rstrip(".")
    if not clean or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in clean):
        raise error_cls(f"{label} is missing a valid hostname")
    if clean == "localhost" or any(clean.endswith(suf) for suf in BLOCKED_INTERNAL_SUFFIXES):
        raise error_cls(f"{label} may not target internal host {clean!r}")
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        if "." not in clean:
            raise error_cls(f"{label} may not target single-label internal host {clean!r}")
        return clean
    if _is_non_public_ip(ip):
        raise error_cls(f"{label} may not target non-public IP address {clean!r}")
    return clean


def validate_https_url_no_ssrf(
    url: str,
    *,
    label: str = "URL",
    error_cls: type[Exception] = ValueError,
) -> str:
    """Enforce HTTPS and reject localhost, cluster-internal, single-label, private, link-local, or loopback hosts."""
    if (
        not isinstance(url, str)
        or not url.startswith("https://")
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url)
    ):
        raise error_cls(f"{label} must use https://")
    parsed = urllib.parse.urlparse(url)
    if parsed.username or parsed.password:
        raise error_cls(f"{label} must not embed credentials in the URL")
    validate_public_host_no_ssrf(parsed.hostname or "", label=label, error_cls=error_cls)
    return url


def validate_resolved_ips_no_ssrf(
    url: str,
    *,
    label: str = "URL",
    error_cls: type[Exception] = ValueError,
) -> str:
    """Resolve hostname at delivery time and refuse any private, loopback, link-local, or reserved target IP."""
    validate_https_url_no_ssrf(url, label=label, error_cls=error_cls)
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return url
    for _fam, _st, _pr, _cn, sockaddr in infos:
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if _is_non_public_ip(ip):
            raise error_cls(f"{label} resolved to non-public IP address {raw_ip!r}")
    return url


def strict_bool(
    value: object,
    label: str = "flag",
    *,
    default: bool = False,
    allow_none: bool = True,
    error_cls: type[Exception] = ValueError,
) -> bool:
    """Validate a strict boolean without coercing strings like 'false' or integers."""
    if value is None and allow_none:
        return default
    if not isinstance(value, bool):
        raise error_cls(f"{label} must be a boolean, got {value!r}")
    return value


def strict_int(
    value: object,
    label: str = "value",
    *,
    default: int | None = None,
    allow_none: bool = False,
    allow_whole_float: bool = False,
    error_cls: type[Exception] = ValueError,
) -> int:
    """Parse an integer while rejecting booleans (and non-integral floats)."""
    if value is None and allow_none and default is not None:
        return default
    if isinstance(value, bool):
        raise error_cls(f"{label} must be an integer, not boolean")
    if isinstance(value, float):
        if allow_whole_float and math.isfinite(value) and value.is_integer():
            return int(value)
        raise error_cls(f"{label} must be an integer, got {value!r}")
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise error_cls(f"{label} must be an integer, got {value!r}") from exc


def _check_base_subdirs(base: Path, target: Path, error_cls: type[Exception]) -> None:
    cur = Path(base)
    for part in target.relative_to(cur).parent.parts:
        cur = cur / part
        if cur.is_symlink():
            raise error_cls(f"Refusing symlinked output subdirectory: {cur}")


def safe_write_text(
    path: Path | str,
    text: str,
    *,
    mode: int = 0o600,
    label: str = "file",
    base: Path | None = None,
    mkdir: bool = False,
    check_parents: bool = False,
    error_cls: type[Exception] = ValueError,
) -> None:
    """Write UTF-8 text safely with O_NOFOLLOW, refusing symlinked targets/ancestors."""
    target = Path(path)
    if base is not None:
        _check_base_subdirs(base, target, error_cls)
    if check_parents and any(parent.is_symlink() for parent in target.parents):
        raise error_cls(f"Refusing to write {label} through symlink: {target}")
    if mkdir:
        target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise error_cls(f"Refusing to write {label} through symlink: {target}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(target, flags, mode), "w", encoding="utf-8") as handle:
        handle.write(text)


def md_cell(
    value: object,
    *,
    escape_backslashes: bool = True,
    pipe_replacement: str = "\\|",
    escape_backticks: bool = False,
) -> str:
    """Sanitize a value for safe single-line Markdown table cell rendering."""
    text = "" if value is None else str(value)
    if escape_backslashes:
        text = text.replace("\\", "\\\\")
    text = text.replace("|", pipe_replacement).replace("\r", " ").replace("\n", " ")
    if escape_backticks:
        text = text.replace("`", "\\`")
    return text


def sha256_file(path: str | Path, *, chunk_size: int = 65536) -> str:
    """Return the lowercase hex SHA-256 digest of a file streamed in fixed-size chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(obj: object) -> str:
    """Serialize an object to deterministic compact JSON (sorted keys, no extra spaces)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha256_canonical_json(obj: object) -> str:
    """Return the lowercase hex SHA-256 digest of an object's canonical JSON representation."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def spreadsheet_safe(value: object) -> str:
    """Neutralize CSV/spreadsheet formula injection (DDE / Excel / Calc)."""
    text = "" if value is None else str(value)
    stripped = text.lstrip(" ")
    if text[:1] in _FORMULA_PREFIXES or stripped[:1] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def validate_ssh_arg(
    value: object,
    label: str,
    *,
    error_cls: type[Exception] = ValueError,
) -> str:
    """Reject empty, option-like, or control-character arguments before passing to ssh-keygen."""
    text = str(value).strip()
    if not text or text.startswith("-") or any(ord(ch) < 32 for ch in text):
        raise error_cls(f"Invalid {label} for ssh-keygen: {value!r}")
    return text


def deep_merge(target: dict, source: dict, *, deepcopy_values: bool = False) -> dict:
    """Recursively merge mapping ``source`` into ``target`` in place and return ``target``."""
    for key, value in source.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            deep_merge(target[key], value, deepcopy_values=deepcopy_values)
        else:
            target[key] = copy.deepcopy(value) if deepcopy_values else value
    return target
