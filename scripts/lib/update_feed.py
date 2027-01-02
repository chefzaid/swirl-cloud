#!/usr/bin/env python3
"""Signed EU update feed & CRA Annex I security-patch planner (TODO §32).

Builds and offline-verifies Ed25519 (`ssh-keygen -Y`) signed release/update
feeds hosted strictly in the EU, separating free-of-charge `security` patch
releases (unattended maintenance-window auto-apply by default with opt-out and
automatic rollback on failed health check, per CRA Annex I) from `feature`
releases (administrator-approved).
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import cloud_validation as cv

_SEMVER_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?\Z")
_SHA256_RE = cv.SHA256_RE
_SAFE_ARG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}\Z")
_EU_EEA = frozenset(
    {
        "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE",
        "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT",
        "RO", "SK", "SI", "ES", "SE", "IS", "LI", "NO", "CH",
    }
)


@dataclass(frozen=True)
class UpdateReleaseEntry:
    version: str
    release_type: str  # "security" | "feature"
    published_at: str
    support_until: str
    bundle_sha256: str
    vex_sha256: str
    trivy_db_sha256: str = ""
    clamav_cvd_sha256: str = ""
    free_of_charge: bool = True

    def validate(self) -> None:
        if not _SEMVER_RE.fullmatch(self.version):
            raise ValueError(f"Invalid version tag {self.version!r}; expected vMAJOR.MINOR.PATCH")
        if self.release_type not in ("security", "feature"):
            raise ValueError(f"release_type must be 'security' or 'feature', got {self.release_type!r}")
        if self.release_type == "security" and self.free_of_charge is not True:
            raise ValueError("CRA Annex I requires security updates to be provided free of charge")
        if not _SHA256_RE.fullmatch(self.bundle_sha256) or not _SHA256_RE.fullmatch(self.vex_sha256):
            raise ValueError("bundle_sha256 and vex_sha256 must be 64-char hex SHA-256 digests")
        if self.trivy_db_sha256 and not _SHA256_RE.fullmatch(self.trivy_db_sha256):
            raise ValueError("trivy_db_sha256 must be a 64-char hex SHA-256 digest")
        if self.clamav_cvd_sha256 and not _SHA256_RE.fullmatch(self.clamav_cvd_sha256):
            raise ValueError("clamav_cvd_sha256 must be a 64-char hex SHA-256 digest")
        pub = datetime.fromisoformat(self.published_at.replace("Z", "+00:00"))
        end = datetime.fromisoformat(self.support_until.replace("Z", "+00:00"))
        if end <= pub:
            raise ValueError("support_until must be after published_at")


def _sign_update_feed_file(feed_path: Path, signing_key_path: str | Path, namespace: str) -> None:
    sig_path = Path(f"{feed_path}.sig")
    if feed_path.is_symlink():
        raise ValueError(f"Refusing to write update feed through symlink: {feed_path}")
    if sig_path.is_symlink():
        raise ValueError(f"Refusing to write update feed signature through symlink: {sig_path}")
    if str(feed_path).startswith("-"):
        raise ValueError("Invalid signing_key_path, feed_path, or ssh-keygen namespace")
    try:
        proc = subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(signing_key_path), "-n", namespace, str(feed_path)],
            capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=30,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError("ssh-keygen -Y sign timed out after 30s") from None
    if proc.returncode != 0:
        raise RuntimeError(f"ssh-keygen -Y sign failed: {proc.stderr.strip()}")


def build_signed_update_feed(
    *,
    feed_url: str,
    hosting_country: str,
    releases: list[UpdateReleaseEntry],
    output_dir: str | Path,
    signing_key_path: str | Path,
    namespace: str = "swirl-cloud-update-feed",
) -> dict[str, Any]:
    """Write `feed.json` and sign it offline with Ed25519 `ssh-keygen -Y sign`."""
    feed_url = cv.validate_https_url_no_ssrf(feed_url, label="feed_url", error_cls=ValueError)
    if hosting_country.upper() not in _EU_EEA:
        raise ValueError(f"Update feed must be hosted in EU/EEA/CH, got {hosting_country!r}")
    if not _SAFE_ARG_RE.fullmatch(str(namespace or "")):
        raise ValueError(f"Invalid ssh-keygen signing namespace {namespace!r}")
    if str(signing_key_path).startswith("-"):
        raise ValueError(f"Invalid signing_key_path {signing_key_path!r}")
    if not releases:
        raise ValueError("Update feed must contain at least one release entry")

    entries = []
    for rel in releases:
        rel.validate()
        entries.append(
            {
                "version": rel.version,
                "releaseType": rel.release_type,
                "publishedAt": rel.published_at,
                "supportUntil": rel.support_until,
                "bundleSha256": rel.bundle_sha256,
                "vexSha256": rel.vex_sha256,
                "trivyDbSha256": rel.trivy_db_sha256 or None,
                "clamavCvdSha256": rel.clamav_cvd_sha256 or None,
                "freeOfCharge": rel.free_of_charge,
            }
        )

    feed_obj = {
        "schemaVersion": 1,
        "feedUrl": feed_url,
        "hostingCountry": hosting_country.upper(),
        "generatedAt": cv.utc_now_iso(),
        "releases": entries,
    }
    out = Path(output_dir)
    if out.is_symlink():
        raise ValueError(f"Refusing to write update feed into symlinked directory: {out}")
    out.mkdir(parents=True, exist_ok=True)
    feed_path = out / "feed.json"
    if feed_path.is_symlink():
        raise ValueError(f"Refusing to write update feed through symlink: {feed_path}")
    raw = json.dumps(feed_obj, indent=2, sort_keys=True) + "\n"
    cv.safe_write_text(feed_path, raw, mode=0o600, label="update feed")
    _sign_update_feed_file(feed_path, signing_key_path, namespace)
    return {
        "feedPath": str(feed_path),
        "signaturePath": f"{feed_path}.sig",
        "feedSha256": hashlib.sha256(raw.encode()).hexdigest(),
        "releaseCount": len(entries),
    }


def _validate_feed_verify_inputs(
    feed_path: str | Path,
    signature_path: str | Path,
    allowed_signers_path: str | Path,
    identity: str,
    namespace: str,
) -> None:
    if not _SAFE_ARG_RE.fullmatch(str(identity or "")):
        raise ValueError(f"Invalid ssh-keygen signer identity {identity!r}")
    if not _SAFE_ARG_RE.fullmatch(str(namespace or "")):
        raise ValueError(f"Invalid ssh-keygen signing namespace {namespace!r}")
    for label, p in (
        ("feed_path", feed_path),
        ("allowed_signers_path", allowed_signers_path),
        ("signature_path", signature_path),
    ):
        if str(p).startswith("-"):
            raise ValueError(f"Invalid {label} {p!r}")
        if Path(p).is_symlink():
            raise PermissionError(f"Refusing symlinked {label}: {p}")


def verify_update_feed(
    *,
    feed_path: str | Path,
    signature_path: str | Path,
    allowed_signers_path: str | Path,
    identity: str = "release-feed@swirl-cloud",
    namespace: str = "swirl-cloud-update-feed",
) -> dict[str, Any]:
    """Verify `feed.json` offline and refuse unsigned/tampered feeds."""
    _validate_feed_verify_inputs(feed_path, signature_path, allowed_signers_path, identity, namespace)
    with Path(feed_path).open("rb") as fh:
        raw_bytes = fh.read(8 * 1024 * 1024 + 1)
    if len(raw_bytes) > 8 * 1024 * 1024:
        raise ValueError(f"Update feed {feed_path} exceeds 8 MiB safety limit")
    try:
        proc = subprocess.run(
            [
                "ssh-keygen", "-Y", "verify",
                "-f", str(allowed_signers_path),
                "-I", identity,
                "-n", namespace,
                "-s", str(signature_path),
            ],
            input=raw_bytes, capture_output=True, check=False, timeout=30,
        )
    except subprocess.TimeoutExpired:
        raise PermissionError("Update feed signature verification timed out after 30s") from None
    if proc.returncode != 0:
        raise PermissionError("Update feed signature verification failed")
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Update feed {feed_path} is not valid UTF-8 JSON: {exc}") from None
    if not isinstance(parsed, dict):
        raise ValueError(f"Update feed {feed_path} must be a JSON object")
    return parsed


def _is_postponed(postponed_until: str | None, now_iso: str) -> bool:
    if not postponed_until:
        return False
    now_dt = datetime.fromisoformat(str(now_iso).replace("Z", "+00:00"))
    postpone_dt = datetime.fromisoformat(str(postponed_until).replace("Z", "+00:00"))
    return now_dt < postpone_dt


def decide_update_action(
    *,
    release: dict[str, Any],
    in_maintenance_window: bool,
    auto_security_updates_enabled: bool = True,
    postponed_until: str | None = None,
    now_iso: str = "2026-12-13T22:00:00Z",
) -> dict[str, Any]:
    """Decide auto-apply vs. admin-approval per CRA Annex I security-update rules."""
    if not isinstance(release, dict):
        raise ValueError("release must be a mapping")
    version = str(release.get("version") or "").strip()
    if not version:
        raise ValueError("release must include a non-empty version")
    rtype = release.get("releaseType")
    if rtype not in ("security", "feature"):
        raise ValueError(f"Unknown releaseType {rtype!r}; expected 'security' or 'feature'")
    if rtype == "feature":
        return {
            "action": "await-admin-approval",
            "version": version,
            "rollbackPointRequired": True,
            "reason": "feature releases require explicit administrator approval",
        }
    if auto_security_updates_enabled is not True:
        return {
            "action": "notify-opted-out",
            "version": version,
            "rollbackPointRequired": True,
            "reason": "administrator opted out of automatic security updates (recorded in evidence pack)",
        }
    if _is_postponed(postponed_until, now_iso):
        return {
            "action": "postponed",
            "version": version,
            "postponedUntil": postponed_until,
            "rollbackPointRequired": True,
        }
    if in_maintenance_window is not True:
        return {
            "action": "defer-to-maintenance-window",
            "version": version,
            "rollbackPointRequired": True,
        }
    return {
        "action": "auto-apply-with-rollback-guard",
        "version": version,
        "rollbackPointRequired": True,
        "autoRollbackOnFailedHealthCheck": True,
    }
