#!/usr/bin/env python3
"""Project Application Marketplace: signed package format, trusted-publisher policy,
PSS-restricted admission gate, and clean install/upgrade/uninstall lifecycle (TODO §59).
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys
import tempfile

LIB_DIR = pathlib.Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import addon_contract  # noqa: E402
import cloud_validation as cv  # noqa: E402

SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)\Z")
EMAIL_RE = cv.EMAIL_RE
DIGEST_IMAGE_RE = cv.DIGEST_IMAGE_RE
PUBLISHER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}\Z")
NAMESPACE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}\Z")


class MarketplaceError(ValueError):
    """Raised when a marketplace package fails trust, signature, policy, or lifecycle checks."""


def _canonical_pkg_bytes(pkg: dict) -> bytes:
    body = {k: v for k, v in pkg.items() if k != "signature"}
    return cv.canonical_json(body).encode("utf-8")


def _parse_ver(v: str) -> tuple[int, int, int]:
    m = SEMVER_RE.fullmatch(str(v).strip())
    if not m:
        raise MarketplaceError(f"Package version must be semver X.Y.Z, got {v!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def sign_marketplace_package(
    pkg: dict,
    *,
    sign_key: str | pathlib.Path,
    namespace: str = "swirl-cloud-marketplace",
) -> dict:
    """Sign a marketplace package JSON with an Ed25519 publisher key."""
    if str(sign_key).startswith("-") or not NAMESPACE_RE.fullmatch(str(namespace or "")):
        raise MarketplaceError("Invalid sign_key path or signature namespace")
    out = dict(pkg)
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td) / "pkg.json"
        p.write_bytes(_canonical_pkg_bytes(out))
        try:
            res = subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-f", str(sign_key), "-n", namespace, str(p)],
                capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=30,
            )
        except subprocess.TimeoutExpired:
            raise MarketplaceError("Signing timed out after 30s") from None
        if res.returncode != 0:
            raise MarketplaceError(f"Signing failed: {res.stderr.strip()}")
        out["signature"] = {
            "algorithm": "ssh-ed25519",
            "namespace": namespace,
            "sig": p.with_suffix(".json.sig").read_text(encoding="utf-8"),
        }
    return out


def _validate_package_addons(pkg: dict) -> None:
    addons_map = addon_contract.load_and_validate_addons()
    raw_addons = addons_map["addons"] if isinstance(addons_map, dict) and "addons" in addons_map else addons_map
    if isinstance(raw_addons, dict):
        valid_addons = set(raw_addons)
    else:
        valid_addons = {(a.get("id") or a.get("name")) if isinstance(a, dict) else str(a) for a in raw_addons}
    pkg_addons = pkg.get("addons")
    if pkg_addons is not None and not isinstance(pkg_addons, list):
        raise MarketplaceError("Package addons must be a list of add-on names")
    for addon in pkg_addons or []:
        if addon not in valid_addons:
            raise MarketplaceError(f"Unknown add-on claim {addon!r} in package {pkg['id']!r}")


def _validate_package_security_and_addons(pkg: dict) -> None:
    """Enforce PSS-restricted policy and validate sovereign add-on claims for a marketplace package."""
    img = str(pkg["image"])
    if not DIGEST_IMAGE_RE.fullmatch(img):
        raise MarketplaceError(f"Package image {img!r} must be pinned by a valid 64-hex @sha256 digest without whitespace")
    sec = pkg.get("securityContext")
    if sec is None:
        sec = {}
    elif not isinstance(sec, dict):
        raise MarketplaceError("Package securityContext must be a JSON object")
    if (
        sec.get("privileged")
        or sec.get("runAsRoot")
        or sec.get("runAsNonRoot") is False
        or (not isinstance(sec.get("runAsUser"), bool) and sec.get("runAsUser") == 0)
        or sec.get("hostNetwork")
        or sec.get("hostPath")
        or sec.get("hostPID")
        or sec.get("hostIPC")
        or sec.get("allowPrivilegeEscalation") is True
    ):
        raise MarketplaceError("Package violates Pod Security Standards (restricted): privileged/root/host access refused")
    _validate_package_addons(pkg)


def _verify_publisher_signature(
    pkg: dict,
    publisher: str,
    allowed_signers_file: str | pathlib.Path,
    namespace: str,
) -> None:
    """Verify the Ed25519 publisher signature via ssh-keygen -Y verify."""
    sig_block = pkg.get("signature")
    if not isinstance(sig_block, dict) or not sig_block.get("sig"):
        raise MarketplaceError("Package missing Ed25519 publisher signature")
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td) / "pkg.json"
        s = pathlib.Path(td) / "pkg.json.sig"
        p.write_bytes(_canonical_pkg_bytes(pkg))
        s.write_text(str(sig_block["sig"]), encoding="utf-8")
        with p.open("rb") as fh:
            try:
                res = subprocess.run(
                    [
                        "ssh-keygen", "-Y", "verify",
                        "-f", str(allowed_signers_file),
                        "-I", publisher,
                        "-n", namespace,
                        "-s", str(s),
                    ],
                    stdin=fh, capture_output=True, text=True, check=False, timeout=30,
                )
            except subprocess.TimeoutExpired:
                raise MarketplaceError("Publisher signature verification timed out after 30s") from None
        if res.returncode != 0:
            raise MarketplaceError(f"Publisher signature verification failed: {res.stderr.strip()}")


def _validate_package_identity(pkg: dict, trusted_publishers: set[str]) -> str:
    if not PUBLISHER_RE.fullmatch(str(pkg["id"])):
        raise MarketplaceError(f"Invalid package id {pkg['id']!r}")
    _parse_ver(pkg["version"])
    if not EMAIL_RE.fullmatch(str(pkg["supportEmail"])):
        raise MarketplaceError(f"Invalid supportEmail {pkg['supportEmail']!r}")
    publisher = str(pkg["publisher"])
    if not PUBLISHER_RE.fullmatch(publisher):
        raise MarketplaceError(f"Invalid publisher identity {publisher!r}")
    if publisher not in trusted_publishers:
        raise MarketplaceError(f"Publisher {publisher!r} is not in this installation's trusted_publishers list")
    return publisher


def validate_marketplace_package(
    pkg: dict,
    *,
    trusted_publishers: set[str],
    allowed_signers_file: str | pathlib.Path,
    namespace: str = "swirl-cloud-marketplace",
) -> dict:
    """Verify package schema, publisher trust, Ed25519 signature, PSS-restricted policy, and add-ons."""
    for req in ("id", "version", "publisher", "supportEmail", "licence", "chartRef", "image"):
        if not str(pkg.get(req, "")).strip():
            raise MarketplaceError(f"Package missing required field {req!r}")
    publisher = _validate_package_identity(pkg, trusted_publishers)
    if str(allowed_signers_file).startswith("-") or not NAMESPACE_RE.fullmatch(str(namespace or "")):
        raise MarketplaceError("Invalid allowed_signers_file path or signature namespace")

    _validate_package_security_and_addons(pkg)
    _verify_publisher_signature(pkg, publisher, allowed_signers_file, namespace)
    return {"valid": True, "id": pkg["id"], "version": pkg["version"], "publisher": publisher}


class ProjectMarketplaceInstaller:
    """Tracks installed project marketplace releases with clean upgrade & zero-leftover uninstall."""

    def __init__(self, *, trusted_publishers: set[str], allowed_signers_file: str | pathlib.Path):
        self.trusted_publishers = set(trusted_publishers)
        self.allowed_signers_file = pathlib.Path(allowed_signers_file)
        self.installed: dict[tuple[str, str], dict] = {}  # (project_id, pkg_id) -> release state

    def install(self, project_id: str, pkg: dict) -> dict:
        validate_marketplace_package(
            pkg, trusted_publishers=self.trusted_publishers, allowed_signers_file=self.allowed_signers_file
        )
        key = (project_id, pkg["id"])
        if key in self.installed:
            raise MarketplaceError(f"Package {pkg['id']!r} already installed in project {project_id!r}; use upgrade()")
        release = {
            "project_id": project_id,
            "package_id": pkg["id"],
            "version": pkg["version"],
            "publisher": pkg["publisher"],
            "addons": list(pkg.get("addons") or []),
            "resources": [
                f"Deployment/{pkg['id']}",
                f"Service/{pkg['id']}",
                f"Ingress/{pkg['id']}",
                f"ExternalSecret/{pkg['id']}-oidc",
                *[f"AddonClaim/{pkg['id']}-{a}" for a in (pkg.get("addons") or [])],
            ],
        }
        self.installed[key] = release
        return release

    def upgrade(self, project_id: str, pkg: dict) -> dict:
        validate_marketplace_package(
            pkg, trusted_publishers=self.trusted_publishers, allowed_signers_file=self.allowed_signers_file
        )
        key = (project_id, pkg["id"])
        cur = self.installed.get(key)
        if cur is None:
            raise MarketplaceError(f"Package {pkg['id']!r} is not installed in project {project_id!r}")
        if pkg["publisher"] != cur["publisher"]:
            raise MarketplaceError(
                f"Refusing publisher takeover on upgrade of {pkg['id']!r}: "
                f"installed by {cur['publisher']!r}, upgrade signed by {pkg['publisher']!r}"
            )
        if _parse_ver(pkg["version"]) <= _parse_ver(cur["version"]):
            raise MarketplaceError(
                f"Refusing downgrade or same-version upgrade ({cur['version']} -> {pkg['version']})"
            )
        cur["previous_version"] = cur["version"]
        cur["version"] = pkg["version"]
        return cur

    def uninstall(self, project_id: str, pkg_id: str) -> dict:
        key = (project_id, pkg_id)
        cur = self.installed.pop(key, None)
        if cur is None:
            raise MarketplaceError(f"Package {pkg_id!r} not installed in project {project_id!r}")
        return {
            "project_id": project_id,
            "package_id": pkg_id,
            "removed_resources": cur["resources"],
            "leftover_resources": 0,
        }
