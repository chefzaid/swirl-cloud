#!/usr/bin/env python3
"""Full sovereign installation export manifest builder & offline verifier (TODO §42).

Catalogues all 11 sovereign export domains (Git bundles, OCI registry layouts,
PostgreSQL/MongoDB dumps, object storage, Keycloak realm, customer-key-encrypted
Vault KV, Odoo DB & filestore, Grafana dashboards, Argo CD Applications, and
13-month reports/audit store), records explicit exclusions with reasons, refuses
plaintext Vault exports, and verifies every file's SHA-256 checksum offline.
"""

from __future__ import annotations

from datetime import datetime
import hmac
import json
from pathlib import Path

from cloud_validation import (
    SHA256_RE as _SHA256_RE,
    safe_write_text as _cv_safe_write_text,
    sha256_file as _sha256_file,
    utc_now_iso as _cv_utc_now_iso,
)

REQUIRED_DOMAINS = frozenset(
    {
        "git_bundles",
        "oci_registry_layout",
        "postgres_dumps",
        "mongodb_dumps",
        "object_storage",
        "keycloak_realm",
        "vault_kv_encrypted",
        "odoo_db_and_filestore",
        "grafana_dashboards",
        "argocd_applications",
        "reports_and_audit_store",
    }
)
ENCRYPTED_SUFFIXES = (".age", ".gpg", ".enc")


class FullExportError(ValueError):
    pass


def _has_symlink_component(base: Path, rel_path: str) -> bool:
    cur = base
    for part in Path(rel_path).parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _resolve_safe_export_file(base: Path, base_resolved: Path, rel_path: str, seen_paths: set[str]) -> Path:
    if not rel_path or rel_path.startswith("/") or ".." in Path(rel_path).parts:
        raise FullExportError(f"Unsafe export relative path {rel_path!r}")
    if rel_path in seen_paths:
        raise FullExportError(f"Duplicate export artifact path {rel_path!r}")
    seen_paths.add(rel_path)
    if _has_symlink_component(base, rel_path):
        raise FullExportError(f"Symlinked export artifact is forbidden: {rel_path!r}")
    full_path = (base / rel_path).resolve()
    try:
        full_path.relative_to(base_resolved)
    except ValueError as exc:
        raise FullExportError(f"Export path escapes export directory: {rel_path!r}") from exc
    if not full_path.is_file():
        raise FullExportError(f"Exported file missing on disk: {rel_path}")
    return full_path


def _record_export_artifact(base: Path, base_resolved: Path, item: object, seen_paths: set[str]) -> tuple[str, dict]:
    if not isinstance(item, dict):
        raise FullExportError("Each export artifact entry must be an object")
    domain = str(item.get("domain", "")).strip()
    rel_path = str(item.get("path", "")).strip()
    if domain not in REQUIRED_DOMAINS:
        raise FullExportError(f"Unknown export domain {domain!r}")
    full_path = _resolve_safe_export_file(base, base_resolved, rel_path, seen_paths)
    if domain == "vault_kv_encrypted":
        if item.get("encrypted_to_customer_key") is not True:
            raise FullExportError("vault_kv_encrypted artifact must set encrypted_to_customer_key=True")
        if not rel_path.endswith(ENCRYPTED_SUFFIXES):
            raise FullExportError(
                f"Vault KV export {rel_path!r} must be encrypted ({', '.join(ENCRYPTED_SUFFIXES)}), never plaintext"
            )
    enc_flag = item.get("encrypted_to_customer_key", False)
    if not isinstance(enc_flag, bool):
        raise FullExportError(f"encrypted_to_customer_key must be a boolean for {rel_path!r}")
    return domain, {
        "domain": domain,
        "path": rel_path,
        "bytes": full_path.stat().st_size,
        "sha256": _sha256_file(full_path),
        "encrypted_to_customer_key": enc_flag,
    }


def _normalize_export_exclusions(exclusions: list[dict] | None) -> list[dict]:
    clean_exclusions = []
    for exc in exclusions or []:
        if not isinstance(exc, dict):
            raise FullExportError("Every excluded item must be an object with path and reason")
        epath = str(exc.get("path", "")).strip()
        reason = str(exc.get("reason", "")).strip()
        if not epath or not reason:
            raise FullExportError("Every excluded item must declare both path and reason")
        clean_exclusions.append({"path": epath, "reason": reason})
    return clean_exclusions


def build_export_manifest(
    *,
    export_dir: str | Path,
    installation_id: str,
    artifacts: list[dict],
    exclusions: list[dict] | None = None,
    customer_key_fingerprint: str = "",
    now: datetime | None = None,
) -> dict:
    """Hash all exported files under export_dir and write EXPORT-MANIFEST.json."""
    base = Path(export_dir)
    if base.is_symlink() or not base.is_dir():
        raise FullExportError(f"Export directory does not exist or is a symlink: {base}")
    if not isinstance(installation_id, str) or not installation_id.strip():
        raise FullExportError("installation_id must be non-empty")
    if not isinstance(customer_key_fingerprint, str) or not customer_key_fingerprint.strip():
        raise FullExportError("customer_key_fingerprint is required to verify Vault KV encryption")

    seen_domains: set[str] = set()
    seen_paths: set[str] = set()
    recorded_files: list[dict] = []
    base_resolved = base.resolve()
    for item in artifacts:
        domain, rec = _record_export_artifact(base, base_resolved, item, seen_paths)
        seen_domains.add(domain)
        recorded_files.append(rec)

    missing_domains = sorted(REQUIRED_DOMAINS - seen_domains)
    if missing_domains:
        raise FullExportError(f"Export missing required domain(s): {', '.join(missing_domains)}")

    clean_exclusions = _normalize_export_exclusions(exclusions)

    manifest = {
        "schemaVersion": 1,
        "installation_id": installation_id,
        "exported_at": _cv_utc_now_iso(now),
        "customer_key_fingerprint": customer_key_fingerprint.strip(),
        "domains_count": len(seen_domains),
        "files": sorted(recorded_files, key=lambda r: r["path"]),
        "exclusions": clean_exclusions,
    }
    _cv_safe_write_text(
        base / "EXPORT-MANIFEST.json",
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        mode=0o600,
        label="EXPORT-MANIFEST.json",
        error_cls=FullExportError,
    )
    return manifest


def _resolve_manifest_file(base: Path, base_resolved: Path, rel: str) -> tuple[Path | None, str | None]:
    if not rel or rel.startswith("/") or ".." in Path(rel).parts:
        return None, f"Unsafe manifest relative path: {rel!r}"
    raw_path = base / rel
    if _has_symlink_component(base, rel):
        return None, f"Symlinked exported file forbidden: {rel!r}"
    full_path = raw_path.resolve()
    try:
        full_path.relative_to(base_resolved)
    except ValueError:
        return None, f"Manifest path escapes export directory: {rel!r}"
    if not full_path.is_file():
        return None, f"Missing exported file: {rel}"
    return full_path, None


def _verify_export_manifest_entry(base: Path, base_resolved: Path, entry: object) -> tuple[str | None, str | None]:
    """Validate one manifest file entry. Returns (verified_domain, error_message)."""
    if not isinstance(entry, dict):
        return None, "Manifest file entry must be an object"
    domain = str(entry.get("domain", "")).strip()
    if domain not in REQUIRED_DOMAINS:
        return None, f"Unknown manifest export domain: {domain!r}"
    rel = str(entry.get("path", "") or "").strip()
    full_path, path_err = _resolve_manifest_file(base, base_resolved, rel)
    if path_err is not None or full_path is None:
        return None, path_err
    actual_hash = _sha256_file(full_path)
    claimed_hash = entry.get("sha256")
    if not isinstance(claimed_hash, str) or not _SHA256_RE.fullmatch(claimed_hash) or not hmac.compare_digest(actual_hash, claimed_hash):
        return None, f"SHA-256 mismatch for {rel}: expected {claimed_hash}, got {actual_hash}"
    if domain == "vault_kv_encrypted" and (not rel.endswith(ENCRYPTED_SUFFIXES) or entry.get("encrypted_to_customer_key") is not True):
        return None, f"Unencrypted Vault export detected: {rel}"
    return domain, None


def _load_export_manifest(base: Path) -> tuple[dict | None, dict | None]:
    if base.is_symlink() or not base.is_dir():
        return None, {"passed": False, "verified_files": 0, "domains_verified": 0,
                      "failures": [f"Missing or symlinked export directory: {base}"]}
    manifest_path = base / "EXPORT-MANIFEST.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return None, {"passed": False, "verified_files": 0, "domains_verified": 0,
                      "failures": ["Missing or symlinked EXPORT-MANIFEST.json"]}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        return None, {"passed": False, "failures": [f"Malformed EXPORT-MANIFEST.json: {exc}"]}
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        return None, {"passed": False, "failures": ["EXPORT-MANIFEST.json must contain a files list"]}
    return manifest, None


def verify_export_directory(export_dir: str | Path) -> dict:
    """Verify an export directory completely offline against EXPORT-MANIFEST.json."""
    base = Path(export_dir)
    manifest, err_result = _load_export_manifest(base)
    if err_result is not None or manifest is None:
        return err_result or {"passed": False, "failures": ["Malformed EXPORT-MANIFEST.json"]}

    failures: list[str] = []
    if not isinstance(manifest.get("customer_key_fingerprint"), str) or not manifest["customer_key_fingerprint"].strip():
        failures.append("Manifest missing customer_key_fingerprint")
    seen_domains: set[str] = set()
    verified_files = 0

    base_resolved = base.resolve()
    for entry in manifest["files"]:
        domain, err = _verify_export_manifest_entry(base, base_resolved, entry)
        if err is not None:
            failures.append(err)
            continue
        seen_domains.add(domain)
        verified_files += 1

    missing_domains = sorted(REQUIRED_DOMAINS - seen_domains)
    if missing_domains:
        failures.append(f"Manifest missing required domain(s): {', '.join(missing_domains)}")

    return {
        "passed": not failures,
        "verified_files": verified_files,
        "domains_verified": len(seen_domains),
        "failures": failures,
    }
