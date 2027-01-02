#!/usr/bin/env python3
"""Tamper-evident audit/metering seal and online backup/restore for the cloud control plane (ADR 0043, TODO §36/§54).

Mirrors scripts/audit-seal.py's daily gzipped-NDJSON + chained MANIFEST.json convention
so cloud control-plane audit events (including MCP/AI agent actions) and metering intervals
feed straight into Swirl Cloud's Compliance Evidence pack, alongside consistent online
SQLite hot backups with SHA-256 verification and restore-drill validation.
"""

from datetime import date, datetime, timedelta, timezone
import gzip
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3

import cloud_control_plane as cp
import cloud_validation as cv

DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\Z")
SHA256_RE = cv.SHA256_RE
MANIFEST_NAME = "MANIFEST.json"


class EvidenceError(Exception):
    """Base error for control-plane evidence and backup operations."""


class EvidenceTamperError(EvidenceError):
    """Raised when a sealed evidence chain or backup checksum fails verification."""


sha256_file = cv.sha256_file


def _day_bounds(day_value):
    if day_value is None:
        d = datetime.now(timezone.utc).date()
    elif isinstance(day_value, date) and not isinstance(day_value, datetime):
        d = day_value
    else:
        d = date.fromisoformat(str(day_value))
    start = datetime(d.year, d.month, d.day, tzinfo=timezone.utc)
    end = start + timedelta(days=1)
    return d.isoformat(), start.strftime("%Y-%m-%dT%H:%M:%SZ"), end.strftime("%Y-%m-%dT%H:%M:%SZ")


def _sorted_day_dirs(output_dir):
    root = Path(output_dir)
    if not root.exists():
        return []
    return sorted(
        [p for p in root.iterdir() if p.is_dir() and not p.is_symlink() and DAY_RE.fullmatch(p.name)],
        key=lambda p: p.name,
    )


def _safe_open_write(path, mode=0o600):
    p = Path(path)
    if p.is_symlink():
        raise EvidenceError(f"Refusing to write evidence artifact through symlink: {p}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    return os.fdopen(os.open(p, flags, mode), "wb")


def _write_ndjson_gz(path, rows):
    count = 0
    # mtime=0 ensures deterministic gzip output for reproducible checksums.
    with _safe_open_write(path, 0o600) as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        for row in rows:
            line = cv.canonical_json(row) + "\n"
            gz.write(line.encode("utf-8"))
            count += 1
    return count


def seal_control_plane_day(plane, output_dir, *, day=None, org_id=None):
    """Export one UTC day of audit_events and metering_intervals into a chained seal directory."""
    day_str, start_iso, end_iso = _day_bounds(day)
    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    day_dir = root / day_str
    day_dir.mkdir(parents=True, exist_ok=True)

    prior_dirs = [p for p in _sorted_day_dirs(root) if p.name < day_str and (p / MANIFEST_NAME).exists()]
    prev_day = prior_dirs[-1].name if prior_dirs else None
    prev_sha = sha256_file(prior_dirs[-1] / MANIFEST_NAME) if prior_dirs else None

    audit_sql = "SELECT * FROM audit_events WHERE timestamp >= ? AND timestamp < ?"
    audit_params = [start_iso, end_iso]
    if org_id:
        audit_sql += " AND org_id = ?"
        audit_params.append(org_id)
    audit_sql += " ORDER BY timestamp ASC, id ASC"
    audit_rows = [dict(r) for r in plane.conn.execute(audit_sql, audit_params).fetchall()]

    meter_sql = "SELECT * FROM metering_intervals WHERE started_at < ? AND (ended_at IS NULL OR ended_at >= ?)"
    meter_params = [end_iso, start_iso]
    if org_id:
        meter_sql += " AND org_id = ?"
        meter_params.append(org_id)
    meter_sql += " ORDER BY started_at ASC, id ASC"
    meter_rows = [dict(r) for r in plane.conn.execute(meter_sql, meter_params).fetchall()]

    audit_file = day_dir / "audit_events.ndjson.gz"
    meter_file = day_dir / "metering_intervals.ndjson.gz"
    audit_count = _write_ndjson_gz(audit_file, audit_rows)
    meter_count = _write_ndjson_gz(meter_file, meter_rows)

    manifest = {
        "schemaVersion": 1,
        "source": "swirl-cloud-control-plane",
        "day": day_str,
        "org_id": org_id,
        "previous_day": prev_day,
        "previous_manifest_sha256": prev_sha,
        "files": {
            "audit_events.ndjson.gz": {
                "sha256": sha256_file(audit_file),
                "count": audit_count,
            },
            "metering_intervals.ndjson.gz": {
                "sha256": sha256_file(meter_file),
                "count": meter_count,
            },
        },
    }
    manifest_path = day_dir / MANIFEST_NAME
    with _safe_open_write(manifest_path, 0o600) as handle:
        handle.write((json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return {
        "day": day_str,
        "manifest_path": str(manifest_path),
        "manifest_sha256": sha256_file(manifest_path),
        "manifest": manifest,
    }


def _verify_sealed_file_record_count(day_dir: Path, fname: str, fpath: Path, claimed_count, errors: list[str]) -> None:
    if isinstance(claimed_count, bool) or not isinstance(claimed_count, int) or claimed_count < 0:
        errors.append(f"{day_dir.name}: {fname} invalid record count {claimed_count!r}")
        return
    try:
        with gzip.open(fpath, "rt", encoding="utf-8") as handle:
            lines = [ln for ln in handle if ln.strip()]
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"{day_dir.name}: {fname} corrupted gzip stream: {exc}")
        return
    if len(lines) != claimed_count:
        errors.append(f"{day_dir.name}: {fname} record count {len(lines)} != {claimed_count}")


def _verify_single_sealed_file(day_dir: Path, day_root: Path, fname: str, meta: dict, errors: list[str]) -> None:
    raw_path = day_dir / fname
    if raw_path.is_symlink():
        errors.append(f"{day_dir.name}: symlinked sealed file {fname!r}")
        return
    fpath = raw_path.resolve()
    if fpath.parent != day_root:
        errors.append(f"{day_dir.name}: path traversal in sealed file {fname!r}")
        return
    if not fpath.exists():
        errors.append(f"{day_dir.name}: missing sealed file {fname}")
        return
    actual_sha = sha256_file(fpath)
    claimed_sha = meta.get("sha256")
    if not isinstance(claimed_sha, str) or not SHA256_RE.fullmatch(claimed_sha) or not hmac.compare_digest(actual_sha, claimed_sha):
        errors.append(f"{day_dir.name}: {fname} sha256 mismatch")
        return
    _verify_sealed_file_record_count(day_dir, fname, fpath, meta.get("count"), errors)


def _verify_day_sealed_files(day_dir: Path, files_map: dict, errors: list[str]) -> None:
    day_root = day_dir.resolve()
    listed_names = set()
    for fname, meta in files_map.items():
        if not isinstance(fname, str) or Path(fname).name != fname or fname in ("", ".", ".."):
            errors.append(f"{day_dir.name}: invalid sealed filename {fname!r}")
            continue
        if not isinstance(meta, dict):
            errors.append(f"{day_dir.name}: malformed metadata for {fname!r}")
            continue
        listed_names.add(fname)
        _verify_single_sealed_file(day_dir, day_root, fname, meta, errors)

    for entry in day_dir.iterdir():
        if entry.name != MANIFEST_NAME and entry.name not in listed_names:
            errors.append(f"{day_dir.name}: unlisted file {entry.name!r} in sealed directory")


def _load_day_manifest(day_dir: Path, errors: list[str]) -> tuple[Path, dict | None]:
    manifest_path = day_dir / MANIFEST_NAME
    if not manifest_path.exists() or manifest_path.is_symlink():
        errors.append(f"{day_dir.name}: missing or symlinked {MANIFEST_NAME}")
        return manifest_path, None
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"{day_dir.name}: malformed {MANIFEST_NAME}: {exc}")
        return manifest_path, None
    if not isinstance(manifest, dict):
        errors.append(f"{day_dir.name}: {MANIFEST_NAME} must be a JSON object")
        return manifest_path, None
    return manifest_path, manifest


def _verify_day_chain_links(day_dir: Path, manifest: dict, expected_prev_day, expected_prev_sha, errors: list[str]) -> None:
    if manifest.get("day") != day_dir.name:
        errors.append(f"{day_dir.name}: manifest day {manifest.get('day')!r} does not match directory")
    if manifest.get("previous_day") != expected_prev_day:
        errors.append(
            f"{day_dir.name}: previous_day={manifest.get('previous_day')!r}, expected {expected_prev_day!r}"
        )
    prev_sha_claim = manifest.get("previous_manifest_sha256")
    if expected_prev_sha is None:
        if prev_sha_claim is not None:
            errors.append(f"{day_dir.name}: previous_manifest_sha256 chain link broken")
    elif not isinstance(prev_sha_claim, str) or not hmac.compare_digest(prev_sha_claim, expected_prev_sha):
        errors.append(f"{day_dir.name}: previous_manifest_sha256 chain link broken")


def verify_evidence_chain(output_dir):
    """Verify every daily seal's file hashes, line counts, and previous_manifest_sha256 links."""
    day_dirs = _sorted_day_dirs(output_dir)
    if not day_dirs:
        return {"valid": False, "days_checked": 0, "errors": ["No sealed day directories found"]}

    errors = []
    expected_prev_day = None
    expected_prev_sha = None
    required_files = ("audit_events.ndjson.gz", "metering_intervals.ndjson.gz")

    for day_dir in day_dirs:
        manifest_path, manifest = _load_day_manifest(day_dir, errors)
        if manifest is None:
            continue
        _verify_day_chain_links(day_dir, manifest, expected_prev_day, expected_prev_sha, errors)
        files_map = manifest.get("files")
        if not isinstance(files_map, dict) or any(req not in files_map for req in required_files):
            errors.append(f"{day_dir.name}: manifest missing required sealed files")
        else:
            _verify_day_sealed_files(day_dir, files_map, errors)
        expected_prev_day = day_dir.name
        expected_prev_sha = sha256_file(manifest_path)

    return {
        "valid": len(errors) == 0,
        "days_checked": len(day_dirs),
        "latest_day": day_dirs[-1].name,
        "latest_manifest_sha256": expected_prev_sha,
        "errors": errors,
    }


def backup_control_plane_db(plane, backup_path):
    """Create a consistent online SQLite hot backup with SHA-256 sidecar and integrity check."""
    dest = Path(backup_path)
    sidecar = Path(f"{dest}.sha256")
    if dest.is_symlink() or sidecar.is_symlink():
        raise EvidenceError("Refusing to write backup or sidecar through a symlink")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    if tmp.is_symlink():
        raise EvidenceError("Refusing symlinked temporary backup path")
    if tmp.exists():
        tmp.unlink()
    dst_conn = sqlite3.connect(str(tmp))
    try:
        plane.conn.backup(dst_conn)
        integrity = dst_conn.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise EvidenceError(f"Backup failed PRAGMA integrity_check: {integrity}")
        counts = {}
        for table in ("resources", "metering_intervals", "api_keys", "audit_events", "hosts", "snapshots"):
            counts[table] = dst_conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        dst_conn.close()
    tmp.replace(dest)
    digest = sha256_file(dest)
    sidecar = Path(f"{dest}.sha256")
    with _safe_open_write(sidecar, 0o600) as handle:
        handle.write(f"{digest}  {dest.name}\n".encode("utf-8"))
    return {
        "path": str(dest),
        "sidecar": str(sidecar),
        "sha256": digest,
        "size_bytes": dest.stat().st_size,
        "integrity_ok": True,
        "counts": counts,
    }


def _verify_backup_sidecar(src: Path) -> str:
    sidecar = Path(f"{src}.sha256")
    if not src.exists() or not sidecar.exists() or src.is_symlink() or sidecar.is_symlink():
        raise EvidenceError("Backup file or .sha256 sidecar is missing or symlinked")
    sidecar_parts = sidecar.read_text(encoding="utf-8").strip().split()
    if not sidecar_parts:
        raise EvidenceTamperError("Backup .sha256 sidecar is empty")
    expected_sha = sidecar_parts[0]
    if not SHA256_RE.fullmatch(expected_sha):
        raise EvidenceTamperError(f"Malformed backup SHA-256 digest in sidecar: {expected_sha!r}")
    actual_sha = sha256_file(src)
    if not hmac.compare_digest(actual_sha, expected_sha):
        raise EvidenceTamperError(f"Backup SHA-256 mismatch: expected {expected_sha}, got {actual_sha}")
    return actual_sha


def restore_and_verify_backup(backup_path, restore_path):
    """Verify backup SHA-256 sidecar, restore to restore_path, and validate integrity + schema."""
    src = Path(backup_path)
    actual_sha = _verify_backup_sidecar(src)

    dst = Path(restore_path)
    if dst.is_symlink():
        raise EvidenceError("Refusing to restore database over a symlink")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)

    restored = cp.CloudControlPlane(dst)
    try:
        integrity = restored.conn.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise EvidenceError(f"Restored DB failed PRAGMA integrity_check: {integrity}")
        counts = {}
        for table in ("resources", "metering_intervals", "api_keys", "audit_events", "hosts", "snapshots"):
            counts[table] = restored.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        restored.close()

    return {
        "restored_path": str(dst),
        "sha256": actual_sha,
        "integrity_ok": True,
        "counts": counts,
    }
