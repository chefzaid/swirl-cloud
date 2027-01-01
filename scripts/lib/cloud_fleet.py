#!/usr/bin/env python3
"""Multi-cluster fleet registration & zero-PII partner telemetry aggregator (TODO §39, §59).

Allows MSP partners (or Swirl Cloud operators) to monitor the health, release
currency, backup/restore drill freshness, and compliance posture of multiple
customer Swirl Cloud installations without ever collecting customer PII,
credentials, domains, or application data.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import math
import pathlib
import re
import secrets
import sys

LIB_DIR = pathlib.Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import cloud_control_plane as cp  # noqa: E402
import cloud_validation as cv  # noqa: E402

FLEET_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS fleet_installations (
    installation_id TEXT PRIMARY KEY,
    partner_id TEXT NOT NULL,
    release_version TEXT NOT NULL,
    sizing_profile TEXT NOT NULL,
    sector_profile TEXT NOT NULL,
    sovereignty_mode TEXT NOT NULL,
    country_code TEXT NOT NULL,
    node_count INTEGER NOT NULL,
    compliance_pass_ratio REAL NOT NULL,
    active_alerts INTEGER NOT NULL DEFAULT 0,
    eol_warnings INTEGER NOT NULL DEFAULT 0,
    last_backup_at TEXT NOT NULL,
    last_restore_drill_at TEXT NOT NULL,
    last_heartbeat_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS fleet_enrollment_keys (
    installation_id TEXT PRIMARY KEY,
    partner_id TEXT NOT NULL,
    hmac_secret TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);
"""

ALLOWED_HEARTBEAT_KEYS = frozenset({
    "installation_id",
    "partner_id",
    "release_version",
    "sizing_profile",
    "sector_profile",
    "sovereignty_mode",
    "country_code",
    "node_count",
    "compliance_pass_ratio",
    "active_alerts",
    "eol_warnings",
    "last_backup_at",
    "last_restore_drill_at",
    "metadata",
})

FORBIDDEN_PII_KEYS = frozenset({
    "email", "emails", "user", "users", "username", "customer_name", "company",
    "secret", "secrets", "token", "password", "ip", "ip_address", "domain", "hostname",
    "phone", "address", "iban", "vat",
})

EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}")
INSTALL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,62}\Z")
COUNTRY_RE = re.compile(r"^[A-Z]{2}\Z")
SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-[a-zA-Z0-9.]+)?\Z")


class FleetError(ValueError):
    """Raised when a fleet heartbeat violates schema, zero-PII, or partner isolation rules."""


def ensure_fleet_schema(plane: cp.CloudControlPlane) -> None:
    plane.conn.executescript(FLEET_SCHEMA_SQL)


def _scan_for_pii(obj, path: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in FORBIDDEN_PII_KEYS:
                raise FleetError(f"Zero-PII violation: forbidden field {k!r} at {path or 'root'}")
            _scan_for_pii(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_for_pii(item, f"{path}[{idx}]")
    elif isinstance(obj, str) and EMAIL_RE.search(obj):
        raise FleetError(f"Zero-PII violation: email-like value detected at {path or 'root'}")


def _parse_iso(ts: str) -> datetime:
    return cv.parse_iso_utc(ts, error_cls=FleetError)


def _parse_minor_version(ver: str) -> tuple[int, int, int]:
    m = SEMVER_RE.fullmatch(ver.strip())
    if not m:
        raise FleetError(f"Invalid release_version {ver!r}; expected semver like v1.4.0")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _parse_int_field(payload: dict, key: str, default: int) -> int:
    raw = payload.get(key, default)
    if isinstance(raw, bool):
        raise FleetError(f"{key} must be an integer")
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise FleetError(f"{key} must be an integer") from None


def _parse_float_field(payload: dict, key: str, default: float) -> float:
    raw = payload.get(key, default)
    if isinstance(raw, bool):
        raise FleetError(f"{key} must be a finite number")
    try:
        val = float(raw)
    except (TypeError, ValueError):
        raise FleetError(f"{key} must be a finite number") from None
    if not math.isfinite(val):
        raise FleetError(f"{key} must be a finite number")
    return val


def _validate_heartbeat_metrics(payload: dict) -> tuple:
    node_count = _parse_int_field(payload, "node_count", 1)
    if node_count < 1:
        raise FleetError("node_count must be >= 1")
    ratio = _parse_float_field(payload, "compliance_pass_ratio", 0.0)
    if not (0.0 <= ratio <= 1.0):
        raise FleetError("compliance_pass_ratio must be between 0.0 and 1.0")
    active_alerts = _parse_int_field(payload, "active_alerts", 0)
    eol_warnings = _parse_int_field(payload, "eol_warnings", 0)
    if active_alerts < 0 or eol_warnings < 0:
        raise FleetError("active_alerts and eol_warnings must be non-negative")
    last_backup_at = str(payload.get("last_backup_at", ""))
    last_restore_drill_at = str(payload.get("last_restore_drill_at", ""))
    _parse_iso(last_backup_at)
    _parse_iso(last_restore_drill_at)
    metadata = payload.get("metadata") or {}
    if not isinstance(metadata, dict):
        raise FleetError("metadata must be an object")
    return node_count, ratio, active_alerts, eol_warnings, last_backup_at, last_restore_drill_at, metadata


def _validate_heartbeat_payload(payload: dict) -> tuple:
    if not isinstance(payload, dict):
        raise FleetError("Heartbeat payload must be a JSON object")

    _scan_for_pii(payload)
    unknown = sorted(set(payload) - ALLOWED_HEARTBEAT_KEYS)
    if unknown:
        raise FleetError(f"Unknown heartbeat fields rejected by zero-PII allowlist: {', '.join(unknown)}")

    inst_id = str(payload.get("installation_id", ""))
    partner_id = str(payload.get("partner_id", ""))
    if not INSTALL_ID_RE.fullmatch(inst_id):
        raise FleetError(f"Invalid installation_id {inst_id!r}")
    if not INSTALL_ID_RE.fullmatch(partner_id):
        raise FleetError(f"Invalid partner_id {partner_id!r}")

    release_version = str(payload.get("release_version", ""))
    _parse_minor_version(release_version)

    sizing_profile = str(payload.get("sizing_profile", "standard"))
    sector_profile = str(payload.get("sector_profile", "general"))
    sovereignty_mode = str(payload.get("sovereignty_mode", "default"))
    if sovereignty_mode not in ("default", "strict"):
        raise FleetError(f"Invalid sovereignty_mode {sovereignty_mode!r}")

    country_code = str(payload.get("country_code", "")).upper()
    if not COUNTRY_RE.fullmatch(country_code):
        raise FleetError(f"Invalid ISO-3166 country_code {country_code!r}")

    node_count, ratio, active_alerts, eol_warnings, last_backup_at, last_restore_drill_at, metadata = _validate_heartbeat_metrics(payload)

    return (
        inst_id, partner_id, release_version, sizing_profile, sector_profile,
        sovereignty_mode, country_code, node_count, ratio,
        active_alerts, eol_warnings, last_backup_at, last_restore_drill_at, metadata,
    )


def record_heartbeat(
    plane: cp.CloudControlPlane,
    payload: dict,
    *,
    now: datetime | None = None,
) -> dict:
    """Validate and upsert a zero-PII installation heartbeat."""
    ensure_fleet_schema(plane)
    (
        inst_id, partner_id, release_version, sizing_profile, sector_profile,
        sovereignty_mode, country_code, node_count, ratio,
        active_alerts, eol_warnings, last_backup_at, last_restore_drill_at, metadata,
    ) = _validate_heartbeat_payload(payload)

    # Prevent hijacking another partner's installation_id
    existing = plane.conn.execute(
        "SELECT partner_id FROM fleet_installations WHERE installation_id=?",
        (inst_id,),
    ).fetchone()
    if existing is not None and existing["partner_id"] != partner_id:
        raise cp.AuthorizationError(
            f"Installation {inst_id!r} belongs to another partner and cannot be overwritten"
        )

    ts = cp.iso(now)
    plane.conn.execute(
        """INSERT INTO fleet_installations (
               installation_id, partner_id, release_version, sizing_profile, sector_profile,
               sovereignty_mode, country_code, node_count, compliance_pass_ratio,
               active_alerts, eol_warnings, last_backup_at, last_restore_drill_at,
               last_heartbeat_at, metadata_json
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(installation_id) DO UPDATE SET
               release_version=excluded.release_version,
               sizing_profile=excluded.sizing_profile,
               sector_profile=excluded.sector_profile,
               sovereignty_mode=excluded.sovereignty_mode,
               country_code=excluded.country_code,
               node_count=excluded.node_count,
               compliance_pass_ratio=excluded.compliance_pass_ratio,
               active_alerts=excluded.active_alerts,
               eol_warnings=excluded.eol_warnings,
               last_backup_at=excluded.last_backup_at,
               last_restore_drill_at=excluded.last_restore_drill_at,
               last_heartbeat_at=excluded.last_heartbeat_at,
               metadata_json=excluded.metadata_json""",
        (
            inst_id, partner_id, release_version, sizing_profile, sector_profile,
            sovereignty_mode, country_code, node_count, ratio,
            active_alerts, eol_warnings, last_backup_at, last_restore_drill_at,
            ts, json.dumps(metadata, sort_keys=True),
        ),
    )
    plane.conn.commit()
    return get_installation(plane, inst_id, partner_id=partner_id)


def _row_to_dict(row) -> dict:
    d = dict(row)
    d["metadata"] = json.loads(d.pop("metadata_json"))
    return d


def get_installation(
    plane: cp.CloudControlPlane,
    installation_id: str,
    *,
    partner_id: str | None = None,
) -> dict:
    ensure_fleet_schema(plane)
    row = plane.conn.execute(
        "SELECT * FROM fleet_installations WHERE installation_id=?",
        (installation_id,),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Installation {installation_id!r} not found")
    if partner_id is not None and row["partner_id"] != partner_id:
        raise cp.AuthorizationError(f"Partner {partner_id!r} cannot access installation {installation_id!r}")
    return _row_to_dict(row)


def list_installations(
    plane: cp.CloudControlPlane,
    *,
    partner_id: str,
) -> list[dict]:
    """List installations strictly scoped to one partner."""
    ensure_fleet_schema(plane)
    rows = plane.conn.execute(
        "SELECT * FROM fleet_installations WHERE partner_id=? ORDER BY installation_id",
        (partner_id,),
    ).fetchall()
    return [_row_to_dict(r) for r in rows]


def _collect_installation_issues(
    inst: dict,
    *,
    ref_now: datetime,
    cur_maj: int,
    cur_min: int,
    current_release: str,
    stale_hours: int,
    backup_max_hours: int,
    restore_drill_max_days: int,
    min_compliance_ratio: float,
) -> list[str]:
    issues: list[str] = []
    hb_age = ref_now - _parse_iso(inst["last_heartbeat_at"])
    if hb_age > timedelta(hours=stale_hours):
        issues.append(f"stale_heartbeat ({int(hb_age.total_seconds() // 3600)}h old)")
    bkp_age = ref_now - _parse_iso(inst["last_backup_at"])
    if bkp_age > timedelta(hours=backup_max_hours):
        issues.append(f"backup_overdue ({int(bkp_age.total_seconds() // 3600)}h old)")
    drill_age = ref_now - _parse_iso(inst["last_restore_drill_at"])
    if drill_age > timedelta(days=restore_drill_max_days):
        issues.append(f"restore_drill_overdue ({drill_age.days}d > {restore_drill_max_days}d)")
    if inst["compliance_pass_ratio"] < min_compliance_ratio:
        issues.append(f"compliance_below_target ({inst['compliance_pass_ratio']:.2f} < {min_compliance_ratio:.2f})")
    if inst["active_alerts"] > 0:
        issues.append(f"active_alerts ({inst['active_alerts']})")
    if inst["eol_warnings"] > 0:
        issues.append(f"eol_warnings ({inst['eol_warnings']})")
    maj, minor, _ = _parse_minor_version(inst["release_version"])
    if maj < cur_maj or (maj == cur_maj and cur_min - minor >= 2):
        issues.append(f"version_behind_n_minus_1 ({inst['release_version']} vs {current_release})")
    return issues


def fleet_health_report(
    plane: cp.CloudControlPlane,
    *,
    partner_id: str,
    current_release: str = "v1.4.0",
    now: datetime | None = None,
    stale_hours: int = 24,
    backup_max_hours: int = 24,
    restore_drill_max_days: int = 183,
    min_compliance_ratio: float = 0.95,
) -> dict:
    """Evaluate partner fleet posture and flag attention items."""
    for label, val in (
        ("stale_hours", stale_hours),
        ("backup_max_hours", backup_max_hours),
        ("restore_drill_max_days", restore_drill_max_days),
    ):
        if isinstance(val, bool) or int(val) < 1:
            raise FleetError(f"{label} must be a positive integer")
    if isinstance(min_compliance_ratio, bool) or not math.isfinite(float(min_compliance_ratio)) or not (0.0 <= float(min_compliance_ratio) <= 1.0):
        raise FleetError("min_compliance_ratio must be a finite number between 0.0 and 1.0")
    ref_now = now or cp.utcnow()
    cur_maj, cur_min, _ = _parse_minor_version(current_release)
    items = list_installations(plane, partner_id=partner_id)
    attention: list[dict] = []
    healthy = 0

    for inst in items:
        issues = _collect_installation_issues(
            inst, ref_now=ref_now, cur_maj=cur_maj, cur_min=cur_min,
            current_release=current_release, stale_hours=stale_hours,
            backup_max_hours=backup_max_hours, restore_drill_max_days=restore_drill_max_days,
            min_compliance_ratio=min_compliance_ratio,
        )
        if issues:
            attention.append({
                "installation_id": inst["installation_id"],
                "release_version": inst["release_version"],
                "issues": issues,
            })
        else:
            healthy += 1

    return {
        "partner_id": partner_id,
        "evaluated_at": cp.iso(ref_now),
        "current_release": current_release,
        "total_installations": len(items),
        "healthy_installations": healthy,
        "attention_required": len(attention),
        "total_nodes": sum(i["node_count"] for i in items),
        "attention": attention,
    }


def enroll_installation(
    plane: cp.CloudControlPlane,
    *,
    installation_id: str,
    partner_id: str,
    actor: str = "admin",
) -> dict:
    """Issue a dedicated HMAC-SHA256 signing key for an enrolled customer cluster heartbeat."""
    ensure_fleet_schema(plane)
    if not INSTALL_ID_RE.fullmatch(str(installation_id or "")):
        raise FleetError(f"Invalid installation_id {installation_id!r}")
    if not INSTALL_ID_RE.fullmatch(str(partner_id or "")):
        raise FleetError(f"Invalid partner_id {partner_id!r}")
    for tbl in ("fleet_enrollment_keys", "fleet_installations"):
        owner_row = plane.conn.execute(
            f"SELECT partner_id FROM {tbl} WHERE installation_id = ?",
            (installation_id,),
        ).fetchone()
        if owner_row is not None and owner_row[0] != partner_id:
            raise cp.AuthorizationError(
                f"Installation {installation_id!r} belongs to another partner and cannot be re-enrolled"
            )
    hmac_secret = f"swirl_flt_{secrets.token_hex(24)}"
    now_s = cp.iso(datetime.now(timezone.utc))
    plane.conn.execute(
        """
        INSERT INTO fleet_enrollment_keys (installation_id, partner_id, hmac_secret, created_by, created_at, revoked_at)
        VALUES (?, ?, ?, ?, ?, NULL)
        ON CONFLICT(installation_id) DO UPDATE SET
          partner_id = excluded.partner_id,
          hmac_secret = excluded.hmac_secret,
          created_by = excluded.created_by,
          created_at = excluded.created_at,
          revoked_at = NULL
        """,
        (installation_id, partner_id, hmac_secret, actor, now_s),
    )
    plane.conn.commit()
    return {
        "installation_id": installation_id,
        "partner_id": partner_id,
        "hmac_secret": hmac_secret,
        "heartbeat_endpoint": "/v1/fleet/heartbeat",
        "created_at": now_s,
    }


def verify_and_ingest_signed_heartbeat(
    plane: cp.CloudControlPlane,
    *,
    installation_id: str,
    raw_body: bytes,
    signature_header: str,
) -> dict:
    """Verify HMAC-SHA256 signature on an outbound cluster heartbeat and record zero-PII telemetry."""
    ensure_fleet_schema(plane)
    row = plane.conn.execute(
        "SELECT partner_id, hmac_secret, revoked_at FROM fleet_enrollment_keys WHERE installation_id = ?",
        (installation_id,),
    ).fetchone()
    if not row or row[2] is not None:
        raise PermissionError(f"Unknown or revoked fleet installation {installation_id!r}")
    partner_id, secret = row[0], row[1]
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, str(signature_header or "")):
        raise PermissionError("Invalid X-Swirl-Signature-256 heartbeat signature")
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FleetError(f"Malformed heartbeat JSON payload: {exc}") from None
    if not isinstance(payload, dict):
        raise FleetError("Heartbeat payload must be a JSON object")
    if payload.get("installation_id") != installation_id or payload.get("partner_id") != partner_id:
        raise FleetError("Heartbeat installation_id/partner_id must match enrolled key identity")
    return record_heartbeat(plane, payload)
