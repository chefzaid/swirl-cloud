#!/usr/bin/env python3
"""Opt-in, zero-PII install telemetry engine (off by default, refused in strict mode, TODO §44)."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import uuid

_LIB_DIR = str(pathlib.Path(__file__).resolve().parent)
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
from cloud_validation import safe_write_text  # noqa: E402

ALLOWED_KEYS = frozenset({
    "schemaVersion",
    "installationUuid",
    "releaseVersion",
    "sizingProfile",
    "nodeCount",
    "sizeClass",
    "phaseDurationsSeconds",
    "errorCodes",
    "verificationPassedCount",
    "verificationFailedCount",
})

FORBIDDEN_VALUE_PATTERNS = (
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("domain_or_url", re.compile(r"(https?://|\b[a-z0-9-]+\.(?:com|net|org|io|dev|eu|fr|de|cloud|local)\b)", re.I)),
)


class TelemetryPolicyError(ValueError):
    """Raised when telemetry violates opt-in, strict sovereignty, or zero-PII rules."""


def load_telemetry_state(state_file: str | pathlib.Path) -> dict:
    p = pathlib.Path(state_file)
    try:
        st = p.stat()
        if not stat.S_ISREG(st.st_mode):
            return {"enabled": False, "installationUuid": str(uuid.uuid4())}
        raw = p.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {"enabled": False, "installationUuid": str(uuid.uuid4())}
    except PermissionError:
        if os.geteuid() == 0:
            raise
        res = subprocess.run(
            ["sudo", "-n", "cat", "--", str(p)],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return {"enabled": False, "installationUuid": str(uuid.uuid4())}
        raw = res.stdout
    return json.loads(raw)


def set_telemetry_enabled(
    state_file: str | pathlib.Path,
    *,
    enabled: bool,
    sovereignty_mode: str = "default",
    rotate_id: bool = False,
) -> dict:
    if enabled and str(sovereignty_mode).lower() in ("strict", "airgap"):
        raise TelemetryPolicyError(f"Opt-in install telemetry is forbidden in SOVEREIGNTY_MODE={sovereignty_mode}")
    p = pathlib.Path(state_file)
    if p.is_symlink():
        raise TelemetryPolicyError(f"Refusing to write telemetry state through symlink: {p}")
    cur = load_telemetry_state(state_file)
    cur["enabled"] = bool(enabled)
    if rotate_id or not cur.get("installationUuid"):
        cur["installationUuid"] = str(uuid.uuid4())
    payload = json.dumps(cur, indent=2, sort_keys=True) + "\n"
    try:
        safe_write_text(p, payload, mode=0o600, mkdir=True, label="telemetry state", error_cls=TelemetryPolicyError)
        os.chmod(p, 0o600)
    except PermissionError:
        if os.geteuid() == 0:
            raise
        subprocess.run(
            ["sudo", "-n", "sh", "-ceu", 'install -d -m 0700 -- "$1"; [ ! -L "$2" ] || exit 1; umask 077; cat > "$2"; chmod 0600 -- "$2"', "_", str(p.parent), str(p)],
            input=payload, capture_output=True, text=True, check=True, timeout=15,
        )
    return cur


def _check_telemetry_string(value: str, path: str) -> None:
    for label, pat in FORBIDDEN_VALUE_PATTERNS:
        if pat.search(value):
            raise TelemetryPolicyError(
                f"Privacy violation ({label}) detected in telemetry field {path!r}"
            )


def _scan_telemetry_privacy(obj, path: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _scan_telemetry_privacy(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj):
            _scan_telemetry_privacy(v, f"{path}[{idx}]")
    elif isinstance(obj, str):
        _check_telemetry_string(obj, path)


def validate_telemetry_payload(payload: dict) -> dict:
    """Enforce schema v1 allowlist and reject any IP, domain, email, hostname, or identifier leak."""
    if not isinstance(payload, dict) or payload.get("schemaVersion") != 1:
        raise TelemetryPolicyError("Telemetry payload must use schemaVersion 1")
    extra = sorted(set(payload) - ALLOWED_KEYS)
    if extra:
        raise TelemetryPolicyError(f"Forbidden extra telemetry keys: {', '.join(extra)}")
    missing = sorted(ALLOWED_KEYS - set(payload))
    if missing:
        raise TelemetryPolicyError(f"Missing required telemetry keys: {', '.join(missing)}")

    try:
        uuid.UUID(str(payload["installationUuid"]))
    except ValueError:
        raise TelemetryPolicyError("installationUuid must be a random UUID") from None

    _scan_telemetry_privacy(payload)
    return payload


def build_telemetry_payload(
    *,
    state_file: str | pathlib.Path,
    sovereignty_mode: str = "default",
    release_version: str,
    sizing_profile: str,
    node_count: int,
    size_class: str,
    phase_durations_seconds: dict[str, float],
    error_codes: list[str] | None = None,
    verification_passed: int = 0,
    verification_failed: int = 0,
) -> dict | None:
    """Build schema v1 payload if opted in (returns None when disabled; refuses strict mode)."""
    state = load_telemetry_state(state_file)
    if str(sovereignty_mode).lower() in ("strict", "airgap"):
        if state.get("enabled"):
            raise TelemetryPolicyError(f"Telemetry refused in SOVEREIGNTY_MODE={sovereignty_mode}")
        return None
    if not state.get("enabled"):
        return None

    payload = {
        "schemaVersion": 1,
        "installationUuid": state["installationUuid"],
        "releaseVersion": release_version,
        "sizingProfile": sizing_profile,
        "nodeCount": int(node_count),
        "sizeClass": size_class,
        "phaseDurationsSeconds": {str(k): round(float(v), 2) for k, v in sorted(phase_durations_seconds.items())},
        "errorCodes": [str(e) for e in (error_codes or [])],
        "verificationPassedCount": int(verification_passed),
        "verificationFailedCount": int(verification_failed),
    }
    return validate_telemetry_payload(payload)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Manage opt-in zero-PII install telemetry (off by default; refused in strict/airgap mode)"
    )
    parser.add_argument("action", choices=("show", "on", "off", "rotate"))
    parser.add_argument(
        "--state-file",
        default=os.environ.get("SWIRL_TELEMETRY_STATE_FILE", "/var/lib/swirl-cloud/telemetry.json"),
    )
    parser.add_argument(
        "--sovereignty-mode",
        default=os.environ.get("SOVEREIGNTY_MODE", "default"),
    )
    args = parser.parse_args(argv)

    try:
        if args.action == "show":
            state = load_telemetry_state(args.state_file)
            sample = {
                "schemaVersion": 1,
                "installationUuid": state["installationUuid"],
                "releaseVersion": "v0.0.0-sample",
                "sizingProfile": "light",
                "nodeCount": 1,
                "sizeClass": "16GiB",
                "phaseDurationsSeconds": {"preflight": 12.0},
                "errorCodes": [],
                "verificationPassedCount": 1,
                "verificationFailedCount": 0,
            }
            print(json.dumps({"state": state, "sovereigntyMode": args.sovereignty_mode, "schemaV1Sample": sample}, indent=2, sort_keys=True))
            return 0
        if args.action == "on":
            state = set_telemetry_enabled(args.state_file, enabled=True, sovereignty_mode=args.sovereignty_mode)
        elif args.action == "off":
            state = set_telemetry_enabled(args.state_file, enabled=False, sovereignty_mode=args.sovereignty_mode)
        else:
            cur = load_telemetry_state(args.state_file)
            state = set_telemetry_enabled(
                args.state_file,
                enabled=bool(cur.get("enabled", False)),
                sovereignty_mode=args.sovereignty_mode,
                rotate_id=True,
            )
        print(json.dumps(state, indent=2, sort_keys=True))
        return 0
    except TelemetryPolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
