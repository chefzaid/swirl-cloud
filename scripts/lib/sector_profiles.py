#!/usr/bin/env python3
"""Data-driven Sector Starting Points loader and cross-validator (TODO §61)."""

import argparse
import json
from pathlib import Path
import re
import sys

LIB_DIR = Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

try:
    import yaml
except ImportError:
    yaml = None

import addon_contract

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SECTOR_PROFILES_PATH = ROOT / "config/sector-profiles.yaml"
DEFAULT_CONTROLS_PATH = ROOT / "k8s/files/compliance-controls.yaml"
PROFILE_ID_RE = re.compile(r"^[a-z][a-z0-9-]{2,40}\Z")
ALLOWED_EXTRA_CERTS = {"hds", "soc2", "secnumcloud-partner"}

REQUIRED_PROFILE_FIELDS = (
    "id", "displayName", "sovereigntyMode", "odooProfile", "modules",
    "complianceFrameworks", "addons", "retention", "duties", "sampleApps",
)


class SectorProfileError(ValueError):
    """Raised when a sector profile violates schema or references unknown platform items."""


def _load_file(path):
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json" or yaml is None:
        return json.loads(raw)
    return yaml.safe_load(raw)


def _load_control_catalog(controls_path=DEFAULT_CONTROLS_PATH):
    data = _load_file(controls_path)
    return data.get("frameworks") or {}, data.get("controls") or []


def _validate_profile_retention(pid, retention):
    if not isinstance(retention, dict):
        raise SectorProfileError(f"Sector profile {pid!r} retention must be a mapping")
    audit_days = retention.get("auditLogDays")
    if isinstance(audit_days, bool) or not isinstance(audit_days, int) or audit_days < 90:
        raise SectorProfileError(f"Sector profile {pid!r} retention.auditLogDays must be an integer >= 90")
    for rkey, rval in retention.items():
        if isinstance(rval, bool) or not isinstance(rval, int) or rval <= 0:
            raise SectorProfileError(f"Sector profile {pid!r} retention.{rkey} must be a positive integer")


def _check_allowed_refs(items, allowed, msg_template):
    for item in items:
        if item not in allowed:
            raise SectorProfileError(msg_template.format(item=item))


def _validate_profile_refs(pid, profile, known_frameworks, known_addons):
    if known_frameworks is not None:
        _check_allowed_refs(
            profile["complianceFrameworks"],
            known_frameworks,
            f"Sector profile {pid!r} references unknown compliance framework {{item!r}}",
        )
    _check_allowed_refs(
        profile.get("extraCertifications") or [],
        ALLOWED_EXTRA_CERTS,
        f"Sector profile {pid!r} unknown extraCertification {{item!r}}",
    )
    if known_addons is not None:
        _check_allowed_refs(
            profile["addons"],
            known_addons,
            f"Sector profile {pid!r} references unknown add-on {{item!r}} (not in config/addon-catalogue.yaml)",
        )


def validate_profile(profile, *, known_frameworks=None, known_addons=None):
    if not isinstance(profile, dict):
        raise SectorProfileError("Sector profile must be a mapping")
    pid = str(profile.get("id") or "")
    if not PROFILE_ID_RE.fullmatch(pid):
        raise SectorProfileError(f"Invalid sector profile id {pid!r}")
    for key in REQUIRED_PROFILE_FIELDS:
        if key not in profile or not profile[key]:
            raise SectorProfileError(f"Sector profile {pid!r} missing required non-empty field {key!r}")

    if profile["sovereigntyMode"] not in ("strict", "standard"):
        raise SectorProfileError(f"Sector profile {pid!r} invalid sovereigntyMode {profile['sovereigntyMode']!r}")

    _validate_profile_refs(pid, profile, known_frameworks, known_addons)
    _validate_profile_retention(pid, profile["retention"])
    return profile


def load_and_validate_profiles(path=DEFAULT_SECTOR_PROFILES_PATH, *,
                               controls_path=DEFAULT_CONTROLS_PATH,
                               addon_catalog_path=addon_contract.DEFAULT_ADDON_CATALOG_PATH):
    data = _load_file(path)
    if not isinstance(data, dict) or data.get("schemaVersion") != 1:
        raise SectorProfileError(f"Invalid sector profiles schema in {path}")
    raw_profiles = data.get("profiles")
    if not isinstance(raw_profiles, list) or not raw_profiles:
        raise SectorProfileError("Sector profiles file must declare a non-empty 'profiles' list")

    frameworks, _ = _load_control_catalog(controls_path)
    addons = {a["name"] for a in addon_contract.load_and_validate_addons(addon_catalog_path)}

    out = {}
    for entry in raw_profiles:
        p = validate_profile(entry, known_frameworks=set(frameworks.keys()), known_addons=addons)
        if p["id"] in out:
            raise SectorProfileError(f"Duplicate sector profile id {p['id']!r}")
        out[p["id"]] = p
    return out


def resolve_sector_setup(profile_id, *, path=DEFAULT_SECTOR_PROFILES_PATH,
                         controls_path=DEFAULT_CONTROLS_PATH,
                         addon_catalog_path=addon_contract.DEFAULT_ADDON_CATALOG_PATH):
    """Resolve a sector profile into its mapped compliance controls, duties, and installer env overrides."""
    profiles = load_and_validate_profiles(
        path, controls_path=controls_path, addon_catalog_path=addon_catalog_path
    )
    if profile_id not in profiles:
        raise SectorProfileError(f"Unknown sector profile {profile_id!r}; available: {sorted(profiles)}")
    prof = profiles[profile_id]
    _, controls = _load_control_catalog(controls_path)
    target_fws = set(prof["complianceFrameworks"])
    mapped_controls = [
        c["id"]
        for c in controls
        if target_fws.intersection((c.get("frameworks") or {}).keys())
    ]

    return {
        "profile": prof,
        "mappedControlCount": len(mapped_controls),
        "mappedControls": mapped_controls,
        "installerEnv": {
            "SWIRL_SECTOR_PROFILE": prof["id"],
            "SOVEREIGNTY_MODE": prof["sovereigntyMode"],
            "ODOO_BUSINESS_PROFILE": prof["odooProfile"],
            "AUDIT_RETENTION_DAYS": str(prof["retention"]["auditLogDays"]),
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("list", help="List available European sector starting points")
    sh = sub.add_parser("show", help="Show resolved controls, duties, and settings for a sector profile")
    sh.add_argument("profile_id")
    ex = sub.add_parser("export-env", help="Emit KEY=VALUE installer overrides for a sector profile")
    ex.add_argument("profile_id")
    args = parser.parse_args(argv)

    try:
        if args.action == "list":
            profiles = load_and_validate_profiles()
            summary = [
                {
                    "id": p["id"],
                    "displayName": p["displayName"],
                    "sovereigntyMode": p["sovereigntyMode"],
                    "complianceFrameworks": p["complianceFrameworks"],
                }
                for p in profiles.values()
            ]
            print(json.dumps(summary, indent=2, sort_keys=True))
            return 0
        resolved = resolve_sector_setup(args.profile_id)
        if args.action == "show":
            print(json.dumps(resolved, indent=2, sort_keys=True))
            return 0
        for k, v in sorted(resolved["installerEnv"].items()):
            print(f"{k}={v}")
        return 0
    except SectorProfileError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
