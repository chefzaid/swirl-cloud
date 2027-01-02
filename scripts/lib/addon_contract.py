#!/usr/bin/env python3
"""Validator and query helpers for the Swirl Cloud Add-on Contract (TODO §56, §32)."""

import json
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

import cloud_sizes

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ADDON_CATALOG_PATH = ROOT / "config/addon-catalogue.yaml"
DEFAULT_LICENCE_REGISTER_PATH = ROOT / "config/third-party-licences.yaml"

REQUIRED_SECTIONS = (
    "name",
    "displayName",
    "status",
    "licence",
    "hostedMultiTenant",
    "licenceRegisterRef",
    "sizes",
    "lifecycle",
    "credentials",
    "backupRestore",
    "observability",
    "guardRails",
    "network",
    "upgrade",
    "exitExport",
)

# Per owner's 2026-11-28 licence decision (TODO §32 / §55): source-available licences
# are never offered to third parties as a hosted multi-tenant service.
FORBIDDEN_HOSTED_LICENCE_TOKENS = (
    "SSPL",
    "ELASTIC-2.0",
    "ELV2",
    "BUSL",
    "BSL",
    "RSALV2",
)


class AddonContractError(ValueError):
    """Raised when an add-on catalogue entry violates the add-on contract or licence policy."""


def _load_yaml_or_json(path):
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json" or yaml is None:
        return json.loads(raw)
    return yaml.safe_load(raw)


def _known_licence_register_names(register_path=DEFAULT_LICENCE_REGISTER_PATH):
    p = Path(register_path)
    if not p.exists():
        return set()
    data = _load_yaml_or_json(p) or {}
    items = data.get("components") or data.get("images") or (data if isinstance(data, list) else [])
    names = set()
    for entry in items:
        if isinstance(entry, dict) and entry.get("name"):
            names.add(str(entry["name"]))
    return names


def _validate_addon_subsections(name, addon):
    for section, keys in (
        ("credentials", ("vaultPathTemplate", "externalSecretKind")),
        ("backupRestore", ("method", "restoreDrillCommand")),
        ("observability", ("metricsSource", "alertsFile", "dashboard")),
    ):
        for sub in keys:
            if not addon[section].get(sub):
                raise AddonContractError(f"Add-on {name!r} {section} missing {sub!r}")
    if not addon["network"].get("ports") or not addon["network"].get("policy"):
        raise AddonContractError(f"Add-on {name!r} network must declare ports and policy")
    if not addon["exitExport"].get("method"):
        raise AddonContractError(f"Add-on {name!r} exitExport missing 'method'")


def _validate_hosted_licence(name, addon):
    if not addon["hostedMultiTenant"]:
        return
    licence_upper = str(addon["licence"]).upper()
    for tok in FORBIDDEN_HOSTED_LICENCE_TOKENS:
        if tok in licence_upper:
            raise AddonContractError(
                f"Add-on {name!r} with licence {addon['licence']!r} cannot set hostedMultiTenant=true "
                f"(forbidden token {tok!r}, TODO §32)"
            )


def _validate_addon_required_sections(name, addon):
    for key in REQUIRED_SECTIONS:
        if key not in addon:
            raise AddonContractError(f"Add-on {name!r} missing required contract section {key!r}")
        val = addon[key]
        if key == "hostedMultiTenant":
            if not isinstance(val, bool):
                raise AddonContractError(f"Add-on {name!r} hostedMultiTenant must be boolean")
        elif val is None or val == "" or val == [] or val == {}:
            raise AddonContractError(f"Add-on {name!r} has empty contract section {key!r}")

    _validate_hosted_licence(name, addon)


def validate_addon_entry(addon, *, size_catalog_path=cloud_sizes.DEFAULT_CATALOG_PATH, known_register_names=None):
    """Validate a single add-on contract entry."""
    if not isinstance(addon, dict):
        raise AddonContractError("Add-on entry must be a mapping")
    name = str(addon.get("name") or "<unnamed>")

    _validate_addon_required_sections(name, addon)
    _validate_addon_subsections(name, addon)

    cat = addon.get("catalogCategory")
    if cat is not None:
        valid_sizes = {s["name"] for s in cloud_sizes.list_sizes(cat, path=size_catalog_path)}
        for sz in addon["sizes"]:
            if sz not in valid_sizes:
                raise AddonContractError(
                    f"Add-on {name!r} references unknown size {sz!r} in cloud-sizes category {cat!r}"
                )

    ref = str(addon["licenceRegisterRef"])
    if ref != "planned" and known_register_names is not None and known_register_names:
        if ref not in known_register_names:
            raise AddonContractError(
                f"Add-on {name!r} licenceRegisterRef {ref!r} not found in config/third-party-licences.yaml"
            )
    return addon


def load_and_validate_addons(path=DEFAULT_ADDON_CATALOG_PATH, *,
                             size_catalog_path=cloud_sizes.DEFAULT_CATALOG_PATH,
                             licence_register_path=DEFAULT_LICENCE_REGISTER_PATH):
    """Load and validate all entries in config/addon-catalogue.yaml."""
    data = _load_yaml_or_json(path)
    if not isinstance(data, dict) or data.get("schemaVersion") != 1:
        raise AddonContractError(f"Invalid add-on catalogue schema in {path}")
    addons = data.get("addons")
    if not isinstance(addons, list) or not addons:
        raise AddonContractError("Add-on catalogue must contain a non-empty 'addons' list")

    known_refs = _known_licence_register_names(licence_register_path)
    seen = set()
    validated = []
    for entry in addons:
        item = validate_addon_entry(
            entry, size_catalog_path=size_catalog_path, known_register_names=known_refs
        )
        if item["name"] in seen:
            raise AddonContractError(f"Duplicate add-on name {item['name']!r}")
        seen.add(item["name"])
        validated.append(item)
    return validated
