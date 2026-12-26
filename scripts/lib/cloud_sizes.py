#!/usr/bin/env python3
"""Canonical fixed-price cloud size catalogue loader and validator (ADR 0043).

Reads config/cloud-sizes.yaml so the cloud control plane, quota engine, metering
ledger, CLI and tests share one validated source of truth.
"""

from datetime import date
import json
import math
from pathlib import Path
import re

try:
    import yaml
except ImportError:  # stdlib-only container runtime reads JSON catalogue
    yaml = None

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CATALOG_PATH = ROOT / "config/cloud-sizes.yaml"

CATEGORIES = (
    "vm", "volume", "postgres", "kubernetes", "bucket", "runner",
    "loadbalancer", "public_ip", "valkey", "clickhouse",
    "mariadb", "kafka", "rabbitmq", "nats", "opensearch", "qdrant", "ferretdb",
)
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}\Z")
CPU_CLASSES = ("shared", "dedicated")


class SizeCatalogueError(ValueError):
    """Raised when config/cloud-sizes.yaml fails schema or monotonicity checks."""


def _require(condition, message):
    if not condition:
        raise SizeCatalogueError(message)


def _positive_int(entry, field, label):
    value = entry.get(field)
    _require(isinstance(value, int) and not isinstance(value, bool) and value > 0,
             f"{label}: {field} must be a positive integer")
    return value


def _positive_number(entry, field, label):
    value = entry.get(field)
    _require(isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value > 0,
             f"{label}: {field} must be a positive finite number")
    return float(value)


def _validate_cpu_fields(entry, label):
    cpu_class = entry.get("cpuClass")
    _require(cpu_class in CPU_CLASSES, f"{label}: cpuClass must be one of {CPU_CLASSES}")
    ratio = _positive_number(entry, "overcommitRatio", label)
    if cpu_class == "dedicated":
        _require(abs(ratio - 1.0) <= 1e-9, f"{label}: dedicated CPU sizes must have overcommitRatio == 1.0")
    else:
        _require(ratio >= 1.0, f"{label}: shared CPU sizes must have overcommitRatio >= 1.0")


def validate_catalogue(data):
    """Validate structure, types, unique names and price monotonicity."""
    _require(isinstance(data, dict), "Size catalogue must be a mapping")
    _require(data.get("schemaVersion") == 1, "schemaVersion must be 1")
    _require(data.get("currency") == "EUR", "currency must be EUR")
    price_date = data.get("priceDate")
    _require(isinstance(price_date, str), "priceDate must be an ISO YYYY-MM-DD string")
    try:
        date.fromisoformat(price_date)
    except ValueError as exc:
        raise SizeCatalogueError(f"Invalid priceDate {price_date!r}") from exc

    catalog = data.get("catalog")
    _require(isinstance(catalog, dict), "catalog must be a mapping")
    extra = set(catalog) - set(CATEGORIES)
    _require(not extra, f"Unknown catalog categories: {sorted(extra)}")

    seen_names = set()
    for category in CATEGORIES:
        entries = catalog.get(category)
        _require(isinstance(entries, list) and entries, f"catalog.{category} must be a non-empty list")
        by_family = {}
        for entry in entries:
            _require(isinstance(entry, dict), f"catalog.{category}: each size must be a mapping")
            name = entry.get("name")
            _require(isinstance(name, str) and NAME_RE.fullmatch(name),
                     f"catalog.{category}: invalid size name {name!r}")
            _require(name not in seen_names, f"Duplicate size name {name!r}")
            seen_names.add(name)
            label = f"{category}/{name}"
            family = entry.get("family")
            _require(isinstance(family, str) and family, f"{label}: family is required")
            _require(isinstance(entry.get("description"), str) and entry["description"].strip(),
                     f"{label}: description is required")
            price = _positive_number(entry, "monthlyEur", label)

            if category == "vm":
                _validate_cpu_fields(entry, label)
                capacity_key = (_positive_int(entry, "vcpu", label),
                                _positive_int(entry, "memoryMiB", label),
                                _positive_int(entry, "rootDiskGiB", label))
                _positive_int(entry, "transferTiB", label)
            elif category == "volume":
                _require(isinstance(entry.get("storageClass"), str) and entry["storageClass"],
                         f"{label}: storageClass is required")
                _positive_int(entry, "replicas", label)
                capacity_key = (_positive_int(entry, "sizeGiB", label),
                                _positive_int(entry, "iopsLimit", label))
            elif category == "postgres":
                _validate_cpu_fields(entry, label)
                instances = _positive_int(entry, "instances", label)
                ha = entry.get("ha")
                _require(isinstance(ha, bool), f"{label}: ha must be a boolean")
                _require(isinstance(entry.get("pitr"), bool), f"{label}: pitr must be a boolean")
                if ha:
                    _require(instances >= 2, f"{label}: ha=true requires instances >= 2")
                _positive_int(entry, "maxConnections", label)
                capacity_key = (_positive_int(entry, "vcpu", label),
                                _positive_int(entry, "memoryMiB", label),
                                _positive_int(entry, "storageGiB", label),
                                instances)
            elif category == "kubernetes":
                _validate_cpu_fields(entry, label)
                _require(entry.get("controlPlaneMode") in ("kamaji", "vm"),
                         f"{label}: controlPlaneMode must be 'kamaji' or 'vm'")
                nodes = _positive_int(entry, "workerNodes", label)
                wvcpu = _positive_int(entry, "workerVcpu", label)
                wmem = _positive_int(entry, "workerMemoryMiB", label)
                _positive_int(entry, "workerDiskGiB", label)
                capacity_key = (nodes * wvcpu, nodes * wmem)
            elif category == "bucket":
                capacity_key = (_positive_int(entry, "quotaGiB", label),
                                _positive_int(entry, "transferTiB", label))
                _require(isinstance(entry.get("versioning"), bool), f"{label}: versioning must be a boolean")
            elif category == "runner":
                _validate_cpu_fields(entry, label)
                capacity_key = (_positive_int(entry, "vcpu", label),
                                _positive_int(entry, "memoryMiB", label),
                                _positive_int(entry, "ephemeralDiskGiB", label))
            elif category == "loadbalancer":
                capacity_key = (_positive_int(entry, "maxTargets", label),
                                _positive_int(entry, "transferTiB", label))
            elif category == "public_ip":
                ver = entry.get("version")
                _require(ver in (4, 6), f"{label}: version must be 4 or 6")
                capacity_key = (ver,)
            elif category in ("valkey", "clickhouse", "mariadb", "kafka", "rabbitmq", "nats", "opensearch", "qdrant", "ferretdb"):
                _validate_cpu_fields(entry, label)
                instances = _positive_int(entry, "instances", label)
                if category == "valkey":
                    ha = entry.get("ha")
                    _require(isinstance(ha, bool), f"{label}: ha must be a boolean")
                    if ha:
                        _require(instances >= 3, f"{label}: ha=true requires instances >= 3")
                capacity_key = (_positive_int(entry, "vcpu", label),
                                _positive_int(entry, "memoryMiB", label),
                                _positive_int(entry, "storageGiB", label),
                                instances)

            by_family.setdefault(family, []).append((capacity_key, price, label))

        for family, items in by_family.items():
            ordered = sorted(items, key=lambda item: item[0])
            for prev, curr in zip(ordered, ordered[1:]):
                _require(curr[1] >= prev[1],
                         f"Price inversion in {category}/{family}: {curr[2]} ({curr[1]}) < {prev[2]} ({prev[1]})")
    return data


def load_catalogue(path=DEFAULT_CATALOG_PATH):
    """Load and validate the size catalogue (YAML or JSON) from disk."""
    raw = Path(path).read_text(encoding="utf-8")
    if Path(path).suffix == ".json" or yaml is None:
        data = json.loads(raw)
    else:
        data = yaml.safe_load(raw)
    return validate_catalogue(data)


def list_sizes(category=None, path=DEFAULT_CATALOG_PATH):
    """Return all validated sizes, optionally filtered to one resource category."""
    data = load_catalogue(path)
    if category is None:
        return {cat: list(entries) for cat, entries in data["catalog"].items()}
    if category not in CATEGORIES:
        raise SizeCatalogueError(f"Unknown category {category!r}; choose from {', '.join(CATEGORIES)}")
    return list(data["catalog"][category])


def get_size(category, name, path=DEFAULT_CATALOG_PATH):
    """Return a single validated size dict by (category, name)."""
    for entry in list_sizes(category, path=path):
        if entry["name"] == name:
            return dict(entry)
    raise SizeCatalogueError(f"Unknown {category} size {name!r}")


def quota_footprint(category, size_entry):
    """Return the normalized quota consumption dict for one resource of this size."""
    base = {
        "vcpu": 0, "memory_mib": 0, "volume_gib": 0, "bucket_gib": 0,
        "public_ips": 0, "loadbalancers": 0, "gpus": int(size_entry.get("gpus", 0)),
        "resources": 1,
    }
    if category == "vm":
        return {**base, "vcpu": size_entry["vcpu"], "memory_mib": size_entry["memoryMiB"],
                "volume_gib": size_entry["rootDiskGiB"]}
    if category == "volume":
        return {**base, "volume_gib": size_entry["sizeGiB"]}
    if category == "postgres":
        instances = size_entry["instances"]
        return {**base, "vcpu": size_entry["vcpu"] * instances,
                "memory_mib": size_entry["memoryMiB"] * instances,
                "volume_gib": size_entry["storageGiB"] * instances}
    if category == "kubernetes":
        nodes = size_entry["workerNodes"]
        return {**base, "vcpu": size_entry["workerVcpu"] * nodes,
                "memory_mib": size_entry["workerMemoryMiB"] * nodes,
                "volume_gib": size_entry["workerDiskGiB"] * nodes}
    if category == "bucket":
        return {**base, "bucket_gib": size_entry["quotaGiB"]}
    if category == "runner":
        return {**base, "vcpu": size_entry["vcpu"], "memory_mib": size_entry["memoryMiB"],
                "volume_gib": size_entry["ephemeralDiskGiB"]}
    if category in ("valkey", "clickhouse", "mariadb", "kafka", "rabbitmq", "nats", "opensearch", "qdrant", "ferretdb"):
        instances = size_entry["instances"]
        return {**base, "vcpu": size_entry["vcpu"] * instances,
                "memory_mib": size_entry["memoryMiB"] * instances,
                "volume_gib": size_entry["storageGiB"] * instances}
    if category == "loadbalancer":
        return {**base, "loadbalancers": 1}
    if category == "public_ip":
        return {**base, "public_ips": 1}
    raise SizeCatalogueError(f"Unsupported category {category!r}")
