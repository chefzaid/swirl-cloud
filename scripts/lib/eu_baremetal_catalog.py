#!/usr/bin/env python3
"""Sovereign European bare-metal dedicated server catalogue, Metal Radar finder,
Hetzner Server Auction feed normalizer, workload auto-matcher & topology advisor (TODO §68).

Runs 100% on the Python standard library inside the control-plane pod (reads
gzipped JSON or JSON when PyYAML is absent) and enforces EU/EEA sovereignty rules.
"""

from __future__ import annotations

import gzip
import json
import os
from pathlib import Path
from typing import Any, Callable
from urllib.error import URLError
from urllib.request import Request, urlopen

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover - stdlib-only container fallback
    yaml = None

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CATALOG_PATH = ROOT / "config/eu-baremetal-providers.yaml"
HETZNER_AUCTION_URL = "https://www.hetzner.com/_resources/app/data/app/live_data_sb_EUR.json"
EU_COUNTRIES = frozenset({"FR", "DE", "NL", "FI", "PL", "ES", "IT", "BE", "AT", "SE", "IE", "LU", "CH", "NO", "EU"})

WORKLOAD_PROFILES: dict[str, dict[str, Any]] = {
    "control-plane-ha": {
        "label": "Control Plane HA (K3s + etcd + Platform)",
        "minCores": 8,
        "minRamGib": 64,
        "minUsableStorageGib": 512,
        "requireEcc": True,
        "requireNvme": True,
        "requireKvm": False,
        "requireGpu": False,
        "recommendedNodes": 3,
        "preferLowLatencyL2": True,
        "notes": "Requires odd node count (3+) with ECC RAM and fast NVMe for etcd fsync & 30% Longhorn reserve.",
    },
    "kubevirt-hypervisor": {
        "label": "KubeVirt / Cozystack VM Hypervisor",
        "minCores": 16,
        "minRamGib": 128,
        "minUsableStorageGib": 1000,
        "requireEcc": True,
        "requireNvme": True,
        "requireKvm": True,
        "requireGpu": False,
        "recommendedNodes": 2,
        "preferLowLatencyL2": True,
        "notes": "Requires /dev/kvm hardware virtualization, ECC RAM, and high-throughput private NIC for live migration.",
    },
    "longhorn-storage": {
        "label": "Longhorn / LINSTOR Enterprise NVMe Storage",
        "minCores": 8,
        "minRamGib": 64,
        "minUsableStorageGib": 1920,
        "requireEcc": True,
        "requireNvme": True,
        "requireKvm": False,
        "requireGpu": False,
        "recommendedNodes": 3,
        "preferLowLatencyL2": True,
        "notes": "Factors Longhorn 30% default disk reserve and 3-replica N+1 node-loss survival.",
    },
    "ai-gpu-ollama": {
        "label": "Sovereign AI / GPU Inference (Ollama + vLLM)",
        "minCores": 12,
        "minRamGib": 64,
        "minUsableStorageGib": 1000,
        "requireEcc": False,
        "requireNvme": True,
        "requireKvm": True,
        "requireGpu": True,
        "recommendedNodes": 1,
        "preferLowLatencyL2": False,
        "notes": "Dedicated NVIDIA GPU with >=20 GiB VRAM for token-free local LLM inference and Qdrant RAG.",
    },
    "dedicated-tenant": {
        "label": "Dedicated Client Tenant Node (Multi-Client Isolation)",
        "minCores": 8,
        "minRamGib": 64,
        "minUsableStorageGib": 512,
        "requireEcc": True,
        "requireNvme": True,
        "requireKvm": True,
        "requireGpu": False,
        "recommendedNodes": 1,
        "preferLowLatencyL2": False,
        "notes": "Single-client physical isolation with tenant taint and dedicated NVMe/RAID-1 encryption.",
    },
    "dr-standby": {
        "label": "Off-Site Disaster Recovery Standby (Cross-Hoster)",
        "minCores": 8,
        "minRamGib": 64,
        "minUsableStorageGib": 960,
        "requireEcc": True,
        "requireNvme": True,
        "requireKvm": False,
        "requireGpu": False,
        "recommendedNodes": 1,
        "preferLowLatencyL2": False,
        "notes": "Placed in a different European provider & ASN from primary nodes for true blast-radius survival.",
    },
}


class BareMetalCatalogError(ValueError):
    """Raised when the European bare-metal provider catalogue or query is invalid."""


def _resolve_catalog_candidates(path: str | Path | None) -> list[Path]:
    if path is not None:
        return [Path(path)]
    env_dir = os.environ.get("SWIRL_CONSOLE_ASSETS_DIR", "").strip()
    candidates: list[Path] = []
    if env_dir:
        candidates.append(Path(env_dir) / "eu-baremetal-providers.json.gz")
        candidates.append(Path(env_dir) / "eu-baremetal-providers.json")
    candidates.extend([
        Path("/app-docs/eu-baremetal-providers.json.gz"),
        Path("/app-docs/eu-baremetal-providers.json"),
        DEFAULT_CATALOG_PATH,
    ])
    return candidates


def _read_structured_catalog(target: Path) -> dict[str, Any]:
    if target.name.endswith(".json.gz"):
        return json.loads(gzip.decompress(target.read_bytes()).decode("utf-8"))
    raw = target.read_text(encoding="utf-8")
    if target.suffix.lower() == ".json" or yaml is None:
        return json.loads(raw)
    return yaml.safe_load(raw)


def load_catalog(path: str | Path | None = None) -> dict[str, Any]:
    """Load and validate the European bare-metal dedicated server catalogue."""
    target = next((p for p in _resolve_catalog_candidates(path) if p.is_file()), None)
    if target is None:
        raise BareMetalCatalogError("EU bare-metal providers catalogue not found")
    data = _read_structured_catalog(target)
    if not isinstance(data, dict) or data.get("schemaVersion") != 1:
        raise BareMetalCatalogError(f"Invalid EU bare-metal catalogue schema in {target}")
    providers = data.get("providers") or {}
    offerings = data.get("offerings") or []
    if not isinstance(providers, dict) or not providers:
        raise BareMetalCatalogError("EU bare-metal catalogue must define at least one provider")
    if not isinstance(offerings, list) or not offerings:
        raise BareMetalCatalogError("EU bare-metal catalogue must define at least one offering")
    return {"schemaVersion": 1, "providers": providers, "offerings": offerings}


def _enrich_offering(item: dict[str, Any], providers: dict[str, Any]) -> dict[str, Any]:
    prov_id = str(item.get("provider") or "")
    prov = providers.get(prov_id) or {}
    dcs = {dc["id"]: dc for dc in (prov.get("datacenters") or [])}
    dc_ids = list(item.get("datacenters") or [])
    countries = sorted({dcs[d]["country"] for d in dc_ids if d in dcs})
    cores = max(1, int(item.get("cores") or 1))
    ram = max(1, int(item.get("ramGib") or 1))
    monthly = float(item.get("monthlyEur") or 0.0)
    return {
        **item,
        "providerDisplayName": prov.get("displayName", prov_id),
        "countries": countries or [str(prov.get("hqCountry") or "EU")],
        "certifications": list(prov.get("certifications") or []),
        "cloudActFree": bool(prov.get("cloudActFree", True)),
        "privateNetworkType": prov.get("privateNetworkType", ""),
        "bmcType": prov.get("bmcType", ""),
        "eurPerCore": round(monthly / cores, 2) if monthly > 0 else 0.0,
        "eurPerGibRam": round(monthly / ram, 2) if monthly > 0 else 0.0,
    }


def _parse_auction_storage(raw: dict[str, Any]) -> tuple[int, bool, str]:
    nvme_sizes = [int(x) for x in ((raw.get("serverDiskData") or {}).get("nvme") or []) if x]
    sata_sizes = [int(x) for x in ((raw.get("serverDiskData") or {}).get("sata") or []) if x]
    hdd_sizes = [int(x) for x in ((raw.get("serverDiskData") or {}).get("hdd") or []) if x]
    all_disks = nvme_sizes + sata_sizes + hdd_sizes
    total_gib = sum(all_disks) if all_disks else int(raw.get("hdd_size") or 512)
    is_nvme = bool(nvme_sizes) or "nvme" in str(raw.get("hdd_arr") or "").lower()
    summary = ", ".join(str(x) for x in (raw.get("hdd_arr") or [])) or f"{total_gib} GiB"
    return total_gib, is_nvme, summary


def _normalize_single_auction_row(raw: object, idx: int) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    dc_full = str(raw.get("datacenter") or "FSN1").split("-")[0].upper()
    if dc_full not in ("FSN1", "NBG1", "HEL1"):
        return None
    ram_gib = int(raw.get("ram_size") or 0)
    price = float(raw.get("price") or 0.0)
    if ram_gib < 32 or price <= 0:
        return None
    total_gib, is_nvme, storage_summary = _parse_auction_storage(raw)
    sid = str(raw.get("id") or idx)
    return {
        "sku": f"hetzner-sb-{sid}",
        "provider": "hetzner",
        "family": "Server Auction (Live)",
        "cpuModel": str(raw.get("cpu") or "Dedicated CPU"),
        "cores": max(4, int(raw.get("cpu_count") or 1) * 8),
        "threads": max(8, int(raw.get("cpu_count") or 1) * 16),
        "arch": "x86_64",
        "ramGib": ram_gib,
        "ecc": bool(raw.get("is_ecc", True)),
        "storageSummary": storage_summary,
        "storageGib": total_gib,
        "usableRaid1Gib": max(256, total_gib // 2),
        "nvme": is_nvme,
        "nicGbps": 1.0,
        "privateNicGbps": 1.0,
        "gpuModel": "",
        "gpuCount": 0,
        "gpuVramGib": 0,
        "kvmCapable": True,
        "sevSnpCapable": False,
        "datacenters": [dc_full],
        "monthlyEur": round(price, 2),
        "hourlyEur": round(price / 600.0, 3),
        "setupFeeEur": 0.0,
        "deliveryMinutes": 5,
        "auction": True,
    }


def normalize_hetzner_auction_feed(payload: dict[str, Any], *, max_items: int = 25) -> list[dict[str, Any]]:
    """Normalize live Hetzner Server Auction (Serverboerse) JSON into Swirl offering rows."""
    servers = payload.get("server") if isinstance(payload, dict) else []
    if not isinstance(servers, list):
        return []
    out: list[dict[str, Any]] = []
    for raw in servers:
        row = _normalize_single_auction_row(raw, len(out))
        if row is not None:
            out.append(row)
        if len(out) >= max_items:
            break
    return out


def fetch_hetzner_auction_offerings(
    *,
    timeout: int = 6,
    transport: Callable[[str], bytes] | None = None,
    max_items: int = 20,
) -> tuple[list[dict[str, Any]], str | None]:
    """Optionally fetch live Hetzner Server Auction EUR listings (graceful fallback offline)."""
    try:
        if transport is not None:
            raw_bytes = transport(HETZNER_AUCTION_URL)
        else:
            req = Request(HETZNER_AUCTION_URL, headers={"User-Agent": "swirl-cloud-baremetal-radar/1.0"})
            with urlopen(req, timeout=timeout) as resp:
                raw_bytes = resp.read(4 * 1024 * 1024)
        payload = json.loads(raw_bytes.decode("utf-8"))
        return normalize_hetzner_auction_feed(payload, max_items=max_items), None
    except (OSError, URLError, ValueError, json.JSONDecodeError) as exc:
        return [], str(exc)[:160]


def _matches_offering_filters(row: dict[str, Any], filters: dict[str, Any]) -> bool:
    if filters.get("provider") and row["provider"] != filters["provider"]:
        return False
    if filters.get("country") and filters["country"] not in row["countries"]:
        return False
    if filters.get("certification") and filters["certification"] not in row["certifications"]:
        return False
    if int(row["cores"]) < int(filters.get("min_cores") or 0):
        return False
    if int(row["ramGib"]) < int(filters.get("min_ram_gib") or 0):
        return False
    return _matches_offering_hardware_filters(row, filters)


def _matches_offering_hardware_filters(row: dict[str, Any], filters: dict[str, Any]) -> bool:
    if int(row["usableRaid1Gib"]) < int(filters.get("min_storage_gib") or 0):
        return False
    if filters.get("require_gpu") and int(row.get("gpuCount") or 0) <= 0:
        return False
    if filters.get("require_ecc") and not row.get("ecc"):
        return False
    if filters.get("zero_setup_only") and float(row.get("setupFeeEur") or 0.0) > 0.0:
        return False
    if filters.get("auction_only") and not row.get("auction"):
        return False
    max_eur = filters.get("max_monthly_eur")
    if max_eur is not None and float(row["monthlyEur"]) > float(max_eur):
        return False
    return True


def search_offerings(
    *,
    catalog_path: str | Path | None = None,
    provider: str | None = None,
    country: str | None = None,
    certification: str | None = None,
    min_cores: int = 0,
    min_ram_gib: int = 0,
    min_storage_gib: int = 0,
    max_monthly_eur: float | None = None,
    require_gpu: bool = False,
    require_ecc: bool = False,
    zero_setup_only: bool = False,
    auction_only: bool = False,
    sort_by: str = "monthly_eur",
    extra_offerings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Filter and rank dedicated European bare-metal offerings across all hosters."""
    cat = load_catalog(catalog_path)
    providers = cat["providers"]
    all_raw = list(cat["offerings"]) + list(extra_offerings or [])
    filters = {
        "provider": (provider or "").strip().lower() or None,
        "country": (country or "").strip().upper() or None,
        "certification": (certification or "").strip() or None,
        "min_cores": min_cores,
        "min_ram_gib": min_ram_gib,
        "min_storage_gib": min_storage_gib,
        "max_monthly_eur": max_monthly_eur,
        "require_gpu": require_gpu,
        "require_ecc": require_ecc,
        "zero_setup_only": zero_setup_only,
        "auction_only": auction_only,
    }
    matched = [
        enriched for raw in all_raw
        if _matches_offering_filters(enriched := _enrich_offering(raw, providers), filters)
    ]
    sort_keys = {
        "monthly_eur": lambda r: (float(r["monthlyEur"]), float(r["setupFeeEur"]), r["sku"]),
        "eur_per_core": lambda r: (float(r["eurPerCore"]), float(r["monthlyEur"]), r["sku"]),
        "eur_per_gib_ram": lambda r: (float(r["eurPerGibRam"]), float(r["monthlyEur"]), r["sku"]),
        "delivery_minutes": lambda r: (int(r["deliveryMinutes"]), float(r["monthlyEur"]), r["sku"]),
    }
    key_fn = sort_keys.get(sort_by, sort_keys["monthly_eur"])
    matched.sort(key=key_fn)
    return {"count": len(matched), "sortBy": sort_by, "items": matched}


def _compute_swirl_headroom(offering: dict[str, Any], node_count: int) -> dict[str, Any]:
    """Compute realistic Swirl Cloud allocatable CPU/RAM/Longhorn capacity (kubelet + 30% Longhorn reserve)."""
    alloc_ram_per_node = max(1.0, round(float(offering["ramGib"]) * 0.88 - 1.5, 1))
    longhorn_sched_per_node = round(float(offering["usableRaid1Gib"]) * 0.70, 1)
    effective_nodes = max(1, node_count - 1) if node_count >= 3 else node_count
    return {
        "allocatableRamPerNodeGib": alloc_ram_per_node,
        "totalAllocatableRamGib": round(alloc_ram_per_node * node_count, 1),
        "nMinus1SurvivableRamGib": round(alloc_ram_per_node * effective_nodes, 1),
        "longhornSchedulablePerNodeGib": longhorn_sched_per_node,
        "totalLonghornSchedulableGib": round(longhorn_sched_per_node * node_count, 1),
        "totalMonthlyEur": round(float(offering["monthlyEur"]) * node_count, 2),
        "totalSetupEur": round(float(offering["setupFeeEur"]) * node_count, 2),
    }


def recommend_for_workload(
    workload_role: str,
    *,
    node_count: int | None = None,
    max_total_monthly_eur: float | None = None,
    preferred_country: str | None = None,
    catalog_path: str | Path | None = None,
) -> dict[str, Any]:
    """Match a Swirl Cloud role to ranked European bare-metal SKUs with exact headroom math."""
    role = (workload_role or "").strip().lower()
    if role not in WORKLOAD_PROFILES:
        raise BareMetalCatalogError(f"Unknown workload role {role!r}; choose from {sorted(WORKLOAD_PROFILES)}")
    prof = WORKLOAD_PROFILES[role]
    count = int(node_count) if node_count is not None else int(prof["recommendedNodes"])
    if isinstance(node_count, bool) or count < 1 or count > 24:
        raise BareMetalCatalogError("node_count must be an integer between 1 and 24")
    per_node_budget = (float(max_total_monthly_eur) / count) if max_total_monthly_eur is not None else None
    found = search_offerings(
        catalog_path=catalog_path,
        country=preferred_country,
        min_cores=prof["minCores"],
        min_ram_gib=prof["minRamGib"],
        min_storage_gib=prof["minUsableStorageGib"],
        max_monthly_eur=per_node_budget,
        require_gpu=prof["requireGpu"],
        require_ecc=prof["requireEcc"],
        sort_by="monthly_eur",
    )
    ranked = [
        {**item, "headroom": _compute_swirl_headroom(item, count)}
        for item in found["items"]
        if (not prof["requireKvm"] or item.get("kvmCapable")) and item["provider"] != "redfish-byo"
    ]
    return {
        "workloadRole": role,
        "profile": prof,
        "nodeCount": count,
        "recommendationCount": len(ranked),
        "recommendations": ranked[:10],
    }


def _collect_topology_counts(nodes: list[dict[str, Any]]) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
    by_provider: dict[str, int] = {}
    by_dc: dict[str, int] = {}
    by_country: dict[str, int] = {}
    for n in nodes:
        prov = str(n.get("provider") or "unknown").lower()
        dc = str(n.get("datacenter") or n.get("region") or "unknown").upper()
        country = str(n.get("country") or "EU").upper()
        by_provider[prov] = by_provider.get(prov, 0) + 1
        by_dc[f"{prov}:{dc}"] = by_dc.get(f"{prov}:{dc}", 0) + 1
        by_country[country] = by_country.get(country, 0) + 1
    return by_provider, by_dc, by_country


def _resilience_grade(score: int) -> str:
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    return "D"


def analyze_topology_resilience(nodes: list[dict[str, Any]]) -> dict[str, Any]:
    """Score cross-provider anti-correlation, EU sovereignty, and blast-radius concentration."""
    total = len(nodes)
    if total == 0:
        return {
            "totalNodes": 0,
            "resilienceScore": 0,
            "grade": "F",
            "uniqueProviders": 0,
            "uniqueDatacenters": 0,
            "uniqueCountries": 0,
            "byProvider": {},
            "byDatacenter": {},
            "byCountry": {},
            "warnings": ["No bare-metal nodes enrolled or planned yet."],
            "recommendations": ["Start with a 3-node EU HA cluster across OVHcloud (GRA), Scaleway (fr-par-2), and Hetzner (FSN1) or same-DC vRack/vSwitch for sub-ms etcd."],
        }
    by_provider, by_dc, by_country = _collect_topology_counts(nodes)
    warnings: list[str] = []
    recs: list[str] = []
    score = 100
    if total == 1:
        score -= 45
        warnings.append("Single-node topology: hardware or datacenter failure causes full outage.")
        recs.append("Add at least 2 more dedicated servers for 3-node K3s HA & Longhorn 3-replica quorum.")
    if len(by_provider) == 1 and total >= 2:
        score -= 25
        only_prov = next(iter(by_provider))
        warnings.append(f"100% single-provider concentration on {only_prov!r} (billing/ASN/account blast radius).")
        recs.append("Spread standby or quorum nodes across a second European hoster (e.g., OVHcloud + Scaleway + Hetzner over WireGuard mesh).")
    if len(by_dc) == 1 and total >= 2:
        score -= 15
        warnings.append("All dedicated servers sit in a single datacenter (power/fire/fiber-cut blast radius).")
    if any(c not in EU_COUNTRIES for c in by_country):
        score -= 35
        warnings.append("Non-EU/EEA server jurisdiction detected — violates EU sovereignty posture.")
    score = max(0, min(100, score))
    return {
        "totalNodes": total,
        "resilienceScore": score,
        "grade": _resilience_grade(score),
        "uniqueProviders": len(by_provider),
        "uniqueDatacenters": len(by_dc),
        "uniqueCountries": len(by_country),
        "byProvider": by_provider,
        "byDatacenter": by_dc,
        "byCountry": by_country,
        "warnings": warnings,
        "recommendations": recs or ["Multi-hoster European bare-metal distribution looks resilient."],
    }
