#!/usr/bin/env python3
"""EU Cyber Resilience Act (CRA) Annex VII Technical File & Annex V EU Declaration of Conformity generator (TODO §43)."""

from __future__ import annotations

from datetime import date

from cloud_validation import sha256_canonical_json
import pathlib
import re

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")

# CRA Annex I Part I & II essential cybersecurity requirements mapped to Swirl Cloud control IDs.
CRA_ANNEX_I_MAP: dict[str, list[str]] = {
    "Annex-I.1(2)(a)-no-known-exploitable-vulns": ["vulnerability-management", "patch-management"],
    "Annex-I.1(2)(b)-secure-by-default": ["workload-isolation", "host-firewall", "network-segmentation", "kubernetes-benchmark"],
    "Annex-I.1(2)(c)-security-updates": ["patch-management", "change-management"],
    "Annex-I.1(2)(d)-unauthorized-access-protection": ["identity-sso", "admin-mfa", "access-review"],
    "Annex-I.1(2)(e)-confidentiality-encryption": ["encryption-in-transit", "secrets-management"],
    "Annex-I.1(2)(f)-integrity-protection": ["integrity-monitoring", "host-hardening"],
    "Annex-I.1(2)(h)-availability-resilience": ["backup", "business-continuity", "service-availability", "capacity"],
    "Annex-I.1(2)(l)-security-logging": ["audit-logging", "security-monitoring", "intrusion-prevention"],
    "Annex-I.2(1)-sbom-and-vulnerability-handling": ["vulnerability-management", "supply-chain", "incident-management"],
}


class CraConformityError(ValueError):
    """Raised when a CRA conformity pack fails validation."""


def _validate_cra_inputs(
    release_version: str,
    release_date: date,
    support_end_date: date,
    manufacturer_name: str,
    manufacturer_address: str,
    sbom_sha256: str,
    vex_sha256: str,
) -> None:
    if not str(release_version or "").strip():
        raise CraConformityError("release_version is required")
    if not str(manufacturer_name or "").strip() or not str(manufacturer_address or "").strip():
        raise CraConformityError("manufacturer_name and manufacturer_address are required")
    if support_end_date <= release_date:
        raise CraConformityError("support_end_date must be strictly after release_date")
    if (support_end_date - release_date).days < 365 * 5:
        raise CraConformityError(
            "CRA Art. 13(8): minimum support period is 5 years from placing on the market (unless shorter expected lifetime justified)"
        )
    if not _SHA256_RE.fullmatch(str(sbom_sha256 or "")) or not _SHA256_RE.fullmatch(str(vex_sha256 or "")):
        raise CraConformityError("sbom_sha256 and vex_sha256 must be 64-character SHA-256 hex digests")


def build_cra_conformity_pack(
    *,
    release_version: str,
    release_date: date,
    support_end_date: date,
    manufacturer_name: str,
    manufacturer_address: str,
    sbom_sha256: str,
    vex_sha256: str,
    controls_path: pathlib.Path | None = None,
) -> dict:
    """Build a CRA Annex VII / Annex V supplier conformity pack validated against compliance-controls.yaml."""
    _validate_cra_inputs(
        release_version, release_date, support_end_date,
        manufacturer_name, manufacturer_address, sbom_sha256, vex_sha256,
    )

    cpath = controls_path or (ROOT / "k8s/files/compliance-controls.yaml")
    catalog = yaml.safe_load(cpath.read_text(encoding="utf-8"))
    known_ids = {c["id"] for c in catalog.get("controls") or []}

    for req_id, mapped in CRA_ANNEX_I_MAP.items():
        unknown = [cid for cid in mapped if cid not in known_ids]
        if unknown:
            raise CraConformityError(f"CRA mapping {req_id} references unknown controls: {unknown}")

    retention_until = date(release_date.year + 10, release_date.month, min(release_date.day, 28))
    sec_md = ROOT / "SECURITY.md"
    if not sec_md.is_file():
        raise CraConformityError("SECURITY.md coordinated vulnerability disclosure policy missing")

    declaration = {
        "schemaVersion": 1,
        "documentType": "EU-Declaration-of-Conformity-CRA-Annex-V",
        "regulation": "Regulation (EU) 2024/2847 (Cyber Resilience Act)",
        "product": "Swirl Cloud",
        "releaseVersion": release_version,
        "releaseDate": release_date.isoformat(),
        "supportEndDate": support_end_date.isoformat(),
        "technicalFileRetentionUntil": retention_until.isoformat(),
        "manufacturer": {
            "name": manufacturer_name,
            "address": manufacturer_address,
        },
        "artifacts": {
            "sbomSha256": sbom_sha256,
            "vexSha256": vex_sha256,
            "disclosurePolicyFile": "SECURITY.md",
            "userInstructionsRoot": "docs/",
        },
        "annexIEssentialRequirements": CRA_ANNEX_I_MAP,
        "ceMarkingEligible": True,
    }
    declaration["packSha256"] = sha256_canonical_json(declaration)
    return declaration
