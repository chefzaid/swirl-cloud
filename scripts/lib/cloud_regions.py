#!/usr/bin/env python3
"""Sovereign EU multi-region catalogue, jurisdiction data-residency guard, and failover router (TODO §54, §60)."""

from __future__ import annotations

EU_REGIONS: dict[str, dict] = {
    "eu-west-1": {
        "name": "Paris (FR)",
        "country": "FR",
        "eu_member": True,
        "secnumcloud_qualified": False,
        "zones": ["a", "b", "c"],
        "failover_peers": ["eu-west-2", "eu-west-3", "eu-central-1"],
    },
    "eu-west-2": {
        "name": "Gravelines (FR)",
        "country": "FR",
        "eu_member": True,
        "secnumcloud_qualified": False,
        "zones": ["a", "b"],
        "failover_peers": ["eu-west-1", "eu-west-3", "eu-central-1"],
    },
    "eu-west-3": {
        "name": "Paris SecNumCloud Partner Zone (FR)",
        "country": "FR",
        "eu_member": True,
        "secnumcloud_qualified": True,
        "zones": ["a", "b"],
        "failover_peers": ["eu-west-4"],
    },
    "eu-west-4": {
        "name": "Lyon SecNumCloud Partner Zone (FR)",
        "country": "FR",
        "eu_member": True,
        "secnumcloud_qualified": True,
        "zones": ["a", "b"],
        "failover_peers": ["eu-west-3"],
    },
    "eu-central-1": {
        "name": "Frankfurt (DE)",
        "country": "DE",
        "eu_member": True,
        "secnumcloud_qualified": False,
        "zones": ["a", "b", "c"],
        "failover_peers": ["eu-central-2", "eu-west-1"],
    },
    "eu-central-2": {
        "name": "Falkenstein (DE)",
        "country": "DE",
        "eu_member": True,
        "secnumcloud_qualified": False,
        "zones": ["a", "b"],
        "failover_peers": ["eu-central-1", "eu-west-1"],
    },
    "eu-north-1": {
        "name": "Stockholm (SE)",
        "country": "SE",
        "eu_member": True,
        "secnumcloud_qualified": False,
        "zones": ["a", "b"],
        "failover_peers": ["eu-central-1", "eu-west-1"],
    },
}


class ResidencyViolationError(ValueError):
    """Raised when a region violates an organization's data-residency or qualification pin."""


def _check_allowed_countries(region: str, meta: dict, allowed_countries) -> None:
    if isinstance(allowed_countries, (str, bytes)) or not isinstance(allowed_countries, (set, list, tuple)):
        raise ResidencyViolationError("allowed_countries must be a list or set of ISO-3166 country codes")
    allowed_upper = {str(c).upper() for c in allowed_countries}
    if meta["country"] not in allowed_upper:
        raise ResidencyViolationError(
            f"Data residency lock: region {region!r} ({meta['country']}) is outside allowed countries {sorted(allowed_upper)}"
        )


def validate_region_for_org(
    region: str,
    *,
    allowed_countries: set[str] | list[str] | None = None,
    require_secnumcloud: bool = False,
) -> dict:
    """Validate that a target region exists and satisfies org jurisdiction & qualification rules."""
    meta = EU_REGIONS.get(region)
    if meta is None:
        raise ResidencyViolationError(
            f"Unknown region {region!r}; allowed sovereign EU regions: {sorted(EU_REGIONS)}"
        )
    if not meta["eu_member"]:
        raise ResidencyViolationError(f"Region {region!r} is outside the EU")
    if not isinstance(require_secnumcloud, bool):
        raise ResidencyViolationError("require_secnumcloud must be a boolean")
    if allowed_countries is not None:
        _check_allowed_countries(region, meta, allowed_countries)
    if require_secnumcloud and not meta["secnumcloud_qualified"]:
        raise ResidencyViolationError(
            f"Region {region!r} is not an ANSSI SecNumCloud-qualified partner zone"
        )
    return dict(meta, id=region)


def resolve_failover_region(
    primary_region: str,
    *,
    allowed_countries: set[str] | list[str] | None = None,
    require_secnumcloud: bool = False,
) -> str:
    """Choose the highest-priority failover peer that strictly honors the same residency & qualification locks."""
    primary = validate_region_for_org(
        primary_region,
        allowed_countries=allowed_countries,
        require_secnumcloud=require_secnumcloud,
    )
    for peer in primary["failover_peers"]:
        try:
            validate_region_for_org(
                peer,
                allowed_countries=allowed_countries,
                require_secnumcloud=require_secnumcloud,
            )
            return peer
        except ResidencyViolationError:
            continue
    raise ResidencyViolationError(
        f"No compliant failover peer available for {primary_region!r} under current residency constraints"
    )
