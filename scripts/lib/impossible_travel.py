#!/usr/bin/env python3
"""Impossible-travel login detection engine for Keycloak identity events (TODO §37).

Evaluates consecutive authenticated login events carrying GeoIP coordinates
`(lat, lon, timestamp_epoch, ip, user)` using great-circle Haversine distance
and raises `ImpossibleTravelDetected` when implied velocity exceeds commercial
aviation speed (`900 km/h`) over meaningful distances (`>= 150 km`), ignoring
same-IP logins and explicitly allowlisted corporate VPN exit IPs.
"""

from __future__ import annotations

import math
from typing import Any

EARTH_RADIUS_KM = 6371.0088


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometers between two WGS-84 coordinates."""
    for name, val, lo, hi in (
        ("lat1", lat1, -90.0, 90.0), ("lon1", lon1, -180.0, 180.0),
        ("lat2", lat2, -90.0, 90.0), ("lon2", lon2, -180.0, 180.0),
    ):
        if isinstance(val, bool) or not math.isfinite(float(val)) or not (lo <= float(val) <= hi):
            raise ValueError(f"Invalid WGS-84 coordinate {name}={val!r}")
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2
    return 2.0 * EARTH_RADIUS_KM * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))


def _group_valid_login_events(events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    by_user: dict[str, list[dict[str, Any]]] = {}
    for ev in events:
        if ev.get("lat") is None or ev.get("lon") is None or ev.get("timestamp") is None:
            continue
        try:
            lat, lon, ts = float(ev["lat"]), float(ev["lon"]), float(ev["timestamp"])
        except (TypeError, ValueError):
            continue
        if (
            isinstance(ev["lat"], bool) or isinstance(ev["lon"], bool) or isinstance(ev["timestamp"], bool)
            or not (math.isfinite(lat) and math.isfinite(lon) and math.isfinite(ts))
            or not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0)
        ):
            continue
        by_user.setdefault(str(ev["user"]), []).append(ev)
    return by_user


def _validate_travel_thresholds(max_plausible_kmh: float, min_distance_km: float) -> None:
    if (
        isinstance(max_plausible_kmh, bool)
        or not math.isfinite(float(max_plausible_kmh))
        or float(max_plausible_kmh) <= 0
    ):
        raise ValueError(f"max_plausible_kmh must be a positive finite number, got {max_plausible_kmh!r}")
    if (
        isinstance(min_distance_km, bool)
        or not math.isfinite(float(min_distance_km))
        or float(min_distance_km) < 0
    ):
        raise ValueError(f"min_distance_km must be a non-negative finite number, got {min_distance_km!r}")


def detect_impossible_travel(
    events: list[dict[str, Any]],
    *,
    max_plausible_kmh: float = 900.0,
    min_distance_km: float = 150.0,
    vpn_egress_ips: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Scan login events per user and return `ImpossibleTravelDetected` findings."""
    _validate_travel_thresholds(max_plausible_kmh, min_distance_km)
    vpn_ips = {str(ip).strip() for ip in (vpn_egress_ips or set()) if str(ip).strip()}
    by_user = _group_valid_login_events(events)

    findings: list[dict[str, Any]] = []
    for user, user_events in sorted(by_user.items()):
        ordered = sorted(user_events, key=lambda e: float(e["timestamp"]))
        for prev, curr in zip(ordered, ordered[1:]):
            prev_ip = str(prev.get("ip") or "").strip()
            curr_ip = str(curr.get("ip") or "").strip()
            if prev_ip and prev_ip == curr_ip:
                continue
            if prev_ip in vpn_ips or curr_ip in vpn_ips:
                continue
            dist_km = haversine_km(
                float(prev["lat"]), float(prev["lon"]),
                float(curr["lat"]), float(curr["lon"]),
            )
            if dist_km < min_distance_km:
                continue
            dt_hours = max(float(curr["timestamp"]) - float(prev["timestamp"]), 1.0) / 3600.0
            speed_kmh = dist_km / dt_hours
            if speed_kmh > max_plausible_kmh:
                findings.append(
                    {
                        "alert": "ImpossibleTravelDetected",
                        "severity": "critical",
                        "user": user,
                        "fromIp": prev.get("ip", ""),
                        "toIp": curr.get("ip", ""),
                        "fromCity": prev.get("city", ""),
                        "toCity": curr.get("city", ""),
                        "distanceKm": round(dist_km, 1),
                        "elapsedMinutes": round(dt_hours * 60.0, 1),
                        "impliedSpeedKmh": round(speed_kmh, 1),
                    }
                )
    return findings
