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
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2
    return 2.0 * EARTH_RADIUS_KM * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))


def detect_impossible_travel(
    events: list[dict[str, Any]],
    *,
    max_plausible_kmh: float = 900.0,
    min_distance_km: float = 150.0,
    vpn_egress_ips: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Scan login events per user and return `ImpossibleTravelDetected` findings."""
    vpn_ips = set(vpn_egress_ips or set())
    by_user: dict[str, list[dict[str, Any]]] = {}
    for ev in events:
        if ev.get("lat") is None or ev.get("lon") is None or ev.get("timestamp") is None:
            continue
        by_user.setdefault(str(ev["user"]), []).append(ev)

    findings: list[dict[str, Any]] = []
    for user, user_events in sorted(by_user.items()):
        ordered = sorted(user_events, key=lambda e: float(e["timestamp"]))
        for prev, curr in zip(ordered, ordered[1:]):
            if prev.get("ip") and prev.get("ip") == curr.get("ip"):
                continue
            if prev.get("ip") in vpn_ips or curr.get("ip") in vpn_ips:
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
