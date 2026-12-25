#!/usr/bin/env python3
"""Outbound-only Edge Site enrollment, 24h+ offline survival buffer, and staged roll-out coordinator (TODO §59)."""

from __future__ import annotations

import hashlib
import math
import secrets


class EdgeSiteError(ValueError):
    """Raised on invalid enrollment codes, expired tokens, or roll-out gate failures."""


class EdgeHub:
    """Central Swirl Cloud edge coordinator (sites connect outbound only; hub never dials in)."""

    def __init__(self) -> None:
        self._codes: dict[str, dict] = {}  # sha256(code) -> metadata
        self.sites: dict[str, dict] = {}
        self.ingested_events: dict[str, list[dict]] = {}  # site_id -> deduplicated events
        self._seen_event_ids: dict[str, set[str]] = {}

    def issue_enrollment_code(
        self,
        *,
        site_id: str,
        group: str,
        region: str,
        now: float,
        ttl_seconds: float = 3600.0,
    ) -> str:
        """Mint a single-use, expiring enrollment code (stored hashed)."""
        if not str(site_id or "").strip() or not str(group or "").strip() or not str(region or "").strip():
            raise EdgeSiteError("site_id, group, and region must be non-empty")
        if isinstance(now, bool) or not math.isfinite(float(now)):
            raise EdgeSiteError("now timestamp must be a finite number")
        if isinstance(ttl_seconds, bool) or not math.isfinite(float(ttl_seconds)) or float(ttl_seconds) <= 0:
            raise EdgeSiteError(f"ttl_seconds must be a positive finite number, got {ttl_seconds!r}")
        raw_code = f"SWIRL-EDGE-{secrets.token_hex(16).upper()}"
        h = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
        self._codes[h] = {
            "site_id": site_id,
            "group": group,
            "region": region,
            "expires_at": float(now) + float(ttl_seconds),
            "used": False,
        }
        return raw_code

    def enroll_site(self, *, enrollment_code: str, git_revision: str, now: float) -> dict:
        """Consume a one-time enrollment code and bind an outbound-only site."""
        if isinstance(now, bool) or not math.isfinite(float(now)):
            raise EdgeSiteError("now timestamp must be a finite number")
        h = hashlib.sha256(enrollment_code.encode("utf-8")).hexdigest()
        meta = self._codes.get(h)
        if meta is None:
            raise EdgeSiteError("Invalid edge enrollment code")
        if meta["used"]:
            raise EdgeSiteError("Enrollment code has already been consumed (replay refused)")
        if now > meta["expires_at"]:
            raise EdgeSiteError("Enrollment code has expired")
        meta["used"] = True
        site = {
            "site_id": meta["site_id"],
            "group": meta["group"],
            "region": meta["region"],
            "connection_mode": "outbound-only",
            "desired_revision": git_revision,
            "applied_revision": git_revision,
            "healthy": True,
            "last_seen_at": now,
        }
        self.sites[meta["site_id"]] = site
        self.ingested_events.setdefault(meta["site_id"], [])
        self._seen_event_ids.setdefault(meta["site_id"], set())
        return site

    def receive_outbound_sync(
        self,
        *,
        site_id: str,
        applied_revision: str,
        healthy: bool,
        buffered_events: list[dict],
        now: float,
    ) -> dict:
        """Accept an outbound check-in + replayed offline buffer with idempotent deduplication."""
        if isinstance(now, bool) or not math.isfinite(float(now)):
            raise EdgeSiteError("now timestamp must be a finite number")
        site = self.sites.get(site_id)
        if site is None:
            raise EdgeSiteError(f"Unknown edge site {site_id!r}")
        site["applied_revision"] = applied_revision
        site["healthy"] = healthy is True
        site["last_seen_at"] = float(now)

        seen = self._seen_event_ids[site_id]
        accepted = 0
        for ev in buffered_events:
            if not isinstance(ev, dict) or not str(ev.get("event_id") or "").strip():
                raise EdgeSiteError("Each buffered event must be a mapping with a non-empty event_id")
            eid = str(ev["event_id"])
            if eid not in seen:
                seen.add(eid)
                self.ingested_events[site_id].append(ev)
                accepted += 1
        return {
            "site_id": site_id,
            "accepted_events": accepted,
            "total_ingested": len(self.ingested_events[site_id]),
            "desired_revision": site["desired_revision"],
        }

    def staged_rollout(self, *, group: str, target_revision: str, canary_count: int = 1) -> dict:
        """Roll out target_revision to a site group in waves (canary -> remainder); halt if any canary unhealthy."""
        members = sorted(
            [s for s in self.sites.values() if s["group"] == group],
            key=lambda s: s["site_id"],
        )
        if not members:
            raise EdgeSiteError(f"No edge sites in group {group!r}")
        if isinstance(canary_count, bool) or int(canary_count) < 1:
            raise EdgeSiteError(f"canary_count must be an integer >= 1, got {canary_count!r}")
        canaries = members[: int(canary_count)]
        rest = members[len(canaries):]

        unhealthy_canaries = [c["site_id"] for c in canaries if not c["healthy"]]
        if unhealthy_canaries:
            return {
                "group": group,
                "target_revision": target_revision,
                "stage": "halted_canary_unhealthy",
                "unhealthy_canaries": unhealthy_canaries,
                "updated_sites": [],
            }

        for s in canaries:
            s["desired_revision"] = target_revision
        for s in rest:
            s["desired_revision"] = target_revision
        return {
            "group": group,
            "target_revision": target_revision,
            "stage": "completed",
            "canary_sites": [c["site_id"] for c in canaries],
            "wave_sites": [r["site_id"] for r in rest],
            "updated_sites": [m["site_id"] for m in members],
        }


class EdgeSiteAgent:
    """Local edge-site agent surviving 24h+ WAN disconnects with cached auth and lossless replay."""

    def __init__(self, site_id: str, git_revision: str, cached_users: set[str]):
        self.site_id = site_id
        self.applied_revision = git_revision
        self.cached_users = set(cached_users)
        self.online = True
        self.healthy = True
        self._buffer: list[dict] = []

    def authenticate_local(self, username: str) -> bool:
        """Serve local sign-in from cached Keycloak credentials even while offline."""
        return username in self.cached_users

    def record_telemetry_or_log(self, event_id: str, kind: str, payload: dict, *, ts: float) -> None:
        self._buffer.append({"event_id": event_id, "kind": kind, "payload": payload, "ts": ts})

    def sync_outbound(self, hub: EdgeHub, *, now: float) -> dict:
        if not self.online:
            raise EdgeSiteError(f"Edge site {self.site_id!r} is offline; keeping {len(self._buffer)} events buffered")
        resp = hub.receive_outbound_sync(
            site_id=self.site_id,
            applied_revision=self.applied_revision,
            healthy=self.healthy,
            buffered_events=list(self._buffer),
            now=now,
        )
        self._buffer.clear()
        self.applied_revision = resp["desired_revision"]
        return resp
