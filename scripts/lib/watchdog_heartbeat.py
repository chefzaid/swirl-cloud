#!/usr/bin/env python3
"""Dead man's switch (`Watchdog`) alert compiler & EU heartbeat monitor (TODO §46).

Generates an always-firing `Watchdog` Prometheus alert + dedicated Alertmanager
route to an external EU HTTPS receiver (completely isolated from human paging
routes), and provides the external heartbeat state machine that triggers one
outage email after 15 minutes of silence and one recovery email when the
heartbeat returns.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse


@dataclass
class WatchdogHeartbeatState:
    max_silence_seconds: int = 900  # 15 minutes
    last_heartbeat_ts: float | None = None
    in_outage: bool = False

    def record_heartbeat(self, now_ts: float) -> dict[str, Any]:
        """Record an incoming Watchdog heartbeat and emit recovery notice if needed."""
        self.last_heartbeat_ts = now_ts
        if self.in_outage:
            self.in_outage = False
            return {"event": "recovery-email", "timestamp": now_ts}
        return {"event": "heartbeat-ok", "timestamp": now_ts}

    def check(self, now_ts: float) -> dict[str, Any]:
        """Evaluate silence duration; emit exactly one outage email when breached."""
        if self.last_heartbeat_ts is None:
            return {"event": "awaiting-first-heartbeat", "silenceSeconds": 0}
        silence = max(0.0, now_ts - self.last_heartbeat_ts)
        if silence >= self.max_silence_seconds:
            if not self.in_outage:
                self.in_outage = True
                return {"event": "outage-email", "silenceSeconds": silence}
            return {"event": "outage-ongoing", "silenceSeconds": silence}
        return {"event": "healthy", "silenceSeconds": silence}


def render_watchdog_config(
    *,
    receiver_url: str,
    receiver_country: str,
    repeat_interval: str = "5m",
) -> dict[str, Any]:
    """Compile the Watchdog Prometheus alert rule + Alertmanager heartbeat route."""
    parsed = urlparse(receiver_url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("Watchdog receiver_url must be an HTTPS URL")
    eu_eea = {
        "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE",
        "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT",
        "RO", "SK", "SI", "ES", "SE", "IS", "LI", "NO", "CH",
    }
    if receiver_country.upper() not in eu_eea:
        raise ValueError(
            f"Watchdog receiver must be hosted in EU/EEA/CH for sovereignty compliance, got {receiver_country!r}"
        )
    return {
        "prometheusRule": {
            "alert": "Watchdog",
            "expr": "vector(1)",
            "labels": {"severity": "none", "owner": "platform", "heartbeat": "true"},
            "annotations": {
                "summary": "Always-firing dead man's switch confirming the alerting pipeline is alive",
                "description": "Sent every 5 minutes to the external EU heartbeat receiver; 15 minutes of silence triggers an external outage alert.",
            },
        },
        "alertmanagerRoute": {
            "matchers": ['alertname="Watchdog"'],
            "receiver": "watchdog-heartbeat",
            "group_wait": "0s",
            "group_interval": "1m",
            "repeat_interval": repeat_interval,
            "continue": False,
        },
        "alertmanagerReceiver": {
            "name": "watchdog-heartbeat",
            "webhook_configs": [
                {
                    "url": receiver_url,
                    "send_resolved": False,
                }
            ],
        },
        "receiverCountry": receiver_country.upper(),
    }
