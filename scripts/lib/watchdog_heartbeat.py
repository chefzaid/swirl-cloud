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
import math
import re
from typing import Any

import cloud_validation as cv

_DURATION_RE = re.compile(r"^[1-9][0-9]*[smhd]\Z")


def _finite_ts(value: float, label: str = "now_ts") -> float:
    if isinstance(value, bool):
        raise ValueError(f"{label} must be a finite numeric timestamp, not boolean")
    try:
        num = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be a finite numeric timestamp, got {value!r}") from None
    if not math.isfinite(num):
        raise ValueError(f"{label} must be finite, got {value!r}")
    return num


@dataclass
class WatchdogHeartbeatState:
    max_silence_seconds: int = 900  # 15 minutes
    last_heartbeat_ts: float | None = None
    in_outage: bool = False

    def record_heartbeat(self, now_ts: float) -> dict[str, Any]:
        """Record an incoming Watchdog heartbeat and emit recovery notice if needed."""
        ts = _finite_ts(now_ts)
        self.last_heartbeat_ts = ts
        if self.in_outage:
            self.in_outage = False
            return {"event": "recovery-email", "timestamp": ts}
        return {"event": "heartbeat-ok", "timestamp": ts}

    def check(self, now_ts: float) -> dict[str, Any]:
        """Evaluate silence duration; emit exactly one outage email when breached."""
        ts = _finite_ts(now_ts)
        if self.last_heartbeat_ts is None:
            return {"event": "awaiting-first-heartbeat", "silenceSeconds": 0}
        silence = max(0.0, ts - self.last_heartbeat_ts)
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
    receiver_url = cv.validate_https_url_no_ssrf(
        str(receiver_url or "").strip(), label="Watchdog receiver_url", error_cls=ValueError
    )
    clean_interval = str(repeat_interval or "").strip()
    if not _DURATION_RE.fullmatch(clean_interval):
        raise ValueError(f"Invalid repeat_interval {repeat_interval!r}; expected duration like '5m'")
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
            "repeat_interval": clean_interval,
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
