#!/usr/bin/env python3
"""Alertmanager multi-tier on-call escalation compiler and paging-drill evaluator (TODO §38).

Compiles validated Alertmanager `route`, `receivers`, `mute_time_intervals`, and
`inhibit_rules` configurations enforcing:
  - Distinct primary and secondary/partner responders (no single point of human failure)
  - Strictly HTTPS webhook receivers (credentials referenced via Vault-mounted files)
  - 24x7 paging for `critical` alerts and business-hours muting for `warning`/`info`
  - Paging-drill acknowledgement SLA validation
"""

from __future__ import annotations

from datetime import datetime
import re
from zoneinfo import ZoneInfo

import cloud_validation as cv

EMAIL_RE = re.compile(r"^[^@\s\x00-\x1f]+@[^@\s.\x00-\x1f]+\.[^@\s\x00-\x1f]+\Z")


class OnCallRoutingError(ValueError):
    """Raised when an on-call routing policy or paging drill is invalid."""


def _validate_https_webhook(url: str, label: str) -> str:
    clean = str(url or "").strip()
    return cv.validate_https_url_no_ssrf(clean, label=label, error_cls=OnCallRoutingError)


def _validate_escalation_delay(escalation_delay_minutes: int) -> int:
    if isinstance(escalation_delay_minutes, bool):
        raise OnCallRoutingError("escalation_delay_minutes must be an integer, not boolean")
    delay = int(escalation_delay_minutes)
    if delay < 5 or delay > 60:
        raise OnCallRoutingError(f"escalation_delay_minutes must be in 5..60, got {delay}")
    return delay


def _validate_oncall_inputs(
    *,
    primary_name: str,
    primary_webhook_url: str,
    secondary_name: str,
    secondary_webhook_url: str,
    warning_email: str,
    escalation_delay_minutes: int,
    timezone_name: str,
) -> tuple[str, str, str, str, str, int, str]:
    p_name = str(primary_name or "").strip()
    s_name = str(secondary_name or "").strip()
    if not p_name or not s_name:
        raise OnCallRoutingError("Both primary_name and secondary_name responders are required")
    if p_name.lower() == s_name.lower():
        raise OnCallRoutingError("Primary and secondary on-call responders must be distinct people or teams")

    p_url = _validate_https_webhook(primary_webhook_url, "primary_webhook_url")
    s_url = _validate_https_webhook(secondary_webhook_url, "secondary_webhook_url")
    if p_url == s_url:
        raise OnCallRoutingError("Primary and secondary paging webhook URLs must be distinct")

    clean_email = str(warning_email or "").strip()
    if not EMAIL_RE.fullmatch(clean_email):
        raise OnCallRoutingError(f"Invalid warning_email {warning_email!r}")

    delay = _validate_escalation_delay(escalation_delay_minutes)
    clean_tz = str(timezone_name or "").strip()
    try:
        ZoneInfo(clean_tz)
    except Exception as exc:
        raise OnCallRoutingError(f"Unknown IANA timezone {timezone_name!r}: {exc}") from None
    return p_name, s_name, p_url, s_url, clean_email, delay, clean_tz


def _webhook_receiver(name: str, url: str, token_file: str) -> dict:
    return {
        "name": name,
        "webhook_configs": [
            {
                "url": url,
                "send_resolved": True,
                "http_config": {"bearer_token_file": f"/etc/alertmanager/secrets/{token_file}"},
            }
        ],
    }


def compile_alertmanager_oncall(
    *,
    primary_name: str,
    primary_webhook_url: str,
    secondary_name: str,
    secondary_webhook_url: str,
    warning_email: str,
    escalation_delay_minutes: int = 15,
    timezone_name: str = "Europe/Paris",
) -> dict:
    """Compile a validated multi-tier Alertmanager routing configuration."""
    p_name, s_name, p_url, s_url, clean_email, delay, clean_tz = _validate_oncall_inputs(
        primary_name=primary_name,
        primary_webhook_url=primary_webhook_url,
        secondary_name=secondary_name,
        secondary_webhook_url=secondary_webhook_url,
        warning_email=warning_email,
        escalation_delay_minutes=escalation_delay_minutes,
        timezone_name=timezone_name,
    )
    return {
        "global": {"resolve_timeout": "5m"},
        "time_intervals": [
            {
                "name": "outside-business-hours",
                "time_intervals": [
                    {"weekdays": ["saturday:sunday"], "location": clean_tz},
                    {"times": [{"start_time": "00:00", "end_time": "08:00"}, {"start_time": "19:00", "end_time": "24:00"}], "location": clean_tz},
                ],
            }
        ],
        "route": {
            "receiver": "platform-email-digest",
            "group_by": ["alertname", "namespace", "owner"],
            "group_wait": "30s",
            "group_interval": "5m",
            "repeat_interval": "4h",
            "routes": [
                {
                    "matchers": ['severity="critical"'],
                    "receiver": "oncall-primary",
                    "group_wait": "15s",
                    "repeat_interval": f"{delay}m",
                    "continue": True,
                },
                {
                    "matchers": ['severity="critical"'],
                    "receiver": "oncall-secondary-escalation",
                    "group_wait": f"{delay}m",
                    "repeat_interval": "30m",
                },
                {
                    "matchers": ['severity=~"warning|info"'],
                    "receiver": "platform-email-digest",
                    "mute_time_intervals": ["outside-business-hours"],
                },
            ],
        },
        "inhibit_rules": [
            {
                "source_matchers": ['alertname="DatastoreDown"'],
                "target_matchers": ['severity="warning"'],
                "equal": ["namespace"],
            }
        ],
        "receivers": [
            _webhook_receiver("oncall-primary", p_url, "oncall-primary-token"),
            _webhook_receiver("oncall-secondary-escalation", s_url, "oncall-secondary-token"),
            {
                "name": "platform-email-digest",
                "email_configs": [{"to": clean_email, "send_resolved": True}],
            },
        ],
        "metadata": {
            "primary_responder": p_name,
            "secondary_responder": s_name,
            "escalation_delay_minutes": delay,
            "timezone": clean_tz,
        },
    }


def _parse_iso(ts: str) -> datetime:
    return cv.parse_iso_utc(ts, error_cls=OnCallRoutingError)


def evaluate_paging_drill(
    *,
    fired_at: str,
    acked_at: str,
    acked_by: str,
    escalated: bool = False,
    sla_seconds: int = 900,
) -> dict:
    """Evaluate a dated end-to-end on-call paging drill against the P1 response SLA."""
    t0 = _parse_iso(fired_at)
    t1 = _parse_iso(acked_at)
    if t1 < t0:
        raise OnCallRoutingError("acked_at cannot precede fired_at")
    if not str(acked_by or "").strip():
        raise OnCallRoutingError("acked_by responder identity is required")
    if isinstance(sla_seconds, bool) or int(sla_seconds) <= 0:
        raise OnCallRoutingError("sla_seconds must be a positive integer")
    elapsed = round((t1 - t0).total_seconds(), 2)
    return {
        "fired_at": t0.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "acked_at": t1.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "acked_by": str(acked_by).strip(),
        "escalated": bool(escalated),
        "ack_seconds": elapsed,
        "sla_seconds": int(sla_seconds),
        "passed": elapsed <= int(sla_seconds),
    }
