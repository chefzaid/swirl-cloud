#!/usr/bin/env python3
"""Matomo CNIL consent-exemption configuration validator & GDPR self-assessment generator (TODO §53).

Validates a Matomo installation against the French CNIL audience-measurement
consent-exemption conditions (dated 2025-07-04):
  1. Single-publisher anonymous audience measurement only (no cross-site tracking)
  2. IP address truncation (>= 2 bytes masked) applied before visit enrichment
  3. Cookie lifetime <= 13 months (395 days) with no automatic lifetime extension
  4. Raw analytics data retention <= 25 months (760 days)
  5. Opt-out mechanism enabled for visitors
  6. Free GPL-3.0 core only (no paid Heatmaps/SessionRecording/Funnels plugins)
  7. Scheduled CronJob archiving (browser archiving disabled)
"""

from __future__ import annotations

MAX_COOKIE_DAYS = 395   # 13 months
MAX_RETENTION_DAYS = 760  # 25 months
PAID_OR_NON_EXEMPT_PLUGINS = frozenset({
    "HeatmapSessionRecording",
    "Funnels",
    "AdvertisingConversionExport",
    "FormAnalytics",
    "MediaAnalytics",
    "UsersFlow",
    "AbTesting",
})


def recommended_cnil_matomo_config() -> dict:
    """Return a compliant default Matomo configuration meeting all CNIL exemption criteria."""
    return {
        "single_publisher_only": True,
        "cross_site_tracking": False,
        "ip_address_mask_length": 2,
        "use_anonymized_ip_for_visit_enrichment": True,
        "cookie_lifetime_days": 395,
        "cookie_auto_extend": False,
        "data_retention_days": 730,
        "opt_out_enabled": True,
        "browser_archiving_disabled": True,
        "enabled_plugins": ["CoreHome", "PrivacyManager", "Actions", "Referrers", "VisitTime"],
    }


def _parse_int(value: object, default: int) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def _check_cnil_plugins(config: dict, violations: list[str]) -> None:
    forbidden_lower = {p.lower(): p for p in PAID_OR_NON_EXEMPT_PLUGINS}
    raw_plugins = config.get("enabled_plugins")
    if raw_plugins is not None and (
        isinstance(raw_plugins, (str, bytes)) or not isinstance(raw_plugins, (list, tuple, set))
    ):
        violations.append("enabled_plugins must be a list of plugin names")
        return
    plugins = {str(p or "").strip().lower() for p in (raw_plugins or [])}
    forbidden = sorted(forbidden_lower[p] for p in plugins if p in forbidden_lower)
    if forbidden:
        violations.append(f"Non-exempt or paid Matomo plugin(s) must not be installed: {', '.join(forbidden)}")


def _check_cnil_cookies_and_retention(config: dict, violations: list[str]) -> None:
    raw_cookie = config.get("cookie_lifetime_days", 9999)
    cookie_days = _parse_int(raw_cookie, -1)
    if cookie_days <= 0 or cookie_days > MAX_COOKIE_DAYS:
        violations.append(f"cookie_lifetime_days={raw_cookie} exceeds CNIL 13-month ceiling ({MAX_COOKIE_DAYS} days)")
    if config.get("cookie_auto_extend", True) is not False:
        violations.append("cookie_auto_extend must be false (cookie lifetime must not reset on repeat visits)")
    raw_ret = config.get("data_retention_days", 9999)
    ret_days = _parse_int(raw_ret, -1)
    if ret_days <= 0 or ret_days > MAX_RETENTION_DAYS:
        violations.append(f"data_retention_days={raw_ret} exceeds CNIL 25-month ceiling ({MAX_RETENTION_DAYS} days)")


def validate_cnil_exemption(config: dict) -> dict:
    """Evaluate a Matomo configuration against all seven CNIL consent-exemption rules."""
    violations: list[str] = []

    if config.get("single_publisher_only") is not True or config.get("cross_site_tracking", False) is not False:
        violations.append("Audience measurement must serve a single publisher with cross_site_tracking disabled")
    raw_mask = config.get("ip_address_mask_length", 0)
    if _parse_int(raw_mask, -1) < 2:
        violations.append("ip_address_mask_length must mask at least 2 bytes (IPv4 /16 equivalent)")
    if config.get("use_anonymized_ip_for_visit_enrichment") is not True:
        violations.append("use_anonymized_ip_for_visit_enrichment must be true so full IPs are never processed")
    _check_cnil_cookies_and_retention(config, violations)
    if config.get("opt_out_enabled") is not True:
        violations.append("Visitor opt-out mechanism (opt_out_enabled) must be active")
    if config.get("browser_archiving_disabled") is not True:
        violations.append("browser_archiving_disabled must be true (archive reports via CronJob, not page views)")
    _check_cnil_plugins(config, violations)

    return {
        "cnil_reference": "CNIL audience measurement consent exemption (2025-07-04)",
        "exempt_eligible": len(violations) == 0,
        "violations": violations,
        "disclaimer": "Self-assessment for GDPR Art. 30 records; does not prejudge CNIL's own evaluation.",
    }
