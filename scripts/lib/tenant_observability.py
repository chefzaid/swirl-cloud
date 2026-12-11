#!/usr/bin/env python3
"""Tenant-scoped PrometheusRule & AlertmanagerConfig compiler (TODO §50 & §54).

Renders per-project resource alerts (VM CPU steal, block volume usage, PostgreSQL
replication lag, S3 bucket quota) with tunable owner thresholds and strict PromQL
namespace-isolation validation so one tenant can never query or alert on another
tenant's or platform infrastructure metrics.
"""

from __future__ import annotations

import re

SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
NS_REGEX_MATCH_RE = re.compile(r'namespace\s*=~|namespace\s*!=|namespace\s*!~')
NS_LITERAL_RE = re.compile(r'namespace\s*=\s*"([^"]+)"')

DEFAULT_THRESHOLDS = {
    "vm_cpu_steal_ratio": 0.10,
    "volume_used_ratio": 0.85,
    "postgres_lag_seconds": 30.0,
    "bucket_used_ratio": 0.85,
}

THRESHOLD_BOUNDS = {
    "vm_cpu_steal_ratio": (0.02, 0.50),
    "volume_used_ratio": (0.50, 0.95),
    "postgres_lag_seconds": (5.0, 300.0),
    "bucket_used_ratio": (0.50, 0.98),
}


class TenantObservabilityError(ValueError):
    pass


def tenant_namespace(org: str, project: str) -> str:
    for label, val in (("org", org), ("project", project)):
        if not isinstance(val, str) or not SLUG_RE.match(val):
            raise TenantObservabilityError(f"Invalid {label}: {val!r}")
    return f"tenant-{org}-{project}"


def validate_tenant_promql(expr: str, expected_namespace: str) -> str:
    """Ensure a PromQL expression is strictly pinned to expected_namespace."""
    if not isinstance(expr, str) or not expr.strip():
        raise TenantObservabilityError("PromQL expression must be non-empty")
    if NS_REGEX_MATCH_RE.search(expr):
        raise TenantObservabilityError(
            "Tenant PromQL expressions may not use regex or negated namespace matchers"
        )
    matched = NS_LITERAL_RE.findall(expr)
    if not matched:
        raise TenantObservabilityError(
            f'Tenant PromQL expression must explicitly pin namespace="{expected_namespace}"'
        )
    foreign = [ns for ns in matched if ns != expected_namespace]
    if foreign:
        raise TenantObservabilityError(
            f"Tenant PromQL expression references foreign namespace(s): {', '.join(sorted(set(foreign)))}"
        )
    return expr.strip()


def validate_thresholds(overrides: dict | None = None) -> dict[str, float]:
    merged = dict(DEFAULT_THRESHOLDS)
    for key, raw_val in (overrides or {}).items():
        if key not in THRESHOLD_BOUNDS:
            raise TenantObservabilityError(f"Unknown alert threshold {key!r}")
        lo, hi = THRESHOLD_BOUNDS[key]
        val = float(raw_val)
        if not (lo <= val <= hi):
            raise TenantObservabilityError(f"Threshold {key} must be in [{lo}, {hi}], got {val}")
        merged[key] = val
    return merged


def render_tenant_prometheus_rule(
    *,
    org: str,
    project: str,
    thresholds: dict | None = None,
    custom_rules: list[dict] | None = None,
) -> dict:
    """Render a namespace-pinned PrometheusRule for a tenant project."""
    ns = tenant_namespace(org, project)
    t = validate_thresholds(thresholds)

    rules = [
        {
            "alert": "TenantVMHighCpuSteal",
            "expr": f'rate(kubevirt_vmi_cpu_steal_seconds_total{{namespace="{ns}"}}[5m]) > {t["vm_cpu_steal_ratio"]}',
            "for": "10m",
            "labels": {"severity": "warning", "swirl_org": org, "swirl_project": project},
            "annotations": {
                "summary": f"VM CPU steal above {t['vm_cpu_steal_ratio']:.0%} in {org}/{project}",
            },
        },
        {
            "alert": "TenantVolumeNearFull",
            "expr": (
                f'(kubelet_volume_stats_used_bytes{{namespace="{ns}"}} / '
                f'kubelet_volume_stats_capacity_bytes{{namespace="{ns}"}}) > {t["volume_used_ratio"]}'
            ),
            "for": "15m",
            "labels": {"severity": "warning", "swirl_org": org, "swirl_project": project},
            "annotations": {
                "summary": f"Block volume above {t['volume_used_ratio']:.0%} full in {org}/{project}",
            },
        },
        {
            "alert": "TenantPostgresReplicationLagHigh",
            "expr": f'cnpg_pg_replication_lag{{namespace="{ns}"}} > {t["postgres_lag_seconds"]}',
            "for": "5m",
            "labels": {"severity": "critical", "swirl_org": org, "swirl_project": project},
            "annotations": {
                "summary": f"Managed PostgreSQL replication lag > {t['postgres_lag_seconds']}s in {org}/{project}",
            },
        },
        {
            "alert": "TenantBucketQuotaNearLimit",
            "expr": (
                f'(swirl_bucket_used_bytes{{namespace="{ns}"}} / '
                f'swirl_bucket_quota_bytes{{namespace="{ns}"}}) > {t["bucket_used_ratio"]}'
            ),
            "for": "30m",
            "labels": {"severity": "warning", "swirl_org": org, "swirl_project": project},
            "annotations": {
                "summary": f"Object storage bucket above {t['bucket_used_ratio']:.0%} quota in {org}/{project}",
            },
        },
    ]

    for extra in custom_rules or []:
        alert_name = str(extra.get("alert", "")).strip()
        if not alert_name or not re.match(r"^[A-Za-z][A-Za-z0-9_]{2,60}$", alert_name):
            raise TenantObservabilityError(f"Invalid custom alert name {alert_name!r}")
        expr = validate_tenant_promql(str(extra.get("expr", "")), ns)
        severity = str(extra.get("severity", "warning"))
        if severity not in ("info", "warning", "critical"):
            raise TenantObservabilityError(f"Unsupported severity {severity!r}")
        rules.append(
            {
                "alert": alert_name,
                "expr": expr,
                "for": str(extra.get("for", "5m")),
                "labels": {"severity": severity, "swirl_org": org, "swirl_project": project},
                "annotations": {"summary": str(extra.get("summary", alert_name))},
            }
        )

    # Self-verify every generated rule obeys strict tenant namespace isolation
    for rule in rules:
        validate_tenant_promql(rule["expr"], ns)

    return {
        "apiVersion": "monitoring.coreos.com/v1",
        "kind": "PrometheusRule",
        "metadata": {
            "name": f"tenant-{org}-{project}-alerts",
            "namespace": ns,
            "labels": {
                "app.kubernetes.io/managed-by": "swirl-cloud-control-plane",
                "swirl-cloud.io/org": org,
                "swirl-cloud.io/project": project,
            },
        },
        "spec": {
            "groups": [
                {
                    "name": f"{ns}.resources",
                    "rules": rules,
                }
            ]
        },
    }


def render_tenant_alertmanager_config(
    *,
    org: str,
    project: str,
    webhook_url: str,
    secret_name: str = "tenant-alert-webhook",
) -> dict:
    """Render a namespace-scoped AlertmanagerConfig rejecting non-HTTPS and cluster-internal SSRF URLs."""
    ns = tenant_namespace(org, project)
    if not isinstance(webhook_url, str) or not webhook_url.startswith("https://"):
        raise TenantObservabilityError("Alertmanager webhook_url must use https://")
    lower = webhook_url.lower()
    for blocked in (".svc", ".cluster.local", "127.0.0.1", "localhost", "169.254.169.254"):
        if blocked in lower:
            raise TenantObservabilityError(f"Alertmanager webhook_url may not target internal host {blocked!r}")

    return {
        "apiVersion": "monitoring.coreos.com/v1alpha1",
        "kind": "AlertmanagerConfig",
        "metadata": {
            "name": f"tenant-{org}-{project}-routing",
            "namespace": ns,
            "labels": {
                "swirl-cloud.io/org": org,
                "swirl-cloud.io/project": project,
            },
        },
        "spec": {
            "route": {
                "receiver": "tenant-webhook",
                "matchers": [
                    {"name": "swirl_org", "value": org},
                    {"name": "swirl_project", "value": project},
                ],
                "groupWait": "30s",
                "groupInterval": "5m",
                "repeatInterval": "4h",
            },
            "receivers": [
                {
                    "name": "tenant-webhook",
                    "webhookConfigs": [
                        {
                            "urlSecret": {"name": secret_name, "key": "webhook-url"},
                            "sendResolved": True,
                        }
                    ],
                }
            ],
        },
    }
