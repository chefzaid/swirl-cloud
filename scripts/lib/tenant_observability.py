#!/usr/bin/env python3
"""Tenant-scoped PrometheusRule & AlertmanagerConfig compiler (TODO §50 & §54).

Renders per-project resource alerts (VM CPU steal, block volume usage, PostgreSQL
replication lag, S3 bucket quota) with tunable owner thresholds and strict PromQL
namespace-isolation validation so one tenant can never query or alert on another
tenant's or platform infrastructure metrics.
"""

from __future__ import annotations

import math
import re

import cloud_validation as cv

NS_REGEX_MATCH_RE = re.compile(r'(?:\b|["\'`])(?:exported_)?namespace["\'`]?\s*(?:=~|!=|!~)')
NS_LITERAL_RE = re.compile(r'(?:\b|["\'`])(?:exported_)?namespace["\'`]?\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|`([^`]*)`)')
NS_PIN_RE = re.compile(r'\bnamespace\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|`([^`]*)`)')
BRACE_BLOCK_RE = re.compile(r'\{([^{}]*)\}')
STRING_LITERAL_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`')
LABEL_CLAUSE_RE = re.compile(r'\b(?:by|without|on|ignoring|group_left|group_right)\s*\([^()]*\)', re.IGNORECASE)
IDENT_TOKEN_RE = re.compile(r'(?<![A-Za-z0-9_:])([A-Za-z_:][A-Za-z0-9_:]*)(?![A-Za-z0-9_:])')
PROMQL_KEYWORDS = frozenset({
    "and", "or", "unless", "by", "without", "on", "ignoring", "group_left", "group_right",
    "bool", "offset", "atan2", "inf", "nan",
    "sum", "min", "max", "avg", "group", "stddev", "stdvar", "count", "count_values",
    "bottomk", "topk", "quantile", "limitk", "limit_ratio",
})
DURATION_RE = re.compile(r"^[1-9][0-9]*[smhd]\Z")
DNS_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")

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
    cv.validate_slug(org, "org", error_cls=TenantObservabilityError)
    cv.validate_slug(project, "project", error_cls=TenantObservabilityError)
    return f"tenant-{org}-{project}"


def validate_tenant_promql(expr: str, expected_namespace: str) -> str:
    """Ensure a PromQL expression is strictly pinned to expected_namespace."""
    if not isinstance(expr, str) or not expr.strip():
        raise TenantObservabilityError("PromQL expression must be non-empty")
    clean = expr.strip()
    if any(ord(ch) < 32 and ch not in ("\t",) or ord(ch) == 127 for ch in clean):
        raise TenantObservabilityError("PromQL expression must be a single-line string without control characters")
    if NS_REGEX_MATCH_RE.search(clean):
        raise TenantObservabilityError(
            "Tenant PromQL expressions may not use regex or negated namespace matchers"
        )
    all_ns = [next(v for v in m if v is not None) for m in NS_LITERAL_RE.findall(clean)]
    if not all_ns:
        raise TenantObservabilityError(
            f'Tenant PromQL expression must explicitly pin namespace="{expected_namespace}"'
        )
    foreign = [ns for ns in all_ns if ns != expected_namespace]
    if foreign:
        raise TenantObservabilityError(
            f"Tenant PromQL expression references foreign namespace(s): {', '.join(sorted(set(foreign)))}"
        )
    # Every vector selector {...} in the expression must independently pin namespace="<expected_namespace>"
    blocks = BRACE_BLOCK_RE.findall(clean)
    if not blocks:
        raise TenantObservabilityError(
            f'Tenant PromQL expression must include a namespace-pinned selector for {expected_namespace!r}'
        )
    for block in blocks:
        pinned = [next(v for v in m if v is not None) for m in NS_PIN_RE.findall(block)]
        if not pinned or any(ns != expected_namespace for ns in pinned):
            raise TenantObservabilityError(
                f'Every selector block must explicitly pin namespace="{expected_namespace}"'
            )
    # Reject bare unscoped metric references anywhere in the expression (including inside functions,
    # range selectors, or comparisons such as count(kube_secret_info) or up{...} > kube_node_info).
    stripped = BRACE_BLOCK_RE.sub("{}", clean)
    if "{" in stripped.replace("{}", "") or "}" in stripped.replace("{}", ""):
        raise TenantObservabilityError("Tenant PromQL expression contains unbalanced or nested selector braces")
    scrubbed = LABEL_CLAUSE_RE.sub(" ", STRING_LITERAL_RE.sub(" ", stripped))
    for m in IDENT_TOKEN_RE.finditer(scrubbed):
        ident = m.group(1)
        if ident.lower() in PROMQL_KEYWORDS:
            continue
        rest = scrubbed[m.end():].lstrip()
        if rest.startswith("{") or rest.startswith("("):
            continue
        raise TenantObservabilityError(
            f"Tenant PromQL expression contains unscoped metric reference {ident!r}"
        )
    return clean


def validate_thresholds(overrides: dict | None = None) -> dict[str, float]:
    merged = dict(DEFAULT_THRESHOLDS)
    for key, raw_val in (overrides or {}).items():
        if key not in THRESHOLD_BOUNDS:
            raise TenantObservabilityError(f"Unknown alert threshold {key!r}")
        lo, hi = THRESHOLD_BOUNDS[key]
        if isinstance(raw_val, bool):
            raise TenantObservabilityError(f"Threshold {key} must be a finite number")
        try:
            val = float(raw_val)
        except (TypeError, ValueError):
            raise TenantObservabilityError(f"Threshold {key} must be a finite number") from None
        if not math.isfinite(val) or not (lo <= val <= hi):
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
        if not alert_name or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{2,60}", alert_name):
            raise TenantObservabilityError(f"Invalid custom alert name {alert_name!r}")
        expr = validate_tenant_promql(str(extra.get("expr", "")), ns)
        severity = str(extra.get("severity", "warning"))
        if severity not in ("info", "warning", "critical"):
            raise TenantObservabilityError(f"Unsupported severity {severity!r}")
        for_dur = str(extra.get("for", "5m")).strip()
        if not DURATION_RE.fullmatch(for_dur):
            raise TenantObservabilityError(f"Invalid alert duration {for_dur!r}; expected e.g. 5m, 30s, 1h")
        rules.append(
            {
                "alert": alert_name,
                "expr": expr,
                "for": for_dur,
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
    clean_secret = str(secret_name or "").strip()
    if not DNS_NAME_RE.fullmatch(clean_secret):
        raise TenantObservabilityError(f"Invalid secret_name {secret_name!r}")
    cv.validate_https_url_no_ssrf(webhook_url, label="Alertmanager webhook_url", error_cls=TenantObservabilityError)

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
                            "urlSecret": {"name": clean_secret, "key": "webhook-url"},
                            "sendResolved": True,
                        }
                    ],
                }
            ],
        },
    }
