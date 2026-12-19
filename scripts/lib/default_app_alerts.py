#!/usr/bin/env python3
"""Default per-application Prometheus alert pack generator (TODO §52).

Generates 8 baseline alerts for every onboarded application from its namespace
labels alone (zero edits to `swirl-cloud` required), covering:
  1. Ingress 5xx error rate
  2. Ingress p95 latency
  3. Container restarts / crash-looping
  4. Missing / unavailable Deployment replicas
  5. Container memory near limit
  6. HPA autoscaling pinned at maxReplicas
  7. TLS Certificate close to expiry
  8. Failed Kubernetes Job

Every generated rule is validated through `application_alerts.validate()` so
it obeys strict namespace scoping, `owner: application`, `application: <name>`,
and runbook URL policies before publication to Prometheus `rules-sidecar`.
"""

from __future__ import annotations

import re
from typing import Any

import yaml

import application_alerts

_APP_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,40}[a-z0-9])?\Z")


def _camel_prefix(app_name: str) -> str:
    parts = [p.capitalize() for p in re.split(r"[^a-zA-Z0-9]+", app_name) if p]
    prefix = "".join(parts)
    if not prefix or not prefix[0].isalpha():
        prefix = "App" + prefix
    return prefix


def render_default_application_alerts(
    *,
    app_name: str,
    namespaces: list[str],
    runbook_base_url: str,
    thresholds: dict[str, Any] | None = None,
) -> str:
    """Return validated Prometheus rules YAML for an onboarded application."""
    if not _APP_RE.match(app_name):
        raise ValueError(f"Invalid application name: {app_name!r}")
    if not namespaces:
        raise ValueError("At least one namespace is required")
    if not runbook_base_url.startswith("https://"):
        raise ValueError("runbook_base_url must use https://")

    cfg = {
        "error_rate_ratio": 0.05,
        "latency_p95_seconds": 1.5,
        "restarts_15m": 3,
        "memory_ratio": 0.90,
        "cert_expiry_days": 14,
    }
    if thresholds:
        cfg.update(thresholds)

    ns_regex = "|".join(sorted(set(namespaces)))
    ns_matcher = f'namespace="{namespaces[0]}"' if len(set(namespaces)) == 1 else f'namespace=~"{ns_regex}"'
    prefix = _camel_prefix(app_name)
    base = runbook_base_url.rstrip("/")

    rules = [
        {
            "alert": f"{prefix}IngressErrorRateHigh",
            "expr": (
                f'sum by (namespace, service) (rate(traefik_service_requests_total{{{ns_matcher},code=~"5.."}}[10m])) '
                f'/ sum by (namespace, service) (rate(traefik_service_requests_total{{{ns_matcher}}}[10m])) '
                f'> {cfg["error_rate_ratio"]}'
            ),
            "for": "10m",
            "labels": {"severity": "warning", "owner": "application"},
            "annotations": {
                "runbook_url": f"{base}#ingress-errors",
                "summary": f"{app_name} ingress 5xx error rate is high",
                "description": "More than 5% of HTTP requests returned 5xx in {{ $labels.namespace }}.",
            },
        },
        {
            "alert": f"{prefix}IngressLatencyHigh",
            "expr": (
                f'histogram_quantile(0.95, sum by (le, namespace, service) '
                f'(rate(traefik_service_request_duration_seconds_bucket{{{ns_matcher}}}[10m]))) '
                f'> {cfg["latency_p95_seconds"]}'
            ),
            "for": "15m",
            "labels": {"severity": "warning", "owner": "application"},
            "annotations": {
                "runbook_url": f"{base}#ingress-latency",
                "summary": f"{app_name} p95 ingress latency is elevated",
                "description": "p95 latency exceeded threshold in {{ $labels.namespace }}.",
            },
        },
        {
            "alert": f"{prefix}PodCrashLooping",
            "expr": (
                f'increase(kube_pod_container_status_restarts_total{{{ns_matcher}}}[15m]) '
                f'>= {cfg["restarts_15m"]}'
            ),
            "for": "5m",
            "labels": {"severity": "warning", "owner": "application"},
            "annotations": {
                "runbook_url": f"{base}#crash-loop",
                "summary": f"{app_name} container is restarting repeatedly",
                "description": "Pod {{ $labels.pod }} in {{ $labels.namespace }} restarted repeatedly in 15m.",
            },
        },
        {
            "alert": f"{prefix}ReplicasUnavailable",
            "expr": (
                f'kube_deployment_status_replicas_unavailable{{{ns_matcher}}} > 0'
            ),
            "for": "10m",
            "labels": {"severity": "critical", "owner": "application"},
            "annotations": {
                "runbook_url": f"{base}#replicas-unavailable",
                "summary": f"{app_name} has unavailable replicas",
                "description": "Deployment {{ $labels.deployment }} in {{ $labels.namespace }} is missing healthy replicas.",
            },
        },
        {
            "alert": f"{prefix}MemoryNearLimit",
            "expr": (
                f'container_memory_working_set_bytes{{{ns_matcher},container!=""}} '
                f'/ kube_pod_container_resource_limits{{{ns_matcher},resource="memory"}} '
                f'> {cfg["memory_ratio"]}'
            ),
            "for": "15m",
            "labels": {"severity": "warning", "owner": "application"},
            "annotations": {
                "runbook_url": f"{base}#memory-limit",
                "summary": f"{app_name} container memory is near its limit",
                "description": "Container {{ $labels.container }} in {{ $labels.namespace }} exceeded 90% of its memory limit.",
            },
        },
        {
            "alert": f"{prefix}AutoscalerAtCeiling",
            "expr": (
                f'kube_horizontalpodautoscaler_status_current_replicas{{{ns_matcher}}} '
                f'>= kube_horizontalpodautoscaler_spec_max_replicas{{{ns_matcher}}}'
            ),
            "for": "30m",
            "labels": {"severity": "warning", "owner": "application"},
            "annotations": {
                "runbook_url": f"{base}#hpa-ceiling",
                "summary": f"{app_name} HPA has been at maxReplicas for 30m",
                "description": "HPA {{ $labels.horizontalpodautoscaler }} in {{ $labels.namespace }} is pinned at maxReplicas.",
            },
        },
        {
            "alert": f"{prefix}CertificateExpiringSoon",
            "expr": (
                f'(certmanager_certificate_expiration_timestamp_seconds{{{ns_matcher}}} - time()) '
                f'< {int(cfg["cert_expiry_days"]) * 86400}'
            ),
            "for": "1h",
            "labels": {"severity": "warning", "owner": "application"},
            "annotations": {
                "runbook_url": f"{base}#tls-expiry",
                "summary": f"{app_name} TLS certificate expires within {cfg['cert_expiry_days']} days",
                "description": "Certificate {{ $labels.name }} in {{ $labels.namespace }} has not renewed.",
            },
        },
        {
            "alert": f"{prefix}JobFailed",
            "expr": f'kube_job_status_failed{{{ns_matcher}}} > 0',
            "for": "5m",
            "labels": {"severity": "warning", "owner": "application"},
            "annotations": {
                "runbook_url": f"{base}#job-failed",
                "summary": f"{app_name} scheduled or migration Job failed",
                "description": "Job {{ $labels.job_name }} failed in {{ $labels.namespace }}.",
            },
        },
    ]

    raw_yaml = yaml.safe_dump(
        {"groups": [{"name": "defaults", "rules": rules}]},
        sort_keys=False,
    )
    # Validate directly through the platform's own strict application_alerts validator!
    return application_alerts.validate(raw_yaml, app_name, namespaces)
