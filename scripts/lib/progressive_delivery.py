#!/usr/bin/env python3
"""Progressive delivery compiler (Canary & Blue-Green Argo Rollouts + Prometheus AnalysisTemplate, TODO §35).

Renders PSS-restricted `argoproj.io/v1alpha1` `Rollout` and namespace-pinned
`AnalysisTemplate` manifests backed by Swirl Cloud's Prometheus so bad releases
abort and roll back automatically when 5xx error rates or p95 latency breach
their SLO thresholds, and enforces release-freeze windows for production.
"""

from __future__ import annotations

from datetime import datetime, timezone
import math
import re
from urllib.parse import urlparse

import cloud_validation as cv

DNS_LABEL_RE = cv.DNS_LABEL_RE
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}\Z")
DURATION_RE = re.compile(r"^[1-9][0-9]{0,3}[smh]\Z")
RESERVED_PLATFORM_NAMESPACES = frozenset({
    "default", "infra", "kube-system", "kube-public", "kube-node-lease",
    "longhorn-system", "host-agents", "cert-manager", "external-secrets",
})
PROMETHEUS_INTERNAL_URL = "http://prometheus.infra.svc.cluster.local:9090"


class ProgressiveDeliveryError(ValueError):
    """Raised when progressive delivery parameters or freeze guards fail validation."""


def _parse_iso(ts: str) -> datetime:
    return cv.parse_iso_utc(ts, error_cls=ProgressiveDeliveryError)


def _resolve_freeze_time(at_utc: str | datetime | None) -> datetime:
    if at_utc is None:
        return datetime.now(timezone.utc)
    if isinstance(at_utc, str):
        return _parse_iso(at_utc)
    return at_utc.astimezone(timezone.utc)


def _freeze_window_envs(win: dict) -> set[str]:
    raw_envs = win.get("environments")
    if raw_envs is None:
        raw_envs = ["prod"]
    elif isinstance(raw_envs, (str, bytes)) or not isinstance(raw_envs, (list, tuple, set)):
        raise ProgressiveDeliveryError(f"Release freeze window {win.get('id')!r} environments must be a list")
    return {str(e).strip().lower() for e in raw_envs}


def check_release_freeze(
    freeze_windows: list[dict],
    *,
    env: str,
    at_utc: str | datetime | None = None,
) -> dict:
    """Evaluate whether a target environment is blocked by an active release-freeze window."""
    now = _resolve_freeze_time(at_utc)
    active = []
    for win in freeze_windows or []:
        if env.lower() not in _freeze_window_envs(win):
            continue
        start = _parse_iso(win["starts_at"])
        end = _parse_iso(win["ends_at"])
        if end <= start:
            raise ProgressiveDeliveryError(f"Release freeze window {win.get('id')!r} ends before it starts")
        if start <= now < end:
            active.append({
                "id": str(win.get("id") or "freeze"),
                "reason": str(win.get("reason") or "Scheduled release freeze"),
                "owner": str(win.get("owner") or "platform"),
                "starts_at": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "ends_at": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
            })
    return {
        "env": env,
        "evaluated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frozen": len(active) > 0,
        "active_freezes": active,
    }


def _validate_analysis_inputs(app_name: str, namespace: str, max_error_rate: float, max_p95_latency_seconds: float, prometheus_url: str) -> str:
    if not DNS_LABEL_RE.fullmatch(app_name) or not DNS_LABEL_RE.fullmatch(namespace):
        raise ProgressiveDeliveryError("app_name and namespace must be valid lowercase DNS labels")
    if namespace in RESERVED_PLATFORM_NAMESPACES:
        raise ProgressiveDeliveryError(f"Refusing progressive delivery target in reserved platform namespace {namespace!r}")
    prom_url = str(prometheus_url or "").strip()
    parsed_prom = urlparse(prom_url)
    if (
        parsed_prom.scheme not in ("http", "https")
        or not parsed_prom.hostname
        or parsed_prom.username is not None
        or parsed_prom.password is not None
        or any(ch.isspace() or ord(ch) < 32 for ch in prom_url)
    ):
        raise ProgressiveDeliveryError(f"Invalid prometheus_url {prometheus_url!r}")
    err_f, lat_f = float(max_error_rate), float(max_p95_latency_seconds)
    if isinstance(max_error_rate, bool) or not math.isfinite(err_f) or not (0.0 < err_f <= 0.5):
        raise ProgressiveDeliveryError(f"max_error_rate must be in (0, 0.5], got {max_error_rate}")
    if isinstance(max_p95_latency_seconds, bool) or not math.isfinite(lat_f) or not (0.01 <= lat_f <= 30.0):
        raise ProgressiveDeliveryError(f"max_p95_latency_seconds must be in [0.01, 30.0], got {max_p95_latency_seconds}")
    return prom_url


def compile_analysis_template(
    *,
    app_name: str,
    namespace: str,
    max_error_rate: float = 0.01,
    max_p95_latency_seconds: float = 0.5,
    prometheus_url: str = PROMETHEUS_INTERNAL_URL,
) -> dict:
    """Compile a namespace-pinned Prometheus AnalysisTemplate for automatic rollback on SLO breach."""
    prom_url = _validate_analysis_inputs(app_name, namespace, max_error_rate, max_p95_latency_seconds, prometheus_url)

    err_expr = (
        f'sum(rate(traefik_service_requests_total{{exported_service=~"{namespace}-{app_name}-.*",code=~"5.."}}[2m])) / '
        f'clamp_min(sum(rate(traefik_service_requests_total{{exported_service=~"{namespace}-{app_name}-.*"}}[2m])), 1)'
    )
    lat_expr = (
        f'histogram_quantile(0.95, sum by (le) '
        f'(rate(traefik_service_request_duration_seconds_bucket{{exported_service=~"{namespace}-{app_name}-.*"}}[2m])))'
    )
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "AnalysisTemplate",
        "metadata": {
            "name": f"{app_name}-slo-analysis",
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/name": app_name,
                "app.kubernetes.io/managed-by": "swirl-progressive-delivery",
            },
        },
        "spec": {
            "metrics": [
                {
                    "name": "http-5xx-error-rate",
                    "interval": "30s",
                    "count": 4,
                    "successCondition": f"len(result) == 0 || result[0] <= {float(max_error_rate)}",
                    "failureLimit": 1,
                    "provider": {"prometheus": {"address": prom_url, "query": err_expr}},
                },
                {
                    "name": "http-p95-latency-seconds",
                    "interval": "30s",
                    "count": 4,
                    "successCondition": f"len(result) == 0 || result[0] <= {float(max_p95_latency_seconds)}",
                    "failureLimit": 2,
                    "provider": {"prometheus": {"address": prom_url, "query": lat_expr}},
                },
            ]
        },
    }


def _build_rollout_strategy(
    *,
    strat: str,
    app_name: str,
    namespace: str,
    labels: dict,
    canary_weights: list[int] | None,
    pause_duration: str,
    auto_promote_blue_green: bool,
) -> tuple[dict, list[dict]]:
    if strat == "canary":
        if canary_weights is not None and (
            isinstance(canary_weights, (str, bytes)) or not isinstance(canary_weights, (list, tuple))
        ):
            raise ProgressiveDeliveryError("canary_weights must be a list of strictly increasing integers in 1..99")
        weights = list(canary_weights if canary_weights is not None else [10, 25, 50])
        if (
            not weights
            or any(isinstance(w, bool) or not isinstance(w, int) or w <= 0 or w >= 100 for w in weights)
            or weights != sorted(set(weights))
        ):
            raise ProgressiveDeliveryError("canary_weights must be strictly increasing integers in 1..99")
        steps = []
        for w in weights:
            steps.append({"setWeight": int(w)})
            steps.append({"pause": {"duration": pause_duration}})
            steps.append({"analysis": {"templates": [{"templateName": f"{app_name}-slo-analysis"}]}})
        return {"canary": {"maxSurge": 1, "maxUnavailable": 0, "steps": steps}}, []

    if not isinstance(auto_promote_blue_green, bool):
        raise ProgressiveDeliveryError("auto_promote_blue_green must be a boolean")
    preview_svc = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": f"{app_name}-preview", "namespace": namespace, "labels": labels},
        "spec": {
            "type": "ClusterIP",
            "selector": {"app.kubernetes.io/name": app_name},
            "ports": [{"name": "http", "port": 80, "targetPort": "http", "protocol": "TCP"}],
        },
    }
    strategy_block = {
        "blueGreen": {
            "activeService": app_name,
            "previewService": f"{app_name}-preview",
            "autoPromotionEnabled": auto_promote_blue_green,
            "scaleDownDelaySeconds": 300,
            "prePromotionAnalysis": {"templates": [{"templateName": f"{app_name}-slo-analysis"}]},
        }
    }
    return strategy_block, [preview_svc]


def _build_rollout_manifest(
    *,
    app_name: str,
    namespace: str,
    img_str: str,
    port: int,
    replicas: int,
    labels: dict[str, str],
    strategy_block: dict,
) -> dict:
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Rollout",
        "metadata": {"name": app_name, "namespace": namespace, "labels": labels},
        "spec": {
            "replicas": int(replicas),
            "revisionHistoryLimit": 5,
            "selector": {"matchLabels": {"app.kubernetes.io/name": app_name}},
            "strategy": strategy_block,
            "template": {
                "metadata": {"labels": labels},
                "spec": {
                    "serviceAccountName": app_name,
                    "hostUsers": False,
                    "automountServiceAccountToken": False,
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 10001,
                        "runAsGroup": 10001,
                        "fsGroup": 10001,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [
                        {
                            "name": app_name,
                            "image": img_str,
                            "ports": [{"name": "http", "containerPort": int(port), "protocol": "TCP"}],
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "runAsNonRoot": True,
                                "capabilities": {"drop": ["ALL"]},
                                "seccompProfile": {"type": "RuntimeDefault"},
                            },
                            "resources": {
                                "requests": {"cpu": "100m", "memory": "256Mi"},
                                "limits": {"cpu": "500m", "memory": "512Mi"},
                            },
                        }
                    ],
                },
            },
        },
    }


def _validate_rollout_runtime_params(pause_duration: str, port: int, replicas: int, strategy: str) -> str:
    if not isinstance(pause_duration, str) or not DURATION_RE.fullmatch(pause_duration):
        raise ProgressiveDeliveryError(f"Invalid pause_duration {pause_duration!r}; expected e.g. '30s', '2m', '1h'")
    if isinstance(port, bool) or int(port) < 1024 or int(port) > 65535:
        raise ProgressiveDeliveryError("Container port must be unprivileged (1024..65535)")
    if isinstance(replicas, bool) or int(replicas) < 2:
        raise ProgressiveDeliveryError("Progressive delivery requires replicas >= 2 for zero-downtime traffic shifting")
    strat = str(strategy).strip().lower()
    if strat not in ("canary", "bluegreen"):
        raise ProgressiveDeliveryError(f"Unsupported strategy {strategy!r}; expected 'canary' or 'bluegreen'")
    return strat


def compile_rollout(
    *,
    app_name: str,
    namespace: str,
    image: str,
    port: int = 8080,
    replicas: int = 2,
    strategy: str = "canary",
    canary_weights: list[int] | None = None,
    pause_duration: str = "2m",
    auto_promote_blue_green: bool = False,
    max_error_rate: float = 0.01,
    max_p95_latency_seconds: float = 0.5,
) -> list[dict]:
    """Compile PSS-restricted Argo Rollouts `Rollout` + `AnalysisTemplate` (and preview Service for blue-green)."""
    if not DNS_LABEL_RE.fullmatch(app_name) or not DNS_LABEL_RE.fullmatch(namespace):
        raise ProgressiveDeliveryError("app_name and namespace must be valid lowercase DNS labels")
    if namespace in RESERVED_PLATFORM_NAMESPACES:
        raise ProgressiveDeliveryError(f"Refusing progressive delivery target in reserved platform namespace {namespace!r}")
    img_str = str(image or "").strip()
    if not cv.DIGEST_IMAGE_RE.fullmatch(img_str):
        raise ProgressiveDeliveryError(f"Progressive delivery requires a digest-pinned @sha256 image, got {image!r}")
    strat = _validate_rollout_runtime_params(pause_duration, port, replicas, strategy)

    analysis_tpl = compile_analysis_template(
        app_name=app_name,
        namespace=namespace,
        max_error_rate=max_error_rate,
        max_p95_latency_seconds=max_p95_latency_seconds,
    )
    labels = {
        "app.kubernetes.io/name": app_name,
        "app.kubernetes.io/managed-by": "swirl-progressive-delivery",
    }
    strategy_block, extra_docs = _build_rollout_strategy(
        strat=strat,
        app_name=app_name,
        namespace=namespace,
        labels=labels,
        canary_weights=canary_weights,
        pause_duration=pause_duration,
        auto_promote_blue_green=auto_promote_blue_green,
    )
    rollout = _build_rollout_manifest(
        app_name=app_name, namespace=namespace, img_str=img_str,
        port=port, replicas=replicas, labels=labels, strategy_block=strategy_block,
    )
    return [analysis_tpl, rollout, *extra_docs]
