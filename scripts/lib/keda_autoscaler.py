#!/usr/bin/env python3
"""KEDA ScaledObject compiler for Kafka lag, HTTP request rate, and scale-to-zero (TODO §49).

Compiles bounded, quota-respecting `keda.sh/v1alpha1` `ScaledObject` manifests
for application workloads with three guardrails:
  1. Production scale-to-zero (`minReplicaCount == 0` in `prod`) is refused by
     default unless `allow_prod_scale_to_zero=True`.
  2. Prometheus triggers are strictly namespace-scoped to the target application
     namespace (never allowing cross-namespace PromQL).
  3. Kafka lag triggers require a `TriggerAuthentication` secret reference so
     KEDA never uses anonymous plaintext Kafka connections.
"""

from __future__ import annotations

import math
import re
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

import cloud_validation as cv
import tenant_observability as tobs

SLUG_RE = cv.DNS_LABEL_RE
TOPIC_RE = re.compile(r"^[a-zA-Z0-9._-]{1,128}\Z")
CRON_RE = re.compile(r"^([0-9*/,-]+\s+){4}[0-9*/,-]+\Z")
BOOTSTRAP_RE = re.compile(r"^[a-zA-Z0-9._:-]+(?:,[a-zA-Z0-9._:-]+)*\Z")
RESERVED_NAMESPACES = frozenset({
    "infra", "kube-system", "kube-public", "kube-node-lease", "argocd", "cert-manager", "longhorn-system",
})
MAX_REPLICAS_CEILING = 20


class KedaAutoscalerError(ValueError):
    """Raised when an autoscaling policy violates quota, environment, or isolation rules."""


def _build_kafka_trigger(kafka_trigger: dict) -> dict:
    topic = str(kafka_trigger.get("topic") or "").strip()
    group = str(kafka_trigger.get("consumer_group") or "").strip()
    raw_lag = kafka_trigger.get("lag_threshold", 100)
    raw_act_lag = kafka_trigger.get("activation_lag_threshold", 1)
    if isinstance(raw_lag, bool) or isinstance(raw_act_lag, bool):
        raise KedaAutoscalerError("Kafka lag thresholds must be integers, not booleans")
    lag = int((100, raw_lag)[raw_lag is not None])
    act_lag = int((1, raw_act_lag)[raw_act_lag is not None])
    bootstrap = str(kafka_trigger.get("bootstrap_servers") or "kafka.infra.svc.cluster.local:9094").strip()
    auth_ref = str(kafka_trigger.get("auth_ref") or "").strip()
    if not BOOTSTRAP_RE.fullmatch(bootstrap):
        raise KedaAutoscalerError(f"Invalid Kafka bootstrap_servers {bootstrap!r}")
    if not TOPIC_RE.fullmatch(topic) or not TOPIC_RE.fullmatch(group):
        raise KedaAutoscalerError("Kafka trigger requires valid topic and consumer_group")
    if lag < 1 or act_lag < 0:
        raise KedaAutoscalerError("Kafka lag_threshold must be >= 1 and activation_lag_threshold >= 0")
    if not SLUG_RE.fullmatch(auth_ref):
        raise KedaAutoscalerError("Kafka trigger requires a valid TriggerAuthentication auth_ref (no anonymous Kafka)")
    return {
        "type": "kafka",
        "metadata": {
            "bootstrapServers": bootstrap,
            "consumerGroup": group,
            "topic": topic,
            "lagThreshold": str(lag),
            "activationLagThreshold": str(act_lag),
        },
        "authenticationRef": {"name": auth_ref},
    }


def _build_http_rps_trigger(http_rps_trigger: dict, *, app_name: str, namespace: str, prometheus_address: str) -> dict:
    prom_addr = str(prometheus_address or "").strip()
    parsed_prom = urlparse(prom_addr)
    if (
        parsed_prom.scheme not in ("http", "https")
        or not parsed_prom.hostname
        or parsed_prom.username is not None
        or parsed_prom.password is not None
        or any(c.isspace() or ord(c) < 32 for c in prom_addr)
    ):
        raise KedaAutoscalerError(f"Invalid prometheus_address {prometheus_address!r}")
    raw_rps = http_rps_trigger.get("target_rps", 20)
    if isinstance(raw_rps, bool):
        raise KedaAutoscalerError("http_rps_trigger.target_rps must be a finite number > 0")
    try:
        rps = float((20, raw_rps)[raw_rps is not None])
    except (TypeError, ValueError):
        raise KedaAutoscalerError("http_rps_trigger.target_rps must be a finite number > 0") from None
    if not math.isfinite(rps) or rps <= 0:
        raise KedaAutoscalerError("http_rps_trigger.target_rps must be > 0")
    custom_query = http_rps_trigger.get("query")
    if custom_query:
        try:
            query = tobs.validate_tenant_promql(str(custom_query), namespace)
        except tobs.TenantObservabilityError as exc:
            raise KedaAutoscalerError(
                f"Prometheus trigger query violates namespace={namespace!r} isolation: {exc}"
            ) from None
    else:
        query = (
            f'sum(rate(traefik_service_requests_total{{namespace="{namespace}",'
            f'service=~"{app_name}.*"}}[2m]))'
        )
    return {
        "type": "prometheus",
        "metadata": {
            "serverAddress": prom_addr,
            "query": query,
            "threshold": str(rps),
        },
    }


def _build_office_hours_cron_trigger(office_hours_cron: dict, *, min_r: int, max_r: int) -> dict:
    tz = str(office_hours_cron.get("timezone") or "Europe/Paris").strip()
    try:
        ZoneInfo(tz)
    except Exception as exc:
        raise KedaAutoscalerError(f"Unknown IANA timezone {tz!r}: {exc}") from None
    start = str(office_hours_cron.get("start") or "0 8 * * 1-5").strip()
    end = str(office_hours_cron.get("end") or "0 19 * * 1-5").strip()
    if not CRON_RE.fullmatch(start) or not CRON_RE.fullmatch(end):
        raise KedaAutoscalerError("office_hours_cron start and end must be valid 5-field cron expressions")
    raw_desired = office_hours_cron.get("desired_replicas")
    if isinstance(raw_desired, bool):
        raise KedaAutoscalerError("office_hours_cron.desired_replicas must be an integer, not boolean")
    desired = int(raw_desired if raw_desired is not None else max(1, min_r))
    if desired < 1 or desired > max_r:
        raise KedaAutoscalerError("office_hours_cron.desired_replicas must be within 1..max_replicas")
    return {
        "type": "cron",
        "metadata": {
            "timezone": tz,
            "start": start,
            "end": end,
            "desiredReplicas": str(desired),
        },
    }


def _validate_replica_bounds(env_n: str, min_replicas: int, max_replicas: int, cooldown_period: int, allow_prod_scale_to_zero: bool) -> tuple[int, int]:
    if isinstance(min_replicas, bool) or isinstance(max_replicas, bool) or isinstance(cooldown_period, bool):
        raise KedaAutoscalerError("min_replicas, max_replicas, and cooldown_period must be integers, not booleans")
    min_r, max_r = int(min_replicas), int(max_replicas)
    if min_r < 0 or max_r < 1 or max_r > MAX_REPLICAS_CEILING or max_r < min_r:
        raise KedaAutoscalerError(f"Replica bounds invalid (min={min_r}, max={max_r}, ceiling={MAX_REPLICAS_CEILING})")
    if env_n == "prod" and min_r == 0 and allow_prod_scale_to_zero is not True:
        raise KedaAutoscalerError("Refusing scale-to-zero (min_replicas=0) in prod without allow_prod_scale_to_zero=True")
    if int(cooldown_period) < 30 or int(cooldown_period) > 3600:
        raise KedaAutoscalerError("cooldown_period must be between 30 and 3600 seconds")
    return min_r, max_r


def _validate_scaled_object_bounds(
    app_name: str, namespace: str, env: str, min_replicas: int, max_replicas: int, cooldown_period: int, allow_prod_scale_to_zero: bool
) -> tuple[str, int, int]:
    if not SLUG_RE.fullmatch(str(app_name or "")):
        raise KedaAutoscalerError(f"Invalid app_name {app_name!r}")
    if not SLUG_RE.fullmatch(str(namespace or "")) or str(namespace) in RESERVED_NAMESPACES:
        raise KedaAutoscalerError(f"Invalid or reserved platform namespace {namespace!r}")
    env_n = str(env or "").strip().lower()
    if env_n not in ("dev", "int", "uat", "staging", "prod"):
        raise KedaAutoscalerError(f"Invalid env {env!r}")
    min_r, max_r = _validate_replica_bounds(env_n, min_replicas, max_replicas, cooldown_period, allow_prod_scale_to_zero)
    return env_n, min_r, max_r


def compile_scaled_object(
    *,
    app_name: str,
    namespace: str,
    env: str,
    min_replicas: int = 1,
    max_replicas: int = 5,
    cooldown_period: int = 300,
    kafka_trigger: dict | None = None,
    http_rps_trigger: dict | None = None,
    office_hours_cron: dict | None = None,
    prometheus_address: str = "http://prometheus.infra.svc.cluster.local:9090",
    allow_prod_scale_to_zero: bool = False,
) -> dict:
    """Compile a validated KEDA ScaledObject manifest."""
    env_n, min_r, max_r = _validate_scaled_object_bounds(
        app_name, namespace, env, min_replicas, max_replicas, cooldown_period, allow_prod_scale_to_zero
    )

    triggers: list[dict] = []
    if kafka_trigger:
        triggers.append(_build_kafka_trigger(kafka_trigger))
    if http_rps_trigger:
        triggers.append(_build_http_rps_trigger(
            http_rps_trigger, app_name=app_name, namespace=namespace, prometheus_address=prometheus_address,
        ))
    if office_hours_cron:
        triggers.append(_build_office_hours_cron_trigger(office_hours_cron, min_r=min_r, max_r=max_r))

    if not triggers:
        raise KedaAutoscalerError("At least one trigger (kafka_trigger, http_rps_trigger, or office_hours_cron) is required")

    return {
        "apiVersion": "keda.sh/v1alpha1",
        "kind": "ScaledObject",
        "metadata": {
            "name": f"{app_name}-autoscale",
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/name": app_name,
                "app.kubernetes.io/managed-by": "swirl-cloud",
                "swirl-cloud.io/environment": env_n,
            },
        },
        "spec": {
            "scaleTargetRef": {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "name": app_name,
            },
            "minReplicaCount": min_r,
            "maxReplicaCount": max_r,
            "cooldownPeriod": int(cooldown_period),
            "pollingInterval": 15,
            "triggers": triggers,
        },
    }
