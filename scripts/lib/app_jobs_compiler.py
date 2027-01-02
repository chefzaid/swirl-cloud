#!/usr/bin/env python3
"""Application contract scheduled CronJob & lifecycle-hook Job compiler (TODO §52).

Compiles PSS-restricted Kubernetes `CronJob` (with IANA timezone, active deadline,
concurrency policy, and missed-run Prometheus alert) and Argo CD lifecycle `Job`
hooks (`pre-deploy`, `preview-seed`, `preview-cleanup`) with digest-pinned images.
"""

from __future__ import annotations

import re
from zoneinfo import ZoneInfo

import cloud_validation as cv

_CRON_FIELD_RE = re.compile(r"^[0-9*,/-]{1,32}\Z")
_CRON_NAME_FIELD_RE = re.compile(r"^[0-9A-Za-z*,/-]{1,32}\Z")
_DIGEST_IMAGE_RE = cv.DIGEST_IMAGE_RE
RESERVED_NAMESPACES = frozenset({"infra", "kube-system", "kube-public", "kube-node-lease", "default"})
CONCURRENCY_POLICIES = frozenset({"Forbid", "Replace", "Allow"})
HOOK_MAP = {
    "pre-deploy": ("PreSync", "BeforeHookCreation"),
    "preview-seed": ("PostSync", "BeforeHookCreation"),
    "preview-cleanup": ("PostDelete", "HookSucceeded"),
}


class AppJobError(ValueError):
    pass


def _slug(val: str, label: str) -> str:
    return cv.validate_slug(val, label, max_length=52, error_cls=AppJobError)


def _validate_cron(expr: str) -> str:
    parts = str(expr or "").strip().split()
    if len(parts) != 5:
        raise AppJobError(f"Cron schedule must have 5 fields, got {expr!r}")
    for idx, field in enumerate(parts):
        pat = _CRON_NAME_FIELD_RE if idx in (3, 4) else _CRON_FIELD_RE
        if not pat.fullmatch(field):
            raise AppJobError(f"Invalid cron field {field!r} in schedule {expr!r}")
    return " ".join(parts)


def _hardened_pod_spec(*, name: str, image: str, command: list[str], secret_name: str | None = None,
                       cpu: str = "500m", memory: str = "512Mi") -> dict:
    clean_image = str(image or "").strip()
    if not _DIGEST_IMAGE_RE.fullmatch(clean_image):
        raise AppJobError(f"Job image must be pinned by a 64-hex @sha256 digest, got {image!r}")
    if (
        isinstance(command, (str, bytes))
        or not isinstance(command, (list, tuple))
        or not command
        or not all(isinstance(c, str) and c for c in command)
    ):
        raise AppJobError("Job command must be a non-empty list of strings")

    container: dict = {
        "name": name,
        "image": clean_image,
        "command": list(command),
        "resources": {
            "requests": {"cpu": cpu, "memory": memory},
            "limits": {"cpu": cpu, "memory": memory},
        },
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        },
        "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
    }
    if secret_name:
        safe_secret = cv.validate_slug(secret_name, "secret_name", error_cls=AppJobError)
        container["envFrom"] = [{"secretRef": {"name": safe_secret}}]

    return {
        "restartPolicy": "Never",
        "hostUsers": False,
        "automountServiceAccountToken": False,
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 10001,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [container],
        "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "256Mi"}}],
    }


def _build_scheduled_job_alert_rule(
    app_name: str,
    namespace: str,
    full_name: str,
    labels: dict[str, str],
    max_missed_hours: int,
) -> dict:
    return {
        "apiVersion": "monitoring.coreos.com/v1",
        "kind": "PrometheusRule",
        "metadata": {"name": f"{full_name}-alerts", "namespace": namespace, "labels": labels},
        "spec": {
            "groups": [
                {
                    "name": f"{namespace}.{full_name}",
                    "rules": [
                        {
                            "alert": "AppScheduledJobFailedOrMissed",
                            "expr": (
                                f'(kube_job_status_failed{{namespace="{namespace}",job_name=~"{full_name}-.*"}} > 0) '
                                f'or ((time() - kube_cronjob_status_last_successful_time{{namespace="{namespace}",cronjob="{full_name}"}}) '
                                f'> {int(max_missed_hours) * 3600})'
                            ),
                            "for": "5m",
                            "labels": {"severity": "warning", "application": app_name},
                            "annotations": {"summary": f"Scheduled job {full_name} failed or missed schedule"},
                        }
                    ],
                }
            ]
        },
    }


def _validate_scheduled_job_params(
    namespace: str, timezone_name: str, concurrency_policy: str, active_deadline_seconds: int, max_missed_hours: int,
) -> str:
    if namespace in RESERVED_NAMESPACES:
        raise AppJobError(f"Scheduled jobs cannot target reserved platform namespace {namespace!r}")
    clean_tz = str(timezone_name or "").strip()
    try:
        ZoneInfo(clean_tz)
    except Exception as exc:
        raise AppJobError(f"Unknown IANA timezone {timezone_name!r}: {exc}") from exc
    if concurrency_policy not in CONCURRENCY_POLICIES:
        raise AppJobError(f"Invalid concurrency_policy {concurrency_policy!r}")
    if isinstance(active_deadline_seconds, bool) or not (30 <= int(active_deadline_seconds) <= 86400):
        raise AppJobError("active_deadline_seconds must be in 30..86400")
    if isinstance(max_missed_hours, bool) or not (1 <= int(max_missed_hours) <= 720):
        raise AppJobError("max_missed_hours must be in 1..720")
    return clean_tz


def compile_scheduled_job(
    *,
    app_name: str,
    namespace: str,
    job_name: str,
    schedule: str,
    image: str,
    command: list[str],
    timezone_name: str = "Europe/Paris",
    active_deadline_seconds: int = 1800,
    concurrency_policy: str = "Forbid",
    secret_name: str | None = None,
    max_missed_hours: int = 26,
) -> list[dict]:
    """Compile a hardened CronJob and its missed/failed-run PrometheusRule."""
    app_name, namespace, job_name = _slug(app_name, "app_name"), _slug(namespace, "namespace"), _slug(job_name, "job_name")
    cron = _validate_cron(schedule)
    clean_tz = _validate_scheduled_job_params(namespace, timezone_name, concurrency_policy, active_deadline_seconds, max_missed_hours)
    full_name = f"{app_name}-{job_name}"
    if len(full_name) > 52:
        raise AppJobError(f"Combined CronJob name {full_name!r} exceeds Kubernetes 52-character limit")
    labels = {"app.kubernetes.io/name": app_name, "app.kubernetes.io/component": "scheduled-job", "swirl-cloud.io/job": job_name}
    cronjob = {
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": {"name": full_name, "namespace": namespace, "labels": labels},
        "spec": {
            "schedule": cron,
            "timeZone": clean_tz,
            "concurrencyPolicy": concurrency_policy,
            "successfulJobsHistoryLimit": 3,
            "failedJobsHistoryLimit": 3,
            "jobTemplate": {
                "spec": {
                    "activeDeadlineSeconds": int(active_deadline_seconds),
                    "backoffLimit": 1,
                    "template": {
                        "metadata": {"labels": labels},
                        "spec": _hardened_pod_spec(name=job_name, image=image, command=command, secret_name=secret_name),
                    },
                }
            },
        },
    }
    return [cronjob, _build_scheduled_job_alert_rule(app_name, namespace, full_name, labels, max_missed_hours)]


def compile_lifecycle_job(
    *,
    app_name: str,
    namespace: str,
    job_name: str,
    lifecycle: str,
    image: str,
    command: list[str],
    active_deadline_seconds: int = 900,
    secret_name: str | None = None,
) -> dict:
    """Compile a hardened Argo CD lifecycle hook Job (pre-deploy, preview-seed, preview-cleanup)."""
    app_name = _slug(app_name, "app_name")
    namespace = _slug(namespace, "namespace")
    if namespace in RESERVED_NAMESPACES:
        raise AppJobError(f"Lifecycle jobs cannot target reserved platform namespace {namespace!r}")
    job_name = _slug(job_name, "job_name")
    if lifecycle not in HOOK_MAP:
        raise AppJobError(f"Unsupported lifecycle {lifecycle!r}; allowed: {sorted(HOOK_MAP)}")
    if isinstance(active_deadline_seconds, bool) or not (30 <= int(active_deadline_seconds) <= 7200):
        raise AppJobError("Lifecycle job active_deadline_seconds must be in 30..7200")

    hook_phase, delete_policy = HOOK_MAP[lifecycle]
    full_name = f"{app_name}-{job_name}"
    if len(full_name) > 63:
        raise AppJobError(f"Combined lifecycle Job name {full_name!r} exceeds Kubernetes 63-character limit")
    labels = {
        "app.kubernetes.io/name": app_name,
        "app.kubernetes.io/component": "lifecycle-job",
        "swirl-cloud.io/lifecycle": lifecycle,
    }
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": full_name,
            "namespace": namespace,
            "labels": labels,
            "annotations": {
                "argocd.argoproj.io/hook": hook_phase,
                "argocd.argoproj.io/hook-delete-policy": delete_policy,
            },
        },
        "spec": {
            "activeDeadlineSeconds": int(active_deadline_seconds),
            "backoffLimit": 0,
            "template": {
                "metadata": {"labels": labels},
                "spec": _hardened_pod_spec(
                    name=job_name, image=image, command=command, secret_name=secret_name
                ),
            },
        },
    }
