#!/usr/bin/env python3
"""Shared constants, error types, and strict input helpers for live_k8s_ops."""

from __future__ import annotations

import datetime as dt
import math
from pathlib import Path
import re
from typing import Any

import cloud_validation

SA_TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
SA_CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")

DNS_LABEL_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\Z")
PINNED_IMAGE_RE = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}\Z")
WS_SUBPROTOCOL_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
MAX_EXEC_WS_FRAME_BYTES = 1024 * 1024
EMAIL_SUBJECT_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}\Z")
CSS_FORBIDDEN_RE = re.compile(
    r"url\s*\(|@import\b|expression\s*\(|behavior\s*:|-moz-binding\s*:|"
    r"javascript\s*:|vbscript\s*:|data\s*:|<\s*/?\s*(?:style|script|iframe|object|embed|svg|link|meta|base)\b",
    re.I,
)
SECRET_VALUE_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_SECRET_TOKEN_PATTERNS = (
    SECRET_VALUE_RE,
    re.compile(r"(?<![A-Za-z0-9_])(?:hvs|hvb)\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?<![A-Za-z0-9_])(?:glpat|glrt|gldt|gloas|glcbt)-[A-Za-z0-9_-]{12,}"),
    re.compile(r"(?<![A-Za-z0-9_])(?:cfut|cfat|cfk)_[A-Za-z0-9_-]{12,}"),
    re.compile(r"(?<![A-Za-z0-9_])tskey-(?:api|auth)-[A-Za-z0-9_-]{12,}"),
    re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?<![A-Za-z0-9_])AKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?<![A-Za-z0-9_])swirl_(?:k|ak|con|aud|gw|flt)_[A-Za-z0-9_.-]{8,}"),
)


def contains_secret_value(value: str) -> bool:
    return any(pat.search(value) for pat in _SECRET_TOKEN_PATTERNS)


READABLE_NAMESPACES = frozenset({
    "apps",
    "apps-int",
    "apps-uat",
    "corp",
    "infra",
    "host-agents",
    "longhorn-system",
})
MUTABLE_WORKLOAD_NAMESPACES = frozenset({"apps", "apps-int", "apps-uat", "corp"})
SLEEPABLE_NAMESPACES = frozenset({"apps-int", "apps-uat"})
SNAPSHOTTABLE_NAMESPACES = frozenset({"apps", "apps-int", "apps-uat", "corp", "infra"})


class LiveK8sError(RuntimeError):
    """Raised when a live Kubernetes API operation is rejected or fails."""

    def __init__(self, message: str, *, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def _valid_name(value: str, label: str) -> str:
    val = (value or "").strip()
    if not DNS_LABEL_RE.fullmatch(val):
        raise LiveK8sError(f"Invalid {label}: {val!r}", status_code=400)
    return val


def _strict_int(value: Any, label: str) -> int:
    try:
        return cloud_validation.strict_int(value, label)
    except ValueError as exc:
        raise LiveK8sError(str(exc), status_code=400) from None


def _strict_timeout(value: Any, *, lo: float = 3.0, hi: float = 30.0) -> float:
    if isinstance(value, bool):
        raise LiveK8sError("timeout must be a finite number, got boolean", status_code=400)
    try:
        out = float(value)
    except (TypeError, ValueError):
        raise LiveK8sError(f"timeout must be a finite number, got {value!r}", status_code=400) from None
    if not math.isfinite(out):
        raise LiveK8sError(f"timeout must be finite, got {value!r}", status_code=400)
    return min(max(out, lo), hi)


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pct(num: float, den: float, empty: float = 100.0) -> float:
    return round((num / den) * 100.0, 1) if den else empty


def _ok(summary: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"available": True, "checkedAt": _utc_now_iso(), "summary": summary, **extra}


def _ok_resp(payload: dict[str, Any]) -> dict[str, Any]:
    return {"available": True, "checkedAt": _utc_now_iso(), **payload}


def _iter_running_pods(raw: dict[str, Any]):
    """Yield (namespace, pod_dict) for every Running pod in a Kubernetes PodList."""
    for p in (raw.get("items") or []):
        if str((p.get("status") or {}).get("phase") or "") != "Running":
            continue
        yield str((p.get("metadata") or {}).get("namespace") or ""), p
