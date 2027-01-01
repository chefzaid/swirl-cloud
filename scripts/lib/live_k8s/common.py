#!/usr/bin/env python3
"""Shared constants, error types, and strict input helpers for live_k8s_ops."""

from __future__ import annotations

import copy
import datetime as dt
import functools
import math
from pathlib import Path
import re
from typing import Any

import cloud_validation

SA_TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
SA_CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")

DNS_LABEL_RE = cloud_validation.DNS_LABEL_RE
PINNED_IMAGE_RE = re.compile(r"^[^\s@\x00-\x1f]+@sha256:[0-9a-f]{64}\Z")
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


def _require_readable_ns(namespace: str | None, *, required: bool = False) -> str | None:
    if not namespace:
        if not required:
            return None
        raise LiveK8sError("Invalid namespace: ''", status_code=400)
    ns = _valid_name(namespace, "namespace")
    if ns not in READABLE_NAMESPACES:
        raise LiveK8sError(f"Namespace {ns!r} is outside allowed console scope", status_code=403)
    return ns


def _require_mutable_ns(namespace: str, action: str) -> str:
    ns = _valid_name(namespace, "namespace")
    if ns not in MUTABLE_WORKLOAD_NAMESPACES:
        raise LiveK8sError(
            f"{action} is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns!r}",
            status_code=403,
        )
    return ns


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


_utc_now_iso = cloud_validation.utc_now_iso


def _parse_iso_dt(value: Any) -> dt.datetime | None:
    """Parse an ISO-8601 Kubernetes timestamp (handling trailing 'Z') or return None."""
    s = str(value or "").strip()
    if not s:
        return None
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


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


def _iter_readable_items(raw: dict[str, Any], ns_filter: str | None = None):
    """Yield (namespace, item) for every Kubernetes list item inside READABLE_NAMESPACES."""
    for item in (raw.get("items") or []):
        ns = str(((item.get("metadata") or {}).get("namespace")) or "")
        if ns not in READABLE_NAMESPACES or (ns_filter and ns != ns_filter):
            continue
        yield ns, item


def _iter_active_readable_pods(raw: dict[str, Any], ns_filter: str | None = None):
    """Yield (namespace, pod_dict) for every non-terminal pod in READABLE_NAMESPACES."""
    for ns, p in _iter_readable_items(raw, ns_filter):
        if str((p.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
            continue
        yield ns, p


_MEM_UNIT_MULT = {
    "Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4,
    "K": 1000, "M": 1000 ** 2, "G": 1000 ** 3, "T": 1000 ** 4,
    "k": 1000,
}


def _parse_cpu_cores(qty: Any) -> float:
    """Parse a Kubernetes CPU quantity (e.g. '250m', '2', '500000n') into cores."""
    s = str(qty or "").strip()
    if not s:
        return 0.0
    try:
        if s.endswith("n"):
            val = float(s[:-1]) / 1e9
        elif s.endswith("u"):
            val = float(s[:-1]) / 1e6
        elif s.endswith("m"):
            val = float(s[:-1]) / 1000.0
        else:
            val = float(s)
    except ValueError:
        return 0.0
    return val if math.isfinite(val) else 0.0


def _parse_mem_bytes(qty: Any) -> float:
    """Parse a Kubernetes memory/storage quantity (e.g. '512Mi', '2Gi', '1G') into bytes."""
    s = str(qty or "").strip()
    if not s:
        return 0.0
    try:
        for suf, mult in _MEM_UNIT_MULT.items():
            if s.endswith(suf):
                val = float(s[:-len(suf)]) * mult
                return val if math.isfinite(val) else 0.0
        val = float(s)
        return val if math.isfinite(val) else 0.0
    except ValueError:
        return 0.0


def _parse_mem_gib(qty: Any) -> float:
    return _parse_mem_bytes(qty) / (1024 ** 3)


def _parse_mem_mib(qty: Any) -> float:
    return _parse_mem_bytes(qty) / (1024 ** 2)


_DISABLED_REASON = object()


def _require_k8s(**defaults: Any):
    """Short-circuit LiveK8sClient methods with a fresh unavailable payload when offline."""
    def _decorator(fn):
        @functools.wraps(fn)
        def _wrapped(self, *args, **kwargs):
            if not self.available:
                out: dict[str, Any] = {"available": False}
                for k, v in defaults.items():
                    if v is _DISABLED_REASON:
                        out[k] = self.disabled_reason
                    elif isinstance(v, (dict, list)):
                        out[k] = copy.deepcopy(v)
                    else:
                        out[k] = v
                return out
            return fn(self, *args, **kwargs)
        return _wrapped
    return _decorator
