#!/usr/bin/env python3
"""Least-privilege pure-stdlib Kubernetes, Argo CD, and Longhorn live operations client.

Talks directly to the in-cluster Kubernetes API over HTTPS using the pod's mounted
ServiceAccount token and CA bundle (zero `kubectl` binary or external pip packages).
Enforces strict namespace allowlists, DNS-1123 name validation, PSS-restricted checks
on applied CronJobs, and hard-refuses scaling `prod`/`apps`/`corp`/`infra` to zero.

Domain implementations live in `scripts/lib/live_k8s/` mixins; this module exposes
the canonical `LiveK8sClient`, `LiveK8sError`, and shared constants.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import ssl
import sys
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

_LIB_DIR = str(Path(__file__).resolve().parent)
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

try:
    import live_k8s as _live_k8s_check  # noqa: E402, F401
except ModuleNotFoundError:
    import _swirl_pkg_xz  # noqa: E402
    _swirl_pkg_xz.register()

from live_k8s import (  # noqa: E402, F401
    CSS_FORBIDDEN_RE,
    DNS_LABEL_RE,
    EMAIL_SUBJECT_RE,
    LiveK8sError,
    MAX_EXEC_WS_FRAME_BYTES,
    MUTABLE_WORKLOAD_NAMESPACES,
    NetworkMixin,
    PINNED_IMAGE_RE,
    PlatformMixin,
    PodRuntimeAuditsMixin,
    PodSecurityAuditsMixin,
    READABLE_NAMESPACES,
    SA_CA_PATH,
    SA_TOKEN_PATH,
    SECRET_VALUE_RE,
    SLEEPABLE_NAMESPACES,
    SNAPSHOTTABLE_NAMESPACES,
    SecurityMixin,
    StorageMixin,
    WS_SUBPROTOCOL_RE,
    WorkloadAuditsMixin,
    WorkloadsMixin,
    _SECRET_TOKEN_PATTERNS,
    _strict_int,
    _strict_timeout,
    _utc_now_iso,
    _valid_name,
    contains_secret_value,
)


class LiveK8sClient(
    WorkloadsMixin,
    WorkloadAuditsMixin,
    PodRuntimeAuditsMixin,
    PodSecurityAuditsMixin,
    NetworkMixin,
    StorageMixin,
    SecurityMixin,
    PlatformMixin,
):
    """In-cluster HTTPS Kubernetes API client using stdlib urllib only."""

    @staticmethod
    def _resolve_api_base(api_base: str | None) -> str:
        if api_base:
            parsed_api = urlparse(api_base.rstrip("/"))
            if parsed_api.scheme not in ("https", "http") or not parsed_api.hostname:
                raise LiveK8sError(f"Invalid Kubernetes api_base {api_base!r}", status_code=400)
            return api_base.rstrip("/")
        host = os.environ.get("KUBERNETES_SERVICE_HOST", "").strip()
        if not host:
            return ""
        port = os.environ.get("KUBERNETES_SERVICE_PORT_HTTPS") or os.environ.get("KUBERNETES_SERVICE_PORT") or "443"
        bracketed = f"[{host}]" if ":" in host and not host.startswith("[") else host
        return f"https://{bracketed}:{port}"

    def __init__(
        self,
        *,
        api_base: str | None = None,
        token: str | None = None,
        ca_path: Path | None = SA_CA_PATH,
        transport: Callable[[str, str, dict[str, Any] | None, str | None], tuple[int, str]] | None = None,
        exec_transport: Callable[[str, str, list[str], str | None], dict[str, Any]] | None = None,
        ws_subresource_opener: Callable[[str, tuple[str, ...], float], tuple[socket.socket, bytes, str]] | None = None,
        timeout: int = 12,
    ):
        self._transport = transport
        self._exec_transport = exec_transport
        self._ws_subresource_opener = ws_subresource_opener
        self._timeout = timeout
        if transport is not None:
            self.api_base = (api_base or "https://kubernetes.default.svc").rstrip("/")
            self._token = token or "mock-token"
            self._ssl_ctx = None
            return

        if api_base is None and token is None and os.environ.get("SWIRL_DISABLE_LIVE_K8S", "").strip().lower() in ("1", "true", "yes"):
            self.api_base = ""
            self._token = ""
            self._ca_path = None
            self._ssl_ctx = None
            return

        self.api_base = self._resolve_api_base(api_base)
        if token is not None:
            self._token = token
        elif SA_TOKEN_PATH.is_file():
            self._token = SA_TOKEN_PATH.read_text(encoding="utf-8").strip()
        else:
            self._token = ""

        self._ca_path = ca_path if (ca_path and ca_path.is_file()) else None
        self._ssl_ctx = ssl.create_default_context(cafile=str(self._ca_path)) if self._ca_path else None

    @property
    def available(self) -> bool:
        return bool(self._transport or (self.api_base and self._token))

    @property
    def disabled_reason(self) -> str:
        return "kubernetes_not_configured"

    def _safe_list_raw(self, path: str) -> dict[str, Any]:
        """GET a Kubernetes list endpoint, returning {'items': []} on LiveK8sError."""
        try:
            return self._request("GET", path) or {}
        except LiveK8sError:
            return {"items": []}

    def _fetch_k8s_raw(
        self,
        path: str,
        *,
        reason: str = "kubernetes_not_configured",
        error_key: str = "reason",
        **defaults: Any,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Fetch a Kubernetes JSON payload or return a standard unavailable audit dict."""
        if not self.available:
            out: dict[str, Any] = {"available": False}
            if reason:
                out["reason"] = reason
            out.update(defaults)
            return None, out
        try:
            return self._request("GET", path), None
        except Exception as exc:
            return None, {"available": False, error_key: str(exc), **defaults}

    def _fetch_k8s_multi(
        self,
        *paths: str,
        reason: str = "kubernetes_not_configured",
        error_key: str = "reason",
        **defaults: Any,
    ) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
        """Fetch multiple Kubernetes JSON payloads or return a standard unavailable audit dict."""
        if not self.available:
            out: dict[str, Any] = {"available": False}
            if reason:
                out["reason"] = reason
            out.update(defaults)
            return None, out
        try:
            return [self._request("GET", p) for p in paths], None
        except Exception as exc:
            return None, {"available": False, error_key: str(exc), **defaults}

    def _fetch_externalsecrets_raw(
        self,
        *,
        namespace: str | None = None,
        error_key: str = "reason",
        **defaults: Any,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Fetch ExternalSecrets trying v1 then v1beta1, or return an unavailable audit dict."""
        if not self.available:
            return None, {"available": False, "reason": self.disabled_reason, **defaults}
        last_exc: Exception | None = None
        for ver in ("v1", "v1beta1"):
            path = (
                f"/apis/external-secrets.io/{ver}/namespaces/{namespace}/externalsecrets"
                if namespace
                else f"/apis/external-secrets.io/{ver}/externalsecrets"
            )
            try:
                return self._request("GET", path), None
            except Exception as exc:
                last_exc = exc
                continue
        msg = str(last_exc) if (error_key != "reason" and last_exc is not None) else "ExternalSecrets API unavailable"
        return None, {"available": False, error_key: msg, **defaults}

    def _iter_apps_workloads(
        self, *, include_daemonsets: bool = False, readable_only: bool = True
    ):
        """Yield (kind_label, namespace, item) across Deployments, StatefulSets (and optionally DaemonSets)."""
        endpoints = [("Deployment", "/apis/apps/v1/deployments"), ("StatefulSet", "/apis/apps/v1/statefulsets")]
        if include_daemonsets:
            endpoints.append(("DaemonSet", "/apis/apps/v1/daemonsets"))
        for kind_lbl, ep in endpoints:
            try:
                raw = self._request("GET", ep)
            except Exception:
                continue
            for item in (raw.get("items") or []):
                ns = str(((item.get("metadata") or {}).get("namespace")) or "")
                if readable_only and ns not in READABLE_NAMESPACES:
                    continue
                yield kind_lbl, ns, item

    @staticmethod
    def _parse_http_error(exc: HTTPError) -> LiveK8sError:
        with exc:
            err_body = exc.read(65536).decode("utf-8", errors="replace")
            try:
                err_msg = json.loads(err_body).get("message") or err_body[:240]
            except Exception:
                err_msg = err_body[:240]
            return LiveK8sError(f"Kubernetes API {exc.code}: {err_msg}", status_code=exc.code)

    def _execute_http_request(self, method: str, path: str, body: dict[str, Any] | None, content_type: str, expect_json: bool) -> Any:
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json" if expect_json else "text/plain, */*",
        }
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = content_type
        req = Request(f"{self.api_base}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=self._timeout, context=self._ssl_ctx) as resp:
                raw = resp.read(32 * 1024 * 1024).decode("utf-8", errors="replace")
                return json.loads(raw) if expect_json and raw else raw
        except HTTPError as exc:
            raise self._parse_http_error(exc) from exc
        except URLError as exc:
            raise LiveK8sError(f"Kubernetes API unreachable: {exc.reason}", status_code=503) from exc

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        content_type: str = "application/json",
        expect_json: bool = True,
    ) -> Any:
        if not self.available:
            raise LiveK8sError("In-cluster Kubernetes API credentials are not mounted", status_code=503)
        if self._transport is not None:
            status, text = self._transport(method, path, body, content_type)
            if status >= 400:
                raise LiveK8sError(f"Kubernetes API {method} {path} failed ({status}): {text[:240]}", status_code=status)
            return json.loads(text) if expect_json and text else text
        return self._execute_http_request(method, path, body, content_type, expect_json)
