#!/usr/bin/env python3
"""Shared route context and strict JSON/HTTP helpers for Swirl Cloud API routers."""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
from typing import Any, Callable
from urllib.parse import urlparse

import cloud_control_plane as cp
import cloud_validation
from cloud_validation import utc_now_iso

MAX_UPSTREAM_HTTP_BYTES = 16 * 1024 * 1024
MAX_UPSTREAM_ERR_BYTES = 65_536

SOVEREIGN_MARKETPLACE_APPS = [
    {"id": "grist", "name": "Grist", "category": "Data & Spreadsheets", "licence": "Apache-2.0", "memoryMiB": 512, "addons": ["postgres", "bucket"], "sso": "Keycloak OIDC", "backup": "Barman WAL + Longhorn daily", "desc": "Modern open-source relational spreadsheet & database (Airtable alternative)."},
    {"id": "nextcloud", "name": "Nextcloud Hub", "category": "Files & Collaboration", "licence": "AGPL-3.0-or-later", "memoryMiB": 1024, "addons": ["postgres", "valkey", "bucket"], "sso": "Keycloak OIDC", "backup": "Barman WAL + S3 Object-Lock", "desc": "EU sovereign cloud drive, office suite, calendars, and contacts."},
    {"id": "matomo", "name": "Matomo Analytics", "category": "Analytics", "licence": "GPL-3.0-or-later", "memoryMiB": 512, "addons": ["postgres"], "sso": "Keycloak OIDC", "backup": "Barman WAL daily", "desc": "CNIL-exempt GDPR web analytics with 100% first-party data ownership."},
    {"id": "n8n", "name": "n8n Workflows", "category": "Automation", "licence": "Fair-Code (self-hosted)", "memoryMiB": 512, "addons": ["postgres", "valkey"], "sso": "Keycloak OIDC", "backup": "Barman WAL + encrypted secrets", "desc": "Visual workflow automation & AI agent orchestration engine."},
    {"id": "open-webui", "name": "Open WebUI", "category": "Sovereign AI", "licence": "MIT", "memoryMiB": 768, "addons": ["postgres", "bucket"], "sso": "Keycloak OIDC", "backup": "Barman WAL + RAG pgvector", "desc": "Private ChatGPT-style interface wired to in-cluster vLLM & RAG."},
    {"id": "odoo", "name": "Odoo Community ERP", "category": "Business & ERP", "licence": "LGPL-3.0-only", "memoryMiB": 1536, "addons": ["postgres", "bucket"], "sso": "Keycloak OIDC", "backup": "Barman WAL + filestore snapshot", "desc": "Modular CRM, invoicing, accounting, inventory, and project ERP."},
    {"id": "zammad", "name": "Zammad Helpdesk", "category": "Support", "licence": "AGPL-3.0-or-later", "memoryMiB": 1024, "addons": ["postgres", "valkey"], "sso": "Keycloak OIDC", "backup": "Barman WAL daily", "desc": "Customer ticketing & SLA helpdesk with email and chat channels."},
    {"id": "vaultwarden", "name": "Vaultwarden", "category": "Security", "licence": "GPL-3.0-only", "memoryMiB": 192, "addons": ["postgres"], "sso": "Keycloak OIDC / WebAuthn", "backup": "Encrypted Barman WAL + WORM", "desc": "Lightweight Bitwarden-compatible team password & passkey vault."},
]

LIVE_MCP_TOOLS_COUNT = 835
DIAGNOSTICS_HUB_AUDITS_COUNT = 682
_PLATFORM_SEAL_MILESTONES = {
    "/v1/live/platform/seal-850": "850-OpenAPI-660-MCP-503-Hub",
    "/v1/live/platform/seal-loop-750": "Loop-750-Landmark-880-OpenAPI-690-MCP-533-Hub",
    "/v1/live/platform/seal-700-mcp": "700-Live-MCP-890-OpenAPI-543-Hub",
    "/v1/live/platform/seal-900": "900-OpenAPI-710-MCP-553-Hub",
    "/v1/live/platform/seal-loop-800": "Loop-800-Landmark-930-OpenAPI-740-MCP-583-Hub",
    "/v1/live/platform/seal-750-mcp": "750-Live-MCP-940-OpenAPI-593-Hub",
    "/v1/live/platform/seal-950": "950-OpenAPI-760-Live-MCP-603-Hub",
    "/v1/live/platform/seal-loop-850": "Loop-850-980-OpenAPI-790-MCP-633-Hub",
    "/v1/live/platform/seal-800-mcp": "800-Live-MCP-990-OpenAPI-643-Hub",
    "/v1/live/platform/seal-1000": "GRAND-HISTORIC-1000-OpenAPI-810-Live-MCP-653-Hub",
    "/v1/live/platform/seal-650-mcp": "650-Live-MCP-840-OpenAPI-493-Hub",
    "/v1/live/platform/seal-loop-700": "Loop-700-Landmark-830-OpenAPI-640-MCP-483-Hub",
    "/v1/live/platform/seal-800": "800-OpenAPI-610-MCP-453-Hub",
    "/v1/live/platform/seal-600-mcp": "600-Live-MCP-790-OpenAPI-443-Hub",
    "/v1/live/platform/seal-loop-650": "Loop-650-Landmark-780-OpenAPI-590-MCP-433-Hub",
    "/v1/live/platform/seal-750": "750-OpenAPI-560-MCP-403-Hub",
    "/v1/live/platform/seal-550-mcp": "550-Live-MCP-740-OpenAPI-393-Hub",
    "/v1/live/platform/seal-loop-600": "Loop-600-Landmark-730-OpenAPI-540-MCP-383-Hub",
    "/v1/live/platform/seal-700": "700-OpenAPI-510-MCP-353-Hub",
    "/v1/live/platform/seal-500-mcp": "500-Live-MCP-690-OpenAPI-343-Hub",
    "/v1/live/platform/seal-loop-550": "Loop-550-680-OpenAPI-490-MCP-333-Hub",
    "/v1/live/platform/seal-650": "650-OpenAPI-460-MCP-303-Hub",
    "/v1/live/platform/seal-loop-500": "Loop-500-Landmark-630-OpenAPI-440-MCP-283-Hub",
    "/v1/live/platform/seal-600": "600-OpenAPI-410-MCP-253-Hub",
    "/v1/live/platform/seal-400-mcp": "400-Live-MCP-590-OpenAPI-243-Hub",
    "/v1/live/platform/seal-550": "550-OpenAPI-360-MCP-203-Hub",
    "/v1/live/platform/seal-500": "500-OpenAPI-310-MCP",
}


def _read_http_bytes(resp, limit: int = MAX_UPSTREAM_HTTP_BYTES) -> bytes:
    raw = resp.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"Upstream HTTP response exceeded {limit} byte safety limit")
    return raw


def _read_http_json(resp, limit: int = MAX_UPSTREAM_HTTP_BYTES):
    return json.loads(_read_http_bytes(resp, limit).decode("utf-8"))


def _normalize_host_port(host_header: str, default_port: int):
    raw = (host_header or "").strip()
    if not raw or any(ch in raw for ch in (" ", "\t", "\r", "\n", "/", "@", "\\")):
        return None
    parsed = urlparse(f"http://{raw}")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return None
    try:
        port = parsed.port if parsed.port is not None else default_port
    except ValueError:
        return None
    return hostname, port


def _ws_host_candidates(host_header: str, forwarded_host: str, default_port: int) -> list[tuple[str, int]]:
    candidates: list[tuple[str, int]] = []
    for hdr in (host_header, *(h.strip() for h in (forwarded_host or "").split(",") if h.strip())):
        hp = _normalize_host_port(hdr, default_port)
        if hp is not None:
            candidates.append(hp)
    return candidates


def _ws_origin_allowed(origin_header: str, host_header: str, forwarded_host: str = "") -> bool:
    """Reject cross-site WebSocket hijacking while allowing same-origin and proxy-forwarded hosts."""
    origin = (origin_header or "").strip()
    if not origin:
        return True
    op = urlparse(origin)
    if op.scheme not in ("http", "https") or not op.hostname:
        return False
    o_default = 443 if op.scheme == "https" else 80
    try:
        o_port = op.port if op.port is not None else o_default
    except ValueError:
        return False
    o_host = op.hostname.lower()
    candidates = _ws_host_candidates(host_header, forwarded_host, o_default)
    return any(o_host == c_host and (o_port == c_port or o_port in (80, 443)) for c_host, c_port in candidates)


def _strict_bool(body, key, default=False):
    """Read an optional JSON boolean field without coercing strings like 'false' to True."""
    if not isinstance(body, dict) or key not in body or body[key] is None:
        return default
    return cloud_validation.strict_bool(body[key], f"Field {key!r}", allow_none=False)


def _strict_str_set(body, key, default=None):
    """Read an optional JSON array of strings as a set, rejecting bare strings."""
    if not isinstance(body, dict) or key not in body or body[key] is None:
        return set(default) if default is not None else None
    val = body[key]
    if isinstance(val, (str, bytes)) or not isinstance(val, (list, tuple, set)):
        raise ValueError(f"Field {key!r} must be a list of strings, not {type(val).__name__}")
    return {str(item) for item in val}


def _strict_int(body, key, default=None, *, required=False):
    """Read an integer field from JSON without coercing booleans or raising TypeError."""
    if not isinstance(body, dict) or key not in body or body[key] is None or body[key] == "":
        if required:
            raise ValueError(f"Field {key!r} is required")
        return default
    return cloud_validation.strict_int(body[key], f"Field {key!r}", allow_whole_float=True)


def _strict_float(body, key, default=None, *, required=False):
    """Read a finite float field from JSON without coercing booleans or accepting NaN/Inf."""
    if not isinstance(body, dict) or key not in body or body[key] is None or body[key] == "":
        if required:
            raise ValueError(f"Field {key!r} is required")
        return default
    val = body[key]
    if isinstance(val, bool):
        raise ValueError(f"Field {key!r} must be a number, not boolean")
    try:
        out = float(val)
    except (TypeError, ValueError):
        raise ValueError(f"Field {key!r} must be a number, got {val!r}") from None
    if not math.isfinite(out):
        raise ValueError(f"Field {key!r} must be a finite number")
    return out


def opt_round(val: float | None, ndigits: int = 2, *, scale: float = 1.0) -> float | None:
    """Round an optional float (optionally scaled), preserving None."""
    if val is None:
        return None
    return round(val * scale, ndigits) if scale != 1.0 else round(val, ndigits)


def opt_int(val: float | None) -> int | None:
    """Round an optional float to int, preserving None."""
    return int(round(val)) if val is not None else None


def prom_val(row: Any, default: float = 0.0) -> float:
    """Extract a finite float value from a Prometheus instant-vector row (NaN/Inf-safe)."""
    try:
        val = float(row["value"][1])
    except (KeyError, IndexError, TypeError, ValueError):
        return default
    return val if math.isfinite(val) else default


def _prom_row_key(metric: dict[str, Any], label: str | tuple[str, ...], non_empty: bool, default_label: str) -> tuple[bool, Any]:
    if isinstance(label, tuple):
        key: Any = tuple(str(metric.get(lb) or default_label) for lb in label)
        return (not non_empty or all(key)), key
    raw_key = metric.get(label)
    if non_empty and not raw_key:
        return False, None
    return True, str(raw_key or default_label)


def _format_prom_value(
    val: float,
    *,
    scale: float,
    div: float,
    ndigits: int | None,
    as_int: bool,
    round_int: bool,
    min_val: float | None,
) -> Any:
    if min_val is not None and val < min_val:
        val = min_val
    if scale != 1.0:
        val *= scale
    if div != 1.0:
        val /= div
    if as_int:
        return int(round(val)) if round_int else int(val)
    return round(val, ndigits) if ndigits is not None else val


def prom_rows_map(
    rows: Any,
    label: str | tuple[str, ...],
    *,
    scale: float = 1.0,
    div: float = 1.0,
    ndigits: int | None = None,
    as_int: bool = False,
    round_int: bool = False,
    non_empty: bool = False,
    default_label: str = "",
    min_val: float | None = None,
) -> dict[Any, Any]:
    """Map Prometheus instant-vector rows by metric[label] (or tuple of labels) with optional scaling/rounding."""
    out: dict[Any, Any] = {}
    for row in (rows or []):
        ok, key = _prom_row_key(row.get("metric") or {}, label, non_empty, default_label)
        if ok:
            out[key] = _format_prom_value(
                prom_val(row), scale=scale, div=div, ndigits=ndigits,
                as_int=as_int, round_int=round_int, min_val=min_val,
            )
    return out


@dataclass
class RouteContext:
    plane: Any
    k8s_client: Any
    gl_client: Any
    kc_client: Any
    vault_client: Any
    prom_base: str
    am_base: str
    docs_root: Any
    webhook_transport: Any
    api_started_at: float
    api_stats: dict[str, Any]
    api_stats_lock: Any
    query_prom_instant: Callable[..., Any]
    fetch_live_compliance: Callable[..., Any]
    load_bundle_json: Callable[..., Any]
    load_module_catalog: Callable[..., Any]
    root_dir: Any = None
    cloud_bill_quote: Any = None
    import_vmware: Any = None
    fetch_cluster_observability: Callable[..., Any] | None = None
    load_help_docs: Callable[..., Any] | None = None
    price_history_path: Any = None

    def prom_unavailable(self, handler, reason: str = "prometheus_url not configured", **defaults: Any):
        return handler._send(200, {"available": False, "reason": reason, **defaults})

    def ok(self, handler, payload: dict[str, Any]):
        return handler._send(200, {"available": True, "checkedAt": utc_now_iso(), **payload})

    def dispatch_prom_get(
        self,
        routes: dict[str, tuple[Callable[..., dict[str, Any]], dict[str, Any]]],
        handler,
        method: str,
        parsed,
    ) -> bool:
        """O(1) dispatcher for PromQL-backed GET routes with unified unavailable/error handling."""
        if method != "GET":
            return False
        entry = routes.get(parsed.path)
        if entry is None:
            return False
        fn, defaults = entry
        if not self.prom_base:
            return bool(self.prom_unavailable(handler, **defaults))
        try:
            payload = fn(self, parsed)
            return bool(self.ok(handler, payload))
        except Exception as exc:
            return bool(self.prom_unavailable(handler, str(exc), **defaults))

    def prom_scalar(self, expr: str, default: float | None = None) -> float | None:
        """Query an instant scalar PromQL expression and return a finite float or default."""
        rows = self.query_prom_instant(expr) or []
        if not rows:
            return default
        val = prom_val(rows[0], math.nan)
        return val if math.isfinite(val) else default

    def prom_scalar_zero(self, expr: str) -> float:
        """Query an instant scalar PromQL expression and return a finite float or 0.0."""
        val = self.prom_scalar(expr, 0.0)
        return 0.0 if val is None else val

    def prom_num(self, expr: str, ndigits: int = 2, div: float = 1.0) -> float:
        """Query an instant scalar PromQL expression, divide by div, and round (NaN/Inf-safe)."""
        val = self.prom_scalar_zero(expr)
        return round(val / div, ndigits) if div != 1.0 else round(val, ndigits)

    def prom_int(self, expr: str, *, round_nearest: bool = False) -> int:
        """Query an instant scalar PromQL expression and return a finite int or 0 (NaN/Inf-safe)."""
        val = self.prom_scalar_zero(expr)
        return int(round(val)) if round_nearest else int(val)

    def prom_label_map(
        self,
        expr: str,
        label: str | tuple[str, ...],
        *,
        scale: float = 1.0,
        div: float = 1.0,
        ndigits: int | None = None,
        as_int: bool = False,
        round_int: bool = False,
        non_empty: bool = False,
        default_label: str = "",
        min_val: float | None = None,
    ) -> dict[Any, Any]:
        """Query an instant PromQL vector and map metric[label] -> scaled/rounded/int value."""
        return prom_rows_map(
            self.query_prom_instant(expr),
            label,
            scale=scale,
            div=div,
            ndigits=ndigits,
            as_int=as_int,
            round_int=round_int,
            non_empty=non_empty,
            default_label=default_label,
            min_val=min_val,
        )

    def k8s_call(
        self,
        method_name: str,
        *args: Any,
        default: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Call a live_k8s_ops method when available, otherwise return a fallback dict."""
        if not self.k8s_client.available:
            return dict(default) if default is not None else {"available": False}
        return getattr(self.k8s_client, method_name)(*args, **kwargs) or {}

    def k8s_summary(self, method_name: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Call a live_k8s_ops method when available and return its summary dict."""
        return self.k8s_call(method_name, *args, default={}, **kwargs).get("summary") or {}

    def prom_node_num(
        self,
        expr: str,
        ndigits: int = 2,
        div: float = 1.0,
        default_node: str = "swirl-node-01",
    ) -> tuple[float, str]:
        """Query an instant PromQL expression and return (rounded_value, node_label) safely."""
        rows = self.query_prom_instant(expr) or []
        if not rows:
            return 0.0, default_node
        metric = rows[0].get("metric") or {}
        nd = str(metric.get("node") or metric.get("instance") or default_node)
        try:
            raw = float(rows[0]["value"][1])
        except (KeyError, IndexError, TypeError, ValueError):
            return 0.0, nd
        if not math.isfinite(raw):
            return 0.0, nd
        return (round(raw / div, ndigits) if div != 1.0 else round(raw, ndigits)), nd

    def make_require_live_admin(self, principal: dict[str, Any]):
        role = principal["role"]
        allowed_actions = principal.get("allowed_actions")

        def _require_live_admin():
            if principal.get("org_id"):
                raise cp.AuthorizationError("Project-scoped API keys cannot perform live cluster mutations")
            if role not in ("admin", "owner", "operator"):
                raise cp.AuthorizationError(f"Role {role!r} is not permitted for live cluster mutations")
            if allowed_actions is not None and not (set(allowed_actions) & cp.ADMIN_ACTIONS):
                raise cp.AuthorizationError("API key allowed_actions does not permit live admin cluster mutations")

        return _require_live_admin

    def make_require_live_dev_or_admin(self, principal: dict[str, Any]):
        role = principal["role"]
        allowed_actions = principal.get("allowed_actions")

        def _require_live_dev_or_admin():
            if principal.get("org_id"):
                raise cp.AuthorizationError("Project-scoped API keys cannot perform live cluster mutations")
            if role not in ("admin", "owner", "operator", "developer"):
                raise cp.AuthorizationError(f"Role {role!r} is read-only")
            if allowed_actions is not None and not (set(allowed_actions) & (cp.WRITE_ACTIONS | cp.ADMIN_ACTIONS)):
                raise cp.AuthorizationError("API key allowed_actions does not permit live cluster mutations")

        return _require_live_dev_or_admin

    def check_any_active_freeze(self, ns_hint: str = "prod"):
        env_name = "int" if ns_hint == "apps-int" else ("uat" if ns_hint == "apps-uat" else "prod")
        freeze = self.plane.conn.execute(
            "SELECT org_id, project_id, env, reason FROM release_freezes WHERE env IN (?, 'all') LIMIT 1",
            (env_name,),
        ).fetchone()
        if freeze:
            raise cp.AuthorizationError(
                f"Mutation blocked by active Release Freeze on {freeze['org_id']}/{freeze['project_id']} ({freeze['env']}): {freeze['reason']}"
            )
