"""Modular domain routers for the Swirl Cloud /v1 HTTP REST API."""

from cloud_api.common import (
    DIAGNOSTICS_HUB_AUDITS_COUNT,
    LIVE_MCP_TOOLS_COUNT,
    MAX_UPSTREAM_ERR_BYTES,
    MAX_UPSTREAM_HTTP_BYTES,
    RouteContext,
    SOVEREIGN_MARKETPLACE_APPS,
    _PLATFORM_SEAL_MILESTONES,
    _normalize_host_port,
    _read_http_bytes,
    _read_http_json,
    _strict_bool,
    _strict_float,
    _strict_int,
    _strict_str_set,
    _ws_origin_allowed,
    prom_val,
)
from cloud_api.live_finops import dispatch_live_finops
from cloud_api.live_governance import dispatch_live_governance
from cloud_api.live_host import dispatch_live_host
from cloud_api.live_integrations import dispatch_live_integrations
from urllib.parse import parse_qs
from cloud_api.live_k8s_routes import LIVE_K8S_GET_ROUTES, LIVE_K8S_NS_GET_ROUTES
from cloud_api.live_observability import dispatch_live_observability
from cloud_api.live_workloads import dispatch_live_workloads
from cloud_api.openapi import openapi_spec
from cloud_api.orgs import dispatch_orgs
from cloud_api.platform_routes import dispatch_platform_routes
from cloud_api.projects import dispatch_projects
from cloud_api.public_routes import dispatch_public_routes

_OBS_SECTIONS = frozenset({
    "observability", "prometheus", "alerts", "slo", "incidents", "probes", "events", "notifications",
})
_WORKLOAD_SECTIONS = frozenset({
    "workloads", "pods", "apps", "cronjobs", "configmaps", "storage", "backups",
    "dr", "datastores", "routing", "network", "services", "topology", "certificates",
    "networkpolicies",
})
_FINOPS_SECTIONS = frozenset({"finops", "metering"})
_INTEGRATION_SECTIONS = frozenset({
    "vault", "externalsecrets", "iam", "gitlab", "argocd", "jml", "apply", "db-access", "previews",
})


_SECTION_ROUTERS = {
    "host": dispatch_live_host,
    **{sec: dispatch_live_observability for sec in _OBS_SECTIONS},
    **{sec: dispatch_live_workloads for sec in _WORKLOAD_SECTIONS},
    **{sec: dispatch_live_finops for sec in _FINOPS_SECTIONS},
    **{sec: dispatch_live_integrations for sec in _INTEGRATION_SECTIONS},
}


def _dispatch_k8s_static_get(ctx: RouteContext, handler, parsed) -> bool:
    k8s_method = LIVE_K8S_GET_ROUTES.get(parsed.path)
    if k8s_method is not None:
        return bool(handler._send(200, getattr(ctx.k8s_client, k8s_method)()))
    ns_method = LIVE_K8S_NS_GET_ROUTES.get(parsed.path)
    if ns_method is not None:
        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
        return bool(handler._send(200, getattr(ctx.k8s_client, ns_method)(namespace=ns)))
    return False


def dispatch_live(ctx: RouteContext, handler, method: str, parsed, parts: list[str], principal: dict) -> bool:
    """Dispatch /v1/live/* requests using O(1) exact route lookup and domain routers."""
    if method == "GET" and _dispatch_k8s_static_get(ctx, handler, parsed):
        return True
    sec = parts[2] if len(parts) >= 3 else ""
    primary = _SECTION_ROUTERS.get(sec)
    if primary is not None and primary(ctx, handler, method, parsed, parts, principal):
        return True
    # Fall through to governance/platform router (also covers cross-section routes)
    if dispatch_live_governance(ctx, handler, method, parsed, parts, principal):
        return True
    # Safety fallback in case a cross-prefix route lives in workloads/observability
    if sec not in _WORKLOAD_SECTIONS and dispatch_live_workloads(ctx, handler, method, parsed, parts, principal):
        return True
    if sec not in _OBS_SECTIONS and dispatch_live_observability(ctx, handler, method, parsed, parts, principal):
        return True
    return False


__all__ = [
    "DIAGNOSTICS_HUB_AUDITS_COUNT",
    "LIVE_K8S_GET_ROUTES",
    "LIVE_K8S_NS_GET_ROUTES",
    "LIVE_MCP_TOOLS_COUNT",
    "MAX_UPSTREAM_ERR_BYTES",
    "MAX_UPSTREAM_HTTP_BYTES",
    "RouteContext",
    "SOVEREIGN_MARKETPLACE_APPS",
    "_PLATFORM_SEAL_MILESTONES",
    "_normalize_host_port",
    "_read_http_bytes",
    "_read_http_json",
    "_strict_bool",
    "_strict_float",
    "_strict_int",
    "_strict_str_set",
    "_ws_origin_allowed",
    "dispatch_live",
    "dispatch_orgs",
    "dispatch_platform_routes",
    "dispatch_projects",
    "dispatch_public_routes",
    "openapi_spec",
    "prom_val",
]
