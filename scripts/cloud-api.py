#!/usr/bin/env python3
"""Versioned /v1 HTTP REST API for the Swirl Cloud control plane (ADR 0043).

Binds to 127.0.0.1 by default. Authenticates requests via bearer/header token
identities mapped into the single policy decision point (cloud_control_plane.authorize),
supports Idempotency-Key headers, and publishes its OpenAPI 3.1 document at /v1/openapi.json.
"""

import argparse
import csv
from datetime import date, datetime, timedelta, timezone
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import json
import math
import os
from pathlib import Path
import re
import shlex
import signal
import sys
import threading
import time
import traceback
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlencode, urlparse
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
if (HERE / "libs.zip").is_file():
    sys.path.insert(0, str(HERE / "libs.zip"))
if Path("/app-docs").is_dir():
    sys.path.insert(0, "/app-docs")
    if Path("/app-docs/docs-libs.zip").is_file():
        sys.path.insert(0, "/app-docs/docs-libs.zip")
sys.path.insert(0, str(ROOT / "scripts/lib"))
import ai_gateway_policy  # noqa: E402
import ai_model_catalogue  # noqa: E402
import ai_training_queue  # noqa: E402
import api_gateway_service  # noqa: E402
import app_deployment_order  # noqa: E402
import app_edge_rules  # noqa: E402
import app_exec_broker  # noqa: E402
import app_jobs_compiler  # noqa: E402
import auditor_room  # noqa: E402
import cloud_ai_gateway  # noqa: E402
import cloud_billing  # noqa: E402
import cloud_buckets  # noqa: E402
import cloud_catalog_packages  # noqa: E402
import cloud_console_session  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cloud_dev_workspace  # noqa: E402
import cloud_firewall  # noqa: E402
import cloud_fleet  # noqa: E402
import cloud_images  # noqa: E402
import cloud_imds  # noqa: E402
import cloud_k8s_clusters  # noqa: E402
import cloud_rag  # noqa: E402
import cloud_oidc  # noqa: E402
import cloud_placement  # noqa: E402
import cloud_rate_card  # noqa: E402
import cloud_regions  # noqa: E402
import cloud_runner_cache  # noqa: E402
import cloud_sizes  # noqa: E402
import cloud_status_sync  # noqa: E402
import cloud_tofu  # noqa: E402
import cloud_vpn  # noqa: E402
import console_governance  # noqa: E402
import cozystack_driver  # noqa: E402
import data_act_exit  # noqa: E402
import env_clone  # noqa: E402
import jml_lifecycle  # noqa: E402
import live_gitlab_ops  # noqa: E402
import live_k8s_ops  # noqa: E402
import live_keycloak_ops  # noqa: E402
import live_vault_ops  # noqa: E402
import live_webhook_worker  # noqa: E402
import office_hours  # noqa: E402
import operator_transparency_log as otl  # noqa: E402
import oscal  # noqa: E402
import partner_branding  # noqa: E402
import project_drains  # noqa: E402
import rag_acl_index  # noqa: E402
import ransomware_backup_policy  # noqa: E402
import shared_volumes  # noqa: E402
import ssh_ca_broker  # noqa: E402
import tenant_observability  # noqa: E402
from cloud_api import (  # noqa: E402, F401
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
    dispatch_live,
    dispatch_projects,
    openapi_spec,
)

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


def _load_sibling_script(module_name: str, filename: str):
    candidates = [HERE / filename, ROOT / "scripts" / filename, Path("/app-docs") / filename]
    for entry in sys.path:
        if entry and not str(entry).endswith(".zip"):
            candidates.append(Path(entry) / filename)
    seen = set()
    for cand in candidates:
        key = str(cand)
        if key in seen:
            continue
        seen.add(key)
        if cand.is_file():
            spec = importlib.util.spec_from_file_location(module_name, cand)
            mod = importlib.util.module_from_spec(spec)
            assert spec.loader is not None
            spec.loader.exec_module(mod)
            return mod
    return None


cloud_bill_quote = _load_sibling_script("_cloud_bill_quote", "cloud-bill-quote.py")
import_vmware = _load_sibling_script("_import_vmware", "import-vmware.py")


MAX_UPSTREAM_HTTP_BYTES = 16 * 1024 * 1024
MAX_UPSTREAM_ERR_BYTES = 65_536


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


def _ws_origin_allowed(origin_header: str, host_header: str, forwarded_host: str = "") -> bool:
    """Allow same-origin WebSocket upgrades; reject cross-origin browser requests."""
    raw = (origin_header or "").strip()
    if not raw:
        return True  # Non-browser CLI clients omit Origin
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    origin_default_port = 443 if parsed.scheme == "https" else 80
    try:
        origin_port = parsed.port if parsed.port is not None else origin_default_port
    except ValueError:
        return False
    origin_hp = (parsed.hostname.lower(), origin_port)
    candidates = []
    for hdr in (host_header, forwarded_host):
        if not hdr:
            continue
        first = hdr.split(",", 1)[0].strip()
        hp = _normalize_host_port(first, origin_default_port)
        if hp is not None:
            candidates.append(hp)
            if parsed.scheme == "https":
                candidates.append((hp[0], 443))
    if not candidates:
        return False
    return origin_hp in candidates


class RateLimiter:
    """Thread-safe per-actor sliding window rate limiter with bounded key eviction."""

    def __init__(self, max_requests=300, window_seconds=60.0, max_keys=2048):
        self.max_requests = max_requests
        self.window_seconds = float(window_seconds)
        self.max_keys = max(16, int(max_keys))
        self._lock = threading.Lock()
        self._hits = {}

    def allow(self, actor, now=None):
        if self.max_requests <= 0:
            return True, 0
        ts = time.monotonic() if now is None else float(now)
        cutoff = ts - self.window_seconds
        with self._lock:
            if len(self._hits) >= self.max_keys and actor not in self._hits:
                stale = [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]
                for k in stale:
                    del self._hits[k]
                if len(self._hits) >= self.max_keys:
                    oldest_key = min(self._hits, key=lambda k: self._hits[k][-1] if self._hits[k] else 0.0)
                    del self._hits[oldest_key]
            bucket = [t for t in self._hits.get(actor, []) if t > cutoff]
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(bucket[0] + self.window_seconds - ts) + 1)
                self._hits[actor] = bucket
                return False, retry_after
            bucket.append(ts)
            self._hits[actor] = bucket
            return True, 0



def _strict_bool(body, key, default=False):
    """Read an optional JSON boolean field without coercing strings like 'false' to True."""
    if not isinstance(body, dict) or key not in body or body[key] is None:
        return default
    val = body[key]
    if isinstance(val, bool):
        return val
    raise ValueError(f"Field {key!r} must be a boolean, got {type(val).__name__}")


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
    val = body[key]
    if isinstance(val, bool):
        raise ValueError(f"Field {key!r} must be an integer, not boolean")
    if isinstance(val, float):
        if not math.isfinite(val) or not val.is_integer():
            raise ValueError(f"Field {key!r} must be an integer")
        return int(val)
    try:
        return int(val)
    except (TypeError, ValueError):
        raise ValueError(f"Field {key!r} must be an integer, got {val!r}") from None


def _strict_float(body, key, default=None):
    """Read a finite float field from JSON without coercing booleans or allowing NaN/Infinity."""
    if not isinstance(body, dict) or key not in body or body[key] is None or body[key] == "":
        return default
    val = body[key]
    if isinstance(val, bool):
        raise ValueError(f"Field {key!r} must be a number, not boolean")
    try:
        num = float(val)
    except (TypeError, ValueError):
        raise ValueError(f"Field {key!r} must be a number, got {val!r}") from None
    if not math.isfinite(num):
        raise ValueError(f"Field {key!r} must be a finite number")
    return num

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


# openapi_spec is defined in scripts/lib/cloud_api/openapi.py and re-exported above.


def make_handler(plane, tokens, *, rate_limiter=None, oidc_verifier=None, console_dir=None, docs_dir=None, prometheus_url=None, alertmanager_url=None, trust_forward_auth=False, price_history_path=None, live_k8s=None, live_vault=None, live_keycloak=None, live_gitlab=None, webhook_transport=None, sync_state=None):
    """Build an HTTP handler bound to a CloudControlPlane and token map.

    Authenticates static tokens (tests/bootstrap), hashed DB API keys (swirl_k_*),
    optional Keycloak OIDC RS256/ES256 bearer JWTs verified against JWKS, and
    optional Traefik OAuth2-Proxy ForwardAuth headers when trust_forward_auth=True.
    Optionally serves the zero-CDN static Web Console at /console/ with strict CSP.
    tokens: {bearer_token: {"actor": str, "role": str, "allowed_actions": set|None, "tag_scope": dict|None}}
    """
    limiter = rate_limiter if rate_limiter is not None else RateLimiter(max_requests=300, window_seconds=60.0)
    sync_state = sync_state if sync_state is not None else {}
    console_root = Path(console_dir).resolve() if console_dir else None
    docs_root = Path(docs_dir).resolve() if docs_dir else None
    prom_base = (prometheus_url or "").rstrip("/")
    am_base = (alertmanager_url or os.environ.get("ALERTMANAGER_URL") or "").rstrip("/")
    k8s_client = live_k8s if live_k8s is not None else live_k8s_ops.LiveK8sClient()
    vault_client = live_vault if live_vault is not None else live_vault_ops.LiveVaultClient()
    kc_client = live_keycloak if live_keycloak is not None else live_keycloak_ops.LiveKeycloakClient()
    gl_client = live_gitlab if live_gitlab is not None else live_gitlab_ops.LiveGitLabClient()
    console_files = {
        "index.html": "text/html; charset=utf-8",
        "console.css": "text/css; charset=utf-8",
        "console.js": "application/javascript; charset=utf-8",
    }
    console_asset_cache = {}

    def _query_prom_instant(expr):
        if not prom_base:
            return None
        url = f"{prom_base}/api/v1/query?{urlencode({'query': expr})}"
        with urlopen(url, timeout=3) as resp:
            payload = _read_http_json(resp)
            if payload.get("status") != "success":
                return None
            return (payload.get("data") or {}).get("result") or []

    def _query_prom_range(expr, minutes=60, step=300):
        if not prom_base:
            return []
        end_ts = int(time.time())
        start_ts = end_ts - int(minutes) * 60
        url = f"{prom_base}/api/v1/query_range?{urlencode({'query': expr, 'start': start_ts, 'end': end_ts, 'step': step})}"
        with urlopen(url, timeout=3) as resp:
            payload = _read_http_json(resp)
            if payload.get("status") != "success":
                return []
            res = (payload.get("data") or {}).get("result") or []
            if not res:
                return []
            out = []
            for v in (res[0].get("values") or []):
                try:
                    fv = float(v[1])
                except (TypeError, ValueError, IndexError):
                    continue
                if math.isfinite(fv):
                    out.append(round(fv, 2))
            return out

    def _fetch_cluster_observability():
        if not prom_base:
            return {"available": False, "reason": "prometheus_url not configured"}
        try:
            def _scalar(expr):
                rows = _query_prom_instant(expr) or []
                if not rows:
                    return None
                try:
                    fv = float(rows[0]["value"][1])
                except (TypeError, ValueError, KeyError, IndexError):
                    return None
                return round(fv, 2) if math.isfinite(fv) else None

            cpu_q = '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)'
            mem_q = '(1 - (avg(node_memory_MemAvailable_bytes) / avg(node_memory_MemTotal_bytes))) * 100'
            alert_rows = _query_prom_instant('ALERTS{alertstate="firing"}') or []
            firing = [
                {
                    "name": (r.get("metric") or {}).get("alertname", "unknown"),
                    "severity": (r.get("metric") or {}).get("severity", "info"),
                }
                for r in alert_rows
            ]
            argo_rows = _query_prom_instant("argocd_app_info") or []
            argocd_apps = sorted(
                [
                    {
                        "name": (r.get("metric") or {}).get("name", "unknown"),
                        "sync_status": (r.get("metric") or {}).get("sync_status", "Unknown"),
                        "health_status": (r.get("metric") or {}).get("health_status", "Unknown"),
                        "dest_namespace": (r.get("metric") or {}).get("dest_namespace", ""),
                    }
                    for r in argo_rows
                ],
                key=lambda x: x["name"],
            )
            return {
                "available": True,
                "checked_at": cp.iso(None),
                "cpu_pct": _scalar(cpu_q),
                "memory_pct": _scalar(mem_q),
                "targets_up": int(_scalar("count(up == 1)") or 0),
                "targets_down": int(_scalar("count(up == 0) or vector(0)") or 0),
                "firing_alerts": firing,
                "argocd_apps": argocd_apps,
                "cpu_series": _query_prom_range(cpu_q, minutes=60, step=300),
                "memory_series": _query_prom_range(mem_q, minutes=60, step=300),
            }
        except Exception as exc:
            return {"available": False, "reason": str(exc)}

    def _fetch_live_compliance():
        if not prom_base:
            return {"available": False, "reason": "prometheus_url not configured", "frameworks": {}, "controls": {}, "checks": {}}
        try:
            pass_rows = _query_prom_instant("swirl_cloud_compliance_framework_passing_ratio")
            proof_rows = _query_prom_instant("swirl_cloud_compliance_framework_proof_ratio")
            ctrl_rows = _query_prom_instant("swirl_cloud_compliance_control_status")
            chk_rows = _query_prom_instant("swirl_cloud_compliance_check_status")
            frameworks = {}
            for r in pass_rows or []:
                fw = (r.get("metric") or {}).get("framework")
                if fw:
                    frameworks.setdefault(fw, {})["passing_ratio"] = round(float(r["value"][1]), 4)
            for r in proof_rows or []:
                fw = (r.get("metric") or {}).get("framework")
                if fw:
                    frameworks.setdefault(fw, {})["proof_ratio"] = round(float(r["value"][1]), 4)
            controls = {}
            for r in ctrl_rows or []:
                cid = (r.get("metric") or {}).get("control")
                if cid:
                    controls[cid] = int(float(r["value"][1]))
            checks = {}
            for r in chk_rows or []:
                m = r.get("metric") or {}
                cid, chk = m.get("control"), m.get("check")
                if cid and chk:
                    checks[f"{cid}:{chk}"] = int(float(r["value"][1]))
            return {
                "available": True,
                "checked_at": cp.iso(None),
                "frameworks": frameworks,
                "controls": controls,
                "checks": checks,
            }
        except Exception as exc:
            return {"available": False, "reason": str(exc), "frameworks": {}, "controls": {}, "checks": {}}

    def _load_bundle_json(json_name, fallback_yaml_rel=None):
        gz_candidates = []
        candidates = []
        if docs_root is not None:
            gz_candidates.append(docs_root / f"{json_name}.gz")
            candidates.append(docs_root / json_name)
        gz_candidates.append(Path(plane.catalog_path).with_name(f"{json_name}.gz"))
        candidates.append(Path(plane.catalog_path).with_name(json_name))
        for cand in gz_candidates:
            if cand.is_file():
                return json.loads(gzip.decompress(cand.read_bytes()).decode("utf-8"))
        for cand in candidates:
            if cand.is_file():
                return json.loads(cand.read_text(encoding="utf-8"))
        if fallback_yaml_rel:
            fb = ROOT / fallback_yaml_rel
            if fb.is_file():
                try:
                    import yaml as _yaml  # noqa: PLC0415
                    return _yaml.safe_load(fb.read_text(encoding="utf-8"))
                except ImportError:
                    pass
        return {}

    def _load_help_docs():
        xz_candidates = []
        gz_candidates = []
        json_candidates = []
        if docs_root is not None:
            xz_candidates.append(docs_root / "help-docs.json.xz")
            gz_candidates.append(docs_root / "help-docs.json.gz")
            json_candidates.append(docs_root / "help-docs.json")
        xz_candidates.append(Path(plane.catalog_path).with_name("help-docs.json.xz"))
        gz_candidates.append(Path(plane.catalog_path).with_name("help-docs.json.gz"))
        json_candidates.append(Path(plane.catalog_path).with_name("help-docs.json"))
        for cand in xz_candidates:
            if cand.is_file():
                import lzma as _lzma  # noqa: PLC0415
                return json.loads(_lzma.decompress(cand.read_bytes()).decode("utf-8"))
        for cand in gz_candidates:
            if cand.is_file():
                return json.loads(gzip.decompress(cand.read_bytes()).decode("utf-8"))
        for cand in json_candidates:
            if cand.is_file():
                return json.loads(cand.read_text(encoding="utf-8"))
        if (ROOT / "help/sections.yaml").is_file():
            try:
                import importlib.util as _ilu  # noqa: PLC0415
                s = _ilu.spec_from_file_location("_sync_bundle", ROOT / "scripts/sync-cloud-control-plane-bundle.py")
                m = _ilu.module_from_spec(s)
                s.loader.exec_module(m)
                return m.compile_help_docs(ROOT)
            except Exception:
                return {"sections": [], "articles": []}
        return {"sections": [], "articles": []}

    def _load_module_catalog():
        gz_candidates = []
        candidates = []
        if docs_root is not None:
            gz_candidates.append(docs_root / "module-catalog.json.gz")
            candidates.append(docs_root / "module-catalog.json")
        gz_candidates.append(Path(plane.catalog_path).with_name("module-catalog.json.gz"))
        candidates.append(Path(plane.catalog_path).with_name("module-catalog.json"))
        for cand in gz_candidates:
            if cand.is_file():
                return json.loads(gzip.decompress(cand.read_bytes()).decode("utf-8"))
        for cand in candidates:
            if cand.is_file():
                return json.loads(cand.read_text(encoding="utf-8"))
        if (ROOT / "scripts/lib/module_catalog.py").is_file():
            try:
                import importlib.util as _ilu  # noqa: PLC0415
                s = _ilu.spec_from_file_location("_sync_bundle", ROOT / "scripts/sync-cloud-control-plane-bundle.py")
                m = _ilu.module_from_spec(s)
                s.loader.exec_module(m)
                return m.compile_module_catalog(ROOT)
            except Exception:
                return {"modules": [], "summary": {}}
        return {"modules": [], "summary": {}}

    def _plan_module_install(cat, slug, *, installed, available_ram_mib, managed_saas):
        by_slug = {m["slug"]: m for m in (cat.get("modules") or [])}
        if slug not in by_slug:
            raise ValueError(f"Unknown module {slug!r}")
        order, seen = [], set()

        def _visit(cur):
            if cur in seen or cur in installed:
                return
            d = by_slug[cur]
            if managed_saas and not d.get("managedSaasAllowed", True):
                raise ValueError(f"Module {cur!r} ({d.get('spdxLicence')}) prohibited under managed SaaS policy")
            for dep in d.get("dependencies") or []:
                _visit(dep)
            seen.add(cur)
            order.append(d)

        _visit(slug)
        ram = sum(int(m["minRamMib"]) for m in order)
        cpu = sum(int(m["minCpuMillicores"]) for m in order)
        stg = sum(int(m["storageGib"]) for m in order)
        if ram > available_ram_mib:
            raise ValueError(f"Insufficient RAM headroom for {slug}: requires {ram} MiB, available {available_ram_mib} MiB")
        toggles = [m["valuesToggle"] for m in order if m.get("valuesToggle")]
        helm_flags = " ".join(f"--set {t}=true" for t in toggles)
        return {
            "target": slug,
            "installOrder": [m["slug"] for m in order],
            "addedResources": {"ramMib": ram, "cpuMillicores": cpu, "storageGib": stg},
            "valuesToggles": toggles,
            "helmCommand": f"helm upgrade swirl-cloud ./k8s -n infra --reuse-values {helm_flags}".strip(),
            "checklistVerified": True,
        }

    def _plan_module_uninstall(cat, slug, *, installed, data_retention, confirm_slug):
        by_slug = {m["slug"]: m for m in (cat.get("modules") or [])}
        if slug not in by_slug:
            raise ValueError(f"Unknown module {slug!r}")
        valid_ret = ("retain-pvc", "snapshot-then-purge", "purge-immediately")
        if data_retention not in valid_ret:
            raise ValueError(f"Explicit data_retention required ({valid_ret}), got {data_retention!r}")
        deps = sorted(s for s in installed if s != slug and s in by_slug and slug in (by_slug[s].get("dependencies") or []))
        if deps:
            raise ValueError(f"Cannot uninstall {slug!r} while dependents remain installed: {deps}")
        if data_retention == "purge-immediately" and confirm_slug != slug:
            raise ValueError(f"data_retention='purge-immediately' requires confirm_slug={slug!r}")
        steps = [f"scale-down-workloads:{slug}", f"remove-ingress-and-sso-client:{slug}"]
        if data_retention == "retain-pvc":
            steps.append(f"retain-pvc-and-database:{slug}")
        elif data_retention == "snapshot-then-purge":
            steps.extend([f"take-final-snapshot:{slug}", f"delete-pvc-and-database:{slug}"])
        else:
            steps.append(f"purge-pvc-and-database:{slug}")
        return {"target": slug, "dataRetention": data_retention, "steps": steps}

    api_started_at = time.time()
    api_stats_lock = threading.Lock()
    api_stats = {
        "requests": 0,
        "ok2xx": 0,
        "err4xx": 0,
        "err5xx": 0,
        "gzipSavedBytes": 0,
        "cache304": 0,
        "routes": {},
    }

    def _normalize_route_key(method_s: str, path_s: str) -> str:
        segs = [s for s in path_s.split("/") if s]
        out = []
        for idx, seg in enumerate(segs):
            if idx >= 3 and (seg.isdigit() or len(seg) > 28 or (idx >= 4 and segs[2] in ("pods", "workloads", "configmaps", "externalsecrets", "cronjobs"))):
                out.append("{id}")
            else:
                out.append(seg)
        return f"{method_s} /{'/'.join(out)}"

    route_ctx = RouteContext(
        plane=plane,
        k8s_client=k8s_client,
        gl_client=gl_client,
        kc_client=kc_client,
        vault_client=vault_client,
        prom_base=prom_base,
        am_base=am_base,
        docs_root=docs_root,
        webhook_transport=webhook_transport,
        api_started_at=api_started_at,
        api_stats=api_stats,
        api_stats_lock=api_stats_lock,
        query_prom_instant=_query_prom_instant,
        fetch_live_compliance=_fetch_live_compliance,
        load_bundle_json=_load_bundle_json,
        load_module_catalog=_load_module_catalog,
        root_dir=ROOT,
        cloud_bill_quote=cloud_bill_quote,
    )

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send(self, code, payload, *, extra_headers=None):
            raw_body = json.dumps(payload, sort_keys=True).encode("utf-8")
            ae = (self.headers.get("Accept-Encoding") or "").lower()
            use_gzip = len(raw_body) >= 1024 and "gzip" in ae
            body = gzip.compress(raw_body, compresslevel=5) if use_gzip else raw_body
            saved = (len(raw_body) - len(body)) if use_gzip else 0
            lat_ms = round((time.monotonic() - getattr(self, "_req_t0", time.monotonic())) * 1000.0, 1)
            rkey = getattr(self, "_req_route", "")
            with api_stats_lock:
                api_stats["requests"] += 1
                if 200 <= code < 300:
                    api_stats["ok2xx"] += 1
                elif 400 <= code < 500:
                    api_stats["err4xx"] += 1
                elif code >= 500:
                    api_stats["err5xx"] += 1
                api_stats["gzipSavedBytes"] += max(0, saved)
                if rkey and (rkey in api_stats["routes"] or len(api_stats["routes"]) < 200):
                    rec = api_stats["routes"].setdefault(rkey, {"count": 0, "errors": 0, "samples": []})
                    rec["count"] += 1
                    if code >= 400:
                        rec["errors"] += 1
                    rec["samples"].append(lat_ms)
                    if len(rec["samples"]) > 50:
                        del rec["samples"][:-50]
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            extra_map = extra_headers or {}
            if not any(str(hk).lower() == "cache-control" for hk in extra_map):
                self.send_header("Cache-Control", "no-store")
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(body)))
            for hk, hv in extra_map.items():
                self.send_header(hk, str(hv))
            self._finish_response(body)
            return True

        def _finish_response(self, body=None):
            try:
                self.end_headers()
                if body:
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                return

        def _send_text(self, code, text, content_type="text/plain; version=0.0.4; charset=utf-8"):
            body = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self._finish_response(body)
            return True

        def _send_bytes(self, code, body, content_type="application/octet-stream", extra_headers=None):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self._finish_response(body)
            return True

        def _content_length(self):
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header") from exc
            if length < 0:
                raise ValueError("Negative Content-Length header")
            return length

        def _read_json(self):
            length = self._content_length()
            if length > 1024 * 1024:
                raise cp.ControlPlaneError("Request body exceeds 1 MiB limit")
            raw = self.rfile.read(length) if length else b"{}"
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise cp.ControlPlaneError("Request body must be a JSON object")
            return data

        def _auth(self, parts):
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                if trust_forward_auth:
                    user = (self.headers.get("X-Auth-Request-User") or self.headers.get("X-Auth-Request-Email") or "").strip()
                    raw_groups = self.headers.get("X-Auth-Request-Groups") or ""
                    groups = {g.strip().lstrip("/") for g in raw_groups.split(",") if g.strip()}
                    if user and "platform-admins" in groups:
                        return {
                            "actor": user,
                            "role": "admin",
                            "org_id": None,
                            "project_id": None,
                            "auth_mode": "forward-auth",
                        }
                    if user and "access-cloud-console" in groups:
                        return {
                            "actor": user,
                            "role": "developer",
                            "org_id": None,
                            "project_id": None,
                            "auth_mode": "forward-auth",
                        }
                return None
            token = header[len("Bearer "):].strip()
            if token in tokens:
                return {**tokens[token], "auth_mode": "token"}
            if oidc_verifier is not None and token.count(".") == 2:
                try:
                    claims = oidc_verifier.verify_jwt(token)
                except cloud_oidc.OidcError:
                    return None
                if len(parts) >= 4 and parts[0] == "v1" and parts[1] == "projects":
                    org_id, project_id = parts[2], parts[3]
                elif len(parts) >= 3 and parts[0] == "v1" and parts[1] == "orgs":
                    org_id, project_id = parts[2], "platform"
                else:
                    org_id, project_id = "platform", "platform"
                principal = cp.principal_from_oidc_claims(claims, org_id, project_id)
                principal["auth_mode"] = "oidc"
                raw_groups = {g.lstrip("/") for g in (claims.get("groups") or [])}
                realm_roles = set((claims.get("realm_access") or {}).get("roles") or [])
                if "platform-admins" in (raw_groups | realm_roles):
                    principal["org_id"] = None
                    principal["project_id"] = None
                return principal
            key_principal = plane.authenticate_api_key(token)
            if key_principal is not None:
                key_principal["auth_mode"] = "api-key"
            return key_principal

        def _send_console_asset(self, filename):
            if console_root is None or filename not in console_files:
                return self._send(404, {"error": "Not found"})
            target = (console_root / filename).resolve()
            if target.parent != console_root or not target.is_file():
                return self._send(404, {"error": "Not found"})
            st = target.stat()
            cache_key = (filename, st.st_mtime_ns, st.st_size)
            cached = console_asset_cache.get(filename)
            if cached is None or cached[0] != cache_key:
                raw_bytes = target.read_bytes()
                etag = f'"{hashlib.sha256(raw_bytes).hexdigest()[:16]}"'
                gz_bytes = gzip.compress(raw_bytes, compresslevel=6)
                cached = (cache_key, raw_bytes, gz_bytes, etag)
                console_asset_cache[filename] = cached
            _, raw_bytes, gz_bytes, etag = cached
            inm = (self.headers.get("If-None-Match") or "").strip()
            if inm and any(tok.strip().removeprefix("W/") == etag for tok in inm.split(",")):
                with api_stats_lock:
                    api_stats["cache304"] += 1
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Vary", "Accept-Encoding")
                self._finish_response()
                return
            ae = (self.headers.get("Accept-Encoding") or "").lower()
            use_gzip = "gzip" in ae and len(gz_bytes) < len(raw_bytes)
            body = gz_bytes if use_gzip else raw_bytes
            if use_gzip:
                with api_stats_lock:
                    api_stats["gzipSavedBytes"] += max(0, len(raw_bytes) - len(gz_bytes))
            self.send_response(200)
            self.send_header("Content-Type", console_files[filename])
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(body)))
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                "object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self._finish_response(body)

        def _dispatch(self, method):
            parsed = urlparse(self.path)
            self._req_t0 = time.monotonic()
            self._req_route = _normalize_route_key(method, parsed.path)
            parts = [p for p in parsed.path.split("/") if p]
            if console_root is not None and method == "GET":
                if parsed.path in ("/console", "/console/", "/console/docs", "/console/docs/"):
                    return self._send_console_asset("index.html")
                if parsed.path.startswith("/console/docs/"):
                    return self._send_console_asset("index.html")
                if parsed.path.startswith("/console/"):
                    rel = parsed.path[len("/console/"):]
                    return self._send_console_asset(rel)
            if parsed.path == "/v1/health" and method == "GET":
                return self._send(200, {"status": "ok"})
            if parsed.path == "/v1/branding" and method == "GET":
                return self._send(200, partner_branding.get_runtime_branding(plane))
            def _check_public_rate_limit(scope):
                client_ip = (self.client_address[0] if self.client_address else "unknown")
                allowed_pub, retry_pub = limiter.allow(f"pub:{scope}:{client_ip}")
                if not allowed_pub:
                    self._send(429, {"error": "Rate limit exceeded"}, extra_headers={"Retry-After": retry_pub})
                    return False
                return True

            if parsed.path == "/v1/fleet/heartbeat" and method == "POST":
                if not _check_public_rate_limit("fleet-heartbeat"):
                    return
                inst_id = (self.headers.get("X-Swirl-Installation-Id") or "").strip()
                sig_hdr = (self.headers.get("X-Swirl-Signature-256") or "").strip()
                try:
                    length = self._content_length()
                except ValueError as exc:
                    return self._send(400, {"error": str(exc)})
                if length > 64 * 1024:
                    return self._send(413, {"error": "Fleet heartbeat payload exceeds 64 KiB limit"})
                raw_body = self.rfile.read(length) if length > 0 else b""
                try:
                    rec = cloud_fleet.verify_and_ingest_signed_heartbeat(
                        plane, installation_id=inst_id, raw_body=raw_body, signature_header=sig_hdr,
                    )
                    return self._send(200, {"accepted": True, "installation": rec})
                except PermissionError as exc:
                    return self._send(401, {"error": str(exc)})
                except (cloud_fleet.FleetError, ValueError) as exc:
                    return self._send(400, {"error": str(exc)})
            if len(parts) == 5 and parts[0] == "v1" and parts[1] == "vms" and parts[3] == "console" and method == "GET":
                if not _check_public_rate_limit("vm-console"):
                    return
                resource_id = parts[2]
                protocol = parts[4]
                qs_map = parse_qs(parsed.query)
                if "ticket" in qs_map or "token" in qs_map:
                    return self._send(
                        400,
                        {"error": "Console tickets must never be passed in URL query parameters; use X-Swirl-Console-Ticket or Sec-WebSocket-Protocol"},
                    )
                if protocol not in cloud_console_session.ALLOWED_PROTOCOLS:
                    return self._send(400, {"error": f"Unsupported console protocol {protocol!r}; expected serial or vnc"})
                upgrade_hdr = (self.headers.get("Upgrade") or "").lower()
                ws_key = (self.headers.get("Sec-WebSocket-Key") or "").strip()
                if "websocket" not in upgrade_hdr or not ws_key:
                    return self._send(426, {"error": "WebSocket upgrade required (Upgrade: websocket and Sec-WebSocket-Key)"})
                origin_hdr = (self.headers.get("Origin") or "").strip()
                if origin_hdr and not _ws_origin_allowed(
                    origin_hdr,
                    self.headers.get("Host") or "",
                    (self.headers.get("X-Forwarded-Host") or "") if trust_forward_auth else "",
                ):
                    return self._send(403, {"error": "Cross-origin WebSocket upgrade refused"})
                ticket, echo_proto = cloud_console_session.extract_console_ticket(self.headers)
                if not ticket:
                    return self._send(401, {"error": "Missing single-use console ticket (X-Swirl-Console-Ticket or Sec-WebSocket-Protocol)"})
                if k8s_client._ws_subresource_opener is None and not (k8s_client.api_base and k8s_client._token):
                    return self._send(
                        503,
                        {"error": "Live KubeVirt console WebSocket proxy requires an in-cluster Kubernetes API connection and KubeVirt operator (--driver kubectl)"},
                    )
                try:
                    session = cloud_console_session.redeem_console_ticket(
                        plane,
                        ticket,
                        expected_resource_id=resource_id,
                        expected_protocol=protocol,
                    )
                except cp.AuthorizationError as exc:
                    return self._send(401, {"error": str(exc)})
                upstream_sock = None
                close_reason = "closed"
                try:
                    try:
                        upstream_sock, leftover, _selected = k8s_client.open_websocket_subresource(
                            session["kubevirt_subresource"],
                        )
                    except live_k8s_ops.LiveK8sError as exc:
                        close_reason = "upstream_connect_failed"
                        return self._send(exc.status_code, {"error": str(exc)})
                    accept = cloud_console_session.websocket_accept_key(ws_key)
                    resp_lines = [
                        "HTTP/1.1 101 Switching Protocols",
                        "Upgrade: websocket",
                        "Connection: Upgrade",
                        f"Sec-WebSocket-Accept: {accept}",
                    ]
                    if echo_proto:
                        resp_lines.append(f"Sec-WebSocket-Protocol: {echo_proto}")
                    resp_lines.extend(["", ""])
                    self.connection.sendall("\r\n".join(resp_lines).encode("ascii"))
                    self.close_connection = True
                    remaining_ttl = max(
                        5.0,
                        min(
                            float(cloud_console_session.MAX_TTL_SECONDS),
                            (cp.parse_iso(session["expires_at"]) - cp.utcnow()).total_seconds(),
                        ),
                    )
                    stats = cloud_console_session.proxy_websocket_streams(
                        self.connection,
                        upstream_sock,
                        initial_upstream_bytes=leftover,
                        max_duration_seconds=remaining_ttl,
                    )
                    close_reason = stats.get("reason") or "closed"
                    return
                finally:
                    if upstream_sock is not None:
                        try:
                            upstream_sock.close()
                        except Exception:
                            pass
                    try:
                        cloud_console_session.close_console_session(
                            plane,
                            session["session_id"],
                            actor=session["actor"],
                            role=session["role"],
                            reason=close_reason,
                        )
                    except Exception:
                        pass
            if len(parts) >= 3 and parts[0] == "v1" and parts[1] == "auditor-portal":
                if not _check_public_rate_limit("auditor-portal"):
                    return
                tok_meta = auditor_room.verify_auditor_token(plane, parts[2])
                if not tok_meta:
                    return self._send(401, {"error": "Invalid, expired, or revoked Auditor's Room token"})
                if len(parts) == 3 and method == "GET":
                    raw_ctrl = _load_bundle_json("compliance-controls.json", "k8s/files/compliance-controls.yaml")
                    live_comp = _fetch_live_compliance()
                    qa_items = auditor_room.list_qa(plane, org_id=tok_meta["org_id"])
                    return self._send(200, {
                        "read_only": True,
                        "org_id": tok_meta["org_id"],
                        "label": tok_meta["label"],
                        "auditor_email": tok_meta["auditor_email"],
                        "expires_at": tok_meta["expires_at"],
                        "frameworks": raw_ctrl.get("frameworks") or {},
                        "controls_count": len(raw_ctrl.get("controls") or []),
                        "live_compliance": live_comp,
                        "qa": qa_items,
                    })
                if len(parts) == 4 and parts[3] == "questions" and method == "POST":
                    try:
                        body = self._read_json()
                        q = auditor_room.add_question(
                            plane,
                            org_id=tok_meta["org_id"],
                            token_id=tok_meta["id"],
                            asked_by=tok_meta["auditor_email"],
                            question=str(body.get("question") or ""),
                        )
                        return self._send(201, {"question": q})
                    except ValueError as exc:
                        return self._send(400, {"error": str(exc)})
                return self._send(404, {"error": "Not found"})
            if parsed.path == "/v1/metrics" and method == "GET":
                return self._send_text(200, plane.prometheus_metrics())
            if parsed.path == "/v1/openapi.json" and method == "GET":
                return self._send(200, openapi_spec())
            if parsed.path == "/v1/sizes" and method == "GET":
                query = parse_qs(parsed.query)
                category = query.get("category", [None])[0]
                return self._send(200, {
                    "sizes": cloud_rate_card.effective_sizes(plane.conn, plane.catalog_path, category),
                    "currency": cloud_rate_card.currency(plane.conn),
                })
            if parsed.path == "/v1/images" and method == "GET":
                sibling = Path(plane.catalog_path).with_name("vm-images.json")
                img_path = sibling if sibling.is_file() else cloud_images.DEFAULT_VM_IMAGES_PATH
                return self._send(200, {"images": cloud_images.load_and_validate_images(img_path)})
            if parsed.path == "/v1/images/manifests" and method == "GET":
                sibling = Path(plane.catalog_path).with_name("vm-images.json")
                img_path = sibling if sibling.is_file() else cloud_images.DEFAULT_VM_IMAGES_PATH
                q = parse_qs(parsed.query)
                try:
                    return self._send(200, cloud_images.render_golden_image_manifests(
                        img_path,
                        arch=(q.get("arch", ["x86_64"])[0] or "x86_64").strip(),
                        namespace=(q.get("namespace", ["swirl-vm-images"])[0] or "swirl-vm-images").strip(),
                        storage_class=(q.get("storageClass", ["longhorn"])[0] or "longhorn").strip(),
                        registry_prefix=(q.get("registryPrefix", ["registry.example.com/swirl-vm-images"])[0] or "registry.example.com/swirl-vm-images").strip(),
                    ))
                except cloud_images.VmImageError as exc:
                    return self._send(400, {"error": str(exc)})
            if parsed.path == "/v1/regions" and method == "GET":
                return self._send(200, {"regions": cloud_regions.EU_REGIONS})
            if parsed.path == "/v1/docs" and method == "GET":
                docs = _load_help_docs()
                query = parse_qs(parsed.query)
                term = (query.get("q", [""])[0] or "").strip().lower()
                sec_filter = (query.get("section", [""])[0] or "").strip()
                arts = []
                for a in docs.get("articles") or []:
                    if sec_filter and a.get("section") != sec_filter:
                        continue
                    if term and term not in f"{a.get('title', '')} {a.get('description', '')} {a.get('body', '')}".lower():
                        continue
                    arts.append({k: a[k] for k in ("id", "section", "slug", "title", "description", "order", "updated") if k in a})
                return self._send(200, {"sections": docs.get("sections") or [], "articles": arts, "total": len(arts)})
            if len(parts) == 4 and parts[0] == "v1" and parts[1] == "docs" and method == "GET":
                docs = _load_help_docs()
                target_id = f"{parts[2]}/{parts[3]}"
                match = next((a for a in (docs.get("articles") or []) if a.get("id") == target_id), None)
                if not match:
                    return self._send(404, {"error": f"Help article {target_id!r} not found"})
                return self._send(200, {"article": match})
            if parsed.path == "/v1/catalog/addons" and method == "GET":
                return self._send(200, _load_bundle_json("addon-catalogue.json", "config/addon-catalogue.yaml"))
            if parsed.path == "/v1/catalog/marketplace-apps" and method == "GET":
                return self._send(200, {"apps": SOVEREIGN_MARKETPLACE_APPS, "count": len(SOVEREIGN_MARKETPLACE_APPS)})
            if parsed.path == "/v1/catalog/modules" and method == "GET":
                cat = _load_module_catalog()
                q = parse_qs(parsed.query)
                category = (q.get("category", [""])[0] or "").strip().lower()
                term = (q.get("q", [""])[0] or "").strip().lower()
                mods = cat.get("modules") or []
                if category:
                    mods = [m for m in mods if str(m.get("category", "")).lower() == category]
                if term:
                    mods = [
                        m for m in mods
                        if term in f"{m.get('slug', '')} {m.get('name', '')} {m.get('category', '')} {m.get('spdxLicence', '')}".lower()
                    ]
                return self._send(200, {"modules": mods, "count": len(mods), "summary": cat.get("summary") or {}})
            if parsed.path == "/v1/catalog/ai-models" and method == "GET":
                return self._send(200, _load_bundle_json("ai-models.json", "config/ai-models.yaml"))
            if parsed.path == "/v1/catalog/runtimes" and method == "GET":
                return self._send(200, _load_bundle_json("runtime-support.json", "config/runtime-support.yaml"))
            if parsed.path == "/v1/compliance/controls" and method == "GET":
                raw = _load_bundle_json("compliance-controls.json", "k8s/files/compliance-controls.yaml")
                frameworks = raw.get("frameworks") or {}
                controls = []
                fw_counts = dict.fromkeys(frameworks, 0)
                for c in raw.get("controls") or []:
                    c_fws = c.get("frameworks") or {}
                    for fk in c_fws:
                        if fk in fw_counts:
                            fw_counts[fk] += 1
                    checks = [
                        {
                            "id": chk.get("id"),
                            "description": chk.get("description", ""),
                            "proves": chk.get("proves", "control"),
                        }
                        for chk in (c.get("checks") or [])
                    ]
                    controls.append({
                        "id": c.get("id"),
                        "title": c.get("title", ""),
                        "objective": c.get("objective", ""),
                        "frameworks": c_fws,
                        "checks": checks,
                        "manual_evidence": c.get("manual_evidence") or [],
                        "duties": c.get("duties") or [],
                    })
                return self._send(200, {"frameworks": frameworks, "framework_counts": fw_counts, "controls": controls})
            if parsed.path == "/v1/price-promise" and method == "GET":
                hist = price_history_path
                if hist is None:
                    sibling = Path(plane.catalog_path).with_name("price-history.json")
                    hist = sibling if sibling.is_file() else cloud_billing.DEFAULT_PRICE_HISTORY_PATH
                return self._send(200, cloud_billing.load_and_validate_price_history(
                    history_path=hist, catalog_path=plane.catalog_path,
                ))

            try:
                principal = self._auth(parts)
            except cp.AuthorizationError as exc:
                return self._send(403, {"error": str(exc)})
            if principal is None:
                return self._send(401, {"error": "Unauthorized"})
            actor = principal["actor"]
            allowed, retry_after = limiter.allow(actor)
            if not allowed:
                return self._send(429, {"error": "Rate limit exceeded"}, extra_headers={"Retry-After": retry_after})
            role = principal["role"]
            allowed_actions = principal.get("allowed_actions")
            tag_scope = principal.get("tag_scope")

            try:
                if parsed.path == "/v1/catalog/modules/plan-install" and method == "POST":
                    body = self._read_json()
                    plan = _plan_module_install(
                        _load_module_catalog(),
                        str(body.get("module") or "").strip(),
                        installed=_strict_str_set(body, "installed", []),
                        available_ram_mib=_strict_int(body, "available_ram_mib", 8192),
                        managed_saas=_strict_bool(body, "managed_saas", False),
                    )
                    return self._send(200, {"plan": plan})
                if parsed.path == "/v1/catalog/modules/plan-uninstall" and method == "POST":
                    body = self._read_json()
                    plan = _plan_module_uninstall(
                        _load_module_catalog(),
                        str(body.get("module") or "").strip(),
                        installed=_strict_str_set(body, "installed", []),
                        data_retention=str(body.get("data_retention") or "").strip(),
                        confirm_slug=str(body.get("confirm_slug") or "").strip(),
                    )
                    return self._send(200, {"plan": plan})
                if parsed.path == "/v1/me" and method == "GET":
                    driver_name = (
                        "kubectl" if isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver) else "memory"
                    )
                    return self._send(200, {
                        "actor": actor,
                        "role": role,
                        "org_id": principal.get("org_id"),
                        "project_id": principal.get("project_id"),
                        "auth_mode": principal.get("auth_mode", "token"),
                        "driver": driver_name,
                        "db_backend": getattr(plane, "db_backend", "sqlite"),
                        "live_k8s": k8s_client.available,
                        "live_vault": vault_client.available,
                        "live_keycloak": kc_client.available,
                        "live_gitlab": gl_client.available,
                        "api_version": "1.2.0",
                        "capabilities": [
                            "directory", "images", "tofu", "recycle-bin", "vm-rebuild",
                            "postgres-pitr", "snapshots", "peerings", "approvals",
                            "freezes", "keys", "hosts", "drains", "transparency-log",
                            "live-k8s-ops", "live-pod-logs", "live-argocd-sync", "live-backups",
                            "live-vault-secrets", "live-webhooks", "live-keycloak-iam", "live-gitlab-mr",
                        ],
                    })
                if parsed.path == "/v1/driver/capabilities" and method == "GET":
                    live_driver = isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver)
                    try:
                        kinds = plane.driver.capabilities()
                    # Discovery failure is reported, not fatal.
                    except Exception as exc:  # noqa: BLE001
                        return self._send(200, {"driver": "kubectl" if live_driver else "memory",
                                                "available": False, "reason": str(exc)[:240], "kinds": {}})
                    return self._send(200, {"driver": "kubectl" if live_driver else "memory", "available": True,
                                            "kinds": kinds})
                if parsed.path == "/v1/drift/status" and method == "GET":
                    if principal.get("org_id"):
                        raise cp.AuthorizationError("Project-scoped API keys cannot read cluster-wide drift status")
                    plane._enforce(actor, role, "host.list", "platform", "platform", allowed_actions=allowed_actions)
                    live_driver = isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver)
                    snap = plane.last_drift_status()
                    if snap is None:
                        try:
                            plane.reconcile_drift(actor="system:drift-sweep", role="owner")
                            snap = plane.last_drift_status()
                        except Exception as exc:  # noqa: BLE001
                            return self._send(200, {
                                "driver": "kubectl" if live_driver else "memory",
                                "available": False,
                                "reason": str(exc)[:240],
                            })
                    return self._send(200, {
                        "driver": "kubectl" if live_driver else "memory",
                        "available": True,
                        **(snap or {}),
                    })
                if parsed.path == "/v1/sync/status" and method == "GET":
                    if principal.get("org_id"):
                        raise cp.AuthorizationError("Project-scoped API keys cannot read cluster-wide sync status")
                    plane._enforce(actor, role, "host.list", "platform", "platform", allowed_actions=allowed_actions)
                    live_driver = isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver)
                    return self._send(200, {
                        "driver": "kubectl" if live_driver else "memory",
                        "supported": live_driver,
                        **(sync_state or {}),
                    })
                if parsed.path == "/v1/sync/run" and method == "POST":
                    if principal.get("org_id"):
                        raise cp.AuthorizationError("Project-scoped API keys cannot trigger cluster-wide sync")
                    plane._enforce(actor, role, "host.enroll", "platform", "platform", allowed_actions=allowed_actions)
                    res_s = cloud_status_sync.sync_resources_once(plane)
                    node_s = cloud_status_sync.sync_nodes_once(plane)
                    if sync_state is not None:
                        sync_state["resources"] = res_s
                        sync_state["nodes"] = node_s
                    live_driver = isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver)
                    return self._send(200, {
                        "driver": "kubectl" if live_driver else "memory",
                        "resources": res_s,
                        "nodes": node_s,
                    })
                if parsed.path == "/v1/pricing/rate-card" and method in ("GET", "PUT", "DELETE"):
                    if method == "GET":
                        return self._send(200, cloud_rate_card.snapshot(plane.conn, plane.catalog_path))
                    if principal.get("org_id"):
                        raise cp.AuthorizationError("Project-scoped API keys cannot modify the platform rate card")
                    if role not in ("owner", "admin"):
                        raise cp.AuthorizationError(f"Role {role!r} cannot change the rate card; owner or admin required")
                    plane._enforce(actor, role, "org_policy.set", "platform", "pricing", allowed_actions=allowed_actions)
                    if method == "PUT":
                        before, after = cloud_rate_card.apply_changes(
                            plane.conn, plane.catalog_path, self._read_json(), actor=actor)
                        action, reason = "pricing.rate_card.update", "rate card updated"
                    else:
                        before, after = cloud_rate_card.reset(plane.conn, plane.catalog_path, actor=actor)
                        action, reason = "pricing.rate_card.reset", "rate card reset to the published catalogue"
                    plane._record_audit(
                        actor, role, action, principal.get("org_id") or "platform", "pricing", "rate-card",
                        cloud_rate_card.audit_summary(before), cloud_rate_card.audit_summary(after),
                        "allowed", reason, None,
                    )
                    plane.conn.commit()
                    return self._send(200, after)
                # ------------------------------------------------------------------
                # Live Kubernetes, Argo CD, and Longhorn operations (real mutations)
                # ------------------------------------------------------------------
                if len(parts) >= 3 and parts[0] == "v1" and parts[1] == "live":
                    if dispatch_live(route_ctx, self, method, parsed, parts, principal):
                        return
                if parsed.path == "/v1/me/ssh-keys":
                    if method == "GET":
                        return self._send(200, {"items": console_governance.list_user_ssh_keys(plane, actor=actor)})
                    if method == "POST":
                        if allowed_actions is not None and not (set(allowed_actions) & (cp.WRITE_ACTIONS | cp.ADMIN_ACTIONS)):
                            raise cp.AuthorizationError("Read-only API key cannot add SSH keys")
                        body = self._read_json()
                        k = console_governance.add_user_ssh_key(plane, actor=actor, name=body["name"], public_key=body["public_key"])
                        return self._send(201, {"key": k})
                if len(parts) == 4 and parts[0] == "v1" and parts[1] == "me" and parts[2] == "ssh-keys" and method == "DELETE":
                    if allowed_actions is not None and not (set(allowed_actions) & (cp.WRITE_ACTIONS | cp.ADMIN_ACTIONS)):
                        raise cp.AuthorizationError("Read-only API key cannot delete SSH keys")
                    return self._send(200, console_governance.delete_user_ssh_key(plane, actor=actor, key_id=parts[3]))
                if parsed.path == "/v1/me/ssh-ca/validate" and method == "POST":
                    body = self._read_json()
                    # Always derive group eligibility strictly from the authenticated principal, never caller body.
                    groups = (
                        ["platform-admins"]
                        if (not principal.get("org_id") and role in ("admin", "owner", "operator"))
                        else ["developers"]
                    )
                    validated = ssh_ca_broker.validate_certificate_request(
                        username=actor,
                        groups=groups,
                        principals=body.get("principals") or ["ubuntu"],
                        ttl_seconds=_strict_int(body, "ttl_seconds", 28800),
                        allow_root_principal=_strict_bool(body, "allow_root_principal", False),
                    )
                    cli = (
                        f"vault write -field=signed_key ssh-client-signer/sign/platform-admin "
                        f"public_key=@~/.ssh/id_ed25519.pub valid_principals={','.join(validated['principals'])} "
                        f"ttl={validated['ttl_seconds']}s > ~/.ssh/id_ed25519-cert.pub"
                    )
                    return self._send(200, {"request": validated, "vault_cli": cli})
                if parsed.path == "/v1/partner/branding/compile" and method == "POST":
                    body = self._read_json()
                    compiled = partner_branding.compile_partner_branding(body)
                    return self._send(200, compiled)
                if parsed.path == "/v1/partner/branding/apply":
                    if principal.get("org_id") or role not in ("admin", "owner"):
                        raise cp.AuthorizationError("Only platform admins/owners may change runtime Console branding")
                    plane._enforce(actor, role, "org_policy.set", "platform", "branding", allowed_actions=allowed_actions)
                    if method == "PUT":
                        body = self._read_json()
                        applied = partner_branding.apply_runtime_branding(plane, body, actor=actor)
                        kc_sync = {"synced": False, "reason": "live_k8s_unavailable"}
                        if k8s_client.available:
                            try:
                                kc_css = partner_branding.render_keycloak_override_css(
                                    primary_color=applied["primaryColor"],
                                    accent_color=applied["accentColor"],
                                    brand_name=applied["brandName"],
                                )
                                kc_sync = k8s_client.update_keycloak_partner_theme_css(kc_css)
                            except (live_k8s_ops.LiveK8sError, partner_branding.BrandingError) as exc:
                                kc_sync = {"synced": False, "error": str(exc)}
                        applied["keycloak_theme_sync"] = kc_sync
                        plane._record_audit(actor, role, "partner.branding.apply", "cluster", "live", applied["slug"], None, applied, "allowed", "applied live partner branding", None)
                        plane.conn.commit()
                        return self._send(200, applied)
                    if method == "DELETE":
                        res = partner_branding.reset_runtime_branding(plane)
                        kc_sync = {"synced": False, "reason": "live_k8s_unavailable"}
                        if k8s_client.available:
                            try:
                                kc_sync = k8s_client.update_keycloak_partner_theme_css(
                                    partner_branding.DEFAULT_KEYCLOAK_PARTNER_CSS
                                )
                            except live_k8s_ops.LiveK8sError as exc:
                                kc_sync = {"synced": False, "error": str(exc)}
                        res["keycloak_theme_sync"] = kc_sync
                        plane._record_audit(actor, role, "partner.branding.reset", "cluster", "live", "default", None, res, "allowed", "reset live partner branding to default", None)
                        plane.conn.commit()
                        return self._send(200, res)
                if parsed.path == "/v1/fleet/enroll" and method == "POST":
                    if principal.get("org_id") or role not in ("admin", "owner", "operator"):
                        raise cp.AuthorizationError("Only platform admins/operators may enroll fleet clusters")
                    if allowed_actions is not None and "host.enroll" not in allowed_actions:
                        raise cp.AuthorizationError("API key allowed_actions does not permit fleet cluster enrollment")
                    body = self._read_json()
                    enrolled = cloud_fleet.enroll_installation(
                        plane,
                        installation_id=str(body.get("installation_id") or "").strip(),
                        partner_id=str(body.get("partner_id") or "").strip(),
                        actor=actor,
                    )
                    plane._record_audit(actor, role, "fleet.cluster.enroll", "cluster", "live", enrolled["installation_id"], None, {"partner_id": enrolled["partner_id"]}, "allowed", "enrolled fleet installation with HMAC heartbeat key", None)
                    plane.conn.commit()
                    return self._send(201, enrolled)
                if parsed.path == "/v1/compliance/live" and method == "GET":
                    return self._send(200, _fetch_live_compliance())
                if parsed.path in ("/v1/compliance/oscal", "/v1/compliance/connector") and method == "GET":
                    raw_ctrl = _load_bundle_json("compliance-controls.json", "k8s/files/compliance-controls.yaml")
                    live = _fetch_live_compliance()
                    now_dt = datetime.now(timezone.utc)
                    st_map = {2: "PASS", 1: "NO EVIDENCE", 0: "FAIL"}
                    eval_rows = []
                    for c in (raw_ctrl.get("controls") or []):
                        cid = c["id"]
                        chk_rows = []
                        for chk in (c.get("checks") or []):
                            cv_num = (live.get("checks") or {}).get(f"{cid}:{chk['id']}")
                            chk_rows.append({
                                "id": chk["id"],
                                "description": chk.get("description", ""),
                                "proves": chk.get("proves", "control"),
                                "status": st_map.get(cv_num, "NO EVIDENCE" if live.get("available") else "MANUAL"),
                            })
                        c_num = (live.get("controls") or {}).get(cid)
                        c_status = st_map.get(c_num, "MANUAL" if not chk_rows else "NO EVIDENCE")
                        eval_rows.append({"id": cid, "title": c.get("title", cid), "status": c_status, "checks": chk_rows})
                    import hashlib as _hl  # noqa: PLC0415
                    if parsed.path == "/v1/compliance/connector":
                        q = parse_qs(parsed.query)
                        tgt = (q.get("target") or ["vanta"])[0]
                        payload = oscal.connector_payload(eval_rows, now_dt, target=tgt, platform={"revision": "live"})
                        payload["live_prometheus_used"] = bool(live.get("available"))
                        payload["payloadSha256"] = _hl.sha256(
                            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
                        ).hexdigest()
                        return self._send(200, payload)
                    oscal_cat = oscal.catalog(raw_ctrl, now_dt, "v1.1")
                    oscal_ssp = oscal.system_security_plan(raw_ctrl, now_dt, "v1.1", platform={"revision": "live"})
                    oscal_res = oscal.assessment_results(eval_rows, now_dt, "v1.1", platform={"revision": "live"})
                    pack = {
                        "schema": f"OSCAL-{oscal.OSCAL_VERSION}",
                        "generated_at": cp.iso(None),
                        "live_prometheus_used": bool(live.get("available")),
                        "catalog": oscal_cat["catalog"],
                        "system-security-plan": oscal_ssp["system-security-plan"],
                        "assessment-results": oscal_res["assessment-results"],
                    }
                    pack["packSha256"] = _hl.sha256(
                        json.dumps(pack, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    ).hexdigest()
                    return self._send(200, pack)
                if parsed.path == "/v1/apps/import" and method == "POST":
                    import re as _re  # noqa: PLC0415
                    body = self._read_json()
                    fmt = str(body.get("format") or "procfile").lower()
                    content = str(body.get("content") or "").strip()
                    if not content:
                        raise ValueError("Manifest 'content' is required")
                    app_name = _re.sub(r"[^a-z0-9-]+", "-", str(body.get("name") or "imported-app").lower()).strip("-") or "imported-app"
                    addons = []
                    secret_keys = []
                    processes = {}
                    port = 8080
                    secret_toks = ("SECRET", "PASSWORD", "TOKEN", "PRIVATE_KEY", "API_KEY", "DATABASE_URL", "REDIS_URL")
                    addon_aliases = {"postgres": "postgres", "postgresql": "postgres", "redis": "valkey", "valkey": "valkey", "s3": "bucket", "minio": "bucket", "garage": "bucket", "kafka": "kafka", "clickhouse": "clickhouse"}
                    if fmt == "app-json":
                        doc = json.loads(content)
                        app_name = _re.sub(r"[^a-z0-9-]+", "-", str(doc.get("name") or app_name).lower()).strip("-") or app_name
                        for a in (doc.get("addons") or []):
                            an = str(a.get("plan") if isinstance(a, dict) else a).lower()
                            for k, v in addon_aliases.items():
                                if k in an and v not in addons:
                                    addons.append(v)
                        for ek in (doc.get("env") or {}).keys():
                            if any(tok in ek.upper() for tok in secret_toks):
                                secret_keys.append(ek.upper())
                    elif fmt == "compose":
                        for line in content.splitlines():
                            low = line.strip().lower()
                            if low.startswith("image:"):
                                for k, v in addon_aliases.items():
                                    if k in low and v not in addons:
                                        addons.append(v)
                            m_port = _re.search(r"(\d{2,5}):(\d{2,5})", low)
                            if m_port:
                                port = int(m_port.group(2))
                            for tok in secret_toks:
                                m_env = _re.search(r"\b([A-Z][A-Z0-9_]*)\b", line)
                                if m_env and tok in m_env.group(1) and m_env.group(1) not in secret_keys:
                                    secret_keys.append(m_env.group(1))
                    else:
                        for line in content.splitlines():
                            s = line.strip()
                            if not s or s.startswith("#") or ":" not in s:
                                continue
                            pname, pcmd = s.split(":", 1)
                            processes[pname.strip()] = pcmd.strip()
                    contract_lines = [
                        "schemaVersion: 1",
                        f"name: {app_name}",
                        f"port: {port}",
                        "exposure: public",
                        "environments: [int, uat, prod]",
                    ]
                    if addons:
                        contract_lines.append(f"addons: [{', '.join(sorted(addons))}]")
                    if processes:
                        contract_lines.append("processes:")
                        for pk, pv in processes.items():
                            contract_lines.append(f"  {pk}: \"{pv}\"")
                    copy_hints = {
                        "postgres": 'pg_dump --format=custom "$SOURCE_DATABASE_URL" | pg_restore --no-owner --dbname "$TARGET_DATABASE_URL"',
                        "valkey": 'valkey-cli --rdb dump.rdb && valkey-cli -u "$TARGET_VALKEY_URL" --pipe < dump.rdb',
                        "bucket": "rclone sync source-s3:$SOURCE_BUCKET swirl-s3:$TARGET_BUCKET --checksum",
                        "kafka": "kafka-mirror-maker --consumer.config source.properties --producer.config target.properties",
                        "clickhouse": "clickhouse-client --query \"BACKUP DATABASE app TO S3('$TARGET_S3_URI')\"",
                    }
                    return self._send(200, {
                        "name": app_name,
                        "source_format": fmt,
                        "mapped_addons": sorted(addons),
                        "vault_secret_keys": sorted(set(secret_keys)),
                        "processes": processes,
                        "swirl_app_yaml": "\n".join(contract_lines) + "\n",
                        "data_migration_commands": {a: copy_hints[a] for a in sorted(addons) if a in copy_hints},
                    })
                if parsed.path == "/v1/observability/cluster" and method == "GET":
                    return self._send(200, _fetch_cluster_observability())
                if parsed.path == "/v1/ai/openai/models" and method == "GET":
                    cat_doc = _load_bundle_json("ai-models.json", "config/ai-models.yaml")
                    gw = cloud_ai_gateway.SovereignAiGateway(catalogue=cat_doc.get("models") or [])
                    return self._send(200, gw.list_models())
                if parsed.path == "/v1/ai/openai/chat/completions" and method == "POST":
                    body = self._read_json()
                    cat_doc = _load_bundle_json("ai-models.json", "config/ai-models.yaml")
                    gw = cloud_ai_gateway.SovereignAiGateway(catalogue=cat_doc.get("models") or [])
                    try:
                        resp = gw.chat_completions(
                            plane.conn, body,
                            org_id=str(principal.get("org_id") or body.get("org_id") or "swirl"),
                            project_id=str(principal.get("project_id") or body.get("project_id") or "core"),
                            actor=actor,
                        )
                        return self._send(200, resp)
                    except cloud_ai_gateway.AiGatewayPolicyError as exc:
                        return self._send(403, {"error": str(exc)})
                    except cloud_ai_gateway.AiBackendError as exc:
                        return self._send(502, {"error": str(exc)})
                if parsed.path == "/v1/ai/openai/embeddings" and method == "POST":
                    body = self._read_json()
                    cat_doc = _load_bundle_json("ai-models.json", "config/ai-models.yaml")
                    gw = cloud_ai_gateway.SovereignAiGateway(catalogue=cat_doc.get("models") or [])
                    try:
                        resp = gw.embeddings(
                            plane.conn, body,
                            org_id=str(principal.get("org_id") or body.get("org_id") or "swirl"),
                            project_id=str(principal.get("project_id") or body.get("project_id") or "core"),
                            actor=actor,
                        )
                        return self._send(200, resp)
                    except cloud_ai_gateway.AiGatewayPolicyError as exc:
                        return self._send(403, {"error": str(exc)})
                    except cloud_ai_gateway.AiBackendError as exc:
                        return self._send(502, {"error": str(exc)})
                if parsed.path == "/v1/catalog/packages" and method == "GET":
                    return self._send(200, {"items": cloud_catalog_packages.list_packages(plane.conn)})
                if parsed.path == "/v1/catalog/packages" and method == "POST":
                    if principal.get("org_id"):
                        raise cp.AuthorizationError("Project-scoped API keys cannot register global catalog packages")
                    plane._enforce(actor, role, "host.enroll", "platform", "platform", allowed_actions=allowed_actions)
                    body = self._read_json()
                    try:
                        pkg = cloud_catalog_packages.register_package(plane.conn, body, actor=actor)
                        return self._send(201, {"package": pkg})
                    except cloud_catalog_packages.CatalogPackageError as exc:
                        return self._send(400, {"error": str(exc)})
                if parsed.path == "/v1/ai/usage" and method == "GET":
                    return self._send(200, cloud_ai_gateway.summarize_usage(
                        plane.conn,
                        org_id=principal.get("org_id"),
                        project_id=principal.get("project_id"),
                    ))
                if parsed.path == "/v1/ai/gateway/simulate" and method == "POST":
                    body = self._read_json()
                    cat_doc = _load_bundle_json("ai-models.json", "config/ai-models.yaml")
                    rc_rates = cloud_rate_card.metering_rates(plane.conn)
                    models = []
                    for m in (cat_doc.get("models") or []):
                        models.append(ai_gateway_policy.register_model(
                            model_id=m["id"],
                            provider=m.get("publisher", "Swirl Local"),
                            hosting="local",
                            region="eu-west-1",
                            licence=m.get("licence", "Apache-2.0"),
                            gpai_code_signatory=bool((m.get("aiAct") or {}).get("gpaiTransparencyReady")),
                            eur_per_1m_input_tokens=rc_rates["aiInputPer1MTokens"],
                            eur_per_1m_output_tokens=rc_rates["aiOutputPer1MTokens"],
                        ))
                    models.append(ai_gateway_policy.register_model(
                        model_id="external-non-eu-llm",
                        provider="Non-EU Vendor",
                        hosting="non-eu-external",
                        region="us-east-1",
                        licence="Proprietary",
                        eur_per_1m_input_tokens=2.50,
                        eur_per_1m_output_tokens=10.00,
                    ))
                    gw = ai_gateway_policy.SovereignAiGateway(models)
                    try:
                        res = gw.authorize_and_meter(
                            project=body.get("project") or "core",
                            actor=actor,
                            model_id=body["model_id"],
                            data_class=body.get("data_class", "internal"),
                            use_case=body.get("use_case", "code-assistant"),
                            prompt_tokens=_strict_int(body, "prompt_tokens", 1200),
                            completion_tokens=_strict_int(body, "completion_tokens", 400),
                            monthly_budget_eur=_strict_float(body, "monthly_budget_eur", 50.0),
                            oversight_owner=body.get("oversight_owner") or None,
                            risk_assessment_ref=body.get("risk_assessment_ref") or None,
                            allow_non_eu_public=_strict_bool(body, "allow_non_eu_public", False),
                        )
                    except ai_gateway_policy.AiGatewayPolicyError as exc:
                        raise cp.AuthorizationError(str(exc)) from exc
                    res["currency"] = cloud_rate_card.currency(plane.conn)
                    return self._send(200, res)
                if parsed.path == "/v1/finops/bill-quote" and method == "POST":
                    if cloud_bill_quote is None:
                        raise cp.NotFoundError("cloud-bill-quote module unavailable")
                    body = self._read_json()
                    rows = body.get("rows")
                    if rows is None:
                        csv_text = str(body.get("csv_text") or "").strip()
                        if not csv_text:
                            raise ValueError("Provide either 'csv_text' or 'rows' list")
                        rows = list(csv.DictReader(io.StringIO(csv_text)))
                    usd_rate = _strict_float(body, "usd_to_eur", 0.90)
                    base_cat = cloud_sizes.load_catalogue(plane.catalog_path)
                    eff_cat = {
                        "priceDate": base_cat["priceDate"],
                        "catalog": cloud_rate_card.effective_sizes(plane.conn, plane.catalog_path),
                    }
                    return self._send(200, cloud_bill_quote.quote_bill_rows(
                        rows,
                        usd_to_eur=usd_rate,
                        catalog_path=plane.catalog_path,
                        catalog=eff_cat,
                        currency=cloud_rate_card.currency(plane.conn),
                    ))
                if parsed.path == "/v1/finops/office-hours/simulate" and method == "POST":
                    body = self._read_json()
                    sched = office_hours.define_schedule(
                        name=body.get("name") or "eu-office-hours",
                        timezone_name=body.get("timezone") or "Europe/Paris",
                        weekdays=tuple(int(d) for d in (body.get("weekdays") or [0, 1, 2, 3, 4])),
                        start_hour=_strict_int(body, "start_hour", 8),
                        end_hour=_strict_int(body, "end_hour", 19),
                        holidays=body.get("holidays") or [],
                    )
                    workloads = body.get("workloads") or [
                        {"name": "storefront-int", "env": "int", "base_replicas": 2, "vcpu_per_replica": 1.0, "memory_mib_per_replica": 2048},
                        {"name": "storefront-uat", "env": "uat", "base_replicas": 2, "vcpu_per_replica": 2.0, "memory_mib_per_replica": 4096},
                        {"name": "storefront-prod", "env": "prod", "base_replicas": 3, "vcpu_per_replica": 2.0, "memory_mib_per_replica": 4096},
                    ]
                    at_raw = body.get("at_utc")
                    at_dt = datetime.fromisoformat(str(at_raw).replace("Z", "+00:00")) if at_raw else datetime.now(timezone.utc)
                    decisions = office_hours.evaluate_workload_scaling(workloads, sched, at_utc=at_dt)
                    reclaim = office_hours.estimate_monthly_reclaimed_capacity(workloads, sched)
                    return self._send(200, {
                        "schedule": sched,
                        "evaluated_at_utc": at_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "within_office_hours": office_hours.is_within_office_hours(sched, at_dt),
                        "decisions": decisions,
                        "reclaimed_monthly": reclaim,
                    })
                if parsed.path == "/v1/migrations/vmware/plan" and method == "POST":
                    if import_vmware is None:
                        raise cp.NotFoundError("import-vmware module unavailable")
                    body = self._read_json()
                    raw_vms = body.get("vms")
                    if raw_vms is None:
                        csv_text = str(body.get("csv_text") or "").strip()
                        if not csv_text:
                            raise ValueError("Provide either 'csv_text' or 'vms' list")
                        raw_vms = [r for r in csv.DictReader(io.StringIO(csv_text)) if any((v or "").strip() for v in r.values())]
                    norm_vms = [import_vmware._normalize_vm(v) for v in raw_vms]
                    org_id = str(body.get("org_id") or principal.get("org_id") or "migration")
                    project_id = str(body.get("project_id") or principal.get("project_id") or "prod")
                    if principal.get("org_id") and (
                        principal["org_id"] != org_id
                        or (principal.get("project_id") and principal["project_id"] != project_id)
                    ):
                        raise cp.AuthorizationError("API key is scoped to another organization/project")
                    ns = str(body.get("namespace") or cozystack_driver.tenant_namespace(org_id, project_id))
                    plan = import_vmware.plan_vmware_migration(
                        norm_vms,
                        namespace=ns,
                        catalog_path=plane.catalog_path,
                        vm_sizes=cloud_rate_card.effective_sizes(plane.conn, plane.catalog_path, "vm"),
                        vol_sizes=cloud_rate_card.effective_sizes(plane.conn, plane.catalog_path, "volume"),
                        currency=cloud_rate_card.currency(plane.conn),
                        include_manifests=True,
                        vcenter_url=body.get("vcenter_url") or None,
                        vcenter_secret_ref=body.get("vcenter_secret_ref") or None,
                        vcenter_thumbprint=body.get("vcenter_thumbprint") or None,
                        storage_class=str(body.get("storage_class") or "longhorn"),
                    )
                    all_docs = []
                    for docs in (plan.pop("manifests", {}) or {}).values():
                        all_docs.extend(docs)
                    plan["yaml"] = "---\n".join(cozystack_driver._dump_doc(d) for d in all_docs)
                    applied_live = False
                    if body.get("apply"):
                        plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
                        if plan.get("blockers"):
                            return self._send(409, {"error": "Cannot apply VMware migration while blockers remain", "blockers": plan["blockers"]})
                        if not isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver):
                            return self._send(400, {"error": "Live VMware CDI/KubeVirt migration apply requires --driver kubectl"})
                        quota_info = plane.get_quota(org_id, project_id)
                        plane.driver.apply_tenant_manifests(
                            org_id, project_id, all_docs,
                            required_apis=("kubevirt.io/v1", "cdi.kubevirt.io/v1beta1"),
                            quota=quota_info.get("limits"),
                        )
                        plane._record_audit(
                            actor, role, "vmware.migration.apply", org_id, project_id, f"vmware-{len(norm_vms)}-vms",
                            None, {"vms": len(norm_vms), "manifests": len(all_docs), "namespace": ns},
                            "allowed", "VMware CDI DataVolume and KubeVirt VM migration manifests reconciled live", None,
                        )
                        plane.conn.commit()
                        applied_live = True
                    plan["applied"] = applied_live
                    plan["applied_count"] = len(all_docs) if applied_live else 0
                    return self._send(200, plan)
                if parsed.path == "/v1/apps/preview-contract" and method == "POST":
                    body = self._read_json()
                    app_name = str(body.get("name") or "").strip().lower()
                    if not app_name or not all(ch.isalnum() or ch == "-" for ch in app_name):
                        raise ValueError("Application name must be a lowercase slug (letters, digits, hyphens)")
                    rt_cat = _load_bundle_json("runtime-support.json", "config/runtime-support.yaml")
                    runtimes = rt_cat.get("runtimes") or {}
                    runtime_key = str(body.get("runtime") or "nodejs")
                    if runtime_key not in runtimes:
                        raise ValueError(f"Unsupported runtime {runtime_key!r}")
                    rt = runtimes[runtime_key]
                    version = str(body.get("version") or rt.get("defaultVersion") or "")
                    ver_meta = (rt.get("versions") or {}).get(version) or {}
                    eol_date = str(ver_meta.get("eolDate") or "")
                    today_str = cp.utcnow().strftime("%Y-%m-%d")
                    eol_status = "supported"
                    if eol_date and eol_date < today_str:
                        eol_status = "eol"
                    port = _strict_int(body, "port", rt.get("defaultPort") or 8080)
                    health_path = str(body.get("health_path") or rt.get("defaultHealthPath") or "/healthz")
                    repo_url = str(body.get("repository") or f"https://gitlab.example.com/{app_name}/{app_name}.git")
                    addons = [str(a) for a in (body.get("addons") or []) if a in ("postgres", "valkey", "s3", "keycloak-sso")]
                    envs = [str(e) for e in (body.get("environments") or ["int", "uat", "prod"]) if e]
                    contract_lines = [
                        "# Declarative Swirl Cloud application contract (swirl-app.yaml)",
                        "schemaVersion: 2",
                        f"name: {app_name}",
                        f"repository: {repo_url}",
                        "runtime:",
                        f"  name: {runtime_key}",
                        f"  version: \"{version}\"",
                        f"  buildpack: {rt.get('buildpack', '')}",
                        "service:",
                        f"  port: {port}",
                        f"  healthPath: {health_path}",
                        f"environments: [{', '.join(envs)}]",
                    ]
                    if addons:
                        contract_lines.append(f"addons: [{', '.join(addons)}]")
                    ci_yaml = "\n".join([
                        "include:",
                        "  - project: platform/swirl-cloud",
                        "    file:",
                        "      - ci/swirl-app-v2.gitlab-ci.yml",
                        "      - ci/security.gitlab-ci.yml",
                        "variables:",
                        f"  SWIRL_APP_NAME: \"{app_name}\"",
                        f"  SWIRL_RUNTIME: \"{runtime_key}:{version}\"",
                    ])
                    return self._send(200, {
                        "name": app_name,
                        "runtime": runtime_key,
                        "version": version,
                        "eol_date": eol_date,
                        "eol_status": eol_status,
                        "swirl_app_yaml": "\n".join(contract_lines) + "\n",
                        "gitlab_ci_yaml": ci_yaml + "\n",
                    })
                if parsed.path == "/v1/directory":
                    if method == "GET":
                        return self._send(200, plane.list_directory(
                            org_id=principal.get("org_id"),
                            project_id=principal.get("project_id"),
                            actor=actor, role=role, allowed_actions=allowed_actions,
                        ))
                    if method == "POST":
                        body = self._read_json()
                        target_org = body["org_id"]
                        target_proj = body["project_id"]
                        if principal.get("org_id") and (
                            principal["org_id"] != target_org
                            or (principal.get("project_id") and principal["project_id"] != target_proj)
                        ):
                            raise cp.AuthorizationError("API key is scoped to another organization/project")
                        proj = plane.upsert_project(
                            target_org, target_proj,
                            display_name=body.get("display_name"),
                            description=body.get("description", ""),
                            environment=body.get("environment", "dev"),
                            default_region=body.get("default_region", "eu-west-1"),
                            actor=actor, role=role, allowed_actions=allowed_actions,
                        )
                        return self._send(201, {"project": proj})
                if len(parts) >= 2 and parts[0] == "v1" and parts[1] == "hosts":
                    if len(parts) == 2 and method == "GET":
                        query = parse_qs(parsed.query)
                        region = query.get("region", [None])[0]
                        return self._send(200, {"items": plane.list_hosts(region=region, actor=actor, role=role, allowed_actions=allowed_actions)})
                    if principal.get("org_id"):
                        raise cp.AuthorizationError("Project-scoped API keys cannot manage platform hypervisor hosts")
                    if len(parts) == 2 and method == "POST":
                        body = self._read_json()
                        host = plane.enroll_host(
                            name=body["name"], region=body.get("region", "eu-west-1"),
                            zone=body.get("zone", "a"), arch=body.get("arch", "x86_64"),
                            total_vcpu=body["total_vcpu"], total_memory_mib=body["total_memory_mib"],
                            total_disk_gib=body["total_disk_gib"], total_gpus=body.get("total_gpus", 0),
                            actor=actor, role=role, allowed_actions=allowed_actions,
                        )
                        return self._send(201, {"host": host})
                    if len(parts) == 4 and parts[3] == "drain" and method == "POST":
                        return self._send(200, plane.drain_host(parts[2], actor=actor, role=role, allowed_actions=allowed_actions))
                    if len(parts) == 4 and parts[3] == "retire" and method == "POST":
                        return self._send(200, plane.retire_host(parts[2], actor=actor, role=role, allowed_actions=allowed_actions))
                if len(parts) == 3 and parts[0] == "v1" and parts[1] == "fleet":
                    if principal.get("org_id"):
                        raise cp.AuthorizationError("Project-scoped API keys cannot access partner fleet telemetry")
                    if parts[2] == "heartbeats" and method == "POST":
                        plane._enforce(actor, role, "host.enroll", "platform", "platform", allowed_actions=allowed_actions)
                        body = self._read_json()
                        return self._send(201, {"installation": cloud_fleet.record_heartbeat(plane, body)})
                    if parts[2] == "health" and method == "GET":
                        plane._enforce(actor, role, "host.list", "platform", "platform", allowed_actions=allowed_actions)
                        query = parse_qs(parsed.query)
                        partner_id = query.get("partner_id", [""])[0]
                        if not partner_id:
                            raise ValueError("partner_id query parameter is required")
                        return self._send(200, cloud_fleet.fleet_health_report(plane, partner_id=partner_id))
                if len(parts) == 5 and parts[0] == "v1" and parts[1] == "orgs" and parts[3] == "jml" and parts[4] == "plan" and method == "POST":
                    target_org = parts[2]
                    if principal.get("org_id") and principal["org_id"] != target_org:
                        raise cp.AuthorizationError("API key is scoped to another organization")
                    plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
                    body = self._read_json()
                    ev_type = str(body.get("event") or "joiner").lower()
                    emp = {"employee_id": body.get("employee_id") or "EMP-100", "email": body["email"]}
                    if ev_type == "joiner":
                        plan = jml_lifecycle.plan_joiner(emp, role=body.get("role", "engineer"))
                    elif ev_type == "mover":
                        plan = jml_lifecycle.plan_mover(emp, old_role=body["old_role"], new_role=body["new_role"])
                    elif ev_type == "leaver":
                        plan = jml_lifecycle.plan_leaver(
                            emp,
                            owned_projects=body.get("owned_projects") or [],
                            owned_files=body.get("owned_files") or [],
                            successor_email=body.get("successor_email"),
                            active_sessions=_strict_int(body, "active_sessions", 0),
                            active_api_keys=body.get("active_api_keys") or [],
                            active_ssh_certs=body.get("active_ssh_certs") or [],
                        )
                    else:
                        raise ValueError("event must be 'joiner', 'mover', or 'leaver'")
                    return self._send(200, plan)
                if len(parts) == 5 and parts[0] == "v1" and parts[1] == "orgs" and parts[3] == "data-act" and parts[4] == "exit" and method == "POST":
                    target_org = parts[2]
                    if principal.get("org_id") and principal["org_id"] != target_org:
                        raise cp.AuthorizationError("API key is scoped to another organization")
                    plane._enforce(actor, role, "resource.list", target_org, "platform", allowed_actions=allowed_actions)
                    body = self._read_json()
                    eff_raw = body.get("effective_date")
                    eff_date = date.fromisoformat(str(eff_raw)) if eff_raw else datetime.now(timezone.utc).date()
                    schedule = data_act_exit.validate_and_render_switching_schedule(
                        org_id=target_org,
                        notice_days=_strict_int(body, "notice_days", 30),
                        transition_days=_strict_int(body, "transition_days", 30),
                        extended_transition_reason=body.get("extended_transition_reason"),
                        post_exit_retrieval_days=_strict_int(body, "post_exit_retrieval_days", 30),
                        switching_fee_eur=_strict_float(body, "switching_fee_eur", 0.0),
                        egress_fee_eur=_strict_float(body, "egress_fee_eur", 0.0),
                        effective_date=eff_date,
                    )
                    proj_filter = body.get("project_id")
                    scoped_proj = principal.get("project_id")
                    if scoped_proj and proj_filter and proj_filter != scoped_proj:
                        raise cp.AuthorizationError("API key is scoped to another project")
                    directory = plane.list_directory(org_id=target_org, project_id=scoped_proj, actor=actor, role=role)
                    projects = []
                    for o in directory.get("organizations") or []:
                        if o["org_id"] == target_org:
                            projects = [p["project_id"] for p in o.get("projects") or []]
                    if scoped_proj:
                        projects = [scoped_proj]
                    elif proj_filter and proj_filter not in projects:
                        projects.append(proj_filter)
                    exported_resources = []
                    hcl_blocks = []
                    for pid in projects:
                        res_list = plane.list_resources(target_org, pid, actor=actor, role=role)
                        exported_resources.extend(res_list)
                        if res_list:
                            hcl_blocks.append(f"# --- Project: {target_org}/{pid} ---\n" + cloud_tofu.render_opentofu(target_org, pid, res_list))
                    return self._send(200, {
                        "schedule": schedule,
                        "resource_count": len(exported_resources),
                        "resources": exported_resources,
                        "opentofu_hcl": "\n\n".join(hcl_blocks),
                    })
                if len(parts) == 5 and parts[0] == "v1" and parts[1] == "orgs" and parts[3] == "data-act" and parts[4] == "exit-bundle" and method == "POST":
                    target_org = parts[2]
                    if principal.get("org_id") and principal["org_id"] != target_org:
                        raise cp.AuthorizationError("API key is scoped to another organization")
                    if role not in ("owner", "admin"):
                        raise cp.AuthorizationError(f"Role {role!r} cannot export signed org exit bundles; owner or admin required")
                    plane._enforce(actor, role, "resource.list", target_org, "platform", allowed_actions=allowed_actions)
                    plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
                    body = self._read_json()
                    eff_raw = body.get("effective_date")
                    eff_date = date.fromisoformat(str(eff_raw)) if eff_raw else datetime.now(timezone.utc).date()
                    schedule = data_act_exit.validate_and_render_switching_schedule(
                        org_id=target_org,
                        notice_days=_strict_int(body, "notice_days", 30),
                        transition_days=_strict_int(body, "transition_days", 30),
                        extended_transition_reason=body.get("extended_transition_reason"),
                        post_exit_retrieval_days=_strict_int(body, "post_exit_retrieval_days", 30),
                        switching_fee_eur=_strict_float(body, "switching_fee_eur", 0.0),
                        egress_fee_eur=_strict_float(body, "egress_fee_eur", 0.0),
                        effective_date=eff_date,
                    )
                    proj_filter = body.get("project_id")
                    scoped_proj = principal.get("project_id")
                    if scoped_proj and proj_filter and proj_filter != scoped_proj:
                        raise cp.AuthorizationError("API key is scoped to another project")
                    directory = plane.list_directory(org_id=target_org, project_id=scoped_proj, actor=actor, role=role)
                    projects = []
                    for o in directory.get("organizations") or []:
                        if o["org_id"] == target_org:
                            projects = [p["project_id"] for p in o.get("projects") or []]
                    if scoped_proj:
                        projects = [scoped_proj]
                    elif proj_filter and proj_filter not in projects:
                        projects.append(proj_filter)
                    exported_resources = []
                    hcl_blocks = []
                    manifest_docs = []
                    quotas_map = {}
                    for pid in projects:
                        quotas_map[pid] = plane.get_quota(target_org, pid)
                        res_list = plane.list_resources(target_org, pid, actor=actor, role=role)
                        exported_resources.extend(res_list)
                        if res_list:
                            hcl_blocks.append(f"# --- Project: {target_org}/{pid} ---\n" + cloud_tofu.render_opentofu(target_org, pid, res_list))
                            for r in res_list:
                                sz = plane._size_entry(r["kind"], r["size"])
                                for doc in cozystack_driver.render_manifests(r, sz):
                                    manifest_docs.append(cozystack_driver._dump_doc(doc))
                    if scoped_proj:
                        org_events = [
                            dict(r) for r in plane.conn.execute(
                                "SELECT id, timestamp, actor, role, action, org_id, project_id, resource_id, result, reason "
                                "FROM audit_events WHERE org_id=? AND project_id=? ORDER BY timestamp DESC LIMIT 500",
                                (target_org, scoped_proj),
                            ).fetchall()
                        ]
                    else:
                        org_events = [
                            dict(r) for r in plane.conn.execute(
                                "SELECT id, timestamp, actor, role, action, org_id, project_id, resource_id, result, reason "
                                "FROM audit_events WHERE org_id=? ORDER BY timestamp DESC LIMIT 500",
                                (target_org,),
                            ).fetchall()
                        ]
                    tar_bytes, manifest = data_act_exit.build_org_exit_tarball(
                        org_id=target_org,
                        schedule=schedule,
                        projects=projects,
                        resources=exported_resources,
                        opentofu_hcl="\n\n".join(hcl_blocks),
                        manifests_yaml="\n---\n".join(manifest_docs),
                        quotas=quotas_map,
                        rate_card=cloud_rate_card.audit_summary(cloud_rate_card.snapshot(plane.conn, plane.catalog_path)),
                        audit_events=org_events,
                    )
                    plane._record_audit(
                        actor, role, "org.data_act.exit_bundle", target_org, "platform", target_org,
                        None, {"bundleSha256": manifest["bundleSha256"], "resourceCount": manifest["resourceCount"], "bytes": len(tar_bytes)},
                        "allowed", "exported EU Data Act zero-fee portability bundle", None,
                    )
                    plane.conn.commit()
                    safe_org = "".join(c if (c.isalnum() or c in "-_") else "-" for c in target_org).strip("-") or "org"
                    fname = f"swirl-exit-{safe_org}-{eff_date.isoformat()}.tar.gz"
                    return self._send_bytes(
                        200,
                        tar_bytes,
                        content_type="application/gzip",
                        extra_headers={
                            "Content-Disposition": f'attachment; filename="{fname}"',
                            "X-Swirl-Exit-Sha256": manifest["bundleSha256"],
                        },
                    )
                if len(parts) >= 4 and parts[0] == "v1" and parts[1] == "orgs" and parts[3] in ("support-access", "hyok", "auditor-room"):
                    target_org = parts[2]
                    if principal.get("org_id") and principal["org_id"] != target_org:
                        raise cp.AuthorizationError("API key is scoped to another organization")
                    sub = parts[3]
                    if sub == "support-access":
                        if len(parts) == 4 and method == "GET":
                            return self._send(200, {"items": console_governance.list_support_grants(plane, org_id=target_org, actor=actor, role=role, allowed_actions=allowed_actions)})
                        if len(parts) == 4 and method == "POST":
                            if principal.get("project_id"):
                                raise cp.AuthorizationError("Project-scoped API keys cannot manage organization support access grants")
                            body = self._read_json()
                            g = console_governance.request_support_grant(
                                plane, org_id=target_org,
                                vendor_engineer=body["vendor_engineer"],
                                ticket_ref=body["ticket_ref"],
                                scope=body["scope"],
                                ttl_minutes=_strict_int(body, "ttl_minutes", 120),
                                actor=actor, role=role, allowed_actions=allowed_actions,
                            )
                            return self._send(201, {"grant": g})
                        if len(parts) == 6 and parts[5] == "approve" and method == "POST":
                            if principal.get("project_id"):
                                raise cp.AuthorizationError("Project-scoped API keys cannot manage organization support access grants")
                            body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
                            g = console_governance.approve_support_grant(plane, org_id=target_org, grant_id=parts[4], actor=actor, role=role, allowed_actions=allowed_actions)
                            live_rbac = None
                            if k8s_client.available:
                                target_ns = str(body.get("namespace") or "apps-int").strip()
                                try:
                                    live_rbac = k8s_client.create_support_access_rolebinding(
                                        g["id"], target_ns, g["vendor_engineer"],
                                        expires_at=g["expires_at"], ticket_ref=g.get("ticket_ref", ""),
                                    )
                                except live_k8s_ops.LiveK8sError as exc:
                                    live_rbac = {"error": str(exc)}
                            return self._send(200, {"grant": g, "live_rbac": live_rbac})
                        if len(parts) == 6 and parts[5] == "revoke" and method == "POST":
                            if principal.get("project_id"):
                                raise cp.AuthorizationError("Project-scoped API keys cannot manage organization support access grants")
                            g = console_governance.revoke_support_grant(plane, org_id=target_org, grant_id=parts[4], actor=actor, role=role, allowed_actions=allowed_actions)
                            live_rbac_revoked = None
                            if k8s_client.available:
                                try:
                                    live_rbac_revoked = k8s_client.delete_support_access_rolebinding(g["id"])
                                except live_k8s_ops.LiveK8sError as exc:
                                    live_rbac_revoked = {"error": str(exc)}
                            return self._send(200, {"grant": g, "live_rbac_revoked": live_rbac_revoked})
                    if sub == "hyok":
                        if len(parts) == 4 and method == "GET":
                            binding = console_governance.get_hyok_binding(plane, org_id=target_org, actor=actor, role=role, allowed_actions=allowed_actions)
                            live_vk = None
                            if vault_client.available:
                                try:
                                    live_vk = vault_client.get_hyok_transit_key(target_org)
                                except live_vault_ops.LiveVaultError as exc:
                                    live_vk = {"available": True, "error": str(exc)}
                            return self._send(200, {
                                "binding": binding,
                                "live_vault_key": live_vk,
                            })
                        if len(parts) == 4 and method == "PUT":
                            if principal.get("project_id"):
                                raise cp.AuthorizationError("Project-scoped API keys cannot manage organization HYOK KMS bindings")
                            body = self._read_json()
                            b = console_governance.bind_hyok_kms(
                                plane, org_id=target_org,
                                provider_type=body["provider_type"],
                                kms_endpoint=body["kms_endpoint"],
                                key_ref=body["key_ref"],
                                actor=actor, role=role, allowed_actions=allowed_actions,
                            )
                            live_vk = None
                            if vault_client.available:
                                try:
                                    live_vk = vault_client.ensure_hyok_transit_key(target_org)
                                except live_vault_ops.LiveVaultError as exc:
                                    live_vk = {"available": True, "error": str(exc)}
                            return self._send(200, {"binding": b, "live_vault_key": live_vk})
                        if len(parts) == 5 and parts[4] in ("withdraw", "restore") and method == "POST":
                            if principal.get("project_id"):
                                raise cp.AuthorizationError("Project-scoped API keys cannot manage organization HYOK KMS bindings")
                            body = self._read_json()
                            new_st = "withdrawn" if parts[4] == "withdraw" else "active"
                            b = console_governance.set_hyok_status(
                                plane, org_id=target_org, new_status=new_st,
                                reason=body.get("reason", ""), actor=actor, role=role, allowed_actions=allowed_actions,
                            )
                            live_vk = None
                            if vault_client.available:
                                try:
                                    live_vk = (
                                        vault_client.withdraw_hyok_transit_key(target_org)
                                        if parts[4] == "withdraw"
                                        else vault_client.restore_hyok_transit_key(target_org)
                                    )
                                except live_vault_ops.LiveVaultError as exc:
                                    live_vk = {"available": True, "error": str(exc)}
                            return self._send(200, {"binding": b, "live_vault_key": live_vk})
                    if sub == "auditor-room" and len(parts) == 5 and parts[4] == "tokens":
                        if method == "GET":
                            plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
                            return self._send(200, {"items": auditor_room.list_auditor_tokens(plane, org_id=target_org)})
                        if method == "POST":
                            if principal.get("project_id"):
                                raise cp.AuthorizationError("Project-scoped API keys cannot manage organization Auditor's Room tokens")
                            if role not in ("admin", "owner"):
                                raise cp.AuthorizationError("Only organization owners/admins may issue Auditor's Room tokens")
                            plane._enforce(actor, role, "api_key.create", target_org, "platform", allowed_actions=allowed_actions)
                            body = self._read_json()
                            tok = auditor_room.create_auditor_token(
                                plane,
                                org_id=target_org,
                                label=str(body.get("label") or ""),
                                auditor_email=str(body.get("auditor_email") or ""),
                                ttl_days=_strict_int(body, "ttl_days", 14),
                                actor=actor,
                            )
                            plane._record_audit(actor, role, "auditor_room.token.create", target_org, "platform", tok["id"], None, {"label": tok["label"], "auditor_email": tok["auditor_email"], "expires_at": tok["expires_at"]}, "allowed", "issued read-only Auditor's Room token", None)
                            plane.conn.commit()
                            return self._send(201, {"token": tok})
                    if sub == "auditor-room" and len(parts) == 6 and parts[4] == "tokens" and method == "DELETE":
                        if principal.get("project_id"):
                            raise cp.AuthorizationError("Project-scoped API keys cannot manage organization Auditor's Room tokens")
                        if role not in ("admin", "owner"):
                            raise cp.AuthorizationError("Only organization owners/admins may revoke Auditor's Room tokens")
                        plane._enforce(actor, role, "api_key.revoke", target_org, "platform", allowed_actions=allowed_actions)
                        res = auditor_room.revoke_auditor_token(plane, org_id=target_org, token_id=parts[5])
                        plane._record_audit(actor, role, "auditor_room.token.revoke", target_org, "platform", parts[5], None, res, "allowed", "revoked Auditor's Room token", None)
                        plane.conn.commit()
                        return self._send(200, res)
                    if sub == "auditor-room" and len(parts) == 5 and parts[4] == "qa" and method == "GET":
                        plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
                        return self._send(200, {"items": auditor_room.list_qa(plane, org_id=target_org)})
                    if sub == "auditor-room" and len(parts) == 7 and parts[4] == "qa" and parts[6] == "answer" and method == "POST":
                        if principal.get("project_id"):
                            raise cp.AuthorizationError("Project-scoped API keys cannot answer organization Auditor's Room questions")
                        if role not in ("admin", "owner", "operator"):
                            raise cp.AuthorizationError("Only admins/operators may answer Auditor's Room questions")
                        if allowed_actions is not None and "resource.update" not in allowed_actions:
                            raise cp.AuthorizationError("API key allowed_actions does not permit answering Auditor's Room questions")
                        body = self._read_json()
                        ans = auditor_room.answer_question(
                            plane, org_id=target_org, qa_id=parts[5], answer=str(body.get("answer") or ""), answered_by=actor,
                        )
                        plane._record_audit(actor, role, "auditor_room.qa.answer", target_org, "platform", parts[5], None, ans, "allowed", "answered Auditor's Room question", None)
                        plane.conn.commit()
                        return self._send(200, {"qa": ans})
                    if sub == "auditor-room" and len(parts) == 4 and method == "POST":
                        plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
                        body = self._read_json()
                        today_s = datetime.now(timezone.utc).date().isoformat()
                        as_of = str(body.get("as_of") or today_s)
                        next_year = f"{int(as_of[:4]) + 1}-06-01"
                        policies = body.get("policies") or [
                            {"id": "POL-ISP", "title": "Information Security Policy", "version": "2.1", "approved_by": actor, "total_staff": 12, "accepted_staff": 12},
                            {"id": "POL-ACC", "title": "Access Control & MFA Policy", "version": "1.4", "approved_by": actor, "total_staff": 12, "accepted_staff": 12},
                        ]
                        people = body.get("people") or {"leaver_revocation_sla_hours": 4.0, "max_observed_leaver_hours": 1.5, "joiners_trained_pct": 100.0}
                        suppliers = body.get("suppliers") or [
                            {"name": "EU Bare-Metal Datacenter", "data_class": "infrastructure", "certificate": "ISO 27001 + Tier III", "review_due_date": next_year},
                        ]
                        risks = body.get("risks") or [
                            {"id": "RSK-01", "title": "Single-region hardware outage", "owner": actor, "review_due_date": next_year},
                        ]
                        gov = auditor_room.evaluate_governance_registers(
                            as_of=as_of, policies=policies, people=people, suppliers=suppliers, risks=risks,
                        )
                        raw_ctrl = _load_bundle_json("compliance-controls.json", "k8s/files/compliance-controls.yaml")
                        live_comp = _fetch_live_compliance()
                        import hashlib as _hl  # noqa: PLC0415
                        bundle = {
                            "schemaVersion": 1,
                            "org_id": target_org,
                            "generated_at": cp.iso(None),
                            "generated_by": actor,
                            "governance": gov,
                            "control_count": len(raw_ctrl.get("controls") or []),
                            "frameworks": raw_ctrl.get("frameworks") or {},
                            "live_compliance": live_comp,
                        }
                        bundle["manifestSha256"] = _hl.sha256(
                            json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
                        ).hexdigest()
                        return self._send(200, bundle)
                if len(parts) == 4 and parts[0] == "v1" and parts[1] == "orgs":
                    target_org, action = parts[2], parts[3]
                    if principal.get("org_id") and principal["org_id"] != target_org:
                        raise cp.AuthorizationError("API key is scoped to another organization")
                    if action == "transparency-log":
                        if method == "GET":
                            plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
                            return self._send(200, otl.export_customer_log(plane, target_org))
                        if method == "POST":
                            if principal.get("org_id"):
                                raise cp.AuthorizationError("Project-scoped keys cannot write operator transparency entries")
                            plane._enforce(actor, role, "org.suspend", target_org, "platform", allowed_actions=allowed_actions)
                            body = self._read_json()
                            entry = otl.record_operator_action(
                                plane,
                                org_id=target_org,
                                operator=body.get("operator", actor),
                                action=body["action"],
                                target_resource=body["target_resource"],
                                reason_or_ticket=body["reason_or_ticket"],
                                project_id=body.get("project_id", "platform"),
                                host_name=body.get("host_name", "control-plane"),
                                consent_approval_id=body.get("consent_approval_id"),
                                emergency_breakglass=_strict_bool(body, "emergency_breakglass", False),
                            )
                            return self._send(201, {"entry": entry})
                    if action == "quotas" and method == "GET":
                        plane._enforce(actor, role, "quota.read", target_org, "platform", allowed_actions=allowed_actions)
                        return self._send(200, plane.get_org_quota_rollup(target_org))
                    if action == "policy":
                        if method == "GET":
                            plane._enforce(actor, role, "quota.read", target_org, "platform", allowed_actions=allowed_actions)
                            return self._send(200, plane.get_org_order_policy(target_org))
                        if method == "PUT":
                            if principal.get("project_id"):
                                raise cp.AuthorizationError("Project-scoped API keys cannot modify organization spending policies")
                            body = self._read_json()
                            return self._send(200, plane.set_org_order_policy(
                                target_org,
                                monthly_ceiling_eur=body.get("monthly_ceiling_eur"),
                                dual_approval_threshold_eur=body.get("dual_approval_threshold_eur"),
                                actor=actor, role=role, allowed_actions=allowed_actions,
                            ))
                    if method == "POST":
                        if principal.get("org_id"):
                            raise cp.AuthorizationError("Project-scoped API keys cannot perform platform org actions")
                        body = self._read_json()
                        if action == "suspend":
                            return self._send(200, plane.suspend_organization(
                                target_org, reason=body.get("reason", "policy-action"),
                                actor=actor, role=role, allowed_actions=allowed_actions,
                            ))
                        if action == "unsuspend":
                            return self._send(200, plane.unsuspend_organization(
                                target_org, actor=actor, role=role, allowed_actions=allowed_actions,
                            ))
                if len(parts) >= 5 and parts[0] == "v1" and parts[1] == "projects":
                    if dispatch_projects(route_ctx, self, method, parsed, parts, principal):
                        return
                return self._send(404, {"error": "Not found"})
            except (live_k8s_ops.LiveK8sError, live_vault_ops.LiveVaultError, live_keycloak_ops.LiveKeycloakError, live_gitlab_ops.LiveGitLabError) as exc:
                return self._send(exc.status_code, {"error": str(exc)})
            except cozystack_driver.DriverCapabilityError as exc:
                return self._send(503, {"error": str(exc)})
            except cozystack_driver._ApiError as exc:
                return self._send(getattr(exc, "status_code", None) or 502, {"error": str(exc)})
            except (cp.AuthorizationError, PermissionError) as exc:
                return self._send(403, {"error": str(exc)})
            except (cp.QuotaExceededError, cp.ApprovalRequiredError, cloud_placement.CapacityError, cloud_billing.PricePromiseViolationError) as exc:
                return self._send(409, {"error": str(exc)})
            except cp.NotFoundError as exc:
                return self._send(404, {"error": str(exc)})
            except (cp.ControlPlaneError, cloud_sizes.SizeCatalogueError, KeyError, ValueError) as exc:
                return self._send(400, {"error": str(exc)})
            except (BrokenPipeError, ConnectionResetError):
                return
            except Exception:
                traceback.print_exc(file=sys.stderr)
                return self._send(500, {"error": "Internal control-plane error"})

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def do_PUT(self):
            self._dispatch("PUT")

        def do_PATCH(self):
            self._dispatch("PATCH")

        def do_DELETE(self):
            self._dispatch("DELETE")

    return Handler


def start_drift_sweep_worker(plane, *, interval_seconds=300):
    """Run periodic background drift sweeps so Prometheus /v1/metrics stays fresh."""
    stop_event = threading.Event()
    interval = int(interval_seconds or 0)
    if interval <= 0:
        return stop_event

    def _loop():
        while not stop_event.is_set():
            try:
                plane.reconcile_drift(actor="system:drift-sweep", role="owner")
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(f"[drift-sweep] sweep failed: {exc}\n")
                sys.stderr.flush()
            stop_event.wait(interval)

    thread = threading.Thread(target=_loop, name="swirl-drift-sweep", daemon=True)
    thread.start()
    return stop_event


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, help="SQLite database path for durable state")
    parser.add_argument("--catalog", default=str(cloud_sizes.DEFAULT_CATALOG_PATH), help="Path to cloud-sizes.yaml or .json")
    parser.add_argument("--price-history", help="Optional path to price-history.yaml or .json")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--driver", choices=("memory", "kubectl"), default="memory")
    parser.add_argument("--rate-limit", type=int, default=2000, help="Max requests per actor per minute (0 disables)")
    parser.add_argument("--drift-sweep-interval-seconds", type=int, default=300, help="Background drift-sweep cadence in seconds (0 disables)")
    parser.add_argument("--status-sync-interval-seconds", type=int, default=20, help="Background live CRD status & node sync cadence in seconds (0 disables)")
    parser.add_argument("--token-file", help="Optional JSON file mapping bootstrap tokens to actor/role dicts")
    parser.add_argument("--oidc-issuer", help="Optional Keycloak OIDC issuer URL for bearer JWT verification")
    parser.add_argument("--oidc-audience", help="Expected OIDC audience / azp claim for bearer JWT verification")
    parser.add_argument("--oidc-jwks-url", help="Keycloak JWKS endpoint URL")
    parser.add_argument("--oidc-jwks-file", help="Local JWKS JSON file (for air-gapped or test deployments)")
    parser.add_argument("--console-dir", help="Optional directory with static Web Console assets served at /console/")
    parser.add_argument("--docs-dir", help="Optional directory holding split docs/catalogues JSON (cloud-control-plane-docs)")
    parser.add_argument("--prometheus-url", help="Optional in-cluster Prometheus base URL for read-only compliance proof metrics")
    parser.add_argument("--alertmanager-url", help="Optional in-cluster Alertmanager base URL for live silence management")
    parser.add_argument(
        "--trust-forward-auth",
        action="store_true",
        help="Trust Traefik OAuth2-Proxy X-Auth-Request-* identity headers (enable ONLY behind in-cluster Traefik NetworkPolicy)",
    )
    args = parser.parse_args()

    tokens = json.loads(Path(args.token_file).read_text()) if args.token_file else {}
    oidc_verifier = None
    if args.oidc_issuer:
        oidc_verifier = cloud_oidc.OidcJwtVerifier(
            issuer=args.oidc_issuer,
            audience=args.oidc_audience or "swirl-cloud-api",
            jwks_url=args.oidc_jwks_url,
            jwks_file=args.oidc_jwks_file,
        )
    driver = cozystack_driver.KubectlCozystackDriver() if args.driver == "kubectl" else cozystack_driver.InMemoryCozystackDriver()
    db_target = os.environ.get("CLOUD_CONTROL_PLANE_DB_URL", "").strip() or args.db
    plane = cp.CloudControlPlane(db_target, driver=driver, catalog_path=args.catalog)
    limiter = RateLimiter(max_requests=args.rate_limit, window_seconds=60.0)
    retry_stop = live_webhook_worker.start_retry_worker(plane, interval_seconds=30)
    drift_stop = start_drift_sweep_worker(plane, interval_seconds=args.drift_sweep_interval_seconds)
    sync_state: dict = {}
    status_sync_stop = cloud_status_sync.start_status_sync_worker(
        plane, interval_seconds=args.status_sync_interval_seconds, state_holder=sync_state,
    )
    server = ThreadingHTTPServer(
        (args.bind, args.port),
        make_handler(
            plane,
            tokens,
            rate_limiter=limiter,
            oidc_verifier=oidc_verifier,
            console_dir=args.console_dir,
            docs_dir=args.docs_dir,
            prometheus_url=args.prometheus_url,
            alertmanager_url=args.alertmanager_url,
            trust_forward_auth=args.trust_forward_auth,
            price_history_path=args.price_history,
            sync_state=sync_state,
        ),
    )

    def _graceful_stop(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _graceful_stop)
    signal.signal(signal.SIGINT, _graceful_stop)
    try:
        server.serve_forever()
    finally:
        status_sync_stop.set()
        drift_stop.set()
        retry_stop.set()
        server.server_close()
        plane.close()


if __name__ == "__main__":
    main()
