#!/usr/bin/env python3
"""Versioned /v1 HTTP REST API for the Swirl Cloud control plane (ADR 0043).

Binds to 127.0.0.1 by default. Authenticates requests via bearer/header token
identities mapped into the single policy decision point (cloud_control_plane.authorize),
supports Idempotency-Key headers, and publishes its OpenAPI 3.1 document at /v1/openapi.json.
"""

import argparse
import functools
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import math
import os
from pathlib import Path
import signal
import sys
import threading
import time
import traceback
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import urlopen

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
import auditor_room  # noqa: E402
import cloud_billing  # noqa: E402
import cloud_console_session  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cloud_fleet  # noqa: E402
import cloud_oidc  # noqa: E402
import cloud_placement  # noqa: E402
import cloud_rate_card  # noqa: E402
import cloud_sizes  # noqa: E402
import cloud_status_sync  # noqa: E402
import cozystack_driver  # noqa: E402
import live_gitlab_ops  # noqa: E402
import live_k8s_ops  # noqa: E402
import live_keycloak_ops  # noqa: E402
import live_vault_ops  # noqa: E402
import live_webhook_worker  # noqa: E402
import partner_branding  # noqa: E402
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
    dispatch_orgs,
    dispatch_platform_routes,
    dispatch_projects,
    dispatch_public_routes,
    openapi_spec,
    prom_val,
)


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


class RateLimiter:
    """Thread-safe per-actor sliding window rate limiter with bounded key eviction."""

    def __init__(self, max_requests=300, window_seconds=60.0, max_keys=2048):
        self.max_requests = max_requests
        self.window_seconds = float(window_seconds)
        self.max_keys = max(16, int(max_keys))
        self._lock = threading.Lock()
        self._hits = {}

    def _evict_if_full(self, actor, cutoff):
        if len(self._hits) < self.max_keys or actor in self._hits:
            return
        for k in [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]:
            del self._hits[k]
        if len(self._hits) >= self.max_keys:
            oldest_key = min(self._hits, key=lambda k: self._hits[k][-1] if self._hits[k] else 0.0)
            del self._hits[oldest_key]

    def allow(self, actor, now=None):
        if self.max_requests <= 0:
            return True, 0
        ts = time.monotonic() if now is None else float(now)
        cutoff = ts - self.window_seconds
        with self._lock:
            self._evict_if_full(actor, cutoff)
            bucket = [t for t in self._hits.get(actor, []) if t > cutoff]
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(bucket[0] + self.window_seconds - ts) + 1)
                self._hits[actor] = bucket
                return False, retry_after
            bucket.append(ts)
            self._hits[actor] = bucket
            return True, 0


# Shared strict JSON helpers, milestone constants, and openapi_spec are re-exported from cloud_api.


def _load_compressed_json(base_name: str, search_dirs, exts=(".gz", "")):
    for ext in exts:
        fname = f"{base_name}{ext}"
        for base_dir in search_dirs:
            if base_dir is None:
                continue
            cand = base_dir / fname
            if not cand.is_file():
                continue
            if ext == ".xz":
                import lzma as _lzma  # noqa: PLC0415
                return json.loads(_lzma.decompress(cand.read_bytes()).decode("utf-8"))
            if ext == ".gz":
                return json.loads(gzip.decompress(cand.read_bytes()).decode("utf-8"))
            return json.loads(cand.read_text(encoding="utf-8"))
    return None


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


def _normalize_route_key(method_s: str, path_s: str) -> str:
    segs = [s for s in path_s.split("/") if s]
    out = []
    for idx, seg in enumerate(segs):
        if idx >= 3 and (seg.isdigit() or len(seg) > 28 or (idx >= 4 and segs[2] in ("pods", "workloads", "configmaps", "externalsecrets", "cronjobs"))):
            out.append("{id}")
        else:
            out.append(seg)
    return f"{method_s} /{'/'.join(out)}"


def _query_prom_instant(prom_base: str, expr: str):
    if not prom_base:
        return None
    url = f"{prom_base}/api/v1/query?{urlencode({'query': expr})}"
    with urlopen(url, timeout=3) as resp:
        payload = _read_http_json(resp)
        if payload.get("status") != "success":
            return None
        return (payload.get("data") or {}).get("result") or []


def _query_prom_range(prom_base: str, expr: str, minutes=60, step=300):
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


def _fetch_cluster_observability(prom_base: str):
    if not prom_base:
        return {"available": False, "reason": "prometheus_url not configured"}
    try:
        def _scalar(expr):
            rows = _query_prom_instant(prom_base, expr) or []
            if not rows:
                return None
            try:
                fv = prom_val(rows[0])
            except (TypeError, ValueError, KeyError, IndexError):
                return None
            return round(fv, 2) if math.isfinite(fv) else None

        cpu_q = '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)'
        mem_q = '(1 - (avg(node_memory_MemAvailable_bytes) / avg(node_memory_MemTotal_bytes))) * 100'
        firing = [
            {"name": (r.get("metric") or {}).get("alertname", "unknown"), "severity": (r.get("metric") or {}).get("severity", "info")}
            for r in (_query_prom_instant(prom_base, 'ALERTS{alertstate="firing"}') or [])
        ]
        argocd_apps = sorted(
            [
                {
                    "name": (r.get("metric") or {}).get("name", "unknown"),
                    "sync_status": (r.get("metric") or {}).get("sync_status", "Unknown"),
                    "health_status": (r.get("metric") or {}).get("health_status", "Unknown"),
                    "dest_namespace": (r.get("metric") or {}).get("dest_namespace", ""),
                }
                for r in (_query_prom_instant(prom_base, "argocd_app_info") or [])
            ],
            key=lambda x: x["name"],
        )
        return {
            "available": True, "checked_at": cp.iso(None),
            "cpu_pct": _scalar(cpu_q), "memory_pct": _scalar(mem_q),
            "targets_up": int(_scalar("count(up == 1)") or 0),
            "targets_down": int(_scalar("count(up == 0) or vector(0)") or 0),
            "firing_alerts": firing, "argocd_apps": argocd_apps,
            "cpu_series": _query_prom_range(prom_base, cpu_q, minutes=60, step=300),
            "memory_series": _query_prom_range(prom_base, mem_q, minutes=60, step=300),
        }
    except Exception as exc:
        return {"available": False, "reason": str(exc)}


def _query_compliance_frameworks(prom_base: str) -> dict:
    frameworks = {}
    for metric, key in (
        ("swirl_cloud_compliance_framework_passing_ratio", "passing_ratio"),
        ("swirl_cloud_compliance_framework_proof_ratio", "proof_ratio"),
    ):
        for r in _query_prom_instant(prom_base, metric) or []:
            fw = (r.get("metric") or {}).get("framework")
            if fw:
                frameworks.setdefault(fw, {})[key] = round(prom_val(r), 4)
    return frameworks


def _fetch_live_compliance(prom_base: str):
    if not prom_base:
        return {"available": False, "reason": "prometheus_url not configured", "frameworks": {}, "controls": {}, "checks": {}}
    try:
        frameworks = _query_compliance_frameworks(prom_base)
        controls = {
            cid: int(prom_val(r))
            for r in (_query_prom_instant(prom_base, "swirl_cloud_compliance_control_status") or [])
            if (cid := (r.get("metric") or {}).get("control"))
        }
        checks = {
            f"{m['control']}:{m['check']}": int(prom_val(r))
            for r in (_query_prom_instant(prom_base, "swirl_cloud_compliance_check_status") or [])
            if (m := r.get("metric") or {}) and m.get("control") and m.get("check")
        }
        return {"available": True, "checked_at": cp.iso(None), "frameworks": frameworks, "controls": controls, "checks": checks}
    except Exception as exc:
        return {"available": False, "reason": str(exc), "frameworks": {}, "controls": {}, "checks": {}}


def _load_sync_bundle_module():
    spec = importlib.util.spec_from_file_location("_sync_bundle", ROOT / "scripts/sync-cloud-control-plane-bundle.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_bundle_json(search_dirs, json_name, fallback_yaml_rel=None):
    loaded = _load_compressed_json(json_name, search_dirs, exts=(".gz", ""))
    if loaded is not None:
        return loaded
    if fallback_yaml_rel:
        fb = ROOT / fallback_yaml_rel
        if fb.is_file():
            try:
                import yaml as _yaml  # noqa: PLC0415
                return _yaml.safe_load(fb.read_text(encoding="utf-8"))
            except ImportError:
                pass
    return {}


def _load_help_docs(search_dirs):
    loaded = _load_compressed_json("help-docs.json", search_dirs, exts=(".xz", ".gz", ""))
    if loaded is not None:
        return loaded
    if (ROOT / "docs/help/sections.yaml").is_file():
        try:
            return _load_sync_bundle_module().compile_help_docs(ROOT)
        except Exception:
            return {"sections": [], "articles": []}
    return {"sections": [], "articles": []}


def _load_module_catalog(search_dirs):
    loaded = _load_compressed_json("module-catalog.json", search_dirs, exts=(".gz", ""))
    if loaded is not None:
        return loaded
    if (ROOT / "scripts/lib/module_catalog.py").is_file():
        try:
            return _load_sync_bundle_module().compile_module_catalog(ROOT)
        except Exception:
            return {"modules": [], "summary": {}}
    return {"modules": [], "summary": {}}


_CONSOLE_FILES = {
    "index.html": "text/html; charset=utf-8",
    "console.css": "text/css; charset=utf-8",
    "console.js": "application/javascript; charset=utf-8",
}


class _CloudApiHandler(BaseHTTPRequestHandler):
    _route_ctx = None
    _limiter = None
    _tokens = None
    _oidc_verifier = None
    _trust_forward_auth = False
    _sync_state = None
    _console_root = None
    _console_asset_cache = None

    def log_message(self, format, *args):
        return

    def _record_api_stats(self, code: int, saved: int, lat_ms: float) -> None:
        ctx = self._route_ctx
        rkey = getattr(self, "_req_route", "")
        with ctx.api_stats_lock:
            ctx.api_stats["requests"] += 1
            if 200 <= code < 300:
                ctx.api_stats["ok2xx"] += 1
            elif 400 <= code < 500:
                ctx.api_stats["err4xx"] += 1
            elif code >= 500:
                ctx.api_stats["err5xx"] += 1
            ctx.api_stats["gzipSavedBytes"] += max(0, saved)
            if rkey and (rkey in ctx.api_stats["routes"] or len(ctx.api_stats["routes"]) < 200):
                rec = ctx.api_stats["routes"].setdefault(rkey, {"count": 0, "errors": 0, "samples": []})
                rec["count"] += 1
                if code >= 400:
                    rec["errors"] += 1
                rec["samples"].append(lat_ms)
                if len(rec["samples"]) > 50:
                    del rec["samples"][:-50]

    def _send(self, code, payload, *, extra_headers=None):
        raw_body = json.dumps(payload, sort_keys=True).encode("utf-8")
        ae = (self.headers.get("Accept-Encoding") or "").lower()
        use_gzip = len(raw_body) >= 1024 and "gzip" in ae
        body = gzip.compress(raw_body, compresslevel=5) if use_gzip else raw_body
        saved = (len(raw_body) - len(body)) if use_gzip else 0
        lat_ms = round((time.monotonic() - getattr(self, "_req_t0", time.monotonic())) * 1000.0, 1)
        self._record_api_stats(code, saved, lat_ms)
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

    def _auth_forward_headers(self):
        if not self._trust_forward_auth:
            return None
        user = (self.headers.get("X-Auth-Request-User") or self.headers.get("X-Auth-Request-Email") or "").strip()
        if not user:
            return None
        raw_groups = self.headers.get("X-Auth-Request-Groups") or ""
        groups = {g.strip().lstrip("/") for g in raw_groups.split(",") if g.strip()}
        for grp, role in (("platform-admins", "admin"), ("access-cloud-console", "developer")):
            if grp in groups:
                return {"actor": user, "role": role, "org_id": None, "project_id": None, "auth_mode": "forward-auth"}
        return None

    def _auth_oidc_token(self, token, parts):
        try:
            claims = self._oidc_verifier.verify_jwt(token)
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

    def _auth(self, parts):
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return self._auth_forward_headers()
        token = header[len("Bearer "):].strip()
        if token in self._tokens:
            return {**self._tokens[token], "auth_mode": "token"}
        if self._oidc_verifier is not None and token.count(".") == 2:
            return self._auth_oidc_token(token, parts)
        key_principal = self._route_ctx.plane.authenticate_api_key(token)
        if key_principal is not None:
            key_principal["auth_mode"] = "api-key"
        return key_principal

    def _load_cached_console_asset(self, filename, target):
        st = target.stat()
        cache_key = (filename, st.st_mtime_ns, st.st_size)
        cached = self._console_asset_cache.get(filename)
        if cached is None or cached[0] != cache_key:
            raw_bytes = target.read_bytes()
            etag = f'"{hashlib.sha256(raw_bytes).hexdigest()[:16]}"'
            gz_bytes = gzip.compress(raw_bytes, compresslevel=6)
            cached = (cache_key, raw_bytes, gz_bytes, etag)
            self._console_asset_cache[filename] = cached
        return cached[1], cached[2], cached[3]

    def _send_304_not_modified(self, ctx, etag):
        with ctx.api_stats_lock:
            ctx.api_stats["cache304"] += 1
        self.send_response(304)
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Vary", "Accept-Encoding")
        self._finish_response()

    def _send_console_asset(self, filename):
        console_root = self._console_root
        if console_root is None or filename not in _CONSOLE_FILES:
            return self._send(404, {"error": "Not found"})
        target = (console_root / filename).resolve()
        if target.parent != console_root or not target.is_file():
            return self._send(404, {"error": "Not found"})
        raw_bytes, gz_bytes, etag = self._load_cached_console_asset(filename, target)
        ctx = self._route_ctx
        inm = (self.headers.get("If-None-Match") or "").strip()
        if inm and any(tok.strip().removeprefix("W/") == etag for tok in inm.split(",")):
            return self._send_304_not_modified(ctx, etag)
        ae = (self.headers.get("Accept-Encoding") or "").lower()
        use_gzip = "gzip" in ae and len(gz_bytes) < len(raw_bytes)
        body = gz_bytes if use_gzip else raw_bytes
        if use_gzip:
            with ctx.api_stats_lock:
                ctx.api_stats["gzipSavedBytes"] += max(0, len(raw_bytes) - len(gz_bytes))
        self.send_response(200)
        self.send_header("Content-Type", _CONSOLE_FILES[filename])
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

    def _check_public_rate_limit(self, scope):
        client_ip = (self.client_address[0] if self.client_address else "unknown")
        allowed_pub, retry_pub = self._limiter.allow(f"pub:{scope}:{client_ip}")
        if not allowed_pub:
            self._send(429, {"error": "Rate limit exceeded"}, extra_headers={"Retry-After": retry_pub})
            return False
        return True

    def _handle_fleet_heartbeat(self):
        if not self._check_public_rate_limit("fleet-heartbeat"):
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
                self._route_ctx.plane, installation_id=inst_id, raw_body=raw_body, signature_header=sig_hdr,
            )
            return self._send(200, {"accepted": True, "installation": rec})
        except PermissionError as exc:
            return self._send(401, {"error": str(exc)})
        except (cloud_fleet.FleetError, ValueError) as exc:
            return self._send(400, {"error": str(exc)})

    def _validate_vm_console_ws_upgrade(self, parsed, protocol, k8s_client):
        qs_map = parse_qs(parsed.query)
        if "ticket" in qs_map or "token" in qs_map:
            self._send(
                400,
                {"error": "Console tickets must never be passed in URL query parameters; use X-Swirl-Console-Ticket or Sec-WebSocket-Protocol"},
            )
            return None
        if protocol not in cloud_console_session.ALLOWED_PROTOCOLS:
            self._send(400, {"error": f"Unsupported console protocol {protocol!r}; expected serial or vnc"})
            return None
        upgrade_hdr = (self.headers.get("Upgrade") or "").lower()
        ws_key = (self.headers.get("Sec-WebSocket-Key") or "").strip()
        if "websocket" not in upgrade_hdr or not ws_key:
            self._send(426, {"error": "WebSocket upgrade required (Upgrade: websocket and Sec-WebSocket-Key)"})
            return None
        origin_hdr = (self.headers.get("Origin") or "").strip()
        if origin_hdr and not _ws_origin_allowed(
            origin_hdr,
            self.headers.get("Host") or "",
            (self.headers.get("X-Forwarded-Host") or "") if self._trust_forward_auth else "",
        ):
            self._send(403, {"error": "Cross-origin WebSocket upgrade refused"})
            return None
        ticket, echo_proto = cloud_console_session.extract_console_ticket(self.headers)
        if not ticket:
            self._send(401, {"error": "Missing single-use console ticket (X-Swirl-Console-Ticket or Sec-WebSocket-Protocol)"})
            return None
        if k8s_client._ws_subresource_opener is None and not (k8s_client.api_base and k8s_client._token):
            self._send(
                503,
                {"error": "Live KubeVirt console WebSocket proxy requires an in-cluster Kubernetes API connection and KubeVirt operator (--driver kubectl)"},
            )
            return None
        return ws_key, ticket, echo_proto

    @staticmethod
    def _close_vm_console_session_safe(plane, session, upstream_sock, close_reason):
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

    def _handle_vm_console_ws(self, parsed, parts):
        if not self._check_public_rate_limit("vm-console"):
            return
        plane = self._route_ctx.plane
        k8s_client = self._route_ctx.k8s_client
        resource_id, protocol = parts[2], parts[4]
        validated = self._validate_vm_console_ws_upgrade(parsed, protocol, k8s_client)
        if validated is None:
            return
        ws_key, ticket, echo_proto = validated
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
            self._close_vm_console_session_safe(plane, session, upstream_sock, close_reason)

    def _handle_auditor_portal(self, method, parts):
        if not self._check_public_rate_limit("auditor-portal"):
            return
        ctx = self._route_ctx
        tok_meta = auditor_room.verify_auditor_token(ctx.plane, parts[2])
        if not tok_meta:
            return self._send(401, {"error": "Invalid, expired, or revoked Auditor's Room token"})
        if len(parts) == 3 and method == "GET":
            raw_ctrl = ctx.load_bundle_json("compliance-controls.json", "k8s/files/compliance-controls.yaml")
            return self._send(200, {
                "read_only": True,
                "org_id": tok_meta["org_id"],
                "label": tok_meta["label"],
                "auditor_email": tok_meta["auditor_email"],
                "expires_at": tok_meta["expires_at"],
                "frameworks": raw_ctrl.get("frameworks") or {},
                "controls_count": len(raw_ctrl.get("controls") or []),
                "live_compliance": ctx.fetch_live_compliance(),
                "qa": auditor_room.list_qa(ctx.plane, org_id=tok_meta["org_id"]),
            })
        if len(parts) == 4 and parts[3] == "questions" and method == "POST":
            try:
                body = self._read_json()
                q = auditor_room.add_question(
                    ctx.plane,
                    org_id=tok_meta["org_id"],
                    token_id=tok_meta["id"],
                    asked_by=tok_meta["auditor_email"],
                    question=str(body.get("question") or ""),
                )
                return self._send(201, {"question": q})
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
        return self._send(404, {"error": "Not found"})

    def _handle_rate_card_route(self, method, principal) -> bool:
        plane = self._route_ctx.plane
        actor, role = principal["actor"], principal["role"]
        if method == "GET":
            return self._send(200, cloud_rate_card.snapshot(plane.conn, plane.catalog_path))
        if principal.get("org_id"):
            raise cp.AuthorizationError("Project-scoped API keys cannot modify the platform rate card")
        if role not in ("owner", "admin"):
            raise cp.AuthorizationError(f"Role {role!r} cannot change the rate card; owner or admin required")
        plane._enforce(actor, role, "org_policy.set", "platform", "pricing", allowed_actions=principal.get("allowed_actions"))
        if method == "PUT":
            before, after = cloud_rate_card.apply_changes(plane.conn, plane.catalog_path, self._read_json(), actor=actor)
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

    def _handle_drift_status_route(self, plane, principal, drv_name) -> bool:
        if principal.get("org_id"):
            raise cp.AuthorizationError("Project-scoped API keys cannot read cluster-wide drift status")
        plane._enforce(principal["actor"], principal["role"], "host.list", "platform", "platform", allowed_actions=principal.get("allowed_actions"))
        snap = plane.last_drift_status()
        if snap is None:
            try:
                plane.reconcile_drift(actor="system:drift-sweep", role="owner")
                snap = plane.last_drift_status()
            except Exception as exc:  # noqa: BLE001
                return self._send(200, {"driver": drv_name, "available": False, "reason": str(exc)[:240]})
        return self._send(200, {"driver": drv_name, "available": True, **(snap or {})})

    def _handle_platform_sync_or_drift_route(self, method, path, principal, live_driver, drv_name) -> bool:
        plane = self._route_ctx.plane
        actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
        if path == "/v1/drift/status" and method == "GET":
            return self._handle_drift_status_route(plane, principal, drv_name)
        if path == "/v1/sync/status" and method == "GET":
            if principal.get("org_id"):
                raise cp.AuthorizationError("Project-scoped API keys cannot read cluster-wide sync status")
            plane._enforce(actor, role, "host.list", "platform", "platform", allowed_actions=allowed_actions)
            return self._send(200, {"driver": drv_name, "supported": live_driver, **(self._sync_state or {})})
        if path == "/v1/sync/run" and method == "POST":
            if principal.get("org_id"):
                raise cp.AuthorizationError("Project-scoped API keys cannot trigger cluster-wide sync")
            plane._enforce(actor, role, "host.enroll", "platform", "platform", allowed_actions=allowed_actions)
            res_s = cloud_status_sync.sync_resources_once(plane)
            node_s = cloud_status_sync.sync_nodes_once(plane)
            if self._sync_state is not None:
                self._sync_state["resources"] = res_s
                self._sync_state["nodes"] = node_s
            return self._send(200, {"driver": drv_name, "resources": res_s, "nodes": node_s})
        return False

    def _handle_module_plan_route(self, ctx, path) -> bool:
        if path == "/v1/catalog/modules/plan-install":
            body = self._read_json()
            plan = _plan_module_install(
                ctx.load_module_catalog(),
                str(body.get("module") or "").strip(),
                installed=_strict_str_set(body, "installed", []),
                available_ram_mib=_strict_int(body, "available_ram_mib", 8192),
                managed_saas=_strict_bool(body, "managed_saas", False),
            )
            self._send(200, {"plan": plan})
            return True
        if path == "/v1/catalog/modules/plan-uninstall":
            body = self._read_json()
            plan = _plan_module_uninstall(
                ctx.load_module_catalog(),
                str(body.get("module") or "").strip(),
                installed=_strict_str_set(body, "installed", []),
                data_retention=str(body.get("data_retention") or "").strip(),
                confirm_slug=str(body.get("confirm_slug") or "").strip(),
            )
            self._send(200, {"plan": plan})
            return True
        return False

    def _handle_core_authenticated_route(self, method, parsed, principal) -> bool:
        ctx = self._route_ctx
        plane = ctx.plane
        actor = principal["actor"]
        role = principal["role"]
        path = parsed.path
        live_driver = isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver)
        drv_name = "kubectl" if live_driver else "memory"
        if method == "POST" and self._handle_module_plan_route(ctx, path):
            return True
        if path == "/v1/me" and method == "GET":
            return self._send(200, {
                "actor": actor,
                "role": role,
                "org_id": principal.get("org_id"),
                "project_id": principal.get("project_id"),
                "auth_mode": principal.get("auth_mode", "token"),
                "driver": drv_name,
                "db_backend": getattr(plane, "db_backend", "sqlite"),
                "live_k8s": ctx.k8s_client.available,
                "live_vault": ctx.vault_client.available,
                "live_keycloak": ctx.kc_client.available,
                "live_gitlab": ctx.gl_client.available,
                "api_version": "1.2.0",
                "capabilities": [
                    "directory", "images", "tofu", "recycle-bin", "vm-rebuild",
                    "postgres-pitr", "snapshots", "peerings", "approvals",
                    "freezes", "keys", "hosts", "drains", "transparency-log",
                    "live-k8s-ops", "live-pod-logs", "live-argocd-sync", "live-backups",
                    "live-vault-secrets", "live-webhooks", "live-keycloak-iam", "live-gitlab-mr",
                ],
            })
        if path == "/v1/driver/capabilities" and method == "GET":
            try:
                kinds = plane.driver.capabilities()
            # Discovery failure is reported, not fatal.
            except Exception as exc:  # noqa: BLE001
                return self._send(200, {"driver": drv_name, "available": False, "reason": str(exc)[:240], "kinds": {}})
            return self._send(200, {"driver": drv_name, "available": True, "kinds": kinds})
        if self._handle_platform_sync_or_drift_route(method, path, principal, live_driver, drv_name):
            return True
        if path == "/v1/pricing/rate-card" and method in ("GET", "PUT", "DELETE"):
            return self._handle_rate_card_route(method, principal)
        return False

    def _try_send_console_get(self, method, path) -> bool:
        if self._console_root is None or method != "GET":
            return False
        if path in ("/console", "/console/", "/console/docs", "/console/docs/") or path.startswith("/console/docs/"):
            self._send_console_asset("index.html")
            return True
        if path.startswith("/console/"):
            self._send_console_asset(path[len("/console/"):])
            return True
        return False

    def _dispatch_unauthenticated(self, ctx, method, parsed, parts) -> bool:
        if self._try_send_console_get(method, parsed.path):
            return True
        if parsed.path == "/v1/health" and method == "GET":
            self._send(200, {"status": "ok"})
            return True
        if parsed.path == "/v1/branding" and method == "GET":
            self._send(200, partner_branding.get_runtime_branding(ctx.plane))
            return True
        if parsed.path == "/v1/fleet/heartbeat" and method == "POST":
            self._handle_fleet_heartbeat()
            return True
        if len(parts) == 5 and parts[0] == "v1" and parts[1] == "vms" and parts[3] == "console" and method == "GET":
            self._handle_vm_console_ws(parsed, parts)
            return True
        if len(parts) >= 3 and parts[0] == "v1" and parts[1] == "auditor-portal":
            self._handle_auditor_portal(method, parts)
            return True
        return dispatch_public_routes(ctx, self, method, parsed, parts)

    def _dispatch_authenticated_route(self, ctx, method, parsed, parts, principal):
        if self._handle_core_authenticated_route(method, parsed, principal):
            return
        if len(parts) >= 3 and parts[0] == "v1" and parts[1] == "live" and dispatch_live(ctx, self, method, parsed, parts, principal):
            return
        if dispatch_platform_routes(ctx, self, method, parsed, parts, principal):
            return
        if len(parts) >= 4 and parts[0] == "v1" and parts[1] == "orgs" and dispatch_orgs(ctx, self, method, parsed, parts, principal):
            return
        if len(parts) >= 5 and parts[0] == "v1" and parts[1] == "projects" and dispatch_projects(ctx, self, method, parsed, parts, principal):
            return
        return self._send(404, {"error": "Not found"})

    def _handle_dispatch_error(self, exc):
        if isinstance(exc, (live_k8s_ops.LiveK8sError, live_vault_ops.LiveVaultError, live_keycloak_ops.LiveKeycloakError, live_gitlab_ops.LiveGitLabError)):
            return self._send(exc.status_code, {"error": str(exc)})
        if isinstance(exc, cozystack_driver._ApiError):
            return self._send(getattr(exc, "status_code", None) or 502, {"error": str(exc)})
        if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
            return None
        for exc_types, status_code in (
            (cozystack_driver.DriverCapabilityError, 503),
            ((cp.AuthorizationError, PermissionError), 403),
            ((cp.QuotaExceededError, cp.ApprovalRequiredError, cloud_placement.CapacityError, cloud_billing.PricePromiseViolationError), 409),
            (cp.NotFoundError, 404),
            ((cp.ControlPlaneError, cloud_sizes.SizeCatalogueError, KeyError, ValueError), 400),
        ):
            if isinstance(exc, exc_types):
                return self._send(status_code, {"error": str(exc)})
        traceback.print_exc(file=sys.stderr)
        return self._send(500, {"error": "Internal control-plane error"})

    def _dispatch(self, method):
        ctx = self._route_ctx
        parsed = urlparse(self.path)
        self._req_t0 = time.monotonic()
        self._req_route = _normalize_route_key(method, parsed.path)
        parts = [p for p in parsed.path.split("/") if p]
        if self._dispatch_unauthenticated(ctx, method, parsed, parts):
            return

        try:
            principal = self._auth(parts)
        except cp.AuthorizationError as exc:
            return self._send(403, {"error": str(exc)})
        if principal is None:
            return self._send(401, {"error": "Unauthorized"})
        allowed, retry_after = self._limiter.allow(principal["actor"])
        if not allowed:
            return self._send(429, {"error": "Rate limit exceeded"}, extra_headers={"Retry-After": retry_after})

        try:
            return self._dispatch_authenticated_route(ctx, method, parsed, parts, principal)
        except Exception as exc:
            return self._handle_dispatch_error(exc)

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


def _resolve_live_clients(live_k8s, live_vault, live_keycloak, live_gitlab):
    return (
        live_k8s if live_k8s is not None else live_k8s_ops.LiveK8sClient(),
        live_vault if live_vault is not None else live_vault_ops.LiveVaultClient(),
        live_keycloak if live_keycloak is not None else live_keycloak_ops.LiveKeycloakClient(),
        live_gitlab if live_gitlab is not None else live_gitlab_ops.LiveGitLabClient(),
    )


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
    k8s_client, vault_client, kc_client, gl_client = _resolve_live_clients(live_k8s, live_vault, live_keycloak, live_gitlab)
    bundle_dirs = (docs_root, Path(plane.catalog_path).parent)
    api_stats = {
        "requests": 0,
        "ok2xx": 0,
        "err4xx": 0,
        "err5xx": 0,
        "gzipSavedBytes": 0,
        "cache304": 0,
        "routes": {},
    }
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
        api_started_at=time.time(),
        api_stats=api_stats,
        api_stats_lock=threading.Lock(),
        query_prom_instant=functools.partial(_query_prom_instant, prom_base),
        fetch_live_compliance=functools.partial(_fetch_live_compliance, prom_base),
        load_bundle_json=functools.partial(_load_bundle_json, bundle_dirs),
        load_module_catalog=functools.partial(_load_module_catalog, bundle_dirs),
        root_dir=ROOT,
        cloud_bill_quote=cloud_bill_quote,
        import_vmware=import_vmware,
        fetch_cluster_observability=functools.partial(_fetch_cluster_observability, prom_base),
        load_help_docs=functools.partial(_load_help_docs, bundle_dirs),
        price_history_path=price_history_path,
    )
    return type(
        "Handler",
        (_CloudApiHandler,),
        {
            "_route_ctx": route_ctx,
            "_limiter": limiter,
            "_tokens": tokens,
            "_oidc_verifier": oidc_verifier,
            "_trust_forward_auth": bool(trust_forward_auth),
            "_sync_state": sync_state,
            "_console_root": console_root,
            "_console_asset_cache": {},
        },
    )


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


def _build_cloud_api_parser() -> argparse.ArgumentParser:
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
    return parser


def main():
    args = _build_cloud_api_parser().parse_args()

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
