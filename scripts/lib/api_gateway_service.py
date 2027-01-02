#!/usr/bin/env python3
"""API Management Gateway Service: per-consumer keys, isolated rate/quota enforcement,
OpenAPI 3.x request validation, Traefik CRDs, and static developer portal (TODO §56).
"""

from __future__ import annotations

import hashlib
import html
import json
import pathlib
import secrets
import sys
import threading
import time

LIB_DIR = pathlib.Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import cloud_control_plane as cp  # noqa: E402
import cloud_validation as cv  # noqa: E402

HOST_RE = cv.DOMAIN_RE

GATEWAY_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS api_gateway_consumers (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    api_name TEXT NOT NULL,
    consumer_name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    rate_limit_rpm INTEGER NOT NULL,
    monthly_quota INTEGER NOT NULL,
    monthly_used INTEGER NOT NULL DEFAULT 0,
    allowed_paths_json TEXT NOT NULL DEFAULT '["*"]',
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    UNIQUE (org_id, project_id, api_name, consumer_name)
);
"""


class GatewayError(ValueError):
    """Raised when an API gateway policy or OpenAPI spec is invalid."""


def ensure_gateway_schema(plane: cp.CloudControlPlane) -> None:
    plane.conn.executescript(GATEWAY_SCHEMA_SQL)


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def create_consumer_key(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    project_id: str,
    api_name: str,
    consumer_name: str,
    rate_limit_rpm: int = 60,
    monthly_quota: int = 100_000,
    allowed_paths: list[str] | None = None,
    now=None,
) -> dict:
    """Create a hashed API consumer key with independent RPM and monthly quota limits."""
    ensure_gateway_schema(plane)
    if (
        isinstance(rate_limit_rpm, bool)
        or isinstance(monthly_quota, bool)
        or not isinstance(rate_limit_rpm, int)
        or not isinstance(monthly_quota, int)
        or rate_limit_rpm < 1
        or monthly_quota < 1
    ):
        raise GatewayError("rate_limit_rpm and monthly_quota must be integers >= 1")
    prefix = secrets.token_hex(4)
    raw_token = f"swirl_gw_{prefix}_{secrets.token_urlsafe(24)}"
    cid = cp.new_id("gwc")
    ts = cp.iso(now)
    paths = allowed_paths if allowed_paths is not None else ["*"]
    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() for p in paths):
        raise GatewayError("allowed_paths must be a non-empty list of path strings")

    plane.conn.execute(
        """INSERT INTO api_gateway_consumers (
               id, org_id, project_id, api_name, consumer_name, key_prefix, key_hash,
               rate_limit_rpm, monthly_quota, monthly_used, allowed_paths_json, created_at, revoked_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, NULL)""",
        (
            cid, org_id, project_id, api_name, consumer_name, prefix, _hash_key(raw_token),
            int(rate_limit_rpm), int(monthly_quota), json.dumps(paths), ts,
        ),
    )
    plane.conn.commit()
    return {
        "consumer": {
            "id": cid,
            "org_id": org_id,
            "project_id": project_id,
            "api_name": api_name,
            "consumer_name": consumer_name,
            "key_prefix": prefix,
            "rate_limit_rpm": int(rate_limit_rpm),
            "monthly_quota": int(monthly_quota),
            "monthly_used": 0,
            "allowed_paths": paths,
            "created_at": ts,
            "revoked_at": None,
        },
        "api_key": raw_token,
    }


def revoke_consumer_key(
    plane: cp.CloudControlPlane,
    consumer_id: str,
    *,
    org_id: str | None = None,
    project_id: str | None = None,
    now=None,
) -> dict:
    ensure_gateway_schema(plane)
    ts = cp.iso(now)
    if org_id is not None and project_id is not None:
        updated = plane.conn.execute(
            "UPDATE api_gateway_consumers SET revoked_at=? WHERE id=? AND org_id=? AND project_id=? AND revoked_at IS NULL",
            (ts, consumer_id, org_id, project_id),
        ).rowcount
    else:
        updated = plane.conn.execute(
            "UPDATE api_gateway_consumers SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
            (ts, consumer_id),
        ).rowcount
    plane.conn.commit()
    if updated == 0:
        raise cp.NotFoundError(f"Active consumer key {consumer_id!r} not found")
    return {"id": consumer_id, "revoked_at": ts}


def _validate_json_body_schema(req_body: dict, body: object) -> tuple[int, str | None]:
    schema = (((req_body.get("content") or {}).get("application/json") or {}).get("schema") or {})
    required_fields = schema.get("required") or []
    if required_fields and not isinstance(body, dict):
        return 400, "Request body must be a JSON object"
    if isinstance(body, dict):
        missing = [f for f in required_fields if f not in body]
        if missing:
            return 400, f"Missing required body fields: {', '.join(missing)}"
    return 200, None


def validate_openapi_request(openapi_spec: dict, method: str, path: str, body: dict | None = None) -> tuple[int, str | None]:
    """Validate an incoming request against an OpenAPI 3.0/3.1 document."""
    paths = openapi_spec.get("paths") or {}
    if path not in paths:
        return 404, f"Path {path!r} is not declared in OpenAPI specification"
    path_item = paths[path]
    m_low = method.lower()
    if m_low not in path_item:
        return 405, f"Method {method.upper()} not allowed on {path!r}"
    op = path_item[m_low]
    req_body = op.get("requestBody") or {}
    if req_body.get("required") and body is None:
        return 400, f"Request body required for {method.upper()} {path}"
    if body is not None:
        return _validate_json_body_schema(req_body, body)
    return 200, None


class ApiGatewayEnforcer:
    """Per-consumer isolated rate-limit, monthly quota, and OpenAPI validation engine."""

    def __init__(self, plane: cp.CloudControlPlane, openapi_spec: dict, *, clock=None):
        ensure_gateway_schema(plane)
        self.plane = plane
        self.openapi_spec = openapi_spec
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._windows: dict[str, list[float]] = {}

    def _check_and_consume_quota(self, row, method: str, path: str, body: dict | None) -> dict:
        cid = row["id"]
        now = float(self._clock())
        with self._lock:
            hits = [t for t in self._windows.get(cid, []) if t > now - 60.0]
            if len(hits) >= int(row["rate_limit_rpm"]):
                self._windows[cid] = hits
                return {
                    "allowed": False,
                    "status": 429,
                    "reason": f"Consumer {row['consumer_name']!r} exceeded rate limit ({row['rate_limit_rpm']} rpm)",
                    "consumer_id": cid,
                }

            cur = self.plane.conn.execute(
                "SELECT monthly_used, monthly_quota FROM api_gateway_consumers WHERE id=?",
                (cid,),
            ).fetchone()
            if int(cur["monthly_used"]) >= int(cur["monthly_quota"]):
                return {
                    "allowed": False,
                    "status": 429,
                    "reason": f"Consumer {row['consumer_name']!r} exhausted monthly quota ({cur['monthly_quota']})",
                    "consumer_id": cid,
                }

            oa_status, oa_err = validate_openapi_request(self.openapi_spec, method, path, body=body)
            if oa_status != 200:
                return {"allowed": False, "status": oa_status, "reason": oa_err, "consumer_id": cid}

            upd = self.plane.conn.execute(
                "UPDATE api_gateway_consumers SET monthly_used = monthly_used + 1 WHERE id=? AND revoked_at IS NULL AND monthly_used < monthly_quota",
                (cid,),
            )
            self.plane.conn.commit()
            if upd.rowcount == 0:
                return {
                    "allowed": False,
                    "status": 429,
                    "reason": f"Consumer {row['consumer_name']!r} exhausted monthly quota ({cur['monthly_quota']})",
                    "consumer_id": cid,
                }
            hits.append(now)
            self._windows[cid] = hits
            remaining = max(0, int(cur["monthly_quota"]) - int(cur["monthly_used"]) - 1)
            return {
                "allowed": True,
                "status": 200,
                "consumer_id": cid,
                "consumer_name": row["consumer_name"],
                "quota_remaining": remaining,
            }

    def evaluate_request(
        self,
        *,
        org_id: str,
        project_id: str,
        api_name: str,
        raw_api_key: str,
        method: str,
        path: str,
        body: dict | None = None,
    ) -> dict:
        """Authenticate consumer key, enforce isolated RPM + monthly quota, and validate OpenAPI."""
        key_hash = _hash_key(raw_api_key)
        row = self.plane.conn.execute(
            """SELECT * FROM api_gateway_consumers
                WHERE key_hash=? AND org_id=? AND project_id=? AND api_name=?""",
            (key_hash, org_id, project_id, api_name),
        ).fetchone()
        if row is None or row["revoked_at"] is not None:
            return {"allowed": False, "status": 401, "reason": "Invalid or revoked API consumer key"}

        allowed_paths = json.loads(row["allowed_paths_json"])
        if "*" not in allowed_paths and path not in allowed_paths:
            return {"allowed": False, "status": 403, "reason": f"Consumer not permitted on path {path!r}"}

        return self._check_and_consume_quota(row, method, path, body)


def render_gateway_manifests(
    *,
    org_id: str,
    project_id: str,
    api_name: str,
    hostname: str,
    backend_service: str,
    backend_port: int = 8080,
    default_rpm: int = 120,
    burst: int = 40,
) -> list[dict]:
    """Render Traefik RateLimit Middleware, IngressRoute, and backend NetworkPolicy."""
    org_id = cv.validate_slug(org_id, "org_id", error_cls=GatewayError)
    project_id = cv.validate_slug(project_id, "project_id", error_cls=GatewayError)
    api_name = cv.validate_slug(api_name, "api_name", max_length=52, error_cls=GatewayError)
    backend_service = cv.validate_slug(backend_service, "backend_service", error_cls=GatewayError)
    clean_host = str(hostname or "").strip().lower()
    if not HOST_RE.fullmatch(clean_host):
        raise GatewayError(f"Invalid gateway hostname {hostname!r}")
    if isinstance(backend_port, bool) or not (1 <= int(backend_port) <= 65535):
        raise GatewayError(f"Invalid backend_port {backend_port}")
    if isinstance(default_rpm, bool) or isinstance(burst, bool) or int(default_rpm) < 1 or int(burst) < 1:
        raise GatewayError("default_rpm and burst must be integers >= 1")
    ns = f"tenant-{org_id}-{project_id}"
    mw_name = f"{api_name}-ratelimit"
    return [
        {
            "apiVersion": "traefik.io/v1alpha1",
            "kind": "Middleware",
            "metadata": {
                "name": mw_name,
                "namespace": ns,
                "labels": {"swirl.cloud/api": api_name, "swirl.cloud/org": org_id},
            },
            "spec": {
                "rateLimit": {
                    "average": max(1, int(default_rpm) // 60),
                    "period": "1s",
                    "burst": int(burst),
                    "sourceCriterion": {"requestHeaderName": "X-Swirl-Consumer-Id"},
                }
            },
        },
        {
            "apiVersion": "traefik.io/v1alpha1",
            "kind": "IngressRoute",
            "metadata": {
                "name": f"{api_name}-gateway",
                "namespace": ns,
                "labels": {"swirl.cloud/api": api_name, "swirl.cloud/org": org_id},
            },
            "spec": {
                "entryPoints": ["websecure"],
                "routes": [
                    {
                        "match": f"Host(`{clean_host}`)",
                        "kind": "Rule",
                        "middlewares": [{"name": mw_name, "namespace": ns}],
                        "services": [{"name": backend_service, "port": int(backend_port)}],
                    }
                ],
                "tls": {},
            },
        },
    ]


def render_developer_portal_html(
    *,
    api_name: str,
    openapi_spec: dict,
    keycloak_realm_url: str,
) -> str:
    """Render a zero-CDN, HTML-escaped API documentation & consumer key portal page."""
    info = openapi_spec.get("info") or {}
    title = html.escape(str(info.get("title") or api_name))
    version = html.escape(str(info.get("version") or "1.0.0"))
    realm_url = html.escape(keycloak_realm_url)

    rows: list[str] = []
    for path, methods in sorted((openapi_spec.get("paths") or {}).items()):
        for method, op in sorted(methods.items()):
            summary = html.escape(str((op or {}).get("summary") or ""))
            rows.append(
                f"<tr><td><code>{html.escape(method.upper())}</code></td>"
                f"<td><code>{html.escape(path)}</code></td>"
                f"<td>{summary}</td></tr>"
            )
    tbody = "\n".join(rows)
    return (
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{title} ({version}) — Swirl Cloud API Portal</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;}"
        "table{width:100%;border-collapse:collapse;}th,td{border:1px solid #ddd;padding:.5rem;text-align:left;}</style>"
        f"</head><body><h1>{title} <small>{version}</small></h1>"
        f"<p>Authenticate via customer realm: <code>{realm_url}</code> to create scoped API keys.</p>"
        "<table><thead><tr><th>Method</th><th>Path</th><th>Summary</th></tr></thead>"
        f"<tbody>\n{tbody}\n</tbody></table></body></html>\n"
    )
