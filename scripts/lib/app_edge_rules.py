#!/usr/bin/env python3
"""Declarative per-application Traefik edge-rules middleware compiler (TODO §52).

Compiles safe contract `edge:` options (IP allowlist, rate limits, max request
body size, CORS with credential-wildcard guard, staff sign-in gate defaulting ON
for previews, sticky sessions, and gRPC backend scheme) into Traefik `Middleware`
and `Chain` manifests without hand-written middleware or unsafe forwardAuth URLs.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

import cloud_validation as cv

ALLOWED_CORS_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
RESERVED_NAMESPACES = frozenset({"infra", "kube-system", "kube-public", "kube-node-lease", "default"})


class EdgeRulesError(ValueError):
    pass


def _slug(val: str, label: str) -> str:
    return cv.validate_slug(val, label, max_length=52, error_cls=EdgeRulesError)


def _traefik_middleware(name: str, namespace: str, labels: dict, spec: dict) -> dict:
    return {
        "apiVersion": "traefik.io/v1alpha1",
        "kind": "Middleware",
        "metadata": {"name": name, "namespace": namespace, "labels": labels},
        "spec": spec,
    }


def _compile_rate_limit_spec(rate_limit: dict) -> dict:
    raw_avg = rate_limit.get("average", 0)
    raw_burst = rate_limit.get("burst", max(raw_avg if not isinstance(raw_avg, bool) else 0, 1))
    if isinstance(raw_avg, bool) or isinstance(raw_burst, bool):
        raise EdgeRulesError("rate_limit average and burst must be integers, not booleans")
    avg = int(raw_avg)
    burst = int(raw_burst)
    period = str(rate_limit.get("period", "1s"))
    if avg < 1 or burst < 1:
        raise EdgeRulesError("rate_limit average and burst must be >= 1")
    if not re.fullmatch(r"[0-9]+(ms|s|m|h)", period):
        raise EdgeRulesError(f"Invalid rate_limit period {period!r}")
    return {"rateLimit": {"average": avg, "burst": burst, "period": period}}


def _validate_single_cors_origin(orig: str) -> None:
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in orig):
        raise EdgeRulesError(f"Invalid CORS origin {orig!r}")
    if orig != "*":
        p = urlparse(orig)
        if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password or p.path not in ("", "/") or p.query or p.fragment:
            raise EdgeRulesError(f"CORS origin {orig!r} must be '*' or a bare http(s)://host[:port] origin")


def _validate_cors_origins(raw_origins: object, allow_creds: bool) -> list[str]:
    if not isinstance(raw_origins, (list, tuple)):
        raise EdgeRulesError("CORS allowed_origins must be a non-empty list")
    origins = [str(o).strip() for o in raw_origins if str(o).strip()]
    if not origins:
        raise EdgeRulesError("CORS configuration requires non-empty allowed_origins")
    for orig in origins:
        _validate_single_cors_origin(orig)
    if allow_creds and ("*" in origins or any(o.lower() == "null" for o in origins)):
        raise EdgeRulesError("CORS wildcard '*' or 'null' origin cannot be combined with allow_credentials=True")
    return origins


def _compile_cors_spec(cors: dict) -> dict:
    raw_creds = cors.get("allow_credentials", False)
    if not isinstance(raw_creds, bool):
        raise EdgeRulesError("CORS allow_credentials must be a boolean")
    origins = _validate_cors_origins(cors.get("allowed_origins"), raw_creds)
    raw_methods = cors.get("allowed_methods")
    if raw_methods is not None and not isinstance(raw_methods, (list, tuple)):
        raise EdgeRulesError("CORS allowed_methods must be a list")
    methods = [str(m).strip().upper() for m in (raw_methods if raw_methods is not None else ["GET", "POST", "PUT", "DELETE", "OPTIONS"])]
    invalid_methods = [m for m in methods if m not in ALLOWED_CORS_METHODS]
    if not methods or invalid_methods:
        raise EdgeRulesError(f"Unsupported CORS HTTP method(s): {invalid_methods}")
    return {
        "headers": {
            "accessControlAllowOriginList": origins,
            "accessControlAllowMethods": methods,
            "accessControlAllowCredentials": raw_creds,
            "accessControlMaxAge": 600,
            "addVaryHeader": True,
        }
    }


def _compile_max_body_bytes(max_body_bytes: int) -> dict:
    if isinstance(max_body_bytes, bool):
        raise EdgeRulesError("max_body_bytes must be an integer, not boolean")
    limit = int(max_body_bytes)
    if limit < 1024 or limit > 100 * 1024 * 1024:
        raise EdgeRulesError("max_body_bytes must be between 1 KiB and 100 MiB")
    return {"buffering": {"maxRequestBodyBytes": limit}}


def _compile_edge_middlewares(
    *,
    app_name: str,
    namespace: str,
    labels: dict[str, str],
    effective_staff_gate: bool,
    ip_allowlist: list[str] | None,
    rate_limit: dict | None,
    max_body_bytes: int | None,
    cors: dict | None,
) -> tuple[list[dict], list[dict]]:
    manifests: list[dict] = []
    middleware_refs: list[dict] = []

    def _add_mw(suffix: str, spec: dict) -> None:
        mw_name = f"{app_name}-{suffix}"
        manifests.append(_traefik_middleware(mw_name, namespace, labels, spec))
        middleware_refs.append({"name": mw_name, "namespace": namespace})

    if effective_staff_gate:
        middleware_refs.append({"name": "oauth2-proxy-staff", "namespace": "infra"})

    if ip_allowlist is not None and not isinstance(ip_allowlist, (list, tuple)):
        raise EdgeRulesError("ip_allowlist must be a list of CIDRs")
    if ip_allowlist:
        parsed_ranges = [
            str(cv.validate_cidr(raw, label="ip_allowlist entry", strict=False, error_cls=EdgeRulesError))
            for raw in ip_allowlist
        ]
        _add_mw("ip-allowlist", {"ipAllowList": {"sourceRange": parsed_ranges}})

    if rate_limit:
        _add_mw("rate-limit", _compile_rate_limit_spec(rate_limit))

    if max_body_bytes is not None:
        _add_mw("buffering", _compile_max_body_bytes(max_body_bytes))

    if cors:
        _add_mw("cors", _compile_cors_spec(cors))

    return manifests, middleware_refs


def compile_edge_rules(
    *,
    app_name: str,
    namespace: str,
    env: str = "prod",
    ip_allowlist: list[str] | None = None,
    rate_limit: dict | None = None,
    max_body_bytes: int | None = None,
    cors: dict | None = None,
    staff_gate: bool | None = None,
    allow_public_preview: bool = False,
    sticky_sessions: bool = False,
    grpc_backend: bool = False,
) -> dict:
    """Compile validated edge rules into Traefik Middleware manifests and route options."""
    app_name = _slug(app_name, "app_name")
    namespace = _slug(namespace, "namespace")
    if namespace in RESERVED_NAMESPACES:
        raise EdgeRulesError(f"Edge rules cannot target reserved platform namespace {namespace!r}")
    env_norm = str(env).strip().lower()

    if not isinstance(allow_public_preview, bool):
        raise EdgeRulesError("allow_public_preview must be a boolean")
    if staff_gate is not None and not isinstance(staff_gate, bool):
        raise EdgeRulesError("staff_gate must be a boolean or null")
    if not isinstance(sticky_sessions, bool) or not isinstance(grpc_backend, bool):
        raise EdgeRulesError("sticky_sessions and grpc_backend must be booleans")

    # Previews default to staff-only unless explicitly opted out
    effective_staff_gate = (bool(staff_gate), not allow_public_preview)[env_norm == "preview" and staff_gate is None]
    labels = {
        "app.kubernetes.io/name": app_name,
        "app.kubernetes.io/managed-by": "swirl-cloud",
        "swirl-cloud.io/env": env_norm,
    }
    manifests, middleware_refs = _compile_edge_middlewares(
        app_name=app_name,
        namespace=namespace,
        labels=labels,
        effective_staff_gate=effective_staff_gate,
        ip_allowlist=ip_allowlist,
        rate_limit=rate_limit,
        max_body_bytes=max_body_bytes,
        cors=cors,
    )
    service_options = {
        "scheme": ("http", "h2c")[grpc_backend],
        "sticky": (None, {"cookie": {"httpOnly": True, "secure": True, "sameSite": "lax"}})[sticky_sessions],
    }
    return {
        "staff_gate_enabled": effective_staff_gate,
        "middleware_refs": middleware_refs,
        "service_options": service_options,
        "manifests": manifests,
    }
