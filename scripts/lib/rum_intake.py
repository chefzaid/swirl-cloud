#!/usr/bin/env python3
"""Browser RUM intake origin-lock, rate-limit & CI source-map upload compiler (TODO §53).

Compiles the public Elastic APM RUM intake route (`POST /intake/v2/rum/events`)
with strict origin allowlisting (refusing wildcard `*`), Traefik rate limiting,
and a CI source-map upload command so browser exceptions display readable stack
traces in Kibana's User Experience app without opening an unthrottled endpoint.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

import cloud_validation as cv

_APP_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,40}[a-z0-9])?\Z")


def _validate_rum_origins(allowed_origins: list[str]) -> list[str]:
    if isinstance(allowed_origins, (str, bytes)) or not isinstance(allowed_origins, (list, tuple, set)) or not allowed_origins:
        raise ValueError("At least one explicit https:// origin list is required for RUM intake")
    for origin in allowed_origins:
        if not isinstance(origin, str) or "*" in origin or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in origin):
            raise ValueError(f"Wildcard or malformed origin {origin!r} is forbidden on public RUM intake")
        parsed = urlparse(origin)
        if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError(f"RUM allowed origin must be bare https://host[:port], got {origin!r}")
    return sorted(set(allowed_origins))


def compile_rum_intake_config(
    *,
    app_name: str,
    service_version: str,
    allowed_origins: list[str],
    apm_public_url: str,
    rate_limit_avg: int = 30,
    rate_limit_burst: int = 60,
    max_body_bytes: int = 262144,
) -> dict[str, Any]:
    """Compile strict CORS + rate-limit Traefik middlewares and CI source-map upload."""
    if not isinstance(app_name, str) or not _APP_RE.fullmatch(app_name):
        raise ValueError(f"Invalid app_name: {app_name!r}")
    if not isinstance(service_version, str) or not service_version.strip():
        raise ValueError("service_version is required for source-map matching")
    clean_origins = _validate_rum_origins(allowed_origins)
    clean_apm = cv.validate_https_url_no_ssrf(apm_public_url, label="apm_public_url", error_cls=ValueError).rstrip("/")
    if isinstance(rate_limit_avg, bool) or isinstance(rate_limit_burst, bool) or int(rate_limit_avg) < 1 or int(rate_limit_burst) < 1:
        raise ValueError("rate_limit_avg and rate_limit_burst must be integers >= 1")
    if isinstance(max_body_bytes, bool) or not (1024 <= int(max_body_bytes) <= 10 * 1024 * 1024):
        raise ValueError("max_body_bytes must be between 1 KiB and 10 MiB")

    ver = service_version.strip()
    return {
        "appName": app_name,
        "serviceVersion": ver,
        "allowedOrigins": clean_origins,
        "traefikMiddlewares": [
            {
                "apiVersion": "traefik.io/v1alpha1",
                "kind": "Middleware",
                "metadata": {"name": f"{app_name}-rum-cors"},
                "spec": {
                    "headers": {
                        "accessControlAllowMethods": ["POST", "OPTIONS"],
                        "accessControlAllowHeaders": ["Content-Type"],
                        "accessControlAllowOriginList": clean_origins,
                        "accessControlMaxAge": 3600,
                    }
                },
            },
            {
                "apiVersion": "traefik.io/v1alpha1",
                "kind": "Middleware",
                "metadata": {"name": f"{app_name}-rum-ratelimit"},
                "spec": {
                    "rateLimit": {
                        "average": int(rate_limit_avg),
                        "burst": int(rate_limit_burst),
                    }
                },
            },
            {
                "apiVersion": "traefik.io/v1alpha1",
                "kind": "Middleware",
                "metadata": {"name": f"{app_name}-rum-buffering"},
                "spec": {
                    "buffering": {
                        "maxRequestBodyBytes": int(max_body_bytes),
                    }
                },
            },
        ],
        "rumAgentInit": {
            "serviceName": app_name,
            "serverUrl": clean_apm,
            "serviceVersion": ver,
            "environment": "prod",
        },
        "sourceMapUpload": {
            "endpoint": f"{clean_apm}/assets/v1/sourcemaps",
            "serviceName": app_name,
            "serviceVersion": ver,
            "bundleFilepathPattern": "dist/**/*.js.map",
        },
    }
