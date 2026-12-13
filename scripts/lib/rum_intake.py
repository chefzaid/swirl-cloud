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

_APP_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,40}[a-z0-9])?$")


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
    if not _APP_RE.match(app_name):
        raise ValueError(f"Invalid app_name: {app_name!r}")
    if not service_version.strip():
        raise ValueError("service_version is required for source-map matching")
    if not allowed_origins:
        raise ValueError("At least one explicit https:// origin is required for RUM intake")
    for origin in allowed_origins:
        if "*" in origin:
            raise ValueError(f"Wildcard origin {origin!r} is forbidden on public RUM intake")
        parsed = urlparse(origin)
        if parsed.scheme != "https" or not parsed.netloc or parsed.path not in ("", "/"):
            raise ValueError(f"RUM allowed origin must be bare https://host[:port], got {origin!r}")
    parsed_apm = urlparse(apm_public_url)
    if parsed_apm.scheme != "https" or not parsed_apm.netloc:
        raise ValueError("apm_public_url must use https://")

    return {
        "appName": app_name,
        "serviceVersion": service_version,
        "allowedOrigins": sorted(set(allowed_origins)),
        "traefikMiddlewares": [
            {
                "apiVersion": "traefik.io/v1alpha1",
                "kind": "Middleware",
                "metadata": {"name": f"{app_name}-rum-cors"},
                "spec": {
                    "headers": {
                        "accessControlAllowMethods": ["POST", "OPTIONS"],
                        "accessControlAllowHeaders": ["Content-Type"],
                        "accessControlAllowOriginList": sorted(set(allowed_origins)),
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
                        "average": rate_limit_avg,
                        "burst": rate_limit_burst,
                    }
                },
            },
            {
                "apiVersion": "traefik.io/v1alpha1",
                "kind": "Middleware",
                "metadata": {"name": f"{app_name}-rum-buffering"},
                "spec": {
                    "buffering": {
                        "maxRequestBodyBytes": max_body_bytes,
                    }
                },
            },
        ],
        "rumAgentInit": {
            "serviceName": app_name,
            "serverUrl": apm_public_url.rstrip("/"),
            "serviceVersion": service_version,
            "environment": "prod",
        },
        "sourceMapUpload": {
            "endpoint": f"{apm_public_url.rstrip('/')}/assets/v1/sourcemaps",
            "serviceName": app_name,
            "serviceVersion": service_version,
            "bundleFilepathPattern": "dist/**/*.js.map",
        },
    }
