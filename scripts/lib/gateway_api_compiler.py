#!/usr/bin/env python3
"""Kubernetes Gateway API (HTTPRoute/TCPRoute/UDPRoute) & exposure-level compiler (TODO §49).

Replaces legacy Ingress annotations with standard Kubernetes Gateway API resources
(`gateway.networking.k8s.io/v1` + `v1alpha2` for TCP/UDP), enforces the three
onboarding exposure tiers (`public`, `staff-only`, `private`), ensures `private`
services bind only to the internal VPN Gateway with zero public DNS records, and
validates declared non-HTTP TCP/UDP ports with explicit source CIDR allowlists.
"""

from __future__ import annotations


import cloud_validation as cv

HOST_RE = cv.DOMAIN_RE
EXPOSURE_TIERS = frozenset({"public", "staff-only", "private"})
RESERVED_HTTP_PORTS = frozenset({80, 443})


class GatewayApiError(ValueError):
    pass


def _slug(val: str, label: str) -> str:
    return cv.validate_slug(val, label, error_cls=GatewayApiError)


def _validate_http_exposure(
    *,
    name: str,
    namespace: str,
    hostname: str,
    service_name: str,
    service_port: int,
    exposure: str,
    access_group: str,
    path_prefix: str,
    public_gateway: str,
    private_gateway: str,
    gateway_namespace: str,
) -> tuple[str, str, str, str, str, str, str]:
    name = _slug(name, "name")
    namespace = _slug(namespace, "namespace")
    service_name = _slug(service_name, "service_name")
    public_gateway = _slug(public_gateway, "public_gateway")
    private_gateway = _slug(private_gateway, "private_gateway")
    gateway_namespace = _slug(gateway_namespace, "gateway_namespace")
    if exposure not in EXPOSURE_TIERS:
        raise GatewayApiError(f"Unsupported exposure {exposure!r}; expected {sorted(EXPOSURE_TIERS)}")
    if not isinstance(hostname, str) or not HOST_RE.fullmatch(hostname.lower()):
        raise GatewayApiError(f"Invalid hostname {hostname!r}")
    if isinstance(service_port, bool) or not (1 <= int(service_port) <= 65535):
        raise GatewayApiError(f"Invalid service_port {service_port}")
    if (
        not isinstance(path_prefix, str)
        or not path_prefix.startswith("/")
        or len(path_prefix) > 256
        or ".." in path_prefix
        or any(ord(ch) < 32 or ch.isspace() for ch in path_prefix)
    ):
        raise GatewayApiError(f"Invalid path_prefix {path_prefix!r}: must start with '/' and contain no '..' or control characters")
    if exposure == "staff-only" and not access_group.strip():
        raise GatewayApiError("exposure='staff-only' requires a non-empty Keycloak access_group")
    return name, namespace, service_name, public_gateway, private_gateway, gateway_namespace, hostname.lower()


def _build_http_route_filters(exposure: str, access_group: str) -> list[dict]:
    filters: list[dict] = [{
        "type": "ResponseHeaderModifier",
        "responseHeaderModifier": {
            "set": [
                {"name": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains"},
                {"name": "X-Content-Type-Options", "value": "nosniff"},
                {"name": "X-Frame-Options", "value": "DENY"},
            ]
        },
    }]
    if exposure == "staff-only":
        filters.append({
            "type": "ExtensionRef",
            "extensionRef": {
                "group": "traefik.io",
                "kind": "Middleware",
                "name": f"oauth2-proxy-{_slug(access_group.strip(), 'access_group')}",
            },
        })
    return filters


def compile_http_exposure(
    *,
    name: str,
    namespace: str,
    hostname: str,
    service_name: str,
    service_port: int = 8080,
    exposure: str = "public",
    access_group: str = "",
    path_prefix: str = "/",
    public_gateway: str = "swirl-public-gateway",
    private_gateway: str = "swirl-vpn-gateway",
    gateway_namespace: str = "infra",
) -> dict:
    """Compile an HTTPRoute + exposure/DNS plan for public, staff-only, or private apps."""
    name, namespace, service_name, public_gateway, private_gateway, gateway_namespace, host = _validate_http_exposure(
        name=name, namespace=namespace, hostname=hostname, service_name=service_name,
        service_port=service_port, exposure=exposure, access_group=access_group,
        path_prefix=path_prefix, public_gateway=public_gateway,
        private_gateway=private_gateway, gateway_namespace=gateway_namespace,
    )
    if exposure == "private":
        parent_gw, section_name, create_public_dns = private_gateway, "vpn-https", False
    else:
        parent_gw, section_name, create_public_dns = public_gateway, "websecure", True
    filters = _build_http_route_filters(exposure, access_group)

    route = {
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {
                "swirl-cloud.io/exposure": exposure,
                "app.kubernetes.io/managed-by": "swirl-cloud",
            },
            "annotations": {
                "swirl-cloud.io/public-dns": "true" if create_public_dns else "false",
                **({"swirl-cloud.io/access-group": access_group.strip()} if access_group.strip() else {}),
            },
        },
        "spec": {
            "parentRefs": [{"name": parent_gw, "namespace": gateway_namespace, "sectionName": section_name}],
            "hostnames": [host],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": path_prefix}}],
                "filters": filters,
                "backendRefs": [{"name": service_name, "port": int(service_port)}],
            }],
        },
    }
    return {
        "exposure": exposure,
        "hostname": host,
        "create_public_dns": create_public_dns,
        "parent_gateway": parent_gw,
        "manifest": route,
    }


def _validate_l4_route_inputs(protocol: str, external_port: int, service_port: int, allowed_source_cidrs: list[str] | None) -> tuple[str, int, int, list[str]]:
    proto = str(protocol).upper()
    if proto not in ("TCP", "UDP"):
        raise GatewayApiError(f"Unsupported L4 protocol {protocol!r}; expected TCP or UDP")
    if isinstance(external_port, bool) or isinstance(service_port, bool):
        raise GatewayApiError("Ports must be integers in 1..65535")
    ext_p, svc_p = int(external_port), int(service_port)
    if not (1 <= ext_p <= 65535) or not (1 <= svc_p <= 65535):
        raise GatewayApiError("Ports must be in 1..65535")
    if ext_p in RESERVED_HTTP_PORTS:
        raise GatewayApiError(f"Port {ext_p} is reserved for HTTP/HTTPS web gateways")
    if allowed_source_cidrs is not None and not isinstance(allowed_source_cidrs, (list, tuple)):
        raise GatewayApiError("allowed_source_cidrs must be a list of CIDRs")
    parsed_cidrs = [
        str(cv.validate_cidr(raw, label="allowed_source_cidr", error_cls=GatewayApiError))
        for raw in (allowed_source_cidrs or [])
    ]
    return proto, ext_p, svc_p, parsed_cidrs


def compile_l4_route(
    *,
    name: str,
    namespace: str,
    protocol: str,
    external_port: int,
    service_name: str,
    service_port: int,
    allowed_source_cidrs: list[str] | None = None,
    gateway_name: str = "swirl-l4-gateway",
    gateway_namespace: str = "infra",
) -> dict:
    """Compile a Gateway API TCPRoute or UDPRoute plus firewall metadata for declared L4 services."""
    name = _slug(name, "name")
    namespace = _slug(namespace, "namespace")
    service_name = _slug(service_name, "service_name")
    gateway_name = _slug(gateway_name, "gateway_name")
    gateway_namespace = _slug(gateway_namespace, "gateway_namespace")
    proto, ext_p, svc_p, parsed_cidrs = _validate_l4_route_inputs(protocol, external_port, service_port, allowed_source_cidrs)

    kind = "TCPRoute" if proto == "TCP" else "UDPRoute"
    section = f"{proto.lower()}-{ext_p}"
    route = {
        "apiVersion": "gateway.networking.k8s.io/v1alpha2",
        "kind": kind,
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {
                "swirl-cloud.io/l4-protocol": proto.lower(),
                "app.kubernetes.io/managed-by": "swirl-cloud",
            },
            "annotations": {
                "swirl-cloud.io/external-port": str(ext_p),
                "swirl-cloud.io/allowed-source-cidrs": ",".join(parsed_cidrs) if parsed_cidrs else "0.0.0.0/0",
            },
        },
        "spec": {
            "parentRefs": [
                {
                    "name": gateway_name,
                    "namespace": gateway_namespace,
                    "sectionName": section,
                }
            ],
            "rules": [
                {
                    "backendRefs": [{"name": service_name, "port": svc_p}],
                }
            ],
        },
    }
    return {
        "protocol": proto,
        "external_port": ext_p,
        "dns_proxy_bypass": True,
        "allowed_source_cidrs": parsed_cidrs or ["0.0.0.0/0"],
        "manifest": route,
    }
