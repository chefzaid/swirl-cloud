#!/usr/bin/env python3
"""Stateful network-layer Cloud Firewall / Security Group compiler (TODO §54).

Compiles per-VM, per-network, or tag-scoped stateful inbound/outbound security
groups into Kubernetes/Kube-OVN `NetworkPolicy` resources enforced outside the
guest OS, with default-deny inbound, world-admin-port guards, and SMTP port-25
abuse blocks.
"""

from __future__ import annotations

import ipaddress
import re

SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
ALLOWED_PROTOCOLS = frozenset({"TCP", "UDP", "SCTP"})
SENSITIVE_PORTS = frozenset({22, 3389, 5432, 3306, 6379, 27017, 6443})


class CloudFirewallError(ValueError):
    pass


def _validate_slug(value: str, label: str) -> str:
    if not isinstance(value, str) or not SLUG_RE.match(value):
        raise CloudFirewallError(f"Invalid {label}: {value!r}")
    return value


def _validate_cidr(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        return ipaddress.ip_network(raw, strict=True)
    except ValueError as exc:
        raise CloudFirewallError(f"Invalid CIDR {raw!r}: {exc}") from exc


def _validate_port_range(rule: dict) -> tuple[int, int]:
    port = int(rule.get("port", 0))
    end_port = int(rule.get("end_port", port))
    if not (1 <= port <= 65535) or not (1 <= end_port <= 65535) or end_port < port:
        raise CloudFirewallError(f"Invalid port range {port}-{end_port}")
    return port, end_port


def _build_selector(*, target_type: str, target_value: str | dict) -> dict:
    if target_type == "vm":
        if not isinstance(target_value, str) or not target_value.strip():
            raise CloudFirewallError("VM target requires a resource_id string")
        return {"matchLabels": {"swirl-cloud.io/resource-id": target_value.strip()}}
    if target_type == "network":
        if not isinstance(target_value, str) or not target_value.strip():
            raise CloudFirewallError("Network target requires a network_id string")
        return {"matchLabels": {"swirl-cloud.io/network-id": target_value.strip()}}
    if target_type == "tag":
        if not isinstance(target_value, dict) or not target_value:
            raise CloudFirewallError("Tag target requires a non-empty {key: value} dict")
        return {"matchLabels": {f"swirl-cloud.io/tag-{k}": str(v) for k, v in target_value.items()}}
    raise CloudFirewallError(f"Unsupported target_type {target_type!r}; expected vm, network, or tag")


def compile_security_group(
    *,
    org: str,
    project: str,
    name: str,
    target_type: str = "vm",
    target_value: str | dict = "",
    ingress_rules: list[dict] | None = None,
    egress_rules: list[dict] | None = None,
    allow_world_admin: bool = False,
    justification: str = "",
    allow_smtp_port_25: bool = False,
) -> dict:
    """Compile a stateful security group into a default-deny NetworkPolicy."""
    org = _validate_slug(org, "org")
    project = _validate_slug(project, "project")
    name = _validate_slug(name, "name")
    namespace = f"tenant-{org}-{project}"
    selector = _build_selector(target_type=target_type, target_value=target_value)

    compiled_ingress = []
    for rule in ingress_rules or []:
        proto = str(rule.get("protocol", "TCP")).upper()
        if proto not in ALLOWED_PROTOCOLS:
            raise CloudFirewallError(f"Unsupported protocol {proto!r}")
        port, end_port = _validate_port_range(rule)
        cidrs = rule.get("cidrs") or ([rule["cidr"]] if rule.get("cidr") else [])
        if not cidrs:
            raise CloudFirewallError("Ingress rule must specify cidr or cidrs")
        peers = []
        for raw_cidr in cidrs:
            net = _validate_cidr(raw_cidr)
            is_world = net.prefixlen == 0
            if is_world and any(port <= sp <= end_port for sp in SENSITIVE_PORTS):
                if not (allow_world_admin and justification.strip()):
                    raise CloudFirewallError(
                        f"Refusing world-open ({net}) ingress on sensitive port range {port}-{end_port} "
                        "without allow_world_admin=True and justification"
                    )
            peers.append({"ipBlock": {"cidr": str(net)}})
        port_spec = {"protocol": proto, "port": port}
        if end_port > port:
            port_spec["endPort"] = end_port
        compiled_ingress.append({"from": peers, "ports": [port_spec]})

    compiled_egress = [
        {
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}],
            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
        }
    ]
    for rule in egress_rules or []:
        proto = str(rule.get("protocol", "TCP")).upper()
        if proto not in ALLOWED_PROTOCOLS:
            raise CloudFirewallError(f"Unsupported protocol {proto!r}")
        port, end_port = _validate_port_range(rule)
        if proto == "TCP" and (port <= 25 <= end_port) and not allow_smtp_port_25:
            raise CloudFirewallError(
                "Outbound SMTP port 25 is blocked by abuse policy unless allow_smtp_port_25=True"
            )
        cidrs = rule.get("cidrs") or ([rule["cidr"]] if rule.get("cidr") else [])
        if not cidrs:
            raise CloudFirewallError("Egress rule must specify cidr or cidrs")
        peers = [{"ipBlock": {"cidr": str(_validate_cidr(c))}} for c in cidrs]
        port_spec = {"protocol": proto, "port": port}
        if end_port > port:
            port_spec["endPort"] = end_port
        compiled_egress.append({"to": peers, "ports": [port_spec]})

    annotations = {
        "swirl-cloud.io/firewall-stateful": "true",
        "swirl-cloud.io/firewall-target-type": target_type,
        "swirl-cloud.io/block-smtp-port-25": "false" if allow_smtp_port_25 else "true",
    }
    if allow_world_admin and justification.strip():
        annotations["swirl-cloud.io/world-admin-justification"] = justification.strip()

    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": f"sg-{name}",
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "swirl-cloud-control-plane",
                "swirl-cloud.io/org": org,
                "swirl-cloud.io/project": project,
                "swirl-cloud.io/security-group": name,
            },
            "annotations": annotations,
        },
        "spec": {
            "podSelector": selector,
            "policyTypes": ["Ingress", "Egress"],
            "ingress": compiled_ingress,
            "egress": compiled_egress,
        },
    }
