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

import cloud_validation as cv

ALLOWED_PROTOCOLS = frozenset({"TCP", "UDP", "SCTP"})
SENSITIVE_PORTS = frozenset({22, 3389, 5432, 3306, 6379, 27017, 6443})
K8S_LABEL_VALUE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?\Z")
K8S_TAG_KEY_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,57}[A-Za-z0-9])?\Z")


class CloudFirewallError(ValueError):
    pass


def _validate_slug(value: str, label: str) -> str:
    return cv.validate_slug(value, label, error_cls=CloudFirewallError)


def _validate_cidr(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    return cv.validate_cidr(raw, error_cls=CloudFirewallError)


def _validate_port_range(rule: dict) -> tuple[int, int]:
    raw_port = rule.get("port", 0)
    raw_end = rule.get("end_port", raw_port)
    if isinstance(raw_port, bool) or isinstance(raw_end, bool):
        raise CloudFirewallError("Firewall port and end_port must be integers, not booleans")
    port = int(raw_port)
    end_port = int(raw_end)
    if not (1 <= port <= 65535) or not (1 <= end_port <= 65535) or end_port < port:
        raise CloudFirewallError(f"Invalid port range {port}-{end_port}")
    return port, end_port


def _validate_label_value(raw: str, label: str) -> str:
    val = raw.strip() if isinstance(raw, str) else ""
    if not val or not K8S_LABEL_VALUE_RE.fullmatch(val):
        raise CloudFirewallError(f"Invalid Kubernetes label value for {label}: {raw!r}")
    return val


def _build_selector(*, target_type: str, target_value: str | dict) -> dict:
    if target_type == "vm":
        return {"matchLabels": {"swirl-cloud.io/resource-id": _validate_label_value(target_value, "vm target")}}
    if target_type == "network":
        return {"matchLabels": {"swirl-cloud.io/network-id": _validate_label_value(target_value, "network target")}}
    if target_type == "tag":
        if not isinstance(target_value, dict) or not target_value:
            raise CloudFirewallError("Tag target requires a non-empty {key: value} dict")
        match_labels = {}
        for k, v in target_value.items():
            ks = str(k).strip()
            if not K8S_TAG_KEY_RE.fullmatch(ks):
                raise CloudFirewallError(f"Invalid Kubernetes tag key {k!r}")
            match_labels[f"swirl-cloud.io/tag-{ks}"] = _validate_label_value(str(v), f"tag {ks!r}")
        return {"matchLabels": match_labels}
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

    allow_world_admin_flag = allow_world_admin is True
    allow_smtp_25_flag = allow_smtp_port_25 is True

    compiled_ingress = []
    for rule in ingress_rules or []:
        proto = str(rule.get("protocol", "TCP")).upper()
        if proto not in ALLOWED_PROTOCOLS:
            raise CloudFirewallError(f"Unsupported protocol {proto!r}")
        port, end_port = _validate_port_range(rule)
        raw_cidrs = rule.get("cidrs")
        if raw_cidrs is not None:
            if not isinstance(raw_cidrs, (list, tuple)):
                raise CloudFirewallError("Ingress rule cidrs must be a list")
            cidrs = list(raw_cidrs)
        else:
            cidrs = [rule["cidr"]] if rule.get("cidr") else []
        if not cidrs:
            raise CloudFirewallError("Ingress rule must specify cidr or cidrs")
        peers = []
        for raw_cidr in cidrs:
            net = _validate_cidr(raw_cidr)
            is_world = net.prefixlen <= 1
            if is_world and any(port <= sp <= end_port for sp in SENSITIVE_PORTS):
                if not (allow_world_admin_flag and str(justification or "").strip()):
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
            "to": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
            }],
            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
        }
    ]
    for rule in egress_rules or []:
        proto = str(rule.get("protocol", "TCP")).upper()
        if proto not in ALLOWED_PROTOCOLS:
            raise CloudFirewallError(f"Unsupported protocol {proto!r}")
        port, end_port = _validate_port_range(rule)
        if proto == "TCP" and (port <= 25 <= end_port) and not allow_smtp_25_flag:
            raise CloudFirewallError(
                "Outbound SMTP port 25 is blocked by abuse policy unless allow_smtp_port_25=True"
            )
        raw_cidrs = rule.get("cidrs")
        if raw_cidrs is not None:
            if not isinstance(raw_cidrs, (list, tuple)):
                raise CloudFirewallError("Egress rule cidrs must be a list")
            cidrs = list(raw_cidrs)
        else:
            cidrs = [rule["cidr"]] if rule.get("cidr") else []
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
        "swirl-cloud.io/block-smtp-port-25": "false" if allow_smtp_25_flag else "true",
    }
    if allow_world_admin_flag and str(justification or "").strip():
        annotations["swirl-cloud.io/world-admin-justification"] = str(justification).strip()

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
