#!/usr/bin/env python3
"""Sovereign WireGuard node-mesh & NetBird Keycloak staff-VPN policy compiler (TODO §33, §45 / ADR 0073).

Generates secret-free WireGuard inter-node mesh configurations for
`K3S_NODE_TRANSPORT=wireguard`, K3s `--flannel-backend=wireguard-native` flags
to encrypt vRack/LAN pod traffic, and least-privilege NetBird Keycloak group
ACLs for staff access to private applications.
"""

from __future__ import annotations

import ipaddress
import re

WG_PUBKEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=\Z")
NODE_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class SovereignMeshError(ValueError):
    """Raised when WireGuard mesh or NetBird ACL inputs are invalid."""


def _validate_wg_pubkey(key: str, label: str) -> str:
    k = str(key or "").strip()
    if not WG_PUBKEY_RE.fullmatch(k):
        raise SovereignMeshError(f"{label} must be a 44-character base64 WireGuard X25519 public key")
    return k


def _is_routable_private_v4(net: ipaddress.IPv4Network) -> bool:
    if net.version != 4 or net.is_loopback or net.is_link_local or net.is_unspecified or net.is_multicast:
        return False
    return bool(net.is_private or net.subnet_of(ipaddress.ip_network("100.64.0.0/10")))


def _parse_mesh_node_ips(name: str, n: dict, net: ipaddress.IPv4Network) -> tuple[str, str]:
    try:
        ep = ipaddress.ip_address(str(n.get("endpoint_ip") or "").strip())
    except ValueError as exc:
        raise SovereignMeshError(f"Node {name!r} has invalid endpoint_ip: {exc}") from None
    if ep.is_loopback or ep.is_link_local or ep.is_unspecified or ep.is_multicast:
        raise SovereignMeshError(f"Node {name!r} endpoint_ip {ep} must not be loopback, link-local, or unspecified")
    try:
        mip = ipaddress.ip_address(str(n.get("mesh_ip") or "").strip())
    except ValueError as exc:
        raise SovereignMeshError(f"Node {name!r} has invalid mesh_ip: {exc}") from None
    if mip.version != 4 or mip not in net or (net.prefixlen < 31 and mip in (net.network_address, net.broadcast_address)):
        raise SovereignMeshError(f"Node {name!r} mesh_ip {mip} must be a valid host address inside mesh_cidr {net}")
    return str(ep), str(mip)


def _normalize_mesh_nodes(nodes: list[dict], net: ipaddress.IPv4Network) -> list[dict]:
    seen_names: set[str] = set()
    seen_ips: set[str] = set()
    seen_keys: set[str] = set()
    normalized = []
    for n in nodes:
        if not isinstance(n, dict):
            raise SovereignMeshError("Each node entry must be a mapping")
        name = str(n.get("name") or "").strip()
        if not NODE_NAME_RE.fullmatch(name) or name in seen_names:
            raise SovereignMeshError(f"Invalid or duplicate node name {name!r}")
        ep_str, mip_str = _parse_mesh_node_ips(name, n, net)
        if mip_str in seen_ips:
            raise SovereignMeshError(f"Duplicate mesh_ip {mip_str}")
        pub = _validate_wg_pubkey(n.get("public_key", ""), f"{name}.public_key")
        if pub in seen_keys:
            raise SovereignMeshError(f"Duplicate WireGuard public key on node {name!r}")
        seen_names.add(name)
        seen_ips.add(mip_str)
        seen_keys.add(pub)
        normalized.append({"name": name, "endpoint_ip": ep_str, "mesh_ip": mip_str, "public_key": pub})
    return normalized


def _render_wg_node_config(cur: dict, normalized: list[dict], net: ipaddress.IPv4Network, listen_port: int) -> str:
    lines = [
        f"# Swirl Cloud sovereign WireGuard mesh for {cur['name']} (ADR 0073)",
        "[Interface]",
        f"Address = {cur['mesh_ip']}/{net.prefixlen}",
        f"ListenPort = {int(listen_port)}",
        "# Private key is read from root-only host file, never stored in Git:",
        "PostUp = wg set %i private-key /etc/wireguard/private.key",
        "",
    ]
    for peer in normalized:
        if peer["name"] == cur["name"]:
            continue
        ep_host = f"[{peer['endpoint_ip']}]" if ":" in peer["endpoint_ip"] else peer["endpoint_ip"]
        lines += [
            f"# Peer: {peer['name']}",
            "[Peer]",
            f"PublicKey = {peer['public_key']}",
            f"Endpoint = {ep_host}:{int(listen_port)}",
            f"AllowedIPs = {peer['mesh_ip']}/32",
            "PersistentKeepalive = 25",
            "",
        ]
    return "\n".join(lines)


def compile_wireguard_node_mesh(
    nodes: list[dict],
    *,
    mesh_cidr: str = "100.64.200.0/24",
    listen_port: int = 51820,
) -> dict:
    """Compile full-mesh kernel WireGuard configs for K3s nodes with zero embedded private keys.

    Each node dict: {name, endpoint_ip, public_key, mesh_ip}.
    """
    if len(nodes) < 2:
        raise SovereignMeshError("WireGuard node mesh requires at least 2 nodes")
    try:
        net = ipaddress.ip_network(mesh_cidr, strict=True)
    except ValueError as exc:
        raise SovereignMeshError(f"Invalid mesh_cidr {mesh_cidr!r}: {exc}") from None
    if not _is_routable_private_v4(net):
        raise SovereignMeshError(f"mesh_cidr must be RFC1918 or RFC6598 IPv4, got {mesh_cidr!r}")
    if isinstance(listen_port, bool) or int(listen_port) < 1024 or int(listen_port) > 65535:
        raise SovereignMeshError(f"listen_port must be 1024..65535, got {listen_port}")

    normalized = _normalize_mesh_nodes(nodes, net)
    configs = {
        cur["name"]: _render_wg_node_config(cur, normalized, net, listen_port)
        for cur in normalized
    }

    return {
        "transport": "wireguard",
        "mesh_cidr": str(net),
        "listen_port": int(listen_port),
        "k3s_flannel_args": [
            "--flannel-backend=wireguard-native",
            "--flannel-iface=wg0",
        ],
        "node_configs": configs,
    }


def compile_netbird_staff_acl(
    *,
    private_apps_cidr: str,
    admin_cidr: str,
    allow_full_tunnel: bool = False,
) -> dict:
    """Compile least-privilege split-tunnel NetBird Keycloak group ACLs for staff remote access."""
    try:
        apps_net = ipaddress.ip_network(private_apps_cidr, strict=True)
        adm_net = ipaddress.ip_network(admin_cidr, strict=True)
    except ValueError as exc:
        raise SovereignMeshError(f"Invalid staff VPN CIDR: {exc}") from None
    if (
        not apps_net.is_private or apps_net.is_loopback or apps_net.is_link_local or apps_net.is_unspecified
        or not adm_net.is_private or adm_net.is_loopback or adm_net.is_link_local or adm_net.is_unspecified
    ):
        raise SovereignMeshError("Staff VPN target CIDRs must be private RFC1918 networks")
    if allow_full_tunnel:
        raise SovereignMeshError("Full-tunnel 0.0.0.0/0 routing is refused by default; use split-tunnel private routes")
    return {
        "provider": "netbird",
        "licence": "BSD-3-Clause",
        "identity_provider": "keycloak-oidc",
        "split_tunnel": True,
        "policies": [
            {
                "name": "staff-private-apps",
                "source_keycloak_group": "access-vpn",
                "destination_cidrs": [str(apps_net)],
                "ports": [443],
                "protocol": "tcp",
            },
            {
                "name": "platform-admins-management",
                "source_keycloak_group": "platform-admins",
                "destination_cidrs": [str(apps_net), str(adm_net)],
                "ports": [22, 443, 6443],
                "protocol": "tcp",
            },
        ],
    }
