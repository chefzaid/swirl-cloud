#!/usr/bin/env python3
"""FreeRADIUS per-device network equipment authentication compiler (TODO §48).

Compiles per-device FreeRADIUS `clients.conf` blocks (one unique Vault-injected
service secret per Wi-Fi AP, NAS, printer, or VPN appliance — strictly refusing
shared passwords or wildcard `0.0.0.0/0` clients) and verifies that disabled
staff accounts are refused immediately.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

_DEVICE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}\Z")
_SECRET_ENV_RE = re.compile(r"^RADIUS_SECRET_[A-Z0-9_]{1,48}\Z")
_ALLOWED_TYPES = ("wifi-ap", "nas", "printer", "vpn-appliance", "switch")


def _compile_single_radius_client(dev: dict[str, Any], seen_names: set[str], seen_secrets: set[str]) -> str:
    name = str(dev.get("name") or "")
    dev_type = str(dev.get("type") or "")
    ip_str = str(dev.get("ip") or "")
    secret_env = str(dev.get("secretEnvVar") or "")

    if not _DEVICE_RE.fullmatch(name) or name in seen_names:
        raise ValueError(f"Duplicate or invalid device name: {name!r}")
    if dev_type not in _ALLOWED_TYPES:
        raise ValueError(f"Unsupported equipment type {dev_type!r}; expected {_ALLOWED_TYPES}")
    net = ipaddress.ip_network(ip_str, strict=False)
    if (
        net.prefixlen == 0
        or not net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_multicast
        or net.is_unspecified
    ):
        raise ValueError(f"RADIUS client {name} IP {ip_str!r} must be a private LAN address (never 0.0.0.0/0, loopback, link-local, or public)")
    if not _SECRET_ENV_RE.fullmatch(secret_env) or secret_env in seen_secrets:
        raise ValueError(
            f"RADIUS client {name} requires a unique Vault-injected RADIUS_SECRET_[A-Z0-9_]+ env var, got {secret_env!r}"
        )
    seen_names.add(name)
    seen_secrets.add(secret_env)
    ip_val = (str(net), net.network_address)[net.num_addresses == 1]
    return (
        f"client {name} {{\n"
        f"  ipaddr = {ip_val}\n"
        f"  secret = $ENV{{{secret_env}}}\n"
        f"  require_message_authenticator = yes\n"
        f"  nas_type = other\n"
        f"}}\n"
    )


def compile_radius_clients_conf(devices: list[dict[str, Any]]) -> dict[str, Any]:
    """Compile FreeRADIUS `clients.conf` with strict per-device IP & Vault secret guards."""
    if not devices:
        raise ValueError("Declare at least one RADIUS equipment client")
    seen_names: set[str] = set()
    seen_secrets: set[str] = set()
    blocks = [_compile_single_radius_client(dev, seen_names, seen_secrets) for dev in devices]
    return {
        "deviceCount": len(devices),
        "clientsConf": "\n".join(blocks),
        "sharedSecretsForbidden": True,
    }


def evaluate_equipment_login(
    *,
    username: str,
    device_name: str,
    directory_user: dict[str, Any] | None,
    required_group: str = "staff",
) -> dict[str, Any]:
    """Simulate FreeRADIUS directory lookup ensuring disabled/departed users are refused."""
    if directory_user is None:
        return {"access": "Access-Reject", "reason": "unknown-user", "device": device_name}
    if directory_user.get("enabled") is not True:
        return {"access": "Access-Reject", "reason": "account-disabled", "device": device_name}
    raw_groups = directory_user.get("groups")
    if not isinstance(raw_groups, (list, tuple, set)) or required_group not in set(raw_groups):
        return {"access": "Access-Reject", "reason": "missing-required-group", "device": device_name}
    return {"access": "Access-Accept", "reason": "authenticated-staff", "user": username, "device": device_name}
