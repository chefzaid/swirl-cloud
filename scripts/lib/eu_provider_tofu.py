#!/usr/bin/env python3
"""EU bare-metal / cloud OpenTofu provider module selector and input validator (TODO §33).

Supports ordering and preparing EU-resident servers across OVHcloud and Hetzner
Cloud while keeping the generic already-installed-server path as the default.
Refuses non-EU datacenter regions, invalid SSH keys, and API tokens in tfvars.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
MODULES_DIR = ROOT / "opentofu/modules"
PROVIDERS_DIR = MODULES_DIR
CLUSTER_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}[a-z0-9]\Z")
SSH_KEY_RE = re.compile(r"^(?:ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa)\s+[A-Za-z0-9+/=]{32,}(?:\s+\S.*)?\Z")

EU_PROVIDER_CATALOG = {
    "generic": {
        "display_name": "Generic / Already-installed EU Linux server (default)",
        "module_dir": None,
        "regions": ["eu-on-premise"],
        "required_env_vars": [],
    },
    "ovhcloud": {
        "display_name": "OVHcloud (EU vRack + DNS)",
        "module_dir": "ovhcloud",
        "regions": ["GRA11", "GRA9", "SBG5", "DE1", "WAW1", "EU-WEST-PAR"],
        "required_env_vars": ["OVH_ENDPOINT", "OVH_APPLICATION_KEY", "OVH_APPLICATION_SECRET", "OVH_CONSUMER_KEY"],
    },
    "hetzner": {
        "display_name": "Hetzner Cloud (EU Private Network + Firewall)",
        "module_dir": "hetzner",
        "regions": ["fsn1", "nbg1", "hel1"],
        "required_env_vars": ["HCLOUD_TOKEN"],
    },
}


class EuProviderError(ValueError):
    """Raised when provider module inputs violate EU sovereignty or security rules."""


def _validate_private_cidr(prov: str, private_cidr: str) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(private_cidr, strict=True)
    except ValueError as exc:
        raise EuProviderError(f"Invalid private_cidr {private_cidr!r}: {exc}") from None
    if not net.is_private or net.version != 4 or net.is_loopback or net.is_link_local or net.is_unspecified:
        raise EuProviderError(f"private_cidr must be a private RFC1918 IPv4 CIDR, got {private_cidr!r}")
    if prov == "ovhcloud" and net.prefixlen > 24:
        raise EuProviderError(f"OVHcloud private_cidr must be /24 or larger to fit the DHCP pool (.10-.250), got {private_cidr!r}")
    return net


def _validate_common_provider_inputs(
    prov: str,
    spec: dict,
    region: str,
    ssh_public_key: str,
    private_cidr: str,
    node_count: int,
) -> tuple[str, str, ipaddress.IPv4Network, Path]:
    reg = str(region or "").strip()
    if reg not in spec["regions"]:
        raise EuProviderError(
            f"Region {reg!r} is not an approved EU/EEA region for {prov}; allowed: {', '.join(spec['regions'])}"
        )
    raw_ssh_key = str(ssh_public_key or "").strip()
    if "\n" in raw_ssh_key or "\r" in raw_ssh_key or not SSH_KEY_RE.fullmatch(raw_ssh_key):
        raise EuProviderError("A valid single-line OpenSSH public key is required (password SSH is disabled)")
    net = _validate_private_cidr(prov, private_cidr)
    if isinstance(node_count, bool) or not isinstance(node_count, int) or node_count < 1 or node_count > 9:
        raise EuProviderError(f"node_count must be an integer 1..9, got {node_count!r}")
    module_path = PROVIDERS_DIR / spec["module_dir"]
    if not (module_path / "main.tf").is_file():
        raise EuProviderError(f"OpenTofu module missing at {module_path}")
    return reg, raw_ssh_key, net, module_path


def _validate_hetzner_ssh_cidrs(ssh_allowed_cidrs: list[str] | None) -> list[str]:
    if not isinstance(ssh_allowed_cidrs, (list, tuple)) or not ssh_allowed_cidrs:
        raise EuProviderError("Hetzner firewall requires explicit ssh_allowed_cidrs (no implicit 0.0.0.0/0 SSH)")
    norm_cidrs = []
    for c in ssh_allowed_cidrs:
        try:
            cnet = ipaddress.ip_network(str(c), strict=False)
        except ValueError as exc:
            raise EuProviderError(f"Invalid ssh_allowed_cidrs entry {c!r}: {exc}") from None
        if cnet.prefixlen <= 1:
            raise EuProviderError("Hetzner firewall refuses open/split-world (/0 or /1) CIDR in ssh_allowed_cidrs")
        norm_cidrs.append(str(cnet))
    return norm_cidrs


def build_provider_tfvars(
    *,
    provider: str,
    cluster_name: str,
    region: str,
    ssh_public_key: str,
    private_cidr: str = "10.20.0.0/24",
    node_count: int = 1,
    ssh_allowed_cidrs: list[str] | None = None,
    service_name: str = "",
) -> dict:
    """Validate EU provider inputs and render secret-free OpenTofu tfvars + env var contract."""
    prov = str(provider or "generic").strip().lower()
    if prov not in EU_PROVIDER_CATALOG:
        raise EuProviderError(f"Unsupported provider {prov!r}; expected one of {sorted(EU_PROVIDER_CATALOG)}")
    if not CLUSTER_NAME_RE.fullmatch(str(cluster_name or "").strip()):
        raise EuProviderError(f"Invalid cluster_name {cluster_name!r}")
    if prov == "generic":
        return {
            "provider": "generic",
            "module_path": None,
            "tfvars": {},
            "required_env_vars": [],
            "note": "Generic already-installed server path requires no OpenTofu provisioning.",
        }

    spec = EU_PROVIDER_CATALOG[prov]
    reg, raw_ssh_key, net, module_path = _validate_common_provider_inputs(
        prov, spec, region, ssh_public_key, private_cidr, node_count
    )

    if prov == "ovhcloud":
        if not service_name.strip():
            raise EuProviderError("OVHcloud requires service_name (Public Cloud project ID)")
        tfvars = {
            "service_name": service_name.strip(),
            "cluster_name": cluster_name.strip(),
            "region": reg,
            "private_cidr": str(net),
            "ssh_public_key": raw_ssh_key,
        }
    else:
        tfvars = {
            "cluster_name": cluster_name.strip(),
            "location": reg,
            "node_count": int(node_count),
            "private_cidr": str(net),
            "ssh_public_key": raw_ssh_key,
            "ssh_allowed_cidrs": _validate_hetzner_ssh_cidrs(ssh_allowed_cidrs),
        }

    return {
        "provider": prov,
        "module_path": str(module_path.relative_to(ROOT)),
        "tfvars": tfvars,
        "required_env_vars": list(spec["required_env_vars"]),
    }
