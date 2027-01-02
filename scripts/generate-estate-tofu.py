#!/usr/bin/env python3
"""Generate OpenTofu HCL modules to install Swirl Cloud on OpenStack or Apache CloudStack (TODO §57).

Takes one provider-neutral estate input file (YAML or JSON) and renders complete
OpenTofu configuration for either:
- OpenStack (private OpenStack, OVHcloud Public Cloud, Infomaniak, Cleura)
- Apache CloudStack (private estates and EU hosting providers)

Enforces Swirl Cloud security defaults: odd control-plane counts (1 or 3), private
RFC1918 cluster network, anti-affinity across hypervisors, and restricted SSH CIDRs
(0.0.0.0/0 SSH is refused).
"""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import sys

try:
    import yaml
except ImportError:
    yaml = None

CLUSTER_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}\Z")


class EstateConfigError(ValueError):
    """Raised when an estate input specification violates Swirl Cloud constraints."""


def load_spec(path):
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json" or yaml is None:
        data = json.loads(raw)
    else:
        data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise EstateConfigError("Estate spec must be a mapping")
    return data


def _parse_estate_int(spec, key, default, err_prefix):
    raw = spec.get(key, default)
    try:
        return -1 if isinstance(raw, bool) else int(raw)
    except (TypeError, ValueError):
        raise EstateConfigError(f"{err_prefix}, got {raw!r}") from None


def _validate_estate_cidrs(spec):
    cidr_str = str(spec.get("privateCidr") or "10.250.0.0/20")
    try:
        net = ipaddress.ip_network(cidr_str, strict=True)
    except ValueError as exc:
        raise EstateConfigError(f"Invalid privateCidr {cidr_str!r}: {exc}") from None
    if not isinstance(net, ipaddress.IPv4Network) or not net.is_private or net.is_loopback or net.is_link_local or net.is_multicast:
        raise EstateConfigError(f"privateCidr {cidr_str!r} must be an RFC1918 IPv4 private range")

    raw_ssh = spec.get("allowedSshCidrs")
    if not isinstance(raw_ssh, (list, tuple)) or not raw_ssh:
        raise EstateConfigError("allowedSshCidrs must be a non-empty list of operator CIDRs")
    ssh_cidrs = list(raw_ssh)
    for c in ssh_cidrs:
        try:
            c_net = ipaddress.ip_network(str(c), strict=False)
        except ValueError as exc:
            raise EstateConfigError(f"Invalid SSH CIDR {c!r}: {exc}") from None
        if c_net.prefixlen <= 1:
            raise EstateConfigError("Refusing open/split-world SSH CIDR (/0 or /1); specify operator bastion/VPN CIDRs")
    return str(net), [str(c) for c in ssh_cidrs]


def validate_spec(spec):
    name = str(spec.get("clusterName") or "").strip()
    if not CLUSTER_NAME_RE.fullmatch(name):
        raise EstateConfigError(f"Invalid clusterName {name!r}: lowercase alphanumeric + hyphen, 2..32 chars")

    cp_count = _parse_estate_int(spec, "controlPlaneCount", 1, "controlPlaneCount must be an integer (1, 3, or 5)")
    if cp_count not in (1, 3, 5):
        raise EstateConfigError(f"controlPlaneCount must be odd (1, 3, or 5) for etcd quorum, got {spec.get('controlPlaneCount', 1)!r}")

    worker_count = _parse_estate_int(spec, "workerCount", 2, "workerCount must be an integer between 0 and 100")
    if worker_count < 0 or worker_count > 100:
        raise EstateConfigError(f"workerCount must be between 0 and 100, got {spec.get('workerCount', 2)!r}")

    private_cidr, ssh_cidrs = _validate_estate_cidrs(spec)

    data_gib = _parse_estate_int(spec, "dataVolumeGiB", 200, "dataVolumeGiB must be an integer >= 40")
    if data_gib < 40:
        raise EstateConfigError("dataVolumeGiB must be at least 40 GiB")

    return {
        "clusterName": name,
        "region": str(spec.get("region") or "eu-west-1"),
        "zone": str(spec.get("zone") or "nova"),
        "controlPlaneCount": cp_count,
        "workerCount": worker_count,
        "controlPlaneFlavor": str(spec.get("controlPlaneFlavor") or "b3-32"),
        "workerFlavor": str(spec.get("workerFlavor") or "b3-64"),
        "imageName": str(spec.get("imageName") or "Ubuntu 24.04"),
        "dataVolumeGiB": data_gib,
        "privateCidr": private_cidr,
        "externalNetwork": str(spec.get("externalNetwork") or "Ext-Net"),
        "allowedSshCidrs": ssh_cidrs,
        "storageBackend": str(spec.get("storageBackend") or "csi"),
    }


def _hcl_str(val):
    escaped = str(val).replace("${", "$${").replace("%{", "%%{")
    return json.dumps(escaped)


def _openstack_instance_hcl(resource_name, *, count, name_prefix, image_name, flavor_name):
    return f"""resource "openstack_compute_instance_v2" "{resource_name}" {{
  count           = {count}
  name            = "{name_prefix}-${{count.index + 1}}"
  image_name      = {_hcl_str(image_name)}
  flavor_name     = {_hcl_str(flavor_name)}
  key_pair        = openstack_compute_keypair_v2.operator.name
  security_groups = [openstack_networking_secgroup_v2.cluster.name]

  scheduler_hints {{
    group = openstack_compute_servergroup_v2.anti_affinity.id
  }}

  network {{
    uuid = openstack_networking_network_v2.private.id
  }}
}}"""


def _openstack_secgroup_rules_hcl(cfg, ssh_rules):
    return f"""resource "openstack_networking_secgroup_v2" "cluster" {{
  name        = "{cfg["clusterName"]}-sg"
  description = "Swirl Cloud hardened cluster security group"
}}

{ssh_rules}

resource "openstack_networking_secgroup_rule_v2" "https_ingress" {{
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 443
  port_range_max    = 443
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = openstack_networking_secgroup_v2.cluster.id
}}

resource "openstack_networking_secgroup_rule_v2" "cluster_internal" {{
  direction         = "ingress"
  ethertype         = "IPv4"
  remote_ip_prefix  = {_hcl_str(cfg["privateCidr"])}
  security_group_id = openstack_networking_secgroup_v2.cluster.id
}}"""


def _openstack_header_and_net_hcl(cfg, ssh_rules):
    return f"""# Generated by scripts/generate-estate-tofu.py (estate=openstack, TODO §57).
# Compatible with OpenTofu >= 1.8 and OpenStack / OVHcloud / Infomaniak / Cleura.

terraform {{
  required_version = ">= 1.8.0"
  required_providers {{
    openstack = {{
      source  = "registry.opentofu.org/terraform-provider-openstack/openstack"
      version = "~> 2.1"
    }}
  }}
}}

variable "ssh_public_key" {{
  type        = string
  description = "Operator SSH public key injected via cloud-init"
}}

provider "openstack" {{
  region = {_hcl_str(cfg["region"])}
}}

resource "openstack_compute_keypair_v2" "operator" {{
  name       = "{cfg["clusterName"]}-operator"
  public_key = var.ssh_public_key
}}

resource "openstack_networking_network_v2" "private" {{
  name           = "{cfg["clusterName"]}-net"
  admin_state_up = true
}}

resource "openstack_networking_subnet_v2" "private" {{
  name       = "{cfg["clusterName"]}-subnet"
  network_id = openstack_networking_network_v2.private.id
  cidr       = {_hcl_str(cfg["privateCidr"])}
  ip_version = 4
}}

{_openstack_secgroup_rules_hcl(cfg, ssh_rules)}"""


def _openstack_compute_and_lb_hcl(cfg, cp_block, worker_block):
    return f"""resource "openstack_compute_servergroup_v2" "anti_affinity" {{
  name     = "{cfg["clusterName"]}-anti-affinity"
  policies = ["soft-anti-affinity"]
}}

{cp_block}

resource "openstack_blockstorage_volume_v3" "control_plane_data" {{
  count = {cfg["controlPlaneCount"]}
  name  = "{cfg["clusterName"]}-cp-data-${{count.index + 1}}"
  size  = {cfg["dataVolumeGiB"]}
}}

resource "openstack_compute_volume_attach_v2" "control_plane_data" {{
  count       = {cfg["controlPlaneCount"]}
  instance_id = openstack_compute_instance_v2.control_plane[count.index].id
  volume_id   = openstack_blockstorage_volume_v3.control_plane_data[count.index].id
}}

{worker_block}

resource "openstack_lb_loadbalancer_v2" "ingress" {{
  name          = "{cfg["clusterName"]}-lb"
  vip_subnet_id = openstack_networking_subnet_v2.private.id
}}

resource "openstack_lb_listener_v2" "https" {{
  name            = "{cfg["clusterName"]}-https"
  protocol        = "TCP"
  protocol_port   = 443
  loadbalancer_id = openstack_lb_loadbalancer_v2.ingress.id
}}

output "estate_handover" {{
  value = {{
    estate           = "openstack"
    cluster_name     = {_hcl_str(cfg["clusterName"])}
    storage_backend  = {_hcl_str(cfg["storageBackend"])}
    lb_vip           = openstack_lb_loadbalancer_v2.ingress.vip_address
    control_planes   = [for n in openstack_compute_instance_v2.control_plane : n.access_ip_v4]
    workers          = [for n in openstack_compute_instance_v2.worker : n.access_ip_v4]
  }}
}}"""


def render_openstack_hcl(cfg):
    """Render OpenTofu HCL for OpenStack (OVHcloud, Infomaniak, Cleura, private OpenStack)."""
    ssh_rules = "\n".join(
        f"""resource "openstack_networking_secgroup_rule_v2" "ssh_{idx}" {{
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 22
  port_range_max    = 22
  remote_ip_prefix  = {_hcl_str(cidr)}
  security_group_id = openstack_networking_secgroup_v2.cluster.id
}}"""
        for idx, cidr in enumerate(cfg["allowedSshCidrs"])
    )
    cp_block = _openstack_instance_hcl(
        "control_plane", count=cfg["controlPlaneCount"], name_prefix=f"{cfg['clusterName']}-cp",
        image_name=cfg["imageName"], flavor_name=cfg["controlPlaneFlavor"],
    )
    worker_block = _openstack_instance_hcl(
        "worker", count=cfg["workerCount"], name_prefix=f"{cfg['clusterName']}-worker",
        image_name=cfg["imageName"], flavor_name=cfg["workerFlavor"],
    )
    return (
        _openstack_header_and_net_hcl(cfg, ssh_rules)
        + "\n\n"
        + _openstack_compute_and_lb_hcl(cfg, cp_block, worker_block)
        + "\n"
    )


def _cloudstack_instance_hcl(resource_name, *, count, name_prefix, offering, template, zone):
    return f"""resource "cloudstack_instance" "{resource_name}" {{
  count              = {count}
  name               = "{name_prefix}-${{count.index + 1}}"
  service_offering   = {_hcl_str(offering)}
  template           = {_hcl_str(template)}
  network_id         = cloudstack_network.private.id
  zone               = {_hcl_str(zone)}
  keypair            = cloudstack_ssh_keypair.operator.name
  affinity_group_ids = [cloudstack_affinity_group.anti_affinity.id]
}}"""


_CLOUDSTACK_PROVIDER_HCL_HEADER = """# Generated by scripts/generate-estate-tofu.py (estate=cloudstack, TODO §57).
# Compatible with OpenTofu >= 1.8 and Apache CloudStack >= 4.19.

terraform {
  required_version = ">= 1.8.0"
  required_providers {
    cloudstack = {
      source  = "registry.opentofu.org/cloudstack/cloudstack"
      version = "~> 0.5"
    }
  }
}

variable "cloudstack_api_url" {
  type = string
}

variable "cloudstack_api_key" {
  type      = string
  sensitive = true
}

variable "cloudstack_secret_key" {
  type      = string
  sensitive = true
}

variable "ssh_public_key" {
  type        = string
  description = "Operator SSH public key registered in CloudStack"
}

provider "cloudstack" {
  api_url    = var.cloudstack_api_url
  api_key    = var.cloudstack_api_key
  secret_key = var.cloudstack_secret_key
}
"""


def _cloudstack_provider_and_net_hcl(cfg):
    return _CLOUDSTACK_PROVIDER_HCL_HEADER + f"""
resource "cloudstack_ssh_keypair" "operator" {{
  name       = "{cfg["clusterName"]}-operator"
  public_key = var.ssh_public_key
}}

resource "cloudstack_vpc" "cluster" {{
  name         = "{cfg["clusterName"]}-vpc"
  cidr         = {_hcl_str(cfg["privateCidr"])}
  vpc_offering = "Default VPC offering"
  zone         = {_hcl_str(cfg["zone"])}
}}

resource "cloudstack_network" "private" {{
  name             = "{cfg["clusterName"]}-net"
  cidr             = {_hcl_str(cfg["privateCidr"])}
  network_offering = "DefaultIsolatedNetworkOfferingForVpcNetworks"
  vpc_id           = cloudstack_vpc.cluster.id
  zone             = {_hcl_str(cfg["zone"])}
}}"""


def _cloudstack_compute_and_lb_hcl(cfg, ssh_cidr_list, cp_block, worker_block):
    return f"""resource "cloudstack_affinity_group" "anti_affinity" {{
  name = "{cfg["clusterName"]}-anti-affinity"
  type = "host anti-affinity"
}}

{cp_block}

resource "cloudstack_disk" "control_plane_data" {{
  count              = {cfg["controlPlaneCount"]}
  name               = "{cfg["clusterName"]}-cp-data-${{count.index + 1}}"
  attach             = true
  disk_offering      = "Custom"
  size               = {cfg["dataVolumeGiB"]}
  virtual_machine_id = cloudstack_instance.control_plane[count.index].id
  zone               = {_hcl_str(cfg["zone"])}
}}

{worker_block}

resource "cloudstack_ipaddress" "ingress" {{
  vpc_id = cloudstack_vpc.cluster.id
  zone   = {_hcl_str(cfg["zone"])}
}}

resource "cloudstack_firewall" "ssh" {{
  ip_address_id = cloudstack_ipaddress.ingress.id
  rule {{
    cidr_list = [{ssh_cidr_list}]
    protocol  = "tcp"
    ports     = ["22"]
  }}
}}

resource "cloudstack_loadbalancer_rule" "https" {{
  name          = "{cfg["clusterName"]}-https"
  ip_address_id = cloudstack_ipaddress.ingress.id
  algorithm     = "roundrobin"
  network_id    = cloudstack_network.private.id
  private_port  = 443
  public_port   = 443
  member_ids    = cloudstack_instance.control_plane[*].id
}}

output "estate_handover" {{
  value = {{
    estate          = "cloudstack"
    cluster_name    = {_hcl_str(cfg["clusterName"])}
    storage_backend = {_hcl_str(cfg["storageBackend"])}
    lb_ip           = cloudstack_ipaddress.ingress.ip_address
    control_planes  = cloudstack_instance.control_plane[*].ip_address
    workers         = cloudstack_instance.worker[*].ip_address
  }}
}}"""


def render_cloudstack_hcl(cfg):
    """Render OpenTofu HCL for Apache CloudStack estates."""
    ssh_cidr_list = ", ".join(_hcl_str(c) for c in cfg["allowedSshCidrs"])
    cp_block = _cloudstack_instance_hcl(
        "control_plane", count=cfg["controlPlaneCount"], name_prefix=f"{cfg['clusterName']}-cp",
        offering=cfg["controlPlaneFlavor"], template=cfg["imageName"], zone=cfg["zone"],
    )
    worker_block = _cloudstack_instance_hcl(
        "worker", count=cfg["workerCount"], name_prefix=f"{cfg['clusterName']}-worker",
        offering=cfg["workerFlavor"], template=cfg["imageName"], zone=cfg["zone"],
    )
    return (
        _cloudstack_provider_and_net_hcl(cfg)
        + "\n\n"
        + _cloudstack_compute_and_lb_hcl(cfg, ssh_cidr_list, cp_block, worker_block)
        + "\n"
    )


def generate_estate(spec_path, estate, output_dir):
    cfg = validate_spec(load_spec(spec_path))
    if estate == "openstack":
        hcl = render_openstack_hcl(cfg)
    elif estate == "cloudstack":
        hcl = render_cloudstack_hcl(cfg)
    else:
        raise EstateConfigError(f"Unsupported estate {estate!r}; choose 'openstack' or 'cloudstack'")
    out = Path(output_dir)
    if out.is_symlink():
        raise EstateConfigError(f"Refusing to write OpenTofu module through symlinked directory: {out}")
    out.mkdir(parents=True, exist_ok=True)
    main_tf = out / "main.tf"
    if main_tf.is_symlink():
        raise EstateConfigError(f"Refusing to write OpenTofu module through symlink: {main_tf}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(main_tf, flags, 0o644), "w", encoding="utf-8") as handle:
        handle.write(hcl)
    return {"estate": estate, "clusterName": cfg["clusterName"], "main_tf": str(main_tf)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("spec", help="Path to estate specification YAML or JSON")
    parser.add_argument("--estate", required=True, choices=("openstack", "cloudstack"))
    parser.add_argument("--output", required=True, help="Output directory for generated OpenTofu module")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = parser.parse_args()

    try:
        result = generate_estate(args.spec, args.estate, args.output)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"Generated {result['estate']} OpenTofu module -> {result['main_tf']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
