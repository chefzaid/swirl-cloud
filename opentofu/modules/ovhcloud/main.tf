# Swirl Cloud EU bare-metal / cloud server module — OVHcloud (TODO §33)
# Credentials are supplied exclusively via OVH_ENDPOINT / OVH_APPLICATION_KEY /
# OVH_APPLICATION_SECRET / OVH_CONSUMER_KEY environment variables (never in tfvars).

terraform {
  required_version = ">= 1.8.0"
  required_providers {
    ovh = {
      source  = "ovh/ovh"
      version = "~> 2.0"
    }
  }
}

resource "ovh_cloud_project_network_private" "swirl_private" {
  service_name = var.service_name
  name         = "${var.cluster_name}-vrack"
  regions      = [var.region]
  vlan_id      = var.vlan_id
}

resource "ovh_cloud_project_network_private_subnet" "swirl_subnet" {
  service_name = var.service_name
  network_id   = ovh_cloud_project_network_private.swirl_private.id
  region       = var.region
  start        = cidrhost(var.private_cidr, 10)
  end          = cidrhost(var.private_cidr, 250)
  network      = var.private_cidr
  dhcp         = true
  no_gateway   = false
}

resource "ovh_cloud_project_ssh_key" "operator" {
  service_name = var.service_name
  name         = "${var.cluster_name}-operator"
  region       = var.region
  public_key   = var.ssh_public_key
}

resource "ovh_domain_zone_record" "edge_a" {
  count     = var.dns_zone != "" && var.edge_ipv4 != "" ? 1 : 0
  zone      = var.dns_zone
  subdomain = var.dns_subdomain
  fieldtype = "A"
  ttl       = 300
  target    = var.edge_ipv4
}
