# Swirl Cloud EU server module — Hetzner Cloud (TODO §33)
# Credentials are supplied exclusively via HCLOUD_TOKEN environment variable (never in tfvars).

terraform {
  required_version = ">= 1.8.0"
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.48"
    }
  }
}

resource "hcloud_network" "swirl_private" {
  name     = "${var.cluster_name}-private"
  ip_range = var.private_cidr
}

resource "hcloud_network_subnet" "swirl_subnet" {
  network_id   = hcloud_network.swirl_private.id
  type         = "cloud"
  network_zone = "eu-central"
  ip_range     = var.private_cidr
}

resource "hcloud_ssh_key" "operator" {
  name       = "${var.cluster_name}-operator"
  public_key = var.ssh_public_key
}

resource "hcloud_firewall" "swirl_edge" {
  name = "${var.cluster_name}-edge"
  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "443"
    source_ips = ["0.0.0.0/0", "::/0"]
  }
  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "80"
    source_ips = ["0.0.0.0/0", "::/0"]
  }
  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "22"
    source_ips = var.ssh_allowed_cidrs
  }
}

resource "hcloud_server" "nodes" {
  count       = var.node_count
  name        = "${var.cluster_name}-node-${format("%02d", count.index + 1)}"
  server_type = var.server_type
  image       = var.os_image
  location    = var.location
  ssh_keys    = [hcloud_ssh_key.operator.id]
  firewall_ids = [hcloud_firewall.swirl_edge.id]
  user_data   = <<-CLOUDINIT
    #cloud-config
    ssh_pwauth: false
    disable_root: true
    package_update: true
  CLOUDINIT

  network {
    network_id = hcloud_network.swirl_private.id
  }
  depends_on = [hcloud_network_subnet.swirl_subnet]
}
