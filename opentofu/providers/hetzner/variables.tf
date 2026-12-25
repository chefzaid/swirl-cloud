variable "cluster_name" {
  type        = string
  description = "Swirl Cloud cluster identifier"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,31}[a-z0-9]$", var.cluster_name))
    error_message = "cluster_name must be a 3..33 char lowercase DNS-label slug starting with a letter and ending with a letter or digit."
  }
}

variable "location" {
  type        = string
  default     = "fsn1"
  description = "EU-only Hetzner datacenter location (fsn1, nbg1, hel1)"
  validation {
    condition     = contains(["fsn1", "nbg1", "hel1"], var.location)
    error_message = "Hetzner location must be inside the EU/EEA (fsn1, nbg1, or hel1); non-EU locations are forbidden."
  }
}

variable "node_count" {
  type        = number
  default     = 1
  description = "Number of cluster nodes (1 for standard/light, 3 for HA)"
  validation {
    condition     = var.node_count >= 1 && var.node_count <= 9 && floor(var.node_count) == var.node_count
    error_message = "node_count must be an integer between 1 and 9."
  }
}

variable "server_type" {
  type        = string
  default     = "cpx51"
  description = "Hetzner x86_64 server type"
}

variable "os_image" {
  type        = string
  default     = "ubuntu-26.04"
  description = "Pinned Ubuntu LTS image matching config/platform.env SUPPORTED_SYSTEMS"
}

variable "private_cidr" {
  type        = string
  default     = "10.20.0.0/24"
  description = "Private network CIDR for inter-node communication"
  validation {
    condition     = can(cidrnetmask(var.private_cidr))
    error_message = "private_cidr must be a valid IPv4 CIDR block."
  }
}

variable "ssh_public_key" {
  type        = string
  description = "Operator OpenSSH public key (password authentication is disabled)"
  validation {
    condition     = !can(regex("[\r\n]", var.ssh_public_key)) && !can(regex("PRIVATE KEY", upper(var.ssh_public_key))) && can(regex("^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/=]{32,}", trimspace(var.ssh_public_key)))
    error_message = "ssh_public_key must be a single-line OpenSSH public key."
  }
}

variable "ssh_allowed_cidrs" {
  type        = list(string)
  description = "Source CIDRs permitted to reach SSH port 22"
  validation {
    condition     = length(var.ssh_allowed_cidrs) > 0 && !anytrue([for c in var.ssh_allowed_cidrs : endswith(trimspace(c), "/0") || endswith(trimspace(c), "/1")])
    error_message = "ssh_allowed_cidrs must be non-empty and must not open SSH to the world (/0 or /1)."
  }
}

output "node_ipv4_addresses" {
  value = hcloud_server.nodes[*].ipv4_address
}

output "private_network_id" {
  value = hcloud_network.swirl_private.id
}
