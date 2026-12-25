variable "service_name" {
  type        = string
  description = "OVHcloud Public Cloud project ID"
}

variable "cluster_name" {
  type        = string
  description = "Swirl Cloud cluster identifier"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,31}[a-z0-9]$", var.cluster_name))
    error_message = "cluster_name must be a 3..33 char lowercase DNS-label slug starting with a letter and ending with a letter or digit."
  }
}

variable "region" {
  type        = string
  default     = "GRA11"
  description = "EU-only OVHcloud region (GRA11, SBG5, DE1, WAW1)"
  validation {
    condition     = contains(["GRA11", "GRA9", "SBG5", "DE1", "WAW1", "EU-WEST-PAR"], var.region)
    error_message = "OVHcloud region must be located inside the EU/EEA (GRA11, GRA9, SBG5, DE1, WAW1, EU-WEST-PAR)."
  }
}

variable "vlan_id" {
  type        = number
  default     = 100
  description = "vRack VLAN ID for private inter-node traffic"
  validation {
    condition     = var.vlan_id >= 1 && var.vlan_id <= 4094 && floor(var.vlan_id) == var.vlan_id
    error_message = "vlan_id must be an integer between 1 and 4094."
  }
}

variable "private_cidr" {
  type        = string
  default     = "10.20.0.0/24"
  description = "Private vRack subnet CIDR"
  validation {
    condition     = can(cidrnetmask(var.private_cidr)) && tonumber(split("/", var.private_cidr)[1]) <= 24
    error_message = "private_cidr must be a valid IPv4 CIDR block of /24 or larger (required for .10-.250 DHCP pool)."
  }
}

variable "os_image" {
  type        = string
  default     = "Ubuntu 26.04"
  description = "Pinned Ubuntu LTS image matching config/platform.env SUPPORTED_SYSTEMS"
}

variable "ssh_public_key" {
  type        = string
  description = "Operator OpenSSH public key (password authentication is disabled)"
  validation {
    condition     = !can(regex("[\r\n]", var.ssh_public_key)) && !can(regex("PRIVATE KEY", upper(var.ssh_public_key))) && can(regex("^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/=]{32,}", trimspace(var.ssh_public_key)))
    error_message = "ssh_public_key must be a single-line OpenSSH public key."
  }
}

variable "dns_zone" {
  type        = string
  default     = ""
  description = "Optional OVHcloud DNS zone for platform edge record"
}

variable "dns_subdomain" {
  type        = string
  default     = "*"
  description = "Subdomain record inside dns_zone"
}

variable "edge_ipv4" {
  type        = string
  default     = ""
  description = "Public IPv4 of the edge node or floating failover IP"
  validation {
    condition     = var.edge_ipv4 == "" || can(cidrnetmask("${var.edge_ipv4}/32"))
    error_message = "edge_ipv4 must be empty or a valid IPv4 address."
  }
}

output "private_network_id" {
  value = ovh_cloud_project_network_private.swirl_private.id
}

output "private_subnet_cidr" {
  value = var.private_cidr
}

output "region" {
  value = var.region
}
