variable "service_name" {
  type        = string
  description = "OVHcloud Public Cloud project ID"
}

variable "cluster_name" {
  type        = string
  description = "Swirl Cloud cluster identifier"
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
}

variable "private_cidr" {
  type        = string
  default     = "10.20.0.0/24"
  description = "Private vRack subnet CIDR"
}

variable "os_image" {
  type        = string
  default     = "Ubuntu 26.04"
  description = "Pinned Ubuntu LTS image matching config/platform.env SUPPORTED_SYSTEMS"
}

variable "ssh_public_key" {
  type        = string
  description = "Operator OpenSSH public key (password authentication is disabled)"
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
