variable "provider_id" {
  type        = string
  description = "Approved sovereign European dedicated bare-metal provider slug."
}

variable "sku" {
  type        = string
  description = "Dedicated server hardware SKU from config/eu-baremetal-providers.yaml."
}

variable "hostname" {
  type        = string
  description = "Lowercase DNS label for the physical server."
}

variable "datacenter" {
  type        = string
  description = "Approved EU/EEA datacenter code for the selected provider."
}

variable "os_template" {
  type        = string
  description = "Provider OS template identifier (Ubuntu 24.04 LTS, Debian 12, or Talos)."
}

variable "disk_layout" {
  type        = string
  default     = "raid1-nvme-luks"
  description = "Declarative disk RAID/ZFS + LUKS layout."
}

variable "k3s_role" {
  type        = string
  default     = "worker"
  description = "Swirl Cloud cluster role: control-plane, worker, hypervisor, storage, gpu, tenant, or dr-standby."
}

variable "vlan_id" {
  type        = string
  default     = ""
  description = "Optional private network ID (OVH vRack, Scaleway Private Network, Hetzner vSwitch, or 802.1Q VLAN)."
}
