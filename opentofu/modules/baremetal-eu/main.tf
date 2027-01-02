# Swirl Cloud Sovereign European Bare-Metal Dedicated Server Module (TODO §68)
# Secret-free declarative contract: provider credentials are injected strictly via
# HashiCorp Vault or environment variables (OVH_*, SCW_*, HETZNER_ROBOT_*, LEASEWEB_*,
# IKOULA_*, IONOS_*, CONTABO_*, REDFISH_*) and NEVER placed in tfvars or Git.

terraform {
  required_version = ">= 1.8.0"
}

locals {
  approved_eu_providers = toset([
    "ovhcloud",
    "scaleway",
    "hetzner",
    "leaseweb",
    "ikoula",
    "ionos",
    "contabo",
    "redfish-byo",
  ])

  bootstrap_metadata = jsonencode({
    provider   = var.provider_id
    sku        = var.sku
    hostname   = var.hostname
    datacenter = var.datacenter
    osTemplate = var.os_template
    diskLayout = var.disk_layout
    k3sRole    = var.k3s_role
    vlanId     = var.vlan_id
  })
}

resource "terraform_data" "baremetal_intent" {
  input = {
    provider_id        = var.provider_id
    sku                = var.sku
    hostname           = var.hostname
    datacenter         = var.datacenter
    os_template        = var.os_template
    disk_layout        = var.disk_layout
    k3s_role           = var.k3s_role
    vlan_id            = var.vlan_id
    bootstrap_metadata = local.bootstrap_metadata
  }

  lifecycle {
    precondition {
      condition     = contains(local.approved_eu_providers, var.provider_id)
      error_message = "provider_id must be one of the 8 approved EU bare-metal dedicated providers."
    }
  }
}
