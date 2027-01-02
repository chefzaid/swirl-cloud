output "bootstrap_metadata_json" {
  description = "Secret-free JSON metadata written to /etc/swirl-cloud/baremetal-node.json during OS bootstrap."
  value       = local.bootstrap_metadata
}

output "enroll_command" {
  description = "Signed Swirl Cloud node-enrollment command for this dedicated server."
  value       = "sudo ./scripts/lib/node-enrollment.sh --role ${var.k3s_role == "control-plane" ? "server" : "agent"} --node-name ${var.hostname} --provider ${var.provider_id} --region ${var.datacenter}"
}
