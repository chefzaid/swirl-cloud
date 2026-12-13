# Swirl Cloud Managed-Service Model

This guide summarizes how Swirl operates customer installations under the
Managed-Service offer, implementing [ADR 0080](../adr/0080-managed-service-model.md).

## 1. Hosting & Account Ownership

| Model | Server Account Holder | Recovery Kit & Unseal Keys | Operator Access |
|---|---|---|---|
| **Self-Hosted (Product)** | Customer | Customer only (Swirl keeps zero copy after handover) | None after acceptance |
| **Dedicated Managed** | Customer or Swirl (dedicated EU bare-metal lease) | Customer (default) or dedicated per-customer EU Transit KMS + optional HYOK kill-switch | Customer-approved <= 8h JIT OpenSSH CA session |
| **Swirl Managed Cloud (Part V)** | Swirl (OVHcloud EU / Hetzner EU) | Swirl per-environment KMS + optional customer HYOK kill-switch | Audited <= 8h JIT session; tenant isolation via KubeVirt + Kube-OVN |

## 2. Strict Per-Customer Operator Isolation

- No shared administrator login, static SSH key, or wildcard kubeconfig exists
  between customers.
- Every support intervention requires an explicit **customer-approved access
  grant** (`<= 8 hours`, scoped to read-only or named remediation) recorded in
  the installation's hash-chained **Operator Transparency Log**.
- All host telemetry is **outbound-only** ([ADR 0065](../adr/0065-fleet-architecture-outbound-only.md)):
  Swirl never requires inbound SSH or Kubernetes API exposure from the public
  internet.

## 3. Open-Source Licence Compliance (§32)

Under Swirl Cloud's §32 licence policy (2026-11-28):

- **Elasticsearch / Kibana (`Elastic-2.0`)** and **MongoDB (`SSPL-1.0`)** are
  **never** sold or operated as a multi-tenant hosted/managed SaaS service to
  third parties.
- Multi-tenant managed services run strictly on OSI-approved components
  (`PostgreSQL`, `Valkey` BSD-3-Clause, `Apache Kafka` Apache-2.0, `OpenBao`
  MPL-2.0, `Prometheus` / `Grafana` / `ClickHouse` Apache-2.0, `Garage` AGPL-3.0).

## 4. Incident Notification & Support

- **Support hours & response targets:** published in [Support Policy](../support-policy.md).
- **Security & breach notification:**
  - Early warning within **24 hours** of confirmed impact (aligned with NIS2
    Art. 23 & CRA Art. 14).
  - Formal GDPR Art. 33 / DORA Art. 19 incident report within **72 hours**.
  - Post-incident root-cause summary within **5 business days**.
- **Zero-lock-in exit:** every managed customer can export all infrastructure
  as OpenTofu HCL, volumes, database dumps, and S3 buckets with zero egress or
  exit fee (EU Data Act compliance).
