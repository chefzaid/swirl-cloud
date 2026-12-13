# ADR 0080: Managed-Service Operating Model and Licence Boundary

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0037](0037-project-tenancy.md), [ADR 0043](0043-cloud-control-plane-cozystack-ubicloud.md), [ADR 0065](0065-fleet-architecture-outbound-only.md), [ADR 0068](0068-cyber-resilience-act-classification.md)

## Context

Swirl operates two distinct commercial delivery models on the same open-source
platform:

1. **Part IV — Customer-Hosted Swirl Cloud (Product):** installed on servers
   owned or rented by the customer, who holds the recovery kit and Vault unseal
   keys.
2. **Part V — Managed Swirl Cloud (Vendor-Operated):** operated by Swirl on EU
   bare-metal servers for organizations that want fixed monthly prices without
   running Kubernetes or bare-metal Linux themselves (§39, §54).

To satisfy customer security questionnaires, ISO 27001 / NIS2 / DORA audits,
and Swirl Cloud's §32 licence decisions (2026-11-28), the managed-service model
must define server ownership, key custody, strict cross-customer access
isolation, incident notification duties, and non-OSI licence boundaries.

## Decision

1. **EU hosting & account ownership:**
   - Managed installations run strictly on **EU-headquartered bare-metal
     providers** (OVHcloud EU or Hetzner EU — `GRA`, `SBG`, `RBX`, `FSN1`,
     `NBG1`, `HEL1`) with zero non-EU sub-processors on the data plane.
   - Under **Dedicated Managed**, either the customer holds the provider
     account directly (granting Swirl scoped API/SSH access) or Swirl holds the
     account on a dedicated bare-metal lease billed as a fixed monthly fee.
   - Under **Multi-Tenant Managed Cloud** (Part V), Swirl holds the bare-metal
     provider accounts and isolates tenants via project namespaces, Kube-OVN
     VPCs, KubeVirt hypervisor boundaries, and encrypted volumes.
2. **Recovery kit & Vault unseal key custody:**
   - **Customer-hosted & Vendor-Assisted installs:** the customer holds the
     recovery kit and Shamir shares / external KMS keys exclusively; Swirl
     retains zero copy after handover (`./install.sh --acceptance`).
   - **Managed installations:** Swirl operates Vault auto-unseal via a
     dedicated per-customer EU Transit/KMS boundary (never a shared root key
     across customers) and offers optional **Hold-Your-Own-Key (HYOK) KMS
     kill-switch** so regulated customers retain cryptographic revocation
     authority.
3. **Zero shared operator credentials across customers:**
   - Operators never use shared administrator accounts, static SSH keys, or
     long-lived kubeconfigs across customer installations.
   - Every operator session is authorized per customer via **customer-approved
     time-boxed support access** (<= 8 hours, OpenSSH CA certificate via
     `support_access_broker.py`), logged in the customer's hash-chained
     **Operator Transparency Log** (`operator_transparency_log.py`).
4. **Strict §32 Licence Boundary (Non-OSI components):**
   - Per the 2026-11-28 licence decisions (§32), components under **Elastic
     License 2.0** (Elasticsearch, Kibana) and **SSPL-1.0** (MongoDB) are
     **never offered to third parties as a hosted or managed SaaS service**.
   - Managed offerings use exclusively OSI-approved substitutes on the managed
     data plane (**PostgreSQL**, **Valkey** `BSD-3-Clause`, **Apache Kafka**
     `Apache-2.0`, **OpenBao** `MPL-2.0`, **OpenSearch** `Apache-2.0` /
     **VictoriaLogs** `Apache-2.0`, **Grafana** / **Prometheus** `Apache-2.0`)
     unless deployed inside a single-tenant customer-owned installation where
     the customer operates under upstream self-hosted terms.
5. **Incident notification duty:**
   - Security or personal-data incidents follow statutory EU timelines: initial
     early warning within **24 hours** (NIS2 Art. 23 / CRA Art. 14) and formal
     notification within **72 hours** (GDPR Art. 33) to the customer's named
     security contact, recorded in the customer's transparency log and evidence
     pack.

## Consequences

- Customers, auditors, and sales collateral share one unambiguous operational
  and legal contract, documented in [Managed Service Guide](../guides/managed-service.md)
  and [Support Policy](../support-policy.md).
