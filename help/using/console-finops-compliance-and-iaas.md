---
title: "Console: FinOps, compliance, fleet and IaaS"
description: Track live EUR cost allocation and invoices, export OSCAL compliance evidence, manage HYOK and auditors, operate fleets, and model IaaS workloads.
order: 9
updated: 2026-12-19
---

The Swirl Cloud Console includes governance, financial, multi-cluster, and IaaS workspaces designed for platform owners, security officers, auditors, and managed-service partners.

## FinOps, metering and quotas

Open **FinOps & Quotas** (`G` then `F`) to track real cluster consumption, allocate fixed server costs across namespaces, and trim idle spend:

- **Live Prometheus metering:** Shows real-time CPU, memory, and persistent storage usage alongside requested capacity for every namespace and environment.
- **Monthly EUR cost allocation:** Splits recorded server and shared platform costs across namespaces and highlights idle capacity (see [capacity, sizing and cost reporting](../operations/capacity-and-costs.md)).
- **SHA-256 sealed invoices and FOCUS 1.0 export:** Generate tamper-evident monthly cost statements sealed with a SHA-256 digest, or download a FinOps Open Cost and Usage Specification (FOCUS 1.0) CSV for finance systems.
- **Price Promise lock:** Pin reference unit pricing for an organization so multi-month budget projections stay predictable.
- **Non-production office-hours auto-sleep:** Schedule automatic scale-to-zero and morning wake CronJobs for `int` and `uat` namespaces to reclaim compute overnight and on weekends.
- **Hyperscaler cost comparison:** Compare your fixed bare-metal monthly spend against equivalent on-demand AWS pricing for the same compute and storage footprint.

### Set your own prices with the rate card

Companies that run Swirl Cloud on their own servers can replace the published prices with their own. Open **FinOps & Quotas**, then the **Rate Card & Pricing** tab. Owners and administrators can edit; everyone else sees the card read-only.

1. Enter a **currency** code such as `EUR`, `CHF` or `GBP`. It labels every price in the console; amounts are not converted.
2. Change the **live metering and AI unit rates**: the monthly price of one requested vCPU, one GiB of RAM in use, one GiB of persistent volume, one GiB of off-site backup storage, one dedicated GPU card, and local AI gateway prompt and completion prices per 1M tokens. Namespace metering, sealed invoices, and the AI gateway simulator use these rates.
3. Type a new monthly price next to any **size** (virtual machines, volumes, managed databases, Kubernetes, buckets, CI runners, load balancers and public IPs). Use the filter to find a size quickly. Clear a field to go back to the published price.
4. Select **Save changes**. The console refuses a price that makes a larger size cheaper than a smaller one in the same family.

Changes apply to new orders, quotes, resizes, metering and invoices. Resources that already exist keep the price that was locked when they were ordered. Every change is written to the audit trail with its before and after values. **Export JSON** saves the card to a file and **Import JSON** loads one, replacing every current override; **Reset to catalogue** returns to the published prices.

## Compliance, OSCAL and Security Trust

Open **Compliance** (`G` then `C`) and **Security & Trust** (`G` then `S`) to prove platform posture continuously without manual spreadsheets:

- **Nine frameworks, 32 live checks:** Evaluates live Prometheus metrics continuously against NIS2, ISO 27001, DORA, GDPR, CIS Kubernetes Benchmark, SOC 2, HDS, BSI C5, and the EU AI Act.
- **OSCAL and GRC exports:** Download machine-readable NIST OSCAL 1.2.3 assessment results or structured evidence bundles formatted for Vanta, Drata, and Copla.
- **Auditor's Room:** Generate a time-limited, token-scoped, strictly read-only workspace link for external auditors so they can inspect live compliance checks, SHA-256 evidence digests, and audit trails without holding cluster credentials.
- **Customer-approved Support Access:** Issue time-boxed (up to 8 hours), explicitly approved support access grants with full session accountability and instant one-click revocation.
- **Hold Your Own Key (HYOK) kill-switch:** Inspect Vault Transit encryption keys and, in an emergency sovereignty or incident scenario, trigger a cryptographic key lock or verified restore drill with dual-record auditing.

## Partner and Fleet Studio

Open **Partner & Fleet** when operating multiple Swirl Cloud clusters or delivering a branded platform to customers:

- **HMAC cluster heartbeat enrollment:** Enroll remote clusters using signed HMAC heartbeats to monitor Kubernetes version, node readiness, backup freshness, and alert totals in one zero-PII fleet overview.
- **Live white-label branding:** Customize organization name, logo, and primary and accent palette colors with automatic WCAG contrast checks across both the Cloud Console and Keycloak sign-in screens.

## IaaS Sandbox and Exit Studio

Open **IaaS & Exit Studio** to design infrastructure stacks, plan migrations off proprietary hypervisors, and verify full data portability:

- **Self-service IaaS wizards, golden images and capability checks:** Model Virtual Machines (including digest-pinned golden OS image manifests with end-of-life filtering, GPU passthrough, and AMD SEV-SNP confidential compute), Private VPCs, Cloud Firewalls (ingress and egress rules), TLS Telemetry Drains, WireGuard VPN tunnels, browser-based development workspaces, Managed PostgreSQL clusters with Point-in-Time Recovery (PITR), Valkey caches, Kamaji control-plane Kubernetes clusters, and S3-compatible buckets. Every wizard validates RBAC, quotas, and rate-card prices, flags resource types whose cluster operator is not yet installed, and emits identical **Kubernetes YAML**, full 12-kind **OpenTofu HCL**, and **`swirl` CLI** commands (plus one-click live apply into the tenant namespace when running with the live cluster driver).
- **Scheduled drift detection:** Open **Approvals & Drift** to review the control plane's continuous background reconciliation sweep comparing desired records against live cluster objects, trigger an immediate refresh, and inspect missing or orphaned resources before alerting fires.
- **Audited VM serial and VNC console:** Open a single-use SHA-256 console ticket from any running virtual machine to connect over an audited RFC 6455 WebSocket proxy directly in the browser or from the CLI. Tickets are never placed in URL query strings, expire automatically, and write open, connect, and close events to the audit trail.
- **VMware RVTools and VDDK migration planner:** Upload or paste an RVTools inventory summary to map legacy VMware clusters into right-sized bare-metal Swirl Cloud nodes, flag migration blockers such as raw device mappings, estimate annual savings, and generate or apply disk-import and VM manifests for KVM clusters.
- **EU Data Act zero-fee exit export:** Download a single deterministic, SHA-256-sealed `.tar.gz` portability bundle (`switching-schedule.json`, `control-plane-state.json`, `infrastructure.tf`, `manifests.yaml`, `SHA256SUMS`, and `MANIFEST.json`, containing zero secrets) with one click for zero-lock-in migration.

> **Sandbox note:** On clusters without enrolled KVM hypervisor nodes, IaaS wizards run in `driver: memory` sandbox mode so teams can validate quotas, pricing, and GitOps manifests safely before enabling `driver: kubectl`.

## Learn more

- [Using the Cloud Console and Diagnostics Hub](cloud-console.md)
- [Console: IAM, secrets, webhooks, apps and AI](console-iam-secrets-and-apps.md)
- [Capacity, sizing and cost reporting](../operations/capacity-and-costs.md)
- [Security and compliance](../operations/security.md)
- [Backups and restore](../operations/backups-and-restore.md)
