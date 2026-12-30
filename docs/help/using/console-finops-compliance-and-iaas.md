---
title: "Console: FinOps, compliance, fleet and IaaS"
description: Track live EUR cost allocation and invoices, export OSCAL compliance evidence, manage HYOK and auditors, operate fleets, and model IaaS workloads.
order: 9
updated: 2026-12-25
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

## Live Cloud IaaS, DBaaS, Kubernetes and Exit Studio

Open **Resources**, **Hypervisor Hosts**, **S3 & Telemetry Drains**, or **Org Policy & Exit** to provision and operate full Ubicloud + Cozystack parity workloads with zero lock-in:

- **Self-service 19-kind IaaS & DBaaS provisioning:** Provision KubeVirt KVM Virtual Machines (from `vm-micro-1` burstable micro VMs up to dedicated/GPU shapes, with 8 upstream SHA-256 verified 2026 CDI golden images including Ubuntu 26.04 LTS, Debian 13, AlmaLinux 10, Rocky 10, and Talos 1.15, plus reboot, hot-attach/detach block volumes, cloud-init IMDS metadata, per-resource live Prometheus metrics, GPU passthrough, and AMD SEV-SNP confidential compute), Managed Kubernetes (Clastix Kamaji + Cluster API with zero-secret Keycloak OIDC kubeconfigs, worker & GPU node pools, and skew-checked rolling upgrades), Managed Databases (CloudNativePG PostgreSQL with read replicas, major upgrades `16 -> 17 -> 18`, instant CoW forks, live CNPG metrics, and minute-level WAL PITR; plus MariaDB, ClickHouse, Valkey, Apache Kafka KRaft, RabbitMQ, NATS JetStream, OpenSearch, Qdrant Vector DB, and Apache-2.0 FerretDB MongoDB-compatible over CloudNativePG), S3 Buckets (Garage COSI `BucketClaim` and opt-in Apache-2.0 SeaweedFS), L4 MetalLB & L7 HTTPS TLS/ACME Load Balancers, Dual-Stack IPv4/IPv6 VPCs, Floating Public IPs, Cloud Firewalls, WireGuard VPNs, and disposable GitHub Actions CI Runners (`runnerBroker.enabled: true`) with `actions/cache` v2. Every wizard validates RBAC, quotas, and rate-card prices, displays live `/v1/driver/capabilities`, syncs live endpoints via `POST /v1/sync/run`, and emits identical **Kubernetes YAML**, real Go OpenTofu provider HCL (`swirl-cloud/swirlcloud`, `swirlcloud_*` resources), and **`swirl` CLI** commands.
- **Scheduled drift detection & live state sync:** Trigger on-demand cluster sync from **Resources** or **Hypervisor Hosts** (`POST /v1/sync/run`), and review continuous background drift reconciliation comparing desired control-plane records against live Kubernetes objects before alerts fire.
- **Multi-node production cutover kits:** Review and copy declarative operator substrate (`scripts/reconcile-iaas-substrate.sh`) and multi-node cutover (`scripts/configure-multi-node-sdn.sh` for Kube-OVN VPCs, LINSTOR/DRBD NVMe replication, Kata microVMs, MetalLB dual-stack pools, and 3-replica HA CloudNativePG) commands directly from **Hypervisor Hosts**.
- **Audited VM serial and VNC console:** Open a single-use SHA-256 console ticket from any running virtual machine to connect over an audited RFC 6455 WebSocket proxy directly in the browser or from the CLI. Tickets are never placed in URL query strings, expire automatically, and write open, connect, and close events to the audit trail.
- **VMware RVTools and VDDK migration planner:** Upload or paste an RVTools inventory summary to map legacy VMware clusters into right-sized bare-metal Swirl Cloud nodes, flag migration blockers such as raw device mappings, estimate annual savings, and generate or apply disk-import and VM manifests for KVM clusters.
- **EU Data Act zero-fee exit export:** Download a single deterministic, SHA-256-sealed `.tar.gz` portability bundle (`switching-schedule.json`, `control-plane-state.json`, `infrastructure.tf`, `manifests.yaml`, `SHA256SUMS`, and `MANIFEST.json`, containing zero secrets) with one click for zero-lock-in migration.

> **Operator note:** Single-node clusters run 17 of 19 resource kinds live (`driver: kubectl`) while keeping `network` and `public_ip` safely gated behind multi-node Kube-OVN cutover so live Flannel networking is never interrupted.

## Learn more

- [Using the Cloud Console and Diagnostics Hub](cloud-console.md)
- [Console: IAM, secrets, webhooks, apps and AI](console-iam-secrets-and-apps.md)
- [Capacity, sizing and cost reporting](../operations/capacity-and-costs.md)
- [Security and compliance](../operations/security.md)
- [Backups and restore](../operations/backups-and-restore.md)
