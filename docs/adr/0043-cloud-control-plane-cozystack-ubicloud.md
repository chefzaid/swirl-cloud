# ADR 0043: Cloud Control Plane — Ubicloud-Style Durable Engine Over Cozystack Data Plane

- Status: Accepted (control-plane model, driver boundary and fixed-price size catalogue)
- Date: 2026-12-11

## Context

Swirl Cloud already provides a hardened software factory, corporate workloads,
SSO, secrets management and continuous compliance evidence, but it provisions no
infrastructure as an owned, metered API resource (`TODO.md` §54). Comparing the
platform against the five providers in `alts.txt` highlights two complementary
open-source patterns:

- **Ubicloud (AGPL-3.0)** keeps every cloud resource, desired/actual state,
  lease, quota and metering record in one relational database and drives hosts
  asynchronously through durable, crash-resumable state-machine jobs ("strands").
- **Cozystack (Apache-2.0, CNCF Sandbox)** provides a complete Kubernetes-native
  cloud data plane out of the box: **KubeVirt** virtual machines, **Kamaji**
  pod-based tenant Kubernetes control planes (~300 MiB RAM vs. three dedicated
  VMs), **CloudNativePG** managed PostgreSQL, **Cilium + Kube-OVN** project
  networks/firewalls/floating IPs, and **LINSTOR/DRBD** replicated block storage
  on immutable **Talos Linux** nodes.

Rebuilding a hypervisor orchestrator, tenant CNI, storage replicator and
database operator from scratch would duplicate years of Cozystack and Ubicloud
engineering and leave Swirl Cloud behind in practice. Conversely, adopting
Cozystack without a unified control plane would omit Swirl Cloud's differentiators:
Keycloak SSO and scoped project/agent tokens, fixed-price size catalogues,
exact relational metering, quota enforcement and cryptographically sealed
compliance evidence (NIS2, ISO/IEC 27001, DORA, GDPR, CIS).

### Options compared

| Option | Pros | Cons |
| --- | --- | --- |
| **A. Custom Ubicloud-style engine over bare-metal SSH/Cloud Hypervisor** | Full control, minimal Kubernetes dependency | Must rebuild VM lifecycle, live migration, SDN, storage replication, K8s-as-a-service and DB operators from scratch |
| **B. Raw Kubernetes CRDs / Cozystack only (no relational control plane)** | Fast data-plane adoption | Weak multi-org billing/metering, no unified `/v1` REST/OpenAPI outside `kubectl`, harder idempotency/quota checks across clusters |
| **C. OpenStack / Apache CloudStack as mandatory base** | Mature IaaS APIs | OpenStack adds ~12 services and 6-month upgrade cycles; too heavy for single-server/small-cluster installs |
| **D. Hybrid (chosen): Ubicloud-style durable relational control plane + Cozystack-first driver adapters** | Small, testable control plane with atomic quotas, exact metering, RBAC and audit trail; adopts Cozystack's proven KubeVirt/Kamaji/CNPG/Kube-OVN data plane; OpenStack/CloudStack remain pluggable drivers for existing estates | Requires a clean driver boundary between desired resource records and rendered Cozystack/Kubernetes manifests |

## Decision

1. **Adopt a Ubicloud-inspired relational control plane (`/v1` REST API + durable
   job engine):**
   - Every cloud resource (`vm`, `network`, `volume`, `postgres`, `kubernetes`,
     `bucket`, `firewall`, `runner`) has a typed identifier (`vm_...`, `net_...`,
     `vol_...`, `pg_...`, `k8s_...`, `bkt_...`, `fw_...`, `run_...`), an owning
     `organization_id` and `project_id`, `desired_state`, `actual_state`,
     `conditions`, `tags`, `size`, `region`, `created_at`, `deleted_at` (soft
     delete with retention), and an append-only `audit_events` history.
   - Operations are idempotent (`Idempotency-Key`) and execute asynchronously
     through a transactional **durable job table** with leases, heartbeat/expiry,
     step checkpoints, exponential backoff and crash-safe recovery: killing a
     worker mid-provision and restarting it converges to exactly one healthy
     resource with no leaked state.
   - **Quotas** (`vcpu`, `memory_mib`, `volume_gib`, `bucket_gib`, `public_ips`,
     `gpus`, `resources`) are enforced atomically in the same database
     transaction that creates or resizes a resource.
   - **Metering** computes exact resource-hours from lifecycle interval records
     in the database (never estimated from Prometheus scrape counters) and maps
     to the fixed monthly prices in `config/cloud-sizes.yaml`.
   - **One policy decision point** enforces organization/project roles
     (`owner`, `admin`, `developer`, `viewer`, `billing`, `agent`) across the
     HTTP API, CLI, OpenTofu provider and MCP server.
2. **Adopt Cozystack primitives as the primary Kubernetes-native data plane:**
   - The control plane reconciles resources through a **pluggable driver
     interface** (`cozystack` driver rendering declarative KubeVirt
     `VirtualMachine`, Cozystack/Kube-OVN `Subnet` & `NetworkPolicy`,
     `PersistentVolumeClaim`, CloudNativePG `Cluster` with Barman S3 PITR,
     Kamaji `TenantControlPlane`, and S3 bucket CRDs; `mock` driver for fast
     offline unit and crash-recovery tests; future `openstack`/`cloudstack`
     drivers for existing estates).
   - **Storage tiers:** Longhorn remains the default on small/standard installs;
     LINSTOR/DRBD or Ceph RBD is evaluated as an additional StorageClass when
     VM/DBaaS IOPS benchmarks demand kernel-level replication.
   - **Host OS:** Ubuntu 26.04 LTS remains supported for existing servers;
     immutable SSH-less Talos Linux is evaluated separately (§33) for new
     hypervisor/appliance pools.
3. **Publish one canonical fixed-price size catalogue (`config/cloud-sizes.yaml`):**
   - Defines all sizes (`vm`, `volume`, `postgres`, `kubernetes`, `bucket`,
     `runner`) with CPU class (`shared` vs. `dedicated`), overcommit ratio,
     memory, disk, IOPS/transfer budgets, HA flags and fixed EUR/month prices
     dated for transparency (`priceDate`).
   - Validated offline in CI (`tests/test-cloud-sizes.py`) so every API, CLI,
     quota and metering calculation reads one canonical source of truth.
4. **Licence hygiene:**
   - Ubicloud is AGPL-3.0 and Swirl Cloud is GPL-3.0; no code is copied from
     Ubicloud. Cozystack is Apache-2.0 (compatible with GPL-3.0).

## Consequences

- Swirl Cloud gains a real, crash-safe, testable cloud control plane and CLI
  immediately without hand-building hypervisor, CNI or DBaaS operators.
- Every resource created through the API automatically inherits Swirl Cloud's
  Keycloak identity, role-bound tokens, immutable audit trail and compliance
  evidence integration.
- Production deployment of the live hypervisor data plane (`cozystack` driver
  against a cluster with KubeVirt/Kamaji/CNPG installed) remains opt-in and
  staged behind dedicated hypervisor nodes so platform recovery never depends on
  tenant VMs.
