# ADR 0045: Block Storage Tiers — Longhorn Default Plus LINSTOR/DRBD for High-IOPS VMs and DBaaS

- Status: Accepted (two-tier StorageClass contract; Longhorn stays default, LINSTOR/DRBD added as opt-in high-IOPS tier)
- Date: 2026-12-11

## Context

Swirl Cloud uses **Longhorn** for replicated block storage (`longhorn` and
`longhorn-encrypted`). Longhorn is straightforward to operate on 1–3 nodes and
integrates cleanly with the encrypted off-site volume backup gateway (ADR 0040),
but its userspace iSCSI data plane and 30 % default disk reserve limit IOPS and
storage density for KubeVirt virtual machines and heavy managed PostgreSQL
clusters (`TODO.md` §54).

Cozystack uses **LINSTOR + DRBD** (kernel-level synchronous replication) for
near-native NVMe throughput and low latency, while large multi-rack clusters
often adopt **Ceph RBD**.

## Decision

1. **Standard replicated tier (`longhorn`):** remains the default StorageClass
   for single-server and standard 3-node installations, platform services, and
   `vol-replicated-*` sizes in `config/cloud-sizes.yaml`.
2. **High-IOPS NVMe tier (`linstor-nvme`):** opt-in second StorageClass backed
   by **LINSTOR/DRBD** on dedicated hypervisor/storage hosts with NVMe disks,
   backing `vol-nvme-*` sizes and high-throughput managed PostgreSQL/KubeVirt
   volumes.
3. **Ceph RBD:** deferred unless a multi-rack deployment (>6 storage hosts)
   needs unified block + object (RGW) + shared POSIX (CephFS) storage.
4. **Substrate preflight (`scripts/configure-cozystack-substrate.py`):** checks
   which StorageClasses exist and advertises only available volume tiers.

## Consequences

- Existing clusters keep Longhorn with zero migration risk.
- KubeVirt VMs and Managed PostgreSQL clusters gain a clean, Cozystack-aligned
  upgrade path to kernel-replicated NVMe IOPS (`linstor-nvme`) without forcing
  DRBD kernel modules onto small single-node installations.
