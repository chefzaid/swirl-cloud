# ADR 0046: Tenant Virtualization — KubeVirt on Dedicated Hypervisor Workers

- Status: Accepted (Cozystack-aligned KubeVirt compute plane; OpenStack/CloudStack remain estate install targets)
- Date: 2026-12-11

## Context

Swirl Cloud needs tenant virtual machines with strong isolation, live migration
during host maintenance, block volumes, cloud-init SSH provisioning, and
optional GPU passthrough (`TODO.md` §30, §54).

Three options were compared:

| Option | Isolation & Live Migration | Ops Complexity | Alignment with Swirl Cloud |
| --- | --- | --- | --- |
| **KubeVirt (Cozystack)** | KVM hardware virtualization inside pods; live migration, GPU passthrough, Windows/Linux guests | Runs as Kubernetes CRDs/controllers; single API & GitOps flow | Shares Kubernetes, Longhorn/LINSTOR, Prometheus and NetworkPolicies |
| **Direct Cloud Hypervisor / QEMU over SSH (Ubicloud)** | Fast KVM microVMs; strong isolation | Requires bespoke host daemon, image sync, live-migration & networking code | Duplicates orchestration Kubernetes already provides |
| **OpenStack Nova / Apache CloudStack** | Mature VM hypervisor layer | Separate control plane, DB, identity and upgrade cycle | Kept as pluggable estate targets (§57) rather than mandatory base |

## Decision

1. **Adopt KubeVirt (`kubevirt.io/v1`) as the tenant virtualization engine**
   driven by Swirl Cloud's relational control plane (`scripts/lib/cozystack_driver.py`).
2. **Isolate tenant VMs onto dedicated hypervisor worker nodes** (checked by
   `scripts/configure-cozystack-substrate.py`): control-plane recovery must
   never depend on hosted tenant VMs.
3. **Hardened VM defaults:** `ssh_pwauth: false` in cloud-init (SSH keys only),
   no public IPv4 by default, VirtIO block/network devices, and `runStrategy`
   driven by the durable job engine (`Always` vs `Halted`).
4. **Live migration & maintenance:** `swirl-cli.py host drain` marks a host
   `maintenance`, evacuates resources onto ready peers in the same region via
   durable `migrate` jobs, and blocks retirement until empty.

## Consequences

- VMs, Managed PostgreSQL, and Kamaji Kubernetes clusters share one declarative
  substrate, one placement engine, and one Prometheus/audit pipeline.
- Dedicated hypervisor workers with `/dev/kvm` (`devices.kubevirt.io/kvm`) are
  required before enabling `vm` or `runner` sizes in production.
