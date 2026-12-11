# ADR 0044: Immutable Node OS Evaluation — Talos Linux Alongside Ubuntu LTS

- Status: Accepted (Ubuntu 26.04 LTS remains default; Talos Linux adopted as opt-in target for dedicated hypervisor/appliance pools)
- Date: 2026-12-11

## Context

Swirl Cloud currently requires Ubuntu 26.04 LTS on x86_64 (ADR 0041) and applies
host hardening through mutable bash scripts (UFW, Fail2ban, CrowdSec, AIDE,
rkhunter, unattended-upgrades, systemd timers). Operational experience showed
the recurring cost of mutable hosts:

- weekly AIDE reports generate thousands of package-update diffs requiring
  manifest tracking (`scripts/lib/platform-files.sh`);
- SSH hardening interacts with intrusion-prevention filters (SSH lockouts);
- host-level scripts and timers must be reconciled separately from Argo CD.

Cozystack (Apache-2.0) eliminates this entire failure class by running **Talos
Linux** (MPL-2.0, Sidero Labs): an immutable, read-only SquashFS Linux with no
SSH daemon, no shell, and an mTLS-authenticated machine API.

## Decision

1. **Keep Ubuntu 26.04 LTS as the default OS for existing and brownfield
   installations** (zero disruption to existing servers, host evidence timers,
   and providers that supply stock Ubuntu images).
2. **Adopt Talos Linux as the recommended OS for new dedicated hypervisor pools
   and the on-premises ISO/PXE appliance (§33, §54):**
   - Control-plane/compliance collectors that currently rely on host systemd
     timers (audit seal, evidence pack, hardware metrics) run as in-cluster
     CronJobs/DaemonSets when deployed on Talos nodes.
   - Machine configuration is declared in version-controlled YAML and reconciled
     via `talosctl` with zero SSH attack surface.
   - Promotion from opt-in to supported in the support matrix (§32) requires
     two consecutive green bare-metal/nested-VM installation qualification runs
     and verified compliance-control coverage (ADR 0041 rule).

## Consequences

- Existing Ubuntu clusters stay supported and unchanged.
- Dedicated Cozystack hypervisor pools gain zero-SSH immutability and
  eliminated host-package drift without rewriting today's single-node installer.
