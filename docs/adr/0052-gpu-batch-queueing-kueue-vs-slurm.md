# ADR 0052: GPU Batch Queueing — Kubernetes Kueue Default Over Slurm

- Status: Accepted
- Date: 2026-12-11

## Context

Swirl Cloud's AI & GPU platform (§58) shares scarce, high-cost GPUs between interactive inference endpoints (`scripts/lib/gpu_scheduler.py`) and batch fine-tuning / training jobs (`scripts/lib/ai_training_queue.py`). Workloads need:
- Per-project GPU quotas and fair sharing across tenants
- Automatic preemption of batch fine-tuning jobs when higher-priority live inference needs GPU capacity, with S3 checkpoint save & resume
- Native integration with Kubernetes RBAC, NetworkPolicies, Pod Security Standards, Vault `ExternalSecret`, and GitOps (`Argo CD`)

We evaluated two open-source job schedulers:

| Criterion | **Kueue** (Kubernetes SIG Scheduling) | **Slurm** (SchedMD) |
|---|---|---|
| Licence | Apache-2.0 | GPL-2.0 |
| Footprint | ~120 MiB single Go controller | Dedicated `slurmctld` + `slurmdbd` + `slurmd` + `munge` daemon stack |
| Kubernetes integration | Native CRDs (`ClusterQueue`, `LocalQueue`, `Workload`, `batch/v1 Job`) | Separate scheduler plane; requires Slinky/SUNSTONE bridge or bare-metal partition split |
| Preemption by inference | Native priority-class preemption within same Kubernetes GPU pool | Requires draining/re-allocating whole GPU nodes between Slurm and K8s |
| Multi-tenant isolation | Uses existing tenant namespaces, NetworkPolicies, and Vault auth | Requires parallel Linux UID/GID/PAM + Munge key management |

## Decision

1. **Adopt Kubernetes Kueue (Apache-2.0)** as Swirl Cloud's standard GPU batch and fine-tuning scheduler, declaring `ClusterQueue` (`swirl-gpu-fairshare`), per-project `LocalQueue`, and `suspend: true` preemptible `batch/v1` Jobs (`scripts/lib/ai_training_queue.py`).
2. **Do not bundle Slurm** in default or partner installations. Dedicated HPC customers who already operate an existing Slurm estate may connect it externally or deploy Slurm on isolated bare-metal VMs provisioned via KubeVirt (§54) without coupling Slurm daemons into the Kubernetes control plane.

## Rationale

- Allows one physical GPU pool to dynamically serve both interactive inference (`gpu_scheduler.py`) and preemptible batch fine-tuning (`ai_training_queue.py`) without static node partitioning.
- Zero extra identity/credential daemon (`munge`), keeping Keycloak + Vault + PSS `restricted` as the single security boundary.
- Apache-2.0 licence aligns with `hostedMultiTenant: true` and EU sovereign redistribution.

## Consequences

- Teams accustomed to `sbatch`/`squeue` submit jobs via `swirl-cli` / GitOps YAML or a thin CLI wrapper emitting Kueue-labelled `batch/v1 Job` manifests.
- Preempted training jobs must persist checkpoints to tenant S3 buckets (`--resume-checkpoint`) so Kueue requeuing resumes without losing progress.
