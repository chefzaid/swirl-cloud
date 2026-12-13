# ADR 0066: Existing Kubernetes Clusters as Application Deployment Targets

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0024](0024-deployment-environments.md), [ADR 0055](0055-cluster-network-flannel-vs-cilium.md)

## Context

The Swirl Cloud installer installs and owns its own K3s cluster on Ubuntu 26.04
LTS ([support matrix](../deployment.md#support-matrix)). However, prospective
customers and partners frequently already operate a managed Kubernetes cluster
(Scaleway Kapsule, OVHcloud MKS, Hetzner/K3s, or on-premise Kubernetes) and
want to adopt Swirl Cloud's delivery, policy pack, SSO, and continuous
compliance evidence without migrating every workload onto fresh bare metal on
day one (§52, §64 BYOC overlay).

## Decision

Allow registering an **existing Kubernetes cluster** as a remote application
deployment target (`mode: remote`, `managedBy: external`) **without** running
the full Swirl Cloud host installer on it, subject to a fail-closed capability
preflight (`scripts/lib/target_cluster_preflight.py`) and an explicit support
boundary:

### 1. Mandatory Cluster Capabilities (Preflight Contract)

Before Argo CD registers an external cluster target, the preflight verifies:

1. **Kubernetes version:** `>= 1.30` (required for `ValidatingAdmissionPolicy`
   GA, Pod Security Admission `restricted`, and Gateway API support).
2. **NetworkPolicy enforcement:** CNI must enforce `NetworkPolicy` ingress and
   egress rules (Cilium, Calico, kube-router, or Antrea; Flannel-without-policy
   fails preflight because cross-namespace isolation breaks).
3. **Storage & CSI snapshots:** at least one default CSI `StorageClass`
   supporting `VolumeSnapshotClass` (required for application backups and
   pre-upgrade checkpoints; without it stateful apps and snapshots fail).
4. **Ingress / Gateway routing:** an active `IngressClass` (Traefik / Envoy /
   NGINX) or Gateway API `GatewayClass` plus TLS certificate automation
   (`cert-manager` or managed LB TLS).
5. **Metrics & Admission:** `metrics-server` (for HPA/capacity) and cluster
   support for `ValidatingAdmissionPolicy` + `ExternalSecrets` CRDs.

### 2. What Degrades or Refuses When a Capability Is Missing

- **Missing NetworkPolicy CNI:** preflight refuses registration (hard security
  invariant — tenant isolation and compliance control `network-segmentation`
  cannot be proven).
- **Missing CSI `VolumeSnapshotClass`:** stateful workloads and snapshot-first
  upgrades are blocked; stateless apps may opt in with an explicit flag.
- **No host-level OS access:** host controls (`host-hardening`, `host-firewall`,
  `integrity-monitoring` AIDE/rkhunter, `patch-management`, `hardware-health`)
  cannot be measured by Swirl Cloud on a managed Kubernetes node pool and are
  explicitly marked `shared-responsibility-provider` in the Compliance Evidence
  pack rather than falsely reported as passing.

### 3. Support Boundary

- **Swirl Cloud owns:** Argo CD remote target sync, BYOC governance overlay
  (`scripts/configure-byoc-overlay.py`), `ValidatingAdmissionPolicy` packs,
  `ExternalSecret` wiring to Swirl Cloud Vault, application NetworkPolicies,
  and Kubernetes-layer compliance evidence.
- **Customer / Cloud Provider owns:** worker node OS patching, etcd backups,
  control-plane SLA, CNI upgrades, and CSI storage driver health.

## Consequences

- Teams can adopt Swirl Cloud's golden paths and continuous compliance evidence
  on existing Scaleway Kapsule / OVHcloud MKS / Hetzner clusters in minutes and
  graduate onto bare-metal Swirl Cloud later.
- Compliance reports stay auditor-honest by distinguishing cluster-layer proofs
  from provider-owned host-layer responsibilities.
