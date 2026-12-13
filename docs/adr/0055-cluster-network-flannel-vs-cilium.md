# ADR 0055: Cluster Network — Flannel + Kube-Router vs. Cilium

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0036](0036-infra-ingress.md), [ADR 0042](0042-edge-without-cloudflare.md), [ADR 0047](0047-tenant-networking-kube-ovn.md), [ADR 0056](0056-in-cluster-tls-encryption.md)

## Context

K3s defaults to Flannel (VXLAN or WireGuard) paired with `kube-router` for standard Kubernetes `NetworkPolicy` enforcement. On a single bare-metal server, Flannel + `kube-router` has minimal memory overhead and enforces all existing `infra`, `corp`, and application `NetworkPolicy` objects (`default-deny-ingress` and `default-deny-egress`).

However, four roadmap capabilities depend directly on CNI capabilities before expanding to multi-node clusters:
1. **Transparent inter-node pod encryption** (WireGuard between cluster hosts).
2. **FQDN-based outbound allowlists** (`toFQDNs`) for application namespaces without brittle static IP maintenance.
3. **Runtime flow visibility** (observing actual pod-to-pod and egress flows for incident investigation and policy authoring).
4. **Native L2 / BGP floating addresses** for non-HTTP TCP/UDP services (Git over SSH, VPN, TURN, MQTT) without a separate MetalLB installation.

Migrating the CNI after nodes have joined requires draining every server, so the CNI strategy must be decided ahead of multi-node expansion.

## Options Considered

| Criterion | Flannel + Kube-Router (K3s default) | Cilium (eBPF, Apache-2.0) |
|---|---|---|
| Memory overhead on 1 node | ~80–120 MiB | ~350–500 MiB (agent + operator + Hubble) |
| Standard `NetworkPolicy` (L3/L4) | Yes (proven live in `infra` & `apps`) | Yes |
| FQDN egress rules (`CiliumNetworkPolicy`) | No | Yes (DNS proxy) |
| Inter-node WireGuard encryption | Yes (Flannel WireGuard backend) | Yes (native eBPF WireGuard, transparent node-to-node) |
| Flow observability | Basic iptables/conntrack logs | Hubble UI/CLI + Prometheus flow metrics |
| Native L2 / BGP LoadBalancer IPs | No (requires ServiceLB or MetalLB) | Yes (built-in L2 announcements & BGP Control Plane) |
| Migration window | Zero (already active on single node) | One maintenance window on 1 node; rolling drain on multi-node |

## Decision

1. **Keep Flannel + Kube-Router for single-node and `light` (16 GiB) profiles:**
   Single-node installations and `sizingProfile=light` keep K3s's built-in Flannel + `kube-router` to preserve the `<12 GiB` platform memory budget and avoid unnecessary eBPF operator overhead when no cross-node traffic exists. Standard `NetworkPolicy` (`default-deny-ingress` + `default-deny-egress`) remains the universal baseline enforced across every profile.
2. **Adopt Cilium (Apache-2.0) as the standard CNI for multi-node HA and strict-sovereignty profiles (`--cni cilium`):**
   - Deployed with `kube-proxy` replacement disabled initially (or enabled on fresh HA installs), native WireGuard node-to-node encryption enabled (`encryption.enabled=true`, `encryption.type=wireguard`), L2/BGP announcements for non-HTTP `Gateway` listeners, and Hubble metrics exported to Prometheus.
   - Standard Kubernetes `NetworkPolicy` manifests stay the portable floor; `CiliumNetworkPolicy` is layered strictly for FQDN egress allowlists (`toFQDNs`) where applications call named external APIs.
3. **Coexistence with Tenant VPCs (ADR 0047):**
   When Part V multi-tenant KubeVirt/VPC cloud IaaS is enabled via Cozystack, tenant overlay networks follow [ADR 0047](0047-tenant-networking-kube-ovn.md) (Kube-OVN) without altering the platform management cluster's CNI choice.

## Consequences

- **Positive:** Single-node and 16 GiB installations stay lean; multi-node HA installations gain WireGuard inter-node encryption, FQDN egress controls, Hubble audit visibility, and L2/BGP floating IPs from one Apache-2.0 component.
- **Trade-off:** Switching an existing single-node Flannel cluster to Cilium before adding nodes requires one scheduled maintenance window (`--maintenance`) to restart K3s with `--flannel-backend=none --disable-network-policy` and apply the Cilium Helm release.
