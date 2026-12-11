# ADR 0047: Tenant Networking — Kube-OVN Project VPCs and Default-Deny Isolation

- Status: Accepted (Kube-OVN + Kubernetes NetworkPolicies for tenant VPCs; Cilium evaluated for cluster eBPF datapath)
- Date: 2026-12-11

## Context

Tenant workloads (KubeVirt VMs, Managed PostgreSQL clusters, Kamaji worker
nodes) need isolated project private networks with chosen IPv4/IPv6 CIDR blocks,
outbound NAT, stateful firewall rules, floating public IPs, and opt-in
cross-project peering or private service endpoints (`TODO.md` §54, §57).

Cozystack pairs **Kube-OVN** (Open vSwitch / OVN VPCs, subnets, static pod/VM
IPs, floating EIPs, NAT gateways) with **Cilium** or standard Kubernetes
NetworkPolicies. Ubicloud builds host-level Linux bridges, IPsec tunnels, and
nftables directly on hosts.

## Decision

1. **Adopt Kube-OVN (`kubeovn.io/v1` `Subnet`) for tenant project VPCs:**
   - Every project network renders a private `Subnet` bound exclusively to that
     project's tenant namespace (`tenant-<org>-<project>`) alongside a
     default-deny `NetworkPolicy` permitting only intra-project traffic and
     cluster DNS.
   - KubeVirt VMs attach to their project subnet via
     `ovn.kubernetes.io/logical_switch`.
2. **Stateful Cloud Firewall via scoped `NetworkPolicy`:**
   - Inbound traffic is closed by default; explicit firewall resources open
     only declared `(protocol, port, cidr)` tuples on targeted resource labels.
3. **Dual-owner Peering & Private Endpoints:**
   - Cross-project traffic stays denied until both project owners approve a
     peering or private-endpoint binding in the control plane, which then
     renders a narrow cross-namespace `NetworkPolicy` limited to the approved
     peer or service port.
4. **Node-to-node encryption:** inter-node traffic over vRack/LAN/WAN uses
   WireGuard/IPsec transport encryption (§33 / §49 cluster network ADR).

## Consequences

- Project networks and firewalls are 100 % declarative and verifiable offline
  before touching any live hypervisor node.
- Installing Kube-OVN on a live multi-node hypervisor cluster is staged in a
  dedicated maintenance window as part of the cluster-network rollout (§49).
