# ADR 0073: Sovereign Private Node Mesh & Staff VPN — NetBird vs. Headscale vs. WireGuard

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0033](0033-realms.md), [ADR 0055](0055-cluster-network-flannel-vs-cilium.md), [ADR 0056](0056-in-cluster-tls-encryption.md)

## Context

Swirl Cloud currently relies on Tailscale's hosted US coordination plane for
inter-node transport (`K3S_NODE_TRANSPORT=tailscale`), while vRack and LAN
pod-to-pod traffic travels unencrypted over Flannel VXLAN. Additionally, staff
need a self-hosted company VPN behind Keycloak SSO to reach private internal
applications (§49) and remote-assistance tools (ADR 0060) without exposing them
to the public internet (§33, §45). In `SOVEREIGNTY_MODE=strict`, any non-EU
coordination service is strictly prohibited.

## Options Considered

### Option A: NetBird (`BSD-3-Clause`) for Staff VPN + Direct WireGuard / Flannel `wireguard-native` for Node Mesh

- **Pros:**
  - `BSD-3-Clause` permissive licence with native **Keycloak OIDC** sign-in,
    group-synced zero-trust network ACLs, posture checks, and self-hosted
    Management + Signal + TURN servers running inside `infra`.
  - Separates the **cluster node data plane** (direct kernel WireGuard +
    K3s `--flannel-backend=wireguard-native` or Cilium WireGuard per ADR 0055,
    zero external control-plane dependency!) from the **employee laptop VPN**
    (NetBird behind Keycloak).
  - Encrypts vRack and LAN inter-node pod traffic automatically with kernel
    WireGuard.
- **Cons:**
  - NetBird requires exposing UDP/TCP relay ports (TURN/STUN) through the edge
    when staff connect behind symmetric NAT.

### Option B: Headscale (`BSD-3-Clause`)

- **Pros:**
  - Minimal single-binary Go coordination server compatible with stock
    Tailscale clients and Keycloak OIDC.
- **Cons:**
  - Does not ship an official first-party web admin console or posture-check
    engine; relies on third-party UI projects and Tailscale client releases.

## Decision

1. **Cluster Inter-Node Transport (Zero External Coordination):**
   - Support `K3S_NODE_TRANSPORT=wireguard` with declarative static kernel
     WireGuard peer configs (`scripts/lib/sovereign_mesh.py`, private keys kept
     strictly in root-only `/etc/wireguard/private.key`, never in Git).
   - Encrypt vRack and LAN pod traffic by enabling K3s
     `--flannel-backend=wireguard-native` on Flannel profiles (and Cilium
     WireGuard on HA/strict profiles per [ADR 0055](0055-cluster-network-flannel-vs-cilium.md)).
2. **Staff Remote-Access VPN:**
   - Adopt **NetBird** (`BSD-3-Clause`, opt-in `staffVpn.enabled: true`) wired
     directly to Keycloak OIDC (`access-vpn` / `platform-admins` groups) to
     publish split-tunnel private routes to internal tools and private
     applications (§49) without exposing them to the public internet.
3. **Headscale Fallback:**
   - Document **Headscale** (`BSD-3-Clause`) as a supported lightweight
     alternative for customers who already deploy stock Tailscale clients on
     managed endpoints and need an EU self-hosted coordination server.

## Consequences

- `SOVEREIGNTY_MODE=strict` clusters operate with zero US coordination servers
  and full WireGuard encryption across both inter-node and staff-VPN traffic.
- Private applications (§49) and MeshCentral remote assistance (ADR 0060) gain
  a Keycloak-authenticated private network boundary.
