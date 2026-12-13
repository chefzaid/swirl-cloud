# ADR 0077: Business Telephony — Wazo Platform vs. Raw Asterisk

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0033](0033-realms.md), [ADR 0073](0073-sovereign-vpn-and-node-mesh-netbird-vs-headscale.md)

## Context

SMEs replacing proprietary cloud PBX subscriptions need a self-hosted business
telephony module (§45) providing EU SIP trunk termination, desktop and mobile
softphones (WebRTC/SIP), call queues, IVR, voicemail-to-email, and Odoo CRM
integration (click-to-call, incoming caller lookup, automatic call logging on
the CRM contact).

## Options Considered

### Option A: Wazo Platform (`GPL-3.0`)
- **Pros:**
  - Open-source programmable telecom platform built on Asterisk + Kamailio with
    REST APIs, WebRTC softphone support, multi-tenant call queues, voicemail-
    to-email, and native CRM/webhook integration primitives.
  - EU/French-origin ecosystem with strong SIP trunk interoperability across
    European carriers (OVH Telecom, Sewan, Keyyo, Sipgate).
- **Cons:**
  - Designed primarily for Debian VMs with full host-network SIP/RTP port
    ranges rather than PSS-`restricted` Kubernetes pods; carries ~20 internal
    microservices and ~4 GiB RAM baseline.

### Option B: Asterisk (`GPL-2.0`) + FreePBX / declarative PJSIP
- **Pros:**
  - Lower RAM footprint (~512 MiB–1 GiB) and battle-tested PJSIP/RTP stack.
- **Cons:**
  - Raw Asterisk lacks a modern REST/WebRTC softphone API layer out of the box,
    requiring custom ARI middleware for Odoo CRM click-to-call and caller-ID
    screen pops.

## Decision

Adopt **Wazo Platform** (`GPL-3.0`) as Swirl Cloud's opt-in Business Telephony
module, deployed on a **dedicated telephony VM or bare-metal host** (provisioned
via Swirl Cloud's EU OpenTofu modules or KubeVirt VM, outside PSS-`restricted`
application namespaces) because SIP signaling and dynamic RTP media ports
require stable public/VPN routing without double-NAT:

1. **Identity & transport:** staff softphones authenticate via **Keycloak OIDC**
   mapped to Wazo users; remote SIP/WebRTC traffic uses TLS/SRTP or traverses
   the **NetBird** staff VPN ([ADR 0073](0073-sovereign-vpn-and-node-mesh-netbird-vs-headscale.md)).
2. **Carrier independence:** connects to any standard EU SIP trunk provider via
   Vault-managed credentials; voicemail dispatches through Swirl Cloud's
   internal transactional mail relay.
3. **Odoo CRM bridge:** integrates via Wazo's REST/webhook API and Odoo's
   `crm`/`phone` endpoints for click-to-call, inbound caller lookup against
   `res.partner`, and automatic call-duration/note logging on the contact.

## Consequences

- Keeps UDP RTP media ranges and SIP firewall rules cleanly isolated from the
  core K3s workload nodes while delivering full modern PBX + Odoo CRM features.
- Remains strictly opt-in so organizations without telephony needs pay zero
  resource or port-exposure overhead.
