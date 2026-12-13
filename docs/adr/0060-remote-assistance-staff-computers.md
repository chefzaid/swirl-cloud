# ADR 0060: Staff Remote Assistance — MeshCentral vs. RustDesk

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0033](0033-realms.md)

## Context

IT support needs a self-hosted remote assistance tool started from a Zammad
support ticket (§39, §47) so an agent can view and control a staff laptop only
after explicit on-screen consent from the user, with every session's metadata
(agent, target device, start time, duration) recorded on the ticket and the
service reachable strictly over the staff VPN (§45) or enrolled devices (§37).

## Options Considered

### Option A: MeshCentral (`Apache-2.0`)

- **Pros:**
  - Permissive `Apache-2.0` licence with full feature set in the free open-source
    distribution (no feature paywall).
  - Native **OpenID Connect (Keycloak)** sign-in with role/group RBAC, audit
    event log, and browser-based remote desktop/terminal (zero client admin app
    needed for support agents).
  - Enforces **mandatory user-consent prompt** before a support agent can view
    or control the screen (configurable per device group with no silent bypass).
  - Exposes structured session events (`meshctrl` / webhook / audit log) that
    post who/when/duration directly back onto the Zammad ticket.
  - Maintained actively by community maintainers following Intel's handover,
    with regular Node.js LTS and security releases.
- **Cons:**
  - Requires ongoing watch on upstream community maintenance health and Node.js
    dependency hygiene (monitored via Swirl Cloud's Trivy CVE pipeline).

### Option B: RustDesk (`AGPL-3.0` OSS / Proprietary Pro)

- **Pros:**
  - High frame-rate video codec and polished native desktop clients.
- **Cons:**
  - The free open-source server (`hbbs`/`hbbr`) provides **no web console, no
    Keycloak OIDC sign-in, no central address book, and no centralized session
    audit log** — all of those are gated behind the paid proprietary RustDesk
    Pro server (verified 2026-11-11).

## Decision

Adopt **MeshCentral** (`Apache-2.0`) as Swirl Cloud's opt-in remote assistance
service:

1. **Network boundary:** no public internet ingress; exposed strictly on the
   private staff VPN / enrolled-device network boundary behind Keycloak OIDC.
2. **User consent:** device groups enforce mandatory interactive on-screen user
   acceptance and visible session banner before remote viewing or input starts.
3. **Ticket auditability:** session start/end events (support agent identity,
   device ID, UTC timestamps, duration) are written to the linked Zammad ticket
   and forwarded to the platform's tamper-evident audit log (§36).
4. **Maintenance guardrail:** track upstream MeshCentral releases and Trivy
   findings monthly; revisit if upstream maintenance stalls.

## Consequences

- Support agents can assist remote staff laptops from their browser using their
  existing Keycloak account, with full consent and ticket-level audit proof.
- No proprietary per-seat remote-support licence is required.
