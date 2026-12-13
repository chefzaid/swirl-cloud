# ADR 0079: Phone Notifications and Mobile Approvals — Self-Hosted ntfy

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0033](0033-realms.md), [ADR 0060](0060-remote-assistance-staff-computers.md)

## Context

On-call administrators and approvers need timely mobile push notifications for
P1/P2 alerts (§38) and a fast mobile-friendly workflow to approve or deny
just-in-time (JIT) access grants, production deployment promotions, and
customer support sessions (§39) from their phone — without routing internal
alert titles or approval payloads through proprietary SaaS pager vendors (§45).

## Options Considered

### Option A: Self-Hosted ntfy (`Apache-2.0` / `GPL-2.0`)
- **Pros:**
  - Single lightweight Go binary (~32–64 MiB RAM), zero database required
    (SQLite cache + Bolt/file auth DB on Longhorn PVC), PSS-`restricted`.
  - Native **UnifiedPush** support on Android (100% sovereign direct WebSocket
    push with zero Google FCM dependency) and optional poll-only / encrypted-
    wakeup iOS support (`upstream-base-url` sending opaque wakeups without
    alert payloads when APNs wakeup is opted in).
  - Simple HTTP `POST` integration directly from Alertmanager webhooks and
    `cloud-control-plane` approval workflows, with per-topic token ACLs.
- **Cons:**
  - iOS background push delivery without an opaque APNs wakeup relay requires
    periodic foreground/polling or UnifiedPush-incompatible workarounds; must
    document the sovereign trade-off explicitly.

### Option B: Gotify (`MIT`)
- **Pros:** Lightweight Go server, clean Android app.
- **Cons:** No native iOS app and no UnifiedPush ecosystem adoption compared to
  ntfy.

## Decision

Adopt **self-hosted `ntfy`** (`Apache-2.0`) as Swirl Cloud's opt-in mobile push
notification service (`notifications.ntfy.enabled: true`), paired with a
mobile-responsive **Approvals view** in the Swirl Cloud Web Console:

1. **Zero-payload-leakage push:**
   - Android devices connect directly to `https://notify.<domain>` via
     **UnifiedPush / WebSocket** (no Firebase/FCM).
   - iOS devices default to direct polling; if an operator opts into APNs
     wakeups, ntfy sends **opaque empty wakeup IDs only** so alert descriptions
     and approval metadata never traverse Apple/US servers.
2. **Actionable approvals stay inside Keycloak:**
   - Push notifications carry only a minimal summary and a deep link to
     `https://cloud.<domain>/console/#approvals/<id>`.
   - Approving or denying a JIT grant, production promotion, or support session
     always requires an authenticated **Keycloak OIDC + MFA** session and
     records an immutable signed audit event in `cloud-control-plane`.
   - `ntfy` topics are default-deny (`auth-default-access: deny-all`) with
     Vault-managed publisher tokens for Alertmanager and `cloud-control-plane`.

## Consequences

- Administrators receive sovereign sub-second mobile notifications and can
  approve sensitive workflows safely from a phone with full MFA auditability.
- Zero third-party pager subscription or alert-content leakage outside EU
  infrastructure.
