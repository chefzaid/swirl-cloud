# ADR 0070: Sovereign Workplace Suite — Modular Swirl Modules vs. openDesk CE

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0033](0033-realms.md), [ADR 0071](0071-knowledge-base-wiki-bookstack-vs-outline-docmost.md), [ADR 0072](0072-document-signing-docuseal-vs-documenso.md)

## Context

European SMEs and public-sector buyers increasingly ask for a sovereign
alternative to Microsoft 365 / Google Workspace combining files, collaborative
office editing, video conferencing, chat, wiki, and helpdesk (§40). Swirl Cloud
can either package **openDesk Community Edition** (ZenDiS's Kubernetes-based
sovereign workplace bundle) and apply to the ZenDiS partner programme (EUR
18,000/year, 2-year minimum, requiring BSI C5 attestation and SEAL-3 for
sovereign cloud providers), or ship its own **opt-in modular workplace stack**
built from the same best-of-breed open-source components wired directly to
Swirl Cloud's Keycloak SSO, Vault secrets, backups, and Compliance Evidence
catalog.

## Decision

1. **Adopt a Modular Workplace Architecture (Not a Monolithic openDesk Repack):**
   - Ship individual, opt-in, sizing-aware company modules following the
     [platform capability checklist](../development.md#adding-a-platform-capability):
     - **Files & Office:** Nextcloud + Collabora Online (backed by S3/Longhorn + PostgreSQL)
     - **Video Conferencing:** Jitsi Meet (Keycloak-authenticated room creation)
     - **Helpdesk:** Zammad (already live in `corp`)
     - **ERP & Accounting:** Odoo Community (already live in `corp`)
     - **Knowledge Base:** BookStack ([ADR 0071](0071-knowledge-base-wiki-bookstack-vs-outline-docmost.md))
     - **Document Signing:** Documenso ([ADR 0072](0072-document-signing-docuseal-vs-documenso.md))
   - Each module is independently toggleable so a 16–32 GiB SME server installs
     only the modules it needs instead of absorbing openDesk's full multi-node
     baseline (~32+ GiB RAM for openDesk alone before DevSecOps tooling).
2. **Defer ZenDiS Partner Programme Application:**
   - Do **not** commit EUR 36,000 (EUR 18,000/year × 2-year minimum) before
     securing first design-partner revenue and formal BSI C5 / SEAL-3
     attestation.
   - Revisit ZenDiS Certified Integrator status if German public-sector design
     partners explicitly require the openDesk label in tender specifications.

## Consequences

- Preserves single-node SME feasibility and tight integration with Swirl
  Cloud's Keycloak realm, Vault `ExternalSecret` wiring, nightly backups, and
  27-control Compliance Evidence catalog.
- Avoids premature EUR 36,000 fixed partner overhead while keeping every
  underlying open-source workplace capability available to customers.
