# ADR 0072: Document Signing Module — Documenso vs. DocuSeal

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0033](0033-realms.md), [ADR 0070](0070-workplace-suite-opendesk-vs-modular.md)

## Context

SMEs need a self-hosted electronic document signing module (§40) for quotes,
employment agreements, DPAs, and customer contracts with reusable templates,
email signing links, complete audit trails, cryptographically sealed PDFs,
Keycloak SSO for senders, and REST/webhook integration with Odoo. The legal
eIDAS assurance level must also be stated accurately.

## Options Considered

### Option A: Documenso (`AGPL-3.0`)

- **Pros:**
  - True open-source (`AGPL-3.0`) TypeScript/Next.js stack running directly on
    Swirl Cloud's existing **PostgreSQL** instance (zero extra database engine).
  - Cryptographically seals every completed PDF with an X.509 signing
    certificate (PAdES / PKCS#7) plus a timestamped audit certificate detailing
    signer emails, UTC timestamps, and verification hashes.
  - Supports **Keycloak OIDC** for internal senders, email signing invitations
    via Swirl Cloud's mail relay, and webhooks/REST API for Odoo quote/contract
    automation.
- **Cons:**
  - Node.js runtime footprint (~384–512 MiB RAM); strictly opt-in.

### Option B: DocuSeal (`AGPL-3.0` core / Commercial Pro)

- **Pros:**
  - Lightweight Ruby on Rails footprint and fast form builder.
- **Cons:**
  - Several enterprise governance features (SAML/OIDC SSO, custom branding,
    advanced audit/API integrations) are gated behind DocuSeal Pro commercial
    licensing, conflicting with Swirl Cloud's zero-paywall Keycloak SSO rule.

## Decision

Adopt **Documenso** (`AGPL-3.0`) as Swirl Cloud's opt-in Document Signing
module (`signing.enabled: true`):

1. **Stack reuse:** runs PSS-`restricted` in `corp` backed by Swirl Cloud's
   PostgreSQL database, Keycloak OIDC for senders, Vault-managed PKCS#12 PDF
   signing key, and platform transactional SMTP relay.
2. **Explicit eIDAS Assurance Level:**
   - Out-of-the-box self-hosted signing with an organization-managed signing
     certificate provides an **eIDAS Simple Electronic Signature (SES)**
     (Regulation (EU) No 910/2014 Art. 25(1) — admissible as legal evidence and
     sufficient for standard commercial quotes, NDAs, and DPAs), **not** an
     Advanced (AdES) or Qualified Electronic Signature (QES).
   - Regulated workflows requiring **AdES or QES** (e.g., certain notarized
     deeds or statutory filings) must integrate an EU **Qualified Trust Service
     Provider (QTSP)** listed on the EU Trusted List.

## Consequences

- Customers gain self-hosted, auditable, cryptographically sealed PDF signing
  integrated with Keycloak and Odoo without per-envelope SaaS fees.
- Documentation and portal descriptions state the **eIDAS SES** boundary
  explicitly so customers never overclaim QES equivalence.
