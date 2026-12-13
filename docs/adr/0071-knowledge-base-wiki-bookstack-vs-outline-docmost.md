# ADR 0071: Knowledge Base & Wiki Module — BookStack vs. Outline vs. Docmost

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0033](0033-realms.md), [ADR 0070](0070-workplace-suite-opendesk-vs-modular.md)

## Context

Companies using Swirl Cloud need an internal self-hosted knowledge base (§40)
with Keycloak SSO, group-mapped permissions aligned with project roles (§34),
full-text search, nightly backups with restore verification, and the ability to
publish platform runbooks cleanly.

## Options Considered

### Option A: BookStack (`MIT`)

- **Pros:**
  - Permissive `MIT` open-source licence with zero commercial paywalls — OIDC
    SSO (Keycloak), group-to-role sync, audit log, PDF/Markdown export, and
    REST API are all included in the core free distribution.
  - Mature, low-footprint PHP application (~128–256 MiB RAM) running cleanly on
    Swirl Cloud's opt-in **MariaDB 11.8 LTS** (`k8s/templates/mariadb.yaml`).
  - Simple Shelf → Book → Chapter → Page hierarchy ideal for SME handbooks and
    platform operational runbooks.
- **Cons:**
  - Requires MariaDB/MySQL rather than PostgreSQL (already resolved by the
    opt-in MariaDB service in §48).

### Option B: Outline (`BSL-1.1`)

- **Pros:**
  - Polished real-time collaborative editor and PostgreSQL + Redis backend.
- **Cons:**
  - Licensed under **Business Source License 1.1** (non-OSI source-available),
    creating commercial redistribution/hosting friction for MSP/partner
    editions (same concern flagged for Vault/Elastic in §32).

### Option C: Docmost (`AGPL-3.0` core / Commercial Enterprise)

- **Pros:**
  - Modern PostgreSQL + Redis real-time editor.
- **Cons:**
  - Gates SAML/OIDC SSO, SCIM group sync, and audit logs behind the paid
    Enterprise licence — violating Swirl Cloud's core requirement that every
    company module authenticates through Keycloak SSO with zero per-seat
    add-on fees.

## Decision

Adopt **BookStack** (`MIT`) as Swirl Cloud's opt-in Knowledge Base module
(`wiki.enabled: true`):

1. **Identity & RBAC:** native Keycloak OIDC with automatic group-to-role sync
   mapping Swirl Cloud project groups (`project-<app>-owner|developer|viewer`)
   to BookStack shelves/books.
2. **Data & Backups:** backed by opt-in MariaDB 11.8 LTS (`k8s/templates/mariadb.yaml`)
   and S3/Longhorn attachments included in nightly recovery archives.
3. **Zero non-OSI friction:** pure `MIT` licence eligible for customer,
   managed, and MSP partner installations without vendor royalty fees.

## Consequences

- Teams gain a zero-paywall, Keycloak-integrated knowledge base with ~256 MiB
  footprint.
- Enabling `wiki.enabled: true` requires `mariadb.enabled: true`.
