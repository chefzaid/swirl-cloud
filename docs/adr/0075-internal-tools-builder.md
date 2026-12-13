# ADR 0075: Internal Tools Builder — Appsmith vs. ToolJet vs. NocoDB

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0033](0033-realms.md), [ADR 0037](0037-project-tenancy.md)

## Context

Business and operations teams frequently need internal CRUD screens, approval
forms, and lightweight admin consoles over claimed PostgreSQL databases (§34)
and the Odoo REST/JSON-RPC API without building and maintaining full custom
Spring/Angular applications (§45). Swirl Cloud requires Keycloak SSO without a
commercial paywall, GitLab version control for app definitions, and promotion
through the standard `int -> uat -> prod` environments.

## Options Considered

### Option A: NocoDB (`AGPL-3.0`)
- **Pros:** Instant Airtable-like spreadsheet/kanban/form UI directly over any
  existing PostgreSQL database; lightweight (~300 MiB RAM).
- **Cons:** Primarily a smart database spreadsheet rather than a general
  multi-source workflow/approval UI builder; OIDC SSO and fine-grained
  enterprise RBAC require the commercial edition.

### Option B: ToolJet (`AGPL-3.0`)
- **Pros:** Runs on **PostgreSQL** (matches Swirl Cloud's database standard),
  supports forms, approval screens, REST/GraphQL/PostgreSQL connectors, and
  Git sync.
- **Cons:** Community Edition gates OIDC SSO, multi-environment Git sync, and
  audit logging behind commercial Enterprise licensing.

### Option C: Appsmith (`Apache-2.0`)
- **Pros:** Permissive `Apache-2.0` core with strong visual drag-and-drop UI
  builder, native PostgreSQL and REST/Odoo API datasources, and **built-in Git
  version control** in the open-source edition (branches, pull requests,
  environment promotion via GitLab).
- **Cons:** Requires MongoDB + Redis internally and ~1.5–2 GiB RAM; OIDC SSO in
  the upstream community build is gated behind paid plans unless fronted by
  Keycloak `oauth2-proxy` + trusted-header auth or budgeted as an enterprise
  add-on.

## Decision

1. Adopt **NocoDB** (`AGPL-3.0`, backed by PostgreSQL) as the lightweight
   opt-in **data-grid & form layer** for spreadsheet-style internal tables over
   claimed PostgreSQL databases, fronted by Keycloak (`oauth2-proxy` forward
   auth on Traefik) when single-organization team access is sufficient.
2. Adopt **Appsmith** (`Apache-2.0`) as the opt-in **low-code internal app
   builder** (`internalTools.enabled: true`) when teams need multi-source
   approval flows and Git-versioned admin screens across PostgreSQL and Odoo:
   - Every Appsmith application is synced to a dedicated **GitLab repository**
     so changes go through merge requests and promote cleanly across `int`,
     `uat`, and `prod` environments.
   - Database credentials are injected via Vault `ExternalSecret` scoped to
     least-privilege application roles; direct access to platform databases
     (`keycloak`, `vault`, `gitlab`) is blocked by `NetworkPolicy`.

## Consequences

- Teams choose the lightest fit: spreadsheet-over-SQL (`NocoDB`) on existing
  PostgreSQL or full Git-versioned low-code apps (`Appsmith`) when workflows
  justify the higher RAM budget.
- Neither option is enabled by default, keeping baseline cluster memory lean.
