# ADR 0074: Company Data Warehouse and Business Intelligence — Analytical Store & BI Tool

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0033](0033-realms.md), [ADR 0069](0069-cloud-billing-odoo-vs-lago.md)

## Context

Mid-size organizations on Swirl Cloud want business users (sales, finance,
operations) to answer questions across Odoo, claimed application databases, and
platform cost/SLA reports without asking engineers to write ad-hoc SQL or
exporting sensitive business data to US SaaS BI tools (§45). The analytical
stack must run opt-in inside the customer's EU cluster, authenticate via
Keycloak OIDC with group-scoped row-level security (RLS), and fit comfortably
on modest bare-metal footprints before scaling out.

## Options Considered

### Analytical Store

1. **PostgreSQL read-replica / analytical schema + DuckDB (`MIT`) for batch
   transforms (default SME tier):**
   - **Pros:** Reuses Swirl Cloud's existing PostgreSQL 17 engine (zero new
     distributed database operator), supports scheduled read-only syncs from
     Odoo and platform report snapshots, and handles tens of millions of rows
     comfortably under 1 GiB RAM.
   - **Cons:** Not suited for multi-billion-row real-time event streams.
2. **ClickHouse (`Apache-2.0`, opt-in high-volume tier):**
   - **Pros:** Columnar OLAP engine built for high-cardinality event analytics
     and fast aggregations over hundreds of millions to billions of rows.
   - **Cons:** Higher baseline RAM (~2–4 GiB) and operational surface when an
     SME only syncs Odoo, accounting, and operational tables.

### Self-Service BI Tool

1. **Apache Superset (`Apache-2.0`) — Recommended:**
   - **Pros:** True Apache-2.0 open source with **zero paywall on Keycloak OIDC
     SSO, RBAC, or Row-Level Security (RLS)** filters mapped directly to
     Keycloak groups; rich SQL Lab, semantic datasets, scheduled email reports,
     and native PostgreSQL, DuckDB, and ClickHouse drivers.
   - **Cons:** Slightly heavier startup footprint (~768 MiB–1.2 GiB RAM) than
     Metabase OSS and steeper initial chart UX.
2. **Metabase OSS (`AGPL-3.0`) vs. Enterprise:**
   - **Pros:** Very approachable question builder for non-technical staff.
   - **Cons:** SAML/OIDC SSO, granular group-to-row-level data sandboxing, and
     audit logs are gated behind Metabase's commercial Pro/Enterprise licence,
     conflicting with Swirl Cloud's zero-paywall Keycloak SSO and RLS baseline.

## Decision

1. Adopt **PostgreSQL analytical schema + DuckDB** (`MIT`) as the default
   opt-in analytical store for SME deployments, with **ClickHouse**
   (`Apache-2.0`) as the documented scale-out tier for high-volume event
   analytics.
2. Adopt **Apache Superset** (`Apache-2.0`) as Swirl Cloud's opt-in self-service
   BI tool (`bi.enabled: true`):
   - Authenticated strictly through **Keycloak OIDC** (`corp` realm) with
     `AUTH_ROLES_MAPPING` binding Keycloak groups (`finance`, `sales`, `ops`,
     `platform-admins`) to Superset roles and RLS predicates.
   - Ships curated starter dashboards for **Sales** (Odoo CRM pipeline),
     **Finance** (invoicing, cashflow, VAT summaries), and **Operations**
     (platform cost showback, SLA compliance, ticket velocity).
   - Scheduled read-only sync CronJobs pull incremental snapshots from Odoo's
     read-only DB role, opted-in application read-only roles, and Platform
     Reports into the isolated `analytics` schema so analytical queries never
     contend with OLTP workloads.

## Consequences

- Organizations get self-hosted BI with full Keycloak SSO and group-level RLS
  under permissive `Apache-2.0` licensing without commercial seat fees.
- Sync jobs enforce read-only credentials and column allowlists so PII/secret
  columns are never copied into the analytical store by default.
