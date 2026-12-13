# ADR 0069: Cloud Billing & Subscription Invoicing — Control-Plane Metering + Odoo vs. Lago

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0043](0043-cloud-control-plane-cozystack-ubicloud.md), [ADR 0057](0057-multi-client-tenancy-isolation-tiers.md)

## Context

When Swirl Cloud operates hosted or managed capacity (§55), monthly invoices
must be generated, taxed accurately across the EU, paid by card or SEPA direct
debit, and delivered as compliant French electronic invoices (Factur-X / UBL,
§40). Swirl Cloud already runs **Odoo Community** (`k8s/corp/odoo.yaml`), which
includes full accounting and invoicing but reserves its recurring Subscriptions
module for Odoo Enterprise. Two architectures were evaluated: writing monthly
invoices from Swirl Cloud's own metering into Odoo Community via API, or
deploying a dedicated open-source subscription billing engine such as **Lago**.

## Options Considered

### Option A: Swirl Cloud Metering (`scripts/lib/cloud_billing.py`) → Odoo Community Invoicing API

- **Pros:**
  - Zero new database, worker pool, or billing UI to operate on day one.
  - Swirl Cloud's control plane already meters every provisioned resource at
    fixed EUR prices with daily pro-rata adjustments (`cloud_billing.py`) and
    generates FOCUS 1.0 exports.
  - Odoo Community natively handles EUR accounting, French localization, PDF +
    Factur-X/UBL electronic invoicing, EU VIES VAT reverse-charge rules, and
    **Mollie** (Dutch EU-regulated payment provider) for both credit cards and
    SEPA Direct Debit.
- **Cons:**
  - Complex real-time prepaid token/credit burn (e.g., per-token LLM billing at
    high scale) requires extra metering code if Swirl Cloud expands heavily into
    metered AI APIs later.

### Option B: Lago (`AGPL-3.0` core / Commercial Enterprise)

- **Pros:**
  - Purpose-built real-time usage-based metering and subscription engine.
- **Cons:**
  - Adds a full Rails + ClickHouse/PostgreSQL + Redis stack to operate and
    still requires syncing finalized invoices into Odoo for French statutory
    accounting and e-invoicing.

## Decision

1. **Billing Engine (Phase 1):** Use Swirl Cloud's control-plane metering
   (`scripts/lib/cloud_billing.py`) pushing monthly finalized invoices directly
   into **Odoo Community** via its JSON-RPC/XML-RPC API. Revisit **Lago**
   only if high-volume per-token usage billing outgrows daily-prorated fixed
   monthly pricing.
2. **Commercial Rules:**
   - **Customers:** **B2B companies only** (no B2C consumer sales), verified
     via French SIREN/SIRET or EU VIES VAT registry before activating paid
     orders.
   - **Currency & Cadence:** Prices strictly in **EUR** (shown excl. and incl.
     VAT before confirmation); billed **monthly in advance** with mid-month
     additions/upgrades pro-rated by the day.
   - **VAT:** French VAT applied to French entities; **EU B2B reverse charge**
     automatically applied when a valid EU VAT ID is confirmed via VIES.
   - **Payment Rails:** **Mollie** (EU-regulated, Netherlands) for SEPA Direct
     Debit and European payment cards via Odoo's native Mollie connector.
   - **E-Invoicing:** Delivered in French statutory electronic invoice format
     (Factur-X / UBL via Odoo's approved PDP / PA integration, §40).

## Consequences

- Keeps operational complexity minimal while satisfying French/EU B2B accounting,
  VAT reverse-charge, SEPA, and e-invoicing requirements immediately.
- Consumer (B2C) sales are explicitly out of scope, eliminating EU consumer
  14-day withdrawal and MOSS/OSS VAT filing overhead.
