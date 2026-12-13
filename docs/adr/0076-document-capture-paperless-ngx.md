# ADR 0076: Document Management with Local OCR Capture — Paperless-ngx

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0033](0033-realms.md), [ADR 0069](0069-cloud-billing-odoo-vs-lago.md)

## Context

Companies receive paper and PDF supplier invoices, signed contracts, delivery
notes, and administrative letters that need full-text search, structured
tagging, legal retention schedules, and automated ingestion into Odoo
Accounting as draft supplier bills — without uploading confidential corporate
documents to third-party cloud OCR APIs (§45).

## Options Considered

### Option A: Paperless-ngx (`GPL-3.0`)
- **Pros:**
  - Mature, widely adopted self-hosted document management system built on
    Django + Celery with **100% local OCR** (`OCRmyPDF` + `Tesseract`, multi-
    language EU language packs: `eng`, `fra`, `deu`, `spa`, `nld`, `ita`).
  - Runs directly on Swirl Cloud's existing **PostgreSQL** and **Redis**
    services, storing immutable PDF/A archival originals + searchable OCR
    derivatives on Longhorn PVCs backed up via encrypted Velero/Restic.
  - Supports **Keycloak OIDC** via `django-allauth` out of the box (zero
    commercial paywall), email/IMAP inbox consumption, SFTP/scanner dropbox,
    correspondent/tag/document-type auto-matching, and post-consumption
    webhooks.
- **Cons:**
  - OCR spikes CPU briefly during large batch scans; must run with explicit
    CPU/memory `LimitRange` bounds and bounded worker concurrency.

### Option B: Mayan EDMS (`Apache-2.0`)
- **Pros:** Deep enterprise workflow engine and fine-grained ACLs.
- **Cons:** Significantly heavier operational and UX complexity for everyday
  SME invoice/document capture compared to Paperless-ngx.

## Decision

Adopt **Paperless-ngx** (`GPL-3.0`) as Swirl Cloud's opt-in Document Capture
module (`paperless.enabled: true`):

1. **Sovereign local OCR:** runs `OCRmyPDF`/`Tesseract` strictly inside the
   cluster with zero external network egress (enforced by `NetworkPolicy`).
2. **Retention & immutability:** archives original PDFs alongside OCR'd PDF/A
   copies with configurable retention tags matching EU statutory accounting
   periods (e.g., 10 years for invoices under French Commercial Code Art.
   L123-22).
3. **Odoo draft-bill integration:** a post-consumption hook/bridge inspects
   documents tagged `supplier-invoice`, extracts supplier, invoice date,
   invoice number, currency, and totals (deterministic parser + optional local
   AI gateway extraction), and creates an **Odoo `account.move` draft vendor
   bill** (`move_type='in_invoice'`, `state='draft'`) with the original PDF
   attached. Human review and posting remain mandatory in Odoo.

## Consequences

- Scanned and emailed invoices become searchable within seconds and land as
  pre-filled draft bills in Odoo without confidential financial documents ever
  leaving the customer's EU infrastructure.
- Strict CPU/RAM caps prevent OCR bursts from starving co-located workloads.
