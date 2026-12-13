# ADR 0081: Licensing, Commercial Editions, Contributor Terms and CRA Impact

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0039](0039-public-help-center.md), [ADR 0068](0068-cyber-resilience-act-classification.md), [ADR 0080](0080-managed-service-model.md)

## Context

Swirl Cloud's core repository is publicly published under **GPL-3.0**
([ADR 0039](0039-public-help-center.md)). Commercializing Swirl Cloud requires
an explicit decision on the licensing model, contributor terms, and how each
option interacts with the EU Cyber Resilience Act (CRA, Regulation (EU)
2024/2847 — see [ADR 0068](0068-cyber-resilience-act-classification.md)) and
Swirl Cloud's 2026-11-28 third-party component licence decisions (§32).

## Options Considered

### Option A: Open-Core (`GPL-3.0` core + Commercial Support & Enterprise Add-Ons) — Recommended
- **Core (`GPL-3.0`):** Full self-hosted Swirl Cloud installer, Helm manifests,
  hardening, compliance control catalog, evidence exporter, Web Console, and
  standard modules stay 100% open source under `GPL-3.0` with zero artificial
  SSO or security paywalls.
- **Commercial subscriptions:**
  1. **Support & LTS Subscriptions:** SLA-backed support (`docs/support-policy.md`),
     hosted EU signed update feed (`feed.swirl.cloud` mirrors), and 5-year CRA
     security-patch maintenance windows.
  2. **Managed Swirl Cloud (Part V):** Fixed-price EU-hosted cloud and
     dedicated managed installations ([ADR 0080](0080-managed-service-model.md))
     using strictly OSI-approved components on any multi-tenant data plane.
  3. **Partner / Fleet Commercial Add-Ons (Optional):** Multi-customer MSP
     billing automation and commercial partner SLAs sold under a separate
     commercial agreement without restricting the `GPL-3.0` core.
- **Contributor terms:** **Developer Certificate of Origin (DCO)**
  (`Signed-off-by:`) on all pull/merge requests — low friction, no copyright
  assignment required.
- **CRA consequence:** Paid support/LTS subscriptions and commercial
  enterprise/managed offerings constitute **commercial activity** under CRA
  Art. 3(22), placing Swirl under full CRA manufacturer obligations (Art. 13
  due diligence, Art. 14 24h ENISA reporting, Annex I secure-by-default &
  free security updates for >= 5 years) — which Swirl already engineers for
  ([ADR 0068](0068-cyber-resilience-act-classification.md)).

### Option B: Support-Only Pure `GPL-3.0`
- **Pros:** Zero licence split; simplest contributor narrative.
- **Cons:** Leaves MSP white-label fleet billing and commercial SLAs without a
  clean contractual boundary; still triggers CRA commercial manufacturer duties
  as soon as Swirl monetizes managed deployments or enterprise support.

### Option C: Dual Licensing (`GPL-3.0` + Proprietary via CLA)
- **Pros:** Permits selling proprietary closed-source forks to third parties.
- **Cons:** Requires a heavy Contributor License Agreement (CLA), creates
  contributor friction, and conflicts with Swirl Cloud's "own it like
  on-premises, leave at any time" trust positioning.

## Decision

1. Adopt **Option A (`GPL-3.0` complete open-source core + Commercial Support,
   Managed Service, and optional Partner Commercial Agreements)** with **DCO**
   contributor sign-off (rejecting dual-licensing CLAs).
2. **No security or SSO paywall:** Keycloak SSO, MFA, Pod Security `restricted`,
   Vault secrets, compliance controls, and OSCAL/Data Act exit exports remain
   permanently in the `GPL-3.0` core.
3. **Strict §32 third-party licence hygiene:**
   - Multi-tenant hosted/managed services never expose `Elastic-2.0`
     (Elasticsearch/Kibana) or `SSPL-1.0` (MongoDB) to third parties.
   - OpenBao (`MPL-2.0`), ASF `apache/kafka` (`Apache-2.0`), and Valkey
     (`BSD-3-Clause`) replace `BUSL-1.1` / Confluent / `AGPL` equivalents on
     commercial customer/partner tracks (`scripts/lib/oss_migration.py`).
   - Legal review of `LGPL-3.0` SonarQube Community, `LGPL-3.0` Odoo Community,
     and `Zlib` Portainer CE remains a mandatory gate before the first paid
     external customer installation.

## Consequences

- Buyers and regulated organizations retain complete source rights and zero
  vendor lock-in while Swirl funds full CRA compliance, 5-year security
  maintenance, and EU-sovereign managed hosting sustainably.
