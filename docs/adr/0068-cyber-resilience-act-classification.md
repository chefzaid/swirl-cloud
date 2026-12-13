# ADR 0068: EU Cyber Resilience Act (CRA) Role and Product Classification

- **Status:** Proposed (Pending Formal Legal Counsel Review)
- **Date:** 2026-12-13
- **Related:** [ADR 0065](0065-fleet-architecture-outbound-only.md)

## Context

Regulation (EU) 2024/2847 (Cyber Resilience Act — CRA) imposes vulnerability
reporting duties (Art. 14, effective 2026-09-11) and full essential
cybersecurity, conformity-assessment, and CE-marking duties (Annex I, effective
2027-12-11) on products with digital elements placed on the European Union
market in the course of a commercial activity. Swirl Cloud must establish its
provisional CRA legal posture before its first commercial supply or licensing
decision (§32, §43).

## Analysis & Provisional Position

> **Legal disclaimer:** This ADR documents Swirl Cloud's technical and
> regulatory analysis for engineering alignment and legal-counsel review. It
> must be confirmed by qualified EU product-compliance counsel before any
> formal EU Declaration of Conformity is signed.

1. **Vendor Role — Manufacturer (not Open-Source Software Steward):**
   - Publishing free and open-source code with no commercial monetization falls
     outside manufacturer status (Recital 18 / Art. 24).
   - However, selling commercial support subscriptions tied to the product,
     offering a commercial/partner edition, or monetizing a managed service
     built around Swirl Cloud places the vendor in the **Manufacturer** role
     (Art. 3(13)), triggering full manufacturer obligations under Art. 13.
2. **Temporal Scope of Art. 14 Reporting:**
   - Art. 14 reporting obligations (24h early warning, 72h notification, 14d/30d
     final report via ENISA's Single Reporting Platform) apply from the moment
     of first commercial supply and also apply to products placed on the market
     prior to 2027-12-11 (Art. 69(3)).
   - Implemented technically via `scripts/lib/cra_reporting.py` and
     [`docs/guides/incident-response.md`](../guides/incident-response.md#reporting-as-the-platforms-vendor-cyber-resilience-act).
3. **Product Classification — Core Functionality Rule (Art. 7(1)):**
   - Under Art. 7(1), a product with digital elements that integrates third-party
     components is classified according to its **core functionality**, not
     automatically elevated by every bundled upstream component (such as
     Keycloak, CrowdSec, or K3s).
   - **Provisional classification:** **Default class** (eligible for internal
     control / self-assessment under Module A, Annex VIII), subject to legal
     counsel confirmation on whether bundling identity management (Keycloak) or
     firewall/IDS automation triggers **Important Product Class I** (Annex III).
   - Even if legal counsel determines Important Class I, applying harmonized
     standards (once cited in the Official Journal) retains Module A
     self-assessment eligibility.
4. **Remote Data Processing Boundary:**
   - Per [ADR 0065](0065-fleet-architecture-outbound-only.md), every Swirl Cloud
     installation operates 100% autonomously without the optional outbound-only
     fleet console, keeping the fleet console outside CRA "remote data
     processing solution" scope (Art. 3(2)).
5. **Conformity Artifacts Shipped per Release:**
   - Every release bundle produces a signed SBOM (`CycloneDX`), OpenVEX 0.2.0
     (`vex.openvex.json`), third-party licence & EOL register
     (`config/third-party-licences.yaml`), coordinated vulnerability disclosure
     policy ([`SECURITY.md`](../../SECURITY.md)), >= 5-year support period
     declaration (Art. 13(8)), and Annex VII technical file (`scripts/lib/cra_conformity.py`)
     retained for 10 years.

## Consequences

- Engineering already meets CRA Art. 13/14 technical prerequisites (secure by
  default, SBOM, VEX, EOL gate, 24h/72h reporting templates, wipe command,
  5-year support metadata).
- Formal external EU legal review is required before signing the first
  commercial contract or affixing CE marking for 2027-12-11.
