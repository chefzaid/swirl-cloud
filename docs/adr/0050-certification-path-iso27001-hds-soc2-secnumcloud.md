# ADR 0050: Certification Path — ISO/IEC 27001, HDS, SOC 2 Type II, and SecNumCloud

- **Status:** Proposed (2026-12-11)
- **Relates to:** TODO §36, §39, §60, [`docs/guides/secnumcloud-partner-iaas.md`](../guides/secnumcloud-partner-iaas.md)

## Context

Enterprise and regulated European buyers evaluate cloud platforms on third-party
certifications alongside technical sovereignty. Attempting to certify custom
bare-metal data centers under ANSSI SecNumCloud directly before product-market
fit requires multi-year audits and hundreds of thousands of euros. Meanwhile,
Swirl Cloud already produces continuous, tamper-evident compliance evidence
across all 27 controls in [`k8s/files/compliance-controls.yaml`](../../k8s/files/compliance-controls.yaml).

## Decision (Ordered Sequence & Go / Partner / No)

| Certification | Decision | Order | Target Buyers | Catalog Coverage Ready |
| --- | --- | --- | --- | --- |
| **ISO/IEC 27001:2022** | **Go** | 1st | All EU SMEs, enterprise procurement, legal foundation for HDS & NIS2 | 27/27 controls mapped (`iso27001`), ISMS kit (`scripts/lib/isms_kit.py`), control calendar & nightly audit seals |
| **HDS (Hébergeur de Données de Santé)** | **Go (after ISO 27001)** | 2nd | French health practices, e-health SaaS vendors, medical labs | 27/27 controls mapped (`hds`, `tests/test-compliance-soc2-hds.py`), `health-hds` sector profile (`config/sector-profiles.yaml`) |
| **SOC 2 Type II** | **Go (when design partners sell to US/global enterprises)** | 3rd | European B2B SaaS selling to US/UK customers | 27/27 controls mapped (`soc2`), Proof-on-Demand (`scripts/run-proof-on-demand.py`), SIG Lite filler (`scripts/fill-questionnaire.py`) |
| **SecNumCloud (Own Data Centers)** | **No (near-term)** | — | OIV / French public sector | Prohibitive CapEx & 24–36 month timeline for a lean team |
| **SecNumCloud via Qualified Partner IaaS** | **Go (Partner Model)** | Parallel with 1st | Regulated French public sector, DORA financial entities, defense-adjacent SMEs | [`docs/guides/secnumcloud-partner-iaas.md`](../guides/secnumcloud-partner-iaas.md), `scripts/verify-sovereignty-strict.py` (`SOVEREIGNTY_MODE=strict` on 3DS Outscale / Cloud Temple / OVHcloud SecNumCloud) |

## Rationale

1. **ISO 27001 first** establishes the accredited ISMS required as a legal
   prerequisite for HDS and satisfies >80% of NIS2/DORA/customer questionnaires.
2. **HDS second** leverages the exact same ISO 27001 audit body in France with
   incremental scope, unlocking a high-willingness-to-pay sovereign vertical
   where hyperscalers face strong sovereignty friction.
3. **SecNumCloud via partner IaaS** mirrors Clever Cloud's proven model:
   customers receive ANSSI-qualified physical/IaaS infrastructure immediately
   under a clear shared-responsibility matrix while Swirl Cloud supplies the
   hardened platform, DORA register (`scripts/generate-dora-register.py`), and
   tamper-evident evidence pack.
4. **SOC 2 Type II third** is triggered once 2+ paying design partners require
   it for US enterprise sales; every technical control is already continuously
   monitored so the observation window starts with minimal engineering drag.

## Consequences

- `k8s/files/compliance-controls.yaml` maintains live Prometheus recording rules
  and Compliance Evidence dashboard tracking for `iso27001`, `nis2`, `dora`,
  `gdpr`, `cis`, `soc2`, and `hds` ahead of external audit engagement.
- No premature capital is locked into certifying custom data centers under
  SecNumCloud while the partner-IaaS path serves regulated French accounts now.
