# Data Processing Agreement (GDPR Art. 28) & Processor Records Template

> **Status:** Reusable contract template aligned with European Commission
> Implementing Decision (EU) 2021/915 (Standard Contractual Clauses under Art.
> 28(7) GDPR). Have qualified legal counsel review before execution. Complete
> every `[TO COMPLETE]` field and attach the installation-specific output of
> `./install.sh --contract-annex`.

## 1. Parties & Scope

- **Controller (Customer):** `[TO COMPLETE: Legal name, registration number, EU address]`
- **Processor (Operator / Managed Service Provider):** `[TO COMPLETE: Legal name, registration number, EU address]`
- **Effective Date:** `[TO COMPLETE: YYYY-MM-DD]`
- **Master Services Agreement Reference:** `[TO COMPLETE]`

## 2. Processing Instructions (GDPR Art. 28(3)(a))

The Processor processes Personal Data solely on documented instructions from
the Controller for hosting, operating, backing up, monitoring, and supporting
the Controller's Swirl Cloud installation, unless required to do so by Union or
Member State law (in which case the Processor informs the Controller beforehand
unless prohibited by law).

## 3. Confidentiality & Personnel Security (GDPR Art. 28(3)(b))

All personnel authorized to access the Controller's installation are bound by
statutory or contractual confidentiality obligations, receive annual security
awareness training, and access customer infrastructure exclusively through
time-boxed, customer-approved support grants (<= 8 hours, audited in the
immutable transparency log).

## 4. Technical and Organisational Measures (GDPR Art. 28(3)(c) & Art. 32)

The Processor maintains the technical and organisational measures (TOMs)
continuously verified by the platform's 27-control catalog (`k8s/files/compliance-controls.yaml`)
and detailed in **Annex II** (generated per installation by `./install.sh --contract-annex`):

- Encryption in transit (TLS 1.2/1.3) and at rest (LUKS2 encrypted volumes + encrypted off-site backups).
- Central Keycloak SSO with MFA for privileged roles, Pod Security Standards `restricted`, and default-deny network policies.
- Tamper-evident hash-chained daily audit seals and monthly signed Compliance Evidence packs.
- Automated weekly database restore verification and documented RTO/RPO drills.

## 5. Sub-Processors (GDPR Art. 28(2) & Art. 28(4))

- **Authorization model:** General written authorization with at least **30 calendar days** prior written notice before adding or replacing any sub-processor, granting the Controller the right to object on reasonable data-protection grounds.
- **Approved Sub-Processor Register (Annex III):** Generated from `docs/guides/external-services.md` and `./install.sh --contract-annex`, specifying legal entity, service role, processing country/jurisdiction, and transfer safeguard (EU/EEA-only in `SOVEREIGNTY_MODE=strict`).
- The Processor imposes equivalent data-protection obligations on every sub-processor and remains fully liable for their performance.

## 6. Data Subject Rights & Breach Notification (GDPR Art. 28(3)(e)–(f))

- **Data Subject Requests (Art. 15–17):** The Processor assists the Controller using `./install.sh --data-subject export` and documented erasure workflows within statutory 30-day deadlines.
- **Personal Data Breach Notification (Art. 33):** The Processor notifies the Controller without undue delay and **no later than 24 hours** after becoming aware of a personal data breach affecting the installation, supplying all Art. 33(3) facts via `./install.sh --incident-report`.

## 7. Deletion, Return of Data & Exit (GDPR Art. 28(3)(g))

Upon termination, at the Controller's choice, the Processor delivers a complete,
SHA-256-verified open-standard export (`docs/guides/exit-plan.md`, EU Data Act
zero-fee switching terms) and retains data retrievable for at least **30 days**
before performing verified cryptographic erasure (`./install.sh --wipe`) and
issuing an erasure certificate.

## 8. Audits & Inspections (GDPR Art. 28(3)(h))

The Processor makes available monthly signed Compliance Evidence packs, NIST
OSCAL 1.2.3 artifacts, and read-only Auditor's Room access, and permits annual
or post-incident audits by the Controller or an independent auditor mandated by
the Controller upon 15 business days' notice.

## 9. Processor Records of Processing Categories (GDPR Art. 30(2))

| Field | Record |
| --- | --- |
| Processor name & DPO contact | `[TO COMPLETE]` |
| Controller name & DPO contact | `[TO COMPLETE]` |
| Categories of processing | Managed Kubernetes platform operation, identity/SSO administration, encrypted backup/restore, security monitoring |
| Data locations (EU/EEA) | `[TO COMPLETE — populated by ./install.sh --contract-annex]` |
| International transfers | None in `SOVEREIGNTY_MODE=strict`; otherwise documented in Annex III with EU SCCs / adequacy basis |
| Security measures (TOMs) | Attached Annex II (`./install.sh --contract-annex`) |
