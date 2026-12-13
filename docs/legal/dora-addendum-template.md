# DORA ICT Services Contract Addendum Template (Regulation (EU) 2022/2554 Art. 30)

> **Status:** Reusable contract addendum template for EU financial entities
> subject to the Digital Operational Resilience Act (DORA). Covers every
> mandatory contractual element of **Art. 30(2)** (all ICT services) and
> **Art. 30(3)** (ICT services supporting Critical or Important Functions).
> Review with qualified financial-regulatory counsel prior to signing and
> attach the installation's `./install.sh --contract-annex` output.

## Part A — Mandatory Provisions for All ICT Services (DORA Art. 30(2))

1. **Clear & Complete Service Description (Art. 30(2)(a)):**
   - Managed operation of the Swirl Cloud platform (`[TO COMPLETE: installation profile, modules, environment list]`).
   - **Subcontracting conditions:** Sub-contractors supporting ICT operations are listed in the attached Sub-Processor Register (`./install.sh --contract-annex`); no material subcontracting change without 30 days' prior written notice and Controller objection rights.
2. **Data Processing & Storage Locations (Art. 30(2)(b)):**
   - Primary compute, datastores, and encrypted off-site backups are located exclusively in `[TO COMPLETE: EU/EEA region(s) and datacenter countries]`.
   - The Provider notifies the Financial Entity in advance before any planned change of processing or storage region.
3. **Data Availability, Authenticity, Integrity & Confidentiality (Art. 30(2)(c)):**
   - Enforced through LUKS2 encryption at rest, TLS 1.2/1.3 in transit, Keycloak SSO/MFA, Pod Security Standards `restricted`, tamper-evident audit seals, and continuous automated compliance checks (`k8s/files/compliance-controls.yaml`).
4. **Access, Recovery & Return of Data on Insolvency or Termination (Art. 30(2)(d)):**
   - In the event of Provider insolvency, resolution, discontinuation, or contract termination, the Financial Entity receives a complete, easily accessible, open-standard export (`docs/guides/exit-plan.md`: Git bundles, OCI images, PostgreSQL/MongoDB dumps, S3 buckets, OpenTofu HCL) with zero switching or egress fees (EU Data Act Art. 25–30).
5. **Service Level Descriptions & Updates (Art. 30(2)(e)):**
   - Availability objective: **99.5%** monthly measured by independent probes and published in the signed monthly Service Report (`./install.sh --service-report`), excluding declared maintenance windows.
   - Incident response targets aligned with [`config/support-plans.yaml`](../../config/support-plans.yaml) and [`docs/guides/on-call.md`](../guides/on-call.md).
6. **ICT Incident Assistance at No Additional / Fixed Cost (Art. 30(2)(f)):**
   - The Provider provides full technical assistance for ICT-related incidents linked to the platform at `[TO COMPLETE: no additional cost / pre-agreed fixed fee schedule]`, including forensic evidence exports (`./install.sh --incident-report`) supporting the Financial Entity's DORA Art. 19 reporting deadlines.
7. **Cooperation with Competent Authorities & Resolution Authorities (Art. 30(2)(g)):**
   - The Provider cooperates fully with competent supervisory authorities (e.g. ACPR, BaFin, EBA, ESMA, EIOPA) and resolution authorities, including persons appointed by them.
8. **Termination Rights & Minimum Notice Periods (Art. 30(2)(h)):**
   - Termination for cause is granted immediately upon material breach of security/law, persistent SLA breach, identified weaknesses in ICT risk management, or supervisory authority direction. Convenience notice period: `[TO COMPLETE: <= 60 days per EU Data Act]`.
9. **Security Awareness & Operational Resilience Training (Art. 30(2)(i)):**
   - Provider personnel operating the Financial Entity's environment participate in the Financial Entity's ICT security awareness and digital operational resilience training where reasonably requested.

## Part B — Additional Provisions for Critical or Important Functions (DORA Art. 30(3))

*(Applicable when the Financial Entity designates this Swirl Cloud installation
as supporting a Critical or Important Function.)*

1. **Full Quantitative & Qualitative Service Levels (Art. 30(3)(a)):**
   - Precise monthly SLOs (availability, RPO <= 6h / PITR <= 5m, RTO measured by quarterly restore drills, P1 response <= 15m) with monthly signed reports enabling timely corrective action.
2. **Notice Periods & Material Incident Reporting (Art. 30(3)(b)):**
   - Provider notifies the Financial Entity of any development materially impacting service delivery or security within **24 hours** (and within **4 hours** for P1 critical service outages).
3. **Tested Business Continuity Plans & ICT Security Measures (Art. 30(3)(c)):**
   - Weekly automated database restore verification (`swirl_cloud_restore_check_*`), quarterly on-call paging drills, and annual full recovery drills with signed reports delivered to the Financial Entity.
4. **Threat-Led Penetration Testing (TLPT) Cooperation (Art. 30(3)(d)):**
   - Provider fully participates and cooperates in the Financial Entity's DORA Art. 26 Threat-Led Penetration Testing (TIBER-EU) on agreed scope and test windows.
5. **Unrestricted Audit, Inspection & Access Rights (Art. 30(3)(e)):**
   - The Financial Entity, its appointed third-party auditor, and competent authorities hold unrestricted rights of access, inspection, and audit (including on-site inspection and copying of relevant compliance/audit artifacts and OSCAL packs), without contractual caps that impede regulatory supervision.
6. **Exit Strategy & Mandatory Transition Period (Art. 30(3)(f)):**
   - Mandatory transition period of **at least 30 days** (extendable up to **7 months** upon Financial Entity request to mitigate operational risk), during which the Provider continues full service delivery while assisting migration onto another provider or on-premise K3s (`docs/guides/self-operation.md`, `docs/guides/exit-plan.md`), backed by an annual tested exit plan.
