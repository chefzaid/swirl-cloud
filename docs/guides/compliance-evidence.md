# Compliance Evidence

Swirl Cloud evaluates a catalog of platform controls continuously and maps each
to nine frameworks: NIS2 (Article 21(2) and 23), ISO/IEC 27001:2022 Annex A,
DORA, GDPR (Articles 28, 32 and 33), the CIS Kubernetes and Ubuntu benchmarks,
SOC 2 Trust Services Criteria, HDS (*Hébergeur de Données de Santé*), BSI
C5:2020 and BSI IT-Grundschutz. Live telemetry proves the technical controls;
the organization supplies documents for the rest. Use it for security
questionnaires, audit preparation and spotting a control that stopped working.

The evidence supports an audit; it does not certify compliance. Scope, risk
assessment and organizational measures remain the organization's job.

## The control catalog

[`k8s/files/compliance-controls.yaml`](../../k8s/files/compliance-controls.yaml)
lists each control with its objective, framework mappings, automated checks and
the manual evidence an auditor will ask for. Each check has two Prometheus
queries:

| Query | Meaning |
| --- | --- |
| `present` | Must return data: proves the evidence source exists and reports. |
| `failing` | Returns data only while the control is not met. Existing alerts are reused (`ALERTS{alertname=...}`), so thresholds live in one place. |

A check marked `proves: tool` shows only that a tool runs or a job completed (a
copy made, a scanner running), not that the control's objective is met (a restore
read back, the scanner's findings). It still counts, but the dashboard and the
report label it, so an auditor sees which passes are weak evidence. Every check has
a test in `tests/prometheus/compliance-checks*.yaml` that turns it red once its
control is turned off (a replica gone, a policy deleted, a timer stopped), through
the same alerts the installation runs; CI refuses a check without one.

A check **passes** when evidence is present and nothing fails, **fails** when
anything fails, and otherwise has **no evidence**. A control takes its worst
check; controls without checks are **manual**. A manual control may name its
duties in the [control calendar](#control-calendar) (`duties:`): it is
**attested** while each was recorded done within its period, and otherwise, like
a manual control with no duty, **not proven**. Each framework is then scored on all
its controls: proven by measurement, attested by a person, not proven. Helm turns
the catalog into recording rules on every sync, evaluated every 15 seconds:

| Series | Value |
| --- | --- |
| `swirl_cloud_compliance_check_status{control,check}` | 2 passing, 1 no evidence, 0 failing |
| `swirl_cloud_compliance_check_info{control,check,proves}` | `tool` for a check that shows only that a tool runs, else `control` |
| `swirl_cloud_compliance_control_status{control}` | worst check of the control |
| `swirl_cloud_compliance_framework_control_status{framework,control}` | control status per mapped framework |
| `swirl_cloud_compliance_framework_passing_ratio{framework}` | share of automated controls passing |
| `swirl_cloud_compliance_attestation_status{control}` | manual controls: 2 attested, 1 not proven |
| `swirl_cloud_compliance_framework_proof_ratio{framework,proof}` | share of all mapped controls `measured`, `attested` or `not_proven` |
| `swirl_cloud_compliance_control_info{control,title,automated}` | catalog metadata |
| `swirl_cloud_compliance_requirement{control,framework,requirement}` | one series per mapped requirement |

## Dashboard and drift alerts

Grafana's **Compliance Evidence** dashboard (Applications folder) shows the
passing share and requirement coverage per framework, every control and check
needing attention (with what each check proves), the controls proven only by
documents, and the passing checks that prove only that a tool runs.

`ComplianceControlRegressed` fires when a control has been worse than its
six-hour median for 30 minutes, for example a firewall turned off, a backup that
stopped or a vulnerability baseline exceeded. It falls silent once the median has
caught up, so two alerts per check keep a standing state visible:
`ComplianceCheckFailing` while a check has not passed for three hours and failed
within the last hour, and `ComplianceCheckWithoutEvidence` while a check has not
passed for a day and had no evidence for the last hour, including a check never
proven since installation. Both resolve when the check passes.

## Reports and evidence packs

```bash
./install.sh --compliance                       # status per framework and control
./install.sh --compliance --framework nis2      # one framework (nis2, iso27001, dora, gdpr, cis, soc2, hds, bsi_c5, bsi_grundschutz)
./install.sh --compliance --format markdown     # report to paste or print (or json)
./install.sh --compliance --evidence-pack       # private archive for an auditor
./install.sh --compliance --evidence-pack --sign-key ~/.ssh/id_ed25519
```

The setup hub has the same under **Maintenance → Compliance report and evidence
pack**. `--strict` exits non-zero when a control fails or lacks evidence, for
scheduled checks.

The pack is written to `~/.local/state/swirl-cloud/compliance/` (`--output-dir`)
with mode `0600`:

| File | Content |
| --- | --- |
| `report.md`, `report.json` | Status per framework, requirement and control, with failing series and manual evidence checklists. |
| `controls.yaml` | The catalog used for the report. |
| `oscal/catalog.json`, `oscal/assessment-results.json` | The same catalog and results in [OSCAL](https://pages.nist.gov/OSCAL/) 1.2.3, NIST's open format that compliance and audit tools import: each control with its objective, checks, manual evidence, duties and framework requirements; one finding per control (satisfied or not) and one observation per check and duty. Both validate against NIST's published schemas (`tests/test-oscal.py`). |
| `history.json` | Control status over the last 24 hours (`--history-hours`), limited by Prometheus retention. |
| `context/verification.json` | The platform verification report (`./install.sh --status`). |
| `context/trivy-compliance.json` | CIS Kubernetes, NSA and Pod Security Standards results with the failing check IDs. |
| `context/asset-inventory.json` | The [asset inventory](#asset-inventory) at the time of the pack. |
| `context/isms-documents.json` | With `--isms-documents DIR`: each [ISMS document](#isms-document-kit), whether its signed copy is there, who approved it and when, its unfilled fields and its SHA-256. |
| `context/access-review.json` | With `--access-review`: the [access review](#access-reviews) at the time of the pack. |
| `context/duties.json` | Every periodic duty of the [control calendar](../../config/control-calendar.yaml): its period and evidence, when it was last recorded done, by whom and with what note, and whether it is done, overdue or never done. |
| `context/change-log.json` | With `--change-log-since DATE`: the change records since that date (`./install.sh --change-log`): commits to `k8s/` and `config/`, Argo CD syncs of the platform and production, installer runs and administrator grants, with any source that could not be read under `errors`. |
| `context/secure-defaults.json` | With `--secure-defaults` (enabled by default in monthly signed packs): live secure-defaults posture check (`scripts/check-secure-defaults.py --live`), verifying admission policies, network defaults, and runtime hardening. |
| `context/proof-on-demand.json` | With `--proof-on-demand` (enabled by default in monthly signed packs): live sandboxed control-proof run (`scripts/run-proof-on-demand.py --json`) covering Vault custody, backup restore, PSS admission, network policy, and audit seal integrity. |
| `SHA256SUMS`, `SHA256SUMS.sig` | Hash of every file and, with `--sign-key`, an SSH signature over the manifest. |

No Kubernetes Secret is read. Prometheus keeps only recent history, so generate a
pack at least monthly and archive it with the period's manual evidence.

### Monthly signed packs

On the control plane, run once (and again after an upgrade, to refresh the copy
of the scripts the timer uses):

```bash
scripts/configure-evidence-schedule.sh --run-now
```

`swirl-cloud-evidence-pack.timer` then builds and signs a pack on the first of
every month (catching up after downtime), with the last 30 days of control status
that Prometheus still holds and the change records since the first of the
previous month, into `/var/lib/swirl-cloud/evidence/` (root only). The timer runs
from a copy of the scripts without Git history, so its change records hold
Argo CD's syncs (each with the revision it deployed), installer runs and grants,
and list the commits as not collected; `./install.sh --change-log` in a checkout
adds them.
The host backup copies that directory off the node.

The signing key is an ed25519 key kept in Vault at
`secret/platform/evidence-signing`, outside the `infra/` and `apps/` paths that
External Secrets may read, so only the Vault bootstrap token reaches it. The
setup generates it in memory, stores it and erases it; each run reads it straight
into a temporary `ssh-agent`, so no private key file is ever written. The run
checks its own pack against `/var/lib/swirl-cloud/evidence/allowed_signers`,
which is the file to give auditors with the packs (see [Verify a
pack](#verify-a-pack)). `--rotate-key` replaces the key and keeps the old public
key in that file, so earlier packs still verify. `EvidencePackFailed` and
`EvidencePackMissing` alert when a run fails or no pack was signed for 35 days.

### Audit seals

Every night `swirl-cloud-audit-seal.timer` (installed by the same
`scripts/configure-evidence-schedule.sh`) exports the previous UTC day of the
identity, Kubernetes API, database and security-finding audit indices, Vault's
audit log, GitLab's sign-in and audit events and the hosts' journal (SSH
sign-ins, sudo) to
`/var/lib/swirl-cloud/audit-seals/<day>/` as gzipped JSON lines, and writes a
manifest with each file's SHA-256 and document count and the SHA-256 of the
previous day's manifest, signed with the evidence key. Each day vouches for all
those before it: a changed file, a removed day or a reordered chain breaks a hash,
a link or a signature. After downtime the next run seals every missing day in
order. Check the chain at any time, or give an auditor a copy of the directory
and `allowed_signers`:

```bash
sudo python3 scripts/audit-seal.py verify --output-dir /var/lib/swirl-cloud/audit-seals \
  --allowed-signers /var/lib/swirl-cloud/evidence/allowed_signers
```

### Outside time-stamps

The signatures above prove who signed, not when: whoever holds the platform's
Vault could rebuild last year's pack and sign it again. A time-stamping authority
(TSA) outside the platform closes that gap. Give the setup its URL and its
certificate authority:

```bash
scripts/configure-evidence-schedule.sh --tsa-url https://tsa.example.eu/tsa --tsa-ca tsa-root.pem
```

Each night's seal manifest then gets an RFC 3161 token beside it
(`MANIFEST.json.tsr`), and each monthly pack one too (`<pack>.tar.gz.tsr`). Only
SHA-256 digests leave the host. A token is checked against the request and the
authority before it is kept. A night when the TSA does not answer leaves the day
sealed but unstamped and fails the run (`AuditSealFailed`); the next run stamps
it. A pack the TSA did not stamp fails its run (`EvidencePackFailed`). From the
first stamped day on, every later day must carry a valid token:

```bash
sudo python3 scripts/audit-seal.py verify --output-dir /var/lib/swirl-cloud/audit-seals \
  --allowed-signers /var/lib/swirl-cloud/evidence/allowed_signers --tsa-ca tsa-root.pem
python3 scripts/lib/timestamp.py verify swirl-cloud-evidence-<time>.tar.gz --tsa-ca tsa-root.pem
```

An auditor checks a token with `openssl ts -verify -data FILE -in FILE.tsr
-CAfile tsa-root.pem`, without access to the platform. For evidence under eIDAS,
choose a qualified trust service from the EU Trusted List; commercial ones charge
a few cents per token (about 31 a month here). The setting is kept in
`/etc/swirl-cloud/evidence-tsa.env`; `--no-tsa` removes it.

The seals go off the node with the host backup. The off-site storage has no
retention lock today, so the seals are tamper-evident, not tamper-proof: someone
with root on the host could delete them, but not change one unnoticed. A
retention-locked S3 bucket would close that gap. `AuditSealFailed` and
`AuditSealMissing` alert on a failed run or two days without a seal.

## Access reviews

```bash
./install.sh --access-review                                # summary and findings
./install.sh --access-review --output-dir ~/access-reviews  # review sheets (.md, .csv, .json)
```

The review lists every identity and what it can do:

- Keycloak users in every realm: groups, effective roles, last recorded login.
- GitLab users: administrator flag, two-factor status, last activity, group and
  project memberships.
- Kubernetes users, groups and ServiceAccounts bound to `cluster-admin`, `admin`
  or `edit`.
- Argo CD role mappings and local accounts, and the local break-glass
  administrators.
- Vault's sign-in roles: each OIDC role with the groups it admits and each
  Kubernetes role with the service accounts it admits, with the policies they
  grant (read with the bootstrap token through passwordless sudo, on a control
  plane).
- Grafana accounts: organization role (Viewer, Editor, Admin), server
  administrator flag, last visit, and whether the account is local or signs in
  through Keycloak.

It flags administrators, disabled or blocked accounts that keep memberships,
accounts idle for 90 days, missing GitLab two-factor where GitLab does not
require it, non-system ServiceAccounts with `cluster-admin`, a Vault OIDC role
that grants policies to any account of the realm, and local Grafana accounts
outside single sign-on (other than the break-glass `admin`). Keycloak and GitLab
are read with their in-pod admin tools. The only Kubernetes Secret read is
`grafana-admin-secret`: Grafana's image has no shell, so its admin API is called
through a short `kubectl port-forward` in a sign-in session of that login
(Grafana refuses basic authentication, and a service account cannot be the
server administrator that lists every account), signed out at the end; the
password is never printed or stored. The session counts as a visit, so the
break-glass `admin`'s last visit includes the review's own.

Owners mark each identity **Keep** or **Revoke**, the revocations are applied,
and the signed sheet is the `access-review` control's evidence. Run it at least
quarterly and when people leave. Inactivity uses Keycloak's stored login events
(90 days), so it is reliable only 90 days after event storage started. Vault
policies and Grafana roles follow the Keycloak groups in the sheet.

With `--output-dir`, the review also writes one sheet per access group of the
platform realm (`access-review-<time>-<group>.md`), for the person who knows who
should hold it: the group's owner in
[`config/access-owners.yaml`](../../config/access-owners.yaml), or the platform
administrators when none is named. Each sheet lists the group's members, whether
each holds a [time-limited grant](../security.md#access-with-an-end-date) (with its
approver and end) or a permanent membership, their last activity, and Keep or
Revoke columns with the owner's signature line. Send each owner their sheet and
keep the signed sheets with the overall one. `--tickets` opens one Zammad ticket
per group for its owner instead, with the sheet as the first message: the owner
must be named by email in `access-owners.yaml` and already have a Zammad
account (they get one at their first sign-in to the help desk); groups without
one are listed and get no ticket.

## Control calendar

Audits fail on a missed periodic review more often than on a missing tool. The
duties an installation owes on a schedule (access reviews, failure and restore
drills, the recovery kit, credential rotation, risk and policy reviews, an
incident exercise, reviews of administrators' second factors, the records of
processing and the suppliers, and awareness training) are listed with their period, how they are done and the
requirement they evidence in
[`config/control-calendar.yaml`](../../config/control-calendar.yaml).

```bash
./install.sh --duty list                       # every duty, last done, overdue or not
./install.sh --duty done restore-drill --note "restored on a disposable host"
```

`--access-review --output-dir DIR` records the access review when its sheets are
complete, and `--game-day --record` records the drill when it passes; the other
duties are recorded with `--duty done`. Completions are kept in the ConfigMap
`infra/swirl-cloud-duties` (date, who, note), and `./install.sh --status` warns
under **Periodic duties** for each duty never done or past its period.
Every hour each control plane reads them into Prometheus
(`swirl_cloud_duty_last_done_timestamp_seconds`, `swirl_cloud_duty_period_seconds`,
from `swirl-cloud-duty-metrics.timer`), which attests the manual controls that name
the duties.

That ConfigMap holds only the latest completion of each duty, and anyone who can
write it can change it. Each completion is therefore also written to the host
journal with the tag `swirl-cloud-duty` (`journalctl -t swirl-cloud-duty`), where
journald records the login of the person signed in to the server
(`_AUDIT_LOGINUID`), which neither `sudo` nor `$USER` changes. The nightly
[audit seal](#audit-seals) exports the journal, so every completion ends up in a
signed, chained day that cannot be edited without showing. A completion recorded
from a pod, which has no host journal, is kept in the ConfigMap only, and the
command says so.

## Change records

`./install.sh --change-log [--since 2026-11-01] [--format json]` lists every change
to the platform and production since a date (30 days by default), from what
already records them: commits to the deployed configuration (`k8s/`, `config/`),
Argo CD's sync history of the root Application and of each production
Application, installer and Ansible runs, and just-in-time administrator grants.
Each entry names who, the approver where one is recorded, the revision, the
result and the way back (a revert, an Argo CD rollback, a revocation). Entries
without an approver are counted and marked for review, as ISO/IEC 27001 A.8.32
asks of emergency changes. A source that cannot be read is listed under **Not
collected**.

## Asset inventory

`./install.sh --asset-inventory` lists the assets NIS2 Art. 21(2)(i) asks to
manage: servers (hardware, OS, kernel, K3s version, location labels, owner),
workloads with their images, owner, data classification and criticality, data
stores (persistent volumes) and the outside services in
[external services](external-services.md). Staff devices are not inventoried
until an endpoint agent exists (TODO §37). `--output-dir DIR` writes
`servers.csv`, `workloads.csv`, `data-stores.csv`, `external-services.csv` and
`inventory.json` (mode `0600`); `--format json` prints the JSON. Every evidence
pack includes it.

Owner, data classification and criticality come from the `swirl-cloud.io/owner`,
`swirl-cloud.io/data-classification` and `swirl-cloud.io/criticality` labels.
Without a label, platform namespaces belong to `platform` and criticality follows
the environment (`high` for platform, `corp` and production, `medium` for `uat`,
`low` for `int`), marked *derived*. The run reads only node, workload and volume
metadata, never Secrets, and exits 1 when a source could not be read.

## Security questionnaires

`./install.sh --questionnaire caiq-v4` maps every catalog control to CSA Cloud
Controls Matrix v4 control IDs ([`config/questionnaires/caiq-v4.yaml`](../../config/questionnaires/caiq-v4.yaml));
CAIQ v4 numbers its questions under those IDs. For each CCM control it lists the
platform controls that answer it, their measure and their evidence: the automated
checks, or *manual* with the documents to attach. `--live` adds each control's
current status from Prometheus; `--format csv` or `json` changes the output, and
`--output-dir DIR` writes all three (mode `0600`). The mapping was drafted without
CSA's machine-readable bundle and says `verified: false` until it is checked
against the CAIQ version being answered; until then every output carries an
*unverified* warning. A catalog control missing from the mapping, or a malformed
CCM ID, stops the run. The EU Cloud Sovereignty Framework assessment
(`scripts/verify-sovereignty-strict.py`, SEAL level and 8 objective scores) is
embedded automatically in the questionnaire pack.

## Contract annex

`./install.sh --contract-annex` writes the annex customers attach to a contract:
the technical and organisational measures from the catalog (with the GDPR Art. 32
points each covers), the sub-processors from [external services](external-services.md)
(services selected at installation and data shared while running; download sources
only see requests), the data and processing locations from the nodes'
`topology.kubernetes.io/region` and `zone` labels, and DORA register-of-information
rows: the provider, then each sub-processor as its subcontractor. Pass
`--provider-name`, `--provider-lei`, `--provider-country` and
`--provider-exit-plan` (default: the [exit plan](exit-plan.md)); whatever only the provider or customer knows reads
`[to complete]`. `--generic` skips the cluster for contract templates. With
`--output-dir DIR` it also writes `register-of-information.csv`. It reads node
metadata only and exits 1 when the nodes could not be read.

## ISMS document kit

`./install.sh --isms-kit --output-dir DIR` writes four templates for the manual
evidence the catalog asks for (mode `0600`):

| Document | Prefilled from |
| --- | --- |
| `information-security-policy.md` | Every catalog control as a measure, with the requirements it maps to |
| `risk-register.md` | One risk per control, then each data set the backups do not recover yet ([coverage](../operations.md#coverage-and-recovery-points)) |
| `continuity-and-recovery-plan.md` | The backup coverage table and the restore, recovery-kit and [exit](exit-plan.md) procedures |
| `supplier-register.md` | Every service in [external services](external-services.md) |

Likelihood, impact, owners, objectives, contacts and agreements read
`[to complete]`. Each document ends with *Approved by*, *Approved on* and *Next
review* lines. Keep the signed copies in one directory and pass it to
`./install.sh --compliance --evidence-pack --isms-documents DIR`: the pack then
records which documents are missing, unsigned or approved, by whom and when.

## Records of processing

`./install.sh --processing-records > records.md` drafts the GDPR Article 30
register from the running platform. For each Argo CD application it lists
environments, the `swirl-cloud.io/owner` and `swirl-cloud.io/data-classification`
labels, public endpoints, data services and external processors found in its
credential names (never values) and persistent volumes. It adds the platform's
own activities (identity, GitLab, logs and audit, Odoo), where processing runs
and the retention applied. Purposes, data subjects, legal bases, recipients and
erasure deadlines are left in brackets for the controller. Regenerate it when
applications change and keep the completed version with the period's evidence.

## Data subject requests

When a person asks what the company holds about them (GDPR Art. 15, and Art. 20
for a portable copy), run on the control plane:

```bash
./install.sh --data-subject export --subject ada@example.com --reference DSR-12 --output-dir ~/requests
./install.sh --data-subject list
```

It writes a private directory with one JSON file per source and a `SUMMARY.md`:
the person's Keycloak account in the platform realm (profile, groups, linked
identity providers, consents, sessions, and their credentials' types and dates),
their sign-in and administration events, their time-limited access grants, their
GitLab account (profile, memberships, the titles of their SSH keys, and how many
issues, merge requests and comments they wrote), their
Zammad account with the tickets and messages they wrote, their Odoo contacts and
user, and whether they have a Vaultwarden account. Fields that look like secrets
are removed. A source that cannot be read is listed as not collected and the
command exits 1, so the answer is never silently incomplete. Vaultwarden vaults
are encrypted with the person's master password: they export theirs themselves.
Applications answer for their own data through their owners. The request is
recorded (date, reference, sources, due date one month later) in the ConfigMap
`infra/swirl-cloud-data-subject-requests`, with a digest instead of the address.
Send the directory to the person through a channel the request came from, then
delete it.

For an erasure request (Art. 17), `./install.sh --data-subject erase --subject
EMAIL --plan` finds the same data and prints the steps in order: GitLab (the
user deleted, their contributions moved to the Ghost user), Zammad (its data
privacy task), Odoo (the contact anonymized except where accounting records keep
it for ten years), Vaultwarden, then the Keycloak account last. Sign-in events
and access grants are kept as security and approval records until they expire.
It changes nothing; the steps are done by hand, and the plan is recorded with the
request.

### Verify a pack

An auditor needs the archive, the signer's public key and Python 3.12 or later:

```bash
echo "evidence $(cat signer.pub)" > allowed_signers   # or the installation's allowed_signers file
scripts/compliance-report.py --verify swirl-cloud-evidence-<time>.tar.gz \
  --allowed-signers allowed_signers --signer evidence
```

Verification fails when a file was changed, added or removed, or the signature
does not match the manifest.

## Change the catalog

1. Add or edit a control in the catalog. Prefer an existing alert as the
   `failing` query; otherwise write a query that returns series only while the
   control is not met. Mark the check `proves: tool` if it shows only that a tool
   runs.
2. Add a test to `tests/prometheus/compliance-checks.yaml` (or `-days` for
   controls turned off over days) in which the check passes, then fails once the
   control is turned off.
3. Run `./scripts/validate-repository.sh`; it renders the generated rules with
   the chart and runs those tests.
4. After the sync, run `./install.sh --compliance` and check the control on the
   dashboard.

Record an accepted exception (for example a benchmark check that does not apply)
by narrowing the `failing` query and naming the owner, rationale and review date
in the control's manual evidence.

## Related Guides

- [Security reference](../security.md)
- [Operations](../operations.md)
- [Features](../features.md)
