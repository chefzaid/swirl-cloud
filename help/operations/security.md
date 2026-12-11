---
title: Security and compliance
description: How Swirl Cloud protects the edge, traffic, data, identities, secrets, networks and servers, and the tools for scanning, detection and compliance evidence.
order: 4
updated: 2026-12-06
---

This page gives administrators an overview of the security controls Swirl Cloud installs and the commands that report on them. Use it to answer a security questionnaire, prepare an audit, or check what is protected before you onboard an application.

## Edge protection

Public web traffic reaches the platform only through [Cloudflare](https://developers.cloudflare.com/); SSH is the one service that answers directly on the servers' public addresses. The installer configures proxied DNS, DNSSEC, Full (strict) TLS with a Cloudflare Origin CA certificate, WAF and login rate limits, and HSTS (subdomains, no preload) with `nosniff`, which Traefik repeats at the origin.

- **Cloudflare Access** sits in front of every administration host, backed by Keycloak, so a person needs both an Access session and a Keycloak session.
- **Origin lock:** on a single server, the firewall admits web traffic only from Cloudflare's networks. In high-availability mode the origin has no public web listener: outbound Cloudflare Tunnel connectors deliver traffic over loopback.
- Registry clients cannot answer browser challenges, so the installer turns off Cloudflare's basic Bot Fight Mode for the whole zone (it allows no per-host exceptions) and skips Super Bot Fight Mode for the registry host only; other WAF, rate-limit and TLS controls stay on.
- An optional daily **exposure check** runs from outside (on GitHub's runners) and fails when anything but SSH answers on the servers' public addresses, an administration host skips the sign-in gate, or DNSSEC does not validate.

## Encryption in transit

Recorded traffic must stay unreadable once quantum computers exist, so the hops the platform controls use a **hybrid post-quantum key exchange**. Cloudflare to Traefik and SSH to an internet-facing control plane refuse classical key exchanges; browsers that offer no hybrid still connect to Cloudflare, and the private hops pick a hybrid by default. A hybrid holds while either half holds: the lattice half against a quantum computer, the elliptic-curve half against a lattice break.

| Hop | Key exchange |
| --- | --- |
| Browser to Cloudflare | TLS 1.3 only; X25519MLKEM768 for every client that offers it |
| Cloudflare to Traefik | TLS 1.3 with X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024 only |
| Tunnel connector to Traefik (HA) | The same policy over loopback |
| SSH to an internet-facing control plane | mlkem768x25519-sha256 or sntrup761x25519-sha512 only |
| SSH between servers, Kubernetes API | Private network; hybrid by default |

Clients need OpenSSH 8.5 or PuTTY 0.78 or later. `SSH_CLASSICAL_KEX_FALLBACK=true` for `scripts/configure-node-security.sh` also admits curve25519 for an SSH client without a hybrid; `CLOUDFLARE_MIN_TLS_VERSION=1.2` admits older browsers. Certificates stay classical for now (signatures cannot be recorded and broken later): the origin certificate is ECDSA P-256, valid three years, and reissued by the installer when under 30 days remain.

## Encryption at rest

| Data | Encrypted at rest |
| --- | --- |
| Kubernetes Secrets in the cluster datastore | Yes, secrets encryption |
| Volumes with the `longhorn-encrypted` storage class | Yes, LUKS2 per volume, including replicas, snapshots and backups |
| Off-site archives and host snapshots | Yes, restic encrypts before upload |
| Off-site volume backups | Yes, through the volume backup gateway (rclone crypt), with a key from the backup password |
| Vault's storage | Yes, Vault's barrier encryption |
| Everything else on the server: other volumes (databases, GitLab), local archives, images, logs | No |

Applications holding personal data should request `longhorn-encrypted` claims. Its key lives in Vault and in the recovery kit: never change or delete it. For the rest, the option is LUKS2 on the server's data partitions, set up when a server is installed or rebuilt, unlocked by a TPM, a Tang server or a passphrase at boot; it has not yet been tested on a platform server.

## Identity and second factor

[Keycloak](https://www.keycloak.org/documentation) signs everyone in, with brute-force protection and a password policy: at least 12 characters, and a list of about 36,000 predictable passwords ("Password2026!") refused. Every administrative tool uses native OIDC or [OAuth2 Proxy](https://oauth2-proxy.github.io/oauth2-proxy/). A new account opens nothing: people get services through **access groups** (`access-grafana`, `access-argocd`, the read-only `platform-readers`, and so on); administrators are members of `platform-admins`. New accounts accept the IT charter at their first sign-in.

- **Second factor:** optional by default. People add an authenticator app or a passkey in the Keycloak account console. `./install.sh --admin-mfa status` shows which administrators have one, and `--admin-mfa require` asks the others to set one up at their next sign-in.
- **Just-in-time administration:** grant `platform-admins` for 1 to 24 hours, with a reason and an approver, instead of permanent membership. Roles and guest accounts can get an end date too.

  ```bash
  ./install.sh --admin-access grant --user alice --hours 4 --reason "INC-42: restore a database" --approved-by bob
  ./install.sh --admin-access list
  ```

- **kubectl as yourself:** the Kubernetes API accepts Keycloak tokens, so the audit log names the person.
- **Signing keys:** `./install.sh --keycloak-keys rotate` rotates realm keys without signing anyone out; `retire` removes the old ones a month later.

## Secrets

[Vault](https://developer.hashicorp.com/vault/docs) holds every platform credential, with two audit devices; [External Secrets](https://external-secrets.io/) copies each one into the namespace that needs it. An application namespace reads only its own Vault paths: an admission policy refuses an ExternalSecret that asks for another application's key or a platform key. `./install.sh --credential-age` lists every secret's age, oldest first.

By default, Vault's unseal key and a root token stay on the control plane so reboots need no person; anyone with root on the server can unseal Vault. Keep the [recovery kit](backups-and-restore.md#keep-the-recovery-kit-off-the-server) off the server and export it with `--separate-archives`, so local archives do not carry those keys.

## Network isolation

Application namespaces, the shared CI runner namespace and the namespace of the per-server collectors refuse incoming connections by default (Prometheus excepted). In `infra`, other namespaces reach only the services listed for them (for example PostgreSQL, Redis, Keycloak and Vault for applications); everything else, such as Alertmanager, Kibana and MongoDB, answers only `infra`. Each CI project's runners live in their own namespace.

Environments are separate namespaces: `apps-int` and `apps-uat` each get their own Argo CD project, Vault store, network rules and resource quota, and production runs in `apps` with its own Argo CD project and Vault store. An environment can also get its own cluster. Servers talk to each other over a private network (OVHcloud vRack, Tailscale or a trusted LAN); workers accept SSH only from control planes.

## Admission policies

Kubernetes admission rules check workloads before they run:

- Pod Security Admission, and policies denying `hostPath` and `gitRepo` volumes.
- No Ingress may claim a platform hostname, a wildcard or a default backend, and no `ExternalName` Service outside `infra`.
- CI jobs cannot change the platform's Argo CD application or move another project's application.
- The **application policy pack** asks for images pinned by digest from `registry.example.com`, CPU and memory requests and a memory limit, an `app` label, and owner and data-classification labels; in production also two replicas spread across servers. It runs in warn-and-audit mode: `./install.sh --policy-report` lists the violations.

## Host hardening

| Server | Controls |
| --- | --- |
| Internet-facing control plane | UFW (default deny), SSH hardening (no root login, attempt limits), [Fail2ban](https://github.com/fail2ban/fail2ban), [CrowdSec](https://docs.crowdsec.net/), monthly Lynis audit |
| Private control plane | UFW, Lynis |
| Worker | UFW |

Every server also gets a baseline: login banner, password quality rules, kernel hardening settings, blocked rare network protocols, `auditd` rules on accounts, sudo, SSH and cluster configuration, process accounting, weekly rootkit and package-checksum scans, AIDE file integrity, AppArmor for containers, and unattended security updates. The Kubernetes API audit log records who changed what and every read of a Secret (metadata only, 30 days), and PostgreSQL logs sign-ins and schema and role changes.

```bash
./scripts/configure-node-security.sh --apply          # firewall, intrusion prevention and baseline
./scripts/configure-node-security.sh --host-baseline  # baseline only, firewall untouched
```

To exempt your own address from bans, rerun `--apply` with `BAN_EXEMPT_IPS='<address>'`. Control-plane audit results appear in Kibana's **Lynis Security Audits** dashboard. Workers are audited from a control plane with `swirl-cloud-audit-nodes`, which collects their reports into `~/.local/state/swirl-cloud/lynis-reports` there.

## Vulnerability scanning

[Trivy](https://trivy.dev/) Operator scans every namespace for vulnerable images, misconfigurations, risky permissions and exposed secrets, and a daily scan checks each server's packages. Critical findings must be fixed within 15 days and High within 30, counted from first sighting.

```bash
./install.sh --vulnerability-report                     # items past their deadline (--all: every open item)
./install.sh --vulnerability-report --package log4j-core
```

Accepted findings go in `k8s/files/vulnerability-exceptions.yaml`, with an owner, a reason and an expiry at most 92 days away. ClamAV scans the files an application sends it; the application must send them and refuse what ClamAV flags.

## Detection and SOC forwarding

Every five minutes the **security detection** job reads identity events, the API audit log, SSH and sudo lines, Vault and GitLab audit lines and Traefik's access log. It raises alerts such as failed logins followed by a success, permissions changed outside Git, a new identity reading secrets, a break-glass account used, a new administrator, web probing and malware (see [alerts](alerts-and-incidents.md#main-alerts-and-first-actions)).

To send copies to a security operations centre (SOC), forward identity, API audit, Vault audit and detection events as RFC 5424 syslog over TLS:

```bash
scripts/configure-soc-forwarding.py --host siem.example.com --port 6514 \
  --ca-file soc-ca.pem --sources identity,kubernetes-audit,vault-audit,detection
```

`--show` prints the settings and `--remove` stops forwarding. Each server buffers up to 512 MB on disk while the receiver is unreachable.

## Compliance evidence

Swirl Cloud evaluates a catalog of controls continuously and maps them to NIS2, ISO/IEC 27001:2022, DORA, GDPR and the CIS benchmarks. Grafana's **Compliance Evidence** dashboard shows each control; `ComplianceControlRegressed` fires when one gets worse, and `ComplianceCheckFailing` or `ComplianceCheckWithoutEvidence` keeps firing while a check stays failed or without evidence. The evidence supports an audit; it does not certify compliance.

```bash
./install.sh --compliance --framework nis2               # status for one framework
./install.sh --compliance --evidence-pack --sign-key ~/.ssh/id_ed25519
scripts/configure-evidence-schedule.sh --run-now         # sign a pack every month and seal audit logs nightly
./install.sh --access-review --output-dir ~/access-reviews
./install.sh --duty list                                 # periodic duties and what is overdue
```

Once `scripts/configure-evidence-schedule.sh` has run (the installer does not run it), audit logs are sealed every night in a signed hash chain. Other reports: `--change-log`, `--asset-inventory`, `--processing-records` (GDPR Article 30 draft), `--questionnaire caiq-v4`, `--contract-annex` and `--isms-kit` (policy, risk register, continuity plan and supplier register templates).

## Data subject requests

When a person asks what you hold about them, export their account, sign-in events, access grants, GitLab, Zammad and Odoo records into a private folder:

```bash
./install.sh --data-subject export --subject ada@example.com --reference DSR-12 --output-dir ~/requests
./install.sh --data-subject erase --subject ada@example.com --plan
```

The erasure plan lists the steps in order; you carry them out by hand. Applications answer for their own data.

## Learn more

- [Backups and restore](backups-and-restore.md)
- [Alerts and incident response](alerts-and-incidents.md)
- [The portal, sign-in and accounts](../using/portal-and-accounts.md)
- [What Swirl Cloud adds to each component](../reference/customizations.md)
- [Cloudflare](https://developers.cloudflare.com/) · [Keycloak](https://www.keycloak.org/documentation) · [Vault](https://developer.hashicorp.com/vault/docs) · [Kubernetes](https://kubernetes.io/docs/)
