# Security Reference

Vault owns infrastructure credentials; External Secrets projects them into
namespace-scoped Kubernetes Secrets. Keep credentials, local environment files,
setup tokens and recovery material outside Git. Rotate bootstrap credentials and
revoke setup tokens after use. Container updates are in
[image maintenance](operations.md#image-updates).

## Security Posture Summary

| Layer | Implemented controls |
| --- | --- |
| Edge | Cloudflare proxied DNS, Full (strict) Origin CA TLS, DNSSEC, WAF and login rate limits, Access in front of administration hosts. Origin connections and SSH use hybrid post-quantum key exchange only ([below](#post-quantum-key-exchange)). HSTS (subdomains, no preload) and `nosniff`, repeated by Traefik at the origin; apps own framing and Content Security Policy. See [DNS and ingress](dns.md#cloudflare). |
| Host | UFW default deny, origin HTTP/HTTPS limited to Cloudflare, SSH hardening, Fail2ban, CrowdSec, Lynis and AppArmor for containerd. |
| Cluster | Secrets encryption at rest, Pod Security Admission, admission policies denying hostPath and gitRepo volumes, hardened system controllers, default-deny ingress in application namespaces, in `host-agents` and `gitlab-runners` with only Prometheus admitted, and in `infra`, where other namespaces reach only the [services listed for them](#ingress-into-infra). |
| Identity | Keycloak realm with brute-force protection and a [password policy](#password-policy) that refuses predictable passwords; native OIDC or OAuth2 Proxy for every administrative UI. |
| Secrets | Vault KV-v2 with Kubernetes and OIDC auth, two audit devices, External Secrets projection, host-only recovery material. |
| Supply chain | Every platform image pinned by digest, pinned GitHub Actions, the Helm and K3s downloads checked against pinned checksums, in-cluster Trivy Operator reports. |

Known gaps are open items in [TODO.md](../TODO.md).

## Trust Boundaries

- Public traffic reaches Traefik only through Cloudflare. Direct mode trusts
  Cloudflare ranges and, once the origin is locked, admits only them at
  Traefik's pod as well as on the host ([ingress into `infra`](#ingress-into-infra));
  HA Tunnel mode trusts only the loopback connector.
- Administrative hosts require Cloudflare Access and a Keycloak session.
- Node traffic stays on vRack, Tailscale or a trusted LAN; workers accept SSH
  only from control planes.
- Application namespaces get only their own Vault paths, data credentials and
  runners, never platform administrator secrets. The shared `apps` namespace is
  still admitted by the platform store `vault-backend`, so the admission policy
  `swirl-cloud-apps-platform-secrets` ([vault.yaml](../k8s/platform/vault.yaml),
  **Deny**) refuses an ExternalSecret there on that store that reads anything
  but its own application's path (`apps/<application>/...`, the application
  being the Argo CD Application that deploys it, or the one onboarding marked a
  bootstrap object with): no `infra/*` key, no other application's key, no
  search across the store, no entry routed to it from another store. One
  exception, by the owner's decision (2026-11-20): Indezy's `indezy-mail` reads
  the relay's Resend key (`infra/smtp`, `password` only) until Indezy has its
  own relay login. Each environment store has the same rule for its own keys
  ([application deployment clusters](deployment.md#application-deployment-clusters)).
- Control-plane root access includes Vault recovery authority.

## Post-quantum key exchange

Recorded traffic must not be readable once a quantum computer exists, so every hop
the platform controls uses a hybrid post-quantum key exchange and refuses
classical ones ([ADR 0038](adr/0038-post-quantum-transport.md), 2026-12-06):

| Hop | Key exchange | Certificate |
| --- | --- | --- |
| Browser to Cloudflare | TLS 1.3 only; X25519MLKEM768 for every client that offers it | Cloudflare edge certificate (Google Trust Services, Let's Encrypt as backup) |
| Cloudflare to Traefik | TLS 1.3 with X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024 only; Cloudflare's automatic key exchange learns to lead with X25519MLKEM768, Traefik asks for it until then | Origin CA, ECDSA P-256, three years |
| cloudflared to Traefik (HA) | Same Traefik policy over loopback; the tunnel to Cloudflare prefers post-quantum | Origin CA |
| SSH to an internet-facing control plane | mlkem768x25519-sha256 or sntrup761x25519-sha512 only; OpenSSH 8.5 or later, PuTTY 0.78 or later | Host keys stay classical |
| SSH between nodes | Private network; OpenSSH 10 on both ends picks mlkem768x25519-sha256 by default | Host keys stay classical |
| Kubernetes API | X25519MLKEM768 by Go's default; private network only | K3s CA |

Signatures only matter while a connection is made, so certificates stay
classical for now: the Origin CA issues RSA and ECDSA only, and an ML-DSA origin
certificate from a private CA needs Cloudflare's paid Advanced Certificate Manager
(decision pending in TODO). Check a hop with
`openssl s_client -groups X25519 -tls1_3 -connect <traefik-cluster-ip>:443 -servername <host>`,
which must fail, and the same with `-groups X25519MLKEM768`, which must connect.

## Exposure boundaries

| Node | Inbound access |
| --- | --- |
| First control plane | Local or internet exposure; direct public HTTP/HTTPS only from Cloudflare networks. HA ingress uses an outbound Tunnel instead of public ServiceLB |
| Additional control plane | Private SSH from verified control planes, Kubernetes API TCP 6443 and etcd TCP 2379–2380 from node peers, VRRP from the node network on vRack/LAN; HA adds an outbound Tunnel with local ingress and no public ServiceLB |
| Worker | Private SSH from verified control planes and required K3s/Longhorn peer traffic; no server API, etcd or public ingress |

Every control plane serves the private
[Kubernetes API endpoint](guides/node-enrollment.md#kubernetes-api-endpoint): a
keepalived VIP on vRack/LAN (UFW accepts VRRP only from the node network on the
cluster interface), or on Tailscale a Service that only tailnet admins, control
planes and workers reach on TCP 6443. Its readiness probe uses the K3s scheduler
client certificate.

Added nodes deny inbound host and forwarded traffic on non-cluster interfaces
(IPv4 and IPv6); outbound traffic stays open. Private SSH must work from the
declared control-plane address before the provider-facing path is closed. See
[node enrollment](guides/node-enrollment.md) for role-specific setup.

ClamAV's `clamd` (`infra/clamav`, TCP 3310) answers without authentication, so
its NetworkPolicy admits only `apps`, `corp` and the labelled application
namespaces, and Prometheus to its metrics. It keeps no file it scans, only each
result (verdict, name, the sender's address) in `malware-scans-*` for 13 months.
Beyond signatures it refuses Office macros, password-protected archives and
documents, damaged programs, potentially unwanted content and anything past its
scan limits ([what it refuses](guides/application-onboarding.md#malware-scanning)).
Each replica checks `database.clamav.net` every hour, its only outbound traffic;
a refused file raises `MalwareDetected`.

### Ingress into `infra`

Every pod in `infra` refuses connections from other namespaces unless a policy
admits them ([infra-ingress.yaml](../k8s/templates/infra-ingress.yaml),
[ADR 0036](adr/0036-infra-ingress.md), `tests/test-infra-ingress.py`). Pods in
`infra` keep reaching each other, except where a service's own policy admits
fewer (ClamAV, the mail relay, the Vault UI theme, Kafka with application data,
shared Redis HA, the application service gateway and Argo CD's chart policies).
The node itself (kubelet probes, the API server's webhook calls, host scripts,
the registry mirror) is always admitted.

| Service in `infra` | Admitted from other namespaces |
| --- | --- |
| Traefik, web 8080 and websecure 8444 | Pods that reach a public hostname, other nodes and private links (RFC 1918 and Tailscale addresses), and the internet through the Traefik release's own policy `traefik-public-sources` ([`configure-ingress.sh`](../scripts/configure-ingress.sh)): Cloudflare's IPv4 networks once the origin is locked to Cloudflare, any address otherwise, none behind the HA tunnel. K3s forwards web traffic to the pod past the host firewall's INPUT rules, so this policy is what refuses a client that skips Cloudflare |
| PostgreSQL 5432 (HA: CloudNativePG, the same) | Application namespaces (`swirl-cloud.io/application-workloads`) and `corp`; in HA also the operator from `cnpg-system` on 8000 |
| Redis 6379 | Application namespaces |
| Keycloak 8080 | Application namespaces (signing keys and token checks); its management port 9000 is not admitted |
| Vault 8200 | Application namespaces ([field encryption](guides/application-onboarding.md#field-encryption) signs in with the application's own service account) |
| Kafka 9092 and 9094 | Without application data: `apps` and `corp`. With it, Kafka's own policies: `apps` and `corp`, and application namespaces on the SCRAM listener 9094 only |
| Mailpit SMTP 1025 | Application namespaces other than `prod` |
| APM gateway, OTLP 4317 and 4318 | Application namespaces ([traces and errors](guides/application-observability.md)); unauthenticated, so it only adds documents to the OpenTelemetry data streams |
| ClamAV 3310 | Application namespaces and `corp` (its own policy) |
| Mail relay 587 | `apps` (its own policy) |
| Elasticsearch 9200 | `host-agents` (logs and events), `corp` (Zammad's search) and the platform repository's CI jobs |
| Logstash 5044 | `host-agents` (Lynis reports) |
| GitLab 80, Registry 5050, SonarQube 9000 | CI namespaces: `gitlab-runners` and each project's `gitlab-runners-<id>` |
| Prometheus 9090, Grafana 3000 | The platform repository's own CI jobs (`verify:delivery-platform`), by the project labels GitLab Runner puts on job pods |

Everything else answers only `infra`: Alertmanager, Prometheus's lifecycle
endpoints, Kibana, DBGate, Portainer, Homepage, MongoDB, Kafka's controller
listener, Vaultwarden and the exporters. Argo CD's server API and its
controllers' metrics ports keep the chart's policies, which admit every
namespace (the API requires sign-in). Remote application clusters reach data
services only through the application service gateway, whose policy admits
their node addresses.

A client that is not listed is refused at once (K3s's policy controller rejects
the connection rather than dropping it). Give a new one a rule in `infra-ingress.yaml` (the test checks its port against the
workload's container ports) rather than a separate policy.

Platform hostnames (`keycloak.<domain>`, `grafana.<domain>` and the rest of
`DEFAULT_CLOUDFLARE_HOST_LABELS`) route only to the platform. Traefik prefers the
longer of two rules for one host, so an application's Ingress for
`keycloak.<domain>/auth/...` would otherwise take Keycloak's sign-in page. The
admission policy `swirl-cloud-platform-hosts`
([ingress-hosts.yaml](../k8s/base/ingress-hosts.yaml), **Deny**, every namespace
but `infra` and `corp`) refuses an Ingress for a platform host, without a host,
with a wildcard host or a default backend, and an IngressRoute that does not
start with `Host(`one host`)` narrowed only by `&&` (a `||` only inside
parentheses, which cannot widen the host; `HostSNI` for TCP; UDP routes are
refused). Version-2 environments also keep each Ingress to their own
hostnames ([deployment](deployment.md#pipelines-and-outputs)).

Traefik follows an `ExternalName` Service to whatever address it names, and
`infra` admits Traefik like its own pods, so an Ingress on an application host
backed by one could publish any `infra` service. The admission policy
`swirl-cloud-no-external-name-services`
([external-name-services.yaml](../k8s/base/external-name-services.yaml),
**Deny**, every namespace but `infra`) refuses them; the platform's own route to
Longhorn's UI keeps the only one, in `infra`.

Odoo is not behind Cloudflare Access: its login page, Live Chat endpoints and the
website chat frame (`/platform_crm_intake/chat/<id>`) are public by design. Chat
starts share the login rate limit, the website's lead intake key can only create
leads, and emailed replies are accepted only from the Cloudflare Email Worker.
See [Odoo website integration](guides/odoo-website.md#chat-by-email).

## Host policy

The installer and Ansible use
[configure-node-security.sh](../scripts/configure-node-security.sh); private
ports are in [node enrollment](guides/node-enrollment.md#private-node-network).

| Node | Installed host controls |
| --- | --- |
| Internet-facing control plane | UFW, Lynis, Fail2ban, CrowdSec and SSH hardening. |
| Local/private control plane | UFW and Lynis. |
| Worker | UFW; no Fail2ban, CrowdSec or persistent Lynis installation. |

Internet-facing control planes disable root SSH and limit authentication
attempts and connection bursts. Key exchange is hybrid post-quantum only, so a
recorded session cannot be decrypted later. Fail2ban escalates repeat bans;
CrowdSec also catches slow brute force and user enumeration. Neither bans the
addresses in `BAN_EXEMPT_IPS` (space-separated addresses or networks given to
`configure-node-security.sh --apply`; Fail2ban's `ignoreip` and the CrowdSec
allowlist `swirl-cloud-ban-exempt`, which also overrides the community blocklist).
The list stays on the host, reruns keep it and an empty value clears it. Follow
[the private SSH preflight](guides/node-enrollment.md#private-node-network)
before applying a node's firewall.

`swirl-cloud-intrusion-metrics.timer` exports Fail2ban and CrowdSec counts (bans,
failures, decisions; no addresses) and `swirl_cloud_host_firewall_active` (UFW
active, IPv4 and IPv6 `INPUT` default-deny) every five minutes for the
[host security alerts](guides/alert-runbooks.md#host-security-and-maintenance),
and how many of the currently banned addresses the firewall actually holds
(`swirl_cloud_intrusion_bans`, `swirl_cloud_intrusion_bans_enforced`: CrowdSec's
nftables sets, Fail2ban's UFW rules; `scripts/lib/intrusion_enforcement.py`), which
the `bans-enforced` compliance check compares; `./install.sh --status` also checks
the firewall. If UFW cannot start even after
`ufw-init force-reload`, the script drops all inbound traffic except SSH,
loopback, established connections and cluster interfaces, then fails.

Every node also gets a host baseline that never touches the firewall or
Kubernetes networking:

- Login banner in `/etc/issue` and `/etc/issue.net`; `libpam-tmpdir`,
  `apt-show-versions`, `apt-listchanges` (text frontend) and `debsums` (weekly
  checksum check, logged under the `debsums` tag).
- `pam_pwquality` for new passwords (12+ characters, dictionary and user-name
  checks). Config of removed kernel packages is purged.
- `/etc/sysctl.d/90-swirl-cloud-hardening.conf` restricts kernel pointers,
  `dmesg`, unprivileged BPF, sticky-directory file creation and ICMP redirects;
  forwarding, rp_filter, module loading and SysRq stay as Kubernetes and console
  recovery need.
- DCCP, RDS, SCTP and TIPC modules are blocked (a Service that needs SCTP must
  remove that entry first); USB storage stays available for recovery media.
- `/etc/crontab`, `/etc/cron.*` and `/etc/ssh/sshd_config` are root-only, kept
  across upgrades by `dpkg-statoverride`. SSH session options
  (`ClientAliveInterval 300`, `ClientAliveCountMax 2`, `TCPKeepAlive no`,
  `MaxSessions 4`, `LogLevel VERBOSE`) pass `sshd -t` before a reload.
- `auditd` watches accounts, sudoers, SSH, cron, systemd units, K3s and Swirl
  Cloud configuration, UFW, the time zone and module loads (`ausearch -k
  identity`, `-k k3s-config`, ...); logs rotate at 8 × 32 MB and a full disk
  suspends auditing. `acct` keeps 14 days of process accounting (`lastcomm`).
- AIDE checks host files every Sunday (`dailyaidecheck.timer`, report in
  `journalctl -t aide-report` and `/var/log/aide/aide.log`); after each check
  `swirl_cloud_aide_entries` counts the files it found added, removed and changed
  since the previous one, less those of packages dpkg installed or upgraded in
  between (`swirl_cloud_aide_package_entries`) and those the platform's own
  scripts installed (`swirl_cloud_aide_platform_entries`): each host script
  records what it writes (content hash, mode and owner, a link's target, a
  deletion) in the root-only `/var/lib/swirl-cloud/platform-files.d/manifest`
  (`scripts/lib/platform-files.sh`), and a file counts as the platform's only
  while it still matches that record, so an edited, re-permissioned or planted
  file stays a finding. No path is excluded for it. State that changes on its own
  (iSCSI sessions, package lists and caches, timer stamps, kubectl's cache) is
  excluded. The integrity control fails while AIDE reports anything:
  read the week's report, and exclude a cause only once it is understood.

A full `--apply` includes the baseline. To reapply only the baseline without
resetting UFW:

```bash
./scripts/configure-node-security.sh --host-baseline
```

## Host audits

Control planes run `swirl-cloud-lynis.timer` monthly (the distro's daily
`lynis.timer` is masked). Reports are root-only under `/var/log/lynis-reports`;
the latest is `/var/log/lynis-report.dat`. The schedule lives in
[configure-lynis-schedule.sh](../scripts/configure-lynis-schedule.sh).

```sh
systemctl list-timers swirl-cloud-lynis.timer
swirl-cloud-audit-nodes
```

Run `swirl-cloud-audit-nodes` with the enrollment user and SSH identity. It
copies Lynis to each worker, runs it with passwordless `sudo`, collects reports
into `~/.local/state/swirl-cloud/lynis-reports` and removes the copy
(`--targets user@host,...` for explicit hosts). Control-plane findings appear in
Kibana's **Lynis Security Audits** dashboard.

Accepted findings live in `/etc/lynis/custom.prf` with an owner, review date and
rationale each. Entries skip one check or value (for example
`KRNL-6000:kernel.sysrq`), so new gaps in the same test still show. Change them
in [configure-node-security.sh](../scripts/configure-node-security.sh), never on
a host.

## Kubernetes API audit log

[`configure-k3s-audit.sh`](../scripts/configure-k3s-audit.sh) installs the
[audit policy](../config/host/k3s-audit-policy.yaml) and the drop-in
`/etc/rancher/k3s/config.yaml.d/40-swirl-cloud-api-audit.yaml`. Each K3s server
writes `/var/log/kubernetes/audit/audit.log` (root only; 100 MB × 10 files, 30
days). It records who changed which object and every read of Secrets, ConfigMaps
and service-account tokens, at `Metadata` level only, so secret values are never
logged. Probes, leases, events, node reads and routine service-account reads are
dropped.

The installer and control-plane enrollment set it up before K3s starts. On an
existing server it applies at the next K3s restart; to apply now, use
**Maintenance → Apply Kubernetes API audit logging now** or run
`scripts/configure-k3s-audit.sh --restart` (the API is down for about a minute;
workloads keep running). `./install.sh --status` reports whether it is active.

Fluent Bit ships the log to `kubernetes-audit-*` (`verb`, `user.username`,
`objectRef.*`, `responseStatus.code`, `sourceIPs`, `node`), deleted after 30 days
by `swirl-cloud-audit-30d`. In Kibana, filter on `objectRef.resource : secrets`;
on a host, `sudo jq 'select(.objectRef.resource=="secrets")' <log>`.

## Security detection

The [security detection](guides/security-detection.md) job turns identity
events, the API audit log, host SSH and sudo lines and Keycloak state into alerts
every five minutes. [SOC forwarding](guides/soc-forwarding.md) sends identity,
API and Vault audit events and detection findings to a SOC over syslog.

## Compliance evidence

The [compliance evidence guide](guides/compliance-evidence.md) maps these
controls to NIS2, ISO/IEC 27001, DORA, GDPR and CIS, evaluates them continuously
and exports signed evidence packs.

## Just-in-time administration

Grant `platform-admins` for a limited time, with a reason and an approver who is
not the user, instead of permanent membership:

```bash
./install.sh --admin-access grant --user alice --hours 4 \
  --reason "INC-42: restore the billing database" --approved-by bob
./install.sh --admin-access list
./install.sh --admin-access revoke --user alice
```

Grants last 1 to 24 hours and are recorded in the Elasticsearch index
`access-grants`. Security detection removes the membership within five minutes
of expiry, and `NewPlatformAdministrator` reports each grant. Members added
directly in Keycloak are never removed automatically: keep them to the
break-glass accounts.

### Access with an end date

Contractors, interns, auditors and temporary project access get an end date in
the same way. A service role ([access groups](#access-groups)) is granted until
a date at most a year away, with an approver; a guest account (created as usual,
in Keycloak or the directory) gets an end date and a sponsor among the staff:

```bash
./install.sh --admin-access grant-role --user carol --group access-grafana \
  --until 2027-03-31 --reason "AUDIT-7: yearly security audit" --approved-by bob
./install.sh --admin-access guest --user dave --until 2027-01-31 \
  --sponsor bob --reason "Contract C-2026-14, data migration"
./install.sh --admin-access revoke --user carol --group access-grafana
./install.sh --admin-access revoke --user dave --guest
```

The end is the end of that day (UTC). Security detection removes the role, or
disables the guest account and ends its sessions, within five minutes of it. A
week before the end of a grant longer than a week it raises
`TimedAccessEndingSoon` with the person, the access and the sponsor (or
approver), once, so the access can be renewed with a new grant. When the
[platform mail relay](guides/platform-mail.md) is configured, the person and the
sponsor also get the warning by email, in English and French; a warning the relay
refuses is tried again at the next run.

## Keycloak signing keys

Keycloak signs tokens with each realm's generated keys: RSA for ID and access
tokens, HMAC for refresh and offline tokens, AES for its own cookies. Rotate
them in the master and platform realms once a year, after a suspected
compromise, and when an administrator who could read them leaves:

```bash
./install.sh --keycloak-keys status
./install.sh --keycloak-keys rotate [--dry-run]
./install.sh --keycloak-keys retire [--after-days 31] [--dry-run]   # a month later
```

`rotate` adds a new key of each kind with a higher priority, named with the
date (`rsa-generated-20261115`), and makes the previous ones passive: new
tokens use the new keys and tokens already issued stay valid, so nobody is
signed out. Tools that cache Keycloak's public keys fetch the new one when they
first see it. `retire` deletes the passive keys once the newest rotation of
their kind is at least 31 days old, beyond the 30-day offline session idle
time; tokens they signed stop working then. Imported keys and the encryption
key (`rsa-enc-generated`) are listed but never changed. A rotation of both
realms is recorded in the control calendar (`signing-key-rotation`).

## K3s secrets-encryption key

K3s encrypts Kubernetes Secrets in its datastore with a key held on the control
planes. Rotate it once a year, after a suspected compromise of a control plane
or its backups, and when an administrator who had root there leaves:

```bash
scripts/rotate-k3s-secrets-key.sh          # checks and prints the plan
scripts/rotate-k3s-secrets-key.sh --yes    # takes a K3s backup, then rotates
```

It follows K3s's own procedure (`k3s secrets-encrypt rotate-keys`, then wait
for `reencrypt_finished`; with several control planes, restart K3s on this one
and then on each other one, never dropping the etcd majority), and refuses
unless encryption is on, no rotation is under way and every server holds the
same keys. If re-encryption does not finish within `--timeout` (30 minutes by
default) it stops without restarting anything: follow `sudo journalctl -u k3s -f`
and `sudo k3s secrets-encrypt status`. The rotation is recorded for
`--credential-age` and in the control calendar (`cluster-key-rotation`).
Archives and recovery kits made before keep the previous key, which still reads
their own datastore only, so export a new [recovery kit](#recovery-kit)
afterwards.

The server token, which nodes join with, rotates the same way and on the same
occasions:

```bash
scripts/rotate-k3s-token.sh [--yes] [--skip-backup]
```

After a K3s backup it runs `k3s token rotate` (a new random token in
`/var/lib/rancher/k3s/server/token`), restarts K3s and waits for the node to be
Ready. Every joined node keeps the token in its own configuration and must be
restarted with the new one, which is not automated yet: the script refuses a
cluster with more than one node, and a server whose configuration passes a
token. Archives taken before keep the old token beside their datastore, which is
what restoring them needs.

K3s's client and server certificates last a year and are renewed only when K3s
starts within 120 days of their end. A DaemonSet in `host-agents`
([k3s-certificates.yaml](../k8s/platform/k3s-certificates.yaml)) reads every
server's certificates each hour (never their keys) and
[`K3sCertificateExpiring`](guides/alert-runbooks.md#k3scertificateexpiring)
warns 60 days before one ends, so K3s is restarted in time. Kubernetes cannot
revoke a client certificate: a departed administrator's kubeconfig stays valid
until the cluster CA is rotated, which is not automated; personal
[kubectl through Keycloak](#kubectl-as-yourself) avoids handing them out.

## Identity events

`keycloak-sso-reconcile` enables event storage in every realm: login events
(logins, failures, logouts, credential changes, lockouts, identity-provider
links) and admin events (who changed which user, client, role or realm setting),
kept 90 days under **Realm settings → Events**. Admin event details stay off, so
stored events never hold submitted representations.

Keycloak's `jboss-logging` listener also logs every event. The logging agent
moves those lines (only from the `keycloak` container in `infra`) into monthly
`identity-audit-*` indices, with fields under `keycloak.*` (`type`,
`operationType`, `realmName`, `clientId`, `userId`, `username`, `ipAddress`,
`error`, `resourceType`, `resourcePath`) and `event_category` (`user`/`admin`).
`swirl-cloud-identity-audit` deletes each index 396 days after it starts, so
events are kept at least a year. Filter in Kibana on, for example,
`keycloak.type : LOGIN_ERROR`. Admin events carry the acting administrator's
realm; the target is in `keycloak.resourcePath`.

## Application policies

The application policy pack
([ADR 0027](adr/0027-native-admission-policy-packs.md),
[`k8s/base/application-policies.yaml`](../k8s/base/application-policies.yaml))
checks Deployments, StatefulSets, DaemonSets and CronJobs in application
namespaces:

| Rule | Why |
| --- | --- |
| Images pinned by digest (`image@sha256:...`) | The running code is exactly what was scanned and released. |
| Images from `registry.<domain>` | Images pass through the platform Registry and its scanning. |
| CPU and memory requests and a memory limit | Scheduling, capacity planning and cost showback depend on them. |
| An `app` pod label | Cost showback, discovery and dashboards group by it. |
| `swirl-cloud.io/owner` and `swirl-cloud.io/data-classification` (`public`, `internal`, `confidential`, `restricted`) workload labels | Accountability and the records of processing. |

In `prod` namespaces, Deployments and StatefulSets are also checked for
availability: at least two replicas, replicas spread across servers
(`topologySpreadConstraints` or pod anti-affinity) and the `production` priority
class ([workload priorities](operations.md#node-memory-and-eviction)).

Both run in **Warn and Audit** mode: changes are admitted with a warning and an
audit-log entry. `./install.sh --policy-report` dry-runs existing workloads and
lists violations. In `prod` it also checks what a policy cannot see, as it
involves another object: a PodDisruptionBudget must select each Deployment's and
StatefulSet's pods without letting all of them be evicted at once, and a
termination grace period under 10 seconds is reported. Once an environment has none, move its binding to `Deny`,
starting with `prod`.

### What CI jobs may deploy

Every project's jobs on the instance runner run as the ServiceAccount
`gitlab-runners/gitlab-ci-job`, which may write Argo CD Applications so version-1
release jobs can deploy. Three rules keep that from reaching the platform:

- The root Application `swirl-cloud` is in its own Argo CD project,
  `swirl-cloud-platform`, which only its GitOps repository may use
  ([argocd-projects.yaml](../k8s/platform/argocd-projects.yaml)).
- Argo CD's project `default`, where version-1 applications live, admits only
  repositories on the platform GitLab (not the platform's own), the `apps`
  namespace on this cluster, no cluster-scoped resource, no RBAC and no
  `SecretStore` or `PushSecret`.
- The admission policy `swirl-cloud-ci-job-applications`
  ([gitlab-runner.yaml](../k8s/platform/gitlab-runner.yaml), **Deny**) refuses a
  CI job's change to the root Application, to an Application outside `default`
  (version-2 environment Applications included) or to one that deploys anywhere
  but `apps` on this cluster, from more than one source, or from a repository
  outside the platform GitLab. An existing Application also keeps its
  repository, so one project's job cannot repoint another project's production
  Application.

What these rules leave open: a job on any branch can still create a new
Application in `default` from a repository it controls, and in the shared `apps`
namespace that workload can mount any production Secret there. Running
unprotected-branch jobs on a runner without these rights closes it
([TODO](../TODO.md#bugs-to-fix)).

Version-2 projects deploy with their own delivery accounts and admission
policies ([deployment](deployment.md#pipelines-and-outputs)).

### Platform controller rights

A controller holds only the rights it uses, so one compromised third-party image
does not hand over the cluster:

| Controller | Rights | Left out |
|---|---|---|
| Prometheus | Reads nodes, pods, services, endpoints, ingresses; `nodes/metrics` | `nodes/proxy`: it scrapes each kubelet's `/metrics` and `/metrics/cadvisor` on port 10250 directly, checking the certificate against the cluster CA. `nodes/proxy` would also open the kubelet's exec, attach and run endpoints on every node. |
| kube-state-metrics | Lists the objects it exports (`--resources`) and Trivy's node reports | Secrets and ConfigMaps, which nothing reads. |
| Reloader | Reads Secrets and ConfigMaps and restarts workloads in `apps` only (RoleBinding, `--namespaces=apps`) | Every other namespace. |
| Longhorn UI | Forwards Longhorn's whole API (delete or detach any volume) with no sign-in; answers only Traefik in `infra`, which serves it behind single sign-on (NetworkPolicy `longhorn-ui-traefik-only`) | Every other pod. |
| Alertmanager | Its API (which can silence any alert, with no sign-in) answers only the platform's own pods in `infra` (NetworkPolicy `alertmanager-platform-only`); administrators use `kubectl exec` or a port-forward | Every application and CI namespace. |
| Application bootstrap | Version-1 `bootstrap` files add only to `apps` ([fields](guides/application-onboarding.md#fields)) | `infra`, Secrets, workloads, RBAC beyond a reading Role. |

Accepted, with a reason: Portainer is `cluster-admin`
([TODO › Needs Input](../TODO.md#needs-input)); Grafana reads ConfigMaps in
every namespace, because applications may ship `grafana_dashboard` ConfigMaps
from their own namespaces; the instance runner's `gitlab-ci-job` may `get` any
`infra` ConfigMap (platform settings, no credentials), which pipelines outside
this repository may read.

## Encrypted volumes

Claims with StorageClass `longhorn-encrypted` are encrypted with dm-crypt (LUKS2,
`aes-xts-plain64`, Argon2i), so replicas, snapshots and backups hold only
ciphertext:

```yaml
spec:
  storageClassName: longhorn-encrypted
```

The key lives in Vault at `infra/longhorn` (`volume_encryption_key`) and reaches
Longhorn through the `longhorn-volume-encryption` Secret in `infra`, which
removing its ExternalSecret does not delete. **Never change or delete the key**:
every encrypted volume and backup needs it; it is in the Vault recovery archives
and the recovery kit. `scripts/configure-longhorn-host.sh` loads `dm_crypt`.
Existing volumes stay unencrypted; restore their data into a new encrypted claim.

## Host disk encryption

In a rented data centre, disks leave the operator's hands: replaced drives, a
returned server, a stolen chassis. What is encrypted at rest today:

| Data | Encrypted at rest |
| --- | --- |
| Kubernetes Secrets in the K3s datastore | Yes, K3s secrets encryption |
| Volumes with StorageClass `longhorn-encrypted` ([above](#encrypted-volumes)) | Yes, LUKS2 per volume |
| Off-node archives and host files | Yes, restic encrypts before upload |
| Off-node volume backups | Yes, since 2026-12-06: Longhorn writes them through the volume backup gateway, which encrypts every object with a key from the backup repository password ([backups](operations.md#backups-and-recovery), ADR 0040). Before that they were stored unencrypted. |
| Vault's storage | Yes, Vault's own barrier encryption; its unseal key sits on the same host unless the [recovery kit](#recovery-kit) holds it |
| Everything else on the host: the K3s datastore itself, other Longhorn volumes (databases, GitLab), local archives in `/var/backups/swirl-cloud`, images and logs | No |

The option for the rest is LUKS2 on the host's data partitions
(`/var/lib/rancher`, `/var/lib/longhorn`, `/var/backups`), set up when a node is
installed or rebuilt, since encrypting a partition in place is not supported.
Unattended security reboots (within a week) need an unlock that does not wait
for a person:

| Unlock | Protects against | Needs |
| --- | --- | --- |
| TPM2 (`clevis-tpm2`) | A disk removed from the server | A TPM in the server; a stolen whole server still unlocks |
| Tang server (`clevis` with `tang`) | A disk or server taken away from the network | A Tang server outside the host's failure domain |
| Passphrase over SSH at boot (`dropbear-initramfs`) | Any loss while powered off | A person at every reboot; conflicts with automatic reboots |

Ubuntu packages `cryptsetup` and `clevis-luks` bind a LUKS2 partition to the
unlock (`clevis luks bind -d /dev/<partition> tpm2 '{"pcr_ids":"7"}'`, or `tang`
with the server URL), and `clevis-initramfs` unlocks it at boot. Keep a LUKS
recovery passphrase with the recovery kit, off the host. Neither unlock has been
tested on a platform node yet (TODO §37), and a rebuild follows the
[restore after losing the host](operations.md#restore-after-losing-the-host)
path. Applications holding personal data should request `longhorn-encrypted`
claims either way.

## Password policy

Both realms ask for at least 12 characters; the staff realm also needs a digit, a
symbol, both cases and a password other than the login. Rules like these are met
by "Password2026!" or "Bienvenue@2025", so both realms also refuse a list of
36 000 such predictable passwords (Keycloak's `passwordBlacklist`, compared
without case): common words, seasons, months and days in English and French,
city and company names and keyboard walks, followed by a year or a count and a
symbol. [`scripts/generate-password-blacklist.py`](../scripts/generate-password-blacklist.py)
generates [the list](../k8s/files/password-blacklist.txt) from those patterns, so
it needs no breach corpus and no outside service; edit the generator, not the
file. Keycloak checks it when a password is set or changed (existing passwords
are not re-checked), and the installer refuses an administrator password on it
before creating the account.

## Administrator second factor

A second factor is optional. Users add an authenticator app in the Keycloak
account console (**Account security → Signing in**). `./install.sh --admin-mfa
status` shows which `platform-admins` members have one (an authenticator app, a
security key or a passkey); `--admin-mfa require`
asks the others to set one up at next sign-in (*Configure OTP* required action)
without changing the sign-in flow. Rerun it after adding administrators.

Passkeys are enabled in the platform and master realms (`webAuthnPolicyPasswordlessPasskeysEnabled`,
set by `keycloak-sso-reconcile`): a person who registers one in the account
console (**Account security → Signing in → Passkey**) signs in with it from the
usual sign-in page, without a password and without phishable codes. Passwords
keep working for everyone else, and the browser offers saved passkeys on the
username field. Register a second passkey or keep the password as the way back
when a device is lost; an administrator can remove a lost passkey from the
user's **Credentials** in the Keycloak console.

## Credential age

`./install.sh --credential-age` lists every secret in Vault's KV mounts with its
version and last write, oldest first, and exits non-zero when one is older than
`--max-age-days` (default 365), then the master and platform realms' active
Keycloak signing keys with their last rotation ([Keycloak signing keys](#keycloak-signing-keys)).
It reads metadata only. Rotate local
administrator passwords with
[the rotation helper](#rotate-local-administrator-passwords); application and
registry credentials rotate through their onboarding flows.

The same ages are in Grafana (**Compliance Evidence**, *Credential ages*), from
the `credential-age` exporter in `infra`. It signs in to Vault with its own
service account (a Vault-only token, no Kubernetes API access) through the
`credential-age` role, whose policy allows `list` and `read` on
`secret/metadata/*` and nothing else, so it can see when a secret was written
but never its value. It refreshes hourly and publishes
`swirl_cloud_vault_secret_last_written_timestamp_seconds` and
`swirl_cloud_vault_secret_version` per path. No age limit is set (owner's
decision, 2026-11-29), so nothing alerts. `scripts/configure-vault.sh` creates
the role and policy; on an existing installation run it once
(`./scripts/configure-vault.sh infra`) for the exporter to sign in.

## Vulnerability triage

`TrivyNewCriticalVulnerability` fires when a running image gains critical
findings over its recent maximum, or a newly deployed image has any. Deadlines
run from first sighting in a running image: 15 days for Critical, 30 for High.
`./install.sh --vulnerability-report` lists items past deadline; the Grafana
**Platform Report** tracks monthly counts
([platform reports](guides/platform-reports.md)). The compliance check
`critical-within-deadline` fails while a Critical finding, in an image or a server
package, is open past its 15 days without an exception (Prometheus keeps 30 days,
so High findings are left to the report).

Record each accepted finding in
[`k8s/files/vulnerability-exceptions.yaml`](../k8s/files/vulnerability-exceptions.yaml):
one image repository and one CVE or GHSA ID, an owner, the triage date, an expiry
at most 92 days later, the reason, and the VEX `status`: `not_affected` with an
OpenVEX `justification`, or `affected` for a finding accepted until its fix ships.
Release bundles turn the exceptions valid at the release into OpenVEX statements
([release bundle](guides/releases.md#release-bundle)). Until the end of its expiry day (UTC) the
finding is left out of `TrivyNewCriticalVulnerability`, the Platform Report's
counts and `--vulnerability-report` (shown with `--all`); it stays tracked from
first sighting, so its deadline resumes on expiry, and the report lists expired
exceptions. A finding triaged without an ID stays in the tables below only and
still counts: an image-wide exception would also hide new findings.

Trivy reports the findings of SUSE-based images (Longhorn's) under the SUSE
advisory's ID (`SUSE-SU-…`), and the exception names that ID. An image the
platform does not pin but takes from a chart's defaults (Longhorn's) also names
the chart and version it was triaged on (`chart: longhorn@1.13.0`): the release
VEX names it as part of that chart, and once another chart version is pinned
`scripts/release.py vex`, which `validate-repository.sh` runs, fails until the
exception is triaged again or removed. An application's own image is not excepted
here: this file ships to every installation and names no application. Instead,
record triaged exceptions for deployed application images cluster-locally with
[`scripts/publish-application-vulnerability-exceptions.py`](../scripts/publish-application-vulnerability-exceptions.py),
which enforces the same <= 92-day OpenVEX rules, refuses platform-shipped
images, validates the generated recording rules with Prometheus's `promtool`,
and applies `ConfigMap/infra/application-vulnerability-exceptions` (loaded
automatically by Prometheus's `rules-sidecar` and merged by
`./install.sh --vulnerability-report`).

The servers' own packages are tracked the same way, as image `host/<node>`:
once a day the `host-package-scan` DaemonSet in `host-agents`
([host-package-scan.yaml](../k8s/platform/host-package-scan.yaml)) scans each
server's Ubuntu packages (the kernel and OpenSSL included) and the K3s,
containerd and runc binaries against the platform's Trivy server, and keeps the
fixable Critical and High findings as node-exporter metrics
(`swirl_cloud_host_vulnerability`). They get the same deadlines, Platform Report
counts and `--vulnerability-report` rows; an exception names the node as its
image. A package that unattended upgrades hold back, or a kernel waiting for a
reboot, stays listed until the server runs the fixed version. Findings drop out
three days after the last successful scan, and `HostPackageScanFailing` warns
after two days without one. Each scan also reads the Trivy server's database
age, and `TrivyDatabaseStale` warns when the database is three days old: a
server that stops updating keeps scanning without an error and finds nothing
new, for images and servers alike.

Apart from the scan, every 15 minutes each server counts the security updates apt
would still install (`swirl_cloud_security_updates_pending`, and since when some
have been waiting). Unattended upgrades install them daily, so the patch-management
control fails when security updates have waited more than seven days.

When an advisory names a package, `./install.sh --vulnerability-report --package
log4j-core` lists every running workload whose image contains it, with its
version, from the SBOM reports Trivy Operator keeps for each running image.

List critical findings by image, deduplicated across workloads (Trivy Operator
keeps one report per running digest):

```bash
kubectl get vulnerabilityreports -A -o json | jq -r '
  [.items[] | {image: (.report.artifact.repository + ":" + (.report.artifact.tag // "")),
    digest: .report.artifact.digest, crit: .report.summary.criticalCount}]
  | unique_by(.digest) | sort_by(-.crit) | .[] | select(.crit > 0) | "\(.crit) \(.image)"'
```

Before an upgrade, scan the candidate from a short-lived pod with small requests:
`trivy image --server http://trivy-service.trivy-system:4954 --severity CRITICAL <image>`.

Triage of 2026-10-04 (critical only). Exceptions expire on 2026-11-04. Reachability
is assessed from the advisory and how the platform runs the component, not
exploit-tested.

| Image | Critical findings | Status |
| --- | --- | --- |
| Homepage v2.4.0 (v2.7.0 since 2026-10-26, not rescanned) | Next.js `next/og` RCE, node-tar | Latest release; no fix yet. The server bundle has no `ImageResponse`/`next/og` code, so the RCE path is unreachable; behind Cloudflare Access and Keycloak. Exception. |
| Argo CD v3.5.3 | Go `crypto/tls` (CVE-2025-68121) | Latest 3.5 patch; no fix yet. Exception. |
| Elasticsearch, Kibana, Logstash 9.5.4 | Netty SNI routing; `piscina`; Bouncy Castle | Latest 9.5 patch. Netty SNI does not apply to the plain-HTTP in-cluster listeners. Exception. |
| Kafka UI v1.5.0 | Netty SNI routing | Latest release; plain HTTP behind Traefik. Exception. |
| SonarQube 26.9.0 Community | Netty SNI routing, Bouncy Castle | Latest Community release; plain HTTP behind Traefik. Exception. |
| GitLab CE 19.4.1 (19.4.3 since 2026-10-26, not rescanned) | `handlebars` 1.0.0 | Bundled asset, not a server-side template engine. Exception; recheck on 19.4.3. |
| GitLab Runner helper 19.4.1 (Alpine) | `miniperl` regular-expression handling | Fixed in Alpine `5.42.2-r1`; 19.4.1 is the latest helper. Job helpers do not run untrusted Perl. Exception. |
| MongoDB 7.0.43 (7.0.45 since 2026-10-26, not rescanned) | Go `crypto/tls` in bundled tools | Exception; 7.0.45 ships database tools 100.19.1, recheck it. |
| PostgreSQL 18.6, DBGate 7.3.1 (7.3.2 since 2026-10-26) (Debian bookworm) | Perl, zlib minizip, SQLite, libxml2 | No Debian fix. A newer Debian base changes glibc collation and needs a reindex plan. Exception. |

Debian bookworm status of the PostgreSQL and DBGate findings
([security tracker](https://security-tracker.debian.org/tracker/), 2026-10-04):

| CVE | Package | Debian status | Runtime use in these images |
| --- | --- | --- | --- |
| CVE-2023-45853 | zlib (minizip) | Ignored: minizip is not built into `zlib1g` | Not present |
| CVE-2026-42496 | Perl Archive::Tar | Postponed, minor | No Perl processes untrusted archives |
| CVE-2026-8376 | Perl regex compiler | No DSA, minor; point release | No Perl handles untrusted regular expressions |
| CVE-2026-13221 | Perl regex | Vulnerable per tracker; introduced in Perl 5.37.10, newer than bookworm's 5.36 | As above |
| CVE-2025-7458 | SQLite | No DSA, minor | PostgreSQL and DBGate do not use SQLite for data |
| CVE-2026-6653 | libxml2 | Postponed, minor (fixed only in 2.11) | PostgreSQL XML functions; reachable only by authenticated database clients (denial of service) |

On 2026-10-26 PostgreSQL moved to the tag's 2026-10-21 rebuild
(`sha256:bbf83594798e…`). Against the triaged build it changes only Debian
security updates: OpenSSL 3.0.22, Perl `5.36.0-7+deb12u4`, PCRE2 and `tzdata`.
The PostgreSQL packages and glibc are unchanged, so no reindex is needed. It has
not been rescanned: recheck these findings on the new digest before 2026-11-04.

Rescan of 2026-12-03, from Trivy Operator's reports on the running digests: of the
13 exceptions that expired on 2026-11-04, nine no longer match an open finding
(the three Perl CVEs in both images, SQLite and libxml2 in DBGate 7.3.6, and
Argo CD's Go `crypto/tls`, gone with v3.6) and are removed. Four remain, still
without a Debian fix, and are renewed until 2027-03-03 on the grounds in the table
above: zlib minizip, SQLite and libxml2 in `postgres:18.7-bookworm` (the `corp`
instance), and zlib minizip in DBGate 7.3.6.

Triage of 2026-12-11, Longhorn 1.13.0 (six findings past their deadline; checked in
the running pods). Longhorn 1.13.1 is not released yet; its RC4 images scan with
no Critical or High finding (Trivy, 2026-12-11), so the exceptions go with that
upgrade.

| Image | Finding | Why it does not apply here |
| --- | --- | --- |
| `longhorn-manager`, `-engine`, `-instance-manager`, `-ui`, `-share-manager` | SUSE-SU-2026:4619-1, `libexpat1` 2.7.1 (the expat XML parser's CVEs it lists, fixed in 2.8.5) | No running process of these images maps `libexpat.so.1` (`/proc/*/maps` of every container). Its users in the images are `dbus-daemon` (never started), Python's `pyexpat` (Python runs only in the SPDK start script, for the v2 data engine, which is off, and parses no XML), `thin-provisioning-tools` and `cmake` (not called by Longhorn's binaries) and `libfontconfig` in the UI (nginx does not load it). NFS-Ganesha in the share manager does not link it (`ldd`). |
| `longhorn-instance-manager` | GHSA-hq85-5cpj-mr62, `uv` 0.12.20 bundled CA store | The CA store is built into the `uv` executable, which the image does not contain: only the Python package's launcher and metadata are in `site-packages`. |
| `longhorn-manager`, `-engine`, `-instance-manager` | SUSE-SU-2026:6029-1, `libldb2` / `samba-client-libs` 4.21.10 (Samba client libraries, triaged 2026-12-19 / 2026-12-25) | No running process in `longhorn-manager`, `longhorn-csi-plugin`, or `longhorn-instance-manager` maps `libldb` or Samba libraries (`/proc/*/maps` of running `v1.13.0` pods); Longhorn uses an S3 backup target and RWO volumes with no CIFS/SMB mounts. |

Triage of 2026-12-25 (seven platform findings past their 15-day deadline plus
three approaching Critical findings verified unreachable in running pods): Zammad
was upgraded from `7.2.3-0020` to `7.3.1-0065` (fixing `CVE-2026-140016` with
`websocket-driver 0.9.1` and `GHSA-h4fh-g8xf-8255` with `oauth2 2.1.0`), and the
remaining platform findings were triaged until `2027-03-25`:

| Image | Finding | Triage basis |
| --- | --- | --- |
| `dbgate/dbgate`, `kibana/kibana-wolfi`, `unleashorg/unleash-server` | CVE-2026-137199, `cross-spawn` 7.0.6 | Command injection on Windows when spawning `.bat`/`.cmd` files; all three images run on Linux `amd64`, so the Windows shell-escaping path never executes (`not_affected`). |
| `dbgate/dbgate` | CVE-2026-126837, `mongodb` 6.16.0 / 6.22.0 | MongoDB Node.js driver SRV redirect validation (still `^6.21.0` in upstream DBGate `7.4.0`); DBGate connects only to direct internal host `mongodb.<zone>:27017` without `mongodb+srv://`, and `NetworkPolicy/dbgate-egress` denies all external database connections (`not_affected`). |
| `gitlab/gitlab-ce` | CVE-2026-140016, `websocket-driver` 0.8.2 | No upstream GitLab CE release ships `websocket-driver >= 0.9.0` yet (verified on `19.6.4` and `19.7.0` `Gemfile.lock`); reachable only by authenticated users behind Cloudflare WAF (`affected`, accepted until fixed upstream). |
| `gitlab/gitlab-ce` | GHSA-h4fh-g8xf-8255, `oauth2` 2.0.25 | No upstream GitLab CE release ships `oauth2 >= 2.1.0` yet (verified on `19.6.4` and `19.7.0` `Gemfile.lock`); GitLab's only OIDC provider is the platform's internal Keycloak, which never redirects token exchanges cross-origin (`affected`, accepted until fixed upstream). |
| `apache/kafka` | CVE-2026-111497, `brotli-libs` 1.2.0-r1 | Required only by `freetype-2.14.3-r0` in `apache/kafka:4.4.0`; no running process in `kafka-0` or `kafka-controller-0` maps `libbrotli` or `libfreetype` (`/proc/[0-9]*/maps`), and the headless JVM broker never renders fonts or decodes Brotli (`not_affected`). |
| `boky/postfix` | CVE-2026-58016, `glib` 2.88.1-r1 | Required only by `rspamd` / `rspamd-libs` in `boky/postfix:5.2.1-alpine`, which is disabled (`rspamd.sh` runs `sleep infinity`); no running process in `mail-relay` maps `libglib` (`/proc/[0-9]*/maps`, `not_affected`). |

### Exposed-secret findings

Triage of 2026-10-05. None is a usable credential; each is accepted until
2026-11-05.

| Image | Finding | Evidence |
| --- | --- | --- |
| GitLab CE 19.4.1 | SSH host keys in `/etc/ssh` | Build-time keys of the image (`root@buildkitsandbox`, ED25519 `SHA256:sIkAlv…`). At start GitLab replaces them with the installation's own keys from `/etc/gitlab`, which sshd uses (`HostKey /etc/gitlab/…`, ED25519 `SHA256:dpjMii…`, generated 2026-03-08), so the shipped keys are never served. |
| GitLab CE 19.4.1 | GitLab tokens in `config/gitleaks*.toml` and `diffblue_cover.rb` | Secret-detection rule examples and a masked form placeholder marked `gitleaks:allow`. |
| GitLab CE 19.4.1 | JWTs and private keys in `aws-sdk-core`, `chef`, `chef-zero` and `fog-aws` gems | Test fixtures and documentation examples in bundled gem sources. |
| PostgreSQL 18.6 (Debian) | `/etc/ssl/private/ssl-cert-snakeoil.key` | Debian's self-signed placeholder certificate; the platform's PostgreSQL does not enable TLS with it. |

## Configuration findings

Trivy Operator audits every workload and role against the Pod Security Standards
Baseline and the CIS Kubernetes Benchmark (ClusterComplianceReports
`k8s-pss-baseline-0.1` and `k8s-cis-1.23`). The compliance checks `pss-baseline`
and `cis-kubernetes` fail on any finding of those reports that is not an accepted
exception in
[`k8s/files/configuration-exceptions.yaml`](../k8s/files/configuration-exceptions.yaml):
one component, its namespace and kind, the exact checks (`KSV-NNNN`), an owner, a
reason and a review date at most 183 days after the last review. A cluster role is
accepted as a whole, because Trivy publishes no per-check series for cluster roles,
and only cluster roles with a Critical finding count (Trivy's benchmark role checks
are all Critical). Failed node checks come from Trivy's node reports through
kube-state-metrics (`swirl_cloud_trivy_node_infra_failures`). Until the end of its
review day (UTC) an entry's findings do not count; Trivy still reports them.

One entry is rule-wide (kind and namespace `*`): by the owner's decision of 2026-12-11, user and group IDs at or below 10000 (`KSV-0020`, `KSV-0021`) are accepted for every workload, reviewed every six months, with user namespaces (`hostUsers: false`) as the later hardening; the validator admits the wildcard for those two checks only.

Otherwise, only what a component needs by design is accepted: Longhorn's data plane, the host
agents ([ADR 0025](adr/0025-host-agent-namespace-and-infra-pod-security.md)), K3s's
ServiceLB and CoreDNS, the GitLab Omnibus and Postfix images that start as root,
and the default, K3s, Longhorn and platform-controller cluster roles. A finding a
platform manifest could avoid is fixed instead. Trivy's own checks are stricter than
the standards in places: its capability check accepts no added capability, where the
Baseline allows `NET_BIND_SERVICE`, `CHOWN` and the rest of the default set, and
`pss-baseline` leaves out its AppArmor and seccomp checks (`KSV-0002`, `KSV-0104`),
which fail a pod that sets no profile, as the Baseline allows. Trivy scans a
Deployment's ReplicaSets, old revisions included, so a fixed finding stays until
the old ReplicaSet is deleted or ages out of the revision history.

## Administrator sign-in

[Keycloak reconciliation](../k8s/platform/keycloak-sso.yaml) keeps the
administrator login chosen at installation as managed identities in `master` and
`KEYCLOAK_REALM`. A username gets the email `<username>@<your-domain>`. The
`master` identity administers every realm at
`https://keycloak.<your-domain>/auth/admin/master/console/`.

`platform-admins` grants the access below, through native OIDC where supported
and the Keycloak proxy otherwise; administrative hosts also sit behind Cloudflare
Access ([hostnames](dns.md#cloudflare)). Give automation only the service
credentials it needs.

| Service | Managed administrator access |
| --- | --- |
| Keycloak | Master `admin` and configured SSO realm administration. |
| GitLab | Existing canonical `root` instance administrator. |
| Grafana / Argo CD | Grafana server administrator / Argo CD `role:admin`. |
| Vault | `platform-admin`, including all paths and `sudo`. |
| Portainer | Application administrator and Kubernetes `cluster-admin`. |
| Odoo / SonarQube | Existing Odoo Settings administrator / Sonar global administration. |
| Kibana / Elasticsearch | A distinct named Elastic identity with `superuser`. |
| DBGate / Kafka UI | Database administrator connections / full Kafka write access. |
| Longhorn / Homepage | Full UI access through the administrator gate. |

GitLab links SSO to its existing root account, keeping project ownership and
locally edited names. Kibana keeps individual profiles and disables managed
identities that leave `platform-admins`.

## kubectl as yourself

The K3s API server accepts Keycloak tokens
([`configure-k3s-oidc.sh`](../scripts/configure-k3s-oidc.sh), applied by the
installer; it takes effect at the next K3s restart, or now with `--restart` in a
maintenance window). Users and groups arrive as `oidc:<name>`: `platform-admins`
administer the cluster and `access-kubernetes-read` may read everything but
Secrets. The API audit log then names the person, not `system:admin`. On an
administrator's device, with the [kubelogin](https://github.com/int128/kubelogin)
plugin and a route to the API endpoint:

```bash
kubectl config set-credentials keycloak --exec-api-version=client.authentication.k8s.io/v1 \
  --exec-command=kubectl --exec-arg=oidc-login --exec-arg=get-token \
  --exec-arg=--oidc-issuer-url=https://keycloak.<your-domain>/auth/realms/<realm> \
  --exec-arg=--oidc-client-id=kubernetes --exec-arg=--oidc-extra-scope=groups
kubectl config set-context --current --user=keycloak
```

Root's kubeconfig on the control plane keeps working for emergencies.

## Database audit trail

The platform PostgreSQL logs every sign-in, sign-out and refused sign-in, and
every schema and role change (`CREATE`, `ALTER`, `DROP`, `GRANT`, `REVOKE`),
with the account, database, client address and tool. The `postgres-audit-settings`
Job sets this on each sync with `ALTER SYSTEM` and a reload, so the database
never restarts for it; the HA profile sets the same through the cluster's
parameters. The logging agent moves these lines to the `database-audit-*`
indices, kept as long as the identity events (396 days) and copied in the
nightly evidence snapshot. In Kibana, filter on `database_audit.event`
(`connection`, `disconnection`, `authentication_failure`, `statement`) and
`database_audit.user`.

Statements are logged as sent, so a password in `ALTER ROLE ... PASSWORD '...'`
would be logged with them. The platform's own scripts turn statement logging off
for their session before they set a password (`SET log_statement = 'none'`);
an administrator changing a password by hand does the same, or uses psql's
`\password`, which sends only the hash. Limits: administrators still share the
platform login, so the trail names the tool (DBGate, psql) but not the person
until personal database logins exist; a statement written over several lines is
recorded by its first line; MongoDB Community Edition has no audit log.

## Exposure check from outside

The firewall and the edge are also checked from a network outside the platform:
the [exposure check](../.github/workflows/exposure-check.yml) runs every day on
GitHub's runners ([`exposure-check.py`](../scripts/exposure-check.py)). It
connects to every TCP port of each server's public address and expects only the
SSH port to answer (web ports admit Cloudflare only, so they must refuse it),
checks that every administration host behind the sign-in gate answers with the
gate (taken from the Ingress manifests), that DNSSEC validates for the zone,
and, with a read-only Cloudflare token, that no DNS record points at a name that
no longer exists or at an address outside the servers and Cloudflare. A
difference fails the run, which GitHub reports to the repository's
administrators; the run's summary is the dated report for the questionnaire's
external-scan question.

It does nothing until it has its inputs, in the GitHub repository's settings:
the secret `EXPOSURE_ADDRESSES` (the servers' public addresses, comma-separated)
and the variable `PUBLIC_DOMAIN`; optionally `EXPOSURE_ALLOWED_PORTS` (default
`22`, the SSH port), the secret `EXPOSURE_CLOUDFLARE_TOKEN` (Zone, DNS, Read)
and the variable `CLOUDFLARE_ZONE_ID`.

## IT charter

A new account accepts the IT charter at its first sign-in (Keycloak's terms
step, in English, French or German). Keycloak records the acceptance on the user, as the
attribute `terms_and_conditions` with its time. Use
`./install.sh --it-charter status` to inspect current acceptance across active
accounts, and `./install.sh --it-charter bump --version YYYY-MM-DD [--apply]`
to plan or assign `TERMS_AND_CONDITIONS` when the charter changes (preserving
other required actions). The default text is a short
acceptable-use charter in
[`messages_en.properties`](../k8s/files/keycloak-theme/messages_en.properties),
[`messages_fr.properties`](../k8s/files/keycloak-theme/messages_fr.properties)
and [`messages_de.properties`](../k8s/files/keycloak-theme/messages_de.properties)
(`termsText`); replace it with the company's own policy from the ISMS kit.

## Access groups

A person who is not an administrator opens a service only as a member of its
access group in Keycloak
([ADR 0031](adr/0031-access-groups-per-service.md)). A new account opens
nothing. Add the person to the group under **Groups** in the realm's
administration console; it applies at their next sign-in, or within an hour for
tools behind the sign-in proxy.

| Group | Opens | With |
| --- | --- | --- |
| `access-portal` | The portal at `https://cloud.<your-domain>` | Their own services; give it to every member of staff |
| `access-environments` | The `int` and `uat` applications on the portal | The links only; each application decides who signs in |
| `access-grafana` | Grafana | Viewer on every dashboard |
| `access-argocd` | Argo CD | Read-only on every Application, once Argo CD's release is next reconciled (`scripts/reconcile-platform-release.sh argocd`) |
| `access-kubernetes-read` | The Kubernetes API through `kubectl` ([kubectl as yourself](#kubectl-as-yourself)) | Read everything but Secrets |
| `access-mailpit` | The [non-production mail catcher](guides/platform-mail.md#non-production-mail) | Read and delete caught messages |
| `platform-readers` | The [read-only profile](#read-only-profile): Grafana, Argo CD, Kibana, SonarQube, Kafka UI, GitLab as Reporter, the Kubernetes API, the `int` and `uat` applications | Read-only everywhere it reaches; no deployment, no secret |

### Read-only profile

`platform-readers` sees the platform without changing it (TODO §51): Grafana as
Viewer, Argo CD read-only (no sync, rollback, delete or exec), the Kubernetes
API with the `view` ClusterRole (no Secrets, no writes, no exec), Kafka UI's
view-only role (topics, messages, consumer groups, schemas; no produce, delete
or offset reset), and the `int` and `uat` applications on the portal. Vault has
no OIDC role for it, and Portainer, DBGate, Longhorn's UI, Mailpit and Keycloak's
console stay closed. Give members `access-portal` too, so they reach the portal.
Kibana signs readers in as their own Elasticsearch user with the `platform_reader` role (read the log, audit and report indices and every Kibana feature; no writes or administration). SonarQube strips global permissions from `sonar-users` and `platform-readers` and gives `platform-readers` browse and source-viewing permissions (`user`, `codeviewer`) only, while CI keeps using per-project analysis tokens. GitLab approves readers' accounts and holds them at Reporter in the platform group (code, issues, pipelines and the Registry to read; no push, merge, pipeline run or deployment), within 15 minutes of their first sign-in. The Vaultwarden demo collection follows (TODO §51). The test account `readonly-test` (`readonly-test@<your-domain>`) holds the profile; its password is in the Secret `infra/readonly-test-credentials`, and Cloudflare Access admits it only once its email is in `CLOUDFLARE_ACCESS_ALLOWED_EMAILS`.
`tests/test-readonly-profile.py` checks the rendered platform: nothing that
deploys, changes or reveals a secret names the group. On the live platform,
`./install.sh --verify-profile [--user readonly-test]` asks each service what
the account may do (Kubernetes by impersonation, Argo CD by its RBAC check,
Grafana, Elasticsearch run as the account, GitLab, SonarQube's `sonar-users`,
Vault's OIDC roles, Vaultwarden's organizations) and prints a can/cannot table;
it exits 1 when anything differs from the table above. Sign in once as the test
account first, so Grafana and GitLab have its user.

Staff ask for help and for access in the IT help desk, Zammad, at
`https://support.<your-domain>`: every member of `access-portal` may open it,
signs in through Keycloak, and gets a customer account the first time; the
first administrator signs in as Zammad's administrator. Make other people
agents in Zammad's settings. It runs in `corp` with Odoo, as a company
application (installed with the corporate applications), with its own Redis;
its database stays on the platform PostgreSQL.

On the portal, a person who is not an administrator sees the production
applications, GitLab, Odoo and the help desk (which decide access themselves), the services
their groups open, and the services they could ask for, greyed, with a link that
writes the request to the platform's first administrator. The infrastructure
entries, cluster usage, pod status and running versions reach only administrators' browsers: the
[portal gate](../k8s/files/portal-gate.mjs) in front of Homepage builds that
page, from the rules in [`portal-access.json`](../k8s/files/portal-access.json).
A [notice](operations.md#notices-to-the-people-affected) about a service shows
only to the people who can open it, and to administrators.

Every other tool admits `platform-admins` only. GitLab creates a blocked account
at a person's first sign-in: approve it under **Admin, Users**. Portainer
creates none. Hosts behind Cloudflare Access also need the person's email in
`CLOUDFLARE_ACCESS_ALLOWED_EMAILS` ([DNS](dns.md#cloudflare)) until the edge
follows these groups.

Tools behind OAuth2 Proxy are refused by default: each Traefik ForwardAuth
address names the groups it admits, `platform-sso` admits administrators only,
and a service opened to more people has its own `platform-access-<service>`
middleware ([ingress.yaml](../k8s/platform/ingress.yaml)). To open another
service, create its group in the reconcile job's list, add its middleware and
use it on the service's Ingress; `validate-manifests.py` rejects an address
without `platform-admins` or with a group nobody creates.

## Recovery credentials

Read credentials only in a private terminal; they serve recovery and automation,
not normal access. The managed SSO login is in `infra/keycloak-sso-credentials`
(`SSO_BOOTSTRAP_USERNAME`, `SSO_BOOTSTRAP_PASSWORD`):

```sh
kubectl get secret -n infra keycloak-sso-credentials \
  -o jsonpath='{.data.SSO_BOOTSTRAP_USERNAME}' | base64 -d
```

The same command works for these:

| Service | Namespace / Secret | Password key |
| --- | --- | --- |
| Grafana | `infra/grafana-admin-secret` | `GF_SECURITY_ADMIN_PASSWORD` |
| Keycloak bootstrap | `infra/keycloak-admin-secret` | `KC_BOOTSTRAP_ADMIN_PASSWORD` |
| Elasticsearch `admin` / `elastic` | `infra/elasticsearch-security-bootstrap` | `ADMIN_PASSWORD` / `ELASTIC_PASSWORD` |
| MongoDB | `infra/mongodb-secret` | `MONGO_INITDB_ROOT_PASSWORD` |
| PostgreSQL | `infra/postgres-secret` | `POSTGRES_PASSWORD` |
| Portainer | `infra/portainer-auth-secret` | `ADMIN_PASSWORD` |
| Odoo | `corp/odoo-secret` | `ODOO_ADMIN_PASSWORD` |

Username fields and Vault mappings are in the
[ExternalSecrets](../k8s/platform/vault.yaml) and the
[Odoo manifest](../k8s/corp/odoo.yaml). Vault's `secret` KV engine also holds:

| Service | Path | Field |
| --- | --- | --- |
| GitLab | `infra/gitlab` | `root_password` |
| SonarQube | `infra/sonarqube` | `admin_password`, `admin_token` |
| Longhorn origin login | `infra/platform-ui` | `password` |
| Website's Odoo lead intake | `apps/<website>/odoo` | `apiKey` (only creates leads; [guide](guides/odoo-website.md)) |
| Platform mail relay | `infra/smtp` | `password` (the relay login; [guide](guides/platform-mail.md#where-the-password-lives)) |

The first installation replaces SonarQube's default `admin` password with a generated
`admin_password` and creates `admin_token` ([configure-sonar-admin.py](../scripts/configure-sonar-admin.py));
reruns keep a token that still signs in.

During an SSO outage, run `kubectl port-forward -n infra service/vault 8200:8200`
and open `http://127.0.0.1:8200/ui` with the root-only token in
`/var/lib/swirl-cloud/vault-bootstrap-token`; keep it out of arguments and logs.
Argo CD's local `admin` is disabled; DBGate admits only `platform-admins` through
its own Keycloak client.

## Recovery kit

`scripts/export-recovery-kit.sh` (or **Maintenance → Export the encrypted
recovery kit**) writes one file, encrypted with your passphrase (OpenSSL
AES-256-CBC, PBKDF2, 600 000 iterations), holding the Vault unseal key and root
token, the K3s server token and secrets-encryption state, and the restic password
and S3 credentials when off-node backups are set. The passphrase goes to OpenSSL
on stdin. The script test-decrypts the kit and records only SHA-256 fingerprints
in `/var/lib/swirl-cloud/recovery-kit.json`.

Move the kit and passphrase off the host (password manager, encrypted USB) and
check it with `scripts/export-recovery-kit.sh --verify FILE`, which fails when any
key changed since export. Export a new kit after rotating Vault, K3s or backup
credentials. With `--separate-archives`, nightly archives omit the Vault keys
while they match the kit; a rotated key is archived again, with a warning, until
a new kit exists. See the
[operator recovery checklist](operations.md#operator-recovery-checklist) and
[restore procedure](operations.md#restore-after-losing-the-host).

**Accepted risk (owner's decision, 2026-11-25):** the Vault unseal key and the
standing root token stay on the control plane, beside the data, so reboots stay
unattended; anyone with root on the host, or a copy of a local backup archive
made without `--separate-archives`, can unseal Vault and act as its root. The
alternatives considered were revoking the standing root token (generating a
short-lived one with `vault operator generate-root` when needed), auto-unseal
through a KMS or Transit outside the cluster, and manual unseal after every
reboot. Review this when the platform serves customers or a second site exists.

## Rotate local administrator passwords

The installer's rotation step, off by default, sets one password for the local
infrastructure administrators. Unattended `--env-file` installs enable it with
`ROTATE_LOCAL_ADMIN_PASSWORDS=true` and `LOCAL_ADMIN_PASSWORD` in their secret
environment. To run it later:

```bash
read -rsp 'Local administrator password: ' LOCAL_ADMIN_PASSWORD
printf '\n'
printf '%s\n' "$LOCAL_ADMIN_PASSWORD" | \
  scripts/rotate-local-admin-passwords.sh --password-stdin
unset LOCAL_ADMIN_PASSWORD
```

[The helper](../scripts/rotate-local-admin-passwords.sh) updates the services,
stores the password in Vault, refreshes External Secrets, restarts consumers and
checks availability. Application users, SSO identities, API tokens and ingress
Basic Auth have separate lifecycles.

## Vault Operations

Vault uses integrated Raft storage. The installer and Ansible render
[the shared Helm values](../config/vault-values.yaml), including the pinned
[image](operations.md#image-updates); changed values need a Helm reconciliation.
External Secrets reads Vault through Kubernetes auth
([vault.yaml](../k8s/platform/vault.yaml)).

### Storage and audit

The server has a read-only root filesystem, a small memory-backed `/tmp`, and
separate mounts for home, Raft data and audit logs. **Keep the image's file-owner
UID/GID when updating**; a change can stop Vault opening existing Raft and audit
files.

Keep both audit devices. Stdout goes to Fluent Bit; the file device writes to the
node-local `vault-audit` PVC, so startup does not depend on Longhorn. A tokenless
rotator sidecar renames the file, sends `SIGHUP` and compresses old files; limits
are in [the Helm values](../config/vault-values.yaml).

### Three-peer availability

The default is one server. `HIGH_AVAILABILITY_ENABLED=true` applies
[the HA overlay](../config/vault-ha-values.yaml): three Raft voters on three
control planes, a disruption budget of one, and a 5 GiB node-local audit claim
per pod; data stays on Longhorn. It needs three Ready, uncordoned control planes
(controller-only ones work). Replicas on one host give no host-failure
protection.

The chart uses `OnDelete`: Helm does not restart peers. Replace one peer at a
time and check quorum before and after each:

```sh
./scripts/configure-vault-ha.sh --verify
```

It checks three Ready peers on different nodes, three voters and healthy
Autopilot. Two peers keep serving through one host outage. Audit claims stay on
their host, so replacing a host needs an audit-volume recovery plan too.

#### Migrating an existing singleton

Use [the shared configurator](../scripts/configure-vault-ha.sh), not the overlay:
Kubernetes cannot add a claim template to a StatefulSet in place. Run it as one
maintenance operation from one control plane after verifying a restore backup,
and do any image change separately.
`VAULT_VALUES_FILE` is the rendered `config/vault-values.yaml`.

```sh
VAULT_HA_MIGRATE_EXISTING=true ./scripts/configure-vault-ha.sh \
  --namespace infra --values "$VAULT_VALUES_FILE"
HIGH_AVAILABILITY_ENABLED=true ./scripts/configure-vault.sh infra
```

The installer and Ansible also stop at the singleton layout until
`VAULT_HA_MIGRATE_EXISTING=true` is set. The helper saves and checksums a Raft
snapshot, archives the Helm values and StatefulSet in the root-only
`/var/lib/swirl-cloud/backups/`, orphans the controller (keeping `vault-0`
running), recreates it with per-pod audit claims, and replaces `vault-0` only
after both new peers are unsealed healthy voters. No PVC is deleted;
`data-vault-0` stays in use and the old `vault-audit` is kept as an archive.

If joining fails, leave the original pod and PVCs, fix the peers and rerun. If
controller creation failed, restore the archived controller first. **Never scale
a live three-voter cluster to one by changing only the Helm replica count.**

### Upgrade and recovery

1. Test the candidate on disposable data outside production: volume upgrade,
   secrets, access controls, auth, transit decryption, UI, audit rotation and
   restart. Prove a snapshot restore with the previous image.
2. Before the production update, save a fresh Raft snapshot, verify checksums
   and restore it into an isolated, network-disabled instance with the original
   unseal key and token. Compare secret hashes, policies, auth methods and audit
   devices with a private inventory; a snapshot command alone proves nothing.
3. After rollout, verify readiness, unseal state, data, mounts, auth methods,
   both audit devices, every ExternalSecret's Ready condition, the host unseal
   service and fresh Trivy reports.

Keep snapshots, keys, tokens, inventories and logs outside Git. Keep the verified
backup and previous image; never start an older binary on upgraded Raft data.

### Host unseal service

[swirl-cloud-vault-unseal.timer](../config/host/swirl-cloud-vault-unseal.timer)
runs the root-owned `swirl-cloud-vault-unseal.service`. Its
[helper](../scripts/vault-unseal.sh) checks each Vault pod's seal status and reads
`/var/lib/swirl-cloud/vault-unseal-key` (root, `0600`, never in Git or
diagnostics) only when needed. It unseals initialized peers, lets an empty
replacement join an unsealed survivor first, and never initializes a cluster.
Configuration refuses to initialize when recovery material exists but no
initialized peer answers.

In HA mode, after the first Vault configuration and after each enrollment,
distribute the recovery files and timer to every verified control plane:

```sh
./scripts/sync-vault-recovery.sh --all-control-planes \
  --node-network-cidr "$K3S_NODE_NETWORK_CIDR" \
  --control-plane-ip "$K3S_PRIVATE_ADDRESS" --ssh-user "$K3S_NODE_SSH_USER"
```

It needs private SSH and passwordless sudo
([control-plane administration](guides/node-enrollment.md#control-plane-administration)),
verifies roles, addresses and SSH endpoints, and sends the unseal key and token
over SSH stdin as root `0600` files in a `0700` directory. It never overwrites
differing material; workers get nothing. Until it runs, only the first control
plane has the timer.

The helper sends the key as JSON on `kubectl exec -i` stdin, never in arguments;
keep it that way ([unseal test](../tests/test-vault-unseal.py),
[HA tests](../tests/test-vault-ha.py)). Check the timer without showing
credentials:

```sh
sudo systemctl show swirl-cloud-vault-unseal.timer \
  -p ActiveState -p SubState -p UnitFileState -p LastTriggerUSec
sudo systemctl show swirl-cloud-vault-unseal.service \
  -p Result -p ExecMainStatus -p ExecMainExitTimestamp
```

Test real unsealing only in an isolated fixture, never by sealing the live
cluster. Credential lookup is in [recovery credentials](#recovery-credentials).

## Related Guides

- [Architecture](architecture.md)
- [Public DNS And Ingress](dns.md)
- [Operations](operations.md)
- [Data model](data-model.md)
- [Node enrollment](guides/node-enrollment.md)
- [Compliance evidence](guides/compliance-evidence.md)
