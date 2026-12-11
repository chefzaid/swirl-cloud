# Testing Guide

Verification is layered: offline source and render checks, deployment and
recovery safety suites, live API dry-runs, default-branch service checks and
rehearsals. Only rehearsals prove that an installation, migration or failover
works.

## Test Layers

| Layer | Command or location | Proves |
| --- | --- | --- |
| Source syntax and policy | `./scripts/validate-repository.sh` | The [static checks](code-quality.md#static-checks): syntax, ShellCheck, documentation links, whitespace and a credential scan. |
| Rendering | `scripts/validate-manifests.py` (called by the validator) | The [manifest and deployment policy](code-quality.md#manifest-and-deployment-policy) over nine installer/GitOps render profiles, including installer/GitOps parity. |
| Safety suites | `tests/` | Deployment and recovery failure modes in the [validation policy](#validation-policy). |
| Live dry-run | `./scripts/validate-repository.sh --live` | API compatibility of every rendered profile with the active cluster, without changes. Objects in a namespace the profile creates or in `cnpg-system`, and CloudNativePG objects before HA activation, are counted and reported as not validated; any other missing namespace or API fails. |
| Platform CI | [`.gitlab-ci.yml`](../.gitlab-ci.yml) | Default-branch reconciliation of the exact commit, delivery services and Registry push/read. |
| Rehearsal | Disposable or representative hosts | Installation, enrollment, migration, restore and failover. |

## Quick Commands

```bash
./scripts/validate-repository.sh
./scripts/validate-repository.sh --live
ansible-playbook -i ansible/inventory --syntax-check ansible/install.yml
ansible-playbook -i ansible/inventory --syntax-check ansible/deploy.yml
python3 tests/test-postgres-ha.py --docker   # optional isolated SQL restore drill
python3 scripts/verify-high-availability.py  # read-only HA readiness on a live cluster
```

## Validation

Run `./scripts/validate-repository.sh` from the repository root before changing
installation or deployment behavior. It is offline and needs Bash, Git,
ShellCheck, Python 3 (with PyYAML, `jsonschema` and `requests`), Helm,
Prometheus's `promtool`, Ansible, Node.js, `curl`, `jq`, `libsodium`, `luajit`,
`nftables`, `openssh-keygen`, SQLite's `sqlite3` CLI, `flock`, OpenSSL and the
time zone database (`tzdata`). CI installs them all so no safety suite is
skipped. A missing required CLI tool fails validation instead of skipping checks.

The nine render profiles cover single-node and HA, `infra` and Odoo scope,
PostgreSQL and Kafka migration phases with fencing, and authenticated shared
application data (rendered with the French portal). The command checks that the
[licence register](guides/releases.md#third-party-licences) covers the SBOM, then
runs the [safety suites](#validation-policy).

`VALIDATION_JOBS` sets how many profiles `validate-manifests.py` renders at once
and how many safety suites `validate-repository.sh` runs in parallel (default 1).
A render takes about one CPU and up to about 650 MB, mostly
`promtool` running the rule unit tests. On a live platform host keep the default
and run it throttled (for example `nice -n 10 taskset -c 0,1`), so validation
does not compete with production. CI's `validate:repository` asks the runner for
8 CPUs (`KUBERNETES_CPU_LIMIT`) and runs eight workers at once. In parallel,
the output and the reported failure are still those of a serial run, in order.
Only the `large` [sizing profile](guides/capacity-planning.md#sizing-profiles)
lets a job ask for 8 CPUs; on `standard` the runner refuses the job, so set
`KUBERNETES_CPU_LIMIT=4`, `KUBERNETES_MEMORY_LIMIT=6Gi` and `VALIDATION_JOBS=4`
as project CI/CD variables, which take precedence over the pipeline file.

`--live` dry-runs those profiles against the active Kubernetes context. It needs
`kubectl`, API access and the platform CRDs. Synthetic `example.com` settings
test API compatibility, not the live installation's credentials, routing or
health. Generated files are private and removed on exit.

Syntax and rendering cannot prove a successful install, image runtime
compatibility or failover. Rehearse installer and enrollment changes on
disposable hosts and follow each service's upgrade and recovery guide. See
[delivery](deployment.md#infrastructure-reconciliation-and-verification) for the
default-branch checks. A synthetic restore does not prove compatibility with
existing data; rehearse migrations with protected copies of real backups.

## Validation policy

The validator auto-discovers and runs every `tests/test-*.sh` and `tests/test-*.py`
safety suite. Key suites and the failures they guard against include:

| Retained suite | Failure it guards against |
| --- | --- |
| `test-k3s-backups.sh` | Unrestorable or incomplete archives (stale SQLite backups after etcd migration, missing recovery tokens or Vault keys, unsafe GitLab configuration copies), off-node uploads without repository credentials, restic retention that keeps every archive, success reported while the lock is held, and a weekly verification that passes a failed `restic check`, a bad checksum, a corrupt, foreign or empty repository, or runs during a backup. |
| `test-k3s-api-endpoint.sh` | An API VIP already held or outside the node network, a VIP on a server whose API is not ready, multicast VRRP fallback, and a certificate restart that leaves no fresh etcd majority. |
| `test-k3s-kubelet-memory.sh` | A K3s reservation that does not scale with node memory, a drop-in that replaces other kubelet arguments, an eviction threshold that drops K3s's disk thresholds, and a pod cap that is ignored, lost by a rerun or larger than the node's pod range. |
| `test-install-record.sh` | An installation or playbook run record that stops the run when it cannot be written, records that grow without bound or hold playbook variables, check-mode runs recorded as changes, and a `--status` summary that misses a failed run. |
| `test-asset-inventory.py` | An asset inventory that reads Secrets, CSV sheets a spreadsheet would run as formulas, readable or overwritten output files, a source it could not read reported as complete, and outside services missing from the inventory. |
| `test-licence-register.py` | A release bundle built without `THIRD_PARTY_NOTICES` or its VEX under its manifest, an expired or unshipped exception in the VEX, and a licence register that misses an SBOM entry, keeps a stale or duplicate record, or has an invalid licence, source, `customer_use` or end of life; and a bundle or `support` run that accepts a component past its end of life. |
| `test-assurance-pack.py` | A questionnaire that drops a catalog control or hides that its mapping is unverified, a contract annex that misses a sub-processor, reads Secrets or contacts the cluster for a generic template, an ISMS kit that misses a control, supplier or backup gap or reports an unsigned document as approved, readable output files, and sheets a spreadsheet would run as formulas. |
| `test-console-i18n.py` | A French installer or status message that drops a value (an address, a path, an error), an installer message without a French entry or an entry that outlived its message, a failed lookup that hides the English message, translated run records or `--json` output, and a French portal that keeps English descriptions or accepts an unknown language. |
| `test-hardware-health.py` | A disk smartctl cannot read reported as healthy, Longhorn's iSCSI disks reported as hardware, an invalid metrics file, and SMART collection installed on a virtual machine or left behind there. |
| `test-security-detection.py` | An SSH login after repeated failures from one address that does not alert, or one after fewer failures that does, and sudo by a new user that is missed or a first run that alerts instead of learning. |
| `test-soc-forwarding.py` | A SOC message that is not valid JSON, keeps collection metadata, loses its node, type or severity, or is sent for a Vault line or job line that is not an audit entry or finding; invalid settings accepted by Helm or the installer; settings recorded before a verified TLS connection. |
| `test-portal-gate.py` | A person who is not an administrator seeing a service their groups do not open, its address, or the name of one they cannot ask for; an administrator not getting Homepage unchanged; any other Homepage path reachable; unescaped service text |
| `test-postgres-ha.py` | Data or role loss, unverified cutover and restarting an obsolete writer; `--docker` adds an isolated SQL restore drill. |
| `test-kafka-ha.py` | Migration before preparation, incomplete replication and unsafe quorum changes; a new Kafka cluster ID on a cluster that already has Kafka storage, or a malformed one. |
| `test-vault-unseal.py` | Recovery keys in process arguments, false unseal success, and a recovery kit that is unreadable, incomplete or stale. |
| `test-vault-ha.py` | Unsafe peer replacement, loss of recovery access and keys sent to the wrong host. |
| `test-node-fencing.py` | Powering off a healthy or wrong host, or recovering storage before fencing is confirmed. |
| `test-application-clusters.py` | Wrong cluster/namespace identity, unsafe shared-cluster ingress, unverified remote gateway access, and an application's ExternalSecret reading another application's keys on the environment store. |
| `test-application-data.py` | Cross-environment data access, anonymous remote cache access and unsafe database adoption; optional disposable datastore checks. |
| `test-environment-onboarding.py` | Wrong-target publication, runner privilege crossover, credential leakage, a certificate missing an environment hostname, a branch deployed to `uat`/`prod`, and concurrent runs on one environment. |
| `test-onboarding-bootstrap.py` | A version-1 application's bootstrap files reaching `infra` or another namespace, labelling `apps`, granting Secrets, exec, workloads or RBAC, binding a ClusterRole or a Role it did not declare, or binding users, groups or another namespace's service accounts. |
| `test-onboarding-claims.py` | A repository onboarding under a name whose Application (bare or for any environment) deploys another repository, a bootstrap object marked for or deployed by another application, a bootstrap ExternalSecret reading another application's Vault keys, or a registry credential written by another GitLab project being replaced. |
| `test-postgres-login.py` | An application's provisioning login adopting another application's or the platform's role, a role with other rights, escalating beyond CREATEDB/CREATEROLE, logging a password, writing outside the application's Vault path, or onboarding providing it before the name is claimed. |
| `test-application-discovery.py` | Grafana's application discovery importing a labelled ConfigMap's Kibana saved objects that are not named after the Argo CD application that deployed it, that replace a platform or generated object, or that come from a ConfigMap Argo CD did not deploy; a platform saved object missing from its protected list. |
| `test-monitoring-rbac.py` | Prometheus regaining `nodes/proxy` or scraping kubelets through the API server or without checking their certificate; kube-state-metrics listing or exporting Secrets and ConfigMaps, or exporting a resource its role may not list. |
| `test-ingress-hosts.py` | An application route taking a platform hostname (on any path), every host (no host, a wildcard, a default backend, an IngressRoute widened with `||`), a TCP route without one SNI host, or a UDP route; the reserved list drifting from the platform's Ingresses or the public DNS inventory. |
| `test-odoo-website.py` | The integration key or inbound email secret leaking into arguments, errors or routing rules, reuse of another integration's key, and unvalidated values reaching Odoo's chat frame and settings. |
| `test-outage-watch.py` | The relay password leaving the Worker secret, watching Access-gated or environment hosts, recreating the Durable Object class on each deploy, and SMTP failures over implicit TLS or STARTTLS, duplicate emails or dropped changes. |
| `test-platform-mail.py` | The relay password in arguments, output or errors, settings saved after a refused login, needless restarts, header/YAML/JSON injection through addresses, an Alertmanager configuration that breaks with mail on or off, and an installation report sent while mail is off or without its recipients and service links. |
| `test-ci-job-applications.py` | A CI job on the instance runner that can repoint the root Application, take over a version-2 environment Application, or deploy outside `apps`, from another repository or from the platform's own; the root Application back in `default`, or `default` admitting cluster resources or RBAC. |
| `test-apps-platform-secrets.py` | An ExternalSecret in `apps` that reads a platform credential (`infra/*`, a `secret/`-prefixed, absolute or `..` path), searches the platform store, or reaches it through another store's entry. |
| `test-admission-policies.py` | An admission policy expression that does not parse, a policy without a binding, a `Deny` policy that admits on error, and baseline or application rules (host paths, `gitRepo` volumes, digests, the platform Registry, resources, labels, production availability) that admit what they should refuse. Policies run on [`tests/cel_subset.py`](../tests/cel_subset.py), checked against cel-go when written. |
| `test-alert-coverage.py` | An alert without a promtool test in `tests/prometheus` (only listed application rules are exempt), without a runbook heading for its `runbook_url`, or without a severity, owner and summary. |
| `test-node-metrics-filter.py` | A rule that reads a K3s control-plane series the node scrape drops, or a filter that keeps the 57,000 series it is meant to drop. |
| `test-rotate-k3s-secrets-key.sh`, `test-rotate-k3s-token.sh` | A key or token rotation without a backup first, with encryption off or a rotation under way, with servers holding different keys, with joined nodes that would restart on the old token, or reported done when K3s did not come back. |
| `test-platform-reports-snapshot.py` | A snapshot that is not stamped with the hour it covers, duplicates an hour on a rerun, misses new fields in the month's index, or miscounts an alert's firings and flaps. |
| `test-install-inputs.py` | Shell execution through the input file, inputs leaking from the calling shell, readable credential files, secrets in setup-hub arguments, the input file, run logs or support bundles, and installs that start with unreported input problems. |
| `test-secret-arguments.py`, `test-gitlab-ci-variables.py` | A password, token or CI variable value in a process's arguments (kcadm, mongodump, mongosh, Vault writes, GitLab forms), or a value changed on its way (quotes, spaces, backslashes, a leading `<` or `@`). |
| `test-cluster-topology.py` | Longhorn copies that do not follow the topology, HA without three control planes and three storage nodes, a recorded HA mode dropped silently, and a taint changed before the counts and readiness are checked. |
| `test-configure-k3s-backups.sh`, `test-audit-cluster-nodes.sh` | An off-node backup target that is unsafe or unreachable, its secret in arguments or a readable `backup.env`; a node audit that leaves Lynis on a worker, readable reports, or reaches a worker without passwordless sudo or through an injected target. |
| `test-repository-sync.py` | A sync that runs as a project bot (which the group's Dependency Proxy refuses) or takes over another account of its name, a sync user with mail on, a GitLab sync token that is not least-privilege, is kept near expiry or survives a rotation, GitHub secrets that do not open to the exact values, a webhook without its credentials, an unverified first sync, a cancelled sync not retried, or a token in `curl`'s arguments. |
| `test-tailscale-fleet.sh`, `test-ovh-vrack.py` | A Tailscale API token or node auth key in an argument, a server tagged with an address outside Tailscale's range or after a failed join, a remote copy left behind; an unsigned or wrongly signed OVHcloud request, a vRack task not waited for, and a private address put on the public or SSH interface, outside its network or kept after a failed apply. |
| `test-install-k3s-worker.sh` | A worker or control plane joined with the wrong K3s arguments, the join token in an argument, K3s installed before the node firewall, and a refusal (a role collision, a reserved label or taint, a public or out-of-network address) after the host has changed. |
| `test-add-k3s-workers.sh` | A node list with a duplicate, an empty item, an address outside the node network or in Tailscale's range, or the wrong count, or a join endpoint that is not a registered control plane, refused only after the control plane's network, firewall or datastore changed or a node was contacted. |
| `test-kafka-start.sh` | A Kafka start that formats storage already holding data, reformats the original volume without an explicit fresh bootstrap, accepts storage of another cluster or node, or runs combined roles. |
| `test-clamav-signatures.sh` | A ClamAV volume that downloads the whole set instead of taking the image's, replaces a newer database with the image's, loses its set when the mirror fails, or lets clamd start without a complete set. |
| `test-node-security-preflight.sh`, `test-configure-tailscale.sh` | A host hardening run that applies the baseline, then refuses an SSH user list, a Cloudflare setting, a node network or a private SSH session it could have checked first; a Tailscale run that rewrites the tailnet policy before refusing a `--tag-ip` or hostname. |
| `test-application-cluster-preflight.sh`, `test-vault-gitlab-preflight.sh` | An application cluster installed before refusing a registry mirror or kubeconfig destination it could have read first; Vault seeded or GitLab configured before refusing the SSO login, a supplied password, the retention token lifetime or what repository sync needs; a GitLab administrator token created before the Vault token check. |

Do not bring back broad application, UI, source-text or per-image test
frameworks. A new suite needs a concrete deployment or recovery failure that
syntax, manifest policy and rendering cannot catch. Image promotion still needs
isolated runtime and recovery checks
([image updates](operations.md#image-updates)); cluster availability still needs
the host-failure drills below.

## Observability Discovery Changes

### Validating changes

Run [repository validation](#validation) for manifests and embedded script
syntax. Then use a disposable app to check namespace and ownership boundaries,
dashboard links, an idempotent second pass, the selected Sonar project, its
scan-only pipeline and analysis timestamp. App repositories test successful
submission, scanner failure, a missing token and CI with both values of
`SONAR_SCAN_ONLY`; scan-only runs must never publish or deploy.

## Rehearsals And Drills

Rendering and unit-style tests cannot establish:

- fresh installation and node enrollment on disposable hosts;
- PostgreSQL, Kafka and Vault HA migrations with sample data, in the
  [HA activation order](guides/high-availability.md#activate-in-order);
- one-host failure drills, including the original control plane and the current
  database and consensus leaders;
- physical Redfish fencing for [persistent singletons](guides/node-fencing.md);
- restoring backups into an isolated environment and comparing data;
- Longhorn recovery, production authentication, Cloudflare Tunnel failover and
  Registry push/pull through the public edge.

## Known Verification Gaps

- With an off-node restic repository, `swirl-cloud-k3s-backup-verify.timer`
  runs `restic check` and reads back the newest archive weekly, but no automated
  drill restores an archive, and
  [restore after losing the host](operations.md#restore-after-losing-the-host)
  has not been rehearsed.
- The setup hub has been exercised only with scripted dialog answers, not in a
  real terminal.
- HA profiles, Tunnel ingress and fencing have not run on three independent hosts.
- Image upgrades rely on the manual checks in
  [image updates](operations.md#image-updates).

## Related Guides

- [Development](development.md)
- [Code quality](code-quality.md)
- [Deployment](deployment.md)
- [Operations](operations.md)
