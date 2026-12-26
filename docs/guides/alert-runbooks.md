# Alert Runbooks

Every alert links here through its `runbook_url` annotation and carries an `owner`
label:

| Owner | Responsible for |
| --- | --- |
| `platform` | Cluster, storage, shared services and host maintenance |
| `security` | Firewall, intrusion prevention, audits, vulnerabilities, identity attacks and compliance |
| `application` | Workloads in `apps` and `apps-<environment>`; the owning repository's team acts, the platform team helps |

Start with `./install.sh --status`: it prints a `Next:` command for each problem.
Change thresholds in
[`k8s/files/prometheus/rules.yaml`](../../k8s/files/prometheus/rules.yaml), not in
Alertmanager.

## Capacity

### NodeFilesystemSpaceLow

A host filesystem has under 20 % free. Kubelet deletes images at 85 % used and
evicts pods when ephemeral storage runs out. Find the largest consumers
(`sudo du -xh --max-depth=3 /var/lib /var/backups | sort -h | tail`), move old
recovery archives off the host (keep the pinned recovery images), run
`sudo k3s crictl rmi --prune` and shorten log retention. See
[storage and retention](../operations.md#storage-and-retention).

### NodeFilesystemSpaceCritical

Under 10 % free: evictions and failed writes are imminent. Act now as for
[NodeFilesystemSpaceLow](#nodefilesystemspacelow); postpone backups and upgrades.

### NodeFilesystemInodesLow

A host filesystem has under 10 % of its inodes free: it refuses new files even
with space left, and pods fail to start or write. Find the directories holding
the most files (`sudo find /var -xdev -type f | cut -d/ -f1-5 | sort | uniq -c | sort -n | tail`);
the usual causes are unpacked image layers (`sudo k3s crictl rmi --prune`), a
runaway cache or session directory, and leftover build workspaces.

### NodeMaintenanceHeadroomLow

Under 30 GiB free on the K3s filesystem, the headroom backups, image pulls and
upgrades need. Free space as for [NodeFilesystemSpaceLow](#nodefilesystemspacelow)
before the next maintenance or nightly backup.

### NodeFilesystemFillingWithinDay

The filesystem will fill within 24 hours. Find what grows (`sudo du`,
`kubectl top pods -A`, CI caches, container logs), stop or rotate it, then free
space.

### PersistentVolumeSpaceLow

A volume has under 20 % free. Clean up through the service, shorten its
retention, or expand the claim if the StorageClass allows it:
`kubectl -n <namespace> edit pvc <claim>`, raising `spec.resources.requests.storage`.

### PersistentVolumeSpaceCritical

Under 10 % free; the service may stop writing. Act now as for
[PersistentVolumeSpaceLow](#persistentvolumespacelow).

### PersistentVolumeFillingWithinDay

The volume will fill within 24 hours. Find the writer from the claim's namespace
and stop runaway growth before expanding.

### ClusterCapacityRequestsHigh

Pods request over 90 % of allocatable CPU or memory, so new or moved pods may stay
Pending even when real usage is low. Compare requests with usage in Grafana
**Capacity Planning** and **Cost Showback → Rightsizing** and lower the largest
over-sized requests. If usage is also high, add a server; the dashboard shows the
size that keeps requests below 70 %. See [capacity planning](capacity-planning.md).

### ClusterCannotSurviveNodeLoss

After losing the largest server, the pods would not fit. Lower requests or add a
server until the ratio on **Capacity Planning** stays below 100 %; high
availability requires this.

## Kubernetes workloads

### KubernetesDeploymentUnavailable

A Deployment has lacked available replicas for ten minutes. Run
`kubectl -n <namespace> describe deployment <name>` and
`kubectl -n <namespace> get pods -l app=<name>`; look for image pull errors,
failing probes, Pending pods and crash loops
([KubernetesPodCrashLooping](#kubernetespodcrashlooping)). In application
namespaces, roll back in Argo CD if the latest release caused it.

### KubernetesStatefulSetUnavailable

A StatefulSet (datastores, Vault) lacks ready replicas. Check the pod (`describe`,
logs), its Longhorn volume attachment and, for Vault, [VaultSealed](#vaultsealed).

### KubernetesPodCrashLooping

`kubectl -n <namespace> logs <pod> -c <container> --previous` shows why. Usual
causes: missing configuration or secrets
([ExternalSecretNotReady](#externalsecretnotready)), an unreachable dependency
([DatastoreDown](#datastoredown)) or a memory limit
([KubernetesContainerOOMKilled](#kubernetescontaineroomkilled)).

### KubernetesContainerOOMKilled

Compare usage with the limit (Grafana **Cost Showback → Rightsizing** or
`kubectl top pod`). Raise the limit in the owning manifest or fix the leak.

### KubernetesPersistentVolumeReleased

A claim was deleted but its `Retain` volume still holds data and disk space.
Confirm nobody needs the data (back it up if in doubt), then delete the
PersistentVolume and its Longhorn volume.

### KubernetesPersistentVolumeClaimPending

A claim has not bound for 15 minutes. `kubectl -n <namespace> describe pvc <claim>`
names the cause: unknown StorageClass, Longhorn unable to place replicas (disk
space, node tags; see the Longhorn UI) or a quota.

### KubernetesJobFailed

A Job failed and no later run of its CronJob succeeded;
`kubectl -n <namespace> logs job/<job>` shows why. Platform Jobs rerun on the next
Argo CD sync or schedule. Delete the failed Job once a run succeeds.

## Platform services

### PlatformDateExpiring

A date recorded in `k8s/files/expiry-dates.json` (the domain registration, a
provider token, a contract) is 30 days away, or 7 for a critical one, or past.
Renew it as its description says, then update its date in that file and push;
the alert clears at the next daily run of the `token-expiry` job.

### ControlCalendarDutyOverdue

A periodic compliance duty declared in `config/control-calendar.yaml` (such as
`access-review`, `restore-drill`, `game-day`, `cluster-key-rotation`, or
`policy-review`) has either never been recorded or has passed its scheduled
period. Check `./install.sh --duty list`, execute the documented procedure, and
record completion with `./install.sh --duty done <duty>` (or run the automating
command such as `./install.sh --access-review` / `./install.sh --game-day`).
`swirl-cloud-duty-metrics.timer` refreshes the Prometheus gauge hourly.

### StaffDeviceBackupStale

An enrolled staff computer has not completed an encrypted Kopia backup snapshot
for over 7 days (ADR 0059). Confirm the laptop is active (not on leave or
decommissioned), verify its NetBird/VPN connectivity to `kopia-server`, and
inspect recent snapshot errors on the Kopia status page.

### PlatformTokenExpiring

A GitLab token the platform's jobs use (registry retention, Sonar discovery)
expires within 30 days, within 7 (critical), or GitLab no longer accepts it.
The daily `token-expiry` job raises it. Rerun `scripts/configure-gitlab-ci.sh`
on the control plane: it replaces a token that is stale and updates the Secret.

### KubernetesNodeNotReady

A node has not been Ready for five minutes; its single-replica volumes are
unavailable. Run `kubectl describe node <node>`, then on the host
`sudo journalctl -u k3s -u k3s-agent -n 100`. Check disk, memory and the private
transport (Tailscale or vRack). If the host is gone, follow
[node fencing](node-fencing.md) before recovering its storage.

### NodeClockNotSynchronized

The node's kernel reports its clock unsynchronized for 15 minutes. Embedded
etcd, Vault's Raft storage and Kafka misbehave on diverging clocks, and tokens
and one-time codes are refused. On the host, run `timedatectl status` and
`chronyc tracking` (or `systemctl status systemd-timesyncd`), restart the time
service, and check that the firewall lets it reach its time servers (UDP 123).

### NodeClockSkewed

The node's clock is more than 50 ms from its time source although it reports
itself synchronized: the source is far away, unreachable part of the time, or
the host's clock drifts fast. Check `chronyc sources -v` for the selected
source and its offset, and prefer the provider's or a nearby time server.

### ClusterDNSErrorsHigh

More than 5 % of CoreDNS answers are SERVFAIL for ten minutes: names inside the
cluster or outside it do not resolve, so pulls, sign-in and calls between
services fail. Read `kubectl -n kube-system logs deploy/coredns --tail=100`;
check the host's resolvers (`resolvectl status`), which CoreDNS forwards to, and
the `coredns-custom` ConfigMap for a broken private zone.

### KubernetesApiErrorsHigh

The API server answers more than one request in two seconds with a server error
for ten minutes. Controllers, deployments and `kubectl` then fail or stall. On
the control plane, read `sudo journalctl -u k3s -n 200`, check the datastore
(`sudo k3s etcd-snapshot ls` on embedded etcd, disk latency and free space on
SQLite) and the node's memory ([node memory](../operations.md#node-memory-and-eviction)).

### KubernetesApiSlow

More than one Kubernetes API request in twenty takes longer than a second for
15 minutes (requests that are not watches, as the API server's own latency SLI
counts them). Deployments, Argo CD syncs and `kubectl` slow down first, then
controllers miss their deadlines. The datastore is the usual cause: on the
control plane check disk latency (`iostat -x 5` or **Node Exporter** in Grafana),
free space and the node's memory, then `sudo journalctl -u k3s -n 200` for slow
or failed datastore calls. A controller or job listing large resources in a loop
shows as one `verb` and `resource` in
`topk(5, sum by (verb, resource) (rate(apiserver_request_sli_duration_seconds_bucket{le="+Inf"}[10m])))`.

### EtcdDbSizeNearQuota

On an embedded-etcd HA control plane, the etcd database size has exceeded 80 %
of its backend quota (`etcd_server_quota_backend_bytes`, 2 GiB by default in
K3s) for 15 minutes. If it reaches 100 %, etcd raises a `NOSPACE` alarm and the
cluster stops accepting writes. Check member status, verify a fresh snapshot
(`sudo k3s etcd-snapshot ls`), and run `sudo scripts/defrag-k3s-etcd.sh` on one
control plane at a time (followers first, then the leader). Enable weekly
staggered defragmentation on HA control planes with
`scripts/configure-etcd-defrag.sh`.

### EtcdDiskCommitSlow

More than 5 % of embedded-etcd WAL `fsync` calls on a control plane took longer
than 500 ms for 15 minutes. Slow disk commits cause API latency spikes and
leader elections. Check disk I/O contention (`iostat -x 5`, Longhorn rebuilds
or backups sharing the root filesystem) and SMART health on the affected node.

### EtcdFrequentLeaderChanges

Embedded etcd on a control plane saw more than three leader changes in an hour.
Frequent elections interrupt Kubernetes API writes and usually follow slow disk
`fsync` latency, network jitter between control planes, or CPU starvation.
Inspect `sudo journalctl -u k3s -n 200` on each control plane, check inter-node
latency and pair with `EtcdDiskCommitSlow` and `NodeClockSkewed`.

### K3sCertificateExpiring

A K3s certificate on that server ends within 60 days. K3s issues its client and
server certificates for a year and renews them only when it starts within 120
days of their end, so this means K3s has run there for most of a year without a
restart. Restart K3s on that server (`sudo systemctl restart k3s`, or
`k3s-agent` on a worker; with several control planes one at a time, each back to
Ready before the next), then check `sudo k3s certificate check --output table`.
A certificate authority (`ca="true"`, ten years) is not renewed by a restart:
that needs the CA rotation in K3s's documentation, rehearsed on a disposable
cluster first.

### K3sCertificateCheckFailing

The hourly certificate check on that server cannot read a certificate, or has
not written its metrics for three hours. Read its log:
`kubectl -n host-agents logs -l app=k3s-certificates --field-selector spec.nodeName=<node>`
and compare with `sudo ls -l /var/lib/rancher/k3s/server/tls /var/lib/rancher/k3s/agent`.

### VaultSealed

ExternalSecrets cannot refresh and new pods needing secrets fail. Run
`sudo systemctl start swirl-cloud-vault-unseal.service` on a control plane (or
**Maintenance → Unseal Vault now** in `./install.sh`), then check
`kubectl -n infra logs vault-0 -c vault --tail=50`. Without unseal keys, use the
recovery kit ([security](../security.md)).

### VaultAuditDeviceFailing

Vault refuses requests when no audit device works. Check the audit volume's free
space and `kubectl -n infra logs vault-0 -c vault`, fix it, and confirm requests
succeed.

### LonghornVolumeDegraded

Let a running rebuild finish in the Longhorn UI; otherwise check node disk space
and status. On one node, volumes requesting more than one replica stay degraded:
match the replica count to the storage nodes.

### LonghornVolumeBackupStale

Off-node backups are active but this volume's last one is over 36 hours old.
Check the backup target and recurring job in the Longhorn UI (credentials, bucket
reachability, free space) and run a backup now.

Claims that `LONGHORN_BACKUP_EXCLUDE` leaves out on purpose (by default the
runner cache, Trivy's database, ClamAV's signatures, Elasticsearch, Prometheus and
GitLab's CI artifacts) carry the label
`swirl-cloud.io/volume-backup=excluded` and never raise it. If one of those
fires, the label is missing: rerun `scripts/configure-k3s-backups.sh`.

### LonghornVolumeFaulted

No usable replica: the workload is down and data is at risk. Delete nothing.
Salvage a replica in the Longhorn UI, or restore the latest backup
([backups and recovery](../operations.md#backups-and-recovery)).

### KeycloakPasswordFailuresHigh

Over 20 failed password checks in 15 minutes in one realm. In Kibana, filter
`identity-audit-*` on `keycloak.type : LOGIN_ERROR` for usernames and sources;
block abusive sources at the edge and contact affected users. See
[identity events](../security.md#identity-events).

### ExternalSecretNotReady

An ExternalSecret could not read Vault for 15 minutes.
`kubectl -n <namespace> describe externalsecret <name>` gives the reason:
[VaultSealed](#vaultsealed), a missing path or field, or a denying policy. Seed
missing values with `scripts/configure-vault.sh`.

### ElasticsearchUnreachable

Logs and audits are not indexed (Fluent Bit buffers them on disk). Check
`kubectl -n infra get pods -l app=elasticsearch`, its logs and the data volume
([PersistentVolumeSpaceLow](#persistentvolumespacelow)).

### ElasticsearchClusterRed

A primary shard is unassigned. `GET _cluster/allocation/explain` (in the
Elasticsearch pod, as `elastic`) names the cause, usually disk watermarks. Free
space or delete expired indices, never audit indices within their retention.

### ElasticsearchClusterYellow

Replica shards are unassigned. On one node, set `number_of_replicas` to 0 on the
index and fix the template that created it.

### DatastoreDown

A PostgreSQL, MongoDB, Redis or Kafka exporter cannot reach its datastore. Check
the pod in `infra` (`kubectl -n infra get pods`, logs, volume) and its credentials
([ExternalSecretNotReady](#externalsecretnotready)).

### ArgoCDApplicationUnhealthy

Degraded, Missing or Unknown for 15 minutes. Find the unhealthy resource in Argo
CD and follow its runbook; roll back an application release through the
deployment flow.

### ArgoCDApplicationOutOfSync

Live state has differed from Git for 30 minutes: a failing sync or a manual
change. Fix the manifest from Argo CD's diff and sync error, or revert the manual
change (self-heal does on the next sync). See [Argo CD operations](../deployment.md).

### TLSCertificateExpiringSoon

A Traefik certificate expires within 14 days. Rerun
`scripts/configure-cloudflare.sh` (or the installer); it reissues the Cloudflare
Origin CA certificate when under 30 days remain. Replace other certificates in
their TLS Secret. See [public DNS and ingress](../dns.md).

### TLSCertificateExpiryCritical

Expires within three days; clients then reject the service. Renew now as for
[TLSCertificateExpiringSoon](#tlscertificateexpiringsoon).

### ACMECertificateNotReady

With `TLS_SOURCE=acme`, cert-manager has not obtained or renewed a Certificate for
an hour. Read why with `kubectl describe certificate <name> -n <namespace>` and
`kubectl get orders,challenges -n <namespace>`. The usual causes: a name that does
not resolve to the server (create its `A`/`AAAA` record), port 80 not reaching
Traefik from the internet (firewall, NAT), or the certificate authority's rate
limit after repeated failures (wait for its window). cert-manager retries by
itself; delete a failed challenge to retry at once. See
[ACME certificates](../dns.md#without-cloudflare-acme-certificates).

## Hardware

These alerts come from bare-metal nodes; virtual servers export none. Hardware
faults need the hosting provider: open a ticket with the device, serial number
(`sudo smartctl -i <device>`) and the alert, and plan the node's maintenance
(drain it on a multi-node cluster) before the provider intervenes.

### HostDiskSmartFailing

The disk's own health check failed: it may stop at any time. Confirm a fresh
backup, read `sudo smartctl -a <device>`, and ask the provider to replace it. On
software RAID the array keeps running until the replacement
([HostRaidDegraded](#hostraiddegraded)).

### HostDiskSmartUnreadable

smartctl cannot read the disk's health, so a failing disk would go unnoticed. Run
`sudo smartctl -a <device>`; a controller hiding the disks needs its `-d` type,
and a disk that answers nothing is suspect itself.

### HostSmartMetricsStale

The hourly export stopped. Check `systemctl status swirl-cloud-smart-metrics.timer`
and `sudo journalctl -u swirl-cloud-smart-metrics.service -n 20`; rerun
`scripts/configure-node-security.sh --host-baseline` to reinstall it.

### HostNvmeWearHigh

The drive has used 90 % of its rated writes. Plan its replacement with the
provider before it reaches 100 %, after which the vendor no longer guarantees it.

### HostDiskReallocatedSectorsGrowing

The disk keeps remapping bad sectors, an early sign of failure. Check the trend
with `sudo smartctl -A <device>` and plan a replacement if it keeps growing.

### HostRaidDegraded

A software RAID array lost redundancy. Read `cat /proc/mdstat` and
`sudo mdadm --detail /dev/<array>`; after the provider replaces the disk, add the
new one to the array and wait for the resync before any other maintenance.

### HostMemoryUncorrectableErrors

Memory returned an error it could not correct; a process may have read corrupted
data. Read `sudo journalctl -k | grep -i -E 'edac|mce'`, ask the provider to test
or replace the module, and check recent database writes after the repair.

### HostMemoryCorrectableErrorsHigh

ECC corrects errors, but many in a day usually precede a module failure. Ask the
provider to test the memory during the next maintenance window.

### HostTemperatureNearCritical

A sensor is close to the temperature at which the hardware throttles or shuts
down. Check `sensors` (lm-sensors) and the load, and report cooling problems to
the provider.

### HostBmcSensorCritical

The server's management controller reports a sensor past its critical threshold:
a stopped fan, a failed power supply, a voltage out of range or an overheating
part. Read `sudo ipmitool sensor | grep -v '| ok'` and `sudo ipmitool sel elist`
(the event log), confirm a fresh backup and ask the provider to intervene.

### HostBmcSensorWarning

A sensor has been past its non-critical threshold for two hours. Check it with
`sudo ipmitool sensor` and report a trend (rising temperature, slowing fan) to the
provider before it turns critical.

### HostBmcUnreadable

ipmitool no longer reads the BMC, so its sensors go unwatched. Run
`sudo ipmitool mc info`; if it hangs, ask the provider to reset the BMC (it does
not affect the running server), then check
`sudo journalctl -u swirl-cloud-smart-metrics.service -n 20`.

## Host security and maintenance

### SocForwardingFailing

Fluent Bit cannot deliver to the SOC receiver ([SOC forwarding](soc-forwarding.md)).
Read `kubectl -n host-agents logs daemonset/fluent-bit | grep -i syslog`: a TLS
error points to the receiver's certificate or the recorded CA
(`scripts/configure-soc-forwarding.py --show`), a timeout to the network path or
the receiver's allowlist of node addresses. Events wait in the disk buffer and
are sent once the receiver answers.

### SocForwardingDroppedEvents

Events were dropped after their retries ran out or the 512 MB buffer filled, so
the SOC misses them. Fix the delivery first (above), then tell the SOC which time
range to fill from Elasticsearch (Kibana, the same indices).

### LynisAuditFailed

Read `sudo journalctl -u swirl-cloud-lynis.service -n 50` and rerun with
`sudo systemctl start swirl-cloud-lynis.service`.

### LynisAuditMissing

No successful monthly audit for 35 days. Check
`systemctl list-timers swirl-cloud-lynis.timer`, reinstall it with
`scripts/configure-lynis-schedule.sh` and run an audit.

### AuditSealFailed

The nightly audit seal did not finish. Read
`sudo journalctl -u swirl-cloud-audit-seal.service -n 50`: an Elasticsearch
error needs Elasticsearch healthy, a Vault or key error is the same as for
[EvidencePackFailed](#evidencepackfailed), and "does not verify" means a sealed
day was changed or removed: run
`sudo python3 /usr/local/lib/swirl-cloud/source/scripts/audit-seal.py verify --allowed-signers /var/lib/swirl-cloud/evidence/allowed_signers`
to see which, and treat an unexplained change as an incident. Then start the
service again; it seals every missing day in order.

### AuditSealMissing

No day has been sealed for two days, so the audit records since are not yet
tamper-evident. Check `systemctl list-timers swirl-cloud-audit-seal.timer` and
rerun `scripts/configure-evidence-schedule.sh` if the timer is gone.

### EvidencePackFailed

The monthly evidence pack was not built or not signed. Read
`sudo journalctl -u swirl-cloud-evidence-pack.service -n 50`: "Vault is not
reachable or is sealed" needs Vault unsealed, "no signing key" needs
`scripts/configure-evidence-schedule.sh` rerun, and "does not verify" means the
key in Vault is not in `/var/lib/swirl-cloud/evidence/allowed_signers` (rerun the
same script, which adds it). Then run it again with
`sudo systemctl start swirl-cloud-evidence-pack.service`.

### EvidencePackMissing

No signed evidence pack for 35 days, so the month has no signed compliance
record. Check `systemctl list-timers swirl-cloud-evidence-pack.timer`, reinstall
it with `scripts/configure-evidence-schedule.sh --run-now`, and see
[monthly evidence packs](compliance-evidence.md#monthly-signed-packs).

### TrivyNewCriticalVulnerability

An image's critical vulnerabilities rose above its recent maximum, or a new image
has some. Check Grafana **Trivy Security Reports**, update when a fix exists and
record the decision in [vulnerability triage](../security.md#vulnerability-triage).
An accepted finding goes in `k8s/files/vulnerability-exceptions.yaml`, which keeps
it out of this alert until it expires; the alert fires again when an exception
expires on a finding still present. Application images are fixed in their own
repository.

### HostPackageScanFailing

The daily scan of a server's packages failed or has not finished for two days,
so new vulnerabilities in its packages, kernel or K3s go unseen; its last
findings stay tracked for three days. Read the scan's log on that server:
`kubectl -n host-agents logs -l app=host-package-scan --field-selector spec.nodeName=<node>`
(pick the pod on `node` with `kubectl -n host-agents get pods -o wide`). The
usual causes are the Trivy server (`kubectl -n trivy-system get pods -l
app.kubernetes.io/name=trivy-server`) or a pod that cannot start on that server.
Deleting the pod scans again at once.

### TrivyDatabaseStale

The Trivy server's vulnerability database was built more than three days ago,
so scans keep running without an error but miss everything published since.
The package scan reads the database's age once a day on every server, from the
server's `/version` answer. Look at the database the server holds and its log:

```bash
kubectl -n host-agents exec ds/host-package-scan -- wget -qO- http://trivy-service.trivy-system.svc.cluster.local:4954/version
kubectl -n trivy-system logs statefulset/trivy-server --tail=50
```

The server downloads the database from its registry (`ghcr.io` unless the
installation mirrors it); a refused or failing download shows in its log.
Restart it to download again: `kubectl -n trivy-system rollout restart statefulset/trivy-server`.
If scans work but no age is read (the alert fires with
`swirl_cloud_trivy_database_updated_timestamp_seconds` absent), the server's
answer changed shape: compare it with `database_updated` in
[host-package-scan.yaml](../../k8s/platform/host-package-scan.yaml).

### HostFirewallDisabled

UFW is inactive or INPUT is not default-deny, so listening ports may be public.
Check `sudo ufw status verbose`, rerun `scripts/configure-node-security.sh --apply`
(it re-enables and verifies UFW) and find out why it was disabled.

### HostIntrusionPreventionDown

Run `sudo systemctl status fail2ban crowdsec crowdsec-firewall-bouncer`, restart
the stopped service and read its journal.

### HostIntrusionMetricsStale

Metrics are over 30 minutes old, so the two alerts above cannot fire. Check and
restart `swirl-cloud-intrusion-metrics.timer`.

### HostBruteForceWave

Confirm bans work (`sudo fail2ban-client status sshd`, `sudo cscli decisions list`)
and consider restricting SSH to the private interface with keys only.

### NodeRebootRequired

Updates installed over a week ago need a reboot. In a maintenance window, confirm
a fresh backup and Vault unseal access, drain the node on multi-node clusters,
reboot, then run `./install.sh --status`.

### HostMaintenanceServiceFailed

One of `swirl-cloud-k3s-backup.service`, `swirl-cloud-k3s-backup-verify.service`,
`swirl-cloud-vault-unseal.service` or `dailyaidecheck.service` (AIDE) failed. Read
`sudo journalctl -u <unit> -n 50` and rerun with `sudo systemctl start <unit>`. A
backup waits up to four hours for a verification holding the backup lock; rerun it
after that ends.

A failed verification means the weekly read-back of the off-node restic copy
failed, so off-node recovery is unproven. The journal names the cause:
`restic check` errors, a newest archive failing its SHA-256 or not a complete
`tar.gz`, an empty repository, or a backup holding the lock for over an hour.

1. Keep the local archives and confirm a fresh backup uploads:
   `sudo systemctl start swirl-cloud-k3s-backup.service`.
2. Rerun the verification; within one UTC week (Monday to Sunday) it checks the
   same data subset.
   `sudo env VERIFY_DATA_SUBSETS=1 /usr/local/sbin/swirl-cloud-k3s-backup-verify`
   checks all data.
3. If restic reports a lock while neither unit is active (`systemctl is-active`),
   clear the stale lock with
   `sudo bash -c 'set -a; source /etc/swirl-cloud/backup.env; restic unlock'` and
   rerun.

Otherwise see restic's
[troubleshooting guide](https://restic.readthedocs.io/en/stable/077_troubleshooting.html)
and [backups and recovery](../operations.md#backups-and-recovery).

### K3sRecoveryBackupMissing

No successful recovery archive for 36 hours. Read
`sudo journalctl -u swirl-cloud-k3s-backup.service -n 50`, fix the cause (space,
credentials, S3 target), then run **Maintenance → Run the recovery backup now** in
`./install.sh`.

### PostgresConnectionsNearLimit

The shared PostgreSQL has used more than 80 % of its connections (`max_connections`:
100, or 200 on the large sizing profile) for ten minutes. When it runs out, Keycloak cannot open one and sign-in stops for
everyone. Find who holds them:
`kubectl -n infra exec deploy/postgres -c postgres -- psql -U "$POSTGRES_USER" -d postgres -c "SELECT usename, datname, state, count(*) FROM pg_stat_activity GROUP BY 1,2,3 ORDER BY 4 DESC"`.
With HA PostgreSQL active, the alert names the CloudNativePG instance; run the
same query there with `kubectl -n infra exec <instance> -c postgres -- psql -d postgres -c "..."`.
An application role at its cap of 30 is leaking connections or needs a pooler;
ask its team to fix it, and end its idle sessions with `pg_terminate_backend` if
it starves the platform. Slow statements (over 5 seconds) are in PostgreSQL's
log with the role and database, in Kibana on `kubernetes-logs-v2-*`; Grafana's
**Applications Namespace Overview** shows statement time per database
(`pg_stat_statements`, without query text).

### PostgresDumpMissing

The six-hourly `pg_dumpall` between nightly archives has not succeeded for eight
hours, so the PostgreSQL recovery point is longer than six hours. Read
`journalctl -u swirl-cloud-postgres-dump.service`: the usual causes are the
backup lock held by a long nightly run or verification (it waits up to four
hours), too little free space under `/var/backups/swirl-cloud/k3s` (see
NodeMaintenanceHeadroomLow), PostgreSQL not ready, or an unreachable off-node
repository. Run `sudo systemctl start swirl-cloud-postgres-dump.service` after
fixing the cause, and check that `/var/backups/swirl-cloud/k3s/postgres/` has a
new dump.

### K3sBackupVerificationMissing

The weekly read-back of the off-node restic repository has not succeeded for
eight days, so a damaged or unreadable repository would go unnoticed. Check
`systemctl list-timers swirl-cloud-k3s-backup-verify.timer` and
`sudo journalctl -u swirl-cloud-k3s-backup-verify.service -n 50`, then run it now:
`sudo systemctl start swirl-cloud-k3s-backup-verify.service`. Reinstall the timer
with `./scripts/configure-k3s-backups.sh` if it is missing. After the off-node
target was removed on purpose, delete
`/var/lib/node_exporter/textfile_collector/swirl_cloud_unit_swirl_cloud_k3s_backup_verify_service.prom`
([backups and recovery](../operations.md#backups-and-recovery)).

### VaultUnsealTimerStopped

The unseal service has not run for 15 minutes, so Vault would stay sealed after a
restart. Restart `swirl-cloud-vault-unseal.timer`; see [VaultSealed](#vaultsealed).

## Security detection

The `security-detection` job
([`security-detection.yaml`](../../k8s/platform/security-detection.yaml)) posts
these to Alertmanager every five minutes; each stays active 30 minutes after its
evidence was last seen. See [security detection](security-detection.md).

### IdentityBruteForceThenSuccess

At least five failed logins in 15 minutes, then a sign-in. Contact the owner
through another channel; filter `identity-audit-*` on `keycloak.username` in
Kibana for the logins and sources. If it was not the owner, disable the user, end
their sessions (**Users → Sessions → Sign out**), reset the password and review
the session.

### KubernetesRBACChangedOutsideGitOps

Someone other than Argo CD or K3s changed a Role, ClusterRole or binding. Filter
`kubernetes-audit-*` on `user.username` and `objectRef.resource : *bindings`.
Back-port an intended change to Git; otherwise revert it and rotate the identity's
credentials. Installer reruns by `system:admin` also fire this alert.

### KubernetesSecretReadByNewIdentity

An identity read Secrets it had not read in the previous week. Check its reads in
`kubernetes-audit-*` (`objectRef.name`, `sourceIPs`) against recent deployments or
onboarding. If unexpected, revoke the identity (ServiceAccount token or binding)
and rotate the Secrets it read.

### EmergencyAccountUsed

Someone signed in with Keycloak's bootstrap administrator through a browser or
another client than `admin-cli`. It bypasses single sign-on and just-in-time
grants. Find who used it and why (Keycloak's master realm events show the
address); if nobody can explain it, treat it as an incident, rotate the password
(`scripts/rotate-local-admin-passwords.sh`) and review the admin events since.

With `user=vault-root-token`, Vault's root token was used from outside the Vault
pod (the description names the address and paths; the Traefik pod's address
means through the public Vault host). Vault's audit log
(`kubectl -n infra logs vault-0 | grep '"display_name":"root"'`, or Kibana on
`kubernetes-logs-v2-*`) shows every request. If nobody can explain it, treat it as
an incident: generate a new root token, revoke the old one, replace
`/var/lib/swirl-cloud/vault-bootstrap-token` on every control plane
(`scripts/sync-vault-recovery.sh`) and export a new recovery kit.

With `user=gitlab-root`, someone signed in to GitLab's web interface as `root`
(the description names the address). Find who; if nobody can explain it, change
the password (`scripts/rotate-local-admin-passwords.sh`) and review GitLab's admin
area and audit log since (Kibana, `kubernetes-logs-v2-*`, container
`gitlab-audit-log`).

With `user=grafana-admin`, `portainer-admin`, `sonarqube-admin`, or
`argocd-admin`, someone signed in through Traefik using a service's local login
endpoint instead of Keycloak single sign-on (the description names the client
address). Platform scripts talk to these services via `kubectl port-forward` or
`exec`, not through Traefik. Confirm who used the break-glass account and why;
if nobody can explain it, rotate the local administrator password
(`scripts/rotate-local-admin-passwords.sh`), inspect Traefik access logs
(`kubernetes-logs-v2-*`, container `traefik`) and review changes made in that
service since the sign-in.

### NewPlatformAdministrator

A user joined `platform-admins` in the platform realm or got `admin` in the master
realm; the alert lasts a day. If the grant was not approved, remove it, end the
user's sessions and check Keycloak admin events for who granted it.

### TimedAccessEndingSoon

A time-limited role or guest account ends within a week (labels `user`,
`access`, `ends`, and `sponsor`: the guest's sponsor or the role's approver).
Nothing needs doing if it should end. To keep it, the sponsor or approver asks
for a new grant after the old one ends, or revokes it and grants again now
(`./install.sh --admin-access`, [access with an end date](../security.md#access-with-an-end-date)).
Each grant warns once.

### HostSSHBruteForceThenSuccess

An address failed SSH logins at least five times, then signed in. Contact the
account's owner through another channel. On the host, read
`sudo journalctl -t sshd-session -t sshd --since -1h` and `last -n 20`. If it was
not the owner, remove the key or lock the account, kill its sessions
(`sudo pkill -KILL -u <user>`), block the address and review what it ran
(`sudo journalctl _UID=<uid>`).

### WebProbingFromOneClient

One address forwarded by Cloudflare got at least 100 client errors (4xx) on 30 or
more paths of the public sites in 15 minutes: usually a scanner trying known
paths, sometimes a broken client. In Kibana, filter `kubernetes-logs-v2-*` on
`kubernetes.container_name: traefik` and the address in `request_Cf-Connecting-Ip`
to see the paths and user agent. Check that no request to that address got a
2xx on a path it should not reach. A host ban would not help (requests arrive
through Cloudflare): block a scanner with a Cloudflare WAF custom rule on the
address, or its network. Clients without a forwarded address, such as the
platform's own probes, are not counted.

### HostSudoByNewUser

A user ran sudo for the first time in the recorded history; the alert lasts a day.
Confirm the account and its sudo rights (`sudo -l -U <user>`, `/etc/sudoers.d`).
If unexpected, remove the rights, lock the account and review its commands with
`sudo journalctl -t sudo --since -1d`.

### MalwareDetected

ClamAV answered `FOUND` for files an application sent, so it refused them
(labels `signature` and `sender`: the sending pod, or its address when no pod
held it in the last hour). Critical for a malware signature; a warning for a
refusal by policy (`Heuristics.*`, `PUA.*`: macros, password-protected files,
scan limits, see [what ClamAV refuses](application-onboarding.md#malware-scanning)).

1. Open Grafana's **ClamAV Malware Scanning** dashboard: **Refused files** lists
   each one with its time and sender.
2. Find who uploaded it in the application's log at that time (an application
   may log `Member <id> uploaded a document holding <name>: refused`).
3. For malware: treat the account as possibly compromised. Check what else it
   uploaded or sent before, contact its owner through another channel, and
   suspend it if nobody can explain the file.
4. For a policy refusal, nothing needs doing unless the same person keeps
   trying; the application told them why.
5. If a harmless file was refused by a signature, report the false positive with
   its name at <https://www.clamav.net/reports/fp>.

## Malware scanning

ClamAV ([`clamav.yaml`](../../k8s/platform/clamav.yaml)): two replicas in `infra`,
each with its signatures on its own volume. Applications refuse every file they
would scan while no replica can answer. `kubectl -n infra get pods -l app=clamav`
shows the replicas; each has the containers `clamd`, `freshclam` and `exporter`.

### ClamAVUnavailable

No replica has been ready for five minutes, so applications refuse every file.
A replica is ready only once clamd answers with a complete, loaded signature set.

- `Init:` status: the `signatures` init container has no complete set. It
  copies the set the image carries onto a new volume, so read
  `kubectl -n infra logs clamav-0 -c signatures` for a copy error (a full
  volume) or an image without databases (a `_base` tag).
- `Running` but not ready: `kubectl -n infra logs clamav-0 -c clamd`. An
  `OOMKilled` restart means the signatures and scans need more memory than the
  container limit.
- `Pending`: the volume did not attach (`kubectl -n infra describe pod
  clamav-0`, Longhorn) or the node lacks the memory requested.

### ClamAVTestScanFailing

A replica's exporter has not seen clamd detect the EICAR test file for ten
minutes, so its answers cannot be trusted. Read
`kubectl -n infra logs clamav-0 -c exporter` (the answer clamd gave) and the
`clamd` logs. If clamd answers but finds nothing, delete the pod so it starts
again from its volume's signatures; if the exporter logs nothing at all, it is
stuck and its liveness probe restarts it.

### ClamAVSignaturesOutdated

A replica scans with daily signatures published more than two days ago, so
recent malware passes. Read `kubectl -n infra logs clamav-0 -c freshclam`:

- `429` or `403` and a cool-down date: the mirror refuses the node's address,
  usually after repeated whole downloads. freshclam waits out the cool-down by
  itself; restarting the pod does not help and can extend the block. A newer
  image (its tag in [`clamav.yaml`](../../k8s/platform/clamav.yaml)) carries a
  newer set, which a restarted replica takes at start.
- DNS or connection errors: the node's outbound access.
- No space: `kubectl -n infra exec clamav-0 -c freshclam -- df -h /var/lib/clamav`.

The other replica's age on the dashboard tells whether the mirror or this pod is
at fault.

### ClamAVSignaturesStale

The same, past four days. Fix the update as for
[ClamAVSignaturesOutdated](#clamavsignaturesoutdated); if the mirror stays
unreachable, decide with the applications' owners whether to keep accepting
files.

### ClamAVScanQueueBacklog

Files have waited for a free clamd thread for fifteen minutes, so uploads slow
down and may time out. Check the **Threads and queue** and **Scans by result**
panels for a burst from one sender, and the replicas' CPU. Raise `MaxThreads`
in [`clamd.conf`](../../k8s/files/clamav/clamd.conf) (with the container's
memory) or the replicas if the load is lasting.

## Ingress and monitoring

### IngressServiceErrorRateHigh

Over 5 % of a service's requests returned 5xx for 15 minutes. Check Grafana
**Ingress Traffic**, then its pods and logs; roll back a recent release.

### RegistryApiUnavailable

The registry API stopped answering as a registry for ten minutes: an anonymous
`GET /v2/` must return `401` with `Docker-Distribution-Api-Version: registry/2.0`.
The `instance` label says which path failed. Through
`https://registry.<domain>/v2/` alone, the edge is answering instead: compare
`curl -sI https://registry.<domain>/v2/` with the Cloudflare bot exceptions in
[Cloudflare configuration](../dns.md#cloudflare) and
[Registry push or pull fails](../operations.md#registry-push-or-pull-fails-from-outside-the-cluster).
Inside the cluster as well, GitLab's registry is down: check the `gitlab` pod and
`kubectl -n infra exec deploy/gitlab -- gitlab-ctl status registry`. The probe
proves the API answers; it does not push or pull an image.

### RegistryPushPullProbeFailing

The scheduled synthetic OCI push/pull/delete probe (`scripts/lib/registry_push_probe.py`)
failed for 15 minutes. Check:

1. `gitlab-data` PVC free space and Longhorn volume health (`kubectl -n infra get pvc gitlab-data`).
2. Whether the dedicated push-scoped registry probe token expired or was revoked in GitLab/Vault.
3. Registry logs in Kibana or `kubectl -n infra logs deploy/gitlab` for `401`/`403`/`500` during blob upload or manifest `PUT`/`DELETE`.

### KafkaEnvironmentPartitionsHigh

An application environment's topics (`<application>.<environment>.*`) hold more
than 100 partitions on the shared brokers. List them with
`kubectl -n infra exec kafka-0 -- kafka-topics --bootstrap-server localhost:9092 --describe --topic '<prefix>.*'`
and ask the application's owner to merge topics or lower their partition counts;
a topic's partitions cannot be reduced, only recreated. Raise the ceiling in the
rule only after checking the brokers' memory.

### KafkaEnvironmentRetentionExceeded

One or more managed Kafka topics under `<application>.<environment>.*` have an
unbounded (`-1`) or excessive `retention.ms` or `retention.bytes` compared with
their environment ceiling (`int`: 24h / 512 MiB, `uat`: 72h / 2 GiB, `prod`:
7d / 10 GiB). Inspect offending topics with
`python3 scripts/enforce-datastore-guardrails.py --audit --json` and clamp them
to the ceiling with `--enforce-kafka-retention`.

### RedisEnvironmentMemoryHigh

An application environment's key prefix (`<application>:<environment>:*`)
exceeds its configured memory ceiling on the shared Redis instance (`int`:
64 MiB, `uat`: 128 MiB, `prod`: 512 MiB). Review large or non-expiring keys with
`MEMORY USAGE` under that prefix; add TTLs in the application or raise the
shared Redis capacity for production workloads rather than auto-evicting `prod`
keys.

### SignInProbeFailing

The probe account could not sign in twice in a row on the tool in `target`, so
people signing in there probably fail too. Its logs name the step:
`kubectl -n infra logs deploy/signin-probe --since=30m`.

- Any step with `HTTP 403` and a challenge page: the edge is challenging the
  probe as a bot. It reaches Keycloak and OAuth2 Proxy through the public
  addresses with the user agent `swirl-cloud-signin-probe`; allow it as for the
  registry probe in [Cloudflare configuration](../dns.md#cloudflare). Vault's
  public host is behind Cloudflare Access, so the probe calls Vault's API on its
  cluster address (`VAULT_ADDR`) instead.
- `start` or `authorization`: the tool did not send the probe to Keycloak. For
  `oauth2-proxy`, check the `oauth2-proxy` pods; for `vault`, that Vault is
  unsealed and its OIDC sign-in is configured (`scripts/configure-vault.sh`).
  `Vault answered HTTP 302` with a `cloudflareaccess.com` location means the
  probe is calling Vault's public host: check `VAULT_ADDR` in
  `k8s/platform/signin-probe.yaml`.
- `login page`: Keycloak's login page does not load or changed; check the
  `keycloak` pod and the sign-in theme.
- `sign-in`: the password was refused, the account is locked, or Keycloak asks
  for an action (terms, profile). Sync `swirl-cloud` in Argo CD: the
  `signin-probe-account` job resets the account. If it keeps failing, look at
  the account's required actions in the Keycloak console.
- `callback`: the tool could not exchange the code, usually a client secret
  that differs between Keycloak and the tool. Rerun the Keycloak reconcile
  (sync `swirl-cloud`) and compare the client's secret with the tool's.

### SignInProbeStale

The sign-in probe has reported nothing for 15 minutes, so a broken sign-in
would go unseen. Check the `signin-probe` pod in `infra` (`kubectl -n infra
describe deploy/signin-probe`) and that its `signin-probe-credentials` Secret
exists: External Secrets generates it on the first sync.

### SignInProbeUnexpectedAccess

A tool gave the sign-in probe account, which belongs to no group, a session with
access (today only Vault can tell: it issued a token). The probe revoked the
token. Check the tool's role bindings, here Vault's OIDC role `platform-admin`
and its `bound_claims`, before anyone else signs in with the same gap.

### PageProbeFailing

The page behind the address in `instance` has been empty, cut off or an error
for ten minutes, although the address may still answer the availability probes
(a sign-in redirect at the edge counts as available there). The probe's logs
give the reason: `kubectl -n infra logs deploy/page-probe --since=30m`.

- `the connection closed before the whole answer arrived`: the service, or a
  helper in front of it, announces more than it sends. Vault 2.2 did this to
  its interface (see `k8s/platform/vault-ui-theme.yaml`). Compare the service's
  own answer with the one through Traefik.
- `an empty page` or `the page stops before its end`: the page arrives but is
  not whole; check the service's pod and anything that rewrites its pages.
- `HTTP 5xx`, `connection failed` or `timed out`: the service is down or
  restarting; check its pod and the Traefik route.
- `the page-probe-backend annotation is not service:port`: fix the Ingress.

The probe enters through Traefik inside the cluster, so the edge is not in its
path: an edge fault shows on the availability probes instead.

### PageProbeBlind

Every page of the host is behind a sign-in the probe cannot pass, so a broken
page there would go unseen. On one Ingress of the host, name a page that loads
without a session:

- `swirl-cloud.io/page-probe-backend: "service:port"`, a Service in the
  Ingress's namespace, read directly when the sign-in is at Traefik. The
  service's network policy must admit the `page-probe` pod of `infra`.
- `swirl-cloud.io/page-probe-path: "/login"`, one or more paths separated by
  commas, for a tool that signs in by itself but still serves its login page.

`swirl-cloud.io/page-probe: "off"` leaves the Ingress out, for a service that
must answer nothing but Traefik (Longhorn's interface is the only one).

### PageProbeStale

The page probe has reported nothing for 15 minutes. Check the `page-probe` pod
in `infra` (`kubectl -n infra describe deploy/page-probe`) and the
`page-probes` targets in Prometheus.

### PrometheusTargetDown

Its alerts cannot fire. Check the pod or exporter
(`kubectl get pods -A -o wide | grep <instance>`) and the network policies between
`infra` and its namespace.

### AlertNotificationsFailing

All notifications through `email` or `webhook` failed in the last hour; read
`kubectl -n infra logs deploy/alertmanager | grep -i notify`. For `email` (revoked
key, changed password, sending limit), rerun `scripts/configure-platform-mail.py`;
it checks the login and sender before storing anything
([platform mail](platform-mail.md#troubleshooting)). For `webhook`, check GitLab
is up and its alert integration token matches Vault `infra/monitoring`.

## Service levels

### CIJobsQueueingLong

Over six hours, one CI job in ten waited over ten minutes for a runner. Check
`gitlab_runner_concurrent` and the queue on Grafana **Service Levels** (the shared
runner runs one job at a time by default). Raise `concurrent` and per-job limits
within **Capacity Planning** (TODO §26), or add a runner on another server.

### SLOAvailabilityBudgetBurnFast

Over 7.2 % of probes failed in the last hour and still fail; the month's 0.5 %
budget lasts about two days at this rate. `curl -sSI https://<host>/` shows the
status or TLS error. A 5xx points at the service
([KubernetesDeploymentUnavailable](#kubernetesdeploymentunavailable)), a
Cloudflare 52x at Traefik or the origin, a TLS error at the certificate
([TLSCertificateExpiryCritical](#tlscertificateexpirycritical)). Roll back a
causing release, then record the incident.

### SLOAvailabilityBudgetBurnSlow

Over 3 % of probes failed in six hours and still fail; the budget lasts about
five days. Fix intermittent failures (restarts, OOM kills, a flapping dependency)
seen on **Service Levels**.

## Compliance

### ComplianceControlRegressed

A control is failing or lost evidence compared with its six-hour median.
`./install.sh --compliance` shows the changed check; follow its runbook (for
example [HostFirewallDisabled](#hostfirewalldisabled) or
[K3sRecoveryBackupMissing](#k3srecoverybackupmissing)). See
[compliance evidence](compliance-evidence.md).

### ComplianceCheckFailing

A check has not passed for three hours and failed within the last hour. It
takes over from the drift alert above, which falls silent once the median has
caught up, and fires until the check passes again.
`./install.sh --compliance` shows what the check reads (its `failing` selector in
`k8s/files/compliance-controls.yaml`). Fix the control, not the check: for
example reboot after updates ([NodeRebootRequired](#noderebootrequired)), update
or record an exception for a critical image
([TrivyNewCriticalVulnerability](#trivynewcriticalvulnerability)), or read AIDE's
weekly report and exclude a cause only once it is understood
([host security](../security.md)).

### ComplianceCheckWithoutEvidence

A check has not passed for a day and the metric it reads (its `present`
selector) has been missing for the last hour, either since installation or after
its exporter, timer or scan stopped. Find which with `./install.sh --compliance`,
then make the evidence appear: start the job or timer that writes it (AIDE and
the restore check run weekly and Lynis monthly, so run them once after
installation), and check the exporter's target in Prometheus
([PrometheusTargetDown](#prometheustargetdown)).

### MailRelayDown

The in-cluster Postfix submission listener (`infra/mail-relay`, port 587) has been
unreachable from its own metrics probe for five minutes. Check
`kubectl -n infra logs deploy/mail-relay --tail=100` and confirm Vault `infra/smtp`
has `PLATFORM_MAIL_ENABLED=true` and valid upstream credentials (`Secret/platform-mail`).

### MailRelayDeferredQueueBacklog

Postfix has held one or more outbound application emails in the `deferred` queue for
more than fifteen minutes. Inspect `kubectl -n infra exec deploy/mail-relay -- postqueue -p`
and `kubectl -n infra logs deploy/mail-relay --tail=100` for upstream SMTP rejections,
DNS errors, or rate limiting, then flush once resolved (`postqueue -f`).

### CloudControlPlaneDriftDetected

The scheduled drift sweep inside `infra/cloud-control-plane` has detected a mismatch
between desired running resources in the control-plane database and live objects
observed by the driver (`swirl_cloud_cp_drift_in_sync == 0`) for more than fifteen
minutes. Query `GET /v1/drift/status` (or open **Approvals & Drift** in the Cloud
Console) to identify missing or orphaned tenant objects, verify whether an operator
deleted a workload manually or a tenant CRD is degraded, and re-reconcile or clean up
the orphaned resource.

### CloudControlPlaneStuckJobs

One or more durable provisioning jobs in `infra/cloud-control-plane` have stayed
failed or past their worker lease (`swirl_cloud_cp_stuck_jobs > 0`) for more than
fifteen minutes. Inspect `GET /v1/projects/<org>/<project>/operations`, check
`kubectl -n infra logs deploy/cloud-control-plane --tail=100` and
`GET /v1/driver/capabilities`, fix any underlying operator or quota error, and trigger
reconciliation (`POST /v1/projects/<org>/<project>/reconcile`).

### GarageS3Unavailable

StatefulSet `infra/garage` has zero ready replicas for more than five minutes. Check
`kubectl -n infra describe pod garage-0`, `kubectl -n infra logs garage-0 --tail=100`,
Longhorn volume attachment for `meta-garage-0` and `data-garage-0`, and Vault secret
sync for `ExternalSecret/garage-credentials`.

### IaaSOperatorUnavailable

One of the installed IaaS/DBaaS/Managed-Kubernetes operators (`cnpg-system`, `kubevirt`,
`cdi`, `kamaji-system`, `capi-system`, `clickhouse-system`, `kueue-system`, or
`metallb-system`) has zero available replicas for more than ten minutes. Inspect
`kubectl -n <namespace> get pods,events`, check pod logs for OOMKills or admission
denials, and reconcile the operator with `scripts/reconcile-iaas-substrate.sh <component>`.

### KamajiEtcdUnhealthy

StatefulSet `kamaji-system/etcd` has lost quorum (`readyReplicas <= replicas / 2`) for
more than five minutes. Inspect `kubectl -n kamaji-system get pods,pvc` and pod logs
for `etcd-0..2`, verify Longhorn volume health and TLS secret `kamaji-system/etcd-certs`,
and restore from the latest Longhorn backup if a member's data directory is corrupted.

## Related Guides

- [Operations](../operations.md)
- [Security](../security.md)
- [Compliance evidence](compliance-evidence.md)
