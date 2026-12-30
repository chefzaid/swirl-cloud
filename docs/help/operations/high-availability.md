---
title: High availability
description: What a single server tolerates, what the high-availability profile adds across three servers, its prerequisites, how to turn it on and what it does not cover.
order: 5
updated: 2026-12-06
---

Swirl Cloud runs on one server by default and can grow into a high-availability (HA) profile that survives the loss of one server. This page explains what each mode tolerates, what you need before turning HA on, the order to turn it on, and its limits. Plan it as a maintenance project: it migrates the platform's databases.

## What a single server tolerates

On one server, Kubernetes restarts a crashed process or pod by itself. A reboot is orderly: the kubelet stops pods in priority order (CI jobs first, data stores, sign-in and system pods last), and Vault unseals itself afterwards through the host's unseal service. Security updates install automatically; a reboot waits for you.

The server itself is the limit: if it is lost, every service stops until you [restore it from backups](backups-and-restore.md#restore-the-whole-installation). Adding servers does not change that on its own: extra control planes or workers replicate no shared service until you turn on the HA profile.

## What the HA profile adds

The target is to survive one server failure while the remaining servers keep quorum and capacity.

<img src="../diagrams/topology.svg" alt="On one server, Cloudflare reaches a single server that runs everything; losing it stops services until a restore. With high availability, Cloudflare Tunnel reaches three or more control planes, each an etcd member, ingress and Vault voter, on a private network, with replicated PostgreSQL, Kafka, Redis and Longhorn volumes.">

| Component | In the HA profile |
| --- | --- |
| Kubernetes | Three or more control planes with an odd embedded etcd membership; a majority must stay up. `kubectl` and joining servers use a floating API endpoint (a virtual IP on vRack or LAN, a Tailscale Service on Tailscale). |
| Public ingress | Traefik on every control plane, each with an outbound Cloudflare Tunnel connector; public DNS points at the tunnel, so servers need no public web listener. |
| PostgreSQL | A CloudNativePG primary and two standbys on different servers; each commit waits for one synchronous standby. |
| Kafka | Three controllers and three brokers, three replicas per topic, at least two in sync for a write. |
| Vault | Three Raft voters on different control planes; recovery material on every control plane. |
| Redis | Three Redis/Sentinel servers behind redundant HAProxy endpoints; replication is asynchronous, so recent cache writes can be lost. |
| CoreDNS, External Secrets, Keycloak, Argo CD | Replicated across servers. Argo CD's application controller stays a single process that restarts elsewhere; running applications are unaffected while it does. |
| GitLab and its registry, SonarQube, Odoo and other single-writer tools | Not replicated: the service restarts with its volume on a surviving server, after an outage. |
| Your applications | Each repository owns its own replicas, placement and shared state. |

### Fencing for single-writer services

Longhorn does not stop a lost server from writing. In HA mode, Kubernetes therefore never force-detaches a volume on a timer: a single-writer service on an unreachable server waits rather than start a second writer. Optional **node fencing** automates the recovery when servers have a Redfish BMC: a job powers the unreachable server off, verifies it is off, then lets Kubernetes move its pods and volumes. Without a supported BMC (an SSH login or a hosting account is not enough), confirm by hand that the server is off and cannot restart before moving its workloads.

## Prerequisites

- At least **three Ready control planes** and three storage-eligible servers on the same private network (OVHcloud vRack, Tailscale or a trusted LAN). See [add servers](../installation/add-servers.md).
- Three control planes can also run applications and storage. If they should not (`CONTROL_PLANE_SCHEDULABLE=false`), add at least three workers.
- **Capacity to lose a server:** the remaining servers must carry the full load, builds and replica rebuilds included. Three Longhorn replicas of three database volumes make nine copies of each database. Grafana's **Capacity Planning** dashboard shows whether you can lose your largest server ([capacity](capacity-and-costs.md)).
- Administrator access through a surviving control plane, and `kubectl` through the API endpoint.
- A Cloudflare token that can also edit Cloudflare Tunnels.
- A maintenance window for the database moves and the switch to tunnel ingress, and a verified backup.

## Turn on high availability

Run each step from a control plane, in this order. Keep migration journals, dumps and values files in private folders outside Git.

1. **Add the servers** with `HIGH_AVAILABILITY_ENABLED` unset, and check they are all Ready:

   ```bash
   ./add-node.sh --role control-plane --mode remote --count 2
   ./add-node.sh --role worker --mode remote --count 3   # only if control planes stay unschedulable
   ```

2. **Move PostgreSQL** to CloudNativePG. Stop writers and pause Argo CD's automatic sync first; each database is dumped, restored into the new cluster and compared before the switch:

   ```bash
   export HIGH_AVAILABILITY_ENABLED=true
   STATE_DIR=/var/backups/swirl-cloud/postgres-ha-migration   # private, durable, outside Git
   sudo install -d -m 0700 -o "$(id -u)" -g "$(id -g)" "$STATE_DIR"
   python3 scripts/configure-postgres-ha.py prepare --state-dir "$STATE_DIR"
   python3 scripts/configure-postgres-ha.py migrate --state-dir "$STATE_DIR" --maintenance
   python3 scripts/configure-postgres-ha.py cutover --state-dir "$STATE_DIR" \
     --maintenance --desired-values /path/to/reviewed-platform-ha-values.yaml
   ```

   Before cutover, `abort` reconnects the original database. After cutover, never restart the old database as a rollback: it lacks the new commits.
3. **Move Kafka** with `scripts/configure-kafka-ha.py`: `prepare` (changes nothing, writes manifests to review), then `migrate --maintenance --backup-confirmed`, both with a private `--state-dir` and `--desired-values` from your rendered installation values, then `verify`, which needs neither. It is a one-way migration: upgrade Kafka to the pinned image first, back up its data, and stop producers and consumers. Afterwards producers must use `acks=all`: check each application before you start.
4. **Move Vault** to three voters, then copy its recovery material to every control plane:

   ```bash
   VAULT_HA_MIGRATE_EXISTING=true ./scripts/configure-vault-ha.sh --namespace infra --values "$VAULT_VALUES_FILE"
   HIGH_AVAILABILITY_ENABLED=true ./scripts/configure-vault.sh infra
   ./scripts/configure-vault-ha.sh --verify
   ./scripts/sync-vault-recovery.sh --all-control-planes --node-network-cidr <cidr> --control-plane-ip <this-server>
   ```

5. **Apply the HA profile.** Put the complete reviewed `postgresHa` and `kafkaHa` settings from the migrations in one values file, supply the Cloudflare inputs, then rerun the installer:

   ```bash
   export HIGH_AVAILABILITY_ENABLED=true
   export PLATFORM_HA_VALUES_FILE=/path/to/reviewed-platform-ha-values.yaml
   ./install-control-plane.sh --yes
   ```

   (Ansible reconciliation with `-e configure_cloudflare=true` does the same.) This moves public traffic to the tunnel once connectors are Ready on three control planes, and sets the storage safety policy, restarting each control plane in turn. Shared Redis starts empty; caches rebuild.
6. **Move each application to the tunnel**, then turn on its availability. Servers no longer accept public web traffic directly, so rerun `./add-repos.sh` for each application: its hostnames become proxied CNAME records to the tunnel. Then follow the application's own repository guide: replicas on separate servers, readiness probes and disruption budgets.

The mode is recorded in the cluster, so later installer, Ansible and enrollment runs keep it. They refuse an unfinished migration or an implicit downgrade.

## Verify before you rely on it

```bash
python3 scripts/verify-high-availability.py
python3 scripts/verify-high-availability.py --require-fencing   # also require fencing coverage
```

The check covers shared-service placement, quorum and storage copies; it does not test applications or power off anything. Then run a one-server failure drill, one failure at a time, including the original control plane and a current database leader: check `kubectl`, public sites, sign-in, database writes, Kafka and Vault, and registry push and pull through the tunnel. Restore full health before the next drill, and finish by restoring a backup into an isolated environment.

> **Warning:** The HA profiles, tunnel ingress and fencing have not yet been drill-tested on three independent servers. Run your own drill before you promise anyone higher availability.

## What HA does not cover

- **Site disasters:** all servers share Cloudflare, the private network and your identity, email and storage providers. HA is not disaster recovery.
- **Data loss:** replicas copy mistakes and deletions instantly. Keep [off-site backups](backups-and-restore.md) and test restores; PostgreSQL has no continuous WAL archiving.
- **Single-writer tools:** GitLab, SonarQube and Odoo still have an outage while they move.
- **Two failures at once**, or a failure while another server is down for maintenance.
- **Your applications**, until each one is made highly available.

## Learn more

- [Add servers and turn on high availability](../installation/add-servers.md)
- [Capacity, sizing and cost reporting](capacity-and-costs.md)
- [Backups and restore](backups-and-restore.md)
- [Kubernetes](https://kubernetes.io/docs/) · [Longhorn](https://longhorn.io/docs/) · [CloudNativePG](https://cloudnative-pg.io/docs/) · [Kafka](https://kafka.apache.org/documentation/) · [Cloudflare Tunnel](https://developers.cloudflare.com/)
