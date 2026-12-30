---
title: Move an installation to new servers
description: "Move Swirl Cloud to new hardware or another provider: plan, freeze the old server, restore from off-node backups, switch DNS, verify and keep a way back."
order: 1
updated: 2026-12-06
---

Use this page when a Swirl Cloud installation must leave its current server: new hardware, a bigger machine or another hosting provider. The installation keeps its domain, accounts, repositories, secrets and data; only the machines change. You plan the move, rehearse it on a disposable server and carry it out in an announced maintenance window, and the old server stays untouched until the new one is verified, so you always have a way back.

## Choose your path

Swirl Cloud documents two ways to reach new servers:

| | Restore onto new servers | Add new servers |
| --- | --- | --- |
| How it works | Rebuild the installation on the new server from its encrypted off-node backups, then point DNS at it. | Join the new servers to the running cluster and move workloads and storage copies onto them. |
| Use it when | You replace all the hardware or change provider. | You keep the current server and grow onto new ones on the same private network. |
| The old server | Frozen as your way back, then erased. | Stays in the cluster as a control plane. |

The enrollment assistant adds servers; it does not remove them. Outside [high availability](../operations/high-availability.md), the first server also keeps public ingress (your DNS records point at its address) and the Vault unseal timer. To leave the old hardware completely, use the restore path.

## What moves, and how

| What | How it reaches the new server |
| --- | --- |
| Kubernetes cluster state: datastore, server token, encryption keys, configuration | The off-node snapshot of the server itself, taken after each nightly backup, and the nightly archive |
| Installer input file and secret files, Vault unseal key and bootstrap token | The server snapshot (home directories and `/var/lib/swirl-cloud`), and your recovery kit |
| Volumes: databases, Vault, GitLab, Odoo files, application volumes | Longhorn's volume backups, restored under their previous names |
| PostgreSQL and MongoDB | Their volumes; if a database does not start cleanly, the `pg_dumpall` and `mongodump` copies in the nightly archive (PostgreSQL is also dumped every six hours) |
| Vault secrets | Its volume; a Raft snapshot in the nightly archive as a fallback |
| GitLab: repositories, issues, merge requests, CI settings, packages | The `gitlab-data` volume; GitLab's native backup and its `/etc/gitlab` in the nightly archive as a fallback |
| Container registry and CI artifacts | The `gitlab-data` volume only; images can also be rebuilt from their release tags |
| Public DNS | Updated at the end of the move ([phase 4](#phase-4-switch-dns)) |
| Caches | The runner cache, Trivy's database and ClamAV's signatures are left out of backups and start empty |

Logs, metrics, Kafka topics and the Redis cache have no consistent copy in the archive: treat them as rebuildable.

## Before you start

- **Off-node backups are on.** The restore path needs them: the server snapshot and the volume backups exist only when an S3-compatible bucket or an NFS version 3 export is configured (see [backups and restore](../operations/backups-and-restore.md)). `./install.sh --status` must show **Nightly backup** as `PASS`, and the weekly read-back verification must have succeeded.
- **Your recovery kit is exported and verified.** It holds the Vault unseal key and root token, the Kubernetes server token and encryption state, and the backup repository's password and S3 keys. Without that password nothing restores. Export it with `scripts/export-recovery-kit.sh --separate-archives`, check it with `scripts/export-recovery-kit.sh --verify FILE`, and keep it away from both servers.
- **The new server is ready.** It runs the same Ubuntu LTS release as the old one on x86_64, has at least the old server's CPU, memory and disk plus 30 GiB free for backups and maintenance, and you have console access at the provider (see [requirements](../getting-started/requirements.md)).
- **The backup storage admits it.** An NFS export admits servers by address, so add the new server's address to the provider's access list. S3 storage needs only the keys.
- **The identity stays the same.** Keep the public domain, organization slug, Keycloak realm and GitLab group and repository paths. Renaming any of them is a separate migration, not part of a move.
- **You have a Cloudflare User API token** for your zone, to switch DNS at the end.
- **You have rehearsed it.** Run phase 3 and the checks of phase 5 once on a disposable server from the latest backup, without touching DNS, and time each step. Skip the next-morning backup check and the new recovery kit: both write to your backup storage. Swirl Cloud does not promise a duration: it depends on how much data your backups hold and how fast your backup storage reads back. Keep the rehearsal server from writing to your backup storage: stop its restored backup timers as soon as `/etc` is back, turn off Longhorn's daily backup job (`swirl-cloud-daily-backup`) there, and shut it down when you are done.

## Path 1: restore onto new servers

> **Warning:** This restore path has not been rehearsed end to end yet. Rehearse it yourself on a disposable server before you rely on it.

### Phase 1: prepare

1. Install the new server with the same Ubuntu release and a disk layout that suits its hardware. The server snapshot keeps the old layout (`disks.json`, `mdstat.txt`) for reference. Install `restic`, plus `nfs-common` for an NFS export.
2. Announce the window by email to everyone who uses the platform (and on the portal, if you turned notices on there):

   ```bash
   ./install.sh --notice add --service '*' --from 2027-01-16T20:00 --until 2027-01-17T02:00 \
     --en "The platform moves to new servers: every service is unavailable." --email
   ```

   Times without a zone are UTC. `--email` needs the [platform mail relay](../using/email.md); `--fr` adds a French text.

### Phase 2: take the final backup and freeze the old server

Start once people have stopped working and running pipelines have finished.

1. On the old server, run the final backup: open `./install.sh` and choose **Maintenance → Run the recovery backup now**. It writes the archive, uploads it and backs up the server itself. Keep every service running for it: the backup copies some data, such as Odoo's files and declared application files, from inside the running containers. The menu does not take a PostgreSQL dump, so start a last one too: `sudo systemctl start swirl-cloud-postgres-dump.service`.
2. Check that it completed: `./install.sh --status` shows **Nightly backup** as `PASS`. A part that fails is listed at the end of the archive's `RESTORE.txt` and fails the run; fix the cause and run it again.
3. In the Longhorn UI (`https://longhorn.example.com`), create a fresh backup of every volume, so the restore does not fall back to the scheduled one from earlier in the day ([Longhorn documentation](https://longhorn.io/docs/)). Wait until each backup is complete.
4. Freeze the old server so nothing writes again: turn off automatic sync on every Argo CD Application (the platform's `swirl-cloud` in `infra` and each application's), then scale the platform and application workloads to zero. Leave the server, its Kubernetes datastore and its volumes otherwise as they are: this frozen copy is your way back.
5. Stop its backup timers, so nothing newer than your final backup reaches the backup repository. List them with `systemctl list-timers 'swirl-cloud-*'`, then stop and disable the nightly backup, its weekly verification and `swirl-cloud-postgres-dump.timer` with `sudo systemctl disable --now`.

### Phase 3: rebuild on the new server

Run steps 1 to 9 as root (`sudo -i`) on the new server.

1. Point restic at the backup repository. For an NFS export:

   ```bash
   mkdir -p /mnt/backup
   mount -t nfs -o vers=3,nolock HOST:/PATH /mnt/backup
   export RESTIC_REPOSITORY=/mnt/backup/swirl-cloud/restic
   read -rsp 'Backup repository password: ' RESTIC_PASSWORD; echo; export RESTIC_PASSWORD
   restic snapshots
   ```

   For S3, set `RESTIC_REPOSITORY` and the S3 keys from your recovery kit instead ([restic documentation](https://restic.readthedocs.io/)). The newest snapshots must carry the time of your final backup: the server snapshot (tag `swirl-cloud-host`), the platform archive and the PostgreSQL dumps.
2. Restore the server's files into a separate folder:

   ```bash
   restic restore latest --tag swirl-cloud-host --target /root/restore
   ```

3. Restore the newest platform archive as well: `restic snapshots` lists it beside the server snapshot. Restore it with `restic restore <id> --target /root/archive`, check the archive against its `.sha256` file, and extract it into a scratch folder. Later steps refer to its `RESTORE.txt`.
4. Copy back from `/root/restore`: `/home`, `/root`, `/usr/local`, `/opt`, `/var/spool/cron`, `/var/lib/swirl-cloud` (Vault's unseal key and bootstrap token) and the Kubernetes server state under `/var/lib/rancher/`. Copy `/etc` as well, except what belongs to the new disks and network: `fstab`, `mdadm/mdadm.conf` and `netplan`. Then reinstall with apt the packages listed in `packages-manual.txt`, which the snapshot keeps in its staging folder under `run/`, beside `disks.json`.
5. Before starting Kubernetes, review the restored configuration for node-specific settings that described the old server (private addresses, names, join settings), as the archive's `RESTORE.txt` advises. The cluster knows its server by the old host name, which came back with `/etc`.
6. Put the consistent copy of the datastore from the staging folder (`state.db`) in place of the Kubernetes server's database, then start the Kubernetes service with `systemctl`. A cluster on embedded etcd restores from its etcd snapshot instead, as `RESTORE.txt` describes. The Kubernetes binary, its service and its configuration came back with `/usr/local` and `/etc`.
7. Longhorn starts with every volume faulted, because replica files are never in a backup. Turn off Argo CD's automatic sync and scale the workloads down. The Longhorn UI's public address needs sign-in, which is not running yet, so open the UI through a port forward on the server, `kubectl -n longhorn-system port-forward svc/longhorn-frontend 8080:80`, and reach `http://localhost:8080` through an SSH tunnel. Then, for each volume, delete the faulted volume (never its claim) and in the Longhorn UI choose **Backup**, the volume, **Restore Latest Backup** with **Use Previous Name**, so its PersistentVolume binds again. The excluded caches are recreated empty.
8. Vault starts from its restored volume, and `swirl-cloud-vault-unseal.service` unseals it with the restored key. Scale the workloads back up and turn automatic sync back on.
9. If a database does not start cleanly from its volume, restore it from the archive you extracted in step 3, following its `RESTORE.txt` (PostgreSQL, MongoDB, the Odoo filestore, and GitLab's native backup after its `/etc/gitlab`, with the same GitLab image).
10. Leave the root shell (`exit`): the installer refuses to run as root. As your regular user, run `./install.sh --status` and fix every `FAIL`. Each problem ends with a `Next:` line naming the first command to run.

The steps above rebuild one server. For an installation with several servers, rebuild the first one this way, then add the other new servers with the [enrollment assistant](../installation/add-servers.md). This sequence is untested: rehearse it on disposable servers before you rely on it.

> **Note:** Without off-node volume backups, the nightly archive alone can still rebuild a cluster on a fresh server by following its `RESTORE.txt`, but only what the archive holds comes back. The registry, CI artifacts, Grafana dashboards made by users and undeclared application volumes stay behind.

### Phase 4: switch DNS

1. Point the platform's hostnames at the new server by rerunning the Cloudflare configurator on it:

   ```bash
   ./scripts/configure-cloudflare.sh --zone example.com
   ```

   It asks for your Cloudflare User API token (or reads `CLOUDFLARE_API_TOKEN`), discovers the new public IPv4 from the ingress controller and updates every proxied platform record, plus the unproxied administration hostname, to it. Pass `--origin-ip` when discovery fails. Behind a NAT router, forward TCP 80 and 443 to the server and pass the router's public IPv4.
2. Point the application hostnames at it. Each application owns its DNS records, and onboarding never overwrites a record that points elsewhere, so update each application's proxied A record in Cloudflare to the new address yourself. `kubectl get ingress -A` lists the hostnames.

The records are proxied, so visitors keep reaching Cloudflare; only the origin behind it changes ([Cloudflare documentation](https://developers.cloudflare.com/)).

### Phase 5: verify

- `./install.sh --status` passes: every node `Ready`, the `swirl-cloud` Application `Synced` and `Healthy`, every ExternalSecret ready, Vault unsealed, no faulted volume and every public endpoint answering.
- `./install.sh --plan --env-file ~/.config/swirl-cloud/install.env` shows no stage missing or drifted.
- Sign in at `https://cloud.example.com` and open each tool. Check the data itself, not only that pages load: the latest commits and issues in GitLab, the latest records in Odoo and in each application.
- Push and pull an image through `registry.example.com`, and run a pipeline.
- The next morning, `./install.sh --status` shows the new server's nightly backup as `PASS`.
- Export a new recovery kit on the new server and verify it.
- Remove the notice if it has not ended yet: `./install.sh --notice list`, then `./install.sh --notice remove ID`.

### Phase 6: retire the old server

Keep the old server frozen until the new one has run for some days and at least one of its nightly backups has passed. Then, on the old server:

```bash
sudo ./install.sh --wipe --plan   # lists the servers and what goes; changes nothing
sudo ./install.sh --wipe          # asks you to type the public domain, then erases
```

The wipe removes Kubernetes and every platform volume, database, key and setting, keeps the host's security baseline and writes an erasure record under `/root/swirl-cloud-erasure/`. It does not touch the off-node backups, which the new server now uses, nor Cloudflare or your provider account. Then remove the old server's address from the backup storage's access list, ask the provider to wipe or reinstall its disks if you need media sanitization, and cancel it.

## Path 2: add new servers to the running cluster

Use this path to grow onto new hardware while the current server stays in the cluster as a control plane. [Add servers](../installation/add-servers.md) explains every option.

1. Prepare the private network between the servers (OVHcloud vRack, Tailscale or a local LAN, one per cluster) and the new servers: Ubuntu, unique names and addresses, SSH keys, and root or passwordless sudo.
2. Take a fresh backup and a checkpoint of the volumes and deployed revisions:

   ```bash
   ./install.sh --checkpoint create --label "Add new servers" --hours 72
   ```

3. From the current server, add control planes so that their total stays odd:

   ```bash
   ./add-node.sh --role control-plane --mode remote --count 2
   ```

   Servers join one at a time and must become `Ready`. The first addition converts a single-server datastore to embedded etcd: it keeps a root-only backup of the datastore and server credentials, then restarts the first server's Kubernetes service. Do it inside a maintenance window.
4. Add workers: `./add-node.sh --role worker --mode remote --count 2`.
5. Move the workloads off the old server. Choose controller-only mode when the assistant offers it, or set it yourself together with the number of copies Longhorn keeps of each volume (`capacity`, `two-copies` or `three-copies`):

   ```bash
   ./scripts/reconcile-cluster-topology.sh --control-plane-schedulable false \
     --storage-profile two-copies --update-longhorn-helm
   ```

   Once the workers are `Ready`, control planes accept no new workloads, and outside high availability Longhorn moves the control planes' storage copies to the workers. Pods already running stay where they are until they restart: restart them in the window. Single-instance services such as GitLab, SonarQube and Odoo are unavailable while they start on another server. The one-off rebalancing job (`kubectl create -f k8s/addons/descheduler-run-job.yaml`) also spreads workloads.
6. Check `./install.sh --status`, and in Longhorn that each volume's healthy copies sit on different servers.
7. Adding servers replicates no shared service by itself. To survive the loss of a server, continue with [high availability](../operations/high-availability.md).

To replace an additional server later, add its replacement first, then drain the old one with `kubectl drain <node> --ignore-daemonsets --delete-emptydir-data`, check in Longhorn that every volume is healthy on other servers, and remove it from the cluster ([Kubernetes documentation](https://kubernetes.io/docs/)). Keep the control-plane count odd, with a majority always available. After a control-plane change, refresh the SSH access rules from a surviving control plane, using its own private address, and reconcile the Kubernetes API endpoint as [high availability](../operations/high-availability.md) describes:

```bash
./scripts/reconcile-control-plane-access.sh \
  --node-network-cidr <node-network-cidr> --control-plane-ip <private-address-of-this-server> \
  --ssh-user admin
```

Never reset etcd or reinstall a registered server. To finish a failed enrollment batch, rerun it with the same list of servers: members that already joined are verified and reused.

## Downtime to expect

- **Restore path:** every service and application is offline from the freeze (phase 2, step 4) until DNS points at the new server and the checks pass. The time is mostly the restore reading back from your backup storage; take it from your rehearsal and add a margin to the notice.
- **Add-servers path:** the platform keeps running while servers join. The Kubernetes API restarts when the datastore converts, and each single-instance service is unavailable while it restarts on another server.

## Roll back

- **Before the new server has taken writes** (DNS not switched yet, or switched but nobody has worked on it): shut the new server down; on the old server, scale the workloads back up and turn Argo CD's automatic sync back on (its unseal timer unseals Vault), enable its backup timers again, rerun `./scripts/configure-cloudflare.sh --zone example.com` there to point the platform's DNS back, and point the application records you changed in phase 4 back to the old address.
- **After the new server has taken writes:** the frozen copy lacks them. Never restart it as a rollback. Fix the problem forward on the new server, or plan a new, verified move back.
- **Add-servers path:** the checkpoint brings volumes and deployed revisions back (see [backups and restore](../operations/backups-and-restore.md)), and the datastore conversion keeps a backup of the previous datastore. Nothing is deleted automatically.

## Learn more

- [Add servers and turn on high availability](../installation/add-servers.md)
- [High availability](../operations/high-availability.md)
- [Backups and restore](../operations/backups-and-restore.md)
- [Bring your applications and data](bring-your-applications.md)
- [Installer and maintenance commands](../reference/commands.md)
- [Kubernetes documentation](https://kubernetes.io/docs/)
- [Longhorn documentation](https://longhorn.io/docs/)
- [restic documentation](https://restic.readthedocs.io/)
- [Cloudflare documentation](https://developers.cloudflare.com/)
- [Argo CD documentation](https://argo-cd.readthedocs.io/)
