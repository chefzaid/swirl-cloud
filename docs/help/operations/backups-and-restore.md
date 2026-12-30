---
title: Backups and restore
description: What Swirl Cloud backs up, where and when, how to check your backups, and how to restore a service, a database or the whole installation.
order: 1
updated: 2026-12-06
---

Swirl Cloud backs itself up every night, and the platform database every six hours. This page explains what each backup holds, where it goes, how long it is kept, how to check it, and how to restore one service, one database or the whole installation. Read it after installation, not on the day you need it.

## What is backed up

The **nightly recovery archive** is one root-only `tar.gz` file with the cluster state and logical copies of the data stores; its `RESTORE.txt` lists what it holds and how to restore it. **Six-hourly PostgreSQL dumps** fill the gap between archives. With off-site storage, a **host snapshot** of the server and **daily volume backups** of every Longhorn volume are added.

| Data | How it is protected | Recovery point |
| --- | --- | --- |
| Kubernetes cluster state, server token, encryption keys and configuration | Nightly archive | Up to 24 h |
| Vault secrets | Raft snapshot in the nightly archive | Up to 24 h |
| PostgreSQL (Keycloak, SonarQube, Zammad, Vaultwarden, Odoo and application databases) | `pg_dumpall` in the nightly archive and every six hours | Up to 6 h |
| MongoDB, and Odoo's filestore (taken right after its database) | Nightly archive | Up to 24 h |
| GitLab: `/etc/gitlab`, version and image, plus its native backup (database, repositories, uploads, packages, LFS) | Nightly archive (`gitlab/`) | Up to 24 h |
| Application SQLite databases and files, declared by each application | Nightly archive | Up to 24 h |
| Audit and compliance evidence in Elasticsearch, volume and claim inventories | Nightly archive | Up to 24 h |
| The server: `/etc`, `/root`, `/home`, `/usr/local`, `/opt`, crontabs, Kubernetes server state, Vault's unseal key and token, package list, disk and address layout | Host snapshot, after the archive | Up to 24 h |
| Every Longhorn volume except excluded caches | Daily volume backup | Up to 24 h, crash-consistent |

An application declares its files on its Deployment with the annotations `swirl-cloud.io/backup-sqlite` and `swirl-cloud.io/backup-files` (comma-separated absolute paths).

**Not in the nightly archive:** container logs and API audit events (short retention by design), Prometheus metrics, Redis and Trivy reports (rebuildable), Kafka topics, GitLab CI artifacts, job logs and the container registry. Where these live on Longhorn volumes, only the daily volume backups copy them, and by default logs, metrics, CI artifacts and job logs are left out of those too: they are lost with the server. There is no point-in-time recovery for databases.

## Where backups go

<img src="../diagrams/backups.svg" alt="On your servers, a nightly recovery archive, six-hourly PostgreSQL dumps and a host snapshot go to off-site storage through restic, and daily volume backups go there through an encrypting gateway. Off-site storage is optional, and everything is encrypted before it leaves. A person keeps the recovery kit off the server.">

Archives are written root-only under `/var/backups/swirl-cloud/` on the control plane. Off-site storage is either an **S3-compatible bucket** or an **NFS version 3 export**. [restic](https://restic.readthedocs.io/) encrypts the archives, dumps and host files (AES-256) before they leave the server, in one repository. Longhorn writes the volume backups to the same storage through the **volume backup gateway**, a small service in the cluster that encrypts every file and file name (rclone crypt) with a key derived from the same backup password, into a `volume-backups/` folder. Restoring a volume works as usual in Longhorn, through the gateway. If you rebuild a cluster without its saved state, rerun the backup configuration with the same password before restoring volumes. Without the password, neither archives nor volume backups can be read ([rclone crypt](https://rclone.org/crypt/)).

Credentials are root-only in `/etc/swirl-cloud/backup.env`. An NFS export admits the server by its address and is mounted only while a backup or check runs. Use NFS rather than the FTP access some backup storage offers: reading back over FTP stalls.

> **Warning:** Keep the repository password off the server, in the [recovery kit](#keep-the-recovery-kit-off-the-server). Without it, nothing restores.

### Turn on off-site backups

Set these inputs in the setup hub or your input file, then rerun the installer (`./install.sh --env-file FILE`) or Ansible reconciliation. The run installs the timers and starts a backup.

| Input | Meaning |
| --- | --- |
| `CONFIGURE_OFFSITE_BACKUPS=true` | Turn on off-site storage. |
| `BACKUP_REPOSITORY_PASSWORD` | restic password, 16+ characters (`BACKUP_REPOSITORY_PASSWORD_MIN_LENGTH` lowers the floor to 12 as an accepted risk). |
| `BACKUP_STORAGE=s3` | With `BACKUP_S3_ENDPOINT` (HTTPS), `BACKUP_S3_BUCKET`, `BACKUP_S3_REGION`, `BACKUP_S3_ACCESS_KEY`, `BACKUP_S3_SECRET_KEY`. |
| `BACKUP_STORAGE=nfs` | With `BACKUP_NFS_EXPORT` (`host:/path`) and `BACKUP_NFS_PATH` (folder, default `swirl-cloud`). |
| `BACKUP_TIME` | Daily start, `HH:MM` and a time zone, such as `06:00 Europe/Paris`. |
| `LONGHORN_BACKUP_CRON` | Volume backup schedule, five-field cron in UTC. |
| `LONGHORN_BACKUP_EXCLUDE` | `namespace/claim` entries left out. By default the CI runner cache, Trivy's database and ClamAV's signatures, plus the log store (Elasticsearch), the metrics (Prometheus) and GitLab's CI artifacts and job logs, so that even a full backup of everything else stays under 30 minutes. |
| `BACKUP_KEEP_LOCAL=false` | Keep no archive on the server once its upload succeeds. |

## Schedule and retention

| Backup | When | Kept |
| --- | --- | --- |
| Nightly archive | `BACKUP_TIME` (default 02:15 UTC), plus one per installer run | Locally the newest 7; on a backup filesystem of 400 GiB or more also the newest of each of the last 14 days, 8 weeks and 12 months. Off-site: 7 daily, 5 weekly, 12 monthly, and the last of each year for 11 years. |
| PostgreSQL dumps | 02:45, 08:45, 14:45 and 20:45 UTC | The newest 8 (`POSTGRES_DUMP_KEEP`) off-site, and locally unless `BACKUP_KEEP_LOCAL=false`. |
| Host snapshot | Right after the archive | 7 daily, 5 weekly, 12 monthly. |
| Volume backups | `LONGHORN_BACKUP_CRON` (default 03:15 UTC); a full backup after every six incremental ones, so deleted data leaves them | 14 per volume. |
| Off-site verification | Wednesdays, 05:30 UTC | Reads a quarter of the stored data each week |

Before writing, the backup checks it will leave at least 15 % of the disk free (`BACKUP_MIN_FREE_PERCENT` in `backup.env`), because a full disk makes Kubernetes evict pods. When one part fails (GitLab's native backup, the evidence snapshot, an application copy), the archive still holds everything else, lists the missing part at the end of `RESTORE.txt`, and the run fails so the alerts fire.

The yearly snapshots serve long-term records such as the accounting kept in Odoo: restore one into a scratch folder (`restic restore <id> --target <dir>`) and open it with a scratch PostgreSQL and Odoo of the same major version. The off-site storage is not write-once: anyone holding the restic password can delete snapshots.

## Check your backups

- **Daily:** `./install.sh --status` shows a **Nightly backup** line. It fails when the last success is older than 26 hours (`--backup-max-age-hours`) or the last run failed. Its **First steps** section warns while the recovery kit was never exported or the archives have no off-site copy.
- **Weekly (off-site storage only):** the verification runs `restic check` on a quarter of the repository's data (the whole repository every four weeks), then streams the newest archive and checks its SHA-256 and `tar.gz` structure without writing it to disk. It proves the archive reads back; it is not a restore.
- **Alerts:** the recovery backup alert (no archive for 36 hours), `PostgresDumpMissing` (8 hours), `LonghornVolumeBackupStale` (36 hours), a missing weekly verification (8 days) and `HostMaintenanceServiceFailed`. See [alerts and incidents](alerts-and-incidents.md).

To run a backup now, open `./install.sh` and choose **Maintenance → Run the recovery backup now**; the same menu shows failed `swirl-cloud-*` units and their logs. To list the backup timers:

```bash
sudo systemctl list-timers 'swirl-cloud-*'
sudo systemctl start swirl-cloud-postgres-dump.service   # an extra PostgreSQL dump now
```

A successful run does not prove coverage: open an archive now and then and check that `RESTORE.txt` lists no missing part.

## Keep the recovery kit off the server

Only a person can keep a copy that survives the server. The recovery kit is one file, encrypted with your passphrase, holding the Vault unseal key and root token, the Kubernetes server token and secrets-encryption state, and the restic password and S3 keys.

1. On the control plane, export it with a passphrase of 16+ characters (or **Maintenance → Export the encrypted recovery kit** in `./install.sh`):

   ```bash
   scripts/export-recovery-kit.sh --separate-archives
   ```

2. Store the kit and its passphrase off the server, apart (for example an encrypted USB key and a password manager). Delete the copy in your home folder.
3. From the stored copy, check it matches every current key: `scripts/export-recovery-kit.sh --verify FILE`.
4. Next morning, `./install.sh --status` must show the nightly backup as `PASS`.

With `--separate-archives`, nightly archives leave out the Vault keys while they match the kit. Export a new kit after rotating Vault, Kubernetes or backup credentials, and verify it again every year.

## Restore a service

### Roll back a recent change

If you took a [checkpoint](../reference/commands.md#change-safely) before the change, revert the commit in Git (or `helm rollback` a platform release), then revert each volume: turn off Argo CD's automatic sync for the application, scale the workload to zero, attach the volume in maintenance mode in the Longhorn UI and **Revert** it to the checkpoint's snapshot. Detach it, scale back and turn sync on. Reverting discards everything written since the checkpoint.

### Restore a volume from its backup

To get files back, or to check a backup, restore it beside the live volume; nothing of the live one changes:

```bash
./install.sh --restore --only volume apps/shop-data --list                # the backups, newest first
./install.sh --restore --only volume apps/shop-data --from 20261207T05    # as apps/shop-data-restored-<time>
```

The command waits until the data is back (seconds for a small volume) and names the new claim. Mount it in a pod to compare or copy from, then delete the claim, which frees its space; the backup itself is never touched.

To put a damaged volume back in place:

1. If the volume is faulted, delete nothing yet: try to salvage a replica in the Longhorn UI (`https://longhorn.example.com`). When sign-in is down, open the UI through a port forward instead: `kubectl -n longhorn-system port-forward svc/longhorn-frontend 8080:80`, then `http://localhost:8080`.
2. Turn off Argo CD's automatic sync for the application and scale the workload that uses the claim to zero.
3. Delete the damaged Longhorn volume (never its claim), then in **Backup**, choose the volume and **Restore Latest Backup** with **Use Previous Name**, so its PersistentVolume binds again.
4. Scale the workload back up and turn sync on again.

Volume backups are crash-consistent: a database comes back as after a power cut. If it does not start cleanly, [restore its dump](#restore-a-database).

### Restore GitLab

GitLab restores need the same version and its secrets. From the archive's `gitlab/` folder:

1. Before GitLab starts against restored data, extract `etc-gitlab.tar` as root into its `gitlab-config` volume (mounted at `/etc/gitlab`) and run the exact image named in `version.txt`.
2. Copy `gitlab_backup.tar` to `/var/opt/gitlab/backups/<id>_gitlab_backup.tar` (owner `git`) in the GitLab container, then run there:

   ```bash
   gitlab-ctl stop puma
   gitlab-ctl stop sidekiq
   gitlab-backup restore BACKUP=<id>
   gitlab-ctl restart
   ```

`RESTORE.txt` gives the exact `<id>`. See the [GitLab backup documentation](https://docs.gitlab.com/).

### Restore application files

Application copies are under `application-data/apps/<namespace>/<deployment>/`, each named after its path with `/` as `_`. Scale the Deployment to zero, put each `.sqlite` file back at its path with no `-wal` or `-shm` file beside it, extract each `.tar` in the parent of its folder, then scale the Deployment back up.

## Restore a database

**PostgreSQL.** Every dump is a `pg_dumpall` of the whole server, roles and passwords included: the archive's `application-data/postgresql.sql.gz`, or a six-hourly `postgresql-<time>.sql.gz` in the `postgres/` folder beside the archives. To restore it into an empty server, pause Argo CD's automatic sync, scale Keycloak, SonarQube, Zammad, Vaultwarden, Odoo and the applications to zero, then load it as the administrator with statement logging off:

```bash
export KUBECTL_REMOTE_COMMAND_WEBSOCKETS=false   # large kubectl exec streams with stdin need it
gunzip -c postgresql-<time>.sql.gz | kubectl -n infra exec -i deploy/postgres -c postgres -- \
  sh -c 'PGOPTIONS="-c log_statement=none" psql -X -U "$POSTGRES_USER" -d postgres'
```

Errors for objects that already exist (the administrator role, the `keycloak` database) are expected; any other error needs attention. Check `psql -l`, scale the services back and resume sync.

**One PostgreSQL database**, with the others untouched, from a six-hourly dump on the server or off-site:

```bash
./install.sh --restore --only database --list            # the dumps, newest first
./install.sh --restore --only database shop               # beside the live one, as shop_restored_<time>
./install.sh --restore --only database shop --from 20261207T0815 --in-place
```

By default the database comes back beside the live one, to compare or copy from; drop it afterwards. `--in-place` asks you to type the name, closes the live database to new connections, ends its sessions and keeps it as `<name>_before_<time>`, then restores under the original name; to undo, rename the two. Stop the application first, or what it writes after the dump goes to the kept copy. The dump is streamed and never written to disk in clear; the command needs sudo. Restoring a small database takes seconds.

**Other stores**, from the nightly archive: MongoDB with [mongorestore](https://www.mongodb.com/docs/); Odoo's filestore (`application-data/odoo-filestore.tar.gz`) into `/var/lib/odoo`, after its database; Vault from its Raft snapshot with the original unseal key and token ([Vault documentation](https://developer.hashicorp.com/vault/docs)); the evidence snapshot as `RESTORE.txt` describes.

## Restore the whole installation

> **Warning:** This restore has not been rehearsed end to end yet. Rehearse it yourself on a disposable server (see [test your restores](#test-your-restores)) before you rely on it.

You need access to the backup storage (add the new server's address to the NFS access list), the repository password, and your copy of the Swirl Cloud installation files. Run steps 1 to 7 as root (`sudo -i`). In order:

1. Install the same Ubuntu release with the disk layout recorded in the host snapshot (`disks.json`, `mdstat.txt`), then install `restic` (and `nfs-common` for NFS).
2. Point restic at the repository: for S3, set `RESTIC_REPOSITORY` and the keys from the kit; for NFS, mount the export and set the repository folder:

   ```bash
   mkdir -p /mnt/backup
   mount -t nfs -o vers=3,nolock backup.example.com:/export /mnt/backup
   export RESTIC_REPOSITORY=/mnt/backup/swirl-cloud/restic
   read -rsp 'Backup repository password: ' RESTIC_PASSWORD; echo; export RESTIC_PASSWORD
   restic snapshots
   ```

3. Restore the host files apart, then copy them back:

   ```bash
   restic restore latest --tag swirl-cloud-host --target /root/restore
   ```

   Copy `/home`, `/root`, `/usr/local`, `/opt`, `/var/spool/cron`, `/var/lib/swirl-cloud` (Vault's unseal key and token) and the Kubernetes server state folder. Copy `/etc` except `fstab`, `mdadm/mdadm.conf` and `netplan` when the hardware changed. Reinstall the packages listed in `packages-manual.txt`.

   Restore the newest platform archive too (`restic restore <id> --target /root/archive`, with the `<id>` that `restic snapshots` lists), check it against its `.sha256` file and extract it into a scratch folder: the next steps refer to its `RESTORE.txt`.
4. Put the consistent datastore copy the snapshot staged under `run/` back as the server's datastore (for a multi-server cluster, `RESTORE.txt` describes restoring the first server from the etcd snapshot with its original token; that sequence is untested), then start the Kubernetes service. Its binary, unit and configuration came back with `/usr/local` and `/etc`.
5. Longhorn starts with its volumes faulted. Scale the workloads down and [restore each volume](#restore-a-volume-from-its-backup) under its previous name, through the port forward: sign-in is not running yet. Excluded cache volumes are recreated empty.
6. Vault starts from its restored volume and `swirl-cloud-vault-unseal.service` unseals it. Scale the workloads back up.
7. Restore any database that does not start cleanly from the archive you extracted in step 3, following its `RESTORE.txt`.
8. Leave the root shell (`exit`): the installer refuses to run as root. As your regular user, run `./install.sh --status`, fix every `FAIL`, and export a new recovery kit.

The archive alone also rebuilds a cluster on a fresh installation: restore it from restic, check it against its `.sha256` file, and follow its `RESTORE.txt`. To move to new servers on purpose, see [move to a new server](../migration/move-to-a-new-server.md).

## Test your restores

The weekly verification proves the archive reads back, and no automated test restores one. Rehearse yourself:

- **Restore drill:** restore the nightly archive on a disposable server with the procedure above, time each step, then record it. The control calendar expects one every six months, and `./install.sh --status` warns under **Periodic duties** when it is overdue.

  ```bash
  ./install.sh --duty done restore-drill --note "restored on a disposable host in 3 h"
  ```

- **Before an upgrade** of a stateful service, restore a backup taken with the previous image into the candidate, on disposable data.
- **Before a risky change**, take a checkpoint; you can copy its snapshot into a new claim to inspect data without reverting.

## Learn more

- [Upgrades and releases](upgrades.md)
- [Alerts and incidents](alerts-and-incidents.md)
- [Security and compliance](security.md)
- [Installer and maintenance commands](../reference/commands.md)
- [Take your data and leave](../migration/leave-swirl-cloud.md)
- [restic documentation](https://restic.readthedocs.io/) · [Longhorn documentation](https://longhorn.io/docs/) · [PostgreSQL documentation](https://www.postgresql.org/docs/)
