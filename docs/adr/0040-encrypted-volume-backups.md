# ADR 0040: Encrypt Volume Backups Through an rclone Crypt Gateway

- Status: Accepted
- Date: 2026-12-06

## Context

restic encrypts the nightly archives and host files before they leave the
server, but Longhorn wrote the volume backups (databases, GitLab, Vault, every
application volume) to the same off-node storage unencrypted, while the security
reference said otherwise. Longhorn 1.13 encrypts a backup only when its volume is
encrypted (`longhorn-encrypted`), and every volume of the reference installation
is plain: 25 volumes, about 233 GiB.

Options considered:

- Move every volume to `longhorn-encrypted`: each service is down while its data
  is copied, GitLab's 150 GiB the longest. The owner declined it (2026-12-06):
  the volumes stay as they are.
- Back the volumes up to a store on the server and let restic carry it
  off-node: proven tools, but the store needs most of the free disk (Longhorn
  kept 288 backups, 14 per volume) and a restore first reads it back.
- Keep off-node only what the archive already holds encrypted: the registry, CI
  artifacts and undeclared volumes would lose their off-node copy.
- An encrypting S3 endpoint between Longhorn and the storage.

## Decision

Longhorn backs up to an rclone gateway in `longhorn-system`
(`scripts/lib/volume-backup-gateway.sh`, run by `configure-k3s-backups.sh`):
`rclone serve s3` over an rclone crypt remote on the off-node storage, the
folder `volume-backups/` in the bucket or on the NFS export. rclone crypt
encrypts each object and its name (XSalsa20-Poly1305, keys derived with scrypt)
from the backup repository password, which already opens the restic archives
and sits in the recovery kit; its second password is the fixed
`swirl-cloud-volume-backups`. Longhorn's credential is the gateway's own key;
the storage's keys stay in the gateway's Secret, and its NetworkPolicy admits
only `longhorn-system`. The image is pinned in `config/volume-backup-gateway.yaml`.

The backups written before the change stay unencrypted until every volume has an
encrypted backup, then they are deleted (owner, 2026-12-06).

Before the switch, a separate BackupTarget on a test folder proved the path
end to end (2026-12-06): a 64 MiB volume backed up (no name or content of it
readable on the storage), restored with identical checksums, backed up
incrementally (only the new 16 MiB written) and an old backup deleted.

## Consequences

- No volume, restore procedure or Longhorn setting changes: a restore still
  picks a backup in Longhorn. The gateway must run for any volume backup or
  restore; on a cluster rebuilt without its datastore, rerun
  `configure-k3s-backups.sh` with the same password before restoring volumes.
- The password now protects the volume backups too; rotating it means a new
  encrypted folder and new full backups, like a new restic repository.
- `rclone serve s3` is marked experimental upstream: every update of the
  gateway image is tested with a backup and a restore before it ships.
- Each 2 MiB block costs several round trips to the storage, so Longhorn sends
  eight at a time: about 27 MB/s on the reference NFS export, against 6 MB/s
  with Longhorn's default of two. The storage itself tops out near 45–50 MB/s
  (measured with plain parallel writes; the gateway's CPU stays under a fifth of
  a core), so the speed limit is the storage, not the encryption.
- No backup may run past 30 minutes, even if every block changed (owner,
  2026-12-06). The first encrypted backup of every volume (about 209 GiB) took
  hours, so the volume backups leave out Elasticsearch (logs), Prometheus
  (metrics) and GitLab's CI artifacts and job logs, now on their own volume
  `gitlab-artifacts`, and a daily trim before the backups drops freed blocks. A
  full backup of the rest is about 40 GiB, some 25 minutes at the measured
  rate. Logs, metrics, CI artifacts and job logs are lost with the server.
- Without the gateway, rclone alone (crypt remote, the password and the second
  password) reads the folder; Longhorn's backup format inside is unchanged.
