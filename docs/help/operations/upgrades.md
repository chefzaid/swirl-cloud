---
title: Upgrades and releases
description: How Swirl Cloud releases are published and verified, how to apply an update, how to upgrade components across major versions, and how to roll back.
order: 2
updated: 2026-12-06
---

This page explains how Swirl Cloud versions its releases, how to check a release before you install it, how to apply it to a running installation, and how to handle the component upgrades that migrate data. Read it before each update: most updates are a rerun of the installer, but a few need manual steps and a rehearsal.

## How releases work

A release is a Git tag `v<version>`. Versions are semantic: a **major** release needs manual migration steps, a **minor** one adds capabilities, and a **patch** brings fixes and image updates. Each release's notes list the changes and the upgrade notes:

- a change of the deployment contract, which needs this release's installer;
- a new Kubernetes version, upgraded server by server, one minor version at a time;
- the components the installer manages (Traefik, Longhorn, Vault, External Secrets and Argo CD), which only a rerun of `./install.sh` upgrades;
- every image whose version changes, with the checks it needs;
- the release's own manual steps.

Releases have one channel, `stable`. A release gets security fixes until three months after the next one, so move to the newer release within those three months. `scripts/release.py versions` lists every release with its end of support. An installation whose Argo CD follows the upstream `main` branch receives the latest fixes to the resources Argo CD deploys; the components the installer manages still update only when you rerun `./install.sh`.

Every third-party component has an end-of-life record: a date, no announced end, "latest release only" (the project fixes only its newest release) or not yet checked. `scripts/release.py support` lists them, nearest first, and fails when one is past its date. Building a release bundle refuses a component that is past its recorded end-of-life date on the release date.

## Verify a release bundle

Each release has a bundle, `swirl-cloud-<version>/`:

| File | Content |
| --- | --- |
| `swirl-cloud-<version>-source.tar.gz` | The release's source |
| `sbom.cdx.json` | CycloneDX SBOM: every pinned image with its digest, the Helm charts, the Kubernetes and Helm versions |
| `images.txt` | One pinned image per line, for mirroring into an internal registry |
| `THIRD_PARTY_NOTICES` | Licence, source and obligations of every component |
| `vex.openvex.json` | OpenVEX statements for accepted vulnerability exceptions |
| `RELEASE-NOTES.md` | Changes, upgrade notes, components and support period |
| `support.json` | End of support of each release |
| `SHA256SUMS`, `SHA256SUMS.sig` | Hash of every file and an SSH signature |

Before installing, verify a signed release bundle with the public key Swirl supplies with it:

```bash
echo "release $(cat release_ed25519.pub)" > allowed_signers
scripts/release.py verify swirl-cloud-2.1.0 --allowed-signers allowed_signers --signer release
```

The bundle can be a directory or a tar archive of one. Verification fails when a file was changed, added or removed, when the signature does not match, or when the bundle is unsigned.

## Apply an update

### Before

1. Read `RELEASE-NOTES.md`, especially the upgrade notes.
2. Check that `./install.sh --status` shows no `FAIL`.
3. Run **Maintenance → Run the recovery backup now** in `./install.sh` and check that it passed.
4. Take a checkpoint, which snapshots every volume and records the deployed revisions:

   ```bash
   ./install.sh --checkpoint create --label "Swirl Cloud 2.1.0" --hours 72
   ```

5. If people will notice, announce it: `./install.sh --notice add --service '*' --from ... --until ... --en "..." --email`.

### Apply

1. **Bring the release into your GitOps repository.** Argo CD deploys the `main` branch of the repository chosen at installation, with automatic sync, pruning and self-healing: once the release is on `main`, it updates the platform's resources.
2. **Update the checkout on the first control plane** to the same release and preview what a rerun changes:

   ```bash
   ./install.sh --plan --env-file ~/.config/swirl-cloud/install.env
   ```

   Each stage shows as installed, missing, drifted or failed. `./install.sh --status --api-dry-run` also checks that the Kubernetes API accepts the release's manifests, without changing anything.
3. **Rerun the installer** with the same input file, or choose **Install or update** in the setup hub:

   ```bash
   ./install.sh --env-file ~/.config/swirl-cloud/install.env
   ```

   Reruns converge: they upgrade the components the installer manages and reapply the platform's Argo CD Application. The Ansible playbook `ansible/deploy.yml` does the same.
4. **Do the release's manual steps** from its upgrade notes.
5. If a release changes only a bootstrap Job, Argo CD does not run it on its own: sync the platform Application in Argo CD.

### After

- `./install.sh --status` passes (`--strict` also fails on warnings).
- Every Argo CD Application is `Synced` and `Healthy` at the new revision.
- Sign in to each tool the release changed.
- Keep the checkpoint until the next nightly backup has run.

## Kubernetes version upgrades

Reruns keep the installed Kubernetes version, and `--plan` shows it as drifted when the release pins another one. There is no one-command Kubernetes upgrade yet. Upgrade one minor version at a time, only to a version that Longhorn's support matrix lists for your Longhorn release, one server at a time, while no CI job runs: rerun the distribution's installer at the new version with the server arguments its service already uses ([Kubernetes documentation](https://kubernetes.io/docs/)).

## Component image updates

Platform images are pinned by digest. Before changing one yourself, review its compatibility and data format, compare its security scan with the current one, test it with disposable data (restoring a backup from the previous image for a stateful service), and keep a verified backup and the exact previous image. Some components need extra care:

| Component | What to do |
| --- | --- |
| PostgreSQL | Keep the same Debian release; check ownership, collation versions, locales and extensions. |
| Vault | Keep its user ID, Raft data and audit volumes; test a snapshot restore first. Never start an older Vault on upgraded data. |
| GitLab | Keep the matching version, configuration and secrets with its native backup. |
| SonarQube | A release with schema changes stays unready until you run `kubectl -n infra exec deploy/sonarqube -c sonarqube -- curl -fsS -X POST http://127.0.0.1:9000/api/system/migrate_db` and `/api/system/db_migration_status` reports `MIGRATION_SUCCEEDED`. |
| MongoDB | Move one major version per release, then raise the feature compatibility version: `db.adminCommand({setFeatureCompatibilityVersion: "<major>.0", confirm: true})`. |
| Kafka | Once both pods run the new minor: `kubectl -n infra exec kafka-0 -- kafka-features --bootstrap-server localhost:9092 upgrade --release-version <minor>`. This is one-way. |

## Major-version upgrades

PostgreSQL, Odoo, Elasticsearch, GitLab and the servers' Ubuntu release migrate data: changing the image back does not undo them. Each one starts the same way: read the upstream notes for every version crossed, rehearse on a copy restored from the last backup on a disposable server and time each step, then take a backup and a checkpoint and announce the window.

| Component | Procedure | Way back |
| --- | --- | --- |
| PostgreSQL | Pause Argo CD's automatic sync and stop the writers (Keycloak, SonarQube, Zammad, Vaultwarden, Odoo, applications), dump every database, then deploy the new major on a new volume and restore the dump into it. Check databases, connection limits, extensions and collation versions before restarting the writers. With high availability, CloudNativePG upgrades offline when the image changes major. | Revert the change: the old volume was never written by the new server. Remove it after a week without issue. In high availability, restore the backup. |
| Odoo | One major version a year, migrated with OpenUpgrade (Community edition). Check that OpenUpgrade covers every installed module and port every add-on first, rehearse on a copy, then stop Odoo, back up, migrate and change the image. | Restore the database and filestore, and revert the image. |
| Elasticsearch | One major at a time, from the last minor of the previous one; Kibana and Logstash move to the same version. Reindex older indices first (Kibana's Upgrade Assistant lists them). | Restore the evidence snapshot and the volume backup: an older version cannot read newer indices. |
| GitLab | Pass through every required upgrade stop, waiting for background migrations to finish (`gitlab-rake gitlab:background_migrations:status`) before the next. | Restore the native backup taken before the first stop into the version it came from. |
| Ubuntu | One server at a time, long-term releases only: drain it (`kubectl drain <node> --ignore-daemonsets --delete-emptydir-data`), check Longhorn's volumes are healthy elsewhere, upgrade with `do-release-upgrade`, rerun the host baseline (`scripts/configure-node-security.sh`), then `kubectl uncordon`. A single server stops the platform during its upgrade. | Rebuild on the previous release and rejoin, or restore. |

## Roll back

- **Platform resources:** revert the release's commit in your GitOps repository, and Argo CD redeploys the previous revision. For a component the installer manages, run `helm rollback <release> <revision>` with the revision `./install.sh --checkpoint show <id>` recorded.
- **Data:** revert a volume to the checkpoint's snapshot, one volume at a time (see [backups and restore](backups-and-restore.md)). Reverting discards everything written since.
- **One-way changes:** an upgraded Vault, Kafka's raised features, MongoDB's raised compatibility version and Elasticsearch indices written by a newer version cannot be undone by a rollback: restore a backup instead.

## Learn more

- [Backups and restore](backups-and-restore.md)
- [Alerts and incident response](alerts-and-incidents.md)
- [Installer and maintenance commands](../reference/commands.md)
- [Take your data and leave](../migration/leave-swirl-cloud.md)
- [Kubernetes documentation](https://kubernetes.io/docs/)
- [Argo CD documentation](https://argo-cd.readthedocs.io/)
- [Longhorn documentation](https://longhorn.io/docs/)
- [GitLab documentation](https://docs.gitlab.com/)
- [PostgreSQL documentation](https://www.postgresql.org/docs/)
