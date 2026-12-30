---
title: Take your data and leave (exit plan)
description: What you can export from Swirl Cloud and in which standard formats, how to run it without Swirl, and how to move elsewhere and erase the old installation.
order: 3
updated: 2026-12-06
---

Swirl Cloud runs on your servers, under your domain, from standard open-source components, and you hold every key. Leaving therefore needs no cooperation from Swirl. This page describes your two ways out: keep running the platform yourself without Swirl, or move your applications and data to another platform. Read it before you sign, and again before you go.

## What you already hold

- **The platform itself.** Every service runs from the Swirl Cloud release you installed and from pinned upstream images. Each release bundle lists every component with its version, image digest and licence (a CycloneDX SBOM, `sbom.cdx.json`, and `THIRD_PARTY_NOTICES`). Swirl Cloud is published under the GNU General Public License v3.0, so you may keep using, changing and forking it.
- **No dependency on Swirl.** Nothing in the running platform calls home to Swirl. The usage reports and update checks of GitLab, Grafana, Kibana, SonarQube, Portainer, Longhorn, Traefik and Odoo are switched off.
- **The configuration.** Kubernetes manifests and Helm values are plain YAML in Git, and Argo CD applies them from the GitOps repository you chose at installation. The installation's identity (domain, organization, realm, group) is recorded in the `infra/swirl-cloud-identity` ConfigMap, and your answers to the installer in its input file.
- **The credentials.** Vault holds the platform's secrets. Your recovery kit holds what restores Vault and Kubernetes, and the backup repository's password.
- **The data.** The nightly archive holds the Kubernetes state, a Vault snapshot, database dumps and the Odoo filestore, on the server and, when configured, in your own off-node storage.
- **The accounts.** The servers, the domain and its DNS, the mail relay and the backup storage should be in your name: check that they are before you need them.

## Every component is standard and replaceable

| Area | Component | What you take with you |
| --- | --- | --- |
| Cluster | Kubernetes (a CNCF-certified distribution) | Manifests and Helm values as Kubernetes YAML |
| Source, CI, delivery | GitLab, Argo CD | Git repositories, GitLab project exports, Argo CD Applications as YAML |
| Container images | GitLab container registry | OCI images |
| Identity | Keycloak (OpenID Connect) | A realm export in JSON |
| Secrets | Vault, External Secrets | Key-value secrets as JSON, Vault snapshots |
| Databases | PostgreSQL, MongoDB | SQL dumps, `mongodump` archives |
| Business | Odoo | Its database dump and filestore |
| Dashboards and evidence | Grafana, Elasticsearch | Dashboard JSON, Elasticsearch snapshots |
| Backups | restic | An encrypted repository of archives, dumps and server snapshots that the open-source restic tool reads anywhere |
| Volume backups | Longhorn | Longhorn's own backup format, inside an rclone crypt folder that rclone opens with your backup password |
| Edge | Cloudflare, Traefik | Your DNS zone stays in your Cloudflare account |

## Path 1: run it without Swirl

Use this path to keep the platform and stop depending on Swirl, for example at the end of a support contract.

1. Check that `./install.sh --status` passes, then export the recovery kit and verify it from the stored copy:

   ```bash
   scripts/export-recovery-kit.sh --separate-archives
   scripts/export-recovery-kit.sh --verify FILE
   ```

   Keep the kit and its passphrase in two separate places off the servers.
2. Rotate every credential Swirl knew: the platform administrator accounts in Keycloak, the local administrator passwords (`./install.sh`, **Maintenance**, local administrator password rotation), and the GitLab, Cloudflare, Tailscale and backup tokens entered at installation. Replace a provider token at the provider, then rerun the installer with the new value.
3. Remove Swirl's access: list time-limited grants with `./install.sh --admin-access list` and end each one with `./install.sh --admin-access revoke --user NAME` (add `--group GROUP` for a role grant, or `--guest` for a guest account's end date); remove Swirl's SSH keys from every server and its accounts from Keycloak, GitLab and your tailnet; make sure the provider console access is in your name.
4. Keep updating: verify each new release bundle before applying it, or maintain your own fork (see [upgrades and releases](../operations/upgrades.md)).

Then keep the routine: `./install.sh --status` and the nightly backup daily, the vulnerability report (`./install.sh --vulnerability-report`) weekly, an access review every quarter, a restore drill on a disposable server every six months, and a new recovery kit every year.

## Path 2: move to another platform

### What you can export

| Data | How to export it | Format | Good to know |
| --- | --- | --- | --- |
| Source code and history | `git clone --mirror` per project, or GitLab's project export | Git; GitLab export archive | Issues and merge requests need GitLab's project export, project by project. |
| Container images | `skopeo copy` or `docker pull` from `registry.example.com` | OCI images | One image at a time. |
| PostgreSQL: applications, Keycloak, SonarQube, Zammad, Vaultwarden, Odoo | `application-data/postgresql.sql.gz` (`pg_dumpall`) in the nightly archive, or `pg_dump` per database | SQL | An archive can be up to 24 hours old: dump again just before the move. |
| MongoDB | `application-data/mongodb.archive.gz` (`mongodump`) in the nightly archive | `mongodump` archive | Restore with `mongorestore`. |
| Odoo | Its database dump with `application-data/odoo-filestore.tar.gz` from the same archive | SQL and files | Restore into the same Odoo series. |
| Application files | `application-data/apps/<namespace>/<deployment>/` in the archive | SQLite copies and tar files | Only the paths each application declares. |
| Identity | Keycloak realm export (`kc.sh export`) | Keycloak JSON | Passwords export as hashes; another identity provider needs users to reset them. |
| Secrets | `vault kv get` per path, or `vault/raft.snap` in the archive | JSON; Vault snapshot | A snapshot restores only into Vault. |
| Deployments | The application repositories' manifests and Argo CD Applications | Kubernetes YAML | Platform-specific annotations (ingress, secrets) need mapping on another platform. |
| Dashboards | Provisioned ones are in Git; export the ones people made from Grafana | Grafana JSON | |
| GitLab as a whole | `gitlab/gitlab_backup.tar` and `gitlab/etc-gitlab.tar` in the archive | GitLab backup | Restores only into GitLab of the same version. |
| Audit evidence | `elasticsearch/evidence-snapshot.tar` in the archive; `./install.sh --compliance --evidence-pack`; `./install.sh --asset-inventory --output-dir DIR` | Elasticsearch snapshot; Markdown and JSON; CSV | Covers identity audit, platform reports, host audits, security findings and access grants. |
| Logs, metrics, recent audit events | Not exported | | Kept only briefly by design: export what your audits need before the move. |
| Kafka topics, Redis | Not exported | | Applications replay or rebuild them from their own data. |

### Procedure

1. **Take an inventory.** `./install.sh --asset-inventory --output-dir ~/exit` writes the servers, workloads, data stores and outside services as CSV. For each application, `./add-repos.sh --remove shop --plan` lists, without changing anything, its Argo CD Applications, namespaces, hostnames, volumes, Vault paths, database roles and databases, Kafka users and topics, mail login and Keycloak clients.
2. **Take a fresh copy.** Announce the window (`./install.sh --notice add ... --email`), ask people to stop working, then run **Maintenance → Run the recovery backup now** in `./install.sh`.
3. **Fetch the archive.** From off-node storage, list the snapshots with `restic snapshots`, restore the newest platform archive with `restic restore <id> --target <dir>`, check it against its `.sha256` file and read its `RESTORE.txt`. Without off-node storage, copy the newest archive from the server; it is root-only.
4. **Export the rest.** Mirror the Git repositories, export the GitLab projects whose issues and merge requests you need, copy the images, export the Keycloak realm, the Vault secrets and the Grafana dashboards people made.
5. **Import and verify.** Load everything on the new platform and check the data itself: record counts, files, sign-in. Rehearse this with a copy first: the time it takes depends on your data, and Swirl Cloud does not promise a duration.
6. **Switch DNS.** The zone is yours: point the records at the new platform.
7. **Erase the old installation.** On a control plane:

   ```bash
   sudo ./install.sh --wipe --plan   # lists the servers and what goes; changes nothing
   sudo ./install.sh --wipe          # asks you to type the public domain, then erases
   ```

   The wipe removes Kubernetes and every platform volume, database, key, credential and setting on every server, and writes an erasure record under `/root/swirl-cloud-erasure/`. It keeps the hosts' security baseline so the servers stay reachable and protected, and does not touch the off-node backups, Cloudflare or your provider accounts. Because the backups' password goes with the wipe, it first checks that you exported a recovery kit.
8. **Delete the off-node backups** at the storage provider once you no longer need them, and add that date to the erasure record. Files are deleted, not overwritten: for media sanitization, have the provider wipe or reinstall the disks.

> **Warning:** Keep what the law requires before you delete the off-node backups. The off-node backup repository keeps each year's last snapshot of the platform archive, with Odoo's database and filestore, for eleven years.

## Learn more

- [Backups and restore](../operations/backups-and-restore.md)
- [Upgrades and releases](../operations/upgrades.md)
- [Security and compliance](../operations/security.md)
- [Bring your applications and data](bring-your-applications.md)
- [Frequently asked questions](../reference/faq.md)
- [GitLab documentation](https://docs.gitlab.com/)
- [Keycloak documentation](https://www.keycloak.org/documentation)
- [Vault documentation](https://developer.hashicorp.com/vault/docs)
- [PostgreSQL documentation](https://www.postgresql.org/docs/)
- [restic documentation](https://restic.readthedocs.io/)
