---
title: First steps after installation
description: Sign in, protect the administrator account, store your recovery kit, check backups, email and alerts, and invite your team.
order: 3
updated: 2026-12-06
---

The installer verifies the platform before it finishes, but a few things only a person can do: sign in, add a second factor, keep a copy of the recovery keys away from the server, prove that backups restore, and give your colleagues access. Do these steps in the first days after installation. Until three safety steps are done (recovery kit, off-site backups, a second administrator), `./install.sh --status` shows a **First steps** warning and the portal lists them at the top of the page for administrators.

## Open the portal and sign in

1. Open `https://cloud.example.com`. On an internet-exposed installation, administration hosts, including the portal, sit behind Cloudflare Access, which admits only the emails you listed at installation.
2. Sign in on the Keycloak page with the administrator login and password you chose at installation.
3. The portal lists every service. Administrators also see the infrastructure entries, cluster usage, pod status and running versions; other people see only what their groups open.

The same administrator login opens every platform tool through single sign-on:

| Service | Address | Administrator access |
| --- | --- | --- |
| Portal | `https://cloud.example.com` | Full access |
| GitLab | `https://gitlab.example.com` | Linked to GitLab's `root` administrator |
| Argo CD | `https://argocd.example.com` | Administrator role (the local `admin` account is disabled) |
| Grafana | `https://grafana.example.com` | Server administrator |
| Vault | `https://vault.example.com` | Policy with every path |
| Keycloak | `https://keycloak.example.com/auth/admin/master/console/` | Administers every realm |

The setup hub lists every address under **Service links**. If someone else chose the administrator password, for example a partner who installed the platform for you, change it now.

## Turn on a second factor

A second factor is optional, but administrators should use one:

1. In the Keycloak account console, open **Account security → Signing in** and add an authenticator app, or a passkey under **Passkey**. A passkey signs you in without a password or codes.
2. Register a second passkey, or keep your password, as a way back if you lose a device. An administrator can remove a lost passkey from the user's **Credentials** in the Keycloak console.
3. Check who has a second factor, and ask the others to set one up at their next sign-in:

   ```bash
   ./install.sh --admin-mfa status
   ./install.sh --admin-mfa require
   ```

Rerun `--admin-mfa require` after you add administrators.

## Store your recovery material

The recovery kit is one file, encrypted with a passphrase you choose. It holds the Vault unseal key and root token, the cluster's server token and secrets-encryption keys, and, when off-site backups are set, the backup encryption password and, for S3 storage, its keys. Without it, losing the server loses the Vault keys and the backup password.

1. Export it, with a passphrase of at least 16 characters, from **Maintenance → Export the encrypted recovery kit** in the hub, or:

   ```bash
   scripts/export-recovery-kit.sh --separate-archives
   ```

   The kit is written to your home directory (`--output FILE` chooses another path). With `--separate-archives`, the nightly archives stop including the Vault keys while they match the kit, so a stolen archive cannot unseal Vault.
2. Store the kit and its passphrase off the server and apart from each other, for example an encrypted USB key and a password manager. Delete the copy in your home directory.
3. Check the stored copy against the current keys, then record the duty:

   ```bash
   scripts/export-recovery-kit.sh --verify /path/to/kit
   ./install.sh --duty done recovery-kit
   ```

Export a new kit whenever Vault, cluster or backup credentials are rotated. Also keep these in your password manager: the administrator password, the backup encryption password and any secret files you used. The input file `~/.config/swirl-cloud/install.env` can contain credentials: keep it protected or remove it.

> **Note:** For emergencies, the administrator login is also stored in the cluster, and Vault's root token in a root-only file on the server. Read them only in a private terminal: `kubectl get secret -n infra keycloak-sso-credentials -o jsonpath='{.data.SSO_BOOTSTRAP_USERNAME}' | base64 -d` (and `SSO_BOOTSTRAP_PASSWORD` for the password), and `sudo cat /var/lib/swirl-cloud/vault-bootstrap-token`.

## Check that services are healthy

Run `./install.sh --status` (or **Status** in the hub). A healthy platform shows:

- every server `Ready`, and the Argo CD Application `swirl-cloud` in `infra` `Synced` and `Healthy`;
- every ExternalSecret `Ready` and Vault unsealed;
- Longhorn volumes healthy;
- after the first night, the **Nightly backup** check `PASS`.

Each warning ends with a `Next:` command. Grafana's dashboards show capacity, service levels and compliance status; see [Dashboards, alerts, logs and traces](../using/monitoring-and-logs.md).

## Check alerts

Every alert carries a link to its runbook. In this release alert notifications are paused: every alert goes to an Alertmanager receiver named `paused` that sends nothing, so alerts show in Grafana, Prometheus and Alertmanager only, and neither GitLab nor email receives them. Once notifications are turned on, Alertmanager sends every alert to GitLab (**Monitor → Alerts**) and, with platform email, critical and warning alerts by email.

If notifications are turned on, send a test alert that ends after five minutes:

```bash
kubectl -n infra exec deploy/alertmanager -- amtool alert add PlatformMailTest \
  severity=warning --annotation='summary="Platform mail test"' \
  --end="$(date -u -d '+5 minutes' +%Y-%m-%dT%H:%M:%SZ)" \
  --alertmanager.url=http://127.0.0.1:9093
```

The email arrives about a minute later, and the resolution within 15 minutes.

> **Note:** The outage watch, which an administrator deploys with `scripts/configure-outage-watch.py` once Cloudflare and platform email are configured, does not go through Alertmanager: it checks your public endpoints from outside and emails you when they fail.

A sign-in probe also signs in through Keycloak every five minutes and raises `SignInProbeFailing` when sign-in breaks. See [Alerts and incident response](../operations/alerts-and-incidents.md).

## Check email

With platform email configured, the installation report with every service link was sent to the alert recipients. Test each sender:

- **Keycloak:** use **Forgot password?** on the sign-in page, or **Test connection** under **Realm settings → Email** (your account needs an email address).
- **Odoo:** **Settings → Technical → Outgoing Mail Servers → Platform mail → Test Connection**.

If you skipped email, add it later: answer the **Email** section in the hub and choose **Install or update**. See [Email from the platform and applications](../using/email.md).

## Set up and test off-site backups

The server writes a recovery archive every night (02:15 UTC by default). The next morning, `./install.sh --status` must show the nightly backup `PASS`. To start a backup now, use **Maintenance → Run the recovery backup now** in the hub.

If you did not configure off-site storage, do it now: in the hub, open **Configure: advanced → Backups**, enter the S3 or NFS details and the encryption password, then choose **Install or update**. A rerun keeps your data.

A backup is only proven by a restore. Restore the first nightly archive on a disposable server, following [Backups and restore](../operations/backups-and-restore.md), then record it:

```bash
./install.sh --duty done restore-drill
```

`./install.sh --duty list` shows this and the other periodic duties, with when each was last done.

## Invite people

A new account opens nothing until you add it to an access group. Create accounts in the Keycloak administration console, in your organization's realm (by default the first label of your domain). At their first sign-in, people accept the IT charter.

| Group | Opens |
| --- | --- |
| `access-portal` | The portal and the IT help desk; give it to every member of staff |
| `access-environments` | Links to the `int` and `uat` applications on the portal |
| `access-grafana` | Grafana, as viewer |
| `access-argocd` | Argo CD, read-only |
| `access-kubernetes-read` | The Kubernetes API through `kubectl`, read-only, without Secrets |
| `access-mailpit` | The mail catcher for non-production email |
| `platform-readers` | Read-only view of the platform tools; add `access-portal` too |
| `platform-admins` | Every administration tool |

1. Add the person to groups under **Groups** in the realm. Membership applies at their next sign-in, or within an hour for tools behind the sign-in proxy.
2. For hosts behind Cloudflare Access, including the portal, add their email to the Access list: in the hub, open **Configure: advanced → Public access**, extend the emails allowed into administration tools, and choose **Install or update**.
3. GitLab creates a blocked account at a person's first sign-in: approve it under **Admin → Users**.
4. Add a second person to `platform-admins`. One administrator is a single point of failure for every recovery step.

For time-limited access, use a grant instead of permanent membership:

```bash
./install.sh --admin-access grant --user alice --hours 4 \
  --reason "Restore the billing database" --approved-by bob
./install.sh --admin-access grant-role --user carol --group access-grafana \
  --until 2027-03-31 --reason "Yearly audit" --approved-by bob
./install.sh --admin-access list
```

Staff ask for help and access in the help desk at `https://support.example.com`. See [The portal, sign-in and accounts](../using/portal-and-accounts.md).

## Bring your applications

Import your repositories into GitLab and deploy them with **Import and deploy repositories** in the hub. See [Bring your applications and data](../migration/bring-your-applications.md).

## If a partner installed the platform for you

The result is yours: the installer hands over every key and keeps no copy unless a managed-service contract says otherwise. Before you sign the handover:

1. Do the restore drill and the recovery kit steps above, and sign in as your own first administrator.
2. Have the installer produce the acceptance record. It exits with an error until every item passes:

   ```bash
   ./install.sh --acceptance --customer "Example Company" --output acceptance.md
   ```

3. Remove the installer's access: SSH keys, Keycloak accounts and any time-limited grants (`./install.sh --admin-access list`, then `revoke`).

## Steps you decide not to take

If you deliberately skip a safety step, name it on its own line in `/etc/swirl-cloud/accepted-steps` (`recovery-kit`, `off-site-backups` or `second-administrator`; mode `0644`). The status report then shows it as accepted instead of a warning, and the portal stops listing it.

## Checklist

- [ ] Signed in to the portal and to GitLab, Argo CD and Grafana.
- [ ] Second factor added for every administrator; `--admin-mfa status` checked.
- [ ] Recovery kit exported, verified, stored off the server apart from its passphrase.
- [ ] Administrator and backup passwords in a password manager; input file protected or removed.
- [ ] `./install.sh --status` without failures.
- [ ] Test email received.
- [ ] Off-site backups configured; nightly backup `PASS`.
- [ ] First restore drill done and recorded.
- [ ] Second administrator added; staff added to `access-portal` and the Access email list.

## Learn more

- [The portal, sign-in and accounts](../using/portal-and-accounts.md)
- [Backups and restore](../operations/backups-and-restore.md)
- [Security and compliance](../operations/security.md)
- [Alerts and incident response](../operations/alerts-and-incidents.md)
- [Keycloak documentation](https://www.keycloak.org/documentation)
- [Prometheus documentation](https://prometheus.io/docs/)
