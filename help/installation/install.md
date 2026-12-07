---
title: Run the installer
description: Install Swirl Cloud on your first server with the setup hub, or unattended from a saved input file, then check the result and recover from a failed step.
order: 2
updated: 2026-12-06
---

This page takes you from a prepared server to a running Swirl Cloud platform: start the setup hub with `./install.sh`, let it check the server, answer the questions, test your credentials and install. The saved answers let you rerun the installation unattended. A first installation takes 30 to 60 minutes. Before you start, complete [Prepare your server, domain and accounts](prepare.md).

## Get Swirl Cloud onto the server

1. Sign in to the server over SSH as your regular user with `sudo` rights, not as `root`.
2. Put the Swirl Cloud release in a directory you own: clone your copy of the Swirl Cloud repository at the release tag, or unpack the source archive (`swirl-cloud-<version>-source.tar.gz`) from a release bundle.
3. If you received a signed release bundle, verify it before installing, with the release public key that Swirl supplies with it (here `release_ed25519.pub`). Give the path of the bundle's directory or archive:

   ```bash
   echo "release $(cat release_ed25519.pub)" > allowed_signers
   scripts/release.py verify swirl-cloud-<version> --allowed-signers allowed_signers --signer release
   ```

   Verification fails when a file was changed, added or removed, or when the signature does not match.
4. Make sure the Git repository you will give as the GitOps URL (your copy of the Swirl Cloud repository) is reachable over HTTP(S), and that its `main` branch contains the release you install. Argo CD follows `main`: after installation, it keeps the platform in sync with that branch.

## Start the setup hub

From the top of the checkout, run:

```bash
./install.sh
```

The hub needs a terminal. It refuses to run as `root`, offers to install `python3` and `whiptail` if they are missing, and opens its menu. Nothing changes on the server until you choose **Install**. `./install.sh --help` lists every command.

| Option | Effect |
| --- | --- |
| `--lang fr` (or `SWIRL_CLOUD_LANG=fr`) | Hub, installation messages and status report in French. A French installation also gets the portal in French. |
| `--output FILE` | Save answers to another file instead of `~/.config/swirl-cloud/install.env`. The file must be outside the checkout, because it can contain credentials. |

The main menu follows the order of a first installation. After you configure, test credentials and install, the hub preselects the next step.

| Menu entry | What it does |
| --- | --- |
| Overview | What gets installed, and the state of this server and of the input file. |
| Check this host | Read-only checks of the server (below). |
| Configure: express / advanced | Collect your answers. |
| Test credentials | Check the tokens and logins you entered. |
| Review answers / Save | Show answers and problems; write the input file. |
| Plan | Show what is installed, missing, drifted or failed, and what the next run will do. |
| Install or update | Run the installation, then the verification report. |
| Add servers / Import repositories / Deploy an application | Grow the cluster and bring applications, mostly after installation ([add servers](add-servers.md)). |
| Status / Service links | The verification report, and every service URL. |
| Maintenance | Backup now, Vault unseal, password rotation, audits, earlier logs, support bundle, recovery kit. |

## Step 1: Check this host

**Check this host** reports each item as PASS, WARN, FAIL or INFO:

| Check | Result |
| --- | --- |
| Operating system | PASS on Ubuntu, WARN otherwise. |
| Architecture | PASS on x86_64 or aarch64, FAIL otherwise. |
| sudo | PASS when passwordless; WARN when the installer will ask for your password. |
| CPU | PASS from 8 cores, WARN from 4, FAIL below. |
| Memory | PASS from 24 GiB, WARN from 12 GiB, FAIL below. |
| Free disk under `/var/lib` | PASS from 100 GiB, WARN from 40 GiB, FAIL below. |
| Kubernetes and ports | FAIL if this server is already a worker of a cluster; INFO if a control plane is already installed (reruns keep it); otherwise WARN if ports 80, 443 or 6443 are in use. |
| Clock | WARN when not synchronized with NTP. |
| Internet egress | FAIL when GitHub, Docker Hub or the Helm download site cannot be reached. |
| Tools | FAIL when `python3`, `git` or `curl` is missing. |
| Checkout and domain | INFO: the release revision, and whether your domain resolves yet. |

Fix every FAIL before installing. **Install** runs the same checks again and asks before continuing past a blocking problem.

## Step 2: Configure

### Express

**Configure: express** first shows what will be installed, then asks only what a default installation needs, section by section:

1. **Identity:** company or organization name, and the public base domain.
2. **Repositories:** the GitOps repository URL (prefilled from the checkout's GitHub remote when there is one), and whether to import GitHub repositories. If you say yes, it asks your GitHub username, a fine-grained personal access token, the repositories to import and which of them to deploy (`all`, `none` or a list).
3. **Exposure:** `internet` or `local`.
4. **Nodes:** "Add more servers to this cluster during installation?" Choose **No** for a single server; you can add servers later. If you choose yes, it asks the final number of control planes (odd: 1, 3, 5…), the total number of servers, the private network and the servers' addresses ([details](add-servers.md)).
5. **Backups:** whether to configure encrypted off-site backups; if so, S3 or NFS, the storage details and the encryption password.
6. **Email:** whether to send platform email; if so, the SMTP host, username and password.
7. **Public access:** for an internet-exposed server, the Cloudflare User API Token and the emails allowed into administration tools.
8. **Administrators:** the platform administrator login and password.

For every secret you choose **Type the value** (asked twice), **Generate a strong password** (for passwords; shown once, so record it in your password manager), **Read it from a protected file** (keeps it out of the input file) or **Keep the current value**. At the end the hub lists anything still missing or invalid.

### Advanced

**Configure: advanced** lists the sections Identity, Repositories, Exposure and scope, Nodes, Storage, Components, Backups, Email, Public access and Administrators. Each section walks every input that applies to your earlier answers, with its default shown. Leave a field empty to keep the default.

## Step 3: Test credentials

**Test credentials** checks what you entered, read-only, sending each credential only to its own provider:

- **Cloudflare:** the token is active, and the zone for your domain exists (with its status and account) or can be added by the installer.
- **GitHub:** the token signs in as your username, and each repository is reachable with admin rights (a WARN means readable only; synchronization needs Administration access).
- **Tailscale:** the token can list the tailnet's devices.
- **SMTP relay:** the login and the sender address are accepted. No message is sent.
- **OVHcloud API and S3 keys** need signed requests; the installer checks them when it runs.

## Step 4: Review, save and plan

**Review answers** lists your answers by section, with secrets shown as `(set)`, followed by any problems. **Save the input file** writes `~/.config/swirl-cloud/install.env` with mode `600` and runs the installer's own validation on it. **Plan** shows each stage as installed, missing, drifted (its version differs from the release's pinned version, or its identity differs from the file) or failed, with the next action and the result of the last run.

## Step 5: Install

Choose **Install or update the platform**. The hub saves your answers, checks the server again, shows the plan and asks for confirmation: the installation changes packages, the firewall, Kubernetes and every selected platform service. It then runs the installer with a private log under `~/.local/state/swirl-cloud/logs`.

Stay at the terminal during a first installation. It may ask for your `sudo` password, and, if your domain is not delegated to Cloudflare yet, it pauses to show the nameservers and the DNSSEC DS record to enter at your registrar.

### What the installer does, in order

1. Validates every input and credential rule, and stops before changing anything if one is wrong.
2. For a multi-server plan, prepares this server's private network before any firewall change.
3. Installs system packages (Ansible, storage clients, validation tools and, if you chose them, Java 21, Maven and Docker) and a pinned Helm release whose checksum it verifies.
4. Installs Kubernetes at the release's pinned version, with secrets encryption, API audit logging, sign-in to `kubectl` through Keycloak and memory reserved for the host. Your administrator kubeconfig is written to `~/.kube/config`.
5. Protects the server: an AppArmor profile for containers, daily recovery archives, storage prerequisites and the host security policy for your exposure.
6. Joins any additional control planes and workers.
7. Creates the `infra` (platform) and `apps` (applications) namespaces, plus `corp` (company applications) with the `apps` scope, then the scheduling rules and cluster-only service names.
8. Installs Longhorn storage and its off-site volume backups, the Traefik ingress controller, and Cloudflare DNS, origin TLS and security settings (or a self-signed certificate for a local server).
9. Installs Vault and External Secrets, then seeds every platform credential into Vault.
10. Configures the platform email relay.
11. Deploys the data stores (PostgreSQL, Kafka, Redis, MongoDB), then the platform services: Keycloak, GitLab with CI runners and registry, SonarQube, monitoring and logging, and the portal. It connects Cloudflare Access and Vault sign-in to Keycloak and sets up GitLab CI.
12. With the `apps` scope, deploys Odoo and the IT help desk.
13. Installs Argo CD and the platform's Argo CD Application. From then on Argo CD keeps the platform in sync with the `main` branch of your Git repository.
14. If selected, registers application environments, imports and deploys repositories, and updates the Cloudflare outage watch if an administrator has deployed it.
15. Verifies the platform and, with email configured, sends the report and every service link to the alert recipients.

## When the installation finishes

The hub shows the verification report. The installer's summary lists the servers, the portal address (`https://cloud.example.com`) and how to read the administrator credentials. Public endpoints may show warnings while new DNS records propagate. Continue with [First steps after installation](first-steps.md).

## Rerun or install unattended

Your answers stay in `~/.config/swirl-cloud/install.env`. Rerun the hub to change them, or run the installation without questions:

```bash
./install.sh --env-file ~/.config/swirl-cloud/install.env
```

The file is the only source of inputs for that run (shell variables are ignored). It is read as data, never executed, and must have mode `600`. Every missing, unknown or invalid input is reported before anything changes. A rerun keeps existing data. In the hub, leaving a secret empty keeps the stored value. A minimal file for one internet-exposed server looks like this:

```ini
SWIRL_CLOUD_INSTALL_INPUTS="1"

# Identity
ORGANIZATION_NAME="Example Company"
PLATFORM_DOMAIN="example.com"

# Repositories
GITOPS_REPOSITORY_URL="https://git.example.com/example/swirl-cloud.git"

# Exposure and scope
SERVER_EXPOSURE="internet"

# Public access
CLOUDFLARE_ACCESS_ALLOWED_EMAILS="platform-admin@example.com"
CLOUDFLARE_API_TOKEN_FILE="/secure/cloudflare-token"

# Administrators
KEYCLOAK_SSO_BOOTSTRAP_USERNAME="platform-admin"
KEYCLOAK_SSO_BOOTSTRAP_PASSWORD_FILE="/secure/admin-password"
```

Any secret can be written as `NAME_FILE=/path` to a file holding one line, owned by you or `root`, mode `600`. To keep secrets off the disk entirely, pipe `NAME=value` lines on standard input; a secret also set in the file is rejected:

```bash
pass show swirl-cloud/install-secrets | \
  ./install.sh --env-file ~/.config/swirl-cloud/install.env --secrets-stdin
```

Unattended runs need passwordless `sudo`, and the Cloudflare delegation, DNSSEC and any private-network accounts prepared in advance. After an unattended installation, open `./install.sh` in a terminal once to check that its screens display correctly.

| Command | Purpose |
| --- | --- |
| `./install.sh --env-file FILE --validate-only` | Report every problem in a file, change nothing. |
| `./install.sh --plan [--env-file FILE]` | Show installed, missing or drifted stages and what a rerun will do. |
| `./install.sh --env-file FILE --secrets-stdin` | Read secrets from standard input. |
| `./install-control-plane.sh --prompts` | Ask the questions as plain terminal prompts instead of the hub. |
| `./install-control-plane.sh --yes` | Run unattended from environment variables and defaults. |

## Install with Ansible

The same installer runs through Ansible on the first server, with inputs in an Ansible Vault-encrypted file:

```bash
sudo apt-get update
sudo apt-get install -y ansible git python3
ansible-playbook -i ansible/inventory ansible/install.yml \
  -e @/secure/cluster-install.yml --ask-vault-pass
```

The encrypted file holds the inputs in an `installer_environment` mapping; `-e installer_env_file=/secure/install.env` uses an input file instead. The playbook hides its output, so if it fails, rerun the shell installer with the same inputs to see the diagnostics. Ansible runs locally and does not install other servers; `ansible/deploy.yml` reconciles an installed platform later.

## Check an installation

Run the read-only verification report at any time:

```bash
./install.sh --status                  # add --strict to fail on warnings, --json for tools
./install.sh --status --api-dry-run    # also validate rendered profiles against the API server
```

`--skip-endpoints` skips the HTTPS probes, and `--backup-max-age-hours` changes the backup limit (default 26). The command exits non-zero when a check fails, and each warning or failure ends with a `Next:` line naming the command to run.

| Check | Fails when | Warns when |
| --- | --- | --- |
| Nodes | a server is not `Ready` | |
| Workloads | a pod older than five minutes is not ready | a newer pod is still starting |
| ExternalSecrets, Argo CD | a secret is not `Ready`; an Application is not `Synced` and `Healthy` | an Application is still `Progressing` |
| Vault | Vault is sealed or not running | Vault is not installed |
| Longhorn | a volume is faulted | a volume is degraded |
| TLS certificates | one has expired | one expires within 30 days |
| Public endpoints | a host answers with a server error or fails TLS | DNS does not resolve yet, or a request times out |
| Disk, firewall | the filesystem is 85 % used; UFW is inactive or does not deny inbound traffic by default | less than 30 GiB free |
| Platform email, audit log, memory reservation | | not configured or not active yet |
| Nightly backup | the last success is older than 26 hours, or the last run failed | no successful run yet |
| Last installation | | the latest run failed or was interrupted (with its last step) |
| First steps | | a safety step is still to do ([first steps](first-steps.md)) |

Every installer and playbook run is recorded, without its inputs, in `/var/lib/swirl-cloud/install-runs/` (the newest 50): versions, each step with its time, and the result.

## If a step fails

1. Read the error. The hub shows the exit code, the last lines and the full log path; **Maintenance → Earlier run logs** lists previous logs.
2. Run `./install.sh --plan` to see which stages are installed, missing or failed, and `./install.sh --status` for the `Next:` hints.
3. Fix the cause, then choose **Install or update** again, or rerun `./install.sh --env-file FILE`. Reruns keep your data and the installed Kubernetes version.
4. If verification fails, fix the items marked `[FAIL]` and rerun the installer or `./install.sh --status`.
5. If Cloudflare reports that nameserver delegation or the DS record has not propagated yet, wait and rerun.
6. To ask for help, create a support bundle with `./install.sh --support-bundle`. It writes a private archive under `~/.local/state/swirl-cloud/support/` with the report, versions, cluster state, unhealthy pod logs and the hub's latest logs. It never reads Kubernetes Secrets and redacts password- and token-like strings; review it before sharing.

## Learn more

- [Prepare your server, domain and accounts](prepare.md)
- [First steps after installation](first-steps.md)
- [Add servers and turn on high availability](add-servers.md)
- [Installer and maintenance commands](../reference/commands.md)
- [Upgrades and releases](../operations/upgrades.md)
- [Argo CD documentation](https://argo-cd.readthedocs.io/)
- [Kubernetes documentation](https://kubernetes.io/docs/)
