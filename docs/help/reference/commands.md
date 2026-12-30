---
title: Installer and maintenance commands
description: Reference of the Swirl Cloud operator commands, from install.sh and its options to add-node.sh, add-repos.sh and the maintenance scripts.
order: 2
updated: 2026-12-06
---

This page lists the commands an administrator runs by hand: the installer and its options, the commands that add servers and repositories, and the maintenance scripts for verification, backups, reconciliation and audits. Each entry gives its purpose, synopsis, main options and an example. Every command prints its full help with `--help`.

## Before you run a command

- Run commands from your copy of the Swirl Cloud installation files, on a control plane, as a regular user with `sudo` rights. `./install.sh` refuses to run as root.
- Never pass a password or token as a command argument. Commands read secrets from hidden prompts, standard input (`--secrets-stdin`, `--password-stdin`) or a file only you can read.
- Commands that only report (`--status`, `--plan`, the reports) change nothing on the platform except their own status records, and are safe to run any time.

## install.sh

The single entry point. Without options it opens the setup hub, a terminal menu that configures, installs, adds servers, imports repositories, deploys applications and runs maintenance tasks.

```bash
./install.sh [OPTION ...]
./install.sh --help
```

### Install and update

| Option | What it does |
| --- | --- |
| (none) | Guided setup hub (terminal UI) |
| `--output FILE` | Hub with a different input file (default `~/.config/swirl-cloud/install.env`) |
| `--lang fr` | Hub, installs and status in French (also `SWIRL_CLOUD_LANG=fr`) |
| `--env-file FILE` | Unattended install or update from a saved file |
| `--env-file FILE --validate-only` | Report every missing or invalid input, then stop |
| `--env-file FILE --secrets-stdin` | Read secrets as `NAME=value` lines on standard input |
| `--plan [--env-file FILE]` | Show installed, missing or drifted stages |

```bash
./install.sh --env-file ~/.config/swirl-cloud/install.env --validate-only
./install.sh --plan
```

### Check and troubleshoot

| Option | What it does |
| --- | --- |
| `--status` | Verify an installed platform; PASS/WARN/FAIL per check with a `Next:` command. Options: `--strict` (warnings fail), `--json`, `--skip-endpoints`, `--api-dry-run`, `--backup-max-age-hours N` (default 26), `--lang fr` |
| `--support-bundle` | Private troubleshooting archive (mode `600`, secrets redacted) under `~/.local/state/swirl-cloud/support/`; review it before sharing |
| `--game-day [--namespace apps-int] [--record]` | Pod-loss drill outside production: deletes one pod per Deployment and measures recovery (`--timeout`, default 300 seconds) |

```bash
./install.sh --status --strict
```

### Change safely

| Option | What it does |
| --- | --- |
| `--restore --only database NAME [--list] [--from TIME] [--in-place]` | One PostgreSQL database from a six-hourly dump, beside the live one (`NAME_restored_<time>`) or, after you type its name, in its place; the live one is kept as `NAME_before_<time>`. Asks for sudo |
| `--restore --only volume NAMESPACE/CLAIM [--list] [--from TIME]` | One Longhorn volume from its backup, as a new claim `CLAIM-restored-<time>` beside the live one; the backup is kept |
| `--checkpoint create\|list\|show\|delete` | Volume snapshots and deployed revisions before a risky change. `create` takes `--label`, `--hours` (default 72, at most 336), `--namespace` (repeatable) and `--dump-dir` (also a PostgreSQL dump) |
| `--notice add\|list\|remove` | Maintenance and incident notices, by email and (once turned on) on the portal. `add` takes `--service`, `--from`, `--until`, `--en`, `--fr`, `--email` and `--maintenance` |
| `--change-log [--since DATE]` | Changes to the platform and production, with approvers |

A checkpoint is not a backup: its snapshots live on the same volumes. See [roll back a recent change](../operations/backups-and-restore.md#roll-back-a-recent-change).

```bash
./install.sh --checkpoint create --label "CHG-12: GitLab upgrade" --hours 72 --dump-dir ~/checkpoints
./install.sh --checkpoint list
```

### Access and security

| Option | What it does |
| --- | --- |
| `--admin-access grant\|grant-role\|guest\|revoke\|list` | Time-limited administration, roles and guest accounts, with a reason and an approver |
| `--admin-mfa status\|require` | Administrator second factor (optional by default) |
| `--keycloak-keys status\|rotate\|retire` | Rotate Keycloak's realm signing keys without signing anyone out |
| `--credential-age [--max-age-days N]` | When every Vault secret was last written |
| `--vulnerability-report [--all]` | Critical and High vulnerabilities past their deadline; `--package NAME` finds the workloads that contain a package |
| `--policy-report` | Application workloads that break admission policies |
| `--verify-profile [--user readonly-test]` | What the read-only profile's account can and cannot do, checked live |

### Compliance and reports

| Option | What it does |
| --- | --- |
| `--compliance [--evidence-pack]` | Control status for NIS2, ISO 27001, DORA, GDPR and CIS; `--framework`, `--format markdown\|json`, `--sign-key`, `--strict` |
| `--access-review [--output-dir DIR]` | Who has access to what, with findings and review sheets |
| `--incident-report --start TIME [--end TIME] [--aware TIME]` | Incident evidence and NIS2 drafts; `--title`, `--customer`, `--format json` |
| `--service-report --month YYYY-MM [--output FILE --sign-key KEY]` | Monthly availability against the objective |
| `--duty list\|done ID` | Periodic duties (access reviews, drills, reviews) from the control calendar |
| `--processing-records` | Draft GDPR Article 30 records from the running platform |
| `--asset-inventory [--output-dir DIR]` | Servers, workloads, data stores and suppliers (CSV) |
| `--questionnaire caiq-v4 [--live]` | Controls mapped to a security questionnaire |
| `--contract-annex [--generic]` | Security measures, sub-processors, locations, DORA register |
| `--isms-kit --output-dir DIR` | Policy, risk register, continuity plan and supplier register templates |
| `--data-subject export --subject EMAIL \| list` | One person's data for a GDPR access request |
| `--acceptance --customer NAME [--output FILE]` | Signed acceptance record of a vendor-assisted installation |

### Erase the installation

`sudo ./install.sh --wipe [--plan]` erases the installation (platform data and Kubernetes) on every server after you type its public domain; it is the only command that runs as root. `--plan` lists what would go and changes nothing; `--confirm-domain DOMAIN` confirms without a prompt. It refuses while off-site backups exist and no recovery kit was exported, unless `--without-recovery-kit`. Off-site backups, Cloudflare and provider accounts are left untouched.

## install-control-plane.sh

The installation engine that `./install.sh --env-file` runs. Call it directly for unattended runs driven by environment variables, such as turning on [high availability](../operations/high-availability.md#turn-on-high-availability).

| Option | What it does |
| --- | --- |
| `--yes` | Run unattended from the environment |
| `--env-file FILE` | Read inputs from a saved file (implies `--yes`) |
| `--secrets-stdin`, `--validate-only` | As for `./install.sh`; both need `--env-file` |
| `--prompts` | Ask the installation questions as plain terminal prompts |

```bash
HIGH_AVAILABILITY_ENABLED=true PLATFORM_HA_VALUES_FILE=/secure/ha-values.yaml ./install-control-plane.sh --yes
```

## add-node.sh

Adds control-plane or worker servers to the cluster, from an existing control plane over private SSH (`remote`, recommended) or on the new server itself (`local`). See [add servers](../installation/add-servers.md).

```bash
./add-node.sh [--role control-plane|worker] [--mode remote|local] [options]
```

| Option | What it does |
| --- | --- |
| `--role control-plane\|worker` | The new server's role |
| `--mode remote\|local` | Enroll remote servers over SSH, or join this machine |
| `--count N` | Number of new servers to prompt for |
| `--hosts CSV` | Tailscale bootstrap SSH hosts |
| `--ips CSV` | Prepared vRack or LAN addresses |
| `--transport vrack\|tailscale\|lan` | Private network between servers |
| `--non-interactive` (or `--yes`) | Require explicit inputs; never prompt |

Remote enrollment also takes `--node-network-cidr`, `--control-plane-schedulable true|false|preserve`, `--ssh-user`, `--ssh-port`, `--identity-file`, `--labels` and `--taints`. For every option of one role and mode, run for example `./add-node.sh --role worker --mode remote --help`.

```bash
./add-node.sh --role control-plane --mode remote --count 2
./add-node.sh --role worker --mode remote --transport lan --ips <worker-address> \
  --node-network-cidr <private-cidr> --control-plane-schedulable preserve
```

## add-repos.sh

Imports GitHub repositories into GitLab, keeps commits and tags in sync both ways, then configures and deploys the selected repositories through their onboarding contracts. Run it on the control plane once GitLab and its runner exist. See [bring your applications](../migration/bring-your-applications.md).

```bash
./add-repos.sh [--yes] [--gitlab] [--inputs FILE] [--state-dir DIR]
./add-repos.sh --remove APPLICATION --plan
```

| Option | What it does |
| --- | --- |
| `--yes` | Never prompt; read the inputs below from the environment |
| `--gitlab` | Deploy projects already in the platform's GitLab group, with no GitHub source |
| `--inputs FILE` | Private JSON of per-repository answers |
| `--state-dir DIR` | Private folder for resumable deployment journals |
| `--remove APPLICATION --plan` | Show what removing an application involves (read-only) |

## Cloud IaaS, DBaaS, Kubernetes, AI and OpenTofu tooling

| Command | What it does |
| --- | --- |
| `python3 scripts/swirl-cli.py login --api-url URL --api-key KEY` | Save remote API credentials (`0600` under `~/.config/swirl/config.json`) for managing all 19 cloud resource kinds (`vm imds\|ssh`, `db psql`, `k8s kubeconfig\|node-pools\|upgrade`, `bucket presign`, `qdrant`, `ferretdb`, `rag`, `sync`, `pkg`, `ai-chat`, `export-tofu`) |
| `bash scripts/reconcile-iaas-substrate.sh --status` | Check or idempotently install live Kubernetes IaaS/DBaaS operators (`cnpg`, `cosi`, `kubevirt`, `cdi`, `metallb`, `clickhouse`, `kamaji`, `capi`, `kueue`) |
| `bash scripts/configure-multi-node-sdn.sh --dry-run kube-ovn linstor kata metallb cnpg-ha` | Preview or run the safety-gated multi-node cutover kit for Kube-OVN dual-stack VPCs (17/17 kinds), LINSTOR/DRBD, Kata microVMs, MetalLB dual-stack pools, and 3-replica HA CloudNativePG |
| `python3 scripts/sync-vm-images.py --apply-cdi` | Verify upstream SHA-256 digests and import the 8 CDI golden OS images (`ubuntu-26.04-lts`, `ubuntu-24.04-lts`, `debian-13`, `almalinux-10`, `almalinux-9`, `rocky-10`, `talos-1.15-immutable`, `talos-1.9-immutable`) into `swirl-vm-images` |
| `python3 scripts/cloud-runner-broker.py --db ... --cache-dir ...` | Run the GitHub Actions `workflow_job` HMAC-SHA256 ephemeral KubeVirt VM runner broker and local `actions/cache` v2 server (or enable via Helm `runnerBroker.enabled=true`) |
| `bash scripts/build-tofu-provider.sh && bash scripts/test-tofu-acceptance.sh` | Build the Go OpenTofu provider (`registry.opentofu.org/swirl-cloud/swirlcloud`) and run end-to-end `tofu apply` / in-place resize / `tofu destroy` acceptance tests |

Main automation inputs: `GITHUB_USERNAME`, `GITHUB_ADMIN_TOKEN` (never as an argument), `GITHUB_REPOSITORIES`, `GITLAB_PROJECTS` (with `--gitlab`), `DEPLOY_REPOSITORIES` (names, `all` or `none`; required with `--yes`), `CLOUDFLARE_API_TOKEN` and `ONBOARDING_TIMEOUT` (seconds, default 3600).

```bash
./add-repos.sh --gitlab --state-dir /secure/onboarding-state
```

## Maintenance scripts

Run these from the installation folder on a control plane.

| Command | Purpose | Main options |
| --- | --- | --- |
| `scripts/export-recovery-kit.sh` | Export the encrypted recovery kit | `--output FILE`, `--separate-archives`, `--verify FILE` |
| `ansible-playbook -i ansible/inventory ansible/deploy.yml` | Reconcile an installed platform to the current files | `-e configure_cloudflare=true`, `-e server_exposure=local` |
| `scripts/reconcile-platform-release.sh` | Reinstall one separately installed release | `longhorn`, `vault`, `external-secrets`, `argocd`, `wait-vault-stack`; `--namespace NAME` |
| `scripts/configure-node-security.sh` | Firewall, SSH hardening, intrusion prevention and host baseline | `--apply`, `--host-baseline` |
| `scripts/configure-cloudflare.sh` | DNS, origin certificate, WAF and Access | `--zone DOMAIN`, `--account-id ID`, `--origin-ip IP` |
| `scripts/verify-high-availability.py` | Read-only HA placement, quorum and storage check | `--require-fencing` |
| `scripts/configure-vault-ha.sh --verify` | Check three healthy Vault voters on different servers | |
| `scripts/sync-vault-recovery.sh` | Copy Vault recovery files to every control plane (HA) | `--all-control-planes`, `--node-network-cidr CIDR`, `--control-plane-ip IP`, `--ssh-user`, `--ssh-port`, `--identity-file` |
| `scripts/rotate-local-admin-passwords.sh` | Set one password for the local infrastructure administrators | `--password-stdin`, `--from SERVICE` (start at that service) |
| `swirl-cloud-audit-nodes` | Lynis audit of the control plane and its workers, run from the control plane | `--targets CSV`, `--ssh-user`, `--ssh-port`, `--identity-file`, `--report-dir`, `--skip-control-plane`, `--non-interactive` |
| `scripts/configure-evidence-schedule.sh` | Monthly signed evidence packs and nightly audit seals | `--run-now`, `--rotate-key` |
| `scripts/audit-seal.py verify` | Check the chain of sealed audit days | `--output-dir`, `--allowed-signers` |
| `scripts/configure-platform-mail.py` | Configure the mail relay and alert recipients | `--host`, `--port`, `--tls ssl\|starttls`, `--username`, `--password-stdin`, `--from`, `--alert-to`, `--test-to`, `--refresh`, `--disable` |
| `scripts/configure-soc-forwarding.py` | Forward audit events to a SOC over syslog | `--host`, `--port`, `--sources`, `--ca-file`, `--skip-check`, `--show`, `--remove` |
| `scripts/configure-outage-watch.py` | Outside-in endpoint checks by email | `--report`, `--drill MINUTES`, `--remove` |
| `scripts/configure-node-cost.sh` | Record a server's monthly cost | `--monthly-cost`, `--currency`, `--shared ITEM=AMOUNT`, `--price-date`, `--price-source`, `--show`, `--remove` |
| `scripts/deploy-application.py` | Start an application's deployment pipeline | `list`; `deploy --application --environment int\|uat\|prod`, `--ref`, `--release-version`, `--yes`, `--timeout`, `--approve-manual` |
| `scripts/validate-repository.sh` | Validate inputs and rendering before a change | `--live` (server-side dry-run, installs nothing) |
| `./install.sh --export` | Export all 11 platform domains (encrypted Vault inventory + Git/DB/K8s/manifest) | `--output DIR`, `--passphrase-file FILE`, `--verify-only DIR` |
| `scripts/configure-vault-db-access.py` | Configure layered short-lived Vault dynamic PostgreSQL roles (non-prod RW/RO, prod RO only) | `--token-file FILE` |

## Swirl Cloud Console CLI & Read-Only MCP

Authenticate with a hashed project API key via `SWIRL_CLOUD_API_KEY` (never passed as a CLI argument).

| Tool | Subcommands / Tools | Notes |
| --- | --- | --- |
| `scripts/swirl-cli.py --api-url URL live ...` | `summary`, `workloads`, `pod-detail`, `delete-pod`, `logs`, `exec`, `restart`, `scale`, `cronjobs`, `trigger-cronjob`, `routing`, `probes`, `services`, `netpols`, `quotas`, `alerts`, `silences`, `silence-create`, `silence-expire`, `vulnerabilities`, `hardening`, `datastores`, `capacity`, `events`, `hotspots`, `pipelines`, `pipeline-jobs`, `job-trace`, `registry`, `registry-tags`, `iam-oidc`, `iam-sessions`, `iam-logout`, `argocd`, `db-roles`, `db-creds --export-env`, `db-restore`, `metering`, `invoices`, `compliance`, `posture`, `audit`, `credential-ages`, `export-readiness`, `diagnostics` | Live cluster & platform operations through the Console `/v1/live/*` API with full RBAC & audit trail |
| `scripts/cloud-mcp.py --api-url URL` | 28 strictly read-only `swirl_live_*` MCP JSON-RPC tools over stdio | Safe AI operations inspection for Claude Code, Codex, and Cursor; zero cluster mutations permitted |

```bash
export SWIRL_CLOUD_API_KEY="swirl_k_..."
scripts/swirl-cli.py --api-url https://cloud.<domain> live summary
scripts/swirl-cli.py --api-url https://cloud.<domain> live db-creds app-shop_int-rw --export-env
scripts/swirl-cli.py --api-url https://cloud.<domain> live alerts
```

```bash
scripts/export-recovery-kit.sh --verify /media/usb/swirl-cloud-recovery-kit-<time>.enc
printf '%s\n' "$PASSWORD" | scripts/rotate-local-admin-passwords.sh --password-stdin
./scripts/configure-node-security.sh --host-baseline
scripts/reconcile-platform-release.sh argocd
```

Backups, PostgreSQL dumps, the weekly backup check and Vault unsealing run as `swirl-cloud-*` systemd timers. Start a backup from the setup hub (**Maintenance → Run the recovery backup now**), and see [check your backups](../operations/backups-and-restore.md#check-your-backups) for the rest.

## Learn more

- [Run the installer](../installation/install.md)
- [First steps after installation](../installation/first-steps.md)
- [Backups and restore](../operations/backups-and-restore.md)
- [Security and compliance](../operations/security.md)
- [Frequently asked questions](faq.md)
- [Ansible documentation](https://docs.ansible.com/) · [Kubernetes](https://kubernetes.io/docs/) · [Argo CD](https://argo-cd.readthedocs.io/)
