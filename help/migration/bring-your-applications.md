---
title: Bring your applications and data
description: Import your Git repositories, meet the onboarding contract, deploy to int, uat and prod, publish hostnames and move existing data into Swirl Cloud.
order: 2
updated: 2026-12-06
---

Once Swirl Cloud runs, you bring your own applications onto it: their Git repositories into the platform's GitLab, their delivery through GitLab CI and Argo CD, their hostnames into your DNS zone and their data into the shared databases. This page explains each step and ends with a checklist for moving one application from its current hosting.

## How applications fit in

Each application owns its resources. Its repository holds its Kubernetes manifests, its pipeline and its Argo CD Application; Swirl Cloud keeps no list of your applications. The platform supplies what they share: GitLab for source, CI and the container registry, Argo CD for deployment, Vault for secrets, Keycloak for sign-in, PostgreSQL, Redis and Kafka for data, monitoring, ingress and DNS.

One command connects an application to all of this: `./add-repos.sh`, also available in the setup hub (`./install.sh`) as **Import repositories**. Run it on a control plane of the installation. It imports repositories, sets up what each one declares and deploys it.

## Import your Git repositories

### From GitHub

1. Enter your GitHub username, a personal access token (the prompt hides it) and comma-separated repositories, such as `catalog,org/api`. Bare names belong to that user.
2. Confirm the public GitLab URL (`https://gitlab.example.com`) and the destination group. Nested groups work, and names are preserved.
3. The command creates missing projects as private, sets up two-way synchronization and verifies the first copy. It installs a GitHub Actions workflow and a GitLab webhook for the sync; a conflicting workflow is reported, not overwritten.
4. Choose what to deploy: all imported repositories (the default), a comma-separated subset or `none`.
5. Answer the inputs each repository declares, such as its public subdomain.
6. It starts the pipeline and waits until Argo CD reports the exact revision `Synced` and `Healthy` and the declared Deployments are ready. Each repository ends `[READY]`, or `[CANNOT DEPLOY]` with the reason; imports are kept so you can retry.

Use a GitHub [fine-grained personal access token](https://docs.github.com/) with **Administration, Actions, Contents, Secrets, Variables and Workflows: read and write** on the selected repositories. Organization rules must allow the token and Actions, and branch protection must allow the workflow installation, configuration commits, sync and release pushes. Empty and archived repositories are not supported.

After the import, GitLab is the authority for delivery and project data (CI, registry, merge requests, issues, releases, packages), and GitHub is a Git mirror: the sync exchanges only branches and tags. It fast-forwards the side that lags behind and merges compatible changes without force pushes. Private sources get private projects. New projects keep CI disabled until you select them for deployment.

### From GitLab or another Git host

Projects already in the platform's GitLab group deploy without GitHub, import or mirroring:

```bash
./add-repos.sh --gitlab
GITLAB_PROJECTS=billing,portal DEPLOY_REPOSITORIES=all ./add-repos.sh --yes --gitlab
```

Each project needs a pushed default branch containing `infra/onboarding.json`; missing projects are skipped. From any other Git host, first bring the repository into a project of that group, by pushing it or with GitLab's own import features ([GitLab documentation](https://docs.gitlab.com/)), then run the command above.

### Unattended runs and reruns

`--yes` never prompts. Put each repository's inputs in a private JSON file and the tokens in the environment:

```bash
chmod 600 /secure/repository-inputs.json   # {"alice/catalog": {"APP_SUBDOMAIN": "catalog"}}
read -rsp 'GitHub personal access token: ' GITHUB_ADMIN_TOKEN; echo
read -rsp 'Cloudflare DNS token: ' CLOUDFLARE_API_TOKEN; echo
export GITHUB_ADMIN_TOKEN CLOUDFLARE_API_TOKEN
GITHUB_USERNAME=alice GITHUB_REPOSITORIES='catalog,org/api' \
GITLAB_PUBLIC_URL=https://gitlab.example.com GITLAB_GROUP_PATH=team DEPLOY_REPOSITORIES=all \
  ./add-repos.sh --yes --inputs /secure/repository-inputs.json --state-dir /secure/repository-state
unset GITHUB_ADMIN_TOKEN CLOUDFLARE_API_TOKEN
```

A state directory must have mode `0700`. Its journal records progress, never credentials. Rerun from the same host and state directory to resume an interrupted run or retry failed jobs. A failure can leave configuration commits, credentials or DNS records in place: completed setup is kept, and nothing is rolled back automatically. `ONBOARDING_TIMEOUT` sets how long to wait for the pipeline (3600 seconds by default, from 30 to 43200).

## What a repository must contain

An application opts in by committing a contract. Swirl Cloud never runs scripts from your repository: it performs only the platform operations the contract declares.

| What to commit | What it is for |
| --- | --- |
| `infra/onboarding.json` | The contract: the registry access, data services, hostnames, sign-in client, mail, tracing and alerts the application needs. |
| `.gitlab-ci.yml` | One pipeline that builds and publishes images, records the image selection in Git, applies the Argo CD Application and waits for it. |
| `infra/argocd/application.yaml` | The Argo CD Application template. CI renders one Application per environment from it. |
| Kubernetes manifests (a Kustomize directory such as `infra/k8s`, or a Helm chart) | What runs: Deployments, Services, an Ingress for your hostname, a NetworkPolicy, and ExternalSecrets that read the application's own Vault paths. |
| A database setup Job, when the application uses PostgreSQL | An Argo CD sync hook that creates the application's database and role. |
| `sonar-project.properties` and `.sonar-auto.json` | Source analysis in SonarQube. |

New applications use contract version 2, which deploys to separate environments. Its `deployment` section looks like this:

```json
{
  "version": 2,
  "deployment": {
    "inventory": "infra/deployment-environments.json",
    "settingsDirectory": "infra/environments",
    "defaultEnvironment": "int",
    "dataServices": ["postgres", "redis", "kafka"]
  }
}
```

Optional entries in `deployment` add `"mail": true` (SMTP settings per environment), `"observability": {"tracing": true}`, `"alerts": "infra/alerts.yaml"` (your Prometheus alert rules), `"fieldEncryption"` (Vault encrypts sensitive fields) and `"anonymize": "infra/anonymize.sql"` (masking for test data). Version 1 remains for existing applications that deploy once, into the `apps` namespace.

A few rules apply at run time:

- Secrets never go into Git. They live in Vault under `apps/<application>/`, and ExternalSecrets deliver them.
- Write logs to stdout and stderr; dashboards and log views appear on their own.
- Set `priorityClassName` per environment: `production` in `prod`, `preproduction` in `uat`, `integration` in `int`.
- Size connection pools within the PostgreSQL limits below.

[Deploy an application](../using/deploy-an-application.md) covers the pipeline requirements in detail.

## Environments and promotion

`int`, `uat` and `prod` run in their own namespaces on the platform cluster (`apps-int`, `apps-uat` and `apps`), or an environment gets its own application cluster. GitLab, Argo CD, Vault, the registry, Keycloak and the data services stay shared.

Register each environment once, before the onboarding run that first needs it. Onboarding checks certificates and DNS for every registered environment, so register `prod` only when its hostname can point at the platform (see the [checklist](#migration-checklist)). Copy `config/deployment-environments.example.yaml` outside the checkout, set your domain, ingress address and pod network, then run for `int`, `uat` and `prod` in turn:

```bash
python3 scripts/configure-deployment-environments.py \
  --config /secure/deployment-environments.yaml --environment int \
  --platform-kubeconfig "$HOME/.kube/config" \
  --vault-token-file /var/lib/swirl-cloud/vault-bootstrap-token
```

Environments need authenticated Redis and Kafka first (see [data services](../using/data-services.md)).

The first deployment goes to `int`; set `ONBOARDING_DEPLOYMENT_ENVIRONMENT=uat` or `prod` to change it. After that:

- `int` deploys any branch as a snapshot.
- `uat` and `prod` deploy only finalized releases from the default branch. Promote a release with `RELEASE_VERSION`, without rebuilding it. Snapshots never reach `uat` or `prod`.

Start a deployment in GitLab (**Build → Pipelines → New pipeline** with `PIPELINE_MODE=full` and the environment), in the setup hub under **Deploy an application**, or from the command line:

```bash
scripts/deploy-application.py list
scripts/deploy-application.py deploy --application shop --environment int --ref feature-x
scripts/deploy-application.py deploy --application shop --environment prod --release-version 1.2.3
```

It succeeds only when the Application is `Synced` and `Healthy` at the new revision. A manual release gate runs after you confirm, or with `--approve-manual`.

## Hostnames and DNS

- `APP_SUBDOMAIN` is one label for every environment, chosen at the first onboarding. Later runs refuse to change it, because deployed environments still need their DNS and sign-in callbacks.
- With the `suffix` hostname style, `shop` gives `shop-int.example.com`, `shop-uat.example.com` and `shop.example.com`, all covered by the `*.example.com` certificate. The default `nested` style gives `shop.int.example.com` and `shop.uat.example.com`, which need Cloudflare's advanced certificate coverage prepared in advance.
- Onboarding publishes exactly the hosts the contract declares: a proxied A record to the server's public address, or, with high-availability ingress, a proxied CNAME to the Cloudflare Tunnel. Its Cloudflare token needs **Zone Read**, **DNS Edit** and **SSL and Certificates Edit** on the zone.
- It refuses a record that points elsewhere or belongs to another application. A hostname still served by your old hosting therefore moves only when you move it (see the checklist). When you rename a host, the old record stays until you remove it.
- Applications own their redirects (apex and `www`), cache rules and cache purges.

## Bring your data

### PostgreSQL

Each environment gets its own database and role on the shared PostgreSQL (`shop_int`, `shop_uat`, `shop_prod`). The application's setup Job creates them, signed in with a provisioning login that can manage only this application's roles. The application's credentials are in Vault at `apps/shop/<environment>/database`.

To keep a production database that already exists on the shared server, for example from an earlier deployment: give ownership of it to the application's role, store its credentials at `apps/shop/prod/database`, set `"databaseName": "<name>"` in the production `settings.json`, and rerun onboarding. Adoption works for `prod` only and refuses a database without that ownership or those credentials. Onboarding never drops, empties or re-owns an existing database. An administrator can hand an existing role to the provisioning login with `scripts/provision-postgres-login.py --application shop --environment prod --adopt-role ROLE`.

To load data from your previous system, restore its dump into the application's database with the standard PostgreSQL tools ([PostgreSQL documentation](https://www.postgresql.org/docs/)), signed in as the application's role, so the tables belong to it. Mind the limits on the shared server: each environment's role may hold 30 connections, and a transaction left idle for 10 minutes is ended. An environment's `settings.json` may set `"databaseTimeouts"`; a long import needs a longer statement limit, or none, in that environment. DBGate (`https://dbgate.example.com`, for platform administrators) lets you inspect the result.

### Redis and Kafka

Redis keys and Kafka topics are prefixed per environment, with their own credentials in Vault. Kafka throttles each environment, per broker: 4 MiB/s produced and 8 MiB/s fetched in `int` and `uat`, 16 and 32 MiB/s in `prod`. Size bulk loads within these rates.

### Files on volumes

Data an application keeps on its own volume is in the nightly archive only when its Deployment declares it (with off-site storage, the daily volume backups copy the whole volume):

```yaml
metadata:
  annotations:
    swirl-cloud.io/backup-sqlite: /data/app.sqlite
    swirl-cloud.io/backup-files: /data/uploads
```

### Test data

`uat` or `int` can get a masked copy of production. The application keeps its masking SQL in its repository, and an administrator runs:

```bash
python3 scripts/refresh-test-data.py --config /secure/deployment-environments.yaml \
  --application shop --repository ../shop --to uat
```

Any failure, including the final check for unmasked e-mail addresses and phone numbers, rolls the whole refresh back.

## Migration checklist

1. Prepare the repository: contract, pipeline, Argo CD template, manifests, database setup Job and analysis files, with every secret out of Git.
2. Register `int` and `uat` and turn on authenticated data access. Leave `prod` for the cutover: onboarding refuses a hostname record that still points at your old hosting.
3. Choose `APP_SUBDOMAIN` and the hostname style; prepare the Cloudflare token and certificate coverage.
4. Run `./add-repos.sh` and wait for `[READY]` in `int`.
5. In `int`, check the application, its logs in Kibana, its dashboard in Grafana, its SonarQube analysis and its alerts.
6. Load a copy of your data into `uat`, promote a release there and test.
7. Plan the production cutover and announce it. Stop writes on the old system and take a final dump.
8. Move the hostname: point the existing record at the platform's address (or delete it), register `prod`, then rerun `./add-repos.sh` so it publishes its own record and sets up the production database.
9. Load the dump into the production database, compare record counts, promote the release to `prod`, then check HTTPS and sign-in.
10. Declare volume backups and confirm the next nightly backup passes (`./install.sh --status`).
11. Keep the old system untouched until everything is verified, then retire it.

## Learn more

- [Deploy an application](../using/deploy-an-application.md)
- [Databases, cache, messaging and secrets](../using/data-services.md)
- [Dashboards, alerts, logs and traces](../using/monitoring-and-logs.md)
- [Backups and restore](../operations/backups-and-restore.md)
- [Move an installation to new servers](move-to-a-new-server.md)
- [GitLab documentation](https://docs.gitlab.com/)
- [Argo CD documentation](https://argo-cd.readthedocs.io/)
- [Cloudflare documentation](https://developers.cloudflare.com/)
- [Vault documentation](https://developer.hashicorp.com/vault/docs)
- [PostgreSQL documentation](https://www.postgresql.org/docs/)
