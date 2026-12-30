---
title: Deploy an application
description: Take an application from its Git repository to running int, uat and prod environments with GitLab CI, the registry and Argo CD.
order: 2
updated: 2026-12-06
---

This page is for developers and the administrators who onboard them. It explains how an application goes from its repository to running environments on Swirl Cloud: the onboarding contract you commit, the pipeline and registry, the `int`, `uat` and `prod` environments, hostnames, secrets, network rules and the quality checks the platform adds.

## How delivery works

Swirl Cloud provides a shared [GitLab](https://docs.gitlab.com/) (source, CI, Container Registry, Package Registry and Dependency Proxy) and one central [Argo CD](https://argo-cd.readthedocs.io/) that deploys from Git. Your application repository owns everything about the application: its Kubernetes manifests, its `.gitlab-ci.yml`, its Argo CD Application, its hostnames, its availability profile and its data migrations. The platform keeps no list of applications; each one declares what it needs in a contract file.

The flow is:

1. You commit `infra/onboarding.json` (the contract) to the repository.
2. An administrator onboards the repository once with `./add-repos.sh`.
3. Your pipeline builds immutable images, pushes them to the registry, commits the image digests for an environment, and Argo CD reconciles that commit into the environment.
4. The pipeline checks the exact revision, health, image digests and public smoke checks before it reports success.

<img src="../diagrams/delivery.svg" alt="A commit pushed to GitLab runs a CI pipeline that tests, scans and pushes an immutable image; CI records the image digest in Git for an environment; Argo CD deploys that exact commit to int, uat or prod; CI then checks the revision, health, digests and public smoke tests.">

## The onboarding contract

The contract declares which platform operations the application uses; the platform never runs scripts or playbooks from your repository. A version 2 contract, for applications with `int`, `uat` and `prod`, combines the common fields (the Argo CD template in `application`, the registry credential path, the files to render, the required pipeline jobs and readiness checks) with a `deployment` block like this:

```json
{
  "version": 2,
  "deployment": {
    "inventory": "infra/deployment-environments.json",
    "settingsDirectory": "infra/environments",
    "defaultEnvironment": "int",
    "dataServices": ["postgres", "redis", "kafka"],
    "mail": true,
    "observability": {"tracing": true},
    "alerts": "infra/alerts.yaml"
  }
}
```

From the Argo CD template, `infra/argocd/application.yaml`, CI renders one Application per environment. Optional entries under `deployment`:

| Entry | Effect |
| --- | --- |
| `dataServices` | Per-environment PostgreSQL, Redis and Kafka credentials ([data services](data-services.md)) |
| `mail` | Mail settings: the platform relay in `prod`, the test mail catcher elsewhere ([email](email.md)) |
| `observability` | OpenTelemetry settings for traces and errors ([monitoring](monitoring-and-logs.md)) |
| `alerts` | Your own Prometheus alert rules, published to the platform |
| `fieldEncryption` | A Vault encryption key per environment for sensitive fields |
| `anonymize` | The masking SQL for production-like test data |

Each environment also has a `settings.json` under `infra/environments/<env>/`, with the shared `appSubdomain` and optional settings such as `highAvailability`, `databaseName` and `databaseTimeouts`. Credentials and kubeconfigs never go in Git.

Older single-environment applications use version 1 of the contract, which deploys into the shared `apps` namespace only.

## Onboard the repository

An administrator runs `./add-repos.sh` on a control plane. It imports repositories from GitHub into GitLab and keeps both in sync, or works directly with projects already in GitLab (`./add-repos.sh --gitlab`). For each application it then:

- refuses a name already used by another repository, since Vault paths, databases and delivery rights follow the name;
- provisions registry access, data credentials, browser sign-in clients, DNS records and certificates for every registered environment;
- creates project-scoped CI runners in the project's own namespace and disables shared runners for it (the default branch must be protected);
- commits the public settings, starts the first pipeline, and waits for the required jobs and a healthy deployment.

`[READY]` means delivery and readiness succeeded; `[CANNOT DEPLOY]` names what is missing. Reruns are safe: they resume and never rotate existing secrets.

## Environments and promotion

| Environment | Default namespace | Example hostname | What it accepts |
| --- | --- | --- | --- |
| `int` | `apps-int` | `demo-int.example.com` | Snapshots from any branch, and releases |
| `uat` | `apps-uat` | `demo-uat.example.com` | Finalized releases from the default branch |
| `prod` | `apps` | `demo.example.com` | Finalized releases from the default branch |

The hostnames above use the `suffix` style; the default `nested` style gives `demo.int.example.com` and `demo.uat.example.com`. Environments run as namespaces on the platform cluster, or an environment can get its own application cluster. GitLab, Argo CD, Vault, the registry, Keycloak and the data services stay shared. Local `int` and `uat` namespaces get a resource quota.

To deploy, open **Build > Pipelines > New pipeline** in GitLab, set `PIPELINE_MODE=full` and choose the target. Promote an existing release to `uat` or `prod` without rebuilding by setting `RELEASE_VERSION`. Snapshots never reach `uat` or `prod`, and deploying `int` never moves the production pointer. Administrators can also deploy from `./install.sh` (**Deploy an application**) or:

```bash
scripts/deploy-application.py list
scripts/deploy-application.py deploy --application shop --environment prod --release-version 1.2.3
```

It succeeds only when the Application is `Synced` and `Healthy` at the new revision, then prints the application URLs.

## Workload rules

An admission policy pack checks workloads in application namespaces. It runs in warn and audit mode: changes are accepted with a warning, and `./install.sh --policy-report` lists existing violations.

- Images pinned by digest (`image@sha256:...`) and pulled from `registry.example.com`.
- CPU and memory requests and a memory limit.
- An `app` pod label, plus `swirl-cloud.io/owner` and `swirl-cloud.io/data-classification` (`public`, `internal`, `confidential` or `restricted`) workload labels.
- In `prod`: at least two replicas spread across servers and the `production` priority class; `--policy-report` also checks for a PodDisruptionBudget.

Name a priority class per environment (`production`, `preproduction` in `uat`, `integration` in `int`) so production keeps its memory when a server runs short.

## Hostnames and TLS

`APP_SUBDOMAIN` is one label for all environments. Onboarding creates proxied Cloudflare DNS records for exactly the hosts you declare and checks that they are covered by a certificate; application traffic uses the platform's shared certificate, whose key your workloads never receive. Platform hostnames (such as `keycloak.example.com`), wildcard hosts and Ingresses without a host are refused. The platform adds HSTS and `nosniff` headers; your application owns its Content Security Policy and framing. To show a tile on the portal, add `gethomepage.dev/*` annotations to your Ingress.

## Configuration and secrets

Secrets live in [Vault](https://developer.hashicorp.com/vault/docs) under `apps/<app>/<env>/...` and reach your pods through [External Secrets](https://external-secrets.io/). An admission policy lets an ExternalSecret read only its own application's keys, so one application cannot read another's credentials or the platform's. Values declared in the contract can be generated once and are never rotated by reruns.

Running pods keep the value they started with. In the `apps` namespace, opt in to automatic restarts by annotating the workload with `reloader.stakater.com/auto: "true"`; its Argo CD Application then needs an `ignoreDifferences` rule for the `reloader.stakater.com/last-reloaded-from` annotation.

## Network rules

Application namespaces refuse incoming connections by default. In `int` and `uat` namespaces the platform also limits outgoing traffic: pods reach their own namespace, cluster DNS, the platform services they use (PostgreSQL, Redis, Kafka, Vault, the registry), the test mail catcher, the trace gateway, the ingress, and HTTPS (port 443) on public internet addresses. In the shared `apps` namespace each application ships its own NetworkPolicy. Outbound rules work by address, not host name.

## Quality and security checks

SonarQube projects are created automatically for every repository with a running workload. Your repository provides `sonar-project.properties`, a `.sonar-auto.json` naming the quality job, CI rules that run only build, tests and analysis when `SONAR_SCAN_ONLY=true`, and a protected default branch so the job receives its `SONAR_TOKEN`. The platform requests an analysis when none exists or the latest is over 24 hours old.

Include the platform's security jobs in your pipeline:

```yaml
include:
  - project: <group>/swirl-cloud
    ref: main
    file: ci/security.gitlab-ci.yml

variables:
  SWIRL_IMAGE: $CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA
```

`swirl-secret-detection` fails on committed secrets. `swirl-dependency-scan` and `swirl-image-scan` report fixable Critical and High vulnerabilities and keep a CycloneDX SBOM; once they have run clean for a month, set `SWIRL_SECURITY_ENFORCE=true` so a fixable Critical vulnerability stops the pipeline before `prod`.

## Learn more

- [Databases, cache, messaging and secrets](data-services.md)
- [Dashboards, alerts, logs and traces](monitoring-and-logs.md)
- [Bring your applications and data](../migration/bring-your-applications.md)
- [Argo CD documentation](https://argo-cd.readthedocs.io/)
- [GitLab documentation](https://docs.gitlab.com/)
- [SonarQube documentation](https://docs.sonarsource.com/sonarqube-community-build/)
