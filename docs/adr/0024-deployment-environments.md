# ADR 0024: Serve Environments From Registered Targets With Isolated Shared Data

- Status: Accepted
- Date: 2026-09-24
- Amended: 2026-09-26, 2026-09-30, 2026-12-13

## Context

Applications need `int`, `uat` and `prod` environments. Running a full platform per
environment would triple GitLab, Vault, Keycloak and databases. Environments must
still be unable to read one another's data, credentials or deployment targets.

## Decision

- Register each environment as a target with
  [`configure-deployment-environments.py`](../../scripts/configure-deployment-environments.py):
  `mode: local` creates `apps-int` and `apps-uat` on the platform cluster with a
  restricted AppProject, a dedicated Vault store and auth mount, network policies
  and a ResourceQuota. Local `prod` uses the shared `apps` namespace with its own
  AppProject, Vault store and auth mount; that namespace's network, quota and
  admission rules stay platform-owned because other applications share it.
  `mode: remote` registers a separate K3s cluster bootstrapped by
  `install-application-cluster.sh` and reached over Tailscale.
- Publish only verified targets in `infra/deployment-environments`; CI reads that
  public inventory and rejects missing targets or changed bindings.
- Keep data services shared but authenticated: one PostgreSQL with per-environment
  databases and logins, Redis ACL users restricted to key prefixes, Kafka SCRAM
  users restricted to topic and group prefixes (`applicationData.enabled`).
- Give each version-2 project integration and protected-release runners whose
  admission rules bind Applications to their assigned destinations.
- Support `suffix` (`app-int.example.com`) and `nested` hostname styles.

## Rationale

Environments share operational tooling while keeping blast radius limited by
namespace, credentials, quotas and admission. Remote targets allow production
isolation without duplicating platform services.

## Consequences

Local environments share the cluster's outages and capacity. Local `prod` has no
environment quota and shares its namespace, and so its ingress boundary, with the
single-environment applications. Redis key names are
visible across environments through `KEYS`/`SCAN`; the owner accepted this on
2026-11-29, so key names must not hold secrets or personal data. Remote clusters lack central
telemetry and support one control plane per target. Legacy `apps` workloads keep
anonymous access until migrated.

## Amendment (2026-12-13): Installation-Chosen Environments & Per-Application Isolation

- `int`, `uat`, and `prod` remain the suggested default environment set and render
  identically for existing installations.
- Installations may instead declare any ordered list of environments (for example
  `dev -> qa -> staging -> prod` or `staging -> eu-live`), provided every entry
  has a valid DNS label name, an explicit `kind` (`development`, `testing`,
  `staging`, or `production`), at least one `production` environment, and no
  non-production stage ordered after a `production` stage
  (`scripts/lib/custom_environments.py`).
- Platform behavior — priority class, automated vs. manual release promotion,
  protected release runners, alert severity, trace sample rate, mail catcher, and
  test-data masking — is derived strictly from the environment `kind`, never from
  hardcoded names (`scripts/compile-app-contract.py --environments-file`,
  emitting `infra/promotion-order.json`).
- Version-2 single-file contracts also generate per-application isolated
  namespaces (`apps-<app>-<env>`) with PSS `restricted` enforcement, bounded
  `ResourceQuota` (explicitly covering `production` environments), `LimitRange`,
  an isolated Argo CD `AppProject`, and per-application Keycloak groups
  (`project-<app>-owner`, `project-<app>-developer`, `project-<app>-viewer`),
  implementing the recommended option of [ADR 0037](0037-multi-tenancy-isolation.md).
