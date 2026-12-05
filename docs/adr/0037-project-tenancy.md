# ADR 0037: Projects, a Namespace per Project and Environment

- Status: Proposed (awaiting the owner's decision, TODO Needs Input)
- Date: 2026-12-05

## Context

The platform knows applications and environments, not teams. Environments are
namespaces shared by every application (`apps-int`, `apps-uat`, and `apps` for
`prod`, ADR 0024), so the boundaries between two teams' applications are
admission policies and Vault paths, not Kubernetes itself:

- Any workload in a shared namespace can mount another application's Secrets and
  run as its ServiceAccounts; admission keeps ExternalSecrets to their own paths,
  but nothing keeps a pod to its own Secrets.
- Quotas, LimitRanges and NetworkPolicies apply to a whole environment; one
  team's runaway workload uses the others' budget.
- Argo CD AppProjects, Grafana, Kibana, GitLab and Vault have no notion of a team,
  so everything a developer does beyond pushing code needs `platform-admins` or a
  per-service access group (ADR 0031).

The platform API, its role-bound tokens, the CLI and preview environments (TODO
§35, §52) need a unit of ownership to scope every call to, and the role model
(§34) needs one to grant owner, developer and viewer on. Since ADR 0036, `infra`
admits other namespaces by label, so new namespaces fit without changing it.
Independent client organizations (§50) are a separate question that builds on
this one.

## Options

1. **A namespace per project and environment (proposed).** A project groups the
   applications of one team. Each project gets `<project>-<environment>` for
   every registered environment (`shop-int`, `shop-uat`, `shop-prod`), labelled
   with the project and environment, with the environment's default-deny
   ingress and egress, its own ResourceQuota and LimitRange, an Argo CD
   AppProject limited to the project's namespaces and repositories, a GitLab
   subgroup, Keycloak groups for owner, developer and viewer in the staff realm
   (ADR 0033), a Vault policy over its applications' paths, a Grafana folder and
   a Kibana space.
   - Kubernetes enforces the boundary: Secrets, ServiceAccounts, RBAC, quotas and
     network rules are per namespace, and every tool above has a matching scope.
   - Works on one server; a namespace costs nothing to run.
   - Applications move from the shared environment namespaces one at a time;
     the shared namespaces stay until the last one has moved.
2. **Keep shared environment namespaces** and add per-team rules. Kubernetes RBAC
   cannot limit by label, so a team allowed to read Secrets in `apps-int` reads
   every team's; this keeps today's gaps.
3. **A virtual cluster per project** (vCluster). Each project gets its own API
   server and may install its own CRDs and cluster-wide objects.
   - The strongest separation short of a cluster, but an API server and syncer
     per project (hundreds of MiB each), a second place for network, storage and
     observability rules, and a product to keep updated. It fits the §50 clients
     who need their own cluster API, not teams of one company.
4. **A cluster per project** (remote targets, ADR 0024). Physical separation at
   the cost of servers; already possible for a project's `prod`.

## Proposed decision

Option 1 as the default for every project, with options 3 and 4 as upgrades for a
project or client that needs them (§50's tiers 2 and 3), declared in the same
project file so moving up needs no new onboarding.

- A project is declared in Git (`projects/<name>.yaml`: owners, applications,
  environments, quotas, data services) and reconciled by a platform API job; a
  merge request is the change record.
- Project names are DNS labels of at most 40 characters, never `infra`, `corp`,
  `apps`, `default`, `kube-*`, `gitlab-runners*` or `host-agents`, so every
  `<project>-<environment>` is valid and cannot shadow a platform namespace.
- Projects reach each other only through what their declaration lists (a service
  and port), and `infra` only on what ADR 0036 lists for application namespaces.
- Each project's runners live in `gitlab-runners-<project>`, as version-2
  delivery already does per GitLab project.

## Consequences

- Done when, for two test projects, a developer of one is refused reading
  Secrets, logs and exec in the other's namespaces, its pods cannot reach the
  other's, and its ExternalSecrets cannot read the other's Vault paths.
- Environment namespaces become per project: Argo CD destinations, the Vault
  Kubernetes auth roles and the application contract name the project's
  namespace instead of `apps-<environment>`.
- The version-1 applications' move (TODO Needs Input › version-1 applications)
  should land in a project directly rather than in the shared namespaces.
