# Application Onboarding Contract

Applications opt into `add-repos.sh` by committing `infra/onboarding.json`, which
declares supported platform operations; repository scripts and playbooks are never
run. This page is for application authors; operators use
[repository onboarding](repository-onboarding.md). Version 2 (Swirl Demo App)
delivers to environment namespaces; version 1 remains for existing apps in `apps`.
See also the [namespace and discovery contract](../operations.md#namespace-and-discovery).

## Shared-platform contract (version 2)

The application has one default branch, one `.gitlab-ci.yml`, one registry and the
Argo CD template `infra/argocd/application.yaml`. CI renders
`infra/argocd/<env>.yaml` and `infra/environments/<env>/` from it for the selected
registered cluster. Version 2 uses the common [fields](#fields) plus exactly:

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

It rejects `bootstrap`, `vault` and a `DEPLOYMENT_ENVIRONMENT` pipeline variable.
Each environment's PostgreSQL role may hold at most 30 connections, and a
transaction left idle for 10 minutes is ended; size connection pools within that
(for example 10 per replica with up to three replicas). The shared server allows
100 connections in all (200 on the large sizing profile); the platform's own services are capped too (Keycloak 20 per
replica, SonarQube 15, Odoo 8 per process, Zammad 40, Vaultwarden 10). An environment's `settings.json` may also set
`"databaseTimeouts": {"statementSeconds": 30, "lockSeconds": 5}` (up to 3600 and
600): its role then ends statements and lock waits that run longer. Without the
setting there is no limit; removing it removes the limit at the next onboarding
run. Long migrations need a longer statement limit, or none, in that environment.
Kafka throttles each environment's user per broker: in
`int` and `uat` to 4 MiB/s produced and 8 MiB/s fetched, in `prod` to 16 and
32 MiB/s, with topic and partition creation limited to 5 (10 in `prod`)
partitions a second. A throttled client slows down rather than fails; size bulk
loads within these rates. Existing environments get the quotas when onboarding
next runs for them.

An application that sends email adds `"mail": true` to `deployment`. Onboarding
then writes its SMTP settings to Vault `apps/<app>/<env>/mail` for every
environment: in `prod` a login on the platform's application relay that may send
only as `<app>@<domain>`, in `int` and `uat` the
[mail catcher](platform-mail.md#non-production-mail), never a real relay
([application mail](platform-mail.md#application-mail)).
An application that sends traces adds `"observability": {"tracing": true}` to
`deployment`; an environment's `settings.json` may turn it off or on there and set
`"traceSampleRate"` (all requests outside `prod`, a tenth in `prod` by default).
Onboarding then writes the OpenTelemetry SDK variables for the APM gateway to Vault
`apps/<app>/<env>/observability`, or `OTEL_SDK_DISABLED=true` when tracing is off
([traces and errors](application-observability.md)). `errors` and `analytics` are
refused until the platform has browser error tracking and web analytics.
An application sets `priorityClassName` on its pods per environment: `production`
in `prod`, `preproduction` in `uat` and `integration` in `int`
([workload priorities](../operations.md#node-memory-and-eviction)). Without one,
its pods rank with the platform's standard services in every environment.
The template selects `infra/k8s` or `infra/overlays/ha` (initial replica profile).
Other apps stay on version 1 until migrated; onboarding changes no source code.

Onboarding commits a public copy of the central `infra/deployment-environments`
ConfigMap inventory. Per-target `settings.json` holds the shared `appSubdomain` plus
`trustedProxyCIDRs`, `highAvailability` and optional `databaseName`,
`databaseTimeouts` and `observability`; credentials and
kubeconfigs never enter Git. Platform domain, realm and existing target bindings
must match (cluster migration is deliberate). Reruns reject a changed saved
`appSubdomain`, since pinned environments still need their DNS and login callbacks.

- Each Application uses `applications-<env>`, the registered cluster name and
  namespace, and a full Git commit for its runtime source.
- CI offers an `int`/`uat`/`prod` selector (default `int`), updates only that
  Application and verifies destination, images and exact revision after sync.
- `int` may deploy branch snapshots; `uat`/`prod` need finalized releases, enforced
  by runners and admission rules ([delivery](../deployment.md#application-delivery)).
- The final pointer commit carries the [trailers](#required-delivery-behavior) and
  follows the pinned runtime commit; onboarding verifies both and Deployment
  readiness.

One registry credential serves all environments. Data credentials live in central
Vault at `apps/<app>/<env>/{database,redis,kafka}`; the `kubernetes-<env>` auth mount
cannot read other environments or admin paths. Browser clients use `<app>-<env>-web`
in the shared realm, with exact callbacks and matching JWT audiences. Operator flow:
[environment deployment](repository-onboarding.md#environment-deployment).

### Application alerts

An application keeps its alert rules in its own repository and names the file in
the contract: `"alerts": "infra/alerts.yaml"`, under `deployment` in version 2 and
at the top level in version 1, whose rules may read only `apps`. The file is a
Prometheus rules file (`groups:` of alerting rules). Onboarding checks it and
publishes it to the platform's Prometheus:

- only alerting rules, with unique CamelCase names, the labels
  `owner: application` and `severity: warning` or `critical`, and a `summary`,
  a `description` and an `https` `runbook_url` (the runbook lives with the
  application);
- every series an expression reads must be limited to the application's own
  namespaces on the shared cluster, with `namespace="apps"` or an alternation of
  exact names (`namespace=~"apps|apps-shop-int"`); an unscoped series, another
  namespace, `.*` or a selector by `__name__` is refused, so an application
  cannot watch another one or the platform;
- the running Prometheus's own `promtool` must accept the file, so a broken rule
  never stops Prometheus at its next start.

Each rule gets the label `application: <name>`, for routing to the application's
owner. The rules land in the ConfigMap `infra/application-alerts-<name>`, which a
sidecar of Prometheus loads within a minute; removing `alerts` from the contract
removes them at the next onboarding run. For a version-1 application, the same
step runs alone, for an application deployed before it was onboarded or a changed
rules file: `scripts/publish-application-alerts.py --application <name> --checkout
<checkout of its repository>`. Applications on a remote cluster are not
watched by the central Prometheus and cannot publish alerts this way.

## Shared application data

| Service | Sharing model |
|---|---|
| PostgreSQL | One service; per-environment databases and logins (`swirl_demo_app_int`, `_uat`, `_prod`), created by the application ([environment databases](#environment-databases)). |
| Redis | One cache; environment-prefixed keys and ACL users. |
| Kafka | One cluster; environment-prefixed topics/groups and SCRAM credentials. |

No data service runs on an application target. Redis ACLs isolate values, not
metadata: `KEYS`/`SCAN` (for eviction) list other environments' key names and `INFO`
shows server stats, so key names must not hold secrets or personal data.

Isolation requires authenticated Redis and Kafka. With anonymous Redis clients:

1. Stage a compatibility credential (current access unchanged):

   ```bash
   python3 scripts/configure-application-data.py \
     --config /secure/deployment-environments.yaml --prepare-legacy-auth
   ```

2. Move legacy consumers to Secret `infra/application-redis-legacy-auth`. OAuth2
   Proxy and DBGate read it after rollout; app owners wire it into runtime config.
   Verify clients reconnect. New environments always get restricted users.
3. Prepare the ACL profile (credentials only; no port or listener change). It writes
   the public [profile](../../config/application-data-values.yaml) outside the
   checkout and never overwrites a file. The admin password stays at Vault
   `infra/application-redis`.

   ```bash
   KUBECONFIG=/secure/platform.yaml python3 scripts/configure-application-data.py \
     --config /secure/deployment-environments.yaml \
     --prepare-auth --legacy-clients-migrated \
     --output-values /secure/application-data-values.yaml
   ```

4. Run `PLATFORM_HA_VALUES_FILE=/secure/application-data-values.yaml
   ./install-control-plane.sh`. This does not enable HA; later runs keep data auth
   and reject an implicit downgrade.

The gateway stays closed until `configure-application-data.py --config ... --check`
verifies authenticated Redis and the Kafka remote listeners on every broker.

### Environment databases

The application creates each environment's database and role with its own setup
Job (an Argo CD sync hook, like a version-1 application's), so it deploys the same
way anywhere; the platform creates neither. For each environment
`configure-application-data.py`:

- keeps the role's credential at `apps/<app>/<env>/database` (`username`
  `<app>_<env>`, `database`, `password`): the Job sets it on the role and the
  application signs in with it;
- provides the Job's login `<app>_<env>_provisioner` at
  `apps/<app>/<env>/postgres-admin` (`username`, `password`), the
  [provisioning login](#postgresql-provisioning-login) for that environment only;
- hands it the environment's role when that already exists (an installation from
  before 2026-12-02, whose role the platform created), so the Job can keep
  updating it;
- caps the role on the shared server once it exists: 30 connections, transactions
  left idle ended after 10 minutes, and `databaseTimeouts` from the environment's
  `settings.json`. A fresh environment's role gets them when its Job creates it
  (if the Job sets them) and from the next run in any case.

Both paths are read through the environment's secret store. Give the Job's Secret
only to the Job: the application's pods need the role's credential, not the login.

Onboarding never drops, empties or re-owns an existing database, such as the
production `swirl_demo_app_db`. To keep one: migrate ownership to the app role
(reviewed), store its credentials at `apps/swirl-demo-app/prod/database`, set
`"databaseName": "swirl_demo_app_db"` in the production `settings.json`, and rerun.
The `--adopt-existing-database` check refuses missing ownership or credentials.

### Data on application volumes

Databases on the shared PostgreSQL and MongoDB are in the nightly archive. Data
an application keeps on its own volume is archived only when its Deployment
declares it, with comma-separated absolute paths inside the main container:

```yaml
metadata:
  annotations:
    swirl-cloud.io/backup-sqlite: /data/app.sqlite
    swirl-cloud.io/backup-files: /data/uploads
```

The nightly backup copies each SQLite database with `VACUUM INTO` (the image's
`sqlite3`, else Node's `node:sqlite`) next to the database, so the volume must be
writable, and each directory with `tar`. A copy that fails fails the backup run
([coverage](../operations.md#coverage-and-recovery-points)).

### Field encryption

An application that stores sensitive fields (bank details, identity numbers)
can have Vault encrypt them: `"fieldEncryption": {"serviceAccount": "shop-server"}`
under `deployment`. Onboarding enables Vault's transit engine and creates, per
environment, a key `transit/keys/<app>-<env>` that cannot be exported or read,
and a role `<app>-transit` on the environment's Vault auth mount
(`auth/kubernetes-<env>`) for that service account in the environment's
namespace. Its policy allows only `transit/encrypt/<app>-<env>`,
`transit/decrypt/<app>-<env>` and `transit/rewrap/<app>-<env>`.

The application signs in to Vault with its service account token (audience
`vault`), sends `{"plaintext": base64(value)}` to the encrypt path and stores the
`vault:v1:...` ciphertext it gets back; decrypting reverses it. The key never
leaves Vault. `configure-application-data.py --environment prod --application
shop --field-encryption shop-server --rotate-transit-key` rotates it: new values
use the new version, old ciphertexts still decrypt, and `rewrap` moves them to
the newest version without exposing them.

### Production-like test data

`uat` or `int` can get a copy of the production database with its personal data
masked. The application keeps the masking in its repository, as SQL that
replaces or deletes names, e-mail addresses, phone numbers and free text (for
example `infra/anonymize.sql`, declared as `"anonymize": "infra/anonymize.sql"`
under `deployment` in its contract), and an administrator runs, from a checkout
of the application:

```bash
python3 scripts/refresh-test-data.py --config /secure/deployment-environments.yaml \
  --application shop --repository ../shop --to uat     # or --anonymize FILE
```

With `--repository`, the checkout must publish `shop-uat` (`infra/argocd/uat.yaml`),
so another application's masking never runs on this one's data. It asks to type
`shop-uat`, then runs one transaction on the shared PostgreSQL,
signed in as `uat`'s own role (its Vault credential), never as the platform's
administrator: it drops everything that role owns in its database, restores the
production dump, runs the masking, and checks every text column
for e-mail addresses outside reserved test domains (`example.com`, `.test`,
`.invalid`) and every column named like a phone number for numbers other than
zeros. Any failure, the check included, rolls the whole refresh back: `uat` keeps
its previous contents and no unmasked row is committed there. The masking file
is plain SQL that the server runs in one `EXECUTE`: psql meta-commands (`\set`,
`\i`, `\!`) and transaction control (`COMMIT`, `ROLLBACK`) are refused. Statement
logging is off for the role while the refresh runs. Each run writes a record (who, when, from where, the
masking file's SHA-256, the result) under `~/.local/state/swirl-cloud/test-data-refresh/`.
The check is a safety net, not a proof: mask every personal column, including
free text, in the SQL itself.

## Malware scanning

ClamAV runs in `infra` for every application (`k8s/platform/clamav.yaml`).
An application scans a file by opening TCP `clamav.<internal zone>:3310` (the
internal zone is `INTERNAL_DNS_ZONE`, for example `clamav.internal.example.com`,
or `clamav.infra.svc.cluster.local`) and speaking clamd's `INSTREAM` protocol:
send `zINSTREAM\0`, then the file in chunks each preceded by its length as a
4-byte big-endian integer, then a zero length. The answer is `stream: OK`,
`stream: <name> FOUND`, or `INSTREAM size limit exceeded. ERROR` beyond 52 MiB.
`zPING\0` answers `PONG`. Refuse the file on `FOUND`; treat any other answer, a
refused connection or a timeout as "cannot check now" and refuse it too, asking
the person to try again.

| Property | Value |
|---|---|
| Reachable from | `apps`, `corp` and namespaces labelled `swirl-cloud.io/application-workloads` |
| Largest file | 50 MB (`StreamMaxLength 52M`) |
| Time per file | A minute at most (`MaxScanTime`); allow 90 seconds before giving up |
| Parallel scans | 8 per replica, 16 in all; further connections wait |
| Availability | Two replicas, updated one at a time; a replica takes files only with a complete, loaded signature set |
| Signatures | A new replica starts from the official set its image carries; the differences since are checked every hour and loaded beside the current set, so scans never pause |
| Stored | The file nothing; its result (time, verdict, name, the sender's address) in `malware-scans-*` for 13 months |

What `FOUND` covers, besides malware signatures (the name tells which):

| Name | Refused because |
|---|---|
| `Heuristics.OLE2.ContainsMacros` | An Office document with VBA macros |
| `Heuristics.Encrypted.*` | An archive or document that needs a password to open, so it cannot be checked (a PDF that only restricts printing or copying is checked and passes) |
| `Heuristics.Limits.Exceeded.*` | An archive or document past a scan limit: 100 MB unpacked per file, 400 MB in all, 10 000 files, 17 levels of nesting, or a minute |
| `Heuristics.Broken.Executable` and other `Heuristics.*` | A damaged program or a structure that hides content |
| `PUA.*` | Potentially unwanted content, such as a PDF that runs JavaScript |

Tell the person which of these applies rather than "malware" for the
`Heuristics.*` and `PUA.*` names: the file may be theirs and harmless, and they
can send it another way (without macros, without a password, unpacked).

Every result is in Grafana's **ClamAV Malware Scanning** dashboard (also on the
portal, after CrowdSec): files scanned and refused, by result and category, the
refused files with their names and senders, and each replica's signatures, test
scans, threads and memory. A refused file raises `MalwareDetected` within five
minutes, naming the sending pod ([security detection](security-detection.md)).
ClamAV's own health has its alerts: `ClamAVUnavailable`, `ClamAVTestScanFailing`,
`ClamAVSignaturesOutdated`, `ClamAVSignaturesStale` and `ClamAVScanQueueBacklog`
([runbooks](alert-runbooks.md#malware-scanning)).

## Offboarding

Before removing an application, list everything the platform holds for it:

```bash
./add-repos.sh --remove shop --plan
```

It is read-only. It lists the application's Argo CD Applications and namespaces,
its GitLab project and Container Registry paths,
the public hostnames of their Ingresses (the DNS records and availability probes
to remove), their
volumes, the Vault paths its External Secrets read, its PostgreSQL roles and
databases, its MongoDB databases and users, its Redis ACL users, its Kafka users
and topics, its [mail relay](platform-mail.md#application-mail)
login, its [alert rules](#application-alerts) (`infra/application-alerts-shop`),
its cluster-local vulnerability exceptions (`infra/application-vulnerability-exceptions`) and
the Keycloak clients named after it,
then the order to follow: export the data first, delete the Argo CD
Applications (which also lets `application-discovery` prune the application's
auto-discovered Grafana/Kibana dashboards and blackbox probes), remove the DNS
records, clients, paths, roles, databases, Redis/Kafka users and
topics, the mail relay login (`scripts/configure-application-data.py --config
INVENTORY --application shop --remove-mail`), the alert rules and vulnerability
exceptions, archive the GitLab project, and check that `--status`, the access review
and the DNS zone show nothing left. A source it cannot read is listed as not
checked and the command exits 1. Rerun it at the end: it should find nothing.
The removal itself is not automated yet.

## Single-target compatibility (version 1)

One local Application with a repository-local Kustomize directory or Helm chart
(defaults only), in Argo CD's project `default`, which admits only `apps` on this
cluster, repositories on the platform GitLab, no cluster-scoped resources and no
RBAC ([what CI jobs may deploy](../security.md#what-ci-jobs-may-deploy)).
External charts, multi-source Applications and source overrides are unsupported.

## Onboarding declaration

Example: Application `catalog`, Kustomize at `infra/k8s`, CI jobs `verify` and
`release`:

```json
{
  "version": 1,
  "application": "infra/argocd/application.yaml",
  "inputs": [
    {"name": "APP_SUBDOMAIN", "label": "Public subdomain (@ for apex)", "type": "subdomain", "default": "catalog"}
  ],
  "files": [".gitlab-ci.yml", "infra/argocd/application.yaml", "infra/k8s/ingress.yaml", "infra/k8s/kustomization.yaml"],
  "replacements": [
    {"from": "catalog.example.com", "to": "{{APP_HOST}}"},
    {"from": "example-com-tls", "to": "{{TLS_SECRET_NAME}}"},
    {"from": "registry.example.com/team/catalog", "to": "{{REGISTRY_HOST}}/{{GITLAB_PROJECT_PATH}}"}
  ],
  "registry": {"path": "apps/catalog/registry"},
  "vault": [
    {"path": "apps/catalog/runtime", "fields": {"SIGNING_KEY": {"generate": 32, "encoding": "hex"}}}
  ],
  "dns": {"hosts": ["{{APP_HOST}}"]},
  "pipeline": {"variables": {"APP_ONBOARDING": "true"}, "jobs": ["verify", "release"]},
  "readiness": {"deployments": ["catalog"]}
}
```

Image settings must cover manifests and release helpers; hostname changes may touch
redirects, allowed origins and build-time URLs. Test a first render and a
changed-context rerun against the real pipeline.

## PostgreSQL provisioning login

An application owns its database: its own setup Job creates the database and its
role, so the application deploys the same way anywhere. On the shared server that
Job signs in with a provisioning login instead of the platform's administrator,
whose password the admission policy keeps out of `apps`:

- `scripts/provision-postgres-login.py --application <name> [--adopt-role ROLE]`
  (run by onboarding when the contract has `postgres`, or by an administrator)
  creates `<name>_provisioner` with `CREATEDB` and `CREATEROLE` only, and stores
  its password at `apps/<name>/postgres-admin`.
- A version-2 environment gets `<name>_<env>_provisioner` at
  `apps/<name>/<env>/postgres-admin` from `configure-application-data.py` (or
  `--environment <env>`), which may adopt only that environment's role
  ([environment databases](#environment-databases)).
- A login that already exists is updated only from the path holding its password,
  so one application never takes over another's login of the same name (a
  version-1 `shop-int` and a version-2 `shop` in `int` would share one).
- Since PostgreSQL 16 such a login manages only the roles it created or was given:
  it cannot change another application's or the platform's roles, drop their
  databases, create a superuser or grant itself a platform role.
- Roles it creates are its own (`createrole_self_grant = 'set, inherit'`), so it
  can create their database and grant on it. `--adopt-role` hands over a role the
  administrator created earlier, so the Job can keep updating its password.
- A role named after another application whose name extends this one's belongs
  to that application (the longest application with a folder under `apps/` in
  Vault whose name the role starts with): `swirl` may not adopt
  `swirl_website_user` while `swirl-website` exists.
- Its statements are not logged (they carry passwords); connections still are.
- In `ALTER ROLE`, leave out `NOSUPERUSER`, `NOREPLICATION` and `NOBYPASSRLS`:
  only a role holding those attributes may name them there (they are fine in
  `CREATE ROLE`, and the login could not grant them anyway).

The application's ExternalSecret reads `apps/<name>/postgres-admin` into the
Secret its Job already uses (`username`, `password`).

## Fields

| Field | Contract |
|---|---|
| `version` | `1` or `2`; unknown fields are rejected. |
| `application` | Version 1 deploys this default-branch Application into local `apps`; version 2 uses it as the template. |
| `inputs` | Unique `name` with optional `label`, `type`, `default`, `required`, `secret`. `APP_SUBDOMAIN` derives `APP_HOST`. |
| `files` | Unique, explicit local public files. No symlinks, outside paths, credential files, contract or saved settings. |
| `replacements` | Literal `from` and a `to` template; simultaneous longest-match, reusing prior bindings on reruns. |
| `registry` | Required Vault `path` for verified `read_registry`/`read_repository` credentials, also projected into Argo CD via External Secrets. |
| `vault` | Optional `path` + `fields`; each field has exactly one of `generate`, `value`, `input`. |
| `keycloak` | Optional `{"realm":"{{KEYCLOAK_REALM}}","file":"infra/keycloak/production-client.json"}` for a production public OIDC/PKCE client; list the file in `files` to render it. |
| `bootstrap` | Version 1 only. Optional YAML applied with the operator's credentials, so it only adds to `apps`: `Namespace` `apps` with no labels, `Role`, `RoleBinding`, `ExternalSecret`, nothing in `infra` or another namespace. A `Role` may only read `configmaps`, `pods`, `services`, `endpoints`, `endpointslices`, `deployments` and `statefulsets`, create or patch `events`, and hold `leases`. A `RoleBinding` binds a `Role` from the same files to service accounts in `apps`, or to the instance runner's `gitlab-runners/gitlab-ci-job` when the `Role` only reads (a pipeline watching its own rollout). The Argo CD repository credential is onboarding's own, so a bootstrap ExternalSecret in `infra` is refused with that reason. An `ExternalSecret` reads only `apps/<application>/...` through `vault-backend`. Each object is marked with its application, and one of the same name that belongs to another application is refused, not overwritten. Anything else (Secrets, workloads, RBAC, exec, tokens) is the platform operator's. |
| `postgres` | Version 1 only. `{"adoptRoles": [...]}`: the application creates its own database and role with its own setup Job, signing in with its provisioning login `<application>_provisioner` (Vault `apps/<application>/postgres-admin`: `username`, `password`) instead of the platform's administrator. It may create databases and roles and manage only those it created or adopted; `adoptRoles` names existing roles of the application (`<application>` or `<application>_...`, but not one named after a longer application such as `<application>-site`) to hand over, e.g. one the administrator created before; one not created yet (a fresh installation) is skipped, since the Job creates it and the login then owns it. See [PostgreSQL provisioning login](#postgresql-provisioning-login). |
| `dns` | Unique exact `hosts` in the public zone covering every rendered Ingress host; no wildcards. |
| `pipeline` | `variables` include `APP_ONBOARDING: "true"`; `jobs` lists required automatic jobs. Reserved: `ONBOARDING_EXPECTED_SHA`, `ONBOARDING_RUN_ID`. |
| `readiness` | `deployments` checked in `apps` after the Application is `Synced`/`Healthy`. |
| `alerts` | Version 1. Optional rules file under `infra/` that reads only `apps`; see [application alerts](#application-alerts). Version 2 puts it under `deployment`. |

Input types: `string`, `subdomain` (one label or `@`) and `cidrs` (comma-separated
networks). Only `APP_SUBDOMAIN` maps `@` to the apex, so an alias such as
`{{ALIAS}}.{{PUBLIC_DOMAIN}}` needs a real label. Inputs are required unless
`required:false`; defaults may use context values and reruns offer prior choices.

A hidden credential that keeps its stored value uses `secret:true`,
`required:false`, `default:""` and appears only in a Vault field, e.g.
`"API_KEY":{"input":"PROVIDER_API_KEY"}`. Empty input keeps the stored value; a
missing required value stops setup. Secrets never go in files, replacements or
pipeline variables.

Registry/Vault paths stay under `apps/<Application-name>/`. `generate` takes 16-256
random bytes, `hex` or `base64`; `value` is a literal default. Writes are
version-checked and only add missing fields: a different supplied credential fails
rather than rotating, changed declarations never rotate populated values, and
deleted versions need explicit recovery. Invalid registry credentials can be
replaced while prior tokens stay valid.

The Keycloak file must define a public HTTPS client using Authorization Code with
PKCE `S256`, limited to declared hosts; password, implicit and service-account
grants are disabled. The helper verifies realm, ownership and scopes, then
reconciles scopes and group/audience mappers. It never imports demo realms, users or
secrets.

## Public rendering context

| Values | Meaning |
|---|---|
| `PUBLIC_DOMAIN`, `INTERNAL_DNS_ZONE`, `TLS_SECRET_NAME` | Public zone, private service zone, shared TLS Secret. |
| `APP_SUBDOMAIN`, `APP_HOST` | Declared label and computed public hostname. |
| `GITLAB_PROJECT_PATH`, `GITLAB_PROJECT_ID`, `DEFAULT_BRANCH` | Imported destination identity and branch. |
| `GITLAB_PUBLIC_URL`, `GITLAB_INTERNAL_URL`, `GITLAB_REPOSITORY_URL` | Public base, internal API base, internal clone URL (setup port-forward not saved). |
| `REGISTRY_HOST`, `REGISTRY_PUSH_HOST` | Public pull host and internal CI push endpoint. |
| `GITHUB_OWNER`, `GITHUB_REPOSITORY` | Imported GitHub source. |
| `KEYCLOAK_REALM` | Existing realm, from the SSO issuer unless supplied. |
| `POD_CIDR` | Pod network, default `10.42.0.0/16`; set `K3S_CLUSTER_CIDR` if different. |
| `PLATFORM_SECURITY_PROJECT_PATH` | Helper-image project: platform Application repository plus `/security`. |
| `SONAR_PROJECT_KEY` | GitLab project path with `/` as `:`. |

Explicit `PLATFORM_DOMAIN`, `INTERNAL_DNS_ZONE` and `KEYCLOAK_REALM` win; then the
installed `swirl-cloud` Application's Helm parameters, `valuesObject` and inline
values; then CoreDNS and OAuth2 Proxy's issuer. The private zone is never guessed
from the public domain; missing settings stop deployment. If
`PLATFORM_SECURITY_PROJECT_PATH` is used and undiscoverable, interactive setup
prompts and unattended setup requires it.

Inputs add context names but never override platform values.
`infra/onboarding-values.json` stores version `1`, public `context` and `bindings`
(original literal to last rendered value), never secrets; the journal stays outside
Git. Declare `spec.source.targetRevision: HEAD` and no revision replacements.
Rendering writes the real default branch, GitLab URL and `infra` namespace, keeping
the source path/profile; it accepts `HEAD` or the current or saved default branch.
Release jobs must preserve these choices.

## Required delivery behavior

The default-branch pipeline accepts source `api` and runs its declared jobs
automatically with `APP_ONBOARDING=true`. Manual releases are unaffected;
source-analysis follows the [scanner contract](../operations.md#scanner-contract).

Before publishing, require `CI_COMMIT_SHA` to equal a valid `ONBOARDING_EXPECTED_SHA`,
the default branch and source `api`. Reject an advanced branch before changing
desired state. Configuration commits use `[skip ci]`, so the onboarding pipeline
owns first publication. The final GitOps commit (branch tip) must carry:

```text
Onboarding-Pipeline: <CI_PIPELINE_ID>
Onboarding-Source: <CI_COMMIT_SHA>
```

The helper verifies these and source ancestry. Version 1 deploys the tip; version 2
reads its selected Application and verifies the preceding pinned runtime commit.
`ONBOARDING_RUN_ID` identifies the request for recovery after a lost response; never
override or save it.

The release pipeline publishes immutable images, commits their selection and applies
the committed Application (restoring paused auto-sync), then waits for its revision
and health checks. The helper requires every declared job to succeed, Argo CD's exact
revision and Application/Deployment health. Optional reports may stay manual if
unlisted. See [reruns and recovery](repository-onboarding.md#automation-and-reruns).
