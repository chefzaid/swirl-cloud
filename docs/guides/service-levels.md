# Service Levels

Every public endpoint of the platform and its applications has an availability
objective of **99.5 %** per 30 days: an error budget of 0.5 %, about 3.6 hours a
month. The platform measures it continuously and alerts when the budget burns too
fast; the same figures back the service levels promised to users or customers.

## How availability is measured

The blackbox exporter in `infra` probes `https://<host>/` every 30 seconds for every
Ingress host (wildcards skipped). Prometheus discovers the hosts, so a new endpoint
is measured as soon as its Ingress exists.

Probes go out through public DNS, Cloudflare and Traefik, the users' path. Success
is valid TLS with 2xx, a redirect, 401, 403 or 404, so login redirects and
Access-protected hosts count as available. Failure is 5xx, a Cloudflare origin
error, a TLS error, a timeout or a DNS failure.

In-cluster probes cannot report a whole-cluster or network outage, because
Prometheus and Alertmanager fail with it; the [outage watch](#outage-watch) covers
that.

## Outage watch

**Status:** removed from the live installation on 2026-10-26 at the owner's
request (its down and recovery emails were too frequent); see TODO.md.

`scripts/configure-outage-watch.py` deploys a Cloudflare Worker that checks public
endpoints every five minutes from outside the cluster
([ADR 0030](../adr/0030-outage-watch-outside-the-cluster.md)). It emails the alert
recipients through the [platform mail](platform-mail.md) relay when an endpoint goes
down and when it recovers, so it still reports when the cluster, its node or GitLab
is down.

- Scope: every Ingress host of the platform, Odoo and production applications not
  gated by Cloudflare Access (Access answers at the edge). `int` and `uat` hosts are
  excluded.
- An answer below 500 is up. Two failed checks in a row (5xx, timeout or failed
  connection) mark an endpoint down. Each change sends one email that also lists
  what is still down.
- The Worker has no route, is kept off `workers.dev` and keeps state in a Durable
  Object, within Cloudflare's free plan. Durable Objects need a `workers.dev`
  subdomain on the account, so the configurator creates one named after the
  organization if missing. No history is kept; the probes remain the measurement.

Its emails are notifications, so the installer never deploys it: an operator
does, on a control plane with `CLOUDFLARE_API_TOKEN` exported (the token also needs
Account **Workers Scripts Edit**). Where it runs, installer reruns with Cloudflare
and platform mail configured keep its hosts and relay current
(`--if-deployed`); where it was removed, it stays removed.

```bash
scripts/configure-outage-watch.py              # deploy, or update the hosts and relay
scripts/configure-outage-watch.py --report     # email every endpoint's status after the next check
scripts/configure-outage-watch.py --drill 20   # a simulated endpoint fails for 20 minutes
scripts/configure-outage-watch.py --remove     # delete the Worker and its state
```

A drill sends `[DOWN]` within ten minutes and `[UP]` after it ends; then rerun
without `--drill` to drop the simulated endpoint.

## Alerts

[Multi-window burn-rate](https://sre.google/workbook/alerting-on-slos/) alerts page
for real outages and ignore single failed probes:

| Alert | Fires when | Budget left at this rate |
| --- | --- | --- |
| `SLOAvailabilityBudgetBurnFast` (critical) | over 7.2 % of probes failed in the last hour and the last 5 minutes | about 2 days |
| `SLOAvailabilityBudgetBurnSlow` (warning) | over 3 % failed in the last 6 hours and the last 30 minutes | about 5 days |

Both carry `owner: application` for application namespaces and `owner: platform`
otherwise, and link to their [runbook](alert-runbooks.md#sloavailabilitybudgetburnfast).

| Series | Meaning |
| --- | --- |
| `probe_success{job="availability-probes",instance,namespace}` | 1 when the last probe succeeded |
| `swirl_cloud_slo:probe_success:ratio_rate5m` (also `30m`, `1h`, `6h`) | Share of successful probes per endpoint |
| `swirl_cloud_slo:objective` | The availability objective (0.995) |

## Other indicators

| Series | Meaning |
| --- | --- |
| `swirl_cloud_sli:datastore_up{service}` | Shared PostgreSQL, MongoDB, Redis and Kafka reachable by their exporters (1 or 0); with HA PostgreSQL active, its CloudNativePG instances |
| `swirl_cloud_sli:ci_queue_seconds:p90_6h` | Time nine in ten CI jobs waited for a runner over six hours |
| `swirl_cloud_sli:ci_platform_failures:ratio_rate6h` | CI jobs failed by the runner, the system or a timeout (script failures and cancellations excluded) |
| `swirl_cloud_sli:argocd_sync_failures:ratio_rate6h` | Argo CD sync operations that failed |
| `swirl_signin_probe_success{target}` | The probe account signed in through Keycloak's login page on OAuth2 Proxy (`oauth2-proxy`) and on Vault's OIDC sign-in (`vault`) at its last run, every five minutes (1 or 0) |
| `swirl_page_probe_success{host,path}` | The page behind each Ingress host and path loaded inside the cluster without being empty, cut off or an error, every minute (1 or 0); `swirl_page_probe_page_seen` tells whether a whole page was read |
| `probe_success{job="registry-probes",instance}` | The registry API answers an anonymous `GET /v2/` with `401` and its version header, through the public edge and inside the cluster (1 or 0); a 403 challenge page counts as available for the generic probe but not here |
| `swirl_registry_push_pull_probe_success{repository}` | The scheduled synthetic OCI v2 probe (`scripts/configure-registry-probe.sh`) pushed a tiny manifest with a dedicated `read_registry` + `write_registry` token and verified its pulled SHA-256 digest (1 or 0) |

[`CIJobsQueueingLong`](alert-runbooks.md#cijobsqueueinglong) fires when CI queue
time stays above ten minutes for an hour; data stores alert through
[`DatastoreDown`](alert-runbooks.md#datastoredown), the registry through
[`RegistryApiUnavailable`](alert-runbooks.md#registryapiunavailable) and
[`RegistryPushPullProbeFailing`](alert-runbooks.md#registrypushpullprobefailing),
and sign-in through [`SignInProbeFailing`](alert-runbooks.md#signinprobefailing).

The page probe (`k8s/platform/page-probe.yaml`) covers what the availability
probes cannot: they count any answer below 500 as available, so a sign-in
redirect at the edge hides an empty page behind it. The page probe enters
through Traefik inside the cluster, follows redirects on the same host and
reads each page to its end. Prometheus finds the Ingresses by itself, so a new
service or application is covered without any change. Where a sign-in still
hides the page, the Ingress names a page that loads without a session;
[`PageProbeBlind`](alert-runbooks.md#pageprobeblind) fires for a host with none,
and [`PageProbeFailing`](alert-runbooks.md#pageprobefailing) for a broken page.
It proves the page arrives whole, not that its scripts then run in a browser,
and it does not read Longhorn's interface, which answers only Traefik.

The sign-in probe (`k8s/platform/signin-probe.yaml`) uses the platform realm's
`signin-probe` account, which belongs to no group: a job on every sync keeps it
enabled, without pending actions or lockout, and removes any group or role
someone gives it. So a working sign-in ends with the tool admitting the account
and refusing access: OAuth2 Proxy sets its session, and Vault answers that the
account's groups do not match its administrators' role. A wrong client secret, a
broken login page or a stuck account fails it at the step the probe logs
(`kubectl -n infra logs deploy/signin-probe`). Its sign-ins appear in the
identity events every five minutes under that name.

## Monthly service report

```bash
./install.sh --notice add --maintenance --service GitLab --from 2026-11-20T22:00 --until 2026-11-20T23:00 --en "GitLab upgrade"
./install.sh --service-report --month 2026-11 --output service-report-2026-11.md [--sign-key ~/.ssh/report_ed25519]
```

A notice added with `--maintenance` is also kept as a declared maintenance window
(the ConfigMap `infra/swirl-cloud-maintenance-windows`, 400 days), and silences
Alertmanager for that time: the alerts on the service's address (its
availability probes and service levels, matched by its host on the portal), or
every alert for `*`. The notice is not saved when the silence cannot be made,
and `--notice remove` expires it; other alerts about the service (its pods, its
volumes) still fire. The report
reads each endpoint's hourly availability from the platform reports, leaves out
the hours that overlap a window for its service (matched by the service's host
on the portal; `*` covers every endpoint), and gives each endpoint's monthly
availability against the objective (99.5 % unless `--objective` says otherwise),
with the hours measured, excluded and below full availability. It exits 1 when
an endpoint missed the objective. `--sign-key` signs it with `ssh-keygen -Y sign`
(namespace `swirl-cloud-service-report`); check with `ssh-keygen -Y verify`.

The report also lists the month's incidents from the
[incident register](incident-response.md#record-the-incident): GitLab issues of
type *Incident* or labelled `incident` that were open at any time in the month,
with the severity, start, resolution and services affected that the Incident
template records (the issue's creation and closing times when those fields are
empty). Support response times come from the support desk (Zammad): the tickets
opened in the month, how many were answered and closed, the median and 90th
percentile time to the first response in wall-clock time, and the tickets still
waiting for one. A source the report cannot read is named in its section; the
rest of the report is unaffected.

## Game days

`./install.sh --game-day --namespace apps-int --record` runs a pod-loss drill: it
deletes one running pod of each Deployment, measures how long each takes to be
fully available again (`--timeout`, default 300 seconds) and probes the
environment's endpoints throughout. The namespace defaults to `apps-int`. It
refuses namespaces labelled `swirl-cloud.io/application-environment: prod`,
reserved platform namespaces, and unlabelled ones unless `--force`. `--plan`
runs all safety checks and previews the targets without changing anything.
`--record` stores the result in the [platform reports](platform-reports.md)
(**Game days** table) and marks the monthly `game-day` duty in the control
calendar when it passes.

Additional scenarios for disposable hosts (each requires `--disposable-host`
unless `--plan`):

- `--scenario dns-failure`: deletes a CoreDNS pod in `kube-system` and measures
  rollout recovery while probing `--namespace` endpoints.
- `--scenario node-loss [--node WORKER]`: refuses single-node clusters and
  control-plane nodes, drains one worker node, verifies Deployments in
  `--namespace` recover, and always uncordons the node afterwards.
- `--scenario storage-degradation [--volume VOL]`: refuses single-replica
  volumes, deletes one running replica of a healthy multi-replica Longhorn
  volume, and measures rebuild time back to `healthy`.

To run the non-production `pod-loss` drill automatically every month (keeping
the 31-day control-calendar duty current without touching production), install
the systemd timer on a control plane:

```bash
sudo scripts/configure-game-day-schedule.sh --namespace apps-int
```

Run drills monthly and after changing replica counts, probes or start-up
behaviour; a single-replica service is down until its replacement is ready.

## Dashboard and reports

Grafana's **Service Levels** dashboard (Applications folder) shows each endpoint's
state, availability, remaining error budget, probe time, HTTP status and certificate
lifetime, plus failing endpoints over time. Prometheus keeps only recent history;
monthly availability comes from hourly snapshots in the
[platform reports](platform-reports.md). The `service-availability` control of the
[compliance evidence](compliance-evidence.md) fails while a budget-burn alert fires.

## Related Guides

- [Alert runbooks](alert-runbooks.md)
- [Operations](../operations.md)
- [Compliance evidence](compliance-evidence.md)
