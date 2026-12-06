---
title: Dashboards, alerts, logs and traces
description: Find metrics in Grafana, logs and traces in Kibana, understand alerts and service levels, and read the monthly platform report.
order: 5
updated: 2026-12-06
---

Swirl Cloud collects metrics, logs and traces for the platform and for every application you deploy, without extra setup for the basics. This page shows where to look, what is collected automatically, what your application adds, how alerts and service levels work, and how long each kind of data is kept.

## Where to look

| Tool | Address | Shows |
| --- | --- | --- |
| [Grafana](https://grafana.com/docs/grafana/latest/) | `https://grafana.example.com` | Metrics dashboards, service levels, reports, cost and compliance |
| [Kibana](https://www.elastic.co/docs) | `https://kibana.example.com` | Logs, audit trails, Kubernetes events, application traces and errors |
| SonarQube | `https://sonarqube.example.com` | Source code quality |
| The portal | `https://cloud.example.com` | Live pod status of each application tile |

Administrators see everything. Members of `access-grafana` see every Grafana dashboard as Viewer, and members of the read-only profile (`platform-readers`) also read Kibana. See [the portal, sign-in and accounts](portal-and-accounts.md#people-and-access-groups).

Metrics come from [Prometheus](https://prometheus.io/docs/); logs are shipped by [Fluent Bit](https://docs.fluentbit.io/) into Elasticsearch.

## Dashboards in Grafana

The platform ships dashboards for Kubernetes, delivery and security, including **Ingress Traffic** (request rate, 5xx ratio and p95 latency per backend), **Service Levels**, **Platform Report**, **Compliance Evidence**, cost showback, capacity planning, Trivy vulnerability reports and ClamAV malware scanning.

Every application gets its own dashboard, **Applications / <application>**, generated from the workloads in its namespaces. CPU, memory, network, readiness and restarts need nothing from you. For your application's own metrics endpoint, annotate the **pod template**:

```yaml
metadata:
  annotations:
    prometheus.io/scrape: "true"
    prometheus.io/path: /metrics
    prometheus.io/port: "8080"
```

Dashboards appear within about a minute of a workload starting. Environments never merge: `int`, `uat` and `prod` each get their own view. To ship your own dashboards, put them in a ConfigMap labelled `grafana_dashboard: "1"`. Clone a generated dashboard before you customize it, because managed dashboards are overwritten.

## Logs in Kibana

Write your logs to standard output and standard error; the platform collects them from every application namespace. Each application gets a Kibana view, **Applications / <application> / Logs**, and each Grafana dashboard links to it. Filters organize data; they are not access controls.

An application can also ship its own Kibana dashboards and searches as `.ndjson` keys of a ConfigMap labelled `swirl-cloud.io/kibana-saved-objects: "true"`, as long as each object's ID starts with the application's name. It needs no Kibana credential.

The platform also keeps:

- **Kubernetes events** (evictions, out-of-memory kills, failed mounts, probe failures), which Kubernetes itself drops after an hour, in Kibana's **Kubernetes Events** search;
- **ingress access logs**, with the browser string and client address but never cookies, other headers or query strings;
- **audit trails** of sign-ins and administrator changes, database sign-ins and schema changes, and Kubernetes API changes and Secret reads.

## Application traces and errors

Applications send traces, errors and metrics with [OpenTelemetry](https://opentelemetry.io/docs/) to the platform's APM gateway, and Kibana's APM views show services, the path of one request across them, the time per step, and exceptions grouped per service beside the logs of the same request.

Add `"observability": {"tracing": true}` to the `deployment` block of your [onboarding contract](deploy-an-application.md#the-onboarding-contract). Onboarding writes the standard variables to Vault at `apps/<app>/<env>/observability`; read them into your pods with an ExternalSecret:

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://apm-gateway.infra.svc.cluster.local:4318   # gRPC: :4317
OTEL_SERVICE_NAME=shop-orders
OTEL_RESOURCE_ATTRIBUTES=deployment.environment.name=int,service.version=1.4.2
OTEL_TRACES_SAMPLER=parentbased_traceidratio
OTEL_TRACES_SAMPLER_ARG=1.0
```

Every request is sampled outside `prod` and a tenth in `prod` by default; an environment's `settings.json` can change this with `"traceSampleRate"` or turn tracing off, which sets `OTEL_SDK_DISABLED=true`. In the shared `apps` namespace, your own NetworkPolicy must allow egress to the gateway on ports 4317 and 4318. Never record request or response bodies, cookies, credentials or personal data in spans. The free Elastic licence has no service maps or tail-based sampling, and Kibana cannot notify you about a new error.

## Alerts

Prometheus alert rules cover capacity, workloads, jobs, storage, platform services, data stores, host health, certificates, security events and ingress. Every alert carries an `owner` label (`platform`, `security` or `application`) and links to a runbook. Alertmanager notifies once per cause: a server that is down silences the alerts of what runs on it, and a critical alert silences its own warning.

When notifications are on, every alert reaches the GitLab **Monitor > Alerts** page of the platform's project, and, with [platform mail](email.md) configured, critical and warning alerts are emailed: one message per alert name, batched every 15 minutes while it changes, repeated daily while it fires, then a resolution message. There is no chat or paging receiver and no public status page.

> **Note:** In the current release, alert notifications are paused by default: alerts appear in Alertmanager, Prometheus and Grafana but are not sent. See [alerts and incidents](../operations/alerts-and-incidents.md).

### Your application's own alerts

Keep alert rules in your repository and name the file in the contract (`"alerts": "infra/alerts.yaml"`). Onboarding checks and publishes it to the platform's Prometheus. Each rule needs a unique CamelCase name, the labels `owner: application` and `severity: warning` or `critical`, a `summary`, a `description` and an `https` `runbook_url`. Every series must be limited to your own namespaces (for example `namespace="apps-shop-int"`), so an application cannot watch another one or the platform. Rules load within a minute and get the label `application: <name>`. Applications on a separate cluster cannot publish alerts this way.

## Service levels

Every public endpoint of the platform and its applications has an availability objective of **99.5 % per 30 days**, an error budget of about 3.6 hours a month. Probes request `https://<host>/` every 30 seconds through public DNS, Cloudflare and the ingress, the same path as your users. A valid TLS answer with a 2xx status, a redirect, 401, 403 or 404 counts as available; a 5xx, a TLS error, a timeout or a DNS failure does not.

| Alert | Fires when |
| --- | --- |
| `SLOAvailabilityBudgetBurnFast` (critical) | Over 7.2 % of probes failed in the last hour and the last 5 minutes |
| `SLOAvailabilityBudgetBurnSlow` (warning) | Over 3 % failed in the last 6 hours and the last 30 minutes |

The **Service Levels** dashboard shows each endpoint's state, availability, remaining error budget and certificate lifetime. The platform also tracks data store availability, CI queue time, Argo CD sync failures, sign-in and registry probes. Because in-cluster probes fail with the cluster, an optional outage watch (a Cloudflare Worker deployed with `scripts/configure-outage-watch.py`) checks public endpoints from outside every five minutes and emails when one goes down and recovers.

## Platform reports

Every hour the platform copies availability, cost, compliance, vulnerability and alert figures from Prometheus into Elasticsearch, kept 13 months. Grafana's **Platform Report** dashboard turns them into a monthly report; export any table with **Inspect > Data > Download CSV**.

```bash
./install.sh --service-report --month 2026-11 --output service-report-2026-11.md
```

The monthly service report gives each endpoint's availability against the objective, excluding declared maintenance windows, and lists the month's incidents and help desk response times. Add `--sign-key` to sign it with an SSH key.

## How long data is kept

| Data | Kept |
| --- | --- |
| Container logs, traces and errors | 7 days (14 on the large sizing profile) |
| Prometheus metrics | 15 days or 1.5 GB (30 days on the large sizing profile) |
| Kubernetes events and API audit log | 30 days |
| Sign-in, administrator and database audit events | About a year |
| Platform report snapshots, malware scan results | 13 months |

Container logs, the API audit log and Prometheus metrics are not backed up; sign-in audit events and report snapshots are part of the nightly backup.

## Learn more

- [Alerts and incidents](../operations/alerts-and-incidents.md)
- [Capacity, sizing and cost reporting](../operations/capacity-and-costs.md)
- [Deploy an application](deploy-an-application.md)
- [Grafana documentation](https://grafana.com/docs/grafana/latest/)
- [Elastic documentation](https://www.elastic.co/docs)
- [OpenTelemetry documentation](https://opentelemetry.io/docs/)
