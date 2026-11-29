# ADR 0034: Application Analytics and Monitoring

- Status: Proposed (chosen by the owner on 2026-11-29; confirmed when the first component is deployed)
- Date: 2026-11-29

## Context

The platform tells an application team whether its pods run (Prometheus,
Grafana) and what they logged (Elasticsearch, Kibana). It does not tell them who
visits the site, which exception a user hit, or where a slow request spent its
time. Three open items named candidates without choosing: web analytics (§40),
error tracking (§35) and tracing (§38).

The owner asked on 2026-11-29 for a benchmark of web analytics tools, and chose
to rely on the Grafana and Elastic stacks already installed for monitoring
rather than add separate services. The benchmark read the projects' own
repositories and documentation that day, and comparison articles that are
mostly written by vendors (listed under Sources, used for facts about each
product and not for their rankings). GitHub stars are those shown that day and
stand in for use, which nobody publishes.

| Candidate | Finding |
|---|---|
| Matomo | GPL-3.0, about 21 900 stars, the oldest and the widest in free reports. Funnels, heatmaps and session recording are paid plugins. Needs PHP 8.1 or later and MySQL 8.0 or MariaDB 10.6 or later. |
| Umami | MIT, about 39 300 stars, PostgreSQL only. Lighter, with fewer reports. |
| Plausible Community Edition | AGPL-3.0. Lacks funnels and single sign-on, which the hosted service keeps. |
| PostHog | Its self-hosted edition is "made for hobbyists", without support, and expected to struggle past a few hundred thousand events. |
| OpenPanel | AGPL-3.0, on PostgreSQL, Redis, ClickHouse and Redpanda. |

No candidate is a standard.

## Decision

- **Web analytics: Matomo**, free core only, on the MariaDB data service (§48),
  configured for the CNIL's consent exemption.
- **Traces, errors and browser page loads: Elastic APM** on the platform's
  Elasticsearch and Kibana. Applications send OpenTelemetry (OTLP), through
  Elastic's OpenTelemetry SDKs or the standard ones, to one gateway in `infra`:
  Elastic Agent in OpenTelemetry mode, which Elastic names as the self-managed
  path ("Elastic Agent running as a gateway is required for full APM
  functionality"; APM Server's own OTLP intake is called "a legacy path").
  Kibana shows services, traces and errors grouped per service beside the logs
  of the same request; browser page loads come from Elastic's RUM JavaScript
  agent, shown in Kibana's User Experience app. Grafana keeps the metrics.

## Rationale

- Matomo is the one the owner named, the longest established and the widest in
  free reports, and configuration guides for the CNIL exemption exist for it.
  It is the only choice that adds a database engine, which §48 already planned
  for WordPress.
- Grafana with Prometheus already answers "is it up and how busy is it", and
  Elasticsearch with Kibana already answers "what did it log". The missing
  piece is the path of one request and the exceptions it raised. Elastic APM
  stores both in the Elasticsearch the platform runs and backs up, so the
  addition is one gateway, with no new data store, sign-in or console.
- Logs and traces in the same store let Kibana go from a trace to its logs.
- The licence is the one already accepted for Elasticsearch, Kibana and
  Filebeat (Elastic-2.0 in the licence register). Its clause against offering
  the software as a managed service is a question the licensing ADR (§32)
  already has to answer for those; this adds no new one.
- Applications speak the standard (OTLP), so the store can be replaced later
  without touching them.

## Consequences

- New services: Matomo with MariaDB, and the Elastic Agent gateway. Each gets
  single sign-on where it has a user interface (Kibana's is already behind
  Keycloak), backups, a restore test and an entry in the sizing profiles.
- Traces and errors take Elasticsearch space: their retention follows container
  logs (7 days in `standard`, 14 in `large`) and their growth is measured before
  `prod` applications turn them on.
- Traces, error reports and visit records can hold personal data. Retention,
  scrubbing and the purpose of each are written in the processing records, and
  the CNIL exemption for Matomo rests on the installation's own self-assessment,
  which the CNIL says does not prejudge its analysis.
- Not verified, to check before implementation: which of these APM features
  the free Basic licence includes (Elastic's subscription matrix could not be
  read; its footnote says "Alerting rules based on anomaly detection or SLOs are
  only available on Platinum and Enterprise tiers"), which Kibana alert
  connectors Basic allows, and how Matomo signs in through Keycloak.
- The implementation is TODO §53.

## Sources

Read 2026-11-29. *(V)* marks a page written by a vendor of one of the products.

- Web analytics: [Plausible Community Edition](https://github.com/plausible/community-edition), [PostHog self-hosting disclaimer](https://posthog.com/docs/self-host/open-source/disclaimer) *(V)*, [wz-it comparison](https://wz-it.com/en/blog/plausible-umami-matomo-comparison/) *(V)*, [Databuddy](https://databuddy.cc/blog/best-self-hosted-web-analytics-developers-2026) *(V)*, [OpenPanel](https://openpanel.dev/articles/open-source-web-analytics) *(V)*, [CNIL, audience measurement](https://www.cnil.fr/fr/solutions-pour-la-mesure-daudience) (page dated 2025-07-04; it names no product).
- Elastic: [OpenTelemetry with Elastic](https://www.elastic.co/docs/solutions/observability/get-started/opentelemetry/start-with-otel), [switching to OpenTelemetry](https://www.elastic.co/docs/solutions/observability/get-started/opentelemetry/switch-to-otel), [APM Server API](https://www.elastic.co/docs/solutions/observability/apm/apm-server/api), [subscriptions](https://www.elastic.co/subscriptions).
