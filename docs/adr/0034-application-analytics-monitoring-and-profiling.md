# ADR 0034: Application Analytics, Monitoring and Profiling

- Status: Proposed (chosen from the benchmark of 2026-11-29 at the owner's request; confirmed when the first component is deployed)
- Date: 2026-11-29

## Context

The platform tells an application team whether its pods run (Prometheus, Grafana)
and what they logged (Elasticsearch, Kibana). It does not tell them who visits
the site, which exception a user hit, where a slow request spent its time, or
which function burns the CPU. Three open items named candidates without choosing
(web analytics in §40, error tracking in §35, OpenTelemetry in §38), and nothing
covered profiling.

The owner asked for a benchmark of the tools for the front end, the back end and
profiling, and for the most used, most complete and most standard one in each
category. The benchmark read the projects' own repositories and documentation on
2026-11-29, and comparison articles that are mostly written by vendors (listed
under Sources, used for facts about each product and not for their rankings).
GitHub stars are those shown that day and stand in for use, which nobody
publishes.

| Category | Candidates | Finding |
|---|---|---|
| Web analytics | Matomo, Umami, Plausible Community Edition, PostHog, OpenPanel | Matomo (GPL-3.0, about 21 900 stars) is the oldest and has the widest free reporting; its funnels, heatmaps and session recording are paid plugins. Umami (MIT, about 39 300 stars, PostgreSQL only) is lighter and has more stars but fewer reports. Plausible's Community Edition lacks funnels and single sign-on. PostHog calls its self-hosted edition "made for hobbyists", without support, and expects trouble past a few hundred thousand events. No candidate is a standard. |
| Errors, front end and back end | Sentry self-hosted, GlitchTip, OpenReplay | Sentry's SDKs (MIT) are the de facto standard and the most used. Sentry's server is under the Functional Source License, which forbids "offering a commercial version of Sentry" for two years after each release; upstream describes the self-hosted edition as packaged for "low-volume deployments and proofs-of-concept", and it needs Kafka, ClickHouse, PostgreSQL and Redis (secondary source). GlitchTip accepts the same SDKs on PostgreSQL 14 or later, with Valkey optional and 512 MB of memory, and documents OpenID Connect sign-in with Keycloak. OpenReplay is session replay first (AGPL-3.0 with a commercial `ee/` directory). |
| Tracing and request performance | OpenTelemetry with Jaeger, Grafana Tempo, SigNoz, OpenObserve, Uptrace, Apache SkyWalking or Elastic APM | OpenTelemetry is the standard for instrumentation and transport (a CNCF project; traces, metrics and logs are stable, per a secondary source). Jaeger is a CNCF graduated project since 2019, its version 2 is built on the OpenTelemetry Collector, and it stores traces in Elasticsearch, which the platform runs. Tempo 3 (AGPL-3.0) recommends object storage in production and calls local disk "supported for dev/test". SigNoz (about 32 000 stars) is the most complete single product, but brings ClickHouse and a second console beside Grafana, with single sign-on in its paid edition (secondary source). OpenObserve keeps single sign-on for its Enterprise edition. Elastic APM is under the Elastic License by default. |
| Continuous profiling | Grafana Pyroscope, the OpenTelemetry eBPF profiler, Parca | Pyroscope (AGPL-3.0, about 11 700 stars) is the most used and the only complete one read: storage, queries, comparison of two periods, and ingestion from language SDKs, Grafana Alloy and OTLP. Its version 2 writes straight to object storage. OpenTelemetry's profiles signal is in public Alpha ("should not be used for critical production workloads"), and its eBPF profiler only collects. Parca was not verified. |
| Browser performance | Grafana Faro Web SDK, Sentry's browser SDK, OpenReplay | Faro (Apache-2.0) measures Web Vitals and sends logs and traces. Grafana Alloy's receiver for it is generally available but hands logs to Loki components; the OpenTelemetry Collector's receiver is alpha. |

## Decision

Applications are instrumented with the standard of each category, and the
platform stores the data in what it already runs wherever that is possible.

- **Web analytics: Matomo**, free core only, on the MariaDB data service (§48),
  configured for the CNIL's consent exemption.
- **Errors: the Sentry SDKs, sending to GlitchTip** on the platform's PostgreSQL,
  signed in through Keycloak.
- **Tracing: OpenTelemetry** (the Collector, and the Operator's automatic
  instrumentation) **with Jaeger 2 storing in the platform's Elasticsearch**.
  Request rate, errors and duration are derived from spans into Prometheus, and
  Grafana shows traces beside logs and metrics.
- **Profiling: Grafana Pyroscope**, shown in Grafana, fed by the language SDKs
  first. It waits for in-cluster object storage (§34).
- **Browser performance: the Grafana Faro Web SDK**, after tracing is live and
  once the Collector's Faro receiver has left alpha.

## Rationale

- Matomo is the one the owner named, the longest established and the widest in
  free reports, and configuration guides for the CNIL exemption exist for it (on
  matomo.org and cnil.fr, found by search and not read). It is the only choice
  that adds a database engine, which §48 already planned for WordPress and
  BookStack.
- An application that uses a Sentry SDK is not tied to a server: the address it
  sends to (the DSN) is a setting. GlitchTip fits on the existing PostgreSQL.
  Sentry's own server would bring Kafka and ClickHouse, and its licence is a risk
  for a platform sold as a managed service.
- An application that speaks OTLP to the Collector is not tied to a trace store
  either. Jaeger needs no new data store and no object storage, and its project
  and OpenTelemetry are both CNCF graduated. Tempo can replace it behind the
  Collector if trace volume outgrows Elasticsearch once object storage exists.
- SigNoz, OpenObserve and Uptrace would each duplicate Grafana, Prometheus and
  Elasticsearch with a ClickHouse-based copy.
- Pyroscope is the profiling store that OpenTelemetry's own eBPF profiler names
  as an open-source backend, and it accepts OTLP profiles, so collection can
  move to the standard signal when it is stable without changing the store.

## Consequences

- One collector receives application telemetry; applications never address
  Jaeger, Elasticsearch or Pyroscope directly.
- New services: Matomo and MariaDB, GlitchTip, the OpenTelemetry Collector and
  Operator, Jaeger, and later Pyroscope. Each gets single sign-on and an access
  group (ADR 0031), backups, a restore test and an entry in the sizing profiles.
- Traces, error reports and visit records can hold personal data. Retention,
  scrubbing and the purpose of each are written in the processing records, and
  the CNIL exemption for Matomo rests on the installation's own self-assessment,
  which the CNIL says does not prejudge its analysis.
- Not verified in this benchmark, to check before each installation: GlitchTip's
  licence (its experimental Rust repository is MIT), Jaeger's support for the
  platform's Elasticsearch version, how Matomo signs in through Keycloak, and
  whether Pyroscope can run without object storage.
- The implementation is TODO §53.

## Sources

Read 2026-11-29. *(V)* marks a page written by a vendor of one of the products.

- Web analytics: [Plausible Community Edition](https://github.com/plausible/community-edition), [PostHog self-hosting disclaimer](https://posthog.com/docs/self-host/open-source/disclaimer) *(V)*, [wz-it comparison](https://wz-it.com/en/blog/plausible-umami-matomo-comparison/) *(V)*, [Databuddy](https://databuddy.cc/blog/best-self-hosted-web-analytics-developers-2026) *(V)*, [OpenPanel](https://openpanel.dev/articles/open-source-web-analytics) *(V)*, [CNIL, audience measurement](https://www.cnil.fr/fr/solutions-pour-la-mesure-daudience) (page dated 2025-07-04; it names no product).
- Errors: [Sentry licensing](https://open.sentry.io/licensing), [Sentry self-hosted](https://github.com/getsentry/self-hosted), [GlitchTip installation](https://glitchtip.com/documentation/install), [OpenReplay](https://github.com/openreplay/openreplay).
- Tracing: [Jaeger at the CNCF](https://www.cncf.io/projects/jaeger/), [Tempo deployment modes](https://grafana.com/docs/tempo/latest/reference-tempo-architecture/deployment-modes/), [SigNoz](https://github.com/SigNoz/signoz), [OpenObserve](https://github.com/openobserve/openobserve), [Uptrace](https://github.com/uptrace/uptrace), [SkyWalking](https://github.com/apache/skywalking), [Dash0 comparison](https://dash0.com/comparisons/best-apm-tools) *(V)*, [SigNoz comparison](https://signoz.io/blog/open-source-apm-tools/) *(V)*, [Pydantic comparison](https://pydantic.dev/articles/best-opentelemetry-backends) *(V)*.
- Profiling: [OpenTelemetry profiles in Alpha](https://opentelemetry.io/blog/2026/profiles-alpha/), [OpenTelemetry eBPF profiler](https://github.com/open-telemetry/opentelemetry-ebpf-profiler), [Pyroscope](https://github.com/grafana/pyroscope), [Pyroscope 2.0](https://grafana.com/blog/pyroscope-2-0-release) *(V)*.
- Browser performance: [Faro Web SDK](https://github.com/grafana/faro-web-sdk), [Alloy `faro.receiver`](https://grafana.com/docs/alloy/v1.22/reference/components/faro/faro.receiver/), [Collector Faro receiver](https://explorer.opentelemetry.io/collector/components/contrib/faroreceiver).
