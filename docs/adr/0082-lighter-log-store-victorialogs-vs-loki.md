# ADR 0082: Lighter Log Store for Small-Company / Evaluation Profile — VictoriaLogs vs. Grafana Loki

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0034](0034-application-analytics-and-monitoring.md), [ADR 0080](0080-managed-service-model.md)

## Context

The default `standard` and `large` profiles run Elasticsearch + Logstash +
Kibana (ELK), which provides deep full-text security correlation and Elastic
APM ([ADR 0034](0034-application-analytics-and-monitoring.md)) for single-org
self-hosted installations, but requires ~1.5–4 GiB RAM even when squeezed into
`k8s/files/sizing/light.yaml` and cannot be offered to third parties as a
hosted/managed SaaS service under `Elastic-2.0` (§32). Small-company 16 GiB
evaluation servers (§26, §32) and multi-tenant managed tiers (§50, §54) need an
opt-in, OSI-licensed, ultra-low-RAM log store integrated directly into Grafana.

## Options Considered

### Option A: VictoriaLogs (`Apache-2.0`) — Recommended
- **Pros:**
  - Single static Go binary (~128–256 MiB RAM idle on a 16 GiB SME host — ~10x
    less RAM than ELK).
  - Permissive **`Apache-2.0`** licence (zero `Elastic-2.0` / `AGPL-3.0`
    restriction; safe for both self-hosted `light` profiles and multi-tenant
    managed SaaS).
  - Native JSON-lines / Fluent Bit / OpenTelemetry OTLP ingestion without
    Logstash, high-compression disk storage, full-text + structured field
    indexing (`LogsQL`), and an official Grafana datasource plugin.
- **Cons:**
  - Separate query language (`LogsQL`) from Kibana KQL; security detection jobs
    (`k8s/platform/security-detection.yaml`) currently query Elasticsearch DSL
    and require a dual-backend query adapter when ELK is absent.

### Option B: Grafana Loki (`AGPL-3.0`)
- **Pros:** Native built-in Grafana datasource (`LogQL`), mature Kubernetes
  ecosystem.
- **Cons:**
  - `AGPL-3.0` licence (adds network-copyleft disclosure obligations for
    managed SaaS modifications) and requires S3/chunk-index coordination with
    higher memory overhead on high-cardinality labels than VictoriaLogs.

## Decision

1. Keep **ELK** on `standard` / `large` single-organization self-hosted
   installations where Elastic APM and existing security-detection queries run
   today.
2. Adopt **VictoriaLogs (`Apache-2.0`)** as the opt-in **lighter log store**
   for:
   - the 16 GiB **small-company / evaluation `light` profile** (paired with
     optional SonarQube/Kafka toggles so full platform RAM stays well under
     10 GiB), and
   - **multi-tenant managed / Part V tiers** ([ADR 0080](0080-managed-service-model.md)),
     where `Elastic-2.0` is prohibited by §32.
3. Fluent Bit (`k8s/platform/logging.yaml`) ships JSON logs directly to
   VictoriaLogs's `/insert/jsonline` endpoint when `logStore: victorialogs` is
   selected, queried through Grafana (behind Keycloak SSO and RBAC).

## Consequences

- Cuts small-company log-stack RAM from ~1.5+ GiB (ELK) to ~256 MiB while
  giving managed multi-tenant deployments a 100% `Apache-2.0` log backend.
- Full ELK replacement for `security-detection` queries remains tracked as an
  explicit follow-up adapter before ELK can be omitted on security-audited
  installations.
