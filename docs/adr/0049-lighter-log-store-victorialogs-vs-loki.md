# ADR 0049: Lighter Log Store — VictoriaLogs vs. Grafana Loki vs. Elasticsearch

- **Status:** Accepted (2026-12-13; proposed 2026-12-11)
- **Relates to:** TODO §32, §55, §63 (`light` sizing profile), [ADR 0080](0080-managed-service-model.md)

## Context

Two constraints push Swirl Cloud to offer an alternative log store beside the
existing Elasticsearch + Logstash + Kibana (ELK) stack:

1. **16 GiB small-company (`light`) profile (§63):** Even tuned down in
   `k8s/files/sizing/light.yaml`, ELK still reserves ~1.5 GiB of RAM and bursts
   above 3.5 GiB due to JVM overhead across three processes.
2. **Licence boundary for hosted / multi-client tiers (§32, §55):** Per the
   2026-11-28 licence decision, Elastic-2.0 / SSPL components (Elasticsearch
   and Kibana) are never offered to third parties as a hosted service. Multi-tenant
   customers still need searchable application logs and audit events in their
   console.

## Options Evaluated

| Criterion | VictoriaLogs | Grafana Loki | OpenSearch |
| --- | --- | --- | --- |
| Licence | **Apache-2.0** (hosted-safe) | AGPL-3.0-only (hosted-safe) | Apache-2.0 (hosted-safe) |
| Idle RAM footprint | **~128–256 MiB** (single Go binary) | ~256–512 MiB (monolith) | ~2–4 GiB (JVM) |
| High-cardinality fields (trace/pod/request IDs) | Native full-text & field indexing without label-cardinality explosions | Sensitive to label cardinality; requires strict relabelling | Full-text, high RAM/disk cost |
| Ingestion | Native JSON lines, Fluent Bit HTTP, Syslog, OTLP | Promtail / Fluent Bit / OTLP | Logstash / Fluent Bit |
| Multi-tenant isolation | Native `AccountID` / `ProjectID` headers | Native `X-Scope-OrgID` | Index-level RBAC |
| Grafana integration | Official VictoriaLogs datasource plugin | Built-in Grafana datasource | OpenSearch Dashboards |

## Decision

1. Keep **ELK** unchanged for existing single-company `standard` and `large`
   operator installations (preserving existing `security-detection` rules and
   `audit-seal.py` Elasticsearch exports).
2. Select **VictoriaLogs (Apache-2.0)** as the target log store for:
   - the **multi-tenant customer log viewer** (§50, §55) using strict per-tenant
     `AccountID`/`ProjectID` isolation (never exposing Kibana/Elasticsearch to
     third parties); and
   - future **ultra-light single-server installs** where ELK is opted out to
     reclaim an additional ~1.5 GiB RAM.
3. Keep `audit-seal.py` and `scripts/lib/cloud_evidence.py` format-compatible
   (daily gzipped NDJSON + SHA-256 hash-chained `MANIFEST.json`) so audit
   sealing works identically regardless of the backing log store.

## Consequences

- Zero migration risk for existing installations.
- Unblocks permissive Apache-2.0 multi-tenant customer log search without
  Elastic-2.0 licence exposure or Loki cardinality tuning traps.
- Requires adding VictoriaLogs image/digest to `config/third-party-licences.yaml`
  and implementing a VictoriaLogs export adapter in `scripts/audit-seal.py` when
  enabled.
