# ADR 0078: Sites and Connected Devices — MQTT Broker, Time-Series Store & Edge Sync

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0037](0037-project-tenancy.md), [ADR 0073](0073-sovereign-vpn-and-node-mesh-netbird-vs-headscale.md)

## Context

Industrial, retail, warehouse, and logistics companies operate remote sites
with sensors, PLCs, and gateways that must publish telemetry reliably even when
site internet uplinks drop for hours (§45). Swirl Cloud needs an opt-in
open-source MQTT ingestion broker, an SQL-queryable time-series database
feeding Grafana dashboards and alerts, and a store-and-forward edge pattern.

## Options Considered

### MQTT Broker
1. **Eclipse Mosquitto (`EPL-2.0`) — Default / Edge & SME core:**
   - **Pros:** Tiny C footprint (~32–64 MiB RAM), clean PSS-`restricted`
     container, native **MQTT v5 bridging with persistent disk queuing**
     (`autosave_interval`, `max_queued_messages`), mTLS client certificates, and
     per-topic ACLs.
   - **Cons:** Single-process architecture; scales to tens of thousands of
     devices per broker rather than millions.
2. **EMQX (`Apache-2.0` OSS) — High-scale opt-in tier:**
   - **Pros:** Distributed Erlang cluster supporting 100k+ concurrent MQTT
     connections and built-in rule engine.
   - **Cons:** Much larger memory footprint (~1.5+ GiB RAM per node) and
     commercial enterprise gating on several connector plugins.

### Time-Series Store
- **TimescaleDB (`Apache-2.0` edition on PostgreSQL 17):**
  - **Pros:** Runs as an extension inside Swirl Cloud's standard **PostgreSQL
    17** ecosystem (zero unfamiliar query language, full SQL joins with
    business/asset metadata, automatic hypertable chunk retention, native
    Grafana PostgreSQL datasource).
  - **Cons:** Must explicitly pin the **`Apache-2.0` build** (avoiding Timescale
    License (TSL) non-OSI features such as proprietary compression policies
    unless approved under §32 licence-freedom policy).

## Decision

1. Adopt **Eclipse Mosquitto** (`EPL-2.0`) as the default opt-in MQTT broker
   both in the central cluster (`iot.enabled: true`) and on **remote edge
   nodes** (e.g., Raspberry Pi / industrial Linux gateway running K3s or
   systemd Mosquitto).
2. Adopt **PostgreSQL 17 with TimescaleDB (`Apache-2.0` build)** as the
   time-series telemetry store, paired with a lightweight MQTT-to-SQL ingester
   (Telegraf `MIT` or Go bridge) writing to hypertables with Grafana dashboards
   and Prometheus/Grafana alerts.
3. **Offline-first edge sync:**
   - Remote sites connect to the central broker over **mTLS** inside the
     **WireGuard/NetBird** mesh ([ADR 0073](0073-sovereign-vpn-and-node-mesh-netbird-vs-headscale.md)).
   - The edge Mosquitto instance buffers QoS 1/2 sensor messages to local disk
     during uplink outages (validated for >= 1 hour offline) and automatically
     drains the backlog in timestamp order upon reconnection, preserving
     sensor-generated UTC timestamps so Grafana plots have zero gaps.
   - **EMQX (`Apache-2.0`)** remains the documented scale-out broker for fleets
     exceeding 25,000 concurrent devices.

## Consequences

- Delivers reliable offline-capable site telemetry on minimal hardware with
  100% OSI-approved open-source components (`EPL-2.0`, `Apache-2.0`, `MIT`).
- Reuses PostgreSQL backup, PITR, and Grafana alerting workflows already proven
  in Swirl Cloud.
