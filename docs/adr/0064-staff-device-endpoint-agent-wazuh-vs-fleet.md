# ADR 0064: Staff Device Coverage — Fleet + osquery vs. Wazuh

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0033](0033-realms.md), [ADR 0059](0059-staff-endpoint-backup.md)

## Context

Most SME security incidents originate on employee laptops rather than servers,
yet Swirl Cloud's Compliance Evidence catalog currently covers server and
cluster controls only (§37). To answer ISO 27001 A.8.1, NIS2 Art. 21(2), and
cyber-insurance questionnaires completely, Swirl Cloud needs an opt-in endpoint
posture agent enrolled through Keycloak on Linux, macOS, and Windows staff
computers reporting OS version, patch level, disk encryption (LUKS / FileVault
/ BitLocker), screen lock, and antivirus status, with drift alerts and
per-device evidence in Grafana.

## Options Considered

### Option A: Fleet (`MIT` core) + osquery (`Apache-2.0` / `GPL-2.0`)

- **Pros:**
  - Lightweight, declarative SQL-based endpoint visibility (`osqueryd`) across
    Linux, macOS, and Windows with minimal laptop CPU/battery impact.
  - Native **OpenID Connect (Keycloak)** sign-in for IT administrators and
    clean REST API for exporting compliance posture pass/fail metrics directly
    into Prometheus and Swirl Cloud's Compliance Evidence dashboard.
  - Zero duplicate search cluster: Fleet persists state in MySQL/MariaDB +
    Redis instead of shipping a second multi-gigabyte search engine.
  - Clean separation between privacy-preserving compliance posture checks
    (disk encryption, OS patch age, screen lock) and invasive employee
    surveillance.
- **Cons:**
  - Requires MariaDB/MySQL (tracked in §48) and focuses on posture/MDM queries
    rather than deep host IDS signature matching (covered on servers by AIDE,
    rkhunter, CrowdSec, and Tetragon).

### Option B: Wazuh (`GPL-2.0`)

- **Pros:**
  - Full XDR/FIM/SIEM agent with built-in vulnerability detection and active
    response.
- **Cons:**
  - Bundles a heavy Wazuh Indexer (OpenSearch fork) and Wazuh Dashboard that
    duplicate Swirl Cloud's existing Elasticsearch + Kibana stack, adding 4–8
    GiB RAM overhead on single-node and SME installations.

## Decision

Adopt **Fleet + osquery** as Swirl Cloud's opt-in staff device compliance
service (`endpointCoverage.enabled: true`):

1. **Standard posture policy pack:** ship five baseline osquery policies —
   full-disk encryption enabled, OS security patches within 14 days, automatic
   screen lock <= 5 minutes, host firewall active, and endpoint AV/malware
   protection running.
2. **Identity & transport:** Fleet server runs in `infra` behind Traefik +
   Keycloak OIDC; staff laptops enroll over TLS with per-device client keys and
   zero password authentication.
3. **Compliance integration:** export aggregated pass/fail gauges
   (`swirl_cloud_endpoint_policy_passing_ratio`) into Prometheus so staff
   device compliance joins the monthly signed evidence pack and Asset Inventory
   (§36).

## Consequences

- SME installations gain auditable workstation compliance evidence without
  deploying a second search/SIEM cluster.
- Fleet requires the opt-in MariaDB service (§48) when enabled.
