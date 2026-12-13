# ADR 0061: Energy and Carbon Showback — Kepler vs. Scaphandre

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0044](0044-immutable-node-os-talos-vs-ubuntu.md)

## Context

European enterprise buyers preparing Corporate Sustainability Reporting
Directive (CSRD) and GHG Protocol Scope 2 disclosures ask their cloud and IT
suppliers for measured per-workload electricity consumption (kWh/month) and
carbon footprint (kgCO2e/month) alongside financial cost showback (§34). Swirl
Cloud already splits each server's monthly cost across namespaces, workloads,
and teams (`k8s/files/prometheus/rules.yaml`, `scripts/lib/team_cost_showback.py`).
Energy and carbon showback must follow the same model using measured server
power (Intel/AMD RAPL or Redfish/IPMI BMC) converted with a dated, sourced
hosting-country grid carbon intensity factor.

## Options Considered

### Option A: Kepler (`Apache-2.0`, CNCF Sandbox)

- **Pros:**
  - Native Kubernetes DaemonSet exporter with first-class `pod_name`,
    `container_namespace`, and `node` Prometheus labels
    (`kepler_node_platform_joules_total`, `kepler_container_joules_total`).
  - Reads Intel/AMD RAPL power zones directly on bare-metal Linux servers and
    falls back to IPMI/Redfish BMC sensors or calibrated power models where RAPL
    counters are restricted.
  - Permissive `Apache-2.0` licence under CNCF governance with zero external
    telemetry.
- **Cons:**
  - Requires read access to `/sys/class/powercap` (RAPL) and eBPF kernel
    tracepoints in a dedicated system DaemonSet, so it must remain strictly
    opt-in (`energyShowback.enabled: true`) and isolated to `infra`.

### Option B: Scaphandre (`Apache-2.0`)

- **Pros:**
  - Lightweight Rust exporter with mature Intel RAPL and QEMU/KVM VM power
    attribution support.
- **Cons:**
  - Primary design targets host-level systemd / libvirt daemons rather than
    Kubernetes-native namespace/pod label correlation, requiring extra relabeling
    machinery to map container cgroups onto Kubernetes workloads.

## Decision

Adopt **Kepler** (`Apache-2.0`) as Swirl Cloud's opt-in per-node power exporter
(`energyShowback.enabled: true`):

1. **Power measurement:** Kepler scrapes RAPL/BMC Joules per node and exports
   `kepler_node_platform_joules_total` to Prometheus.
2. **Proportional allocation:** Prometheus recording rules
   (`swirl_cloud_energy_node_kwh_monthly`, `swirl_cloud_energy_namespace_kwh_monthly`,
   `swirl_cloud_carbon_namespace_kgco2e_monthly`,
   `swirl_cloud_carbon_total_kgco2e_monthly`) convert node Watts to monthly kWh
   (`Watts × 730 / 1000`) and allocate energy and Scope 2 carbon across
   namespaces and workloads using the same CPU/memory share as Cost Showback so
   allocated + idle energy equals measured server energy.
3. **Dated grid intensity:** Hosting-country electricity carbon intensity
   (`gCO2e/kWh`) is recorded with explicit `country`, `source` (EEA / national
   TSO such as RTE Eco2mix), and `intensity_date` labels
   (`scripts/lib/carbon_showback.py`).
4. **Reporting:** Hourly snapshots record monthly energy and carbon figures in
   `platform-reports-*` for CSRD/GHG Scope 2 reporting and sovereign cloud
   sustainability evidence (`SOV-8`).
5. **Fallback:** Scaphandre remains a supported host-level fallback on bare
   Linux nodes without eBPF tracepoint support.

## Consequences

- Customers opting into `energyShowback.enabled: true` obtain auditable monthly
  kWh and kgCO2e figures per namespace, workload, and team with dated official
  grid intensity provenance.
- Single-node and `light` installations without `energyShowback.enabled` incur
  zero extra RAM or DaemonSet overhead.
