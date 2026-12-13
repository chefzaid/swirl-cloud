# ADR 0065: Outbound-Only Fleet Architecture and EU CRA Scope Boundary

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0033](0033-realms.md), [ADR 0057](0057-multi-client-tenancy-isolation-tiers.md)

## Context

Managed-service operators and European MSP partners (§39, §59) need a central
EU-hosted fleet overview across customer installations showing release version,
health, firing alert counts, backup age, certificate expiry, capacity headroom,
and compliance score — without creating an inbound remote-access backdoor or
turning the central fleet console into a mandatory runtime dependency that
pulls the console into EU Cyber Resilience Act (CRA) "remote data processing
solution" scope (Regulation (EU) 2024/2847 Art. 3(2)).

## Decision

1. **Strictly outbound-only, push-only agent:**
   - Each enrolled installation runs a read-only, PSS-`restricted` CronJob
     agent (`fleet.enabled: true`, off by default) that pushes one signed,
     schema-validated JSON heartbeat over HTTPS/TLS 1.3 to the EU-hosted Fleet
     Console.
   - **Zero inbound access:** the fleet console never opens SSH, Kubernetes
     API, Tailscale, or webhook connections back into the customer cluster and
     never dispatches remote execution commands.
2. **Zero-PII, customer-inspectable payload (`scripts/lib/cloud_fleet.py`):**
   - Heartbeats carry strictly bounded operational counters:
     `installation_id` (pseudonymous UUID), `platform_version`, `overall_health`,
     `firing_alert_count`, `backup_age_hours`, `min_cert_days_remaining`,
     `cpu_utilization_pct`, `memory_utilization_pct`, and
     `compliance_pass_ratio`.
   - Zero customer PII, zero user emails, zero hostnames/IPs, zero secrets,
     and zero application logs ever leave the installation; the exact last
     transmitted JSON payload is logged locally so the customer can inspect
     every field sent.
3. **Instant local disconnect & zero functional dependency (CRA boundary):**
   - Setting `fleet.enabled: false` (or blocking the outbound endpoint) stops
     heartbeats immediately with **zero impact** on installation operation,
     upgrades, SSO, backups, or compliance evidence packs.
   - Because every Swirl Cloud installation functions 100% autonomously without
     the fleet console, the console is strictly an optional external monitoring
     receiver rather than a CRA-scoped "remote data processing solution"
     required for the product to perform its functions.

## Consequences

- Partners and managed-service operators gain multi-installation visibility
  while preserving strict customer sovereignty, zero inbound blast radius, and
  clean CRA legal boundaries.
- Active remote troubleshooting or upgrades remain explicitly separated from
  fleet telemetry and require customer-approved, time-boxed support access
  (`support_access_broker.py`, <= 8h) or local `./install.sh --upgrade`.
