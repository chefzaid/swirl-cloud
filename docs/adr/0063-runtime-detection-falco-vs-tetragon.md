# ADR 0063: Runtime Security Detection — Tetragon vs. Falco

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0055](0055-cluster-network-flannel-vs-cilium.md)

## Context

Swirl Cloud already performs static image scanning (Trivy), Pod Security
Standards enforcement, Kubernetes audit detection rules, and host integrity
checks (AIDE / rkhunter). Regulated buyers (NIS2, DORA, ISO 27001 A.8.16)
increasingly require real-time **kernel runtime detection** catching interactive
shells inside production containers, unexpected outbound connections,
cryptomining binaries, reads of sensitive host files (`/etc/shadow`, service
account tokens), and privilege escalation attempts, with alerts routed through
Alertmanager and indexed in Elasticsearch (§37).

## Options Considered

### Option A: Cilium Tetragon (`Apache-2.0`, CNCF)

- **Pros:**
  - Permissive `Apache-2.0` licence with native Kubernetes pod/namespace
    metadata enrichment in-kernel via CO-RE eBPF (zero kernel-header build
    required on Ubuntu 26.04 LTS / Talos Linux).
  - Supports both **observability-only alerting** and optional synchronous
    in-kernel **enforcement** (`Sigkill` / `Override` via declarative
    `TracingPolicy` CRDs) to block privilege escalation before a syscall
    completes.
  - Shares the eBPF operational model and Cilium ecosystem selected for HA and
    strict-sovereignty clusters in [ADR 0055](0055-cluster-network-flannel-vs-cilium.md).
  - Exports structured JSON events (picked up directly by Fluent Bit into
    `security-runtime-*`) and Prometheus metrics (`tetragon_events_total`).
- **Cons:**
  - Writing custom `TracingPolicy` selectors requires stricter review than
    Falco's high-level macro syntax; Swirl Cloud therefore ships a curated,
    version-controlled policy pack rather than ad-hoc policies.

### Option B: Falco (`Apache-2.0`, CNCF Graduated)

- **Pros:**
  - Large library of out-of-the-box community detection rules and mature
    modern-eBPF driver (`modern_ebpf`).
- **Cons:**
  - Detection-only (cannot synchronously stop a malicious syscall in-kernel)
    and requires `falcosidekick` as an extra component to fan out to
    Alertmanager and Elasticsearch.

## Decision

Adopt **Cilium Tetragon** (`Apache-2.0`) as Swirl Cloud's opt-in runtime
security engine (`runtimeDetection.enabled: true`):

1. **Curated TracingPolicy pack:** ship five baseline policies in audit/alert
   mode first — interactive shell in `apps*` containers, sensitive file reads
   (`/etc/shadow`, `/var/run/secrets`), unexpected egress/socket creation,
   privilege escalation (`setuid`/`ptrace`/namespace escape), and known
   cryptominer process patterns.
2. **Observability integration:** stream Tetragon JSON logs through Fluent Bit
   into `security-runtime-*` indices and expose Prometheus alerts routed to
   Alertmanager with runbooks.
3. **Profile boundary:** disabled by default on `light` (16 GiB) installations;
   enabled in strict/regulated sector profiles once tuned to avoid false
   positives.
4. **Detection-only fallback:** Falco (`modern_ebpf`) remains a documented
   detection-only alternative for customers who already standardize on Falco
   rule packs.

## Consequences

- Operators gain real-time kernel-level visibility into container compromises
  aligned with Swirl Cloud's Cilium roadmap and Elasticsearch/Alertmanager
  pipeline.
- Curated `TracingPolicy` rules must pass noise/false-positive tuning in audit
  mode before enabling any `Sigkill` enforcement action.
