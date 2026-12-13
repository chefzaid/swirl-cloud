# ADR 0056: In-Cluster Encrypted Connections (Internal CA TLS vs. Network mTLS)

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0038](0038-post-quantum-transport.md), [ADR 0042](0042-edge-without-cloudflare.md), [ADR 0055](0055-cluster-network-flannel-vs-cilium.md)

## Context

Today TLS terminates at Traefik (TLS 1.3 with hybrid post-quantum key exchange, [ADR 0038](0038-post-quantum-transport.md)). Behind Traefik, internal cluster traffic — Vault (`:8200`), single-node PostgreSQL (`:5432`), Redis (`:6379`), Kafka (`:9092`), MongoDB, Keycloak, Elasticsearch, and GitLab — traverses pod networks in plaintext.

Regulated buyers (NIS2, DORA, ISO/IEC 27001 A.8.24, HDS) ask two concrete questions during audits:
1. Is traffic containing secrets, credentials, and business data encrypted between workloads — including workloads co-located on the same server?
2. Are plaintext listeners closed so a misconfigured client cannot silently downgrade?

## Options Considered

1. **Network-layer encryption only (Cilium / Flannel WireGuard):**
   Encrypts packets crossing between physical nodes, but **does not** encrypt same-node pod-to-pod traffic (which stays on the local host bridge/veth) and does not provide application-layer service identity or close plaintext ports. Insufficient on its own for single-node clusters or auditors inspecting service TLS configs.
2. **Application-layer TLS via an Internal CA (`cert-manager` + Vault PKI):**
   Issues short-lived X.509 certificates (<=90 days, auto-renewed) to every platform service and distributes the internal CA bundle (`swirl-cloud-internal-ca`) to every namespace via `trust-manager` / ConfigMap sync. Works identically on single-node and multi-node clusters, encrypts same-node traffic, and allows closing plaintext ports.
3. **Service-mesh mTLS (Cilium Mutual Auth / SPIRE):**
   Transparently authenticates pod-to-pod identity at the kernel/SPIFFE layer, complementing application TLS on Cilium clusters without requiring protocol-specific changes in legacy services.

## Decision

Adopt a **two-layer defense-in-depth architecture**, anchored on **Internal CA Application TLS** as the universal requirement across single-node and multi-node profiles:

1. **Universal Layer — Internal CA via `cert-manager` (backed by Vault PKI or cluster Issuer):**
   - Root CA generated offline / inside Vault PKI (key backed up inside the encrypted recovery archive, expiry tracked in `config/expiry-calendar.yaml`).
   - Short-lived leaf certificates (30–90 days, auto-renewed by `cert-manager` from [ADR 0042](0042-edge-without-cloudflare.md)) issued to each platform service.
   - Public CA certificate distributed into every application and platform namespace (`ConfigMap/swirl-cloud-internal-ca`) and injected into onboarding contracts.
2. **Phased Migration Order (by data sensitivity, with dual-port deprecation window):**
   - **Phase 1 (Secrets):** Vault (`https://vault.infra.svc.cluster.local:8200`), External Secrets Operator, and Vault unseal helper.
   - **Phase 2 (Data Stores):** PostgreSQL (`ssl=on`, `sslmode=require`, already native in CloudNativePG HA), Redis (`tls-port 6380`, `port 0`), Kafka (`SASL_SSL` on `9093`, retiring anonymous `PLAINTEXT` `9092`), and MongoDB (`tlsMode=requireTLS`).
   - **Phase 3 (Identity & Platform):** Keycloak, Elasticsearch, GitLab, and internal Registry mirror.
3. **Multi-Node Transport Layer:**
   Combine Internal CA TLS with Cilium WireGuard inter-node encryption ([ADR 0055](0055-cluster-network-flannel-vs-cilium.md)) on multi-node clusters so even non-TLS management/control traffic is encrypted on the wire.
4. **Compliance Proof:**
   Extend the `encryption-in-transit` compliance control (`k8s/files/compliance-controls.yaml`) to verify both public endpoint certificates AND that retired plaintext listeners (`vault:8200` HTTP, `kafka:9092` PLAINTEXT) no longer answer, backed by admission rules refusing plaintext connection strings in new application contracts.

## What Each Layer Proves to an Auditor

- **Internal CA TLS + closed plaintext ports:** Proves end-to-end encryption in transit on single-node and multi-node hosts (including against a compromised host-network sniffer), verifiable via `openssl s_client` and packet capture showing zero readable credentials or SQL queries.
- **Cilium WireGuard:** Proves wire-level encryption between physical bare-metal nodes across provider racks or private VLANs.

## Consequences

- **Positive:** Eliminates plaintext credential transit on single-node clusters without requiring a heavy sidecar mesh (Istio/Linkerd), reuses `cert-manager` already adopted in ADR 0042, and directly satisfies ISO 27001 A.8.24 / HDS / DORA encryption-in-transit audits.
- **Trade-off:** Requires coordinated dual-listener cutovers for each datastore and updating existing application connection strings to include TLS + CA bundle before closing plaintext ports.
