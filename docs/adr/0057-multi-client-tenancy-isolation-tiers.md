# ADR 0057: Multi-Client Tenancy Model & Upgradeable Isolation Tiers

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0031](0031-access-groups-per-service.md), [ADR 0033](0033-realms.md), [ADR 0043](0043-cloud-control-plane-cozystack-ubicloud.md), [ADR 0054](0054-web-console-architecture.md)

## Context

[ADR 0033](0033-realms.md) defines realms for staff, public customers, and subsidiaries inside a single organization. Managed service providers (MSPs) and Swirl Cloud partners also need to host **multiple independent client organizations** on shared bare-metal clusters while allowing high-regulation clients (HDS, DORA, SecNumCloud) to graduate onto dedicated control planes or standalone clusters without re-onboarding their applications or identities.

## Decision

Define **three upgradeable isolation tiers** driven by a single declarative tenant manifest (`tenants/<slug>.yaml`, reconciled by `scripts/reconcile-tenant.py` and `./install.sh --tenant`):

### Tier 1 — Shared-Cluster Logical Isolation (Default MSP Multi-Tenant Tier)
- **Identity:** Dedicated Keycloak realm `client-<slug>` with isolated password/MFA/passkey policies, custom theme, and delegated Client Admin role (zero visibility into `master`, operator realm, or other client realms).
- **Compute & Network:** Dedicated PSS-`restricted` namespaces (`tenant-<slug>-<env>`), `ResourceQuota` + `LimitRange`, and default-deny cross-tenant ingress & egress `NetworkPolicy` blocking all peer `tenant-*` namespaces and `infra` except allowlisted gateways.
- **Secrets & Data:** Scoped Vault KV + Transit mount path (`tenants/<slug>/*`) with optional customer-owned HYOK external KMS (`scripts/lib/cloud_hyok.py`), isolated PostgreSQL database/role or dedicated CNPG cluster, dedicated Valkey instance (BSD-3-Clause, never shared AGPL/RSALv2 Redis for third-party tenants), scoped Kafka ACL prefix, and project-scoped S3 buckets.
- **Delivery:** Private GitLab top-level group, dedicated tenant runner namespace (`gitlab-runners-<slug>`), and scoped Argo CD `AppProject` restricted strictly to that client's repo group and namespaces.

### Tier 2 — Dedicated Virtual Control Plane (Kamaji)
- Adds a dedicated **Kamaji `TenantControlPlane`** (`scripts/reconcile-tenant.py` Tier 1 -> Tier 2 upgrade) and optional dedicated bare-metal worker node pool tainted `swirl-cloud.io/tenant=<slug>:NoSchedule`.
- Clients receive their own Kubernetes API endpoint authenticated via short-lived Keycloak OIDC `kubeconfig` (zero static admin certificates, `GET /v1/projects/{org}/{project}/resources/{id}/kubeconfig`) while keeping the exact same `tenants/<slug>.yaml` identity, secrets, and billing contract.

### Tier 3 — Dedicated Standalone Cluster
- Graduates a client onto dedicated hardware (`install-application-cluster.sh` or standalone Swirl Cloud installation) using the EU Data Act zero-fee tenant exit export (`scripts/lib/data_act_exit.py`) so no client is locked into shared infrastructure.

### Multi-Realm Authentication Strategy for Platform Tools
- **Tenant-facing Portal & Web Console:** Multi-tenant entry points authenticate via **Keycloak Identity Brokering** (or per-tenant OAuth2 Proxy cookie `_oauth2_proxy_<slug>` for custom client domains `https://cloud.<client-domain>`), ensuring tokens and cookies from `client-a` are cryptographically rejected by `client-b` and operator tools.
- **Operator-only Tools (Portainer, Kibana/Elasticsearch, Longhorn UI, Prometheus):** Bound strictly to the operator realm (`platform-admins`) and never exposed to client realms.

### Threat Model & Verification Gate
- **Cross-tenant threats mitigated:** Token/cookie replay across realms, IDOR across `/v1` API projects/keys, cross-namespace lateral pod movement, shared build cache leakage, noisy-neighbor CPU/RAM/disk exhaustion, and unauthorized operator access (enforced via <=8h customer-approved support grants in `support_access_broker.py`).
- **Continuous Verification:** Automated canary isolation suite (`scripts/verify-cloud-isolation.py`, `./install.sh --verify-isolation`) verifies cross-tenant API, MCP, manifest, and suspension boundaries on every release.

## Consequences

- **Positive:** One declarative `tenants/<slug>.yaml` contract covers MSP shared hosting, dedicated Kamaji virtual clusters, and standalone hardware graduation with cryptographic erasure on offboarding (`--export-verified`).
- **Trade-off:** Per-client Keycloak realms and dedicated Valkey/runner namespaces increase per-tenant baseline memory (~300–500 MiB per active Tier 1 tenant) compared to naive row-level multi-tenancy, intentionally trading density for audit-grade isolation.
