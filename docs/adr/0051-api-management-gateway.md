# ADR 0051: API Management Gateway — Traefik Baseline Plus Apache APISIX / Otoroshi Tier

- Status: Accepted
- Date: 2026-12-11

## Context

Projects hosted on Swirl Cloud frequently expose customer-facing HTTP APIs that need:
- Per-consumer scoped API keys (hashed at rest, individually revocable)
- Per-consumer rate limits and monthly quotas so one noisy or abusive consumer never starves another
- OpenAPI 3.0/3.1 request validation at the edge
- A self-service developer portal integrated with the Keycloak customer realm (§47)

Simple edge rules (§52) already run on Traefik (`k8s/templates/gateway-api.yaml` and `Middleware` CRDs). We compared four open-source gateway stacks for the managed API Gateway add-on (§56):

| Option | Licence | Footprint | Strengths | Weaknesses |
|---|---|---|---|---|
| **Traefik CE + `api_gateway_service.py`** | MIT | Already deployed (0 extra RAM) | Native CRDs (`Middleware`, `IngressRoute`, Gateway API), zero extra control plane, fits 16 GiB `light` profile | Built-in `rateLimit` lacks persistent monthly quotas and OpenAPI schema validation without an auth/policy sidecar |
| **Apache APISIX** | Apache-2.0 | ~600 MiB (APISIX + etcd or standalone YAML) | High-throughput OpenResty/Lua engine, native `limit-count`/`key-auth`/`request-validation` plugins, CNCF/Apache governance | Extra etcd dependency unless run in standalone declarative mode; Lua plugin ecosystem diverges from platform Python/Go stack |
| **Kong OSS** | Apache-2.0 (core) | ~700 MiB | Mature plugin ecosystem, DB-less declarative mode | Enterprise-gated features (developer portal, OIDC plugin, advanced rate limiting) create licence cliff |
| **Otoroshi** | Apache-2.0 | ~1.2 GiB (JVM) | Complete French open-source API management (Clever Cloud / MAIF), built-in developer portal, Keycloak OIDC, quotas, OpenAPI | Heavy JVM memory footprint exceeds small/light sizing budgets |

## Decision

1. **Default baseline (all profiles including `light`):** Traefik CE remains the single edge proxy, paired with Swirl Cloud's lightweight per-consumer policy engine (`scripts/lib/api_gateway_service.py`) which enforces SHA-256 hashed consumer keys (`swirl_gw_*`), isolated per-consumer RPM rate limits, persistent monthly quotas, OpenAPI 3.x request validation, Traefik `Middleware`/`IngressRoute` rendering, and an HTML-escaped zero-CDN developer portal backed by the Keycloak customer realm.
2. **Optional heavy API-management add-on (enterprise/dedicated clusters):** When a customer requires high-throughput inline Lua/Wasm gateway transformations or multi-team API product lifecycle management, offer **Apache APISIX** in DB-less declarative Kubernetes Ingress/CRD mode (strictly Apache-2.0, zero enterprise feature cliff), with **Otoroshi** documented as an optional French public-sector equivalent where JVM capacity is provisioned.
3. **Do not adopt Kong OSS** as a managed platform add-on because core capabilities (OIDC, developer portal, Redis-backed cluster rate limiting) sit behind proprietary Kong Enterprise licensing.

## Rationale

- Zero additional memory footprint for default and `light` (16 GiB) installations while delivering full per-consumer isolation (a consumer hitting its RPM or monthly quota receives HTTP 429 with zero impact on other consumers).
- Strictly permissive/copyleft open licences (MIT / Apache-2.0) compatible with `hostedMultiTenant: true` under `config/addon-catalogue.yaml`.
- Keeps Traefik as the single ingress plane for TLS, WAF, HSTS, and Gateway API routing.

## Consequences

- Default API gateway deployments require no extra database or JVM runtime and render declarative Traefik manifests directly from Git.
- Live cluster enforcement for the default tier relies on routing consumer API traffic through the Traefik `ForwardAuth` / policy endpoint backed by `api_gateway_service.py` (or APISIX standalone CRDs when the optional APISIX add-on is enabled).
