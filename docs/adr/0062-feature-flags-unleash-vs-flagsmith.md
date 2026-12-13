# ADR 0062: Feature Flags as a Claimable Service — Unleash vs. Flagsmith

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0024](0024-deployment-environments.md), [ADR 0033](0033-realms.md)

## Context

Application teams want to decouple feature release from code deployment (§35)
using a self-hosted, claimable feature-flag service with per-project
environments matching the installation's deployment topology (`int`/`uat`/`prod`
or custom environments per ADR 0024), SDK tokens stored in Vault, and every
flag toggle written to Swirl Cloud's change records (§46).

## Options Considered

### Option A: Unleash (`Apache-2.0`)

- **Pros:**
  - Permissive `Apache-2.0` licence with an active European (Norwegian)
    maintainer community.
  - Evaluates flags **locally in-memory inside the application SDK** from
    cached rulesets, so an Unleash server restart never degrades production
    request latency or availability.
  - Uses Swirl Cloud's existing **PostgreSQL** instance with zero extra
    datastores.
  - Native OpenFeature provider support across Java / Spring Boot, Node /
    NestJS, Python, Go, React, and Angular, plus clean per-environment API
    tokens (`development`, `testing`, `staging`, `production`) and webhook/audit
    events for change-record ingestion.
- **Cons:**
  - Open-source edition limits advanced enterprise RBAC and SSO plugins unless
    fronted by Swirl Cloud's Keycloak OAuth2-Proxy / Traefik ForwardAuth gate
    (already standard across platform admin tools).

### Option B: Flagsmith (`BSD-3-Clause` core / Commercial Enterprise)

- **Pros:**
  - Clean UI and remote-config payload support alongside boolean flags.
- **Cons:**
  - Several operational governance features (SAML/OIDC SSO, RBAC, change
    requests, audit log retention) require the commercial Enterprise tier, and
    its default Python/Django + Edge Proxy stack adds more moving parts than
    Unleash's single Node.js + PostgreSQL service.

## Decision

Adopt **Unleash** (`Apache-2.0`) as Swirl Cloud's opt-in claimable feature-flag
service (`featureFlags.enabled: true`):

1. **Access & SSO:** hosted in `infra` behind Traefik + Keycloak ForwardAuth
   (`access-feature-flags`), backed by a dedicated database on the shared
   PostgreSQL cluster.
2. **Environment parity:** project onboarding creates Unleash environments
   matching the installation's declared environment topology
   (`scripts/lib/feature_flags.py`), never hardcoding `int`/`uat`/`prod`.
3. **Secrets custody:** per-environment SDK client tokens are stored strictly
   in Vault (`apps/<app>/<env>/feature-flags`) and injected via
   `ExternalSecret` (zero plaintext tokens in Git or CI logs).
4. **Change audit:** every flag enable/disable or rollout percentage change
   emits a structured change record (`flag.toggle`, actor, project, environment,
   before/after state, timestamp) into Swirl Cloud's audit stream (§46).

## Consequences

- Teams decouple deployments from releases with zero runtime dependency on the
  feature-flag server's availability path (local SDK evaluation).
- Installations not opting into `featureFlags.enabled: true` incur zero extra
  cluster footprint.
