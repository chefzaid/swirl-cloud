# ADR 0067: Developer Portal Architecture — Homepage + Unified Web Console vs. Backstage

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0033](0033-realms.md), [ADR 0039](0039-public-help-center.md), [ADR 0054](0054-web-console-architecture.md)

## Context

Swirl Cloud needs a unified front door (§35) where staff and developers inspect
their services, repositories, deployment environments, live health, SLOs,
vulnerabilities, quality gates, and offline documentation — and perform
everyday self-service actions without shell access. Three paths were evaluated:
extending **Homepage** alone, adopting **Spotify Backstage**, or pairing
**Homepage** (fast read-only staff launcher) with the **Swirl Cloud Web
Console** built directly on the versioned `/v1` Control Plane API.

## Options Considered

### Option A: Extend Homepage Alone

- **Pros:** Tiny footprint (~32 MiB RAM), already live at `https://cloud.<domain>`
  with per-person Keycloak RBAC filtering (`portal-gate.mjs`).
- **Cons:** Homepage is intentionally a static/read-only launcher; it cannot
  host interactive wizards, RBAC-scoped mutations, approval workflows, PITR
  timelines, or audited deployment/compliance operations.

### Option B: Adopt Spotify Backstage (`Apache-2.0`)

- **Pros:** Rich plugin ecosystem and Software Catalog YAML conventions.
- **Cons:** Heavy operational tax — requires a custom TypeScript monorepo build
  pipeline, 1–2 GiB RAM, frequent breaking plugin API upgrades, and still needs
  bespoke backend plugins to talk to Swirl Cloud's `/v1` API, quotas, Vault
  custody, and compliance catalog. Unsuitable for single-node 16–32 GiB SME
  installations.

### Option C: Homepage Staff Launcher + Swirl Cloud Web Console on `/v1` API

- **Pros:**
  - Keeps **Homepage** (`https://cloud.<domain>`) as the fast, zero-friction,
    per-person staff launcher linking every entitled tool and the **Cloud
    Console** tile.
  - Builds the interactive **Swirl Cloud Web Console**
    (`https://cloud.<domain>/console/`, [ADR 0054](0054-web-console-architecture.md))
    directly on top of the versioned `/v1` platform API with zero external CDN
    dependencies, strict CSP, < 64 MiB RAM footprint, and built-in offline
    documentation.
  - Every click goes through the exact same `/v1` RBAC, quotas, price-promise
    checks, release freezes, and `audit_events` as the CLI, OpenTofu provider,
    and MCP AI agents.
- **Cons:**
  - Swirl Cloud maintains the console UI code directly (mitigated by strict
    vanilla ES modules + automated Node DOM E2E execution tests in
    `tests/test-cloud-console-e2e.py`).

## Decision

Adopt **Option C**:

1. Keep **Homepage** as the lightweight, per-person staff service launcher at
   `https://cloud.<domain>`.
2. Standardize on the **Swirl Cloud Web Console**
   (`https://cloud.<domain>/console/`, [ADR 0054](0054-web-console-architecture.md))
   as the single interactive Developer & Cloud Portal backed exclusively by the
   versioned `/v1` API (covering Applications, Marketplace, Deployments,
   Databases/PITR, Networks/Edge, Compliance Evidence/OSCAL, FinOps, AI/GPU,
   and built-in Offline Docs).
3. Do not adopt Backstage.

## Consequences

- Even `light` (16 GiB) SME installations ship the full interactive developer
  portal and offline help center inside < 64 MiB RAM with zero external CDN
  calls.
- Adding a new platform capability requires exposing a `/v1` endpoint once,
  automatically serving Console, CLI, OpenTofu, and MCP simultaneously.
