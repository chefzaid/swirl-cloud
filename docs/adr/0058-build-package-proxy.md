# ADR 0058: Build Package Proxy — Pulp vs. Sonatype Nexus Community Edition

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0035](0035-application-egress.md), [ADR 0048](0048-tenant-object-storage-garage-seaweedfs.md)

## Context

Application CI pipelines download npm, Maven, PyPI, and Debian/Ubuntu `apt`
packages from public upstream registries on every build. This causes three
operational and compliance gaps:

1. **Availability:** builds fail whenever an upstream public registry degrades.
2. **Offline & strict-mode operation:** installations with outbound internet
   egress closed to CI runners (§32, §33) cannot build at all.
3. **Supply-chain provenance:** nothing records which external packages entered
   the organization or blocks unapproved registries.

GitLab's Dependency Proxy covers container images only (and pull-through OCI
mirrors are handled separately by `k8s/templates/registry-pull-through.yaml`).

## Options Considered

### Option A: Pulp 3 (`GPL-2.0-or-later`, backed by Red Hat)

- **Pros:**
  - OSI-approved `GPL-2.0-or-later` with zero artificial component or daily
    request caps.
  - Native plugin support for **PyPI**, **npm**, **Maven**, **DEB/APT**, **RPM**,
    and **OCI** under one unified REST API and audit trail.
  - Uses Swirl Cloud's existing **PostgreSQL**, **Redis**, and **S3/Longhorn**
    storage (no bespoke embedded database).
  - Supports strict upstream allowlists, immutable repository snapshots (versioned
    publications for reproducible builds), and air-gapped export/import bundles.
- **Cons:**
  - Higher baseline RAM footprint (~1.5 GiB across API + content + worker pods)
    than single-ecosystem proxies; therefore strictly opt-in (`packageProxy.enabled`).

### Option B: Sonatype Nexus Repository Community Edition

- **Pros:**
  - Broad ecosystem format coverage and familiar UI.
- **Cons:**
  - Community Edition enforces hard limits of **100,000 components** and
    **200,000 requests per day** backed by an embedded H2 database rather than
    PostgreSQL (read 2026-11-11).
  - Non-OSI proprietary Community Edition licence conflicts with Swirl Cloud's
    open-source sovereignty guarantees and partner redistribution rights.

## Decision

Adopt **Pulp 3** (`GPL-2.0-or-later`) as Swirl Cloud's opt-in caching and
allowlisted build package proxy (`packageProxy.enabled: true`):

1. **Supported upstream ecosystems:** `npm`, `maven`, `pypi`, and `apt`, each
   configured against an explicit administrator-maintained upstream allowlist
   (`scripts/lib/package_proxy.py`).
2. **Runner isolation:** CI jobs and cloud dev workspaces receive generated
   `pip.conf`, `.npmrc`, Maven `settings.xml`, and `apt` source configurations
   pointing exclusively to the internal Pulp proxy over cluster TLS; runner
   egress to public package registries can then be closed by `NetworkPolicy`.
3. **Platform reuse:** Pulp persists metadata in PostgreSQL, queues in Redis,
   and cached artifacts in S3/Longhorn, participating automatically in nightly
   backups and compliance evidence checks.
4. **Profile boundary:** Disabled by default on `light` (16 GiB) installations;
   enabled by default on `strict` and `air-gapped` compliance profiles.

## Consequences

- Teams gain deterministic, cached builds that survive upstream outages and
  operate cleanly with runner internet egress closed.
- Every third-party build dependency entering the platform is catalogued in Pulp's
  immutable repository versions, strengthening EU CRA and ISO 27001 A.8.30
  supply-chain evidence.
- Operators opting into `packageProxy.enabled: true` must allocate ~1.5 GiB RAM
  and artifact cache storage on their cluster.
