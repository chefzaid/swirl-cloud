# ADR 0054: Swirl Cloud Web Console Architecture & Zero-CDN Contract

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0031](0031-access-groups-per-service.md), [ADR 0039](0039-public-help-center.md), [ADR 0043](0043-cloud-control-plane-cozystack-ubicloud.md)

## Context

Swirl Cloud needed a unified interactive browser control center (`https://cloud.<domain>/console/`)
allowing operators, developers, compliance officers, and customers to provision sovereign compute,
networking, storage, managed databases, and PaaS applications without dropping to a terminal — while
preserving strict sovereignty (zero external CDN requests, air-gap capability, deterministic audit trails,
and exact parity with the `swirl` CLI, OpenTofu provider, and MCP AI agents).

## Decision

1. **Exclusive `/v1` API Boundary:**
   The Web Console has zero direct Kubernetes, database, or Vault privileges. Every read and mutation
   flows exclusively through the versioned `/v1` HTTP API (`scripts/cloud-api.py`), enforcing the single
   policy decision point (`cloud_control_plane.authorize()`), atomic relational quotas, fixed EUR price
   locks, release freezes, and append-only `audit_events`.

2. **Zero-CDN, Strict-CSP, DOM-XSS-Safe Frontend:**
   - The Console ships as a self-contained static bundle (`index.html`, `console.css`, `console.js`)
     with zero external script, font, stylesheet, or telemetry URLs (`Content-Security-Policy:
     default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'`).
   - All DOM updates use `document.createElement`, `document.createElementNS` (for interactive SVG
     topology graphs), and `textContent` exclusively — `innerHTML` is forbidden and guarded by CI
     (`tests/test-cloud-console.py`).
   - Visual styling implements the white-labelable **Obsidian Plum & Walkman Orange** palette
     (`#121115` dark / `#f7f6f9` light, `#6a33a6` plum primary, `#e8650f` orange keyboard focus/accent),
     configurable per partner via `--primary-color` and `--brand-name`.
   - User-facing copy ships in English with an extensible runtime locale hook
     (`window.SwirlConsoleI18n.registerLocale(code, messages)`) ready for future translations.

3. **Stdlib-Only In-Cluster Runtime & Split ConfigMap Packaging:**
   - The in-cluster pod (`k8s/templates/cloud-control-plane.yaml`) runs on a digest-pinned
     `python:3.14-alpine` image with `hostUsers: false`, `readOnlyRootFilesystem: true`, and zero
     `pip`/PyYAML dependencies.
   - `scripts/sync-cloud-control-plane-bundle.py` compiles YAML catalogues and the 26-page Help Center
     into two separate ConfigMaps — `cloud-control-plane-bundle` (runtime code + core pricing/images)
     and `cloud-control-plane-docs` (Help Center + Marketplace/AI/Runtime/Compliance catalogues mounted
     at `/app-docs`), both guarded well below Kubernetes's 1 MiB ConfigMap limit and watched by Stakater
     Reloader.

4. **Real-Time Telemetry & Least-Privilege Prometheus Proxy:**
   - Project state updates stream over Server-Sent Events (`GET /v1/projects/{org}/{project}/stream`).
   - Live cluster compliance proof scores (`GET /v1/compliance/live`) query only fixed, allowlisted
     compliance metrics over an explicit `cloud-control-plane-egress` `NetworkPolicy` rule to
     `prometheus:9090` (never accepting user-supplied PromQL).

5. **SPA / OCI-Image Graduation Criteria:**
   Remain on the zero-build stdlib/vanilla bundle while asset size stays comfortably under the split
   ConfigMap budget (`< 750 KiB` per ConfigMap) and no heavy binary client dependencies are needed.
   Graduate to a digest-pinned OCI static-asset image (built offline in GitLab CI, preserving the exact
   same strict CSP and zero-CDN guarantees) when vendoring large interactive browser bundles such as
   `xterm.js` (serial console) and `noVNC` (graphical VNC console) or TypeScript SPA modules.

## Consequences

- **Positive:** Zero supply-chain npm/CDN exposure; 100% air-gap compatible; sub-second graceful rollouts
  via `SIGTERM` handling; identical RBAC and IaC parity across UI, CLI, OpenTofu, and AI agents.
- **Trade-off:** Interactive VM serial/VNC terminals (`xterm.js` / `noVNC`) wait for the OCI static-asset
  image graduation trigger rather than bloating Kubernetes ConfigMaps.
