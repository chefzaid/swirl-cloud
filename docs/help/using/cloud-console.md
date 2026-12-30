---
title: Using the Cloud Console and Diagnostics Hub
description: Step-by-step guide to the Cloud Console, Live Cluster Ops tabs, SRE Diagnostics Hub sweeps, and keyboard-driven audit workflows.
order: 7
updated: 2026-12-25
---

The Swirl Cloud Console (`https://cloud.example.com/console/`) is the day-to-day operational web interface for Swirl Cloud. It ships with zero external CDN assets, enforces a strict `default-src 'self'` Content Security Policy, and talks exclusively to the versioned `/v1` control-plane API. Every button you click obeys the same RBAC, quota, release-freeze, and append-only audit rules as the `swirl` CLI, OpenTofu bridge, and MCP server.

This guide covers signing in, navigating the console, operating live Kubernetes workloads, and running the 9-domain SRE Diagnostics Hub. Companion guides cover [IAM, secrets, webhooks, apps and AI](console-iam-secrets-and-apps.md) and [FinOps, compliance, fleet and IaaS](console-finops-compliance-and-iaas.md).

## Signing in and navigating the top bar

Open `https://cloud.example.com/console/` and sign in through Keycloak SSO (see [the portal, sign-in and accounts](portal-and-accounts.md)). Administrators can also authenticate programmatic clients with hashed scoped API keys created under **API Keys**.

The top bar stays visible across all views and surfaces real-time platform state:

- **Organization and Project switcher:** Scopes multi-tenant workspaces, quotas, audit trails, and IaaS sandbox resources.
- **Operating mode pill (`LIVE` vs `Sandbox`):** Shows whether the control plane is actively connected to the Kubernetes cluster (`LIVE`) or running in declarative preview mode (`Sandbox`).
- **Live Alerts pill:** Shows the active count of firing and pending Prometheus alerts; click it to jump straight to the **Live Cluster Ops > Alerts** tab.
- **6-Backend RTT pill:** Displays live reachability and round-trip latency across the six core backends (Kubernetes API, Prometheus, Argo CD, Vault, Keycloak, and GitLab).
- **Quick-launch controls:** Open the Global Command Palette (`Cmd / Ctrl + K`), the Diagnostics Hub (`Shift + D`), the contextual offline Help Drawer (`?`), or the Keyboard Shortcuts Cheat Sheet (`Shift + K`).

### Operating modes

- **Live Kubernetes Ops (`LIVE`):** Workloads, container log streaming, rollout restarts, non-production sleep and wake, audited container exec, Argo CD sync and rollback, Longhorn backups and sandboxed database restore drills, Vault write-only secrets, Keycloak IAM and leaver offboarding, GitLab merge requests, compliance proofs, and FinOps metering run directly against the live cluster.
- **Live IaaS & PaaS Provisioning (`driver: kubectl`):** Provisions real tenant workloads directly in isolated `tenant-<org>-<project>` namespaces across all 19 resource kinds (`vm`, `kubernetes`, `postgres`, `mariadb`, `clickhouse`, `valkey`, `kafka`, `rabbitmq`, `nats`, `opensearch`, `qdrant`, `ferretdb`, `bucket`, `volume`, `loadbalancer`, `network`, `public_ip`, `firewall`, `runner`), syncing live CRD endpoints and node capacity automatically (`/v1/sync/status`, `/v1/sync/run`). Clusters without installed operators fall back gracefully to `driver: memory` sandbox mode to validate quotas, pricing, OpenTofu HCL, and Kubernetes YAML safely.

## Overview and incident triage

- **Overview (`G` then `O`):** Displays live cluster KPIs (nodes, pods, CPU, memory, storage, firing alerts), 1-hour CPU and memory sparklines, 6-backend latency status, the **Cloud IaaS & PaaS Parity Hub** (live driver readiness, one-click live state sync, OpenTofu provider HCL, and direct launch buttons for all 19 resource kinds, S3/SeaweedFS, CI runners, AI/RAG, and Catalog Packages), and quick-launch tiles for the Diagnostics Hub, `★ Pinned` favorites, and `⏱ Recent` audits.
- **Incident Triage (`G` then `X`):** Consolidates failing pods, crash-looping containers, recent Warning events, firing alerts, degraded Argo CD apps, and recent cluster changes into one responder workspace.
- **API Explorer (`G` then `E`):** Interactive browser over the entire `/v1` OpenAPI 3.1 contract with live request testing and copyable `curl` snippets.

## Live Cluster Ops

Press `G` then `L` (or choose **Live Cluster Ops** in the sidebar) to manage the live cluster across eleven focused tabs without opening a terminal:

| Tab | What you can inspect and run |
| --- | --- |
| **Workloads & Logs** | Filter Deployments, StatefulSets, and DaemonSets by namespace; inspect readiness and restarts; stream container logs with **3-second auto-tail**; open safe **Pod Describe and Events**; compare **zero-secret env-key parity** across `int`, `uat`, and `prod`; trigger **Rollout Restart**; toggle **Non-Prod Sleep/Wake**; or launch an **audited WebSocket container exec** session (production namespaces require a time-limited JIT grant). |
| **CronJobs** | Inspect schedules, last successful run, active jobs, and suspend or resume scheduled workloads. |
| **Services & Endpoints** | Verify Service ports, selectors, and live ready/not-ready EndpointSlices to diagnose routing issues. |
| **Ingresses & TLS** | Check Traefik Ingress hosts, backend services, cert-manager certificate expiry dates, and TLS status. |
| **NetworkPolicies** | Audit namespace egress/ingress isolation rules and identify namespaces missing default-deny policies. |
| **Alerts** | View firing and pending Prometheus alerts with severity, labels, annotations, and runbook links. |
| **Security & Trivy** | Review Trivy vulnerability counts by severity, Pod Security Standards (PSS) compliance, and container hardening posture. |
| **Datastores & Longhorn** | Monitor PostgreSQL, Redis, Elasticsearch, and Longhorn volumes; trigger on-demand snapshots or run the **1-click sandboxed PostgreSQL backup and restore drill**. |
| **GitLab CI/CD** | Inspect recent pipelines, job durations, runner health, and container registry usage. |
| **Argo CD GitOps** | Check sync and health status for every Argo CD Application, trigger live **Sync**, or roll back to a previous healthy revision. |
| **Vault Secrets Sync** | Verify ExternalSecret sync status and refresh timestamps without ever exposing secret values. |

### Safe container exec in production

Container exec runs over an authenticated WebSocket and records session metadata in the append-only audit trail. Non-production namespaces open immediately for authorized operators. Production namespaces require an active, time-limited Just-in-Time (JIT) approval grant with an explicit ticket or reason; sessions close automatically when the grant expires.

## Interactive SRE Diagnostics Hub

Press `Shift + D` from anywhere in the console to open the categorized **Enterprise SRE Diagnostics Hub**, which exposes hundreds of live read-only cluster audits backed by Prometheus, Kubernetes, Argo CD, Vault, GitLab, and Longhorn:

1. **Browse nine unified domains:** `Executive`, `Compute`, `Storage`, `Network`, `Security`, `Observability`, `GitOps`, `Host`, and `Governance`, alongside `All`, `★ Pinned`, and `⏱ Recent`.
2. **Run parallel live sweeps:** Launch the 1-click **All-7 Sweep** (consolidated 7-domain health check with Markdown standup export), the **6-Pillar** executive check, or targeted domain sweeps (`Security`, `Storage`, `Network`, `FinOps`, `Obs`, `GitOps`, `Host`).
3. **Search and launch by keyboard:** Type a keyword in the Hub search bar (`/`), press `Enter` to open the top matching audit, or press `ArrowDown` to move through matching cards.
4. **Pin favorites and revisit history:** Click the star on any audit card to pin it to `★ Pinned` (stored in your browser) or reopen any of your last 15 diagnostics from `⏱ Recent`.
5. **Filter, sort, and export:** Every audit table supports inline search filtering (`/`), click-to-sort columns, full JSON download (`E`), visible-row CSV export (`V`), copyable Markdown summary (`C`), and copyable `curl` commands (`U`).

## Offline Help Center and contextual drawer

The console embeds this entire documentation set offline with zero external network calls:

- **Contextual Help Drawer (`?`):** Opens a slide-over panel with guides tailored to whichever console view you currently have open.
- **Full Help Center (`Docs` in the sidebar):** Filter by section, search across all pages in real time, follow cross-links between guides directly inside the console, jump between sections via the **On this page** pills, or copy any guide as raw Markdown.

## Keyboard shortcuts and modal cockpit

Every live audit modal supports a complete hands-free keyboard workflow:

| Shortcut | Scope | Action |
| --- | --- | --- |
| `Cmd / Ctrl + K` | Global | Open the Global Command Palette (views, live cluster objects, audits) |
| `Shift + D` | Global | Open the Enterprise SRE Diagnostics Hub |
| `Shift + K` | Global | Open the interactive Keyboard Shortcuts Cheat Sheet |
| `?` | Global | Open the contextual offline Help Drawer for the current view |
| `G` then `O` / `L` / `I` / `F` / `C` / `S` / `E` / `X` | Global | Jump to Overview, Live Cluster, IAM, FinOps, Compliance, Security, API Explorer, or Incident Triage |
| `1` – `9` | Diagnostics Hub | Quick-jump directly to category tabs 1 through 9 |
| `/` | Hub or Audit Modal | Focus the Hub search bar or inline audit table filter |
| `H` | Open Audit Modal | Return directly to the Diagnostics Hub |
| `R` / `A` | Open Audit Modal | Instant live refresh (`R`) or toggle 15-second auto-refresh (`A`) |
| `J` | Open Audit Modal | Toggle between formatted tables and Raw JSON |
| `U` / `C` / `O` | Open Audit Modal | Copy API `curl` command (`U`), Markdown summary (`C`), or full JSON (`O`) |
| `E` / `V` | Open Audit Modal | Download full JSON (`E`) or CSV table (`V`) export |
| `Esc` | Modal / Search | Clear active search filter first, then close the open modal or drawer |

## Security boundaries

The console enforces strict read-only boundaries on diagnostics and least-privilege access on mutations:

- The control-plane ServiceAccount never reads Kubernetes `Secret` objects or Vault application and platform plaintext secrets.
- Every mutation requires Keycloak ForwardAuth identity or a hashed scoped API key, respects active release freezes, and appends an immutable audit log entry.
- All `/v1` JSON API responses carry `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, enforce JSON-object request roots with clamped pagination (`limit <= 500`), and cap upstream backend reads.
- Live WebSocket console upgrades validate the browser `Origin` header (refusing cross-origin upgrades with HTTP `403`) in addition to single-use SHA-256 tickets passed via headers or `Sec-WebSocket-Protocol` (never in URL query strings).
- Console-applied CronJobs enforce Pod Security Standards `restricted` (`hostUsers: false`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, no `hostPath` volumes, and no privileged capabilities), and live log drains scan both structured fields and YAML bodies for internal SSRF targets.
- All UI rendering uses safe DOM node creation (`createElement` and `textContent`) with zero `innerHTML`, zero external CDN assets, spreadsheet formula-injection neutralization on every CSV export, and graceful operation when browser `localStorage` is restricted.

## Learn more

- [Console: IAM, secrets, webhooks, apps and AI](console-iam-secrets-and-apps.md)
- [Console: FinOps, compliance, fleet and IaaS](console-finops-compliance-and-iaas.md)
- [The portal, sign-in and accounts](portal-and-accounts.md)
- [Dashboards, alerts, logs and traces](monitoring-and-logs.md)
- [Security and compliance](../operations/security.md)
