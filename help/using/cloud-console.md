---
title: Using the Cloud Console and Diagnostics Hub
description: Navigate the zero-CDN Cloud Console, run live Kubernetes operations, launch parallel SRE sweeps, and use the keyboard-driven audit cockpit.
order: 7
updated: 2026-12-16
---

The Swirl Cloud Console (`https://cloud.example.com/console/`) is a zero-CDN, Content-Security-Policy-strict (`default-src 'self'`) web interface backed exclusively by the versioned `/v1` control-plane API. Every action obeys the same RBAC, quota, release-freeze, and append-only audit rules as the CLI, OpenTofu bridge, and MCP server.

## Operating modes

The top bar displays the active operating mode pill:

- **Live Kubernetes Ops (`LIVE`):** Workloads, container log streaming, rollout restarts, non-production sleep/wake, audited container exec, Argo CD sync and rollback, Longhorn backups and sandboxed database restore verification, Vault write-only secrets, Keycloak IAM and leaver offboarding, GitLab merge requests, compliance proofs, and FinOps metering run live against the cluster.
- **IaaS Sandbox (`driver: memory`):** Virtual machine, private VPC, CloudNativePG, and Kamaji provisioning wizards validate RBAC, quotas, and fixed EUR pricing and emit declarative Kubernetes manifests and OpenTofu HCL until KVM hypervisor nodes are enrolled and `driver: kubectl` is enabled.

## Live Cluster Ops and platform workspaces

- **Overview (`G` then `O`):** Live cluster KPIs, 1-hour CPU and memory sparklines, 6-backend latency indicator, and quick-launch buttons for the Diagnostics Hub, Pinned favorites, and Recent audits.
- **Live Cluster Ops (`G` then `L`):** Eleven live operational tabs covering Workloads and Pod Logs (with 3-second auto-tail, safe Pod Describe/Events, zero-secret env-key parity diffs, and audited WebSocket exec), CronJobs, Services and Endpoints, Ingresses and TLS certificates, NetworkPolicies, Firing and Pending Prometheus Alerts, Trivy CVE and PSS hardening posture, Datastores and Longhorn storage, GitLab CI/CD and registry, Argo CD GitOps fleet, and Vault secret sync maps.
- **People and Access (`G` then `I`):** Manage Keycloak users, group memberships, password and MFA resets, active SSO sessions, and Joiner/Mover/Leaver offboarding without a terminal.
- **FinOps and Quotas (`G` then `F`):** Live Prometheus namespace metering, monthly EUR cost allocation, SHA-256 sealed invoices, FOCUS 1.0 CSV exports, non-production office-hours auto-sleep schedules, and hyperscaler cost comparisons.
- **Compliance and OSCAL (`G` then `C`):** Continuous Prometheus compliance scores across nine frameworks (NIS2, ISO 27001, DORA, GDPR, CIS, SOC 2, HDS, BSI C5, EU AI Act) plus NIST OSCAL 1.2.3 and auditor evidence exports.

## Interactive SRE Diagnostics Hub

Press `Shift + D` from anywhere in the console to open the categorized **Enterprise SRE Diagnostics Hub**:

- **Nine unified domains:** `Executive`, `Compute`, `Storage`, `Network`, `Security`, `Observability`, `GitOps`, `Host`, and `Governance`, plus `All`, `★ Pinned`, and `⏱ Recent` views.
- **Parallel live sweeps:** Run the 1-click **All-7 Sweep** (consolidated 7-domain health check with Markdown standup export), **6-Pillar** executive check, or targeted domain sweeps (`Security`, `Storage`, `Network`, `FinOps`, `Obs`, `GitOps`, `Host`).
- **Favorites and history:** Click the star button on any audit card to pin it to `★ Pinned` (stored locally in your browser) or revisit your last 15 opened diagnostics under `⏱ Recent`.
- **Instant search and export:** Filter all audits by keyword, press `Enter` to launch the top match, press `ArrowDown` to move focus into the result cards, or export the full catalog to CSV.

## Keyboard shortcuts and modal cockpit

Every live audit modal supports a full hands-free keyboard workflow, and all tables automatically include inline search filtering, click-to-sort column headers, and filtered `CSV Visible` export:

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

- The control-plane ServiceAccount never reads Kubernetes `Secret` objects or Vault application/platform plaintext secrets.
- Every mutation requires Keycloak ForwardAuth identity or a hashed scoped API key, enforces active release freezes, and records an append-only audit entry.
- All UI rendering uses DOM node creation (`createElement` and `textContent`) with zero `innerHTML` and zero external CDN assets.
