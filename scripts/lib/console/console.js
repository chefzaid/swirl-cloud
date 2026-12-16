"use strict";
/* Swirl Cloud Web Console — Phase 1 Interactive Control Center (v1.5)
 * Zero-CDN, CSP-strict, DOM-XSS safe via createElement/textContent only.
 * Talks exclusively to the versioned /v1 control-plane API.
 */

const API_BASE = document.documentElement.dataset.apiBase || "/v1";
const DEFAULT_ORG = document.documentElement.dataset.defaultOrg || "demo";
const DEFAULT_PROJECT = document.documentElement.dataset.defaultProject || "sandbox";

const I18N = {
  en: {
    subtitle: "Sovereign Cloud Console",
    grpPlatform: "Platform",
    grpInfra: "Infrastructure",
    grpApps: "Apps & AI",
    grpFinops: "FinOps & Governance",
    grpSecurity: "Security & Docs",
    navOverview: "Overview",
    navLiveCluster: "Live Cluster Ops",
    navLiveIam: "People & Access (IAM)",
    liveIamDesc: "Manage real Keycloak realm users, group memberships, password resets, and MFA (TOTP) enrollment without a terminal — every mutation is audited.",
    navDirectory: "Projects & Orgs",
    navResources: "Resources",
    navSnapshots: "Snapshots",
    navTopology: "VPC Topology Map",
    navFirewalls: "Cloud Firewalls",
    navVpn: "WireGuard VPN",
    navPeerings: "VPC Peerings",
    navStorageDrains: "S3 & Telemetry Drains",
    navVmware: "VMware Migration",
    navOrgExit: "Org Policy & Exit",
    navHosts: "Hypervisor Hosts",
    navApps: "Apps & Marketplace",
    navConfigWebhooks: "Config, Secrets & Webhooks",
    navDevStudio: "Workspaces, Edge & Jobs",
    navAiHub: "AI Model Hub",
    navFinops: "FinOps & Quotas",
    navApprovals: "Approvals & Freezes",
    navKeys: "API Keys & Access",
    navCompliance: "Compliance & Controls",
    navSecurityTrust: "Support, HYOK & Auditor",
    navPartner: "Partner & Fleet Studio",
    navAudit: "Audit & AI Agents",
    navTransparency: "Transparency Log",
    navRegions: "EU Regions",
    navDocs: "Help Center",
    navRecycle: "Recycle Bin",
    cmdPlaceholder: "Search views, create resources, jump to guide...",
    cmdTrigger: "Quick actions",
    newProject: "+ Project",
    newResource: "+ Create Resource",
    helpTitle: "Contextual Guide",
    modeSandboxTitle: "Sandbox / Dry-Run Mode (driver: memory)",
    modeSandboxBody: "Validates RBAC, quotas, fixed EUR prices, approvals, and renders real Cozystack/Kubernetes YAML + OpenTofu HCL without provisioning bare-metal hypervisors yet. Switch cloudControlPlane.driver=kubectl after enrolling KVM/Cozystack nodes.",
    modeLiveTitle: "Live Provisioning Mode (driver: kubectl)",
    modeLiveBody: "Every resource created or changed here reconciles directly against the cluster's Cozystack/Kubernetes primitives with full audit trails.",
    perMonth: "EUR/mo",
    signedIn: "Signed in",
    loading: "Loading...",
    refresh: "Refresh",
    exportJson: "Export JSON",
    exportCsv: "Export CSV",
    copy: "Copy",
    copied: "Copied to clipboard",
    close: "Close",
    cancel: "Cancel",
    confirm: "Confirm",
    create: "Create",
    delete: "Delete",
    restore: "Restore",
    start: "Start",
    stop: "Stop",
    resize: "Resize",
    rebuild: "Rebuild VM",
    pitr: "PITR Clone",
    snapshot: "Snapshot",
    approve: "Approve",
    reject: "Reject",
    revoke: "Revoke",
    drain: "Drain",
    retire: "Retire",
    overviewDesc: "At-a-glance health, fixed EUR spend, quota headroom, and quick-launch cards for the selected project.",
    liveClusterDesc: "Real-time Kubernetes workloads, live container log streaming, rollout restarts, non-prod sleep/wake, live Argo CD syncs, and Longhorn backups/CSI snapshots executing directly against this cluster.",
    directoryDesc: "Create and switch Organizations and Projects without manual typing. Every project isolates quotas, API keys, and audit trails.",
    resourcesDesc: "Provision and operate sovereign compute, private VPCs, encrypted volumes, managed databases, Kubernetes clusters, and S3 buckets.",
    snapshotsDesc: "Point-in-time Longhorn/LINSTOR snapshots for VMs and volumes. Restore any snapshot into a new cloned resource without touching the live one.",
    topologyDesc: "Interactive visual topology of your project's private Kube-OVN VPCs, attached compute/data workloads, edge endpoints, and cross-project peerings. Click any node to inspect or act on it.",
    firewallsDesc: "Build stateful Kube-OVN NetworkPolicy security groups with default-deny inbound, SMTP port-25 abuse blocking, and explicit justification guardrails on world-open admin/DB ports.",
    vpnDesc: "Compile Vault-backed WireGuard site-to-site VPN gateways with automatic CIDR overlap detection, zero plaintext keys in YAML, and ready-to-use office peer configuration.",
    storageDrainsDesc: "Manage sovereign S3 object buckets, project-scoped hashed access keys, TLS-only bucket & lifecycle policies, and namespace-isolated TLS telemetry drains.",
    vmwareDesc: "Upload or paste a VMware vSphere / RVTools CSV inventory to map Linux and Windows VMs to fixed-price Swirl Cloud sizes, surface RDM/snapshot blockers, and export KubeVirt + CDI manifests.",
    orgExitDesc: "Configure organization-wide EUR spending ceilings, dual-approval thresholds, abuse kill-switch suspension, and generate your zero-fee EU Data Act (Reg. EU 2023/2854) switching schedule & OpenTofu export.",
    peeringsDesc: "Connect private VPCs across projects using mutual dual-owner approval. Kube-OVN routes and scoped NetworkPolicies reconcile only after target approval.",
    hostsDesc: "Enrolled KVM/Cozystack hypervisor nodes, live CPU/RAM/disk/GPU capacity, maintenance drains, and retirement.",
    finopsDesc: "Real-time project quotas, fixed EUR monthly commitment, relational resource-hour metering, live invoice preview, and the published Price Promise.",
    approvalsDesc: "Dual-approval queue for high-value orders exceeding your organization threshold, release freezes per environment, and live drift detection.",
    keysDesc: "Manage scoped project API keys (SHA-256 hashed, shown once at creation) and inspect your active Keycloak SSO identity and effective permissions.",
    auditDesc: "Append-only record of every human and AI Agent (MCP) action, including denied requests, before/after state, and justifications.",
    transparencyDesc: "Hash-chained Operator Transparency Log recording every platform-operator action on your organization's infrastructure.",
    regionsDesc: "Sovereign EU regions and SecNumCloud-qualified partner zones where workloads and backups stay strictly inside EU jurisdiction.",
    appsDesc: "Generate a declarative <30-line swirl-app.yaml contract for any of the 9 supported runtimes with live EOL checks, and browse the Sovereign Add-On Marketplace.",
    configWebhooksDesc: "Manage hierarchical project < environment < application configuration and write-only secrets (auto-masked, prod gated to owners/admins) plus anti-SSRF HMAC-SHA256 deployment webhooks.",
    devStudioDesc: "Compile PSS-restricted Cloud Dev Workspaces (code-server with idle auto-stop), Traefik Gateway Edge Rules (IP allowlists, rate limits, CORS, staff gate), and hardened CronJobs with missed-run alerts.",
    aiHubDesc: "Curated open-weight AI models with EU jurisdiction provenance, commercial-licence verification, VRAM sizing, SHA-256 mirror checksums, and EU AI Act GPAI readiness.",
    complianceDesc: "All 27 platform controls mapped across NIS2, ISO 27001, DORA, GDPR, CIS, SOC 2, HDS, and BSI C5 — clearly distinguishing real control proofs from tool-only checks.",
    securityTrustDesc: "Operate zero-trust sovereignty controls: <=8h customer-approved vendor support access (excluding Vault/HYOK keys), external HYOK KMS kill-switch, and read-only Auditor's Room evidence bundles.",
    partnerDesc: "Validate white-label MSP Partner branding (WCAG AA contrast + SVG XSS guard + reseller margin) and inspect zero-PII multi-cluster fleet health.",
    docsDesc: "Built-in offline Help Center compiled directly from this installation's documentation — zero external CDN, full-text search, and exact version parity.",
    recycleDesc: "Soft-deleted resources retained before permanent purge. Restore any resource with one click while within its retention window.",
    errBlockedTitle: "Action blocked by platform guardrail",
    errQuotaHint: "This operation exceeds a project quota or monthly EUR spending ceiling. Adjust quotas under FinOps & Quotas or submit a Dual-Approval request.",
    errApprovalHint: "This order exceeds your organization's dual-approval threshold. Submit it to Approvals & Freezes for second-person sign-off.",
    errAuthHint: "Your current role or API key scope does not allow this action. Check API Keys & Access or contact an organization owner.",
    errFreezeHint: "An active Release Freeze is protecting this environment. Lift the freeze under Approvals & Freezes when the maintenance window opens.",
    submitApprovalBtn: "Submit for Dual Approval",
    openQuotasBtn: "Open FinOps & Quotas",
    openFreezesBtn: "Open Approvals & Freezes",
    emptyResourcesTitle: "No resources in this project yet",
    emptyResourcesDesc: "Start by creating a Private VPC or launching a Virtual Machine, Managed PostgreSQL cluster, or S3 bucket. Every resource shows its exact fixed EUR/month price and OpenTofu HCL before creation.",
  },
};

/* Extension point for future locales: registerLocale("fr", { ... }) */
function registerLocale(code, messages) {
  if (code && messages && typeof messages === "object") {
    I18N[code] = Object.assign({}, I18N.en, messages);
  }
}

const RESOURCE_CATALOG = [
  { kind: "vm", group: "compute", icon: "VM", name: { en: "Virtual Machine" }, desc: { en: "KubeVirt KVM virtual machine with encrypted disk & cloud-init" } },
  { kind: "network", group: "network", icon: "NET", name: { en: "Private VPC" }, desc: { en: "Isolated Kube-OVN RFC1918 subnet with internal DNS & default-deny" } },
  { kind: "volume", group: "storage", icon: "VOL", name: { en: "Block Volume" }, desc: { en: "Longhorn replicated or LINSTOR NVMe encrypted block storage" } },
  { kind: "postgres", group: "data", icon: "PG", name: { en: "Managed PostgreSQL" }, desc: { en: "HA CloudNativePG cluster with PgBouncer & minute-level WAL PITR" } },
  { kind: "kubernetes", group: "compute", icon: "K8S", name: { en: "Managed Kubernetes" }, desc: { en: "Isolated Kamaji tenant cluster with Keycloak OIDC kubeconfig" } },
  { kind: "bucket", group: "storage", icon: "S3", name: { en: "S3 Object Bucket" }, desc: { en: "Sovereign S3 bucket with TLS-only policy & optional WORM lock" } },
  { kind: "valkey", group: "data", icon: "VK", name: { en: "Managed Valkey" }, desc: { en: "BSD-3-Clause in-memory cache & session store" } },
  { kind: "clickhouse", group: "data", icon: "CH", name: { en: "Managed ClickHouse" }, desc: { en: "Apache-2.0 columnar analytics database" } },
  { kind: "runner", group: "compute", icon: "CI", name: { en: "Disposable CI Runner" }, desc: { en: "Per-job KubeVirt VM runner for GitLab & GitHub Actions" } },
  { kind: "loadbalancer", group: "network", icon: "LB", name: { en: "Load Balancer" }, desc: { en: "Multi-target TCP/UDP load balancer with health probes" } },
  { kind: "public_ip", group: "network", icon: "EIP", name: { en: "Floating Public IP" }, desc: { en: "Dedicated OvnEip public IPv4 with reverse DNS" } },
];

const HELP_TOPICS = {
  overview: {
    en: { title: "Executive Overview & Operating Modes", body: "This console talks exclusively to the /v1 control-plane API, so every click enforces the exact same RBAC, quotas, release freezes, fixed EUR prices, and append-only audit trail as the swirl CLI, OpenTofu provider, and AI MCP agents.\n\nIn Sandbox mode (driver: memory), orders validate all rules and generate real Cozystack YAML and OpenTofu HCL without booting KVM hypervisors. Once KVM/Cozystack nodes are enrolled and cloudControlPlane.driver=kubectl is set, the same UI provisions live bare-metal resources." },
  },
  resources: {
    en: { title: "Resources, Shared vs Dedicated vCPU & IaC Parity", body: "Shared (burstable) vCPU sizes suit dev/staging workloads at lower fixed cost; Dedicated vCPU sizes pin cores for predictable production latency.\n\nClick any resource row to open the Detail Drawer: inspect live Cozystack/Kubernetes YAML, copy equivalent OpenTofu HCL or swirl CLI commands, run Start/Stop/Resize/Rebuild VM/PostgreSQL PITR Clone, or soft-delete to the 7-day Recycle Bin." },
  },
  finops: {
    en: { title: "Price Promise Lock & Relational Metering", body: "Every resource locks its fixed EUR/month rate at order time in the relational metering_intervals table. Stopping a VM stops compute billing while preserving storage billing. Monthly invoices are calculated deterministically from exact resource-hours, never estimated from Prometheus scrapes." },
  },
  approvals: {
    en: { title: "Dual-Approval & Release Freezes", body: "Orders exceeding your organization's dual-approval threshold pause in the Approval Inbox until a second authorized person approves them (preventing single-person or runaway-agent spend). Release Freezes block mutating operations in a chosen environment (e.g. prod) during sensitive periods." },
  },
  transparency: {
    en: { title: "Operator Transparency Log & AI Agent Audit", body: "Every action by a platform operator is appended to a SHA-256 hash-chained transparency log tied to a ticket or customer consent ID. AI coding agents (MCP) authenticate with scoped keys and are tagged role=agent in the audit trail so humans can review every agent action separately." },
  },
  pitr: {
    en: { title: "PostgreSQL Point-in-Time Recovery (PITR)", body: "Managed PostgreSQL clusters with Barman S3 WAL archiving enabled can be cloned to any UTC minute in their retention window into a brand-new isolated cluster — leaving the live production database untouched." },
  },
  topology: {
    en: { title: "Private VPCs & Interactive Topology", body: "Every Swirl Cloud project gets isolated RFC1918 Kube-OVN subnets with default-deny cross-project networking and internal DNS (<vm>.<net>.internal). Click any node in the topology map to open its live Resource Detail drawer." },
  },
  firewalls: {
    en: { title: "Stateful Cloud Firewalls", body: "Cloud Firewalls compile into Kubernetes/Kube-OVN NetworkPolicies enforced outside the guest OS. Inbound is default-deny, outbound SMTP port 25 is blocked against spam abuse, and world-open (0.0.0.0/0) access to SSH/RDP/database ports (22, 3389, 5432, 3306, 6379, 27017, 6443) is refused unless explicitly justified." },
  },
  vpn: {
    en: { title: "WireGuard Site-to-Site VPN", body: "WireGuard gateways store private and preshared keys exclusively in HashiCorp Vault (mounted via ExternalSecret with 0400 permissions). Remote office CIDRs are validated for non-overlap against your project VPC and tunnel /30 before any YAML is generated." },
  },
  "storage-drains": {
    en: { title: "S3 Object Storage & Telemetry Drains", body: "S3 access keys are strictly scoped to one org/project/bucket and stored only as SHA-256 hashes (shown once at creation). Bucket policies enforce TLS-only access (DenyInsecureTransport). Telemetry drains forward logs, metrics, or traces over TLS only to allowlisted destinations with Vault-backed credentials." },
  },
  vmware: {
    en: { title: "VMware vSphere / RVTools Exit Planner", body: "Maps Linux and Windows guests onto canonical fixed-EUR sizes, highlights Raw Device Mapping (RDM) blockers and active vSphere snapshots, enables VirtIO + UEFI SecureBoot + TPM 2.0 + Hyper-V enlightenments for Windows VMs, and quotes a fixed migration fee (150 EUR Linux / 250 EUR Windows)." },
  },
  "org-exit": {
    en: { title: "Org Governance & EU Data Act Exit", body: "Organization spending ceilings and dual-approval thresholds apply across all projects in your org. Under Regulation (EU) 2023/2854 (EU Data Act Art. 25-30), switching and data egress fees are guaranteed EUR 0.00 with <=60d notice, >=30d transition, and full OpenTofu HCL + JSON export." },
  },
  "config-webhooks": {
    en: { title: "Hierarchical Config, Write-Only Secrets & Webhooks", body: "Settings resolve project < environment < application (narrowest wins). Any key marked secret — or matching SECRET/TOKEN/PASSWORD/API_KEY/DSN — is stored write-only as a SHA-256 digest and always displays ******** on read. Production mutations require admin/owner role. Webhooks validate HTTPS against SSRF and sign payloads with X-Swirl-Signature-256." },
  },
  "security-trust": {
    en: { title: "Support Access Broker, HYOK Kill-Switch & Auditor's Room", body: "Vendor support access is strictly time-boxed (<=8h), requires customer-admin approval (no self-approval), and can never touch Vault recovery or HYOK keys. HYOK binds your organization to your own external Vault/OpenBao/HSM KMS with an instant withdraw kill-switch. Auditor's Room assembles governance registers + live compliance proof into a SHA-256-sealed bundle." },
  },
};

const state = {
  lang: "en",
  theme: localStorage.getItem("swirl_console_theme") || "dark",
  view: "overview",
  org: localStorage.getItem("swirl_console_org") || DEFAULT_ORG,
  project: localStorage.getItem("swirl_console_project") || DEFAULT_PROJECT,
  token: "",
  me: null,
  directory: [],
  sizes: {},
  images: {},
  regions: {},
  resources: [],
  deletedResources: [],
  quota: null,
  approvals: [],
  freeze: null,
  operations: [],
  bannerDismissed: false,
  resFilterKind: "all",
  resSearch: "",
  auditOnlyAgents: false,
  createOpen: false,
  createKind: "vm",
  createSize: "",
  selectedResource: null,
  drawerTab: "overview",
  docsSections: [],
  docsArticles: [],
  docsQuery: "",
  docsSection: "",
  docsActiveId: "",
  docsActiveArticle: null,
  complianceFw: "all",
  complianceSearch: "",
  appContractPreview: null,
  sseConnected: false,
  sseSource: null,
  finopsTab: "quotas",
  devTab: "workspaces",
  sshKeys: [],
  selectedIds: new Set(),
  gPrefixAt: 0,
};

function t(key) {
  return (I18N[state.lang] && I18N[state.lang][key]) || I18N.en[key] || key;
}

function loc(obj) {
  if (!obj) return "";
  if (typeof obj === "string") return obj;
  return obj[state.lang] || obj.en || "";
}

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    Object.entries(attrs).forEach(([k, v]) => {
      if (v === null || v === undefined || v === false) return;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = String(v);
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
      else if (k === "dataset" && typeof v === "object") Object.entries(v).forEach(([dk, dv]) => { node.dataset[dk] = String(dv); });
      else if (k === "value") node.value = String(v);
      else if (k === "checked") node.checked = Boolean(v);
      else if (k === "disabled") node.disabled = Boolean(v);
      else node.setAttribute(k, v === true ? "" : String(v));
    });
  }
  children.flat().forEach((c) => {
    if (c === null || c === undefined || c === false) return;
    node.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  });
  return node;
}

function toast(msg, tone = "ok") {
  const stack = document.getElementById("toast-stack");
  const item = el("div", { class: `toast ${tone}`, text: msg });
  stack.appendChild(item);
  setTimeout(() => item.remove(), 4200);
}

async function copyText(txt) {
  try {
    await navigator.clipboard.writeText(txt);
    toast(t("copied"), "ok");
  } catch (_) {
    const ta = el("textarea", { value: txt });
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
    toast(t("copied"), "ok");
  }
}

function scopeBase() {
  return `/projects/${encodeURIComponent(state.org)}/${encodeURIComponent(state.project)}`;
}

async function apiRequest(method, path, body, extraHeaders) {
  const headers = Object.assign({}, extraHeaders || {});
  if (state.token) headers.Authorization = "Bearer " + state.token;
  const opts = { method, headers, credentials: "same-origin" };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const normPath = (API_BASE && path.startsWith(API_BASE + "/")) ? path.slice(API_BASE.length) : path;
  const resp = await fetch(API_BASE + normPath, opts);
  const text = await resp.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch (_) { data = { error: text || `HTTP ${resp.status}` }; }
  if (!resp.ok) {
    const err = new Error(data.error || `HTTP ${resp.status}`);
    err.status = resp.status;
    err.payload = data;
    throw err;
  }
  return data;
}

function apiGet(path) { return apiRequest("GET", path); }

function statusPill(val) {
  const s = String(val || "unknown").toLowerCase();
  let cls = "pill-muted";
  if (["running", "active", "allowed", "approved", "succeeded", "ok"].includes(s)) cls = "pill-ok";
  else if (["provisioning", "queued", "pending", "resizing", "rebuilding", "deleting"].includes(s)) cls = "pill-warn pill-pulse";
  else if (["failed", "denied", "rejected", "error", "suspended"].includes(s)) cls = "pill-err";
  else if (["stopped", "deleted", "draining"].includes(s)) cls = "pill-info";
  return el("span", { class: `pill ${cls}`, text: s });
}

function formatEur(n) {
  return `${Number(n || 0).toFixed(2)} ${t("perMonth")}`;
}

function meter(used, limit) {
  const pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;
  const cls = pct >= 90 ? "err" : pct >= 75 ? "warn" : "ok";
  return el("div", { class: "meter" }, el("div", { class: `meter-fill ${cls}`, style: `width:${pct}%` }));
}

function renderActionableError(err, contextPayload) {
  const msg = String(err.message || err);
  const lower = msg.toLowerCase();
  const box = el("div", { class: "callout err" },
    el("div", { class: "callout-title", text: t("errBlockedTitle") }),
    el("div", { text: msg }),
  );
  let hint = "";
  const actions = el("div", { class: "page-actions", style: "margin-top:8px" });
  if (lower.includes("dual approval") || lower.includes("approval")) {
    hint = t("errApprovalHint");
    if (contextPayload) {
      actions.appendChild(el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: t("submitApprovalBtn"),
        onclick: async () => {
          try {
            await apiRequest("POST", `${scopeBase()}/approvals`, contextPayload);
            toast("Submitted to Approval Inbox", "ok");
            navigate("approvals");
          } catch (e2) { toast(e2.message, "err"); }
        },
      }));
    }
  } else if (lower.includes("quota") || lower.includes("ceiling")) {
    hint = t("errQuotaHint");
    actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: t("openQuotasBtn"), onclick: () => navigate("finops") }));
  } else if (lower.includes("freeze")) {
    hint = t("errFreezeHint");
    actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: t("openFreezesBtn"), onclick: () => navigate("approvals") }));
  } else if (err.status === 403 || err.status === 401) {
    hint = t("errAuthHint");
    actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: t("navKeys"), onclick: () => navigate("keys") }));
  }
  if (hint) box.appendChild(el("div", { class: "field-hint", style: "margin-top:4px", text: hint }));
  if (actions.childNodes.length) box.appendChild(actions);
  return box;
}

function buildTable(headers, rows, { onRowClick } = {}) {
  const wrap = el("div", { class: "table-wrap" });
  let sortCol = -1;
  let sortDir = 1;
  const rawRows = rows.slice();

  const cellText = (c) => {
    if (c instanceof Node) return (c.textContent || "").trim();
    return String(c ?? "").trim();
  };

  const renderInner = () => {
    wrap.textContent = "";
    const ordered = rawRows.slice();
    if (sortCol >= 0) {
      ordered.sort((a, b) => {
        const ca = Array.isArray(a) ? a[sortCol] : a.cells[sortCol];
        const cb = Array.isArray(b) ? b[sortCol] : b.cells[sortCol];
        const ta = cellText(ca);
        const tb = cellText(cb);
        const na = parseFloat(ta.replace(/[^0-9.-]/g, ""));
        const nb = parseFloat(tb.replace(/[^0-9.-]/g, ""));
        if (!Number.isNaN(na) && !Number.isNaN(nb) && /^[-+]?[0-9]/.test(ta) && /^[-+]?[0-9]/.test(tb)) {
          return (na - nb) * sortDir;
        }
        return ta.localeCompare(tb) * sortDir;
      });
    }
    const thead = el("thead", null, el("tr", null, headers.map((h, idx) => {
      if (h instanceof Node) return el("th", null, h);
      const isSortable = h && h !== "Actions" && h !== "Action" && h !== "";
      const arrow = sortCol === idx ? (sortDir > 0 ? " ▲" : " ▼") : "";
      return el("th", {
        class: isSortable ? "sortable" : "",
        text: `${h}${arrow}`,
        onclick: isSortable ? () => {
          if (sortCol === idx) sortDir = -sortDir;
          else { sortCol = idx; sortDir = 1; }
          renderInner();
        } : null,
      });
    })));
    const tbody = el("tbody", null, ordered.map((rowObj) => {
      const cells = Array.isArray(rowObj) ? rowObj : rowObj.cells;
      const raw = Array.isArray(rowObj) ? null : rowObj.raw;
      return el("tr", {
        class: onRowClick && raw ? "clickable" : "",
        onclick: onRowClick && raw ? (ev) => {
          if (ev.target.closest("button, a, input, select")) return;
          onRowClick(raw);
        } : null,
      }, cells.map((c) => el("td", null, c instanceof Node ? c : document.createTextNode(String(c ?? "")))));
    }));
    wrap.appendChild(el("table", null, thead, tbody));
  };
  renderInner();
  return wrap;
}

function downloadBlob(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: filename });
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function downloadFile(filename, content, mime) {
  return downloadBlob(filename, content, mime || "text/plain");
}

function downloadCsv(filename, headers, rows) {
  const esc = (v) => {
    const s = v === null || v === undefined ? "" : String(v);
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const lines = [headers.map(esc).join(","), ...rows.map((r) => r.map(esc).join(","))];
  return downloadFile(filename, lines.join("\n") + "\n", "text/csv;charset=utf-8");
}

function buildAutoRefreshControl() {
  const sel = el("select", { style: "max-width:130px;font-size:12px", "aria-label": "Auto-refresh interval" },
    ...[0, 15, 30, 60].map((sec) => {
      const o = el("option", { value: String(sec), text: sec === 0 ? "Auto: Off" : `Auto: ${sec}s` });
      if ((state.autoRefreshSec || 0) === sec) o.selected = true;
      return o;
    }),
  );
  sel.addEventListener("change", () => {
    const sec = Number(sel.value) || 0;
    state.autoRefreshSec = sec;
    if (state._autoTimer) {
      clearInterval(state._autoTimer);
      state._autoTimer = null;
    }
    if (sec > 0) {
      state._autoTimer = setInterval(() => {
        const modalRoot = document.getElementById("modal-root");
        const modalOpen = modalRoot && modalRoot.childNodes && modalRoot.childNodes.length > 0;
        if (!modalOpen && ["overview", "live-cluster"].includes(state.view)) {
          renderView();
        }
      }, sec * 1000);
      toast(`Wallboard auto-refresh enabled (every ${sec}s)`, "ok");
    } else {
      toast("Auto-refresh disabled", "ok");
    }
  });
  return sel;
}

function renderTrendChartCard(s) {
  const pts = Array.isArray(s.points) ? s.points : [];
  const color = s.color || "#6a33a6";
  const w = 320;
  const h = 86;
  const padX = 6;
  const padY = 10;
  const isLight = state.theme === "light";
  const gridColor = isLight ? "#e5e0f0" : "#2d293a";
  const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, style: "width:100%;height:86px;display:block", role: "img", "aria-label": `${s.label} trend` });
  for (const frac of [0.25, 0.5, 0.75]) {
    const gy = padY + (h - padY * 2) * frac;
    svg.appendChild(svgEl("line", { x1: padX, y1: gy, x2: w - padX, y2: gy, stroke: gridColor, "stroke-width": 1, "stroke-dasharray": "3 3" }));
  }
  if (pts.length >= 2) {
    const vals = pts.map((p) => Number(p[1]));
    let lo = Math.min(...vals);
    let hi = Math.max(...vals);
    if (hi - lo < 0.01) {
      lo = Math.max(0, lo - 1);
      hi = hi + 1;
    }
    const coords = pts.map((p, idx) => {
      const x = padX + (idx / (pts.length - 1)) * (w - padX * 2);
      const y = (h - padY) - ((Number(p[1]) - lo) / (hi - lo)) * (h - padY * 2);
      return [Number(x.toFixed(1)), Number(y.toFixed(1))];
    });
    const linePts = coords.map((c) => `${c[0]},${c[1]}`).join(" ");
    const areaPts = `${coords[0][0]},${h - padY} ${linePts} ${coords[coords.length - 1][0]},${h - padY}`;
    svg.appendChild(svgEl("polygon", { points: areaPts, fill: color, "fill-opacity": isLight ? "0.14" : "0.18" }));
    svg.appendChild(svgEl("polyline", { points: linePts, fill: "none", stroke: color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
    const last = coords[coords.length - 1];
    svg.appendChild(svgEl("circle", { cx: last[0], cy: last[1], r: 3.5, fill: color }));
  } else {
    svg.appendChild(svgEl("text", { x: w / 2, y: h / 2 + 4, "text-anchor": "middle", fill: "#888", "font-size": 11, text: "Collecting samples…" }));
  }
  const fmt = (v) => (v === null || v === undefined ? "—" : `${v} ${s.unit || ""}`.trim());
  return el("div", { class: "card", style: "padding:12px 14px;margin-bottom:0" },
    el("div", { style: "display:flex;justify-content:space-between;align-items:baseline;margin-bottom:6px" },
      el("span", { style: "font-size:12px;font-weight:600;color:var(--muted)", text: s.label }),
      el("strong", { class: "mono", style: `font-size:15px;color:${color}`, text: fmt(s.current) }),
    ),
    svg,
    el("div", { class: "mono", style: "display:flex;justify-content:space-between;font-size:11px;color:var(--muted);margin-top:4px" },
      el("span", { text: `Min ${fmt(s.min)}` }),
      el("span", { text: `Avg ${fmt(s.avg)}` }),
      el("span", { text: `Max ${fmt(s.max)}` }),
    ),
  );
}

function formatDate(isoStr) {
  if (!isoStr) return "—";
  const s = String(isoStr);
  if (s.length >= 16 && s.includes("T")) return `${s.slice(0, 10)} ${s.slice(11, 16)} UTC`;
  return s;
}

function renderCodeBox(text, lang = "yaml") {
  const pre = el("pre", { class: "code-box" });
  const src = String(text || "");
  const lines = src.split("\n");
  lines.forEach((line, idx) => {
    const trimmed = line.trimStart();
    if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
      pre.appendChild(el("span", { class: "tok-cmt", text: line }));
    } else if (lang === "json") {
      const m = line.match(/^(\s*)("[^"]+")(\s*:\s*)(.*)$/);
      if (m) {
        pre.appendChild(document.createTextNode(m[1]));
        pre.appendChild(el("span", { class: "tok-key", text: m[2] }));
        pre.appendChild(document.createTextNode(m[3]));
        const val = m[4];
        if (/^".*",?$/.test(val)) pre.appendChild(el("span", { class: "tok-str", text: val }));
        else if (/^(true|false|null),?$/.test(val)) pre.appendChild(el("span", { class: "tok-bool", text: val }));
        else if (/^-?\d+(\.\d+)?,?$/.test(val)) pre.appendChild(el("span", { class: "tok-num", text: val }));
        else pre.appendChild(document.createTextNode(val));
      } else {
        pre.appendChild(document.createTextNode(line));
      }
    } else if (lang === "hcl") {
      const m = line.match(/^(\s*)(resource|data|variable|output|locals|provider|terraform)\b(.*)$/);
      const kv = line.match(/^(\s*)([a-zA-Z0-9_-]+)(\s*=\s*)(.*)$/);
      if (m) {
        pre.appendChild(document.createTextNode(m[1]));
        pre.appendChild(el("span", { class: "tok-kw", text: m[2] }));
        pre.appendChild(document.createTextNode(m[3]));
      } else if (kv) {
        pre.appendChild(document.createTextNode(kv[1]));
        pre.appendChild(el("span", { class: "tok-key", text: kv[2] }));
        pre.appendChild(document.createTextNode(kv[3]));
        const val = kv[4];
        if (/^".*"$/.test(val)) pre.appendChild(el("span", { class: "tok-str", text: val }));
        else if (/^(true|false|null)$/.test(val)) pre.appendChild(el("span", { class: "tok-bool", text: val }));
        else if (/^-?\d+(\.\d+)?$/.test(val)) pre.appendChild(el("span", { class: "tok-num", text: val }));
        else pre.appendChild(document.createTextNode(val));
      } else {
        pre.appendChild(document.createTextNode(line));
      }
    } else {
      const m = line.match(/^(\s*-?\s*)([A-Za-z0-9_./-]+)(:\s*)(.*)$/);
      if (m && line !== "---") {
        pre.appendChild(document.createTextNode(m[1]));
        pre.appendChild(el("span", { class: "tok-key", text: m[2] }));
        pre.appendChild(document.createTextNode(m[3]));
        const val = m[4];
        if (/^(true|false|null)$/.test(val)) pre.appendChild(el("span", { class: "tok-bool", text: val }));
        else if (/^-?\d+(\.\d+)?$/.test(val)) pre.appendChild(el("span", { class: "tok-num", text: val }));
        else if (/^["'].*["']$/.test(val)) pre.appendChild(el("span", { class: "tok-str", text: val }));
        else pre.appendChild(document.createTextNode(val));
      } else if (line === "---") {
        pre.appendChild(el("span", { class: "tok-kw", text: line }));
      } else {
        pre.appendChild(document.createTextNode(line));
      }
    }
    if (idx < lines.length - 1) pre.appendChild(document.createTextNode("\n"));
  });
  return pre;
}

function openConfirmModal(title, message, expectedText, onConfirm) {
  const errSlot = el("div");
  const confirmIn = el("input", { type: "text", placeholder: expectedText, autofocus: true });
  const confirmBtn = el("button", {
    class: "btn btn-danger",
    type: "button",
    text: t("confirm"),
    disabled: true,
    onclick: async () => {
      errSlot.textContent = "";
      try {
        await onConfirm();
        closeModal();
      } catch (e) { errSlot.appendChild(renderActionableError(e)); }
    },
  });
  confirmIn.addEventListener("input", () => {
    confirmBtn.disabled = confirmIn.value.trim() !== String(expectedText);
  });
  openModal(title, el("div", null,
    errSlot,
    el("p", { style: "margin-top:0;color:var(--text-soft)", text: message }),
    el("div", { class: "field" }, el("label", { text: `Type "${expectedText}" to confirm` }), confirmIn),
  ), [
    el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
    confirmBtn,
  ]);
  setTimeout(() => confirmIn.focus(), 20);
}

const NAV_ICON_PATHS = {
  overview: ["M3 13h8V3H3z", "M13 21h8v-6h-8z", "M13 3h8v8h-8z", "M3 21h8v-4H3z"],
  directory: ["M3 7h6l2 2h10v10H3z"],
  resources: ["M4 6h16v4H4z", "M4 14h16v4H4z", "M8 8h.01", "M8 16h.01"],
  topology: ["M12 4v4", "M6 16h12", "M6 12v4", "M18 12v4", "M12 8l-6 4", "M12 8l6 4", "M9 4h6v4H9z"],
  firewalls: ["M12 3l8 4v5c0 5-3.5 8.5-8 9-4.5-.5-8-4-8-9V7l8-4z"],
  vpn: ["M7 11V7a5 5 0 0 1 10 0v4", "M5 11h14v10H5z"],
  peerings: ["M7 12h10", "M4 12a3 3 0 1 0 6 0 3 3 0 1 0-6 0", "M14 12a3 3 0 1 0 6 0 3 3 0 1 0-6 0"],
  "storage-drains": ["M4 7c0 1.7 3.6 3 8 3s8-1.3 8-3-3.6-3-8-3-8 1.3-8 3z", "M4 7v10c0 1.7 3.6 3 8 3s8-1.3 8-3V7", "M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"],
  vmware: ["M4 4h7v7H4z", "M13 13h7v7h-7z", "M11 7h4v4", "M13 17H9v-4"],
  snapshots: ["M4 7h4l2-2h4l2 2h4v12H4z", "M12 16a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"],
  hosts: ["M4 4h16v5H4z", "M4 11h16v5H4z", "M8 18h8", "M12 16v4"],
  apps: ["M12 2l9 5-9 5-9-5 9-5z", "M3 12l9 5 9-5", "M3 17l9 5 9-5"],
  "config-webhooks": ["M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z", "M12 2v3", "M12 19v3", "M2 12h3", "M19 12h3"],
  "dev-studio": ["M8 9l-4 3 4 3", "M16 9l4 3-4 3", "M13 6l-2 12"],
  "ai-hub": ["M12 3v3", "M12 18v3", "M3 12h3", "M18 12h3", "M7 7h10v10H7z"],
  finops: ["M17 7a6 6 0 1 0 0 10", "M5 10h8", "M5 14h8"],
  approvals: ["M9 12l2 2 4-4", "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z"],
  "org-exit": ["M10 17l5-5-5-5", "M15 12H3", "M21 4v16"],
  keys: ["M8 15a4 4 0 1 1 3.5-6H21v4h-3v2h-3v-2h-3.5A4 4 0 0 1 8 15z"],
  compliance: ["M9 11l3 3 7-7", "M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h9"],
  "security-trust": ["M12 3l8 4v5c0 5-3.5 8.5-8 9-4.5-.5-8-4-8-9V7l8-4z", "M9 12l2 2 4-4"],
  partner: ["M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2", "M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z", "M22 21v-2a4 4 0 0 0-3-3.87", "M16 3.13a4 4 0 0 1 0 7.75"],
  audit: ["M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z", "M14 2v6h6", "M8 13h8", "M8 17h5"],
  transparency: ["M2 12s4-7 10-7 10 7 10 7-4 7-10 7-10-7-10-7z", "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"],
  regions: ["M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z", "M2 12h20", "M12 2a15 15 0 0 1 0 20", "M12 2a15 15 0 0 0 0 20"],
  docs: ["M4 19.5A2.5 2.5 0 0 1 6.5 17H20", "M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"],
  recycle: ["M3 6h18", "M8 6V4h8v2", "M6 6l1 14h10l1-14"],
};

function navIconSvg(id) {
  const paths = NAV_ICON_PATHS[id] || NAV_ICON_PATHS.overview;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  paths.forEach((d) => {
    const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
    p.setAttribute("d", d);
    svg.appendChild(p);
  });
  return svg;
}

/* ---------- Modal & Drawer Helpers ---------- */
function closeModal() {
  document.getElementById("modal-root").textContent = "";
}

function openModal(title, bodyNode, footerButtons) {
  const root = document.getElementById("modal-root");
  root.textContent = "";
  const modal = el("div", { class: "modal", onclick: (e) => e.stopPropagation() },
    el("div", { class: "modal-header" },
      el("strong", { text: title }),
      el("button", { class: "btn btn-ghost btn-sm", type: "button", text: t("close"), onclick: closeModal }),
    ),
    el("div", { class: "modal-body" }, bodyNode),
    footerButtons && footerButtons.length ? el("div", { class: "modal-footer" }, footerButtons) : null,
  );
  root.appendChild(el("div", { class: "backdrop center", onclick: closeModal }, modal));
}

function openHelpDrawer(topicKey) {
  const topic = HELP_TOPICS[topicKey] || HELP_TOPICS.overview;
  const entry = loc(topic);
  const root = document.getElementById("drawer-root");
  root.textContent = "";
  const body = el("div", null,
    el("h3", { style: "margin-top:0", text: entry.title }),
    ...entry.body.split("\n\n").map((p) => el("p", { style: "color:var(--text-soft)", text: p })),
    el("hr", { style: "border:none;border-top:1px solid var(--border);margin:16px 0" }),
    el("button", {
      class: "btn btn-primary btn-sm",
      type: "button",
      style: "margin-bottom:14px",
      text: "Open Full Offline Help Center →",
      onclick: () => { root.textContent = ""; navigate("docs"); },
    }),
    el("div", { class: "nav-group-label", text: "Keyboard Shortcuts" }),
    el("div", { class: "card-sub", style: "margin-bottom:12px", text: "Ctrl/Cmd+K: Command Palette · ?: Contextual Help · g then o/r/t/f/c/d: Overview / Resources / Topology / FinOps / Compliance / Docs · Esc: Close" }),
    el("div", { class: "nav-group-label", text: "All Guide Topics" }),
    el("div", { class: "cmd-list" }, Object.keys(HELP_TOPICS).map((k) =>
      el("button", {
        class: "cmd-item",
        type: "button",
        onclick: () => openHelpDrawer(k),
      }, el("span", { text: loc(HELP_TOPICS[k]).title }), el("span", { class: "mono", text: k }))
    )),
  );
  const drawer = el("div", { class: "drawer", onclick: (e) => e.stopPropagation() },
    el("div", { class: "drawer-header" },
      el("strong", { text: t("helpTitle") }),
      el("button", { class: "btn btn-ghost btn-sm", type: "button", text: t("close"), onclick: () => { root.textContent = ""; } }),
    ),
    el("div", { class: "drawer-body" }, body),
  );
  root.appendChild(el("div", { class: "backdrop", onclick: () => { root.textContent = ""; } }, drawer));
}

function openCommandPalette() {
  const goLiveTab = (tabId) => { state.liveTab = tabId; navigate("live-cluster"); };
  const commands = [
    { label: `${t("navOverview")} — Sovereign Command Center`, key: "overview", run: () => navigate("overview") },
    { label: `${t("navLiveCluster")} — Workloads, StatefulSets & Pod Logs`, key: "live-workloads", run: () => goLiveTab("workloads") },
    { label: "Live Cluster Ops — CronJobs & 1-Click Manual Trigger", key: "live-cronjobs", run: () => goLiveTab("cronjobs") },
    { label: "Live Cluster Ops — Zero-Trust NetworkPolicies, Ingresses & TLS", key: "live-routing", run: () => goLiveTab("routing") },
    { label: "Live Cluster Ops — Live Firing & Pending Prometheus Alerts", key: "live-alerts", run: () => goLiveTab("alerts") },
    { label: "Live Cluster Ops — Trivy CVEs & Workload PSS Hardening Audit", key: "live-cves", run: () => goLiveTab("cves") },
    { label: "Live Cluster Ops — Datastores (PG/Redis/Kafka/ES) & Longhorn Storage", key: "live-datastores", run: () => goLiveTab("datastores") },
    { label: "Live Cluster Ops — GitLab CI/CD Pipelines, Jobs & Trace Logs", key: "live-pipelines", run: () => goLiveTab("pipelines") },
    { label: "Live Cluster Ops — Argo CD GitOps Fleet (Sync & Rollback)", key: "live-argocd", run: () => goLiveTab("argocd") },
    { label: "Live Cluster Ops — Longhorn Backups & Sandboxed DB Restore", key: "live-backups", run: () => goLiveTab("backups") },
    { label: "Live Cluster Ops — Layered Vault Dynamic PostgreSQL Credentials", key: "live-db-access", run: () => goLiveTab("db-access") },
    { label: "Live Cluster Ops — Bare-Metal Hardware, NVMe SMART, SLOs & Quotas", key: "live-nodes", run: () => goLiveTab("nodes") },
    { label: "Live Cluster Ops — Download Redacted Diagnostic Snapshot JSON", key: "live-diagnostics", run: () => downloadLiveDiagnosticsSnapshot() },
    { label: `${t("navLiveIam")} — Live Keycloak Users, Groups & MFA`, key: "live-iam", run: () => navigate("live-iam") },
    { label: "Live Applications (360°) — Deployed Apps, SLO & Quick Actions", key: "live-apps", run: () => { state.liveTab = "apps360"; navigate("live-cluster"); } },
    { label: "Live PromQL Workbench — Read-Only Prometheus Queries & Charts", key: "promql", run: () => { state.liveTab = "alerts"; navigate("live-cluster"); } },
    { label: "Live FinOps Right-Sizing — OOM Risk & Reclaimable CPU/RAM", key: "rightsizing", run: () => { state.finopsTab = "rightsizing"; navigate("finops"); } },
    { label: "Live TLS & K3s PKI Certificate Inventory", key: "certs", run: () => { state.liveTab = "routing"; navigate("live-cluster"); } },
    { label: "Live Supply-Chain Container Images & SHA-256 Digests", key: "images", run: () => { state.liveTab = "cves"; navigate("live-cluster"); } },
    { label: "Live Application ConfigMaps — Non-Secret Key Editor", key: "configmaps", run: () => navigate("config-webhooks") },
    { label: "Run Live Incident Triage — Health Score & Active Anomalies", key: "triage", run: () => openLiveIncidentTriageModal() },
    { label: "Live OpenAPI Explorer — Search & Test 340+ Control Plane Endpoints", key: "openapi", run: () => { state.devTab = "api-explorer"; navigate("dev-studio"); } },
    { label: "Console Status, 10-Component Subsystem Health Matrix & Hotkeys", key: "status", run: () => openConsoleStatusModal() },
    { label: "Generate Executive Platform Health & Sovereignty Report (Markdown / JSON)", key: "report", run: () => openExecutiveReportModal() },
    { label: "Run Release Pre-Flight Gate — 8 Live Production Deployment Checks", key: "preflight", run: () => openReleasePreflightModal() },
    { label: "Live 8-Pillar Sovereign Cloud Maturity Scorecard (0-100 Grade)", key: "sovereignty", run: () => openSovereigntyScorecardModal() },
    { label: "Live Compliance & Sovereignty Audit Evidence Pack (SHA-256)", key: "auditpack", run: () => openLiveAuditPackModal() },
    { label: "Live DORA Engineering Velocity & Stale MR Radar", key: "dora", run: () => { state.liveTab = "pipelines"; navigate("live-cluster"); } },
    { label: "Live Prometheus Alerting Rules, TSDB Cardinality & 7d Alert Fatigue", key: "rules", run: () => { state.liveTab = "alerts"; navigate("live-cluster"); } },
    { label: "Live Argo CD Fleet GitOps Drift Audit & Batch Reconcile", key: "drift", run: () => { state.liveTab = "argocd"; navigate("live-cluster"); } },
    { label: "Live Longhorn Backup RPO Freshness & DR Readiness", key: "rpo", run: () => { state.liveTab = "backups"; navigate("live-cluster"); } },
    { label: "Live Longhorn Recurring Jobs & Backup Policy Coverage", key: "recurring-jobs", run: () => openLonghornRecurringJobsModal() },
    { label: "Live Pod Volume & Mount Topology Auditor (PVC / HostPath / EmptyDir)", key: "mounts", run: () => openPodVolumeMountsModal() },
    { label: "What Changed Recently? — 24h / 72h Cluster Change Timeline", key: "changes", run: () => openClusterChangesModal() },
    { label: "Live Namespace Resource Density & CPU/RAM Share Matrix", key: "density", run: () => openClusterDensityModal() },
    { label: "Container Exit-Code & Crash Termination Forensics (OOM / SIGTERM)", key: "terminations", run: () => openTerminationReasonsModal() },
    { label: "Ingress & Service Orphan / Dead-Route Detector (503 Audit)", key: "orphans", run: () => openRoutingOrphansModal() },
    { label: "Bare-Metal Linux Kernel, Conntrack, FD & PSI Saturation Profiler", key: "kernel", run: () => openHostKernelModal() },
    { label: "Executive Compliance & SRE Certification Digest (SHA-256 Markdown)", key: "cert-digest", run: () => openExecutiveDigestModal() },
    { label: "Vault KV -> ExternalSecret Dependency Map (Zero-Secret Audit)", key: "vault-es-map", run: () => openVaultEsMapModal() },
    { label: "Kubernetes StorageClasses & PVC Reclaim Policy Audit", key: "storage-classes", run: () => openStorageClassesModal() },
    { label: "GitLab Branch Hygiene & Default-Branch Protection Audit", key: "git-branches", run: () => openGitLabBranchesModal() },
    { label: "Alertmanager Routing Tree & Receivers Inspector", key: "alert-routing", run: () => openAlertRoutingModal() },
    { label: "Container Image Registry Provenance & Sovereign Pull Share", key: "registries", run: () => openImageRegistriesModal() },
    { label: "Prometheus Firing & Early-Warning Pending Alerts Radar", key: "prom-alerts", run: () => openPromAlertsStateModal() },
    { label: "6h Traefik HTTP 4xx / 5xx Error Forensics Table", key: "http-errors", run: () => openRoutingErrorsModal() },
    { label: "Unready Pods & Container Readiness Triage", key: "unready-pods", run: () => openUnreadyPodsModal() },
    { label: "Longhorn Volume Thin-Provisioning, Replicas & Encryption Audit", key: "lh-replicas", run: () => openLonghornReplicasModal() },
    { label: "Control Plane Self-Diagnostic (SQLite quick_check & Surface Inventory)", key: "self-check", run: () => openControlPlaneSelfCheckModal() },
    { label: "Keycloak Realm OIDC Crypto & MFA Policy Audit", key: "realm-policy", run: () => openIamRealmPolicyModal() },
    { label: "ResourceQuota Remaining Headroom & Schedulable Pod Simulator", key: "quota-headroom", run: () => openQuotaHeadroomModal() },
    { label: "CIS 5.2 Linux Capabilities, Seccomp & ReadOnlyRootFS Matrix", key: "linux-caps", run: () => openLinuxCapsModal() },
    { label: "Longhorn Off-Site Backup Footprint & Retention Span Ranking", key: "backup-footprint", run: () => openBackupFootprintModal() },
    { label: "Prometheus Down / Slow (>2s) Scrape Targets Triage", key: "targets-health", run: () => openPromTargetsHealthModal() },
    { label: "Export Live ISO 27001 Infrastructure Asset Register (CMDB)", key: "inventory-export", run: () => openInventoryExportModal() },
    { label: "CIS 5.1.5 Workload ServiceAccount & Automount Audit", key: "workloads-sa", run: () => openWorkloadsSaModal() },
    { label: "Prometheus TSDB Storage Blocks, WAL & Cardinality Health", key: "prom-tsdb", run: () => openPromTsdbModal() },
    { label: "Live Pod Network Bandwidth Top Talkers (RX/TX KiB/s)", key: "net-talkers", run: () => openNetTopTalkersModal() },
    { label: "Weekly SRE & CTO Executive Operations Brief (SHA-256)", key: "weekly-ops", run: () => openWeeklyOpsModal() },
    { label: "Live Kubernetes Events Timeline (Normal + Warning Filter)", key: "events-timeline", run: () => openEventsTimelineModal() },
    { label: "Container Image PullPolicy & Stale Pod Freshness Audit", key: "image-ages", run: () => openImageAgesModal() },
    { label: "Prometheus Live Ingestion Rate (samples/s) & Query Load", key: "prom-ingestion", run: () => openPromIngestionModal() },
    { label: "Kubernetes Service Exposure & NodePort Bypass Audit", key: "service-ports", run: () => openServiceExposureModal() },
    { label: "6-Backend Control Plane Real-Time RTT Latency Benchmark", key: "latency-bench", run: () => openBackendLatencyModal() },
    { label: "Live 30d/90d Capacity Runway Forecast & ExternalSecrets Audit", key: "forecast", run: () => { state.liveTab = "nodes"; navigate("live-cluster"); } },
    { label: "Live FinOps Right-Sizing YAML Patches & Namespace Showback", key: "rightsizing", run: () => { state.finopsTab = "rightsizing"; navigate("finops"); } },
    { label: "Live Workload Probes Audit, Stuck Pods, CPU Throttling & QoS", key: "throttling", run: () => { state.liveTab = "workloads"; navigate("live-cluster"); } },
    { label: `${t("newResource")} — Virtual Machine (VM)`, key: "vm", run: () => openCreateView("vm") },
    { label: `${t("newResource")} — Private VPC (Kube-OVN)`, key: "network", run: () => openCreateView("network") },
    { label: `${t("newResource")} — Managed PostgreSQL (CNPG)`, key: "postgres", run: () => openCreateView("postgres") },
    { label: `${t("newResource")} — Managed Kubernetes (Kamaji)`, key: "kubernetes", run: () => openCreateView("kubernetes") },
    { label: `${t("newResource")} — S3 Object Bucket`, key: "bucket", run: () => openCreateView("bucket") },
    { label: `${t("navDirectory")} — Organizations & Projects`, key: "directory", run: () => navigate("directory") },
    { label: `${t("navTopology")} — Interactive VPC & Workload SVG Map`, key: "topology", run: () => navigate("topology") },
    { label: `${t("navFirewalls")} — Stateful Cloud Firewall Builder`, key: "firewalls", run: () => navigate("firewalls") },
    { label: `${t("navVpn")} — WireGuard Site-to-Site VPN Wizard`, key: "vpn", run: () => navigate("vpn") },
    { label: `${t("navStorageDrains")} — S3 Buckets, Keys, Policies & Drains`, key: "storage-drains", run: () => navigate("storage-drains") },
    { label: `${t("navVmware")} — VMware vSphere / RVTools Migration`, key: "vmware", run: () => navigate("vmware") },
    { label: `${t("navOrgExit")} — Org Ceilings, Kill-Switch & Data Act Exit`, key: "org-exit", run: () => navigate("org-exit") },
    { label: `${t("navSnapshots")} — Snapshots & Backups`, key: "snapshots", run: () => navigate("snapshots") },
    { label: `${t("navPeerings")} — VPC Peerings`, key: "peerings", run: () => navigate("peerings") },
    { label: `${t("navHosts")} — Hypervisor Hosts`, key: "hosts", run: () => navigate("hosts") },
    { label: `${t("navFinops")} — Quotas, Metering & Price Promise`, key: "finops", run: () => navigate("finops") },
    { label: `${t("navApprovals")} — Dual Approvals & Release Freezes`, key: "approvals", run: () => navigate("approvals") },
    { label: `${t("navKeys")} — Scoped API Keys & Profile`, key: "keys", run: () => navigate("keys") },
    { label: `${t("navAudit")} — Human & AI Agent (MCP) Audit`, key: "audit", run: () => navigate("audit") },
    { label: `${t("navTransparency")} — Operator Transparency Log`, key: "transparency", run: () => navigate("transparency") },
    { label: `${t("navRegions")} — Sovereign EU Regions`, key: "regions", run: () => navigate("regions") },
    { label: `${t("navApps")} — One-Click App Contract & Marketplace`, key: "apps", run: () => navigate("apps") },
    { label: `${t("navConfigWebhooks")} — Hierarchical Config, Secrets & Webhooks`, key: "config-webhooks", run: () => navigate("config-webhooks") },
    { label: `${t("navDevStudio")} — Dev Workspaces, Edge Rules & CronJobs`, key: "dev-studio", run: () => navigate("dev-studio") },
    { label: `${t("navAiHub")} — Sovereign Open-Weight AI Model Hub`, key: "ai-hub", run: () => navigate("ai-hub") },
    { label: `${t("navCompliance")} — NIS2 / ISO 27001 / DORA / BSI C5 Controls`, key: "compliance", run: () => navigate("compliance") },
    { label: `${t("navSecurityTrust")} — Support Grants, HYOK KMS & Auditor's Room`, key: "security-trust", run: () => navigate("security-trust") },
    { label: `${t("navPartner")} — White-Label Branding & Multi-Cluster Fleet`, key: "partner", run: () => navigate("partner") },
    { label: `${t("navDocs")} — Built-in Offline Help Center`, key: "docs", run: () => navigate("docs") },
    { label: `${t("navRecycle")} — Soft-Delete Recycle Bin`, key: "recycle", run: () => navigate("recycle") },
    ...state.docsArticles.map((a) => ({ label: `Docs: ${a.title}`, key: a.id, run: () => openDocArticle(a.id) })),
    { label: "Toggle Dark / Light Theme", key: "theme", run: () => toggleTheme() },
    { label: t("helpTitle"), key: "help", run: () => openHelpDrawer(state.view) },
  ];
  const input = el("input", { type: "text", placeholder: (state.me && state.me.live_k8s) ? "Search views, docs, live pods, deployments, Argo CD apps…" : t("cmdPlaceholder"), autofocus: true });
  const listEl = el("div", { class: "cmd-list" });
  let liveCommands = [];
  function paint(q) {
    listEl.textContent = "";
    const term = q.trim().toLowerCase();
    const pool = term ? [...commands, ...liveCommands] : commands;
    pool.filter((c) => !term || c.label.toLowerCase().includes(term) || c.key.toLowerCase().includes(term)).slice(0, 40).forEach((c) => {
      listEl.appendChild(el("button", {
        class: "cmd-item",
        type: "button",
        onclick: () => { closeModal(); c.run(); },
      }, el("span", { text: c.label }), el("kbd", { text: c.key })));
    });
  }
  input.addEventListener("input", () => paint(input.value));
  paint("");
  openModal("Command Palette (Ctrl/Cmd + K)", el("div", null, input, listEl), []);
  setTimeout(() => input.focus(), 20);
  if (state.me && state.me.live_k8s) {
    const nowMs = Date.now();
    const cache = state._cmdLiveCache;
    const loadLiveCmds = (cache && (nowMs - cache.at) < 30_000)
      ? Promise.resolve(cache.items)
      : apiGet("/v1/live/search?limit=220").catch(() => ({ items: [] })).then((res) => {
        const items = [];
        for (const it of (res.items || [])) {
          if (it.kind === "ArgoCDApp") {
            items.push({
              label: `Argo CD Timeline: ${it.name} (${it.status})`,
              key: `argo:${it.name}`,
              run: () => openLiveAppTimelineModal(it.name),
            });
          } else if (it.kind === "Ingress") {
            items.push({
              label: `Trace HTTPS Route: ${it.name} (${it.namespace})`,
              key: `route:${it.namespace}`,
              run: () => openLiveRouteTraceModal(it.namespace, it.name, it.serviceName || ""),
            });
          } else if (it.kind === "Deployment" || it.kind === "StatefulSet" || it.kind === "DaemonSet") {
            items.push({
              label: `${it.kind} Spec: ${it.namespace}/${it.name} (${it.status})`,
              key: `${it.kind.toLowerCase()}:${it.namespace}`,
              run: () => openLiveWorkloadDetailModal(it.namespace, it.kind.toLowerCase(), it.name),
            });
          } else if (it.kind === "CronJob") {
            items.push({
              label: `CronJob: ${it.namespace}/${it.name} (${it.status})`,
              key: `cron:${it.namespace}`,
              run: () => goLiveTab("cronjobs"),
            });
          } else if (it.kind === "Pod") {
            const pRef = { namespace: it.namespace, name: it.name, phase: it.status };
            items.push({
              label: `Pod Inspector + Charts: ${it.namespace}/${it.name} (${it.status})`,
              key: `pod:${it.namespace}`,
              run: () => openLivePodDetailModal(pRef),
            });
            items.push({
              label: `Pod Logs: ${it.namespace}/${it.name}`,
              key: `logs:${it.namespace}`,
              run: () => openLivePodLogsModal(pRef),
            });
          }
        }
        state._cmdLiveCache = { at: Date.now(), items };
        return items;
      });
    loadLiveCmds.then((items) => {
      liveCommands = items;
      if (input.value.trim()) paint(input.value);
    });
  }
}

/* ---------- Sidebar, Topbar & Scope Controls ---------- */
function renderSidebar() {
  const nav = document.getElementById("sidebar-nav");
  nav.textContent = "";
  const pendingAppr = state.approvals.filter((a) => a.status === "pending").length;
  const groups = [
    {
      label: t("grpPlatform"),
      items: [
        { id: "overview", icon: "OV", label: t("navOverview") },
        { id: "live-cluster", icon: "K8", label: t("navLiveCluster"), badge: (state.me && state.me.live_k8s) ? "LIVE" : null },
        { id: "live-iam", icon: "ID", label: t("navLiveIam"), badge: (state.me && state.me.live_keycloak) ? "LIVE" : null },
        { id: "directory", icon: "PR", label: t("navDirectory"), badge: state.directory.reduce((a, o) => a + o.projects.length, 0) || null },
      ],
    },
    {
      label: t("grpInfra"),
      items: [
        { id: "resources", icon: "RS", label: t("navResources"), badge: state.resources.length || null },
        { id: "topology", icon: "TP", label: t("navTopology") },
        { id: "firewalls", icon: "FW", label: t("navFirewalls") },
        { id: "vpn", icon: "WG", label: t("navVpn") },
        { id: "peerings", icon: "VP", label: t("navPeerings") },
        { id: "storage-drains", icon: "S3", label: t("navStorageDrains") },
        { id: "vmware", icon: "VW", label: t("navVmware") },
        { id: "snapshots", icon: "SN", label: t("navSnapshots") },
        { id: "hosts", icon: "HV", label: t("navHosts") },
      ],
    },
    {
      label: t("grpApps"),
      items: [
        { id: "apps", icon: "AP", label: t("navApps") },
        { id: "config-webhooks", icon: "CF", label: t("navConfigWebhooks") },
        { id: "dev-studio", icon: "DW", label: t("navDevStudio") },
        { id: "ai-hub", icon: "AI", label: t("navAiHub") },
      ],
    },
    {
      label: t("grpFinops"),
      items: [
        { id: "finops", icon: "EU", label: t("navFinops") },
        { id: "approvals", icon: "OK", label: t("navApprovals"), badge: pendingAppr || null, warn: pendingAppr > 0 },
        { id: "org-exit", icon: "EX", label: t("navOrgExit") },
        { id: "keys", icon: "KY", label: t("navKeys") },
      ],
    },
    {
      label: t("grpSecurity"),
      items: [
        { id: "compliance", icon: "CM", label: t("navCompliance") },
        { id: "security-trust", icon: "ZT", label: t("navSecurityTrust") },
        { id: "partner", icon: "PT", label: t("navPartner") },
        { id: "audit", icon: "AU", label: t("navAudit") },
        { id: "transparency", icon: "TL", label: t("navTransparency") },
        { id: "regions", icon: "RG", label: t("navRegions") },
        { id: "docs", icon: "DC", label: t("navDocs"), badge: state.docsArticles.length || null },
        { id: "recycle", icon: "RB", label: t("navRecycle"), badge: state.deletedResources.length || null },
      ],
    },
  ];
  groups.forEach((g) => {
    const sec = el("div", { class: "nav-group" }, el("div", { class: "nav-group-label", text: g.label }));
    g.items.forEach((item) => {
      sec.appendChild(el("button", {
        class: `nav-item${state.view === item.id ? " active" : ""}`,
        type: "button",
        dataset: { view: item.id },
        onclick: () => navigate(item.id),
      },
        el("span", { class: "nav-icon" }, navIconSvg(item.id)),
        el("span", { class: "nav-label", text: item.label }),
        item.badge ? el("span", { class: `nav-badge${item.warn ? " warn" : ""}`, text: String(item.badge) }) : null,
      ));
    });
    nav.appendChild(sec);
  });
}

function renderScopeSelectors() {
  const orgSel = document.getElementById("org-select");
  const projSel = document.getElementById("project-select");
  orgSel.textContent = "";
  projSel.textContent = "";

  const orgMap = new Map();
  state.directory.forEach((o) => orgMap.set(o.org_id, o.projects.map((p) => p.project_id)));
  if (!orgMap.has(state.org)) orgMap.set(state.org, [state.project]);
  if (!orgMap.get(state.org).includes(state.project)) orgMap.get(state.org).push(state.project);

  Array.from(orgMap.keys()).sort().forEach((o) => {
    const opt = el("option", { value: o, text: o });
    if (o === state.org) opt.selected = true;
    orgSel.appendChild(opt);
  });
  (orgMap.get(state.org) || [state.project]).slice().sort().forEach((p) => {
    const opt = el("option", { value: p, text: p });
    if (p === state.project) opt.selected = true;
    projSel.appendChild(opt);
  });
}

function renderTopbarMeta() {
  document.getElementById("brand-sub").textContent = t("subtitle");
  document.getElementById("cmd-trigger-label").textContent = t("cmdTrigger");
  document.getElementById("btn-new-proj").textContent = t("newProject");
  document.getElementById("theme-toggle").textContent = state.theme === "dark" ? "Light" : "Dark";

  const driver = (state.me && state.me.driver) || "memory";
  const liveK8s = Boolean(state.me && state.me.live_k8s);
  const pill = document.getElementById("mode-pill");
  pill.textContent = "";
  pill.className = `mode-pill ${(driver === "kubectl" || liveK8s) ? "live" : "sandbox"}`;
  pill.appendChild(el("span", { class: "mode-dot" }));
  pill.appendChild(document.createTextNode(
    driver === "kubectl" ? "LIVE · kubectl" : (liveK8s ? "LIVE K3S · IaaS Sandbox" : "SANDBOX · memory")
  ));

  const badge = document.getElementById("session-badge");
  if (state.me) {
    badge.textContent = `${state.me.actor} (${state.me.role})`;
  } else {
    badge.textContent = "Guest / API key";
  }

  if (liveK8s && pill && pill.parentNode && !document.getElementById("live-pulse-pill")) {
    const pulseBtn = el("button", {
      id: "live-pulse-pill",
      class: "pill pill-ok",
      type: "button",
      style: "cursor:pointer;border:none;font-size:11.5px",
      text: "Cluster: Checking…",
      onclick: () => { state.liveTab = state._pulseFiring ? "alerts" : "apps360"; navigate("live-cluster"); },
    });
    pill.parentNode.insertBefore(pulseBtn, badge);
    const updatePulse = async () => {
      try {
        const [al, a3] = await Promise.all([
          apiGet("/v1/live/alerts").catch(() => null),
          apiGet("/v1/live/apps").catch(() => null),
        ]);
        const firing = (al && al.available && al.summary && al.summary.firing) || 0;
        const crit = (al && al.available && al.summary && al.summary.critical) || 0;
        const hApps = (a3 && a3.available && a3.summary && a3.summary.healthyApps) || 0;
        const tApps = (a3 && a3.available && a3.summary && a3.summary.totalApps) || 0;
        state._pulseFiring = firing > 0;
        if (crit > 0) {
          pulseBtn.className = "pill pill-err";
          pulseBtn.textContent = `${crit} Critical · ${firing} Firing`;
        } else if (firing > 0) {
          pulseBtn.className = "pill pill-warn";
          pulseBtn.textContent = `${firing} Firing Alert${firing === 1 ? "" : "s"}`;
        } else {
          pulseBtn.className = "pill pill-ok";
          pulseBtn.textContent = tApps ? `0 Alerts · ${hApps}/${tApps} Apps OK` : "0 Alerts · Healthy";
        }
      } catch (_) {
        pulseBtn.textContent = "Live K8s";
      }
    };
    updatePulse();
    if (!state._pulseInterval) {
      state._pulseInterval = setInterval(updatePulse, 60_000);
    }
  }

  const banner = document.getElementById("mode-banner");
  banner.textContent = "";
  if (state.bannerDismissed) {
    banner.classList.add("hidden");
  } else {
    const liveVault = Boolean(state.me && state.me.live_vault);
    const liveKc = Boolean(state.me && state.me.live_keycloak);
    const liveGl = Boolean(state.me && state.me.live_gitlab);
    const liveList = [
      liveK8s ? "K3s/Argo CD/Longhorn" : null,
      liveVault ? "Vault KV (Write-Only)" : null,
      liveKc ? "Keycloak IAM" : null,
      liveGl ? "GitLab MRs" : null,
    ].filter(Boolean);
    banner.className = `mode-banner ${(driver === "kubectl" || liveList.length) ? "live" : "sandbox"}`;
    const bTitle = driver === "kubectl"
      ? t("modeLiveTitle")
      : (liveList.length ? `Live Platform Control Connected (${liveList.join(" · ")}) · Cozystack IaaS in Sandbox` : t("modeSandboxTitle"));
    const bBody = driver === "kubectl"
      ? t("modeLiveBody")
      : (liveList.length
        ? "Workloads, pod logs, rollout restart, non-prod sleep/wake, Argo CD sync/rollback, Longhorn backups/sandbox restore, Vault write-only secrets, Keycloak IAM/JML, GitLab MRs, and Compliance/Metering run LIVE on this cluster. Bare-metal VM/VPC/CNPG IaaS provisioning stays in Sandbox until Cozystack/KubeVirt nodes are enrolled."
        : t("modeSandboxBody"));
    banner.appendChild(el("div", { class: "mode-banner-body" },
      el("div", { class: "mode-banner-title", text: bTitle }),
      el("div", { text: bBody }),
    ));
    banner.appendChild(el("div", { class: "page-actions" },
      liveK8s ? el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Live Cluster Ops", onclick: () => navigate("live-cluster") }) : null,
      liveKc ? el("button", { class: "btn btn-sm", type: "button", text: "People & IAM", onclick: () => navigate("live-iam") }) : null,
      el("button", { class: "btn btn-sm", type: "button", text: "?", onclick: () => openHelpDrawer("overview") }),
      el("button", { class: "btn btn-ghost btn-sm", type: "button", text: t("close"), onclick: () => { state.bannerDismissed = true; renderTopbarMeta(); } }),
    ));
  }
}

/* ---------- Project Directory Modal ---------- */
function openNewProjectModal() {
  const orgIn = el("input", { type: "text", value: state.org, placeholder: "e.g. acme" });
  const projIn = el("input", { type: "text", placeholder: "e.g. payments" });
  const nameIn = el("input", { type: "text", placeholder: "Display name (optional)" });
  const descIn = el("input", { type: "text", placeholder: "Short description" });
  const envSel = el("select", null,
    ...["dev", "int", "uat", "prod"].map((e) => el("option", { value: e, text: e })),
  );
  const regSel = el("select", null,
    ...Object.entries(state.regions).map(([rid, m]) => el("option", { value: rid, text: `${rid} — ${m.name}` })),
  );
  const errSlot = el("div");
  const body = el("div", null,
    errSlot,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Organization Slug" }), orgIn),
      el("div", { class: "field" }, el("label", { text: "Project Slug" }), projIn),
    ),
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Display Name" }), nameIn),
      el("div", { class: "field" }, el("label", { text: "Environment" }), envSel),
    ),
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Default EU Region" }), regSel),
      el("div", { class: "field" }, el("label", { text: "Description" }), descIn),
    ),
  );
  openModal("Create / Register Project", body, [
    el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: t("create"),
      onclick: async () => {
        errSlot.textContent = "";
        try {
          const res = await apiRequest("POST", "/directory", {
            org_id: orgIn.value.trim(),
            project_id: projIn.value.trim(),
            display_name: nameIn.value.trim() || projIn.value.trim(),
            description: descIn.value.trim(),
            environment: envSel.value,
            default_region: regSel.value || "eu-west-1",
          });
          state.org = res.project.org_id;
          state.project = res.project.project_id;
          localStorage.setItem("swirl_console_org", state.org);
          localStorage.setItem("swirl_console_project", state.project);
          closeModal();
          toast(`Project ${state.org}/${state.project} ready`, "ok");
          await refreshCoreData();
          renderView();
        } catch (err) {
          errSlot.appendChild(renderActionableError(err));
        }
      },
    }),
  ]);
}

/* ---------- Resource Detail Slide-Over Drawer ---------- */
async function openResourceDrawer(res, tab = "overview") {
  state.selectedResource = res;
  state.drawerTab = tab;
  const root = document.getElementById("drawer-root");
  root.textContent = "";

  const body = el("div", { class: "drawer-body" }, el("div", { text: t("loading") }));
  const tabsBar = el("div", { class: "drawer-tabs" });
  const tabs = [
    ["overview", "Overview & Actions"],
    ["yaml", "Manifests (YAML)"],
    ["tofu", "OpenTofu & CLI"],
    ["ops", "Operations"],
    ["audit", "Audit Timeline"],
  ];
  tabs.forEach(([tid, label]) => {
    tabsBar.appendChild(el("button", {
      class: `drawer-tab${tab === tid ? " active" : ""}`,
      type: "button",
      text: label,
      onclick: () => openResourceDrawer(res, tid),
    }));
  });

  const drawer = el("div", { class: "drawer", onclick: (e) => e.stopPropagation() },
    el("div", { class: "drawer-header" },
      el("div", null,
        el("strong", { text: `${res.name} ` }),
        statusPill(res.actual_state),
        el("div", { class: "mono", style: "color:var(--muted)", text: `${res.id} · ${res.kind} · ${res.size} · ${res.region}` }),
      ),
      el("button", { class: "btn btn-ghost btn-sm", type: "button", text: t("close"), onclick: () => { root.textContent = ""; state.selectedResource = null; } }),
    ),
    tabsBar,
    body,
  );
  root.appendChild(el("div", { class: "backdrop", onclick: () => { root.textContent = ""; state.selectedResource = null; } }, drawer));

  try {
    if (tab === "overview") {
      body.textContent = "";
      const errSlot = el("div");
      const actions = el("div", { class: "page-actions", style: "margin-bottom:14px" });
      if (res.kind === "vm") {
        actions.appendChild(el("button", { class: "btn btn-sm btn-ok", type: "button", text: t("start"), onclick: () => doLifecycle(res, "start", errSlot) }));
        actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: t("stop"), onclick: () => doLifecycle(res, "stop", errSlot) }));
        actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: t("rebuild"), onclick: () => openRebuildModal(res) }));
        actions.appendChild(el("button", {
          class: "btn btn-sm btn-primary",
          type: "button",
          text: "Console Ticket",
          onclick: async () => {
            errSlot.textContent = "";
            try {
              const s = await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/console-session`, { protocol: "serial", ttl_seconds: 600 });
              const cmd = `swirl vm console --org ${state.org} --project ${state.project} --id ${res.id} --protocol serial --ticket ${s.ticket}`;
              openModal(`Audited Serial Console Ticket — ${res.name}`, el("div", null,
                el("div", { class: "secret-once" },
                  el("strong", { text: "Single-use SHA-256 console ticket (expires " + formatDate(s.session.expires_at) + " · logged to audit_events):" }),
                  el("pre", { class: "code-box", style: "margin-top:8px", text: cmd }),
                ),
              ), [
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy CLI Command", onclick: () => copyText(cmd, "Console ticket CLI") }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
            } catch (e) { errSlot.appendChild(renderActionableError(e)); }
          },
        }));
      }
      if ((state.sizes[res.kind] || []).length > 1) {
        actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: t("resize"), onclick: () => openResizeModal(res) }));
      }
      if (res.kind === "vm" || res.kind === "volume") {
        actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: t("snapshot"), onclick: () => openCreateSnapshotModal(res) }));
      }
      if (res.kind === "postgres") {
        actions.appendChild(el("button", { class: "btn btn-sm btn-primary", type: "button", text: t("pitr"), onclick: () => openPitrModal(res) }));
      }
      if (res.kind === "kubernetes") {
        actions.appendChild(el("button", {
          class: "btn btn-sm btn-primary",
          type: "button",
          text: "OIDC kubeconfig",
          onclick: async () => {
            errSlot.textContent = "";
            try {
              const k = await apiGet(`${scopeBase()}/resources/${encodeURIComponent(res.id)}/kubeconfig`);
              downloadFile(`${res.name}-oidc-kubeconfig.yaml`, k.kubeconfig_yaml, "text/yaml");
              toast(`Downloaded zero-static-cert Keycloak OIDC kubeconfig for ${res.name}`, "ok");
            } catch (e) { errSlot.appendChild(renderActionableError(e)); }
          },
        }));
      }
      actions.appendChild(el("button", { class: "btn btn-sm btn-danger", type: "button", text: t("delete"), onclick: () => openConfirmDeleteModal(res) }));

      body.appendChild(errSlot);
      body.appendChild(actions);
      body.appendChild(el("div", { class: "kpi-grid" },
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Fixed Price" }), el("div", { class: "kpi-value", text: formatEur(res.monthly_eur) })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Desired / Actual" }), el("div", { class: "kpi-value", style: "font-size:16px", text: `${res.desired_state} / ${res.actual_state}` })),
      ));
      if (["postgres", "valkey", "clickhouse", "bucket"].includes(res.kind)) {
        const ns = `tenant-${state.org}-${state.project}`;
        const host = `${res.name}.${ns}.svc.cluster.local`;
        const connTemplates = {
          postgres: { masked: `postgresql://app:********@${host}:5432/${res.name.replace(/-/g, "_")}?sslmode=require`, revealed: `postgresql://app:<vault:apps/${state.org}/${state.project}/${res.name}#password>@${host}:5432/${res.name.replace(/-/g, "_")}?sslmode=require`, vault: `apps/${state.org}/${state.project}/${res.name}/database` },
          valkey: { masked: `rediss://:********@${host}:6379/0`, revealed: `rediss://:<vault:apps/${state.org}/${state.project}/${res.name}#password>@${host}:6379/0`, vault: `apps/${state.org}/${state.project}/${res.name}/valkey` },
          clickhouse: { masked: `https://app:********@${host}:8443/${res.name.replace(/-/g, "_")}`, revealed: `https://app:<vault:apps/${state.org}/${state.project}/${res.name}#password>@${host}:8443/${res.name.replace(/-/g, "_")}`, vault: `apps/${state.org}/${state.project}/${res.name}/clickhouse` },
          bucket: { masked: `s3://${res.name} (TLS-only · endpoint: https://s3.${res.region}.swirl.internal)`, revealed: `AWS_ENDPOINT_URL=https://s3.${res.region}.swirl.internal AWS_DEFAULT_REGION=${res.region} BUCKET=${res.name}`, vault: `apps/${state.org}/${state.project}/${res.name}/s3` },
        };
        const ct = connTemplates[res.kind];
        let shown = false;
        const connLine = el("div", { class: "mono", style: "word-break:break-all;margin:6px 0", text: ct.masked });
        const toggleBtn = el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Show Vault URI",
          onclick: () => {
            shown = !shown;
            connLine.textContent = shown ? ct.revealed : ct.masked;
            toggleBtn.textContent = shown ? "Mask" : "Show Vault URI";
          },
        });
        body.appendChild(el("div", { class: "conn-box" },
          el("div", { class: "card-header", style: "margin-bottom:4px" },
            el("strong", { text: "Connection String & Vault ExternalSecret Path" }),
            el("div", { class: "page-actions" },
              toggleBtn,
              el("button", { class: "btn btn-sm", type: "button", text: t("copy"), onclick: () => copyText(shown ? ct.revealed : ct.masked, "Connection string") }),
            ),
          ),
          connLine,
          el("div", { class: "card-sub mono", text: `ExternalSecret Vault path: ${ct.vault} (never stored in Git or browser)` }),
        ));
      }
      body.appendChild(el("div", { class: "card" },
        el("div", { class: "card-title", text: "Specifications & Metadata" }),
        renderCodeBox(JSON.stringify({ id: res.id, kind: res.kind, size: res.size, region: res.region, host_id: res.host_id, tags: res.tags, spec: res.spec, conditions: res.conditions, created_at: res.created_at, updated_at: res.updated_at }, null, 2), "json"),
      ));
    } else if (tab === "yaml") {
      const doc = await apiGet(`${scopeBase()}/resources/${encodeURIComponent(res.id)}/manifests`);
      body.textContent = "";
      body.appendChild(el("div", { class: "code-header" },
        el("strong", { text: "Rendered Cozystack / Kubernetes YAML" }),
        el("button", { class: "btn btn-sm", type: "button", text: t("copy"), onclick: () => copyText(doc.yaml || "") }),
      ));
      body.appendChild(renderCodeBox(doc.yaml || "# No manifests", "yaml"));
    } else if (tab === "tofu") {
      const doc = await apiGet(`${scopeBase()}/resources/${encodeURIComponent(res.id)}/tofu`);
      body.textContent = "";
      body.appendChild(el("div", { class: "code-header" },
        el("strong", { text: "Equivalent swirl CLI Command" }),
        el("button", { class: "btn btn-sm", type: "button", text: t("copy"), onclick: () => copyText(doc.cli || "") }),
      ));
      body.appendChild(el("pre", { class: "code-box", text: doc.cli || "" }));
      body.appendChild(el("div", { class: "code-header", style: "margin-top:16px" },
        el("strong", { text: "OpenTofu HCL" }),
        el("button", { class: "btn btn-sm", type: "button", text: t("copy"), onclick: () => copyText(doc.hcl || "") }),
      ));
      body.appendChild(renderCodeBox(doc.hcl || "", "hcl"));
    } else if (tab === "ops") {
      const data = await apiGet(`${scopeBase()}/operations`);
      const mine = (data.items || []).filter((j) => j.resource_id === res.id);
      body.textContent = "";
      if (!mine.length) {
        body.appendChild(el("div", { class: "empty-state", text: "No durable jobs recorded for this resource yet." }));
      } else {
        body.appendChild(buildTable(["Job ID", "Op", "Status", "Steps", "Attempts", "Updated"],
          mine.map((j) => [j.id, j.operation, statusPill(j.status), `${j.step_index}/${(j.steps || []).length}`, j.attempts, j.updated_at])));
      }
    } else if (tab === "audit") {
      const data = await apiGet(`${scopeBase()}/events?limit=100`);
      const mine = (data.items || []).filter((e) => e.resource_id === res.id);
      body.textContent = "";
      if (!mine.length) {
        body.appendChild(el("div", { class: "empty-state", text: "No audit events recorded for this resource." }));
      } else {
        body.appendChild(buildTable(["Timestamp", "Actor", "Role", "Action", "Result", "Reason"],
          mine.map((e) => [e.timestamp, e.actor, e.role, e.action, statusPill(e.result), e.reason])));
      }
    }
  } catch (err) {
    body.textContent = "";
    body.appendChild(renderActionableError(err));
  }
}

async function doLifecycle(res, action, errSlot) {
  errSlot.textContent = "";
  try {
    await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/${action}`, {});
    await apiRequest("POST", `${scopeBase()}/reconcile`, {});
    toast(`${res.name}: ${action} completed`, "ok");
    await refreshCoreData();
    const updated = state.resources.find((r) => r.id === res.id);
    if (updated) openResourceDrawer(updated, "overview");
    renderView();
  } catch (err) {
    errSlot.appendChild(renderActionableError(err));
  }
}

function openConfirmDeleteModal(res) {
  const input = el("input", { type: "text", placeholder: res.name });
  const errSlot = el("div");
  const confirmBtn = el("button", {
    class: "btn btn-danger",
    type: "button",
    text: t("delete"),
    disabled: true,
    onclick: async () => {
      errSlot.textContent = "";
      try {
        await apiRequest("DELETE", `${scopeBase()}/resources/${encodeURIComponent(res.id)}`);
        await apiRequest("POST", `${scopeBase()}/reconcile`, {});
        closeModal();
        document.getElementById("drawer-root").textContent = "";
        toast(`${res.name} moved to Recycle Bin (7-day retention)`, "warn");
        await refreshCoreData();
        renderView();
      } catch (err) { errSlot.appendChild(renderActionableError(err)); }
    },
  });
  input.addEventListener("input", () => { confirmBtn.disabled = input.value.trim() !== res.name; });
  openModal(`Delete ${res.name}?`, el("div", null,
    errSlot,
    el("div", { class: "callout warn" },
      el("div", { class: "callout-title", text: "Soft-delete with 7-day Recycle Bin recovery" }),
      el("div", { text: `Billing stops immediately. You can restore "${res.name}" from the Recycle Bin within 7 days.` }),
    ),
    el("div", { class: "field" }, el("label", { text: `Type "${res.name}" to confirm deletion:` }), input),
  ), [el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }), confirmBtn]);
}

function openResizeModal(res) {
  const sel = el("select", null,
    ...(state.sizes[res.kind] || []).map((s) => el("option", { value: s.name, text: `${s.name} — ${formatEur(s.monthlyEur)}` })),
  );
  sel.value = res.size;
  const errSlot = el("div");
  openModal(`Resize ${res.name}`, el("div", null,
    errSlot,
    el("div", { class: "field" }, el("label", { text: "Target Size (non-shrinking disk guard active)" }), sel),
  ), [
    el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: t("resize"),
      onclick: async () => {
        errSlot.textContent = "";
        try {
          await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/resize`, { size: sel.value });
          await apiRequest("POST", `${scopeBase()}/reconcile`, {});
          closeModal();
          toast(`${res.name} resized to ${sel.value}`, "ok");
          await refreshCoreData();
          const updated = state.resources.find((r) => r.id === res.id);
          if (updated) openResourceDrawer(updated, "overview");
          renderView();
        } catch (err) { errSlot.appendChild(renderActionableError(err)); }
      },
    }),
  ]);
}

function openRebuildModal(res) {
  const sel = el("select", null,
    ...Object.entries(state.images).map(([id, m]) => el("option", { value: id, text: `${id} (${m.format}, EOL ${m.eolDate})` })),
  );
  const sshIn = el("input", { type: "text", placeholder: "Optional new SSH public key (ssh-ed25519 ...)" });
  const errSlot = el("div");
  openModal(`Rebuild VM ${res.name}`, el("div", null,
    errSlot,
    el("div", { class: "callout warn", text: "Replaces the root disk from a verified checksum image while keeping attached data volumes and VPC networking intact." }),
    el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "Official Verified Image" }), sel),
    el("div", { class: "field" }, el("label", { text: "SSH Public Key Override (optional)" }), sshIn),
  ), [
    el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: t("rebuild"),
      onclick: async () => {
        errSlot.textContent = "";
        try {
          await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/rebuild`, {
            image: sel.value,
            ssh_public_key: sshIn.value.trim() || undefined,
          });
          await apiRequest("POST", `${scopeBase()}/reconcile`, {});
          closeModal();
          toast(`${res.name} rebuilt with ${sel.value}`, "ok");
          await refreshCoreData();
          const updated = state.resources.find((r) => r.id === res.id);
          if (updated) openResourceDrawer(updated, "overview");
          renderView();
        } catch (err) { errSlot.appendChild(renderActionableError(err)); }
      },
    }),
  ]);
}

function openPitrModal(res) {
  const nameIn = el("input", { type: "text", value: `${res.name}-pitr` });
  const fmtAgo = (mins) => new Date(Date.now() - mins * 60_000).toISOString().replace(/\.\d+Z$/, "Z");
  const timeIn = el("input", { type: "text", value: fmtAgo(5) });
  const sliderLbl = el("span", { class: "mono", style: "color:var(--primary-ink)", text: "5 min ago" });
  const slider = el("input", { type: "range", min: "1", max: "1440", value: "5" });
  slider.addEventListener("input", () => {
    const m = Number(slider.value);
    timeIn.value = fmtAgo(m);
    sliderLbl.textContent = m >= 60 ? `${(m / 60).toFixed(1)}h ago` : `${m} min ago`;
  });
  const setPreset = (m) => {
    slider.value = String(m);
    timeIn.value = fmtAgo(m);
    sliderLbl.textContent = m >= 60 ? `${(m / 60).toFixed(1)}h ago` : `${m} min ago`;
  };
  const errSlot = el("div");
  openModal(`PostgreSQL PITR Clone — ${res.name}`, el("div", null,
    errSlot,
    el("div", { class: "callout ok", text: "Clones this database to any chosen UTC minute into a brand-new isolated cluster without interrupting the live primary." }),
    el("div", { class: "field", style: "margin-bottom:10px" },
      el("label", null, el("span", { text: "Recovery Timeline Slider (last 24h):" }), sliderLbl),
      slider,
      el("div", { class: "filter-pills", style: "margin-top:6px" },
        ...[[5, "-5 min"], [60, "-1 hour"], [360, "-6 hours"], [1440, "-24 hours"]].map(([m, lbl]) =>
          el("button", { class: "filter-pill", type: "button", text: lbl, onclick: () => setPreset(m) })
        ),
      ),
    ),
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "New Cloned Cluster Name" }), nameIn),
      el("div", { class: "field" }, el("label", { text: "Target UTC Timestamp (ISO-8601)" }), timeIn),
    ),
  ), [
    el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: t("pitr"),
      onclick: async () => {
        errSlot.textContent = "";
        try {
          await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/pitr`, {
            name: nameIn.value.trim(),
            target_time: timeIn.value.trim(),
          });
          await apiRequest("POST", `${scopeBase()}/reconcile`, {});
          closeModal();
          toast(`PITR clone "${nameIn.value.trim()}" provisioned`, "ok");
          await refreshCoreData();
          renderView();
        } catch (err) { errSlot.appendChild(renderActionableError(err)); }
      },
    }),
  ]);
}

function openCreateSnapshotModal(res) {
  const nameIn = el("input", { type: "text", value: `${res.name}-snap-${new Date().toISOString().slice(0, 10)}` });
  const daysIn = el("input", { type: "number", value: "14" });
  const errSlot = el("div");
  openModal(`Create Snapshot — ${res.name}`, el("div", null,
    errSlot,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Snapshot Name" }), nameIn),
      el("div", { class: "field" }, el("label", { text: "Retention (days)" }), daysIn),
    ),
  ), [
    el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: t("snapshot"),
      onclick: async () => {
        errSlot.textContent = "";
        try {
          await apiRequest("POST", `${scopeBase()}/snapshots`, {
            resource_id: res.id,
            name: nameIn.value.trim(),
            retention_days: Number(daysIn.value) || 14,
          });
          closeModal();
          toast(`Snapshot "${nameIn.value.trim()}" created`, "ok");
          if (state.view === "snapshots") renderView();
        } catch (err) { errSlot.appendChild(renderActionableError(err)); }
      },
    }),
  ]);
}

/* ---------- Views ---------- */
function kpiCard(label, value, meta) {
  return el("div", { class: "kpi-card" },
    el("div", { class: "kpi-label", text: String(label ?? "") }),
    el("div", { class: "kpi-value", text: String(value ?? "—") }),
    meta != null && String(meta) !== "" ? el("div", { class: "kpi-meta", text: String(meta) }) : null,
  );
}

function pageHeader(title, desc, helpTopic, actions) {
  return el("div", { class: "page-header" },
    el("div", null,
      el("div", { class: "page-title-row" },
        el("h1", { class: "page-title", text: title }),
        helpTopic ? el("button", { class: "help-btn", type: "button", text: "?", title: t("helpTitle"), onclick: () => openHelpDrawer(helpTopic) }) : null,
      ),
      desc ? el("p", { class: "page-desc", text: desc }) : null,
    ),
    el("div", { class: "page-actions" }, actions || []),
  );
}

function openCreateView(kind) {
  state.createKind = kind;
  state.createOpen = true;
  state.createSize = "";
  navigate("resources");
}

async function downloadLiveDiagnosticsSnapshot() {
  try {
    const snap = await apiGet("/v1/live/diagnostics/snapshot");
    const stamp = new Date().toISOString().replace(/[-:]/g, "").slice(0, 15);
    downloadFile(`swirl-cloud-diagnostics-${stamp}Z.json`, JSON.stringify(snap, null, 2), "application/json");
    toast(`Exported redacted diagnostic snapshot (SHA-256 ${String(snap.sha256 || "").slice(0, 12)})`, "ok");
  } catch (e) {
    toast(e.message, "err");
  }
}

async function openSovereigntyScorecardModal() {
  const holder = el("div", { class: "card-sub", text: "Computing live 8-pillar Sovereign Cloud & Operational Maturity Scorecard…" });
  let cachedSc = null;
  openModal("Swirl Cloud — Live 8-Pillar Sovereign Cloud Maturity Scorecard", holder, [
    el("button", {
      class: "btn btn-sm btn-primary",
      type: "button",
      text: "Download Scorecard JSON",
      onclick: () => { if (cachedSc) downloadFile("swirl-sovereignty-scorecard.json", JSON.stringify(cachedSc, null, 2), "application/json"); },
    }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const sc = await apiGet("/v1/live/sovereignty/scorecard");
    cachedSc = sc;
    const pls = sc.pillars || [];
    const gCls = (sc.overallScore >= 90) ? "ok" : (sc.overallScore >= 80 ? "warn" : "err");
    holder.textContent = "";
    holder.appendChild(el("div", { class: `callout ${gCls}`, style: "margin-bottom:12px", text: `Overall Sovereign Cloud Maturity: Grade ${sc.grade || "—"} (${sc.overallScore ?? 0}/100) · Measured live at ${formatDate(sc.generatedAt)}` }));
    holder.appendChild(buildTable(["Sovereignty & Ops Pillar", "Score", "Live Runtime Evidence"], pls.map((p) => {
      const pct = Math.max(0, Math.min(100, Math.round(Number(p.score || 0))));
      const col = pct >= 90 ? "var(--ok,#22c55e)" : (pct >= 75 ? "var(--warn,#e8650f)" : "var(--danger,#ef4444)");
      return [
        el("strong", { text: p.label }),
        el("div", { style: "min-width:130px" },
          el("div", { class: "mono", style: "font-size:12px;font-weight:700;margin-bottom:2px", text: `${p.score}%` }),
          el("div", { style: "height:6px;border-radius:3px;background:var(--border);overflow:hidden" },
            el("div", { style: `height:100%;width:${pct}%;background:${col}` }),
          ),
        ),
        el("span", { style: "font-size:12px", text: p.detail || "—" }),
      ];
    })));
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to compute sovereignty scorecard" }));
  }
}

async function openExecutiveReportModal() {
  const holder = el("div", { class: "card-sub", text: "Compiling live Executive Platform Health & Sovereignty Report across Kubernetes, Argo CD, Vault, Prometheus, Elasticsearch, and GitLab…" });
  let cachedRep = null;
  openModal("Swirl Cloud — Executive Platform Health & Sovereignty Report", holder, [
    el("button", {
      class: "btn btn-sm btn-primary",
      type: "button",
      text: "Download Markdown (.md)",
      onclick: () => {
        if (!cachedRep) return;
        const stamp = new Date().toISOString().slice(0, 10);
        downloadBlob(`swirl-cloud-executive-report-${stamp}.md`, cachedRep.markdown || "", "text/markdown");
      },
    }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Download JSON",
      onclick: () => {
        if (!cachedRep) return;
        const stamp = new Date().toISOString().slice(0, 10);
        downloadBlob(`swirl-cloud-executive-report-${stamp}.json`, JSON.stringify(cachedRep, null, 2), "application/json");
      },
    }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const rep = await apiGet("/v1/live/executive/report");
    cachedRep = rep;
    holder.textContent = "";
    if (!rep || !rep.available) {
      holder.appendChild(el("div", { class: "callout warn", text: "Live executive report requires Kubernetes or Prometheus connectivity." }));
      return;
    }
    const mdBox = renderSafeMarkdown(rep.markdown || "");
    mdBox.style.maxHeight = "65vh";
    mdBox.style.overflow = "auto";
    holder.appendChild(mdBox);
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(renderActionableError(e));
  }
}

async function openReleasePreflightModal() {
  const holder = el("div", { class: "card-sub", text: "Evaluating 8 live production release pre-flight gates across release freezes, nodes, Argo CD, CrashLoops/OOMKills, Vault/ESO, alerts, TLS certs, and storage runway…" });
  let cachedPf = null;
  openModal("Swirl Cloud — Live Production Release Pre-Flight Gate", holder, [
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Download Gate Proof JSON",
      onclick: () => {
        if (!cachedPf) return;
        downloadBlob("swirl-release-preflight.json", JSON.stringify(cachedPf, null, 2), "application/json");
      },
    }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const pf = await apiGet("/v1/live/deploy/preflight");
    cachedPf = pf;
    holder.textContent = "";
    const goBanner = el("div", {
      class: `callout ${pf.readyToDeploy ? "ok" : "err"}`,
      style: "margin-bottom:12px",
      text: pf.readyToDeploy
        ? `GO FOR DEPLOY — ${pf.passedCount}/${pf.totalChecks} gates passed (${pf.scorePct}%, 0 blocking failures).`
        : `NO-GO — ${pf.blockingFailures} blocking gate failure(s) detected (${pf.passedCount}/${pf.totalChecks} passed). Resolve before production rollout.`,
    });
    holder.appendChild(goBanner);
    holder.appendChild(buildTable(["Gate", "Type", "Status", "Live Evidence"], (pf.checks || []).map((c) => [
      el("strong", { text: c.label }),
      el("span", { class: "pill pill-muted", text: c.blocking ? "Blocking" : "Advisory" }),
      el("span", { class: `pill ${c.status === "pass" ? "pill-ok" : (c.status === "warn" ? "pill-warn" : "pill-err")}`, text: c.status.toUpperCase() }),
      c.detail || "—",
    ])));
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(renderActionableError(e));
  }
}

function renderOverview(container) {
  const u = (state.quota && state.quota.used) || {};
  const l = (state.quota && state.quota.limits) || {};
  const pendingAppr = state.approvals.filter((a) => a.status === "pending").length;
  const frozen = state.freeze && state.freeze.frozen;

  container.appendChild(pageHeader(
    `${state.org} / ${state.project}`,
    t("overviewDesc"),
    "overview",
    [
      el("button", { class: "btn", type: "button", text: t("refresh"), onclick: async () => { await refreshCoreData(); renderView(); } }),
      (state.me && state.me.live_k8s)
        ? el("button", { class: "btn", type: "button", text: "Release Pre-Flight", onclick: () => openReleasePreflightModal() })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", { class: "btn", type: "button", text: "Sovereignty Grade", onclick: () => openSovereigntyScorecardModal() })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", {
            class: "btn",
            type: "button",
            text: "Golden Signals",
            onclick: async () => {
              const gSlot = el("div", { class: "card-sub", text: "Querying live Google SRE Four Golden Signals (Latency, Traffic, Errors, Saturation)…" });
              openModal("Swirl Cloud — Live SRE Four Golden Signals", gSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/observability/golden-signals");
                const sg = res.signals || {};
                const lat = sg.latency || {};
                const trf = sg.traffic || {};
                const err = sg.errors || {};
                const sat = sg.saturation || {};
                gSlot.textContent = "";
                gSlot.appendChild(el("div", { class: "kpi-grid" },
                  kpiCard("1. Latency (Edge P95)", lat.traefikP95Ms != null ? `${lat.traefikP95Ms} ms` : "—", `P50 ${lat.traefikP50Ms ?? "—"} ms · P99 ${lat.traefikP99Ms ?? "—"} ms`),
                  kpiCard("2. Traffic (5m RPS)", `${trf.traefikRps5m ?? 0} req/s`, "Traefik HTTPS edge throughput"),
                  kpiCard("3. Errors (5xx Rate)", `${err.error5xxPct ?? 0}%`, `4xx: ${err.error4xxRps ?? 0}/s · ${err.firingAlerts || 0} firing alerts`),
                  kpiCard("4. Saturation (Host)", `CPU ${sat.hostCpuPct ?? "—"}% · RAM ${sat.hostRamPct ?? "—"}%`, `Disk ${sat.rootDiskPct ?? "—"}% · PG Pool ${sat.postgresPoolPct ?? "—"}%`),
                ));
              } catch (e) {
                gSlot.textContent = "";
                gSlot.appendChild(renderActionableError(e));
              }
            },
          })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", {
            class: "btn",
            type: "button",
            text: "Platform Scorecard",
            onclick: async () => {
              const pSlot = el("div", { class: "card-sub", text: "Evaluating 6-dimension Executive Platform Health & Maturity Scorecard…" });
              let cachedMd = "";
              openModal("Swirl Cloud — Executive Platform Scorecard", pSlot, [
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Download .md", onclick: () => { if (cachedMd) downloadFile("swirl-platform-scorecard.md", cachedMd, "text/markdown"); } }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy Markdown", onclick: () => { if (cachedMd) copyText(cachedMd); } }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/platform/scorecard");
                cachedMd = res.markdown || "";
                const dims = res.dimensions || [];
                pSlot.textContent = "";
                pSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Platform Grade", res.grade || "—", `Overall ${res.overallScore ?? 0} / 100`),
                  kpiCard("Evidence SHA-256", (res.integritySha256 || "").slice(0, 12), `${dims.length} live dimensions`),
                ));
                pSlot.appendChild(buildTable(["Platform Dimension", "Score", "Live Runtime Evidence"], dims.map((d) => [
                  el("strong", { text: d.name }),
                  el("span", { class: `pill ${d.score >= 90 ? "pill-ok" : (d.score >= 70 ? "pill-warn" : "pill-err")} mono`, text: `${d.score} / 100` }),
                  el("span", { class: "mono", style: "font-size:12px", text: d.detail }),
                ])));
              } catch (e) {
                pSlot.textContent = "";
                pSlot.appendChild(renderActionableError(e));
              }
            },
          })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", {
            class: "btn",
            type: "button",
            text: "Shift Handover",
            onclick: async () => {
              const hSlot = el("div", { class: "card-sub", text: "Compiling SHA-256 SRE On-Call Shift Handover Brief…" });
              let cachedMd = "";
              openModal("Swirl Cloud — SRE On-Call Shift Handover Brief", hSlot, [
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Markdown", onclick: () => { if (cachedMd) copyText(cachedMd); } }),
                el("button", { class: "btn btn-sm", type: "button", text: "Download .md", onclick: () => { if (cachedMd) downloadFile("swirl-sre-handover.md", cachedMd, "text/markdown"); } }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/sre/handover");
                cachedMd = res.markdown || "";
                const smH = res.summary || {};
                hSlot.textContent = "";
                hSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Firing Alerts", String(smH.firingAlerts || 0), "Active Prometheus alerts"),
                  kpiCard("Fleet Rollouts", `${smH.rolloutsReadyPct ?? 100}%`, `${smH.stalledRollouts || 0} stalled`),
                  kpiCard("Argo CD Convergence", `${smH.argocdFleetSyncPct ?? 100}%`, `${smH.criticalStuckPods || 0} critical stuck pods`),
                ));
                hSlot.appendChild(el("pre", { class: "code-box", style: "max-height:50vh;overflow:auto;font-size:11.5px", text: cachedMd }));
              } catch (e) {
                hSlot.textContent = "";
                hSlot.appendChild(renderActionableError(e));
              }
            },
          })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", { class: "btn", type: "button", text: "Executive Report", onclick: () => openExecutiveReportModal() })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", { class: "btn", type: "button", text: "Export Diagnostics", onclick: () => downloadLiveDiagnosticsSnapshot() })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", { class: "btn btn-primary", type: "button", text: "Live Cluster Ops", onclick: () => navigate("live-cluster") })
        : el("button", { class: "btn btn-primary", type: "button", text: t("newResource"), onclick: () => openCreateView("vm") }),
    ],
  ));

  // Enterprise Live Platform Command Center (shown prominently at top whenever live backends are active)
  const me = state.me || {};
  if (me.live_k8s || me.live_vault || me.live_keycloak || me.live_gitlab) {
    const liveKpiSlot = el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
      kpiCard("Live Cluster", "Loading…", "Nodes · Pods · ExternalSecrets"),
      kpiCard("Server Headroom", "Loading…", "CPU · RAM · Pod Budget"),
      kpiCard("Datastores & Storage", "Loading…", "PG · Redis · Kafka · Longhorn"),
      kpiCard("GitOps & Alerts", "Loading…", "Argo CD Fleet · Prometheus"),
      kpiCard("Live Compliance", "Loading…", "32 Checks · 9 EU Frameworks"),
      kpiCard("Live Metering", "Loading…", "Prometheus EUR Allocation"),
    );
    const liveHero = el("div", { class: "card", style: "margin-bottom:16px" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live Sovereign Platform Control Plane" }),
          el("div", { class: "card-sub", text: "Connected directly to live cluster APIs with least-privilege RBAC, write-only Vault policies, and append-only audit trails." }),
        ),
        el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;align-items:center" },
          el("button", { class: "btn btn-sm", type: "button", text: "Incident Triage", onclick: () => openLiveIncidentTriageModal() }),
          buildAutoRefreshControl(),
          el("span", { class: `pill ${me.live_k8s ? "pill-ok" : "pill-muted"}`, text: me.live_k8s ? "K8s LIVE" : "K8s Offline" }),
          el("span", { class: `pill ${me.live_vault ? "pill-ok" : "pill-muted"}`, text: me.live_vault ? "Vault LIVE" : "Vault Offline" }),
          el("span", { class: `pill ${me.live_keycloak ? "pill-ok" : "pill-muted"}`, text: me.live_keycloak ? "Keycloak IAM LIVE" : "IAM Offline" }),
          el("span", { class: `pill ${me.live_gitlab ? "pill-ok" : "pill-muted"}`, text: me.live_gitlab ? "GitLab GitOps LIVE" : "GitLab Offline" }),
        ),
      ),
      liveKpiSlot,
      el("div", { class: "grid-3" }, [
        { title: "Live Cluster & Audited Exec", tag: "K8s", desc: "Restart/scale workloads, stream logs, audited WebSocket shell, Argo CD sync & rollback.", run: () => navigate("live-cluster") },
        { title: "Backups & 1-Click DB Restore", tag: "DR", desc: "Longhorn snapshots, sandbox PVC restore, and PostgreSQL/MongoDB restore verification Jobs.", run: () => { state.liveTab = "backups"; navigate("live-cluster"); } },
        { title: "People & Access (IAM)", tag: "SSO", desc: "Live Keycloak users, groups, invites, password/MFA resets, and instant JML offboarding.", run: () => navigate("live-iam") },
        { title: "Write-Only Vault & Webhooks", tag: "KV", desc: "Write/patch app secrets without exposing plaintext and dispatch signed HMAC webhooks.", run: () => navigate("config-webhooks") },
        { title: "FinOps Invoices & Auto-Sleep", tag: "EUR", desc: "Live Prometheus EUR metering, SHA-256 sealed invoices, and non-prod office-hours CronJobs.", run: () => { state.finopsTab = "live-metering"; navigate("finops"); } },
        { title: "HYOK Kill-Switch & Auditor Room", tag: "SEC", desc: "Live Vault Transit HYOK lock/restore, K8s support-access RBAC, and external Auditor Portal.", run: () => navigate("security-trust") },
      ].map((c) => el("button", { class: "launcher-card", type: "button", onclick: c.run },
        el("div", { class: "choice-title" }, el("span", { text: c.title }), el("span", { class: "pill pill-ok", text: c.tag })),
        el("div", { class: "choice-desc", text: c.desc }),
      ))),
    );
    container.appendChild(liveHero);

    // Live Prometheus Time-Series Telemetry Trends (1h / 6h / 24h / 7d)
    const trendsCard = el("div", { class: "card", style: "margin-bottom:16px" });
    const trendsGrid = el("div", { class: "grid-3" }, el("div", { class: "card-sub", text: "Loading live Prometheus time-series…" }));
    state.trendWindow = state.trendWindow || "6h";
    const winBtns = el("div", { class: "page-actions" });
    async function loadTrends(win) {
      state.trendWindow = win;
      winBtns.textContent = "";
      for (const wopt of ["1h", "6h", "24h", "7d"]) {
        winBtns.appendChild(el("button", {
          class: `filter-pill${state.trendWindow === wopt ? " active" : ""}`,
          type: "button",
          text: wopt,
          onclick: () => loadTrends(wopt),
        }));
      }
      const tr = await apiGet(`/v1/live/metrics/trends?window=${encodeURIComponent(win)}`).catch(() => ({ available: false, series: [] }));
      trendsGrid.textContent = "";
      if (!tr || !tr.available || !(tr.series || []).length) {
        trendsCard.style.display = "none";
        return;
      }
      trendsCard.style.display = "";
      for (const s of tr.series) {
        trendsGrid.appendChild(renderTrendChartCard(s));
      }
    }
    trendsCard.appendChild(el("div", { class: "card-header" },
      el("div", null,
        el("h3", { class: "card-title", text: "Live Cluster Telemetry Trends (Prometheus Time-Series)" }),
        el("div", { class: "card-sub", text: "Real-time CPU, memory, Traefik ingress RPS, synthetic probe latency, network throughput, and NVMe disk utilization." }),
      ),
      winBtns,
    ));
    trendsCard.appendChild(trendsGrid);
    container.appendChild(trendsCard);
    loadTrends(state.trendWindow);

    const topCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
    container.appendChild(topCard);
    apiGet("/v1/live/metrics/top?limit=8").then((topData) => {
      if (!topData || !topData.available) return;
      const modes = [
        { id: "topCpu", label: "Top CPU", field: "cpuMillicores", unit: "m", color: "#6a33a6" },
        { id: "topMemory", label: "Top Memory", field: "memoryMiB", unit: "MiB", color: "#e8650f" },
        { id: "topNetwork", label: "Top Network", field: "networkKiBs", unit: "KiB/s", color: "#16a34a" },
        { id: "topRestarts", label: "Top Restarts", field: "restarts", unit: "restarts", color: "#ef4444" },
      ];
      let activeMode = "topCpu";
      const tabsEl = el("div", { class: "filter-pills" });
      const bodyEl = el("div");
      function paintTop() {
        const m = modes.find((x) => x.id === activeMode) || modes[0];
        tabsEl.textContent = "";
        for (const opt of modes) {
          const cnt = (topData[opt.id] || []).length;
          tabsEl.appendChild(el("button", {
            class: `filter-pill${activeMode === opt.id ? " active" : ""}`,
            type: "button",
            text: `${opt.label} (${cnt})`,
            onclick: () => { activeMode = opt.id; paintTop(); },
          }));
        }
        const rows = topData[m.id] || [];
        const maxVal = Math.max(1, ...rows.map((r) => Number(r[m.field] || 0)));
        bodyEl.textContent = "";
        if (!rows.length) {
          bodyEl.appendChild(el("div", { class: "card-sub", text: `No pods reported for ${m.label}.` }));
          return;
        }
        bodyEl.appendChild(buildTable(["#", "Namespace", "Pod", m.label, "Actions"], rows.map((r, idx) => {
          const val = Number(r[m.field] || 0);
          const pct = Math.min(100, Math.round((val / maxVal) * 100));
          const podRef = { namespace: r.namespace, name: r.pod };
          return [
            el("span", { class: "mono", style: "color:var(--muted)", text: String(idx + 1) }),
            el("span", { class: "pill pill-muted mono", text: r.namespace }),
            el("strong", { class: "mono", text: r.pod }),
            el("div", { style: "min-width:160px" },
              el("div", { class: "mono", style: "font-size:12px;margin-bottom:3px", text: `${val} ${m.unit}` }),
              el("div", { style: "height:6px;border-radius:3px;background:var(--border);overflow:hidden" },
                el("div", { style: `height:100%;width:${pct}%;background:${m.color}` }),
              ),
            ),
            el("div", { class: "page-actions" },
              el("button", { class: "btn btn-sm", type: "button", text: "Inspect + Charts", onclick: () => openLivePodDetailModal(podRef) }),
              el("button", { class: "btn btn-sm", type: "button", text: "Logs", onclick: () => openLivePodLogsModal(podRef) }),
            ),
          ];
        })));
      }
      paintTop();
      topCard.style.display = "";
      topCard.appendChild(el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live SRE Top-Consumers Leaderboard (kubectl top)" }),
          el("div", { class: "card-sub", text: "Highest live CPU, memory working set, network I/O, and container restart pods on swirl-node-01." }),
        ),
        el("div", { class: "page-actions" },
          tabsEl,
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => {
              const m = modes.find((x) => x.id === activeMode) || modes[0];
              downloadCsv(`swirl-live-${m.id}.csv`, ["Namespace", "Pod", m.field], (topData[m.id] || []).map((r) => [r.namespace, r.pod, r[m.field]]));
            },
          }),
        ),
      ));
      topCard.appendChild(bodyEl);
    }).catch(() => {});

    Promise.all([
      apiGet("/v1/live/cluster/summary").catch(() => null),
      apiGet("/v1/live/capacity").catch(() => null),
      apiGet("/v1/live/datastores").catch(() => null),
      apiGet("/v1/live/argocd/applications").catch(() => null),
      apiGet("/v1/live/alerts").catch(() => null),
      apiGet("/v1/compliance/live").catch(() => null),
      apiGet("/v1/live/metering").catch(() => null),
    ]).then(([sum, capRes, dsRes, argoRes, alertsRes, comp, met]) => {
      liveKpiSlot.textContent = "";
      const nodes = (sum && sum.nodes) || [];
      const readyNodes = nodes.filter((n) => n.ready).length;
      const esList = Array.isArray(sum && sum.externalSecrets) ? sum.externalSecrets : [];
      const esReady = esList.filter((x) => x.ready).length;
      const podsCount = (met && met.totals && met.totals.pods) || (sum && sum.counts && sum.counts.podsRunning) || 0;
      liveKpiSlot.appendChild(kpiCard(
        "Live Cluster",
        `${readyNodes}/${nodes.length || 1} Ready`,
        `${podsCount} live pods · ES ${esList.length ? `${esReady}/${esList.length}` : "—"}`,
      ));

      const ct = (capRes && capRes.available && capRes.totals) || null;
      liveKpiSlot.appendChild(kpiCard(
        "Server Headroom",
        ct ? `${ct.cpuRequestPct}% CPU · ${ct.memoryRequestPct}% RAM` : "—",
        ct ? `${ct.activePods}/${ct.allocatablePods} pods · ${ct.headroomStatus}` : "Node capacity budget",
      ));

      const dsm = (dsRes && dsRes.available && dsRes.summary) || null;
      liveKpiSlot.appendChild(kpiCard(
        "Datastores & Storage",
        dsm ? `${dsm.servicesHealthy}/${dsm.servicesTotal} UP` : "—",
        dsm ? `LH ${dsm.longhornHealthy}/${dsm.longhornVolumes} · ${dsm.longhornDiskUsedGiB}/${dsm.longhornDiskCapacityGiB} GiB` : "PG · Redis · Kafka · Longhorn",
      ));

      const apps = (argoRes && argoRes.applications) || [];
      const healthyApps = apps.filter((a) => a.syncStatus === "Synced" && a.healthStatus === "Healthy").length;
      const alSum = (alertsRes && alertsRes.available && alertsRes.summary) || null;
      const alertMeta = alSum
        ? `${alSum.critical || 0} critical · ${alSum.firing || 0} firing (${alSum.totalRules || 0} rules)`
        : "Prometheus alerts";
      liveKpiSlot.appendChild(kpiCard(
        "Argo CD & Alerts",
        apps.length ? `${healthyApps}/${apps.length} Synced` : "—",
        alertMeta,
      ));

      const chkMap = (comp && comp.checks) || {};
      const chkVals = Object.values(chkMap);
      const chkPass = chkVals.filter((v) => v === 2).length;
      const isoPct = comp && comp.frameworks && comp.frameworks.iso27001 ? Math.round((comp.frameworks.iso27001.passing_ratio || 0) * 100) : null;
      liveKpiSlot.appendChild(kpiCard(
        "Live Compliance",
        chkVals.length ? `${chkPass}/${chkVals.length} Pass` : "—",
        isoPct !== null ? `ISO 27001: ${isoPct}% passing` : "9 EU frameworks monitored",
      ));

      const mt = (met && met.available && met.totals) ? met.totals : null;
      liveKpiSlot.appendChild(kpiCard(
        "Live Monthly Metering",
        mt ? formatEur(mt.estimatedMonthlyEur) : "—",
        mt ? `${mt.cpuCores} vCPU · ${mt.memoryGiB} GiB · ${mt.storageGiB} GiB` : "Prometheus metering",
      ));
    });
  }

  container.appendChild(el("div", { class: "kpi-grid" },
    el("div", { class: "kpi-card" },
      el("div", { class: "kpi-label", text: "Active Resources" }),
      el("div", { class: "kpi-value", text: String(state.resources.length) }),
      el("div", { class: "kpi-meta", text: `Limit: ${l.resources ?? "—"} · Recycle Bin: ${state.deletedResources.length}` }),
      meter(u.resources || 0, l.resources || 1),
    ),
    el("div", { class: "kpi-card" },
      el("div", { class: "kpi-label", text: "Fixed Monthly Commitment" }),
      el("div", { class: "kpi-value", text: formatEur(u.monthly_eur || 0) }),
      el("div", { class: "kpi-meta", text: `Ceiling: ${formatEur(l.monthly_ceiling_eur || 0)}` }),
      meter(u.monthly_eur || 0, l.monthly_ceiling_eur || 1),
    ),
    el("div", { class: "kpi-card" },
      el("div", { class: "kpi-label", text: "Compute Headroom" }),
      el("div", { class: "kpi-value", text: `${u.vcpu ?? 0} / ${l.vcpu ?? 0} vCPU` }),
      el("div", { class: "kpi-meta", text: `RAM: ${u.memory_mib ?? 0} / ${l.memory_mib ?? 0} MiB · Vol: ${u.volume_gib ?? 0}/${l.volume_gib ?? 0} GiB` }),
      meter(u.vcpu || 0, l.vcpu || 1),
    ),
    el("div", { class: "kpi-card" },
      el("div", { class: "kpi-label", text: "Governance & Guardrails" }),
      el("div", { class: "kpi-value", style: "font-size:18px;display:flex;gap:6px;align-items:center" },
        statusPill(frozen ? "frozen" : "open"),
        el("span", { style: "font-size:13px;font-weight:600;color:var(--muted)", text: `${pendingAppr} pending approvals` }),
      ),
      el("div", { class: "kpi-meta", text: "RBAC · Fixed EUR Lock · Audit Trail active" }),
    ),
  ));

  // Quick launchers
  const launchers = RESOURCE_CATALOG.filter((r) => ["vm", "network", "postgres", "kubernetes", "bucket"].includes(r.kind));
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("div", null,
        el("h3", { class: "card-title", text: "Quick Launch" }),
        el("div", { class: "card-sub", text: "Pick a building block to preview its fixed EUR/mo cost and IaC output before ordering." }),
      ),
    ),
    el("div", { class: "grid-3" }, launchers.map((r) =>
      el("button", { class: "launcher-card", type: "button", onclick: () => openCreateView(r.kind) },
        el("div", { class: "choice-title" }, el("span", { text: loc(r.name) }), el("span", { class: "pill pill-info", text: r.icon })),
        el("div", { class: "choice-desc", text: loc(r.desc) }),
      )
    )),
  ));

  // Recent resources + activity
  const twoCol = el("div", { class: "grid-2" });
  const resCard = el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Project Resources" }),
      el("button", { class: "btn btn-sm", type: "button", text: "View All", onclick: () => navigate("resources") }),
    ),
  );
  if (!state.resources.length) {
    resCard.appendChild(el("div", { class: "empty-state" },
      el("div", { class: "empty-title", text: t("emptyResourcesTitle") }),
      el("div", { class: "empty-desc", text: t("emptyResourcesDesc") }),
      el("button", { class: "btn btn-primary btn-sm", type: "button", text: t("newResource"), onclick: () => openCreateView("vm") }),
    ));
  } else {
    resCard.appendChild(buildTable(["Name", "Kind", "Size", "State", "EUR/mo"],
      state.resources.slice(0, 6).map((r) => ({
        raw: r,
        cells: [el("strong", { text: r.name }), r.kind, el("span", { class: "mono", text: r.size }), statusPill(r.actual_state), formatEur(r.monthly_eur)],
      })),
      { onRowClick: (r) => openResourceDrawer(r) },
    ));
  }
  twoCol.appendChild(resCard);

  const actCard = el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Recent Operations & Activity" }),
      el("button", { class: "btn btn-sm", type: "button", text: "Full Audit", onclick: () => navigate("audit") }),
    ),
  );
  const actBody = el("div", { text: t("loading") });
  actCard.appendChild(actBody);
  twoCol.appendChild(actCard);
  container.appendChild(twoCol);

  // Guided 10-Minute First Steps Checklist
  const hasVpc = state.resources.some((r) => r.kind === "network");
  const hasWorkload = state.resources.some((r) => ["vm", "postgres", "kubernetes", "valkey", "clickhouse"].includes(r.kind));
  const hasStorage = state.resources.some((r) => ["bucket", "volume"].includes(r.kind));
  const hasCustomCeil = Boolean(state.quota && state.quota.limits && state.quota.limits.monthly_ceiling_eur);
  const steps = [
    { done: hasVpc, label: "Create an isolated Private VPC (Kube-OVN)", action: "Launch VPC", run: () => openCreateView("network") },
    { done: hasWorkload, label: "Provision a VM, Managed PostgreSQL, or Kamaji K8s cluster", action: "Launch Workload", run: () => openCreateView("vm") },
    { done: hasStorage, label: "Attach encrypted Block Storage or S3 Object Bucket", action: "Open S3 Studio", run: () => navigate("storage-drains") },
    { done: hasCustomCeil, label: "Verify fixed EUR quotas, FOCUS 1.0 export & Office-Hours savings", action: "Open FinOps", run: () => navigate("finops") },
    { done: false, label: "Review live cluster compliance proof (NIS2 / ISO 27001 / DORA)", action: "Open Compliance", run: () => navigate("compliance") },
  ];
  const doneCnt = steps.filter((s) => s.done).length;
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("div", null,
        el("h3", { class: "card-title", text: `Guided 10-Minute First Steps (${doneCnt}/${steps.length} complete)` }),
        el("div", { class: "card-sub", text: "Every step runs through the same /v1 API, fixed EUR catalog, and append-only audit log." }),
      ),
      el("span", { class: `pill ${state.sseConnected ? "pill-ok pill-pulse" : "pill-muted"}`, text: state.sseConnected ? "Live Stream Connected" : "Auto-Refresh Ready" }),
    ),
    meter(doneCnt, steps.length),
    el("div", { style: "display:flex;flex-direction:column;gap:8px;margin-top:12px" }, steps.map((s) =>
      el("div", { class: "toolbar", style: "margin-bottom:0;padding:8px 10px;border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--bg)" },
        el("div", { class: "check-row" },
          el("span", { class: `pill ${s.done ? "pill-ok" : "pill-muted"}`, text: s.done ? "Done" : "Next" }),
          el("span", { text: s.label }),
        ),
        el("button", { class: "btn btn-sm", type: "button", text: s.action, onclick: s.run }),
      )
    )),
  ));

  // Live Cluster Telemetry & Zero-CDN SVG Sparklines
  const obsSlot = el("div");
  container.appendChild(obsSlot);
  const drawSpark = (series, stroke) => {
    const pts = (series && series.length >= 2) ? series : [0, 0];
    const w = 160; const h = 34;
    const minV = Math.min(...pts, 0);
    const maxV = Math.max(...pts, 100);
    const span = (maxV - minV) || 1;
    const coords = pts.map((v, i) => `${((i / (pts.length - 1)) * w).toFixed(1)},${(h - ((v - minV) / span) * (h - 6) - 3).toFixed(1)}`).join(" ");
    const s = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, width: w, height: h, style: "display:block;margin-top:6px" });
    s.appendChild(svgEl("polyline", { fill: "none", stroke, "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round", points: coords }));
    return s;
  };
  apiGet("/observability/cluster").then((obs) => {
    if (!obs || !obs.available) return;
    const alerts = obs.firing_alerts || [];
    const argoApps = obs.argocd_apps || [];
    obsSlot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Live Cluster Health, GitOps Fleet & 1h Telemetry Sparklines (Prometheus)" }),
        el("span", { class: `pill ${obs.targets_down ? "pill-err" : "pill-ok"}`, text: `${obs.targets_up} targets up · ${obs.targets_down} down` }),
      ),
      el("div", { class: "kpi-grid", style: "margin-bottom:0" },
        el("div", { class: "kpi-card" },
          el("div", { class: "kpi-label", text: "Cluster CPU Load" }),
          el("div", { class: "kpi-value", text: obs.cpu_pct !== null ? `${obs.cpu_pct}%` : "—" }),
          drawSpark(obs.cpu_series, "#b9a1de"),
        ),
        el("div", { class: "kpi-card" },
          el("div", { class: "kpi-label", text: "Cluster Memory Used" }),
          el("div", { class: "kpi-value", text: obs.memory_pct !== null ? `${obs.memory_pct}%` : "—" }),
          drawSpark(obs.memory_series, "#e8650f"),
        ),
        el("div", { class: "kpi-card" },
          el("div", { class: "kpi-label", text: "Firing Prometheus Alerts" }),
          el("div", { class: "kpi-value", text: String(alerts.length) }),
          el("div", { class: "kpi-meta", text: alerts.length ? alerts.slice(0, 2).map((a) => a.name).join(", ") : "All alerts clear" }),
        ),
      ),
      argoApps.length ? el("div", { style: "margin-top:14px;padding-top:12px;border-top:1px solid var(--border)" },
        el("div", { class: "kpi-label", style: "margin-bottom:8px", text: `Live Argo CD GitOps Applications (${argoApps.length})` }),
        el("div", { class: "page-actions" }, argoApps.map((app) => {
          const ok = app.sync_status === "Synced" && app.health_status === "Healthy";
          const warn = app.health_status === "Progressing";
          return el("span", {
            class: `pill ${ok ? "pill-ok" : warn ? "pill-warn" : "pill-err"}`,
            title: `${app.sync_status} / ${app.health_status}`,
            text: `${app.name}: ${app.sync_status} · ${app.health_status}`,
          });
        })),
      ) : null,
    ));
  }).catch(() => {});

  apiGet(`${scopeBase()}/events?limit=8`).then((ev) => {
    actBody.textContent = "";
    const items = ev.items || [];
    if (!items.length) {
      actBody.appendChild(el("div", { class: "empty-state", text: "No project events yet." }));
    } else {
      actBody.appendChild(buildTable(["Time", "Actor", "Action", "Result"],
        items.map((e) => [String(e.timestamp || "").slice(11, 19), e.actor, e.action, statusPill(e.result)])));
    }
  }).catch((e) => { actBody.textContent = ""; actBody.appendChild(renderActionableError(e)); });
}

function renderCreatePanel(parent) {
  const card = el("div", { class: "card" });
  card.appendChild(el("div", { class: "card-header" },
    el("div", null,
      el("h3", { class: "card-title", text: "Guided Resource Provisioner" }),
      el("div", { class: "card-sub", text: "Choose a service, size, and EU region. Review fixed EUR impact and CLI parity before creating." }),
    ),
    el("button", { class: "btn btn-ghost btn-sm", type: "button", text: t("close"), onclick: () => { state.createOpen = false; renderView(); } }),
  ));

  const errSlot = el("div");
  card.appendChild(errSlot);

  // Step 1: Resource kind grid
  const kindGrid = el("div", { class: "grid-3", style: "margin-bottom:14px" }, RESOURCE_CATALOG.map((item) =>
    el("button", {
      class: `choice-card${state.createKind === item.kind ? " selected" : ""}`,
      type: "button",
      onclick: () => { state.createKind = item.kind; state.createSize = ""; renderView(); },
    },
      el("div", { class: "choice-title" }, el("span", { text: loc(item.name) }), el("span", { class: "pill pill-info", text: item.icon })),
      el("div", { class: "choice-desc", text: loc(item.desc) }),
    )
  ));
  card.appendChild(kindGrid);

  // Step 2: Size cards
  const sizes = state.sizes[state.createKind] || [{ name: "standard", monthlyEur: 0 }];
  if (!state.createSize || !sizes.some((s) => s.name === state.createSize)) {
    state.createSize = sizes[0].name;
  }
  const activeSizeObj = sizes.find((s) => s.name === state.createSize) || sizes[0];

  const sizeGrid = el("div", { class: "grid-3", style: "margin-bottom:14px" }, sizes.map((s) => {
    const specs = [];
    if (s.vcpu) specs.push(`${s.vcpu} vCPU (${s.cpuClass || "shared"})`);
    if (s.memoryMiB) specs.push(`${Math.round(s.memoryMiB / 1024 * 10) / 10} GiB RAM`);
    if (s.storageGiB) specs.push(`${s.storageGiB} GiB disk`);
    if (s.instances) specs.push(`${s.instances}x HA`);
    return el("button", {
      class: `choice-card${state.createSize === s.name ? " selected" : ""}`,
      type: "button",
      onclick: () => { state.createSize = s.name; renderView(); },
    },
      el("div", { class: "choice-title" }, el("span", { class: "mono", text: s.name }), el("span", { class: "choice-price", text: formatEur(s.monthlyEur) })),
      el("div", { class: "choice-desc", text: specs.join(" · ") || "Standard tier" }),
    );
  }));
  card.appendChild(sizeGrid);

  // Step 3: Details form
  const nameIn = el("input", { type: "text", placeholder: `e.g. app-${state.createKind}-01`, required: true });
  const regSel = el("select", null,
    ...Object.entries(state.regions).map(([rid, m]) => el("option", { value: rid, text: `${rid} — ${m.name} (${m.country})` })),
  );
  const tagsIn = el("input", { type: "text", placeholder: "env=dev, team=core (optional)" });
  const cidrIn = el("input", { type: "text", value: "10.60.0.0/24", placeholder: "10.60.0.0/24" });
  const imgSel = el("select", null,
    ...Object.entries(state.images).map(([id, m]) => el("option", { value: id, text: `${id} (${m.format}, EOL ${m.eolDate})` })),
  );
  const pitrIn = el("input", { type: "text", placeholder: "s3://backups/my-db (enables minute-level WAL PITR)" });
  const vpcs = state.resources.filter((r) => r.kind === "network");
  const vpcSel = el("select", null,
    el("option", { value: "", text: "(None / default)" }),
    ...vpcs.map((v) => el("option", { value: v.id, text: `${v.name} (${(v.spec && v.spec.cidr) || v.id})` })),
  );
  const sshSel = el("select", null,
    el("option", { value: "", text: state.sshKeys.length ? "(Select saved OpenSSH public key)" : "(No saved SSH keys — add under API Keys & Access)" }),
    ...state.sshKeys.map((k) => el("option", { value: k.public_key, text: `${k.name} (${k.fingerprint})` })),
  );
  const sevSnpCb = el("input", { type: "checkbox" });
  const cloudInitIn = el("textarea", { rows: "2", placeholder: "#cloud-config (optional, ssh_pwauth: false enforced)" });
  const pgVerSel = el("select", null, el("option", { value: "17", text: "PostgreSQL 17 (recommended)" }), el("option", { value: "16", text: "PostgreSQL 16 LTS" }));
  const pgPoolCb = el("input", { type: "checkbox", checked: true });
  const pgMaintSel = el("select", null,
    el("option", { value: "sun-03:00-utc", text: "Sun 03:00 UTC (low traffic)" }),
    el("option", { value: "sat-03:00-utc", text: "Sat 03:00 UTC" }),
    el("option", { value: "wed-03:00-utc", text: "Wed 03:00 UTC" }),
  );
  const pgExtBoxes = {};
  ["pgvector", "pg_stat_statements", "postgis"].forEach((ext) => {
    pgExtBoxes[ext] = el("input", { type: "checkbox", checked: ext === "pg_stat_statements" });
  });
  const volClassSel = el("select", null,
    el("option", { value: "replicated", text: "Longhorn Replicated (3x HA + off-site snapshots)" }),
    el("option", { value: "linstor-nvme", text: "LINSTOR/DRBD NVMe (low-latency high-IOPS)" }),
  );
  const volEncSel = el("select", null,
    el("option", { value: "cluster-vault", text: "Cluster Vault KMS (LUKS2 AES-256-XTS)" }),
    el("option", { value: "org-hyok-kms", text: "Org HYOK External KMS (customer-owned key)" }),
  );

  const formRow1 = el("div", { class: "form-row" },
    el("div", { class: "field" }, el("label", { text: "Resource Name" }), nameIn),
    el("div", { class: "field" }, el("label", { text: "EU Region" }), regSel),
    el("div", { class: "field" }, el("label", { text: "Tags (key=value, ...)" }), tagsIn),
  );
  const formRow2 = el("div", { class: "form-row" });
  if (state.createKind === "network") {
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Private RFC1918 CIDR" }), cidrIn));
  }
  if (state.createKind === "vm") {
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Verified OS Image" }), imgSel));
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Attach to Private VPC" }), vpcSel));
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Authorized SSH Key (ssh_pwauth: false)" }), sshSel));
  }
  const vmExtra = state.createKind === "vm" ? el("div", { style: "margin-bottom:12px" },
    el("label", { class: "check-row", style: "margin-bottom:8px" }, sevSnpCb, el("span", { text: "Enable AMD SEV-SNP Confidential VM hardware memory encryption" })),
    el("div", { class: "field" }, el("label", { text: "Optional cloud-init snippet" }), cloudInitIn),
  ) : null;
  if (state.createKind === "postgres") {
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "PostgreSQL Version" }), pgVerSel));
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Maintenance Window" }), pgMaintSel));
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Barman WAL PITR S3 Destination (optional)" }), pitrIn));
  }
  const pgExtra = state.createKind === "postgres" ? el("div", { class: "check-row", style: "margin-bottom:12px;gap:14px" },
    el("label", { class: "check-row" }, pgPoolCb, el("span", { text: "Enable PgBouncer transaction pooler (30 conn/role cap)" })),
    ...Object.entries(pgExtBoxes).map(([ext, cb]) => el("label", { class: "check-row" }, cb, el("span", { class: "mono", text: ext }))),
  ) : null;
  if (state.createKind === "volume") {
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Block Storage Engine" }), volClassSel));
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Volume Encryption Custody" }), volEncSel));
  }

  // Live pre-flight impact + CLI preview
  const usedEur = Number((state.quota && state.quota.used && state.quota.used.monthly_eur) || 0);
  const ceilEur = Number((state.quota && state.quota.limits && state.quota.limits.monthly_ceiling_eur) || 0);
  const deltaEur = Number(activeSizeObj.monthlyEur || 0);
  const cliPre = el("pre", { class: "code-box" });
  function updateCli() {
    const nm = nameIn.value.trim() || `app-${state.createKind}-01`;
    cliPre.textContent = `python3 scripts/swirl-cli.py --org ${state.org} --project ${state.project} create --kind ${state.createKind} --name ${nm} --size ${state.createSize} --region ${regSel.value || "eu-west-1"}`;
  }
  nameIn.addEventListener("input", updateCli);
  regSel.addEventListener("change", updateCli);
  updateCli();

  const impact = el("div", { class: "impact-box" },
    el("div", { class: "card-header", style: "margin-bottom:6px" },
      el("strong", { text: `Pre-Flight Impact: +${formatEur(deltaEur)}  (Project total: ${usedEur.toFixed(2)} → ${(usedEur + deltaEur).toFixed(2)} / ${ceilEur.toFixed(2)} ${t("perMonth")})` }),
      el("button", { class: "btn btn-sm", type: "button", text: `${t("copy")} CLI`, onclick: () => copyText(cliPre.textContent) }),
    ),
    meter(usedEur + deltaEur, ceilEur || 1),
    cliPre,
  );

  const form = el("form", {
    onsubmit: async (ev) => {
      ev.preventDefault();
      errSlot.textContent = "";
      const name = nameIn.value.trim();
      if (!name) return;
      const spec = {};
      if (state.createKind === "network" && cidrIn.value.trim()) spec.cidr = cidrIn.value.trim();
      if (state.createKind === "vm") {
        if (imgSel.value) spec.image = imgSel.value;
        if (vpcSel.value) spec.networkId = vpcSel.value;
        if (sshSel.value) spec.sshAuthorizedKeys = [sshSel.value];
        if (sevSnpCb.checked) spec.confidentialVm = "amd-sev-snp";
        if (cloudInitIn.value.trim()) spec.cloudInit = cloudInitIn.value.trim();
      }
      if (state.createKind === "postgres") {
        spec.postgresVersion = pgVerSel.value;
        spec.pgbouncer = pgPoolCb.checked;
        spec.maintenanceWindow = pgMaintSel.value;
        spec.extensions = Object.entries(pgExtBoxes).filter(([, cb]) => cb.checked).map(([k]) => k);
        if (pitrIn.value.trim()) spec.backupDestinationPath = pitrIn.value.trim();
      }
      if (state.createKind === "volume") {
        spec.storageClass = volClassSel.value;
        spec.encryption = volEncSel.value;
      }
      const tags = {};
      tagsIn.value.split(",").map((s) => s.trim()).filter(Boolean).forEach((pair) => {
        const [k, ...rest] = pair.split("=");
        if (k && rest.length) tags[k.trim()] = rest.join("=").trim();
      });
      const payload = { kind: state.createKind, name, size: state.createSize, region: regSel.value || "eu-west-1", spec, tags, reconcile: true };
      try {
        const idem = `console-${state.createKind}-${name}-${Date.now()}`;
        const created = await apiRequest("POST", `${scopeBase()}/resources`, payload, { "Idempotency-Key": idem });
        toast(`Created ${created.resource.name} (${created.resource.actual_state})`, "ok");
        state.createOpen = false;
        await refreshCoreData();
        renderView();
        openResourceDrawer(created.resource, "overview");
      } catch (err) {
        errSlot.appendChild(renderActionableError(err, payload));
      }
    },
  },
    formRow1,
    formRow2.childNodes.length ? formRow2 : null,
    vmExtra,
    pgExtra,
    impact,
    el("div", { class: "page-actions", style: "margin-top:14px;justify-content:flex-end" },
      el("button", { class: "btn", type: "button", text: t("cancel"), onclick: () => { state.createOpen = false; renderView(); } }),
      el("button", { class: "btn btn-primary", type: "submit", text: `${t("create")} ${state.createKind} (+${formatEur(deltaEur)})` }),
    ),
  );
  card.appendChild(form);
  parent.appendChild(card);
}

function renderResources(container) {
  container.appendChild(pageHeader(
    t("navResources"),
    t("resourcesDesc"),
    "resources",
    [
      el("button", { class: "btn btn-sm", type: "button", text: t("exportJson"), onclick: () => downloadBlob(`${state.org}-${state.project}-resources.json`, JSON.stringify(state.resources, null, 2), "application/json") }),
      el("button", { class: "btn btn-sm", type: "button", text: t("exportCsv"), onclick: () => {
        const lines = ["id,kind,name,size,region,state,monthly_eur", ...state.resources.map((r) => [r.id, r.kind, r.name, r.size, r.region, r.actual_state, r.monthly_eur].join(","))];
        downloadBlob(`${state.org}-${state.project}-resources.csv`, lines.join("\n"), "text/csv");
      } }),
      el("button", { class: "btn btn-primary", type: "button", text: t("newResource"), onclick: () => { state.createOpen = !state.createOpen; renderView(); } }),
    ],
  ));

  if (state.createOpen) renderCreatePanel(container);

  const liveResSlot = el("div");
  container.appendChild(liveResSlot);
  if (state.me && state.me.live_k8s) {
    liveResSlot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" }, el("div", { class: "card-sub", text: "Loading live Kubernetes workloads & namespace quotas…" })));
    Promise.all([
      apiGet("/v1/live/workloads").catch(() => ({ available: false, deployments: [], pods: [] })),
      apiGet("/v1/live/statefulsets").catch(() => ({ available: false, statefulsets: [], daemonsets: [] })),
      apiGet("/v1/live/quotas").catch(() => ({ available: false, quotas: [] })),
    ]).then(([wl, sts, qt]) => {
      liveResSlot.textContent = "";
      if (!wl || !wl.available) return;
      const deps = wl.deployments || [];
      const stsList = (sts && sts.statefulsets) || [];
      const dsList = (sts && sts.daemonsets) || [];
      const quotas = (qt && qt.quotas) || [];
      const rowsAll = [
        ...deps.map((d) => ({ kind: "Deployment", namespace: d.namespace, name: d.name, ready: d.readyReplicas, desired: d.replicas, canRestart: d.canRestart, images: d.images || [] })),
        ...stsList.map((s) => ({ kind: "StatefulSet", namespace: s.namespace, name: s.name, ready: s.readyReplicas, desired: s.replicas, canRestart: false, images: s.images || [] })),
        ...dsList.map((d) => ({ kind: "DaemonSet", namespace: d.namespace, name: d.name, ready: d.numberReady, desired: d.desiredNumberScheduled, canRestart: false, images: d.images || [] })),
      ];
      const nsSet = Array.from(new Set(rowsAll.map((r) => r.namespace))).sort();
      const nsSel = el("select", { style: "max-width:160px" },
        el("option", { value: "", text: `All namespaces (${rowsAll.length})` }),
        ...nsSet.map((n) => el("option", { value: n, text: n })),
      );
      const qLive = el("input", { type: "search", placeholder: "Search live workloads…", style: "max-width:220px" });
      const tblHost = el("div");
      function paintLiveWorkloads() {
        const nf = nsSel.value;
        const ql = qLive.value.trim().toLowerCase();
        const vis = rowsAll.filter((r) => (!nf || r.namespace === nf) && (!ql || `${r.namespace} ${r.kind} ${r.name}`.toLowerCase().includes(ql)));
        tblHost.textContent = "";
        tblHost.appendChild(vis.length ? buildTable(
          ["Namespace", "Kind", "Workload", "Ready", "Primary Image", "Actions"],
          vis.slice(0, 60).map((r) => {
            const ok = r.ready >= r.desired && r.desired > 0;
            const img = (r.images[0] || "—").split("@")[0].split("/").slice(-2).join("/");
            return [
              el("span", { class: "pill pill-muted mono", text: r.namespace }),
              el("span", { class: "pill pill-info", text: r.kind }),
              el("strong", { class: "mono", text: r.name }),
              el("span", { class: `pill ${ok ? "pill-ok" : "pill-warn"}`, text: `${r.ready}/${r.desired}` }),
              el("span", { class: "mono", style: "font-size:11.5px;color:var(--muted)", text: img }),
              el("div", { class: "page-actions" },
                el("button", { class: "btn btn-sm", type: "button", text: "Spec", onclick: () => openLiveWorkloadDetailModal(r.namespace, r.kind.toLowerCase(), r.name) }),
                r.kind === "Deployment" ? el("button", { class: "btn btn-sm", type: "button", text: "Rollout", onclick: () => openLiveRolloutWatchModal(r.namespace, r.name) }) : null,
                r.kind === "Deployment" ? el("button", { class: "btn btn-sm", type: "button", text: "All Logs", onclick: () => openLiveDeploymentLogsModal(r.namespace, r.name) }) : null,
                r.canRestart ? el("button", {
                  class: "btn btn-sm",
                  type: "button",
                  text: "Restart",
                  onclick: async () => {
                    try {
                      await apiRequest("POST", `/v1/live/workloads/${encodeURIComponent(r.namespace)}/${encodeURIComponent(r.name)}/restart`, {});
                      toast(`Triggered live rollout restart on ${r.namespace}/${r.name}`, "ok");
                    } catch (e) { toast(e.message, "err"); }
                  },
                }) : null,
              ),
            ];
          }),
        ) : el("div", { class: "card-sub", text: "No live workloads match the filter." }));
      }
      nsSel.addEventListener("change", paintLiveWorkloads);
      qLive.addEventListener("input", paintLiveWorkloads);
      paintLiveWorkloads();

      const quotaStrip = quotas.length ? el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px" },
        ...quotas.map((q) => {
          const usedPods = (q.used && q.used.pods) || "0";
          const hardPods = (q.hard && q.hard.pods) || "∞";
          const pct = Number(hardPods) > 0 ? Math.round((Number(usedPods) / Number(hardPods)) * 100) : 0;
          return el("span", { class: `pill ${pct >= 85 ? "pill-warn" : "pill-muted"} mono`, text: `${q.namespace}: ${usedPods}/${hardPods} pods (${pct}%)` });
        }),
      ) : null;

      liveResSlot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Kubernetes Workloads (${deps.length} Deployments · ${stsList.length} StatefulSets · ${dsList.length} DaemonSets)` }),
            el("div", { class: "card-sub", text: "Real running workloads on swirl-node-01 — inspect specs, aggregate multi-pod logs, or trigger rolling restarts directly." }),
          ),
          el("div", { class: "page-actions" },
            nsSel,
            qLive,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-workloads.csv", ["Namespace", "Kind", "Name", "Ready", "Desired", "Image"], rowsAll.map((r) => [r.namespace, r.kind, r.name, r.ready, r.desired, r.images[0] || ""])),
            }),
            el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Open Live Cluster Ops", onclick: () => navigate("live-cluster") }),
          ),
        ),
        quotaStrip,
        tblHost,
      ));
    });
  }

  const card = el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("div", null,
        el("h3", { class: "card-title", text: `Project IaaS Resources & Blueprints (${state.resources.length})` }),
        el("div", { class: "card-sub", text: "Declarative Cozystack IaaS definitions (VMs, VPCs, Managed Databases) scoped to the selected project." }),
      ),
    ),
  );
  const kinds = ["all", ...Array.from(new Set(state.resources.map((r) => r.kind))).sort()];
  const searchIn = el("input", { class: "search-input", type: "text", value: state.resSearch, placeholder: "Filter by name, ID, region..." });
  searchIn.addEventListener("input", () => { state.resSearch = searchIn.value; renderView(); });

  card.appendChild(el("div", { class: "toolbar" },
    el("div", { class: "filter-pills" }, kinds.map((k) =>
      el("button", {
        class: `filter-pill${state.resFilterKind === k ? " active" : ""}`,
        type: "button",
        text: k === "all" ? `All (${state.resources.length})` : k,
        onclick: () => { state.resFilterKind = k; renderView(); },
      })
    )),
    searchIn,
  ));

  const term = state.resSearch.trim().toLowerCase();
  const filtered = state.resources.filter((r) => {
    if (state.resFilterKind !== "all" && r.kind !== state.resFilterKind) return false;
    if (term && !`${r.name} ${r.id} ${r.kind} ${r.size} ${r.region}`.toLowerCase().includes(term)) return false;
    return true;
  });

  if (!filtered.length) {
    card.appendChild(el("div", { class: "empty-state" },
      el("div", { class: "empty-title", text: t("emptyResourcesTitle") }),
      el("div", { class: "empty-desc", text: t("emptyResourcesDesc") }),
      el("button", { class: "btn btn-primary", type: "button", text: t("newResource"), onclick: () => { state.createOpen = true; renderView(); } }),
    ));
  } else {
    const selectedList = filtered.filter((r) => state.selectedIds.has(r.id));
    if (selectedList.length) {
      const bulkLifecycle = async (action) => {
        let okCount = 0;
        for (const r of selectedList) {
          if (r.kind !== "vm") continue;
          try {
            await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(r.id)}/${action}`, {});
            okCount += 1;
          } catch (_) { /* skip individual failures */ }
        }
        if (okCount) await apiRequest("POST", `${scopeBase()}/reconcile`, {}).catch(() => {});
        toast(`Bulk ${action}: applied to ${okCount} VM(s)`, "ok");
        state.selectedIds.clear();
        await refreshCoreData();
        renderView();
      };
      card.appendChild(el("div", { class: "bulk-bar" },
        el("strong", { text: `${selectedList.length} resource(s) selected` }),
        el("div", { class: "page-actions" },
          el("button", { class: "btn btn-sm btn-ok", type: "button", text: "Start Selected VMs", onclick: () => bulkLifecycle("start") }),
          el("button", { class: "btn btn-sm", type: "button", text: "Stop Selected VMs", onclick: () => bulkLifecycle("stop") }),
          el("button", { class: "btn btn-sm", type: "button", text: "Export Selected JSON", onclick: () => downloadFile(`${state.org}-${state.project}-selected.json`, JSON.stringify(selectedList, null, 2), "application/json") }),
          el("button", { class: "btn btn-sm btn-ghost", type: "button", text: "Clear", onclick: () => { state.selectedIds.clear(); renderView(); } }),
        ),
      ));
    }
    const allChecked = filtered.every((r) => state.selectedIds.has(r.id));
    const selAllCb = el("input", { type: "checkbox", checked: allChecked, "aria-label": "Select all visible resources" });
    selAllCb.addEventListener("change", () => {
      if (selAllCb.checked) filtered.forEach((r) => state.selectedIds.add(r.id));
      else filtered.forEach((r) => state.selectedIds.delete(r.id));
      renderView();
    });
    card.appendChild(buildTable(
      [selAllCb, "Name", "ID", "Kind", "Size", "Region", "State", "Fixed Price", "Actions"],
      filtered.map((r) => {
        const cb = el("input", { type: "checkbox", checked: state.selectedIds.has(r.id), "aria-label": `Select ${r.name}` });
        cb.addEventListener("change", () => {
          if (cb.checked) state.selectedIds.add(r.id);
          else state.selectedIds.delete(r.id);
          renderView();
        });
        return {
          raw: r,
          cells: [
            cb,
            el("strong", { text: r.name }),
            el("span", { class: "mono", text: r.id }),
            el("span", { class: "pill pill-info", text: r.kind }),
            el("span", { class: "mono", text: r.size }),
            r.region,
            statusPill(r.actual_state),
            formatEur(r.monthly_eur),
            el("div", { class: "page-actions" },
              el("button", { class: "btn btn-sm", type: "button", text: "Details", onclick: () => openResourceDrawer(r, "overview") }),
              el("button", { class: "btn btn-sm", type: "button", text: "YAML", onclick: () => openResourceDrawer(r, "yaml") }),
              el("button", { class: "btn btn-sm btn-danger", type: "button", text: t("delete"), onclick: () => openConfirmDeleteModal(r) }),
            ),
          ],
        };
      }),
      { onRowClick: (r) => openResourceDrawer(r, "overview") },
    ));
  }
  container.appendChild(card);
}

function renderDirectory(container) {
  container.appendChild(pageHeader(t("navDirectory"), t("directoryDesc"), "overview", [
    el("button", { class: "btn btn-primary", type: "button", text: t("newProject"), onclick: openNewProjectModal }),
  ]));
  if (!state.directory.length) {
    container.appendChild(el("div", { class: "empty-state" },
      el("div", { class: "empty-title", text: "No projects registered yet" }),
      el("div", { class: "empty-desc", text: "Create your first project to organize resources, quotas, and API keys." }),
      el("button", { class: "btn btn-primary", type: "button", text: t("newProject"), onclick: openNewProjectModal }),
    ));
    return;
  }
  state.directory.forEach((org) => {
    const card = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title" },
            el("span", { text: `Organization: ${org.org_id}` }),
            org.suspended ? statusPill("suspended") : statusPill("active"),
          ),
          el("div", { class: "card-sub", text: `${org.active_resources} active resources · ${formatEur(org.monthly_eur)}` }),
        ),
      ),
      buildTable(["Project", "Environment", "Region", "Active", "Recycle Bin", "EUR/mo", "Actions"],
        org.projects.map((p) => [
          el("div", null, el("strong", { text: p.display_name || p.project_id }), el("div", { class: "mono", style: "color:var(--muted)", text: p.project_id })),
          el("span", { class: "pill pill-info", text: p.environment || "dev" }),
          p.default_region || "eu-west-1",
          p.active_resources,
          p.deleted_resources,
          formatEur(p.monthly_eur),
          el("button", {
            class: `btn btn-sm${(state.org === p.org_id && state.project === p.project_id) ? " btn-ok" : " btn-primary"}`,
            type: "button",
            text: (state.org === p.org_id && state.project === p.project_id) ? "Active" : "Switch",
            onclick: async () => {
              state.org = p.org_id;
              state.project = p.project_id;
              localStorage.setItem("swirl_console_org", state.org);
              localStorage.setItem("swirl_console_project", state.project);
              await refreshCoreData();
              navigate("overview");
            },
          }),
        ]),
      ),
    );
    container.appendChild(card);
  });
}

async function renderSnapshots(container) {
  container.appendChild(pageHeader(t("navSnapshots"), t("snapshotsDesc"), "resources", [
    el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Open Longhorn Backup & Restore Studio", onclick: () => { state.liveTab = "backups"; navigate("live-cluster"); } }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [data, liveBk, drRes] = await Promise.all([
      apiGet(`${scopeBase()}/snapshots`).catch(() => ({ items: [] })),
      apiGet("/v1/live/backups").catch(() => ({ available: false, backupVolumes: [], snapshots: [], pvcs: [] })),
      apiGet("/v1/live/dr/readiness").catch(() => ({ available: false, controls: [], volumes: [], summary: {} })),
    ]);
    const items = data.items || [];
    slot.textContent = "";
    if (drRes && drRes.available) {
      const ds = drRes.summary || {};
      const drTone = drRes.drScore >= 85 ? "pill-ok" : (drRes.drScore >= 60 ? "pill-warn" : "pill-err");
      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("DR Confidence Score", `${drRes.drScore ?? 0} / 100`, `Status: ${(drRes.status || "unknown").toUpperCase()}`),
        kpiCard("RPO Controls Passing", `${ds.controlsPassed || 0} / ${ds.controlsTotal || 0}`, "Automated DR & backup proofs"),
        kpiCard("Off-Site Volumes Fresh", `${ds.backupVolumesFresh24h || 0} / ${ds.backupVolumesTotal || 0}`, `${ds.offsiteStoredMiB || 0} MiB stored off-site`),
        kpiCard("Local CSI Snapshots", String(ds.csiSnapshotsTotal || 0), `${ds.pvcsTotal || 0} live Longhorn PVCs`),
      ));
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Disaster Recovery & RPO Readiness Scorecard" }),
            el("div", { class: "card-sub", text: `Last evaluated ${formatDate(drRes.checkedAt)} — live Longhorn off-site backups, weekly restore drill proof, cryptographic audit seal, and host backup timers.` }),
          ),
          el("div", { class: "page-actions" },
            el("span", { class: `pill ${drTone}`, text: `DR Score ${drRes.drScore}/100` }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export DR Proof CSV",
              onclick: () => downloadCsv(
                "swirl-dr-readiness-proof.csv",
                ["ControlID", "Control", "TargetSLA", "Observed", "Status", "Detail"],
                (drRes.controls || []).map((c) => [c.id, c.label, c.target, c.observed, c.status, c.detail]),
              ),
            }),
          ),
        ),
        buildTable(
          ["DR Control", "Target SLA / RPO", "Observed Live", "Status", "Detail"],
          (drRes.controls || []).map((c) => [
            el("strong", { text: c.label }),
            el("span", { class: "mono", style: "font-size:12px", text: c.target }),
            el("span", { class: "mono", style: "font-size:12px", text: c.observed }),
            el("span", { class: `pill ${c.status === "pass" ? "pill-ok" : (c.status === "warn" ? "pill-warn" : "pill-err")}`, text: c.status.toUpperCase() }),
            c.detail || "—",
          ]),
        ),
      ));
    }
    if (liveBk && liveBk.available) {
      const bvs = (drRes && drRes.volumes && drRes.volumes.length) ? drRes.volumes : (liveBk.backupVolumes || []);
      const snaps = liveBk.snapshots || [];
      const pvcs = liveBk.pvcs || [];
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Longhorn Off-Site Backup Volumes (${bvs.length}) & CSI VolumeSnapshots (${snaps.length})` }),
            el("div", { class: "card-sub", text: `${pvcs.length} live Longhorn PVCs attached. Take live CSI snapshots or launch sandboxed volume restores directly in Live Cluster Ops.` }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-backups.csv", ["Volume", "LastBackup", "LastBackupAt", "AgeHours", "Fresh", "DataStoredBytes"], bvs.map((b) => [b.name, b.lastBackupName, b.lastBackupAt, b.ageHours ?? "", b.fresh ? "yes" : "no", b.dataStoredBytes ?? b.dataStored ?? ""])),
            }),
            el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Manage Backups & Restores", onclick: () => { state.liveTab = "backups"; navigate("live-cluster"); } }),
          ),
        ),
        bvs.length ? buildTable(["Longhorn Volume / PVC", "Latest Off-Site Backup", "Last Backup / Freshness", "Stored Size"], bvs.slice(0, 25).map((b) => {
          const sz = b.dataStoredBytes ?? b.sizeBytes ?? b.dataStored ?? 0;
          return [
            el("div", null,
              el("strong", { class: "mono", text: b.pvcRef || b.name }),
              b.pvcRef ? el("div", { class: "mono card-sub", text: b.name }) : null,
            ),
            el("span", { class: "mono", text: b.lastBackupName || "—" }),
            el("div", { style: "display:flex;gap:6px;align-items:center;flex-wrap:wrap" },
              el("span", { text: formatDate(b.lastBackupAt) }),
              b.ageHours != null ? el("span", { class: `pill ${b.fresh ? "pill-ok" : "pill-warn"}`, text: `${b.ageHours}h ago` }) : null,
            ),
            sz ? `${(Number(sz) / (1024 * 1024)).toFixed(1)} MiB` : "—",
          ];
        })) : el("div", { class: "card-sub", text: "No off-site Longhorn backup volumes reported yet." }),
      ));
    }
    const projCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Project IaaS Volume & VM Snapshots (${items.length})` }),
      ),
    );
    if (!items.length) {
      projCard.appendChild(el("div", { class: "empty-state" },
        el("div", { class: "empty-title", text: "No IaaS project snapshots yet" }),
        el("div", { class: "empty-desc", text: "Open any VM or Block Volume detail drawer and click Snapshot to take a point-in-time backup." }),
      ));
      slot.appendChild(projCard);
      return;
    }
    projCard.appendChild(buildTable(["ID", "Name", "Source", "Kind", "Size", "Expires", "Actions"],
      items.map((s) => [
        el("span", { class: "mono", text: s.id }),
        el("strong", { text: s.name }),
        el("span", { class: "mono", text: s.source_resource_id }),
        s.source_kind,
        s.size,
        s.expires_at,
        el("button", {
          class: "btn btn-sm btn-primary",
          type: "button",
          text: "Clone Restore",
          onclick: async () => {
            const newName = `${s.name}-clone`;
            try {
              await apiRequest("POST", `${scopeBase()}/snapshots/${encodeURIComponent(s.id)}/restore`, { name: newName });
              await apiRequest("POST", `${scopeBase()}/reconcile`, {});
              toast(`Restored snapshot into ${newName}`, "ok");
              await refreshCoreData();
              navigate("resources");
            } catch (err) { toast(err.message, "err"); }
          },
        }),
      ]),
    ));
    slot.appendChild(projCard);
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function renderPeerings(container) {
  const vpcs = state.resources.filter((r) => r.kind === "network");
  container.appendChild(pageHeader(t("navPeerings"), t("peeringsDesc"), "resources", [
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: "+ Request Peering",
      onclick: () => {
        const srcSel = el("select", null, ...vpcs.map((v) => el("option", { value: v.id, text: `${v.name} (${v.id})` })));
        const dstIn = el("input", { type: "text", placeholder: "Target VPC resource ID (net_...)" });
        const errSlot = el("div");
        openModal("Request VPC Peering", el("div", null,
          errSlot,
          el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "Source VPC (this project)" }), srcSel),
          el("div", { class: "field" }, el("label", { text: "Target VPC ID" }), dstIn),
        ), [
          el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
          el("button", {
            class: "btn btn-primary",
            type: "button",
            text: "Request",
            onclick: async () => {
              errSlot.textContent = "";
              try {
                await apiRequest("POST", `${scopeBase()}/peerings`, { source_network_id: srcSel.value, target_network_id: dstIn.value.trim() });
                closeModal();
                toast("VPC peering requested (awaits target owner approval)", "ok");
                renderView();
              } catch (e) { errSlot.appendChild(renderActionableError(e)); }
            },
          }),
        ]);
      },
    }),
  ]));
  const slot = el("div", { class: "card", text: t("loading") });
  container.appendChild(slot);
  try {
    const data = await apiGet(`${scopeBase()}/peerings`);
    const items = data.items || [];
    slot.textContent = "";
    if (!items.length) {
      slot.appendChild(el("div", { class: "empty-state", text: "No VPC peerings in this project." }));
      return;
    }
    slot.appendChild(buildTable(["ID", "Direction", "Source VPC", "Target VPC", "Status", "Action"],
      items.map((p) => [
        el("span", { class: "mono", text: p.id }),
        el("span", { class: "pill pill-info", text: p.direction }),
        `${p.source_org_id}/${p.source_project_id} (${p.source_network_id})`,
        `${p.target_org_id}/${p.target_project_id} (${p.target_network_id})`,
        statusPill(p.status),
        (p.status === "pending" && p.direction !== "outgoing")
          ? el("button", {
            class: "btn btn-sm btn-ok",
            type: "button",
            text: t("approve"),
            onclick: async () => {
              try {
                await apiRequest("POST", `${scopeBase()}/peerings/${encodeURIComponent(p.id)}/approve`, {});
                toast("VPC peering approved & NetworkPolicy reconciled", "ok");
                renderView();
              } catch (e) { toast(e.message, "err"); }
            },
          })
          : "—",
      ]),
    ));
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function renderHosts(container) {
  container.appendChild(pageHeader(t("navHosts"), t("hostsDesc"), "overview", [
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: "+ Enroll Host",
      onclick: () => {
        const nameIn = el("input", { type: "text", placeholder: "hv-eu-west-01" });
        const regSel = el("select", null, ...Object.keys(state.regions).map((r) => el("option", { value: r, text: r })));
        const cpuIn = el("input", { type: "number", value: "32" });
        const memIn = el("input", { type: "number", value: "131072" });
        const diskIn = el("input", { type: "number", value: "2000" });
        const errSlot = el("div");
        openModal("Enroll Hypervisor Host", el("div", null,
          errSlot,
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Host Name" }), nameIn),
            el("div", { class: "field" }, el("label", { text: "EU Region" }), regSel),
          ),
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Total vCPU" }), cpuIn),
            el("div", { class: "field" }, el("label", { text: "Total RAM (MiB)" }), memIn),
            el("div", { class: "field" }, el("label", { text: "Total Disk (GiB)" }), diskIn),
          ),
        ), [
          el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
          el("button", {
            class: "btn btn-primary",
            type: "button",
            text: "Enroll",
            onclick: async () => {
              errSlot.textContent = "";
              try {
                await apiRequest("POST", "/hosts", {
                  name: nameIn.value.trim(),
                  region: regSel.value || "eu-west-1",
                  total_vcpu: Number(cpuIn.value),
                  total_memory_mib: Number(memIn.value),
                  total_disk_gib: Number(diskIn.value),
                });
                closeModal();
                toast(`Host ${nameIn.value.trim()} enrolled`, "ok");
                renderView();
              } catch (e) { errSlot.appendChild(renderActionableError(e)); }
            },
          }),
        ]);
      },
    }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [data, liveSum, liveCap, livePost, liveGov, liveStor] = await Promise.all([
      apiGet("/hosts").catch(() => ({ items: [] })),
      apiGet("/v1/live/cluster/summary").catch(() => ({ available: false, nodes: [] })),
      apiGet("/v1/live/capacity").catch(() => ({ available: false })),
      apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false })),
      apiGet("/v1/live/governance").catch(() => ({ available: false, summary: {}, priorityClasses: [], podDisruptionBudgets: [], limitRanges: [], storageClasses: [] })),
      apiGet("/v1/live/host/storage").catch(() => ({ available: false, summary: {}, filesystems: [], nvmeDrives: [], thermals: {} })),
    ]);
    const items = data.items || [];
    slot.textContent = "";
    if (liveSum && liveSum.available && (liveSum.nodes || []).length) {
      const ct = (liveCap && liveCap.totals) || {};
      const hw = (livePost && livePost.hardware) || {};
      const nvmes = hw.nvmeDevices || [];
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Bare-Metal Kubernetes Cluster Nodes (${liveSum.nodes.length})` }),
            el("div", { class: "card-sub", text: `Headroom: ${ct.headroomStatus || "—"} · CPU ${ct.requestedCpuCores ?? "—"}/${ct.allocatableCpuCores ?? "—"}c (${ct.cpuRequestPct ?? "—"}%) · RAM ${ct.requestedMemoryGiB ?? "—"}/${ct.allocatableMemoryGiB ?? "—"} GiB (${ct.memoryRequestPct ?? "—"}%) · Pods ${ct.activePods ?? "—"}/${ct.allocatablePods ?? "—"}` }),
          ),
          el("div", { class: "page-actions" },
            el("span", { class: "pill pill-ok", text: nvmes.length ? `NVMe ${nvmes.filter((x) => x.smartHealthy).length}/${nvmes.length} SMART OK` : "Live K3s" }),
            el("button", { class: "btn btn-sm", type: "button", text: "Open Node & Hardware Telemetry", onclick: () => { state.liveTab = "nodes"; navigate("live-cluster"); } }),
          ),
        ),
        buildTable(["Node", "Status", "K3s Version", "OS / Kernel", "Arch", "Allocatable Capacity", "Lynis / Firewall"], liveSum.nodes.map((n) => [
          el("strong", { class: "mono", text: n.name }),
          el("span", { class: `pill ${n.ready ? "pill-ok" : "pill-err"}`, text: n.ready ? "Ready" : "NotReady" }),
          el("span", { class: "mono", text: n.kubeletVersion || "—" }),
          n.osImage || "—",
          n.arch || "—",
          `${n.cpu} CPU · ${n.memory}`,
          hw.lynisHardeningIndex != null ? `${Math.round(hw.lynisHardeningIndex)}/100 · ${hw.hostFirewallActive ? "FW Active" : "FW Check"}` : "—",
        ])),
      ));
    }
    if (liveGov && liveGov.available && ((liveGov.priorityClasses || []).length || (liveGov.podDisruptionBudgets || []).length || (liveGov.storageClasses || []).length)) {
      const gs = liveGov.summary || {};
      const pcs = liveGov.priorityClasses || [];
      const pdbs = liveGov.podDisruptionBudgets || [];
      const lrs = liveGov.limitRanges || [];
      const scs = liveGov.storageClasses || [];
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Cluster Scheduling Governance, Disruption Guards & Storage Classes" }),
            el("div", { class: "card-sub", text: `${gs.priorityClassesTotal || 0} PriorityClasses · ${gs.pdbsTotal || 0} PodDisruptionBudgets · ${gs.limitRangesTotal || 0} LimitRanges · ${gs.storageClassesTotal || 0} StorageClasses (${gs.encryptedStorageClasses || 0} encrypted)` }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export Governance CSV",
            onclick: () => downloadCsv(
              "swirl-cluster-governance.csv",
              ["Category", "Namespace", "Name", "ValueOrSpec", "StatusOrCount"],
              [
                ...pcs.map((p) => ["PriorityClass", "cluster", p.name, String(p.value), `${p.activePods} pods (${p.preemptionPolicy})`]),
                ...pdbs.map((p) => ["PodDisruptionBudget", p.namespace, p.name, `min=${p.minAvailable ?? "—"} maxUnavail=${p.maxUnavailable ?? "—"}`, `${p.currentHealthy}/${p.desiredHealthy} healthy, ${p.disruptionsAllowed} allowed`]),
                ...scs.map((s) => ["StorageClass", "cluster", s.name, s.provisioner, `${s.reclaimPolicy} / expand=${s.allowVolumeExpansion} / enc=${s.encrypted}`]),
              ],
            ),
          }),
        ),
        pcs.length ? el("div", { style: "margin-bottom:12px" },
          el("h4", { style: "margin:0 0 6px", text: `Workload Priority Tiers (${pcs.length})` }),
          buildTable(["PriorityClass", "Priority Value", "Preemption Policy", "Active Pods"], pcs.map((p) => [
            el("strong", { class: "mono", text: p.name }),
            el("span", { class: `pill ${p.value >= 500000 ? "pill-info" : (p.value < 0 ? "pill-muted" : "pill-ok")} mono`, text: String(p.value) }),
            p.preemptionPolicy,
            el("span", { class: "mono", text: String(p.activePods) }),
          ])),
        ) : null,
        pdbs.length ? el("div", { style: "margin-bottom:12px" },
          el("h4", { style: "margin:0 0 6px", text: `PodDisruptionBudgets (${pdbs.length})` }),
          buildTable(["Namespace", "PDB", "Policy", "Healthy / Desired", "Allowed Disruptions"], pdbs.map((p) => [
            el("span", { class: "pill pill-muted mono", text: p.namespace }),
            el("strong", { class: "mono", text: p.name }),
            el("span", { class: "mono", text: p.minAvailable != null ? `minAvailable=${p.minAvailable}` : `maxUnavailable=${p.maxUnavailable}` }),
            `${p.currentHealthy} / ${p.desiredHealthy}`,
            el("span", { class: `pill ${p.disruptionsAllowed > 0 ? "pill-ok" : "pill-info"}`, text: String(p.disruptionsAllowed) }),
          ])),
        ) : null,
        scs.length ? el("div", { style: "margin-bottom:10px" },
          el("h4", { style: "margin:0 0 6px", text: `StorageClasses (${scs.length}) & Namespace LimitRanges (${lrs.length})` }),
          buildTable(["StorageClass", "Provisioner", "Reclaim / Binding", "Expansion", "Encryption"], scs.map((s) => [
            el("div", { style: "display:flex;gap:6px;align-items:center" }, el("strong", { class: "mono", text: s.name }), s.isDefault ? el("span", { class: "pill pill-info", text: "default" }) : null),
            el("span", { class: "mono", text: s.provisioner }),
            `${s.reclaimPolicy} · ${s.volumeBindingMode}`,
            el("span", { class: `pill ${s.allowVolumeExpansion ? "pill-ok" : "pill-muted"}`, text: s.allowVolumeExpansion ? "Online Expand" : "Fixed" }),
            el("span", { class: `pill ${s.encrypted ? "pill-ok" : "pill-muted"}`, text: s.encrypted ? "LUKS Encrypted" : "Standard" }),
          ])),
        ) : null,
        lrs.length ? el("div", { style: "display:flex;gap:8px;flex-wrap:wrap" },
          ...lrs.map((lr) => {
            const first = (lr.limits && lr.limits[0]) || {};
            const defLim = Object.entries(first.default || {}).map(([k, v]) => `${k}=${v}`).join(", ");
            const defReq = Object.entries(first.defaultRequest || {}).map(([k, v]) => `${k}=${v}`).join(", ");
            return el("span", { class: "pill pill-muted mono", text: `LimitRange ${lr.namespace}/${lr.name}: req(${defReq || "—"}) lim(${defLim || "—"})` });
          }),
        ) : null,
      ));
    }
    if (liveStor && liveStor.available && ((liveStor.filesystems || []).length || (liveStor.nvmeDrives || []).length)) {
      const ss = liveStor.summary || {};
      const th = liveStor.thermals || {};
      const fss = liveStor.filesystems || [];
      const nvs = liveStor.nvmeDrives || [];
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Bare-Metal Host Filesystems (${fss.length}), NVMe Drives (${nvs.length}) & Thermals` }),
            el("div", { class: "card-sub", text: `Max mount fill: ${ss.maxFilesystemUsedPct ?? 0}% · Max NVMe wear: ${ss.maxNvmeWearPct != null ? `${ss.maxNvmeWearPct}%` : "—"} · Thermals: ${th.avgC != null ? `${th.avgC}°C avg / ${th.maxC}°C max (${th.sensorCount} sensors)` : "—"}` }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export Hardware CSV",
            onclick: () => downloadCsv(
              "swirl-host-storage-hardware.csv",
              ["Kind", "Node", "DeviceOrMount", "Detail", "UsedOrWearPct", "Extra"],
              [
                ...fss.map((f) => ["Filesystem", f.node, f.mountpoint, `${f.device} (${f.fstype})`, String(f.usedPct), `${f.usedGiB}/${f.sizeGiB} GiB`]),
                ...nvs.map((n) => ["NVMe", n.node, n.device, `${n.model} fw=${n.firmware}`, String(n.wearPct ?? ""), `R=${n.readMBs}MB/s W=${n.writeMBs}MB/s`]),
              ],
            ),
          }),
        ),
        fss.length ? el("div", { style: "margin-bottom:12px" },
          buildTable(["Node", "Mountpoint", "Device / FS", "Used / Total", "Fill %"], fss.map((f) => [
            el("span", { class: "mono", text: f.node }),
            el("strong", { class: "mono", text: f.mountpoint }),
            el("span", { class: "mono", style: "font-size:12px", text: `${f.device} (${f.fstype})` }),
            el("span", { class: "mono", text: `${f.usedGiB} / ${f.sizeGiB} GiB (${f.availGiB} free)` }),
            el("span", { class: `pill ${f.usedPct >= 85 ? "pill-err" : (f.usedPct >= 70 ? "pill-warn" : "pill-ok")} mono`, text: `${f.usedPct}%` }),
          ])),
        ) : null,
        nvs.length ? buildTable(["NVMe Device", "Model / Firmware", "State", "Endurance Wear", "Live I/O (5m)"], nvs.map((n) => [
          el("strong", { class: "mono", text: `/dev/${n.device}` }),
          el("div", null, el("div", { text: n.model || "—" }), el("div", { class: "mono card-sub", text: `FW ${n.firmware || "—"} · S/N ${n.serial || "—"}` })),
          el("span", { class: `pill ${n.state === "live" ? "pill-ok" : "pill-warn"}`, text: (n.state || "live").toUpperCase() }),
          n.wearPct != null
            ? el("span", { class: `pill ${n.wearPct >= 80 ? "pill-err" : (n.wearPct >= 50 ? "pill-warn" : "pill-ok")} mono`, text: `${n.wearPct}% used (${n.remainingLifePct}% left)` })
            : "—",
          el("span", { class: "mono", text: `R ${n.readMBs} MB/s · W ${n.writeMBs} MB/s` }),
        ])) : null,
      ));
    }
    const hvCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Enrolled KVM / Cozystack Hypervisor Hosts (${items.length})` }),
      ),
    );
    if (!items.length) {
      hvCard.appendChild(el("div", { class: "empty-state" },
        el("div", { class: "empty-title", text: "No additional KVM/Cozystack hypervisor hosts enrolled yet" }),
        el("div", { class: "empty-desc", text: "Enroll a KVM/Cozystack hypervisor node to schedule live bare-metal VMs alongside the active K3s cluster nodes above." }),
      ));
      slot.appendChild(hvCard);
      return;
    }
    hvCard.appendChild(buildTable(["Name", "Region/Zone", "Arch", "vCPU", "RAM (MiB)", "Disk (GiB)", "Status", "Actions"],
      items.map((h) => [
        el("strong", { text: h.name }),
        `${h.region}/${h.zone}`,
        el("span", { class: "mono", text: h.arch }),
        el("div", null, el("span", { text: `${h.used_vcpu ?? 0}/${h.total_vcpu}` }), meter(h.used_vcpu || 0, h.total_vcpu || 1)),
        `${h.used_memory_mib ?? 0}/${h.total_memory_mib}`,
        `${h.used_disk_gib ?? 0}/${h.total_disk_gib}`,
        statusPill(h.status),
        el("div", { class: "page-actions" },
          el("button", { class: "btn btn-sm", type: "button", text: t("drain"), onclick: async () => { try { await apiRequest("POST", `/hosts/${encodeURIComponent(h.id)}/drain`, {}); toast(`Drained ${h.name}`, "warn"); renderView(); } catch (e) { toast(e.message, "err"); } } }),
          el("button", { class: "btn btn-sm btn-danger", type: "button", text: t("retire"), onclick: async () => { try { await apiRequest("POST", `/hosts/${encodeURIComponent(h.id)}/retire`, {}); toast(`Retired ${h.name}`, "ok"); renderView(); } catch (e) { toast(e.message, "err"); } } }),
        ),
      ]),
    ));
    slot.appendChild(hvCard);
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function renderFinops(container) {
  container.appendChild(pageHeader(t("navFinops"), t("finopsDesc"), "finops", [
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Download FOCUS 1.0 CSV",
      onclick: async () => {
        try {
          const f = await apiGet(`${scopeBase()}/focus`);
          downloadFile(`${state.org}-${state.project}-focus-1.0.csv`, f.csv || "", "text/csv");
          toast(`Exported ${(f.records || []).length} FOCUS 1.0 metering records`, "ok");
        } catch (e) { toast(e.message, "err"); }
      },
    }),
  ]));

  const tabs = [
    ["quotas", "Quotas, Invoice & Price Promise"],
    ["live-metering", "Live Cluster Metering (Prometheus)"],
    ["rightsizing", "Right-Sizing & OOM Advisor"],
    ["quote", "Hyperscaler Bill-to-Swirl Quote"],
    ["office-hours", "Office-Hours Non-Prod Scheduler"],
  ];
  container.appendChild(el("div", { class: "filter-pills", style: "margin-bottom:14px" }, tabs.map(([id, lbl]) =>
    el("button", {
      class: `filter-pill${state.finopsTab === id ? " active" : ""}`,
      type: "button",
      text: lbl,
      onclick: () => { state.finopsTab = id; renderView(); },
    })
  )));

  if (state.finopsTab === "live-metering") {
    const mSlot = el("div", { text: t("loading") });
    const cbSlot = el("div");
    const invSlot = el("div");
    container.appendChild(mSlot);
    container.appendChild(cbSlot);
    const effSlot = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
    container.appendChild(effSlot);
    apiGet("/v1/live/workloads/efficiency").then((ef) => {
      if (!ef || !ef.available || !(ef.namespaces || []).length) return;
      const es = ef.summary || {};
      const erows = ef.namespaces || [];
      effSlot.style.display = "";
      effSlot.appendChild(el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live Namespace CPU & Memory Allocation Efficiency Matrix" }),
          el("div", { class: "card-sub", text: `Cluster efficiency: CPU ${es.clusterCpuEfficiencyPct ?? "—"}% · RAM ${es.clusterMemEfficiencyPct ?? "—"}% · Unutilized slack: ${es.totalSlackCpuCores ?? 0} cores / ${es.totalSlackMemGiB ?? 0} GiB` }),
        ),
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Export CSV",
          onclick: () => downloadCsv("swirl-namespace-efficiency.csv", ["Namespace", "ActualCpuCores", "RequestedCpuCores", "SlackCpuCores", "CpuEffPct", "ActualMemGiB", "RequestedMemGiB", "SlackMemGiB", "MemEffPct"], erows.map((r) => [r.namespace, r.actualCpuCores, r.requestedCpuCores, r.slackCpuCores, r.cpuEfficiencyPct ?? "", r.actualMemGiB, r.requestedMemGiB, r.slackMemGiB, r.memEfficiencyPct ?? ""])),
        }),
      ));
      effSlot.appendChild(buildTable(["Namespace", "CPU (Act / Req)", "CPU Eff %", "RAM (Act / Req)", "RAM Eff %", "Slack RAM"], erows.map((r) => [
        el("strong", { class: "mono", text: r.namespace }),
        el("span", { class: "mono", text: `${r.actualCpuCores}c / ${r.requestedCpuCores}c` }),
        el("span", { class: `pill ${r.cpuEfficiencyPct != null && r.cpuEfficiencyPct >= 30 ? "pill-ok" : "pill-muted"} mono`, text: r.cpuEfficiencyPct != null ? `${r.cpuEfficiencyPct}%` : "—" }),
        el("span", { class: "mono", text: `${r.actualMemGiB} / ${r.requestedMemGiB} GiB` }),
        el("span", { class: `pill ${r.memEfficiencyPct != null && r.memEfficiencyPct >= 40 ? "pill-ok" : "pill-warn"} mono`, text: r.memEfficiencyPct != null ? `${r.memEfficiencyPct}%` : "—" }),
        el("span", { class: "mono", text: `${r.slackMemGiB} GiB` }),
      ])));
    }).catch(() => {});
    container.appendChild(invSlot);

    async function loadChargeback(eurVal = 149) {
      const cb = await apiGet(`/v1/live/finops/chargeback?monthlyEur=${encodeURIComponent(eurVal)}`).catch(() => ({ available: false, summary: {}, namespaces: [] }));
      cbSlot.textContent = "";
      if (!cb || !cb.available || !(cb.namespaces || []).length) return;
      const cs = cb.summary || {};
      const rows = cb.namespaces || [];
      const eurIn = el("input", { type: "number", value: String(cs.monthlyBaselineEur || eurVal), min: "10", max: "50000", style: "max-width:110px" });
      cbSlot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Namespace Showback & Cost Attribution (${rows.length} namespaces)` }),
            el("div", { class: "card-sub", text: `Weighted 40% CPU · 45% RAM · 15% PVC storage · Sovereign baseline ${formatEur(cs.monthlyBaselineEur)}/mo vs ~${formatEur(cs.hyperscalerEquivalentEur)}/mo hyperscaler (~${formatEur(cs.monthlySavingsEur)}/mo saved).` }),
          ),
          el("div", { class: "page-actions" },
            el("span", { class: "card-sub", text: "Monthly EUR:" }),
            eurIn,
            el("button", { class: "btn btn-sm", type: "button", text: "Recalculate", onclick: () => loadChargeback(Number(eurIn.value) || 149) }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-finops-chargeback.csv", ["Namespace", "Pods", "CpuCores", "MemoryGiB", "StorageGiB", "SharePct", "MonthlyEur", "HyperscalerEur", "SavingsEur"], rows.map((r) => [r.namespace, r.pods, r.cpuCores, r.memoryGiB, r.storageGiB, r.sharePct, r.monthlyEur, r.hyperscalerEquivalentEur, r.monthlySavingsEur])),
            }),
          ),
        ),
        buildTable(["Namespace", "Pods", "CPU / RAM / Storage", "Cluster Share", "Sovereign EUR/mo", "Hyperscaler Est."], rows.map((r) => [
          el("strong", { class: "mono", text: r.namespace }),
          String(r.pods),
          el("span", { class: "mono", style: "font-size:12px", text: `${r.cpuCores}c · ${r.memoryGiB} GiB · ${r.storageGiB} GiB` }),
          el("div", { style: "min-width:120px" },
            el("div", { class: "mono", style: "font-size:11.5px;margin-bottom:3px", text: `${r.sharePct}%` }),
            el("div", { style: "height:6px;border-radius:3px;background:var(--border);overflow:hidden" },
              el("div", { style: `height:100%;width:${Math.min(100, r.sharePct)}%;background:#6a33a6` }),
            ),
          ),
          el("strong", { class: "mono", text: formatEur(r.monthlyEur) }),
          el("span", { class: "mono card-sub", text: `${formatEur(r.hyperscalerEquivalentEur)} (-${formatEur(r.monthlySavingsEur)})` }),
        ])),
      ));
    }
    loadChargeback(149);

    async function loadSealedInvoices() {
      invSlot.textContent = "";
      try {
        const res = await apiGet("/v1/live/finops/invoices");
        const invs = res.invoices || [];
        invSlot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Sealed Monthly Metered Invoices (${invs.length})` }),
              el("div", { class: "card-sub", text: "SHA-256 sealed monthly EUR invoice snapshots persisted in the control-plane database from live Prometheus cluster usage." }),
            ),
          ),
          invs.length ? buildTable(
            ["Invoice ID", "Period", "Source", "Namespaces / Pods", "Total EUR", "SHA-256 Seal", "Issued", "Export"],
            invs.map((inv) => [
              el("strong", { class: "mono", text: inv.invoice_id }),
              el("span", { class: "mono", text: inv.billing_period }),
              el("span", { class: `pill ${inv.source === "live-prometheus" ? "pill-ok" : "pill-info"}`, text: inv.source }),
              `${(inv.totals || {}).namespaces || 0} ns · ${(inv.totals || {}).pods || 0} pods`,
              el("span", { class: "pill pill-info", text: formatEur(inv.total_eur) }),
              el("code", { class: "mono", text: String(inv.sha256 || "").slice(0, 12) + "…" }),
              `${inv.created_by} · ${String(inv.created_at || "").slice(0, 16).replace("T", " ")}`,
              el("div", { style: "display:flex;gap:6px" },
                el("button", {
                  class: "btn btn-sm",
                  type: "button",
                  text: "CSV",
                  onclick: () => {
                    const lines = ["InvoiceId,BillingPeriod,Namespace,Pods,CpuCores,MemoryWorkingSetGiB,StoragePvcGiB,MonthlyEur,Sha256Seal"];
                    for (const r of (inv.namespaces || [])) {
                      lines.push(`${inv.invoice_id},${inv.billing_period},${r.namespace},${r.pods},${r.cpuCores},${r.memoryGiB},${r.storageGiB},${r.estimatedMonthlyEur},${inv.sha256}`);
                    }
                    downloadFile(`${inv.invoice_id}.csv`, lines.join("\n") + "\n", "text/csv");
                  },
                }),
                el("button", {
                  class: "btn btn-sm",
                  type: "button",
                  text: "JSON",
                  onclick: () => downloadFile(`${inv.invoice_id}.json`, JSON.stringify(inv, null, 2), "application/json"),
                }),
              ),
            ]),
          ) : el("div", { class: "callout info", text: "No sealed monthly metered invoices yet. Click 'Seal & Issue Monthly Invoice' above to snapshot live Prometheus usage." }),
        ));
      } catch (e) { invSlot.appendChild(renderActionableError(e)); }
    }

    try {
      const [m, posture] = await Promise.all([
        apiGet("/v1/live/metering"),
        apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false })),
      ]);
      mSlot.textContent = "";
      if (!m.available) {
        mSlot.appendChild(el("div", { class: "card" }, el("div", { class: "callout info", text: `Live Prometheus metering unavailable: ${m.reason || "prometheus not connected"}` })));
        await loadSealedInvoices();
        return;
      }
      const tot = m.totals || {};
      const rows = m.namespaces || [];
      const fc = (posture && posture.available && posture.finopsComparison) || {};
      const periodIn = el("input", { type: "text", value: new Date().toISOString().slice(0, 7), style: "width:104px" });
      mSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Metered Namespaces", String(tot.namespaces || 0), `${tot.pods || 0} live pods`),
        kpiCard("CPU Requests", `${tot.cpuCores || 0} cores`, "Live Prometheus"),
        kpiCard("RAM Working Set", `${tot.memoryGiB || 0} GiB`, "Actual consumption"),
        kpiCard("PVC Storage", `${tot.storageGiB || 0} GiB`, `Est. ${formatEur(tot.estimatedMonthlyEur || 0)}/mo`),
      ));
      if (fc.awsEuWest3AllocatedEur || fc.gridCarbonGco2PerKwh) {
        const bareMetalEur = Number(tot.estimatedMonthlyEur || 0);
        const awsAlloc = Number(fc.awsEuWest3AllocatedEur || 0);
        const savePct = awsAlloc > 0 ? Math.max(0, Math.round((1 - bareMetalEur / awsAlloc) * 100)) : 0;
        mSlot.appendChild(el("div", { class: "callout ok", style: "margin-bottom:14px" },
          el("strong", { text: "Live Hyperscaler Savings & Carbon Benchmark (Prometheus): " }),
          el("span", {
            text: `AWS eu-west-3 equivalent is ${formatEur(awsAlloc)}/mo allocated (${formatEur(fc.awsEuWest3CapacityEur || 0)}/mo capacity · ${fc.exchangeRate || "ECB"}) vs ${formatEur(bareMetalEur)}/mo transparent bare-metal (~${savePct}% lower). Grid intensity: ${fc.gridCarbonGco2PerKwh || "—"} gCO2/kWh (${fc.gridCarbonSource || "EU-27"}).`,
          }),
        ));
      }
      mSlot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Per-Namespace Kubernetes Metering & Transparent Cost Allocation" }),
            el("div", { class: "card-sub", text: "Measured from live in-cluster Prometheus (transparent reference rates: €5/vCPU-mo · €2/GiB RAM-mo · €0.10/GiB NVMe-mo)." }),
          ),
          el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap" },
            periodIn,
            el("button", {
              class: "btn btn-primary btn-sm",
              type: "button",
              text: "Seal & Issue Monthly Invoice",
              onclick: async () => {
                try {
                  const res = await apiRequest("POST", "/v1/live/finops/invoices", { billing_period: periodIn.value.trim() });
                  const inv = res.invoice || {};
                  toast(`Issued ${inv.invoice_id} (${formatEur(inv.total_eur)}) · SHA-256 ${String(inv.sha256 || "").slice(0, 10)}…`, "ok");
                  await loadSealedInvoices();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export Metering CSV",
              onclick: () => {
                const csv = [
                  "Namespace,Pods,CpuCores,MemoryWorkingSetGiB,StoragePvcGiB,EstimatedMonthlyEur",
                  ...rows.map((r) => `${r.namespace},${r.pods},${r.cpuCores},${r.memoryGiB},${r.storageGiB},${r.estimatedMonthlyEur}`),
                ].join("\n") + "\n";
                downloadFile("swirl-live-namespace-metering.csv", csv, "text/csv");
                toast("Downloaded live namespace metering CSV", "ok");
              },
            }),
          ),
        ),
        buildTable(
          ["Namespace", "Live Pods", "CPU Requests", "RAM Working Set", "PVC Storage", "Est. Monthly Cost"],
          rows.map((r) => [
            el("strong", { class: "mono", text: r.namespace }),
            String(r.pods),
            `${r.cpuCores} vCPU`,
            `${r.memoryGiB} GiB`,
            `${r.storageGiB} GiB`,
            el("span", { class: "pill pill-info", text: formatEur(r.estimatedMonthlyEur) }),
          ]),
        ),
      ));
      await loadSealedInvoices();
    } catch (e) { mSlot.textContent = ""; mSlot.appendChild(renderActionableError(e)); }
    return;
  }

  if (state.finopsTab === "rightsizing") {
    const rSlot = el("div", { class: "card", text: t("loading") });
    container.appendChild(rSlot);
    try {
      const rs = await apiGet("/v1/live/finops/rightsizing");
      rSlot.textContent = "";
      if (!rs || !rs.available) {
        rSlot.appendChild(el("div", { class: "callout info", text: "Live container right-sizing requires in-cluster Kubernetes & Prometheus metrics." }));
        return;
      }
      const sm = rs.summary || {};
      const list = rs.containers || [];
      const stSel = el("select", { style: "max-width:190px" },
        el("option", { value: "", text: `All containers (${list.length})` }),
        el("option", { value: "oom-risk", text: `OOM Risk (${sm.oomRisk || 0})` }),
        el("option", { value: "cpu-throttled", text: `CPU Throttled (${sm.cpuThrottled || 0})` }),
        el("option", { value: "over-provisioned", text: `Over-Provisioned (${sm.overProvisioned || 0})` }),
        el("option", { value: "missing-limits", text: `Missing Limits (${sm.missingLimits || 0})` }),
        el("option", { value: "right-sized", text: `Right-Sized (${sm.rightSized || 0})` }),
      );
      const nsSet = Array.from(new Set(list.map((x) => x.namespace))).sort();
      const nsSel = el("select", { style: "max-width:160px" },
        el("option", { value: "", text: "All namespaces" }),
        ...nsSet.map((n) => el("option", { value: n, text: n })),
      );
      const tblSlot = el("div");
      const statusCls = (st) => st === "right-sized" ? "pill-ok" : (st === "oom-risk" ? "pill-err" : (st === "over-provisioned" ? "pill-info" : "pill-warn"));
      function paintRs() {
        const sf = stSel.value;
        const nf = nsSel.value;
        const rows = list.filter((x) => (!sf || x.status === sf) && (!nf || x.namespace === nf));
        tblSlot.textContent = "";
        tblSlot.appendChild(rows.length ? buildTable(["Namespace", "Pod / Container", "Status", "RAM (Act / Req / Lim)", "CPU (Act / Req / Lim)", "Advice"], rows.map((x) => [
          el("span", { class: "pill pill-muted", text: x.namespace }),
          el("strong", { class: "mono", text: `${x.pod} (${x.container})` }),
          el("span", { class: `pill ${statusCls(x.status)}`, text: x.status }),
          el("span", { class: "mono", style: "font-size:12px", text: `${x.actualMemoryMiB ?? "—"} / ${x.reqMemoryMiB} / ${x.limMemoryMiB} MiB${x.memLimitPct != null ? ` (${x.memLimitPct}%)` : ""}` }),
          el("span", { class: "mono", style: "font-size:12px", text: `${x.actualCpuMillicores ?? "—"} / ${x.reqCpuMillicores} / ${x.limCpuMillicores}m` }),
          el("span", { style: "font-size:12px", text: x.advice }),
        ])) : el("div", { class: "callout ok", text: "No containers match the selected filter." }));
      }
      stSel.addEventListener("change", paintRs);
      nsSel.addEventListener("change", paintRs);
      paintRs();
      rSlot.appendChild(el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Live FinOps Pod Right-Sizing & OOM-Risk Advisor (${sm.totalContainers || 0} containers)` }),
          el("div", { class: "card-sub", text: "Compares live Prometheus CPU/RAM working-set usage against Kubernetes requests & limits across all running pods." }),
        ),
        el("div", { class: "page-actions" },
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Sovereign ROI",
            onclick: async () => {
              const sSlot = el("div", { class: "card-sub", text: "Computing Sovereign Cloud ROI & annual EUR savings vs hyperscalers…" });
              openModal("Swirl Cloud — Sovereign Bare-Metal ROI & Hyperscaler Savings", sSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/finops/savings-summary?monthlyEur=180");
                const sm = res.summary || {};
                const rows = res.breakdown || [];
                sSlot.textContent = "";
                sSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Sovereign Cost", `€${sm.bareMetalMonthlyEur}/mo`, "Bare-metal K3s cluster"),
                  kpiCard("Hyperscaler Equiv.", `€${sm.hyperscalerMonthlyEur}/mo`, `${sm.savingsPct}% lower cost`),
                  kpiCard("Annual Savings", `€${Number(sm.annualSavingsEur || 0).toLocaleString()}/yr`, `€${sm.monthlySavingsEur}/mo saved`),
                ));
                sSlot.appendChild(buildTable(["Equivalent Hyperscaler Managed Service", "Est. Monthly EUR"], rows.map((r) => [r.service, el("strong", { class: "mono", text: `€${r.hyperscalerEur}` })])));
              } catch (e) {
                sSlot.textContent = "";
                sSlot.appendChild(renderActionableError(e));
              }
            },
          }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Limit Headroom",
            onclick: async () => {
              const hSlot = el("div", { class: "card-sub", text: "Classifying container memory limit headroom across all running pods…" });
              openModal("Live Container Memory Limit Headroom Heatmap", hSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/workloads/headroom");
                const sm = res.summary || {};
                const rows = res.containers || [];
                hSlot.textContent = "";
                hSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Tight (>=80% limit)", String(sm.tightOver80Pct || 0), `${sm.containersEvaluated || 0} containers evaluated`),
                  kpiCard("Healthy / Under (<15%)", `${sm.healthyBand || 0} / ${sm.underutilizedUnder15Pct || 0}`, "Right-size opportunities"),
                ));
                hSlot.appendChild(buildTable(["Namespace / Pod", "Container", "Used / Limit MiB", "Limit %", "Band"], rows.slice(0, 50).map((c) => [
                  el("strong", { class: "mono", style: "font-size:12px", text: `${c.namespace}/${c.pod}` }),
                  el("span", { class: "mono", text: c.container }),
                  `${c.usedMiB} / ${c.limitMiB}`,
                  el("span", { class: `pill ${c.band === "tight" ? "pill-err" : (c.band === "underutilized" ? "pill-warn" : "pill-ok")} mono`, text: `${c.memLimitPct}%` }),
                  c.band,
                ])));
              } catch (e) {
                hSlot.textContent = "";
                hSlot.appendChild(renderActionableError(e));
              }
            },
          }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Waste & Reclaim Report",
            onclick: async () => {
              const wSlot = el("div", { class: "card-sub", text: "Scanning namespace CPU/RAM slack and detached Longhorn volumes…" });
              openModal("Live FinOps Idle Capacity & Waste Report", wSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/finops/waste");
                wSlot.textContent = "";
                const smW = res.summary || {};
                const opps = res.opportunities || [];
                wSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Reclaimable CPU", `${smW.reclaimableCpuCores ?? 0} cores`, "Above 35% safe headroom"),
                  kpiCard("Reclaimable RAM", `${smW.reclaimableRamGiB ?? 0} GiB`, "Over-requested container slack"),
                  kpiCard("Detached Volumes", `${smW.detachedVolumesCount || 0} vols`, `${smW.detachedVolumesGiB ?? 0} GiB nominal`),
                  kpiCard("Hyperscaler Value", `€${smW.estMonthlyHyperscalerSavingsEur ?? 0}/mo`, `${smW.opportunitiesCount || 0} opportunities`),
                ));
                if (opps.length) {
                  wSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-finops-waste.csv", ["Category", "Target", "Reclaimable", "EstMonthlyEur", "Action"], opps.map((o) => [o.category, o.target, o.reclaimable, o.estMonthlySavingsEur, o.action])),
                    }),
                  ));
                  wSlot.appendChild(buildTable(["Category", "Target", "Reclaimable", "Est. Value", "Recommended Action"], opps.map((o) => [
                    el("span", { class: "pill pill-warn", text: o.category }),
                    el("strong", { class: "mono", style: "font-size:12px", text: o.target }),
                    el("span", { class: "mono", style: "font-size:12px", text: o.reclaimable }),
                    el("strong", { text: `€${o.estMonthlySavingsEur}/mo` }),
                    el("span", { style: "font-size:12px;color:var(--muted)", text: o.action }),
                  ])));
                } else {
                  wSlot.appendChild(el("div", { class: "callout ok", text: "Minimal idle capacity — cluster requests and Longhorn volumes are tightly packed." }));
                }
              } catch (e) {
                wSlot.textContent = "";
                wSlot.appendChild(renderActionableError(e));
              }
            },
          }),
          el("button", {
            class: "btn btn-sm btn-primary",
            type: "button",
            text: "Generate YAML Patches",
            onclick: async () => {
              const holder = el("div", { class: "card-sub", text: "Computing Kubernetes resources YAML patches with safe 35% headroom…" });
              let cachedY = "";
              openModal("Live FinOps Kubernetes Right-Sizing YAML Patches", holder, [
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy All YAML", onclick: () => { if (cachedY) copyText(cachedY, "rightsizing-patches.yaml"); } }),
                el("button", { class: "btn btn-sm", type: "button", text: "Download .yaml", onclick: () => { if (cachedY) downloadFile("swirl-rightsizing-patches.yaml", cachedY, "text/yaml"); } }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const pr = await apiGet("/v1/live/finops/rightsizing/patches");
                const ps = pr.summary || {};
                const plist = pr.patches || [];
                cachedY = plist.map((p) => p.yaml).join("\n\n");
                holder.textContent = "";
                holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Actionable Patches", String(ps.patchesCount || 0), "Non-right-sized containers"),
                  kpiCard("Reclaimable RAM", `${ps.reclaimableMemoryMiB ?? 0} MiB`, "From over-provisioned requests"),
                  kpiCard("Reclaimable CPU", `${ps.reclaimableCpuCores ?? 0} cores`, "Safe 35% headroom preserved"),
                ));
                holder.appendChild(el("pre", { class: "code-box", style: "max-height:52vh;overflow:auto;font-size:11.5px", text: cachedY || "# All containers are already right-sized!" }));
              } catch (e) {
                holder.textContent = "";
                holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to generate patches" }));
              }
            },
          }),
          stSel,
          nsSel,
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-finops-rightsizing.csv", ["Namespace", "Pod", "Container", "Status", "ActualMemMiB", "ReqMemMiB", "LimMemMiB", "MemLimitPct", "ActualCpuMc", "ReqCpuMc", "LimCpuMc", "Advice"], list.map((x) => [x.namespace, x.pod, x.container, x.status, x.actualMemoryMiB ?? "", x.reqMemoryMiB, x.limMemoryMiB, x.memLimitPct ?? "", x.actualCpuMillicores ?? "", x.reqCpuMillicores, x.limCpuMillicores, x.advice])),
          }),
        ),
      ));
      rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard("OOM / CPU Risk", `${sm.oomRisk || 0} OOM · ${sm.cpuThrottled || 0} CPU`, ">=80% of container limit"),
        kpiCard("Over-Provisioned", String(sm.overProvisioned || 0), `${sm.rightSized || 0} right-sized`),
        kpiCard("Reclaimable RAM", `${sm.reclaimableMemoryGiB ?? 0} GiB`, "Request headroom above 2× actual"),
        kpiCard("Reclaimable CPU", `${sm.reclaimableCpuCores ?? 0} cores`, "Request headroom above 2.5× actual"),
      ));
      rSlot.appendChild(tblSlot);
    } catch (err) { rSlot.textContent = ""; rSlot.appendChild(renderActionableError(err)); }
    return;
  }

  if (state.finopsTab === "quote") {
    const sampleCsv = [
      "ServiceName,ResourceId,vCPU,MemoryGiB,StorageGiB,HA,BilledCost,BillingCurrency",
      "Amazon EC2,web-01,4,8,80,false,118.00,USD",
      "Amazon EC2,api-02,8,16,120,false,236.00,USD",
      "Amazon RDS PostgreSQL,orders-db,4,16,200,true,420.00,USD",
      "Amazon S3,media-bucket,0,0,1000,false,55.00,USD",
      "Amazon ElastiCache Redis,session-cache,2,4,20,false,95.00,USD",
      "AWS Lambda,cron-fn,0,0,0,false,18.00,USD",
    ].join("\n");
    const csvIn = el("textarea", { rows: "7", placeholder: "Paste AWS/GCP/Azure CSV bill rows..." });
    csvIn.value = sampleCsv;
    const fxIn = el("input", { type: "number", value: "0.90", step: "0.01" });
    const qErr = el("div");
    const qOut = el("div");

    async function runQuote() {
      qErr.textContent = "";
      qOut.textContent = "";
      try {
        const res = await apiRequest("POST", "/finops/bill-quote", {
          csv_text: csvIn.value,
          usd_to_eur: Number(fxIn.value) || 0.90,
        });
        qOut.appendChild(el("div", { class: "kpi-grid", style: "margin-top:12px" },
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Current Mapped Bill" }), el("div", { class: "kpi-value", text: formatEur(res.current_mapped_monthly_eur) })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Swirl Fixed Price" }), el("div", { class: "kpi-value", text: formatEur(res.swirl_fixed_monthly_eur) })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Estimated Monthly Savings" }), el("div", { class: "kpi-value", style: "color:var(--ok)", text: formatEur(res.estimated_monthly_savings_eur) })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Bare-Metal Footprint" }), el("div", { class: "kpi-value", text: `${res.estimated_servers_16c_128g}x 16c/128G` })),
        ));
        qOut.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" }, el("h3", { class: "card-title", text: `Mapped Services (${(res.mapped || []).length})` })),
          buildTable(["Source Service", "Resource", "Current EUR", "Swirl Target", "Swirl EUR", "Savings"],
            (res.mapped || []).map((m) => [
              m.source_service,
              el("span", { class: "mono", text: m.source_resource }),
              formatEur(m.current_monthly_eur),
              el("span", { class: "mono", text: `${m.swirl_kind}/${m.swirl_size}` }),
              formatEur(m.swirl_monthly_eur),
              el("span", { class: `pill ${m.monthly_savings_eur >= 0 ? "pill-ok" : "pill-warn"}`, text: formatEur(m.monthly_savings_eur) }),
            ])),
        ));
        if ((res.unmapped || []).length) {
          qOut.appendChild(el("div", { class: "card" },
            el("div", { class: "card-header" }, el("h3", { class: "card-title", text: `Unmapped Proprietary Services (${res.unmapped.length})` })),
            buildTable(["Service", "Resource", "Current EUR", "Note"],
              res.unmapped.map((u) => [u.service, u.resource, formatEur(u.current_monthly_eur), u.reason])),
          ));
        }
        toast("Hyperscaler bill mapped to fixed Swirl Cloud prices", "ok");
      } catch (e) { qErr.appendChild(renderActionableError(e)); }
    }

    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Offline Hyperscaler Bill-to-Swirl Fixed-Price Quote" }),
        el("span", { class: "pill pill-ok", text: "100% Local · Zero External Calls" }),
      ),
      qErr,
      el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "Bill CSV (ServiceName, ResourceId, vCPU, MemoryGiB, StorageGiB, HA, BilledCost, BillingCurrency)" }), csvIn),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "USD -> EUR Exchange Rate" }), fxIn),
        el("div", { class: "field", style: "justify-content:flex-end" },
          el("button", { class: "btn btn-primary", type: "button", text: "Calculate Fixed-Price Quote", onclick: runQuote }),
        ),
      ),
    ), qOut);
    return;
  }

  if (state.finopsTab === "office-hours") {
    const tzIn = el("input", { type: "text", value: "Europe/Paris" });
    const startIn = el("input", { type: "number", value: "8", min: "0", max: "23" });
    const endIn = el("input", { type: "number", value: "19", min: "1", max: "24" });
    const atIn = el("input", { type: "text", value: "2026-12-13T21:00:00Z" });
    const ohErr = el("div");
    const ohOut = el("div");

    async function runSim() {
      ohErr.textContent = "";
      ohOut.textContent = "";
      try {
        const res = await apiRequest("POST", "/finops/office-hours/simulate", {
          name: "eu-office-hours",
          timezone: tzIn.value.trim() || "Europe/Paris",
          start_hour: Number(startIn.value),
          end_hour: Number(endIn.value),
          at_utc: atIn.value.trim() || undefined,
        });
        const rec = res.reclaimed_monthly || {};
        ohOut.appendChild(el("div", { class: "kpi-grid", style: "margin-top:12px" },
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Schedule State" }), el("div", { class: "kpi-value", text: res.within_office_hours ? "Active" : "Off-Hours" })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Off-Hours / Month" }), el("div", { class: "kpi-value", text: `${rec.off_hours_per_month ?? 0}h` })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Reclaimed vCPU-Hours" }), el("div", { class: "kpi-value", style: "color:var(--ok)", text: String(rec.monthly_reclaimed_vcpu_hours ?? 0) })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Reclaimed RAM GiB-Hours" }), el("div", { class: "kpi-value", style: "color:var(--ok)", text: String(rec.monthly_reclaimed_gib_hours ?? 0) })),
        ));
        ohOut.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" }, el("h3", { class: "card-title", text: "Per-Workload Scaling Decisions (Prod Strictly Protected)" })),
          buildTable(["Workload", "Environment", "Base Replicas", "Target Replicas", "Decision"],
            (res.decisions || []).map((d) => [
              el("strong", { text: d.name }),
              el("span", { class: "mono", text: d.env }),
              String(d.base_replicas),
              String(d.target_replicas),
              el("span", { class: `pill ${d.action === "keep_prod_running" ? "pill-ok" : (d.action === "scale_to_zero" ? "pill-info" : "pill-warn")}`, text: d.action }),
            ])),
        ));
      } catch (e) { ohErr.appendChild(renderActionableError(e)); }
    }

    const liveOhSlot = el("div", { style: "margin-top:14px" });
    const ohNsSel = el("select", null,
      el("option", { value: "apps-int", text: "apps-int (Integration — Non-Prod)" }),
      el("option", { value: "apps-uat", text: "apps-uat (UAT — Non-Prod)" }),
    );
    const ohDepIn = el("input", { type: "text", placeholder: "e.g. storefront-web" });
    const ohRepIn = el("input", { type: "number", value: "1", min: "1", max: "10" });
    const ohLiveErr = el("div");
    const ohLiveTableSlot = el("div");

    async function loadLiveOfficeHours() {
      ohLiveTableSlot.textContent = "";
      try {
        const res = await apiGet("/v1/live/finops/office-hours");
        if (!res.available) {
          ohLiveTableSlot.appendChild(el("div", { class: "callout info", text: "Live Kubernetes API unavailable — switch to in-cluster mode to schedule real CronJobs." }));
          return;
        }
        const items = res.items || [];
        if (!items.length) {
          ohLiveTableSlot.appendChild(el("div", { class: "callout info", text: "No active office-hours CronJobs in apps-int or apps-uat yet." }));
          return;
        }
        ohLiveTableSlot.appendChild(buildTable(
          ["Namespace", "CronJob", "Deployment", "Action", "Replicas", "Schedule (TZ)", "Last Scheduled", ""],
          items.map((c) => [
            el("span", { class: "mono", text: c.namespace }),
            el("strong", { class: "mono", text: c.name }),
            el("span", { class: "mono", text: c.deployment }),
            el("span", { class: `pill ${c.action === "wake" ? "pill-ok" : "pill-info"}`, text: c.action || "—" }),
            String(c.targetReplicas),
            `${c.schedule} (${c.timeZone})`,
            c.lastScheduleTime ? String(c.lastScheduleTime).slice(0, 16).replace("T", " ") : "pending",
            el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Delete",
              onclick: async () => {
                try {
                  await apiRequest("DELETE", `/v1/live/finops/office-hours/${encodeURIComponent(c.namespace)}/${encodeURIComponent(c.name)}`);
                  toast(`Deleted live CronJob ${c.namespace}/${c.name}`, "ok");
                  await loadLiveOfficeHours();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
          ]),
        ));
      } catch (e) { ohLiveTableSlot.appendChild(renderActionableError(e)); }
    }

    if (state.me && state.me.live_k8s) {
      apiGet("/v1/live/workloads").then((w) => {
        const deps = (w.deployments || []).filter((d) => d.namespace === "apps-int" || d.namespace === "apps-uat");
        if (deps.length && !ohDepIn.value) {
          ohNsSel.value = deps[0].namespace;
          ohDepIn.value = deps[0].name;
        }
      }).catch(() => {});
    }

    liveOhSlot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live Non-Prod Office-Hours Execution (Real Kubernetes CronJobs)" }),
          el("div", { class: "card-sub", text: "Creates PSS-restricted wake & sleep CronJobs in apps-int or apps-uat using least-privilege ServiceAccount swirl-office-hours-scaler. Production namespaces (apps, corp, infra) are permanently blocked." }),
        ),
        el("span", { class: "pill pill-ok", text: "Live K8s Mutation" }),
      ),
      ohLiveErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Non-Prod Namespace" }), ohNsSel),
        el("div", { class: "field" }, el("label", { text: "Deployment Name" }), ohDepIn),
        el("div", { class: "field" }, el("label", { text: "Wake Replicas (1-10)" }), ohRepIn),
        el("div", { class: "field", style: "justify-content:flex-end" },
          el("button", {
            class: "btn btn-primary",
            type: "button",
            text: "Apply Live Sleep/Wake CronJobs",
            onclick: async () => {
              ohLiveErr.textContent = "";
              try {
                const res = await apiRequest("POST", "/v1/live/finops/office-hours/apply", {
                  namespace: ohNsSel.value,
                  deployment: ohDepIn.value.trim(),
                  wake_replicas: Number(ohRepIn.value) || 1,
                  timezone: tzIn.value.trim() || "Europe/Paris",
                  start_hour: Number(startIn.value),
                  end_hour: Number(endIn.value),
                });
                toast(`Applied live CronJobs ${res.wake.name} (${res.wake.schedule}) & ${res.sleep.name} (${res.sleep.schedule})`, "ok");
                await loadLiveOfficeHours();
              } catch (e) { ohLiveErr.appendChild(renderActionableError(e)); }
            },
          }),
        ),
      ),
      ohLiveTableSlot,
    ));

    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Office-Hours Non-Prod Auto-Stop Simulator" }),
        el("span", { class: "pill pill-ok", text: "Prod Always Protected" }),
      ),
      ohErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "IANA Timezone" }), tzIn),
        el("div", { class: "field" }, el("label", { text: "Start Hour (0-23)" }), startIn),
        el("div", { class: "field" }, el("label", { text: "End Hour (1-24)" }), endIn),
        el("div", { class: "field" }, el("label", { text: "Simulate At (UTC ISO)" }), atIn),
      ),
      el("button", { class: "btn btn-primary", type: "button", text: "Simulate Reclaimed Capacity", onclick: runSim }),
    ), ohOut, liveOhSlot);
    runSim();
    loadLiveOfficeHours();
    return;
  }

  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [quota, pp, inv] = await Promise.all([
      apiGet(`${scopeBase()}/quotas`),
      apiGet("/price-promise"),
      apiGet(`${scopeBase()}/invoice`).catch(() => null),
    ]);
    slot.textContent = "";
    const u = quota.used || {};
    const l = quota.limits || {};

    // Quota gauges + inline ceiling editor
    const ceilIn = el("input", { type: "number", value: String(l.monthly_ceiling_eur ?? 500) });
    const vcpuIn = el("input", { type: "number", value: String(l.vcpu ?? 16) });
    const ramIn = el("input", { type: "number", value: String(l.memory_mib ?? 32768) });
    const qErr = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" }, el("h3", { class: "card-title", text: `Project Quotas & Spending Ceiling (${state.org}/${state.project})` })),
      qErr,
      el("div", { class: "kpi-grid" },
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Monthly Spend" }), el("div", { class: "kpi-value", text: formatEur(u.monthly_eur) }), meter(u.monthly_eur || 0, l.monthly_ceiling_eur || 1)),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "vCPU" }), el("div", { class: "kpi-value", text: `${u.vcpu ?? 0} / ${l.vcpu ?? 0}` }), meter(u.vcpu || 0, l.vcpu || 1)),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Memory (MiB)" }), el("div", { class: "kpi-value", text: `${u.memory_mib ?? 0} / ${l.memory_mib ?? 0}` }), meter(u.memory_mib || 0, l.memory_mib || 1)),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Block Storage (GiB)" }), el("div", { class: "kpi-value", text: `${u.volume_gib ?? 0} / ${l.volume_gib ?? 0}` }), meter(u.volume_gib || 0, l.volume_gib || 1)),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Monthly Ceiling (EUR)" }), ceilIn),
        el("div", { class: "field" }, el("label", { text: "Max vCPU" }), vcpuIn),
        el("div", { class: "field" }, el("label", { text: "Max RAM (MiB)" }), ramIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Save Project Limits",
        onclick: async () => {
          qErr.textContent = "";
          try {
            await apiRequest("PUT", `${scopeBase()}/quotas`, {
              monthly_ceiling_eur: Number(ceilIn.value),
              vcpu: Number(vcpuIn.value),
              memory_mib: Number(ramIn.value),
            });
            toast("Project quotas updated", "ok");
            await refreshCoreData();
            renderView();
          } catch (e) { qErr.appendChild(renderActionableError(e)); }
        },
      }),
    ));

    if (inv) {
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Current Month EUR Invoice Preview (${inv.period || "MTD"})` }),
          el("span", { class: "pill pill-ok", text: `Total incl. VAT: ${Number(inv.total_eur ?? 0).toFixed(2)} EUR` }),
        ),
        el("div", { class: "card-sub", text: `Subtotal: ${Number(inv.subtotal_eur ?? 0).toFixed(2)} EUR · VAT (${inv.vat_rate_pct ?? 0}%): ${Number(inv.vat_eur ?? 0).toFixed(2)} EUR` }),
      ));
    }

    const rows = Object.entries(pp.history || {}).map(([k, v]) => {
      const latest = v[v.length - 1] || {};
      return [el("span", { class: "mono", text: k }), formatEur(latest.monthlyEur), latest.effectiveDate, latest.note];
    });
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" }, el("h3", { class: "card-title", text: "Published Fixed-Price Promise Ledger" })),
      buildTable(["Size", "Fixed EUR/mo", "Effective Date", "Price Promise Note"], rows),
    ));
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function renderApprovals(container) {
  container.appendChild(pageHeader(t("navApprovals"), t("approvalsDesc"), "approvals", [
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Run Drift Check",
      onclick: async () => {
        try {
          const d = await apiRequest("POST", `${scopeBase()}/drift`, {});
          toast(d.in_sync ? "Control plane & driver are 100% in sync" : `Drift detected: missing=${d.missing_in_driver.length}, orphaned=${d.orphaned_in_driver.length}`, d.in_sync ? "ok" : "warn");
        } catch (e) { toast(e.message, "err"); }
      },
    }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [appr, freeze] = await Promise.all([
      apiGet(`${scopeBase()}/approvals`),
      apiGet(`${scopeBase()}/freeze?env=prod`),
    ]);
    slot.textContent = "";
    const reasonIn = el("input", { type: "text", value: freeze.reason || "scheduled release freeze", placeholder: "Freeze reason" });
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title" }, el("span", { text: "Production Release Freeze" }), statusPill(freeze.frozen ? "frozen" : "open")),
        el("button", {
          class: `btn btn-sm ${freeze.frozen ? "btn-ok" : "btn-danger"}`,
          type: "button",
          text: freeze.frozen ? "Lift Prod Freeze" : "Enable Prod Freeze",
          onclick: async () => {
            try {
              await apiRequest("PUT", `${scopeBase()}/freeze`, { env: "prod", frozen: !freeze.frozen, reason: reasonIn.value.trim() || "operator freeze" });
              toast(!freeze.frozen ? "Prod release freeze ENABLED" : "Prod release freeze lifted", "warn");
              await refreshCoreData();
              renderView();
            } catch (e) { toast(e.message, "err"); }
          },
        }),
      ),
      el("div", { class: "field" }, el("label", { text: "Freeze Reason" }), reasonIn),
    ));

    const items = appr.items || [];
    const apprCard = el("div", { class: "card" },
      el("div", { class: "card-header" }, el("h3", { class: "card-title", text: `Dual-Approval Order Inbox (${items.length})` })),
    );
    if (!items.length) {
      apprCard.appendChild(el("div", { class: "empty-state", text: "No pending or historical dual-approval requests." }));
    } else {
      apprCard.appendChild(buildTable(["ID", "Kind", "Name", "Size", "EUR/mo", "Requested By", "Status", "Decision"],
        items.map((a) => [
          el("span", { class: "mono", text: a.id }),
          a.kind,
          a.name,
          a.size,
          formatEur(a.monthly_eur),
          a.requested_by,
          statusPill(a.status),
          a.status === "pending" ? el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm btn-ok", type: "button", text: t("approve"), onclick: async () => { try { await apiRequest("POST", `${scopeBase()}/approvals/${encodeURIComponent(a.id)}/approve`, {}); await apiRequest("POST", `${scopeBase()}/reconcile`, {}); toast("Approved & provisioned", "ok"); await refreshCoreData(); renderView(); } catch (e) { toast(e.message, "err"); } } }),
            el("button", { class: "btn btn-sm btn-danger", type: "button", text: t("reject"), onclick: async () => { try { await apiRequest("POST", `${scopeBase()}/approvals/${encodeURIComponent(a.id)}/reject`, { reason: "rejected in console" }); toast("Order rejected", "warn"); await refreshCoreData(); renderView(); } catch (e) { toast(e.message, "err"); } } }),
          ) : (a.approved_by || a.reason || "—"),
        ]),
      ));
    }
    slot.appendChild(apprCard);
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function renderKeys(container) {
  container.appendChild(pageHeader(t("navKeys"), t("keysDesc"), "overview", [
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: "+ Create API Key",
      onclick: () => {
        const nameIn = el("input", { type: "text", placeholder: "ci-deploy-key" });
        const roleSel = el("select", null, ...["viewer", "developer", "agent", "billing", "owner", "admin"].map((r) => el("option", { value: r, text: r })));
        const expIn = el("input", { type: "number", value: "90" });
        const errSlot = el("div");
        openModal("Create Scoped Project API Key", el("div", null,
          errSlot,
          el("div", { class: "callout warn", text: "The plaintext key is shown ONCE and stored only as a SHA-256 hash." }),
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Key Name" }), nameIn),
            el("div", { class: "field" }, el("label", { text: "Role" }), roleSel),
            el("div", { class: "field" }, el("label", { text: "Expires (days)" }), expIn),
          ),
        ), [
          el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
          el("button", {
            class: "btn btn-primary",
            type: "button",
            text: t("create"),
            onclick: async () => {
              errSlot.textContent = "";
              try {
                const res = await apiRequest("POST", `${scopeBase()}/keys`, {
                  name: nameIn.value.trim(),
                  role: roleSel.value,
                  expires_days: Number(expIn.value) || 90,
                });
                const secret = res.plaintext_key || res.key || res.token || JSON.stringify(res);
                openModal("API Key Created — Copy Now (Shown Once)", el("div", null,
                  el("div", { class: "callout ok", text: "Store this key safely in your password manager or CI Vault. It cannot be retrieved again." }),
                  el("pre", { class: "code-box", text: secret }),
                ), [
                  el("button", { class: "btn btn-primary", type: "button", text: t("copy"), onclick: () => copyText(secret) }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: () => { closeModal(); renderView(); } }),
                ]);
              } catch (e) { errSlot.appendChild(renderActionableError(e)); }
            },
          }),
        ]);
      },
    }),
  ]));

  // Active session & optional bearer token override (memory only)
  const tokIn = el("input", { type: "password", value: state.token, placeholder: "Optional swirl_k_* or OIDC JWT override (kept in memory only)" });
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" }, el("h3", { class: "card-title", text: "Current Session & Authentication" })),
    el("div", { class: "form-row" },
      el("div", { class: "field" },
        el("label", { text: "Active Identity (/v1/me)" }),
        el("div", { class: "mono", text: state.me ? `${state.me.actor} · role=${state.me.role} · auth=${state.me.auth_mode} · driver=${state.me.driver}` : "Not authenticated" }),
      ),
      el("div", { class: "field" },
        el("label", { text: "Bearer Token Override (Optional)" }),
        el("div", { style: "display:flex;gap:6px" },
          tokIn,
          el("button", { class: "btn btn-sm", type: "button", text: "Apply", onclick: async () => { state.token = tokIn.value.trim(); await boot(); toast("Session refreshed", "ok"); } }),
        ),
      ),
    ),
  ));

  const liveKeySlot = el("div");
  container.appendChild(liveKeySlot);
  if (state.me && (state.me.live_k8s || state.me.live_vault || state.me.live_keycloak)) {
    Promise.all([
      apiGet("/v1/live/iam/oidc-status").catch(() => ({ available: false, keys: [] })),
      apiGet("/v1/live/vault/db-roles").catch(() => ({ available: false, roles: [] })),
      apiGet("/v1/live/vault/status").catch(() => ({ available: false, vault: {}, eso: {}, externalSecrets: [] })),
      apiGet("/v1/live/certificates").catch(() => ({ available: false, summary: {} })),
    ]).then(([oidc, dbr, vst, certs]) => {
      const hasAny = (oidc && oidc.available) || (dbr && dbr.available) || (vst && vst.available) || (certs && certs.available);
      if (!hasAny) return;
      const jwks = (oidc && oidc.keys) || [];
      const roles = (dbr && dbr.roles) || [];
      const vk = (vst && vst.vault) || {};
      const eso = (vst && vst.eso) || {};
      const esList = (vst && vst.externalSecrets) || [];
      const cm = (certs && certs.summary) || {};
      const vState = vk.sealed === false ? `UNSEALED ${vk.version ? `v${vk.version}` : ""}`.trim() : (vk.sealed === true ? "SEALED" : "Vault KMS");
      liveKeySlot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Platform Cryptographic Identity, Vault KMS & PKI Posture" }),
            el("div", { class: "card-sub", text: `${vState}${vk.runtimeAllocMiB != null ? ` · ${vk.runtimeAllocMiB} MiB heap` : ""} · ESO ${eso.syncCalls24h != null ? `${eso.syncCalls24h} syncs/24h (${eso.syncErrors24h || 0} errors, ${eso.syncSuccessPct ?? 100}%)` : "zero plaintext secret reads"}.` }),
          ),
          el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm", type: "button", text: "Vault DB Access", onclick: () => { state.liveTab = "db-access"; navigate("live-cluster"); } }),
            el("button", { class: "btn btn-sm", type: "button", text: "Live IAM / OIDC", onclick: () => navigate("live-iam") }),
          ),
        ),
        el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
          kpiCard("Vault KMS Core", vState, vk.active ? "Active leader · Audit enabled" : "Check Vault status"),
          kpiCard("Vault ExternalSecrets", `${eso.readyTotal || 0} / ${eso.total || 0}`, eso.syncCalls24h != null ? `${eso.syncCalls24h} syncs/24h · ${eso.syncErrors24h || 0} err` : "Synced via ESO"),
          kpiCard("OIDC JWKS / DB Roles", `${jwks.length} keys · ${roles.length} DB roles`, (oidc && oidc.issuer) ? String(oidc.issuer).replace("https://", "") : "Keycloak + Vault JIT"),
          kpiCard("TLS & K3s PKI Certs", String((cm.httpsTotal || 0) + (cm.k3sTotal || 0)), cm.minHttpsDays != null ? `Earliest cert: ${cm.minHttpsDays}d · ${cm.tls13Count || 0}/${cm.httpsTotal || 0} TLS 1.3` : "Live TLS inventory"),
        ),
        jwks.length ? el("div", { style: "margin-bottom:12px" }, buildTable(["JWKS Key ID (kid)", "Algorithm", "Key Type", "Use"], jwks.map((k) => [
          el("span", { class: "mono", text: String(k.kid || "—").slice(0, 24) }),
          el("span", { class: "pill pill-info", text: k.alg || "—" }),
          el("span", { class: "mono", text: k.kty || "—" }),
          k.use || "—",
        ]))) : null,
        esList.length ? el("div", null,
          el("div", { style: "display:flex;justify-content:space-between;align-items:center;margin-bottom:6px" },
            el("h4", { style: "margin:0", text: `Live ExternalSecrets Vault Sync Matrix (${eso.readyTotal || 0}/${esList.length} Ready)` }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-externalsecrets.csv", ["Namespace", "Name", "Ready", "Reason", "CanForceSync"], esList.map((e) => [e.namespace, e.name, e.ready ? "yes" : "no", e.reason, e.canSync ? "yes" : "no"])),
            }),
          ),
          buildTable(["Namespace", "ExternalSecret", "Status", "Reason", "Action"], esList.map((e) => [
            el("span", { class: "pill pill-muted mono", text: e.namespace }),
            el("strong", { class: "mono", text: e.name }),
            el("span", { class: `pill ${e.ready ? "pill-ok" : "pill-err"}`, text: e.ready ? "SecretSynced" : "Error" }),
            e.reason || "—",
            e.canSync ? el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Force Sync",
              onclick: async () => {
                try {
                  await apiRequest("POST", `/v1/live/externalsecrets/${encodeURIComponent(e.namespace)}/${encodeURIComponent(e.name)}/sync`, {});
                  toast(`Triggered Vault force-sync on ${e.namespace}/${e.name}`, "ok");
                } catch (err) { toast(err.message, "err"); }
              },
            }) : el("span", { class: "card-sub", text: "Infra protected" }),
          ])),
        ) : null,
      ));
    });
  }

  const slot = el("div", { class: "card", text: t("loading") });
  container.appendChild(slot);
  try {
    const data = await apiGet(`${scopeBase()}/keys`);
    const items = data.items || [];
    slot.textContent = "";
    if (!items.length) {
      slot.appendChild(el("div", { class: "empty-state", text: "No project API keys created yet." }));
      return;
    }
    slot.appendChild(buildTable(["Name", "Prefix", "Role", "Expires", "Status", "Action"],
      items.map((k) => [
        el("strong", { text: k.name }),
        el("span", { class: "mono", text: k.key_prefix }),
        el("span", { class: "pill pill-info", text: k.role }),
        k.expires_at,
        statusPill(k.revoked_at ? "revoked" : "active"),
        !k.revoked_at ? el("button", {
          class: "btn btn-sm btn-danger",
          type: "button",
          text: t("revoke"),
          onclick: async () => {
            try { await apiRequest("DELETE", `${scopeBase()}/keys/${encodeURIComponent(k.id)}`); toast(`Revoked ${k.name}`, "warn"); renderView(); }
            catch (e) { toast(e.message, "err"); }
          },
        }) : "—",
      ]),
    ));
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }

  // Personal OpenSSH Public Keys Card
  const sshSlot = el("div", { class: "card", text: t("loading") });
  container.appendChild(sshSlot);
  try {
    const sshData = await apiGet("/me/ssh-keys").catch(() => ({ items: [] }));
    const sshKeys = sshData.items || [];
    sshSlot.textContent = "";
    const sshErr = el("div");
    const sshNameIn = el("input", { type: "text", placeholder: "e.g. laptop-ed25519" });
    const sshPubIn = el("input", { type: "text", placeholder: "ssh-ed25519 AAAA... user@host" });
    sshSlot.appendChild(el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: `Personal OpenSSH Public Keys (${sshKeys.length})` }),
      el("span", { class: "pill pill-ok", text: "ssh_pwauth: false Enforced on VMs" }),
    ));
    sshSlot.appendChild(sshErr);
    sshSlot.appendChild(el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Key Label" }), sshNameIn),
      el("div", { class: "field" }, el("label", { text: "OpenSSH Public Key" }), sshPubIn),
      el("div", { class: "field", style: "justify-content:flex-end" },
        el("button", {
          class: "btn btn-primary",
          type: "button",
          text: "+ Add SSH Key",
          onclick: async () => {
            sshErr.textContent = "";
            try {
              await apiRequest("POST", "/me/ssh-keys", { name: sshNameIn.value.trim(), public_key: sshPubIn.value.trim() });
              toast(`Added SSH key ${sshNameIn.value.trim()}`, "ok");
              renderView();
            } catch (e) { sshErr.appendChild(renderActionableError(e)); }
          },
        }),
      ),
    ));
    if (sshKeys.length) {
      sshSlot.appendChild(buildTable(["Name", "SHA-256 Fingerprint", "Added", "Action"],
        sshKeys.map((k) => [
          el("strong", { text: k.name }),
          el("span", { class: "mono", text: k.fingerprint }),
          formatDate(k.created_at),
          el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: t("delete"),
            onclick: async () => {
              try { await apiRequest("DELETE", `/me/ssh-keys/${encodeURIComponent(k.id)}`); toast(`Deleted SSH key ${k.name}`, "warn"); renderView(); }
              catch (e) { toast(e.message, "err"); }
            },
          }),
        ])));
    } else {
      sshSlot.appendChild(el("div", { class: "card-sub", text: "No personal SSH keys registered yet." }));
    }
  } catch (err) { sshSlot.textContent = ""; sshSlot.appendChild(renderActionableError(err)); }

  // Working-Day (<=8h) OpenSSH CA Short-Lived Certificate Validator
  const caPrinIn = el("input", { type: "text", value: "ubuntu" });
  const caTtlIn = el("input", { type: "number", value: "28800", min: "60", max: "28800" });
  const caOut = el("div");
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Working-Day (<=8h) OpenSSH CA Certificate Request (Vault SSH Signer)" }),
      el("span", { class: "pill pill-ok", text: "Zero Standing Root Keys · 8h Max TTL" }),
    ),
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Linux Principals (comma-separated)" }), caPrinIn),
      el("div", { class: "field" }, el("label", { text: "TTL Seconds (60..28800)" }), caTtlIn),
      el("div", { class: "field", style: "justify-content:flex-end" },
        el("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: "Validate & Generate Vault Sign CLI",
          onclick: async () => {
            caOut.textContent = "";
            try {
              const r = await apiRequest("POST", "/me/ssh-ca/validate", {
                principals: caPrinIn.value.split(",").map((s) => s.trim()).filter(Boolean),
                ttl_seconds: Number(caTtlIn.value) || 28800,
              });
              caOut.appendChild(el("div", { style: "margin-top:10px" },
                el("div", { class: "page-actions", style: "margin-bottom:6px" },
                  el("span", { class: "pill pill-ok", text: `Key ID: ${r.request.key_id}` }),
                  el("button", { class: "btn btn-sm", type: "button", text: "Copy Vault CLI", onclick: () => copyText(r.vault_cli, "Vault SSH CA CLI") }),
                ),
                el("pre", { class: "code-box", text: r.vault_cli }),
              ));
            } catch (e) { caOut.appendChild(renderActionableError(e)); }
          },
        }),
      ),
    ),
    caOut,
  ));
}

async function renderAudit(container) {
  const mode = state.auditMode || (state.auditOnlyAgents ? "agents" : "live");
  container.appendChild(pageHeader(t("navAudit"), t("auditDesc"), "transparency", [
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Activity Analytics",
      onclick: async () => {
        const aSlot = el("div", { class: "card-sub", text: "Aggregating platform audit activity by actor and action…" });
        openModal("Live Platform Audit Activity Digest", aSlot, [
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        try {
          const res = await apiGet("/v1/live/audit/summary");
          const smA = res.summary || {};
          aSlot.textContent = "";
          aSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Events Analyzed", String(smA.eventsAnalyzed || 0), `Scope: ${res.scope || "self"}`),
            kpiCard("Allowed / Denied", `${smA.allowedCount || 0} / ${smA.deniedCount || 0}`, `${smA.distinctActors || 0} actors · ${smA.distinctActions || 0} actions`),
          ));
          if ((res.topActors || []).length) {
            aSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: "Top Actors" }));
            aSlot.appendChild(buildTable(["Actor", "Role", "Total", "Allowed", "Denied"], res.topActors.map((a) => [
              el("strong", { class: "mono", text: a.actor }),
              el("span", { class: "pill pill-muted", text: a.role }),
              String(a.total),
              String(a.allowed),
              el("span", { class: `pill ${a.denied > 0 ? "pill-warn" : "pill-ok"} mono`, text: String(a.denied) }),
            ])));
          }
          if ((res.topActions || []).length) {
            aSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:12px 0 6px", text: "Top Actions" }));
            aSlot.appendChild(buildTable(["Action", "Count"], res.topActions.map((x) => [el("span", { class: "mono", text: x.action }), String(x.count)])));
          }
        } catch (e) {
          aSlot.textContent = "";
          aSlot.appendChild(renderActionableError(e));
        }
      },
    }),
    el("button", {
      class: `filter-pill${mode === "live" ? " active" : ""}`,
      type: "button",
      text: "Live Platform & Cluster Ops",
      onclick: () => { state.auditMode = "live"; state.auditOnlyAgents = false; renderView(); },
    }),
    el("button", {
      class: `filter-pill${mode === "project" ? " active" : ""}`,
      type: "button",
      text: "Project Events",
      onclick: () => { state.auditMode = "project"; state.auditOnlyAgents = false; renderView(); },
    }),
    el("button", {
      class: `filter-pill${mode === "agents" ? " active" : ""}`,
      type: "button",
      text: "AI Agents Only (role=agent)",
      onclick: () => { state.auditMode = "agents"; state.auditOnlyAgents = true; renderView(); },
    }),
  ]));
  const slot = el("div", { class: "card", text: t("loading") });
  container.appendChild(slot);
  try {
    const url = mode === "live"
      ? "/v1/live/audit?limit=150"
      : (mode === "agents"
        ? ((state.me && state.me.live_k8s) ? "/v1/live/audit?limit=150&role=agent" : `${scopeBase()}/events?role=agent`)
        : `${scopeBase()}/events?limit=100`);
    const data = await apiGet(url);
    const items = data.items || [];
    slot.textContent = "";
    const qIn = el("input", { type: "search", placeholder: "Filter actor, action, resource…", style: "max-width:240px" });
    const actCategories = Array.from(new Set(items.map((e) => String(e.action || "").split(".").slice(0, 2).join(".")).filter(Boolean))).sort();
    const catSel = el("select", { style: "max-width:180px" },
      el("option", { value: "", text: `All actions (${actCategories.length})` }),
      ...actCategories.map((c) => el("option", { value: c, text: c })),
    );
    let resFilter = "all";
    const resPills = el("div", { class: "filter-pills" });
    const tblSlot = el("div");
    let visibleRows = items;
    const allowedCnt = items.filter((e) => String(e.result || "").toLowerCase() === "allowed").length;
    const deniedCnt = items.filter((e) => String(e.result || "").toLowerCase() !== "allowed").length;
    const uniqActors = new Set(items.map((e) => e.actor).filter(Boolean)).size;

    function openAuditDetailModal(ev) {
      const pre = el("pre", { class: "code-box", style: "max-height:55vh;overflow:auto;font-size:11.5px", text: JSON.stringify(ev, null, 2) });
      openModal(`Audit Event — ${ev.action || "event"}`, el("div", null,
        el("div", { class: "card-sub", style: "margin-bottom:8px", text: `${formatDate(ev.timestamp)} · Actor: ${ev.actor} (${ev.role}) · Result: ${ev.result}` }),
        pre,
      ), [
        el("button", { class: "btn btn-sm", type: "button", text: "Copy JSON", onclick: () => copyText(JSON.stringify(ev, null, 2)) }),
        el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
      ]);
    }

    function paintAudit() {
      const q = qIn.value.trim().toLowerCase();
      const cf = catSel.value;
      visibleRows = items.filter((e) => {
        if (resFilter === "allowed" && String(e.result || "").toLowerCase() !== "allowed") return false;
        if (resFilter === "denied" && String(e.result || "").toLowerCase() === "allowed") return false;
        if (cf && !String(e.action || "").startsWith(cf)) return false;
        if (q && !`${e.actor} ${e.role} ${e.action} ${e.org_id || ""} ${e.project_id || ""} ${e.resource_id || ""} ${e.reason || ""}`.toLowerCase().includes(q)) return false;
        return true;
      });
      resPills.textContent = "";
      for (const [fid, flbl] of [["all", `All (${items.length})`], ["allowed", `Allowed (${allowedCnt})`], ["denied", `Denied (${deniedCnt})`]]) {
        resPills.appendChild(el("button", {
          class: `filter-pill${resFilter === fid ? " active" : ""}`,
          type: "button",
          text: flbl,
          onclick: () => { resFilter = fid; paintAudit(); },
        }));
      }
      tblSlot.textContent = "";
      if (!visibleRows.length) {
        tblSlot.appendChild(el("div", { class: "empty-state", text: mode === "agents" ? "No AI agent actions recorded yet." : "No matching audit events." }));
        return;
      }
      tblSlot.appendChild(buildTable(["Timestamp", "Actor", "Role", "Action", "Scope / Resource", "Result", "Reason", "Detail"],
        visibleRows.map((e) => [
          formatDate(e.timestamp),
          el("strong", { text: e.actor }),
          el("span", { class: "pill pill-info", text: e.role }),
          el("span", { class: "mono", text: e.action }),
          el("span", { class: "mono", text: e.resource_id || `${e.org_id || ""}/${e.project_id || ""}` || "—" }),
          statusPill(e.result),
          e.reason || "—",
          el("button", { class: "btn btn-sm", type: "button", text: "JSON", onclick: () => openAuditDetailModal(e) }),
        ])));
    }
    qIn.addEventListener("input", paintAudit);
    catSel.addEventListener("change", paintAudit);
    paintAudit();
    slot.appendChild(el("div", { class: "card-header" },
      el("div", null,
        el("h3", { class: "card-title", text: `Append-Only Audit Log (${items.length} events · scope: ${data.scope || mode})` }),
        el("div", { class: "card-sub", text: "Every live K8s mutation, audited pod exec, Vault DB credential grant, IAM change, and MCP agent call is immutably recorded." }),
      ),
      el("div", { class: "page-actions" },
        el("button", { class: "btn btn-sm", type: "button", text: "Export JSON", onclick: () => downloadFile(`swirl-audit-${mode}.json`, JSON.stringify(visibleRows, null, 2), "application/json") }),
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Export CSV",
          onclick: () => downloadCsv(`swirl-audit-${mode}.csv`, ["Timestamp", "Actor", "Role", "Action", "Resource", "Result", "Reason"], visibleRows.map((e) => [e.timestamp, e.actor, e.role, e.action, e.resource_id || `${e.org_id || ""}/${e.project_id || ""}`, e.result, e.reason || ""])),
        }),
      ),
    ));
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Events Loaded", String(items.length), `Scope: ${data.scope || mode}`),
      kpiCard("Allowed", String(allowedCnt), `${items.length ? Math.round((allowedCnt / items.length) * 100) : 100}% authorized`),
      kpiCard("Denied / Refused", String(deniedCnt), "RBAC & safety guardrails"),
      kpiCard("Distinct Actors", String(uniqActors), `${actCategories.length} action categories`),
    ));
    slot.appendChild(el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px" }, resPills, catSel, qIn));
    slot.appendChild(tblSlot);
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function renderTransparency(container) {
  container.appendChild(pageHeader(t("navTransparency"), t("transparencyDesc"), "transparency", []));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [doc, maint, liveAud] = await Promise.all([
      apiGet(`/orgs/${encodeURIComponent(state.org)}/transparency-log`),
      apiGet("/v1/live/host/maintenance").catch(() => ({ available: false, backups: {} })),
      apiGet("/v1/live/audit?limit=100").catch(() => ({ items: [] })),
    ]);
    const entries = doc.entries || [];
    const bk = (maint && maint.backups) || {};
    const liveOps = (liveAud && liveAud.items) || [];
    slot.textContent = "";
    if (maint && maint.available) {
      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Daily Audit Log Seal", bk.auditSealAgeHours != null ? `${bk.auditSealAgeHours}h ago` : "—", bk.auditSealDayDocuments != null ? `${bk.auditSealDayDocuments} sealed docs` : "SHA-256 hash chain"),
        kpiCard("Weekly Evidence Pack", bk.evidencePackAgeDays != null ? `${bk.evidencePackAgeDays}d ago` : "—", formatDate(bk.evidencePackLastSuccessAt)),
        kpiCard("Live Audited Actions", String(liveOps.length), "Recorded in SQLite ledger"),
        kpiCard("Org Hash Chain", doc.chain_valid !== false ? "VERIFIED" : "BROKEN", `${entries.length} org entries`),
      ));
    }
    if (liveOps.length) {
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Platform Operator Action Ledger (${liveOps.length} recent)` }),
            el("div", { class: "card-sub", text: "Immutable record of every authenticated live cluster, GitOps, Vault, IAM, and ConfigMap action." }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-transparency-live-actions.csv", ["Timestamp", "Actor", "Role", "Action", "Resource", "Result", "Reason"], liveOps.map((a) => [a.timestamp, a.actor, a.role, a.action, a.resource_id, a.result, a.reason])),
          }),
        ),
        buildTable(["Timestamp", "Actor", "Role", "Action", "Target", "Result", "Detail"], liveOps.slice(0, 35).map((a) => [
          formatDate(a.timestamp),
          el("span", { class: "mono", text: a.actor || "—" }),
          el("span", { class: "pill pill-muted", text: a.role || "—" }),
          el("span", { class: "mono", text: a.action || "—" }),
          el("span", { class: "mono", text: a.resource_id || "—" }),
          el("span", { class: `pill ${a.result === "allowed" ? "pill-ok" : "pill-err"}`, text: a.result || "—" }),
          a.reason || "—",
        ])),
      ));
    }
    const orgCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Organization Cryptographic Transparency Log (${state.org})` }),
      ),
      el("div", { class: "callout ok", text: `Hash-chain status: ${doc.chain_valid !== false ? "VERIFIED" : "BROKEN"} · Entries: ${entries.length} · Org: ${state.org}` }),
    );
    if (!entries.length) {
      orgCard.appendChild(el("div", { class: "card-sub", style: "margin-top:8px", text: "Zero break-glass organization interventions recorded on this tenant." }));
    } else {
      orgCard.appendChild(buildTable(["Seq", "Timestamp", "Operator", "Action", "Target", "Ticket / Reason", "Hash"],
        entries.map((e) => [e.seq, e.timestamp, e.operator, e.action, e.target_resource, e.reason_or_ticket, el("span", { class: "mono", text: String(e.entry_hash || "").slice(0, 14) })])));
    }
    slot.appendChild(orgCard);
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

function renderRegions(container) {
  container.appendChild(pageHeader(t("navRegions"), t("regionsDesc"), "overview", []));
  const liveRegSlot = el("div");
  container.appendChild(liveRegSlot);
  Promise.all([
    apiGet("/v1/live/cluster/summary").catch(() => ({ available: false, nodes: [] })),
    apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false, finopsComparison: {} })),
    apiGet("/v1/live/capacity").catch(() => ({ available: false, totals: {} })),
  ]).then(([sum, post, cap]) => {
    if (!sum || !sum.available || !(sum.nodes || []).length) return;
    const fc = (post && post.finopsComparison) || {};
    const ct = (cap && cap.totals) || {};
    liveRegSlot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Live Sovereign Bare-Metal Cluster Footprint (${sum.nodes.length} Active Node${sum.nodes.length === 1 ? "" : "s"})` }),
          el("div", { class: "card-sub", text: `Nodes: ${sum.nodes.map((n) => `${n.name} (${n.kubeletVersion})`).join(", ")} · EU Jurisdiction · Zero US-cloud control-plane dependency.` }),
        ),
        el("span", { class: "pill pill-ok", text: `Headroom: ${ct.headroomStatus || "healthy"}` }),
      ),
      el("div", { class: "kpi-grid" },
        kpiCard("Active Compute", `${ct.requestedCpuCores ?? "—"} / ${ct.allocatableCpuCores ?? "—"} CPU`, `${ct.requestedMemoryGiB ?? "—"} / ${ct.allocatableMemoryGiB ?? "—"} GiB RAM`),
        kpiCard("Grid Carbon Intensity", fc.gridCarbonGco2PerKwh != null ? `${Math.round(fc.gridCarbonGco2PerKwh)} gCO2/kWh` : "—", fc.gridCarbonSource || "EU low-carbon grid"),
        kpiCard("AWS eu-west-3 Equiv.", fc.awsEuWest3CapacityEur != null ? `${fc.awsEuWest3CapacityEur} EUR/mo` : "—", fc.awsEuWest3AllocatedEur != null ? `Allocated equiv: ${fc.awsEuWest3AllocatedEur} EUR/mo` : "Hyperscaler benchmark"),
        kpiCard("Active Pods", `${ct.activePods ?? "—"} / ${ct.allocatablePods ?? "—"}`, `${ct.podUsagePct ?? "—"}% of cluster slots`),
      ),
    ));
  }).catch(() => {});
  const grid = el("div", { class: "grid-3" }, Object.entries(state.regions).map(([rid, r]) =>
    el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: rid }),
        el("span", { class: `pill ${r.secnumcloud_qualified ? "pill-ok" : "pill-info"}`, text: r.secnumcloud_qualified ? "SecNumCloud Partner" : "EU Sovereign" }),
      ),
      el("div", { style: "font-weight:600;margin-bottom:4px", text: `${r.name} (${r.country})` }),
      el("div", { class: "card-sub", text: `Zones: ${(r.zones || ["a"]).join(", ")} · Jurisdiction: European Union` }),
    )
  ));
  container.appendChild(grid);
}

function renderRecycleBin(container) {
  container.appendChild(pageHeader(t("navRecycle"), t("recycleDesc"), "resources", []));
  const card = el("div", { class: "card" });
  if (!state.deletedResources.length) {
    card.appendChild(el("div", { class: "empty-state", text: "Recycle Bin is empty. Soft-deleted resources appear here for 7 days before permanent purge." }));
  } else {
    card.appendChild(buildTable(["Name", "ID", "Kind", "Size", "Deleted At", "Purge After", "Action"],
      state.deletedResources.map((r) => [
        el("strong", { text: r.name }),
        el("span", { class: "mono", text: r.id }),
        r.kind,
        r.size,
        r.deleted_at,
        r.purge_after,
        el("button", {
          class: "btn btn-sm btn-ok",
          type: "button",
          text: t("restore"),
          onclick: async () => {
            try {
              await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(r.id)}/restore`, {});
              await apiRequest("POST", `${scopeBase()}/reconcile`, {});
              toast(`Restored ${r.name} from Recycle Bin`, "ok");
              await refreshCoreData();
              renderView();
            } catch (e) { toast(e.message, "err"); }
          },
        }),
      ]),
    ));
  }
  container.appendChild(card);
}

function renderInlineMarkdown(text) {
  const frag = document.createDocumentFragment();
  const parts = String(text || "").split(/(`[^`]+`)/g);
  parts.forEach((p) => {
    if (p.startsWith("`") && p.endsWith("`") && p.length > 2) {
      frag.appendChild(el("code", { class: "inline-code", text: p.slice(1, -1) }));
    } else if (p) {
      frag.appendChild(document.createTextNode(p.replace(/\*\*([^*]+)\*\*/g, "$1")));
    }
  });
  return frag;
}

function renderSafeMarkdown(md) {
  const wrap = el("div", { class: "docs-article" });
  const lines = String(md || "").split("\n");
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line.startsWith("```")) {
      const buf = [];
      i += 1;
      while (i < lines.length && !lines[i].startsWith("```")) {
        buf.push(lines[i]);
        i += 1;
      }
      const codeTxt = buf.join("\n");
      wrap.appendChild(el("div", { class: "code-header" },
        el("span", { class: "mono", style: "color:var(--muted)", text: "snippet" }),
        el("button", { class: "btn btn-sm", type: "button", text: t("copy"), onclick: () => copyText(codeTxt) }),
      ));
      wrap.appendChild(el("pre", { class: "code-box", text: codeTxt }));
      i += 1;
      continue;
    }
    if (line.startsWith("### ")) {
      wrap.appendChild(el("h3", { text: line.slice(4) }));
      i += 1;
      continue;
    }
    if (line.startsWith("## ")) {
      const heading = line.slice(3).trim();
      const slug = "doc-h-" + heading.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
      wrap.appendChild(el("h2", { id: slug, text: heading }));
      i += 1;
      continue;
    }
    if (line.startsWith("| ") && i + 1 < lines.length && lines[i + 1].startsWith("| ---")) {
      const headers = line.split("|").slice(1, -1).map((s) => s.trim());
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].startsWith("|")) {
        rows.push(lines[i].split("|").slice(1, -1).map((s) => renderInlineMarkdown(s.trim())));
        i += 1;
      }
      wrap.appendChild(buildTable(headers, rows));
      continue;
    }
    if (line.startsWith("- ") || line.startsWith("* ")) {
      const ul = el("ul");
      while (i < lines.length && (lines[i].startsWith("- ") || lines[i].startsWith("* "))) {
        ul.appendChild(el("li", null, renderInlineMarkdown(lines[i].slice(2))));
        i += 1;
      }
      wrap.appendChild(ul);
      continue;
    }
    if (line.trim()) {
      const p = el("p");
      p.appendChild(renderInlineMarkdown(line));
      wrap.appendChild(p);
    }
    i += 1;
  }
  return wrap;
}

async function openDocArticle(articleId) {
  state.docsActiveId = articleId;
  state.view = "docs";
  try {
    const res = await apiGet(`/docs/${articleId}`);
    state.docsActiveArticle = res.article;
  } catch (e) {
    state.docsActiveArticle = { title: "Error", description: e.message, body: "" };
  }
  renderView();
}

async function renderDocs(container) {
  container.appendChild(pageHeader(t("navDocs"), t("docsDesc"), "overview", []));
  if (!state.docsArticles.length) {
    const d = await apiGet("/docs").catch(() => ({ sections: [], articles: [] }));
    state.docsSections = d.sections || [];
    state.docsArticles = d.articles || [];
  }

  const searchIn = el("input", { class: "search-input", type: "text", value: state.docsQuery, placeholder: "Search all 26 help pages..." });
  searchIn.addEventListener("input", async () => {
    state.docsQuery = searchIn.value;
    const q = state.docsQuery.trim();
    const res = await apiGet(`/docs?q=${encodeURIComponent(q)}&section=${encodeURIComponent(state.docsSection)}`).catch(() => ({ articles: [] }));
    state.docsArticles = res.articles || [];
    renderView();
  });

  const secPills = el("div", { class: "filter-pills" },
    el("button", {
      class: `filter-pill${!state.docsSection ? " active" : ""}`,
      type: "button",
      text: "All Sections",
      onclick: async () => {
        state.docsSection = "";
        const res = await apiGet(`/docs?q=${encodeURIComponent(state.docsQuery)}`).catch(() => ({ articles: [] }));
        state.docsArticles = res.articles || [];
        renderView();
      },
    }),
    ...state.docsSections.map((s) => el("button", {
      class: `filter-pill${state.docsSection === s.id ? " active" : ""}`,
      type: "button",
      text: `${s.title} (${s.count})`,
      onclick: async () => {
        state.docsSection = s.id;
        const res = await apiGet(`/docs?q=${encodeURIComponent(state.docsQuery)}&section=${encodeURIComponent(s.id)}`).catch(() => ({ articles: [] }));
        state.docsArticles = res.articles || [];
        renderView();
      },
    })),
  );
  container.appendChild(el("div", { class: "toolbar" }, secPills, searchIn));

  const listCard = el("div", { class: "card" },
    el("div", { class: "card-title", style: "margin-bottom:10px", text: `Articles (${state.docsArticles.length})` }),
    el("div", { class: "docs-list" }, state.docsArticles.map((a) =>
      el("button", {
        class: `nav-item${state.docsActiveId === a.id ? " active" : ""}`,
        type: "button",
        onclick: () => openDocArticle(a.id),
      }, el("div", null,
        el("div", { style: "font-weight:600", text: a.title }),
        el("div", { class: "mono", style: "font-size:11px;color:var(--muted)", text: a.section }),
      ))
    )),
  );

  const readerCard = el("div", { class: "card" });
  if (!state.docsActiveArticle && state.docsArticles.length) {
    openDocArticle(state.docsArticles[0].id);
    return;
  }
  if (state.docsActiveArticle) {
    const art = state.docsActiveArticle;
    const headings = String(art.body || "").split("\n").filter((l) => l.startsWith("## ")).map((l) => l.slice(3).trim());
    readerCard.appendChild(el("div", { class: "card-header" },
      el("div", null,
        el("h2", { style: "margin:0;font-size:20px", text: art.title }),
        el("div", { class: "card-sub", text: art.description || "" }),
      ),
      el("div", { class: "page-actions" },
        art.updated ? el("span", { class: "pill pill-info", text: `Updated ${art.updated}` }) : null,
        el("button", { class: "btn btn-sm", type: "button", text: "Copy Markdown", onclick: () => copyText(`# ${art.title}\n\n${art.body || ""}`, "Article Markdown") }),
      ),
    ));
    if (headings.length > 1) {
      readerCard.appendChild(el("div", { class: "filter-pills", style: "margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid var(--border)" },
        el("span", { class: "card-sub", style: "margin-right:4px;align-self:center", text: "On this page:" }),
        ...headings.map((h) => el("button", {
          class: "filter-pill",
          type: "button",
          text: h,
          onclick: () => {
            const slug = "doc-h-" + h.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
            const node = document.getElementById(slug);
            if (node && typeof node.scrollIntoView === "function") node.scrollIntoView({ behavior: "smooth", block: "start" });
          },
        })),
      ));
    }
    readerCard.appendChild(renderSafeMarkdown(art.body));
  } else {
    readerCard.appendChild(el("div", { class: "empty-state", text: "Select an article from the left to read." }));
  }

  container.appendChild(el("div", { class: "docs-layout" }, listCard, readerCard));
}

async function renderAppsMarketplace(container) {
  container.appendChild(pageHeader(t("navApps"), t("appsDesc"), "resources", []));
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Import Existing App (Docker Compose / Heroku Procfile / app.json -> swirl-app.yaml)" }),
      el("span", { class: "pill pill-info", text: "Auto-Maps Add-Ons & Vault Secrets" }),
    ),
    (() => {
      const wrap = el("div");
      const fmtSel = el("select", null,
        el("option", { value: "compose", text: "docker-compose.yml" }),
        el("option", { value: "procfile", text: "Heroku / Scalingo Procfile" }),
        el("option", { value: "app-json", text: "Heroku app.json" }),
      );
      const nameIn = el("input", { type: "text", value: "migrated-shop" });
      const srcIn = el("textarea", { rows: "5" });
      srcIn.value = "services:\n  web:\n    image: node:24\n    ports: ['3000:3000']\n    environment:\n      - DATABASE_URL=postgres://...\n      - STRIPE_API_KEY=...\n  db:\n    image: postgres:17\n  cache:\n    image: valkey/valkey:8\n";
      const out = el("div");
      wrap.appendChild(el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Source Format" }), fmtSel),
        el("div", { class: "field" }, el("label", { text: "Target App Name" }), nameIn),
      ));
      wrap.appendChild(el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "Paste Source Manifest" }), srcIn));
      wrap.appendChild(el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Convert to swirl-app.yaml & Vault Secret Checklist",
        onclick: async () => {
          out.textContent = "";
          try {
            const r = await apiRequest("POST", "/apps/import", { format: fmtSel.value, name: nameIn.value.trim(), content: srcIn.value });
            out.appendChild(el("div", { style: "margin-top:10px" },
              el("div", { class: "page-actions", style: "margin-bottom:8px" },
                el("span", { class: "pill pill-ok", text: `Add-ons: ${(r.mapped_addons || []).join(", ") || "none"}` }),
                el("span", { class: "pill pill-warn", text: `Vault secrets: ${(r.vault_secret_keys || []).join(", ") || "none"}` }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy swirl-app.yaml", onclick: () => copyText(r.swirl_app_yaml, "swirl-app.yaml") }),
              ),
              el("pre", { class: "code-box", text: r.swirl_app_yaml }),
            ));
            toast("Converted manifest to swirl-app.yaml", "ok");
          } catch (e) { out.appendChild(renderActionableError(e)); }
        },
      }));
      wrap.appendChild(out);
      return wrap;
    })(),
  ));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [rtData, addonData, mktData, modData, modLive, depData, prvData] = await Promise.all([
      apiGet("/catalog/runtimes"),
      apiGet("/catalog/addons"),
      apiGet("/catalog/marketplace-apps").catch(() => ({ apps: [] })),
      apiGet("/catalog/modules").catch(() => ({ modules: [], summary: {} })),
      (state.me && state.me.live_k8s) ? apiGet("/v1/live/catalog/status").catch(() => ({ statuses: {} })) : Promise.resolve({ statuses: {} }),
      apiGet(`${scopeBase()}/deployments`).catch(() => ({ items: [] })),
      apiGet(`${scopeBase()}/previews`).catch(() => ({ items: [] })),
    ]);
    slot.textContent = "";
    const runtimes = rtData.runtimes || {};
    const rtKeys = Object.keys(runtimes);

    // Part 1: One-click <30-line swirl-app.yaml Contract Studio
    const appNameIn = el("input", { type: "text", value: "orders-api", placeholder: "my-service" });
    const repoIn = el("input", { type: "text", value: "https://gitlab.example.com/team/orders-api.git" });
    const rtSel = el("select", null, ...rtKeys.map((k) => el("option", { value: k, text: `${k} (${runtimes[k].buildpack || "buildpack"})` })));
    const verSel = el("select");
    const portIn = el("input", { type: "number", value: "8080" });
    const healthIn = el("input", { type: "text", value: "/healthz" });
    const addonChecks = {};
    ["postgres", "valkey", "s3", "keycloak-sso"].forEach((a) => {
      addonChecks[a] = el("input", { type: "checkbox", checked: a === "postgres" || a === "keycloak-sso" });
    });

    function syncRuntimeVersions() {
      const rt = runtimes[rtSel.value] || {};
      verSel.textContent = "";
      Object.entries(rt.versions || {}).forEach(([v, meta]) => {
        const opt = el("option", { value: v, text: `${v} (EOL ${meta.eolDate || "n/a"})` });
        if (v === String(rt.defaultVersion)) opt.selected = true;
        verSel.appendChild(opt);
      });
      if (rt.defaultPort) portIn.value = String(rt.defaultPort);
      if (rt.defaultHealthPath) healthIn.value = String(rt.defaultHealthPath);
    }
    rtSel.addEventListener("change", syncRuntimeVersions);
    syncRuntimeVersions();

    const previewSlot = el("div");
    const studioCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "One-Click Application Contract Builder (swirl-app.yaml)" }),
          el("div", { class: "card-sub", text: "Zero-Dockerfile PaaS: pick one of the 9 supported runtimes with live EOL checks and generate your declarative contract + CI include." }),
        ),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Application Slug" }), appNameIn),
        el("div", { class: "field" }, el("label", { text: "Git Repository URL" }), repoIn),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Runtime" }), rtSel),
        el("div", { class: "field" }, el("label", { text: "Version (EOL checked)" }), verSel),
        el("div", { class: "field" }, el("label", { text: "HTTP Port" }), portIn),
        el("div", { class: "field" }, el("label", { text: "Health Path" }), healthIn),
      ),
      el("div", { class: "check-row", style: "margin-bottom:12px" },
        el("span", { style: "font-size:12px;font-weight:600;color:var(--text-soft)", text: "Attach Add-Ons:" }),
        ...Object.entries(addonChecks).map(([k, cb]) => el("label", { style: "display:inline-flex;align-items:center;gap:5px;font-size:13px;cursor:pointer" }, cb, k)),
      ),
      el("div", { class: "page-actions" },
        el("button", {
          class: "btn btn-primary",
          type: "button",
          text: "Generate swirl-app.yaml & CI Include",
          onclick: async () => {
            previewSlot.textContent = "";
            try {
              const selectedAddons = Object.entries(addonChecks).filter(([, cb]) => cb.checked).map(([k]) => k);
              const res = await apiRequest("POST", "/apps/preview-contract", {
                name: appNameIn.value.trim(),
                repository: repoIn.value.trim(),
                runtime: rtSel.value,
                version: verSel.value,
                port: Number(portIn.value),
                health_path: healthIn.value.trim(),
                addons: selectedAddons,
              });
              previewSlot.appendChild(el("div", { class: `callout ${res.eol_status === "eol" ? "err" : "ok"}`, style: "margin-top:12px" },
                el("div", { class: "callout-title", text: res.eol_status === "eol" ? `EOL Runtime Blocked (${res.runtime}:${res.version} expired ${res.eol_date})` : `Supported Runtime (${res.runtime}:${res.version} — EOL ${res.eol_date || "rolling"})` }),
              ));
              if (state.me && state.me.live_gitlab) {
                const glProjSel = el("select", { style: "max-width:300px" }, el("option", { value: "", text: "Loading GitLab projects…" }));
                apiGet("/v1/live/gitlab/projects").then((gp) => {
                  glProjSel.textContent = "";
                  (gp.projects || []).forEach((p) => glProjSel.appendChild(el("option", { value: String(p.id), text: p.pathWithNamespace })));
                }).catch(() => {});
                previewSlot.appendChild(el("div", { class: "toolbar", style: "margin:10px 0;padding:10px;border:1px solid var(--border);border-radius:10px" },
                  el("div", null, el("strong", { text: "Live GitLab Onboarding MR" }), el("div", { class: "card-sub", text: "Creates a console/onboard-* branch and opens a real Merge Request with swirl-app.yaml & .gitlab-ci.yml." })),
                  el("div", { class: "check-row" },
                    glProjSel,
                    el("button", {
                      class: "btn btn-sm btn-primary",
                      type: "button",
                      text: "Open GitLab MR",
                      onclick: async () => {
                        try {
                          const mr = await apiRequest("POST", "/v1/live/gitlab/onboard-mr", {
                            project: glProjSel.value,
                            app_name: appNameIn.value.trim(),
                            swirl_app_yaml: res.swirl_app_yaml,
                            gitlab_ci_yaml: res.gitlab_ci_yaml,
                          });
                          toast(`Opened GitLab MR !${mr.iid} (${mr.sourceBranch})`, "ok");
                          openModal(`GitLab Onboarding MR !${mr.iid} Opened`, el("div", null,
                            el("div", { class: "callout ok", text: `Branch ${mr.sourceBranch} committed (${mr.commitSha}) -> targeting ${mr.targetBranch}.` }),
                            el("pre", { class: "code-box", text: mr.webUrl }),
                          ), [
                            el("button", { class: "btn btn-sm", type: "button", text: "Copy MR URL", onclick: () => copyText(mr.webUrl, "MR URL") }),
                            el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                          ]);
                        } catch (e) { toast(e.message, "err"); }
                      },
                    }),
                  ),
                ));
              }
              previewSlot.appendChild(el("div", { class: "grid-2" },
                el("div", null,
                  el("div", { class: "code-header" }, el("strong", { text: "swirl-app.yaml" }), el("button", { class: "btn btn-sm", type: "button", text: t("copy"), onclick: () => copyText(res.swirl_app_yaml) })),
                  el("pre", { class: "code-box", text: res.swirl_app_yaml }),
                ),
                el("div", null,
                  el("div", { class: "code-header" }, el("strong", { text: ".gitlab-ci.yml" }), el("button", { class: "btn btn-sm", type: "button", text: t("copy"), onclick: () => copyText(res.gitlab_ci_yaml) })),
                  el("pre", { class: "code-box", text: res.gitlab_ci_yaml }),
                ),
              ));
            } catch (e) { previewSlot.appendChild(renderActionableError(e)); }
          },
        }),
      ),
      previewSlot,
    );
    slot.appendChild(studioCard);

    // Part 2: 1-Click Sovereign Application & Module Marketplace
    const mktApps = mktData.apps || [];
    const mktSearchIn = el("input", { type: "search", placeholder: "Filter marketplace apps (Grist, Nextcloud, Odoo, n8n, Vaultwarden...)", style: "max-width:340px" });
    const mktGridSlot = el("div");
    function paintMarketplaceGrid() {
      mktGridSlot.textContent = "";
      const q = mktSearchIn.value.trim().toLowerCase();
      const visible = mktApps.filter((a) => !q || `${a.name} ${a.category} ${a.licence} ${a.desc}`.toLowerCase().includes(q));
      mktGridSlot.appendChild(el("div", { class: "grid-3" }, visible.map((a) =>
        el("div", { class: "card", style: "margin-bottom:0;background:var(--bg)" },
          el("div", { class: "card-header", style: "margin-bottom:6px" },
            el("strong", { text: a.name }),
            el("span", { class: "pill pill-ok", text: a.licence }),
          ),
          el("div", { class: "page-actions", style: "margin-bottom:6px" },
            el("span", { class: "pill pill-info", text: a.category }),
            el("span", { class: "pill pill-muted", text: `${a.memoryMiB} MiB RAM` }),
            el("span", { class: "pill pill-ok", text: a.sso }),
          ),
          el("div", { class: "choice-desc", text: a.desc }),
          el("div", { class: "choice-desc", style: "margin-top:4px", text: `Add-ons: ${(a.addons || []).join(", ")} · Backup: ${a.backup}` }),
          el("button", {
            class: "btn btn-primary btn-sm",
            type: "button",
            style: "margin-top:10px",
            text: `1-Click Signed Install Plan`,
            onclick: async () => {
              try {
                const plan = await apiRequest("POST", `${scopeBase()}/marketplace/install-plan`, {
                  app_id: a.id,
                  release_name: `${a.id}-${state.project}`.slice(0, 48),
                });
                openModal(`Signed Marketplace Install — ${a.name}`, el("div", null,
                  el("div", { class: "page-actions", style: "margin-bottom:10px" },
                    el("span", { class: "pill pill-ok", text: `Namespace: ${plan.namespace}` }),
                    el("span", { class: "pill pill-info", text: `${plan.resources.length} PSS-restricted resources` }),
                  ),
                  el("div", { class: "callout info", style: "margin-bottom:10px" },
                    el("div", { class: "callout-title", text: "Snapshot-First Upgrade & Clean Removal Guarantee" }),
                    el("div", { text: `${plan.upgrade_policy} ${plan.uninstall_policy}` }),
                  ),
                  renderCodeBox(plan.yaml, "yaml"),
                ), [
                  el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Install YAML", onclick: () => copyText(plan.yaml, `${a.name} install YAML`) }),
                  el("button", { class: "btn btn-sm", type: "button", text: "Download YAML", onclick: () => downloadFile(`${plan.release_name}-install.yaml`, plan.yaml, "text/yaml") }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        )
      )));
    }
    mktSearchIn.addEventListener("input", paintMarketplaceGrid);
    paintMarketplaceGrid();
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `One-Click Sovereign Application & Module Marketplace (${mktApps.length})` }),
          el("div", { class: "card-sub", text: "Digest-pinned PSS-restricted apps with automatic Keycloak SSO ExternalSecret, managed DB/S3 claims, and snapshot-first upgrades." }),
        ),
        mktSearchIn,
      ),
      mktGridSlot,
    ));

    // Part 2b: Unified Platform Capability Catalog (All Opt-In Helm Modules + Dependency & Safe-Uninstall Planner)
    const platMods = modData.modules || [];
    const modCategories = Array.from(new Set(platMods.map((m) => m.category))).sort();
    const modCatSel = el("select", { style: "max-width:170px" },
      el("option", { value: "", text: `All Categories (${platMods.length})` }),
      ...modCategories.map((c) => el("option", { value: c, text: c })),
    );
    const modSearchIn = el("input", { type: "search", placeholder: "Filter modules, SPDX, toggle…", style: "max-width:240px" });
    const modGridSlot = el("div");
    function paintPlatformModules() {
      modGridSlot.textContent = "";
      const cat = modCatSel.value;
      const q = modSearchIn.value.trim().toLowerCase();
      const filtered = platMods.filter((m) =>
        (!cat || m.category === cat) &&
        (!q || `${m.slug} ${m.name} ${m.category} ${m.spdxLicence} ${m.valuesToggle || ""}`.toLowerCase().includes(q)),
      );
      if (!filtered.length) {
        modGridSlot.appendChild(el("div", { class: "card-sub", text: "No platform modules match your filter." }));
        return;
      }
      modGridSlot.appendChild(el("div", { class: "grid-3" }, filtered.map((m) =>
        el("div", { class: "card", style: "margin-bottom:0;background:var(--bg)" },
          el("div", { class: "card-header", style: "margin-bottom:6px" },
            el("strong", { text: m.name }),
            el("span", { class: "pill pill-info", text: m.spdxLicence || "OSS" }),
          ),
          el("div", { class: "page-actions", style: "margin-bottom:6px" },
            (() => {
              const st = (modLive && modLive.statuses && modLive.statuses[m.slug]) || null;
              if (st && st.installed) {
                return el("span", { class: `pill ${st.healthy ? "pill-ok" : "pill-warn"}`, text: st.healthy ? "LIVE ON CLUSTER" : "DEPLOYED (DEGRADED)" });
              }
              return el("span", { class: `pill ${m.valuesToggle ? "pill-info" : "pill-muted"}`, text: m.valuesToggle ? "Opt-In Helm" : "Core" });
            })(),
            el("span", { class: "pill pill-muted", text: `${m.category} · ns:${m.namespace}` }),
          ),
          el("div", { class: "choice-desc", text: `Sizing: ${m.minRamMib} MiB RAM · ${m.minCpuMillicores}m CPU · ${m.storageGib} GiB` }),
          el("div", { class: "choice-desc", style: "margin-top:3px", text: `Deps: ${(m.dependencies || []).join(", ") || "none"} · Toggle: ${m.valuesToggle || "built-in"}` }),
          el("div", { class: "page-actions", style: "margin-top:10px" },
            el("button", {
              class: "btn btn-primary btn-sm",
              type: "button",
              text: "Plan Install",
              onclick: async () => {
                try {
                  const res = await apiRequest("POST", "/catalog/modules/plan-install", {
                    module: m.slug,
                    installed: ["postgresql"],
                    available_ram_mib: 8192,
                  });
                  const p = res.plan;
                  const modalBtns = [
                    el("button", { class: "btn btn-sm", type: "button", text: "Copy Helm Command", onclick: () => copyText(p.helmCommand, `${m.slug} Helm command`) }),
                  ];
                  if (state.me && state.me.live_gitlab && m.valuesToggle) {
                    modalBtns.push(el("button", {
                      class: "btn btn-sm btn-primary",
                      type: "button",
                      text: "Open Live GitOps MR",
                      onclick: async () => {
                        try {
                          const mr = await apiRequest("POST", "/v1/live/gitlab/module-mr", {
                            module: m.slug,
                            values_toggle: m.valuesToggle,
                            enabled: true,
                          });
                          closeModal();
                          toast(`Opened GitLab MR !${mr.iid} to enable ${m.slug}`, "ok");
                          openModal(`GitOps MR !${mr.iid} — Enable ${m.name}`, el("div", null,
                            el("div", { class: "callout ok", text: `Updated k8s/values.yaml on branch ${mr.sourceBranch} (${mr.commitSha}). Merge to reconcile via Argo CD.` }),
                            el("pre", { class: "code-box", text: mr.webUrl }),
                          ), [
                            el("button", { class: "btn btn-sm", type: "button", text: "Copy MR URL", onclick: () => copyText(mr.webUrl, "GitOps MR URL") }),
                            el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                          ]);
                        } catch (e) { toast(e.message, "err"); }
                      },
                    }));
                  }
                  modalBtns.push(el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }));
                  openModal(`Platform Module Install Plan — ${m.name}`, el("div", null,
                    el("div", { class: "page-actions", style: "margin-bottom:10px" },
                      el("span", { class: "pill pill-ok", text: `Order: ${(p.installOrder || []).join(" → ") || "already installed"}` }),
                      el("span", { class: "pill pill-info", text: `+${p.addedResources.ramMib} MiB RAM · +${p.addedResources.cpuMillicores}m CPU · +${p.addedResources.storageGib} GiB` }),
                    ),
                    renderCodeBox(p.helmCommand || "# Core module already enabled", "bash"),
                  ), modalBtns);
                } catch (e) { toast(e.message, "err"); }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Plan Uninstall",
              onclick: () => {
                const retSel = el("select", null,
                  el("option", { value: "snapshot-then-purge", text: "snapshot-then-purge (Recommended)" }),
                  el("option", { value: "retain-pvc", text: "retain-pvc (Keep data volumes)" }),
                  el("option", { value: "purge-immediately", text: "purge-immediately (Type slug to confirm)" }),
                );
                const confIn = el("input", { type: "text", placeholder: `Confirm ${m.slug} for purge-immediately` });
                const outSlot = el("div", { style: "margin-top:10px" });
                openModal(`Safe Module Uninstall — ${m.name}`, el("div", null,
                  el("div", { class: "field" }, el("label", { text: "Data Retention Policy" }), retSel),
                  el("div", { class: "field" }, el("label", { text: "Confirmation Slug (purge-immediately only)" }), confIn),
                  outSlot,
                ), [
                  el("button", {
                    class: "btn btn-danger btn-sm",
                    type: "button",
                    text: "Validate Uninstall Plan",
                    onclick: async () => {
                      outSlot.textContent = "";
                      try {
                        const r = await apiRequest("POST", "/catalog/modules/plan-uninstall", {
                          module: m.slug,
                          installed: [m.slug],
                          data_retention: retSel.value,
                          confirm_slug: confIn.value.trim(),
                        });
                        outSlot.appendChild(renderCodeBox(JSON.stringify(r.plan, null, 2), "json"));
                      } catch (e) { outSlot.appendChild(renderActionableError(e)); }
                    },
                  }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
              },
            }),
          ),
        )
      )));
    }
    modCatSel.addEventListener("change", paintPlatformModules);
    modSearchIn.addEventListener("input", paintPlatformModules);
    paintPlatformModules();
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Platform Capability Catalog (${platMods.length} Sovereign Modules)` }),
          el("div", { class: "card-sub", text: `Every opt-in Helm template verified for PSS restricted, NetworkPolicy, digest pinning, and SPDX licence compliance (${(modData.summary && modData.summary.optInModules) || 0} opt-in Helm modules).` }),
        ),
        el("div", { class: "page-actions" }, modCatSel, modSearchIn),
      ),
      modGridSlot,
    ));

    // Part 3: Sovereign Add-On Marketplace
    const addons = addonData.addons || [];
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Sovereign Add-On Marketplace (${addons.length})` }),
          el("div", { class: "card-sub", text: "Every add-on declares its SPDX licence, Vault secret path, backup/PITR strategy, and Data Act exit format." }),
        ),
      ),
      el("div", { class: "grid-3" }, addons.map((a) =>
        el("div", { class: "card", style: "margin-bottom:0;background:var(--bg)" },
          el("div", { class: "card-header", style: "margin-bottom:6px" },
            el("strong", { text: a.displayName || a.name }),
            el("span", { class: "pill pill-info", text: a.licence || "OSS" }),
          ),
          el("div", { class: "page-actions", style: "margin-bottom:8px" },
            statusPill(a.status || "active"),
            el("span", { class: `pill ${a.hostedMultiTenant ? "pill-ok" : "pill-muted"}`, text: a.hostedMultiTenant ? "Multi-Tenant Ready" : "Single-Company Only" }),
          ),
          el("div", { class: "choice-desc", text: `Backup: ${(a.backupRestore && a.backupRestore.method) || "managed"}` }),
          el("div", { class: "choice-desc", style: "margin-top:4px", text: `Exit: ${(a.exitExport && a.exitExport.method) || "standard"}` }),
          a.catalogCategory ? el("button", {
            class: "btn btn-primary btn-sm",
            type: "button",
            style: "margin-top:10px",
            text: `Provision ${a.name} in ${state.project}`,
            onclick: () => openCreateView(a.catalogCategory),
          }) : null,
        )
      )),
    ));

    // Part 4: Live Deployment Timeline, Rollback, Restart/Sleep & Sync-Wave DAG
    const depAppIn = el("input", { type: "text", value: "orders-api", placeholder: "app-name" });
    const depEnvSel = el("select", null, el("option", { value: "dev", text: "dev" }), el("option", { value: "staging", text: "staging" }), el("option", { value: "prod", text: "prod" }));
    const depShaIn = el("input", { type: "text", value: "a91f4c2", placeholder: "git SHA" });
    const depTblSlot = el("div");
    const depErr = el("div");
    function paintDeployments(rows) {
      depTblSlot.textContent = "";
      if (!rows.length) {
        depTblSlot.appendChild(el("div", { class: "card-sub", text: "No signed deployment revisions recorded in this project yet." }));
        return;
      }
      depTblSlot.appendChild(buildTable(["App / Env", "Rev", "Git SHA", "Trivy", "Argo CD", "State", "Actions"], rows.map((d) => [
        el("span", { class: "mono", text: `${d.app_name} (${d.env})` }),
        `#${d.revision}`,
        el("span", { class: "mono", text: d.git_sha }),
        statusPill(d.trivy_status),
        statusPill(d.argocd_sync),
        statusPill(d.state),
        el("div", { class: "page-actions" },
          el("button", { class: "btn btn-sm", type: "button", text: "Rollback", onclick: async () => {
            try { await apiRequest("POST", `${scopeBase()}/deployments/${encodeURIComponent(d.id)}/rollback`, {}); toast(`Rolled back ${d.app_name} to rev #${d.revision}`, "ok"); const r = await apiGet(`${scopeBase()}/deployments`); paintDeployments(r.items || []); } catch (e) { toast(e.message, "err"); }
          } }),
          el("button", { class: "btn btn-sm", type: "button", text: "Restart", onclick: async () => {
            try { await apiRequest("POST", `${scopeBase()}/deployments/${encodeURIComponent(d.id)}/action`, { action: "restart" }); toast(`Restarted ${d.app_name}`, "ok"); const r = await apiGet(`${scopeBase()}/deployments`); paintDeployments(r.items || []); } catch (e) { toast(e.message, "err"); }
          } }),
          d.env !== "prod" ? el("button", { class: "btn btn-sm", type: "button", text: d.state === "sleeping" ? "Wake" : "Sleep", onclick: async () => {
            try { const act = d.state === "sleeping" ? "wake" : "sleep"; await apiRequest("POST", `${scopeBase()}/deployments/${encodeURIComponent(d.id)}/action`, { action: act }); toast(`${act}: ${d.app_name}`, "ok"); const r = await apiGet(`${scopeBase()}/deployments`); paintDeployments(r.items || []); } catch (e) { toast(e.message, "err"); }
          } }) : null,
        ),
      ])));
    }
    paintDeployments(depData.items || []);
    const waveOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Deployment Timeline, 1-Click Rollback & Argo CD Sync-Wave DAG" }),
          el("div", { class: "card-sub", text: "Record digest-pinned Trivy-verified releases, roll back any signed revision in 1 click, sleep non-prod apps, or validate multi-service start/stop waves." }),
        ),
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Plan Staged Sync-Wave DAG",
          onclick: async () => {
            waveOut.textContent = "";
            try {
              const w = await apiRequest("POST", `${scopeBase()}/deployments/plan-waves`, {
                services: [
                  { name: "postgres", stage: "data" },
                  { name: "db-migrate", stage: "jobs", depends_on: ["postgres"] },
                  { name: "orders-api", stage: "backends", depends_on: ["db-migrate"] },
                  { name: "web-ui", stage: "frontends", depends_on: ["orders-api"] },
                ],
              });
              waveOut.appendChild(renderCodeBox(JSON.stringify(w.plan, null, 2), "json"));
            } catch (e) { waveOut.appendChild(renderActionableError(e)); }
          },
        }),
      ),
      depErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "App" }), depAppIn),
        el("div", { class: "field" }, el("label", { text: "Environment" }), depEnvSel),
        el("div", { class: "field" }, el("label", { text: "Git SHA" }), depShaIn),
        el("div", { class: "field", style: "justify-content:flex-end" }, el("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: "Record Signed Release",
          onclick: async () => {
            depErr.textContent = "";
            try {
              await apiRequest("POST", `${scopeBase()}/deployments`, { app_name: depAppIn.value.trim(), env: depEnvSel.value, git_sha: depShaIn.value.trim() });
              toast("Signed deployment revision recorded", "ok");
              const r = await apiGet(`${scopeBase()}/deployments`);
              paintDeployments(r.items || []);
            } catch (e) { depErr.appendChild(renderActionableError(e)); }
          },
        })),
      ),
      depTblSlot,
      waveOut,
    ));

    // Part 5: Ephemeral MR Previews with Expiry Countdowns
    const prvAppIn = el("input", { type: "text", value: "web-ui" });
    const prvMrIn = el("input", { type: "number", value: "42", min: "1" });
    const prvBrIn = el("input", { type: "text", value: "feat/checkout-v2" });
    const prvTtlIn = el("input", { type: "number", value: "48", min: "1", max: "168" });
    const prvTblSlot = el("div");
    function paintPreviews(rows) {
      prvTblSlot.textContent = "";
      if (!rows.length) {
        prvTblSlot.appendChild(el("div", { class: "card-sub", text: "No active ephemeral MR previews." }));
        return;
      }
      prvTblSlot.appendChild(buildTable(["MR", "App / Branch", "Preview URL (Staff OIDC)", "Expires", "Action"], rows.map((p) => [
        el("span", { class: "pill pill-info", text: `!${p.mr_number}` }),
        `${p.app_name} · ${p.branch}`,
        el("span", { class: "mono", text: p.preview_url }),
        formatDate(p.expires_at),
        el("button", { class: "btn btn-sm btn-danger", type: "button", text: "Destroy", onclick: async () => {
          try { await apiRequest("DELETE", `${scopeBase()}/previews/${encodeURIComponent(p.id)}`); toast(`Destroyed MR !${p.mr_number} preview`, "warn"); const r = await apiGet(`${scopeBase()}/previews`); paintPreviews(r.items || []); } catch (e) { toast(e.message, "err"); }
        } }),
      ])));
    }
    paintPreviews(prvData.items || []);
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Ephemeral MR Previews (Auto-Expiring)" }),
        el("span", { class: "pill pill-ok", text: "Max 168h TTL · Auto-Cleanup" }),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "App" }), prvAppIn),
        el("div", { class: "field" }, el("label", { text: "MR #" }), prvMrIn),
        el("div", { class: "field" }, el("label", { text: "Branch" }), prvBrIn),
        el("div", { class: "field" }, el("label", { text: "TTL (hours)" }), prvTtlIn),
        el("div", { class: "field", style: "justify-content:flex-end" }, el("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: "+ Launch MR Preview",
          onclick: async () => {
            try {
              await apiRequest("POST", `${scopeBase()}/previews`, { app_name: prvAppIn.value.trim(), mr_number: Number(prvMrIn.value), branch: prvBrIn.value.trim(), ttl_hours: Number(prvTtlIn.value) || 48 });
              toast(`Launched MR !${prvMrIn.value} preview`, "ok");
              const r = await apiGet(`${scopeBase()}/previews`);
              paintPreviews(r.items || []);
            } catch (e) { toast(e.message, "err"); }
          },
        })),
      ),
      prvTblSlot,
    ));

    if (state.me && state.me.live_k8s) {
      const livePrvSlot = el("div", { class: "card-sub", text: t("loading") });
      const loadLivePreviews = async () => {
        try {
          const lr = await apiGet("/v1/live/previews");
          const rows = lr.previews || [];
          livePrvSlot.textContent = "";
          livePrvSlot.appendChild(rows.length ? buildTable(["Namespace", "App", "MR", "Phase", "Expires", "Action"], rows.map((p) => [
            el("span", { class: "mono", text: p.namespace }),
            p.app || "—",
            p.mrNumber ? `!${p.mrNumber}` : "—",
            el("span", { class: `pill ${p.phase === "Active" ? "pill-ok" : "pill-warn"}`, text: p.phase || "Active" }),
            formatDate(p.expiresAt),
            el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Delete Live Namespace",
              onclick: async () => {
                try {
                  await apiRequest("DELETE", `/v1/live/previews/${encodeURIComponent(p.namespace)}`);
                  toast(`Deleted live preview namespace ${p.namespace}`, "warn");
                  loadLivePreviews();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
          ])) : el("div", { class: "card-sub", text: "No live K3s preview-* namespaces active." }));
        } catch (e) { livePrvSlot.textContent = ""; livePrvSlot.appendChild(renderActionableError(e)); }
      };
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live K3s Ephemeral MR Preview Namespaces" }),
            el("div", { class: "card-sub", text: "Creates a real preview-<app>-mr-<num> namespace enforcing PSS restricted, hard ResourceQuota (2 CPU / 2Gi / 10 pods), and default-deny-ingress." }),
          ),
          el("div", { class: "page-actions" },
            el("span", { class: "pill pill-ok", text: "LIVE K3s" }),
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "+ Create Live Preview Namespace",
              onclick: async () => {
                try {
                  const res = await apiRequest("POST", "/v1/live/previews", {
                    app_name: prvAppIn.value.trim(),
                    mr_number: Number(prvMrIn.value) || 1,
                    ttl_hours: Number(prvTtlIn.value) || 48,
                  });
                  toast(`${res.action} live preview namespace ${res.namespace} (PSS restricted)`, "ok");
                  loadLivePreviews();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
          ),
        ),
        livePrvSlot,
      ));
      loadLivePreviews();
    }
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function renderAiHub(container) {
  container.appendChild(pageHeader(t("navAiHub"), t("aiHubDesc"), "overview", []));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const data = await apiGet("/catalog/ai-models");
    const models = data.models || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "grid-2" }, models.map((m) => {
      const quants = Object.entries(m.quantizations || {});
      return el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: m.displayName || m.id }),
            el("div", { class: "card-sub", text: `${m.publisher} · ${m.jurisdiction} · ${m.parametersBillions}B params` }),
          ),
          el("span", { class: "pill pill-ok", text: m.licence || "Open-Weight" }),
        ),
        el("p", { style: "margin:0 0 10px;color:var(--text-soft)", text: m.intendedUse || "" }),
        el("div", { class: "page-actions", style: "margin-bottom:10px" },
          el("span", { class: "pill pill-info", text: `EU AI Act: ${(m.aiAct && m.aiAct.riskTier) || "gpai"}` }),
          (m.aiAct && m.aiAct.gpaiTransparencyReady) ? el("span", { class: "pill pill-ok", text: "GPAI Transparency Ready" }) : null,
          m.commercialUseAllowed ? el("span", { class: "pill pill-ok", text: "Commercial OK" }) : null,
        ),
        buildTable(["Quantization", "VRAM Required", "Mirror SHA-256"],
          quants.map(([q, qm]) => [
            el("span", { class: "mono", text: q }),
            `${qm.vramGiB} GiB VRAM`,
            el("span", { class: "mono", text: String(qm.sha256 || "").slice(0, 16) + "..." }),
          ])),
        quants.length ? el("button", {
          class: "btn btn-sm btn-primary",
          style: "margin-top:10px",
          type: "button",
          text: `Render Air-Gapped vLLM YAML (${quants[0][0]})`,
          onclick: async () => {
            try {
              const r = await apiRequest("POST", `${scopeBase()}/ai/deploy-model`, {
                model_id: m.id, quantization: quants[0][0], air_gapped: true, commercial_project: true,
              });
              openModal(`Air-Gapped vLLM Manifests — ${m.displayName || m.id}`, el("pre", { class: "code-box", text: r.yaml }), [
                el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(r.yaml, "vLLM YAML") }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
            } catch (e) { toast(e.message, "err"); }
          },
        }) : null,
      );
    })));

    // EU AI Act Art. 50 / Annex III Gateway Policy Simulator
    const gwModelSel = el("select", null,
      ...models.map((m) => el("option", { value: m.id, text: `${m.displayName || m.id} (local EU)` })),
      el("option", { value: "external-non-eu-llm", text: "external-non-eu-llm (non-EU external — blocked for confidential)" }),
    );
    const gwClassSel = el("select", null, ...["internal", "confidential", "restricted", "public"].map((c) => el("option", { value: c, text: c })));
    const gwUseIn = el("input", { type: "text", value: "code-assistant", placeholder: "e.g. code-assistant or recruitment (Annex III)" });
    const gwOwnerIn = el("input", { type: "text", placeholder: "Required for Annex III high-risk use cases" });
    const gwRefIn = el("input", { type: "text", placeholder: "Risk assessment ref (e.g. DPIA-2026-01)" });
    const gwErr = el("div");
    const gwOut = el("div");
    slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Sovereign AI Gateway Policy & EU AI Act Art. 50 / Annex III Evaluator" }),
        el("span", { class: "pill pill-ok", text: "Zero Prompt Logging · Local-Only Confidential Routing" }),
      ),
      gwErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Target Model" }), gwModelSel),
        el("div", { class: "field" }, el("label", { text: "Data Classification" }), gwClassSel),
        el("div", { class: "field" }, el("label", { text: "Declared Use Case" }), gwUseIn),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Human Oversight Owner (Annex III)" }), gwOwnerIn),
        el("div", { class: "field" }, el("label", { text: "Risk Assessment Reference" }), gwRefIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Evaluate AI Gateway Policy & Art. 50 Headers",
        onclick: async () => {
          gwErr.textContent = "";
          gwOut.textContent = "";
          try {
            const r = await apiRequest("POST", "/ai/gateway/simulate", {
              project: state.project,
              model_id: gwModelSel.value,
              data_class: gwClassSel.value,
              use_case: gwUseIn.value.trim(),
              oversight_owner: gwOwnerIn.value.trim() || null,
              risk_assessment_ref: gwRefIn.value.trim() || null,
            });
            gwOut.appendChild(el("div", { style: "margin-top:10px" },
              el("div", { class: "callout ok", text: `Allowed · Zero prompt content logged · Cost: ${r.cost_eur} EUR · EU AI Act Art. 50 headers attached` }),
              el("pre", { class: "code-box", text: JSON.stringify(r, null, 2) }),
            ));
            toast("AI Gateway policy passed with EU AI Act Art. 50 headers", "ok");
          } catch (e) { gwErr.appendChild(renderActionableError(e)); }
        },
      }),
      gwOut,
    ));

    // Kueue GPU Training Job Compiler + ACL-Enforced RAG Workbench
    const trNameIn = el("input", { type: "text", value: "domain-lora-v1" });
    const trModelSel = el("select", null, ...models.map((m) => el("option", { value: m.id, text: m.displayName || m.id })));
    const trDataIn = el("input", { type: "text", value: `s3://${state.org}-datasets/training-v1/` });
    const trGpuIn = el("input", { type: "number", value: "2", min: "1", max: "8" });
    const trOut = el("div");
    slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Kueue GPU Fair-Share Training & Fine-Tuning Compiler" }),
        el("span", { class: "pill pill-info", text: "Preemptible · Checkpoint Resume · EU AI Act Lineage" }),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Job Name" }), trNameIn),
        el("div", { class: "field" }, el("label", { text: "Base Model" }), trModelSel),
        el("div", { class: "field" }, el("label", { text: "Tenant S3 Dataset URI" }), trDataIn),
        el("div", { class: "field" }, el("label", { text: "GPUs" }), trGpuIn),
      ),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Compile Kueue GPU Training Manifests",
        onclick: async () => {
          trOut.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/ai/training/compile`, {
              name: trNameIn.value.trim(), base_model: trModelSel.value, dataset_uri: trDataIn.value.trim(), gpus: Number(trGpuIn.value) || 1,
            });
            trOut.appendChild(el("div", { style: "margin-top:10px" },
              el("button", { class: "btn btn-sm", type: "button", text: "Copy Kueue YAML", onclick: () => copyText(r.yaml, "Kueue training YAML") }),
              el("pre", { class: "code-box", style: "margin-top:6px", text: r.yaml }),
            ));
          } catch (e) { trOut.appendChild(renderActionableError(e)); }
        },
      }),
      trOut,
    ));

    const ragGrpIn = el("input", { type: "text", value: "engineering", placeholder: "Caller Keycloak groups (comma)" });
    const ragQIn = el("input", { type: "text", value: "PostgreSQL PITR and executive salary" });
    const ragOut = el("div");
    slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "ACL-Enforced RAG Workbench & pgvector HNSW Schema" }),
        el("span", { class: "pill pill-ok", text: "Source ACL Pre-Filtering · Zero Cross-Group Leaks" }),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Caller Groups (try 'engineering' vs 'hr-admins')" }), ragGrpIn),
        el("div", { class: "field" }, el("label", { text: "Test Retrieval Query" }), ragQIn),
      ),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Run ACL-Filtered RAG Query & View pgvector DDL",
        onclick: async () => {
          ragOut.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/ai/rag/simulate`, {
              caller_groups: ragGrpIn.value.split(",").map((s) => s.trim()).filter(Boolean),
              query: ragQIn.value.trim(),
            });
            ragOut.appendChild(el("div", { style: "margin-top:10px" },
              el("div", { class: "card-sub", text: `Retrieved ${(r.hits || []).length} authorized chunk(s) for groups [${(r.caller_groups || []).join(", ")}]` }),
              el("pre", { class: "code-box", text: JSON.stringify(r.hits, null, 2) }),
              el("details", { style: "margin-top:8px" },
                el("summary", { style: "cursor:pointer;font-weight:600;color:var(--primary-ink)", text: "Inspect pgvector HNSW + GIN ACL Schema DDL" }),
                el("pre", { class: "code-box", style: "margin-top:6px", text: r.pgvector_ddl }),
              ),
            ));
          } catch (e) { ragOut.appendChild(renderActionableError(e)); }
        },
      }),
      ragOut,
    ));
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function openLiveAuditPackModal() {
  const holder = el("div", { class: "card-sub", text: "Assembling SHA-256 checksummed Live Compliance & Sovereignty Audit Evidence Package across 7 live runtime pillars…" });
  let cachedPack = null;
  openModal("Live Compliance & Sovereignty Audit Evidence Package (SHA-256)", holder, [
    el("button", {
      class: "btn btn-sm btn-primary",
      type: "button",
      text: "Download JSON Evidence",
      onclick: () => {
        if (!cachedPack) return;
        downloadFile("swirl-live-audit-evidence-pack.json", JSON.stringify(cachedPack, null, 2), "application/json");
        toast(`Downloaded audit pack (SHA-256 ${String(cachedPack.integritySha256 || "").slice(0, 12)}…)`, "ok");
      },
    }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Download Markdown Attestation",
      onclick: () => {
        if (!cachedPack) return;
        downloadFile("swirl-live-audit-attestation.md", cachedPack.markdown || "", "text/markdown");
      },
    }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Copy SHA-256",
      onclick: () => { if (cachedPack && cachedPack.integritySha256) copyText(cachedPack.integritySha256); },
    }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const pack = await apiGet("/v1/live/compliance/audit-pack");
    cachedPack = pack;
    const pl = (pack.evidence && pack.evidence.pillars) || {};
    holder.textContent = "";
    holder.appendChild(el("div", { class: "callout ok", style: "margin-bottom:12px" },
      el("div", { style: "font-weight:700", text: `Tamper-Evident Runtime Proof Generated · ${formatDate(pack.evidence && pack.evidence.generatedAt)}` }),
      el("div", { class: "mono", style: "font-size:11px;word-break:break-all;margin-top:4px", text: `SHA-256: ${pack.integritySha256 || "—"}` }),
    ));
    holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Compliance Checks", `${(pl.complianceChecks || {}).passing || 0}/${(pl.complianceChecks || {}).total || 0}`, `${(pl.complianceChecks || {}).failing || 0} failing`),
      kpiCard("PSS Hardening", (pl.pssWorkloadHardening || {}).complianceScorePct != null ? `${pl.pssWorkloadHardening.complianceScorePct}%` : "—", `${(pl.pssWorkloadHardening || {}).fullyCompliant || 0}/${(pl.pssWorkloadHardening || {}).workloadsAudited || 0} workloads`),
      kpiCard("TLS 1.3 Coverage", `${(pl.encryptionAndTls || {}).tls13Endpoints || 0}/${(pl.encryptionAndTls || {}).httpsEndpointsTotal || 0}`, (pl.encryptionAndTls || {}).earliestCertDaysRemaining != null ? `Earliest cert: ${pl.encryptionAndTls.earliestCertDaysRemaining}d` : "—"),
      kpiCard("Privileged MFA", `${(pl.identityAndMfa || {}).privilegedAdminsWithMfa || 0}/${(pl.identityAndMfa || {}).privilegedAdmins || 0}`, `${(pl.identityAndMfa || {}).mfaEnrolledUsers || 0}/${(pl.identityAndMfa || {}).enabledUsers || 0} users`),
    ));
    holder.appendChild(buildTable(["Audit Pillar", "Live Runtime Evidence"], [
      ["1. Automated Compliance Checks", `${(pl.complianceChecks || {}).passing || 0}/${(pl.complianceChecks || {}).total || 0} passing (${(pl.complianceChecks || {}).noEvidence || 0} no-evidence, ${(pl.complianceChecks || {}).failing || 0} failing)`],
      ["2. PSS-Restricted Hardening", `${(pl.pssWorkloadHardening || {}).complianceScorePct ?? "—"}% compliance across ${(pl.pssWorkloadHardening || {}).workloadsAudited || 0} workloads`],
      ["3. Zero-Trust NetworkPolicies", `${(pl.zeroTrustNetwork || {}).networkPoliciesTotal || 0} policies · ${(pl.zeroTrustNetwork || {}).defaultDenyIngressNamespaces || 0}/${(pl.zeroTrustNetwork || {}).namespacesEvaluated || 0} namespaces default-deny ingress`],
      ["4. Encryption in Transit & PKI", `${(pl.encryptionAndTls || {}).tls13Endpoints || 0}/${(pl.encryptionAndTls || {}).httpsEndpointsTotal || 0} TLS 1.3 · earliest cert ${(pl.encryptionAndTls || {}).earliestCertDaysRemaining ?? "—"}d`],
      ["5. Identity & Privileged MFA", `${(pl.identityAndMfa || {}).mfaEnrolledUsers || 0}/${(pl.identityAndMfa || {}).enabledUsers || 0} enabled users (${(pl.identityAndMfa || {}).privilegedAdminsWithMfa || 0}/${(pl.identityAndMfa || {}).privilegedAdmins || 0} privileged admins)`],
      ["6. Off-Site Disaster Recovery", `${(pl.disasterRecovery || {}).offsiteBackupVolumes || 0} volumes backed up off-site (${(pl.disasterRecovery || {}).offsiteStoredMiB || 0} MiB)`],
      ["7. Supply-Chain Provenance", `${(pl.supplyChain || {}).digestPinned || 0}/${(pl.supplyChain || {}).uniqueImages || 0} digest-pinned (@sha256:) · ${(pl.supplyChain || {}).sovereignRegistry || 0} sovereign registry`],
    ]));
    if (pack.markdown) {
      holder.appendChild(el("details", { style: "margin-top:10px" },
        el("summary", { style: "cursor:pointer;font-size:13px;font-weight:600;color:var(--muted)", text: "Preview Auditor Markdown Attestation" }),
        el("div", { style: "margin-top:8px" }, renderSafeMarkdown(pack.markdown)),
      ));
    }
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to generate live audit pack" }));
  }
}

async function renderCompliance(container) {
  const exportConnector = async (tgt) => {
    try {
      const p = await apiGet(`/compliance/connector?target=${encodeURIComponent(tgt)}`);
      downloadFile(`swirl-cloud-${tgt}-evidence.json`, JSON.stringify(p, null, 2), "application/json");
      toast(`Exported ${tgt.toUpperCase()} evidence (${p.passing_controls}/${p.total_controls} passing, SHA-256 ${String(p.payloadSha256 || "").slice(0, 12)}...)`, "ok");
    } catch (e) { toast(e.message, "err"); }
  };
  container.appendChild(pageHeader(t("navCompliance"), t("complianceDesc"), "transparency", [
    el("button", {
      class: "btn btn-primary btn-sm",
      type: "button",
      text: "Live Audit Pack (SHA-256)",
      onclick: openLiveAuditPackModal,
    }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "OSCAL 1.2.3 (Catalog + SSP + Results)",
      onclick: async () => {
        try {
          const pack = await apiGet("/compliance/oscal");
          downloadFile("swirl-cloud-oscal-1.2.3.json", JSON.stringify(pack, null, 2), "application/json");
          toast(`Exported NIST OSCAL 1.2.3 Catalog + SSP + Results (SHA-256 ${String(pack.packSha256 || "").slice(0, 12)}...)`, "ok");
        } catch (e) { toast(e.message, "err"); }
      },
    }),
    el("button", { class: "btn btn-sm", type: "button", text: "Vanta JSON", onclick: () => exportConnector("vanta") }),
    el("button", { class: "btn btn-sm", type: "button", text: "Drata JSON", onclick: () => exportConnector("drata") }),
    el("button", { class: "btn btn-sm", type: "button", text: "Copla JSON", onclick: () => exportConnector("copla") }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [data, live, posture] = await Promise.all([
      apiGet("/compliance/controls"),
      apiGet("/compliance/live").catch(() => ({ available: false, frameworks: {}, controls: {}, checks: {} })),
      apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false, duties: [] })),
    ]);
    const frameworks = data.frameworks || {};
    const counts = data.framework_counts || {};
    const controls = data.controls || [];
    const liveOk = Boolean(live && live.available);
    const liveFw = (live && live.frameworks) || {};
    const liveCtrls = (live && live.controls) || {};
    const liveChks = (live && live.checks) || {};
    slot.textContent = "";

    const liveStatusPill = (val) => {
      if (val === 2) return el("span", { class: "pill pill-ok", text: "Passing" });
      if (val === 1) return el("span", { class: "pill pill-warn", text: "No Evidence" });
      if (val === 0) return el("span", { class: "pill pill-err", text: "Failing" });
      return el("span", { class: "pill pill-muted", text: "Not Measured" });
    };

    slot.appendChild(el("div", { class: "card", style: "padding:12px 16px;margin-bottom:14px" },
      el("div", { class: "toolbar", style: "margin-bottom:0" },
        el("div", { class: "check-row" },
          el("span", { class: `pill ${liveOk ? "pill-ok" : "pill-muted"}`, text: liveOk ? "Live Cluster Proof Active (Prometheus)" : "Static Control Catalogue (Prometheus offline)" }),
          liveOk && live.checked_at ? el("span", { class: "mono", style: "color:var(--muted)", text: `Measured: ${formatDate(live.checked_at)}` }) : null,
        ),
        el("div", { class: "page-actions" },
          el("span", { class: "card-sub", text: `${controls.length} controls across ${Object.keys(frameworks).length} regulatory frameworks` }),
          el("button", { class: "btn btn-sm", type: "button", text: "Refresh Live Scores", onclick: () => renderView() }),
        ),
      ),
    ));

    const fwKeys = Object.keys(frameworks);
    slot.appendChild(el("div", { class: "kpi-grid" }, fwKeys.map((fk) => {
      const m = liveFw[fk] || {};
      const passPct = m.passing_ratio !== undefined ? Math.round(m.passing_ratio * 100) : null;
      const proofPct = m.proof_ratio !== undefined ? Math.round(m.proof_ratio * 100) : null;
      return el("button", {
        class: `choice-card${state.complianceFw === fk ? " selected" : ""}`,
        type: "button",
        onclick: () => { state.complianceFw = state.complianceFw === fk ? "all" : fk; renderView(); },
      },
        el("div", { class: "choice-title" }, el("span", { text: frameworks[fk] }), el("span", { class: "pill pill-info", text: fk.toUpperCase() })),
        el("div", { class: "kpi-value", style: "font-size:20px;margin:2px 0", text: passPct !== null ? `${passPct}% passing` : `${counts[fk] || 0} controls` }),
        passPct !== null ? meter(passPct, 100) : null,
        el("div", { class: "choice-desc", text: proofPct !== null ? `${counts[fk] || 0} controls · ${proofPct}% control-proved` : `${counts[fk] || 0} mapped controls` }),
      );
    })));

    if (liveOk && Object.keys(liveChks).length) {
      const chkEntries = Object.entries(liveChks).sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0]));
      const failChks = chkEntries.filter(([, v]) => v === 0);
      const passChks = chkEntries.filter(([, v]) => v === 2);
      slot.appendChild(el("details", { class: "card", style: "margin-bottom:14px", open: failChks.length > 0 ? "open" : null },
        el("summary", { class: "card-header", style: "cursor:pointer;list-style:none" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Automated Compliance Checks (${passChks.length}/${chkEntries.length} PASS · ${failChks.length} FAIL)` }),
            el("div", { class: "card-sub", text: failChks.length ? `Failing right now: ${failChks.map(([k]) => k).join(", ")}` : "All automated Prometheus compliance checks are passing." }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export Checks CSV",
              onclick: (ev) => {
                ev.preventDefault();
                downloadCsv("swirl-compliance-checks.csv", ["CheckId", "Code", "Status"], chkEntries.map(([k, v]) => [k, v, v === 2 ? "PASS" : (v === 0 ? "FAIL" : "WARN/NA")]));
              },
            }),
            el("span", { class: `pill ${failChks.length ? "pill-err" : "pill-ok"}`, text: failChks.length ? `${failChks.length} Failing` : "All Passing" }),
          ),
        ),
        buildTable(["Compliance Check ID", "Live Status"], chkEntries.map(([k, v]) => [
          el("strong", { class: "mono", text: k }),
          el("span", { class: `pill ${v === 2 ? "pill-ok" : (v === 0 ? "pill-err" : "pill-warn")}`, text: v === 2 ? "PASS (2)" : (v === 0 ? "FAIL (0)" : `OTHER (${v})`) }),
        ])),
      ));
    }

    if (posture && posture.available && (posture.duties || []).length) {
      const ds = posture.duties;
      const okCnt = ds.filter((d) => d.status === "ok").length;
      const dutyBadge = (st) => {
        if (st === "ok") return el("span", { class: "pill pill-ok", text: "On Track" });
        if (st === "overdue") return el("span", { class: "pill pill-err", text: "Overdue" });
        return el("span", { class: "pill pill-warn", text: "Awaiting First Record" });
      };
      slot.appendChild(el("details", { class: "card", style: "margin-bottom:14px" },
        el("summary", { class: "card-header", style: "cursor:pointer;list-style:none" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Periodic Governance Duties (${okCnt}/${ds.length} recorded on track · Prometheus)` }),
            el("div", { class: "card-sub", text: "Recurring NIS2 / ISO 27001 / DORA operational duties tracked via swirl_cloud_duty_* metrics." }),
          ),
          el("span", { class: "pill pill-info", text: "Expand 14 Duties" }),
        ),
        buildTable(["Duty", "Cadence", "Last Completed", "Status"], ds.map((d) => [
          el("strong", { class: "mono", text: d.duty }),
          d.periodDays ? `Every ${d.periodDays}d` : "—",
          d.lastDoneIso ? formatDate(d.lastDoneIso) : "Not recorded yet",
          dutyBadge(d.status),
        ])),
      ));
    }

    const searchIn = el("input", { class: "search-input", type: "text", value: state.complianceSearch, placeholder: "Search controls, articles, checks..." });
    searchIn.addEventListener("input", () => { state.complianceSearch = searchIn.value; renderView(); });

    const stFilter = state.complianceStatus || "all";
    const term = state.complianceSearch.trim().toLowerCase();
    const filtered = controls.filter((c) => {
      if (state.complianceFw !== "all" && !(state.complianceFw in (c.frameworks || {}))) return false;
      const isManual = (c.checks || []).length === 0;
      const cv = liveCtrls[c.id];
      if (stFilter === "failing" && cv !== 0) return false;
      if (stFilter === "passing" && cv !== 2) return false;
      if (stFilter === "manual" && !isManual) return false;
      if (term && !`${c.id} ${c.title} ${c.objective} ${JSON.stringify(c.frameworks)}`.toLowerCase().includes(term)) return false;
      return true;
    });

    const tblCard = el("div", { class: "card" },
      el("div", { class: "toolbar" },
        el("div", { class: "filter-pills" },
          el("button", { class: `filter-pill${state.complianceFw === "all" && stFilter === "all" ? " active" : ""}`, type: "button", text: `All (${controls.length})`, onclick: () => { state.complianceFw = "all"; state.complianceStatus = "all"; renderView(); } }),
          el("button", { class: `filter-pill${stFilter === "failing" ? " active" : ""}`, type: "button", text: "Failing Only", onclick: () => { state.complianceStatus = stFilter === "failing" ? "all" : "failing"; renderView(); } }),
          el("button", { class: `filter-pill${stFilter === "passing" ? " active" : ""}`, type: "button", text: "Passing Only", onclick: () => { state.complianceStatus = stFilter === "passing" ? "all" : "passing"; renderView(); } }),
          el("button", { class: `filter-pill${stFilter === "manual" ? " active" : ""}`, type: "button", text: "Manual / Duty", onclick: () => { state.complianceStatus = stFilter === "manual" ? "all" : "manual"; renderView(); } }),
          state.complianceFw !== "all" ? el("span", { class: "pill pill-warn", text: `Framework: ${frameworks[state.complianceFw]}` }) : null,
        ),
        searchIn,
      ),
      buildTable(["Control", "Live Status", "Automated Checks", "Proof Depth", "Frameworks"],
        filtered.map((c) => {
          const toolOnly = (c.checks || []).length > 0 && (c.checks || []).every((k) => k.proves === "tool");
          const noChecks = (c.checks || []).length === 0;
          const proofBadge = noChecks
            ? el("span", { class: "pill pill-muted", text: "Manual / Duty" })
            : toolOnly
              ? el("span", { class: "pill pill-warn", text: "Tool Proof Only" })
              : el("span", { class: "pill pill-ok", text: "Control Verified" });
          return {
            raw: c,
            cells: [
              el("div", null, el("strong", { text: c.title }), el("div", { class: "mono", style: "color:var(--muted)", text: c.id })),
              liveOk ? liveStatusPill(liveCtrls[c.id]) : el("span", { class: "pill pill-muted", text: "Static" }),
              String((c.checks || []).length),
              proofBadge,
              Object.keys(c.frameworks || {}).map((f) => f.toUpperCase()).join(", "),
            ],
          };
        }),
        {
          onRowClick: (c) => {
            openModal(`${c.title} (${c.id})`, el("div", null,
              el("p", { style: "margin-top:0;color:var(--text-soft)", text: c.objective }),
              el("strong", { text: "Regulatory Framework Mappings" }),
              el("pre", { class: "code-box", text: JSON.stringify(c.frameworks, null, 2) }),
              el("strong", { style: "display:block;margin-top:12px", text: `Automated Checks (${(c.checks || []).length})` }),
              (c.checks || []).length ? buildTable(["Check ID", "Live", "Proves", "Description"],
                c.checks.map((chk) => [
                  el("span", { class: "mono", text: chk.id }),
                  liveOk ? liveStatusPill(liveChks[`${c.id}:${chk.id}`]) : el("span", { class: "pill pill-muted", text: "—" }),
                  el("span", { class: `pill ${chk.proves === "tool" ? "pill-warn" : "pill-ok"}`, text: chk.proves }),
                  chk.description,
                ]))
                : el("div", { class: "card-sub", text: "Manual attestation / control-calendar duty." }),
            ), [el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal })]);
          },
        },
      ),
    );
    slot.appendChild(tblCard);
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

/* ---------- Interactive VPC & Workload Topology SVG Map ---------- */
function svgEl(tag, attrs, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  if (attrs) {
    Object.entries(attrs).forEach(([k, v]) => {
      if (v === null || v === undefined) return;
      if (k === "text") node.textContent = String(v);
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, String(v));
    });
  }
  children.flat().forEach((c) => { if (c) node.appendChild(c); });
  return node;
}

async function renderTopology(container) {
  container.appendChild(pageHeader(t("navTopology"), t("topologyDesc"), "topology", [
    el("button", { class: "btn btn-sm", type: "button", text: "+ Private VPC", onclick: () => openCreateView("network") }),
    el("button", { class: "btn btn-primary btn-sm", type: "button", text: "+ Launch VM", onclick: () => openCreateView("vm") }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [peerData, liveCap, liveNp, liveRt, liveDs, liveSvc, liveGraph] = await Promise.all([
      apiGet(`${scopeBase()}/peerings`).catch(() => ({ items: [] })),
      apiGet("/v1/live/capacity").catch(() => ({ available: false })),
      apiGet("/v1/live/networkpolicies").catch(() => ({ available: false, namespaceSummary: [], policies: [] })),
      apiGet("/v1/live/routing").catch(() => ({ available: false, ingresses: [] })),
      apiGet("/v1/live/datastores").catch(() => ({ available: false, services: [], summary: {} })),
      apiGet("/v1/live/services").catch(() => ({ available: false, services: [] })),
      apiGet("/v1/live/topology/graph").catch(() => ({ available: false, summary: {}, nodes: [], edges: [] })),
    ]);
    const peerings = peerData.items || [];
    slot.textContent = "";

    const isLight = state.theme === "light";
    const strokeMuted = isLight ? "#c4bcd6" : "#3a3548";
    const fillCard = isLight ? "#ffffff" : "#1c1a22";
    const fillVpc = isLight ? "#f0e8fa" : "#251c35";
    const inkMain = isLight ? "#1a181f" : "#f3f2f6";
    const inkSub = isLight ? "#5e5770" : "#a39db3";
    const plum = "#6a33a6";
    const orange = "#e8650f";
    const okColor = isLight ? "#15803d" : "#4ade80";
    const errColor = isLight ? "#b91c1c" : "#f87171";

    if (liveGraph && liveGraph.available && (liveGraph.edges || []).length) {
      const gs = liveGraph.summary || {};
      const allEdges = liveGraph.edges || [];
      const nodeMap = Object.fromEntries((liveGraph.nodes || []).map((n) => [n.id, n]));
      const gNsSet = Array.from(new Set((liveGraph.nodes || []).map((n) => n.namespace).filter(Boolean))).sort();
      const gNsSel = el("select", { style: "max-width:165px" },
        el("option", { value: "", text: `All namespaces (${allEdges.length} links)` }),
        ...gNsSet.map((n) => el("option", { value: n, text: n })),
      );
      const gSlot = el("div");
      function paintGraph() {
        const nf = gNsSel.value;
        const vis = allEdges.filter((e) => !nf || (nodeMap[e.from] && nodeMap[e.from].namespace === nf));
        gSlot.textContent = "";
        gSlot.appendChild(vis.length ? buildTable(["Namespace", "Source", "Relation", "Target", "Status"], vis.slice(0, 50).map((e) => {
          const srcN = nodeMap[e.from] || { namespace: "", kind: "", label: e.from, status: "" };
          const dstN = nodeMap[e.to] || { namespace: "", kind: "", label: e.to, status: "" };
          return [
            el("span", { class: "pill pill-muted mono", text: srcN.namespace || "—" }),
            el("span", { class: "mono", text: `${srcN.kind}: ${srcN.label}` }),
            el("span", { class: "pill pill-info", text: e.relation }),
            el("strong", { class: "mono", text: `${dstN.kind}: ${dstN.label}` }),
            el("span", { class: `pill ${dstN.status === "ready" || dstN.status === "linked" ? "pill-ok" : "pill-warn"}`, text: dstN.status || "active" }),
          ];
        })) : el("div", { class: "card-sub", text: "No live Ingress -> Service -> Deployment edges in this namespace." }));
      }
      gNsSel.addEventListener("change", paintGraph);
      paintGraph();
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Service Dependency Graph (${gs.nodesTotal || 0} nodes · ${gs.edgesTotal || 0} edges)` }),
            el("div", { class: "card-sub", text: `${gs.ingresses || 0} HTTPS Ingresses -> ${gs.services || 0} Services -> ${gs.deployments || 0} Deployments.` }),
          ),
          el("div", { class: "page-actions" },
            gNsSel,
            el("button", { class: "btn btn-sm", type: "button", text: "Export Graph JSON", onclick: () => downloadBlob("swirl-live-topology-graph.json", JSON.stringify(liveGraph, null, 2), "application/json") }),
          ),
        ),
        gSlot,
      ));
    }

    if (liveCap && liveCap.available && Array.isArray(liveCap.namespaces) && liveCap.namespaces.length) {
      const npByNs = Object.fromEntries((liveNp.namespaceSummary || []).map((x) => [x.namespace, x]));
      const svcByNs = {};
      for (const s of (liveSvc.services || [])) {
        svcByNs[s.namespace] = (svcByNs[s.namespace] || 0) + 1;
      }
      const routeCount = (liveRt.ingresses || []).reduce((acc, ing) => acc + ((ing.routes || []).length), 0);
      const nsNodes = liveCap.namespaces.slice(0, 6);
      const dsSummary = liveDs.summary || {};
      const dsNodes = [
        ...(liveDs.services || []).map((s) => ({
          name: s.name,
          up: Boolean(s.up),
          detail: s.detail || (s.up ? "Healthy" : "Down"),
        })),
        {
          name: "Longhorn Storage",
          up: (dsSummary.longhornDegraded || 0) === 0,
          detail: `${dsSummary.longhornHealthy || 0}/${dsSummary.longhornVolumes || 0} vols · ${dsSummary.longhornDiskUsedGiB || 0} GiB`,
        },
      ];
      const edgeItems = [
        { name: "Cloudflare Edge", sub: "TLS 1.3 · Zero-Trust Tunnel", meta: `${routeCount} HTTPS routes`, ok: true },
        { name: "Traefik Ingress", sub: `${(liveRt.ingresses || []).length} Ingresses · ${(liveSvc.services || []).length} Services`, meta: `${liveSvc.unhealthyCount || 0} unhealthy svcs`, ok: (liveSvc.unhealthyCount || 0) === 0 },
        { name: "Keycloak SSO Gate", sub: "ForwardAuth · OIDC RS256", meta: `${(liveNp.policies || []).length} NetworkPolicies`, ok: true },
      ];

      const colW = 186;
      const gap = 16;
      const maxCols = Math.max(edgeItems.length, nsNodes.length, dsNodes.length, 4);
      const lSvgW = Math.max(920, maxCols * (colW + gap) + 56);
      const lSvgH = 446;
      const lSvg = svgEl("svg", {
        xmlns: "http://www.w3.org/2000/svg",
        class: "topo-svg",
        viewBox: `0 0 ${lSvgW} ${lSvgH}`,
        role: "img",
        "aria-label": "Live sovereign Kubernetes cluster network and datastore topology",
      });
      const drawLane = (y, h, label) => {
        lSvg.appendChild(svgEl("rect", { x: 14, y, width: lSvgW - 28, height: h, rx: 10, fill: "none", stroke: strokeMuted, "stroke-dasharray": "4 4", "stroke-opacity": "0.65" }));
        lSvg.appendChild(svgEl("text", { x: 26, y: y + 18, fill: inkSub, "font-size": 11, "font-weight": 700, text: label }));
      };
      drawLane(14, 110, "TIER 1 — PUBLIC EDGE, TRAEFIK INGRESS & KEYCLOAK SSO");
      drawLane(144, 134, "TIER 2 — ZERO-TRUST SEGMENTED KUBERNETES NAMESPACES");
      drawLane(298, 132, "TIER 3 — SOVEREIGN PLATFORM DATASTORES & LONGHORN STORAGE");

      const placeLiveRow = (items, y, fill, border, onClickFn) => {
        const total = items.length * colW + Math.max(0, items.length - 1) * gap;
        const startX = Math.max(28, Math.floor((lSvgW - total) / 2));
        return items.map((it, idx) => {
          const x = startX + idx * (colW + gap);
          const g = svgEl("g", { class: "topo-node", onclick: () => onClickFn(it) });
          g.appendChild(svgEl("rect", { x, y, width: colW, height: 78, rx: 9, fill, stroke: border, "stroke-width": 1.4 }));
          g.appendChild(svgEl("circle", { cx: x + 15, cy: y + 20, r: 4.5, fill: it.ok ? okColor : errColor }));
          g.appendChild(svgEl("text", { x: x + 26, y: y + 24, fill: inkMain, "font-size": 12.5, "font-weight": 700, text: String(it.name).slice(0, 21) }));
          g.appendChild(svgEl("text", { x: x + 13, y: y + 45, fill: inkSub, "font-size": 10.5, text: String(it.sub).slice(0, 29) }));
          g.appendChild(svgEl("text", { x: x + 13, y: y + 64, fill: it.accent || okColor, "font-size": 10.5, "font-weight": 600, text: String(it.meta).slice(0, 29) }));
          lSvg.appendChild(g);
          return { x: x + colW / 2, topY: y, botY: y + 78, item: it };
        });
      };

      const edgePos = placeLiveRow(edgeItems.map((e) => Object.assign({ accent: orange }, e)), 38, fillCard, orange, () => {
        state.liveTab = "routing";
        navigate("live-cluster");
      });
      const nsPos = placeLiveRow(nsNodes.map((ns) => {
        const np = npByNs[ns.namespace] || {};
        return {
          name: ns.namespace,
          sub: `${ns.activePods} pods · ${ns.requestedCpuCores}c · ${ns.requestedMemoryGiB} GiB`,
          meta: `${svcByNs[ns.namespace] || 0} svcs · ${np.policyCount || 0} NetPol${np.defaultDenyIngress ? " · Deny" : ""}`,
          ok: true,
          accent: plum,
        };
      }), 172, fillVpc, plum, () => {
        state.liveTab = "workloads";
        navigate("live-cluster");
      });
      const dsPos = placeLiveRow(dsNodes.map((d) => ({
        name: d.name,
        sub: d.detail,
        meta: d.up ? "UP · SCRAM / TLS" : "DEGRADED",
        ok: d.up,
        accent: d.up ? okColor : errColor,
      })), 326, fillCard, strokeMuted, () => {
        state.liveTab = "datastores";
        navigate("live-cluster");
      });

      // Connect Traefik Ingress -> all Namespaces (dashed orange)
      const traefikPos = edgePos[1] || edgePos[0];
      nsPos.forEach((np) => {
        const midY = (traefikPos.botY + np.topY) / 2;
        lSvg.appendChild(svgEl("path", {
          d: `M ${traefikPos.x} ${traefikPos.botY} C ${traefikPos.x} ${midY}, ${np.x} ${midY}, ${np.x} ${np.topY}`,
          fill: "none", stroke: orange, "stroke-width": 1.5, "stroke-dasharray": "5 3", "stroke-opacity": "0.8",
        }));
      });
      // Connect app/infra Namespaces -> Datastores (solid plum)
      const infraNode = nsPos.find((n) => n.item.name === "infra") || nsPos[0];
      dsPos.forEach((dp, idx) => {
        const src = nsPos[idx % nsPos.length] || infraNode;
        const midY = (src.botY + dp.topY) / 2;
        lSvg.appendChild(svgEl("path", {
          d: `M ${src.x} ${src.botY} C ${src.x} ${midY}, ${dp.x} ${midY}, ${dp.x} ${dp.topY}`,
          fill: "none", stroke: plum, "stroke-width": 1.5, "stroke-opacity": "0.65",
        }));
      });

      const ct = liveCap.totals || {};
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Sovereign Kubernetes Cluster Architecture Map" }),
            el("div", { class: "card-sub", text: `${ct.activePods || 0}/${ct.allocatablePods || 0} pods · ${routeCount} HTTPS routes · ${(liveNp.policies || []).length} NetworkPolicies · ${dsSummary.servicesHealthy || 0}/${dsSummary.servicesTotal || 0} datastores UP. Click any node to drill in.` }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export SVG",
              onclick: () => downloadFile("swirl-live-cluster-topology.svg", new XMLSerializer().serializeToString(lSvg), "image/svg+xml"),
            }),
            el("span", { class: "pill pill-ok", text: "Live Telemetry" }),
          ),
        ),
        el("div", { class: "topo-wrap" }, lSvg),
      ));
    }

    const vpcs = state.resources.filter((r) => r.kind === "network");
    const edgeNodes = state.resources.filter((r) => ["loadbalancer", "public_ip", "firewall"].includes(r.kind));
    const workloads = state.resources.filter((r) => !["network", "loadbalancer", "public_ip", "firewall"].includes(r.kind));

    if (!state.resources.length) {
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "empty-state" },
          el("div", { class: "empty-title", text: "No planned IaaS VPCs or VMs in this project yet" }),
          el("div", { class: "empty-desc", text: "Create a Private VPC and a VM, Managed PostgreSQL cluster, or Kubernetes cluster to model Kube-OVN project isolation alongside the live cluster map above." }),
          el("button", { class: "btn btn-primary", type: "button", text: "+ Create Private VPC", onclick: () => openCreateView("network") }),
        ),
      ));
      return;
    }

    const colW = 210;
    const maxTier = Math.max(vpcs.length || 1, workloads.length || 1, edgeNodes.length || 1, 3);
    const svgW = Math.max(760, maxTier * (colW + 24) + 60);
    const svgH = (edgeNodes.length ? 430 : 320) + (peerings.length ? 70 : 0);

    const svg = svgEl("svg", { class: "topo-svg", viewBox: `0 0 ${svgW} ${svgH}`, role: "img", "aria-label": "Project VPC and workload topology map" });

    // Background lane bands
    const drawBand = (y, h, label) => {
      svg.appendChild(svgEl("rect", { x: 14, y, width: svgW - 28, height: h, rx: 10, fill: "none", stroke: strokeMuted, "stroke-dasharray": "4 4", "stroke-opacity": "0.65" }));
      svg.appendChild(svgEl("text", { x: 26, y: y + 18, fill: inkSub, "font-size": 11, "font-weight": 700, text: label }));
    };

    const vpcY = edgeNodes.length ? 136 : 24;
    const wlY = vpcY + 126;
    if (edgeNodes.length) drawBand(16, 102, "EDGE, GATEWAY & SECURITY GROUPS");
    drawBand(vpcY, 106, "PRIVATE KUBE-OVN VPCS (ISOLATED RFC1918 SUBNETS)");
    drawBand(wlY, 120, "WORKLOADS, DATA SERVICES & STORAGE");

    const posMap = {};
    const placeRow = (items, y, fill, borderColor) => {
      const gap = 22;
      const total = items.length * colW + Math.max(0, items.length - 1) * gap;
      const startX = Math.max(32, Math.floor((svgW - total) / 2));
      items.forEach((r, idx) => {
        const x = startX + idx * (colW + gap);
        posMap[r.id] = { x: x + colW / 2, topY: y, botY: y + 72, res: r };
        const g = svgEl("g", { class: "topo-node", onclick: () => openResourceDrawer(r) });
        g.appendChild(svgEl("rect", { x, y, width: colW, height: 72, rx: 9, fill, stroke: borderColor, "stroke-width": 1.4 }));
        const statusCol = r.actual_state === "running" ? okColor : (r.actual_state === "stopped" ? inkSub : orange);
        g.appendChild(svgEl("circle", { cx: x + 16, cy: y + 20, r: 4.5, fill: statusCol }));
        g.appendChild(svgEl("text", { x: x + 28, y: y + 24, fill: inkMain, "font-size": 13, "font-weight": 700, text: r.name.slice(0, 20) }));
        const sub = r.kind === "network"
          ? `${(r.spec && r.spec.cidr) || "10.x.0.0/24"} · ${r.region}`
          : `${r.kind.toUpperCase()} · ${r.size || "standard"}`;
        g.appendChild(svgEl("text", { x: x + 14, y: y + 44, fill: inkSub, "font-size": 11, text: sub.slice(0, 28) }));
        const rate = r.price_eur_month ? `${Number(r.price_eur_month).toFixed(2)} EUR/mo` : r.actual_state;
        g.appendChild(svgEl("text", { x: x + 14, y: y + 61, fill: r.kind === "network" ? plum : okColor, "font-size": 11, "font-weight": 600, text: rate }));
        svg.appendChild(g);
      });
    };

    if (edgeNodes.length) placeRow(edgeNodes, 40, fillCard, orange);
    if (vpcs.length) {
      placeRow(vpcs, vpcY + 26, fillVpc, plum);
    } else {
      const gx = Math.floor((svgW - 260) / 2);
      svg.appendChild(svgEl("rect", { x: gx, y: vpcY + 28, width: 260, height: 58, rx: 9, fill: fillVpc, stroke: strokeMuted, "stroke-dasharray": "5 3" }));
      svg.appendChild(svgEl("text", { x: gx + 130, y: vpcY + 61, "text-anchor": "middle", fill: inkSub, "font-size": 12, text: "Default Project Isolation (no custom VPC)" }));
      posMap._defaultVpc = { x: gx + 130, topY: vpcY + 28, botY: vpcY + 86 };
    }
    placeRow(workloads, wlY + 28, fillCard, strokeMuted);

    // Draw edges from workloads -> VPC (explicit spec.network_id or first VPC)
    const defaultVpcPos = vpcs.length ? posMap[vpcs[0].id] : posMap._defaultVpc;
    workloads.forEach((w) => {
      const wp = posMap[w.id];
      const netId = w.spec && (w.spec.network_id || w.spec.vpc_id);
      const vp = (netId && posMap[netId]) || defaultVpcPos;
      if (wp && vp) {
        const midY = (vp.botY + wp.topY) / 2;
        svg.appendChild(svgEl("path", {
          d: `M ${vp.x} ${vp.botY} C ${vp.x} ${midY}, ${wp.x} ${midY}, ${wp.x} ${wp.topY}`,
          fill: "none", stroke: plum, "stroke-width": 1.6, "stroke-opacity": "0.75",
        }));
      }
    });
    edgeNodes.forEach((e) => {
      const ep = posMap[e.id];
      if (ep && defaultVpcPos) {
        const midY = (ep.botY + defaultVpcPos.topY) / 2;
        svg.appendChild(svgEl("path", {
          d: `M ${ep.x} ${ep.botY} C ${ep.x} ${midY}, ${defaultVpcPos.x} ${midY}, ${defaultVpcPos.x} ${defaultVpcPos.topY}`,
          fill: "none", stroke: orange, "stroke-width": 1.6, "stroke-dasharray": "5 3",
        }));
      }
    });

    // Peering banner at bottom of SVG if peerings exist
    if (peerings.length) {
      const py = wlY + 136;
      svg.appendChild(svgEl("text", { x: 26, y: py + 14, fill: inkSub, "font-size": 11, "font-weight": 700, text: `CROSS-PROJECT VPC PEERINGS (${peerings.length})` }));
      peerings.slice(0, 4).forEach((p, i) => {
        const px = 26 + i * 240;
        const active = p.status === "active";
        svg.appendChild(svgEl("rect", { x: px, y: py + 22, width: 226, height: 34, rx: 7, fill: fillCard, stroke: active ? okColor : orange }));
        svg.appendChild(svgEl("text", { x: px + 10, y: py + 43, fill: inkMain, "font-size": 11, text: `${p.direction.toUpperCase()} · ${p.status} · ${String(p.target_project_id || p.source_project_id).slice(0, 14)}` }));
      });
    }

    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Live Project Network Graph (${state.org}/${state.project})` }),
        el("span", { class: "pill pill-info", text: `${vpcs.length} VPCs · ${workloads.length} Workloads · ${peerings.length} Peerings` }),
      ),
      el("div", { class: "topo-wrap" }, svg),
      el("div", { class: "card-sub", style: "margin-top:8px", text: "Tip: Click any resource node on the map to open its live Detail Drawer (endpoints, Cozystack YAML, OpenTofu HCL, and lifecycle actions)." }),
    ));
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

/* ---------- Stateful Cloud Firewall Rule Builder ---------- */
function renderFirewalls(container) {
  container.appendChild(pageHeader(t("navFirewalls"), t("firewallsDesc"), "firewalls", [
    el("button", { class: "btn btn-sm", type: "button", text: "Inspect All Live NetworkPolicies", onclick: () => { state.liveTab = "routing"; navigate("live-cluster"); } }),
  ]));
  const liveFwSlot = el("div");
  container.appendChild(liveFwSlot);
  Promise.all([
    apiGet("/v1/live/networkpolicies").catch(() => ({ available: false, namespaceSummary: [], policies: [] })),
    apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false, hardware: {} })),
  ]).then(([npRes, postRes]) => {
    if ((!npRes || !npRes.available) && (!postRes || !postRes.available)) return;
    const npSum = (npRes && npRes.namespaceSummary) || [];
    const nps = (npRes && npRes.policies) || [];
    const hw = (postRes && postRes.hardware) || {};
    liveFwSlot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Live Host Firewall, Intrusion Prevention & Zero-Trust NetworkPolicies (${nps.length})` }),
          el("div", { class: "card-sub", text: "Active cluster-wide networking.k8s.io/v1 segmentation plus live bare-metal host firewall, CrowdSec, and Fail2ban telemetry." }),
        ),
        el("div", { class: "page-actions" },
          nps.length ? el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export Policies CSV",
            onclick: () => downloadCsv("swirl-live-networkpolicies.csv", ["Namespace", "NetworkPolicy", "Selector", "PolicyTypes", "IngressPorts", "EgressPorts"], nps.map((p) => [p.namespace, p.name, p.selector, (p.policyTypes || []).join(";"), (p.ingressPorts || []).join(";"), (p.egressPorts || []).join(";")])),
          }) : null,
          el("span", { class: `pill ${hw.hostFirewallActive ? "pill-ok" : "pill-info"}`, text: hw.hostFirewallActive ? "Host Firewall Active" : "Live K8s NetPol" }),
        ),
      ),
      el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard("Active NetworkPolicies", String(nps.length), `Across ${npSum.length} namespaces`),
        kpiCard("Default-Deny Ingress", `${npSum.filter((s) => s.defaultDenyIngress).length} / ${npSum.length}`, "Namespaces zero-trust"),
        kpiCard("CrowdSec Decisions", String(hw.crowdsecDecisions || 0), "Live IPS blocks"),
        kpiCard("Fail2ban Banned IPs", String(hw.fail2banBanned || 0), hw.hostFirewallActive ? "Host nftables/ufw active" : "Host telemetry"),
      ),
      npSum.length ? buildTable(["Namespace", "Policies", "Default-Deny Ingress", "Default-Deny Egress"], npSum.map((s) => [
        el("strong", { class: "mono", text: s.namespace }),
        String(s.policyCount),
        el("span", { class: `pill ${s.defaultDenyIngress ? "pill-ok" : "pill-warn"}`, text: s.defaultDenyIngress ? "Enforced" : "Open" }),
        el("span", { class: `pill ${s.defaultDenyEgress ? "pill-ok" : "pill-muted"}`, text: s.defaultDenyEgress ? "Enforced" : "Allow-All" }),
      ])) : null,
    ));
  }).catch(() => {});
  const vpcs = state.resources.filter((r) => r.kind === "network");
  const vms = state.resources.filter((r) => r.kind === "vm");

  const ingressRules = [
    { protocol: "TCP", port: 443, end_port: 443, cidr: "0.0.0.0/0" },
    { protocol: "TCP", port: 22, end_port: 22, cidr: "10.0.0.0/8" },
  ];
  const egressRules = [
    { protocol: "TCP", port: 443, end_port: 443, cidr: "0.0.0.0/0" },
  ];

  const nameIn = el("input", { type: "text", value: "web-ingress-sg" });
  const targetTypeSel = el("select", null,
    el("option", { value: "network", text: "Private VPC (network)" }),
    el("option", { value: "vm", text: "Single Virtual Machine (vm)" }),
    el("option", { value: "tag", text: "Label Tag (key=value)" }),
  );
  const targetValIn = el("input", { type: "text", value: (vpcs[0] && vpcs[0].id) || (vms[0] && vms[0].id) || "vpc-core", placeholder: "Resource ID or env=prod" });
  const allowWorldCb = el("input", { type: "checkbox" });
  const justIn = el("input", { type: "text", placeholder: "Required if 0.0.0.0/0 targets SSH/DB ports (22, 5432, 3389, 6443)" });
  const allowSmtpCb = el("input", { type: "checkbox" });

  const ingList = el("div");
  const egList = el("div");
  const errSlot = el("div");
  const outSlot = el("div");

  function renderRuleList(targetEl, arr) {
    targetEl.textContent = "";
    arr.forEach((rule, idx) => {
      const protoSel = el("select", null,
        ...["TCP", "UDP", "SCTP"].map((p) => el("option", { value: p, text: p, selected: rule.protocol === p ? "selected" : null })),
      );
      protoSel.addEventListener("change", () => { rule.protocol = protoSel.value; });
      const pStart = el("input", { type: "number", value: String(rule.port), min: "1", max: "65535", placeholder: "Port" });
      pStart.addEventListener("input", () => { rule.port = Number(pStart.value) || 1; });
      const pEnd = el("input", { type: "number", value: String(rule.end_port || rule.port), min: "1", max: "65535", placeholder: "End port" });
      pEnd.addEventListener("input", () => { rule.end_port = Number(pEnd.value) || rule.port; });
      const cidrIn = el("input", { type: "text", value: rule.cidr, placeholder: "CIDR (e.g. 10.0.0.0/8)" });
      cidrIn.addEventListener("input", () => { rule.cidr = cidrIn.value.trim(); });
      targetEl.appendChild(el("div", { class: "rule-row" },
        protoSel, pStart, pEnd, cidrIn,
        el("button", { class: "btn btn-sm btn-danger", type: "button", text: "Remove", onclick: () => { arr.splice(idx, 1); renderRuleList(targetEl, arr); } }),
      ));
    });
  }
  renderRuleList(ingList, ingressRules);
  renderRuleList(egList, egressRules);

  function buildPayload() {
    let targetVal = targetValIn.value.trim() || "default-vpc";
    if (targetTypeSel.value === "tag") {
      const parts = targetVal.split("=");
      targetVal = { [(parts[0] || "tier").trim()]: (parts[1] || "web").trim() };
    }
    return {
      name: nameIn.value.trim() || "web-ingress-sg",
      target_type: targetTypeSel.value,
      target_value: targetVal,
      ingress_rules: ingressRules.map((r) => ({ protocol: r.protocol, port: r.port, end_port: r.end_port, cidr: r.cidr })),
      egress_rules: egressRules.map((r) => ({ protocol: r.protocol, port: r.port, end_port: r.end_port, cidr: r.cidr })),
      allow_world_admin: allowWorldCb.checked,
      justification: justIn.value.trim(),
      allow_smtp_port_25: allowSmtpCb.checked,
    };
  }

  async function compileRules() {
    errSlot.textContent = "";
    outSlot.textContent = "";
    try {
      const res = await apiRequest("POST", `${scopeBase()}/firewalls/compile`, buildPayload());
      outSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Compiled Stateful NetworkPolicy (${res.manifest.metadata.name})` }),
          el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(res.yaml, "NetworkPolicy YAML") }),
          ),
        ),
        el("pre", { class: "code-box", text: res.yaml }),
      ));
      toast("Firewall rules validated & compiled", "ok");
    } catch (e) { errSlot.appendChild(renderActionableError(e)); }
  }

  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Stateful Security Group Builder" }),
      el("span", { class: "pill pill-ok", text: "Default-Deny Inbound · SMTP-25 Guard" }),
    ),
    errSlot,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Security Group Name" }), nameIn),
      el("div", { class: "field" }, el("label", { text: "Target Scope" }), targetTypeSel),
      el("div", { class: "field" }, el("label", { text: "Target ID or key=value" }), targetValIn),
    ),
    el("div", { class: "card-header", style: "margin-top:10px" },
      el("strong", { text: "Ingress Rules (Proto / Port / End Port / Source CIDR)" }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ Add Ingress Rule", onclick: () => { ingressRules.push({ protocol: "TCP", port: 8080, end_port: 8080, cidr: "10.0.0.0/8" }); renderRuleList(ingList, ingressRules); } }),
    ),
    ingList,
    el("div", { class: "card-header", style: "margin-top:14px" },
      el("strong", { text: "Egress Rules (DNS UDP/TCP 53 always allowed to kube-system)" }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ Add Egress Rule", onclick: () => { egressRules.push({ protocol: "TCP", port: 443, end_port: 443, cidr: "0.0.0.0/0" }); renderRuleList(egList, egressRules); } }),
    ),
    egList,
    el("div", { class: "form-row", style: "margin-top:12px" },
      el("label", { class: "check-row" }, allowWorldCb, el("span", { text: "Allow world-open (0.0.0.0/0) sensitive admin/DB port (requires justification)" })),
      el("label", { class: "check-row" }, allowSmtpCb, el("span", { text: "Override outbound SMTP port 25 abuse block" })),
    ),
    el("div", { class: "field", style: "margin-bottom:12px" }, el("label", { text: "Security Justification (audited)" }), justIn),
    el("div", { class: "page-actions" },
      el("button", { class: "btn btn-primary", type: "button", text: "Validate & Compile NetworkPolicy", onclick: compileRules }),
    ),
  ), outSlot);
}

/* ---------- WireGuard Site-to-Site VPN Wizard ---------- */
function renderVpn(container) {
  container.appendChild(pageHeader(t("navVpn"), t("vpnDesc"), "vpn", []));
  const firstVpc = state.resources.find((r) => r.kind === "network");
  const defaultCidr = (firstVpc && firstVpc.spec && firstVpc.spec.cidr) || "10.42.0.0/24";

  const nameIn = el("input", { type: "text", value: "hq-office" });
  const projCidrIn = el("input", { type: "text", value: defaultCidr });
  const remoteCidrsIn = el("input", { type: "text", value: "192.168.10.0/24, 192.168.20.0/24" });
  const tunnelCidrIn = el("input", { type: "text", value: "169.254.250.0/30" });
  const endpointIn = el("input", { type: "text", value: "vpn.office.example:51820" });
  const peerKeyIn = el("input", { type: "text", placeholder: "44-char base64 X25519 peer public key" });
  const listenPortIn = el("input", { type: "number", value: "51820" });
  const mtuIn = el("input", { type: "number", value: "1420" });
  const errSlot = el("div");
  const outSlot = el("div");

  function generateDemoPeerKey() {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    let bin = "";
    bytes.forEach((b) => { bin += String.fromCharCode(b); });
    peerKeyIn.value = btoa(bin);
    toast("Generated sample 32-byte X25519 public key for validation", "ok");
  }

  async function compileVpn() {
    errSlot.textContent = "";
    outSlot.textContent = "";
    try {
      const res = await apiRequest("POST", `${scopeBase()}/vpn/compile`, {
        name: nameIn.value.trim() || "hq-office",
        project_cidr: projCidrIn.value.trim(),
        remote_cidrs: remoteCidrsIn.value.split(",").map((s) => s.trim()).filter(Boolean),
        tunnel_cidr: tunnelCidrIn.value.trim(),
        peer_endpoint: endpointIn.value.trim(),
        peer_public_key: peerKeyIn.value.trim(),
        listen_port: Number(listenPortIn.value) || 51820,
        mtu: Number(mtuIn.value) || 1420,
      });
      outSlot.appendChild(el("div", { class: "grid-2", style: "margin-top:12px" },
        el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("h3", { class: "card-title", text: "Office Router Peer Config (wg0.conf)" }),
            el("button", { class: "btn btn-sm", type: "button", text: "Copy wg0.conf", onclick: () => copyText(res.office_peer_conf, "wg0.conf") }),
          ),
          el("div", { class: "card-sub", text: `Vault secret path: ${res.vault_secret_path} · Local key fingerprint: ${res.local_fingerprint}` }),
          el("pre", { class: "code-box", text: res.office_peer_conf }),
        ),
        el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("h3", { class: "card-title", text: `Vault-Backed Gateway Manifests (${res.manifests.length} objects)` }),
            el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(res.yaml, "WireGuard manifests") }),
          ),
          el("div", { class: "card-sub", text: "Zero plaintext private keys: mounted via Vault ExternalSecret (0400) with strict NetworkPolicy." }),
          el("pre", { class: "code-box", text: res.yaml }),
        ),
      ));
      toast("WireGuard site-to-site gateway compiled with zero CIDR overlap", "ok");
    } catch (e) { errSlot.appendChild(renderActionableError(e)); }
  }

  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "WireGuard Site-to-Site Tunnel Parameters" }),
      el("button", { class: "btn btn-sm", type: "button", text: "Generate Sample Peer Key", onclick: generateDemoPeerKey }),
    ),
    errSlot,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Tunnel Name" }), nameIn),
      el("div", { class: "field" }, el("label", { text: "Project VPC CIDR" }), projCidrIn),
      el("div", { class: "field" }, el("label", { text: "Remote Office CIDRs (comma-separated)" }), remoteCidrsIn),
    ),
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Peer Endpoint (host:port)" }), endpointIn),
      el("div", { class: "field" }, el("label", { text: "Tunnel /30 CIDR" }), tunnelCidrIn),
      el("div", { class: "field" }, el("label", { text: "Listen UDP Port" }), listenPortIn),
      el("div", { class: "field" }, el("label", { text: "MTU (1280-1420)" }), mtuIn),
    ),
    el("div", { class: "field", style: "margin-bottom:12px" }, el("label", { text: "Remote Peer X25519 Public Key (44-char base64)" }), peerKeyIn),
    el("button", { class: "btn btn-primary", type: "button", text: "Validate CIDRs & Compile WireGuard Gateway", onclick: compileVpn }),
  ), outSlot);
}

/* ---------- S3 Object Storage, Bucket Policies & Telemetry Drains ---------- */
async function renderStorageDrains(container) {
  container.appendChild(pageHeader(t("navStorageDrains"), t("storageDrainsDesc"), "storage-drains", [
    el("button", { class: "btn btn-primary btn-sm", type: "button", text: "+ Create S3 Bucket", onclick: () => openCreateView("bucket") }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [keysRes, drainsRes] = await Promise.all([
      apiGet(`${scopeBase()}/buckets/keys`).catch(() => ({ items: [] })),
      apiGet(`${scopeBase()}/drains`).catch(() => ({ items: [] })),
    ]);
    slot.textContent = "";
    const buckets = state.resources.filter((r) => r.kind === "bucket");
    const keys = keysRes.items || [];
    const drains = drainsRes.items || [];

    // 1. Project S3 Buckets & Scoped Keys
    const secretBanner = el("div");
    const bNameIn = el("input", { type: "text", value: (buckets[0] && buckets[0].name) || `${state.project}-assets`, placeholder: "bucket-name" });
    const permSel = el("select", null,
      el("option", { value: "read-write", text: "read-write" }),
      el("option", { value: "read-only", text: "read-only" }),
    );
    const keyErr = el("div");
    const keysCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Project-Scoped S3 Access Keys (${keys.length})` }),
        el("span", { class: "pill pill-info", text: `${buckets.length} Active S3 Buckets` }),
      ),
      secretBanner,
      keyErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Bucket Name" }), bNameIn),
        el("div", { class: "field" }, el("label", { text: "Permissions" }), permSel),
        el("div", { class: "field", style: "justify-content:flex-end" },
          el("button", {
            class: "btn btn-primary",
            type: "button",
            text: "Mint S3 Access Key",
            onclick: async () => {
              keyErr.textContent = "";
              secretBanner.textContent = "";
              try {
                const issued = await apiRequest("POST", `${scopeBase()}/buckets/keys`, {
                  bucket_name: bNameIn.value.trim(),
                  permissions: permSel.value,
                });
                secretBanner.appendChild(el("div", { class: "secret-once" },
                  el("strong", { text: "Copy your S3 Secret Access Key now — it is hashed (SHA-256) and never shown again:" }),
                  el("div", { class: "mono", style: "margin-top:6px", text: `AWS_ACCESS_KEY_ID=${issued.key.access_key_id}\nAWS_SECRET_ACCESS_KEY=${issued.secret_access_key}` }),
                  el("button", { class: "btn btn-sm", style: "margin-top:8px", type: "button", text: "Copy Credentials", onclick: () => copyText(`AWS_ACCESS_KEY_ID=${issued.key.access_key_id}\nAWS_SECRET_ACCESS_KEY=${issued.secret_access_key}`, "S3 credentials") }),
                ));
                toast(`Minted S3 key ${issued.key.access_key_id}`, "ok");
                const refreshed = await apiGet(`${scopeBase()}/buckets/keys`).catch(() => ({ items: [] }));
                keysTblSlot.textContent = "";
                paintKeysTable(refreshed.items || []);
              } catch (e) { keyErr.appendChild(renderActionableError(e)); }
            },
          }),
        ),
      ),
    );
    const keysTblSlot = el("div");
    function paintKeysTable(rows) {
      keysTblSlot.textContent = "";
      if (!rows.length) {
        keysTblSlot.appendChild(el("div", { class: "card-sub", text: "No S3 access keys minted for this project yet." }));
        return;
      }
      keysTblSlot.appendChild(buildTable(["Access Key ID", "Bucket", "Permissions", "Status", "Created", "Action"],
        rows.map((k) => [
          el("span", { class: "mono", text: k.access_key_id }),
          el("span", { class: "mono", text: k.bucket_name }),
          k.permissions,
          statusPill(k.revoked_at ? "revoked" : "active"),
          formatDate(k.created_at),
          k.revoked_at ? el("span", { class: "mono", text: "—" }) : el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: t("revoke"),
            onclick: async () => {
              try {
                await apiRequest("POST", `${scopeBase()}/buckets/keys/${encodeURIComponent(k.id)}/revoke`, {});
                toast(`Revoked S3 key ${k.access_key_id}`, "warn");
                renderView();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ]),
      ));
    }
    paintKeysTable(keys);
    keysCard.appendChild(keysTblSlot);

    // 2. TLS-Only Bucket Policy & Lifecycle Compiler
    const polBucketIn = el("input", { type: "text", value: (buckets[0] && buckets[0].name) || `${state.project}-assets` });
    const pubReadCb = el("input", { type: "checkbox" });
    const expireDaysIn = el("input", { type: "number", value: "90" });
    const polOut = el("div");
    const policyCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "TLS-Only Bucket Policy & Lifecycle Compiler" }),
        el("span", { class: "pill pill-ok", text: "DenyInsecureTransport Enforced" }),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Bucket Name" }), polBucketIn),
        el("div", { class: "field" }, el("label", { text: "Auto-Expire Objects After (days)" }), expireDaysIn),
      ),
      el("label", { class: "check-row", style: "margin-bottom:10px" }, pubReadCb, el("span", { text: "Allow explicit anonymous s3:GetObject (public static assets only)" })),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Compile Policy & Lifecycle JSON",
        onclick: async () => {
          polOut.textContent = "";
          try {
            const res = await apiRequest("POST", `${scopeBase()}/buckets/policy`, {
              bucket_name: polBucketIn.value.trim(),
              public_read: pubReadCb.checked,
              lifecycle_rules: [{ id: "expire-old", prefix: "", expiration_days: Number(expireDaysIn.value) || 90, abort_incomplete_multipart_days: 7 }],
            });
            const txt = JSON.stringify({ policy: res.policy, lifecycle: res.lifecycle }, null, 2);
            polOut.appendChild(el("div", { style: "margin-top:10px" },
              el("button", { class: "btn btn-sm", type: "button", text: "Copy JSON", onclick: () => copyText(txt, "Bucket policy JSON") }),
              el("pre", { class: "code-box", style: "margin-top:6px", text: txt }),
            ));
          } catch (e) { polOut.appendChild(renderActionableError(e)); }
        },
      }),
      polOut,
    );

    // 3. Namespace-Isolated Telemetry Drains
    const dNameIn = el("input", { type: "text", value: "siem-logs" });
    const dTypeSel = el("select", null,
      ...["otlp-http", "syslog-tls", "loki", "http-json"].map((x) => el("option", { value: x, text: x })),
    );
    const dUrlIn = el("input", { type: "text", value: "https://siem.example.eu/v1/logs" });
    const dAllowIn = el("input", { type: "text", value: "siem.example.eu" });
    const dErr = el("div");
    const drainsCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Namespace-Isolated Telemetry Drains (${drains.length})` }),
        el("span", { class: "pill pill-info", text: "TLS-Only · Vault Credentials" }),
      ),
      dErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Drain Name" }), dNameIn),
        el("div", { class: "field" }, el("label", { text: "Protocol" }), dTypeSel),
        el("div", { class: "field" }, el("label", { text: "Encrypted Endpoint URL" }), dUrlIn),
        el("div", { class: "field" }, el("label", { text: "Allowed Egress Hosts (comma)" }), dAllowIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Register Telemetry Drain",
        onclick: async () => {
          dErr.textContent = "";
          try {
            const res = await apiRequest("POST", `${scopeBase()}/drains`, {
              name: dNameIn.value.trim(),
              drain_type: dTypeSel.value,
              endpoint_url: dUrlIn.value.trim(),
              allowed_egress_hosts: dAllowIn.value.split(",").map((s) => s.trim()).filter(Boolean),
              signals: ["logs", "metrics"],
            });
            toast(`Drain ${res.drain.name} created`, "ok");
            renderView();
          } catch (e) { dErr.appendChild(renderActionableError(e)); }
        },
      }),
      drains.length ? el("div", { style: "margin-top:12px" }, buildTable(["Name", "Type", "Endpoint", "Signals", "Vault Secret", "Manifests"],
        drains.map((d) => [
          el("strong", { text: d.name }),
          el("span", { class: "mono", text: d.drain_type }),
          el("span", { class: "mono", text: d.endpoint_url }),
          (d.signals || []).join(", "),
          el("span", { class: "mono", text: d.vault_secret_path }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "View YAML",
            onclick: async () => {
              try {
                const m = await apiGet(`${scopeBase()}/drains/${encodeURIComponent(d.id)}/manifests`);
                const drainBtns = [
                  el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(m.yaml, "Drain manifests") }),
                ];
                if (state.me && state.me.live_k8s) {
                  drainBtns.push(el("button", {
                    class: "btn btn-sm btn-primary",
                    type: "button",
                    text: "Apply Live (apps-int)",
                    onclick: async () => {
                      try {
                        const ap = await apiRequest("POST", "/v1/live/apply/log-drain", {
                          namespace: "apps-int",
                          manifest: { metadata: { name: d.name }, spec: { endpoint_url: d.endpoint_url, drain_type: d.drain_type }, yaml: m.yaml },
                        });
                        toast(`${ap.action} live log drain ${ap.namespace}/${ap.name}`, "ok");
                        closeModal();
                      } catch (e) { toast(e.message, "err"); }
                    },
                  }));
                }
                if (state.me && state.me.live_gitlab) {
                  drainBtns.push(el("button", {
                    class: "btn btn-sm",
                    type: "button",
                    text: "Open GitOps MR",
                    onclick: async () => {
                      try {
                        const mr = await apiRequest("POST", "/v1/live/gitlab/observability-mr", { kind: "log-drain", name: d.name, yaml: m.yaml });
                        toast(`Opened GitLab MR !${mr.iid} (${mr.sourceBranch})`, "ok");
                      } catch (e) { toast(e.message, "err"); }
                    },
                  }));
                }
                drainBtns.push(el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }));
                openModal(`Drain Manifests: ${d.name}`, el("pre", { class: "code-box", text: m.yaml }), drainBtns);
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ]),
      )) : el("div", { class: "card-sub", style: "margin-top:10px", text: "No external telemetry drains configured for this project." }),
    );

    slot.appendChild(keysCard);
    slot.appendChild(policyCard);

    // 2b. Ransomware-Resilient WORM / S3 Object-Lock Policy Compiler
    const wBktIn = el("input", { type: "text", value: `${state.org}-worm-backups` });
    const wDaysIn = el("input", { type: "number", value: "35", min: "30" });
    const wLegalCb = el("input", { type: "checkbox" });
    wLegalCb.addEventListener("change", () => { if (wLegalCb.checked && Number(wDaysIn.value) < 3650) wDaysIn.value = "3650"; });
    const wOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Ransomware-Resilient WORM / S3 Object-Lock Policy Compiler" }),
        el("span", { class: "pill pill-ok", text: "COMPLIANCE Mode · Append-Only Writer · L123-22 Ready" }),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Off-Site Backup Bucket" }), wBktIn),
        el("div", { class: "field" }, el("label", { text: "Retention Days (>=30 operational / >=3650 legal)" }), wDaysIn),
      ),
      el("label", { class: "check-row", style: "margin-bottom:10px" }, wLegalCb, el("span", { text: "French Code de commerce art. L123-22 10-year legal archive (3650d minimum)" })),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Compile WORM Object-Lock & Append-Only Writer Policy",
        onclick: async () => {
          wOut.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/buckets/worm`, {
              bucket_name: wBktIn.value.trim(),
              retention_days: Number(wDaysIn.value),
              legal_archive: wLegalCb.checked,
            });
            const txt = JSON.stringify(r, null, 2);
            wOut.appendChild(el("div", { style: "margin-top:10px" },
              el("button", { class: "btn btn-sm", type: "button", text: "Copy WORM Policy JSON", onclick: () => copyText(txt, "WORM policy JSON") }),
              el("pre", { class: "code-box", style: "margin-top:6px", text: txt }),
            ));
          } catch (e) { wOut.appendChild(renderActionableError(e)); }
        },
      }),
      wOut,
    ));

    slot.appendChild(drainsCard);

    // 4. SigV4 Presigned S3 URL Minter & Tunable Tenant Alert Thresholds
    const psBktIn = el("input", { type: "text", value: (buckets[0] && buckets[0].name) || `${state.project}-assets` });
    const psKeyIn = el("input", { type: "text", value: "exports/report-2026.csv" });
    const psMethSel = el("select", null, el("option", { value: "GET", text: "GET (download)" }), el("option", { value: "PUT", text: "PUT (upload)" }));
    const psExpIn = el("input", { type: "number", value: "900", min: "60", max: "604800" });
    const psAkIn = el("input", { type: "text", placeholder: "SWIRL... access key ID" });
    const psSkIn = el("input", { type: "password", placeholder: "Secret access key (never stored)" });
    const psOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "SigV4 Presigned S3 Object URL Minter" }),
        el("span", { class: "pill pill-info", text: "HTTPS-Only · Max 7 Days (604800s)" }),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Bucket" }), psBktIn),
        el("div", { class: "field" }, el("label", { text: "Object Key" }), psKeyIn),
        el("div", { class: "field" }, el("label", { text: "Method" }), psMethSel),
        el("div", { class: "field" }, el("label", { text: "Expiry (seconds)" }), psExpIn),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Access Key ID" }), psAkIn),
        el("div", { class: "field" }, el("label", { text: "Secret Access Key" }), psSkIn),
      ),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Mint SigV4 Presigned URL",
        onclick: async () => {
          psOut.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/buckets/presign`, {
              bucket_name: psBktIn.value.trim(), object_key: psKeyIn.value.trim(),
              method: psMethSel.value, expires_seconds: Number(psExpIn.value) || 900,
              access_key_id: psAkIn.value.trim(), secret_access_key: psSkIn.value,
            });
            psOut.appendChild(el("div", { style: "margin-top:10px" },
              el("button", { class: "btn btn-sm", type: "button", text: "Copy URL", onclick: () => copyText(r.url, "Presigned URL") }),
              el("pre", { class: "code-box", style: "margin-top:6px", text: r.url }),
            ));
          } catch (e) { psOut.appendChild(renderActionableError(e)); }
        },
      }),
      psOut,
    ));

    const alCpuIn = el("input", { type: "number", value: "0.10", step: "0.01" });
    const alVolIn = el("input", { type: "number", value: "0.85", step: "0.05" });
    const alPgIn = el("input", { type: "number", value: "30", step: "5" });
    const alBktIn = el("input", { type: "number", value: "0.85", step: "0.05" });
    const alOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Tunable Tenant-Scoped PrometheusRule Alert Thresholds" }),
        el("span", { class: "pill pill-ok", text: `Namespace-Pinned: tenant-${state.org}-${state.project}` }),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "VM CPU Steal Ratio (0.02..0.50)" }), alCpuIn),
        el("div", { class: "field" }, el("label", { text: "Volume Used Ratio (0.50..0.95)" }), alVolIn),
        el("div", { class: "field" }, el("label", { text: "PostgreSQL Lag (5..300s)" }), alPgIn),
        el("div", { class: "field" }, el("label", { text: "S3 Quota Ratio (0.50..0.98)" }), alBktIn),
      ),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Compile Namespace-Isolated PrometheusRule",
        onclick: async () => {
          alOut.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/alerts/compile`, {
              thresholds: {
                vm_cpu_steal_ratio: Number(alCpuIn.value),
                volume_used_ratio: Number(alVolIn.value),
                postgres_lag_seconds: Number(alPgIn.value),
                bucket_used_ratio: Number(alBktIn.value),
              },
            });
            alOut.appendChild(el("div", { style: "margin-top:10px" },
              el("button", { class: "btn btn-sm", type: "button", text: "Copy PrometheusRule YAML", onclick: () => copyText(r.yaml, "PrometheusRule YAML") }),
              el("pre", { class: "code-box", style: "margin-top:6px", text: r.yaml }),
            ));
          } catch (e) { alOut.appendChild(renderActionableError(e)); }
        },
      }),
      alOut,
    ));

    // 5. Shared RWX File Volume Claim Compiler (Longhorn RWX / External NAS NFS)
    const rwxNameIn = el("input", { type: "text", value: `${state.project}-shared-media`, placeholder: "shared-media" });
    const rwxSizeIn = el("input", { type: "number", value: "25", min: "5", max: "2000" });
    const rwxScSel = el("select", null,
      el("option", { value: "longhorn-rwx", text: "longhorn-rwx (NFSv4 Share Manager + Longhorn backup)" }),
      el("option", { value: "nas-nfs", text: "nas-nfs (External NAS NFSv4)" }),
    );
    const rwxOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Shared ReadWriteMany (RWX) File Volume Manager" }),
        el("span", { class: "pill pill-info", text: "Quota-Checked · Multi-Replica POSIX" }),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Volume Claim Name" }), rwxNameIn),
        el("div", { class: "field" }, el("label", { text: "Size (GiB)" }), rwxSizeIn),
        el("div", { class: "field" }, el("label", { text: "RWX StorageClass" }), rwxScSel),
      ),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Compile Quota-Checked RWX PVC",
        onclick: async () => {
          rwxOut.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/volumes/shared-rwx`, {
              name: rwxNameIn.value.trim(),
              size_gib: Number(rwxSizeIn.value) || 25,
              storage_class: rwxScSel.value,
            });
            rwxOut.appendChild(el("div", { style: "margin-top:10px" },
              el("div", { class: "page-actions", style: "margin-bottom:8px" },
                el("span", { class: "pill pill-ok", text: `Protocol: ${r.protocol}` }),
                el("span", { class: "pill pill-info", text: `Quota After: ${r.quotaAfterGiB} / ${r.quotaLimitGiB} GiB` }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy PVC YAML", onclick: () => copyText(r.yaml, "RWX PVC YAML") }),
              ),
              el("div", { class: "card-sub", style: "margin-bottom:6px", text: r.advisory }),
              renderCodeBox(r.yaml, "yaml"),
            ));
          } catch (e) { rwxOut.appendChild(renderActionableError(e)); }
        },
      }),
      rwxOut,
    ));
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

/* ---------- VMware vSphere / RVTools Migration Studio ---------- */
function renderVmwareMigration(container) {
  container.appendChild(pageHeader(t("navVmware"), t("vmwareDesc"), "vmware", []));
  const sampleCsv = [
    "VM,OS,CPUs,Memory,DisksGiB,firmware,network,has_snapshots,has_rdm",
    "erp-app-01,Ubuntu 24.04 LTS,4,8192,80;200,efi,corp-vlan,false,false",
    "ad-dc-01,Windows Server 2022,4,16384,120,efi,corp-vlan,true,false",
    "legacy-san-db,RHEL 9,8,32768,100;500,efi,db-vlan,false,true",
  ].join("\n");
  const csvIn = el("textarea", { rows: "7" });
  csvIn.value = sampleCsv;
  const nsIn = el("input", { type: "text", value: `tenant-${state.org}-${state.project}` });
  const errSlot = el("div");
  const outSlot = el("div");

  async function runPlan() {
    errSlot.textContent = "";
    outSlot.textContent = "";
    try {
      const res = await apiRequest("POST", "/migrations/vmware/plan", {
        csv_text: csvIn.value,
        namespace: nsIn.value.trim() || `tenant-${state.org}-${state.project}`,
      });
      outSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-top:12px" },
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Total VMs" }), el("div", { class: "kpi-value", text: String(res.vm_count) }), el("div", { class: "kpi-meta", text: `${res.linux_vm_count} Linux · ${res.windows_vm_count} Windows` })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Fixed Migration Quote" }), el("div", { class: "kpi-value", text: formatEur(res.fixed_migration_fee_eur) }), el("div", { class: "kpi-meta", text: "150 EUR Linux / 250 EUR Windows" })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Swirl Monthly Hosting" }), el("div", { class: "kpi-value", style: "color:var(--ok)", text: formatEur(res.monthly_hosting_eur) })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Blockers / Warnings" }), el("div", { class: "kpi-value", text: `${(res.blockers || []).length} / ${(res.warnings || []).length}` })),
      ));
      if ((res.blockers || []).length || (res.warnings || []).length) {
        outSlot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" }, el("h3", { class: "card-title", text: "Pre-Migration Audit Findings" })),
          ...(res.blockers || []).map((b) => el("div", { class: "err-callout", style: "margin-bottom:8px" }, el("div", { class: "err-title", text: "Blocker (must resolve before cut-over)" }), el("div", { text: b }))),
          ...(res.warnings || []).map((w) => el("div", { class: "secret-once", style: "margin-bottom:8px" }, el("strong", { text: "Warning: " }), el("span", { text: w }))),
        ));
      }
      outSlot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" }, el("h3", { class: "card-title", text: "VM Size Mapping & Fixed Quote" })),
        buildTable(["VM", "Guest OS", "Source", "Swirl Size", "Hosting EUR/mo", "Migration Fee"],
          (res.vms || []).map((v) => [
            el("strong", { text: v.name }),
            el("span", { class: `pill ${v.os_family === "windows" ? "pill-warn" : "pill-info"}`, text: `${v.os_family}: ${v.guest_os}` }),
            `${v.source_vcpus}c / ${Math.round(v.source_memory_mib / 1024)}G / [${v.source_disks_gib.join("+")}G]`,
            el("span", { class: "mono", text: v.target_size }),
            formatEur(v.monthly_hosting_eur),
            formatEur(v.fixed_migration_fee_eur),
          ])),
      ));
      outSlot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: "Generated KubeVirt VirtualMachine & CDI DataVolume YAML" }),
          el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(res.yaml || "", "KubeVirt migration YAML") }),
            el("button", { class: "btn btn-sm", type: "button", text: "Download YAML", onclick: () => downloadFile(`${state.org}-vmware-kubevirt.yaml`, res.yaml || "", "text/yaml") }),
          ),
        ),
        el("pre", { class: "code-box", text: res.yaml || "" }),
      ));
      toast(`Planned migration for ${res.vm_count} VMware VMs`, "ok");
    } catch (e) { errSlot.appendChild(renderActionableError(e)); }
  }

  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "RVTools / vSphere Inventory Input (CSV)" }),
      el("span", { class: "pill pill-info", text: "Linux + Windows VirtIO/UEFI/TPM 2.0" }),
    ),
    errSlot,
    el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "Target Kubernetes Namespace" }), nsIn),
    el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "RVTools CSV Rows" }), csvIn),
    el("button", { class: "btn btn-primary", type: "button", text: "Analyze Estate & Generate KubeVirt Manifests", onclick: runPlan }),
  ), outSlot);
}

/* ---------- Organization Governance & EU Data Act Zero-Fee Exit Hub ---------- */
async function renderOrgExit(container) {
  container.appendChild(pageHeader(t("navOrgExit"), t("orgExitDesc"), "org-exit", [
    (state.me && state.me.live_k8s) ? el("button", {
      class: "btn btn-sm btn-primary",
      type: "button",
      text: "EU Data Act Exit Proof (.md)",
      onclick: async () => {
        const eSlot = el("div", { class: "card-sub", text: "Generating SHA-256 EU Data Act live exit & portability proof…" });
        let cachedMd = "";
        openModal("Swirl Cloud — EU Data Act Live Exit & Portability Checklist", eSlot, [
          el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Download .md", onclick: () => { if (cachedMd) downloadFile("swirl-eu-data-act-exit-proof.md", cachedMd, "text/markdown"); } }),
          el("button", { class: "btn btn-sm", type: "button", text: "Copy Markdown", onclick: () => { if (cachedMd) copyText(cachedMd); } }),
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        try {
          const res = await apiGet("/v1/live/exit/checklist");
          cachedMd = res.markdown || "";
          const sm = res.summary || {};
          eSlot.textContent = "";
          eSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Portability Readiness", `${sm.readinessPct ?? 0}%`, `${sm.passed || 0} / ${sm.total || 0} controls passing`),
            kpiCard("Proof SHA-256", (res.integritySha256 || "").slice(0, 12), "EU Reg. 2023/2854"),
          ));
          eSlot.appendChild(buildTable(["Portability Control", "Status", "Live Evidence"], (res.checks || []).map((c) => [
            el("strong", { text: c.control }),
            el("span", { class: `pill ${c.status === "pass" ? "pill-ok" : "pill-warn"}`, text: c.status.toUpperCase() }),
            el("span", { class: "mono", style: "font-size:12px", text: c.evidence }),
          ])));
        } catch (e) {
          eSlot.textContent = "";
          eSlot.appendChild(renderActionableError(e));
        }
      },
    }) : null,
  ].filter(Boolean)));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [orgQuotas, orgPolicy] = await Promise.all([
      apiGet(`/orgs/${encodeURIComponent(state.org)}/quotas`).catch(() => null),
      apiGet(`/orgs/${encodeURIComponent(state.org)}/policy`).catch(() => null),
    ]);
    slot.textContent = "";

    if (orgQuotas) {
      const u = orgQuotas.used || {};
      slot.appendChild(el("div", { class: "kpi-grid" },
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: `Org ${state.org} Active Spend` }), el("div", { class: "kpi-value", text: formatEur(u.monthly_eur) })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Org Total vCPU" }), el("div", { class: "kpi-value", text: String(u.vcpu ?? 0) })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Org Total RAM (MiB)" }), el("div", { class: "kpi-value", text: String(u.memory_mib ?? 0) })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Org Storage (GiB)" }), el("div", { class: "kpi-value", text: String(u.volume_gib ?? 0) })),
      ));
    }

    // Org Policy & Kill-Switch Card
    const polErr = el("div");
    const orgCeilIn = el("input", { type: "number", value: String((orgPolicy && orgPolicy.monthly_ceiling_eur) ?? 2000) });
    const dualIn = el("input", { type: "number", value: String((orgPolicy && orgPolicy.dual_approval_threshold_eur) ?? 250) });
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Organization Order Policy & Kill-Switch (${state.org})` }),
        el("div", { class: "page-actions" },
          el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: "Suspend Org",
            onclick: () => openConfirmModal(
              `Suspend Organization ${state.org}`,
              `Type "${state.org}" to trigger the abuse kill-switch (stops workloads and revokes org keys).`,
              state.org,
              async () => {
                await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/suspend`, { reason: "console operator kill-switch" });
                toast(`Organization ${state.org} SUSPENDED`, "warn");
                renderView();
              },
            ),
          }),
          el("button", {
            class: "btn btn-sm btn-ok",
            type: "button",
            text: "Unsuspend Org",
            onclick: async () => {
              try {
                await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/unsuspend`, { reason: "console operator lift" });
                toast(`Organization ${state.org} unsuspended`, "ok");
                renderView();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ),
      ),
      polErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Org Monthly Spending Ceiling (EUR)" }), orgCeilIn),
        el("div", { class: "field" }, el("label", { text: "Dual-Approval Order Threshold (EUR)" }), dualIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Save Org Policy",
        onclick: async () => {
          polErr.textContent = "";
          try {
            await apiRequest("PUT", `/orgs/${encodeURIComponent(state.org)}/policy`, {
              monthly_ceiling_eur: Number(orgCeilIn.value),
              dual_approval_threshold_eur: Number(dualIn.value),
            });
            toast("Organization policy updated", "ok");
          } catch (e) { polErr.appendChild(renderActionableError(e)); }
        },
      }),
    ));

    // EU Data Act Zero-Fee Exit Generator
    const noticeIn = el("input", { type: "number", value: "30", min: "1", max: "60" });
    const transIn = el("input", { type: "number", value: "30", min: "30", max: "210" });
    const retIn = el("input", { type: "number", value: "30", min: "30" });
    const exitErr = el("div");
    const exitOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "EU Data Act Zero-Fee Exit & Switching Pack (Reg. EU 2023/2854)" }),
        el("span", { class: "pill pill-ok", text: "EUR 0.00 Switching & Egress Fee" }),
      ),
      exitErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Notice Period (<=60d)" }), noticeIn),
        el("div", { class: "field" }, el("label", { text: "Transition Window (>=30d)" }), transIn),
        el("div", { class: "field" }, el("label", { text: "Post-Exit Retrieval (>=30d)" }), retIn),
      ),
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Generate SHA-256 Exit Schedule & OpenTofu Export",
        onclick: async () => {
          exitErr.textContent = "";
          exitOut.textContent = "";
          try {
            const res = await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/data-act/exit`, {
              notice_days: Number(noticeIn.value),
              transition_days: Number(transIn.value),
              post_exit_retrieval_days: Number(retIn.value),
              switching_fee_eur: 0.0,
              egress_fee_eur: 0.0,
              project_id: state.project,
            });
            const sch = res.schedule;
            exitOut.appendChild(el("div", { style: "margin-top:12px" },
              el("div", { class: "page-actions", style: "margin-bottom:10px" },
                el("button", { class: "btn btn-sm btn-ok", type: "button", text: "Download Exit Schedule JSON", onclick: () => downloadFile(`${state.org}-data-act-exit.json`, JSON.stringify(res, null, 2), "application/json") }),
                res.opentofu_hcl ? el("button", { class: "btn btn-sm", type: "button", text: "Download Full Org OpenTofu (.tf)", onclick: () => downloadFile(`${state.org}-exit.tf`, res.opentofu_hcl, "text/plain") }) : null,
                el("span", { class: "mono", style: "color:var(--muted)", text: `SHA-256: ${String(sch.manifestSha256 || "").slice(0, 20)}...` }),
              ),
              el("div", { class: "card-sub", text: `Transition completes by ${sch.transitionCompletesBy} · Cryptographic erasure after ${sch.cryptographicErasureDate} · ${res.resource_count} exported resources` }),
              buildTable(["Data Class", "Open Standard Format"],
                (sch.exportableDataInventory || []).map((d) => [el("span", { class: "mono", text: d.id }), d.format])),
            ));
            toast("EU Data Act zero-fee exit package generated", "ok");
          } catch (e) { exitErr.appendChild(renderActionableError(e)); }
        },
      }),
      exitOut,
    ));

    // Live 11-Domain Sovereign Exit Readiness Matrix (./install.sh --export)
    const expSlot = el("div", { class: "card-sub", text: t("loading") });
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live 11-Domain Sovereign Exit Export Readiness (./install.sh --export)" }),
          el("div", { class: "card-sub", text: "Verifies live availability across all 11 Data Act sovereign export domains with mandatory customer-key encryption for Vault KV and offline SHA-256 manifest verification." }),
        ),
        el("span", { class: "pill pill-ok", text: "11-Domain Contract" }),
      ),
      expSlot,
    ));
    apiGet("/v1/live/export/readiness").then((er) => {
      expSlot.textContent = "";
      expSlot.appendChild(el("div", { class: "page-actions", style: "margin-bottom:10px" },
        el("span", { class: `pill ${er.readyDomains === er.totalDomains ? "pill-ok" : "pill-info"}`, text: `${er.readyDomains}/${er.totalDomains} Domains Ready` }),
        el("button", { class: "btn btn-sm", type: "button", text: "Copy Export CLI", onclick: () => copyText(er.cliCommand || "", "Export CLI command") }),
        el("button", { class: "btn btn-sm", type: "button", text: "Copy Offline Verify CLI", onclick: () => copyText(er.verifyCommand || "", "Offline verify command") }),
      ));
      expSlot.appendChild(el("pre", { class: "code-box", style: "margin-bottom:10px", text: `${er.cliCommand}\n${er.verifyCommand}` }));
      expSlot.appendChild(buildTable(["Export Domain", "Status", "Live Cluster Evidence"], (er.domains || []).map((d) => [
        el("strong", { class: "mono", text: d.domain }),
        el("span", { class: `pill ${d.ready ? "pill-ok" : "pill-muted"}`, text: d.ready ? "Ready" : "Offline" }),
        d.liveEvidence || "—",
      ])));
    }).catch((e) => { expSlot.textContent = ""; expSlot.appendChild(renderActionableError(e)); });
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

/* ---------- Hierarchical Config, Write-Only Secrets & Webhooks Studio ---------- */
async function renderConfigWebhooks(container) {
  container.appendChild(pageHeader(t("navConfigWebhooks"), t("configWebhooksDesc"), "config-webhooks", [
    (state.me && state.me.live_k8s) ? el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "ConfigMap Size & Leak Audit",
      onclick: async () => {
        const cSlot = el("div", { class: "card-sub", text: "Scanning ConfigMap etcd footprints (1 MiB ceiling) and secret-like key names…" });
        openModal("Live ConfigMap Size & Secret-Leak Hygiene Audit", cSlot, [
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        try {
          const res = await apiGet("/v1/live/configmaps/audit");
          const smC = res.summary || {};
          const cms = res.largestConfigMaps || [];
          const susp = res.suspiciousKeys || [];
          cSlot.textContent = "";
          cSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("ConfigMaps Audited", String(smC.configMapsAudited || 0), `Largest: ${smC.largestSizeKiB ?? 0} KiB`),
            kpiCard("etcd Size Watch (>500 KiB)", String((smC.over500KiB || 0) + (smC.over750KiB || 0)), `${smC.over750KiB || 0} critical (>750 KiB)`),
            kpiCard("Suspicious Secret Keys", String(smC.suspiciousKeysCount || 0), "Key names only (values unread)"),
          ));
          if (susp.length) {
            cSlot.appendChild(el("div", { class: "callout warn", style: "margin-bottom:10px", text: `Flagged ${susp.length} key name(s) that may belong in Vault/ExternalSecrets instead of plaintext ConfigMaps.` }));
            cSlot.appendChild(buildTable(["Namespace", "ConfigMap", "Suspicious Key Name"], susp.slice(0, 20).map((s) => [s.namespace, el("span", { class: "mono", text: s.configMap }), el("strong", { class: "mono", text: s.key })])));
          }
          cSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:10px 0 6px", text: "Largest ConfigMaps (vs 1,024 KiB etcd limit)" }));
          cSlot.appendChild(buildTable(["Namespace / Name", "Keys", "Size KiB", "etcd %", "Status"], cms.slice(0, 25).map((c) => [
            el("strong", { class: "mono", style: "font-size:12px", text: `${c.namespace}/${c.name}` }),
            String(c.keysCount),
            el("span", { class: "mono", text: `${c.sizeKiB} KiB` }),
            `${c.etcdLimitPct}%`,
            el("span", { class: `pill ${c.status === "ok" ? "pill-ok" : (c.status === "watch" ? "pill-warn" : "pill-err")}`, text: c.status }),
          ])));
        } catch (e) {
          cSlot.textContent = "";
          cSlot.appendChild(renderActionableError(e));
        }
      },
    }) : null,
  ].filter(Boolean)));
  const envFilterSel = el("select", { style: "max-width:140px" },
    ...["int", "uat", "prod"].map((e) => el("option", { value: e, text: e })),
  );
  const appFilterIn = el("input", { type: "text", value: "", placeholder: "Optional app filter (e.g. web)", style: "max-width:200px" });
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);

  async function loadAll() {
    slot.textContent = t("loading");
    try {
      const envVal = envFilterSel.value || "int";
      const appVal = appFilterIn.value.trim();
      const qs = `?env=${encodeURIComponent(envVal)}${appVal ? `&app=${encodeURIComponent(appVal)}` : ""}`;
      const [cfg, wh] = await Promise.all([
        apiGet(`${scopeBase()}/config${qs}`),
        apiGet(`${scopeBase()}/webhooks`).catch(() => ({ items: [] })),
      ]);
      slot.textContent = "";

      // 0. Live HashiCorp Vault KV v2 Write-Only Application Secrets Backend
      const isLiveVault = Boolean(state.me && state.me.live_vault);
      if (isLiveVault) {
        const vAppIn = el("input", { type: "text", value: appVal || state.project || "shop", placeholder: "app slug (e.g. shop)" });
        const vEnvSel = el("select", null, ...["int", "uat", "prod", "preview"].map((x) => el("option", { value: x, text: x, selected: x === envVal ? "selected" : null })));
        const vSubIn = el("input", { type: "text", value: "app", placeholder: "subpath (default: app)" });
        const vKeyIn = el("input", { type: "text", placeholder: "SECRET_KEY_NAME" });
        const vValIn = el("input", { type: "password", placeholder: "Write-only value (cleared immediately after save)" });
        const vDotenvIn = el("textarea", { rows: "2", placeholder: "KEY_A=value1\nKEY_B=value2" });
        const vErr = el("div");
        const vMetaSlot = el("div", { class: "card-sub", style: "margin:8px 0", text: "Click Load Vault Metadata to inspect current version & managed key names (values are never readable)." });

        const loadVaultMeta = async () => {
          vErr.textContent = "";
          vMetaSlot.textContent = "Querying live HashiCorp Vault metadata…";
          try {
            const a = vAppIn.value.trim();
            const e = vEnvSel.value;
            const s = vSubIn.value.trim() || "app";
            const res = await apiGet(`/v1/live/vault/apps/${encodeURIComponent(a)}/${encodeURIComponent(e)}?subkey=${encodeURIComponent(s)}`);
            const m = res.metadata || {};
            vMetaSlot.textContent = "";
            if (!m.exists) {
              vMetaSlot.appendChild(el("div", { class: "callout info", text: `Path secret/apps/${a}/${e}/${s} does not exist yet in Vault. Existing subpaths in ${a}/${e}: ${(res.paths || []).join(", ") || "none"}.` }));
            } else {
              vMetaSlot.appendChild(el("div", { class: "callout ok" },
                el("strong", { text: `LIVE Vault secret/apps/${a}/${e}/${s} · v${m.currentVersion}` }),
                el("div", { text: `Updated: ${formatDate(m.updatedTime)} by ${m.updatedBy || "platform"} · Plaintext readable by Console: NO (write-only Vault policy)` }),
                el("div", { style: "margin-top:4px", text: `Managed key names: ${(m.managedKeys || []).join(", ") || "(written outside Console — key names not tracked in custom_metadata)"}` }),
              ));
            }
          } catch (err) { vMetaSlot.textContent = ""; vErr.appendChild(renderActionableError(err)); }
        };

        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: "Live HashiCorp Vault KV v2 Backend (Write-Only)" }),
              el("div", { class: "card-sub", text: "Writes directly to in-cluster Vault secret/data/apps/<app>/<env>/<subkey> via projected Kubernetes JWT. External Secrets Operator syncs changes into pods; Console policy strictly denies plaintext reads." }),
            ),
            el("span", { class: "pill pill-ok", text: "LIVE VAULT · WRITE-ONLY" }),
          ),
          vErr,
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Application Slug" }), vAppIn),
            el("div", { class: "field" }, el("label", { text: "Environment" }), vEnvSel),
            el("div", { class: "field" }, el("label", { text: "Secret Subpath" }), vSubIn),
            el("div", { class: "field", style: "justify-content:flex-end" },
              el("button", { class: "btn btn-sm", type: "button", text: "Load Vault Metadata", onclick: loadVaultMeta }),
            ),
          ),
          vMetaSlot,
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Secret Key Name" }), vKeyIn),
            el("div", { class: "field" }, el("label", { text: "Secret Value (Write-Only)" }), vValIn),
          ),
          el("div", { class: "toolbar" },
            el("button", {
              class: "btn btn-primary btn-sm",
              type: "button",
              text: "Write / Patch Key to Live Vault",
              onclick: async () => {
                vErr.textContent = "";
                try {
                  const k = vKeyIn.value.trim();
                  const v = vValIn.value;
                  const r = await apiRequest("POST", `/v1/live/vault/apps/${encodeURIComponent(vAppIn.value.trim())}/${encodeURIComponent(vEnvSel.value)}`, {
                    subkey: vSubIn.value.trim() || "app",
                    secrets: { [k]: v },
                    patch: true,
                  });
                  vValIn.value = "";
                  vKeyIn.value = "";
                  toast(`Wrote ${r.writtenKeys.join(", ")} to Vault ${r.path} (v${r.version})`, "ok");
                  loadVaultMeta();
                } catch (e) { vErr.appendChild(renderActionableError(e)); }
              },
            }),
            el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Delete Vault Subpath",
              onclick: () => {
                const pathLabel = `apps/${vAppIn.value.trim()}/${vEnvSel.value}/${vSubIn.value.trim() || "app"}`;
                openModal(`Delete Vault Secret Path — ${pathLabel}`, el("div", null,
                  el("div", { class: "callout warn", text: `This permanently deletes Vault KV v2 metadata and all versions at secret/${pathLabel}.` }),
                ), [
                  el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
                  el("button", {
                    class: "btn btn-danger",
                    type: "button",
                    text: "Confirm Delete in Live Vault",
                    onclick: async () => {
                      closeModal();
                      try {
                        await apiRequest("DELETE", `/v1/live/vault/apps/${encodeURIComponent(vAppIn.value.trim())}/${encodeURIComponent(vEnvSel.value)}/${encodeURIComponent(vSubIn.value.trim() || "app")}`);
                        toast(`Deleted Vault path secret/${pathLabel}`, "warn");
                        loadVaultMeta();
                      } catch (e) { vErr.appendChild(renderActionableError(e)); }
                    },
                  }),
                ]);
              },
            }),
          ),
          el("details", { style: "margin-top:8px" },
            el("summary", { style: "cursor:pointer;font-weight:600;color:var(--primary-ink)", text: "Bulk write .env secrets directly into Live Vault" }),
            el("div", { style: "margin-top:8px" },
              vDotenvIn,
              el("button", {
                class: "btn btn-sm",
                style: "margin-top:6px",
                type: "button",
                text: "Write .env Lines to Vault",
                onclick: async () => {
                  vErr.textContent = "";
                  try {
                    const r = await apiRequest("POST", `/v1/live/vault/apps/${encodeURIComponent(vAppIn.value.trim())}/${encodeURIComponent(vEnvSel.value)}`, {
                      subkey: vSubIn.value.trim() || "app",
                      dotenv_text: vDotenvIn.value,
                      patch: true,
                    });
                    vDotenvIn.value = "";
                    toast(`Wrote ${r.writtenKeys.length} secret(s) to Vault ${r.path} (v${r.version})`, "ok");
                    loadVaultMeta();
                  } catch (e) { vErr.appendChild(renderActionableError(e)); }
                },
              }),
            ),
          ),
        ));
      }

      // 0b. Live Application ConfigMaps (Non-Secret) Inspector & Audited Key Editor
      if (state.me && state.me.live_k8s) {
        const cmRes = await apiGet("/v1/live/configmaps").catch(() => ({ available: false, configMaps: [] }));
        if (cmRes && cmRes.available) {
          const cms = cmRes.configMaps || [];
          const cmNsSet = Array.from(new Set(cms.map((c) => c.namespace))).sort();
          const cmNsSel = el("select", { style: "max-width:160px" },
            el("option", { value: "", text: `All app namespaces (${cms.length})` }),
            ...cmNsSet.map((n) => el("option", { value: n, text: n })),
          );
          const cmSlot = el("div");
          function openCmModal(cm) {
            const keySel = el("input", { type: "text", class: "mono", placeholder: "KEY_NAME (non-secret)", value: (cm.keys && cm.keys[0]) || "" });
            const valIn = el("textarea", { rows: "4", class: "mono", value: (cm.keys && cm.keys[0] && cm.data) ? (cm.data[cm.keys[0]] || "") : "" });
            const diffPre = el("pre", { class: "code-box", style: "max-height:140px;overflow:auto;font-size:11.5px;margin-top:8px" });
            const cmErr = el("div");
            function paintDiff() {
              const k = keySel.value.trim();
              if (!k) { diffPre.textContent = "# Enter a key name to preview the change"; return; }
              const existed = Boolean(cm.data && Object.prototype.hasOwnProperty.call(cm.data, k));
              const oldVal = existed ? String(cm.data[k] || "") : "";
              const newVal = valIn.value;
              const secWarn = /(password|passwd|secret|private[_-]?key|api[_-]?key|client[_-]?secret|access[_-]?token|jwt[_-]?secret)/i.test(k);
              const lines = [
                `# Diff preview for ${cm.namespace}/${cm.name} [${k}]`,
                secWarn ? "! WARNING: Key name resembles a secret and will be blocked by the server (use Vault KV v2)." : "",
                existed ? `- ${k} = ${oldVal.slice(0, 140)}` : `# (new key ${k})`,
                `+ ${k} = ${newVal.slice(0, 140)}`,
              ].filter(Boolean);
              diffPre.textContent = lines.join("\n");
            }
            keySel.addEventListener("input", paintDiff);
            valIn.addEventListener("input", paintDiff);
            paintDiff();
            const previewTbl = buildTable(["Key", "Current Value (Click to edit)"], (cm.keys || []).map((k) => [
              el("strong", { class: "mono", text: k }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: String((cm.data && cm.data[k]) || "").slice(0, 60) || "(empty)",
                onclick: () => { keySel.value = k; valIn.value = (cm.data && cm.data[k]) || ""; paintDiff(); },
              }),
            ]));
            openModal(`Live ConfigMap — ${cm.namespace}/${cm.name}`, el("div", null,
              cmErr,
              el("div", { class: "callout info", style: "margin-bottom:10px", text: "Non-secret configuration only — keys/values resembling passwords, tokens, or private keys are automatically blocked (use Write-Only Vault KV v2 above)." }),
              el("div", { style: "max-height:200px;overflow:auto;margin-bottom:10px" }, previewTbl),
              el("div", { class: "field" }, el("label", { text: "Key Name" }), keySel),
              el("div", { class: "field" }, el("label", { text: "New Value" }), valIn),
              diffPre,
            ), [
              el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              el("button", {
                class: "btn btn-sm btn-danger",
                type: "button",
                text: "Delete Key",
                onclick: async () => {
                  cmErr.textContent = "";
                  const k = keySel.value.trim();
                  if (!k) return;
                  try {
                    const r = await apiRequest("PATCH", `/v1/live/configmaps/${encodeURIComponent(cm.namespace)}/${encodeURIComponent(cm.name)}`, { data: { [k]: null } });
                    closeModal();
                    toast(`Deleted key ${k} from ${r.namespace}/${r.name}`, "warn");
                    loadAll();
                  } catch (e) { cmErr.appendChild(renderActionableError(e)); }
                },
              }),
              el("button", {
                class: "btn btn-primary",
                type: "button",
                text: "Save Non-Secret Key Live",
                onclick: async () => {
                  cmErr.textContent = "";
                  const k = keySel.value.trim();
                  if (!k) return;
                  try {
                    const r = await apiRequest("PATCH", `/v1/live/configmaps/${encodeURIComponent(cm.namespace)}/${encodeURIComponent(cm.name)}`, { data: { [k]: valIn.value } });
                    closeModal();
                    toast(`Patched live ConfigMap ${r.namespace}/${r.name} (${r.updatedKeys.join(", ")})`, "ok");
                    loadAll();
                  } catch (e) { cmErr.appendChild(renderActionableError(e)); }
                },
              }),
            ]);
          }
          function paintCms() {
            const nf = cmNsSel.value;
            const rows = cms.filter((c) => !nf || c.namespace === nf);
            cmSlot.textContent = "";
            cmSlot.appendChild(rows.length ? buildTable(["Namespace", "ConfigMap", "Keys", "Action"], rows.map((c) => [
              el("span", { class: "pill pill-muted", text: c.namespace }),
              el("strong", { class: "mono", text: c.name }),
              el("div", { style: "display:flex;gap:4px;flex-wrap:wrap" }, (c.keys || []).slice(0, 6).map((k) => el("span", { class: "pill pill-info mono", text: k }))),
              el("button", { class: "btn btn-sm", type: "button", text: "Inspect / Edit", onclick: () => openCmModal(c) }),
            ])) : el("div", { class: "card-sub", text: "No application ConfigMaps found in this namespace." }));
          }
          cmNsSel.addEventListener("change", paintCms);
          paintCms();
          async function openCmDriftModal() {
            const holder = el("div", { class: "card-sub", text: "Comparing non-secret ConfigMap keys and values across apps-int, apps-uat, apps (prod), and corp…" });
            let cachedDiff = null;
            openModal("Live Multi-Environment ConfigMap Drift Matrix (INT / UAT / PROD)", holder, [
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export Drift CSV",
                onclick: () => {
                  if (!cachedDiff) return;
                  const rows = [];
                  for (const f of (cachedDiff.families || [])) {
                    for (const d of (f.diffs || [])) {
                      rows.push([f.family, (f.environments || []).join("/"), d.key, d.kind, (d.missingIn || []).join(";"), (d.values || {}).int ?? "", (d.values || {}).uat ?? "", (d.values || {}).prod ?? ""]);
                    }
                  }
                  downloadCsv("swirl-configmap-drift.csv", ["Family", "Envs", "Key", "DiffKind", "MissingIn", "INT", "UAT", "PROD"], rows);
                },
              }),
              el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
            ]);
            try {
              const df = await apiGet("/v1/live/configmaps/diff");
              cachedDiff = df;
              const sm = df.summary || {};
              const fams = df.families || [];
              holder.textContent = "";
              holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                kpiCard("ConfigMap Families", String(sm.familiesTotal || 0), `${sm.multiEnvFamilies || 0} multi-env`),
                kpiCard("Drifted Families", String(sm.driftedFamilies || 0), `${sm.inSyncFamilies || 0} in-sync`),
                kpiCard("Missing Keys", String(sm.missingKeyCount || 0), "Present in some envs only"),
                kpiCard("Value Differences", String(sm.valueDiffCount || 0), "Different non-secret values"),
              ));
              holder.appendChild(fams.length ? buildTable(["ConfigMap Family", "Envs", "Status", "Keys / In-Sync", "Key Diffs"], fams.map((f) => [
                el("strong", { class: "mono", text: f.family }),
                el("span", { class: "mono", text: (f.environments || []).join(" · ") }),
                el("span", { class: `pill ${f.status === "drift" ? "pill-warn" : (f.status === "in-sync" ? "pill-ok" : "pill-muted")}`, text: f.status }),
                `${f.inSyncKeys} / ${f.totalKeys}`,
                (f.diffs || []).length ? el("details", null,
                  el("summary", { style: "cursor:pointer;font-size:12px;font-weight:600;color:var(--warn,#e8650f)", text: `Inspect ${f.diffs.length} diff(s)` }),
                  el("div", { style: "margin-top:6px" }, buildTable(["Key", "Kind", "Values / Missing"], f.diffs.slice(0, 20).map((d) => [
                    el("strong", { class: "mono", style: "font-size:11px", text: d.key }),
                    el("span", { class: `pill ${d.kind === "missing" ? "pill-err" : "pill-warn"}`, text: d.kind }),
                    el("div", { class: "mono", style: "font-size:11px;word-break:break-word" },
                      d.missingIn && d.missingIn.length ? el("div", { style: "color:var(--danger,#ef4444)", text: `Missing in: ${d.missingIn.join(", ")}` }) : null,
                      ...Object.entries(d.values || {}).map(([ek, ev]) => el("div", { text: `${ek}: ${String(ev).slice(0, 80)}` })),
                    ),
                  ]))),
                ) : el("span", { class: "pill pill-ok", text: "Clean" }),
              ])) : el("div", { class: "card-sub", text: "No application ConfigMaps found." }));
            } catch (e) {
              holder.textContent = "";
              holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to diff ConfigMaps" }));
            }
          }
          slot.appendChild(el("div", { class: "card" },
            el("div", { class: "card-header" },
              el("div", null,
                el("h3", { class: "card-title", text: `Live Application ConfigMaps — Non-Secret (${cms.length})` }),
                el("div", { class: "card-sub", text: "Inspect and patch non-secret runtime keys across apps/apps-int/apps-uat/corp (infra excluded; built-in credential leak guard)." }),
              ),
              el("div", { class: "page-actions" },
                cmNsSel,
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Env Drift Diff", onclick: openCmDriftModal }),
                el("button", {
                  class: "btn btn-sm",
                  type: "button",
                  text: "Export CSV",
                  onclick: () => downloadCsv("swirl-app-configmaps.csv", ["Namespace", "ConfigMap", "KeyCount", "Keys"], cms.map((c) => [c.namespace, c.name, c.keyCount, (c.keys || []).join(";")])),
                }),
              ),
            ),
            cmSlot,
          ));
        }
      }

      // 1. Hierarchical Config & Write-Only Secrets Card
      const cErr = el("div");
      const scopeSel = el("select", null,
        el("option", { value: "project", text: "project (all envs)" }),
        el("option", { value: "environment", text: "environment (overrides project)", selected: "selected" }),
        el("option", { value: "application", text: "application (overrides env)" }),
      );
      const envIn = el("input", { type: "text", value: envVal, placeholder: "int / uat / prod" });
      const appIn = el("input", { type: "text", value: appVal, placeholder: "app name (for application scope)" });
      const keyIn = el("input", { type: "text", placeholder: "UPPER_SNAKE_CASE (e.g. LOG_LEVEL or API_TOKEN)" });
      const valIn = el("input", { type: "text", placeholder: "Value (auto-masked if secret)" });
      const secCb = el("input", { type: "checkbox" });
      const dotenvIn = el("textarea", { rows: "3", placeholder: "LOG_LEVEL=info\nSTRIPE_API_KEY=sk_live_example" });

      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Hierarchical Config & Write-Only Secrets (${state.org}/${state.project})` }),
            el("div", { class: "card-sub", text: `Resolved checksum (${envVal}): ${cfg.checksum} · Narrowest scope wins (project < environment < application)` }),
          ),
          el("div", { class: "check-row" }, envFilterSel, appFilterIn, el("button", { class: "btn btn-sm", type: "button", text: "Resolve", onclick: loadAll })),
        ),
        cErr,
        el("div", { class: "form-row" },
          el("div", { class: "field" }, el("label", { text: "Scope" }), scopeSel),
          el("div", { class: "field" }, el("label", { text: "Environment" }), envIn),
          el("div", { class: "field" }, el("label", { text: "App (if app scope)" }), appIn),
        ),
        el("div", { class: "form-row" },
          el("div", { class: "field" }, el("label", { text: "Key (UPPER_SNAKE_CASE)" }), keyIn),
          el("div", { class: "field" }, el("label", { text: "Value" }), valIn),
        ),
        el("div", { class: "toolbar" },
          el("label", { class: "check-row" }, secCb, el("span", { text: "Write-only secret (stored as SHA-256 only, never shown again)" })),
          el("button", {
            class: "btn btn-primary btn-sm",
            type: "button",
            text: "Save Config Entry",
            onclick: async () => {
              cErr.textContent = "";
              try {
                await apiRequest("POST", `${scopeBase()}/config`, {
                  scope: scopeSel.value,
                  env: envIn.value.trim(),
                  app: appIn.value.trim(),
                  key: keyIn.value.trim(),
                  value: valIn.value,
                  is_secret: secCb.checked,
                });
                toast(`Saved ${keyIn.value.trim()}`, "ok");
                loadAll();
              } catch (e) { cErr.appendChild(renderActionableError(e)); }
            },
          }),
        ),
        el("details", { style: "margin-bottom:12px" },
          el("summary", { style: "cursor:pointer;font-weight:600;color:var(--primary-ink)", text: "Bulk import .env snippet into selected scope" }),
          el("div", { style: "margin-top:8px" },
            dotenvIn,
            el("button", {
              class: "btn btn-sm",
              style: "margin-top:6px",
              type: "button",
              text: "Import .env Lines",
              onclick: async () => {
                cErr.textContent = "";
                try {
                  const res = await apiRequest("POST", `${scopeBase()}/config`, {
                    dotenv_text: dotenvIn.value,
                    scope: scopeSel.value,
                    env: envIn.value.trim() || envVal,
                    app: appIn.value.trim(),
                  });
                  toast(`Imported ${res.count} entries`, "ok");
                  loadAll();
                } catch (e) { cErr.appendChild(renderActionableError(e)); }
              },
            }),
          ),
        ),
        (cfg.resolved || []).length ? buildTable(["Key", "Effective Value", "Winning Scope", "Type", "Updated By", "Action"],
          cfg.resolved.map((e) => [
            el("span", { class: "mono", text: e.key }),
            el("span", { class: "mono", text: e.value }),
            el("span", { class: "pill pill-info", text: `${e.scope}${e.env ? `:${e.env}` : ""}${e.app ? `/${e.app}` : ""}` }),
            el("span", { class: `pill ${e.is_secret ? "pill-warn" : "pill-muted"}`, text: e.is_secret ? "Write-Only Secret" : "Plain" }),
            e.updated_by,
            el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: t("delete"),
              onclick: async () => {
                try {
                  await apiRequest("DELETE", `${scopeBase()}/config/${encodeURIComponent(e.id)}`);
                  toast(`Deleted ${e.key}`, "warn");
                  loadAll();
                } catch (err) { toast(err.message, "err"); }
              },
            }),
          ])) : el("div", { class: "card-sub", text: "No config keys or write-only secrets set for this project yet." }),
      ));

      // 2. Signed HMAC-SHA256 Deployment Webhooks Card
      const wErr = el("div");
      const wNameIn = el("input", { type: "text", value: "chat-deploys" });
      const wUrlIn = el("input", { type: "text", value: "https://hooks.example.eu/swirl-deploys" });
      const wSecIn = el("input", { type: "password", placeholder: "Signing secret (>=16 chars, stored hashed)" });
      const items = wh.items || [];
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Signed HMAC-SHA256 Deployment Webhooks (${items.length})` }),
          el("span", { class: "pill pill-ok", text: "Anti-SSRF · X-Swirl-Signature-256" }),
        ),
        wErr,
        el("div", { class: "form-row" },
          el("div", { class: "field" }, el("label", { text: "Webhook Name" }), wNameIn),
          el("div", { class: "field" }, el("label", { text: "HTTPS Destination URL" }), wUrlIn),
          el("div", { class: "field" }, el("label", { text: "HMAC Signing Secret (>=16 chars)" }), wSecIn),
        ),
        el("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: "Add Deployment Webhook",
          onclick: async () => {
            wErr.textContent = "";
            try {
              await apiRequest("POST", `${scopeBase()}/webhooks`, {
                name: wNameIn.value.trim(),
                url: wUrlIn.value.trim(),
                secret: wSecIn.value,
                environments: ["int", "uat", "prod"],
              });
              toast(`Added webhook ${wNameIn.value.trim()}`, "ok");
              loadAll();
            } catch (e) { wErr.appendChild(renderActionableError(e)); }
          },
        }),
        items.length ? el("div", { style: "margin-top:12px" }, buildTable(["Name", "HTTPS URL", "Events", "Secret Digest", "Actions"],
          items.map((w) => [
            el("strong", { text: w.name }),
            el("span", { class: "mono", text: w.url }),
            `${(w.events || []).length} events`,
            el("span", { class: "mono", text: `${w.secret_sha256_prefix}...` }),
            el("div", { class: "page-actions" },
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Dry-Run Preview",
                onclick: async () => {
                  try {
                    const p = await apiRequest("POST", `${scopeBase()}/webhooks/${encodeURIComponent(w.id)}/test`, {});
                    openModal(`Signed Test-Ping Preview: ${w.name}`, el("pre", { class: "code-box", text: JSON.stringify(p, null, 2) }), [
                      el("button", { class: "btn btn-sm", type: "button", text: "Copy JSON", onclick: () => copyText(JSON.stringify(p, null, 2), "Signed webhook payload") }),
                      el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                    ]);
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
              el("button", {
                class: "btn btn-sm btn-primary",
                type: "button",
                text: "Send Live POST",
                onclick: async () => {
                  try {
                    const res = await apiRequest("POST", `${scopeBase()}/webhooks/${encodeURIComponent(w.id)}/test`, { live: true });
                    const d = res.delivery || {};
                    toast(d.ok ? `Delivered HTTP ${d.http_status} in ${d.duration_ms}ms` : `Delivery failed (HTTP ${d.http_status}): ${d.error}`, d.ok ? "ok" : "warn");
                    openModal(`Live Webhook Delivery Result: ${w.name}`, el("pre", { class: "code-box", text: JSON.stringify(d, null, 2) }), [
                      el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                    ]);
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Deliveries",
                onclick: async () => {
                  try {
                    const h = await apiGet(`${scopeBase()}/webhooks/${encodeURIComponent(w.id)}/deliveries`);
                    const rows = h.items || [];
                    openModal(`Webhook Delivery History: ${w.name}`, rows.length ? buildTable(
                      ["Time", "Event", "Status", "Latency", "Error"],
                      rows.map((d) => [
                        formatDate(d.created_at),
                        el("span", { class: "mono", text: d.event }),
                        el("span", { class: `pill ${d.ok ? "pill-ok" : "pill-err"}`, text: d.http_status ? `HTTP ${d.http_status}` : "ERR" }),
                        `${d.duration_ms} ms`,
                        d.error || "—",
                      ]),
                    ) : el("div", { class: "card-sub", text: "No live webhook deliveries recorded yet." }), [
                      el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                    ]);
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Retries",
                onclick: async () => {
                  try {
                    const r = await apiGet(`${scopeBase()}/webhooks/${encodeURIComponent(w.id)}/retries`);
                    const q = r.items || [];
                    openModal(`Exponential-Backoff Retry Queue: ${w.name}`, q.length ? buildTable(
                      ["Status", "Event", "Attempts", "Next Attempt", "Last Error"],
                      q.map((x) => [
                        el("span", { class: `pill ${x.status === "delivered" ? "pill-ok" : (x.status === "dead_letter" ? "pill-err" : "pill-warn")}`, text: x.status }),
                        el("span", { class: "mono", text: x.event }),
                        `${x.attempts}/${x.max_attempts}`,
                        formatDate(x.next_attempt_at),
                        x.last_error || "—",
                      ]),
                    ) : el("div", { class: "card-sub", text: "No pending or historical retries for this webhook." }), [
                      el("button", {
                        class: "btn btn-sm btn-primary",
                        type: "button",
                        text: "Process Due Retries Now",
                        onclick: async () => {
                          try {
                            const p = await apiRequest("POST", `${scopeBase()}/webhooks/process-retries`, { force: true });
                            toast(`Processed ${p.processed}: ${p.succeeded} ok, ${p.rescheduled} rescheduled, ${p.dead_lettered} dead-letter`, "ok");
                            closeModal();
                          } catch (err) { toast(err.message, "err"); }
                        },
                      }),
                      el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                    ]);
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
              el("button", {
                class: "btn btn-sm btn-danger",
                type: "button",
                text: t("delete"),
                onclick: async () => {
                  try {
                    await apiRequest("DELETE", `${scopeBase()}/webhooks/${encodeURIComponent(w.id)}`);
                    toast(`Deleted webhook ${w.name}`, "warn");
                    loadAll();
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
            ),
          ]))) : el("div", { class: "card-sub", style: "margin-top:10px", text: "No deployment webhooks configured yet." }),
      ));
    } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
  }
  loadAll();
}

/* ---------- Zero-Trust Support Access, HYOK KMS & Auditor's Room Studio ---------- */
async function renderSecurityTrust(container) {
  container.appendChild(pageHeader(t("navSecurityTrust"), t("securityTrustDesc"), "security-trust", [
    el("button", { class: "btn btn-sm", type: "button", text: "Download Diagnostic Snapshot (SHA-256)", onclick: () => downloadLiveDiagnosticsSnapshot() }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [supRes, hyokRes, certRes, hardRes, imgRes, postRes] = await Promise.all([
      apiGet(`/orgs/${encodeURIComponent(state.org)}/support-access`).catch(() => ({ items: [] })),
      apiGet(`/orgs/${encodeURIComponent(state.org)}/hyok`).catch(() => ({ binding: null })),
      apiGet("/v1/live/certificates").catch(() => ({ available: false, summary: {} })),
      apiGet("/v1/live/security/hardening").catch(() => ({ available: false, summary: {} })),
      apiGet("/v1/live/images").catch(() => ({ available: false, summary: {} })),
      apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false, hardware: {} })),
    ]);
    slot.textContent = "";

    if ((certRes && certRes.available) || (hardRes && hardRes.available) || (imgRes && imgRes.available)) {
      const cs = (certRes && certRes.summary) || {};
      const hs = (hardRes && hardRes.summary) || {};
      const isum = (imgRes && imgRes.summary) || {};
      const hw = (postRes && postRes.hardware) || {};
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Sovereign Security & Cryptographic Trust Scorecard" }),
            el("div", { class: "card-sub", text: "Continuously verified from live Kubernetes specs, TLS probes, K3s PKI, and bare-metal host scanners (zero Secret access)." }),
          ),
          el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm", type: "button", text: "CVEs & Supply Chain", onclick: () => { state.liveTab = "cves"; navigate("live-cluster"); } }),
            el("button", { class: "btn btn-sm", type: "button", text: "TLS & PKI Certs", onclick: () => { state.liveTab = "routing"; navigate("live-cluster"); } }),
          ),
        ),
        el("div", { class: "kpi-grid" },
          kpiCard("HTTPS TLS 1.3", `${cs.tls13Count || 0} / ${cs.httpsTotal || 0}`, cs.minHttpsDays != null ? `Earliest cert: ${cs.minHttpsDays}d · ${cs.k3sTotal || 0} K3s PKI` : "TLS probe telemetry"),
          kpiCard("PSS-Restricted Score", hs.complianceScorePct != null ? `${hs.complianceScorePct}%` : "—", `${hs.fullyHardened || 0}/${hs.totalWorkloads || 0} workloads hardened`),
          kpiCard("Image Digest Pinning", isum.uniqueImages ? `${isum.digestPinned || 0} / ${isum.uniqueImages}` : "—", `${isum.sovereignRegistry || 0} sovereign · ${isum.tagOnly || 0} tag-only`),
          kpiCard("Host Hardening", hw.lynisHardeningIndex != null ? `Lynis ${Math.round(hw.lynisHardeningIndex)}/100` : "—", `${hw.hostFirewallActive ? "Firewall Active" : "FW check"} · ${hw.crowdsecDecisions || 0} IPS`),
        ),
      ));

      const hardList = (hardRes && hardRes.workloads) || [];
      if (hardList.length) {
        let hMode = "gaps";
        const hNsSet = Array.from(new Set(hardList.map((w) => w.namespace))).sort();
        const hNsSel = el("select", { style: "max-width:160px" },
          el("option", { value: "", text: `All namespaces (${hardList.length})` }),
          ...hNsSet.map((n) => el("option", { value: n, text: n })),
        );
        const hPills = el("div", { class: "filter-pills" });
        const hTblSlot = el("div");
        function paintHardening() {
          const nf = hNsSel.value;
          const vis = hardList.filter((w) => {
            if (nf && w.namespace !== nf) return false;
            if (hMode === "gaps") return !w.hardened;
            if (hMode === "ok") return Boolean(w.hardened);
            return true;
          });
          hPills.textContent = "";
          for (const [id, lbl] of [["gaps", `With Gaps (${hs.withGaps || 0})`], ["ok", `Hardened (${hs.fullyHardened || 0})`], ["all", `All (${hardList.length})`]]) {
            hPills.appendChild(el("button", {
              class: `filter-pill${hMode === id ? " active" : ""}`,
              type: "button",
              text: lbl,
              onclick: () => { hMode = id; paintHardening(); },
            }));
          }
          hTblSlot.textContent = "";
          hTblSlot.appendChild(vis.length ? buildTable(
            ["Namespace", "Workload", "Containers", "Posture", "Specific Hardening Gaps", "Inspect"],
            vis.slice(0, 50).map((w) => [
              el("span", { class: "pill pill-muted mono", text: w.namespace }),
              el("div", null, el("strong", { class: "mono", text: w.name }), el("div", { class: "card-sub", text: w.kind })),
              String(w.containerCount || 0),
              el("span", { class: `pill ${w.hardened ? "pill-ok" : "pill-warn"}`, text: w.hardened ? "PSS Restricted" : `${w.gapCount} gap(s)` }),
              w.hardened
                ? el("span", { class: "card-sub", text: "NonRoot · RO-FS · Drop ALL · Seccomp · Limits" })
                : el("div", { style: "display:flex;gap:4px;flex-wrap:wrap" }, ...(w.gaps || []).slice(0, 6).map((g) => el("span", { class: "pill pill-muted mono", style: "font-size:11px", text: g }))),
              ["Deployment", "StatefulSet", "DaemonSet"].includes(w.kind)
                ? el("button", { class: "btn btn-sm", type: "button", text: "Spec", onclick: () => openLiveWorkloadDetailModal(w.namespace, w.kind.toLowerCase(), w.name) })
                : "—",
            ]),
          ) : el("div", { class: "card-sub", text: "No workloads match the selected PSS filter." }));
        }
        hNsSel.addEventListener("change", paintHardening);
        paintHardening();
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Kubernetes Pod Security Standards (PSS) Hardening Drilldown (${hs.complianceScorePct ?? 0}%)` }),
              el("div", { class: "card-sub", text: `NonRoot gaps: ${hs.nonRootGaps || 0} · RO-FS gaps: ${hs.readOnlyFsGaps || 0} · Privileged: ${hs.privilegedCount || 0} · Seccomp gaps: ${hs.seccompGaps || 0}` }),
            ),
            el("div", { class: "page-actions" },
              hPills,
              hNsSel,
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export PSS CSV",
                onclick: () => downloadCsv("swirl-pss-hardening-audit.csv", ["Namespace", "Kind", "Workload", "Containers", "Hardened", "GapCount", "Gaps"], hardList.map((w) => [w.namespace, w.kind, w.name, w.containerCount, w.hardened ? "yes" : "no", w.gapCount, (w.gaps || []).join(";")])),
              }),
            ),
          ),
          hTblSlot,
        ));
      }
    }

    // 1. Customer-Approved Time-Limited Support Access (<=8h)
    const grants = supRes.items || [];
    const sErr = el("div");
    const engIn = el("input", { type: "text", placeholder: "engineer@support.example.eu" });
    const tktIn = el("input", { type: "text", value: "ZAM-2026-1042" });
    const scopeSel = el("select", null,
      el("option", { value: "read-only-diagnostics", text: "read-only-diagnostics" }),
      el("option", { value: "cluster-maintenance", text: "cluster-maintenance" }),
      el("option", { value: "database-recovery", text: "database-recovery" }),
    );
    const ttlIn = el("input", { type: "number", value: "120", min: "15", max: "480" });
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Customer-Approved Support Access Grants (${grants.length})` }),
        el("span", { class: "pill pill-ok", text: "<=8h TTL · Vault/HYOK Excluded · No Self-Approve" }),
      ),
      sErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Vendor Engineer" }), engIn),
        el("div", { class: "field" }, el("label", { text: "Support Ticket Ref" }), tktIn),
        el("div", { class: "field" }, el("label", { text: "Allowed Scope" }), scopeSel),
        el("div", { class: "field" }, el("label", { text: "TTL Minutes (15-480)" }), ttlIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Log Support Access Request",
        onclick: async () => {
          sErr.textContent = "";
          try {
            await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/support-access`, {
              vendor_engineer: engIn.value.trim(),
              ticket_ref: tktIn.value.trim(),
              scope: scopeSel.value,
              ttl_minutes: Number(ttlIn.value) || 120,
            });
            toast("Support access request logged (awaiting customer-admin approval)", "ok");
            renderView();
          } catch (e) { sErr.appendChild(renderActionableError(e)); }
        },
      }),
      grants.length ? el("div", { style: "margin-top:12px" }, buildTable(["Ticket", "Engineer", "Scope", "TTL", "Status", "Expires", "Actions"],
        grants.map((g) => [
          el("span", { class: "mono", text: g.ticket_ref }),
          g.vendor_engineer,
          el("span", { class: "mono", text: g.scope }),
          `${g.ttl_minutes}m`,
          statusPill(g.status),
          g.expires_at ? formatDate(g.expires_at) : "—",
          el("div", { class: "page-actions" },
            g.status === "pending_customer_approval" ? el("button", {
              class: "btn btn-sm btn-ok",
              type: "button",
              text: t("approve"),
              onclick: async () => {
                try {
                  await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/support-access/${encodeURIComponent(g.id)}/approve`, {});
                  toast(`Approved support grant ${g.ticket_ref}`, "ok");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }) : null,
            g.status !== "revoked" ? el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: t("revoke"),
              onclick: async () => {
                try {
                  await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/support-access/${encodeURIComponent(g.id)}/revoke`, {});
                  toast(`Revoked support grant ${g.ticket_ref}`, "warn");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }) : null,
          ),
        ]))) : el("div", { class: "card-sub", style: "margin-top:10px", text: "No vendor support sessions requested for this organization." }),
    ));

    // 2. HYOK External Customer KMS Binding & Kill-Switch (Live Vault Transit backed)
    const bind = hyokRes.binding;
    const liveVk = hyokRes.live_vault_key;
    const hErr = el("div");
    const provSel = el("select", null,
      ...["vault", "openbao", "hsm-kmip"].map((p) => el("option", { value: p, text: p, selected: bind && bind.provider_type === p ? "selected" : null })),
    );
    const kmsUrlIn = el("input", { type: "text", value: (bind && bind.kms_endpoint) || "https://kms.customer.example.eu/v1/transit" });
    const keyRefIn = el("input", { type: "text", value: (bind && bind.key_ref) || `kek-${state.org}-prod` });
    const vkBanner = liveVk && liveVk.available && liveVk.exists
      ? el("div", {
          class: `callout ${liveVk.cryptographicallyLocked ? "err" : "ok"}`,
          style: "margin-bottom:10px",
          text: liveVk.cryptographicallyLocked
            ? `LIVE Vault Transit ${liveVk.keyName}: CRYPTOGRAPHICALLY LOCKED (latest=v${liveVk.latestVersion}, min_decryption_version=v${liveVk.minDecryptionVersion}, exportable=${liveVk.exportable}). Prior ciphertexts are undecryptable until restored.`
            : `LIVE Vault Transit ${liveVk.keyName}: ACTIVE (latest=v${liveVk.latestVersion}, min_decryption_version=v${liveVk.minDecryptionVersion}, type=${liveVk.type || "aes256-gcm96"}, exportable=${liveVk.exportable}).`,
        })
      : null;
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title" }, el("span", { text: `HYOK External KMS Custody (${state.org})` }), bind ? statusPill(bind.status) : el("span", { class: "pill pill-muted", text: "Platform Vault Managed" })),
        bind ? el("div", { class: "page-actions" },
          bind.status === "active" ? el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: "Trigger HYOK Kill-Switch (Withdraw Key)",
            onclick: () => openConfirmModal(
              `Withdraw HYOK Key for ${state.org}`,
              `Type "${bind.key_ref}" to trigger the real Vault Transit kill-switch (rotates hyok-${state.org} and raises min_decryption_version so prior ciphertexts cannot decrypt until restored).`,
              bind.key_ref,
              async () => {
                await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/hyok/withdraw`, { reason: "customer kill-switch" });
                toast("HYOK key WITHDRAWN — live Vault Transit kill-switch active", "warn");
                renderView();
              },
            ),
          }) : el("button", {
            class: "btn btn-sm btn-ok",
            type: "button",
            text: "Restore HYOK Key",
            onclick: async () => {
              try {
                await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/hyok/restore`, { reason: "customer restore" });
                toast("HYOK Vault Transit key restored (min_decryption_version=1)", "ok");
                renderView();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ) : null,
      ),
      vkBanner,
      hErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "External KMS Provider" }), provSel),
        el("div", { class: "field" }, el("label", { text: "Customer KMS HTTPS Endpoint" }), kmsUrlIn),
        el("div", { class: "field" }, el("label", { text: "Customer KEK Key Reference" }), keyRefIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: bind ? "Update HYOK KMS Binding" : "Bind Customer External KMS (HYOK)",
        onclick: async () => {
          hErr.textContent = "";
          try {
            await apiRequest("PUT", `/orgs/${encodeURIComponent(state.org)}/hyok`, {
              provider_type: provSel.value,
              kms_endpoint: kmsUrlIn.value.trim(),
              key_ref: keyRefIn.value.trim(),
            });
            toast("HYOK KMS binding saved", "ok");
            renderView();
          } catch (e) { hErr.appendChild(renderActionableError(e)); }
        },
      }),
    ));

    // 3. Read-Only Auditor's Room Bundle Generator
    const audOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Read-Only Auditor's Room Evidence Pack (ISO 27001 / NIS2 / DORA)" }),
        el("span", { class: "pill pill-info", text: "SHA-256 Sealed Bundle" }),
      ),
      el("div", { class: "card-sub", style: "margin-bottom:10px", text: "Evaluates policy acceptance rates, JML leaver revocation SLAs, supplier & risk registers alongside all 27 controls and live Prometheus proof scores." }),
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Generate Read-Only Auditor's Room Bundle",
        onclick: async () => {
          audOut.textContent = t("loading");
          try {
            const b = await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/auditor-room`, {});
            audOut.textContent = "";
            const findings = (b.governance && b.governance.findings) || [];
            audOut.appendChild(el("div", { style: "margin-top:12px" },
              el("div", { class: "page-actions", style: "margin-bottom:10px" },
                el("span", { class: `pill ${findings.length ? "pill-warn" : "pill-ok"}`, text: findings.length ? `${findings.length} Governance Findings` : "0 Governance Findings (Audit Ready)" }),
                el("button", { class: "btn btn-sm btn-ok", type: "button", text: "Download Auditor's Room JSON", onclick: () => downloadFile(`${state.org}-auditor-room.json`, JSON.stringify(b, null, 2), "application/json") }),
                el("span", { class: "mono", style: "color:var(--muted)", text: `SHA-256: ${String(b.manifestSha256 || "").slice(0, 20)}...` }),
              ),
              el("div", { class: "card-sub", text: `${b.control_count} mapped controls · Live Prometheus proof included: ${b.live_compliance && b.live_compliance.available ? "Yes" : "Static fallback"}` }),
            ));
            toast("Auditor's Room evidence bundle generated", "ok");
          } catch (e) { audOut.textContent = ""; audOut.appendChild(renderActionableError(e)); }
        },
      }),
      audOut,
    ));

    // 3b. Live Token-Scoped Read-Only Auditor's Room Portal & Persistent Q&A
    const audTokSlot = el("div", { class: "card-sub", text: t("loading") });
    const aLblIn = el("input", { type: "text", placeholder: "e.g. ISO 27001 Stage-2 Audit (2026)" });
    const aMailIn = el("input", { type: "email", placeholder: "auditor@firm.example" });
    const aTtlIn = el("input", { type: "number", value: "14", min: "1", max: "30" });
    const aErr = el("div");
    async function loadAuditorRoomLive() {
      try {
        const [tokRes, qaRes] = await Promise.all([
          apiGet(`/orgs/${encodeURIComponent(state.org)}/auditor-room/tokens`),
          apiGet(`/orgs/${encodeURIComponent(state.org)}/auditor-room/qa`),
        ]);
        const toks = tokRes.items || [];
        const qas = qaRes.items || [];
        audTokSlot.textContent = "";
        audTokSlot.appendChild(toks.length ? buildTable(["Label", "Auditor", "Status", "Expires", "Action"], toks.map((tk) => [
          el("strong", { text: tk.label }),
          tk.auditor_email,
          el("span", { class: `pill ${tk.status === "active" ? "pill-ok" : "pill-muted"}`, text: tk.status }),
          formatDate(tk.expires_at),
          tk.status === "active" ? el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: "Revoke",
            onclick: async () => {
              try {
                await apiRequest("DELETE", `/orgs/${encodeURIComponent(state.org)}/auditor-room/tokens/${encodeURIComponent(tk.id)}`);
                toast(`Revoked auditor token ${tk.label}`, "warn");
                loadAuditorRoomLive();
              } catch (e) { toast(e.message, "err"); }
            },
          }) : el("span", { class: "card-sub", text: "—" }),
        ])) : el("div", { class: "card-sub", text: "No external Auditor's Room access tokens issued yet." }));

        if (qas.length) {
          audTokSlot.appendChild(el("h4", { style: "margin:14px 0 8px", text: `Auditor Q&A Thread (${qas.length})` }));
          audTokSlot.appendChild(buildTable(["Asked By", "Question", "Answer", "Action"], qas.map((q) => [
            q.asked_by,
            q.question,
            q.answer ? el("span", { text: `${q.answer} (${q.answered_by})` }) : el("span", { class: "pill pill-warn", text: "Awaiting Answer" }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: q.answer ? "Edit Answer" : "Answer",
              onclick: () => {
                const ansIn = el("textarea", { rows: "3", placeholder: "Type evidence-backed answer..." });
                ansIn.value = q.answer || "";
                openModal("Answer Auditor Question", el("div", null,
                  el("div", { class: "callout info", style: "margin-bottom:8px", text: `${q.asked_by}: ${q.question}` }),
                  ansIn,
                ), [
                  el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
                  el("button", {
                    class: "btn btn-primary",
                    type: "button",
                    text: "Save Answer",
                    onclick: async () => {
                      try {
                        await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/auditor-room/qa/${encodeURIComponent(q.id)}/answer`, { answer: ansIn.value.trim() });
                        closeModal();
                        toast("Saved Auditor's Room answer", "ok");
                        loadAuditorRoomLive();
                      } catch (e) { toast(e.message, "err"); }
                    },
                  }),
                ]);
              },
            }),
          ])));
        }
      } catch (e) { audTokSlot.textContent = ""; audTokSlot.appendChild(renderActionableError(e)); }
    }
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live Token-Scoped Auditor's Room Portal & Q&A" }),
          el("div", { class: "card-sub", text: "Issue time-limited read-only tokens (swirl_aud_*) granting external auditors strictly scoped access to /v1/auditor-portal/<token> and persistent Q&A." }),
        ),
        el("span", { class: "pill pill-ok", text: "LIVE · SHA-256 HASHED" }),
      ),
      aErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Audit Label" }), aLblIn),
        el("div", { class: "field" }, el("label", { text: "Auditor Email" }), aMailIn),
        el("div", { class: "field" }, el("label", { text: "TTL Days (1-30)" }), aTtlIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        style: "margin-bottom:12px",
        type: "button",
        text: "Issue Read-Only Auditor Token",
        onclick: async () => {
          aErr.textContent = "";
          try {
            const res = await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/auditor-room/tokens`, {
              label: aLblIn.value.trim(),
              auditor_email: aMailIn.value.trim(),
              ttl_days: Number(aTtlIn.value) || 14,
            });
            const tk = res.token;
            openModal("Read-Only Auditor's Room Token (Shown Once)", el("div", null,
              el("div", { class: "callout ok", style: "margin-bottom:8px", text: `Expires ${formatDate(tk.expires_at)}. Only the SHA-256 hash is stored — copy the portal path now.` }),
              el("pre", { class: "code-box", text: `${window.location.origin}${tk.portal_path}` }),
            ), [
              el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Portal URL", onclick: () => copyText(`${window.location.origin}${tk.portal_path}`, "Auditor Portal URL") }),
              el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
            ]);
            loadAuditorRoomLive();
          } catch (e) { aErr.appendChild(renderActionableError(e)); }
        },
      }),
      audTokSlot,
    ));
    loadAuditorRoomLive();

    // 4. Joiner / Mover / Leaver (JML) ISO 27001 A.5.18 Identity Lifecycle Planner
    const jmlEvSel = el("select", null,
      el("option", { value: "joiner", text: "Joiner (Onboard across 6 systems)" }),
      el("option", { value: "mover", text: "Mover (Minimal group diff on role change)" }),
      el("option", { value: "leaver", text: "Leaver (Offboard, revoke keys & transfer ownership)" }),
    );
    const jmlEmailIn = el("input", { type: "text", value: "claire.martin@example.eu" });
    const jmlRoleSel = el("select", null, ...["engineer", "operations", "sales", "finance", "auditor"].map((r) => el("option", { value: r, text: r })));
    const jmlNewRoleSel = el("select", null, ...["operations", "engineer", "sales", "finance", "auditor"].map((r) => el("option", { value: r, text: r })));
    const jmlSuccIn = el("input", { type: "text", value: "lead@example.eu", placeholder: "Successor email (required for Leaver)" });
    const jmlOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Joiner / Mover / Leaver (JML) Identity Lifecycle Planner" }),
        el("span", { class: "pill pill-info", text: "ISO 27001 A.5.18 · 6 Systems · SHA-256 Sealed" }),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Lifecycle Event" }), jmlEvSel),
        el("div", { class: "field" }, el("label", { text: "Employee Email" }), jmlEmailIn),
        el("div", { class: "field" }, el("label", { text: "Role (or Old Role)" }), jmlRoleSel),
        el("div", { class: "field" }, el("label", { text: "New Role (Mover)" }), jmlNewRoleSel),
      ),
      el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "Successor Email (for Leaver ownership transfer)" }), jmlSuccIn),
      el("div", { class: "page-actions" },
        el("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: "Generate Audited JML Action Plan",
          onclick: async () => {
            jmlOut.textContent = "";
            try {
              const ev = jmlEvSel.value;
              const body = { event: ev, employee_id: "EMP-204", email: jmlEmailIn.value.trim() };
              if (ev === "joiner") body.role = jmlRoleSel.value;
              if (ev === "mover") { body.old_role = jmlRoleSel.value; body.new_role = jmlNewRoleSel.value; }
              if (ev === "leaver") { body.owned_projects = [state.project]; body.successor_email = jmlSuccIn.value.trim(); body.active_sessions = 2; }
              const r = await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/jml/plan`, body);
              jmlOut.appendChild(el("div", { style: "margin-top:10px" },
                el("div", { class: "page-actions", style: "margin-bottom:6px" },
                  el("span", { class: "pill pill-ok", text: `${(r.actions || []).length} Deterministic System Actions` }),
                  el("span", { class: "mono", style: "color:var(--muted)", text: `SHA-256: ${String(r.record_sha256 || "").slice(0, 16)}...` }),
                ),
                el("pre", { class: "code-box", text: JSON.stringify(r, null, 2) }),
              ));
              toast(`Generated JML ${ev} plan`, "ok");
            } catch (e) { jmlOut.appendChild(renderActionableError(e)); }
          },
        }),
        (state.me && state.me.live_keycloak) ? el("button", {
          class: "btn btn-sm btn-danger",
          type: "button",
          text: "Execute Live Keycloak Offboarding",
          onclick: () => {
            const target = jmlEmailIn.value.trim();
            const confIn = el("input", { type: "text", placeholder: target });
            openModal(`Confirm Live JML Leaver Revocation — ${target}`, el("div", null,
              el("div", { class: "callout err", style: "margin-bottom:10px", text: `This IMMEDIATELY disables ${target} in live Keycloak, removes all realm group memberships, terminates active SSO sessions, audits/revokes GitLab group membership, and revokes Console SSH/API keys.` }),
              el("div", { class: "field" }, el("label", { text: `Type ${target} to confirm` }), confIn),
            ), [
              el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
              el("button", {
                class: "btn btn-danger",
                type: "button",
                text: "Offboard Live Now",
                onclick: async () => {
                  try {
                    const res = await apiRequest("POST", "/v1/live/jml/offboard", { email: target, confirm_email: confIn.value.trim() });
                    closeModal();
                    jmlOut.textContent = "";
                    jmlOut.appendChild(el("pre", { class: "code-box", style: "margin-top:10px", text: JSON.stringify(res, null, 2) }));
                    toast(`Offboarded ${target} in live Keycloak`, "warn");
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
            ]);
          },
        }) : null,
      ),
      jmlOut,
    ));

    // 5. Live Vault Credential Rotation Hygiene (Metadata Only, Zero Secret Values)
    const credRes = await apiGet("/v1/live/vault/credential-ages").catch(() => ({ available: false, secrets: [], summary: {} }));
    if (credRes && credRes.available && (credRes.secrets || []).length) {
      const cSum = credRes.summary || {};
      const cList = credRes.secrets || [];
      const cSearch = el("input", { type: "search", placeholder: "Filter Vault path…", style: "max-width:220px" });
      const cSlot = el("div");
      function paintCreds() {
        const q = cSearch.value.trim().toLowerCase();
        const rows = cList.filter((s) => !q || s.path.toLowerCase().includes(q));
        cSlot.textContent = "";
        cSlot.appendChild(buildTable(["Vault Path (Metadata Only)", "Version", "Last Rotated", "Age", "Status"], rows.map((s) => [
          el("span", { class: "mono", text: s.path }),
          s.version != null ? `v${s.version}` : "—",
          s.lastRotatedIso ? formatDate(s.lastRotatedIso) : "—",
          s.ageDays != null ? `${s.ageDays}d` : "—",
          el("span", {
            class: `pill ${s.status === "fresh" ? "pill-ok" : (s.status === "aging" ? "pill-warn" : "pill-err")}`,
            text: s.status === "fresh" ? "Fresh (<90d)" : (s.status === "aging" ? "Aging (90-300d)" : "Rotation Due"),
          }),
        ])));
      }
      cSearch.addEventListener("input", paintCreds);
      paintCreds();
      slot.appendChild(el("details", { class: "card" },
        el("summary", { class: "card-header", style: "cursor:pointer;list-style:none" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Vault Credential Rotation Hygiene (${cSum.total || cList.length} secrets · oldest ${cSum.oldestDays ?? "—"}d)` }),
            el("div", { class: "card-sub", text: `Live Prometheus credential-age metadata (zero secret values ever read): ${cSum.fresh || 0} fresh · ${cSum.aging || 0} aging · ${cSum.rotationDue || 0} rotation due.` }),
          ),
          el("span", { class: `pill ${(cSum.rotationDue || 0) === 0 ? "pill-ok" : "pill-warn"}`, text: (cSum.rotationDue || 0) === 0 ? "All Within Policy" : `${cSum.rotationDue} Due` }),
        ),
        el("div", { style: "margin:8px 0" }, cSearch),
        cSlot,
      ));
    }
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

/* ---------- Dev Workspaces, Gateway Edge Rules & Scheduled CronJobs Studio ---------- */
function renderDevStudio(container) {
  container.appendChild(pageHeader(t("navDevStudio"), t("devStudioDesc"), "overview", []));
  const tabs = [
    ["workspaces", "Cloud Dev Workspaces (code-server)"],
    ["edge", "Gateway Edge Rules (Traefik)"],
    ["jobs", "Scheduled CronJobs & Alerts"],
    ["clones", "GDPR Env Clone Planner"],
    ["exec", "Audited Pod Shell / Logs & Prod JIT"],
    ["runners", "Disposable CI Runners & Debug SSH"],
    ["api-explorer", "Live OpenAPI Explorer"],
  ];
  container.appendChild(el("div", { class: "filter-pills", style: "margin-bottom:14px" }, tabs.map(([id, lbl]) =>
    el("button", {
      class: `filter-pill${state.devTab === id ? " active" : ""}`,
      type: "button",
      text: lbl,
      onclick: () => { state.devTab = id; renderView(); },
    })
  )));

  const errSlot = el("div");
  const outSlot = el("div");

  if (state.devTab === "workspaces") {
    const devIn = el("input", { type: "text", value: ((state.me && state.me.actor) || "dev").split("@")[0].replace(/[^a-z0-9-]/gi, "-").toLowerCase() });
    const repoIn = el("input", { type: "text", value: "https://git.example.eu/acme/storefront.git" });
    const sizeSel = el("select", null,
      el("option", { value: "small", text: "small (2 vCPU / 4 GiB / 20 GiB)" }),
      el("option", { value: "medium", text: "medium (4 vCPU / 8 GiB / 50 GiB)", selected: "selected" }),
      el("option", { value: "large", text: "large (8 vCPU / 16 GiB / 100 GiB)" }),
    );
    const idleIn = el("input", { type: "number", value: "30", min: "5", max: "480" });
    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "PSS-Restricted Cloud Dev Workspace Compiler" }),
        el("span", { class: "pill pill-ok", text: "Keycloak OIDC · Idle Auto-Stop" }),
      ),
      errSlot,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Developer Slug" }), devIn),
        el("div", { class: "field" }, el("label", { text: "Workspace Size" }), sizeSel),
        el("div", { class: "field" }, el("label", { text: "Idle Auto-Stop (minutes)" }), idleIn),
      ),
      el("div", { class: "field", style: "margin-bottom:12px" }, el("label", { text: "Git Repository HTTPS URL" }), repoIn),
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Compile Dev Workspace Manifests",
        onclick: async () => {
          errSlot.textContent = "";
          outSlot.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/workspaces/compile`, {
              developer: devIn.value.trim(),
              repo_url: repoIn.value.trim(),
              size: sizeSel.value,
              idle_timeout_minutes: Number(idleIn.value) || 30,
            });
            outSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
              el("div", { class: "card-header" },
                el("h3", { class: "card-title", text: `Workspace Manifests (${r.manifests.length} objects)` }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(r.yaml, "Workspace manifests") }),
              ),
              el("pre", { class: "code-box", text: r.yaml }),
            ));
            toast("Cloud Dev Workspace manifests compiled", "ok");
          } catch (e) { errSlot.appendChild(renderActionableError(e)); }
        },
      }),
    ), outSlot);
    return;
  }

  if (state.devTab === "edge") {
    const appIn = el("input", { type: "text", value: `${state.project}-web` });
    const envSel = el("select", null, ...["prod", "uat", "int", "preview"].map((x) => el("option", { value: x, text: x })));
    const nsSel = el("select", null, ...["apps-int", "apps-uat", "apps", "corp"].map((x) => el("option", { value: x, text: x })));
    const ipIn = el("input", { type: "text", value: "198.51.100.0/24", placeholder: "Optional CIDRs (comma-separated)" });
    const avgIn = el("input", { type: "number", value: "100" });
    const burstIn = el("input", { type: "number", value: "200" });
    const staffCb = el("input", { type: "checkbox" });
    const liveSlot = el("div");
    const isLive = Boolean(state.me && state.me.live_k8s);
    const loadManagedMiddlewares = async () => {
      if (!isLive) return;
      liveSlot.textContent = "";
      try {
        const res = await apiRequest("GET", `/v1/live/apply/middleware?namespace=${encodeURIComponent(nsSel.value)}`);
        const items = res.items || [];
        liveSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
          el("div", { class: "card-header" },
            el("h3", { class: "card-title", text: `Live Console-Managed Traefik Middlewares in ${nsSel.value} (${items.length})` }),
            el("span", { class: "pill pill-ok", text: "LIVE K3s" }),
          ),
          items.length ? buildTable(["Name", "Spec Keys", "Created", "Actions"], items.map((m) => [
            el("span", { class: "mono", text: m.name }),
            (m.specKeys || []).join(", ") || "—",
            formatDate(m.createdAt),
            el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Delete Live",
              onclick: async () => {
                try {
                  await apiRequest("DELETE", `/v1/live/apply/middleware/${encodeURIComponent(m.namespace)}/${encodeURIComponent(m.name)}`);
                  toast(`Deleted live Middleware ${m.namespace}/${m.name}`, "ok");
                  loadManagedMiddlewares();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
          ])) : el("div", { class: "card-sub", text: `No console-managed Traefik Middlewares in ${nsSel.value} yet.` }),
        ));
      } catch (e) { liveSlot.appendChild(renderActionableError(e)); }
    };
    nsSel.onchange = loadManagedMiddlewares;
    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Declarative Traefik Gateway Edge Rules" }),
        el("span", { class: isLive ? "pill pill-ok" : "pill pill-info", text: isLive ? "Live K3s Apply Enabled" : "Previews Default to Staff-Only" }),
      ),
      errSlot,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "App Name" }), appIn),
        el("div", { class: "field" }, el("label", { text: "Environment" }), envSel),
        el("div", { class: "field" }, el("label", { text: "Live Cluster Namespace" }), nsSel),
        el("div", { class: "field" }, el("label", { text: "IP Allowlist CIDRs" }), ipIn),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Rate Limit Average (/s)" }), avgIn),
        el("div", { class: "field" }, el("label", { text: "Rate Limit Burst" }), burstIn),
      ),
      el("label", { class: "check-row", style: "margin-bottom:10px" }, staffCb, el("span", { text: "Require Keycloak staff sign-in gate (oauth2-proxy-staff)" })),
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Compile Traefik Middlewares",
        onclick: async () => {
          errSlot.textContent = "";
          outSlot.textContent = "";
          try {
            const cidrs = ipIn.value.split(",").map((s) => s.trim()).filter(Boolean);
            const r = await apiRequest("POST", `${scopeBase()}/edge-rules/compile`, {
              app_name: appIn.value.trim(),
              namespace: nsSel.value,
              env: envSel.value,
              ip_allowlist: cidrs.length ? cidrs : null,
              rate_limit: { average: Number(avgIn.value) || 100, burst: Number(burstIn.value) || 200, period: "1s" },
              staff_gate: staffCb.checked ? true : null,
            });
            const middlewares = (r.manifests || []).filter((d) => d && d.kind === "Middleware");
            const actions = [
              el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(r.yaml, "Edge rules YAML") }),
            ];
            if (isLive && middlewares.length) {
              actions.push(el("button", {
                class: "btn btn-sm btn-primary",
                type: "button",
                text: `Apply ${middlewares.length} Live to ${nsSel.value}`,
                onclick: async () => {
                  try {
                    const results = [];
                    for (const mw of middlewares) {
                      const applied = await apiRequest("POST", "/v1/live/apply/middleware", { namespace: nsSel.value, manifest: mw });
                      results.push(`${applied.action} ${applied.namespace}/${applied.name}`);
                    }
                    toast(`Applied live: ${results.join(", ")}`, "ok");
                    loadManagedMiddlewares();
                  } catch (e) { toast(e.message, "err"); }
                },
              }));
            }
            outSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
              el("div", { class: "card-header" },
                el("h3", { class: "card-title", text: `Traefik Edge Middlewares (${(r.manifests || []).length} objects)` }),
                el("div", { class: "row-actions" }, ...actions),
              ),
              el("pre", { class: "code-box", text: r.yaml || JSON.stringify(r, null, 2) }),
            ));
            toast("Gateway edge rules compiled", "ok");
          } catch (e) { errSlot.appendChild(renderActionableError(e)); }
        },
      }),
    ), outSlot, liveSlot);
    loadManagedMiddlewares();
    return;
  }

  // Tab 4: GDPR-Safe Temporary Environment Clone Planner
  if (state.devTab === "clones") {
    const srcSel = el("select", null, ...["uat", "int", "prod"].map((x) => el("option", { value: x, text: x })));
    const cnameIn = el("input", { type: "text", value: "mr-42" });
    const ttlIn = el("input", { type: "number", value: "7", min: "1", max: "30" });
    const anonIn = el("input", { type: "text", placeholder: "Required if cloning from prod (e.g. sql/anonymize-pii.sql)" });
    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "GDPR-Safe Expiring Environment Clone Planner" }),
        el("span", { class: "pill pill-ok", text: "Strips Prod Domains & Secrets · PII Anonymization Guard" }),
      ),
      errSlot,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Source Environment" }), srcSel),
        el("div", { class: "field" }, el("label", { text: "Clone Name" }), cnameIn),
        el("div", { class: "field" }, el("label", { text: "TTL Days (1-30)" }), ttlIn),
      ),
      el("div", { class: "field", style: "margin-bottom:12px" }, el("label", { text: "Anonymization SQL Path (GDPR Art. 5(1)(c) — mandatory for prod)" }), anonIn),
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Build Environment Clone Plan",
        onclick: async () => {
          errSlot.textContent = "";
          outSlot.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/clones/plan`, {
              source_env: srcSel.value,
              clone_name: cnameIn.value.trim(),
              ttl_days: Number(ttlIn.value) || 7,
              anonymize_sql_path: anonIn.value.trim() || null,
            });
            outSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
              el("div", { class: "card-header" },
                el("h3", { class: "card-title", text: `Clone Plan: ${r.target_namespace} (expires ${r.expires_at})` }),
                el("span", { class: "pill pill-info", text: r.clone_hostname }),
              ),
              el("pre", { class: "code-box", text: JSON.stringify(r, null, 2) }),
            ));
            toast("Environment clone plan generated", "ok");
          } catch (e) { errSlot.appendChild(renderActionableError(e)); }
        },
      }),
    ), outSlot);
    return;
  }

  // Tab 5: Audited Pod Logs / Shell / Port-Forward & Production JIT Broker
  if (state.devTab === "exec") {
    const actSel = el("select", null, ...["logs", "shell", "port-forward"].map((x) => el("option", { value: x, text: x })));
    const envSel = el("select", null, ...["int", "uat", "preview", "prod"].map((x) => el("option", { value: x, text: x })));
    const tgtIn = el("input", { type: "text", value: `${state.project}-web` });
    const dbCb = el("input", { type: "checkbox" });
    const persCb = el("input", { type: "checkbox" });
    const granteeIn = el("input", { type: "text", placeholder: "developer@example.eu (must differ from approver)" });
    const reasonIn = el("input", { type: "text", value: "Investigate prod latency spike (INC-402)" });
    const jitTtlIn = el("input", { type: "number", value: "60", min: "5", max: "240" });
    let lastJitGrant = null;
    const jitOut = el("div");

    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "1. Issue Production JIT Break-Glass Grant (<=240 min)" }),
        el("span", { class: "pill pill-warn", text: "No Self-Approval · Audited" }),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Grantee Identity" }), granteeIn),
        el("div", { class: "field" }, el("label", { text: "Reason / Incident ID" }), reasonIn),
        el("div", { class: "field" }, el("label", { text: "TTL Minutes (5-240)" }), jitTtlIn),
      ),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Issue Prod JIT Grant",
        onclick: async () => {
          jitOut.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/exec/jit-grant`, {
              grantee: granteeIn.value.trim(),
              reason: reasonIn.value.trim(),
              ttl_minutes: Number(jitTtlIn.value) || 60,
            });
            lastJitGrant = r.grant;
            jitOut.appendChild(el("div", { class: "callout ok", style: "margin-top:10px", text: `Issued JIT Grant ${r.grant.grant_id} for ${r.grant.grantee} until ${r.grant.expires_at}` }));
            toast(`Issued prod JIT grant ${r.grant.grant_id}`, "ok");
          } catch (e) { jitOut.appendChild(renderActionableError(e)); }
        },
      }),
      jitOut,
    ));

    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "2. Open Audited Pod Session (Zero Standing kubectl)" }),
        el("span", { class: "pill pill-ok", text: "Every Session Logged to audit_events" }),
      ),
      errSlot,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Action" }), actSel),
        el("div", { class: "field" }, el("label", { text: "Environment" }), envSel),
        el("div", { class: "field" }, el("label", { text: "Target App / DB" }), tgtIn),
      ),
      el("div", { class: "check-row", style: "margin-bottom:10px" },
        el("label", { class: "check-row" }, dbCb, el("span", { text: "Target is a database" })),
        el("label", { class: "check-row" }, persCb, el("span", { text: "Using personal short-lived DB login" })),
      ),
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Authorize Session & Generate CLI Command",
        onclick: async () => {
          errSlot.textContent = "";
          outSlot.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/exec/session`, {
              action: actSel.value,
              env: envSel.value,
              target: tgtIn.value.trim(),
              is_database: dbCb.checked,
              personal_db_login: persCb.checked,
              jit_grant: envSel.value === "prod" ? lastJitGrant : null,
            });
            outSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
              el("div", { class: "card-header" },
                el("h3", { class: "card-title", text: `Session Authorized: ${r.session.session_id}` }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy Command", onclick: () => copyText(r.cli, "Session CLI") }),
              ),
              el("pre", { class: "code-box", text: r.cli }),
            ));
            toast(`Authorized ${r.session.action} session ${r.session.session_id}`, "ok");
          } catch (e) { errSlot.appendChild(renderActionableError(e)); }
        },
      }),
    ), outSlot);
    return;
  }

  // Tab 7: Live Zero-CDN Interactive OpenAPI Explorer
  if (state.devTab === "api-explorer") {
    const expCard = el("div", { class: "card", text: t("loading") });
    container.appendChild(expCard);
    apiGet("/openapi.json").then((spec) => {
      expCard.textContent = "";
      const paths = (spec && spec.paths) || {};
      const entries = [];
      for (const [p, ops] of Object.entries(paths)) {
        for (const [m, meta] of Object.entries(ops || {})) {
          entries.push({ method: m.toUpperCase(), path: p, summary: (meta && meta.summary) || "" });
        }
      }
      entries.sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
      const mSel = el("select", { style: "max-width:120px" },
        el("option", { value: "", text: `All (${entries.length})` }),
        ...["GET", "POST", "PATCH", "PUT", "DELETE"].map((mm) => el("option", { value: mm, text: mm })),
      );
      const qIn = el("input", { type: "search", placeholder: "Search path or summary (e.g. /v1/live/)…", style: "max-width:260px" });
      let domFilter = "all";
      const domPills = el("div", { class: "filter-pills", style: "margin-bottom:10px" });
      const tblSlot = el("div");
      const mPill = (m) => m === "GET" ? "pill-ok" : (m === "DELETE" ? "pill-err" : "pill-info");

      function openTryGetModal(pathTemplate) {
        const paramNames = Array.from(pathTemplate.matchAll(/\{([^}]+)\}/g)).map((m) => m[1]);
        const paramInputs = {};
        const paramRow = el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px" });
        for (const pn of paramNames) {
          const defVal = pn === "namespace" ? "apps" : "";
          const inp = el("input", { type: "text", class: "mono", placeholder: pn, value: defVal, style: "max-width:160px" });
          paramInputs[pn] = inp;
          paramRow.appendChild(el("label", { style: "display:flex;flex-direction:column;font-size:11px;gap:2px" }, pn, inp));
        }
        const metaBar = el("div", { class: "card-sub mono", style: "margin-bottom:6px", text: "Ready" });
        const resSlot = el("pre", { class: "code-box", style: "max-height:55vh;overflow:auto", text: paramNames.length ? "Fill path parameter(s) above and click Run GET." : "Executing live GET…" });
        async function execGet() {
          let resolved = pathTemplate;
          for (const pn of paramNames) {
            const v = (paramInputs[pn].value || "").trim();
            if (!v) { metaBar.textContent = `Missing required parameter: ${pn}`; return; }
            resolved = resolved.replace(`{${pn}}`, encodeURIComponent(v));
          }
          metaBar.textContent = `GET ${resolved} …`;
          resSlot.textContent = "Executing live GET…";
          const t0 = performance.now();
          try {
            const out = await apiGet(resolved);
            const txt = JSON.stringify(out, null, 2);
            const ms = Math.round(performance.now() - t0);
            metaBar.textContent = `HTTP 200 · ${ms} ms · ${(txt.length / 1024).toFixed(1)} KiB · ${resolved}`;
            resSlot.textContent = txt;
          } catch (err) {
            const ms = Math.round(performance.now() - t0);
            metaBar.textContent = `HTTP ${err.status || "error"} · ${ms} ms · ${resolved}`;
            resSlot.textContent = `HTTP ${err.status || "error"}: ${err.message}`;
          }
        }
        const modalBody = el("div", null,
          paramNames.length ? el("div", { style: "display:flex;align-items:flex-end;gap:8px;flex-wrap:wrap" }, paramRow, el("button", { class: "btn btn-sm btn-primary", type: "button", style: "margin-bottom:10px", text: "Run GET", onclick: execGet })) : null,
          metaBar,
          resSlot,
        );
        openModal(`Live API Explorer — GET ${pathTemplate}`, modalBody, [
          el("button", { class: "btn btn-sm", type: "button", text: "Copy JSON", onclick: () => copyText(resSlot.textContent, pathTemplate) }),
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        if (!paramNames.length) execGet();
      }

      function paintApi() {
        const mf = mSel.value;
        const q = qIn.value.trim().toLowerCase();
        domPills.textContent = "";
        for (const [did, dlbl] of [
          ["all", `All (${entries.length})`],
          ["live", `Live Ops (${entries.filter((e) => e.path.startsWith("/v1/live/")).length})`],
          ["security", "Security / IAM / Vault"],
          ["compliance", "Compliance / Audit"],
          ["mutations", "Mutations (POST/PATCH/DEL)"],
        ]) {
          domPills.appendChild(el("button", {
            class: `filter-pill${domFilter === did ? " active" : ""}`,
            type: "button",
            text: dlbl,
            onclick: () => { domFilter = did; paintApi(); },
          }));
        }
        const rows = entries.filter((e) => {
          if (mf && e.method !== mf) return false;
          if (domFilter === "live" && !e.path.startsWith("/v1/live/")) return false;
          if (domFilter === "security" && !/(iam|vault|security|cert|networkpolic|routing\/check)/i.test(e.path)) return false;
          if (domFilter === "compliance" && !/(compliance|audit|oscal|transparency|dr\/|postmortem)/i.test(e.path)) return false;
          if (domFilter === "mutations" && e.method === "GET") return false;
          if (q && !`${e.method} ${e.path} ${e.summary}`.toLowerCase().includes(q)) return false;
          return true;
        });
        tblSlot.textContent = "";
        tblSlot.appendChild(rows.length ? buildTable(["Method", "Endpoint Path", "Summary", "Try / Copy"], rows.slice(0, 150).map((e) => {
          const curlCmd = `curl -sS -H "Accept: application/json" -X ${e.method} "${window.location.origin}${e.path}"`;
          return [
            el("span", { class: `pill ${mPill(e.method)} mono`, text: e.method }),
            el("strong", { class: "mono", style: "font-size:12px", text: e.path }),
            el("span", { style: "font-size:12.5px", text: e.summary }),
            el("div", { class: "page-actions" },
              el("button", { class: "btn btn-sm", type: "button", text: "Copy curl", onclick: () => copyText(curlCmd, e.path) }),
              e.method === "GET" ? el("button", {
                class: "btn btn-sm btn-primary",
                type: "button",
                text: e.path.includes("{") ? "Try Params" : "Try GET",
                onclick: () => openTryGetModal(e.path),
              }) : null,
            ),
          ];
        })) : el("div", { class: "card-sub", text: "No matching OpenAPI endpoints." }));
      }
      mSel.addEventListener("change", paintApi);
      qIn.addEventListener("input", paintApi);
      paintApi();
      expCard.appendChild(el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Live Control Plane OpenAPI Explorer (${Object.keys(paths).length} paths · ${entries.length} operations)` }),
          el("div", { class: "card-sub", text: "Zero-CDN interactive API catalog generated live from /v1/openapi.json. Execute parameterless or parameterized GET endpoints live with response latency timing." }),
        ),
        el("div", { class: "page-actions" },
          mSel,
          qIn,
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-openapi-endpoints.csv", ["Method", "Path", "Summary"], entries.map((e) => [e.method, e.path, e.summary])),
          }),
          el("button", { class: "btn btn-sm", type: "button", text: "Download openapi.json", onclick: () => downloadFile("swirl-cloud-openapi.json", JSON.stringify(spec, null, 2), "application/json") }),
        ),
      ));
      expCard.appendChild(domPills);
      expCard.appendChild(tblSlot);
    }).catch((err) => { expCard.textContent = ""; expCard.appendChild(renderActionableError(err)); });
    return;
  }

  // Tab 6: Disposable KubeVirt CI Runners & Audited Debug SSH
  if (state.devTab === "runners") {
    const lblIn = el("input", { type: "text", value: "swirl-2x8-arm64" });
    const runners = state.resources.filter((r) => r.kind === "runner");
    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Disposable KubeVirt CI Runners (${runners.length}) & GitHub runs-on Resolver` }),
        el("button", { class: "btn btn-primary btn-sm", type: "button", text: "+ Launch CI Runner", onclick: () => openCreateView("runner") }),
      ),
      errSlot,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Test GitHub Actions runs-on Label (e.g. swirl-2x8-arm64)" }), lblIn),
        el("div", { class: "field", style: "justify-content:flex-end" },
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Resolve Runner Size & Arch",
            onclick: async () => {
              errSlot.textContent = "";
              outSlot.textContent = "";
              try {
                const r = await apiRequest("POST", `${scopeBase()}/runners/parse-label`, { label: lblIn.value.trim() });
                outSlot.appendChild(el("div", { class: "callout ok", style: "margin-top:10px", text: `Mapped ${r.label} -> size=${r.size}, arch=${r.arch}, ${r.vcpu} vCPU / ${Math.round(r.memoryMiB / 1024)} GiB RAM` }));
              } catch (e) { errSlot.appendChild(renderActionableError(e)); }
            },
          }),
        ),
      ),
      outSlot,
      runners.length ? el("div", { style: "margin-top:12px" }, buildTable(["Runner", "Size", "Region", "State", "Debug SSH"],
        runners.map((rn) => [
          el("strong", { text: rn.name }),
          el("span", { class: "mono", text: rn.size }),
          rn.region,
          statusPill(rn.actual_state),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Grant 30m Debug SSH",
            onclick: async () => {
              try {
                const g = await apiRequest("POST", `${scopeBase()}/runners/${encodeURIComponent(rn.id)}/debug-ssh`, { ttl_minutes: 30 });
                openModal(`Audited CI Runner Debug SSH — ${rn.name}`, el("div", null,
                  el("div", { class: "callout ok", text: `Session ${g.grant.session_id} expires ${formatDate(g.grant.expires_at)} (logged to audit_events)` }),
                  el("pre", { class: "code-box", text: g.grant.command_hint }),
                ), [
                  el("button", { class: "btn btn-sm", type: "button", text: "Copy SSH Command", onclick: () => copyText(g.grant.command_hint, "SSH debug command") }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ]))) : el("div", { class: "card-sub", style: "margin-top:10px", text: "No disposable CI runners provisioned in this project yet." }),
    ));
    return;
  }

  // Tab 3: Scheduled CronJobs
  const jAppIn = el("input", { type: "text", value: `${state.project}-web` });
  const jNsSel = el("select", null, ...["apps-int", "apps-uat", "apps", "corp"].map((x) => el("option", { value: x, text: x })));
  const jNameIn = el("input", { type: "text", value: "nightly-cleanup" });
  const jSchedIn = el("input", { type: "text", value: "0 3 * * *" });
  const jTzIn = el("input", { type: "text", value: "Europe/Paris" });
  const jImgIn = el("input", { type: "text", value: "ghcr.io/swirl-cloud/worker:1.0.0@sha256:0000000000000000000000000000000000000000000000000000000000001000" });
  const jCmdIn = el("input", { type: "text", value: "/bin/sh -c 'echo nightly maintenance'" });
  const isLive = Boolean(state.me && state.me.live_k8s);
  const liveJobsSlot = el("div");
  const loadManagedCronJobs = async () => {
    if (!isLive) return;
    liveJobsSlot.textContent = "";
    try {
      const res = await apiRequest("GET", `/v1/live/apply/cronjob?namespace=${encodeURIComponent(jNsSel.value)}`);
      const items = res.items || [];
      liveJobsSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Live Console-Managed CronJobs in ${jNsSel.value} (${items.length})` }),
          el("span", { class: "pill pill-ok", text: "LIVE K3s" }),
        ),
        items.length ? buildTable(["CronJob", "Schedule", "Last Schedule", "Actions"], items.map((j) => [
          el("span", { class: "mono", text: j.name }),
          el("span", { class: "mono", text: j.schedule }),
          j.lastScheduleTime ? formatDate(j.lastScheduleTime) : "Not yet run",
          el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: "Delete Live",
            onclick: async () => {
              try {
                await apiRequest("DELETE", `/v1/live/apply/cronjob/${encodeURIComponent(j.namespace)}/${encodeURIComponent(j.name)}`);
                toast(`Deleted live CronJob ${j.namespace}/${j.name}`, "ok");
                loadManagedCronJobs();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ])) : el("div", { class: "card-sub", text: `No console-managed CronJobs in ${jNsSel.value} yet.` }),
      ));
    } catch (e) { liveJobsSlot.appendChild(renderActionableError(e)); }
  };
  jNsSel.onchange = loadManagedCronJobs;
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Hardened Scheduled CronJob + Missed-Run Alert Compiler" }),
      el("span", { class: "pill pill-ok", text: isLive ? "Digest-Pinned · PSS Restricted · Live K3s Apply" : "Digest-Pinned · PSS Restricted" }),
    ),
    errSlot,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "App Name" }), jAppIn),
      el("div", { class: "field" }, el("label", { text: "Live Namespace" }), jNsSel),
      el("div", { class: "field" }, el("label", { text: "Job Name" }), jNameIn),
      el("div", { class: "field" }, el("label", { text: "5-Field Cron" }), jSchedIn),
      el("div", { class: "field" }, el("label", { text: "IANA Timezone" }), jTzIn),
    ),
    el("div", { class: "field", style: "margin-bottom:8px" }, el("label", { text: "Digest-Pinned Image (@sha256:...)" }), jImgIn),
    el("div", { class: "field", style: "margin-bottom:12px" }, el("label", { text: "Command" }), jCmdIn),
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: "Compile CronJob & PrometheusRule",
      onclick: async () => {
        errSlot.textContent = "";
        outSlot.textContent = "";
        try {
          const r = await apiRequest("POST", `${scopeBase()}/jobs/compile`, {
            app_name: jAppIn.value.trim(),
            namespace: jNsSel.value,
            job_name: jNameIn.value.trim(),
            schedule: jSchedIn.value.trim(),
            timezone: jTzIn.value.trim(),
            image: jImgIn.value.trim(),
            command: jCmdIn.value.trim().split(/\s+/),
          });
          const cronDoc = (r.manifests || []).find((d) => d && d.kind === "CronJob");
          const alertDoc = (r.manifests || []).find((d) => d && d.kind === "PrometheusRule");
          const actions = [
            el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(r.yaml, "CronJob YAML") }),
          ];
          if (isLive && cronDoc) {
            actions.push(el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: `Apply CronJob Live to ${jNsSel.value}`,
              onclick: async () => {
                try {
                  const applied = await apiRequest("POST", "/v1/live/apply/cronjob", { namespace: jNsSel.value, manifest: cronDoc });
                  toast(`${applied.action} live CronJob ${applied.namespace}/${applied.name}`, "ok");
                  loadManagedCronJobs();
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (isLive && alertDoc) {
            actions.push(el("button", {
              class: "btn btn-sm",
              type: "button",
              text: `Apply Alert Rule Live`,
              onclick: async () => {
                try {
                  const applied = await apiRequest("POST", "/v1/live/apply/alert-rule", {
                    namespace: jNsSel.value,
                    manifest: { metadata: alertDoc.metadata || { name: jNameIn.value.trim() }, spec: alertDoc.spec || alertDoc },
                  });
                  toast(`${applied.action} live alert rule ${applied.namespace}/${applied.name}`, "ok");
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (state.me && state.me.live_gitlab && alertDoc) {
            actions.push(el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Open Alert GitOps MR",
              onclick: async () => {
                try {
                  const mr = await apiRequest("POST", "/v1/live/gitlab/observability-mr", {
                    kind: "alert-rule",
                    name: `${jAppIn.value.trim()}-${jNameIn.value.trim()}`.toLowerCase(),
                    yaml: r.yaml,
                  });
                  toast(`Opened GitLab MR !${mr.iid} (${mr.sourceBranch})`, "ok");
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          outSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
            el("div", { class: "card-header" },
              el("h3", { class: "card-title", text: `CronJob + Alert Manifests (${r.manifests.length} objects)` }),
              el("div", { class: "row-actions" }, ...actions),
            ),
            el("pre", { class: "code-box", text: r.yaml }),
          ));
          toast("Scheduled CronJob & PrometheusRule compiled", "ok");
        } catch (e) { errSlot.appendChild(renderActionableError(e)); }
      },
    }),
  ), outSlot, liveJobsSlot);
  loadManagedCronJobs();
}

/* ---------- MSP / Reseller Partner White-Label & Fleet Health Studio ---------- */
function renderPartnerStudio(container) {
  container.appendChild(pageHeader(t("navPartner"), t("partnerDesc"), "overview", []));

  // 1. White-Label Partner Branding & WCAG AA Validator
  const bNameIn = el("input", { type: "text", value: "Nordic Sovereign Cloud" });
  const slugIn = el("input", { type: "text", value: "nordic-cloud" });
  const domIn = el("input", { type: "text", value: "cloud.nordic.example" });
  const emailIn = el("input", { type: "text", value: "noc@nordic.example" });
  const primIn = el("input", { type: "text", value: "#1B4332" });
  const accIn = el("input", { type: "text", value: "#6A33A6" });
  const marginIn = el("input", { type: "number", value: "25", min: "0", max: "80" });
  const bErr = el("div");
  const bOut = el("div");

  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "White-Label Partner Branding & WCAG AA Contrast Compiler" }),
      el("span", { class: "pill pill-ok", text: "WCAG AA >=4.5:1 · SVG XSS Guard" }),
    ),
    bErr,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Partner Brand Name" }), bNameIn),
      el("div", { class: "field" }, el("label", { text: "Partner Slug" }), slugIn),
      el("div", { class: "field" }, el("label", { text: "Portal Domain" }), domIn),
      el("div", { class: "field" }, el("label", { text: "Support Email" }), emailIn),
    ),
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Primary Color (#RRGGBB)" }), primIn),
      el("div", { class: "field" }, el("label", { text: "Accent Color (#RRGGBB)" }), accIn),
      el("div", { class: "field" }, el("label", { text: "Reseller Margin (%)" }), marginIn),
    ),
    el("div", { class: "page-actions" },
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Validate Contrast & Compile Partner Theme",
        onclick: async () => {
          bErr.textContent = "";
          bOut.textContent = "";
          try {
            const res = await apiRequest("POST", "/partner/branding/compile", {
              brandName: bNameIn.value.trim(),
              slug: slugIn.value.trim(),
              domain: domIn.value.trim(),
              supportEmail: emailIn.value.trim(),
              primaryColor: primIn.value.trim(),
              accentColor: accIn.value.trim(),
              marginPct: Number(marginIn.value),
              languages: ["en"],
            });
            bOut.appendChild(el("div", { style: "margin-top:12px" },
              el("div", { class: "page-actions", style: "margin-bottom:8px" },
                el("span", { class: "pill pill-ok", text: `Primary WCAG Contrast: ${res.contrast && res.contrast.primary ? res.contrast.primary.ratio : "?"}:1` }),
                el("span", { class: "pill pill-ok", text: `Accent WCAG Contrast: ${res.contrast && res.contrast.accent ? res.contrast.accent.ratio : "?"}:1` }),
                el("span", { class: "pill pill-info", text: `Reseller Margin: ${res.marginPct}%` }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy Partner CSS", onclick: () => copyText(res.portalCss || "", "Partner CSS") }),
              ),
              el("pre", { class: "code-box", text: res.portalCss || JSON.stringify(res, null, 2) }),
            ));
            toast("Partner theme passed WCAG AA & SVG security checks", "ok");
          } catch (e) { bErr.appendChild(renderActionableError(e)); }
        },
      }),
      el("button", {
        class: "btn btn-sm",
        type: "button",
        text: "Apply Live to Console",
        onclick: async () => {
          bErr.textContent = "";
          try {
            const applied = await apiRequest("PUT", "/partner/branding/apply", {
              brandName: bNameIn.value.trim(),
              slug: slugIn.value.trim(),
              domain: domIn.value.trim(),
              supportEmail: emailIn.value.trim(),
              primaryColor: primIn.value.trim(),
              accentColor: accIn.value.trim(),
              marginPct: Number(marginIn.value),
              languages: ["en"],
            });
            applyRuntimeBrandingToDom(applied);
            const kcNote = (applied.keycloak_theme_sync && applied.keycloak_theme_sync.synced) ? " + Keycloak login theme synced" : "";
            toast(`Applied live white-label theme: ${applied.brandName}${kcNote}`, "ok");
          } catch (e) { bErr.appendChild(renderActionableError(e)); }
        },
      }),
      el("button", {
        class: "btn btn-sm btn-danger",
        type: "button",
        text: "Reset Default Theme",
        onclick: async () => {
          try {
            const rst = await apiRequest("DELETE", "/partner/branding/apply", {});
            applyRuntimeBrandingToDom({ active: false });
            const kcNote = (rst.keycloak_theme_sync && rst.keycloak_theme_sync.synced) ? " + Keycloak login theme reset" : "";
            toast(`Reset Console theme to Swirl Cloud defaults${kcNote}`, "warn");
          } catch (e) { toast(e.message, "err"); }
        },
      }),
    ),
    bOut,
  ));

  // 2. Zero-PII Multi-Cluster Partner Fleet Health & Signed Heartbeat Enrollment
  const pidIn = el("input", { type: "text", value: "nordic-msp", style: "max-width:200px" });
  const instIn = el("input", { type: "text", value: "eu-west-cust-01", placeholder: "installation-id", style: "max-width:200px" });
  const fOut = el("div", { class: "card-sub", text: "Enroll a customer cluster to mint its HMAC-SHA256 heartbeat secret (/v1/fleet/heartbeat), or inspect partner fleet health (/v1/fleet/health)." });
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Zero-PII Multi-Cluster Partner Fleet Health & Enrollment" }),
      el("div", { class: "check-row" },
        pidIn,
        instIn,
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Enroll Cluster",
          onclick: async () => {
            try {
              const enr = await apiRequest("POST", "/fleet/enroll", { installation_id: instIn.value.trim(), partner_id: pidIn.value.trim() });
              openModal(`Enrolled Fleet Cluster — ${enr.installation_id}`, el("div", null,
                el("div", { class: "callout ok", style: "margin-bottom:8px", text: "HMAC-SHA256 heartbeat signing secret (shown once). Send signed zero-PII JSON POSTs to /v1/fleet/heartbeat with X-Swirl-Installation-Id & X-Swirl-Signature-256." }),
                el("pre", { class: "code-box", text: JSON.stringify(enr, null, 2) }),
              ), [
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Secret", onclick: () => copyText(enr.hmac_secret, "Fleet HMAC secret") }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
            } catch (e) { toast(e.message, "err"); }
          },
        }),
        el("button", {
          class: "btn btn-sm btn-primary",
          type: "button",
          text: "Inspect Fleet",
          onclick: async () => {
            fOut.textContent = t("loading");
            try {
              const r = await apiGet(`/fleet/health?partner_id=${encodeURIComponent(pidIn.value.trim())}`);
              fOut.textContent = "";
              fOut.appendChild(el("pre", { class: "code-box", text: JSON.stringify(r, null, 2) }));
            } catch (e) { fOut.textContent = ""; fOut.appendChild(renderActionableError(e)); }
          },
        }),
      ),
    ),
    fOut,
  ));
}

/* ---------- Real-Time SSE Project Event Stream ---------- */
function connectProjectStream() {
  if (state.sseSource) {
    try { state.sseSource.close(); } catch (_) { /* ignore */ }
    state.sseSource = null;
  }
  state.sseConnected = false;
  if (typeof EventSource === "undefined" || state.token) return;
  try {
    const src = new EventSource(`${API_BASE}${scopeBase()}/stream`);
    state.sseSource = src;
    src.addEventListener("snapshot", () => {
      state.sseConnected = true;
    });
    src.addEventListener("update", async (ev) => {
      state.sseConnected = true;
      try {
        const d = JSON.parse(ev.data || "{}");
        toast(`Live update (${d.latest_action || "state changed"})`, "ok");
      } catch (_) { /* ignore */ }
      await refreshCoreData();
      if (["overview", "resources", "topology"].includes(state.view)) renderView();
    });
    src.onerror = () => { state.sseConnected = false; };
  } catch (_) { state.sseConnected = false; }
}

/* ---------- Live Cluster Operations Studio (Real K3s / Argo CD / Longhorn Mutations) ---------- */
function openLivePodLogsModal(pod) {
  const contSel = el("select", { style: "max-width:200px" },
    ...(pod.containers && pod.containers.length ? pod.containers : [""]).map((c) => el("option", { value: c, text: c || "(default)" })),
  );
  const tailSel = el("select", { style: "max-width:130px" },
    ...[100, 200, 500, 1000].map((n) => {
      const o = el("option", { value: String(n), text: `Last ${n} lines` });
      if (n === 200) o.selected = true;
      return o;
    }),
  );
  const filterIn = el("input", { type: "search", placeholder: "Filter log lines…", style: "max-width:200px" });
  const prevCb = el("input", { type: "checkbox", checked: false });
  const pre = el("pre", { class: "code-box", style: "max-height:60vh;overflow:auto;white-space:pre-wrap;word-break:break-word", text: t("loading") });
  let rawLogs = "";

  function paintFiltered() {
    const q = filterIn.value.trim().toLowerCase();
    if (!q) {
      pre.textContent = rawLogs || "(no log output)";
      return;
    }
    const matched = rawLogs.split("\n").filter((l) => l.toLowerCase().includes(q));
    pre.textContent = matched.length ? matched.join("\n") : `(0 lines matched "${filterIn.value.trim()}")`;
  }

  let autoTimer = null;
  const autoBtn = el("button", { class: "btn btn-sm", type: "button", text: "Auto-Tail (3s): OFF" });

  async function fetchLogs(silent = false) {
    if (!silent) pre.textContent = t("loading");
    try {
      const qs = new URLSearchParams({ tail: tailSel.value });
      if (contSel.value) qs.set("container", contSel.value);
      if (prevCb.checked) qs.set("previous", "true");
      const r = await apiGet(`/live/pods/${encodeURIComponent(pod.namespace)}/${encodeURIComponent(pod.name)}/logs?${qs.toString()}`);
      rawLogs = r.logs || "";
      paintFiltered();
      if (silent) pre.scrollTop = pre.scrollHeight;
    } catch (e) {
      if (!silent) pre.textContent = `Error loading live logs: ${e.message}`;
    }
  }

  function stopAutoTail() {
    if (autoTimer) {
      clearInterval(autoTimer);
      autoTimer = null;
      autoBtn.textContent = "Auto-Tail (3s): OFF";
      autoBtn.className = "btn btn-sm";
    }
  }

  autoBtn.onclick = () => {
    if (autoTimer) {
      stopAutoTail();
    } else {
      autoBtn.textContent = "Auto-Tail (3s): ON";
      autoBtn.className = "btn btn-sm btn-primary";
      fetchLogs(true);
      autoTimer = setInterval(() => fetchLogs(true), 3000);
    }
  };

  contSel.addEventListener("change", () => fetchLogs(false));
  tailSel.addEventListener("change", () => fetchLogs(false));
  prevCb.addEventListener("change", () => { if (prevCb.checked) stopAutoTail(); fetchLogs(false); });
  filterIn.addEventListener("input", paintFiltered);

  openModal(`Live Pod Logs — ${pod.namespace}/${pod.name}`, el("div", null,
    el("div", { class: "page-actions", style: "margin-bottom:10px;flex-wrap:wrap" },
      contSel,
      tailSel,
      filterIn,
      el("label", { style: "display:flex;align-items:center;gap:5px;font-size:12px" }, prevCb, "Previous (--previous)"),
      el("button", { class: "btn btn-sm", type: "button", text: "Errors", onclick: () => { filterIn.value = "error"; paintFiltered(); } }),
      el("button", { class: "btn btn-sm", type: "button", text: "Warn", onclick: () => { filterIn.value = "warn"; paintFiltered(); } }),
      el("button", { class: "btn btn-sm", type: "button", text: "All", onclick: () => { filterIn.value = ""; paintFiltered(); } }),
      autoBtn,
      el("button", { class: "btn btn-sm", type: "button", text: "Refresh", onclick: () => fetchLogs(false) }),
    ),
    pre,
  ), [
    el("button", { class: "btn btn-sm", type: "button", text: "Copy Logs", onclick: () => copyText(rawLogs, `${pod.name} logs`) }),
    el("button", { class: "btn btn-sm", type: "button", text: "Download .log", onclick: () => downloadFile(`${pod.namespace}-${pod.name}.log`, rawLogs, "text/plain") }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: () => { stopAutoTail(); closeModal(); } }),
  ]);
  fetchLogs(false);
}

function openLivePodDetailModal(pod) {
  const bodySlot = el("div", { text: t("loading") });
  openModal(`Pod Inspector — ${pod.namespace}/${pod.name}`, bodySlot, [
    el("button", { class: "btn btn-sm", type: "button", text: "Live Logs", onclick: () => { closeModal(); openLivePodLogsModal(pod); } }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  apiGet(`/v1/live/pods/${encodeURIComponent(pod.namespace)}/${encodeURIComponent(pod.name)}/detail`).then((d) => {
    bodySlot.textContent = "";
    const fmtRes = (o) => Object.entries(o || {}).map(([k, v]) => `${k}=${v}`).join(", ") || "—";
    bodySlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Phase / QoS", d.phase || "—", d.qosClass || "—"),
      kpiCard("Node / Pod IP", d.nodeName || "—", d.podIP || "—"),
      kpiCard("ServiceAccount", d.serviceAccount || "default", formatDate(d.createdAt)),
      kpiCard("Containers", String((d.containers || []).length), `${(d.volumes || []).length} volumes · ${(d.events || []).length} events`),
    ));
    const metricsGrid = el("div", { class: "grid-3", style: "margin-bottom:12px" }, el("div", { class: "card-sub", text: "Loading live pod CPU, memory & network telemetry…" }));
    const winBar = el("div", { style: "display:flex;gap:4px" });
    let podWin = "1h";
    async function loadPodMetrics(win) {
      podWin = win;
      for (const b of winBar.querySelectorAll("button")) {
        b.className = b.dataset.win === win ? "btn btn-sm btn-primary" : "btn btn-sm";
      }
      try {
        const pm = await apiGet(`/v1/live/pods/${encodeURIComponent(pod.namespace)}/${encodeURIComponent(pod.name)}/metrics?window=${encodeURIComponent(win)}`);
        metricsGrid.textContent = "";
        if (!pm.available || !(pm.series || []).length) {
          metricsGrid.appendChild(el("div", { class: "card-sub", text: "Live pod Prometheus metrics not available." }));
          return;
        }
        for (const s of pm.series) metricsGrid.appendChild(renderTrendChartCard(s));
      } catch (e) {
        metricsGrid.textContent = "";
        metricsGrid.appendChild(el("div", { class: "card-sub", text: e.message }));
      }
    }
    for (const w of ["1h", "6h", "24h"]) {
      const btn = el("button", { class: w === podWin ? "btn btn-sm btn-primary" : "btn btn-sm", type: "button", text: w, onclick: () => loadPodMetrics(w) });
      btn.dataset.win = w;
      winBar.appendChild(btn);
    }
    bodySlot.appendChild(el("div", { style: "display:flex;justify-content:space-between;align-items:center;margin:8px 0 6px" },
      el("h4", { style: "margin:0", text: "Live Resource Telemetry (Prometheus)" }),
      winBar,
    ));
    bodySlot.appendChild(metricsGrid);
    loadPodMetrics("1h");
    bodySlot.appendChild(el("h4", { style: "margin:8px 0 6px", text: "Containers & Hardening Posture" }));
    bodySlot.appendChild(buildTable(["Container", "State / Last State", "Requests / Limits", "Security"], (d.containers || []).map((c) => [
      el("div", null, el("strong", { text: c.name }), el("div", { class: "mono card-sub", text: c.image.split("@")[0].split("/").slice(-2).join("/") })),
      el("div", null, el("div", { text: c.state }), c.lastState ? el("div", { class: "card-sub", text: `Last: ${c.lastState}` }) : null),
      el("div", { class: "mono" }, el("div", { text: `req: ${fmtRes(c.requests)}` }), el("div", { text: `lim: ${fmtRes(c.limits)}` })),
      el("div", { style: "display:flex;gap:4px;flex-wrap:wrap" },
        el("span", { class: `pill ${c.runAsNonRoot ? "pill-ok" : "pill-warn"}`, text: c.runAsNonRoot ? "NonRoot" : "Root?" }),
        el("span", { class: `pill ${c.readOnlyRootFilesystem ? "pill-ok" : "pill-muted"}`, text: c.readOnlyRootFilesystem ? "RO-FS" : "RW-FS" }),
        c.allowPrivilegeEscalation === false ? el("span", { class: "pill pill-ok", text: "NoPrivEsc" }) : null,
      ),
    ])));
    if ((d.volumes || []).length) {
      bodySlot.appendChild(el("h4", { style: "margin:12px 0 6px", text: "Volumes (Metadata Only)" }));
      bodySlot.appendChild(buildTable(["Name", "Type", "Reference"], d.volumes.map((v) => [el("span", { class: "mono", text: v.name }), v.kind, el("span", { class: "mono", text: v.ref || "—" })])));
    }
    bodySlot.appendChild(el("h4", { style: "margin:12px 0 6px", text: `Pod Events (${(d.events || []).length})` }));
    bodySlot.appendChild((d.events || []).length
      ? buildTable(["Type", "Reason", "Count", "Message"], d.events.map((ev) => [
          el("span", { class: `pill ${ev.type === "Warning" ? "pill-warn" : "pill-info"}`, text: ev.type }),
          ev.reason, String(ev.count), ev.message,
        ]))
      : el("div", { class: "card-sub", text: "No recent Kubernetes events for this pod." }));
  }).catch((e) => { bodySlot.textContent = ""; bodySlot.appendChild(renderActionableError(e)); });
}

async function renderLiveIam(container) {
  const isLiveKc = Boolean(state.me && state.me.live_keycloak);
  const searchIn = el("input", { type: "search", placeholder: "Search username, email, or name…", style: "max-width:260px" });
  const slot = el("div", { text: t("loading") });
  let cachedGroups = [];

  function openInviteModal() {
    const uIn = el("input", { type: "text", placeholder: "e.g. jane.doe" });
    const eIn = el("input", { type: "email", placeholder: "jane.doe@example.eu" });
    const fnIn = el("input", { type: "text", placeholder: "Jane" });
    const lnIn = el("input", { type: "text", placeholder: "Doe" });
    const totpCb = el("input", { type: "checkbox", checked: "checked" });
    const mailCb = el("input", { type: "checkbox", checked: "checked" });
    const gChecks = cachedGroups.map((g) => {
      const cb = el("input", { type: "checkbox", value: g.id });
      return { cb, row: el("label", { class: "check-row" }, cb, el("span", { text: `${g.name} (${g.memberCount})` })) };
    });
    const mErr = el("div");
    openModal("Invite User to Live Keycloak Realm", el("div", null,
      mErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Username" }), uIn),
        el("div", { class: "field" }, el("label", { text: "Email" }), eIn),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "First Name" }), fnIn),
        el("div", { class: "field" }, el("label", { text: "Last Name" }), lnIn),
      ),
      el("label", { class: "check-row", style: "margin:8px 0" }, totpCb, el("span", { text: "Require MFA (TOTP Authenticator) on first login" })),
      el("label", { class: "check-row", style: "margin-bottom:10px" }, mailCb, el("span", { text: "Send Keycloak invite & password setup email" })),
      gChecks.length ? el("div", { class: "field" }, el("label", { text: "Assign Realm Groups" }), el("div", { style: "max-height:140px;overflow:auto;padding:6px;border:1px solid var(--border);border-radius:8px" }, ...gChecks.map((x) => x.row))) : null,
    ), [
      el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Create & Invite User",
        onclick: async () => {
          mErr.textContent = "";
          try {
            const gIds = gChecks.filter((x) => x.cb.checked).map((x) => x.cb.value);
            const res = await apiRequest("POST", "/v1/live/iam/users", {
              username: uIn.value.trim(),
              email: eIn.value.trim(),
              firstName: fnIn.value.trim(),
              lastName: lnIn.value.trim(),
              groupIds: gIds,
              requireTotp: totpCb.checked,
              sendEmail: mailCb.checked,
            });
            closeModal();
            toast(res.emailSent ? `Invited ${res.username} (email sent)` : `Created ${res.username} (${res.emailNote || "required actions set"})`, "ok");
            loadIam();
          } catch (err) { mErr.appendChild(renderActionableError(err)); }
        },
      }),
    ]);
  }

  function openGroupEditor(user) {
    const memberIds = new Set((user.groups || []).map((g) => g.id));
    const listWrap = el("div");
    cachedGroups.forEach((g) => {
      const isMem = memberIds.has(g.id);
      const btn = el("button", {
        class: isMem ? "btn btn-sm btn-danger" : "btn btn-sm btn-primary",
        type: "button",
        text: isMem ? "Remove" : "Add",
        onclick: async () => {
          try {
            if (isMem) {
              await apiRequest("DELETE", `/v1/live/iam/users/${encodeURIComponent(user.id)}/groups/${encodeURIComponent(g.id)}`);
              toast(`Removed ${user.username} from ${g.name}`, "warn");
            } else {
              await apiRequest("PUT", `/v1/live/iam/users/${encodeURIComponent(user.id)}/groups/${encodeURIComponent(g.id)}`, {});
              toast(`Added ${user.username} to ${g.name}`, "ok");
            }
            closeModal();
            loadIam();
          } catch (err) { toast(err.message, "err"); }
        },
      });
      listWrap.appendChild(el("div", { class: "toolbar", style: "padding:6px 0;border-bottom:1px solid var(--border)" },
        el("div", null, el("strong", { text: g.name }), el("span", { class: "card-sub", style: "margin-left:8px", text: g.path })),
        btn,
      ));
    });
    openModal(`Manage Groups — ${user.username}`, listWrap, [
      el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
    ]);
  }

  container.appendChild(pageHeader(t("navLiveIam"), t("liveIamDesc"), "overview", [
    isLiveKc ? el("button", { class: "btn btn-sm btn-primary", type: "button", text: "+ Invite User", onclick: openInviteModal }) : null,
    el("button", { class: "btn btn-sm", type: "button", text: t("refresh"), onclick: () => loadIam() }),
  ].filter(Boolean)));

  if (!isLiveKc) {
    container.appendChild(el("div", { class: "card" },
      el("div", { class: "callout info", text: "Live Keycloak IAM service account (cloud-control-plane-iam) is not configured in this environment. Provision secret/infra/cloud-control-plane-iam in Vault and run keycloak-sso-reconcile to activate live user, group, and MFA management." }),
    ));
    return;
  }

  container.appendChild(slot);

  async function loadIam() {
    slot.textContent = t("loading");
    try {
      const q = searchIn.value.trim();
      const [uRes, gRes, oidcRes] = await Promise.all([
        apiGet(`/v1/live/iam/users${q ? `?search=${encodeURIComponent(q)}` : ""}`),
        apiGet("/v1/live/iam/groups"),
        apiGet("/v1/live/iam/oidc-status").catch(() => ({ available: false, keys: [] })),
      ]);
      const users = uRes.users || [];
      cachedGroups = gRes.groups || [];
      const enabledCount = users.filter((u) => u.enabled).length;
      const totpCount = users.filter((u) => u.totp).length;
      const mfaPct = users.length ? Math.round((totpCount / users.length) * 100) : 100;
      const privNoMfa = users.filter((u) => u.enabled && !u.totp && (u.groups || []).some((g) => /admin|ops|owner/i.test(g.name || "")));

      slot.textContent = "";
      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Realm", uRes.realm || "—", "Keycloak OIDC"),
        kpiCard("Users", String(users.length), `${enabledCount} enabled`),
        kpiCard("MFA / TOTP Coverage", `${totpCount}/${users.length} (${mfaPct}%)`, privNoMfa.length ? `${privNoMfa.length} privileged lacking TOTP` : "All privileged accounts protected"),
        kpiCard("Groups", String(cachedGroups.length), "Service & role access"),
      ));

      if (privNoMfa.length) {
        slot.appendChild(el("div", { class: "callout warn", style: "margin-bottom:14px;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap" },
          el("span", { text: `IAM Access Review Alert: ${privNoMfa.length} enabled privileged user(s) lack TOTP MFA (${privNoMfa.map((u) => u.username).join(", ")}).` }),
          el("button", {
            class: "btn btn-sm btn-primary",
            type: "button",
            text: "Enforce TOTP on Flagged",
            onclick: async () => {
              try {
                for (const pu of privNoMfa) {
                  await apiRequest("POST", `/v1/live/iam/users/${encodeURIComponent(pu.id)}/actions`, { actions: ["CONFIGURE_TOTP"] });
                }
                toast(`Set CONFIGURE_TOTP required action on ${privNoMfa.length} account(s)`, "ok");
                loadIam();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ));
      }

      const grpFilter = el("select", { style: "max-width:170px" },
        el("option", { value: "", text: "All groups" }),
        ...cachedGroups.map((g) => el("option", { value: g.name, text: `${g.name} (${g.memberCount})` })),
      );
      const mfaFilter = el("select", { style: "max-width:150px" },
        el("option", { value: "", text: "All MFA states" }),
        el("option", { value: "totp", text: "TOTP Active" }),
        el("option", { value: "none", text: "Missing TOTP" }),
      );
      const usersTableSlot = el("div");
      function renderUsersTable() {
        const gf = grpFilter.value;
        const mf = mfaFilter.value;
        const filtered = users.filter((u) => {
          if (gf && !(u.groups || []).some((g) => g.name === gf)) return false;
          if (mf === "totp" && !u.totp) return false;
          if (mf === "none" && u.totp) return false;
          return true;
        });
        usersTableSlot.textContent = "";
        usersTableSlot.appendChild(filtered.length ? buildTable(
          ["User", "Name", "Status", "MFA / Actions", "Groups", "Operations"],
          filtered.map((u) => [
            el("div", null, el("strong", { text: u.username }), el("div", { class: "card-sub", text: u.email || "—" })),
            `${u.firstName || ""} ${u.lastName || ""}`.trim() || "—",
            el("span", { class: `pill ${u.enabled ? "pill-ok" : "pill-err"}`, text: u.enabled ? "Enabled" : "Disabled" }),
            el("div", null,
              el("span", { class: `pill ${u.totp ? "pill-ok" : "pill-warn"}`, text: u.totp ? "TOTP Active" : "No TOTP" }),
              (u.requiredActions || []).length ? el("div", { class: "card-sub", text: `Pending: ${u.requiredActions.join(", ")}` }) : null,
            ),
            el("div", { style: "display:flex;flex-wrap:wrap;gap:4px" },
              ...(u.groups || []).map((g) => el("span", { class: "pill pill-info", text: g.name })),
              !(u.groups || []).length ? el("span", { class: "card-sub", text: "none" }) : null,
            ),
            el("div", { class: "page-actions" },
              el("button", { class: "btn btn-sm", type: "button", text: "Groups", onclick: () => openGroupEditor(u) }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Sessions",
                onclick: async () => {
                  const sSlot = el("div", { text: t("loading") });
                  openModal(`Active SSO Sessions — ${u.username}`, sSlot, [
                    el("button", {
                      class: "btn btn-sm btn-danger",
                      type: "button",
                      text: "Force Sign-Out All Sessions",
                      onclick: async () => {
                        try {
                          await apiRequest("POST", `/v1/live/iam/users/${encodeURIComponent(u.id)}/logout`, {});
                          closeModal();
                          toast(`Revoked all active SSO sessions for ${u.username}`, "warn");
                        } catch (e) { toast(e.message, "err"); }
                      },
                    }),
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const sr = await apiGet(`/v1/live/iam/users/${encodeURIComponent(u.id)}/sessions`);
                    const slist = sr.sessions || [];
                    sSlot.textContent = "";
                    sSlot.appendChild(slist.length ? buildTable(["IP Address", "Clients", "Started", "Last Access"], slist.map((s) => [
                      el("span", { class: "mono", text: s.ipAddress || "—" }),
                      (s.clients || []).join(", ") || "—",
                      s.startTimestamp ? formatDate(new Date(s.startTimestamp * 1000).toISOString()) : "—",
                      s.lastAccessTimestamp ? formatDate(new Date(s.lastAccessTimestamp * 1000).toISOString()) : "—",
                    ])) : el("div", { class: "callout info", text: `No active SSO sessions currently open for ${u.username}.` }));
                  } catch (e) { sSlot.textContent = ""; sSlot.appendChild(renderActionableError(e)); }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Reset PW/MFA",
                onclick: async () => {
                  try {
                    const r = await apiRequest("POST", `/v1/live/iam/users/${encodeURIComponent(u.id)}/actions`, { actions: ["UPDATE_PASSWORD", "CONFIGURE_TOTP"] });
                    toast(r.emailSent ? `Sent reset email to ${u.username}` : `Set required actions for ${u.username}`, "ok");
                    loadIam();
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
              el("button", {
                class: `btn btn-sm ${u.enabled ? "btn-danger" : "btn-primary"}`,
                type: "button",
                text: u.enabled ? "Disable" : "Enable",
                onclick: async () => {
                  try {
                    await apiRequest("POST", `/v1/live/iam/users/${encodeURIComponent(u.id)}/enabled`, { enabled: !u.enabled });
                    toast(`${u.enabled ? "Disabled" : "Enabled"} ${u.username}`, u.enabled ? "warn" : "ok");
                    loadIam();
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
            ),
          ]),
        ) : el("div", { class: "card-sub", text: "No matching Keycloak users found." }));
      }
      grpFilter.addEventListener("change", renderUsersTable);
      mfaFilter.addEventListener("change", renderUsersTable);
      renderUsersTable();

      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Keycloak Users (${users.length})` }),
            el("div", { class: "card-sub", text: "Least-privilege client cloud-control-plane-iam (manage-users, view-users, query-groups only)." }),
          ),
          el("div", { class: "check-row", style: "flex-wrap:wrap" },
            grpFilter,
            mfaFilter,
            searchIn,
            el("button", { class: "btn btn-sm", type: "button", text: "Search", onclick: loadIam }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "IAM Security Audit",
              onclick: async () => {
                const aSlot = el("div", { class: "card-sub", text: "Auditing live Keycloak realm MFA, privileged admins, email verification, and OIDC posture…" });
                openModal("Live Keycloak IAM Security Posture Audit", aSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/iam/security-audit");
                  aSlot.textContent = "";
                  if (!res || !res.available) {
                    aSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "IAM security audit unavailable." }));
                    return;
                  }
                  const sm = res.summary || {};
                  const findings = res.findings || [];
                  aSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("IAM Security Score", `${res.score ?? 0} / 100`, `${sm.findingsCount || 0} finding(s)`),
                    kpiCard("MFA Coverage", `${sm.mfaCoveragePct ?? 0}%`, `${sm.enabledUsers || 0} enabled users`),
                    kpiCard("Privileged Admins", String(sm.privilegedAdmins || 0), `${sm.privilegedAdminsWithoutMfa || 0} without TOTP`),
                  ));
                  if (findings.length) {
                    aSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                      el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Export CSV",
                        onclick: () => downloadCsv("swirl-iam-security-audit.csv", ["Severity", "Control", "Detail", "Remediation"], findings.map((f) => [f.severity, f.control, f.detail, f.remediation])),
                      }),
                    ));
                    aSlot.appendChild(buildTable(["Severity", "Control", "Finding", "Remediation"], findings.map((f) => [
                      el("span", { class: `pill ${f.severity === "critical" ? "pill-err" : (f.severity === "warning" ? "pill-warn" : "pill-info")}`, text: f.severity }),
                      el("strong", { class: "mono", style: "font-size:12px", text: f.control }),
                      f.detail,
                      el("span", { style: "font-size:12px;color:var(--muted)", text: f.remediation }),
                    ])));
                  } else {
                    aSlot.appendChild(el("div", { class: "callout ok", text: "100/100 — All enabled accounts and privileged admins enforce TOTP MFA, verified emails, and clean offboarding." }));
                  }
                } catch (e) {
                  aSlot.textContent = "";
                  aSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv(
                "swirl-live-iam-users.csv",
                ["Username", "Email", "Name", "Enabled", "TOTP", "RequiredActions", "Groups"],
                users.map((u) => [
                  u.username, u.email || "", `${u.firstName || ""} ${u.lastName || ""}`.trim(),
                  u.enabled ? "yes" : "no", u.totp ? "yes" : "no",
                  (u.requiredActions || []).join(";"), (u.groups || []).map((g) => g.name).join(";"),
                ]),
              ),
            }),
          ),
        ),
        usersTableSlot,
      ));

      const sessCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
      slot.appendChild(sessCard);
      apiGet("/v1/live/iam/sessions/summary").then((ss) => {
        if (!ss || !ss.available) return;
        const sm = ss.summary || {};
        const list = ss.sessions || [];
        sessCard.style.display = "";
        sessCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Active Keycloak SSO Sessions (${sm.activeSessionsTotal || 0} sessions · ${sm.usersOnline || 0} users online)` }),
            el("div", { class: "card-sub", text: `${sm.uniqueIps || 0} unique source IP(s) across realm OIDC clients — click Revoke to terminate all sessions for a user immediately.` }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-live-sso-sessions.csv", ["Username", "Email", "IPAddress", "Clients", "Started", "LastAccess"], list.map((s) => [s.username, s.email, s.ipAddress, (s.clients || []).join(";"), s.startTimestamp || "", s.lastAccessTimestamp || ""])),
          }),
        ));
        sessCard.appendChild(list.length ? buildTable(["User", "Source IP", "OIDC Clients", "Last Access", "Action"], list.slice(0, 30).map((s) => [
          el("div", null, el("strong", { text: s.username }), el("div", { class: "card-sub", text: s.email || "—" })),
          el("span", { class: "mono", text: s.ipAddress || "—" }),
          (s.clients || []).join(", ") || "—",
          s.lastAccessTimestamp ? formatDate(new Date(s.lastAccessTimestamp * 1000).toISOString()) : "—",
          el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: "Revoke All",
            onclick: async () => {
              try {
                await apiRequest("POST", `/v1/live/iam/users/${encodeURIComponent(s.userId)}/logout`, {});
                toast(`Revoked active SSO sessions for ${s.username}`, "warn");
                loadIam();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ])) : el("div", { class: "card-sub", text: "No active Keycloak SSO sessions open right now." }));
      }).catch(() => {});

      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Realm Groups & Service Access (${cachedGroups.length})` }),
          el("span", { class: "pill pill-ok", text: "LIVE KEYCLOAK" }),
        ),
        cachedGroups.length ? buildTable(
          ["Group", "Path", "Members"],
          cachedGroups.map((g) => [el("strong", { text: g.name }), el("span", { class: "mono", text: g.path }), String(g.memberCount)]),
        ) : el("div", { class: "card-sub", text: "No groups found in realm." }),
      ));

      if (oidcRes && oidcRes.available) {
        const jwks = oidcRes.keys || [];
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `OIDC Discovery & Active JWKS Keys (${jwks.length})` }),
              el("div", { class: "card-sub mono", text: oidcRes.issuer || `Realm: ${oidcRes.realm}` }),
            ),
            el("span", { class: "pill pill-info", text: `${oidcRes.signingKeyCount || 0} signing key(s)` }),
          ),
          jwks.length ? buildTable(["Key ID (kid)", "Use", "Algorithm", "Key Type"], jwks.map((k) => [
            el("span", { class: "mono", text: k.kid }),
            el("span", { class: `pill ${k.use === "sig" ? "pill-ok" : "pill-muted"}`, text: k.use || "—" }),
            el("strong", { class: "mono", text: k.alg || "—" }),
            k.kty || "—",
          ])) : el("div", { class: "card-sub", text: "No public JWKS keys returned." }),
        ));
      }
    } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
  }
  loadIam();
}

function openLivePodExecModal(pod) {
  const isProd = pod.namespace === "apps" || pod.namespace === "corp";
  const containers = pod.containers && pod.containers.length ? pod.containers : [""];
  const cSel = el("select", { style: "max-width:180px" }, ...containers.map((c) => el("option", { value: c, text: c || "default" })));
  const cmdIn = el("input", { type: "text", value: "id && uname -a", placeholder: "Diagnostic shell command (<=15s)" });
  const jitIn = el("input", { type: "text", placeholder: "Required for prod (apps/corp): JIT Grant ID from Dev Studio" });
  const outPre = el("pre", { class: "code-box", style: "max-height:360px;overflow:auto", text: "Enter a diagnostic command and click Run Audited Command." });
  const metaSlot = el("div", { class: "card-sub", style: "margin-bottom:8px", text: isProd ? "Production pod: requires an active dual-person JIT break-glass grant (Dev Studio -> Audited Pod Shell / JIT)." : "Non-production pod: every command & output SHA-256 is logged in audit_events." });
  const runBtn = el("button", {
    class: "btn btn-sm btn-primary",
    type: "button",
    text: "Run Audited Command",
    onclick: async () => {
      outPre.textContent = "Executing inside container via K8s v5 WebSocket…";
      try {
        const res = await apiRequest("POST", `/v1/live/pods/${encodeURIComponent(pod.namespace)}/${encodeURIComponent(pod.name)}/exec`, {
          container: cSel.value || null,
          command: cmdIn.value.trim(),
          jit_grant_id: jitIn.value.trim() || null,
        });
        metaSlot.textContent = `Exit code: ${res.exitCode} · Output SHA-256: ${res.outputSha256} · Audited at ${formatDate(res.executedAt)}`;
        outPre.textContent = [res.stdout, res.stderr ? `\n--- STDERR ---\n${res.stderr}` : ""].join("").trim() || "(no output)";
        toast(`Executed audited command (exit ${res.exitCode})`, res.exitCode === 0 ? "ok" : "warn");
      } catch (e) {
        outPre.textContent = `Error: ${e.message}`;
        toast(e.message, "err");
      }
    },
  });
  const execPresets = [
    ["Identity & Kernel", "id && uname -a"],
    ["Processes", "ps aux 2>/dev/null || ps -ef"],
    ["Disk Usage", "df -h"],
    ["DNS Config", "cat /etc/resolv.conf"],
    ["Env Keys Only", "env | cut -d= -f1 | sort"],
    ["Open Ports", "ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null || cat /proc/net/tcp"],
  ];
  const presetBar = el("div", { class: "filter-pills", style: "margin-bottom:10px" },
    ...execPresets.map(([lbl, cmd]) => el("button", {
      class: "filter-pill",
      type: "button",
      text: lbl,
      onclick: () => { cmdIn.value = cmd; cmdIn.focus(); },
    })),
  );
  openModal(`Audited Container Exec — ${pod.namespace}/${pod.name}`, el("div", null,
    metaSlot,
    presetBar,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Container" }), cSel),
      el("div", { class: "field" }, el("label", { text: "Shell Command" }), cmdIn),
    ),
    isProd ? el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "Prod JIT Grant ID (Dual-Person Approved)" }), jitIn) : null,
    outPre,
  ), [
    runBtn,
    el("button", { class: "btn btn-sm", type: "button", text: "Copy Output", onclick: () => copyText(outPre.textContent || "") }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
}

function openLiveRolloutWatchModal(namespace, deployment) {
  const bodySlot = el("div", { class: "card-sub", text: `Inspecting rollout status for ${namespace}/${deployment}…` });
  let pollTimer = null;
  function stopPoll() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }
  async function refreshRollout() {
    try {
      const r = await apiGet(`/v1/live/workloads/${encodeURIComponent(namespace)}/${encodeURIComponent(deployment)}/rollout`);
      bodySlot.textContent = "";
      const stCls = r.state === "complete" ? "pill-ok" : (r.state === "degraded" ? "pill-err" : (r.state === "scaled-to-zero" ? "pill-muted" : "pill-info"));
      const pct = r.replicas > 0 ? Math.min(100, Math.round((r.readyReplicas / r.replicas) * 100)) : 100;
      bodySlot.appendChild(el("div", { style: "display:flex;justify-content:space-between;align-items:center;margin-bottom:10px" },
        el("span", { class: `pill ${stCls}`, text: `Rollout: ${(r.state || "unknown").toUpperCase()}` }),
        el("span", { class: "mono card-sub", text: `Gen ${r.observedGeneration}/${r.generation} · Checked ${formatDate(r.checkedAt)}` }),
      ));
      bodySlot.appendChild(el("div", { style: "height:8px;border-radius:4px;background:var(--border);overflow:hidden;margin-bottom:12px" },
        el("div", { style: `height:100%;width:${pct}%;background:${r.state === "complete" ? "#16a34a" : (r.state === "degraded" ? "#ef4444" : "#e8650f")}` }),
      ));
      bodySlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard("Desired / Updated", `${r.updatedReplicas} / ${r.replicas}`, "Updated replica template"),
        kpiCard("Ready / Available", `${r.readyReplicas} / ${r.availableReplicas}`, `${r.unavailableReplicas || 0} unavailable`),
        kpiCard("Backing Pods", String((r.pods || []).length), "Live pod instances"),
      ));
      if ((r.conditions || []).length) {
        bodySlot.appendChild(el("div", { style: "margin-bottom:12px" },
          buildTable(["Condition", "Status", "Reason", "Message"], r.conditions.map((c) => [
            el("strong", { text: c.type }),
            el("span", { class: `pill ${c.status === "True" ? "pill-ok" : "pill-warn"}`, text: c.status }),
            el("span", { class: "mono", text: c.reason || "—" }),
            c.message || "—",
          ])),
        ));
      }
      if ((r.pods || []).length) {
        bodySlot.appendChild(buildTable(["Pod", "Phase", "Ready", "Restarts", "Actions"], r.pods.map((p) => {
          const pRef = { namespace, name: p.name, containers: [] };
          return [
            el("span", { class: "mono", text: p.name }),
            el("span", { class: `pill ${p.phase === "Running" ? "pill-ok" : "pill-warn"}`, text: p.phase }),
            el("span", { class: `pill ${p.ready ? "pill-ok" : "pill-warn"}`, text: p.ready ? "Ready" : "NotReady" }),
            String(p.restarts || 0),
            el("div", { class: "page-actions" },
              el("button", { class: "btn btn-sm", type: "button", text: "Logs", onclick: () => { stopPoll(); openLivePodLogsModal(pRef); } }),
              el("button", { class: "btn btn-sm", type: "button", text: "Charts", onclick: () => { stopPoll(); openLivePodDetailModal(pRef); } }),
            ),
          ];
        })));
      }
      if (r.state === "complete" || r.state === "scaled-to-zero") stopPoll();
    } catch (e) {
      stopPoll();
      bodySlot.textContent = "";
      bodySlot.appendChild(renderActionableError(e));
    }
  }
  openModal(`Live Rollout Tracker — ${namespace}/${deployment}`, bodySlot, [
    el("button", { class: "btn btn-sm", type: "button", text: "Refresh Now", onclick: () => refreshRollout() }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Revision History",
      onclick: async () => {
        stopPoll();
        const hSlot = el("div", { class: "card-sub", text: `Loading ReplicaSet revision history for ${namespace}/${deployment}…` });
        openModal(`Deployment Revision History — ${namespace}/${deployment}`, hSlot, [
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        try {
          const hist = await apiGet(`/v1/live/workloads/${encodeURIComponent(namespace)}/${encodeURIComponent(deployment)}/history`);
          const revs = hist.revisions || [];
          const canRollbackNonProd = (namespace === "apps-int" || namespace === "apps-uat");
          hSlot.textContent = "";
          hSlot.appendChild(revs.length ? buildTable(["Rev", "ReplicaSet", "State", "Images", "Created", "Action"], revs.map((r) => [
            el("strong", { class: "mono", text: `#${r.revision}` }),
            el("span", { class: "mono", style: "font-size:11px", text: r.replicaSet }),
            el("span", { class: `pill ${r.active ? "pill-ok" : "pill-muted"}`, text: r.active ? `Active (${r.readyReplicas}/${r.replicas})` : "Retired" }),
            el("span", { class: "mono", style: "font-size:11px;word-break:break-word", text: (r.images || []).join(" · ") }),
            formatDate(r.createdAt),
            (!r.active && canRollbackNonProd) ? el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Roll Back Here",
              onclick: async () => {
                try {
                  await apiRequest("POST", `/live/workloads/${encodeURIComponent(namespace)}/${encodeURIComponent(deployment)}/rollback`, { revision: r.revision });
                  toast(`Rolled back ${namespace}/${deployment} to revision #${r.revision}`, "warn");
                  closeModal();
                  openLiveRolloutWatchModal(namespace, deployment);
                } catch (err) { toast(err.message, "err"); }
              },
            }) : (r.active ? el("span", { class: "pill pill-ok", text: "Current" }) : el("span", { class: "card-sub", text: "GitOps only" })),
          ])) : el("div", { class: "card-sub", text: "No ReplicaSet revisions found." }));
        } catch (e) {
          hSlot.textContent = "";
          hSlot.appendChild(el("div", { class: "callout err", text: e.message || "Failed to load revision history" }));
        }
      },
    }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Env Keys & Diff",
      onclick: () => {
        stopPoll();
        openLiveDeploymentEnvKeysModal(namespace, deployment);
      },
    }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: () => { stopPoll(); closeModal(); } }),
  ]);
  refreshRollout();
  pollTimer = setInterval(refreshRollout, 2500);
}

function openLiveDeploymentEnvKeysModal(namespace, deployment) {
  const cmpSel = el("select", { style: "max-width:200px" },
    el("option", { value: "", text: "No cross-env comparison" }),
    ...["apps", "apps-uat", "apps-int", "corp", "infra"].filter((n) => n !== namespace).map((n) => el("option", { value: n, text: `Compare vs ${n}` })),
  );
  const holder = el("div", { class: "card-sub", text: `Inspecting zero-secret env keys for ${namespace}/${deployment}…` });
  async function loadKeys() {
    holder.textContent = "Inspecting environment key metadata (zero secret or literal values exposed)…";
    try {
      const qs = cmpSel.value ? `?compareNamespace=${encodeURIComponent(cmpSel.value)}` : "";
      const res = await apiGet(`/v1/live/workloads/${encodeURIComponent(namespace)}/${encodeURIComponent(deployment)}/env-keys${qs}`);
      const sm = res.summary || {};
      holder.textContent = "";
      holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard("Total Env Keys", String(sm.totalKeys || 0), `${sm.containers || 0} container(s) · values redacted`),
        kpiCard("Secret Refs", String(sm.secretKeyRefs || 0), `envFrom blocks: ${sm.envFromCount || 0}`),
        kpiCard("ConfigMap Refs", String(sm.configMapKeyRefs || 0), `Literal keys: ${sm.literalKeys || 0}`),
      ));
      if (res.diff) {
        const df = res.diff;
        if (!df.found) {
          holder.appendChild(el("div", { class: "callout warn", style: "margin-bottom:12px", text: `Deployment "${deployment}" not found in ${df.compareNamespace} (${df.error || "missing"}).` }));
        } else if (df.inParity) {
          holder.appendChild(el("div", { class: "callout ok", style: "margin-bottom:12px", text: `100% Env Key Parity between ${namespace}/${deployment} and ${df.compareNamespace}/${deployment}!` }));
        } else {
          holder.appendChild(el("div", { class: "callout warn", style: "margin-bottom:12px" },
            el("strong", { text: `Env Key Drift vs ${df.compareNamespace}: ` }),
            el("span", { text: `Only in ${namespace}: ${(df.onlyInPrimary || []).length} · Only in ${df.compareNamespace}: ${(df.onlyInCompare || []).length} · Source changed: ${(df.sourceChanged || []).length}` }),
          ));
          const driftRows = [
            ...(df.onlyInPrimary || []).map((k) => [el("span", { class: "mono", text: k }), el("span", { class: "pill pill-warn", text: `Only in ${namespace}` })]),
            ...(df.onlyInCompare || []).map((k) => [el("span", { class: "mono", text: k }), el("span", { class: "pill pill-err", text: `Missing (only in ${df.compareNamespace})` })]),
            ...(df.sourceChanged || []).map((s) => [el("span", { class: "mono", text: s.key }), el("span", { class: "pill pill-warn", text: `${s.primarySource} -> ${s.compareSource}` })]),
          ];
          if (driftRows.length) holder.appendChild(el("div", { style: "margin-bottom:12px" }, buildTable(["Container:Key", "Cross-Env Drift"], driftRows)));
        }
      }
      for (const c of (res.containers || [])) {
        holder.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:8px 0 4px", text: `${c.initContainer ? "initContainer" : "container"}: ${c.container} (${c.envCount} keys)` }));
        if ((c.envFrom || []).length) {
          holder.appendChild(el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px" },
            ...c.envFrom.map((ef) => el("span", { class: "pill pill-muted mono", text: `${ef.source}:${ef.refName}` })),
          ));
        }
        if ((c.keys || []).length) {
          holder.appendChild(buildTable(["Key Name", "Source", "Reference"], c.keys.map((k) => [
            el("strong", { class: "mono", style: "font-size:12px", text: k.name }),
            el("span", { class: `pill ${k.source === "secretKeyRef" ? "pill-ok" : (k.source === "configMapKeyRef" ? "pill-muted" : "pill-warn")}`, text: k.source }),
            el("span", { class: "mono", style: "font-size:11px", text: k.refName ? `${k.refName}${k.refKey ? `/${k.refKey}` : ""}` : (k.refKey || "(redacted)") }),
          ])));
        }
      }
    } catch (e) {
      holder.textContent = "";
      holder.appendChild(renderActionableError(e));
    }
  }
  cmpSel.addEventListener("change", loadKeys);
  openModal(`Zero-Secret Env Keys — ${namespace}/${deployment}`, el("div", {},
    el("div", { style: "display:flex;gap:8px;align-items:center;margin-bottom:10px" },
      el("span", { class: "card-sub", text: "Cross-env parity:" }),
      cmpSel,
    ),
    holder,
  ), [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  loadKeys();
}

async function openLonghornRecurringJobsModal() {
  const slot = el("div", { class: "card-sub", text: "Loading Longhorn RecurringJob schedules and volume backup coverage…" });
  openModal("Longhorn Recurring Jobs & Backup Policy Coverage", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/storage/recurring-jobs");
    const sm = res.summary || {};
    const jobs = res.jobs || [];
    const uncov = res.uncoveredVolumes || [];
    slot.textContent = "";
    if (!res.available) {
      slot.appendChild(el("div", { class: "callout warn", text: res.error || "Longhorn RecurringJobs not readable." }));
      return;
    }
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Recurring Jobs", String(sm.totalJobs || 0), `${sm.backupJobs || 0} backup · ${sm.snapshotJobs || 0} snap · ${sm.trimJobs || 0} trim`),
      kpiCard("Backup Policy Coverage", `${sm.coveragePct ?? 0}%`, `${sm.backupCoveredVolumes || 0} / ${sm.totalVolumes || 0} volumes covered`),
      kpiCard("Uncovered Volumes", String(sm.uncoveredVolumes || 0), sm.uncoveredVolumes ? "No matching backup job" : "All volumes protected"),
    ));
    slot.appendChild(jobs.length ? buildTable(["Job Name", "Task", "Cron", "Retain", "Groups", "Matched Vols"], jobs.map((j) => [
      el("strong", { class: "mono", text: j.name }),
      el("span", { class: `pill ${j.task.includes("backup") ? "pill-ok" : "pill-muted"}`, text: j.task }),
      el("span", { class: "mono", text: j.cron }),
      String(j.retain),
      el("span", { class: "mono", style: "font-size:11px", text: (j.groups || []).join(", ") || "—" }),
      String(j.matchedVolumes),
    ])) : el("div", { class: "callout warn", text: "No Longhorn RecurringJob policies configured." }));
    if (uncov.length) {
      slot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:12px 0 6px", text: `Volumes Without Matching Backup RecurringJob (${uncov.length})` }));
      slot.appendChild(buildTable(["PVC / Volume", "State", "Size GiB", "Groups"], uncov.map((u) => [
        el("strong", { class: "mono", style: "font-size:12px", text: u.pvc }),
        u.state,
        String(u.sizeGiB),
        el("span", { class: "mono", style: "font-size:11px", text: (u.groups || []).join(", ") || "none" }),
      ])));
    }
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPodVolumeMountsModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing live Pod volume mounts across readable namespaces…" });
  openModal("Kubernetes Pod Volume & Mount Topology Auditor", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/storage/mounts");
    const sm = res.summary || {};
    const risks = res.riskFindings || [];
    const mounts = res.mounts || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Total Live Mounts", String(sm.totalMounts || 0), `PVC ${sm.pvcMounts || 0} · CM ${sm.configMapMounts || 0} · Secret ${sm.secretMounts || 0}`),
      kpiCard("Writable HostPath", String(sm.writableHostPathCount || 0), `${sm.hostPathMounts || 0} total hostPath mount(s)`),
      kpiCard("Unbounded EmptyDir", String(sm.unboundedEmptyDirCount || 0), `${sm.emptyDirMounts || 0} total emptyDir mount(s)`),
    ));
    const displayRows = risks.length ? risks : mounts.slice(0, 40);
    slot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: risks.length ? `Risk Findings (${risks.length} writable hostPath / unbounded emptyDir)` : `Top Live Volume Mounts (${mounts.length} total)` }));
    slot.appendChild(buildTable(["Namespace / Pod", "Type", "Source", "Mount Path", "RO", "Risk"], displayRows.slice(0, 40).map((m) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${m.namespace}/${m.pod}` }),
      el("span", { class: "pill pill-muted", text: m.type }),
      el("span", { class: "mono", style: "font-size:11px", text: m.source }),
      el("span", { class: "mono", style: "font-size:11px", text: m.mountPath }),
      m.readOnly ? "RO" : "RW",
      el("span", { class: `pill ${m.risk === "ok" ? "pill-ok" : (m.risk === "writable-hostpath" ? "pill-err" : "pill-warn")}`, text: m.risk }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

function openProbeHistoryModal(targetUrl) {
  let win = "24h";
  const holder = el("div", { class: "card-sub", text: `Loading ${win} synthetic latency & uptime trend for ${targetUrl}…` });
  const winBar = el("div", { class: "filter-pills", style: "margin-bottom:10px" });
  async function loadHist() {
    winBar.textContent = "";
    for (const opt of ["6h", "24h", "7d"]) {
      winBar.appendChild(el("button", {
        class: `filter-pill${win === opt ? " active" : ""}`,
        type: "button",
        text: opt,
        onclick: () => { win = opt; loadHist(); },
      }));
    }
    holder.textContent = `Querying Prometheus ${win} probe history…`;
    try {
      const res = await apiGet(`/v1/live/probes/history?target=${encodeURIComponent(targetUrl)}&window=${encodeURIComponent(win)}`);
      const sm = res.summary || {};
      const pts = res.points || [];
      holder.textContent = "";
      holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard(`${win} Uptime`, `${sm.uptimePct ?? 100}%`, `${sm.outagesCount || 0} outage sample(s)`),
        kpiCard("Avg / P95 Latency", sm.avgLatencyMs != null ? `${sm.avgLatencyMs} ms` : "—", `P95: ${sm.p95LatencyMs ?? "—"} ms`),
        kpiCard("Peak Latency", sm.maxLatencyMs != null ? `${sm.maxLatencyMs} ms` : "—", `${sm.samples || 0} sample(s)`),
      ));
      const vals = pts.filter((p) => p.latencyMs != null);
      if (vals.length >= 2) {
        const w = 620, h = 130, pad = 16;
        const maxV = Math.max(...vals.map((p) => p.latencyMs), 10);
        const minV = Math.min(...vals.map((p) => p.latencyMs), 0);
        const span = Math.max(maxV - minV, 1);
        const coords = vals.map((p, i) => {
          const x = pad + (i / (vals.length - 1)) * (w - pad * 2);
          const y = h - pad - ((p.latencyMs - minV) / span) * (h - pad * 2);
          return `${x.toFixed(1)},${y.toFixed(1)}`;
        }).join(" ");
        const area = `${pad},${h - pad} ${coords} ${w - pad},${h - pad}`;
        const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, style: "width:100%;height:140px;display:block;border:1px solid var(--border);border-radius:8px;background:var(--surface-2)", role: "img", "aria-label": `${targetUrl} latency trend` });
        svg.appendChild(svgEl("polygon", { points: area, fill: "#6a33a6", "fill-opacity": "0.18" }));
        svg.appendChild(svgEl("polyline", { points: coords, fill: "none", stroke: "#e8650f", "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
        holder.appendChild(svg);
      } else {
        holder.appendChild(el("div", { class: "callout info", text: "Insufficient time-series samples yet for this window." }));
      }
    } catch (e) {
      holder.textContent = "";
      holder.appendChild(renderActionableError(e));
    }
  }
  openModal(`Synthetic Probe Trend — ${targetUrl}`, el("div", {}, winBar, holder), [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  loadHist();
}

function openClusterChangesModal() {
  let hrs = 24;
  const holder = el("div", { class: "card-sub", text: "Scanning recent Argo CD syncs, ReplicaSet rollouts, and Warning events…" });
  const winBar = el("div", { class: "filter-pills", style: "margin-bottom:10px" });
  async function loadChanges() {
    winBar.textContent = "";
    for (const hOpt of [6, 24, 72]) {
      winBar.appendChild(el("button", {
        class: `filter-pill${hrs === hOpt ? " active" : ""}`,
        type: "button",
        text: `Last ${hOpt}h`,
        onclick: () => { hrs = hOpt; loadChanges(); },
      }));
    }
    holder.textContent = `Scanning cluster changes in the last ${hrs}h…`;
    try {
      const res = await apiGet(`/v1/live/workloads/changes?hours=${hrs}`);
      const sm = res.summary || {};
      const rows = res.changes || [];
      holder.textContent = "";
      holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard("Total Changes", String(sm.totalChanges || 0), `Window: ${res.hours || hrs}h`),
        kpiCard("Argo CD Syncs", String(sm.argocdSyncs || 0), `ReplicaSet rollouts: ${sm.replicaSetRollouts || 0}`),
        kpiCard("Warning Events", String(sm.warningEvents || 0), sm.warningEvents ? "Inspect below" : "Quiet cluster"),
      ));
      holder.appendChild(rows.length ? buildTable(["Timestamp", "Type", "Namespace / Resource", "Detail"], rows.slice(0, 60).map((c) => [
        formatDate(c.timestamp),
        el("span", { class: `pill ${c.severity === "warning" ? "pill-warn" : "pill-muted"}`, text: c.category }),
        el("strong", { class: "mono", style: "font-size:12px", text: `${c.namespace}/${c.resource}` }),
        el("span", { style: "font-size:12px", text: c.detail }),
      ])) : el("div", { class: "callout ok", text: `No deployments, Argo CD syncs, or Warning events recorded in the last ${hrs}h.` }));
    } catch (e) {
      holder.textContent = "";
      holder.appendChild(renderActionableError(e));
    }
  }
  openModal("What Changed Recently? — SRE Cluster Change Timeline", el("div", {}, winBar, holder), [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  loadChanges();
}

async function openClusterDensityModal() {
  const slot = el("div", { class: "card-sub", text: "Computing live CPU, RAM, Pod, and PVC density across every namespace…" });
  openModal("Live Multi-Namespace Resource Density & Cluster Share Matrix", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/cluster/density");
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Namespaces", String(sm.namespacesCount || 0), `${sm.totalPods || 0} pods · ${sm.totalPvcs || 0} PVCs`),
      kpiCard("Live Cluster RAM", `${sm.totalMemoryGiB ?? 0} GiB`, "Sum of running working sets"),
      kpiCard("Live Cluster CPU", `${sm.totalCpuCores ?? 0} cores`, "5m live rate"),
    ));
    slot.appendChild(buildTable(["Namespace", "RAM GiB (Share)", "CPU Cores (Share)", "Pods", "Deploy / STS", "PVCs", "Ingresses"], rows.map((n) => [
      el("strong", { class: "mono", text: n.namespace }),
      `${n.memoryGiB} GiB (${n.memorySharePct}%)`,
      `${n.cpuCores}c (${n.cpuSharePct}%)`,
      String(n.pods),
      `${n.deployments} / ${n.statefulSets}`,
      String(n.pvcs),
      String(n.ingresses),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openTerminationReasonsModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning live container termination exit codes and active Waiting/CrashLoop states…" });
  openModal("Container Termination & Exit-Code Forensics", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/termination-reasons");
    const sm = res.summary || {};
    const rows = res.findings || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Findings", String(sm.findingsTotal || 0), `${sm.distinctExitCodes || 0} distinct exit code(s)`),
      kpiCard("OOMKills (137)", String(sm.oomKills || 0), sm.oomKills ? "Inspect memory limits" : "Zero OOMKills"),
      kpiCard("Active Waiting Errors", String(sm.activeWaitingErrors || 0), "CrashLoop / ImagePull / ConfigErr"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Pod", "Container", "Reason / Code", "Restarts", "Remediation Hint"], rows.slice(0, 50).map((f) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${f.namespace}/${f.pod}` }),
      el("span", { class: "mono", style: "font-size:11px", text: f.container }),
      el("span", { class: `pill ${f.state === "waiting" || f.exitCode === 137 ? "pill-err" : "pill-warn"}`, text: `${f.reason}${f.exitCode != null ? ` (${f.exitCode})` : ""}` }),
      String(f.restartCount),
      el("span", { style: "font-size:12px", text: f.hint }),
    ])) : el("div", { class: "callout ok", text: "Clean fleet! Zero container crash terminations or Waiting errors detected." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openRoutingOrphansModal() {
  const slot = el("div", { class: "card-sub", text: "Cross-checking all Ingress backends against live Services and Endpoints…" });
  openModal("Live Ingress & Service Orphan / Dead-Route Detector", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/routing/orphans");
    const sm = res.summary || {};
    const broken = res.brokenIngresses || [];
    const empty = res.emptyServices || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Routing Integrity", `${sm.routingIntegrityPct ?? 100}%`, `${sm.totalIngressBackends || 0} Ingress backend(s)`),
      kpiCard("Broken Ingress Routes", String(sm.brokenIngressBackends || 0), sm.brokenIngressBackends ? "503 risk" : "All routes backed"),
      kpiCard("Zero-Endpoint Services", String(sm.emptyServices || 0), `${sm.totalServices || 0} Services checked`),
    ));
    if (broken.length) {
      slot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: `Broken Ingress Backends (${broken.length})` }));
      slot.appendChild(buildTable(["Namespace / Ingress", "Host / Path", "Service", "Issue"], broken.map((b) => [
        el("strong", { class: "mono", style: "font-size:11px", text: `${b.namespace}/${b.ingress}` }),
        el("span", { class: "mono", style: "font-size:11px", text: `${b.host}${b.path}` }),
        el("span", { class: "mono", text: b.service }),
        el("span", { class: "pill pill-err", text: b.issue }),
      ])));
    } else {
      slot.appendChild(el("div", { class: "callout ok", style: "margin-bottom:10px", text: `100% Ingress Routing Integrity — all ${sm.totalIngressBackends || 0} Ingress backends point to live Services with Ready endpoints.` }));
    }
    if (empty.length) {
      slot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:10px 0 6px", text: `Zero-Endpoint Services (${empty.length})` }));
      slot.appendChild(buildTable(["Namespace", "Service", "Type", "Issue"], empty.slice(0, 30).map((s) => [
        el("span", { class: "mono", text: s.namespace }),
        el("strong", { class: "mono", text: s.service }),
        s.type,
        s.issue,
      ])));
    }
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openHostKernelModal() {
  const slot = el("div", { class: "card-sub", text: "Querying live bare-metal Linux kernel load, conntrack, file descriptors, TCP sockets, and PSI…" });
  openModal("Bare-Metal Linux Kernel & Socket Saturation Profiler", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/host/kernel");
    const m = res.metrics || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Load (1m / 5m / 15m)", `${m.load1 ?? "—"} / ${m.load5 ?? "—"} / ${m.load15 ?? "—"}`, `${m.cpuCores || 0} cores · ${m.loadPerCore ?? "—"}/core`),
      kpiCard("Conntrack Table", m.conntrackPct != null ? `${m.conntrackPct}%` : "—", `${m.conntrackEntries ?? "—"} / ${m.conntrackLimit ?? "—"}`),
      kpiCard("Open File Descriptors", m.fileFdPct != null ? `${m.fileFdPct}%` : "—", `${m.fileFdAllocated ?? "—"} / ${m.fileFdMax ?? "—"}`),
      kpiCard("TCP Sockets", String(m.tcpEstablished ?? "—"), `TIME_WAIT: ${m.tcpTimeWait ?? "—"}`),
    ));
    slot.appendChild(buildTable(["Kernel Pressure Signal (5m PSI)", "Value", "Assessment"], [
      ["CPU Stall Wait %", m.psiCpuWaitPct != null ? `${m.psiCpuWaitPct}%` : "—", el("span", { class: `pill ${(m.psiCpuWaitPct || 0) > 10 ? "pill-warn" : "pill-ok"}`, text: (m.psiCpuWaitPct || 0) > 10 ? "elevated" : "healthy" })],
      ["Memory Stall Wait %", m.psiMemWaitPct != null ? `${m.psiMemWaitPct}%` : "—", el("span", { class: `pill ${(m.psiMemWaitPct || 0) > 5 ? "pill-warn" : "pill-ok"}`, text: (m.psiMemWaitPct || 0) > 5 ? "elevated" : "healthy" })],
      ["Disk I/O Stall Wait %", m.psiIoWaitPct != null ? `${m.psiIoWaitPct}%` : "—", el("span", { class: `pill ${(m.psiIoWaitPct || 0) > 10 ? "pill-warn" : "pill-ok"}`, text: (m.psiIoWaitPct || 0) > 10 ? "elevated" : "healthy" })],
    ]));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openExecutiveDigestModal() {
  const slot = el("div", { class: "card-sub", text: "Computing SHA-256 Executive Compliance & SRE Certification Digest…" });
  let cachedMd = "";
  openModal("Executive Compliance & SRE Certification Digest (SHA-256)", slot, [
    el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Markdown Brief", onclick: () => { if (cachedMd) copyText(cachedMd, "Executive Certification Markdown"); } }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/compliance/executive-digest");
    cachedMd = res.markdown || "";
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Certification Grade", `${res.grade || "—"} (${res.overallScore ?? 0}/100)`, `SHA-256: ${String(res.integritySha256 || "").slice(0, 14)}…`),
      kpiCard("Passing Pillars", `${(res.pillars || []).filter((p) => p.status === "pass").length} / ${(res.pillars || []).length}`, formatDate(res.checkedAt)),
    ));
    slot.appendChild(buildTable(["Control Pillar", "Live Score", "Status"], (res.pillars || []).map((p) => [
      el("strong", { text: p.pillar }),
      `${p.scorePct}%`,
      el("span", { class: `pill ${p.status === "pass" ? "pill-ok" : "pill-warn"}`, text: p.status.toUpperCase() }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openVaultEsMapModal() {
  const slot = el("div", { class: "card-sub", text: "Mapping Vault KV paths to ExternalSecrets and target Kubernetes Secrets (zero values read)…" });
  openModal("Vault KV -> ExternalSecret Dependency Map", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/vault/externalsecrets/map");
    const sm = res.summary || {};
    const paths = res.byVaultPath || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("ExternalSecrets", `${sm.readyCount || 0} / ${sm.externalSecretsTotal || 0}`, `${sm.notReadyCount || 0} not ready`),
      kpiCard("Unique Vault Paths", String(sm.uniqueVaultPaths || 0), `${sm.sharedVaultPaths || 0} shared across multiple ES`),
      kpiCard("SecretStores", String(sm.secretStoresCount || 0), "Zero secret plaintext read"),
    ));
    slot.appendChild(paths.length ? buildTable(["Vault KV Path", "Consumers", "ExternalSecrets (ns/name)"], paths.slice(0, 60).map((p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: p.vaultPath }),
      el("span", { class: `pill ${p.consumersCount > 1 ? "pill-warn" : "pill-ok"} mono`, text: String(p.consumersCount) }),
      el("span", { class: "mono", style: "font-size:11px;word-break:break-word", text: (p.consumers || []).join(", ") }),
    ])) : el("div", { class: "callout info", text: "No ExternalSecret mappings found." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openStorageClassesModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Kubernetes StorageClasses, reclaim policies, and live PVC allocation…" });
  openModal("Kubernetes StorageClasses & PVC Provisioning Governance", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/storage/classes");
    const sm = res.summary || {};
    const rows = res.storageClasses || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("StorageClasses", String(sm.storageClassesTotal || 0), `${sm.defaultClasses || 0} default · ${sm.expandableClasses || 0} expandable`),
      kpiCard("Allocated PVCs", `${sm.totalAllocatedGiB ?? 0} GiB`, `${sm.deletePolicyInUse || 0} class(es) using Delete reclaim`),
    ));
    slot.appendChild(buildTable(["StorageClass", "Provisioner", "Reclaim", "Binding", "Expand", "PVCs / GiB"], rows.map((r) => [
      el("strong", { class: "mono", text: `${r.name}${r.isDefault ? " (default)" : ""}` }),
      el("span", { class: "mono", style: "font-size:11px", text: r.provisioner }),
      el("span", { class: `pill ${r.reclaimPolicy === "Retain" ? "pill-ok" : "pill-warn"}`, text: r.reclaimPolicy }),
      r.volumeBindingMode,
      r.allowVolumeExpansion ? "Yes" : "No",
      `${r.pvcCount} (${r.allocatedGiB} GiB)`,
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openGitLabBranchesModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing default-branch protection and stale branches (>30d) across GitLab projects…" });
  openModal("GitLab Branch Hygiene & Protection Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/gitlab/branches");
    const sm = res.summary || {};
    const rows = res.projects || [];
    slot.textContent = "";
    if (!res.available) {
      slot.appendChild(el("div", { class: "callout warn", text: res.reason || "GitLab API not configured." }));
      return;
    }
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Projects / Branches", `${sm.projectsScanned || 0} / ${sm.totalBranches || 0}`, `${sm.unprotectedDefaults || 0} unprotected default`),
      kpiCard("Stale (>30d) / Merged", `${sm.staleBranches || 0} / ${sm.mergedUnpruned || 0}`, "Cleanup candidates"),
    ));
    slot.appendChild(buildTable(["Project", "Default", "Protected", "Branches", "Stale >30d", "Merged Unpruned"], rows.map((p) => [
      el("strong", { class: "mono", style: "font-size:12px", text: p.project }),
      el("span", { class: "mono", text: p.defaultBranch }),
      el("span", { class: `pill ${p.defaultProtected ? "pill-ok" : "pill-err"}`, text: p.defaultProtected ? "Protected" : "Unprotected" }),
      String(p.branchesTotal),
      el("span", { class: `pill ${p.staleBranches > 0 ? "pill-warn" : "pill-ok"} mono`, text: String(p.staleBranches) }),
      String(p.mergedUnpruned),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openAlertRoutingModal() {
  const slot = el("div", { class: "card-sub", text: "Inspecting live Alertmanager notification routing tree and receivers…" });
  openModal("Alertmanager Notification Routing Tree & Receivers", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/alerts/routing");
    const sm = res.summary || {};
    const recvs = res.receivers || [];
    const routes = res.routeSummary || [];
    slot.textContent = "";
    if (!res.available) {
      slot.appendChild(el("div", { class: "callout warn", text: res.reason || "Alertmanager not configured." }));
      return;
    }
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Receivers", String(sm.receiversCount || 0), `${sm.activeChannelReceivers || 0} active · ${sm.nullReceivers || 0} null/sink`),
      kpiCard("Inhibit Rules", String(sm.inhibitRulesCount || 0), `Alertmanager v${res.version || "?"} (${res.clusterStatus || "ready"})`),
    ));
    slot.appendChild(buildTable(["Receiver Name", "Configured Channels"], recvs.map((r) => [
      el("strong", { class: "mono", text: r.name }),
      (r.channels || []).length ? (r.channels || []).join(", ") : "(null / sink receiver)",
    ])));
    if (routes.length) {
      slot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:12px 0 6px", text: "Live Route Directives (Credentials Redacted)" }));
      slot.appendChild(el("pre", { class: "mono", style: "font-size:11px;padding:10px;background:var(--surface-2);border-radius:8px;overflow:auto;max-height:220px", text: routes.join("\n") }));
    }
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openImageRegistriesModal() {
  const slot = el("div", { class: "card-sub", text: "Analyzing running container images by upstream registry host…" });
  openModal("Container Image Registry Provenance & Sovereign Share", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/security/registries");
    const sm = res.summary || {};
    const rows = res.registries || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Upstream Registries", String(sm.registriesCount || 0), `${sm.totalContainers || 0} running containers`),
      kpiCard("Sovereign Pull Share", `${sm.sovereignSharePct ?? 0}%`, `${sm.sovereignContainers || 0} sovereign · ${sm.externalContainers || 0} external`),
    ));
    slot.appendChild(buildTable(["Registry Host", "Type", "Unique Images", "Containers", "Digest Pinned %"], rows.map((r) => [
      el("strong", { class: "mono", text: r.registry }),
      el("span", { class: `pill ${r.sovereign ? "pill-ok" : "pill-muted"}`, text: r.sovereign ? "Sovereign" : "External" }),
      String(r.uniqueImages),
      String(r.containerCount),
      `${r.digestPinnedPct}%`,
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPromAlertsStateModal() {
  const slot = el("div", { class: "card-sub", text: "Querying Prometheus /api/v1/alerts for firing and early-warning pending alerts…" });
  openModal("Prometheus Firing & Pending Alerts Radar", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/prometheus/alerts-state");
    const sm = res.summary || {};
    const rows = res.alerts || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Firing Alerts", String(sm.firingCount || 0), "Active in Prometheus"),
      kpiCard("Pending (Early Warning)", String(sm.pendingCount || 0), `${sm.totalActive || 0} total active`),
    ));
    slot.appendChild(rows.length ? buildTable(["Alert", "State", "Severity", "Namespace", "Active Since"], rows.map((a) => [
      el("strong", { class: "mono", text: a.alertname }),
      el("span", { class: `pill ${a.state === "firing" ? "pill-err" : "pill-warn"}`, text: a.state }),
      a.severity,
      a.namespace || "—",
      formatDate(a.activeAt),
    ])) : el("div", { class: "callout ok", text: "Zero firing or pending alerts in Prometheus (Watchdog excluded)." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openRoutingErrorsModal() {
  const slot = el("div", { class: "card-sub", text: "Querying 6h Traefik HTTP 4xx/5xx error distribution per backend service…" });
  openModal("6h Traefik Edge HTTP 4xx / 5xx Error Forensics", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/routing/errors");
    const sm = res.summary || {};
    const rows = res.errors || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("6h 5xx Errors", String(sm.total5xx6h || 0), `${sm.servicesWith5xx || 0} service(s) affected`),
      kpiCard("6h 4xx Errors", String(sm.total4xx6h || 0), `${sm.bucketsCount || 0} (service, code) buckets`),
    ));
    slot.appendChild(rows.length ? buildTable(["Traefik Service", "HTTP Code", "6h Count", "Error Share %"], rows.slice(0, 50).map((r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: r.service }),
      el("span", { class: `pill ${r.severity === "critical" ? "pill-err" : "pill-warn"} mono`, text: r.code }),
      String(r.count6h),
      `${r.errorSharePct}%`,
    ])) : el("div", { class: "callout ok", text: "Zero HTTP 4xx/5xx errors observed across Traefik backends in the last 6 hours." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openUnreadyPodsModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning active Pods for Ready=False or unready containers…" });
  openModal("Live Unready Pods & Container Readiness Triage", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/unready");
    const sm = res.summary || {};
    const rows = res.unreadyPods || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Fleet Pod Readiness", `${sm.readyPct ?? 100}%`, `${sm.activePodsTotal || 0} active pod(s)`),
      kpiCard("Unready Pods", String(sm.unreadyPodsCount || 0), sm.unreadyPodsCount ? "Needs investigation" : "100% Ready"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Pod", "Phase", "Reason", "Unready Containers", "Restarts"], rows.map((p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      p.phase,
      el("span", { class: "pill pill-err", text: p.reason }),
      el("span", { class: "mono", style: "font-size:11px", text: (p.unreadyContainers || []).join(", ") || "—" }),
      String(p.restarts),
    ])) : el("div", { class: "callout ok", text: `100% Ready! All ${sm.activePodsTotal || 0} active Pods across readable namespaces pass Readiness.` }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openLonghornReplicasModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Longhorn volume thin-provisioning ratio, replicas, robustness, and encryption…" });
  openModal("Longhorn Thin-Provisioning, Replicas & Encryption Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/storage/replicas");
    const sm = res.summary || {};
    const rows = res.volumes || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Actual / Provisioned", `${sm.actualUsedGiB ?? 0} / ${sm.provisionedGiB ?? 0} GiB`, `Thin usage: ${sm.thinUsagePct ?? 0}%`),
      kpiCard("Health & Encryption", `${sm.volumesTotal || 0} vols`, `${sm.degradedOrFaulted || 0} degraded · ${sm.encryptedVolumes || 0} encrypted`),
    ));
    slot.appendChild(buildTable(["PVC / Volume", "Robustness", "Replicas", "Actual / Prov GiB", "Util %", "Encrypted"], rows.slice(0, 50).map((v) => [
      el("strong", { class: "mono", style: "font-size:11px", text: v.pvc }),
      el("span", { class: `pill ${v.robustness === "healthy" ? "pill-ok" : "pill-warn"}`, text: v.robustness }),
      String(v.replicas),
      `${v.actualGiB} / ${v.provisionedGiB}`,
      `${v.utilizationPct}%`,
      v.encrypted ? "Yes" : "No",
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openControlPlaneSelfCheckModal() {
  const slot = el("div", { class: "card-sub", text: "Running live Control Plane self-diagnostic (SQLite quick_check & integration audit)…" });
  openModal("Swirl Cloud Control Plane Self-Diagnostic", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/control-plane/self-check");
    const rt = res.runtime || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("SQLite Integrity", String(rt.sqliteIntegrity || "ok"), `${rt.sqliteSizeKiB ?? 0} KiB · Python ${rt.pythonVersion || "?"}`),
      kpiCard("API & MCP Surface", `${rt.openapiPaths || 0} OpenAPI`, `${rt.liveMcpTools || 0} read-only live MCP tools`),
      kpiCard("Durable State", `${rt.auditEventsRows || 0} audit rows`, `${rt.activeApiKeys || 0} active API key(s)`),
    ));
    slot.appendChild(buildTable(["Integration", "Configured"], [
      ["Kubernetes In-Cluster API", el("span", { class: `pill ${rt.k8sInCluster ? "pill-ok" : "pill-muted"}`, text: rt.k8sInCluster ? "Connected" : "Offline" })],
      ["Prometheus TSDB", el("span", { class: `pill ${rt.prometheusConfigured ? "pill-ok" : "pill-muted"}`, text: rt.prometheusConfigured ? "Connected" : "Offline" })],
      ["Alertmanager v2", el("span", { class: `pill ${rt.alertmanagerConfigured ? "pill-ok" : "pill-muted"}`, text: rt.alertmanagerConfigured ? "Connected" : "Offline" })],
      ["GitLab API", el("span", { class: `pill ${rt.gitlabConfigured ? "pill-ok" : "pill-muted"}`, text: rt.gitlabConfigured ? "Connected" : "Offline" })],
      ["HashiCorp Vault", el("span", { class: `pill ${rt.vaultConfigured ? "pill-ok" : "pill-muted"}`, text: rt.vaultConfigured ? "Connected" : "Offline" })],
      ["Keycloak Admin API", el("span", { class: `pill ${rt.keycloakConfigured ? "pill-ok" : "pill-muted"}`, text: rt.keycloakConfigured ? "Connected" : "Offline" })],
    ]));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openIamRealmPolicyModal() {
  const slot = el("div", { class: "card-sub", text: "Inspecting Keycloak OIDC discovery crypto policy and live MFA posture…" });
  openModal("Keycloak Realm OIDC Crypto & MFA Policy Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/iam/realm-policy");
    if (!res.available) {
      slot.textContent = "";
      slot.appendChild(el("div", { class: "callout warn", text: res.reason || "Keycloak not configured." }));
      return;
    }
    const o = res.oidc || {};
    const p = res.posture || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("MFA Coverage", `${p.mfaCoveragePct ?? 0}%`, `${p.mfaEnrolled || 0} / ${p.enabledUsers || 0} enabled users`),
      kpiCard("Admin MFA", `${p.adminsWithMfa || 0} / ${p.adminUsers || 0}`, `${p.disabledUsers || 0} disabled account(s)`),
      kpiCard("PKCE S256 / JWKS", o.pkceS256Supported ? "Enforced" : "Missing", `${o.jwksKeysCount || 0} signing key(s)`),
    ));
    slot.appendChild(buildTable(["OIDC Control", "Live Value"], [
      ["Issuer", el("span", { class: "mono", style: "font-size:12px", text: o.issuer || "—" })],
      ["ID Token Signing Algs", el("span", { class: "mono", style: "font-size:11px", text: (o.signingAlgs || []).join(", ") || "—" })],
      ["Grant Types", el("span", { class: "mono", style: "font-size:11px", text: (o.grantTypes || []).join(", ") || "—" })],
    ]));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openQuotaHeadroomModal() {
  const slot = el("div", { class: "card-sub", text: "Computing remaining ResourceQuota CPU/RAM/Pod headroom and schedulable capacity…" });
  openModal("ResourceQuota Headroom & Schedulable Capacity Simulator", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/quotas/headroom");
    const sm = res.summary || {};
    const rows = res.quotas || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Quotas / LimitRanges", `${sm.quotasCount || 0} / ${sm.limitRangesCount || 0}`, "Readable namespaces"),
      kpiCard("Tightest Namespace", sm.tightestQuota || "—", sm.minMediumPodsFit != null ? `Fits ~${sm.minMediumPodsFit} medium pods` : "Unlimited"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Quota", "CPU Rem / Hard", "RAM Rem / Hard", "Pods Rem / Hard", "Est. 500m/512Mi Fit"], rows.map((q) => [
      el("strong", { class: "mono", style: "font-size:12px", text: `${q.namespace}/${q.quota}` }),
      `${q.cpuRemainingCores}c / ${q.cpuHardCores}c`,
      `${q.memRemainingGiB} / ${q.memHardGiB} GiB`,
      `${q.podsRemaining} / ${q.podsHard}`,
      q.estMediumPodsFit != null ? el("span", { class: `pill ${q.estMediumPodsFit <= 2 ? "pill-err" : (q.estMediumPodsFit <= 5 ? "pill-warn" : "pill-ok")} mono`, text: `~${q.estMediumPodsFit} pods` }) : "—",
    ])) : el("div", { class: "callout info", text: "No ResourceQuotas found." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openLinuxCapsModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing CIS Kubernetes 5.2.x container capabilities, seccompProfile, and readOnlyRootFilesystem…" });
  openModal("CIS 5.2 Linux Capabilities & Seccomp Hardening Matrix", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/security/capabilities");
    const sm = res.summary || {};
    const rows = res.containers || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Avg CIS 5.2 Score", `${sm.avgCisScore ?? 0}/100`, `${sm.containersEvaluated || 0} running containers`),
      kpiCard("Drop ALL / Seccomp", `${sm.dropAllPct ?? 0}% / ${sm.seccompPct ?? 0}%`, `${sm.containersWithAddedCaps || 0} with added caps`),
      kpiCard("RO RootFS / Non-Root", `${sm.readOnlyRootFsPct ?? 0}% / ${sm.runAsNonRootPct ?? 0}%`, "Pod Security Restricted"),
    ));
    slot.appendChild(buildTable(["Namespace / Pod / Container", "Drop ALL", "Added Caps", "Seccomp", "RO Root", "Non-Root", "Score"], rows.slice(0, 50).map((c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.pod}:${c.container}` }),
      c.dropAll ? "Yes" : "No",
      el("span", { class: "mono", style: "font-size:11px", text: (c.addedCaps || []).join(",") || "none" }),
      c.seccompProfile,
      c.readOnlyRootFs ? "Yes" : "No",
      c.runAsNonRoot ? "Yes" : "No",
      el("span", { class: `pill ${c.cisScore === 100 ? "pill-ok" : (c.cisScore >= 50 ? "pill-warn" : "pill-err")} mono`, text: String(c.cisScore) }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openBackupFootprintModal() {
  const slot = el("div", { class: "card-sub", text: "Ranking off-site Longhorn BackupVolumes by stored GiB and retention span…" });
  openModal("Longhorn Off-Site Backup Footprint & Retention Span", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/storage/backups/footprint");
    const sm = res.summary || {};
    const rows = res.volumes || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Off-Site Stored", `${sm.totalStoredGiB ?? 0} GiB`, `${sm.backupVolumesTotal || 0} volumes · ${sm.completedBackupsTotal || 0} backups`),
      kpiCard("Largest Backup Vol", sm.largestVolume || "—", `${sm.largestVolumeGiB ?? 0} GiB`),
    ));
    slot.appendChild(rows.length ? buildTable(["Volume", "Stored GiB", "Completed Backups", "Span (days)", "Last Backup"], rows.map((v) => [
      el("strong", { class: "mono", style: "font-size:11px", text: v.volume }),
      String(v.storedGiB),
      String(v.completedBackups),
      `${v.retentionSpanDays}d`,
      formatDate(v.lastBackupAt),
    ])) : el("div", { class: "callout info", text: "No BackupVolumes found." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPromTargetsHealthModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning Prometheus /api/v1/targets for DOWN or slow (>2s) scrape endpoints…" });
  openModal("Prometheus Down & Slow Scrape Targets Triage", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/prometheus/targets/health");
    const sm = res.summary || {};
    const rows = res.issues || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Targets UP", `${sm.upCount || 0} / ${sm.activeTargetsTotal || 0}`, `${sm.healthPct ?? 100}% healthy`),
      kpiCard("DOWN / Slow (>2s)", `${sm.downCount || 0} / ${sm.slowTargetsOver2s || 0}`, "Monitoring-of-monitoring"),
    ));
    slot.appendChild(rows.length ? buildTable(["Job", "Instance", "Health", "Duration ms", "Error"], rows.map((t) => [
      el("strong", { class: "mono", style: "font-size:11px", text: t.job }),
      el("span", { class: "mono", style: "font-size:11px", text: t.instance }),
      el("span", { class: `pill ${t.health === "up" ? "pill-warn" : "pill-err"}`, text: t.health }),
      String(t.scrapeDurationMs),
      el("span", { style: "font-size:11px", text: t.lastError || "slow scrape" }),
    ])) : el("div", { class: "callout ok", text: `100% Healthy! All ${sm.activeTargetsTotal || 0} Prometheus scrape targets are UP and under 2000 ms.` }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openInventoryExportModal() {
  const slot = el("div", { class: "card-sub", text: "Generating SHA-256 ISO 27001 Infrastructure Asset Register (CMDB)…" });
  let cachedMd = "";
  openModal("Live ISO 27001 Infrastructure Asset Register (CMDB)", slot, [
    el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Asset Register Markdown", onclick: () => { if (cachedMd) copyText(cachedMd, "ISO 27001 Asset Register"); } }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/inventory/export");
    cachedMd = res.markdown || "";
    const sm = res.summary || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Cluster Assets", `${sm.nodes || 0} node · ${sm.namespaces || 0} ns`, `${sm.podsRunning || 0} running pods · ${sm.allocatedStorageGiB ?? 0} GiB`),
      kpiCard("GitOps & Repos", `${sm.argocdApps || 0} Argo CD · ${sm.gitlabProjects || 0} GitLab`, `SHA-256: ${String(res.integritySha256 || "").slice(0, 14)}…`),
    ));
    slot.appendChild(buildTable(["Namespace", "Running Pods", "Deployments", "StatefulSets", "Services", "Ingresses", "NetPols"], (res.namespaces || []).map((n) => [
      el("strong", { class: "mono", text: n.namespace }),
      String(n.podsRunning || 0),
      String(n.deployments || 0),
      String(n.statefulSets || 0),
      String(n.services || 0),
      String(n.ingresses || 0),
      String(n.networkPolicies || 0),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openWorkloadsSaModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Deployment/StatefulSet/DaemonSet ServiceAccount binding and CIS 5.1.5 automount…" });
  openModal("CIS 5.1.5 Workload ServiceAccount & Automount Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/security/workloads-sa");
    const sm = res.summary || {};
    const rows = res.workloads || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("CIS 5.1.5 Compliance", `${sm.cis515CompliancePct ?? 100}%`, `${sm.workloadsTotal || 0} workloads · ${sm.defaultAutomountRisk || 0} default+automount`),
      kpiCard("Hardened / Dedicated", `${sm.hardenedNoMount || 0} / ${sm.dedicatedSa || 0}`, `${sm.sharedServiceAccountsCount || 0} shared SA(s)`),
    ));
    slot.appendChild(buildTable(["Namespace / Workload", "ServiceAccount", "Automount", "Status"], rows.slice(0, 50).map((w) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${w.namespace}/${w.kind}/${w.name}` }),
      el("span", { class: "mono", text: w.serviceAccount }),
      w.automountToken ? "true" : "false",
      el("span", { class: `pill ${w.status === "risk" ? "pill-err" : (w.status === "hardened" ? "pill-ok" : "pill-muted")}`, text: w.status }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPromTsdbModal() {
  const slot = el("div", { class: "card-sub", text: "Inspecting Prometheus TSDB head series, storage blocks, WAL corruptions, and top cardinality…" });
  openModal("Prometheus TSDB Storage & Cardinality Health", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/prometheus/tsdb");
    const sm = res.summary || {};
    const rows = res.topMetrics || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Head Series / Chunks", `${sm.headSeries || 0}`, `${sm.headChunks || 0} chunks`),
      kpiCard("TSDB Blocks / Health", sm.storageBlocksGiB != null ? `${sm.storageBlocksGiB} GiB` : "—", `WAL corrupt: ${sm.walCorruptions || 0} · Compaction fail: ${sm.compactionsFailed || 0}`),
    ));
    if (rows.length) {
      slot.appendChild(buildTable(["Metric Name", "Active Series"], rows.map((m) => [
        el("strong", { class: "mono", style: "font-size:12px", text: m.metric }),
        String(m.series),
      ])));
    }
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openNetTopTalkersModal() {
  const slot = el("div", { class: "card-sub", text: "Ranking Top 25 live Pod network bandwidth talkers (5m RX/TX KiB/s)…" });
  openModal("Live Pod Network Bandwidth Top Talkers", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/network/top-talkers");
    const sm = res.summary || {};
    const rows = res.pods || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Cluster Pod I/O (5m)", `${sm.totalClusterMiBs ?? 0} MiB/s`, `${sm.podsObserved || 0} active pods`),
      kpiCard("Top Talker", sm.topTalker || "—", `${sm.totalClusterKiBs ?? 0} KiB/s total`),
    ));
    slot.appendChild(buildTable(["Namespace / Pod", "RX KiB/s", "TX KiB/s", "Total KiB/s", "Share %"], rows.map((p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      String(p.rxKiBs),
      String(p.txKiBs),
      el("strong", { class: "mono", text: String(p.totalKiBs) }),
      `${p.sharePct}%`,
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openWeeklyOpsModal() {
  const slot = el("div", { class: "card-sub", text: "Compiling SHA-256 Weekly SRE & CTO Operations Brief…" });
  let cachedMd = "";
  openModal("Weekly SRE & CTO Operations Brief (SHA-256)", slot, [
    el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Weekly Brief Markdown", onclick: () => { if (cachedMd) copyText(cachedMd, "Weekly Operations Brief"); } }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/reports/weekly-ops");
    cachedMd = res.markdown || "";
    const m = res.metrics || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("7d Deploy Velocity", `${m.argocdDeploys7d || 0} deploys`, `${m.argocdActiveApps7d || 0} active Argo CD apps`),
      kpiCard("Pod Readiness / NetPol", `${m.podReadinessPct ?? 100}%`, `NetPol ${m.netpolIngressPct ?? 100}% · Img ${m.imagePolicyScore ?? 100}`),
      kpiCard("Storage / Backups", `${m.longhornActualGiB ?? 0} GiB`, `Thin ${m.longhornThinUsagePct ?? 0}% · Backup ${m.backupPolicyCoveragePct ?? 0}%`),
    ));
    slot.appendChild(el("pre", { class: "mono", style: "font-size:11px;padding:12px;background:var(--surface-2);border-radius:8px;overflow:auto;max-height:280px", text: cachedMd }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

function openEventsTimelineModal() {
  let evType = "";
  const holder = el("div", { class: "card-sub", text: "Loading chronological Kubernetes events…" });
  const bar = el("div", { class: "filter-pills", style: "margin-bottom:10px" });
  async function loadEv() {
    bar.textContent = "";
    for (const [val, lbl] of [["", "All"], ["Warning", "Warnings Only"], ["Normal", "Normal Only"]]) {
      bar.appendChild(el("button", {
        class: `filter-pill${evType === val ? " active" : ""}`,
        type: "button",
        text: lbl,
        onclick: () => { evType = val; loadEv(); },
      }));
    }
    holder.textContent = "Querying live Kubernetes events…";
    try {
      const qs = evType ? `?type=${encodeURIComponent(evType)}&limit=80` : "?limit=80";
      const res = await apiGet(`/v1/live/events/timeline${qs}`);
      const sm = res.summary || {};
      const rows = res.events || [];
      holder.textContent = "";
      holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard("Matched Events", String(sm.totalMatched || 0), `${sm.warningCount || 0} Warning · ${sm.normalCount || 0} Normal`),
      ));
      holder.appendChild(rows.length ? buildTable(["Time", "Type", "Namespace / Object", "Reason (×)", "Message"], rows.slice(0, 60).map((e) => [
        formatDate(e.timestamp),
        el("span", { class: `pill ${e.type === "Warning" ? "pill-warn" : "pill-muted"}`, text: e.type }),
        el("strong", { class: "mono", style: "font-size:11px", text: `${e.namespace}/${e.kind}/${e.object}` }),
        `${e.reason} (×${e.count})`,
        el("span", { style: "font-size:11px", text: e.message }),
      ])) : el("div", { class: "callout ok", text: "No matching Kubernetes events." }));
    } catch (e) {
      holder.textContent = "";
      holder.appendChild(renderActionableError(e));
    }
  }
  openModal("Live Kubernetes Events Timeline", el("div", {}, bar, holder), [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  loadEv();
}

async function openImageAgesModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing container imagePullPolicy vs @sha256 digest pinning and pod age…" });
  openModal("Container Image PullPolicy & Freshness Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/security/image-ages");
    const sm = res.summary || {};
    const rows = res.findings || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Containers Scanned", String(sm.containersScanned || 0), `${sm.stalePodsOver30d || 0} pod(s) >30d old`),
      kpiCard("PullPolicy Findings", String(sm.findingsCount || 0), `Pinned+Always: ${sm.pinnedWithAlways || 0} · Mutable+IfNot: ${sm.mutableWithIfNotPresent || 0}`),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Pod", "Image", "PullPolicy", "Age", "Issue"], rows.slice(0, 50).map((f) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${f.namespace}/${f.pod}` }),
      el("span", { class: "mono", style: "font-size:11px", text: f.image }),
      f.pullPolicy,
      `${f.ageDays}d`,
      el("span", { style: "font-size:11px", text: f.issue }),
    ])) : el("div", { class: "callout ok", text: "Optimal imagePullPolicy across every running container." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPromIngestionModal() {
  const slot = el("div", { class: "card-sub", text: "Querying Prometheus ingestion rate, query load, and scrape drop counters…" });
  openModal("Prometheus Ingestion & Query Engine Profiler", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/prometheus/ingestion");
    const m = res.metrics || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Ingestion Rate", m.samplesPerSec != null ? `${m.samplesPerSec} /s` : "—", `Active appenders: ${m.activeAppenders || 0}`),
      kpiCard("Query Load", m.queriesPerSec != null ? `${m.queriesPerSec} q/s` : "—", `Concurrent: ${m.concurrentQueries || 0}`),
      kpiCard("1h Drops / Out-of-Order", `${m.sampleLimitDrops1h || 0} / ${m.outOfOrderSamples1h || 0}`, `Status: ${res.status || "healthy"}`),
    ));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openServiceExposureModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning Services for unintended NodePort, LoadBalancer, or externalIPs bypasses…" });
  openModal("Zero-Trust Service Exposure & NodePort Bypass Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/routing/service-ports");
    const sm = res.summary || {};
    const exp = res.exposedServices || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Services Audited", String(sm.servicesTotal || 0), `ClusterIP: ${sm.clusterIpCount || 0}`),
      kpiCard("Edge Bypass Exposure", String(sm.exposedCount || 0), sm.zeroExternalBypass ? "Zero NodePort/LB bypasses" : "Review exposed services"),
    ));
    slot.appendChild(exp.length ? buildTable(["Namespace / Service", "Type", "Ports", "NodePorts / ExternalIPs"], exp.map((s) => [
      el("strong", { class: "mono", text: `${s.namespace}/${s.service}` }),
      el("span", { class: "pill pill-warn", text: s.type }),
      (s.ports || []).join(", "),
      [...(s.nodePorts || []).map(String), ...(s.externalIPs || [])].join(", ") || "—",
    ])) : el("div", { class: "callout ok", text: `100% Edge-Enforced! All ${sm.servicesTotal || 0} Services across readable namespaces use ClusterIP with zero NodePort/LoadBalancer bypasses.` }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openBackendLatencyModal() {
  const slot = el("div", { class: "card-sub", text: "Benchmarking live RTT across all 6 Control Plane integrations…" });
  openModal("6-Backend Real-Time Control Plane Latency Benchmark", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/status/latency");
    const sm = res.summary || {};
    const rows = res.backends || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Healthy Backends", `${sm.backendsHealthy || 0} / ${sm.backendsConfigured || 0}`, `Avg RTT: ${sm.avgRttMs ?? "—"} ms`),
      kpiCard("Max Backend RTT", sm.maxRttMs != null ? `${sm.maxRttMs} ms` : "—", formatDate(res.checkedAt)),
    ));
    slot.appendChild(buildTable(["Backend", "State", "Live RTT", "Speed Tier"], rows.map((b) => [
      el("strong", { class: "mono", text: b.backend }),
      el("span", { class: `pill ${b.healthy ? "pill-ok" : (b.configured ? "pill-err" : "pill-muted")}`, text: b.healthy ? "UP" : (b.configured ? "DOWN" : "Off") }),
      b.rttMs != null ? `${b.rttMs} ms` : "—",
      el("span", { class: `pill ${b.tier === "fast" ? "pill-ok" : (b.tier === "normal" ? "pill-muted" : "pill-warn")}`, text: b.tier }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

function openLiveDeploymentErrorsModal(namespace, deployment) {
  const tailSel = el("select", { style: "max-width:140px" },
    ...[100, 250, 500].map((n) => {
      const o = el("option", { value: String(n), text: `${n} lines / pod` });
      if (n === 250) o.selected = true;
      return o;
    }),
  );
  const prevCb = el("input", { type: "checkbox", checked: false });
  const holder = el("div", { class: "card-sub", text: `Scanning multi-pod logs for ${namespace}/${deployment}…` });
  let cachedRes = null;

  async function loadErrors() {
    holder.textContent = "Scanning and deduplicating error signatures…";
    try {
      const url = `/v1/live/workloads/${encodeURIComponent(namespace)}/${encodeURIComponent(deployment)}/errors?tail=${encodeURIComponent(tailSel.value)}&previous=${prevCb.checked ? "true" : "false"}`;
      const res = await apiGet(url);
      cachedRes = res;
      const sm = res.summary || {};
      const sigs = res.signatures || [];
      holder.textContent = "";
      holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard("Lines Scanned", String(sm.totalLinesScanned || 0), `${sm.podsScannedCount || 0} pod(s)`),
        kpiCard("Fatal / Crash", String(sm.fatalCount || 0), "PANIC / OOM / CrashLoop"),
        kpiCard("Errors", String(sm.errorCount || 0), "Exception / 5xx / Refused"),
        kpiCard("Warnings", String(sm.warnCount || 0), `${sm.uniqueSignatures || 0} unique signature(s)`),
      ));
      if (!sigs.length) {
        holder.appendChild(el("div", { class: "callout ok", text: `Clean bill of health! Zero FATAL, ERROR, or WARN patterns found in the last ${sm.totalLinesScanned || 0} log lines across ${sm.podsScannedCount || 0} pod(s).` }));
        return;
      }
      holder.appendChild(buildTable(["Severity", "Count", "Pods", "Normalized Signature & Sample"], sigs.map((s) => {
        const pillCls = s.severity === "fatal" ? "pill-err" : (s.severity === "error" ? "pill-warn" : "pill-muted");
        return [
          el("span", { class: `pill ${pillCls}`, text: String(s.severity || "").toUpperCase() }),
          el("strong", { class: "mono", text: `${s.count}×` }),
          el("span", { class: "mono", style: "font-size:11px", text: String((s.affectedPods || []).length) }),
          el("div", null,
            el("div", { class: "mono", style: "font-size:12px;word-break:break-word", text: s.signature }),
            el("details", { style: "margin-top:4px" },
              el("summary", { style: "cursor:pointer;font-size:11px;color:var(--muted)", text: `Sample line (${s.lastSeen ? formatDate(s.lastSeen) : "recent"})` }),
              el("pre", { class: "code-box", style: "margin-top:4px;font-size:11px;white-space:pre-wrap;word-break:break-word", text: s.sampleLine || "" }),
            ),
          ),
        ];
      })));
    } catch (e) {
      holder.textContent = "";
      holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to analyze logs" }));
    }
  }

  const controls = el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px" },
    tailSel,
    el("label", { style: "display:inline-flex;gap:4px;align-items:center;font-size:12px" }, prevCb, "Previous container"),
    el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Rescan", onclick: loadErrors }),
    el("button", { class: "btn btn-sm", type: "button", text: "Raw All-Pod Logs", onclick: () => { closeModal(); openLiveDeploymentLogsModal(namespace, deployment); } }),
  );
  const body = el("div", null, controls, holder);
  openModal(`Log Error Pattern Analyzer — ${namespace}/${deployment}`, body, [
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Export CSV",
      onclick: () => {
        if (!cachedRes) return;
        downloadCsv(`swirl-errors-${namespace}-${deployment}.csv`, ["Severity", "Count", "Pods", "LastSeen", "Signature", "SampleLine"], (cachedRes.signatures || []).map((s) => [s.severity, s.count, (s.affectedPods || []).join(";"), s.lastSeen || "", s.signature, s.sampleLine || ""]));
      },
    }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  loadErrors();
}

function openLiveDeploymentLogsModal(namespace, deployment) {
  const tailSel = el("select", { style: "max-width:140px" },
    ...[50, 100, 200, 300].map((n) => {
      const o = el("option", { value: String(n), text: `${n} lines / pod` });
      if (n === 100) o.selected = true;
      return o;
    }),
  );
  const podFilter = el("select", { style: "max-width:210px" }, el("option", { value: "", text: "All pods (merged)" }));
  const filterIn = el("input", { type: "search", placeholder: "Filter merged logs…", style: "max-width:200px" });
  const prevCb = el("input", { type: "checkbox", checked: false });
  const metaLine = el("div", { class: "card-sub", style: "margin-bottom:8px", text: "Merging logs across all pods…" });
  const pre = el("pre", { class: "code-box", style: "max-height:58vh;overflow:auto;white-space:pre-wrap;word-break:break-word", text: t("loading") });
  let rawLogs = "";
  let autoTimer = null;
  const autoBtn = el("button", { class: "btn btn-sm", type: "button", text: "Auto-Tail (5s): OFF" });

  function paintMerged() {
    const pf = podFilter.value;
    const q = filterIn.value.trim().toLowerCase();
    const lines = rawLogs ? rawLogs.split("\n") : [];
    const filtered = lines.filter((l) => (!pf || l.startsWith(`[${pf}] `)) && (!q || l.toLowerCase().includes(q)));
    pre.textContent = filtered.length ? filtered.join("\n") : "(no matching log lines)";
  }

  function stopAuto() {
    if (autoTimer) {
      clearInterval(autoTimer);
      autoTimer = null;
      autoBtn.textContent = "Auto-Tail (5s): OFF";
      autoBtn.className = "btn btn-sm";
    }
  }

  async function loadMerged(silent = false) {
    if (!silent) pre.textContent = t("loading");
    try {
      const qs = new URLSearchParams({ tail: tailSel.value });
      if (prevCb.checked) qs.set("previous", "true");
      const r = await apiGet(`/v1/live/workloads/${encodeURIComponent(namespace)}/${encodeURIComponent(deployment)}/logs?${qs.toString()}`);
      rawLogs = r.logs || "";
      const prevSel = podFilter.value;
      podFilter.textContent = "";
      podFilter.appendChild(el("option", { value: "", text: `All pods (${(r.podsScanned || []).length})` }));
      for (const pn of (r.podsScanned || [])) {
        const o = el("option", { value: pn, text: pn });
        if (pn === prevSel) o.selected = true;
        podFilter.appendChild(o);
      }
      metaLine.textContent = `Merged ${r.totalLines || 0} timestamped lines across ${(r.podsScanned || []).length} pod(s) · fetched ${formatDate(r.fetchedAt)}`;
      paintMerged();
      if (silent) pre.scrollTop = pre.scrollHeight;
    } catch (e) {
      if (!silent) pre.textContent = `Error loading merged logs: ${e.message}`;
    }
  }

  autoBtn.onclick = () => {
    if (autoTimer) {
      stopAuto();
    } else {
      autoBtn.textContent = "Auto-Tail (5s): ON";
      autoBtn.className = "btn btn-sm btn-primary";
      loadMerged(true);
      autoTimer = setInterval(() => loadMerged(true), 5000);
    }
  };
  tailSel.addEventListener("change", () => loadMerged(false));
  prevCb.addEventListener("change", () => { if (prevCb.checked) stopAuto(); loadMerged(false); });
  podFilter.addEventListener("change", paintMerged);
  filterIn.addEventListener("input", paintMerged);

  openModal(`Aggregated Deployment Logs — ${namespace}/${deployment}`, el("div", null,
    metaLine,
    el("div", { class: "page-actions", style: "margin-bottom:10px;flex-wrap:wrap" },
      podFilter,
      tailSel,
      filterIn,
      el("label", { style: "display:flex;align-items:center;gap:5px;font-size:12px" }, prevCb, "Previous"),
      el("button", { class: "btn btn-sm", type: "button", text: "Errors", onclick: () => { filterIn.value = "error"; paintMerged(); } }),
      el("button", { class: "btn btn-sm", type: "button", text: "Warn", onclick: () => { filterIn.value = "warn"; paintMerged(); } }),
      el("button", { class: "btn btn-sm", type: "button", text: "All", onclick: () => { filterIn.value = ""; paintMerged(); } }),
      autoBtn,
      el("button", { class: "btn btn-sm", type: "button", text: "Refresh", onclick: () => loadMerged(false) }),
    ),
    pre,
  ), [
    el("button", { class: "btn btn-sm", type: "button", text: "Copy Logs", onclick: () => copyText(rawLogs, `${deployment} merged logs`) }),
    el("button", { class: "btn btn-sm", type: "button", text: "Download .log", onclick: () => downloadFile(`${namespace}-${deployment}-merged.log`, rawLogs, "text/plain") }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: () => { stopAuto(); closeModal(); } }),
  ]);
  loadMerged(false);
}

async function openLiveWorkloadDetailModal(namespace, kind, name) {
  const holder = el("div", { class: "card-sub", text: `Loading ${kind} ${namespace}/${name}…` });
  openModal(`Workload Spec Inspector — ${kind} ${namespace}/${name}`, holder, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const d = await apiGet(`/v1/live/workloads/${encodeURIComponent(namespace)}/${encodeURIComponent(kind.toLowerCase())}/${encodeURIComponent(name)}`);
    holder.textContent = "";
    holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:10px" },
      kpiCard("Replicas Ready", `${d.readyReplicas ?? 0} / ${d.replicas ?? 0}`, `Gen ${d.observedGeneration ?? 0}/${d.generation ?? 0}`),
      kpiCard("Rollout Strategy", d.strategy || "RollingUpdate", `SA: ${d.serviceAccount || "default"}`),
      kpiCard("Containers / Volumes", `${(d.containers || []).length} / ${(d.volumes || []).length}`, "Env values strictly redacted"),
    ));
    for (const c of (d.containers || [])) {
      const sc = c.securityContext || {};
      const pr = c.probes || {};
      holder.appendChild(el("div", { class: "card", style: "margin-bottom:10px" },
        el("div", { class: "card-header" },
          el("strong", { class: "mono", text: `Container: ${c.name}` }),
          el("span", { class: `pill ${sc.runAsNonRoot && sc.readOnlyRootFilesystem && sc.dropAll ? "pill-ok" : "pill-warn"}`, text: sc.runAsNonRoot && sc.readOnlyRootFilesystem && sc.dropAll ? "PSS-Restricted" : "Review SecurityContext" }),
        ),
        el("div", { class: "mono", style: "font-size:12px;margin-bottom:6px;word-break:break-all", text: c.image || "—" }),
        el("div", { class: "card-sub", style: "margin-bottom:8px", text: `Ports: ${(c.ports || []).join(", ") || "—"} · Req: ${JSON.stringify(c.requests || {})} · Lim: ${JSON.stringify(c.limits || {})} · Probes: live=${pr.liveness || "—"} ready=${pr.readiness || "—"}` }),
        (c.envFrom && c.envFrom.length) ? el("div", { style: "margin-bottom:6px;display:flex;gap:6px;flex-wrap:wrap" },
          ...c.envFrom.map((ef) => el("span", { class: "pill pill-info mono", text: `envFrom ${ef.kind}: ${ef.name}` })),
        ) : null,
        (c.envKeys && c.envKeys.length) ? el("details", null,
          el("summary", { style: "cursor:pointer;font-size:12px;color:var(--muted)", text: `Environment Variable Key Sources (${c.envKeys.length} keys — values redacted)` }),
          el("div", { style: "margin-top:6px" }, buildTable(["Env Key", "Source"], c.envKeys.map((ek) => [
            el("strong", { class: "mono", text: ek.name }),
            el("span", { class: "mono", text: ek.source }),
          ]))),
        ) : null,
      ));
    }
    if (d.volumes && d.volumes.length) {
      holder.appendChild(buildTable(["Volume Name", "Source / Type"], d.volumes.map((v) => [
        el("strong", { class: "mono", text: v.name }),
        el("span", { class: "mono", text: v.type }),
      ])));
    }
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(el("div", { class: "err-callout", text: e.message }));
  }
}

async function openConsoleStatusModal() {
  const holder = el("div", { class: "card-sub", text: "Probing live control plane backend integrations…" });
  openModal("Swirl Cloud Console — Live Integration Matrix & Keyboard Shortcuts", holder, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  const shortcuts = [
    ["Ctrl / Cmd + K", "Open Live Command Palette (search views, docs, live pods, deployments, Argo CD apps)"],
    ["Esc", "Close active modal or slide-over drawer"],
    ["?", "Open contextual Help Drawer for the current view"],
    ["g then o / l / i", "Jump to Overview / Live Cluster Ops / Live IAM"],
    ["g then f / c / t", "Jump to FinOps / Compliance / Live Topology SVG Map"],
    ["g then e / x", "Jump to Live OpenAPI Explorer / Run Incident Triage"],
  ];
  try {
    const [st, apiM, capM, hm, rdy] = await Promise.all([
      apiGet("/v1/live/status"),
      apiGet("/v1/live/api/metrics").catch(() => ({ available: false })),
      apiGet("/v1/live/capabilities").catch(() => ({ available: false, permissions: {} })),
      apiGet("/v1/live/health/matrix").catch(() => ({ available: false, components: [] })),
      apiGet("/v1/live/readiness/summary").catch(() => ({ available: false })),
    ]);
    holder.textContent = "";
    const bk = (st && st.backends) || {};
    if (rdy && rdy.available) {
      const rm = rdy.metrics || {};
      const rsf = rdy.surface || {};
      const rOk = rdy.overallStatus === "operational";
      holder.appendChild(el("div", { class: "card", style: "margin-bottom:12px;padding:12px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap" },
        el("div", {},
          el("div", { style: "font-weight:700;font-size:14px", text: `Executive Platform Readiness — ${rOk ? "OPERATIONAL" : "DEGRADED"} (${rsf.openapiPaths ?? 0} OpenAPI · ${rsf.liveMcpTools ?? 0} Live MCP Tools)` }),
          el("div", { class: "card-sub mono", style: "font-size:12px", text: `Nodes ${rm.nodesReady ?? 0}/${rm.nodesTotal ?? 0} · Pods ${rm.podsRunning ?? 0} · ESO ${rm.externalSecretsReady ?? 0}/${rm.externalSecretsTotal ?? 0} · Argo CD ${rm.argocdAppsSynced ?? 0}/${rm.argocdAppsTotal ?? 0} · Rollouts ${rm.rolloutsReadyPct ?? 100}% · NetPol ${rm.netpolIngressPct ?? 100}% · Img ${rm.imagePolicyScore ?? 100} · Longhorn ${rm.longhornHealthyVolumes ?? 0}/${rm.longhornTotalVolumes ?? 0}` }),
        ),
        el("div", { style: "display:flex;gap:8px;align-items:center" },
          el("span", { class: `pill ${rOk ? "pill-ok" : "pill-warn"}`, text: rdy.overallStatus || "unknown" }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Copy Readiness JSON",
            onclick: () => copyText(JSON.stringify(rdy, null, 2), "Executive Readiness JSON"),
          }),
        ),
      ));
    }
    holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Connected Backends", `${st.healthyBackends ?? 0} / ${st.configuredBackends ?? 0}`, `Driver: ${st.driver || "memory"}`),
      kpiCard("OpenAPI Surface", `${st.openapiPaths ?? 0} paths`, "Zero-CDN CSP-strict SPA"),
      kpiCard("Append-Only Audit", String(st.auditEventsTotal ?? 0), "Recorded events in SQLite"),
      hm && hm.available ? kpiCard("Platform Subsystems", `${hm.operationalCount ?? 0} / ${hm.totalComponents ?? 0}`, `Overall: ${hm.overallStatus || "unknown"}`) : null,
      apiM && apiM.available ? kpiCard("API Requests / Gzip Saved", `${apiM.requestsTotal || 0} reqs`, `${apiM.gzipSavedKiB ?? 0} KiB saved · ${apiM.cache304Total || 0}× 304`) : null,
    ));
    if (hm && hm.available && (hm.components || []).length) {
      holder.appendChild(el("div", { style: "margin-bottom:14px" },
        el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: `Live Platform Subsystem Health Matrix (${hm.operationalCount}/${hm.totalComponents} operational)` }),
        buildTable(["Subsystem", "Status", "Live Telemetry"], (hm.components || []).map((c) => [
          el("strong", { text: c.name }),
          el("span", { class: `pill ${c.status === "operational" ? "pill-ok" : (c.status === "outage" ? "pill-err" : (c.status === "degraded" ? "pill-warn" : "pill-muted"))}`, text: c.status }),
          el("span", { class: "mono", style: "font-size:12px", text: c.detail || "—" }),
        ])),
      ));
    }
    holder.appendChild(el("div", { style: "margin-bottom:14px" }, buildTable(["Backend Integration", "State", "Latency", "Detail"], Object.entries(bk).map(([k, v]) => [
      el("strong", { class: "mono", text: k }),
      el("span", { class: `pill ${v.healthy ? "pill-ok" : (v.configured ? "pill-err" : "pill-muted")}`, text: v.healthy ? "Connected" : (v.configured ? "Degraded" : "Not Configured") }),
      v.latencyMs != null ? `${v.latencyMs} ms` : "—",
      el("span", { class: "mono", style: "font-size:12px", text: v.detail || v.error || "—" }),
    ]))));
    if (apiM && apiM.available && (apiM.topSlowest || []).length) {
      holder.appendChild(el("details", { style: "margin-bottom:14px" },
        el("summary", { style: "cursor:pointer;font-size:13px;font-weight:600;color:var(--muted)", text: `Console API Runtime Profiler (${apiM.routesTracked || 0} routes · uptime ${Math.round((apiM.uptimeSeconds || 0) / 60)}m)` }),
        el("div", { style: "margin-top:8px" }, buildTable(["Route", "Reqs", "Errs", "Avg ms", "P95 ms", "Max ms"], (apiM.topSlowest || []).slice(0, 10).map((r) => [
          el("span", { class: "mono", style: "font-size:11px", text: r.route }),
          String(r.requests),
          el("span", { class: `pill ${r.errors > 0 ? "pill-warn" : "pill-ok"} mono`, text: String(r.errors) }),
          `${r.avgMs}`,
          el("strong", { class: "mono", text: `${r.p95Ms}` }),
          `${r.maxMs}`,
        ]))),
      ));
    }
    if (capM && capM.available && capM.permissions) {
      const perms = Object.entries(capM.permissions);
      holder.appendChild(el("div", { style: "margin-bottom:12px" },
        el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: `Session RBAC Capabilities (${capM.actor || "user"} · role: ${capM.role || "viewer"})` }),
        el("div", { style: "display:flex;gap:5px;flex-wrap:wrap" },
          ...perms.map(([pk, pv]) => el("span", { class: `pill ${pv ? "pill-ok" : "pill-muted"} mono`, text: `${pv ? "✓" : "×"} ${pk}` })),
        ),
      ));
    }
    holder.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: "Power-User Keyboard Shortcuts" }));
    holder.appendChild(buildTable(["Shortcut", "Action"], shortcuts.map(([k, d]) => [el("kbd", { text: k }), d])));
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(el("div", { class: "err-callout", text: e.message }));
  }
}

async function openLiveRouteTraceModal(namespace, host, serviceName) {
  const holder = el("div", { class: "card-sub", text: `Tracing live serving path for ${host || serviceName} in ${namespace}…` });
  openModal(`Live End-to-End Route Trace — ${host || serviceName}`, holder, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const qs = new URLSearchParams({ namespace, host: host || "", service: serviceName || "" });
    const tr = await apiGet(`/v1/live/routing/trace?${qs.toString()}`);
    holder.textContent = "";
    const pr = tr.probe || {};
    const sv = tr.service || null;
    const np = tr.networkPolicy || {};
    const pods = tr.backingPods || [];
    holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("1. HTTPS Edge Probe", pr.up != null ? (pr.up ? `UP (${pr.statusCode || 200})` : "DOWN") : "Internal / Unprobed", pr.latencyMs != null ? `${pr.latencyMs} ms · ${pr.tlsVersion || "TLS"} · ${pr.slo6hPct ?? "—"}% 6h SLO` : (pr.certDaysRemaining != null ? `Cert ${pr.certDaysRemaining}d left` : "No external probe")),
      kpiCard("2. Ingress Route", `${(tr.ingresses || []).length} rule(s)`, tr.host || "—"),
      kpiCard("3. Service & Endpoints", sv ? `${sv.readyEndpoints} Ready` : "Not Found", sv ? `${sv.clusterIP || "Headless"} · ${(sv.ports || []).slice(0, 2).join(", ")}` : tr.serviceName || "—"),
      kpiCard("4. Zero-Trust NetPol", `${np.policyCount || 0} Policies`, np.defaultDenyIngress ? "Default-Deny Ingress Enforced" : "Open Ingress"),
    ));
    if ((tr.ingresses || []).length) {
      holder.appendChild(el("div", { style: "margin-bottom:10px" }, buildTable(["Ingress", "Class", "Host / Path", "Backend Service", "TLS"], tr.ingresses.map((r) => [
        el("strong", { class: "mono", text: r.ingress }),
        r.ingressClass,
        el("span", { class: "mono", text: `${r.host}${r.path}` }),
        el("span", { class: "mono", text: `${r.service}:${r.port}` }),
        el("span", { class: `pill ${r.tls ? "pill-ok" : "pill-warn"}`, text: r.tls ? "TLS" : "HTTP" }),
      ]))));
    }
    if (tr.host) {
      const secSlot = el("div", { style: "margin-bottom:12px" });
      secSlot.appendChild(el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: `Run Live HTTPS & Security-Headers Grade on ${tr.host}`,
        onclick: async () => {
          secSlot.textContent = `Probing live TLS & security headers on https://${tr.host}/…`;
          try {
            const chk = await apiGet(`/v1/live/routing/check?host=${encodeURIComponent(tr.host)}`);
            secSlot.textContent = "";
            if (!chk.available) {
              secSlot.appendChild(el("div", { class: "callout warn", text: `Live HTTPS probe failed: ${chk.error || "unreachable"}` }));
              return;
            }
            const gCls = (chk.grade === "A+" || chk.grade === "A") ? "pill-ok" : (chk.grade === "B" ? "pill-info" : "pill-warn");
            secSlot.appendChild(el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px" },
              el("span", { class: `pill ${gCls}`, text: `Security Grade: ${chk.grade}` }),
              el("span", { class: "pill pill-muted mono", text: `HTTP ${chk.httpStatus} · ${chk.latencyMs} ms · ${chk.tlsVersion} · Cert ${chk.certDaysRemaining ?? "?"}d` }),
            ));
            secSlot.appendChild(buildTable(["Security Header", "Present", "Value"], (chk.headers || []).map((h) => [
              el("strong", { class: "mono", text: h.header }),
              el("span", { class: `pill ${h.present ? "pill-ok" : "pill-warn"}`, text: h.present ? "Present" : "Missing" }),
              el("span", { class: "mono", style: "font-size:11.5px", text: h.value || "—" }),
            ])));
          } catch (e) {
            secSlot.textContent = "";
            secSlot.appendChild(renderActionableError(e));
          }
        },
      }));
      holder.appendChild(secSlot);
    }
    holder.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: `5. Backing Pods in ${namespace} (${pods.length})` }));
    const brSlot = el("div", { style: "margin-bottom:10px" });
    brSlot.appendChild(el("button", {
      class: "btn btn-sm",
      type: "button",
      text: `Analyze Blast Radius (${namespace}/${serviceName || "all"})`,
      onclick: async () => {
        brSlot.textContent = "Computing blast-radius impact across Ingresses, Workloads, PVCs, and Argo CD…";
        try {
          const br = await apiGet(`/v1/live/topology/blast-radius?namespace=${encodeURIComponent(namespace)}&service=${encodeURIComponent(serviceName || "")}`);
          const smB = br.summary || {};
          brSlot.textContent = "";
          brSlot.appendChild(el("div", { class: `callout ${br.blastTier === "critical-edge" || br.blastTier === "critical-platform" ? "warn" : "info"}`, text: `Blast Tier: ${br.blastTier} · ${smB.exposedHostsCount || 0} public host(s) · ${smB.workloadsCount || 0} workload(s) · ${smB.pvcsCount || 0} PVC(s) · Argo CD: ${(br.argocdApplications || []).join(", ") || "none"}` }));
        } catch (e) {
          brSlot.textContent = "";
          brSlot.appendChild(renderActionableError(e));
        }
      },
    }));
    holder.appendChild(brSlot);
    holder.appendChild(pods.length ? buildTable(["Pod", "Status", "Restarts", "Actions"], pods.map((p) => [
      el("strong", { class: "mono", text: p.name }),
      el("span", { class: `pill ${p.ready ? "pill-ok" : "pill-warn"}`, text: p.ready ? "Ready" : p.phase }),
      String(p.restarts || 0),
      el("div", { class: "page-actions" },
        el("button", { class: "btn btn-sm", type: "button", text: "Logs", onclick: () => openLivePodLogsModal(p) }),
        el("button", { class: "btn btn-sm", type: "button", text: "Inspect", onclick: () => openLivePodDetailModal(p) }),
      ),
    ])) : el("div", { class: "card-sub", text: "No pods matched by service prefix (check Service selector or ExternalName)." }));
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(el("div", { class: "err-callout", text: e.message }));
  }
}

async function openLiveIncidentTriageModal() {
  const holder = el("div", { class: "card-sub", text: "Scanning live cluster pods, alerts, Argo CD, storage runway, OOM risks, host timers, and TLS certs…" });
  openModal("Live Automated Incident Triage & Health Score", holder, [
    el("button", { class: "btn btn-sm", type: "button", text: "Download Diagnostic Snapshot", onclick: () => downloadLiveDiagnosticsSnapshot() }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const [tr, rb] = await Promise.all([
      apiGet("/v1/live/incidents/triage"),
      apiGet("/v1/live/incidents/runbooks").catch(() => ({ available: false, playbooks: [] })),
    ]);
    holder.textContent = "";
    if (!tr || !tr.available) {
      holder.appendChild(el("div", { class: "callout warn", text: "Live triage unavailable." }));
      return;
    }
    const sm = tr.summary || {};
    const rows = tr.findings || [];
    holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Cluster Health Score", `${tr.healthScore ?? 100} / 100`, `Status: ${tr.status || "healthy"}`),
      kpiCard("Critical Findings", String(sm.critical || 0), "Immediate attention"),
      kpiCard("Warnings / Watch", String(sm.warning || 0), "Proactive maintenance"),
      rb && rb.available ? kpiCard("Matched Playbooks", String((rb.playbooks || []).length), `${rb.activeAnomalyPlaybooks || 0} active anomaly`) : null,
    ));
    if (!rows.length) {
      holder.appendChild(el("div", { class: "callout ok", style: "margin-bottom:12px", text: "Zero active anomalies detected across pods, alerts, Argo CD, ExternalSecrets, Services, OOM risks, storage runway, host timers, and TLS certificates." }));
    } else {
      holder.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end;gap:6px" },
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Export Triage CSV",
          onclick: () => downloadCsv("swirl-incident-triage.csv", ["Severity", "Category", "Target", "Title", "Detail"], rows.map((f) => [f.severity, f.category, f.target, f.title, f.detail])),
        }),
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Export JSON",
          onclick: () => downloadBlob("swirl-incident-triage.json", JSON.stringify(tr, null, 2), "application/json"),
        }),
      ));
      holder.appendChild(buildTable(["Severity", "Category", "Target", "Finding", "Drill In"], rows.map((f) => {
        let btn = el("span", { class: "card-sub", text: "—" });
        if (f.actionKind === "pod" && f.namespace && f.name) {
          btn = el("button", { class: "btn btn-sm", type: "button", text: "Logs", onclick: () => openLivePodLogsModal({ namespace: f.namespace, name: f.name, containers: [] }) });
        } else if (f.actionKind === "argocd" && f.name) {
          btn = el("button", { class: "btn btn-sm", type: "button", text: "Tree", onclick: () => openLiveArgocdDetailsModal(f.name) });
        } else if (f.actionKind === "rightsizing") {
          btn = el("button", { class: "btn btn-sm", type: "button", text: "Right-Sizing", onclick: () => { closeModal(); state.finopsTab = "rightsizing"; navigate("finops"); } });
        } else if (["datastores", "alerts", "nodes", "routing"].includes(f.actionKind)) {
          btn = el("button", { class: "btn btn-sm", type: "button", text: "Open Tab", onclick: () => { closeModal(); state.liveTab = f.actionKind; navigate("live-cluster"); } });
        }
        const sevCls = f.severity === "critical" ? "pill-err" : (f.severity === "warning" ? "pill-warn" : "pill-info");
        return [
          el("span", { class: `pill ${sevCls}`, text: f.severity }),
          el("span", { class: "pill pill-muted", text: f.category }),
          el("strong", { class: "mono", style: "font-size:12px", text: f.target }),
          el("div", null, el("strong", { text: f.title }), el("div", { class: "card-sub", text: f.detail })),
          btn,
        ];
      })));
    }
    if (rb && rb.available && (rb.playbooks || []).length) {
      holder.appendChild(el("div", { style: "margin-top:14px" },
        el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: "Contextual SRE Remediation Playbooks" }),
        buildTable(["Severity", "Playbook & Steps", "Targets", "Action"], (rb.playbooks || []).map((pb) => [
          el("span", { class: `pill ${pb.severity === "critical" ? "pill-err" : (pb.severity === "warning" ? "pill-warn" : "pill-ok")}`, text: pb.severity }),
          el("div", null,
            el("strong", { text: pb.title }),
            el("div", { class: "card-sub", text: (pb.steps || []).map((s, idx) => `${idx + 1}. ${s}`).join(" · ") }),
          ),
          el("span", { class: "mono", style: "font-size:11.5px", text: (pb.targets || []).slice(0, 4).join(", ") || "—" }),
          el("div", { class: "page-actions" },
            pb.cliCommand ? el("button", { class: "btn btn-sm", type: "button", text: "Copy CLI", onclick: () => copyText(pb.cliCommand) }) : null,
            pb.consoleHash ? el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Open", onclick: () => { closeModal(); window.location.hash = pb.consoleHash; } }) : null,
          ),
        ])),
      ));
    }
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(el("div", { class: "err-callout", text: e.message }));
  }
}

async function openLiveAppTimelineModal(appName) {
  const holder = el("div", { class: "card-sub", text: `Loading unified change & incident timeline for ${appName}…` });
  openModal(`Change & Incident Timeline — ${appName}`, holder, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet(`/v1/live/apps/${encodeURIComponent(appName)}/timeline`);
    holder.textContent = "";
    if (!res || !res.available) {
      holder.appendChild(el("div", { class: "callout warn", text: "Timeline unavailable." }));
      return;
    }
    const sm = res.summary || {};
    const items = res.items || [];
    let catFilter = "";
    const pills = el("div", { class: "page-actions", style: "margin-bottom:10px;flex-wrap:wrap" });
    const tblSlot = el("div", { style: "max-height:380px;overflow:auto" });
    function paintTl() {
      pills.textContent = "";
      for (const [k, lbl] of [["", `All (${items.length})`], ["gitops", `GitOps (${sm.gitops || 0})`], ["k8s-event", `K8s Events (${sm.k8sEvents || 0})`], ["audit", `Audit (${sm.audit || 0})`]]) {
        pills.appendChild(el("button", {
          class: `filter-pill${catFilter === k ? " active" : ""}`,
          type: "button",
          text: lbl,
          onclick: () => { catFilter = k; paintTl(); },
        }));
      }
      pills.appendChild(el("button", {
        class: "btn btn-sm",
        type: "button",
        text: "Export CSV",
        onclick: () => downloadCsv(`swirl-timeline-${appName}.csv`, ["Timestamp", "Category", "Severity", "Actor", "Title", "Detail"], items.map((x) => [x.timestamp, x.category, x.severity, x.actor, x.title, x.detail])),
      }));
      const rows = items.filter((x) => !catFilter || x.category === catFilter);
      tblSlot.textContent = "";
      tblSlot.appendChild(rows.length ? buildTable(["Timestamp", "Source", "Actor", "Event", "Detail"], rows.map((x) => [
        formatDate(x.timestamp),
        el("span", { class: `pill ${x.severity === "warn" ? "pill-warn" : (x.category === "gitops" ? "pill-ok" : "pill-info")}`, text: x.category }),
        el("span", { class: "mono", style: "font-size:12px", text: x.actor || "—" }),
        el("strong", { text: x.title }),
        el("span", { style: "font-size:12px;color:var(--muted)", text: x.detail || "—" }),
      ])) : el("div", { class: "callout info", text: "No timeline events recorded for this filter." }));
    }
    paintTl();
    holder.appendChild(pills);
    holder.appendChild(tblSlot);
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(el("div", { class: "err-callout", text: e.message }));
  }
}

async function openLiveArgocdDetailsModal(appName) {
  const holder = el("div", { class: "card-sub", text: `Loading managed resource tree for ${appName}…` });
  openModal(`Argo CD Resource Tree — ${appName}`, holder, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const d = await apiGet(`/v1/live/argocd/applications/${encodeURIComponent(appName)}/details`);
    holder.textContent = "";
    if (!d.available) {
      holder.appendChild(el("div", { class: "callout warn", text: d.reason || "Application details unavailable." }));
      return;
    }
    const sm = d.summary || {};
    const resources = d.resources || [];
    const conditions = d.conditions || [];
    const onlyIssues = el("input", { type: "checkbox", checked: (sm.resourcesOutOfSync || 0) > 0 || (sm.resourcesUnhealthy || 0) > 0 });
    const qIn = el("input", { type: "search", placeholder: "Filter Kind / Namespace / Name…", style: "max-width:240px" });
    const tblSlot = el("div", { style: "max-height:360px;overflow:auto;margin-top:8px" });
    function paintRes() {
      const q = qIn.value.trim().toLowerCase();
      const io = onlyIssues.checked;
      const rows = resources.filter((r) => (!io || r.status !== "Synced" || (r.health && r.health !== "Healthy")) && (!q || `${r.kind} ${r.namespace} ${r.name} ${r.healthMessage}`.toLowerCase().includes(q)));
      tblSlot.textContent = "";
      tblSlot.appendChild(rows.length ? buildTable(["Kind", "Namespace", "Name", "Sync", "Health", "Message"], rows.slice(0, 200).map((r) => [
        el("span", { class: "mono", text: r.kind }),
        r.namespace || "cluster",
        el("strong", { class: "mono", text: r.name }),
        el("span", { class: `pill ${r.status === "Synced" ? "pill-ok" : "pill-warn"}`, text: r.status }),
        r.health ? el("span", { class: `pill ${r.health === "Healthy" ? "pill-ok" : "pill-warn"}`, text: r.health }) : "—",
        el("span", { style: "font-size:12px;color:var(--muted)", text: r.healthMessage || "—" }),
      ])) : el("div", { class: "callout ok", text: "All managed resources are Synced and Healthy." }));
    }
    onlyIssues.addEventListener("change", paintRes);
    qIn.addEventListener("input", paintRes);
    paintRes();
    holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:10px" },
      kpiCard("Sync / Health", `${d.syncStatus} / ${d.healthStatus}`, `${d.targetRevision || "HEAD"} @ ${d.revision || "?"}`),
      kpiCard("Managed Resources", `${sm.resourcesSynced || 0} / ${sm.resourcesTotal || 0} Synced`, `${sm.resourcesOutOfSync || 0} OutOfSync · ${sm.resourcesUnhealthy || 0} Unhealthy`),
      kpiCard("Operation Phase", d.operationPhase || "—", formatDate(d.finishedAt)),
    ));
    if (d.operationMessage) {
      holder.appendChild(el("div", { class: "callout info", style: "margin-bottom:10px", text: d.operationMessage }));
    }
    if (conditions.length) {
      holder.appendChild(el("div", { class: "callout warn", style: "margin-bottom:10px" },
        el("strong", { text: `Active Conditions (${conditions.length}): ` }),
        conditions.map((c) => `${c.type}: ${c.message}`).join(" · "),
      ));
    }
    holder.appendChild(el("div", { class: "page-actions", style: "margin-bottom:8px" },
      qIn,
      el("label", { style: "display:flex;align-items:center;gap:6px;font-size:12px" }, onlyIssues, "OutOfSync / Unhealthy only"),
      el("button", {
        class: "btn btn-sm",
        type: "button",
        text: "Export CSV",
        onclick: () => downloadCsv(`argocd-${appName}-resources.csv`, ["Kind", "Namespace", "Name", "Sync", "Health", "Message"], resources.map((r) => [r.kind, r.namespace, r.name, r.status, r.health, r.healthMessage])),
      }),
    ));
    holder.appendChild(tblSlot);
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(el("div", { class: "err-callout", text: e.message }));
  }
}

async function renderLiveCluster(container) {
  state.liveTab = state.liveTab || "workloads";
  container.appendChild(pageHeader(t("navLiveCluster"), t("liveClusterDesc"), "overview", [
    buildAutoRefreshControl(),
    el("button", { class: "btn btn-sm", type: "button", text: t("refresh"), onclick: () => renderView() }),
  ]));

  const tabs = [
    { id: "apps360", label: "Applications (360°)" },
    { id: "workloads", label: "Workloads & Pod Logs" },
    { id: "cronjobs", label: "CronJobs" },
    { id: "routing", label: "Networking, Ingresses & TLS" },
    { id: "alerts", label: "Alerts & PromQL" },
    { id: "cves", label: "Security CVEs & Hardening" },
    { id: "datastores", label: "Datastores & Storage" },
    { id: "pipelines", label: "GitLab CI & Registry" },
    { id: "argocd", label: "Argo CD GitOps Fleet" },
    { id: "backups", label: "Longhorn Backups & Snapshots" },
    { id: "db-access", label: "DB Access (Vault)" },
    { id: "nodes", label: "Nodes, ExternalSecrets & Events" },
  ];
  container.appendChild(el("div", { class: "tabs" }, tabs.map((tb) => el("button", {
    class: `tab-btn${state.liveTab === tb.id ? " active" : ""}`,
    type: "button",
    text: tb.label,
    onclick: () => { state.liveTab = tb.id; syncUrlHash(); renderView(); },
  }))));

  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);

  try {
    const [summary, workloads, argo, backups] = await Promise.all([
      apiGet("/live/cluster/summary").catch(() => ({ available: false })),
      apiGet("/live/workloads").catch(() => ({ available: false, deployments: [], pods: [] })),
      apiGet("/live/argocd/applications").catch(() => ({ available: false, applications: [] })),
      apiGet("/live/backups").catch(() => ({ available: false, backupVolumes: [], snapshots: [], pvcs: [] })),
    ]);
    slot.textContent = "";

    if (!summary.available) {
      slot.appendChild(el("div", { class: "callout warn" },
        el("div", { class: "callout-title", text: "In-cluster Kubernetes API credentials not mounted" }),
        el("div", { text: summary.reason || "Deploy cloud-control-plane with ServiceAccount token mounted to enable live cluster operations." }),
      ));
      return;
    }

    const c = summary.counts || {};
    slot.appendChild(el("div", { class: "kpi-grid" },
      kpiCard("Cluster Nodes", `${c.nodesReady || 0} / ${c.nodesTotal || 0}`, (summary.nodes || []).map((n) => n.kubeletVersion).filter(Boolean)[0] || "K3s"),
      kpiCard("Deployments Ready", `${c.deploymentsReady || 0} / ${c.deploymentsTotal || 0}`, `${c.podsRunning || 0} / ${c.podsTotal || 0} pods running`),
      kpiCard("Argo CD Apps", `${(argo.applications || []).filter((a) => a.syncStatus === "Synced" && a.healthStatus === "Healthy").length} / ${(argo.applications || []).length}`, "Synced & Healthy"),
      kpiCard("ExternalSecrets", `${c.externalSecretsReady || 0} / ${c.externalSecretsTotal || 0}`, `${(backups.backupVolumes || []).length} Longhorn backups`),
    ));

    if (state.liveTab === "apps360") {
      const [a360, envMat, appTrf] = await Promise.all([
        apiGet("/v1/live/apps").catch(() => ({ available: false, summary: {}, applications: [] })),
        apiGet("/v1/live/apps/environments").catch(() => ({ available: false, summary: {}, families: [] })),
        apiGet("/v1/live/routing/traffic?window=1h").catch(() => ({ available: false, services: [] })),
      ]);
      const trfByNs = new Map();
      for (const sv of ((appTrf && appTrf.services) || [])) {
        const k = `${sv.namespace || ""}/${sv.serviceName || ""}`;
        trfByNs.set(k, sv);
      }
      if (!a360.available) {
        slot.appendChild(el("div", { class: "card" }, el("div", { class: "callout info", text: "Live Application 360° catalog requires in-cluster Kubernetes & Argo CD access." })));
        return;
      }
      if (envMat && envMat.available && (envMat.families || []).length) {
        const ms = envMat.summary || {};
        const renderEnvCell = (cell) => {
          if (!cell) return el("span", { style: "color:var(--muted)", text: "—" });
          const ok = cell.syncStatus === "Synced" && cell.healthStatus === "Healthy";
          const tagsTxt = (cell.imageTags || []).slice(0, 2).join(", ");
          return el("div", { style: "display:flex;flex-direction:column;gap:3px" },
            el("div", { style: "display:flex;gap:4px;align-items:center;flex-wrap:wrap" },
              el("span", { class: `pill ${ok ? "pill-ok" : "pill-warn"}`, text: `${cell.podsReady}/${cell.podsTotal} · ${cell.syncStatus}` }),
              el("span", { class: "mono", style: "font-size:11px;color:var(--muted)", text: `rev ${cell.revision || "?"}` }),
            ),
            tagsTxt ? el("div", { class: "mono", style: "font-size:11px;color:var(--text-dim)", text: tagsTxt }) : null,
            el("div", { style: "display:flex;gap:4px;margin-top:2px" },
              el("button", { class: "btn btn-sm", type: "button", text: "Timeline", onclick: () => openLiveAppTimelineModal(cell.appName) }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Sync",
                onclick: async () => {
                  try {
                    await apiRequest("POST", `/live/argocd/applications/${encodeURIComponent(cell.appName)}/sync`, { sync: true });
                    toast(`Triggered live Argo CD sync on ${cell.appName}`, "ok");
                    renderView();
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
            ),
          );
        };
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Multi-Environment Promotion & Drift Matrix (${ms.familiesTotal || 0} app families)` }),
              el("div", { class: "card-sub", text: `${ms.multiEnvFamilies || 0} multi-env · ${ms.inSyncMultiEnv || 0} in-sync · ${ms.driftedFamilies || 0} with promotion/tag drift across int -> uat -> prod` }),
            ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Env Parity Audit",
              onclick: async () => {
                const eSlot = el("div", { class: "card-sub", text: "Comparing Deployments across apps-int, apps-uat, and apps (prod)…" });
                openModal("Live Multi-Environment Deployment Parity Audit", eSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/apps/parity");
                  const sm = res.summary || {};
                  const fams = res.families || [];
                  eSlot.textContent = "";
                  eSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("App Families", String(sm.familiesTotal || 0), `${sm.fullThreeTierParity || 0} full 3-tier parity`),
                    kpiCard("Tag Drift / Unstaged Prod", `${sm.tagDriftCount || 0} / ${sm.prodWithoutStaging || 0}`, "Across int / uat / prod"),
                  ));
                  const fmtTier = (tObj) => tObj ? `${tObj.ready}/${tObj.replicas} (${tObj.tag})` : "—";
                  eSlot.appendChild(buildTable(["Deployment", "int", "uat", "prod", "Parity"], fams.map((f) => [
                    el("strong", { class: "mono", text: f.name }),
                    el("span", { class: "mono", style: "font-size:11.5px", text: fmtTier(f.int) }),
                    el("span", { class: "mono", style: "font-size:11.5px", text: fmtTier(f.uat) }),
                    el("span", { class: "mono", style: "font-size:11.5px", text: fmtTier(f.prod) }),
                    el("span", { class: `pill ${f.prodWithoutStaging ? "pill-err" : (f.tagDrift ? "pill-warn" : "pill-ok")}`, text: f.prodWithoutStaging ? "No Staging" : (f.tagDrift ? "Tag Drift" : "Aligned") }),
                  ])));
                } catch (e) {
                  eSlot.textContent = "";
                  eSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Non-Prod Sleep/Wake…",
              onclick: () => {
                const nsSel = el("select", null,
                  el("option", { value: "apps-int", text: "apps-int (Integration)" }),
                  el("option", { value: "apps-uat", text: "apps-uat (UAT)" }),
                );
                const actSel = el("select", null,
                  el("option", { value: "sleep", text: "Sleep Environment (scale all Deployments -> 0)" }),
                  el("option", { value: "wake", text: "Wake Environment (scale all Deployments -> 1)" }),
                );
                const errEl = el("div");
                openModal("Non-Production Environment Sleep / Wake", el("div", null,
                  errEl,
                  el("div", { class: "callout info", style: "margin-bottom:10px", text: "Audited batch power control for non-production namespaces (apps-int / apps-uat). Production (apps/corp) and infra are strictly protected." }),
                  el("div", { class: "form-row" },
                    el("div", { class: "field" }, el("label", { text: "Target Non-Prod Namespace" }), nsSel),
                    el("div", { class: "field" }, el("label", { text: "Power Action" }), actSel),
                  ),
                ), [
                  el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
                  el("button", {
                    class: "btn btn-primary",
                    type: "button",
                    text: "Apply Power Action",
                    onclick: async () => {
                      errEl.textContent = "";
                      try {
                        const r = await apiRequest("POST", "/v1/live/apps/sleep-env", { namespace: nsSel.value, action: actSel.value });
                        closeModal();
                        toast(`${r.action.toUpperCase()} applied to ${r.scaledCount} Deployment(s) in ${r.namespace}`, "ok");
                        renderView();
                      } catch (e) { errEl.appendChild(renderActionableError(e)); }
                    },
                  }),
                ]);
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export Matrix CSV",
              onclick: () => downloadCsv(
                "swirl-env-promotion-matrix.csv",
                ["Family", "Parity", "INT_Rev", "INT_Tags", "UAT_Rev", "UAT_Tags", "PROD_Rev", "PROD_Tags", "CORP_Rev", "DriftReasons"],
                (envMat.families || []).map((f) => {
                  const e = f.environments || {};
                  return [
                    f.family, f.parity,
                    e.int ? e.int.revision : "", e.int ? (e.int.imageTags || []).join(";") : "",
                    e.uat ? e.uat.revision : "", e.uat ? (e.uat.imageTags || []).join(";") : "",
                    e.prod ? e.prod.revision : "", e.prod ? (e.prod.imageTags || []).join(";") : "",
                    e.corp ? e.corp.revision : "", (f.driftReasons || []).join(" | "),
                  ];
                }),
              ),
            }),
          ),
          ),
          buildTable(
            ["Application Family", "INT (apps-int)", "UAT (apps-uat)", "PROD (apps)", "CORP", "Parity / Drift"],
            (envMat.families || []).map((f) => {
              const e = f.environments || {};
              const pillCls = f.parity === "drift" ? "pill-warn" : (f.parity === "in-sync" ? "pill-ok" : "pill-muted");
              const parityLbl = f.parity === "drift" ? "Promotion Drift" : (f.parity === "in-sync" ? "In-Sync" : "Single Env");
              return [
                el("strong", { class: "mono", text: f.family }),
                renderEnvCell(e.int),
                renderEnvCell(e.uat),
                renderEnvCell(e.prod),
                renderEnvCell(e.corp),
                el("div", { style: "display:flex;flex-direction:column;gap:4px" },
                  el("span", { class: `pill ${pillCls}`, text: parityLbl }),
                  ...(f.driftReasons || []).slice(0, 2).map((r) => el("span", { class: "mono", style: "font-size:11px;color:var(--muted)", text: r })),
                ),
              ];
            }),
          ),
        ));
      }
      const sm = a360.summary || {};
      const list = a360.applications || [];
      const envSel = el("select", { style: "max-width:160px" },
        el("option", { value: "", text: `All envs (${list.length})` }),
        el("option", { value: "prod", text: "Production" }),
        el("option", { value: "uat", text: "UAT" }),
        el("option", { value: "int", text: "Integration" }),
        el("option", { value: "corp", text: "Corp" }),
      );
      const qIn = el("input", { type: "search", placeholder: "Search applications or URLs…", style: "max-width:240px" });
      const cardsGrid = el("div", { class: "grid-2" });
      function paintApps360() {
        const ef = envSel.value;
        const q = qIn.value.trim().toLowerCase();
        const rows = list.filter((a) => (!ef || a.environment === ef) && (!q || `${a.name} ${a.namespace} ${(a.urls || []).join(" ")}`.toLowerCase().includes(q)));
        cardsGrid.textContent = "";
        if (!rows.length) {
          cardsGrid.appendChild(el("div", { class: "card-sub", text: "No deployed applications match the current filter." }));
          return;
        }
        for (const a of rows) {
          const isSynced = a.syncStatus === "Synced" && a.healthStatus === "Healthy";
          const primaryUrl = (a.urls && a.urls[0]) || "";
          const firstPod = (a.pods && a.pods[0]) || null;
          const firstDep = (a.deployments && a.deployments[0]) || null;
          const cardActions = el("div", { class: "page-actions", style: "margin-top:10px;flex-wrap:wrap" });
          if (primaryUrl && /^https:\/\//.test(primaryUrl)) {
            cardActions.appendChild(el("a", { class: "btn btn-sm btn-primary", href: primaryUrl, target: "_blank", rel: "noopener noreferrer", text: "Open App ↗" }));
          }
          if (firstPod) {
            cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Live Logs", onclick: () => openLivePodLogsModal(firstPod) }));
          }
          if (firstDep) {
            cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Rollout", onclick: () => openLiveRolloutWatchModal(firstDep.namespace, firstDep.name) }));
            cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "All Pods Logs", onclick: () => openLiveDeploymentLogsModal(firstDep.namespace, firstDep.name) }));
            cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Error Patterns", onclick: () => openLiveDeploymentErrorsModal(firstDep.namespace, firstDep.name) }));
            cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Inspect Spec", onclick: () => openLiveWorkloadDetailModal(firstDep.namespace, "deployment", firstDep.name) }));
          }
          cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Timeline", onclick: () => openLiveAppTimelineModal(a.name) }));
          cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Argo CD Tree", onclick: () => openLiveArgocdDetailsModal(a.name) }));
          cardActions.appendChild(el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Sync GitOps",
            onclick: async () => {
              try {
                await apiRequest("POST", `/live/argocd/applications/${encodeURIComponent(a.name)}/sync`, { sync: true });
                toast(`Triggered live Argo CD sync on ${a.name}`, "ok");
                renderView();
              } catch (e) { toast(e.message, "err"); }
            },
          }));
          cardsGrid.appendChild(el("div", { class: "card", style: "margin-bottom:0" },
            el("div", { class: "card-header" },
              el("div", null,
                el("h3", { class: "card-title", text: a.name }),
                el("div", { class: "mono", style: "font-size:11.5px;color:var(--muted)", text: `${a.namespace} · rev ${a.revision || "?"} · ${a.managedResourcesTotal || 0} K8s resources` }),
              ),
              el("div", { style: "display:flex;gap:5px;flex-wrap:wrap" },
                el("span", { class: `pill ${a.environment === "prod" ? "pill-info" : "pill-muted"}`, text: a.environment.toUpperCase() }),
                (() => {
                  let rpsSum = 0; let err5 = 0; let p95Max = null; let matched = false;
                  const depNames = new Set((a.deployments || []).map((d) => d.name));
                  for (const sv of ((appTrf && appTrf.services) || [])) {
                    if (sv.namespace === a.namespace && (depNames.has(sv.serviceName) || String(sv.serviceName || "").includes(String(a.name || "").replace(/-(int|uat|prod)$/, "")))) {
                      matched = true;
                      rpsSum += Number(sv.rps5m || 0);
                      err5 += Number(sv.count5xx || 0);
                      if (sv.p95LatencyMs != null) p95Max = p95Max == null ? sv.p95LatencyMs : Math.max(p95Max, sv.p95LatencyMs);
                    }
                  }
                  if (!matched) return null;
                  return el("span", {
                    class: `pill ${err5 > 0 ? "pill-err" : "pill-muted"} mono`,
                    text: `${rpsSum.toFixed(2)}/s${p95Max != null ? ` · P95 ${Math.round(p95Max)}ms` : ""}${err5 > 0 ? ` · ${err5}×5xx` : ""}`,
                  });
                })(),
                el("span", { class: `pill ${isSynced ? "pill-ok" : "pill-warn"}`, text: `${a.syncStatus} / ${a.healthStatus}` }),
                a.slo6hPct != null ? el("span", { class: `pill ${a.slo6hPct >= 99.5 ? "pill-ok" : "pill-warn"}`, text: `${a.slo6hPct}% SLO` }) : null,
              ),
            ),
            el("div", { class: "mono", style: "font-size:12px;margin-bottom:8px;color:var(--muted)" },
              `Pods: ${a.podsReady}/${a.podsTotal} Ready (${a.restartsTotal || 0} restarts) · CPU: ${a.cpuMillicores != null ? `${a.cpuMillicores}m` : "—"} · RAM: ${a.memoryMiB != null ? `${a.memoryMiB} MiB` : "—"} · Vault ES: ${a.externalSecretsReady}/${a.externalSecretsTotal}`,
            ),
            (a.urls && a.urls.length) ? el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px" },
              ...a.urls.map((u) => el("a", { href: u, target: "_blank", rel: "noopener noreferrer", class: "pill pill-muted mono", text: u.replace("https://", "") })),
            ) : null,
            (a.deployments && a.deployments.length) ? el("div", { style: "display:flex;gap:6px;flex-wrap:wrap" },
              ...a.deployments.map((d) => el("span", { class: `pill ${d.readyReplicas >= d.replicas && d.replicas > 0 ? "pill-ok" : "pill-warn"} mono`, text: `${d.name} (${d.readyReplicas}/${d.replicas})` })),
            ) : null,
            cardActions,
          ));
        }
      }
      envSel.addEventListener("change", paintApps360);
      qIn.addEventListener("input", paintApps360);
      paintApps360();
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Deployed Applications 360° (${sm.totalApps || 0} apps)` }),
            el("div", { class: "card-sub", text: `${sm.healthyApps || 0}/${sm.totalApps || 0} Synced & Healthy · ${sm.totalPodsReady || 0}/${sm.totalPods || 0} pods ready · ${sm.totalCpuMillicores != null ? `${sm.totalCpuMillicores}m CPU · ${sm.totalMemoryMiB} MiB RAM` : "Live Argo CD + K8s + Prometheus join"}` }),
          ),
          el("div", { class: "page-actions" },
            envSel,
            qIn,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-apps-360.csv", ["Application", "Environment", "Namespace", "Sync", "Health", "Revision", "PodsReady", "PodsTotal", "CpuMillicores", "MemoryMiB", "Slo6hPct", "URLs"], list.map((a) => [a.name, a.environment, a.namespace, a.syncStatus, a.healthStatus, a.revision, a.podsReady, a.podsTotal, a.cpuMillicores ?? "", a.memoryMiB ?? "", a.slo6hPct ?? "", (a.urls || []).join(";")])),
            }),
          ),
        ),
        cardsGrid,
      ));
      return;
    }

    if (state.liveTab === "workloads") {
      const [rstRes, thrRes, schRes, ageRes, stRes] = await Promise.all([
        apiGet("/v1/live/workloads/restarts").catch(() => ({ available: false, summary: {}, items: [] })),
        apiGet("/v1/live/workloads/throttling").catch(() => ({ available: false, summary: {}, items: [] })),
        apiGet("/v1/live/workloads/scheduling").catch(() => ({ available: false, summary: {}, pendingPods: [], bestEffortPods: [] })),
        apiGet("/v1/live/workloads/age-audit").catch(() => ({ available: false, summary: {}, oldestPods: [] })),
        apiGet("/v1/live/workloads/stuck-pods").catch(() => ({ available: false, summary: {}, pods: [] })),
      ]);
      if (schRes && schRes.available && schRes.summary) {
        const ss = schRes.summary;
        const ag = (ageRes && ageRes.summary) || {};
        const stSm = (stRes && stRes.summary) || {};
        slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
          kpiCard("QoS Guaranteed / Burstable", `${ss.guaranteedPods || 0} / ${ss.burstablePods || 0}`, `${ss.activePods || 0} active pods (${ss.bestEffortPods || 0} BestEffort)`),
          kpiCard("Pending / Unscheduled", String(ss.pendingPods || 0), (schRes.pendingPods || []).map((p) => `${p.namespace}/${p.pod}`).slice(0, 2).join(", ") || "All pods scheduled"),
          kpiCard("Pod Runtime Age", `Avg ${ag.avgAgeDays ?? 0}d · Max ${ag.maxAgeDays ?? 0}d`, `${ag.under24h || 0} <24h · ${ag.staleOver30d || 0} stale >30d`),
          kpiCard("Stuck / Evicted Pods", String(stSm.stuckTotal || 0), stSm.stuckTotal ? `${stSm.critical || 0} critical · ${stSm.staleCompleted || 0} stale completed` : "Zero stuck or evicted pods"),
        ));
      }
      if (stRes && stRes.available && (stRes.pods || []).length) {
        const stSm = stRes.summary || {};
        const stPods = stRes.pods || [];
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Stuck / Evicted / Stale Pod Hygiene (${stSm.stuckTotal || stPods.length})` }),
              el("div", { class: "card-sub", text: `${stSm.critical || 0} critical · ${stSm.warning || 0} warning · ${stSm.staleCompleted || 0} stale Completed pods` }),
            ),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-stuck-pods.csv", ["Namespace", "Pod", "Category", "Severity", "Reason", "Owner", "AgeMin", "Hint"], stPods.map((p) => [p.namespace, p.pod, p.category, p.severity, p.reason, p.ownerKind, p.ageMinutes, p.hint])),
            }),
          ),
          buildTable(["Namespace", "Pod", "Category", "Age", "Remediation Hint", "Action"], stPods.slice(0, 25).map((p) => [
            el("span", { class: "pill pill-muted mono", text: p.namespace }),
            el("strong", { class: "mono", style: "font-size:12px", text: p.pod }),
            el("span", { class: `pill ${p.severity === "critical" ? "pill-err" : (p.severity === "warning" ? "pill-warn" : "pill-info")}`, text: p.category }),
            `${p.ageMinutes}m`,
            el("span", { style: "font-size:12px;color:var(--muted)", text: p.hint }),
            el("div", { class: "page-actions" },
              el("button", { class: "btn btn-sm", type: "button", text: "Logs", onclick: () => openLivePodLogsModal({ namespace: p.namespace, name: p.pod, containers: [] }) }),
              p.canRecreate ? el("button", {
                class: "btn btn-sm btn-danger",
                type: "button",
                text: "Recreate",
                onclick: async () => {
                  try {
                    await apiRequest("DELETE", `/v1/live/pods/${encodeURIComponent(p.namespace)}/${encodeURIComponent(p.pod)}`);
                    toast(`Recreated stuck pod ${p.namespace}/${p.pod}`, "ok");
                    renderView();
                  } catch (e) { toast(e.message, "err"); }
                },
              }) : null,
            ),
          ])),
        ));
      }
      if (thrRes && thrRes.available && (thrRes.items || []).length) {
        const ts = thrRes.summary || {};
        const tItems = thrRes.items || [];
        const hotItems = tItems.filter((x) => x.severity !== "ok");
        const shownThr = hotItems.length ? hotItems : tItems.slice(0, 10);
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Container CPU CFS Throttling & Memory Pressure (${ts.containersObserved || tItems.length} containers)` }),
              el("div", { class: "card-sub", text: `CPU throttled >=10%: ${ts.throttledOver10Pct || 0} (peak ${ts.maxThrottlePct ?? 0}%) · Memory >=75% of limit: ${ts.memPressureOver75Pct || 0} (peak ${ts.maxMemPressurePct ?? 0}%)` }),
            ),
            el("div", { class: "page-actions" },
              el("span", { class: `pill ${(ts.throttledOver25Pct || 0) + (ts.memPressureOver85Pct || 0) > 0 ? "pill-err" : ((ts.throttledOver10Pct || 0) + (ts.memPressureOver75Pct || 0) > 0 ? "pill-warn" : "pill-ok")}`, text: hotItems.length ? `${hotItems.length} Hot Container(s)` : "No Severe Pressure" }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv("swirl-container-throttling.csv", ["Namespace", "Pod", "Container", "CpuThrottlePct", "ThrottledSecPerMin", "MemoryMiB", "MemoryLimitMiB", "MemPressurePct", "Severity"], tItems.map((x) => [x.namespace, x.pod, x.container, x.cpuThrottlePct, x.throttledSecPerMin, x.memoryMiB, x.memoryLimitMiB ?? "", x.memoryPressurePct ?? "", x.severity])),
              }),
            ),
          ),
          buildTable(["Namespace", "Pod / Container", "CPU CFS Throttle (5m)", "Memory vs Limit", "Severity", "Charts"], shownThr.slice(0, 15).map((x) => {
            const pRef = { namespace: x.namespace, name: x.pod, containers: [x.container] };
            const sCls = x.severity === "critical" ? "pill-err" : (x.severity === "warning" ? "pill-warn" : "pill-ok");
            return [
              el("span", { class: "pill pill-muted mono", text: x.namespace }),
              el("div", null, el("strong", { class: "mono", style: "font-size:12px", text: x.pod }), el("div", { class: "mono card-sub", text: x.container })),
              el("span", { class: `pill ${x.cpuThrottlePct >= 25 ? "pill-err" : (x.cpuThrottlePct >= 10 ? "pill-warn" : "pill-ok")} mono`, text: `${x.cpuThrottlePct}% (${x.throttledSecPerMin}s/m)` }),
              el("span", { class: `pill ${x.memoryPressurePct != null && x.memoryPressurePct >= 85 ? "pill-err" : (x.memoryPressurePct != null && x.memoryPressurePct >= 75 ? "pill-warn" : "pill-muted")} mono`, text: x.memoryLimitMiB ? `${x.memoryMiB}/${x.memoryLimitMiB} MiB (${x.memoryPressurePct}%)` : `${x.memoryMiB} MiB (no limit)` }),
              el("span", { class: `pill ${sCls}`, text: x.severity }),
              el("button", { class: "btn btn-sm", type: "button", text: "Charts", onclick: () => openLivePodDetailModal(pRef) }),
            ];
          })),
        ));
      }
      if (rstRes && rstRes.available && (rstRes.items || []).length) {
        const rs = rstRes.summary || {};
        const rItems = rstRes.items || [];
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Container Restart & OOMKill Forensics (${rs.containersAffected || rItems.length} containers · ${rs.totalRestarts || 0} restarts)` }),
              el("div", { class: "card-sub", text: `OOMKilled: ${rs.oomKilledCount || 0} · CrashLoop/ImagePull: ${rs.crashLoopCount || 0} — inspect previous crash logs or pod memory charts directly.` }),
            ),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-container-restarts.csv", ["Namespace", "Pod", "Container", "Restarts", "WaitingReason", "LastReason", "ExitCode", "OOMKilled", "LastFinishedAt"], rItems.map((x) => [x.namespace, x.pod, x.container, x.restarts, x.waitingReason, x.lastTerminatedReason, x.lastExitCode ?? "", x.oomKilled ? "yes" : "no", x.lastFinishedAt])),
            }),
          ),
          buildTable(["Namespace", "Pod / Container", "Restarts", "Root Cause / Exit Code", "Last Crash", "Inspect"], rItems.slice(0, 25).map((x) => {
            const pRef = { namespace: x.namespace, name: x.pod, containers: [x.container] };
            const pillCls = (x.oomKilled || x.crashLoop) ? "pill-err" : "pill-warn";
            const cause = x.waitingReason || x.lastTerminatedReason || "Restarted";
            return [
              el("span", { class: "pill pill-muted mono", text: x.namespace }),
              el("div", null, el("strong", { class: "mono", text: x.pod }), el("div", { class: "mono card-sub", text: x.container })),
              el("span", { class: `pill ${pillCls} mono`, text: String(x.restarts) }),
              el("span", { class: `pill ${pillCls} mono`, text: x.lastExitCode != null ? `${cause} (exit ${x.lastExitCode})` : cause }),
              formatDate(x.lastFinishedAt),
              el("div", { class: "page-actions" },
                el("button", { class: "btn btn-sm", type: "button", text: "Logs", onclick: () => openLivePodLogsModal(pRef) }),
                el("button", { class: "btn btn-sm", type: "button", text: "Charts", onclick: () => openLivePodDetailModal(pRef) }),
              ),
            ];
          })),
        ));
      }
      const deps = workloads.deployments || [];
      const stss = workloads.statefulSets || [];
      const dss = workloads.daemonSets || [];
      const pods = workloads.pods || [];
      const nsSet = Array.from(new Set([...deps.map((d) => d.namespace), ...stss.map((s) => s.namespace), ...dss.map((d) => d.namespace), ...pods.map((p) => p.namespace)])).sort();
      const nsSel = el("select", { style: "max-width:170px" },
        el("option", { value: "", text: "All namespaces" }),
        ...nsSet.map((n) => el("option", { value: n, text: n })),
      );
      const qIn = el("input", { type: "search", placeholder: "Filter workloads & pods…", style: "max-width:240px" });
      const podSortSel = el("select", { style: "max-width:165px" },
        el("option", { value: "name", text: "Sort: Namespace/Name" }),
        el("option", { value: "ram", text: "Sort: Highest RAM" }),
        el("option", { value: "cpu", text: "Sort: Highest CPU" }),
        el("option", { value: "restarts", text: "Sort: Most Restarts" }),
      );
      const depSlot = el("div");
      const stsSlot = el("div");
      const podSlot = el("div");

      function paintWorkloads() {
        const ns = nsSel.value;
        const q = qIn.value.trim().toLowerCase();
        const fDeps = deps.filter((d) => (!ns || d.namespace === ns) && (!q || `${d.namespace}/${d.name} ${(d.images || []).join(" ")}`.toLowerCase().includes(q)));
        const fSts = stss.filter((s) => (!ns || s.namespace === ns) && (!q || `${s.namespace}/${s.name} ${(s.images || []).join(" ")}`.toLowerCase().includes(q)));
        const fDs = dss.filter((d) => (!ns || d.namespace === ns) && (!q || `${d.namespace}/${d.name} ${(d.images || []).join(" ")}`.toLowerCase().includes(q)));
        const fPods = pods.filter((p) => (!ns || p.namespace === ns) && (!q || `${p.namespace}/${p.name} ${p.phase}`.toLowerCase().includes(q)));
        const sortBy = podSortSel.value;
        if (sortBy === "ram") fPods.sort((a, b) => (b.memoryMiB ?? -1) - (a.memoryMiB ?? -1));
        else if (sortBy === "cpu") fPods.sort((a, b) => (b.cpuMillicores ?? -1) - (a.cpuMillicores ?? -1));
        else if (sortBy === "restarts") fPods.sort((a, b) => (b.restarts || 0) - (a.restarts || 0));

        depSlot.textContent = "";
        depSlot.appendChild(buildTable(["Namespace", "Deployment", "Replicas", "Image", "Live Actions"], fDeps.map((d) => {
          const isSleeping = d.replicas === 0;
          const repPill = el("span", {
            class: `pill ${isSleeping ? "pill-muted" : (d.readyReplicas >= d.replicas ? "pill-ok" : "pill-warn")}`,
            text: isSleeping ? "0/0 (sleeping)" : `${d.readyReplicas}/${d.replicas}`,
          });
          const shortImg = (d.images && d.images[0] ? d.images[0].split("@")[0].split("/").slice(-2).join("/") : "—");
          const actions = el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm", type: "button", text: "Inspect", onclick: () => openLiveWorkloadDetailModal(d.namespace, "deployment", d.name) }),
            el("button", { class: "btn btn-sm", type: "button", text: "Rollout", onclick: () => openLiveRolloutWatchModal(d.namespace, d.name) }),
            el("button", { class: "btn btn-sm", type: "button", text: "All Logs", onclick: () => openLiveDeploymentLogsModal(d.namespace, d.name) }),
            el("button", { class: "btn btn-sm", type: "button", text: "Errors", onclick: () => openLiveDeploymentErrorsModal(d.namespace, d.name) }),
          );
          if (d.canRestart) {
            actions.appendChild(el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Restart",
              onclick: async () => {
                try {
                  await apiRequest("POST", `/live/workloads/${encodeURIComponent(d.namespace)}/${encodeURIComponent(d.name)}/restart`, {});
                  toast(`Triggered live rollout restart on ${d.namespace}/${d.name}`, "ok");
                  openLiveRolloutWatchModal(d.namespace, d.name);
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (d.canSleep) {
            actions.appendChild(el("button", {
              class: `btn btn-sm ${isSleeping ? "btn-primary" : ""}`,
              type: "button",
              text: isSleeping ? "Wake (1)" : "Sleep (0)",
              onclick: async () => {
                const targetRep = isSleeping ? 1 : 0;
                try {
                  await apiRequest("POST", `/live/workloads/${encodeURIComponent(d.namespace)}/${encodeURIComponent(d.name)}/scale`, { replicas: targetRep });
                  toast(`Scaled ${d.namespace}/${d.name} to ${targetRep} replica(s)`, "ok");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }));
            actions.appendChild(el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Scale…",
              onclick: () => {
                const repIn = el("input", { type: "number", min: "0", max: "5", value: String(d.replicas || 1) });
                openModal(`Scale Non-Prod Deployment — ${d.namespace}/${d.name}`, el("div", null,
                  el("div", { class: "callout info", style: "margin-bottom:10px", text: `Live horizontal scaling for ${d.namespace}/${d.name} (0..5 replicas). Production & infra namespaces remain protected.` }),
                  el("div", { class: "field" }, el("label", { text: "Target Replicas (0 = sleep, 1..5 = active)" }), repIn),
                ), [
                  el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
                  el("button", {
                    class: "btn btn-primary",
                    type: "button",
                    text: "Apply Scale",
                    onclick: async () => {
                      try {
                        const targetRep = Math.max(0, Math.min(5, Number(repIn.value)));
                        await apiRequest("POST", `/live/workloads/${encodeURIComponent(d.namespace)}/${encodeURIComponent(d.name)}/scale`, { replicas: targetRep });
                        closeModal();
                        toast(`Scaled ${d.namespace}/${d.name} to ${targetRep} replica(s)`, "ok");
                        renderView();
                      } catch (e) { toast(e.message, "err"); }
                    },
                  }),
                ]);
              },
            }));
          } else if (!d.canRestart) {
            actions.appendChild(el("span", { class: "pill pill-muted", text: "Protected (read-only)" }));
          }
          return [d.namespace, el("strong", { text: d.name }), repPill, el("span", { class: "mono", text: shortImg }), actions];
        })));

        stsSlot.textContent = "";
        const combined = [
          ...fSts.map((s) => ({ kind: "StatefulSet", ns: s.namespace, name: s.name, ready: s.readyReplicas, total: s.replicas, img: (s.images && s.images[0]) || "" })),
          ...fDs.map((d) => ({ kind: "DaemonSet", ns: d.namespace, name: d.name, ready: d.ready, total: d.desired, img: (d.images && d.images[0]) || "" })),
        ];
        stsSlot.appendChild(combined.length ? buildTable(["Namespace", "Kind", "Name", "Ready", "Image", "Action"], combined.map((w) => [
          w.ns,
          el("span", { class: "pill pill-info", text: w.kind }),
          el("strong", { text: w.name }),
          el("span", { class: `pill ${w.ready >= w.total && w.total > 0 ? "pill-ok" : "pill-warn"}`, text: `${w.ready}/${w.total}` }),
          el("span", { class: "mono", text: w.img ? w.img.split("@")[0].split("/").slice(-2).join("/") : "—" }),
          el("button", { class: "btn btn-sm", type: "button", text: "Inspect", onclick: () => openLiveWorkloadDetailModal(w.ns, w.kind.toLowerCase(), w.name) }),
        ])) : el("div", { class: "card-sub", text: "No matching StatefulSets or DaemonSets." }));

        podSlot.textContent = "";
        podSlot.appendChild(buildTable(["Namespace", "Pod", "Status", "Restarts", "Live CPU / RAM", "Logs / Exec"], fPods.map((p) => {
          const isMutablePod = ["apps", "apps-int", "apps-uat", "corp"].includes(p.namespace);
          const btns = el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm", type: "button", text: "Inspect", onclick: () => openLivePodDetailModal(p) }),
            el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Live Logs", onclick: () => openLivePodLogsModal(p) }),
          );
          if (isMutablePod) {
            btns.appendChild(el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Audited Exec",
              onclick: () => openLivePodExecModal(p),
            }));
            btns.appendChild(el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Recreate",
              onclick: () => {
                openModal(`Recreate Controller-Owned Pod — ${p.namespace}/${p.name}`, el("div", null,
                  el("div", { class: "callout warn", text: `Deletes pod ${p.namespace}/${p.name} so its owning ReplicaSet/StatefulSet immediately schedules a fresh replacement. Refused on standalone pods and protected infra namespaces.` }),
                ), [
                  el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
                  el("button", {
                    class: "btn btn-danger",
                    type: "button",
                    text: "Delete & Recreate Pod",
                    onclick: async () => {
                      try {
                        const r = await apiRequest("DELETE", `/v1/live/pods/${encodeURIComponent(p.namespace)}/${encodeURIComponent(p.name)}`);
                        closeModal();
                        toast(`Deleted ${r.namespace}/${r.pod} (controller ${r.ownerKind}/${r.ownerName} recreating)`, "warn");
                        renderView();
                      } catch (e) { toast(e.message, "err"); }
                    },
                  }),
                ]);
              },
            }));
          }
          const usageTxt = (p.cpuMillicores != null || p.memoryMiB != null)
            ? `${p.cpuMillicores != null ? `${p.cpuMillicores}m` : "—"} · ${p.memoryMiB != null ? `${p.memoryMiB} MiB` : "—"}`
            : ((p.containers || []).join(", ") || "—");
          const usageHot = (p.memoryMiB != null && p.memoryMiB >= 1536) || (p.cpuMillicores != null && p.cpuMillicores >= 1000);
          return [
            p.namespace,
            el("span", { class: "mono", text: p.name }),
            el("span", { class: `pill ${p.ready ? "pill-ok" : (p.phase === "Succeeded" ? "pill-info" : "pill-warn")}`, text: p.ready ? "Ready" : p.phase }),
            el("span", { class: `pill ${p.restarts > 3 ? "pill-warn" : "pill-muted"}`, text: String(p.restarts) }),
            el("span", { class: `mono ${usageHot ? "pill pill-warn" : ""}`, text: usageTxt }),
            btns,
          ];
        })));
      }

      nsSel.addEventListener("change", paintWorkloads);
      qIn.addEventListener("input", paintWorkloads);
      podSortSel.addEventListener("change", paintWorkloads);
      paintWorkloads();

      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Kubernetes Deployments (${deps.length})` }),
            el("div", { class: "card-sub", text: "Restart triggers a real rolling restart; Sleep/Wake scales non-prod (apps-int, apps-uat) Deployments live while prod & infra remain protected." }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "24h Crash Rate",
              onclick: async () => {
                const cSlot = el("div", { class: "card-sub", text: "Querying live 1h and 24h container restart velocity from Prometheus…" });
                openModal("Live 1h / 24h Active Container Crash-Rate Detector", cSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/crash-rate");
                  const sm = res.summary || {};
                  const rows = res.containers || [];
                  cSlot.textContent = "";
                  cSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Crashing Now (1h)", String(sm.activeCrashing1h || 0), `${sm.restarted24h || 0} restarted in 24h`),
                    kpiCard("Total Restarts (24h)", String(sm.totalRestarts24h || 0), "Active container churn"),
                  ));
                  cSlot.appendChild(rows.length ? buildTable(["Namespace / Pod", "Container", "1h Restarts", "24h Restarts", "Severity"], rows.map((x) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: `${x.namespace}/${x.pod}` }),
                    el("span", { class: "mono", text: x.container }),
                    String(x.restarts1h),
                    String(x.restarts24h),
                    el("span", { class: `pill ${x.severity === "critical" ? "pill-err" : (x.severity === "warning" ? "pill-warn" : "pill-info")}`, text: x.severity }),
                  ])) : el("div", { class: "callout ok", text: "Zero container restarts recorded across the cluster in the past 24 hours." }));
                } catch (e) {
                  cSlot.textContent = "";
                  cSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "CPU Limit Risk",
              onclick: async () => {
                const cSlot = el("div", { class: "card-sub", text: "Comparing live 15m container CPU usage against configured CPU limits…" });
                openModal("Live Container CPU Limit & Throttling Risk Audit", cSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/cpu-limits");
                  const sm = res.summary || {};
                  const rows = res.containers || [];
                  cSlot.textContent = "";
                  cSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Throttling Risk (>=75%)", String(sm.throttlingRiskCount || 0), `${sm.containersEvaluated || 0} containers`),
                    kpiCard("Peak Limit % / Over-Req", `${sm.maxLimitPct ?? 0}%`, `${sm.overRequestedCount || 0} over-requested`),
                  ));
                  cSlot.appendChild(buildTable(["Namespace / Pod", "Container", "Used / Req / Lim", "Limit %", "Status"], rows.slice(0, 45).map((x) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: `${x.namespace}/${x.pod}` }),
                    el("span", { class: "mono", text: x.container }),
                    `${x.usedCores} / ${x.reqCores} / ${x.limCores}`,
                    x.limitPct != null ? `${x.limitPct}%` : "—",
                    el("span", { class: `pill ${x.status === "throttling-risk" ? "pill-err" : (x.status === "over-requested" ? "pill-warn" : "pill-ok")}`, text: x.status }),
                  ])));
                } catch (e) {
                  cSlot.textContent = "";
                  cSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Memory Leak Radar",
              onclick: async () => {
                const mSlot = el("div", { class: "card-sub", text: "Analyzing 6h container memory working-set growth slopes…" });
                openModal("Live 6h Container Memory Leak & OOM Slope Radar", mSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/memory-leaks");
                  const sm = res.summary || {};
                  const rows = res.suspects || [];
                  mSlot.textContent = "";
                  mSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Growing Containers (>2 MiB/h)", String(sm.suspectsCount || 0), `${sm.criticalCount || 0} critical · ${sm.warningCount || 0} warning`),
                    kpiCard("Steepest Slope", `+${sm.maxSlopeMiBPerHour ?? 0} MiB/h`, "6h linear derivative"),
                  ));
                  mSlot.appendChild(rows.length ? buildTable(["Namespace / Pod", "Container", "Slope (MiB/h)", "Current / Limit", "Est. OOM", "Severity"], rows.map((x) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: `${x.namespace}/${x.pod}` }),
                    el("span", { class: "mono", text: x.container }),
                    el("strong", { class: "mono", text: `+${x.slopeMiBPerHour}` }),
                    `${x.currentMiB} / ${x.limitMiB ?? "∞"} MiB`,
                    x.estHoursToOom != null ? `${x.estHoursToOom}h` : "—",
                    el("span", { class: `pill ${x.severity === "critical" ? "pill-err" : (x.severity === "warning" ? "pill-warn" : "pill-info")}`, text: x.severity }),
                  ])) : el("div", { class: "callout ok", text: "Zero containers exhibiting steady >2 MiB/h memory growth over the past 6 hours." }));
                } catch (e) {
                  mSlot.textContent = "";
                  mSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Cold-Start Boot Times",
              onclick: async () => {
                const bSlot = el("div", { class: "card-sub", text: "Profiling PodScheduled -> Ready boot durations across running pods…" });
                openModal("Live Pod Cold-Start & Startup Duration Profiler", bSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/boot-times");
                  const sm = res.summary || {};
                  const podsB = res.slowestPods || [];
                  bSlot.textContent = "";
                  bSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Avg / P95 Boot", `${sm.avgBootSeconds ?? 0}s / ${sm.p95BootSeconds ?? 0}s`, `${sm.podsMeasured || 0} pods measured`),
                    kpiCard("Slowest / >60s", `${sm.maxBootSeconds ?? 0}s`, `${sm.slowOver60s || 0} pod(s) >60s`),
                  ));
                  bSlot.appendChild(buildTable(["Namespace", "Pod", "Boot Duration", "Speed"], podsB.map((p) => [
                    el("span", { class: "pill pill-muted mono", text: p.namespace }),
                    el("strong", { class: "mono", style: "font-size:12px", text: p.pod }),
                    el("span", { class: "mono", text: `${p.bootSeconds}s` }),
                    el("span", { class: `pill ${p.status === "fast" ? "pill-ok" : (p.status === "watch" ? "pill-warn" : "pill-err")}`, text: p.status }),
                  ])));
                } catch (e) {
                  bSlot.textContent = "";
                  bSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Limits & OOM-Bomb Audit",
              onclick: async () => {
                const lSlot = el("div", { class: "card-sub", text: "Auditing running containers for missing CPU/Memory limits and extreme burst ratios…" });
                openModal("Live Container Resource Limits & OOM-Bomb Audit", lSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/limits-audit");
                  lSlot.textContent = "";
                  const smL = res.summary || {};
                  const fRows = res.findings || [];
                  lSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Governance Score", `${smL.governanceScore ?? 100} / 100`, `${smL.fullyGoverned || 0} / ${smL.containersAudited || 0} clean`),
                    kpiCard("Unbounded Memory", String(smL.unboundedMemLimit || 0), "OOM-bomb risk"),
                    kpiCard("Missing CPU / RAM Req", `${smL.missingCpuRequest || 0} / ${smL.missingMemRequest || 0}`, `${smL.extremeBurstRatios || 0} extreme burst`),
                  ));
                  if (fRows.length) {
                    lSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                      el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Export CSV",
                        onclick: () => downloadCsv("swirl-limits-audit.csv", ["Namespace", "Pod", "Container", "Severity", "CpuReq", "CpuLim", "MemReqMiB", "MemLimMiB", "Gaps"], fRows.map((x) => [x.namespace, x.pod, x.container, x.severity, x.cpuRequestCores, x.cpuLimitCores, x.memRequestMiB, x.memLimitMiB, (x.gaps || []).join(";")])),
                      }),
                    ));
                    lSlot.appendChild(buildTable(["Namespace / Pod", "Container", "CPU Req/Lim", "RAM Req/Lim", "Gaps"], fRows.slice(0, 60).map((x) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: `${x.namespace}/${x.pod}` }),
                      el("span", { class: "mono", text: x.container }),
                      el("span", { class: "mono", style: "font-size:12px", text: `${x.cpuRequestCores} / ${x.cpuLimitCores}` }),
                      el("span", { class: "mono", style: "font-size:12px", text: `${x.memRequestMiB} / ${x.memLimitMiB} MiB` }),
                      el("span", { class: `pill ${x.severity === "critical" ? "pill-err" : "pill-warn"}`, text: (x.gaps || []).join(", ") }),
                    ])));
                  } else {
                    lSlot.appendChild(el("div", { class: "callout ok", text: "100/100 — Every running container defines bounded CPU/Memory requests and limits." }));
                  }
                } catch (e) {
                  lSlot.textContent = "";
                  lSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Rollout Health",
              onclick: async () => {
                const rSlot = el("div", { class: "card-sub", text: "Auditing Deployment, StatefulSet, and DaemonSet rollout health across readable namespaces…" });
                openModal("Live Fleet Rollout Health & Stall Detector", rSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/rollouts-audit");
                  rSlot.textContent = "";
                  const smR = res.summary || {};
                  const rows = res.workloads || [];
                  rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Fleet Ready", `${smR.readyPct ?? 100}%`, `${smR.healthy || 0} / ${smR.workloadsTotal || 0} healthy`),
                    kpiCard("Stalled / Progressing", `${smR.stalled || 0} / ${smR.progressing || 0}`, `${smR.scaledToZero || 0} scaled-to-zero`),
                  ));
                  rSlot.appendChild(buildTable(["Workload", "Desired / Updated / Ready", "Generation", "State", "Detail"], rows.slice(0, 60).map((w) => [
                    el("div", null, el("strong", { class: "mono", style: "font-size:12px", text: `${w.namespace}/${w.name}` }), el("div", { class: "card-sub", text: w.kind })),
                    el("span", { class: "mono", text: `${w.desired} / ${w.updated} / ${w.ready}` }),
                    el("span", { class: "mono", text: `obs ${w.observedGeneration} / gen ${w.generation}` }),
                    el("span", { class: `pill ${w.state === "healthy" ? "pill-ok" : (w.state === "scaled-to-zero" ? "pill-muted" : (w.state === "progressing" ? "pill-warn" : "pill-err"))}`, text: w.state }),
                    w.reason || "—",
                  ])));
                } catch (e) {
                  rSlot.textContent = "";
                  rSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Probe & Zero-Downtime Audit",
              onclick: async () => {
                const pSlot = el("div", { class: "card-sub", text: "Auditing readiness/liveness/startup probes, preStop hooks, and single-replica production workloads…" });
                openModal("Live Workload Probe & Zero-Downtime Reliability Audit", pSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/probes-audit");
                  pSlot.textContent = "";
                  if (!res || !res.available) {
                    pSlot.appendChild(el("div", { class: "callout warn", text: "Probe audit unavailable." }));
                    return;
                  }
                  const sm = res.summary || {};
                  const rows = res.workloads || [];
                  pSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Avg Reliability Score", `${sm.avgReliabilityScore ?? 0} / 100`, `${sm.workloadsAudited || 0} workloads`),
                    kpiCard("Full Probe Coverage", `${sm.fullyProbeCovered || 0} / ${sm.workloadsAudited || 0}`, `Readiness + Liveness`),
                    kpiCard("Missing Readiness / Liveness", `${sm.missingReadiness || 0} / ${sm.missingLiveness || 0}`, `${sm.singleReplicaProd || 0} single-replica prod`),
                  ));
                  pSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-probes-audit.csv", ["Namespace", "Kind", "Name", "Replicas", "Readiness", "Liveness", "PreStop", "Score", "Gaps"], rows.map((w) => [w.namespace, w.kind, w.name, w.replicas, w.hasReadiness ? "yes" : "no", w.hasLiveness ? "yes" : "no", w.hasPreStop ? "yes" : "no", w.reliabilityScore, (w.gaps || []).join("; ")])),
                    }),
                  ));
                  pSlot.appendChild(buildTable(["Workload", "Score", "Readiness", "Liveness", "preStop", "Gaps"], rows.slice(0, 60).map((w) => [
                    el("div", null, el("strong", { class: "mono", style: "font-size:12px", text: `${w.namespace}/${w.name}` }), el("div", { class: "card-sub", text: `${w.kind} · replicas=${w.replicas}` })),
                    el("span", { class: `pill ${w.reliabilityScore >= 85 ? "pill-ok" : (w.reliabilityScore >= 60 ? "pill-warn" : "pill-err")} mono`, text: String(w.reliabilityScore) }),
                    el("span", { class: `pill ${w.hasReadiness ? "pill-ok" : "pill-err"}`, text: w.hasReadiness ? "Yes" : "No" }),
                    el("span", { class: `pill ${w.hasLiveness ? "pill-ok" : "pill-warn"}`, text: w.hasLiveness ? "Yes" : "No" }),
                    el("span", { class: `pill ${w.hasPreStop ? "pill-ok" : "pill-muted"}`, text: w.hasPreStop ? "Yes" : "No" }),
                    el("span", { style: "font-size:11.5px;color:var(--muted)", text: (w.gaps || []).join(", ") || "Clean" }),
                  ])));
                } catch (e) {
                  pSlot.textContent = "";
                  pSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            nsSel,
            qIn,
          ),
        ),
        depSlot,
      ));
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Live StatefulSets & DaemonSets (${stss.length} StatefulSets · ${dss.length} DaemonSets)` }),
        ),
        stsSlot,
      ));
      const hotSlot = el("div");
      slot.appendChild(hotSlot);
      apiGet("/v1/live/workloads/hotspots").then((hs) => {
        if (!hs || !hs.available) return;
        const tm = hs.topMemory || [];
        const tc = hs.topCpu || [];
        hotSlot.appendChild(el("details", { class: "card" },
          el("summary", { class: "card-header", style: "cursor:pointer;list-style:none" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Top CPU & RAM Pod Hotspots (Prometheus cAdvisor)` }),
              el("div", { class: "card-sub", text: tm.length ? `Top RAM: ${tm[0].namespace}/${tm[0].pod} (${tm[0].memoryMiB} MiB) · Top CPU: ${tc[0] ? `${tc[0].namespace}/${tc[0].pod} (${tc[0].cpuMillicores} m)` : "—"}` : "Live container metrics" }),
            ),
            el("span", { class: "pill pill-info", text: "Expand Top 15" }),
          ),
          el("div", { class: "grid-2" },
            el("div", null,
              el("div", { class: "card-sub", style: "margin-bottom:6px;font-weight:600", text: "Top Memory Working Set (MiB)" }),
              buildTable(["Namespace", "Pod", "RAM"], tm.slice(0, 10).map((r) => [r.namespace, el("span", { class: "mono", text: r.pod }), `${r.memoryMiB} MiB`])),
            ),
            el("div", null,
              el("div", { class: "card-sub", style: "margin-bottom:6px;font-weight:600", text: "Top 5m CPU Usage (millicores)" }),
              buildTable(["Namespace", "Pod", "CPU"], tc.slice(0, 10).map((r) => [r.namespace, el("span", { class: "mono", text: r.pod }), `${r.cpuMillicores} m`])),
            ),
          ),
        ));
      }).catch(() => {});

      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Live Running Pods & Log Streaming (${pods.length})` }),
          el("div", { class: "page-actions" },
            podSortSel,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-pods.csv", ["Namespace", "Pod", "Phase", "Ready", "Restarts", "CpuMillicores", "MemoryMiB", "Containers"], pods.map((p) => [p.namespace, p.name, p.phase, p.ready, p.restarts, p.cpuMillicores ?? "", p.memoryMiB ?? "", (p.containers || []).join(";")])),
            }),
          ),
        ),
        podSlot,
      ));
      return;
    }

    if (state.liveTab === "cronjobs") {
      const [cjRes, cjHealth] = await Promise.all([
        apiGet("/v1/live/cronjobs").catch(() => ({ available: false, cronJobs: [] })),
        apiGet("/v1/live/cronjobs/health").catch(() => ({ available: false, summary: {}, items: [] })),
      ]);
      const cjs = cjRes.cronJobs || [];
      const cjActive = cjs.filter((c) => !c.suspend).length;
      const cjFailed = cjs.filter((c) => c.lastJob && c.lastJob.status === "Failed").length;
      const chs = (cjHealth && cjHealth.summary) || {};
      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("CronJobs Total", String(cjs.length), `${cjActive} active · ${cjs.length - cjActive} suspended`),
        kpiCard("SLA Healthy", String(chs.healthy ?? (cjActive - cjFailed)), `${chs.stale || 0} stale (>8d) · ${chs.neverRan || 0} never ran`),
        kpiCard("Failed Last Runs", String(cjFailed), cjFailed === 0 ? "All scheduled jobs healthy" : "Inspect failed Job logs below"),
        kpiCard("Recent Executions", String((cjRes.recentJobs || []).length), `${chs.activeRunning || 0} running now`),
      ));
      const badCjs = (cjHealth && cjHealth.items || []).filter((x) => x.slaStatus === "failed" || x.slaStatus === "stale");
      if (badCjs.length) {
        slot.appendChild(el("div", { class: "callout warn", style: "margin-bottom:12px", text: `CronJob SLA Attention: ${badCjs.map((x) => `${x.namespace}/${x.name} (${x.slaStatus})`).slice(0, 6).join(", ")}` }));
      }
      const cjNsSet = Array.from(new Set(cjs.map((c) => c.namespace).filter(Boolean))).sort();
      const cjNsSel = el("select", { style: "max-width:165px" },
        el("option", { value: "", text: `All namespaces (${cjs.length})` }),
        ...cjNsSet.map((n) => el("option", { value: n, text: n })),
      );
      const cjSearch = el("input", { type: "search", placeholder: "Search CronJobs…", style: "max-width:200px" });
      const cjTblSlot = el("div");
      function paintCronJobs() {
        const nf = cjNsSel.value;
        const q = cjSearch.value.trim().toLowerCase();
        const vis = cjs.filter((cj) => (!nf || cj.namespace === nf) && (!q || `${cj.namespace} ${cj.name} ${cj.schedule}`.toLowerCase().includes(q)));
        cjTblSlot.textContent = "";
        cjTblSlot.appendChild(vis.length ? buildTable(["Namespace", "CronJob", "Schedule", "State", "Last Run", "Action"], vis.map((cj) => {
          const lj = cj.lastJob || {};
          const stText = lj.status || (cj.lastSuccessfulTime ? "Complete" : "Never");
          const stClass = stText === "Complete" ? "pill-ok" : (stText === "Active" ? "pill-info" : (stText === "Failed" ? "pill-err" : "pill-muted"));
          return [
            cj.namespace,
            el("strong", { class: "mono", text: cj.name }),
            el("code", { class: "mono", text: cj.schedule }),
            el("span", { class: `pill ${cj.suspend ? "pill-warn" : "pill-ok"}`, text: cj.suspend ? "Suspended" : "Active" }),
            el("div", null,
              el("span", { class: `pill ${stClass}`, text: stText }),
              cj.lastScheduleTime ? el("span", { class: "card-sub", style: "margin-left:6px", text: formatDate(cj.lastScheduleTime) }) : null,
            ),
            cj.canTrigger ? el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Run Now",
              onclick: async () => {
                try {
                  const r = await apiRequest("POST", `/v1/live/cronjobs/${encodeURIComponent(cj.namespace)}/${encodeURIComponent(cj.name)}/trigger`, {});
                  toast(`Triggered live Job ${r.namespace}/${r.jobName}`, "ok");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }) : el("span", { class: "pill pill-muted", text: "Read-only" }),
          ];
        })) : el("div", { class: "card-sub", text: "No CronJobs match the current filter." }));
      }
      cjNsSel.addEventListener("change", paintCronJobs);
      cjSearch.addEventListener("input", paintCronJobs);
      paintCronJobs();
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Kubernetes CronJobs (${cjs.length})` }),
            el("div", { class: "card-sub", text: "Inspect schedules, last Job outcome, and trigger an audited one-off run verbatim from the GitOps-managed CronJob template." }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Schedule & Overlap Audit",
              onclick: async () => {
                const sSlot = el("div", { class: "card-sub", text: "Auditing CronJob schedules for overlapping triggers and concurrency policies…" });
                openModal("Live CronJob Schedule Collision & Concurrency Audit", sSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/cronjobs/schedule");
                  const sm = res.summary || {};
                  const ovs = res.overlaps || [];
                  const rows = res.cronJobs || [];
                  sSlot.textContent = "";
                  sSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Active CronJobs", `${sm.activeCount || 0} / ${sm.cronJobsTotal || 0}`, `${sm.allowConcurrencyActive || 0} Allow concurrency`),
                    kpiCard("Overlapping Schedules", String(sm.overlappingSchedules || 0), "Identical cron expressions"),
                  ));
                  if (ovs.length) {
                    sSlot.appendChild(el("div", { class: "callout warn", style: "margin-bottom:10px", text: `Detected ${ovs.length} shared cron schedule(s): ${ovs.map((o) => `${o.schedule} (${o.count} jobs)`).join("; ")}` }));
                  }
                  sSlot.appendChild(buildTable(["Namespace / CronJob", "Schedule", "Concurrency", "History (OK/Fail)", "State"], rows.map((c) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: `${c.namespace}/${c.name}` }),
                    el("code", { class: "mono", text: c.schedule }),
                    el("span", { class: `pill ${c.concurrencyPolicy === "Forbid" ? "pill-ok" : "pill-muted"}`, text: c.concurrencyPolicy }),
                    `${c.successfulJobsHistoryLimit} / ${c.failedJobsHistoryLimit}`,
                    el("span", { class: `pill ${c.suspend ? "pill-warn" : "pill-ok"}`, text: c.suspend ? "Suspended" : "Active" }),
                  ])));
                } catch (e) {
                  sSlot.textContent = "";
                  sSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            cjNsSel,
            cjSearch,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-cronjobs.csv", ["Namespace", "Name", "Schedule", "Suspended", "LastSchedule", "LastStatus"], cjs.map((c) => [c.namespace, c.name, c.schedule, c.suspend ? "yes" : "no", c.lastScheduleTime || "", (c.lastJob && c.lastJob.status) || ""])),
            }),
          ),
        ),
        cjTblSlot,
      ));
      const rJobs = cjRes.recentJobs || [];
      if (rJobs.length) {
        const allPods = workloads.pods || [];
        slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Recent Kubernetes Job Executions (${rJobs.length})` }),
              el("div", { class: "card-sub", text: "Newest batch/v1 Jobs across readable namespaces with 1-click log inspection for retained Job pods." }),
            ),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-jobs.csv", ["Namespace", "Job", "CronJob", "Status", "StartTime", "CompletionTime"], rJobs.map((j) => [j.namespace, j.name, j.cronJob, j.status, j.startTime, j.completionTime])),
            }),
          ),
          buildTable(["Namespace", "Job", "CronJob", "Status", "Started", "Completed", "Logs"], rJobs.slice(0, 30).map((j) => {
            const stCls = j.status === "Complete" ? "pill-ok" : (j.status === "Active" ? "pill-info" : (j.status === "Failed" ? "pill-err" : "pill-muted"));
            const jobPod = allPods.find((p) => p.namespace === j.namespace && p.name.startsWith(`${j.name}-`));
            return [
              j.namespace,
              el("strong", { class: "mono", text: j.name }),
              el("span", { class: "mono", text: j.cronJob || "standalone" }),
              el("span", { class: `pill ${stCls}`, text: j.status }),
              formatDate(j.startTime),
              formatDate(j.completionTime),
              jobPod
                ? el("button", { class: "btn btn-sm", type: "button", text: "View Logs", onclick: () => openLivePodLogsModal(jobPod) })
                : el("span", { class: "card-sub", text: "TTL cleaned" }),
            ];
          })),
        ));
      }
      return;
    }

    if (state.liveTab === "routing") {
      const [rt, npRes, probeRes, certInv, trfRes] = await Promise.all([
        apiGet("/v1/live/routing").catch(() => ({ available: false, ingresses: [], certificates: [] })),
        apiGet("/v1/live/networkpolicies").catch(() => ({ available: false, namespaceSummary: [], policies: [] })),
        apiGet("/v1/live/probes").catch(() => ({ available: false, summary: {}, availabilityProbes: [], pageProbes: [], signinProbes: [] })),
        apiGet("/v1/live/certificates").catch(() => ({ available: false, summary: {}, httpsEndpoints: [], traefikCerts: [], k3sCerts: [] })),
        apiGet("/v1/live/routing/traffic?window=1h").catch(() => ({ available: false, summary: {}, services: [] })),
      ]);
      if (trfRes && trfRes.available) {
        const trfSlot = el("div", { class: "card", style: "margin-bottom:14px" });
        slot.appendChild(trfSlot);
        function paintTrafficCard(data) {
          const ts = (data && data.summary) || {};
          const svcs = (data && data.services) || [];
          const wSel = el("div", { class: "filter-pills" },
            ...["1h", "6h", "24h"].map((wopt) => el("button", {
              class: `filter-pill${(data.window || "1h") === wopt ? " active" : ""}`,
              type: "button",
              text: wopt,
              onclick: async () => {
                const next = await apiGet(`/v1/live/routing/traffic?window=${encodeURIComponent(wopt)}`).catch(() => null);
                if (next && next.available) paintTrafficCard(next);
              },
            })),
          );
          trfSlot.textContent = "";
          trfSlot.appendChild(el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Traefik Ingress HTTP Traffic & Error-Rate Analytics (${data.window || "1h"})` }),
              el("div", { class: "card-sub", text: `${ts.servicesObserved || 0} active backend services · live 5m RPS, HTTP status breakdown (2xx/3xx/4xx/5xx), and P95 latency ms.` }),
            ),
            el("div", { class: "page-actions" },
              wSel,
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "24h Edge SLI",
                onclick: async () => {
                  const sSlot = el("div", { class: "card-sub", text: "Computing 24h Edge HTTP Availability SLI across all Traefik services…" });
                  openModal("Live 24h Edge HTTP Availability SLI (99.9% Target)", sSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/routing/sli");
                    const sm = res.summary || {};
                    const rows = res.services || [];
                    sSlot.textContent = "";
                    sSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Global 24h SLI", `${sm.globalSliPct ?? 100}%`, `${Number(sm.totalRequests24h || 0).toLocaleString()} reqs · ${sm.total5xx24h || 0} 5xx`),
                      kpiCard("Meeting 99.9% Target", `${sm.servicesMeeting999 || 0} / ${sm.servicesObserved || 0}`, "Traefik ingress services"),
                    ));
                    sSlot.appendChild(buildTable(["Traefik Service", "24h Reqs", "4xx", "5xx", "24h SLI %"], rows.map((x) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: x.service }),
                      Number(x.requests24h || 0).toLocaleString(),
                      String(x.errors4xx || 0),
                      String(x.errors5xx || 0),
                      el("span", { class: `pill ${x.meets999 ? "pill-ok" : "pill-warn"} mono`, text: `${x.sliPct}%` }),
                    ])));
                  } catch (e) {
                    sSlot.textContent = "";
                    sSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "TLS Compliance",
                onclick: async () => {
                  const tSlot = el("div", { class: "card-sub", text: "Auditing TLS 1.2/1.3 compliance across all monitored HTTPS endpoints…" });
                  openModal("Live HTTPS TLS 1.2/1.3 Compliance Audit", tSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/security/tls-compliance");
                    const sm = res.summary || {};
                    const rows = res.endpoints || [];
                    tSlot.textContent = "";
                    tSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("TLS Compliance", `${sm.compliancePct ?? 100}%`, `${sm.compliantCount || 0} / ${sm.endpointsTotal || 0} endpoints`),
                      kpiCard("TLS 1.3 / 1.2 / Legacy", `${sm.tls13Count || 0} / ${sm.tls12Count || 0} / ${sm.legacyTlsCount || 0}`, `Min cert: ${sm.minCertDaysRemaining ?? "—"}d`),
                    ));
                    tSlot.appendChild(buildTable(["Endpoint", "TLS Version", "Cert Runway", "Status"], rows.map((x) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: x.endpoint }),
                      el("span", { class: "pill pill-info mono", text: x.tlsVersion }),
                      x.certDaysRemaining != null ? `${x.certDaysRemaining}d` : "—",
                      el("span", { class: `pill ${x.status === "compliant" ? "pill-ok" : "pill-err"}`, text: x.status }),
                    ])));
                  } catch (e) {
                    tSlot.textContent = "";
                    tSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Orphan Routes",
                onclick: () => openRoutingOrphansModal(),
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "HTTP 4xx/5xx",
                onclick: () => openRoutingErrorsModal(),
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Net Top Talkers",
                onclick: () => openNetTopTalkersModal(),
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Service Exposure",
                onclick: () => openServiceExposureModal(),
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Packet Drops",
                onclick: async () => {
                  const dSlot = el("div", { class: "card-sub", text: "Querying 24h Pod/CNI packet drops, RX/TX errors, and TCP retransmissions…" });
                  openModal("Live 24h Network Packet Drops & TCP Retransmissions", dSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/network/drops");
                    const sm = res.summary || {};
                    const rows = res.pods || [];
                    dSlot.textContent = "";
                    dSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("24h Drops / Errors", `${sm.totalDrops24h || 0} / ${sm.totalErrors24h || 0}`, `${sm.podsWithDropsOrErrors24h || 0} pod(s) affected`),
                      kpiCard("Host TCP Retrans/s", `${sm.hostTcpRetransPerSec ?? 0}/s`, `Status: ${sm.status || "healthy"}`),
                    ));
                    dSlot.appendChild(rows.length ? buildTable(["Namespace / Pod", "RX Drops", "TX Drops", "RX Errors", "TX Errors"], rows.map((p) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: `${p.namespace}/${p.pod}` }),
                      String(p.rxDropped24h), String(p.txDropped24h), String(p.rxErrors24h), String(p.txErrors24h),
                    ])) : el("div", { class: "callout ok", text: "Zero Pod/CNI packet drops or RX/TX interface errors in the last 24 hours." }));
                  } catch (e) {
                    dSlot.textContent = "";
                    dSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "TLS & Host Conflicts",
                onclick: async () => {
                  const tSlot = el("div", { class: "card-sub", text: "Scanning Ingresses for duplicate (host, path) collisions and non-ready cert-manager Certificates…" });
                  openModal("Live Ingress Host Conflict & TLS Certificate Readiness Audit", tSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/routing/tls-audit");
                    const sm = res.summary || {};
                    const confs = res.conflicts || [];
                    const badC = res.notReadyCertificates || [];
                    tSlot.textContent = "";
                    tSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Host/Path Conflicts", String(sm.hostPathConflicts || 0), `${sm.uniqueHostPaths || 0} unique routes`),
                      kpiCard("cert-manager Ready", `${sm.certificatesReady || 0} / ${sm.certificatesTotal || 0}`, `${sm.certificatesNotReady || 0} not ready`),
                    ));
                    if (confs.length) {
                      tSlot.appendChild(buildTable(["Host", "Path", "Conflicting Ingresses"], confs.map((c) => [el("strong", { class: "mono", text: c.host }), c.path, (c.ingresses || []).join(", ")])));
                    } else if (!badC.length) {
                      tSlot.appendChild(el("div", { class: "callout ok", text: "Zero Ingress (host, path) collisions and all cert-manager Certificates are Ready." }));
                    }
                    if (badC.length) {
                      tSlot.appendChild(buildTable(["Namespace", "Certificate", "Status"], badC.map((c) => [c.namespace, el("strong", { class: "mono", text: c.name }), el("span", { class: "pill pill-err", text: "NotReady" })])));
                    }
                  } catch (e) {
                    tSlot.textContent = "";
                    tSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Latency & Error Hotspots",
                onclick: async () => {
                  const sSlot = el("div", { class: "card-sub", text: "Querying Traefik P50/P95/P99 latency histograms and 4xx/5xx error hotspots…" });
                  openModal("Live Traefik Slowest Endpoints & Error Hotspots (1h)", sSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/routing/slow-endpoints?window=1h");
                    sSlot.textContent = "";
                    if (!res || !res.available) {
                      sSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Latency telemetry unavailable." }));
                      return;
                    }
                    const sm = res.summary || {};
                    const slow = res.slowest || [];
                    sSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Services Observed", String(sm.servicesObserved || 0), `${sm.slowOver500Ms || 0} P95 >=500ms`),
                      kpiCard("1h Errors (5xx / 4xx)", `${sm.total5xx || 0} / ${sm.total4xx || 0}`, "Traefik ingress edge"),
                    ));
                    sSlot.appendChild(slow.length ? buildTable(["Traefik Service", "P50 ms", "P95 ms", "P99 ms", "4xx", "5xx"], slow.map((x) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: x.service }),
                      x.p50Ms != null ? `${x.p50Ms}` : "—",
                      el("span", { class: `pill ${x.p95Ms >= 500 ? "pill-warn" : "pill-ok"} mono`, text: `${x.p95Ms}` }),
                      x.p99Ms != null ? `${x.p99Ms}` : "—",
                      String(x.errors4xx || 0),
                      el("span", { class: `pill ${x.errors5xx > 0 ? "pill-err" : "pill-ok"} mono`, text: String(x.errors5xx || 0) }),
                    ])) : el("div", { class: "callout ok", text: "No Traefik latency histograms observed in the last hour." }));
                  } catch (e) {
                    sSlot.textContent = "";
                    sSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Edge Routing Audit",
                onclick: async () => {
                  const rSlot = el("div", { class: "card-sub", text: "Auditing every Kubernetes Ingress route for TLS, backing Service, and Ready Endpoints…" });
                  openModal("Live Edge Routing & Ingress Posture Audit", rSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/routing/audit");
                    rSlot.textContent = "";
                    if (!res || !res.available) {
                      rSlot.appendChild(el("div", { class: "callout warn", text: "Edge routing audit unavailable." }));
                      return;
                    }
                    const sm = res.summary || {};
                    const routes = res.routes || [];
                    rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Edge Posture Score", `${sm.postureScore ?? 100}%`, `${sm.healthyRoutes || 0} / ${sm.routesTotal || 0} healthy`),
                      kpiCard("TLS Enabled", `${sm.tlsEnabledRoutes || 0} / ${sm.routesTotal || 0}`, `${sm.noTlsRoutes || 0} without TLS`),
                      kpiCard("Backend Issues", String((sm.missingServiceRoutes || 0) + (sm.zeroEndpointRoutes || 0)), `${sm.missingServiceRoutes || 0} missing · ${sm.zeroEndpointRoutes || 0} zero-EP`),
                    ));
                    rSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                      el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Export CSV",
                        onclick: () => downloadCsv("swirl-routing-audit.csv", ["Namespace", "Ingress", "Host", "Path", "Service", "TLS", "ReadyEndpoints", "Status", "Issues"], routes.map((r) => [r.namespace, r.ingress, r.host, r.path, r.service, r.tls ? "yes" : "no", r.readyEndpoints, r.status, (r.issues || []).join(";")])),
                      }),
                    ));
                    rSlot.appendChild(buildTable(["Host / Path", "Namespace / Service", "TLS", "Endpoints", "Status", "Trace"], routes.slice(0, 60).map((r) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: `${r.host}${r.path}` }),
                      el("span", { class: "mono", style: "font-size:12px", text: `${r.namespace}/${r.service}` }),
                      el("span", { class: `pill ${r.tls ? "pill-ok" : "pill-warn"}`, text: r.tls ? "TLS" : "HTTP" }),
                      el("span", { class: `pill ${r.readyEndpoints > 0 ? "pill-ok" : "pill-err"} mono`, text: String(r.readyEndpoints) }),
                      el("span", { class: `pill ${r.status === "healthy" ? "pill-ok" : (r.status === "warning" ? "pill-warn" : "pill-err")}`, text: r.status }),
                      el("button", { class: "btn btn-sm", type: "button", text: "Trace", onclick: () => openLiveRouteTraceModal(r.namespace, r.host, r.service) }),
                    ])));
                  } catch (e) {
                    rSlot.textContent = "";
                    rSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv(`swirl-traefik-traffic-${data.window || "1h"}.csv`, ["Namespace", "Service", "Port", "RPS5m", "Requests", "2xx", "3xx", "4xx", "5xx", "5xxPct", "P95LatencyMs"], svcs.map((s) => [s.namespace, s.serviceName, s.port, s.rps5m, s.requestsWindow, s.count2xx, s.count3xx, s.count4xx, s.count5xx, s.error5xxPct, s.p95LatencyMs ?? ""])),
              }),
            ),
          ));
          trfSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Ingress Throughput", `${ts.totalRps5m ?? 0} req/s`, `${ts.totalRequestsWindow || 0} requests (${data.window || "1h"})`),
            kpiCard("5xx Server Errors", String(ts.total5xx || 0), `${ts.error5xxPct ?? 0}% error rate`),
            kpiCard("4xx Client Errors", String(ts.total4xx || 0), "Auth / Not-Found / Rate-Limit"),
            kpiCard("Active Backends", String(ts.servicesObserved || 0), "Traefik Kubernetes Services"),
          ));
          trfSlot.appendChild(svcs.length ? buildTable(
            ["Namespace", "Backend Service", "5m RPS", `Requests (${data.window || "1h"})`, "2xx / 3xx", "4xx / 5xx", "P95 Latency", "Trace"],
            svcs.slice(0, 25).map((s) => [
              el("span", { class: "pill pill-muted mono", text: s.namespace || "—" }),
              el("strong", { class: "mono", text: `${s.serviceName}${s.port ? `:${s.port}` : ""}` }),
              el("span", { class: "mono", text: `${s.rps5m}/s` }),
              el("span", { class: "mono", text: String(s.requestsWindow) }),
              el("span", { class: "mono", style: "font-size:12px", text: `${s.count2xx} / ${s.count3xx}` }),
              el("div", { style: "display:flex;gap:4px;align-items:center" },
                el("span", { class: `pill ${s.count4xx > 0 ? "pill-muted" : "pill-ok"} mono`, text: `4xx:${s.count4xx}` }),
                el("span", { class: `pill ${s.count5xx > 0 ? "pill-err" : "pill-ok"} mono`, text: `5xx:${s.count5xx}` }),
              ),
              el("span", { class: `pill ${s.p95LatencyMs != null && s.p95LatencyMs > 500 ? "pill-warn" : "pill-muted"} mono`, text: s.p95LatencyMs != null ? `${s.p95LatencyMs} ms` : "—" }),
              s.namespace && s.serviceName
                ? el("button", { class: "btn btn-sm", type: "button", text: "Trace", onclick: () => openLiveRouteTraceModal(s.namespace, "", s.serviceName) })
                : "—",
            ]),
          ) : el("div", { class: "card-sub", text: "No Traefik ingress traffic recorded in this window." }));
        }
        paintTrafficCard(trfRes);
      }
      const netTelCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
      slot.appendChild(netTelCard);
      apiGet("/v1/live/network/telemetry").then((nt) => {
        if (!nt || !nt.available) return;
        const ns = nt.summary || {};
        const ifs = nt.interfaces || [];
        const nss = nt.namespaces || [];
        netTelCard.style.display = "";
        netTelCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Bare-Metal Network Interfaces, TCP Sockets & Namespace Pod Bandwidth" }),
            el("div", { class: "card-sub", text: `Host NICs: RX ${ns.totalRxMbps ?? 0} Mbps · TX ${ns.totalTxMbps ?? 0} Mbps · TCP Established: ${ns.tcpEstablished || 0} (TIME_WAIT: ${ns.tcpTimeWait || 0}) · Drops (1h): ${ns.totalDrops1h || 0}` }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-network-bandwidth.csv", ["Namespace", "RxKiBs", "TxKiBs", "TotalKiBs"], nss.map((x) => [x.namespace, x.rxKiBs, x.txKiBs, x.totalKiBs])),
          }),
        ));
        netTelCard.appendChild(el("div", { class: "grid-2" },
          el("div", null,
            el("h4", { style: "margin:0 0 6px", text: "Host Physical NICs (5m avg)" }),
            buildTable(["Interface", "RX Mbps", "TX Mbps", "Drops (1h)"], ifs.map((i) => [
              el("strong", { class: "mono", text: i.device }),
              `${i.rxMbps}`,
              `${i.txMbps}`,
              el("span", { class: `pill ${i.drops1h > 0 ? "pill-warn" : "pill-ok"} mono`, text: String(i.drops1h) }),
            ])),
          ),
          el("div", null,
            el("h4", { style: "margin:0 0 6px", text: "Pod Bandwidth by Namespace (5m avg)" }),
            buildTable(["Namespace", "RX KiB/s", "TX KiB/s", "Total KiB/s"], nss.slice(0, 10).map((n) => [
              el("strong", { class: "mono", text: n.namespace }),
              String(n.rxKiBs),
              String(n.txKiBs),
              el("span", { class: "mono", text: `${n.totalKiBs}` }),
            ])),
          ),
        ));
      }).catch(() => {});
      if (probeRes && probeRes.available) {
        const ps = probeRes.summary || {};
        const avs = probeRes.availabilityProbes || [];
        const pgs = probeRes.pageProbes || [];
        const sis = probeRes.signinProbes || [];
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: "Live Synthetic Uptime, Page-Probe & Keycloak SSO Sign-In Monitor" }),
              el("div", { class: "card-sub", text: `Measured continuously by in-cluster Prometheus probes (${formatDate(probeRes.checkedAt)}).` }),
            ),
            el("span", { class: `pill ${ps.availabilityUp === ps.availabilityTotal && ps.signinUnexpectedAccess === 0 ? "pill-ok" : "pill-warn"}`, text: `${ps.availabilityUp || 0}/${ps.availabilityTotal || 0} Endpoints UP` }),
          ),
          el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("HTTPS Endpoints", `${ps.availabilityUp || 0} / ${ps.availabilityTotal || 0}`, `Avg latency: ${ps.avgLatencyMs ?? 0} ms`),
            kpiCard("Page Probes", `${ps.pageProbesUp || 0} / ${ps.pageProbesTotal || 0}`, "Rendered HTML / anti-blank"),
            kpiCard("Keycloak SSO Probe", `${ps.signinProbesUp || 0} / ${ps.signinProbesTotal || 0}`, `${ps.signinUnexpectedAccess || 0} unexpected access`),
            kpiCard("CI Runner Queue p90", ps.ciQueueP90Seconds != null ? `${ps.ciQueueP90Seconds}s` : "—", "6h delivery SLI"),
          ),
          sis.length ? el("div", { style: "margin-bottom:10px" }, buildTable(["SSO Sign-In Probe", "Login Result", "Latency", "Unauthorized Refusal"], sis.map((s) => [
            el("strong", { class: "mono", text: s.target }),
            el("span", { class: `pill ${s.up ? "pill-ok" : "pill-err"}`, text: s.up ? "PASS" : "FAIL" }),
            `${s.durationSeconds}s`,
            el("span", { class: `pill ${s.unexpectedAccess === 0 ? "pill-ok" : "pill-err"}`, text: s.unexpectedAccess === 0 ? "Enforced (0 leaks)" : `${s.unexpectedAccess} leak(s)!` }),
          ]))) : null,
          avs.length ? buildTable(["Endpoint URL", "Status", "HTTP", "Latency", "6h SLO", "Trend"], avs.map((a) => [
            /^https:\/\//.test(a.url)
              ? el("a", { href: a.url, target: "_blank", rel: "noopener noreferrer", class: "mono", text: a.url })
              : el("span", { class: "mono", text: a.url }),
            el("span", { class: `pill ${a.up ? "pill-ok" : "pill-err"}`, text: a.up ? "UP" : "DOWN" }),
            String(a.statusCode || "—"),
            `${a.latencyMs} ms`,
            a.slo6hPct != null ? `${a.slo6hPct}%` : "—",
            el("button", { class: "btn btn-sm", type: "button", text: "24h Trend", onclick: () => openProbeHistoryModal(a.url) }),
          ])) : null,
          pgs.length ? el("details", { style: "margin-top:10px" },
            el("summary", { style: "cursor:pointer;font-size:13px;font-weight:600;color:var(--muted)", text: `Expand all ${pgs.length} live page-probe routes` }),
            el("div", { style: "margin-top:8px" }, buildTable(["Host / Path", "Namespace", "Status", "HTTP", "Latency", "Body"], pgs.map((p) => [
              el("span", { class: "mono", text: `${p.host}${p.path}` }),
              p.namespace || "—",
              el("span", { class: `pill ${p.up ? "pill-ok" : "pill-err"}`, text: p.up ? "OK" : "FAIL" }),
              String(p.statusCode || "—"),
              `${p.latencyMs} ms`,
              `${p.bodyBytes} B`,
            ]))),
          ) : null,
        ));
      }
      const ings = rt.ingresses || [];
      const certs = rt.certificates || [];
      const npSum = npRes.namespaceSummary || [];
      const nps = npRes.policies || [];
      const flatRoutes = [];
      for (const ing of ings) {
        for (const r of (ing.routes || [])) {
          flatRoutes.push({ ns: ing.namespace, name: ing.name, host: r.host, path: r.path, svc: `${r.service}:${r.port}`, tls: r.tls });
        }
      }
      if (npSum.length) {
        async function openNetpolAuditModal() {
          const holder = el("div", { class: "card-sub", text: "Evaluating pod-level Zero-Trust NetworkPolicy selector coverage across all running pods…" });
          let cachedNp = null;
          openModal("Zero-Trust NetworkPolicy Pod Coverage Audit", holder, [
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => {
                if (!cachedNp) return;
                downloadCsv("swirl-netpol-pod-coverage.csv", ["Namespace", "Pods", "IngressProtected", "EgressProtected", "Unprotected", "Policies"], (cachedNp.namespaces || []).map((n) => [n.namespace, n.pods, n.ingressProtected, n.egressProtected, n.unprotected, n.policies]));
              },
            }),
            el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
          ]);
          try {
            const npa = await apiGet("/v1/live/networkpolicies/audit");
            cachedNp = npa;
            const sm = npa.summary || {};
            holder.textContent = "";
            holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
              kpiCard("Running Pods", String(sm.totalPods || 0), `${sm.unprotectedPods || 0} unprotected`),
              kpiCard("Ingress Protected", `${sm.ingressCoveragePct ?? 0}%`, `${sm.ingressProtectedPods || 0}/${sm.totalPods || 0} pods`),
              kpiCard("Egress Protected", `${sm.egressCoveragePct ?? 0}%`, `${sm.egressProtectedPods || 0}/${sm.totalPods || 0} pods`),
              kpiCard("Both Directions", String(sm.bothProtectedPods || 0), "Full Zero-Trust"),
            ));
            holder.appendChild(buildTable(["Namespace", "Pods", "Ingress Covered", "Egress Covered", "Unprotected", "Policies"], (npa.namespaces || []).map((n) => [
              el("strong", { class: "mono", text: n.namespace }),
              String(n.pods),
              el("span", { class: `pill ${n.ingressProtected === n.pods ? "pill-ok" : "pill-warn"} mono`, text: `${n.ingressProtected}/${n.pods}` }),
              el("span", { class: `pill ${n.egressProtected === n.pods ? "pill-ok" : "pill-muted"} mono`, text: `${n.egressProtected}/${n.pods}` }),
              el("span", { class: `pill ${n.unprotected === 0 ? "pill-ok" : "pill-err"} mono`, text: String(n.unprotected) }),
              String(n.policies),
            ])));
            if ((npa.unprotectedPods || []).length) {
              holder.appendChild(el("h4", { style: "margin:12px 0 6px", text: `Unprotected Running Pods (${npa.unprotectedPods.length})` }));
              holder.appendChild(buildTable(["Namespace", "Pod", "Labels"], npa.unprotectedPods.map((p) => [
                el("span", { class: "mono", text: p.namespace }),
                el("strong", { class: "mono", text: p.pod }),
                el("span", { class: "mono", style: "font-size:11px", text: p.labels || "—" }),
              ])));
            }
          } catch (e) {
            holder.textContent = "";
            holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to audit NetworkPolicies" }));
          }
        }
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Zero-Trust Network Segmentation (${nps.length} NetworkPolicies across ${npSum.length} namespaces)` }),
              el("div", { class: "card-sub", text: "Verified live from networking.k8s.io/v1 NetworkPolicy objects." }),
            ),
            el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Audit Pod Coverage", onclick: openNetpolAuditModal }),
          ),
          buildTable(["Namespace", "Policies", "Default-Deny Ingress", "Default-Deny Egress"], npSum.map((s) => [
            el("strong", { text: s.namespace }),
            String(s.policyCount),
            el("span", { class: `pill ${s.defaultDenyIngress ? "pill-ok" : "pill-warn"}`, text: s.defaultDenyIngress ? "Enforced" : "Open" }),
            el("span", { class: `pill ${s.defaultDenyEgress ? "pill-ok" : "pill-muted"}`, text: s.defaultDenyEgress ? "Enforced" : "Allow-All" }),
          ])),
        ));
      }
      const tlsGrades = new Map();
      const gradeBtns = [];
      function openTlsGradeDetailModal(host, g) {
        const hdrs = g.headers || [];
        const body = el("div", null,
          el("div", { class: `callout ${g.available ? (g.grade === "A+" || g.grade === "A" ? "ok" : "warn") : "err"}`, style: "margin-bottom:10px", text: g.available ? `Grade ${g.grade} (${g.scorePct ?? 0}%) · HTTP ${g.httpStatus} · ${g.tlsVersion || "TLS"} (${g.tlsCipher || "—"}) · ${g.latencyMs}ms · via ${g.via || "direct"}` : `Probe error: ${g.error || "unreachable"}` }),
          hdrs.length ? buildTable(["Security Header", "Status", "Value"], hdrs.map((h) => [
            el("strong", { class: "mono", text: h.header }),
            el("span", { class: `pill ${h.present ? "pill-ok" : "pill-warn"}`, text: h.present ? "Present" : "Missing" }),
            el("span", { class: "mono", style: "font-size:11px;word-break:break-word", text: h.value || "—" }),
          ])) : null,
        );
        openModal(`Live HTTPS TLS & Security Headers — ${host}`, body, [
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
      }
      async function runGradeHost(host, path, cellEl) {
        cellEl.textContent = "Checking…";
        try {
          const g = await apiGet(`/v1/live/routing/check?host=${encodeURIComponent(host)}&path=${encodeURIComponent(path || "/")}`);
          tlsGrades.set(`${host}${path || "/"}`, g);
          cellEl.textContent = "";
          if (g && g.available) {
            const cls = (g.grade === "A+" || g.grade === "A") ? "pill-ok" : (g.grade === "B" ? "pill-warn" : "pill-err");
            cellEl.appendChild(el("button", {
              class: `pill ${cls} mono`,
              type: "button",
              style: "cursor:pointer;border:none",
              title: "Click to inspect all 5 HTTP security headers",
              text: `${g.grade} · ${g.tlsVersion || "TLS"} · ${g.latencyMs}ms`,
              onclick: () => openTlsGradeDetailModal(`${host}${path || "/"}`, g),
            }));
          } else {
            cellEl.appendChild(el("button", {
              class: "pill pill-err",
              type: "button",
              style: "cursor:pointer;border:none",
              text: "Err",
              onclick: () => openTlsGradeDetailModal(`${host}${path || "/"}`, g || { available: false, error: "failed" }),
            }));
          }
        } catch (e) {
          cellEl.textContent = "";
          cellEl.appendChild(el("span", { class: "pill pill-err", text: "Err" }));
        }
      }
      const uniqueHosts = Array.from(new Set(flatRoutes.map((r) => r.host).filter(Boolean)));
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Kubernetes Ingress HTTPS Routes (${flatRoutes.length} routes across ${ings.length} Ingresses)` }),
            el("div", { class: "card-sub", text: "Every published host, path, backend service, and TLS termination state directly from live networking.k8s.io/v1." }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Audit Service Mesh",
              onclick: async () => {
                const holder = el("div", { class: "card-sub", text: "Auditing all Services, Endpoints, and Ingress backends…" });
                let cachedSa = null;
                openModal("Live Service Mesh & Dead-Backend Audit", holder, [
                  el("button", {
                    class: "btn btn-sm",
                    type: "button",
                    text: "Export JSON",
                    onclick: () => { if (cachedSa) downloadFile("swirl-service-mesh-audit.json", JSON.stringify(cachedSa, null, 2), "application/json"); },
                  }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const sa = await apiGet("/v1/live/services/audit");
                  cachedSa = sa;
                  const sm = sa.summary || {};
                  holder.textContent = "";
                  holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Mesh Health Score", `${sm.meshHealthScorePct ?? 100}%`, `${sm.healthyServices || 0}/${sm.servicesTotal || 0} healthy`),
                    kpiCard("Dead Ingress Backends", String(sm.deadIngressBackends || 0), "Guaranteed 502/503 if >0"),
                    kpiCard("Zero-Ready Services", String(sm.unhealthyServices || 0), `${sm.servicesWithNotReadyPods || 0} with NotReady pods`),
                    kpiCard("Exposed NodePort/LB", String(sm.exposedNodePortOrLb || 0), "External surface audit"),
                  ));
                  if ((sa.deadIngressBackends || []).length) {
                    holder.appendChild(el("h4", { style: "margin:8px 0 6px;color:var(--danger,#ef4444)", text: `Dead Ingress Backends (${sa.deadIngressBackends.length})` }));
                    holder.appendChild(buildTable(["Namespace", "Host / Path", "Service", "Reason"], sa.deadIngressBackends.map((d) => [
                      el("span", { class: "mono", text: d.namespace }),
                      el("span", { class: "mono", text: `${d.host}${d.path}` }),
                      el("strong", { class: "mono", text: d.service }),
                      el("span", { class: "pill pill-err", text: d.reason }),
                    ])));
                  } else {
                    holder.appendChild(el("div", { class: "callout ok", style: "margin-bottom:10px", text: "Zero dead Ingress backends! Every published HTTPS route resolves to a healthy Service with ready pods." }));
                  }
                  if ((sa.exposedServices || []).length) {
                    holder.appendChild(el("h4", { style: "margin:10px 0 6px", text: `Exposed NodePort / LoadBalancer Services (${sa.exposedServices.length})` }));
                    holder.appendChild(buildTable(["Namespace", "Service", "Type", "Ports", "Ready"], sa.exposedServices.map((s) => [
                      el("span", { class: "mono", text: s.namespace }),
                      el("strong", { class: "mono", text: s.name }),
                      el("span", { class: "pill pill-info", text: s.type }),
                      el("span", { class: "mono", style: "font-size:11px", text: (s.ports || []).join(", ") }),
                      String(s.readyEndpoints),
                    ])));
                  }
                } catch (e) {
                  holder.textContent = "";
                  holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to audit services" }));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: `Grade All (${uniqueHosts.length})`,
              onclick: async () => {
                toast(`Grading ${gradeBtns.length} published Ingress route(s) via in-cluster Traefik SNI…`);
                for (const item of gradeBtns) {
                  await runGradeHost(item.host, item.path, item.cell);
                }
                toast(`Graded ${tlsGrades.size} Ingress route(s)`, "ok");
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export TLS Audit CSV",
              onclick: () => downloadCsv(
                "swirl-ingress-tls-grades.csv",
                ["Namespace", "Host", "Path", "Service", "Grade", "TLS", "HTTPStatus", "LatencyMs", "HeadersPresent"],
                flatRoutes.map((r) => {
                  const g = tlsGrades.get(`${r.host}${r.path || "/"}`) || {};
                  return [r.ns, r.host, r.path || "/", r.svc, g.grade || "", g.tlsVersion || "", g.httpStatus || "", g.latencyMs ?? "", g.headersPresent != null ? `${g.headersPresent}/${g.headersTotal}` : ""];
                }),
              ),
            }),
          ),
        ),
        flatRoutes.length ? buildTable(["Namespace", "Host", "Path", "Backend Service", "TLS", "Security Grade", "Trace"], flatRoutes.map((r) => {
          const gradeCell = el("div", null);
          if (r.host) {
            gradeCell.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Grade TLS", onclick: () => runGradeHost(r.host, r.path || "/", gradeCell) }));
            gradeBtns.push({ host: r.host, path: r.path || "/", cell: gradeCell });
          } else {
            gradeCell.textContent = "—";
          }
          return [
            r.ns,
            r.host ? el("a", { href: `https://${r.host}${r.path || "/"}`, target: "_blank", rel: "noopener noreferrer", class: "mono", text: r.host }) : "—",
            el("span", { class: "mono", text: r.path || "/" }),
            el("span", { class: "mono", text: r.svc }),
            el("span", { class: `pill ${r.tls ? "pill-ok" : "pill-warn"}`, text: r.tls ? "HTTPS/TLS" : "HTTP" }),
            gradeCell,
            el("button", { class: "btn btn-sm", type: "button", text: "Trace Path", onclick: () => openLiveRouteTraceModal(r.ns, r.host, r.svc.split(":")[0]) }),
          ];
        })) : el("div", { class: "card-sub", text: "No Ingress routes found." }),
      ));
      if (certInv && certInv.available) {
        const cs = certInv.summary || {};
        const trCerts = certInv.traefikCerts || [];
        const httpsCerts = certInv.httpsEndpoints || [];
        const k3sCerts = certInv.k3sCerts || [];
        const certPill = (st) => st === "ok" ? "pill-ok" : (st === "warning" ? "pill-warn" : "pill-err");
        const allCerts = [
          ...trCerts.map((c) => ({ cat: "Traefik", target: `${c.cn || "origin"}${c.sans ? ` (${c.sans})` : ""}`, type: "Origin", expiresAt: c.expiresAt, days: Number(c.daysRemaining), status: c.status })),
          ...httpsCerts.map((c) => ({ cat: "HTTPS", target: c.url, type: c.tlsVersion || "TLS", expiresAt: c.expiresAt, days: Number(c.daysRemaining), status: c.status })),
          ...k3sCerts.map((c) => ({ cat: "K3s PKI", target: `${c.scope}/${c.file}`, type: c.isCa ? "CA" : "Leaf", expiresAt: c.expiresAt, days: Number(c.daysRemaining), status: c.status })),
        ].filter((c) => Number.isFinite(c.days)).sort((a, b) => a.days - b.days);

        function exportCertsIcs() {
          const fmtIcsDate = (iso) => {
            const d = new Date(iso);
            if (Number.isNaN(d.getTime())) return null;
            return d.toISOString().slice(0, 10).replace(/-/g, "");
          };
          const nowStamp = new Date().toISOString().replace(/[-:]/g, "").slice(0, 15) + "Z";
          const byDate = new Map();
          for (const c of allCerts) {
            const ds = fmtIcsDate(c.expiresAt);
            if (!ds) continue;
            const key = `${ds}|${c.cat}`;
            if (!byDate.has(key)) byDate.set(key, { ds, cat: c.cat, items: [] });
            byDate.get(key).items.push(c);
          }
          const lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Swirl Cloud Console//TLS PKI Renewal Calendar//EN", "CALSCALE:GREGORIAN"];
          let idx = 0;
          for (const grp of byDate.values()) {
            idx += 1;
            const sample = grp.items.slice(0, 6).map((x) => `${x.target} (${x.type})`).join("; ");
            const more = grp.items.length > 6 ? ` +${grp.items.length - 6} more` : "";
            lines.push(
              "BEGIN:VEVENT",
              `UID:swirl-cert-${grp.ds}-${idx}@swirl-cloud`,
              `DTSTAMP:${nowStamp}`,
              `DTSTART;VALUE=DATE:${grp.ds}`,
              `SUMMARY:[Swirl Cloud] ${grp.items.length} ${grp.cat} cert(s) expire`,
              `DESCRIPTION:${(sample + more).replace(/[\r\n]+/g, " ")}`,
              "BEGIN:VALARM",
              "TRIGGER:-P14D",
              "ACTION:DISPLAY",
              `DESCRIPTION:Renew ${grp.cat} TLS/PKI certificate(s) within 14 days`,
              "END:VALARM",
              "END:VEVENT",
            );
          }
          lines.push("END:VCALENDAR");
          const blob = new Blob([lines.join("\r\n") + "\r\n"], { type: "text/calendar;charset=utf-8" });
          const url = URL.createObjectURL(blob);
          const a = el("a", { href: url, download: "swirl-cert-renewals.ics" });
          document.body.appendChild(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
          toast(`Exported ${byDate.size} certificate renewal calendar event(s) (.ics)`);
        }

        const tlWrap = el("div", { style: "margin-bottom:12px" });
        let tlFilter = "all";
        function paintCertTimeline() {
          tlWrap.textContent = "";
          const shown = allCerts.filter((c) => {
            if (tlFilter === "soon") return c.days <= 90;
            if (tlFilter === "all") return true;
            return c.cat === tlFilter;
          });
          tlWrap.appendChild(el("div", { style: "display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px" },
            el("strong", { style: "font-size:13px", text: `Chronological Renewal Timeline (Nearest-First · ${shown.length} shown)` }),
            el("div", { class: "filter-pills" },
              ...[
                ["all", `All (${allCerts.length})`],
                ["soon", `<=90d (${allCerts.filter((c) => c.days <= 90).length})`],
                ["HTTPS", `HTTPS (${httpsCerts.length})`],
                ["Traefik", `Traefik (${trCerts.length})`],
                ["K3s PKI", `K3s PKI (${k3sCerts.length})`],
              ].map(([fid, flabel]) => el("button", {
                class: `filter-pill${tlFilter === fid ? " active" : ""}`,
                type: "button",
                text: flabel,
                onclick: () => { tlFilter = fid; paintCertTimeline(); },
              })),
            ),
          ));
          if (!shown.length) {
            tlWrap.appendChild(el("div", { class: "card-sub", text: "No certificates match this expiry filter." }));
            return;
          }
          tlWrap.appendChild(buildTable(["Category", "Certificate / Target", "Type", "Expires", "Countdown"], shown.slice(0, 15).map((c) => {
            const pct = Math.max(4, Math.min(100, Math.round((c.days / 365) * 100)));
            const barColor = c.days < 14 ? "var(--danger,#ef4444)" : (c.days < 30 ? "var(--warn,#e8650f)" : "var(--ok,#22c55e)");
            return [
              el("span", { class: "pill pill-muted", text: c.cat }),
              el("span", { class: "mono", style: "font-size:12px", text: c.target }),
              el("span", { class: `pill ${c.type === "TLS 1.3" ? "pill-ok" : "pill-muted"}`, text: c.type }),
              formatDate(c.expiresAt),
              el("div", { style: "min-width:130px" },
                el("div", { style: "display:flex;justify-content:space-between;font-size:11px;margin-bottom:2px" },
                  el("strong", { class: "mono", text: `${c.days}d` }),
                  el("span", { class: `pill ${certPill(c.status)}`, text: c.status }),
                ),
                el("div", { style: "height:5px;border-radius:3px;background:var(--border);overflow:hidden" },
                  el("div", { style: `height:100%;width:${pct}%;background:${barColor}` }),
                ),
              ),
            ];
          })));
        }
        paintCertTimeline();

        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: "Live TLS & K3s PKI Certificate Inventory & Renewal Timeline (Prometheus)" }),
              el("div", { class: "card-sub", text: `Live TLS expiry and protocol telemetry across Traefik, HTTPS probes, and K3s PKI without reading Kubernetes Secrets (${formatDate(certInv.checkedAt)}).` }),
            ),
            el("div", { class: "page-actions" },
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export .ics Calendar",
                onclick: exportCertsIcs,
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv(
                  "swirl-live-certificates.csv",
                  ["Category", "Target", "TLS/Type", "ExpiresAt", "DaysRemaining", "Status"],
                  allCerts.map((c) => [c.cat, c.target, c.type, c.expiresAt, c.days, c.status]),
                ),
              }),
              el("span", { class: `pill ${(cs.expiredCount || 0) > 0 ? "pill-err" : ((cs.expiringSoonCount || 0) > 0 ? "pill-warn" : "pill-ok")}`, text: (cs.expiredCount || 0) > 0 ? `${cs.expiredCount} Expired` : ((cs.expiringSoonCount || 0) > 0 ? `${cs.expiringSoonCount} Expiring <=30d` : "All Certs Valid") }),
            ),
          ),
          el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("HTTPS TLS Endpoints", `${cs.tls13Count || 0} / ${cs.httpsTotal || 0} TLS 1.3`, cs.minHttpsDays != null ? `Earliest expiry: ${cs.minHttpsDays}d` : "No probe SSL data"),
            kpiCard("Traefik Origin Certs", String(cs.traefikTotal || 0), cs.minTraefikDays != null ? `Earliest expiry: ${cs.minTraefikDays}d` : "No Traefik cert data"),
            kpiCard("K3s Cluster PKI", String(cs.k3sTotal || 0), cs.minK3sDays != null ? `Earliest expiry: ${cs.minK3sDays}d` : "No K3s PKI data"),
            kpiCard("Expiring <= 30d", String((cs.expiringSoonCount || 0) + (cs.expiredCount || 0)), `${cs.expiredCount || 0} expired`),
          ),
          tlWrap,
          trCerts.length ? el("div", { style: "margin-bottom:10px" }, buildTable(["Traefik Cert CN", "SANs", "Node", "Expires", "Remaining", "Status"], trCerts.map((c) => [
            el("strong", { text: c.cn || "—" }),
            el("span", { class: "mono", text: c.sans || "—" }),
            c.node || "—",
            formatDate(c.expiresAt),
            `${c.daysRemaining}d`,
            el("span", { class: `pill ${certPill(c.status)}`, text: c.status }),
          ]))) : null,
          httpsCerts.length ? el("details", { style: "margin-top:8px" },
            el("summary", { style: "cursor:pointer;font-size:13px;font-weight:600;color:var(--muted)", text: `Expand ${httpsCerts.length} live HTTPS endpoint TLS certificates` }),
            el("div", { style: "margin-top:8px" }, buildTable(["HTTPS Endpoint", "TLS", "Expires", "Remaining", "Status"], httpsCerts.map((c) => [
              el("span", { class: "mono", text: c.url }),
              el("span", { class: `pill ${c.tlsVersion === "TLS 1.3" ? "pill-ok" : "pill-warn"}`, text: c.tlsVersion || "—" }),
              formatDate(c.expiresAt),
              `${c.daysRemaining}d`,
              el("span", { class: `pill ${certPill(c.status)}`, text: c.status }),
            ]))),
          ) : null,
          k3sCerts.length ? el("details", { style: "margin-top:8px" },
            el("summary", { style: "cursor:pointer;font-size:13px;font-weight:600;color:var(--muted)", text: `Expand ${k3sCerts.length} live K3s cluster PKI certificates` }),
            el("div", { style: "margin-top:8px" }, buildTable(["Scope", "Certificate File", "Type", "Expires", "Remaining", "Status"], k3sCerts.map((c) => [
              c.scope || "—",
              el("span", { class: "mono", text: c.file }),
              c.isCa ? "CA" : "Leaf",
              formatDate(c.expiresAt),
              `${c.daysRemaining}d`,
              el("span", { class: `pill ${certPill(c.status)}`, text: c.status }),
            ]))),
          ) : null,
        ));
      }
      if (certs.length) {
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("h3", { class: "card-title", text: `Live cert-manager TLS Certificates (${certs.length})` }),
          ),
          buildTable(["Namespace", "Certificate", "Issuer", "DNS Names", "Status", "Expires"], certs.map((c) => [
            c.namespace,
            el("strong", { class: "mono", text: c.name }),
            c.issuer || "—",
            el("span", { class: "mono", text: (c.dnsNames || []).join(", ") }),
            el("span", { class: `pill ${c.ready ? "pill-ok" : "pill-err"}`, text: c.ready ? "Ready" : (c.reason || "NotReady") }),
            c.notAfter ? formatDate(c.notAfter) : "—",
          ])),
        ));
      }
      if (nps.length) {
        const npSearch = el("input", { type: "search", placeholder: "Filter NetworkPolicy…", style: "max-width:220px" });
        const npSlot = el("div");
        function paintNps() {
          const q = npSearch.value.trim().toLowerCase();
          const rows = nps.filter((p) => !q || `${p.namespace} ${p.name} ${p.selector}`.toLowerCase().includes(q));
          npSlot.textContent = "";
          npSlot.appendChild(buildTable(["Namespace", "NetworkPolicy", "Target Pods", "Types", "Ports"], rows.map((p) => [
            p.namespace,
            el("strong", { class: "mono", text: p.name }),
            el("span", { class: "mono", text: p.selector }),
            (p.policyTypes || []).join(", "),
            el("span", { class: "mono", text: [...(p.ingressPorts || []), ...(p.egressPorts || [])].slice(0, 6).join(", ") || "deny / any" }),
          ])));
        }
        npSearch.addEventListener("input", paintNps);
        paintNps();
        slot.appendChild(el("details", { class: "card", style: "margin-bottom:14px" },
          el("summary", { class: "card-header", style: "cursor:pointer;list-style:none" },
            el("div", null,
              el("h3", { class: "card-title", text: `All Live Kubernetes NetworkPolicies (${nps.length})` }),
              el("div", { class: "card-sub", text: "Expand to inspect pod selectors, policyTypes, and admitted ports." }),
            ),
            el("span", { class: "pill pill-info", text: "Expand Policies" }),
          ),
          el("div", { style: "margin:8px 0" }, npSearch),
          npSlot,
        ));
      }

      const svcRes = await apiGet("/v1/live/services").catch(() => ({ available: false, services: [] }));
      if (svcRes && svcRes.available) {
        const svcs = svcRes.services || [];
        const sNsSet = Array.from(new Set(svcs.map((s) => s.namespace))).sort();
        const sNsSel = el("select", { style: "max-width:170px" },
          el("option", { value: "", text: "All namespaces" }),
          ...sNsSet.map((n) => el("option", { value: n, text: n })),
        );
        const sUnhealthy = el("input", { type: "checkbox", checked: false });
        const sSlot = el("div");
        function paintSvcs() {
          const nf = sNsSel.value;
          const uo = sUnhealthy.checked;
          const rows = svcs.filter((s) => (!nf || s.namespace === nf) && (!uo || !s.healthy));
          sSlot.textContent = "";
          sSlot.appendChild(rows.length ? buildTable(["Namespace", "Service", "Type / IP", "Ports", "Ready Endpoints"], rows.map((s) => [
            el("span", { class: "pill pill-muted", text: s.namespace }),
            el("strong", { class: "mono", text: s.name }),
            el("span", { class: "mono", text: `${s.type} · ${s.clusterIP || "Headless"}` }),
            el("span", { class: "mono", style: "font-size:12px", text: (s.ports || []).slice(0, 4).join(", ") || "—" }),
            el("span", {
              class: `pill ${s.standbyOptional && s.readyEndpoints === 0 ? "pill-muted" : (s.healthy ? "pill-ok" : "pill-err")}`,
              text: !s.hasSelector ? "External / Headless" : (s.standbyOptional && s.readyEndpoints === 0 ? "Standby (0 on single-node)" : `${s.readyEndpoints} ready${s.notReadyEndpoints ? ` · ${s.notReadyEndpoints} not-ready` : ""}`),
            }),
          ])) : el("div", { class: "callout ok", text: "Zero matching unhealthy Services — all Service backends have Ready Endpoints." }));
        }
        sNsSel.addEventListener("change", paintSvcs);
        sUnhealthy.addEventListener("change", paintSvcs);
        paintSvcs();
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Kubernetes Services & Endpoint Health (${svcs.length})` }),
              el("div", { class: "card-sub", text: `${svcRes.unhealthyCount || 0} service(s) with 0 ready backend endpoints across readable namespaces.` }),
            ),
            el("div", { class: "page-actions" },
              el("label", { style: "display:flex;align-items:center;gap:6px;font-size:12px" }, sUnhealthy, "Unhealthy only"),
              sNsSel,
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv("swirl-live-services.csv", ["Namespace", "Service", "Type", "ClusterIP", "ReadyEndpoints", "NotReadyEndpoints", "Healthy"], svcs.map((s) => [s.namespace, s.name, s.type, s.clusterIP, s.readyEndpoints, s.notReadyEndpoints, s.healthy])),
              }),
            ),
          ),
          sSlot,
        ));
      }
      return;
    }

    if (state.liveTab === "alerts") {
      const [al, silRes, silAud] = await Promise.all([
        apiGet("/v1/live/alerts").catch(() => ({ available: false, summary: {}, alerts: [], ruleGroups: [] })),
        apiGet("/v1/live/alerts/silences").catch(() => ({ available: false, silences: [] })),
        apiGet("/v1/live/alerts/silences/audit").catch(() => ({ available: false, summary: {}, longLivedSilences: [], suppressedAlerts: [] })),
      ]);
      if (silAud && silAud.available && silAud.summary && ((silAud.summary.longLivedOver7d || 0) > 0 || (silAud.summary.suppressedAlertsCount || 0) > 0)) {
        const sas = silAud.summary;
        slot.appendChild(el("div", { class: "callout warn", style: "margin-bottom:12px", text: `Alertmanager Silence Hygiene: ${sas.longLivedOver7d || 0} long-lived silence(s) (>7d remaining) · ${sas.suppressedAlertsCount || 0} firing alert(s) currently suppressed by active silences.` }));
      }
      if (!al.available) {
        slot.appendChild(el("div", { class: "card" }, el("div", { class: "callout info", text: `Live Prometheus alerts unavailable: ${al.reason || "prometheus not connected"}` })));
        return;
      }
      const sm = al.summary || {};
      const list = al.alerts || [];
      const silences = (silRes && silRes.silences) || [];
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap" },
        el("div", null,
          el("strong", { text: "Need a single-pane health check across pods, alerts, Argo CD, storage runway, OOM risks, and TLS certs?" }),
          el("div", { class: "card-sub", text: "Run Automated Incident Triage to compute the live 0–100 Health Score with deduplicated findings and 1-click drilldowns." }),
        ),
        el("div", { class: "page-actions" },
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Notification Pipeline",
            onclick: async () => {
              const nhSlot = el("div", { class: "card-sub", text: "Checking Alertmanager, Postfix SMTP relay, and Console webhook pipeline…" });
              openModal("Live Alerting & Notification Pipeline Health", nhSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/notifications/health");
                const sm = res.summary || {};
                const ch = res.channels || [];
                nhSlot.textContent = "";
                nhSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Operational Channels", `${sm.operationalCount || 0} / ${sm.channelsTotal || 0}`, "End-to-end delivery"),
                  kpiCard("Silences / Webhooks", `${sm.activeSilences || 0} / ${sm.webhooksRegistered || 0}`, "Active Alertmanager & Console"),
                ));
                nhSlot.appendChild(buildTable(["Notification Channel", "Status", "Live Telemetry"], ch.map((c) => [
                  el("strong", { text: c.channel }),
                  el("span", { class: `pill ${c.status === "operational" ? "pill-ok" : (c.status === "degraded" ? "pill-err" : "pill-muted")}`, text: c.status }),
                  el("span", { class: "mono", style: "font-size:12px", text: c.detail }),
                ])));
              } catch (e) {
                nhSlot.textContent = "";
                nhSlot.appendChild(renderActionableError(e));
              }
            },
          }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "7d Alert Fatigue Audit",
            onclick: async () => {
              const nSlot = el("div", { class: "card-sub", text: "Computing 7-day Prometheus alert flapping and firing frequency…" });
              openModal("Live 7-Day Alert Fatigue & Flapping Leaderboard", nSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/alerts/noise");
                nSlot.textContent = "";
                if (!res || !res.available) {
                  nSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Alert noise analysis unavailable." }));
                  return;
                }
                const nsSm = res.summary || {};
                const aRows = res.alerts || [];
                nSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Distinct Alerts (7d)", String(nsSm.distinctAlerts7d || 0), `${nsSm.totalTransitions7d || 0} state transitions`),
                  kpiCard("Flapping Alerts (>=6×)", String(nsSm.flappingCount || 0), "Tune thresholds or root cause"),
                  kpiCard("Noisy Alerts", String(nsSm.noisyCount || 0), "High firing duration / transitions"),
                ));
                if (aRows.length) {
                  nSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-alerts-noise-7d.csv", ["AlertName", "Severity", "Flaps7d", "FiringSamples7d", "Status"], aRows.map((a) => [a.alertname, a.severity, a.flaps7d, a.firingSamples7d, a.status])),
                    }),
                  ));
                  nSlot.appendChild(buildTable(["Alert Name", "Severity", "7d Transitions", "Firing Samples", "Classification"], aRows.map((a) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: a.alertname }),
                    el("span", { class: `pill ${a.severity === "critical" ? "pill-err" : "pill-warn"}`, text: a.severity }),
                    el("span", { class: "mono", text: String(a.flaps7d) }),
                    el("span", { class: "mono", text: String(a.firingSamples7d) }),
                    el("span", { class: `pill ${a.status === "flapping" ? "pill-err" : (a.status === "noisy" ? "pill-warn" : "pill-ok")}`, text: a.status }),
                  ])));
                } else {
                  nSlot.appendChild(el("div", { class: "callout ok", text: "Zero alert firing noise recorded over the past 7 days — clean signal-to-noise ratio." }));
                }
              } catch (e) {
                nSlot.textContent = "";
                nSlot.appendChild(renderActionableError(e));
              }
            },
          }),
          el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Run Incident Triage", onclick: () => openLiveIncidentTriageModal() }),
        ),
      ));
      const sloCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
      slot.appendChild(sloCard);
      apiGet("/v1/live/slo/budgets").then((sloRes) => {
        if (!sloRes || !sloRes.available || !(sloRes.services || []).length) return;
        const ss = sloRes.summary || {};
        const svcs = sloRes.services || [];
        sloCard.style.display = "";
        sloCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live SRE Multi-Window SLO & Error-Budget Burn Matrix (Target ${ss.objectivePct ?? 99.5}%)` }),
            el("div", { class: "card-sub", text: `${ss.healthyCount || 0}/${ss.servicesTotal || 0} healthy · ${ss.slowBurnCount || 0} slow-burn (>=2x) · ${ss.fastBurnCount || 0} fast-burn (>=6x)` }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Weekly SLA Digest",
              onclick: async () => {
                const dSlot = el("div", { class: "card-sub", text: "Compiling Weekly Operations & SLA Digest from live cluster telemetry…" });
                let cachedMd = "";
                openModal("Swirl Cloud — Weekly SLA & Operations Digest", dSlot, [
                  el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Download .md", onclick: () => { if (cachedMd) downloadFile("swirl-weekly-sla-digest.md", cachedMd, "text/markdown"); } }),
                  el("button", { class: "btn btn-sm", type: "button", text: "Copy Markdown", onclick: () => { if (cachedMd) copyText(cachedMd, "weekly-sla-digest"); } }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const dg = await apiGet("/v1/live/slo/weekly-digest");
                  cachedMd = dg.markdown || "";
                  dSlot.textContent = "";
                  dSlot.appendChild(renderSafeMarkdown(cachedMd));
                } catch (e) {
                  dSlot.textContent = "";
                  dSlot.appendChild(el("div", { class: "callout err", text: e.message || "Failed to generate digest" }));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export SLO CSV",
              onclick: () => downloadCsv("swirl-slo-burn-rates.csv", ["URL", "Rate5mPct", "Rate30mPct", "Rate1hPct", "Rate6hPct", "Burn1h", "Burn6h", "Status"], svcs.map((x) => [x.url, x.rate5mPct ?? "", x.rate30mPct ?? "", x.rate1hPct ?? "", x.rate6hPct ?? "", x.burnRate1h, x.burnRate6h, x.status])),
            }),
          ),
        ));
        sloCard.appendChild(buildTable(["Service Endpoint", "5m", "30m", "1h", "6h", "1h / 6h Burn", "Budget State"], svcs.slice(0, 30).map((x) => {
          const bCls = x.status === "fast-burn" ? "pill-err" : (x.status === "slow-burn" ? "pill-warn" : "pill-ok");
          return [
            el("span", { class: "mono", style: "font-size:12px", text: x.url.replace("https://", "") }),
            x.rate5mPct != null ? `${x.rate5mPct}%` : "—",
            x.rate30mPct != null ? `${x.rate30mPct}%` : "—",
            x.rate1hPct != null ? `${x.rate1hPct}%` : "—",
            x.rate6hPct != null ? `${x.rate6hPct}%` : "—",
            el("span", { class: "mono", text: `${x.burnRate1h}x / ${x.burnRate6h}x` }),
            el("span", { class: `pill ${bCls}`, text: x.status.toUpperCase() }),
          ];
        })));
      }).catch(() => {});
      function openSilenceModal(presetAlert) {
        const nameIn = el("input", { type: "text", value: (presetAlert && presetAlert.alertname) || "", placeholder: "e.g. HostMaintenanceServiceFailed" });
        const nsIn = el("input", { type: "text", value: (presetAlert && presetAlert.namespace) || "", placeholder: "Optional namespace (blank = all)" });
        const durSel = el("select", null,
          el("option", { value: "60", text: "1 hour" }),
          el("option", { value: "240", text: "4 hours" }),
          el("option", { value: "720", text: "12 hours" }),
          el("option", { value: "1440", text: "24 hours" }),
          el("option", { value: "4320", text: "72 hours" }),
        );
        const cmtIn = el("input", { type: "text", placeholder: "Maintenance window / investigation ticket reference" });
        const errSlot = el("div");
        openModal(presetAlert ? `Silence Alert — ${presetAlert.alertname}` : "Create Alertmanager Silence", el("div", null,
          errSlot,
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Alertname (exact match)" }), nameIn),
            el("div", { class: "field" }, el("label", { text: "Namespace (optional)" }), nsIn),
          ),
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Duration" }), durSel),
            el("div", { class: "field" }, el("label", { text: "Audit Reason (required)" }), cmtIn),
          ),
        ), [
          el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
          el("button", {
            class: "btn btn-primary",
            type: "button",
            text: "Create Silence",
            onclick: async () => {
              errSlot.textContent = "";
              try {
                const r = await apiRequest("POST", "/v1/live/alerts/silences", {
                  alertname: nameIn.value.trim(),
                  namespace: nsIn.value.trim() || null,
                  durationMinutes: Number(durSel.value || 60),
                  comment: cmtIn.value.trim(),
                });
                closeModal();
                toast(`Created Alertmanager silence ${String(r.silenceId || "").slice(0, 8)} until ${formatDate(r.endsAt)}`, "ok");
                renderView();
              } catch (e) { errSlot.appendChild(renderActionableError(e)); }
            },
          }),
        ]);
      }
      const sevSel = el("select", { style: "max-width:150px" },
        el("option", { value: "", text: "All severities" }),
        el("option", { value: "critical", text: "Critical only" }),
        el("option", { value: "warning", text: "Warning only" }),
        el("option", { value: "info", text: "Info only" }),
      );
      const tblSlot = el("div");
      function paintAlerts() {
        const sv = sevSel.value;
        const rows = list.filter((a) => !sv || a.severity === sv);
        tblSlot.textContent = "";
        tblSlot.appendChild(rows.length ? buildTable(["State", "Severity", "Alert", "Target / Scope", "Summary", "Actions"], rows.map((a) => [
          el("span", { class: `pill ${a.state === "firing" ? "pill-err" : "pill-warn"}`, text: a.state }),
          el("span", { class: `pill ${a.severity === "critical" ? "pill-err" : (a.severity === "warning" ? "pill-warn" : "pill-info")}`, text: a.severity }),
          el("strong", { class: "mono", text: a.alertname }),
          el("span", { class: "mono", text: [a.namespace, a.target].filter(Boolean).join(" / ") || "cluster" }),
          el("span", { text: a.summary || a.description || "—" }),
          el("div", { class: "page-actions" },
            silRes && silRes.available ? el("button", { class: "btn btn-sm", type: "button", text: "Silence", onclick: () => openSilenceModal(a) }) : null,
            a.runbookUrl && /^https:\/\//.test(a.runbookUrl)
              ? el("a", { href: a.runbookUrl, target: "_blank", rel: "noopener noreferrer", class: "btn btn-sm", text: "Runbook" })
              : null,
          ),
        ])) : el("div", { class: "callout ok", text: "Zero matching active Prometheus alerts." }));
      }
      sevSel.addEventListener("change", paintAlerts);
      paintAlerts();

      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Firing Alerts", String(sm.firing || 0), `${sm.pending || 0} pending`),
        kpiCard("Critical", String(sm.critical || 0), sm.critical ? "Immediate attention" : "0 critical alerts"),
        kpiCard("Active Silences", silRes && silRes.available ? String(silences.length) : "—", "Alertmanager v2"),
        kpiCard("Prometheus Rules", String(sm.totalRules || 0), `${sm.ruleGroups || 0} groups · ${sm.unhealthyRules || 0} errors`),
      ));
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Prometheus Firing & Pending Alerts (${list.length})` }),
            el("div", { class: "card-sub", text: `Measured live at ${formatDate(al.checkedAt)} directly from in-cluster Prometheus.` }),
          ),
          el("div", { class: "page-actions" },
            silRes && silRes.available ? el("button", { class: "btn btn-sm btn-primary", type: "button", text: "+ New Silence", onclick: () => openSilenceModal(null) }) : null,
            sevSel,
          ),
        ),
        tblSlot,
      ));
      if (silRes && silRes.available) {
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Alertmanager Silences (${silences.length})` }),
              el("div", { class: "card-sub", text: "Time-bounded silences managed via Alertmanager /api/v2 with full audit logging." }),
            ),
          ),
          silences.length ? buildTable(["State", "Matchers", "Ends At", "Created By", "Reason", "Action"], silences.map((s) => [
            el("span", { class: `pill ${s.state === "active" ? "pill-info" : "pill-muted"}`, text: s.state }),
            el("span", { class: "mono", text: (s.matchers || []).map((m) => `${m.name}${m.isRegex ? "=~" : "="}${m.value}`).join(", ") }),
            formatDate(s.endsAt),
            s.createdBy || "—",
            s.comment || "—",
            el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Expire",
              onclick: async () => {
                try {
                  await apiRequest("DELETE", `/v1/live/alerts/silences/${encodeURIComponent(s.id)}`);
                  toast(`Expired silence ${s.id.slice(0, 8)}`, "warn");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
          ])) : el("div", { class: "card-sub", text: "Zero active or pending Alertmanager silences." }),
        ));
      }
      // Live Read-Only PromQL SRE Query Workbench
      const presets = [
        { label: "Top 10 RAM Pods (MiB)", expr: 'topk(10, sum by (namespace, pod) (container_memory_working_set_bytes{container!="",pod!=""}) / 1048576)' },
        { label: "Top 10 CPU Pods (cores)", expr: 'topk(10, sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[5m])))' },
        { label: "PVC Fill % (desc)", expr: 'sort_desc((kubelet_volume_stats_used_bytes / kubelet_volume_stats_capacity_bytes) * 100)' },
        { label: "Traefik RPS by Service", expr: 'topk(10, sum by (service) (rate(traefik_service_requests_total[5m])))' },
        { label: "Traefik 5xx Rate", expr: 'sum by (service) (rate(traefik_service_requests_total{code=~"5.."}[5m]))' },
        { label: "PostgreSQL Conns by DB", expr: 'pg_stat_database_numbackends{datname!=""}' },
        { label: "Kafka Consumer Lag", expr: 'sum by (consumergroup) (kafka_consumergroup_lag)' },
        { label: "Node CPU Utilization %", expr: '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)' },
      ];
      const pqIn = el("input", { type: "text", class: "mono", value: presets[0].expr, placeholder: "Enter read-only PromQL expression…", style: "flex:1;min-width:260px" });
      const pqMode = el("select", { style: "max-width:130px" },
        el("option", { value: "instant", text: "Instant Table" }),
        el("option", { value: "range", text: "Range Chart" }),
      );
      const pqWin = el("select", { style: "max-width:95px" },
        ...["1h", "6h", "24h", "7d"].map((wopt) => {
          const o = el("option", { value: wopt, text: wopt });
          if (wopt === "6h") o.selected = true;
          return o;
        }),
      );
      const pqOut = el("div", { class: "card-sub", style: "margin-top:10px", text: "Click Run Query or select any curated SRE preset above." });
      let lastPqRows = [];
      async function runPromql() {
        const expr = pqIn.value.trim();
        if (!expr) return;
        pqOut.textContent = "Querying live Prometheus…";
        try {
          const qs = new URLSearchParams({ query: expr, mode: pqMode.value, window: pqWin.value });
          const res = await apiGet(`/v1/live/prometheus/query?${qs.toString()}`);
          pqOut.textContent = "";
          if (!res.available) {
            pqOut.appendChild(el("div", { class: "callout warn", text: res.reason || "Prometheus unavailable" }));
            return;
          }
          const rows = res.results || [];
          lastPqRows = rows;
          if (!rows.length) {
            pqOut.appendChild(el("div", { class: "callout info", text: "Query succeeded with 0 matching series." }));
            return;
          }
          if (res.mode === "range") {
            const palette = ["#e8650f", "#6a33a6", "#22c55e", "#38bdf8", "#a855f7", "#f59e0b"];
            pqOut.appendChild(el("div", { class: "grid-2" }, rows.slice(0, 8).map((r, idx) => {
              const lbl = Object.entries(r.metric || {}).filter(([k]) => k !== "__name__").map(([k, v]) => `${k}=${v}`).join(", ") || expr.slice(0, 40);
              return renderTrendChartCard({
                label: lbl,
                unit: "",
                color: palette[idx % palette.length],
                current: r.current,
                min: r.min,
                max: r.max,
                avg: r.avg,
                points: r.points,
              });
            })));
          } else {
            pqOut.appendChild(buildTable(["Metric / Labels", "Value"], rows.map((r) => [
              el("span", { class: "mono", style: "font-size:12px", text: Object.entries(r.metric || {}).map(([k, v]) => `${k}="${v}"`).join(" ") || "(scalar)" }),
              el("strong", { class: "mono", text: String(r.value) }),
            ])));
          }
        } catch (e) {
          pqOut.textContent = "";
          pqOut.appendChild(el("div", { class: "err-callout", text: e.message }));
        }
      }
      pqIn.addEventListener("keydown", (ev) => { if (ev.key === "Enter") runPromql(); });
      slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Read-Only PromQL SRE Query Workbench" }),
            el("div", { class: "card-sub", text: "Run instant vector tables or time-series SVG range charts directly against in-cluster Prometheus." }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-promql-result.csv", ["Labels", "Value"], lastPqRows.map((r) => [JSON.stringify(r.metric || {}), r.value ?? r.current ?? ""])),
          }),
        ),
        el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px" },
          ...presets.map((pr) => el("button", {
            class: "filter-pill",
            type: "button",
            text: pr.label,
            onclick: () => { pqIn.value = pr.expr; runPromql(); },
          })),
        ),
        el("div", { class: "page-actions", style: "flex-wrap:wrap" },
          pqIn,
          pqMode,
          pqWin,
          el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Run Query", onclick: runPromql }),
        ),
        pqOut,
      ));

      const arCard = el("div", { class: "card", style: "margin-top:14px" }, el("div", { class: "card-sub", text: "Loading live Prometheus alerting rules catalog…" }));
      slot.appendChild(arCard);
      apiGet("/v1/live/alerts/rules").then((ar) => {
        arCard.textContent = "";
        if (!ar || !ar.available) {
          arCard.appendChild(el("div", { class: "card-sub", text: "Live Prometheus alerting rules unavailable." }));
          return;
        }
        const rs = ar.summary || {};
        const rules = ar.rules || [];
        const groups = ar.groups || [];
        let stFilter = rs.firingCount > 0 ? "firing" : "all";
        const gSel = el("select", { style: "max-width:200px" },
          el("option", { value: "", text: `All groups (${groups.length})` }),
          ...groups.map((g) => el("option", { value: g.group, text: `${g.group} (${g.rules})` })),
        );
        const rSearch = el("input", { type: "search", placeholder: "Search alert name or PromQL…", style: "max-width:220px" });
        const stPills = el("div", { class: "filter-pills" });
        const rSlot = el("div");
        function paintRules() {
          const gf = gSel.value;
          const q = rSearch.value.trim().toLowerCase();
          const vis = rules.filter((r) => {
            if (stFilter !== "all" && r.state !== stFilter) return false;
            if (gf && r.group !== gf) return false;
            if (q && !`${r.group} ${r.name} ${r.severity} ${r.query} ${r.summary}`.toLowerCase().includes(q)) return false;
            return true;
          });
          stPills.textContent = "";
          for (const [fid, flbl] of [
            ["all", `All (${rules.length})`],
            ["firing", `Firing (${rs.firingCount || 0})`],
            ["pending", `Pending (${rs.pendingCount || 0})`],
            ["inactive", `Inactive (${rs.inactiveCount || 0})`],
          ]) {
            stPills.appendChild(el("button", {
              class: `filter-pill${stFilter === fid ? " active" : ""}`,
              type: "button",
              text: flbl,
              onclick: () => { stFilter = fid; paintRules(); },
            }));
          }
          rSlot.textContent = "";
          rSlot.appendChild(vis.length ? buildTable(["Rule / Group", "State", "Severity", "For", "PromQL Expression", "Action"], vis.slice(0, 60).map((r) => [
            el("div", null,
              el("strong", { class: "mono", style: "font-size:12px", text: r.name }),
              el("div", { class: "mono", style: "font-size:11px;color:var(--muted)", text: r.group }),
            ),
            el("span", { class: `pill ${r.state === "firing" ? "pill-err" : (r.state === "pending" ? "pill-warn" : "pill-ok")}`, text: r.state }),
            el("span", { class: `pill ${r.severity === "critical" ? "pill-err" : (r.severity === "warning" ? "pill-warn" : "pill-muted")}`, text: r.severity }),
            el("span", { class: "mono", text: r.durationSeconds ? `${r.durationSeconds}s` : "0s" }),
            el("div", { style: "max-width:340px" },
              el("div", { class: "mono", style: "font-size:11px;word-break:break-word", text: r.query.slice(0, 140) + (r.query.length > 140 ? "…" : "") }),
              r.summary ? el("div", { style: "font-size:11px;color:var(--muted)", text: r.summary.slice(0, 100) }) : null,
            ),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Test in PromQL",
              onclick: () => {
                pqIn.value = r.query;
                pqIn.scrollIntoView({ behavior: "smooth", block: "center" });
                runPromql();
                toast(`Executed PromQL for alert rule ${r.name}`, "ok");
              },
            }),
          ])) : el("div", { class: "card-sub", text: "No Prometheus alert rules match this filter." }));
        }
        gSel.addEventListener("change", paintRules);
        rSearch.addEventListener("input", paintRules);
        paintRules();
        arCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Prometheus Alerting Rules Catalog (${rs.rulesTotal || 0} rules across ${rs.groupsTotal || 0} groups)` }),
            el("div", { class: "card-sub", text: "Every declarative alerting rule live in Prometheus — click Test in PromQL to evaluate its expression immediately." }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-prometheus-alert-rules.csv", ["Group", "Alert", "State", "Severity", "DurationSec", "EvalMs", "Query"], rules.map((r) => [r.group, r.name, r.state, r.severity, r.durationSeconds, r.evalMs, r.query])),
            }),
            el("span", { class: `pill ${(rs.unhealthyRules || 0) === 0 ? "pill-ok" : "pill-err"}`, text: (rs.unhealthyRules || 0) === 0 ? "All Rules Healthy" : `${rs.unhealthyRules} Eval Errors` }),
          ),
        ));
        arCard.appendChild(el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px" }, stPills, gSel, rSearch));
        arCard.appendChild(rSlot);
      }).catch(() => { arCard.textContent = "Failed to load Prometheus alerting rules."; });

      const tgCard = el("div", { class: "card", style: "margin-top:14px" }, el("div", { class: "card-sub", text: "Loading live Prometheus scrape targets & TSDB health…" }));
      slot.appendChild(tgCard);
      apiGet("/v1/live/prometheus/targets").then((tg) => {
        tgCard.textContent = "";
        if (!tg || !tg.available) {
          tgCard.appendChild(el("div", { class: "card-sub", text: "Live Prometheus scrape target inventory unavailable." }));
          return;
        }
        const ts = tg.summary || {};
        const targets = tg.targets || [];
        const jobs = tg.jobs || [];
        let tFilter = ts.targetsDown > 0 ? "down" : "all";
        const jSel = el("select", { style: "max-width:180px" },
          el("option", { value: "", text: `All jobs (${jobs.length})` }),
          ...jobs.map((j) => el("option", { value: j.job, text: `${j.job} (${j.up}/${j.total})` })),
        );
        const fPills = el("div", { class: "filter-pills" });
        const tSlot = el("div");
        function paintTargets() {
          const jf = jSel.value;
          const vis = targets.filter((t) => {
            if (jf && t.job !== jf) return false;
            if (tFilter === "down") return t.health !== "up";
            if (tFilter === "slow") return Number(t.scrapeDurationMs || 0) >= 500;
            return true;
          });
          fPills.textContent = "";
          for (const [id, lbl] of [["all", `All (${targets.length})`], ["down", `Down (${ts.targetsDown || 0})`], ["slow", "Slow (>=500ms)"]]) {
            fPills.appendChild(el("button", {
              class: `filter-pill${tFilter === id ? " active" : ""}`,
              type: "button",
              text: lbl,
              onclick: () => { tFilter = id; paintTargets(); },
            }));
          }
          tSlot.textContent = "";
          tSlot.appendChild(vis.length ? buildTable(["Job", "Instance", "Health", "Scrape Time", "Last Error"], vis.slice(0, 60).map((t) => [
            el("strong", { class: "mono", text: t.job }),
            el("span", { class: "mono", style: "font-size:12px", text: t.instance }),
            el("span", { class: `pill ${t.health === "up" ? "pill-ok" : "pill-err"}`, text: t.health.toUpperCase() }),
            el("span", { class: `pill ${t.scrapeDurationMs >= 500 ? "pill-warn" : "pill-muted"} mono`, text: `${t.scrapeDurationMs} ms` }),
            t.lastError ? el("span", { class: "mono", style: "font-size:11.5px;color:var(--err)", text: t.lastError }) : "—",
          ])) : el("div", { class: "card-sub", text: "No Prometheus scrape targets match this filter." }));
        }
        jSel.addEventListener("change", paintTargets);
        paintTargets();
        tgCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Prometheus Scrape Targets (${ts.targetsUp || 0}/${ts.targetsTotal || 0} UP) & TSDB Health` }),
            el("div", { class: "card-sub", text: `${jobs.length} scrape jobs · ${ts.headSeries != null ? `${ts.headSeries.toLocaleString()} active TSDB series` : "TSDB active"} · ${ts.storageMiB != null ? `${ts.storageMiB} MiB blocks` : ""} · ${ts.ruleEvalFailures1h || 0} rule eval failures (1h)` }),
          ),
          el("div", { class: "page-actions" },
            fPills,
            jSel,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Scrape Job Samples",
              onclick: async () => {
                const jSlot = el("div", { class: "card-sub", text: "Profiling Prometheus scrape jobs by samples scraped and duration…" });
                openModal("Live Prometheus Scrape Job Samples & Health Breakdown", jSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/prometheus/jobs");
                  const sm = res.summary || {};
                  const jobsJ = res.jobs || [];
                  jSlot.textContent = "";
                  jSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Scrape Jobs", String(sm.jobsTotal || 0), `${sm.degradedJobs || 0} degraded`),
                    kpiCard("Samples / Scrape", (sm.totalSamplesPerScrape || 0).toLocaleString(), `Top job: ${sm.topSampleJob || "—"}`),
                  ));
                  jSlot.appendChild(buildTable(["Scrape Job", "UP / Total", "Samples", "Avg Scrape ms", "Status"], jobsJ.map((j) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: j.job }),
                    `${j.targetsUp} / ${j.targetsTotal}`,
                    el("span", { class: "mono", text: Number(j.samplesScraped || 0).toLocaleString() }),
                    `${j.avgScrapeMs} ms`,
                    el("span", { class: `pill ${j.status === "healthy" ? "pill-ok" : "pill-err"}`, text: j.status }),
                  ])));
                } catch (e) {
                  jSlot.textContent = "";
                  jSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Rule Group Latency",
              onclick: async () => {
                const rSlot = el("div", { class: "card-sub", text: "Profiling Prometheus rule group evaluation durations…" });
                openModal("Live Prometheus Rule Group Evaluation Latency", rSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/prometheus/rules-perf");
                  const sm = res.summary || {};
                  const grps = res.groups || [];
                  rSlot.textContent = "";
                  rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Rule Groups / Rules", `${sm.groupsTotal || 0} / ${sm.rulesTotal || 0}`, `Slowest: ${sm.maxEvalMs ?? 0} ms`),
                    kpiCard("Slow (>500ms) / Errors", `${sm.slowGroupsOver500Ms || 0} / ${sm.errorGroups || 0}`, "Prometheus evaluator budget"),
                  ));
                  rSlot.appendChild(buildTable(["Rule Group", "Rules", "Interval", "Eval ms", "Budget %", "Status"], grps.map((g) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: g.name }),
                    String(g.rulesCount),
                    `${g.intervalSeconds}s`,
                    el("span", { class: "mono", text: `${g.evaluationMs} ms` }),
                    `${g.intervalBudgetPct}%`,
                    el("span", { class: `pill ${g.status === "ok" ? "pill-ok" : (g.status === "watch" ? "pill-warn" : "pill-err")}`, text: g.status }),
                  ])));
                } catch (e) {
                  rSlot.textContent = "";
                  rSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "TSDB Cardinality",
              onclick: async () => {
                const cSlot = el("div", { class: "card-sub", text: "Querying Prometheus TSDB /api/v1/status/tsdb cardinality profile…" });
                openModal("Live Prometheus TSDB Metric Cardinality Inspector", cSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/prometheus/cardinality");
                  cSlot.textContent = "";
                  if (!res || !res.available) {
                    cSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Prometheus TSDB cardinality unavailable." }));
                    return;
                  }
                  const hs = res.headStats || {};
                  const topM = res.topMetricsBySeries || [];
                  const topL = res.topLabelsByMemoryBytes || [];
                  cSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Active Head Series", (hs.numSeries || 0).toLocaleString(), `Health: ${res.health || "healthy"}`),
                    kpiCard("Label Pairs", (hs.numLabelPairs || 0).toLocaleString(), "Distinct label=value pairs"),
                    kpiCard("Head Chunks", (hs.chunkCount || 0).toLocaleString(), "In-memory TSDB chunks"),
                  ));
                  cSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-prometheus-cardinality.csv", ["MetricName", "SeriesCount"], topM.map((m) => [m.name, m.value])),
                    }),
                  ));
                  cSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: "Top 15 Highest-Cardinality Metrics" }));
                  cSlot.appendChild(buildTable(["Metric Name", "Active Series"], topM.map((m) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: m.name }),
                    el("span", { class: `pill ${(m.value || 0) >= 10000 ? "pill-warn" : "pill-muted"} mono`, text: Number(m.value || 0).toLocaleString() }),
                  ])));
                  if (topL.length) {
                    cSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:12px 0 6px", text: "Top 10 Labels by Memory Bytes" }));
                    cSlot.appendChild(buildTable(["Label Name", "Memory Footprint"], topL.map((l) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: l.name }),
                      `${(Number(l.value || 0) / 1024).toFixed(1)} KiB`,
                    ])));
                  }
                } catch (e) {
                  cSlot.textContent = "";
                  cSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-prometheus-targets.csv", ["Job", "Instance", "Namespace", "Health", "ScrapeDurationMs", "LastError"], targets.map((t) => [t.job, t.instance, t.namespace, t.health, t.scrapeDurationMs, t.lastError])),
            }),
          ),
        ));
        tgCard.appendChild(tSlot);
      }).catch(() => {});
      return;
    }

    if (state.liveTab === "cves") {
      const vul = await apiGet("/v1/live/security/vulnerabilities").catch(() => ({ available: false, summary: {}, workloads: [], hostVulnerabilities: [] }));
      if (!vul.available) {
        slot.appendChild(el("div", { class: "card" }, el("div", { class: "callout info", text: `Live Trivy CVE telemetry unavailable: ${vul.reason || "prometheus not connected"}` })));
        return;
      }
      const sm = vul.summary || {};
      const wks = vul.workloads || [];
      const hostV = vul.hostVulnerabilities || [];
      const vSearch = el("input", { type: "search", placeholder: "Filter namespace, workload, image…", style: "max-width:250px" });
      const wSlot = el("div");
      function paintWks() {
        const q = vSearch.value.trim().toLowerCase();
        const rows = wks.filter((w) => !q || `${w.namespace} ${w.name} ${w.image}`.toLowerCase().includes(q));
        wSlot.textContent = "";
        wSlot.appendChild(rows.length ? buildTable(["Namespace", "Workload", "Image", "Critical", "High", "Medium", "Low"], rows.map((w) => [
          w.namespace,
          el("strong", { text: `${w.kind}/${w.name}` }),
          el("span", { class: "mono", text: w.image }),
          el("span", { class: `pill ${w.critical > 0 ? "pill-err" : "pill-ok"}`, text: String(w.critical) }),
          el("span", { class: `pill ${w.high > 0 ? "pill-warn" : "pill-muted"}`, text: String(w.high) }),
          String(w.medium),
          String(w.low),
        ])) : el("div", { class: "callout ok", text: "Zero matching workload image vulnerabilities." }));
      }
      vSearch.addEventListener("input", paintWks);
      paintWks();

      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Image Critical CVEs", String(sm.imageCritical || 0), `${sm.imageHigh || 0} High across ${sm.workloadsWithFindings || 0} workloads`),
        kpiCard("Host Critical CVEs", String(sm.hostCritical || 0), `${sm.hostHigh || 0} High (${sm.hostTotal || 0} total host findings)`),
        kpiCard("Trivy DB Updated", sm.trivyDbUpdatedIso ? formatDate(sm.trivyDbUpdatedIso) : "—", "In-cluster Trivy Operator"),
        kpiCard("Export Report", "JSON", "Live Prometheus snapshot"),
      ));
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Container Image Vulnerabilities — Trivy Operator (${wks.length} workloads)` }),
            el("div", { class: "card-sub", text: "Live trivy_image_vulnerabilities breakdown across all running cluster namespaces." }),
          ),
          el("div", { class: "page-actions" },
            vSearch,
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Security Posture",
              onclick: async () => {
                const spSlot = el("div", { class: "card-sub", text: "Computing 6-pillar CISO Security Posture Scorecard from live cluster telemetry…" });
                let cachedMd = "";
                openModal("Swirl Cloud — 6-Pillar Live Security Posture Scorecard", spSlot, [
                  el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Download .md", onclick: () => { if (cachedMd) downloadFile("swirl-security-posture.md", cachedMd, "text/markdown"); } }),
                  el("button", { class: "btn btn-sm", type: "button", text: "Copy Markdown", onclick: () => { if (cachedMd) copyText(cachedMd); } }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/security/posture");
                  cachedMd = res.markdown || "";
                  spSlot.textContent = "";
                  const pillars = res.pillars || [];
                  spSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Security Grade", res.grade || "—", `Overall ${res.overallScore ?? 0} / 100`),
                    kpiCard("Live Pillars", String(pillars.length), "Network · Supply-Chain · PSS · IAM · Vault · TLS"),
                  ));
                  spSlot.appendChild(buildTable(["Security Pillar", "Score", "Live Runtime Evidence"], pillars.map((p) => [
                    el("strong", { text: p.name }),
                    el("span", { class: `pill ${p.score >= 90 ? "pill-ok" : (p.score >= 70 ? "pill-warn" : "pill-err")} mono`, text: `${p.score} / 100` }),
                    el("span", { class: "mono", style: "font-size:12px", text: p.detail }),
                  ])));
                } catch (e) {
                  spSlot.textContent = "";
                  spSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Runtime Stack BOM",
              onclick: async () => {
                const rSlot = el("div", { class: "card-sub", text: "Classifying running container images into Architecture Runtime Stacks…" });
                openModal("Live Architecture & Runtime Stack Bill-of-Materials", rSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/runtimes");
                  const sm = res.summary || {};
                  const rows = res.stacks || [];
                  rSlot.textContent = "";
                  rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Runtime Stacks", String(sm.stacksCount || 0), `${sm.uniqueImages || 0} unique images`),
                    kpiCard("Containers / Pinned", `${sm.totalContainers || 0} / ${sm.digestPinnedImages || 0}`, "@sha256 digest-pinned images"),
                  ));
                  rSlot.appendChild(buildTable(["Technology Stack", "Images", "Containers", "Digest Pinned", "Samples"], rows.map((s) => [
                    el("strong", { text: s.stack }),
                    String(s.uniqueImages),
                    String(s.containerCount),
                    String(s.digestPinned),
                    el("span", { class: "mono", style: "font-size:11.5px;color:var(--muted)", text: (s.sampleImages || []).join(", ") }),
                  ])));
                } catch (e) {
                  rSlot.textContent = "";
                  rSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Privilege Scan",
              onclick: async () => {
                const pSlot = el("div", { class: "card-sub", text: "Deep-scanning running Pods for privileged containers, hostNetwork/PID, hostPath, and root UIDs…" });
                openModal("Live Pod Runtime Privilege & Escalation Scanner", pSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/security/privileges");
                  const sm = res.summary || {};
                  const rows = res.findings || [];
                  pSlot.textContent = "";
                  pSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Privilege Score", `${sm.privilegeScore ?? 100} / 100`, `${sm.cleanPods || 0} / ${sm.podsScanned || 0} clean pods`),
                    kpiCard("Privileged / hostNS", `${sm.privilegedContainers || 0} / ${sm.hostNamespacePods || 0}`, `${sm.hostPathPods || 0} hostPath · ${sm.rootUidContainers || 0} uid0`),
                  ));
                  pSlot.appendChild(rows.length ? buildTable(["Namespace / Pod", "Severity", "Detected Risks"], rows.slice(0, 60).map((f) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: `${f.namespace}/${f.pod}` }),
                    el("span", { class: `pill ${f.severity === "critical" ? "pill-err" : "pill-warn"}`, text: f.severity }),
                    el("span", { class: "mono", style: "font-size:11.5px", text: (f.risks || []).join(", ") }),
                  ])) : el("div", { class: "callout ok", text: "100/100 — Zero privileged containers, hostNamespace pods, or hostPath volumes detected." }));
                } catch (e) {
                  pSlot.textContent = "";
                  pSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Rotation Calendar",
              onclick: async () => {
                const cSlot = el("div", { class: "card-sub", text: "Building unified 90-day TLS certificate & Vault credential rotation calendar…" });
                openModal("Live 90-Day Security Rotation Calendar", cSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/security/rotation-calendar");
                  const sm = res.summary || {};
                  const items = res.items || [];
                  cSlot.textContent = "";
                  cSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Tracked Assets", String(sm.itemsTotal || 0), `${sm.overdue || 0} overdue · ${sm.due14d || 0} <=14d`),
                    kpiCard("Due Within 30d", String(sm.due30d || 0), "TLS certs + Vault KV secrets"),
                  ));
                  if (items.length) {
                    cSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                      el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Export CSV",
                        onclick: () => downloadCsv("swirl-rotation-calendar.csv", ["Kind", "Target", "DaysRemaining", "Urgency", "Action"], items.map((x) => [x.kind, x.target, x.daysRemaining, x.urgency, x.action])),
                      }),
                    ));
                    cSlot.appendChild(buildTable(["Type", "Target", "Days Left", "Urgency", "Action"], items.slice(0, 50).map((x) => [
                      el("span", { class: "pill pill-muted", text: x.kind }),
                      el("strong", { class: "mono", style: "font-size:12px", text: x.target }),
                      el("span", { class: "mono", text: `${x.daysRemaining}d` }),
                      el("span", { class: `pill ${x.urgency === "ok" ? "pill-ok" : (x.urgency === "overdue" ? "pill-err" : "pill-warn")}`, text: x.urgency }),
                      el("span", { style: "font-size:11.5px;color:var(--muted)", text: x.action }),
                    ])));
                  } else {
                    cSlot.appendChild(el("div", { class: "callout info", text: "No TLS certificates or Vault credentials tracked in Prometheus yet." }));
                  }
                } catch (e) {
                  cSlot.textContent = "";
                  cSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "SA Token Audit",
              onclick: async () => {
                const sSlot = el("div", { class: "card-sub", text: "Auditing Pod ServiceAccount automount token posture (CIS K8s 5.1.5 / 5.1.6)…" });
                openModal("Live Kubernetes ServiceAccount Token Hygiene Audit", sSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/security/serviceaccounts");
                  sSlot.textContent = "";
                  if (!res || !res.available) {
                    sSlot.appendChild(el("div", { class: "callout warn", text: "ServiceAccount audit unavailable." }));
                    return;
                  }
                  const sSm = res.summary || {};
                  const accs = res.accounts || [];
                  sSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("SA Hygiene Score", `${sSm.hygieneScore ?? 100} / 100`, `${sSm.podsAudited || 0} pods audited`),
                    kpiCard("Default SA w/ Token", String(sSm.defaultSaWithTokenPods || 0), "CIS 5.1.5 / 5.1.6 risk"),
                    kpiCard("Token Disabled", String(sSm.tokenDisabledPods || 0), `${sSm.customSaWithTokenPods || 0} dedicated SA`),
                  ));
                  sSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-serviceaccounts-audit.csv", ["Namespace", "ServiceAccount", "IsDefault", "Pods", "MountingToken", "TokenDisabled"], accs.map((a) => [a.namespace, a.serviceAccount, a.isDefault ? "yes" : "no", a.podsCount, a.podsMountingToken, a.podsTokenDisabled])),
                    }),
                  ));
                  sSlot.appendChild(buildTable(["Namespace", "ServiceAccount", "Pods", "Mounting Token", "Token Disabled"], accs.slice(0, 60).map((a) => [
                    el("span", { class: "pill pill-muted mono", text: a.namespace }),
                    el("strong", { class: "mono", text: a.serviceAccount }),
                    String(a.podsCount),
                    el("span", { class: `pill ${a.isDefault && a.podsMountingToken > 0 ? "pill-warn" : "pill-ok"} mono`, text: String(a.podsMountingToken) }),
                    String(a.podsTokenDisabled),
                  ])));
                } catch (e) {
                  sSlot.textContent = "";
                  sSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Image Policy Audit",
              onclick: async () => {
                const iSlot = el("div", { class: "card-sub", text: "Auditing container images for mutable tags, @sha256 digests, and sovereign registry usage…" });
                openModal("Live Container Image Supply-Chain Policy Audit", iSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/security/image-policy");
                  iSlot.textContent = "";
                  if (!res || !res.available) {
                    iSlot.appendChild(el("div", { class: "callout warn", text: "Image policy audit unavailable." }));
                    return;
                  }
                  const iSm = res.summary || {};
                  const viols = res.violations || [];
                  const regs = res.registries || [];
                  iSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Image Policy Score", `${iSm.policyScore ?? 100} / 100`, `${iSm.containersAudited || 0} containers`),
                    kpiCard("Mutable Tag Violations", String(iSm.mutableTagViolations || 0), `${iSm.digestPinned || 0} @sha256 digest-pinned`),
                    kpiCard("Sovereign Registry", String(iSm.sovereignRegistryContainers || 0), `Always: ${iSm.pullPolicyAlways || 0} · IfNotPresent: ${iSm.pullPolicyIfNotPresent || 0}`),
                  ));
                  if (regs.length) {
                    iSlot.appendChild(el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px" },
                      ...regs.map((r) => el("span", { class: "pill pill-muted mono", text: `${r.registry}: ${r.containers}` })),
                    ));
                  }
                  if (viols.length) {
                    iSlot.appendChild(buildTable(["Namespace / Pod", "Container", "Image", "Violation"], viols.map((v) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: `${v.namespace}/${v.pod}` }),
                      el("span", { class: "mono", text: v.container }),
                      el("span", { class: "mono", style: "font-size:11.5px", text: v.image }),
                      el("span", { class: "pill pill-warn", text: v.issue }),
                    ])));
                  } else {
                    iSlot.appendChild(el("div", { class: "callout ok", text: "100/100 — Zero mutable :latest/:main tag violations across all running containers." }));
                  }
                } catch (e) {
                  iSlot.textContent = "";
                  iSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", { class: "btn btn-sm", type: "button", text: "Export JSON", onclick: () => downloadFile("swirl-trivy-live-cves.json", JSON.stringify(vul, null, 2), "application/json") }),
          ),
        ),
        wSlot,
      ));
      slot.appendChild(el("details", { class: "card" },
        el("summary", { class: "card-header", style: "cursor:pointer;list-style:none" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Bare-Metal Host Package CVEs (${hostV.length})` }),
            el("div", { class: "card-sub", text: "From nightly host Trivy scan (swirl_cloud_host_vulnerability)." }),
          ),
          el("span", { class: "pill pill-info", text: "Expand Host CVEs" }),
        ),
        hostV.length ? buildTable(["CVE ID", "Severity", "Package", "Installed", "Fixed In"], hostV.map((h) => [
          el("strong", { class: "mono", text: h.vulnId }),
          el("span", { class: `pill ${h.severity === "critical" ? "pill-err" : (h.severity === "high" ? "pill-warn" : "pill-muted")}`, text: h.severity }),
          el("span", { class: "mono", text: h.package }),
          el("span", { class: "mono", text: h.installedVersion }),
          el("span", { class: "mono", text: h.fixedVersion || "—" }),
        ])) : el("div", { class: "callout ok", text: "Zero host package vulnerabilities reported." }),
      ));

      // Live Kubernetes Workload PSS-Restricted Hardening Audit
      const hard = await apiGet("/v1/live/security/hardening").catch(() => ({ available: false, summary: {}, workloads: [] }));
      if (hard.available) {
        const hs = hard.summary || {};
        const hlist = hard.workloads || [];
        const hNsSet = Array.from(new Set(hlist.map((w) => w.namespace))).sort();
        const hNsSel = el("select", { style: "max-width:170px" },
          el("option", { value: "", text: "All namespaces" }),
          ...hNsSet.map((n) => el("option", { value: n, text: n })),
        );
        const hGapsOnly = el("input", { type: "checkbox", checked: true });
        const hSlot = el("div");
        function paintHardening() {
          const nf = hNsSel.value;
          const go = hGapsOnly.checked;
          const rows = hlist.filter((w) => (!nf || w.namespace === nf) && (!go || w.gapCount > 0));
          hSlot.textContent = "";
          hSlot.appendChild(rows.length ? buildTable(["Namespace", "Kind", "Workload", "Status", "Hardening Gaps"], rows.map((w) => [
            el("span", { class: "pill pill-muted", text: w.namespace }),
            w.kind,
            el("strong", { class: "mono", text: w.name }),
            el("span", { class: `pill ${w.hardened ? "pill-ok" : "pill-warn"}`, text: w.hardened ? "Hardened" : `${w.gapCount} gap(s)` }),
            w.gaps.length
              ? el("div", { style: "display:flex;gap:4px;flex-wrap:wrap" }, w.gaps.slice(0, 8).map((g) => el("span", { class: "pill pill-muted mono", text: g })))
              : el("span", { style: "color:var(--ok)", text: "PSS-Restricted + limits OK" }),
          ])) : el("div", { class: "callout ok", text: "All matching workloads pass PSS-Restricted & resource-limit checks." }));
        }
        hNsSel.addEventListener("change", paintHardening);
        hGapsOnly.addEventListener("change", paintHardening);
        paintHardening();
        slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Workload PSS-Restricted Hardening Audit (${hs.complianceScorePct ?? 100}% compliant)` }),
              el("div", { class: "card-sub", text: `${hs.fullyHardened || 0}/${hs.totalWorkloads || 0} workloads pass runAsNonRoot, allowPrivilegeEscalation=false, readOnlyRootFilesystem, drop=ALL, seccomp, and CPU/RAM limits.` }),
            ),
            el("div", { class: "page-actions" },
              el("label", { style: "display:flex;align-items:center;gap:6px;font-size:12px" }, hGapsOnly, "Gaps only"),
              hNsSel,
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv("swirl-workload-hardening.csv", ["Namespace", "Kind", "Workload", "Hardened", "GapCount", "Gaps"], hlist.map((w) => [w.namespace, w.kind, w.name, w.hardened, w.gapCount, (w.gaps || []).join("; ")])),
              }),
            ),
          ),
          el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Fully Hardened", `${hs.fullyHardened || 0} / ${hs.totalWorkloads || 0}`, `${hs.complianceScorePct ?? 100}% score`),
            kpiCard("Non-Root / Privileged", `${hs.nonRootGaps || 0} / ${hs.privilegedCount || 0}`, "runAsNonRoot / privileged"),
            kpiCard("Read-Only FS / Caps", `${hs.readOnlyFsGaps || 0} / ${hs.capabilitiesGaps || 0}`, "readOnlyRootFs / drop ALL"),
            kpiCard("Seccomp / Limits", `${hs.seccompGaps || 0} / ${hs.resourceLimitGaps || 0}`, "RuntimeDefault / CPU+RAM"),
          ),
          hSlot,
        ));
      }
      const hygRes = await apiGet("/v1/live/workloads/hygiene").catch(() => ({ available: false, summary: {}, workloads: [] }));
      if (hygRes && hygRes.available) {
        const ys = hygRes.summary || {};
        const ylist = hygRes.workloads || [];
        const yIssuesOnly = el("input", { type: "checkbox", checked: true });
        const ySlot = el("div");
        function paintHygiene() {
          const rows = ylist.filter((w) => !yIssuesOnly.checked || w.issueCount > 0);
          ySlot.textContent = "";
          ySlot.appendChild(rows.length ? buildTable(["Namespace", "Workload", "Score", "Production-Readiness Gaps", "Spec"], rows.slice(0, 35).map((w) => [
            el("span", { class: "pill pill-muted", text: w.namespace }),
            el("strong", { class: "mono", text: `${w.kind}/${w.name}` }),
            el("span", { class: `pill ${w.scorePct >= 100 ? "pill-ok" : (w.scorePct >= 75 ? "pill-warn" : "pill-err")} mono`, text: `${w.scorePct}%` }),
            w.issues.length
              ? el("div", { style: "display:flex;gap:4px;flex-wrap:wrap" }, w.issues.slice(0, 6).map((g) => el("span", { class: "pill pill-muted mono", text: g })))
              : el("span", { style: "color:var(--ok)", text: "Probes + Requests/Limits + Pinned OK" }),
            el("button", { class: "btn btn-sm", type: "button", text: "Inspect", onclick: () => openLiveWorkloadDetailModal(w.namespace, String(w.kind || "deployment").toLowerCase(), w.name) }),
          ])) : el("div", { class: "callout ok", text: "100% of workloads pass all SRE production-readiness hygiene checks." }));
        }
        yIssuesOnly.addEventListener("change", paintHygiene);
        paintHygiene();
        slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live SRE Production-Readiness Workload Hygiene (${ys.avgHygieneScorePct ?? 100}% avg)` }),
              el("div", { class: "card-sub", text: `${ys.fullyClean || 0}/${ys.totalWorkloads || 0} workloads have livenessProbe, readinessProbe, CPU/RAM requests, memory limits, and non-:latest tags.` }),
            ),
            el("div", { class: "page-actions" },
              el("label", { style: "display:flex;align-items:center;gap:6px;font-size:12px" }, yIssuesOnly, "Gaps only"),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv("swirl-workload-hygiene.csv", ["Namespace", "Kind", "Workload", "ScorePct", "IssueCount", "Issues"], ylist.map((w) => [w.namespace, w.kind, w.name, w.scorePct, w.issueCount, (w.issues || []).join("; ")])),
              }),
            ),
          ),
          el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Clean Workloads", `${ys.fullyClean || 0} / ${ys.totalWorkloads || 0}`, `${ys.avgHygieneScorePct ?? 100}% avg score`),
            kpiCard("Missing Probes", `${ys.missingLivenessProbes || 0} live / ${ys.missingReadinessProbes || 0} ready`, "Auto-heal & rollout safety"),
            kpiCard("Missing Requests / Mem Lim", `${ys.missingRequests || 0} / ${ys.missingMemoryLimits || 0}`, "Scheduler & OOM safety"),
            kpiCard("Mutable :latest Tags", String(ys.mutableLatestTags || 0), "Immutable tag hygiene"),
          ),
          ySlot,
        ));
      }
      const imgRes = await apiGet("/v1/live/images").catch(() => ({ available: false, summary: {}, images: [] }));
      if (imgRes && imgRes.available) {
        const isum = imgRes.summary || {};
        const imgs = imgRes.images || [];
        const imgFilter = el("select", { style: "max-width:190px" },
          el("option", { value: "all", text: `All images (${imgs.length})` }),
          el("option", { value: "tag", text: `Tag-only / unpinned (${isum.tagOnly || 0})` }),
          el("option", { value: "sovereign", text: `Sovereign registry (${isum.sovereignRegistry || 0})` }),
          el("option", { value: "external", text: `External registry (${isum.externalRegistry || 0})` }),
        );
        const imgSlot = el("div");
        function paintImages() {
          const f = imgFilter.value;
          const rows = imgs.filter((x) => f === "all" || (f === "tag" && !x.digestPinned) || (f === "sovereign" && x.sovereignRegistry) || (f === "external" && !x.sovereignRegistry));
          imgSlot.textContent = "";
          imgSlot.appendChild(rows.length ? buildTable(["Registry", "Repository : Tag", "Digest Pinning", "Runtime Digest", "Namespaces", "Pods"], rows.map((x) => [
            el("span", { class: `pill ${x.sovereignRegistry ? "pill-ok" : "pill-muted"}`, text: x.registry }),
            el("strong", { class: "mono", text: `${x.repository}:${x.tag}` }),
            el("span", { class: `pill ${x.digestPinned ? "pill-ok" : "pill-warn"}`, text: x.digestPinned ? "@sha256 Pinned" : "Tag Only" }),
            el("span", { class: "mono", style: "font-size:12px", text: (x.runtimeDigests && x.runtimeDigests[0]) || "—" }),
            (x.namespaces || []).join(", "),
            String(x.podCount || 0),
          ])) : el("div", { class: "callout ok", text: "No images match the selected filter." }));
        }
        imgFilter.addEventListener("change", paintImages);
        paintImages();
        slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Supply-Chain Container Image & SHA-256 Digest Inventory (${isum.uniqueImages || 0} images)` }),
              el("div", { class: "card-sub", text: `${isum.digestPinned || 0} @sha256-pinned · ${isum.tagOnly || 0} tag-only · ${isum.sovereignRegistry || 0} sovereign registry · ${isum.totalContainers || 0} running containers.` }),
            ),
            el("div", { class: "page-actions" },
              imgFilter,
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv("swirl-live-images.csv", ["Registry", "Repository", "Tag", "DigestPinned", "SovereignRegistry", "RuntimeDigest", "Namespaces", "PodCount"], imgs.map((x) => [x.registry, x.repository, x.tag, x.digestPinned, x.sovereignRegistry, (x.runtimeDigests || []).join(";"), (x.namespaces || []).join(";"), x.podCount])),
              }),
            ),
          ),
          el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Unique Images", String(isum.uniqueImages || 0), `${isum.totalContainers || 0} live containers`),
            kpiCard("@sha256 Pinned", String(isum.digestPinned || 0), `${isum.tagOnly || 0} tag-only`),
            kpiCard("Sovereign Registry", String(isum.sovereignRegistry || 0), "Private cluster registry"),
            kpiCard("External Registries", String(isum.externalRegistry || 0), "Upstream verified images"),
          ),
          imgSlot,
        ));
      }
      return;
    }

    if (state.liveTab === "datastores") {
      const [ds, logTel] = await Promise.all([
        apiGet("/v1/live/datastores").catch(() => ({ available: false, summary: {}, services: [], postgres: {}, kafka: {}, longhorn: {} })),
        apiGet("/v1/live/observability/logging").catch(() => ({ available: false, elasticsearch: {}, fluentbit: {} })),
      ]);
      if (!ds.available) {
        slot.appendChild(el("div", { class: "card" }, el("div", { class: "callout info", text: ds.reason || "Live Prometheus datastore telemetry unavailable." })));
        return;
      }
      const sm = ds.summary || {};
      const svcs = ds.services || [];
      const pgDbs = (ds.postgres && ds.postgres.databases) || [];
      const kfGroups = (ds.kafka && ds.kafka.consumerGroups) || [];
      const kfTopics = (ds.kafka && ds.kafka.topicList) || [];
      const lhVols = (ds.longhorn && ds.longhorn.volumes) || [];
      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Platform Datastores", `${sm.servicesHealthy || 0} / ${sm.servicesTotal || 0} Up`, "PG · Redis · Kafka · Mongo · ES"),
        kpiCard("PostgreSQL Fleet", `${sm.postgresDatabases || 0} DBs`, `${sm.postgresTotalMiB || 0} MiB · ${sm.postgresConnections || 0} conns`),
        kpiCard("Kafka & Redis", `${sm.kafkaBrokers || 0} broker · ${sm.kafkaTopics || 0} topics`, `Redis: ${sm.redisClients || 0} clients · ${sm.redisMemoryMiB || 0} MiB`),
        kpiCard("Longhorn Storage", `${sm.longhornHealthy || 0} / ${sm.longhornVolumes || 0} Healthy`, `${sm.longhornDiskUsedGiB || 0} / ${sm.longhornDiskCapacityGiB || 0} GiB disk`),
      ));
      if (logTel && logTel.available) {
        const es = logTel.elasticsearch || {};
        const fb = logTel.fluentbit || {};
        const esTone = es.color === "green" ? "pill-ok" : (es.color === "yellow" ? "pill-warn" : "pill-err");
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: "Live Elasticsearch & Fluent Bit Logging Pipeline Telemetry" }),
              el("div", { class: "card-sub", text: `Cluster ${(es.color || "unknown").toUpperCase()} · ${es.activeShards || 0} active shards (${es.unassignedShards || 0} unassigned) · Fluent Bit ${fb.recordsPerSec || 0} rec/s (${fb.throughputKiBs || 0} KiB/s)` }),
            ),
            el("div", { class: "page-actions" },
              el("span", { class: `pill ${esTone}`, text: `ES ${(es.color || "unknown").toUpperCase()}` }),
              el("span", { class: `pill ${(fb.outputErrors1h || 0) === 0 && (fb.droppedRecords1h || 0) === 0 ? "pill-ok" : "pill-warn"}`, text: `Drops: ${fb.droppedRecords1h || 0} · Errors: ${fb.outputErrors1h || 0}` }),
            ),
          ),
          el("div", { class: "kpi-grid", style: "margin-bottom:10px" },
            kpiCard("Indexed Documents", (es.totalDocs || 0).toLocaleString(), `${es.indexingDocsPerSec || 0} docs/s live indexing`),
            kpiCard("ES JVM Heap", es.jvmHeapPct != null ? `${es.jvmHeapPct}%` : "—", es.jvmHeapUsedMiB != null ? `${es.jvmHeapUsedMiB} / ${es.jvmHeapMaxMiB} MiB` : "JVM heap pool"),
            kpiCard("ES Data Volume", es.dataUsedPct != null ? `${es.dataUsedPct}%` : "—", es.dataUsedGiB != null ? `${es.dataUsedGiB} / ${es.dataSizeGiB} GiB (${es.dataAvailGiB} free)` : "Data filesystem"),
            kpiCard("Fluent Bit Pipeline", `${fb.recordsPerSec || 0} rec/s`, `${fb.throughputKiBs || 0} KiB/s · ${(fb.outputs || []).length} output(s)`),
          ),
          (fb.outputs && fb.outputs.length) ? el("div", { style: "display:flex;gap:6px;flex-wrap:wrap" },
            ...fb.outputs.map((o) => el("span", { class: "pill pill-muted mono", text: `${o.output}: ${o.recordsPerSec} rec/s` })),
          ) : null,
        ));
      }
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Datastore Health Matrix" }),
            el("div", { class: "card-sub", text: `Direct Prometheus exporter probes (${formatDate(ds.checkedAt)}).` }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Backup Policies",
              onclick: () => openLonghornRecurringJobsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Pod Mounts Audit",
              onclick: () => openPodVolumeMountsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "StorageClasses",
              onclick: () => openStorageClassesModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Thin Replicas",
              onclick: () => openLonghornReplicasModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Backup Footprint",
              onclick: () => openBackupFootprintModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "PVC Growth Runway",
              onclick: async () => {
                const fSlot = el("div", { class: "card-sub", text: "Computing 7d linear storage growth rates and days until 85% full per PVC…" });
                openModal("Live PVC Storage Growth Runway (Days to 85% Full)", fSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/storage/forecast");
                  const sm = res.summary || {};
                  const rows = res.pvcs || [];
                  fSlot.textContent = "";
                  fSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("PVCs Analyzed", String(sm.pvcsAnalyzed || 0), `${sm.growingPvcs || 0} growing (>10 MiB/d)`),
                    kpiCard("Critical / Watch", `${sm.criticalCount || 0} / ${sm.watchCount || 0}`, "Fill runway threshold 85%"),
                  ));
                  fSlot.appendChild(buildTable(["Namespace / PVC", "Used / Cap GiB", "Used %", "Growth / day", "Days to 85%", "Status"], rows.slice(0, 35).map((p) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: `${p.namespace}/${p.pvc}` }),
                    `${p.usedGiB} / ${p.capacityGiB}`,
                    `${p.usedPct}%`,
                    `${p.growthGiBPerDay >= 0 ? "+" : ""}${p.growthGiBPerDay} GiB`,
                    p.daysTo85Pct != null ? `${p.daysTo85Pct}d` : "stable",
                    el("span", { class: `pill ${p.status === "healthy" ? "pill-ok" : (p.status === "watch" ? "pill-warn" : "pill-err")}`, text: p.status }),
                  ])));
                } catch (e) {
                  fSlot.textContent = "";
                  fSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "NVMe IOPS & Latency",
              onclick: async () => {
                const iSlot = el("div", { class: "card-sub", text: "Querying live bare-metal NVMe/SSD IOPS, read/write latency ms, and I/O utilization…" });
                openModal("Live Bare-Metal Storage IOPS & Latency Profiler", iSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/storage/iops");
                  const sm = res.summary || {};
                  const devs = res.devices || [];
                  iSlot.textContent = "";
                  iSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Total IOPS", String(sm.totalIops ?? 0), `${sm.devicesCount || 0} block device(s)`),
                    kpiCard("Peak I/O Util / W-Lat", `${sm.maxIoUtilPct ?? 0}%`, `Max write latency: ${sm.maxWriteLatencyMs ?? 0} ms`),
                  ));
                  iSlot.appendChild(devs.length ? buildTable(["Device", "Read IOPS", "Write IOPS", "Read ms", "Write ms", "I/O Util %", "Status"], devs.map((d) => [
                    el("strong", { class: "mono", text: d.device }),
                    String(d.readIops), String(d.writeIops), `${d.readLatencyMs}`, `${d.writeLatencyMs}`, `${d.ioUtilPct}%`,
                    el("span", { class: `pill ${d.status === "healthy" ? "pill-ok" : (d.status === "watch" ? "pill-warn" : "pill-err")}`, text: d.status }),
                  ])) : el("div", { class: "callout info", text: "No NVMe/SSD block device metrics reported." }));
                } catch (e) {
                  iSlot.textContent = "";
                  iSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Ephemeral Disk Top-Pods",
              onclick: async () => {
                const eSlot = el("div", { class: "card-sub", text: "Querying top 20 pods consuming node ephemeral rootfs/EmptyDir storage…" });
                openModal("Live Pod Ephemeral Storage Pressure (Anti-Eviction)", eSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/storage/ephemeral");
                  eSlot.textContent = "";
                  if (!res || !res.available) {
                    eSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Ephemeral storage telemetry unavailable." }));
                    return;
                  }
                  const sm = res.summary || {};
                  const podsE = res.pods || [];
                  eSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Top Pod Usage", `${sm.topPodMiB ?? 0} MiB`, `${sm.podsObserved || 0} pods measured`),
                    kpiCard("Over 1 GiB / 5 GiB", `${sm.over1GiB || 0} / ${sm.over5GiB || 0}`, `Total top: ${sm.totalTopEphemeralMiB ?? 0} MiB`),
                  ));
                  eSlot.appendChild(podsE.length ? buildTable(["Namespace", "Pod", "Ephemeral Used", "Status"], podsE.map((p) => [
                    el("span", { class: "pill pill-muted mono", text: p.namespace }),
                    el("strong", { class: "mono", style: "font-size:12px", text: p.pod }),
                    el("span", { class: "mono", text: `${p.usedMiB} MiB` }),
                    el("span", { class: `pill ${p.status === "ok" ? "pill-ok" : (p.status === "watch" ? "pill-warn" : "pill-err")}`, text: p.status }),
                  ])) : el("div", { class: "callout ok", text: "Zero high ephemeral disk usage pods detected." }));
                } catch (e) {
                  eSlot.textContent = "";
                  eSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Saturation Advisor",
            onclick: async () => {
              const sSlot = el("div", { class: "card-sub", text: "Analyzing live PostgreSQL, Redis, and Elasticsearch saturation telemetry…" });
              openModal("Live Datastore Saturation & Tuning Advisor", sSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/datastores/saturation");
                sSlot.textContent = "";
                if (!res || !res.available) {
                  sSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Saturation advisor unavailable." }));
                  return;
                }
                const smS = res.summary || {};
                const sigs = res.signals || [];
                sSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Overall Posture", (res.overallStatus || "healthy").toUpperCase(), `${smS.signalsTotal || 0} datastore signals`),
                  kpiCard("Healthy Signals", String(smS.healthyCount || 0), `${smS.watchCount || 0} watch · ${smS.criticalCount || 0} critical`),
                ));
                sSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                  el("button", {
                    class: "btn btn-sm",
                    type: "button",
                    text: "Export CSV",
                    onclick: () => downloadCsv("swirl-datastores-saturation.csv", ["Engine", "Metric", "Value", "Status", "Recommendation"], sigs.map((s) => [s.engine, s.metric, s.value, s.status, s.recommendation])),
                  }),
                ));
                sSlot.appendChild(buildTable(["Engine", "Signal", "Live Value", "Status", "Tuning Recommendation"], sigs.map((s) => [
                  el("strong", { text: s.engine }),
                  s.metric,
                  el("span", { class: "mono", style: "font-size:12px", text: s.value }),
                  el("span", { class: `pill ${s.status === "healthy" ? "pill-ok" : (s.status === "watch" ? "pill-warn" : "pill-err")}`, text: s.status }),
                  el("span", { style: "font-size:12px;color:var(--muted)", text: s.recommendation }),
                ])));
              } catch (e) {
                sSlot.textContent = "";
                sSlot.appendChild(renderActionableError(e));
              }
            },
          }),
          ),
        ),
        buildTable(["Datastore", "Status", "Live Telemetry"], svcs.map((s) => [
          el("strong", { text: s.name }),
          el("span", { class: `pill ${s.up ? "pill-ok" : "pill-err"}`, text: s.up ? "UP" : "DOWN" }),
          el("span", { class: "mono", text: s.detail }),
        ])),
      ));
      slot.appendChild(el("div", { class: "grid-2", style: "margin-bottom:14px" },
        el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `PostgreSQL Live Databases (${pgDbs.length})` }),
              el("div", { class: "card-sub", text: `Pool: ${sm.postgresConnections || 0}/${sm.postgresMaxConnections || "?"} (${sm.postgresConnPct ?? "—"}%) · Cache Hit: ${sm.postgresCacheHitPct != null ? `${sm.postgresCacheHitPct}%` : "—"} · ${sm.postgresTxPerSec != null ? `${sm.postgresTxPerSec} tx/s` : "—"} · Deadlocks: ${sm.postgresDeadlocks ?? 0}` }),
            ),
          ),
          pgDbs.length ? buildTable(["Database", "Size", "Active Conns"], pgDbs.map((d) => [
            el("strong", { class: "mono", text: d.database }),
            `${d.sizeMiB} MiB`,
            String(d.activeConnections),
          ])) : el("div", { class: "card-sub", text: "No PostgreSQL metrics reported." }),
        ),
        el("div", { class: "card" },
          el("div", { class: "card-header" }, el("h3", { class: "card-title", text: `Kafka Consumer Groups (${kfGroups.length}) & Topics (${kfTopics.length})` })),
          kfGroups.length ? buildTable(["Consumer Group", "Lag"], kfGroups.map((g) => [
            el("span", { class: "mono", text: g.group }),
            el("span", { class: `pill ${g.lag > 100 ? "pill-warn" : "pill-ok"}`, text: String(g.lag) }),
          ])) : el("div", { class: "card-sub", text: "No active Kafka consumer groups reported." }),
          kfTopics.length ? el("div", { style: "margin-top:12px" }, buildTable(["Topic", "Partitions"], kfTopics.map((tp) => [
            el("span", { class: "mono", text: tp.topic }),
            String(tp.partitions),
          ]))) : null,
        ),
      ));
      const vNsSet = Array.from(new Set(lhVols.map((v) => v.namespace).filter(Boolean))).sort();
      const vNsSel = el("select", { style: "max-width:170px" },
        el("option", { value: "", text: "All namespaces" }),
        ...vNsSet.map((n) => el("option", { value: n, text: n })),
      );
      const vSlot = el("div");
      function paintVols() {
        const nf = vNsSel.value;
        const rows = lhVols.filter((v) => !nf || v.namespace === nf);
        vSlot.textContent = "";
        vSlot.appendChild(rows.length ? buildTable(["Namespace", "PVC", "Robustness", "Actual / Provisioned", "FS Used / Fill Runway", "Node"], rows.map((v) => {
          const fsPct = v.fsUsedPct != null ? v.fsUsedPct : v.usedPct;
          const rwDays = v.daysUntilFull;
          const hotVol = (fsPct >= 75) || (rwDays != null && rwDays <= 14);
          return [
            el("span", { class: "pill pill-muted", text: v.namespace || "—" }),
            el("strong", { class: "mono", text: v.pvc || v.volume }),
            el("span", { class: `pill ${v.robustness === "healthy" ? "pill-ok" : (v.robustness === "degraded" ? "pill-warn" : "pill-err")}`, text: v.robustness }),
            `${v.actualGiB} / ${v.capacityGiB} GiB`,
            el("div", { style: "min-width:130px" },
              meter(v.fsUsedGiB != null ? v.fsUsedGiB : v.actualGiB, v.capacityGiB || 1),
              el("div", { class: `mono ${hotVol ? "pill pill-warn" : ""}`, style: "font-size:11px;margin-top:2px", text: `${fsPct}%${rwDays != null ? ` · ${rwDays}d runway` : ""}` }),
            ),
            el("span", { class: "mono", text: v.node || "—" }),
          ];
        })) : el("div", { class: "card-sub", text: "No Longhorn volumes match this filter." }));
      }
      vNsSel.addEventListener("change", paintVols);
      paintVols();
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Longhorn Persistent Volumes (${lhVols.length})` }),
            el("div", { class: "card-sub", text: `Live replica robustness, filesystem fill %, and predicted fill runway (${sm.longhornDegraded || 0} degraded${sm.minVolumeDaysUntilFull != null ? ` · shortest runway: ${sm.minVolumeDaysUntilFull}d` : ""}).` }),
          ),
          el("div", { class: "page-actions" },
            vNsSel,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-longhorn-volumes.csv", ["Namespace", "PVC", "Volume", "Robustness", "ActualGiB", "CapacityGiB", "FsUsedGiB", "FsUsedPct", "DaysUntilFull", "Node"], lhVols.map((v) => [v.namespace, v.pvc, v.volume, v.robustness, v.actualGiB, v.capacityGiB, v.fsUsedGiB ?? "", v.fsUsedPct ?? v.usedPct, v.daysUntilFull ?? "", v.node])),
            }),
          ),
        ),
        vSlot,
      ));
      const pvcCard = el("div", { class: "card", style: "margin-top:14px;display:none" });
      slot.appendChild(pvcCard);
      apiGet("/v1/live/storage/pvcs").then((pvcRes) => {
        if (!pvcRes || !pvcRes.available || !(pvcRes.pvcs || []).length) return;
        const ps = pvcRes.summary || {};
        const rows = pvcRes.pvcs || [];
        pvcCard.style.display = "";
        pvcCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live All-Cluster PersistentVolumeClaims & Inode Health (${ps.pvcsTotal || rows.length} PVCs)` }),
            el("div", { class: "card-sub", text: `${ps.totalUsedGiB ?? 0} / ${ps.totalCapacityGiB ?? 0} GiB used · >=75% byte fill: ${ps.highFillCount || 0} · >=75% inode fill: ${ps.highInodeCount || 0} · <=14d runway: ${ps.shortRunwayCount || 0}` }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export PVC CSV",
            onclick: () => downloadCsv("swirl-live-pvcs-inodes.csv", ["Namespace", "PVC", "StorageClass", "UsedGiB", "CapacityGiB", "UsedPct", "InodeUsedPct", "DaysUntilFull"], rows.map((p) => [p.namespace, p.name, p.storageClass, p.usedGiB ?? "", p.capacityGiB ?? "", p.usedPct ?? "", p.inodeUsedPct ?? "", p.daysUntilFull ?? ""])),
          }),
        ));
        pvcCard.appendChild(buildTable(["Namespace", "PVC", "Used / Capacity", "Byte Fill", "Inode Fill", "Runway"], rows.slice(0, 40).map((p) => [
          el("span", { class: "pill pill-muted mono", text: p.namespace }),
          el("div", null, el("strong", { class: "mono", text: p.name }), p.storageClass ? el("div", { class: "mono card-sub", text: p.storageClass }) : null),
          p.usedGiB != null ? el("span", { class: "mono", text: `${p.usedGiB} / ${p.capacityGiB} GiB` }) : (p.capacity || "—"),
          p.usedPct != null ? el("span", { class: `pill ${p.usedPct >= 85 ? "pill-err" : (p.usedPct >= 70 ? "pill-warn" : "pill-ok")} mono`, text: `${p.usedPct}%` }) : "—",
          p.inodeUsedPct != null ? el("span", { class: `pill ${p.inodeUsedPct >= 80 ? "pill-warn" : "pill-muted"} mono`, text: `${p.inodeUsedPct}%` }) : "—",
          p.daysUntilFull != null ? el("span", { class: `pill ${p.daysUntilFull <= 7 ? "pill-err" : (p.daysUntilFull <= 14 ? "pill-warn" : "pill-ok")} mono`, text: `${p.daysUntilFull}d` }) : "—",
        ])));
      }).catch(() => {});
      return;
    }

    if (state.liveTab === "pipelines") {
      const [plRes, runRes, doraRes] = await Promise.all([
        apiGet("/v1/live/gitlab/pipelines").catch(() => ({ available: false, pipelines: [], summary: {} })),
        apiGet("/v1/live/gitlab/runners").catch(() => ({ available: false, summary: {}, runners: [] })),
        apiGet("/v1/live/dora/metrics").catch(() => ({ available: false })),
      ]);
      if (doraRes && doraRes.available) {
        const df = doraRes.deploymentFrequency || {};
        const lt = doraRes.leadTime || {};
        const cf = doraRes.changeFailureRate || {};
        const rl = doraRes.reliability || {};
        const tierPill = (tr) => tr === "Elite" ? "pill-ok" : (tr === "High" ? "pill-info" : (tr === "Medium" ? "pill-warn" : "pill-err"));
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: "Live DORA Engineering & Delivery Velocity Scorecard" }),
              el("div", { class: "card-sub", text: "Computed live from Argo CD deployment history, GitLab CI pipelines, and Prometheus 6h synthetic SLOs." }),
            ),
            el("div", { class: "page-actions" },
              el("span", { class: `pill ${tierPill(doraRes.overallTier)}`, text: `Overall DORA Tier: ${doraRes.overallTier || "—"}` }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Release Tags",
                onclick: async () => {
                  const rSlot = el("div", { class: "card-sub", text: "Loading latest SemVer release tags across sovereign GitLab projects…" });
                  openModal("Live GitLab Project Release Tags & Activity", rSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/gitlab/releases");
                    rSlot.textContent = "";
                    if (!res || !res.available) {
                      rSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "GitLab release tags unavailable." }));
                      return;
                    }
                    const sm = res.summary || {};
                    const projs = res.projects || [];
                    rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Projects Scanned", String(sm.projectsScanned || 0), `${sm.taggedProjects || 0} tagged · ${sm.untaggedProjects || 0} untagged`),
                    ));
                    rSlot.appendChild(buildTable(["Project", "Default Branch", "Latest Tag", "Tag Date", "Last Activity"], projs.map((p) => [
                      /^https:\/\//.test(p.webUrl || "") ? el("a", { href: p.webUrl, target: "_blank", rel: "noopener noreferrer", text: p.pathWithNamespace || p.name }) : el("strong", { text: p.pathWithNamespace || p.name }),
                      el("span", { class: "mono", text: p.defaultBranch }),
                      el("span", { class: `pill ${p.latestTag ? "pill-ok" : "pill-muted"} mono`, text: p.latestTag || "untagged" }),
                      p.latestTagDate ? formatDate(p.latestTagDate) : "—",
                      p.lastActivityAt ? formatDate(p.lastActivityAt) : "—",
                    ])));
                  } catch (e) {
                    rSlot.textContent = "";
                    rSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "CI Failure Forensics",
                onclick: async () => {
                  const fSlot = el("div", { class: "card-sub", text: "Analyzing recent GitLab CI pipeline success rates and failed branches…" });
                  openModal("Live GitLab CI Failure & Flaky Project Forensics", fSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/gitlab/ci/failures");
                    fSlot.textContent = "";
                    if (!res || !res.available) {
                      fSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "GitLab CI failure forensics unavailable." }));
                      return;
                    }
                    const smF = res.summary || {};
                    const projs = res.projects || [];
                    const fails = res.recentFailures || [];
                    fSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Overall CI Pass Rate", `${smF.overallSuccessRatePct ?? 100}%`, `${smF.pipelinesScanned || 0} recent pipelines`),
                      kpiCard("Failed Pipelines", String(smF.failedCount || 0), `${smF.projectsTracked || 0} projects scanned`),
                    ));
                    if (projs.length) {
                      fSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: "Per-Project CI Success Rate" }));
                      fSlot.appendChild(buildTable(["Project", "Pass Rate", "Success", "Failed", "Canceled"], projs.map((p) => [
                        el("strong", { class: "mono", text: p.project }),
                        el("span", { class: `pill ${p.successRatePct >= 90 ? "pill-ok" : (p.successRatePct >= 75 ? "pill-warn" : "pill-err")} mono`, text: `${p.successRatePct}%` }),
                        String(p.success),
                        el("span", { class: `pill ${p.failed > 0 ? "pill-err" : "pill-ok"} mono`, text: String(p.failed) }),
                        String(p.canceled),
                      ])));
                    }
                    if (fails.length) {
                      fSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:12px 0 6px", text: "Recent Failed Pipelines" }));
                      fSlot.appendChild(buildTable(["Pipeline", "Project", "Ref / SHA", "Timestamp"], fails.slice(0, 15).map((f) => [
                        /^https:\/\//.test(f.webUrl || "") ? el("a", { href: f.webUrl, target: "_blank", rel: "noopener noreferrer", text: `#${f.id}` }) : `#${f.id}`,
                        el("strong", { class: "mono", text: f.project }),
                        el("span", { class: "mono", text: `${f.ref} @ ${f.sha}` }),
                        formatDate(f.createdAt),
                      ])));
                    }
                  } catch (e) {
                    fSlot.textContent = "";
                    fSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export JSON",
                onclick: () => downloadFile("swirl-dora-metrics.json", JSON.stringify(doraRes, null, 2), "application/json"),
              }),
            ),
          ),
          el("div", { class: "kpi-grid" },
            kpiCard("Deployment Frequency", `${df.deploys7d || 0} / 7d (${df.deploysPerDay ?? 0}/day)`, `Tier: ${df.tier || "—"} · ${df.deploys30d || 0} in 30d`),
            kpiCard("CI Lead Time (Avg)", lt.avgCiSeconds != null ? `${Math.round(lt.avgCiSeconds)}s` : "—", `Tier: ${lt.tier || "—"} · P95 ${lt.p95CiSeconds != null ? `${Math.round(lt.p95CiSeconds)}s` : "—"} · Argo ${lt.argocdReconcileP95Seconds ?? "—"}s`),
            kpiCard("Change Failure Rate", `${cf.failureRatePct ?? 0}%`, `Tier: ${cf.tier || "—"} · ${cf.failedPipelines || 0} fail / ${cf.evaluatedPipelines || 0} done`),
            kpiCard("SLO Reliability (6h)", rl.avgSlo6hPct != null ? `${rl.avgSlo6hPct}%` : "—", `Tier: ${rl.tier || "—"} · ${rl.endpointsMeetingSlo || 0}/${rl.endpointsTotal || 0} >=99.5%`),
          ),
        ));
      }
      const mrRadarCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
      slot.appendChild(mrRadarCard);
      apiGet("/v1/live/gitlab/mrs/audit").then((mra) => {
        if (!mra || !mra.available) return;
        const ms = mra.summary || {};
        const mrs = mra.mergeRequests || [];
        mrRadarCard.style.display = "";
        mrRadarCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live GitLab Open Merge Requests & Stale MR Radar (${ms.openTotal || 0} open)` }),
            el("div", { class: "card-sub", text: `Stale (>7d): ${ms.staleOver7d || 0} · Draft/WIP: ${ms.draftCount || 0} · Active authors: ${ms.activeAuthors || 0}` }),
          ),
          el("div", { class: "page-actions" },
            el("span", { class: `pill ${(ms.staleOver7d || 0) > 0 ? "pill-warn" : "pill-ok"}`, text: (ms.staleOver7d || 0) > 0 ? `${ms.staleOver7d} Stale MR(s)` : "Zero Stale MRs" }),
            mrs.length ? el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-open-mrs.csv", ["IID", "Title", "Author", "Source", "Target", "AgeDays", "Stale", "Draft"], mrs.map((m) => [m.iid, m.title, m.author, m.sourceBranch, m.targetBranch, m.ageDays ?? "", m.stale ? "yes" : "no", m.draft ? "yes" : "no"])),
            }) : null,
          ),
        ));
        mrRadarCard.appendChild(mrs.length ? buildTable(["MR", "Author", "Branch", "Age", "State"], mrs.slice(0, 15).map((m) => [
          /^https:\/\//.test(m.webUrl || "") ? el("a", { href: m.webUrl, target: "_blank", rel: "noopener noreferrer", text: `!${m.iid} ${m.title}` }) : el("strong", { text: `!${m.iid} ${m.title}` }),
          el("span", { class: "mono", text: m.author }),
          el("span", { class: "mono", style: "font-size:11px", text: `${m.sourceBranch} -> ${m.targetBranch}` }),
          m.ageDays != null ? `${m.ageDays}d` : "—",
          el("span", { class: `pill ${m.stale ? "pill-warn" : (m.draft ? "pill-muted" : "pill-ok")}`, text: m.stale ? "Stale >7d" : (m.draft ? "Draft" : "Active") }),
        ])) : el("div", { class: "callout ok", text: "Zero open Merge Requests across all GitLab repositories — clean review queue!" }));
      }).catch(() => {});
      if (runRes && runRes.available && runRes.summary) {
        const rs = runRes.summary;
        slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
          kpiCard("CI Runner Capacity", `${rs.activeJobs || 0} / ${rs.totalSlots || 0} busy`, `${rs.runnerPools || 0} active runner pool(s)`),
          kpiCard("24h CI Jobs", String(rs.jobs24h || 0), `${rs.passRate24hPct ?? 100}% pass · ${rs.failedJobs24h || 0} failed`),
          kpiCard("Runner Queue P90", rs.queueP90Seconds != null ? `${rs.queueP90Seconds}s` : "—", "6h CI job wait SLI"),
          kpiCard("Live Pipelines", String((plRes.pipelines || []).length), "Recent across platform repos"),
        ));
      }
      if (!plRes.available) {
        slot.appendChild(el("div", { class: "card" }, el("div", { class: "callout info", text: "Live GitLab API credentials not configured." })));
        return;
      }
      const sm = plRes.summary || {};
      const pls = plRes.pipelines || [];
      const projNames = Array.from(new Set(pls.map((p) => p.projectPath))).sort();
      const pSel = el("select", { style: "max-width:220px" },
        el("option", { value: "", text: "All repositories" }),
        ...projNames.map((n) => el("option", { value: n, text: n })),
      );
      const pSlot = el("div");
      const statusBadge = (st) => {
        if (st === "success") return el("span", { class: "pill pill-ok", text: "success" });
        if (st === "running" || st === "pending" || st === "created") return el("span", { class: "pill pill-info", text: st });
        if (st === "failed") return el("span", { class: "pill pill-err", text: "failed" });
        return el("span", { class: "pill pill-muted", text: st || "—" });
      };
      function paintPipelines() {
        const pf = pSel.value;
        const rows = pls.filter((p) => !pf || p.projectPath === pf);
        pSlot.textContent = "";
        pSlot.appendChild(rows.length ? buildTable(["Repository", "Pipeline", "Status", "Branch / SHA", "Updated", "Actions"], rows.map((p) => {
          const acts = el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Jobs",
              onclick: async () => {
                const jSlot = el("div", { text: t("loading") });
                openModal(`Pipeline #${p.pipelineId} Jobs — ${p.projectPath}`, jSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const jr = await apiGet(`/v1/live/gitlab/pipelines/${p.projectId}/${p.pipelineId}/jobs`);
                  const jlist = jr.jobs || [];
                  jSlot.textContent = "";
                  jSlot.appendChild(jlist.length ? buildTable(["Stage", "Job", "Status", "Duration", "Log"], jlist.map((j) => [
                    j.stage,
                    el("strong", { class: "mono", text: j.name }),
                    statusBadge(j.status),
                    `${j.durationSeconds || 0}s`,
                    el("div", { class: "page-actions" },
                      el("button", {
                        class: "btn btn-sm btn-primary",
                        type: "button",
                        text: "Trace",
                        onclick: async () => {
                          const tPre = el("pre", { class: "code-box", style: "max-height:60vh;overflow:auto;white-space:pre-wrap;word-break:break-word", text: t("loading") });
                          openModal(`CI Job Log — ${j.name} (#${j.id})`, tPre, [
                            el("button", { class: "btn btn-sm", type: "button", text: "Copy", onclick: () => copyText(tPre.textContent || "", `${j.name} trace`) }),
                            el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                          ]);
                          try {
                            const tr = await apiGet(`/v1/live/gitlab/projects/${p.projectId}/jobs/${j.id}/trace`);
                            tPre.textContent = tr.trace || "(empty job trace)";
                            tPre.scrollTop = tPre.scrollHeight;
                          } catch (err) { tPre.textContent = `Error: ${err.message}`; }
                        },
                      }),
                      j.webUrl && /^https:\/\//.test(j.webUrl)
                        ? el("a", { href: j.webUrl, target: "_blank", rel: "noopener noreferrer", class: "btn btn-sm", text: "GitLab" })
                        : null,
                    ),
                  ])) : el("div", { class: "card-sub", text: "No jobs reported for this pipeline." }));
                } catch (e) { jSlot.textContent = ""; jSlot.appendChild(renderActionableError(e)); }
              },
            }),
          );
          if (p.webUrl && /^https:\/\//.test(p.webUrl)) {
            acts.appendChild(el("a", { href: p.webUrl, target: "_blank", rel: "noopener noreferrer", class: "btn btn-sm", text: "View" }));
          }
          if (p.status === "running" || p.status === "pending" || p.status === "created") {
            acts.appendChild(el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Cancel",
              onclick: async () => {
                try {
                  const r = await apiRequest("POST", `/v1/live/gitlab/pipelines/${p.projectId}/${p.pipelineId}/cancel`, {});
                  toast(`Canceled pipeline #${r.pipelineId} (${r.status})`, "warn");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (p.status === "failed" || p.status === "canceled") {
            acts.appendChild(el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Retry",
              onclick: async () => {
                try {
                  const r = await apiRequest("POST", `/v1/live/gitlab/pipelines/${p.projectId}/${p.pipelineId}/retry`, {});
                  toast(`Retried pipeline #${r.pipelineId} (${r.status})`, "ok");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          return [
            el("strong", { text: p.projectPath }),
            el("span", { class: "mono", text: `#${p.pipelineId}` }),
            statusBadge(p.status),
            el("span", { class: "mono", text: `${p.ref} · ${p.sha}` }),
            formatDate(p.updatedAt || p.createdAt),
            acts,
          ];
        })) : el("div", { class: "card-sub", text: "No matching pipelines." }));
      }
      pSel.addEventListener("change", paintPipelines);
      paintPipelines();

      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Recent Pipelines", String(sm.total || 0), `Group: ${plRes.group || "—"}`),
        kpiCard("Passing", String(sm.success || 0), "status=success"),
        kpiCard("Running / Pending", String(sm.running || 0), "Active CI runners"),
        kpiCard("Failed", String(sm.failed || 0), sm.failed ? "1-click retry ready" : "0 failed pipelines"),
      ));
      const projMap = new Map();
      for (const p of pls) {
        if (p.projectId && p.projectPath && !projMap.has(p.projectId)) projMap.set(p.projectId, p.projectPath);
      }
      const runPipeBtn = el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "+ Run Pipeline",
        onclick: () => {
          const rSel = el("select", null, ...Array.from(projMap.entries()).map(([pid, ppath]) => el("option", { value: String(pid), text: ppath })));
          const refIn = el("input", { type: "text", class: "mono", value: "main", placeholder: "main / branch / tag" });
          const errS = el("div");
          openModal("Trigger Live GitLab CI/CD Pipeline", el("div", null,
            errS,
            el("div", { class: "field" }, el("label", { text: "Repository" }), rSel),
            el("div", { class: "field" }, el("label", { text: "Branch or Tag (ref)" }), refIn),
          ), [
            el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
            el("button", {
              class: "btn btn-primary",
              type: "button",
              text: "Run Pipeline Now",
              onclick: async () => {
                errS.textContent = "";
                try {
                  const r = await apiRequest("POST", `/v1/live/gitlab/projects/${encodeURIComponent(rSel.value)}/pipeline`, { ref: refIn.value.trim() || "main" });
                  closeModal();
                  toast(`Triggered pipeline #${r.pipelineId} on ${r.ref} (${r.status})`, "ok");
                  renderView();
                } catch (e) { errS.appendChild(renderActionableError(e)); }
              },
            }),
          ]);
        },
      });
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live GitLab CI/CD Pipelines (${pls.length})` }),
            el("div", { class: "card-sub", text: "Real-time CI pipeline runs across all platform & application repositories in GitLab." }),
          ),
          el("div", { class: "page-actions" },
            pSel,
            projMap.size ? runPipeBtn : null,
          ),
        ),
        pSlot,
      ));

      const mrRes = await apiGet("/v1/live/gitlab/merge-requests").catch(() => ({ available: false, mergeRequests: [] }));
      if (mrRes && mrRes.available) {
        const mrs = mrRes.mergeRequests || [];
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Open GitLab Merge Requests (${mrs.length})` }),
              el("div", { class: "card-sub", text: "Active GitOps & application change proposals across the platform group." }),
            ),
            mrs.length ? el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-open-mrs.csv", ["IID", "Title", "SourceBranch", "TargetBranch", "Author", "URL"], mrs.map((m) => [m.iid, m.title, m.sourceBranch, m.targetBranch, m.author, m.webUrl])),
            }) : null,
          ),
          mrs.length ? buildTable(["MR", "Title", "Branches", "Author", "Action"], mrs.map((m) => [
            el("span", { class: "mono", text: `!${m.iid}` }),
            el("strong", { text: m.title }),
            el("span", { class: "mono", style: "font-size:12px", text: `${m.sourceBranch} → ${m.targetBranch}` }),
            m.author || "—",
            m.webUrl && /^https:\/\//.test(m.webUrl)
              ? el("a", { class: "btn btn-sm", href: m.webUrl, target: "_blank", rel: "noopener noreferrer", text: "Open MR ↗" })
              : "—",
          ])) : el("div", { class: "card-sub", text: "Zero open Merge Requests in the group." }),
        ));
      }

      const regRes = await apiGet("/v1/live/gitlab/registry").catch(() => ({ available: false, repositories: [] }));
      if (regRes && regRes.available) {
        const repos = regRes.repositories || [];
        const gc = regRes.onlineGc || {};
        const hideCache = el("input", { type: "checkbox", checked: true });
        const regSlot = el("div");
        function paintRepos() {
          const rows = repos.filter((r) => !hideCache.checked || !r.isCache);
          regSlot.textContent = "";
          regSlot.appendChild(rows.length ? buildTable(["OCI Repository", "Type", "Location", "Action"], rows.map((r) => [
            el("strong", { class: "mono", text: r.path }),
            el("span", { class: `pill ${r.isCache ? "pill-muted" : "pill-ok"}`, text: r.isCache ? "build cache" : "image" }),
            el("span", { class: "mono", style: "font-size:12px", text: r.location }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Tags",
              onclick: async () => {
                const tSlot = el("div", { text: t("loading") });
                openModal(`OCI Tags — ${r.path}`, tSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const tr = await apiGet(`/v1/live/gitlab/registry/${r.projectId}/${r.id}/tags`);
                  const tlist = tr.tags || [];
                  tSlot.textContent = "";
                  tSlot.appendChild(tlist.length ? buildTable(["Tag", "Full OCI Reference", "Copy"], tlist.map((tg) => [
                    el("strong", { class: "mono", text: tg.name }),
                    el("span", { class: "mono", style: "font-size:12px", text: tg.location }),
                    el("button", { class: "btn btn-sm", type: "button", text: "Copy", onclick: () => copyText(tg.location, tg.name) }),
                  ])) : el("div", { class: "card-sub", text: "No tags currently stored in this repository." }));
                } catch (e) { tSlot.textContent = ""; tSlot.appendChild(renderActionableError(e)); }
              },
            }),
          ])) : el("div", { class: "card-sub", text: "No container repositories match this filter." }));
        }
        hideCache.addEventListener("change", paintRepos);
        paintRepos();
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Sovereign Container Registry (${regRes.appRepoCount || 0} images · ${regRes.cacheRepoCount || 0} caches)` }),
              el("div", { class: "card-sub", text: gc.metricsAvailable ? `Online GC active · ${gc.onlineGcRunsTotal || 0} GC sweeps recorded by Prometheus.` : "GitLab Container Registry repositories and published OCI tags." }),
            ),
            el("div", { class: "page-actions" },
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Audit Usage vs Cluster",
                onclick: async () => {
                  const holder = el("div", { class: "card-sub", text: "Cross-referencing Container Registry repositories against running Kubernetes pods…" });
                  let cachedRh = null;
                  openModal("Sovereign Container Registry Hygiene Audit", holder, [
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => {
                        if (!cachedRh) return;
                        downloadCsv("swirl-registry-hygiene.csv", ["Repository", "Status", "ActivePods", "Location"], (cachedRh.repositories || []).map((r) => [r.path, r.status, r.activePodCount, r.location]));
                      },
                    }),
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const rh = await apiGet("/v1/live/gitlab/registry/hygiene");
                    cachedRh = rh;
                    const sm = rh.summary || {};
                    holder.textContent = "";
                    holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Active App Repos", String(sm.activeAppRepos || 0), `${sm.activeClusterPodsUsingRegistry || 0} running pods`),
                      kpiCard("Unused App Repos", String(sm.unusedAppRepos || 0), "Cleanup review candidates"),
                      kpiCard("Build Cache Repos", String(sm.cacheRepos || 0), `${sm.repositoriesTotal || 0} total`),
                    ));
                    holder.appendChild(buildTable(["Repository", "Status", "Running Pods", "Location"], (rh.repositories || []).map((r) => [
                      el("strong", { class: "mono", text: r.path }),
                      el("span", { class: `pill ${r.status === "active-in-cluster" ? "pill-ok" : (r.status === "unused-in-cluster" ? "pill-warn" : "pill-muted")}`, text: r.status }),
                      el("span", { class: "mono", text: String(r.activePodCount) }),
                      el("span", { class: "mono", style: "font-size:11px", text: r.location }),
                    ])));
                  } catch (e) {
                    holder.textContent = "";
                    holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to audit registry" }));
                  }
                },
              }),
              el("label", { style: "display:flex;align-items:center;gap:6px;font-size:12px" }, hideCache, "Hide build caches"),
              gc.metricsAvailable ? el("span", { class: `pill ${gc.registryUp ? "pill-ok" : "pill-err"}`, text: gc.registryUp ? "Registry UP" : "Registry DOWN" }) : null,
            ),
          ),
          regSlot,
        ));
      }
      return;
    }

    if (state.liveTab === "argocd") {
      const apps = argo.applications || [];
      const argoMet = await apiGet("/v1/live/argocd/metrics").catch(() => ({ available: false, summary: {} }));
      if (argoMet && argoMet.available && argoMet.summary) {
        const am = argoMet.summary;
        slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
          kpiCard("GitOps Reconcile P95", am.reconcileP95Seconds != null ? `${am.reconcileP95Seconds}s` : "—", `${am.reconcilePerSec ?? 0} reconciles/s`),
          kpiCard("Git Fetch P95", am.gitFetchP95Ms != null ? `${am.gitFetchP95Ms} ms` : "—", `${am.gitFailures24h || 0} ls-remote failures (24h)`),
          kpiCard("24h GitOps Syncs", `${am.syncsSucceeded24h || 0} OK / ${am.syncsFailed24h || 0} Fail`, "Argo CD controller sync ledger"),
          kpiCard("Kube API P95", am.kubectlP95Ms != null ? `${am.kubectlP95Ms} ms` : "—", "Controller kubectl request latency"),
        ));
      }
      const outOfSyncApps = apps.filter((a) => a.syncStatus !== "Synced");
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Argo CD GitOps Fleet (${apps.length})` }),
            el("div", { class: "card-sub", text: "Live argoproj.io/v1alpha1 Applications in infra. Hard Refresh & Sync reconciles directly from Git." }),
          ),
          el("div", { class: "page-actions" },
            el("span", { class: `pill ${outOfSyncApps.length === 0 ? "pill-ok" : "pill-warn"}`, text: outOfSyncApps.length === 0 ? `All ${apps.length} Synced` : `${outOfSyncApps.length} OutOfSync` }),
            outOfSyncApps.length > 0 ? el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: `Sync All OutOfSync (${outOfSyncApps.length})`,
              onclick: () => {
                const body = el("div", null,
                  el("div", { class: "callout warn", style: "margin-bottom:10px", text: `This will trigger an audited Hard Refresh & Sync (no pruning) for ${outOfSyncApps.length} OutOfSync Argo CD Application(s). Release freezes are enforced.` }),
                  buildTable(["Application", "Sync", "Health", "Revision"], outOfSyncApps.map((a) => [
                    el("strong", { text: a.name }),
                    el("span", { class: "pill pill-warn", text: a.syncStatus }),
                    el("span", { class: `pill ${a.healthStatus === "Healthy" ? "pill-ok" : "pill-warn"}`, text: a.healthStatus }),
                    el("span", { class: "mono", text: a.revision || "?" }),
                  ])),
                );
                openModal("Confirm Batch Argo CD Sync (OutOfSync Apps)", body, [
                  el("button", {
                    class: "btn btn-primary",
                    type: "button",
                    text: `Trigger Sync (${outOfSyncApps.length})`,
                    onclick: async () => {
                      try {
                        const r = await apiRequest("POST", "/live/argocd/sync-outofsync", { dryRun: false });
                        closeModal();
                        toast(`Batch synced ${r.syncedCount || 0} OutOfSync app(s)${r.failedCount ? ` (${r.failedCount} failed)` : ""}`, r.failedCount ? "warn" : "ok");
                        renderView();
                      } catch (e) { toast(e.message, "err"); }
                    },
                  }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
              },
            }) : null,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Deploy Velocity",
              onclick: async () => {
                const vSlot = el("div", { class: "card-sub", text: "Computing per-application GitOps deployment velocity from Argo CD history…" });
                openModal("Live Argo CD GitOps Deployment Velocity (24h / 7d / 30d)", vSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/argocd/velocity");
                  const sm = res.summary || {};
                  const rows = res.applications || [];
                  vSlot.textContent = "";
                  vSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Deploys (24h / 7d / 30d)", `${sm.deploys24h || 0} / ${sm.deploys7d || 0} / ${sm.deploys30d || 0}`, `${sm.activeApps7d || 0} active apps (7d)`),
                  ));
                  vSlot.appendChild(buildTable(["Application", "24h", "7d", "30d", "Revision", "Last Deployed"], rows.map((a) => [
                    el("strong", { text: a.application }),
                    String(a.deploys24h), String(a.deploys7d), String(a.deploys30d),
                    el("span", { class: "mono", text: a.revision || "—" }),
                    a.lastDeployedAt ? formatDate(a.lastDeployedAt) : "—",
                  ])));
                } catch (e) {
                  vSlot.textContent = "";
                  vSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Fleet Drift Audit",
              onclick: async () => {
                const dSlot = el("div", { class: "card-sub", text: "Auditing every Argo CD managed Kubernetes resource across the fleet…" });
                openModal("Live Argo CD Fleet-Wide GitOps Resource Drift Audit", dSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/argocd/drift");
                  dSlot.textContent = "";
                  if (!res || !res.available) {
                    dSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Fleet drift audit unavailable." }));
                    return;
                  }
                  const sm = res.summary || {};
                  const rows = res.driftedResources || [];
                  dSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Fleet Sync Ratio", `${sm.fleetSyncPct ?? 100}%`, `${sm.resourcesSynced || 0} / ${sm.resourcesTotal || 0} resources Synced`),
                    kpiCard("Fleet Health Ratio", `${sm.fleetHealthPct ?? 100}%`, `${sm.resourcesUnhealthy || 0} unhealthy resource(s)`),
                    kpiCard("OutOfSync Resources", String(sm.resourcesOutOfSync || 0), `${sm.applicationsSynced || 0}/${sm.applicationsTotal || 0} apps Synced`),
                  ));
                  if (rows.length) {
                    dSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                      el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Export Drift CSV",
                        onclick: () => downloadCsv("swirl-argocd-fleet-drift.csv", ["Application", "Kind", "Namespace", "Name", "SyncStatus", "HealthStatus", "Message"], rows.map((r) => [r.application, r.kind, r.namespace, r.name, r.syncStatus, r.healthStatus, r.healthMessage])),
                      }),
                    ));
                    dSlot.appendChild(buildTable(["Application", "Kind", "Namespace / Name", "Sync", "Health", "Tree"], rows.slice(0, 60).map((r) => [
                      el("strong", { text: r.application }),
                      el("span", { class: "mono", style: "font-size:12px", text: r.kind }),
                      el("span", { class: "mono", style: "font-size:12px", text: `${r.namespace ? `${r.namespace}/` : ""}${r.name}` }),
                      el("span", { class: `pill ${r.syncStatus === "Synced" ? "pill-ok" : "pill-warn"}`, text: r.syncStatus }),
                      el("span", { class: `pill ${r.healthStatus === "Healthy" || r.healthStatus === "None" ? "pill-ok" : "pill-err"}`, text: r.healthStatus }),
                      el("button", { class: "btn btn-sm", type: "button", text: "Tree", onclick: () => openLiveArgocdDetailsModal(r.application) }),
                    ])));
                  } else {
                    dSlot.appendChild(el("div", { class: "callout ok", text: `100% GitOps convergence — all ${sm.resourcesTotal || 0} Kubernetes resources across ${sm.applicationsTotal || 0} Applications are Synced and Healthy.` }));
                  }
                } catch (e) {
                  dSlot.textContent = "";
                  dSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", { class: "btn btn-sm", type: "button", text: "Release Pre-Flight", onclick: openReleasePreflightModal }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-argocd-fleet.csv", ["Application", "Sync", "Health", "TargetRevision", "Revision", "LastSync"], apps.map((a) => [a.name, a.syncStatus, a.healthStatus, a.targetRevision || "HEAD", a.revision || "", a.finishedAt || ""])),
            }),
          ),
        ),
        buildTable(["Application", "Sync", "Health", "Branch / Rev", "Last Sync", "Action"], apps.map((a) => [
          el("strong", { text: a.name }),
          el("span", { class: `pill ${a.syncStatus === "Synced" ? "pill-ok" : "pill-warn"}`, text: a.syncStatus }),
          el("span", { class: `pill ${a.healthStatus === "Healthy" ? "pill-ok" : "pill-warn"}`, text: a.healthStatus }),
          el("div", { style: "display:flex;gap:6px;align-items:center" },
            el("span", { class: "mono", text: `${a.targetRevision || "HEAD"} @ ${a.revision || "?"}` }),
            a.revision ? el("button", { class: "btn btn-sm", type: "button", text: "Copy", onclick: () => copyText(a.revision) }) : null,
          ),
          formatDate(a.finishedAt),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Inspect Resources",
              onclick: () => openLiveArgocdDetailsModal(a.name),
            }),
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Hard Refresh & Sync",
              onclick: async () => {
                try {
                  await apiRequest("POST", `/live/argocd/applications/${encodeURIComponent(a.name)}/sync`, { sync: true });
                  toast(`Triggered live Argo CD hard refresh & sync on ${a.name}`, "ok");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
            (a.history && a.history.length > 1) ? el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Rollback",
              onclick: () => {
                const body = el("div", null,
                  el("div", { class: "callout warn", style: "margin-bottom:10px", text: `Select a verified prior revision from Argo CD deployment history for ${a.name}.` }),
                  buildTable(["#", "Revision", "Deployed At", "Action"], a.history.map((h) => [
                    String(h.id),
                    el("span", { class: "mono", text: h.revision }),
                    formatDate(h.deployedAt),
                    h.revision === a.revision
                      ? el("span", { class: "pill pill-ok", text: "Current" })
                      : el("button", {
                        class: "btn btn-sm btn-danger",
                        type: "button",
                        text: "Roll Back Here",
                        onclick: async () => {
                          try {
                            const r = await apiRequest("POST", `/live/argocd/applications/${encodeURIComponent(a.name)}/rollback`, { revision: h.fullRevision || h.revision });
                            closeModal();
                            toast(`Rolled back ${a.name} to ${(r.rolledBackTo || "").slice(0, 12)}`, "warn");
                            renderView();
                          } catch (e) { toast(e.message, "err"); }
                        },
                      }),
                  ])),
                );
                openModal(`Argo CD Deployment History & Rollback — ${a.name}`, body, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
              },
            }) : null,
          ),
        ])),
      ));
      if (state.me && state.me.live_gitlab) {
        const mrSlot = el("div", { class: "card-sub", text: t("loading") });
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("h3", { class: "card-title", text: "Live Open GitLab Merge Requests" }),
            el("span", { class: "pill pill-ok", text: "LIVE GITLAB" }),
          ),
          mrSlot,
        ));
        apiGet("/v1/live/gitlab/merge-requests?state=opened").then((res) => {
          const mrs = res.mergeRequests || [];
          mrSlot.textContent = "";
          mrSlot.appendChild(mrs.length ? buildTable(["MR", "Title", "Branch", "Author", "Updated"], mrs.map((m) => [
            el("span", { class: "mono", text: `!${m.iid}` }),
            el("strong", { text: m.title }),
            el("span", { class: "mono", text: `${m.sourceBranch} → ${m.targetBranch}` }),
            m.author || "—",
            formatDate(m.updatedAt),
          ])) : el("div", { class: "card-sub", text: "No open Merge Requests in the GitLab group." }));
        }).catch((e) => { mrSlot.textContent = ""; mrSlot.appendChild(renderActionableError(e)); });
      }
      return;
    }

    if (state.liveTab === "db-access") {
      const dbSlot = el("div", { class: "card-sub", text: t("loading") });
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Layered Per-Person Short-Lived PostgreSQL Access (HashiCorp Vault)" }),
            el("div", { class: "card-sub", text: "Mints 1-hour personal PostgreSQL credentials directly from Vault database/creds/app-*. Non-prod supports Read-Write & Read-Only; Production is strictly Read-Only; platform databases (keycloak, odoo, vaultwarden, etc.) are permanently excluded." }),
          ),
          el("span", { class: "pill pill-ok", text: "LIVE VAULT DATABASE ENGINE" }),
        ),
        dbSlot,
      ));
      apiGet("/v1/live/db-access/roles").then((res) => {
        dbSlot.textContent = "";
        const roles = res.roles || [];
        if (!res.available) {
          dbSlot.appendChild(el("div", { class: "callout info", text: `Vault database secrets engine unavailable: ${res.reason || "not configured"}` }));
          return;
        }
        if (!roles.length) {
          dbSlot.appendChild(el("div", { class: "callout info", text: "No dynamic Vault app-* database roles configured yet. Run scripts/configure-vault-db-access.py to provision layered roles." }));
          return;
        }
        dbSlot.appendChild(buildTable(
          ["Database", "Environment", "Privilege", "Vault Role", "TTL", "Action"],
          roles.map((r) => [
            el("strong", { class: "mono", text: r.database }),
            el("span", { class: `pill ${r.environment === "prod" ? "pill-warn" : "pill-info"}`, text: r.environment }),
            el("span", { class: `pill ${r.mode === "rw" ? "pill-ok" : "pill-muted"}`, text: r.privilege }),
            el("span", { class: "mono", text: r.role }),
            `${r.defaultTtl} (max ${r.maxTtl})`,
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Mint 1h Login",
              onclick: async () => {
                try {
                  const cred = await apiRequest("POST", "/v1/live/db-access/issue", { role: r.role });
                  openModal(`Short-Lived PostgreSQL Credentials (Shown Once) — ${cred.database}`, el("div", null,
                    el("div", { class: "callout ok", style: "margin-bottom:10px", text: `Privilege: ${cred.privilege} on ${cred.database} · Expires: ${formatDate(cred.expiresAt)} · Lease: ${cred.leaseId}` }),
                    el("pre", { class: "code-box", text: `Host: postgres.infra.svc.cluster.local:5432\nDatabase: ${cred.database}\nUsername: ${cred.username}\nPassword: ${cred.password}\n\n# Audit record logged (password never stored)` }),
                  ), [
                    el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Password", onclick: () => copyText(cred.password, "PostgreSQL password") }),
                    el("button", { class: "btn btn-sm", type: "button", text: "Copy Username", onclick: () => copyText(cred.username, "PostgreSQL username") }),
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  toast(`Minted 1h ${cred.privilege} login for ${cred.database}`, "ok");
                } catch (e) { toast(e.message, "err"); }
              },
            }),
          ]),
        ));
      }).catch((e) => { dbSlot.textContent = ""; dbSlot.appendChild(renderActionableError(e)); });
      return;
    }

    if (state.liveTab === "backups") {
      const bvs = backups.backupVolumes || [];
      const snaps = backups.snapshots || [];
      const pvcs = backups.pvcs || [];
      const lhCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
      slot.appendChild(lhCard);
      apiGet("/v1/live/storage/health").then((sh) => {
        if (!sh || !sh.available || !(sh.volumes || []).length) return;
        const ss = sh.summary || {};
        const vols = sh.volumes || [];
        lhCard.style.display = "";
        lhCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Longhorn Volume Robustness & Replica Health (${ss.total || vols.length} volumes)` }),
            el("div", { class: "card-sub", text: `Actual used: ${ss.totalActualGiB ?? 0} GiB / ${ss.totalNominalGiB ?? 0} GiB provisioned · ${ss.attached || 0} attached · ${ss.detached || 0} detached` }),
          ),
          el("div", { class: "page-actions" },
            el("span", { class: `pill ${(ss.faulted || 0) > 0 ? "pill-err" : ((ss.degraded || 0) > 0 ? "pill-warn" : "pill-ok")}`, text: (ss.faulted || 0) > 0 ? `${ss.faulted} Faulted` : ((ss.degraded || 0) > 0 ? `${ss.degraded} Degraded` : `All ${ss.healthy || 0} Healthy`) }),
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "DR Evidence Report",
              onclick: async () => {
                const rSlot = el("div", { class: "card-sub", text: "Compiling SHA-256 checksummed Disaster Recovery & Continuity Evidence Report…" });
                let cachedMd = "";
                openModal("Swirl Cloud — Live Disaster Recovery Evidence Report", rSlot, [
                  el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Download .md", onclick: () => { if (cachedMd) downloadFile("swirl-dr-evidence-report.md", cachedMd, "text/markdown"); } }),
                  el("button", { class: "btn btn-sm", type: "button", text: "Copy Markdown", onclick: () => { if (cachedMd) copyText(cachedMd); } }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/dr/report");
                  cachedMd = res.markdown || "";
                  const bs = res.backupSummary || {};
                  rSlot.textContent = "";
                  rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Backup Coverage", `${bs.backupCoveragePct ?? 0}%`, `${bs.backedUpCount || 0} / ${bs.volumesTotal || 0} volumes`),
                    kpiCard("Max RPO Age", `${bs.maxRpoAgeHours ?? 0}h`, `${bs.freshUnder26h || 0} fresh <=26h`),
                    kpiCard("Evidence SHA-256", (res.integritySha256 || "").slice(0, 12), "Tamper-evident audit pack"),
                  ));
                  rSlot.appendChild(el("pre", { class: "code-box", style: "max-height:50vh;overflow:auto;font-size:11.5px", text: cachedMd }));
                } catch (e) {
                  rSlot.textContent = "";
                  rSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Backup RPO Audit",
              onclick: async () => {
                const bSlot = el("div", { class: "card-sub", text: "Auditing off-site Longhorn backup RPO freshness across all persistent volumes…" });
                openModal("Live Longhorn Off-Site Backup RPO Freshness Audit", bSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/storage/backups/audit");
                  bSlot.textContent = "";
                  if (!res || !res.available) {
                    bSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Backup RPO audit unavailable." }));
                    return;
                  }
                  const sm = res.summary || {};
                  const rows = res.volumes || [];
                  bSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Backup Coverage", `${sm.backupCoveragePct ?? 0}%`, `${sm.backedUpCount || 0} / ${sm.volumesTotal || 0} volumes`),
                    kpiCard("Fresh (<=26h)", String(sm.freshUnder26h || 0), `${sm.staleOver24h || 0} >24h · ${sm.staleOver72h || 0} >72h`),
                    kpiCard("Never Backed Up", String(sm.neverBackedUp || 0), `Max RPO: ${sm.maxRpoAgeHours ?? 0}h · ${sm.snapshotsTotal || 0} snapshots`),
                  ));
                  bSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-backup-rpo-audit.csv", ["PVC", "Volume", "State", "ActualGiB", "RpoAgeHours", "Snapshots", "Status", "LastBackupAt"], rows.map((v) => [v.pvcRef, v.volume, v.state, v.actualGiB, v.rpoAgeHours ?? "", v.snapshotCount, v.status, v.lastBackupAt])),
                    }),
                  ));
                  bSlot.appendChild(buildTable(["PVC / Volume", "Actual GiB", "RPO Age", "Snapshots", "Status"], rows.slice(0, 50).map((v) => [
                    el("div", null, el("strong", { class: "mono", style: "font-size:12px", text: v.pvcRef || v.volume }), v.pvcRef ? el("div", { class: "mono card-sub", text: v.volume }) : null),
                    `${v.actualGiB} GiB`,
                    v.rpoAgeHours != null ? `${v.rpoAgeHours}h` : "never",
                    String(v.snapshotCount || 0),
                    el("span", { class: `pill ${v.status === "fresh" ? "pill-ok" : (v.status === "stale-24h" ? "pill-warn" : "pill-err")}`, text: v.status }),
                  ])));
                } catch (e) {
                  bSlot.textContent = "";
                  bSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-longhorn-volumes.csv", ["Volume", "PVC", "State", "Robustness", "Replicas", "ActualGiB", "NominalGiB", "LastBackup"], vols.map((v) => [v.name, v.pvcRef, v.state, v.robustness, v.replicas, v.actualGiB, v.nominalGiB, v.lastBackupAt])),
            }),
          ),
        ));
        lhCard.appendChild(buildTable(["PVC / Volume", "State", "Robustness", "Replicas", "Actual / Nominal", "Last Off-Site Backup"], vols.slice(0, 25).map((v) => [
          el("div", null, el("strong", { class: "mono", style: "font-size:12px", text: v.pvcRef || v.name }), v.pvcRef ? el("div", { class: "mono card-sub", text: v.name }) : null),
          el("span", { class: `pill ${v.state === "attached" ? "pill-info" : "pill-muted"}`, text: v.state }),
          el("span", { class: `pill ${v.robustness === "healthy" ? "pill-ok" : (v.robustness === "degraded" ? "pill-warn" : "pill-err")}`, text: v.robustness }),
          el("span", { class: "mono", text: String(v.replicas) }),
          el("span", { class: "mono", text: `${v.actualGiB} / ${v.nominalGiB} GiB` }),
          v.lastBackupAt ? formatDate(v.lastBackupAt) : "—",
        ])));
      }).catch(() => {});
      const platBkSlot = el("div", { class: "card-sub", text: t("loading") });
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Nightly Off-Site Backups, Weekly DB Restore Proof & Host Posture" }),
            el("div", { class: "card-sub", text: "Real-time telemetry from Prometheus node-exporter (systemd backup timers, weekly PostgreSQL restore drill, Lynis & SMART)." }),
          ),
          el("span", { class: "pill pill-ok", text: "LIVE PROMETHEUS" }),
        ),
        platBkSlot,
      ));
      apiGet("/v1/live/backups/platform").then((pb) => {
        platBkSlot.textContent = "";
        if (!pb.available) {
          platBkSlot.appendChild(el("div", { class: "card-sub", text: pb.reason || "Prometheus unavailable" }));
          return;
        }
        const hp = pb.hostPosture || {};
        platBkSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
          kpiCard("Lynis Hardening", hp.lynisHardeningIndex != null ? `${hp.lynisHardeningIndex}/100` : "—", "Host CIS score"),
          kpiCard("Disk SMART", hp.smartHealthy === 1 ? "Healthy" : (hp.smartHealthy === 0 ? "Alert" : "—"), "Bare-metal SSD"),
          kpiCard("Security Updates", hp.securityUpdatesPending != null ? String(hp.securityUpdatesPending) : "—", "Pending packages"),
          kpiCard(
            "Mail Relay",
            hp.mailRelayUp === 1 ? "Up" : (hp.mailRelayUp === 0 ? "Down" : "—"),
            `${hp.mailRelayDeferredQueue ?? 0} deferred · ${hp.mailRelayConfiguredSenders ?? 0} senders`,
          ),
        ));
        if ((pb.restoreChecks || []).length) {
          platBkSlot.appendChild(buildTable(["Verified Restore Check", "Target DB", "Last Verified", "Measured RTO"], pb.restoreChecks.map((rc) => [
            el("span", { class: "pill pill-ok", text: rc.kind }),
            el("strong", { class: "mono", text: rc.database }),
            formatDate(rc.lastSuccessIso),
            `${rc.durationSeconds}s`,
          ])));
        }
        if ((pb.systemdUnits || []).length) {
          platBkSlot.appendChild(el("div", { style: "margin-top:10px" }, buildTable(["Host Timer / Service", "Node", "Last Run", "Last Success"], pb.systemdUnits.map((u) => [
            el("span", { class: "mono", text: u.unit }),
            u.node || "—",
            el("span", { class: `pill ${u.lastRunSuccess ? "pill-ok" : "pill-err"}`, text: u.lastRunSuccess ? "OK" : "Failed" }),
            formatDate(u.lastSuccessIso),
          ]))));
        }
      }).catch((e) => { platBkSlot.textContent = ""; platBkSlot.appendChild(renderActionableError(e)); });

      // 1-Click Sandboxed PostgreSQL & MongoDB Restore Verification / Clone Jobs
      const dbJobsSlot = el("div", { class: "card-sub", text: t("loading") });
      const dbEngSel = el("select", null,
        el("option", { value: "postgresql", text: "PostgreSQL (pg_dump -> pg_restore)" }),
        el("option", { value: "mongodb", text: "MongoDB (mongodump -> mongorestore)" }),
      );
      const dbNameIn = el("input", { type: "text", placeholder: "e.g. keycloak or app_db" });
      const dbModeSel = el("select", null,
        el("option", { value: "verify", text: "verify — Restore to sandbox DB, compare tables & drop" }),
        el("option", { value: "clone", text: "clone — Restore into <db>_sandbox_<ts> beside live DB" }),
      );
      const dbErr = el("div");
      const dbChips = el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px" });

      async function loadDbRestoreJobs() {
        try {
          const res = await apiGet("/v1/live/backups/database-jobs");
          dbChips.textContent = "";
          for (const d of (res.discoveredPostgresDatabases || [])) {
            dbChips.appendChild(el("button", {
              class: "filter-pill",
              type: "button",
              text: d,
              onclick: () => { dbEngSel.value = "postgresql"; dbNameIn.value = d; },
            }));
          }
          const jobs = res.jobs || [];
          dbJobsSlot.textContent = "";
          dbJobsSlot.appendChild(jobs.length ? buildTable(
            ["Job", "Engine", "Database -> Sandbox", "Mode", "Status", "RTO", "Actions"],
            jobs.map((j) => [
              el("strong", { class: "mono", text: j.name }),
              el("span", { class: "pill pill-info", text: j.engine }),
              el("span", { class: "mono", text: `${j.database} -> ${j.sandboxDatabase}` }),
              j.mode,
              el("span", { class: `pill ${j.status === "succeeded" ? "pill-ok" : (j.status === "failed" ? "pill-err" : "pill-warn")}`, text: j.status }),
              j.durationSeconds != null ? `${j.durationSeconds}s` : "—",
              el("div", { style: "display:flex;gap:6px" },
                j.podName ? el("button", {
                  class: "btn btn-sm",
                  type: "button",
                  text: "Logs",
                  onclick: async () => {
                    try {
                      const lg = await apiGet(`/v1/live/pods/infra/${encodeURIComponent(j.podName)}/logs?tail=80`);
                      openModal(`Database Restore Job Logs — ${j.name}`, el("pre", { class: "code-box", text: lg.logs || "(no output yet)" }), [
                        el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                      ]);
                    } catch (e) { toast(e.message, "err"); }
                  },
                }) : null,
                el("button", {
                  class: "btn btn-sm btn-danger",
                  type: "button",
                  text: "Delete",
                  onclick: async () => {
                    try {
                      await apiRequest("DELETE", `/v1/live/backups/database-jobs/${encodeURIComponent(j.name)}`);
                      toast(`Deleted restore job ${j.name}`, "warn");
                      loadDbRestoreJobs();
                    } catch (e) { toast(e.message, "err"); }
                  },
                }),
              ),
            ]),
          ) : el("div", { class: "card-sub", text: "No Console-triggered database restore verification jobs running or completed." }));
        } catch (e) { dbJobsSlot.textContent = ""; dbJobsSlot.appendChild(renderActionableError(e)); }
      }

      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "1-Click Sandboxed Database Restore Verification (PostgreSQL & MongoDB)" }),
            el("div", { class: "card-sub", text: "Launches an isolated PSS-restricted Kubernetes Job in infra using secretKeyRef (Console never reads DB passwords) to prove restoreability or clone a database beside live." }),
          ),
          el("button", { class: "btn btn-sm", type: "button", text: "Refresh Jobs", onclick: loadDbRestoreJobs }),
        ),
        dbErr,
        dbChips,
        el("div", { class: "form-row" },
          el("div", { class: "field" }, el("label", { text: "Database Engine" }), dbEngSel),
          el("div", { class: "field" }, el("label", { text: "Target Database Name" }), dbNameIn),
          el("div", { class: "field" }, el("label", { text: "Execution Mode" }), dbModeSel),
          el("div", { class: "field", style: "justify-content:flex-end" },
            el("button", {
              class: "btn btn-primary",
              type: "button",
              text: "Run Live Restore Job",
              onclick: async () => {
                dbErr.textContent = "";
                try {
                  const r = await apiRequest("POST", "/v1/live/backups/database-restore", {
                    engine: dbEngSel.value,
                    database: dbNameIn.value.trim(),
                    mode: dbModeSel.value,
                  });
                  toast(`Launched live ${r.engine} ${r.mode} job ${r.name}`, "ok");
                  loadDbRestoreJobs();
                } catch (e) { dbErr.appendChild(renderActionableError(e)); }
              },
            }),
          ),
        ),
        dbJobsSlot,
      ));
      loadDbRestoreJobs();

      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Longhorn Off-Site Backup Volumes (${bvs.length})` }),
            el("div", { class: "card-sub", text: "Real Longhorn BackupVolume objects reporting latest off-site encrypted backup timestamps." }),
          ),
        ),
        buildTable(["PVC", "Volume", "Latest Backup", "Last Backup Time", "Stored Bytes"], bvs.map((b) => [
          el("strong", { text: b.pvcRef || "—" }),
          el("span", { class: "mono", text: b.name }),
          el("span", { class: "mono", text: b.lastBackupName || "—" }),
          formatDate(b.lastBackupAt),
          b.sizeBytes ? `${(b.sizeBytes / (1024 * 1024)).toFixed(1)} MiB` : "—",
        ])),
      ));
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Live PersistentVolumeClaims — Snapshot & Sandboxed Restore (${pvcs.length})` }),
        ),
        buildTable(["Namespace", "PVC", "StorageClass", "Capacity", "Actions"], pvcs.map((p) => {
          const btns = el("div", { class: "page-actions" });
          if (p.storageClass === "longhorn" && !p.isRestoreSandbox) {
            btns.appendChild(el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Snapshot Now",
              onclick: async () => {
                try {
                  const r = await apiRequest("POST", "/live/backups/snapshot", { namespace: p.namespace, pvc: p.name, snapshot_class: "longhorn-snapshot" });
                  toast(`Created live CSI VolumeSnapshot ${r.namespace}/${r.name}`, "ok");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (p.canRestoreSandbox && !p.isRestoreSandbox) {
            btns.appendChild(el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Restore to Sandbox",
              onclick: async () => {
                try {
                  const hist = await apiGet(`/live/backups/history?volume=${encodeURIComponent(p.volumeName)}`);
                  const bks = hist.backups || [];
                  openModal(`Restore Off-Site Backup to Sandbox PVC — ${p.namespace}/${p.name}`, bks.length ? el("div", null,
                    el("div", { class: "callout info", style: "margin-bottom:10px", text: "Creates a new PVC (<name>-restored-...) beside the live volume using Retain VolumeSnapshotContent. Live data is never touched." }),
                    buildTable(["Backup", "Created At", "Size", "Action"], bks.map((bk) => [
                      el("span", { class: "mono", text: bk.name }),
                      formatDate(bk.createdAt),
                      bk.sizeBytes ? `${(bk.sizeBytes / (1024 * 1024)).toFixed(1)} MiB` : "—",
                      el("button", {
                        class: "btn btn-sm btn-primary",
                        type: "button",
                        text: "Restore Beside Live",
                        onclick: async () => {
                          try {
                            const r = await apiRequest("POST", "/live/backups/restore", { namespace: p.namespace, pvc: p.name, backupName: bk.name });
                            closeModal();
                            toast(`Started sandboxed restore -> ${r.namespace}/${r.restoredPvc}`, "ok");
                            renderView();
                          } catch (err) { toast(err.message, "err"); }
                        },
                      }),
                    ])),
                  ) : el("div", { class: "card-sub", text: `No completed off-site Longhorn backups found for ${p.volumeName}.` }), [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (p.isRestoreSandbox) {
            btns.appendChild(el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Delete Sandbox PVC",
              onclick: async () => {
                try {
                  await apiRequest("DELETE", `/live/backups/sandbox/${encodeURIComponent(p.namespace)}/${encodeURIComponent(p.name)}`);
                  toast(`Deleted restore sandbox PVC ${p.namespace}/${p.name}`, "warn");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (!btns.children.length) {
            btns.appendChild(el("span", { class: "pill pill-muted", text: "Non-Longhorn" }));
          }
          return [
            p.namespace,
            el("div", null, el("strong", { text: p.name }), p.isRestoreSandbox ? el("span", { class: "pill pill-warn", style: "margin-left:6px", text: "RESTORE SANDBOX" }) : null),
            p.storageClass || "—",
            p.capacity || "—",
            btns,
          ];
        })),
      ));
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Live CSI VolumeSnapshots (${snaps.length})` }),
        ),
        snaps.length ? buildTable(["Namespace", "Snapshot", "Source PVC", "Class", "Ready", "Created"], snaps.map((s) => [
          s.namespace, s.name, s.sourcePvc, s.snapshotClass,
          el("span", { class: `pill ${s.readyToUse ? "pill-ok" : "pill-warn"}`, text: s.readyToUse ? "Ready" : "Pending" }),
          formatDate(s.creationTime),
        ])) : el("div", { class: "card-sub", text: "No active CSI VolumeSnapshots yet. Use Take Snapshot Now on any Longhorn PVC above." }),
      ));
      return;
    }

    // Tab 4: Nodes, Hardware/SLO Posture, Host Maintenance, Capacity Budget, Quotas, ExternalSecrets & Events Explorer
    const [posture, maintRes, quotasRes, capRes, eventsRes, cpTel, hostInfo] = await Promise.all([
      apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false })),
      apiGet("/v1/live/host/maintenance").catch(() => ({ available: false, summary: {}, systemdUnits: [], integrity: {}, backups: {}, mailRelay: {} })),
      apiGet("/v1/live/quotas").catch(() => ({ available: false, quotas: [] })),
      apiGet("/v1/live/capacity").catch(() => ({ available: false })),
      apiGet("/v1/live/events?limit=120").catch(() => ({ available: false, events: [] })),
      apiGet("/v1/live/cluster/controlplane").catch(() => ({ available: false, coredns: {}, apiserver: {} })),
      apiGet("/v1/live/host/info").catch(() => ({ available: false, host: {}, nodes: [] })),
    ]);
    if (hostInfo && hostInfo.available && hostInfo.host) {
      const hi = hostInfo.host;
      const n0 = (hostInfo.nodes || [])[0] || {};
      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Host Uptime", hi.uptimeDays != null ? `${hi.uptimeDays} days` : "—", hi.kernelRelease || n0.kernelVersion || "Linux"),
        kpiCard("Bare-Metal Hardware", `${hi.cpuCores || "?"} cores · ${hi.ramTotalGiB || "?"} GiB`, n0.osImage || "Bare-metal K3s"),
        kpiCard("Load Average (1/5/15m)", hi.load1 != null ? `${hi.load1} / ${hi.load5} / ${hi.load15}` : "—", n0.name || "swirl-node-01"),
        kpiCard("K3s / Container Runtime", n0.kubeletVersion || "—", n0.containerRuntime || "containerd"),
      ));
    }
    if (cpTel && cpTel.available) {
      const dns = cpTel.coredns || {};
      const api = cpTel.apiserver || {};
      const rcodes = dns.rcodes1h || {};
      async function openLiveDrainReadinessModal() {
        const holder = el("div", { class: "card-sub", text: "Simulating node maintenance & reboot drain readiness across PDBs, StatefulSets, single-replica Deployments, PVCs, and release freezes…" });
        let cachedDr = null;
        openModal("Node Maintenance & Reboot Drain-Readiness Simulator", holder, [
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Download Plan JSON",
            onclick: () => { if (cachedDr) downloadFile("swirl-drain-readiness.json", JSON.stringify(cachedDr, null, 2), "application/json"); },
          }),
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        try {
          const dr = await apiGet("/v1/live/cluster/drain-readiness");
          cachedDr = dr;
          const sm = dr.summary || {};
          const vCls = dr.verdict === "ready-for-rolling-drain" ? "ok" : (dr.verdict === "blocked-by-freeze" ? "err" : "warn");
          holder.textContent = "";
          holder.appendChild(el("div", { class: `callout ${vCls}`, style: "margin-bottom:12px", text: `Verdict: ${dr.verdict} · ${sm.nodesTotal || 0} node(s) · ${sm.singleReplicaDeployments || 0} single-replica Deployments · ${sm.statefulSetsActive || 0} StatefulSets · ${sm.pdbBlockers || 0} PDB blockers · ${sm.activeFreezes || 0} active freezes` }));
          holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Single-Replica Deps", String(sm.singleReplicaDeployments || 0), `${sm.multiReplicaDeployments || 0} HA (>=2 rep)`),
            kpiCard("Active StatefulSets", String(sm.statefulSetsActive || 0), `${sm.attachedPvcs || 0} PVCs`),
            kpiCard("PDB Blockers", String(sm.pdbBlockers || 0), "disruptionsAllowed = 0"),
            kpiCard("Release Freezes", String(sm.activeFreezes || 0), dr.singleNodeCluster ? "Single-node K3s" : "Multi-node K3s"),
          ));
          holder.appendChild(buildTable(["#", "Maintenance Step", "Status", "Detail"], (dr.checklist || []).map((st) => [
            String(st.step),
            el("strong", { text: st.action }),
            el("span", { class: `pill ${st.status === "pass" ? "pill-ok" : (st.status === "fail" ? "pill-err" : (st.status === "warn" ? "pill-warn" : "pill-muted"))}`, text: st.status }),
            st.detail || "—",
          ])));
          if ((dr.pdbBlockers || []).length) {
            holder.appendChild(el("h4", { style: "margin:12px 0 6px", text: `PodDisruptionBudget Blockers (${dr.pdbBlockers.length})` }));
            holder.appendChild(buildTable(["Namespace", "PDB", "Healthy / Desired", "Allowed"], dr.pdbBlockers.map((p) => [
              el("span", { class: "mono", text: p.namespace }),
              el("strong", { class: "mono", text: p.name }),
              `${p.currentHealthy} / ${p.desiredHealthy}`,
              el("span", { class: "pill pill-warn mono", text: String(p.disruptionsAllowed) }),
            ])));
          }
          if ((dr.statefulImpacts || []).length) {
            holder.appendChild(el("details", { style: "margin-top:10px" },
              el("summary", { style: "cursor:pointer;font-size:13px;font-weight:600;color:var(--muted)", text: `StatefulSets requiring graceful unmount (${dr.statefulImpacts.length})` }),
              el("div", { style: "margin-top:6px" }, buildTable(["Namespace", "StatefulSet", "Ready / Replicas"], dr.statefulImpacts.map((s) => [
                el("span", { class: "mono", text: s.namespace }),
                el("strong", { class: "mono", text: s.name }),
                `${s.ready} / ${s.replicas}`,
              ]))),
            ));
          }
        } catch (e) {
          holder.textContent = "";
          holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to simulate drain readiness" }));
        }
      }
      async function openIncidentPostmortemModal() {
        let winHours = 24;
        let cachedPm = null;
        const winPills = el("div", { class: "filter-pills", style: "margin-bottom:10px" });
        const bodyHolder = el("div", { class: "card-sub", text: "Building chronological multi-source post-mortem timeline…" });
        async function loadPm(hrs) {
          winHours = hrs;
          winPills.textContent = "";
          for (const h of [6, 24, 72]) {
            winPills.appendChild(el("button", {
              class: `filter-pill${winHours === h ? " active" : ""}`,
              type: "button",
              text: `${h}h window`,
              onclick: () => loadPm(h),
            }));
          }
          bodyHolder.textContent = `Aggregating K8s Warning Events, Restarts, Argo CD deploys, and Audit mutations (${hrs}h)…`;
          try {
            const pm = await apiGet(`/v1/live/incidents/postmortem?hours=${hrs}`);
            cachedPm = pm;
            const sm = pm.summary || {};
            const tl = pm.timeline || [];
            bodyHolder.textContent = "";
            bodyHolder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
              kpiCard("Timeline Events", String(sm.eventsTotal || 0), `Last ${pm.windowHours || hrs}h`),
              kpiCard("K8s Warnings", String(sm.k8sWarnings || 0), `${sm.oomKills || 0} OOMKill(s)`),
              kpiCard("Argo CD Deploys", String(sm.argocdDeployments || 0), "GitOps sync history"),
              kpiCard("Operator Mutations", String(sm.operatorMutations || 0), "Audited actions"),
            ));
            bodyHolder.appendChild(tl.length ? buildTable(["Timestamp", "Source", "Severity", "Subject", "Detail"], tl.slice(0, 35).map((e) => [
              el("span", { class: "mono", style: "font-size:11px", text: formatDate(e.timestamp) }),
              el("span", { class: "pill pill-muted mono", text: e.source }),
              el("span", { class: `pill ${e.severity === "critical" ? "pill-err" : (e.severity === "warn" ? "pill-warn" : "pill-info")}`, text: e.severity }),
              el("strong", { class: "mono", style: "font-size:11px", text: e.subject }),
              el("span", { style: "font-size:12px", text: e.summary }),
            ])) : el("div", { class: "callout ok", text: `Zero warning events or disruptions in the last ${hrs} hour(s).` }));
            if (pm.markdown) {
              bodyHolder.appendChild(el("details", { style: "margin-top:10px" },
                el("summary", { style: "cursor:pointer;font-size:13px;font-weight:600;color:var(--muted)", text: "Preview Post-Mortem Markdown Template" }),
                el("div", { style: "margin-top:8px" }, renderSafeMarkdown(pm.markdown)),
              ));
            }
          } catch (e) {
            bodyHolder.textContent = "";
            bodyHolder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to build post-mortem" }));
          }
        }
        openModal("Live Incident Post-Mortem & Operations Timeline", el("div", null, winPills, bodyHolder), [
          el("button", {
            class: "btn btn-sm btn-primary",
            type: "button",
            text: "Download Markdown (.md)",
            onclick: () => { if (cachedPm) downloadFile(`swirl-postmortem-${winHours}h.md`, cachedPm.markdown || "", "text/markdown"); },
          }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Copy Markdown",
            onclick: () => { if (cachedPm && cachedPm.markdown) copyText(cachedPm.markdown); },
          }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Download JSON",
            onclick: () => { if (cachedPm) downloadFile(`swirl-postmortem-${winHours}h.json`, JSON.stringify(cachedPm, null, 2), "application/json"); },
          }),
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        loadPm(24);
      }
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Kubernetes Control Plane — CoreDNS & K3s API Server Telemetry" }),
            el("div", { class: "card-sub", text: `CoreDNS 1h rcodes: NOERROR=${(rcodes.NOERROR || 0).toLocaleString()} · NXDOMAIN=${(rcodes.NXDOMAIN || 0).toLocaleString()} · SERVFAIL=${dns.servfail1h || 0}` }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "What Changed?",
              onclick: () => openClusterChangesModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Namespace Density",
              onclick: () => openClusterDensityModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Kernel & PSI",
              onclick: () => openHostKernelModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Exit Forensics",
              onclick: () => openTerminationReasonsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Cert Digest",
              onclick: () => openExecutiveDigestModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Vault ES Map",
              onclick: () => openVaultEsMapModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Alert Routing",
              onclick: () => openAlertRoutingModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Git Branches",
              onclick: () => openGitLabBranchesModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Registries",
              onclick: () => openImageRegistriesModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Unready Pods",
              onclick: () => openUnreadyPodsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Pending Alerts",
              onclick: () => openPromAlertsStateModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Self-Check",
              onclick: () => openControlPlaneSelfCheckModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Quota Fit",
              onclick: () => openQuotaHeadroomModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "CIS Caps",
              onclick: () => openLinuxCapsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "IAM Policy",
              onclick: () => openIamRealmPolicyModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Targets Triage",
              onclick: () => openPromTargetsHealthModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Asset CMDB",
              onclick: () => openInventoryExportModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Workload SAs",
              onclick: () => openWorkloadsSaModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Prom TSDB",
              onclick: () => openPromTsdbModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Weekly Brief",
              onclick: () => openWeeklyOpsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Events Timeline",
              onclick: () => openEventsTimelineModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "PullPolicy Audit",
              onclick: () => openImageAgesModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Prom Ingestion",
              onclick: () => openPromIngestionModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Latency Bench",
              onclick: () => openBackendLatencyModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "API Server Deep-Dive",
              onclick: async () => {
                const aSlot = el("div", { class: "card-sub", text: "Querying live K3s API server verb throughput, P95 latency, and inflight requests…" });
                openModal("Live K3s API Server Deep-Dive", aSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/cluster/apiserver");
                  const sm = res.summary || {};
                  const rows = res.byVerb || [];
                  aSlot.textContent = "";
                  aSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("API Throughput (5m)", `${sm.totalRps5m ?? 0} req/s`, `Inflight: ${sm.inflightRequests || 0}`),
                    kpiCard("Non-Watch P95 / 5xx", sm.nonWatchP95Ms != null ? `${sm.nonWatchP95Ms} ms` : "—", `5xx: ${sm.total5xxRps ?? 0}/s`),
                  ));
                  aSlot.appendChild(buildTable(["HTTP Verb", "5m RPS", "5xx RPS"], rows.map((x) => [
                    el("strong", { class: "mono", text: x.verb }),
                    `${x.rps5m}/s`,
                    el("span", { class: `pill ${x.err5xxRps > 0 ? "pill-err" : "pill-ok"} mono`, text: `${x.err5xxRps}/s` }),
                  ])));
                } catch (e) {
                  aSlot.textContent = "";
                  aSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Warning Events Radar",
              onclick: async () => {
                const wSlot = el("div", { class: "card-sub", text: "Scanning and deduplicating live Kubernetes Warning events…" });
                openModal("Live Kubernetes Warning Events Radar", wSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/events/warnings");
                  const sm = res.summary || {};
                  const rows = res.warnings || [];
                  wSlot.textContent = "";
                  wSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Unique Warnings", String(sm.uniqueWarnings || 0), `${sm.totalOccurrences || 0} total occurrences`),
                    kpiCard("Affected Namespaces", String(sm.affectedNamespaces || 0), "Scoped readable cluster"),
                  ));
                  if (rows.length) {
                    wSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                      el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Export CSV",
                        onclick: () => downloadCsv("swirl-warning-events.csv", ["Namespace", "Object", "Category", "Reason", "Occurrences", "LastSeen", "Message"], rows.map((r) => [r.namespace, r.object, r.category, r.reason, r.occurrences, r.lastSeen, r.message])),
                      }),
                    ));
                    wSlot.appendChild(buildTable(["Namespace / Object", "Category", "Reason", "Count", "Message"], rows.slice(0, 60).map((r) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: `${r.namespace}/${r.object}` }),
                      el("span", { class: "pill pill-warn", text: r.category }),
                      el("span", { class: "mono", text: r.reason }),
                      String(r.occurrences),
                      el("span", { style: "font-size:11.5px;color:var(--muted)", text: r.message }),
                    ])));
                  } else {
                    wSlot.appendChild(el("div", { class: "callout ok", text: "Zero active Kubernetes Warning events across all readable namespaces." }));
                  }
                } catch (e) {
                  wSlot.textContent = "";
                  wSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Namespace Directory",
              onclick: async () => {
                const nSlot = el("div", { class: "card-sub", text: "Aggregating multi-tenant resource footprints across readable Kubernetes namespaces…" });
                openModal("Live Kubernetes Namespace Multi-Tenant Directory", nSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/namespaces/summary");
                  const sm = res.summary || {};
                  const rows = res.namespaces || [];
                  nSlot.textContent = "";
                  nSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Active Namespaces", String(sm.namespacesActive || 0), `${sm.totalPods || 0} pods · ${sm.totalDeployments || 0} deployments`),
                    kpiCard("Services / Ingresses", `${sm.totalServices || 0} / ${sm.totalIngresses || 0}`, "Scoped cluster view"),
                  ));
                  nSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-namespaces-summary.csv", ["Namespace", "PodsRunning", "PodsTotal", "Deployments", "StatefulSets", "Services", "Ingresses", "NetworkPolicies"], rows.map((r) => [r.namespace, r.podsRunning, r.podsTotal, r.deployments, r.statefulSets, r.services, r.ingresses, r.networkPolicies])),
                    }),
                  ));
                  nSlot.appendChild(buildTable(["Namespace", "Pods (Run/Tot)", "Deploy / STS", "Services", "Ingresses", "NetPols"], rows.map((r) => [
                    el("strong", { class: "mono", text: r.namespace }),
                    `${r.podsRunning} / ${r.podsTotal}`,
                    `${r.deployments} / ${r.statefulSets}`,
                    String(r.services),
                    String(r.ingresses),
                    el("span", { class: `pill ${r.networkPolicies > 0 ? "pill-ok" : "pill-warn"} mono`, text: String(r.networkPolicies) }),
                  ])));
                } catch (e) {
                  nSlot.textContent = "";
                  nSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "PDB Coverage Audit",
              onclick: async () => {
                const pSlot = el("div", { class: "card-sub", text: "Auditing multi-replica HA workloads against PodDisruptionBudgets…" });
                openModal("Live PodDisruptionBudget Coverage & Drain Blockers", pSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/cluster/pdb-audit");
                  const smP = res.summary || {};
                  const uncov = res.uncoveredWorkloads || [];
                  const blks = res.blockingPdbs || [];
                  pSlot.textContent = "";
                  pSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("HA PDB Coverage", `${smP.pdbCoveragePct ?? 100}%`, `${smP.haWorkloadsCovered || 0} / ${smP.haWorkloadsTotal || 0} HA workloads`),
                    kpiCard("Active PDBs", String(smP.pdbsTotal || 0), `${smP.blockingPdbsCount || 0} drain-blocking (0 allowed)`),
                  ));
                  if (blks.length) {
                    pSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: "Drain-Blocking PDBs (disruptionsAllowed = 0)" }));
                    pSlot.appendChild(buildTable(["Namespace", "PDB", "Healthy / Desired"], blks.map((b) => [b.namespace, el("strong", { class: "mono", text: b.name }), `${b.currentHealthy} / ${b.desiredHealthy}`])));
                  }
                  if (uncov.length) {
                    pSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:10px 0 6px", text: "Multi-Replica Workloads Missing a PDB" }));
                    pSlot.appendChild(buildTable(["Namespace", "Kind", "Name", "Replicas"], uncov.map((w) => [w.namespace, w.kind, el("strong", { class: "mono", text: w.name }), String(w.replicas)])));
                  } else {
                    pSlot.appendChild(el("div", { class: "callout ok", style: "margin-top:8px", text: "All multi-replica Deployments and StatefulSets have PodDisruptionBudget protection." }));
                  }
                } catch (e) {
                  pSlot.textContent = "";
                  pSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Host Security Audit",
              onclick: async () => {
                const hsSlot = el("div", { class: "card-sub", text: "Auditing bare-metal Lynis CIS index, SMART health, security updates, AIDE integrity, and pending reboots…" });
                openModal("Live Bare-Metal Host Hardening & Integrity Audit", hsSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/host/security");
                  hsSlot.textContent = "";
                  if (!res || !res.available) {
                    hsSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Host security telemetry unavailable." }));
                    return;
                  }
                  const smH = res.summary || {};
                  const chks = res.checks || [];
                  hsSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Host Hardening Score", `${res.score ?? 0} / 100`, `${smH.passed || 0}/${smH.total || 0} checks passed`),
                    kpiCard("Warnings / Failures", `${smH.warned || 0} / ${smH.failed || 0}`, "Bare-metal swirl-node-01"),
                  ));
                  hsSlot.appendChild(buildTable(["Security Check", "Live Value", "Status"], chks.map((c) => [
                    el("strong", { text: c.name }),
                    el("span", { class: "mono", text: c.value }),
                    el("span", { class: `pill ${c.status === "pass" ? "pill-ok" : (c.status === "warn" ? "pill-warn" : "pill-err")}`, text: c.status.toUpperCase() }),
                  ])));
                } catch (e) {
                  hsSlot.textContent = "";
                  hsSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "ExternalSecrets Audit",
              onclick: async () => {
                const holder = el("div", { class: "card-sub", text: "Auditing ExternalSecrets sync age & Vault SecretStore references…" });
                let cachedEs = null;
                openModal("Live ExternalSecrets Sync & Rotation Audit (Zero Secret Reads)", holder, [
                  el("button", {
                    class: "btn btn-sm",
                    type: "button",
                    text: "Export CSV",
                    onclick: () => {
                      if (!cachedEs) return;
                      downloadCsv("swirl-externalsecrets-audit.csv", ["Namespace", "Name", "Store", "RefreshInterval", "Ready", "Reason", "SyncAgeHours", "Keys"], (cachedEs.externalSecrets || []).map((x) => [x.namespace, x.name, x.secretStoreRef, x.refreshInterval, x.ready, x.reason, x.syncAgeHours ?? "", x.remoteKeyCount]));
                    },
                  }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const ea = await apiGet("/v1/live/vault/externalsecrets/audit");
                  cachedEs = ea;
                  const sm = ea.summary || {};
                  const list = ea.externalSecrets || [];
                  const qIn = el("input", { type: "search", placeholder: "Filter namespace, name, store…", style: "max-width:240px;margin-bottom:8px" });
                  const tSlot = el("div");
                  function paintEs() {
                    const q = qIn.value.trim().toLowerCase();
                    const vis = list.filter((x) => !q || `${x.namespace} ${x.name} ${x.secretStoreRef} ${x.reason}`.toLowerCase().includes(q));
                    tSlot.textContent = "";
                    tSlot.appendChild(buildTable(["Namespace", "ExternalSecret", "Store / Refresh", "Status", "Sync Age", "Action"], vis.slice(0, 60).map((x) => [
                      el("span", { class: "pill pill-muted mono", text: x.namespace }),
                      el("strong", { class: "mono", style: "font-size:12px", text: x.name }),
                      el("span", { class: "mono", style: "font-size:11px", text: `${x.secretStoreRef} (${x.refreshInterval})` }),
                      el("span", { class: `pill ${x.ready ? "pill-ok" : "pill-err"}`, text: x.reason }),
                      x.syncAgeHours != null ? `${x.syncAgeHours}h` : "—",
                      x.canForceSync ? el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Force Sync",
                        onclick: async () => {
                          try {
                            await apiRequest("POST", `/live/externalsecrets/${encodeURIComponent(x.namespace)}/${encodeURIComponent(x.name)}/sync`, {});
                            toast(`Triggered force-sync on ${x.namespace}/${x.name}`, "ok");
                          } catch (err) { toast(err.message, "err"); }
                        },
                      }) : el("span", { class: "card-sub", text: "GitOps only" }),
                    ])));
                  }
                  qIn.addEventListener("input", paintEs);
                  paintEs();
                  holder.textContent = "";
                  holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Total ExternalSecrets", String(sm.total || 0), `${(sm.storesUsed || []).length} SecretStore(s)`),
                    kpiCard("SecretSynced", String(sm.synced || 0), `${sm.failed || 0} failed`),
                    kpiCard("Stale >24h", String(sm.staleOver24h || 0), "Last refresh age"),
                  ));
                  holder.appendChild(qIn);
                  holder.appendChild(tSlot);
                } catch (e) {
                  holder.textContent = "";
                  holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to audit ExternalSecrets" }));
                }
              },
            }),
            el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Post-Mortem Timeline", onclick: openIncidentPostmortemModal }),
            el("button", { class: "btn btn-sm", type: "button", text: "Reboot / Drain Readiness", onclick: openLiveDrainReadinessModal }),
            el("span", { class: `pill ${(dns.servfail1h || 0) === 0 && (api.errors5xxPerSec || 0) === 0 ? "pill-ok" : "pill-warn"}`, text: (dns.servfail1h || 0) === 0 ? "DNS & API Healthy" : `${dns.servfail1h} DNS SERVFAIL` }),
          ),
        ),
        el("div", { class: "kpi-grid" },
          kpiCard("CoreDNS Query Rate", `${dns.queriesPerSec ?? 0} req/s`, dns.p95LatencyMs != null ? `P95 latency: ${dns.p95LatencyMs} ms` : "In-cluster DNS"),
          kpiCard("CoreDNS Cache Hit", dns.cacheHitPct != null ? `${dns.cacheHitPct}%` : "—", `${(dns.cacheEntries || 0).toLocaleString()} cached DNS entries`),
          kpiCard("CoreDNS SERVFAIL (1h)", String(dns.servfail1h || 0), `${(rcodes.NOERROR || 0).toLocaleString()} NOERROR`),
          kpiCard("K3s API Server SLI", api.sliP95LatencyMs != null ? `${api.sliP95LatencyMs} ms P95` : "—", `5xx rate: ${api.errors5xxPerSec ?? 0}/s`),
        ),
      ));
    }
    if (capRes && capRes.available && capRes.totals) {
      const ct = capRes.totals;
      const pillCls = ct.headroomStatus === "healthy" ? "pill-ok" : (ct.headroomStatus === "watch" ? "pill-warn" : "pill-err");
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Server Capacity & Resource Headroom Budget" }),
            el("div", { class: "card-sub", text: "Kubernetes allocatable node capacity vs active pod requests across all namespaces (70% watch / 85% tight)." }),
          ),
          el("span", { class: `pill ${pillCls}`, text: `Headroom: ${ct.headroomStatus}` }),
        ),
        el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
          kpiCard("CPU Requested", `${ct.requestedCpuCores} / ${ct.allocatableCpuCores} cores`, `${ct.cpuRequestPct}% of allocatable`),
          kpiCard("Memory Requested", `${ct.requestedMemoryGiB} / ${ct.allocatableMemoryGiB} GiB`, `${ct.memoryRequestPct}% of allocatable`),
          kpiCard("Active Pod Slots", `${ct.activePods} / ${ct.allocatablePods}`, `${ct.podUsagePct}% of node cap`),
          kpiCard("Tracked Namespaces", String((capRes.namespaces || []).length), "Sorted by RAM requests"),
        ),
        (capRes.namespaces || []).length ? buildTable(["Namespace", "Active Pods", "CPU Req / Limit", "RAM Req / Limit"], capRes.namespaces.map((ns) => [
          el("strong", { class: "mono", text: ns.namespace }),
          String(ns.activePods),
          `${ns.requestedCpuCores}c / ${ns.limitCpuCores}c`,
          `${ns.requestedMemoryGiB} / ${ns.limitMemoryGiB} GiB`,
        ])) : null,
      ));
    }
    const fcCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
    slot.appendChild(fcCard);
    apiGet("/v1/live/observability/capacity-forecast").then((fc) => {
      if (!fc || !fc.available || !(fc.dimensions || []).length) return;
      const fs = fc.summary || {};
      const dims = fc.dimensions || [];
      fcCard.style.display = "";
      fcCard.appendChild(el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live 30-Day / 90-Day Linear Capacity Runway Forecast (Prometheus)" }),
          el("div", { class: "card-sub", text: "Extrapolated via Prometheus predict_linear() over trailing 7-day telemetry to anticipate saturation weeks ahead." }),
        ),
        el("div", { class: "page-actions" },
          el("span", { class: `pill ${(fs.atRiskCount || 0) === 0 ? "pill-ok" : "pill-warn"}`, text: (fs.atRiskCount || 0) === 0 ? "90d Runway Healthy" : `${fs.atRiskCount} Dimension(s) At Risk` }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-capacity-forecast.csv", ["Dimension", "Current", "Forecast30d", "Forecast90d", "Unit", "DaysTo85Pct", "Status"], dims.map((d) => [d.label, d.current ?? "", d.forecast30d ?? "", d.forecast90d ?? "", d.unit, d.daysTo85Pct ?? "", d.status])),
          }),
        ),
      ));
      fcCard.appendChild(buildTable(["Capacity Dimension", "Current", "30-Day Forecast", "90-Day Forecast", "Est. Days to 85%", "Status"], dims.map((d) => [
        el("strong", { text: d.label }),
        el("span", { class: "mono", text: d.current != null ? `${d.current}${d.unit === "%" ? "%" : ` ${d.unit}`}` : "—" }),
        el("span", { class: "mono", text: d.forecast30d != null ? `${d.forecast30d}${d.unit === "%" ? "%" : ` ${d.unit}`}` : "—" }),
        el("span", { class: "mono", text: d.forecast90d != null ? `${d.forecast90d}${d.unit === "%" ? "%" : ` ${d.unit}`}` : "—" }),
        el("span", { class: "mono", text: d.daysTo85Pct != null ? `${d.daysTo85Pct}d` : (d.unit === "%" ? ">90d / flat" : "—") }),
        el("span", { class: `pill ${d.status === "healthy" ? "pill-ok" : (d.status === "warning" ? "pill-warn" : "pill-err")}`, text: d.status }),
      ])));
    }).catch(() => {});
    if (posture && posture.available) {
      const hw = posture.hardware || {};
      const slo = posture.slo || {};
      const ca = posture.credentialAge || {};
      const ds = slo.datastores || [];
      const dsUp = ds.filter((d) => d.up).length;
      const nvmes = hw.nvmeDevices || [];
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Bare-Metal Hardware, Security & SLO Posture (Prometheus)" }),
            el("div", { class: "card-sub", text: `Objective: ${slo.objective ? (slo.objective * 100).toFixed(1) + "%" : "—"} · Tracked Vault Secrets: ${ca.trackedSecrets || 0} (oldest ${ca.oldestDays ?? "—"}d · metadata only)` }),
          ),
          el("span", { class: `pill ${dsUp === ds.length && ds.length ? "pill-ok" : "pill-warn"}`, text: `Datastores ${dsUp}/${ds.length} UP` }),
        ),
        el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
          kpiCard("Lynis Hardening", hw.lynisHardeningIndex != null ? `${Math.round(hw.lynisHardeningIndex)} / 100` : "—", hw.hostFirewallActive ? "Host firewall active" : "Firewall check"),
          kpiCard("K3s TLS Cert Expiry", hw.earliestCertDaysRemaining != null ? `${hw.earliestCertDaysRemaining}d` : "—", "Earliest rotation window"),
          kpiCard("Intrusion Protection", `${hw.crowdsecDecisions || 0} CS · ${hw.fail2banBanned || 0} F2B`, `${hw.securityUpdatesPending || 0} pending sec updates`),
          kpiCard("NVMe SMART Health", nvmes.length ? `${nvmes.filter((n) => n.smartHealthy).length}/${nvmes.length} Healthy` : "—", nvmes.map((n) => `${n.device.replace("/dev/", "")}: ${n.wearPct ?? "—"}% wear`).join(" · ") || "No NVMe metrics"),
        ),
        ds.length ? buildTable(["Datastore SLI", "Status"], ds.map((d) => [
          el("strong", { text: d.service }),
          el("span", { class: `pill ${d.up ? "pill-ok" : "pill-err"}`, text: d.up ? "UP" : "DOWN" }),
        ])) : null,
      ));
    }
    if (maintRes && maintRes.available) {
      const ms = maintRes.summary || {};
      const mUnits = maintRes.systemdUnits || [];
      const mInt = maintRes.integrity || {};
      const mBak = maintRes.backups || {};
      const mMail = maintRes.mailRelay || {};
      const aideE = mInt.aideEntries || {};
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Host Maintenance Timers, Backup Seals, Integrity & Mail Relay" }),
            el("div", { class: "card-sub", text: `Audit seal: ${mBak.auditSealAgeHours != null ? `${mBak.auditSealAgeHours}h ago (${mBak.auditSealDayDocuments ?? 0} docs)` : "—"} · Evidence pack: ${mBak.evidencePackAgeDays != null ? `${mBak.evidencePackAgeDays}d ago` : "—"} · Restore drill (${mBak.restoreDrillDatabase || "pg"}): ${mBak.restoreDrillAgeDays != null ? `${mBak.restoreDrillAgeDays}d ago (${mBak.restoreDrillDurationSeconds ?? "—"}s)` : "—"}` }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-host-maintenance.csv", ["Node", "SystemdUnit", "Healthy", "LastRunAt", "LastSuccessAt", "LastSuccessAgeHours"], mUnits.map((u) => [u.node, u.unit, u.healthy, u.lastRunAt, u.lastSuccessAt, u.lastSuccessAgeHours])),
            }),
            el("span", { class: `pill ${(ms.systemdUnitsFailed || 0) === 0 && ms.mailRelayUp ? "pill-ok" : "pill-warn"}`, text: `${ms.systemdUnitsHealthy || 0}/${ms.systemdUnitsTotal || 0} Timers OK` }),
          ),
        ),
        el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
          kpiCard("Host Systemd Timers", `${ms.systemdUnitsHealthy || 0} / ${ms.systemdUnitsTotal || 0} OK`, `${ms.systemdUnitsFailed || 0} failed`),
          kpiCard("AIDE File Integrity", mInt.aideAgeHours != null ? `${mInt.aideAgeHours}h ago` : "—", `+${aideE.added || 0} ~${aideE.changed || 0} -${aideE.removed || 0} entries`),
          kpiCard("Postfix Mail Relay", mMail.up ? "UP" : "DOWN", `${mMail.queueMessages || 0} queued · ${mMail.configuredSenders || 0} senders`),
        ),
        mUnits.length ? buildTable(["Node", "Systemd Unit", "Last Run", "Last Success", "Status"], mUnits.map((u) => [
          u.node || "—",
          el("strong", { class: "mono", text: u.unit }),
          u.lastRunAt ? formatDate(u.lastRunAt) : "—",
          u.lastSuccessAt ? `${formatDate(u.lastSuccessAt)} (${u.lastSuccessAgeHours ?? "—"}h)` : "—",
          el("span", { class: `pill ${u.healthy ? "pill-ok" : "pill-err"}`, text: u.healthy ? "Succeeded" : "Failed" }),
        ])) : el("div", { class: "card-sub", text: "No host systemd maintenance metrics reported." }),
      ));
    }
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" }, el("h3", { class: "card-title", text: `Live Kubernetes Nodes (${(summary.nodes || []).length})` })),
      buildTable(["Node", "Status", "K3s Version", "OS", "Arch", "Allocatable"], (summary.nodes || []).map((n) => [
        el("strong", { text: n.name }),
        el("span", { class: `pill ${n.ready ? "pill-ok" : "pill-err"}`, text: n.ready ? "Ready" : "NotReady" }),
        n.kubeletVersion, n.osImage, n.arch, `${n.cpu} CPU · ${n.memory}`,
      ])),
    ));
    if (quotasRes && quotasRes.available && (quotasRes.quotas || []).length) {
      const parseK8sQty = (val) => {
        const s = String(val || "").trim();
        const m = /^([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z]*)$/.exec(s);
        if (!m) return null;
        const n = Number(m[1]);
        const u = m[2];
        const mul = { "": 1, m: 1e-3, k: 1e3, M: 1e6, G: 1e9, Ki: 1024, Mi: 1024 ** 2, Gi: 1024 ** 3, Ti: 1024 ** 4 };
        return u in mul ? n * mul[u] : n;
      };
      const rqFlat = [];
      const rqRows = [];
      for (const rq of quotasRes.quotas) {
        for (const r of (rq.resources || [])) {
          const uNum = parseK8sQty(r.used);
          const hNum = parseK8sQty(r.hard);
          const pct = (uNum != null && hNum != null && hNum > 0) ? Math.min(100, Math.round((uNum / hNum) * 100)) : null;
          const barColor = pct == null ? "#6a33a6" : (pct >= 85 ? "#ef4444" : (pct >= 70 ? "#e8650f" : "#16a34a"));
          rqFlat.push([rq.namespace, rq.name, r.resource, r.used, r.hard, pct != null ? `${pct}%` : ""]);
          rqRows.push([
            el("span", { class: "pill pill-muted mono", text: rq.namespace }),
            el("strong", { class: "mono", text: rq.name }),
            el("span", { class: "mono", text: r.resource }),
            el("span", { class: "mono", text: `${r.used} / ${r.hard}` }),
            pct != null ? el("div", { style: "min-width:130px" },
              el("div", { class: "mono", style: "font-size:11.5px;margin-bottom:3px", text: `${pct}%` }),
              el("div", { style: "height:6px;border-radius:3px;background:var(--border);overflow:hidden" },
                el("div", { style: `height:100%;width:${pct}%;background:${barColor}` }),
              ),
            ) : "—",
          ]);
        }
      }
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Namespace ResourceQuotas (${quotasRes.quotas.length})` }),
            el("div", { class: "card-sub", text: "Real-time CPU, memory, pod, and PVC quota utilization across namespaces (orange >=70%, red >=85%)." }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-namespace-quotas.csv", ["Namespace", "Quota", "Resource", "Used", "Hard", "UtilizationPct"], rqFlat),
          }),
        ),
        buildTable(["Namespace", "Quota", "Resource", "Used / Hard Limit", "Utilization"], rqRows),
      ));
    }
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Vault ExternalSecret Sync Status (${(summary.externalSecrets || []).length})` }),
          el("div", { class: "card-sub", text: "Force Sync triggers External Secrets Operator immediately in application namespaces (infra secrets remain protected; zero Secret reads)." }),
        ),
      ),
      buildTable(["Namespace", "ExternalSecret", "Status", "Reason", "Action"], (summary.externalSecrets || []).map((e) => [
        e.namespace,
        el("strong", { class: "mono", text: e.name }),
        el("span", { class: `pill ${e.ready ? "pill-ok" : "pill-err"}`, text: e.ready ? "SecretSynced" : "Error" }),
        e.reason || "—",
        ["apps", "apps-int", "apps-uat", "corp"].includes(e.namespace)
          ? el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Force Sync",
            onclick: async () => {
              try {
                const r = await apiRequest("POST", `/v1/live/externalsecrets/${encodeURIComponent(e.namespace)}/${encodeURIComponent(e.name)}/sync`, {});
                toast(`Triggered live Vault sync on ${r.namespace}/${r.name}`, "ok");
                renderView();
              } catch (err) { toast(err.message, "err"); }
            },
          })
          : el("span", { class: "pill pill-muted", text: "Protected" }),
      ])),
    ));
    const allEvents = (eventsRes && eventsRes.available && Array.isArray(eventsRes.events)) ? eventsRes.events : (summary.warningEvents || []).map((e) => Object.assign({ type: "Warning" }, e));
    const evNsSet = Array.from(new Set(allEvents.map((e) => e.namespace).filter(Boolean))).sort();
    const reasonCounts = {};
    for (const ev of allEvents) {
      const rsn = ev.reason || "Unknown";
      reasonCounts[rsn] = (reasonCounts[rsn] || 0) + Number(ev.count || 1);
    }
    const topReasons = Object.entries(reasonCounts).sort((a, b) => b[1] - a[1]).slice(0, 10);
    let activeReason = "";
    const evTypeSel = el("select", { style: "max-width:140px" },
      el("option", { value: "", text: `All (${allEvents.length})` }),
      el("option", { value: "Warning", text: `Warning (${allEvents.filter((e) => e.type === "Warning").length})` }),
      el("option", { value: "Normal", text: `Normal (${allEvents.filter((e) => e.type !== "Warning").length})` }),
    );
    const evNsSel = el("select", { style: "max-width:170px" },
      el("option", { value: "", text: "All namespaces" }),
      ...evNsSet.map((n) => el("option", { value: n, text: n })),
    );
    const evSearch = el("input", { type: "search", placeholder: "Search object or message…", style: "max-width:210px" });
    const reasonBar = el("div", { class: "filter-pills", style: "margin-bottom:10px" });
    const evSlot = el("div");
    function paintEvents() {
      const tf = evTypeSel.value;
      const nf = evNsSel.value;
      const q = evSearch.value.trim().toLowerCase();
      reasonBar.textContent = "";
      if (topReasons.length) {
        reasonBar.appendChild(el("button", {
          class: `filter-pill${!activeReason ? " active" : ""}`,
          type: "button",
          text: "All Reasons",
          onclick: () => { activeReason = ""; paintEvents(); },
        }));
        for (const [rsn, cnt] of topReasons) {
          reasonBar.appendChild(el("button", {
            class: `filter-pill${activeReason === rsn ? " active" : ""}`,
            type: "button",
            text: `${rsn} (${cnt})`,
            onclick: () => { activeReason = (activeReason === rsn ? "" : rsn); paintEvents(); },
          }));
        }
      }
      const rows = allEvents.filter((e) =>
        (!tf || e.type === tf)
        && (!nf || e.namespace === nf)
        && (!activeReason || (e.reason || "Unknown") === activeReason)
        && (!q || `${e.object || ""} ${e.reason || ""} ${e.message || ""}`.toLowerCase().includes(q)),
      );
      evSlot.textContent = "";
      evSlot.appendChild(rows.length
        ? buildTable(["Type", "Namespace", "Object", "Reason", "Count", "Last Seen", "Message"], rows.slice(0, 80).map((ev) => [
          el("span", { class: `pill ${ev.type === "Warning" ? "pill-warn" : "pill-muted"}`, text: ev.type || "Normal" }),
          ev.namespace || "—",
          el("span", { class: "mono", text: ev.object }),
          ev.reason,
          String(ev.count || 1),
          formatDate(ev.lastTimestamp),
          ev.message,
        ]))
        : el("div", { class: "card-sub", text: "Zero matching Kubernetes events." }));
    }
    evTypeSel.addEventListener("change", paintEvents);
    evNsSel.addEventListener("change", paintEvents);
    evSearch.addEventListener("input", paintEvents);
    paintEvents();
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Live Cluster Events Explorer (${allEvents.length})` }),
          el("div", { class: "card-sub", text: "Newest-first Warning and Normal events across all readable namespaces with reason frequency chips." }),
        ),
        el("div", { class: "page-actions" },
          evTypeSel,
          evNsSel,
          evSearch,
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-live-cluster-events.csv", ["Type", "Namespace", "Object", "Reason", "Count", "LastSeen", "Message"], allEvents.map((e) => [e.type, e.namespace, e.object, e.reason, e.count, e.lastTimestamp, e.message])),
          }),
        ),
      ),
      reasonBar,
      evSlot,
    ));
  } catch (err) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(err));
  }
}

/* ---------- Navigation & Data Bootstrap ---------- */
function renderView() {
  renderSidebar();
  renderScopeSelectors();
  renderTopbarMeta();
  const content = document.getElementById("content");
  content.textContent = "";
  const views = {
    overview: renderOverview,
    "live-cluster": renderLiveCluster,
    "live-iam": renderLiveIam,
    directory: renderDirectory,
    resources: renderResources,
    topology: renderTopology,
    firewalls: renderFirewalls,
    vpn: renderVpn,
    "storage-drains": renderStorageDrains,
    vmware: renderVmwareMigration,
    "org-exit": renderOrgExit,
    snapshots: renderSnapshots,
    peerings: renderPeerings,
    hosts: renderHosts,
    apps: renderAppsMarketplace,
    "config-webhooks": renderConfigWebhooks,
    "dev-studio": renderDevStudio,
    "ai-hub": renderAiHub,
    finops: renderFinops,
    approvals: renderApprovals,
    keys: renderKeys,
    compliance: renderCompliance,
    "security-trust": renderSecurityTrust,
    partner: renderPartnerStudio,
    audit: renderAudit,
    transparency: renderTransparency,
    regions: renderRegions,
    docs: renderDocs,
    recycle: renderRecycleBin,
  };
  (views[state.view] || renderOverview)(content);
}

function syncUrlHash() {
  try {
    if (typeof window === "undefined" || !window.location) return;
    const desired = state.view === "live-cluster" ? `#live-cluster/${state.liveTab || "apps360"}` : `#${state.view}`;
    if (window.location.hash !== desired && window.history && typeof window.history.replaceState === "function") {
      window.history.replaceState(null, "", desired);
    }
  } catch (_) { /* ignore non-browser test harness */ }
}

function applyUrlHash() {
  try {
    if (typeof window === "undefined" || !window.location || !window.location.hash) return false;
    const raw = String(window.location.hash).replace(/^#\/?/, "").trim();
    if (!raw) return false;
    const parts = raw.split("/");
    const v = parts[0];
    if (!/^[a-z0-9-]+$/.test(v)) return false;
    state.view = v;
    if (v === "live-cluster" && parts[1] && /^[a-z0-9-]+$/.test(parts[1])) {
      state.liveTab = parts[1];
    }
    return true;
  } catch (_) {
    return false;
  }
}

function navigate(viewId) {
  state.view = viewId;
  document.getElementById("app-shell").classList.remove("mobile-nav-open");
  syncUrlHash();
  renderView();
}

function toggleTheme() {
  state.theme = state.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = state.theme;
  localStorage.setItem("swirl_console_theme", state.theme);
  renderTopbarMeta();
}

async function refreshCoreData() {
  const [dir, resAll, quota, appr, freeze] = await Promise.all([
    apiGet("/directory").catch(() => ({ organizations: [] })),
    apiGet(`${scopeBase()}/resources?include_deleted=true`).catch(() => ({ items: [] })),
    apiGet(`${scopeBase()}/quotas`).catch(() => null),
    apiGet(`${scopeBase()}/approvals`).catch(() => ({ items: [] })),
    apiGet(`${scopeBase()}/freeze?env=prod`).catch(() => null),
  ]);
  state.directory = dir.organizations || [];
  const all = resAll.items || [];
  state.resources = all.filter((r) => !r.deleted_at);
  state.deletedResources = all.filter((r) => Boolean(r.deleted_at));
  state.quota = quota;
  state.approvals = appr.items || [];
  state.freeze = freeze;
}

function applyRuntimeBrandingToDom(b) {
  const root = document.documentElement;
  const brandTitle = document.querySelector(".brand-title");
  if (b && b.active) {
    if (root && root.style && typeof root.style.setProperty === "function") {
      if (b.primaryColor) root.style.setProperty("--primary", b.primaryColor);
      if (b.accentColor) root.style.setProperty("--accent", b.accentColor);
    }
    if (b.brandName && brandTitle) brandTitle.textContent = b.brandName;
  } else if (root && root.style && typeof root.style.removeProperty === "function") {
    root.style.removeProperty("--primary");
    root.style.removeProperty("--accent");
  }
}

async function boot() {
  document.documentElement.dataset.theme = state.theme;
  document.documentElement.lang = state.lang;
  if (window.location.pathname.includes("/console/docs")) {
    state.view = "docs";
    const sub = window.location.pathname.split("/console/docs/")[1] || "";
    if (sub && sub.includes("/")) state.docsActiveId = sub.replace(/\/+$/, "");
  } else {
    applyUrlHash();
  }
  const [sz, rg, im, me, docsMeta, sshMeta, brandMeta] = await Promise.all([
    apiGet("/sizes").catch(() => ({ sizes: {} })),
    apiGet("/regions").catch(() => ({ regions: {} })),
    apiGet("/images").catch(() => ({ images: {} })),
    apiGet("/me").catch(() => null),
    apiGet("/docs").catch(() => ({ sections: [], articles: [] })),
    apiGet("/me/ssh-keys").catch(() => ({ items: [] })),
    apiGet("/branding").catch(() => ({ active: false })),
  ]);
  applyRuntimeBrandingToDom(brandMeta);
  state.sizes = sz.sizes || {};
  state.regions = rg.regions || {};
  state.images = im.images || {};
  state.me = me;
  state.docsSections = docsMeta.sections || [];
  state.docsArticles = docsMeta.articles || [];
  state.sshKeys = sshMeta.items || [];
  await refreshCoreData();
  connectProjectStream();
  if (state.view === "docs" && state.docsActiveId) {
    await openDocArticle(state.docsActiveId);
    return;
  }
  renderView();
}

/* ---------- Wire Global Chrome Controls ---------- */
document.getElementById("sidebar-toggle").addEventListener("click", () => {
  const shell = document.getElementById("app-shell");
  if (window.innerWidth <= 900) shell.classList.toggle("mobile-nav-open");
  else shell.classList.toggle("sidebar-collapsed");
});
document.getElementById("org-select").addEventListener("change", async (e) => {
  state.org = e.target.value;
  const found = state.directory.find((o) => o.org_id === state.org);
  if (found && found.projects.length && !found.projects.some((p) => p.project_id === state.project)) {
    state.project = found.projects[0].project_id;
  }
  localStorage.setItem("swirl_console_org", state.org);
  localStorage.setItem("swirl_console_project", state.project);
  await refreshCoreData();
  connectProjectStream();
  renderView();
});
document.getElementById("project-select").addEventListener("change", async (e) => {
  state.project = e.target.value;
  localStorage.setItem("swirl_console_project", state.project);
  await refreshCoreData();
  connectProjectStream();
  renderView();
});
document.getElementById("btn-new-proj").addEventListener("click", openNewProjectModal);
document.getElementById("cmd-trigger").addEventListener("click", openCommandPalette);
document.getElementById("mode-pill").addEventListener("click", () => { openConsoleStatusModal(); });
document.getElementById("theme-toggle").addEventListener("click", toggleTheme);
document.getElementById("help-toggle").addEventListener("click", () => openHelpDrawer(state.view));
if (typeof window !== "undefined") {
  window.SwirlConsoleI18n = { registerLocale, t };
  window.addEventListener("hashchange", () => { if (applyUrlHash()) renderView(); });
}
window.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    openCommandPalette();
  } else if (e.key === "Escape") {
    closeModal();
    document.getElementById("drawer-root").textContent = "";
  } else if (!e.metaKey && !e.ctrlKey && !e.altKey && !["INPUT", "TEXTAREA", "SELECT"].includes((document.activeElement && document.activeElement.tagName) || "")) {
    const k = e.key.toLowerCase();
    const now = Date.now();
    if (e.key === "?") {
      e.preventDefault();
      openHelpDrawer(state.view);
    } else if (k === "g") {
      state.gPrefixAt = now;
    } else if (state.gPrefixAt && now - state.gPrefixAt < 1200) {
      state.gPrefixAt = 0;
      const gMap = { o: "overview", l: "live-cluster", i: "live-iam", r: "resources", t: "topology", f: "finops", c: "compliance", d: "docs", a: "apps", s: "security-trust" };
      if (k === "e") { state.devTab = "api-explorer"; navigate("dev-studio"); }
      else if (k === "x") { openLiveIncidentTriageModal(); }
      else if (gMap[k]) navigate(gMap[k]);
    }
  }
});

boot();
