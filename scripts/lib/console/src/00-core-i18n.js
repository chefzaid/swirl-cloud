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
    navBareMetal: "EU Bare-Metal Provisioner",
    bareMetalDesc: "Discover, compare, order or adopt pure dedicated physical servers across 8 sovereign European hosters (OVHcloud, Scaleway, Hetzner, Leaseweb, Ikoula, IONOS, Contabo & Redfish BYO) with zero-touch LUKS/K3s enrollment, burn-in gates & SHA-256 wipe certificates.",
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
  { kind: "mariadb", group: "data", icon: "MD", name: { en: "Managed MariaDB" }, desc: { en: "GPL-2.0 MariaDB 11.8 LTS relational database" } },
  { kind: "kafka", group: "data", icon: "KF", name: { en: "Managed Kafka" }, desc: { en: "Apache-2.0 Kafka 4.4 KRaft event streaming" } },
  { kind: "rabbitmq", group: "data", icon: "RQ", name: { en: "Managed RabbitMQ" }, desc: { en: "MPL-2.0 AMQP messaging broker" } },
  { kind: "nats", group: "data", icon: "NT", name: { en: "Managed NATS" }, desc: { en: "Apache-2.0 JetStream low-latency messaging" } },
  { kind: "opensearch", group: "data", icon: "OS", name: { en: "Managed OpenSearch" }, desc: { en: "Apache-2.0 full-text & vector search cluster" } },
  { kind: "qdrant", group: "data", icon: "QD", name: { en: "Managed Qdrant" }, desc: { en: "Apache-2.0 EU sovereign vector database for AI & RAG" } },
  { kind: "ferretdb", group: "data", icon: "FD", name: { en: "Managed FerretDB" }, desc: { en: "Apache-2.0 MongoDB-compatible document store over CloudNativePG" } },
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
  "live-cluster": {
    en: { title: "Live Cluster Ops (11 Tabs) & Diagnostics Hub", body: "Live Cluster Ops connects directly to in-cluster Kubernetes, Prometheus, Alertmanager, Argo CD, Longhorn, Vault, and GitLab with zero Secret reads.\n\nPress Shift+D anywhere to open the 682-audit Enterprise SRE Diagnostics Hub across 9 domains (Executive, Compute, Storage, Network, Security, Observability, GitOps, Host, Governance), run All-7 or per-domain parallel sweeps, pin favorites, or drive any audit modal hands-free with H/R/A/J/U/C/O/E/V// shortcuts." },
  },
  "live-iam": {
    en: { title: "People & Access (Keycloak IAM & JML)", body: "Manage Keycloak realm users, group memberships, password/TOTP resets, active SSO sessions, and Joiner/Mover/Leaver offboarding directly from the browser. Self-lockout and self-demotion from platform-admins are blocked automatically, and every mutation is logged to audit_events." },
  },
  compliance: {
    en: { title: "Continuous Compliance & NIST OSCAL 1.2.3", body: "Evaluates 32 platform checks continuously via Prometheus across 9 frameworks (NIS2, ISO 27001, DORA, GDPR, CIS, SOC 2, HDS, BSI C5, EU AI Act) and exports verifiable NIST OSCAL 1.2.3 SSP/Assessment packs alongside Vanta/Drata/Copla evidence." },
  },
  apps: {
    en: { title: "Apps, Zero-Dockerfile Detection & Marketplace", body: "Compile <30-line swirl-app.yaml contracts with live EOL checks across 9 supported runtimes, generate Developer-scoped GitLab onboarding MRs, manage ephemeral MR preview namespaces, and browse the 37-module Platform Capability Catalog." },
  },
  "dev-studio": {
    en: { title: "Workspaces, Gateway Edge Rules & Scheduled Jobs", body: "Compile and live-apply PSS-restricted code-server dev workspaces, Traefik edge middlewares, PrometheusRule alerts, and hardened CronJobs with GitLab GitOps MR export." },
  },
  "ai-hub": {
    en: { title: "Sovereign AI Model Hub & EU AI Act Gateway", body: "Browse curated EU-sovereign open-weight models with VRAM sizing and SHA-256 checksums, compile air-gapped vLLM and Kueue GPU training manifests, and test EU AI Act Art. 50 / Annex III gateway rules." },
  },
  partner: {
    en: { title: "MSP Partner Branding & Multi-Cluster Fleet", body: "Enroll remote clusters with per-cluster HMAC-SHA256 heartbeat secrets, monitor zero-PII fleet health, and apply WCAG-validated white-label branding live to both the Cloud Console and Keycloak login theme." },
  },
  baremetal: {
    en: { title: "Sovereign European Bare-Metal Provisioning Fabric", body: "Compare pure dedicated physical servers across OVHcloud, Scaleway, Hetzner (+ Server Auction), Leaseweb, Ikoula, IONOS, Contabo, and Redfish/IPMI BYO racks. Enforce Vault-only credentials, EUR spend guardrails, dual-person order approvals, automated SMART/ECC/KVM burn-in gates, out-of-band BMC/rescue actions, and ISO 27001 / GDPR Art. 17 cryptographic wipe certificates." },
  },
};

function safeStorageGet(key, fallback = "") {
  try {
    const val = localStorage.getItem(key);
    return val === null ? fallback : val;
  } catch (_e) {
    return fallback;
  }
}

function safeStorageSet(key, value) {
  try {
    localStorage.setItem(key, String(value));
  } catch (_e) {
    // Ignore SecurityError / QuotaExceededError in restricted browser profiles
  }
}

const state = {
  lang: "en",
  theme: safeStorageGet("swirl_console_theme", "dark") || "dark",
  view: "overview",
  org: safeStorageGet("swirl_console_org", DEFAULT_ORG) || DEFAULT_ORG,
  project: safeStorageGet("swirl_console_project", DEFAULT_PROJECT) || DEFAULT_PROJECT,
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
  currency: "EUR",
  driverCaps: {},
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

function safeUrlAttr(raw) {
  const s = String(raw || "").trim();
  if (!s) return "#";
  if (s.startsWith("#") || (s.startsWith("/") && !s.startsWith("//"))) return s;
  if (/^(https?:|blob:|mailto:)/i.test(s) && !/[\x00-\x1f\x7f]/.test(s)) return s;
  return "#";
}

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    Object.entries(attrs).forEach(([k, v]) => {
      if (v === null || v === undefined || v === false) return;
      const kl = k.toLowerCase();
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = String(v);
      else if (kl.startsWith("on")) { if (typeof v === "function") node.addEventListener(kl.slice(2), v); }
      else if (k === "dataset" && typeof v === "object") Object.entries(v).forEach(([dk, dv]) => { node.dataset[dk] = String(dv); });
      else if (k === "value") node.value = String(v);
      else if (k === "checked") node.checked = Boolean(v);
      else if (k === "disabled") node.disabled = Boolean(v);
      else if (kl === "href" || kl === "src" || kl === "action" || kl === "formaction") node.setAttribute(k, safeUrlAttr(v));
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
function apiGetOr(path, fallback = null) { return apiGet(path).catch(() => fallback); }
function apiGetLive(path, fallback = {}) { return apiGet(path).catch(() => ({ available: false, ...fallback })); }

function statusPill(val) {
  const s = String(val || "unknown").toLowerCase();
  let cls = "pill-muted";
  if (["running", "active", "allowed", "approved", "succeeded", "ok"].includes(s)) cls = "pill-ok";
  else if (["provisioning", "queued", "pending", "resizing", "rebuilding", "deleting"].includes(s)) cls = "pill-warn pill-pulse";
  else if (["failed", "denied", "rejected", "error", "suspended"].includes(s)) cls = "pill-err";
  else if (["stopped", "deleted", "draining"].includes(s)) cls = "pill-info";
  return el("span", { class: `pill ${cls}`, text: s });
}

function activeCurrency() {
  return state.currency || "EUR";
}

function perMonthLabel() {
  return state.currency && state.currency !== "EUR" ? `${state.currency}/mo` : t("perMonth");
}

function formatEur(n) {
  return `${Number(n || 0).toFixed(2)} ${perMonthLabel()}`;
}

function meter(used, limit) {
  const pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;
  const cls = pct >= 90 ? "err" : pct >= 75 ? "warn" : "ok";
  return el("div", { class: "meter" }, el("div", { class: `meter-fill ${cls}`, style: `width:${pct}%` }));
}

function _appendActionableErrorHint(actions, err, lower, contextPayload) {
  if (lower.includes("dual approval") || lower.includes("approval")) {
    if (contextPayload) {
      actions.appendChild(btnSm(t("submitApprovalBtn"), async () => {
        try { await apiRequest("POST", `${scopeBase()}/approvals`, contextPayload); toast("Submitted to Approval Inbox", "ok"); navigate("approvals"); }
        catch (e2) { toast(e2.message, "err"); }
      }, "btn btn-sm btn-primary"));
    }
    return t("errApprovalHint");
  }
  if (lower.includes("quota") || lower.includes("ceiling")) { actions.appendChild(btnSm(t("openQuotasBtn"), () => navigate("finops"))); return t("errQuotaHint"); }
  if (lower.includes("freeze")) { actions.appendChild(btnSm(t("openFreezesBtn"), () => navigate("approvals"))); return t("errFreezeHint"); }
  if (err.status === 403 || err.status === 401) { actions.appendChild(btnSm(t("navKeys"), () => navigate("keys"))); return t("errAuthHint"); }
  return "";
}

function renderActionableError(err, contextPayload) {
  const msg = String(err.message || err);
  const box = el("div", { class: "callout err" }, el("div", { class: "callout-title", text: t("errBlockedTitle") }), el("div", { text: msg }));
  const actions = actionRow("margin-top:8px");
  const hint = _appendActionableErrorHint(actions, err, msg.toLowerCase(), contextPayload);
  if (hint) box.appendChild(el("div", { class: "field-hint", style: "margin-top:4px", text: hint }));
  if (actions.childNodes.length) box.appendChild(actions);
  return box;
}

function _tableCellText(c) {
  return (c instanceof Node ? (c.textContent || "") : String(c ?? "")).trim();
}

function _compareTableRows(a, b, sortCol, sortDir) {
  const ta = _tableCellText(Array.isArray(a) ? a[sortCol] : a.cells[sortCol]);
  const tb = _tableCellText(Array.isArray(b) ? b[sortCol] : b.cells[sortCol]);
  const na = parseFloat(ta.replace(/[^0-9.-]/g, ""));
  const nb = parseFloat(tb.replace(/[^0-9.-]/g, ""));
  if (!Number.isNaN(na) && !Number.isNaN(nb) && /^[-+]?[0-9]/.test(ta) && /^[-+]?[0-9]/.test(tb)) {
    return (na - nb) * sortDir;
  }
  return ta.localeCompare(tb) * sortDir;
}

function _buildTableRow(rowObj, onRowClick) {
  const cells = Array.isArray(rowObj) ? rowObj : rowObj.cells;
  const raw = Array.isArray(rowObj) ? null : rowObj.raw;
  return el("tr", {
    class: onRowClick && raw ? "clickable" : "",
    onclick: onRowClick && raw ? (ev) => {
      if (ev.target.closest("button, a, input, select")) return;
      onRowClick(raw);
    } : null,
  }, cells.map((c) => el("td", null, c instanceof Node ? c : document.createTextNode(String(c ?? "")))));
}

function _buildSortableHeaderCell(h, idx, sortCol, sortDir, onSort) {
  if (h instanceof Node) return el("th", null, h);
  const isSortable = h && h !== "Actions" && h !== "Action" && h !== "";
  const arrow = sortCol === idx ? (sortDir > 0 ? " ▲" : " ▼") : "";
  return el("th", { class: isSortable ? "sortable" : "", text: `${h}${arrow}`, onclick: isSortable ? () => onSort(idx) : null });
}

function buildTable(headers, rows, { onRowClick } = {}) {
  const wrap = el("div", { class: "table-wrap" });
  let [sortCol, sortDir] = [-1, 1];
  const rawRows = rows.slice();
  const onSort = (idx) => {
    if (sortCol === idx) sortDir = -sortDir;
    else { sortCol = idx; sortDir = 1; }
    renderInner();
  };
  const renderInner = () => {
    wrap.textContent = "";
    const ordered = rawRows.slice();
    if (sortCol >= 0) ordered.sort((a, b) => _compareTableRows(a, b, sortCol, sortDir));
    const thead = el("thead", null, el("tr", null, headers.map((h, idx) => _buildSortableHeaderCell(h, idx, sortCol, sortDir, onSort))));
    wrap.appendChild(el("table", null, thead, el("tbody", null, ordered.map((r) => _buildTableRow(r, onRowClick)))));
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

function spreadsheetSafeCell(v) {
  if (v === null || v === undefined) return "";
  const s = String(v);
  if (typeof v === "number" && Number.isFinite(v)) return s;
  const trimmed = s.replace(/^ +/, "");
  if (/^[=+\-@\t\r\n]/.test(s) || /^[=+\-@\t\r\n]/.test(trimmed)) {
    return `'${s}`;
  }
  return s;
}

function downloadCsv(filename, headers, rows) {
  const esc = (v) => {
    const s = spreadsheetSafeCell(v);
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const lines = [headers.map(esc).join(","), ...rows.map((r) => r.map(esc).join(","))];
  return downloadFile(filename, lines.join("\n") + "\n", "text/csv;charset=utf-8");
}

function _setAutoRefreshInterval(sec) {
  state.autoRefreshSec = sec;
  if (state._autoTimer) { clearInterval(state._autoTimer); state._autoTimer = null; }
  if (sec <= 0) { toast("Auto-refresh disabled", "ok"); return; }
  state._autoTimer = setInterval(() => {
    const modalRoot = document.getElementById("modal-root");
    const modalOpen = modalRoot && modalRoot.childNodes && modalRoot.childNodes.length > 0;
    if (!modalOpen && ["overview", "live-cluster"].includes(state.view)) renderView();
  }, sec * 1000);
  toast(`Wallboard auto-refresh enabled (every ${sec}s)`, "ok");
}

function buildAutoRefreshControl() {
  const sel = el("select", { style: "max-width:130px;font-size:12px", "aria-label": "Auto-refresh interval" },
    ...[0, 15, 30, 60].map((sec) => el("option", { value: String(sec), text: sec === 0 ? "Auto: Off" : `Auto: ${sec}s`, selected: (state.autoRefreshSec || 0) === sec ? "selected" : null })),
  );
  sel.addEventListener("change", () => _setAutoRefreshInterval(Number(sel.value) || 0));
  return sel;
}

function _appendTrendChartSeries(svg, pts, w, h, padX, padY, color, isLight) {
  if (pts.length < 2) {
    svg.appendChild(svgEl("text", { x: w / 2, y: h / 2 + 4, "text-anchor": "middle", fill: "#888", "font-size": 11, text: "Collecting samples…" }));
    return;
  }
  const vals = pts.map((p) => Number(p[1]));
  let [lo, hi] = [Math.min(...vals), Math.max(...vals)];
  if (hi - lo < 0.01) { lo = Math.max(0, lo - 1); hi += 1; }
  const coords = pts.map((p, idx) => [Number((padX + (idx / (pts.length - 1)) * (w - padX * 2)).toFixed(1)), Number(((h - padY) - ((Number(p[1]) - lo) / (hi - lo)) * (h - padY * 2)).toFixed(1))]);
  const linePts = coords.map((c) => `${c[0]},${c[1]}`).join(" ");
  svg.appendChild(svgEl("polygon", { points: `${coords[0][0]},${h - padY} ${linePts} ${coords[coords.length - 1][0]},${h - padY}`, fill: color, "fill-opacity": isLight ? "0.14" : "0.18" }));
  svg.appendChild(svgEl("polyline", { points: linePts, fill: "none", stroke: color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
  svg.appendChild(svgEl("circle", { cx: coords[coords.length - 1][0], cy: coords[coords.length - 1][1], r: 3.5, fill: color }));
}

function renderTrendChartCard(s) {
  const pts = Array.isArray(s.points) ? s.points : [];
  const [color, w, h, padX, padY, isLight] = [s.color || "#6a33a6", 320, 86, 6, 10, state.theme === "light"];
  const gridColor = isLight ? "#e5e0f0" : "#2d293a";
  const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, style: "width:100%;height:86px;display:block", role: "img", "aria-label": `${s.label} trend` });
  for (const frac of [0.25, 0.5, 0.75]) {
    const gy = padY + (h - padY * 2) * frac;
    svg.appendChild(svgEl("line", { x1: padX, y1: gy, x2: w - padX, y2: gy, stroke: gridColor, "stroke-width": 1, "stroke-dasharray": "3 3" }));
  }
  _appendTrendChartSeries(svg, pts, w, h, padX, padY, color, isLight);
  const fmt = (v) => (v === null || v === undefined ? "—" : `${v} ${s.unit || ""}`.trim());
  return el("div", { class: "card", style: "padding:12px 14px;margin-bottom:0" },
    el("div", { style: "display:flex;justify-content:space-between;align-items:baseline;margin-bottom:6px" },
      el("span", { style: "font-size:12px;font-weight:600;color:var(--muted)", text: s.label }),
      el("strong", { class: "mono", style: `font-size:15px;color:${color}`, text: fmt(s.current) }),
    ),
    svg,
    el("div", { class: "mono", style: "display:flex;justify-content:space-between;font-size:11px;color:var(--muted);margin-top:4px" },
      el("span", { text: `Min ${fmt(s.min)}` }), el("span", { text: `Avg ${fmt(s.avg)}` }), el("span", { text: `Max ${fmt(s.max)}` }),
    ),
  );
}

function formatDate(isoStr) {
  if (!isoStr) return "—";
  const s = String(isoStr);
  if (s.length >= 16 && s.includes("T")) return `${s.slice(0, 10)} ${s.slice(11, 16)} UTC`;
  return s;
}

function _appendHighlightedKv(pre, prefix, key, sep, val, { trailingComma = false, singleQuotes = false } = {}) {
  pre.appendChild(document.createTextNode(prefix));
  pre.appendChild(el("span", { class: "tok-key", text: key }));
  pre.appendChild(document.createTextNode(sep));
  const strRe = singleQuotes ? /^["'].*["']$/ : (trailingComma ? /^".*",?$/ : /^".*"$/);
  const boolRe = trailingComma ? /^(true|false|null),?$/ : /^(true|false|null)$/;
  const numRe = trailingComma ? /^-?\d+(\.\d+)?,?$/ : /^-?\d+(\.\d+)?$/;
  if (strRe.test(val)) pre.appendChild(el("span", { class: "tok-str", text: val }));
  else if (boolRe.test(val)) pre.appendChild(el("span", { class: "tok-bool", text: val }));
  else if (numRe.test(val)) pre.appendChild(el("span", { class: "tok-num", text: val }));
  else pre.appendChild(document.createTextNode(val));
}

function _appendHighlightedHclLine(pre, line) {
  const m = line.match(/^(\s*)(resource|data|variable|output|locals|provider|terraform)\b(.*)$/);
  const kv = line.match(/^(\s*)([a-zA-Z0-9_-]+)(\s*=\s*)(.*)$/);
  if (m) {
    pre.appendChild(document.createTextNode(m[1]));
    pre.appendChild(el("span", { class: "tok-kw", text: m[2] }));
    pre.appendChild(document.createTextNode(m[3]));
  } else if (kv) _appendHighlightedKv(pre, kv[1], kv[2], kv[3], kv[4]);
  else pre.appendChild(document.createTextNode(line));
}

function renderCodeBox(text, lang = "yaml") {
  const pre = el("pre", { class: "code-box" });
  const lines = String(text || "").split("\n");
  lines.forEach((line, idx) => {
    const trimmed = line.trimStart();
    if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
      pre.appendChild(el("span", { class: "tok-cmt", text: line }));
    } else if (lang === "json") {
      const m = line.match(/^(\s*)("[^"]+")(\s*:\s*)(.*)$/);
      if (m) _appendHighlightedKv(pre, m[1], m[2], m[3], m[4], { trailingComma: true });
      else pre.appendChild(document.createTextNode(line));
    } else if (lang === "hcl") {
      _appendHighlightedHclLine(pre, line);
    } else {
      const m = line.match(/^(\s*-?\s*)([A-Za-z0-9_./-]+)(:\s*)(.*)$/);
      if (m && line !== "---") _appendHighlightedKv(pre, m[1], m[2], m[3], m[4], { singleQuotes: true });
      else if (line === "---") pre.appendChild(el("span", { class: "tok-kw", text: line }));
      else pre.appendChild(document.createTextNode(line));
    }
    if (idx < lines.length - 1) pre.appendChild(document.createTextNode("\n"));
  });
  return pre;
}

function openConfirmModal(title, message, expectedText, onConfirm) {
  const [errSlot, confirmIn] = [el("div"), el("input", { type: "text", placeholder: expectedText, autofocus: true })];
  const confirmBtn = el("button", {
    class: "btn btn-danger", type: "button", text: t("confirm"), disabled: true,
    onclick: async () => {
      errSlot.textContent = "";
      try { await onConfirm(); closeModal(); }
      catch (e) { errSlot.appendChild(renderActionableError(e)); }
    },
  });
  confirmIn.addEventListener("input", () => { confirmBtn.disabled = confirmIn.value.trim() !== String(expectedText); });
  openModal(title, el("div", null,
    errSlot,
    el("p", { style: "margin-top:0;color:var(--text-soft)", text: message }),
    el("div", { class: "field" }, el("label", { text: `Type "${expectedText}" to confirm` }), confirmIn),
  ), [el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }), confirmBtn]);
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
  baremetal: ["M3 4h18v4H3z", "M3 10h18v4H3z", "M3 16h18v4H3z", "M7 6h.01", "M7 12h.01", "M7 18h.01"],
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


function cellMono(text, strong = false) {
  return el(strong ? "strong" : "span", { class: "mono", text: String(text ?? "—") });
}

function cellMonoSm(text, strong = false) {
  return el(strong ? "strong" : "span", { class: "mono", style: "font-size:11px", text: String(text ?? "—") });
}

function cellPill(text, tone = "info", mono = false) {
  const tn = String(tone || "info");
  const cls = tn.startsWith("pill-") ? tn : `pill-${tn}`;
  return el("span", { class: `pill ${cls}${mono ? " mono" : ""}`, text: String(text ?? "") });
}

function btn(text, onclick, cls = "btn") {
  return el("button", { class: cls, type: "button", text, onclick });
}

function btnSm(text, onclick, cls = "btn btn-sm") {
  return btn(text, onclick, cls);
}

function callout(text, tone = "info", style = "") {
  const attrs = { class: `callout ${tone}`, text: String(text ?? "") };
  if (style) attrs.style = style;
  return el("div", attrs);
}

function cardHeader(title, sub, ...actions) {
  const left = sub !== undefined && sub !== null
    ? el("div", null, el("h3", { class: "card-title", text: title }), el("div", { class: "card-sub", text: sub }))
    : el("h3", { class: "card-title", text: title });
  return el("div", { class: "card-header" }, left, ...actions);
}

function formField(label, ...children) {
  return el("div", { class: "field" }, el("label", { text: label }), ...children);
}

function fieldStyled(style, label, ...children) {
  return el("div", { class: "field", style }, el("label", { text: label }), ...children);
}

function fieldEnd(...children) {
  return el("div", { class: "field", style: "justify-content:flex-end" }, ...children);
}

function kpiGrid(...cards) {
  return el("div", { class: "kpi-grid" }, ...cards);
}

function kpiRow(...cards) {
  return el("div", { class: "kpi-grid", style: "margin-bottom:12px" }, ...cards);
}

function kpiGridStyled(style, ...cards) {
  return el("div", { class: "kpi-grid", style }, ...cards);
}

function miniHeader(style, ...children) {
  const attrs = { class: "card-header" };
  if (style) attrs.style = style;
  return el("div", attrs, ...children);
}

function pageActions(...items) {
  return el("div", { class: "page-actions" }, ...items);
}

function actionRow(style, ...items) {
  return el("div", { class: "page-actions", style }, ...items);
}

function filterPills(style = "", ...items) {
  const attrs = { class: "filter-pills" };
  if (style) attrs.style = style;
  return el("div", attrs, ...items);
}

function filterPill(label, active, onclick) {
  return el("button", { class: `filter-pill${active ? " active" : ""}`, type: "button", text: String(label ?? ""), onclick });
}

function emptyState(text) {
  return el("div", { class: "empty-state", text: String(text ?? "") });
}

function emptyBox(title, desc, action = null) {
  return el("div", { class: "empty-state" },
    el("div", { class: "empty-title", text: String(title ?? "") }),
    el("div", { class: "empty-desc", text: String(desc ?? "") }),
    action,
  );
}

function toolbarRow(style = "", ...children) {
  const attrs = { class: "toolbar" };
  if (style) attrs.style = style;
  return el("div", attrs, ...children);
}

function cardSub(text = "", style = "") {
  const attrs = { class: "card-sub", text: String(text ?? "") };
  if (style) attrs.style = style;
  return el("div", attrs);
}

function subSpan(text = "", style = "") {
  const attrs = { class: "card-sub", text: String(text ?? "") };
  if (style) attrs.style = style;
  return el("span", attrs);
}

function errCallout(text = "") {
  return el("div", { class: "err-callout", text: String(text ?? "") });
}

function cardTitle(text = "") {
  return el("h3", { class: "card-title", text: String(text ?? "") });
}

function checkRowBox(style = "", ...children) {
  const attrs = { class: "check-row" };
  if (style) attrs.style = style;
  return el("div", attrs, ...children);
}

function cardBox(...children) {
  return el("div", { class: "card" }, ...children);
}

function detailsCard(title, subtitle, rightEl, opts, ...children) {
  const attrs = { class: "card" };
  if (opts && opts.style) attrs.style = opts.style;
  if (opts && opts.open) attrs.open = "open";
  return el("details", attrs,
    el("summary", { class: "card-header", style: "cursor:pointer;list-style:none" },
      divBox(cardTitle(title), subtitle ? cardSub(subtitle) : null),
      rightEl || null,
    ),
    ...children,
  );
}

function formRow(...children) {
  return el("div", { class: "form-row" }, ...children);
}

function optEl(value, text) {
  return el("option", { value: String(value), text: String(text ?? value) });
}

function codeBox(text = "", style = "") {
  const attrs = { class: "code-box", text: String(text ?? "") };
  if (style) attrs.style = style;
  return el("pre", attrs);
}

function codeHdr(label, action, style = "") {
  const attrs = { class: "code-header" };
  if (style) attrs.style = style;
  return el("div", attrs, typeof label === "string" ? cellStrong(label) : label, action);
}

function kpiCard(label, value, meta, extra = null, valStyle = "") {
  const valAttrs = { class: "kpi-value" };
  if (valStyle) valAttrs.style = valStyle;
  if (!Array.isArray(value)) valAttrs.text = String(value ?? "—");
  return el("div", { class: "kpi-card" },
    el("div", { class: "kpi-label", text: String(label ?? "") }),
    Array.isArray(value) ? el("div", valAttrs, ...value) : el("div", valAttrs),
    meta != null && String(meta) !== "" ? el("div", { class: "kpi-meta", text: String(meta) }) : null,
    extra || null,
  );
}

function cellStrong(text) {
  return el("strong", { text: String(text ?? "") });
}

function cellMonoMd(text, strong = false) {
  return el(strong ? "strong" : "span", { class: "mono", style: "font-size:12px", text: String(text ?? "—") });
}

function monoSpan(text = "", style = "") {
  const attrs = { class: "mono", text: String(text ?? "") };
  if (style) attrs.style = style;
  return el("span", attrs);
}

function monoDiv(text = "", style = "") {
  const attrs = { class: "mono", text: String(text ?? "") };
  if (style) attrs.style = style;
  return el("div", attrs);
}

function checkRow(input, label, style = "") {
  const attrs = { class: "check-row" };
  if (style) attrs.style = style;
  const lbl = typeof label === "string" ? el("span", { text: label }) : label;
  return el("label", attrs, input, lbl);
}

function cellPillMono(text) {
  return el("span", { class: "pill pill-muted mono", text: String(text ?? "") });
}

function cardMb(...children) {
  return el("div", { class: "card", style: "margin-bottom:14px" }, ...children);
}

function cardMt(...children) {
  return el("div", { class: "card", style: "margin-top:14px" }, ...children);
}

function cardStyled(style, ...children) {
  return el("div", { class: "card", style }, ...children);
}

function loadingCard() {
  return el("div", { class: "card", text: t("loading") });
}

function grid2(...children) {
  return el("div", { class: "grid-2" }, ...children);
}

function grid3(...children) {
  return el("div", { class: "grid-3" }, ...children);
}

function grid3Styled(style, ...children) {
  return el("div", { class: "grid-3", style }, ...children);
}

function choiceTitle(...children) {
  return el("div", { class: "choice-title" }, ...children);
}

function choiceDesc(text = "", style = "") {
  const attrs = { class: "choice-desc", text: String(text ?? "") };
  if (style) attrs.style = style;
  return el("div", attrs);
}

function textInput(placeholder = "", value = "", extra = null) {
  const attrs = { type: "text" };
  if (placeholder) attrs.placeholder = placeholder;
  if (value !== "" && value !== undefined && value !== null) attrs.value = value;
  return el("input", extra ? Object.assign(attrs, extra) : attrs);
}

function checkInput(checked = false) {
  return checked ? el("input", { type: "checkbox", checked: true }) : el("input", { type: "checkbox" });
}

function subHeading(text, style = "margin:0 0 6px") {
  return el("h4", { style, text: String(text ?? "") });
}

function numInput(value = "", extra = null) {
  const attrs = { type: "number" };
  if (value !== "" && value !== undefined && value !== null) attrs.value = String(value);
  return el("input", extra ? Object.assign(attrs, extra) : attrs);
}

function selBox(...children) {
  return el("select", null, ...children);
}

function spanText(text = "", style = "") {
  const attrs = { text: String(text ?? "") };
  if (style) attrs.style = style;
  return el("span", attrs);
}

function divText(text = "", style = "") {
  const attrs = { text: String(text ?? "") };
  if (style) attrs.style = style;
  return el("div", attrs);
}

function divStyled(style, ...children) {
  return el("div", { style }, ...children);
}

function extLink(href, text, cls = "") {
  const attrs = { href, target: "_blank", rel: "noopener noreferrer", text: String(text ?? "") };
  if (cls) attrs.class = cls;
  return el("a", attrs);
}

function searchInput(placeholder = "", style = "") {
  const attrs = { type: "search" };
  if (placeholder) attrs.placeholder = placeholder;
  if (style) attrs.style = style;
  return el("input", attrs);
}

function divBox(...children) {
  return el("div", null, ...children);
}

function selStyled(style, ...children) {
  return el("select", { style }, ...children);
}

function textArea(placeholder = "", extra = null) {
  const attrs = {};
  if (placeholder) attrs.placeholder = placeholder;
  return el("textarea", extra ? Object.assign(attrs, extra) : attrs);
}

async function openAsyncAuditModal(title, loadingMsg, url, renderFn) {
  const mSlot = cardSub(loadingMsg);
  openModal(title, mSlot, [btn(t("close"), closeModal)]);
  try {
    const res = await apiGet(url);
    mSlot.textContent = "";
    renderFn(mSlot, res);
  } catch (e) {
    mSlot.textContent = "";
    mSlot.appendChild(renderActionableError(e));
  }
}
