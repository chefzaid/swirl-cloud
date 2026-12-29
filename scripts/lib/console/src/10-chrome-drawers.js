/* ---------- Modal & Drawer Helpers ---------- */
function closeModal() {
  if (typeof state._modalCleanup === "function") {
    const fn = state._modalCleanup;
    state._modalCleanup = null;
    try { fn(); } catch (_e) {}
  }
  document.getElementById("modal-root").textContent = "";
}

function openModal(title, bodyNode, footerButtons, onClose) {
  closeModal();
  state._modalCleanup = typeof onClose === "function" ? onClose : null;
  const root = document.getElementById("modal-root");
  root.textContent = "";
  const modal = el("div", { class: "modal", role: "dialog", "aria-modal": "true", onclick: (e) => e.stopPropagation() },
    el("div", { class: "modal-header" },
      el("strong", { class: "modal-title", text: title }),
      el("button", { class: "btn btn-ghost btn-sm", type: "button", text: t("close"), onclick: closeModal }),
    ),
    el("div", { class: "modal-body" }, bodyNode),
    footerButtons && footerButtons.length ? el("div", { class: "modal-footer" }, footerButtons) : null,
  );
  root.appendChild(el("div", { class: "backdrop center", onclick: closeModal }, modal));
}

const HELP_TOPIC_DOC_MAP = {
  overview: "using/cloud-console",
  "live-cluster": "using/cloud-console",
  "live-iam": "using/console-iam-secrets-and-apps",
  "config-webhooks": "using/console-iam-secrets-and-apps",
  apps: "using/console-iam-secrets-and-apps",
  "dev-studio": "using/console-iam-secrets-and-apps",
  "ai-hub": "using/console-iam-secrets-and-apps",
  finops: "using/console-finops-compliance-and-iaas",
  compliance: "using/console-finops-compliance-and-iaas",
  "security-trust": "using/console-finops-compliance-and-iaas",
  partner: "using/console-finops-compliance-and-iaas",
  resources: "using/console-finops-compliance-and-iaas",
  topology: "using/console-finops-compliance-and-iaas",
  firewalls: "using/console-finops-compliance-and-iaas",
  vpn: "using/console-finops-compliance-and-iaas",
  "storage-drains": "using/console-finops-compliance-and-iaas",
  pitr: "using/console-finops-compliance-and-iaas",
  vmware: "using/console-finops-compliance-and-iaas",
  "org-exit": "using/console-finops-compliance-and-iaas",
  approvals: "using/cloud-console",
  transparency: "using/console-finops-compliance-and-iaas",
};

function openHelpDrawer(topicKey) {
  const topic = HELP_TOPICS[topicKey] || HELP_TOPICS.overview;
  const entry = loc(topic);
  const linkedDoc = HELP_TOPIC_DOC_MAP[topicKey] || "using/cloud-console";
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
      text: "Open Full Guide in Help Center →",
      onclick: () => { root.textContent = ""; openDocArticle(linkedDoc); },
    }),
    el("div", { class: "nav-group-label", text: "Keyboard Shortcuts" }),
    el("div", { class: "card-sub", style: "margin-bottom:12px", text: "Ctrl/Cmd+K: Command Palette · Shift+D: Diagnostics Hub · Shift+K: Shortcuts · ?: Contextual Help · G then O/L/I/F/C/S/E/X: Jump views · Esc: Close" }),
    el("div", { class: "nav-group-label", text: "All Guide Topics" }),
    el("div", { class: "cmd-list" }, Object.keys(HELP_TOPICS).map((k) =>
      el("button", {
        class: "cmd-item",
        type: "button",
        onclick: () => openHelpDrawer(k),
      }, el("span", { text: loc(HELP_TOPICS[k]).title }), cellMono(k))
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
    { label: "Pod DNS Policy & CoreDNS Cache Efficiency Audit", key: "dns-audit", run: () => openDnsAuditModal() },
    { label: "Application ConfigMap Usage & Orphan Detector", key: "cm-usage", run: () => openConfigMapUsageModal() },
    { label: "Bare-Metal Linux RAM & Page-Cache Breakdown", key: "ram-breakdown", run: () => openHostMemBreakdownModal() },
    { label: "Argo CD GitOps Governance (Auto-Sync / Prune / SelfHeal)", key: "argo-gov", run: () => openArgoGovModal() },
    { label: "Platform Capabilities Directory (OpenAPI & MCP)", key: "capabilities-dir", run: () => openCapabilitiesDirModal() },
    { label: "Namespace Pod Security Standards (PSS) Label Audit", key: "pss-labels", run: () => openPssLabelsModal() },
    { label: "Alertmanager Silence Hygiene & Expiry Radar", key: "silences-audit", run: () => openSilencesAuditModal() },
    { label: "Deployment Rollout Strategy & Zero-Downtime Audit", key: "deploy-strategies", run: () => openDeployStrategiesModal() },
    { label: "CronJob Execution Duration & Deadline Guard Profiler", key: "cj-durations", run: () => openCronJobDurationsModal() },
    { label: "Executive SLA & 99.9% Monthly Error-Budget Dashboard", key: "slo-summary", run: () => openSloSummaryModal() },
    { label: "Workload Uptime Stability Leaderboard (0-100)", key: "wl-stability", run: () => openWorkloadStabilityModal() },
    { label: "Bare-Metal Filesystems Space & Inode Exhaustion Audit", key: "host-fs", run: () => openHostFilesystemsModal() },
    { label: "Cert-Manager Certificate Issuers & Renewal Runway", key: "cert-issuers", run: () => openCertIssuersModal() },
    { label: "Prometheus Alerting Rule Coverage by Operational Domain", key: "alert-cov", run: () => openAlertCoverageModal() },
    { label: "End-to-End Observability Pipeline Health Matrix", key: "obs-cov", run: () => openObsCoverageModal() },
    { label: "Pod InitContainer Startup Bottleneck Profiler", key: "init-containers", run: () => openInitContainersModal() },
    { label: "Bare-Metal Host NIC Link Speed & Mbps Matrix", key: "host-nics", run: () => openHostNicsModal() },
    { label: "Argo CD Shadow-IT / Unmanaged Workloads Detector", key: "argo-unmanaged", run: () => openArgoUnmanagedModal() },
    { label: "Vault Engine Leases, Tokens & Barrier Telemetry", key: "vault-telemetry", run: () => openVaultMountsModal() },
    { label: "Multi-Container Pod Sidecar Overhead Analyzer", key: "sidecars", run: () => openSidecarOverheadModal() },
    { label: "Prometheus Auto-Discovery Scrape Annotations Audit", key: "scrape-ann", run: () => openScrapeAnnotationsModal() },
    { label: "Cluster CPU & RAM Overcommit Ratio Auditor", key: "overcommit", run: () => openOvercommitModal() },
    { label: "Workload Graceful Shutdown & PreStop Hook Audit", key: "shutdown-safety", run: () => openShutdownSafetyModal() },
    { label: "GitLab Repository Visibility & Privacy Hygiene", key: "gl-hygiene", run: () => openGitLabHygieneModal() },
    { label: "Issue Live Platform Readiness Certificate (SHA-256 · 400 APIs)", key: "platform-cert", run: () => openPlatformCertModal() },
    { label: "Deep Kubernetes Node Conditions, Taints & Allocatable Inspector", key: "nodes-detail", run: () => openNodesDetailModal() },
    { label: "Container Image Tag Immutability & Floating Tag Audit", key: "image-tags", run: () => openImageTagsModal() },
    { label: "Alertmanager 24h Notification Delivery Reliability Profiler", key: "alerts-delivery", run: () => openAlertsDeliveryModal() },
    { label: "Workload High-Availability (HA) & Anti-Affinity Posture Audit", key: "ha-posture", run: () => openHaPostureModal() },
    { label: "Pod EmptyDir SizeLimit & RAM-Tmpfs Risk Audit", key: "emptydir-audit", run: () => openEmptyDirAuditModal() },
    { label: "24h Traefik 401/403 Auth Denial & 429 Rate-Limit Radar", key: "rate-limits", run: () => openRateLimitsRadarModal() },
    { label: "Zero-Secret Env Hygiene & Secret-in-Literal Leak Scanner", key: "env-hygiene", run: () => openEnvHygieneModal() },
    { label: "Prometheus TSDB 1h Series Churn & Symbol Table Profiler", key: "prom-churn", run: () => openPromChurnModal() },
    { label: "Bare-Metal NTP Clock Sync & Uptime Verification", key: "time-sync", run: () => openHostTimeSyncModal() },
    { label: "Executive Platform Pulse (Live Green/Attention Check)", key: "exec-pulse", run: () => openExecPulseModal() },
    { label: "Container Ports & HostPort Bypass Inventory", key: "container-ports", run: () => openContainerPortsModal() },
    { label: "Workload Standard Label & Ownership Hygiene Audit", key: "workload-labels", run: () => openWorkloadLabelsModal() },
    { label: "Bare-Metal Linux CPU Mode Breakdown (User/Sys/IOWait/Steal)", key: "cpu-breakdown", run: () => openHostCpuBreakdownModal() },
    { label: "Container CPU/RAM Limit-to-Request Burst Ratio Audit (>=4x)", key: "burst-ratios", run: () => openBurstRatiosModal() },
    { label: "Platform Audit Ledger Velocity & Top Actions (24h/7d/30d)", key: "audit-velocity", run: () => openAuditVelocityModal() },
    { label: "PodDisruptionBudget (PDB) Node Drain Safety Simulator", key: "pdb-safety", run: () => openPdbSafetyModal() },
    { label: "Longhorn Volume Attachment & Backup Freshness Auditor", key: "storage-attachments", run: () => openStorageAttachmentsModal() },
    { label: "Prometheus Rule Group Evaluation Latency Profiler", key: "prom-rule-latency", run: () => openPromRuleLatencyModal() },
    { label: "Ingress TLS Termination & Traefik Middleware Posture", key: "tls-posture", run: () => openTlsPostureModal() },
    { label: "Container Restart & Crash-Loop Velocity Watchdog (1h/24h)", key: "restart-velocity", run: () => openRestartVelocityModal() },
    { label: "Interactive Categorized SRE Diagnostics Hub (Search All Live Audits)", key: "diagnostics-hub", run: () => openDiagnosticsHubModal() },
    { label: "CoreDNS Live QPS, SERVFAIL/NXDOMAIN & p99 Latency", key: "coredns-health", run: () => openCoreDnsHealthModal() },
    { label: "CronJob Schedule Collisions & Concurrency Policy Audit", key: "cronjob-collisions", run: () => openCronJobCollisionsModal() },
    { label: "Container ReadOnlyRootFS, Non-Root & Seccomp Posture", key: "readonly-rootfs", run: () => openReadOnlyRootfsModal() },
    { label: "Bare-Metal Disk I/O Throughput, Util % & Queue Depth", key: "disk-io", run: () => openHostDiskIoModal() },
    { label: "Workload StartupProbe & Aggressive Liveness Grace Audit", key: "startup-probes", run: () => openStartupProbesModal() },
    { label: "Multi-Replica Topology Spread & PodAntiAffinity Audit", key: "topology-spread", run: () => openTopologySpreadModal() },
    { label: "Alertmanager Mute Time Intervals & Inhibit Rules Audit", key: "mute-intervals", run: () => openAlertMuteIntervalsModal() },
    { label: "Cluster Namespace Lifecycle & Terminating Hang Audit", key: "namespaces-health", run: () => openNamespacesHealthModal() },
    { label: "Bare-Metal Linux TCP Socket States & Retransmit Profiler", key: "tcp-states", run: () => openHostTcpStatesModal() },
    { label: "8-Domain Swirl Cloud Platform Executive Scorecard", key: "platform-scorecard", run: () => openPlatformScorecardModal() },
    { label: "Unbounded Containers Audit (Missing CPU/RAM Requests or Memory Limits)", key: "unbounded-containers", run: () => openUnboundedContainersModal() },
    { label: "Longhorn Snapshot Tree Depth & Overhead Auditor", key: "storage-snapshots", run: () => openStorageSnapshotsModal() },
    { label: "Ingress Host/Path Conflict & IngressClass Auditor", key: "ingress-conflicts", run: () => openIngressConflictsModal() },
    { label: "Prometheus Slow Exporters & Scrape Duration Profiler", key: "prom-scrape-latency", run: () => openPromScrapeLatencyModal() },
    { label: "Bare-Metal Memory Pressure, Swap & Dirty-Page Writeback Profiler", key: "host-mem-pressure", run: () => openHostMemoryPressureModal() },
    { label: "Historical Stale ReplicaSets & Etcd Revision Debt Audit", key: "replicaset-debt", run: () => openReplicaSetDebtModal() },
    { label: "Kubernetes Job Failures & Missing TTL Cleanup Audit", key: "job-hygiene", run: () => openJobHygieneModal() },
    { label: "Service Selectors, Headless & Zero-Ready Endpoints Audit", key: "service-selectors", run: () => openServiceSelectorsModal() },
    { label: "Alertmanager Engine Config-Reload & Active Alerts Health", key: "am-engine-health", run: () => openAlertmanagerHealthModal() },
    { label: "Bare-Metal Linux Failed Systemd Units & Per-Core Load", key: "host-systemd", run: () => openHostSystemdModal() },
    { label: "Pod PriorityClasses & Preemption Protection Audit", key: "priority-audit", run: () => openPriorityAuditModal() },
    { label: "Namespace LimitRange Default CPU/RAM Guardrail Audit", key: "limitranges-audit", run: () => openLimitRangesAuditModal() },
    { label: "Vault ExternalSecret Sync Freshness & RefreshInterval Audit", key: "es-freshness", run: () => openEsFreshnessModal() },
    { label: "Container OOMKill & Memory Limit Headroom Radar (Top 20)", key: "oom-radar", run: () => openOomRadarModal() },
    { label: "Bare-Metal Kernel Entropy, Context Switches, Forks & Procs", key: "kernel-activity", run: () => openHostKernelActivityModal() },
    { label: "Workload Image Version Skew & Half-Rolled Drift Detector", key: "image-skew", run: () => openImageSkewModal() },
    { label: "PersistentVolumeClaim Bound/Pending Health & Claimed GiB", key: "pvc-health", run: () => openPvcHealthModal() },
    { label: "Traefik Edge P50/P95/P99 Latency & Slowest Backends", key: "edge-latency", run: () => openEdgeLatencyModal() },
    { label: "Prometheus Alerting & Recording Rules Health Audit", key: "prom-rules-health", run: () => openPromRulesHealthModal() },
    { label: "Bare-Metal Hardware Thermal Sensors & File-Descriptor Headroom", key: "thermals-fds", run: () => openHostThermalsFdsModal() },
    { label: "Top 20 Pods by Cluster Allocatable CPU/RAM Share (Noisy Neighbors)", key: "node-share", run: () => openNodeShareModal() },
    { label: "Pod Hostname Pins, NodeSelectors & Custom Tolerations Audit", key: "scheduling-pins", run: () => openSchedulingPinsModal() },
    { label: "Prometheus TSDB WAL Corruption & Compaction Health Profiler", key: "prom-wal-health", run: () => openPromWalHealthModal() },
    { label: "Zero-Trust NetworkPolicy Ingress/Egress Namespace Matrix", key: "netpol-matrix", run: () => openNetpolMatrixModal() },
    { label: "GitLab CI Pipeline Concurrency, Queue Depth & Pass-Rate", key: "gitlab-ci-queue", run: () => openGitLabCiQueueModal() },
    { label: "CIS 5.2 HostNamespace Sharing & Privileged Pod Audit", key: "host-namespaces", run: () => openHostNamespacesModal() },
    { label: "Pod Evictions, Failed Pods & QoS Class Breakdown", key: "evictions", run: () => openEvictionsModal() },
    { label: "Traefik Entrypoint Throughput & Open Connections", key: "traefik-entrypoints", run: () => openTraefikEntrypointsModal() },
    { label: "Prometheus Exporter Availability Matrix by Job (Up/Down)", key: "prom-jobs-up", run: () => openPromJobsUpModal() },
    { label: "Bare-Metal Softnet Drops, ARP Cache & Sockets Profiler", key: "host-net-stack", run: () => openHostNetStackModal() },
    { label: "Zero-Secret ImagePullSecrets Inventory Audit", key: "pull-secrets", run: () => openPullSecretsModal() },
    { label: "Cluster DaemonSet Node Coverage & Readiness Audit", key: "daemonsets-audit", run: () => openDaemonSetsAuditModal() },
    { label: "StatefulSet PVC Retention Policy & Readiness Audit", key: "statefulsets-audit", run: () => openStatefulSetsAuditModal() },
    { label: "Prometheus Server Go Runtime, Goroutines & RSS Health", key: "prom-runtime", run: () => openPromRuntimeModal() },
    { label: "Bare-Metal Read-Only Filesystem Remount & Device Error Guard", key: "host-ro-mounts", run: () => openHostRoMountsModal() },
    { label: "Stuck Terminating & Pending Unschedulable Pods Detector", key: "terminating-pods", run: () => openTerminatingPodsModal() },
    { label: "Ingress PathType & Named vs Numeric Port Hygiene Audit", key: "ingress-ports", run: () => openIngressPortsModal() },
    { label: "Longhorn Off-Site Backup 26h RPO Freshness Watchdog", key: "backup-rpo", run: () => openBackupRpoModal() },
    { label: "Prometheus Rule Group Evaluation Interval Budget Profiler", key: "prom-rule-groups", run: () => openPromRuleGroupsModal() },
    { label: "Bare-Metal Linux 7-Day Kernel OOM-Killer & Slab Watchdog", key: "host-oom-watchdog", run: () => openHostOomWatchdogModal() },
    { label: "Live ContainerStatuses Triage (Running/Waiting/Terminated)", key: "container-states", run: () => openContainerStatesModal() },
    { label: "Argo CD Application Sync-Policies & Drift Audit", key: "argocd-sync-policies", run: () => openArgoSyncPoliciesModal() },
    { label: "Service SessionAffinity, TrafficPolicy & Dual-Stack Audit", key: "service-affinity", run: () => openServiceAffinityModal() },
    { label: "Alertmanager Server RSS, Goroutines & Cluster Telemetry", key: "am-resources", run: () => openAmResourcesModal() },
    { label: "Bare-Metal CPU Frequency Scaling & Hardware Throttle Watchdog", key: "host-cpu-freq", run: () => openHostCpuFreqModal() },
    { label: "Warning Event Forensics (ImagePull, Scheduling, Mount, Probe Failures)", key: "pull-errors", run: () => openPullErrorsModal() },
    { label: "Cluster Deployments Availability, Paused & Partial Rollout Audit", key: "deployments-health", run: () => openDeploymentsHealthModal() },
    { label: "Longhorn Off-Site Backup Objects Inventory (Completed vs Failed)", key: "backups-inventory", run: () => openBackupsInventoryModal() },
    { label: "Prometheus 24h Query Volume, HTTP 5xx & TSDB Retention Days", key: "prom-query-errors", run: () => openPromQueryErrorsModal() },
    { label: "Bare-Metal Kernel Clocksource (TSC/HPET), Kernel & OS Identity", key: "host-clocksource", run: () => openHostClocksourceModal() },
    { label: "FinOps Top 20 CPU Utilization vs Requests Profiler", key: "cpu-utilization", run: () => openCpuUtilizationModal() },
    { label: "Per-Pod 24h Network Errors & Packet Drops Watchdog", key: "pod-net-errors", run: () => openPodNetErrorsModal() },
    { label: "K3s Control-Plane Overhead (API RSS, Goroutines, Etcd Objects)", key: "k3s-overhead", run: () => openK3sOverheadModal() },
    { label: "Per-Namespace Network Topology Density (Pods/Svcs/Ing/NetPol)", key: "ns-topology", run: () => openNsTopologyModal() },
    { label: "Bare-Metal Physical Disk Headroom & 30d Exhaustion Forecast", key: "disk-headroom", run: () => openHostDiskHeadroomModal() },
    { label: "FinOps Top 20 Memory Working-Set vs Requests Profiler", key: "mem-utilization", run: () => openMemUtilizationModal() },
    { label: "CSI VolumeSnapshot Restore-Point Inventory", key: "volume-snapshots", run: () => openVolumeSnapshotsModal() },
    { label: "ResourceQuota Used/Hard Saturation Watchdog (>=80%)", key: "quotas-saturation", run: () => openQuotasSaturationModal() },
    { label: "Alertmanager 24h Notification Delivery P95 Latency SLA", key: "alert-notify-latency", run: () => openAlertNotifyLatencyModal() },
    { label: "SHA-256 Swirl Cloud Enterprise Platform Manifest (300 MCP)", key: "platform-manifest", run: () => openPlatformManifestModal() },
    { label: "Container Root UID=0 vs Non-Root Security Audit", key: "uid-audit", run: () => openUidAuditModal() },
    { label: "Workload Probe Timeout (<=1s) Flap-Risk Audit", key: "probe-timeouts", run: () => openProbeTimeoutsModal() },
    { label: "Longhorn Volume Engine Image Version Consistency Audit", key: "storage-engines", run: () => openStorageEnginesModal() },
    { label: "Prometheus Top 15 Highest-Cardinality Metric Families", key: "prom-metric-families", run: () => openPromMetricFamiliesModal() },
    { label: "Bare-Metal Conntrack Saturation, IPv4 PPS & UDP Sockets", key: "host-ephemeral-ports", run: () => openHostEphemeralPortsModal() },
    { label: "Container ImagePullPolicy Cache-Friendliness Matrix", key: "pull-policy-summary", run: () => openPullPolicySummaryModal() },
    { label: "Ingress Wildcard Hostname & Catch-All Hygiene Audit", key: "wildcard-hosts", run: () => openWildcardHostsModal() },
    { label: "Prometheus Scrape Pool Sizes & Discovery Matrix", key: "prom-scrape-pools", run: () => openPromScrapePoolsModal() },
    { label: "Bare-Metal Virtual Memory Commit Ratio & MemAvailable", key: "host-commit-ratio", run: () => openHostCommitRatioModal() },
    { label: "Swirl Cloud 500-OpenAPI / 310-MCP Enterprise Readiness Seal", key: "platform-seal-500", run: () => openPlatformSeal500Modal() },
    { label: "Kubernetes Controller Workqueue Depth & Retry-Storm Profiler", key: "workqueues", run: () => openWorkqueuesModal() },
    { label: "Container Seccomp Profile Compliance Matrix (RuntimeDefault)", key: "seccomp-audit", run: () => openSeccompAuditModal() },
    { label: "CronJob Last-Success Freshness & Stale-Cron Watchdog", key: "cronjob-freshness", run: () => openCronJobFreshnessModal() },
    { label: "Traefik 24h HTTP Status Mix (2xx/3xx/4xx/5xx) & Availability", key: "routing-status-mix", run: () => openRoutingStatusMixModal() },
    { label: "Bare-Metal Linux Swap Thrashing & Page-In/Page-Out Watchdog", key: "host-swap-activity", run: () => openHostSwapActivityModal() },
    { label: "Container Ephemeral Storage Requests & Limits Audit", key: "ephemeral-limits", run: () => openEphemeralLimitsModal() },
    { label: "Pod ServiceAccount Token AutoMount=false Hardening Audit", key: "automount-sa", run: () => openAutomountSaModal() },
    { label: "Deployment RollingUpdate MaxSurge/MaxUnavailable Safety Audit", key: "rollout-params", run: () => openRolloutParamsModal() },
    { label: "Alertmanager Active Silences & 24h Un-Mute Forecast", key: "silences-forecast", run: () => openSilencesForecastModal() },
    { label: "Bare-Metal Linux CPU IRQ/SoftIRQ Vector Profiler", key: "host-interrupts", run: () => openHostInterruptsModal() },
    { label: "Workload Lifecycle Hooks (preStop/postStart) & Grace Audit", key: "lifecycle-hooks", run: () => openLifecycleHooksModal() },
    { label: "Pod Custom /etc/hosts HostAliases & DNSPolicy Audit", key: "host-aliases", run: () => openHostAliasesModal() },
    { label: "Longhorn Volume Encryption-at-Rest & DataLocality Audit", key: "storage-security", run: () => openStorageSecurityModal() },
    { label: "FinOps Top 20 CPU-Throttled Containers (5m CFS %)", key: "cpu-throttling-top", run: () => openCpuThrottlingTopModal() },
    { label: "Bare-Metal Physical Disk Read/Write Await Latency (ms)", key: "host-disk-latency", run: () => openHostDiskLatencyModal() },
    { label: "Pod Affinity, Anti-Affinity & NodeAffinity Constraint Audit", key: "node-affinity", run: () => openNodeAffinityModal() },
    { label: "Ingress Traefik Middleware, Auth & Cert-Issuer Annotations Audit", key: "ingress-annotations", run: () => openIngressAnnotationsModal() },
    { label: "PVC Online Volume-Expansion Readiness & Resize Watchdog", key: "pvc-resize-readiness", run: () => openPvcResizeReadinessModal() },
    { label: "FinOps Top 20 Container Memory Limit Saturation & RSS/Cache Split", key: "mem-saturation-top", run: () => openMemSaturationTopModal() },
    { label: "Bare-Metal Linux 1h TCP Retransmits, Listen Overflows & Error Watchdog", key: "host-tcp-errors", run: () => openHostTcpErrorsModal() },
    { label: "Zero-Secret Container Env/EnvFrom Source Provenance Audit", key: "env-sources", run: () => openEnvSourcesModal() },
    { label: "Kubernetes Endpoints Address Readiness & SPOF/HA Matrix", key: "endpoints-health", run: () => openEndpointsHealthModal() },
    { label: "Live PVC Disk Usage % & Inode Saturation Matrix", key: "pvc-utilization", run: () => openPvcUtilizationModal() },
    { label: "Observability Stack Memory, Series/GiB & Scrape Health", key: "metrics-health", run: () => openMetricsHealthModal() },
    { label: "Bare-Metal Physical Disk Read/Write Bandwidth (MiB/s)", key: "host-io-bandwidth", run: () => openHostIoBandwidthModal() },
    { label: "Container Image Pull Event Cache-Hit & Slowest Pull Profiler", key: "image-pull-times", run: () => openImagePullTimesModal() },
    { label: "5-Point PSS-Restricted Container Hardening Compliance Matrix", key: "pod-capabilities-summary", run: () => openPodCapabilitiesSummaryModal() },
    { label: "Longhorn Volume Replica Redundancy & Detached Orphan Audit", key: "pv-reclaim-audit", run: () => openPvReclaimAuditModal() },
    { label: "Prometheus Per-Job Active Samples & Ingestion Budget Share", key: "scrape-cardinality", run: () => openScrapeCardinalityModal() },
    { label: "Bare-Metal Linux TCP/UDP Socket Pool, Dirty Cache & Open FDs", key: "host-tcp-buffers", run: () => openHostTcpBuffersModal() },
    { label: "Per-Namespace Pod QoS Class Matrix (Guaranteed/Burstable/BestEffort)", key: "pod-qos-matrix", run: () => openPodQosMatrixModal() },
    { label: "Per-Namespace Container Liveness, Readiness & Startup Probe Matrix", key: "probe-coverage-matrix", run: () => openProbeCoverageMatrixModal() },
    { label: "Zero-Secret Ingress TLS Secret Mapping & Unencrypted Host Audit", key: "ingress-tls-secrets", run: () => openIngressTlsSecretsModal() },
    { label: "FinOps Top 20 Containers by 5m CPU Limit Saturation %", key: "cpu-saturation-top", run: () => openCpuSaturationTopModal() },
    { label: "Bare-Metal Per-CPU-Core Utilization Balance & Hot-Core Skew", key: "host-cpu-load-balance", run: () => openHostCpuLoadBalanceModal() },
    { label: "Running Pod Uptime Age & Stale-Patch (>30d) Profiler", key: "pod-ages", run: () => openPodAgesModal() },
    { label: "Deduplicated Fleet Container Image SBOM & Registry Inventory", key: "container-images-inventory", run: () => openContainerImagesInventoryModal() },
    { label: "Ingress -> Service -> Endpoints Ready IP Health Matrix", key: "ingress-backends-audit", run: () => openIngressBackendsAuditModal() },
    { label: "FinOps Per-Namespace CPU + RAM Utilization & Chargeback Split", key: "namespace-cost-split", run: () => openNamespaceCostSplitModal() },
    { label: "Bare-Metal Linux PSI (CPU/Memory/I/O) Kernel Pressure Watchdog", key: "host-kernel-pressure", run: () => openHostKernelPressureModal() },
    { label: "Per-Namespace CPU/Memory Requests & Limits Governance Matrix", key: "container-resources-gap", run: () => openContainerResourcesGapModal() },
    { label: "CIS 5.2.x Pod HostPath & Sensitive Host Mount Scanner", key: "hostpath-volumes", run: () => openHostpathVolumesModal() },
    { label: "Cluster Service Types, Headless & Named/Unnamed Ports Matrix", key: "service-ports-matrix", run: () => openServicePortsMatrixModal() },
    { label: "Prometheus Per-Job Scrape Duration SLA & Series Churn Profiler", key: "prom-targets-latency", run: () => openPromTargetsLatencyModal() },
    { label: "Bare-Metal Physical NIC 24h RX/TX Errors, Drops & Link Status", key: "host-network-errors", run: () => openHostNetworkErrorsModal() },
    { label: "Pod DNS Policy, ndots Tuning & Custom DNSConfig Audit", key: "pod-dns-config", run: () => openPodDnsConfigModal() },
    { label: "Pod fsGroup, OnRootMismatch & RunAsGroup GID=0 Security Audit", key: "pod-user-groups", run: () => openPodUserGroupsModal() },
    { label: "PVC StorageClass, AccessMode (RWO/RWX) & VolumeMode Matrix", key: "pvc-access-modes", run: () => openPvcAccessModesModal() },
    { label: "Prometheus TSDB Compactions, Loaded Blocks & Query Concurrency", key: "prom-wal-compactions", run: () => openPromWalCompactionsModal() },
    { label: "550-OpenAPI / 360-MCP / 203-Hub SHA-256 Executive Readiness Seal", key: "platform-seal-550", run: () => openPlatformSeal550Modal() },
    { label: "Fleet Container Restart & Last-Termination Forensic Ledger", key: "pod-restart-history", run: () => openPodRestartHistoryModal() },
    { label: "Cluster-Wide Pod Volume Source Type Distribution Audit", key: "pod-volume-types", run: () => openPodVolumeTypesModal() },
    { label: "Pod Lifecycle Conditions & Custom ReadinessGates Triage", key: "pod-readiness-gates", run: () => openPodReadinessGatesModal() },
    { label: "FinOps Top 20 Over-Provisioned Containers (Reclaimable RAM Slack)", key: "pod-memory-headroom", run: () => openPodMemoryHeadroomModal() },
    { label: "Bare-Metal Linux /proc/meminfo Allocator Map (Slab/PageTables/Shmem)", key: "host-memory-allocator", run: () => openHostMemoryAllocatorModal() },
    { label: "Container Probe Mechanism Mix (httpGet/tcp/exec) & Aggressive Intervals", key: "container-probes-detail", run: () => openContainerProbesDetailModal() },
    { label: "CIS 5.2 Pod Sysctls, ShareProcessNamespace & Unmasked ProcMount Audit", key: "pod-sysctls-ipc", run: () => openPodSysctlsIpcModal() },
    { label: "IngressClass Distribution & Deprecated Annotation Audit", key: "ingress-classes", run: () => openIngressClassesModal() },
    { label: "FinOps Top 20 Over-Provisioned Containers (Reclaimable CPU Slack)", key: "pod-cpu-headroom", run: () => openPodCpuHeadroomModal() },
    { label: "Bare-Metal Linux Scheduler Activity (Context Switches, Forks & Load/Core)", key: "host-context-switches", run: () => openHostContextSwitchesModal() },
    { label: "Zero-Secret Container Command Overrides & Shell-Wrapper SIGTERM Audit", key: "container-args-audit", run: () => openContainerArgsAuditModal() },
    { label: "Zero-Trust Default-Deny Ingress & Egress NetworkPolicy Matrix", key: "networkpolicy-coverage-detail", run: () => openNetworkpolicyCoverageDetailModal() },
    { label: "Longhorn BackupVolume Stored GiB, Freshness & Error Watchdog", key: "longhorn-jobs-health", run: () => openLonghornJobsHealthModal() },
    { label: "Prometheus Per-Job Relabeling Drop Ratio & Target Availability", key: "prom-targets-health-summary", run: () => openPromTargetsHealthSummaryModal() },
    { label: "Bare-Metal 24h Disk Growth Delta (GiB/day) & Days-to-85% Runway", key: "host-disk-space-trends", run: () => openHostDiskSpaceTrendsModal() },
    { label: "Pod TerminationGracePeriodSeconds & Zero-Grace SIGKILL Audit", key: "pod-termination-grace", run: () => openPodTerminationGraceModal() },
    { label: "Deployment Replica Tiers (Dormant 0 / Single 1 / HA 2+) & Paused", key: "deployment-replicas-audit", run: () => openDeploymentReplicasAuditModal() },
    { label: "Unmounted / Orphaned PersistentVolumeClaim FinOps Finder", key: "pvc-orphan-claims", run: () => openPvcOrphanClaimsModal() },
    { label: "Prometheus TSDB 24h Series Churn, Head Chunks & Symbol Table MiB", key: "prom-series-churn", run: () => openPromSeriesChurnModal() },
    { label: "Bare-Metal Host Uptime, ISO Boot Timestamp & >90d Reboot-Drift Audit", key: "host-uptime-boot-audit", run: () => openHostUptimeBootAuditModal() },
    { label: "Per-Namespace Pod Lifecycle Phase & Container Readiness Matrix", key: "pod-phase-summary", run: () => openPodPhaseSummaryModal() },
    { label: "Supply-Chain Container Image Digest (@sha256) Pinning Matrix", key: "pod-image-digests", run: () => openPodImageDigestsModal() },
    { label: "Public Attack-Surface Ingress FQDNs & Apex Domain Directory", key: "ingress-hosts-inventory", run: () => openIngressHostsInventoryModal() },
    { label: "Prometheus Alerting vs Recording Rules & Severity Matrix", key: "prom-alert-rules-summary", run: () => openPromAlertRulesSummaryModal() },
    { label: "Bare-Metal 1h Sustained CPU Modes, IOWait & Steal Watchdog", key: "host-cpu-steal-iowait", run: () => openHostCpuStealIowaitModal() },
    { label: "Pod Observability, Checksum & Deprecated Alpha Seccomp Annotations", key: "pod-annotations-audit", run: () => openPodAnnotationsAuditModal() },
    { label: "StatefulSet PodManagement, UpdateStrategy & VolumeClaimTemplates", key: "statefulset-storage-audit", run: () => openStatefulsetStorageAuditModal() },
    { label: "ExternalSecret SecretStore Bindings, Sync Health & RefreshIntervals", key: "externalsecrets-stores", run: () => openExternalsecretsStoresModal() },
    { label: "FinOps Per-Namespace CPU & Memory Limits-to-Requests Burst Multipliers", key: "namespace-requests-vs-limits", run: () => openNamespaceRequestsVsLimitsModal() },
    { label: "Bare-Metal Physical Mountpoint Inode Capacity & Exhaustion Guard", key: "host-disk-inodes-detail", run: () => openHostDiskInodesDetailModal() },
    { label: "DaemonSet UpdateStrategy, HostNetwork & Node-Taint Tolerations Audit", key: "daemonset-tolerations", run: () => openDaemonsetTolerationsModal() },
    { label: "Pod ServiceAccount Identity & Shared 'default' SA Audit", key: "pod-serviceaccount-usage", run: () => openPodServiceaccountUsageModal() },
    { label: "Ingress HTTP PathType Portability & Deep-Path Complexity Audit", key: "ingress-path-types", run: () => openIngressPathTypesModal() },
    { label: "Prometheus Scraped Targets & Sample Volume by Kubernetes Namespace", key: "prom-scrape-targets-by-ns", run: () => openPromScrapeTargetsByNsModal() },
    { label: "Bare-Metal Physical NIC 1h Throughput (Mbps) & 24h Traffic (GiB)", key: "host-network-throughput-1h", run: () => openHostNetworkThroughput1hModal() },
    { label: "CronJob History Retention Limits & ConcurrencyPolicy Audit", key: "cronjob-history-limits", run: () => openCronjobHistoryLimitsModal() },
    { label: "Pod Linux LSM Posture (AppArmor / SELinux / Seccomp / Privileged)", key: "pod-apparmor-selinux", run: () => openPodApparmorSelinuxModal() },
    { label: "StorageClass Provisioner, ReclaimPolicy & VolumeBindingMode Audit", key: "storageclass-parameters", run: () => openStorageclassParametersModal() },
    { label: "Executive FinOps Cluster Capacity -> Requested -> Actual Funnel", key: "cluster-utilization-summary", run: () => openClusterUtilizationSummaryModal() },
    { label: "400-MCP / 590-OpenAPI / 243-Hub SHA-256 Executive Readiness Seal", key: "platform-seal-400-mcp", run: () => openPlatformSeal400McpModal() },
    { label: "Pod InitContainers, Native Sidecars & Init Failure Triage", key: "pod-init-containers", run: () => openPodInitContainersModal() },
    { label: "Namespace Governance Guardrails (ResourceQuota + LimitRange Matrix)", key: "namespace-quotas-limitranges", run: () => openNamespaceQuotasLimitrangesModal() },
    { label: "Cluster Service CIDR Allocations, IPFamilyPolicy & TrafficPolicy", key: "service-clusterips", run: () => openServiceClusteripsModal() },
    { label: "Prometheus 24h Scrape Target Availability SLA per Job", key: "prom-targets-down-history", run: () => openPromTargetsDownHistoryModal() },
    { label: "Bare-Metal Linux Kernel Resource Ceilings (Conntrack/FDs/Entropy)", key: "host-kernel-limits", run: () => openHostKernelLimitsModal() },
    { label: "Active kubectl-debug EphemeralContainers Security Watchdog", key: "pod-ephemeral-containers", run: () => openPodEphemeralContainersModal() },
    { label: "Per-Namespace Host Isolation Matrix (hostNetwork/PID/IPC)", key: "pod-host-ipc-pid-net", run: () => openPodHostIpcPidNetModal() },
    { label: "Longhorn Snapshot Sizes & User vs System Snapshot Overhead", key: "longhorn-snapshot-sizes", run: () => openLonghornSnapshotSizesModal() },
    { label: "Prometheus TSDB Disk Blocks Size, Retention Span & WAL Integrity", key: "prom-wal-size", run: () => openPromWalSizeModal() },
    { label: "600-OpenAPI / 410-MCP / 253-Hub SHA-256 Executive Readiness Seal", key: "platform-seal-600", run: () => openPlatformSeal600Modal() },
    { label: "Node Pod Density & Allocatable Pod-Slot Headroom Matrix", key: "pod-node-distribution", run: () => openPodNodeDistributionModal() },
    { label: "CIS 5.2.5 AllowPrivilegeEscalation=false Compliance Matrix", key: "pod-privileged-escalation", run: () => openPodPrivilegedEscalationModal() },
    { label: "Zero-Trust NetworkPolicy ipBlock, 0.0.0.0/0 & Cross-NS Selectors", key: "networkpolicy-selectors", run: () => openNetworkpolicySelectorsModal() },
    { label: "FinOps Average Live mCPU & MiB per Running Pod by Namespace", key: "namespace-pod-density", run: () => openNamespacePodDensityModal() },
    { label: "Bare-Metal Linux Virtual Memory Paging & Major Faults Watchdog", key: "host-vmstat-paging", run: () => openHostVmstatPagingModal() },
    { label: "Pod Controller Ownership (ReplicaSet/STS/DS/Standalone) & RestartPolicy", key: "pod-restart-policies", run: () => openPodRestartPoliciesModal() },
    { label: "Per-Namespace ReadOnly vs Writable VolumeMounts Matrix", key: "pod-readonly-mounts", run: () => openPodReadonlyMountsModal() },
    { label: "Longhorn Thin-Provisioning GiB Savings & Stale-Replica Timeout", key: "longhorn-volume-frontends", run: () => openLonghornVolumeFrontendsModal() },
    { label: "Prometheus -> Alertmanager Discovery & 24h Alert Drop Watchdog", key: "prom-alertmanager-status", run: () => openPromAlertmanagerStatusModal() },
    { label: "Bare-Metal Physical Disk 5m Busy % & In-Flight I/O Queue Depth", key: "host-disk-queue-utilization", run: () => openHostDiskQueueUtilizationModal() },
    { label: "Pod Projected ServiceAccount Token Expiration & Zero-Token Audit", key: "pod-automount-tokens", run: () => openPodAutomountTokensModal() },
    { label: "ReplicaSet Active vs Retained Zero-Replica History Matrix", key: "replicaset-active-summary", run: () => openReplicasetActiveSummaryModal() },
    { label: "Ingress Security Middleware Capabilities (HSTS/Limits/SSO/Rewrites)", key: "ingress-tls-versions", run: () => openIngressTlsVersionsModal() },
    { label: "FinOps Top 20 Network-Heavy Pods (5m RX + TX KiB/s)", key: "pod-network-io-top", run: () => openPodNetworkIoTopModal() },
    { label: "Bare-Metal Hardware Thermal Sensors & Thermal Headroom Matrix", key: "host-cpu-temperatures-power", run: () => openHostCpuTemperaturesPowerModal() },
    { label: "Batch Job Completions, Backoff & TTL Cleanup Hygiene Audit", key: "job-completions-audit", run: () => openJobCompletionsAuditModal() },
    { label: "CIS 5.2.6 RunAsNonRoot=true Per-Namespace Compliance Matrix", key: "pod-runas-nonroot", run: () => openPodRunasNonrootModal() },
    { label: "Ingress DefaultBackend, Hostless Rules & Shared FQDNs Audit", key: "ingress-default-backends", run: () => openIngressDefaultBackendsModal() },
    { label: "Prometheus HTTP API 24h Query Volume & Error Handler Telemetry", key: "prom-http-requests", run: () => openPromHttpRequestsModal() },
    { label: "Bare-Metal Linux NTP/Chrony Precision, Offset (ms) & Drift Watchdog", key: "host-time-ntp-drift", run: () => openHostTimeNtpDriftModal() },
    { label: "Pod imagePullSecrets Names Per-Namespace Zero-Secret Audit", key: "pod-pull-secrets-audit", run: () => openPodPullSecretsAuditModal() },
    { label: "CIS 5.2.7/5.2.9 Capabilities drop=['ALL'] & Added Caps Matrix", key: "pod-capabilities-drop-all", run: () => openPodCapabilitiesDropAllModal() },
    { label: "Per-Namespace PVC Claimed GiB & Bound Storage Chargeback Matrix", key: "pvc-storageclass-usage", run: () => openPvcStorageclassUsageModal() },
    { label: "FinOps Namespace Live Usage vs Resource Limits Utilization %", key: "namespace-limits-efficiency", run: () => openNamespaceLimitsEfficiencyModal() },
    { label: "Bare-Metal Per-Core CPU Scaling Frequency (MHz) & Turbo Matrix", key: "host-cpu-frequency-governor", run: () => openHostCpuFrequencyGovernorModal() },
    { label: "Loop 500 Landmark Seal (630 OpenAPI / 440 MCP / 283 Hub)", key: "seal-loop-500", run: () => openPlatformSealLoop500Modal() },
    { label: "Pod Startup-to-Ready Transition Latency Profiler (p50/p95)", key: "pod-startup-readiness", run: () => openPodStartupReadinessModal() },
    { label: "CIS 5.7.2 Effective Seccomp Profile Matrix (Pod+Container Inherited)", key: "pod-seccomp-runtime-default", run: () => openPodSeccompRuntimeDefaultModal() },
    { label: "Longhorn Volume Data-Locality, Frontend & Stale Timeout Audit", key: "longhorn-replica-locality", run: () => openLonghornReplicaLocalityModal() },
    { label: "Prometheus TSDB Head Efficiency (KiB/Series & Chunks/Series)", key: "prom-tsdb-head-efficiency", run: () => openPromTsdbHeadEfficiencyModal() },
    { label: "Interactive Keyboard Shortcuts Cheat Sheet (Shift+K)", key: "keyboard-shortcuts", run: () => openKeyboardShortcutsModal() },
    { label: "Container terminationMessagePolicy (FallbackToLogsOnError) Audit", key: "pod-termination-message-audit", run: () => openPodTerminationMessageAuditModal() },
    { label: "CIS 5.2.4 ReadOnlyRootFilesystem Per-Namespace Compliance Matrix", key: "pod-readonly-rootfs-by-ns", run: () => openPodReadonlyRootfsByNsModal() },
    { label: "Service Load-Balancing Health Matrix (HA vs SPOF vs Zero Endpoints)", key: "service-endpoints-balance", run: () => openServiceEndpointsBalanceModal() },
    { label: "FinOps Top 20 Disk I/O Bandwidth Pods (5m Read + Write KiB/s)", key: "pod-disk-io-top", run: () => openPodDiskIoTopModal() },
    { label: "Bare-Metal Kernel Memory Regions (Mapped/Vmalloc/KernelStack/Mlocked)", key: "host-memory-fragmentation-numa", run: () => openHostMemoryFragmentationNumaModal() },
    { label: "Pod Spec CPU/RAM Requests & Limits Budget by Namespace", key: "pod-resource-requests-efficiency", run: () => openPodResourceRequestsEfficiencyModal() },
    { label: "CIS HostPort Network-Bypass Scanner Across Running Pods", key: "pod-host-ports-audit", run: () => openPodHostPortsAuditModal() },
    { label: "PVC VolumeMode (Filesystem vs Block) & Online Resize Audit", key: "pvc-volume-modes-audit", run: () => openPvcVolumeModesAuditModal() },
    { label: "Prometheus 24h Rule Evaluation Failures & Missed Iterations", key: "prom-rule-eval-failures", run: () => openPromRuleEvalFailuresModal() },
    { label: "Bare-Metal Physical Mountpoint Read-Only & Device-Error Watchdog", key: "host-filesystem-readonly-errors", run: () => openHostFilesystemReadonlyErrorsModal() },
    { label: "Deployment RevisionHistoryLimit, ProgressDeadline & MinReady Audit", key: "deployment-progress-deadlines", run: () => openDeploymentProgressDeadlinesModal() },
    { label: "CIS 5.2.1 Explicit Privileged=true Container Scanner", key: "pod-privileged-containers-audit", run: () => openPodPrivilegedContainersAuditModal() },
    { label: "Ingress Backend Service Ports (Named vs Numeric) & Path Density", key: "ingress-backend-ports", run: () => openIngressBackendPortsModal() },
    { label: "FinOps Namespace Active RSS Heap vs Reclaimable Page Cache Split", key: "namespace-memory-rss-vs-cache", run: () => openNamespaceMemoryRssVsCacheModal() },
    { label: "Bare-Metal Linux TCP Retransmit Ratio %, Timeouts & ListenOverflows", key: "host-network-tcp-retransmits-detail", run: () => openHostNetworkTcpRetransmitsDetailModal() },
    { label: "Zero-Secret Container Environment Variable Density & envFrom Audit", key: "pod-env-var-density", run: () => openPodEnvVarDensityModal() },
    { label: "CIS Kernel Isolation Audit (procMount=Unmasked & shareProcessNamespace)", key: "pod-proc-mount-and-umask", run: () => openPodProcMountAndUmaskModal() },
    { label: "Longhorn Off-Site Backup Freshness SLA Matrix (26h RPO Watchdog)", key: "longhorn-backup-freshness-sla", run: () => openLonghornBackupFreshnessSlaModal() },
    { label: "Prometheus Per-Job Scrape Sample Limits & Post-Relabeling Headroom", key: "prom-scrape-sample-limits", run: () => openPromScrapeSampleLimitsModal() },
    { label: "650-OpenAPI / 460-MCP / 303-Hub Executive Readiness Seal", key: "seal-650", run: () => openPlatformSeal650Modal() },
    { label: "Container Image Registry Host Distribution (Private vs Public)", key: "pod-image-registries-breakdown", run: () => openPodImageRegistriesBreakdownModal() },
    { label: "ExternalSecret RefreshInterval Cadence & CreationPolicy Audit", key: "externalsecrets-refresh-intervals", run: () => openExternalsecretsRefreshIntervalsModal() },
    { label: "Kubernetes Service Type Distribution & ExternalTrafficPolicy", key: "service-type-distribution", run: () => openServiceTypeDistributionModal() },
    { label: "FinOps Per-Namespace 5m CFS CPU Throttling % Share", key: "namespace-cpu-throttling-share", run: () => openNamespaceCpuThrottlingShareModal() },
    { label: "Bare-Metal Physical Disk Space % & Inode Pressure Summary", key: "host-disk-inode-pressure-summary", run: () => openHostDiskInodePressureSummaryModal() },
    { label: "CronJob Complete Schedule Catalog, Concurrency & LastSuccess", key: "cronjob-schedule-catalog", run: () => openCronjobScheduleCatalogModal() },
    { label: "Pod Projected Volumes vs Raw Secret & ConfigMap Mounts Audit", key: "pod-volumes-projected-audit", run: () => openPodVolumesProjectedAuditModal() },
    { label: "Stateful Storage Density (PVC Claimed GiB per Stateful Pod)", key: "pvc-namespace-density", run: () => openPvcNamespaceDensityModal() },
    { label: "Prometheus Metric-Relabeling Cardinality Reduction % by Job", key: "prom-targets-relabel-efficiency", run: () => openPromTargetsRelabelEfficiencyModal() },
    { label: "Bare-Metal Linux Scheduler Context Switches/s, Forks & RunQueue", key: "host-cpu-context-switch-rate", run: () => openHostCpuContextSwitchRateModal() },
    { label: "Holistic 5-Point Pod+Container SecurityContext Score by Namespace", key: "pod-security-context-coverage", run: () => openPodSecurityContextCoverageModal() },
    { label: "Ingress Rule Host vs TLS Certificate Coverage Cross-Audit", key: "ingress-tls-hosts-matrix", run: () => openIngressTlsHostsMatrixModal() },
    { label: "Longhorn Volume Engine Image Drift Detector (Desired vs Current)", key: "longhorn-volume-engine-images", run: () => openLonghornVolumeEngineImagesModal() },
    { label: "FinOps Per-Namespace Live PVC Used vs Capacity GiB Efficiency", key: "namespace-pvc-efficiency", run: () => openNamespacePvcEfficiencyModal() },
    { label: "Bare-Metal Physical NIC 5m RX/TX Mbps Bandwidth & Carrier State", key: "host-network-interface-bandwidth", run: () => openHostNetworkInterfaceBandwidthModal() },
    { label: "Pod QoS OOM-Eviction Risk & BestEffort Pods Inventory", key: "pod-qos-eviction-risk", run: () => openPodQosEvictionRiskModal() },
    { label: "Per-Namespace Egress NetworkPolicy & Default-Deny-Egress Audit", key: "networkpolicy-egress-rules", run: () => openNetworkpolicyEgressRulesModal() },
    { label: "PVC Requested vs Actual Capacity Online Resize Convergence Check", key: "pvc-resize-conditions", run: () => openPvcResizeConditionsModal() },
    { label: "Prometheus Per-Job Max & Avg Scrape Duration (ms) Profiler", key: "prom-targets-scrape-intervals", run: () => openPromTargetsScrapeIntervalsModal() },
    { label: "Bare-Metal Kernel Entropy Pool % & Per-Core 1m/5m/15m Load", key: "host-kernel-entropy-and-load", run: () => openHostKernelEntropyAndLoadModal() },
    { label: "Per-Namespace Lifetime Container Restart Ledger & Stability %", key: "pod-restart-velocity-by-ns", run: () => openPodRestartVelocityByNsModal() },
    { label: "HostNetwork / HostPID / HostIPC Pod Inventory & App Leak Guard", key: "pod-host-pid-ipc-net-summary", run: () => openPodHostPidIpcNetSummaryModal() },
    { label: "TLS Certificate Expiry Countdown Map (cert-manager.io/v1)", key: "ingress-tls-cert-expiry-map", run: () => openIngressTlsCertExpiryMapModal() },
    { label: "FinOps Per-Namespace Memory Limits vs Working-Set Headroom GiB", key: "namespace-memory-limits-slack", run: () => openNamespaceMemoryLimitsSlackModal() },
    { label: "Bare-Metal Physical Disk 5m Read/Write IOPS & Await Latency (ms)", key: "host-disk-io-latency-summary", run: () => openHostDiskIoLatencySummaryModal() },
    { label: "Loop 550 Executive Seal (680 OpenAPI / 490 MCP / 333 Hub)", key: "seal-loop-550", run: () => openPlatformSealLoop550Modal() },
    { label: "StatefulSet Replica Readiness, UpdateStrategy & Revision Drift", key: "statefulset-pod-readiness", run: () => openStatefulsetPodReadinessModal() },
    { label: "Container ImagePullPolicy Matrix & Anti-Pattern Detector", key: "pod-image-pull-policy-audit", run: () => openPodImagePullPolicyAuditModal() },
    { label: "Blackbox Live Public HTTPS TLS 1.3 vs 1.2 & HTTP/2 Protocol Audit", key: "blackbox-tls-versions", run: () => openBlackboxTlsVersionsModal() },
    { label: "Bare-Metal Linux Kernel Release, Architecture & Boot Uptime", key: "host-systemd-and-boot-age", run: () => openHostSystemdAndBootAgeModal() },
    { label: "DaemonSet Desired vs Ready Node Agents & UpdateStrategy Audit", key: "daemonset-pod-readiness", run: () => openDaemonsetPodReadinessModal() },
    { label: "Containers Missing Effective SeccompProfile Gap List", key: "pod-seccomp-and-apparmor-gap", run: () => openPodSeccompAndApparmorGapModal() },
    { label: "Ingress Traefik Middleware & Rate-Limit Protection Coverage", key: "ingress-rate-limit-coverage", run: () => openIngressRateLimitCoverageModal() },
    { label: "Blackbox Live Synthetic Probe Latency (ms) & HTTP Status Ranking", key: "blackbox-probe-latency-top", run: () => openBlackboxProbeLatencyTopModal() },
    { label: "Bare-Metal Linux Physical RAM Availability % & Swap Summary", key: "host-memory-swap-and-zram", run: () => openHostMemorySwapAndZramModal() },
    { label: "Pod StartupProbe, ReadinessProbe & LivenessProbe Coverage Audit", key: "pod-startup-probes-audit", run: () => openPodStartupProbesAuditModal() },
    { label: "CIS 5.2.4 Writable RootFS Container Gap Punch-List", key: "pod-writable-rootfs-gaps", run: () => openPodWritableRootfsGapsModal() },
    { label: "Longhorn Volume Snapshot Count & Snapshot GiB Top Ranking", key: "longhorn-snapshot-count-top", run: () => openLonghornSnapshotCountTopModal() },
    { label: "Go Platform Services Runtime Telemetry (Goroutines, Heap MiB, FDs)", key: "prom-go-goroutines-mem", run: () => openPromGoGoroutinesMemModal() },
    { label: "500-MCP / 690-OpenAPI / 343-Hub Executive Readiness Seal", key: "seal-500-mcp", run: () => openPlatformSeal500McpModal() },
    { label: "Pod NodeSelector, Hostname Pins & Custom Scheduler Audit", key: "pod-node-selector-audit", run: () => openPodNodeSelectorAuditModal() },
    { label: "CIS 5.2.6 Missing RunAsNonRoot Container Gap Punch-List", key: "pod-runas-user-gaps", run: () => openPodRunasUserGapsModal() },
    { label: "Ingress TLS SecretName References & ACME Resolver Audit", key: "ingress-tls-secret-refs", run: () => openIngressTlsSecretRefsModal() },
    { label: "FinOps Per-Namespace 5m Network RX + TX Bandwidth Split", key: "namespace-network-bandwidth-split", run: () => openNamespaceNetworkBandwidthSplitModal() },
    { label: "Bare-Metal Mounted Filesystem Types & Capacity Breakdown", key: "host-disk-filesystem-types", run: () => openHostDiskFilesystemTypesModal() },
    { label: "Per-Namespace Pod TerminationGracePeriodSeconds Distribution", key: "pod-termination-grace-summary", run: () => openPodTerminationGraceSummaryModal() },
    { label: "CIS 5.2.9 Elevated Capabilities.Add Container Grants Punch-List", key: "pod-capabilities-added-gaps", run: () => openPodCapabilitiesAddedGapsModal() },
    { label: "Longhorn Volume AccessMode (RWO/RWX), Encryption & Migratable Audit", key: "longhorn-volume-access-modes", run: () => openLonghornVolumeAccessModesModal() },
    { label: "Prometheus Per-Job UP vs DOWN Scrape Target Health Matrix", key: "prom-targets-by-job-health", run: () => openPromTargetsByJobHealthModal() },
    { label: "700-OpenAPI / 510-MCP / 353-Hub Historic Executive Readiness Seal", key: "seal-700", run: () => openPlatformSeal700Modal() },
    { label: "Zero-Secret Env secretKeyRef & envFrom Secret Surface Audit", key: "pod-env-secret-refs-audit", run: () => openPodEnvSecretRefsAuditModal() },
    { label: "CIS 5.1.6 ServiceAccount Token AutoMount Gap Punch-List", key: "pod-automount-sa-gaps", run: () => openPodAutomountSaGapsModal() },
    { label: "Ingress Annotation Keys Inventory & Legacy Annotation Detector", key: "ingress-annotations-inventory", run: () => openIngressAnnotationsInventoryModal() },
    { label: "FinOps Top 20 Live CPU-Consuming Pods (5m mCPU & Share %)", key: "pod-cpu-usage-top", run: () => openPodCpuUsageTopModal() },
    { label: "Bare-Metal Physical Disk 5m Read + Write MiB/s Throughput Top", key: "host-disk-throughput-iops-top", run: () => openHostDiskThroughputIopsTopModal() },
    { label: "Pod InitContainers Completion, Native Sidecar & Restart Status", key: "pod-init-container-status", run: () => openPodInitContainerStatusModal() },
    { label: "CIS 5.2 HostPath Volume Mounts Punch-List & App Isolation Guard", key: "pod-hostpath-mount-gaps", run: () => openPodHostpathMountGapsModal() },
    { label: "PVC Pending / Lost Instant Storage Availability Watchdog", key: "pvc-pending-or-lost-guard", run: () => openPvcPendingOrLostGuardModal() },
    { label: "FinOps Top 20 Live Memory-Consuming Pods (Working-Set MiB)", key: "pod-memory-usage-top", run: () => openPodMemoryUsageTopModal() },
    { label: "Bare-Metal Linux Kernel Socket Pool States (TCP/TIME_WAIT/Orphan)", key: "host-network-socket-states", run: () => openHostNetworkSocketStatesModal() },
    { label: "Pod ConfigMap References Coupling (Volume Mounts & EnvRefs)", key: "pod-configmap-refs-audit", run: () => openPodConfigmapRefsAuditModal() },
    { label: "CIS 5.2.5 AllowPrivilegeEscalation=false Gap Punch-List", key: "pod-privilege-escalation-gaps", run: () => openPodPrivilegeEscalationGapsModal() },
    { label: "Headless Services (clusterIP=None) & StatefulSet Discovery Audit", key: "service-headless-inventory", run: () => openServiceHeadlessInventoryModal() },
    { label: "Prometheus TSDB WAL Truncations, Compactions & Head GC Health", key: "prom-wal-replay-and-head", run: () => openPromWalReplayAndHeadModal() },
    { label: "Bare-Metal Linux 5m CPU Mode Breakdown (User/Sys/IOwait/Idle)", key: "host-cpu-user-sys-iowait-ratio", run: () => openHostCpuUserSysIowaitRatioModal() },
    { label: "Containers Missing CPU or Memory Resource Limits Punch-List", key: "pod-resource-limits-gaps", run: () => openPodResourceLimitsGapsModal() },
    { label: "ExternalSecret Ready/SecretSynced Live Condition Triage", key: "externalsecrets-sync-errors", run: () => openExternalsecretsSyncErrorsModal() },
    { label: "Longhorn Volume Replica Count, Attached/Detached & Robustness", key: "longhorn-volume-replica-count", run: () => openLonghornVolumeReplicaCountModal() },
    { label: "Prometheus Active Firing & Pending Alerts Live Table", key: "prom-alert-rules-firing-list", run: () => openPromAlertRulesFiringListModal() },
    { label: "Bare-Metal Physical Mountpoint Free GiB & Device Capacity Map", key: "host-disk-space-free-gib", run: () => openHostDiskSpaceFreeGibModal() },
    { label: "Containers Missing CPU or Memory Requests Punch-List", key: "pod-resource-requests-gaps", run: () => openPodResourceRequestsGapsModal() },
    { label: "Pods Using Shared 'default' ServiceAccount & Token Posture", key: "pod-default-sa-usage", run: () => openPodDefaultSaUsageModal() },
    { label: "Ingress Routing Complexity Catalog (Hosts, Paths, TLS & Class)", key: "ingress-host-paths-count", run: () => openIngressHostPathsCountModal() },
    { label: "FinOps Per-Namespace 5m Live CPU Usage (Cores & Share %)", key: "namespace-cpu-usage-share", run: () => openNamespaceCpuUsageShareModal() },
    { label: "Bare-Metal Memory Active/Inactive & Anon/File Split + Dirty MiB", key: "host-memory-active-inactive-split", run: () => openHostMemoryActiveInactiveSplitModal() },
    { label: "Loop 600 Landmark Seal (730 OpenAPI / 540 MCP / 383 Hub)", key: "seal-loop-600", run: () => openPlatformSealLoop600Modal() },
    { label: "Container Ephemeral-Storage Requests & Limits Coverage by NS", key: "pod-ephemeral-storage-limits", run: () => openPodEphemeralStorageLimitsModal() },
    { label: "Namespace Pod Security Standards (Enforce/Audit/Warn) Audit", key: "namespace-pss-enforcement", run: () => openNamespacePssEnforcementModal() },
    { label: "StorageClass Single-Default Guard, ReclaimPolicy & Expansion", key: "storageclass-default-audit", run: () => openStorageclassDefaultAuditModal() },
    { label: "CoreDNS Live 5m Response RCodes (NOERROR/NXDOMAIN/SERVFAIL) & Types", key: "coredns-rcodes-and-types", run: () => openCorednsRcodesAndTypesModal() },
    { label: "Deployment Rollout Strategy (RollingUpdate vs Recreate & Surge)", key: "deployment-update-strategy-audit", run: () => openDeploymentUpdateStrategyAuditModal() },
    { label: "Running Containers Explicit UID=0 Root vs Non-Root Summary by NS", key: "pod-uid-gid-summary", run: () => openPodUidGidSummaryModal() },
    { label: "Service Selector Zero-Ready-Endpoint Orphans Watchdog", key: "service-selector-orphans", run: () => openServiceSelectorOrphansModal() },
    { label: "Traefik Ingress 24h HTTP Status Codes & 5xx Error Rate Breakdown", key: "traefik-entrypoint-24h-codes", run: () => openTraefikEntrypoint24hCodesModal() },
    { label: "Bare-Metal CPU SoftIRQ, IRQ, IOWait & Hypervisor Steal Watchdog", key: "host-cpu-softirq-steal-watch", run: () => openHostCpuSoftirqStealWatchModal() },
    { label: "550-Live-MCP Landmark Seal (740 OpenAPI / 550 MCP / 393 Hub)", key: "seal-550-mcp", run: () => openPlatformSeal550McpModal() },
    { label: "Batch Job TTL-After-Finished, BackoffLimit & Stale Finished Jobs Audit", key: "job-ttl-and-completions", run: () => openJobTtlAndCompletionsModal() },
    { label: "Pod Custom /etc/hosts hostAliases & Non-ClusterFirst DNS Bypass Audit", key: "pod-host-aliases-and-dns", run: () => openPodHostAliasesAndDnsModal() },
    { label: "Unmounted / Orphaned Bound PVCs Storage Cost-Leak Detector", key: "pvc-orphan-unbound-watch", run: () => openPvcOrphanUnboundWatchModal() },
    { label: "Prometheus Live Scrape Sample Cardinality & Target Share % by Job", key: "prom-cardinality-by-job", run: () => openPromCardinalityByJobModal() },
    { label: "StatefulSet Rollout Strategy (RollingUpdate vs OnDelete) & VCT Matrix", key: "statefulset-update-strategy", run: () => openStatefulsetUpdateStrategyModal() },
    { label: "Running Containers AppArmor Profile Coverage & Unconfined Audit", key: "pod-apparmor-annotations-audit", run: () => openPodApparmorAnnotationsAuditModal() },
    { label: "Ingress-to-Service Live Backend Reference Integrity Guard (503 Check)", key: "ingress-backend-services-verify", run: () => openIngressBackendServicesVerifyModal() },
    { label: "Prometheus Zero-Blindspot Scrape Targets DOWN Watchdog", key: "prom-targets-down-watch", run: () => openPromTargetsDownWatchModal() },
    { label: "Bare-Metal NVMe/SATA/MD Block Device In-Flight Queue & Busy Util %", key: "host-disk-queue-in-flight-watch", run: () => openHostDiskQueueInFlightWatchModal() },
    { label: "750-OpenAPI / 560-Live-MCP / 403-Hub Executive Landmark Seal", key: "seal-750", run: () => openPlatformSeal750Modal() },
    { label: "DaemonSet Rollout Strategy (RollingUpdate vs OnDelete) & Node Readiness", key: "daemonset-update-strategy", run: () => openDaemonsetUpdateStrategyModal() },
    { label: "Per-Namespace Pod hostNetwork / hostPID / hostIPC Isolation Matrix", key: "pod-ipc-pid-net-matrix", run: () => openPodIpcPidNetMatrixModal() },
    { label: "FinOps Per-Namespace Live Container Working-Set RAM (GiB & Share %)", key: "namespace-memory-usage-share", run: () => openNamespaceMemoryUsageShareModal() },
    { label: "Bare-Metal Physical NIC Carrier State & 24h RX/TX Hardware Errors", key: "host-network-interface-errors-watch", run: () => openHostNetworkInterfaceErrorsWatchModal() },
    { label: "Pod PriorityClass Distribution & Preemption Protection Audit", key: "pod-priority-class-audit", run: () => openPodPriorityClassAuditModal() },
    { label: "Cluster-Wide Running Pod Volume Types Inventory (PVC/Secret/EmptyDir)", key: "pod-volume-types-inventory", run: () => openPodVolumeTypesInventoryModal() },
    { label: "LoadBalancer & NodePort externalTrafficPolicy Client-IP Audit", key: "service-external-traffic-policy", run: () => openServiceExternalTrafficPolicyModal() },
    { label: "Prometheus TSDB Head Series Count & 5m Series Creation Churn Rate", key: "prom-series-churn-rate", run: () => openPromSeriesChurnRateModal() },
    { label: "Bare-Metal Linux Page Cache, Slab Reclaimable/Unreclaimable & PageTables", key: "host-memory-page-cache-and-slab", run: () => openHostMemoryPageCacheAndSlabModal() },
    { label: "Pod Custom dnsConfig (ndots, Nameservers & Search Domains) Audit", key: "pod-dns-config-audit", run: () => openPodDnsConfigAuditModal() },
    { label: "Pod shareProcessNamespace & hostUsers=false PID/User Isolation Audit", key: "pod-share-process-ns-audit", run: () => openPodShareProcessNsAuditModal() },
    { label: "Live PVC Actual Disk Utilization % & Free GiB Top Consumers", key: "pvc-capacity-utilization-top", run: () => openPvcCapacityUtilizationTopModal() },
    { label: "Prometheus TSDB On-Disk Storage Blocks (GiB) & Compaction Health", key: "prom-storage-blocks-watch", run: () => openPromStorageBlocksWatchModal() },
    { label: "Bare-Metal Kernel Interrupts/s, Context Switches/s, Forks/s & Run Queue", key: "host-cpu-interrupts-and-forks-rate", run: () => openHostCpuInterruptsAndForksRateModal() },
    { label: "Multi-Replica Deployments Anti-Affinity & TopologySpread HA Audit", key: "pod-affinity-and-spread-audit", run: () => openPodAffinityAndSpreadAuditModal() },
    { label: "ServiceAccount imagePullSecrets & Automount Token Hardening Matrix", key: "serviceaccount-image-pull-secrets", run: () => openServiceaccountImagePullSecretsModal() },
    { label: "Zero-Trust Namespace Default-Deny Egress NetworkPolicy Coverage", key: "networkpolicy-default-deny-egress", run: () => openNetworkpolicyDefaultDenyEgressModal() },
    { label: "Prometheus Alert & Recording Rule Groups Evaluation Latency Top", key: "prom-rule-groups-duration", run: () => openPromRuleGroupsDurationModal() },
    { label: "Bare-Metal Physical Filesystem Mountpoints Fill % & Free GiB Watch", key: "host-filesystem-space-pressure-top", run: () => openHostFilesystemSpacePressureTopModal() },
    { label: "Container Graceful-Shutdown preStop & postStart Lifecycle Hooks Audit", key: "pod-lifecycle-hooks-audit", run: () => openPodLifecycleHooksAuditModal() },
    { label: "Zero-Secret Container Env Binding Sources (Secret/ConfigMap/FieldRef)", key: "pod-env-valuefrom-sources", run: () => openPodEnvValuefromSourcesModal() },
    { label: "Ingress pathType Hygiene Distribution (Prefix vs Exact vs ImplSpec)", key: "ingress-path-types-audit", run: () => openIngressPathTypesAuditModal() },
    { label: "Blackbox Live Synthetic HTTP Status Codes & Response Latency Ledger", key: "blackbox-http-status-matrix", run: () => openBlackboxHttpStatusMatrixModal() },
    { label: "Bare-Metal Linux TCP Established, TIME_WAIT, Orphan & UDP Sockets Watch", key: "host-network-tcp-established-and-tw", run: () => openHostNetworkTcpEstablishedAndTwModal() },
    { label: "Pod restartPolicy & Container terminationMessagePolicy Audit", key: "pod-restart-policy-audit", run: () => openPodRestartPolicyAuditModal() },
    { label: "Pod fsGroup, fsGroupChangePolicy (OnRootMismatch) & Supplemental GIDs", key: "pod-fsgroup-and-supplemental-gids", run: () => openPodFsgroupAndSupplementalGidsModal() },
    { label: "Live PVC Inode Utilization % Top Consumers (Exhaustion Guard)", key: "pvc-inode-utilization-top", run: () => openPvcInodeUtilizationTopModal() },
    { label: "Prometheus Live 5m HTTP API & Query Handler Request Rate Profiler", key: "prom-http-requests-rate", run: () => openPromHttpRequestsRateModal() },
    { label: "Bare-Metal Block Device Live 5m Read/Write MiB/s Throughput Profiler", key: "host-disk-read-write-bytes-rate", run: () => openHostDiskReadWriteBytesRateModal() },
    { label: "Loop 650 Landmark Seal (780 OpenAPI / 590 Live MCP / 433 Hub)", key: "seal-loop-650", run: () => openPlatformSealLoop650Modal() },
    { label: "Init-Container Image Provenance, :latest Guard & Resource Limits", key: "pod-init-container-images", run: () => openPodInitContainerImagesModal() },
    { label: "Per-Namespace Linux Capabilities Drop ALL vs Added Caps Matrix", key: "pod-capabilities-drop-matrix", run: () => openPodCapabilitiesDropMatrixModal() },
    { label: "Service Ports TCP/UDP/SCTP Protocol Mix & Named Ports Audit", key: "service-ports-protocol-audit", run: () => openServicePortsProtocolAuditModal() },
    { label: "Prometheus Per-Job Scrape Health & Slowest Scrape Latency Watch", key: "prom-scrape-errors-watch", run: () => openPromScrapeErrorsWatchModal() },
    { label: "Running Pod terminationGracePeriodSeconds Distribution & Drain Bands", key: "pod-termination-grace-distribution", run: () => openPodTerminationGraceDistributionModal() },
    { label: "Per-Namespace Container VolumeMounts Read-Only vs Read-Write Audit", key: "pod-readonly-mounts-audit", run: () => openPodReadonlyMountsAuditModal() },
    { label: "Ingress Host HTTPS TLS Coverage & Cleartext Host Detector", key: "ingress-tls-hosts-coverage", run: () => openIngressTlsHostsCoverageModal() },
    { label: "Platform Go Services 5m GC Pause Time & Live Heap-In-Use Profiler", key: "prom-go-gc-pause-watch", run: () => openPromGoGcPauseWatchModal() },
    { label: "Bare-Metal Linux 1m/5m/15m Load Average vs Logical Core Ratio", key: "host-cpu-load-per-core-ratio", run: () => openHostCpuLoadPerCoreRatioModal() },
    { label: "600-Live-MCP Landmark Seal (790 OpenAPI / 600 MCP / 443 Hub)", key: "seal-600-mcp", run: () => openPlatformSeal600McpModal() },
    { label: "Per-Namespace Container Liveness, Readiness & Startup Probes Matrix", key: "pod-liveness-readiness-matrix", run: () => openPodLivenessReadinessMatrixModal() },
    { label: "Per-Namespace CIS 5.2.5 allowPrivilegeEscalation=false Matrix", key: "pod-allow-priv-esc-matrix", run: () => openPodAllowPrivEscMatrixModal() },
    { label: "PVC Counts & Claimed GiB Capacity Distribution by StorageClass", key: "pvc-storageclass-distribution", run: () => openPvcStorageclassDistributionModal() },
    { label: "Platform Scraped Processes Open FDs % & Resident Memory Watch", key: "prom-process-fds-and-mem", run: () => openPromProcessFdsAndMemModal() },
    { label: "Per-Namespace CPU & Memory Limits-to-Requests Burst Overcommit Ratio", key: "pod-resource-ratio-overcommit", run: () => openPodResourceRatioOvercommitModal() },
    { label: "Per-Namespace CIS 5.2.6 runAsNonRoot=true Enforcement Matrix", key: "pod-runas-nonroot-matrix", run: () => openPodRunasNonrootMatrixModal() },
    { label: "Ingress TLS Termination Modes (K8s TLS Secrets vs ACME certResolver)", key: "ingress-tls-secret-refs-audit", run: () => openIngressTlsSecretRefsAuditModal() },
    { label: "Prometheus Service-Discovery Target Pool Sizes Distribution", key: "prom-targets-scrape-pool-sizes", run: () => openPromTargetsScrapePoolSizesModal() },
    { label: "Bare-Metal Physical NIC Negotiated Link Speed (Gbps) & MTU Inventory", key: "host-network-interface-speed-and-mtu", run: () => openHostNetworkInterfaceSpeedAndMtuModal() },
    { label: "800-OpenAPI / 610-Live-MCP / 453-Hub Historic Executive Seal", key: "seal-800", run: () => openPlatformSeal800Modal() },
    { label: "Per-Namespace Kubernetes QoS Class (Guaranteed/Burstable/BestEffort)", key: "pod-qos-class-matrix", run: () => openPodQosClassMatrixModal() },
    { label: "Per-Namespace CIS 5.7.2 Seccomp Profile (RuntimeDefault/Localhost)", key: "pod-seccomp-profile-matrix", run: () => openPodSeccompProfileMatrixModal() },
    { label: "FinOps Per-Namespace Live Container Disk I/O (Read+Write MiB/s)", key: "namespace-disk-io-share", run: () => openNamespaceDiskIoShareModal() },
    { label: "Bare-Metal Linux 5m vmstat Page Faults, Major Faults & Page-Ins/Outs", key: "host-memory-vmstat-page-faults", run: () => openHostMemoryVmstatPageFaultsModal() },
    { label: "Zero-Secret envFrom Bulk ConfigMap & Secret Injection Inventory", key: "pod-env-from-inventory", run: () => openPodEnvFromInventoryModal() },
    { label: "Exact Node hostPath Directory Mounts Breakdown (System vs App Scope)", key: "pod-hostpath-paths-breakdown", run: () => openPodHostpathPathsBreakdownModal() },
    { label: "Service sessionAffinity (ClientIP Stickiness vs Stateless None) Audit", key: "service-session-affinity-audit", run: () => openServiceSessionAffinityAuditModal() },
    { label: "Prometheus TSDB Live Retention Span (Days) & Storage Footprint Watch", key: "prom-tsdb-retention-watch", run: () => openPromTsdbRetentionWatchModal() },
    { label: "Bare-Metal Per-CPU-Core 5m Utilization % & Hot-Core Skew Profiler", key: "host-cpu-per-core-balance", run: () => openHostCpuPerCoreBalanceModal() },
    { label: "Deployment revisionHistoryLimit Hygiene (<=5 vs Unbounded Default 10)", key: "deployment-revision-history-audit", run: () => openDeploymentRevisionHistoryAuditModal() },
    { label: "Per-Namespace Container Image Immutable @sha256: Digest Pinning Matrix", key: "pod-image-digest-pinned-matrix", run: () => openPodImageDigestPinnedMatrixModal() },
    { label: "Longhorn Volume Allocated vs Actual Thin-Provisioned GiB Savings", key: "longhorn-volume-size-and-actual", run: () => openLonghornVolumeSizeAndActualModal() },
    { label: "Prometheus Live TSDB Head Ingestion Rate (Samples/s, Chunks/s & SymTab)", key: "prom-wal-size-and-samples", run: () => openPromWalSizeAndSamplesModal() },
    { label: "Bare-Metal Block Device Live 5m Read/Write IOPS Top Profiler", key: "host-disk-iops-read-write-top", run: () => openHostDiskIopsReadWriteTopModal() },
    { label: "Running Pod Scheduling Constraints (nodeSelector/Affinity/Tolerations)", key: "pod-node-affinity-audit", run: () => openPodNodeAffinityAuditModal() },
    { label: "Per-Namespace CIS readOnlyRootFilesystem=true Enforcement Matrix", key: "pod-readonly-rootfs-matrix", run: () => openPodReadonlyRootfsMatrixModal() },
    { label: "IngressClass Distribution (Explicit ClassName vs Legacy Annotation)", key: "ingress-class-distribution", run: () => openIngressClassDistributionModal() },
    { label: "Prometheus Per-Job Scrape Jitter Ratio & Timeout Headroom Profiler", key: "prom-targets-scrape-timeout-headroom", run: () => openPromTargetsScrapeTimeoutHeadroomModal() },
    { label: "Bare-Metal Linux Dirty Pages, Writeback, Mapped & Mlocked Memory Watch", key: "host-memory-dirty-writeback-watch", run: () => openHostMemoryDirtyWritebackWatchModal() },
    { label: "Cluster-Wide Running Container Declared containerPort Inventory", key: "pod-container-ports-inventory", run: () => openPodContainerPortsInventoryModal() },
    { label: "Per-Namespace CIS 5.1.6 automountServiceAccountToken=false Matrix", key: "pod-automount-token-matrix", run: () => openPodAutomountTokenMatrixModal() },
    { label: "StorageClass VolumeBindingMode (WFFC vs Immediate) & Expansion Matrix", key: "pvc-volume-binding-modes", run: () => openPvcVolumeBindingModesModal() },
    { label: "Prometheus Live Scraped Targets & Availability % by Namespace", key: "prom-targets-by-namespace", run: () => openPromTargetsByNamespaceModal() },
    { label: "Bare-Metal Linux 5m TCP OutSegs, Retransmit Ratio % & ListenDrops", key: "host-network-tcp-retransmits-rate", run: () => openHostNetworkTcpRetransmitsRateModal() },
    { label: "Per-Namespace Container imagePullPolicy (IfNotPresent vs Always) Matrix", key: "pod-pull-policy-matrix", run: () => openPodPullPolicyMatrixModal() },
    { label: "Per-Namespace Container hostPort Exposure Matrix (System vs App Scope)", key: "pod-host-ports-matrix", run: () => openPodHostPortsMatrixModal() },
    { label: "Per-Namespace Service Type Matrix (ClusterIP/Headless/NodePort/LB)", key: "service-clusterip-types-matrix", run: () => openServiceClusteripTypesMatrixModal() },
    { label: "Top 25 Noisiest Prometheus Scrape Target Instances by Sample Volume", key: "prom-targets-scrape-samples-top", run: () => openPromTargetsScrapeSamplesTopModal() },
    { label: "Bare-Metal Linux Committed_AS Overcommit %, Available RAM & Swap Watch", key: "host-memory-swap-and-committed-watch", run: () => openHostMemorySwapAndCommittedWatchModal() },
    { label: "Loop 700 Landmark Seal (830 OpenAPI / 640 Live MCP / 483 Hub)", key: "seal-loop-700", run: () => openPlatformSealLoop700Modal() },
    { label: "Active Ephemeral Debug Containers (kubectl debug) Watchdog", key: "pod-ephemeral-containers-watch", run: () => openPodEphemeralContainersWatchModal() },
    { label: "Per-Namespace CIS 5.2.1 Privileged Container Isolation Matrix", key: "pod-privileged-matrix", run: () => openPodPrivilegedMatrixModal() },
    { label: "Longhorn Volume Robustness (Healthy/Degraded/Faulted) & Attach State", key: "longhorn-volume-robustness-matrix", run: () => openLonghornVolumeRobustnessMatrixModal() },
    { label: "Alertmanager Receiver Integrations Notification Delivery & Fail Ledger", key: "prom-alertmanager-notifications-rate", run: () => openPromAlertmanagerNotificationsRateModal() },
    { label: "Container terminationMessagePath & Crash-Diagnostics Policy Audit", key: "pod-termination-log-paths", run: () => openPodTerminationLogPathsModal() },
    { label: "Running Pod Custom Linux Kernel sysctls & seLinuxOptions Audit", key: "pod-selinux-and-sysctls-audit", run: () => openPodSelinuxAndSysctlsAuditModal() },
    { label: "Kubernetes Endpoints Unready (notReadyAddresses) Live Watchdog", key: "endpoints-notready-watch", run: () => openEndpointsNotreadyWatchModal() },
    { label: "Prometheus Per-Job New Series Added (scrape_series_added) Churn Watch", key: "prom-targets-scrape-series-added", run: () => openPromTargetsScrapeSeriesAddedModal() },
    { label: "Bare-Metal Block Device Live 5m Read/Write Await Latency (ms) Top", key: "host-disk-await-latency-top", run: () => openHostDiskAwaitLatencyTopModal() },
    { label: "650-Live-MCP Landmark Seal (840 OpenAPI / 650 MCP / 493 Hub)", key: "seal-650-mcp", run: () => openPlatformSeal650McpModal() },
    { label: "Running Pod emptyDir Volume sizeLimit & RAM-Backed Exposure Audit", key: "pod-volume-emptydir-limits", run: () => openPodVolumeEmptydirLimitsModal() },
    { label: "Per-Namespace Dedicated vs Shared 'default' ServiceAccount Matrix", key: "pod-serviceaccount-usage-matrix", run: () => openPodServiceaccountUsageMatrixModal() },
    { label: "Per-Namespace Ingress Count, Routed Hosts & TLS Blocks Summary", key: "ingress-tls-certs-count-by-ns", run: () => openIngressTlsCertsCountByNsModal() },
    { label: "Top 25 Prometheus Scrape Targets by Post-Relabel Kept Samples", key: "prom-targets-post-relabel-top", run: () => openPromTargetsPostRelabelTopModal() },
    { label: "Per-Namespace Container startupProbe & Liveness Delay Matrix", key: "pod-startup-probe-matrix", run: () => openPodStartupProbeMatrixModal() },
    { label: "Per-Namespace Pod hostPID & hostIPC Isolation Matrix (Sys vs App)", key: "pod-host-pid-ipc-matrix", run: () => openPodHostPidIpcMatrixModal() },
    { label: "Per-Namespace PVC AccessModes (RWO / RWX / ROX) Distribution Matrix", key: "pvc-access-modes-matrix", run: () => openPvcAccessModesMatrixModal() },
    { label: "Prometheus Per-Job Relabel Drop Cardinality Savings % Profiler", key: "prom-targets-scrape-relabel-drops", run: () => openPromTargetsScrapeRelabelDropsModal() },
    { label: "Bare-Metal Physical NIC Live 5m RX & TX Throughput (Mbps) Profiler", key: "host-network-interface-rx-tx-mbps", run: () => openHostNetworkInterfaceRxTxMbpsModal() },
    { label: "Historic 850 OpenAPI / 660 MCP / 503-Audit Hub SHA-256 Executive Seal", key: "seal-850", run: () => openSeal850Modal() },
    { label: "Per-Namespace Pod terminationGracePeriodSeconds Audit (<10s / 30s / >60s)", key: "pod-termination-grace-period-audit", run: () => openPodTerminationGracePeriodAuditModal() },
    { label: "Per-Namespace Pod spec.hostNetwork Isolation Matrix (System vs App)", key: "pod-host-network-matrix", run: () => openPodHostNetworkMatrixModal() },
    { label: "Per-Namespace PVC volumeMode (Filesystem vs Block) & GiB Matrix", key: "pvc-volume-mode-matrix", run: () => openPvcVolumeModeMatrixModal() },
    { label: "Bare-Metal Kernel CPU Context Switches/s, Procs & File Descriptors", key: "host-cpu-context-switches-and-procs", run: () => openHostCpuContextSwitchesAndProcsModal() },
    { label: "Per-Namespace Pod spec.dnsPolicy Distribution Matrix", key: "pod-dns-policy-matrix", run: () => openPodDnsPolicyMatrixModal() },
    { label: "Per-Namespace Pod AppArmor Confinement & Unconfined Detector", key: "pod-apparmor-profile-matrix", run: () => openPodApparmorProfileMatrixModal() },
    { label: "Per-Namespace Service Ports, TCP/UDP/SCTP & Naming Hygiene Matrix", key: "service-port-protocols-matrix", run: () => openServicePortProtocolsMatrixModal() },
    { label: "Top 25 Slowest Prometheus Scrape Targets by Duration (ms)", key: "prom-targets-scrape-duration-top", run: () => openPromTargetsScrapeDurationTopModal() },
    { label: "Bare-Metal Linux Kernel Sockstat Socket States Summary", key: "host-network-socket-states-summary", run: () => openHostNetworkSocketStatesSummaryModal() },
    { label: "Per-Namespace Pod spec.tolerations Coverage Matrix", key: "pod-tolerations-coverage-matrix", run: () => openPodTolerationsCoverageMatrixModal() },
    { label: "Per-Namespace Pod hostPath volumeMounts ReadOnly vs Writable Matrix", key: "pod-hostpath-readonly-matrix", run: () => openPodHostpathReadonlyMatrixModal() },
    { label: "Per-Namespace PVC Phase (Bound/Pending/Lost) & Age Summary", key: "pvc-phase-and-age-summary", run: () => openPvcPhaseAndAgeSummaryModal() },
    { label: "Per-Job Prometheus Target Availability (Up Ratio %)", key: "prom-targets-up-ratio-by-job", run: () => openPromTargetsUpRatioByJobModal() },
    { label: "Bare-Metal Linux Kernel Memory Buffers, Cached & Active/Inactive GiB", key: "host-memory-buffers-and-cached-ratio", run: () => openHostMemoryBuffersAndCachedRatioModal() },
    { label: "Per-Namespace Container Image :latest / Untagged vs Pinned Matrix", key: "pod-image-tag-latest-matrix", run: () => openPodImageTagLatestMatrixModal() },
    { label: "Per-Namespace Pod User Namespaces (hostUsers: false) Isolation Matrix", key: "pod-ipc-uts-userns-matrix", run: () => openPodIpcUtsUsernsMatrixModal() },
    { label: "Per-Namespace Service externalIPs (CVE-2020-8554) & LB/NodePort Watch", key: "service-external-ips-watch", run: () => openServiceExternalIpsWatchModal() },
    { label: "Prometheus Service-Discovery Discovered Targets per Pool", key: "prom-targets-scrape-pool-targets", run: () => openPromTargetsScrapePoolTargetsModal() },
    { label: "Bare-Metal Block Device 5m I/O Busy Utilization % & Queue Profiler", key: "host-disk-utilization-busy-pct-top", run: () => openHostDiskUtilizationBusyPctTopModal() },
    { label: "Top 25 Containers by Environment Variable Count (Config Sprawl)", key: "pod-env-vars-count-top", run: () => openPodEnvVarsCountTopModal() },
    { label: "Per-Namespace Container Linux capabilities.add & Risky Caps Watch", key: "pod-capabilities-add-watch", run: () => openPodCapabilitiesAddWatchModal() },
    { label: "Cluster PVCs by StorageClass, Bound Counts & Requested GiB", key: "pvc-storageclass-reclaim-watch", run: () => openPvcStorageclassReclaimWatchModal() },
    { label: "Per-Job Prometheus Avg Scrape Duration (ms) & Scraped Samples", key: "prom-targets-scrape-interval-audit", run: () => openPromTargetsScrapeIntervalAuditModal() },
    { label: "Bare-Metal Linux 5m CPU Mode Breakdown (User/Sys/IOWait/SoftIRQ)", key: "host-cpu-softirq-and-steal-watch", run: () => openHostCpuSoftirqAndStealWatchModal() },
    { label: "Per-Namespace Container terminationMessagePolicy (FallbackToLogs) Audit", key: "pod-termination-message-policy-audit", run: () => openPodTerminationMessagePolicyAuditModal() },
    { label: "Per-Namespace Container securityContext.procMount (Default vs Unmasked)", key: "pod-proc-mount-and-masked-paths", run: () => openPodProcMountAndMaskedPathsModal() },
    { label: "Per-Namespace Ingress TLS Issuer & Traefik Security Middleware Matrix", key: "ingress-annotations-security-matrix", run: () => openIngressAnnotationsSecurityMatrixModal() },
    { label: "Prometheus TSDB Head Series, Chunks & Compaction Failure Watchdog", key: "prom-tsdb-head-series-and-chunks", run: () => openPromTsdbHeadSeriesAndChunksModal() },
    { label: "Bare-Metal Physical NIC Live 5m RX/TX Packet Errors & Drops Watchdog", key: "host-network-interface-errors-and-drops", run: () => openHostNetworkInterfaceErrorsAndDropsModal() },
    { label: "Loop 750 Landmark SHA-256 Executive Seal (880 OpenAPI / 690 MCP / 533-Hub)", key: "seal-loop-750", run: () => openSealLoop750Modal() },
    { label: "Per-Namespace Container Custom command, args & workingDir Override Audit", key: "pod-working-dir-and-args-audit", run: () => openPodWorkingDirAndArgsAuditModal() },
    { label: "Per-Namespace Container Explicit runAsUser: 0 (UID 0 Root) Watchdog", key: "pod-runas-user-zero-watch", run: () => openPodRunasUserZeroWatchModal() },
    { label: "Longhorn Node Storage Pool Capacity, Used & Reserved GiB Profiler", key: "longhorn-replica-health-ratio", run: () => openLonghornReplicaHealthRatioModal() },
    { label: "Bare-Metal Mounted ext4/xfs Filesystem Inode Utilization % Watchdog", key: "host-filesystem-inode-pressure-top", run: () => openHostFilesystemInodePressureTopModal() },
    { label: "Per-Namespace Container CPU+Memory Requests Coverage Ratio Matrix", key: "pod-resource-requests-ratio-matrix", run: () => openPodResourceRequestsRatioMatrixModal() },
    { label: "Per-Namespace Pod spec.hostAliases (/etc/hosts Injection) Watchdog", key: "pod-host-aliases-audit", run: () => openPodHostAliasesAuditModal() },
    { label: "Per-Namespace Service Headless (clusterIP=None) vs ClusterIP Matrix", key: "service-headless-vs-clusterip-matrix", run: () => openServiceHeadlessVsClusteripMatrixModal() },
    { label: "Per-Job Prometheus Peak Scrape Duration vs 15s Timeout Budget %", key: "prom-targets-scrape-timeout-pct", run: () => openPromTargetsScrapeTimeoutPctModal() },
    { label: "Bare-Metal Kernel AnonPages, Shmem, PageTables & KernelStack GiB", key: "host-memory-anon-and-shmem-watch", run: () => openHostMemoryAnonAndShmemWatchModal() },
    { label: "Historic 700 Live MCP Tools SHA-256 Executive Seal (890 OpenAPI / 543-Hub)", key: "seal-700-mcp", run: () => openSeal700McpModal() },
    { label: "Container Image Registry Host Domains Inventory (Sovereign vs External)", key: "pod-image-registry-domains", run: () => openPodImageRegistryDomainsModal() },
    { label: "Per-Namespace Pod Secret volumeMounts ReadOnly Hardening Audit", key: "pod-readonly-secret-mounts", run: () => openPodReadonlySecretMountsModal() },
    { label: "Cluster PVC Capacity Tier Histogram (<=1Gi to >200Gi)", key: "pvc-capacity-buckets-histogram", run: () => openPvcCapacityBucketsHistogramModal() },
    { label: "Per-Job Prometheus Down Scrape Targets (up==0) & Failure Rate %", key: "prom-targets-scrape-errors-rate", run: () => openPromTargetsScrapeErrorsRateModal() },
    { label: "Per-Namespace Liveness Probe failureThreshold & timeoutSeconds Audit", key: "pod-startup-and-liveness-thresholds", run: () => openPodStartupAndLivenessThresholdsModal() },
    { label: "Per-Namespace Pod hostPath Sensitive Root (/etc, /proc, /sys) Watch", key: "pod-hostpath-root-exposure", run: () => openPodHostpathRootExposureModal() },
    { label: "Per-Namespace Ingress Named vs Numeric Backend Ports & TLS Secret Matrix", key: "ingress-backend-port-types", run: () => openIngressBackendPortTypesModal() },
    { label: "Per-Job Prometheus Scrape Freshness / Staleness Lag Watchdog (sec)", key: "prom-targets-scrape-staleness-watch", run: () => openPromTargetsScrapeStalenessWatchModal() },
    { label: "Bare-Metal Block Device Live 5m Read & Write Throughput (MB/s)", key: "host-disk-read-write-throughput-mbs", run: () => openHostDiskReadWriteThroughputMbsModal() },
    { label: "HISTORIC 900 OpenAPI / 710 Live MCP / 553-Audit Hub SHA-256 Seal", key: "seal-900", run: () => openSeal900Modal() },
    { label: "Per-Namespace Pod Container Count Histogram (1 / 2 Sidecar / 3+ Multi)", key: "pod-container-count-histogram", run: () => openPodContainerCountHistogramModal() },
    { label: "Per-Namespace Pod fsGroup & fsGroupChangePolicy (OnRootMismatch) Matrix", key: "pod-fsgroup-policy-matrix", run: () => openPodFsgroupPolicyMatrixModal() },
    { label: "Per-Namespace PVC App-Ownership Labeling & Annotations Hygiene Audit", key: "pvc-labels-and-annotations-hygiene", run: () => openPvcLabelsAndAnnotationsHygieneModal() },
    { label: "Bare-Metal 1m/5m/15m Linux Load Average Normalized Per Logical Core", key: "host-cpu-load-average-per-core", run: () => openHostCpuLoadAveragePerCoreModal() },
    { label: "Per-Namespace Deployment RollingUpdate maxUnavailable=0 vs Recreate", key: "deployment-max-surge-unavailable-audit", run: () => openDeploymentMaxSurgeUnavailableAuditModal() },
    { label: "Per-Namespace Container Explicit runAsGroup (Non-Root vs GID 0)", key: "pod-runas-group-and-fsgroup-audit", run: () => openPodRunasGroupAndFsgroupAuditModal() },
    { label: "Per-Namespace Endpoints HA Fan-Out (>=2 Ready vs Single vs Zero)", key: "service-endpoints-balance-ratio", run: () => openServiceEndpointsBalanceRatioModal() },
    { label: "Per-Job Prometheus Post-Relabel Kept Series Share (%) Cardinality", key: "prom-targets-scrape-series-per-job", run: () => openPromTargetsScrapeSeriesPerJobModal() },
    { label: "Bare-Metal Linux Kernel TCP CurrEstab, Active/Passive Opens & Segs/s", key: "host-network-tcp-estab-and-listen-watch", run: () => openHostNetworkTcpEstabAndListenWatchModal() },
    { label: "Per-Namespace StatefulSet VolumeClaimTemplates & Projected GiB Audit", key: "statefulset-volume-claim-templates", run: () => openStatefulsetVolumeClaimTemplatesModal() },
    { label: "Per-Namespace Pod Projected Volume Sources (Bound SA Token / CM / Secret)", key: "pod-projected-volume-sources", run: () => openPodProjectedVolumeSourcesModal() },
    { label: "Per-Namespace Ingress Hostname TLS SAN Coverage Matrix", key: "ingress-host-tls-san-coverage", run: () => openIngressHostTlsSanCoverageModal() },
    { label: "Per-Job Prometheus Peak Single-Target Scraped Samples Spike Watchdog", key: "prom-targets-scrape-sample-limit-headroom", run: () => openPromTargetsScrapeSampleLimitHeadroomModal() },
    { label: "Bare-Metal Linux Kernel Slab Reclaimable vs Unreclaimable GiB", key: "host-memory-slab-reclaimable-ratio", run: () => openHostMemorySlabReclaimableRatioModal() },
    { label: "Per-Namespace DaemonSet updateStrategy (RollingUpdate vs OnDelete)", key: "daemonset-update-strategy-audit", run: () => openDaemonsetUpdateStrategyAuditModal() },
    { label: "Cluster Pod Volume Source Types Distribution (Projected / PVC / hostPath)", key: "pod-volume-types-security-audit", run: () => openPodVolumeTypesSecurityAuditModal() },
    { label: "Per-Namespace NetworkPolicy Blanket vs Targeted Selectors & Egress", key: "networkpolicy-pod-selector-coverage", run: () => openNetworkpolicyPodSelectorCoverageModal() },
    { label: "Per-Job Prometheus Targets, Avg Samples/Target & Avg Latency (ms)", key: "prom-targets-by-scrape-job-health", run: () => openPromTargetsByScrapeJobHealthModal() },
    { label: "Bare-Metal Linux Kernel 5m UDP Datagrams, Errors & ICMP Rate", key: "host-network-udp-and-icmp-rate", run: () => openHostNetworkUdpAndIcmpRateModal() },
    { label: "Per-Namespace CronJob Active vs Suspended & ConcurrencyPolicy Audit", key: "cronjob-schedule-and-suspend-audit", run: () => openCronjobScheduleAndSuspendAuditModal() },
    { label: "Unified Pod Kernel Namespace Isolation Scorecard (HostNS + UserNS)", key: "pod-host-ipc-pid-net-summary", run: () => openPodHostIpcPidNetSummaryModal() },
    { label: "PVC Unbound (Pending/Lost) & Stuck Terminating Finalizer Watchdog", key: "pvc-unbound-and-terminating-watch", run: () => openPvcUnboundAndTerminatingWatchModal() },
    { label: "Per-Job Prometheus Series Added vs Scraped Samples Churn Ratio (%)", key: "prom-targets-scrape-body-and-meta", run: () => openPromTargetsScrapeBodyAndMetaModal() },
    { label: "Bare-Metal Kernel Entropy Pool Bits & Continuous Boot Uptime Days", key: "host-cpu-entropy-and-boot-uptime", run: () => openHostCpuEntropyAndBootUptimeModal() },
    { label: "Per-Namespace Pod imagePullSecrets Private Registry Auth Coverage", key: "pod-image-pull-secrets-coverage", run: () => openPodImagePullSecretsCoverageModal() },
    { label: "Per-Namespace Pod ConfigMap VolumeMounts Explicit ReadOnly Audit", key: "pod-readonly-configmap-mounts", run: () => openPodReadonlyConfigmapMountsModal() },
    { label: "Per-Namespace Service internalTrafficPolicy (Local vs Cluster) Matrix", key: "service-internal-traffic-policy", run: () => openServiceInternalTrafficPolicyModal() },
    { label: "Prometheus Rule Group Evaluation Failures & Missed Iterations Watchdog", key: "prom-rule-eval-failures-watch", run: () => openPromRuleEvalFailuresWatchModal() },
    { label: "Bare-Metal Kernel HardwareCorrupted RAM, VmallocUsed & DirectMap GiB", key: "host-memory-hugepages-and-vmalloc-watch", run: () => openHostMemoryHugepagesAndVmallocWatchModal() },
    { label: "Loop 800 Landmark SHA-256 Executive Seal (930 OpenAPI / 740 MCP / 583-Hub)", key: "seal-loop-800", run: () => openSealLoop800Modal() },
    { label: "Top 25 Containers by Cumulative RestartCount (Chronic Instability)", key: "pod-restart-count-top", run: () => openPodRestartCountTopModal() },
    { label: "Exact Inventory of Running Pods Using hostNetwork / hostPID / hostIPC", key: "pod-host-pid-ipc-net-exemptions", run: () => openPodHostPidIpcNetExemptionsModal() },
    { label: "Top 25 Longhorn Volumes: Actual Disk Usage vs Provisioned Capacity GiB", key: "longhorn-volume-actual-vs-provisioned", run: () => openLonghornVolumeActualVsProvisionedModal() },
    { label: "Bare-Metal Block Device In-Flight Queue Depth & 5m Merged I/O Rates", key: "host-disk-queue-depth-and-merged-io", run: () => openHostDiskQueueDepthAndMergedIoModal() },
    { label: "Per-Namespace Pod priorityClassName & PreemptionPolicy Audit", key: "pod-priority-and-preemption-audit", run: () => openPodPriorityAndPreemptionAuditModal() },
    { label: "Pod securityContext.sysctls Safe Allowlist Compliance Audit", key: "pod-sysctls-allowlist-audit", run: () => openPodSysctlsAllowlistAuditModal() },
    { label: "Per-Namespace Ingress DefaultBackend vs Explicit Rules Audit", key: "ingress-default-backend-watch", run: () => openIngressDefaultBackendWatchModal() },
    { label: "Per-Namespace Prometheus Scrape Target Availability (Up %)", key: "prom-targets-scrape-up-by-namespace", run: () => openPromTargetsScrapeUpByNamespaceModal() },
    { label: "Bare-Metal Linux Softnet Packet Ring Processed, Drops & Squeezed/s", key: "host-network-softnet-processed-and-squeezed", run: () => openHostNetworkSoftnetProcessedAndSqueezedModal() },
    { label: "Historic 750 Live MCP Tools SHA-256 Executive Seal (940 OpenAPI / 593-Hub)", key: "seal-750-mcp", run: () => openSeal750McpModal() },
    { label: "Exact List of Running Pods with Grace Period > 60s (Drain Planning)", key: "pod-termination-grace-over-60s-list", run: () => openPodTerminationGraceOver60sListModal() },
    { label: "Exact List of Running Pods Lacking Explicit Seccomp Profile", key: "pod-seccomp-unconfined-list", run: () => openPodSeccompUnconfinedListModal() },
    { label: "Top 25 Cluster PVCs Ranked by Requested Storage Capacity (GiB)", key: "pvc-storage-capacity-top", run: () => openPvcStorageCapacityTopModal() },
    { label: "Exact List of Down Prometheus Scrape Targets (up == 0)", key: "prom-targets-scrape-up-by-job-down-list", run: () => openPromTargetsScrapeUpByJobDownListModal() },
    { label: "Running Containers OOMKilled / Exit-137 History Watchdog", key: "pod-oomkilled-history-watch", run: () => openPodOomkilledHistoryWatchModal() },
    { label: "Per-Namespace Effective runAsNonRoot Resolution Matrix", key: "pod-nonroot-effective-matrix", run: () => openPodNonrootEffectiveMatrixModal() },
    { label: "Per-Namespace Service ClientIP SessionAffinity & Timeout Audit", key: "service-session-affinity-timeout-audit", run: () => openServiceSessionAffinityTimeoutAuditModal() },
    { label: "Prometheus TSDB WAL Corruptions, Truncations & Fsync Durability", key: "prom-tsdb-wal-corruptions-and-truncations", run: () => openPromTsdbWalCorruptionsAndTruncationsModal() },
    { label: "Bare-Metal Per-Core Kernel/IRQ/SoftIRQ Overhead % Hot-Core Detector", key: "host-cpu-irq-and-steal-top-cores", run: () => openHostCpuIrqAndStealTopCoresModal() },
    { label: "Historic 950 OpenAPI 3.1 / 760 Live MCP / 603-Hub SHA-256 Executive Seal", key: "seal-950", run: () => openSeal950Modal() },
    { label: "Per-Namespace Pod Termination Log FallbackToLogsOnError Coverage Audit", key: "pod-termination-log-fallback-list", run: () => openPodTerminationLogFallbackListModal() },
    { label: "Per-Namespace Effective SeccompProfile Resolution Matrix", key: "pod-seccomp-explicit-audit", run: () => openPodSeccompExplicitAuditModal() },
    { label: "Per-StorageClass Bound PVC VolumeMode (Filesystem vs Block) & RWX Summary", key: "pvc-bound-volume-modes-summary", run: () => openPvcBoundVolumeModesSummaryModal() },
    { label: "Bare-Metal Linux Netfilter Conntrack Table Utilization Ratio & Headroom", key: "host-network-conntrack-ratio-watch", run: () => openHostNetworkConntrackRatioWatchModal() },
    { label: "Cluster Evicted & Failed Pods Forensics Watchdog", key: "pod-evicted-and-failed-watch", run: () => openPodEvictedAndFailedWatchModal() },
    { label: "Container ImagePullBackOff / CrashLoopBackOff Waiting Errors Watchdog", key: "pod-image-pull-backoff-watch", run: () => openPodImagePullBackoffWatchModal() },
    { label: "Active Namespaces NetworkPolicy Coverage Gaps Audit", key: "networkpolicy-namespace-gaps-list", run: () => openNetworkpolicyNamespaceGapsListModal() },
    { label: "Alertmanager Silences State Breakdown (Active / Pending / Expired)", key: "prom-alertmanager-silences-summary", run: () => openPromAlertmanagerSilencesSummaryModal() },
    { label: "Bare-Metal Hardware hwmon Temperature Sensors Watchdog (°C)", key: "host-cpu-thermal-and-throttle-watch", run: () => openHostCpuThermalAndThrottleWatchModal() },
    { label: "Paused & Stalled Deployment Rollouts Watchdog", key: "deployment-paused-rollouts-watch", run: () => openDeploymentPausedRolloutsWatchModal() },
    { label: "Per-Namespace PSS capabilities.drop=['ALL'] Compliance Audit", key: "pod-capabilities-drop-all-audit", run: () => openPodCapabilitiesDropAllAuditModal() },
    { label: "LoadBalancer & NodePort Services External Ingress Watch", key: "service-loadbalancer-ingress-watch", run: () => openServiceLoadbalancerIngressWatchModal() },
    { label: "Prometheus TSDB Compactions & Failure Durability Ledger", key: "prom-tsdb-compactions-summary", run: () => openPromTsdbCompactionsSummaryModal() },
    { label: "Bare-Metal Linux VM Major/Minor Page-Fault & Paging Rate Watchdog", key: "host-memory-page-faults-rate-watch", run: () => openHostMemoryPageFaultsRateWatchModal() },
    { label: "StatefulSet OrderedReady vs Parallel Policy & Readiness Audit", key: "statefulset-ordered-vs-parallel-audit", run: () => openStatefulsetOrderedVsParallelAuditModal() },
    { label: "CIS 5.1.6 Per-Namespace Explicit automountServiceAccountToken=false Audit", key: "pod-automount-token-explicit-audit", run: () => openPodAutomountTokenExplicitAuditModal() },
    { label: "Ingress TLS Secret Presence & Plaintext Route Watchdog", key: "ingress-tls-secret-presence-audit", run: () => openIngressTlsSecretPresenceAuditModal() },
    { label: "Prometheus Rule Groups Missed Evaluation Iterations Watchdog", key: "prom-rule-group-missed-iterations", run: () => openPromRuleGroupMissedIterationsModal() },
    { label: "Bare-Metal Linux Kernel PageTables, KernelStack & SUnreclaim Overhead", key: "host-memory-kernel-pagetables-overhead", run: () => openHostMemoryKernelPagetablesOverheadModal() },
    { label: "CronJob ConcurrencyPolicy (Forbid/Replace/Allow) & History Limits Audit", key: "cronjob-concurrency-policy-audit", run: () => openCronjobConcurrencyPolicyAuditModal() },
    { label: "Per-Namespace Running Container ReadinessProbe Coverage Audit", key: "pod-readiness-probe-coverage-audit", run: () => openPodReadinessProbeCoverageAuditModal() },
    { label: "Cluster PVC Access Modes Breakdown (RWO / RWX / ROX / RWOP) & GiB", key: "pvc-access-modes-breakdown-audit", run: () => openPvcAccessModesBreakdownAuditModal() },
    { label: "Top 10 Prometheus HTTP API Handlers by Request Volume", key: "prom-http-requests-handler-summary", run: () => openPromHttpRequestsHandlerSummaryModal() },
    { label: "Bare-Metal Physical NIC 5m Rx/Tx Throughput (KB/s & Mbps)", key: "host-network-physical-nic-throughput", run: () => openHostNetworkPhysicalNicThroughputModal() },
    { label: "Per-Namespace Running Container LivenessProbe Coverage Audit", key: "pod-liveness-probe-coverage-audit", run: () => openPodLivenessProbeCoverageAuditModal() },
    { label: "Exact Inventory of Running Privileged Containers (System vs App)", key: "pod-privileged-containers-watch", run: () => openPodPrivilegedContainersWatchModal() },
    { label: "Zero-Ready-Endpoints Selector Service Blackhole Detector", key: "service-endpoint-port-mismatch-watch", run: () => openServiceEndpointPortMismatchWatchModal() },
    { label: "Prometheus TSDB Head Series, Chunks Ratio & GC Cardinality Watchdog", key: "prom-tsdb-head-series-growth-watch", run: () => openPromTsdbHeadSeriesGrowthWatchModal() },
    { label: "Bare-Metal Linux 5m Context Switches, Interrupts & Fork Rate", key: "host-cpu-context-switch-rate-watch", run: () => openHostCpuContextSwitchRateWatchModal() },
    { label: "Historic Loop 850 SHA-256 Executive Seal (980 OpenAPI / 790 MCP / 633-Hub)", key: "seal-loop-850", run: () => openSealLoop850Modal() },
    { label: "DaemonSet Tolerations, Control-Plane Coverage & Node Readiness Audit", key: "daemonset-tolerations-coverage-audit", run: () => openDaemonsetTolerationsCoverageAuditModal() },
    { label: "Running Pod hostPath Mounts & Sensitive Host Directories Audit", key: "pod-hostpath-mount-paths-audit", run: () => openPodHostpathMountPathsAuditModal() },
    { label: "Pending & Lost PersistentVolumeClaims Age Watchdog", key: "pvc-pending-claims-age-watch", run: () => openPvcPendingClaimsAgeWatchModal() },
    { label: "Bare-Metal Linux TCP TIME_WAIT, Orphan & Allocated Sockets Watchdog", key: "host-network-tcp-tw-and-orphan-watch", run: () => openHostNetworkTcpTwAndOrphanWatchModal() },
    { label: "Per-Namespace Running Container StartupProbe Adoption Audit", key: "pod-startup-probe-coverage-audit", run: () => openPodStartupProbeCoverageAuditModal() },
    { label: "Exact Inventory of Writable RootFS Running Containers", key: "pod-readonly-rootfs-explicit-audit", run: () => openPodReadonlyRootfsExplicitAuditModal() },
    { label: "Headless Services (clusterIP=None) & publishNotReadyAddresses Audit", key: "service-clusterip-none-audit", run: () => openServiceClusteripNoneAuditModal() },
    { label: "Alertmanager Notifications Sent & Failed by Integration", key: "prom-alertmanager-notifications-total", run: () => openPromAlertmanagerNotificationsTotalModal() },
    { label: "Bare-Metal Top-10 Block Devices 5m Weighted I/O Queue-Time Watchdog", key: "host-disk-io-time-weighted-watch", run: () => openHostDiskIoTimeWeightedWatchModal() },
    { label: "Historic 800 Live MCP Tools SHA-256 Executive Seal (990 OpenAPI / 643-Hub)", key: "seal-800-mcp", run: () => openSeal800McpModal() },
    { label: "Zero-Secret Per-Namespace Container envFrom Sources Audit", key: "pod-container-envfrom-sources-audit", run: () => openPodContainerEnvfromSourcesAuditModal() },
    { label: "Exact Inventory of Running hostNetwork=true Pods (System vs Workload)", key: "pod-hostnetwork-exemptions-list", run: () => openPodHostnetworkExemptionsListModal() },
    { label: "PVC Effective StorageClass ReclaimPolicy (Retain vs Delete) Distribution", key: "pvc-reclaim-policy-distribution", run: () => openPvcReclaimPolicyDistributionModal() },
    { label: "Bare-Metal Linux 5m CPU Mode Breakdown (User / System / IOWait / Idle)", key: "host-cpu-iowait-ratio-watch", run: () => openHostCpuIowaitRatioWatchModal() },
    { label: "Deployment minReadySeconds Rollout Soak-Time & ProgressDeadline Audit", key: "deployment-min-ready-seconds-audit", run: () => openDeploymentMinReadySecondsAuditModal() },
    { label: "Per-Namespace Pod fsGroup, OnRootMismatch & SupplementalGroups Audit", key: "pod-supplemental-groups-audit", run: () => openPodSupplementalGroupsAuditModal() },
    { label: "Ingress HTTP Rule pathType Distribution (Prefix / Exact / ImplSpecific)", key: "ingress-path-type-distribution", run: () => openIngressPathTypeDistributionModal() },
    { label: "Prometheus Fleet-Wide Scrape Latency p95 / Max / Avg (ms) Watchdog", key: "prom-scrape-duration-p95-watch", run: () => openPromScrapeDurationP95WatchModal() },
    { label: "Bare-Metal Linux MemAvailable vs MemTotal & Cached RAM Headroom", key: "host-memory-available-ratio-watch", run: () => openHostMemoryAvailableRatioWatchModal() },
    { label: "GRAND HISTORIC 1,000 OpenAPI 3.1 / 810 Live MCP / 653-Hub SHA-256 Executive Seal", key: "seal-1000", run: () => openSeal1000Modal() },
    { label: "Per-Namespace Running Pod QoS Class Breakdown (Guaranteed / Burstable / BestEffort)", key: "pod-qos-class-breakdown-audit", run: () => openPodQosClassBreakdownAuditModal() },
    { label: "Running Pod InitContainer Images (:latest Risk & Resource Limits) Audit", key: "pod-init-container-images-audit", run: () => openPodInitContainerImagesAuditModal() },
    { label: "Mounted vs Unmounted/Orphaned PersistentVolumeClaims Audit", key: "pvc-mounted-vs-unmounted-audit", run: () => openPvcMountedVsUnmountedAuditModal() },
    { label: "Prometheus TSDB Head Chunks Active, Created, Removed & Churn Ratio", key: "prom-tsdb-head-chunks-ratio", run: () => openPromTsdbHeadChunksRatioModal() },
    { label: "Running Container volumeMounts subPath & ConfigMap Reload Caveats Audit", key: "pod-volume-subpath-usage-audit", run: () => openPodVolumeSubpathUsageAuditModal() },
    { label: "Per-Namespace Immutable @sha256: Digest vs Mutable :tag Images Audit", key: "pod-image-digest-vs-tag-audit", run: () => openPodImageDigestVsTagAuditModal() },
    { label: "Per-Namespace NetworkPolicy Egress vs Ingress-Only Confinement Audit", key: "networkpolicy-egress-rules-audit", run: () => openNetworkpolicyEgressRulesAuditModal() },
    { label: "Prometheus Service Discovery Discovered Targets per Scrape Config Pool", key: "prom-sd-discovered-targets-by-config", run: () => openPromSdDiscoveredTargetsByConfigModal() },
    { label: "Bare-Metal Linux Open File-Descriptors & Cryptographic Entropy Pool Watch", key: "host-filefd-headroom-watch", run: () => openHostFilefdHeadroomWatchModal() },
    { label: "Running Container preStop & postStart Graceful Lifecycle Hooks Inventory", key: "pod-container-lifecycle-hooks-list", run: () => openPodContainerLifecycleHooksListModal() },
    { label: "Actionable Inventory of Containers Lacking Effective runAsNonRoot=true", key: "pod-runas-nonroot-explicit-list", run: () => openPodRunasNonrootExplicitListModal() },
    { label: "StorageClass Single-Default Hygiene, Provisioner & Expansion Audit", key: "pvc-storageclass-default-audit", run: () => openPvcStorageclassDefaultAuditModal() },
    { label: "Prometheus PromQL Engine Query Concurrency & Samples Processed Watch", key: "prom-engine-queries-concurrency", run: () => openPromEngineQueriesConcurrencyModal() },
    { label: "Bare-Metal Linux L2 ARP / Neighbor Cache Entries by Interface", key: "host-network-arp-and-neigh-watch", run: () => openHostNetworkArpAndNeighWatchModal() },
    { label: "Zero-Secret Container Env Sources (Downward API / CM / Secret / Literal)", key: "pod-env-valuefrom-fieldref-audit", run: () => openPodEnvValuefromFieldrefAuditModal() },
    { label: "Exact Inventory of Containers Missing allowPrivilegeEscalation=false", key: "pod-allow-priv-escalation-list", run: () => openPodAllowPrivEscalationListModal() },
    { label: "ExternalName Services SSRF Guardrail & Service Type Distribution", key: "service-external-name-audit", run: () => openServiceExternalNameAuditModal() },
    { label: "Prometheus PromQL Engine Execution Slices & Query-Log Status", key: "prom-engine-query-log-status", run: () => openPromEngineQueryLogStatusModal() },
    { label: "Bare-Metal Top Block Devices 5m Read & Write IOPS Watchdog", key: "host-disk-reads-writes-completed-watch", run: () => openHostDiskReadsWritesCompletedWatchModal() },
    { label: "Exact Inventory of Containers With imagePullPolicy=Always", key: "pod-container-imagepull-always-list", run: () => openPodContainerImagepullAlwaysListModal() },
    { label: "RAM-Backed emptyDir (medium=Memory) & Unbounded tmpfs Watchdog", key: "pod-empty-dir-memory-medium-watch", run: () => openPodEmptyDirMemoryMediumWatchModal() },
    { label: "Ingress Overlapping Host + Path Duplicate Routing Conflict Detector", key: "ingress-duplicate-hosts-watch", run: () => openIngressDuplicateHostsWatchModal() },
    { label: "Prometheus TSDB On-Disk Blocks Loaded & Retention Span (Days)", key: "prom-tsdb-blocks-loaded-summary", run: () => openPromTsdbBlocksLoadedSummaryModal() },
    { label: "Bare-Metal Linux 1m/5m/15m Load Averages vs Logical CPU Cores", key: "host-cpu-load-vs-cores-watch", run: () => openHostCpuLoadVsCoresWatchModal() },
    { label: "Exact Inventory of Running Pods With Grace Period < 10s (Abrupt Kill Risk)", key: "pod-termination-grace-zero-list", run: () => openPodTerminationGraceZeroListModal() },
    { label: "Per-Namespace Explicit Non-Root runAsGroup (>0) vs GID 0 Audit", key: "pod-runas-group-explicit-list", run: () => openPodRunasGroupExplicitListModal() },
    { label: "PVCs Missing Explicit StorageClassName (Static/Legacy Bindings) Watch", key: "pvc-bound-without-storageclass-watch", run: () => openPvcBoundWithoutStorageclassWatchModal() },
    { label: "Prometheus TSDB Symbol-Table Memory Size & Series Churn Ledger", key: "prom-tsdb-symbol-table-watch", run: () => openPromTsdbSymbolTableWatchModal() },
    { label: "Bare-Metal Linux 5m ICMP InErrors, InMsgs & OutMsgs Rate Watchdog", key: "host-network-icmp-errors-rate-watch", run: () => openHostNetworkIcmpErrorsRateWatchModal() },
    { label: "Live 30d/90d Capacity Runway Forecast & ExternalSecrets Audit", key: "forecast", run: () => { state.liveTab = "nodes"; navigate("live-cluster"); } },
    { label: "Live FinOps Right-Sizing YAML Patches & Namespace Showback", key: "rightsizing", run: () => { state.finopsTab = "rightsizing"; navigate("finops"); } },
    { label: "Live Workload Probes Audit, Stuck Pods, CPU Throttling & QoS", key: "throttling", run: () => { state.liveTab = "workloads"; navigate("live-cluster"); } },
    { label: `${t("newResource")} — Virtual Machine (KubeVirt KVM)`, key: "vm", run: () => openCreateView("vm") },
    { label: `${t("newResource")} — Private VPC (Kube-OVN Dual-Stack IPv4/IPv6)`, key: "network", run: () => openCreateView("network") },
    { label: `${t("newResource")} — Block Volume (Longhorn / LINSTOR)`, key: "volume", run: () => openCreateView("volume") },
    { label: `${t("newResource")} — Cloud Firewall Policy`, key: "firewall", run: () => openCreateView("firewall") },
    { label: `${t("newResource")} — Managed PostgreSQL (CNPG + Replicas/Fork/Upgrade)`, key: "postgres", run: () => openCreateView("postgres") },
    { label: `${t("newResource")} — Managed Valkey 8 Cache`, key: "valkey", run: () => openCreateView("valkey") },
    { label: `${t("newResource")} — Managed ClickHouse OLAP`, key: "clickhouse", run: () => openCreateView("clickhouse") },
    { label: `${t("newResource")} — Managed MariaDB 11.8`, key: "mariadb", run: () => openCreateView("mariadb") },
    { label: `${t("newResource")} — Managed Apache Kafka 4 KRaft`, key: "kafka", run: () => openCreateView("kafka") },
    { label: `${t("newResource")} — Managed RabbitMQ 4`, key: "rabbitmq", run: () => openCreateView("rabbitmq") },
    { label: `${t("newResource")} — Managed NATS JetStream`, key: "nats", run: () => openCreateView("nats") },
    { label: `${t("newResource")} — Managed OpenSearch 3`, key: "opensearch", run: () => openCreateView("opensearch") },
    { label: `${t("newResource")} — Managed Qdrant Vector DB (Apache-2.0)`, key: "qdrant", run: () => openCreateView("qdrant") },
    { label: `${t("newResource")} — Managed FerretDB (MongoDB-Compatible over CNPG)`, key: "ferretdb", run: () => openCreateView("ferretdb") },
    { label: `${t("newResource")} — Managed Kubernetes (Kamaji + CAPI Node Pools)`, key: "kubernetes", run: () => openCreateView("kubernetes") },
    { label: `${t("newResource")} — S3 Object Bucket (Garage COSI / SeaweedFS)`, key: "bucket", run: () => openCreateView("bucket") },
    { label: `${t("newResource")} — L4 / L7 HTTPS Load Balancer (MetalLB / Traefik TLS)`, key: "loadbalancer", run: () => openCreateView("loadbalancer") },
    { label: `${t("newResource")} — Floating Public IP (IPv4 / IPv6)`, key: "public_ip", run: () => openCreateView("public_ip") },
    { label: `${t("newResource")} — Disposable KubeVirt CI Runner (GitHub Actions)`, key: "runner", run: () => openCreateView("runner") },
    { label: "Sync Live Data-Plane State & Host Capacity Now (/v1/sync/run)", key: "sync-live", run: async () => { try { const s = await apiRequest("POST", "/sync/run", {}); toast(`Synced ${(s.resources && s.resources.synced) || 0} live resource(s)`, "ok"); await refreshCoreData(); renderView(); } catch (e) { toast(String(e.message || e), "err"); } } },
    { label: "Sovereign AI Inference Playground, EUR Metering & RAG Workbench", key: "ai-rag", run: () => navigate("ai-hub") },
    { label: "Extensible SwirlCatalogPackage Registry & Project Installs", key: "catalog-packages", run: () => navigate("apps") },
    { label: "GitHub Actions Ephemeral Runner Broker & actions/cache v2", key: "runner-broker", run: () => { state.devTab = "runners"; navigate("dev-studio"); } },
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
    const rttBtn = el("button", {
      id: "live-rtt-pill",
      class: "pill pill-info",
      type: "button",
      style: "cursor:pointer;border:none;font-size:11.5px",
      title: "Click to open 6-Backend Live Latency Benchmark",
      text: "Backends: …",
      onclick: () => openBackendLatencyModal(),
    });
    pill.parentNode.insertBefore(pulseBtn, badge);
    pill.parentNode.insertBefore(rttBtn, badge);
    const updatePulse = async () => {
      try {
        const [al, a3, lat] = await Promise.all([
          apiGet("/v1/live/alerts").catch(() => null),
          apiGet("/v1/live/apps").catch(() => null),
          apiGet("/v1/live/status/latency").catch(() => null),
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
        if (lat && lat.available && lat.summary) {
          const okB = lat.summary.backendsHealthy ?? lat.summary.healthyCount ?? 0;
          const totB = lat.summary.backendsConfigured ?? lat.summary.probedCount ?? 0;
          const avgMs = lat.summary.avgRttMs ?? 0;
          rttBtn.className = `pill ${okB === totB && totB > 0 ? (avgMs > 500 ? "pill-warn" : "pill-ok") : "pill-warn"}`;
          rttBtn.textContent = `${okB}/${totB} Live · ${Math.round(avgMs)}ms`;
          const tip = (lat.backends || []).map((b) => `${b.backend}: ${b.healthy ? "OK" : "ERR"} (${b.rttMs ?? "—"}ms)`).join(" · ");
          if (tip) rttBtn.title = `6-Backend Live RTT — ${tip}`;
        } else {
          rttBtn.className = "pill pill-muted";
          rttBtn.textContent = "Backends";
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
          safeStorageSet("swirl_console_org", state.org);
          safeStorageSet("swirl_console_project", state.project);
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
    ["metrics", "Live Metrics"],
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
        actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Reboot", onclick: () => openVmRebootModal(res) }));
        actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Volumes", onclick: () => openVmVolumesModal(res) }));
        actions.appendChild(el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "IMDS",
          onclick: async () => {
            errSlot.textContent = "";
            try {
              const doc = await apiGet(`${scopeBase()}/resources/${encodeURIComponent(res.id)}/imds`);
              openModal(`VM Instance Metadata (IMDS) — ${res.name}`, el("div", null,
                el("div", { class: "callout ok", style: "margin-bottom:8px", text: `Link-local endpoint: ${doc.linkLocalEndpoint} · ssh_pwauth: false` }),
                renderCodeBox(doc.json || JSON.stringify(doc["meta-data"], null, 2), "json"),
              ), [
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy JSON", onclick: () => copyText(doc.json || "", "IMDS metadata") }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
            } catch (e) { errSlot.appendChild(renderActionableError(e)); }
          },
        }));
        actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: t("rebuild"), onclick: () => openRebuildModal(res) }));
        actions.appendChild(el("button", {
          class: "btn btn-sm btn-primary",
          type: "button",
          text: "Console",
          onclick: async () => {
            errSlot.textContent = "";
            try {
              const s = await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/console-session`, { protocol: "serial", ttl_seconds: 600 });
              const origin = window.location ? window.location.origin : "";
              const cmd = `./install.sh --cloud --api-url ${origin} --org ${state.org} --project ${state.project} vm console ${res.id} --protocol serial --connect`;
              const protoBadge = el("span", { class: "badge", text: "disconnected" });
              const termOut = el("pre", { class: "code-box", style: "margin-top:8px;min-height:140px;max-height:260px;overflow:auto;white-space:pre-wrap", text: "Click Connect Live Serial to upgrade via RFC 6455 WebSocket (ticket sent via Sec-WebSocket-Protocol, never in URL)." });
              const inputEl = el("input", { class: "input", type: "text", placeholder: "Send line to VM serial console (Enter)...", disabled: true });
              let activeWs = null;
              let ticketConsumed = false;
              const disconnectWs = () => {
                if (activeWs) {
                  try { activeWs.close(); } catch (_e) {}
                  activeWs = null;
                }
                inputEl.disabled = true;
              };
              const connectWs = async () => {
                disconnectWs();
                let ticket = s.ticket;
                let wsPath = s.session.websocket_path;
                if (ticketConsumed) {
                  const fresh = await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/console-session`, { protocol: "serial", ttl_seconds: 600 });
                  ticket = fresh.ticket;
                  wsPath = fresh.session.websocket_path;
                }
                ticketConsumed = true;
                if (typeof window.WebSocket !== "function") {
                  protoBadge.textContent = "WebSocket unsupported in this browser";
                  return;
                }
                const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
                const wsUrl = `${proto}//${window.location.host}${wsPath}`;
                protoBadge.textContent = "connecting...";
                termOut.textContent = "";
                const ws = new window.WebSocket(wsUrl, ["swirl-console.v1", `swirl-ticket.${ticket}`]);
                ws.binaryType = "arraybuffer";
                activeWs = ws;
                ws.onopen = () => {
                  protoBadge.textContent = "connected (serial)";
                  inputEl.disabled = false;
                  inputEl.focus();
                };
                ws.onmessage = (ev) => {
                  const text = typeof ev.data === "string"
                    ? ev.data
                    : (typeof window.TextDecoder === "function"
                      ? new window.TextDecoder("utf-8").decode(new Uint8Array(ev.data))
                      : String(ev.data));
                  termOut.textContent = (termOut.textContent + text).slice(-32768);
                  termOut.scrollTop = termOut.scrollHeight;
                };
                ws.onerror = () => {
                  protoBadge.textContent = "unavailable (requires --driver kubectl + KubeVirt)";
                };
                ws.onclose = (ev) => {
                  if (protoBadge.textContent === "connected (serial)") {
                    protoBadge.textContent = `closed (${ev.code || 1000})`;
                  }
                  inputEl.disabled = true;
                  activeWs = null;
                };
              };
              inputEl.addEventListener("keydown", (ev) => {
                if (ev.key === "Enter" && activeWs && activeWs.readyState === 1) {
                  activeWs.send(`${inputEl.value}\n`);
                  inputEl.value = "";
                }
              });
              const bodyNode = el("div", null,
                el("div", { class: "secret-once" },
                  el("strong", { text: "Single-use SHA-256 console ticket (expires " + formatDate(s.session.expires_at) + " · logged to audit_events):" }),
                  el("pre", { class: "code-box", style: "margin-top:8px", text: cmd }),
                ),
                el("div", { style: "display:flex;align-items:center;justify-content:space-between;margin-top:12px;gap:8px" },
                  el("strong", { text: "Live KubeVirt Serial WebSocket Stream" }),
                  protoBadge,
                ),
                termOut,
                el("div", { style: "display:flex;gap:8px;margin-top:8px" },
                  inputEl,
                  el("button", { class: "btn btn-sm", type: "button", text: "Send", onclick: () => { if (activeWs && activeWs.readyState === 1) { activeWs.send(`${inputEl.value}\n`); inputEl.value = ""; } } }),
                ),
              );
              openModal(`Audited Serial Console — ${res.name}`, bodyNode, [
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Connect Live Serial", onclick: () => { connectWs().catch((e) => { protoBadge.textContent = "error"; termOut.textContent = String(e.message || e); }); } }),
                el("button", { class: "btn btn-sm", type: "button", text: "VNC Ticket", onclick: async () => {
                  try {
                    const v = await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/console-session`, { protocol: "vnc", ttl_seconds: 600 });
                    await copyText(`./install.sh --cloud --api-url ${origin} --org ${state.org} --project ${state.project} vm console ${res.id} --protocol vnc`, "VNC console CLI");
                  } catch (e) { toast(String(e.message || e), "error"); }
                } }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy CLI", onclick: () => copyText(cmd, "Console ticket CLI") }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ], disconnectWs);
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
        actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Read Replicas", onclick: () => openPgReplicasModal(res) }));
        actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Major Upgrade", onclick: () => openPgUpgradeModal(res) }));
        actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Instant Fork", onclick: () => openPgForkModal(res) }));
        actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Live Metrics", onclick: () => openPgMetricsModal(res) }));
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
              downloadFile(`${res.name}-oidc-kubeconfig.yaml`, k.kubeconfig_yaml || k.yaml || "", "text/yaml");
              toast(`Downloaded zero-static-cert Keycloak OIDC kubeconfig for ${res.name}`, "ok");
            } catch (e) { errSlot.appendChild(renderActionableError(e)); }
          },
        }));
        actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Node Pools", onclick: () => openK8sNodePoolsModal(res) }));
        actions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "K8s Upgrade", onclick: () => openK8sUpgradeModal(res) }));
        actions.appendChild(el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Tenant Add-ons (CCM/CSI)",
          onclick: async () => {
            errSlot.textContent = "";
            try {
              const ad = await apiGet(`${scopeBase()}/resources/${encodeURIComponent(res.id)}/addons`);
              const bodyEl = el("div", null,
                el("div", { class: "callout ok", style: "margin-bottom:8px", text: `Includes: ${(ad.addons || []).join(", ")}. Apply inside the tenant cluster using your OIDC kubeconfig.` }),
                el("div", { class: "mono", style: "margin-bottom:8px", text: ad.apply_command || "" }),
                el("pre", { class: "code-box", style: "max-height:320px;overflow:auto", text: ad.yaml || "" }),
              );
              openModal(`Tenant Cluster Add-ons — ${res.name}`, bodyEl, [
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Download YAML", onclick: () => downloadFile(`${res.name}-addons.yaml`, ad.yaml || "", "text/yaml") }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(ad.yaml || "", "Tenant add-ons YAML") }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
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
      if (res.endpoints && Object.keys(res.endpoints).length) {
        body.appendChild(el("div", { class: "card", style: "margin-bottom:12px" },
          el("div", { class: "card-header" },
            el("strong", { text: "Live Synced Endpoints" }),
            el("span", { class: "pill pill-ok", text: res.last_synced_at ? `Synced ${formatDate(res.last_synced_at)}` : "Live" }),
          ),
          buildTable(["Endpoint Field", "Live Value"],
            Object.entries(res.endpoints).map(([k, v]) => [cellMono(k), cellMono(typeof v === "object" ? JSON.stringify(v) : String(v))])),
        ));
      }
      if (["postgres", "valkey", "clickhouse", "mariadb", "kafka", "rabbitmq", "nats", "opensearch", "qdrant", "ferretdb", "bucket"].includes(res.kind)) {
        const ns = `tenant-${state.org}-${state.project}`;
        const host = `${res.name}.${ns}.svc.cluster.local`;
        const connTemplates = {
          postgres: { masked: `postgresql://app:********@${host}:5432/${res.name.replace(/-/g, "_")}?sslmode=require`, revealed: `postgresql://app:<vault:apps/${state.org}/${state.project}/${res.name}#password>@${host}:5432/${res.name.replace(/-/g, "_")}?sslmode=require`, vault: `apps/${state.org}/${state.project}/${res.name}/database` },
          valkey: { masked: `rediss://:********@${host}:6379/0`, revealed: `rediss://:<vault:apps/${state.org}/${state.project}/${res.name}#password>@${host}:6379/0`, vault: `apps/${state.org}/${state.project}/${res.name}/valkey` },
          clickhouse: { masked: `https://app:********@${host}:8443/${res.name.replace(/-/g, "_")}`, revealed: `https://app:<vault:apps/${state.org}/${state.project}/${res.name}#password>@${host}:8443/${res.name.replace(/-/g, "_")}`, vault: `apps/${state.org}/${state.project}/${res.name}/clickhouse` },
          mariadb: { masked: `mysql://app:********@${host}:3306/${res.name.replace(/-/g, "_")}?tls=true`, revealed: `mysql://app:<vault:apps/${state.org}/${state.project}/${res.name}#password>@${host}:3306/${res.name.replace(/-/g, "_")}?tls=true`, vault: `apps/${state.org}/${state.project}/${res.name}/mariadb` },
          kafka: { masked: `kafka+ssl://${host}:9092 (KRaft SASL/SCRAM)`, revealed: `KAFKA_BOOTSTRAP_SERVERS=${host}:9092`, vault: `apps/${state.org}/${state.project}/${res.name}/kafka` },
          rabbitmq: { masked: `amqps://app:********@${host}:5671/`, revealed: `amqps://app:<vault:apps/${state.org}/${state.project}/${res.name}#password>@${host}:5671/`, vault: `apps/${state.org}/${state.project}/${res.name}/rabbitmq` },
          nats: { masked: `nats://${host}:4222 (JetStream enabled)`, revealed: `NATS_URL=nats://${host}:4222`, vault: `apps/${state.org}/${state.project}/${res.name}/nats` },
          opensearch: { masked: `https://admin:********@${host}:9200`, revealed: `https://admin:<vault:apps/${state.org}/${state.project}/${res.name}#password>@${host}:9200`, vault: `apps/${state.org}/${state.project}/${res.name}/opensearch` },
          qdrant: { masked: `http://${host}:6333 (gRPC :6334 · Apache-2.0 Vector DB)`, revealed: `QDRANT_URL=http://${host}:6333`, vault: `apps/${state.org}/${state.project}/${res.name}/qdrant` },
          ferretdb: { masked: `mongodb://app:********@${host}:27017/app (Apache-2.0 over CNPG)`, revealed: `mongodb://app:<vault:apps/${state.org}/${state.project}/${res.name}#password>@${host}:27017/app`, vault: `apps/${state.org}/${state.project}/${res.name}/ferretdb` },
          bucket: { masked: `s3://${res.name} (COSI Garage/SeaweedFS · TLS-only)`, revealed: `AWS_ENDPOINT_URL=https://s3.${res.region}.swirl.internal AWS_DEFAULT_REGION=${res.region} BUCKET=${res.name}`, vault: `apps/${state.org}/${state.project}/${res.name}/s3` },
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
    } else if (tab === "metrics") {
      const m = await apiGet(`${scopeBase()}/resources/${encodeURIComponent(res.id)}/metrics`);
      body.textContent = "";
      const mv = m.metrics || {};
      body.appendChild(el("div", { class: "kpi-grid" },
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "CPU (5m avg)" }), el("div", { class: "kpi-value", style: "font-size:16px", text: mv.cpuCores != null ? `${mv.cpuCores} cores` : "—" })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Memory Working Set" }), el("div", { class: "kpi-value", style: "font-size:16px", text: mv.memoryMiB != null ? `${Math.round(mv.memoryMiB)} MiB` : "—" })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Container Restarts" }), el("div", { class: "kpi-value", style: "font-size:16px", text: mv.restarts != null ? String(mv.restarts) : "0" })),
      ));
      body.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("strong", { text: `Tenant-Scoped Prometheus Telemetry (${m.namespace})` }),
          el("span", { class: `pill ${m.prometheusAvailable ? "pill-ok" : "pill-warn"}`, text: m.prometheusAvailable ? "Prometheus Live" : "Prometheus Offline" }),
        ),
        renderCodeBox(JSON.stringify(m, null, 2), "json"),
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

function openVmRebootModal(res) {
  const forceCb = el("input", { type: "checkbox" });
  const errSlot = el("div");
  openModal(`Reboot Virtual Machine — ${res.name}`, el("div", null,
    errSlot,
    el("div", { class: "callout", text: "Issues a KubeVirt ACPI reboot (or forced power-cycle when checked) while keeping attached disks and IP addresses intact." }),
    el("label", { class: "check-row", style: "margin-top:8px" }, forceCb, el("span", { text: "Force hard power-cycle (use only if guest ACPI is unresponsive)" })),
  ), [
    el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: "Reboot VM",
      onclick: async () => {
        errSlot.textContent = "";
        try {
          await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/reboot`, { force: forceCb.checked });
          await apiRequest("POST", `${scopeBase()}/reconcile`, {});
          closeModal();
          toast(`Reboot queued for ${res.name}`, "ok");
          await refreshCoreData();
          renderView();
        } catch (err) { errSlot.appendChild(renderActionableError(err)); }
      },
    }),
  ]);
}

function openVmVolumesModal(res) {
  const errSlot = el("div");
  const volumes = state.resources.filter((r) => r.kind === "volume");
  const attached = (res.spec && (res.spec.volumeIds || res.spec.attachedVolumes)) || [];
  const volSel = el("select", null,
    ...(volumes.length
      ? volumes.map((v) => el("option", { value: v.id, text: `${v.name} (${v.size}, ${v.id})` }))
      : [el("option", { value: "", text: "(No project block volumes — create a volume first)" })]),
  );
  const attachList = el("div", { style: "margin-top:10px" });
  function paintAttached(list) {
    attachList.textContent = "";
    if (!list.length) {
      attachList.appendChild(el("div", { class: "card-sub", text: "No additional block volumes hot-attached to this VM." }));
      return;
    }
    attachList.appendChild(buildTable(["Volume ID", "Device", "Action"], list.map((a) => {
      const vid = typeof a === "string" ? a : (a.volumeId || a.volume_id || a.id);
      const dev = typeof a === "string" ? "virtio" : (a.deviceName || a.device || "virtio");
      return [
        cellMono(vid),
        cellMono(dev),
        el("button", {
          class: "btn btn-sm btn-danger",
          type: "button",
          text: "Detach",
          onclick: async () => {
            errSlot.textContent = "";
            try {
              const out = await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/detach-volume`, { volume_id: vid });
              await apiRequest("POST", `${scopeBase()}/reconcile`, {});
              toast(`Detached ${vid} from ${res.name}`, "ok");
              paintAttached((out.resource && out.resource.spec && (out.resource.spec.volumeIds || out.resource.spec.attachedVolumes)) || []);
              await refreshCoreData();
            } catch (err) { errSlot.appendChild(renderActionableError(err)); }
          },
        }),
      ];
    })));
  }
  paintAttached(attached);
  openModal(`VM Block Volumes — ${res.name}`, el("div", null,
    errSlot,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Select Block Volume to Hot-Attach" }), volSel),
      el("div", { class: "field", style: "justify-content:flex-end" },
        el("button", {
          class: "btn btn-sm btn-primary",
          type: "button",
          text: "Attach Volume",
          onclick: async () => {
            if (!volSel.value) return;
            errSlot.textContent = "";
            try {
              const out = await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/attach-volume`, { volume_id: volSel.value });
              await apiRequest("POST", `${scopeBase()}/reconcile`, {});
              toast(`Attached ${volSel.value} to ${res.name}`, "ok");
              paintAttached((out.resource && out.resource.spec && (out.resource.spec.volumeIds || out.resource.spec.attachedVolumes)) || []);
              await refreshCoreData();
            } catch (err) { errSlot.appendChild(renderActionableError(err)); }
          },
        }),
      ),
    ),
    attachList,
  ), [el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal })]);
}

function openPgReplicasModal(res) {
  const countIn = el("input", { type: "number", min: "0", max: "5", value: String((res.spec && res.spec.readReplicas) || 0) });
  const modeSel = el("select", null,
    el("option", { value: "pooler-ro", text: "In-cluster CNPG Read-Only Pooler (-pooler-ro)" }),
    el("option", { value: "streaming", text: "Standalone Async Streaming Replica" }),
  );
  const errSlot = el("div");
  openModal(`PostgreSQL Read Replicas — ${res.name}`, el("div", null,
    errSlot,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Read Replicas (0–5)" }), countIn),
      el("div", { class: "field" }, el("label", { text: "Replica Topology" }), modeSel),
    ),
  ), [
    el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: "Apply Replica Count",
      onclick: async () => {
        errSlot.textContent = "";
        try {
          await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/replicas`, {
            count: Number(countIn.value) || 0,
            standalone: modeSel.value === "streaming",
          });
          await apiRequest("POST", `${scopeBase()}/reconcile`, {});
          closeModal();
          toast(`Updated read replicas for ${res.name} to ${countIn.value}`, "ok");
          await refreshCoreData();
          renderView();
        } catch (err) { errSlot.appendChild(renderActionableError(err)); }
      },
    }),
  ]);
}

function openPgUpgradeModal(res) {
  const curVer = String((res.spec && (res.spec.pgVersion || res.spec.postgresVersion || res.spec.majorVersion)) || "18");
  const verSel = el("select", null,
    el("option", { value: "17", text: "PostgreSQL 17" }),
    el("option", { value: "18", text: "PostgreSQL 18 (latest)" }),
  );
  if (curVer === "17") verSel.value = "18";
  const dryCb = el("input", { type: "checkbox", checked: true });
  const outSlot = el("div");
  openModal(`PostgreSQL Major Version Upgrade — ${res.name} (current: PG ${curVer})`, el("div", null,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Target Major Version" }), verSel),
    ),
    el("label", { class: "check-row", style: "margin-bottom:10px" }, dryCb, el("span", { text: "Preflight dry-run only (check extension & version skew safety)" })),
    outSlot,
  ), [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: "Run Upgrade / Preflight",
      onclick: async () => {
        outSlot.textContent = "";
        try {
          const r = await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/upgrade`, {
            target_version: verSel.value,
            dry_run: dryCb.checked,
          });
          if (!dryCb.checked) await apiRequest("POST", `${scopeBase()}/reconcile`, {});
          outSlot.appendChild(el("pre", { class: "code-box", text: JSON.stringify(r, null, 2) }));
          toast(dryCb.checked ? "Major upgrade preflight passed" : `Upgraded ${res.name} to PostgreSQL ${verSel.value}`, "ok");
          if (!dryCb.checked) { await refreshCoreData(); renderView(); }
        } catch (err) { outSlot.appendChild(renderActionableError(err)); }
      },
    }),
  ]);
}

function openPgForkModal(res) {
  const nameIn = el("input", { type: "text", value: `${res.name}-fork` });
  const errSlot = el("div");
  openModal(`Instant CoW PostgreSQL Fork — ${res.name}`, el("div", null,
    errSlot,
    el("div", { class: "callout ok", text: "Creates an isolated copy-on-write VolumeSnapshot database fork for staging or PR testing without affecting production." }),
    el("div", { class: "field", style: "margin-top:8px" }, el("label", { text: "New Forked Cluster Name" }), nameIn),
  ), [
    el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: "Create Instant Fork",
      onclick: async () => {
        errSlot.textContent = "";
        try {
          await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/fork`, { name: nameIn.value.trim() });
          await apiRequest("POST", `${scopeBase()}/reconcile`, {});
          closeModal();
          toast(`Forked ${res.name} into ${nameIn.value.trim()}`, "ok");
          await refreshCoreData();
          renderView();
        } catch (err) { errSlot.appendChild(renderActionableError(err)); }
      },
    }),
  ]);
}

async function openPgMetricsModal(res) {
  const body = el("div", { text: "Loading live CloudNativePG metrics…" });
  openModal(`Live PostgreSQL Metrics — ${res.name}`, body, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const m = await apiGet(`${scopeBase()}/resources/${encodeURIComponent(res.id)}/metrics`);
    body.textContent = "";
    body.appendChild(renderCodeBox(JSON.stringify(m, null, 2), "json"));
  } catch (err) {
    body.textContent = "";
    body.appendChild(renderActionableError(err));
  }
}

async function openK8sNodePoolsModal(res) {
  const body = el("div", { text: "Loading worker node pools…" });
  const errSlot = el("div");
  const pNameIn = el("input", { type: "text", value: "workers-app", placeholder: "pool-name" });
  const pSizeSel = el("select", null,
    ...((state.sizes.vm || []).map((s) => el("option", { value: s.name, text: `${s.name} (${s.vcpu} vCPU / ${s.memoryMiB} MiB)` }))),
  );
  const pRepIn = el("input", { type: "number", min: "1", max: "20", value: "2" });
  const pGpuIn = el("input", { type: "number", min: "0", max: "8", value: "0" });
  const tblSlot = el("div");
  async function loadPools() {
    const r = await apiGet(`${scopeBase()}/resources/${encodeURIComponent(res.id)}/node-pools`);
    const items = r.items || [];
    tblSlot.textContent = "";
    if (!items.length) {
      tblSlot.appendChild(el("div", { class: "card-sub", text: "Only default CAPI worker pool active. Add dedicated CPU or GPU node pools below." }));
      return;
    }
    tblSlot.appendChild(buildTable(["Pool", "VM Size", "Replicas", "GPUs", "Action"], items.map((p) => [
      cellMono(p.name, true),
      cellMono(p.vmSize || p.vm_size || "vm-standard-2"),
      String(p.replicas || 1),
      String(p.gpus || 0),
      el("button", {
        class: "btn btn-sm btn-danger",
        type: "button",
        text: "Delete",
        onclick: async () => {
          errSlot.textContent = "";
          try {
            await apiRequest("DELETE", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/node-pools/${encodeURIComponent(p.name)}`);
            await apiRequest("POST", `${scopeBase()}/reconcile`, {});
            toast(`Removed node pool ${p.name}`, "ok");
            await loadPools();
          } catch (err) { errSlot.appendChild(renderActionableError(err)); }
        },
      }),
    ])));
  }
  openModal(`Managed Kubernetes Node Pools — ${res.name}`, body, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  body.textContent = "";
  body.appendChild(errSlot);
  body.appendChild(tblSlot);
  body.appendChild(el("div", { class: "form-row", style: "margin-top:12px" },
    el("div", { class: "field" }, el("label", { text: "Pool Name" }), pNameIn),
    el("div", { class: "field" }, el("label", { text: "Worker VM Size" }), pSizeSel),
    el("div", { class: "field" }, el("label", { text: "Replicas" }), pRepIn),
    el("div", { class: "field" }, el("label", { text: "GPUs/Node" }), pGpuIn),
  ));
  body.appendChild(el("button", {
    class: "btn btn-sm btn-primary",
    type: "button",
    text: "Add / Update Node Pool",
    onclick: async () => {
      errSlot.textContent = "";
      try {
        await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/node-pools`, {
          name: pNameIn.value.trim(),
          vm_size: pSizeSel.value || "vm-standard-2",
          replicas: Number(pRepIn.value) || 1,
          gpus: Number(pGpuIn.value) || 0,
        });
        await apiRequest("POST", `${scopeBase()}/reconcile`, {});
        toast(`Saved node pool ${pNameIn.value.trim()}`, "ok");
        await loadPools();
      } catch (err) { errSlot.appendChild(renderActionableError(err)); }
    },
  }));
  loadPools().catch((err) => errSlot.appendChild(renderActionableError(err)));
}

function openK8sUpgradeModal(res) {
  const curVer = String((res.spec && res.spec.version) || "v1.30.2");
  const verIn = el("input", { type: "text", value: curVer, placeholder: "e.g. v1.31.0 (+1 minor max skew)" });
  const errSlot = el("div");
  openModal(`Rolling Kubernetes Upgrade — ${res.name} (current: ${curVer})`, el("div", null,
    errSlot,
    el("div", { class: "callout", text: "Enforces Kubernetes +1 minor version skew policy across the Kamaji TenantControlPlane and CAPI MachineDeployment pools." }),
    el("div", { class: "field", style: "margin-top:8px" }, el("label", { text: "Target Kubernetes Version" }), verIn),
  ), [
    el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: "Start Rolling Upgrade",
      onclick: async () => {
        errSlot.textContent = "";
        try {
          await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(res.id)}/k8s-upgrade`, { target_version: verIn.value.trim() });
          await apiRequest("POST", `${scopeBase()}/reconcile`, {});
          closeModal();
          toast(`Upgraded ${res.name} to ${verIn.value.trim()}`, "ok");
          await refreshCoreData();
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

