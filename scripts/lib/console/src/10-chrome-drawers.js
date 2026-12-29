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
    ...[
      [`${t("navOverview")} — Sovereign Command Center`, "overview", () => navigate("overview")],
      [`${t("navLiveCluster")} — Workloads, StatefulSets & Pod Logs`, "live-workloads", () => goLiveTab("workloads")],
      ["Live Cluster Ops — CronJobs & 1-Click Manual Trigger", "live-cronjobs", () => goLiveTab("cronjobs")],
      ["Live Cluster Ops — Zero-Trust NetworkPolicies, Ingresses & TLS", "live-routing", () => goLiveTab("routing")],
      ["Live Cluster Ops — Live Firing & Pending Prometheus Alerts", "live-alerts", () => goLiveTab("alerts")],
      ["Live Cluster Ops — Trivy CVEs & Workload PSS Hardening Audit", "live-cves", () => goLiveTab("cves")],
      ["Live Cluster Ops — Datastores (PG/Redis/Kafka/ES) & Longhorn Storage", "live-datastores", () => goLiveTab("datastores")],
      ["Live Cluster Ops — GitLab CI/CD Pipelines, Jobs & Trace Logs", "live-pipelines", () => goLiveTab("pipelines")],
      ["Live Cluster Ops — Argo CD GitOps Fleet (Sync & Rollback)", "live-argocd", () => goLiveTab("argocd")],
      ["Live Cluster Ops — Longhorn Backups & Sandboxed DB Restore", "live-backups", () => goLiveTab("backups")],
      ["Live Cluster Ops — Layered Vault Dynamic PostgreSQL Credentials", "live-db-access", () => goLiveTab("db-access")],
      ["Live Cluster Ops — Bare-Metal Hardware, NVMe SMART, SLOs & Quotas", "live-nodes", () => goLiveTab("nodes")],
      ["Live Cluster Ops — Download Redacted Diagnostic Snapshot JSON", "live-diagnostics", downloadLiveDiagnosticsSnapshot],
      [`${t("navLiveIam")} — Live Keycloak Users, Groups & MFA`, "live-iam", () => navigate("live-iam")],
      ["Live Applications (360°) — Deployed Apps, SLO & Quick Actions", "live-apps", () => { state.liveTab = "apps360"; navigate("live-cluster"); }],
      ["Live PromQL Workbench — Read-Only Prometheus Queries & Charts", "promql", () => { state.liveTab = "alerts"; navigate("live-cluster"); }],
      ["Live FinOps Right-Sizing — OOM Risk & Reclaimable CPU/RAM", "rightsizing", () => { state.finopsTab = "rightsizing"; navigate("finops"); }],
      ["Live TLS & K3s PKI Certificate Inventory", "certs", () => { state.liveTab = "routing"; navigate("live-cluster"); }],
      ["Live Supply-Chain Container Images & SHA-256 Digests", "images", () => { state.liveTab = "cves"; navigate("live-cluster"); }],
      ["Live Application ConfigMaps — Non-Secret Key Editor", "configmaps", () => navigate("config-webhooks")],
      ["Run Live Incident Triage — Health Score & Active Anomalies", "triage", openLiveIncidentTriageModal],
      ["Live OpenAPI Explorer — Search & Test 340+ Control Plane Endpoints", "openapi", () => { state.devTab = "api-explorer"; navigate("dev-studio"); }],
      ["Console Status, 10-Component Subsystem Health Matrix & Hotkeys", "status", openConsoleStatusModal],
      ["Generate Executive Platform Health & Sovereignty Report (Markdown / JSON)", "report", openExecutiveReportModal],
      ["Run Release Pre-Flight Gate — 8 Live Production Deployment Checks", "preflight", openReleasePreflightModal],
      ["Live 8-Pillar Sovereign Cloud Maturity Scorecard (0-100 Grade)", "sovereignty", openSovereigntyScorecardModal],
      ["Live Compliance & Sovereignty Audit Evidence Pack (SHA-256)", "auditpack", openLiveAuditPackModal],
      ["Live DORA Engineering Velocity & Stale MR Radar", "dora", () => { state.liveTab = "pipelines"; navigate("live-cluster"); }],
      ["Live Prometheus Alerting Rules, TSDB Cardinality & 7d Alert Fatigue", "rules", () => { state.liveTab = "alerts"; navigate("live-cluster"); }],
      ["Live Argo CD Fleet GitOps Drift Audit & Batch Reconcile", "drift", () => { state.liveTab = "argocd"; navigate("live-cluster"); }],
      ["Live Longhorn Backup RPO Freshness & DR Readiness", "rpo", () => { state.liveTab = "backups"; navigate("live-cluster"); }],
      ["Live Longhorn Recurring Jobs & Backup Policy Coverage", "recurring-jobs", openLonghornRecurringJobsModal],
      ["Live Pod Volume & Mount Topology Auditor (PVC / HostPath / EmptyDir)", "mounts", openPodVolumeMountsModal],
      ["What Changed Recently? — 24h / 72h Cluster Change Timeline", "changes", openClusterChangesModal],
      ["Live Namespace Resource Density & CPU/RAM Share Matrix", "density", openClusterDensityModal],
      ["Container Exit-Code & Crash Termination Forensics (OOM / SIGTERM)", "terminations", openTerminationReasonsModal],
      ["Ingress & Service Orphan / Dead-Route Detector (503 Audit)", "orphans", openRoutingOrphansModal],
      ["Bare-Metal Linux Kernel, Conntrack, FD & PSI Saturation Profiler", "kernel", openHostKernelModal],
      ["Executive Compliance & SRE Certification Digest (SHA-256 Markdown)", "cert-digest", openExecutiveDigestModal],
      ["Vault KV -> ExternalSecret Dependency Map (Zero-Secret Audit)", "vault-es-map", openVaultEsMapModal],
      ["Kubernetes StorageClasses & PVC Reclaim Policy Audit", "storage-classes", openStorageClassesModal],
      ["GitLab Branch Hygiene & Default-Branch Protection Audit", "git-branches", openGitLabBranchesModal],
      ["Alertmanager Routing Tree & Receivers Inspector", "alert-routing", openAlertRoutingModal],
      ["Container Image Registry Provenance & Sovereign Pull Share", "registries", openImageRegistriesModal],
      ["Prometheus Firing & Early-Warning Pending Alerts Radar", "prom-alerts", openPromAlertsStateModal],
      ["6h Traefik HTTP 4xx / 5xx Error Forensics Table", "http-errors", openRoutingErrorsModal],
      ["Unready Pods & Container Readiness Triage", "unready-pods", openUnreadyPodsModal],
      ["Longhorn Volume Thin-Provisioning, Replicas & Encryption Audit", "lh-replicas", openLonghornReplicasModal],
      ["Control Plane Self-Diagnostic (SQLite quick_check & Surface Inventory)", "self-check", openControlPlaneSelfCheckModal],
      ["Keycloak Realm OIDC Crypto & MFA Policy Audit", "realm-policy", openIamRealmPolicyModal],
      ["ResourceQuota Remaining Headroom & Schedulable Pod Simulator", "quota-headroom", openQuotaHeadroomModal],
      ["CIS 5.2 Linux Capabilities, Seccomp & ReadOnlyRootFS Matrix", "linux-caps", openLinuxCapsModal],
      ["Longhorn Off-Site Backup Footprint & Retention Span Ranking", "backup-footprint", openBackupFootprintModal],
      ["Prometheus Down / Slow (>2s) Scrape Targets Triage", "targets-health", openPromTargetsHealthModal],
      ["Export Live ISO 27001 Infrastructure Asset Register (CMDB)", "inventory-export", openInventoryExportModal],
      ["CIS 5.1.5 Workload ServiceAccount & Automount Audit", "workloads-sa", openWorkloadsSaModal],
      ["Prometheus TSDB Storage Blocks, WAL & Cardinality Health", "prom-tsdb", openPromTsdbModal],
      ["Live Pod Network Bandwidth Top Talkers (RX/TX KiB/s)", "net-talkers", openNetTopTalkersModal],
      ["Weekly SRE & CTO Executive Operations Brief (SHA-256)", "weekly-ops", openWeeklyOpsModal],
      ["Live Kubernetes Events Timeline (Normal + Warning Filter)", "events-timeline", openEventsTimelineModal],
      ["Container Image PullPolicy & Stale Pod Freshness Audit", "image-ages", openImageAgesModal],
      ["Prometheus Live Ingestion Rate (samples/s) & Query Load", "prom-ingestion", openPromIngestionModal],
      ["Kubernetes Service Exposure & NodePort Bypass Audit", "service-ports", openServiceExposureModal],
      ["6-Backend Control Plane Real-Time RTT Latency Benchmark", "latency-bench", openBackendLatencyModal],
      ["Pod DNS Policy & CoreDNS Cache Efficiency Audit", "dns-audit", openDnsAuditModal],
      ["Application ConfigMap Usage & Orphan Detector", "cm-usage", openConfigMapUsageModal],
      ["Bare-Metal Linux RAM & Page-Cache Breakdown", "ram-breakdown", openHostMemBreakdownModal],
      ["Argo CD GitOps Governance (Auto-Sync / Prune / SelfHeal)", "argo-gov", openArgoGovModal],
      ["Platform Capabilities Directory (OpenAPI & MCP)", "capabilities-dir", openCapabilitiesDirModal],
      ["Namespace Pod Security Standards (PSS) Label Audit", "pss-labels", openPssLabelsModal],
      ["Alertmanager Silence Hygiene & Expiry Radar", "silences-audit", openSilencesAuditModal],
      ["Deployment Rollout Strategy & Zero-Downtime Audit", "deploy-strategies", openDeployStrategiesModal],
      ["CronJob Execution Duration & Deadline Guard Profiler", "cj-durations", openCronJobDurationsModal],
      ["Executive SLA & 99.9% Monthly Error-Budget Dashboard", "slo-summary", openSloSummaryModal],
      ["Workload Uptime Stability Leaderboard (0-100)", "wl-stability", openWorkloadStabilityModal],
      ["Bare-Metal Filesystems Space & Inode Exhaustion Audit", "host-fs", openHostFilesystemsModal],
      ["Cert-Manager Certificate Issuers & Renewal Runway", "cert-issuers", openCertIssuersModal],
      ["Prometheus Alerting Rule Coverage by Operational Domain", "alert-cov", openAlertCoverageModal],
      ["End-to-End Observability Pipeline Health Matrix", "obs-cov", openObsCoverageModal],
      ["Pod InitContainer Startup Bottleneck Profiler", "init-containers", openInitContainersModal],
      ["Bare-Metal Host NIC Link Speed & Mbps Matrix", "host-nics", openHostNicsModal],
      ["Argo CD Shadow-IT / Unmanaged Workloads Detector", "argo-unmanaged", openArgoUnmanagedModal],
      ["Vault Engine Leases, Tokens & Barrier Telemetry", "vault-telemetry", openVaultMountsModal],
      ["Multi-Container Pod Sidecar Overhead Analyzer", "sidecars", openSidecarOverheadModal],
      ["Prometheus Auto-Discovery Scrape Annotations Audit", "scrape-ann", openScrapeAnnotationsModal],
      ["Cluster CPU & RAM Overcommit Ratio Auditor", "overcommit", openOvercommitModal],
      ["Workload Graceful Shutdown & PreStop Hook Audit", "shutdown-safety", openShutdownSafetyModal],
      ["GitLab Repository Visibility & Privacy Hygiene", "gl-hygiene", openGitLabHygieneModal],
      ["Issue Live Platform Readiness Certificate (SHA-256 · 400 APIs)", "platform-cert", openPlatformCertModal],
      ["Deep Kubernetes Node Conditions, Taints & Allocatable Inspector", "nodes-detail", openNodesDetailModal],
      ["Container Image Tag Immutability & Floating Tag Audit", "image-tags", openImageTagsModal],
      ["Alertmanager 24h Notification Delivery Reliability Profiler", "alerts-delivery", openAlertsDeliveryModal],
      ["Workload High-Availability (HA) & Anti-Affinity Posture Audit", "ha-posture", openHaPostureModal],
      ["Pod EmptyDir SizeLimit & RAM-Tmpfs Risk Audit", "emptydir-audit", openEmptyDirAuditModal],
      ["24h Traefik 401/403 Auth Denial & 429 Rate-Limit Radar", "rate-limits", openRateLimitsRadarModal],
      ["Zero-Secret Env Hygiene & Secret-in-Literal Leak Scanner", "env-hygiene", openEnvHygieneModal],
      ["Prometheus TSDB 1h Series Churn & Symbol Table Profiler", "prom-churn", openPromChurnModal],
      ["Bare-Metal NTP Clock Sync & Uptime Verification", "time-sync", openHostTimeSyncModal],
      ["Executive Platform Pulse (Live Green/Attention Check)", "exec-pulse", openExecPulseModal],
      ["Container Ports & HostPort Bypass Inventory", "container-ports", openContainerPortsModal],
      ["Workload Standard Label & Ownership Hygiene Audit", "workload-labels", openWorkloadLabelsModal],
      ["Bare-Metal Linux CPU Mode Breakdown (User/Sys/IOWait/Steal)", "cpu-breakdown", openHostCpuBreakdownModal],
      ["Container CPU/RAM Limit-to-Request Burst Ratio Audit (>=4x)", "burst-ratios", openBurstRatiosModal],
      ["Platform Audit Ledger Velocity & Top Actions (24h/7d/30d)", "audit-velocity", openAuditVelocityModal],
      ["PodDisruptionBudget (PDB) Node Drain Safety Simulator", "pdb-safety", openPdbSafetyModal],
      ["Longhorn Volume Attachment & Backup Freshness Auditor", "storage-attachments", openStorageAttachmentsModal],
      ["Prometheus Rule Group Evaluation Latency Profiler", "prom-rule-latency", openPromRuleLatencyModal],
      ["Ingress TLS Termination & Traefik Middleware Posture", "tls-posture", openTlsPostureModal],
      ["Container Restart & Crash-Loop Velocity Watchdog (1h/24h)", "restart-velocity", openRestartVelocityModal],
      ["Interactive Categorized SRE Diagnostics Hub (Search All Live Audits)", "diagnostics-hub", openDiagnosticsHubModal],
      ["CoreDNS Live QPS, SERVFAIL/NXDOMAIN & p99 Latency", "coredns-health", openCoreDnsHealthModal],
      ["CronJob Schedule Collisions & Concurrency Policy Audit", "cronjob-collisions", openCronJobCollisionsModal],
      ["Container ReadOnlyRootFS, Non-Root & Seccomp Posture", "readonly-rootfs", openReadOnlyRootfsModal],
      ["Bare-Metal Disk I/O Throughput, Util % & Queue Depth", "disk-io", openHostDiskIoModal],
      ["Workload StartupProbe & Aggressive Liveness Grace Audit", "startup-probes", openStartupProbesModal],
      ["Multi-Replica Topology Spread & PodAntiAffinity Audit", "topology-spread", openTopologySpreadModal],
      ["Alertmanager Mute Time Intervals & Inhibit Rules Audit", "mute-intervals", openAlertMuteIntervalsModal],
      ["Cluster Namespace Lifecycle & Terminating Hang Audit", "namespaces-health", openNamespacesHealthModal],
      ["Bare-Metal Linux TCP Socket States & Retransmit Profiler", "tcp-states", openHostTcpStatesModal],
      ["8-Domain Swirl Cloud Platform Executive Scorecard", "platform-scorecard", openPlatformScorecardModal],
      ["Unbounded Containers Audit (Missing CPU/RAM Requests or Memory Limits)", "unbounded-containers", openUnboundedContainersModal],
      ["Longhorn Snapshot Tree Depth & Overhead Auditor", "storage-snapshots", openStorageSnapshotsModal],
      ["Ingress Host/Path Conflict & IngressClass Auditor", "ingress-conflicts", openIngressConflictsModal],
      ["Prometheus Slow Exporters & Scrape Duration Profiler", "prom-scrape-latency", openPromScrapeLatencyModal],
      ["Bare-Metal Memory Pressure, Swap & Dirty-Page Writeback Profiler", "host-mem-pressure", openHostMemoryPressureModal],
      ["Historical Stale ReplicaSets & Etcd Revision Debt Audit", "replicaset-debt", openReplicaSetDebtModal],
      ["Kubernetes Job Failures & Missing TTL Cleanup Audit", "job-hygiene", openJobHygieneModal],
      ["Service Selectors, Headless & Zero-Ready Endpoints Audit", "service-selectors", openServiceSelectorsModal],
      ["Alertmanager Engine Config-Reload & Active Alerts Health", "am-engine-health", openAlertmanagerHealthModal],
      ["Bare-Metal Linux Failed Systemd Units & Per-Core Load", "host-systemd", openHostSystemdModal],
      ["Pod PriorityClasses & Preemption Protection Audit", "priority-audit", openPriorityAuditModal],
      ["Namespace LimitRange Default CPU/RAM Guardrail Audit", "limitranges-audit", openLimitRangesAuditModal],
      ["Vault ExternalSecret Sync Freshness & RefreshInterval Audit", "es-freshness", openEsFreshnessModal],
      ["Container OOMKill & Memory Limit Headroom Radar (Top 20)", "oom-radar", openOomRadarModal],
      ["Bare-Metal Kernel Entropy, Context Switches, Forks & Procs", "kernel-activity", openHostKernelActivityModal],
      ["Workload Image Version Skew & Half-Rolled Drift Detector", "image-skew", openImageSkewModal],
      ["PersistentVolumeClaim Bound/Pending Health & Claimed GiB", "pvc-health", openPvcHealthModal],
      ["Traefik Edge P50/P95/P99 Latency & Slowest Backends", "edge-latency", openEdgeLatencyModal],
      ["Prometheus Alerting & Recording Rules Health Audit", "prom-rules-health", openPromRulesHealthModal],
      ["Bare-Metal Hardware Thermal Sensors & File-Descriptor Headroom", "thermals-fds", openHostThermalsFdsModal],
      ["Top 20 Pods by Cluster Allocatable CPU/RAM Share (Noisy Neighbors)", "node-share", openNodeShareModal],
      ["Pod Hostname Pins, NodeSelectors & Custom Tolerations Audit", "scheduling-pins", openSchedulingPinsModal],
      ["Prometheus TSDB WAL Corruption & Compaction Health Profiler", "prom-wal-health", openPromWalHealthModal],
      ["Zero-Trust NetworkPolicy Ingress/Egress Namespace Matrix", "netpol-matrix", openNetpolMatrixModal],
      ["GitLab CI Pipeline Concurrency, Queue Depth & Pass-Rate", "gitlab-ci-queue", openGitLabCiQueueModal],
      ["CIS 5.2 HostNamespace Sharing & Privileged Pod Audit", "host-namespaces", openHostNamespacesModal],
      ["Pod Evictions, Failed Pods & QoS Class Breakdown", "evictions", openEvictionsModal],
      ["Traefik Entrypoint Throughput & Open Connections", "traefik-entrypoints", openTraefikEntrypointsModal],
      ["Prometheus Exporter Availability Matrix by Job (Up/Down)", "prom-jobs-up", openPromJobsUpModal],
      ["Bare-Metal Softnet Drops, ARP Cache & Sockets Profiler", "host-net-stack", openHostNetStackModal],
      ["Zero-Secret ImagePullSecrets Inventory Audit", "pull-secrets", openPullSecretsModal],
      ["Cluster DaemonSet Node Coverage & Readiness Audit", "daemonsets-audit", openDaemonSetsAuditModal],
      ["StatefulSet PVC Retention Policy & Readiness Audit", "statefulsets-audit", openStatefulSetsAuditModal],
      ["Prometheus Server Go Runtime, Goroutines & RSS Health", "prom-runtime", openPromRuntimeModal],
      ["Bare-Metal Read-Only Filesystem Remount & Device Error Guard", "host-ro-mounts", openHostRoMountsModal],
      ["Stuck Terminating & Pending Unschedulable Pods Detector", "terminating-pods", openTerminatingPodsModal],
      ["Ingress PathType & Named vs Numeric Port Hygiene Audit", "ingress-ports", openIngressPortsModal],
      ["Longhorn Off-Site Backup 26h RPO Freshness Watchdog", "backup-rpo", openBackupRpoModal],
      ["Prometheus Rule Group Evaluation Interval Budget Profiler", "prom-rule-groups", openPromRuleGroupsModal],
      ["Bare-Metal Linux 7-Day Kernel OOM-Killer & Slab Watchdog", "host-oom-watchdog", openHostOomWatchdogModal],
      ["Live ContainerStatuses Triage (Running/Waiting/Terminated)", "container-states", openContainerStatesModal],
      ["Argo CD Application Sync-Policies & Drift Audit", "argocd-sync-policies", openArgoSyncPoliciesModal],
      ["Service SessionAffinity, TrafficPolicy & Dual-Stack Audit", "service-affinity", openServiceAffinityModal],
      ["Alertmanager Server RSS, Goroutines & Cluster Telemetry", "am-resources", openAmResourcesModal],
      ["Bare-Metal CPU Frequency Scaling & Hardware Throttle Watchdog", "host-cpu-freq", openHostCpuFreqModal],
      ["Warning Event Forensics (ImagePull, Scheduling, Mount, Probe Failures)", "pull-errors", openPullErrorsModal],
      ["Cluster Deployments Availability, Paused & Partial Rollout Audit", "deployments-health", openDeploymentsHealthModal],
      ["Longhorn Off-Site Backup Objects Inventory (Completed vs Failed)", "backups-inventory", openBackupsInventoryModal],
      ["Prometheus 24h Query Volume, HTTP 5xx & TSDB Retention Days", "prom-query-errors", openPromQueryErrorsModal],
      ["Bare-Metal Kernel Clocksource (TSC/HPET), Kernel & OS Identity", "host-clocksource", openHostClocksourceModal],
      ["FinOps Top 20 CPU Utilization vs Requests Profiler", "cpu-utilization", openCpuUtilizationModal],
      ["Per-Pod 24h Network Errors & Packet Drops Watchdog", "pod-net-errors", openPodNetErrorsModal],
      ["K3s Control-Plane Overhead (API RSS, Goroutines, Etcd Objects)", "k3s-overhead", openK3sOverheadModal],
      ["Per-Namespace Network Topology Density (Pods/Svcs/Ing/NetPol)", "ns-topology", openNsTopologyModal],
      ["Bare-Metal Physical Disk Headroom & 30d Exhaustion Forecast", "disk-headroom", openHostDiskHeadroomModal],
      ["FinOps Top 20 Memory Working-Set vs Requests Profiler", "mem-utilization", openMemUtilizationModal],
      ["CSI VolumeSnapshot Restore-Point Inventory", "volume-snapshots", openVolumeSnapshotsModal],
      ["ResourceQuota Used/Hard Saturation Watchdog (>=80%)", "quotas-saturation", openQuotasSaturationModal],
      ["Alertmanager 24h Notification Delivery P95 Latency SLA", "alert-notify-latency", openAlertNotifyLatencyModal],
      ["SHA-256 Swirl Cloud Enterprise Platform Manifest (300 MCP)", "platform-manifest", openPlatformManifestModal],
      ["Container Root UID=0 vs Non-Root Security Audit", "uid-audit", openUidAuditModal],
      ["Workload Probe Timeout (<=1s) Flap-Risk Audit", "probe-timeouts", openProbeTimeoutsModal],
      ["Longhorn Volume Engine Image Version Consistency Audit", "storage-engines", openStorageEnginesModal],
      ["Prometheus Top 15 Highest-Cardinality Metric Families", "prom-metric-families", openPromMetricFamiliesModal],
      ["Bare-Metal Conntrack Saturation, IPv4 PPS & UDP Sockets", "host-ephemeral-ports", openHostEphemeralPortsModal],
      ["Container ImagePullPolicy Cache-Friendliness Matrix", "pull-policy-summary", openPullPolicySummaryModal],
      ["Ingress Wildcard Hostname & Catch-All Hygiene Audit", "wildcard-hosts", openWildcardHostsModal],
      ["Prometheus Scrape Pool Sizes & Discovery Matrix", "prom-scrape-pools", openPromScrapePoolsModal],
      ["Bare-Metal Virtual Memory Commit Ratio & MemAvailable", "host-commit-ratio", openHostCommitRatioModal],
      ["Swirl Cloud 500-OpenAPI / 310-MCP Enterprise Readiness Seal", "platform-seal-500", openPlatformSeal500Modal],
      ["Kubernetes Controller Workqueue Depth & Retry-Storm Profiler", "workqueues", openWorkqueuesModal],
      ["Container Seccomp Profile Compliance Matrix (RuntimeDefault)", "seccomp-audit", openSeccompAuditModal],
      ["CronJob Last-Success Freshness & Stale-Cron Watchdog", "cronjob-freshness", openCronJobFreshnessModal],
      ["Traefik 24h HTTP Status Mix (2xx/3xx/4xx/5xx) & Availability", "routing-status-mix", openRoutingStatusMixModal],
      ["Bare-Metal Linux Swap Thrashing & Page-In/Page-Out Watchdog", "host-swap-activity", openHostSwapActivityModal],
      ["Container Ephemeral Storage Requests & Limits Audit", "ephemeral-limits", openEphemeralLimitsModal],
      ["Pod ServiceAccount Token AutoMount=false Hardening Audit", "automount-sa", openAutomountSaModal],
      ["Deployment RollingUpdate MaxSurge/MaxUnavailable Safety Audit", "rollout-params", openRolloutParamsModal],
      ["Alertmanager Active Silences & 24h Un-Mute Forecast", "silences-forecast", openSilencesForecastModal],
      ["Bare-Metal Linux CPU IRQ/SoftIRQ Vector Profiler", "host-interrupts", openHostInterruptsModal],
      ["Workload Lifecycle Hooks (preStop/postStart) & Grace Audit", "lifecycle-hooks", openLifecycleHooksModal],
      ["Pod Custom /etc/hosts HostAliases & DNSPolicy Audit", "host-aliases", openHostAliasesModal],
      ["Longhorn Volume Encryption-at-Rest & DataLocality Audit", "storage-security", openStorageSecurityModal],
      ["FinOps Top 20 CPU-Throttled Containers (5m CFS %)", "cpu-throttling-top", openCpuThrottlingTopModal],
      ["Bare-Metal Physical Disk Read/Write Await Latency (ms)", "host-disk-latency", openHostDiskLatencyModal],
      ["Pod Affinity, Anti-Affinity & NodeAffinity Constraint Audit", "node-affinity", openNodeAffinityModal],
      ["Ingress Traefik Middleware, Auth & Cert-Issuer Annotations Audit", "ingress-annotations", openIngressAnnotationsModal],
      ["PVC Online Volume-Expansion Readiness & Resize Watchdog", "pvc-resize-readiness", openPvcResizeReadinessModal],
      ["FinOps Top 20 Container Memory Limit Saturation & RSS/Cache Split", "mem-saturation-top", openMemSaturationTopModal],
      ["Bare-Metal Linux 1h TCP Retransmits, Listen Overflows & Error Watchdog", "host-tcp-errors", openHostTcpErrorsModal],
      ["Zero-Secret Container Env/EnvFrom Source Provenance Audit", "env-sources", openEnvSourcesModal],
      ["Kubernetes Endpoints Address Readiness & SPOF/HA Matrix", "endpoints-health", openEndpointsHealthModal],
      ["Live PVC Disk Usage % & Inode Saturation Matrix", "pvc-utilization", openPvcUtilizationModal],
      ["Observability Stack Memory, Series/GiB & Scrape Health", "metrics-health", openMetricsHealthModal],
      ["Bare-Metal Physical Disk Read/Write Bandwidth (MiB/s)", "host-io-bandwidth", openHostIoBandwidthModal],
      ["Container Image Pull Event Cache-Hit & Slowest Pull Profiler", "image-pull-times", openImagePullTimesModal],
      ["5-Point PSS-Restricted Container Hardening Compliance Matrix", "pod-capabilities-summary", openPodCapabilitiesSummaryModal],
      ["Longhorn Volume Replica Redundancy & Detached Orphan Audit", "pv-reclaim-audit", openPvReclaimAuditModal],
      ["Prometheus Per-Job Active Samples & Ingestion Budget Share", "scrape-cardinality", openScrapeCardinalityModal],
      ["Bare-Metal Linux TCP/UDP Socket Pool, Dirty Cache & Open FDs", "host-tcp-buffers", openHostTcpBuffersModal],
      ["Per-Namespace Pod QoS Class Matrix (Guaranteed/Burstable/BestEffort)", "pod-qos-matrix", openPodQosMatrixModal],
      ["Per-Namespace Container Liveness, Readiness & Startup Probe Matrix", "probe-coverage-matrix", openProbeCoverageMatrixModal],
      ["Zero-Secret Ingress TLS Secret Mapping & Unencrypted Host Audit", "ingress-tls-secrets", openIngressTlsSecretsModal],
      ["FinOps Top 20 Containers by 5m CPU Limit Saturation %", "cpu-saturation-top", openCpuSaturationTopModal],
      ["Bare-Metal Per-CPU-Core Utilization Balance & Hot-Core Skew", "host-cpu-load-balance", openHostCpuLoadBalanceModal],
      ["Running Pod Uptime Age & Stale-Patch (>30d) Profiler", "pod-ages", openPodAgesModal],
      ["Deduplicated Fleet Container Image SBOM & Registry Inventory", "container-images-inventory", openContainerImagesInventoryModal],
      ["Ingress -> Service -> Endpoints Ready IP Health Matrix", "ingress-backends-audit", openIngressBackendsAuditModal],
      ["FinOps Per-Namespace CPU + RAM Utilization & Chargeback Split", "namespace-cost-split", openNamespaceCostSplitModal],
      ["Bare-Metal Linux PSI (CPU/Memory/I/O) Kernel Pressure Watchdog", "host-kernel-pressure", openHostKernelPressureModal],
      ["Per-Namespace CPU/Memory Requests & Limits Governance Matrix", "container-resources-gap", openContainerResourcesGapModal],
      ["CIS 5.2.x Pod HostPath & Sensitive Host Mount Scanner", "hostpath-volumes", openHostpathVolumesModal],
      ["Cluster Service Types, Headless & Named/Unnamed Ports Matrix", "service-ports-matrix", openServicePortsMatrixModal],
      ["Prometheus Per-Job Scrape Duration SLA & Series Churn Profiler", "prom-targets-latency", openPromTargetsLatencyModal],
      ["Bare-Metal Physical NIC 24h RX/TX Errors, Drops & Link Status", "host-network-errors", openHostNetworkErrorsModal],
      ["Pod DNS Policy, ndots Tuning & Custom DNSConfig Audit", "pod-dns-config", openPodDnsConfigModal],
      ["Pod fsGroup, OnRootMismatch & RunAsGroup GID=0 Security Audit", "pod-user-groups", openPodUserGroupsModal],
      ["PVC StorageClass, AccessMode (RWO/RWX) & VolumeMode Matrix", "pvc-access-modes", openPvcAccessModesModal],
      ["Prometheus TSDB Compactions, Loaded Blocks & Query Concurrency", "prom-wal-compactions", openPromWalCompactionsModal],
      ["550-OpenAPI / 360-MCP / 203-Hub SHA-256 Executive Readiness Seal", "platform-seal-550", openPlatformSeal550Modal],
      ["Fleet Container Restart & Last-Termination Forensic Ledger", "pod-restart-history", openPodRestartHistoryModal],
      ["Cluster-Wide Pod Volume Source Type Distribution Audit", "pod-volume-types", openPodVolumeTypesModal],
      ["Pod Lifecycle Conditions & Custom ReadinessGates Triage", "pod-readiness-gates", openPodReadinessGatesModal],
      ["FinOps Top 20 Over-Provisioned Containers (Reclaimable RAM Slack)", "pod-memory-headroom", openPodMemoryHeadroomModal],
      ["Bare-Metal Linux /proc/meminfo Allocator Map (Slab/PageTables/Shmem)", "host-memory-allocator", openHostMemoryAllocatorModal],
      ["Container Probe Mechanism Mix (httpGet/tcp/exec) & Aggressive Intervals", "container-probes-detail", openContainerProbesDetailModal],
      ["CIS 5.2 Pod Sysctls, ShareProcessNamespace & Unmasked ProcMount Audit", "pod-sysctls-ipc", openPodSysctlsIpcModal],
      ["IngressClass Distribution & Deprecated Annotation Audit", "ingress-classes", openIngressClassesModal],
      ["FinOps Top 20 Over-Provisioned Containers (Reclaimable CPU Slack)", "pod-cpu-headroom", openPodCpuHeadroomModal],
      ["Bare-Metal Linux Scheduler Activity (Context Switches, Forks & Load/Core)", "host-context-switches", openHostContextSwitchesModal],
      ["Zero-Secret Container Command Overrides & Shell-Wrapper SIGTERM Audit", "container-args-audit", openContainerArgsAuditModal],
      ["Zero-Trust Default-Deny Ingress & Egress NetworkPolicy Matrix", "networkpolicy-coverage-detail", openNetworkpolicyCoverageDetailModal],
      ["Longhorn BackupVolume Stored GiB, Freshness & Error Watchdog", "longhorn-jobs-health", openLonghornJobsHealthModal],
      ["Prometheus Per-Job Relabeling Drop Ratio & Target Availability", "prom-targets-health-summary", openPromTargetsHealthSummaryModal],
      ["Bare-Metal 24h Disk Growth Delta (GiB/day) & Days-to-85% Runway", "host-disk-space-trends", openHostDiskSpaceTrendsModal],
      ["Pod TerminationGracePeriodSeconds & Zero-Grace SIGKILL Audit", "pod-termination-grace", openPodTerminationGraceModal],
      ["Deployment Replica Tiers (Dormant 0 / Single 1 / HA 2+) & Paused", "deployment-replicas-audit", openDeploymentReplicasAuditModal],
      ["Unmounted / Orphaned PersistentVolumeClaim FinOps Finder", "pvc-orphan-claims", openPvcOrphanClaimsModal],
      ["Prometheus TSDB 24h Series Churn, Head Chunks & Symbol Table MiB", "prom-series-churn", openPromSeriesChurnModal],
      ["Bare-Metal Host Uptime, ISO Boot Timestamp & >90d Reboot-Drift Audit", "host-uptime-boot-audit", openHostUptimeBootAuditModal],
      ["Per-Namespace Pod Lifecycle Phase & Container Readiness Matrix", "pod-phase-summary", openPodPhaseSummaryModal],
      ["Supply-Chain Container Image Digest (@sha256) Pinning Matrix", "pod-image-digests", openPodImageDigestsModal],
      ["Public Attack-Surface Ingress FQDNs & Apex Domain Directory", "ingress-hosts-inventory", openIngressHostsInventoryModal],
      ["Prometheus Alerting vs Recording Rules & Severity Matrix", "prom-alert-rules-summary", openPromAlertRulesSummaryModal],
      ["Bare-Metal 1h Sustained CPU Modes, IOWait & Steal Watchdog", "host-cpu-steal-iowait", openHostCpuStealIowaitModal],
      ["Pod Observability, Checksum & Deprecated Alpha Seccomp Annotations", "pod-annotations-audit", openPodAnnotationsAuditModal],
      ["StatefulSet PodManagement, UpdateStrategy & VolumeClaimTemplates", "statefulset-storage-audit", openStatefulsetStorageAuditModal],
      ["ExternalSecret SecretStore Bindings, Sync Health & RefreshIntervals", "externalsecrets-stores", openExternalsecretsStoresModal],
      ["FinOps Per-Namespace CPU & Memory Limits-to-Requests Burst Multipliers", "namespace-requests-vs-limits", openNamespaceRequestsVsLimitsModal],
      ["Bare-Metal Physical Mountpoint Inode Capacity & Exhaustion Guard", "host-disk-inodes-detail", openHostDiskInodesDetailModal],
      ["DaemonSet UpdateStrategy, HostNetwork & Node-Taint Tolerations Audit", "daemonset-tolerations", openDaemonsetTolerationsModal],
      ["Pod ServiceAccount Identity & Shared 'default' SA Audit", "pod-serviceaccount-usage", openPodServiceaccountUsageModal],
      ["Ingress HTTP PathType Portability & Deep-Path Complexity Audit", "ingress-path-types", openIngressPathTypesModal],
      ["Prometheus Scraped Targets & Sample Volume by Kubernetes Namespace", "prom-scrape-targets-by-ns", openPromScrapeTargetsByNsModal],
      ["Bare-Metal Physical NIC 1h Throughput (Mbps) & 24h Traffic (GiB)", "host-network-throughput-1h", openHostNetworkThroughput1hModal],
      ["CronJob History Retention Limits & ConcurrencyPolicy Audit", "cronjob-history-limits", openCronjobHistoryLimitsModal],
      ["Pod Linux LSM Posture (AppArmor / SELinux / Seccomp / Privileged)", "pod-apparmor-selinux", openPodApparmorSelinuxModal],
      ["StorageClass Provisioner, ReclaimPolicy & VolumeBindingMode Audit", "storageclass-parameters", openStorageclassParametersModal],
      ["Executive FinOps Cluster Capacity -> Requested -> Actual Funnel", "cluster-utilization-summary", openClusterUtilizationSummaryModal],
      ["400-MCP / 590-OpenAPI / 243-Hub SHA-256 Executive Readiness Seal", "platform-seal-400-mcp", openPlatformSeal400McpModal],
      ["Pod InitContainers, Native Sidecars & Init Failure Triage", "pod-init-containers", openPodInitContainersModal],
      ["Namespace Governance Guardrails (ResourceQuota + LimitRange Matrix)", "namespace-quotas-limitranges", openNamespaceQuotasLimitrangesModal],
      ["Cluster Service CIDR Allocations, IPFamilyPolicy & TrafficPolicy", "service-clusterips", openServiceClusteripsModal],
      ["Prometheus 24h Scrape Target Availability SLA per Job", "prom-targets-down-history", openPromTargetsDownHistoryModal],
      ["Bare-Metal Linux Kernel Resource Ceilings (Conntrack/FDs/Entropy)", "host-kernel-limits", openHostKernelLimitsModal],
      ["Active kubectl-debug EphemeralContainers Security Watchdog", "pod-ephemeral-containers", openPodEphemeralContainersModal],
      ["Per-Namespace Host Isolation Matrix (hostNetwork/PID/IPC)", "pod-host-ipc-pid-net", openPodHostIpcPidNetModal],
      ["Longhorn Snapshot Sizes & User vs System Snapshot Overhead", "longhorn-snapshot-sizes", openLonghornSnapshotSizesModal],
      ["Prometheus TSDB Disk Blocks Size, Retention Span & WAL Integrity", "prom-wal-size", openPromWalSizeModal],
      ["600-OpenAPI / 410-MCP / 253-Hub SHA-256 Executive Readiness Seal", "platform-seal-600", openPlatformSeal600Modal],
      ["Node Pod Density & Allocatable Pod-Slot Headroom Matrix", "pod-node-distribution", openPodNodeDistributionModal],
      ["CIS 5.2.5 AllowPrivilegeEscalation=false Compliance Matrix", "pod-privileged-escalation", openPodPrivilegedEscalationModal],
      ["Zero-Trust NetworkPolicy ipBlock, 0.0.0.0/0 & Cross-NS Selectors", "networkpolicy-selectors", openNetworkpolicySelectorsModal],
      ["FinOps Average Live mCPU & MiB per Running Pod by Namespace", "namespace-pod-density", openNamespacePodDensityModal],
      ["Bare-Metal Linux Virtual Memory Paging & Major Faults Watchdog", "host-vmstat-paging", openHostVmstatPagingModal],
      ["Pod Controller Ownership (ReplicaSet/STS/DS/Standalone) & RestartPolicy", "pod-restart-policies", openPodRestartPoliciesModal],
      ["Per-Namespace ReadOnly vs Writable VolumeMounts Matrix", "pod-readonly-mounts", openPodReadonlyMountsModal],
      ["Longhorn Thin-Provisioning GiB Savings & Stale-Replica Timeout", "longhorn-volume-frontends", openLonghornVolumeFrontendsModal],
      ["Prometheus -> Alertmanager Discovery & 24h Alert Drop Watchdog", "prom-alertmanager-status", openPromAlertmanagerStatusModal],
      ["Bare-Metal Physical Disk 5m Busy % & In-Flight I/O Queue Depth", "host-disk-queue-utilization", openHostDiskQueueUtilizationModal],
      ["Pod Projected ServiceAccount Token Expiration & Zero-Token Audit", "pod-automount-tokens", openPodAutomountTokensModal],
      ["ReplicaSet Active vs Retained Zero-Replica History Matrix", "replicaset-active-summary", openReplicasetActiveSummaryModal],
      ["Ingress Security Middleware Capabilities (HSTS/Limits/SSO/Rewrites)", "ingress-tls-versions", openIngressTlsVersionsModal],
      ["FinOps Top 20 Network-Heavy Pods (5m RX + TX KiB/s)", "pod-network-io-top", openPodNetworkIoTopModal],
      ["Bare-Metal Hardware Thermal Sensors & Thermal Headroom Matrix", "host-cpu-temperatures-power", openHostCpuTemperaturesPowerModal],
      ["Batch Job Completions, Backoff & TTL Cleanup Hygiene Audit", "job-completions-audit", openJobCompletionsAuditModal],
      ["CIS 5.2.6 RunAsNonRoot=true Per-Namespace Compliance Matrix", "pod-runas-nonroot", openPodRunasNonrootModal],
      ["Ingress DefaultBackend, Hostless Rules & Shared FQDNs Audit", "ingress-default-backends", openIngressDefaultBackendsModal],
      ["Prometheus HTTP API 24h Query Volume & Error Handler Telemetry", "prom-http-requests", openPromHttpRequestsModal],
      ["Bare-Metal Linux NTP/Chrony Precision, Offset (ms) & Drift Watchdog", "host-time-ntp-drift", openHostTimeNtpDriftModal],
      ["Pod imagePullSecrets Names Per-Namespace Zero-Secret Audit", "pod-pull-secrets-audit", openPodPullSecretsAuditModal],
      ["CIS 5.2.7/5.2.9 Capabilities drop=['ALL'] & Added Caps Matrix", "pod-capabilities-drop-all", openPodCapabilitiesDropAllModal],
      ["Per-Namespace PVC Claimed GiB & Bound Storage Chargeback Matrix", "pvc-storageclass-usage", openPvcStorageclassUsageModal],
      ["FinOps Namespace Live Usage vs Resource Limits Utilization %", "namespace-limits-efficiency", openNamespaceLimitsEfficiencyModal],
      ["Bare-Metal Per-Core CPU Scaling Frequency (MHz) & Turbo Matrix", "host-cpu-frequency-governor", openHostCpuFrequencyGovernorModal],
      ["Loop 500 Landmark Seal (630 OpenAPI / 440 MCP / 283 Hub)", "seal-loop-500", openPlatformSealLoop500Modal],
      ["Pod Startup-to-Ready Transition Latency Profiler (p50/p95)", "pod-startup-readiness", openPodStartupReadinessModal],
      ["CIS 5.7.2 Effective Seccomp Profile Matrix (Pod+Container Inherited)", "pod-seccomp-runtime-default", openPodSeccompRuntimeDefaultModal],
      ["Longhorn Volume Data-Locality, Frontend & Stale Timeout Audit", "longhorn-replica-locality", openLonghornReplicaLocalityModal],
      ["Prometheus TSDB Head Efficiency (KiB/Series & Chunks/Series)", "prom-tsdb-head-efficiency", openPromTsdbHeadEfficiencyModal],
      ["Interactive Keyboard Shortcuts Cheat Sheet (Shift+K)", "keyboard-shortcuts", openKeyboardShortcutsModal],
      ["Container terminationMessagePolicy (FallbackToLogsOnError) Audit", "pod-termination-message-audit", openPodTerminationMessageAuditModal],
      ["CIS 5.2.4 ReadOnlyRootFilesystem Per-Namespace Compliance Matrix", "pod-readonly-rootfs-by-ns", openPodReadonlyRootfsByNsModal],
      ["Service Load-Balancing Health Matrix (HA vs SPOF vs Zero Endpoints)", "service-endpoints-balance", openServiceEndpointsBalanceModal],
      ["FinOps Top 20 Disk I/O Bandwidth Pods (5m Read + Write KiB/s)", "pod-disk-io-top", openPodDiskIoTopModal],
      ["Bare-Metal Kernel Memory Regions (Mapped/Vmalloc/KernelStack/Mlocked)", "host-memory-fragmentation-numa", openHostMemoryFragmentationNumaModal],
      ["Pod Spec CPU/RAM Requests & Limits Budget by Namespace", "pod-resource-requests-efficiency", openPodResourceRequestsEfficiencyModal],
      ["CIS HostPort Network-Bypass Scanner Across Running Pods", "pod-host-ports-audit", openPodHostPortsAuditModal],
      ["PVC VolumeMode (Filesystem vs Block) & Online Resize Audit", "pvc-volume-modes-audit", openPvcVolumeModesAuditModal],
      ["Prometheus 24h Rule Evaluation Failures & Missed Iterations", "prom-rule-eval-failures", openPromRuleEvalFailuresModal],
      ["Bare-Metal Physical Mountpoint Read-Only & Device-Error Watchdog", "host-filesystem-readonly-errors", openHostFilesystemReadonlyErrorsModal],
      ["Deployment RevisionHistoryLimit, ProgressDeadline & MinReady Audit", "deployment-progress-deadlines", openDeploymentProgressDeadlinesModal],
      ["CIS 5.2.1 Explicit Privileged=true Container Scanner", "pod-privileged-containers-audit", openPodPrivilegedContainersAuditModal],
      ["Ingress Backend Service Ports (Named vs Numeric) & Path Density", "ingress-backend-ports", openIngressBackendPortsModal],
      ["FinOps Namespace Active RSS Heap vs Reclaimable Page Cache Split", "namespace-memory-rss-vs-cache", openNamespaceMemoryRssVsCacheModal],
      ["Bare-Metal Linux TCP Retransmit Ratio %, Timeouts & ListenOverflows", "host-network-tcp-retransmits-detail", openHostNetworkTcpRetransmitsDetailModal],
      ["Zero-Secret Container Environment Variable Density & envFrom Audit", "pod-env-var-density", openPodEnvVarDensityModal],
      ["CIS Kernel Isolation Audit (procMount=Unmasked & shareProcessNamespace)", "pod-proc-mount-and-umask", openPodProcMountAndUmaskModal],
      ["Longhorn Off-Site Backup Freshness SLA Matrix (26h RPO Watchdog)", "longhorn-backup-freshness-sla", openLonghornBackupFreshnessSlaModal],
      ["Prometheus Per-Job Scrape Sample Limits & Post-Relabeling Headroom", "prom-scrape-sample-limits", openPromScrapeSampleLimitsModal],
      ["650-OpenAPI / 460-MCP / 303-Hub Executive Readiness Seal", "seal-650", openPlatformSeal650Modal],
      ["Container Image Registry Host Distribution (Private vs Public)", "pod-image-registries-breakdown", openPodImageRegistriesBreakdownModal],
      ["ExternalSecret RefreshInterval Cadence & CreationPolicy Audit", "externalsecrets-refresh-intervals", openExternalsecretsRefreshIntervalsModal],
      ["Kubernetes Service Type Distribution & ExternalTrafficPolicy", "service-type-distribution", openServiceTypeDistributionModal],
      ["FinOps Per-Namespace 5m CFS CPU Throttling % Share", "namespace-cpu-throttling-share", openNamespaceCpuThrottlingShareModal],
      ["Bare-Metal Physical Disk Space % & Inode Pressure Summary", "host-disk-inode-pressure-summary", openHostDiskInodePressureSummaryModal],
      ["CronJob Complete Schedule Catalog, Concurrency & LastSuccess", "cronjob-schedule-catalog", openCronjobScheduleCatalogModal],
      ["Pod Projected Volumes vs Raw Secret & ConfigMap Mounts Audit", "pod-volumes-projected-audit", openPodVolumesProjectedAuditModal],
      ["Stateful Storage Density (PVC Claimed GiB per Stateful Pod)", "pvc-namespace-density", openPvcNamespaceDensityModal],
      ["Prometheus Metric-Relabeling Cardinality Reduction % by Job", "prom-targets-relabel-efficiency", openPromTargetsRelabelEfficiencyModal],
      ["Bare-Metal Linux Scheduler Context Switches/s, Forks & RunQueue", "host-cpu-context-switch-rate", openHostCpuContextSwitchRateModal],
      ["Holistic 5-Point Pod+Container SecurityContext Score by Namespace", "pod-security-context-coverage", openPodSecurityContextCoverageModal],
      ["Ingress Rule Host vs TLS Certificate Coverage Cross-Audit", "ingress-tls-hosts-matrix", openIngressTlsHostsMatrixModal],
      ["Longhorn Volume Engine Image Drift Detector (Desired vs Current)", "longhorn-volume-engine-images", openLonghornVolumeEngineImagesModal],
      ["FinOps Per-Namespace Live PVC Used vs Capacity GiB Efficiency", "namespace-pvc-efficiency", openNamespacePvcEfficiencyModal],
      ["Bare-Metal Physical NIC 5m RX/TX Mbps Bandwidth & Carrier State", "host-network-interface-bandwidth", openHostNetworkInterfaceBandwidthModal],
      ["Pod QoS OOM-Eviction Risk & BestEffort Pods Inventory", "pod-qos-eviction-risk", openPodQosEvictionRiskModal],
      ["Per-Namespace Egress NetworkPolicy & Default-Deny-Egress Audit", "networkpolicy-egress-rules", openNetworkpolicyEgressRulesModal],
      ["PVC Requested vs Actual Capacity Online Resize Convergence Check", "pvc-resize-conditions", openPvcResizeConditionsModal],
      ["Prometheus Per-Job Max & Avg Scrape Duration (ms) Profiler", "prom-targets-scrape-intervals", openPromTargetsScrapeIntervalsModal],
      ["Bare-Metal Kernel Entropy Pool % & Per-Core 1m/5m/15m Load", "host-kernel-entropy-and-load", openHostKernelEntropyAndLoadModal],
      ["Per-Namespace Lifetime Container Restart Ledger & Stability %", "pod-restart-velocity-by-ns", openPodRestartVelocityByNsModal],
      ["HostNetwork / HostPID / HostIPC Pod Inventory & App Leak Guard", "pod-host-pid-ipc-net-summary", openPodHostPidIpcNetSummaryModal],
      ["TLS Certificate Expiry Countdown Map (cert-manager.io/v1)", "ingress-tls-cert-expiry-map", openIngressTlsCertExpiryMapModal],
      ["FinOps Per-Namespace Memory Limits vs Working-Set Headroom GiB", "namespace-memory-limits-slack", openNamespaceMemoryLimitsSlackModal],
      ["Bare-Metal Physical Disk 5m Read/Write IOPS & Await Latency (ms)", "host-disk-io-latency-summary", openHostDiskIoLatencySummaryModal],
      ["Loop 550 Executive Seal (680 OpenAPI / 490 MCP / 333 Hub)", "seal-loop-550", openPlatformSealLoop550Modal],
      ["StatefulSet Replica Readiness, UpdateStrategy & Revision Drift", "statefulset-pod-readiness", openStatefulsetPodReadinessModal],
      ["Container ImagePullPolicy Matrix & Anti-Pattern Detector", "pod-image-pull-policy-audit", openPodImagePullPolicyAuditModal],
      ["Blackbox Live Public HTTPS TLS 1.3 vs 1.2 & HTTP/2 Protocol Audit", "blackbox-tls-versions", openBlackboxTlsVersionsModal],
      ["Bare-Metal Linux Kernel Release, Architecture & Boot Uptime", "host-systemd-and-boot-age", openHostSystemdAndBootAgeModal],
      ["DaemonSet Desired vs Ready Node Agents & UpdateStrategy Audit", "daemonset-pod-readiness", openDaemonsetPodReadinessModal],
      ["Containers Missing Effective SeccompProfile Gap List", "pod-seccomp-and-apparmor-gap", openPodSeccompAndApparmorGapModal],
      ["Ingress Traefik Middleware & Rate-Limit Protection Coverage", "ingress-rate-limit-coverage", openIngressRateLimitCoverageModal],
      ["Blackbox Live Synthetic Probe Latency (ms) & HTTP Status Ranking", "blackbox-probe-latency-top", openBlackboxProbeLatencyTopModal],
      ["Bare-Metal Linux Physical RAM Availability % & Swap Summary", "host-memory-swap-and-zram", openHostMemorySwapAndZramModal],
      ["Pod StartupProbe, ReadinessProbe & LivenessProbe Coverage Audit", "pod-startup-probes-audit", openPodStartupProbesAuditModal],
      ["CIS 5.2.4 Writable RootFS Container Gap Punch-List", "pod-writable-rootfs-gaps", openPodWritableRootfsGapsModal],
      ["Longhorn Volume Snapshot Count & Snapshot GiB Top Ranking", "longhorn-snapshot-count-top", openLonghornSnapshotCountTopModal],
      ["Go Platform Services Runtime Telemetry (Goroutines, Heap MiB, FDs)", "prom-go-goroutines-mem", openPromGoGoroutinesMemModal],
      ["500-MCP / 690-OpenAPI / 343-Hub Executive Readiness Seal", "seal-500-mcp", openPlatformSeal500McpModal],
      ["Pod NodeSelector, Hostname Pins & Custom Scheduler Audit", "pod-node-selector-audit", openPodNodeSelectorAuditModal],
      ["CIS 5.2.6 Missing RunAsNonRoot Container Gap Punch-List", "pod-runas-user-gaps", openPodRunasUserGapsModal],
      ["Ingress TLS SecretName References & ACME Resolver Audit", "ingress-tls-secret-refs", openIngressTlsSecretRefsModal],
      ["FinOps Per-Namespace 5m Network RX + TX Bandwidth Split", "namespace-network-bandwidth-split", openNamespaceNetworkBandwidthSplitModal],
      ["Bare-Metal Mounted Filesystem Types & Capacity Breakdown", "host-disk-filesystem-types", openHostDiskFilesystemTypesModal],
      ["Per-Namespace Pod TerminationGracePeriodSeconds Distribution", "pod-termination-grace-summary", openPodTerminationGraceSummaryModal],
      ["CIS 5.2.9 Elevated Capabilities.Add Container Grants Punch-List", "pod-capabilities-added-gaps", openPodCapabilitiesAddedGapsModal],
      ["Longhorn Volume AccessMode (RWO/RWX), Encryption & Migratable Audit", "longhorn-volume-access-modes", openLonghornVolumeAccessModesModal],
      ["Prometheus Per-Job UP vs DOWN Scrape Target Health Matrix", "prom-targets-by-job-health", openPromTargetsByJobHealthModal],
      ["700-OpenAPI / 510-MCP / 353-Hub Historic Executive Readiness Seal", "seal-700", openPlatformSeal700Modal],
      ["Zero-Secret Env secretKeyRef & envFrom Secret Surface Audit", "pod-env-secret-refs-audit", openPodEnvSecretRefsAuditModal],
      ["CIS 5.1.6 ServiceAccount Token AutoMount Gap Punch-List", "pod-automount-sa-gaps", openPodAutomountSaGapsModal],
      ["Ingress Annotation Keys Inventory & Legacy Annotation Detector", "ingress-annotations-inventory", openIngressAnnotationsInventoryModal],
      ["FinOps Top 20 Live CPU-Consuming Pods (5m mCPU & Share %)", "pod-cpu-usage-top", openPodCpuUsageTopModal],
      ["Bare-Metal Physical Disk 5m Read + Write MiB/s Throughput Top", "host-disk-throughput-iops-top", openHostDiskThroughputIopsTopModal],
      ["Pod InitContainers Completion, Native Sidecar & Restart Status", "pod-init-container-status", openPodInitContainerStatusModal],
      ["CIS 5.2 HostPath Volume Mounts Punch-List & App Isolation Guard", "pod-hostpath-mount-gaps", openPodHostpathMountGapsModal],
      ["PVC Pending / Lost Instant Storage Availability Watchdog", "pvc-pending-or-lost-guard", openPvcPendingOrLostGuardModal],
      ["FinOps Top 20 Live Memory-Consuming Pods (Working-Set MiB)", "pod-memory-usage-top", openPodMemoryUsageTopModal],
      ["Bare-Metal Linux Kernel Socket Pool States (TCP/TIME_WAIT/Orphan)", "host-network-socket-states", openHostNetworkSocketStatesModal],
      ["Pod ConfigMap References Coupling (Volume Mounts & EnvRefs)", "pod-configmap-refs-audit", openPodConfigmapRefsAuditModal],
      ["CIS 5.2.5 AllowPrivilegeEscalation=false Gap Punch-List", "pod-privilege-escalation-gaps", openPodPrivilegeEscalationGapsModal],
      ["Headless Services (clusterIP=None) & StatefulSet Discovery Audit", "service-headless-inventory", openServiceHeadlessInventoryModal],
      ["Prometheus TSDB WAL Truncations, Compactions & Head GC Health", "prom-wal-replay-and-head", openPromWalReplayAndHeadModal],
      ["Bare-Metal Linux 5m CPU Mode Breakdown (User/Sys/IOwait/Idle)", "host-cpu-user-sys-iowait-ratio", openHostCpuUserSysIowaitRatioModal],
      ["Containers Missing CPU or Memory Resource Limits Punch-List", "pod-resource-limits-gaps", openPodResourceLimitsGapsModal],
      ["ExternalSecret Ready/SecretSynced Live Condition Triage", "externalsecrets-sync-errors", openExternalsecretsSyncErrorsModal],
      ["Longhorn Volume Replica Count, Attached/Detached & Robustness", "longhorn-volume-replica-count", openLonghornVolumeReplicaCountModal],
      ["Prometheus Active Firing & Pending Alerts Live Table", "prom-alert-rules-firing-list", openPromAlertRulesFiringListModal],
      ["Bare-Metal Physical Mountpoint Free GiB & Device Capacity Map", "host-disk-space-free-gib", openHostDiskSpaceFreeGibModal],
      ["Containers Missing CPU or Memory Requests Punch-List", "pod-resource-requests-gaps", openPodResourceRequestsGapsModal],
      ["Pods Using Shared 'default' ServiceAccount & Token Posture", "pod-default-sa-usage", openPodDefaultSaUsageModal],
      ["Ingress Routing Complexity Catalog (Hosts, Paths, TLS & Class)", "ingress-host-paths-count", openIngressHostPathsCountModal],
      ["FinOps Per-Namespace 5m Live CPU Usage (Cores & Share %)", "namespace-cpu-usage-share", openNamespaceCpuUsageShareModal],
      ["Bare-Metal Memory Active/Inactive & Anon/File Split + Dirty MiB", "host-memory-active-inactive-split", openHostMemoryActiveInactiveSplitModal],
      ["Loop 600 Landmark Seal (730 OpenAPI / 540 MCP / 383 Hub)", "seal-loop-600", openPlatformSealLoop600Modal],
      ["Container Ephemeral-Storage Requests & Limits Coverage by NS", "pod-ephemeral-storage-limits", openPodEphemeralStorageLimitsModal],
      ["Namespace Pod Security Standards (Enforce/Audit/Warn) Audit", "namespace-pss-enforcement", openNamespacePssEnforcementModal],
      ["StorageClass Single-Default Guard, ReclaimPolicy & Expansion", "storageclass-default-audit", openStorageclassDefaultAuditModal],
      ["CoreDNS Live 5m Response RCodes (NOERROR/NXDOMAIN/SERVFAIL) & Types", "coredns-rcodes-and-types", openCorednsRcodesAndTypesModal],
      ["Deployment Rollout Strategy (RollingUpdate vs Recreate & Surge)", "deployment-update-strategy-audit", openDeploymentUpdateStrategyAuditModal],
      ["Running Containers Explicit UID=0 Root vs Non-Root Summary by NS", "pod-uid-gid-summary", openPodUidGidSummaryModal],
      ["Service Selector Zero-Ready-Endpoint Orphans Watchdog", "service-selector-orphans", openServiceSelectorOrphansModal],
      ["Traefik Ingress 24h HTTP Status Codes & 5xx Error Rate Breakdown", "traefik-entrypoint-24h-codes", openTraefikEntrypoint24hCodesModal],
      ["Bare-Metal CPU SoftIRQ, IRQ, IOWait & Hypervisor Steal Watchdog", "host-cpu-softirq-steal-watch", openHostCpuSoftirqStealWatchModal],
      ["550-Live-MCP Landmark Seal (740 OpenAPI / 550 MCP / 393 Hub)", "seal-550-mcp", openPlatformSeal550McpModal],
      ["Batch Job TTL-After-Finished, BackoffLimit & Stale Finished Jobs Audit", "job-ttl-and-completions", openJobTtlAndCompletionsModal],
      ["Pod Custom /etc/hosts hostAliases & Non-ClusterFirst DNS Bypass Audit", "pod-host-aliases-and-dns", openPodHostAliasesAndDnsModal],
      ["Unmounted / Orphaned Bound PVCs Storage Cost-Leak Detector", "pvc-orphan-unbound-watch", openPvcOrphanUnboundWatchModal],
      ["Prometheus Live Scrape Sample Cardinality & Target Share % by Job", "prom-cardinality-by-job", openPromCardinalityByJobModal],
      ["StatefulSet Rollout Strategy (RollingUpdate vs OnDelete) & VCT Matrix", "statefulset-update-strategy", openStatefulsetUpdateStrategyModal],
      ["Running Containers AppArmor Profile Coverage & Unconfined Audit", "pod-apparmor-annotations-audit", openPodApparmorAnnotationsAuditModal],
      ["Ingress-to-Service Live Backend Reference Integrity Guard (503 Check)", "ingress-backend-services-verify", openIngressBackendServicesVerifyModal],
      ["Prometheus Zero-Blindspot Scrape Targets DOWN Watchdog", "prom-targets-down-watch", openPromTargetsDownWatchModal],
      ["Bare-Metal NVMe/SATA/MD Block Device In-Flight Queue & Busy Util %", "host-disk-queue-in-flight-watch", openHostDiskQueueInFlightWatchModal],
      ["750-OpenAPI / 560-Live-MCP / 403-Hub Executive Landmark Seal", "seal-750", openPlatformSeal750Modal],
      ["DaemonSet Rollout Strategy (RollingUpdate vs OnDelete) & Node Readiness", "daemonset-update-strategy", openDaemonsetUpdateStrategyModal],
      ["Per-Namespace Pod hostNetwork / hostPID / hostIPC Isolation Matrix", "pod-ipc-pid-net-matrix", openPodIpcPidNetMatrixModal],
      ["FinOps Per-Namespace Live Container Working-Set RAM (GiB & Share %)", "namespace-memory-usage-share", openNamespaceMemoryUsageShareModal],
      ["Bare-Metal Physical NIC Carrier State & 24h RX/TX Hardware Errors", "host-network-interface-errors-watch", openHostNetworkInterfaceErrorsWatchModal],
      ["Pod PriorityClass Distribution & Preemption Protection Audit", "pod-priority-class-audit", openPodPriorityClassAuditModal],
      ["Cluster-Wide Running Pod Volume Types Inventory (PVC/Secret/EmptyDir)", "pod-volume-types-inventory", openPodVolumeTypesInventoryModal],
      ["LoadBalancer & NodePort externalTrafficPolicy Client-IP Audit", "service-external-traffic-policy", openServiceExternalTrafficPolicyModal],
      ["Prometheus TSDB Head Series Count & 5m Series Creation Churn Rate", "prom-series-churn-rate", openPromSeriesChurnRateModal],
      ["Bare-Metal Linux Page Cache, Slab Reclaimable/Unreclaimable & PageTables", "host-memory-page-cache-and-slab", openHostMemoryPageCacheAndSlabModal],
      ["Pod Custom dnsConfig (ndots, Nameservers & Search Domains) Audit", "pod-dns-config-audit", openPodDnsConfigAuditModal],
      ["Pod shareProcessNamespace & hostUsers=false PID/User Isolation Audit", "pod-share-process-ns-audit", openPodShareProcessNsAuditModal],
      ["Live PVC Actual Disk Utilization % & Free GiB Top Consumers", "pvc-capacity-utilization-top", openPvcCapacityUtilizationTopModal],
      ["Prometheus TSDB On-Disk Storage Blocks (GiB) & Compaction Health", "prom-storage-blocks-watch", openPromStorageBlocksWatchModal],
      ["Bare-Metal Kernel Interrupts/s, Context Switches/s, Forks/s & Run Queue", "host-cpu-interrupts-and-forks-rate", openHostCpuInterruptsAndForksRateModal],
      ["Multi-Replica Deployments Anti-Affinity & TopologySpread HA Audit", "pod-affinity-and-spread-audit", openPodAffinityAndSpreadAuditModal],
      ["ServiceAccount imagePullSecrets & Automount Token Hardening Matrix", "serviceaccount-image-pull-secrets", openServiceaccountImagePullSecretsModal],
      ["Zero-Trust Namespace Default-Deny Egress NetworkPolicy Coverage", "networkpolicy-default-deny-egress", openNetworkpolicyDefaultDenyEgressModal],
      ["Prometheus Alert & Recording Rule Groups Evaluation Latency Top", "prom-rule-groups-duration", openPromRuleGroupsDurationModal],
      ["Bare-Metal Physical Filesystem Mountpoints Fill % & Free GiB Watch", "host-filesystem-space-pressure-top", openHostFilesystemSpacePressureTopModal],
      ["Container Graceful-Shutdown preStop & postStart Lifecycle Hooks Audit", "pod-lifecycle-hooks-audit", openPodLifecycleHooksAuditModal],
      ["Zero-Secret Container Env Binding Sources (Secret/ConfigMap/FieldRef)", "pod-env-valuefrom-sources", openPodEnvValuefromSourcesModal],
      ["Ingress pathType Hygiene Distribution (Prefix vs Exact vs ImplSpec)", "ingress-path-types-audit", openIngressPathTypesAuditModal],
      ["Blackbox Live Synthetic HTTP Status Codes & Response Latency Ledger", "blackbox-http-status-matrix", openBlackboxHttpStatusMatrixModal],
      ["Bare-Metal Linux TCP Established, TIME_WAIT, Orphan & UDP Sockets Watch", "host-network-tcp-established-and-tw", openHostNetworkTcpEstablishedAndTwModal],
      ["Pod restartPolicy & Container terminationMessagePolicy Audit", "pod-restart-policy-audit", openPodRestartPolicyAuditModal],
      ["Pod fsGroup, fsGroupChangePolicy (OnRootMismatch) & Supplemental GIDs", "pod-fsgroup-and-supplemental-gids", openPodFsgroupAndSupplementalGidsModal],
      ["Live PVC Inode Utilization % Top Consumers (Exhaustion Guard)", "pvc-inode-utilization-top", openPvcInodeUtilizationTopModal],
      ["Prometheus Live 5m HTTP API & Query Handler Request Rate Profiler", "prom-http-requests-rate", openPromHttpRequestsRateModal],
      ["Bare-Metal Block Device Live 5m Read/Write MiB/s Throughput Profiler", "host-disk-read-write-bytes-rate", openHostDiskReadWriteBytesRateModal],
      ["Loop 650 Landmark Seal (780 OpenAPI / 590 Live MCP / 433 Hub)", "seal-loop-650", openPlatformSealLoop650Modal],
      ["Init-Container Image Provenance, :latest Guard & Resource Limits", "pod-init-container-images", openPodInitContainerImagesModal],
      ["Per-Namespace Linux Capabilities Drop ALL vs Added Caps Matrix", "pod-capabilities-drop-matrix", openPodCapabilitiesDropMatrixModal],
      ["Service Ports TCP/UDP/SCTP Protocol Mix & Named Ports Audit", "service-ports-protocol-audit", openServicePortsProtocolAuditModal],
      ["Prometheus Per-Job Scrape Health & Slowest Scrape Latency Watch", "prom-scrape-errors-watch", openPromScrapeErrorsWatchModal],
      ["Running Pod terminationGracePeriodSeconds Distribution & Drain Bands", "pod-termination-grace-distribution", openPodTerminationGraceDistributionModal],
      ["Per-Namespace Container VolumeMounts Read-Only vs Read-Write Audit", "pod-readonly-mounts-audit", openPodReadonlyMountsAuditModal],
      ["Ingress Host HTTPS TLS Coverage & Cleartext Host Detector", "ingress-tls-hosts-coverage", openIngressTlsHostsCoverageModal],
      ["Platform Go Services 5m GC Pause Time & Live Heap-In-Use Profiler", "prom-go-gc-pause-watch", openPromGoGcPauseWatchModal],
      ["Bare-Metal Linux 1m/5m/15m Load Average vs Logical Core Ratio", "host-cpu-load-per-core-ratio", openHostCpuLoadPerCoreRatioModal],
      ["600-Live-MCP Landmark Seal (790 OpenAPI / 600 MCP / 443 Hub)", "seal-600-mcp", openPlatformSeal600McpModal],
      ["Per-Namespace Container Liveness, Readiness & Startup Probes Matrix", "pod-liveness-readiness-matrix", openPodLivenessReadinessMatrixModal],
      ["Per-Namespace CIS 5.2.5 allowPrivilegeEscalation=false Matrix", "pod-allow-priv-esc-matrix", openPodAllowPrivEscMatrixModal],
      ["PVC Counts & Claimed GiB Capacity Distribution by StorageClass", "pvc-storageclass-distribution", openPvcStorageclassDistributionModal],
      ["Platform Scraped Processes Open FDs % & Resident Memory Watch", "prom-process-fds-and-mem", openPromProcessFdsAndMemModal],
      ["Per-Namespace CPU & Memory Limits-to-Requests Burst Overcommit Ratio", "pod-resource-ratio-overcommit", openPodResourceRatioOvercommitModal],
      ["Per-Namespace CIS 5.2.6 runAsNonRoot=true Enforcement Matrix", "pod-runas-nonroot-matrix", openPodRunasNonrootMatrixModal],
      ["Ingress TLS Termination Modes (K8s TLS Secrets vs ACME certResolver)", "ingress-tls-secret-refs-audit", openIngressTlsSecretRefsAuditModal],
      ["Prometheus Service-Discovery Target Pool Sizes Distribution", "prom-targets-scrape-pool-sizes", openPromTargetsScrapePoolSizesModal],
      ["Bare-Metal Physical NIC Negotiated Link Speed (Gbps) & MTU Inventory", "host-network-interface-speed-and-mtu", openHostNetworkInterfaceSpeedAndMtuModal],
      ["800-OpenAPI / 610-Live-MCP / 453-Hub Historic Executive Seal", "seal-800", openPlatformSeal800Modal],
      ["Per-Namespace Kubernetes QoS Class (Guaranteed/Burstable/BestEffort)", "pod-qos-class-matrix", openPodQosClassMatrixModal],
      ["Per-Namespace CIS 5.7.2 Seccomp Profile (RuntimeDefault/Localhost)", "pod-seccomp-profile-matrix", openPodSeccompProfileMatrixModal],
      ["FinOps Per-Namespace Live Container Disk I/O (Read+Write MiB/s)", "namespace-disk-io-share", openNamespaceDiskIoShareModal],
      ["Bare-Metal Linux 5m vmstat Page Faults, Major Faults & Page-Ins/Outs", "host-memory-vmstat-page-faults", openHostMemoryVmstatPageFaultsModal],
      ["Zero-Secret envFrom Bulk ConfigMap & Secret Injection Inventory", "pod-env-from-inventory", openPodEnvFromInventoryModal],
      ["Exact Node hostPath Directory Mounts Breakdown (System vs App Scope)", "pod-hostpath-paths-breakdown", openPodHostpathPathsBreakdownModal],
      ["Service sessionAffinity (ClientIP Stickiness vs Stateless None) Audit", "service-session-affinity-audit", openServiceSessionAffinityAuditModal],
      ["Prometheus TSDB Live Retention Span (Days) & Storage Footprint Watch", "prom-tsdb-retention-watch", openPromTsdbRetentionWatchModal],
      ["Bare-Metal Per-CPU-Core 5m Utilization % & Hot-Core Skew Profiler", "host-cpu-per-core-balance", openHostCpuPerCoreBalanceModal],
      ["Deployment revisionHistoryLimit Hygiene (<=5 vs Unbounded Default 10)", "deployment-revision-history-audit", openDeploymentRevisionHistoryAuditModal],
      ["Per-Namespace Container Image Immutable @sha256: Digest Pinning Matrix", "pod-image-digest-pinned-matrix", openPodImageDigestPinnedMatrixModal],
      ["Longhorn Volume Allocated vs Actual Thin-Provisioned GiB Savings", "longhorn-volume-size-and-actual", openLonghornVolumeSizeAndActualModal],
      ["Prometheus Live TSDB Head Ingestion Rate (Samples/s, Chunks/s & SymTab)", "prom-wal-size-and-samples", openPromWalSizeAndSamplesModal],
      ["Bare-Metal Block Device Live 5m Read/Write IOPS Top Profiler", "host-disk-iops-read-write-top", openHostDiskIopsReadWriteTopModal],
      ["Running Pod Scheduling Constraints (nodeSelector/Affinity/Tolerations)", "pod-node-affinity-audit", openPodNodeAffinityAuditModal],
      ["Per-Namespace CIS readOnlyRootFilesystem=true Enforcement Matrix", "pod-readonly-rootfs-matrix", openPodReadonlyRootfsMatrixModal],
      ["IngressClass Distribution (Explicit ClassName vs Legacy Annotation)", "ingress-class-distribution", openIngressClassDistributionModal],
      ["Prometheus Per-Job Scrape Jitter Ratio & Timeout Headroom Profiler", "prom-targets-scrape-timeout-headroom", openPromTargetsScrapeTimeoutHeadroomModal],
      ["Bare-Metal Linux Dirty Pages, Writeback, Mapped & Mlocked Memory Watch", "host-memory-dirty-writeback-watch", openHostMemoryDirtyWritebackWatchModal],
      ["Cluster-Wide Running Container Declared containerPort Inventory", "pod-container-ports-inventory", openPodContainerPortsInventoryModal],
      ["Per-Namespace CIS 5.1.6 automountServiceAccountToken=false Matrix", "pod-automount-token-matrix", openPodAutomountTokenMatrixModal],
      ["StorageClass VolumeBindingMode (WFFC vs Immediate) & Expansion Matrix", "pvc-volume-binding-modes", openPvcVolumeBindingModesModal],
      ["Prometheus Live Scraped Targets & Availability % by Namespace", "prom-targets-by-namespace", openPromTargetsByNamespaceModal],
      ["Bare-Metal Linux 5m TCP OutSegs, Retransmit Ratio % & ListenDrops", "host-network-tcp-retransmits-rate", openHostNetworkTcpRetransmitsRateModal],
      ["Per-Namespace Container imagePullPolicy (IfNotPresent vs Always) Matrix", "pod-pull-policy-matrix", openPodPullPolicyMatrixModal],
      ["Per-Namespace Container hostPort Exposure Matrix (System vs App Scope)", "pod-host-ports-matrix", openPodHostPortsMatrixModal],
      ["Per-Namespace Service Type Matrix (ClusterIP/Headless/NodePort/LB)", "service-clusterip-types-matrix", openServiceClusteripTypesMatrixModal],
      ["Top 25 Noisiest Prometheus Scrape Target Instances by Sample Volume", "prom-targets-scrape-samples-top", openPromTargetsScrapeSamplesTopModal],
      ["Bare-Metal Linux Committed_AS Overcommit %, Available RAM & Swap Watch", "host-memory-swap-and-committed-watch", openHostMemorySwapAndCommittedWatchModal],
      ["Loop 700 Landmark Seal (830 OpenAPI / 640 Live MCP / 483 Hub)", "seal-loop-700", openPlatformSealLoop700Modal],
      ["Active Ephemeral Debug Containers (kubectl debug) Watchdog", "pod-ephemeral-containers-watch", openPodEphemeralContainersWatchModal],
      ["Per-Namespace CIS 5.2.1 Privileged Container Isolation Matrix", "pod-privileged-matrix", openPodPrivilegedMatrixModal],
      ["Longhorn Volume Robustness (Healthy/Degraded/Faulted) & Attach State", "longhorn-volume-robustness-matrix", openLonghornVolumeRobustnessMatrixModal],
      ["Alertmanager Receiver Integrations Notification Delivery & Fail Ledger", "prom-alertmanager-notifications-rate", openPromAlertmanagerNotificationsRateModal],
      ["Container terminationMessagePath & Crash-Diagnostics Policy Audit", "pod-termination-log-paths", openPodTerminationLogPathsModal],
      ["Running Pod Custom Linux Kernel sysctls & seLinuxOptions Audit", "pod-selinux-and-sysctls-audit", openPodSelinuxAndSysctlsAuditModal],
      ["Kubernetes Endpoints Unready (notReadyAddresses) Live Watchdog", "endpoints-notready-watch", openEndpointsNotreadyWatchModal],
      ["Prometheus Per-Job New Series Added (scrape_series_added) Churn Watch", "prom-targets-scrape-series-added", openPromTargetsScrapeSeriesAddedModal],
      ["Bare-Metal Block Device Live 5m Read/Write Await Latency (ms) Top", "host-disk-await-latency-top", openHostDiskAwaitLatencyTopModal],
      ["650-Live-MCP Landmark Seal (840 OpenAPI / 650 MCP / 493 Hub)", "seal-650-mcp", openPlatformSeal650McpModal],
      ["Running Pod emptyDir Volume sizeLimit & RAM-Backed Exposure Audit", "pod-volume-emptydir-limits", openPodVolumeEmptydirLimitsModal],
      ["Per-Namespace Dedicated vs Shared 'default' ServiceAccount Matrix", "pod-serviceaccount-usage-matrix", openPodServiceaccountUsageMatrixModal],
      ["Per-Namespace Ingress Count, Routed Hosts & TLS Blocks Summary", "ingress-tls-certs-count-by-ns", openIngressTlsCertsCountByNsModal],
      ["Top 25 Prometheus Scrape Targets by Post-Relabel Kept Samples", "prom-targets-post-relabel-top", openPromTargetsPostRelabelTopModal],
      ["Per-Namespace Container startupProbe & Liveness Delay Matrix", "pod-startup-probe-matrix", openPodStartupProbeMatrixModal],
      ["Per-Namespace Pod hostPID & hostIPC Isolation Matrix (Sys vs App)", "pod-host-pid-ipc-matrix", openPodHostPidIpcMatrixModal],
      ["Per-Namespace PVC AccessModes (RWO / RWX / ROX) Distribution Matrix", "pvc-access-modes-matrix", openPvcAccessModesMatrixModal],
      ["Prometheus Per-Job Relabel Drop Cardinality Savings % Profiler", "prom-targets-scrape-relabel-drops", openPromTargetsScrapeRelabelDropsModal],
      ["Bare-Metal Physical NIC Live 5m RX & TX Throughput (Mbps) Profiler", "host-network-interface-rx-tx-mbps", openHostNetworkInterfaceRxTxMbpsModal],
      ["Historic 850 OpenAPI / 660 MCP / 503-Audit Hub SHA-256 Executive Seal", "seal-850", openSeal850Modal],
      ["Per-Namespace Pod terminationGracePeriodSeconds Audit (<10s / 30s / >60s)", "pod-termination-grace-period-audit", openPodTerminationGracePeriodAuditModal],
      ["Per-Namespace Pod spec.hostNetwork Isolation Matrix (System vs App)", "pod-host-network-matrix", openPodHostNetworkMatrixModal],
      ["Per-Namespace PVC volumeMode (Filesystem vs Block) & GiB Matrix", "pvc-volume-mode-matrix", openPvcVolumeModeMatrixModal],
      ["Bare-Metal Kernel CPU Context Switches/s, Procs & File Descriptors", "host-cpu-context-switches-and-procs", openHostCpuContextSwitchesAndProcsModal],
      ["Per-Namespace Pod spec.dnsPolicy Distribution Matrix", "pod-dns-policy-matrix", openPodDnsPolicyMatrixModal],
      ["Per-Namespace Pod AppArmor Confinement & Unconfined Detector", "pod-apparmor-profile-matrix", openPodApparmorProfileMatrixModal],
      ["Per-Namespace Service Ports, TCP/UDP/SCTP & Naming Hygiene Matrix", "service-port-protocols-matrix", openServicePortProtocolsMatrixModal],
      ["Top 25 Slowest Prometheus Scrape Targets by Duration (ms)", "prom-targets-scrape-duration-top", openPromTargetsScrapeDurationTopModal],
      ["Bare-Metal Linux Kernel Sockstat Socket States Summary", "host-network-socket-states-summary", openHostNetworkSocketStatesSummaryModal],
      ["Per-Namespace Pod spec.tolerations Coverage Matrix", "pod-tolerations-coverage-matrix", openPodTolerationsCoverageMatrixModal],
      ["Per-Namespace Pod hostPath volumeMounts ReadOnly vs Writable Matrix", "pod-hostpath-readonly-matrix", openPodHostpathReadonlyMatrixModal],
      ["Per-Namespace PVC Phase (Bound/Pending/Lost) & Age Summary", "pvc-phase-and-age-summary", openPvcPhaseAndAgeSummaryModal],
      ["Per-Job Prometheus Target Availability (Up Ratio %)", "prom-targets-up-ratio-by-job", openPromTargetsUpRatioByJobModal],
      ["Bare-Metal Linux Kernel Memory Buffers, Cached & Active/Inactive GiB", "host-memory-buffers-and-cached-ratio", openHostMemoryBuffersAndCachedRatioModal],
      ["Per-Namespace Container Image :latest / Untagged vs Pinned Matrix", "pod-image-tag-latest-matrix", openPodImageTagLatestMatrixModal],
      ["Per-Namespace Pod User Namespaces (hostUsers: false) Isolation Matrix", "pod-ipc-uts-userns-matrix", openPodIpcUtsUsernsMatrixModal],
      ["Per-Namespace Service externalIPs (CVE-2020-8554) & LB/NodePort Watch", "service-external-ips-watch", openServiceExternalIpsWatchModal],
      ["Prometheus Service-Discovery Discovered Targets per Pool", "prom-targets-scrape-pool-targets", openPromTargetsScrapePoolTargetsModal],
      ["Bare-Metal Block Device 5m I/O Busy Utilization % & Queue Profiler", "host-disk-utilization-busy-pct-top", openHostDiskUtilizationBusyPctTopModal],
      ["Top 25 Containers by Environment Variable Count (Config Sprawl)", "pod-env-vars-count-top", openPodEnvVarsCountTopModal],
      ["Per-Namespace Container Linux capabilities.add & Risky Caps Watch", "pod-capabilities-add-watch", openPodCapabilitiesAddWatchModal],
      ["Cluster PVCs by StorageClass, Bound Counts & Requested GiB", "pvc-storageclass-reclaim-watch", openPvcStorageclassReclaimWatchModal],
      ["Per-Job Prometheus Avg Scrape Duration (ms) & Scraped Samples", "prom-targets-scrape-interval-audit", openPromTargetsScrapeIntervalAuditModal],
      ["Bare-Metal Linux 5m CPU Mode Breakdown (User/Sys/IOWait/SoftIRQ)", "host-cpu-softirq-and-steal-watch", openHostCpuSoftirqAndStealWatchModal],
      ["Per-Namespace Container terminationMessagePolicy (FallbackToLogs) Audit", "pod-termination-message-policy-audit", openPodTerminationMessagePolicyAuditModal],
      ["Per-Namespace Container securityContext.procMount (Default vs Unmasked)", "pod-proc-mount-and-masked-paths", openPodProcMountAndMaskedPathsModal],
      ["Per-Namespace Ingress TLS Issuer & Traefik Security Middleware Matrix", "ingress-annotations-security-matrix", openIngressAnnotationsSecurityMatrixModal],
      ["Prometheus TSDB Head Series, Chunks & Compaction Failure Watchdog", "prom-tsdb-head-series-and-chunks", openPromTsdbHeadSeriesAndChunksModal],
      ["Bare-Metal Physical NIC Live 5m RX/TX Packet Errors & Drops Watchdog", "host-network-interface-errors-and-drops", openHostNetworkInterfaceErrorsAndDropsModal],
      ["Loop 750 Landmark SHA-256 Executive Seal (880 OpenAPI / 690 MCP / 533-Hub)", "seal-loop-750", openSealLoop750Modal],
      ["Per-Namespace Container Custom command, args & workingDir Override Audit", "pod-working-dir-and-args-audit", openPodWorkingDirAndArgsAuditModal],
      ["Per-Namespace Container Explicit runAsUser: 0 (UID 0 Root) Watchdog", "pod-runas-user-zero-watch", openPodRunasUserZeroWatchModal],
      ["Longhorn Node Storage Pool Capacity, Used & Reserved GiB Profiler", "longhorn-replica-health-ratio", openLonghornReplicaHealthRatioModal],
      ["Bare-Metal Mounted ext4/xfs Filesystem Inode Utilization % Watchdog", "host-filesystem-inode-pressure-top", openHostFilesystemInodePressureTopModal],
      ["Per-Namespace Container CPU+Memory Requests Coverage Ratio Matrix", "pod-resource-requests-ratio-matrix", openPodResourceRequestsRatioMatrixModal],
      ["Per-Namespace Pod spec.hostAliases (/etc/hosts Injection) Watchdog", "pod-host-aliases-audit", openPodHostAliasesAuditModal],
      ["Per-Namespace Service Headless (clusterIP=None) vs ClusterIP Matrix", "service-headless-vs-clusterip-matrix", openServiceHeadlessVsClusteripMatrixModal],
      ["Per-Job Prometheus Peak Scrape Duration vs 15s Timeout Budget %", "prom-targets-scrape-timeout-pct", openPromTargetsScrapeTimeoutPctModal],
      ["Bare-Metal Kernel AnonPages, Shmem, PageTables & KernelStack GiB", "host-memory-anon-and-shmem-watch", openHostMemoryAnonAndShmemWatchModal],
      ["Historic 700 Live MCP Tools SHA-256 Executive Seal (890 OpenAPI / 543-Hub)", "seal-700-mcp", openSeal700McpModal],
      ["Container Image Registry Host Domains Inventory (Sovereign vs External)", "pod-image-registry-domains", openPodImageRegistryDomainsModal],
      ["Per-Namespace Pod Secret volumeMounts ReadOnly Hardening Audit", "pod-readonly-secret-mounts", openPodReadonlySecretMountsModal],
      ["Cluster PVC Capacity Tier Histogram (<=1Gi to >200Gi)", "pvc-capacity-buckets-histogram", openPvcCapacityBucketsHistogramModal],
      ["Per-Job Prometheus Down Scrape Targets (up==0) & Failure Rate %", "prom-targets-scrape-errors-rate", openPromTargetsScrapeErrorsRateModal],
      ["Per-Namespace Liveness Probe failureThreshold & timeoutSeconds Audit", "pod-startup-and-liveness-thresholds", openPodStartupAndLivenessThresholdsModal],
      ["Per-Namespace Pod hostPath Sensitive Root (/etc, /proc, /sys) Watch", "pod-hostpath-root-exposure", openPodHostpathRootExposureModal],
      ["Per-Namespace Ingress Named vs Numeric Backend Ports & TLS Secret Matrix", "ingress-backend-port-types", openIngressBackendPortTypesModal],
      ["Per-Job Prometheus Scrape Freshness / Staleness Lag Watchdog (sec)", "prom-targets-scrape-staleness-watch", openPromTargetsScrapeStalenessWatchModal],
      ["Bare-Metal Block Device Live 5m Read & Write Throughput (MB/s)", "host-disk-read-write-throughput-mbs", openHostDiskReadWriteThroughputMbsModal],
      ["HISTORIC 900 OpenAPI / 710 Live MCP / 553-Audit Hub SHA-256 Seal", "seal-900", openSeal900Modal],
      ["Per-Namespace Pod Container Count Histogram (1 / 2 Sidecar / 3+ Multi)", "pod-container-count-histogram", openPodContainerCountHistogramModal],
      ["Per-Namespace Pod fsGroup & fsGroupChangePolicy (OnRootMismatch) Matrix", "pod-fsgroup-policy-matrix", openPodFsgroupPolicyMatrixModal],
      ["Per-Namespace PVC App-Ownership Labeling & Annotations Hygiene Audit", "pvc-labels-and-annotations-hygiene", openPvcLabelsAndAnnotationsHygieneModal],
      ["Bare-Metal 1m/5m/15m Linux Load Average Normalized Per Logical Core", "host-cpu-load-average-per-core", openHostCpuLoadAveragePerCoreModal],
      ["Per-Namespace Deployment RollingUpdate maxUnavailable=0 vs Recreate", "deployment-max-surge-unavailable-audit", openDeploymentMaxSurgeUnavailableAuditModal],
      ["Per-Namespace Container Explicit runAsGroup (Non-Root vs GID 0)", "pod-runas-group-and-fsgroup-audit", openPodRunasGroupAndFsgroupAuditModal],
      ["Per-Namespace Endpoints HA Fan-Out (>=2 Ready vs Single vs Zero)", "service-endpoints-balance-ratio", openServiceEndpointsBalanceRatioModal],
      ["Per-Job Prometheus Post-Relabel Kept Series Share (%) Cardinality", "prom-targets-scrape-series-per-job", openPromTargetsScrapeSeriesPerJobModal],
      ["Bare-Metal Linux Kernel TCP CurrEstab, Active/Passive Opens & Segs/s", "host-network-tcp-estab-and-listen-watch", openHostNetworkTcpEstabAndListenWatchModal],
      ["Per-Namespace StatefulSet VolumeClaimTemplates & Projected GiB Audit", "statefulset-volume-claim-templates", openStatefulsetVolumeClaimTemplatesModal],
      ["Per-Namespace Pod Projected Volume Sources (Bound SA Token / CM / Secret)", "pod-projected-volume-sources", openPodProjectedVolumeSourcesModal],
      ["Per-Namespace Ingress Hostname TLS SAN Coverage Matrix", "ingress-host-tls-san-coverage", openIngressHostTlsSanCoverageModal],
      ["Per-Job Prometheus Peak Single-Target Scraped Samples Spike Watchdog", "prom-targets-scrape-sample-limit-headroom", openPromTargetsScrapeSampleLimitHeadroomModal],
      ["Bare-Metal Linux Kernel Slab Reclaimable vs Unreclaimable GiB", "host-memory-slab-reclaimable-ratio", openHostMemorySlabReclaimableRatioModal],
      ["Per-Namespace DaemonSet updateStrategy (RollingUpdate vs OnDelete)", "daemonset-update-strategy-audit", openDaemonsetUpdateStrategyAuditModal],
      ["Cluster Pod Volume Source Types Distribution (Projected / PVC / hostPath)", "pod-volume-types-security-audit", openPodVolumeTypesSecurityAuditModal],
      ["Per-Namespace NetworkPolicy Blanket vs Targeted Selectors & Egress", "networkpolicy-pod-selector-coverage", openNetworkpolicyPodSelectorCoverageModal],
      ["Per-Job Prometheus Targets, Avg Samples/Target & Avg Latency (ms)", "prom-targets-by-scrape-job-health", openPromTargetsByScrapeJobHealthModal],
      ["Bare-Metal Linux Kernel 5m UDP Datagrams, Errors & ICMP Rate", "host-network-udp-and-icmp-rate", openHostNetworkUdpAndIcmpRateModal],
      ["Per-Namespace CronJob Active vs Suspended & ConcurrencyPolicy Audit", "cronjob-schedule-and-suspend-audit", openCronjobScheduleAndSuspendAuditModal],
      ["Unified Pod Kernel Namespace Isolation Scorecard (HostNS + UserNS)", "pod-host-ipc-pid-net-summary", openPodHostIpcPidNetSummaryModal],
      ["PVC Unbound (Pending/Lost) & Stuck Terminating Finalizer Watchdog", "pvc-unbound-and-terminating-watch", openPvcUnboundAndTerminatingWatchModal],
      ["Per-Job Prometheus Series Added vs Scraped Samples Churn Ratio (%)", "prom-targets-scrape-body-and-meta", openPromTargetsScrapeBodyAndMetaModal],
      ["Bare-Metal Kernel Entropy Pool Bits & Continuous Boot Uptime Days", "host-cpu-entropy-and-boot-uptime", openHostCpuEntropyAndBootUptimeModal],
      ["Per-Namespace Pod imagePullSecrets Private Registry Auth Coverage", "pod-image-pull-secrets-coverage", openPodImagePullSecretsCoverageModal],
      ["Per-Namespace Pod ConfigMap VolumeMounts Explicit ReadOnly Audit", "pod-readonly-configmap-mounts", openPodReadonlyConfigmapMountsModal],
      ["Per-Namespace Service internalTrafficPolicy (Local vs Cluster) Matrix", "service-internal-traffic-policy", openServiceInternalTrafficPolicyModal],
      ["Prometheus Rule Group Evaluation Failures & Missed Iterations Watchdog", "prom-rule-eval-failures-watch", openPromRuleEvalFailuresWatchModal],
      ["Bare-Metal Kernel HardwareCorrupted RAM, VmallocUsed & DirectMap GiB", "host-memory-hugepages-and-vmalloc-watch", openHostMemoryHugepagesAndVmallocWatchModal],
      ["Loop 800 Landmark SHA-256 Executive Seal (930 OpenAPI / 740 MCP / 583-Hub)", "seal-loop-800", openSealLoop800Modal],
      ["Top 25 Containers by Cumulative RestartCount (Chronic Instability)", "pod-restart-count-top", openPodRestartCountTopModal],
      ["Exact Inventory of Running Pods Using hostNetwork / hostPID / hostIPC", "pod-host-pid-ipc-net-exemptions", openPodHostPidIpcNetExemptionsModal],
      ["Top 25 Longhorn Volumes: Actual Disk Usage vs Provisioned Capacity GiB", "longhorn-volume-actual-vs-provisioned", openLonghornVolumeActualVsProvisionedModal],
      ["Bare-Metal Block Device In-Flight Queue Depth & 5m Merged I/O Rates", "host-disk-queue-depth-and-merged-io", openHostDiskQueueDepthAndMergedIoModal],
      ["Per-Namespace Pod priorityClassName & PreemptionPolicy Audit", "pod-priority-and-preemption-audit", openPodPriorityAndPreemptionAuditModal],
      ["Pod securityContext.sysctls Safe Allowlist Compliance Audit", "pod-sysctls-allowlist-audit", openPodSysctlsAllowlistAuditModal],
      ["Per-Namespace Ingress DefaultBackend vs Explicit Rules Audit", "ingress-default-backend-watch", openIngressDefaultBackendWatchModal],
      ["Per-Namespace Prometheus Scrape Target Availability (Up %)", "prom-targets-scrape-up-by-namespace", openPromTargetsScrapeUpByNamespaceModal],
      ["Bare-Metal Linux Softnet Packet Ring Processed, Drops & Squeezed/s", "host-network-softnet-processed-and-squeezed", openHostNetworkSoftnetProcessedAndSqueezedModal],
      ["Historic 750 Live MCP Tools SHA-256 Executive Seal (940 OpenAPI / 593-Hub)", "seal-750-mcp", openSeal750McpModal],
      ["Exact List of Running Pods with Grace Period > 60s (Drain Planning)", "pod-termination-grace-over-60s-list", openPodTerminationGraceOver60sListModal],
      ["Exact List of Running Pods Lacking Explicit Seccomp Profile", "pod-seccomp-unconfined-list", openPodSeccompUnconfinedListModal],
      ["Top 25 Cluster PVCs Ranked by Requested Storage Capacity (GiB)", "pvc-storage-capacity-top", openPvcStorageCapacityTopModal],
      ["Exact List of Down Prometheus Scrape Targets (up == 0)", "prom-targets-scrape-up-by-job-down-list", openPromTargetsScrapeUpByJobDownListModal],
      ["Running Containers OOMKilled / Exit-137 History Watchdog", "pod-oomkilled-history-watch", openPodOomkilledHistoryWatchModal],
      ["Per-Namespace Effective runAsNonRoot Resolution Matrix", "pod-nonroot-effective-matrix", openPodNonrootEffectiveMatrixModal],
      ["Per-Namespace Service ClientIP SessionAffinity & Timeout Audit", "service-session-affinity-timeout-audit", openServiceSessionAffinityTimeoutAuditModal],
      ["Prometheus TSDB WAL Corruptions, Truncations & Fsync Durability", "prom-tsdb-wal-corruptions-and-truncations", openPromTsdbWalCorruptionsAndTruncationsModal],
      ["Bare-Metal Per-Core Kernel/IRQ/SoftIRQ Overhead % Hot-Core Detector", "host-cpu-irq-and-steal-top-cores", openHostCpuIrqAndStealTopCoresModal],
      ["Historic 950 OpenAPI 3.1 / 760 Live MCP / 603-Hub SHA-256 Executive Seal", "seal-950", openSeal950Modal],
      ["Per-Namespace Pod Termination Log FallbackToLogsOnError Coverage Audit", "pod-termination-log-fallback-list", openPodTerminationLogFallbackListModal],
      ["Per-Namespace Effective SeccompProfile Resolution Matrix", "pod-seccomp-explicit-audit", openPodSeccompExplicitAuditModal],
      ["Per-StorageClass Bound PVC VolumeMode (Filesystem vs Block) & RWX Summary", "pvc-bound-volume-modes-summary", openPvcBoundVolumeModesSummaryModal],
      ["Bare-Metal Linux Netfilter Conntrack Table Utilization Ratio & Headroom", "host-network-conntrack-ratio-watch", openHostNetworkConntrackRatioWatchModal],
      ["Cluster Evicted & Failed Pods Forensics Watchdog", "pod-evicted-and-failed-watch", openPodEvictedAndFailedWatchModal],
      ["Container ImagePullBackOff / CrashLoopBackOff Waiting Errors Watchdog", "pod-image-pull-backoff-watch", openPodImagePullBackoffWatchModal],
      ["Active Namespaces NetworkPolicy Coverage Gaps Audit", "networkpolicy-namespace-gaps-list", openNetworkpolicyNamespaceGapsListModal],
      ["Alertmanager Silences State Breakdown (Active / Pending / Expired)", "prom-alertmanager-silences-summary", openPromAlertmanagerSilencesSummaryModal],
      ["Bare-Metal Hardware hwmon Temperature Sensors Watchdog (°C)", "host-cpu-thermal-and-throttle-watch", openHostCpuThermalAndThrottleWatchModal],
      ["Paused & Stalled Deployment Rollouts Watchdog", "deployment-paused-rollouts-watch", openDeploymentPausedRolloutsWatchModal],
      ["Per-Namespace PSS capabilities.drop=['ALL'] Compliance Audit", "pod-capabilities-drop-all-audit", openPodCapabilitiesDropAllAuditModal],
      ["LoadBalancer & NodePort Services External Ingress Watch", "service-loadbalancer-ingress-watch", openServiceLoadbalancerIngressWatchModal],
      ["Prometheus TSDB Compactions & Failure Durability Ledger", "prom-tsdb-compactions-summary", openPromTsdbCompactionsSummaryModal],
      ["Bare-Metal Linux VM Major/Minor Page-Fault & Paging Rate Watchdog", "host-memory-page-faults-rate-watch", openHostMemoryPageFaultsRateWatchModal],
      ["StatefulSet OrderedReady vs Parallel Policy & Readiness Audit", "statefulset-ordered-vs-parallel-audit", openStatefulsetOrderedVsParallelAuditModal],
      ["CIS 5.1.6 Per-Namespace Explicit automountServiceAccountToken=false Audit", "pod-automount-token-explicit-audit", openPodAutomountTokenExplicitAuditModal],
      ["Ingress TLS Secret Presence & Plaintext Route Watchdog", "ingress-tls-secret-presence-audit", openIngressTlsSecretPresenceAuditModal],
      ["Prometheus Rule Groups Missed Evaluation Iterations Watchdog", "prom-rule-group-missed-iterations", openPromRuleGroupMissedIterationsModal],
      ["Bare-Metal Linux Kernel PageTables, KernelStack & SUnreclaim Overhead", "host-memory-kernel-pagetables-overhead", openHostMemoryKernelPagetablesOverheadModal],
      ["CronJob ConcurrencyPolicy (Forbid/Replace/Allow) & History Limits Audit", "cronjob-concurrency-policy-audit", openCronjobConcurrencyPolicyAuditModal],
      ["Per-Namespace Running Container ReadinessProbe Coverage Audit", "pod-readiness-probe-coverage-audit", openPodReadinessProbeCoverageAuditModal],
      ["Cluster PVC Access Modes Breakdown (RWO / RWX / ROX / RWOP) & GiB", "pvc-access-modes-breakdown-audit", openPvcAccessModesBreakdownAuditModal],
      ["Top 10 Prometheus HTTP API Handlers by Request Volume", "prom-http-requests-handler-summary", openPromHttpRequestsHandlerSummaryModal],
      ["Bare-Metal Physical NIC 5m Rx/Tx Throughput (KB/s & Mbps)", "host-network-physical-nic-throughput", openHostNetworkPhysicalNicThroughputModal],
      ["Per-Namespace Running Container LivenessProbe Coverage Audit", "pod-liveness-probe-coverage-audit", openPodLivenessProbeCoverageAuditModal],
      ["Exact Inventory of Running Privileged Containers (System vs App)", "pod-privileged-containers-watch", openPodPrivilegedContainersWatchModal],
      ["Zero-Ready-Endpoints Selector Service Blackhole Detector", "service-endpoint-port-mismatch-watch", openServiceEndpointPortMismatchWatchModal],
      ["Prometheus TSDB Head Series, Chunks Ratio & GC Cardinality Watchdog", "prom-tsdb-head-series-growth-watch", openPromTsdbHeadSeriesGrowthWatchModal],
      ["Bare-Metal Linux 5m Context Switches, Interrupts & Fork Rate", "host-cpu-context-switch-rate-watch", openHostCpuContextSwitchRateWatchModal],
      ["Historic Loop 850 SHA-256 Executive Seal (980 OpenAPI / 790 MCP / 633-Hub)", "seal-loop-850", openSealLoop850Modal],
      ["DaemonSet Tolerations, Control-Plane Coverage & Node Readiness Audit", "daemonset-tolerations-coverage-audit", openDaemonsetTolerationsCoverageAuditModal],
      ["Running Pod hostPath Mounts & Sensitive Host Directories Audit", "pod-hostpath-mount-paths-audit", openPodHostpathMountPathsAuditModal],
      ["Pending & Lost PersistentVolumeClaims Age Watchdog", "pvc-pending-claims-age-watch", openPvcPendingClaimsAgeWatchModal],
      ["Bare-Metal Linux TCP TIME_WAIT, Orphan & Allocated Sockets Watchdog", "host-network-tcp-tw-and-orphan-watch", openHostNetworkTcpTwAndOrphanWatchModal],
      ["Per-Namespace Running Container StartupProbe Adoption Audit", "pod-startup-probe-coverage-audit", openPodStartupProbeCoverageAuditModal],
      ["Exact Inventory of Writable RootFS Running Containers", "pod-readonly-rootfs-explicit-audit", openPodReadonlyRootfsExplicitAuditModal],
      ["Headless Services (clusterIP=None) & publishNotReadyAddresses Audit", "service-clusterip-none-audit", openServiceClusteripNoneAuditModal],
      ["Alertmanager Notifications Sent & Failed by Integration", "prom-alertmanager-notifications-total", openPromAlertmanagerNotificationsTotalModal],
      ["Bare-Metal Top-10 Block Devices 5m Weighted I/O Queue-Time Watchdog", "host-disk-io-time-weighted-watch", openHostDiskIoTimeWeightedWatchModal],
      ["Historic 800 Live MCP Tools SHA-256 Executive Seal (990 OpenAPI / 643-Hub)", "seal-800-mcp", openSeal800McpModal],
      ["Zero-Secret Per-Namespace Container envFrom Sources Audit", "pod-container-envfrom-sources-audit", openPodContainerEnvfromSourcesAuditModal],
      ["Exact Inventory of Running hostNetwork=true Pods (System vs Workload)", "pod-hostnetwork-exemptions-list", openPodHostnetworkExemptionsListModal],
      ["PVC Effective StorageClass ReclaimPolicy (Retain vs Delete) Distribution", "pvc-reclaim-policy-distribution", openPvcReclaimPolicyDistributionModal],
      ["Bare-Metal Linux 5m CPU Mode Breakdown (User / System / IOWait / Idle)", "host-cpu-iowait-ratio-watch", openHostCpuIowaitRatioWatchModal],
      ["Deployment minReadySeconds Rollout Soak-Time & ProgressDeadline Audit", "deployment-min-ready-seconds-audit", openDeploymentMinReadySecondsAuditModal],
      ["Per-Namespace Pod fsGroup, OnRootMismatch & SupplementalGroups Audit", "pod-supplemental-groups-audit", openPodSupplementalGroupsAuditModal],
      ["Ingress HTTP Rule pathType Distribution (Prefix / Exact / ImplSpecific)", "ingress-path-type-distribution", openIngressPathTypeDistributionModal],
      ["Prometheus Fleet-Wide Scrape Latency p95 / Max / Avg (ms) Watchdog", "prom-scrape-duration-p95-watch", openPromScrapeDurationP95WatchModal],
      ["Bare-Metal Linux MemAvailable vs MemTotal & Cached RAM Headroom", "host-memory-available-ratio-watch", openHostMemoryAvailableRatioWatchModal],
      ["GRAND HISTORIC 1,000 OpenAPI 3.1 / 810 Live MCP / 653-Hub SHA-256 Executive Seal", "seal-1000", openSeal1000Modal],
      ["Per-Namespace Running Pod QoS Class Breakdown (Guaranteed / Burstable / BestEffort)", "pod-qos-class-breakdown-audit", openPodQosClassBreakdownAuditModal],
      ["Running Pod InitContainer Images (:latest Risk & Resource Limits) Audit", "pod-init-container-images-audit", openPodInitContainerImagesAuditModal],
      ["Mounted vs Unmounted/Orphaned PersistentVolumeClaims Audit", "pvc-mounted-vs-unmounted-audit", openPvcMountedVsUnmountedAuditModal],
      ["Prometheus TSDB Head Chunks Active, Created, Removed & Churn Ratio", "prom-tsdb-head-chunks-ratio", openPromTsdbHeadChunksRatioModal],
      ["Running Container volumeMounts subPath & ConfigMap Reload Caveats Audit", "pod-volume-subpath-usage-audit", openPodVolumeSubpathUsageAuditModal],
      ["Per-Namespace Immutable @sha256: Digest vs Mutable :tag Images Audit", "pod-image-digest-vs-tag-audit", openPodImageDigestVsTagAuditModal],
      ["Per-Namespace NetworkPolicy Egress vs Ingress-Only Confinement Audit", "networkpolicy-egress-rules-audit", openNetworkpolicyEgressRulesAuditModal],
      ["Prometheus Service Discovery Discovered Targets per Scrape Config Pool", "prom-sd-discovered-targets-by-config", openPromSdDiscoveredTargetsByConfigModal],
      ["Bare-Metal Linux Open File-Descriptors & Cryptographic Entropy Pool Watch", "host-filefd-headroom-watch", openHostFilefdHeadroomWatchModal],
      ["Running Container preStop & postStart Graceful Lifecycle Hooks Inventory", "pod-container-lifecycle-hooks-list", openPodContainerLifecycleHooksListModal],
      ["Actionable Inventory of Containers Lacking Effective runAsNonRoot=true", "pod-runas-nonroot-explicit-list", openPodRunasNonrootExplicitListModal],
      ["StorageClass Single-Default Hygiene, Provisioner & Expansion Audit", "pvc-storageclass-default-audit", openPvcStorageclassDefaultAuditModal],
      ["Prometheus PromQL Engine Query Concurrency & Samples Processed Watch", "prom-engine-queries-concurrency", openPromEngineQueriesConcurrencyModal],
      ["Bare-Metal Linux L2 ARP / Neighbor Cache Entries by Interface", "host-network-arp-and-neigh-watch", openHostNetworkArpAndNeighWatchModal],
      ["Zero-Secret Container Env Sources (Downward API / CM / Secret / Literal)", "pod-env-valuefrom-fieldref-audit", openPodEnvValuefromFieldrefAuditModal],
      ["Exact Inventory of Containers Missing allowPrivilegeEscalation=false", "pod-allow-priv-escalation-list", openPodAllowPrivEscalationListModal],
      ["ExternalName Services SSRF Guardrail & Service Type Distribution", "service-external-name-audit", openServiceExternalNameAuditModal],
      ["Prometheus PromQL Engine Execution Slices & Query-Log Status", "prom-engine-query-log-status", openPromEngineQueryLogStatusModal],
      ["Bare-Metal Top Block Devices 5m Read & Write IOPS Watchdog", "host-disk-reads-writes-completed-watch", openHostDiskReadsWritesCompletedWatchModal],
      ["Exact Inventory of Containers With imagePullPolicy=Always", "pod-container-imagepull-always-list", openPodContainerImagepullAlwaysListModal],
      ["RAM-Backed emptyDir (medium=Memory) & Unbounded tmpfs Watchdog", "pod-empty-dir-memory-medium-watch", openPodEmptyDirMemoryMediumWatchModal],
      ["Ingress Overlapping Host + Path Duplicate Routing Conflict Detector", "ingress-duplicate-hosts-watch", openIngressDuplicateHostsWatchModal],
      ["Prometheus TSDB On-Disk Blocks Loaded & Retention Span (Days)", "prom-tsdb-blocks-loaded-summary", openPromTsdbBlocksLoadedSummaryModal],
      ["Bare-Metal Linux 1m/5m/15m Load Averages vs Logical CPU Cores", "host-cpu-load-vs-cores-watch", openHostCpuLoadVsCoresWatchModal],
      ["Exact Inventory of Running Pods With Grace Period < 10s (Abrupt Kill Risk)", "pod-termination-grace-zero-list", openPodTerminationGraceZeroListModal],
      ["Per-Namespace Explicit Non-Root runAsGroup (>0) vs GID 0 Audit", "pod-runas-group-explicit-list", openPodRunasGroupExplicitListModal],
      ["PVCs Missing Explicit StorageClassName (Static/Legacy Bindings) Watch", "pvc-bound-without-storageclass-watch", openPvcBoundWithoutStorageclassWatchModal],
      ["Prometheus TSDB Symbol-Table Memory Size & Series Churn Ledger", "prom-tsdb-symbol-table-watch", openPromTsdbSymbolTableWatchModal],
      ["Bare-Metal Linux 5m ICMP InErrors, InMsgs & OutMsgs Rate Watchdog", "host-network-icmp-errors-rate-watch", openHostNetworkIcmpErrorsRateWatchModal],
      ["Live 30d/90d Capacity Runway Forecast & ExternalSecrets Audit", "forecast", () => { state.liveTab = "nodes"; navigate("live-cluster"); }],
      ["Live FinOps Right-Sizing YAML Patches & Namespace Showback", "rightsizing", () => { state.finopsTab = "rightsizing"; navigate("finops"); }],
      ["Live Workload Probes Audit, Stuck Pods, CPU Throttling & QoS", "throttling", () => { state.liveTab = "workloads"; navigate("live-cluster"); }],
      [`${t("newResource")} — Virtual Machine (KubeVirt KVM)`, "vm", () => openCreateView("vm")],
      [`${t("newResource")} — Private VPC (Kube-OVN Dual-Stack IPv4/IPv6)`, "network", () => openCreateView("network")],
      [`${t("newResource")} — Block Volume (Longhorn / LINSTOR)`, "volume", () => openCreateView("volume")],
      [`${t("newResource")} — Cloud Firewall Policy`, "firewall", () => openCreateView("firewall")],
      [`${t("newResource")} — Managed PostgreSQL (CNPG + Replicas/Fork/Upgrade)`, "postgres", () => openCreateView("postgres")],
      [`${t("newResource")} — Managed Valkey 8 Cache`, "valkey", () => openCreateView("valkey")],
      [`${t("newResource")} — Managed ClickHouse OLAP`, "clickhouse", () => openCreateView("clickhouse")],
      [`${t("newResource")} — Managed MariaDB 11.8`, "mariadb", () => openCreateView("mariadb")],
      [`${t("newResource")} — Managed Apache Kafka 4 KRaft`, "kafka", () => openCreateView("kafka")],
      [`${t("newResource")} — Managed RabbitMQ 4`, "rabbitmq", () => openCreateView("rabbitmq")],
      [`${t("newResource")} — Managed NATS JetStream`, "nats", () => openCreateView("nats")],
      [`${t("newResource")} — Managed OpenSearch 3`, "opensearch", () => openCreateView("opensearch")],
      [`${t("newResource")} — Managed Qdrant Vector DB (Apache-2.0)`, "qdrant", () => openCreateView("qdrant")],
      [`${t("newResource")} — Managed FerretDB (MongoDB-Compatible over CNPG)`, "ferretdb", () => openCreateView("ferretdb")],
      [`${t("newResource")} — Managed Kubernetes (Kamaji + CAPI Node Pools)`, "kubernetes", () => openCreateView("kubernetes")],
      [`${t("newResource")} — S3 Object Bucket (Garage COSI / SeaweedFS)`, "bucket", () => openCreateView("bucket")],
      [`${t("newResource")} — L4 / L7 HTTPS Load Balancer (MetalLB / Traefik TLS)`, "loadbalancer", () => openCreateView("loadbalancer")],
      [`${t("newResource")} — Floating Public IP (IPv4 / IPv6)`, "public_ip", () => openCreateView("public_ip")],
      [`${t("newResource")} — Disposable KubeVirt CI Runner (GitHub Actions)`, "runner", () => openCreateView("runner")],
      ["Sync Live Data-Plane State & Host Capacity Now (/v1/sync/run)", "sync-live", async () => { try { const s = await apiRequest("POST", "/sync/run", {}); toast(`Synced ${(s.resources && s.resources.synced) || 0} live resource(s)`, "ok"); await refreshCoreData(); renderView(); } catch (e) { toast(String(e.message || e), "err"); } }],
      ["Sovereign AI Inference Playground, EUR Metering & RAG Workbench", "ai-rag", () => navigate("ai-hub")],
      ["Extensible SwirlCatalogPackage Registry & Project Installs", "catalog-packages", () => navigate("apps")],
      ["GitHub Actions Ephemeral Runner Broker & actions/cache v2", "runner-broker", () => { state.devTab = "runners"; navigate("dev-studio"); }],
      [`${t("navDirectory")} — Organizations & Projects`, "directory", () => navigate("directory")],
      [`${t("navTopology")} — Interactive VPC & Workload SVG Map`, "topology", () => navigate("topology")],
      [`${t("navFirewalls")} — Stateful Cloud Firewall Builder`, "firewalls", () => navigate("firewalls")],
      [`${t("navVpn")} — WireGuard Site-to-Site VPN Wizard`, "vpn", () => navigate("vpn")],
      [`${t("navStorageDrains")} — S3 Buckets, Keys, Policies & Drains`, "storage-drains", () => navigate("storage-drains")],
      [`${t("navVmware")} — VMware vSphere / RVTools Migration`, "vmware", () => navigate("vmware")],
      [`${t("navOrgExit")} — Org Ceilings, Kill-Switch & Data Act Exit`, "org-exit", () => navigate("org-exit")],
      [`${t("navSnapshots")} — Snapshots & Backups`, "snapshots", () => navigate("snapshots")],
      [`${t("navPeerings")} — VPC Peerings`, "peerings", () => navigate("peerings")],
      [`${t("navHosts")} — Hypervisor Hosts`, "hosts", () => navigate("hosts")],
      [`${t("navFinops")} — Quotas, Metering & Price Promise`, "finops", () => navigate("finops")],
      [`${t("navApprovals")} — Dual Approvals & Release Freezes`, "approvals", () => navigate("approvals")],
      [`${t("navKeys")} — Scoped API Keys & Profile`, "keys", () => navigate("keys")],
      [`${t("navAudit")} — Human & AI Agent (MCP) Audit`, "audit", () => navigate("audit")],
      [`${t("navTransparency")} — Operator Transparency Log`, "transparency", () => navigate("transparency")],
      [`${t("navRegions")} — Sovereign EU Regions`, "regions", () => navigate("regions")],
      [`${t("navApps")} — One-Click App Contract & Marketplace`, "apps", () => navigate("apps")],
      [`${t("navConfigWebhooks")} — Hierarchical Config, Secrets & Webhooks`, "config-webhooks", () => navigate("config-webhooks")],
      [`${t("navDevStudio")} — Dev Workspaces, Edge Rules & CronJobs`, "dev-studio", () => navigate("dev-studio")],
      [`${t("navAiHub")} — Sovereign Open-Weight AI Model Hub`, "ai-hub", () => navigate("ai-hub")],
      [`${t("navCompliance")} — NIS2 / ISO 27001 / DORA / BSI C5 Controls`, "compliance", () => navigate("compliance")],
      [`${t("navSecurityTrust")} — Support Grants, HYOK KMS & Auditor's Room`, "security-trust", () => navigate("security-trust")],
      [`${t("navPartner")} — White-Label Branding & Multi-Cluster Fleet`, "partner", () => navigate("partner")],
      [`${t("navDocs")} — Built-in Offline Help Center`, "docs", () => navigate("docs")],
      [`${t("navRecycle")} — Soft-Delete Recycle Bin`, "recycle", () => navigate("recycle")],
      ["Toggle Dark / Light Theme", "theme", toggleTheme],
      [t("helpTitle"), "help", () => openHelpDrawer(state.view)],
    ].map(([label, key, run]) => ({ label, key, run })),
    ...state.docsArticles.map((a) => ({ label: `Docs: ${a.title}`, key: a.id, run: () => openDocArticle(a.id) })),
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

