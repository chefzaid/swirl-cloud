function openPodMemoryUsageTopModal() {
  openLiveAuditModal("FinOps Top 20 Live Memory-Consuming Pods (Working-Set MiB)", "Querying Prometheus container_memory_working_set_bytes grouped by pod…", "/v1/live/finops/pod-memory-usage-top", "pod-memory-usage-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Total Cluster RAM", `${sm.totalClusterGiB ?? 0} GiB`, `${sm.podsSampled ?? 0} pods measured`), kpiCard("Top Pod Memory", `${sm.topPodMiB ?? 0} MiB`, "Live working-set footprint")], ["Namespace", "Pod", "Memory (MiB)", "Cluster Share %"], rows, (p) => [
      cellMono(p.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: p.pod }),
      el("strong", { class: "mono", text: `${p.memMiB} MiB` }),
      el("span", { class: "pill pill-info", text: `${p.sharePct}%` }),
    ], "No pod memory telemetry reported.");
  });
}

function openHostNetworkSocketStatesModal() {
  openLiveAuditModal("Bare-Metal Linux Kernel Socket Pool States", "Querying sockets_used, TCP_inuse, TIME_WAIT, TCP_orphan & UDP_inuse…", "/v1/live/host/network-socket-states", "host-network-socket-states", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.states || [];
    renderAuditKpiTable(slot, [kpiCard("Sockets / TIME_WAIT", `${(sm.socketsUsed ?? 0).toLocaleString()} · ${(sm.tcpTimeWait ?? 0).toLocaleString()} TW`, `${sm.tcpInUse ?? 0} TCP in-use`), kpiCard("Orphans / UDP", `${sm.tcpOrphan ?? 0} orphan · ${sm.udpInUse ?? 0} UDP`, sm.healthy ? "Clean socket table" : "High orphan/TW count")], ["Linux Socket Pool State", "Active Count"], rows, (s) => [
      el("strong", { text: s.state }),
      cellMono(s.count.toLocaleString()),
    ], "No socket state telemetry reported.");
  });
}

function openPodConfigmapRefsAuditModal() {
  openLiveAuditModal("Pod ConfigMap References Coupling per Namespace", "Counting ConfigMap volume mounts, envFrom & configMapKeyRef per namespace…", "/v1/live/workloads/pod-configmap-refs-audit", "pod-configmap-refs-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Volume / Env CM Refs", `${sm.totalVolumeRefs ?? 0} / ${sm.totalEnvRefs ?? 0}`, `${sm.namespacesCount ?? 0} namespaces`), kpiCard("Unique ConfigMaps", String(sm.uniqueConfigMapsTotal ?? 0), "Referenced by running pods")], ["Namespace", "Volume Refs", "Env Refs", "Unique ConfigMaps"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.volumeRefs)),
      cellMono(String(r.envRefs)),
      cellPill(r.uniqueConfigMaps),
    ], "No running pods scanned.");
  });
}

function openPodPrivilegeEscalationGapsModal() {
  openLiveAuditModal("CIS 5.2.5 AllowPrivilegeEscalation=false Gap Punch-List", "Identifying exact running containers missing allowPrivilegeEscalation=false…", "/v1/live/security/pod-privilege-escalation-gaps", "pod-privilege-escalation-gaps", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.gaps || [];
    renderAuditKpiTable(slot, [kpiCard("No-PrivEsc Compliance", `${sm.compliantPct ?? 0}%`, `${sm.containersScanned ?? 0} containers scanned`), kpiCard("Remaining Gaps", String(sm.gapsCount ?? 0), rows.length ? "Targeted CIS 5.2.5 punch-list" : "100% no-privEsc enforced")], ["Namespace", "Pod", "Container", "Setting"], rows, (g) => [
      cellMono(g.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: g.pod }),
      cellMono(g.container),
      el("span", { class: `pill ${g.setting === "true" ? "pill-err" : "pill-warn"}`, text: g.setting }),
    ], "Zero privilege-escalation gaps detected!", "ok");
  });
}

function openServiceHeadlessInventoryModal() {
  openLiveAuditModal("Headless Services (clusterIP=None) Inventory", "Listing Headless Services & publishNotReadyAddresses for StatefulSet discovery…", "/v1/live/network/service-headless-inventory", "service-headless-inventory", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.services || [];
    renderAuditKpiTable(slot, [kpiCard("Headless Services", String(sm.headlessServicesTotal ?? 0), "clusterIP: None DNS records"), kpiCard("publishNotReady", String(sm.publishNotReadyCount ?? 0), "Peer bootstrap readiness")], ["Namespace", "Headless Service", "publishNotReady", "Ports"], rows, (s) => [
      cellMono(s.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: s.service }),
      el("span", { class: `pill ${s.publishNotReady ? "pill-ok" : "pill-muted"}`, text: s.publishNotReady ? "Yes" : "No" }),
      cellMono(s.ports),
    ], "No Headless Services found.");
  });
}

function openPromWalReplayAndHeadModal() {
  openLiveAuditModal("Prometheus TSDB WAL Truncations & Compaction Health", "Querying WAL truncations, TSDB compactions, failures & head GC cycles…", "/v1/live/observability/prom-wal-replay-and-head", "prom-wal-replay-and-head", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("WAL Truncations / Fail", `${sm.walTruncationsTotal ?? 0} / ${sm.walTruncationsFailed ?? 0}`, `${sm.headGcCycles ?? 0} head GC cycles`), kpiCard("Compactions / Fail", `${sm.compactionsTotal ?? 0} / ${sm.compactionsFailed ?? 0}`, sm.healthy ? "Zero TSDB errors" : "TSDB compaction error!")], ["Prometheus TSDB WAL / Compaction Metric", "Live Value"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(String(m.value)),
    ], "No Prometheus WAL/compaction telemetry reported.");
  });
}

function openHostCpuUserSysIowaitRatioModal() {
  openLiveAuditModal("Bare-Metal Linux 5m CPU Mode Breakdown", "Querying 5m avg CPU modes (user, system, iowait, irq, softirq, idle)…", "/v1/live/host/cpu-user-sys-iowait-ratio", "host-cpu-user-sys-iowait-ratio", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.modes || [];
    renderAuditKpiTable(slot, [kpiCard("Total Busy / Idle", `${sm.busyPct ?? 0}% / ${sm.idlePct ?? 0}%`, "5m average across all cores"), kpiCard("User / Sys / IOwait", `${sm.userPct ?? 0}% / ${sm.systemPct ?? 0}% / ${sm.iowaitPct ?? 0}%`, "Kernel vs userspace split")], ["Linux CPU Time Mode", "5m Share %"], rows, (m) => [
      cellMono(m.mode, true),
      el("span", { class: "mono", text: `${m.pct}%` }),
    ], "No CPU mode telemetry reported.");
  });
}

function openPodResourceLimitsGapsModal() {
  openLiveAuditModal("Containers Missing CPU/Memory Limits Punch-List", "Scanning running containers for missing CPU or Memory limits…", "/v1/live/workloads/pod-resource-limits-gaps", "pod-resource-limits-gaps", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.gaps || [];
    renderAuditKpiTable(slot, [kpiCard("Bounded Containers %", `${sm.boundedPct ?? 0}%`, `${sm.containersScanned ?? 0} containers scanned`), kpiCard("Unbounded Limit Gaps", String(sm.missingLimitsCount ?? 0), rows.length ? "Add limits for QoS protection" : "100% bounded")], ["Namespace", "Pod", "Container", "Missing Limits"], rows, (g) => [
      cellMono(g.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: g.pod }),
      cellMono(g.container),
      cellPill(g.missingLimits, "warn"),
    ], "100% of running containers define both CPU and Memory limits!", "ok");
  });
}

function openExternalsecretsSyncErrorsModal() {
  openLiveAuditModal("ExternalSecret Ready / SecretSynced Live Triage", "Inspecting Ready condition & refreshTime across all ExternalSecrets…", "/v1/live/security/externalsecrets-sync-errors", "externalsecrets-sync-errors", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.externalSecrets || [];
    renderAuditKpiTable(slot, [kpiCard("Sync Health %", `${sm.syncHealthPct ?? 0}%`, `${sm.syncedCount ?? 0} / ${sm.externalSecretsTotal ?? 0} synced`), kpiCard("Failing Syncs", String(sm.failingCount ?? 0), sm.failingCount ? "Investigate Vault/ESO sync!" : "Zero failing ExternalSecrets")], ["Namespace", "ExternalSecret", "Ready", "Reason", "Last Refresh"], rows, (e) => [
      cellMono(e.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: e.externalSecret }),
      el("span", { class: `pill ${e.ready ? "pill-ok" : "pill-err"}`, text: e.ready ? "Synced" : "Error" }),
      cellMono(e.reason),
      el("span", { class: "mono", style: "font-size:11px", text: e.refreshTime }),
    ], "No ExternalSecrets found.");
  });
}

function openLonghornVolumeReplicaCountModal() {
  openLiveAuditModal("Longhorn Volume Replica Count & Robustness Matrix", "Auditing numberOfReplicas, attached/detached state & robustness…", "/v1/live/storage/longhorn-volume-replica-count", "longhorn-volume-replica-count", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.volumes || [];
    renderAuditKpiTable(slot, [kpiCard("Attached / Detached", `${sm.attachedCount ?? 0} att · ${sm.detachedCount ?? 0} det`, `${sm.volumesTotal ?? 0} volumes total`), kpiCard("Degraded / Faulted", String(sm.degradedOrFaultedCount ?? 0), sm.allHealthy ? "Zero degraded Longhorn volumes" : "Check volume robustness!")], ["Namespace", "PVC", "Replicas", "State", "Robustness"], rows, (v) => [
      cellMono(v.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: v.pvc }),
      cellMono(String(v.replicas)),
      cellPill(v.state),
      el("span", { class: `pill ${v.robustness === "healthy" ? "pill-ok" : "pill-muted"}`, text: v.robustness }),
    ], "No Longhorn volumes found.");
  });
}

function openPromAlertRulesFiringListModal() {
  openLiveAuditModal("Prometheus Active Firing & Pending Alerts Table", "Querying Prometheus ALERTS{alertstate=~'firing|pending'}…", "/v1/live/observability/prom-alert-rules-firing-list", "prom-alert-rules-firing-list", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.alerts || [];
    renderAuditKpiTable(slot, [kpiCard("Firing / Pending", `${sm.firingCount ?? 0} firing · ${sm.pendingCount ?? 0} pending`, `${sm.activeAlertsTotal ?? 0} active alerts`), kpiCard("Critical Severity", String(sm.criticalCount ?? 0), sm.criticalCount ? "Critical alert active!" : "Zero critical alerts")], ["Alertname", "State", "Severity", "Namespace / Domain"], rows, (a) => [
      el("strong", { class: "mono", style: "font-size:11px", text: a.alertname }),
      el("span", { class: `pill ${a.state === "firing" ? "pill-warn" : "pill-info"}`, text: a.state }),
      el("span", { class: `pill ${a.severity === "critical" ? "pill-err" : "pill-muted"}`, text: a.severity }),
      cellMono(a.namespace),
    ], "Zero firing or pending alerts in Prometheus!", "ok");
  });
}

function openHostDiskSpaceFreeGibModal() {
  openLiveAuditModal("Bare-Metal Physical Mountpoint Free GiB & Device Map", "Querying physical host mountpoint free GiB, total GiB & used %…", "/v1/live/host/disk-space-free-gib", "host-disk-space-free-gib", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.mounts || [];
    renderAuditKpiTable(slot, [kpiCard("Root (/) Free Space", `${sm.rootFreeGiB ?? 0} GiB`, `${sm.mountsCount ?? 0} physical mounts`), kpiCard("Total Free Across Mounts", `${sm.totalFreeGiB ?? 0} GiB`, "Excludes tmpfs/overlay/CSI")], ["Mountpoint", "Device", "FS", "Free GiB", "Total GiB", "Used %"], rows, (m) => [
      cellMono(m.mountpoint, true),
      el("span", { class: "mono", style: "font-size:11px", text: m.device }),
      cellMono(m.fstype),
      el("strong", { class: "mono", text: `${m.freeGiB} GiB` }),
      el("span", { class: "mono", text: `${m.totalGiB} GiB` }),
      el("span", { class: `pill ${m.usedPct >= 85 ? "pill-err" : (m.usedPct >= 70 ? "pill-warn" : "pill-ok")}`, text: `${m.usedPct}%` }),
    ], "No physical mountpoint telemetry reported.");
  });
}

function openPodResourceRequestsGapsModal() {
  openLiveAuditModal("Containers Missing CPU/Memory Requests Punch-List", "Scanning running containers for missing CPU or Memory requests…", "/v1/live/workloads/pod-resource-requests-gaps", "pod-resource-requests-gaps", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.gaps || [];
    renderAuditKpiTable(slot, [kpiCard("Requested Containers %", `${sm.requestedPct ?? 0}%`, `${sm.containersScanned ?? 0} containers scanned`), kpiCard("Missing Request Gaps", String(sm.missingRequestsCount ?? 0), rows.length ? "Add requests for scheduler accuracy" : "100% requests declared")], ["Namespace", "Pod", "Container", "Missing Requests"], rows, (g) => [
      cellMono(g.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: g.pod }),
      cellMono(g.container),
      cellPill(g.missingRequests, "warn"),
    ], "100% of running containers declare both CPU and Memory requests!", "ok");
  });
}

function openPodDefaultSaUsageModal() {
  openLiveAuditModal("Pods Using Shared 'default' ServiceAccount", "Checking running pods on the 'default' SA & whether SA tokens are mounted…", "/v1/live/security/pod-default-sa-usage", "pod-default-sa-usage", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Dedicated SA Share", `${sm.dedicatedSaPct ?? 0}%`, `${sm.defaultSaPodsCount ?? 0} on 'default' SA`), kpiCard("Default SA w/ Token", String(sm.defaultSaWithTokenCount ?? 0), sm.defaultSaWithTokenCount ? "Consider disabling automount" : "Zero default SA token mounts")], ["Namespace", "Pod (default SA)", "SA Token Mounted"], rows, (p) => [
      cellMono(p.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: p.pod }),
      el("span", { class: `pill ${p.tokenMounted ? "pill-warn" : "pill-ok"}`, text: p.tokenMounted ? "Mounted" : "Disabled" }),
    ], "Zero running pods use the shared 'default' ServiceAccount!", "ok");
  });
}

function openIngressHostPathsCountModal() {
  openLiveAuditModal("Ingress Routing Complexity Catalog", "Counting hosts, HTTP paths, TLS blocks & IngressClass per Ingress…", "/v1/live/network/ingress-host-paths-count", "ingress-host-paths-count", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.ingresses || [];
    renderAuditKpiTable(slot, [kpiCard("Ingresses / Total Paths", `${sm.ingressesTotal ?? 0} · ${sm.totalPaths ?? 0} paths`, "Cluster edge routing surface"), kpiCard("Max Paths (Single Ing)", String(sm.maxPathsSingleIngress ?? 0), "Largest single Ingress rule set")], ["Namespace", "Ingress", "Class", "Hosts", "Paths", "TLS"], rows, (i) => [
      cellMono(i.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: i.ingress }),
      cellMono(i.ingressClass),
      cellMono(String(i.hosts)),
      cellMono(String(i.paths), true),
      cellPill(i.tlsBlocks),
    ], "No Ingresses found.");
  });
}

function openNamespaceCpuUsageShareModal() {
  openLiveAuditModal("FinOps Per-Namespace 5m Live CPU Usage Share", "Querying 5m container_cpu_usage_seconds_total grouped by namespace…", "/v1/live/finops/namespace-cpu-usage-share", "namespace-cpu-usage-share", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Total Cluster CPU", `${sm.totalClusterCores ?? 0} cores`, `${sm.namespacesCount ?? 0} namespaces`), kpiCard("Top CPU Namespace", sm.topNamespace || "—", "5m live burn leader")], ["Namespace", "Live CPU (Cores)", "Cluster Share %"], rows, (n) => [
      cellMono(n.namespace, true),
      el("strong", { class: "mono", text: `${n.cpuCores} c` }),
      el("span", { class: "pill pill-info", text: `${n.sharePct}%` }),
    ], "No namespace CPU telemetry reported.");
  });
}

function openHostMemoryActiveInactiveSplitModal() {
  openLiveAuditModal("Bare-Metal Memory Active/Inactive & Anon/File Split", "Querying Active/Inactive anon & file-backed GiB + Dirty pages MiB…", "/v1/live/host/memory-active-inactive-split", "host-memory-active-inactive-split", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.buckets || [];
    renderAuditKpiTable(slot, [kpiCard("Active Anon / File", `${sm.activeAnonGiB ?? 0} / ${sm.activeFileGiB ?? 0} GiB`, "Hot process heap vs file cache"), kpiCard("Reclaimable File / Dirty", `${sm.inactiveFileGiB ?? 0} GiB · ${sm.dirtyMiB ?? 0} MiB`, "Inactive file cache & pending writeback")], ["Linux Kernel Memory Bucket", "Live Footprint"], rows, (b) => [
      el("strong", { text: b.bucket }),
      cellMono(String(b.value)),
    ], "No memory bucket telemetry reported.");
  });
}

function openPlatformSealLoop600Modal() {
  openLiveAuditModal("Loop 600 Landmark Seal (730 OpenAPI / 540 MCP / 383 Hub)", "Computing tamper-evident SHA-256 landmark attestation for Loop 600…", "/v1/live/platform/seal-loop-600", "platform-seal-loop-600", (slot, res) => {
    const be = res.backendsLive || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI / Live MCP", `${res.openapiPaths ?? 0} / ${res.liveMcpTools ?? 0}`, `${res.diagnosticsHubAudits ?? 0} Diagnostics Hub audits`),
      kpiCard("SHA-256 Loop-600 Seal", String(res.sha256 || "").slice(0, 12), res.milestone || "Loop-600"),
    ));
    slot.appendChild(buildTable(["Live Platform Backend", "State"], Object.entries(be).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "LIVE" : "OFFLINE" }),
    ])));
  });
}

function openPodEphemeralStorageLimitsModal() {
  openLiveAuditModal("Container Ephemeral-Storage Requests & Limits by NS", "Auditing explicit ephemeral-storage limits preventing kubelet DiskPressure…", "/v1/live/workloads/pod-ephemeral-storage-limits", "pod-ephemeral-storage-limits", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Limit Coverage %", `${sm.limitCoveragePct ?? 0}%`, `${sm.withLimCount ?? 0} / ${sm.containersScanned ?? 0} containers`), kpiCard("With Ephemeral Req", String(sm.withReqCount ?? 0), "DiskPressure eviction guard")], ["Namespace", "Ctrs", "With Req", "With Limit", "Limit %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellMono(String(r.withReq)),
      cellMono(String(r.withLim)),
      el("span", { class: `pill ${r.limitPct >= 80 ? "pill-ok" : "pill-info"}`, text: `${r.limitPct}%` }),
    ], "No running containers scanned.");
  });
}

function openNamespacePssEnforcementModal() {
  openLiveAuditModal("Namespace Pod Security Standards (PSA) Enforcement", "Inspecting pod-security.kubernetes.io enforce/audit/warn labels per namespace…", "/v1/live/security/namespace-pss-enforcement", "namespace-pss-enforcement", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("PSS Labeled %", `${sm.labeledPct ?? 0}%`, `${sm.restrictedCount ?? 0} restricted · ${sm.baselineCount ?? 0} baseline`), kpiCard("Privileged / Unset", `${sm.privilegedCount ?? 0} priv · ${sm.unsetCount ?? 0} unset`, `${sm.namespacesTotal ?? 0} namespaces`)], ["Namespace", "Enforce", "Audit", "Warn"], rows, (n) => [
      cellMono(n.namespace, true),
      el("span", { class: `pill ${n.enforce === "restricted" ? "pill-ok" : (n.enforce === "unset" ? "pill-muted" : "pill-info")}`, text: n.enforce }),
      cellMono(n.audit),
      cellMono(n.warn),
    ], "No namespaces found.");
  });
}

function openStorageclassDefaultAuditModal() {
  openLiveAuditModal("StorageClass Single-Default Guard & ReclaimPolicy", "Verifying single default StorageClass, reclaimPolicy & online expansion…", "/v1/live/storage/storageclass-default-audit", "storageclass-default-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.storageClasses || [];
    renderAuditKpiTable(slot, [kpiCard("Default Classes", String(sm.defaultClassesCount ?? 0), sm.singleDefaultValid ? "Single default valid" : "Fix default SC annotation!"), kpiCard("Expandable / Total", `${sm.expandableCount ?? 0} / ${sm.storageClassesTotal ?? 0}`, "allowVolumeExpansion=true")], ["StorageClass", "Default", "Provisioner", "Reclaim", "Binding", "Expand"], rows, (s) => [
      cellMono(s.storageClass, true),
      el("span", { class: `pill ${s.isDefault ? "pill-ok" : "pill-muted"}`, text: s.isDefault ? "Default" : "—" }),
      el("span", { class: "mono", style: "font-size:11px", text: s.provisioner }),
      cellMono(s.reclaimPolicy),
      cellMono(s.bindingMode),
      el("span", { class: `pill ${s.allowExpansion ? "pill-ok" : "pill-muted"}`, text: s.allowExpansion ? "Yes" : "No" }),
    ], "No StorageClasses found.");
  });
}

function openCorednsRcodesAndTypesModal() {
  openLiveAuditModal("CoreDNS Live 5m Response RCodes & Query Types", "Querying coredns_dns_responses_total (rcode) & coredns_dns_requests_total (type)…", "/v1/live/observability/coredns-rcodes-and-types", "coredns-rcodes-and-types", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.breakdown || [];
    renderAuditKpiTable(slot, [kpiCard("Total DNS QPS (5m)", `${sm.totalQps5m ?? 0} qps`, `NOERROR ${sm.noerrorQps ?? 0}/s · NXDOMAIN ${sm.nxdomainQps ?? 0}/s`), kpiCard("SERVFAIL QPS", `${sm.servfailQps ?? 0}/s`, sm.healthy ? "Clean DNS resolution" : "SERVFAIL errors detected!")], ["Dimension", "RCode / QType", "5m QPS"], rows, (r) => [
      cellPill(r.kind),
      cellMono(r.label, true),
      el("span", { class: "mono", text: `${r.qps} /s` }),
    ], "No CoreDNS telemetry reported.");
  });
}

function openDeploymentUpdateStrategyAuditModal() {
  openLiveAuditModal("Deployment Rollout Strategy (RollingUpdate vs Recreate)", "Auditing Deployment spec.strategy.type, maxSurge & maxUnavailable…", "/v1/live/workloads/deployment-update-strategy-audit", "deployment-update-strategy-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.deployments || [];
    renderAuditKpiTable(slot, [kpiCard("Zero-Downtime Strategy", `${sm.zeroDowntimeStrategyPct ?? 100}%`, `${sm.rollingUpdateCount ?? 0} RollingUpdate / ${sm.deploymentsTotal ?? 0} Deployments`), kpiCard("Recreate Strategy", String(sm.recreateCount ?? 0), sm.recreateCount ? "Brief downtime during updates" : "All Deployments RollingUpdate")], ["Namespace", "Deployment", "Strategy", "maxSurge", "maxUnavailable", "Replicas"], rows, (d) => [
      cellMono(d.namespace),
      cellMono(d.deployment, true),
      el("span", { class: `pill ${d.strategy === "RollingUpdate" ? "pill-ok" : "pill-warn"}`, text: d.strategy }),
      cellMono(d.maxSurge),
      cellMono(d.maxUnavailable),
      cellMono(String(d.replicas)),
    ], "No Deployments found.");
  });
}

function openPodUidGidSummaryModal() {
  openLiveAuditModal("Running Containers UID=0 Root vs Non-Root by Namespace", "Scanning Running container securityContext.runAsUser posture per namespace…", "/v1/live/security/pod-uid-gid-summary", "pod-uid-gid-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Explicit Non-Root UID", String(sm.explicitNonRootUidCount ?? 0), `out of ${sm.containersScanned ?? 0} Running containers`), kpiCard("Explicit UID=0 Root", String(sm.explicitUid0Count ?? 0), `${sm.imageDefaultUidCount ?? 0} inherit container image USER`)], ["Namespace", "Containers", "Explicit UID=0", "Non-Root UID", "Image Default"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      el("span", { class: `pill ${r.uid0Root ? "pill-warn" : "pill-ok"}`, text: String(r.uid0Root) }),
      cellPill(r.nonRootNumeric),
      cellMono(String(r.imageDefault)),
    ], "No Running pods found.");
  });
}

function openServiceSelectorOrphansModal() {
  openLiveAuditModal("Service Selector Zero-Ready-Endpoint Orphans", "Cross-checking all selector-backed Services against live ready Endpoints…", "/v1/live/network/service-selector-orphans", "service-selector-orphans", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.orphans || [];
    renderAuditKpiTable(slot, [kpiCard("Service Backing Health", `${sm.healthyPct ?? 100}%`, `${sm.selectorServicesChecked ?? 0} selector-backed Services checked`), kpiCard("Zero-Ready Orphans", String(sm.zeroReadyOrphansCount ?? 0), sm.zeroReadyOrphansCount ? "Services routing to 0 ready pods" : "Every selector Service has live pods")], ["Namespace", "Service", "Type", "Pod Selector"], rows, (o) => [
      cellMono(o.namespace),
      cellMono(o.service, true),
      cellPill(o.type, "warn"),
      el("span", { class: "mono", style: "font-size:11px", text: o.selector }),
    ], "Zero orphaned selector Services — 100% resolve to live ready Endpoints.", "ok");
  });
}

function openTraefikEntrypoint24hCodesModal() {
  openLiveAuditModal("Traefik Ingress 24h HTTP Status Codes & 5xx Rate", "Querying traefik_entrypoint_requests_total[24h] grouped by HTTP status code…", "/v1/live/observability/traefik-entrypoint-24h-codes", "traefik-entrypoint-24h-codes", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.codes || [];
    renderAuditKpiTable(slot, [kpiCard("24h Total Requests", String(sm.totalRequests24h ?? 0), `${sm.distinctCodesCount ?? 0} distinct HTTP status codes`), kpiCard("24h 5xx Error Rate", `${sm.error5xxPct ?? 0}%`, `${sm.errors5xx24h ?? 0} server errors in 24h`)], ["HTTP Code", "24h Requests", "Traffic Share"], rows, (r) => [
      el("span", { class: `pill ${String(r.httpCode).startsWith("5") ? "pill-danger" : String(r.httpCode).startsWith("4") ? "pill-warn" : "pill-ok"}`, text: r.httpCode }),
      cellMono(String(r.requests24h), true),
      el("span", { class: "mono", text: `${r.sharePct}%` }),
    ], "No Traefik entrypoint requests recorded in the last 24h.");
  });
}

function openHostCpuSoftirqStealWatchModal() {
  openLiveAuditModal("Bare-Metal CPU SoftIRQ, IRQ, IOWait & Steal Watchdog", "Querying 5m Linux kernel CPU interrupt, I/O wait & steal percentages…", "/v1/live/host/cpu-softirq-steal-watch", "host-cpu-softirq-steal-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.signals || [];
    renderAuditKpiTable(slot, [kpiCard("IOWait / SoftIRQ", `${sm.iowaitPct ?? 0}% / ${sm.softirqPct ?? 0}%`, `IRQ ${sm.irqPct ?? 0}% · Steal ${sm.stealPct ?? 0}%`), kpiCard("Host CPU Hygiene", sm.healthy ? "Clean" : "Elevated", "Thresholds: IOWait <5%, SoftIRQ <5%, Steal <2%")], ["Kernel CPU Signal", "5m Avg %"], rows, (s) => [
      el("strong", { text: s.signal }),
      el("span", { class: `pill ${s.pct >= 5 ? "pill-warn" : "pill-ok"}`, text: `${s.pct}%` }),
    ], "No CPU interrupt telemetry reported.");
  });
}

function openPlatformSeal550McpModal() {
  openLiveAuditModal("550-Live-MCP / 740-OpenAPI / 393-Hub Executive Seal", "Generating tamper-evident SHA-256 executive attestation across 6 live backends…", "/v1/live/platform/seal-550-mcp", "seal-550-mcp", (slot, res) => {
    const bl = res.backendsLive || {};
    const liveCnt = Object.values(bl).filter(Boolean).length;
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Live API & MCP Surface", `${res.openapiPaths ?? 0} API / ${res.liveMcpTools ?? 0} MCP`, `${res.diagnosticsHubAudits ?? 0}-Audit Hub`),
      kpiCard("SHA-256 Seal", String(res.sha256 || "").slice(0, 16), `${liveCnt}/${Object.keys(bl).length} live backends verified`),
    ));
    slot.appendChild(buildTable(["Live Backend", "Status"], Object.entries(bl).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "Live" : "Offline" }),
    ])));
  });
}

function openJobTtlAndCompletionsModal() {
  openLiveAuditModal("Batch Job TTL-After-Finished & Stale Jobs Hygiene", "Auditing batch/v1 Jobs for ttlSecondsAfterFinished, backoffLimit & completion states…", "/v1/live/workloads/job-ttl-and-completions", "job-ttl-and-completions", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Job TTL Coverage", `${sm.ttlConfiguredPct ?? 100}%`, `${sm.jobsTotal ?? 0} Batch Jobs (${sm.activeJobs ?? 0} active)`), kpiCard("Succeeded / Failed", `${sm.succeededJobs ?? 0} / ${sm.failedJobs ?? 0}`, sm.failedJobs ? "Inspect failed Jobs" : "Zero failed Batch Jobs")], ["Namespace", "Job", "State", "TTL (s)", "Backoff", "Completions"], rows, (j) => [
      cellMono(j.namespace),
      cellMono(j.job, true),
      el("span", { class: `pill ${j.state === "Failed" ? "pill-danger" : j.state === "Active" ? "pill-info" : "pill-ok"}`, text: j.state }),
      el("span", { class: `pill ${j.ttlSeconds === null ? "pill-warn" : "pill-ok"}`, text: j.ttlSeconds === null ? "Unset" : `${j.ttlSeconds}s` }),
      cellMono(String(j.backoffLimit)),
      cellMono(String(j.completions)),
    ], "No Batch Jobs currently in cluster.");
  });
}

function openPodHostAliasesAndDnsModal() {
  openLiveAuditModal("Pod Custom /etc/hosts hostAliases & DNS Policy Audit", "Inspecting Running pod hostAliases & non-ClusterFirst dnsPolicy overrides…", "/v1/live/security/pod-host-aliases-and-dns", "pod-host-aliases-and-dns", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.overrides || [];
    renderAuditKpiTable(slot, [kpiCard("App DNS Overrides", String(sm.appDnsOverridesCount ?? 0), sm.zeroAppDnsBypass ? "Zero app DNS/hosts bypasses" : "Review app DNS overrides"), kpiCard("Non-ClusterFirst / Aliases", `${sm.nonClusterFirstDnsCount ?? 0} / ${sm.customHostAliasesCount ?? 0}`, `${sm.runningPodsScanned ?? 0} Running pods scanned`)], ["Namespace", "Pod", "Scope", "dnsPolicy", "hostAliases"], rows, (o) => [
      cellMono(o.namespace),
      cellMono(o.pod, true),
      el("span", { class: `pill ${o.scope === "app" ? "pill-warn" : "pill-info"}`, text: o.scope }),
      cellMono(o.dnsPolicy),
      cellMono(String(o.hostAliasesCount)),
    ], "100% of Running pods use standard ClusterFirst CoreDNS with zero custom hostAliases.", "ok");
  });
}

function openPvcOrphanUnboundWatchModal() {
  openLiveAuditModal("Unmounted / Orphaned Bound PVCs Storage Cost-Leak Detector", "Cross-referencing Bound PVCs against all active Pod volume mounts…", "/v1/live/storage/pvc-orphan-unbound-watch", "pvc-orphan-unbound-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.orphans || [];
    renderAuditKpiTable(slot, [kpiCard("Active PVC Mount Rate", `${sm.activeMountPct ?? 100}%`, `${sm.boundPvcsChecked ?? 0} Bound PVCs checked`), kpiCard("Unmounted Stranded GiB", `${sm.unmountedCapacityGiB ?? 0} GiB`, `${sm.unmountedOrphanPvcs ?? 0} unmounted Bound PVCs`)], ["Namespace", "PVC", "StorageClass", "Capacity", "Access Modes"], rows, (o) => [
      cellMono(o.namespace),
      cellMono(o.pvc, true),
      cellMono(o.storageClass),
      el("span", { class: "pill pill-warn", text: `${o.capacityGiB} GiB` }),
      cellMono(o.accessModes),
    ], "Zero stranded storage — 100% of Bound PVCs are actively mounted by pods.", "ok");
  });
}

function openPromCardinalityByJobModal() {
  openLiveAuditModal("Prometheus Live Scrape Sample Cardinality by Job", "Querying sum by (job) (scrape_samples_scraped) & target count per scrape job…", "/v1/live/observability/prom-cardinality-by-job", "prom-cardinality-by-job", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Samples / Scrape", String(sm.totalSamplesPerScrape ?? 0), `${sm.jobsActive ?? 0} active Prometheus scrape jobs`), kpiCard("Top Cardinality Job", String(sm.topJob ?? "—"), `${sm.topJobSharePct ?? 0}% of total scrape ingestion`)], ["Scrape Job", "Targets", "Samples / Scrape", "Share %"], rows, (j) => [
      cellMono(j.job, true),
      cellMono(String(j.targets)),
      cellMono(String(j.samplesScraped)),
      el("span", { class: `pill ${j.sharePct >= 35 ? "pill-warn" : "pill-info"}`, text: `${j.sharePct}%` }),
    ], "No Prometheus scrape cardinality data reported.");
  });
}

function openStatefulsetUpdateStrategyModal() {
  openLiveAuditModal("StatefulSet Rollout Strategy & PodManagementPolicy", "Auditing StatefulSet updateStrategy, podManagementPolicy & volumeClaimTemplates…", "/v1/live/workloads/statefulset-update-strategy", "statefulset-update-strategy", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.statefulsets || [];
    renderAuditKpiTable(slot, [kpiCard("Automated Rollout", `${sm.automatedRolloutPct ?? 100}%`, `${sm.rollingUpdateCount ?? 0} RollingUpdate / ${sm.statefulsetsTotal ?? 0} StatefulSets`), kpiCard("OnDelete / Parallel", `${sm.onDeleteCount ?? 0} / ${sm.parallelPolicyCount ?? 0}`, "OnDelete requires manual pod deletion to roll")], ["Namespace", "StatefulSet", "Strategy", "PodMgmt", "VCTs", "Replicas"], rows, (s) => [
      cellMono(s.namespace),
      cellMono(s.statefulset, true),
      el("span", { class: `pill ${s.updateStrategy === "RollingUpdate" ? "pill-ok" : "pill-warn"}`, text: s.updateStrategy }),
      cellMono(s.podManagement),
      cellMono(String(s.volumeClaimTemplates)),
      cellMono(String(s.replicas)),
    ], "No StatefulSets found.");
  });
}

function openPodApparmorAnnotationsAuditModal() {
  openLiveAuditModal("Running Containers AppArmor Profile Coverage", "Scanning Running container securityContext.appArmorProfile & legacy annotations…", "/v1/live/security/pod-apparmor-annotations-audit", "pod-apparmor-annotations-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Explicit AppArmor", `${sm.coveragePct ?? 0}%`, `${sm.explicitAppArmorCount ?? 0} / ${sm.containersScanned ?? 0} Running containers`), kpiCard("Explicit Unconfined", String(sm.explicitUnconfinedCount ?? 0), sm.explicitUnconfinedCount ? "Review unconfined AppArmor containers" : "Zero explicit unconfined overrides")], ["Namespace", "Containers", "With Profile", "Unconfined", "Coverage %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.withProfile),
      el("span", { class: `pill ${r.unconfined ? "pill-warn" : "pill-ok"}`, text: String(r.unconfined) }),
      el("span", { class: "mono", text: `${r.coveragePct}%` }),
    ], "No Running containers found.");
  });
}

function openIngressBackendServicesVerifyModal() {
  openLiveAuditModal("Ingress-to-Service Backend Reference Integrity", "Cross-referencing every Ingress HTTP rule backend Service against live Services…", "/v1/live/network/ingress-backend-services-verify", "ingress-backend-services-verify", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.dangling || [];
    renderAuditKpiTable(slot, [kpiCard("Backend Integrity", `${sm.integrityPct ?? 100}%`, `${sm.backendRefsChecked ?? 0} Ingress backend references verified`), kpiCard("Dangling 503 Routes", String(sm.danglingRefsCount ?? 0), sm.danglingRefsCount ? "Ingress references missing Service!" : "100% of Ingress rules match live Services")], ["Namespace", "Ingress", "Host", "Path", "Missing Service"], rows, (d) => [
      cellMono(d.namespace),
      cellMono(d.ingress, true),
      cellMono(d.host),
      cellMono(d.path),
      el("span", { class: "pill pill-danger", text: d.missingService }),
    ], "Zero dangling Ingress routes — every HTTP backend Service resolves cleanly.", "ok");
  });
}

function openPromTargetsDownWatchModal() {
  openLiveAuditModal("Prometheus Zero-Blindspot Scrape Targets Watchdog", "Querying live up metric across every Prometheus exporter & serviceMonitor target…", "/v1/live/observability/prom-targets-down-watch", "prom-targets-down-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.downTargets || [];
    renderAuditKpiTable(slot, [kpiCard("Scrape Availability", `${sm.availabilityPct ?? 100}%`, `${sm.targetsUp ?? 0} / ${sm.targetsTotal ?? 0} scrape targets UP`), kpiCard("Targets DOWN", String(sm.targetsDown ?? 0), sm.targetsDown ? "Telemetry blindspot detected!" : "Zero observability blindspots")], ["Scrape Job", "Instance", "Namespace", "State"], rows, (t) => [
      cellMono(t.job, true),
      cellMono(t.instance),
      cellMono(t.namespace),
      el("span", { class: "pill pill-danger", text: t.state }),
    ], "100% of Prometheus scrape targets are UP — zero telemetry blindspots.", "ok");
  });
}

function openHostDiskQueueInFlightWatchModal() {
  openLiveAuditModal("Bare-Metal NVMe/SATA/MD Disk Queue & Busy Util %", "Querying node_disk_io_now & 5m node_disk_io_time_seconds_total per whole device…", "/v1/live/host/disk-queue-in-flight-watch", "host-disk-queue-in-flight-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.devices || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Disk Busy Util", `${sm.maxBusyUtilPct ?? 0}%`, `${sm.devicesMonitored ?? 0} block/RAID devices monitored`), kpiCard("Peak In-Flight Queue", String(sm.maxInFlightQueue ?? 0), sm.healthy ? "Zero disk saturation" : "High I/O queue saturation!")], ["Block Device", "In-Flight Queue", "5m Busy Util %"], rows, (d) => [
      cellMono(d.device, true),
      el("span", { class: `pill ${d.inFlightQueue >= 16 ? "pill-warn" : "pill-ok"}`, text: String(d.inFlightQueue) }),
      el("span", { class: `pill ${d.busyUtilPct >= 75 ? "pill-warn" : "pill-info"}`, text: `${d.busyUtilPct}%` }),
    ], "No block device queue metrics reported.");
  });
}

function openPlatformSeal750Modal() {
  openLiveAuditModal("750-OpenAPI / 560-Live-MCP / 403-Hub Executive Seal", "Generating tamper-evident SHA-256 executive attestation across 6 live backends…", "/v1/live/platform/seal-750", "seal-750", (slot, res) => {
    const bl = res.backendsLive || {};
    const liveCnt = Object.values(bl).filter(Boolean).length;
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Enterprise Live Surface", `${res.openapiPaths ?? 0} API / ${res.liveMcpTools ?? 0} MCP`, `${res.diagnosticsHubAudits ?? 0}-Audit Diagnostics Hub`),
      kpiCard("SHA-256 Executive Seal", String(res.sha256 || "").slice(0, 16), `${liveCnt}/${Object.keys(bl).length} live backends verified`),
    ));
    slot.appendChild(buildTable(["Live Backend", "Status"], Object.entries(bl).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "Live" : "Offline" }),
    ])));
  });
}

function openDaemonsetUpdateStrategyModal() {
  openLiveAuditModal("DaemonSet Rollout Strategy & Node Readiness", "Auditing DaemonSet updateStrategy, maxUnavailable & desired vs ready nodes…", "/v1/live/workloads/daemonset-update-strategy", "daemonset-update-strategy", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.daemonsets || [];
    renderAuditKpiTable(slot, [kpiCard("Automated Rollout", `${sm.automatedRolloutPct ?? 100}%`, `${sm.rollingUpdateCount ?? 0} RollingUpdate / ${sm.daemonsetsTotal ?? 0} DaemonSets`), kpiCard("OnDelete Strategy", String(sm.onDeleteCount ?? 0), sm.onDeleteCount ? "Manual node pod deletion needed to update" : "All DaemonSets auto-roll cleanly")], ["Namespace", "DaemonSet", "Strategy", "maxUnavailable", "Ready / Desired"], rows, (d) => [
      cellMono(d.namespace),
      cellMono(d.daemonset, true),
      el("span", { class: `pill ${d.updateStrategy === "RollingUpdate" ? "pill-ok" : "pill-warn"}`, text: d.updateStrategy }),
      cellMono(d.maxUnavailable),
      el("span", { class: `pill ${d.ready === d.desired ? "pill-ok" : "pill-warn"}`, text: `${d.ready} / ${d.desired}` }),
    ], "No DaemonSets found.");
  });
}

function openPodIpcPidNetMatrixModal() {
  openLiveAuditModal("Per-Namespace Pod hostNetwork / hostPID / hostIPC Matrix", "Scanning Running pod Linux namespace isolation boundaries per namespace…", "/v1/live/security/pod-ipc-pid-net-matrix", "pod-ipc-pid-net-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("App Host-NS Violations", String(sm.appHostNamespaceViolations ?? 0), sm.zeroAppHostNamespaces ? "Zero app host-namespace escapes" : "Review app hostNetwork/PID/IPC!"), kpiCard("Host Net / PID / IPC", `${sm.hostNetworkPods ?? 0} / ${sm.hostPidPods ?? 0} / ${sm.hostIpcPods ?? 0}`, `${sm.runningPodsScanned ?? 0} Running pods scanned`)], ["Namespace", "Scope", "Pods", "hostNet", "hostPID", "hostIPC", "shareProc"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { class: `pill ${r.scope === "app" ? "pill-info" : "pill-muted"}`, text: r.scope }),
      cellMono(String(r.pods)),
      el("span", { class: `pill ${r.hostNetwork && r.scope === "app" ? "pill-danger" : "pill-muted"}`, text: String(r.hostNetwork) }),
      el("span", { class: `pill ${r.hostPID && r.scope === "app" ? "pill-danger" : "pill-muted"}`, text: String(r.hostPID) }),
      el("span", { class: `pill ${r.hostIPC && r.scope === "app" ? "pill-danger" : "pill-muted"}`, text: String(r.hostIPC) }),
      cellMono(String(r.shareProcNs)),
    ], "No Running pods found.");
  });
}

function openNamespaceMemoryUsageShareModal() {
  openLiveAuditModal("FinOps Per-Namespace Live Working-Set RAM Share", "Querying container_memory_working_set_bytes grouped by namespace…", "/v1/live/finops/namespace-memory-usage-share", "namespace-memory-usage-share", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Total Working-Set RAM", `${sm.totalWorkingSetGiB ?? 0} GiB`, `${sm.namespacesActive ?? 0} active namespaces`), kpiCard("Top RAM Namespace", String(sm.topNamespace ?? "—"), `${sm.topSharePct ?? 0}% of cluster container RAM`)], ["Namespace", "Working-Set GiB", "Cluster Share %"], rows, (n) => [
      cellMono(n.namespace, true),
      el("span", { class: "mono", text: `${n.memoryGiB} GiB` }),
      el("span", { class: `pill ${n.sharePct >= 50 ? "pill-warn" : "pill-info"}`, text: `${n.sharePct}%` }),
    ], "No container memory metrics reported.");
  });
}

function openHostNetworkInterfaceErrorsWatchModal() {
  openLiveAuditModal("Bare-Metal Physical NIC Carrier & 24h Hardware Errors", "Querying node_network_up & 24h RX/TX hardware error counters on physical NICs…", "/v1/live/host/network-interface-errors-watch", "host-network-interface-errors-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.interfaces || [];
    renderAuditKpiTable(slot, [kpiCard("Physical Links UP", `${sm.linksUp ?? 0} / ${sm.physicalNics ?? 0}`, sm.healthy ? "Clean physical Ethernet layer" : "Inspect link or packet errors!"), kpiCard("24h Hardware Errors", String(sm.totalErrors24h ?? 0), "RX + TX hardware frame/CRC errors")], ["Interface", "Carrier", "24h RX Errors", "24h TX Errors"], rows, (i) => [
      cellMono(i.device, true),
      el("span", { class: `pill ${i.linkUp ? "pill-ok" : "pill-muted"}`, text: i.linkUp ? "UP" : "DOWN" }),
      el("span", { class: `pill ${i.rxErrors24h ? "pill-danger" : "pill-ok"}`, text: String(i.rxErrors24h) }),
      el("span", { class: `pill ${i.txErrors24h ? "pill-danger" : "pill-ok"}`, text: String(i.txErrors24h) }),
    ], "No physical network interfaces reported.");
  });
}

function openPodPriorityClassAuditModal() {
  openLiveAuditModal("Pod PriorityClass & Preemption Protection Audit", "Scanning Running pod priorityClassName & scheduling priority values…", "/v1/live/workloads/pod-priority-class-audit", "pod-priority-class-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.classes || [];
    renderAuditKpiTable(slot, [kpiCard("Explicit Priority Pods", `${sm.protectedPct ?? 0}%`, `${sm.explicitPriorityPods ?? 0} / ${sm.runningPodsScanned ?? 0} Running pods`), kpiCard("Priority Classes", String(sm.distinctPriorityClasses ?? 0), "Distinct priority tiers in active use")], ["PriorityClass", "Priority", "Pods", "Namespaces", "Sample Namespaces"], rows, (c) => [
      cellMono(c.priorityClass, true),
      el("span", { class: `pill ${c.priority > 0 ? "pill-ok" : "pill-muted"}`, text: String(c.priority) }),
      cellMono(String(c.pods)),
      cellMono(String(c.namespacesCount)),
      el("span", { class: "mono", style: "font-size:11px", text: c.sampleNamespaces }),
    ], "No Running pods found.");
  });
}

function openPodVolumeTypesInventoryModal() {
  openLiveAuditModal("Cluster-Wide Running Pod Volume Types Inventory", "Aggregating every mounted volume source type across Running pods…", "/v1/live/security/pod-volume-types-inventory", "pod-volume-types-inventory", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.volumeTypes || [];
    renderAuditKpiTable(slot, [kpiCard("Total Volumes Mounted", String(sm.totalVolumesMounted ?? 0), `across ${sm.runningPodsScanned ?? 0} Running pods (${sm.distinctVolumeTypes ?? 0} types)`), kpiCard("PVC / hostPath Volumes", `${sm.pvcVolumes ?? 0} / ${sm.hostPathVolumes ?? 0}`, "Persistent claims vs node hostPath mounts")], ["Volume Type", "Mounts", "Share %"], rows, (v) => [
      cellMono(v.volumeType, true),
      cellMono(String(v.count)),
      el("span", { class: `pill ${v.volumeType === "hostPath" ? "pill-warn" : "pill-info"}`, text: `${v.sharePct}%` }),
    ], "No mounted volumes found.");
  });
}

function openServiceExternalTrafficPolicyModal() {
  openLiveAuditModal("LoadBalancer & NodePort externalTrafficPolicy Audit", "Auditing externalTrafficPolicy (Local vs Cluster) for client-IP preservation…", "/v1/live/network/service-external-traffic-policy", "service-external-traffic-policy", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.services || [];
    renderAuditKpiTable(slot, [kpiCard("Client-IP Preserved (Local)", `${sm.clientIpPreservedPct ?? 100}%`, `${sm.localPolicyCount ?? 0} Local / ${sm.externalServicesTotal ?? 0} external Services`), kpiCard("SNAT Cluster Policy", String(sm.clusterPolicyCount ?? 0), "Cluster mode masks client source IP via SNAT")], ["Namespace", "Service", "Type", "Policy", "External IP(s)"], rows, (s) => [
      cellMono(s.namespace),
      cellMono(s.service, true),
      cellPill(s.type),
      el("span", { class: `pill ${s.externalTrafficPolicy === "Local" ? "pill-ok" : "pill-warn"}`, text: s.externalTrafficPolicy }),
      cellMono(s.externalIPs),
    ], "No LoadBalancer or NodePort Services found.");
  });
}

function openPromSeriesChurnRateModal() {
  openLiveAuditModal("Prometheus TSDB Head Series & 5m Churn Rate", "Querying prometheus_tsdb_head_series, chunks & 5m series created/removed rates…", "/v1/live/observability/prom-series-churn-rate", "prom-series-churn-rate", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Active Head Series", String(sm.headSeries ?? 0), `${sm.headChunks ?? 0} active head chunks`), kpiCard("5m Series Creation Churn", `${sm.createdPerSec5m ?? 0} /s`, sm.healthy ? "Healthy TSDB cardinality churn" : "High series churn detected!")], ["TSDB Signal", "Live Value", "Health"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(m.value),
      el("span", { class: `pill ${m.status === "ok" ? "pill-ok" : "pill-warn"}`, text: m.status.toUpperCase() }),
    ], "No Prometheus TSDB churn metrics reported.");
  });
}

function openHostMemoryPageCacheAndSlabModal() {
  openLiveAuditModal("Bare-Metal Linux Page Cache, Slab & PageTables GiB", "Querying Cached, Buffers, SReclaimable, SUnreclaim, PageTables & KernelStack…", "/v1/live/host/memory-page-cache-and-slab", "host-memory-page-cache-and-slab", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.buckets || [];
    renderAuditKpiTable(slot, [kpiCard("Page Cache / SReclaim", `${sm.pageCacheGiB ?? 0} / ${sm.slabReclaimableGiB ?? 0} GiB`, "Reclaimable kernel memory headroom"), kpiCard("SUnreclaim / PageTables", `${sm.slabUnreclaimableGiB ?? 0} / ${sm.pageTablesGiB ?? 0} GiB`, sm.healthy ? "Clean kernel slab footprint" : "Elevated kernel slab footprint!")], ["Kernel Memory Bucket", "Size (GiB)", "Reclaimable"], rows, (b) => [
      el("strong", { text: b.bucket }),
      el("span", { class: "mono", text: `${b.gib} GiB` }),
      el("span", { class: `pill ${b.reclaimable ? "pill-ok" : "pill-info"}`, text: b.reclaimable ? "Yes" : "Pinned" }),
    ], "No kernel memory slab metrics reported.");
  });
}

function openPodDnsConfigAuditModal() {
  openLiveAuditModal("Pod Custom dnsConfig (ndots & Nameservers) Audit", "Inspecting Running pod spec.dnsConfig options, ndots & nameservers…", "/v1/live/workloads/pod-dns-config-audit", "pod-dns-config-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Custom dnsConfig Pods", String(sm.customDnsConfigPods ?? 0), `out of ${sm.runningPodsScanned ?? 0} Running pods`), kpiCard("ndots Tuned / Custom NS", `${sm.ndotsTunedPods ?? 0} / ${sm.customNameserverPods ?? 0}`, "Explicit ndots tuning reduces DNS amplification")], ["Namespace", "Pod", "dnsPolicy", "ndots", "Nameservers", "Searches"], rows, (p) => [
      cellMono(p.namespace),
      cellMono(p.pod, true),
      cellMono(p.dnsPolicy),
      cellPill(p.ndots),
      el("span", { class: "mono", style: "font-size:11px", text: p.nameservers }),
      cellMono(String(p.searchesCount)),
    ], "All Running pods use standard cluster default DNS config (ndots:5).");
  });
}

function openPodShareProcessNsAuditModal() {
  openLiveAuditModal("Pod shareProcessNamespace & User-NS Isolation Audit", "Auditing Running pod shareProcessNamespace & hostUsers=false boundaries…", "/v1/live/security/pod-share-process-ns-audit", "pod-share-process-ns-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.findings || [];
    renderAuditKpiTable(slot, [kpiCard("Shared PID Namespace", String(sm.sharedProcessNsPods ?? 0), sm.cleanProcessIsolation ? "100% isolated container PID trees" : "Review shared PID pods"), kpiCard("User-NS Isolated (hostUsers=false)", String(sm.userNsIsolatedPods ?? 0), `${sm.runningPodsScanned ?? 0} Running pods scanned`)], ["Namespace", "Pod", "shareProcessNS", "hostUsers", "Containers"], rows, (r) => [
      cellMono(r.namespace),
      cellMono(r.pod, true),
      el("span", { class: `pill ${r.shareProcessNamespace ? "pill-warn" : "pill-ok"}`, text: r.shareProcessNamespace ? "Yes" : "No" }),
      cellMono(r.hostUsers),
      cellMono(String(r.containersCount)),
    ], "Zero Running pods share container PID namespaces — full process tree isolation.", "ok");
  });
}

function openPvcCapacityUtilizationTopModal() {
  openLiveAuditModal("Live PVC Actual Disk Utilization % Top Consumers", "Querying kubelet_volume_stats_used_bytes vs capacity_bytes across all mounted PVCs…", "/v1/live/storage/pvc-capacity-utilization-top", "pvc-capacity-utilization-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pvcs || [];
    renderAuditKpiTable(slot, [kpiCard("Peak PVC Fill %", `${sm.peakUsedPct ?? 0}%`, `${sm.pvcsMonitored ?? 0} mounted PVCs monitored`), kpiCard("PVCs ≥ 75% Full", String(sm.over75PctCount ?? 0), sm.healthy ? "Healthy storage headroom across fleet" : "Expand high-utilization PVCs soon!")], ["Namespace", "PVC", "Used GiB", "Capacity GiB", "Used %"], rows, (p) => [
      cellMono(p.namespace),
      cellMono(p.pvc, true),
      el("span", { class: "mono", text: `${p.usedGiB} GiB` }),
      el("span", { class: "mono", text: `${p.capacityGiB} GiB` }),
      el("span", { class: `pill ${p.usedPct >= 80 ? "pill-danger" : p.usedPct >= 65 ? "pill-warn" : "pill-ok"}`, text: `${p.usedPct}%` }),
    ], "No kubelet PVC volume stats reported.");
  });
}

function openPromStorageBlocksWatchModal() {
  openLiveAuditModal("Prometheus TSDB On-Disk Storage Blocks & Compaction", "Querying prometheus_tsdb_storage_blocks_bytes, blocks_loaded & failure counters…", "/v1/live/observability/prom-storage-blocks-watch", "prom-storage-blocks-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("TSDB Disk Footprint", `${sm.storageBlocksGiB ?? 0} GiB`, `${sm.blocksLoaded ?? 0} compacted blocks loaded`), kpiCard("Compaction / WAL Fails", `${sm.compactionsFailed ?? 0} / ${sm.walTruncationsFailed ?? 0}`, sm.healthy ? "Zero TSDB compaction or WAL errors" : "TSDB persistence errors detected!")], ["TSDB Storage Signal", "Live Value", "Health"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(m.value),
      el("span", { class: `pill ${m.healthy ? "pill-ok" : "pill-danger"}`, text: m.healthy ? "OK" : "ALERT" }),
    ], "No Prometheus TSDB block metrics reported.");
  });
}

function openHostCpuInterruptsAndForksRateModal() {
  openLiveAuditModal("Bare-Metal Kernel Interrupts, Context Switches & Forks", "Querying 5m node_intr_total, context_switches, forks & runnable/blocked processes…", "/v1/live/host/cpu-interrupts-and-forks-rate", "host-cpu-interrupts-and-forks-rate", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.signals || [];
    renderAuditKpiTable(slot, [kpiCard("Interrupts / CtxSw (5m)", `${sm.interruptsPerSec ?? 0} / ${sm.contextSwitchesPerSec ?? 0} /s`, `Forks ${sm.forksPerSec ?? 0} /s`), kpiCard("Run / Blocked Procs", `${sm.procsRunning ?? 0} / ${sm.procsBlocked ?? 0}`, sm.healthy ? "Smooth Linux scheduler throughput" : "Elevated blocked process queue!")], ["Kernel Scheduler Signal", "5m Live Rate / Count", "Health"], rows, (s) => [
      el("strong", { text: s.signal }),
      cellMono(s.value),
      el("span", { class: `pill ${s.healthy ? "pill-ok" : "pill-warn"}`, text: s.healthy ? "OK" : "WATCH" }),
    ], "No kernel interrupt telemetry reported.");
  });
}

function openPodAffinityAndSpreadAuditModal() {
  openLiveAuditModal("Multi-Replica Deployments Anti-Affinity & Spread HA", "Auditing Deployments with ≥2 replicas for podAntiAffinity or topologySpreadConstraints…", "/v1/live/workloads/pod-affinity-and-spread-audit", "pod-affinity-and-spread-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.deployments || [];
    renderAuditKpiTable(slot, [kpiCard("HA Spread Coverage", `${sm.spreadCoveragePct ?? 100}%`, `${sm.spreadProtectedCount ?? 0} / ${sm.multiReplicaDeployments ?? 0} multi-replica Deployments`), kpiCard("Unprotected HA", String(sm.unprotectedHaCount ?? 0), sm.unprotectedHaCount ? "Add podAntiAffinity / topologySpread" : "All multi-replica Deployments spread")], ["Namespace", "Deployment", "Replicas", "Anti-Affinity", "TopologySpread", "Status"], rows, (d) => [
      cellMono(d.namespace),
      cellMono(d.deployment, true),
      cellMono(String(d.replicas)),
      el("span", { class: `pill ${d.podAntiAffinity ? "pill-ok" : "pill-muted"}`, text: d.podAntiAffinity ? "Yes" : "No" }),
      el("span", { class: `pill ${d.topologySpread ? "pill-ok" : "pill-muted"}`, text: d.topologySpread ? "Yes" : "No" }),
      el("span", { class: `pill ${d.haProtected ? "pill-ok" : "pill-warn"}`, text: d.haProtected ? "Protected" : "Review" }),
    ], "No multi-replica Deployments found.");
  });
}

function openServiceaccountImagePullSecretsModal() {
  openLiveAuditModal("ServiceAccount imagePullSecrets & Automount Hardening", "Inspecting ServiceAccounts per namespace for pull secrets & token automount…", "/v1/live/security/serviceaccount-image-pull-secrets", "serviceaccount-image-pull-secrets", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("ServiceAccounts Audited", String(sm.serviceAccountsTotal ?? 0), `${sm.withImagePullSecrets ?? 0} with imagePullSecrets`), kpiCard("Automount Disabled", `${sm.automountHardenedPct ?? 0}%`, `${sm.automountDisabledCount ?? 0} hardened ServiceAccounts`)], ["Namespace", "ServiceAccounts", "With PullSecrets", "Automount=false"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.serviceAccounts)),
      cellPill(r.withPullSecrets),
      cellPill(r.automountDisabled, "ok"),
    ], "No ServiceAccounts found.");
  });
}

function openNetworkpolicyDefaultDenyEgressModal() {
  openLiveAuditModal("Namespace Default-Deny Egress NetworkPolicy Coverage", "Checking every active namespace for an explicit default-deny egress NetworkPolicy…", "/v1/live/network/networkpolicy-default-deny-egress", "networkpolicy-default-deny-egress", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Default-Deny Egress", `${sm.coveragePct ?? 0}%`, `${sm.defaultDenyEgressCount ?? 0} / ${sm.namespacesAudited ?? 0} namespaces locked`), kpiCard("Unconstrained Namespaces", String((sm.namespacesAudited ?? 0) - (sm.defaultDenyEgressCount ?? 0)), "Namespaces without blank-egress default-deny")], ["Namespace", "Default-Deny Egress", "Egress Policies"], rows, (n) => [
      cellMono(n.namespace, true),
      el("span", { class: `pill ${n.defaultDenyEgress ? "pill-ok" : "pill-warn"}`, text: n.defaultDenyEgress ? "Enforced" : "Missing" }),
      cellMono(String(n.egressPoliciesCount)),
    ], "No namespaces audited.");
  });
}

function openPromRuleGroupsDurationModal() {
  openLiveAuditModal("Prometheus Alert & Recording Rule Groups Latency Top", "Querying prometheus_rule_group_last_duration_seconds & rule counts…", "/v1/live/observability/prom-rule-groups-duration", "prom-rule-groups-duration", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.groups || [];
    renderAuditKpiTable(slot, [kpiCard("Rule Groups / Rules", `${sm.ruleGroupsCount ?? 0} / ${sm.totalRulesCount ?? 0}`, "Active Prometheus evaluation groups"), kpiCard("Slowest Group Eval", `${sm.slowestGroupMs ?? 0} ms`, sm.healthy ? "Fast rule evaluation (<5000ms)" : "Slow rule group detected!")], ["Rule Group", "Rules", "Last Eval (ms)"], rows, (g) => [
      cellMono(g.group, true),
      cellMono(String(g.rules)),
      el("span", { class: `pill ${g.evalDurationMs >= 1000 ? "pill-warn" : "pill-ok"}`, text: `${g.evalDurationMs} ms` }),
    ], "No Prometheus rule group metrics reported.");
  });
}

function openHostFilesystemSpacePressureTopModal() {
  openLiveAuditModal("Bare-Metal Physical Filesystems Fill % & Free GiB", "Querying node_filesystem_size_bytes & avail_bytes across physical mountpoints…", "/v1/live/host/filesystem-space-pressure-top", "host-filesystem-space-pressure-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.mounts || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Mount Fill %", `${sm.peakUsedPct ?? 0}%`, `${sm.mountsMonitored ?? 0} physical mounts monitored`), kpiCard("Mounts ≥ 80% Full", String(sm.over80PctMounts ?? 0), sm.healthy ? "Ample host filesystem headroom" : "Host disk pressure alert!")], ["Mountpoint", "FS Type", "Size GiB", "Free GiB", "Used %"], rows, (m) => [
      cellMono(m.mountpoint, true),
      cellMono(m.fstype),
      el("span", { class: "mono", text: `${m.sizeGiB} GiB` }),
      el("span", { class: "mono", text: `${m.freeGiB} GiB` }),
      el("span", { class: `pill ${m.usedPct >= 80 ? "pill-danger" : m.usedPct >= 65 ? "pill-warn" : "pill-ok"}`, text: `${m.usedPct}%` }),
    ], "No physical host mounts reported.");
  });
}

function openPodLifecycleHooksAuditModal() {
  openLiveAuditModal("Container Graceful-Shutdown preStop & postStart Hooks", "Scanning Running containers for lifecycle.preStop & postStart hooks…", "/v1/live/workloads/pod-lifecycle-hooks-audit", "pod-lifecycle-hooks-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.hooks || [];
    renderAuditKpiTable(slot, [kpiCard("preStop Hook Coverage", `${sm.preStopCoveragePct ?? 0}%`, `${sm.preStopHooksCount ?? 0} / ${sm.containersScanned ?? 0} Running containers`), kpiCard("postStart Hooks", String(sm.postStartHooksCount ?? 0), "Graceful drain hooks prevent 502s during rollouts")], ["Namespace", "Pod", "Container", "preStop", "postStart"], rows, (h) => [
      cellMono(h.namespace),
      cellMono(h.pod, true),
      cellMono(h.container),
      el("span", { class: `pill ${h.preStop ? "pill-ok" : "pill-muted"}`, text: h.preStop ? "Configured" : "—" }),
      el("span", { class: `pill ${h.postStart ? "pill-info" : "pill-muted"}`, text: h.postStart ? "Configured" : "—" }),
    ], "No explicit preStop/postStart lifecycle hooks configured.");
  });
}

function openPodEnvValuefromSourcesModal() {
  openLiveAuditModal("Zero-Secret Container Env Binding Sources Breakdown", "Classifying env & envFrom reference types across Running containers (zero values read)…", "/v1/live/security/pod-env-valuefrom-sources", "pod-env-valuefrom-sources", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.sources || [];
    renderAuditKpiTable(slot, [kpiCard("Total Env Bindings", String(sm.totalEnvBindings ?? 0), `across ${sm.containersScanned ?? 0} Running containers`), kpiCard("Secret / ConfigMap Refs", `${sm.secretBindingsCount ?? 0} / ${sm.configMapBindingsCount ?? 0}`, "Zero plaintext secret values ever inspected")], ["Env Binding Source", "Bindings", "Share %"], rows, (s) => [
      cellMono(s.sourceType, true),
      cellMono(String(s.count)),
      el("span", { class: "pill pill-info", text: `${s.sharePct}%` }),
    ], "No container env bindings found.");
  });
}

function openIngressPathTypesAuditModal() {
  openLiveAuditModal("Ingress HTTP Rule pathType Hygiene Distribution", "Auditing Prefix vs Exact vs ImplementationSpecific path rules across all Ingresses…", "/v1/live/network/ingress-path-types-audit", "ingress-path-types-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pathTypes || [];
    renderAuditKpiTable(slot, [kpiCard("Explicit pathType %", `${sm.explicitPathTypePct ?? 100}%`, `${sm.prefixPathsCount ?? 0} Prefix · ${sm.exactPathsCount ?? 0} Exact`), kpiCard("ImplementationSpecific", String(sm.implementationSpecificCount ?? 0), `${sm.totalIngressPaths ?? 0} total HTTP path rules`)], ["pathType", "Rules Count", "Share %"], rows, (p) => [
      cellMono(p.pathType, true),
      cellMono(String(p.count)),
      el("span", { class: `pill ${p.pathType === "ImplementationSpecific" ? "pill-warn" : "pill-ok"}`, text: `${p.sharePct}%` }),
    ], "No Ingress HTTP paths found.");
  });
}

function openBlackboxHttpStatusMatrixModal() {
  openLiveAuditModal("Blackbox Live HTTP Status & Latency Ledger", "Querying probe_http_status_code, probe_success & probe_duration_seconds…", "/v1/live/observability/blackbox-http-status-matrix", "blackbox-http-status-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.probes || [];
    renderAuditKpiTable(slot, [kpiCard("Synthetic Availability", `${sm.availabilityPct ?? 100}%`, `${sm.probesUp ?? 0} / ${sm.probesTotal ?? 0} probes UP`), kpiCard("5xx / Unreachable", String(sm.serverErrors5xx ?? 0), sm.serverErrors5xx ? "Edge endpoint error detected!" : "Zero 5xx across synthetic endpoints")], ["Target URL", "HTTP Status", "Latency (ms)", "Probe"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: p.target }),
      el("span", { class: `pill ${p.httpStatus >= 500 || p.httpStatus === 0 ? "pill-danger" : p.httpStatus >= 400 ? "pill-info" : "pill-ok"}`, text: String(p.httpStatus) }),
      el("span", { class: "mono", text: `${p.latencyMs} ms` }),
      el("span", { class: `pill ${p.up ? "pill-ok" : "pill-danger"}`, text: p.up ? "UP" : "DOWN" }),
    ], "No Blackbox HTTP status telemetry reported.");
  });
}

function openHostNetworkTcpEstablishedAndTwModal() {
  openLiveAuditModal("Bare-Metal Linux TCP Established, TIME_WAIT & Orphans", "Querying node_netstat_Tcp_CurrEstab & node_sockstat kernel socket counters…", "/v1/live/host/network-tcp-established-and-tw", "host-network-tcp-established-and-tw", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.sockets || [];
    renderAuditKpiTable(slot, [kpiCard("TCP Estab / TIME_WAIT", `${sm.tcpEstablished ?? 0} / ${sm.tcpTimeWait ?? 0}`, `Total sockets used: ${sm.socketsUsed ?? 0}`), kpiCard("Orphan / UDP In-Use", `${sm.tcpOrphan ?? 0} / ${sm.udpInUse ?? 0}`, sm.healthy ? "Clean kernel socket table" : "Elevated TIME_WAIT or orphan sockets!")], ["Kernel Socket Counter", "Live Count", "Health"], rows, (s) => [
      el("strong", { text: s.socketState }),
      cellMono(String(s.count)),
      el("span", { class: `pill ${s.healthy ? "pill-ok" : "pill-warn"}`, text: s.healthy ? "OK" : "WATCH" }),
    ], "No kernel socket stats reported.");
  });
}

function openPodRestartPolicyAuditModal() {
  openLiveAuditModal("Pod restartPolicy & terminationMessagePolicy Audit", "Scanning Running pod restartPolicy & container terminationMessagePolicy posture…", "/v1/live/workloads/pod-restart-policy-audit", "pod-restart-policy-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.policies || [];
    renderAuditKpiTable(slot, [kpiCard("Always Restart Pods", String(sm.alwaysRestartPods ?? 0), `out of ${sm.runningPodsScanned ?? 0} Running pods`), kpiCard("FallbackToLogsOnError", `${sm.fallbackToLogsPct ?? 0}%`, `${sm.fallbackToLogsCount ?? 0} / ${sm.containersScanned ?? 0} containers`)], ["restartPolicy", "Running Pods", "Share %"], rows, (p) => [
      cellMono(p.restartPolicy, true),
      cellMono(String(p.pods)),
      el("span", { class: "pill pill-info", text: `${p.sharePct}%` }),
    ], "No Running pods found.");
  });
}

function openPodFsgroupAndSupplementalGidsModal() {
  openLiveAuditModal("Pod fsGroup, OnRootMismatch & Supplemental GIDs", "Auditing Running pod fsGroup, fsGroupChangePolicy & supplementalGroups…", "/v1/live/security/pod-fsgroup-and-supplemental-gids", "pod-fsgroup-and-supplemental-gids", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Pods Using fsGroup", String(sm.withFsGroupPods ?? 0), `${sm.onRootMismatchCount ?? 0} optimized with OnRootMismatch (${sm.fastMountOptPct ?? 100}%)`), kpiCard("Supplemental Groups", String(sm.withSupplementalGroups ?? 0), `${sm.runningPodsScanned ?? 0} Running pods scanned`)], ["Namespace", "Pod", "fsGroup", "ChangePolicy", "Supplemental GIDs"], rows, (p) => [
      cellMono(p.namespace),
      cellMono(p.pod, true),
      cellMono(p.fsGroup),
      el("span", { class: `pill ${p.changePolicy === "OnRootMismatch" ? "pill-ok" : "pill-info"}`, text: p.changePolicy }),
      cellMono(p.supplementalGroups),
    ], "No Running pods declare explicit fsGroup or supplementalGroups.");
  });
}

function openPvcInodeUtilizationTopModal() {
  openLiveAuditModal("Live PVC Inode Utilization % Top Consumers", "Querying kubelet_volume_stats_inodes_used vs total inodes across mounted PVCs…", "/v1/live/storage/pvc-inode-utilization-top", "pvc-inode-utilization-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pvcs || [];
    renderAuditKpiTable(slot, [kpiCard("Peak PVC Inode %", `${sm.peakInodeUsedPct ?? 0}%`, `${sm.pvcsMonitored ?? 0} mounted PVCs monitored`), kpiCard("PVCs ≥ 70% Inodes", String(sm.over70PctCount ?? 0), sm.healthy ? "Abundant inode headroom" : "Inode exhaustion risk detected!")], ["Namespace", "PVC", "Inodes Used", "Inodes Total", "Used %"], rows, (p) => [
      cellMono(p.namespace),
      cellMono(p.pvc, true),
      cellMono(String(p.inodesUsed)),
      cellMono(String(p.inodesTotal)),
      el("span", { class: `pill ${p.usedPct >= 70 ? "pill-danger" : p.usedPct >= 40 ? "pill-warn" : "pill-ok"}`, text: `${p.usedPct}%` }),
    ], "No PVC inode metrics reported.");
  });
}

function openPromHttpRequestsRateModal() {
  openLiveAuditModal("Prometheus Live 5m HTTP API & Query Handler Rate", "Querying sum by (handler) (rate(prometheus_http_requests_total[5m]))…", "/v1/live/observability/prom-http-requests-rate", "prom-http-requests-rate", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.handlers || [];
    renderAuditKpiTable(slot, [kpiCard("Total Prom API RPS", `${sm.totalApiRps5m ?? 0} /s`, `${sm.activeHandlersCount ?? 0} active HTTP handlers`), kpiCard("Busiest Handler", String(sm.topHandler ?? "—"), "Real-time query & scrape API load")], ["HTTP Handler", "5m Request Rate (RPS)"], rows, (h) => [
      cellMono(h.handler, true),
      el("span", { class: "pill pill-info", text: `${h.rps5m} /s` }),
    ], "No active Prometheus HTTP traffic reported.");
  });
}

function openHostDiskReadWriteBytesRateModal() {
  openLiveAuditModal("Bare-Metal Block Device Live Read/Write MiB/s", "Querying 5m node_disk_read_bytes_total & written_bytes_total per whole device…", "/v1/live/host/disk-read-write-bytes-rate", "host-disk-read-write-bytes-rate", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.devices || [];
    renderAuditKpiTable(slot, [kpiCard("Cluster Read / Write", `${sm.totalReadMiBs ?? 0} / ${sm.totalWriteMiBs ?? 0} MiB/s`, `${sm.devicesMonitored ?? 0} block/RAID devices`), kpiCard("Busiest Block Device", String(sm.busiestDevice ?? "—"), "5m live sequential & random I/O throughput")], ["Block Device", "Read MiB/s", "Write MiB/s", "Total MiB/s"], rows, (d) => [
      cellMono(d.device, true),
      cellMono(String(d.readMiBs)),
      cellMono(String(d.writeMiBs)),
      el("span", { class: `pill ${d.totalMiBs >= 100 ? "pill-warn" : "pill-info"}`, text: `${d.totalMiBs} MiB/s` }),
    ], "No block device throughput metrics reported.");
  });
}

function openPlatformSealLoop650Modal() {
  openLiveAuditModal("Loop 650 Landmark Seal (780 API / 590 MCP / 433 Hub)", "Generating tamper-evident SHA-256 landmark attestation across 6 live backends…", "/v1/live/platform/seal-loop-650", "seal-loop-650", (slot, res) => {
    const bl = res.backendsLive || {};
    const liveCnt = Object.values(bl).filter(Boolean).length;
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Live API & MCP Surface", `${res.openapiPaths ?? 0} API / ${res.liveMcpTools ?? 0} MCP`, `${res.diagnosticsHubAudits ?? 0}-Audit Diagnostics Hub`),
      kpiCard("Loop 650 SHA-256 Seal", String(res.sha256 || "").slice(0, 16), `${liveCnt}/${Object.keys(bl).length} live backends verified`),
    ));
    slot.appendChild(buildTable(["Live Backend", "Status"], Object.entries(bl).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "Live" : "Offline" }),
    ])));
  });
}

function openPodInitContainerImagesModal() {
  openLiveAuditModal("Init-Container Image Provenance & Resource Limits", "Auditing Running pod initContainers for :latest tags & CPU/RAM limits…", "/v1/live/workloads/pod-init-container-images", "pod-init-container-images", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.initContainers || [];
    renderAuditKpiTable(slot, [kpiCard("Init-Container Limits", `${sm.limitsCoveragePct ?? 100}%`, `${sm.withResourceLimits ?? 0} / ${sm.initContainersTotal ?? 0} bounded`), kpiCard("Mutable :latest Tags", String(sm.usesLatestCount ?? 0), sm.usesLatestCount ? "Pin initContainer images!" : "Zero :latest initContainer tags")], ["Namespace", "Pod", "InitContainer", "Limits", "Tag", "Image"], rows, (r) => [
      cellMono(r.namespace),
      cellMono(r.pod, true),
      cellMono(r.initContainer),
      el("span", { class: `pill ${r.hasLimits ? "pill-ok" : "pill-warn"}`, text: r.hasLimits ? "Bounded" : "Unbounded" }),
      el("span", { class: `pill ${r.usesLatest ? "pill-danger" : "pill-ok"}`, text: r.usesLatest ? ":latest" : "Pinned" }),
      el("span", { class: "mono", style: "font-size:11px", text: r.image }),
    ], "No initContainers found on Running pods.");
  });
}

function openPodCapabilitiesDropMatrixModal() {
  openLiveAuditModal("Per-Namespace Linux Capabilities Drop ALL Matrix", "Auditing Running container securityContext.capabilities drop/add per namespace…", "/v1/live/security/pod-capabilities-drop-matrix", "pod-capabilities-drop-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Drop ALL Coverage", `${sm.dropAllPct ?? 100}%`, `${sm.dropAllCount ?? 0} / ${sm.containersScanned ?? 0} Running containers`), kpiCard("Added Extra Caps", String(sm.addedCapsCount ?? 0), "Containers explicitly adding Linux capabilities")], ["Namespace", "Containers", "drop: ALL", "Added Caps", "Drop ALL %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.dropAll, "ok"),
      el("span", { class: `pill ${r.addExtra ? "pill-warn" : "pill-muted"}`, text: String(r.addExtra) }),
      el("span", { class: "mono", text: `${r.dropAllPct}%` }),
    ], "No Running containers found.");
  });
}

function openServicePortsProtocolAuditModal() {
  openLiveAuditModal("Service Ports TCP/UDP/SCTP Protocol & Named Ports", "Auditing every Service port spec for protocol mix, naming & NodePort exposure…", "/v1/live/network/service-ports-protocol-audit", "service-ports-protocol-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.protocols || [];
    renderAuditKpiTable(slot, [kpiCard("Named Service Ports", `${sm.namedPortsPct ?? 100}%`, `${sm.totalServicePorts ?? 0} total Service ports (${sm.distinctProtocols ?? 0} protocols)`), kpiCard("Exposed NodePorts", String(sm.exposedNodePorts ?? 0), "Services allocating host NodePorts")], ["L4 Protocol", "Service Ports", "Share %"], rows, (p) => [
      cellMono(p.protocol, true),
      cellMono(String(p.ports)),
      el("span", { class: "pill pill-info", text: `${p.sharePct}%` }),
    ], "No Service ports found.");
  });
}

function openPromScrapeErrorsWatchModal() {
  openLiveAuditModal("Prometheus Per-Job Scrape Health & Latency Watchdog", "Querying per-job target UP/DOWN counts & max scrape_duration_seconds…", "/v1/live/observability/prom-scrape-errors-watch", "prom-scrape-errors-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Scrape Jobs Healthy", `${(sm.jobsMonitored ?? 0) - (sm.degradedJobsCount ?? 0)} / ${sm.jobsMonitored ?? 0}`, `${sm.degradedJobsCount ?? 0} degraded jobs`), kpiCard("Slowest Scrape Job", `${sm.slowestScrapeMs ?? 0} ms`, sm.healthy ? "All scrape jobs healthy & fast" : "Review degraded or slow scrape jobs!")], ["Scrape Job", "Targets UP", "Targets DOWN", "Max Scrape (ms)"], rows, (j) => [
      cellMono(j.job, true),
      cellPill(j.targetsUp, "ok"),
      el("span", { class: `pill ${j.targetsDown ? "pill-danger" : "pill-muted"}`, text: String(j.targetsDown) }),
      el("span", { class: `pill ${j.maxScrapeMs >= 2000 ? "pill-warn" : "pill-info"}`, text: `${j.maxScrapeMs} ms` }),
    ], "No Prometheus scrape job telemetry reported.");
  });
}

function openPodTerminationGraceDistributionModal() {
  openLiveAuditModal("Pod terminationGracePeriodSeconds Distribution", "Bucketing Running pod terminationGracePeriodSeconds across 0s..>60s bands…", "/v1/live/workloads/pod-termination-grace-distribution", "pod-termination-grace-distribution", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.buckets || [];
    renderAuditKpiTable(slot, [kpiCard("Abrupt 0s / Long >60s", `${sm.abruptZeroSecPods ?? 0} / ${sm.longDrainOver60sPods ?? 0}`, `${sm.runningPodsScanned ?? 0} Running pods scanned`), kpiCard("Max Grace Period", `${sm.maxGracePeriodSec ?? 30}s`, "Longest pod shutdown drain window")], ["Grace Period Band", "Pods", "Fleet Share %"], rows, (b) => [
      cellMono(b.band, true),
      cellMono(String(b.pods)),
      el("span", { class: "pill pill-info", text: `${b.sharePct}%` }),
    ], "No Running pods found.");
  });
}

function openPodReadonlyMountsAuditModal() {
  openLiveAuditModal("Container VolumeMounts Read-Only Coverage by NS", "Scanning Running container volumeMounts readOnly=true posture per namespace…", "/v1/live/security/pod-readonly-mounts-audit", "pod-readonly-mounts-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Read-Only Mounts", `${sm.readOnlyPct ?? 100}%`, `${sm.readOnlyMounts ?? 0} RO / ${sm.totalVolumeMounts ?? 0} total mounts`), kpiCard("Read-Write Mounts", String(sm.readWriteMounts ?? 0), "Writable container volumeMounts")], ["Namespace", "Mounts", "Read-Only", "Read-Write", "RO %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.mounts)),
      cellPill(r.readOnly, "ok"),
      cellMono(String(r.readWrite)),
      el("span", { class: "pill pill-info", text: `${r.readOnlyPct}%` }),
    ], "No container volumeMounts found.");
  });
}

function openIngressTlsHostsCoverageModal() {
  openLiveAuditModal("Ingress Host HTTPS TLS Encryption Coverage", "Cross-referencing every Ingress rule host against spec.tls[].hosts…", "/v1/live/network/ingress-tls-hosts-coverage", "ingress-tls-hosts-coverage", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.hosts || [];
    renderAuditKpiTable(slot, [kpiCard("HTTPS TLS Coverage", `${sm.tlsCoveragePct ?? 100}%`, `${sm.tlsEncryptedHosts ?? 0} / ${sm.hostsTotal ?? 0} hosts encrypted`), kpiCard("Cleartext HTTP Hosts", String(sm.cleartextHostsCount ?? 0), sm.cleartextHostsCount ? "Unencrypted Ingress host detected!" : "Zero cleartext HTTP-only hosts")], ["Namespace", "Ingress", "Host", "TLS"], rows, (h) => [
      cellMono(h.namespace),
      cellMono(h.ingress),
      cellMono(h.host, true),
      el("span", { class: `pill ${h.tlsEncrypted ? "pill-ok" : "pill-danger"}`, text: h.tlsEncrypted ? "HTTPS" : "HTTP" }),
    ], "No Ingress hosts found.");
  });
}

function openPromGoGcPauseWatchModal() {
  openLiveAuditModal("Platform Go Services 5m GC Pause & Heap Profiler", "Querying go_gc_duration_seconds_sum & go_memstats_heap_inuse_bytes…", "/v1/live/observability/prom-go-gc-pause-watch", "prom-go-gc-pause-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Total Go Heap In-Use", `${sm.totalHeapInuseMiB ?? 0} MiB`, `${sm.goJobsMonitored ?? 0} Go services monitored`), kpiCard("Peak GC Pause Rate", `${sm.maxGcPauseMsPerSec ?? 0} ms/s`, sm.healthy ? "Smooth Go garbage collection" : "Elevated GC pause pressure!")], ["Go Service Job", "Heap In-Use (MiB)", "GC Pause (ms/s)"], rows, (j) => [
      cellMono(j.job, true),
      el("span", { class: "mono", text: `${j.heapInuseMiB} MiB` }),
      el("span", { class: `pill ${j.gcPauseMsPerSec >= 20 ? "pill-warn" : "pill-ok"}`, text: `${j.gcPauseMsPerSec} ms/s` }),
    ], "No Go runtime GC telemetry reported.");
  });
}

function openHostCpuLoadPerCoreRatioModal() {
  openLiveAuditModal("Bare-Metal Linux Load Average vs Logical Core Ratio", "Querying node_load1/5/15 normalized by logical CPU core count…", "/v1/live/host/cpu-load-per-core-ratio", "host-cpu-load-per-core-ratio", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.windows || [];
    renderAuditKpiTable(slot, [kpiCard("Load 1m / 5m / 15m", `${sm.load1 ?? 0} / ${sm.load5 ?? 0} / ${sm.load15 ?? 0}`, `${sm.logicalCores ?? 1} logical CPU cores`), kpiCard("5m Per-Core Saturation", `${sm.load5PerCoreRatio ?? 0}x`, sm.healthy ? "Healthy CPU headroom (<1.0x)" : "Host CPU oversubscribed (≥1.0x)!")], ["Load Window", "Raw Load Avg", "Per-Core Ratio"], rows, (w) => [
      el("strong", { text: w.window }),
      cellMono(String(w.load)),
      el("span", { class: `pill ${w.perCoreRatio >= 1.0 ? "pill-warn" : "pill-ok"}`, text: `${w.perCoreRatio}x` }),
    ], "No host load telemetry reported.");
  });
}

function openPlatformSeal600McpModal() {
  openLiveAuditModal("600-Live-MCP / 790-OpenAPI / 443-Hub Executive Seal", "Generating tamper-evident SHA-256 executive attestation across 6 live backends…", "/v1/live/platform/seal-600-mcp", "seal-600-mcp", (slot, res) => {
    const bl = res.backendsLive || {};
    const liveCnt = Object.values(bl).filter(Boolean).length;
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Live API & MCP Surface", `${res.openapiPaths ?? 0} API / ${res.liveMcpTools ?? 0} MCP`, `${res.diagnosticsHubAudits ?? 0}-Audit Diagnostics Hub`),
      kpiCard("600-MCP SHA-256 Seal", String(res.sha256 || "").slice(0, 16), `${liveCnt}/${Object.keys(bl).length} live backends verified`),
    ));
    slot.appendChild(buildTable(["Live Backend", "Status"], Object.entries(bl).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "Live" : "Offline" }),
    ])));
  });
}

function openPodLivenessReadinessMatrixModal() {
  openLiveAuditModal("Per-Namespace Container Health Probes Matrix", "Auditing Running container liveness, readiness & startup probe coverage…", "/v1/live/workloads/pod-liveness-readiness-matrix", "pod-liveness-readiness-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Liveness / Readiness", `${sm.livenessPct ?? 0}% / ${sm.readinessPct ?? 0}%`, `${sm.containersScanned ?? 0} Running containers`), kpiCard("Startup Probes", `${sm.startupPct ?? 0}%`, "Slow-boot protection for JVM/DB workloads")], ["Namespace", "Containers", "Liveness", "Readiness", "Startup", "Ready %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellMono(String(r.liveness)),
      cellPill(r.readiness, "ok"),
      cellMono(String(r.startup)),
      el("span", { class: "pill pill-info", text: `${r.readinessPct}%` }),
    ], "No Running containers found.");
  });
}

function openPodAllowPrivEscMatrixModal() {
  openLiveAuditModal("Per-Namespace CIS 5.2.5 allowPrivilegeEscalation Matrix", "Auditing Running containers enforcing allowPrivilegeEscalation=false per NS…", "/v1/live/security/pod-allow-priv-esc-matrix", "pod-allow-priv-esc-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Enforced (false)", `${sm.enforcedPct ?? 0}%`, `${sm.blockedFalseCount ?? 0} / ${sm.containersScanned ?? 0} Running containers`), kpiCard("Unset or True", String(sm.unsetOrTrueCount ?? 0), "Containers missing explicit allowPrivilegeEscalation: false")], ["Namespace", "Containers", "Blocked (false)", "Unset/True", "Enforced %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.blockedFalse, "ok"),
      el("span", { class: `pill ${r.unsetOrTrue ? "pill-warn" : "pill-muted"}`, text: String(r.unsetOrTrue) }),
      el("span", { class: "mono", text: `${r.enforcedPct}%` }),
    ], "No Running containers found.");
  });
}

function openPvcStorageclassDistributionModal() {
  openLiveAuditModal("PVC Count & Claimed GiB by StorageClass", "Aggregating PersistentVolumeClaim count & claimed capacity per StorageClass…", "/v1/live/storage/pvc-storageclass-distribution", "pvc-storageclass-distribution", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.classes || [];
    renderAuditKpiTable(slot, [kpiCard("Total Claimed Storage", `${sm.totalClaimedGiB ?? 0} GiB`, `${sm.pvcsTotal ?? 0} PVCs across ${sm.storageClassesActive ?? 0} classes`), kpiCard("Dominant StorageClass", String(sm.dominantClass ?? "—"), "Primary cluster persistent storage tier")], ["StorageClass", "PVCs", "Claimed GiB", "Capacity Share %"], rows, (c) => [
      cellMono(c.storageClass, true),
      cellMono(String(c.pvcs)),
      el("span", { class: "mono", text: `${c.claimedGiB} GiB` }),
      el("span", { class: "pill pill-info", text: `${c.capacitySharePct}%` }),
    ], "No PersistentVolumeClaims found.");
  });
}

function openPromProcessFdsAndMemModal() {
  openLiveAuditModal("Platform Processes Open FDs % & Resident Memory", "Querying process_open_fds, process_max_fds & process_resident_memory_bytes…", "/v1/live/observability/prom-process-fds-and-mem", "prom-process-fds-and-mem", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Total Tracked RSS", `${sm.totalRssMiB ?? 0} MiB`, `${sm.jobsMonitored ?? 0} platform service jobs`), kpiCard("Peak FD Saturation", `${sm.peakFdUsedPct ?? 0}%`, sm.healthy ? "Abundant file descriptor headroom" : "High FD saturation risk!")], ["Service Job", "Open FDs", "FD Used %", "Resident Mem (MiB)"], rows, (j) => [
      cellMono(j.job, true),
      cellMono(String(j.openFds)),
      el("span", { class: `pill ${j.fdUsedPct >= 50 ? "pill-warn" : "pill-ok"}`, text: `${j.fdUsedPct}%` }),
      el("span", { class: "mono", text: `${j.rssMiB} MiB` }),
    ], "No process FD/RSS metrics reported.");
  });
}

function openPodResourceRatioOvercommitModal() {
  openLiveAuditModal("Per-Namespace CPU & Memory Burst Overcommit Ratios", "Calculating limits/requests burst ratios across Running containers by NS…", "/v1/live/workloads/pod-resource-ratio-overcommit", "pod-resource-ratio-overcommit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Cluster CPU / RAM Burst", `${sm.clusterCpuBurstRatio ?? 0}x / ${sm.clusterMemBurstRatio ?? 0}x`, `${sm.namespacesActive ?? 0} active namespaces`), kpiCard("Total Requested Pool", `${sm.totalCpuReqCores ?? 0}c / ${sm.totalMemReqGiB ?? 0} GiB`, "Sum of Running container CPU & RAM requests")], ["Namespace", "CPU Req", "CPU Lim", "CPU Burst", "RAM Req", "RAM Lim", "RAM Burst"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { class: "mono", text: `${r.cpuReqCores}c` }),
      el("span", { class: "mono", text: `${r.cpuLimCores}c` }),
      el("span", { class: `pill ${r.cpuBurstRatio >= 10 ? "pill-warn" : "pill-info"}`, text: `${r.cpuBurstRatio}x` }),
      el("span", { class: "mono", text: `${r.memReqGiB}G` }),
      el("span", { class: "mono", text: `${r.memLimGiB}G` }),
      el("span", { class: `pill ${r.memBurstRatio >= 4 ? "pill-warn" : "pill-ok"}`, text: `${r.memBurstRatio}x` }),
    ], "No Running container resource specs found.");
  });
}

function openPodRunasNonrootMatrixModal() {
  openLiveAuditModal("Per-Namespace CIS 5.2.6 runAsNonRoot Matrix", "Auditing Running containers enforcing runAsNonRoot=true per namespace…", "/v1/live/security/pod-runas-nonroot-matrix", "pod-runas-nonroot-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("runAsNonRoot Enforced", `${sm.enforcedPct ?? 0}%`, `${sm.enforcedTrueCount ?? 0} / ${sm.containersScanned ?? 0} Running containers`), kpiCard("Unset or False", String(sm.unsetOrFalseCount ?? 0), "Containers missing explicit runAsNonRoot: true")], ["Namespace", "Containers", "Enforced (true)", "Unset/False", "Enforced %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.enforcedTrue, "ok"),
      el("span", { class: `pill ${r.unsetOrFalse ? "pill-warn" : "pill-muted"}`, text: String(r.unsetOrFalse) }),
      el("span", { class: "mono", text: `${r.enforcedPct}%` }),
    ], "No Running containers found.");
  });
}

function openIngressTlsSecretRefsAuditModal() {
  openLiveAuditModal("Ingress TLS Termination Modes (Secret vs ACME)", "Auditing explicit spec.tls[].secretName vs Traefik ACME certResolver…", "/v1/live/network/ingress-tls-secret-refs-audit", "ingress-tls-secret-refs-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.ingresses || [];
    renderAuditKpiTable(slot, [kpiCard("TLS Configured", `${sm.tlsConfiguredPct ?? 100}%`, `${sm.k8sSecretTlsCount ?? 0} Secret · ${sm.acmeManagedTlsCount ?? 0} ACME`), kpiCard("No TLS Configured", String(sm.noTlsCount ?? 0), `${sm.ingressesTotal ?? 0} total Ingresses audited`)], ["Namespace", "Ingress", "TLS Mode", "Secret Name(s)", "Hosts"], rows, (i) => [
      cellMono(i.namespace),
      cellMono(i.ingress, true),
      el("span", { class: `pill ${i.tlsMode === "None" ? "pill-danger" : "pill-ok"}`, text: i.tlsMode }),
      el("span", { class: "mono", style: "font-size:11px", text: i.secretNames }),
      cellMono(String(i.hostsCount)),
    ], "No Ingresses found.");
  });
}

function openPromTargetsScrapePoolSizesModal() {
  openLiveAuditModal("Prometheus Service-Discovery Target Pool Sizes", "Querying prometheus_sd_discovered_targets across all scrape pools…", "/v1/live/observability/prom-targets-scrape-pool-sizes", "prom-targets-scrape-pool-sizes", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pools || [];
    renderAuditKpiTable(slot, [kpiCard("Discovered Targets", String(sm.totalDiscoveredTargets ?? 0), `across ${sm.scrapePoolsCount ?? 0} SD scrape pools`), kpiCard("Largest SD Pool", String(sm.largestPool ?? "—"), "Highest service-discovery target pool")], ["Scrape Pool", "SD Type", "Discovered Targets"], rows, (p) => [
      cellMono(p.pool, true),
      cellMono(p.sdType),
      cellPill(p.discoveredTargets),
    ], "No Prometheus service-discovery pool metrics reported.");
  });
}

function openHostNetworkInterfaceSpeedAndMtuModal() {
  openLiveAuditModal("Bare-Metal Physical NIC Link Speed (Gbps) & MTU", "Querying node_network_speed_bytes, node_network_mtu_bytes & node_network_up…", "/v1/live/host/network-interface-speed-and-mtu", "host-network-interface-speed-and-mtu", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.interfaces || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Negotiated Speed", `${sm.maxLinkSpeedGbps ?? 0} Gbps`, `${sm.linksUp ?? 0} / ${sm.physicalNics ?? 0} physical NICs UP`), kpiCard("Physical L1/L2 Health", sm.healthy ? "Link Active" : "No Active Link", "Bare-metal Ethernet carrier & MTU check")], ["Interface", "Carrier", "Speed (Gbps)", "MTU (bytes)"], rows, (i) => [
      cellMono(i.device, true),
      el("span", { class: `pill ${i.linkUp ? "pill-ok" : "pill-muted"}`, text: i.linkUp ? "UP" : "DOWN" }),
      el("span", { class: "mono", text: i.speedGbps ? `${i.speedGbps} Gbps` : "—" }),
      cellMono(String(i.mtuBytes)),
    ], "No physical NIC speed/MTU telemetry reported.");
  });
}

function openPlatformSeal800Modal() {
  openLiveAuditModal("800-OpenAPI / 610-Live-MCP / 453-Hub Historic Seal", "Generating tamper-evident SHA-256 executive attestation across 6 live backends…", "/v1/live/platform/seal-800", "seal-800", (slot, res) => {
    const bl = res.backendsLive || {};
    const liveCnt = Object.values(bl).filter(Boolean).length;
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Enterprise Live Surface", `${res.openapiPaths ?? 0} API / ${res.liveMcpTools ?? 0} MCP`, `${res.diagnosticsHubAudits ?? 0}-Audit Diagnostics Hub`),
      kpiCard("800-API SHA-256 Seal", String(res.sha256 || "").slice(0, 16), `${liveCnt}/${Object.keys(bl).length} live backends verified`),
    ));
    slot.appendChild(buildTable(["Live Backend", "Status"], Object.entries(bl).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "Live" : "Offline" }),
    ])));
  });
}

function openPodQosClassMatrixModal() {
  openLiveAuditModal("Per-Namespace Kubernetes QoS Class Matrix", "Classifying Running pods into Guaranteed, Burstable & BestEffort per namespace…", "/v1/live/workloads/pod-qos-class-matrix", "pod-qos-class-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("OOM-Protected QoS", `${sm.oomProtectedPct ?? 100}%`, `${sm.guaranteedPods ?? 0} Guaranteed · ${sm.burstablePods ?? 0} Burstable`), kpiCard("BestEffort Pods", String(sm.bestEffortPods ?? 0), `${sm.runningPodsScanned ?? 0} Running pods scanned`)], ["Namespace", "Pods", "Guaranteed", "Burstable", "BestEffort", "Protected %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      cellPill(r.guaranteed, "ok"),
      cellPill(r.burstable),
      el("span", { class: `pill ${r.bestEffort ? "pill-warn" : "pill-muted"}`, text: String(r.bestEffort) }),
      el("span", { class: "mono", text: `${r.protectedPct}%` }),
    ], "No Running pods found.");
  });
}

function openPodSeccompProfileMatrixModal() {
  openLiveAuditModal("Per-Namespace CIS 5.7.2 Seccomp Profile Matrix", "Auditing Running container Seccomp profile (RuntimeDefault/Localhost) per NS…", "/v1/live/security/pod-seccomp-profile-matrix", "pod-seccomp-profile-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Seccomp Hardened", `${sm.hardenedPct ?? 100}%`, `${sm.runtimeDefaultCount ?? 0} RuntimeDefault · ${sm.localhostCount ?? 0} Localhost`), kpiCard("Unconfined / Unset", String(sm.unconfinedOrUnsetCount ?? 0), `${sm.containersScanned ?? 0} Running containers scanned`)], ["Namespace", "Containers", "RuntimeDef", "Localhost", "Unconf", "Unset", "Hardened %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.runtimeDefault, "ok"),
      cellMono(String(r.localhost)),
      el("span", { class: `pill ${r.unconfined ? "pill-danger" : "pill-muted"}`, text: String(r.unconfined) }),
      el("span", { class: `pill ${r.unset ? "pill-warn" : "pill-muted"}`, text: String(r.unset) }),
      el("span", { class: "mono", text: `${r.hardenedPct}%` }),
    ], "No Running containers found.");
  });
}

function openNamespaceDiskIoShareModal() {
  openLiveAuditModal("FinOps Per-Namespace Live Container Disk I/O Share", "Querying 5m container_fs_reads_bytes_total + writes_bytes_total by namespace…", "/v1/live/finops/namespace-disk-io-share", "namespace-disk-io-share", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Total Container Disk I/O", `${sm.totalDiskIoMiBs ?? 0} MiB/s`, `${sm.namespacesActive ?? 0} active namespaces`), kpiCard("Top I/O Namespace", String(sm.topNamespace ?? "—"), `${sm.topSharePct ?? 0}% of cluster container I/O`)], ["Namespace", "5m Disk I/O (MiB/s)", "Cluster Share %"], rows, (n) => [
      cellMono(n.namespace, true),
      el("span", { class: "mono", text: `${n.ioMiBs} MiB/s` }),
      el("span", { class: `pill ${n.sharePct >= 50 ? "pill-warn" : "pill-info"}`, text: `${n.sharePct}%` }),
    ], "No container disk I/O telemetry reported.");
  });
}

function openHostMemoryVmstatPageFaultsModal() {
  openLiveAuditModal("Bare-Metal Linux 5m vmstat Page Faults & Paging", "Querying node_vmstat_pgfault, pgmajfault, pgpgin & pgpgout 5m rates…", "/v1/live/host/memory-vmstat-page-faults", "host-memory-vmstat-page-faults", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.signals || [];
    renderAuditKpiTable(slot, [kpiCard("Page Faults / Major", `${sm.pageFaultsPerSec ?? 0} / ${sm.majorFaultsPerSec ?? 0} /s`, sm.healthy ? "Smooth kernel memory paging" : "High major page faults (thrash)!"), kpiCard("Page-Ins / Page-Outs", `${sm.pageInsPerSec ?? 0} / ${sm.pageOutsPerSec ?? 0} KB/s`, "5m live block paging throughput")], ["Kernel VMStat Signal", "5m Live Rate", "Health"], rows, (s) => [
      el("strong", { text: s.signal }),
      cellMono(String(s.rate5m)),
      el("span", { class: `pill ${s.healthy ? "pill-ok" : "pill-warn"}`, text: s.healthy ? "OK" : "WATCH" }),
    ], "No kernel vmstat paging telemetry reported.");
  });
}

function openPodEnvFromInventoryModal() {
  openLiveAuditModal("Zero-Secret envFrom Bulk Injection Inventory", "Listing Running container envFrom ConfigMap & Secret references (zero values read)…", "/v1/live/workloads/pod-env-from-inventory", "pod-env-from-inventory", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.refs || [];
    renderAuditKpiTable(slot, [kpiCard("Total envFrom Bindings", String(sm.totalEnvFromRefs ?? 0), `across ${sm.uniqueNamespaces ?? 0} namespaces`), kpiCard("SecretRef / ConfigMapRef", `${sm.secretRefCount ?? 0} / ${sm.configMapRefCount ?? 0}`, "Bulk envFrom volume bindings")], ["Namespace", "Pod", "Container", "Kind", "Object Name", "Optional"], rows, (r) => [
      cellMono(r.namespace),
      cellMono(r.pod, true),
      cellMono(r.container),
      el("span", { class: `pill ${r.kind === "Secret" ? "pill-warn" : "pill-info"}`, text: r.kind }),
      cellMono(r.refName),
      cellMono(r.optional ? "Yes" : "No"),
    ], "No envFrom bindings found on Running pods.");
  });
}

function openPodHostpathPathsBreakdownModal() {
  openLiveAuditModal("Exact Node hostPath Directory Mounts Breakdown", "Aggregating every unique hostPath node directory mounted by Running pods…", "/v1/live/security/pod-hostpath-paths-breakdown", "pod-hostpath-paths-breakdown", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.paths || [];
    renderAuditKpiTable(slot, [kpiCard("App hostPath Mounts", String(sm.appHostPathMounts ?? 0), sm.zeroAppHostPaths ? "Zero app hostPath escapes" : "Review app hostPath mounts!"), kpiCard("Distinct Node Paths", String(sm.distinctHostPaths ?? 0), `${sm.totalHostPathMounts ?? 0} total system+app mounts`)], ["Node Host Path", "Scope", "Type", "Mounts", "Namespaces"], rows, (p) => [
      cellMono(p.hostPath, true),
      el("span", { class: `pill ${p.scope === "app" ? "pill-danger" : "pill-info"}`, text: p.scope }),
      cellMono(p.type),
      cellMono(String(p.mounts)),
      el("span", { class: "mono", style: "font-size:11px", text: p.namespaces }),
    ], "Zero hostPath volumes mounted across Running pods.", "ok");
  });
}

function openServiceSessionAffinityAuditModal() {
  openLiveAuditModal("Service sessionAffinity (ClientIP vs Stateless) Audit", "Inspecting Services for ClientIP session stickiness & timeout seconds…", "/v1/live/network/service-session-affinity-audit", "service-session-affinity-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.stickyServices || [];
    renderAuditKpiTable(slot, [kpiCard("Stateless Load-Balanced", `${sm.statelessPct ?? 100}%`, `${sm.statelessNoneCount ?? 0} / ${sm.servicesScanned ?? 0} Services`), kpiCard("ClientIP Sticky Services", String(sm.clientIpStickyCount ?? 0), "Sticky sessions can skew pod load during rollouts")], ["Namespace", "Service", "Type", "Affinity", "Timeout (s)"], rows, (s) => [
      cellMono(s.namespace),
      cellMono(s.service, true),
      cellMono(s.type),
      cellPill(s.sessionAffinity, "warn"),
      el("span", { class: "mono", text: `${s.timeoutSeconds}s` }),
    ], "100% of Services use stateless None sessionAffinity for even pod balancing.", "ok");
  });
}

function openPromTsdbRetentionWatchModal() {
  openLiveAuditModal("Prometheus TSDB Live Retention Span & Storage Watch", "Querying prometheus_tsdb_lowest_timestamp, head_max_time & blocks size…", "/v1/live/observability/prom-tsdb-retention-watch", "prom-tsdb-retention-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Live Retention Span", `${sm.retentionSpanDays ?? 0} days`, `${sm.blocksLoaded ?? 0} TSDB blocks retained`), kpiCard("TSDB Block Storage", `${sm.storageBlocksGiB ?? 0} GiB`, sm.healthy ? "Healthy TSDB retention budget" : "TSDB approaching disk budget!")], ["TSDB Retention Signal", "Live Value", "Health"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(m.value),
      el("span", { class: `pill ${m.healthy ? "pill-ok" : "pill-warn"}`, text: m.healthy ? "OK" : "WATCH" }),
    ], "No Prometheus TSDB retention metrics reported.");
  });
}

function openHostCpuPerCoreBalanceModal() {
  openLiveAuditModal("Bare-Metal Per-CPU-Core 5m Utilization & Hot-Core Skew", "Querying per-logical-core 5m CPU busy % across all host CPU threads…", "/v1/live/host/cpu-per-core-balance", "host-cpu-per-core-balance", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.cores || [];
    renderAuditKpiTable(slot, [kpiCard("Avg / Hottest Core", `${sm.avgBusyPct ?? 0}% / ${sm.hottestCorePct ?? 0}%`, `${sm.coresSampled ?? 0} logical cores`), kpiCard("Core Imbalance Skew", `${sm.coreSkewPct ?? 0}%`, sm.healthy ? "Balanced multi-core scheduling" : "Hot-core bottleneck detected!")], ["CPU Thread", "5m Busy %"], rows, (c) => [
      cellMono(c.cpu, true),
      el("span", { class: `pill ${c.busyPct >= 85 ? "pill-danger" : c.busyPct >= 65 ? "pill-warn" : "pill-ok"}`, text: `${c.busyPct}%` }),
    ], "No per-core CPU telemetry reported.");
  });
}

function openDeploymentRevisionHistoryAuditModal() {
  openLiveAuditModal("Deployment revisionHistoryLimit Hygiene Audit", "Auditing Deployment revisionHistoryLimit (<=5 vs default 10) across namespaces…", "/v1/live/workloads/deployment-revision-history-audit", "deployment-revision-history-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.deployments || [];
    renderAuditKpiTable(slot, [kpiCard("Trimmed History (≤5)", `${sm.hygienePct ?? 100}%`, `${sm.trimmedLe5Count ?? 0} / ${sm.deploymentsTotal ?? 0} Deployments`), kpiCard("Excessive (>5)", String(sm.excessiveGt5Count ?? 0), "Deployments keeping >5 old ReplicaSets in etcd")], ["Namespace", "Deployment", "History Limit", "Explicit", "Status"], rows, (d) => [
      cellMono(d.namespace),
      cellMono(d.deployment, true),
      cellMono(String(d.revisionHistoryLimit)),
      cellMono(d.explicit ? "Yes" : "Default(10)"),
      el("span", { class: `pill ${d.trimmed ? "pill-ok" : "pill-warn"}`, text: d.trimmed ? "Trimmed" : "High" }),
    ], "No Deployments found.");
  });
}

function openPodImageDigestPinnedMatrixModal() {
  openLiveAuditModal("Per-Namespace Immutable @sha256: Image Digest Matrix", "Auditing Running container supply-chain @sha256: digest pinning per NS…", "/v1/live/security/pod-image-digest-pinned-matrix", "pod-image-digest-pinned-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Digest-Pinned Coverage", `${sm.pinnedPct ?? 0}%`, `${sm.digestPinnedCount ?? 0} / ${sm.containersScanned ?? 0} Running containers`), kpiCard("Mutable Tag-Only", String(sm.tagOnlyCount ?? 0), "Containers referencing mutable image tags")], ["Namespace", "Containers", "@sha256 Pinned", "Tag-Only", "Pinned %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.digestPinned, "ok"),
      el("span", { class: `pill ${r.tagOnly ? "pill-warn" : "pill-muted"}`, text: String(r.tagOnly) }),
      el("span", { class: "mono", text: `${r.pinnedPct}%` }),
    ], "No Running containers found.");
  });
}

function openLonghornVolumeSizeAndActualModal() {
  openLiveAuditModal("Longhorn Allocated vs Thin-Provisioned Actual GiB", "Querying longhorn_volume_capacity_bytes vs longhorn_volume_actual_size_bytes…", "/v1/live/storage/longhorn-volume-size-and-actual", "longhorn-volume-size-and-actual", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.volumes || [];
    renderAuditKpiTable(slot, [kpiCard("Allocated / Actual GiB", `${sm.allocatedGiB ?? 0} / ${sm.actualUsedGiB ?? 0} GiB`, `${sm.volumesTotal ?? 0} Longhorn volumes`), kpiCard("Thin-Provision Savings", `${sm.thinProvisionSavingsPct ?? 0}%`, "Physical disk space saved via thin provisioning")], ["Namespace", "PVC", "Allocated", "Actual Used", "Fill %"], rows, (v) => [
      cellMono(v.namespace),
      el("strong", { class: "mono", style: "font-size:11px", text: v.pvc }),
      el("span", { class: "mono", text: `${v.capacityGiB} GiB` }),
      el("span", { class: "mono", text: `${v.actualGiB} GiB` }),
      el("span", { class: `pill ${v.thinUsedPct >= 80 ? "pill-warn" : "pill-info"}`, text: `${v.thinUsedPct}%` }),
    ], "No Longhorn volume metrics reported.");
  });
}

function openPromWalSizeAndSamplesModal() {
  openLiveAuditModal("Prometheus TSDB Head Ingestion Rate & Symbol Table", "Querying 5m head samples appended/s, chunks created/s & symbol table MiB…", "/v1/live/observability/prom-wal-size-and-samples", "prom-wal-size-and-samples", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Ingestion Rate (5m)", `${sm.samplesPerSec5m ?? 0} samples/s`, `${sm.chunksCreatedPerSec5m ?? 0} chunks/s created`), kpiCard("Symbol Table RAM", `${sm.symbolTableMiB ?? 0} MiB`, sm.healthy ? "Clean TSDB ingestion velocity" : "Heavy ingestion load!")], ["TSDB Head Metric", "Live Value", "Health"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(m.value),
      el("span", { class: `pill ${m.healthy ? "pill-ok" : "pill-warn"}`, text: m.healthy ? "OK" : "WATCH" }),
    ], "No Prometheus TSDB head metrics reported.");
  });
}

function openHostDiskIopsReadWriteTopModal() {
  openLiveAuditModal("Bare-Metal Block Device Live 5m Read/Write IOPS", "Querying 5m node_disk_reads_completed_total & writes_completed_total…", "/v1/live/host/disk-iops-read-write-top", "host-disk-iops-read-write-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.devices || [];
    renderAuditKpiTable(slot, [kpiCard("Total Read / Write IOPS", `${sm.totalReadIops ?? 0} / ${sm.totalWriteIops ?? 0}`, `${sm.devicesMonitored ?? 0} block/RAID devices`), kpiCard("Busiest IOPS Device", String(sm.busiestDevice ?? "—"), "5m live completed block I/O operations/sec")], ["Block Device", "Read IOPS", "Write IOPS", "Total IOPS"], rows, (d) => [
      cellMono(d.device, true),
      cellMono(String(d.readIops)),
      cellMono(String(d.writeIops)),
      el("span", { class: `pill ${d.totalIops >= 5000 ? "pill-warn" : "pill-info"}`, text: `${d.totalIops} IOPS` }),
    ], "No block device IOPS metrics reported.");
  });
}

function openPodNodeAffinityAuditModal() {
  openLiveAuditModal("Pod Scheduling Constraints (nodeSelector/Affinity)", "Auditing Running pod nodeSelector, nodeAffinity & custom tolerations by NS…", "/v1/live/workloads/pod-node-affinity-audit", "pod-node-affinity-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("nodeSelector / Affinity", `${sm.withNodeSelector ?? 0} / ${sm.withNodeAffinity ?? 0}`, `${sm.runningPodsScanned ?? 0} Running pods scanned`), kpiCard("Custom Tolerations", String(sm.withCustomTolerations ?? 0), "Pods tolerating non-default node taints")], ["Namespace", "Pods", "nodeSelector", "nodeAffinity", "Custom Tols"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      cellPill(r.nodeSelector),
      cellMono(String(r.nodeAffinity)),
      cellMono(String(r.customTolerations)),
    ], "No Running pods found.");
  });
}

function openPodReadonlyRootfsMatrixModal() {
  openLiveAuditModal("Per-Namespace CIS readOnlyRootFilesystem Matrix", "Auditing Running containers enforcing readOnlyRootFilesystem=true per NS…", "/v1/live/security/pod-readonly-rootfs-matrix", "pod-readonly-rootfs-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Immutable RootFS", `${sm.readOnlyPct ?? 100}%`, `${sm.readOnlyRootFsCount ?? 0} / ${sm.containersScanned ?? 0} Running containers`), kpiCard("Writable RootFS", String(sm.writableRootFsCount ?? 0), "Containers with writable root filesystem")], ["Namespace", "Containers", "Read-Only", "Writable", "RO RootFS %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.readOnlyRootFs, "ok"),
      el("span", { class: `pill ${r.writableRootFs ? "pill-warn" : "pill-muted"}`, text: String(r.writableRootFs) }),
      el("span", { class: "mono", text: `${r.readOnlyPct}%` }),
    ], "No Running containers found.");
  });
}

function openIngressClassDistributionModal() {
  openLiveAuditModal("IngressClass Distribution & Legacy Annotation Audit", "Auditing spec.ingressClassName vs legacy annotations across all Ingresses…", "/v1/live/network/ingress-class-distribution", "ingress-class-distribution", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.classes || [];
    renderAuditKpiTable(slot, [kpiCard("Explicit ingressClassName", `${sm.explicitPct ?? 100}%`, `${sm.explicitClassNameCount ?? 0} / ${sm.ingressesTotal ?? 0} Ingresses`), kpiCard("Legacy Annotation", String(sm.legacyAnnotationCount ?? 0), "Migrate legacy kubernetes.io/ingress.class annotations")], ["IngressClass", "Ingresses", "Share %"], rows, (c) => [
      cellMono(c.ingressClass, true),
      cellMono(String(c.ingresses)),
      el("span", { class: "pill pill-info", text: `${c.sharePct}%` }),
    ], "No Ingresses found.");
  });
}

function openPromTargetsScrapeTimeoutHeadroomModal() {
  openLiveAuditModal("Prometheus Scrape Jitter Ratio & Timeout Headroom", "Comparing avg vs max scrape_duration_seconds per scrape job…", "/v1/live/observability/prom-targets-scrape-timeout-headroom", "prom-targets-scrape-timeout-headroom", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Scrape Latency", `${sm.peakScrapeMs ?? 0} ms`, `${sm.jobsProfiled ?? 0} jobs profiled`), kpiCard("Slowest Exporter Job", String(sm.slowestJob ?? "—"), sm.healthy ? "Ample scrape timeout headroom" : "Exporter approaching scrape timeout!")], ["Scrape Job", "Avg (ms)", "Max (ms)", "Jitter (Max/Avg)"], rows, (j) => [
      cellMono(j.job, true),
      el("span", { class: "mono", text: `${j.avgMs} ms` }),
      el("span", { class: `pill ${j.maxMs >= 2000 ? "pill-warn" : "pill-ok"}`, text: `${j.maxMs} ms` }),
      el("span", { class: "mono", text: `${j.jitterRatio}x` }),
    ], "No scrape latency jitter telemetry reported.");
  });
}

function openHostMemoryDirtyWritebackWatchModal() {
  openLiveAuditModal("Bare-Metal Linux Dirty Pages, Writeback & Mlocked MiB", "Querying node_memory Dirty, Writeback, Mapped, Unevictable & Mlocked…", "/v1/live/host/memory-dirty-writeback-watch", "host-memory-dirty-writeback-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.buckets || [];
    renderAuditKpiTable(slot, [kpiCard("Dirty / Writeback", `${sm.dirtyMiB ?? 0} / ${sm.writebackMiB ?? 0} MiB`, sm.healthy ? "Clean async page flushing" : "Heavy writeback backlog!"), kpiCard("Mapped / Mlocked", `${sm.mappedMiB ?? 0} / ${sm.mlockedMiB ?? 0} MiB`, "Memory-mapped files & pinned RAM")], ["Kernel Writeback Metric", "Live Size (MiB)", "Health"], rows, (b) => [
      el("strong", { text: b.metric }),
      el("span", { class: "mono", text: `${b.mib} MiB` }),
      el("span", { class: `pill ${b.healthy ? "pill-ok" : "pill-warn"}`, text: b.healthy ? "OK" : "WATCH" }),
    ], "No kernel writeback metrics reported.");
  });
}

function openPodContainerPortsInventoryModal() {
  openLiveAuditModal("Cluster-Wide Running Container Declared Ports", "Aggregating declared containerPort numbers & protocols across Running pods…", "/v1/live/workloads/pod-container-ports-inventory", "pod-container-ports-inventory", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.ports || [];
    renderAuditKpiTable(slot, [kpiCard("Unprivileged Ports (≥1024)", `${sm.unprivilegedPortPct ?? 100}%`, `${sm.declaredPortsTotal ?? 0} total ports (${sm.distinctPortsCount ?? 0} distinct)`), kpiCard("Privileged Ports (<1024)", String(sm.privilegedPortsLt1024 ?? 0), "Lower-port listeners requiring NET_BIND_SERVICE")], ["Port", "Proto", "Containers", "Tier", "Namespaces"], rows, (p) => [
      cellMono(String(p.port), true),
      cellMono(p.protocol),
      cellMono(String(p.containers)),
      el("span", { class: `pill ${p.privilegedPort ? "pill-warn" : "pill-ok"}`, text: p.privilegedPort ? "<1024" : "Unpriv" }),
      el("span", { class: "mono", style: "font-size:11px", text: p.namespaces }),
    ], "No declared containerPorts found.");
  });
}

function openPodAutomountTokenMatrixModal() {
  openLiveAuditModal("Per-Namespace CIS 5.1.6 Automount Token Matrix", "Auditing Running pods setting automountServiceAccountToken=false per NS…", "/v1/live/security/pod-automount-token-matrix", "pod-automount-token-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Automount Disabled", `${sm.hardenedPct ?? 0}%`, `${sm.automountDisabledPods ?? 0} / ${sm.runningPodsScanned ?? 0} Running pods`), kpiCard("Token Mounted / Default", String(sm.automountEnabledOrDefault ?? 0), "Pods receiving Kubernetes API JWT tokens")], ["Namespace", "Pods", "Disabled (false)", "Default/True", "Hardened %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      cellPill(r.automountFalse, "ok"),
      el("span", { class: `pill ${r.automountDefaultOrTrue ? "pill-warn" : "pill-muted"}`, text: String(r.automountDefaultOrTrue) }),
      el("span", { class: "mono", text: `${r.hardenedPct}%` }),
    ], "No Running pods found.");
  });
}

function openPvcVolumeBindingModesModal() {
  openLiveAuditModal("StorageClass Binding Modes & Online Expansion", "Auditing StorageClass volumeBindingMode & allowVolumeExpansion readiness…", "/v1/live/storage/pvc-volume-binding-modes", "pvc-volume-binding-modes", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.storageClasses || [];
    renderAuditKpiTable(slot, [kpiCard("Expandable Classes", `${sm.expandablePct ?? 100}%`, `${sm.expandableCount ?? 0} / ${sm.storageClassesTotal ?? 0} StorageClasses`), kpiCard("WaitForFirstConsumer", String(sm.waitForFirstConsumerCount ?? 0), "Topology-aware delayed binding classes")], ["StorageClass", "Provisioner", "Binding Mode", "Reclaim", "Expand"], rows, (s) => [
      cellMono(s.storageClass, true),
      el("span", { class: "mono", style: "font-size:11px", text: s.provisioner }),
      cellPill(s.bindingMode),
      cellMono(s.reclaimPolicy),
      el("span", { class: `pill ${s.allowExpansion ? "pill-ok" : "pill-muted"}`, text: s.allowExpansion ? "Yes" : "No" }),
    ], "No StorageClasses found.");
  });
}

function openPromTargetsByNamespaceModal() {
  openLiveAuditModal("Prometheus Scraped Targets & Availability by NS", "Querying count & UP availability of Prometheus scrape targets per namespace…", "/v1/live/observability/prom-targets-by-namespace", "prom-targets-by-namespace", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Fleet Scrape Availability", `${sm.availabilityPct ?? 100}%`, `${sm.targetsUp ?? 0} / ${sm.targetsTotal ?? 0} targets UP`), kpiCard("Namespaces Monitored", String(sm.namespacesScraped ?? 0), "Active Kubernetes & host scrape scopes")], ["Namespace / Scope", "Targets UP", "Targets Total", "Availability %"], rows, (n) => [
      cellMono(n.namespace, true),
      cellPill(n.targetsUp, "ok"),
      cellMono(String(n.targetsTotal)),
      el("span", { class: `pill ${n.availabilityPct < 100 ? "pill-danger" : "pill-ok"}`, text: `${n.availabilityPct}%` }),
    ], "No Prometheus target namespace metrics reported.");
  });
}

function openHostNetworkTcpRetransmitsRateModal() {
  openLiveAuditModal("Bare-Metal Linux 5m TCP Retransmits & ListenDrops", "Querying node_netstat TCP OutSegs, RetransSegs, InErrs & ListenDrops…", "/v1/live/host/network-tcp-retransmits-rate", "host-network-tcp-retransmits-rate", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.signals || [];
    renderAuditKpiTable(slot, [kpiCard("TCP Retransmit Ratio", `${sm.retransRatioPct ?? 0}%`, `${sm.retransPerSec ?? 0} / ${sm.outSegsPerSec ?? 0} segs/s`), kpiCard("InErrs / ListenDrops", `${sm.inErrsPerSec ?? 0} / ${sm.listenDropsPerSec ?? 0} /s`, sm.healthy ? "Clean kernel TCP transport" : "Packet loss or queue drops!")], ["Kernel TCP Signal", "5m Live Rate", "Health"], rows, (s) => [
      el("strong", { text: s.signal }),
      cellMono(s.value),
      el("span", { class: `pill ${s.healthy ? "pill-ok" : "pill-warn"}`, text: s.healthy ? "OK" : "WATCH" }),
    ], "No kernel TCP retransmit metrics reported.");
  });
}

function openPodPullPolicyMatrixModal() {
  openLiveAuditModal("Per-Namespace Container imagePullPolicy Matrix", "Auditing Running container IfNotPresent, Always & Never pull policies per NS…", "/v1/live/workloads/pod-pull-policy-matrix", "pod-pull-policy-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Cache-Friendly Pulls", `${sm.cacheFriendlyPct ?? 100}%`, `${sm.ifNotPresentCount ?? 0} IfNotPresent · ${sm.neverCount ?? 0} Never`), kpiCard("Always Pull Containers", String(sm.alwaysCount ?? 0), `${sm.containersScanned ?? 0} Running containers scanned`)], ["Namespace", "Containers", "IfNotPresent", "Always", "Never", "Cache %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.ifNotPresent, "ok"),
      el("span", { class: `pill ${r.always ? "pill-warn" : "pill-muted"}`, text: String(r.always) }),
      cellMono(String(r.never)),
      el("span", { class: "mono", text: `${r.cacheFriendlyPct}%` }),
    ], "No Running containers found.");
  });
}

function openPodHostPortsMatrixModal() {
  openLiveAuditModal("Per-Namespace Container hostPort Exposure Matrix", "Scanning Running container hostPort bindings with system vs app scope…", "/v1/live/security/pod-host-ports-matrix", "pod-host-ports-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("App hostPort Bypasses", String(sm.appHostPorts ?? 0), sm.zeroAppHostPorts ? "Zero app node-port bindings" : "Review app hostPort bindings!"), kpiCard("Total hostPorts", String(sm.totalHostPorts ?? 0), `${sm.namespacesScanned ?? 0} active namespaces`)], ["Namespace", "Scope", "Pods", "hostPorts", "Bound Ports"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { class: `pill ${r.scope === "app" ? "pill-info" : "pill-muted"}`, text: r.scope }),
      cellMono(String(r.pods)),
      el("span", { class: `pill ${r.hostPortsCount && r.scope === "app" ? "pill-danger" : "pill-muted"}`, text: String(r.hostPortsCount) }),
      cellMono(r.portsList),
    ], "No Running pods found.");
  });
}

function openServiceClusteripTypesMatrixModal() {
  openLiveAuditModal("Per-Namespace Service Type Distribution Matrix", "Classifying Services into ClusterIP, Headless, NodePort, LB & ExternalName…", "/v1/live/network/service-clusterip-types-matrix", "service-clusterip-types-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Total Services", String(sm.servicesTotal ?? 0), `${sm.clusterIpCount ?? 0} ClusterIP · ${sm.headlessCount ?? 0} Headless`), kpiCard("Edge NodePort / LB", `${sm.nodePortCount ?? 0} / ${sm.loadBalancerCount ?? 0}`, `${sm.externalNameCount ?? 0} ExternalName`)], ["Namespace", "Total", "ClusterIP", "Headless", "NodePort", "LB", "ExtName"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.services)),
      cellMono(String(r.clusterIP)),
      cellPill(r.headless),
      cellMono(String(r.nodePort)),
      el("span", { class: `pill ${r.loadBalancer ? "pill-ok" : "pill-muted"}`, text: String(r.loadBalancer) }),
      cellMono(String(r.externalName)),
    ], "No Services found.");
  });
}

function openPromTargetsScrapeSamplesTopModal() {
  openLiveAuditModal("Top 25 Noisiest Prometheus Scrape Targets", "Querying topk(25, scrape_samples_scraped) across individual instances…", "/v1/live/observability/prom-targets-scrape-samples-top", "prom-targets-scrape-samples-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.targets || [];
    renderAuditKpiTable(slot, [kpiCard("Heaviest Target", String(sm.maxTargetSamples ?? 0), `Top job: ${sm.topJob ?? "—"}`), kpiCard("Top-25 Samples Sum", String(sm.top25SamplesSum ?? 0), `${sm.topTargetsReturned ?? 0} heaviest instances ranked`)], ["Scrape Job", "Namespace", "Instance", "Samples / Scrape"], rows, (t) => [
      cellMono(t.job, true),
      cellMono(t.namespace),
      el("span", { class: "mono", style: "font-size:11px", text: t.instance }),
      el("span", { class: `pill ${t.samplesScraped >= 20000 ? "pill-warn" : "pill-info"}`, text: String(t.samplesScraped) }),
    ], "No Prometheus target sample telemetry reported.");
  });
}

function openHostMemorySwapAndCommittedWatchModal() {
  openLiveAuditModal("Bare-Metal Linux Committed_AS, Available RAM & Swap", "Querying Committed_AS, CommitLimit, MemAvailable & Swap usage…", "/v1/live/host/memory-swap-and-committed-watch", "host-memory-swap-and-committed-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Committed_AS / Ratio", `${sm.committedAsGiB ?? 0} GiB (${sm.commitRatioPct ?? 0}%)`, `Available RAM: ${sm.memAvailableGiB ?? 0} GiB`), kpiCard("Swap Usage", `${sm.swapUsedPct ?? 0}%`, sm.healthy ? "Healthy host memory headroom" : "Host RAM/Swap pressure!")], ["Kernel Memory Metric", "Live Value", "Health"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(m.value),
      el("span", { class: `pill ${m.healthy ? "pill-ok" : "pill-warn"}`, text: m.healthy ? "OK" : "WATCH" }),
    ], "No host memory commit/swap metrics reported.");
  });
}

function openPlatformSealLoop700Modal() {
  openLiveAuditModal("Loop 700 Landmark Seal (830 API / 640 MCP / 483 Hub)", "Generating tamper-evident SHA-256 landmark attestation across 6 live backends…", "/v1/live/platform/seal-loop-700", "seal-loop-700", (slot, res) => {
    const bl = res.backendsLive || {};
    const liveCnt = Object.values(bl).filter(Boolean).length;
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Live API & MCP Surface", `${res.openapiPaths ?? 0} API / ${res.liveMcpTools ?? 0} MCP`, `${res.diagnosticsHubAudits ?? 0}-Audit Diagnostics Hub`),
      kpiCard("Loop 700 SHA-256 Seal", String(res.sha256 || "").slice(0, 16), `${liveCnt}/${Object.keys(bl).length} live backends verified`),
    ));
    slot.appendChild(buildTable(["Live Backend", "Status"], Object.entries(bl).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "Live" : "Offline" }),
    ])));
  });
}

function openPodEphemeralContainersWatchModal() {
  openLiveAuditModal("Active Ephemeral Debug Containers Watchdog", "Scanning Running pods for attached ephemeralContainers (kubectl debug)…", "/v1/live/workloads/pod-ephemeral-containers-watch", "pod-ephemeral-containers-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.ephemeral || [];
    renderAuditKpiTable(slot, [kpiCard("Active Debug Containers", String(sm.activeEphemeralContainers ?? 0), sm.cleanProductionPods ? "Zero active debug sessions" : "Live ephemeral debug shell attached!"), kpiCard("Running Pods Scanned", String(sm.runningPodsScanned ?? 0), "Full cluster ephemeralContainers check")], ["Namespace", "Pod", "Ephemeral", "Target", "Image"], rows, (e) => [
      cellMono(e.namespace),
      cellMono(e.pod, true),
      cellPill(e.ephemeralContainer, "warn"),
      cellMono(e.targetContainer),
      el("span", { class: "mono", style: "font-size:11px", text: e.image }),
    ], "Zero ephemeral debug containers attached across all Running pods.", "ok");
  });
}

function openPodPrivilegedMatrixModal() {
  openLiveAuditModal("Per-Namespace CIS 5.2.1 Privileged Container Matrix", "Auditing Running containers with securityContext.privileged=true per NS…", "/v1/live/security/pod-privileged-matrix", "pod-privileged-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("App Privileged Pods", String(sm.appPrivilegedContainers ?? 0), sm.zeroAppPrivileged ? "Zero app privileged containers" : "App privileged container detected!"), kpiCard("Fleet Unprivileged", `${sm.unprivilegedPct ?? 100}%`, `${sm.privilegedContainers ?? 0} total / ${sm.containersScanned ?? 0} containers`)], ["Namespace", "Scope", "Containers", "Privileged", "Unprivileged %"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { class: `pill ${r.scope === "app" ? "pill-info" : "pill-muted"}`, text: r.scope }),
      cellMono(String(r.containers)),
      el("span", { class: `pill ${r.privileged && r.scope === "app" ? "pill-danger" : r.privileged ? "pill-warn" : "pill-ok"}`, text: String(r.privileged) }),
      el("span", { class: "mono", text: `${r.unprivilegedPct}%` }),
    ], "No Running containers found.");
  });
}

function openLonghornVolumeRobustnessMatrixModal() {
  openLiveAuditModal("Longhorn Live Volume Robustness & Attach State Matrix", "Querying longhorn_volume_robustness & longhorn_volume_state gauges…", "/v1/live/storage/longhorn-volume-robustness-matrix", "longhorn-volume-robustness-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.volumes || [];
    renderAuditKpiTable(slot, [kpiCard("Healthy Robustness", `${sm.healthyPct ?? 100}%`, `${sm.healthyVolumes ?? 0} / ${sm.volumesTotal ?? 0} volumes (${sm.attachedVolumes ?? 0} attached)`), kpiCard("Degraded / Faulted", `${sm.degradedVolumes ?? 0} / ${sm.faultedVolumes ?? 0}`, "Longhorn replica redundancy status")], ["Namespace", "PVC", "Robustness", "Attach State", "Node"], rows, (v) => [
      cellMono(v.namespace),
      el("strong", { class: "mono", style: "font-size:11px", text: v.pvc }),
      el("span", { class: `pill ${v.robustness === "healthy" ? "pill-ok" : v.robustness === "degraded" ? "pill-warn" : "pill-danger"}`, text: v.robustness }),
      cellMono(v.state),
      cellMono(v.node),
    ], "No Longhorn volume robustness metrics reported.");
  });
}

function openPromAlertmanagerNotificationsRateModal() {
  openLiveAuditModal("Alertmanager Receiver Integrations Delivery Ledger", "Querying alertmanager_notifications_total & failed_total by integration…", "/v1/live/observability/prom-alertmanager-notifications-rate", "prom-alertmanager-notifications-rate", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.integrations || [];
    renderAuditKpiTable(slot, [kpiCard("Notifications Sent", String(sm.notificationsSentTotal ?? 0), `${sm.integrationsConfigured ?? 0} receiver integrations`), kpiCard("Delivery Failures", String(sm.notificationsFailedTotal ?? 0), sm.healthy ? "Zero Alertmanager delivery failures" : "Alert delivery failures detected!")], ["Receiver Integration", "Sent Total", "Failed Total", "Success %"], rows, (i) => [
      cellMono(i.integration, true),
      cellMono(String(i.sentTotal)),
      el("span", { class: `pill ${i.failedTotal ? "pill-danger" : "pill-ok"}`, text: String(i.failedTotal) }),
      el("span", { class: "mono", text: `${i.successPct}%` }),
    ], "No Alertmanager integration counters reported.");
  });
}

function openPodTerminationLogPathsModal() {
  openLiveAuditModal("Container terminationMessagePath & Policy Audit", "Auditing Running container terminationMessagePath & policy configurations…", "/v1/live/workloads/pod-termination-log-paths", "pod-termination-log-paths", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.paths || [];
    renderAuditKpiTable(slot, [kpiCard("Standard Log Path", `${sm.standardPathPct ?? 100}%`, `${sm.containersScanned ?? 0} Running containers scanned`), kpiCard("Custom Log Paths", String(sm.customPathCount ?? 0), `${sm.distinctConfigs ?? 0} distinct path/policy configs`)], ["Termination Path", "Policy", "Containers", "Share %"], rows, (p) => [
      cellMono(p.path, true),
      cellMono(p.policy),
      cellMono(String(p.containers)),
      el("span", { class: "pill pill-info", text: `${p.sharePct}%` }),
    ], "No Running containers found.");
  });
}

function openPodSelinuxAndSysctlsAuditModal() {
  openLiveAuditModal("Running Pod Custom sysctls & seLinuxOptions Audit", "Scanning Running pod securityContext.sysctls & seLinuxOptions overrides…", "/v1/live/security/pod-selinux-and-sysctls-audit", "pod-selinux-and-sysctls-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.overrides || [];
    renderAuditKpiTable(slot, [kpiCard("Custom Sysctl / SELinux", `${sm.customSysctlPods ?? 0} / ${sm.customSeLinuxPods ?? 0}`, `${sm.runningPodsScanned ?? 0} Running pods scanned`), kpiCard("Kernel Parameter Posture", sm.cleanKernelDefaults ? "Clean Defaults" : "Custom Overrides", "Verifies zero unsafe sysctl/SELinux overrides")], ["Namespace", "Pod", "Sysctls", "SELinux Options"], rows, (o) => [
      cellMono(o.namespace),
      cellMono(o.pod, true),
      el("span", { class: "mono", style: "font-size:11px", text: o.sysctls }),
      el("span", { class: "mono", style: "font-size:11px", text: o.seLinux }),
    ], "Zero custom sysctls or SELinux overrides across all Running pods.", "ok");
  });
}

function openEndpointsNotreadyWatchModal() {
  openLiveAuditModal("Kubernetes Endpoints Unready Addresses Watchdog", "Inspecting live Service Endpoints subsets for notReadyAddresses…", "/v1/live/network/endpoints-notready-watch", "endpoints-notready-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.degraded || [];
    renderAuditKpiTable(slot, [kpiCard("Endpoint Readiness", `${sm.readyPct ?? 100}%`, `${sm.readyAddressesTotal ?? 0} ready / ${sm.notReadyAddressesTotal ?? 0} notReady`), kpiCard("Degraded Services", String(sm.degradedServicesCount ?? 0), `${sm.endpointsScanned ?? 0} Endpoints objects scanned`)], ["Namespace", "Service", "Ready Pods", "NotReady Pods"], rows, (d) => [
      cellMono(d.namespace),
      cellMono(d.service, true),
      cellPill(d.readyAddresses, "ok"),
      el("span", { class: "pill pill-danger", text: String(d.notReadyAddresses) }),
    ], "Zero notReady pod endpoints — 100% of Service backing pods are healthy.", "ok");
  });
}

function openPromTargetsScrapeSeriesAddedModal() {
  openLiveAuditModal("Prometheus Per-Job New Series Added Churn Watch", "Querying sum by (job) (scrape_series_added) across all Prometheus jobs…", "/v1/live/observability/prom-targets-scrape-series-added", "prom-targets-scrape-series-added", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Series Added / Scrape", String(sm.totalSeriesAdded ?? 0), `${sm.jobsMonitored ?? 0} scrape jobs monitored`), kpiCard("Top Churn Exporter", String(sm.topChurnJob ?? "none"), sm.healthy ? "Stable time-series cardinality" : "High new-series cardinality spike!")], ["Scrape Job", "New Series Added"], rows, (j) => [
      cellMono(j.job, true),
      el("span", { class: `pill ${j.seriesAdded >= 500 ? "pill-warn" : "pill-ok"}`, text: String(j.seriesAdded) }),
    ], "No scrape_series_added telemetry reported.");
  });
}

function openHostDiskAwaitLatencyTopModal() {
  openLiveAuditModal("Bare-Metal Block Device 5m Read/Write Await Latency", "Querying 5m average read & write I/O wait latency (ms) per whole device…", "/v1/live/host/disk-await-latency-top", "host-disk-await-latency-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.devices || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Disk Await", `${sm.peakAwaitMs ?? 0} ms`, `Slowest device: ${sm.slowestDevice ?? "—"}`), kpiCard("Storage Latency Health", sm.healthy ? "Fast (<100ms)" : "Elevated (≥100ms)", `${sm.devicesMonitored ?? 0} block/RAID devices`)], ["Block Device", "Read Await (ms)", "Write Await (ms)", "Peak (ms)"], rows, (d) => [
      cellMono(d.device, true),
      el("span", { class: "mono", text: `${d.readAwaitMs} ms` }),
      el("span", { class: "mono", text: `${d.writeAwaitMs} ms` }),
      el("span", { class: `pill ${d.peakAwaitMs >= 50 ? "pill-warn" : "pill-ok"}`, text: `${d.peakAwaitMs} ms` }),
    ], "No block device await latency telemetry reported.");
  });
}

function openPlatformSeal650McpModal() {
  openLiveAuditModal("650-Live-MCP / 840-OpenAPI / 493-Hub Executive Seal", "Generating tamper-evident SHA-256 executive attestation across 6 live backends…", "/v1/live/platform/seal-650-mcp", "seal-650-mcp", (slot, res) => {
    const bl = res.backendsLive || {};
    const liveCnt = Object.values(bl).filter(Boolean).length;
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Live API & MCP Surface", `${res.openapiPaths ?? 0} API / ${res.liveMcpTools ?? 0} MCP`, `${res.diagnosticsHubAudits ?? 0}-Audit Diagnostics Hub`),
      kpiCard("650-MCP SHA-256 Seal", String(res.sha256 || "").slice(0, 16), `${liveCnt}/${Object.keys(bl).length} live backends verified`),
    ));
    slot.appendChild(buildTable(["Live Backend", "Status"], Object.entries(bl).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "Live" : "Offline" }),
    ])));
  });
}

function openPodVolumeEmptydirLimitsModal() {
  openLiveAuditModal("Running Pod emptyDir sizeLimit & RAM-Backed Audit", "Auditing Running pod emptyDir volumes for sizeLimit bounds & Memory medium…", "/v1/live/workloads/pod-volume-emptydir-limits", "pod-volume-emptydir-limits", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.volumes || [];
    renderAuditKpiTable(slot, [kpiCard("Bounded emptyDirs", `${sm.boundedPct ?? 100}%`, `${sm.boundedCount ?? 0} bounded / ${sm.unboundedCount ?? 0} unbounded`), kpiCard("Memory-Backed (tmpfs)", String(sm.memoryBackedCount ?? 0), `${sm.emptyDirVolumesTotal ?? 0} total emptyDir volumes`)], ["Namespace", "Pod", "Volume", "Medium", "sizeLimit"], rows, (v) => [
      cellMono(v.namespace),
      cellMono(v.pod, true),
      cellMono(v.volume),
      el("span", { class: `pill ${v.medium === "Memory" ? "pill-info" : "pill-muted"}`, text: v.medium }),
      el("span", { class: `pill ${v.bounded ? "pill-ok" : "pill-warn"}`, text: v.sizeLimit }),
    ], "No emptyDir volumes found on Running pods.");
  });
}

function openPodServiceaccountUsageMatrixModal() {
  openLiveAuditModal("Per-Namespace Dedicated vs Default ServiceAccount Matrix", "Auditing Running pod dedicated vs shared 'default' ServiceAccounts per NS…", "/v1/live/security/pod-serviceaccount-usage-matrix", "pod-serviceaccount-usage-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Dedicated SA Coverage", `${sm.dedicatedPct ?? 0}%`, `${sm.dedicatedSaPods ?? 0} / ${sm.runningPodsScanned ?? 0} Running pods`), kpiCard("Shared 'default' SA", String(sm.defaultSaPods ?? 0), "Pods inheriting namespace default ServiceAccount")], ["Namespace", "Pods", "Dedicated SA", "Default SA", "Dedicated %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      cellPill(r.dedicatedSA, "ok"),
      el("span", { class: `pill ${r.defaultSA ? "pill-warn" : "pill-muted"}`, text: String(r.defaultSA) }),
      el("span", { class: "mono", text: `${r.dedicatedPct}%` }),
    ], "No Running pods found.");
  });
}

function openIngressTlsCertsCountByNsModal() {
  openLiveAuditModal("Per-Namespace Ingress Hosts & TLS Blocks Summary", "Aggregating Ingresses, routed hosts & TLS blocks per Kubernetes namespace…", "/v1/live/network/ingress-tls-certs-count-by-ns", "ingress-tls-certs-count-by-ns", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Total Ingresses / Hosts", `${sm.ingressesTotal ?? 0} / ${sm.routedHostsTotal ?? 0}`, `across ${sm.namespacesWithIngress ?? 0} namespaces`), kpiCard("TLS Certificate Blocks", String(sm.tlsBlocksTotal ?? 0), "Active Ingress TLS declarations")], ["Namespace", "Ingresses", "Routed Hosts", "TLS Blocks"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.ingresses)),
      cellPill(r.hosts),
      cellPill(r.tlsBlocks, "ok"),
    ], "No Ingresses found.");
  });
}

function openPromTargetsPostRelabelTopModal() {
  openLiveAuditModal("Top 25 Prometheus Targets by Post-Relabel Kept Samples", "Querying topk(25, scrape_samples_post_metric_relabeling)…", "/v1/live/observability/prom-targets-post-relabel-top", "prom-targets-post-relabel-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.targets || [];
    renderAuditKpiTable(slot, [kpiCard("Heaviest Kept Target", String(sm.maxKeptSamples ?? 0), `Top job: ${sm.topJob ?? "—"}`), kpiCard("Top-25 Kept Samples", String(sm.top25KeptSum ?? 0), `${sm.targetsReturned ?? 0} heaviest post-relabel targets`)], ["Scrape Job", "Namespace", "Instance", "Kept Samples"], rows, (t) => [
      cellMono(t.job, true),
      cellMono(t.namespace),
      el("span", { class: "mono", style: "font-size:11px", text: t.instance }),
      el("span", { class: `pill ${t.keptSamples >= 15000 ? "pill-warn" : "pill-info"}`, text: String(t.keptSamples) }),
    ], "No post-relabel sample metrics reported.");
  });
}

function openPodStartupProbeMatrixModal() {
  openLiveAuditModal("Per-Namespace Container startupProbe & Delay Matrix", "Auditing Running container startupProbe adoption & liveness initialDelay…", "/v1/live/workloads/pod-startup-probe-matrix", "pod-startup-probe-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("startupProbe Adoption", `${sm.startupProbePct ?? 0}%`, `${sm.withStartupProbeCount ?? 0} / ${sm.containersScanned ?? 0} Running containers`), kpiCard("Liveness Delay ≥ 30s", String(sm.livenessDelayGe30sCount ?? 0), "Candidates for faster startupProbe boot")], ["Namespace", "Containers", "startupProbe", "Delay ≥30s", "Startup %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.withStartupProbe, "ok"),
      cellMono(String(r.livenessDelayGe30s)),
      el("span", { class: "pill pill-info", text: `${r.startupPct}%` }),
    ], "No Running containers found.");
  });
}

function openPodHostPidIpcMatrixModal() {
  openLiveAuditModal("Per-Namespace Pod hostPID & hostIPC Isolation Matrix", "Auditing Running pod hostPID & hostIPC kernel namespace sharing by NS…", "/v1/live/security/pod-host-pid-ipc-matrix", "pod-host-pid-ipc-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("App hostPID/IPC Violations", String(sm.appViolations ?? 0), sm.zeroAppHostPidIpc ? "Zero app hostPID/IPC escapes" : "App hostPID/IPC escape detected!"), kpiCard("Fleet hostPID / hostIPC", `${sm.hostPidPods ?? 0} / ${sm.hostIpcPods ?? 0}`, `${sm.runningPodsScanned ?? 0} Running pods scanned`)], ["Namespace", "Scope", "Pods", "hostPID", "hostIPC"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { class: `pill ${r.scope === "app" ? "pill-info" : "pill-muted"}`, text: r.scope }),
      cellMono(String(r.pods)),
      el("span", { class: `pill ${r.hostPID && r.scope === "app" ? "pill-danger" : "pill-muted"}`, text: String(r.hostPID) }),
      el("span", { class: `pill ${r.hostIPC && r.scope === "app" ? "pill-danger" : "pill-muted"}`, text: String(r.hostIPC) }),
    ], "No Running pods found.");
  });
}

function openPvcAccessModesMatrixModal() {
  openLiveAuditModal("Per-Namespace PVC AccessModes (RWO/RWX/ROX) Matrix", "Classifying PVCs into ReadWriteOnce, ReadWriteMany & ReadOnlyMany per NS…", "/v1/live/storage/pvc-access-modes-matrix", "pvc-access-modes-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Total PVCs", String(sm.pvcsTotal ?? 0), `${sm.rwoCount ?? 0} RWO · ${sm.rwxCount ?? 0} RWX · ${sm.roxCount ?? 0} ROX`), kpiCard("Shared RWX Claims", String(sm.rwxCount ?? 0), "Multi-pod shared filesystem PVCs")], ["Namespace", "PVCs", "RWO", "RWX", "ROX"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pvcs)),
      cellPill(r.rwo),
      el("span", { class: `pill ${r.rwx ? "pill-ok" : "pill-muted"}`, text: String(r.rwx) }),
      cellMono(String(r.rox)),
    ], "No PersistentVolumeClaims found.");
  });
}

function openPromTargetsScrapeRelabelDropsModal() {
  openLiveAuditModal("Prometheus Per-Job Relabel Drop Cardinality Savings", "Comparing raw scrape_samples_scraped vs post-relabel kept samples by job…", "/v1/live/observability/prom-targets-scrape-relabel-drops", "prom-targets-scrape-relabel-drops", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Relabel Drop Savings", `${sm.relabelDropSavingsPct ?? 0}%`, `${sm.keptSamplesTotal ?? 0} kept / ${sm.rawSamplesTotal ?? 0} raw samples`), kpiCard("Scrape Jobs Profiled", String(sm.jobsMonitored ?? 0), "Live metric_relabel_configs cardinality filter efficiency")], ["Scrape Job", "Raw Samples", "Kept Samples", "Dropped", "Drop %"], rows, (j) => [
      cellMono(j.job, true),
      cellMono(String(j.rawSamples)),
      cellMono(String(j.keptSamples)),
      cellMono(String(j.droppedSamples)),
      el("span", { class: `pill ${j.dropPct >= 50 ? "pill-ok" : "pill-info"}`, text: `${j.dropPct}%` }),
    ], "No Prometheus relabel drop metrics reported.");
  });
}

function openHostNetworkInterfaceRxTxMbpsModal() {
  openLiveAuditModal("Bare-Metal Physical NIC Live 5m RX & TX Mbps", "Querying 5m node_network receive & transmit Mbps on physical Ethernet NICs…", "/v1/live/host/network-interface-rx-tx-mbps", "host-network-interface-rx-tx-mbps", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.interfaces || [];
    renderAuditKpiTable(slot, [kpiCard("Total RX / TX Bandwidth", `${sm.totalRxMbps ?? 0} / ${sm.totalTxMbps ?? 0} Mbps`, `${sm.physicalNics ?? 0} physical NICs`), kpiCard("Busiest Physical NIC", String(sm.busiestNic ?? "—"), "5m live Ethernet wire throughput")], ["Interface", "RX (Mbps)", "TX (Mbps)", "Total (Mbps)"], rows, (i) => [
      cellMono(i.device, true),
      el("span", { class: "mono", text: `${i.rxMbps} Mbps` }),
      el("span", { class: "mono", text: `${i.txMbps} Mbps` }),
      el("span", { class: "pill pill-info", text: `${i.totalMbps} Mbps` }),
    ], "No physical NIC throughput metrics reported.");
  });
}

function openSeal850Modal() {
  openLiveAuditModal("Historic 850 OpenAPI / 660 Live MCP / 503-Audit Hub Seal", "Generating tamper-evident SHA-256 executive attestation for 850 OpenAPI paths…", "/v1/live/platform/seal-850", "seal-850", (slot, res) => {
    const sm = res.summary || {};
    const live = Object.entries(res.backendsLive || {});
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI 3.1 / Live MCP / Hub", `${res.openapiPaths ?? 0} / ${res.liveMcpTools ?? 0} / ${res.diagnosticsHubAudits ?? 0}`, String(res.milestone || "850-OpenAPI")),
      kpiCard("SHA-256 Attestation", String(sm.sha256Short || "—"), `Sealed ${res.sealedAt || ""}`),
    ));
    slot.appendChild(buildTable(["Backend", "Live Status"], live.map(([k, v]) => [
      el("strong", { text: k }),
      el("span", { class: v ? "pill pill-ok" : "pill pill-warn", text: v ? "ONLINE" : "OFFLINE" }),
    ])));
  });
}

function openPodTerminationGracePeriodAuditModal() {
  openLiveAuditModal("Pod Termination Grace Period Audit", "Inspecting Running pod terminationGracePeriodSeconds across namespaces…", "/v1/live/workloads/pod-termination-grace-period-audit", "pod-termination-grace-period-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Running Pods / Max Grace", `${sm.runningPods ?? 0} pods / ${sm.maxGraceSec ?? 0}s`, `${sm.default30s ?? 0} at default 30s`), kpiCard("Short (<10s) / Long (>60s)", `${sm.shortUnder10s ?? 0} / ${sm.longOver60s ?? 0}`, "Abrupt kill vs drain-blocking pods")], ["Namespace", "Pods", "<10s", "30s Default", ">60s", "Max (s)"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      el("span", { class: r.shortUnder10s ? "pill pill-warn" : "pill pill-ok", text: String(r.shortUnder10s) }),
      cellMono(String(r.default30s)),
      el("span", { class: r.longOver60s ? "pill pill-info" : "mono", text: String(r.longOver60s) }),
      el("span", { class: "mono", text: `${r.maxSec}s` }),
    ], "No running pods found.");
  });
}

function openPodHostNetworkMatrixModal() {
  openLiveAuditModal("Pod spec.hostNetwork Isolation Matrix", "Auditing Running pods sharing host network namespace across system vs app namespaces…", "/v1/live/security/pod-host-network-matrix", "pod-host-network-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Isolated Network Rate", `${sm.isolatedPct ?? 100}%`, `${sm.hostNetworkPods ?? 0} hostNetwork / ${sm.runningPods ?? 0} running`), kpiCard("Non-System App Violations", String(sm.nonSystemHostNetworkPods ?? 0), sm.nonSystemHostNetworkPods ? "Review app hostNetwork" : "Zero app hostNetwork exposure")], ["Namespace", "Scope", "Pods", "hostNetwork", "Isolated"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { class: r.systemExempt ? "pill pill-info" : "pill pill-ok", text: r.systemExempt ? "System" : "App" }),
      cellMono(String(r.pods)),
      el("span", { class: (r.hostNetwork && !r.systemExempt) ? "pill pill-warn" : "mono", text: String(r.hostNetwork) }),
      cellMono(String(r.isolated)),
    ], "No running pods found.");
  });
}

function openPvcVolumeModeMatrixModal() {
  openLiveAuditModal("PVC VolumeMode (Filesystem vs Block) Matrix", "Inspecting PersistentVolumeClaim volumeMode & requested GiB per namespace…", "/v1/live/storage/pvc-volume-mode-matrix", "pvc-volume-mode-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("PVCs (Filesystem / Block)", `${sm.filesystemCount ?? 0} / ${sm.blockCount ?? 0}`, `${sm.pvcsTotal ?? 0} total PVCs`), kpiCard("Total Requested Capacity", `${sm.totalRequestedGiB ?? 0} GiB`, "Across all cluster namespaces")], ["Namespace", "PVCs", "Filesystem", "Block", "Requested GiB"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pvcs)),
      cellPill(r.filesystem, "ok"),
      el("span", { class: r.block ? "pill pill-info" : "mono", text: String(r.block) }),
      el("span", { class: "mono", text: `${r.requestedGiB} GiB` }),
    ], "No PVCs found.");
  });
}

function openHostCpuContextSwitchesAndProcsModal() {
  openLiveAuditModal("Bare-Metal Kernel Context Switches, Procs & FDs", "Querying 5m Linux kernel context switches/s, runnable/blocked procs & allocated FDs…", "/v1/live/host/cpu-context-switches-and-procs", "host-cpu-context-switches-and-procs", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Context Switches / sec", `${sm.contextSwitchesPerSec ?? 0} ctx/s`, String(sm.node || "swirl-node-01")), kpiCard("Running / Blocked Procs", `${sm.procsRunning ?? 0} / ${sm.procsBlocked ?? 0}`, `${sm.fileFdAllocated ?? 0} allocated FDs`)], ["Node", "Kernel Signal", "Value", "Unit"], rows, (m) => [
      cellMono(m.node, true),
      cellMono(m.signal),
      cellPill(m.value),
      cellMono(m.unit),
    ], "No kernel context-switch metrics reported.");
  });
}

function openPodDnsPolicyMatrixModal() {
  openLiveAuditModal("Pod spec.dnsPolicy Distribution Matrix", "Auditing Running pod dnsPolicy modes across namespaces…", "/v1/live/workloads/pod-dns-policy-matrix", "pod-dns-policy-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("ClusterFirst / HostNet", `${sm.clusterFirstCount ?? 0} / ${sm.clusterFirstHostNetCount ?? 0}`, `${sm.runningPods ?? 0} running pods`), kpiCard("Default / None Policy", `${sm.defaultCount ?? 0} / ${sm.noneCount ?? 0}`, "Custom or node-inherited DNS")], ["Namespace", "Pods", "ClusterFirst", "HostNet", "Default", "None"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      cellPill(r.clusterFirst, "ok"),
      cellMono(String(r.clusterFirstHostNet)),
      cellMono(String(r.defaultPolicy)),
      cellMono(String(r.nonePolicy)),
    ], "No running pods found.");
  });
}

function openPodApparmorProfileMatrixModal() {
  openLiveAuditModal("Pod AppArmor Confinement Matrix", "Auditing Running pod AppArmor profiles & Unconfined escapes across namespaces…", "/v1/live/security/pod-apparmor-profile-matrix", "pod-apparmor-profile-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Unconfined Pods", String(sm.unconfinedPods ?? 0), sm.zeroUnconfined ? "Zero unconfined escapes" : "Review unconfined pods"), kpiCard("Explicit / RuntimeDefault", `${sm.explicitProfilePods ?? 0} / ${sm.runtimeDefaultImplicitPods ?? 0}`, `${sm.runningPods ?? 0} running pods`)], ["Namespace", "Pods", "Explicit", "RuntimeDefault", "Unconfined"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      cellPill(r.explicitProfile),
      cellMono(String(r.runtimeDefaultImplicit)),
      el("span", { class: r.unconfined ? "pill pill-warn" : "pill pill-ok", text: String(r.unconfined) }),
    ], "No running pods found.");
  });
}

function openServicePortProtocolsMatrixModal() {
  openLiveAuditModal("Service Ports & Protocols Matrix", "Auditing Kubernetes Service TCP/UDP/SCTP ports & port naming hygiene…", "/v1/live/network/service-port-protocols-matrix", "service-port-protocols-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Services / Ports", `${sm.servicesTotal ?? 0} / ${sm.portsTotal ?? 0}`, `TCP ${sm.tcpPorts ?? 0} · UDP ${sm.udpPorts ?? 0} · SCTP ${sm.sctpPorts ?? 0}`), kpiCard("Named Port Hygiene", `${sm.namedPct ?? 100}%`, `${sm.unnamedPorts ?? 0} unnamed ports`)], ["Namespace", "Services", "Ports", "TCP", "UDP", "Unnamed"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.services)),
      cellPill(r.ports),
      cellMono(String(r.tcp)),
      cellMono(String(r.udp)),
      el("span", { class: r.unnamedPorts ? "pill pill-warn" : "pill pill-ok", text: String(r.unnamedPorts) }),
    ], "No services found.");
  });
}

function openPromTargetsScrapeDurationTopModal() {
  openLiveAuditModal("Top 25 Slowest Prometheus Scrape Targets", "Querying topk(25, scrape_duration_seconds) across live scrape jobs…", "/v1/live/observability/prom-targets-scrape-duration-top", "prom-targets-scrape-duration-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.targets || [];
    renderAuditKpiTable(slot, [kpiCard("Slowest Scrape / Top-25 Avg", `${sm.slowestDurationMs ?? 0} ms / ${sm.top25AvgMs ?? 0} ms`, `${sm.targetsReturned ?? 0} targets`), kpiCard("Slowest Job", String(sm.slowestJob ?? "—"), "Identify slow exporters before timeout")], ["Job", "Instance", "Namespace", "Duration (ms)"], rows, (t) => [
      cellMono(t.job, true),
      cellMono(t.instance),
      cellMono(t.namespace || "—"),
      el("span", { class: t.durationMs > 1000 ? "pill pill-warn" : "pill pill-info", text: `${t.durationMs} ms` }),
    ], "No scrape duration metrics reported.");
  });
}

function openHostNetworkSocketStatesSummaryModal() {
  openLiveAuditModal("Bare-Metal Kernel Sockstat Socket States", "Querying Linux kernel node_sockstat TCP/UDP socket counters…", "/v1/live/host/network-socket-states-summary", "host-network-socket-states-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.sockets || [];
    renderAuditKpiTable(slot, [kpiCard("Sockets Used / TCP Alloc", `${sm.socketsUsedTotal ?? 0} / ${sm.tcpAllocated ?? 0}`, String(sm.node || "swirl-node-01")), kpiCard("TCP InUse / TW / UDP", `${sm.tcpInuse ?? 0} / ${sm.tcpTimeWait ?? 0} / ${sm.udpInuse ?? 0}`, "Live kernel sockstat counters")], ["Node", "Socket State", "Count"], rows, (s) => [
      cellMono(s.node, true),
      cellMono(s.socketState),
      cellPill(s.count),
    ], "No kernel sockstat metrics reported.");
  });
}

function openPodTolerationsCoverageMatrixModal() {
  openLiveAuditModal("Pod spec.tolerations Coverage Matrix", "Auditing Running pod wildcard vs custom vs default tolerations across namespaces…", "/v1/live/workloads/pod-tolerations-coverage-matrix", "pod-tolerations-coverage-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Wildcard / Custom Tolerations", `${sm.wildcardTolerationPods ?? 0} / ${sm.customTolerationPods ?? 0}`, `${sm.runningPods ?? 0} running pods`), kpiCard("Default-Only Scheduling", String(sm.defaultOnlyPods ?? 0), "Standard not-ready/unreachable only")], ["Namespace", "Pods", "Wildcard", "Custom", "Default-Only"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      el("span", { class: r.wildcardToleration ? "pill pill-warn" : "mono", text: String(r.wildcardToleration) }),
      cellPill(r.customToleration),
      cellMono(String(r.defaultOnly)),
    ], "No running pods found.");
  });
}

function openPodHostpathReadonlyMatrixModal() {
  openLiveAuditModal("Pod hostPath ReadOnly vs Writable Matrix", "Auditing Running pod hostPath volumeMounts for readOnly hardening…", "/v1/live/security/pod-hostpath-readonly-matrix", "pod-hostpath-readonly-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("ReadOnly Rate / Total Mounts", `${sm.readOnlyPct ?? 100}% (${sm.readOnlyMounts ?? 0}/${sm.hostPathMountsTotal ?? 0})`, `${sm.writableMounts ?? 0} writable hostPath mounts`), kpiCard("Non-System Writable Mounts", String(sm.nonSystemWritableMounts ?? 0), sm.nonSystemWritableMounts ? "Review app writable hostPath" : "Zero app writable hostPath")], ["Namespace", "Scope", "Mounts", "ReadOnly", "Writable"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { class: r.systemExempt ? "pill pill-info" : "pill pill-ok", text: r.systemExempt ? "System" : "App" }),
      cellMono(String(r.mounts)),
      cellPill(r.readOnly, "ok"),
      el("span", { class: (r.writable && !r.systemExempt) ? "pill pill-warn" : "mono", text: String(r.writable) }),
    ], "No hostPath mounts found.");
  });
}

function openPvcPhaseAndAgeSummaryModal() {
  openLiveAuditModal("PVC Phase & Age Health Summary", "Inspecting PVC Bound/Pending/Lost phases and age across namespaces…", "/v1/live/storage/pvc-phase-and-age-summary", "pvc-phase-and-age-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Bound Rate / Total PVCs", `${sm.boundPct ?? 100}% (${sm.boundCount ?? 0}/${sm.pvcsTotal ?? 0})`, `Pending ${sm.pendingCount ?? 0} · Lost ${sm.lostCount ?? 0}`), kpiCard("Oldest PVC Age", `${sm.oldestPvcDays ?? 0} days`, "Cluster persistent volume tenure")], ["Namespace", "PVCs", "Bound", "Pending", "Lost", "Oldest (d)"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pvcs)),
      cellPill(r.bound, "ok"),
      el("span", { class: r.pending ? "pill pill-warn" : "mono", text: String(r.pending) }),
      el("span", { class: r.lost ? "pill pill-warn" : "mono", text: String(r.lost) }),
      el("span", { class: "mono", text: `${r.oldestDays}d` }),
    ], "No PVCs found.");
  });
}

function openPromTargetsUpRatioByJobModal() {
  openLiveAuditModal("Prometheus Per-Job Target Availability (Up %)", "Querying sum by (job) (up) vs count by (job) (up) across scrape jobs…", "/v1/live/observability/prom-targets-up-ratio-by-job", "prom-targets-up-ratio-by-job", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Fleet Scrape Availability", `${sm.fleetUpPct ?? 100}%`, `${sm.targetsUp ?? 0} / ${sm.targetsTotal ?? 0} targets up`), kpiCard("Degraded Scrape Jobs", String(sm.degradedJobs ?? 0), `${sm.jobsTotal ?? 0} jobs monitored`)], ["Job", "Up", "Total", "Down", "Up %"], rows, (j) => [
      cellMono(j.job, true),
      cellMono(String(j.up)),
      cellMono(String(j.total)),
      el("span", { class: j.down ? "pill pill-warn" : "pill pill-ok", text: String(j.down) }),
      el("span", { class: j.upPct < 100 ? "pill pill-warn" : "pill pill-ok", text: `${j.upPct}%` }),
    ], "No Prometheus scrape job metrics reported.");
  });
}

function openHostMemoryBuffersAndCachedRatioModal() {
  openLiveAuditModal("Bare-Metal Memory Buffers, Cached & Active GiB", "Querying Linux kernel MemTotal, MemFree, Buffers, Cached, Active & Inactive bytes…", "/v1/live/host/memory-buffers-and-cached-ratio", "host-memory-buffers-and-cached-ratio", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.breakdown || [];
    renderAuditKpiTable(slot, [kpiCard("Total / Free RAM", `${sm.totalGiB ?? 0} GiB / ${sm.freeGiB ?? 0} GiB`, String(sm.node || "swirl-node-01")), kpiCard("Buffers + Cached", `${sm.buffersGiB ?? 0} + ${sm.cachedGiB ?? 0} GiB`, `${sm.reclaimableCachePct ?? 0}% reclaimable page cache`)], ["Node", "Memory Segment", "GiB", "% of Total"], rows, (m) => [
      cellMono(m.node, true),
      cellMono(m.segment),
      el("span", { class: "pill pill-info", text: `${m.gib} GiB` }),
      el("span", { class: "mono", text: `${m.pctOfTotal}%` }),
    ], "No host memory composition metrics reported.");
  });
}

function openPodImageTagLatestMatrixModal() {
  openLiveAuditModal("Container Image :latest vs Pinned Tag Matrix", "Auditing Running container image tags (:latest / untagged vs pinned / digest)…", "/v1/live/workloads/pod-image-tag-latest-matrix", "pod-image-tag-latest-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Pinned Image Rate", `${sm.pinnedPct ?? 100}%`, `${sm.tagPinnedCount ?? 0} tag · ${sm.digestPinnedCount ?? 0} digest`), kpiCard(":latest / Untagged", String(sm.latestOrUntaggedCount ?? 0), `${sm.containersScanned ?? 0} containers scanned`)], ["Namespace", "Containers", ":latest/Untagged", "Tag-Pinned", "Digest"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      el("span", { class: r.latestOrUntagged ? "pill pill-warn" : "pill pill-ok", text: String(r.latestOrUntagged) }),
      cellMono(String(r.tagPinned)),
      cellPill(r.digestPinned),
    ], "No running containers found.");
  });
}

function openPodIpcUtsUsernsMatrixModal() {
  openLiveAuditModal("Pod User Namespaces (hostUsers: false) Matrix", "Auditing Running pod Kubernetes User Namespace isolation across namespaces…", "/v1/live/security/pod-ipc-uts-userns-matrix", "pod-ipc-uts-userns-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("UserNS Isolated Pods", `${sm.userNsIsolatedPods ?? 0} (${sm.userNsAdoptionPct ?? 0}%)`, `${sm.runningPods ?? 0} running pods`), kpiCard("Default hostUsers Pods", String(sm.hostUsersDefaultPods ?? 0), "K3s hostUsers:false kernel isolation")], ["Namespace", "Scope", "Pods", "hostUsers:false", "Default"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { class: r.systemExempt ? "pill pill-info" : "pill pill-ok", text: r.systemExempt ? "System" : "App" }),
      cellMono(String(r.pods)),
      el("span", { class: r.userNsIsolated ? "pill pill-ok" : "mono", text: String(r.userNsIsolated) }),
      cellMono(String(r.hostUsersDefault)),
    ], "No running pods found.");
  });
}

function openServiceExternalIpsWatchModal() {
  openLiveAuditModal("Service externalIPs & External Exposure Watch", "Auditing Services for CVE-2020-8554 externalIPs, LoadBalancer & NodePort…", "/v1/live/network/service-external-ips-watch", "service-external-ips-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("externalIPs Guardrail", String(sm.externalIPsServices ?? 0), sm.zeroExternalIPs ? "Zero externalIPs (CVE-2020-8554 clean)" : "Review externalIPs"), kpiCard("LB / NodePort / ExtName", `${sm.loadBalancerServices ?? 0} / ${sm.nodePortServices ?? 0} / ${sm.externalNameServices ?? 0}`, `${sm.servicesTotal ?? 0} services total`)], ["Namespace", "Services", "externalIPs", "LoadBalancer", "NodePort", "ExtName"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.services)),
      el("span", { class: r.externalIPs ? "pill pill-warn" : "pill pill-ok", text: String(r.externalIPs) }),
      cellPill(r.loadBalancer),
      cellMono(String(r.nodePort)),
      cellMono(String(r.externalName)),
    ], "No services found.");
  });
}

function openPromTargetsScrapePoolTargetsModal() {
  openLiveAuditModal("Prometheus Service-Discovery Targets per Pool", "Querying prometheus_sd_discovered_targets across scrape discovery pools…", "/v1/live/observability/prom-targets-scrape-pool-targets", "prom-targets-scrape-pool-targets", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pools || [];
    renderAuditKpiTable(slot, [kpiCard("Discovered Targets / Pools", `${sm.discoveredTargetsTotal ?? 0} / ${sm.sdPools ?? 0}`, "Total SD targets across pools"), kpiCard("Largest SD Pool", String(sm.largestPool ?? "—"), "Highest discovery fan-out")], ["Scrape Config", "SD Type", "Discovered Targets"], rows, (p) => [
      cellMono(p.config, true),
      cellMono(p.name),
      cellPill(p.discoveredTargets),
    ], "No service-discovery pool metrics reported.");
  });
}

function openHostDiskUtilizationBusyPctTopModal() {
  openLiveAuditModal("Bare-Metal Block Device 5m I/O Busy % Profiler", "Querying 5m node_disk_io_time_seconds_total & weighted queue across disks…", "/v1/live/host/disk-utilization-busy-pct-top", "host-disk-utilization-busy-pct-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.devices || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Disk Busy %", `${sm.peakBusyPct ?? 0}%`, `${sm.devicesMonitored ?? 0} block devices`), kpiCard("Busiest Device", String(sm.busiestDevice ?? "—"), sm.healthy ? "Below 80% saturation ceiling" : "I/O saturation risk")], ["Device", "Busy % (5m)", "Weighted Queue"], rows, (d) => [
      cellMono(d.device, true),
      el("span", { class: d.busyPct >= 80 ? "pill pill-warn" : "pill pill-ok", text: `${d.busyPct}%` }),
      cellMono(String(d.weightedQueue)),
    ], "No block device I/O utilization metrics reported.");
  });
}

function openPodEnvVarsCountTopModal() {
  openLiveAuditModal("Top 25 Containers by Env Var Count", "Scanning Running containers for env & envFrom config sprawl…", "/v1/live/workloads/pod-env-vars-count-top", "pod-env-vars-count-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.containers || [];
    renderAuditKpiTable(slot, [kpiCard("Total Env Entries / Max", `${sm.totalEnvEntries ?? 0} / ${sm.maxEnvCount ?? 0}`, `${sm.containersScanned ?? 0} containers scanned`), kpiCard("Containers >= 50 Env Vars", String(sm.over50EnvContainers ?? 0), "Candidate ConfigMap refactors")], ["Namespace", "Pod", "Container", "Env Vars", "envFrom"], rows, (c) => [
      cellMono(c.namespace, true),
      cellMono(c.pod),
      cellMono(c.container),
      el("span", { class: c.envCount >= 50 ? "pill pill-warn" : "pill pill-info", text: String(c.envCount) }),
      cellMono(String(c.envFromCount)),
    ], "No running containers found.");
  });
}

function openPodCapabilitiesAddWatchModal() {
  openLiveAuditModal("Container Linux capabilities.add Watch", "Auditing Running container securityContext.capabilities.add & risky caps…", "/v1/live/security/pod-capabilities-add-watch", "pod-capabilities-add-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Non-System Risky Caps", String(sm.nonSystemRiskyCaps ?? 0), sm.zeroAppRiskyCaps ? "Zero app risky capabilities" : "Review app capability adds"), kpiCard("Containers with Caps Add", `${sm.containersWithCapsAdd ?? 0} (${sm.riskyCapsContainers ?? 0} risky)`, `${sm.containersScanned ?? 0} containers scanned`)], ["Namespace", "Scope", "Containers", "With Add", "Risky Caps"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { class: r.systemExempt ? "pill pill-info" : "pill pill-ok", text: r.systemExempt ? "System" : "App" }),
      cellMono(String(r.containers)),
      cellMono(String(r.withCapsAdd)),
      el("span", { class: (r.riskyCaps && !r.systemExempt) ? "pill pill-warn" : "mono", text: String(r.riskyCaps) }),
    ], "No running containers found.");
  });
}

function openPvcStorageclassReclaimWatchModal() {
  openLiveAuditModal("PVCs by StorageClass & Capacity Watch", "Aggregating cluster PVCs by StorageClass, Bound status & requested GiB…", "/v1/live/storage/pvc-storageclass-reclaim-watch", "pvc-storageclass-reclaim-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.storageClasses || [];
    renderAuditKpiTable(slot, [kpiCard("StorageClasses / PVCs", `${sm.storageClassesUsed ?? 0} classes / ${sm.pvcsTotal ?? 0} PVCs`, `${sm.boundTotal ?? 0} Bound`), kpiCard("Total Requested / Primary", `${sm.totalRequestedGiB ?? 0} GiB`, String(sm.primaryStorageClass ?? "—"))], ["StorageClass", "PVCs", "Bound", "Requested GiB"], rows, (s) => [
      cellMono(s.storageClass, true),
      cellMono(String(s.pvcs)),
      cellPill(s.bound, "ok"),
      el("span", { class: "pill pill-info", text: `${s.requestedGiB} GiB` }),
    ], "No PVCs found.");
  });
}

function openPromTargetsScrapeIntervalAuditModal() {
  openLiveAuditModal("Prometheus Per-Job Scrape Duration & Volume", "Querying avg scrape_duration_seconds & sum scrape_samples_scraped per job…", "/v1/live/observability/prom-targets-scrape-interval-audit", "prom-targets-scrape-interval-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Jobs / Scraped Samples", `${sm.jobsMonitored ?? 0} jobs / ${sm.totalSamplesScraped ?? 0}`, "Total live scrape volume"), kpiCard("Slowest Avg Scrape", `${sm.slowestAvgMs ?? 0} ms`, String(sm.slowestJob ?? "—"))], ["Job", "Samples Scraped", "Avg Duration (ms)"], rows, (j) => [
      cellMono(j.job, true),
      cellMono(String(j.samplesScraped)),
      el("span", { class: j.avgDurationMs > 500 ? "pill pill-warn" : "pill pill-info", text: `${j.avgDurationMs} ms` }),
    ], "No scrape job metrics reported.");
  });
}

function openHostCpuSoftirqAndStealWatchModal() {
  openLiveAuditModal("Bare-Metal 5m CPU Mode Breakdown", "Querying 5m Linux kernel CPU modes (user, system, iowait, softirq, steal, idle)…", "/v1/live/host/cpu-softirq-and-steal-watch", "host-cpu-softirq-and-steal-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.modes || [];
    renderAuditKpiTable(slot, [kpiCard("User / System / Idle", `${sm.userPct ?? 0}% / ${sm.systemPct ?? 0}% / ${sm.idlePct ?? 0}%`, "5m bare-metal CPU split"), kpiCard("IOWait / SoftIRQ / Steal", `${sm.iowaitPct ?? 0}% / ${sm.softirqPct ?? 0}% / ${sm.stealPct ?? 0}%`, "Kernel & I/O overhead")], ["CPU Mode", "5m Share (%)"], rows, (m) => [
      cellMono(m.mode, true),
      el("span", { class: "pill pill-info", text: `${m.pct}%` }),
    ], "No CPU mode metrics reported.");
  });
}

function openPodTerminationMessagePolicyAuditModal() {
  openLiveAuditModal("Container terminationMessagePolicy Audit", "Auditing Running container terminationMessagePolicy across namespaces…", "/v1/live/workloads/pod-termination-message-policy-audit", "pod-termination-message-policy-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("FallbackToLogsOnError Rate", `${sm.fallbackPct ?? 0}%`, `${sm.fallbackToLogsCount ?? 0} / ${sm.containersScanned ?? 0} containers`), kpiCard("Default File-Only Policy", String(sm.fileOnlyCount ?? 0), "Crash diagnostics capture posture")], ["Namespace", "Containers", "FallbackToLogs", "File Only"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      el("span", { class: r.fallbackToLogs ? "pill pill-ok" : "mono", text: String(r.fallbackToLogs) }),
      cellMono(String(r.fileOnly)),
    ], "No running containers found.");
  });
}

function openPodProcMountAndMaskedPathsModal() {
  openLiveAuditModal("Container procMount Hardening Audit", "Auditing Running container securityContext.procMount (Default vs Unmasked)…", "/v1/live/security/pod-proc-mount-and-masked-paths", "pod-proc-mount-and-masked-paths", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Unmasked /proc Mounts", String(sm.unmaskedCount ?? 0), sm.zeroUnmasked ? "Zero unmasked /proc containers" : "Review Unmasked procMount"), kpiCard("Default Masked Containers", String(sm.defaultMaskedCount ?? 0), `${sm.containersScanned ?? 0} containers scanned`)], ["Namespace", "Containers", "Default Masked", "Unmasked"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.defaultMasked, "ok"),
      el("span", { class: r.unmasked ? "pill pill-warn" : "pill pill-ok", text: String(r.unmasked) }),
    ], "No running containers found.");
  });
}

function openIngressAnnotationsSecurityMatrixModal() {
  openLiveAuditModal("Ingress Security & Middleware Annotations Matrix", "Auditing Ingress cert-manager issuers & Traefik security middlewares…", "/v1/live/network/ingress-annotations-security-matrix", "ingress-annotations-security-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Traefik Middleware Coverage", `${sm.middlewareCoveragePct ?? 100}%`, `${sm.withTraefikMiddlewares ?? 0} / ${sm.ingressesTotal ?? 0} ingresses`), kpiCard("Cert-Manager / Entrypoints", `${sm.withCertManagerIssuer ?? 0} / ${sm.withExplicitEntrypoints ?? 0}`, "TLS issuer & explicit router pins")], ["Namespace", "Ingresses", "Cert Issuer", "Middlewares", "Entrypoints"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.ingresses)),
      cellPill(r.certManagerIssuer),
      cellPill(r.traefikMiddlewares, "ok"),
      cellMono(String(r.explicitEntrypoints)),
    ], "No ingresses found.");
  });
}

function openPromTsdbHeadSeriesAndChunksModal() {
  openMetricTableAuditModal("Prometheus TSDB Head Series & Compactions", "Querying prometheus_tsdb_head_series, head_chunks & compactions…", "/v1/live/observability/prom-tsdb-head-series-and-chunks", "prom-tsdb-head-series-and-chunks", ["TSDB Metric", "Value"], "No Prometheus TSDB head metrics reported.", (sm) => [kpiCard("Head Series / Chunks", `${sm.headSeries ?? 0} / ${sm.headChunks ?? 0}`, "Active TSDB in-memory footprint"), kpiCard("Compactions / Failed", `${sm.compactionsTotal ?? 0} / ${sm.compactionsFailed ?? 0}`, sm.healthy ? "Zero compaction failures" : "Investigate TSDB compaction")]);
}

function openHostNetworkInterfaceErrorsAndDropsModal() {
  openLiveAuditModal("Bare-Metal Physical NIC Errors & Drops Watch", "Querying 5m physical Ethernet NIC receive/transmit errors & packet drops…", "/v1/live/host/network-interface-errors-and-drops", "host-network-interface-errors-and-drops", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.interfaces || [];
    renderAuditKpiTable(slot, [kpiCard("Wire Health", sm.cleanWire ? "CLEAN (0 errs/drops)" : "DEGRADED", `${sm.physicalNics ?? 0} physical NICs`), kpiCard("Errors / Drops (5m /s)", `${sm.totalErrsPerSec ?? 0} / ${sm.totalDropsPerSec ?? 0}`, "Aggregate physical NIC rate")], ["Interface", "RX Err/s", "TX Err/s", "RX Drop/s", "TX Drop/s"], rows, (i) => [
      cellMono(i.device, true),
      el("span", { class: i.rxErrsPerSec ? "pill pill-warn" : "pill pill-ok", text: String(i.rxErrsPerSec) }),
      el("span", { class: i.txErrsPerSec ? "pill pill-warn" : "pill pill-ok", text: String(i.txErrsPerSec) }),
      el("span", { class: i.rxDropsPerSec ? "pill pill-warn" : "mono", text: String(i.rxDropsPerSec) }),
      el("span", { class: i.txDropsPerSec ? "pill pill-warn" : "mono", text: String(i.txDropsPerSec) }),
    ], "No physical NIC error/drop metrics reported.");
  });
}

function openSealLoop750Modal() {
  openLiveAuditModal("Loop 750 Landmark SHA-256 Executive Seal", "Generating tamper-evident SHA-256 attestation for Loop 750 Landmark…", "/v1/live/platform/seal-loop-750", "seal-loop-750", (slot, res) => {
    const sm = res.summary || {};
    const live = Object.entries(res.backendsLive || {});
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI 3.1 / Live MCP / Hub", `${res.openapiPaths ?? 0} / ${res.liveMcpTools ?? 0} / ${res.diagnosticsHubAudits ?? 0}`, String(res.milestone || "Loop-750")),
      kpiCard("SHA-256 Attestation", String(sm.sha256Short || "—"), `Sealed ${res.sealedAt || ""}`),
    ));
    slot.appendChild(buildTable(["Backend", "Live Status"], live.map(([k, v]) => [
      el("strong", { text: k }),
      el("span", { class: v ? "pill pill-ok" : "pill pill-warn", text: v ? "ONLINE" : "OFFLINE" }),
    ])));
  });
}

function openPodWorkingDirAndArgsAuditModal() {
  openLiveAuditModal("Container command, args & workingDir Audit", "Auditing Running container entrypoint overrides across namespaces…", "/v1/live/workloads/pod-working-dir-and-args-audit", "pod-working-dir-and-args-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Custom Command / Args", `${sm.customCommandCount ?? 0} / ${sm.customArgsCount ?? 0}`, `${sm.containersScanned ?? 0} containers scanned`), kpiCard("Custom WorkingDir", String(sm.customWorkingDirCount ?? 0), "Runtime entrypoint override map")], ["Namespace", "Containers", "Custom Cmd", "Custom Args", "WorkingDir"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.customCommand),
      cellMono(String(r.customArgs)),
      cellMono(String(r.customWorkingDir)),
    ], "No running containers found.");
  });
}

function openPodRunasUserZeroWatchModal() {
  openLiveAuditModal("Container Explicit runAsUser: 0 (UID 0) Watch", "Auditing Running containers explicitly requesting UID 0 root…", "/v1/live/security/pod-runas-user-zero-watch", "pod-runas-user-zero-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Non-System UID 0 Containers", String(sm.nonSystemUid0Containers ?? 0), sm.zeroAppUid0 ? "Zero app explicit UID 0" : "Review app UID 0 containers"), kpiCard("Explicit Non-Root / UID 0", `${sm.explicitNonRootUidContainers ?? 0} / ${sm.explicitUid0Containers ?? 0}`, `${sm.containersScanned ?? 0} containers scanned`)], ["Namespace", "Scope", "Containers", "Explicit UID 0", "Explicit Non-Root"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { class: r.systemExempt ? "pill pill-info" : "pill pill-ok", text: r.systemExempt ? "System" : "App" }),
      cellMono(String(r.containers)),
      el("span", { class: (r.explicitUid0 && !r.systemExempt) ? "pill pill-warn" : "mono", text: String(r.explicitUid0) }),
      cellPill(r.explicitNonRootUid, "ok"),
    ], "No running containers found.");
  });
}

function openLonghornReplicaHealthRatioModal() {
  openLiveAuditModal("Longhorn Node Storage Pool Capacity Profiler", "Querying Longhorn node storage capacity, used & reserved bytes…", "/v1/live/storage/longhorn-replica-health-ratio", "longhorn-replica-health-ratio", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.nodes || [];
    renderAuditKpiTable(slot, [kpiCard("Pool Used / Capacity", `${sm.totalUsedGiB ?? 0} / ${sm.totalCapacityGiB ?? 0} GiB`, `${sm.poolUsedPct ?? 0}% used`), kpiCard("Reserved / Health", `${sm.totalReservedGiB ?? 0} GiB`, sm.healthy ? "Below 85% pool threshold" : "High storage utilization")], ["Node", "Capacity GiB", "Used GiB", "Reserved GiB", "Free GiB", "Used %"], rows, (n) => [
      cellMono(n.node, true),
      el("span", { class: "mono", text: `${n.capacityGiB} GiB` }),
      el("span", { class: "pill pill-info", text: `${n.usedGiB} GiB` }),
      el("span", { class: "mono", text: `${n.reservedGiB} GiB` }),
      el("span", { class: "mono", text: `${n.freeGiB} GiB` }),
      el("span", { class: n.usedPct >= 85 ? "pill pill-warn" : "pill pill-ok", text: `${n.usedPct}%` }),
    ], "No Longhorn node storage metrics reported.");
  });
}

function openHostFilesystemInodePressureTopModal() {
  openLiveAuditModal("Bare-Metal Filesystem Inode Pressure Watch", "Querying ext4/xfs mounted filesystem inode utilization %…", "/v1/live/host/filesystem-inode-pressure-top", "host-filesystem-inode-pressure-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.mounts || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Inode Used %", `${sm.peakInodeUsedPct ?? 0}%`, `${sm.mountsScanned ?? 0} mounts scanned`), kpiCard("Top Mountpoint", String(sm.topMount ?? "—"), sm.healthy ? "Healthy (<80% inodes)" : "Inode exhaustion risk")], ["Mountpoint", "Device", "FS Type", "Inode Used %"], rows, (m) => [
      cellMono(m.mountpoint, true),
      cellMono(m.device),
      cellMono(m.fstype),
      el("span", { class: m.inodeUsedPct >= 80 ? "pill pill-warn" : "pill pill-ok", text: `${m.inodeUsedPct}%` }),
    ], "No filesystem inode metrics reported.");
  });
}

function openPodResourceRequestsRatioMatrixModal() {
  openLiveAuditModal("Container CPU+RAM Requests Coverage Matrix", "Auditing Running containers for explicit CPU & memory requests…", "/v1/live/workloads/pod-resource-requests-ratio-matrix", "pod-resource-requests-ratio-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Both CPU+RAM Requests", `${sm.bothRequestsPct ?? 100}%`, `${sm.bothRequestsCount ?? 0} / ${sm.containersScanned ?? 0} containers`), kpiCard("Partial / No Requests", `${sm.partialRequestsCount ?? 0} / ${sm.noRequestsCount ?? 0}`, "Scheduling & OOM predictability")], ["Namespace", "Containers", "Both", "Partial", "None"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.bothRequests, "ok"),
      cellMono(String(r.partialRequests)),
      el("span", { class: r.noRequests ? "pill pill-warn" : "mono", text: String(r.noRequests) }),
    ], "No running containers found.");
  });
}

function openPodHostAliasesAuditModal() {
  openLiveAuditModal("Pod spec.hostAliases (/etc/hosts) Watchdog", "Auditing Running pods injecting static /etc/hosts overrides…", "/v1/live/security/pod-host-aliases-audit", "pod-host-aliases-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Pods with hostAliases", String(sm.podsWithHostAliases ?? 0), sm.cleanDnsOnly ? "Pure cluster DNS (0 overrides)" : `${sm.aliasEntriesTotal ?? 0} static entries`), kpiCard("Running Pods Scanned", String(sm.runningPods ?? 0), "DNS spoofing / drift guardrail")], ["Namespace", "Pods", "With hostAliases", "Entries"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      el("span", { class: r.withHostAliases ? "pill pill-warn" : "pill pill-ok", text: String(r.withHostAliases) }),
      cellMono(String(r.aliasEntries)),
    ], "No running pods found.");
  });
}

function openServiceHeadlessVsClusteripMatrixModal() {
  openLiveAuditModal("Service Headless vs ClusterIP Matrix", "Auditing Kubernetes Service clusterIP=None vs standard ClusterIP…", "/v1/live/network/service-headless-vs-clusterip-matrix", "service-headless-vs-clusterip-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Headless / ClusterIP", `${sm.headlessCount ?? 0} / ${sm.clusterIpCount ?? 0}`, `${sm.headlessPct ?? 0}% headless`), kpiCard("Services Total / Other", `${sm.servicesTotal ?? 0} / ${sm.otherTypesCount ?? 0}`, "StatefulSet DNS vs VIP services")], ["Namespace", "Services", "Headless", "ClusterIP", "Other"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.services)),
      cellPill(r.headless),
      cellMono(String(r.clusterIP)),
      cellMono(String(r.otherTypes)),
    ], "No services found.");
  });
}

function openPromTargetsScrapeTimeoutPctModal() {
  openLiveAuditModal("Prometheus Scrape 15s Timeout Budget %", "Querying max by (job) (scrape_duration_seconds) vs 15s budget…", "/v1/live/observability/prom-targets-scrape-timeout-pct", "prom-targets-scrape-timeout-pct", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Peak 15s Budget Used", `${sm.peakBudget15sPct ?? 0}%`, sm.healthy ? "Ample scrape timeout headroom" : "Approaching timeout"), kpiCard("Slowest Job / Jobs", String(sm.slowestJob ?? "—"), `${sm.jobsMonitored ?? 0} scrape jobs`)], ["Job", "Max Duration (s)", "15s Budget Used %"], rows, (j) => [
      cellMono(j.job, true),
      el("span", { class: "mono", text: `${j.maxDurationSec}s` }),
      el("span", { class: j.budget15sUsedPct >= 50 ? "pill pill-warn" : "pill pill-ok", text: `${j.budget15sUsedPct}%` }),
    ], "No scrape timeout budget metrics reported.");
  });
}

function openHostMemoryAnonAndShmemWatchModal() {
  openLiveAuditModal("Bare-Metal AnonPages, Shmem & KernelStack GiB", "Querying Linux kernel AnonPages, Shmem, PageTables & KernelStack bytes…", "/v1/live/host/memory-anon-and-shmem-watch", "host-memory-anon-and-shmem-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.segments || [];
    renderAuditKpiTable(slot, [kpiCard("AnonPages / Shmem", `${sm.anonPagesGiB ?? 0} / ${sm.shmemGiB ?? 0} GiB`, String(sm.node || "swirl-node-01")), kpiCard("PageTables / KernelStack", `${sm.pageTablesGiB ?? 0} / ${sm.kernelStackGiB ?? 0} GiB`, "Kernel overhead footprint")], ["Node", "Kernel Segment", "GiB"], rows, (m) => [
      cellMono(m.node, true),
      cellMono(m.segment),
      el("span", { class: "pill pill-info", text: `${m.gib} GiB` }),
    ], "No kernel memory segment metrics reported.");
  });
}

function openSeal700McpModal() {
  openLiveAuditModal("Historic 700 Live MCP Tools SHA-256 Seal", "Generating tamper-evident SHA-256 attestation for 700 Live Read-Only MCP Tools…", "/v1/live/platform/seal-700-mcp", "seal-700-mcp", (slot, res) => {
    const sm = res.summary || {};
    const live = Object.entries(res.backendsLive || {});
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI 3.1 / Live MCP / Hub", `${res.openapiPaths ?? 0} / ${res.liveMcpTools ?? 0} / ${res.diagnosticsHubAudits ?? 0}`, String(res.milestone || "700-MCP")),
      kpiCard("SHA-256 Attestation", String(sm.sha256Short || "—"), `Sealed ${res.sealedAt || ""}`),
    ));
    slot.appendChild(buildTable(["Backend", "Live Status"], live.map(([k, v]) => [
      el("strong", { text: k }),
      el("span", { class: v ? "pill pill-ok" : "pill pill-warn", text: v ? "ONLINE" : "OFFLINE" }),
    ])));
  });
}

function openPodImageRegistryDomainsModal() {
  openLiveAuditModal("Container Image Registry Domains Inventory", "Grouping Running container images by registry host domain…", "/v1/live/workloads/pod-image-registry-domains", "pod-image-registry-domains", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.registries || [];
    renderAuditKpiTable(slot, [kpiCard("Distinct Registries / Containers", `${sm.distinctRegistries ?? 0} / ${sm.containersScanned ?? 0}`, "Supply-chain image origin map"), kpiCard("Top Registry Host", String(sm.topRegistry ?? "—"), "Highest running container share")], ["Registry Domain", "Containers", "Unique Images", "Share %"], rows, (r) => [
      cellMono(r.registry, true),
      cellPill(r.containers),
      cellMono(String(r.uniqueImages)),
      el("span", { class: "mono", text: `${r.sharePct}%` }),
    ], "No running containers found.");
  });
}

function openPodReadonlySecretMountsModal() {
  openLiveAuditModal("Pod Secret VolumeMounts ReadOnly Audit", "Auditing Running pod secret volumeMounts for readOnly: true hardening…", "/v1/live/security/pod-readonly-secret-mounts", "pod-readonly-secret-mounts", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("ReadOnly Secret Mount Rate", `${sm.readOnlyPct ?? 100}%`, `${sm.readOnlyMounts ?? 0} / ${sm.secretMountsTotal ?? 0} mounts`), kpiCard("Without explicit readOnly", String(sm.writableFlagMounts ?? 0), "Explicit readOnly:true best practice")], ["Namespace", "Secret Mounts", "ReadOnly", "Writable Flag"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.secretMounts)),
      cellPill(r.readOnly, "ok"),
      el("span", { class: r.writableFlag ? "pill pill-warn" : "mono", text: String(r.writableFlag) }),
    ], "No secret volume mounts found.");
  });
}

function openPvcCapacityBucketsHistogramModal() {
  openLiveAuditModal("PVC Requested Capacity Tier Histogram", "Grouping cluster PersistentVolumeClaims across requested GiB size tiers…", "/v1/live/storage/pvc-capacity-buckets-histogram", "pvc-capacity-buckets-histogram", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.buckets || [];
    renderAuditKpiTable(slot, [kpiCard("Total PVCs / Requested GiB", `${sm.pvcsTotal ?? 0} PVCs / ${sm.totalRequestedGiB ?? 0} GiB`, "Cluster storage allocation tiers"), kpiCard("Large PVCs (>50 GiB)", String(sm.largePvcsOver50Gi ?? 0), "High-capacity persistent claims")], ["Size Tier", "PVCs", "Total Requested GiB"], rows, (b) => [
      cellMono(b.bucket, true),
      cellPill(b.pvcs),
      el("span", { class: "mono", text: `${b.totalGiB} GiB` }),
    ], "No PVCs found.");
  });
}

function openPromTargetsScrapeErrorsRateModal() {
  openLiveAuditModal("Prometheus Per-Job Scrape Errors Watch", "Querying down Prometheus targets (up == 0) across all scrape jobs…", "/v1/live/observability/prom-targets-scrape-errors-rate", "prom-targets-scrape-errors-rate", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Down Targets / Error Rate", `${sm.downTargetsTotal ?? 0} (${sm.fleetErrorPct ?? 0}%)`, sm.zeroScrapeErrors ? "Zero scrape failures" : "Investigate down targets"), kpiCard("Targets / Jobs Monitored", `${sm.targetsTotal ?? 0} / ${sm.jobsMonitored ?? 0}`, "Fleet scrape telemetry health")], ["Job", "Total Targets", "Down Targets", "Error %"], rows, (j) => [
      cellMono(j.job, true),
      cellMono(String(j.totalTargets)),
      el("span", { class: j.downTargets ? "pill pill-warn" : "pill pill-ok", text: String(j.downTargets) }),
      el("span", { class: "mono", text: `${j.errorPct}%` }),
    ], "No scrape job error metrics reported.");
  });
}

function openPodStartupAndLivenessThresholdsModal() {
  openLiveAuditModal("Liveness Probe Thresholds & Timeouts Audit", "Auditing Running container livenessProbe failureThreshold & timeoutSeconds…", "/v1/live/workloads/pod-startup-and-liveness-thresholds", "pod-startup-and-liveness-thresholds", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Liveness Probes Scanned", `${sm.withLivenessProbe ?? 0} / ${sm.containersScanned ?? 0}`, "Running containers"), kpiCard("Tight Thresholds (<=1 / <=1s)", `${sm.tightFailureThresholdLe1 ?? 0} / ${sm.tightTimeoutLe1s ?? 0}`, "Flapping risk indicators")], ["Namespace", "Containers", "With Liveness", "Failure<=1", "Timeout<=1s"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.withLiveness),
      el("span", { class: r.tightFailureThreshold ? "pill pill-warn" : "mono", text: String(r.tightFailureThreshold) }),
      cellMono(String(r.tightTimeout1s)),
    ], "No running containers found.");
  });
}

function openPodHostpathRootExposureModal() {
  openLiveAuditModal("Pod hostPath Sensitive Root Exposure Watch", "Auditing Running pod hostPath volumes targeting /, /etc, /proc, /sys & sockets…", "/v1/live/security/pod-hostpath-root-exposure", "pod-hostpath-root-exposure", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Non-System Sensitive Paths", String(sm.nonSystemSensitivePaths ?? 0), sm.zeroAppSensitiveHostPaths ? "Zero app sensitive hostPaths" : "Review app hostPath mounts"), kpiCard("Total hostPath / Sensitive", `${sm.hostPathVolumesTotal ?? 0} / ${sm.sensitiveRootPathsTotal ?? 0}`, "Across all running pods")], ["Namespace", "Scope", "hostPath Vols", "Sensitive Roots"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { class: r.systemExempt ? "pill pill-info" : "pill pill-ok", text: r.systemExempt ? "System" : "App" }),
      cellMono(String(r.hostPathVolumes)),
      el("span", { class: (r.sensitiveRootPaths && !r.systemExempt) ? "pill pill-warn" : "mono", text: String(r.sensitiveRootPaths) }),
    ], "No hostPath volumes found.");
  });
}

function openIngressBackendPortTypesModal() {
  openLiveAuditModal("Ingress Backend Port Types & TLS Secrets Matrix", "Auditing Ingress named vs numeric backend ports & TLS secretName coverage…", "/v1/live/network/ingress-backend-port-types", "ingress-backend-port-types", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Named / Numeric Backend Ports", `${sm.namedBackendPorts ?? 0} / ${sm.numericBackendPorts ?? 0}`, `${sm.ingressesTotal ?? 0} ingresses total`), kpiCard("TLS Secret Coverage", `${sm.tlsSecretPct ?? 100}%`, `${sm.tlsWithSecretName ?? 0} with explicit secretName`)], ["Namespace", "Ingresses", "Named Ports", "Numeric Ports", "TLS Secret"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.ingresses)),
      cellPill(r.namedPorts),
      cellMono(String(r.numericPorts)),
      cellPill(r.tlsWithSecretName, "ok"),
    ], "No ingresses found.");
  });
}

function openPromTargetsScrapeStalenessWatchModal() {
  openLiveAuditModal("Prometheus Scrape Freshness & Staleness Watch", "Querying time() - max by (job) (timestamp(up)) across all scrape jobs…", "/v1/live/observability/prom-targets-scrape-staleness-watch", "prom-targets-scrape-staleness-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Max Scrape Lag", `${sm.maxLagSec ?? 0}s`, sm.allFresh ? "All jobs fresh (<120s)" : `${sm.staleJobsOver120s ?? 0} stale jobs`), kpiCard("Jobs Monitored", String(sm.jobsMonitored ?? 0), "Real-time scrape ingestion freshness")], ["Job", "Lag (sec)", "Status"], rows, (j) => [
      cellMono(j.job, true),
      el("span", { class: "mono", text: `${j.lagSec}s` }),
      el("span", { class: j.staleOver120s ? "pill pill-warn" : "pill pill-ok", text: j.staleOver120s ? "STALE" : "FRESH" }),
    ], "No scrape staleness metrics reported.");
  });
}

function openHostDiskReadWriteThroughputMbsModal() {
  openLiveAuditModal("Bare-Metal Disk Read & Write Throughput (MB/s)", "Querying 5m whole-device NVMe/SATA/MD Read & Write throughput (MB/s)…", "/v1/live/host/disk-read-write-throughput-mbs", "host-disk-read-write-throughput-mbs", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.devices || [];
    renderAuditKpiTable(slot, [kpiCard("Total Read / Write", `${sm.totalReadMBs ?? 0} / ${sm.totalWriteMBs ?? 0} MB/s`, `${sm.devicesMonitored ?? 0} block devices`), kpiCard("Busiest Device", String(sm.busiestDevice ?? "—"), "5m live block I/O throughput")], ["Device", "Read (MB/s)", "Write (MB/s)", "Total (MB/s)"], rows, (d) => [
      cellMono(d.device, true),
      el("span", { class: "mono", text: `${d.readMBs} MB/s` }),
      el("span", { class: "mono", text: `${d.writeMBs} MB/s` }),
      el("span", { class: "pill pill-info", text: `${d.totalMBs} MB/s` }),
    ], "No block device throughput metrics reported.");
  });
}

function openSeal900Modal() {
  openLiveAuditModal("HISTORIC 900 OpenAPI / 710 Live MCP / 553-Hub Seal", "Generating tamper-evident SHA-256 executive attestation for HISTORIC 900 OpenAPI paths…", "/v1/live/platform/seal-900", "seal-900", (slot, res) => {
    const sm = res.summary || {};
    const live = Object.entries(res.backendsLive || {});
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI 3.1 / Live MCP / Hub", `${res.openapiPaths ?? 0} / ${res.liveMcpTools ?? 0} / ${res.diagnosticsHubAudits ?? 0}`, String(res.milestone || "900-OpenAPI")),
      kpiCard("SHA-256 Attestation", String(sm.sha256Short || "—"), `Sealed ${res.sealedAt || ""}`),
    ));
    slot.appendChild(buildTable(["Backend", "Live Status"], live.map(([k, v]) => [
      el("strong", { text: k }),
      el("span", { class: v ? "pill pill-ok" : "pill pill-warn", text: v ? "ONLINE" : "OFFLINE" }),
    ])));
  });
}

function openPodContainerCountHistogramModal() {
  openLiveAuditModal("Pod Container Count & Sidecar Histogram", "Analyzing Running pod container count distribution & initContainers…", "/v1/live/workloads/pod-container-count-histogram", "pod-container-count-histogram", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("1 / 2 / 3+ Containers", `${sm.singleContainerPods ?? 0} / ${sm.twoContainerPods ?? 0} / ${sm.threePlusContainerPods ?? 0}`, `${sm.runningPods ?? 0} running pods`), kpiCard("Pods with initContainers", String(sm.podsWithInitContainers ?? 0), "Sidecar & init bootstrap topology")], ["Namespace", "Pods", "1 Ctr", "2 (Sidecar)", "3+ Multi", "With Init"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      cellPill(r.singleContainer, "ok"),
      cellPill(r.twoContainers),
      cellMono(String(r.threePlus)),
      cellMono(String(r.withInit)),
    ], "No running pods found.");
  });
}

function openPodFsgroupPolicyMatrixModal() {
  openLiveAuditModal("Pod fsGroup & fsGroupChangePolicy Matrix", "Auditing Running pod securityContext.fsGroup & OnRootMismatch fast-mount adoption…", "/v1/live/security/pod-fsgroup-policy-matrix", "pod-fsgroup-policy-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("OnRootMismatch Fast-Mount %", `${sm.fastMountPct ?? 100}%`, `${sm.onRootMismatchCount ?? 0} / ${sm.podsWithFsGroup ?? 0} fsGroup pods`), kpiCard("Always Chown / Total Running", `${sm.alwaysPolicyCount ?? 0} / ${sm.runningPods ?? 0}`, "Volume startup latency hygiene")], ["Namespace", "Pods", "With fsGroup", "OnRootMismatch", "Always"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      cellMono(String(r.withFsGroup)),
      cellPill(r.onRootMismatch, "ok"),
      cellMono(String(r.alwaysPolicy)),
    ], "No running pods found.");
  });
}

function openPvcLabelsAndAnnotationsHygieneModal() {
  openLiveAuditModal("PVC Ownership Labels & Annotations Hygiene", "Auditing cluster PVCs for app ownership labels & annotations…", "/v1/live/storage/pvc-labels-and-annotations-hygiene", "pvc-labels-and-annotations-hygiene", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("App-Labeled PVC Rate", `${sm.labeledPct ?? 100}%`, `${sm.appLabeledCount ?? 0} / ${sm.pvcsTotal ?? 0} PVCs`), kpiCard("Unlabeled / Annotated", `${sm.unlabeledCount ?? 0} / ${sm.withAnnotationsCount ?? 0}`, "Storage FinOps ownership metadata")], ["Namespace", "PVCs", "App-Labeled", "Unlabeled", "Annotated"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pvcs)),
      cellPill(r.appLabeled, "ok"),
      el("span", { class: r.unlabeled ? "pill pill-warn" : "mono", text: String(r.unlabeled) }),
      cellMono(String(r.withAnnotations)),
    ], "No PVCs found.");
  });
}

function openHostCpuLoadAveragePerCoreModal() {
  openLiveAuditModal("Bare-Metal Load Average Per Logical Core", "Querying 1m/5m/15m Linux load averages normalized by logical CPU cores…", "/v1/live/host/cpu-load-average-per-core", "host-cpu-load-average-per-core", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.windows || [];
    renderAuditKpiTable(slot, [kpiCard("Load 1m / 5m / 15m", `${sm.load1 ?? 0} / ${sm.load5 ?? 0} / ${sm.load15 ?? 0}`, `${sm.logicalCores ?? 1} logical cores (${sm.node || "swirl-node-01"})`), kpiCard("5m Load Per Core", String(sm.load5PerCore ?? 0), sm.saturated ? "Saturation (>=1.0/core)" : "Healthy headroom (<1.0/core)")], ["Node", "Window", "Load Average", "Load / Core"], rows, (w) => [
      cellMono(w.node, true),
      cellMono(w.window),
      cellPill(w.load),
      el("span", { class: w.perCore >= 1.0 ? "pill pill-warn" : "pill pill-ok", text: String(w.perCore) }),
    ], "No host load average metrics reported.");
  });
}

function openDeploymentMaxSurgeUnavailableAuditModal() {
  openLiveAuditModal("Deployment RollingUpdate Zero-Downtime Audit", "Auditing Deployment RollingUpdate maxUnavailable=0 vs Recreate strategies…", "/v1/live/workloads/deployment-max-surge-unavailable-audit", "deployment-max-surge-unavailable-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Rolling Strategy Rate", `${sm.rollingPct ?? 100}%`, `${sm.zeroMaxUnavailableCount ?? 0} zero-unavail · ${sm.rollingStandardCount ?? 0} rolling`), kpiCard("Recreate Deployments", String(sm.recreateCount ?? 0), `${sm.deploymentsTotal ?? 0} deployments total`)], ["Namespace", "Deploys", "maxUnavail=0", "Rolling", "Recreate"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.deployments)),
      cellPill(r.zeroMaxUnavailable, "ok"),
      cellMono(String(r.rollingDefault)),
      el("span", { class: r.recreate ? "pill pill-info" : "mono", text: String(r.recreate) }),
    ], "No deployments found.");
  });
}

function openPodRunasGroupAndFsgroupAuditModal() {
  openLiveAuditModal("Container Explicit runAsGroup Audit", "Auditing Running containers explicit runAsGroup (non-root GID vs GID 0)…", "/v1/live/security/pod-runas-group-and-fsgroup-audit", "pod-runas-group-and-fsgroup-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Explicit Non-Root GID Rate", `${sm.explicitNonRootGidPct ?? 0}%`, `${sm.explicitNonRootGidCount ?? 0} / ${sm.containersScanned ?? 0} containers`), kpiCard("GID 0 / Unspecified", `${sm.explicitGid0Count ?? 0} / ${sm.unspecifiedGidCount ?? 0}`, "Linux group isolation posture")], ["Namespace", "Containers", "Non-Root GID", "GID 0", "Unspecified"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.nonRootGid, "ok"),
      el("span", { class: r.gid0 ? "pill pill-warn" : "mono", text: String(r.gid0) }),
      cellMono(String(r.unspecified)),
    ], "No running containers found.");
  });
}

function openServiceEndpointsBalanceRatioModal() {
  openLiveAuditModal("Endpoints HA Fan-Out Balance Ratio", "Auditing Kubernetes Endpoints >=2 ready IPs vs single vs zero ready…", "/v1/live/network/service-endpoints-balance-ratio", "service-endpoints-balance-ratio", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("HA Balanced (>=2 Ready)", `${sm.haTwoPlusCount ?? 0} (${sm.haBalancedPct ?? 0}%)`, `${sm.endpointsTotal ?? 0} endpoints total`), kpiCard("Single / Zero Ready", `${sm.singleReadyCount ?? 0} / ${sm.zeroReadyCount ?? 0}`, "Service redundancy footprint")], ["Namespace", "Endpoints", "HA (>=2)", "Single (1)", "Zero (0)"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.endpoints)),
      cellPill(r.haTwoPlus, "ok"),
      cellMono(String(r.singleReady)),
      el("span", { class: r.zeroReady ? "pill pill-warn" : "mono", text: String(r.zeroReady) }),
    ], "No endpoints found.");
  });
}

function openPromTargetsScrapeSeriesPerJobModal() {
  openLiveAuditModal("Prometheus Per-Job Kept Series Share (%)", "Querying sum by (job) (scrape_samples_post_metric_relabeling) cardinality…", "/v1/live/observability/prom-targets-scrape-series-per-job", "prom-targets-scrape-series-per-job", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Total Kept Samples / Jobs", `${sm.totalKeptSamples ?? 0} / ${sm.jobsMonitored ?? 0}`, "Post-relabel TSDB ingestion"), kpiCard("Top Cardinality Job", `${sm.topJob ?? "—"} (${sm.topJobSharePct ?? 0}%)`, "Largest time-series contributor")], ["Job", "Kept Samples", "Share (%)"], rows, (j) => [
      cellMono(j.job, true),
      cellPill(j.keptSamples),
      el("span", { class: "mono", text: `${j.sharePct}%` }),
    ], "No scrape series share metrics reported.");
  });
}

function openHostNetworkTcpEstabAndListenWatchModal() {
  openLiveAuditModal("Bare-Metal Kernel TCP Established & Opens/s", "Querying Linux kernel TCP CurrEstab, Active/Passive Opens & In/Out Segs…", "/v1/live/host/network-tcp-estab-and-listen-watch", "host-network-tcp-estab-and-listen-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("TCP CurrEstab", String(sm.currEstab ?? 0), String(sm.node || "swirl-node-01")), kpiCard("Active / Passive Opens/s", `${sm.activeOpensPerSec ?? 0} / ${sm.passiveOpensPerSec ?? 0}`, `In ${sm.inSegsPerSec ?? 0} · Out ${sm.outSegsPerSec ?? 0} segs/s`)], ["Node", "TCP Signal", "Value", "Unit"], rows, (m) => [
      cellMono(m.node, true),
      cellMono(m.signal),
      cellPill(m.value),
      cellMono(m.unit),
    ], "No kernel TCP metrics reported.");
  });
}

function openStatefulsetVolumeClaimTemplatesModal() {
  openLiveAuditModal("StatefulSet VolumeClaimTemplates & GiB Audit", "Inspecting StatefulSet volumeClaimTemplates, projected GiB & podManagementPolicy…", "/v1/live/workloads/statefulset-volume-claim-templates", "statefulset-volume-claim-templates", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("StatefulSets / VCTs", `${sm.statefulSetsTotal ?? 0} / ${sm.volumeClaimTemplatesTotal ?? 0}`, `${sm.parallelPolicyCount ?? 0} Parallel policy`), kpiCard("Projected VCT Capacity", `${sm.projectedTotalGiB ?? 0} GiB`, "Replicas × claim template size")], ["Namespace", "StatefulSets", "VCTs", "Parallel", "Projected GiB"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.statefulSets)),
      cellPill(r.vctCount),
      cellMono(String(r.parallelPolicy)),
      el("span", { class: "mono", text: `${r.projectedGiB} GiB` }),
    ], "No StatefulSets found.");
  });
}

function openPodProjectedVolumeSourcesModal() {
  openLiveAuditModal("Pod Projected Volume Sources Audit", "Auditing Running pod projected volumes (bound SA token, configMap, secret, downwardAPI)…", "/v1/live/security/pod-projected-volume-sources", "pod-projected-volume-sources", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Projected Volumes / Bound Tokens", `${sm.projectedVolumesTotal ?? 0} / ${sm.boundSaTokenSources ?? 0}`, "Time-bound ServiceAccount tokens"), kpiCard("CM / Secret / DownwardAPI", `${sm.configMapSources ?? 0} / ${sm.secretSources ?? 0} / ${sm.downwardApiSources ?? 0}`, "Projected source composition")], ["Namespace", "Projected Vols", "SA Tokens", "ConfigMaps", "Secrets", "DownwardAPI"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.projectedVolumes)),
      cellPill(r.saTokenSources, "ok"),
      cellMono(String(r.configMapSources)),
      cellMono(String(r.secretSources)),
      cellMono(String(r.downwardApiSources)),
    ], "No projected volumes found.");
  });
}

function openIngressHostTlsSanCoverageModal() {
  openLiveAuditModal("Ingress Hostname TLS SAN Coverage Matrix", "Auditing Ingress routed hosts matched by explicit spec.tls[].hosts SAN blocks…", "/v1/live/network/ingress-host-tls-san-coverage", "ingress-host-tls-san-coverage", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("TLS SAN Coverage", `${sm.sanCoveragePct ?? 100}%`, `${sm.tlsMatchedHosts ?? 0} / ${sm.routedHostsTotal ?? 0} routed hosts`), kpiCard("Unmatched Hosts", String(sm.unmatchedHosts ?? 0), "Missing explicit TLS host entry")], ["Namespace", "Routed Hosts", "TLS Matched", "Unmatched"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.routedHosts)),
      cellPill(r.tlsMatchedHosts, "ok"),
      el("span", { class: r.unmatchedHosts ? "pill pill-warn" : "mono", text: String(r.unmatchedHosts) }),
    ], "No routed ingress hosts found.");
  });
}

function openPromTargetsScrapeSampleLimitHeadroomModal() {
  openLiveAuditModal("Prometheus Peak Single-Target Samples Watch", "Querying max by (job) (scrape_samples_scraped) for cardinality spikes…", "/v1/live/observability/prom-targets-scrape-sample-limit-headroom", "prom-targets-scrape-sample-limit-headroom", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Single-Target Samples", String(sm.peakSingleTargetSamples ?? 0), sm.healthy ? "Below 100k spike ceiling" : "Cardinality spike warning"), kpiCard("Top Job / Jobs Monitored", String(sm.topJob ?? "—"), `${sm.jobsMonitored ?? 0} scrape jobs`)], ["Job", "Max Target Samples", "Spike (>=50k)"], rows, (j) => [
      cellMono(j.job, true),
      cellPill(j.maxTargetSamples),
      el("span", { class: j.over50kSpike ? "pill pill-warn" : "pill pill-ok", text: j.over50kSpike ? "HIGH" : "OK" }),
    ], "No single-target sample metrics reported.");
  });
}

function openHostMemorySlabReclaimableRatioModal() {
  openLiveAuditModal("Bare-Metal Kernel Slab Reclaimable Memory", "Querying Linux kernel Slab, SReclaimable & SUnreclaim memory bytes…", "/v1/live/host/memory-slab-reclaimable-ratio", "host-memory-slab-reclaimable-ratio", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.segments || [];
    renderAuditKpiTable(slot, [kpiCard("Slab Total / Reclaimable %", `${sm.slabTotalGiB ?? 0} GiB (${sm.reclaimablePct ?? 0}%)`, String(sm.node || "swirl-node-01")), kpiCard("Reclaimable / Unreclaimable", `${sm.reclaimableGiB ?? 0} / ${sm.unreclaimableGiB ?? 0} GiB`, "Kernel dentry/inode cache health")], ["Node", "Slab Segment", "GiB"], rows, (m) => [
      cellMono(m.node, true),
      cellMono(m.segment),
      el("span", { class: "pill pill-info", text: `${m.gib} GiB` }),
    ], "No kernel slab memory metrics reported.");
  });
}

function openDaemonsetUpdateStrategyAuditModal() {
  openLiveAuditModal("DaemonSet UpdateStrategy & Readiness Audit", "Auditing DaemonSet RollingUpdate vs OnDelete & readiness across namespaces…", "/v1/live/workloads/daemonset-update-strategy-audit", "daemonset-update-strategy-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("RollingUpdate Rate", `${sm.rollingPct ?? 100}%`, `${sm.rollingUpdateCount ?? 0} rolling · ${sm.onDeleteCount ?? 0} OnDelete`), kpiCard("Fully Ready DaemonSets", `${sm.fullyReadyCount ?? 0} / ${sm.daemonSetsTotal ?? 0}`, "Node-agent fleet health")], ["Namespace", "DaemonSets", "Rolling", "OnDelete", "Fully Ready"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.daemonSets)),
      cellPill(r.rollingUpdate, "ok"),
      cellMono(String(r.onDelete)),
      cellPill(r.fullyReady),
    ], "No DaemonSets found.");
  });
}

function openPodVolumeTypesSecurityAuditModal() {
  openLiveAuditModal("Cluster Pod Volume Source Types Audit", "Grouping all Running pod volumes by source type (projected, emptyDir, PVC, hostPath)…", "/v1/live/security/pod-volume-types-security-audit", "pod-volume-types-security-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.types || [];
    renderAuditKpiTable(slot, [kpiCard("Volumes / Distinct Types", `${sm.volumesTotal ?? 0} / ${sm.distinctTypes ?? 0}`, "Across all running pods"), kpiCard("Projected / hostPath", `${sm.projectedCount ?? 0} / ${sm.hostPathCount ?? 0}`, "Modern projected vs host mounts")], ["Volume Type", "Count", "Share (%)"], rows, (t) => [
      cellMono(t.volumeType, true),
      cellPill(t.count),
      el("span", { class: "mono", text: `${t.sharePct}%` }),
    ], "No pod volumes found.");
  });
}

function openNetworkpolicyPodSelectorCoverageModal() {
  openLiveAuditModal("NetworkPolicy Selector & Egress Coverage", "Auditing NetworkPolicies for blanket podSelector={} vs targeted & Egress rules…", "/v1/live/network/networkpolicy-pod-selector-coverage", "networkpolicy-pod-selector-coverage", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Policies / Protected NS", `${sm.policiesTotal ?? 0} / ${sm.namespacesProtected ?? 0}`, `${sm.blanketAllPodsPolicies ?? 0} blanket · ${sm.targetedPolicies ?? 0} targeted`), kpiCard("Egress-Enforcing Policies", String(sm.egressEnforcingPolicies ?? 0), "Zero-trust egress posture")], ["Namespace", "Policies", "Blanket {}", "Targeted", "Egress Rules"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.policies)),
      cellPill(r.blanketAllPods, "ok"),
      cellMono(String(r.targetedSelector)),
      cellPill(r.enforcesEgress),
    ], "No NetworkPolicies found.");
  });
}

function openPromTargetsByScrapeJobHealthModal() {
  openLiveAuditModal("Prometheus Scrape Job Density & Latency", "Querying target count, avg samples/target & avg scrape ms per job…", "/v1/live/observability/prom-targets-by-scrape-job-health", "prom-targets-by-scrape-job-health", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Jobs / Targets Total", `${sm.jobsMonitored ?? 0} / ${sm.targetsTotal ?? 0}`, "Active Prometheus scrape matrix"), kpiCard("Heaviest Avg Job", `${sm.heaviestAvgJob ?? "—"} (${sm.heaviestAvgSamples ?? 0})`, "Highest avg samples per target")], ["Job", "Targets", "Avg Samples/Tgt", "Avg Latency (ms)"], rows, (j) => [
      cellMono(j.job, true),
      cellMono(String(j.targets)),
      cellPill(j.avgSamplesPerTarget),
      el("span", { class: "mono", text: `${j.avgDurationMs} ms` }),
    ], "No scrape job health metrics reported.");
  });
}

function openHostNetworkUdpAndIcmpRateModal() {
  openLiveAuditModal("Bare-Metal Kernel UDP & ICMP Rates", "Querying 5m Linux kernel UDP datagrams, UDP errors & ICMP packet rates…", "/v1/live/host/network-udp-and-icmp-rate", "host-network-udp-and-icmp-rate", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("UDP In / Out / Errors", `${sm.udpInPerSec ?? 0} / ${sm.udpOutPerSec ?? 0} / ${sm.udpInErrorsPerSec ?? 0}/s`, sm.cleanUdp ? "Zero UDP input errors" : "UDP error rate active"), kpiCard("ICMP In / Out", `${sm.icmpInPerSec ?? 0} / ${sm.icmpOutPerSec ?? 0}/s`, String(sm.node || "swirl-node-01"))], ["Node", "Kernel Signal", "Rate (/s)"], rows, (m) => [
      cellMono(m.node, true),
      cellMono(m.signal),
      el("span", { class: "pill pill-info", text: `${m.ratePerSec}/s` }),
    ], "No UDP/ICMP metrics reported.");
  });
}

function openCronjobScheduleAndSuspendAuditModal() {
  openLiveAuditModal("CronJob Active/Suspended & Concurrency Audit", "Auditing CronJobs active vs suspended state & concurrencyPolicy…", "/v1/live/workloads/cronjob-schedule-and-suspend-audit", "cronjob-schedule-and-suspend-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Active / Suspended CronJobs", `${sm.activeCount ?? 0} / ${sm.suspendedCount ?? 0}`, `${sm.cronJobsTotal ?? 0} CronJobs total`), kpiCard("Forbid / Allow Concurrency", `${sm.forbidConcurrencyCount ?? 0} / ${sm.allowConcurrencyCount ?? 0}`, "Overlap-prevention policy")], ["Namespace", "CronJobs", "Active", "Suspended", "Forbid"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.cronJobs)),
      cellPill(r.active, "ok"),
      el("span", { class: r.suspended ? "pill pill-warn" : "mono", text: String(r.suspended) }),
      cellPill(r.forbidConcurrency),
    ], "No CronJobs found.");
  });
}

function openPodHostIpcPidNetSummaryModal() {
  openLiveAuditModal("Unified Pod Kernel Isolation Scorecard", "Auditing Running pods hostNet/PID/IPC & hostUsers=false UserNS isolation…", "/v1/live/security/pod-host-ipc-pid-net-summary", "pod-host-ipc-pid-net-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Non-System HostNS Pods", String(sm.nonSystemHostNsPods ?? 0), sm.zeroAppHostNs ? "Zero app host-namespace leaks" : "Review app host-namespace pods"), kpiCard("UserNS Isolated / Any HostNS", `${sm.userNsIsolatedPods ?? 0} / ${sm.anyHostNsPods ?? 0}`, `${sm.runningPods ?? 0} running pods`)], ["Namespace", "Scope", "Pods", "Any HostNS", "UserNS", "Isolated"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { class: r.systemExempt ? "pill pill-info" : "pill pill-ok", text: r.systemExempt ? "System" : "App" }),
      cellMono(String(r.pods)),
      el("span", { class: (r.anyHostNs && !r.systemExempt) ? "pill pill-warn" : "mono", text: String(r.anyHostNs) }),
      cellPill(r.userNsIsolated, "ok"),
      cellMono(String(r.fullyIsolated)),
    ], "No running pods found.");
  });
}

function openPvcUnboundAndTerminatingWatchModal() {
  openLiveAuditModal("PVC Unbound & Stuck Terminating Watchdog", "Scanning PVCs for Pending/Lost phase or stuck deletionTimestamp finalizers…", "/v1/live/storage/pvc-unbound-and-terminating-watch", "pvc-unbound-and-terminating-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pvcs || [];
    renderAuditKpiTable(slot, [kpiCard("Bound / Total PVCs", `${sm.boundCount ?? 0} / ${sm.pvcsTotal ?? 0}`, sm.allHealthy ? "All PVCs bound & healthy" : "Attention required"), kpiCard("Unbound / Terminating", `${sm.unboundCount ?? 0} / ${sm.terminatingCount ?? 0}`, "Finalizer & binding watchdog")], ["Namespace", "PVC", "Phase", "Issue"], rows, (p) => [
      cellMono(p.namespace, true),
      cellMono(p.name),
      cellPill(p.phase, "warn"),
      cellMono(p.issue),
    ], "Zero Pending, Lost, or stuck Terminating PVCs across the cluster.", "ok");
  });
}

function openPromTargetsScrapeBodyAndMetaModal() {
  openLiveAuditModal("Prometheus Series Added vs Scraped Churn %", "Querying per-job scrape_series_added vs scrape_samples_scraped churn ratio…", "/v1/live/observability/prom-targets-scrape-body-and-meta", "prom-targets-scrape-body-and-meta", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Fleet Series Churn %", `${sm.fleetChurnPct ?? 0}%`, `${sm.totalSeriesAdded ?? 0} added / ${sm.totalSamplesScraped ?? 0} scraped`), kpiCard("Jobs Monitored", String(sm.jobsMonitored ?? 0), "TSDB cardinality churn ratio")], ["Job", "Series Added", "Samples Scraped", "Churn (%)"], rows, (j) => [
      cellMono(j.job, true),
      cellMono(String(j.seriesAdded)),
      cellMono(String(j.samplesScraped)),
      el("span", { class: j.churnPct > 5 ? "pill pill-warn" : "pill pill-info", text: `${j.churnPct}%` }),
    ], "No series churn metrics reported.");
  });
}

function openHostCpuEntropyAndBootUptimeModal() {
  openLiveAuditModal("Bare-Metal Entropy Pool & Boot Uptime", "Querying Linux kernel entropy pool bits & continuous uptime days…", "/v1/live/host/cpu-entropy-and-boot-uptime", "host-cpu-entropy-and-boot-uptime", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Entropy Available / Pool", `${sm.entropyAvailableBits ?? 0} / ${sm.entropyPoolBits ?? 256} bits`, sm.entropyFull ? "CSPRNG pool 100% full" : "Check entropy"), kpiCard("Continuous Boot Uptime", `${sm.uptimeDays ?? 0} days`, String(sm.node || "swirl-node-01"))], ["Node", "Signal", "Value", "Unit"], rows, (m) => [
      cellMono(m.node, true),
      cellMono(m.signal),
      cellPill(m.value),
      cellMono(m.unit),
    ], "No entropy/uptime metrics reported.");
  });
}

function openPodImagePullSecretsCoverageModal() {
  openLiveAuditModal("Pod imagePullSecrets Private Registry Coverage", "Auditing Running pods referencing spec.imagePullSecrets across namespaces…", "/v1/live/workloads/pod-image-pull-secrets-coverage", "pod-image-pull-secrets-coverage", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Pods with imagePullSecrets", `${sm.withPullSecretsPods ?? 0} (${sm.coveragePct ?? 0}%)`, `${sm.runningPods ?? 0} running pods`), kpiCard("Distinct Pull Secrets", String(sm.distinctPullSecrets ?? 0), "Private registry credential footprint")], ["Namespace", "Pods", "With PullSecrets", "Public Only"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      cellPill(r.withPullSecrets),
      cellMono(String(r.publicOnly)),
    ], "No running pods found.");
  });
}

function openPodReadonlyConfigmapMountsModal() {
  openLiveAuditModal("Pod ConfigMap Mounts ReadOnly Audit", "Auditing Running pod configMap volumeMounts for explicit readOnly: true…", "/v1/live/security/pod-readonly-configmap-mounts", "pod-readonly-configmap-mounts", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Explicit ReadOnly Rate", `${sm.readOnlyPct ?? 100}%`, `${sm.readOnlyMounts ?? 0} / ${sm.cmMountsTotal ?? 0} CM mounts`), kpiCard("Without explicit readOnly", String(sm.writableFlagMounts ?? 0), "Immutable config volume posture")], ["Namespace", "CM Mounts", "ReadOnly", "Writable Flag"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.cmMounts)),
      cellPill(r.readOnly, "ok"),
      cellMono(String(r.writableFlag)),
    ], "No ConfigMap volume mounts found.");
  });
}

function openServiceInternalTrafficPolicyModal() {
  openLiveAuditModal("Service InternalTrafficPolicy & DualStack Matrix", "Auditing Kubernetes Service internalTrafficPolicy & ipFamilyPolicy…", "/v1/live/network/service-internal-traffic-policy", "service-internal-traffic-policy", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Local / Cluster Policy", `${sm.localPolicyCount ?? 0} / ${sm.clusterPolicyCount ?? 0}`, `${sm.servicesTotal ?? 0} services total`), kpiCard("DualStack Services", String(sm.dualStackCount ?? 0), "IPv4/IPv6 family topology")], ["Namespace", "Services", "Local", "Cluster", "DualStack"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.services)),
      cellPill(r.localPolicy),
      cellMono(String(r.clusterPolicy)),
      cellMono(String(r.dualStack)),
    ], "No services found.");
  });
}

function openPromRuleEvalFailuresWatchModal() {
  openLiveAuditModal("Prometheus Rule Eval Failures & Missed Watch", "Querying prometheus_rule_evaluation_failures_total & iterations_missed…", "/v1/live/observability/prom-rule-eval-failures-watch", "prom-rule-eval-failures-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.groups || [];
    renderAuditKpiTable(slot, [kpiCard("Rule Eval Failures / Missed", `${sm.evalFailuresTotal ?? 0} / ${sm.missedIterationsTotal ?? 0}`, sm.allHealthy ? "Zero alert/recording rule errors" : "Investigate PromQL rules"), kpiCard("Rule Groups Monitored", String(sm.ruleGroups ?? 0), "Alerting & SLO recording reliability")], ["Rule Group", "Eval Failures", "Missed Iterations"], rows, (g) => [
      cellMono(g.ruleGroup, true),
      el("span", { class: g.evalFailures ? "pill pill-warn" : "pill pill-ok", text: String(g.evalFailures) }),
      el("span", { class: g.missedIterations ? "pill pill-warn" : "mono", text: String(g.missedIterations) }),
    ], "No rule group metrics reported.");
  });
}

function openHostMemoryHugepagesAndVmallocWatchModal() {
  openLiveAuditModal("Bare-Metal ECC Corruption, Vmalloc & DirectMap", "Querying HardwareCorrupted, VmallocUsed, DirectMap2M & DirectMap1G…", "/v1/live/host/memory-hugepages-and-vmalloc-watch", "host-memory-hugepages-and-vmalloc-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.segments || [];
    renderAuditKpiTable(slot, [kpiCard("HardwareCorrupted RAM", `${sm.hardwareCorruptedGiB ?? 0} GiB`, sm.zeroEccCorruption ? "Zero ECC memory corruption" : "Hardware ECC alert"), kpiCard("Vmalloc / DirectMap 1G+2M", `${sm.vmallocUsedGiB ?? 0} GiB`, `1G: ${sm.directMap1GGiB ?? 0} · 2M: ${sm.directMap2MGiB ?? 0} GiB`)], ["Node", "Kernel Segment", "GiB"], rows, (m) => [
      cellMono(m.node, true),
      cellMono(m.segment),
      el("span", { class: "pill pill-info", text: `${m.gib} GiB` }),
    ], "No kernel hardware memory metrics reported.");
  });
}

function openSealLoop800Modal() {
  openLiveAuditModal("Loop 800 Landmark SHA-256 Executive Seal", "Generating tamper-evident SHA-256 attestation for Loop 800 Landmark…", "/v1/live/platform/seal-loop-800", "seal-loop-800", (slot, res) => {
    const sm = res.summary || {};
    const live = Object.entries(res.backendsLive || {});
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI 3.1 / Live MCP / Hub", `${res.openapiPaths ?? 0} / ${res.liveMcpTools ?? 0} / ${res.diagnosticsHubAudits ?? 0}`, String(res.milestone || "Loop-800")),
      kpiCard("SHA-256 Attestation", String(sm.sha256Short || "—"), `Sealed ${res.sealedAt || ""}`),
    ));
    slot.appendChild(buildTable(["Backend", "Live Status"], live.map(([k, v]) => [
      el("strong", { text: k }),
      el("span", { class: v ? "pill pill-ok" : "pill pill-warn", text: v ? "ONLINE" : "OFFLINE" }),
    ])));
  });
}

function openPodRestartCountTopModal() {
  openLiveAuditModal("Top 25 Containers by Cumulative Restarts", "Ranking Running containers by cumulative restartCount across namespaces…", "/v1/live/workloads/pod-restart-count-top", "pod-restart-count-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.containers || [];
    renderAuditKpiTable(slot, [kpiCard("Zero-Restart Rate / Max", `${sm.zeroRestartPct ?? 100}% (max ${sm.maxRestartCount ?? 0})`, `${sm.containersScanned ?? 0} containers scanned`), kpiCard("Total Cumulative Restarts", String(sm.totalCumulativeRestarts ?? 0), `${sm.containersWithRestarts ?? 0} containers ever restarted`)], ["Namespace", "Pod", "Container", "Restarts", "Ready"], rows, (c) => [
      cellMono(c.namespace, true),
      cellMono(c.pod),
      cellMono(c.container),
      el("span", { class: c.restartCount ? "pill pill-warn" : "pill pill-ok", text: String(c.restartCount) }),
      el("span", { class: c.ready ? "pill pill-ok" : "pill pill-warn", text: c.ready ? "READY" : "NOT READY" }),
    ], "No running containers found.");
  });
}

function openPodHostPidIpcNetExemptionsModal() {
  openLiveAuditModal("Host-Namespace Pods Exact Exemption Inventory", "Listing every Running pod sharing hostNetwork, hostPID or hostIPC…", "/v1/live/security/pod-host-pid-ipc-net-exemptions", "pod-host-pid-ipc-net-exemptions", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Non-System App Violations", String(sm.nonSystemViolations ?? 0), sm.zeroAppViolations ? "Zero app host-namespace exemptions" : "Review app host-namespace pods"), kpiCard("Host-Namespace Pods", `${sm.hostNamespacePods ?? 0} / ${sm.runningPods ?? 0}`, "Explicit host-agent exemption ledger")], ["Namespace", "Pod", "Host Flags", "Scope"], rows, (p) => [
      cellMono(p.namespace, true),
      cellMono(p.pod),
      cellPill(p.flags),
      el("span", { class: p.systemExempt ? "pill pill-ok" : "pill pill-warn", text: p.systemExempt ? "System Exempt" : "APP VIOLATION" }),
    ], "Zero pods sharing host namespaces.", "ok");
  });
}

function openLonghornVolumeActualVsProvisionedModal() {
  openLiveAuditModal("Longhorn Volumes: Actual vs Provisioned GiB", "Querying longhorn_volume_actual_size_bytes vs capacity_bytes…", "/v1/live/storage/longhorn-volume-actual-vs-provisioned", "longhorn-volume-actual-vs-provisioned", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.volumes || [];
    renderAuditKpiTable(slot, [kpiCard("Actual / Provisioned GiB", `${sm.actualTotalGiB ?? 0} / ${sm.provisionedTotalGiB ?? 0} GiB`, `${sm.volumesTotal ?? 0} Longhorn volumes`), kpiCard("Thin-Provisioning Fill %", `${sm.thinEfficiencyPct ?? 0}%`, "Actual allocated vs logical capacity")], ["PVC / Volume", "Provisioned GiB", "Actual GiB", "Fill %"], rows, (v) => [
      cellMono(v.pvc, true),
      el("span", { class: "mono", text: `${v.provisionedGiB} GiB` }),
      el("span", { class: "pill pill-info", text: `${v.actualGiB} GiB` }),
      el("span", { class: v.actualPct >= 85 ? "pill pill-warn" : "pill pill-ok", text: `${v.actualPct}%` }),
    ], "No Longhorn volume size metrics reported.");
  });
}

function openHostDiskQueueDepthAndMergedIoModal() {
  openLiveAuditModal("Bare-Metal Disk Queue Depth & Merged I/O", "Querying node_disk_io_now & 5m merged Read/Write I/O operations…", "/v1/live/host/disk-queue-depth-and-merged-io", "host-disk-queue-depth-and-merged-io", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.devices || [];
    renderAuditKpiTable(slot, [kpiCard("Max In-Flight Queue Depth", String(sm.maxInFlightQueue ?? 0), sm.healthy ? "Healthy (<32 queue depth)" : "High disk queue pressure"), kpiCard("Writes Merged/s (5m)", `${sm.totalWritesMergedPerSec ?? 0}/s`, `${sm.devicesMonitored ?? 0} block devices`)], ["Device", "In-Flight Queue", "Reads Merged/s", "Writes Merged/s"], rows, (d) => [
      cellMono(d.device, true),
      el("span", { class: d.inFlightQueue >= 32 ? "pill pill-warn" : "pill pill-ok", text: String(d.inFlightQueue) }),
      el("span", { class: "mono", text: `${d.readsMergedPerSec}/s` }),
      el("span", { class: "pill pill-info", text: `${d.writesMergedPerSec}/s` }),
    ], "No block device queue/merge metrics reported.");
  });
}

function openPodPriorityAndPreemptionAuditModal() {
  openLiveAuditModal("Pod PriorityClass & PreemptionPolicy Audit", "Auditing Running pod priorityClassName & preemptionPolicy across namespaces…", "/v1/live/workloads/pod-priority-and-preemption-audit", "pod-priority-and-preemption-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("System-Critical / Custom Priority", `${sm.systemCriticalPods ?? 0} / ${sm.customPriorityPods ?? 0}`, `${sm.runningPods ?? 0} running pods`), kpiCard("Default / Never-Preempt", `${sm.defaultPriorityPods ?? 0} / ${sm.neverPreemptPods ?? 0}`, "Scheduler eviction precedence")], ["Namespace", "Pods", "Sys-Critical", "Custom", "Default", "NeverPreempt"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      cellPill(r.systemCritical),
      cellMono(String(r.customPriority)),
      cellMono(String(r.defaultPriority)),
      cellMono(String(r.neverPreempt)),
    ], "No running pods found.");
  });
}

function openPodSysctlsAllowlistAuditModal() {
  openLiveAuditModal("Pod securityContext.sysctls Allowlist Audit", "Auditing Running pods setting kernel sysctls against Kubernetes safe allowlist…", "/v1/live/security/pod-sysctls-allowlist-audit", "pod-sysctls-allowlist-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Unsafe Sysctl Pods", String(sm.unsafeSysctlPods ?? 0), sm.zeroUnsafeSysctls ? "Zero unsafe kernel sysctls" : "Review unsafe sysctls"), kpiCard("Pods with Sysctls", `${sm.podsWithSysctls ?? 0} / ${sm.runningPods ?? 0}`, "Kernel parameter customization")], ["Namespace", "Pod", "Sysctls", "Status"], rows, (p) => [
      cellMono(p.namespace, true),
      cellMono(p.pod),
      cellMono(p.sysctls),
      el("span", { class: p.unsafe ? "pill pill-warn" : "pill pill-ok", text: p.unsafe ? "UNSAFE" : "SAFE" }),
    ], "Zero Running pods customize kernel sysctls.", "ok");
  });
}

function openIngressDefaultBackendWatchModal() {
  openLiveAuditModal("Ingress DefaultBackend vs Rules Audit", "Auditing Ingresses defining spec.defaultBackend vs explicit routing rules…", "/v1/live/network/ingress-default-backend-watch", "ingress-default-backend-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Rules-Only / DefaultBackend", `${sm.rulesOnlyIngresses ?? 0} / ${sm.withDefaultBackend ?? 0}`, `${sm.ingressesTotal ?? 0} ingresses total`), kpiCard("Total Routing Rules", String(sm.rulesTotal ?? 0), "Explicit host/path ingress rules")], ["Namespace", "Ingresses", "DefaultBackend", "Rules-Only", "Rules"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.ingresses)),
      el("span", { class: r.withDefaultBackend ? "pill pill-warn" : "pill pill-ok", text: String(r.withDefaultBackend) }),
      cellMono(String(r.rulesOnly)),
      cellPill(r.rulesCount),
    ], "No ingresses found.");
  });
}

function openPromTargetsScrapeUpByNamespaceModal() {
  openLiveAuditModal("Prometheus Scrape Availability by Namespace", "Querying sum by (namespace) (up) vs count by (namespace) (up)…", "/v1/live/observability/prom-targets-scrape-up-by-namespace", "prom-targets-scrape-up-by-namespace", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Fleet Scrape Availability", `${sm.fleetUpPct ?? 100}%`, `${sm.targetsUp ?? 0} / ${sm.targetsTotal ?? 0} targets up`), kpiCard("Namespaces Monitored", String(sm.namespacesMonitored ?? 0), "Per-namespace exporter health")], ["Namespace", "Up", "Total", "Down", "Up %"], rows, (n) => [
      cellMono(n.namespace, true),
      cellMono(String(n.up)),
      cellMono(String(n.total)),
      el("span", { class: n.down ? "pill pill-warn" : "pill pill-ok", text: String(n.down) }),
      el("span", { class: n.upPct < 100 ? "pill pill-warn" : "pill pill-ok", text: `${n.upPct}%` }),
    ], "No per-namespace scrape metrics reported.");
  });
}

function openHostNetworkSoftnetProcessedAndSqueezedModal() {
  openLiveAuditModal("Bare-Metal Kernel Softnet Packet Ring", "Querying 5m node_softnet processed, dropped & times_squeezed rates…", "/v1/live/host/network-softnet-processed-and-squeezed", "host-network-softnet-processed-and-squeezed", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Softnet Processed/s", `${sm.processedPerSec ?? 0}/s`, sm.zeroSoftnetDrops ? "Zero softnet drops/squeezes" : "Softnet ring pressure"), kpiCard("Dropped / Squeezed (5m /s)", `${sm.droppedPerSec ?? 0} / ${sm.squeezedPerSec ?? 0}`, "Kernel RX ring budget health")], ["Softnet Signal", "Rate (/s)"], rows, (m) => [
      cellMono(m.signal, true),
      el("span", { class: "pill pill-info", text: `${m.ratePerSec}/s` }),
    ], "No softnet ring metrics reported.");
  });
}

function openSeal750McpModal() {
  openLiveAuditModal("Historic 750 Live MCP Tools SHA-256 Seal", "Generating tamper-evident SHA-256 attestation for 750 Live Read-Only MCP Tools…", "/v1/live/platform/seal-750-mcp", "seal-750-mcp", (slot, res) => {
    const sm = res.summary || {};
    const live = Object.entries(res.backendsLive || {});
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI 3.1 / Live MCP / Hub", `${res.openapiPaths ?? 0} / ${res.liveMcpTools ?? 0} / ${res.diagnosticsHubAudits ?? 0}`, String(res.milestone || "750-MCP")),
      kpiCard("SHA-256 Attestation", String(sm.sha256Short || "—"), `Sealed ${res.sealedAt || ""}`),
    ));
    slot.appendChild(buildTable(["Backend", "Live Status"], live.map(([k, v]) => [
      el("strong", { text: k }),
      el("span", { class: v ? "pill pill-ok" : "pill pill-warn", text: v ? "ONLINE" : "OFFLINE" }),
    ])));
  });
}

function openPodTerminationGraceOver60sListModal() {
  openLiveAuditModal("Drain-Blocking Pods (Grace > 60s)", "Listing Running pods with terminationGracePeriodSeconds > 60s…", "/v1/live/workloads/pod-termination-grace-over-60s-list", "pod-termination-grace-over-60s-list", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Long-Grace Pods (>60s)", String(sm.longGracePodsOver60s ?? 0), `${sm.runningPods ?? 0} running pods scanned`), kpiCard("Max Grace Period", `${sm.maxGraceSeconds ?? 30}s`, "Node-drain timeout budget")], ["Namespace", "Pod", "Grace Seconds"], rows, (p) => [
      cellMono(p.namespace, true),
      cellMono(p.pod),
      el("span", { class: "pill pill-info", text: `${p.graceSeconds}s` }),
    ], "All running pods terminate within 60s.", "ok");
  });
}

function openPodSeccompUnconfinedListModal() {
  openLiveAuditModal("Pods Lacking Explicit Seccomp Profile", "Listing Running pods without RuntimeDefault/Localhost seccompProfile…", "/v1/live/security/pod-seccomp-unconfined-list", "pod-seccomp-unconfined-list", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Seccomp Enforced Rate", `${sm.enforcedPct ?? 100}%`, `${sm.seccompGapPods ?? 0} total gap pods`), kpiCard("Non-System App Gaps", String(sm.nonSystemSeccompGaps ?? 0), `${sm.runningPods ?? 0} running pods scanned`)], ["Namespace", "Pod", "Seccomp", "Scope"], rows, (p) => [
      cellMono(p.namespace, true),
      cellMono(p.pod),
      cellMono(p.podSeccomp),
      el("span", { class: p.systemExempt ? "pill pill-info" : "pill pill-warn", text: p.systemExempt ? "System" : "App Gap" }),
    ], "100% of running pods enforce RuntimeDefault/Localhost seccomp.", "ok");
  });
}

function openPvcStorageCapacityTopModal() {
  openLiveAuditModal("Top 25 Cluster PVCs by Requested GiB", "Ranking PersistentVolumeClaims by requested storage capacity…", "/v1/live/storage/pvc-storage-capacity-top", "pvc-storage-capacity-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pvcs || [];
    renderAuditKpiTable(slot, [kpiCard("Total Requested / PVCs", `${sm.totalRequestedGiB ?? 0} GiB`, `${sm.pvcsTotal ?? 0} PVCs total`), kpiCard("Largest PVC", `${sm.largestPvcGiB ?? 0} GiB`, String(sm.largestPvc ?? "—"))], ["Namespace", "PVC", "StorageClass", "Phase", "Requested GiB"], rows, (c) => [
      cellMono(c.namespace, true),
      cellMono(c.name),
      cellMono(c.storageClass),
      el("span", { class: c.phase === "Bound" ? "pill pill-ok" : "pill pill-warn", text: c.phase }),
      el("span", { class: "pill pill-info", text: `${c.requestedGiB} GiB` }),
    ], "No PVCs found.");
  });
}

function openPromTargetsScrapeUpByJobDownListModal() {
  openLiveAuditModal("Down Prometheus Scrape Targets (up == 0)", "Querying Prometheus up == 0 across all active scrape jobs…", "/v1/live/observability/prom-targets-scrape-up-by-job-down-list", "prom-targets-scrape-up-by-job-down-list", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.downTargets || [];
    renderAuditKpiTable(slot, [kpiCard("Down Scrape Targets", String(sm.downTargetsCount ?? 0), sm.allTargetsUp ? "100% of scrape targets UP" : "Investigate down exporters"), kpiCard("Total Targets Monitored", String(sm.targetsTotal ?? 0), "Real-time Prometheus target watch")], ["Job", "Instance", "Namespace"], rows, (t) => [
      cellMono(t.job, true),
      cellMono(t.instance),
      cellMono(t.namespace || "—"),
    ], "Zero down Prometheus scrape targets — 100% fleet telemetry healthy.", "ok");
  });
}

function openPodOomkilledHistoryWatchModal() {
  openLiveAuditModal("Container OOMKilled / Exit-137 History Watch", "Scanning Running pods lastState.terminated for OOMKilled events…", "/v1/live/workloads/pod-oomkilled-history-watch", "pod-oomkilled-history-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.containers || [];
    renderAuditKpiTable(slot, [kpiCard("OOMKilled Containers", String(sm.oomKilledContainers ?? 0), sm.zeroOomHistory ? "Zero OOMKilled history in running pods" : "Right-size memory limits"), kpiCard("Containers Scanned", String(sm.containersScanned ?? 0), "lastState.terminated forensic scan")], ["Namespace", "Pod", "Container", "Reason", "Restarts"], rows, (c) => [
      cellMono(c.namespace, true),
      cellMono(c.pod),
      cellMono(c.container),
      cellPill(c.reason, "warn"),
      cellMono(String(c.restartCount)),
    ], "Zero Running containers show OOMKilled / Exit-137 termination history.", "ok");
  });
}

function openPodNonrootEffectiveMatrixModal() {
  openLiveAuditModal("Effective runAsNonRoot Resolution Matrix", "Resolving pod + container securityContext.runAsNonRoot across namespaces…", "/v1/live/security/pod-nonroot-effective-matrix", "pod-nonroot-effective-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Effective runAsNonRoot Rate", `${sm.effectiveNonRootPct ?? 100}%`, `${sm.effectiveNonRootTrue ?? 0} / ${sm.containersScanned ?? 0} containers`), kpiCard("Explicit False / Unset", `${sm.effectiveNonRootFalse ?? 0} / ${sm.unsetCount ?? 0}`, "Pod+container effective merge")], ["Namespace", "Containers", "Effective True", "False", "Unset"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellPill(r.effectiveTrue, "ok"),
      el("span", { class: r.effectiveFalse ? "pill pill-warn" : "mono", text: String(r.effectiveFalse) }),
      cellMono(String(r.unset)),
    ], "No running containers found.");
  });
}

function openServiceSessionAffinityTimeoutAuditModal() {
  openLiveAuditModal("Service SessionAffinity & Timeout Audit", "Auditing Kubernetes Services ClientIP sticky affinity vs stateless None…", "/v1/live/network/service-session-affinity-timeout-audit", "service-session-affinity-timeout-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Stateless Routing Rate", `${sm.statelessPct ?? 100}%`, `${sm.statelessNoneCount ?? 0} / ${sm.servicesTotal ?? 0} services`), kpiCard("ClientIP Sticky / Custom Timeout", `${sm.clientIpStickyCount ?? 0} / ${sm.customTimeoutCount ?? 0}`, "Load-balancing stickiness audit")], ["Namespace", "Services", "Stateless None", "ClientIP Sticky", "Custom Timeout"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.services)),
      cellPill(r.statelessNone, "ok"),
      el("span", { class: r.clientIpSticky ? "pill pill-info" : "mono", text: String(r.clientIpSticky) }),
      cellMono(String(r.customTimeout)),
    ], "No services found.");
  });
}

function openPromTsdbWalCorruptionsAndTruncationsModal() {
  openMetricTableAuditModal("Prometheus TSDB WAL Durability Watchdog", "Querying prometheus_tsdb_wal corruptions, truncations & fsync counters…", "/v1/live/observability/prom-tsdb-wal-corruptions-and-truncations", "prom-tsdb-wal-corruptions-and-truncations", ["WAL Metric", "Value"], "No TSDB WAL durability metrics reported.", (sm) => [kpiCard("WAL Corruptions / Failed Trunc", `${sm.walCorruptions ?? 0} / ${sm.walTruncationsFailed ?? 0}`, sm.healthy ? "WAL 100% intact" : "Investigate WAL health"), kpiCard("Truncations / Fsyncs", `${sm.walTruncations ?? 0} / ${sm.walFsyncCount ?? 0}`, "Write-ahead log durability ledger")]);
}

function openHostCpuIrqAndStealTopCoresModal() {
  openLiveAuditModal("Bare-Metal Per-Core Kernel/IRQ Overhead %", "Querying 5m per-core Linux system + irq + softirq CPU utilization %…", "/v1/live/host/cpu-irq-and-steal-top-cores", "host-cpu-irq-and-steal-top-cores", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.cores || [];
    renderAuditKpiTable(slot, [kpiCard("Peak / Avg Kernel+IRQ %", `${sm.peakKernelIrqPct ?? 0}% / ${sm.avgKernelIrqPct ?? 0}%`, `${sm.coresMonitored ?? 0} logical cores`), kpiCard("Hottest Kernel Core", String(sm.hottestCore ?? "—"), "Detect asymmetric NIC IRQ pinning")], ["Logical Core", "Kernel + IRQ + SoftIRQ (%)"], rows, (c) => [
      cellMono(c.cpu, true),
      el("span", { class: c.kernelIrqPct >= 30 ? "pill pill-warn" : "pill pill-info", text: `${c.kernelIrqPct}%` }),
    ], "No per-core kernel/IRQ metrics reported.");
  });
}

function openSeal950Modal() {
  openLiveAuditModal("Historic 950 OpenAPI / 760 MCP / 603-Hub Seal", "Generating tamper-evident SHA-256 attestation for 950 OpenAPI 3.1 paths & 600+ Hub audits…", "/v1/live/platform/seal-950", "seal-950", (slot, res) => {
    const sm = res.summary || {};
    const bk = res.backendsLive || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI / Live MCP", `${sm.openapiPaths ?? 0} / ${sm.liveMcpTools ?? 0}`, `${sm.diagnosticsHubAudits ?? 0}-Audit Hub milestone`),
      kpiCard("SHA-256 Digest", String(sm.sha256Short ?? "—"), `Sealed at ${sm.sealedAt || "—"}`),
    ));
    slot.appendChild(buildTable(["Live Backend", "Connected"], Object.entries(bk).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: v ? "pill pill-ok" : "pill pill-warn", text: v ? "LIVE" : "OFFLINE" }),
    ])));
  });
}

function openPodTerminationLogFallbackListModal() {
  openLiveAuditModal("Pod Termination Log Fallback Coverage", "Scanning Running containers terminationMessagePolicy (FallbackToLogsOnError vs File)…", "/v1/live/workloads/pod-termination-log-fallback-list", "pod-termination-log-fallback-list", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Fallback Coverage", `${sm.fallbackCoveragePct ?? 0}%`, `${sm.fallbackToLogsCount ?? 0} / ${sm.containersTotal ?? 0} containers`), kpiCard("File-Only Default", String(sm.fileOnlyCount ?? 0), "Crash stderr captured automatically when FallbackToLogsOnError")], ["Namespace", "Containers", "FallbackToLogs", "File-Only", "Fallback %"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.containers) }),
      cellPill(r.fallbackToLogs, "ok"),
      el("span", { class: r.fileOnly > 0 ? "pill pill-info" : "pill pill-ok", text: String(r.fileOnly) }),
      el("span", { class: r.fallbackPct >= 50 ? "pill pill-ok" : "pill pill-info", text: `${r.fallbackPct}%` }),
    ], "No running containers discovered.");
  });
}

function openPodSeccompExplicitAuditModal() {
  openLiveAuditModal("Effective SeccompProfile Resolution Matrix", "Resolving effective container vs pod seccompProfile across Running workloads…", "/v1/live/security/pod-seccomp-explicit-audit", "pod-seccomp-explicit-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Explicit Safe Seccomp %", `${sm.explicitSafePct ?? 0}%`, `${sm.runtimeDefaultCount ?? 0} RuntimeDefault / ${sm.localhostCount ?? 0} Localhost`), kpiCard("Unconfined / Unset", `${sm.unconfinedCount ?? 0} / ${sm.unsetCount ?? 0}`, `${sm.containersTotal ?? 0} running containers`)], ["Namespace", "Containers", "RuntimeDefault", "Localhost", "Unconfined", "Unset", "Safe %"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.containers) }),
      cellPill(r.runtimeDefault, "ok"),
      cellPill(r.localhost),
      el("span", { class: r.unconfined > 0 ? "pill pill-warn" : "pill pill-ok", text: String(r.unconfined) }),
      el("span", { class: r.unset > 0 ? "pill pill-info" : "pill pill-ok", text: String(r.unset) }),
      el("span", { class: r.explicitSafePct >= 80 ? "pill pill-ok" : "pill pill-info", text: `${r.explicitSafePct}%` }),
    ], "No running containers discovered.");
  });
}

function openPvcBoundVolumeModesSummaryModal() {
  openLiveAuditModal("Bound PVC VolumeMode & RWX Summary", "Summarizing Bound PVCs per StorageClass by Filesystem vs Block mode & GiB…", "/v1/live/storage/pvc-bound-volume-modes-summary", "pvc-bound-volume-modes-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byStorageClass || [];
    renderAuditKpiTable(slot, [kpiCard("Bound PVCs / Total GiB", `${sm.boundPvcsTotal ?? 0} / ${sm.totalBoundGiB ?? 0} GiB`, `${sm.rwxCount ?? 0} ReadWriteMany`), kpiCard("Filesystem / Block", `${sm.filesystemCount ?? 0} / ${sm.blockCount ?? 0}`, "StorageClass volume mode split")], ["StorageClass", "Bound PVCs", "Filesystem", "Block", "RWX", "Total GiB"], rows, (r) => [
      cellMono(r.storageClass, true),
      el("span", { text: String(r.boundPvcs) }),
      cellPill(r.filesystem),
      cellPill(r.block),
      el("span", { class: r.rwxCount > 0 ? "pill pill-ok" : "pill pill-info", text: String(r.rwxCount) }),
      el("span", { class: "pill pill-ok", text: `${r.totalGiB} GiB` }),
    ], "No Bound PVCs discovered.");
  });
}

function openHostNetworkConntrackRatioWatchModal() {
  openMetricTableAuditModal("Bare-Metal Linux Conntrack Table Utilization", "Querying kernel netfilter conntrack active entries, hard limit & headroom…", "/v1/live/host/network-conntrack-ratio-watch", "host-network-conntrack-ratio-watch", ["Conntrack Metric", "Value"], "No kernel conntrack metrics reported.", (sm) => [kpiCard("Conntrack Utilization", `${sm.utilizationPct ?? 0}%`, `${sm.activeEntries ?? 0} / ${sm.entriesLimit ?? 0} entries`), kpiCard("Free Headroom", String(sm.freeHeadroom ?? 0), sm.healthy ? "Healthy (<75% saturation)" : "Near nf_conntrack_max!")]);
}

function openPodEvictedAndFailedWatchModal() {
  openLiveAuditModal("Evicted & Failed Pods Watchdog", "Scanning cluster pods for Evicted or Failed phases & failure messages…", "/v1/live/workloads/pod-evicted-and-failed-watch", "pod-evicted-and-failed-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.failedPods || [];
    renderAuditKpiTable(slot, [kpiCard("Failed / Evicted Pods", String(sm.totalFailedOrEvicted ?? 0), `${sm.evictedCount ?? 0} Evicted / ${sm.failedOtherCount ?? 0} Failed`), kpiCard("Cluster Pods Scanned", String(sm.podsTotal ?? 0), sm.zeroFailedPods ? "Zero failed or evicted pods" : "Review and prune failed pods")], ["Namespace", "Pod", "Phase", "Reason", "Message"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      cellPill(r.phase, "warn"),
      cellPill(r.reason, "warn"),
      el("span", { style: "font-size:12px", text: r.message || "—" }),
    ], "Zero Evicted or Failed pods across the entire cluster.", "ok");
  });
}

function openPodImagePullBackoffWatchModal() {
  openLiveAuditModal("ImagePullBackOff & CrashLoop Waiting Watchdog", "Scanning container waiting states for ImagePullBackOff, ErrImagePull & CrashLoopBackOff…", "/v1/live/workloads/pod-image-pull-backoff-watch", "pod-image-pull-backoff-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.waitingContainers || [];
    renderAuditKpiTable(slot, [kpiCard("Waiting Errors", String(sm.totalWaitingErrors ?? 0), `${sm.imagePullErrors ?? 0} ImagePull / ${sm.crashLoopBackOffs ?? 0} CrashLoop / ${sm.configErrors ?? 0} Config`), kpiCard("Containers Scanned", String(sm.containersScanned ?? 0), sm.healthy ? "All containers healthy" : "Action required on failing containers")], ["Namespace", "Pod", "Container", "Reason", "Restarts", "Image"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      cellMono(r.container),
      cellPill(r.reason, "warn"),
      cellPill(r.restarts),
      el("span", { class: "mono", style: "font-size:11px", text: r.image }),
    ], "Zero containers in ImagePullBackOff, ErrImagePull, or CrashLoopBackOff.", "ok");
  });
}

function openNetworkpolicyNamespaceGapsListModal() {
  openLiveAuditModal("Namespace NetworkPolicy Coverage Gaps", "Cross-checking active Running pod namespaces against Kubernetes NetworkPolicies…", "/v1/live/network/networkpolicy-namespace-gaps-list", "networkpolicy-namespace-gaps-list", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("NetworkPolicy Coverage", `${sm.coveragePct ?? 0}%`, `${sm.protectedNamespaces ?? 0} / ${sm.activeNamespaces ?? 0} active namespaces`), kpiCard("Unprotected Gaps", String(sm.unprotectedNamespaces ?? 0), "Active namespaces with 0 NetworkPolicies")], ["Namespace", "Running Pods", "NetworkPolicies", "Status"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.runningPods) }),
      el("span", { class: r.networkPolicies > 0 ? "pill pill-ok" : "pill pill-warn", text: String(r.networkPolicies) }),
      el("span", { class: r.status === "protected" ? "pill pill-ok" : "pill pill-warn", text: r.status }),
    ], "No active namespaces with running pods discovered.");
  });
}

function openPromAlertmanagerSilencesSummaryModal() {
  openLiveAuditModal("Alertmanager Silences State Breakdown", "Querying live Alertmanager active, pending & expired silence counters via Prometheus…", "/v1/live/observability/prom-alertmanager-silences-summary", "prom-alertmanager-silences-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.states || [];
    renderAuditKpiTable(slot, [kpiCard("Active / Pending Silences", `${sm.activeSilences ?? 0} / ${sm.pendingSilences ?? 0}`, sm.activeSilences === 0 ? "No muted alerts active" : "Active silences suppressing notifications"), kpiCard("Expired Silences", String(sm.expiredSilences ?? 0), "Historical silence ledger")], ["Silence State", "Count"], rows, (r) => [
      cellMono(r.state, true),
      el("span", { class: r.state === "active" && r.count > 0 ? "pill pill-warn" : "pill pill-info", text: String(r.count) }),
    ], "No Alertmanager silence metrics reported.");
  });
}

function openHostCpuThermalAndThrottleWatchModal() {
  openLiveAuditModal("Bare-Metal Hardware Thermal Sensors (°C)", "Querying live node_hwmon_temp_celsius readings across bare-metal hardware chips…", "/v1/live/host/cpu-thermal-and-throttle-watch", "host-cpu-thermal-and-throttle-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.sensors || [];
    renderAuditKpiTable(slot, [kpiCard("Peak / Avg Temp", `${sm.peakTempC ?? 0}°C / ${sm.avgTempC ?? 0}°C`, `${sm.sensorsCount ?? 0} hwmon sensors`), kpiCard("Hot Sensors (>=70°C)", String(sm.hotSensorsOver70C ?? 0), sm.healthy ? "Thermals nominal" : "Check cooling & airflow")], ["Chip", "Sensor", "Temperature (°C)"], rows, (s) => [
      cellMono(s.chip, true),
      cellMono(s.sensor),
      el("span", { class: s.tempC >= 70 ? "pill pill-warn" : "pill pill-ok", text: `${s.tempC}°C` }),
    ], "No hwmon temperature sensors reported.");
  });
}

function openDeploymentPausedRolloutsWatchModal() {
  openLiveAuditModal("Paused & Stalled Deployment Rollouts", "Scanning Deployments for spec.paused=true or stalled/unavailable rollouts…", "/v1/live/workloads/deployment-paused-rollouts-watch", "deployment-paused-rollouts-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.deployments || [];
    renderAuditKpiTable(slot, [kpiCard("Healthy Deployments", `${sm.healthyPct ?? 0}%`, `${sm.healthyCount ?? 0} / ${sm.deploymentsTotal ?? 0} converged`), kpiCard("Paused / Stalled", `${sm.pausedCount ?? 0} / ${sm.stalledCount ?? 0}`, "Detect forgotten paused deploys")], ["Namespace", "Deployment", "Paused", "Ready / Desired", "Gen Lag"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.deployment),
      el("span", { class: r.paused ? "pill pill-warn" : "pill pill-info", text: r.paused ? "PAUSED" : "active" }),
      el("span", { class: r.ready < r.desired ? "pill pill-warn" : "pill pill-ok", text: `${r.ready}/${r.desired}` }),
      cellPill(r.generationLag),
    ], "Zero paused or stalled Deployment rollouts across the cluster.", "ok");
  });
}

function openPodCapabilitiesDropAllAuditModal() {
  openLiveAuditModal("PSS capabilities.drop=['ALL'] Compliance", "Auditing Running containers for PSS-Restricted Linux capabilities.drop=['ALL']…", "/v1/live/security/pod-capabilities-drop-all-audit", "pod-capabilities-drop-all-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Drop-ALL Coverage", `${sm.dropAllPct ?? 0}%`, `${sm.dropAllCount ?? 0} / ${sm.containersTotal ?? 0} containers`), kpiCard("Missing Drop-ALL", String(sm.missingDropAllCount ?? 0), "PSS-Restricted baseline posture")], ["Namespace", "Containers", "Drop ALL", "Missing", "Coverage %"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.containers) }),
      cellPill(r.dropAll, "ok"),
      el("span", { class: r.missingDropAll > 0 ? "pill pill-info" : "pill pill-ok", text: String(r.missingDropAll) }),
      el("span", { class: r.dropAllPct >= 80 ? "pill pill-ok" : "pill pill-info", text: `${r.dropAllPct}%` }),
    ], "No running containers discovered.");
  });
}

function openServiceLoadbalancerIngressWatchModal() {
  openLiveAuditModal("LoadBalancer & NodePort Services Watch", "Checking external ingress IP readiness across LoadBalancer & NodePort Services…", "/v1/live/network/service-loadbalancer-ingress-watch", "service-loadbalancer-ingress-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.services || [];
    renderAuditKpiTable(slot, [kpiCard("LoadBalancer / NodePort", `${sm.loadBalancerCount ?? 0} / ${sm.nodePortCount ?? 0}`, `out of ${sm.servicesTotal ?? 0} total Services`), kpiCard("Pending LoadBalancers", String(sm.pendingLoadBalancers ?? 0), sm.allLoadBalancersReady ? "All LBs assigned external IPs" : "Pending external IP assignment")], ["Namespace", "Service", "Type", "External IPs", "Traffic Policy", "Ports"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.service),
      cellPill(r.type),
      el("span", { class: r.externalIps === "PENDING" ? "pill pill-warn" : "pill pill-ok", text: r.externalIps }),
      cellMono(r.trafficPolicy),
      cellMono(r.ports),
    ], "No LoadBalancer or NodePort Services in the cluster.");
  });
}

function openPromTsdbCompactionsSummaryModal() {
  openMetricTableAuditModal("Prometheus TSDB Compactions Ledger", "Querying TSDB compaction totals, failures & duration observations…", "/v1/live/observability/prom-tsdb-compactions-summary", "prom-tsdb-compactions-summary", ["TSDB Compaction Metric", "Value"], "No TSDB compaction metrics reported.", (sm) => [kpiCard("Compactions / Failed", `${sm.compactionsTotal ?? 0} / ${sm.compactionsFailed ?? 0}`, sm.healthy ? "Zero compaction failures" : "Investigate TSDB disk/RAM"), kpiCard("Duration Samples", String(sm.durationObservations ?? 0), "TSDB block maintenance ledger")]);
}

function openHostMemoryPageFaultsRateWatchModal() {
  openMetricTableAuditModal("Bare-Metal Linux VM Page-Faults & Paging", "Querying 5m major/minor page-fault rates & disk page-in/page-out throughput…", "/v1/live/host/memory-page-faults-rate-watch", "host-memory-page-faults-rate-watch", ["VM Stat Metric", "Rate (/s)"], "No Linux vmstat paging metrics reported.", (sm) => [kpiCard("Major / Total Faults/s", `${sm.majorFaultsPerSec ?? 0} / ${sm.totalFaultsPerSec ?? 0}`, sm.noThrashing ? "Zero memory thrashing" : "High major page fault rate!"), kpiCard("Pages In / Out/s", `${sm.pagesInPerSec ?? 0} / ${sm.pagesOutPerSec ?? 0}`, "5m Linux vmstat paging")]);
}

function openStatefulsetOrderedVsParallelAuditModal() {
  openLiveAuditModal("StatefulSet PodManagementPolicy & Readiness", "Auditing StatefulSet podManagementPolicy (OrderedReady vs Parallel) & updateStrategy…", "/v1/live/workloads/statefulset-ordered-vs-parallel-audit", "statefulset-ordered-vs-parallel-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.statefulSets || [];
    renderAuditKpiTable(slot, [kpiCard("StatefulSets Ready", `${sm.readyPct ?? 0}%`, `${sm.fullyReadyCount ?? 0} / ${sm.statefulSetsTotal ?? 0} ready`), kpiCard("OrderedReady / Parallel", `${sm.orderedReadyCount ?? 0} / ${sm.parallelCount ?? 0}`, "Pod startup ordering policy")], ["Namespace", "StatefulSet", "Management Policy", "Update Strategy", "Ready / Desired"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.statefulSet),
      cellPill(r.podManagementPolicy),
      cellMono(r.updateStrategy),
      el("span", { class: r.readyReplicas >= r.desiredReplicas ? "pill pill-ok" : "pill pill-warn", text: `${r.readyReplicas}/${r.desiredReplicas}` }),
    ], "No StatefulSets discovered.");
  });
}

function openPodAutomountTokenExplicitAuditModal() {
  openLiveAuditModal("CIS 5.1.6 Explicit SA Token Automount Audit", "Checking explicit automountServiceAccountToken=false hardening across Running pods…", "/v1/live/security/pod-automount-token-explicit-audit", "pod-automount-token-explicit-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Explicitly Disabled (%)", `${sm.disabledPct ?? 0}%`, `${sm.disabledFalseCount ?? 0} / ${sm.runningPods ?? 0} Running pods`), kpiCard("Explicit True / Implicit", `${sm.explicitTrueCount ?? 0} / ${sm.implicitDefaultCount ?? 0}`, "CIS K8s 5.1.6 token exposure")], ["Namespace", "Pods", "Disabled (false)", "Explicit true", "Implicit", "Disabled %"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.pods) }),
      cellPill(r.disabledFalse, "ok"),
      cellPill(r.explicitTrue),
      el("span", { class: r.implicitDefault > 0 ? "pill pill-info" : "pill pill-ok", text: String(r.implicitDefault) }),
      el("span", { class: r.disabledPct >= 60 ? "pill pill-ok" : "pill pill-info", text: `${r.disabledPct}%` }),
    ], "No running pods discovered.");
  });
}

function openIngressTlsSecretPresenceAuditModal() {
  openLiveAuditModal("Ingress TLS Secret Presence Audit", "Auditing all Kubernetes Ingresses for spec.tls secretName coverage…", "/v1/live/network/ingress-tls-secret-presence-audit", "ingress-tls-secret-presence-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.ingresses || [];
    renderAuditKpiTable(slot, [kpiCard("TLS Secret Coverage", `${sm.tlsCoveragePct ?? 0}%`, `${sm.tlsCoveredCount ?? 0} / ${sm.ingressesTotal ?? 0} Ingresses`), kpiCard("Missing spec.tls", String(sm.missingTlsCount ?? 0), "Verify wildcard/entrypoint TLS if 0")], ["Namespace", "Ingress", "Hosts", "TLS Secrets", "Status"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.ingress),
      el("span", { class: "mono", style: "font-size:11px", text: r.hosts }),
      el("span", { class: "mono", style: "font-size:11px", text: r.tlsSecrets }),
      el("span", { class: r.tlsCovered ? "pill pill-ok" : "pill pill-info", text: r.tlsCovered ? "TLS-SET" : "NO-SPEC-TLS" }),
    ], "No Ingress resources discovered.");
  });
}

function openPromRuleGroupMissedIterationsModal() {
  openLiveAuditModal("Prometheus Rule Groups Missed Iterations", "Querying prometheus_rule_group_iterations_missed_total across all rule groups…", "/v1/live/observability/prom-rule-group-missed-iterations", "prom-rule-group-missed-iterations", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.ruleGroups || [];
    renderAuditKpiTable(slot, [kpiCard("Rule Groups / Missed Total", `${sm.ruleGroupsTotal ?? 0} / ${sm.totalMissedIterations ?? 0}`, sm.zeroMissed ? "100% on-schedule evaluation" : "Investigate slow PromQL rules"), kpiCard("Groups With Misses", String(sm.groupsWithMisses ?? 0), "Alerting & recording rule SLA")], ["Rule Group", "Missed Iterations"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:12px", text: r.ruleGroup }),
      el("span", { class: r.missedIterations > 0 ? "pill pill-warn" : "pill pill-ok", text: String(r.missedIterations) }),
    ], "No Prometheus rule group metrics reported.");
  });
}

function openHostMemoryKernelPagetablesOverheadModal() {
  openMetricTableAuditModal("Bare-Metal Linux Kernel Memory Overhead", "Querying Linux PageTables, KernelStack & Slab Unreclaimable overhead (MiB)…", "/v1/live/host/memory-kernel-pagetables-overhead", "host-memory-kernel-pagetables-overhead", ["Kernel Memory Metric", "Value"], "No Linux kernel overhead metrics reported.", (sm) => [kpiCard("Kernel Overhead", `${sm.totalKernelOverheadMiB ?? 0} MiB (${sm.kernelOverheadPct ?? 0}%)`, sm.healthy ? "Nominal (<15% RAM)" : "Investigate kernel slab/pagetable growth"), kpiCard("PageTables / Stack / Slab", `${sm.pageTablesMiB ?? 0} / ${sm.kernelStackMiB ?? 0} / ${sm.slabUnreclaimMiB ?? 0} MiB`, "Non-evictable kernel RAM")]);
}

function openCronjobConcurrencyPolicyAuditModal() {
  openLiveAuditModal("CronJob ConcurrencyPolicy & History Audit", "Auditing CronJobs for Forbid/Replace/Allow concurrencyPolicy & job history retention…", "/v1/live/workloads/cronjob-concurrency-policy-audit", "cronjob-concurrency-policy-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.cronJobs || [];
    renderAuditKpiTable(slot, [kpiCard("Safe Concurrency %", `${sm.safeConcurrencyPct ?? 0}%`, `${sm.forbidCount ?? 0} Forbid / ${sm.replaceCount ?? 0} Replace / ${sm.allowCount ?? 0} Allow`), kpiCard("CronJobs / Suspended", `${sm.cronJobsTotal ?? 0} / ${sm.suspendedCount ?? 0}`, "Prevent overlapping job pileups")], ["Namespace", "CronJob", "Concurrency", "Schedule", "Suspended", "History (OK/Fail)"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.cronJob),
      el("span", { class: r.concurrencyPolicy === "Allow" ? "pill pill-warn" : "pill pill-ok", text: r.concurrencyPolicy }),
      cellMono(r.schedule),
      el("span", { class: r.suspend ? "pill pill-warn" : "pill pill-info", text: r.suspend ? "YES" : "no" }),
      el("span", { class: "mono", text: `${r.successHistoryLimit}/${r.failedHistoryLimit}` }),
    ], "No CronJobs discovered.");
  });
}

function openPodReadinessProbeCoverageAuditModal() {
  openLiveAuditModal("Per-Namespace ReadinessProbe Coverage", "Auditing Running containers for readinessProbe coverage across namespaces…", "/v1/live/workloads/pod-readiness-probe-coverage-audit", "pod-readiness-probe-coverage-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("ReadinessProbe Coverage", `${sm.readinessCoveragePct ?? 0}%`, `${sm.withReadinessProbe ?? 0} / ${sm.containersTotal ?? 0} containers`), kpiCard("Missing ReadinessProbe", String(sm.missingReadinessProbe ?? 0), "Required for zero-downtime rollouts")], ["Namespace", "Containers", "With Readiness", "Missing", "Coverage %"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.containers) }),
      cellPill(r.withReadiness, "ok"),
      el("span", { class: r.missingReadiness > 0 ? "pill pill-info" : "pill pill-ok", text: String(r.missingReadiness) }),
      el("span", { class: r.readinessPct >= 80 ? "pill pill-ok" : "pill pill-info", text: `${r.readinessPct}%` }),
    ], "No running containers discovered.");
  });
}

function openPvcAccessModesBreakdownAuditModal() {
  openLiveAuditModal("Cluster PVC Access Modes Breakdown", "Summarizing PersistentVolumeClaims by access mode (RWO / RWX / ROX) & GiB…", "/v1/live/storage/pvc-access-modes-breakdown-audit", "pvc-access-modes-breakdown-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.modes || [];
    renderAuditKpiTable(slot, [kpiCard("PVCs / Total GiB", `${sm.pvcsTotal ?? 0} / ${sm.totalGiB ?? 0} GiB`, `${sm.distinctModes ?? 0} distinct access modes`), kpiCard("RWO / RWX", `${sm.rwoCount ?? 0} / ${sm.rwxCount ?? 0}`, "Shared vs single-node claims")], ["Access Mode", "PVC Count", "Total GiB"], rows, (r) => [
      cellMono(r.accessMode, true),
      cellPill(r.pvcCount),
      el("span", { class: "pill pill-ok", text: `${r.totalGiB} GiB` }),
    ], "No PVCs discovered.");
  });
}

function openPromHttpRequestsHandlerSummaryModal() {
  openLiveAuditModal("Prometheus Top 10 HTTP API Handlers", "Querying topk(10) Prometheus HTTP request handlers by cumulative traffic…", "/v1/live/observability/prom-http-requests-handler-summary", "prom-http-requests-handler-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.handlers || [];
    renderAuditKpiTable(slot, [kpiCard("Busiest Handler", String(sm.busiestHandler ?? "—"), `${sm.handlersReturned ?? 0} top handlers`), kpiCard("Top-10 Cumulative Requests", String(sm.top10RequestsTotal ?? 0), "Prometheus query & probe load")], ["HTTP Handler", "Cumulative Requests"], rows, (r) => [
      cellMono(r.handler, true),
      cellPill(r.requestsTotal),
    ], "No Prometheus HTTP handler metrics reported.");
  });
}

function openHostNetworkPhysicalNicThroughputModal() {
  openLiveAuditModal("Bare-Metal Physical NIC Throughput (5m)", "Querying 5m Rx/Tx throughput across physical host NICs (excluding veth/cni/lo)…", "/v1/live/host/network-physical-nic-throughput", "host-network-physical-nic-throughput", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.interfaces || [];
    renderAuditKpiTable(slot, [kpiCard("Total Physical Throughput", `${sm.totalMbps ?? 0} Mbps`, `${sm.physicalNics ?? 0} physical NICs`), kpiCard("Rx / Tx (KB/s)", `${sm.totalRxKBps ?? 0} / ${sm.totalTxKBps ?? 0} KB/s`, "5m live wire throughput")], ["Device", "Rx (KB/s)", "Tx (KB/s)", "Combined (Mbps)"], rows, (r) => [
      cellMono(r.device, true),
      cellPill(r.rxKBps),
      cellPill(r.txKBps),
      el("span", { class: "pill pill-ok", text: `${r.totalMbps} Mbps` }),
    ], "No physical NIC throughput metrics reported.");
  });
}

function openPodLivenessProbeCoverageAuditModal() {
  openLiveAuditModal("Per-Namespace LivenessProbe Coverage", "Auditing Running containers for livenessProbe automated self-healing coverage…", "/v1/live/workloads/pod-liveness-probe-coverage-audit", "pod-liveness-probe-coverage-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("LivenessProbe Coverage", `${sm.livenessCoveragePct ?? 0}%`, `${sm.withLivenessProbe ?? 0} / ${sm.containersTotal ?? 0} containers`), kpiCard("Missing LivenessProbe", String(sm.missingLivenessProbe ?? 0), "Deadlock auto-recovery posture")], ["Namespace", "Containers", "With Liveness", "Missing", "Coverage %"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.containers) }),
      cellPill(r.withLiveness, "ok"),
      el("span", { class: r.missingLiveness > 0 ? "pill pill-info" : "pill pill-ok", text: String(r.missingLiveness) }),
      el("span", { class: r.livenessPct >= 80 ? "pill pill-ok" : "pill pill-info", text: `${r.livenessPct}%` }),
    ], "No running containers discovered.");
  });
}

function openPodPrivilegedContainersWatchModal() {
  openLiveAuditModal("Running Privileged Containers Inventory", "Scanning Running containers for securityContext.privileged=true (system vs app)…", "/v1/live/security/pod-privileged-containers-watch", "pod-privileged-containers-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.privilegedContainers || [];
    renderAuditKpiTable(slot, [kpiCard("App Violations / System", `${sm.privilegedAppViolations ?? 0} / ${sm.privilegedSystem ?? 0}`, `${sm.privilegedTotal ?? 0} total of ${sm.containersTotal ?? 0}`), kpiCard("Workload Boundary", sm.zeroAppPrivileged ? "CLEAN (0 app)" : "REVIEW VIOLATIONS", "PSS-Baseline / Restricted guard")], ["Namespace", "Pod", "Container", "Scope"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      cellMono(r.container),
      el("span", { class: r.scope === "system" ? "pill pill-info" : "pill pill-warn", text: r.scope }),
    ], "Zero privileged containers running in the cluster.", "ok");
  });
}

function openServiceEndpointPortMismatchWatchModal() {
  openLiveAuditModal("Zero-Ready-Endpoints Service Blackholes", "Cross-checking selector-backed Services against Kubernetes Endpoints…", "/v1/live/network/service-endpoint-port-mismatch-watch", "service-endpoint-port-mismatch-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.blackholeServices || [];
    renderAuditKpiTable(slot, [kpiCard("Healthy Services", `${sm.healthyPct ?? 0}%`, `${sm.healthyWithEndpoints ?? 0} / ${sm.selectorServicesTotal ?? 0} with ready pods`), kpiCard("Zero-Ready Blackholes", String(sm.zeroReadyBlackholes ?? 0), "Services dropping traffic right now")], ["Namespace", "Service", "Type", "Ready Addresses", "Ports"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.service),
      cellPill(r.type),
      cellPill(r.readyAddresses, "warn"),
      cellMono(r.ports),
    ], "All selector-backed Services have healthy ready endpoints.", "ok");
  });
}

function openPromTsdbHeadSeriesGrowthWatchModal() {
  openMetricTableAuditModal("Prometheus TSDB Head Series & Chunks", "Querying live TSDB head series cardinality, chunks/series ratio & GC cycles…", "/v1/live/observability/prom-tsdb-head-series-growth-watch", "prom-tsdb-head-series-growth-watch", ["TSDB Head Metric", "Value"], "No TSDB head series metrics reported.", (sm) => [kpiCard("Head Series / Chunks", `${sm.headSeries ?? 0} / ${sm.headChunks ?? 0}`, `${sm.chunksPerSeries ?? 0} chunks/series`), kpiCard("Head GC Cycles", String(sm.headGcCycles ?? 0), sm.healthy ? "Cardinality within budget" : "High cardinality (>500k)")]);
}

function openHostCpuContextSwitchRateWatchModal() {
  openMetricTableAuditModal("Bare-Metal Context Switches & Interrupts", "Querying 5m Linux kernel context switches/s, hardware interrupts/s & forks/s…", "/v1/live/host/cpu-context-switch-rate-watch", "host-cpu-context-switch-rate-watch", ["Kernel Scheduler Metric", "Rate (/s)"], "No kernel context-switch metrics reported.", (sm) => [kpiCard("Context Switches / IRQs/s", `${sm.contextSwitchesPerSec ?? 0} / ${sm.interruptsPerSec ?? 0}`, sm.healthy ? "Scheduler healthy" : "Extreme scheduler contention"), kpiCard("Process Forks/s", String(sm.forksPerSec ?? 0), "5m Linux kernel scheduler activity")]);
}

function openSealLoop850Modal() {
  openLiveAuditModal("Historic Loop 850 SHA-256 Executive Seal", "Generating tamper-evident SHA-256 attestation for Loop 850 (980 OpenAPI / 790 MCP / 633-Hub)…", "/v1/live/platform/seal-loop-850", "seal-loop-850", (slot, res) => {
    const sm = res.summary || {};
    const bk = res.backendsLive || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI / Live MCP", `${sm.openapiPaths ?? 0} / ${sm.liveMcpTools ?? 0}`, `${sm.diagnosticsHubAudits ?? 0}-Audit Hub milestone`),
      kpiCard("SHA-256 Digest", String(sm.sha256Short ?? "—"), `Sealed at ${sm.sealedAt || "—"}`),
    ));
    slot.appendChild(buildTable(["Live Backend", "Connected"], Object.entries(bk).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: v ? "pill pill-ok" : "pill pill-warn", text: v ? "LIVE" : "OFFLINE" }),
    ])));
  });
}

function openDaemonsetTolerationsCoverageAuditModal() {
  openLiveAuditModal("DaemonSet Tolerations & Node Coverage", "Auditing DaemonSets for control-plane tolerations & desired vs ready nodes…", "/v1/live/workloads/daemonset-tolerations-coverage-audit", "daemonset-tolerations-coverage-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.daemonSets || [];
    renderAuditKpiTable(slot, [kpiCard("DaemonSets Ready", `${sm.readyPct ?? 0}%`, `${sm.fullyReadyCount ?? 0} / ${sm.daemonSetsTotal ?? 0} ready`), kpiCard("Control-Plane Tolerating", String(sm.controlPlaneTolerating ?? 0), "Node agent coverage")], ["Namespace", "DaemonSet", "Ready / Desired", "Tolerations", "Control-Plane"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.daemonSet),
      el("span", { class: r.ready >= r.desired ? "pill pill-ok" : "pill pill-warn", text: `${r.ready}/${r.desired}` }),
      cellPill(r.tolerationsCount),
      el("span", { class: r.toleratesControlPlane ? "pill pill-ok" : "pill pill-info", text: r.toleratesControlPlane ? "YES" : "no" }),
    ], "No DaemonSets discovered.");
  });
}

function openPodHostpathMountPathsAuditModal() {
  openLiveAuditModal("Running Pod hostPath Mounts Audit", "Scanning Running pod volumes for hostPath mounts & sensitive host directories…", "/v1/live/security/pod-hostpath-mount-paths-audit", "pod-hostpath-mount-paths-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.hostPathMounts || [];
    renderAuditKpiTable(slot, [kpiCard("Workload / Total hostPath", `${sm.workloadHostPaths ?? 0} / ${sm.hostPathMountsTotal ?? 0}`, sm.zeroWorkloadHostPaths ? "Zero app hostPath mounts" : "Review app hostPath exposure"), kpiCard("Sensitive Host Paths", String(sm.sensitiveHostPaths ?? 0), "/etc, /proc, /sys, /var/run, /")], ["Namespace", "Pod", "Volume", "Host Path", "Scope", "Sensitive"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      cellMono(r.volume),
      el("span", { class: "mono", style: "font-size:11px", text: r.hostPath }),
      el("span", { class: r.scope === "system" ? "pill pill-info" : "pill pill-warn", text: r.scope }),
      el("span", { class: r.sensitive ? "pill pill-warn" : "pill pill-info", text: r.sensitive ? "SENSITIVE" : "normal" }),
    ], "Zero hostPath mounts detected across running pods.", "ok");
  });
}

function openPvcPendingClaimsAgeWatchModal() {
  openLiveAuditModal("Pending & Lost PVC Claims Watchdog", "Scanning PersistentVolumeClaims for stuck Pending or Lost provisioning claims…", "/v1/live/storage/pvc-pending-claims-age-watch", "pvc-pending-claims-age-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pendingClaims || [];
    renderAuditKpiTable(slot, [kpiCard("Bound / Total PVCs", `${sm.boundCount ?? 0} / ${sm.pvcsTotal ?? 0}`, sm.allBound ? "100% PVCs Bound" : "Investigate stuck storage claims"), kpiCard("Pending / Lost", `${sm.pendingCount ?? 0} / ${sm.lostCount ?? 0}`, "Dynamic provisioner health")], ["Namespace", "PVC", "Phase", "StorageClass", "Age (h)"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pvc),
      cellPill(r.phase, "warn"),
      cellMono(r.storageClass),
      el("span", { class: "pill pill-warn", text: `${r.ageHours}h` }),
    ], "Zero Pending or Lost PVCs across the entire cluster.", "ok");
  });
}

function openHostNetworkTcpTwAndOrphanWatchModal() {
  openMetricTableAuditModal("Bare-Metal Linux TCP TIME_WAIT & Orphans", "Querying live kernel sockstat TCP TIME_WAIT, orphan, in-use & allocated sockets…", "/v1/live/host/network-tcp-tw-and-orphan-watch", "host-network-tcp-tw-and-orphan-watch", ["TCP Sockstat Metric", "Sockets"], "No TCP sockstat metrics reported.", (sm) => [kpiCard("TIME_WAIT / Orphan Sockets", `${sm.tcpTimeWait ?? 0} / ${sm.tcpOrphan ?? 0}`, sm.healthy ? "Healthy socket table" : "Investigate socket exhaustion"), kpiCard("In-Use / Allocated", `${sm.tcpInUse ?? 0} / ${sm.tcpAllocated ?? 0}`, "Linux kernel TCP sockstat")]);
}

function openPodStartupProbeCoverageAuditModal() {
  openLiveAuditModal("Per-Namespace StartupProbe Adoption", "Auditing Running containers for startupProbe coverage & liveness-without-startup risk…", "/v1/live/workloads/pod-startup-probe-coverage-audit", "pod-startup-probe-coverage-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("StartupProbe Coverage", `${sm.startupCoveragePct ?? 0}%`, `${sm.withStartupProbe ?? 0} / ${sm.containersTotal ?? 0} containers`), kpiCard("Liveness Without Startup", String(sm.livenessWithoutStartup ?? 0), "Slow-boot kill-loop protection")], ["Namespace", "Containers", "With Startup", "Liveness w/o Startup", "Startup %"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.containers) }),
      cellPill(r.withStartup, "ok"),
      el("span", { class: r.livenessWithoutStartup > 0 ? "pill pill-info" : "pill pill-ok", text: String(r.livenessWithoutStartup) }),
      el("span", { class: "pill pill-info", text: `${r.startupPct}%` }),
    ], "No running containers discovered.");
  });
}

function openPodReadonlyRootfsExplicitAuditModal() {
  openLiveAuditModal("Writable RootFS Containers Inventory", "Scanning Running containers with readOnlyRootFilesystem != true (system vs workload)…", "/v1/live/security/pod-readonly-rootfs-explicit-audit", "pod-readonly-rootfs-explicit-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.writableContainers || [];
    renderAuditKpiTable(slot, [kpiCard("Read-Only RootFS %", `${sm.readOnlyPct ?? 0}%`, `${sm.readOnlyCount ?? 0} / ${sm.containersTotal ?? 0} immutable`), kpiCard("Writable Workload / System", `${sm.writableWorkloadCount ?? 0} / ${sm.writableSystemCount ?? 0}`, "Immutable container hardening")], ["Namespace", "Pod", "Container", "Scope"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      cellMono(r.container),
      el("span", { class: r.scope === "system" ? "pill pill-info" : "pill pill-warn", text: r.scope }),
    ], "100% of running containers enforce readOnlyRootFilesystem=true.", "ok");
  });
}

function openServiceClusteripNoneAuditModal() {
  openLiveAuditModal("Headless Services (clusterIP=None) Audit", "Auditing Headless Services for selectors & publishNotReadyAddresses configuration…", "/v1/live/network/service-clusterip-none-audit", "service-clusterip-none-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.headlessServices || [];
    renderAuditKpiTable(slot, [kpiCard("Headless Services", String(sm.headlessServicesCount ?? 0), `out of ${sm.servicesTotal ?? 0} total Services`), kpiCard("With Selector / PublishNotReady", `${sm.withSelectorCount ?? 0} / ${sm.publishNotReadyCount ?? 0}`, "StatefulSet DNS discovery")], ["Namespace", "Service", "Has Selector", "PublishNotReady", "Ports"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.service),
      el("span", { class: r.hasSelector ? "pill pill-ok" : "pill pill-info", text: r.hasSelector ? "YES" : "no" }),
      cellPill(r.publishNotReady ? "YES" : "no"),
      cellMono(r.ports),
    ], "No Headless Services discovered.");
  });
}

function openPromAlertmanagerNotificationsTotalModal() {
  openLiveAuditModal("Alertmanager Notifications by Integration", "Querying Alertmanager cumulative notifications sent & failed per integration…", "/v1/live/observability/prom-alertmanager-notifications-total", "prom-alertmanager-notifications-total", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.integrations || [];
    renderAuditKpiTable(slot, [kpiCard("Notifications Sent / Failed", `${sm.notificationsTotal ?? 0} / ${sm.notificationsFailed ?? 0}`, sm.zeroFailures ? "Zero delivery failures" : "Investigate receiver errors"), kpiCard("Integrations Monitored", String(sm.integrationsCount ?? 0), "Alertmanager receiver ledger")], ["Integration", "Sent Total", "Failed Total"], rows, (r) => [
      cellMono(r.integration, true),
      cellPill(r.sent),
      el("span", { class: r.failed > 0 ? "pill pill-warn" : "pill pill-ok", text: String(r.failed) }),
    ], "No Alertmanager notification metrics reported.");
  });
}

function openHostDiskIoTimeWeightedWatchModal() {
  openLiveAuditModal("Bare-Metal Block Device Weighted I/O Queue", "Querying top 10 block devices 5m weighted I/O time (seconds/sec saturation)…", "/v1/live/host/disk-io-time-weighted-watch", "host-disk-io-time-weighted-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.devices || [];
    renderAuditKpiTable(slot, [kpiCard("Busiest Device / Peak", `${sm.busiestDevice ?? "—"} (${sm.peakWeightedIo ?? 0} s/s)`, `${sm.devicesReturned ?? 0} block devices`), kpiCard("I/O Queue Health", sm.healthy ? "HEALTHY" : "SATURATED", "Detects RAID/NVMe queue buildup")], ["Block Device", "Weighted I/O (s/s)"], rows, (r) => [
      cellMono(r.device, true),
      el("span", { class: r.weightedIoSecPerSec >= 2 ? "pill pill-warn" : "pill pill-ok", text: String(r.weightedIoSecPerSec) }),
    ], "No block device I/O metrics reported.");
  });
}

function openSeal800McpModal() {
  openLiveAuditModal("Historic 800 Live MCP Tools SHA-256 Seal", "Generating tamper-evident SHA-256 attestation for 800 Live Read-Only MCP Tools…", "/v1/live/platform/seal-800-mcp", "seal-800-mcp", (slot, res) => {
    const sm = res.summary || {};
    const bk = res.backendsLive || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI / Live MCP", `${sm.openapiPaths ?? 0} / ${sm.liveMcpTools ?? 0}`, `${sm.diagnosticsHubAudits ?? 0}-Audit Hub milestone`),
      kpiCard("SHA-256 Digest", String(sm.sha256Short ?? "—"), `Sealed at ${sm.sealedAt || "—"}`),
    ));
    slot.appendChild(buildTable(["Live Backend", "Connected"], Object.entries(bk).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: v ? "pill pill-ok" : "pill pill-warn", text: v ? "LIVE" : "OFFLINE" }),
    ])));
  });
}

function openPodContainerEnvfromSourcesAuditModal() {
  openLiveAuditModal("Zero-Secret Container envFrom Sources", "Counting envFrom ConfigMap & Secret bulk references across Running containers…", "/v1/live/workloads/pod-container-envfrom-sources-audit", "pod-container-envfrom-sources-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Containers With envFrom", `${sm.containersWithEnvFrom ?? 0} / ${sm.containersTotal ?? 0}`, "Zero secret values accessed"), kpiCard("ConfigMap / Secret Refs", `${sm.configMapEnvFromRefs ?? 0} / ${sm.secretEnvFromRefs ?? 0}`, "Bulk env injection footprint")], ["Namespace", "Containers", "With envFrom", "ConfigMap Refs", "Secret Refs"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.containers) }),
      cellPill(r.withEnvFrom),
      cellPill(r.configMapRefs),
      el("span", { class: r.secretRefs > 0 ? "pill pill-ok" : "pill pill-info", text: String(r.secretRefs) }),
    ], "No running containers discovered.");
  });
}

function openPodHostnetworkExemptionsListModal() {
  openLiveAuditModal("Running hostNetwork=true Pods Inventory", "Scanning Running pods with spec.hostNetwork=true (system vs workload)…", "/v1/live/security/pod-hostnetwork-exemptions-list", "pod-hostnetwork-exemptions-list", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.hostNetworkPods || [];
    renderAuditKpiTable(slot, [kpiCard("Workload / System hostNet", `${sm.workloadHostNetwork ?? 0} / ${sm.systemHostNetwork ?? 0}`, `${sm.hostNetworkTotal ?? 0} of ${sm.runningPods ?? 0} pods`), kpiCard("Workload Boundary", sm.zeroWorkloadHostNetwork ? "CLEAN (0 workload)" : "REVIEW EXEMPTIONS", "Host network isolation")], ["Namespace", "Pod", "DNS Policy", "Scope"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      cellMono(r.dnsPolicy),
      el("span", { class: r.scope === "system" ? "pill pill-info" : "pill pill-warn", text: r.scope }),
    ], "Zero hostNetwork pods running in the cluster.", "ok");
  });
}

function openPvcReclaimPolicyDistributionModal() {
  openLiveAuditModal("PVC Effective ReclaimPolicy Distribution", "Joining PVCs against StorageClasses to audit Retain vs Delete data-loss protection…", "/v1/live/storage/pvc-reclaim-policy-distribution", "pvc-reclaim-policy-distribution", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byPolicy || [];
    renderAuditKpiTable(slot, [kpiCard("Retain Protection %", `${sm.retainPct ?? 0}%`, `${sm.retainPolicyCount ?? 0} Retain / ${sm.deletePolicyCount ?? 0} Delete`), kpiCard("Total PVCs Audited", String(sm.pvcsTotal ?? 0), "Accidental deletion safeguard")], ["Reclaim Policy", "PVC Count", "Total GiB"], rows, (r) => [
      cellMono(r.reclaimPolicy, true),
      el("span", { class: r.reclaimPolicy === "Retain" ? "pill pill-ok" : "pill pill-info", text: String(r.pvcCount) }),
      el("span", { class: "pill pill-info", text: `${r.totalGiB} GiB` }),
    ], "No PVCs discovered.");
  });
}

function openHostCpuIowaitRatioWatchModal() {
  openLiveAuditModal("Bare-Metal CPU Mode Breakdown (5m)", "Querying 5m Linux CPU distribution across User, System, IOWait & Idle %…", "/v1/live/host/cpu-iowait-ratio-watch", "host-cpu-iowait-ratio-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.modes || [];
    renderAuditKpiTable(slot, [kpiCard("IOWait / Idle %", `${sm.iowaitPct ?? 0}% / ${sm.idlePct ?? 0}%`, sm.healthyIowait ? "Zero I/O wait bottleneck" : "High disk IOWait (>5%)"), kpiCard("User / System %", `${sm.userPct ?? 0}% / ${sm.systemPct ?? 0}%`, "5m host CPU utilization mix")], ["CPU Mode", "Share (%)"], rows, (m) => [
      cellMono(m.mode, true),
      el("span", { class: m.mode === "iowait" && m.pct >= 5 ? "pill pill-warn" : "pill pill-info", text: `${m.pct}%` }),
    ], "No CPU mode metrics reported.");
  });
}

function openDeploymentMinReadySecondsAuditModal() {
  openLiveAuditModal("Deployment Rollout Soak-Time Audit", "Auditing Deployments for minReadySeconds > 0 & custom progressDeadlineSeconds…", "/v1/live/workloads/deployment-min-ready-seconds-audit", "deployment-min-ready-seconds-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Soak-Time Coverage", `${sm.soakCoveragePct ?? 0}%`, `${sm.withMinReadySeconds ?? 0} / ${sm.deploymentsTotal ?? 0} Deployments`), kpiCard("Custom ProgressDeadline", String(sm.customProgressDeadline ?? 0), "Non-default rollout timeouts")], ["Namespace", "Deployments", "With minReadySeconds", "Custom Deadline"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.deployments) }),
      el("span", { class: r.withMinReady > 0 ? "pill pill-ok" : "pill pill-info", text: String(r.withMinReady) }),
      cellPill(r.customDeadline),
    ], "No Deployments discovered.");
  });
}

function openPodSupplementalGroupsAuditModal() {
  openLiveAuditModal("Pod fsGroup & SupplementalGroups Audit", "Auditing Running pod securityContext fsGroup, OnRootMismatch & supplementalGroups…", "/v1/live/security/pod-supplemental-groups-audit", "pod-supplemental-groups-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Pods With fsGroup", `${sm.withFsGroupCount ?? 0} / ${sm.runningPods ?? 0}`, `${sm.onRootMismatchCount ?? 0} OnRootMismatch`), kpiCard("SupplementalGroups", String(sm.withSupplementalGroups ?? 0), "Volume permission scoping")], ["Namespace", "Pods", "With fsGroup", "OnRootMismatch", "Supplemental"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.pods) }),
      cellPill(r.withFsGroup),
      el("span", { class: r.onRootMismatch > 0 ? "pill pill-ok" : "pill pill-info", text: String(r.onRootMismatch) }),
      cellPill(r.withSupplemental),
    ], "No running pods discovered.");
  });
}

function openIngressPathTypeDistributionModal() {
  openLiveAuditModal("Ingress Rule pathType Distribution", "Auditing Kubernetes Ingress HTTP paths by pathType (Prefix, Exact, ImplSpecific)…", "/v1/live/network/ingress-path-type-distribution", "ingress-path-type-distribution", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pathTypes || [];
    renderAuditKpiTable(slot, [kpiCard("Explicit pathType %", `${sm.explicitPathTypePct ?? 0}%`, `${sm.prefixCount ?? 0} Prefix / ${sm.exactCount ?? 0} Exact`), kpiCard("ImplementationSpecific", String(sm.implementationSpecificCount ?? 0), `out of ${sm.pathsTotal ?? 0} total paths`)], ["pathType", "Rules Count"], rows, (r) => [
      cellMono(r.pathType, true),
      el("span", { class: r.pathType === "ImplementationSpecific" ? "pill pill-warn" : "pill pill-ok", text: String(r.count) }),
    ], "No Ingress HTTP paths discovered.");
  });
}

function openPromScrapeDurationP95WatchModal() {
  openLiveAuditModal("Prometheus Fleet Scrape Latency SLA", "Querying fleet-wide scrape_duration_seconds p95, max & avg milliseconds…", "/v1/live/observability/prom-scrape-duration-p95-watch", "prom-scrape-duration-p95-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("p95 / Max Scrape Latency", `${sm.p95ScrapeMs ?? 0} / ${sm.maxScrapeMs ?? 0} ms`, sm.healthy ? "Fast scrape SLA (<1000ms)" : "Slow exporter detected"), kpiCard("Avg Scrape Latency", `${sm.avgScrapeMs ?? 0} ms`, "Fleet-wide Prometheus scrape speed")], ["Scrape Latency Metric", "Milliseconds"], rows, (m) => [
      cellMono(m.metric, true),
      el("span", { class: "pill pill-info", text: `${m.value} ms` }),
    ], "No scrape duration metrics reported.");
  });
}

function openHostMemoryAvailableRatioWatchModal() {
  openMetricTableAuditModal("Bare-Metal MemAvailable & Cached Headroom", "Querying Linux MemAvailable vs MemTotal & reclaimable page-cache headroom (GiB)…", "/v1/live/host/memory-available-ratio-watch", "host-memory-available-ratio-watch", ["Host Memory Metric", "Value"], "No host memory headroom metrics reported.", (sm) => [kpiCard("MemAvailable Headroom", `${sm.availableGiB ?? 0} / ${sm.totalGiB ?? 0} GiB (${sm.availablePct ?? 0}%)`, sm.healthy ? "Ample RAM headroom (>=15%)" : "Low RAM headroom!"), kpiCard("Reclaimable Page Cache", `${sm.cachedGiB ?? 0} GiB`, "Linux kernel filesystem cache")]);
}

function openSeal1000Modal() {
  openLiveAuditModal("GRAND HISTORIC 1,000 OpenAPI / 810 MCP / 653-Hub Seal", "Generating tamper-evident SHA-256 attestation sealing 1,000 OpenAPI 3.1 paths & 810 live MCP tools…", "/v1/live/platform/seal-1000", "seal-1000", (slot, res) => {
    const sm = res.summary || {};
    const bk = res.backendsLive || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI / Live MCP", `${sm.openapiPaths ?? 0} / ${sm.liveMcpTools ?? 0}`, `${sm.diagnosticsHubAudits ?? 0}-Audit Hub milestone`),
      kpiCard("SHA-256 Digest", String(sm.sha256Short ?? "—"), `Sealed at ${sm.sealedAt || "—"}`),
    ));
    slot.appendChild(buildTable(["Live Backend", "Connected"], Object.entries(bk).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: v ? "pill pill-ok" : "pill pill-warn", text: v ? "LIVE" : "OFFLINE" }),
    ])));
  });
}

function openPodQosClassBreakdownAuditModal() {
  openLiveAuditModal("Per-Namespace Pod QoS Class Breakdown", "Auditing Running pods across Guaranteed, Burstable & BestEffort OOM QoS tiers…", "/v1/live/workloads/pod-qos-class-breakdown-audit", "pod-qos-class-breakdown-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("OOM-Protected QoS %", `${sm.oomProtectedPct ?? 0}%`, `${sm.guaranteedCount ?? 0} Guaranteed / ${sm.burstableCount ?? 0} Burstable`), kpiCard("BestEffort Eviction Risk", String(sm.bestEffortCount ?? 0), `out of ${sm.runningPods ?? 0} running pods`)], ["Namespace", "Pods", "Guaranteed", "Burstable", "BestEffort", "Protected %"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.pods) }),
      cellPill(r.guaranteed, "ok"),
      cellPill(r.burstable),
      el("span", { class: r.bestEffort > 0 ? "pill pill-warn" : "pill pill-ok", text: String(r.bestEffort) }),
      el("span", { class: r.protectedPct >= 90 ? "pill pill-ok" : "pill pill-info", text: `${r.protectedPct}%` }),
    ], "No running pods discovered.");
  });
}

function openPodInitContainerImagesAuditModal() {
  openLiveAuditModal("Running Pod InitContainer Images & Limits", "Auditing Running pod initContainers for :latest tag risk & resource limits…", "/v1/live/workloads/pod-init-container-images-audit", "pod-init-container-images-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.initContainers || [];
    renderAuditKpiTable(slot, [kpiCard("Limits Coverage", `${sm.limitsCoveragePct ?? 0}%`, `${sm.withResourceLimits ?? 0} / ${sm.initContainersTotal ?? 0} initContainers`), kpiCard(":latest Tag Risks", String(sm.latestTagRiskCount ?? 0), "Mutable init-container tags")], ["Namespace", "Pod", "InitContainer", "Image", ":latest", "Limits"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      cellMono(r.initContainer),
      el("span", { class: "mono", style: "font-size:11px", text: r.image }),
      el("span", { class: r.latestRisk ? "pill pill-warn" : "pill pill-ok", text: r.latestRisk ? "RISK" : "pinned" }),
      el("span", { class: r.hasLimits ? "pill pill-ok" : "pill pill-info", text: r.hasLimits ? "YES" : "none" }),
    ], "No initContainers found on running pods.");
  });
}

function openPvcMountedVsUnmountedAuditModal() {
  openLiveAuditModal("Mounted vs Unmounted/Orphaned PVCs", "Cross-joining PersistentVolumeClaims against Pod mounts to spot wasted storage…", "/v1/live/storage/pvc-mounted-vs-unmounted-audit", "pvc-mounted-vs-unmounted-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.unmountedPvcs || [];
    renderAuditKpiTable(slot, [kpiCard("Mounted PVCs %", `${sm.mountedPct ?? 0}%`, `${sm.mountedCount ?? 0} / ${sm.pvcsTotal ?? 0} actively mounted`), kpiCard("Unmounted / Orphan GiB", `${sm.unmountedCount ?? 0} (${sm.unmountedGiB ?? 0} GiB)`, "Review detached claims")], ["Namespace", "PVC", "Phase", "StorageClass", "Capacity (GiB)"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pvc),
      cellPill(r.phase),
      cellMono(r.storageClass),
      el("span", { class: "pill pill-warn", text: `${r.capacityGiB} GiB` }),
    ], "100% of cluster PVCs are actively mounted by running pods.", "ok");
  });
}

function openPromTsdbHeadChunksRatioModal() {
  openMetricTableAuditModal("Prometheus TSDB Head Chunks Churn", "Querying TSDB active head chunks, created, removed & chunks-per-series ratio…", "/v1/live/observability/prom-tsdb-head-chunks-ratio", "prom-tsdb-head-chunks-ratio", ["TSDB Head Chunks Metric", "Value"], "No TSDB head chunks metrics reported.", (sm) => [kpiCard("Chunks / Series Ratio", `${sm.chunksPerSeries ?? 0}x`, `${sm.activeChunks ?? 0} chunks / ${sm.activeSeries ?? 0} series`), kpiCard("Created / Removed Total", `${sm.createdTotal ?? 0} / ${sm.removedTotal ?? 0}`, sm.healthy ? "Healthy TSDB head churn" : "High chunk ratio (>10x)")]);
}

function openPodVolumeSubpathUsageAuditModal() {
  openLiveAuditModal("Container volumeMounts subPath Audit", "Scanning Running containers for subPath/subPathExpr mounts & ConfigMap live-reload caveats…", "/v1/live/workloads/pod-volume-subpath-usage-audit", "pod-volume-subpath-usage-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.subPathMounts || [];
    renderAuditKpiTable(slot, [kpiCard("subPath Mounts", String(sm.subPathMountsTotal ?? 0), `out of ${sm.volumeMountsTotal ?? 0} total volumeMounts`), kpiCard("ConfigMap subPath Mounts", String(sm.configMapSubPathCount ?? 0), "Require pod restart on ConfigMap edit")], ["Namespace", "Pod", "Container", "Volume", "subPath", "ConfigMap"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      cellMono(r.container),
      cellMono(r.volume),
      el("span", { class: "mono", style: "font-size:11px", text: r.subPath }),
      el("span", { class: r.isConfigMap ? "pill pill-warn" : "pill pill-info", text: r.isConfigMap ? "CM-NO-RELOAD" : "other" }),
    ], "Zero subPath volumeMounts detected across running pods.", "ok");
  });
}

function openPodImageDigestVsTagAuditModal() {
  openLiveAuditModal("Immutable @sha256: Digest vs Tag Matrix", "Auditing Running container images for immutable @sha256: digest pinning…", "/v1/live/security/pod-image-digest-vs-tag-audit", "pod-image-digest-vs-tag-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Digest-Pinned %", `${sm.digestPinnedPct ?? 0}%`, `${sm.digestPinnedCount ?? 0} / ${sm.containersTotal ?? 0} immutable`), kpiCard("Mutable Tag-Only", String(sm.tagOnlyCount ?? 0), "Supply-chain immutability posture")], ["Namespace", "Containers", "Digest Pinned", "Tag-Only", "Digest %"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.containers) }),
      cellPill(r.digestPinned, "ok"),
      el("span", { class: r.tagOnly > 0 ? "pill pill-info" : "pill pill-ok", text: String(r.tagOnly) }),
      el("span", { class: r.digestPct >= 80 ? "pill pill-ok" : "pill pill-info", text: `${r.digestPct}%` }),
    ], "No running containers discovered.");
  });
}

function openNetworkpolicyEgressRulesAuditModal() {
  openLiveAuditModal("NetworkPolicy Egress Confinement Audit", "Auditing Kubernetes NetworkPolicies for Egress vs Ingress-only policyTypes…", "/v1/live/network/networkpolicy-egress-rules-audit", "networkpolicy-egress-rules-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Egress Policy Adoption", `${sm.egressAdoptionPct ?? 0}%`, `${sm.egressPolicies ?? 0} Egress / ${sm.ingressPolicies ?? 0} Ingress`), kpiCard("Bidirectional Policies", String(sm.bothDirections ?? 0), `out of ${sm.policiesTotal ?? 0} total NetworkPolicies`)], ["Namespace", "Policies", "Ingress", "Egress", "Both"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.policies) }),
      cellPill(r.ingressPolicies),
      el("span", { class: r.egressPolicies > 0 ? "pill pill-ok" : "pill pill-info", text: String(r.egressPolicies) }),
      cellPill(r.bothDirections, "ok"),
    ], "No NetworkPolicies discovered.");
  });
}

function openPromSdDiscoveredTargetsByConfigModal() {
  openLiveAuditModal("Prometheus SD Targets by Scrape Config", "Querying prometheus_sd_discovered_targets across all active scrape config pools…", "/v1/live/observability/prom-sd-discovered-targets-by-config", "prom-sd-discovered-targets-by-config", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.configs || [];
    renderAuditKpiTable(slot, [kpiCard("SD Scrape Configs / Targets", `${sm.scrapeConfigsCount ?? 0} / ${sm.totalDiscoveredTargets ?? 0}`, `Largest pool: ${sm.largestConfig ?? "—"}`), kpiCard("Service Discovery", "LIVE", "Pre-relabel Prometheus SD pools")], ["Scrape SD Config", "Discovered Targets"], rows, (r) => [
      cellMono(r.config, true),
      cellPill(r.discoveredTargets),
    ], "No Prometheus SD target metrics reported.");
  });
}

function openHostFilefdHeadroomWatchModal() {
  openMetricTableAuditModal("Bare-Metal Open FDs & Kernel Entropy", "Querying Linux kernel allocated file-descriptors & cryptographic entropy pool bits…", "/v1/live/host/filefd-headroom-watch", "host-filefd-headroom-watch", ["Kernel FD / Entropy Metric", "Value"], "No FD/entropy metrics reported.", (sm) => [kpiCard("Allocated Open FDs", String(sm.allocatedFds ?? 0), sm.healthy ? "Healthy FD & entropy posture" : "Check FD/entropy pressure"), kpiCard("Kernel Entropy Pool", `${sm.entropyAvailableBits ?? 0} / ${sm.entropyPoolSizeBits ?? 0} bits (${sm.entropyFillPct ?? 0}%)`, "Cryptographic PRNG readiness")]);
}

function openPodContainerLifecycleHooksListModal() {
  openLiveAuditModal("Container Lifecycle Hooks Inventory", "Listing Running containers with preStop / postStart graceful-shutdown lifecycle hooks…", "/v1/live/workloads/pod-container-lifecycle-hooks-list", "pod-container-lifecycle-hooks-list", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.hooks || [];
    renderAuditKpiTable(slot, [kpiCard("preStop Coverage", `${sm.preStopCoveragePct ?? 0}%`, `${sm.withPreStopCount ?? 0} / ${sm.containersTotal ?? 0} containers`), kpiCard("postStart Hooks", String(sm.withPostStartCount ?? 0), "Graceful drain & init hooks")], ["Namespace", "Pod", "Container", "preStop", "postStart"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      cellMono(r.container),
      el("span", { class: r.preStop ? "pill pill-ok" : "pill pill-info", text: r.preStop ? "YES" : "no" }),
      el("span", { class: r.postStart ? "pill pill-ok" : "pill pill-info", text: r.postStart ? "YES" : "no" }),
    ], "No container lifecycle hooks found.");
  });
}

function openPodRunasNonrootExplicitListModal() {
  openLiveAuditModal("Containers Lacking Effective runAsNonRoot=true", "Scanning Running containers missing effective runAsNonRoot=true (system vs workload)…", "/v1/live/security/pod-runas-nonroot-explicit-list", "pod-runas-nonroot-explicit-list", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.missingNonRoot || [];
    renderAuditKpiTable(slot, [kpiCard("Non-Root Enforced %", `${sm.enforcedPct ?? 0}%`, `${sm.enforcedNonRootCount ?? 0} / ${sm.containersTotal ?? 0} containers`), kpiCard("Workload / System Gaps", `${sm.workloadGaps ?? 0} / ${sm.systemGaps ?? 0}`, "PSS-Restricted non-root punch-list")], ["Namespace", "Pod", "Container", "Effective Value", "Scope"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      cellMono(r.container),
      el("span", { class: r.effectiveValue === "false" ? "pill pill-warn" : "pill pill-info", text: r.effectiveValue }),
      el("span", { class: r.scope === "system" ? "pill pill-info" : "pill pill-warn", text: r.scope }),
    ], "100% of running containers enforce effective runAsNonRoot=true.", "ok");
  });
}

function openPvcStorageclassDefaultAuditModal() {
  openLiveAuditModal("StorageClass Single-Default & Expansion Audit", "Auditing cluster StorageClasses for single-default hygiene, binding mode & expansion…", "/v1/live/storage/pvc-storageclass-default-audit", "pvc-storageclass-default-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.storageClasses || [];
    renderAuditKpiTable(slot, [kpiCard("Default Classes", String(sm.defaultClassesCount ?? 0), sm.singleDefaultClean ? "Single default class clean" : "Check default StorageClass annotations"), kpiCard("Expandable / Total", `${sm.expandableCount ?? 0} / ${sm.storageClassesTotal ?? 0}`, "Online PVC resize readiness")], ["StorageClass", "Provisioner", "Default", "Reclaim", "Binding", "Expand"], rows, (r) => [
      cellMono(r.storageClass, true),
      el("span", { class: "mono", style: "font-size:11px", text: r.provisioner }),
      el("span", { class: r.isDefault ? "pill pill-ok" : "pill pill-info", text: r.isDefault ? "DEFAULT" : "—" }),
      el("span", { class: r.reclaimPolicy === "Retain" ? "pill pill-ok" : "pill pill-info", text: r.reclaimPolicy }),
      cellMono(r.bindingMode),
      el("span", { class: r.allowExpansion ? "pill pill-ok" : "pill pill-info", text: r.allowExpansion ? "YES" : "no" }),
    ], "No StorageClasses discovered.");
  });
}

function openPromEngineQueriesConcurrencyModal() {
  openMetricTableAuditModal("Prometheus PromQL Engine Concurrency", "Querying active concurrent PromQL queries, max budget & cumulative samples processed…", "/v1/live/observability/prom-engine-queries-concurrency", "prom-engine-queries-concurrency", ["PromQL Engine Metric", "Value"], "No PromQL engine metrics reported.", (sm) => [kpiCard("Active / Max Queries", `${sm.activeQueries ?? 0} / ${sm.maxConcurrentQueries ?? 0} (${sm.concurrencyUtilPct ?? 0}%)`, sm.healthy ? "Ample PromQL concurrency headroom" : "Near query concurrency ceiling"), kpiCard("Cumulative Query Samples", String(sm.querySamplesTotal ?? 0), "Total PromQL samples evaluated")]);
}

function openHostNetworkArpAndNeighWatchModal() {
  openLiveAuditModal("Bare-Metal L2 ARP / Neighbor Table", "Querying Linux kernel L2 ARP/neighbor table entries per network interface…", "/v1/live/host/network-arp-and-neigh-watch", "host-network-arp-and-neigh-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.interfaces || [];
    renderAuditKpiTable(slot, [kpiCard("Total ARP Entries", String(sm.totalArpEntries ?? 0), `${sm.interfacesCount ?? 0} interfaces (largest: ${sm.largestDevice ?? "—"})`), kpiCard("L2 Neighbor Health", sm.healthy ? "HEALTHY" : "HIGH TABLE SIZE", "Prevents gc_thresh neighbor overflow")], ["Interface", "ARP Entries"], rows, (r) => [
      cellMono(r.device, true),
      cellPill(r.arpEntries),
    ], "No ARP neighbor metrics reported.");
  });
}

function openPodEnvValuefromFieldrefAuditModal() {
  openLiveAuditModal("Zero-Secret Container Env Sources Breakdown", "Classifying Running container env vars across Downward API, ConfigMap, Secret & literal…", "/v1/live/workloads/pod-env-valuefrom-fieldref-audit", "pod-env-valuefrom-fieldref-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Total Env Vars / SecretRefs", `${sm.envVarsTotal ?? 0} / ${sm.secretKeyRefCount ?? 0}`, "Zero secret values accessed"), kpiCard("Downward API / ConfigMap / Literal", `${sm.downwardApiCount ?? 0} / ${sm.configMapKeyRefCount ?? 0} / ${sm.literalCount ?? 0}`, "Container config provenance")], ["Namespace", "Env Total", "Downward API", "CM Ref", "Secret Ref", "Literal"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.envVars) }),
      cellPill(r.downwardApi),
      cellPill(r.configMapKeyRef),
      cellPill(r.secretKeyRef, "ok"),
      cellPill(r.literal),
    ], "No running container env vars discovered.");
  });
}

function openPodAllowPrivEscalationListModal() {
  openLiveAuditModal("Containers Missing allowPrivilegeEscalation=false", "Scanning Running containers lacking explicit allowPrivilegeEscalation=false…", "/v1/live/security/pod-allow-priv-escalation-list", "pod-allow-priv-escalation-list", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.missingContainers || [];
    renderAuditKpiTable(slot, [kpiCard("Hardened False %", `${sm.hardenedPct ?? 0}%`, `${sm.hardenedFalseCount ?? 0} / ${sm.containersTotal ?? 0} containers`), kpiCard("Workload / System Gaps", `${sm.workloadGaps ?? 0} / ${sm.systemGaps ?? 0}`, "PSS-Restricted privilege escalation guard")], ["Namespace", "Pod", "Container", "Value", "Scope"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      cellMono(r.container),
      el("span", { class: r.value === "true" ? "pill pill-warn" : "pill pill-info", text: r.value }),
      el("span", { class: r.scope === "system" ? "pill pill-info" : "pill pill-warn", text: r.scope }),
    ], "100% of running containers set allowPrivilegeEscalation=false.", "ok");
  });
}

function openServiceExternalNameAuditModal() {
  openLiveAuditModal("ExternalName Services SSRF Guardrail", "Auditing cluster Services for type=ExternalName DNS redirects & type distribution…", "/v1/live/network/service-external-name-audit", "service-external-name-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.externalNameServices || [];
    renderAuditKpiTable(slot, [kpiCard("ExternalName Services", String(sm.externalNameCount ?? 0), sm.zeroExternalName ? "Zero ExternalName SSRF exposure" : "Review external DNS redirects"), kpiCard("ClusterIP / LB / NodePort", `${sm.clusterIpCount ?? 0} / ${sm.loadBalancerCount ?? 0} / ${sm.nodePortCount ?? 0}`, `${sm.servicesTotal ?? 0} total Services`)], ["Namespace", "Service", "ExternalName Target"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.service),
      cellPill(r.externalName, "warn"),
    ], "Zero ExternalName Services present in the cluster.", "ok");
  });
}

function openPromEngineQueryLogStatusModal() {
  openLiveAuditModal("Prometheus Engine Query Slices & Log", "Querying PromQL engine execution slice counts & query-log enabled status…", "/v1/live/observability/prom-engine-query-log-status", "prom-engine-query-log-status", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.slices || [];
    renderAuditKpiTable(slot, [kpiCard("Inner Eval Queries", String(sm.innerEvalCount ?? 0), `${sm.slicesTracked ?? 0} execution slices`), kpiCard("Query Log Enabled", sm.queryLogEnabled ? "ENABLED" : "DISABLED", "PromQL slow-query audit toggle")], ["Engine Slice", "Cumulative Evaluations"], rows, (r) => [
      cellMono(r.slice, true),
      cellPill(r.evaluations),
    ], "No PromQL engine slice metrics reported.");
  });
}

function openHostDiskReadsWritesCompletedWatchModal() {
  openLiveAuditModal("Bare-Metal Block Device Read/Write IOPS", "Querying top block devices 5m Read & Write completed IOPS…", "/v1/live/host/disk-reads-writes-completed-watch", "host-disk-reads-writes-completed-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.devices || [];
    renderAuditKpiTable(slot, [kpiCard("Read / Write IOPS (Top)", `${sm.totalReadIops ?? 0} / ${sm.totalWriteIops ?? 0}`, `Busiest: ${sm.busiestDevice ?? "—"}`), kpiCard("Block Devices Monitored", String(sm.devicesReturned ?? 0), "5m NVMe/SATA/RAID IOPS")], ["Block Device", "Read IOPS", "Write IOPS", "Total IOPS"], rows, (r) => [
      cellMono(r.device, true),
      cellPill(r.readIops),
      cellPill(r.writeIops),
      cellPill(r.totalIops, "ok"),
    ], "No block device IOPS metrics reported.");
  });
}

function openPodContainerImagepullAlwaysListModal() {
  openLiveAuditModal("Containers Using imagePullPolicy=Always", "Scanning Running containers for imagePullPolicy=Always registry dependency risk…", "/v1/live/workloads/pod-container-imagepull-always-list", "pod-container-imagepull-always-list", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.alwaysPullContainers || [];
    renderAuditKpiTable(slot, [kpiCard("Cache-Friendly Pull %", `${sm.cacheFriendlyPct ?? 0}%`, `${sm.ifNotPresentCount ?? 0} IfNotPresent / ${sm.neverPullCount ?? 0} Never`), kpiCard("Always Pull Containers", String(sm.alwaysPullCount ?? 0), `out of ${sm.containersTotal ?? 0} running containers`)], ["Namespace", "Pod", "Container", "Image"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      cellMono(r.container),
      el("span", { class: "mono", style: "font-size:11px", text: r.image }),
    ], "Zero running containers use imagePullPolicy=Always (100% cache-resilient).", "ok");
  });
}

function openPodEmptyDirMemoryMediumWatchModal() {
  openLiveAuditModal("RAM-Backed emptyDir (tmpfs) Watchdog", "Scanning Running pod volumes for emptyDir medium=Memory & unbounded sizeLimit…", "/v1/live/security/pod-empty-dir-memory-medium-watch", "pod-empty-dir-memory-medium-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.tmpfsVolumes || [];
    renderAuditKpiTable(slot, [kpiCard("RAM tmpfs Volumes", String(sm.memoryTmpfsCount ?? 0), `out of ${sm.emptyDirVolumesTotal ?? 0} emptyDir volumes`), kpiCard("Unbounded tmpfs", String(sm.unboundedTmpfsCount ?? 0), sm.allTmpfsBounded ? "All tmpfs volumes size-bounded" : "Add sizeLimit to prevent RAM exhaustion")], ["Namespace", "Pod", "Volume", "sizeLimit", "Bounded"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      cellMono(r.volume),
      el("span", { class: r.bounded ? "pill pill-ok" : "pill pill-warn", text: r.sizeLimit }),
      el("span", { class: r.bounded ? "pill pill-ok" : "pill pill-warn", text: r.bounded ? "YES" : "NO" }),
    ], "No RAM-backed emptyDir (medium=Memory) volumes discovered.");
  });
}

function openIngressDuplicateHostsWatchModal() {
  openLiveAuditModal("Ingress Host + Path Conflict Detector", "Cross-checking all Kubernetes Ingresses for duplicate host+path routing collisions…", "/v1/live/network/ingress-duplicate-hosts-watch", "ingress-duplicate-hosts-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.collisions || [];
    renderAuditKpiTable(slot, [kpiCard("Routes Scanned / Unique", `${sm.routesScanned ?? 0} / ${sm.uniqueRoutes ?? 0}`, sm.zeroCollisions ? "Zero routing collisions" : "Resolve conflicting Ingresses"), kpiCard("Host+Path Collisions", String(sm.collisionsCount ?? 0), "Cross-namespace Ingress ambiguity guard")], ["Host", "Path", "Count", "Conflicting Ingresses"], rows, (r) => [
      cellMono(r.host, true),
      cellMono(r.path),
      cellPill(r.ingressesCount, "warn"),
      el("span", { class: "mono", style: "font-size:11px", text: r.ingresses }),
    ], "Zero overlapping host+path Ingress collisions detected.", "ok");
  });
}

function openPromTsdbBlocksLoadedSummaryModal() {
  openMetricTableAuditModal("Prometheus TSDB On-Disk Blocks & Span", "Querying TSDB loaded blocks count & effective historical retention span (days)…", "/v1/live/observability/prom-tsdb-blocks-loaded-summary", "prom-tsdb-blocks-loaded-summary", ["TSDB Storage Metric", "Value"], "No TSDB block metrics reported.", (sm) => [kpiCard("TSDB Blocks Loaded", String(sm.blocksLoaded ?? 0), sm.healthy ? "On-disk TSDB blocks healthy" : "Check TSDB storage"), kpiCard("Effective Retention Span", `${sm.retentionSpanDays ?? 0} days`, "Oldest block to head max timestamp")]);
}

function openHostCpuLoadVsCoresWatchModal() {
  openMetricTableAuditModal("Bare-Metal Load Averages vs CPU Cores", "Querying Linux 1m/5m/15m load averages normalized by logical CPU core count…", "/v1/live/host/cpu-load-vs-cores-watch", "host-cpu-load-vs-cores-watch", ["CPU Load Metric", "Value"], "No host CPU load metrics reported.", (sm) => [kpiCard("Load 1m / 5m / 15m", `${sm.load1m ?? 0} / ${sm.load5m ?? 0} / ${sm.load15m ?? 0}`, `${sm.logicalCores ?? 0} logical cores`), kpiCard("5m Load / Core Ratio", `${sm.load5mPerCore ?? 0}x`, sm.healthy ? "Within capacity (<1.5x)" : "CPU run-queue saturated!")]);
}

function openPodTerminationGraceZeroListModal() {
  openLiveAuditModal("Short-Grace (<10s) Abrupt-Kill Pods", "Scanning Running pods with terminationGracePeriodSeconds < 10s (abrupt SIGKILL risk)…", "/v1/live/workloads/pod-termination-grace-zero-list", "pod-termination-grace-zero-list", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.shortGracePods || [];
    renderAuditKpiTable(slot, [kpiCard("Short Grace (<10s) / 0s", `${sm.shortGraceUnder10s ?? 0} / ${sm.zeroGracePods ?? 0}`, `out of ${sm.runningPods ?? 0} running pods`), kpiCard("Graceful Shutdown Posture", sm.zeroAbruptKills ? "CLEAN (0 abrupt)" : "REVIEW SHORT GRACE", "Prevents mid-request SIGKILL drops")], ["Namespace", "Pod", "Grace Period (s)"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pod),
      el("span", { class: "pill pill-warn", text: `${r.graceSeconds}s` }),
    ], "Zero running pods with terminationGracePeriodSeconds < 10s.", "ok");
  });
}

function openPodRunasGroupExplicitListModal() {
  openLiveAuditModal("Per-Namespace Explicit Non-Root runAsGroup", "Auditing Running containers for explicit non-root runAsGroup (>0) vs GID 0 vs unset…", "/v1/live/security/pod-runas-group-explicit-list", "pod-runas-group-explicit-list", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Explicit Non-Root GID %", `${sm.explicitNonRootGidPct ?? 0}%`, `${sm.nonRootGidCount ?? 0} / ${sm.containersTotal ?? 0} containers`), kpiCard("GID 0 / Unset", `${sm.gidZeroCount ?? 0} / ${sm.unsetCount ?? 0}`, "Explicit group-ID confinement")], ["Namespace", "Containers", "Non-Root GID", "GID 0", "Unset", "Non-Root %"], rows, (r) => [
      cellMono(r.namespace, true),
      el("span", { text: String(r.containers) }),
      cellPill(r.nonRootGid, "ok"),
      el("span", { class: r.gidZero > 0 ? "pill pill-warn" : "pill pill-ok", text: String(r.gidZero) }),
      cellPill(r.unset),
      el("span", { class: "pill pill-info", text: `${r.explicitNonRootGidPct}%` }),
    ], "No running containers discovered.");
  });
}

function openPvcBoundWithoutStorageclassWatchModal() {
  openLiveAuditModal("PVCs Missing Explicit StorageClass", "Scanning PVCs for empty storageClassName (static/legacy PV bindings)…", "/v1/live/storage/pvc-bound-without-storageclass-watch", "pvc-bound-without-storageclass-watch", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.missingClassPvcs || [];
    renderAuditKpiTable(slot, [kpiCard("Explicit StorageClass %", `${sm.explicitClassPct ?? 0}%`, `${sm.explicitClassCount ?? 0} / ${sm.pvcsTotal ?? 0} PVCs`), kpiCard("Missing StorageClass", String(sm.missingClassCount ?? 0), "Dynamic provisioner governance")], ["Namespace", "PVC", "Phase", "Volume Name"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.pvc),
      cellPill(r.phase),
      cellMono(r.volumeName || "—"),
    ], "100% of cluster PVCs declare an explicit StorageClassName.", "ok");
  });
}

function openPromTsdbSymbolTableWatchModal() {
  openMetricTableAuditModal("Prometheus TSDB Symbol-Table & Series Churn", "Querying TSDB symbol-table KiB footprint & cumulative head series created/removed…", "/v1/live/observability/prom-tsdb-symbol-table-watch", "prom-tsdb-symbol-table-watch", ["TSDB Symbol Metric", "Value"], "No TSDB symbol-table metrics reported.", (sm) => [kpiCard("Symbol Table Size", `${sm.symbolTableKiB ?? 0} KiB`, sm.healthy ? "Compact label cardinality" : "High symbol table memory"), kpiCard("Series Created / Removed", `${sm.seriesCreatedTotal ?? 0} / ${sm.seriesRemovedTotal ?? 0}`, "TSDB label-set churn ledger")]);
}

function openHostNetworkIcmpErrorsRateWatchModal() {
  openMetricTableAuditModal("Bare-Metal Linux ICMP Traffic & Errors (5m)", "Querying 5m Linux kernel ICMP InErrors, InMsgs & OutMsgs packet rates…", "/v1/live/host/network-icmp-errors-rate-watch", "host-network-icmp-errors-rate-watch", ["ICMP Metric", "Rate (/s)"], "No Linux ICMP metrics reported.", (sm) => [kpiCard("ICMP InErrors/s", String(sm.icmpInErrorsPerSec ?? 0), sm.zeroIcmpErrors ? "Zero ICMP protocol errors" : "Investigate network MTU/ICMP errors"), kpiCard("ICMP In / Out Msgs/s", `${sm.icmpInMsgsPerSec ?? 0} / ${sm.icmpOutMsgsPerSec ?? 0}`, "5m host ICMP packet rate")]);
}

