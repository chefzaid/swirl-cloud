function openDiagnosticsHubModal(initialCat = "All") {
  const catalog = [
    { cat: "Executive", title: "8-Domain Platform Scorecard", desc: "Weighted A+–F score across Compute, Storage, Network, Security, Obs, GitOps, Host, Gov", run: () => openPlatformScorecardModal() },
    { cat: "Executive", title: "Executive Platform Pulse", desc: "Single-call green/attention status across nodes, pods, env leaks & routes", run: () => openExecPulseModal() },
    { cat: "Executive", title: "Platform Readiness Certificate", desc: "SHA-256 signed readiness certificate + live OpenAPI/MCP surface", run: () => openPlatformCertModal() },
    { cat: "Executive", title: "Enterprise Platform Manifest (300 MCP)", desc: "SHA-256 signed live inventory & 490 OpenAPI / 300 MCP manifest", run: () => openPlatformManifestModal() },
    { cat: "Executive", title: "500-OpenAPI / 310-MCP Readiness Seal", desc: "Tamper-evident SHA-256 executive seal across all 500 endpoints", run: () => openPlatformSeal500Modal() },
    { cat: "Executive", title: "550-OpenAPI / 360-MCP / 203-Hub Seal", desc: "Tamper-evident SHA-256 executive attestation across 550+ endpoints", run: () => openPlatformSeal550Modal() },
    { cat: "Executive", title: "400-MCP / 590-OpenAPI / 243-Hub Seal", desc: "Tamper-evident SHA-256 executive attestation for 400+ live MCP tools", run: () => openPlatformSeal400McpModal() },
    { cat: "Executive", title: "600-OpenAPI / 410-MCP / 253-Hub Seal", desc: "Tamper-evident SHA-256 executive attestation for 600+ OpenAPI paths", run: () => openPlatformSeal600Modal() },
    { cat: "Executive", title: "Loop 500 Seal (630 API / 440 MCP)", desc: "Tamper-evident SHA-256 landmark attestation for Loop 500 across 6 live backends", run: () => openPlatformSealLoop500Modal() },
    { cat: "Executive", title: "650-OpenAPI / 460-MCP / 303-Hub Seal", desc: "Tamper-evident SHA-256 executive attestation sealing 300+ Hub audits", run: () => openPlatformSeal650Modal() },
    { cat: "Executive", title: "Loop 550 Seal (680 API / 490 MCP)", desc: "Tamper-evident SHA-256 attestation sealing Loop 550 & 333-Audit Hub", run: () => openPlatformSealLoop550Modal() },
    { cat: "Executive", title: "500-MCP / 690-API / 343-Hub Seal", desc: "Tamper-evident SHA-256 historic attestation sealing 500+ Live MCP tools", run: () => openPlatformSeal500McpModal() },
    { cat: "Executive", title: "700-OpenAPI / 510-MCP / 353-Hub Seal", desc: "Tamper-evident SHA-256 historic attestation sealing 700+ OpenAPI 3.1 paths", run: () => openPlatformSeal700Modal() },
    { cat: "Executive", title: "Loop 600 Seal (730 API / 540 MCP)", desc: "Tamper-evident SHA-256 landmark attestation sealing Loop 600 & 383-Hub", run: () => openPlatformSealLoop600Modal() },
    { cat: "Executive", title: "550-MCP Seal (740 API / 393 Hub)", desc: "Tamper-evident SHA-256 landmark attestation sealing 550 live MCP tools", run: () => openPlatformSeal550McpModal() },
    { cat: "Executive", title: "750-API / 560-MCP / 403-Hub Seal", desc: "Tamper-evident SHA-256 landmark attestation crossing 750 API & 400+ Hub", run: () => openPlatformSeal750Modal() },
    { cat: "Executive", title: "Loop 650 Seal (780 API / 590 MCP)", desc: "Tamper-evident SHA-256 landmark attestation sealing Loop 650 & 433-Hub", run: () => openPlatformSealLoop650Modal() },
    { cat: "Executive", title: "600-MCP Seal (790 API / 443 Hub)", desc: "Tamper-evident SHA-256 landmark attestation sealing 600 live MCP tools", run: () => openPlatformSeal600McpModal() },
    { cat: "Executive", title: "800-API / 610-MCP / 453-Hub Seal", desc: "Tamper-evident SHA-256 historic attestation sealing 800 OpenAPI paths", run: () => openPlatformSeal800Modal() },
    { cat: "Executive", title: "Loop 700 Seal (830 API / 640 MCP)", desc: "Tamper-evident SHA-256 landmark attestation sealing Loop 700 & 483-Hub", run: () => openPlatformSealLoop700Modal() },
    { cat: "Executive", title: "650-MCP Seal (840 API / 493 Hub)", desc: "Tamper-evident SHA-256 landmark attestation sealing 650 live MCP tools", run: () => openPlatformSeal650McpModal() },
    { cat: "Executive", title: "FinOps Capacity -> Actual Funnel", desc: "Cluster Allocatable vs Requested vs Actual Live CPU cores & RAM GiB", run: () => openClusterUtilizationSummaryModal() },
    { cat: "Executive", title: "Executive Certification Digest", desc: "SHA-256 signed multi-pillar audit certification digest", run: () => openExecutiveDigestModal() },
    { cat: "Executive", title: "6-Backend Latency Benchmark", desc: "Live RTT probes for K8s, Prom, Alertmanager, Argo CD, Vault, GitLab", run: () => openBackendLatencyModal() },
    { cat: "Executive", title: "Weekly SRE Ops Brief", desc: "Executive 7-day operational summary (JSON + Markdown)", run: () => openWeeklyOpsModal() },
    { cat: "Executive", title: "Executive SLA Error Budget", desc: "24h/30d edge availability SLI and remaining error budget minutes", run: () => openSloSummaryModal() },
    { cat: "Executive", title: "Control Plane Self-Check", desc: "Python runtime, SQLite quick_check, API keys & live backend status", run: () => openControlPlaneSelfCheckModal() },
    { cat: "Compute", title: "Restart & Crash Velocity (1h/24h)", desc: "Active crash-loop and 24h container restart watchdog", run: () => openRestartVelocityModal() },
    { cat: "Compute", title: "Unready Pods Readiness Audit", desc: "Pods failing Ready condition & cluster-wide readiness %", run: () => openUnreadyPodsModal() },
    { cat: "Compute", title: "Unbounded Containers Audit", desc: "Detect containers missing CPU/RAM requests or memory limits", run: () => openUnboundedContainersModal() },
    { cat: "Compute", title: "OOMKill & Memory Limit Radar (Top 20)", desc: "Top 20 containers closest to memory limit % + recent OOMKills", run: () => openOomRadarModal() },
    { cat: "Compute", title: "Pod PriorityClasses & Preemption Audit", desc: "PriorityClass coverage across running pods & critical namespaces", run: () => openPriorityAuditModal() },
    { cat: "Compute", title: "Workload Image Version Skew", desc: "Detect mixed container image versions inside the same workload", run: () => openImageSkewModal() },
    { cat: "Compute", title: "Top 20 Pods by Cluster Share", desc: "Largest CPU & RAM request consumers (noisy-neighbor radar)", run: () => openNodeShareModal() },
    { cat: "Compute", title: "FinOps Top 20 CPU Utilization", desc: "Live 5m container CPU cores vs CPU requests utilization %", run: () => openCpuUtilizationModal() },
    { cat: "Compute", title: "FinOps Top 20 Memory Working-Set", desc: "Live working-set MiB vs memory requests utilization %", run: () => openMemUtilizationModal() },
    { cat: "Compute", title: "K3s Control-Plane Overhead", desc: "API server RSS memory, Go goroutines & etcd/kine object count", run: () => openK3sOverheadModal() },
    { cat: "Compute", title: "Controller Workqueues & Retries", desc: "Top 15 Kubernetes/Argo CD/Longhorn controller queue depths & retries", run: () => openWorkqueuesModal() },
    { cat: "Compute", title: "CronJob Last-Success Freshness", desc: "Active CronJob hours since lastSuccessfulTime & stale detector", run: () => openCronJobFreshnessModal() },
    { cat: "Compute", title: "Pod Hostname Pins & Tolerations", desc: "Detect hostname nodeSelectors & custom tolerations blocking scale-out", run: () => openSchedulingPinsModal() },
    { cat: "Compute", title: "Pod Evictions & QoS Breakdown", desc: "Evicted/Failed pod forensics + BestEffort/Burstable/Guaranteed mix", run: () => openEvictionsModal() },
    { cat: "Compute", title: "DaemonSet Node Coverage Audit", desc: "Desired vs ready node agents & misscheduled pod detector", run: () => openDaemonSetsAuditModal() },
    { cat: "Compute", title: "StatefulSet PVC Retention Audit", desc: "Retain vs Delete PVC policies & replica readiness", run: () => openStatefulSetsAuditModal() },
    { cat: "Compute", title: "Stuck Terminating & Pending Pods", desc: "Detect deletionTimestamp finalizer hangs & Unschedulable pods", run: () => openTerminatingPodsModal() },
    { cat: "Compute", title: "Live ContainerStatuses Triage", desc: "Running/Waiting/Terminated & CrashLoop/ImagePull reason audit", run: () => openContainerStatesModal() },
    { cat: "Compute", title: "Deployments Rollout & Health", desc: "Unavailable replicas, paused rollouts & convergence across Deployments", run: () => openDeploymentsHealthModal() },
    { cat: "Compute", title: "Pull/Mount/Scheduling Failure Events", desc: "Warning event forensics for ErrImagePull, FailedMount & BackOff", run: () => openPullErrorsModal() },
    { cat: "Compute", title: "Stale ReplicaSets & Etcd Debt", desc: "Zero-replica historical ReplicaSets accumulating etcd bloat", run: () => openReplicaSetDebtModal() },
    { cat: "Compute", title: "Job Failures & TTL Cleanup Audit", desc: "Failed/active Jobs and missing ttlSecondsAfterFinished guards", run: () => openJobHygieneModal() },
    { cat: "Compute", title: "PDB Node Drain Safety Simulator", desc: "Detect zero-disruption PodDisruptionBudgets blocking reboots", run: () => openPdbSafetyModal() },
    { cat: "Compute", title: "Multi-Replica Topology Spread", desc: "Check topologySpreadConstraints & podAntiAffinity for scale-out", run: () => openTopologySpreadModal() },
    { cat: "Compute", title: "Workload HA Posture", desc: "Replica count, readiness probes & spread scoring across workloads", run: () => openHaPostureModal() },
    { cat: "Compute", title: "Workload Stability Score", desc: "24h restart & uptime stability scoring per workload", run: () => openWorkloadStabilityModal() },
    { cat: "Compute", title: "Container Burst Ratios (>=4x)", desc: "Detect extreme CPU/RAM limit-to-request burst ratios", run: () => openBurstRatiosModal() },
    { cat: "Compute", title: "StartupProbe & Liveness Grace Audit", desc: "Catch aggressive (<45s) unguarded livenessProbes", run: () => openStartupProbesModal() },
    { cat: "Compute", title: "Workload Probe Timeout (<=1s)", desc: "Detect fragile 1-second liveness/readiness timeoutSeconds defaults", run: () => openProbeTimeoutsModal() },
    { cat: "Compute", title: "ImagePullPolicy Cache Matrix", desc: "IfNotPresent vs Always vs Never pull-amplification audit by namespace", run: () => openPullPolicySummaryModal() },
    { cat: "Compute", title: "Graceful Shutdown & PreStop Audit", desc: "Check preStop hooks & terminationGracePeriodSeconds", run: () => openShutdownSafetyModal() },
    { cat: "Compute", title: "Deployment Rollout Strategies", desc: "RollingUpdate vs Recreate strategy audit across Deployments", run: () => openDeployStrategiesModal() },
    { cat: "Compute", title: "Rollout MaxSurge / MaxUnavail", desc: "RollingUpdate maxUnavailable & maxSurge zero-downtime parameters", run: () => openRolloutParamsModal() },
    { cat: "Compute", title: "Lifecycle Hooks (preStop/postStart)", desc: "Graceful drain hooks & custom terminationGracePeriodSeconds audit", run: () => openLifecycleHooksModal() },
    { cat: "Compute", title: "FinOps Top 20 CPU Throttling", desc: "5m CFS throttled periods % hotspots across containers", run: () => openCpuThrottlingTopModal() },
    { cat: "Compute", title: "FinOps Top 20 Memory Saturation", desc: "Memory limit saturation % with WorkingSet vs RSS vs PageCache split", run: () => openMemSaturationTopModal() },
    { cat: "Compute", title: "Pod Affinity & Anti-Affinity", desc: "Hard/preferred nodeAffinity, podAntiAffinity & custom schedulers", run: () => openNodeAffinityModal() },
    { cat: "Compute", title: "Container Env Source Provenance", desc: "Zero-secret secretRef, configMapRef, fieldRef vs inline literal counts", run: () => openEnvSourcesModal() },
    { cat: "Compute", title: "Image Pull Cache-Hit & Latency", desc: "Kubernetes Pulled events cache-hit % and slowest recent image pulls", run: () => openImagePullTimesModal() },
    { cat: "Compute", title: "Per-Namespace Pod QoS Matrix", desc: "Guaranteed / Burstable / BestEffort OOM-eviction protection tiers", run: () => openPodQosMatrixModal() },
    { cat: "Compute", title: "Liveness/Readiness Probe Matrix", desc: "Per-namespace livenessProbe, readinessProbe & startupProbe coverage", run: () => openProbeCoverageMatrixModal() },
    { cat: "Compute", title: "FinOps Top 20 CPU Saturation", desc: "5m container CPU usage vs limit saturation % and request util %", run: () => openCpuSaturationTopModal() },
    { cat: "Compute", title: "FinOps Namespace Chargeback Split", desc: "Per-namespace actual CPU cores, RAM GiB & blended cost share %", run: () => openNamespaceCostSplitModal() },
    { cat: "Compute", title: "Pod Uptime Age & Stale Profiler", desc: "Running Pod ages, fresh (<1h) churn & stale (>30d) patch candidates", run: () => openPodAgesModal() },
    { cat: "Compute", title: "Fleet Container Image SBOM", desc: "Deduplicated running images, registries, pod counts & digest flags", run: () => openContainerImagesInventoryModal() },
    { cat: "Compute", title: "CPU/RAM Requests & Limits Gap", desc: "Per-namespace 4-point CPU/RAM request & limit completeness matrix", run: () => openContainerResourcesGapModal() },
    { cat: "Compute", title: "Pod DNS & ndots Tuning Matrix", desc: "Per-namespace dnsPolicy, ndots optimization & custom dnsConfig audit", run: () => openPodDnsConfigModal() },
    { cat: "Compute", title: "Container Restart Forensic Ledger", desc: "Lifetime container restart counts & lastState.terminated exit codes", run: () => openPodRestartHistoryModal() },
    { cat: "Compute", title: "Pod Lifecycle Conditions Triage", desc: "PodScheduled, Initialized, ContainersReady, Ready & readinessGates", run: () => openPodReadinessGatesModal() },
    { cat: "Compute", title: "FinOps Reclaimable RAM Slack", desc: "Top 20 over-provisioned containers by memory request minus usage", run: () => openPodMemoryHeadroomModal() },
    { cat: "Compute", title: "FinOps Reclaimable CPU Slack", desc: "Top 20 over-provisioned containers by CPU request minus 5m usage", run: () => openPodCpuHeadroomModal() },
    { cat: "Compute", title: "Probe Handler Mix & Intervals", desc: "httpGet / tcpSocket / exec / grpc mix & aggressive <=5s probes", run: () => openContainerProbesDetailModal() },
    { cat: "Compute", title: "Command & Shell-Wrapper Audit", desc: "Custom entrypoints & sh -c/bash -c PID 1 SIGTERM trap detector", run: () => openContainerArgsAuditModal() },
    { cat: "Compute", title: "Pod TerminationGrace Audit", desc: "0s SIGKILL kill risk, short <30s vs extended graceful drain timers", run: () => openPodTerminationGraceModal() },
    { cat: "Compute", title: "Deployment Replica Tiers", desc: "Dormant (0), single-replica (1) vs HA (>=2) & paused rollouts", run: () => openDeploymentReplicasAuditModal() },
    { cat: "Compute", title: "Pod Phase & Readiness Matrix", desc: "Per-namespace Running/Pending/Failed pods & container readiness %", run: () => openPodPhaseSummaryModal() },
    { cat: "Compute", title: "Pod Annotations & Alpha Seccomp", desc: "prometheus.io/scrape, restartedAt, checksum/* & deprecated alpha seccomp", run: () => openPodAnnotationsAuditModal() },
    { cat: "Compute", title: "FinOps Namespace Burst Ratios", desc: "Per-namespace CPU & Memory Limits-to-Requests overcommit multipliers", run: () => openNamespaceRequestsVsLimitsModal() },
    { cat: "Compute", title: "DaemonSet Tolerations & HostNet", desc: "UpdateStrategy, hostNetwork & catch-all node taint toleration audit", run: () => openDaemonsetTolerationsModal() },
    { cat: "Compute", title: "CronJob History & Concurrency", desc: "Successful/failed job retention limits, Forbid/Allow & suspend flags", run: () => openCronjobHistoryLimitsModal() },
    { cat: "Compute", title: "InitContainers & Native Sidecars", desc: "Pod initContainer completion, restarts & K8s native sidecar audit", run: () => openPodInitContainersModal() },
    { cat: "Compute", title: "EphemeralContainers Debug Guard", desc: "Detect active or historical kubectl-debug ephemeral containers", run: () => openPodEphemeralContainersModal() },
    { cat: "Compute", title: "Node Pod-Slot Density Matrix", desc: "Active pods vs kubelet allocatable.pods ceiling & free pod slots", run: () => openPodNodeDistributionModal() },
    { cat: "Compute", title: "FinOps Avg mCPU & MiB per Pod", desc: "Per-namespace average live CPU millicores & RAM MiB per running pod", run: () => openNamespacePodDensityModal() },
    { cat: "Compute", title: "Pod Controller Ownership", desc: "ReplicaSet/StatefulSet/DaemonSet/Job vs naked standalone pod audit", run: () => openPodRestartPoliciesModal() },
    { cat: "Compute", title: "ReplicaSet Active vs History", desc: "Per-namespace active ReplicaSets vs retained zero-replica history", run: () => openReplicasetActiveSummaryModal() },
    { cat: "Compute", title: "FinOps Top 20 Network Pods", desc: "5m RX + TX KiB/s top network bandwidth consumers across pods", run: () => openPodNetworkIoTopModal() },
    { cat: "Compute", title: "Batch Jobs & TTL Cleanup", desc: "Active/succeeded/failed Jobs & ttlSecondsAfterFinished hygiene", run: () => openJobCompletionsAuditModal() },
    { cat: "Compute", title: "Pod imagePullSecrets Audit", desc: "Zero-secret per-namespace imagePullSecrets reference inventory", run: () => openPodPullSecretsAuditModal() },
    { cat: "Compute", title: "FinOps Usage vs Limits %", desc: "Per-namespace live 5m CPU & RAM usage vs configured limits %", run: () => openNamespaceLimitsEfficiencyModal() },
    { cat: "Compute", title: "Pod Startup-to-Ready Latency", desc: "Measure p50/p95/max pod boot duration from startTime to Ready", run: () => openPodStartupReadinessModal() },
    { cat: "Compute", title: "Container TerminationMessage", desc: "Audit FallbackToLogsOnError vs File crash-log policy per namespace", run: () => openPodTerminationMessageAuditModal() },
    { cat: "Compute", title: "FinOps Top 20 Disk I/O Pods", desc: "5m Read + Write KiB/s top disk bandwidth consumers across pods", run: () => openPodDiskIoTopModal() },
    { cat: "Compute", title: "Pod Spec CPU/RAM Budget", desc: "Per-namespace K8s Pod spec CPU mCPU & RAM MiB requests/limits totals", run: () => openPodResourceRequestsEfficiencyModal() },
    { cat: "Compute", title: "Deployment History & Dwell", desc: "revisionHistoryLimit, progressDeadlineSeconds & minReadySeconds audit", run: () => openDeploymentProgressDeadlinesModal() },
    { cat: "Compute", title: "FinOps RSS Heap vs Page Cache", desc: "Per-namespace active container RSS heap vs reclaimable page cache MiB", run: () => openNamespaceMemoryRssVsCacheModal() },
    { cat: "Compute", title: "Container Env Density & envFrom", desc: "Zero-secret env key counts & envFrom Secret/ConfigMap coupling", run: () => openPodEnvVarDensityModal() },
    { cat: "Compute", title: "Container Registry Host Mix", desc: "Running image provenance grouped by private vs public registry host", run: () => openPodImageRegistriesBreakdownModal() },
    { cat: "Compute", title: "FinOps NS CPU Throttling %", desc: "Per-namespace 5m CFS CPU throttled periods % starvation radar", run: () => openNamespaceCpuThrottlingShareModal() },
    { cat: "Compute", title: "CronJob Schedule Catalog", desc: "Complete CronJob expressions, concurrency, suspend & lastSuccess", run: () => openCronjobScheduleCatalogModal() },
    { cat: "Compute", title: "Pod 5-Pt SecurityContext Score", desc: "Per-namespace composite nonRoot+dropALL+noPrivEsc+seccomp+fsGroup %", run: () => openPodSecurityContextCoverageModal() },
    { cat: "Compute", title: "FinOps NS PVC Used vs Cap GiB", desc: "Per-namespace live kubelet PVC used GiB vs capacity GiB & slack", run: () => openNamespacePvcEfficiencyModal() },
    { cat: "Compute", title: "Pod QoS Eviction Risk List", desc: "Inventory BestEffort pods & Guaranteed/Burstable protection %", run: () => openPodQosEvictionRiskModal() },
    { cat: "Compute", title: "NS Container Restart Ledger", desc: "Per-namespace lifetime restart totals & zero-restart stability %", run: () => openPodRestartVelocityByNsModal() },
    { cat: "Compute", title: "FinOps NS Mem Limit Headroom", desc: "Per-namespace memory limits vs working-set headroom slack GiB", run: () => openNamespaceMemoryLimitsSlackModal() },
    { cat: "Compute", title: "StatefulSet Readiness & Drift", desc: "StatefulSet readyReplicas, updateStrategy & revision convergence", run: () => openStatefulsetPodReadinessModal() },
    { cat: "Compute", title: "DaemonSet Agent Readiness", desc: "Cluster DaemonSet desired vs ready agents & misscheduled guard", run: () => openDaemonsetPodReadinessModal() },
    { cat: "Compute", title: "Startup/Readiness/Liveness Mix", desc: "Per-namespace probe coverage & liveness-without-startup detector", run: () => openPodStartupProbesAuditModal() },
    { cat: "Compute", title: "Pod NodeSelector & Pins Audit", desc: "Detect nodeSelector constraints, hostname pins & custom schedulers", run: () => openPodNodeSelectorAuditModal() },
    { cat: "Compute", title: "FinOps NS Network Bandwidth", desc: "Per-namespace 5m live RX + TX KiB/s network chargeback & share %", run: () => openNamespaceNetworkBandwidthSplitModal() },
    { cat: "Compute", title: "NS TerminationGrace Distribution", desc: "Per-namespace 0s, <30s, 30s default & extended >30s drain windows", run: () => openPodTerminationGraceSummaryModal() },
    { cat: "Compute", title: "Env SecretRef Surface Audit", desc: "Zero-secret secretKeyRef & envFrom Secret reference counts per NS", run: () => openPodEnvSecretRefsAuditModal() },
    { cat: "Compute", title: "FinOps Top 20 CPU Pods (mCPU)", desc: "Live 5m top CPU-consuming pods in mCPU & cluster share %", run: () => openPodCpuUsageTopModal() },
    { cat: "Compute", title: "InitContainers & Sidecars Status", desc: "Inspect initContainerStatuses completion, sidecars & restarts", run: () => openPodInitContainerStatusModal() },
    { cat: "Compute", title: "FinOps Top 20 Memory Pods (MiB)", desc: "Live working-set MiB top memory-consuming pods & cluster share %", run: () => openPodMemoryUsageTopModal() },
    { cat: "Compute", title: "Pod ConfigMap Coupling", desc: "Per-namespace ConfigMap volume mounts, envFrom & configMapKeyRef", run: () => openPodConfigmapRefsAuditModal() },
    { cat: "Compute", title: "Missing CPU/RAM Limits Gaps", desc: "Exact running containers missing CPU or Memory limits punch-list", run: () => openPodResourceLimitsGapsModal() },
    { cat: "Compute", title: "Missing CPU/RAM Requests Gaps", desc: "Exact running containers missing CPU or Memory requests punch-list", run: () => openPodResourceRequestsGapsModal() },
    { cat: "Compute", title: "FinOps NS 5m CPU Usage Share", desc: "Per-namespace live 5m CPU cores burned & cluster share %", run: () => openNamespaceCpuUsageShareModal() },
    { cat: "Compute", title: "NS Ephemeral-Storage Limits", desc: "Per-namespace explicit ephemeral-storage requests & limits coverage", run: () => openPodEphemeralStorageLimitsModal() },
    { cat: "Compute", title: "Deployment Rollout Strategies (Matrix)", desc: "RollingUpdate vs Recreate strategy, maxSurge & maxUnavailable matrix", run: () => openDeploymentUpdateStrategyAuditModal() },
    { cat: "Compute", title: "Batch Job TTL & Completions", desc: "Audit ttlSecondsAfterFinished, backoffLimit & stale finished/failed Jobs", run: () => openJobTtlAndCompletionsModal() },
    { cat: "Compute", title: "StatefulSet Rollout Strategies", desc: "RollingUpdate vs OnDelete strategy, podManagementPolicy & VCT matrix", run: () => openStatefulsetUpdateStrategyModal() },
    { cat: "Compute", title: "DaemonSet Rollout Strategies", desc: "RollingUpdate vs OnDelete strategy, maxUnavailable & node readiness", run: () => openDaemonsetUpdateStrategyModal() },
    { cat: "Compute", title: "FinOps NS Live RAM Usage Share", desc: "Per-namespace live container working-set RAM GiB & cluster share %", run: () => openNamespaceMemoryUsageShareModal() },
    { cat: "Compute", title: "Pod PriorityClass Protection", desc: "Running pod priorityClassName distribution & preemption protection", run: () => openPodPriorityClassAuditModal() },
    { cat: "Compute", title: "Pod Custom dnsConfig Tuning", desc: "Inspect Running pod dnsConfig ndots, custom nameservers & searches", run: () => openPodDnsConfigAuditModal() },
    { cat: "Compute", title: "HA Anti-Affinity & Spread", desc: "Audit multi-replica Deployments for podAntiAffinity & topologySpread", run: () => openPodAffinityAndSpreadAuditModal() },
    { cat: "Compute", title: "Container preStop Hooks", desc: "Graceful-shutdown preStop & postStart lifecycle hook coverage audit", run: () => openPodLifecycleHooksAuditModal() },
    { cat: "Compute", title: "Pod restartPolicy & TermMsg", desc: "Running pod restartPolicy & FallbackToLogsOnError diagnostic posture", run: () => openPodRestartPolicyAuditModal() },
    { cat: "Compute", title: "Init-Container Images & Limits", desc: "Audit initContainers for registry provenance, :latest tags & limits", run: () => openPodInitContainerImagesModal() },
    { cat: "Compute", title: "Pod Termination Grace Bands", desc: "Bucket terminationGracePeriodSeconds across 0s..>60s drain windows", run: () => openPodTerminationGraceDistributionModal() },
    { cat: "Compute", title: "NS Health Probes Matrix", desc: "Per-namespace liveness, readiness & startup probe coverage breakdown", run: () => openPodLivenessReadinessMatrixModal() },
    { cat: "Compute", title: "NS CPU/RAM Burst Overcommit", desc: "Per-namespace limits/requests burst overcommit ratio breakdown", run: () => openPodResourceRatioOvercommitModal() },
    { cat: "Compute", title: "NS Kubernetes QoS Matrix", desc: "Per-namespace Guaranteed, Burstable & BestEffort OOM protection matrix", run: () => openPodQosClassMatrixModal() },
    { cat: "Compute", title: "FinOps NS Live Disk I/O Share", desc: "Per-namespace 5m live container Read+Write MiB/s & cluster I/O share %", run: () => openNamespaceDiskIoShareModal() },
    { cat: "Compute", title: "Zero-Secret envFrom Inventory", desc: "Bulk ConfigMap & Secret envFrom injections across Running containers", run: () => openPodEnvFromInventoryModal() },
    { cat: "Compute", title: "Deployment History Limits", desc: "Audit revisionHistoryLimit (<=5 vs default 10) preventing RS bloat", run: () => openDeploymentRevisionHistoryAuditModal() },
    { cat: "Compute", title: "Pod Scheduling Constraints", desc: "Per-namespace nodeSelector, nodeAffinity & custom tolerations audit", run: () => openPodNodeAffinityAuditModal() },
    { cat: "Compute", title: "Container Ports Inventory", desc: "Cluster-wide declared containerPort numbers, protocols & <1024 tier", run: () => openPodContainerPortsInventoryModal() },
    { cat: "Compute", title: "NS imagePullPolicy Matrix", desc: "Per-namespace IfNotPresent vs Always vs Never cache-friendly pulls", run: () => openPodPullPolicyMatrixModal() },
    { cat: "Compute", title: "Active Ephemeral Debug Watch", desc: "Detect live ephemeralContainers (kubectl debug) attached to pods", run: () => openPodEphemeralContainersWatchModal() },
    { cat: "Compute", title: "Termination Log Paths Audit", desc: "Audit Running container terminationMessagePath & crash log policies", run: () => openPodTerminationLogPathsModal() },
    { cat: "Compute", title: "emptyDir sizeLimit & tmpfs", desc: "Running pod emptyDir sizeLimit bounds & RAM-backed exposure audit", run: () => openPodVolumeEmptydirLimitsModal() },
    { cat: "Compute", title: "NS startupProbe Adoption", desc: "Per-namespace startupProbe coverage & liveness initialDelay audit", run: () => openPodStartupProbeMatrixModal() },
    { cat: "Compute", title: "CronJob Schedule Collisions", desc: "Find overlapping CronJob schedules & Allow concurrency risks", run: () => openCronJobCollisionsModal() },
    { cat: "Compute", title: "CronJob Durations & Deadlines", desc: "Recent job runtimes and activeDeadlineSeconds runaway guards", run: () => openCronJobDurationsModal() },
    { cat: "Compute", title: "InitContainer Failure Profiler", desc: "InitContainer execution states and slow/failing init traps", run: () => openInitContainersModal() },
    { cat: "Compute", title: "Sidecar Overhead Profiler", desc: "Multi-container sidecar footprint across running Pods", run: () => openSidecarOverheadModal() },
    { cat: "Compute", title: "Cluster CPU/RAM Overcommit", desc: "Requests & limits overcommit ratios vs node allocatable capacity", run: () => openOvercommitModal() },
    { cat: "Compute", title: "Workload Labels & Ownership Audit", desc: "Check standard app and part-of/instance label coverage", run: () => openWorkloadLabelsModal() },
    { cat: "Compute", title: "Container Exit-Code Forensics", desc: "OOMKill (137), SIGTERM (143), and non-zero termination history", run: () => openTerminationReasonsModal() },
    { cat: "Compute", title: "What Changed Recently (24h)", desc: "Recent Deployment/ConfigMap/rollout mutations timeline", run: () => openClusterChangesModal() },
    { cat: "Storage", title: "Longhorn Volume Attachments & Backups", desc: "Attached/detached state, robustness, and lastBackupAt freshness", run: () => openStorageAttachmentsModal() },
    { cat: "Storage", title: "PVC Bound/Pending & Claimed Capacity", desc: "Bound/Pending/Lost PVCs, RWX modes & claimed GiB per namespace", run: () => openPvcHealthModal() },
    { cat: "Storage", title: "Longhorn Snapshot Tree Depth", desc: "Snapshot counts, disk overhead & deep chain (>=10) detector", run: () => openStorageSnapshotsModal() },
    { cat: "Storage", title: "Longhorn Thin-Provisioning Replicas", desc: "Actual vs provisioned GiB efficiency and replica health", run: () => openLonghornReplicasModal() },
    { cat: "Storage", title: "Longhorn RecurringJobs Policy", desc: "Backup/trim cron schedules & PVC coverage %", run: () => openLonghornRecurringJobsModal() },
    { cat: "Storage", title: "Off-Site Backup Footprint", desc: "Total S3/NFS backup storage footprint per volume", run: () => openBackupFootprintModal() },
    { cat: "Storage", title: "Off-Site Backup 26h RPO Watchdog", desc: "Check Longhorn BackupVolume lastBackupAt age vs 26h RPO SLA", run: () => openBackupRpoModal() },
    { cat: "Storage", title: "Longhorn Backup Objects Inventory", desc: "Completed vs Failed backup counts & stored GiB per volume", run: () => openBackupsInventoryModal() },
    { cat: "Storage", title: "CSI VolumeSnapshot Restore Points", desc: "Inventory of Kubernetes CSI VolumeSnapshot objects & readiness", run: () => openVolumeSnapshotsModal() },
    { cat: "Storage", title: "Longhorn Engine Version Consistency", desc: "Verify zero engine image version skew across Longhorn volumes", run: () => openStorageEnginesModal() },
    { cat: "Storage", title: "StorageClasses & Reclaim Policy", desc: "Cluster StorageClasses, default class & expansion support", run: () => openStorageClassesModal() },
    { cat: "Storage", title: "EmptyDir SizeLimit & tmpfs Audit", desc: "Detect unbounded or RAM-backed emptyDir volumes", run: () => openEmptyDirAuditModal() },
    { cat: "Storage", title: "Container Ephemeral Storage Limits", desc: "Audit explicit ephemeral-storage requests & limits per namespace", run: () => openEphemeralLimitsModal() },
    { cat: "Storage", title: "Longhorn Encryption & Locality", desc: "Volume encryption-at-rest, RWO/RWX accessMode & dataLocality", run: () => openStorageSecurityModal() },
    { cat: "Storage", title: "PVC Online Resize Readiness", desc: "StorageClass allowVolumeExpansion & pending PVC resize watchdog", run: () => openPvcResizeReadinessModal() },
    { cat: "Storage", title: "Live PVC Disk & Inode Usage", desc: "Kubelet live used GiB, % full & inode saturation per mounted PVC", run: () => openPvcUtilizationModal() },
    { cat: "Storage", title: "Longhorn Replica & Orphan Audit", desc: "Replica redundancy, robustness health & detached volume detector", run: () => openPvReclaimAuditModal() },
    { cat: "Storage", title: "PVC StorageClass & AccessMode Mix", desc: "RWO/RWX/ROX, Block vs Filesystem & claimed GiB per StorageClass", run: () => openPvcAccessModesModal() },
    { cat: "Storage", title: "Pod Volume Source Types Mix", desc: "PVC, ConfigMap, Secret, Projected, EmptyDir & HostPath mount share", run: () => openPodVolumeTypesModal() },
    { cat: "Storage", title: "Longhorn BackupVolume Watchdog", desc: "Off-site BackupVolume stored GiB, lastBackupAt & target errors", run: () => openLonghornJobsHealthModal() },
    { cat: "Storage", title: "Unmounted / Orphan PVC Finder", desc: "Cross-join PVCs against Pod mounts to catch orphaned storage claims", run: () => openPvcOrphanClaimsModal() },
    { cat: "Storage", title: "StatefulSet Storage & PodMgmt", desc: "OrderedReady vs Parallel, UpdateStrategy & VolumeClaimTemplates", run: () => openStatefulsetStorageAuditModal() },
    { cat: "Storage", title: "StorageClass Parameters Matrix", desc: "Provisioner, Retain/Delete reclaimPolicy, WFFC binding & expansion", run: () => openStorageclassParametersModal() },
    { cat: "Storage", title: "Longhorn Snapshot Size Breakdown", desc: "Per-volume snapshot GiB overhead & user vs system snapshot split", run: () => openLonghornSnapshotSizesModal() },
    { cat: "Storage", title: "Longhorn Thin-Provision Savings", desc: "Provisioned vs actual disk GiB thin-provisioning savings & timeouts", run: () => openLonghornVolumeFrontendsModal() },
    { cat: "Storage", title: "Namespace PVC Storage Chargeback", desc: "Per-namespace PVC claimed GiB, Bound counts & storage allocation", run: () => openPvcStorageclassUsageModal() },
    { cat: "Storage", title: "Longhorn Data-Locality & Frontend", desc: "Volume dataLocality, frontend mode, replicas & staleTimeout hygiene", run: () => openLonghornReplicaLocalityModal() },
    { cat: "Storage", title: "PVC VolumeMode & Resize Guard", desc: "Filesystem vs Block volumeMode, StorageClass & online resize conditions", run: () => openPvcVolumeModesAuditModal() },
    { cat: "Storage", title: "Longhorn 26h Backup RPO SLA", desc: "Per-BackupVolume exact hours since lastBackupAt vs 26h RPO threshold", run: () => openLonghornBackupFreshnessSlaModal() },
    { cat: "Storage", title: "Stateful Storage GiB Density", desc: "Cross-joined PVC claimed GiB & average GiB per running stateful pod", run: () => openPvcNamespaceDensityModal() },
    { cat: "Storage", title: "Longhorn Engine Image Drift", desc: "Compare Longhorn volume spec.image vs status.currentImage post-upgrade", run: () => openLonghornVolumeEngineImagesModal() },
    { cat: "Storage", title: "PVC Resize Size Convergence", desc: "Compare requested storage vs actual mounted capacity across all PVCs", run: () => openPvcResizeConditionsModal() },
    { cat: "Storage", title: "Longhorn Snapshot Count Top", desc: "Rank Longhorn volumes by live snapshot depth & snapshot GiB overhead", run: () => openLonghornSnapshotCountTopModal() },
    { cat: "Storage", title: "Longhorn AccessMode & Encrypt", desc: "Audit RWO/RWX accessMode, encryption-at-rest & migratable readiness", run: () => openLonghornVolumeAccessModesModal() },
    { cat: "Storage", title: "PVC Pending/Lost Watchdog", desc: "Instant availability check verifying 100% Bound PVCs across cluster", run: () => openPvcPendingOrLostGuardModal() },
    { cat: "Storage", title: "Longhorn Replicas & State", desc: "Volume numberOfReplicas, attached/detached state & robustness matrix", run: () => openLonghornVolumeReplicaCountModal() },
    { cat: "Storage", title: "StorageClass Default Guard", desc: "Verify single default StorageClass, reclaimPolicy & online expansion", run: () => openStorageclassDefaultAuditModal() },
    { cat: "Storage", title: "Unmounted Orphan PVC Watch", desc: "Pinpoint Bound PVCs mounted by ZERO active pods & stranded GiB", run: () => openPvcOrphanUnboundWatchModal() },
    { cat: "Storage", title: "Live PVC Disk Utilization Top", desc: "Actual kubelet_volume_stats used GiB & fill % ranked highest first", run: () => openPvcCapacityUtilizationTopModal() },
    { cat: "Storage", title: "Live PVC Inode Fill % Top", desc: "Mounted PVC inode consumption % top consumers preventing exhaustion", run: () => openPvcInodeUtilizationTopModal() },
    { cat: "Storage", title: "PVC StorageClass Distribution", desc: "Aggregate PVC counts & claimed GiB capacity grouped by StorageClass", run: () => openPvcStorageclassDistributionModal() },
    { cat: "Storage", title: "Longhorn Capacity vs Actual Disk", desc: "Live allocated capacity GiB vs actual thin-provisioned disk footprint", run: () => openLonghornVolumeSizeAndActualModal() },
    { cat: "Storage", title: "StorageClass Binding Modes", desc: "WaitForFirstConsumer vs Immediate binding & online expansion readiness", run: () => openPvcVolumeBindingModesModal() },
    { cat: "Storage", title: "Longhorn Robustness Matrix", desc: "Live healthy/degraded/faulted volume robustness & attached state", run: () => openLonghornVolumeRobustnessMatrixModal() },
    { cat: "Storage", title: "NS PVC AccessModes Matrix", desc: "Per-namespace ReadWriteOnce, ReadWriteMany & ReadOnlyMany claims", run: () => openPvcAccessModesMatrixModal() },
    { cat: "Storage", title: "Pod Volume & Mount Topology", desc: "Cluster-wide pod volume mount inventory & hostPath audit", run: () => openPodVolumeMountsModal() },
    { cat: "Network", title: "CoreDNS Live QPS & p99 Latency", desc: "5m DNS QPS, SERVFAIL/NXDOMAIN rates, and p99 resolution latency", run: () => openCoreDnsHealthModal() },
    { cat: "Network", title: "Pod DNS & ndots Configuration Audit", desc: "Audit pod dnsPolicy, ndots:5 lookup amplification & CoreDNS cache", run: () => openDnsAuditModal() },
    { cat: "Network", title: "Ingress TLS & Middleware Posture", desc: "HTTPS termination coverage & Traefik security middlewares", run: () => openTlsPostureModal() },
    { cat: "Network", title: "Traefik Edge P50/P95/P99 Latency", desc: "5m global edge percentiles & top 10 slowest backend services", run: () => openEdgeLatencyModal() },
    { cat: "Network", title: "Traefik 24h HTTP Status Mix", desc: "2xx/3xx/4xx/5xx request breakdown & non-5xx availability %", run: () => openRoutingStatusMixModal() },
    { cat: "Network", title: "Zero-Trust NetworkPolicy Matrix", desc: "Per-namespace Ingress & Egress NetworkPolicy enforcement counts", run: () => openNetpolMatrixModal() },
    { cat: "Network", title: "Traefik Entrypoint RPS & Conns", desc: "5m edge request throughput & live open connections per entrypoint", run: () => openTraefikEntrypointsModal() },
    { cat: "Network", title: "Ingress PathType & Port Hygiene", desc: "Prefix/Exact/ImplementationSpecific & named vs numeric ports", run: () => openIngressPortsModal() },
    { cat: "Network", title: "Service Affinity & Dual-Stack", desc: "sessionAffinity, internalTrafficPolicy & IPv4/IPv6 ipFamilies", run: () => openServiceAffinityModal() },
    { cat: "Network", title: "Per-Pod 24h Network Errors", desc: "Container veth receive/transmit errors & packet drop watchdog", run: () => openPodNetErrorsModal() },
    { cat: "Network", title: "Namespace Network Topology", desc: "Pods, Services, Ingresses & NetworkPolicies matrix per namespace", run: () => openNsTopologyModal() },
    { cat: "Network", title: "Pod HostAliases & DNSPolicy", desc: "Custom /etc/hosts hostAliases & dnsConfig overrides across pods", run: () => openHostAliasesModal() },
    { cat: "Network", title: "Ingress Middleware & Auth Audit", desc: "Traefik router middlewares, auth guards & cert-manager issuers", run: () => openIngressAnnotationsModal() },
    { cat: "Network", title: "Endpoints Readiness & SPOF Matrix", desc: "Ready vs notReady IP addresses and single-endpoint SPOF services", run: () => openEndpointsHealthModal() },
    { cat: "Network", title: "Ingress TLS Secret Mapping", desc: "Zero-secret mapping of Ingress hosts to tls[].secretName & coverage", run: () => openIngressTlsSecretsModal() },
    { cat: "Network", title: "Ingress -> Endpoints Health Map", desc: "End-to-end Ingress host/path to live Endpoints ready IP count matrix", run: () => openIngressBackendsAuditModal() },
    { cat: "Network", title: "Service Types & Ports Hygiene", desc: "ClusterIP/Headless/NodePort/LB exposure & named vs unnamed ports", run: () => openServicePortsMatrixModal() },
    { cat: "Network", title: "IngressClass & Legacy Annotations", desc: "IngressClass distribution, path totals & legacy annotation detector", run: () => openIngressClassesModal() },
    { cat: "Network", title: "Public Ingress FQDNs Directory", desc: "Exposed attack-surface FQDNs grouped by apex domain, paths & TLS", run: () => openIngressHostsInventoryModal() },
    { cat: "Network", title: "Ingress PathType Portability", desc: "Prefix/Exact vs ImplementationSpecific & deep/wildcard path counts", run: () => openIngressPathTypesModal() },
    { cat: "Network", title: "Service ClusterIP & IPFamily", desc: "ClusterIP CIDR allocations, Headless, ExternalName & IPFamilyPolicy", run: () => openServiceClusteripsModal() },
    { cat: "Network", title: "NetworkPolicy CIDR & Selectors", desc: "ipBlock rules, 0.0.0.0/0 unrestricted CIDRs & cross-NS selectors", run: () => openNetworkpolicySelectorsModal() },
    { cat: "Network", title: "Ingress Middleware Capabilities", desc: "Traefik security/HSTS, rate/upload limits, SSO/auth & rewrite split", run: () => openIngressTlsVersionsModal() },
    { cat: "Network", title: "Ingress DefaultBackend & Shared", desc: "Catch-all defaultBackends, hostless rules & multi-Ingress FQDNs", run: () => openIngressDefaultBackendsModal() },
    { cat: "Network", title: "Service HA vs SPOF Endpoints", desc: "Per-namespace HA (>=2), single-endpoint SPOF & zero-endpoint Services", run: () => openServiceEndpointsBalanceModal() },
    { cat: "Network", title: "Ingress Backend Service Ports", desc: "Named vs numeric Ingress backend port references & path density", run: () => openIngressBackendPortsModal() },
    { cat: "Network", title: "Service Types & TrafficPolicy", desc: "ClusterIP, Headless, NodePort, LB & externalTrafficPolicy mix", run: () => openServiceTypeDistributionModal() },
    { cat: "Network", title: "Ingress Host vs TLS Cross-Check", desc: "Verify 100% of Ingress spec.rules[].host exist in spec.tls[].hosts", run: () => openIngressTlsHostsMatrixModal() },
    { cat: "Network", title: "TLS Cert Expiry Countdown Map", desc: "Rank all cert-manager.io/v1 Certificates by soonest days remaining", run: () => openIngressTlsCertExpiryMapModal() },
    { cat: "Network", title: "Ingress Middleware Coverage", desc: "Audit Traefik rate-limit, buffering & security middlewares per route", run: () => openIngressRateLimitCoverageModal() },
    { cat: "Network", title: "Ingress TLS Secret Refs", desc: "Zero-secret grouping of spec.tls[].secretName & ACME resolver blocks", run: () => openIngressTlsSecretRefsModal() },
    { cat: "Network", title: "Ingress Annotations Inventory", desc: "Distinct Ingress annotation keys & deprecated/legacy key detector", run: () => openIngressAnnotationsInventoryModal() },
    { cat: "Network", title: "Headless Services Inventory", desc: "clusterIP=None Services & publishNotReadyAddresses peer discovery", run: () => openServiceHeadlessInventoryModal() },
    { cat: "Network", title: "Ingress Routing Complexity", desc: "Complete catalog of Ingress host/path/TLS counts & IngressClass", run: () => openIngressHostPathsCountModal() },
    { cat: "Network", title: "Service Selector Orphans", desc: "Selector-backed Services currently resolving to zero ready Endpoints", run: () => openServiceSelectorOrphansModal() },
    { cat: "Network", title: "Ingress Backend Service Guard", desc: "Verify every Ingress HTTP rule backend Service exists live (zero 503s)", run: () => openIngressBackendServicesVerifyModal() },
    { cat: "Network", title: "ExternalTrafficPolicy Client-IP", desc: "LoadBalancer & NodePort Local vs Cluster client-IP preservation audit", run: () => openServiceExternalTrafficPolicyModal() },
    { cat: "Network", title: "NS Default-Deny Egress Matrix", desc: "Zero-trust namespace coverage check for default-deny egress policies", run: () => openNetworkpolicyDefaultDenyEgressModal() },
    { cat: "Network", title: "Ingress pathType Hygiene", desc: "Prefix vs Exact vs ImplementationSpecific HTTP routing rule breakdown", run: () => openIngressPathTypesAuditModal() },
    { cat: "Network", title: "Service Ports & Protocol Mix", desc: "TCP/UDP/SCTP Service port distribution, naming % & exposed NodePorts", run: () => openServicePortsProtocolAuditModal() },
    { cat: "Network", title: "Ingress Host TLS Coverage", desc: "Verify every Ingress rule host is encrypted under spec.tls[].hosts", run: () => openIngressTlsHostsCoverageModal() },
    { cat: "Network", title: "Ingress TLS Modes & Secrets", desc: "K8s spec.tls[].secretName vs Traefik ACME certResolver termination audit", run: () => openIngressTlsSecretRefsAuditModal() },
    { cat: "Network", title: "Service SessionAffinity Audit", desc: "ClientIP sticky sessions vs stateless None load-balancing posture", run: () => openServiceSessionAffinityAuditModal() },
    { cat: "Network", title: "IngressClass Distribution", desc: "Explicit spec.ingressClassName vs legacy annotation coverage audit", run: () => openIngressClassDistributionModal() },
    { cat: "Network", title: "NS Service Types Matrix", desc: "Per-namespace ClusterIP, Headless, NodePort, LoadBalancer & ExternalName", run: () => openServiceClusteripTypesMatrixModal() },
    { cat: "Network", title: "Endpoints NotReady Watchdog", desc: "Pinpoint Services carrying unready (notReadyAddresses) pod endpoints", run: () => openEndpointsNotreadyWatchModal() },
    { cat: "Network", title: "NS Ingress & TLS Summary", desc: "Per-namespace Ingress count, routed hosts & TLS certificate blocks", run: () => openIngressTlsCertsCountByNsModal() },
    { cat: "Network", title: "Ingress Route Conflicts Audit", desc: "Detect duplicate (host, path) bindings & missing IngressClass", run: () => openIngressConflictsModal() },
    { cat: "Network", title: "Ingress Wildcard Host Hygiene", desc: "Detect wildcard (*.domain) and empty catch-all Ingress host rules", run: () => openWildcardHostsModal() },
    { cat: "Network", title: "Ingress & Service Orphan Detector", desc: "Verify 100% of Ingress backends resolve to ready Service endpoints", run: () => openRoutingOrphansModal() },
    { cat: "Network", title: "Traefik 6h HTTP 4xx/5xx Forensics", desc: "6-hour edge error breakdown by service and status code", run: () => openRoutingErrorsModal() },
    { cat: "Network", title: "Traefik 401/403/429 Rate-Limit Radar", desc: "24h auth-denial and rate-limit hotspots per backend", run: () => openRateLimitsRadarModal() },
    { cat: "Network", title: "Service Exposure & Port Audit", desc: "NodePort/LoadBalancer exposure & non-standard port inventory", run: () => openServiceExposureModal() },
    { cat: "Network", title: "Service Endpoints & NotReady Audit", desc: "Headless configs, zero-ready backends & notReady endpoints", run: () => openServiceSelectorsModal() },
    { cat: "Network", title: "Container Ports & HostPort Bypass", desc: "Inventory of exposed container ports & hostPort bindings", run: () => openContainerPortsModal() },
    { cat: "Network", title: "Pod Network Top Talkers", desc: "Live RX/TX MiB/s top network consumers across pods", run: () => openNetTopTalkersModal() },
    { cat: "Security", title: "ReadOnlyRootFS & Hardening Matrix", desc: "Per-namespace readOnlyRootFilesystem, non-root & seccomp posture", run: () => openReadOnlyRootfsModal() },
    { cat: "Security", title: "CIS 5.2 Linux Capabilities Matrix", desc: "Drop-ALL compliance & elevated capability scanner", run: () => openLinuxCapsModal() },
    { cat: "Security", title: "CIS 5.2 HostNamespaces & Privileged", desc: "hostNetwork, hostPID, hostIPC & privileged container scanner", run: () => openHostNamespacesModal() },
    { cat: "Security", title: "ImagePullSecrets Inventory", desc: "Zero-secret inventory of imagePullSecrets names across running Pods", run: () => openPullSecretsModal() },
    { cat: "Security", title: "Container Root UID=0 Audit", desc: "Detect containers explicitly running as runAsUser=0 vs non-root", run: () => openUidAuditModal() },
    { cat: "Security", title: "Container Seccomp Profile Matrix", desc: "RuntimeDefault / Localhost vs Unset/Unconfined seccomp coverage", run: () => openSeccompAuditModal() },
    { cat: "Security", title: "Pod SA Token AutoMount Audit", desc: "Per-namespace automountServiceAccountToken=false hardening coverage", run: () => openAutomountSaModal() },
    { cat: "Security", title: "5-Point PSS-Restricted Matrix", desc: "Per-namespace composite nonRoot+dropALL+noPrivEsc+roRootFS+seccomp %", run: () => openPodCapabilitiesSummaryModal() },
    { cat: "Security", title: "CIS 5.2 HostPath Mount Scanner", desc: "Pod hostPath volumes, writable mounts & sensitive host path exposure", run: () => openHostpathVolumesModal() },
    { cat: "Security", title: "Pod fsGroup & Root GID=0 Audit", desc: "fsGroup, OnRootMismatch policy, runAsGroup & explicit GID=0 matrix", run: () => openPodUserGroupsModal() },
    { cat: "Security", title: "CIS 5.2 Sysctls & SharePID Audit", desc: "Pod sysctls, shareProcessNamespace, unmasked procMount & privEsc", run: () => openPodSysctlsIpcModal() },
    { cat: "Security", title: "Default-Deny NetworkPolicy Check", desc: "Verify podSelector:{} default-deny-ingress & egress per namespace", run: () => openNetworkpolicyCoverageDetailModal() },
    { cat: "Security", title: "Image @sha256 Digest Pinning", desc: "Per-namespace immutable digest pinning % & floating :latest scanner", run: () => openPodImageDigestsModal() },
    { cat: "Security", title: "ExternalSecret Store Bindings", desc: "Group ExternalSecrets by ClusterSecretStore, sync % & refreshInterval", run: () => openExternalsecretsStoresModal() },
    { cat: "Security", title: "Pod ServiceAccount Identities", desc: "Rank ServiceAccounts & track dedicated vs shared 'default' SA pods", run: () => openPodServiceaccountUsageModal() },
    { cat: "Security", title: "Linux LSM (AppArmor/SELinux)", desc: "Seccomp, AppArmor, SELinux & privileged container compliance matrix", run: () => openPodApparmorSelinuxModal() },
    { cat: "Security", title: "Host Namespace Isolation Matrix", desc: "Per-namespace hostNetwork/hostPID/hostIPC isolation & app leak guard", run: () => openPodHostIpcPidNetModal() },
    { cat: "Security", title: "CIS 5.2.5 No-PrivEsc Matrix", desc: "Per-namespace allowPrivilegeEscalation=false hardening compliance %", run: () => openPodPrivilegedEscalationModal() },
    { cat: "Security", title: "ReadOnly VolumeMounts Audit", desc: "Per-namespace readOnly vs writable container volumeMount ratio %", run: () => openPodReadonlyMountsModal() },
    { cat: "Security", title: "Projected SA Token TTL Audit", desc: "Zero-token hardening & bound projected serviceAccountToken TTLs", run: () => openPodAutomountTokensModal() },
    { cat: "Security", title: "CIS 5.2.6 RunAsNonRoot Matrix", desc: "Per-namespace runAsNonRoot=true container compliance breakdown", run: () => openPodRunasNonrootModal() },
    { cat: "Security", title: "CIS 5.2.7/9 Drop-ALL Caps Matrix", desc: "Per-namespace capabilities.drop=['ALL'] & elevated caps.add audit", run: () => openPodCapabilitiesDropAllModal() },
    { cat: "Security", title: "CIS 5.7.2 Effective Seccomp Matrix", desc: "Per-namespace RuntimeDefault/Localhost seccomp with pod inheritance", run: () => openPodSeccompRuntimeDefaultModal() },
    { cat: "Security", title: "CIS 5.2.4 ReadOnly RootFS Matrix", desc: "Per-namespace readOnlyRootFilesystem=true & writable container split", run: () => openPodReadonlyRootfsByNsModal() },
    { cat: "Security", title: "CIS HostPort Bypass Scanner", desc: "Detect container hostPort bindings bypassing NetworkPolicies & Ingress", run: () => openPodHostPortsAuditModal() },
    { cat: "Security", title: "CIS 5.2.1 Privileged Scanner", desc: "Scan running containers & initContainers for privileged=true", run: () => openPodPrivilegedContainersAuditModal() },
    { cat: "Security", title: "CIS /proc Mount & sharePID Guard", desc: "Verify zero procMount=Unmasked & audit shareProcessNamespace pods", run: () => openPodProcMountAndUmaskModal() },
    { cat: "Security", title: "ExternalSecret Refresh Cadences", desc: "Audit refreshInterval distributions & Owner creationPolicy hygiene", run: () => openExternalsecretsRefreshIntervalsModal() },
    { cat: "Security", title: "Projected vs Raw Secret Vols", desc: "Per-namespace projected token/config vs raw Secret volume mounts", run: () => openPodVolumesProjectedAuditModal() },
    { cat: "Security", title: "Egress NetworkPolicy Posture", desc: "Per-namespace Egress policy counts & default-deny-egress coverage", run: () => openNetworkpolicyEgressRulesModal() },
    { cat: "Security", title: "HostNet/PID/IPC Pod Inventory", desc: "List every pod with hostNetwork/hostPID/hostIPC & app leak guard", run: () => openPodHostPidIpcNetSummaryModal() },
    { cat: "Security", title: "ImagePullPolicy Anti-Patterns", desc: "Audit IfNotPresent/Always & catch Always@sha256 or IfNotPresent:latest", run: () => openPodImagePullPolicyAuditModal() },
    { cat: "Security", title: "Missing Seccomp Gap List", desc: "Exact running containers still lacking RuntimeDefault/Localhost seccomp", run: () => openPodSeccompAndApparmorGapModal() },
    { cat: "Security", title: "Writable RootFS Gap List", desc: "Exact running containers missing readOnlyRootFilesystem=true (CIS 5.2.4)", run: () => openPodWritableRootfsGapsModal() },
    { cat: "Security", title: "Missing RunAsNonRoot Gaps", desc: "Exact running containers missing effective runAsNonRoot=true (CIS 5.2.6)", run: () => openPodRunasUserGapsModal() },
    { cat: "Security", title: "Elevated Capabilities.Add Gaps", desc: "Exact running containers explicitly granting capabilities.add (CIS 5.2.9)", run: () => openPodCapabilitiesAddedGapsModal() },
    { cat: "Security", title: "SA Token AutoMount Gaps", desc: "Running pods still mounting SA tokens (highlighting default SA)", run: () => openPodAutomountSaGapsModal() },
    { cat: "Security", title: "HostPath Mounts Punch-List", desc: "Exact running pods mounting hostPath volumes, RO/RW & app guard", run: () => openPodHostpathMountGapsModal() },
    { cat: "Security", title: "No-PrivEsc Gap Punch-List", desc: "Exact running containers missing allowPrivilegeEscalation=false", run: () => openPodPrivilegeEscalationGapsModal() },
    { cat: "Security", title: "ExternalSecrets Sync Triage", desc: "Live Ready/SecretSynced status & refreshTime across all ExternalSecrets", run: () => openExternalsecretsSyncErrorsModal() },
    { cat: "Security", title: "Default SA Pods & Token Check", desc: "Running pods on shared 'default' SA & token automount posture", run: () => openPodDefaultSaUsageModal() },
    { cat: "Security", title: "Namespace PSS PSA Labels", desc: "Pod Security Admission enforce/audit/warn restricted/baseline matrix", run: () => openNamespacePssEnforcementModal() },
    { cat: "Security", title: "Container UID=0 vs Non-Root", desc: "Per-namespace explicit runAsUser root vs non-root container posture", run: () => openPodUidGidSummaryModal() },
    { cat: "Security", title: "Pod hostAliases & DNS Policy", desc: "Detect custom /etc/hosts hostAliases & non-ClusterFirst DNS bypasses", run: () => openPodHostAliasesAndDnsModal() },
    { cat: "Security", title: "AppArmor Profile Coverage", desc: "Per-namespace securityContext.appArmorProfile & unconfined posture", run: () => openPodApparmorAnnotationsAuditModal() },
    { cat: "Security", title: "Pod hostNet/PID/IPC Isolation", desc: "Per-namespace matrix of hostNetwork, hostPID, hostIPC & shareProcNs", run: () => openPodIpcPidNetMatrixModal() },
    { cat: "Security", title: "Pod Volume Types Inventory", desc: "Cluster-wide inventory of mounted PVC, Secret, EmptyDir & hostPath volumes", run: () => openPodVolumeTypesInventoryModal() },
    { cat: "Security", title: "Pod shareProcessNS & User-NS", desc: "Audit Running pod shareProcessNamespace & hostUsers=false isolation", run: () => openPodShareProcessNsAuditModal() },
    { cat: "Security", title: "SA PullSecrets & Automount", desc: "Per-namespace ServiceAccount pull secrets & automount=false hardening", run: () => openServiceaccountImagePullSecretsModal() },
    { cat: "Security", title: "Zero-Secret Env Binding Sources", desc: "Structural split of secretKeyRef, configMapKeyRef, fieldRef & literals", run: () => openPodEnvValuefromSourcesModal() },
    { cat: "Security", title: "Pod fsGroup & OnRootMismatch", desc: "Volume permission fsGroup, OnRootMismatch fast-mount & supplemental GIDs", run: () => openPodFsgroupAndSupplementalGidsModal() },
    { cat: "Security", title: "Linux Caps Drop ALL Matrix", desc: "Per-namespace drop: ALL Linux capability coverage vs added extra caps", run: () => openPodCapabilitiesDropMatrixModal() },
    { cat: "Security", title: "Container Read-Only Mounts", desc: "Per-namespace volumeMounts readOnly=true vs read-write posture", run: () => openPodReadonlyMountsAuditModal() },
    { cat: "Security", title: "CIS 5.2.5 PrivEsc-False Matrix", desc: "Per-namespace allowPrivilegeEscalation=false enforcement coverage", run: () => openPodAllowPrivEscMatrixModal() },
    { cat: "Security", title: "CIS 5.2.6 NonRoot Matrix", desc: "Per-namespace runAsNonRoot=true enforcement coverage across containers", run: () => openPodRunasNonrootMatrixModal() },
    { cat: "Security", title: "CIS 5.7.2 Seccomp Profile Matrix", desc: "Per-namespace RuntimeDefault, Localhost, Unconfined & Unset matrix", run: () => openPodSeccompProfileMatrixModal() },
    { cat: "Security", title: "Node hostPath Paths Breakdown", desc: "Exact mounted node hostPath directories with system vs app scope", run: () => openPodHostpathPathsBreakdownModal() },
    { cat: "Security", title: "NS @sha256 Digest Pinning", desc: "Per-namespace immutable image @sha256: digest supply-chain coverage", run: () => openPodImageDigestPinnedMatrixModal() },
    { cat: "Security", title: "CIS Read-Only RootFS Matrix", desc: "Per-namespace readOnlyRootFilesystem=true enforcement across containers", run: () => openPodReadonlyRootfsMatrixModal() },
    { cat: "Security", title: "CIS 5.1.6 Automount Matrix", desc: "Per-namespace automountServiceAccountToken=false hardening matrix", run: () => openPodAutomountTokenMatrixModal() },
    { cat: "Security", title: "NS hostPort Exposure Matrix", desc: "Per-namespace container hostPort bindings with system vs app scope", run: () => openPodHostPortsMatrixModal() },
    { cat: "Security", title: "CIS 5.2.1 Privileged Matrix", desc: "Per-namespace privileged=true container isolation (system vs app)", run: () => openPodPrivilegedMatrixModal() },
    { cat: "Security", title: "Pod Sysctls & SELinux Audit", desc: "Detect custom Linux kernel sysctls or seLinuxOptions overrides", run: () => openPodSelinuxAndSysctlsAuditModal() },
    { cat: "Security", title: "NS Dedicated vs Default SA", desc: "Per-namespace dedicated vs shared 'default' ServiceAccount matrix", run: () => openPodServiceaccountUsageMatrixModal() },
    { cat: "Security", title: "NS hostPID & hostIPC Matrix", desc: "Per-namespace hostPID & hostIPC kernel isolation (system vs app)", run: () => openPodHostPidIpcMatrixModal() },
    { cat: "Security", title: "CIS 5.1.5 Workload ServiceAccounts", desc: "automountServiceAccountToken & default SA hygiene", run: () => openWorkloadsSaModal() },
    { cat: "Security", title: "Namespace PSS Labels Audit", desc: "Pod Security Standards enforce/audit/warn labels per namespace", run: () => openPssLabelsModal() },
    { cat: "Security", title: "Env Secret Hygiene Scanner", desc: "Zero-secret scan for suspicious literal secret env keys", run: () => openEnvHygieneModal() },
    { cat: "Security", title: "Image Tag Immutability Audit", desc: "Digest-pinned vs semver vs mutable floating image tags", run: () => openImageTagsModal() },
    { cat: "Security", title: "Image PullPolicy & Registry Provenance", desc: "Audit imagePullPolicy & unique upstream registries", run: () => openImageRegistriesModal() },
    { cat: "Security", title: "Vault Engine Telemetry & Seal Status", desc: "Vault HA active/unsealed status, audit devices & secret mounts", run: () => openVaultMountsModal() },
    { cat: "Security", title: "Vault KV -> ExternalSecret Map", desc: "Dependency map from Vault KV paths to K8s ExternalSecrets", run: () => openVaultEsMapModal() },
    { cat: "Security", title: "ExternalSecret Sync Freshness", desc: "RefreshInterval policies, last refresh timestamps & SecretSynced health", run: () => openEsFreshnessModal() },
    { cat: "Security", title: "Keycloak Realm Password & MFA Policy", desc: "Inspect SSO realm login, brute-force & MFA policies", run: () => openIamRealmPolicyModal() },
    { cat: "Security", title: "TLS Certificate Issuers & Readiness", desc: "Certificate readiness and Ingress TLS fallback inventory", run: () => openCertIssuersModal() },
    { cat: "GitOps", title: "Argo CD GitOps Governance Score", desc: "Auto-sync, prune, selfHeal & revision history hygiene", run: () => openArgoGovModal() },
    { cat: "GitOps", title: "Argo CD Sync Policies & Drift", desc: "Per-app Synced/Healthy status, auto-sync & deployed revision", run: () => openArgoSyncPoliciesModal() },
    { cat: "GitOps", title: "Argo CD Shadow-IT Unmanaged Detector", desc: "Detect workloads running outside Argo CD GitOps ownership", run: () => openArgoUnmanagedModal() },
    { cat: "GitOps", title: "GitLab Repository Privacy Hygiene", desc: "Verify zero accidental public repository leaks", run: () => openGitLabHygieneModal() },
    { cat: "GitOps", title: "GitLab Branch Hygiene Audit", desc: "Stale & merged branch counts across active projects", run: () => openGitLabBranchesModal() },
    { cat: "GitOps", title: "GitLab CI Queue & Concurrency", desc: "Active running/queued pipelines & recent pass-rate telemetry", run: () => openGitLabCiQueueModal() },
    { cat: "Observability", title: "Observability Pipeline Coverage (5/5)", desc: "Verify Prometheus, Alertmanager, Loki/ES, Tracing & Control Plane", run: () => openObsCoverageModal() },
    { cat: "Observability", title: "Prometheus Slow Exporters & Scrape Latency", desc: "Slowest scrape_duration_seconds targets & sample counts", run: () => openPromScrapeLatencyModal() },
    { cat: "Observability", title: "Prometheus Rule Eval Latency", desc: "Slowest rule groups, interval overruns & eval failures", run: () => openPromRuleLatencyModal() },
    { cat: "Observability", title: "Prometheus Rules Health & Errors", desc: "Inspect all loaded rules for health!=ok, lastError & states", run: () => openPromRulesHealthModal() },
    { cat: "Observability", title: "Prometheus TSDB 1h Series Churn", desc: "1h series creation/removal churn & symbol table MiB", run: () => openPromChurnModal() },
    { cat: "Observability", title: "Prometheus Ingestion & Query Rate", desc: "Live samples/sec ingestion rate and PromQL queries/sec", run: () => openPromIngestionModal() },
    { cat: "Observability", title: "Prometheus TSDB Storage Health", desc: "Head chunks, compaction health & WAL status", run: () => openPromTsdbModal() },
    { cat: "Observability", title: "Prometheus TSDB WAL & Compactions", desc: "WAL corruptions, failed compactions & storage blocks GiB", run: () => openPromWalHealthModal() },
    { cat: "Observability", title: "Prometheus Targets Triage", desc: "Down/unhealthy scrape targets & error reasons", run: () => openPromTargetsHealthModal() },
    { cat: "Observability", title: "Prometheus Exporter Matrix (Up/Down)", desc: "Per-job exporter up/down target counts & availability %", run: () => openPromJobsUpModal() },
    { cat: "Observability", title: "Prometheus Go Runtime & RSS", desc: "Goroutines, RSS MiB, GC pause rate & concurrent query slots", run: () => openPromRuntimeModal() },
    { cat: "Observability", title: "Prometheus Rule Interval Budgets", desc: "Rule group evaluationTime vs interval % headroom profiler", run: () => openPromRuleGroupsModal() },
    { cat: "Observability", title: "Prometheus 24h Queries & TSDB Span", desc: "24h PromQL query volume, HTTP 5xx errors & retention span days", run: () => openPromQueryErrorsModal() },
    { cat: "Observability", title: "Prometheus Top 15 Metric Families", desc: "Highest-cardinality metric families driving TSDB RAM & disk", run: () => openPromMetricFamiliesModal() },
    { cat: "Observability", title: "Prometheus Scrape Pool Matrix", desc: "Active scrape_job pool sizes & discovered target distribution", run: () => openPromScrapePoolsModal() },
    { cat: "Observability", title: "Prometheus Pending & Firing Alerts", desc: "Early-warning pending alerts before firing notifications", run: () => openPromAlertsStateModal() },
    { cat: "Observability", title: "Alert Domain Coverage Matrix", desc: "Alert rule coverage across 7 operational domains", run: () => openAlertCoverageModal() },
    { cat: "Observability", title: "Alertmanager Routing Tree", desc: "Receivers, group_by, repeat_interval & inhibit rules", run: () => openAlertRoutingModal() },
    { cat: "Observability", title: "Alertmanager Delivery Profiler", desc: "24h notification sent vs failed counts by integration", run: () => openAlertsDeliveryModal() },
    { cat: "Observability", title: "Alertmanager Mute Intervals & Inhibit Rules", desc: "Inspect mute_time_intervals, inhibit_rules & repeat timers", run: () => openAlertMuteIntervalsModal() },
    { cat: "Observability", title: "Alertmanager Active Silences Audit", desc: "Review active/expired alert silences and creators", run: () => openSilencesAuditModal() },
    { cat: "Observability", title: "Alertmanager Engine & Reload Health", desc: "Config-reload status, active/suppressed/invalid alert counters", run: () => openAlertmanagerHealthModal() },
    { cat: "Observability", title: "Alertmanager Server Resources", desc: "RSS MiB, Go goroutines, cluster members & HTTP request rate", run: () => openAmResourcesModal() },
    { cat: "Observability", title: "Alertmanager Delivery Latency SLA", desc: "24h P95 notification latency ms, sent count & failure rate", run: () => openAlertNotifyLatencyModal() },
    { cat: "Observability", title: "Alertmanager Silences 24h Forecast", desc: "Active/pending/expired silences & upcoming 24h un-mute alerts", run: () => openSilencesForecastModal() },
    { cat: "Observability", title: "Prometheus Pod Scrape Annotations", desc: "Inventory of prometheus.io/scrape annotated pods", run: () => openScrapeAnnotationsModal() },
    { cat: "Observability", title: "Observability Stack RAM & Series", desc: "Prometheus/Grafana/AM memory footprint & active series per GiB", run: () => openMetricsHealthModal() },
    { cat: "Observability", title: "Prometheus Scrape Cardinality", desc: "Per-job samples scraped, samples/target ratio & ingestion budget %", run: () => openScrapeCardinalityModal() },
    { cat: "Observability", title: "Prometheus Per-Job Scrape SLA", desc: "Max/avg scrape duration ms & scrape_series_added churn per job", run: () => openPromTargetsLatencyModal() },
    { cat: "Observability", title: "Prometheus TSDB Compactions & Slots", desc: "Compaction count/failures, avg duration, blocks & query concurrency", run: () => openPromWalCompactionsModal() },
    { cat: "Observability", title: "Prometheus Relabeling & Drops", desc: "Per-job scraped vs post-relabeling samples & target availability", run: () => openPromTargetsHealthSummaryModal() },
    { cat: "Observability", title: "Prometheus 24h Series Churn", desc: "Head series/chunks, symbol table MiB & 24h series creation ratio", run: () => openPromSeriesChurnModal() },
    { cat: "Observability", title: "Prometheus Alert/Rec Rules Mix", desc: "Alerting vs recording rule inventory, severities & firing states", run: () => openPromAlertRulesSummaryModal() },
    { cat: "Observability", title: "Prometheus Targets by Namespace", desc: "Up/down scrape targets & sample volume per Kubernetes namespace", run: () => openPromScrapeTargetsByNsModal() },
    { cat: "Observability", title: "Prometheus 24h Scrape SLA", desc: "24-hour avg_over_time(up[24h]) availability % per scrape job", run: () => openPromTargetsDownHistoryModal() },
    { cat: "Observability", title: "Prometheus TSDB Blocks & Span", desc: "Persisted TSDB blocks GiB, retention span days & WAL integrity", run: () => openPromWalSizeModal() },
    { cat: "Observability", title: "Prometheus -> AM Discovery", desc: "Active Alertmanager endpoints & 24h dropped alert batch watchdog", run: () => openPromAlertmanagerStatusModal() },
    { cat: "Observability", title: "Prometheus HTTP API 24h Load", desc: "24h request volume & 5xx errors grouped by Prometheus HTTP handler", run: () => openPromHttpRequestsModal() },
    { cat: "Observability", title: "Prometheus TSDB Head Efficiency", desc: "RSS KiB/series, chunks/series, symbol table MiB & 1h append rate", run: () => openPromTsdbHeadEfficiencyModal() },
    { cat: "Observability", title: "Prometheus 24h Rule Eval Errors", desc: "24h rule evaluation failures, missed iterations & slowest group evals", run: () => openPromRuleEvalFailuresModal() },
    { cat: "Observability", title: "Prometheus Scrape Sample Limits", desc: "Max samples scraped per single target vs post-relabeling kept total", run: () => openPromScrapeSampleLimitsModal() },
    { cat: "Observability", title: "Prometheus Relabel Reduction %", desc: "Per-job scraped vs post-relabel kept samples & cardinality drop %", run: () => openPromTargetsRelabelEfficiencyModal() },
    { cat: "Observability", title: "Prometheus Scrape Duration ms", desc: "Per-job max & avg scrape_duration_seconds slow-exporter profiler", run: () => openPromTargetsScrapeIntervalsModal() },
    { cat: "Observability", title: "Blackbox Live TLS 1.3 & HTTP/2", desc: "Live TLS protocol versions & HTTP/2 adoption across public endpoints", run: () => openBlackboxTlsVersionsModal() },
    { cat: "Observability", title: "Blackbox Probe Latency Top", desc: "Live synthetic HTTP/HTTPS probe latency (ms), status & UP/DOWN rank", run: () => openBlackboxProbeLatencyTopModal() },
    { cat: "Observability", title: "Go Platform Runtime Profiler", desc: "Live goroutines, Go heap alloc MiB & open FDs across scraped Go jobs", run: () => openPromGoGoroutinesMemModal() },
    { cat: "Observability", title: "Prometheus Job UP/DOWN Matrix", desc: "Per-job UP vs DOWN scrape target availability % across all jobs", run: () => openPromTargetsByJobHealthModal() },
    { cat: "Observability", title: "Prometheus WAL & Compactions", desc: "TSDB WAL truncations, compactions, failure counters & head GCs", run: () => openPromWalReplayAndHeadModal() },
    { cat: "Observability", title: "Prometheus Active Alerts List", desc: "Live ALERTS firing & pending table grouped by severity & namespace", run: () => openPromAlertRulesFiringListModal() },
    { cat: "Observability", title: "CoreDNS RCodes & Query Types", desc: "5m NOERROR/NXDOMAIN/SERVFAIL rates & A/AAAA/PTR query type split", run: () => openCorednsRcodesAndTypesModal() },
    { cat: "Observability", title: "Traefik 24h HTTP Status Codes", desc: "24h Ingress request volume by HTTP status code & 5xx error share", run: () => openTraefikEntrypoint24hCodesModal() },
    { cat: "Observability", title: "Prometheus Cardinality by Job", desc: "Live scraped samples per scrape job & ingestion share % profiler", run: () => openPromCardinalityByJobModal() },
    { cat: "Observability", title: "Prometheus Targets DOWN Watch", desc: "Zero-blindspot scrape target UP/DOWN watchdog across all exporters", run: () => openPromTargetsDownWatchModal() },
    { cat: "Observability", title: "Prometheus TSDB Series Churn", desc: "Active head series, chunks & 5m series creation/removal churn rate", run: () => openPromSeriesChurnRateModal() },
    { cat: "Observability", title: "Prometheus TSDB Disk Blocks", desc: "On-disk TSDB blocks GiB, block count & compaction/WAL failure watch", run: () => openPromStorageBlocksWatchModal() },
    { cat: "Observability", title: "Prometheus Rule Group Latency", desc: "Alert & recording rule group evaluation duration ms & rule counts", run: () => openPromRuleGroupsDurationModal() },
    { cat: "Observability", title: "Blackbox HTTP Status Ledger", desc: "Live synthetic HTTP status codes, UP/DOWN & latency across endpoints", run: () => openBlackboxHttpStatusMatrixModal() },
    { cat: "Observability", title: "Prometheus HTTP API Rate", desc: "5m live request rate across /api/v1/query, query_range & /metrics", run: () => openPromHttpRequestsRateModal() },
    { cat: "Observability", title: "Prometheus Per-Job Scrape Watch", desc: "Per-job target UP/DOWN counts & max scrape_duration_seconds latency", run: () => openPromScrapeErrorsWatchModal() },
    { cat: "Observability", title: "Platform Go GC & Heap Profiler", desc: "5m Go GC pause time (ms/s) & live heap-in-use (MiB) across Go jobs", run: () => openPromGoGcPauseWatchModal() },
    { cat: "Observability", title: "Platform Process FDs & RSS", desc: "Scraped service open file descriptor saturation % & resident RAM MiB", run: () => openPromProcessFdsAndMemModal() },
    { cat: "Observability", title: "Prometheus SD Target Pools", desc: "Service-discovery discovered target counts across all scrape pools", run: () => openPromTargetsScrapePoolSizesModal() },
    { cat: "Observability", title: "Prometheus TSDB Retention Span", desc: "Live retention days span, loaded block count & disk storage budget", run: () => openPromTsdbRetentionWatchModal() },
    { cat: "Observability", title: "Prometheus TSDB Head Ingestion", desc: "5m head samples appended/s, chunks created/s & symbol table RAM MiB", run: () => openPromWalSizeAndSamplesModal() },
    { cat: "Observability", title: "Prometheus Scrape Jitter Ratio", desc: "Per-job max vs avg scrape_duration_seconds spike & timeout headroom", run: () => openPromTargetsScrapeTimeoutHeadroomModal() },
    { cat: "Observability", title: "Prometheus Targets Up % by NS", desc: "Live scraped targets count & UP availability % per Kubernetes namespace", run: () => openPromTargetsByNamespaceModal() },
    { cat: "Observability", title: "Top 25 Noisiest Prom Targets", desc: "Individual exporter instances ranked by scraped sample cardinality", run: () => openPromTargetsScrapeSamplesTopModal() },
    { cat: "Observability", title: "Alertmanager Integration Ledger", desc: "Notification sent & failed totals per receiver integration channel", run: () => openPromAlertmanagerNotificationsRateModal() },
    { cat: "Observability", title: "Prometheus New Series Churn", desc: "Per-job scrape_series_added cardinality explosion watchdog", run: () => openPromTargetsScrapeSeriesAddedModal() },
    { cat: "Observability", title: "Top 25 Post-Relabel Targets", desc: "Heaviest Prometheus exporter instances by post-relabel kept samples", run: () => openPromTargetsPostRelabelTopModal() },
    { cat: "Observability", title: "Prometheus Relabel Drop Savings", desc: "Per-job raw vs post-relabel kept samples & cardinality reduction %", run: () => openPromTargetsScrapeRelabelDropsModal() },
    { cat: "Host", title: "Deep Node Inspector", desc: "Kubelet/kernel versions, memory/disk/PID pressure & allocatable", run: () => openNodesDetailModal() },
    { cat: "Host", title: "Bare-Metal Linux CPU Mode Breakdown", desc: "5m user, system, iowait, steal, and idle breakdown", run: () => openHostCpuBreakdownModal() },
    { cat: "Host", title: "Bare-Metal Memory Breakdown", desc: "Active RAM, page cache, slab & available GiB", run: () => openHostMemBreakdownModal() },
    { cat: "Host", title: "Bare-Metal Memory Pressure & Writeback", desc: "Dirty pages, swap usage, major page faults & PSI memory stalls", run: () => openHostMemoryPressureModal() },
    { cat: "Host", title: "Bare-Metal Disk I/O & Queue Depth", desc: "Block device read/write MiB/s, util %, and in-flight queue", run: () => openHostDiskIoModal() },
    { cat: "Host", title: "Bare-Metal Filesystems & Inodes", desc: "Mountpoint space % and inode exhaustion audit", run: () => openHostFilesystemsModal() },
    { cat: "Host", title: "Bare-Metal NICs & Packet Drops", desc: "Physical interface Mbps throughput and RX/TX drop counters", run: () => openHostNicsModal() },
    { cat: "Host", title: "Bare-Metal Linux TCP Socket States", desc: "Established, TIME_WAIT, orphan sockets & 5m retransmit rate", run: () => openHostTcpStatesModal() },
    { cat: "Host", title: "Bare-Metal Softnet & ARP Stack", desc: "Softnet packet drops, squeeze rate, ARP entries & sockets used", run: () => openHostNetStackModal() },
    { cat: "Host", title: "Bare-Metal Read-Only Mount Guard", desc: "Detects ext4/xfs read-only remounts & filesystem device errors", run: () => openHostRoMountsModal() },
    { cat: "Host", title: "Bare-Metal 7d OOM & Slab Watchdog", desc: "7-day kernel OOM kills, slab/reclaimable GiB & page tables", run: () => openHostOomWatchdogModal() },
    { cat: "Host", title: "Bare-Metal CPU Freq & Throttles", desc: "Live MHz clock vs turbo max & 24h hardware thermal throttles", run: () => openHostCpuFreqModal() },
    { cat: "Host", title: "Bare-Metal Clocksource & OS", desc: "Active kernel clocksource (TSC/HPET), kernel release & OS identity", run: () => openHostClocksourceModal() },
    { cat: "Host", title: "Bare-Metal Disk Headroom (30d)", desc: "Physical mountpoint free GiB, used % & 30-day fill forecast", run: () => openHostDiskHeadroomModal() },
    { cat: "Host", title: "Bare-Metal Conntrack & IPv4 PPS", desc: "Conntrack table %, IPv4 in/out packet rates & UDP sockets", run: () => openHostEphemeralPortsModal() },
    { cat: "Host", title: "Bare-Metal Memory Commit Ratio", desc: "Kernel Committed_AS vs CommitLimit % & MemAvailable GiB", run: () => openHostCommitRatioModal() },
    { cat: "Host", title: "Bare-Metal Swap & Page-Faults", desc: "Swap usage %, 5m page-in/page-out rate & thrash watchdog", run: () => openHostSwapActivityModal() },
    { cat: "Host", title: "Bare-Metal IRQ & SoftIRQ Vectors", desc: "CPU IRQ/SoftIRQ overhead % & NET_RX/TIMER/BLOCK/RCU rates", run: () => openHostInterruptsModal() },
    { cat: "Host", title: "Bare-Metal Disk Await Latency", desc: "Physical NVMe/SSD read & write await ms + IOPS breakdown", run: () => openHostDiskLatencyModal() },
    { cat: "Host", title: "Bare-Metal 1h TCP Error Watchdog", desc: "1h TCP retransmit ratio %, listen overflows, timeouts & UDP errors", run: () => openHostTcpErrorsModal() },
    { cat: "Host", title: "Bare-Metal Disk Bandwidth (MiB/s)", desc: "5m physical block device read/write MiB/s & merged I/O profiler", run: () => openHostIoBandwidthModal() },
    { cat: "Host", title: "Bare-Metal Socket Pool & Dirty RAM", desc: "TCP/UDP socket pool, TIME_WAIT, dirty page cache MiB & open FDs", run: () => openHostTcpBuffersModal() },
    { cat: "Host", title: "Bare-Metal Per-Core CPU Balance", desc: "Per-CPU-thread 5m busy % & hot-core scheduling skew profiler", run: () => openHostCpuLoadBalanceModal() },
    { cat: "Host", title: "Bare-Metal Linux PSI Pressure", desc: "Kernel Pressure Stall Information (CPU, Memory & I/O waiting/full %)", run: () => openHostKernelPressureModal() },
    { cat: "Host", title: "Bare-Metal NIC 24h Errors/Drops", desc: "Physical NIC RX/TX hardware errors, drops & link carrier watchdog", run: () => openHostNetworkErrorsModal() },
    { cat: "Host", title: "Bare-Metal Kernel Meminfo Map", desc: "AnonPages, PageCache, Slab Reclaimable/Unreclaimable, Shmem & PTEs", run: () => openHostMemoryAllocatorModal() },
    { cat: "Host", title: "Bare-Metal Scheduler & Load/Core", desc: "5m context switches/s, forks/s, runnable/blocked procs & load/core", run: () => openHostContextSwitchesModal() },
    { cat: "Host", title: "Bare-Metal 24h Disk Fill Runway", desc: "Physical mountpoint 24h GiB growth delta & days-to-85%-full forecast", run: () => openHostDiskSpaceTrendsModal() },
    { cat: "Host", title: "Bare-Metal Uptime & Kernel Boot", desc: "Continuous uptime days, ISO boot timestamp & >90d reboot-drift check", run: () => openHostUptimeBootAuditModal() },
    { cat: "Host", title: "Bare-Metal 1h CPU & IOWait", desc: "1-hour sustained user/system/iowait/steal/idle bare-metal CPU profile", run: () => openHostCpuStealIowaitModal() },
    { cat: "Host", title: "Bare-Metal Inode Exhaustion Guard", desc: "Physical mountpoint total/used/free inode counts & saturation %", run: () => openHostDiskInodesDetailModal() },
    { cat: "Host", title: "Bare-Metal NIC 1h/24h Bandwidth", desc: "1h sustained RX/TX Mbps & 24h cumulative GiB transferred per NIC", run: () => openHostNetworkThroughput1hModal() },
    { cat: "Host", title: "Bare-Metal Kernel Ceilings", desc: "Live conntrack, file descriptors & entropy vs hard kernel limits", run: () => openHostKernelLimitsModal() },
    { cat: "Host", title: "Bare-Metal VMStat Paging", desc: "5m minor/major page faults, pgpgin/pgpgout & active memory ratio %", run: () => openHostVmstatPagingModal() },
    { cat: "Host", title: "Bare-Metal Disk Busy % & Queue", desc: "Physical block device 5m busy utilization % & in-flight I/O queue", run: () => openHostDiskQueueUtilizationModal() },
    { cat: "Host", title: "Bare-Metal Hardware Thermals", desc: "Physical hwmon °C sensors & critical thermal headroom per chip", run: () => openHostCpuTemperaturesPowerModal() },
    { cat: "Host", title: "Bare-Metal NTP Precision/Drift", desc: "Kernel timex clock sync status, offset ms & estimated error bounds", run: () => openHostTimeNtpDriftModal() },
    { cat: "Host", title: "Bare-Metal Per-Core CPU Freq", desc: "Per-core scaling MHz, turbo ceiling % & 24h thermal throttles", run: () => openHostCpuFrequencyGovernorModal() },
    { cat: "Host", title: "Bare-Metal Kernel Mem Regions", desc: "Mapped, VmallocUsed, KernelStack, Unevictable & Mlocked MiB", run: () => openHostMemoryFragmentationNumaModal() },
    { cat: "Host", title: "Bare-Metal Physical Mounts Guard", desc: "Physical mountpoint RO remount, device error & open FD watchdog", run: () => openHostFilesystemReadonlyErrorsModal() },
    { cat: "Host", title: "Bare-Metal TCP Retransmit Ratio", desc: "5m TCP retransmit ratio %, 24h InErrs, Timeouts & ListenOverflows", run: () => openHostNetworkTcpRetransmitsDetailModal() },
    { cat: "Host", title: "Bare-Metal Disk & Inode Guard", desc: "Combined physical mountpoint space used % & inode saturation %", run: () => openHostDiskInodePressureSummaryModal() },
    { cat: "Host", title: "Bare-Metal Scheduler Ctx/Forks", desc: "5m context switches/s, process forks/s, runnable & blocked procs", run: () => openHostCpuContextSwitchRateModal() },
    { cat: "Host", title: "Bare-Metal Physical NIC Mbps", desc: "Physical NIC 5m RX/TX Mbps bandwidth & UP/DOWN carrier state", run: () => openHostNetworkInterfaceBandwidthModal() },
    { cat: "Host", title: "Bare-Metal Entropy & Load/Core", desc: "Kernel CSPRNG entropy pool % & normalized 1m/5m/15m load per core", run: () => openHostKernelEntropyAndLoadModal() },
    { cat: "Host", title: "Bare-Metal Disk IOPS & Await", desc: "Physical block device 5m read/write IOPS & average I/O await ms", run: () => openHostDiskIoLatencySummaryModal() },
    { cat: "Host", title: "Bare-Metal Kernel & Boot Age", desc: "Linux kernel uname release, x86_64 arch, boot UTC & uptime days", run: () => openHostSystemdAndBootAgeModal() },
    { cat: "Host", title: "Bare-Metal RAM & Swap Free %", desc: "Physical RAM free headroom GiB/%, Swap total/used GiB & pressure", run: () => openHostMemorySwapAndZramModal() },
    { cat: "Host", title: "Bare-Metal Filesystem Types", desc: "Mounted host filesystem inventory grouped by fstype & GiB capacity", run: () => openHostDiskFilesystemTypesModal() },
    { cat: "Host", title: "Bare-Metal Disk MiB/s Top", desc: "Physical block device 5m Read + Write MiB/s sustained throughput", run: () => openHostDiskThroughputIopsTopModal() },
    { cat: "Host", title: "Bare-Metal Kernel Socket Pool", desc: "sockets_used, TCP_inuse, TIME_WAIT, TCP_orphan & UDP_inuse counts", run: () => openHostNetworkSocketStatesModal() },
    { cat: "Host", title: "Bare-Metal 5m CPU Mode Split", desc: "Live 5m user, system, iowait, irq, softirq & idle % across cores", run: () => openHostCpuUserSysIowaitRatioModal() },
    { cat: "Host", title: "Bare-Metal Free Disk GiB Map", desc: "Physical mountpoint free GiB, total GiB, used % & block device map", run: () => openHostDiskSpaceFreeGibModal() },
    { cat: "Host", title: "Bare-Metal Mem Active/File Split", desc: "Active/Inactive anonymous heap vs file-backed page cache & Dirty MiB", run: () => openHostMemoryActiveInactiveSplitModal() },
    { cat: "Host", title: "Bare-Metal CPU SoftIRQ & Steal", desc: "5m kernel IOWait, SoftIRQ, IRQ & hypervisor CPU steal watchdog", run: () => openHostCpuSoftirqStealWatchModal() },
    { cat: "Host", title: "Bare-Metal Disk Queue & Util %", desc: "Whole-disk NVMe/SATA/MD in-flight I/O queue depth & 5m busy util %", run: () => openHostDiskQueueInFlightWatchModal() },
    { cat: "Host", title: "Bare-Metal NIC Carrier & Errors", desc: "Physical Ethernet link carrier state & 24h RX/TX hardware error watch", run: () => openHostNetworkInterfaceErrorsWatchModal() },
    { cat: "Host", title: "Bare-Metal Page Cache & Slab", desc: "Kernel Cached, Buffers, SReclaimable, SUnreclaim & PageTables GiB", run: () => openHostMemoryPageCacheAndSlabModal() },
    { cat: "Host", title: "Bare-Metal Interrupts & Forks", desc: "5m Linux interrupts/s, context switches/s, forks/s & run/blocked procs", run: () => openHostCpuInterruptsAndForksRateModal() },
    { cat: "Host", title: "Bare-Metal Mount Space Top", desc: "Physical host mountpoint size GiB, free GiB & fill % pressure watch", run: () => openHostFilesystemSpacePressureTopModal() },
    { cat: "Host", title: "Bare-Metal TCP Estab & TIME_WAIT", desc: "Live TCP CurrEstab, TIME_WAIT, orphan sockets & UDP in-use counters", run: () => openHostNetworkTcpEstablishedAndTwModal() },
    { cat: "Host", title: "Bare-Metal Disk Read/Write MiB/s", desc: "5m live block device read & write MiB/s I/O throughput profiler", run: () => openHostDiskReadWriteBytesRateModal() },
    { cat: "Host", title: "Bare-Metal Load Per-Core Ratio", desc: "1m/5m/15m Linux load averages normalized by logical CPU core count", run: () => openHostCpuLoadPerCoreRatioModal() },
    { cat: "Host", title: "Bare-Metal NIC Speed & MTU", desc: "Physical Ethernet negotiated link speed (Gbps), MTU bytes & carrier", run: () => openHostNetworkInterfaceSpeedAndMtuModal() },
    { cat: "Host", title: "Bare-Metal VMStat Page Faults", desc: "5m Linux kernel page faults/s, major faults/s & block page-ins/outs", run: () => openHostMemoryVmstatPageFaultsModal() },
    { cat: "Host", title: "Bare-Metal Per-Core Utilization Skew", desc: "5m utilization % per logical CPU thread & hot-core imbalance skew", run: () => openHostCpuPerCoreBalanceModal() },
    { cat: "Host", title: "Bare-Metal Block Device IOPS", desc: "5m live NVMe/SATA/MD Read & Write IOPS top consumer profiler", run: () => openHostDiskIopsReadWriteTopModal() },
    { cat: "Host", title: "Bare-Metal Dirty & Writeback", desc: "Kernel Dirty pages, Writeback, Mapped, Unevictable & Mlocked RAM MiB", run: () => openHostMemoryDirtyWritebackWatchModal() },
    { cat: "Host", title: "Bare-Metal TCP Retransmits Rate", desc: "5m TCP OutSegs, RetransSegs ratio %, InErrs & ListenDrops watchdog", run: () => openHostNetworkTcpRetransmitsRateModal() },
    { cat: "Host", title: "Bare-Metal Commit & Swap Watch", desc: "Kernel Committed_AS overcommit %, Available RAM GiB & Swap usage", run: () => openHostMemorySwapAndCommittedWatchModal() },
    { cat: "Host", title: "Bare-Metal Whole-Disk Await Top", desc: "5m whole-device NVMe/SATA/MD Read & Write average I/O await (ms)", run: () => openHostDiskAwaitLatencyTopModal() },
    { cat: "Host", title: "Bare-Metal NIC RX/TX Mbps", desc: "5m live physical Ethernet NIC receive & transmit bandwidth profiler", run: () => openHostNetworkInterfaceRxTxMbpsModal() },
    { cat: "Governance", title: "850 OpenAPI / 660 MCP / 503-Hub Seal", desc: "SHA-256 executive attestation sealing 850 OpenAPI paths & 503 Hub audits", run: () => openSeal850Modal() },
    { cat: "Compute", title: "Pod Termination Grace Period Audit", desc: "Per-namespace <10s abrupt-kill vs 30s default vs >60s drain-blocking pods", run: () => openPodTerminationGracePeriodAuditModal() },
    { cat: "Security", title: "Pod hostNetwork Isolation Matrix", desc: "Per-namespace Running pod spec.hostNetwork audit (system vs app)", run: () => openPodHostNetworkMatrixModal() },
    { cat: "Storage", title: "PVC VolumeMode (FS vs Block) Matrix", desc: "Per-namespace Filesystem vs Block PVC volumeMode & requested GiB", run: () => openPvcVolumeModeMatrixModal() },
    { cat: "Host", title: "Bare-Metal Context Switches & Procs", desc: "5m kernel context switches/s, runnable/blocked procs & open FDs", run: () => openHostCpuContextSwitchesAndProcsModal() },
    { cat: "Compute", title: "Pod DNS Policy Matrix", desc: "Per-namespace ClusterFirst, HostNet, Default & None dnsPolicy audit", run: () => openPodDnsPolicyMatrixModal() },
    { cat: "Security", title: "Pod AppArmor Confinement Matrix", desc: "Per-namespace AppArmor profile coverage & Unconfined detector", run: () => openPodApparmorProfileMatrixModal() },
    { cat: "Network", title: "Service Ports & Protocols Matrix", desc: "Per-namespace Service TCP/UDP/SCTP ports & port naming hygiene", run: () => openServicePortProtocolsMatrixModal() },
    { cat: "Observability", title: "Top 25 Slowest Scrape Targets", desc: "Prometheus targets ranked by scrape_duration_seconds (ms)", run: () => openPromTargetsScrapeDurationTopModal() },
    { cat: "Host", title: "Bare-Metal Kernel Sockstat Summary", desc: "Linux kernel TCP inuse/tw/alloc, UDP inuse & total sockets used", run: () => openHostNetworkSocketStatesSummaryModal() },
    { cat: "Compute", title: "Pod Tolerations Coverage Matrix", desc: "Per-namespace wildcard Exists vs custom vs default tolerations", run: () => openPodTolerationsCoverageMatrixModal() },
    { cat: "Security", title: "Pod hostPath ReadOnly Matrix", desc: "Per-namespace hostPath volumeMounts readOnly vs writable audit", run: () => openPodHostpathReadonlyMatrixModal() },
    { cat: "Storage", title: "PVC Phase & Age Health Summary", desc: "Per-namespace Bound/Pending/Lost PVC phase & oldest age (days)", run: () => openPvcPhaseAndAgeSummaryModal() },
    { cat: "Observability", title: "Prometheus Per-Job Up Ratio %", desc: "Per-job scrape target availability (up vs total targets)", run: () => openPromTargetsUpRatioByJobModal() },
    { cat: "Host", title: "Bare-Metal Buffers & Cached RAM", desc: "Kernel MemTotal, Free, Buffers, Cached, Active & Inactive GiB", run: () => openHostMemoryBuffersAndCachedRatioModal() },
    { cat: "Compute", title: "Container :latest Tag Matrix", desc: "Per-namespace :latest / untagged vs pinned semver & digest images", run: () => openPodImageTagLatestMatrixModal() },
    { cat: "Security", title: "Pod UserNS (hostUsers:false)", desc: "Per-namespace Kubernetes User Namespaces isolation adoption", run: () => openPodIpcUtsUsernsMatrixModal() },
    { cat: "Network", title: "Service externalIPs & LB Watch", desc: "CVE-2020-8554 externalIPs guardrail, LoadBalancer & NodePort", run: () => openServiceExternalIpsWatchModal() },
    { cat: "Observability", title: "Prometheus SD Targets per Pool", desc: "Discovered targets count per Prometheus scrape SD config pool", run: () => openPromTargetsScrapePoolTargetsModal() },
    { cat: "Host", title: "Bare-Metal Disk I/O Busy %", desc: "5m whole-device NVMe/SATA/MD I/O busy % & weighted queue", run: () => openHostDiskUtilizationBusyPctTopModal() },
    { cat: "Compute", title: "Top 25 Containers by Env Count", desc: "Rank Running containers by env & envFrom config sprawl", run: () => openPodEnvVarsCountTopModal() },
    { cat: "Security", title: "Container capabilities.add Watch", desc: "Per-namespace risky Linux capabilities added (system vs app)", run: () => openPodCapabilitiesAddWatchModal() },
    { cat: "Storage", title: "PVCs by StorageClass & GiB", desc: "Cluster PVCs aggregated by StorageClass, Bound status & GiB", run: () => openPvcStorageclassReclaimWatchModal() },
    { cat: "Observability", title: "Prom Job Scrape Duration & Volume", desc: "Per-job avg scrape duration (ms) & total scraped samples", run: () => openPromTargetsScrapeIntervalAuditModal() },
    { cat: "Host", title: "Bare-Metal CPU Mode Breakdown", desc: "5m Linux user, system, iowait, irq, softirq, steal & idle %", run: () => openHostCpuSoftirqAndStealWatchModal() },
    { cat: "Compute", title: "Container terminationMessagePolicy", desc: "Per-namespace FallbackToLogsOnError vs File crash-log policy", run: () => openPodTerminationMessagePolicyAuditModal() },
    { cat: "Security", title: "Container procMount Hardening", desc: "Per-namespace Default masked vs Unmasked /proc mount detector", run: () => openPodProcMountAndMaskedPathsModal() },
    { cat: "Network", title: "Ingress Security Annotations", desc: "Per-namespace cert-manager issuer & Traefik middleware coverage", run: () => openIngressAnnotationsSecurityMatrixModal() },
    { cat: "Observability", title: "Prometheus TSDB Head & Compactions", desc: "Active head series, chunks, compactions & failure watchdog", run: () => openPromTsdbHeadSeriesAndChunksModal() },
    { cat: "Host", title: "Bare-Metal NIC Errors & Drops", desc: "5m physical Ethernet NIC RX/TX error & packet drop watchdog", run: () => openHostNetworkInterfaceErrorsAndDropsModal() },
    { cat: "Governance", title: "Loop 750 Landmark Seal", desc: "SHA-256 executive attestation sealing 880 OpenAPI / 690 MCP / 533-Hub", run: () => openSealLoop750Modal() },
    { cat: "Compute", title: "Container Cmd & Args Overrides", desc: "Per-namespace custom command, args & workingDir override map", run: () => openPodWorkingDirAndArgsAuditModal() },
    { cat: "Security", title: "Container Explicit UID 0 Watch", desc: "Per-namespace explicit runAsUser: 0 (root UID) watchdog", run: () => openPodRunasUserZeroWatchModal() },
    { cat: "Storage", title: "Longhorn Node Storage Pool", desc: "Longhorn storage capacity, used, reserved GiB & utilization %", run: () => openLonghornReplicaHealthRatioModal() },
    { cat: "Host", title: "Bare-Metal Filesystem Inodes", desc: "Mounted ext4/xfs filesystem inode utilization % pressure watch", run: () => openHostFilesystemInodePressureTopModal() },
    { cat: "Compute", title: "Container Requests Coverage", desc: "Per-namespace CPU+RAM explicit requests coverage ratio matrix", run: () => openPodResourceRequestsRatioMatrixModal() },
    { cat: "Security", title: "Pod hostAliases (/etc/hosts)", desc: "Per-namespace static /etc/hosts override & DNS drift watchdog", run: () => openPodHostAliasesAuditModal() },
    { cat: "Network", title: "Service Headless vs ClusterIP", desc: "Per-namespace clusterIP=None vs standard ClusterIP distribution", run: () => openServiceHeadlessVsClusteripMatrixModal() },
    { cat: "Observability", title: "Prom 15s Scrape Timeout Budget", desc: "Per-job max scrape duration % of 15s scrape timeout budget", run: () => openPromTargetsScrapeTimeoutPctModal() },
    { cat: "Host", title: "Bare-Metal AnonPages & Shmem", desc: "Kernel AnonPages, /dev/shm Shmem, PageTables & KernelStack GiB", run: () => openHostMemoryAnonAndShmemWatchModal() },
    { cat: "Governance", title: "700 Live MCP Tools Seal", desc: "SHA-256 executive attestation sealing 700 Live MCP / 890 OpenAPI / 543-Hub", run: () => openSeal700McpModal() },
    { cat: "Compute", title: "Container Registry Domains", desc: "Running container image inventory grouped by registry host domain", run: () => openPodImageRegistryDomainsModal() },
    { cat: "Security", title: "Pod Secret Mounts ReadOnly", desc: "Per-namespace secret volumeMounts readOnly: true hardening audit", run: () => openPodReadonlySecretMountsModal() },
    { cat: "Storage", title: "PVC Capacity Tier Histogram", desc: "Cluster PVC size distribution from <=1Gi up to >200Gi tiers", run: () => openPvcCapacityBucketsHistogramModal() },
    { cat: "Observability", title: "Prom Per-Job Scrape Errors", desc: "Per-job down Prometheus targets (up == 0) & fleet error rate %", run: () => openPromTargetsScrapeErrorsRateModal() },
    { cat: "Compute", title: "Liveness Thresholds & Timeouts", desc: "Per-namespace livenessProbe failureThreshold & timeoutSeconds", run: () => openPodStartupAndLivenessThresholdsModal() },
    { cat: "Security", title: "Pod hostPath Root Exposure", desc: "Sensitive host-root (/etc, /proc, /sys, sockets) hostPath watch", run: () => openPodHostpathRootExposureModal() },
    { cat: "Network", title: "Ingress Backend Port Types", desc: "Per-namespace named vs numeric backend ports & TLS secretName", run: () => openIngressBackendPortTypesModal() },
    { cat: "Observability", title: "Prom Scrape Staleness Watch", desc: "Per-job lag in seconds since last Prometheus sample ingestion", run: () => openPromTargetsScrapeStalenessWatchModal() },
    { cat: "Host", title: "Bare-Metal Disk Read/Write MB/s", desc: "5m whole-device NVMe/SATA/MD Read & Write throughput profiler", run: () => openHostDiskReadWriteThroughputMbsModal() },
    { cat: "Governance", title: "HISTORIC 900 OpenAPI / 710 MCP Seal", desc: "SHA-256 executive attestation sealing 900 OpenAPI / 710 MCP / 553-Hub", run: () => openSeal900Modal() },
    { cat: "Compute", title: "Pod Container Count Histogram", desc: "Per-namespace 1, 2 (sidecar), 3+ containers & initContainers map", run: () => openPodContainerCountHistogramModal() },
    { cat: "Security", title: "Pod fsGroup Policy Matrix", desc: "Per-namespace fsGroup & OnRootMismatch fast-mount adoption", run: () => openPodFsgroupPolicyMatrixModal() },
    { cat: "Storage", title: "PVC Labels & Annotations Hygiene", desc: "Per-namespace PVC app-ownership labeling & metadata audit", run: () => openPvcLabelsAndAnnotationsHygieneModal() },
    { cat: "Host", title: "Bare-Metal Load Avg / Core", desc: "1m/5m/15m Linux load averages normalized per logical CPU core", run: () => openHostCpuLoadAveragePerCoreModal() },
    { cat: "Compute", title: "Deployment Rolling Strategy", desc: "Per-namespace maxUnavailable=0 zero-downtime vs Recreate audit", run: () => openDeploymentMaxSurgeUnavailableAuditModal() },
    { cat: "Security", title: "Container Explicit runAsGroup", desc: "Per-namespace explicit non-root GID vs GID 0 vs unspecified", run: () => openPodRunasGroupAndFsgroupAuditModal() },
    { cat: "Network", title: "Endpoints HA Fan-Out Ratio", desc: "Per-namespace >=2 HA balanced vs single vs zero ready endpoints", run: () => openServiceEndpointsBalanceRatioModal() },
    { cat: "Observability", title: "Prom Kept Series Share by Job", desc: "Per-job post-relabel kept time-series % share cardinality", run: () => openPromTargetsScrapeSeriesPerJobModal() },
    { cat: "Host", title: "Bare-Metal TCP Estab & Opens", desc: "Kernel TCP CurrEstab, Active/Passive Opens/s & In/Out Segs/s", run: () => openHostNetworkTcpEstabAndListenWatchModal() },
    { cat: "Compute", title: "StatefulSet VCTs & Projected GiB", desc: "Per-namespace volumeClaimTemplates, GiB & podManagementPolicy", run: () => openStatefulsetVolumeClaimTemplatesModal() },
    { cat: "Security", title: "Pod Projected Volume Sources", desc: "Bound SA token, configMap, secret & downwardAPI projections", run: () => openPodProjectedVolumeSourcesModal() },
    { cat: "Network", title: "Ingress Host TLS SAN Coverage", desc: "Routed hostnames matched against explicit spec.tls[].hosts", run: () => openIngressHostTlsSanCoverageModal() },
    { cat: "Observability", title: "Prom Peak Target Samples Spike", desc: "Per-job max single-target scraped samples cardinality watch", run: () => openPromTargetsScrapeSampleLimitHeadroomModal() },
    { cat: "Host", title: "Bare-Metal Kernel Slab Memory", desc: "Slab total, SReclaimable & SUnreclaim GiB + reclaimable %", run: () => openHostMemorySlabReclaimableRatioModal() },
    { cat: "Compute", title: "DaemonSet UpdateStrategy Audit", desc: "Per-namespace RollingUpdate vs OnDelete & readiness matrix", run: () => openDaemonsetUpdateStrategyAuditModal() },
    { cat: "Security", title: "Pod Volume Source Types Audit", desc: "Cluster running pod volumes grouped by source type & share %", run: () => openPodVolumeTypesSecurityAuditModal() },
    { cat: "Network", title: "NetworkPolicy Selector Coverage", desc: "Blanket podSelector={} vs targeted selectors & Egress rules", run: () => openNetworkpolicyPodSelectorCoverageModal() },
    { cat: "Observability", title: "Prom Job Density & Latency", desc: "Per-job target count, avg samples/target & avg scrape ms", run: () => openPromTargetsByScrapeJobHealthModal() },
    { cat: "Host", title: "Bare-Metal UDP & ICMP Rates", desc: "5m Linux kernel UDP datagrams, UDP errors & ICMP packet rates", run: () => openHostNetworkUdpAndIcmpRateModal() },
    { cat: "Compute", title: "CronJob Suspend & Concurrency", desc: "Per-namespace CronJob active vs suspended & Forbid policy", run: () => openCronjobScheduleAndSuspendAuditModal() },
    { cat: "Security", title: "Unified Pod Kernel Isolation", desc: "Combined hostNet/PID/IPC + hostUsers=false isolation scorecard", run: () => openPodHostIpcPidNetSummaryModal() },
    { cat: "Storage", title: "PVC Unbound & Terminating", desc: "Watchdog for Pending/Lost PVCs & stuck deletion finalizers", run: () => openPvcUnboundAndTerminatingWatchModal() },
    { cat: "Observability", title: "Prom Series Churn Ratio %", desc: "Per-job scrape_series_added vs scraped samples churn ratio", run: () => openPromTargetsScrapeBodyAndMetaModal() },
    { cat: "Host", title: "Bare-Metal Entropy & Uptime", desc: "Kernel CSPRNG entropy pool bits & continuous boot uptime days", run: () => openHostCpuEntropyAndBootUptimeModal() },
    { cat: "Compute", title: "Pod imagePullSecrets Coverage", desc: "Per-namespace private registry imagePullSecrets adoption audit", run: () => openPodImagePullSecretsCoverageModal() },
    { cat: "Security", title: "Pod ConfigMap Mounts ReadOnly", desc: "Per-namespace configMap volumeMounts readOnly: true audit", run: () => openPodReadonlyConfigmapMountsModal() },
    { cat: "Network", title: "Service InternalTrafficPolicy", desc: "Per-namespace Local vs Cluster internalTrafficPolicy & DualStack", run: () => openServiceInternalTrafficPolicyModal() },
    { cat: "Observability", title: "Prom Rule Eval Failures Watch", desc: "Per-rule-group evaluation failures & missed iterations watchdog", run: () => openPromRuleEvalFailuresWatchModal() },
    { cat: "Host", title: "Bare-Metal ECC, Vmalloc & DirectMap", desc: "Kernel HardwareCorrupted ECC RAM, VmallocUsed & DirectMap GiB", run: () => openHostMemoryHugepagesAndVmallocWatchModal() },
    { cat: "Governance", title: "Loop 800 Landmark Seal", desc: "SHA-256 executive attestation sealing 930 OpenAPI / 740 MCP / 583-Hub", run: () => openSealLoop800Modal() },
    { cat: "Compute", title: "Top 25 Cumulative Restarts", desc: "Rank Running containers by total cumulative restartCount", run: () => openPodRestartCountTopModal() },
    { cat: "Security", title: "Host-Namespace Exemption List", desc: "Exact pods sharing hostNetwork, hostPID or hostIPC (sys vs app)", run: () => openPodHostPidIpcNetExemptionsModal() },
    { cat: "Storage", title: "Longhorn Actual vs Provisioned", desc: "Top 25 Longhorn volumes actual disk GiB vs provisioned capacity", run: () => openLonghornVolumeActualVsProvisionedModal() },
    { cat: "Host", title: "Bare-Metal Disk Queue & Merges", desc: "In-flight I/O queue depth & 5m merged Read/Write I/O rates", run: () => openHostDiskQueueDepthAndMergedIoModal() },
    { cat: "Compute", title: "Pod Priority & Preemption Audit", desc: "Per-namespace system-critical, custom & default priorityClasses", run: () => openPodPriorityAndPreemptionAuditModal() },
    { cat: "Security", title: "Pod Sysctls Allowlist Audit", desc: "Running pods kernel sysctls vs Kubernetes safe allowlist", run: () => openPodSysctlsAllowlistAuditModal() },
    { cat: "Network", title: "Ingress DefaultBackend Watch", desc: "Per-namespace spec.defaultBackend vs explicit routing rules", run: () => openIngressDefaultBackendWatchModal() },
    { cat: "Observability", title: "Prom Up Ratio by Namespace", desc: "Per-namespace Prometheus scrape target availability (up %)", run: () => openPromTargetsScrapeUpByNamespaceModal() },
    { cat: "Host", title: "Bare-Metal Kernel Softnet Ring", desc: "5m softnet processed/s, dropped/s & times_squeezed/s RX ring", run: () => openHostNetworkSoftnetProcessedAndSqueezedModal() },
    { cat: "Governance", title: "750 Live MCP Tools Seal", desc: "SHA-256 executive attestation sealing 750 Live MCP / 940 OpenAPI / 593-Hub", run: () => openSeal750McpModal() },
    { cat: "Compute", title: "Drain-Blocking Pods (>60s)", desc: "Exact Running pods with terminationGracePeriodSeconds > 60s", run: () => openPodTerminationGraceOver60sListModal() },
    { cat: "Security", title: "Seccomp Gap Pods List", desc: "Exact Running pods lacking RuntimeDefault/Localhost seccomp", run: () => openPodSeccompUnconfinedListModal() },
    { cat: "Storage", title: "Top 25 PVCs by Requested GiB", desc: "Largest cluster PersistentVolumeClaims with class & phase", run: () => openPvcStorageCapacityTopModal() },
    { cat: "Observability", title: "Down Prometheus Targets List", desc: "Exact Prometheus targets currently up == 0 across all jobs", run: () => openPromTargetsScrapeUpByJobDownListModal() },
    { cat: "Compute", title: "OOMKilled History Watchdog", desc: "Running containers lastState.terminated OOMKilled / Exit-137 scan", run: () => openPodOomkilledHistoryWatchModal() },
    { cat: "Security", title: "Effective runAsNonRoot Matrix", desc: "Pod + container override merged runAsNonRoot resolution per NS", run: () => openPodNonrootEffectiveMatrixModal() },
    { cat: "Network", title: "Service SessionAffinity & Timeouts", desc: "Per-namespace ClientIP sticky affinity vs stateless None services", run: () => openServiceSessionAffinityTimeoutAuditModal() },
    { cat: "Observability", title: "Prom TSDB WAL Durability", desc: "WAL corruptions, truncations, failed truncations & fsync count", run: () => openPromTsdbWalCorruptionsAndTruncationsModal() },
    { cat: "Host", title: "Bare-Metal Per-Core Kernel/IRQ", desc: "5m per-core system + irq + softirq % asymmetric IRQ detector", run: () => openHostCpuIrqAndStealTopCoresModal() },
    { cat: "Governance", title: "950 OpenAPI / 760 MCP / 603-Hub Seal", desc: "SHA-256 executive attestation sealing 950 OpenAPI 3.1 paths & 600+ Hub audits", run: () => openSeal950Modal() },
    { cat: "Compute", title: "Termination Log Fallback Coverage", desc: "Per-namespace Running containers terminationMessagePolicy FallbackToLogsOnError audit", run: () => openPodTerminationLogFallbackListModal() },
    { cat: "Security", title: "Effective SeccompProfile Matrix", desc: "Per-namespace container+pod effective RuntimeDefault/Localhost/Unconfined matrix", run: () => openPodSeccompExplicitAuditModal() },
    { cat: "Storage", title: "Bound PVC VolumeModes & RWX", desc: "Per-StorageClass Bound PVCs split by Filesystem vs Block mode & total GiB", run: () => openPvcBoundVolumeModesSummaryModal() },
    { cat: "Host", title: "Bare-Metal Conntrack Table Ratio", desc: "Linux kernel netfilter conntrack active entries, hard limit & utilization %", run: () => openHostNetworkConntrackRatioWatchModal() },
    { cat: "Compute", title: "Evicted & Failed Pods Watchdog", desc: "Cluster-wide inventory of Evicted/Failed pods with reason & message", run: () => openPodEvictedAndFailedWatchModal() },
    { cat: "Compute", title: "ImagePull & CrashLoop Watchdog", desc: "Containers stuck in ImagePullBackOff, ErrImagePull or CrashLoopBackOff", run: () => openPodImagePullBackoffWatchModal() },
    { cat: "Network", title: "NetworkPolicy Namespace Gaps", desc: "Active Running pod namespaces lacking Kubernetes NetworkPolicies", run: () => openNetworkpolicyNamespaceGapsListModal() },
    { cat: "Observability", title: "Alertmanager Silences Summary", desc: "Live active, pending & expired Alertmanager silences via Prometheus", run: () => openPromAlertmanagerSilencesSummaryModal() },
    { cat: "Host", title: "Bare-Metal Hardware Thermals (°C)", desc: "All node_hwmon_temp_celsius sensors ranked by peak °C & >=70°C watch", run: () => openHostCpuThermalAndThrottleWatchModal() },
    { cat: "Compute", title: "Paused & Stalled Rollouts Watch", desc: "Detect Deployments with spec.paused=true or stalled/unavailable replicas", run: () => openDeploymentPausedRolloutsWatchModal() },
    { cat: "Security", title: "PSS capabilities.drop=['ALL'] Audit", desc: "Per-namespace Running containers Linux capabilities.drop=['ALL'] compliance", run: () => openPodCapabilitiesDropAllAuditModal() },
    { cat: "Network", title: "LoadBalancer & NodePort Watch", desc: "External IP assignment readiness across LoadBalancer & NodePort Services", run: () => openServiceLoadbalancerIngressWatchModal() },
    { cat: "Observability", title: "Prometheus TSDB Compactions", desc: "TSDB compaction totals, failures & block maintenance durability ledger", run: () => openPromTsdbCompactionsSummaryModal() },
    { cat: "Host", title: "Bare-Metal Linux VM Page-Faults", desc: "5m major/minor page-fault rates & page-in/page-out thrashing watchdog", run: () => openHostMemoryPageFaultsRateWatchModal() },
    { cat: "Compute", title: "StatefulSet Ordering & Strategy", desc: "StatefulSet OrderedReady vs Parallel policy, updateStrategy & readiness", run: () => openStatefulsetOrderedVsParallelAuditModal() },
    { cat: "Security", title: "CIS 5.1.6 SA Token Automount Audit", desc: "Per-namespace explicit automountServiceAccountToken=false hardening", run: () => openPodAutomountTokenExplicitAuditModal() },
    { cat: "Network", title: "Ingress TLS Secret Presence", desc: "Audit spec.tls secretName coverage across all Kubernetes Ingresses", run: () => openIngressTlsSecretPresenceAuditModal() },
    { cat: "Observability", title: "Prom Rule Missed Iterations", desc: "Prometheus alerting/recording rule groups missed evaluation watchdog", run: () => openPromRuleGroupMissedIterationsModal() },
    { cat: "Host", title: "Bare-Metal Kernel PageTables & Slab", desc: "Linux kernel PageTables, KernelStack & SUnreclaim non-evictable RAM overhead", run: () => openHostMemoryKernelPagetablesOverheadModal() },
    { cat: "Compute", title: "CronJob ConcurrencyPolicy Audit", desc: "Forbid/Replace/Allow concurrencyPolicy & job history limits across CronJobs", run: () => openCronjobConcurrencyPolicyAuditModal() },
    { cat: "Compute", title: "ReadinessProbe Coverage Matrix", desc: "Per-namespace Running container readinessProbe coverage for zero-downtime rollouts", run: () => openPodReadinessProbeCoverageAuditModal() },
    { cat: "Storage", title: "PVC Access Modes Breakdown", desc: "Cluster PVC counts & requested GiB split by RWO / RWX / ROX / RWOP", run: () => openPvcAccessModesBreakdownAuditModal() },
    { cat: "Observability", title: "Prometheus Top 10 HTTP Handlers", desc: "Top 10 Prometheus HTTP API handlers ranked by cumulative request count", run: () => openPromHttpRequestsHandlerSummaryModal() },
    { cat: "Host", title: "Bare-Metal Physical NIC Throughput", desc: "5m Rx/Tx KB/s & combined Mbps across physical host NICs (eno1/eno2)", run: () => openHostNetworkPhysicalNicThroughputModal() },
    { cat: "Compute", title: "LivenessProbe Coverage Matrix", desc: "Per-namespace Running container livenessProbe self-healing coverage audit", run: () => openPodLivenessProbeCoverageAuditModal() },
    { cat: "Security", title: "Privileged Containers Inventory", desc: "Exact list of Running privileged=true containers (system vs app violations)", run: () => openPodPrivilegedContainersWatchModal() },
    { cat: "Network", title: "Service Zero-Ready Blackholes", desc: "Selector-backed Services with 0 ready Endpoints dropping traffic", run: () => openServiceEndpointPortMismatchWatchModal() },
    { cat: "Observability", title: "Prom TSDB Head Series & Chunks", desc: "Active head series, chunks/series ratio & head GC cardinality watchdog", run: () => openPromTsdbHeadSeriesGrowthWatchModal() },
    { cat: "Host", title: "Bare-Metal Context Switches & IRQs", desc: "5m Linux kernel context switches/s, hardware interrupts/s & forks/s", run: () => openHostCpuContextSwitchRateWatchModal() },
    { cat: "Governance", title: "Loop 850 Seal (980 API / 790 MCP)", desc: "SHA-256 executive attestation sealing Loop 850 & 633-Audit Hub", run: () => openSealLoop850Modal() },
    { cat: "Compute", title: "DaemonSet Tolerations & Coverage", desc: "Control-plane tolerations & desired vs ready node counts across DaemonSets", run: () => openDaemonsetTolerationsCoverageAuditModal() },
    { cat: "Security", title: "Pod hostPath Mounts Inventory", desc: "Exact Running pod hostPath mounts flagging sensitive host dirs & app scope", run: () => openPodHostpathMountPathsAuditModal() },
    { cat: "Storage", title: "Pending & Lost PVC Age Watch", desc: "Stuck Pending/Lost PersistentVolumeClaims ranked by age in hours", run: () => openPvcPendingClaimsAgeWatchModal() },
    { cat: "Host", title: "Bare-Metal TCP TIME_WAIT & Orphans", desc: "Linux kernel TCP TIME_WAIT, orphaned, in-use & allocated socket slab", run: () => openHostNetworkTcpTwAndOrphanWatchModal() },
    { cat: "Compute", title: "StartupProbe Adoption Matrix", desc: "Per-namespace startupProbe coverage & liveness-without-startup risk audit", run: () => openPodStartupProbeCoverageAuditModal() },
    { cat: "Security", title: "Writable RootFS Containers List", desc: "Exact Running containers with readOnlyRootFilesystem != true (app vs sys)", run: () => openPodReadonlyRootfsExplicitAuditModal() },
    { cat: "Network", title: "Headless Services (clusterIP=None)", desc: "Audit Headless Services for selectors & publishNotReadyAddresses", run: () => openServiceClusteripNoneAuditModal() },
    { cat: "Observability", title: "Alertmanager Delivery Ledger", desc: "Cumulative Alertmanager notifications sent & failed per integration", run: () => openPromAlertmanagerNotificationsTotalModal() },
    { cat: "Host", title: "Bare-Metal Weighted Disk I/O", desc: "Top-10 block devices 5m weighted I/O saturation queue-time watchdog", run: () => openHostDiskIoTimeWeightedWatchModal() },
    { cat: "Governance", title: "800 Live MCP Tools Seal", desc: "SHA-256 executive attestation sealing 800 Live MCP / 990 OpenAPI / 643-Hub", run: () => openSeal800McpModal() },
    { cat: "Compute", title: "Zero-Secret envFrom Sources", desc: "Per-namespace ConfigMap & Secret envFrom bulk injection counts", run: () => openPodContainerEnvfromSourcesAuditModal() },
    { cat: "Security", title: "hostNetwork=true Pods List", desc: "Exact Running pods using hostNetwork=true (system vs workload)", run: () => openPodHostnetworkExemptionsListModal() },
    { cat: "Storage", title: "PVC ReclaimPolicy Distribution", desc: "Join PVCs with StorageClasses to audit Retain vs Delete policies", run: () => openPvcReclaimPolicyDistributionModal() },
    { cat: "Host", title: "Bare-Metal CPU IOWait & Modes", desc: "5m Linux CPU mode breakdown (User / System / IOWait / Idle %)", run: () => openHostCpuIowaitRatioWatchModal() },
    { cat: "Compute", title: "Deployment minReadySeconds Audit", desc: "Rollout soak-time minReadySeconds & progressDeadlineSeconds hygiene", run: () => openDeploymentMinReadySecondsAuditModal() },
    { cat: "Security", title: "Pod fsGroup & SupplementalGroups", desc: "Per-namespace fsGroup, OnRootMismatch & supplementalGroups posture", run: () => openPodSupplementalGroupsAuditModal() },
    { cat: "Network", title: "Ingress pathType Distribution", desc: "Distribution of Ingress HTTP rule pathType (Prefix/Exact/ImplSpecific)", run: () => openIngressPathTypeDistributionModal() },
    { cat: "Observability", title: "Prometheus Scrape p95 Latency", desc: "Fleet-wide scrape_duration_seconds p95, max & avg milliseconds SLA", run: () => openPromScrapeDurationP95WatchModal() },
    { cat: "Host", title: "Bare-Metal MemAvailable Headroom", desc: "Linux MemAvailable vs MemTotal & reclaimable page-cache RAM GiB", run: () => openHostMemoryAvailableRatioWatchModal() },
    { cat: "Governance", title: "GRAND 1,000 OpenAPI / 810 MCP Seal", desc: "SHA-256 executive attestation sealing 1,000 OpenAPI 3.1 paths & 653-Hub", run: () => openSeal1000Modal() },
    { cat: "Compute", title: "Pod QoS Class Breakdown", desc: "Per-namespace Guaranteed, Burstable & BestEffort OOM eviction protection", run: () => openPodQosClassBreakdownAuditModal() },
    { cat: "Compute", title: "InitContainer Images & Limits", desc: "Audit Running pod initContainers for :latest tag risk & resource limits", run: () => openPodInitContainerImagesAuditModal() },
    { cat: "Storage", title: "Mounted vs Unmounted PVCs", desc: "Cross-join cluster PVCs against Pod mounts to catch orphaned claims", run: () => openPvcMountedVsUnmountedAuditModal() },
    { cat: "Observability", title: "Prom TSDB Head Chunks Churn", desc: "Active head chunks, created/removed totals & chunks-per-series ratio", run: () => openPromTsdbHeadChunksRatioModal() },
    { cat: "Compute", title: "Volume subPath Reload Audit", desc: "Running containers using volumeMounts subPath (ConfigMap reload caveats)", run: () => openPodVolumeSubpathUsageAuditModal() },
    { cat: "Security", title: "Immutable @sha256: Digest Audit", desc: "Per-namespace digest-pinned vs mutable :tag container images matrix", run: () => openPodImageDigestVsTagAuditModal() },
    { cat: "Network", title: "NetworkPolicy Egress Rules", desc: "Per-namespace NetworkPolicies enforcing Egress vs Ingress-only rules", run: () => openNetworkpolicyEgressRulesAuditModal() },
    { cat: "Observability", title: "Prom SD Discovered Targets", desc: "Prometheus Service Discovery discovered targets per scrape config pool", run: () => openPromSdDiscoveredTargetsByConfigModal() },
    { cat: "Host", title: "Bare-Metal Open FDs & Entropy", desc: "Linux kernel allocated file-descriptors & cryptographic entropy pool bits", run: () => openHostFilefdHeadroomWatchModal() },
    { cat: "Compute", title: "Container Lifecycle Hooks List", desc: "Running containers defining preStop/postStart graceful-drain hooks", run: () => openPodContainerLifecycleHooksListModal() },
    { cat: "Security", title: "Missing runAsNonRoot Punch-List", desc: "Exact Running containers lacking effective runAsNonRoot=true (app vs sys)", run: () => openPodRunasNonrootExplicitListModal() },
    { cat: "Storage", title: "StorageClass Single-Default Audit", desc: "Default StorageClass hygiene, provisioner, binding mode & expansion", run: () => openPvcStorageclassDefaultAuditModal() },
    { cat: "Observability", title: "PromQL Engine Concurrency", desc: "Active concurrent PromQL queries vs max budget & samples evaluated", run: () => openPromEngineQueriesConcurrencyModal() },
    { cat: "Host", title: "Bare-Metal L2 ARP Table Watch", desc: "Linux kernel L2 ARP/neighbor table entries per interface (cni0/eno1)", run: () => openHostNetworkArpAndNeighWatchModal() },
    { cat: "Compute", title: "Container Env Sources Audit", desc: "Zero-secret Downward API, ConfigMap, Secret & literal env breakdown", run: () => openPodEnvValuefromFieldrefAuditModal() },
    { cat: "Security", title: "Missing allowPrivEscalation List", desc: "Exact Running containers lacking allowPrivilegeEscalation=false", run: () => openPodAllowPrivEscalationListModal() },
    { cat: "Network", title: "ExternalName Services Guard", desc: "SSRF ExternalName DNS redirect guardrail & Service type distribution", run: () => openServiceExternalNameAuditModal() },
    { cat: "Observability", title: "PromQL Engine Slice Ledger", desc: "PromQL inner_eval/prepare/queue/sort counts & query-log status", run: () => openPromEngineQueryLogStatusModal() },
    { cat: "Host", title: "Bare-Metal Block Read/Write IOPS", desc: "Top block devices 5m Read & Write completed IOPS (md3/nvme0n1)", run: () => openHostDiskReadsWritesCompletedWatchModal() },
    { cat: "Compute", title: "imagePullPolicy=Always List", desc: "Exact Running containers pulling on every restart (rate-limit risk)", run: () => openPodContainerImagepullAlwaysListModal() },
    { cat: "Security", title: "RAM emptyDir (tmpfs) Watchdog", desc: "Running pods mounting RAM-backed emptyDir & missing sizeLimit guard", run: () => openPodEmptyDirMemoryMediumWatchModal() },
    { cat: "Network", title: "Ingress Duplicate Host+Path Guard", desc: "Cross-namespace Ingress host+path routing collision detector", run: () => openIngressDuplicateHostsWatchModal() },
    { cat: "Observability", title: "Prom TSDB Blocks & Retention", desc: "On-disk TSDB blocks loaded & effective historical retention span (days)", run: () => openPromTsdbBlocksLoadedSummaryModal() },
    { cat: "Host", title: "Bare-Metal Load vs Logical Cores", desc: "Linux 1m/5m/15m load averages normalized by logical CPU core count", run: () => openHostCpuLoadVsCoresWatchModal() },
    { cat: "Compute", title: "Short-Grace (<10s) Pods List", desc: "Running pods with terminationGracePeriodSeconds < 10s (abrupt kill risk)", run: () => openPodTerminationGraceZeroListModal() },
    { cat: "Security", title: "Explicit Non-Root runAsGroup", desc: "Per-namespace Running containers explicit non-root GID vs GID 0 audit", run: () => openPodRunasGroupExplicitListModal() },
    { cat: "Storage", title: "PVCs Missing StorageClass", desc: "Detect PVCs lacking explicit storageClassName (static/legacy bindings)", run: () => openPvcBoundWithoutStorageclassWatchModal() },
    { cat: "Observability", title: "Prom TSDB Symbol-Table Watch", desc: "TSDB symbol-table KiB memory size & head series created/removed churn", run: () => openPromTsdbSymbolTableWatchModal() },
    { cat: "Host", title: "Bare-Metal ICMP Errors & Rates", desc: "5m Linux kernel ICMP InErrors, InMsgs & OutMsgs packet rate watchdog", run: () => openHostNetworkIcmpErrorsRateWatchModal() },
    { cat: "Host", title: "Bare-Metal Kernel, Conntrack & PSI", desc: "Conntrack saturation, FD usage & CPU/IO PSI pressure", run: () => openHostKernelModal() },
    { cat: "Host", title: "Bare-Metal NTP Clock Sync", desc: "Chrony/NTP sync status, offset ms, and host uptime days", run: () => openHostTimeSyncModal() },
    { cat: "Host", title: "Bare-Metal Systemd Health & Load", desc: "Failed systemd units detector & per-core 1m/5m/15m load", run: () => openHostSystemdModal() },
    { cat: "Host", title: "Bare-Metal Kernel Entropy & Forks", desc: "Entropy bits, context switches/s, fork rate/s & blocked procs", run: () => openHostKernelActivityModal() },
    { cat: "Host", title: "Bare-Metal Thermals & FD Headroom", desc: "Hardware hwmon temperatures (C) & kernel file-descriptor %", run: () => openHostThermalsFdsModal() },
    { cat: "Governance", title: "Cluster Namespace Lifecycle & PSS Health", desc: "Detect Terminating hangs, empty namespaces & PSS enforce labels", run: () => openNamespacesHealthModal() },
    { cat: "Governance", title: "Namespace Resource Density Matrix", desc: "Per-namespace pod density, CPU & RAM footprint", run: () => openClusterDensityModal() },
    { cat: "Governance", title: "ResourceQuota Headroom Simulator", desc: "Remaining medium-pod scheduling headroom per quota namespace", run: () => openQuotaHeadroomModal() },
    { cat: "Governance", title: "ResourceQuota Saturation Watchdog", desc: "Used/hard % across all ResourceQuota dimensions (>=80% hot)", run: () => openQuotasSaturationModal() },
    { cat: "Governance", title: "Namespace LimitRange Guardrails", desc: "Default CPU/RAM LimitRange coverage across workload namespaces", run: () => openLimitRangesAuditModal() },
    { cat: "Governance", title: "Quota + LimitRange Matrix", desc: "Combined per-namespace ResourceQuota & LimitRange guardrail coverage", run: () => openNamespaceQuotasLimitrangesModal() },
    { cat: "Governance", title: "ConfigMap Usage & Orphan Detector", desc: "Detect unmounted/unused ConfigMaps across namespaces", run: () => openConfigMapUsageModal() },
    { cat: "Governance", title: "ISO 27001 Asset Register CMDB", desc: "SHA-256 tamper-evident cluster asset inventory export", run: () => openInventoryExportModal() },
    { cat: "Governance", title: "Platform Capabilities Directory", desc: "Full catalog of OpenAPI domains & live MCP capabilities", run: () => openCapabilitiesDirModal() },
    { cat: "Governance", title: "Audit Ledger Velocity (24h/7d/30d)", desc: "Append-only SQLite audit velocity, denials & top actions", run: () => openAuditVelocityModal() },
    { cat: "Governance", title: "Cluster Events Timeline", desc: "Chronological Normal & Warning cluster event stream", run: () => openEventsTimelineModal() },
  ];
  const PIN_KEY = "swirl_console_pinned_audits_v1";
  const RECENT_KEY = "swirl_console_recent_audits_v1";
  let pinnedSet = new Set();
  let recentList = [];
  try {
    const saved = JSON.parse(localStorage.getItem(PIN_KEY) || "[]");
    if (Array.isArray(saved)) pinnedSet = new Set(saved.map(String));
    const savedRec = JSON.parse(localStorage.getItem(RECENT_KEY) || "[]");
    if (Array.isArray(savedRec)) recentList = savedRec.map(String).slice(0, 15);
  } catch (_e) {}
  const savePins = () => {
    try { localStorage.setItem(PIN_KEY, JSON.stringify(Array.from(pinnedSet))); } catch (_e) {}
  };
  const recordRecent = (title) => {
    recentList = [title, ...recentList.filter((x) => x !== title)].slice(0, 15);
    try { localStorage.setItem(RECENT_KEY, JSON.stringify(recentList)); } catch (_e) {}
  };
  const cats = ["All", "Pinned", "Recent", ...Array.from(new Set(catalog.map((c) => c.cat)))];
  let activeCat = initialCat || "All";
  let query = "";
  const sweepBanner = el("div", { style: "margin-bottom:10px" });
  const runSweep = async () => {
    sweepBanner.textContent = "";
    sweepBanner.appendChild(el("div", { class: "callout info", text: "Running parallel 6-pillar live executive sweep across Pulse, Scorecard, Prom Jobs, ExternalSecrets, PVCs & Host Thermals…" }));
    const t0 = Date.now();
    try {
      const [pulse, sc, jobs, es, pvc, therm] = await Promise.all([
        apiGet("/v1/live/executive/pulse"),
        apiGet("/v1/live/platform/domains-scorecard"),
        apiGet("/v1/live/prometheus/jobs-up"),
        apiGet("/v1/live/vault/es-freshness"),
        apiGet("/v1/live/storage/pvc-health"),
        apiGet("/v1/live/host/thermals-fds"),
      ]);
      const ms = Date.now() - t0;
      const scSm = sc.summary || {};
      const jbSm = jobs.summary || {};
      const esSm = es.summary || {};
      const pvSm = pvc.summary || {};
      const thSm = therm.summary || {};
      const allGreen = pulse.status === "green" && jbSm.allUp !== false && esSm.failedCount === 0 && pvSm.allBound !== false;
      sweepBanner.textContent = "";
      sweepBanner.appendChild(el("div", { class: `callout ${allGreen ? "ok" : "warn"}`, style: "display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between" },
        el("strong", { text: `6-Pillar Sweep (${ms}ms): ${allGreen ? "ALL GREEN" : "ATTENTION"}` }),
        el("span", { class: "mono", style: "font-size:11px", text: `Grade ${scSm.grade || "A+"} (${scSm.overallScore ?? 0}/100) · Prom ${jbSm.targetsUpTotal || 0} up/${jbSm.targetsDownTotal || 0} down · ES ${esSm.syncedCount || 0}/${esSm.externalSecretsTotal || 0} · PVCs ${pvSm.boundCount || 0}/${pvSm.pvcsTotal || 0} · Host ${thSm.peakTempCelsius ?? "—"}°C` }),
      ));
    } catch (e) {
      sweepBanner.textContent = "";
      sweepBanner.appendChild(renderActionableError(e));
    }
  };
  const runDomainSweep = async (kind) => {
    sweepBanner.textContent = "";
    sweepBanner.appendChild(el("div", { class: "callout info", text: `Running parallel live ${kind} sweep…` }));
    const t0 = Date.now();
    try {
      let ok = true;
      let summaryTxt = "";
      if (kind === "Security") {
        const [pss, npd, hpv, env] = await Promise.all([
          apiGet("/v1/live/security/pod-capabilities-summary"),
          apiGet("/v1/live/security/networkpolicy-coverage-detail"),
          apiGet("/v1/live/security/hostpath-volumes"),
          apiGet("/v1/live/workloads/env-complexity"),
        ]);
        const leaks = ((env.summary || {}).suspiciousLiteralSecrets || 0);
        const appHp = ((hpv.summary || {}).appNamespaceHostPathCount || 0);
        ok = leaks === 0 && appHp === 0 && ((npd.summary || {}).defaultDenyIngressPct || 0) >= 100;
        summaryTxt = `5/5 PSS ${(pss.summary || {}).full5HardenedPct ?? 0}% · Default-Deny In ${(npd.summary || {}).defaultDenyIngressPct ?? 0}% · App HostPath ${appHp} · Env Leaks ${leaks}`;
      } else if (kind === "Storage") {
        const [pvc, util, orph, bkv] = await Promise.all([
          apiGet("/v1/live/storage/pvc-health"),
          apiGet("/v1/live/storage/pvc-utilization"),
          apiGet("/v1/live/storage/pvc-orphan-claims"),
          apiGet("/v1/live/storage/longhorn-jobs-health"),
        ]);
        ok = (pvc.summary || {}).allBound !== false && ((util.summary || {}).over85PctCount || 0) === 0 && ((orph.summary || {}).unmountedOrphanCount || 0) === 0 && (bkv.summary || {}).healthy !== false;
        summaryTxt = `PVCs ${(pvc.summary || {}).boundCount || 0}/${(pvc.summary || {}).pvcsTotal || 0} Bound · Peak ${(util.summary || {}).peakUsedPct ?? 0}% · Orphans ${(orph.summary || {}).unmountedOrphanCount || 0} · Backups ${(bkv.summary || {}).totalStoredGiB ?? 0} GiB`;
      } else if (kind === "Network") {
        const [iba, its, eph, dns] = await Promise.all([
          apiGet("/v1/live/network/ingress-backends-audit"),
          apiGet("/v1/live/network/ingress-tls-secrets"),
          apiGet("/v1/live/network/endpoints-health"),
          apiGet("/v1/live/network/coredns-health"),
        ]);
        ok = ((iba.summary || {}).brokenRoutesCount || 0) === 0 && ((its.summary || {}).missingTlsCount || 0) === 0 && ((eph.summary || {}).notReadyAddressesTotal || 0) === 0;
        summaryTxt = `Routes ${(iba.summary || {}).routeHealthPct ?? 100}% · TLS ${(its.summary || {}).tlsCoveredPct ?? 100}% · Ready IPs ${(eph.summary || {}).readyAddressesTotal || 0} (0 notReady) · CoreDNS ${(dns.summary || {}).qps5m ?? 0} QPS`;
      } else if (kind === "FinOps") {
        const [ncs, pmh, pch, ctt] = await Promise.all([
          apiGet("/v1/live/finops/namespace-cost-split"),
          apiGet("/v1/live/finops/pod-memory-headroom"),
          apiGet("/v1/live/finops/pod-cpu-headroom"),
          apiGet("/v1/live/finops/cpu-throttling-top"),
        ]);
        ok = ((ctt.summary || {}).severeOver25PctCount || 0) < 10;
        summaryTxt = `Live ${(ncs.summary || {}).totalCpuCores ?? 0}c / ${(ncs.summary || {}).totalMemGiB ?? 0} GiB · Reclaimable ${(pch.summary || {}).totalReclaimableCores ?? 0}c & ${(pmh.summary || {}).totalReclaimableGiB ?? 0} GiB · Severe Throttle ${(ctt.summary || {}).severeOver25PctCount || 0}`;
      } else if (kind === "Obs") {
        const [th, sla, wal, ar] = await Promise.all([
          apiGet("/v1/live/observability/prom-targets-health-summary"),
          apiGet("/v1/live/observability/prom-targets-down-history"),
          apiGet("/v1/live/observability/prom-wal-size"),
          apiGet("/v1/live/observability/prom-alert-rules-summary"),
        ]);
        ok = (th.summary || {}).healthy !== false && (wal.summary || {}).healthy !== false && ((ar.summary || {}).unhealthyRulesCount || 0) === 0;
        summaryTxt = `Targets ${(th.summary || {}).targetsUpTotal || 0} UP/${(th.summary || {}).targetsDownTotal || 0} down · 24h SLA ${(sla.summary || {}).fleetAvg24hPct ?? 100}% · TSDB ${(wal.summary || {}).blocksGiB ?? 0} GiB (${(wal.summary || {}).retentionSpanDays ?? 0}d) · Rules ${(ar.summary || {}).alertingRulesTotal || 0}A/${(ar.summary || {}).recordingRulesTotal || 0}R`;
      } else if (kind === "GitOps") {
        const [gov, syn, glh, ciq] = await Promise.all([
          apiGet("/v1/live/argocd/governance"),
          apiGet("/v1/live/argocd/sync-policies"),
          apiGet("/v1/live/gitlab/hygiene"),
          apiGet("/v1/live/gitlab/ci-queue"),
        ]);
        const pubLeaks = (glh.summary || {}).publicExposureCount ?? (glh.summary || {}).publicRepoLeaks ?? 0;
        const outOfSync = (syn.summary || {}).outOfSyncCount || 0;
        ok = pubLeaks === 0 && outOfSync === 0 && ((gov.summary || {}).avgGovernanceScore || 0) >= 90;
        summaryTxt = `Argo Gov ${(gov.summary || {}).avgGovernanceScore ?? 0}/100 · Synced ${(syn.summary || {}).syncedCount || 0}/${(syn.summary || {}).appsTotal || 0} · Public Leaks ${pubLeaks} · CI Running ${(ciq.summary || {}).runningCount || 0}`;
      } else {
        const [cpu, psi, mem, nic] = await Promise.all([
          apiGet("/v1/live/host/cpu-load-balance"),
          apiGet("/v1/live/host/kernel-pressure"),
          apiGet("/v1/live/host/memory-allocator"),
          apiGet("/v1/live/host/network-errors"),
        ]);
        ok = (cpu.summary || {}).healthy !== false && (psi.summary || {}).healthy !== false && (mem.summary || {}).healthy !== false && (nic.summary || {}).healthy !== false;
        summaryTxt = `CPU Avg ${(cpu.summary || {}).avgBusyPct ?? 0}% (skew ${(cpu.summary || {}).coreSkewPct ?? 0}%) · PSI IO ${(psi.summary || {}).ioFullPct ?? 0}% · Slab ${(mem.summary || {}).slabTotalGiB ?? 0} GiB · NIC Errs ${(nic.summary || {}).totalErrors24h ?? 0}`;
      }
      const ms = Date.now() - t0;
      const lineOut = `${kind} Sweep (${ms}ms): ${ok ? "ALL GREEN" : "REVIEW"} — ${summaryTxt}`;
      sweepBanner.textContent = "";
      sweepBanner.appendChild(el("div", { class: `callout ${ok ? "ok" : "warn"}`, style: "display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between" },
        el("strong", { text: `${kind} Sweep (${ms}ms): ${ok ? "ALL GREEN" : "REVIEW"}` }),
        el("span", { class: "mono", style: "font-size:11px;flex:1", text: summaryTxt }),
        el("button", {
          type: "button",
          class: "btn btn-sm",
          style: "padding:1px 6px;font-size:10px",
          text: "Copy",
          onclick: async () => {
            try {
              if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(lineOut);
                toast(`${kind} sweep summary copied`, "ok");
              }
            } catch (_err) {}
          },
        }),
      ));
    } catch (e) {
      sweepBanner.textContent = "";
      sweepBanner.appendChild(renderActionableError(e));
    }
  };
  const runAll7Sweep = async () => {
    sweepBanner.textContent = "";
    sweepBanner.appendChild(el("div", { class: "callout info", text: "Running consolidated All-7 Domain Executive Sweep in parallel…" }));
    const t0 = Date.now();
    try {
      const [sec, sto, net, fin, obs, git, hst] = await Promise.all([
        apiGet("/v1/live/security/pod-host-pid-ipc-net-summary"),
        apiGet("/v1/live/storage/pvc-resize-conditions"),
        apiGet("/v1/live/network/ingress-tls-hosts-matrix"),
        apiGet("/v1/live/finops/namespace-memory-limits-slack"),
        apiGet("/v1/live/observability/prom-targets-by-job-health"),
        apiGet("/v1/live/argocd/governance"),
        apiGet("/v1/live/host/memory-swap-and-zram"),
      ]);
      const items = [
        ["Security", Boolean((sec.summary || {}).zeroAppLeaks), `${(sec.summary || {}).appNamespaceLeaks ?? 0} app host leaks`],
        ["Storage", Boolean((sto.summary || {}).allSizesConverged), `${(sto.summary || {}).pvcsTotal ?? 0} PVCs converged`],
        ["Network", ((net.summary || {}).plaintextUncoveredCount || 0) === 0, `${(net.summary || {}).tlsHostCoveragePct ?? 0}% TLS`],
        ["FinOps", ((fin.summary || {}).totalHeadroomGiB || 0) > 0, `${(fin.summary || {}).totalHeadroomGiB ?? 0} GiB mem headroom`],
        ["Obs", ((obs.summary || {}).targetsDown || 0) === 0, `${(obs.summary || {}).targetsUp ?? 0} UP / ${(obs.summary || {}).targetsDown ?? 0} dn`],
        ["GitOps", ((git.summary || {}).avgGovernanceScore || 0) >= 90, `Gov ${(git.summary || {}).avgGovernanceScore ?? 0}/100`],
        ["Host", Boolean((hst.summary || {}).healthy), `${(hst.summary || {}).memFreePct ?? 0}% RAM free`],
      ];
      const passCnt = items.filter((x) => x[1]).length;
      const ms = Date.now() - t0;
      const mdLines = [`### Swirl Cloud All-7 Domain Executive Sweep (${passCnt}/7 GREEN · ${ms}ms)`, ...items.map(([k, ok, txt]) => `- **${k}**: ${ok ? "GREEN" : "REVIEW"} — ${txt}`)].join("\n");
      sweepBanner.textContent = "";
      sweepBanner.appendChild(el("div", { class: `callout ${passCnt === 7 ? "ok" : "warn"}`, style: "display:flex;flex-wrap:wrap;gap:6px;align-items:center;justify-content:space-between" },
        el("strong", { text: `All-7 Executive (${passCnt}/7 · ${ms}ms):` }),
        ...items.map(([k, ok, txt]) => el("span", { class: `pill ${ok ? "pill-ok" : "pill-warn"}`, style: "font-size:10.5px", text: `${k}: ${txt}` })),
        el("button", {
          type: "button",
          class: "btn btn-sm",
          style: "padding:1px 6px;font-size:10px",
          text: "Copy MD",
          onclick: async () => {
            try {
              if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(mdLines);
                toast("All-7 executive sweep Markdown copied", "ok");
              }
            } catch (_err) {}
          },
        }),
      ));
    } catch (e) {
      sweepBanner.textContent = "";
      sweepBanner.appendChild(renderActionableError(e));
    }
  };
  const topRow = el("div", { style: "display:flex;gap:6px;align-items:center;flex-wrap:wrap" });
  const searchInp = el("input", { class: "input", type: "search", style: "flex:1;min-width:220px", placeholder: `Search ${catalog.length} live enterprise diagnostics (e.g. DNS, PDB, CPU, TLS, Longhorn, Prom, Vault)…` });
  topRow.appendChild(searchInp);
  topRow.appendChild(el("button", { class: "btn btn-sm btn-primary", type: "button", text: "All-7 Sweep", onclick: () => runAll7Sweep() }));
  topRow.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "6-Pillar", onclick: () => runSweep() }));
  topRow.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Security", onclick: () => runDomainSweep("Security") }));
  topRow.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Storage", onclick: () => runDomainSweep("Storage") }));
  topRow.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Network", onclick: () => runDomainSweep("Network") }));
  topRow.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "FinOps", onclick: () => runDomainSweep("FinOps") }));
  topRow.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Obs", onclick: () => runDomainSweep("Obs") }));
  topRow.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "GitOps", onclick: () => runDomainSweep("GitOps") }));
  topRow.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Host", onclick: () => runDomainSweep("Host") }));
  const chipBar = el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin:10px 0 8px" });
  const statusLine = el("div", { class: "mono", style: "font-size:11px;color:var(--muted);margin-bottom:8px;display:flex;justify-content:space-between;align-items:center" });
  const listSlot = el("div", { class: "hub-grid" });
  let lastFiltered = [];
  const renderList = () => {
    const q = query.trim().toLowerCase();
    let filtered = catalog.filter((item) => {
      if (activeCat === "Pinned" && !pinnedSet.has(item.title)) return false;
      if (activeCat === "Recent" && !recentList.includes(item.title)) return false;
      if (activeCat !== "All" && activeCat !== "Pinned" && activeCat !== "Recent" && item.cat !== activeCat) return false;
      return !q || `${item.cat} ${item.title} ${item.desc}`.toLowerCase().includes(q);
    });
    if (activeCat === "Recent") {
      filtered = filtered.sort((a, b) => recentList.indexOf(a.title) - recentList.indexOf(b.title));
    }
    lastFiltered = filtered;
    statusLine.textContent = "";
    statusLine.appendChild(el("span", { text: `Showing ${filtered.length} of ${catalog.length} live diagnostics${q ? ` matching "${query.trim()}"` : ""}` }));
    const rightCtrl = el("span", { style: "display:flex;gap:8px;align-items:center" });
    if (activeCat === "Recent" && recentList.length) {
      rightCtrl.appendChild(el("button", {
        type: "button",
        class: "btn btn-sm",
        style: "padding:1px 6px;font-size:10px",
        text: "Clear Recent",
        onclick: () => {
          recentList = [];
          try { localStorage.removeItem(RECENT_KEY); } catch (_e) {}
          renderChips();
          renderList();
        },
      }));
    } else if (activeCat === "Pinned" && pinnedSet.size) {
      rightCtrl.appendChild(el("button", {
        type: "button",
        class: "btn btn-sm",
        style: "padding:1px 6px;font-size:10px",
        text: "Clear Pins",
        onclick: () => {
          pinnedSet.clear();
          savePins();
          renderChips();
          renderList();
        },
      }));
    } else if (filtered.length) {
      rightCtrl.appendChild(el("span", { text: "Enter: launch · Esc: clear" }));
    }
    statusLine.appendChild(rightCtrl);
    listSlot.textContent = "";
    if (!filtered.length) {
      const emptyMsg = activeCat === "Pinned"
        ? "No pinned diagnostics yet — click the star icon on any audit card to bookmark it."
        : (activeCat === "Recent" ? "No recently opened diagnostics yet — launch any audit and it will appear here." : "No diagnostics match that filter.");
      listSlot.appendChild(el("div", { class: "callout info", text: emptyMsg }));
      return;
    }
    filtered.forEach((item) => {
      const isPinned = pinnedSet.has(item.title);
      const pinBtn = el("button", {
        type: "button",
        class: "btn btn-sm",
        title: isPinned ? "Unpin favorite" : "Pin to favorites",
        style: "padding:1px 6px;font-size:11px;line-height:1.2",
        text: isPinned ? "★" : "☆",
        onclick: (ev) => {
          ev.stopPropagation();
          if (pinnedSet.has(item.title)) pinnedSet.delete(item.title);
          else pinnedSet.add(item.title);
          savePins();
          renderChips();
          renderList();
        },
      });
      listSlot.appendChild(el("div", {
        role: "button",
        tabindex: "0",
        class: "card",
        onclick: () => { recordRecent(item.title); closeModal(); item.run(); },
        onkeydown: (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); recordRecent(item.title); closeModal(); item.run(); } },
      },
        el("div", { style: "display:flex;justify-content:space-between;align-items:center;gap:6px" },
          el("strong", { style: "font-size:12px;flex:1", text: item.title }),
          el("span", { class: "pill pill-info", style: "font-size:10px", text: item.cat }),
          pinBtn,
        ),
        el("div", { class: "card-sub", style: "font-size:11px;margin:0", text: item.desc }),
      ));
    });
  };
  const renderChips = () => {
    chipBar.textContent = "";
    cats.forEach((c, idx) => {
      const cnt = c === "All" ? catalog.length : (c === "Pinned" ? pinnedSet.size : (c === "Recent" ? recentList.length : catalog.filter((x) => x.cat === c).length));
      const label = c === "Pinned" ? `★ Pinned (${cnt})` : (c === "Recent" ? `⏱ Recent (${cnt})` : `${c} (${cnt})`);
      chipBar.appendChild(el("button", {
        type: "button",
        class: `btn btn-sm ${activeCat === c ? "btn-primary" : ""}`,
        text: label,
        title: idx < 9 ? `Quick jump: press ${idx + 1}` : c,
        onclick: () => { activeCat = c; renderChips(); renderList(); },
      }));
    });
  };
  searchInp.addEventListener("input", () => { query = searchInp.value; renderList(); });
  searchInp.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && searchInp.value) {
      ev.preventDefault();
      ev.stopPropagation();
      searchInp.value = "";
      query = "";
      renderList();
      return;
    }
    if (ev.key === "ArrowDown") {
      const firstCard = listSlot.querySelector('[role="button"]');
      if (firstCard) {
        ev.preventDefault();
        firstCard.focus();
      }
      return;
    }
    if (ev.key === "Enter" && lastFiltered.length) {
      ev.preventDefault();
      recordRecent(lastFiltered[0].title);
      closeModal();
      lastFiltered[0].run();
    }
  });
  const wrap = el("div", {}, sweepBanner, topRow, chipBar, statusLine, listSlot);
  if (typeof window !== "undefined") {
    window._swirlHubSelectCatByIndex = (idx) => {
      if (!wrap.isConnected || idx < 0 || idx >= cats.length) return false;
      activeCat = cats[idx];
      renderChips();
      renderList();
      return true;
    };
    window._swirlHubFocusSearch = () => {
      if (!wrap.isConnected) return false;
      searchInp.focus();
      searchInp.select();
      return true;
    };
  }
  renderChips();
  renderList();
  openModal(`Enterprise SRE Diagnostics Hub (${catalog.length} Live Audits · Shift+D)`, wrap, [
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "⌨ Keys",
      title: "Keyboard Shortcuts Cheat Sheet (Shift+K)",
      onclick: () => openKeyboardShortcutsModal(),
    }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Export Catalog CSV",
      onclick: () => {
        downloadCsv("swirl-diagnostics-hub-catalog.csv", ["Category", "Title", "Description"], catalog.map((c) => [c.cat, c.title, c.desc]));
        toast(`Exported ${catalog.length} Diagnostics Hub entries to CSV`, "ok");
      },
    }),
    el("button", { class: "btn btn-sm btn-primary", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  setTimeout(() => searchInp.focus(), 20);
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
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ], stopAuto);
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
            cellMono(ek.name, true),
            cellMono(ek.source),
          ]))),
        ) : null,
      ));
    }
    if (d.volumes && d.volumes.length) {
      holder.appendChild(buildTable(["Volume Name", "Source / Type"], d.volumes.map((v) => [
        cellMono(v.name, true),
        cellMono(v.type),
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
      cellMono(k, true),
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
        cellMono(r.ingress, true),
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
              cellMono(h.header, true),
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
      cellMono(p.name, true),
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
        cellMono(r.kind),
        r.namespace || "cluster",
        cellMono(r.name, true),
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

