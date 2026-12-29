function openDiagnosticsHubModal(initialCat = "All") {
  const catalog = [
    ["Executive", "8-Domain Platform Scorecard", "Weighted A+–F score across Compute, Storage, Network, Security, Obs, GitOps, Host, Gov", openPlatformScorecardModal],
    ["Executive", "Executive Platform Pulse", "Single-call green/attention status across nodes, pods, env leaks & routes", openExecPulseModal],
    ["Executive", "Platform Readiness Certificate", "SHA-256 signed readiness certificate + live OpenAPI/MCP surface", openPlatformCertModal],
    ["Executive", "Enterprise Platform Manifest (300 MCP)", "SHA-256 signed live inventory & 490 OpenAPI / 300 MCP manifest", openPlatformManifestModal],
    ["Executive", "500-OpenAPI / 310-MCP Readiness Seal", "Tamper-evident SHA-256 executive seal across all 500 endpoints", openPlatformSeal500Modal],
    ["Executive", "550-OpenAPI / 360-MCP / 203-Hub Seal", "Tamper-evident SHA-256 executive attestation across 550+ endpoints", openPlatformSeal550Modal],
    ["Executive", "400-MCP / 590-OpenAPI / 243-Hub Seal", "Tamper-evident SHA-256 executive attestation for 400+ live MCP tools", openPlatformSeal400McpModal],
    ["Executive", "600-OpenAPI / 410-MCP / 253-Hub Seal", "Tamper-evident SHA-256 executive attestation for 600+ OpenAPI paths", openPlatformSeal600Modal],
    ["Executive", "Loop 500 Seal (630 API / 440 MCP)", "Tamper-evident SHA-256 landmark attestation for Loop 500 across 6 live backends", openPlatformSealLoop500Modal],
    ["Executive", "650-OpenAPI / 460-MCP / 303-Hub Seal", "Tamper-evident SHA-256 executive attestation sealing 300+ Hub audits", openPlatformSeal650Modal],
    ["Executive", "Loop 550 Seal (680 API / 490 MCP)", "Tamper-evident SHA-256 attestation sealing Loop 550 & 333-Audit Hub", openPlatformSealLoop550Modal],
    ["Executive", "500-MCP / 690-API / 343-Hub Seal", "Tamper-evident SHA-256 historic attestation sealing 500+ Live MCP tools", openPlatformSeal500McpModal],
    ["Executive", "700-OpenAPI / 510-MCP / 353-Hub Seal", "Tamper-evident SHA-256 historic attestation sealing 700+ OpenAPI 3.1 paths", openPlatformSeal700Modal],
    ["Executive", "Loop 600 Seal (730 API / 540 MCP)", "Tamper-evident SHA-256 landmark attestation sealing Loop 600 & 383-Hub", openPlatformSealLoop600Modal],
    ["Executive", "550-MCP Seal (740 API / 393 Hub)", "Tamper-evident SHA-256 landmark attestation sealing 550 live MCP tools", openPlatformSeal550McpModal],
    ["Executive", "750-API / 560-MCP / 403-Hub Seal", "Tamper-evident SHA-256 landmark attestation crossing 750 API & 400+ Hub", openPlatformSeal750Modal],
    ["Executive", "Loop 650 Seal (780 API / 590 MCP)", "Tamper-evident SHA-256 landmark attestation sealing Loop 650 & 433-Hub", openPlatformSealLoop650Modal],
    ["Executive", "600-MCP Seal (790 API / 443 Hub)", "Tamper-evident SHA-256 landmark attestation sealing 600 live MCP tools", openPlatformSeal600McpModal],
    ["Executive", "800-API / 610-MCP / 453-Hub Seal", "Tamper-evident SHA-256 historic attestation sealing 800 OpenAPI paths", openPlatformSeal800Modal],
    ["Executive", "Loop 700 Seal (830 API / 640 MCP)", "Tamper-evident SHA-256 landmark attestation sealing Loop 700 & 483-Hub", openPlatformSealLoop700Modal],
    ["Executive", "650-MCP Seal (840 API / 493 Hub)", "Tamper-evident SHA-256 landmark attestation sealing 650 live MCP tools", openPlatformSeal650McpModal],
    ["Executive", "FinOps Capacity -> Actual Funnel", "Cluster Allocatable vs Requested vs Actual Live CPU cores & RAM GiB", openClusterUtilizationSummaryModal],
    ["Executive", "Executive Certification Digest", "SHA-256 signed multi-pillar audit certification digest", openExecutiveDigestModal],
    ["Executive", "6-Backend Latency Benchmark", "Live RTT probes for K8s, Prom, Alertmanager, Argo CD, Vault, GitLab", openBackendLatencyModal],
    ["Executive", "Weekly SRE Ops Brief", "Executive 7-day operational summary (JSON + Markdown)", openWeeklyOpsModal],
    ["Executive", "Executive SLA Error Budget", "24h/30d edge availability SLI and remaining error budget minutes", openSloSummaryModal],
    ["Executive", "Control Plane Self-Check", "Python runtime, SQLite quick_check, API keys & live backend status", openControlPlaneSelfCheckModal],
    ["Compute", "Restart & Crash Velocity (1h/24h)", "Active crash-loop and 24h container restart watchdog", openRestartVelocityModal],
    ["Compute", "Unready Pods Readiness Audit", "Pods failing Ready condition & cluster-wide readiness %", openUnreadyPodsModal],
    ["Compute", "Unbounded Containers Audit", "Detect containers missing CPU/RAM requests or memory limits", openUnboundedContainersModal],
    ["Compute", "OOMKill & Memory Limit Radar (Top 20)", "Top 20 containers closest to memory limit % + recent OOMKills", openOomRadarModal],
    ["Compute", "Pod PriorityClasses & Preemption Audit", "PriorityClass coverage across running pods & critical namespaces", openPriorityAuditModal],
    ["Compute", "Workload Image Version Skew", "Detect mixed container image versions inside the same workload", openImageSkewModal],
    ["Compute", "Top 20 Pods by Cluster Share", "Largest CPU & RAM request consumers (noisy-neighbor radar)", openNodeShareModal],
    ["Compute", "FinOps Top 20 CPU Utilization", "Live 5m container CPU cores vs CPU requests utilization %", openCpuUtilizationModal],
    ["Compute", "FinOps Top 20 Memory Working-Set", "Live working-set MiB vs memory requests utilization %", openMemUtilizationModal],
    ["Compute", "K3s Control-Plane Overhead", "API server RSS memory, Go goroutines & etcd/kine object count", openK3sOverheadModal],
    ["Compute", "Controller Workqueues & Retries", "Top 15 Kubernetes/Argo CD/Longhorn controller queue depths & retries", openWorkqueuesModal],
    ["Compute", "CronJob Last-Success Freshness", "Active CronJob hours since lastSuccessfulTime & stale detector", openCronJobFreshnessModal],
    ["Compute", "Pod Hostname Pins & Tolerations", "Detect hostname nodeSelectors & custom tolerations blocking scale-out", openSchedulingPinsModal],
    ["Compute", "Pod Evictions & QoS Breakdown", "Evicted/Failed pod forensics + BestEffort/Burstable/Guaranteed mix", openEvictionsModal],
    ["Compute", "DaemonSet Node Coverage Audit", "Desired vs ready node agents & misscheduled pod detector", openDaemonSetsAuditModal],
    ["Compute", "StatefulSet PVC Retention Audit", "Retain vs Delete PVC policies & replica readiness", openStatefulSetsAuditModal],
    ["Compute", "Stuck Terminating & Pending Pods", "Detect deletionTimestamp finalizer hangs & Unschedulable pods", openTerminatingPodsModal],
    ["Compute", "Live ContainerStatuses Triage", "Running/Waiting/Terminated & CrashLoop/ImagePull reason audit", openContainerStatesModal],
    ["Compute", "Deployments Rollout & Health", "Unavailable replicas, paused rollouts & convergence across Deployments", openDeploymentsHealthModal],
    ["Compute", "Pull/Mount/Scheduling Failure Events", "Warning event forensics for ErrImagePull, FailedMount & BackOff", openPullErrorsModal],
    ["Compute", "Stale ReplicaSets & Etcd Debt", "Zero-replica historical ReplicaSets accumulating etcd bloat", openReplicaSetDebtModal],
    ["Compute", "Job Failures & TTL Cleanup Audit", "Failed/active Jobs and missing ttlSecondsAfterFinished guards", openJobHygieneModal],
    ["Compute", "PDB Node Drain Safety Simulator", "Detect zero-disruption PodDisruptionBudgets blocking reboots", openPdbSafetyModal],
    ["Compute", "Multi-Replica Topology Spread", "Check topologySpreadConstraints & podAntiAffinity for scale-out", openTopologySpreadModal],
    ["Compute", "Workload HA Posture", "Replica count, readiness probes & spread scoring across workloads", openHaPostureModal],
    ["Compute", "Workload Stability Score", "24h restart & uptime stability scoring per workload", openWorkloadStabilityModal],
    ["Compute", "Container Burst Ratios (>=4x)", "Detect extreme CPU/RAM limit-to-request burst ratios", openBurstRatiosModal],
    ["Compute", "StartupProbe & Liveness Grace Audit", "Catch aggressive (<45s) unguarded livenessProbes", openStartupProbesModal],
    ["Compute", "Workload Probe Timeout (<=1s)", "Detect fragile 1-second liveness/readiness timeoutSeconds defaults", openProbeTimeoutsModal],
    ["Compute", "ImagePullPolicy Cache Matrix", "IfNotPresent vs Always vs Never pull-amplification audit by namespace", openPullPolicySummaryModal],
    ["Compute", "Graceful Shutdown & PreStop Audit", "Check preStop hooks & terminationGracePeriodSeconds", openShutdownSafetyModal],
    ["Compute", "Deployment Rollout Strategies", "RollingUpdate vs Recreate strategy audit across Deployments", openDeployStrategiesModal],
    ["Compute", "Rollout MaxSurge / MaxUnavail", "RollingUpdate maxUnavailable & maxSurge zero-downtime parameters", openRolloutParamsModal],
    ["Compute", "Lifecycle Hooks (preStop/postStart)", "Graceful drain hooks & custom terminationGracePeriodSeconds audit", openLifecycleHooksModal],
    ["Compute", "FinOps Top 20 CPU Throttling", "5m CFS throttled periods % hotspots across containers", openCpuThrottlingTopModal],
    ["Compute", "FinOps Top 20 Memory Saturation", "Memory limit saturation % with WorkingSet vs RSS vs PageCache split", openMemSaturationTopModal],
    ["Compute", "Pod Affinity & Anti-Affinity", "Hard/preferred nodeAffinity, podAntiAffinity & custom schedulers", openNodeAffinityModal],
    ["Compute", "Container Env Source Provenance", "Zero-secret secretRef, configMapRef, fieldRef vs inline literal counts", openEnvSourcesModal],
    ["Compute", "Image Pull Cache-Hit & Latency", "Kubernetes Pulled events cache-hit % and slowest recent image pulls", openImagePullTimesModal],
    ["Compute", "Per-Namespace Pod QoS Matrix", "Guaranteed / Burstable / BestEffort OOM-eviction protection tiers", openPodQosMatrixModal],
    ["Compute", "Liveness/Readiness Probe Matrix", "Per-namespace livenessProbe, readinessProbe & startupProbe coverage", openProbeCoverageMatrixModal],
    ["Compute", "FinOps Top 20 CPU Saturation", "5m container CPU usage vs limit saturation % and request util %", openCpuSaturationTopModal],
    ["Compute", "FinOps Namespace Chargeback Split", "Per-namespace actual CPU cores, RAM GiB & blended cost share %", openNamespaceCostSplitModal],
    ["Compute", "Pod Uptime Age & Stale Profiler", "Running Pod ages, fresh (<1h) churn & stale (>30d) patch candidates", openPodAgesModal],
    ["Compute", "Fleet Container Image SBOM", "Deduplicated running images, registries, pod counts & digest flags", openContainerImagesInventoryModal],
    ["Compute", "CPU/RAM Requests & Limits Gap", "Per-namespace 4-point CPU/RAM request & limit completeness matrix", openContainerResourcesGapModal],
    ["Compute", "Pod DNS & ndots Tuning Matrix", "Per-namespace dnsPolicy, ndots optimization & custom dnsConfig audit", openPodDnsConfigModal],
    ["Compute", "Container Restart Forensic Ledger", "Lifetime container restart counts & lastState.terminated exit codes", openPodRestartHistoryModal],
    ["Compute", "Pod Lifecycle Conditions Triage", "PodScheduled, Initialized, ContainersReady, Ready & readinessGates", openPodReadinessGatesModal],
    ["Compute", "FinOps Reclaimable RAM Slack", "Top 20 over-provisioned containers by memory request minus usage", openPodMemoryHeadroomModal],
    ["Compute", "FinOps Reclaimable CPU Slack", "Top 20 over-provisioned containers by CPU request minus 5m usage", openPodCpuHeadroomModal],
    ["Compute", "Probe Handler Mix & Intervals", "httpGet / tcpSocket / exec / grpc mix & aggressive <=5s probes", openContainerProbesDetailModal],
    ["Compute", "Command & Shell-Wrapper Audit", "Custom entrypoints & sh -c/bash -c PID 1 SIGTERM trap detector", openContainerArgsAuditModal],
    ["Compute", "Pod TerminationGrace Audit", "0s SIGKILL kill risk, short <30s vs extended graceful drain timers", openPodTerminationGraceModal],
    ["Compute", "Deployment Replica Tiers", "Dormant (0), single-replica (1) vs HA (>=2) & paused rollouts", openDeploymentReplicasAuditModal],
    ["Compute", "Pod Phase & Readiness Matrix", "Per-namespace Running/Pending/Failed pods & container readiness %", openPodPhaseSummaryModal],
    ["Compute", "Pod Annotations & Alpha Seccomp", "prometheus.io/scrape, restartedAt, checksum/* & deprecated alpha seccomp", openPodAnnotationsAuditModal],
    ["Compute", "FinOps Namespace Burst Ratios", "Per-namespace CPU & Memory Limits-to-Requests overcommit multipliers", openNamespaceRequestsVsLimitsModal],
    ["Compute", "DaemonSet Tolerations & HostNet", "UpdateStrategy, hostNetwork & catch-all node taint toleration audit", openDaemonsetTolerationsModal],
    ["Compute", "CronJob History & Concurrency", "Successful/failed job retention limits, Forbid/Allow & suspend flags", openCronjobHistoryLimitsModal],
    ["Compute", "InitContainers & Native Sidecars", "Pod initContainer completion, restarts & K8s native sidecar audit", openPodInitContainersModal],
    ["Compute", "EphemeralContainers Debug Guard", "Detect active or historical kubectl-debug ephemeral containers", openPodEphemeralContainersModal],
    ["Compute", "Node Pod-Slot Density Matrix", "Active pods vs kubelet allocatable.pods ceiling & free pod slots", openPodNodeDistributionModal],
    ["Compute", "FinOps Avg mCPU & MiB per Pod", "Per-namespace average live CPU millicores & RAM MiB per running pod", openNamespacePodDensityModal],
    ["Compute", "Pod Controller Ownership", "ReplicaSet/StatefulSet/DaemonSet/Job vs naked standalone pod audit", openPodRestartPoliciesModal],
    ["Compute", "ReplicaSet Active vs History", "Per-namespace active ReplicaSets vs retained zero-replica history", openReplicasetActiveSummaryModal],
    ["Compute", "FinOps Top 20 Network Pods", "5m RX + TX KiB/s top network bandwidth consumers across pods", openPodNetworkIoTopModal],
    ["Compute", "Batch Jobs & TTL Cleanup", "Active/succeeded/failed Jobs & ttlSecondsAfterFinished hygiene", openJobCompletionsAuditModal],
    ["Compute", "Pod imagePullSecrets Audit", "Zero-secret per-namespace imagePullSecrets reference inventory", openPodPullSecretsAuditModal],
    ["Compute", "FinOps Usage vs Limits %", "Per-namespace live 5m CPU & RAM usage vs configured limits %", openNamespaceLimitsEfficiencyModal],
    ["Compute", "Pod Startup-to-Ready Latency", "Measure p50/p95/max pod boot duration from startTime to Ready", openPodStartupReadinessModal],
    ["Compute", "Container TerminationMessage", "Audit FallbackToLogsOnError vs File crash-log policy per namespace", openPodTerminationMessageAuditModal],
    ["Compute", "FinOps Top 20 Disk I/O Pods", "5m Read + Write KiB/s top disk bandwidth consumers across pods", openPodDiskIoTopModal],
    ["Compute", "Pod Spec CPU/RAM Budget", "Per-namespace K8s Pod spec CPU mCPU & RAM MiB requests/limits totals", openPodResourceRequestsEfficiencyModal],
    ["Compute", "Deployment History & Dwell", "revisionHistoryLimit, progressDeadlineSeconds & minReadySeconds audit", openDeploymentProgressDeadlinesModal],
    ["Compute", "FinOps RSS Heap vs Page Cache", "Per-namespace active container RSS heap vs reclaimable page cache MiB", openNamespaceMemoryRssVsCacheModal],
    ["Compute", "Container Env Density & envFrom", "Zero-secret env key counts & envFrom Secret/ConfigMap coupling", openPodEnvVarDensityModal],
    ["Compute", "Container Registry Host Mix", "Running image provenance grouped by private vs public registry host", openPodImageRegistriesBreakdownModal],
    ["Compute", "FinOps NS CPU Throttling %", "Per-namespace 5m CFS CPU throttled periods % starvation radar", openNamespaceCpuThrottlingShareModal],
    ["Compute", "CronJob Schedule Catalog", "Complete CronJob expressions, concurrency, suspend & lastSuccess", openCronjobScheduleCatalogModal],
    ["Compute", "Pod 5-Pt SecurityContext Score", "Per-namespace composite nonRoot+dropALL+noPrivEsc+seccomp+fsGroup %", openPodSecurityContextCoverageModal],
    ["Compute", "FinOps NS PVC Used vs Cap GiB", "Per-namespace live kubelet PVC used GiB vs capacity GiB & slack", openNamespacePvcEfficiencyModal],
    ["Compute", "Pod QoS Eviction Risk List", "Inventory BestEffort pods & Guaranteed/Burstable protection %", openPodQosEvictionRiskModal],
    ["Compute", "NS Container Restart Ledger", "Per-namespace lifetime restart totals & zero-restart stability %", openPodRestartVelocityByNsModal],
    ["Compute", "FinOps NS Mem Limit Headroom", "Per-namespace memory limits vs working-set headroom slack GiB", openNamespaceMemoryLimitsSlackModal],
    ["Compute", "StatefulSet Readiness & Drift", "StatefulSet readyReplicas, updateStrategy & revision convergence", openStatefulsetPodReadinessModal],
    ["Compute", "DaemonSet Agent Readiness", "Cluster DaemonSet desired vs ready agents & misscheduled guard", openDaemonsetPodReadinessModal],
    ["Compute", "Startup/Readiness/Liveness Mix", "Per-namespace probe coverage & liveness-without-startup detector", openPodStartupProbesAuditModal],
    ["Compute", "Pod NodeSelector & Pins Audit", "Detect nodeSelector constraints, hostname pins & custom schedulers", openPodNodeSelectorAuditModal],
    ["Compute", "FinOps NS Network Bandwidth", "Per-namespace 5m live RX + TX KiB/s network chargeback & share %", openNamespaceNetworkBandwidthSplitModal],
    ["Compute", "NS TerminationGrace Distribution", "Per-namespace 0s, <30s, 30s default & extended >30s drain windows", openPodTerminationGraceSummaryModal],
    ["Compute", "Env SecretRef Surface Audit", "Zero-secret secretKeyRef & envFrom Secret reference counts per NS", openPodEnvSecretRefsAuditModal],
    ["Compute", "FinOps Top 20 CPU Pods (mCPU)", "Live 5m top CPU-consuming pods in mCPU & cluster share %", openPodCpuUsageTopModal],
    ["Compute", "InitContainers & Sidecars Status", "Inspect initContainerStatuses completion, sidecars & restarts", openPodInitContainerStatusModal],
    ["Compute", "FinOps Top 20 Memory Pods (MiB)", "Live working-set MiB top memory-consuming pods & cluster share %", openPodMemoryUsageTopModal],
    ["Compute", "Pod ConfigMap Coupling", "Per-namespace ConfigMap volume mounts, envFrom & configMapKeyRef", openPodConfigmapRefsAuditModal],
    ["Compute", "Missing CPU/RAM Limits Gaps", "Exact running containers missing CPU or Memory limits punch-list", openPodResourceLimitsGapsModal],
    ["Compute", "Missing CPU/RAM Requests Gaps", "Exact running containers missing CPU or Memory requests punch-list", openPodResourceRequestsGapsModal],
    ["Compute", "FinOps NS 5m CPU Usage Share", "Per-namespace live 5m CPU cores burned & cluster share %", openNamespaceCpuUsageShareModal],
    ["Compute", "NS Ephemeral-Storage Limits", "Per-namespace explicit ephemeral-storage requests & limits coverage", openPodEphemeralStorageLimitsModal],
    ["Compute", "Deployment Rollout Strategies (Matrix)", "RollingUpdate vs Recreate strategy, maxSurge & maxUnavailable matrix", openDeploymentUpdateStrategyAuditModal],
    ["Compute", "Batch Job TTL & Completions", "Audit ttlSecondsAfterFinished, backoffLimit & stale finished/failed Jobs", openJobTtlAndCompletionsModal],
    ["Compute", "StatefulSet Rollout Strategies", "RollingUpdate vs OnDelete strategy, podManagementPolicy & VCT matrix", openStatefulsetUpdateStrategyModal],
    ["Compute", "DaemonSet Rollout Strategies", "RollingUpdate vs OnDelete strategy, maxUnavailable & node readiness", openDaemonsetUpdateStrategyModal],
    ["Compute", "FinOps NS Live RAM Usage Share", "Per-namespace live container working-set RAM GiB & cluster share %", openNamespaceMemoryUsageShareModal],
    ["Compute", "Pod PriorityClass Protection", "Running pod priorityClassName distribution & preemption protection", openPodPriorityClassAuditModal],
    ["Compute", "Pod Custom dnsConfig Tuning", "Inspect Running pod dnsConfig ndots, custom nameservers & searches", openPodDnsConfigAuditModal],
    ["Compute", "HA Anti-Affinity & Spread", "Audit multi-replica Deployments for podAntiAffinity & topologySpread", openPodAffinityAndSpreadAuditModal],
    ["Compute", "Container preStop Hooks", "Graceful-shutdown preStop & postStart lifecycle hook coverage audit", openPodLifecycleHooksAuditModal],
    ["Compute", "Pod restartPolicy & TermMsg", "Running pod restartPolicy & FallbackToLogsOnError diagnostic posture", openPodRestartPolicyAuditModal],
    ["Compute", "Init-Container Images & Limits", "Audit initContainers for registry provenance, :latest tags & limits", openPodInitContainerImagesModal],
    ["Compute", "Pod Termination Grace Bands", "Bucket terminationGracePeriodSeconds across 0s..>60s drain windows", openPodTerminationGraceDistributionModal],
    ["Compute", "NS Health Probes Matrix", "Per-namespace liveness, readiness & startup probe coverage breakdown", openPodLivenessReadinessMatrixModal],
    ["Compute", "NS CPU/RAM Burst Overcommit", "Per-namespace limits/requests burst overcommit ratio breakdown", openPodResourceRatioOvercommitModal],
    ["Compute", "NS Kubernetes QoS Matrix", "Per-namespace Guaranteed, Burstable & BestEffort OOM protection matrix", openPodQosClassMatrixModal],
    ["Compute", "FinOps NS Live Disk I/O Share", "Per-namespace 5m live container Read+Write MiB/s & cluster I/O share %", openNamespaceDiskIoShareModal],
    ["Compute", "Zero-Secret envFrom Inventory", "Bulk ConfigMap & Secret envFrom injections across Running containers", openPodEnvFromInventoryModal],
    ["Compute", "Deployment History Limits", "Audit revisionHistoryLimit (<=5 vs default 10) preventing RS bloat", openDeploymentRevisionHistoryAuditModal],
    ["Compute", "Pod Scheduling Constraints", "Per-namespace nodeSelector, nodeAffinity & custom tolerations audit", openPodNodeAffinityAuditModal],
    ["Compute", "Container Ports Inventory", "Cluster-wide declared containerPort numbers, protocols & <1024 tier", openPodContainerPortsInventoryModal],
    ["Compute", "NS imagePullPolicy Matrix", "Per-namespace IfNotPresent vs Always vs Never cache-friendly pulls", openPodPullPolicyMatrixModal],
    ["Compute", "Active Ephemeral Debug Watch", "Detect live ephemeralContainers (kubectl debug) attached to pods", openPodEphemeralContainersWatchModal],
    ["Compute", "Termination Log Paths Audit", "Audit Running container terminationMessagePath & crash log policies", openPodTerminationLogPathsModal],
    ["Compute", "emptyDir sizeLimit & tmpfs", "Running pod emptyDir sizeLimit bounds & RAM-backed exposure audit", openPodVolumeEmptydirLimitsModal],
    ["Compute", "NS startupProbe Adoption", "Per-namespace startupProbe coverage & liveness initialDelay audit", openPodStartupProbeMatrixModal],
    ["Compute", "CronJob Schedule Collisions", "Find overlapping CronJob schedules & Allow concurrency risks", openCronJobCollisionsModal],
    ["Compute", "CronJob Durations & Deadlines", "Recent job runtimes and activeDeadlineSeconds runaway guards", openCronJobDurationsModal],
    ["Compute", "InitContainer Failure Profiler", "InitContainer execution states and slow/failing init traps", openInitContainersModal],
    ["Compute", "Sidecar Overhead Profiler", "Multi-container sidecar footprint across running Pods", openSidecarOverheadModal],
    ["Compute", "Cluster CPU/RAM Overcommit", "Requests & limits overcommit ratios vs node allocatable capacity", openOvercommitModal],
    ["Compute", "Workload Labels & Ownership Audit", "Check standard app and part-of/instance label coverage", openWorkloadLabelsModal],
    ["Compute", "Container Exit-Code Forensics", "OOMKill (137), SIGTERM (143), and non-zero termination history", openTerminationReasonsModal],
    ["Compute", "What Changed Recently (24h)", "Recent Deployment/ConfigMap/rollout mutations timeline", openClusterChangesModal],
    ["Storage", "Longhorn Volume Attachments & Backups", "Attached/detached state, robustness, and lastBackupAt freshness", openStorageAttachmentsModal],
    ["Storage", "PVC Bound/Pending & Claimed Capacity", "Bound/Pending/Lost PVCs, RWX modes & claimed GiB per namespace", openPvcHealthModal],
    ["Storage", "Longhorn Snapshot Tree Depth", "Snapshot counts, disk overhead & deep chain (>=10) detector", openStorageSnapshotsModal],
    ["Storage", "Longhorn Thin-Provisioning Replicas", "Actual vs provisioned GiB efficiency and replica health", openLonghornReplicasModal],
    ["Storage", "Longhorn RecurringJobs Policy", "Backup/trim cron schedules & PVC coverage %", openLonghornRecurringJobsModal],
    ["Storage", "Off-Site Backup Footprint", "Total S3/NFS backup storage footprint per volume", openBackupFootprintModal],
    ["Storage", "Off-Site Backup 26h RPO Watchdog", "Check Longhorn BackupVolume lastBackupAt age vs 26h RPO SLA", openBackupRpoModal],
    ["Storage", "Longhorn Backup Objects Inventory", "Completed vs Failed backup counts & stored GiB per volume", openBackupsInventoryModal],
    ["Storage", "CSI VolumeSnapshot Restore Points", "Inventory of Kubernetes CSI VolumeSnapshot objects & readiness", openVolumeSnapshotsModal],
    ["Storage", "Longhorn Engine Version Consistency", "Verify zero engine image version skew across Longhorn volumes", openStorageEnginesModal],
    ["Storage", "StorageClasses & Reclaim Policy", "Cluster StorageClasses, default class & expansion support", openStorageClassesModal],
    ["Storage", "EmptyDir SizeLimit & tmpfs Audit", "Detect unbounded or RAM-backed emptyDir volumes", openEmptyDirAuditModal],
    ["Storage", "Container Ephemeral Storage Limits", "Audit explicit ephemeral-storage requests & limits per namespace", openEphemeralLimitsModal],
    ["Storage", "Longhorn Encryption & Locality", "Volume encryption-at-rest, RWO/RWX accessMode & dataLocality", openStorageSecurityModal],
    ["Storage", "PVC Online Resize Readiness", "StorageClass allowVolumeExpansion & pending PVC resize watchdog", openPvcResizeReadinessModal],
    ["Storage", "Live PVC Disk & Inode Usage", "Kubelet live used GiB, % full & inode saturation per mounted PVC", openPvcUtilizationModal],
    ["Storage", "Longhorn Replica & Orphan Audit", "Replica redundancy, robustness health & detached volume detector", openPvReclaimAuditModal],
    ["Storage", "PVC StorageClass & AccessMode Mix", "RWO/RWX/ROX, Block vs Filesystem & claimed GiB per StorageClass", openPvcAccessModesModal],
    ["Storage", "Pod Volume Source Types Mix", "PVC, ConfigMap, Secret, Projected, EmptyDir & HostPath mount share", openPodVolumeTypesModal],
    ["Storage", "Longhorn BackupVolume Watchdog", "Off-site BackupVolume stored GiB, lastBackupAt & target errors", openLonghornJobsHealthModal],
    ["Storage", "Unmounted / Orphan PVC Finder", "Cross-join PVCs against Pod mounts to catch orphaned storage claims", openPvcOrphanClaimsModal],
    ["Storage", "StatefulSet Storage & PodMgmt", "OrderedReady vs Parallel, UpdateStrategy & VolumeClaimTemplates", openStatefulsetStorageAuditModal],
    ["Storage", "StorageClass Parameters Matrix", "Provisioner, Retain/Delete reclaimPolicy, WFFC binding & expansion", openStorageclassParametersModal],
    ["Storage", "Longhorn Snapshot Size Breakdown", "Per-volume snapshot GiB overhead & user vs system snapshot split", openLonghornSnapshotSizesModal],
    ["Storage", "Longhorn Thin-Provision Savings", "Provisioned vs actual disk GiB thin-provisioning savings & timeouts", openLonghornVolumeFrontendsModal],
    ["Storage", "Namespace PVC Storage Chargeback", "Per-namespace PVC claimed GiB, Bound counts & storage allocation", openPvcStorageclassUsageModal],
    ["Storage", "Longhorn Data-Locality & Frontend", "Volume dataLocality, frontend mode, replicas & staleTimeout hygiene", openLonghornReplicaLocalityModal],
    ["Storage", "PVC VolumeMode & Resize Guard", "Filesystem vs Block volumeMode, StorageClass & online resize conditions", openPvcVolumeModesAuditModal],
    ["Storage", "Longhorn 26h Backup RPO SLA", "Per-BackupVolume exact hours since lastBackupAt vs 26h RPO threshold", openLonghornBackupFreshnessSlaModal],
    ["Storage", "Stateful Storage GiB Density", "Cross-joined PVC claimed GiB & average GiB per running stateful pod", openPvcNamespaceDensityModal],
    ["Storage", "Longhorn Engine Image Drift", "Compare Longhorn volume spec.image vs status.currentImage post-upgrade", openLonghornVolumeEngineImagesModal],
    ["Storage", "PVC Resize Size Convergence", "Compare requested storage vs actual mounted capacity across all PVCs", openPvcResizeConditionsModal],
    ["Storage", "Longhorn Snapshot Count Top", "Rank Longhorn volumes by live snapshot depth & snapshot GiB overhead", openLonghornSnapshotCountTopModal],
    ["Storage", "Longhorn AccessMode & Encrypt", "Audit RWO/RWX accessMode, encryption-at-rest & migratable readiness", openLonghornVolumeAccessModesModal],
    ["Storage", "PVC Pending/Lost Watchdog", "Instant availability check verifying 100% Bound PVCs across cluster", openPvcPendingOrLostGuardModal],
    ["Storage", "Longhorn Replicas & State", "Volume numberOfReplicas, attached/detached state & robustness matrix", openLonghornVolumeReplicaCountModal],
    ["Storage", "StorageClass Default Guard", "Verify single default StorageClass, reclaimPolicy & online expansion", openStorageclassDefaultAuditModal],
    ["Storage", "Unmounted Orphan PVC Watch", "Pinpoint Bound PVCs mounted by ZERO active pods & stranded GiB", openPvcOrphanUnboundWatchModal],
    ["Storage", "Live PVC Disk Utilization Top", "Actual kubelet_volume_stats used GiB & fill % ranked highest first", openPvcCapacityUtilizationTopModal],
    ["Storage", "Live PVC Inode Fill % Top", "Mounted PVC inode consumption % top consumers preventing exhaustion", openPvcInodeUtilizationTopModal],
    ["Storage", "PVC StorageClass Distribution", "Aggregate PVC counts & claimed GiB capacity grouped by StorageClass", openPvcStorageclassDistributionModal],
    ["Storage", "Longhorn Capacity vs Actual Disk", "Live allocated capacity GiB vs actual thin-provisioned disk footprint", openLonghornVolumeSizeAndActualModal],
    ["Storage", "StorageClass Binding Modes", "WaitForFirstConsumer vs Immediate binding & online expansion readiness", openPvcVolumeBindingModesModal],
    ["Storage", "Longhorn Robustness Matrix", "Live healthy/degraded/faulted volume robustness & attached state", openLonghornVolumeRobustnessMatrixModal],
    ["Storage", "NS PVC AccessModes Matrix", "Per-namespace ReadWriteOnce, ReadWriteMany & ReadOnlyMany claims", openPvcAccessModesMatrixModal],
    ["Storage", "Pod Volume & Mount Topology", "Cluster-wide pod volume mount inventory & hostPath audit", openPodVolumeMountsModal],
    ["Network", "CoreDNS Live QPS & p99 Latency", "5m DNS QPS, SERVFAIL/NXDOMAIN rates, and p99 resolution latency", openCoreDnsHealthModal],
    ["Network", "Pod DNS & ndots Configuration Audit", "Audit pod dnsPolicy, ndots:5 lookup amplification & CoreDNS cache", openDnsAuditModal],
    ["Network", "Ingress TLS & Middleware Posture", "HTTPS termination coverage & Traefik security middlewares", openTlsPostureModal],
    ["Network", "Traefik Edge P50/P95/P99 Latency", "5m global edge percentiles & top 10 slowest backend services", openEdgeLatencyModal],
    ["Network", "Traefik 24h HTTP Status Mix", "2xx/3xx/4xx/5xx request breakdown & non-5xx availability %", openRoutingStatusMixModal],
    ["Network", "Zero-Trust NetworkPolicy Matrix", "Per-namespace Ingress & Egress NetworkPolicy enforcement counts", openNetpolMatrixModal],
    ["Network", "Traefik Entrypoint RPS & Conns", "5m edge request throughput & live open connections per entrypoint", openTraefikEntrypointsModal],
    ["Network", "Ingress PathType & Port Hygiene", "Prefix/Exact/ImplementationSpecific & named vs numeric ports", openIngressPortsModal],
    ["Network", "Service Affinity & Dual-Stack", "sessionAffinity, internalTrafficPolicy & IPv4/IPv6 ipFamilies", openServiceAffinityModal],
    ["Network", "Per-Pod 24h Network Errors", "Container veth receive/transmit errors & packet drop watchdog", openPodNetErrorsModal],
    ["Network", "Namespace Network Topology", "Pods, Services, Ingresses & NetworkPolicies matrix per namespace", openNsTopologyModal],
    ["Network", "Pod HostAliases & DNSPolicy", "Custom /etc/hosts hostAliases & dnsConfig overrides across pods", openHostAliasesModal],
    ["Network", "Ingress Middleware & Auth Audit", "Traefik router middlewares, auth guards & cert-manager issuers", openIngressAnnotationsModal],
    ["Network", "Endpoints Readiness & SPOF Matrix", "Ready vs notReady IP addresses and single-endpoint SPOF services", openEndpointsHealthModal],
    ["Network", "Ingress TLS Secret Mapping", "Zero-secret mapping of Ingress hosts to tls[].secretName & coverage", openIngressTlsSecretsModal],
    ["Network", "Ingress -> Endpoints Health Map", "End-to-end Ingress host/path to live Endpoints ready IP count matrix", openIngressBackendsAuditModal],
    ["Network", "Service Types & Ports Hygiene", "ClusterIP/Headless/NodePort/LB exposure & named vs unnamed ports", openServicePortsMatrixModal],
    ["Network", "IngressClass & Legacy Annotations", "IngressClass distribution, path totals & legacy annotation detector", openIngressClassesModal],
    ["Network", "Public Ingress FQDNs Directory", "Exposed attack-surface FQDNs grouped by apex domain, paths & TLS", openIngressHostsInventoryModal],
    ["Network", "Ingress PathType Portability", "Prefix/Exact vs ImplementationSpecific & deep/wildcard path counts", openIngressPathTypesModal],
    ["Network", "Service ClusterIP & IPFamily", "ClusterIP CIDR allocations, Headless, ExternalName & IPFamilyPolicy", openServiceClusteripsModal],
    ["Network", "NetworkPolicy CIDR & Selectors", "ipBlock rules, 0.0.0.0/0 unrestricted CIDRs & cross-NS selectors", openNetworkpolicySelectorsModal],
    ["Network", "Ingress Middleware Capabilities", "Traefik security/HSTS, rate/upload limits, SSO/auth & rewrite split", openIngressTlsVersionsModal],
    ["Network", "Ingress DefaultBackend & Shared", "Catch-all defaultBackends, hostless rules & multi-Ingress FQDNs", openIngressDefaultBackendsModal],
    ["Network", "Service HA vs SPOF Endpoints", "Per-namespace HA (>=2), single-endpoint SPOF & zero-endpoint Services", openServiceEndpointsBalanceModal],
    ["Network", "Ingress Backend Service Ports", "Named vs numeric Ingress backend port references & path density", openIngressBackendPortsModal],
    ["Network", "Service Types & TrafficPolicy", "ClusterIP, Headless, NodePort, LB & externalTrafficPolicy mix", openServiceTypeDistributionModal],
    ["Network", "Ingress Host vs TLS Cross-Check", "Verify 100% of Ingress spec.rules[].host exist in spec.tls[].hosts", openIngressTlsHostsMatrixModal],
    ["Network", "TLS Cert Expiry Countdown Map", "Rank all cert-manager.io/v1 Certificates by soonest days remaining", openIngressTlsCertExpiryMapModal],
    ["Network", "Ingress Middleware Coverage", "Audit Traefik rate-limit, buffering & security middlewares per route", openIngressRateLimitCoverageModal],
    ["Network", "Ingress TLS Secret Refs", "Zero-secret grouping of spec.tls[].secretName & ACME resolver blocks", openIngressTlsSecretRefsModal],
    ["Network", "Ingress Annotations Inventory", "Distinct Ingress annotation keys & deprecated/legacy key detector", openIngressAnnotationsInventoryModal],
    ["Network", "Headless Services Inventory", "clusterIP=None Services & publishNotReadyAddresses peer discovery", openServiceHeadlessInventoryModal],
    ["Network", "Ingress Routing Complexity", "Complete catalog of Ingress host/path/TLS counts & IngressClass", openIngressHostPathsCountModal],
    ["Network", "Service Selector Orphans", "Selector-backed Services currently resolving to zero ready Endpoints", openServiceSelectorOrphansModal],
    ["Network", "Ingress Backend Service Guard", "Verify every Ingress HTTP rule backend Service exists live (zero 503s)", openIngressBackendServicesVerifyModal],
    ["Network", "ExternalTrafficPolicy Client-IP", "LoadBalancer & NodePort Local vs Cluster client-IP preservation audit", openServiceExternalTrafficPolicyModal],
    ["Network", "NS Default-Deny Egress Matrix", "Zero-trust namespace coverage check for default-deny egress policies", openNetworkpolicyDefaultDenyEgressModal],
    ["Network", "Ingress pathType Hygiene", "Prefix vs Exact vs ImplementationSpecific HTTP routing rule breakdown", openIngressPathTypesAuditModal],
    ["Network", "Service Ports & Protocol Mix", "TCP/UDP/SCTP Service port distribution, naming % & exposed NodePorts", openServicePortsProtocolAuditModal],
    ["Network", "Ingress Host TLS Coverage", "Verify every Ingress rule host is encrypted under spec.tls[].hosts", openIngressTlsHostsCoverageModal],
    ["Network", "Ingress TLS Modes & Secrets", "K8s spec.tls[].secretName vs Traefik ACME certResolver termination audit", openIngressTlsSecretRefsAuditModal],
    ["Network", "Service SessionAffinity Audit", "ClientIP sticky sessions vs stateless None load-balancing posture", openServiceSessionAffinityAuditModal],
    ["Network", "IngressClass Distribution", "Explicit spec.ingressClassName vs legacy annotation coverage audit", openIngressClassDistributionModal],
    ["Network", "NS Service Types Matrix", "Per-namespace ClusterIP, Headless, NodePort, LoadBalancer & ExternalName", openServiceClusteripTypesMatrixModal],
    ["Network", "Endpoints NotReady Watchdog", "Pinpoint Services carrying unready (notReadyAddresses) pod endpoints", openEndpointsNotreadyWatchModal],
    ["Network", "NS Ingress & TLS Summary", "Per-namespace Ingress count, routed hosts & TLS certificate blocks", openIngressTlsCertsCountByNsModal],
    ["Network", "Ingress Route Conflicts Audit", "Detect duplicate (host, path) bindings & missing IngressClass", openIngressConflictsModal],
    ["Network", "Ingress Wildcard Host Hygiene", "Detect wildcard (*.domain) and empty catch-all Ingress host rules", openWildcardHostsModal],
    ["Network", "Ingress & Service Orphan Detector", "Verify 100% of Ingress backends resolve to ready Service endpoints", openRoutingOrphansModal],
    ["Network", "Traefik 6h HTTP 4xx/5xx Forensics", "6-hour edge error breakdown by service and status code", openRoutingErrorsModal],
    ["Network", "Traefik 401/403/429 Rate-Limit Radar", "24h auth-denial and rate-limit hotspots per backend", openRateLimitsRadarModal],
    ["Network", "Service Exposure & Port Audit", "NodePort/LoadBalancer exposure & non-standard port inventory", openServiceExposureModal],
    ["Network", "Service Endpoints & NotReady Audit", "Headless configs, zero-ready backends & notReady endpoints", openServiceSelectorsModal],
    ["Network", "Container Ports & HostPort Bypass", "Inventory of exposed container ports & hostPort bindings", openContainerPortsModal],
    ["Network", "Pod Network Top Talkers", "Live RX/TX MiB/s top network consumers across pods", openNetTopTalkersModal],
    ["Security", "ReadOnlyRootFS & Hardening Matrix", "Per-namespace readOnlyRootFilesystem, non-root & seccomp posture", openReadOnlyRootfsModal],
    ["Security", "CIS 5.2 Linux Capabilities Matrix", "Drop-ALL compliance & elevated capability scanner", openLinuxCapsModal],
    ["Security", "CIS 5.2 HostNamespaces & Privileged", "hostNetwork, hostPID, hostIPC & privileged container scanner", openHostNamespacesModal],
    ["Security", "ImagePullSecrets Inventory", "Zero-secret inventory of imagePullSecrets names across running Pods", openPullSecretsModal],
    ["Security", "Container Root UID=0 Audit", "Detect containers explicitly running as runAsUser=0 vs non-root", openUidAuditModal],
    ["Security", "Container Seccomp Profile Matrix", "RuntimeDefault / Localhost vs Unset/Unconfined seccomp coverage", openSeccompAuditModal],
    ["Security", "Pod SA Token AutoMount Audit", "Per-namespace automountServiceAccountToken=false hardening coverage", openAutomountSaModal],
    ["Security", "5-Point PSS-Restricted Matrix", "Per-namespace composite nonRoot+dropALL+noPrivEsc+roRootFS+seccomp %", openPodCapabilitiesSummaryModal],
    ["Security", "CIS 5.2 HostPath Mount Scanner", "Pod hostPath volumes, writable mounts & sensitive host path exposure", openHostpathVolumesModal],
    ["Security", "Pod fsGroup & Root GID=0 Audit", "fsGroup, OnRootMismatch policy, runAsGroup & explicit GID=0 matrix", openPodUserGroupsModal],
    ["Security", "CIS 5.2 Sysctls & SharePID Audit", "Pod sysctls, shareProcessNamespace, unmasked procMount & privEsc", openPodSysctlsIpcModal],
    ["Security", "Default-Deny NetworkPolicy Check", "Verify podSelector:{} default-deny-ingress & egress per namespace", openNetworkpolicyCoverageDetailModal],
    ["Security", "Image @sha256 Digest Pinning", "Per-namespace immutable digest pinning % & floating :latest scanner", openPodImageDigestsModal],
    ["Security", "ExternalSecret Store Bindings", "Group ExternalSecrets by ClusterSecretStore, sync % & refreshInterval", openExternalsecretsStoresModal],
    ["Security", "Pod ServiceAccount Identities", "Rank ServiceAccounts & track dedicated vs shared 'default' SA pods", openPodServiceaccountUsageModal],
    ["Security", "Linux LSM (AppArmor/SELinux)", "Seccomp, AppArmor, SELinux & privileged container compliance matrix", openPodApparmorSelinuxModal],
    ["Security", "Host Namespace Isolation Matrix", "Per-namespace hostNetwork/hostPID/hostIPC isolation & app leak guard", openPodHostIpcPidNetModal],
    ["Security", "CIS 5.2.5 No-PrivEsc Matrix", "Per-namespace allowPrivilegeEscalation=false hardening compliance %", openPodPrivilegedEscalationModal],
    ["Security", "ReadOnly VolumeMounts Audit", "Per-namespace readOnly vs writable container volumeMount ratio %", openPodReadonlyMountsModal],
    ["Security", "Projected SA Token TTL Audit", "Zero-token hardening & bound projected serviceAccountToken TTLs", openPodAutomountTokensModal],
    ["Security", "CIS 5.2.6 RunAsNonRoot Matrix", "Per-namespace runAsNonRoot=true container compliance breakdown", openPodRunasNonrootModal],
    ["Security", "CIS 5.2.7/9 Drop-ALL Caps Matrix", "Per-namespace capabilities.drop=['ALL'] & elevated caps.add audit", openPodCapabilitiesDropAllModal],
    ["Security", "CIS 5.7.2 Effective Seccomp Matrix", "Per-namespace RuntimeDefault/Localhost seccomp with pod inheritance", openPodSeccompRuntimeDefaultModal],
    ["Security", "CIS 5.2.4 ReadOnly RootFS Matrix", "Per-namespace readOnlyRootFilesystem=true & writable container split", openPodReadonlyRootfsByNsModal],
    ["Security", "CIS HostPort Bypass Scanner", "Detect container hostPort bindings bypassing NetworkPolicies & Ingress", openPodHostPortsAuditModal],
    ["Security", "CIS 5.2.1 Privileged Scanner", "Scan running containers & initContainers for privileged=true", openPodPrivilegedContainersAuditModal],
    ["Security", "CIS /proc Mount & sharePID Guard", "Verify zero procMount=Unmasked & audit shareProcessNamespace pods", openPodProcMountAndUmaskModal],
    ["Security", "ExternalSecret Refresh Cadences", "Audit refreshInterval distributions & Owner creationPolicy hygiene", openExternalsecretsRefreshIntervalsModal],
    ["Security", "Projected vs Raw Secret Vols", "Per-namespace projected token/config vs raw Secret volume mounts", openPodVolumesProjectedAuditModal],
    ["Security", "Egress NetworkPolicy Posture", "Per-namespace Egress policy counts & default-deny-egress coverage", openNetworkpolicyEgressRulesModal],
    ["Security", "HostNet/PID/IPC Pod Inventory", "List every pod with hostNetwork/hostPID/hostIPC & app leak guard", openPodHostPidIpcNetSummaryModal],
    ["Security", "ImagePullPolicy Anti-Patterns", "Audit IfNotPresent/Always & catch Always@sha256 or IfNotPresent:latest", openPodImagePullPolicyAuditModal],
    ["Security", "Missing Seccomp Gap List", "Exact running containers still lacking RuntimeDefault/Localhost seccomp", openPodSeccompAndApparmorGapModal],
    ["Security", "Writable RootFS Gap List", "Exact running containers missing readOnlyRootFilesystem=true (CIS 5.2.4)", openPodWritableRootfsGapsModal],
    ["Security", "Missing RunAsNonRoot Gaps", "Exact running containers missing effective runAsNonRoot=true (CIS 5.2.6)", openPodRunasUserGapsModal],
    ["Security", "Elevated Capabilities.Add Gaps", "Exact running containers explicitly granting capabilities.add (CIS 5.2.9)", openPodCapabilitiesAddedGapsModal],
    ["Security", "SA Token AutoMount Gaps", "Running pods still mounting SA tokens (highlighting default SA)", openPodAutomountSaGapsModal],
    ["Security", "HostPath Mounts Punch-List", "Exact running pods mounting hostPath volumes, RO/RW & app guard", openPodHostpathMountGapsModal],
    ["Security", "No-PrivEsc Gap Punch-List", "Exact running containers missing allowPrivilegeEscalation=false", openPodPrivilegeEscalationGapsModal],
    ["Security", "ExternalSecrets Sync Triage", "Live Ready/SecretSynced status & refreshTime across all ExternalSecrets", openExternalsecretsSyncErrorsModal],
    ["Security", "Default SA Pods & Token Check", "Running pods on shared 'default' SA & token automount posture", openPodDefaultSaUsageModal],
    ["Security", "Namespace PSS PSA Labels", "Pod Security Admission enforce/audit/warn restricted/baseline matrix", openNamespacePssEnforcementModal],
    ["Security", "Container UID=0 vs Non-Root", "Per-namespace explicit runAsUser root vs non-root container posture", openPodUidGidSummaryModal],
    ["Security", "Pod hostAliases & DNS Policy", "Detect custom /etc/hosts hostAliases & non-ClusterFirst DNS bypasses", openPodHostAliasesAndDnsModal],
    ["Security", "AppArmor Profile Coverage", "Per-namespace securityContext.appArmorProfile & unconfined posture", openPodApparmorAnnotationsAuditModal],
    ["Security", "Pod hostNet/PID/IPC Isolation", "Per-namespace matrix of hostNetwork, hostPID, hostIPC & shareProcNs", openPodIpcPidNetMatrixModal],
    ["Security", "Pod Volume Types Inventory", "Cluster-wide inventory of mounted PVC, Secret, EmptyDir & hostPath volumes", openPodVolumeTypesInventoryModal],
    ["Security", "Pod shareProcessNS & User-NS", "Audit Running pod shareProcessNamespace & hostUsers=false isolation", openPodShareProcessNsAuditModal],
    ["Security", "SA PullSecrets & Automount", "Per-namespace ServiceAccount pull secrets & automount=false hardening", openServiceaccountImagePullSecretsModal],
    ["Security", "Zero-Secret Env Binding Sources", "Structural split of secretKeyRef, configMapKeyRef, fieldRef & literals", openPodEnvValuefromSourcesModal],
    ["Security", "Pod fsGroup & OnRootMismatch", "Volume permission fsGroup, OnRootMismatch fast-mount & supplemental GIDs", openPodFsgroupAndSupplementalGidsModal],
    ["Security", "Linux Caps Drop ALL Matrix", "Per-namespace drop: ALL Linux capability coverage vs added extra caps", openPodCapabilitiesDropMatrixModal],
    ["Security", "Container Read-Only Mounts", "Per-namespace volumeMounts readOnly=true vs read-write posture", openPodReadonlyMountsAuditModal],
    ["Security", "CIS 5.2.5 PrivEsc-False Matrix", "Per-namespace allowPrivilegeEscalation=false enforcement coverage", openPodAllowPrivEscMatrixModal],
    ["Security", "CIS 5.2.6 NonRoot Matrix", "Per-namespace runAsNonRoot=true enforcement coverage across containers", openPodRunasNonrootMatrixModal],
    ["Security", "CIS 5.7.2 Seccomp Profile Matrix", "Per-namespace RuntimeDefault, Localhost, Unconfined & Unset matrix", openPodSeccompProfileMatrixModal],
    ["Security", "Node hostPath Paths Breakdown", "Exact mounted node hostPath directories with system vs app scope", openPodHostpathPathsBreakdownModal],
    ["Security", "NS @sha256 Digest Pinning", "Per-namespace immutable image @sha256: digest supply-chain coverage", openPodImageDigestPinnedMatrixModal],
    ["Security", "CIS Read-Only RootFS Matrix", "Per-namespace readOnlyRootFilesystem=true enforcement across containers", openPodReadonlyRootfsMatrixModal],
    ["Security", "CIS 5.1.6 Automount Matrix", "Per-namespace automountServiceAccountToken=false hardening matrix", openPodAutomountTokenMatrixModal],
    ["Security", "NS hostPort Exposure Matrix", "Per-namespace container hostPort bindings with system vs app scope", openPodHostPortsMatrixModal],
    ["Security", "CIS 5.2.1 Privileged Matrix", "Per-namespace privileged=true container isolation (system vs app)", openPodPrivilegedMatrixModal],
    ["Security", "Pod Sysctls & SELinux Audit", "Detect custom Linux kernel sysctls or seLinuxOptions overrides", openPodSelinuxAndSysctlsAuditModal],
    ["Security", "NS Dedicated vs Default SA", "Per-namespace dedicated vs shared 'default' ServiceAccount matrix", openPodServiceaccountUsageMatrixModal],
    ["Security", "NS hostPID & hostIPC Matrix", "Per-namespace hostPID & hostIPC kernel isolation (system vs app)", openPodHostPidIpcMatrixModal],
    ["Security", "CIS 5.1.5 Workload ServiceAccounts", "automountServiceAccountToken & default SA hygiene", openWorkloadsSaModal],
    ["Security", "Namespace PSS Labels Audit", "Pod Security Standards enforce/audit/warn labels per namespace", openPssLabelsModal],
    ["Security", "Env Secret Hygiene Scanner", "Zero-secret scan for suspicious literal secret env keys", openEnvHygieneModal],
    ["Security", "Image Tag Immutability Audit", "Digest-pinned vs semver vs mutable floating image tags", openImageTagsModal],
    ["Security", "Image PullPolicy & Registry Provenance", "Audit imagePullPolicy & unique upstream registries", openImageRegistriesModal],
    ["Security", "Vault Engine Telemetry & Seal Status", "Vault HA active/unsealed status, audit devices & secret mounts", openVaultMountsModal],
    ["Security", "Vault KV -> ExternalSecret Map", "Dependency map from Vault KV paths to K8s ExternalSecrets", openVaultEsMapModal],
    ["Security", "ExternalSecret Sync Freshness", "RefreshInterval policies, last refresh timestamps & SecretSynced health", openEsFreshnessModal],
    ["Security", "Keycloak Realm Password & MFA Policy", "Inspect SSO realm login, brute-force & MFA policies", openIamRealmPolicyModal],
    ["Security", "TLS Certificate Issuers & Readiness", "Certificate readiness and Ingress TLS fallback inventory", openCertIssuersModal],
    ["GitOps", "Argo CD GitOps Governance Score", "Auto-sync, prune, selfHeal & revision history hygiene", openArgoGovModal],
    ["GitOps", "Argo CD Sync Policies & Drift", "Per-app Synced/Healthy status, auto-sync & deployed revision", openArgoSyncPoliciesModal],
    ["GitOps", "Argo CD Shadow-IT Unmanaged Detector", "Detect workloads running outside Argo CD GitOps ownership", openArgoUnmanagedModal],
    ["GitOps", "GitLab Repository Privacy Hygiene", "Verify zero accidental public repository leaks", openGitLabHygieneModal],
    ["GitOps", "GitLab Branch Hygiene Audit", "Stale & merged branch counts across active projects", openGitLabBranchesModal],
    ["GitOps", "GitLab CI Queue & Concurrency", "Active running/queued pipelines & recent pass-rate telemetry", openGitLabCiQueueModal],
    ["Observability", "Observability Pipeline Coverage (5/5)", "Verify Prometheus, Alertmanager, Loki/ES, Tracing & Control Plane", openObsCoverageModal],
    ["Observability", "Prometheus Slow Exporters & Scrape Latency", "Slowest scrape_duration_seconds targets & sample counts", openPromScrapeLatencyModal],
    ["Observability", "Prometheus Rule Eval Latency", "Slowest rule groups, interval overruns & eval failures", openPromRuleLatencyModal],
    ["Observability", "Prometheus Rules Health & Errors", "Inspect all loaded rules for health!=ok, lastError & states", openPromRulesHealthModal],
    ["Observability", "Prometheus TSDB 1h Series Churn", "1h series creation/removal churn & symbol table MiB", openPromChurnModal],
    ["Observability", "Prometheus Ingestion & Query Rate", "Live samples/sec ingestion rate and PromQL queries/sec", openPromIngestionModal],
    ["Observability", "Prometheus TSDB Storage Health", "Head chunks, compaction health & WAL status", openPromTsdbModal],
    ["Observability", "Prometheus TSDB WAL & Compactions", "WAL corruptions, failed compactions & storage blocks GiB", openPromWalHealthModal],
    ["Observability", "Prometheus Targets Triage", "Down/unhealthy scrape targets & error reasons", openPromTargetsHealthModal],
    ["Observability", "Prometheus Exporter Matrix (Up/Down)", "Per-job exporter up/down target counts & availability %", openPromJobsUpModal],
    ["Observability", "Prometheus Go Runtime & RSS", "Goroutines, RSS MiB, GC pause rate & concurrent query slots", openPromRuntimeModal],
    ["Observability", "Prometheus Rule Interval Budgets", "Rule group evaluationTime vs interval % headroom profiler", openPromRuleGroupsModal],
    ["Observability", "Prometheus 24h Queries & TSDB Span", "24h PromQL query volume, HTTP 5xx errors & retention span days", openPromQueryErrorsModal],
    ["Observability", "Prometheus Top 15 Metric Families", "Highest-cardinality metric families driving TSDB RAM & disk", openPromMetricFamiliesModal],
    ["Observability", "Prometheus Scrape Pool Matrix", "Active scrape_job pool sizes & discovered target distribution", openPromScrapePoolsModal],
    ["Observability", "Prometheus Pending & Firing Alerts", "Early-warning pending alerts before firing notifications", openPromAlertsStateModal],
    ["Observability", "Alert Domain Coverage Matrix", "Alert rule coverage across 7 operational domains", openAlertCoverageModal],
    ["Observability", "Alertmanager Routing Tree", "Receivers, group_by, repeat_interval & inhibit rules", openAlertRoutingModal],
    ["Observability", "Alertmanager Delivery Profiler", "24h notification sent vs failed counts by integration", openAlertsDeliveryModal],
    ["Observability", "Alertmanager Mute Intervals & Inhibit Rules", "Inspect mute_time_intervals, inhibit_rules & repeat timers", openAlertMuteIntervalsModal],
    ["Observability", "Alertmanager Active Silences Audit", "Review active/expired alert silences and creators", openSilencesAuditModal],
    ["Observability", "Alertmanager Engine & Reload Health", "Config-reload status, active/suppressed/invalid alert counters", openAlertmanagerHealthModal],
    ["Observability", "Alertmanager Server Resources", "RSS MiB, Go goroutines, cluster members & HTTP request rate", openAmResourcesModal],
    ["Observability", "Alertmanager Delivery Latency SLA", "24h P95 notification latency ms, sent count & failure rate", openAlertNotifyLatencyModal],
    ["Observability", "Alertmanager Silences 24h Forecast", "Active/pending/expired silences & upcoming 24h un-mute alerts", openSilencesForecastModal],
    ["Observability", "Prometheus Pod Scrape Annotations", "Inventory of prometheus.io/scrape annotated pods", openScrapeAnnotationsModal],
    ["Observability", "Observability Stack RAM & Series", "Prometheus/Grafana/AM memory footprint & active series per GiB", openMetricsHealthModal],
    ["Observability", "Prometheus Scrape Cardinality", "Per-job samples scraped, samples/target ratio & ingestion budget %", openScrapeCardinalityModal],
    ["Observability", "Prometheus Per-Job Scrape SLA", "Max/avg scrape duration ms & scrape_series_added churn per job", openPromTargetsLatencyModal],
    ["Observability", "Prometheus TSDB Compactions & Slots", "Compaction count/failures, avg duration, blocks & query concurrency", openPromWalCompactionsModal],
    ["Observability", "Prometheus Relabeling & Drops", "Per-job scraped vs post-relabeling samples & target availability", openPromTargetsHealthSummaryModal],
    ["Observability", "Prometheus 24h Series Churn", "Head series/chunks, symbol table MiB & 24h series creation ratio", openPromSeriesChurnModal],
    ["Observability", "Prometheus Alert/Rec Rules Mix", "Alerting vs recording rule inventory, severities & firing states", openPromAlertRulesSummaryModal],
    ["Observability", "Prometheus Targets by Namespace", "Up/down scrape targets & sample volume per Kubernetes namespace", openPromScrapeTargetsByNsModal],
    ["Observability", "Prometheus 24h Scrape SLA", "24-hour avg_over_time(up[24h]) availability % per scrape job", openPromTargetsDownHistoryModal],
    ["Observability", "Prometheus TSDB Blocks & Span", "Persisted TSDB blocks GiB, retention span days & WAL integrity", openPromWalSizeModal],
    ["Observability", "Prometheus -> AM Discovery", "Active Alertmanager endpoints & 24h dropped alert batch watchdog", openPromAlertmanagerStatusModal],
    ["Observability", "Prometheus HTTP API 24h Load", "24h request volume & 5xx errors grouped by Prometheus HTTP handler", openPromHttpRequestsModal],
    ["Observability", "Prometheus TSDB Head Efficiency", "RSS KiB/series, chunks/series, symbol table MiB & 1h append rate", openPromTsdbHeadEfficiencyModal],
    ["Observability", "Prometheus 24h Rule Eval Errors", "24h rule evaluation failures, missed iterations & slowest group evals", openPromRuleEvalFailuresModal],
    ["Observability", "Prometheus Scrape Sample Limits", "Max samples scraped per single target vs post-relabeling kept total", openPromScrapeSampleLimitsModal],
    ["Observability", "Prometheus Relabel Reduction %", "Per-job scraped vs post-relabel kept samples & cardinality drop %", openPromTargetsRelabelEfficiencyModal],
    ["Observability", "Prometheus Scrape Duration ms", "Per-job max & avg scrape_duration_seconds slow-exporter profiler", openPromTargetsScrapeIntervalsModal],
    ["Observability", "Blackbox Live TLS 1.3 & HTTP/2", "Live TLS protocol versions & HTTP/2 adoption across public endpoints", openBlackboxTlsVersionsModal],
    ["Observability", "Blackbox Probe Latency Top", "Live synthetic HTTP/HTTPS probe latency (ms), status & UP/DOWN rank", openBlackboxProbeLatencyTopModal],
    ["Observability", "Go Platform Runtime Profiler", "Live goroutines, Go heap alloc MiB & open FDs across scraped Go jobs", openPromGoGoroutinesMemModal],
    ["Observability", "Prometheus Job UP/DOWN Matrix", "Per-job UP vs DOWN scrape target availability % across all jobs", openPromTargetsByJobHealthModal],
    ["Observability", "Prometheus WAL & Compactions", "TSDB WAL truncations, compactions, failure counters & head GCs", openPromWalReplayAndHeadModal],
    ["Observability", "Prometheus Active Alerts List", "Live ALERTS firing & pending table grouped by severity & namespace", openPromAlertRulesFiringListModal],
    ["Observability", "CoreDNS RCodes & Query Types", "5m NOERROR/NXDOMAIN/SERVFAIL rates & A/AAAA/PTR query type split", openCorednsRcodesAndTypesModal],
    ["Observability", "Traefik 24h HTTP Status Codes", "24h Ingress request volume by HTTP status code & 5xx error share", openTraefikEntrypoint24hCodesModal],
    ["Observability", "Prometheus Cardinality by Job", "Live scraped samples per scrape job & ingestion share % profiler", openPromCardinalityByJobModal],
    ["Observability", "Prometheus Targets DOWN Watch", "Zero-blindspot scrape target UP/DOWN watchdog across all exporters", openPromTargetsDownWatchModal],
    ["Observability", "Prometheus TSDB Series Churn", "Active head series, chunks & 5m series creation/removal churn rate", openPromSeriesChurnRateModal],
    ["Observability", "Prometheus TSDB Disk Blocks", "On-disk TSDB blocks GiB, block count & compaction/WAL failure watch", openPromStorageBlocksWatchModal],
    ["Observability", "Prometheus Rule Group Latency", "Alert & recording rule group evaluation duration ms & rule counts", openPromRuleGroupsDurationModal],
    ["Observability", "Blackbox HTTP Status Ledger", "Live synthetic HTTP status codes, UP/DOWN & latency across endpoints", openBlackboxHttpStatusMatrixModal],
    ["Observability", "Prometheus HTTP API Rate", "5m live request rate across /api/v1/query, query_range & /metrics", openPromHttpRequestsRateModal],
    ["Observability", "Prometheus Per-Job Scrape Watch", "Per-job target UP/DOWN counts & max scrape_duration_seconds latency", openPromScrapeErrorsWatchModal],
    ["Observability", "Platform Go GC & Heap Profiler", "5m Go GC pause time (ms/s) & live heap-in-use (MiB) across Go jobs", openPromGoGcPauseWatchModal],
    ["Observability", "Platform Process FDs & RSS", "Scraped service open file descriptor saturation % & resident RAM MiB", openPromProcessFdsAndMemModal],
    ["Observability", "Prometheus SD Target Pools", "Service-discovery discovered target counts across all scrape pools", openPromTargetsScrapePoolSizesModal],
    ["Observability", "Prometheus TSDB Retention Span", "Live retention days span, loaded block count & disk storage budget", openPromTsdbRetentionWatchModal],
    ["Observability", "Prometheus TSDB Head Ingestion", "5m head samples appended/s, chunks created/s & symbol table RAM MiB", openPromWalSizeAndSamplesModal],
    ["Observability", "Prometheus Scrape Jitter Ratio", "Per-job max vs avg scrape_duration_seconds spike & timeout headroom", openPromTargetsScrapeTimeoutHeadroomModal],
    ["Observability", "Prometheus Targets Up % by NS", "Live scraped targets count & UP availability % per Kubernetes namespace", openPromTargetsByNamespaceModal],
    ["Observability", "Top 25 Noisiest Prom Targets", "Individual exporter instances ranked by scraped sample cardinality", openPromTargetsScrapeSamplesTopModal],
    ["Observability", "Alertmanager Integration Ledger", "Notification sent & failed totals per receiver integration channel", openPromAlertmanagerNotificationsRateModal],
    ["Observability", "Prometheus New Series Churn", "Per-job scrape_series_added cardinality explosion watchdog", openPromTargetsScrapeSeriesAddedModal],
    ["Observability", "Top 25 Post-Relabel Targets", "Heaviest Prometheus exporter instances by post-relabel kept samples", openPromTargetsPostRelabelTopModal],
    ["Observability", "Prometheus Relabel Drop Savings", "Per-job raw vs post-relabel kept samples & cardinality reduction %", openPromTargetsScrapeRelabelDropsModal],
    ["Host", "Deep Node Inspector", "Kubelet/kernel versions, memory/disk/PID pressure & allocatable", openNodesDetailModal],
    ["Host", "Bare-Metal Linux CPU Mode Breakdown", "5m user, system, iowait, steal, and idle breakdown", openHostCpuBreakdownModal],
    ["Host", "Bare-Metal Memory Breakdown", "Active RAM, page cache, slab & available GiB", openHostMemBreakdownModal],
    ["Host", "Bare-Metal Memory Pressure & Writeback", "Dirty pages, swap usage, major page faults & PSI memory stalls", openHostMemoryPressureModal],
    ["Host", "Bare-Metal Disk I/O & Queue Depth", "Block device read/write MiB/s, util %, and in-flight queue", openHostDiskIoModal],
    ["Host", "Bare-Metal Filesystems & Inodes", "Mountpoint space % and inode exhaustion audit", openHostFilesystemsModal],
    ["Host", "Bare-Metal NICs & Packet Drops", "Physical interface Mbps throughput and RX/TX drop counters", openHostNicsModal],
    ["Host", "Bare-Metal Linux TCP Socket States", "Established, TIME_WAIT, orphan sockets & 5m retransmit rate", openHostTcpStatesModal],
    ["Host", "Bare-Metal Softnet & ARP Stack", "Softnet packet drops, squeeze rate, ARP entries & sockets used", openHostNetStackModal],
    ["Host", "Bare-Metal Read-Only Mount Guard", "Detects ext4/xfs read-only remounts & filesystem device errors", openHostRoMountsModal],
    ["Host", "Bare-Metal 7d OOM & Slab Watchdog", "7-day kernel OOM kills, slab/reclaimable GiB & page tables", openHostOomWatchdogModal],
    ["Host", "Bare-Metal CPU Freq & Throttles", "Live MHz clock vs turbo max & 24h hardware thermal throttles", openHostCpuFreqModal],
    ["Host", "Bare-Metal Clocksource & OS", "Active kernel clocksource (TSC/HPET), kernel release & OS identity", openHostClocksourceModal],
    ["Host", "Bare-Metal Disk Headroom (30d)", "Physical mountpoint free GiB, used % & 30-day fill forecast", openHostDiskHeadroomModal],
    ["Host", "Bare-Metal Conntrack & IPv4 PPS", "Conntrack table %, IPv4 in/out packet rates & UDP sockets", openHostEphemeralPortsModal],
    ["Host", "Bare-Metal Memory Commit Ratio", "Kernel Committed_AS vs CommitLimit % & MemAvailable GiB", openHostCommitRatioModal],
    ["Host", "Bare-Metal Swap & Page-Faults", "Swap usage %, 5m page-in/page-out rate & thrash watchdog", openHostSwapActivityModal],
    ["Host", "Bare-Metal IRQ & SoftIRQ Vectors", "CPU IRQ/SoftIRQ overhead % & NET_RX/TIMER/BLOCK/RCU rates", openHostInterruptsModal],
    ["Host", "Bare-Metal Disk Await Latency", "Physical NVMe/SSD read & write await ms + IOPS breakdown", openHostDiskLatencyModal],
    ["Host", "Bare-Metal 1h TCP Error Watchdog", "1h TCP retransmit ratio %, listen overflows, timeouts & UDP errors", openHostTcpErrorsModal],
    ["Host", "Bare-Metal Disk Bandwidth (MiB/s)", "5m physical block device read/write MiB/s & merged I/O profiler", openHostIoBandwidthModal],
    ["Host", "Bare-Metal Socket Pool & Dirty RAM", "TCP/UDP socket pool, TIME_WAIT, dirty page cache MiB & open FDs", openHostTcpBuffersModal],
    ["Host", "Bare-Metal Per-Core CPU Balance", "Per-CPU-thread 5m busy % & hot-core scheduling skew profiler", openHostCpuLoadBalanceModal],
    ["Host", "Bare-Metal Linux PSI Pressure", "Kernel Pressure Stall Information (CPU, Memory & I/O waiting/full %)", openHostKernelPressureModal],
    ["Host", "Bare-Metal NIC 24h Errors/Drops", "Physical NIC RX/TX hardware errors, drops & link carrier watchdog", openHostNetworkErrorsModal],
    ["Host", "Bare-Metal Kernel Meminfo Map", "AnonPages, PageCache, Slab Reclaimable/Unreclaimable, Shmem & PTEs", openHostMemoryAllocatorModal],
    ["Host", "Bare-Metal Scheduler & Load/Core", "5m context switches/s, forks/s, runnable/blocked procs & load/core", openHostContextSwitchesModal],
    ["Host", "Bare-Metal 24h Disk Fill Runway", "Physical mountpoint 24h GiB growth delta & days-to-85%-full forecast", openHostDiskSpaceTrendsModal],
    ["Host", "Bare-Metal Uptime & Kernel Boot", "Continuous uptime days, ISO boot timestamp & >90d reboot-drift check", openHostUptimeBootAuditModal],
    ["Host", "Bare-Metal 1h CPU & IOWait", "1-hour sustained user/system/iowait/steal/idle bare-metal CPU profile", openHostCpuStealIowaitModal],
    ["Host", "Bare-Metal Inode Exhaustion Guard", "Physical mountpoint total/used/free inode counts & saturation %", openHostDiskInodesDetailModal],
    ["Host", "Bare-Metal NIC 1h/24h Bandwidth", "1h sustained RX/TX Mbps & 24h cumulative GiB transferred per NIC", openHostNetworkThroughput1hModal],
    ["Host", "Bare-Metal Kernel Ceilings", "Live conntrack, file descriptors & entropy vs hard kernel limits", openHostKernelLimitsModal],
    ["Host", "Bare-Metal VMStat Paging", "5m minor/major page faults, pgpgin/pgpgout & active memory ratio %", openHostVmstatPagingModal],
    ["Host", "Bare-Metal Disk Busy % & Queue", "Physical block device 5m busy utilization % & in-flight I/O queue", openHostDiskQueueUtilizationModal],
    ["Host", "Bare-Metal Hardware Thermals", "Physical hwmon °C sensors & critical thermal headroom per chip", openHostCpuTemperaturesPowerModal],
    ["Host", "Bare-Metal NTP Precision/Drift", "Kernel timex clock sync status, offset ms & estimated error bounds", openHostTimeNtpDriftModal],
    ["Host", "Bare-Metal Per-Core CPU Freq", "Per-core scaling MHz, turbo ceiling % & 24h thermal throttles", openHostCpuFrequencyGovernorModal],
    ["Host", "Bare-Metal Kernel Mem Regions", "Mapped, VmallocUsed, KernelStack, Unevictable & Mlocked MiB", openHostMemoryFragmentationNumaModal],
    ["Host", "Bare-Metal Physical Mounts Guard", "Physical mountpoint RO remount, device error & open FD watchdog", openHostFilesystemReadonlyErrorsModal],
    ["Host", "Bare-Metal TCP Retransmit Ratio", "5m TCP retransmit ratio %, 24h InErrs, Timeouts & ListenOverflows", openHostNetworkTcpRetransmitsDetailModal],
    ["Host", "Bare-Metal Disk & Inode Guard", "Combined physical mountpoint space used % & inode saturation %", openHostDiskInodePressureSummaryModal],
    ["Host", "Bare-Metal Scheduler Ctx/Forks", "5m context switches/s, process forks/s, runnable & blocked procs", openHostCpuContextSwitchRateModal],
    ["Host", "Bare-Metal Physical NIC Mbps", "Physical NIC 5m RX/TX Mbps bandwidth & UP/DOWN carrier state", openHostNetworkInterfaceBandwidthModal],
    ["Host", "Bare-Metal Entropy & Load/Core", "Kernel CSPRNG entropy pool % & normalized 1m/5m/15m load per core", openHostKernelEntropyAndLoadModal],
    ["Host", "Bare-Metal Disk IOPS & Await", "Physical block device 5m read/write IOPS & average I/O await ms", openHostDiskIoLatencySummaryModal],
    ["Host", "Bare-Metal Kernel & Boot Age", "Linux kernel uname release, x86_64 arch, boot UTC & uptime days", openHostSystemdAndBootAgeModal],
    ["Host", "Bare-Metal RAM & Swap Free %", "Physical RAM free headroom GiB/%, Swap total/used GiB & pressure", openHostMemorySwapAndZramModal],
    ["Host", "Bare-Metal Filesystem Types", "Mounted host filesystem inventory grouped by fstype & GiB capacity", openHostDiskFilesystemTypesModal],
    ["Host", "Bare-Metal Disk MiB/s Top", "Physical block device 5m Read + Write MiB/s sustained throughput", openHostDiskThroughputIopsTopModal],
    ["Host", "Bare-Metal Kernel Socket Pool", "sockets_used, TCP_inuse, TIME_WAIT, TCP_orphan & UDP_inuse counts", openHostNetworkSocketStatesModal],
    ["Host", "Bare-Metal 5m CPU Mode Split", "Live 5m user, system, iowait, irq, softirq & idle % across cores", openHostCpuUserSysIowaitRatioModal],
    ["Host", "Bare-Metal Free Disk GiB Map", "Physical mountpoint free GiB, total GiB, used % & block device map", openHostDiskSpaceFreeGibModal],
    ["Host", "Bare-Metal Mem Active/File Split", "Active/Inactive anonymous heap vs file-backed page cache & Dirty MiB", openHostMemoryActiveInactiveSplitModal],
    ["Host", "Bare-Metal CPU SoftIRQ & Steal", "5m kernel IOWait, SoftIRQ, IRQ & hypervisor CPU steal watchdog", openHostCpuSoftirqStealWatchModal],
    ["Host", "Bare-Metal Disk Queue & Util %", "Whole-disk NVMe/SATA/MD in-flight I/O queue depth & 5m busy util %", openHostDiskQueueInFlightWatchModal],
    ["Host", "Bare-Metal NIC Carrier & Errors", "Physical Ethernet link carrier state & 24h RX/TX hardware error watch", openHostNetworkInterfaceErrorsWatchModal],
    ["Host", "Bare-Metal Page Cache & Slab", "Kernel Cached, Buffers, SReclaimable, SUnreclaim & PageTables GiB", openHostMemoryPageCacheAndSlabModal],
    ["Host", "Bare-Metal Interrupts & Forks", "5m Linux interrupts/s, context switches/s, forks/s & run/blocked procs", openHostCpuInterruptsAndForksRateModal],
    ["Host", "Bare-Metal Mount Space Top", "Physical host mountpoint size GiB, free GiB & fill % pressure watch", openHostFilesystemSpacePressureTopModal],
    ["Host", "Bare-Metal TCP Estab & TIME_WAIT", "Live TCP CurrEstab, TIME_WAIT, orphan sockets & UDP in-use counters", openHostNetworkTcpEstablishedAndTwModal],
    ["Host", "Bare-Metal Disk Read/Write MiB/s", "5m live block device read & write MiB/s I/O throughput profiler", openHostDiskReadWriteBytesRateModal],
    ["Host", "Bare-Metal Load Per-Core Ratio", "1m/5m/15m Linux load averages normalized by logical CPU core count", openHostCpuLoadPerCoreRatioModal],
    ["Host", "Bare-Metal NIC Speed & MTU", "Physical Ethernet negotiated link speed (Gbps), MTU bytes & carrier", openHostNetworkInterfaceSpeedAndMtuModal],
    ["Host", "Bare-Metal VMStat Page Faults", "5m Linux kernel page faults/s, major faults/s & block page-ins/outs", openHostMemoryVmstatPageFaultsModal],
    ["Host", "Bare-Metal Per-Core Utilization Skew", "5m utilization % per logical CPU thread & hot-core imbalance skew", openHostCpuPerCoreBalanceModal],
    ["Host", "Bare-Metal Block Device IOPS", "5m live NVMe/SATA/MD Read & Write IOPS top consumer profiler", openHostDiskIopsReadWriteTopModal],
    ["Host", "Bare-Metal Dirty & Writeback", "Kernel Dirty pages, Writeback, Mapped, Unevictable & Mlocked RAM MiB", openHostMemoryDirtyWritebackWatchModal],
    ["Host", "Bare-Metal TCP Retransmits Rate", "5m TCP OutSegs, RetransSegs ratio %, InErrs & ListenDrops watchdog", openHostNetworkTcpRetransmitsRateModal],
    ["Host", "Bare-Metal Commit & Swap Watch", "Kernel Committed_AS overcommit %, Available RAM GiB & Swap usage", openHostMemorySwapAndCommittedWatchModal],
    ["Host", "Bare-Metal Whole-Disk Await Top", "5m whole-device NVMe/SATA/MD Read & Write average I/O await (ms)", openHostDiskAwaitLatencyTopModal],
    ["Host", "Bare-Metal NIC RX/TX Mbps", "5m live physical Ethernet NIC receive & transmit bandwidth profiler", openHostNetworkInterfaceRxTxMbpsModal],
    ["Governance", "850 OpenAPI / 660 MCP / 503-Hub Seal", "SHA-256 executive attestation sealing 850 OpenAPI paths & 503 Hub audits", openSeal850Modal],
    ["Compute", "Pod Termination Grace Period Audit", "Per-namespace <10s abrupt-kill vs 30s default vs >60s drain-blocking pods", openPodTerminationGracePeriodAuditModal],
    ["Security", "Pod hostNetwork Isolation Matrix", "Per-namespace Running pod spec.hostNetwork audit (system vs app)", openPodHostNetworkMatrixModal],
    ["Storage", "PVC VolumeMode (FS vs Block) Matrix", "Per-namespace Filesystem vs Block PVC volumeMode & requested GiB", openPvcVolumeModeMatrixModal],
    ["Host", "Bare-Metal Context Switches & Procs", "5m kernel context switches/s, runnable/blocked procs & open FDs", openHostCpuContextSwitchesAndProcsModal],
    ["Compute", "Pod DNS Policy Matrix", "Per-namespace ClusterFirst, HostNet, Default & None dnsPolicy audit", openPodDnsPolicyMatrixModal],
    ["Security", "Pod AppArmor Confinement Matrix", "Per-namespace AppArmor profile coverage & Unconfined detector", openPodApparmorProfileMatrixModal],
    ["Network", "Service Ports & Protocols Matrix", "Per-namespace Service TCP/UDP/SCTP ports & port naming hygiene", openServicePortProtocolsMatrixModal],
    ["Observability", "Top 25 Slowest Scrape Targets", "Prometheus targets ranked by scrape_duration_seconds (ms)", openPromTargetsScrapeDurationTopModal],
    ["Host", "Bare-Metal Kernel Sockstat Summary", "Linux kernel TCP inuse/tw/alloc, UDP inuse & total sockets used", openHostNetworkSocketStatesSummaryModal],
    ["Compute", "Pod Tolerations Coverage Matrix", "Per-namespace wildcard Exists vs custom vs default tolerations", openPodTolerationsCoverageMatrixModal],
    ["Security", "Pod hostPath ReadOnly Matrix", "Per-namespace hostPath volumeMounts readOnly vs writable audit", openPodHostpathReadonlyMatrixModal],
    ["Storage", "PVC Phase & Age Health Summary", "Per-namespace Bound/Pending/Lost PVC phase & oldest age (days)", openPvcPhaseAndAgeSummaryModal],
    ["Observability", "Prometheus Per-Job Up Ratio %", "Per-job scrape target availability (up vs total targets)", openPromTargetsUpRatioByJobModal],
    ["Host", "Bare-Metal Buffers & Cached RAM", "Kernel MemTotal, Free, Buffers, Cached, Active & Inactive GiB", openHostMemoryBuffersAndCachedRatioModal],
    ["Compute", "Container :latest Tag Matrix", "Per-namespace :latest / untagged vs pinned semver & digest images", openPodImageTagLatestMatrixModal],
    ["Security", "Pod UserNS (hostUsers:false)", "Per-namespace Kubernetes User Namespaces isolation adoption", openPodIpcUtsUsernsMatrixModal],
    ["Network", "Service externalIPs & LB Watch", "CVE-2020-8554 externalIPs guardrail, LoadBalancer & NodePort", openServiceExternalIpsWatchModal],
    ["Observability", "Prometheus SD Targets per Pool", "Discovered targets count per Prometheus scrape SD config pool", openPromTargetsScrapePoolTargetsModal],
    ["Host", "Bare-Metal Disk I/O Busy %", "5m whole-device NVMe/SATA/MD I/O busy % & weighted queue", openHostDiskUtilizationBusyPctTopModal],
    ["Compute", "Top 25 Containers by Env Count", "Rank Running containers by env & envFrom config sprawl", openPodEnvVarsCountTopModal],
    ["Security", "Container capabilities.add Watch", "Per-namespace risky Linux capabilities added (system vs app)", openPodCapabilitiesAddWatchModal],
    ["Storage", "PVCs by StorageClass & GiB", "Cluster PVCs aggregated by StorageClass, Bound status & GiB", openPvcStorageclassReclaimWatchModal],
    ["Observability", "Prom Job Scrape Duration & Volume", "Per-job avg scrape duration (ms) & total scraped samples", openPromTargetsScrapeIntervalAuditModal],
    ["Host", "Bare-Metal CPU Mode Breakdown", "5m Linux user, system, iowait, irq, softirq, steal & idle %", openHostCpuSoftirqAndStealWatchModal],
    ["Compute", "Container terminationMessagePolicy", "Per-namespace FallbackToLogsOnError vs File crash-log policy", openPodTerminationMessagePolicyAuditModal],
    ["Security", "Container procMount Hardening", "Per-namespace Default masked vs Unmasked /proc mount detector", openPodProcMountAndMaskedPathsModal],
    ["Network", "Ingress Security Annotations", "Per-namespace cert-manager issuer & Traefik middleware coverage", openIngressAnnotationsSecurityMatrixModal],
    ["Observability", "Prometheus TSDB Head & Compactions", "Active head series, chunks, compactions & failure watchdog", openPromTsdbHeadSeriesAndChunksModal],
    ["Host", "Bare-Metal NIC Errors & Drops", "5m physical Ethernet NIC RX/TX error & packet drop watchdog", openHostNetworkInterfaceErrorsAndDropsModal],
    ["Governance", "Loop 750 Landmark Seal", "SHA-256 executive attestation sealing 880 OpenAPI / 690 MCP / 533-Hub", openSealLoop750Modal],
    ["Compute", "Container Cmd & Args Overrides", "Per-namespace custom command, args & workingDir override map", openPodWorkingDirAndArgsAuditModal],
    ["Security", "Container Explicit UID 0 Watch", "Per-namespace explicit runAsUser: 0 (root UID) watchdog", openPodRunasUserZeroWatchModal],
    ["Storage", "Longhorn Node Storage Pool", "Longhorn storage capacity, used, reserved GiB & utilization %", openLonghornReplicaHealthRatioModal],
    ["Host", "Bare-Metal Filesystem Inodes", "Mounted ext4/xfs filesystem inode utilization % pressure watch", openHostFilesystemInodePressureTopModal],
    ["Compute", "Container Requests Coverage", "Per-namespace CPU+RAM explicit requests coverage ratio matrix", openPodResourceRequestsRatioMatrixModal],
    ["Security", "Pod hostAliases (/etc/hosts)", "Per-namespace static /etc/hosts override & DNS drift watchdog", openPodHostAliasesAuditModal],
    ["Network", "Service Headless vs ClusterIP", "Per-namespace clusterIP=None vs standard ClusterIP distribution", openServiceHeadlessVsClusteripMatrixModal],
    ["Observability", "Prom 15s Scrape Timeout Budget", "Per-job max scrape duration % of 15s scrape timeout budget", openPromTargetsScrapeTimeoutPctModal],
    ["Host", "Bare-Metal AnonPages & Shmem", "Kernel AnonPages, /dev/shm Shmem, PageTables & KernelStack GiB", openHostMemoryAnonAndShmemWatchModal],
    ["Governance", "700 Live MCP Tools Seal", "SHA-256 executive attestation sealing 700 Live MCP / 890 OpenAPI / 543-Hub", openSeal700McpModal],
    ["Compute", "Container Registry Domains", "Running container image inventory grouped by registry host domain", openPodImageRegistryDomainsModal],
    ["Security", "Pod Secret Mounts ReadOnly", "Per-namespace secret volumeMounts readOnly: true hardening audit", openPodReadonlySecretMountsModal],
    ["Storage", "PVC Capacity Tier Histogram", "Cluster PVC size distribution from <=1Gi up to >200Gi tiers", openPvcCapacityBucketsHistogramModal],
    ["Observability", "Prom Per-Job Scrape Errors", "Per-job down Prometheus targets (up == 0) & fleet error rate %", openPromTargetsScrapeErrorsRateModal],
    ["Compute", "Liveness Thresholds & Timeouts", "Per-namespace livenessProbe failureThreshold & timeoutSeconds", openPodStartupAndLivenessThresholdsModal],
    ["Security", "Pod hostPath Root Exposure", "Sensitive host-root (/etc, /proc, /sys, sockets) hostPath watch", openPodHostpathRootExposureModal],
    ["Network", "Ingress Backend Port Types", "Per-namespace named vs numeric backend ports & TLS secretName", openIngressBackendPortTypesModal],
    ["Observability", "Prom Scrape Staleness Watch", "Per-job lag in seconds since last Prometheus sample ingestion", openPromTargetsScrapeStalenessWatchModal],
    ["Host", "Bare-Metal Disk Read/Write MB/s", "5m whole-device NVMe/SATA/MD Read & Write throughput profiler", openHostDiskReadWriteThroughputMbsModal],
    ["Governance", "HISTORIC 900 OpenAPI / 710 MCP Seal", "SHA-256 executive attestation sealing 900 OpenAPI / 710 MCP / 553-Hub", openSeal900Modal],
    ["Compute", "Pod Container Count Histogram", "Per-namespace 1, 2 (sidecar), 3+ containers & initContainers map", openPodContainerCountHistogramModal],
    ["Security", "Pod fsGroup Policy Matrix", "Per-namespace fsGroup & OnRootMismatch fast-mount adoption", openPodFsgroupPolicyMatrixModal],
    ["Storage", "PVC Labels & Annotations Hygiene", "Per-namespace PVC app-ownership labeling & metadata audit", openPvcLabelsAndAnnotationsHygieneModal],
    ["Host", "Bare-Metal Load Avg / Core", "1m/5m/15m Linux load averages normalized per logical CPU core", openHostCpuLoadAveragePerCoreModal],
    ["Compute", "Deployment Rolling Strategy", "Per-namespace maxUnavailable=0 zero-downtime vs Recreate audit", openDeploymentMaxSurgeUnavailableAuditModal],
    ["Security", "Container Explicit runAsGroup", "Per-namespace explicit non-root GID vs GID 0 vs unspecified", openPodRunasGroupAndFsgroupAuditModal],
    ["Network", "Endpoints HA Fan-Out Ratio", "Per-namespace >=2 HA balanced vs single vs zero ready endpoints", openServiceEndpointsBalanceRatioModal],
    ["Observability", "Prom Kept Series Share by Job", "Per-job post-relabel kept time-series % share cardinality", openPromTargetsScrapeSeriesPerJobModal],
    ["Host", "Bare-Metal TCP Estab & Opens", "Kernel TCP CurrEstab, Active/Passive Opens/s & In/Out Segs/s", openHostNetworkTcpEstabAndListenWatchModal],
    ["Compute", "StatefulSet VCTs & Projected GiB", "Per-namespace volumeClaimTemplates, GiB & podManagementPolicy", openStatefulsetVolumeClaimTemplatesModal],
    ["Security", "Pod Projected Volume Sources", "Bound SA token, configMap, secret & downwardAPI projections", openPodProjectedVolumeSourcesModal],
    ["Network", "Ingress Host TLS SAN Coverage", "Routed hostnames matched against explicit spec.tls[].hosts", openIngressHostTlsSanCoverageModal],
    ["Observability", "Prom Peak Target Samples Spike", "Per-job max single-target scraped samples cardinality watch", openPromTargetsScrapeSampleLimitHeadroomModal],
    ["Host", "Bare-Metal Kernel Slab Memory", "Slab total, SReclaimable & SUnreclaim GiB + reclaimable %", openHostMemorySlabReclaimableRatioModal],
    ["Compute", "DaemonSet UpdateStrategy Audit", "Per-namespace RollingUpdate vs OnDelete & readiness matrix", openDaemonsetUpdateStrategyAuditModal],
    ["Security", "Pod Volume Source Types Audit", "Cluster running pod volumes grouped by source type & share %", openPodVolumeTypesSecurityAuditModal],
    ["Network", "NetworkPolicy Selector Coverage", "Blanket podSelector={} vs targeted selectors & Egress rules", openNetworkpolicyPodSelectorCoverageModal],
    ["Observability", "Prom Job Density & Latency", "Per-job target count, avg samples/target & avg scrape ms", openPromTargetsByScrapeJobHealthModal],
    ["Host", "Bare-Metal UDP & ICMP Rates", "5m Linux kernel UDP datagrams, UDP errors & ICMP packet rates", openHostNetworkUdpAndIcmpRateModal],
    ["Compute", "CronJob Suspend & Concurrency", "Per-namespace CronJob active vs suspended & Forbid policy", openCronjobScheduleAndSuspendAuditModal],
    ["Security", "Unified Pod Kernel Isolation", "Combined hostNet/PID/IPC + hostUsers=false isolation scorecard", openPodHostIpcPidNetSummaryModal],
    ["Storage", "PVC Unbound & Terminating", "Watchdog for Pending/Lost PVCs & stuck deletion finalizers", openPvcUnboundAndTerminatingWatchModal],
    ["Observability", "Prom Series Churn Ratio %", "Per-job scrape_series_added vs scraped samples churn ratio", openPromTargetsScrapeBodyAndMetaModal],
    ["Host", "Bare-Metal Entropy & Uptime", "Kernel CSPRNG entropy pool bits & continuous boot uptime days", openHostCpuEntropyAndBootUptimeModal],
    ["Compute", "Pod imagePullSecrets Coverage", "Per-namespace private registry imagePullSecrets adoption audit", openPodImagePullSecretsCoverageModal],
    ["Security", "Pod ConfigMap Mounts ReadOnly", "Per-namespace configMap volumeMounts readOnly: true audit", openPodReadonlyConfigmapMountsModal],
    ["Network", "Service InternalTrafficPolicy", "Per-namespace Local vs Cluster internalTrafficPolicy & DualStack", openServiceInternalTrafficPolicyModal],
    ["Observability", "Prom Rule Eval Failures Watch", "Per-rule-group evaluation failures & missed iterations watchdog", openPromRuleEvalFailuresWatchModal],
    ["Host", "Bare-Metal ECC, Vmalloc & DirectMap", "Kernel HardwareCorrupted ECC RAM, VmallocUsed & DirectMap GiB", openHostMemoryHugepagesAndVmallocWatchModal],
    ["Governance", "Loop 800 Landmark Seal", "SHA-256 executive attestation sealing 930 OpenAPI / 740 MCP / 583-Hub", openSealLoop800Modal],
    ["Compute", "Top 25 Cumulative Restarts", "Rank Running containers by total cumulative restartCount", openPodRestartCountTopModal],
    ["Security", "Host-Namespace Exemption List", "Exact pods sharing hostNetwork, hostPID or hostIPC (sys vs app)", openPodHostPidIpcNetExemptionsModal],
    ["Storage", "Longhorn Actual vs Provisioned", "Top 25 Longhorn volumes actual disk GiB vs provisioned capacity", openLonghornVolumeActualVsProvisionedModal],
    ["Host", "Bare-Metal Disk Queue & Merges", "In-flight I/O queue depth & 5m merged Read/Write I/O rates", openHostDiskQueueDepthAndMergedIoModal],
    ["Compute", "Pod Priority & Preemption Audit", "Per-namespace system-critical, custom & default priorityClasses", openPodPriorityAndPreemptionAuditModal],
    ["Security", "Pod Sysctls Allowlist Audit", "Running pods kernel sysctls vs Kubernetes safe allowlist", openPodSysctlsAllowlistAuditModal],
    ["Network", "Ingress DefaultBackend Watch", "Per-namespace spec.defaultBackend vs explicit routing rules", openIngressDefaultBackendWatchModal],
    ["Observability", "Prom Up Ratio by Namespace", "Per-namespace Prometheus scrape target availability (up %)", openPromTargetsScrapeUpByNamespaceModal],
    ["Host", "Bare-Metal Kernel Softnet Ring", "5m softnet processed/s, dropped/s & times_squeezed/s RX ring", openHostNetworkSoftnetProcessedAndSqueezedModal],
    ["Governance", "750 Live MCP Tools Seal", "SHA-256 executive attestation sealing 750 Live MCP / 940 OpenAPI / 593-Hub", openSeal750McpModal],
    ["Compute", "Drain-Blocking Pods (>60s)", "Exact Running pods with terminationGracePeriodSeconds > 60s", openPodTerminationGraceOver60sListModal],
    ["Security", "Seccomp Gap Pods List", "Exact Running pods lacking RuntimeDefault/Localhost seccomp", openPodSeccompUnconfinedListModal],
    ["Storage", "Top 25 PVCs by Requested GiB", "Largest cluster PersistentVolumeClaims with class & phase", openPvcStorageCapacityTopModal],
    ["Observability", "Down Prometheus Targets List", "Exact Prometheus targets currently up == 0 across all jobs", openPromTargetsScrapeUpByJobDownListModal],
    ["Compute", "OOMKilled History Watchdog", "Running containers lastState.terminated OOMKilled / Exit-137 scan", openPodOomkilledHistoryWatchModal],
    ["Security", "Effective runAsNonRoot Matrix", "Pod + container override merged runAsNonRoot resolution per NS", openPodNonrootEffectiveMatrixModal],
    ["Network", "Service SessionAffinity & Timeouts", "Per-namespace ClientIP sticky affinity vs stateless None services", openServiceSessionAffinityTimeoutAuditModal],
    ["Observability", "Prom TSDB WAL Durability", "WAL corruptions, truncations, failed truncations & fsync count", openPromTsdbWalCorruptionsAndTruncationsModal],
    ["Host", "Bare-Metal Per-Core Kernel/IRQ", "5m per-core system + irq + softirq % asymmetric IRQ detector", openHostCpuIrqAndStealTopCoresModal],
    ["Governance", "950 OpenAPI / 760 MCP / 603-Hub Seal", "SHA-256 executive attestation sealing 950 OpenAPI 3.1 paths & 600+ Hub audits", openSeal950Modal],
    ["Compute", "Termination Log Fallback Coverage", "Per-namespace Running containers terminationMessagePolicy FallbackToLogsOnError audit", openPodTerminationLogFallbackListModal],
    ["Security", "Effective SeccompProfile Matrix", "Per-namespace container+pod effective RuntimeDefault/Localhost/Unconfined matrix", openPodSeccompExplicitAuditModal],
    ["Storage", "Bound PVC VolumeModes & RWX", "Per-StorageClass Bound PVCs split by Filesystem vs Block mode & total GiB", openPvcBoundVolumeModesSummaryModal],
    ["Host", "Bare-Metal Conntrack Table Ratio", "Linux kernel netfilter conntrack active entries, hard limit & utilization %", openHostNetworkConntrackRatioWatchModal],
    ["Compute", "Evicted & Failed Pods Watchdog", "Cluster-wide inventory of Evicted/Failed pods with reason & message", openPodEvictedAndFailedWatchModal],
    ["Compute", "ImagePull & CrashLoop Watchdog", "Containers stuck in ImagePullBackOff, ErrImagePull or CrashLoopBackOff", openPodImagePullBackoffWatchModal],
    ["Network", "NetworkPolicy Namespace Gaps", "Active Running pod namespaces lacking Kubernetes NetworkPolicies", openNetworkpolicyNamespaceGapsListModal],
    ["Observability", "Alertmanager Silences Summary", "Live active, pending & expired Alertmanager silences via Prometheus", openPromAlertmanagerSilencesSummaryModal],
    ["Host", "Bare-Metal Hardware Thermals (°C)", "All node_hwmon_temp_celsius sensors ranked by peak °C & >=70°C watch", openHostCpuThermalAndThrottleWatchModal],
    ["Compute", "Paused & Stalled Rollouts Watch", "Detect Deployments with spec.paused=true or stalled/unavailable replicas", openDeploymentPausedRolloutsWatchModal],
    ["Security", "PSS capabilities.drop=['ALL'] Audit", "Per-namespace Running containers Linux capabilities.drop=['ALL'] compliance", openPodCapabilitiesDropAllAuditModal],
    ["Network", "LoadBalancer & NodePort Watch", "External IP assignment readiness across LoadBalancer & NodePort Services", openServiceLoadbalancerIngressWatchModal],
    ["Observability", "Prometheus TSDB Compactions", "TSDB compaction totals, failures & block maintenance durability ledger", openPromTsdbCompactionsSummaryModal],
    ["Host", "Bare-Metal Linux VM Page-Faults", "5m major/minor page-fault rates & page-in/page-out thrashing watchdog", openHostMemoryPageFaultsRateWatchModal],
    ["Compute", "StatefulSet Ordering & Strategy", "StatefulSet OrderedReady vs Parallel policy, updateStrategy & readiness", openStatefulsetOrderedVsParallelAuditModal],
    ["Security", "CIS 5.1.6 SA Token Automount Audit", "Per-namespace explicit automountServiceAccountToken=false hardening", openPodAutomountTokenExplicitAuditModal],
    ["Network", "Ingress TLS Secret Presence", "Audit spec.tls secretName coverage across all Kubernetes Ingresses", openIngressTlsSecretPresenceAuditModal],
    ["Observability", "Prom Rule Missed Iterations", "Prometheus alerting/recording rule groups missed evaluation watchdog", openPromRuleGroupMissedIterationsModal],
    ["Host", "Bare-Metal Kernel PageTables & Slab", "Linux kernel PageTables, KernelStack & SUnreclaim non-evictable RAM overhead", openHostMemoryKernelPagetablesOverheadModal],
    ["Compute", "CronJob ConcurrencyPolicy Audit", "Forbid/Replace/Allow concurrencyPolicy & job history limits across CronJobs", openCronjobConcurrencyPolicyAuditModal],
    ["Compute", "ReadinessProbe Coverage Matrix", "Per-namespace Running container readinessProbe coverage for zero-downtime rollouts", openPodReadinessProbeCoverageAuditModal],
    ["Storage", "PVC Access Modes Breakdown", "Cluster PVC counts & requested GiB split by RWO / RWX / ROX / RWOP", openPvcAccessModesBreakdownAuditModal],
    ["Observability", "Prometheus Top 10 HTTP Handlers", "Top 10 Prometheus HTTP API handlers ranked by cumulative request count", openPromHttpRequestsHandlerSummaryModal],
    ["Host", "Bare-Metal Physical NIC Throughput", "5m Rx/Tx KB/s & combined Mbps across physical host NICs (eno1/eno2)", openHostNetworkPhysicalNicThroughputModal],
    ["Compute", "LivenessProbe Coverage Matrix", "Per-namespace Running container livenessProbe self-healing coverage audit", openPodLivenessProbeCoverageAuditModal],
    ["Security", "Privileged Containers Inventory", "Exact list of Running privileged=true containers (system vs app violations)", openPodPrivilegedContainersWatchModal],
    ["Network", "Service Zero-Ready Blackholes", "Selector-backed Services with 0 ready Endpoints dropping traffic", openServiceEndpointPortMismatchWatchModal],
    ["Observability", "Prom TSDB Head Series & Chunks", "Active head series, chunks/series ratio & head GC cardinality watchdog", openPromTsdbHeadSeriesGrowthWatchModal],
    ["Host", "Bare-Metal Context Switches & IRQs", "5m Linux kernel context switches/s, hardware interrupts/s & forks/s", openHostCpuContextSwitchRateWatchModal],
    ["Governance", "Loop 850 Seal (980 API / 790 MCP)", "SHA-256 executive attestation sealing Loop 850 & 633-Audit Hub", openSealLoop850Modal],
    ["Compute", "DaemonSet Tolerations & Coverage", "Control-plane tolerations & desired vs ready node counts across DaemonSets", openDaemonsetTolerationsCoverageAuditModal],
    ["Security", "Pod hostPath Mounts Inventory", "Exact Running pod hostPath mounts flagging sensitive host dirs & app scope", openPodHostpathMountPathsAuditModal],
    ["Storage", "Pending & Lost PVC Age Watch", "Stuck Pending/Lost PersistentVolumeClaims ranked by age in hours", openPvcPendingClaimsAgeWatchModal],
    ["Host", "Bare-Metal TCP TIME_WAIT & Orphans", "Linux kernel TCP TIME_WAIT, orphaned, in-use & allocated socket slab", openHostNetworkTcpTwAndOrphanWatchModal],
    ["Compute", "StartupProbe Adoption Matrix", "Per-namespace startupProbe coverage & liveness-without-startup risk audit", openPodStartupProbeCoverageAuditModal],
    ["Security", "Writable RootFS Containers List", "Exact Running containers with readOnlyRootFilesystem != true (app vs sys)", openPodReadonlyRootfsExplicitAuditModal],
    ["Network", "Headless Services (clusterIP=None)", "Audit Headless Services for selectors & publishNotReadyAddresses", openServiceClusteripNoneAuditModal],
    ["Observability", "Alertmanager Delivery Ledger", "Cumulative Alertmanager notifications sent & failed per integration", openPromAlertmanagerNotificationsTotalModal],
    ["Host", "Bare-Metal Weighted Disk I/O", "Top-10 block devices 5m weighted I/O saturation queue-time watchdog", openHostDiskIoTimeWeightedWatchModal],
    ["Governance", "800 Live MCP Tools Seal", "SHA-256 executive attestation sealing 800 Live MCP / 990 OpenAPI / 643-Hub", openSeal800McpModal],
    ["Compute", "Zero-Secret envFrom Sources", "Per-namespace ConfigMap & Secret envFrom bulk injection counts", openPodContainerEnvfromSourcesAuditModal],
    ["Security", "hostNetwork=true Pods List", "Exact Running pods using hostNetwork=true (system vs workload)", openPodHostnetworkExemptionsListModal],
    ["Storage", "PVC ReclaimPolicy Distribution", "Join PVCs with StorageClasses to audit Retain vs Delete policies", openPvcReclaimPolicyDistributionModal],
    ["Host", "Bare-Metal CPU IOWait & Modes", "5m Linux CPU mode breakdown (User / System / IOWait / Idle %)", openHostCpuIowaitRatioWatchModal],
    ["Compute", "Deployment minReadySeconds Audit", "Rollout soak-time minReadySeconds & progressDeadlineSeconds hygiene", openDeploymentMinReadySecondsAuditModal],
    ["Security", "Pod fsGroup & SupplementalGroups", "Per-namespace fsGroup, OnRootMismatch & supplementalGroups posture", openPodSupplementalGroupsAuditModal],
    ["Network", "Ingress pathType Distribution", "Distribution of Ingress HTTP rule pathType (Prefix/Exact/ImplSpecific)", openIngressPathTypeDistributionModal],
    ["Observability", "Prometheus Scrape p95 Latency", "Fleet-wide scrape_duration_seconds p95, max & avg milliseconds SLA", openPromScrapeDurationP95WatchModal],
    ["Host", "Bare-Metal MemAvailable Headroom", "Linux MemAvailable vs MemTotal & reclaimable page-cache RAM GiB", openHostMemoryAvailableRatioWatchModal],
    ["Governance", "GRAND 1,000 OpenAPI / 810 MCP Seal", "SHA-256 executive attestation sealing 1,000 OpenAPI 3.1 paths & 653-Hub", openSeal1000Modal],
    ["Compute", "Pod QoS Class Breakdown", "Per-namespace Guaranteed, Burstable & BestEffort OOM eviction protection", openPodQosClassBreakdownAuditModal],
    ["Compute", "InitContainer Images & Limits", "Audit Running pod initContainers for :latest tag risk & resource limits", openPodInitContainerImagesAuditModal],
    ["Storage", "Mounted vs Unmounted PVCs", "Cross-join cluster PVCs against Pod mounts to catch orphaned claims", openPvcMountedVsUnmountedAuditModal],
    ["Observability", "Prom TSDB Head Chunks Churn", "Active head chunks, created/removed totals & chunks-per-series ratio", openPromTsdbHeadChunksRatioModal],
    ["Compute", "Volume subPath Reload Audit", "Running containers using volumeMounts subPath (ConfigMap reload caveats)", openPodVolumeSubpathUsageAuditModal],
    ["Security", "Immutable @sha256: Digest Audit", "Per-namespace digest-pinned vs mutable :tag container images matrix", openPodImageDigestVsTagAuditModal],
    ["Network", "NetworkPolicy Egress Rules", "Per-namespace NetworkPolicies enforcing Egress vs Ingress-only rules", openNetworkpolicyEgressRulesAuditModal],
    ["Observability", "Prom SD Discovered Targets", "Prometheus Service Discovery discovered targets per scrape config pool", openPromSdDiscoveredTargetsByConfigModal],
    ["Host", "Bare-Metal Open FDs & Entropy", "Linux kernel allocated file-descriptors & cryptographic entropy pool bits", openHostFilefdHeadroomWatchModal],
    ["Compute", "Container Lifecycle Hooks List", "Running containers defining preStop/postStart graceful-drain hooks", openPodContainerLifecycleHooksListModal],
    ["Security", "Missing runAsNonRoot Punch-List", "Exact Running containers lacking effective runAsNonRoot=true (app vs sys)", openPodRunasNonrootExplicitListModal],
    ["Storage", "StorageClass Single-Default Audit", "Default StorageClass hygiene, provisioner, binding mode & expansion", openPvcStorageclassDefaultAuditModal],
    ["Observability", "PromQL Engine Concurrency", "Active concurrent PromQL queries vs max budget & samples evaluated", openPromEngineQueriesConcurrencyModal],
    ["Host", "Bare-Metal L2 ARP Table Watch", "Linux kernel L2 ARP/neighbor table entries per interface (cni0/eno1)", openHostNetworkArpAndNeighWatchModal],
    ["Compute", "Container Env Sources Audit", "Zero-secret Downward API, ConfigMap, Secret & literal env breakdown", openPodEnvValuefromFieldrefAuditModal],
    ["Security", "Missing allowPrivEscalation List", "Exact Running containers lacking allowPrivilegeEscalation=false", openPodAllowPrivEscalationListModal],
    ["Network", "ExternalName Services Guard", "SSRF ExternalName DNS redirect guardrail & Service type distribution", openServiceExternalNameAuditModal],
    ["Observability", "PromQL Engine Slice Ledger", "PromQL inner_eval/prepare/queue/sort counts & query-log status", openPromEngineQueryLogStatusModal],
    ["Host", "Bare-Metal Block Read/Write IOPS", "Top block devices 5m Read & Write completed IOPS (md3/nvme0n1)", openHostDiskReadsWritesCompletedWatchModal],
    ["Compute", "imagePullPolicy=Always List", "Exact Running containers pulling on every restart (rate-limit risk)", openPodContainerImagepullAlwaysListModal],
    ["Security", "RAM emptyDir (tmpfs) Watchdog", "Running pods mounting RAM-backed emptyDir & missing sizeLimit guard", openPodEmptyDirMemoryMediumWatchModal],
    ["Network", "Ingress Duplicate Host+Path Guard", "Cross-namespace Ingress host+path routing collision detector", openIngressDuplicateHostsWatchModal],
    ["Observability", "Prom TSDB Blocks & Retention", "On-disk TSDB blocks loaded & effective historical retention span (days)", openPromTsdbBlocksLoadedSummaryModal],
    ["Host", "Bare-Metal Load vs Logical Cores", "Linux 1m/5m/15m load averages normalized by logical CPU core count", openHostCpuLoadVsCoresWatchModal],
    ["Compute", "Short-Grace (<10s) Pods List", "Running pods with terminationGracePeriodSeconds < 10s (abrupt kill risk)", openPodTerminationGraceZeroListModal],
    ["Security", "Explicit Non-Root runAsGroup", "Per-namespace Running containers explicit non-root GID vs GID 0 audit", openPodRunasGroupExplicitListModal],
    ["Storage", "PVCs Missing StorageClass", "Detect PVCs lacking explicit storageClassName (static/legacy bindings)", openPvcBoundWithoutStorageclassWatchModal],
    ["Observability", "Prom TSDB Symbol-Table Watch", "TSDB symbol-table KiB memory size & head series created/removed churn", openPromTsdbSymbolTableWatchModal],
    ["Host", "Bare-Metal ICMP Errors & Rates", "5m Linux kernel ICMP InErrors, InMsgs & OutMsgs packet rate watchdog", openHostNetworkIcmpErrorsRateWatchModal],
    ["Host", "Bare-Metal Kernel, Conntrack & PSI", "Conntrack saturation, FD usage & CPU/IO PSI pressure", openHostKernelModal],
    ["Host", "Bare-Metal NTP Clock Sync", "Chrony/NTP sync status, offset ms, and host uptime days", openHostTimeSyncModal],
    ["Host", "Bare-Metal Systemd Health & Load", "Failed systemd units detector & per-core 1m/5m/15m load", openHostSystemdModal],
    ["Host", "Bare-Metal Kernel Entropy & Forks", "Entropy bits, context switches/s, fork rate/s & blocked procs", openHostKernelActivityModal],
    ["Host", "Bare-Metal Thermals & FD Headroom", "Hardware hwmon temperatures (C) & kernel file-descriptor %", openHostThermalsFdsModal],
    ["Governance", "Cluster Namespace Lifecycle & PSS Health", "Detect Terminating hangs, empty namespaces & PSS enforce labels", openNamespacesHealthModal],
    ["Governance", "Namespace Resource Density Matrix", "Per-namespace pod density, CPU & RAM footprint", openClusterDensityModal],
    ["Governance", "ResourceQuota Headroom Simulator", "Remaining medium-pod scheduling headroom per quota namespace", openQuotaHeadroomModal],
    ["Governance", "ResourceQuota Saturation Watchdog", "Used/hard % across all ResourceQuota dimensions (>=80% hot)", openQuotasSaturationModal],
    ["Governance", "Namespace LimitRange Guardrails", "Default CPU/RAM LimitRange coverage across workload namespaces", openLimitRangesAuditModal],
    ["Governance", "Quota + LimitRange Matrix", "Combined per-namespace ResourceQuota & LimitRange guardrail coverage", openNamespaceQuotasLimitrangesModal],
    ["Governance", "ConfigMap Usage & Orphan Detector", "Detect unmounted/unused ConfigMaps across namespaces", openConfigMapUsageModal],
    ["Governance", "ISO 27001 Asset Register CMDB", "SHA-256 tamper-evident cluster asset inventory export", openInventoryExportModal],
    ["Governance", "Platform Capabilities Directory", "Full catalog of OpenAPI domains & live MCP capabilities", openCapabilitiesDirModal],
    ["Governance", "Audit Ledger Velocity (24h/7d/30d)", "Append-only SQLite audit velocity, denials & top actions", openAuditVelocityModal],
    ["Governance", "Cluster Events Timeline", "Chronological Normal & Warning cluster event stream", openEventsTimelineModal],
  ].map(([cat, title, desc, run]) => ({ cat, title, desc, run }));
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
          cellPill(sc.runAsNonRoot && sc.readOnlyRootFilesystem && sc.dropAll ? "PSS-Restricted" : "Review SecurityContext", sc.runAsNonRoot && sc.readOnlyRootFilesystem && sc.dropAll ? "ok" : "warn"),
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
          cellPill(rdy.overallStatus || "unknown", rOk ? "ok" : "warn"),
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
      cellPill(v.healthy ? "Connected" : (v.configured ? "Degraded" : "Not Configured"), v.healthy ? "ok" : (v.configured ? "err" : "muted")),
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
        cellPill(r.tls ? "TLS" : "HTTP", r.tls ? "ok" : "warn"),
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
              cellPill(h.present ? "Present" : "Missing", h.present ? "ok" : "warn"),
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
      cellPill(p.ready ? "Ready" : p.phase, p.ready ? "ok" : "warn"),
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
          cellPill(f.category, "muted"),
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
          cellPill(pb.severity, pb.severity === "critical" ? "err" : (pb.severity === "warning" ? "warn" : "ok")),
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
        cellPill(x.category, x.severity === "warn" ? "warn" : (x.category === "gitops" ? "ok" : "info")),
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
        cellPill(r.status, r.status === "Synced" ? "ok" : "warn"),
        r.health ? cellPill(r.health, r.health === "Healthy" ? "ok" : "warn") : "—",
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

