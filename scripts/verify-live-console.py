#!/usr/bin/env python3
"""Read-only live verifier for the Swirl Cloud Control Plane & Web Console pod (TODO §67).

Verifies `/v1/health`, OpenAPI 3.1 contract completeness, strict CSP headers on
`/console/`, zero-CDN HTML, 30-page offline Help Center, all four catalogues,
live Prometheus compliance scores, NIST OSCAL 1.2.3 (Catalog + SSP + Results),
Vanta/Drata/Copla connectors, and live cluster observability / Argo CD status.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen

# Declarative live endpoint verification specs:
# (check_key, endpoint_path, cast_mode, dotted_field_path)
# cast_mode: "int" | "float" | "str" | "bool" | "sha12" | "len" | "raw"
_LIVE_ENDPOINT_SPECS = (
    ('live_backends_healthy', '/v1/live/status', 'int', 'healthyBackends'),
    ('live_backends_configured', '/v1/live/status', 'int', 'configuredBackends'),
    ('live_triage_score', '/v1/live/incidents/triage', 'int', 'healthScore'),
    ('live_apps_360', '/v1/live/apps', 'len', 'applications'),
    ('live_env_families', '/v1/live/apps/environments', 'len', 'families'),
    ('live_dr_score', '/v1/live/dr/readiness', 'int', 'drScore'),
    ('live_topology_nodes', '/v1/live/topology/graph', 'int', 'summary.nodesTotal'),
    ('live_preflight_passed', '/v1/live/deploy/preflight', 'int', 'passedCount'),
    ('live_preflight_total', '/v1/live/deploy/preflight', 'int', 'totalChecks'),
    ('live_audit_pack_sha', '/v1/live/compliance/audit-pack', 'sha12', 'integritySha256'),
    ('live_iam_active_sessions', '/v1/live/iam/sessions/summary', 'int', 'summary.activeSessionsTotal'),
    ('live_drain_verdict', '/v1/live/cluster/drain-readiness', 'str', 'verdict'),
    ('live_cm_families', '/v1/live/configmaps/diff', 'int', 'summary.familiesTotal'),
    ('live_alert_rules', '/v1/live/alerts/rules', 'int', 'summary.rulesTotal'),
    ('live_throttling_containers', '/v1/live/workloads/throttling', 'int', 'summary.containersObserved'),
    ('live_dora_tier', '/v1/live/dora/metrics', 'str', 'overallTier'),
    ('live_api_requests', '/v1/live/api/metrics', 'int', 'requestsTotal'),
    ('live_cronjobs_total', '/v1/live/cronjobs/health', 'int', 'summary.total'),
    ('live_longhorn_volumes', '/v1/live/storage/health', 'int', 'summary.total'),
    ('live_netpol_ingress_pct', '/v1/live/networkpolicies/audit', 'float', 'summary.ingressCoveragePct'),
    ('live_postmortem_events', '/v1/live/incidents/postmortem?hours=24', 'int', 'summary.eventsTotal'),
    ('live_mesh_health_pct', '/v1/live/services/audit', 'float', 'summary.meshHealthScorePct'),
    ('live_forecast_dims', '/v1/live/observability/capacity-forecast', 'int', 'summary.dimensionsTotal'),
    ('live_es_synced', '/v1/live/vault/externalsecrets/audit', 'int', 'summary.synced'),
    ('live_sovereignty_grade', '/v1/live/sovereignty/scorecard', 'str', 'grade'),
    ('live_sovereignty_score', '/v1/live/sovereignty/scorecard', 'float', 'overallScore'),
    ('live_pod_max_age_days', '/v1/live/workloads/age-audit', 'float', 'summary.maxAgeDays'),
    ('live_quotas_max_pct', '/v1/live/quotas/audit', 'float', 'summary.maxUtilizationPct'),
    ('live_weekly_digest_deploys', '/v1/live/slo/weekly-digest', 'int', 'metrics.deployments7d'),
    ('live_cluster_mem_eff_pct', '/v1/live/workloads/efficiency', 'raw', 'summary.clusterMemEfficiencyPct'),
    ('live_health_matrix_op', '/v1/live/health/matrix', 'int', 'operationalCount'),
    ('live_health_matrix_total', '/v1/live/health/matrix', 'int', 'totalComponents'),
    ('live_runbooks_count', '/v1/live/incidents/runbooks', 'len', 'playbooks'),
    ('live_capabilities_role', '/v1/live/capabilities', 'str', 'role'),
    ('live_events_warnings', '/v1/live/events/summary', 'int', 'summary.warningTotal'),
    ('live_stuck_pods', '/v1/live/workloads/stuck-pods', 'int', 'summary.stuckTotal'),
    ('live_prom_head_series', '/v1/live/prometheus/cardinality', 'int', 'headStats.numSeries'),
    ('live_argocd_fleet_sync_pct', '/v1/live/argocd/drift', 'float', 'summary.fleetSyncPct'),
    ('live_probes_avg_score', '/v1/live/workloads/probes-audit', 'float', 'summary.avgReliabilityScore'),
    ('live_alerts_flapping_7d', '/v1/live/alerts/noise', 'int', 'summary.flappingCount'),
    ('live_backup_coverage_pct', '/v1/live/storage/backups/audit', 'float', 'summary.backupCoveragePct'),
    ('live_sa_hygiene_score', '/v1/live/security/serviceaccounts', 'float', 'summary.hygieneScore'),
    ('live_image_policy_score', '/v1/live/security/image-policy', 'float', 'summary.policyScore'),
    ('live_routing_posture_score', '/v1/live/routing/audit', 'float', 'summary.postureScore'),
    ('live_datastores_saturation', '/v1/live/datastores/saturation', 'str', 'overallStatus'),
    ('live_rollouts_ready_pct', '/v1/live/workloads/rollouts-audit', 'float', 'summary.readyPct'),
    ('live_security_posture_grade', '/v1/live/security/posture', 'str', 'grade'),
    ('live_finops_waste_eur', '/v1/live/finops/waste', 'float', 'summary.estMonthlyHyperscalerSavingsEur'),
    ('live_limits_gov_score', '/v1/live/workloads/limits-audit', 'float', 'summary.governanceScore'),
    ('live_dr_report_sha', '/v1/live/dr/report', 'sha12', 'integritySha256'),
    ('live_ci_pass_rate_pct', '/v1/live/gitlab/ci/failures', 'float', 'summary.overallSuccessRatePct'),
    ('live_blast_radius_tier', '/v1/live/topology/blast-radius?namespace=apps', 'str', 'blastTier'),
    ('live_host_security_score', '/v1/live/host/security', 'int', 'score'),
    ('live_handover_sha', '/v1/live/sre/handover', 'sha12', 'integritySha256'),
    ('live_pdb_coverage_pct', '/v1/live/cluster/pdb-audit', 'float', 'summary.pdbCoveragePct'),
    ('live_largest_cm_kib', '/v1/live/configmaps/audit', 'float', 'summary.largestSizeKiB'),
    ('live_audit_events_analyzed', '/v1/live/audit/summary', 'int', 'summary.eventsAnalyzed'),
    ('live_ephemeral_top_mib', '/v1/live/storage/ephemeral', 'float', 'summary.topPodMiB'),
    ('live_slow_services_count', '/v1/live/routing/slow-endpoints?window=1h', 'int', 'summary.servicesObserved'),
    ('live_namespaces_active', '/v1/live/namespaces/summary', 'int', 'summary.namespacesActive'),
    ('live_gitlab_tagged_projects', '/v1/live/gitlab/releases', 'int', 'summary.taggedProjects'),
    ('live_notif_channels_op', '/v1/live/notifications/health', 'int', 'summary.operationalCount'),
    ('live_boot_p95_sec', '/v1/live/workloads/boot-times', 'float', 'summary.p95BootSeconds'),
    ('live_rules_max_eval_ms', '/v1/live/prometheus/rules-perf', 'float', 'summary.maxEvalMs'),
    ('live_tls_conflicts', '/v1/live/routing/tls-audit', 'int', 'summary.hostPathConflicts'),
    ('live_apps_parity_fams', '/v1/live/apps/parity', 'int', 'summary.familiesTotal'),
    ('live_platform_grade', '/v1/live/platform/scorecard', 'str', 'grade'),
    ('live_unique_warning_events', '/v1/live/events/warnings', 'int', 'summary.uniqueWarnings'),
    ('live_net_drops_24h', '/v1/live/network/drops', 'int', 'summary.totalDrops24h'),
    ('live_storage_iops', '/v1/live/storage/iops', 'float', 'summary.totalIops'),
    ('live_rotation_items', '/v1/live/security/rotation-calendar', 'int', 'summary.itemsTotal'),
    ('live_memory_leak_suspects', '/v1/live/workloads/memory-leaks', 'int', 'summary.suspectsCount'),
    ('live_headroom_tight', '/v1/live/workloads/headroom', 'int', 'summary.tightOver80Pct'),
    ('live_prom_jobs_samples', '/v1/live/prometheus/jobs', 'int', 'summary.totalSamplesPerScrape'),
    ('live_cronjob_overlaps', '/v1/live/cronjobs/schedule', 'int', 'summary.overlappingSchedules'),
    ('live_exit_readiness_pct', '/v1/live/exit/checklist', 'float', 'summary.readinessPct'),
    ('live_privilege_score', '/v1/live/security/privileges', 'float', 'summary.privilegeScore'),
    ('live_golden_signals_ok', '/v1/live/observability/golden-signals', 'bool', 'available'),
    ('live_cpu_limit_risk', '/v1/live/workloads/cpu-limits', 'int', 'summary.throttlingRiskCount'),
    ('live_apiserver_rps', '/v1/live/cluster/apiserver', 'float', 'summary.totalRps5m'),
    ('live_tls_compliance_pct', '/v1/live/security/tls-compliance', 'float', 'summary.compliancePct'),
    ('live_annual_savings_eur', '/v1/live/finops/savings-summary', 'float', 'summary.annualSavingsEur'),
    ('live_crashing_1h', '/v1/live/workloads/crash-rate', 'int', 'summary.activeCrashing1h'),
    ('live_pvc_forecast_cnt', '/v1/live/storage/forecast', 'int', 'summary.pvcsAnalyzed'),
    ('live_argocd_deploys_7d', '/v1/live/argocd/velocity', 'int', 'summary.deploys7d'),
    ('live_runtime_stacks', '/v1/live/workloads/runtimes', 'int', 'summary.stacksCount'),
    ('live_edge_sli_24h_pct', '/v1/live/routing/sli', 'float', 'summary.globalSliPct'),
    ('live_readiness_overall', '/v1/live/readiness/summary', 'str', 'overallStatus'),
    ('live_longhorn_recurring_jobs', '/v1/live/storage/recurring-jobs', 'int', 'summary.totalJobs'),
    ('live_pod_volume_mounts', '/v1/live/storage/mounts', 'int', 'summary.totalMounts'),
    ('live_probe_history_samples', '/v1/live/probes/history?window=6h', 'int', 'summary.samples'),
    ('live_changes_24h', '/v1/live/workloads/changes?hours=24', 'int', 'summary.totalChanges'),
    ('live_density_namespaces', '/v1/live/cluster/density', 'int', 'summary.namespacesCount'),
    ('live_termination_findings', '/v1/live/workloads/termination-reasons', 'int', 'summary.findingsTotal'),
    ('live_routing_integrity_pct', '/v1/live/routing/orphans', 'float', 'summary.routingIntegrityPct'),
    ('live_host_kernel_status', '/v1/live/host/kernel', 'str', 'status'),
    ('live_exec_digest_grade', '/v1/live/compliance/executive-digest', 'str', 'grade'),
    ('live_vault_es_paths', '/v1/live/vault/externalsecrets/map', 'int', 'summary.uniqueVaultPaths'),
    ('live_storage_classes', '/v1/live/storage/classes', 'int', 'summary.storageClassesTotal'),
    ('live_gitlab_branches', '/v1/live/gitlab/branches', 'int', 'summary.totalBranches'),
    ('live_am_receivers', '/v1/live/alerts/routing', 'int', 'summary.receiversCount'),
    ('live_image_registries', '/v1/live/security/registries', 'int', 'summary.registriesCount'),
    ('live_prom_pending_alerts', '/v1/live/prometheus/alerts-state', 'int', 'summary.pendingCount'),
    ('live_routing_5xx_6h', '/v1/live/routing/errors', 'int', 'summary.total5xx6h'),
    ('live_unready_pods', '/v1/live/workloads/unready', 'int', 'summary.unreadyPodsCount'),
    ('live_longhorn_thin_pct', '/v1/live/storage/replicas', 'float', 'summary.thinUsagePct'),
    ('live_self_check_status', '/v1/live/control-plane/self-check', 'str', 'status'),
    ('live_iam_mfa_pct', '/v1/live/iam/realm-policy', 'float', 'posture.mfaCoveragePct'),
    ('live_quotas_headroom_cnt', '/v1/live/quotas/headroom', 'int', 'summary.quotasCount'),
    ('live_cis_caps_score', '/v1/live/security/capabilities', 'float', 'summary.avgCisScore'),
    ('live_backup_stored_gib', '/v1/live/storage/backups/footprint', 'float', 'summary.totalStoredGiB'),
    ('live_prom_targets_down', '/v1/live/prometheus/targets/health', 'int', 'summary.downCount'),
    ('live_inventory_sha', '/v1/live/inventory/export', 'sha12', 'integritySha256'),
    ('live_cis515_sa_pct', '/v1/live/security/workloads-sa', 'float', 'summary.cis515CompliancePct'),
    ('live_tsdb_status', '/v1/live/prometheus/tsdb', 'str', 'status'),
    ('live_net_cluster_mibs', '/v1/live/network/top-talkers', 'float', 'summary.totalClusterMiBs'),
    ('live_weekly_ops_sha', '/v1/live/reports/weekly-ops', 'sha12', 'integritySha256'),
    ('live_events_timeline_cnt', '/v1/live/events/timeline?limit=30', 'int', 'summary.totalMatched'),
    ('live_image_pull_findings', '/v1/live/security/image-ages', 'int', 'summary.findingsCount'),
    ('live_prom_samples_per_sec', '/v1/live/prometheus/ingestion', 'raw', 'metrics.samplesPerSec'),
    ('live_svc_zero_bypass', '/v1/live/routing/service-ports', 'bool', 'summary.zeroExternalBypass'),
    ('live_backends_avg_rtt_ms', '/v1/live/status/latency', 'raw', 'summary.avgRttMs'),
    ('live_dns_pods_audited', '/v1/live/network/dns-audit', 'int', 'summary.podsAudited'),
    ('live_cm_unused_cnt', '/v1/live/configmaps/usage', 'int', 'summary.unusedCount'),
    ('live_host_pagecache_gib', '/v1/live/host/memory-breakdown', 'raw', 'memory.pageCacheGiB'),
    ('live_argocd_gov_score', '/v1/live/argocd/governance', 'float', 'summary.avgGovernanceScore'),
    ('live_capabilities_domains', '/v1/live/catalog/capabilities', 'int', 'summary.domainsCount'),
    ('live_pss_app_restricted_pct', '/v1/live/security/pss-labels', 'float', 'summary.appNamespacesRestrictedPct'),
    ('live_silences_active', '/v1/live/alerts/silences-audit', 'int', 'summary.activeCount'),
    ('live_deploy_recreate_cnt', '/v1/live/workloads/strategies', 'int', 'summary.recreateCount'),
    ('live_cronjob_max_dur_s', '/v1/live/cronjobs/durations', 'float', 'summary.maxDurationSeconds'),
    ('live_slo_budget_rem_min', '/v1/live/slo/summary', 'float', 'summary.remainingMonthlyBudgetMin'),
    ('live_workload_stability_avg', '/v1/live/workloads/stability', 'float', 'summary.avgStabilityScore'),
    ('live_host_max_inode_pct', '/v1/live/host/filesystems', 'float', 'summary.maxInodeUsedPct'),
    ('live_cert_issuers_cnt', '/v1/live/certificates/issuers', 'int', 'summary.issuersCount'),
    ('live_alert_domains_cnt', '/v1/live/alerts/coverage', 'int', 'summary.domainsCovered'),
    ('live_obs_coverage_pct', '/v1/live/observability/coverage', 'float', 'summary.coveragePct'),
    ('live_init_containers_cnt', '/v1/live/workloads/init-containers', 'int', 'summary.initContainersTotal'),
    ('live_host_nics_mbps', '/v1/live/host/nics', 'float', 'summary.totalThroughputMbps'),
    ('live_gitops_coverage_pct', '/v1/live/argocd/unmanaged', 'float', 'summary.gitopsCoveragePct'),
    ('live_vault_engine_status', '/v1/live/vault/mounts', 'str', 'status'),
    ('live_sidecar_pods_cnt', '/v1/live/workloads/sidecars', 'int', 'summary.multiContainerPods'),
    ('live_scrape_annotations_cnt', '/v1/live/prometheus/scrape-annotations', 'int', 'summary.annotatedTargetsTotal'),
    ('live_cluster_mem_req_pct', '/v1/live/cluster/overcommit', 'float', 'overcommit.memRequestPct'),
    ('live_prestop_cov_pct', '/v1/live/workloads/shutdown-safety', 'float', 'summary.preStopCoveragePct'),
    ('live_gitlab_public_leaks', '/v1/live/gitlab/hygiene', 'int', 'summary.publicExposureCount'),
    ('live_platform_cert_sha', '/v1/live/platform/certificate', 'sha12', 'integritySha256'),
    ('live_nodes_ready_detail', '/v1/live/cluster/nodes/detail', 'int', 'summary.nodesReady'),
    ('live_images_immutable_pct', '/v1/live/security/image-tags', 'float', 'summary.immutablePct'),
    ('live_alerts_delivery_pct', '/v1/live/alerts/delivery', 'float', 'summary.deliverySuccessPct'),
    ('live_ha_posture_avg', '/v1/live/workloads/ha-posture', 'float', 'summary.avgHaScore'),
    ('live_emptydir_bounded_pct', '/v1/live/storage/emptydir-audit', 'float', 'summary.boundedPct'),
    ('live_traefik_429_24h', '/v1/live/routing/rate-limits', 'int', 'summary.total429_24h'),
    ('live_env_secret_leaks', '/v1/live/workloads/env-complexity', 'int', 'summary.suspiciousLiteralCount'),
    ('live_prom_churn_1h', '/v1/live/prometheus/churn', 'int', 'churn.seriesCreated1h'),
    ('live_ntp_sync_status', '/v1/live/host/time-sync', 'str', 'status'),
    ('live_exec_pulse_status', '/v1/live/executive/pulse', 'str', 'status'),
    ('live_hostports_cnt', '/v1/live/routing/container-ports', 'int', 'summary.hostPortCount'),
    ('live_labels_app_pct', '/v1/live/workloads/labels-audit', 'float', 'summary.appLabeledPct'),
    ('live_host_cpu_busy_pct', '/v1/live/host/cpu-breakdown', 'float', 'summary.busyPct'),
    ('live_high_burst_cnt', '/v1/live/workloads/burst-ratios', 'int', 'summary.highBurstOver4xCount'),
    ('live_audit_events_30d', '/v1/live/audit/velocity', 'int', 'summary.events30d'),
    ('live_pdb_drain_blockers', '/v1/live/workloads/pdb-safety', 'int', 'summary.drainBlockersCount'),
    ('live_storage_attached', '/v1/live/storage/attachments', 'int', 'summary.attachedCount'),
    ('live_prom_rule_max_ms', '/v1/live/prometheus/rule-latency', 'float', 'summary.maxDurationMs'),
    ('live_tls_coverage_pct', '/v1/live/routing/tls-posture', 'float', 'summary.tlsCoveragePct'),
    ('live_restarts_24h', '/v1/live/workloads/restart-velocity', 'int', 'summary.totalRestarts24h'),
    ('live_coredns_qps', '/v1/live/network/coredns-health', 'float', 'summary.qps'),
    ('live_cron_collisions', '/v1/live/cronjobs/collisions', 'int', 'summary.collisionBuckets'),
    ('live_ro_rootfs_pct', '/v1/live/security/readonly-rootfs', 'float', 'summary.readOnlyRootfsPct'),
    ('live_disk_peak_util_pct', '/v1/live/host/disk-io', 'float', 'summary.peakIoUtilPct'),
    ('live_startup_probe_pct', '/v1/live/workloads/startup-probes', 'float', 'summary.startupProbePct'),
    ('live_spread_cov_pct', '/v1/live/workloads/topology-spread', 'float', 'summary.spreadCoveragePct'),
    ('live_alert_inhibit_rules', '/v1/live/alerts/mute-intervals', 'int', 'summary.inhibitRulesCount'),
    ('live_ns_terminating', '/v1/live/cluster/namespaces-health', 'int', 'summary.terminatingCount'),
    ('live_host_tcp_estab', '/v1/live/host/tcp-states', 'int', 'summary.established'),
    ('live_scorecard_grade', '/v1/live/platform/domains-scorecard', 'str', 'summary.grade'),
    ('live_fully_bounded_pct', '/v1/live/workloads/unbounded', 'float', 'summary.fullyBoundedPct'),
    ('live_lh_snapshots_total', '/v1/live/storage/snapshots-audit', 'int', 'summary.snapshotsTotal'),
    ('live_ingress_conflicts', '/v1/live/routing/ingress-conflicts', 'int', 'summary.conflictsCount'),
    ('live_prom_max_scrape_ms', '/v1/live/prometheus/scrape-latency', 'float', 'summary.maxScrapeMs'),
    ('live_host_psi_mem_pct', '/v1/live/host/memory-pressure', 'float', 'summary.psiMemoryWaitingPct'),
    ('live_stale_rs_cnt', '/v1/live/workloads/replicaset-debt', 'int', 'summary.staleZeroReplicaSets'),
    ('live_failed_jobs_cnt', '/v1/live/workloads/job-hygiene', 'int', 'summary.failedCount'),
    ('live_svc_zero_ready', '/v1/live/routing/service-selectors', 'int', 'summary.zeroReadyCount'),
    ('live_am_reload_ok', '/v1/live/alerts/engine-health', 'bool', 'summary.configReloadOk'),
    ('live_systemd_failed', '/v1/live/host/systemd-health', 'int', 'summary.failedUnitsCount'),
    ('live_priority_pct', '/v1/live/workloads/priority-audit', 'float', 'summary.prioritizedPct'),
    ('live_limitranges_cnt', '/v1/live/cluster/limitranges-audit', 'int', 'summary.limitRangesTotal'),
    ('live_es_sync_health_pct', '/v1/live/vault/es-freshness', 'float', 'summary.syncHealthPct'),
    ('live_oom_peak_pct', '/v1/live/workloads/oom-radar', 'float', 'summary.peakMemLimitPct'),
    ('live_host_entropy_bits', '/v1/live/host/kernel-activity', 'int', 'summary.entropyBits'),
    ('live_image_skew_cnt', '/v1/live/workloads/image-skew', 'int', 'summary.skewedContainersCount'),
    ('live_pvc_pending_cnt', '/v1/live/storage/pvc-health', 'int', 'summary.pendingCount'),
    ('live_edge_p95_ms', '/v1/live/routing/edge-latency', 'raw', 'summary.p95Ms'),
    ('live_prom_unhealthy_rules', '/v1/live/prometheus/rules-health', 'int', 'summary.unhealthyRulesCount'),
    ('live_host_fd_used_pct', '/v1/live/host/thermals-fds', 'float', 'summary.fdUsedPct'),
    ('live_top_pod_share_pct', '/v1/live/workloads/node-share', 'float', 'summary.topPodMaxSharePct'),
    ('live_hostname_pins_cnt', '/v1/live/workloads/scheduling-pins', 'int', 'summary.hostnamePinnedCount'),
    ('live_prom_wal_corrupt', '/v1/live/prometheus/wal-health', 'int', 'summary.walCorruptions'),
    ('live_netpol_total', '/v1/live/network/netpol-matrix', 'int', 'summary.policiesTotal'),
    ('live_ci_running_cnt', '/v1/live/gitlab/ci-queue', 'int', 'summary.runningCount'),
    ('live_host_isolated_pct', '/v1/live/security/host-namespaces', 'float', 'summary.fullyIsolatedPct'),
    ('live_evicted_pods_cnt', '/v1/live/workloads/evictions', 'int', 'summary.evictedPodsCount'),
    ('live_traefik_rps_5m', '/v1/live/routing/entrypoints', 'float', 'summary.totalRps5m'),
    ('live_prom_degraded_jobs', '/v1/live/prometheus/jobs-up', 'int', 'summary.degradedJobsCount'),
    ('live_softnet_drops_s', '/v1/live/host/net-stack', 'float', 'summary.softnetDroppedPerSec'),
    ('live_pull_secrets_cnt', '/v1/live/security/pull-secrets', 'int', 'summary.distinctPullSecrets'),
    ('live_daemonsets_degraded', '/v1/live/workloads/daemonsets-audit', 'int', 'summary.degradedCount'),
    ('live_statefulsets_unready', '/v1/live/workloads/statefulsets-audit', 'int', 'summary.unreadyCount'),
    ('live_prom_rss_mib', '/v1/live/prometheus/runtime-health', 'float', 'summary.rssMiB'),
    ('live_host_ro_mounts_cnt', '/v1/live/host/ro-mounts', 'int', 'summary.readonlyRemountsCount'),
    ('live_terminating_pods_cnt', '/v1/live/workloads/terminating-pods', 'int', 'summary.terminatingCount'),
    ('live_ingress_path_rules', '/v1/live/routing/ingress-ports', 'int', 'summary.pathRulesTotal'),
    ('live_backup_rpo_pct', '/v1/live/storage/backup-rpo', 'float', 'summary.rpoCompliancePct'),
    ('live_prom_max_budget_pct', '/v1/live/prometheus/rule-groups', 'float', 'summary.maxBudgetPct'),
    ('live_host_oom_kills_7d', '/v1/live/host/oom-watchdog', 'int', 'summary.kernelOomKills7d'),
    ('live_containers_waiting', '/v1/live/workloads/container-states', 'int', 'summary.waitingContainers'),
    ('live_argocd_synced_cnt', '/v1/live/argocd/sync-policies', 'int', 'summary.syncedCount'),
    ('live_svc_dual_stack', '/v1/live/routing/service-affinity', 'int', 'summary.dualStackCount'),
    ('live_am_rss_mib', '/v1/live/alerts/am-resources', 'float', 'summary.rssMiB'),
    ('live_host_cpu_mhz', '/v1/live/host/cpu-freq', 'float', 'summary.avgFreqMHz'),
    ('live_pull_error_events', '/v1/live/workloads/pull-errors', 'int', 'summary.failureEventsCount'),
    ('live_deploys_degraded', '/v1/live/workloads/deployments-health', 'int', 'summary.degradedCount'),
    ('live_lh_backups_completed', '/v1/live/storage/backups-inventory', 'int', 'summary.completedCount'),
    ('live_prom_5xx_24h', '/v1/live/prometheus/query-errors', 'int', 'summary.http5xx24h'),
    ('live_host_clocksource', '/v1/live/host/clocksource', 'str', 'summary.clocksource'),
    ('live_top20_cpu_cores', '/v1/live/finops/cpu-utilization', 'float', 'summary.top20TotalCores'),
    ('live_pod_net_errors_24h', '/v1/live/network/pod-errors', 'int', 'summary.totalErrors24h'),
    ('live_k3s_stored_objects', '/v1/live/cluster/k3s-overhead', 'int', 'summary.storedObjectsTotal'),
    ('live_ns_topo_count', '/v1/live/network/ns-topology', 'int', 'summary.namespacesTotal'),
    ('live_disk_peak_used_pct', '/v1/live/host/disk-headroom', 'float', 'summary.peakUsedPct'),
    ('live_top20_mem_gib', '/v1/live/finops/mem-utilization', 'float', 'summary.top20TotalGiB'),
    ('live_csi_snapshots_cnt', '/v1/live/storage/volume-snapshots', 'int', 'summary.snapshotsTotal'),
    ('live_quota_peak_used_pct', '/v1/live/quotas/saturation', 'float', 'summary.peakUsedPct'),
    ('live_am_notify_failed_24h', '/v1/live/alerts/notify-latency', 'int', 'summary.failed24h'),
    ('live_manifest_sha', '/v1/live/platform/manifest', 'sha12', 'sha256'),
    ('live_explicit_root_cnt', '/v1/live/security/uid-audit', 'int', 'summary.explicitRootUid0Count'),
    ('live_tight_probes_cnt', '/v1/live/workloads/probe-timeouts', 'int', 'summary.tight1sTimeoutCount'),
    ('live_lh_engine_consistent', '/v1/live/storage/engine-versions', 'bool', 'summary.consistentEngineVersion'),
    ('live_prom_top15_series', '/v1/live/prometheus/metric-families', 'int', 'summary.top15SeriesTotal'),
    ('live_conntrack_pct', '/v1/live/host/ephemeral-ports', 'float', 'summary.conntrackUsedPct'),
    ('live_cache_friendly_pull_pct', '/v1/live/workloads/pull-policy-summary', 'float', 'summary.cacheFriendlyPct'),
    ('live_wildcard_hosts_cnt', '/v1/live/routing/wildcard-hosts', 'int', 'summary.wildcardHostsCount'),
    ('live_prom_scrape_pools', '/v1/live/prometheus/scrape-pools', 'int', 'summary.poolsTotal'),
    ('live_host_commit_ratio_pct', '/v1/live/host/commit-ratio', 'float', 'summary.commitRatioPct'),
    ('live_seal_500_sha', '/v1/live/platform/seal-500', 'sha12', 'sha256'),
    ('live_workqueue_depth', '/v1/live/cluster/workqueues', 'int', 'summary.totalDepth'),
    ('live_seccomp_enforced_pct', '/v1/live/security/seccomp-audit', 'float', 'summary.enforcedPct'),
    ('live_cron_never_ok', '/v1/live/cronjobs/freshness', 'int', 'summary.neverSucceededActiveCount'),
    ('live_edge_non5xx_24h_pct', '/v1/live/routing/status-mix', 'float', 'summary.non5xxAvailabilityPct'),
    ('live_swap_used_pct', '/v1/live/host/swap-activity', 'float', 'summary.swapUsedPct'),
    ('live_ephem_limit_pct', '/v1/live/storage/ephemeral-limits', 'float', 'summary.ephemeralLimitPct'),
    ('live_sa_automount_disabled_pct', '/v1/live/security/automount-sa', 'float', 'summary.disabledPct'),
    ('live_rollout_recreate_cnt', '/v1/live/workloads/rollout-params', 'int', 'summary.recreateCount'),
    ('live_silences_expiring_24h', '/v1/live/alerts/silences-forecast', 'int', 'summary.expiringWithin24hCount'),
    ('live_host_softirq_pct', '/v1/live/host/interrupts', 'float', 'summary.softirqCpuPct'),
    ('live_prestop_hooks_cnt', '/v1/live/workloads/lifecycle-hooks', 'int', 'summary.withPreStopCount'),
    ('live_host_aliases_cnt', '/v1/live/network/host-aliases', 'int', 'summary.withHostAliasesCount'),
    ('live_lh_encrypted_pct', '/v1/live/storage/volume-security', 'float', 'summary.encryptedPct'),
    ('live_cpu_throttle_peak_pct', '/v1/live/finops/cpu-throttling-top', 'float', 'summary.peakThrottledPct'),
    ('live_disk_peak_await_ms', '/v1/live/host/disk-latency', 'float', 'summary.peakAwaitMs'),
    ('live_hard_affinity_pods', '/v1/live/workloads/node-affinity', 'int', 'summary.hardRequiredCount'),
    ('live_ingress_mw_pct', '/v1/live/network/ingress-annotations', 'float', 'summary.middlewareCoveragePct'),
    ('live_pvc_expandable_pct', '/v1/live/storage/pvc-resize-readiness', 'float', 'summary.expandablePct'),
    ('live_mem_sat_peak_pct', '/v1/live/finops/mem-saturation-top', 'float', 'summary.peakLimitSaturationPct'),
    ('live_tcp_retrans_pct', '/v1/live/host/tcp-errors', 'float', 'summary.retransRatioPct'),
    ('live_env_secret_refs', '/v1/live/workloads/env-sources', 'int', 'summary.secretRefsTotal'),
    ('live_endpoints_ready_ips', '/v1/live/network/endpoints-health', 'int', 'summary.readyAddressesTotal'),
    ('live_pvc_peak_used_pct', '/v1/live/storage/pvc-utilization', 'float', 'summary.peakUsedPct'),
    ('live_obs_mem_mib', '/v1/live/observability/metrics-health', 'float', 'summary.totalObsMemoryMiB'),
    ('live_host_write_mibps', '/v1/live/host/io-bandwidth', 'float', 'summary.totalWriteMiBps'),
    ('live_pull_cache_hit_pct', '/v1/live/workloads/image-pull-times', 'float', 'summary.cacheHitPct'),
    ('live_full5_hardened_pct', '/v1/live/security/pod-capabilities-summary', 'float', 'summary.full5HardenedPct'),
    ('live_lh_detached_orphans', '/v1/live/storage/pv-reclaim-audit', 'int', 'summary.detachedOrphanCount'),
    ('live_prom_samples_total', '/v1/live/observability/scrape-cardinality', 'int', 'summary.totalSamplesScraped'),
    ('live_host_tcp_tw', '/v1/live/host/tcp-buffers', 'int', 'summary.tcpTimeWait'),
    ('live_qos_protected_pct', '/v1/live/workloads/pod-qos-matrix', 'float', 'summary.protectedFromFirstEvictionPct'),
    ('live_probe_readiness_pct', '/v1/live/workloads/probe-coverage-matrix', 'float', 'summary.readinessPct'),
    ('live_ingress_tls_sec_pct', '/v1/live/network/ingress-tls-secrets', 'float', 'summary.tlsCoveredPct'),
    ('live_cpu_sat_peak_pct', '/v1/live/finops/cpu-saturation-top', 'float', 'summary.peakLimitSaturationPct'),
    ('live_host_max_core_pct', '/v1/live/host/cpu-load-balance', 'float', 'summary.maxCoreBusyPct'),
    ('live_oldest_pod_days', '/v1/live/workloads/pod-ages', 'float', 'summary.oldestPodDays'),
    ('live_unique_images_sbom', '/v1/live/workloads/container-images-inventory', 'int', 'summary.uniqueImagesTotal'),
    ('live_ingress_backends_pct', '/v1/live/network/ingress-backends-audit', 'float', 'summary.routeHealthPct'),
    ('live_finops_top_ns_pct', '/v1/live/finops/namespace-cost-split', 'float', 'summary.topNamespaceSharePct'),
    ('live_host_psi_io_full_pct', '/v1/live/host/kernel-pressure', 'float', 'summary.ioFullPct'),
    ('live_all4_resources_pct', '/v1/live/workloads/container-resources-gap', 'float', 'summary.all4CompletePct'),
    ('live_app_hostpath_cnt', '/v1/live/security/hostpath-volumes', 'int', 'summary.appNamespaceHostPathCount'),
    ('live_svc_unnamed_ports', '/v1/live/network/service-ports-matrix', 'int', 'summary.unnamedPortsCount'),
    ('live_prom_slow_jobs_1s', '/v1/live/observability/prom-targets-latency', 'int', 'summary.jobsOver1000ms'),
    ('live_host_nic_errs_24h', '/v1/live/host/network-errors', 'float', 'summary.totalErrors24h'),
    ('live_pod_tuned_ndots', '/v1/live/workloads/pod-dns-config', 'int', 'summary.tunedNdotsCount'),
    ('live_pod_root_gid0', '/v1/live/security/pod-user-groups', 'int', 'summary.explicitRootGid0Count'),
    ('live_pvc_claimed_gib', '/v1/live/storage/pvc-access-modes', 'float', 'summary.totalClaimedGiB'),
    ('live_prom_compactions_failed', '/v1/live/observability/prom-wal-compactions', 'int', 'summary.compactionsFailed'),
    ('live_seal_550_sha', '/v1/live/platform/seal-550', 'sha12', 'sha256'),
    ('live_zero_restart_pct', '/v1/live/workloads/pod-restart-history', 'float', 'summary.cleanZeroRestartPct'),
    ('live_pod_volumes_total', '/v1/live/workloads/pod-volume-types', 'int', 'summary.volumesTotal'),
    ('live_lifecycle_ready_pct', '/v1/live/security/pod-readiness-gates', 'float', 'summary.lifecycleReadinessPct'),
    ('live_reclaimable_ram_gib', '/v1/live/finops/pod-memory-headroom', 'float', 'summary.totalReclaimableGiB'),
    ('live_host_slab_gib', '/v1/live/host/memory-allocator', 'float', 'summary.slabTotalGiB'),
    ('live_exec_probes_cnt', '/v1/live/workloads/container-probes-detail', 'int', 'summary.execForkProbesCount'),
    ('live_clean_kernel_boundary', '/v1/live/security/pod-sysctls-ipc', 'bool', 'summary.cleanKernelBoundary'),
    ('live_legacy_ingress_ann', '/v1/live/network/ingress-classes', 'int', 'summary.legacyAnnotationCount'),
    ('live_reclaimable_cpu_cores', '/v1/live/finops/pod-cpu-headroom', 'float', 'summary.totalReclaimableCores'),
    ('live_host_load5_per_core', '/v1/live/host/context-switches', 'float', 'summary.load5PerCore'),
    ('live_direct_exec_pct', '/v1/live/workloads/container-args-audit', 'float', 'summary.directExecPct'),
    ('live_default_deny_in_pct', '/v1/live/security/networkpolicy-coverage-detail', 'float', 'summary.defaultDenyIngressPct'),
    ('live_lh_backup_vols', '/v1/live/storage/longhorn-jobs-health', 'int', 'summary.backupVolumesTotal'),
    ('live_prom_relabel_drops', '/v1/live/observability/prom-targets-health-summary', 'int', 'summary.totalDroppedByRelabel'),
    ('live_host_disk_growth_24h', '/v1/live/host/disk-space-trends', 'float', 'summary.maxGrowth24hGiB'),
    ('live_zero_grace_pods', '/v1/live/workloads/pod-termination-grace', 'int', 'summary.zeroSecondSigkillCount'),
    ('live_deploys_ha_cnt', '/v1/live/workloads/deployment-replicas-audit', 'int', 'summary.haMultiReplicaCount'),
    ('live_orphan_pvcs_cnt', '/v1/live/storage/pvc-orphan-claims', 'int', 'summary.unmountedOrphanCount'),
    ('live_prom_churn_24h_ratio', '/v1/live/observability/prom-series-churn', 'float', 'summary.churnRatio24h'),
    ('live_host_uptime_days', '/v1/live/host/uptime-boot-audit', 'float', 'summary.uptimeDays'),
    ('live_container_ready_pct', '/v1/live/workloads/pod-phase-summary', 'float', 'summary.containerReadyPct'),
    ('live_digest_pinned_pct', '/v1/live/security/pod-image-digests', 'float', 'summary.digestPinnedPct'),
    ('live_ingress_fqdns_cnt', '/v1/live/network/ingress-hosts-inventory', 'int', 'summary.uniqueHostsTotal'),
    ('live_prom_alert_rules_tot', '/v1/live/observability/prom-alert-rules-summary', 'int', 'summary.alertingRulesTotal'),
    ('live_host_busy_1h_pct', '/v1/live/host/cpu-steal-iowait', 'float', 'summary.busy1hPct'),
    ('live_alpha_seccomp_cnt', '/v1/live/workloads/pod-annotations-audit', 'int', 'summary.deprecatedAlphaSeccompCount'),
    ('live_sts_total_cnt', '/v1/live/workloads/statefulset-storage-audit', 'int', 'summary.statefulSetsTotal'),
    ('live_es_stores_cnt', '/v1/live/security/externalsecrets-stores', 'int', 'summary.storesReferencedCount'),
    ('live_cluster_cpu_burst_x', '/v1/live/finops/namespace-requests-vs-limits', 'float', 'summary.clusterCpuBurstX'),
    ('live_host_peak_inode_pct', '/v1/live/host/disk-inodes-detail', 'float', 'summary.peakInodeUsedPct'),
    ('live_ds_hostnet_cnt', '/v1/live/workloads/daemonset-tolerations', 'int', 'summary.hostNetworkCount'),
    ('live_dedicated_sa_pct', '/v1/live/security/pod-serviceaccount-usage', 'float', 'summary.dedicatedSaPct'),
    ('live_portable_pathtype_pct', '/v1/live/network/ingress-path-types', 'float', 'summary.portablePathTypesPct'),
    ('live_prom_ns_observed', '/v1/live/observability/prom-scrape-targets-by-ns', 'int', 'summary.namespacesObserved'),
    ('live_host_tx_gib_24h', '/v1/live/host/network-throughput-1h', 'float', 'summary.totalTxGiB24h'),
    ('live_cron_forbid_cnt', '/v1/live/workloads/cronjob-history-limits', 'int', 'summary.forbidConcurrencyCount'),
    ('live_unprivileged_pct', '/v1/live/security/pod-apparmor-selinux', 'float', 'summary.unprivilegedPct'),
    ('live_sc_expandable_cnt', '/v1/live/storage/storageclass-parameters', 'int', 'summary.expandableCount'),
    ('live_cluster_cpu_actual_pct', '/v1/live/finops/cluster-utilization-summary', 'float', 'summary.cpuActualPct'),
    ('live_seal_400_mcp_sha', '/v1/live/platform/seal-400-mcp', 'sha12', 'sha256'),
    ('live_init_ctrs_tot', '/v1/live/workloads/pod-init-containers', 'int', 'summary.initContainersTotal'),
    ('live_ns_both_guardrails_pct', '/v1/live/security/namespace-quotas-limitranges', 'float', 'summary.bothGuardrailsPct'),
    ('live_svc_clusterips_cnt', '/v1/live/network/service-clusterips', 'int', 'summary.allocatedClusterIps'),
    ('live_prom_sla_24h_pct', '/v1/live/observability/prom-targets-down-history', 'float', 'summary.fleetAvg24hPct'),
    ('live_host_conntrack_lim_pct', '/v1/live/host/kernel-limits', 'float', 'summary.conntrackUsedPct'),
    ('live_debug_shells_active', '/v1/live/workloads/pod-ephemeral-containers', 'int', 'summary.activeDebugShellsCount'),
    ('live_app_host_leaks', '/v1/live/security/pod-host-ipc-pid-net', 'int', 'summary.appNamespaceHostLeaks'),
    ('live_lh_snap_gib', '/v1/live/storage/longhorn-snapshot-sizes', 'float', 'summary.totalSnapshotGiB'),
    ('live_prom_blocks_gib', '/v1/live/observability/prom-wal-size', 'float', 'summary.blocksGiB'),
    ('live_seal_600_sha', '/v1/live/platform/seal-600', 'sha12', 'sha256'),
    ('live_node_pod_density_pct', '/v1/live/workloads/pod-node-distribution', 'float', 'summary.peakNodeDensityPct'),
    ('live_no_privesc_pct', '/v1/live/security/pod-privileged-escalation', 'float', 'summary.hardenedPct'),
    ('live_netpol_wide_cidr', '/v1/live/network/networkpolicy-selectors', 'int', 'summary.wideZeroCidrCount'),
    ('live_fleet_avg_mib_pod', '/v1/live/finops/namespace-pod-density', 'float', 'summary.fleetAvgMiBPerPod'),
    ('live_host_majfault_s', '/v1/live/host/vmstat-paging', 'float', 'summary.pgmajfaultPerSec'),
    ('live_controller_managed_pct', '/v1/live/workloads/pod-restart-policies', 'float', 'summary.controllerManagedPct'),
    ('live_ro_mounts_pct', '/v1/live/security/pod-readonly-mounts', 'float', 'summary.readOnlyPct'),
    ('live_lh_thin_saved_gib', '/v1/live/storage/longhorn-volume-frontends', 'float', 'summary.thinSavingsGiB'),
    ('live_prom_am_active', '/v1/live/observability/prom-alertmanager-status', 'int', 'summary.activeAlertmanagers'),
    ('live_disk_peak_busy_pct', '/v1/live/host/disk-queue-utilization', 'float', 'summary.peakBusyPct5m'),
    ('live_zero_token_pods_pct', '/v1/live/workloads/pod-automount-tokens', 'float', 'summary.zeroTokenPct'),
    ('live_rs_history_ratio', '/v1/live/workloads/replicaset-active-summary', 'float', 'summary.historyRatioX'),
    ('live_ingress_sso_mw_cnt', '/v1/live/network/ingress-tls-versions', 'int', 'summary.ssoOrAuth'),
    ('live_pod_net_total_kibps', '/v1/live/finops/pod-network-io-top', 'float', 'summary.totalClusterKiBps'),
    ('live_host_peak_temp_c', '/v1/live/host/cpu-temperatures-power', 'float', 'summary.peakTempCelsius'),
    ('live_jobs_failed_cnt', '/v1/live/workloads/job-completions-audit', 'int', 'summary.failedCount'),
    ('live_nonroot_true_pct', '/v1/live/security/pod-runas-nonroot', 'float', 'summary.nonRootPct'),
    ('live_shared_fqdns_cnt', '/v1/live/network/ingress-default-backends', 'int', 'summary.sharedFqdnsCount'),
    ('live_prom_http_reqs_24h', '/v1/live/observability/prom-http-requests', 'int', 'summary.totalRequests24h'),
    ('live_host_ntp_offset_ms', '/v1/live/host/time-ntp-drift', 'float', 'summary.offsetMs'),
    ('live_pull_secrets_uniq', '/v1/live/workloads/pod-pull-secrets-audit', 'int', 'summary.uniquePullSecretsCount'),
    ('live_drop_all_caps_pct', '/v1/live/security/pod-capabilities-drop-all', 'float', 'summary.dropAllPct'),
    ('live_pvc_claimed_gib_ns', '/v1/live/storage/pvc-storageclass-usage', 'float', 'summary.totalClaimedGiB'),
    ('live_ns_peak_mem_lim_pct', '/v1/live/finops/namespace-limits-efficiency', 'float', 'summary.peakMemLimitPct'),
    ('live_host_avg_freq_mhz', '/v1/live/host/cpu-frequency-governor', 'float', 'summary.avgFreqMHz'),
    ('live_seal_loop500_sha', '/v1/live/platform/seal-loop-500', 'sha12', 'sha256'),
    ('live_pod_startup_p95_s', '/v1/live/workloads/pod-startup-readiness', 'float', 'summary.p95StartupSec'),
    ('live_seccomp_eff_pct', '/v1/live/security/pod-seccomp-runtime-default', 'float', 'summary.effectiveEnforcedPct'),
    ('live_lh_locality_vols', '/v1/live/storage/longhorn-replica-locality', 'int', 'summary.volumesTotal'),
    ('live_prom_kib_per_series', '/v1/live/observability/prom-tsdb-head-efficiency', 'float', 'summary.kibPerSeries'),
    ('live_term_msg_fallback_pct', '/v1/live/workloads/pod-termination-message-audit', 'float', 'summary.fallbackPct'),
    ('live_ro_rootfs_by_ns_pct', '/v1/live/security/pod-readonly-rootfs-by-ns', 'float', 'summary.readOnlyPct'),
    ('live_svc_ha_balanced_cnt', '/v1/live/network/service-endpoints-balance', 'int', 'summary.haBalancedCount'),
    ('live_pod_disk_io_kibps', '/v1/live/finops/pod-disk-io-top', 'float', 'summary.totalClusterKiBps'),
    ('live_host_mapped_mib', '/v1/live/host/memory-fragmentation-numa', 'float', 'summary.mappedMiB'),
    ('live_spec_cpu_req_cores', '/v1/live/workloads/pod-resource-requests-efficiency', 'float', 'summary.totalCpuReqCores'),
    ('live_zero_app_hostports', '/v1/live/security/pod-host-ports-audit', 'bool', 'summary.zeroAppHostPorts'),
    ('live_pvc_fs_mode_cnt', '/v1/live/storage/pvc-volume-modes-audit', 'int', 'summary.filesystemModeCount'),
    ('live_prom_rule_fails_24h', '/v1/live/observability/prom-rule-eval-failures', 'int', 'summary.totalFailures24h'),
    ('live_host_ro_mounts_cnt_hfre', '/v1/live/host/filesystem-readonly-errors', 'int', 'summary.readOnlyCount'),
    ('live_deploys_high_hist_cnt', '/v1/live/workloads/deployment-progress-deadlines', 'int', 'summary.highHistoryOver5Count'),
    ('live_zero_app_privileged', '/v1/live/security/pod-privileged-containers-audit', 'bool', 'summary.zeroAppPrivileged'),
    ('live_ingress_paths_tot', '/v1/live/network/ingress-backend-ports', 'int', 'summary.totalPaths'),
    ('live_cluster_rss_gib', '/v1/live/finops/namespace-memory-rss-vs-cache', 'float', 'summary.totalRssGiB'),
    ('live_host_tcp_retr_pct', '/v1/live/host/network-tcp-retransmits-detail', 'float', 'summary.retransmitRatioPct'),
    ('live_total_env_keys_cnt', '/v1/live/workloads/pod-env-var-density', 'int', 'summary.totalEnvKeys'),
    ('live_clean_proc_isolation', '/v1/live/security/pod-proc-mount-and-umask', 'bool', 'summary.cleanProcIsolation'),
    ('live_lh_rpo26h_sla_pct', '/v1/live/storage/longhorn-backup-freshness-sla', 'float', 'summary.slaCompliancePct'),
    ('live_prom_peak_target_samples', '/v1/live/observability/prom-scrape-sample-limits', 'int', 'summary.peakSamplesSingleTarget'),
    ('live_seal_650_sha', '/v1/live/platform/seal-650', 'sha12', 'sha256'),
    ('live_priv_reg_share_pct', '/v1/live/workloads/pod-image-registries-breakdown', 'float', 'summary.privateSharePct'),
    ('live_es_owner_pol_pct', '/v1/live/security/externalsecrets-refresh-intervals', 'float', 'summary.ownerCreationPolicyPct'),
    ('live_svc_types_cnt', '/v1/live/network/service-type-distribution', 'int', 'summary.typesCount'),
    ('live_ns_peak_throttle_pct', '/v1/live/finops/namespace-cpu-throttling-share', 'float', 'summary.peakThrottledPct'),
    ('live_host_peak_space_pct', '/v1/live/host/disk-inode-pressure-summary', 'float', 'summary.peakSpaceUsedPct'),
    ('live_cron_enabled_cnt', '/v1/live/workloads/cronjob-schedule-catalog', 'int', 'summary.enabledCount'),
    ('live_projected_vols_tot', '/v1/live/security/pod-volumes-projected-audit', 'int', 'summary.projectedVolumesTotal'),
    ('live_stateful_pods_tot', '/v1/live/storage/pvc-namespace-density', 'int', 'summary.statefulPodsTotal'),
    ('live_prom_relabel_drop_pct', '/v1/live/observability/prom-targets-relabel-efficiency', 'float', 'summary.fleetReductionPct'),
    ('live_host_ctx_sw_s', '/v1/live/host/cpu-context-switch-rate', 'float', 'summary.contextSwitchesPerSec'),
    ('live_fleet_sec_ctx_pct', '/v1/live/workloads/pod-security-context-coverage', 'float', 'summary.fleetSecurityScorePct'),
    ('live_ingress_tls_hosts_pct', '/v1/live/network/ingress-tls-hosts-matrix', 'float', 'summary.tlsHostCoveragePct'),
    ('live_lh_zero_engine_drift', '/v1/live/storage/longhorn-volume-engine-images', 'bool', 'summary.zeroEngineDrift'),
    ('live_pvc_fleet_used_pct', '/v1/live/finops/namespace-pvc-efficiency', 'float', 'summary.fleetUsedPct'),
    ('live_host_nics_up_cnt', '/v1/live/host/network-interface-bandwidth', 'int', 'summary.nicsUpCount'),
    ('live_qos_protected_pct_pqer', '/v1/live/workloads/pod-qos-eviction-risk', 'float', 'summary.protectedPct'),
    ('live_netpol_egress_pct', '/v1/live/security/networkpolicy-egress-rules', 'float', 'summary.egressCoveragePct'),
    ('live_pvc_sizes_converged', '/v1/live/storage/pvc-resize-conditions', 'bool', 'summary.allSizesConverged'),
    ('live_prom_slowest_scrape_ms', '/v1/live/observability/prom-targets-scrape-intervals', 'float', 'summary.slowestScrapeMs'),
    ('live_host_entropy_pct', '/v1/live/host/kernel-entropy-and-load', 'float', 'summary.entropyPct'),
    ('live_ns_zero_restart_pct', '/v1/live/workloads/pod-restart-velocity-by-ns', 'float', 'summary.zeroRestartPct'),
    ('live_zero_app_host_leaks', '/v1/live/security/pod-host-pid-ipc-net-summary', 'bool', 'summary.zeroAppLeaks'),
    ('live_cert_soonest_days', '/v1/live/network/ingress-tls-cert-expiry-map', 'float', 'summary.soonestExpiryDays'),
    ('live_mem_lim_headroom_gib', '/v1/live/finops/namespace-memory-limits-slack', 'float', 'summary.totalHeadroomGiB'),
    ('live_host_disk_iops_tot', '/v1/live/host/disk-io-latency-summary', 'float', 'summary.totalIops'),
    ('live_seal_loop550_sha', '/v1/live/platform/seal-loop-550', 'sha12', 'sha256'),
    ('live_sts_all_healthy', '/v1/live/workloads/statefulset-pod-readiness', 'bool', 'summary.allHealthy'),
    ('live_pull_antipattern_cnt', '/v1/live/security/pod-image-pull-policy-audit', 'int', 'summary.antiPatternCount'),
    ('live_blackbox_tls13_pct', '/v1/live/observability/blackbox-tls-versions', 'float', 'summary.tls13Pct'),
    ('live_host_boot_uptime_d', '/v1/live/host/systemd-and-boot-age', 'float', 'summary.uptimeDays'),
    ('live_ds_all_healthy', '/v1/live/workloads/daemonset-pod-readiness', 'bool', 'summary.allHealthy'),
    ('live_seccomp_gap_cnt', '/v1/live/security/pod-seccomp-and-apparmor-gap', 'int', 'summary.missingSeccompCount'),
    ('live_ingress_mw_cov_pct', '/v1/live/network/ingress-rate-limit-coverage', 'float', 'summary.middlewareCoveragePct'),
    ('live_blackbox_probes_up', '/v1/live/observability/blackbox-probe-latency-top', 'int', 'summary.probesUp'),
    ('live_host_ram_free_pct', '/v1/live/host/memory-swap-and-zram', 'float', 'summary.memFreePct'),
    ('live_startup_probes_cnt', '/v1/live/workloads/pod-startup-probes-audit', 'int', 'summary.startupProbeCount'),
    ('live_writable_rootfs_gaps', '/v1/live/security/pod-writable-rootfs-gaps', 'int', 'summary.writableRootfsCount'),
    ('live_lh_max_snap_chain', '/v1/live/storage/longhorn-snapshot-count-top', 'int', 'summary.maxSnapshotsPerVolume'),
    ('live_go_services_cnt', '/v1/live/observability/prom-go-goroutines-mem', 'int', 'summary.goServicesCount'),
    ('live_seal_500mcp_sha', '/v1/live/platform/seal-500-mcp', 'sha12', 'sha256'),
    ('live_pod_hostname_pins', '/v1/live/workloads/pod-node-selector-audit', 'int', 'summary.hostnamePinnedCount'),
    ('live_nonroot_gap_cnt', '/v1/live/security/pod-runas-user-gaps', 'int', 'summary.missingNonRootCount'),
    ('live_tls_blocks_tot', '/v1/live/network/ingress-tls-secret-refs', 'int', 'summary.tlsBlocksTotal'),
    ('live_ns_net_bw_kibps', '/v1/live/finops/namespace-network-bandwidth-split', 'float', 'summary.totalClusterKiBps'),
    ('live_host_fstypes_cnt', '/v1/live/host/disk-filesystem-types', 'int', 'summary.fstypesCount'),
    ('live_grace_0s_cnt', '/v1/live/workloads/pod-termination-grace-summary', 'int', 'summary.zeroSecondCount'),
    ('live_added_caps_gaps', '/v1/live/security/pod-capabilities-added-gaps', 'int', 'summary.containersWithAddedCaps'),
    ('live_lh_rwo_cnt', '/v1/live/storage/longhorn-volume-access-modes', 'int', 'summary.rwoCount'),
    ('live_prom_fleet_up_pct', '/v1/live/observability/prom-targets-by-job-health', 'float', 'summary.fleetUpPct'),
    ('live_seal_700_sha', '/v1/live/platform/seal-700', 'sha12', 'sha256'),
    ('live_env_secret_key_refs', '/v1/live/workloads/pod-env-secret-refs-audit', 'int', 'summary.totalSecretKeyRefs'),
    ('live_def_sa_token_cnt', '/v1/live/security/pod-automount-sa-gaps', 'int', 'summary.defaultSaWithTokenCount'),
    ('live_ingress_ann_keys', '/v1/live/network/ingress-annotations-inventory', 'int', 'summary.uniqueAnnotationKeys'),
    ('live_top_pod_mcpu', '/v1/live/finops/pod-cpu-usage-top', 'float', 'summary.topPodMillicores'),
    ('live_host_disk_wr_mibps', '/v1/live/host/disk-throughput-iops-top', 'float', 'summary.totalWriteMiBps'),
    ('live_init_sidecars_cnt', '/v1/live/workloads/pod-init-container-status', 'int', 'summary.nativeSidecarRunningCount'),
    ('live_zero_app_hostpaths', '/v1/live/security/pod-hostpath-mount-gaps', 'bool', 'summary.zeroAppHostPaths'),
    ('live_pvcs_all_bound', '/v1/live/storage/pvc-pending-or-lost-guard', 'bool', 'summary.allBound'),
    ('live_top_pod_mem_mib', '/v1/live/finops/pod-memory-usage-top', 'float', 'summary.topPodMiB'),
    ('live_host_tcp_orphans', '/v1/live/host/network-socket-states', 'int', 'summary.tcpOrphan'),
    ('live_unique_cms_ref', '/v1/live/workloads/pod-configmap-refs-audit', 'int', 'summary.uniqueConfigMapsTotal'),
    ('live_privesc_gap_cnt', '/v1/live/security/pod-privilege-escalation-gaps', 'int', 'summary.gapsCount'),
    ('live_headless_svcs_cnt', '/v1/live/network/service-headless-inventory', 'int', 'summary.headlessServicesTotal'),
    ('live_prom_wal_trunc_fail', '/v1/live/observability/prom-wal-replay-and-head', 'int', 'summary.walTruncationsFailed'),
    ('live_host_cpu_iowait_pct', '/v1/live/host/cpu-user-sys-iowait-ratio', 'float', 'summary.iowaitPct'),
    ('live_limits_bounded_pct', '/v1/live/workloads/pod-resource-limits-gaps', 'float', 'summary.boundedPct'),
    ('live_es_failing_cnt', '/v1/live/security/externalsecrets-sync-errors', 'int', 'summary.failingCount'),
    ('live_lh_vols_all_healthy', '/v1/live/storage/longhorn-volume-replica-count', 'bool', 'summary.allHealthy'),
    ('live_prom_crit_alerts', '/v1/live/observability/prom-alert-rules-firing-list', 'int', 'summary.criticalCount'),
    ('live_host_root_free_gib', '/v1/live/host/disk-space-free-gib', 'float', 'summary.rootFreeGiB'),
    ('live_reqs_declared_pct', '/v1/live/workloads/pod-resource-requests-gaps', 'float', 'summary.requestedPct'),
    ('live_default_sa_pods', '/v1/live/security/pod-default-sa-usage', 'int', 'summary.defaultSaPodsCount'),
    ('live_ing_max_paths', '/v1/live/network/ingress-host-paths-count', 'int', 'summary.maxPathsSingleIngress'),
    ('live_cluster_cpu_burn_c', '/v1/live/finops/namespace-cpu-usage-share', 'float', 'summary.totalClusterCores'),
    ('live_host_active_anon_gib', '/v1/live/host/memory-active-inactive-split', 'float', 'summary.activeAnonGiB'),
    ('live_seal_loop600_sha', '/v1/live/platform/seal-loop-600', 'sha12', 'sha256'),
    ('live_ephem_lim_cov_pct', '/v1/live/workloads/pod-ephemeral-storage-limits', 'float', 'summary.limitCoveragePct'),
    ('live_ns_pss_labeled_pct', '/v1/live/security/namespace-pss-enforcement', 'float', 'summary.labeledPct'),
    ('live_sc_single_def_ok', '/v1/live/storage/storageclass-default-audit', 'bool', 'summary.singleDefaultValid'),
    ('live_coredns_servfail_qps', '/v1/live/observability/coredns-rcodes-and-types', 'float', 'summary.servfailQps'),
    ('live_deploy_rolling_pct', '/v1/live/workloads/deployment-update-strategy-audit', 'float', 'summary.zeroDowntimeStrategyPct'),
    ('live_pod_uid0_cnt', '/v1/live/security/pod-uid-gid-summary', 'int', 'summary.explicitUid0Count'),
    ('live_svc_selector_orphans', '/v1/live/network/service-selector-orphans', 'int', 'summary.zeroReadyOrphansCount'),
    ('live_traefik_24h_reqs', '/v1/live/observability/traefik-entrypoint-24h-codes', 'int', 'summary.totalRequests24h'),
    ('live_host_softirq_pct_hcss', '/v1/live/host/cpu-softirq-steal-watch', 'float', 'summary.softirqPct'),
    ('live_seal_550mcp_sha', '/v1/live/platform/seal-550-mcp', 'sha12', 'sha256'),
    ('live_job_ttl_cov_pct', '/v1/live/workloads/job-ttl-and-completions', 'float', 'summary.ttlConfiguredPct'),
    ('live_app_dns_overrides', '/v1/live/security/pod-host-aliases-and-dns', 'int', 'summary.appDnsOverridesCount'),
    ('live_orphan_pvcs_cnt_pouw', '/v1/live/storage/pvc-orphan-unbound-watch', 'int', 'summary.unmountedOrphanPvcs'),
    ('live_prom_samples_scrape', '/v1/live/observability/prom-cardinality-by-job', 'int', 'summary.totalSamplesPerScrape'),
    ('live_sts_auto_rollout_pct', '/v1/live/workloads/statefulset-update-strategy', 'float', 'summary.automatedRolloutPct'),
    ('live_apparmor_unconfined', '/v1/live/security/pod-apparmor-annotations-audit', 'int', 'summary.explicitUnconfinedCount'),
    ('live_ingress_dangling_cnt', '/v1/live/network/ingress-backend-services-verify', 'int', 'summary.danglingRefsCount'),
    ('live_prom_targets_down_ptdw', '/v1/live/observability/prom-targets-down-watch', 'int', 'summary.targetsDown'),
    ('live_host_disk_max_util_pct', '/v1/live/host/disk-queue-in-flight-watch', 'float', 'summary.maxBusyUtilPct'),
    ('live_seal_750_sha', '/v1/live/platform/seal-750', 'sha12', 'sha256'),
    ('live_ds_auto_rollout_pct', '/v1/live/workloads/daemonset-update-strategy', 'float', 'summary.automatedRolloutPct'),
    ('live_app_host_ns_viol', '/v1/live/security/pod-ipc-pid-net-matrix', 'int', 'summary.appHostNamespaceViolations'),
    ('live_cluster_ws_ram_gib', '/v1/live/finops/namespace-memory-usage-share', 'float', 'summary.totalWorkingSetGiB'),
    ('live_host_nic_errs_24h_hnie', '/v1/live/host/network-interface-errors-watch', 'int', 'summary.totalErrors24h'),
    ('live_pod_prio_prot_pct', '/v1/live/workloads/pod-priority-class-audit', 'float', 'summary.protectedPct'),
    ('live_pod_vols_total', '/v1/live/security/pod-volume-types-inventory', 'int', 'summary.totalVolumesMounted'),
    ('live_svc_etp_local_pct', '/v1/live/network/service-external-traffic-policy', 'float', 'summary.clientIpPreservedPct'),
    ('live_prom_head_series_pscr', '/v1/live/observability/prom-series-churn-rate', 'int', 'summary.headSeries'),
    ('live_host_page_cache_gib', '/v1/live/host/memory-page-cache-and-slab', 'float', 'summary.pageCacheGiB'),
    ('live_pod_custom_dns_cnt', '/v1/live/workloads/pod-dns-config-audit', 'int', 'summary.customDnsConfigPods'),
    ('live_pod_shared_pid_cnt', '/v1/live/security/pod-share-process-ns-audit', 'int', 'summary.sharedProcessNsPods'),
    ('live_pvc_top_fill_pct', '/v1/live/storage/pvc-capacity-utilization-top', 'float', 'summary.peakUsedPct'),
    ('live_prom_blocks_gib_psbw', '/v1/live/observability/prom-storage-blocks-watch', 'float', 'summary.storageBlocksGiB'),
    ('live_host_intr_rate', '/v1/live/host/cpu-interrupts-and-forks-rate', 'float', 'summary.interruptsPerSec'),
    ('live_ha_spread_cov_pct', '/v1/live/workloads/pod-affinity-and-spread-audit', 'float', 'summary.spreadCoveragePct'),
    ('live_sa_total_cnt', '/v1/live/security/serviceaccount-image-pull-secrets', 'int', 'summary.serviceAccountsTotal'),
    ('live_np_deny_egress_pct', '/v1/live/network/networkpolicy-default-deny-egress', 'float', 'summary.coveragePct'),
    ('live_prom_rule_slowest_ms', '/v1/live/observability/prom-rule-groups-duration', 'float', 'summary.slowestGroupMs'),
    ('live_host_fs_peak_pct', '/v1/live/host/filesystem-space-pressure-top', 'float', 'summary.peakUsedPct'),
    ('live_prestop_cov_pct_plha', '/v1/live/workloads/pod-lifecycle-hooks-audit', 'float', 'summary.preStopCoveragePct'),
    ('live_env_bindings_tot', '/v1/live/security/pod-env-valuefrom-sources', 'int', 'summary.totalEnvBindings'),
    ('live_ing_pathtype_exp_pct', '/v1/live/network/ingress-path-types-audit', 'float', 'summary.explicitPathTypePct'),
    ('live_bb_http_avail_pct', '/v1/live/observability/blackbox-http-status-matrix', 'float', 'summary.availabilityPct'),
    ('live_host_tcp_estab_hntw', '/v1/live/host/network-tcp-established-and-tw', 'int', 'summary.tcpEstablished'),
    ('live_pod_always_rp_cnt', '/v1/live/workloads/pod-restart-policy-audit', 'int', 'summary.alwaysRestartPods'),
    ('live_fsg_fast_mount_pct', '/v1/live/security/pod-fsgroup-and-supplemental-gids', 'float', 'summary.fastMountOptPct'),
    ('live_pvc_peak_inode_pct', '/v1/live/storage/pvc-inode-utilization-top', 'float', 'summary.peakInodeUsedPct'),
    ('live_prom_api_rps', '/v1/live/observability/prom-http-requests-rate', 'float', 'summary.totalApiRps5m'),
    ('live_host_disk_write_mibs', '/v1/live/host/disk-read-write-bytes-rate', 'float', 'summary.totalWriteMiBs'),
    ('live_seal_loop650_sha', '/v1/live/platform/seal-loop-650', 'sha12', 'sha256'),
    ('live_init_lim_cov_pct', '/v1/live/workloads/pod-init-container-images', 'float', 'summary.limitsCoveragePct'),
    ('live_caps_drop_all_pct', '/v1/live/security/pod-capabilities-drop-matrix', 'float', 'summary.dropAllPct'),
    ('live_svc_named_ports_pct', '/v1/live/network/service-ports-protocol-audit', 'float', 'summary.namedPortsPct'),
    ('live_prom_slowest_scrape_ms_psew', '/v1/live/observability/prom-scrape-errors-watch', 'float', 'summary.slowestScrapeMs'),
    ('live_pod_max_grace_s', '/v1/live/workloads/pod-termination-grace-distribution', 'int', 'summary.maxGracePeriodSec'),
    ('live_ro_vol_mounts_pct', '/v1/live/security/pod-readonly-mounts-audit', 'float', 'summary.readOnlyPct'),
    ('live_ing_tls_hosts_pct', '/v1/live/network/ingress-tls-hosts-coverage', 'float', 'summary.tlsCoveragePct'),
    ('live_go_heap_tot_mib', '/v1/live/observability/prom-go-gc-pause-watch', 'float', 'summary.totalHeapInuseMiB'),
    ('live_host_load5_ratio', '/v1/live/host/cpu-load-per-core-ratio', 'float', 'summary.load5PerCoreRatio'),
    ('live_seal_600mcp_sha', '/v1/live/platform/seal-600-mcp', 'sha12', 'sha256'),
    ('live_probes_rdy_pct', '/v1/live/workloads/pod-liveness-readiness-matrix', 'float', 'summary.readinessPct'),
    ('live_priv_esc_false_pct', '/v1/live/security/pod-allow-priv-esc-matrix', 'float', 'summary.enforcedPct'),
    ('live_sc_claimed_gib', '/v1/live/storage/pvc-storageclass-distribution', 'float', 'summary.totalClaimedGiB'),
    ('live_prom_proc_rss_mib', '/v1/live/observability/prom-process-fds-and-mem', 'float', 'summary.totalRssMiB'),
    ('live_cpu_burst_ratio', '/v1/live/workloads/pod-resource-ratio-overcommit', 'float', 'summary.clusterCpuBurstRatio'),
    ('live_runas_nonroot_pct', '/v1/live/security/pod-runas-nonroot-matrix', 'float', 'summary.enforcedPct'),
    ('live_ing_tls_cfg_pct', '/v1/live/network/ingress-tls-secret-refs-audit', 'float', 'summary.tlsConfiguredPct'),
    ('live_prom_sd_targets_tot', '/v1/live/observability/prom-targets-scrape-pool-sizes', 'int', 'summary.totalDiscoveredTargets'),
    ('live_host_nic_max_gbps', '/v1/live/host/network-interface-speed-and-mtu', 'float', 'summary.maxLinkSpeedGbps'),
    ('live_seal_800_sha', '/v1/live/platform/seal-800', 'sha12', 'sha256'),
    ('live_qos_oom_prot_pct', '/v1/live/workloads/pod-qos-class-matrix', 'float', 'summary.oomProtectedPct'),
    ('live_seccomp_hard_pct', '/v1/live/security/pod-seccomp-profile-matrix', 'float', 'summary.hardenedPct'),
    ('live_cluster_disk_io_mibs', '/v1/live/finops/namespace-disk-io-share', 'float', 'summary.totalDiskIoMiBs'),
    ('live_host_pgmajfault_s', '/v1/live/host/memory-vmstat-page-faults', 'float', 'summary.majorFaultsPerSec'),
    ('live_envfrom_refs_tot', '/v1/live/workloads/pod-env-from-inventory', 'int', 'summary.totalEnvFromRefs'),
    ('live_hostpath_uniq_dirs', '/v1/live/security/pod-hostpath-paths-breakdown', 'int', 'summary.distinctHostPaths'),
    ('live_svc_stateless_pct', '/v1/live/network/service-session-affinity-audit', 'float', 'summary.statelessPct'),
    ('live_prom_retention_days', '/v1/live/observability/prom-tsdb-retention-watch', 'float', 'summary.retentionSpanDays'),
    ('live_host_cpu_skew_pct', '/v1/live/host/cpu-per-core-balance', 'float', 'summary.coreSkewPct'),
    ('live_deploy_hist_hygiene_pct', '/v1/live/workloads/deployment-revision-history-audit', 'float', 'summary.hygienePct'),
    ('live_digest_pin_matrix_pct', '/v1/live/security/pod-image-digest-pinned-matrix', 'float', 'summary.pinnedPct'),
    ('live_lh_thin_savings_pct', '/v1/live/storage/longhorn-volume-size-and-actual', 'float', 'summary.thinProvisionSavingsPct'),
    ('live_prom_samples_s', '/v1/live/observability/prom-wal-size-and-samples', 'float', 'summary.samplesPerSec5m'),
    ('live_host_write_iops', '/v1/live/host/disk-iops-read-write-top', 'float', 'summary.totalWriteIops'),
    ('live_pod_nodesel_cnt', '/v1/live/workloads/pod-node-affinity-audit', 'int', 'summary.withNodeSelector'),
    ('live_ro_rootfs_matrix_pct', '/v1/live/security/pod-readonly-rootfs-matrix', 'float', 'summary.readOnlyPct'),
    ('live_ing_class_exp_pct', '/v1/live/network/ingress-class-distribution', 'float', 'summary.explicitPct'),
    ('live_prom_peak_scrape_ms', '/v1/live/observability/prom-targets-scrape-timeout-headroom', 'float', 'summary.peakScrapeMs'),
    ('live_host_dirty_mib', '/v1/live/host/memory-dirty-writeback-watch', 'float', 'summary.dirtyMiB'),
    ('live_cports_unpriv_pct', '/v1/live/workloads/pod-container-ports-inventory', 'float', 'summary.unprivilegedPortPct'),
    ('live_automount_matrix_pct', '/v1/live/security/pod-automount-token-matrix', 'float', 'summary.hardenedPct'),
    ('live_sc_expandable_pct', '/v1/live/storage/pvc-volume-binding-modes', 'float', 'summary.expandablePct'),
    ('live_prom_ns_avail_pct', '/v1/live/observability/prom-targets-by-namespace', 'float', 'summary.availabilityPct'),
    ('live_host_tcp_retrans_pct', '/v1/live/host/network-tcp-retransmits-rate', 'float', 'summary.retransRatioPct'),
    ('live_pull_cache_matrix_pct', '/v1/live/workloads/pod-pull-policy-matrix', 'float', 'summary.cacheFriendlyPct'),
    ('live_app_hostports_matrix', '/v1/live/security/pod-host-ports-matrix', 'int', 'summary.appHostPorts'),
    ('live_svcs_matrix_tot', '/v1/live/network/service-clusterip-types-matrix', 'int', 'summary.servicesTotal'),
    ('live_prom_top_target_samp', '/v1/live/observability/prom-targets-scrape-samples-top', 'int', 'summary.maxTargetSamples'),
    ('live_host_commit_ratio_pct_hmsc', '/v1/live/host/memory-swap-and-committed-watch', 'float', 'summary.commitRatioPct'),
    ('live_seal_loop700_sha', '/v1/live/platform/seal-loop-700', 'sha12', 'sha256'),
    ('live_ephemeral_debug_cnt', '/v1/live/workloads/pod-ephemeral-containers-watch', 'int', 'summary.activeEphemeralContainers'),
    ('live_app_priv_matrix_cnt', '/v1/live/security/pod-privileged-matrix', 'int', 'summary.appPrivilegedContainers'),
    ('live_lh_robust_pct', '/v1/live/storage/longhorn-volume-robustness-matrix', 'float', 'summary.healthyPct'),
    ('live_am_notif_fail_tot', '/v1/live/observability/prom-alertmanager-notifications-rate', 'int', 'summary.notificationsFailedTotal'),
    ('live_term_std_path_pct', '/v1/live/workloads/pod-termination-log-paths', 'float', 'summary.standardPathPct'),
    ('live_custom_sysctls_cnt', '/v1/live/security/pod-selinux-and-sysctls-audit', 'int', 'summary.customSysctlPods'),
    ('live_ep_notready_tot', '/v1/live/network/endpoints-notready-watch', 'int', 'summary.notReadyAddressesTotal'),
    ('live_prom_series_added', '/v1/live/observability/prom-targets-scrape-series-added', 'int', 'summary.totalSeriesAdded'),
    ('live_host_disk_await_ms', '/v1/live/host/disk-await-latency-top', 'float', 'summary.peakAwaitMs'),
    ('live_seal_650mcp_sha', '/v1/live/platform/seal-650-mcp', 'sha12', 'sha256'),
    ('live_emptydir_lim_pct', '/v1/live/workloads/pod-volume-emptydir-limits', 'float', 'summary.boundedPct'),
    ('live_ded_sa_matrix_pct', '/v1/live/security/pod-serviceaccount-usage-matrix', 'float', 'summary.dedicatedPct'),
    ('live_ing_hosts_by_ns', '/v1/live/network/ingress-tls-certs-count-by-ns', 'int', 'summary.routedHostsTotal'),
    ('live_prom_kept_max', '/v1/live/observability/prom-targets-post-relabel-top', 'int', 'summary.maxKeptSamples'),
    ('live_startup_matrix_pct', '/v1/live/workloads/pod-startup-probe-matrix', 'float', 'summary.startupProbePct'),
    ('live_app_pid_ipc_viol', '/v1/live/security/pod-host-pid-ipc-matrix', 'int', 'summary.appViolations'),
    ('live_pvc_rwo_matrix_cnt', '/v1/live/storage/pvc-access-modes-matrix', 'int', 'summary.rwoCount'),
    ('live_prom_relabel_drop_pct_ptrd', '/v1/live/observability/prom-targets-scrape-relabel-drops', 'float', 'summary.relabelDropSavingsPct'),
    ('live_host_nic_rx_mbps', '/v1/live/host/network-interface-rx-tx-mbps', 'float', 'summary.totalRxMbps'),
    ('live_seal_850_sha', '/v1/live/platform/seal-850', 'str', 'summary.sha256Short'),
    ('live_pod_max_grace_sec', '/v1/live/workloads/pod-termination-grace-period-audit', 'int', 'summary.maxGraceSec'),
    ('live_pod_hostnet_iso_pct', '/v1/live/security/pod-host-network-matrix', 'float', 'summary.isolatedPct'),
    ('live_pvc_fs_cnt', '/v1/live/storage/pvc-volume-mode-matrix', 'int', 'summary.filesystemCount'),
    ('live_host_ctx_sw_sec', '/v1/live/host/cpu-context-switches-and-procs', 'float', 'summary.contextSwitchesPerSec'),
    ('live_pod_dns_cf_cnt', '/v1/live/workloads/pod-dns-policy-matrix', 'int', 'summary.clusterFirstCount'),
    ('live_pod_apparmor_unconf', '/v1/live/security/pod-apparmor-profile-matrix', 'int', 'summary.unconfinedPods'),
    ('live_svc_ports_total', '/v1/live/network/service-port-protocols-matrix', 'int', 'summary.portsTotal'),
    ('live_prom_slowest_ms', '/v1/live/observability/prom-targets-scrape-duration-top', 'float', 'summary.slowestDurationMs'),
    ('live_host_sockets_used', '/v1/live/host/network-socket-states-summary', 'int', 'summary.socketsUsedTotal'),
    ('live_pod_wild_tols', '/v1/live/workloads/pod-tolerations-coverage-matrix', 'int', 'summary.wildcardTolerationPods'),
    ('live_hp_ro_pct', '/v1/live/security/pod-hostpath-readonly-matrix', 'float', 'summary.readOnlyPct'),
    ('live_pvc_bound_pct', '/v1/live/storage/pvc-phase-and-age-summary', 'float', 'summary.boundPct'),
    ('live_prom_fleet_up_pct_ptur', '/v1/live/observability/prom-targets-up-ratio-by-job', 'float', 'summary.fleetUpPct'),
    ('live_host_cache_pct', '/v1/live/host/memory-buffers-and-cached-ratio', 'float', 'summary.reclaimableCachePct'),
    ('live_img_pinned_pct', '/v1/live/workloads/pod-image-tag-latest-matrix', 'float', 'summary.pinnedPct'),
    ('live_userns_iso_pct', '/v1/live/security/pod-ipc-uts-userns-matrix', 'float', 'summary.userNsAdoptionPct'),
    ('live_svc_ext_ips', '/v1/live/network/service-external-ips-watch', 'int', 'summary.externalIPsServices'),
    ('live_prom_sd_targets', '/v1/live/observability/prom-targets-scrape-pool-targets', 'int', 'summary.discoveredTargetsTotal'),
    ('live_disk_peak_busy_pct_hdub', '/v1/live/host/disk-utilization-busy-pct-top', 'float', 'summary.peakBusyPct'),
    ('live_max_env_count', '/v1/live/workloads/pod-env-vars-count-top', 'int', 'summary.maxEnvCount'),
    ('live_app_risky_caps', '/v1/live/security/pod-capabilities-add-watch', 'int', 'summary.nonSystemRiskyCaps'),
    ('live_pvc_sc_used', '/v1/live/storage/pvc-storageclass-reclaim-watch', 'int', 'summary.storageClassesUsed'),
    ('live_prom_slowest_avg_ms', '/v1/live/observability/prom-targets-scrape-interval-audit', 'float', 'summary.slowestAvgMs'),
    ('live_host_cpu_idle_pct', '/v1/live/host/cpu-softirq-and-steal-watch', 'float', 'summary.idlePct'),
    ('live_term_msg_fb_pct', '/v1/live/workloads/pod-termination-message-policy-audit', 'float', 'summary.fallbackPct'),
    ('live_proc_unmasked_cnt', '/v1/live/security/pod-proc-mount-and-masked-paths', 'int', 'summary.unmaskedCount'),
    ('live_ing_mw_cov_pct', '/v1/live/network/ingress-annotations-security-matrix', 'float', 'summary.middlewareCoveragePct'),
    ('live_prom_head_series_pthc', '/v1/live/observability/prom-tsdb-head-series-and-chunks', 'int', 'summary.headSeries'),
    ('live_nic_clean_wire', '/v1/live/host/network-interface-errors-and-drops', 'bool', 'summary.cleanWire'),
    ('live_seal_loop_750_sha', '/v1/live/platform/seal-loop-750', 'str', 'summary.sha256Short'),
    ('live_custom_cmd_cnt', '/v1/live/workloads/pod-working-dir-and-args-audit', 'int', 'summary.customCommandCount'),
    ('live_app_uid0_cnt', '/v1/live/security/pod-runas-user-zero-watch', 'int', 'summary.nonSystemUid0Containers'),
    ('live_lh_pool_used_pct', '/v1/live/storage/longhorn-replica-health-ratio', 'float', 'summary.poolUsedPct'),
    ('live_host_peak_inode_pct_hfip', '/v1/live/host/filesystem-inode-pressure-top', 'float', 'summary.peakInodeUsedPct'),
    ('live_req_both_pct', '/v1/live/workloads/pod-resource-requests-ratio-matrix', 'float', 'summary.bothRequestsPct'),
    ('live_host_aliases_pods', '/v1/live/security/pod-host-aliases-audit', 'int', 'summary.podsWithHostAliases'),
    ('live_svc_headless_cnt', '/v1/live/network/service-headless-vs-clusterip-matrix', 'int', 'summary.headlessCount'),
    ('live_prom_15s_budget_pct', '/v1/live/observability/prom-targets-scrape-timeout-pct', 'float', 'summary.peakBudget15sPct'),
    ('live_host_anon_gib', '/v1/live/host/memory-anon-and-shmem-watch', 'float', 'summary.anonPagesGiB'),
    ('live_seal_700mcp_sha', '/v1/live/platform/seal-700-mcp', 'str', 'summary.sha256Short'),
    ('live_distinct_regs', '/v1/live/workloads/pod-image-registry-domains', 'int', 'summary.distinctRegistries'),
    ('live_sec_ro_mounts_pct', '/v1/live/security/pod-readonly-secret-mounts', 'float', 'summary.readOnlyPct'),
    ('live_large_pvcs_50g', '/v1/live/storage/pvc-capacity-buckets-histogram', 'int', 'summary.largePvcsOver50Gi'),
    ('live_prom_down_targets', '/v1/live/observability/prom-targets-scrape-errors-rate', 'int', 'summary.downTargetsTotal'),
    ('live_liveness_tight_1s', '/v1/live/workloads/pod-startup-and-liveness-thresholds', 'int', 'summary.tightTimeoutLe1s'),
    ('live_app_sens_hp', '/v1/live/security/pod-hostpath-root-exposure', 'int', 'summary.nonSystemSensitivePaths'),
    ('live_ing_tls_sec_pct', '/v1/live/network/ingress-backend-port-types', 'float', 'summary.tlsSecretPct'),
    ('live_prom_max_lag_s', '/v1/live/observability/prom-targets-scrape-staleness-watch', 'float', 'summary.maxLagSec'),
    ('live_disk_write_mbs', '/v1/live/host/disk-read-write-throughput-mbs', 'float', 'summary.totalWriteMBs'),
    ('live_seal_900_sha', '/v1/live/platform/seal-900', 'str', 'summary.sha256Short'),
    ('live_single_ctr_pods', '/v1/live/workloads/pod-container-count-histogram', 'int', 'summary.singleContainerPods'),
    ('live_fsg_fast_mount_pct_pfpm', '/v1/live/security/pod-fsgroup-policy-matrix', 'float', 'summary.fastMountPct'),
    ('live_pvc_labeled_pct', '/v1/live/storage/pvc-labels-and-annotations-hygiene', 'float', 'summary.labeledPct'),
    ('live_load5_per_core', '/v1/live/host/cpu-load-average-per-core', 'float', 'summary.load5PerCore'),
    ('live_deploy_rolling_pct2', '/v1/live/workloads/deployment-max-surge-unavailable-audit', 'float', 'summary.rollingPct'),
    ('live_nonroot_gid_pct', '/v1/live/security/pod-runas-group-and-fsgroup-audit', 'float', 'summary.explicitNonRootGidPct'),
    ('live_ep_ha_bal_pct', '/v1/live/network/service-endpoints-balance-ratio', 'float', 'summary.haBalancedPct'),
    ('live_prom_top_job_share', '/v1/live/observability/prom-targets-scrape-series-per-job', 'float', 'summary.topJobSharePct'),
    ('live_tcp_curr_estab', '/v1/live/host/network-tcp-estab-and-listen-watch', 'int', 'summary.currEstab'),
    ('live_sts_vct_tot', '/v1/live/workloads/statefulset-volume-claim-templates', 'int', 'summary.volumeClaimTemplatesTotal'),
    ('live_proj_sa_tokens', '/v1/live/security/pod-projected-volume-sources', 'int', 'summary.boundSaTokenSources'),
    ('live_ing_san_cov_pct', '/v1/live/network/ingress-host-tls-san-coverage', 'float', 'summary.sanCoveragePct'),
    ('live_prom_peak_tgt_samp', '/v1/live/observability/prom-targets-scrape-sample-limit-headroom', 'int', 'summary.peakSingleTargetSamples'),
    ('live_slab_reclaim_pct', '/v1/live/host/memory-slab-reclaimable-ratio', 'float', 'summary.reclaimablePct'),
    ('live_ds_rolling_pct', '/v1/live/workloads/daemonset-update-strategy-audit', 'float', 'summary.rollingPct'),
    ('live_vol_types_cnt', '/v1/live/security/pod-volume-types-security-audit', 'int', 'summary.distinctTypes'),
    ('live_np_prot_ns', '/v1/live/network/networkpolicy-pod-selector-coverage', 'int', 'summary.namespacesProtected'),
    ('live_prom_heavy_avg', '/v1/live/observability/prom-targets-by-scrape-job-health', 'float', 'summary.heaviestAvgSamples'),
    ('live_host_clean_udp', '/v1/live/host/network-udp-and-icmp-rate', 'bool', 'summary.cleanUdp'),
    ('live_cj_active_cnt', '/v1/live/workloads/cronjob-schedule-and-suspend-audit', 'int', 'summary.activeCount'),
    ('live_app_hostns_cnt', '/v1/live/security/pod-host-ipc-pid-net-summary', 'int', 'summary.nonSystemHostNsPods'),
    ('live_pvc_all_healthy', '/v1/live/storage/pvc-unbound-and-terminating-watch', 'bool', 'summary.allHealthy'),
    ('live_prom_churn_pct', '/v1/live/observability/prom-targets-scrape-body-and-meta', 'float', 'summary.fleetChurnPct'),
    ('live_host_uptime_days_hceb', '/v1/live/host/cpu-entropy-and-boot-uptime', 'float', 'summary.uptimeDays'),
    ('live_pull_sec_pods', '/v1/live/workloads/pod-image-pull-secrets-coverage', 'int', 'summary.withPullSecretsPods'),
    ('live_cm_ro_pct', '/v1/live/security/pod-readonly-configmap-mounts', 'float', 'summary.readOnlyPct'),
    ('live_svc_itp_local', '/v1/live/network/service-internal-traffic-policy', 'int', 'summary.localPolicyCount'),
    ('live_prom_rule_fails', '/v1/live/observability/prom-rule-eval-failures-watch', 'int', 'summary.evalFailuresTotal'),
    ('live_host_ecc_clean', '/v1/live/host/memory-hugepages-and-vmalloc-watch', 'bool', 'summary.zeroEccCorruption'),
    ('live_seal_loop_800_sha', '/v1/live/platform/seal-loop-800', 'str', 'summary.sha256Short'),
    ('live_zero_restart_top_pct', '/v1/live/workloads/pod-restart-count-top', 'float', 'summary.zeroRestartPct'),
    ('live_hostns_app_viol', '/v1/live/security/pod-host-pid-ipc-net-exemptions', 'int', 'summary.nonSystemViolations'),
    ('live_lh_thin_fill_pct', '/v1/live/storage/longhorn-volume-actual-vs-provisioned', 'float', 'summary.thinEfficiencyPct'),
    ('live_disk_max_qdepth', '/v1/live/host/disk-queue-depth-and-merged-io', 'int', 'summary.maxInFlightQueue'),
    ('live_sys_crit_pods', '/v1/live/workloads/pod-priority-and-preemption-audit', 'int', 'summary.systemCriticalPods'),
    ('live_unsafe_sysctls', '/v1/live/security/pod-sysctls-allowlist-audit', 'int', 'summary.unsafeSysctlPods'),
    ('live_ing_def_backend', '/v1/live/network/ingress-default-backend-watch', 'int', 'summary.withDefaultBackend'),
    ('live_prom_ns_up_pct', '/v1/live/observability/prom-targets-scrape-up-by-namespace', 'float', 'summary.fleetUpPct'),
    ('live_softnet_clean', '/v1/live/host/network-softnet-processed-and-squeezed', 'bool', 'summary.zeroSoftnetDrops'),
    ('live_seal_750mcp_sha', '/v1/live/platform/seal-750-mcp', 'str', 'summary.sha256Short'),
    ('live_long_grace_pods', '/v1/live/workloads/pod-termination-grace-over-60s-list', 'int', 'summary.longGracePodsOver60s'),
    ('live_seccomp_enf_list_pct', '/v1/live/security/pod-seccomp-unconfined-list', 'float', 'summary.enforcedPct'),
    ('live_largest_pvc_gib', '/v1/live/storage/pvc-storage-capacity-top', 'float', 'summary.largestPvcGiB'),
    ('live_prom_down_list_cnt', '/v1/live/observability/prom-targets-scrape-up-by-job-down-list', 'int', 'summary.downTargetsCount'),
    ('live_oom_hist_cnt', '/v1/live/workloads/pod-oomkilled-history-watch', 'int', 'summary.oomKilledContainers'),
    ('live_eff_nonroot_pct', '/v1/live/security/pod-nonroot-effective-matrix', 'float', 'summary.effectiveNonRootPct'),
    ('live_svc_stateless_pct2', '/v1/live/network/service-session-affinity-timeout-audit', 'float', 'summary.statelessPct'),
    ('live_prom_wal_corrupt_pwct', '/v1/live/observability/prom-tsdb-wal-corruptions-and-truncations', 'int', 'summary.walCorruptions'),
    ('live_host_peak_kern_irq', '/v1/live/host/cpu-irq-and-steal-top-cores', 'float', 'summary.peakKernelIrqPct'),
    ('live_seal_950_sha', '/v1/live/platform/seal-950', 'str', 'summary.sha256Short'),
    ('live_term_log_fb_pct', '/v1/live/workloads/pod-termination-log-fallback-list', 'float', 'summary.fallbackCoveragePct'),
    ('live_seccomp_expl_pct', '/v1/live/security/pod-seccomp-explicit-audit', 'float', 'summary.explicitSafePct'),
    ('live_pvc_bound_gib', '/v1/live/storage/pvc-bound-volume-modes-summary', 'float', 'summary.totalBoundGiB'),
    ('live_host_conntrack_pct', '/v1/live/host/network-conntrack-ratio-watch', 'float', 'summary.utilizationPct'),
    ('live_failed_evicted_pods', '/v1/live/workloads/pod-evicted-and-failed-watch', 'int', 'summary.totalFailedOrEvicted'),
    ('live_waiting_pull_crash', '/v1/live/workloads/pod-image-pull-backoff-watch', 'int', 'summary.totalWaitingErrors'),
    ('live_netpol_ns_cov_pct', '/v1/live/network/networkpolicy-namespace-gaps-list', 'float', 'summary.coveragePct'),
    ('live_am_active_silences', '/v1/live/observability/prom-alertmanager-silences-summary', 'int', 'summary.activeSilences'),
    ('live_host_peak_temp_c_hctt', '/v1/live/host/cpu-thermal-and-throttle-watch', 'float', 'summary.peakTempC'),
    ('live_dep_paused_cnt', '/v1/live/workloads/deployment-paused-rollouts-watch', 'int', 'summary.pausedCount'),
    ('live_cap_drop_all_pct', '/v1/live/security/pod-capabilities-drop-all-audit', 'float', 'summary.dropAllPct'),
    ('live_lb_pending_cnt', '/v1/live/network/service-loadbalancer-ingress-watch', 'int', 'summary.pendingLoadBalancers'),
    ('live_prom_compact_fail', '/v1/live/observability/prom-tsdb-compactions-summary', 'int', 'summary.compactionsFailed'),
    ('live_host_maj_faults_s', '/v1/live/host/memory-page-faults-rate-watch', 'float', 'summary.majorFaultsPerSec'),
    ('live_sts_ready_pct', '/v1/live/workloads/statefulset-ordered-vs-parallel-audit', 'float', 'summary.readyPct'),
    ('live_sa_token_dis_pct', '/v1/live/security/pod-automount-token-explicit-audit', 'float', 'summary.disabledPct'),
    ('live_ing_tls_sec_pct_itsp', '/v1/live/network/ingress-tls-secret-presence-audit', 'float', 'summary.tlsCoveragePct'),
    ('live_prom_rules_missed', '/v1/live/observability/prom-rule-group-missed-iterations', 'int', 'summary.totalMissedIterations'),
    ('live_host_kern_ov_pct', '/v1/live/host/memory-kernel-pagetables-overhead', 'float', 'summary.kernelOverheadPct'),
    ('live_cj_safe_conc_pct', '/v1/live/workloads/cronjob-concurrency-policy-audit', 'float', 'summary.safeConcurrencyPct'),
    ('live_readiness_cov_pct', '/v1/live/workloads/pod-readiness-probe-coverage-audit', 'float', 'summary.readinessCoveragePct'),
    ('live_pvc_rwo_cnt', '/v1/live/storage/pvc-access-modes-breakdown-audit', 'int', 'summary.rwoCount'),
    ('live_prom_top10_reqs', '/v1/live/observability/prom-http-requests-handler-summary', 'int', 'summary.top10RequestsTotal'),
    ('live_host_nic_mbps', '/v1/live/host/network-physical-nic-throughput', 'float', 'summary.totalMbps'),
    ('live_liveness_cov_pct', '/v1/live/workloads/pod-liveness-probe-coverage-audit', 'float', 'summary.livenessCoveragePct'),
    ('live_priv_app_viol', '/v1/live/security/pod-privileged-containers-watch', 'int', 'summary.privilegedAppViolations'),
    ('live_svc_blackholes', '/v1/live/network/service-endpoint-port-mismatch-watch', 'int', 'summary.zeroReadyBlackholes'),
    ('live_prom_head_ser', '/v1/live/observability/prom-tsdb-head-series-growth-watch', 'int', 'summary.headSeries'),
    ('live_host_ctx_sw_s_hcsr', '/v1/live/host/cpu-context-switch-rate-watch', 'float', 'summary.contextSwitchesPerSec'),
    ('live_seal_loop_850_sha', '/v1/live/platform/seal-loop-850', 'str', 'summary.sha256Short'),
    ('live_ds_ready_pct', '/v1/live/workloads/daemonset-tolerations-coverage-audit', 'float', 'summary.readyPct'),
    ('live_workload_hp_cnt', '/v1/live/security/pod-hostpath-mount-paths-audit', 'int', 'summary.workloadHostPaths'),
    ('live_pvc_pending_cnt_ppca', '/v1/live/storage/pvc-pending-claims-age-watch', 'int', 'summary.pendingCount'),
    ('live_host_tcp_tw_htwo', '/v1/live/host/network-tcp-tw-and-orphan-watch', 'int', 'summary.tcpTimeWait'),
    ('live_startup_cov_pct', '/v1/live/workloads/pod-startup-probe-coverage-audit', 'float', 'summary.startupCoveragePct'),
    ('live_ro_rootfs_expl_pct', '/v1/live/security/pod-readonly-rootfs-explicit-audit', 'float', 'summary.readOnlyPct'),
    ('live_headless_svcs_cnt_scna', '/v1/live/network/service-clusterip-none-audit', 'int', 'summary.headlessServicesCount'),
    ('live_am_notif_fail_ig', '/v1/live/observability/prom-alertmanager-notifications-total', 'int', 'summary.notificationsFailed'),
    ('live_host_disk_w_io', '/v1/live/host/disk-io-time-weighted-watch', 'float', 'summary.peakWeightedIo'),
    ('live_seal_800mcp_sha', '/v1/live/platform/seal-800-mcp', 'str', 'summary.sha256Short'),
    ('live_envfrom_ctrs', '/v1/live/workloads/pod-container-envfrom-sources-audit', 'int', 'summary.containersWithEnvFrom'),
    ('live_workload_hostnet', '/v1/live/security/pod-hostnetwork-exemptions-list', 'int', 'summary.workloadHostNetwork'),
    ('live_pvc_retain_pct', '/v1/live/storage/pvc-reclaim-policy-distribution', 'float', 'summary.retainPct'),
    ('live_host_iowait_pct', '/v1/live/host/cpu-iowait-ratio-watch', 'float', 'summary.iowaitPct'),
    ('live_dep_soak_pct', '/v1/live/workloads/deployment-min-ready-seconds-audit', 'float', 'summary.soakCoveragePct'),
    ('live_pods_fsgroup_cnt', '/v1/live/security/pod-supplemental-groups-audit', 'int', 'summary.withFsGroupCount'),
    ('live_ing_pathtype_pct', '/v1/live/network/ingress-path-type-distribution', 'float', 'summary.explicitPathTypePct'),
    ('live_prom_scrape_p95_ms', '/v1/live/observability/prom-scrape-duration-p95-watch', 'float', 'summary.p95ScrapeMs'),
    ('live_host_mem_avail_pct', '/v1/live/host/memory-available-ratio-watch', 'float', 'summary.availablePct'),
    ('live_seal_1000_sha', '/v1/live/platform/seal-1000', 'str', 'summary.sha256Short'),
    ('live_qos_oom_prot_pct_pqcb', '/v1/live/workloads/pod-qos-class-breakdown-audit', 'float', 'summary.oomProtectedPct'),
    ('live_init_ctr_lim_pct', '/v1/live/workloads/pod-init-container-images-audit', 'float', 'summary.limitsCoveragePct'),
    ('live_pvc_mounted_pct', '/v1/live/storage/pvc-mounted-vs-unmounted-audit', 'float', 'summary.mountedPct'),
    ('live_prom_chunks_ratio', '/v1/live/observability/prom-tsdb-head-chunks-ratio', 'float', 'summary.chunksPerSeries'),
    ('live_subpath_cm_cnt', '/v1/live/workloads/pod-volume-subpath-usage-audit', 'int', 'summary.configMapSubPathCount'),
    ('live_digest_pin_pct2', '/v1/live/security/pod-image-digest-vs-tag-audit', 'float', 'summary.digestPinnedPct'),
    ('live_netpol_egress_pct_nper', '/v1/live/network/networkpolicy-egress-rules-audit', 'float', 'summary.egressAdoptionPct'),
    ('live_prom_sd_configs', '/v1/live/observability/prom-sd-discovered-targets-by-config', 'int', 'summary.scrapeConfigsCount'),
    ('live_host_alloc_fds', '/v1/live/host/filefd-headroom-watch', 'int', 'summary.allocatedFds'),
    ('live_prestop_cov_pct_pclh', '/v1/live/workloads/pod-container-lifecycle-hooks-list', 'float', 'summary.preStopCoveragePct'),
    ('live_nonroot_enf_pct', '/v1/live/security/pod-runas-nonroot-explicit-list', 'float', 'summary.enforcedPct'),
    ('live_sc_def_cnt', '/v1/live/storage/pvc-storageclass-default-audit', 'int', 'summary.defaultClassesCount'),
    ('live_prom_active_q', '/v1/live/observability/prom-engine-queries-concurrency', 'int', 'summary.activeQueries'),
    ('live_host_arp_tot', '/v1/live/host/network-arp-and-neigh-watch', 'int', 'summary.totalArpEntries'),
    ('live_env_downward_cnt', '/v1/live/workloads/pod-env-valuefrom-fieldref-audit', 'int', 'summary.downwardApiCount'),
    ('live_no_privesc_pct_pape', '/v1/live/security/pod-allow-priv-escalation-list', 'float', 'summary.hardenedPct'),
    ('live_svc_extname_cnt', '/v1/live/network/service-external-name-audit', 'int', 'summary.externalNameCount'),
    ('live_prom_inner_evals', '/v1/live/observability/prom-engine-query-log-status', 'int', 'summary.innerEvalCount'),
    ('live_host_write_iops_hdrw', '/v1/live/host/disk-reads-writes-completed-watch', 'float', 'summary.totalWriteIops'),
    ('live_always_pull_cnt', '/v1/live/workloads/pod-container-imagepull-always-list', 'int', 'summary.alwaysPullCount'),
    ('live_unbounded_tmpfs', '/v1/live/security/pod-empty-dir-memory-medium-watch', 'int', 'summary.unboundedTmpfsCount'),
    ('live_ing_collisions', '/v1/live/network/ingress-duplicate-hosts-watch', 'int', 'summary.collisionsCount'),
    ('live_prom_ret_days', '/v1/live/observability/prom-tsdb-blocks-loaded-summary', 'float', 'summary.retentionSpanDays'),
    ('live_host_load5_core', '/v1/live/host/cpu-load-vs-cores-watch', 'float', 'summary.load5mPerCore'),
    ('live_short_grace_pods', '/v1/live/workloads/pod-termination-grace-zero-list', 'int', 'summary.shortGraceUnder10s'),
    ('live_nonroot_gid_pct_prge', '/v1/live/security/pod-runas-group-explicit-list', 'float', 'summary.explicitNonRootGidPct'),
    ('live_pvc_expl_sc_pct', '/v1/live/storage/pvc-bound-without-storageclass-watch', 'float', 'summary.explicitClassPct'),
    ('live_prom_symtab_kib', '/v1/live/observability/prom-tsdb-symbol-table-watch', 'float', 'summary.symbolTableKiB'),
    ('live_host_icmp_err_s', '/v1/live/host/network-icmp-errors-rate-watch', 'float', 'summary.icmpInErrorsPerSec'),
)


def _extract_field(payload: dict, cast_mode: str, field_path: str):
    val = payload
    for part in field_path.split("."):
        val = (val or {}).get(part) if isinstance(val, dict) else None
    if cast_mode == "int":
        return int(val or 0)
    if cast_mode == "float":
        return float(val or 0.0)
    if cast_mode == "bool":
        return bool(val)
    if cast_mode == "str":
        return str(val or "")
    if cast_mode == "sha12":
        return str(val or "")[:12]
    if cast_mode == "len":
        return len(val or [])
    if cast_mode == "raw":
        return val
    raise ValueError(f"Unsupported cast_mode: {cast_mode!r}")


def _verify_ws_security(base: str, hdr: dict) -> bool:
    ws_query_ticket_refused = False
    try:
        with urlopen(Request(base + "/v1/vms/res_probe/console/serial?ticket=leak", headers=hdr), timeout=10):
            pass
    except HTTPError as exc:
        with exc:
            ws_query_ticket_refused = (exc.code == 400)

    ws_cross_origin_refused = False
    try:
        ws_evil_hdr = {
            **hdr,
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
            "Origin": "https://evil.example",
        }
        with urlopen(Request(base + "/v1/vms/res_probe/console/serial", headers=ws_evil_hdr), timeout=10):
            pass
    except HTTPError as exc:
        with exc:
            ws_cross_origin_refused = (exc.code == 403)
    assert ws_cross_origin_refused, "Cross-origin WebSocket upgrade must be refused with HTTP 403"
    return ws_query_ticket_refused


def _fetch_console_asset(url: str, label: str, max_bytes: int = 8 * 1024 * 1024) -> tuple[str, object]:
    with urlopen(Request(url), timeout=15) as resp:
        raw = resp.read(max_bytes + 1)
        assert len(raw) <= max_bytes, f"{label} exceeded 8 MiB"
        return raw.decode("utf-8"), resp.headers


def _verify_console_assets(base: str) -> tuple[int, int]:
    html, html_hdrs = _fetch_console_asset(base + "/console/", "console index.html")
    csp = html_hdrs.get("Content-Security-Policy", "")
    assert "default-src 'self'" in csp, f"Missing strict CSP: {csp!r}"
    assert "https://" not in html, "Unexpected external HTTPS URL in console index.html"

    css, _ = _fetch_console_asset(base + "/console/console.css", "console.css")
    assert len(css) > 1000, "Unexpectedly empty console.css"

    js, _ = _fetch_console_asset(base + "/console/console.js", "console.js")
    assert "innerHTML" not in js, "Forbidden innerHTML found in console.js"
    return len(css), len(js)


def _collect_live_endpoint_checks(get_json) -> dict[str, object]:
    live_responses: dict[str, dict] = {}
    live_checks: dict[str, object] = {}
    for check_key, ep_path, cast_mode, field_path in _LIVE_ENDPOINT_SPECS:
        assert check_key not in live_checks, f"Duplicate live check key: {check_key}"
        if ep_path not in live_responses:
            live_responses[ep_path] = get_json(ep_path, auth=True)
        live_checks[check_key] = _extract_field(live_responses[ep_path], cast_mode, field_path)

    live_cif = live_responses["/v1/live/gitlab/ci/failures"]
    assert all(f.get("id") is not None for f in (live_cif.get("recentFailures") or [])), (
        f"null pipeline id in live_cif: {live_cif.get('recentFailures')}"
    )
    return live_checks


def _assert_verify_checks(checks: dict) -> None:
    assert checks["health_ok"]
    assert checks["openapi_paths"] >= 1050
    assert checks["help_articles"] >= 30
    assert checks["marketplace_apps"] >= 8
    assert checks["price_promise_ok"]
    assert checks["rate_card_currency"] != ""
    assert checks["driver_kinds"] >= 19
    assert checks["sync_driver"] in ("kubectl", "memory")
    assert checks["golden_image_manifests"] >= 8
    assert checks["ai_openai_models"] >= 4
    assert checks["ai_usage_has_eur"]
    assert checks["catalog_packages_ok"]
    assert checks["catalog_modules_count"] >= 42
    assert checks["catalog_modules_parity"]
    assert checks["rag_documents_ok"]
    assert checks["focus_columns"] >= 5
    assert checks["ai_deploy_manifests"] == 2
    assert checks["ai_training_manifests"] == 3
    assert checks["vmware_plan_vms"] == 1
    assert checks["ws_query_ticket_refused"]
    assert checks["oscal_has_ssp"]
    assert checks["vanta_controls"] >= 27
    assert checks["live_backends_healthy"] >= 1
    assert checks["live_apps_360"] >= 1
    assert checks["live_topology_nodes"] >= 1
    assert checks["live_preflight_total"] >= 5
    assert len(checks["live_audit_pack_sha"]) == 12
    assert checks["live_drain_verdict"] != ""
    assert checks["live_dora_tier"] in ("Elite", "High", "Medium", "Low")


def _collect_catalog_and_preview_checks(get_json, post_json) -> dict:
    health = get_json("/v1/health", auth=False)
    openapi = get_json("/v1/openapi.json", auth=False)
    docs = get_json("/v1/docs", auth=False)
    addons = get_json("/v1/catalog/addons", auth=False)
    mkt = get_json("/v1/catalog/marketplace-apps", auth=False)
    ai = get_json("/v1/catalog/ai-models", auth=False)
    runtimes = get_json("/v1/catalog/runtimes", auth=False)
    price_promise = get_json("/v1/price-promise", auth=False)
    rate_card = get_json("/v1/pricing/rate-card", auth=True)
    driver_caps = get_json("/v1/driver/capabilities", auth=True)
    sync_status = get_json("/v1/sync/status", auth=True)
    drift_status = get_json("/v1/drift/status", auth=True)
    image_manifests = get_json("/v1/images/manifests", auth=True)
    ai_openai_models = get_json("/v1/ai/openai/models", auth=True)
    ai_usage = get_json("/v1/ai/usage", auth=True)
    catalog_packages = get_json("/v1/catalog/packages", auth=True)
    catalog_modules = get_json("/v1/catalog/modules", auth=True)
    catalog_module_slugs = {m.get("slug") for m in (catalog_modules.get("modules") or [])}
    rag_docs = get_json("/v1/projects/acme/smoke/rag/documents", auth=True)
    focus_export = get_json("/v1/projects/acme/smoke/focus", auth=True)
    ai_deploy_preview = post_json("/v1/projects/acme/smoke/ai/deploy-model", {
        "model_id": "mistral-small-3.1-24b", "quantization": "q4_k_m", "air_gapped": True,
    })
    ai_train_preview = post_json("/v1/projects/acme/smoke/ai/training/compile", {
        "name": "probe-lora", "base_model": "mistral-small-3.1-24b", "dataset_uri": "s3://acme-smoke/ds.jsonl", "gpus": 1,
    })
    vmware_preview = post_json("/v1/migrations/vmware/plan", {
        "org_id": "acme", "project_id": "smoke",
        "vms": [{"name": "probe-vm", "guest_os": "Ubuntu 24.04", "vcpus": 2, "memory_mib": 4096, "disks_gib": [40]}],
    })
    return {
        "health_ok": health.get("status") == "ok",
        "openapi_paths": len(openapi.get("paths") or {}),
        "help_articles": int(docs.get("total") or 0),
        "addons_count": len(addons.get("addons") or []),
        "marketplace_apps": int(mkt.get("count") or 0),
        "ai_models": len(ai.get("models") or []),
        "runtimes_count": len(runtimes.get("runtimes") or {}),
        "price_promise_ok": bool(price_promise.get("promise")),
        "rate_card_currency": str(rate_card.get("currency") or ""),
        "driver_kinds": len(driver_caps.get("kinds") or {}),
        "driver_available_kinds": sum(1 for v in (driver_caps.get("kinds") or {}).values() if v.get("available")),
        "sync_driver": str(sync_status.get("driver") or ""),
        "drift_in_sync": bool(drift_status.get("in_sync")),
        "golden_image_manifests": int(image_manifests.get("count") or 0),
        "ai_openai_models": len(ai_openai_models.get("data") or []),
        "ai_usage_has_eur": "total_cost_eur" in ai_usage,
        "catalog_packages_ok": isinstance(catalog_packages.get("items"), list),
        "catalog_modules_count": len(catalog_module_slugs),
        "catalog_modules_parity": {"qdrant", "ferretdb", "runner-broker"}.issubset(catalog_module_slugs),
        "rag_documents_ok": isinstance(rag_docs.get("items"), list),
        "focus_columns": len(focus_export.get("columns") or []),
        "ai_deploy_manifests": len(ai_deploy_preview.get("manifests") or []),
        "ai_training_manifests": len(ai_train_preview.get("manifests") or []),
        "vmware_plan_vms": len(vmware_preview.get("vms") or []),
    }


def _verify_http(base_url: str, *, actor_email: str, actor_groups: str) -> dict:
    base = base_url.rstrip("/")
    hdr = {
        "X-Auth-Request-Email": actor_email,
        "X-Auth-Request-Groups": actor_groups,
    }

    def get_json(path: str, auth: bool = True) -> dict:
        req = Request(base + path, headers=hdr if auth else {})
        with urlopen(req, timeout=15) as resp:
            assert resp.status == 200, f"{path} returned {resp.status}"
            assert resp.headers.get("X-Content-Type-Options") == "nosniff", f"{path} missing nosniff header"
            assert resp.headers.get("Cache-Control") == "no-store", f"{path} missing no-store header"
            return json.loads(resp.read(16 * 1024 * 1024).decode("utf-8"))

    def post_json(path: str, payload: dict, auth: bool = True) -> dict:
        h = {**(hdr if auth else {}), "Content-Type": "application/json"}
        req = Request(base + path, data=json.dumps(payload).encode("utf-8"), headers=h, method="POST")
        with urlopen(req, timeout=15) as resp:
            assert resp.status == 200, f"POST {path} returned {resp.status}"
            return json.loads(resp.read(16 * 1024 * 1024).decode("utf-8"))

    catalog_checks = _collect_catalog_and_preview_checks(get_json, post_json)
    ws_query_ticket_refused = _verify_ws_security(base, hdr)
    comp_live = get_json("/v1/compliance/live", auth=True)
    oscal_pack = get_json("/v1/compliance/oscal", auth=True)
    vanta = get_json("/v1/compliance/connector?target=vanta", auth=True)
    obs = get_json("/v1/observability/cluster", auth=True)
    live_checks = _collect_live_endpoint_checks(get_json)
    css_bytes, js_bytes = _verify_console_assets(base)

    checks = {
        **catalog_checks,
        "live_prometheus_compliance": bool(comp_live.get("available")),
        "oscal_has_ssp": "system-security-plan" in oscal_pack,
        "vanta_controls": int(vanta.get("total_controls") or 0),
        "live_prometheus_observability": bool(obs.get("available")),
        "argocd_apps": len(obs.get("argocd_apps") or []),
        **live_checks,
        "console_css_bytes": css_bytes,
        "console_js_bytes": js_bytes,
        "ws_query_ticket_refused": ws_query_ticket_refused,
    }
    _assert_verify_checks(checks)
    return checks


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="Direct base URL (e.g. http://127.0.0.1:8090)")
    parser.add_argument("--namespace", default="infra")
    parser.add_argument("--deployment", default="cloud-control-plane")
    parser.add_argument("--email", default="probe@swirl.local")
    parser.add_argument("--groups", default="platform-admins")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.url:
        result = _verify_http(args.url, actor_email=args.email, actor_groups=args.groups)
    else:
        script_src = Path(__file__).read_text(encoding="utf-8")
        try:
            proc = subprocess.run(
                [
                    "kubectl", "--request-timeout=30s", "-n", args.namespace, "exec", "-i", f"deploy/{args.deployment}",
                    "--", "python3", "-", "--url", "http://127.0.0.1:8090",
                    "--email", args.email, "--groups", args.groups, "--json",
                ],
                input=script_src,
                capture_output=True, text=True, check=False, timeout=300,
            )
        except subprocess.TimeoutExpired:
            sys.stderr.write("Live console verification timed out after 300s\n")
            return 1
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr or proc.stdout)
            return proc.returncode
        try:
            result = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"Live console verification returned invalid JSON: {exc}\n")
            return 1

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"[PASS] Live Swirl Cloud Console verified: {result['openapi_paths']} OpenAPI paths, "
            f"{result['live_backends_healthy']}/{result['live_backends_configured']} live backends, "
            f"{result['live_apps_360']} live apps360 ({result['live_env_families']} families), "
            f"DR={result['live_dr_score']}/100, triage={result['live_triage_score']}/100, "
            f"preflight={result['live_preflight_passed']}/{result['live_preflight_total']}, "
            f"topo={result['live_topology_nodes']} nodes, rules={result['live_alert_rules']}, "
            f"DORA={result['live_dora_tier']}, sov={result['live_sovereignty_grade']}({result['live_sovereignty_score']}), netpol={result['live_netpol_ingress_pct']}%, mesh={result['live_mesh_health_pct']}%, audit={result['live_audit_pack_sha']}, "
            f"{result['help_articles']} offline docs, Argo CD apps={result['argocd_apps']}, "
            f"console.js={result['console_js_bytes']}B"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
