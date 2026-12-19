#!/usr/bin/env python3
"""Read-only-first Model Context Protocol (MCP) server for Swirl Cloud (ADR 0043, TODO §52/§64).

Speaks JSON-RPC 2.0 over stdio for AI coding agents (Claude Code, Cursor, Codex).
Authenticates using a hashed project API key from SWIRL_CLOUD_API_KEY (never via CLI args),
enforces the single policy decision point (cloud_control_plane.authorize), blocks prod
mutations for agent tokens, and writes every allowed/denied call to audit_events.
"""

import argparse
import json
import os
from pathlib import Path
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import app_deployment_order  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cloud_images  # noqa: E402
import cloud_placement  # noqa: E402
import cloud_rate_card  # noqa: E402
import cloud_sizes  # noqa: E402
import console_governance  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "swirl_list_sizes",
        "description": "List fixed-price sizes (with operator rate-card overrides applied) for VMs, volumes, Postgres, Kamaji Kubernetes, buckets and CI runners.",
        "inputSchema": {
            "type": "object",
            "properties": {"category": {"type": "string", "enum": list(cloud_sizes.CATEGORIES)}},
        },
    },
    {
        "name": "swirl_get_rate_card",
        "description": "Read the enterprise pricing rate card (active currency, live metering/AI token rates, and size overrides).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_driver_capabilities",
        "description": "Check which cloud resource kinds the active driver can provision (installed Kubernetes/Cozystack operator APIs).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_drift_status",
        "description": "Inspect the latest control-plane drift sweep comparing desired running resources against live driver objects.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_render_golden_image_manifests",
        "description": "Render declarative digest-pinned CDI DataVolume and DataSource manifests for all non-EOL golden VM images.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "arch": {"type": "string", "enum": ["x86_64", "arm64"]},
                "namespace": {"type": "string"},
                "storage_class": {"type": "string"},
            },
        },
    },
    {
        "name": "swirl_list_resources",
        "description": "List cloud resources in the scoped project.",
        "inputSchema": {
            "type": "object",
            "properties": {"kind": {"type": "string"}},
        },
    },
    {
        "name": "swirl_get_quota",
        "description": "Return current project resource quotas, usage and monthly EUR spending ceiling.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_get_metering",
        "description": "Return exact relational resource-hour metering and accrued EUR for the project.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_list_events",
        "description": "Return append-only audit events for the project (including agent actions).",
        "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
    },
    {
        "name": "swirl_render_manifests",
        "description": "Render declarative Cozystack/Kubernetes manifests for a resource ID in the scoped project.",
        "inputSchema": {
            "type": "object",
            "required": ["resource_id"],
            "properties": {"resource_id": {"type": "string"}},
        },
    },
    {
        "name": "swirl_list_hosts",
        "description": "List enrolled hypervisor hosts and available capacity.",
        "inputSchema": {
            "type": "object",
            "properties": {"region": {"type": "string"}},
        },
    },
    {
        "name": "swirl_create_sandbox_resource",
        "description": "Create a non-prod sandbox cloud resource (requires an explicitly write-scoped token; prod is refused).",
        "inputSchema": {
            "type": "object",
            "required": ["kind", "name"],
            "properties": {
                "kind": {"type": "string", "enum": list(cp.PREFIXES)},
                "name": {"type": "string"},
                "size": {"type": "string"},
                "region": {"type": "string"},
                "env": {"type": "string"},
                "spec": {"type": "object"},
                "idempotency_key": {"type": "string"},
            },
        },
    },
    {
        "name": "swirl_plan_deployment_waves",
        "description": "Validate multi-service Argo CD sync-wave DAG (data -> jobs -> backends -> frontends) and detect cycles or stage inversions.",
        "inputSchema": {
            "type": "object",
            "required": ["services"],
            "properties": {
                "services": {"type": "array", "items": {"type": "object"}},
                "failing_services": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "swirl_list_deployments",
        "description": "List signed project deployment revisions, Trivy CVE scan status, and Argo CD sync state.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_manage_ephemeral_preview",
        "description": "List active ephemeral MR previews (read-only) or launch a non-prod MR preview (<=168h TTL; requires write-scoped token).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "create"]},
                "app_name": {"type": "string"},
                "mr_number": {"type": "integer"},
                "branch": {"type": "string"},
                "ttl_hours": {"type": "integer"},
            },
        },
    },
    {
        "name": "swirl_list_compliance_controls",
        "description": "Return Swirl Cloud's compliance control catalog and regulatory framework mappings (NIS2, ISO 27001, DORA, GDPR, SOC 2, HDS, BSI C5, CIS).",
        "inputSchema": {
            "type": "object",
            "properties": {"framework": {"type": "string"}},
        },
    },
    {
        "name": "swirl_live_cluster_summary",
        "description": "Read-only live Kubernetes cluster summary (nodes, workload counts, ExternalSecrets, warning events) from the live Swirl Cloud API (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_workloads",
        "description": "Read-only list of live Kubernetes Deployments and Pods from the live Swirl Cloud API (--api-url).",
        "inputSchema": {
            "type": "object",
            "properties": {"namespace": {"type": "string"}},
        },
    },
    {
        "name": "swirl_live_argocd",
        "description": "Read-only list of live Argo CD GitOps Applications, sync status, and health from the live Swirl Cloud API (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_compliance",
        "description": "Read-only live Prometheus compliance framework passing ratios and individual check statuses from the live Swirl Cloud API (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_metering",
        "description": "Read-only live per-namespace Prometheus CPU, RAM, PVC storage, and monthly EUR metering from the live Swirl Cloud API (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_db_roles",
        "description": "Read-only list of layered Vault dynamic PostgreSQL database roles (non-prod RW/RO, prod RO-only, zero platform DBs) from the live Swirl Cloud API (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_export_readiness",
        "description": "Read-only live 11-domain sovereign exit export readiness matrix from the live Swirl Cloud API (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_posture",
        "description": "Read-only live Prometheus bare-metal NVMe SMART, Lynis hardening, K3s TLS cert expiry, datastore SLIs, 14 governance duties, and AWS cost savings benchmark (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cronjobs",
        "description": "Read-only list of live Kubernetes CronJobs and their latest Job status (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_routing",
        "description": "Read-only list of live Kubernetes Ingress HTTPS routes and cert-manager TLS Certificates (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_alerts",
        "description": "Read-only list of live firing and pending Prometheus alerts, severity breakdown, and rule-group health (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_credential_ages",
        "description": "Read-only Vault secret rotation ages and versions from Prometheus (metadata only, zero secret values) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_vulnerabilities",
        "description": "Read-only live Trivy container image and bare-metal host package CVE breakdown from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_hotspots",
        "description": "Read-only live top CPU and RAM consuming Kubernetes pods from Prometheus cAdvisor metrics (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pipelines",
        "description": "Read-only list of recent live GitLab CI/CD pipelines across all repositories in the platform group (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_quotas",
        "description": "Read-only list of live Kubernetes Namespace ResourceQuotas (used vs hard limits) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_detail",
        "description": "Read-only kubectl-describe-style live pod inspector (status, resources, security posture, volumes, events — never env values or secrets) (--api-url).",
        "inputSchema": {
            "type": "object",
            "required": ["namespace", "pod"],
            "properties": {"namespace": {"type": "string"}, "pod": {"type": "string"}},
        },
    },
    {
        "name": "swirl_live_network_policies",
        "description": "Read-only list of live Kubernetes NetworkPolicies and per-namespace Zero-Trust default-deny ingress/egress posture (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_hardening",
        "description": "Read-only live Kubernetes Deployment, StatefulSet, and DaemonSet PSS-Restricted and resource-limit hardening audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_datastores",
        "description": "Read-only live PostgreSQL, Redis, Kafka, MongoDB, Elasticsearch, and Longhorn storage health and capacity telemetry from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_capacity",
        "description": "Read-only live Kubernetes node and per-namespace CPU, memory, and pod request-vs-allocatable headroom budget (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_events",
        "description": "Read-only live Kubernetes Warning and Normal cluster events with optional namespace and type filter (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}, "type": {"type": "string", "enum": ["Warning", "Normal"]}}},
    },
    {
        "name": "swirl_live_iam_oidc",
        "description": "Read-only live Keycloak realm OIDC discovery metadata and active public JWKS signing/encryption keys (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_registry",
        "description": "Read-only list of live sovereign GitLab Container Registry OCI repositories and online-GC status (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_registry_tags",
        "description": "Read-only list of published OCI tags for a live GitLab Container Registry repository (--api-url).",
        "inputSchema": {
            "type": "object",
            "required": ["project_id", "repository_id"],
            "properties": {"project_id": {"type": "integer"}, "repository_id": {"type": "integer"}},
        },
    },
    {
        "name": "swirl_live_services",
        "description": "Read-only list of live Kubernetes Services joined with live ready and not-ready Endpoint counts (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_diagnostics",
        "description": "Read-only redacted, SHA-256 checksummed live platform diagnostic snapshot (nodes, capacity, Argo CD, unhealthy services, hardening, alerts, compliance, warning events — zero secrets) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_probes",
        "description": "Read-only live synthetic HTTPS availability probes, 6h SLO uptime ratios, rendered page probes, and Keycloak SSO sign-in probes from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_silences",
        "description": "Read-only list of active and pending Alertmanager silences (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_certificates",
        "description": "Read-only live HTTPS endpoint TLS certificates (with TLS version), Traefik TLS certificates, and K3s cluster PKI expiration inventory from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_maintenance",
        "description": "Read-only live host systemd maintenance timers, audit seal, evidence pack, restore drill, AIDE file integrity, and Postfix mail relay health from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_images",
        "description": "Read-only live running container image supply-chain inventory (registry origin, @sha256 digest pinning, runtime imageID digests, pod counts) (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_trends",
        "description": "Read-only live Prometheus time-series telemetry trends (CPU %, Memory %, HTTP RPS, HTTPS probe latency, network MB/s, disk %) over 1h/6h/24h/7d (--api-url).",
        "inputSchema": {"type": "object", "properties": {"window": {"type": "string", "enum": ["1h", "6h", "24h", "7d"]}}},
    },
    {
        "name": "swirl_live_apps",
        "description": "Read-only Live Application 360 Service Catalog joining deployed Argo CD apps with live Deployments, Pods, CPU/RAM, HTTPS URLs, 6h SLO uptime, and ExternalSecrets (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_rightsizing",
        "description": "Read-only live FinOps container right-sizing and OOM-risk advisor comparing Prometheus CPU/RAM usage against Kubernetes requests and limits (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_configmaps",
        "description": "Read-only list of non-secret application ConfigMaps across apps/apps-int/apps-uat/corp (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_triage",
        "description": "Read-only automated live cluster incident triage and health score (0-100) across alerts, pods, Argo CD, ExternalSecrets, Services, OOM risk, storage fill runway, host timers, and TLS certs (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_status",
        "description": "Read-only control plane backend integration connectivity, latency matrix (Kubernetes, Prometheus, Alertmanager, Vault, Keycloak, GitLab), OpenAPI surface count, and audit ledger count (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_app_matrix",
        "description": "Read-only multi-environment promotion & rollout drift matrix comparing live application Git revisions, container image tags, and replica readiness across int/uat/prod/corp (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_dr_readiness",
        "description": "Read-only live Disaster Recovery & RPO Confidence Scorecard (0-100) across Longhorn off-site backup freshness, CSI snapshots, weekly restore drill proof, audit seal, and host backup timers (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_top",
        "description": "Read-only live SRE top-consuming pods leaderboard by CPU millicores, memory working set MiB, network I/O KiB/s, and restart count from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
    },
    {
        "name": "swirl_live_traffic",
        "description": "Read-only live Traefik Ingress HTTP traffic analytics per service from Prometheus: 5m RPS, request counts, 2xx/3xx/4xx/5xx error rates, and P95 latency ms (--api-url).",
        "inputSchema": {"type": "object", "properties": {"window": {"type": "string", "enum": ["1h", "6h", "24h"]}}},
    },
    {
        "name": "swirl_live_governance",
        "description": "Read-only live Kubernetes cluster governance & resilience posture: PriorityClasses (with active pod counts), PodDisruptionBudgets, LimitRanges, and StorageClasses (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets",
        "description": "Read-only live Prometheus scrape targets health (UP/DOWN, scrape durations, last error) grouped by job plus TSDB active series and storage size (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_storage",
        "description": "Read-only live bare-metal host filesystems, NVMe drive inventory/firmware/wear endurance, disk I/O MB/s, and hardware thermal sensors from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_search",
        "description": "Read-only unified live cluster-wide search across Pods, Deployments, StatefulSets, DaemonSets, HTTPS Ingresses, CronJobs, and Argo CD apps (--api-url).",
        "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}, "limit": {"type": "integer"}}},
    },
    {
        "name": "swirl_live_logging",
        "description": "Read-only live Elasticsearch cluster health (docs, shards, JVM heap %, disk %, indexing docs/s) and Fluent Bit shipping throughput/drops from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_vault_status",
        "description": "Read-only live Vault KMS seal/active/version health and External Secrets Operator 24h sync calls, errors, and readiness matrix (--api-url, zero secret reads).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_argocd_metrics",
        "description": "Read-only live Argo CD GitOps controller performance telemetry from Prometheus: reconciliation rate, P95 reconcile & Git fetch latency, and 24h sync counts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_runners",
        "description": "Read-only live GitLab CI Runner fleet concurrency slots, active running jobs, 24h job pass/fail rate, and queue P90 wait time from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_controlplane",
        "description": "Read-only live Kubernetes control-plane telemetry: CoreDNS QPS, cache hit %, P95 latency ms, rcode breakdown, and K3s API server SLI latency & 5xx rate (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_restarts",
        "description": "Read-only forensic audit of live container restarts, OOMKills (exit 137), CrashLoopBackOff, and last termination exit codes across readable namespaces (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_slo",
        "description": "Read-only live multi-window SRE SLO availability (5m/30m/1h/6h) and error-budget burn-rate matrix across all published HTTPS services (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_network",
        "description": "Read-only live bare-metal host NIC throughput (RX/TX Mbps), TCP socket states, packet drops, and per-namespace pod bandwidth from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvcs",
        "description": "Read-only live all-cluster PersistentVolumeClaims joined with Prometheus byte fill %, inode utilization %, and predicted days-until-full runway (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_executive_report",
        "description": "Read-only live Executive Platform Health, Sovereignty, Security, and SRE Operations Report returning structured JSON and ready-to-share GFM Markdown (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_chargeback",
        "description": "Read-only live per-namespace FinOps showback & EUR cost attribution from Prometheus CPU/RAM/PVC share vs hyperscaler equivalent (--api-url).",
        "inputSchema": {"type": "object", "properties": {"monthlyEur": {"type": "number"}}},
    },
    {
        "name": "swirl_live_topology",
        "description": "Read-only live Kubernetes service dependency graph (nodes and edges) joining HTTPS Ingresses -> Services -> Deployments (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_preflight",
        "description": "Read-only 8-gate live Release Pre-Flight check verifying release freeze, nodes, Argo CD, CrashLoops/OOMKills, Vault/ESO, critical alerts, TLS certs, and storage runway (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_iam_sessions",
        "description": "Read-only summary of all currently active Keycloak SSO sessions across enabled realm users (usernames, IPs, clients, timestamps) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_audit_pack",
        "description": "Read-only SHA-256 checksummed Live Compliance & Sovereignty Audit Readiness Evidence Package across 7 live runtime pillars (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_drain_readiness",
        "description": "Read-only Node Maintenance & Reboot Drain-Readiness Simulator (single-replica impact, StatefulSets, PDB blockers, release freezes, ordered checklist) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_configmaps_diff",
        "description": "Read-only cross-environment ConfigMap drift diff comparing non-secret keys and values across apps-int, apps-uat, apps (prod), and corp (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_alert_rules",
        "description": "Read-only catalog of all live Prometheus alerting rules across every rule group (firing/pending/inactive state, severity, duration, PromQL expression) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_throttling",
        "description": "Read-only per-container CPU CFS throttling percentage and memory limit saturation pressure forensics from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_dora",
        "description": "Read-only DORA Engineering & Delivery Metrics (Deployment Frequency, CI Lead Time, Change Failure Rate, SLO Reliability tier) computed live from Argo CD, GitLab CI, and Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_hygiene",
        "description": "Read-only SRE Production-Readiness Workload Hygiene Audit (liveness/readiness probes, CPU/Memory requests & limits, mutable :latest tags) across live workloads (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_api_metrics",
        "description": "Read-only Console API runtime HTTP telemetry (uptime, requests, gzip KiB saved, 304 cache hits, slowest/busiest routes with P95 latency ms) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cronjobs_health",
        "description": "Read-only CronJob SLA & Missed-Run Monitor flagging failed recent jobs, stale schedules, suspended jobs, and never-scheduled CronJobs (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_storage_health",
        "description": "Read-only Longhorn v1beta2 Volume robustness (healthy/degraded/faulted), attachment state, replica counts, and actual vs nominal GiB telemetry (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_netpol_audit",
        "description": "Read-only pod-level Zero-Trust NetworkPolicy selector coverage audit identifying Ingress/Egress protected vs unprotected running pods (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_postmortem",
        "description": "Read-only chronological multi-source Incident Post-Mortem & Weekly Ops Review timeline (K8s warnings, container restarts, Argo CD deploys, audit log) in JSON + Markdown (--api-url).",
        "inputSchema": {"type": "object", "properties": {"hours": {"type": "integer"}}},
    },
    {
        "name": "swirl_live_services_audit",
        "description": "Read-only Service Mesh & Dead-Backend Auditor identifying Ingress routes pointing to 0-ready-endpoint Services, NotReady pods, and exposed NodePort/LoadBalancer Services (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_capacity_forecast",
        "description": "Read-only 30d/90d linear capacity saturation forecast (CPU, RAM, root disk, PVC pool, Prometheus TSDB) from Prometheus predict_linear (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_externalsecrets_audit",
        "description": "Read-only ExternalSecrets sync age, Vault SecretStore ref, refresh interval, and staleness audit across readable namespaces (zero Secret reads) (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_mrs_audit",
        "description": "Read-only open GitLab Merge Requests and Stale MR Radar (>7d without update, Draft/WIP detection) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_scheduling",
        "description": "Read-only Pod QoS class (Guaranteed/Burstable/BestEffort), PriorityClass distribution, host-namespace flags, and Pending pod root-cause diagnostics (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_sovereignty",
        "description": "Read-only 8-pillar Sovereign Cloud & Operational Maturity Scorecard (0-100 score + letter grade) computed live across TLS/Vault, Zero-Trust, PSS, Hygiene, Supply Chain, GitOps, SLOs, and Compliance/DR (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_registry_hygiene",
        "description": "Read-only sovereign GitLab Container Registry hygiene cross-reference against live running Kubernetes pod images (active vs unused repos) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_rightsizing_patches",
        "description": "Read-only Kubernetes resources YAML right-sizing patch generator with safe 35% headroom and reclaimable CPU/RAM summary from live Prometheus telemetry (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_age",
        "description": "Read-only running Pod runtime age audit flagging stale >30d pods needing refresh across readable namespaces (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_silences_audit",
        "description": "Read-only Alertmanager silences audit flagging long-lived >7d silences and currently suppressed firing alerts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_deployment_history",
        "description": "Read-only Kubernetes Deployment ReplicaSet revision history (revision numbers, images, active vs retired ReplicaSets) (--api-url).",
        "inputSchema": {"type": "object", "required": ["namespace", "deployment"], "properties": {"namespace": {"type": "string"}, "deployment": {"type": "string"}}},
    },
    {
        "name": "swirl_live_quotas_audit",
        "description": "Read-only ResourceQuota utilization audit flagging namespace quota dimensions nearing exhaustion (>=75% warn, >=90% critical) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_weekly_digest",
        "description": "Read-only Weekly Operations & SLA Digest generator (SLO availability, 7d deployments, runtime stability, compliance & DR proof) in JSON + Markdown (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_efficiency",
        "description": "Read-only per-namespace CPU & Memory allocation efficiency matrix comparing actual Prometheus usage against Kubernetes requests (slack cores, slack GiB, efficiency %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_info",
        "description": "Read-only bare-metal host OS, kernel release, K3s kubelet, containerd, exact uptime days, CPU cores, total RAM GiB, and 1m/5m/15m load averages (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_events_summary",
        "description": "Read-only aggregation of live Kubernetes Warning & Normal cluster events by reason, namespace, and noisiest recurring objects (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_capabilities",
        "description": "Read-only machine-readable platform capabilities, OpenAPI surface count, connected backends, and caller RBAC permissions (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_runbooks",
        "description": "Read-only contextual SRE remediation playbook matcher mapping active anomalies to CLI commands and Console deep-links (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_iam_audit",
        "description": "Read-only Keycloak realm IAM security posture audit (0-100 score across privileged MFA, user MFA coverage, unverified emails, dormant group members) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_health_matrix",
        "description": "Read-only status-page-ready live health matrix across 10 core platform subsystems (K3s, Argo CD, Vault/ESO, Keycloak, GitLab, Longhorn, PG/Redis, Logging, Prometheus, Traefik) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_deployment_errors",
        "description": "Read-only multi-pod Deployment log error pattern analyzer: deduplicates FATAL/ERROR/WARN signatures with counts and affected pods (--api-url).",
        "inputSchema": {
            "type": "object",
            "required": ["namespace", "deployment"],
            "properties": {
                "namespace": {"type": "string"},
                "deployment": {"type": "string"},
                "tail": {"type": "integer"},
                "previous": {"type": "boolean"},
            },
        },
    },
    {
        "name": "swirl_live_pipeline_jobs",
        "description": "Read-only list of CI/CD jobs, stages, statuses, and durations for a live GitLab pipeline (--api-url).",
        "inputSchema": {
            "type": "object",
            "required": ["project_id", "pipeline_id"],
            "properties": {"project_id": {"type": "integer"}, "pipeline_id": {"type": "integer"}},
        },
    },
    {
        "name": "swirl_live_job_trace",
        "description": "Read-only ANSI-stripped tail log trace for a live GitLab CI/CD job (--api-url).",
        "inputSchema": {
            "type": "object",
            "required": ["project_id", "job_id"],
            "properties": {"project_id": {"type": "integer"}, "job_id": {"type": "integer"}},
        },
    },
    {
        "name": "swirl_live_argocd_details",
        "description": "Read-only managed Kubernetes resource tree, OutOfSync/Degraded items, conditions, and deployment history for a live Argo CD Application (--api-url).",
        "inputSchema": {
            "type": "object",
            "required": ["application"],
            "properties": {"application": {"type": "string"}},
        },
    },
    {
        "name": "swirl_live_workload_inspect",
        "description": "Read-only safe Deployment, StatefulSet, or DaemonSet inspector: rollout strategy, probes, limits, securityContext, volumes, and env key sources without secret values (--api-url).",
        "inputSchema": {
            "type": "object",
            "required": ["namespace", "kind", "name"],
            "properties": {
                "namespace": {"type": "string"},
                "kind": {"type": "string", "enum": ["deployment", "statefulset", "daemonset"]},
                "name": {"type": "string"},
            },
        },
    },
    {
        "name": "swirl_live_promql",
        "description": "Read-only live Prometheus PromQL instant or range query (--api-url).",
        "inputSchema": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string"},
                "mode": {"type": "string", "enum": ["instant", "range"]},
                "window": {"type": "string", "enum": ["1h", "6h", "24h", "7d"]},
            },
        },
    },
    {
        "name": "swirl_live_app_timeline",
        "description": "Read-only unified chronological change and incident timeline for a live application fusing Argo CD deployments, K8s events, and platform audit events (--api-url).",
        "inputSchema": {
            "type": "object",
            "required": ["application"],
            "properties": {"application": {"type": "string"}},
        },
    },
    {
        "name": "swirl_live_route_trace",
        "description": "Read-only end-to-end live HTTPS route trace across HTTPS/TLS probe, Kubernetes Ingress, Service/Endpoints, backing Pods, and Zero-Trust NetworkPolicies (--api-url).",
        "inputSchema": {
            "type": "object",
            "required": ["namespace"],
            "properties": {
                "namespace": {"type": "string"},
                "host": {"type": "string"},
                "service": {"type": "string"},
            },
        },
    },
    {
        "name": "swirl_live_stuck_pods",
        "description": "Read-only live audit of Evicted, Failed, CrashLoopBackOff, ImagePullBackOff, Pending, Terminating, and stale Completed pods with safe cleanup hints (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_prometheus_cardinality",
        "description": "Read-only live Prometheus TSDB metric cardinality inspector (/api/v1/status/tsdb): head series, top high-cardinality metrics, and label memory bytes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_argocd_drift",
        "description": "Read-only fleet-wide Argo CD GitOps resource drift inspector listing every OutOfSync or Unhealthy Kubernetes resource across all Applications (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_probes_audit",
        "description": "Read-only audit of Deployments, StatefulSets, and DaemonSets for readiness/liveness/startup probes, preStop hooks, and single-replica production resilience (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_alerts_noise",
        "description": "Read-only 7-day Prometheus alert fatigue and flapping noise leaderboard quantifying firing transitions per alertname (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_backups_audit",
        "description": "Read-only Longhorn off-site backup RPO freshness and VolumeSnapshot coverage auditor per volume (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_serviceaccounts_audit",
        "description": "Read-only CIS K8s 5.1.5/5.1.6 ServiceAccount token automount exposure auditor across readable namespaces (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_image_policy",
        "description": "Read-only container image supply-chain policy auditor checking mutable tags, @sha256 digest pinning, pullPolicy, and sovereign registry share (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_routing_audit",
        "description": "Read-only unified Kubernetes Ingress edge routing posture auditor checking TLS, backing Service existence, and Ready Endpoints (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_datastores_saturation",
        "description": "Read-only PostgreSQL, Redis, and Elasticsearch saturation advisor with cache hit, connection pool, JVM heap, and disk watermark signals (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_rollouts_audit",
        "description": "Read-only fleet-wide Deployment, StatefulSet, and DaemonSet rollout health detector flagging stalled rollouts and partial availability (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_security_posture",
        "description": "Read-only unified 6-pillar CISO Security Posture Scorecard (0-100 grade + Markdown brief) across NetworkPolicies, Image Policy, PSS, ServiceAccounts, Vault ESO, and TLS Routing (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_finops_waste",
        "description": "Read-only FinOps idle capacity & waste report identifying over-requested CPU/RAM slack per namespace and detached Longhorn volumes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_limits_audit",
        "description": "Read-only audit of running containers for missing CPU/Memory requests/limits (OOM-bomb risk) and extreme burst ratios (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_dr_report",
        "description": "Read-only SHA-256 checksummed Disaster Recovery & Continuity Evidence Report (JSON + Markdown) fusing Longhorn volume health and off-site backup RPOs (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ci_failures",
        "description": "Read-only GitLab CI pipeline failure forensics and per-project build success rate analyzer (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_blast_radius",
        "description": "Read-only blast-radius impact analyzer for a namespace/service across public HTTPS hosts, Deployments, StatefulSets, PVCs, and owning Argo CD apps (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}, "service": {"type": "string"}}},
    },
    {
        "name": "swirl_live_host_security",
        "description": "Read-only bare-metal host hardening & integrity scorecard (Lynis, SMART, OS security updates, AIDE, mail relay, pending reboot) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_sre_handover",
        "description": "Read-only SHA-256 checksummed SRE On-Call Shift Handover Brief (JSON + GFM Markdown) summarizing alerts, rollouts, stuck pods, and GitOps convergence (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pdb_audit",
        "description": "Read-only PodDisruptionBudget coverage auditor for multi-replica workloads and drain-blocking PDBs (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_configmaps_audit",
        "description": "Read-only ConfigMap size (1 MiB etcd ceiling) and suspicious secret-like key name auditor (never reads values) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_audit_summary",
        "description": "Read-only aggregated platform audit activity digest by actor, action, and allowed/denied outcome (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ephemeral_storage",
        "description": "Read-only top 20 Kubernetes pods consuming node ephemeral rootfs/EmptyDir storage from Prometheus cAdvisor (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_slow_endpoints",
        "description": "Read-only ranking of slowest Traefik HTTP backends (P50/P95/P99 ms) and 4xx/5xx error hotspots over 1h/6h/24h (--api-url).",
        "inputSchema": {"type": "object", "properties": {"window": {"type": "string", "enum": ["1h", "6h", "24h"]}}},
    },
    {
        "name": "swirl_live_namespaces_summary",
        "description": "Read-only multi-tenant directory of readable Kubernetes namespaces with live Pods, Deployments, StatefulSets, Services, Ingresses, and NetworkPolicies (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_gitlab_releases",
        "description": "Read-only inventory of latest Git release tags and recent activity across sovereign GitLab projects (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_notifications_health",
        "description": "Read-only notification pipeline health check across Alertmanager, Postfix SMTP relay, active silences, and Console webhooks (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_boot_times",
        "description": "Read-only Pod cold-start / boot duration profiler (PodScheduled -> Ready seconds) across running pods (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_rules_perf",
        "description": "Read-only Prometheus rule group evaluation latency profiler (ms vs interval) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_tls_audit",
        "description": "Read-only Ingress (host, path) collision and cert-manager TLS Certificate readiness auditor (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_apps_parity",
        "description": "Read-only multi-environment Deployment parity and image tag drift auditor across apps-int, apps-uat, and apps (prod) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_scorecard",
        "description": "Read-only single-number Executive Platform Health & Maturity Scorecard (0-100 Grade + SHA-256 Markdown) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_warning_events",
        "description": "Read-only deduplicated live Kubernetes Warning events radar categorized by triage domain (scheduling, storage, image, probe, oom, network) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_network_drops",
        "description": "Read-only 24h Pod/CNI network packet drops, RX/TX errors, and host TCP retransmission rate profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_storage_iops",
        "description": "Read-only bare-metal NVMe/SSD block device IOPS, read/write latency ms, and I/O utilization % profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_rotation_calendar",
        "description": "Read-only 90-day unified Security Rotation Calendar combining expiring TLS/PKI certificates and aging Vault credentials (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_memory_leaks",
        "description": "Read-only 6h container memory growth-slope & leak detector estimating hours until OOMKill (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_workloads_headroom",
        "description": "Read-only container memory limit headroom heatmap classifying tight (>80%), healthy, and under-utilized (<15%) containers (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_jobs",
        "description": "Read-only Prometheus scrape job breakdown by samples scraped, UP/DOWN targets, and average scrape duration ms (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cronjobs_schedule",
        "description": "Read-only CronJob schedule collision, concurrencyPolicy, and history limit auditor (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_exit_checklist",
        "description": "Read-only SHA-256 EU Data Act (Reg. 2023/2854) live exit & portability readiness proof (JSON + Markdown) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_security_privileges",
        "description": "Read-only deep-scanner of running Pods for privileged containers, hostNetwork/PID/IPC, hostPath mounts, UID 0, and dangerous Linux capabilities (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_golden_signals",
        "description": "Read-only Google SRE Four Golden Signals live dashboard (Latency, Traffic, Errors, Saturation) from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cpu_limits",
        "description": "Read-only comparison of live 15m container CPU usage against configured CPU requests and limits for throttling risk (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_apiserver_health",
        "description": "Read-only K3s API server deep-dive from Prometheus: request rate by verb, 5xx rate, P95 latency, and inflight count (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_tls_compliance",
        "description": "Read-only TLS 1.2/1.3 compliance audit across all monitored HTTPS endpoints with minimum cert expiry runway (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_finops_savings",
        "description": "Read-only Sovereign Cloud ROI & Annual EUR Savings calculator comparing bare-metal K3s cost against equivalent hyperscaler services (--api-url).",
        "inputSchema": {"type": "object", "properties": {"monthlyEur": {"type": "number"}}},
    },
    {
        "name": "swirl_live_crash_rate",
        "description": "Read-only active 1h and 24h container restart velocity detector from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_storage_forecast",
        "description": "Read-only per-PVC 7d linear storage growth rate (GiB/day) and days until 85% full predictor (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_argocd_velocity",
        "description": "Read-only per-application GitOps deployment velocity (24h, 7d, 30d deploy counts) from live Argo CD history (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_workloads_runtimes",
        "description": "Read-only live Architecture & Runtime Stack Bill-of-Materials categorizing running container images (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_routing_sli",
        "description": "Read-only 24h Edge HTTP Availability SLI ((total - 5xx) / total * 100%) across all Traefik services (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_readiness_summary",
        "description": "Read-only single-call executive platform readiness summary across K3s, Argo CD, Vault ESO, Longhorn, NetPol, Image Policy, and Rollouts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_storage_recurring_jobs",
        "description": "Read-only Longhorn RecurringJob backup/snapshot/trim policy and live volume backup coverage inspector (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_storage_mounts",
        "description": "Read-only Kubernetes Pod volume and mount topology auditor flagging writable hostPath and unbounded emptyDir mounts (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_deployment_env_keys",
        "description": "Read-only zero-secret Deployment environment variable key names, ConfigMap/SecretRef sources, and optional cross-environment parity diff (--api-url).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "namespace": {"type": "string"},
                "deployment": {"type": "string"},
                "compareNamespace": {"type": "string"},
            },
            "required": ["namespace", "deployment"],
        },
    },
    {
        "name": "swirl_live_probes_history",
        "description": "Read-only 6h/24h/7d synthetic HTTPS probe latency ms and uptime history for a monitored endpoint (--api-url).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "window": {"type": "string", "enum": ["6h", "24h", "7d"]},
            },
        },
    },
    {
        "name": "swirl_live_cluster_changes",
        "description": "Read-only chronological 'What Changed Recently?' SRE timeline across Argo CD syncs, ReplicaSet rollouts, and Warning events (--api-url).",
        "inputSchema": {"type": "object", "properties": {"hours": {"type": "integer"}}},
    },
    {
        "name": "swirl_live_cluster_density",
        "description": "Read-only multi-namespace CPU, RAM, Pod, and PVC density and cluster resource share matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_termination_reasons",
        "description": "Read-only forensic breakdown of container termination exit codes (137 OOMKilled, 143 SIGTERM, 1 Error) and active Waiting states (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_routing_orphans",
        "description": "Read-only Ingress and Service orphan/broken-backend detector flagging 0-endpoint Services and missing Ingress targets (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_kernel",
        "description": "Read-only bare-metal Linux kernel saturation profiler: load average, file descriptors %, conntrack %, TCP sockets, and PSI (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_executive_digest",
        "description": "Read-only SHA-256 tamper-evident Executive Compliance & SRE Certification Digest (JSON + Markdown) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_vault_es_map",
        "description": "Read-only Vault KV path to ExternalSecret & target Kubernetes Secret dependency map (zero secret values) (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_storage_classes",
        "description": "Read-only Kubernetes StorageClass governance audit (provisioner, reclaimPolicy, expansion) joined with live PVC counts and GiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_gitlab_branches",
        "description": "Read-only GitLab branch hygiene audit: default-branch protection, stale unmerged branches (>30d), and merged-unpruned branches (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_alerts_routing",
        "description": "Read-only live Alertmanager notification routing tree, receivers, and inhibit rules inspector (credentials redacted) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_security_registries",
        "description": "Read-only breakdown of running container images by upstream registry host with digest-pinning % and sovereign pull ratio (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_alerts_state",
        "description": "Read-only direct Prometheus /api/v1/alerts listing both firing AND early-warning pending alerts with activeAt timestamps (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_routing_errors",
        "description": "Read-only 6-hour Traefik HTTP 4xx/5xx error code distribution per backend service from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_workloads_unready",
        "description": "Read-only zero-noise triage list of every active Pod whose Ready condition is False or has unready containers (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_storage_replicas",
        "description": "Read-only Longhorn Volume thin-provisioning ratio, replica count, robustness, and encryption coverage audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_control_plane_self_check",
        "description": "Read-only Control Plane self-diagnostic: Python version, SQLite quick_check integrity, DB size, audit rows, active keys, and OpenAPI/MCP surface (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_iam_realm_policy",
        "description": "Read-only Keycloak OIDC discovery cryptographic capabilities (PKCE S256, signing algs) combined with live MFA/admin security posture (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_quotas_headroom",
        "description": "Read-only ResourceQuota remaining CPU/RAM/Pod headroom and schedulable medium-pod capacity simulator alongside LimitRanges (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_security_capabilities",
        "description": "Read-only CIS Kubernetes 5.2.x container securityContext audit: drop ALL capabilities, seccompProfile, readOnlyRootFilesystem, runAsNonRoot (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}}},
    },
    {
        "name": "swirl_live_backup_footprint",
        "description": "Read-only Longhorn off-site BackupVolume storage footprint (GiB), completed backup count, and retention span days (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_health",
        "description": "Read-only zero-noise Prometheus /api/v1/targets triage listing every DOWN or slow (>2s) scrape target (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_inventory_export",
        "description": "Read-only ISO 27001 Annex A.5.9 CMDB Infrastructure Asset Register export (JSON + SHA-256 Markdown) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_workloads_sa",
        "description": "Read-only CIS 5.1.5 workload ServiceAccount audit flagging default SA token automounts and shared ServiceAccounts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_tsdb",
        "description": "Read-only Prometheus TSDB storage & health inspector: head series, chunks, blocks GiB, WAL corruptions, and top metric cardinality (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_network_top_talkers",
        "description": "Read-only Top 25 live Pod network bandwidth talkers (5m RX/TX KiB/s and cluster I/O share %) from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_weekly_ops_report",
        "description": "Read-only SHA-256 Weekly SRE & CTO Operations Brief (JSON + Markdown) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_events_timeline",
        "description": "Read-only chronological Kubernetes events timeline (Normal + Warning) filterable by namespace, kind, and type (--api-url).",
        "inputSchema": {"type": "object", "properties": {"namespace": {"type": "string"}, "kind": {"type": "string"}, "type": {"type": "string"}, "limit": {"type": "integer"}}},
    },
    {
        "name": "swirl_live_image_ages",
        "description": "Read-only container imagePullPolicy vs @sha256 digest pinning and pod runtime freshness (>30d stale pods) audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_ingestion",
        "description": "Read-only Prometheus live sample ingestion rate (samples/s), query rate, concurrent queries, and dropped scrapes profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_ports",
        "description": "Read-only Kubernetes Service exposure audit checking for unintended NodePort, LoadBalancer, or externalIPs bypasses (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_status_latency",
        "description": "Read-only real-time millisecond RTT latency benchmark across all 6 live Control Plane backend integrations (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_network_dns_audit",
        "description": "Read-only Pod dnsPolicy/ndots audit combined with live CoreDNS QPS, cache hit ratio, and SERVFAIL/NXDOMAIN rates (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_configmaps_usage",
        "description": "Read-only application ConfigMap usage audit cross-referencing Pods to detect active vs unused/orphan ConfigMaps (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_breakdown",
        "description": "Read-only bare-metal Linux RAM breakdown (Active workload vs Page Cache, Buffers, Slab Reclaimable, Swap, Dirty) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_argocd_governance",
        "description": "Read-only Argo CD GitOps governance audit checking automated sync, prune, selfHeal, ServerSideApply, and pinned targetRevision (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_catalog_capabilities",
        "description": "Read-only Platform Capabilities Directory indexing all 380 OpenAPI endpoints by operational domain (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pss_labels",
        "description": "Read-only Kubernetes Namespace Pod Security Standards (PSS) enforce/audit/warn label audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_alerts_silences_expiry_audit",
        "description": "Read-only Alertmanager silence hygiene audit flagging long-term (>30d) silences and 24h expirations (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_deployment_strategies",
        "description": "Read-only Deployment rollout strategy audit (RollingUpdate vs Recreate, maxUnavailable, maxSurge, revisionHistoryLimit) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cronjob_durations",
        "description": "Read-only CronJob last-execution duration profiler and activeDeadlineSeconds safety check (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_slo_summary",
        "description": "Read-only executive SLA & 99.9% monthly error-budget dashboard fusing 24h Edge SLI, 6h probe uptime, and K3s API SLI (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_workloads_stability",
        "description": "Read-only stability leaderboard (0-100) ranking Deployments, StatefulSets, and DaemonSets by replica readiness and restarts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_filesystems",
        "description": "Read-only bare-metal Linux filesystem space % AND inode exhaustion % audit across mounted block volumes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cert_issuers",
        "description": "Read-only cert-manager Certificate issuer breakdown with readiness counts and earliest renewal/expiry runway (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_alerts_coverage",
        "description": "Read-only categorization of live Prometheus alerting rules by operational domain and severity (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_observability_coverage",
        "description": "Read-only end-to-end Observability Pipeline Health Matrix verifying Metrics, Logs, Alerts, Probes, and Control Plane (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_init_containers",
        "description": "Read-only Pod initContainer duration (startedAt -> finishedAt) and exit-code profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_nics",
        "description": "Read-only bare-metal host NIC link speed, 5m RX/TX Mbps throughput, and 24h packet drop matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_argocd_unmanaged",
        "description": "Read-only Shadow-IT detector listing Deployments, StatefulSets, and DaemonSets lacking Argo CD tracking annotations (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_vault_mounts",
        "description": "Read-only HashiCorp Vault engine telemetry: active leases, token count, goroutines, audit failures, and barrier encryptions (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_workloads_sidecars",
        "description": "Read-only multi-container Pod sidecar CPU/RAM request overhead analyzer (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_scrape_annotations",
        "description": "Read-only audit of Pods and Services exposing prometheus.io/scrape auto-discovery annotations (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cluster_overcommit",
        "description": "Read-only cluster CPU and RAM request/limit overcommit % against live node allocatable capacity (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_shutdown_safety",
        "description": "Read-only graceful shutdown audit checking terminationGracePeriodSeconds and lifecycle.preStop hooks (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_gitlab_hygiene",
        "description": "Read-only GitLab repository compliance audit verifying zero public visibility leaks and default branch hygiene (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_certificate",
        "description": "Read-only SHA-256 tamper-evident Swirl Sovereign Cloud Readiness Certificate (JSON + Markdown) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_nodes_detail",
        "description": "Read-only deep Kubernetes Node inspector: conditions, taints, kernel/runtime/kubelet versions, and capacity vs allocatable (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_image_tags",
        "description": "Read-only classification of running container image tags into digest-pinned, semver, or mutable floating tags (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_alerts_delivery",
        "description": "Read-only 24h Alertmanager notification delivery and failure rate profiler per integration channel (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ha_posture",
        "description": "Read-only Deployment/StatefulSet HA readiness audit: replicas>=2, antiAffinity/topologySpread, and readinessProbe (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_emptydir_audit",
        "description": "Read-only audit of running Pod emptyDir volumes for missing sizeLimit and Memory tmpfs risk (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_routing_rate_limits",
        "description": "Read-only 24h Traefik HTTP 401/403 auth-denial and 429 rate-limit hotspots per backend service (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_env_secret_hygiene",
        "description": "Read-only zero-secret scan of Deployment/StatefulSet env counts and secret-like literal env key hygiene (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_churn",
        "description": "Read-only Prometheus TSDB 1h series creation/removal churn rate, head GC count, and symbol table MiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_time_sync",
        "description": "Read-only bare-metal NTP/Chrony clock sync verification (sync status, offset ms, and uptime days) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_executive_pulse",
        "description": "Read-only ultra-fast Executive Platform Pulse across node pressure, pod readiness, env secret hygiene, and routing integrity (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_container_ports",
        "description": "Read-only inventory of exposed container ports and hostPort bypasses across running Pods (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_workload_labels",
        "description": "Read-only audit of Deployments, StatefulSets, and DaemonSets for standard Kubernetes app/ownership labels (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_breakdown",
        "description": "Read-only bare-metal 5m Linux CPU utilization breakdown by mode (user, system, iowait, steal, idle) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_burst_ratios",
        "description": "Read-only detector of containers with extreme CPU or Memory limit-to-request burst ratios (>=4x) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_audit_velocity",
        "description": "Read-only durable SQLite audit_events velocity (24h/7d/30d), denied actions, and top action breakdown (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pdb_safety",
        "description": "Read-only PodDisruptionBudget drain safety simulator detecting zero-disruption node drain blockers (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_storage_attachments",
        "description": "Read-only Longhorn volume attachment states, replica robustness, and backup freshness auditor (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_rule_latency",
        "description": "Read-only Prometheus recording & alerting rule group evaluation latency and missed-interval profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_tls_posture",
        "description": "Read-only cluster-wide Ingress TLS termination coverage and Traefik security middleware hygiene audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_restart_velocity",
        "description": "Read-only 1h and 24h container restart velocity watchdog from Prometheus kube-state-metrics (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_coredns_health",
        "description": "Read-only live CoreDNS 5m QPS, rcode breakdown (NOERROR/NXDOMAIN/SERVFAIL), and p99 latency (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cronjob_collisions",
        "description": "Read-only CronJob schedule collision detector and Allow concurrencyPolicy deadline audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_readonly_rootfs",
        "description": "Read-only audit of running containers for readOnlyRootFilesystem, non-root, no-priv-escalation, and seccomp posture (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_io",
        "description": "Read-only bare-metal block device read/write MiB/s throughput, I/O util %, and queue depth (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_startup_probes",
        "description": "Read-only audit of Deployments and StatefulSets for startupProbe presence and aggressive liveness timings (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_topology_spread",
        "description": "Read-only audit of multi-replica Deployments and StatefulSets for topologySpreadConstraints and podAntiAffinity (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_alert_mute_intervals",
        "description": "Read-only Alertmanager mute_time_intervals, inhibit_rules, and notification throttling audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespaces_health",
        "description": "Read-only Kubernetes namespace lifecycle health, Terminating hang detector, PSS labels, and pod density (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_tcp_states",
        "description": "Read-only bare-metal Linux TCP socket state breakdown (Established, TIME_WAIT, Orphan, Alloc, retransmits/s) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_domains_scorecard",
        "description": "Read-only 8-domain Swirl Cloud Platform Executive Scorecard (Compute, Storage, Network, Security, Observability, GitOps, Host, Governance) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_unbounded_containers",
        "description": "Read-only detector for running containers missing CPU/RAM requests or memory limits (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_storage_snapshots",
        "description": "Read-only Longhorn snapshot tree depth and disk overhead auditor per volume (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_conflicts",
        "description": "Read-only detector for duplicate (host, path) Ingress route collisions and missing ingressClassName (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_scrape_latency",
        "description": "Read-only profiler of slowest Prometheus scrape exporters and sample counts per job (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_pressure",
        "description": "Read-only bare-metal Linux dirty-page writeback, swap usage, major page faults/s, and PSI memory stall profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_replicaset_debt",
        "description": "Read-only audit of historical zero-replica ReplicaSets contributing to etcd object bloat (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_job_hygiene",
        "description": "Read-only audit of batch/v1 Jobs for failed runs, active jobs, and missing ttlSecondsAfterFinished (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_selectors",
        "description": "Read-only audit of cluster Services for headless configs, zero-ready backends, and notReady endpoints (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_alertmanager_health",
        "description": "Read-only Alertmanager config-reload health, active/suppressed alert counts, invalid alerts, and active silences (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_systemd",
        "description": "Read-only bare-metal Linux failed systemd units detector, active unit count, and per-core load average profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_priority_audit",
        "description": "Read-only audit of PriorityClasses and running Pod preemption protection across namespaces (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_limitranges_audit",
        "description": "Read-only audit of cluster namespaces for LimitRange default container CPU and memory guardrails (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_es_freshness",
        "description": "Read-only ExternalSecret sync freshness, refreshInterval policy, and SecretSynced condition auditor (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_oom_radar",
        "description": "Read-only top 20 containers closest to memory limits (working_set / limit %) and recent OOMKill radar (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_kernel_activity",
        "description": "Read-only bare-metal Linux entropy bits, context switches/s, fork rate/s, interrupts/s, and runnable/blocked processes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_image_skew",
        "description": "Read-only detector of mixed container image versions running simultaneously inside the same workload (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_health",
        "description": "Read-only PersistentVolumeClaim health, Bound/Pending/Lost phase, RWX access modes, and claimed GiB per namespace (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_edge_latency",
        "description": "Read-only Traefik edge P50/P95/P99 latency ms and top 10 slowest backend services from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_rules_health",
        "description": "Read-only audit of all loaded Prometheus alerting & recording rules for evaluation health != ok and firing/pending counts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_thermals_fds",
        "description": "Read-only bare-metal Linux hardware thermal sensors (C) and kernel file-descriptor headroom % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_node_share",
        "description": "Read-only top 20 pods consuming the largest share of cluster allocatable CPU & Memory requests (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_scheduling_pins",
        "description": "Read-only audit of running Pods for hostname nodeSelector pins and custom tolerations affecting portability (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_wal_health",
        "description": "Read-only Prometheus TSDB WAL corruptions, compaction failures, truncation failures, and storage blocks GiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_netpol_matrix",
        "description": "Read-only per-namespace zero-trust NetworkPolicy Ingress & Egress enforcement matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_gitlab_ci_queue",
        "description": "Read-only live GitLab CI pipeline concurrency, pending queue depth, and recent pass-rate telemetry (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_namespaces",
        "description": "Read-only CIS 5.2.2-5.2.5 audit of running Pods sharing hostNetwork, hostPID, hostIPC, or privileged containers (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_evictions",
        "description": "Read-only audit of Evicted/Failed pods and BestEffort vs Burstable vs Guaranteed QoS classes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_traefik_entrypoints",
        "description": "Read-only live Traefik entrypoint 5m request throughput and open connections breakdown (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_jobs_up",
        "description": "Read-only per-job Prometheus exporter availability matrix (up vs down target counts per job) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_net_stack",
        "description": "Read-only bare-metal Linux softnet drops, squeeze rate, ARP neighbor count, and sockets used (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pull_secrets",
        "description": "Read-only zero-secret inventory of imagePullSecrets names referenced by running Pods (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_daemonsets_audit",
        "description": "Read-only cluster DaemonSet desired-vs-ready node coverage and misscheduled pod auditor (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_statefulsets_audit",
        "description": "Read-only StatefulSet PVC retention policy (Retain vs Delete) and replica readiness auditor (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_runtime",
        "description": "Read-only Prometheus server Go runtime telemetry: goroutines, RSS MiB, GC pause rate, and active queries (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_ro_mounts",
        "description": "Read-only bare-metal Linux filesystem read-only remount and device error guard (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_terminating_pods",
        "description": "Read-only detector for Pods stuck in Terminating (finalizer hangs) or Pending/Unschedulable state (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_ports",
        "description": "Read-only audit of Ingress pathType distributions and named vs numeric service port backends (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_backup_rpo",
        "description": "Read-only Longhorn BackupVolume freshness and 26-hour off-site backup RPO compliance watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_rule_groups",
        "description": "Read-only Prometheus rule group evaluation interval, duration ms, headroom %, and rule counts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_oom_watchdog",
        "description": "Read-only bare-metal Linux 7-day kernel OOM-killer watchdog, slab/reclaimable GiB, and kernel stack/page-tables MiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_container_states",
        "description": "Read-only live containerStatuses triage across all Pods (running, waiting reason, terminated, unready) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_argocd_sync_policies",
        "description": "Read-only Argo CD Application sync-policy, OutOfSync drift, and health summary auditor (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_affinity",
        "description": "Read-only cluster Service sessionAffinity, internalTrafficPolicy, and IPv4/IPv6 dual-stack auditor (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_am_resources",
        "description": "Read-only Alertmanager server RSS MiB, Go goroutines, cluster members, and HTTP request rate (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_freq",
        "description": "Read-only bare-metal Linux live CPU frequency MHz vs turbo max and 24h hardware thermal throttle watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pull_errors",
        "description": "Read-only Warning event forensics for ErrImagePull, ImagePullBackOff, FailedScheduling, FailedMount, and probe failures (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_deployments_health",
        "description": "Read-only cluster Deployment unavailable replicas, paused rollouts, and outdated generation auditor (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_backups_inventory",
        "description": "Read-only Longhorn Backup object inventory: Completed vs Failed counts, volumes backed up, and stored GiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_query_errors",
        "description": "Read-only Prometheus 24h query volume, HTTP 5xx errors, and on-disk TSDB retention span in days (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_clocksource",
        "description": "Read-only bare-metal Linux active kernel clocksource (tsc vs hpet), kernel release, arch, and OS identity (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cpu_utilization",
        "description": "Read-only top 20 CPU-consuming containers with live 5m cores vs CPU request utilization % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_net_errors",
        "description": "Read-only 24-hour per-pod container network receive/transmit error and packet drop watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_k3s_overhead",
        "description": "Read-only K3s API server RSS memory, Go goroutines, and total stored etcd/kine object count (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ns_topology",
        "description": "Read-only per-namespace network topology density summary fusing Pods, Services, Ingresses, and NetworkPolicies (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_headroom",
        "description": "Read-only bare-metal physical mountpoint free GiB, used %, and 30-day linear exhaustion forecast (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_mem_utilization",
        "description": "Read-only top 20 memory-consuming containers with live working-set MiB vs memory request utilization % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_volume_snapshots",
        "description": "Read-only inventory of CSI VolumeSnapshot objects across namespaces with readyToUse status and restoreSize (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_quotas_saturation",
        "description": "Read-only ResourceQuota used/hard % calculator across all tracked dimensions flagging >=80% saturation (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_alert_notify_latency",
        "description": "Read-only Alertmanager 24-hour notification delivery P95 latency ms, sent count, and failure rate (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_manifest",
        "description": "Read-only SHA-256 signed Swirl Cloud Enterprise Platform Manifest with live resource totals and 495 OpenAPI / 305 MCP surface (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_uid_audit",
        "description": "Read-only audit of running containers for explicit runAsUser=0 root execution vs non-zero UIDs (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_probe_timeouts",
        "description": "Read-only detector for livenessProbe/readinessProbe using fragile 1-second timeoutSeconds defaults (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_storage_engines",
        "description": "Read-only verifier of Longhorn volume engine image consistency across all cluster volumes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_metric_families",
        "description": "Read-only top 15 highest-cardinality Prometheus metric families consuming TSDB memory and storage (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_ephemeral_ports",
        "description": "Read-only bare-metal Linux IPv4 packet rate, conntrack saturation %, and UDP socket usage (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pull_policy_summary",
        "description": "Read-only classification of running containers by imagePullPolicy (IfNotPresent / Always / Never) per namespace (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_wildcard_hosts",
        "description": "Read-only audit of cluster Ingresses for wildcard hostnames and empty catch-all host rules (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_scrape_pools",
        "description": "Read-only Prometheus scrape pool target counts per scrape_job (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_commit_ratio",
        "description": "Read-only bare-metal Linux virtual memory Committed_AS vs CommitLimit ratio % and MemAvailable GiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal",
        "description": "Read-only SHA-256 Swirl Cloud 505-OpenAPI / 315-MCP Enterprise Readiness Seal across all live platform subsystems (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_workqueues",
        "description": "Read-only top 15 Kubernetes controller workqueue depth, 5m retry rate, and reconciliation add rate (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_seccomp_audit",
        "description": "Read-only per-namespace container seccompProfile compliance matrix (RuntimeDefault / Localhost / Unconfined / Unset) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cronjob_freshness",
        "description": "Read-only active CronJob lastScheduleTime, lastSuccessfulTime age (hours), and never-succeeded detector (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_routing_status_mix",
        "description": "Read-only 24-hour Traefik edge HTTP status class distribution (2xx / 3xx / 4xx / 5xx) and availability % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_swap_activity",
        "description": "Read-only bare-metal Linux swap usage, 5m page-in/page-out rate, and page-fault activity watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ephemeral_limits",
        "description": "Read-only audit of running Pod containers for explicit ephemeral-storage requests and limits (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_automount_sa",
        "description": "Read-only per-namespace Pod automountServiceAccountToken=false hardening audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_rollout_params",
        "description": "Read-only Deployment RollingUpdate maxUnavailable and maxSurge zero-downtime safety audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_silences_forecast",
        "description": "Read-only Alertmanager active/pending/expired silence breakdown and 24-hour expiration forecast (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_interrupts",
        "description": "Read-only bare-metal Linux CPU IRQ/SoftIRQ overhead % and top SoftIRQ vector rates (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_lifecycle_hooks",
        "description": "Read-only audit of Deployments & StatefulSets for preStop/postStart hooks and custom grace periods (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_aliases",
        "description": "Read-only audit of running Pods for custom /etc/hosts hostAliases, dnsPolicy, and dnsConfig overrides (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_storage_security",
        "description": "Read-only Longhorn volume encryption-at-rest, accessMode (RWO/RWX), and dataLocality posture audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cpu_throttling_top",
        "description": "Read-only top 20 CPU-throttled containers (5m CFS throttled periods %) from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_latency",
        "description": "Read-only bare-metal physical block device read/write await latency (ms) and IOPS profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_node_affinity",
        "description": "Read-only Pod nodeAffinity, podAffinity, podAntiAffinity, runtimeClassName, and schedulerName constraint inspector (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_annotations",
        "description": "Read-only Ingress Traefik middleware, auth-protection, entrypoint, and cert-manager issuer annotation audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_resize_readiness",
        "description": "Read-only PVC online volume-expansion readiness (StorageClass.allowVolumeExpansion) and pending resize audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_mem_saturation_top",
        "description": "Read-only FinOps top 20 containers by memory limit saturation % with WorkingSet vs RSS vs PageCache MiB split (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_tcp_errors",
        "description": "Read-only bare-metal Linux 1h TCP retransmits, listen overflows/drops, timeouts, and UDP error watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_env_sources",
        "description": "Read-only zero-secret container env/envFrom provenance audit (secretRef, configMapRef, fieldRef vs inline literals) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_endpoints_health",
        "description": "Read-only Kubernetes Endpoints address readiness & fan-out matrix (ready vs notReady IPs and SPOF vs HA services) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_utilization",
        "description": "Read-only live PVC disk usage % and inode saturation across all mounted PersistentVolumeClaims (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_metrics_health",
        "description": "Read-only observability stack memory footprint, active Prometheus series per GiB RAM, and scrape health (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_io_bandwidth",
        "description": "Read-only bare-metal physical block device 5m Read/Write MiB/s throughput and merged I/O operations profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_image_pull_times",
        "description": "Read-only container image pull event cache-hit ratio and slowest recent pull durations from Pulled events (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_capabilities_summary",
        "description": "Read-only per-namespace 5-point PSS-Restricted container hardening compliance matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pv_reclaim_audit",
        "description": "Read-only Longhorn volume replica redundancy, robustness health, and detached orphan detector (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_scrape_cardinality",
        "description": "Read-only Prometheus per-job active samples scraped, samples/target ratio, and ingestion share % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_tcp_buffers",
        "description": "Read-only bare-metal Linux socket allocations, TIME_WAIT pool, dirty/writeback MiB, and open FDs (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_qos_matrix",
        "description": "Read-only per-namespace Pod QoS class matrix (Guaranteed, Burstable, BestEffort) for OOM-eviction protection (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_probe_coverage_matrix",
        "description": "Read-only per-namespace container livenessProbe, readinessProbe, and startupProbe coverage matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_tls_secrets",
        "description": "Read-only zero-secret mapping of Ingress hosts to tls[].secretName and unencrypted host detector (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cpu_saturation_top",
        "description": "Read-only FinOps top 20 containers by 5m CPU limit saturation % and request utilization % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_load_balance",
        "description": "Read-only bare-metal per-CPU-core 5m utilization balance and hot-core skew profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_ages",
        "description": "Read-only running Pod uptime age profiler detecting freshly churned (<1h) and stale (>30d) pods (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_container_images_inventory",
        "description": "Read-only deduplicated fleet container image SBOM inventory with pod counts, registries, and digest flags (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_backends_audit",
        "description": "Read-only end-to-end Ingress -> Service -> Endpoints ready IP count route health matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_cost_split",
        "description": "Read-only FinOps live per-namespace CPU + RAM actual utilization share and blended chargeback % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_kernel_pressure",
        "description": "Read-only bare-metal Linux PSI (Pressure Stall Information) 5m CPU, Memory, and I/O stall watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_container_resources_gap",
        "description": "Read-only per-namespace container CPU/Memory requests and limits completeness matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_hostpath_volumes",
        "description": "Read-only CIS 5.2.x Pod hostPath volume, writable mount, and sensitive host path scanner (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_ports_matrix",
        "description": "Read-only cluster Service type, headless, NodePort/LB exposure, and named vs unnamed port hygiene matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_latency",
        "description": "Read-only Prometheus per-job max/avg scrape_duration_seconds and scrape_series_added profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_errors",
        "description": "Read-only bare-metal physical NIC 24h RX/TX errors, packet drops, and carrier status watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_dns_config",
        "description": "Read-only Pod dnsPolicy, ndots tuning, and custom dnsConfig audit to reduce CoreDNS amplification (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_user_groups",
        "description": "Read-only Pod fsGroup, OnRootMismatch policy, runAsGroup, and explicit root GID=0 audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_access_modes",
        "description": "Read-only PVC aggregation by StorageClass, AccessMode (RWO/RWX/ROX), VolumeMode, and claimed GiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_wal_compactions",
        "description": "Read-only Prometheus TSDB compaction count, failure rate, duration, loaded blocks, and query concurrency (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_550",
        "description": "Read-only SHA-256 executive readiness seal attesting 550+ OpenAPI paths, 360+ live MCP tools, and 203-audit Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_restart_history",
        "description": "Read-only forensic ledger of lifetime container restart counts and lastState.terminated reasons/exitCodes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_volume_types",
        "description": "Read-only cluster-wide Pod volume source type distribution (PVC, ConfigMap, Secret, Projected, EmptyDir, HostPath, CSI) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_readiness_gates",
        "description": "Read-only Pod lifecycle conditions (PodScheduled, Initialized, ContainersReady, Ready) and custom readinessGates triage (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_memory_headroom",
        "description": "Read-only FinOps top 20 over-provisioned containers by reclaimable RAM slack (request minus working-set MiB) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_allocator",
        "description": "Read-only bare-metal Linux /proc/meminfo allocator breakdown (AnonPages, Cached, Buffers, Slab, PageTables, Shmem GiB) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_container_probes_detail",
        "description": "Read-only container probe handler mix (httpGet, tcpSocket, exec, grpc) and aggressive <=5s period profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_sysctls_ipc",
        "description": "Read-only CIS 5.2 audit for Pod sysctls, shareProcessNamespace, unmasked procMount, and allowPrivilegeEscalation (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_classes",
        "description": "Read-only IngressClass distribution, deprecated kubernetes.io/ingress.class annotation detector, and path rule totals (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_cpu_headroom",
        "description": "Read-only FinOps top 20 over-provisioned containers by reclaimable CPU slack (request minus 5m usage millicores) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_context_switches",
        "description": "Read-only bare-metal Linux scheduler profiler (context switches/s, forks/s, running/blocked procs, load-per-core) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_container_args_audit",
        "description": "Read-only zero-secret audit of container command overrides and sh -c/bash -c shell-wrapper SIGTERM risks (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_networkpolicy_coverage_detail",
        "description": "Read-only per-namespace Zero-Trust default-deny-ingress and default-deny-egress NetworkPolicy verification (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_longhorn_jobs_health",
        "description": "Read-only Longhorn BackupVolume stored GiB, lastBackupAt, and backup target error flags (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_health_summary",
        "description": "Read-only Prometheus per-job sample relabeling drop ratio (scraped vs post_relabeling) and up/down summary (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_space_trends",
        "description": "Read-only bare-metal physical mountpoint 24h disk growth delta (GiB/day) and days-to-85%-full forecaster (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_termination_grace",
        "description": "Read-only Pod terminationGracePeriodSeconds audit (0s SIGKILL risk, <30s short, 30s default, >30s extended drain) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_deployment_replicas_audit",
        "description": "Read-only Deployment replica tier (0 dormant, 1 single-replica, >=2 HA) and paused/unready audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_orphan_claims",
        "description": "Read-only unmounted/orphaned PersistentVolumeClaim FinOps detector cross-joined with running Pod mounts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_series_churn",
        "description": "Read-only Prometheus TSDB 24h series creation/removal churn, head chunks, and symbol table MiB profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_uptime_boot_audit",
        "description": "Read-only bare-metal host uptime days, ISO boot timestamp, kernel release, and >90d reboot-drift audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_phase_summary",
        "description": "Read-only per-namespace Pod phase breakdown (Running, Pending, Succeeded, Failed) and container readiness counts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_image_digests",
        "description": "Read-only per-namespace supply-chain audit of immutable @sha256: digest-pinned container images vs mutable tags (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_hosts_inventory",
        "description": "Read-only public attack-surface directory of all exposed Ingress FQDNs with apex domains, TLS & path counts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_alert_rules_summary",
        "description": "Read-only Prometheus alerting vs recording rule inventory, severity breakdown, and firing/pending states (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_steal_iowait",
        "description": "Read-only bare-metal 1h sustained CPU mode breakdown (user, system, iowait, steal, irq, softirq, idle %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_annotations_audit",
        "description": "Read-only Pod observability, restart-trigger, checksum, and deprecated alpha seccomp annotations audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_statefulset_storage_audit",
        "description": "Read-only StatefulSet podManagementPolicy, updateStrategy, headless serviceName, and volumeClaimTemplates audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_externalsecrets_stores",
        "description": "Read-only ExternalSecret SecretStore/ClusterSecretStore binding, sync health, and refreshInterval matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_requests_vs_limits",
        "description": "Read-only FinOps per-namespace CPU and Memory Limits-to-Requests burst overcommit multiplier matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_inodes_detail",
        "description": "Read-only bare-metal physical mountpoint inode capacity, used/free counts, and exhaustion guard (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_daemonset_tolerations",
        "description": "Read-only DaemonSet updateStrategy, hostNetwork usage, and node-taint toleration breadth audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_serviceaccount_usage",
        "description": "Read-only Pod ServiceAccount identity ranking and dedicated vs shared 'default' SA audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_path_types",
        "description": "Read-only Ingress HTTP pathType (Prefix/Exact/ImplementationSpecific) and deep-path audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_scrape_targets_by_ns",
        "description": "Read-only Prometheus scraped target availability and sample volume grouped by Kubernetes namespace (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_throughput_1h",
        "description": "Read-only bare-metal physical NIC 1h sustained RX/TX Mbps and 24h total GiB transferred profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cronjob_history_limits",
        "description": "Read-only CronJob history retention limits, concurrencyPolicy, and suspend status audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_apparmor_selinux",
        "description": "Read-only Linux Security Module (AppArmor, SELinux, Seccomp) and privileged container audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_storageclass_parameters",
        "description": "Read-only Kubernetes StorageClass provisioner, reclaimPolicy, bindingMode, expansion, and default class audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cluster_utilization_summary",
        "description": "Read-only executive FinOps funnel comparing Allocatable vs Requested vs Actual Live CPU cores & RAM GiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_400_mcp",
        "description": "Read-only tamper-evident SHA-256 executive readiness seal attesting 400+ live MCP tools & 590+ OpenAPI paths (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_init_containers",
        "description": "Read-only Pod initContainers, K8s native sidecar initContainers (restartPolicy=Always), and init failures audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_quotas_limitranges",
        "description": "Read-only namespace ResourceQuota and LimitRange governance guardrail coverage matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_clusterips",
        "description": "Read-only Service ClusterIP CIDR allocations, ipFamilyPolicy, ExternalName, and externalTrafficPolicy audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_down_history",
        "description": "Read-only Prometheus 24h scrape target availability SLA (avg_over_time(up[24h])) per scrape job (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_kernel_limits",
        "description": "Read-only bare-metal Linux kernel ceilings (conntrack, file descriptors, entropy pool) vs current usage (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_ephemeral_containers",
        "description": "Read-only security watchdog scanning running Pods for active or historical kubectl-debug ephemeralContainers (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_host_ipc_pid_net",
        "description": "Read-only per-namespace hostNetwork, hostPID, and hostIPC isolation matrix with app-namespace leak guard (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_longhorn_snapshot_sizes",
        "description": "Read-only Longhorn Snapshot CRDs aggregated by volume, size GiB, and userCreated vs system snapshots (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_wal_size",
        "description": "Read-only Prometheus TSDB disk blocks GiB, retention time-span days, and WAL corruption status profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_600",
        "description": "Read-only tamper-evident SHA-256 executive readiness seal attesting 600+ OpenAPI 3.1 paths & 410+ live MCP tools (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_node_distribution",
        "description": "Read-only active Pod count per Node vs kubelet allocatable.pods ceiling and free pod slot headroom (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_privileged_escalation",
        "description": "Read-only CIS 5.2.5 per-namespace audit of explicit allowPrivilegeEscalation=false container hardening (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_networkpolicy_selectors",
        "description": "Read-only Zero-Trust NetworkPolicy ipBlock rules, wide 0.0.0.0/0 CIDR detector, and namespaceSelector counts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_pod_density",
        "description": "Read-only FinOps average live mCPU and MiB working-set footprint per running Pod grouped by namespace (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_vmstat_paging",
        "description": "Read-only bare-metal Linux virtual memory paging profiler (5m page faults, major faults, pgpgin/pgpgout, active RAM %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_restart_policies",
        "description": "Read-only active Pod controller ownerKind (ReplicaSet, StatefulSet, DaemonSet, Job, Standalone) & restartPolicy audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_readonly_mounts",
        "description": "Read-only per-namespace audit of readOnly vs writable volumeMounts across running containers (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_longhorn_volume_frontends",
        "description": "Read-only Longhorn volume provisioned vs actual thin-provisioned GiB space savings and staleReplicaTimeout audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_alertmanager_status",
        "description": "Read-only Prometheus Alertmanager discovery status, active endpoints, and 24h dropped alert batch watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_queue_utilization",
        "description": "Read-only bare-metal physical block device 5m busy utilization % and live in-flight I/O queue depth watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_automount_tokens",
        "description": "Read-only Pod projected serviceAccountToken volumes, expirationSeconds, and zero-token hardening audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_replicaset_active_summary",
        "description": "Read-only per-namespace breakdown of active ReplicaSets vs retained zero-replica historical ReplicaSets (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_tls_versions",
        "description": "Read-only Ingress Traefik middleware security capabilities (security/HSTS, rate/upload limits, SSO/auth, rewrites) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_network_io_top",
        "description": "Read-only FinOps top 20 network-heavy Kubernetes pods by 5m RX + TX KiB/s throughput (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_temperatures_power",
        "description": "Read-only bare-metal hardware thermal sensors (node_hwmon_temp_celsius) and thermal headroom matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_job_completions_audit",
        "description": "Read-only Kubernetes Job active/succeeded/failed state, ttlSecondsAfterFinished, and activeDeadlineSeconds audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_runas_nonroot",
        "description": "Read-only CIS 5.2.6 per-namespace audit of runAsNonRoot=true enforcement across running containers (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_default_backends",
        "description": "Read-only Ingress catch-all defaultBackend, hostless rule, and multi-Ingress shared FQDN detector (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_http_requests",
        "description": "Read-only Prometheus HTTP API 24h request volume and 5xx error rate grouped by handler endpoint (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_time_ntp_drift",
        "description": "Read-only bare-metal Linux Chrony/NTP clock sync status, offset ms, estimated error, and max error watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_pull_secrets_audit",
        "description": "Read-only zero-secret audit of Pod imagePullSecrets references per namespace (names only, never Secret data) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_capabilities_drop_all",
        "description": "Read-only CIS 5.2.7/5.2.9 per-namespace audit of capabilities.drop=['ALL'] and elevated capabilities.add (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_storageclass_usage",
        "description": "Read-only per-namespace PVC claimed GiB and Bound/Pending storage chargeback matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_limits_efficiency",
        "description": "Read-only FinOps per-namespace actual 5m CPU & Memory usage as % of configured container limits (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_frequency_governor",
        "description": "Read-only bare-metal CPU scaling frequency (MHz), turbo max envelope, and 24h hardware thermal throttle watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_loop_500",
        "description": "Read-only tamper-evident SHA-256 executive landmark seal attesting Loop 500, 630+ OpenAPI 3.1 paths, 440+ live MCP tools & 283-audit Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_startup_readiness",
        "description": "Read-only Pod startup-to-Ready transition latency profiler (p50/p95/max seconds & slowest booting pods) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_seccomp_runtime_default",
        "description": "Read-only CIS 5.7.2 per-namespace effective Seccomp profile matrix resolving container + pod inheritance (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_longhorn_replica_locality",
        "description": "Read-only Longhorn volume dataLocality, frontend mode, replica count & staleReplicaTimeout hygiene audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_tsdb_head_efficiency",
        "description": "Read-only Prometheus TSDB head memory efficiency (KiB/series, chunks/series, RSS MiB & 1h samples appended) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_termination_message_audit",
        "description": "Read-only container terminationMessagePolicy (FallbackToLogsOnError vs File) per-namespace hygiene audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_readonly_rootfs_by_ns",
        "description": "Read-only CIS 5.2.4 per-namespace readOnlyRootFilesystem=true compliance matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_endpoints_balance",
        "description": "Read-only Service load-balancing health matrix (HA multi-endpoint vs SPOF vs zero-endpoint) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_disk_io_top",
        "description": "Read-only FinOps Top 20 disk I/O read+write bandwidth pods (5m KiB/s) via Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_fragmentation_numa",
        "description": "Read-only bare-metal Linux kernel memory regions (Mapped, VmallocUsed, KernelStack, Unevictable & Mlocked MiB) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_resource_requests_efficiency",
        "description": "Read-only per-namespace K8s Pod spec CPU/RAM requests & limits totals and missing-requests audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_host_ports_audit",
        "description": "Read-only CIS hostPort network-bypass scanner across running pods (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_volume_modes_audit",
        "description": "Read-only PVC volumeMode (Filesystem vs Block), StorageClass and online resize condition audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_rule_eval_failures",
        "description": "Read-only Prometheus 24h rule evaluation failures, missed iterations & slowest rule-group durations (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_filesystem_readonly_errors",
        "description": "Read-only bare-metal physical mountpoint read-only remount, device-error & file-descriptor watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_deployment_progress_deadlines",
        "description": "Read-only Deployment revisionHistoryLimit, progressDeadlineSeconds & minReadySeconds rollout hygiene audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_privileged_containers_audit",
        "description": "Read-only CIS 5.2.1 explicit privileged=true scanner across running containers & initContainers (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_backend_ports",
        "description": "Read-only Ingress backend service port references (named vs numeric) and path density per namespace (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_memory_rss_vs_cache",
        "description": "Read-only FinOps per-namespace live container memory split: active RSS heap vs reclaimable page cache MiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_tcp_retransmits_detail",
        "description": "Read-only bare-metal Linux 5m TCP retransmit ratio %, 24h TCP InErrs, Timeouts, ListenOverflows & UDP errors (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_env_var_density",
        "description": "Read-only zero-secret container environment variable density and envFrom Secret/ConfigMap coupling audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_proc_mount_and_umask",
        "description": "Read-only CIS container kernel isolation audit (procMount=Unmasked & shareProcessNamespace checks) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_longhorn_backup_freshness_sla",
        "description": "Read-only Longhorn BackupVolume off-site backup age SLA matrix (hours since lastBackupAt vs 26h RPO) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_scrape_sample_limits",
        "description": "Read-only Prometheus per-job max samples scraped per target vs post-relabeling kept samples cardinality audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_650",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing 650+ OpenAPI 3.1 paths, 460+ live MCP tools & 303-audit Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_image_registries_breakdown",
        "description": "Read-only running container image registry host distribution & private/sovereign vs public registry share % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_externalsecrets_refresh_intervals",
        "description": "Read-only ExternalSecret refreshInterval cadence distribution & Owner creationPolicy hygiene (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_type_distribution",
        "description": "Read-only Kubernetes Service type mix (ClusterIP, Headless, NodePort, LoadBalancer, ExternalName) & traffic policy (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_cpu_throttling_share",
        "description": "Read-only FinOps per-namespace 5m CFS CPU throttled periods % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_inode_pressure_summary",
        "description": "Read-only bare-metal physical mountpoint combined space used % & inode saturation summary (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cronjob_schedule_catalog",
        "description": "Read-only complete live CronJob schedule catalog with concurrencyPolicy, suspend, active count & lastSuccessfulTime (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_volumes_projected_audit",
        "description": "Read-only audit of Pod projected volumes vs raw Secret and ConfigMap volume mounts per namespace (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_namespace_density",
        "description": "Read-only cross-joined PVC and Running Pod stateful storage density (claimed GiB & avg GiB per stateful pod) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_relabel_efficiency",
        "description": "Read-only Prometheus per-job metric_relabel_configs cardinality reduction % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_context_switch_rate",
        "description": "Read-only bare-metal Linux 5m scheduler context switches/s, process forks/s, running & blocked processes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_security_context_coverage",
        "description": "Read-only holistic 5-point per-namespace Pod+Container SecurityContext score (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_tls_hosts_matrix",
        "description": "Read-only cross-validation of every Ingress rule host against spec.tls[].hosts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_longhorn_volume_engine_images",
        "description": "Read-only Longhorn volume engine image drift detector comparing spec.image vs status.currentImage (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_pvc_efficiency",
        "description": "Read-only FinOps per-namespace live kubelet PVC used GiB vs capacity GiB and slack (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_interface_bandwidth",
        "description": "Read-only bare-metal physical NIC 5m RX/TX Mbps throughput and operational carrier state (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_qos_eviction_risk",
        "description": "Read-only Pod QoS OOM-eviction risk audit listing BestEffort pods & Guaranteed/Burstable protection % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_networkpolicy_egress_rules",
        "description": "Read-only per-namespace Egress NetworkPolicy posture & default-deny-egress coverage audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_resize_conditions",
        "description": "Read-only PVC requested storage vs actual mounted capacity convergence check (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_intervals",
        "description": "Read-only Prometheus per-job max & avg scrape duration (ms) to spot slow exporters (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_kernel_entropy_and_load",
        "description": "Read-only bare-metal Linux cryptographic entropy pool % & per-core normalized 1m/5m/15m CPU load average (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_restart_velocity_by_ns",
        "description": "Read-only per-namespace lifetime container restart ledger & zero-restart pod stability % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_host_pid_ipc_net_summary",
        "description": "Read-only inventory of running pods using hostNetwork, hostPID or hostIPC with zero app-namespace leak guard (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_tls_cert_expiry_map",
        "description": "Read-only cert-manager.io/v1 TLS Certificate expiry countdown map ranked by soonest days remaining (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_memory_limits_slack",
        "description": "Read-only FinOps per-namespace memory limits vs working-set headroom slack GiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_io_latency_summary",
        "description": "Read-only bare-metal physical disk 5m read/write IOPS & average I/O await latency (ms) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_loop_550",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing Loop 550, 680+ OpenAPI 3.1 paths, 490+ live MCP tools & 333-audit Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_statefulset_pod_readiness",
        "description": "Read-only StatefulSet replica readiness, updateStrategy, podManagementPolicy & revision convergence audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_image_pull_policy_audit",
        "description": "Read-only container imagePullPolicy matrix & anti-pattern detector (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_blackbox_tls_versions",
        "description": "Read-only live Prometheus Blackbox HTTPS endpoint TLS 1.3 vs TLS 1.2 & HTTP/2 protocol audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_systemd_and_boot_age",
        "description": "Read-only bare-metal Linux kernel uname, architecture, boot timestamp & continuous uptime days (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_daemonset_pod_readiness",
        "description": "Read-only cluster DaemonSet desired vs ready agent coverage, misscheduled pods & updateStrategy audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_seccomp_and_apparmor_gap",
        "description": "Read-only list of exact running containers still missing an effective RuntimeDefault/Localhost seccompProfile (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_rate_limit_coverage",
        "description": "Read-only Ingress Traefik middleware protection coverage across all public routes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_blackbox_probe_latency_top",
        "description": "Read-only live Prometheus Blackbox synthetic endpoint latency (ms), UP/DOWN status & HTTP status codes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_swap_and_zram",
        "description": "Read-only bare-metal Linux physical RAM availability % and swap allocation/usage summary (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_startup_probes_audit",
        "description": "Read-only per-namespace startupProbe, readinessProbe & livenessProbe coverage audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_writable_rootfs_gaps",
        "description": "Read-only targeted CIS 5.2.4 punch-list of running containers still missing readOnlyRootFilesystem=true (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_longhorn_snapshot_count_top",
        "description": "Read-only ranking of Longhorn volumes by live snapshot count & snapshot GiB footprint (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_go_goroutines_mem",
        "description": "Read-only live Go runtime telemetry (goroutines, heap alloc MiB & open FDs) across all scraped Go services (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_500_mcp",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing HISTORIC 500+ read-only live MCP tools, 690+ OpenAPI paths & 343-audit Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_node_selector_audit",
        "description": "Read-only audit of running pods for nodeSelector constraints, hostname pins & custom schedulers (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_runas_user_gaps",
        "description": "Read-only targeted CIS 5.2.6 punch-list of running containers still missing effective runAsNonRoot=true (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_tls_secret_refs",
        "description": "Read-only zero-secret audit of Ingress spec.tls[].secretName references & shared wildcard vs ACME default (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_network_bandwidth_split",
        "description": "Read-only FinOps per-namespace 5m live network RX + TX KiB/s bandwidth chargeback & share % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_filesystem_types",
        "description": "Read-only bare-metal Linux mounted filesystem inventory grouped by fstype (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_termination_grace_summary",
        "description": "Read-only per-namespace Pod terminationGracePeriodSeconds distribution (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_capabilities_added_gaps",
        "description": "Read-only CIS 5.2.9 punch-list of exact running containers granting explicit Linux capabilities.add (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_longhorn_volume_access_modes",
        "description": "Read-only Longhorn volume accessMode (RWO/RWX), encryption-at-rest & live-migration readiness audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_by_job_health",
        "description": "Read-only live Prometheus per-job UP vs DOWN scrape target availability matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_700",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing HISTORIC 700+ OpenAPI 3.1 paths, 510+ live MCP tools & 353-audit Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_env_secret_refs_audit",
        "description": "Read-only zero-secret audit of secretKeyRef & envFrom[].secretRef surface per namespace (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_automount_sa_gaps",
        "description": "Read-only CIS 5.1.6 punch-list of running pods still mounting a ServiceAccount token (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_annotations_inventory",
        "description": "Read-only inventory of distinct annotation keys across cluster Ingresses & legacy annotation detector (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_cpu_usage_top",
        "description": "Read-only FinOps Top 20 live 5m CPU-consuming pods (mCPU & cluster share %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_throughput_iops_top",
        "description": "Read-only bare-metal physical block-device 5m Read + Write MiB/s throughput ranking (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_init_container_status",
        "description": "Read-only running pod initContainerStatuses audit (completed vs native sidecar vs restarted) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_hostpath_mount_gaps",
        "description": "Read-only CIS 5.2 hostPath volume mount punch-list with read-only status & zero app guard (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_pending_or_lost_guard",
        "description": "Read-only instant PVC availability watchdog verifying zero Pending or Lost PVCs (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_memory_usage_top",
        "description": "Read-only FinOps Top 20 live memory-consuming pods (working-set MiB & cluster share %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_socket_states",
        "description": "Read-only bare-metal Linux kernel socket pool states (sockets_used, TCP_inuse, TIME_WAIT, orphan & UDP) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_configmap_refs_audit",
        "description": "Read-only inventory of ConfigMap references (volume mounts, envFrom & configMapKeyRef) per namespace (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_privilege_escalation_gaps",
        "description": "Read-only CIS 5.2.5 punch-list of exact running containers still missing allowPrivilegeEscalation=false (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_headless_inventory",
        "description": "Read-only inventory of Headless Services (clusterIP=None) & publishNotReadyAddresses (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_wal_replay_and_head",
        "description": "Read-only live Prometheus TSDB WAL truncations, compactions, failures & head GC cycle counters (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_user_sys_iowait_ratio",
        "description": "Read-only bare-metal Linux 5m CPU time mode distribution (user, system, iowait, irq, softirq, steal & idle %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_resource_limits_gaps",
        "description": "Read-only FinOps/reliability punch-list of exact running containers missing CPU or Memory limits (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_externalsecrets_sync_errors",
        "description": "Read-only live ExternalSecret Ready/SecretSynced condition triage across all namespaces (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_longhorn_volume_replica_count",
        "description": "Read-only Longhorn volume numberOfReplicas, attached/detached state & robustness health matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_alert_rules_firing_list",
        "description": "Read-only live Prometheus ALERTS firing & pending list grouped by alertname, severity & namespace (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_space_free_gib",
        "description": "Read-only bare-metal physical mountpoint free GiB, total GiB, used % & block device map (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_resource_requests_gaps",
        "description": "Read-only scheduler/HPA punch-list of exact running containers missing CPU or Memory requests (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_default_sa_usage",
        "description": "Read-only inventory of running pods using the shared 'default' ServiceAccount & token automount posture (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_host_paths_count",
        "description": "Read-only complete Ingress routing complexity catalog (hosts, paths, TLS blocks & IngressClass) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_cpu_usage_share",
        "description": "Read-only FinOps per-namespace 5m live CPU usage (cores & cluster share %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_active_inactive_split",
        "description": "Read-only bare-metal Linux memory active vs inactive & anonymous vs file-backed GiB + Dirty MiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_loop_600",
        "description": "Read-only tamper-evident SHA-256 landmark executive attestation sealing Loop 600, 730+ OpenAPI 3.1 paths, 540+ live MCP tools & 383-audit Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_ephemeral_storage_limits",
        "description": "Read-only per-namespace explicit container ephemeral-storage requests & limits coverage audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_pss_enforcement",
        "description": "Read-only Namespace Pod Security Standards enforce/audit/warn label audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_storageclass_default_audit",
        "description": "Read-only cluster StorageClass single-default guard, reclaimPolicy, bindingMode & expansion audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_coredns_rcodes_and_types",
        "description": "Read-only live 5m CoreDNS response rcode mix (NOERROR/NXDOMAIN/SERVFAIL) & query type rates (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_deployment_update_strategy_audit",
        "description": "Read-only Deployment rollout strategy audit (RollingUpdate vs Recreate, maxSurge & maxUnavailable) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_uid_gid_summary",
        "description": "Read-only per-namespace breakdown of explicit runAsUser UID=0 root vs non-root numeric UIDs (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_selector_orphans",
        "description": "Read-only dead-backend detector listing selector Services resolving to zero ready Endpoints (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_traefik_entrypoint_24h_codes",
        "description": "Read-only live 24h Traefik edge HTTP status code volume ledger & 5xx error ratio % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_softirq_steal_watch",
        "description": "Read-only bare-metal Linux 5m CPU contention watchdog (irq, softirq, steal, iowait & nice %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_550_mcp",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing 550 live MCP tools & 740 OpenAPI 3.1 paths (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_job_ttl_and_completions",
        "description": "Read-only Batch Job ttlSecondsAfterFinished, backoffLimit & stale finished/failed Job hygiene audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_host_aliases_and_dns",
        "description": "Read-only Running pod custom /etc/hosts hostAliases & non-ClusterFirst dnsPolicy bypass audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_orphan_unbound_watch",
        "description": "Read-only detector for Bound PVCs currently mounted by ZERO active pods & stranded GiB storage leak (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_cardinality_by_job",
        "description": "Read-only Prometheus live scraped samples & target cardinality share % breakdown by scrape job (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_statefulset_update_strategy",
        "description": "Read-only StatefulSet updateStrategy (RollingUpdate vs OnDelete), podManagementPolicy & VCT matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_apparmor_annotations_audit",
        "description": "Read-only per-namespace Running pod AppArmor profile coverage & unconfined posture audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_backend_services_verify",
        "description": "Read-only cross-reference verifying every Ingress HTTP rule backend Service exists live (zero 503 routes) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_down_watch",
        "description": "Read-only Prometheus zero-blindspot scrape target UP/DOWN availability watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_queue_in_flight_watch",
        "description": "Read-only bare-metal NVMe/SATA/MD block device in-flight queue depth & 5m busy utilization % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_750",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing 750 OpenAPI 3.1 paths, 560 live MCP tools & 403-audit Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_daemonset_update_strategy",
        "description": "Read-only DaemonSet updateStrategy (RollingUpdate vs OnDelete), maxUnavailable & node readiness matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_ipc_pid_net_matrix",
        "description": "Read-only per-namespace isolation matrix of Running pods using hostNetwork, hostPID, hostIPC or shareProcessNamespace (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_memory_usage_share",
        "description": "Read-only FinOps live per-namespace container working-set RAM GiB & cluster memory share % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_interface_errors_watch",
        "description": "Read-only bare-metal physical NIC link carrier state & 24h RX/TX hardware packet error watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_priority_class_audit",
        "description": "Read-only Running pod priorityClassName distribution & preemption protection posture audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_volume_types_inventory",
        "description": "Read-only cluster-wide inventory of Kubernetes volume types mounted across Running pods (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_external_traffic_policy",
        "description": "Read-only LoadBalancer & NodePort externalTrafficPolicy (Local vs Cluster) client-IP preservation audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_series_churn_rate",
        "description": "Read-only Prometheus live TSDB head series count, 5m creation/removal churn rate & active chunks (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_page_cache_and_slab",
        "description": "Read-only bare-metal Linux kernel Page Cache, Buffers, SReclaimable, SUnreclaim & PageTables GiB audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_dns_config_audit",
        "description": "Read-only Running pod explicit dnsConfig tuning audit (ndots, custom nameservers & search domains) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_share_process_ns_audit",
        "description": "Read-only Running pod shareProcessNamespace & hostUsers=false PID/user isolation audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_capacity_utilization_top",
        "description": "Read-only live PVC actual disk utilization % & used/capacity GiB top consumers from kubelet_volume_stats (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_storage_blocks_watch",
        "description": "Read-only Prometheus TSDB on-disk block footprint (GiB), loaded blocks & compaction health watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_interrupts_and_forks_rate",
        "description": "Read-only bare-metal Linux kernel 5m interrupts/s, context switches/s, forks/s & run/blocked queues (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_affinity_and_spread_audit",
        "description": "Read-only multi-replica Deployment (>=2) podAntiAffinity & topologySpreadConstraints HA scheduling audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_serviceaccount_image_pull_secrets",
        "description": "Read-only per-namespace ServiceAccount imagePullSecrets & automountServiceAccountToken hardening audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_networkpolicy_default_deny_egress",
        "description": "Read-only zero-trust namespace coverage matrix for explicit default-deny egress NetworkPolicies (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_rule_groups_duration",
        "description": "Read-only Prometheus alert & recording rule group evaluation latency (ms) & rule counts top profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_filesystem_space_pressure_top",
        "description": "Read-only bare-metal physical mountpoint disk utilization %, size GiB & free GiB pressure watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_lifecycle_hooks_audit",
        "description": "Read-only Running container graceful-shutdown preStop & postStart lifecycle hooks coverage audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_env_valuefrom_sources",
        "description": "Read-only zero-secret structural breakdown of container env var sources (secretKeyRef/configMapKeyRef/fieldRef/literal) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_path_types_audit",
        "description": "Read-only Ingress HTTP rule pathType distribution (Prefix vs Exact vs ImplementationSpecific) hygiene audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_blackbox_http_status_matrix",
        "description": "Read-only live Blackbox Exporter HTTP status codes, probe_success & latency ledger across public endpoints (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_tcp_established_and_tw",
        "description": "Read-only bare-metal Linux TCP CurrEstab, TIME_WAIT, Orphan sockets, total sockets & UDP inuse watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_restart_policy_audit",
        "description": "Read-only Running pod restartPolicy distribution & container terminationMessagePolicy diagnostic audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_fsgroup_and_supplemental_gids",
        "description": "Read-only Running pod fsGroup, fsGroupChangePolicy (OnRootMismatch vs Always) & supplementalGroups audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_inode_utilization_top",
        "description": "Read-only live PVC inode utilization % top consumers from kubelet_volume_stats_inodes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_http_requests_rate",
        "description": "Read-only Prometheus live 5m HTTP API & query handler request rate breakdown (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_read_write_bytes_rate",
        "description": "Read-only bare-metal block device live 5m read/write MiB/s throughput profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_loop_650",
        "description": "Read-only tamper-evident SHA-256 landmark attestation sealing Loop 650 across 780 OpenAPI paths & 590 live MCP tools (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_init_container_images",
        "description": "Read-only Running pod initContainers registry provenance, :latest tag & resource limits audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_capabilities_drop_matrix",
        "description": "Read-only per-namespace Running container Linux capabilities drop ALL vs added capabilities matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_ports_protocol_audit",
        "description": "Read-only Service port TCP/UDP/SCTP protocol distribution, named ports & NodePort exposure audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_scrape_errors_watch",
        "description": "Read-only Prometheus per-job scrape target UP/DOWN health & max scrape duration (ms) watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_termination_grace_distribution",
        "description": "Read-only Running pod terminationGracePeriodSeconds distribution across 0s..>60s bands (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_readonly_mounts_audit",
        "description": "Read-only per-namespace Running container volumeMounts readOnly=true vs read-write coverage audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_tls_hosts_coverage",
        "description": "Read-only cross-reference verifying every Ingress rule host is covered by spec.tls[].hosts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_go_gc_pause_watch",
        "description": "Read-only platform Go services 5m GC pause time (ms/s) & live heap-in-use (MiB) runtime profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_load_per_core_ratio",
        "description": "Read-only bare-metal Linux 1m/5m/15m load averages normalized against logical CPU core count (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_600_mcp",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing 600 live MCP tools & 790 OpenAPI 3.1 paths (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_liveness_readiness_matrix",
        "description": "Read-only per-namespace Running container coverage matrix across liveness, readiness & startup probes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_allow_priv_esc_matrix",
        "description": "Read-only per-namespace CIS 5.2.5 matrix of Running containers enforcing allowPrivilegeEscalation=false (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_storageclass_distribution",
        "description": "Read-only PVC counts & claimed GiB capacity breakdown grouped by StorageClass (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_process_fds_and_mem",
        "description": "Read-only platform scraped services open file descriptors % & resident memory (MiB) watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_resource_ratio_overcommit",
        "description": "Read-only per-namespace CPU & Memory limits-to-requests burst overcommit ratios across Running containers (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_runas_nonroot_matrix",
        "description": "Read-only per-namespace CIS 5.2.6 matrix of Running containers enforcing runAsNonRoot=true (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_tls_secret_refs_audit",
        "description": "Read-only Ingress TLS termination modes audit (explicit spec.tls[].secretName vs Traefik ACME certResolver) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_pool_sizes",
        "description": "Read-only Prometheus live service-discovery target pool sizes & largest scrape pool distribution (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_interface_speed_and_mtu",
        "description": "Read-only bare-metal physical NIC negotiated link speed (Gbps), MTU bytes & carrier link state inventory (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_800",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing 800 OpenAPI 3.1 paths, 610 live MCP tools & 453-audit Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_qos_class_matrix",
        "description": "Read-only per-namespace Kubernetes QoS class (Guaranteed / Burstable / BestEffort) OOM protection matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_seccomp_profile_matrix",
        "description": "Read-only per-namespace CIS 5.7.2 Seccomp profile (RuntimeDefault / Localhost / Unconfined / Unset) matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_namespace_disk_io_share",
        "description": "Read-only FinOps live per-namespace container disk I/O (Read + Write MiB/s) & cluster I/O share % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_vmstat_page_faults",
        "description": "Read-only bare-metal Linux 5m vmstat page faults/s, major faults/s, page-ins & page-outs watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_env_from_inventory",
        "description": "Read-only zero-secret inventory of Running containers bulk-injecting ConfigMaps or Secrets via envFrom (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_hostpath_paths_breakdown",
        "description": "Read-only exact node hostPath directory paths mounted by Running pods with system vs app scope (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_session_affinity_audit",
        "description": "Read-only Service sessionAffinity (ClientIP vs None) & clientIP stickiness timeout audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_tsdb_retention_watch",
        "description": "Read-only Prometheus TSDB live retention window span (days), loaded blocks & storage footprint watch (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_per_core_balance",
        "description": "Read-only bare-metal per-CPU-core 5m utilization % & hot-core skew profiler across logical cores (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_deployment_revision_history_audit",
        "description": "Read-only Deployment revisionHistoryLimit (<=5 vs default 10) hygiene audit preventing ReplicaSet bloat (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_image_digest_pinned_matrix",
        "description": "Read-only per-namespace supply-chain immutability matrix of Running containers pinned to @sha256: digests (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_longhorn_volume_size_and_actual",
        "description": "Read-only Longhorn live volume allocated GiB vs actual thin-provisioned GiB & storage savings % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_wal_size_and_samples",
        "description": "Read-only Prometheus live 5m TSDB head samples appended/s, chunks created/s & symbol table MiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_iops_read_write_top",
        "description": "Read-only bare-metal block device live 5m Read/Write IOPS & total IOPS top profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_node_affinity_audit",
        "description": "Read-only Running pod scheduling constraints (nodeSelector, nodeAffinity & custom tolerations) by namespace (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_readonly_rootfs_matrix",
        "description": "Read-only per-namespace CIS matrix of Running containers enforcing readOnlyRootFilesystem=true (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_class_distribution",
        "description": "Read-only IngressClass assignment audit (explicit spec.ingressClassName vs legacy annotation/unset) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_timeout_headroom",
        "description": "Read-only Prometheus per-job max vs avg scrape latency jitter ratio & timeout headroom profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_dirty_writeback_watch",
        "description": "Read-only bare-metal Linux kernel Dirty pages, Writeback, Mapped, Unevictable & Mlocked MiB watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_container_ports_inventory",
        "description": "Read-only cluster-wide inventory of declared containerPort specs, protocol mix & privileged (<1024) ports (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_automount_token_matrix",
        "description": "Read-only per-namespace CIS 5.1.6 matrix of Running pods disabling automountServiceAccountToken (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_volume_binding_modes",
        "description": "Read-only StorageClass volumeBindingMode (WaitForFirstConsumer vs Immediate) & allowVolumeExpansion matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_by_namespace",
        "description": "Read-only Prometheus live scraped targets count & UP availability % grouped by Kubernetes namespace (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_tcp_retransmits_rate",
        "description": "Read-only bare-metal Linux 5m TCP OutSegs, RetransSegs ratio %, InErrs & ListenDrops watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_pull_policy_matrix",
        "description": "Read-only per-namespace Running container imagePullPolicy (IfNotPresent / Always / Never) matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_host_ports_matrix",
        "description": "Read-only per-namespace Running container node hostPort exposure matrix with system vs app scope (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_clusterip_types_matrix",
        "description": "Read-only per-namespace Service type distribution matrix (ClusterIP, Headless, NodePort, LoadBalancer, ExternalName) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_samples_top",
        "description": "Read-only top 25 individual Prometheus scrape target instances ranked by scraped sample volume (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_swap_and_committed_watch",
        "description": "Read-only bare-metal Linux Committed_AS vs CommitLimit overcommit %, MemAvailable & Swap usage watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_loop_700",
        "description": "Read-only tamper-evident SHA-256 landmark attestation sealing Loop 700 across 830 OpenAPI paths & 640 live MCP tools (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_ephemeral_containers_watch",
        "description": "Read-only watchdog detecting live ephemeralContainers (kubectl debug) attached to Running pods (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_privileged_matrix",
        "description": "Read-only per-namespace CIS 5.2.1 matrix of Running containers with privileged=true (system vs app scope) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_longhorn_volume_robustness_matrix",
        "description": "Read-only Longhorn live volume robustness (healthy/degraded/faulted) & attached state matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_alertmanager_notifications_rate",
        "description": "Read-only Alertmanager notification delivery totals & failure ledger grouped by receiver integration (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_termination_log_paths",
        "description": "Read-only Running container terminationMessagePath & terminationMessagePolicy crash-diagnostics audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_selinux_and_sysctls_audit",
        "description": "Read-only Running pod custom Linux kernel sysctls & seLinuxOptions security context audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_endpoints_notready_watch",
        "description": "Read-only watchdog pinpointing Kubernetes Endpoints carrying unready (notReadyAddresses) pods (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_series_added",
        "description": "Read-only Prometheus per-job newly added time-series churn (scrape_series_added) watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_await_latency_top",
        "description": "Read-only bare-metal block device live 5m Read & Write average I/O await latency (ms) top profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_650_mcp",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing 650 live MCP tools & 840 OpenAPI 3.1 paths (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_volume_emptydir_limits",
        "description": "Read-only Running pod emptyDir volume sizeLimit & RAM-backed (medium=Memory) audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_serviceaccount_usage_matrix",
        "description": "Read-only per-namespace matrix of Running pods using dedicated vs shared 'default' ServiceAccount (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_tls_certs_count_by_ns",
        "description": "Read-only per-namespace summary of Ingress count, routed hosts & TLS certificate blocks (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_post_relabel_top",
        "description": "Read-only top 25 Prometheus scrape target instances ranked by post-relabeling kept sample volume (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_startup_probe_matrix",
        "description": "Read-only per-namespace Running container startupProbe adoption & liveness initialDelaySeconds audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_host_pid_ipc_matrix",
        "description": "Read-only per-namespace Running pod hostPID & hostIPC kernel namespace isolation audit (system vs app) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_access_modes_matrix",
        "description": "Read-only per-namespace PVC accessModes (ReadWriteOnce / ReadWriteMany / ReadOnlyMany) matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_relabel_drops",
        "description": "Read-only Prometheus per-job raw scraped vs post-relabel kept samples & cardinality drop savings % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_interface_rx_tx_mbps",
        "description": "Read-only bare-metal physical Ethernet NIC live 5m RX & TX bandwidth throughput (Mbps) profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_850",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing 850 OpenAPI 3.1 paths, 660 live MCP tools & 503-audit Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_termination_grace_period_audit",
        "description": "Read-only per-namespace Running pod terminationGracePeriodSeconds (short <10s, default 30s, long >60s) audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_host_network_matrix",
        "description": "Read-only per-namespace Running pod spec.hostNetwork isolation & non-system host-networking audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_volume_mode_matrix",
        "description": "Read-only per-namespace PVC volumeMode (Filesystem vs Block) & requested GiB distribution matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_context_switches_and_procs",
        "description": "Read-only bare-metal kernel CPU context switches/sec, runnable/blocked processes & open file descriptors (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_dns_policy_matrix",
        "description": "Read-only per-namespace Running pod spec.dnsPolicy (ClusterFirst / HostNet / Default / None) distribution (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_apparmor_profile_matrix",
        "description": "Read-only per-namespace Running pod AppArmor confinement & Unconfined escape detector (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_port_protocols_matrix",
        "description": "Read-only per-namespace Service ports, TCP/UDP/SCTP protocol mix & port-naming hygiene matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_duration_top",
        "description": "Read-only top 25 slowest Prometheus scrape targets ranked by scrape_duration_seconds (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_socket_states_summary",
        "description": "Read-only bare-metal Linux kernel sockstat socket usage (TCP inuse/tw/alloc, UDP inuse, total) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_tolerations_coverage_matrix",
        "description": "Read-only per-namespace Running pod spec.tolerations (wildcard Exists, custom taints, default-only) matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_hostpath_readonly_matrix",
        "description": "Read-only per-namespace Running pod hostPath volumeMounts readOnly vs writable audit (system vs app) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_phase_and_age_summary",
        "description": "Read-only per-namespace PVC phase (Bound/Pending/Lost) health & oldest PVC age (days) summary (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_up_ratio_by_job",
        "description": "Read-only per-job Prometheus scrape target availability (up vs total targets & availability %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_buffers_and_cached_ratio",
        "description": "Read-only bare-metal Linux kernel memory composition (Total, Free, Buffers, Cached, Active, Inactive GiB) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_image_tag_latest_matrix",
        "description": "Read-only per-namespace Running container image tag audit (:latest / untagged vs pinned / digest) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_ipc_uts_userns_matrix",
        "description": "Read-only per-namespace Running pod Kubernetes User Namespaces (hostUsers: false) isolation adoption matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_external_ips_watch",
        "description": "Read-only per-namespace Service externalIPs (CVE-2020-8554), LoadBalancer, NodePort & ExternalName audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_pool_targets",
        "description": "Read-only Prometheus per-config service-discovery discovered target counts vs active pools (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_utilization_busy_pct_top",
        "description": "Read-only bare-metal block devices ranked by 5m I/O busy utilization % & weighted I/O queue time (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_env_vars_count_top",
        "description": "Read-only top 25 Running containers ranked by environment variable count (env + envFrom sprawl detector) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_capabilities_add_watch",
        "description": "Read-only per-namespace Running container securityContext.capabilities.add & risky Linux capability audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_storageclass_reclaim_watch",
        "description": "Read-only cluster PVCs grouped by StorageClass with Bound counts & total requested GiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_interval_audit",
        "description": "Read-only per-job Prometheus average scrape duration (ms) & total scraped samples profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_softirq_and_steal_watch",
        "description": "Read-only bare-metal Linux 5m CPU mode breakdown (user, system, iowait, irq, softirq, steal, idle %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_termination_message_policy_audit",
        "description": "Read-only per-namespace Running container terminationMessagePolicy (FallbackToLogsOnError vs File) audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_proc_mount_and_masked_paths",
        "description": "Read-only per-namespace Running container securityContext.procMount (Default vs Unmasked) audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_annotations_security_matrix",
        "description": "Read-only per-namespace Ingress cert-manager issuer & Traefik security middleware annotations matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_tsdb_head_series_and_chunks",
        "description": "Read-only Prometheus TSDB head active series, chunks, total compactions & compaction failure watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_interface_errors_and_drops",
        "description": "Read-only bare-metal physical Ethernet NIC live 5m RX/TX packet errors & drops watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_loop_750",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing Loop 750 Landmark (880 OpenAPI / 690 Live MCP / 533-Audit Hub) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_working_dir_and_args_audit",
        "description": "Read-only per-namespace Running container custom command, args & workingDir override audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_runas_user_zero_watch",
        "description": "Read-only per-namespace Running container explicit runAsUser: 0 (UID 0 root) watchdog (system vs app) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_longhorn_replica_health_ratio",
        "description": "Read-only Longhorn node storage pool capacity, used, reserved GiB & utilization % profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_filesystem_inode_pressure_top",
        "description": "Read-only bare-metal mounted ext4/xfs filesystem inode utilization % pressure watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_resource_requests_ratio_matrix",
        "description": "Read-only per-namespace Running container CPU+memory requests coverage matrix (both/partial/none) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_host_aliases_audit",
        "description": "Read-only per-namespace Running pod spec.hostAliases (/etc/hosts injection) watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_headless_vs_clusterip_matrix",
        "description": "Read-only per-namespace Service Headless (clusterIP=None) vs ClusterIP vs LoadBalancer matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_timeout_pct",
        "description": "Read-only per-job Prometheus peak scrape duration vs 15s scrape timeout headroom % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_anon_and_shmem_watch",
        "description": "Read-only bare-metal Linux kernel AnonPages, Shmem (/dev/shm), PageTables & KernelStack GiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_700_mcp",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing 700 live read-only MCP tools & 890 OpenAPI 3.1 paths (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_image_registry_domains",
        "description": "Read-only Running container image inventory grouped by container registry host domain (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_readonly_secret_mounts",
        "description": "Read-only per-namespace Running pod secret volumeMounts readOnly: true hardening audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_capacity_buckets_histogram",
        "description": "Read-only cluster PVC distribution histogram across requested capacity tiers (<=1Gi to >200Gi) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_errors_rate",
        "description": "Read-only per-job Prometheus down scrape targets (up == 0) & fleet scrape failure rate % (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_startup_and_liveness_thresholds",
        "description": "Read-only per-namespace Running container livenessProbe failureThreshold & timeoutSeconds tuning audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_hostpath_root_exposure",
        "description": "Read-only per-namespace Running pod hostPath sensitive host-root (/etc, /proc, /sys, sockets) exposure watch (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_backend_port_types",
        "description": "Read-only per-namespace Ingress named vs numeric backend ports & TLS secretName coverage matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_staleness_watch",
        "description": "Read-only per-job Prometheus scrape freshness / staleness lag watchdog (seconds since last sample) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_read_write_throughput_mbs",
        "description": "Read-only bare-metal block device live 5m Read & Write throughput (MB/s) top profiler (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_900",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing HISTORIC 900 OpenAPI 3.1 paths, 710 live MCP tools & 553-audit Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_container_count_histogram",
        "description": "Read-only per-namespace Running pod container count histogram (1, 2 sidecar, 3+ multi) & initContainers (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_fsgroup_policy_matrix",
        "description": "Read-only per-namespace Running pod securityContext.fsGroup & fsGroupChangePolicy (OnRootMismatch vs Always) matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_labels_and_annotations_hygiene",
        "description": "Read-only per-namespace PersistentVolumeClaim app-ownership labeling & annotation hygiene audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_load_average_per_core",
        "description": "Read-only bare-metal 1m/5m/15m Linux load averages normalized per logical CPU core (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_deployment_max_surge_unavailable_audit",
        "description": "Read-only per-namespace Deployment RollingUpdate maxUnavailable=0 zero-downtime vs Recreate strategy audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_runas_group_and_fsgroup_audit",
        "description": "Read-only per-namespace Running container explicit runAsGroup (non-root GID vs GID 0 vs unspecified) audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_endpoints_balance_ratio",
        "description": "Read-only per-namespace Endpoints HA fan-out (>=2 ready IPs vs single vs zero ready) balance matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_series_per_job",
        "description": "Read-only per-job Prometheus post-relabel kept time-series share (%) cardinality breakdown (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_tcp_estab_and_listen_watch",
        "description": "Read-only bare-metal Linux kernel TCP CurrEstab, ActiveOpens/s, PassiveOpens/s & In/OutSegs/s (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_statefulset_volume_claim_templates",
        "description": "Read-only per-namespace StatefulSet volumeClaimTemplates, projected GiB & podManagementPolicy audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_projected_volume_sources",
        "description": "Read-only per-namespace Running pod projected volumes (bound SA token, configMap, secret, downwardAPI) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_host_tls_san_coverage",
        "description": "Read-only per-namespace Ingress routed hostnames matched by explicit spec.tls[].hosts SAN blocks (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_sample_limit_headroom",
        "description": "Read-only per-job Prometheus peak single-target scraped sample spike watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_slab_reclaimable_ratio",
        "description": "Read-only bare-metal Linux kernel Slab memory breakdown (Total, Reclaimable, Unreclaimable GiB & %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_daemonset_update_strategy_audit",
        "description": "Read-only per-namespace DaemonSet updateStrategy (RollingUpdate vs OnDelete) & readiness audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_volume_types_security_audit",
        "description": "Read-only cluster Running pod volume source types distribution (projected, emptyDir, PVC, secret, hostPath) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_networkpolicy_pod_selector_coverage",
        "description": "Read-only per-namespace NetworkPolicy blanket podSelector={} vs targeted selectors & Egress enforcement (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_by_scrape_job_health",
        "description": "Read-only per-job Prometheus target count, average post-relabel samples/target & average scrape ms (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_udp_and_icmp_rate",
        "description": "Read-only bare-metal Linux kernel 5m UDP datagrams/errors & ICMP message rates (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cronjob_schedule_and_suspend_audit",
        "description": "Read-only per-namespace CronJob active vs suspended status & concurrencyPolicy audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_host_ipc_pid_net_summary",
        "description": "Read-only unified per-namespace Running pod kernel isolation scorecard (hostNet/PID/IPC + hostUsers=false) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_unbound_and_terminating_watch",
        "description": "Read-only watchdog for PVCs stuck in Pending/Lost phase or Terminating finalizer hang (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_body_and_meta",
        "description": "Read-only per-job Prometheus newly added series vs scraped samples churn ratio (%) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_entropy_and_boot_uptime",
        "description": "Read-only bare-metal Linux kernel entropy pool bits & continuous boot uptime days (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_image_pull_secrets_coverage",
        "description": "Read-only per-namespace Running pod spec.imagePullSecrets private registry authentication coverage (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_readonly_configmap_mounts",
        "description": "Read-only per-namespace Running pod configMap volumeMounts explicit readOnly: true hardening audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_internal_traffic_policy",
        "description": "Read-only per-namespace Service internalTrafficPolicy (Local vs Cluster) & ipFamilyPolicy matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_rule_eval_failures_watch",
        "description": "Read-only Prometheus per-rule-group evaluation failures & missed iteration watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_hugepages_and_vmalloc_watch",
        "description": "Read-only bare-metal Linux kernel HardwareCorrupted RAM, VmallocUsed & DirectMap2M/1G GiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_loop_800",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing Loop 800 Landmark (930 OpenAPI / 740 Live MCP / 583-Audit Hub) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_restart_count_top",
        "description": "Read-only top 25 Running containers ranked by cumulative restartCount across all namespaces (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_host_pid_ipc_net_exemptions",
        "description": "Read-only exact inventory of every Running pod sharing hostNetwork, hostPID or hostIPC (system vs app) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_longhorn_volume_actual_vs_provisioned",
        "description": "Read-only top 25 Longhorn volumes ranked by actual disk usage vs provisioned capacity (thin-provisioning %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_queue_depth_and_merged_io",
        "description": "Read-only bare-metal block device in-flight I/O queue depth & 5m merged Read/Write I/O rates (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_priority_and_preemption_audit",
        "description": "Read-only per-namespace Running pod priorityClassName (system-critical/custom/default) & preemptionPolicy audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_sysctls_allowlist_audit",
        "description": "Read-only audit of Running pods declaring securityContext.sysctls against Kubernetes safe sysctl allowlist (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_default_backend_watch",
        "description": "Read-only per-namespace Ingress spec.defaultBackend fallback vs explicit host/path routing audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_up_by_namespace",
        "description": "Read-only per-namespace Prometheus scrape target availability (up vs total targets & up %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_softnet_processed_and_squeezed",
        "description": "Read-only bare-metal Linux kernel 5m softnet packet ring processed/s, dropped/s & times_squeezed/s (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_750_mcp",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing 750 live read-only MCP tools & 940 OpenAPI 3.1 paths (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_termination_grace_over_60s_list",
        "description": "Read-only exact inventory of Running pods with terminationGracePeriodSeconds > 60s for drain planning (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_seccomp_unconfined_list",
        "description": "Read-only exact inventory of Running pods lacking explicit RuntimeDefault/Localhost seccompProfile (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_storage_capacity_top",
        "description": "Read-only top 25 cluster PersistentVolumeClaims ranked by requested storage capacity (GiB) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_targets_scrape_up_by_job_down_list",
        "description": "Read-only exact list of Prometheus scrape targets currently down (up == 0) across all jobs (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_oomkilled_history_watch",
        "description": "Read-only watchdog scanning Running pods lastState.terminated for OOMKilled / Exit 137 history (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_nonroot_effective_matrix",
        "description": "Read-only per-namespace effective runAsNonRoot (pod + container override resolution) matrix (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_session_affinity_timeout_audit",
        "description": "Read-only per-namespace Service ClientIP sessionAffinity & timeoutSeconds vs stateless None audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_tsdb_wal_corruptions_and_truncations",
        "description": "Read-only Prometheus TSDB WAL corruptions, truncations, failed truncations & fsync durability watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_irq_and_steal_top_cores",
        "description": "Read-only per-logical-core 5m Linux kernel (system + irq + softirq) overhead % hot-core detector (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_950",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing 950 OpenAPI 3.1 paths, 760 live MCP tools & 603-Audit Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_termination_log_fallback_list",
        "description": "Read-only per-namespace Running container terminationMessagePolicy FallbackToLogsOnError vs File audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_seccomp_explicit_audit",
        "description": "Read-only per-namespace effective seccompProfile resolution (container override over pod securityContext) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_bound_volume_modes_summary",
        "description": "Read-only per-StorageClass Bound PVC summary split by volumeMode (Filesystem vs Block), RWX & GiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_conntrack_ratio_watch",
        "description": "Read-only bare-metal Linux kernel netfilter conntrack table utilization ratio %, active entries & limit headroom (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_evicted_and_failed_watch",
        "description": "Read-only cluster watchdog listing Failed or Evicted pods with reason & message (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_image_pull_backoff_watch",
        "description": "Read-only watchdog scanning containers for ImagePullBackOff, ErrImagePull, CrashLoopBackOff & config errors (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_networkpolicy_namespace_gaps_list",
        "description": "Read-only per-namespace NetworkPolicy coverage audit spotting active namespaces with zero policies (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_alertmanager_silences_summary",
        "description": "Read-only Alertmanager silences state breakdown (active, pending, expired) from Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_thermal_and_throttle_watch",
        "description": "Read-only bare-metal hardware hwmon temperature sensor audit (peak C, avg C & hot sensor watch) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_deployment_paused_rollouts_watch",
        "description": "Read-only watchdog detecting Deployments with spec.paused=true or stalled/unavailable rollouts (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_capabilities_drop_all_audit",
        "description": "Read-only per-namespace PSS-Restricted capabilities.drop=['ALL'] compliance across Running containers (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_loadbalancer_ingress_watch",
        "description": "Read-only inventory of LoadBalancer & NodePort Services verifying external IP assignment (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_tsdb_compactions_summary",
        "description": "Read-only Prometheus TSDB compaction counters, failures & duration observations (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_page_faults_rate_watch",
        "description": "Read-only bare-metal Linux 5m major/minor page-fault & page-in/page-out rate watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_statefulset_ordered_vs_parallel_audit",
        "description": "Read-only StatefulSet podManagementPolicy (OrderedReady vs Parallel), updateStrategy & readiness audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_automount_token_explicit_audit",
        "description": "Read-only CIS 5.1.6 per-namespace audit of explicit automountServiceAccountToken=false hardening (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_tls_secret_presence_audit",
        "description": "Read-only Ingress spec.tls secretName coverage audit across all host routes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_rule_group_missed_iterations",
        "description": "Read-only Prometheus rule group missed evaluation iterations reliability watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_kernel_pagetables_overhead",
        "description": "Read-only bare-metal Linux kernel PageTables, KernelStack & SUnreclaim memory overhead audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_cronjob_concurrency_policy_audit",
        "description": "Read-only CronJob concurrencyPolicy (Forbid/Replace/Allow) & history limits audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_readiness_probe_coverage_audit",
        "description": "Read-only per-namespace Running container readinessProbe coverage audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_access_modes_breakdown_audit",
        "description": "Read-only cluster PVC breakdown by access mode (RWO/RWX/ROX/RWOP) and total GiB (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_http_requests_handler_summary",
        "description": "Read-only top 10 Prometheus HTTP API handlers by cumulative request count (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_physical_nic_throughput",
        "description": "Read-only bare-metal physical NIC 5m Rx/Tx throughput in KB/s & Mbps (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_liveness_probe_coverage_audit",
        "description": "Read-only per-namespace Running container livenessProbe self-healing coverage audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_privileged_containers_watch",
        "description": "Read-only exact inventory of Running privileged=true containers (system vs workload violations) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_endpoint_port_mismatch_watch",
        "description": "Read-only cross-check of selector-backed Services vs Endpoints spotting zero-ready blackholes (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_tsdb_head_series_growth_watch",
        "description": "Read-only Prometheus TSDB head series, head chunks, chunks/series ratio & GC count watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_context_switch_rate_watch",
        "description": "Read-only bare-metal Linux 5m context switches/s, hardware interrupts/s & process fork rate/s (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_loop_850",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing Loop 850 (980 OpenAPI / 790 Live MCP / 633-Hub) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_daemonset_tolerations_coverage_audit",
        "description": "Read-only DaemonSet tolerations, control-plane coverage & node readiness audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_hostpath_mount_paths_audit",
        "description": "Read-only inventory of Running pod hostPath mounts flagging sensitive host paths & workload scope (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_pending_claims_age_watch",
        "description": "Read-only watchdog scanning PVCs for Pending or Lost claims with creation age in hours (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_tcp_tw_and_orphan_watch",
        "description": "Read-only bare-metal Linux TCP TIME_WAIT, orphaned, in-use & allocated sockets watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_startup_probe_coverage_audit",
        "description": "Read-only per-namespace Running container startupProbe adoption & liveness-without-startup audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_readonly_rootfs_explicit_audit",
        "description": "Read-only inventory of Running containers with writable rootfs (system vs workload) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_clusterip_none_audit",
        "description": "Read-only inventory of Headless Services (clusterIP=None) verifying selectors & publishNotReadyAddresses (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_alertmanager_notifications_total",
        "description": "Read-only Alertmanager notification deliveries & failures per integration via Prometheus (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_io_time_weighted_watch",
        "description": "Read-only bare-metal top-10 block devices 5m weighted I/O saturation time watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_800_mcp",
        "description": "Read-only tamper-evident SHA-256 executive attestation sealing 800 Live MCP tools, 990 OpenAPI & 643-Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_container_envfrom_sources_audit",
        "description": "Read-only zero-secret per-namespace audit of envFrom ConfigMap & Secret bulk sources (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_hostnetwork_exemptions_list",
        "description": "Read-only exact inventory of Running pods with hostNetwork=true (system vs workload) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_reclaim_policy_distribution",
        "description": "Read-only join of PVCs against StorageClasses auditing Retain vs Delete reclaim policies (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_iowait_ratio_watch",
        "description": "Read-only bare-metal Linux 5m CPU mode breakdown (user %, system %, iowait %, idle %) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_deployment_min_ready_seconds_audit",
        "description": "Read-only Deployment minReadySeconds soak-time & progressDeadlineSeconds audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_supplemental_groups_audit",
        "description": "Read-only per-namespace Running pod fsGroup, fsGroupChangePolicy & supplementalGroups audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_path_type_distribution",
        "description": "Read-only distribution of Ingress HTTP rule pathType (Prefix, Exact, ImplementationSpecific) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_scrape_duration_p95_watch",
        "description": "Read-only Prometheus fleet-wide scrape latency p95, max & avg milliseconds SLA watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_memory_available_ratio_watch",
        "description": "Read-only bare-metal Linux MemAvailable vs MemTotal & cached reclaimable RAM headroom (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_platform_seal_1000",
        "description": "Read-only GRAND HISTORIC tamper-evident SHA-256 attestation sealing 1,000 OpenAPI 3.1 paths, 810 Live MCP tools & 653-Audit Hub (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_qos_class_breakdown_audit",
        "description": "Read-only per-namespace Running pod QoS class breakdown (Guaranteed, Burstable, BestEffort) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_init_container_images_audit",
        "description": "Read-only audit of Running pod initContainers for :latest tag risk & resource limits (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_mounted_vs_unmounted_audit",
        "description": "Read-only cross-join of cluster PVCs vs Pod volume mounts detecting unmounted/orphaned PVCs (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_tsdb_head_chunks_ratio",
        "description": "Read-only Prometheus TSDB head chunks active, created, removed & chunks-per-series churn ledger (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_volume_subpath_usage_audit",
        "description": "Read-only audit of Running container volumeMounts subPath/subPathExpr (ConfigMap live-reload caveats) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_image_digest_vs_tag_audit",
        "description": "Read-only per-namespace audit of immutable @sha256: digest-pinned vs mutable :tag container images (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_networkpolicy_egress_rules_audit",
        "description": "Read-only per-namespace NetworkPolicy Egress vs Ingress-only policyTypes confinement audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_sd_discovered_targets_by_config",
        "description": "Read-only Prometheus Service Discovery discovered targets per scrape config pool (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_filefd_headroom_watch",
        "description": "Read-only bare-metal Linux kernel open file-descriptors & entropy pool headroom watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_container_lifecycle_hooks_list",
        "description": "Read-only inventory of Running containers with preStop/postStart graceful-shutdown hooks (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_runas_nonroot_explicit_list",
        "description": "Read-only inventory of Running containers lacking effective runAsNonRoot=true (system vs workload) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_storageclass_default_audit",
        "description": "Read-only StorageClass single-default hygiene, provisioner, binding mode & expansion audit (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_engine_queries_concurrency",
        "description": "Read-only Prometheus PromQL engine active queries, max concurrency budget & samples evaluated (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_arp_and_neigh_watch",
        "description": "Read-only bare-metal Linux L2 ARP/neighbor cache entries per network interface (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_env_valuefrom_fieldref_audit",
        "description": "Read-only zero-secret breakdown of Running container env sources (Downward API, CM, Secret, literal) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_allow_priv_escalation_list",
        "description": "Read-only exact inventory of Running containers lacking allowPrivilegeEscalation=false (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_service_external_name_audit",
        "description": "Read-only audit of Services for type=ExternalName SSRF guardrail & Service type distribution (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_engine_query_log_status",
        "description": "Read-only Prometheus PromQL engine query slice evaluations & query-log status (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_disk_reads_writes_completed_watch",
        "description": "Read-only bare-metal block devices 5m Read & Write IOPS top consumers (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_container_imagepull_always_list",
        "description": "Read-only exact inventory of Running containers with imagePullPolicy=Always (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_empty_dir_memory_medium_watch",
        "description": "Read-only inventory of Running pods mounting RAM-backed emptyDir (medium=Memory) & sizeLimit bounds (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_ingress_duplicate_hosts_watch",
        "description": "Read-only Ingress conflict detector scanning for overlapping host+path routing collisions (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_tsdb_blocks_loaded_summary",
        "description": "Read-only Prometheus TSDB on-disk blocks loaded & effective retention span in days (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_cpu_load_vs_cores_watch",
        "description": "Read-only bare-metal Linux 1m/5m/15m load averages normalized by logical CPU cores (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_termination_grace_zero_list",
        "description": "Read-only inventory of Running pods with terminationGracePeriodSeconds < 10s (abrupt SIGKILL risk) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pod_runas_group_explicit_list",
        "description": "Read-only per-namespace audit of explicit non-root runAsGroup (>0) vs GID 0 vs unset (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_pvc_bound_without_storageclass_watch",
        "description": "Read-only detector for PVCs missing an explicit storageClassName (static/legacy PV bindings) (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_prom_tsdb_symbol_table_watch",
        "description": "Read-only Prometheus TSDB symbol-table KiB size & head series created/removed churn ledger (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_live_host_network_icmp_errors_rate_watch",
        "description": "Read-only bare-metal Linux 5m ICMP InErrors, InMsgs & OutMsgs packet rates watchdog (--api-url).",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

LIVE_READONLY_ROUTES = {
    "swirl_live_cluster_summary": "/v1/live/cluster/summary",
    "swirl_live_workloads": "/v1/live/workloads",
    "swirl_live_argocd": "/v1/live/argocd/applications",
    "swirl_live_compliance": "/v1/compliance/live",
    "swirl_live_metering": "/v1/live/metering",
    "swirl_live_db_roles": "/v1/live/db-access/roles",
    "swirl_live_export_readiness": "/v1/live/export/readiness",
    "swirl_live_posture": "/v1/live/telemetry/posture",
    "swirl_live_cronjobs": "/v1/live/cronjobs",
    "swirl_live_routing": "/v1/live/routing",
    "swirl_live_alerts": "/v1/live/alerts",
    "swirl_live_credential_ages": "/v1/live/vault/credential-ages",
    "swirl_live_vulnerabilities": "/v1/live/security/vulnerabilities",
    "swirl_live_hotspots": "/v1/live/workloads/hotspots",
    "swirl_live_pipelines": "/v1/live/gitlab/pipelines",
    "swirl_live_quotas": "/v1/live/quotas",
    "swirl_live_network_policies": "/v1/live/networkpolicies",
    "swirl_live_hardening": "/v1/live/security/hardening",
    "swirl_live_datastores": "/v1/live/datastores",
    "swirl_live_capacity": "/v1/live/capacity",
    "swirl_live_events": "/v1/live/events",
    "swirl_live_iam_oidc": "/v1/live/iam/oidc-status",
    "swirl_live_registry": "/v1/live/gitlab/registry",
    "swirl_live_services": "/v1/live/services",
    "swirl_live_diagnostics": "/v1/live/diagnostics/snapshot",
    "swirl_live_probes": "/v1/live/probes",
    "swirl_live_silences": "/v1/live/alerts/silences",
    "swirl_live_certificates": "/v1/live/certificates",
    "swirl_live_host_maintenance": "/v1/live/host/maintenance",
    "swirl_live_images": "/v1/live/images",
    "swirl_live_trends": "/v1/live/metrics/trends",
    "swirl_live_apps": "/v1/live/apps",
    "swirl_live_rightsizing": "/v1/live/finops/rightsizing",
    "swirl_live_configmaps": "/v1/live/configmaps",
    "swirl_live_triage": "/v1/live/incidents/triage",
    "swirl_live_status": "/v1/live/status",
    "swirl_live_app_matrix": "/v1/live/apps/environments",
    "swirl_live_dr_readiness": "/v1/live/dr/readiness",
    "swirl_live_top": "/v1/live/metrics/top",
    "swirl_live_traffic": "/v1/live/routing/traffic",
    "swirl_live_governance": "/v1/live/governance",
    "swirl_live_prom_targets": "/v1/live/prometheus/targets",
    "swirl_live_host_storage": "/v1/live/host/storage",
    "swirl_live_search": "/v1/live/search",
    "swirl_live_logging": "/v1/live/observability/logging",
    "swirl_live_vault_status": "/v1/live/vault/status",
    "swirl_live_argocd_metrics": "/v1/live/argocd/metrics",
    "swirl_live_runners": "/v1/live/gitlab/runners",
    "swirl_live_controlplane": "/v1/live/cluster/controlplane",
    "swirl_live_restarts": "/v1/live/workloads/restarts",
    "swirl_live_slo": "/v1/live/slo/budgets",
    "swirl_live_network": "/v1/live/network/telemetry",
    "swirl_live_pvcs": "/v1/live/storage/pvcs",
    "swirl_live_executive_report": "/v1/live/executive/report",
    "swirl_live_chargeback": "/v1/live/finops/chargeback",
    "swirl_live_topology": "/v1/live/topology/graph",
    "swirl_live_preflight": "/v1/live/deploy/preflight",
    "swirl_live_iam_sessions": "/v1/live/iam/sessions/summary",
    "swirl_live_audit_pack": "/v1/live/compliance/audit-pack",
    "swirl_live_drain_readiness": "/v1/live/cluster/drain-readiness",
    "swirl_live_configmaps_diff": "/v1/live/configmaps/diff",
    "swirl_live_alert_rules": "/v1/live/alerts/rules",
    "swirl_live_throttling": "/v1/live/workloads/throttling",
    "swirl_live_dora": "/v1/live/dora/metrics",
    "swirl_live_hygiene": "/v1/live/workloads/hygiene",
    "swirl_live_api_metrics": "/v1/live/api/metrics",
    "swirl_live_cronjobs_health": "/v1/live/cronjobs/health",
    "swirl_live_storage_health": "/v1/live/storage/health",
    "swirl_live_netpol_audit": "/v1/live/networkpolicies/audit",
    "swirl_live_postmortem": "/v1/live/incidents/postmortem",
    "swirl_live_services_audit": "/v1/live/services/audit",
    "swirl_live_capacity_forecast": "/v1/live/observability/capacity-forecast",
    "swirl_live_externalsecrets_audit": "/v1/live/vault/externalsecrets/audit",
    "swirl_live_mrs_audit": "/v1/live/gitlab/mrs/audit",
    "swirl_live_scheduling": "/v1/live/workloads/scheduling",
    "swirl_live_sovereignty": "/v1/live/sovereignty/scorecard",
    "swirl_live_registry_hygiene": "/v1/live/gitlab/registry/hygiene",
    "swirl_live_rightsizing_patches": "/v1/live/finops/rightsizing/patches",
    "swirl_live_pod_age": "/v1/live/workloads/age-audit",
    "swirl_live_silences_audit": "/v1/live/alerts/silences/audit",
    "swirl_live_quotas_audit": "/v1/live/quotas/audit",
    "swirl_live_weekly_digest": "/v1/live/slo/weekly-digest",
    "swirl_live_efficiency": "/v1/live/workloads/efficiency",
    "swirl_live_host_info": "/v1/live/host/info",
    "swirl_live_events_summary": "/v1/live/events/summary",
    "swirl_live_capabilities": "/v1/live/capabilities",
    "swirl_live_runbooks": "/v1/live/incidents/runbooks",
    "swirl_live_iam_audit": "/v1/live/iam/security-audit",
    "swirl_live_health_matrix": "/v1/live/health/matrix",
    "swirl_live_stuck_pods": "/v1/live/workloads/stuck-pods",
    "swirl_live_prometheus_cardinality": "/v1/live/prometheus/cardinality",
    "swirl_live_argocd_drift": "/v1/live/argocd/drift",
    "swirl_live_probes_audit": "/v1/live/workloads/probes-audit",
    "swirl_live_alerts_noise": "/v1/live/alerts/noise",
    "swirl_live_backups_audit": "/v1/live/storage/backups/audit",
    "swirl_live_serviceaccounts_audit": "/v1/live/security/serviceaccounts",
    "swirl_live_image_policy": "/v1/live/security/image-policy",
    "swirl_live_routing_audit": "/v1/live/routing/audit",
    "swirl_live_datastores_saturation": "/v1/live/datastores/saturation",
    "swirl_live_rollouts_audit": "/v1/live/workloads/rollouts-audit",
    "swirl_live_security_posture": "/v1/live/security/posture",
    "swirl_live_finops_waste": "/v1/live/finops/waste",
    "swirl_live_limits_audit": "/v1/live/workloads/limits-audit",
    "swirl_live_dr_report": "/v1/live/dr/report",
    "swirl_live_ci_failures": "/v1/live/gitlab/ci/failures",
    "swirl_live_blast_radius": "/v1/live/topology/blast-radius",
    "swirl_live_host_security": "/v1/live/host/security",
    "swirl_live_sre_handover": "/v1/live/sre/handover",
    "swirl_live_pdb_audit": "/v1/live/cluster/pdb-audit",
    "swirl_live_configmaps_audit": "/v1/live/configmaps/audit",
    "swirl_live_audit_summary": "/v1/live/audit/summary",
    "swirl_live_ephemeral_storage": "/v1/live/storage/ephemeral",
    "swirl_live_slow_endpoints": "/v1/live/routing/slow-endpoints",
    "swirl_live_namespaces_summary": "/v1/live/namespaces/summary",
    "swirl_live_gitlab_releases": "/v1/live/gitlab/releases",
    "swirl_live_notifications_health": "/v1/live/notifications/health",
    "swirl_live_boot_times": "/v1/live/workloads/boot-times",
    "swirl_live_rules_perf": "/v1/live/prometheus/rules-perf",
    "swirl_live_tls_audit": "/v1/live/routing/tls-audit",
    "swirl_live_apps_parity": "/v1/live/apps/parity",
    "swirl_live_platform_scorecard": "/v1/live/platform/scorecard",
    "swirl_live_warning_events": "/v1/live/events/warnings",
    "swirl_live_network_drops": "/v1/live/network/drops",
    "swirl_live_storage_iops": "/v1/live/storage/iops",
    "swirl_live_rotation_calendar": "/v1/live/security/rotation-calendar",
    "swirl_live_memory_leaks": "/v1/live/workloads/memory-leaks",
    "swirl_live_workloads_headroom": "/v1/live/workloads/headroom",
    "swirl_live_prom_jobs": "/v1/live/prometheus/jobs",
    "swirl_live_cronjobs_schedule": "/v1/live/cronjobs/schedule",
    "swirl_live_exit_checklist": "/v1/live/exit/checklist",
    "swirl_live_security_privileges": "/v1/live/security/privileges",
    "swirl_live_golden_signals": "/v1/live/observability/golden-signals",
    "swirl_live_cpu_limits": "/v1/live/workloads/cpu-limits",
    "swirl_live_apiserver_health": "/v1/live/cluster/apiserver",
    "swirl_live_tls_compliance": "/v1/live/security/tls-compliance",
    "swirl_live_finops_savings": "/v1/live/finops/savings-summary",
    "swirl_live_crash_rate": "/v1/live/workloads/crash-rate",
    "swirl_live_storage_forecast": "/v1/live/storage/forecast",
    "swirl_live_argocd_velocity": "/v1/live/argocd/velocity",
    "swirl_live_workloads_runtimes": "/v1/live/workloads/runtimes",
    "swirl_live_routing_sli": "/v1/live/routing/sli",
    "swirl_live_readiness_summary": "/v1/live/readiness/summary",
    "swirl_live_storage_recurring_jobs": "/v1/live/storage/recurring-jobs",
    "swirl_live_storage_mounts": "/v1/live/storage/mounts",
    "swirl_live_probes_history": "/v1/live/probes/history",
    "swirl_live_cluster_changes": "/v1/live/workloads/changes",
    "swirl_live_cluster_density": "/v1/live/cluster/density",
    "swirl_live_termination_reasons": "/v1/live/workloads/termination-reasons",
    "swirl_live_routing_orphans": "/v1/live/routing/orphans",
    "swirl_live_host_kernel": "/v1/live/host/kernel",
    "swirl_live_executive_digest": "/v1/live/compliance/executive-digest",
    "swirl_live_vault_es_map": "/v1/live/vault/externalsecrets/map",
    "swirl_live_storage_classes": "/v1/live/storage/classes",
    "swirl_live_gitlab_branches": "/v1/live/gitlab/branches",
    "swirl_live_alerts_routing": "/v1/live/alerts/routing",
    "swirl_live_security_registries": "/v1/live/security/registries",
    "swirl_live_prom_alerts_state": "/v1/live/prometheus/alerts-state",
    "swirl_live_routing_errors": "/v1/live/routing/errors",
    "swirl_live_workloads_unready": "/v1/live/workloads/unready",
    "swirl_live_storage_replicas": "/v1/live/storage/replicas",
    "swirl_live_control_plane_self_check": "/v1/live/control-plane/self-check",
    "swirl_live_iam_realm_policy": "/v1/live/iam/realm-policy",
    "swirl_live_quotas_headroom": "/v1/live/quotas/headroom",
    "swirl_live_security_capabilities": "/v1/live/security/capabilities",
    "swirl_live_backup_footprint": "/v1/live/storage/backups/footprint",
    "swirl_live_prom_targets_health": "/v1/live/prometheus/targets/health",
    "swirl_live_inventory_export": "/v1/live/inventory/export",
    "swirl_live_workloads_sa": "/v1/live/security/workloads-sa",
    "swirl_live_prom_tsdb": "/v1/live/prometheus/tsdb",
    "swirl_live_network_top_talkers": "/v1/live/network/top-talkers",
    "swirl_live_weekly_ops_report": "/v1/live/reports/weekly-ops",
    "swirl_live_events_timeline": "/v1/live/events/timeline",
    "swirl_live_image_ages": "/v1/live/security/image-ages",
    "swirl_live_prom_ingestion": "/v1/live/prometheus/ingestion",
    "swirl_live_service_ports": "/v1/live/routing/service-ports",
    "swirl_live_status_latency": "/v1/live/status/latency",
    "swirl_live_network_dns_audit": "/v1/live/network/dns-audit",
    "swirl_live_configmaps_usage": "/v1/live/configmaps/usage",
    "swirl_live_host_memory_breakdown": "/v1/live/host/memory-breakdown",
    "swirl_live_argocd_governance": "/v1/live/argocd/governance",
    "swirl_live_catalog_capabilities": "/v1/live/catalog/capabilities",
    "swirl_live_pss_labels": "/v1/live/security/pss-labels",
    "swirl_live_alerts_silences_expiry_audit": "/v1/live/alerts/silences-audit",
    "swirl_live_deployment_strategies": "/v1/live/workloads/strategies",
    "swirl_live_cronjob_durations": "/v1/live/cronjobs/durations",
    "swirl_live_slo_summary": "/v1/live/slo/summary",
    "swirl_live_workloads_stability": "/v1/live/workloads/stability",
    "swirl_live_host_filesystems": "/v1/live/host/filesystems",
    "swirl_live_cert_issuers": "/v1/live/certificates/issuers",
    "swirl_live_alerts_coverage": "/v1/live/alerts/coverage",
    "swirl_live_observability_coverage": "/v1/live/observability/coverage",
    "swirl_live_init_containers": "/v1/live/workloads/init-containers",
    "swirl_live_host_nics": "/v1/live/host/nics",
    "swirl_live_argocd_unmanaged": "/v1/live/argocd/unmanaged",
    "swirl_live_vault_mounts": "/v1/live/vault/mounts",
    "swirl_live_workloads_sidecars": "/v1/live/workloads/sidecars",
    "swirl_live_prom_scrape_annotations": "/v1/live/prometheus/scrape-annotations",
    "swirl_live_cluster_overcommit": "/v1/live/cluster/overcommit",
    "swirl_live_shutdown_safety": "/v1/live/workloads/shutdown-safety",
    "swirl_live_gitlab_hygiene": "/v1/live/gitlab/hygiene",
    "swirl_live_platform_certificate": "/v1/live/platform/certificate",
    "swirl_live_nodes_detail": "/v1/live/cluster/nodes/detail",
    "swirl_live_image_tags": "/v1/live/security/image-tags",
    "swirl_live_alerts_delivery": "/v1/live/alerts/delivery",
    "swirl_live_ha_posture": "/v1/live/workloads/ha-posture",
    "swirl_live_emptydir_audit": "/v1/live/storage/emptydir-audit",
    "swirl_live_routing_rate_limits": "/v1/live/routing/rate-limits",
    "swirl_live_env_secret_hygiene": "/v1/live/workloads/env-complexity",
    "swirl_live_prom_churn": "/v1/live/prometheus/churn",
    "swirl_live_host_time_sync": "/v1/live/host/time-sync",
    "swirl_live_executive_pulse": "/v1/live/executive/pulse",
    "swirl_live_container_ports": "/v1/live/routing/container-ports",
    "swirl_live_workload_labels": "/v1/live/workloads/labels-audit",
    "swirl_live_host_cpu_breakdown": "/v1/live/host/cpu-breakdown",
    "swirl_live_burst_ratios": "/v1/live/workloads/burst-ratios",
    "swirl_live_audit_velocity": "/v1/live/audit/velocity",
    "swirl_live_pdb_safety": "/v1/live/workloads/pdb-safety",
    "swirl_live_storage_attachments": "/v1/live/storage/attachments",
    "swirl_live_prom_rule_latency": "/v1/live/prometheus/rule-latency",
    "swirl_live_tls_posture": "/v1/live/routing/tls-posture",
    "swirl_live_restart_velocity": "/v1/live/workloads/restart-velocity",
    "swirl_live_coredns_health": "/v1/live/network/coredns-health",
    "swirl_live_cronjob_collisions": "/v1/live/cronjobs/collisions",
    "swirl_live_readonly_rootfs": "/v1/live/security/readonly-rootfs",
    "swirl_live_host_disk_io": "/v1/live/host/disk-io",
    "swirl_live_startup_probes": "/v1/live/workloads/startup-probes",
    "swirl_live_topology_spread": "/v1/live/workloads/topology-spread",
    "swirl_live_alert_mute_intervals": "/v1/live/alerts/mute-intervals",
    "swirl_live_namespaces_health": "/v1/live/cluster/namespaces-health",
    "swirl_live_host_tcp_states": "/v1/live/host/tcp-states",
    "swirl_live_domains_scorecard": "/v1/live/platform/domains-scorecard",
    "swirl_live_unbounded_containers": "/v1/live/workloads/unbounded",
    "swirl_live_storage_snapshots": "/v1/live/storage/snapshots-audit",
    "swirl_live_ingress_conflicts": "/v1/live/routing/ingress-conflicts",
    "swirl_live_prom_scrape_latency": "/v1/live/prometheus/scrape-latency",
    "swirl_live_host_memory_pressure": "/v1/live/host/memory-pressure",
    "swirl_live_replicaset_debt": "/v1/live/workloads/replicaset-debt",
    "swirl_live_job_hygiene": "/v1/live/workloads/job-hygiene",
    "swirl_live_service_selectors": "/v1/live/routing/service-selectors",
    "swirl_live_alertmanager_health": "/v1/live/alerts/engine-health",
    "swirl_live_host_systemd": "/v1/live/host/systemd-health",
    "swirl_live_priority_audit": "/v1/live/workloads/priority-audit",
    "swirl_live_limitranges_audit": "/v1/live/cluster/limitranges-audit",
    "swirl_live_es_freshness": "/v1/live/vault/es-freshness",
    "swirl_live_oom_radar": "/v1/live/workloads/oom-radar",
    "swirl_live_host_kernel_activity": "/v1/live/host/kernel-activity",
    "swirl_live_image_skew": "/v1/live/workloads/image-skew",
    "swirl_live_pvc_health": "/v1/live/storage/pvc-health",
    "swirl_live_edge_latency": "/v1/live/routing/edge-latency",
    "swirl_live_prom_rules_health": "/v1/live/prometheus/rules-health",
    "swirl_live_host_thermals_fds": "/v1/live/host/thermals-fds",
    "swirl_live_node_share": "/v1/live/workloads/node-share",
    "swirl_live_scheduling_pins": "/v1/live/workloads/scheduling-pins",
    "swirl_live_prom_wal_health": "/v1/live/prometheus/wal-health",
    "swirl_live_netpol_matrix": "/v1/live/network/netpol-matrix",
    "swirl_live_gitlab_ci_queue": "/v1/live/gitlab/ci-queue",
    "swirl_live_host_namespaces": "/v1/live/security/host-namespaces",
    "swirl_live_evictions": "/v1/live/workloads/evictions",
    "swirl_live_traefik_entrypoints": "/v1/live/routing/entrypoints",
    "swirl_live_prom_jobs_up": "/v1/live/prometheus/jobs-up",
    "swirl_live_host_net_stack": "/v1/live/host/net-stack",
    "swirl_live_pull_secrets": "/v1/live/security/pull-secrets",
    "swirl_live_daemonsets_audit": "/v1/live/workloads/daemonsets-audit",
    "swirl_live_statefulsets_audit": "/v1/live/workloads/statefulsets-audit",
    "swirl_live_prom_runtime": "/v1/live/prometheus/runtime-health",
    "swirl_live_host_ro_mounts": "/v1/live/host/ro-mounts",
    "swirl_live_terminating_pods": "/v1/live/workloads/terminating-pods",
    "swirl_live_ingress_ports": "/v1/live/routing/ingress-ports",
    "swirl_live_backup_rpo": "/v1/live/storage/backup-rpo",
    "swirl_live_prom_rule_groups": "/v1/live/prometheus/rule-groups",
    "swirl_live_host_oom_watchdog": "/v1/live/host/oom-watchdog",
    "swirl_live_container_states": "/v1/live/workloads/container-states",
    "swirl_live_argocd_sync_policies": "/v1/live/argocd/sync-policies",
    "swirl_live_service_affinity": "/v1/live/routing/service-affinity",
    "swirl_live_am_resources": "/v1/live/alerts/am-resources",
    "swirl_live_host_cpu_freq": "/v1/live/host/cpu-freq",
    "swirl_live_pull_errors": "/v1/live/workloads/pull-errors",
    "swirl_live_deployments_health": "/v1/live/workloads/deployments-health",
    "swirl_live_backups_inventory": "/v1/live/storage/backups-inventory",
    "swirl_live_prom_query_errors": "/v1/live/prometheus/query-errors",
    "swirl_live_host_clocksource": "/v1/live/host/clocksource",
    "swirl_live_cpu_utilization": "/v1/live/finops/cpu-utilization",
    "swirl_live_pod_net_errors": "/v1/live/network/pod-errors",
    "swirl_live_k3s_overhead": "/v1/live/cluster/k3s-overhead",
    "swirl_live_ns_topology": "/v1/live/network/ns-topology",
    "swirl_live_host_disk_headroom": "/v1/live/host/disk-headroom",
    "swirl_live_mem_utilization": "/v1/live/finops/mem-utilization",
    "swirl_live_volume_snapshots": "/v1/live/storage/volume-snapshots",
    "swirl_live_quotas_saturation": "/v1/live/quotas/saturation",
    "swirl_live_alert_notify_latency": "/v1/live/alerts/notify-latency",
    "swirl_live_platform_manifest": "/v1/live/platform/manifest",
    "swirl_live_uid_audit": "/v1/live/security/uid-audit",
    "swirl_live_probe_timeouts": "/v1/live/workloads/probe-timeouts",
    "swirl_live_storage_engines": "/v1/live/storage/engine-versions",
    "swirl_live_prom_metric_families": "/v1/live/prometheus/metric-families",
    "swirl_live_host_ephemeral_ports": "/v1/live/host/ephemeral-ports",
    "swirl_live_pull_policy_summary": "/v1/live/workloads/pull-policy-summary",
    "swirl_live_wildcard_hosts": "/v1/live/routing/wildcard-hosts",
    "swirl_live_prom_scrape_pools": "/v1/live/prometheus/scrape-pools",
    "swirl_live_host_commit_ratio": "/v1/live/host/commit-ratio",
    "swirl_live_platform_seal": "/v1/live/platform/seal-500",
    "swirl_live_workqueues": "/v1/live/cluster/workqueues",
    "swirl_live_seccomp_audit": "/v1/live/security/seccomp-audit",
    "swirl_live_cronjob_freshness": "/v1/live/cronjobs/freshness",
    "swirl_live_routing_status_mix": "/v1/live/routing/status-mix",
    "swirl_live_host_swap_activity": "/v1/live/host/swap-activity",
    "swirl_live_ephemeral_limits": "/v1/live/storage/ephemeral-limits",
    "swirl_live_automount_sa": "/v1/live/security/automount-sa",
    "swirl_live_rollout_params": "/v1/live/workloads/rollout-params",
    "swirl_live_silences_forecast": "/v1/live/alerts/silences-forecast",
    "swirl_live_host_interrupts": "/v1/live/host/interrupts",
    "swirl_live_lifecycle_hooks": "/v1/live/workloads/lifecycle-hooks",
    "swirl_live_host_aliases": "/v1/live/network/host-aliases",
    "swirl_live_storage_security": "/v1/live/storage/volume-security",
    "swirl_live_cpu_throttling_top": "/v1/live/finops/cpu-throttling-top",
    "swirl_live_host_disk_latency": "/v1/live/host/disk-latency",
    "swirl_live_node_affinity": "/v1/live/workloads/node-affinity",
    "swirl_live_ingress_annotations": "/v1/live/network/ingress-annotations",
    "swirl_live_pvc_resize_readiness": "/v1/live/storage/pvc-resize-readiness",
    "swirl_live_mem_saturation_top": "/v1/live/finops/mem-saturation-top",
    "swirl_live_host_tcp_errors": "/v1/live/host/tcp-errors",
    "swirl_live_env_sources": "/v1/live/workloads/env-sources",
    "swirl_live_endpoints_health": "/v1/live/network/endpoints-health",
    "swirl_live_pvc_utilization": "/v1/live/storage/pvc-utilization",
    "swirl_live_metrics_health": "/v1/live/observability/metrics-health",
    "swirl_live_host_io_bandwidth": "/v1/live/host/io-bandwidth",
    "swirl_live_image_pull_times": "/v1/live/workloads/image-pull-times",
    "swirl_live_pod_capabilities_summary": "/v1/live/security/pod-capabilities-summary",
    "swirl_live_pv_reclaim_audit": "/v1/live/storage/pv-reclaim-audit",
    "swirl_live_scrape_cardinality": "/v1/live/observability/scrape-cardinality",
    "swirl_live_host_tcp_buffers": "/v1/live/host/tcp-buffers",
    "swirl_live_pod_qos_matrix": "/v1/live/workloads/pod-qos-matrix",
    "swirl_live_probe_coverage_matrix": "/v1/live/workloads/probe-coverage-matrix",
    "swirl_live_ingress_tls_secrets": "/v1/live/network/ingress-tls-secrets",
    "swirl_live_cpu_saturation_top": "/v1/live/finops/cpu-saturation-top",
    "swirl_live_host_cpu_load_balance": "/v1/live/host/cpu-load-balance",
    "swirl_live_pod_ages": "/v1/live/workloads/pod-ages",
    "swirl_live_container_images_inventory": "/v1/live/workloads/container-images-inventory",
    "swirl_live_ingress_backends_audit": "/v1/live/network/ingress-backends-audit",
    "swirl_live_namespace_cost_split": "/v1/live/finops/namespace-cost-split",
    "swirl_live_host_kernel_pressure": "/v1/live/host/kernel-pressure",
    "swirl_live_container_resources_gap": "/v1/live/workloads/container-resources-gap",
    "swirl_live_hostpath_volumes": "/v1/live/security/hostpath-volumes",
    "swirl_live_service_ports_matrix": "/v1/live/network/service-ports-matrix",
    "swirl_live_prom_targets_latency": "/v1/live/observability/prom-targets-latency",
    "swirl_live_host_network_errors": "/v1/live/host/network-errors",
    "swirl_live_pod_dns_config": "/v1/live/workloads/pod-dns-config",
    "swirl_live_pod_user_groups": "/v1/live/security/pod-user-groups",
    "swirl_live_pvc_access_modes": "/v1/live/storage/pvc-access-modes",
    "swirl_live_prom_wal_compactions": "/v1/live/observability/prom-wal-compactions",
    "swirl_live_platform_seal_550": "/v1/live/platform/seal-550",
    "swirl_live_pod_restart_history": "/v1/live/workloads/pod-restart-history",
    "swirl_live_pod_volume_types": "/v1/live/workloads/pod-volume-types",
    "swirl_live_pod_readiness_gates": "/v1/live/security/pod-readiness-gates",
    "swirl_live_pod_memory_headroom": "/v1/live/finops/pod-memory-headroom",
    "swirl_live_host_memory_allocator": "/v1/live/host/memory-allocator",
    "swirl_live_container_probes_detail": "/v1/live/workloads/container-probes-detail",
    "swirl_live_pod_sysctls_ipc": "/v1/live/security/pod-sysctls-ipc",
    "swirl_live_ingress_classes": "/v1/live/network/ingress-classes",
    "swirl_live_pod_cpu_headroom": "/v1/live/finops/pod-cpu-headroom",
    "swirl_live_host_context_switches": "/v1/live/host/context-switches",
    "swirl_live_container_args_audit": "/v1/live/workloads/container-args-audit",
    "swirl_live_networkpolicy_coverage_detail": "/v1/live/security/networkpolicy-coverage-detail",
    "swirl_live_longhorn_jobs_health": "/v1/live/storage/longhorn-jobs-health",
    "swirl_live_prom_targets_health_summary": "/v1/live/observability/prom-targets-health-summary",
    "swirl_live_host_disk_space_trends": "/v1/live/host/disk-space-trends",
    "swirl_live_pod_termination_grace": "/v1/live/workloads/pod-termination-grace",
    "swirl_live_deployment_replicas_audit": "/v1/live/workloads/deployment-replicas-audit",
    "swirl_live_pvc_orphan_claims": "/v1/live/storage/pvc-orphan-claims",
    "swirl_live_prom_series_churn": "/v1/live/observability/prom-series-churn",
    "swirl_live_host_uptime_boot_audit": "/v1/live/host/uptime-boot-audit",
    "swirl_live_pod_phase_summary": "/v1/live/workloads/pod-phase-summary",
    "swirl_live_pod_image_digests": "/v1/live/security/pod-image-digests",
    "swirl_live_ingress_hosts_inventory": "/v1/live/network/ingress-hosts-inventory",
    "swirl_live_prom_alert_rules_summary": "/v1/live/observability/prom-alert-rules-summary",
    "swirl_live_host_cpu_steal_iowait": "/v1/live/host/cpu-steal-iowait",
    "swirl_live_pod_annotations_audit": "/v1/live/workloads/pod-annotations-audit",
    "swirl_live_statefulset_storage_audit": "/v1/live/workloads/statefulset-storage-audit",
    "swirl_live_externalsecrets_stores": "/v1/live/security/externalsecrets-stores",
    "swirl_live_namespace_requests_vs_limits": "/v1/live/finops/namespace-requests-vs-limits",
    "swirl_live_host_disk_inodes_detail": "/v1/live/host/disk-inodes-detail",
    "swirl_live_daemonset_tolerations": "/v1/live/workloads/daemonset-tolerations",
    "swirl_live_pod_serviceaccount_usage": "/v1/live/security/pod-serviceaccount-usage",
    "swirl_live_ingress_path_types": "/v1/live/network/ingress-path-types",
    "swirl_live_prom_scrape_targets_by_ns": "/v1/live/observability/prom-scrape-targets-by-ns",
    "swirl_live_host_network_throughput_1h": "/v1/live/host/network-throughput-1h",
    "swirl_live_cronjob_history_limits": "/v1/live/workloads/cronjob-history-limits",
    "swirl_live_pod_apparmor_selinux": "/v1/live/security/pod-apparmor-selinux",
    "swirl_live_storageclass_parameters": "/v1/live/storage/storageclass-parameters",
    "swirl_live_cluster_utilization_summary": "/v1/live/finops/cluster-utilization-summary",
    "swirl_live_platform_seal_400_mcp": "/v1/live/platform/seal-400-mcp",
    "swirl_live_pod_init_containers": "/v1/live/workloads/pod-init-containers",
    "swirl_live_namespace_quotas_limitranges": "/v1/live/security/namespace-quotas-limitranges",
    "swirl_live_service_clusterips": "/v1/live/network/service-clusterips",
    "swirl_live_prom_targets_down_history": "/v1/live/observability/prom-targets-down-history",
    "swirl_live_host_kernel_limits": "/v1/live/host/kernel-limits",
    "swirl_live_pod_ephemeral_containers": "/v1/live/workloads/pod-ephemeral-containers",
    "swirl_live_pod_host_ipc_pid_net": "/v1/live/security/pod-host-ipc-pid-net",
    "swirl_live_longhorn_snapshot_sizes": "/v1/live/storage/longhorn-snapshot-sizes",
    "swirl_live_prom_wal_size": "/v1/live/observability/prom-wal-size",
    "swirl_live_platform_seal_600": "/v1/live/platform/seal-600",
    "swirl_live_pod_node_distribution": "/v1/live/workloads/pod-node-distribution",
    "swirl_live_pod_privileged_escalation": "/v1/live/security/pod-privileged-escalation",
    "swirl_live_networkpolicy_selectors": "/v1/live/network/networkpolicy-selectors",
    "swirl_live_namespace_pod_density": "/v1/live/finops/namespace-pod-density",
    "swirl_live_host_vmstat_paging": "/v1/live/host/vmstat-paging",
    "swirl_live_pod_restart_policies": "/v1/live/workloads/pod-restart-policies",
    "swirl_live_pod_readonly_mounts": "/v1/live/security/pod-readonly-mounts",
    "swirl_live_longhorn_volume_frontends": "/v1/live/storage/longhorn-volume-frontends",
    "swirl_live_prom_alertmanager_status": "/v1/live/observability/prom-alertmanager-status",
    "swirl_live_host_disk_queue_utilization": "/v1/live/host/disk-queue-utilization",
    "swirl_live_pod_automount_tokens": "/v1/live/workloads/pod-automount-tokens",
    "swirl_live_replicaset_active_summary": "/v1/live/workloads/replicaset-active-summary",
    "swirl_live_ingress_tls_versions": "/v1/live/network/ingress-tls-versions",
    "swirl_live_pod_network_io_top": "/v1/live/finops/pod-network-io-top",
    "swirl_live_host_cpu_temperatures_power": "/v1/live/host/cpu-temperatures-power",
    "swirl_live_job_completions_audit": "/v1/live/workloads/job-completions-audit",
    "swirl_live_pod_runas_nonroot": "/v1/live/security/pod-runas-nonroot",
    "swirl_live_ingress_default_backends": "/v1/live/network/ingress-default-backends",
    "swirl_live_prom_http_requests": "/v1/live/observability/prom-http-requests",
    "swirl_live_host_time_ntp_drift": "/v1/live/host/time-ntp-drift",
    "swirl_live_pod_pull_secrets_audit": "/v1/live/workloads/pod-pull-secrets-audit",
    "swirl_live_pod_capabilities_drop_all": "/v1/live/security/pod-capabilities-drop-all",
    "swirl_live_pvc_storageclass_usage": "/v1/live/storage/pvc-storageclass-usage",
    "swirl_live_namespace_limits_efficiency": "/v1/live/finops/namespace-limits-efficiency",
    "swirl_live_host_cpu_frequency_governor": "/v1/live/host/cpu-frequency-governor",
    "swirl_live_platform_seal_loop_500": "/v1/live/platform/seal-loop-500",
    "swirl_live_pod_startup_readiness": "/v1/live/workloads/pod-startup-readiness",
    "swirl_live_pod_seccomp_runtime_default": "/v1/live/security/pod-seccomp-runtime-default",
    "swirl_live_longhorn_replica_locality": "/v1/live/storage/longhorn-replica-locality",
    "swirl_live_prom_tsdb_head_efficiency": "/v1/live/observability/prom-tsdb-head-efficiency",
    "swirl_live_pod_termination_message_audit": "/v1/live/workloads/pod-termination-message-audit",
    "swirl_live_pod_readonly_rootfs_by_ns": "/v1/live/security/pod-readonly-rootfs-by-ns",
    "swirl_live_service_endpoints_balance": "/v1/live/network/service-endpoints-balance",
    "swirl_live_pod_disk_io_top": "/v1/live/finops/pod-disk-io-top",
    "swirl_live_host_memory_fragmentation_numa": "/v1/live/host/memory-fragmentation-numa",
    "swirl_live_pod_resource_requests_efficiency": "/v1/live/workloads/pod-resource-requests-efficiency",
    "swirl_live_pod_host_ports_audit": "/v1/live/security/pod-host-ports-audit",
    "swirl_live_pvc_volume_modes_audit": "/v1/live/storage/pvc-volume-modes-audit",
    "swirl_live_prom_rule_eval_failures": "/v1/live/observability/prom-rule-eval-failures",
    "swirl_live_host_filesystem_readonly_errors": "/v1/live/host/filesystem-readonly-errors",
    "swirl_live_deployment_progress_deadlines": "/v1/live/workloads/deployment-progress-deadlines",
    "swirl_live_pod_privileged_containers_audit": "/v1/live/security/pod-privileged-containers-audit",
    "swirl_live_ingress_backend_ports": "/v1/live/network/ingress-backend-ports",
    "swirl_live_namespace_memory_rss_vs_cache": "/v1/live/finops/namespace-memory-rss-vs-cache",
    "swirl_live_host_network_tcp_retransmits_detail": "/v1/live/host/network-tcp-retransmits-detail",
    "swirl_live_pod_env_var_density": "/v1/live/workloads/pod-env-var-density",
    "swirl_live_pod_proc_mount_and_umask": "/v1/live/security/pod-proc-mount-and-umask",
    "swirl_live_longhorn_backup_freshness_sla": "/v1/live/storage/longhorn-backup-freshness-sla",
    "swirl_live_prom_scrape_sample_limits": "/v1/live/observability/prom-scrape-sample-limits",
    "swirl_live_platform_seal_650": "/v1/live/platform/seal-650",
    "swirl_live_pod_image_registries_breakdown": "/v1/live/workloads/pod-image-registries-breakdown",
    "swirl_live_externalsecrets_refresh_intervals": "/v1/live/security/externalsecrets-refresh-intervals",
    "swirl_live_service_type_distribution": "/v1/live/network/service-type-distribution",
    "swirl_live_namespace_cpu_throttling_share": "/v1/live/finops/namespace-cpu-throttling-share",
    "swirl_live_host_disk_inode_pressure_summary": "/v1/live/host/disk-inode-pressure-summary",
    "swirl_live_cronjob_schedule_catalog": "/v1/live/workloads/cronjob-schedule-catalog",
    "swirl_live_pod_volumes_projected_audit": "/v1/live/security/pod-volumes-projected-audit",
    "swirl_live_pvc_namespace_density": "/v1/live/storage/pvc-namespace-density",
    "swirl_live_prom_targets_relabel_efficiency": "/v1/live/observability/prom-targets-relabel-efficiency",
    "swirl_live_host_cpu_context_switch_rate": "/v1/live/host/cpu-context-switch-rate",
    "swirl_live_pod_security_context_coverage": "/v1/live/workloads/pod-security-context-coverage",
    "swirl_live_ingress_tls_hosts_matrix": "/v1/live/network/ingress-tls-hosts-matrix",
    "swirl_live_longhorn_volume_engine_images": "/v1/live/storage/longhorn-volume-engine-images",
    "swirl_live_namespace_pvc_efficiency": "/v1/live/finops/namespace-pvc-efficiency",
    "swirl_live_host_network_interface_bandwidth": "/v1/live/host/network-interface-bandwidth",
    "swirl_live_pod_qos_eviction_risk": "/v1/live/workloads/pod-qos-eviction-risk",
    "swirl_live_networkpolicy_egress_rules": "/v1/live/security/networkpolicy-egress-rules",
    "swirl_live_pvc_resize_conditions": "/v1/live/storage/pvc-resize-conditions",
    "swirl_live_prom_targets_scrape_intervals": "/v1/live/observability/prom-targets-scrape-intervals",
    "swirl_live_host_kernel_entropy_and_load": "/v1/live/host/kernel-entropy-and-load",
    "swirl_live_pod_restart_velocity_by_ns": "/v1/live/workloads/pod-restart-velocity-by-ns",
    "swirl_live_pod_host_pid_ipc_net_summary": "/v1/live/security/pod-host-pid-ipc-net-summary",
    "swirl_live_ingress_tls_cert_expiry_map": "/v1/live/network/ingress-tls-cert-expiry-map",
    "swirl_live_namespace_memory_limits_slack": "/v1/live/finops/namespace-memory-limits-slack",
    "swirl_live_host_disk_io_latency_summary": "/v1/live/host/disk-io-latency-summary",
    "swirl_live_platform_seal_loop_550": "/v1/live/platform/seal-loop-550",
    "swirl_live_statefulset_pod_readiness": "/v1/live/workloads/statefulset-pod-readiness",
    "swirl_live_pod_image_pull_policy_audit": "/v1/live/security/pod-image-pull-policy-audit",
    "swirl_live_blackbox_tls_versions": "/v1/live/observability/blackbox-tls-versions",
    "swirl_live_host_systemd_and_boot_age": "/v1/live/host/systemd-and-boot-age",
    "swirl_live_daemonset_pod_readiness": "/v1/live/workloads/daemonset-pod-readiness",
    "swirl_live_pod_seccomp_and_apparmor_gap": "/v1/live/security/pod-seccomp-and-apparmor-gap",
    "swirl_live_ingress_rate_limit_coverage": "/v1/live/network/ingress-rate-limit-coverage",
    "swirl_live_blackbox_probe_latency_top": "/v1/live/observability/blackbox-probe-latency-top",
    "swirl_live_host_memory_swap_and_zram": "/v1/live/host/memory-swap-and-zram",
    "swirl_live_pod_startup_probes_audit": "/v1/live/workloads/pod-startup-probes-audit",
    "swirl_live_pod_writable_rootfs_gaps": "/v1/live/security/pod-writable-rootfs-gaps",
    "swirl_live_longhorn_snapshot_count_top": "/v1/live/storage/longhorn-snapshot-count-top",
    "swirl_live_prom_go_goroutines_mem": "/v1/live/observability/prom-go-goroutines-mem",
    "swirl_live_platform_seal_500_mcp": "/v1/live/platform/seal-500-mcp",
    "swirl_live_pod_node_selector_audit": "/v1/live/workloads/pod-node-selector-audit",
    "swirl_live_pod_runas_user_gaps": "/v1/live/security/pod-runas-user-gaps",
    "swirl_live_ingress_tls_secret_refs": "/v1/live/network/ingress-tls-secret-refs",
    "swirl_live_namespace_network_bandwidth_split": "/v1/live/finops/namespace-network-bandwidth-split",
    "swirl_live_host_disk_filesystem_types": "/v1/live/host/disk-filesystem-types",
    "swirl_live_pod_termination_grace_summary": "/v1/live/workloads/pod-termination-grace-summary",
    "swirl_live_pod_capabilities_added_gaps": "/v1/live/security/pod-capabilities-added-gaps",
    "swirl_live_longhorn_volume_access_modes": "/v1/live/storage/longhorn-volume-access-modes",
    "swirl_live_prom_targets_by_job_health": "/v1/live/observability/prom-targets-by-job-health",
    "swirl_live_platform_seal_700": "/v1/live/platform/seal-700",
    "swirl_live_pod_env_secret_refs_audit": "/v1/live/workloads/pod-env-secret-refs-audit",
    "swirl_live_pod_automount_sa_gaps": "/v1/live/security/pod-automount-sa-gaps",
    "swirl_live_ingress_annotations_inventory": "/v1/live/network/ingress-annotations-inventory",
    "swirl_live_pod_cpu_usage_top": "/v1/live/finops/pod-cpu-usage-top",
    "swirl_live_host_disk_throughput_iops_top": "/v1/live/host/disk-throughput-iops-top",
    "swirl_live_pod_init_container_status": "/v1/live/workloads/pod-init-container-status",
    "swirl_live_pod_hostpath_mount_gaps": "/v1/live/security/pod-hostpath-mount-gaps",
    "swirl_live_pvc_pending_or_lost_guard": "/v1/live/storage/pvc-pending-or-lost-guard",
    "swirl_live_pod_memory_usage_top": "/v1/live/finops/pod-memory-usage-top",
    "swirl_live_host_network_socket_states": "/v1/live/host/network-socket-states",
    "swirl_live_pod_configmap_refs_audit": "/v1/live/workloads/pod-configmap-refs-audit",
    "swirl_live_pod_privilege_escalation_gaps": "/v1/live/security/pod-privilege-escalation-gaps",
    "swirl_live_service_headless_inventory": "/v1/live/network/service-headless-inventory",
    "swirl_live_prom_wal_replay_and_head": "/v1/live/observability/prom-wal-replay-and-head",
    "swirl_live_host_cpu_user_sys_iowait_ratio": "/v1/live/host/cpu-user-sys-iowait-ratio",
    "swirl_live_pod_resource_limits_gaps": "/v1/live/workloads/pod-resource-limits-gaps",
    "swirl_live_externalsecrets_sync_errors": "/v1/live/security/externalsecrets-sync-errors",
    "swirl_live_longhorn_volume_replica_count": "/v1/live/storage/longhorn-volume-replica-count",
    "swirl_live_prom_alert_rules_firing_list": "/v1/live/observability/prom-alert-rules-firing-list",
    "swirl_live_host_disk_space_free_gib": "/v1/live/host/disk-space-free-gib",
    "swirl_live_pod_resource_requests_gaps": "/v1/live/workloads/pod-resource-requests-gaps",
    "swirl_live_pod_default_sa_usage": "/v1/live/security/pod-default-sa-usage",
    "swirl_live_ingress_host_paths_count": "/v1/live/network/ingress-host-paths-count",
    "swirl_live_namespace_cpu_usage_share": "/v1/live/finops/namespace-cpu-usage-share",
    "swirl_live_host_memory_active_inactive_split": "/v1/live/host/memory-active-inactive-split",
    "swirl_live_platform_seal_loop_600": "/v1/live/platform/seal-loop-600",
    "swirl_live_pod_ephemeral_storage_limits": "/v1/live/workloads/pod-ephemeral-storage-limits",
    "swirl_live_namespace_pss_enforcement": "/v1/live/security/namespace-pss-enforcement",
    "swirl_live_storageclass_default_audit": "/v1/live/storage/storageclass-default-audit",
    "swirl_live_coredns_rcodes_and_types": "/v1/live/observability/coredns-rcodes-and-types",
    "swirl_live_deployment_update_strategy_audit": "/v1/live/workloads/deployment-update-strategy-audit",
    "swirl_live_pod_uid_gid_summary": "/v1/live/security/pod-uid-gid-summary",
    "swirl_live_service_selector_orphans": "/v1/live/network/service-selector-orphans",
    "swirl_live_traefik_entrypoint_24h_codes": "/v1/live/observability/traefik-entrypoint-24h-codes",
    "swirl_live_host_cpu_softirq_steal_watch": "/v1/live/host/cpu-softirq-steal-watch",
    "swirl_live_platform_seal_550_mcp": "/v1/live/platform/seal-550-mcp",
    "swirl_live_job_ttl_and_completions": "/v1/live/workloads/job-ttl-and-completions",
    "swirl_live_pod_host_aliases_and_dns": "/v1/live/security/pod-host-aliases-and-dns",
    "swirl_live_pvc_orphan_unbound_watch": "/v1/live/storage/pvc-orphan-unbound-watch",
    "swirl_live_prom_cardinality_by_job": "/v1/live/observability/prom-cardinality-by-job",
    "swirl_live_statefulset_update_strategy": "/v1/live/workloads/statefulset-update-strategy",
    "swirl_live_pod_apparmor_annotations_audit": "/v1/live/security/pod-apparmor-annotations-audit",
    "swirl_live_ingress_backend_services_verify": "/v1/live/network/ingress-backend-services-verify",
    "swirl_live_prom_targets_down_watch": "/v1/live/observability/prom-targets-down-watch",
    "swirl_live_host_disk_queue_in_flight_watch": "/v1/live/host/disk-queue-in-flight-watch",
    "swirl_live_platform_seal_750": "/v1/live/platform/seal-750",
    "swirl_live_daemonset_update_strategy": "/v1/live/workloads/daemonset-update-strategy",
    "swirl_live_pod_ipc_pid_net_matrix": "/v1/live/security/pod-ipc-pid-net-matrix",
    "swirl_live_namespace_memory_usage_share": "/v1/live/finops/namespace-memory-usage-share",
    "swirl_live_host_network_interface_errors_watch": "/v1/live/host/network-interface-errors-watch",
    "swirl_live_pod_priority_class_audit": "/v1/live/workloads/pod-priority-class-audit",
    "swirl_live_pod_volume_types_inventory": "/v1/live/security/pod-volume-types-inventory",
    "swirl_live_service_external_traffic_policy": "/v1/live/network/service-external-traffic-policy",
    "swirl_live_prom_series_churn_rate": "/v1/live/observability/prom-series-churn-rate",
    "swirl_live_host_memory_page_cache_and_slab": "/v1/live/host/memory-page-cache-and-slab",
    "swirl_live_pod_dns_config_audit": "/v1/live/workloads/pod-dns-config-audit",
    "swirl_live_pod_share_process_ns_audit": "/v1/live/security/pod-share-process-ns-audit",
    "swirl_live_pvc_capacity_utilization_top": "/v1/live/storage/pvc-capacity-utilization-top",
    "swirl_live_prom_storage_blocks_watch": "/v1/live/observability/prom-storage-blocks-watch",
    "swirl_live_host_cpu_interrupts_and_forks_rate": "/v1/live/host/cpu-interrupts-and-forks-rate",
    "swirl_live_pod_affinity_and_spread_audit": "/v1/live/workloads/pod-affinity-and-spread-audit",
    "swirl_live_serviceaccount_image_pull_secrets": "/v1/live/security/serviceaccount-image-pull-secrets",
    "swirl_live_networkpolicy_default_deny_egress": "/v1/live/network/networkpolicy-default-deny-egress",
    "swirl_live_prom_rule_groups_duration": "/v1/live/observability/prom-rule-groups-duration",
    "swirl_live_host_filesystem_space_pressure_top": "/v1/live/host/filesystem-space-pressure-top",
    "swirl_live_pod_lifecycle_hooks_audit": "/v1/live/workloads/pod-lifecycle-hooks-audit",
    "swirl_live_pod_env_valuefrom_sources": "/v1/live/security/pod-env-valuefrom-sources",
    "swirl_live_ingress_path_types_audit": "/v1/live/network/ingress-path-types-audit",
    "swirl_live_blackbox_http_status_matrix": "/v1/live/observability/blackbox-http-status-matrix",
    "swirl_live_host_network_tcp_established_and_tw": "/v1/live/host/network-tcp-established-and-tw",
    "swirl_live_pod_restart_policy_audit": "/v1/live/workloads/pod-restart-policy-audit",
    "swirl_live_pod_fsgroup_and_supplemental_gids": "/v1/live/security/pod-fsgroup-and-supplemental-gids",
    "swirl_live_pvc_inode_utilization_top": "/v1/live/storage/pvc-inode-utilization-top",
    "swirl_live_prom_http_requests_rate": "/v1/live/observability/prom-http-requests-rate",
    "swirl_live_host_disk_read_write_bytes_rate": "/v1/live/host/disk-read-write-bytes-rate",
    "swirl_live_platform_seal_loop_650": "/v1/live/platform/seal-loop-650",
    "swirl_live_pod_init_container_images": "/v1/live/workloads/pod-init-container-images",
    "swirl_live_pod_capabilities_drop_matrix": "/v1/live/security/pod-capabilities-drop-matrix",
    "swirl_live_service_ports_protocol_audit": "/v1/live/network/service-ports-protocol-audit",
    "swirl_live_prom_scrape_errors_watch": "/v1/live/observability/prom-scrape-errors-watch",
    "swirl_live_pod_termination_grace_distribution": "/v1/live/workloads/pod-termination-grace-distribution",
    "swirl_live_pod_readonly_mounts_audit": "/v1/live/security/pod-readonly-mounts-audit",
    "swirl_live_ingress_tls_hosts_coverage": "/v1/live/network/ingress-tls-hosts-coverage",
    "swirl_live_prom_go_gc_pause_watch": "/v1/live/observability/prom-go-gc-pause-watch",
    "swirl_live_host_cpu_load_per_core_ratio": "/v1/live/host/cpu-load-per-core-ratio",
    "swirl_live_platform_seal_600_mcp": "/v1/live/platform/seal-600-mcp",
    "swirl_live_pod_liveness_readiness_matrix": "/v1/live/workloads/pod-liveness-readiness-matrix",
    "swirl_live_pod_allow_priv_esc_matrix": "/v1/live/security/pod-allow-priv-esc-matrix",
    "swirl_live_pvc_storageclass_distribution": "/v1/live/storage/pvc-storageclass-distribution",
    "swirl_live_prom_process_fds_and_mem": "/v1/live/observability/prom-process-fds-and-mem",
    "swirl_live_pod_resource_ratio_overcommit": "/v1/live/workloads/pod-resource-ratio-overcommit",
    "swirl_live_pod_runas_nonroot_matrix": "/v1/live/security/pod-runas-nonroot-matrix",
    "swirl_live_ingress_tls_secret_refs_audit": "/v1/live/network/ingress-tls-secret-refs-audit",
    "swirl_live_prom_targets_scrape_pool_sizes": "/v1/live/observability/prom-targets-scrape-pool-sizes",
    "swirl_live_host_network_interface_speed_and_mtu": "/v1/live/host/network-interface-speed-and-mtu",
    "swirl_live_platform_seal_800": "/v1/live/platform/seal-800",
    "swirl_live_pod_qos_class_matrix": "/v1/live/workloads/pod-qos-class-matrix",
    "swirl_live_pod_seccomp_profile_matrix": "/v1/live/security/pod-seccomp-profile-matrix",
    "swirl_live_namespace_disk_io_share": "/v1/live/finops/namespace-disk-io-share",
    "swirl_live_host_memory_vmstat_page_faults": "/v1/live/host/memory-vmstat-page-faults",
    "swirl_live_pod_env_from_inventory": "/v1/live/workloads/pod-env-from-inventory",
    "swirl_live_pod_hostpath_paths_breakdown": "/v1/live/security/pod-hostpath-paths-breakdown",
    "swirl_live_service_session_affinity_audit": "/v1/live/network/service-session-affinity-audit",
    "swirl_live_prom_tsdb_retention_watch": "/v1/live/observability/prom-tsdb-retention-watch",
    "swirl_live_host_cpu_per_core_balance": "/v1/live/host/cpu-per-core-balance",
    "swirl_live_deployment_revision_history_audit": "/v1/live/workloads/deployment-revision-history-audit",
    "swirl_live_pod_image_digest_pinned_matrix": "/v1/live/security/pod-image-digest-pinned-matrix",
    "swirl_live_longhorn_volume_size_and_actual": "/v1/live/storage/longhorn-volume-size-and-actual",
    "swirl_live_prom_wal_size_and_samples": "/v1/live/observability/prom-wal-size-and-samples",
    "swirl_live_host_disk_iops_read_write_top": "/v1/live/host/disk-iops-read-write-top",
    "swirl_live_pod_node_affinity_audit": "/v1/live/workloads/pod-node-affinity-audit",
    "swirl_live_pod_readonly_rootfs_matrix": "/v1/live/security/pod-readonly-rootfs-matrix",
    "swirl_live_ingress_class_distribution": "/v1/live/network/ingress-class-distribution",
    "swirl_live_prom_targets_scrape_timeout_headroom": "/v1/live/observability/prom-targets-scrape-timeout-headroom",
    "swirl_live_host_memory_dirty_writeback_watch": "/v1/live/host/memory-dirty-writeback-watch",
    "swirl_live_pod_container_ports_inventory": "/v1/live/workloads/pod-container-ports-inventory",
    "swirl_live_pod_automount_token_matrix": "/v1/live/security/pod-automount-token-matrix",
    "swirl_live_pvc_volume_binding_modes": "/v1/live/storage/pvc-volume-binding-modes",
    "swirl_live_prom_targets_by_namespace": "/v1/live/observability/prom-targets-by-namespace",
    "swirl_live_host_network_tcp_retransmits_rate": "/v1/live/host/network-tcp-retransmits-rate",
    "swirl_live_pod_pull_policy_matrix": "/v1/live/workloads/pod-pull-policy-matrix",
    "swirl_live_pod_host_ports_matrix": "/v1/live/security/pod-host-ports-matrix",
    "swirl_live_service_clusterip_types_matrix": "/v1/live/network/service-clusterip-types-matrix",
    "swirl_live_prom_targets_scrape_samples_top": "/v1/live/observability/prom-targets-scrape-samples-top",
    "swirl_live_host_memory_swap_and_committed_watch": "/v1/live/host/memory-swap-and-committed-watch",
    "swirl_live_platform_seal_loop_700": "/v1/live/platform/seal-loop-700",
    "swirl_live_pod_ephemeral_containers_watch": "/v1/live/workloads/pod-ephemeral-containers-watch",
    "swirl_live_pod_privileged_matrix": "/v1/live/security/pod-privileged-matrix",
    "swirl_live_longhorn_volume_robustness_matrix": "/v1/live/storage/longhorn-volume-robustness-matrix",
    "swirl_live_prom_alertmanager_notifications_rate": "/v1/live/observability/prom-alertmanager-notifications-rate",
    "swirl_live_pod_termination_log_paths": "/v1/live/workloads/pod-termination-log-paths",
    "swirl_live_pod_selinux_and_sysctls_audit": "/v1/live/security/pod-selinux-and-sysctls-audit",
    "swirl_live_endpoints_notready_watch": "/v1/live/network/endpoints-notready-watch",
    "swirl_live_prom_targets_scrape_series_added": "/v1/live/observability/prom-targets-scrape-series-added",
    "swirl_live_host_disk_await_latency_top": "/v1/live/host/disk-await-latency-top",
    "swirl_live_platform_seal_650_mcp": "/v1/live/platform/seal-650-mcp",
    "swirl_live_pod_volume_emptydir_limits": "/v1/live/workloads/pod-volume-emptydir-limits",
    "swirl_live_pod_serviceaccount_usage_matrix": "/v1/live/security/pod-serviceaccount-usage-matrix",
    "swirl_live_ingress_tls_certs_count_by_ns": "/v1/live/network/ingress-tls-certs-count-by-ns",
    "swirl_live_prom_targets_post_relabel_top": "/v1/live/observability/prom-targets-post-relabel-top",
    "swirl_live_pod_startup_probe_matrix": "/v1/live/workloads/pod-startup-probe-matrix",
    "swirl_live_pod_host_pid_ipc_matrix": "/v1/live/security/pod-host-pid-ipc-matrix",
    "swirl_live_pvc_access_modes_matrix": "/v1/live/storage/pvc-access-modes-matrix",
    "swirl_live_prom_targets_scrape_relabel_drops": "/v1/live/observability/prom-targets-scrape-relabel-drops",
    "swirl_live_host_network_interface_rx_tx_mbps": "/v1/live/host/network-interface-rx-tx-mbps",
    "swirl_live_platform_seal_850": "/v1/live/platform/seal-850",
    "swirl_live_pod_termination_grace_period_audit": "/v1/live/workloads/pod-termination-grace-period-audit",
    "swirl_live_pod_host_network_matrix": "/v1/live/security/pod-host-network-matrix",
    "swirl_live_pvc_volume_mode_matrix": "/v1/live/storage/pvc-volume-mode-matrix",
    "swirl_live_host_cpu_context_switches_and_procs": "/v1/live/host/cpu-context-switches-and-procs",
    "swirl_live_pod_dns_policy_matrix": "/v1/live/workloads/pod-dns-policy-matrix",
    "swirl_live_pod_apparmor_profile_matrix": "/v1/live/security/pod-apparmor-profile-matrix",
    "swirl_live_service_port_protocols_matrix": "/v1/live/network/service-port-protocols-matrix",
    "swirl_live_prom_targets_scrape_duration_top": "/v1/live/observability/prom-targets-scrape-duration-top",
    "swirl_live_host_network_socket_states_summary": "/v1/live/host/network-socket-states-summary",
    "swirl_live_pod_tolerations_coverage_matrix": "/v1/live/workloads/pod-tolerations-coverage-matrix",
    "swirl_live_pod_hostpath_readonly_matrix": "/v1/live/security/pod-hostpath-readonly-matrix",
    "swirl_live_pvc_phase_and_age_summary": "/v1/live/storage/pvc-phase-and-age-summary",
    "swirl_live_prom_targets_up_ratio_by_job": "/v1/live/observability/prom-targets-up-ratio-by-job",
    "swirl_live_host_memory_buffers_and_cached_ratio": "/v1/live/host/memory-buffers-and-cached-ratio",
    "swirl_live_pod_image_tag_latest_matrix": "/v1/live/workloads/pod-image-tag-latest-matrix",
    "swirl_live_pod_ipc_uts_userns_matrix": "/v1/live/security/pod-ipc-uts-userns-matrix",
    "swirl_live_service_external_ips_watch": "/v1/live/network/service-external-ips-watch",
    "swirl_live_prom_targets_scrape_pool_targets": "/v1/live/observability/prom-targets-scrape-pool-targets",
    "swirl_live_host_disk_utilization_busy_pct_top": "/v1/live/host/disk-utilization-busy-pct-top",
    "swirl_live_pod_env_vars_count_top": "/v1/live/workloads/pod-env-vars-count-top",
    "swirl_live_pod_capabilities_add_watch": "/v1/live/security/pod-capabilities-add-watch",
    "swirl_live_pvc_storageclass_reclaim_watch": "/v1/live/storage/pvc-storageclass-reclaim-watch",
    "swirl_live_prom_targets_scrape_interval_audit": "/v1/live/observability/prom-targets-scrape-interval-audit",
    "swirl_live_host_cpu_softirq_and_steal_watch": "/v1/live/host/cpu-softirq-and-steal-watch",
    "swirl_live_pod_termination_message_policy_audit": "/v1/live/workloads/pod-termination-message-policy-audit",
    "swirl_live_pod_proc_mount_and_masked_paths": "/v1/live/security/pod-proc-mount-and-masked-paths",
    "swirl_live_ingress_annotations_security_matrix": "/v1/live/network/ingress-annotations-security-matrix",
    "swirl_live_prom_tsdb_head_series_and_chunks": "/v1/live/observability/prom-tsdb-head-series-and-chunks",
    "swirl_live_host_network_interface_errors_and_drops": "/v1/live/host/network-interface-errors-and-drops",
    "swirl_live_platform_seal_loop_750": "/v1/live/platform/seal-loop-750",
    "swirl_live_pod_working_dir_and_args_audit": "/v1/live/workloads/pod-working-dir-and-args-audit",
    "swirl_live_pod_runas_user_zero_watch": "/v1/live/security/pod-runas-user-zero-watch",
    "swirl_live_longhorn_replica_health_ratio": "/v1/live/storage/longhorn-replica-health-ratio",
    "swirl_live_host_filesystem_inode_pressure_top": "/v1/live/host/filesystem-inode-pressure-top",
    "swirl_live_pod_resource_requests_ratio_matrix": "/v1/live/workloads/pod-resource-requests-ratio-matrix",
    "swirl_live_pod_host_aliases_audit": "/v1/live/security/pod-host-aliases-audit",
    "swirl_live_service_headless_vs_clusterip_matrix": "/v1/live/network/service-headless-vs-clusterip-matrix",
    "swirl_live_prom_targets_scrape_timeout_pct": "/v1/live/observability/prom-targets-scrape-timeout-pct",
    "swirl_live_host_memory_anon_and_shmem_watch": "/v1/live/host/memory-anon-and-shmem-watch",
    "swirl_live_platform_seal_700_mcp": "/v1/live/platform/seal-700-mcp",
    "swirl_live_pod_image_registry_domains": "/v1/live/workloads/pod-image-registry-domains",
    "swirl_live_pod_readonly_secret_mounts": "/v1/live/security/pod-readonly-secret-mounts",
    "swirl_live_pvc_capacity_buckets_histogram": "/v1/live/storage/pvc-capacity-buckets-histogram",
    "swirl_live_prom_targets_scrape_errors_rate": "/v1/live/observability/prom-targets-scrape-errors-rate",
    "swirl_live_pod_startup_and_liveness_thresholds": "/v1/live/workloads/pod-startup-and-liveness-thresholds",
    "swirl_live_pod_hostpath_root_exposure": "/v1/live/security/pod-hostpath-root-exposure",
    "swirl_live_ingress_backend_port_types": "/v1/live/network/ingress-backend-port-types",
    "swirl_live_prom_targets_scrape_staleness_watch": "/v1/live/observability/prom-targets-scrape-staleness-watch",
    "swirl_live_host_disk_read_write_throughput_mbs": "/v1/live/host/disk-read-write-throughput-mbs",
    "swirl_live_platform_seal_900": "/v1/live/platform/seal-900",
    "swirl_live_pod_container_count_histogram": "/v1/live/workloads/pod-container-count-histogram",
    "swirl_live_pod_fsgroup_policy_matrix": "/v1/live/security/pod-fsgroup-policy-matrix",
    "swirl_live_pvc_labels_and_annotations_hygiene": "/v1/live/storage/pvc-labels-and-annotations-hygiene",
    "swirl_live_host_cpu_load_average_per_core": "/v1/live/host/cpu-load-average-per-core",
    "swirl_live_deployment_max_surge_unavailable_audit": "/v1/live/workloads/deployment-max-surge-unavailable-audit",
    "swirl_live_pod_runas_group_and_fsgroup_audit": "/v1/live/security/pod-runas-group-and-fsgroup-audit",
    "swirl_live_service_endpoints_balance_ratio": "/v1/live/network/service-endpoints-balance-ratio",
    "swirl_live_prom_targets_scrape_series_per_job": "/v1/live/observability/prom-targets-scrape-series-per-job",
    "swirl_live_host_network_tcp_estab_and_listen_watch": "/v1/live/host/network-tcp-estab-and-listen-watch",
    "swirl_live_statefulset_volume_claim_templates": "/v1/live/workloads/statefulset-volume-claim-templates",
    "swirl_live_pod_projected_volume_sources": "/v1/live/security/pod-projected-volume-sources",
    "swirl_live_ingress_host_tls_san_coverage": "/v1/live/network/ingress-host-tls-san-coverage",
    "swirl_live_prom_targets_scrape_sample_limit_headroom": "/v1/live/observability/prom-targets-scrape-sample-limit-headroom",
    "swirl_live_host_memory_slab_reclaimable_ratio": "/v1/live/host/memory-slab-reclaimable-ratio",
    "swirl_live_daemonset_update_strategy_audit": "/v1/live/workloads/daemonset-update-strategy-audit",
    "swirl_live_pod_volume_types_security_audit": "/v1/live/security/pod-volume-types-security-audit",
    "swirl_live_networkpolicy_pod_selector_coverage": "/v1/live/network/networkpolicy-pod-selector-coverage",
    "swirl_live_prom_targets_by_scrape_job_health": "/v1/live/observability/prom-targets-by-scrape-job-health",
    "swirl_live_host_network_udp_and_icmp_rate": "/v1/live/host/network-udp-and-icmp-rate",
    "swirl_live_cronjob_schedule_and_suspend_audit": "/v1/live/workloads/cronjob-schedule-and-suspend-audit",
    "swirl_live_pod_host_ipc_pid_net_summary": "/v1/live/security/pod-host-ipc-pid-net-summary",
    "swirl_live_pvc_unbound_and_terminating_watch": "/v1/live/storage/pvc-unbound-and-terminating-watch",
    "swirl_live_prom_targets_scrape_body_and_meta": "/v1/live/observability/prom-targets-scrape-body-and-meta",
    "swirl_live_host_cpu_entropy_and_boot_uptime": "/v1/live/host/cpu-entropy-and-boot-uptime",
    "swirl_live_pod_image_pull_secrets_coverage": "/v1/live/workloads/pod-image-pull-secrets-coverage",
    "swirl_live_pod_readonly_configmap_mounts": "/v1/live/security/pod-readonly-configmap-mounts",
    "swirl_live_service_internal_traffic_policy": "/v1/live/network/service-internal-traffic-policy",
    "swirl_live_prom_rule_eval_failures_watch": "/v1/live/observability/prom-rule-eval-failures-watch",
    "swirl_live_host_memory_hugepages_and_vmalloc_watch": "/v1/live/host/memory-hugepages-and-vmalloc-watch",
    "swirl_live_platform_seal_loop_800": "/v1/live/platform/seal-loop-800",
    "swirl_live_pod_restart_count_top": "/v1/live/workloads/pod-restart-count-top",
    "swirl_live_pod_host_pid_ipc_net_exemptions": "/v1/live/security/pod-host-pid-ipc-net-exemptions",
    "swirl_live_longhorn_volume_actual_vs_provisioned": "/v1/live/storage/longhorn-volume-actual-vs-provisioned",
    "swirl_live_host_disk_queue_depth_and_merged_io": "/v1/live/host/disk-queue-depth-and-merged-io",
    "swirl_live_pod_priority_and_preemption_audit": "/v1/live/workloads/pod-priority-and-preemption-audit",
    "swirl_live_pod_sysctls_allowlist_audit": "/v1/live/security/pod-sysctls-allowlist-audit",
    "swirl_live_ingress_default_backend_watch": "/v1/live/network/ingress-default-backend-watch",
    "swirl_live_prom_targets_scrape_up_by_namespace": "/v1/live/observability/prom-targets-scrape-up-by-namespace",
    "swirl_live_host_network_softnet_processed_and_squeezed": "/v1/live/host/network-softnet-processed-and-squeezed",
    "swirl_live_platform_seal_750_mcp": "/v1/live/platform/seal-750-mcp",
    "swirl_live_pod_termination_grace_over_60s_list": "/v1/live/workloads/pod-termination-grace-over-60s-list",
    "swirl_live_pod_seccomp_unconfined_list": "/v1/live/security/pod-seccomp-unconfined-list",
    "swirl_live_pvc_storage_capacity_top": "/v1/live/storage/pvc-storage-capacity-top",
    "swirl_live_prom_targets_scrape_up_by_job_down_list": "/v1/live/observability/prom-targets-scrape-up-by-job-down-list",
    "swirl_live_pod_oomkilled_history_watch": "/v1/live/workloads/pod-oomkilled-history-watch",
    "swirl_live_pod_nonroot_effective_matrix": "/v1/live/security/pod-nonroot-effective-matrix",
    "swirl_live_service_session_affinity_timeout_audit": "/v1/live/network/service-session-affinity-timeout-audit",
    "swirl_live_prom_tsdb_wal_corruptions_and_truncations": "/v1/live/observability/prom-tsdb-wal-corruptions-and-truncations",
    "swirl_live_host_cpu_irq_and_steal_top_cores": "/v1/live/host/cpu-irq-and-steal-top-cores",
    "swirl_live_platform_seal_950": "/v1/live/platform/seal-950",
    "swirl_live_pod_termination_log_fallback_list": "/v1/live/workloads/pod-termination-log-fallback-list",
    "swirl_live_pod_seccomp_explicit_audit": "/v1/live/security/pod-seccomp-explicit-audit",
    "swirl_live_pvc_bound_volume_modes_summary": "/v1/live/storage/pvc-bound-volume-modes-summary",
    "swirl_live_host_network_conntrack_ratio_watch": "/v1/live/host/network-conntrack-ratio-watch",
    "swirl_live_pod_evicted_and_failed_watch": "/v1/live/workloads/pod-evicted-and-failed-watch",
    "swirl_live_pod_image_pull_backoff_watch": "/v1/live/workloads/pod-image-pull-backoff-watch",
    "swirl_live_networkpolicy_namespace_gaps_list": "/v1/live/network/networkpolicy-namespace-gaps-list",
    "swirl_live_prom_alertmanager_silences_summary": "/v1/live/observability/prom-alertmanager-silences-summary",
    "swirl_live_host_cpu_thermal_and_throttle_watch": "/v1/live/host/cpu-thermal-and-throttle-watch",
    "swirl_live_deployment_paused_rollouts_watch": "/v1/live/workloads/deployment-paused-rollouts-watch",
    "swirl_live_pod_capabilities_drop_all_audit": "/v1/live/security/pod-capabilities-drop-all-audit",
    "swirl_live_service_loadbalancer_ingress_watch": "/v1/live/network/service-loadbalancer-ingress-watch",
    "swirl_live_prom_tsdb_compactions_summary": "/v1/live/observability/prom-tsdb-compactions-summary",
    "swirl_live_host_memory_page_faults_rate_watch": "/v1/live/host/memory-page-faults-rate-watch",
    "swirl_live_statefulset_ordered_vs_parallel_audit": "/v1/live/workloads/statefulset-ordered-vs-parallel-audit",
    "swirl_live_pod_automount_token_explicit_audit": "/v1/live/security/pod-automount-token-explicit-audit",
    "swirl_live_ingress_tls_secret_presence_audit": "/v1/live/network/ingress-tls-secret-presence-audit",
    "swirl_live_prom_rule_group_missed_iterations": "/v1/live/observability/prom-rule-group-missed-iterations",
    "swirl_live_host_memory_kernel_pagetables_overhead": "/v1/live/host/memory-kernel-pagetables-overhead",
    "swirl_live_cronjob_concurrency_policy_audit": "/v1/live/workloads/cronjob-concurrency-policy-audit",
    "swirl_live_pod_readiness_probe_coverage_audit": "/v1/live/workloads/pod-readiness-probe-coverage-audit",
    "swirl_live_pvc_access_modes_breakdown_audit": "/v1/live/storage/pvc-access-modes-breakdown-audit",
    "swirl_live_prom_http_requests_handler_summary": "/v1/live/observability/prom-http-requests-handler-summary",
    "swirl_live_host_network_physical_nic_throughput": "/v1/live/host/network-physical-nic-throughput",
    "swirl_live_pod_liveness_probe_coverage_audit": "/v1/live/workloads/pod-liveness-probe-coverage-audit",
    "swirl_live_pod_privileged_containers_watch": "/v1/live/security/pod-privileged-containers-watch",
    "swirl_live_service_endpoint_port_mismatch_watch": "/v1/live/network/service-endpoint-port-mismatch-watch",
    "swirl_live_prom_tsdb_head_series_growth_watch": "/v1/live/observability/prom-tsdb-head-series-growth-watch",
    "swirl_live_host_cpu_context_switch_rate_watch": "/v1/live/host/cpu-context-switch-rate-watch",
    "swirl_live_platform_seal_loop_850": "/v1/live/platform/seal-loop-850",
    "swirl_live_daemonset_tolerations_coverage_audit": "/v1/live/workloads/daemonset-tolerations-coverage-audit",
    "swirl_live_pod_hostpath_mount_paths_audit": "/v1/live/security/pod-hostpath-mount-paths-audit",
    "swirl_live_pvc_pending_claims_age_watch": "/v1/live/storage/pvc-pending-claims-age-watch",
    "swirl_live_host_network_tcp_tw_and_orphan_watch": "/v1/live/host/network-tcp-tw-and-orphan-watch",
    "swirl_live_pod_startup_probe_coverage_audit": "/v1/live/workloads/pod-startup-probe-coverage-audit",
    "swirl_live_pod_readonly_rootfs_explicit_audit": "/v1/live/security/pod-readonly-rootfs-explicit-audit",
    "swirl_live_service_clusterip_none_audit": "/v1/live/network/service-clusterip-none-audit",
    "swirl_live_prom_alertmanager_notifications_total": "/v1/live/observability/prom-alertmanager-notifications-total",
    "swirl_live_host_disk_io_time_weighted_watch": "/v1/live/host/disk-io-time-weighted-watch",
    "swirl_live_platform_seal_800_mcp": "/v1/live/platform/seal-800-mcp",
    "swirl_live_pod_container_envfrom_sources_audit": "/v1/live/workloads/pod-container-envfrom-sources-audit",
    "swirl_live_pod_hostnetwork_exemptions_list": "/v1/live/security/pod-hostnetwork-exemptions-list",
    "swirl_live_pvc_reclaim_policy_distribution": "/v1/live/storage/pvc-reclaim-policy-distribution",
    "swirl_live_host_cpu_iowait_ratio_watch": "/v1/live/host/cpu-iowait-ratio-watch",
    "swirl_live_deployment_min_ready_seconds_audit": "/v1/live/workloads/deployment-min-ready-seconds-audit",
    "swirl_live_pod_supplemental_groups_audit": "/v1/live/security/pod-supplemental-groups-audit",
    "swirl_live_ingress_path_type_distribution": "/v1/live/network/ingress-path-type-distribution",
    "swirl_live_prom_scrape_duration_p95_watch": "/v1/live/observability/prom-scrape-duration-p95-watch",
    "swirl_live_host_memory_available_ratio_watch": "/v1/live/host/memory-available-ratio-watch",
    "swirl_live_platform_seal_1000": "/v1/live/platform/seal-1000",
    "swirl_live_pod_qos_class_breakdown_audit": "/v1/live/workloads/pod-qos-class-breakdown-audit",
    "swirl_live_pod_init_container_images_audit": "/v1/live/workloads/pod-init-container-images-audit",
    "swirl_live_pvc_mounted_vs_unmounted_audit": "/v1/live/storage/pvc-mounted-vs-unmounted-audit",
    "swirl_live_prom_tsdb_head_chunks_ratio": "/v1/live/observability/prom-tsdb-head-chunks-ratio",
    "swirl_live_pod_volume_subpath_usage_audit": "/v1/live/workloads/pod-volume-subpath-usage-audit",
    "swirl_live_pod_image_digest_vs_tag_audit": "/v1/live/security/pod-image-digest-vs-tag-audit",
    "swirl_live_networkpolicy_egress_rules_audit": "/v1/live/network/networkpolicy-egress-rules-audit",
    "swirl_live_prom_sd_discovered_targets_by_config": "/v1/live/observability/prom-sd-discovered-targets-by-config",
    "swirl_live_host_filefd_headroom_watch": "/v1/live/host/filefd-headroom-watch",
    "swirl_live_pod_container_lifecycle_hooks_list": "/v1/live/workloads/pod-container-lifecycle-hooks-list",
    "swirl_live_pod_runas_nonroot_explicit_list": "/v1/live/security/pod-runas-nonroot-explicit-list",
    "swirl_live_pvc_storageclass_default_audit": "/v1/live/storage/pvc-storageclass-default-audit",
    "swirl_live_prom_engine_queries_concurrency": "/v1/live/observability/prom-engine-queries-concurrency",
    "swirl_live_host_network_arp_and_neigh_watch": "/v1/live/host/network-arp-and-neigh-watch",
    "swirl_live_pod_env_valuefrom_fieldref_audit": "/v1/live/workloads/pod-env-valuefrom-fieldref-audit",
    "swirl_live_pod_allow_priv_escalation_list": "/v1/live/security/pod-allow-priv-escalation-list",
    "swirl_live_service_external_name_audit": "/v1/live/network/service-external-name-audit",
    "swirl_live_prom_engine_query_log_status": "/v1/live/observability/prom-engine-query-log-status",
    "swirl_live_host_disk_reads_writes_completed_watch": "/v1/live/host/disk-reads-writes-completed-watch",
    "swirl_live_pod_container_imagepull_always_list": "/v1/live/workloads/pod-container-imagepull-always-list",
    "swirl_live_pod_empty_dir_memory_medium_watch": "/v1/live/security/pod-empty-dir-memory-medium-watch",
    "swirl_live_ingress_duplicate_hosts_watch": "/v1/live/network/ingress-duplicate-hosts-watch",
    "swirl_live_prom_tsdb_blocks_loaded_summary": "/v1/live/observability/prom-tsdb-blocks-loaded-summary",
    "swirl_live_host_cpu_load_vs_cores_watch": "/v1/live/host/cpu-load-vs-cores-watch",
    "swirl_live_pod_termination_grace_zero_list": "/v1/live/workloads/pod-termination-grace-zero-list",
    "swirl_live_pod_runas_group_explicit_list": "/v1/live/security/pod-runas-group-explicit-list",
    "swirl_live_pvc_bound_without_storageclass_watch": "/v1/live/storage/pvc-bound-without-storageclass-watch",
    "swirl_live_prom_tsdb_symbol_table_watch": "/v1/live/observability/prom-tsdb-symbol-table-watch",
    "swirl_live_host_network_icmp_errors_rate_watch": "/v1/live/host/network-icmp-errors-rate-watch",
}


def _strict_int(value, default, label):
    if value is None:
        return default
    if isinstance(value, bool):
        raise ValueError(f"{label} must be an integer, not boolean")
    return int(value)


def _live_api_get(api_url, path, *, token="", query=None):
    if not api_url:
        raise cp.ControlPlaneError("Live MCP tools require --api-url (or SWIRL_CLOUD_API_URL)")
    clean_base = str(api_url).strip().rstrip("/")
    parsed = urlparse(clean_base)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise cp.ControlPlaneError("Live MCP --api-url must use http:// or https:// with a host")
    url = clean_base + path
    if query:
        qs = urlencode({k: v for k, v in query.items() if v is not None and str(v).strip()})
        if qs:
            url = f"{url}?{qs}"
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(url, method="GET", headers=headers)
    try:
        with urlopen(req, timeout=20) as resp:
            return json.loads(resp.read(16 * 1024 * 1024).decode("utf-8"))
    except HTTPError as err:
        with err:
            raw = err.read(65536).decode("utf-8", errors="replace")
            try:
                detail = json.loads(raw).get("error", raw)
            except json.JSONDecodeError:
                detail = raw
            raise cp.ControlPlaneError(f"Live API HTTP {err.code}: {detail}") from None
    except URLError as err:
        raise cp.ControlPlaneError(f"Live API connection error: {err.reason}") from None


class McpServer:
    def __init__(self, plane, principal, *, api_url=None, api_token=""):
        self.plane = plane
        self.principal = principal
        self.api_url = (api_url or "").strip() or None
        self.api_token = (api_token or "").strip()

    def _call_tool(self, name, arguments):
        if arguments is None:
            args = {}
        elif isinstance(arguments, dict):
            args = arguments
        else:
            raise ValueError("Tool arguments must be a JSON object")
        org = self.principal["org_id"]
        proj = self.principal["project_id"]
        actor = self.principal["actor"]
        role = self.principal["role"]
        allowed_actions = self.principal.get("allowed_actions")
        tag_scope = self.principal.get("tag_scope")

        if name == "swirl_live_route_trace":
            if self.plane is not None:
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            ns = str(args.get("namespace") or "").strip()
            if not ns:
                raise ValueError("namespace is required")
            return _live_api_get(
                self.api_url,
                "/v1/live/routing/trace",
                token=self.api_token,
                query={"namespace": ns, "host": str(args.get("host") or ""), "service": str(args.get("service") or "")},
            )
        if name == "swirl_live_app_timeline":
            if self.plane is not None:
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            from urllib.parse import quote as _quote
            app = str(args.get("application") or "").strip()
            if not app:
                raise ValueError("application is required")
            return _live_api_get(self.api_url, f"/v1/live/apps/{_quote(app, safe='')}/timeline", token=self.api_token)
        if name == "swirl_live_promql":
            if self.plane is not None:
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            q_expr = str(args.get("query") or "").strip()
            if not q_expr:
                raise ValueError("query is required")
            return _live_api_get(
                self.api_url,
                "/v1/live/prometheus/query",
                token=self.api_token,
                query={"query": q_expr, "mode": str(args.get("mode") or "instant"), "window": str(args.get("window") or "6h")},
            )
        if name == "swirl_live_workload_inspect":
            if self.plane is not None:
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            from urllib.parse import quote as _quote
            ns = str(args.get("namespace") or "").strip()
            kd = str(args.get("kind") or "").strip().lower()
            nm = str(args.get("name") or "").strip()
            if not ns or not kd or not nm:
                raise ValueError("namespace, kind, and name are required")
            return _live_api_get(self.api_url, f"/v1/live/workloads/{_quote(ns, safe='')}/{_quote(kd, safe='')}/{_quote(nm, safe='')}", token=self.api_token)
        if name == "swirl_live_deployment_env_keys":
            if self.plane is not None:
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            from urllib.parse import quote as _quote
            ns = str(args.get("namespace") or "").strip()
            dep = str(args.get("deployment") or "").strip()
            if not ns or not dep:
                raise ValueError("namespace and deployment are required")
            return _live_api_get(
                self.api_url,
                f"/v1/live/workloads/{_quote(ns, safe='')}/{_quote(dep, safe='')}/env-keys",
                token=self.api_token,
                query={"compareNamespace": str(args.get("compareNamespace") or "").strip() or None},
            )
        if name == "swirl_live_argocd_details":
            if self.plane is not None:
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            app = str(args.get("application") or "").strip()
            if not app:
                raise ValueError("application is required")
            from urllib.parse import quote as _quote
            return _live_api_get(self.api_url, f"/v1/live/argocd/applications/{_quote(app, safe='')}/details", token=self.api_token)
        if name == "swirl_live_job_trace":
            if self.plane is not None:
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            pid = _strict_int(args.get("project_id"), 0, "project_id")
            jid = _strict_int(args.get("job_id"), 0, "job_id")
            if pid <= 0 or jid <= 0:
                raise ValueError("project_id and job_id must be positive integers")
            return _live_api_get(self.api_url, f"/v1/live/gitlab/projects/{pid}/jobs/{jid}/trace", token=self.api_token)
        if name == "swirl_live_registry_tags":
            if self.plane is not None:
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            pid = _strict_int(args.get("project_id"), 0, "project_id")
            rid = _strict_int(args.get("repository_id"), 0, "repository_id")
            if pid <= 0 or rid <= 0:
                raise ValueError("project_id and repository_id must be positive integers")
            return _live_api_get(self.api_url, f"/v1/live/gitlab/registry/{pid}/{rid}/tags", token=self.api_token)
        if name == "swirl_live_pipeline_jobs":
            if self.plane is not None:
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            pid = _strict_int(args.get("project_id"), 0, "project_id")
            plid = _strict_int(args.get("pipeline_id"), 0, "pipeline_id")
            if pid <= 0 or plid <= 0:
                raise ValueError("project_id and pipeline_id must be positive integers")
            return _live_api_get(self.api_url, f"/v1/live/gitlab/pipelines/{pid}/{plid}/jobs", token=self.api_token)
        if name == "swirl_live_pod_detail":
            if self.plane is not None:
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            from urllib.parse import quote as _quote  # noqa: PLC0415
            ns_q = _quote(str(args.get("namespace") or ""), safe="")
            pod_q = _quote(str(args.get("pod") or ""), safe="")
            if not ns_q or not pod_q:
                raise ValueError("namespace and pod are required")
            return _live_api_get(self.api_url, f"/v1/live/pods/{ns_q}/{pod_q}/detail", token=self.api_token)
        if name == "swirl_live_deployment_errors":
            if self.plane is not None:
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            from urllib.parse import quote as _quote  # noqa: PLC0415
            ns_q = _quote(str(args.get("namespace") or ""), safe="")
            dep_q = _quote(str(args.get("deployment") or ""), safe="")
            if not ns_q or not dep_q:
                raise ValueError("namespace and deployment are required")
            q_map = {"tail": _strict_int(args.get("tail"), 250, "tail")}
            raw_prev = args.get("previous")
            if raw_prev is not None:
                if not isinstance(raw_prev, bool):
                    raise ValueError("previous must be a boolean")
                if raw_prev:
                    q_map["previous"] = "true"
            return _live_api_get(self.api_url, f"/v1/live/workloads/{ns_q}/{dep_q}/errors", token=self.api_token, query=q_map)
        if name == "swirl_live_deployment_history":
            if self.plane is not None:
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            from urllib.parse import quote as _quote  # noqa: PLC0415
            ns_q = _quote(str(args.get("namespace") or ""), safe="")
            dep_q = _quote(str(args.get("deployment") or ""), safe="")
            if not ns_q or not dep_q:
                raise ValueError("namespace and deployment are required")
            return _live_api_get(self.api_url, f"/v1/live/workloads/{ns_q}/{dep_q}/history", token=self.api_token)
        if name in LIVE_READONLY_ROUTES:
            if self.plane is not None:
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            query = None
            if name in ("swirl_live_workloads", "swirl_live_cronjobs", "swirl_live_network_policies", "swirl_live_hardening", "swirl_live_services", "swirl_live_hygiene", "swirl_live_externalsecrets_audit", "swirl_live_scheduling", "swirl_live_pod_age"):
                query = {"namespace": args.get("namespace")}
            elif name == "swirl_live_events":
                query = {"namespace": args.get("namespace"), "type": args.get("type")}
            elif name == "swirl_live_postmortem":
                query = {"hours": args.get("hours")}
            return _live_api_get(self.api_url, LIVE_READONLY_ROUTES[name], token=self.api_token, query=query)
        if self.plane is None:
            raise cp.ControlPlaneError(f"Tool {name!r} requires local --db mode (only swirl_live_* tools run without --db)")
        if name == "swirl_list_sizes":
            return cloud_rate_card.effective_sizes(self.plane.conn, self.plane.catalog_path, args.get("category"))
        if name == "swirl_get_rate_card":
            return cloud_rate_card.snapshot(self.plane.conn, self.plane.catalog_path)
        if name == "swirl_driver_capabilities":
            caps_fn = getattr(self.plane.driver, "capabilities", None)
            return {
                "driver": "kubectl" if type(self.plane.driver).__name__ == "KubectlCozystackDriver" else "memory",
                "kinds": caps_fn() if callable(caps_fn) else {},
            }
        if name == "swirl_drift_status":
            self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            snap = self.plane.last_drift_status()
            if snap is None:
                self.plane.reconcile_drift(actor="system:mcp-drift", role="owner")
                snap = self.plane.last_drift_status()
            out_snap = dict(snap or {})
            if role not in ("admin", "owner") and org != "*" and proj != "*":
                own_ids = {
                    row["id"] for row in self.plane.conn.execute(
                        "SELECT id FROM resources WHERE org_id=? AND project_id=? AND deleted_at IS NULL",
                        (org, proj),
                    ).fetchall()
                }
                scoped_missing = [rid for rid in out_snap.get("missing_in_driver", []) if rid in own_ids]
                out_snap["missing_in_driver"] = scoped_missing
                out_snap["orphaned_in_driver"] = []
                out_snap["in_sync"] = len(scoped_missing) == 0
                out_snap["scoped_to_project"] = f"{org}/{proj}"
            return {
                "driver": "kubectl" if type(self.plane.driver).__name__ == "KubectlCozystackDriver" else "memory",
                **out_snap,
            }
        if name == "swirl_render_golden_image_manifests":
            return cloud_images.render_golden_image_manifests(
                arch=str(args.get("arch") or "x86_64"),
                namespace=str(args.get("namespace") or "swirl-vm-images"),
                storage_class=str(args.get("storage_class") or "longhorn"),
            )
        if name == "swirl_list_resources":
            return self.plane.list_resources(org, proj, kind=args.get("kind"), actor=actor, role=role, allowed_actions=allowed_actions)
        if name == "swirl_get_quota":
            self.plane._enforce(actor, role, "quota.read", org, proj, allowed_actions=allowed_actions)
            return self.plane.get_quota(org, proj)
        if name == "swirl_get_metering":
            return self.plane.metering_report(org, proj, actor=actor, role=role, allowed_actions=allowed_actions)
        if name == "swirl_list_events":
            return self.plane.list_audit_events(org, proj, limit=_strict_int(args.get("limit"), 50, "limit"), actor=actor, role=role, allowed_actions=allowed_actions)
        if name == "swirl_render_manifests":
            res = self.plane.get_resource(args["resource_id"], actor=actor, role=role, allowed_actions=allowed_actions)
            if res["org_id"] != org or res["project_id"] != proj:
                raise cp.AuthorizationError("Resource belongs to another project")
            return self.plane.render_resource_manifests(args["resource_id"])
        if name == "swirl_list_hosts":
            return self.plane.list_hosts(region=args.get("region"), actor=actor, role=role, allowed_actions=allowed_actions)
        if name == "swirl_create_sandbox_resource":
            env_tag = str(args.get("env") or "sandbox").strip().lower()
            resource, job = self.plane.create_resource(
                org_id=org,
                project_id=proj,
                kind=args["kind"],
                name=args["name"],
                size=args.get("size", "standard"),
                region=args.get("region", "eu-west-1"),
                spec=args.get("spec"),
                tags={"env": env_tag, "managed_by": "mcp"},
                idempotency_key=args.get("idempotency_key"),
                actor=actor,
                role=role,
                tag_scope=tag_scope,
                allowed_actions=allowed_actions,
            )
            return {"resource": resource, "operation": job}
        if name == "swirl_plan_deployment_waves":
            self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            raw_fail = args.get("failing_services")
            if raw_fail is not None and (isinstance(raw_fail, (str, bytes)) or not isinstance(raw_fail, (list, tuple, set))):
                raise ValueError("failing_services must be a list of service names, not a string")
            plan = app_deployment_order.plan_deployment_waves(args.get("services") or [])
            sim = app_deployment_order.simulate_staged_deploy(plan, failing_services=set(raw_fail or []))
            return {"plan": plan, "simulation": sim}
        if name == "swirl_list_deployments":
            self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            return {"items": console_governance.list_deployments(self.plane, org_id=org, project_id=proj, actor=actor, role=role)}
        if name == "swirl_manage_ephemeral_preview":
            act = str(args.get("action") or "list").lower()
            if act == "list":
                self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
                return {"items": console_governance.list_ephemeral_previews(self.plane, org_id=org, project_id=proj, actor=actor, role=role)}
            if act == "create":
                self.plane._enforce(actor, role, "resource.create", org, proj, allowed_actions=allowed_actions)
                prv = console_governance.create_ephemeral_preview(
                    self.plane, org_id=org, project_id=proj,
                    app_name=str(args.get("app_name") or ""),
                    mr_number=_strict_int(args.get("mr_number"), 0, "mr_number"),
                    branch=str(args.get("branch") or ""),
                    ttl_hours=_strict_int(args.get("ttl_hours"), 48, "ttl_hours"),
                    actor=actor, role=role, allowed_actions=allowed_actions,
                )
                return {"preview": prv}
            raise ValueError(f"Unsupported preview action {act!r}")
        if name == "swirl_list_compliance_controls":
            self.plane._enforce(actor, role, "resource.list", org, proj, allowed_actions=allowed_actions)
            import yaml as _yaml  # noqa: PLC0415
            raw = _yaml.safe_load((ROOT / "k8s/files/compliance-controls.yaml").read_text(encoding="utf-8")) or {}
            fw_filter = str(args.get("framework") or "").strip().lower()
            ctrls = []
            for c in raw.get("controls") or []:
                fws = c.get("frameworks") or {}
                if fw_filter and fw_filter not in fws:
                    continue
                ctrls.append({"id": c["id"], "title": c.get("title", ""), "frameworks": fws, "checks": len(c.get("checks") or [])})
            return {"frameworks": raw.get("frameworks") or {}, "controls": ctrls, "count": len(ctrls)}
        raise cp.ControlPlaneError(f"Unknown MCP tool {name!r}")

    def handle(self, request):
        req_id = request.get("id")
        method = request.get("method")
        raw_params = request.get("params")
        if raw_params is None:
            params = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected JSON object"},
            }
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "serverInfo": {"name": "swirl-cloud-mcp", "version": "1.0.0"},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            tool_name = params.get("name")
            try:
                payload = self._call_tool(tool_name, params.get("arguments"))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
                        "isError": False,
                    },
                }
            except (cp.ControlPlaneError, cloud_placement.CapacityError, cloud_sizes.SizeCatalogueError, KeyError, TypeError, ValueError) as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)}, sort_keys=True)}],
                        "isError": True,
                    },
                }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", help="Durable control-plane SQLite database path (optional when --api-url is set for live read-only mode)")
    parser.add_argument("--api-url", default=os.environ.get("SWIRL_CLOUD_API_URL"), help="Live Swirl Cloud HTTP API base URL for swirl_live_* read-only tools")
    parser.add_argument("--org", help="Organization (only used when SWIRL_CLOUD_API_KEY is unset for read-only local mode)")
    parser.add_argument("--project", help="Project (only used when SWIRL_CLOUD_API_KEY is unset for read-only local mode)")
    args = parser.parse_args(argv)

    api_key = os.environ.get("SWIRL_CLOUD_API_KEY", "").strip()
    if not args.db and not args.api_url:
        print("ERROR: Provide --db PATH and/or --api-url URL (or SWIRL_CLOUD_API_URL)", file=sys.stderr)
        return 1

    plane = cp.CloudControlPlane(args.db) if args.db else None
    try:
        if plane is not None:
            if api_key:
                principal = plane.authenticate_api_key(api_key)
                if principal is None:
                    print("ERROR: SWIRL_CLOUD_API_KEY is invalid, expired or revoked", file=sys.stderr)
                    return 1
            else:
                if not args.org or not args.project:
                    print("ERROR: Provide SWIRL_CLOUD_API_KEY or both --org and --project for read-only local mode", file=sys.stderr)
                    return 1
                principal = {
                    "actor": "mcp:local-readonly",
                    "role": "agent",
                    "org_id": args.org,
                    "project_id": args.project,
                    "allowed_actions": set(cp.READ_ACTIONS),
                    "tag_scope": None,
                }
        else:
            if not api_key:
                print("ERROR: Remote-only --api-url MCP mode requires SWIRL_CLOUD_API_KEY", file=sys.stderr)
                return 1
            principal = {
                "actor": "mcp:remote-readonly",
                "role": "agent",
                "org_id": args.org or "default",
                "project_id": args.project or "default",
                "allowed_actions": set(cp.READ_ACTIONS),
                "tag_scope": None,
            }

        server = McpServer(plane, principal, api_url=args.api_url, api_token=api_key)
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            else:
                if not isinstance(req, dict):
                    response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: expected JSON object"}}
                else:
                    response = server.handle(req)
            if response is not None:
                sys.stdout.write(json.dumps(response, sort_keys=True) + "\n")
                sys.stdout.flush()
        return 0
    finally:
        if plane is not None:
            plane.close()


if __name__ == "__main__":
    sys.exit(main())
