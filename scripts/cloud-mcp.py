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
from urllib.parse import quote, urlencode, urlparse
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import app_deployment_order  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cloud_images  # noqa: E402
import cloud_placement  # noqa: E402
import cloud_rate_card  # noqa: E402
import cloud_sizes  # noqa: E402
import cloud_validation  # noqa: E402
import console_governance  # noqa: E402
import eu_baremetal  # noqa: E402
import eu_baremetal_catalog as bm_cat  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"

# Unified tool registry: custom tools as full dicts; read-only live GET tools as
# compact (name, path, description[, properties]) tuples used to build both
# TOOLS and LIVE_READONLY_ROUTES from a single source of truth.
_NS_PROP = {'namespace': {'type': 'string'}}
_TOOL_SPECS = [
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
        "name": "swirl_baremetal_providers",
        "description": "Read-only list of all 8 sovereign European dedicated-server providers, Vault credential paths, and monthly EUR spend guardrails.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_baremetal_offerings",
        "description": "Read-only Metal Radar search across European bare-metal dedicated server offerings (OVHcloud, Scaleway, Hetzner, Leaseweb, Ikoula, IONOS, Contabo, Redfish BYO).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "provider": {"type": "string"},
                "country": {"type": "string"},
                "min_cores": {"type": "integer"},
                "min_ram_gib": {"type": "integer"},
                "max_monthly_eur": {"type": "number"},
                "require_gpu": {"type": "boolean"},
                "sort_by": {"type": "string", "enum": ["monthly_eur", "eur_per_core", "eur_per_gib_ram", "delivery_minutes"]},
            },
        },
    },
    {
        "name": "swirl_baremetal_recommend",
        "description": "Read-only Workload-to-Metal Auto-Matcher recommending EU dedicated servers with Swirl Cloud kubelet, 30% Longhorn, and N+1 failover headroom math.",
        "inputSchema": {
            "type": "object",
            "required": ["workload_role"],
            "properties": {
                "workload_role": {"type": "string", "enum": sorted(bm_cat.WORKLOAD_PROFILES)},
                "node_count": {"type": "integer"},
                "max_total_monthly_eur": {"type": "number"},
                "preferred_country": {"type": "string"},
            },
        },
    },
    {
        "name": "swirl_baremetal_topology",
        "description": "Read-only cross-provider anti-correlation & EU sovereignty topology resilience score across active bare-metal servers.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_baremetal_servers",
        "description": "Read-only list of provisioned and adopted European bare-metal dedicated servers.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_baremetal_summary",
        "description": "Read-only EU bare-metal fleet physical capacity (cores, RAM, NVMe, GPUs), active monthly EUR spend, and sovereignty summary.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_baremetal_network_plan",
        "description": "Read-only provider-native private L2 VLAN (vRack/RPN/vSwitch) and cross-provider WireGuard mesh topology plan.",
        "inputSchema": {"type": "object", "properties": {"provider": {"type": "string"}}},
    },
    {
        "name": "swirl_baremetal_tofu_export",
        "description": "Read-only export of active European bare-metal servers as secret-free declarative OpenTofu HCL.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_baremetal_wipe_certificates",
        "description": "Read-only list of SHA-256 sealed ISO 27001 / GDPR Art. 17 bare-metal cryptographic wipe certificates.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_baremetal_blueprints",
        "description": "Read-only list of curated multi-hoster sovereign EU dedicated cluster blueprints (3-node HA, 5-node IaaS, AI GPU, cross-hoster DR).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_baremetal_ansible_inventory",
        "description": "Read-only export of active European bare-metal servers as a secret-free Ansible INI inventory grouped by K3s role.",
        "inputSchema": {"type": "object", "properties": {"include_quarantined": {"type": "boolean"}, "ansible_user": {"type": "string"}}},
    },
    {
        "name": "swirl_baremetal_compare",
        "description": "Read-only side-by-side TCO, unit-economics & hyperscaler savings comparison across 2-6 EU dedicated-server SKUs.",
        "inputSchema": {"type": "object", "properties": {"skus": {"type": "array", "items": {"type": "string"}}, "months": {"type": "integer"}}},
    },
    {
        "name": "swirl_baremetal_tco",
        "description": "Read-only 12m/36m TCO & hyperscaler cloud savings benchmark for the active European bare-metal dedicated fleet.",
        "inputSchema": {"type": "object", "properties": {"months": {"type": "integer"}}},
    },
    {
        "name": "swirl_baremetal_compliance_report",
        "description": "Read-only SHA-256 sealed 8-control ISO 27001/NIS2/DORA/GDPR compliance report for the EU bare-metal fleet.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_baremetal_auction_watchlists",
        "description": "Read-only list of saved EU bare-metal & Hetzner Server Auction deal watchlists.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_baremetal_auction_matches",
        "description": "Read-only evaluation of saved EU bare-metal auction watchlists ranked by deal score (offline-safe by default).",
        "inputSchema": {"type": "object", "properties": {"live": {"type": "boolean"}}},
    },
    {
        "name": "swirl_baremetal_maintenance_plan",
        "description": "Read-only quorum-safe rolling OS, kernel & firmware maintenance wave planner for active EU dedicated servers.",
        "inputSchema": {"type": "object", "properties": {"target_os": {"type": "string"}, "max_concurrent": {"type": "integer"}}},
    },
    {
        "name": "swirl_baremetal_scale_advisor",
        "description": "Read-only cluster-headroom-to-EU-bare-metal scale-up advisor ranking anti-correlated dedicated server SKUs.",
        "inputSchema": {"type": "object", "properties": {"cpu_pct": {"type": "number"}, "ram_pct": {"type": "number"}, "nodes": {"type": "integer"}, "target_pct": {"type": "number"}, "max_monthly_eur": {"type": "number"}}},
    },
    {
        "name": "swirl_baremetal_failover_plan",
        "description": "Read-only provider Floating/Failover IP, BGP Anycast, MetalLB YAML & Reverse-DNS (PTR) failover plan across EU dedicated servers.",
        "inputSchema": {"type": "object", "properties": {"base_domain": {"type": "string"}, "bgp_asn": {"type": "integer"}}},
    },
    {
        "name": "swirl_baremetal_sustainability",
        "description": "Read-only EU bare-metal fleet power draw, CSRD/ESG Scope 2+3 carbon footprint & hardware amortization estimator.",
        "inputSchema": {"type": "object", "properties": {"horizon_years": {"type": "integer"}, "pue_override": {"type": "number"}}},
    },
    {
        "name": "swirl_baremetal_ipxe_profile",
        "description": "Read-only HTTPS-only secret-free #!ipxe netboot menu & per-host PXE profile generator for EU dedicated & BYO racks.",
        "inputSchema": {"type": "object", "properties": {"os_profile": {"type": "string"}, "kernel_mirror": {"type": "string"}, "seed_base_url": {"type": "string"}}},
    },
    {
        "name": "swirl_baremetal_backup_placement",
        "description": "Read-only anti-correlated 3-2-1-1-0 EU off-site WORM S3/Restic backup target placement advisor for dedicated servers.",
        "inputSchema": {"type": "object", "properties": {"retention_days": {"type": "integer"}, "storage_multiplier": {"type": "number"}, "allow_non_worm": {"type": "boolean"}}},
    },
    {
        "name": "swirl_baremetal_incidents",
        "description": "Read-only list of recorded EU dedicated-server hoster outage incidents.",
        "inputSchema": {"type": "object", "properties": {"provider": {"type": "string"}}},
    },
    {
        "name": "swirl_baremetal_sla_audit",
        "description": "Read-only audit of EU hoster monthly uptime % against contractual SLAs with claimable EUR refund credits.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "swirl_baremetal_latency_matrix",
        "description": "Read-only EU inter-datacenter RTT latency, IXP peering & synchronous etcd/Longhorn quorum matrix.",
        "inputSchema": {"type": "object", "properties": {"target_rtt_ms": {"type": "number"}}},
    },
    {
        "name": "swirl_baremetal_renewals",
        "description": "Read-only EU dedicated-server contract renewal, cancellation notice & hardware refresh calendar.",
        "inputSchema": {"type": "object", "properties": {"refresh_horizon_months": {"type": "integer"}, "notice_lead_days": {"type": "integer"}}},
    },
    {
        "name": "swirl_baremetal_migration_plan",
        "description": "Read-only zero-downtime cross-hoster EU dedicated server migration & cutover planner with EUR savings.",
        "inputSchema": {"type": "object", "properties": {"target_provider": {"type": "string"}, "max_monthly_eur": {"type": "number"}}},
    },
    {
        "name": "swirl_baremetal_benchmarks",
        "description": "Read-only EU dedicated server hardware benchmark & EUR price/performance index across all 8 EU hosters.",
        "inputSchema": {"type": "object", "properties": {"workload": {"type": "string"}, "provider": {"type": "string"}, "max_monthly_eur": {"type": "number"}, "limit": {"type": "integer"}}},
    },
    {
        "name": "swirl_baremetal_dr_simulate",
        "description": "Read-only EU bare-metal DR failover drill simulator computing quorum survival, surviving capacity & RTO runbook.",
        "inputSchema": {"type": "object", "properties": {"scenario": {"type": "string"}, "target": {"type": "string"}}},
    },
    {
        "name": "swirl_baremetal_budget_forecast",
        "description": "Read-only 6-60m EU bare-metal fleet capacity & EUR budget projection with VAT, growth nodes & hyperscaler savings.",
        "inputSchema": {"type": "object", "properties": {"months": {"type": "integer"}, "growth_per_quarter": {"type": "integer"}, "vat_pct": {"type": "number"}, "avg_node_eur": {"type": "number"}}},
    },
    {
        "name": "swirl_baremetal_firmware_audit",
        "description": "Read-only DMTF Redfish, IPMI, UEFI Secure Boot, TPM 2.0 & microcode hygiene audit for EU dedicated servers.",
        "inputSchema": {"type": "object", "properties": {"allow_no_secure_boot": {"type": "boolean"}}},
    },
    {
        "name": "swirl_baremetal_rfp_pack",
        "description": "Read-only sovereign EU dedicated-server procurement RFP & multi-hoster quote generator (Markdown + JSON).",
        "inputSchema": {"type": "object", "properties": {"org_name": {"type": "string"}, "nodes": {"type": "integer"}, "min_cores": {"type": "integer"}, "min_ram_gib": {"type": "integer"}, "min_storage_gib": {"type": "integer"}}},
    },
    {
        "name": "swirl_baremetal_rack_plan",
        "description": "Read-only EU dedicated-server rack elevation (U-height), dual-PSU A+B amps/kW, ToR ports & cooling BTU/h planner.",
        "inputSchema": {"type": "object", "properties": {"rack_u": {"type": "integer"}, "voltage_v": {"type": "integer"}, "pdu_amps": {"type": "number"}}},
    },
    {
        "name": "swirl_baremetal_jurisdiction_audit",
        "description": "Read-only EU dedicated-server Schrems II, CLOUD Act, GDPR Art. 28 DPA & DORA exit legal risk matrix.",
        "inputSchema": {"type": "object", "properties": {"allow_non_eu_parent": {"type": "boolean"}}},
    },
    {
        "name": "swirl_baremetal_burn_in_summary",
        "description": "Read-only EU dedicated-server NVMe SMART wear %, ECC error posture, KVM readiness & RMA fleet matrix.",
        "inputSchema": {"type": "object", "properties": {"max_wear_pct": {"type": "number"}}},
    },
    {
        "name": "swirl_baremetal_wireguard_mesh",
        "description": "Read-only zero-secret WireGuard full-mesh wg0.conf peer template & Vault key rotation planner for EU dedicated servers.",
        "inputSchema": {"type": "object", "properties": {"port": {"type": "integer"}, "mtu": {"type": "integer"}, "rotation_days": {"type": "integer"}}},
    },
    {
        "name": "swirl_baremetal_readiness_seal",
        "description": "Read-only SHA-256 sealed 5-pillar EU Bare-Metal Sovereignty & Operational Readiness Executive Certificate.",
        "inputSchema": {"type": "object", "properties": {"org_name": {"type": "string"}, "allow_no_secure_boot": {"type": "boolean"}}},
    },
    {
        "name": "swirl_baremetal_bandwidth_audit",
        "description": "Read-only EU dedicated-server unmetered/included bandwidth & internet egress savings audit vs hyperscalers.",
        "inputSchema": {"type": "object", "properties": {"egress_tb": {"type": "number"}, "hyperscaler_rate": {"type": "number"}}},
    },
    {
        "name": "swirl_baremetal_storage_layout",
        "description": "Read-only EU dedicated-server NVMe RAID/LUKS2 disk layout & Longhorn 30%-reserve replicated PVC capacity planner.",
        "inputSchema": {"type": "object", "properties": {"layout": {"type": "string"}, "reserve_pct": {"type": "number"}, "replicas": {"type": "integer"}}},
    },
    ('swirl_live_cluster_summary', '/v1/live/cluster/summary', 'Read-only live Kubernetes cluster summary (nodes, workload counts, ExternalSecrets, warning events) from the live Swirl Cloud API (--api-url).'),
    ('swirl_live_workloads', '/v1/live/workloads', 'Read-only list of live Kubernetes Deployments and Pods from the live Swirl Cloud API (--api-url).', _NS_PROP),
    ('swirl_live_argocd', '/v1/live/argocd/applications', 'Read-only list of live Argo CD GitOps Applications, sync status, and health from the live Swirl Cloud API (--api-url).'),
    ('swirl_live_compliance', '/v1/compliance/live', 'Read-only live Prometheus compliance framework passing ratios and individual check statuses from the live Swirl Cloud API (--api-url).'),
    ('swirl_live_metering', '/v1/live/metering', 'Read-only live per-namespace Prometheus CPU, RAM, PVC storage, and monthly EUR metering from the live Swirl Cloud API (--api-url).'),
    ('swirl_live_db_roles', '/v1/live/db-access/roles', 'Read-only list of layered Vault dynamic PostgreSQL database roles (non-prod RW/RO, prod RO-only, zero platform DBs) from the live Swirl Cloud API (--api-url).'),
    ('swirl_live_export_readiness', '/v1/live/export/readiness', 'Read-only live 11-domain sovereign exit export readiness matrix from the live Swirl Cloud API (--api-url).'),
    ('swirl_live_posture', '/v1/live/telemetry/posture', 'Read-only live Prometheus bare-metal NVMe SMART, Lynis hardening, K3s TLS cert expiry, datastore SLIs, 14 governance duties, and AWS cost savings benchmark (--api-url).'),
    ('swirl_live_cronjobs', '/v1/live/cronjobs', 'Read-only list of live Kubernetes CronJobs and their latest Job status (--api-url).', _NS_PROP),
    ('swirl_live_routing', '/v1/live/routing', 'Read-only list of live Kubernetes Ingress HTTPS routes and cert-manager TLS Certificates (--api-url).'),
    ('swirl_live_alerts', '/v1/live/alerts', 'Read-only list of live firing and pending Prometheus alerts, severity breakdown, and rule-group health (--api-url).'),
    ('swirl_live_credential_ages', '/v1/live/vault/credential-ages', 'Read-only Vault secret rotation ages and versions from Prometheus (metadata only, zero secret values) (--api-url).'),
    ('swirl_live_vulnerabilities', '/v1/live/security/vulnerabilities', 'Read-only live Trivy container image and bare-metal host package CVE breakdown from Prometheus (--api-url).'),
    ('swirl_live_hotspots', '/v1/live/workloads/hotspots', 'Read-only live top CPU and RAM consuming Kubernetes pods from Prometheus cAdvisor metrics (--api-url).'),
    ('swirl_live_pipelines', '/v1/live/gitlab/pipelines', 'Read-only list of recent live GitLab CI/CD pipelines across all repositories in the platform group (--api-url).'),
    ('swirl_live_quotas', '/v1/live/quotas', 'Read-only list of live Kubernetes Namespace ResourceQuotas (used vs hard limits) (--api-url).'),
    {
        "name": "swirl_live_pod_detail",
        "description": "Read-only kubectl-describe-style live pod inspector (status, resources, security posture, volumes, events — never env values or secrets) (--api-url).",
        "inputSchema": {
            "type": "object",
            "required": ["namespace", "pod"],
            "properties": {"namespace": {"type": "string"}, "pod": {"type": "string"}},
        },
    },
    ('swirl_live_network_policies', '/v1/live/networkpolicies', 'Read-only list of live Kubernetes NetworkPolicies and per-namespace Zero-Trust default-deny ingress/egress posture (--api-url).', _NS_PROP),
    ('swirl_live_hardening', '/v1/live/security/hardening', 'Read-only live Kubernetes Deployment, StatefulSet, and DaemonSet PSS-Restricted and resource-limit hardening audit (--api-url).', _NS_PROP),
    ('swirl_live_datastores', '/v1/live/datastores', 'Read-only live PostgreSQL, Redis, Kafka, MongoDB, Elasticsearch, and Longhorn storage health and capacity telemetry from Prometheus (--api-url).'),
    ('swirl_live_capacity', '/v1/live/capacity', 'Read-only live Kubernetes node and per-namespace CPU, memory, and pod request-vs-allocatable headroom budget (--api-url).'),
    ('swirl_live_events', '/v1/live/events', 'Read-only live Kubernetes Warning and Normal cluster events with optional namespace and type filter (--api-url).', {'namespace': {'type': 'string'}, 'type': {'type': 'string', 'enum': ['Warning', 'Normal']}}),
    ('swirl_live_iam_oidc', '/v1/live/iam/oidc-status', 'Read-only live Keycloak realm OIDC discovery metadata and active public JWKS signing/encryption keys (--api-url).'),
    ('swirl_live_registry', '/v1/live/gitlab/registry', 'Read-only list of live sovereign GitLab Container Registry OCI repositories and online-GC status (--api-url).'),
    {
        "name": "swirl_live_registry_tags",
        "description": "Read-only list of published OCI tags for a live GitLab Container Registry repository (--api-url).",
        "inputSchema": {
            "type": "object",
            "required": ["project_id", "repository_id"],
            "properties": {"project_id": {"type": "integer"}, "repository_id": {"type": "integer"}},
        },
    },
    ('swirl_live_services', '/v1/live/services', 'Read-only list of live Kubernetes Services joined with live ready and not-ready Endpoint counts (--api-url).', _NS_PROP),
    ('swirl_live_diagnostics', '/v1/live/diagnostics/snapshot', 'Read-only redacted, SHA-256 checksummed live platform diagnostic snapshot (nodes, capacity, Argo CD, unhealthy services, hardening, alerts, compliance, warning events — zero secrets) (--api-url).'),
    ('swirl_live_probes', '/v1/live/probes', 'Read-only live synthetic HTTPS availability probes, 6h SLO uptime ratios, rendered page probes, and Keycloak SSO sign-in probes from Prometheus (--api-url).'),
    ('swirl_live_silences', '/v1/live/alerts/silences', 'Read-only list of active and pending Alertmanager silences (--api-url).'),
    ('swirl_live_certificates', '/v1/live/certificates', 'Read-only live HTTPS endpoint TLS certificates (with TLS version), Traefik TLS certificates, and K3s cluster PKI expiration inventory from Prometheus (--api-url).'),
    ('swirl_live_host_maintenance', '/v1/live/host/maintenance', 'Read-only live host systemd maintenance timers, audit seal, evidence pack, restore drill, AIDE file integrity, and Postfix mail relay health from Prometheus (--api-url).'),
    ('swirl_live_images', '/v1/live/images', 'Read-only live running container image supply-chain inventory (registry origin, @sha256 digest pinning, runtime imageID digests, pod counts) (--api-url).', _NS_PROP),
    ('swirl_live_trends', '/v1/live/metrics/trends', 'Read-only live Prometheus time-series telemetry trends (CPU %, Memory %, HTTP RPS, HTTPS probe latency, network MB/s, disk %) over 1h/6h/24h/7d (--api-url).', {'window': {'type': 'string', 'enum': ['1h', '6h', '24h', '7d']}}),
    ('swirl_live_apps', '/v1/live/apps', 'Read-only Live Application 360 Service Catalog joining deployed Argo CD apps with live Deployments, Pods, CPU/RAM, HTTPS URLs, 6h SLO uptime, and ExternalSecrets (--api-url).'),
    ('swirl_live_rightsizing', '/v1/live/finops/rightsizing', 'Read-only live FinOps container right-sizing and OOM-risk advisor comparing Prometheus CPU/RAM usage against Kubernetes requests and limits (--api-url).'),
    ('swirl_live_configmaps', '/v1/live/configmaps', 'Read-only list of non-secret application ConfigMaps across apps/apps-int/apps-uat/corp (--api-url).', _NS_PROP),
    ('swirl_live_triage', '/v1/live/incidents/triage', 'Read-only automated live cluster incident triage and health score (0-100) across alerts, pods, Argo CD, ExternalSecrets, Services, OOM risk, storage fill runway, host timers, and TLS certs (--api-url).'),
    ('swirl_live_status', '/v1/live/status', 'Read-only control plane backend integration connectivity, latency matrix (Kubernetes, Prometheus, Alertmanager, Vault, Keycloak, GitLab), OpenAPI surface count, and audit ledger count (--api-url).'),
    ('swirl_live_app_matrix', '/v1/live/apps/environments', 'Read-only multi-environment promotion & rollout drift matrix comparing live application Git revisions, container image tags, and replica readiness across int/uat/prod/corp (--api-url).'),
    ('swirl_live_dr_readiness', '/v1/live/dr/readiness', 'Read-only live Disaster Recovery & RPO Confidence Scorecard (0-100) across Longhorn off-site backup freshness, CSI snapshots, weekly restore drill proof, audit seal, and host backup timers (--api-url).'),
    ('swirl_live_top', '/v1/live/metrics/top', 'Read-only live SRE top-consuming pods leaderboard by CPU millicores, memory working set MiB, network I/O KiB/s, and restart count from Prometheus (--api-url).', {'limit': {'type': 'integer'}}),
    ('swirl_live_traffic', '/v1/live/routing/traffic', 'Read-only live Traefik Ingress HTTP traffic analytics per service from Prometheus: 5m RPS, request counts, 2xx/3xx/4xx/5xx error rates, and P95 latency ms (--api-url).', {'window': {'type': 'string', 'enum': ['1h', '6h', '24h']}}),
    ('swirl_live_governance', '/v1/live/governance', 'Read-only live Kubernetes cluster governance & resilience posture: PriorityClasses (with active pod counts), PodDisruptionBudgets, LimitRanges, and StorageClasses (--api-url).'),
    ('swirl_live_prom_targets', '/v1/live/prometheus/targets', 'Read-only live Prometheus scrape targets health (UP/DOWN, scrape durations, last error) grouped by job plus TSDB active series and storage size (--api-url).'),
    ('swirl_live_host_storage', '/v1/live/host/storage', 'Read-only live bare-metal host filesystems, NVMe drive inventory/firmware/wear endurance, disk I/O MB/s, and hardware thermal sensors from Prometheus (--api-url).'),
    ('swirl_live_search', '/v1/live/search', 'Read-only unified live cluster-wide search across Pods, Deployments, StatefulSets, DaemonSets, HTTPS Ingresses, CronJobs, and Argo CD apps (--api-url).', {'q': {'type': 'string'}, 'limit': {'type': 'integer'}}),
    ('swirl_live_logging', '/v1/live/observability/logging', 'Read-only live Elasticsearch cluster health (docs, shards, JVM heap %, disk %, indexing docs/s) and Fluent Bit shipping throughput/drops from Prometheus (--api-url).'),
    ('swirl_live_vault_status', '/v1/live/vault/status', 'Read-only live Vault KMS seal/active/version health and External Secrets Operator 24h sync calls, errors, and readiness matrix (--api-url, zero secret reads).'),
    ('swirl_live_argocd_metrics', '/v1/live/argocd/metrics', 'Read-only live Argo CD GitOps controller performance telemetry from Prometheus: reconciliation rate, P95 reconcile & Git fetch latency, and 24h sync counts (--api-url).'),
    ('swirl_live_runners', '/v1/live/gitlab/runners', 'Read-only live GitLab CI Runner fleet concurrency slots, active running jobs, 24h job pass/fail rate, and queue P90 wait time from Prometheus (--api-url).'),
    ('swirl_live_controlplane', '/v1/live/cluster/controlplane', 'Read-only live Kubernetes control-plane telemetry: CoreDNS QPS, cache hit %, P95 latency ms, rcode breakdown, and K3s API server SLI latency & 5xx rate (--api-url).'),
    ('swirl_live_restarts', '/v1/live/workloads/restarts', 'Read-only forensic audit of live container restarts, OOMKills (exit 137), CrashLoopBackOff, and last termination exit codes across readable namespaces (--api-url).', _NS_PROP),
    ('swirl_live_slo', '/v1/live/slo/budgets', 'Read-only live multi-window SRE SLO availability (5m/30m/1h/6h) and error-budget burn-rate matrix across all published HTTPS services (--api-url).'),
    ('swirl_live_network', '/v1/live/network/telemetry', 'Read-only live bare-metal host NIC throughput (RX/TX Mbps), TCP socket states, packet drops, and per-namespace pod bandwidth from Prometheus (--api-url).'),
    ('swirl_live_pvcs', '/v1/live/storage/pvcs', 'Read-only live all-cluster PersistentVolumeClaims joined with Prometheus byte fill %, inode utilization %, and predicted days-until-full runway (--api-url).'),
    ('swirl_live_executive_report', '/v1/live/executive/report', 'Read-only live Executive Platform Health, Sovereignty, Security, and SRE Operations Report returning structured JSON and ready-to-share GFM Markdown (--api-url).'),
    ('swirl_live_chargeback', '/v1/live/finops/chargeback', 'Read-only live per-namespace FinOps showback & EUR cost attribution from Prometheus CPU/RAM/PVC share vs hyperscaler equivalent (--api-url).', {'monthlyEur': {'type': 'number'}}),
    ('swirl_live_topology', '/v1/live/topology/graph', 'Read-only live Kubernetes service dependency graph (nodes and edges) joining HTTPS Ingresses -> Services -> Deployments (--api-url).', _NS_PROP),
    ('swirl_live_preflight', '/v1/live/deploy/preflight', 'Read-only 8-gate live Release Pre-Flight check verifying release freeze, nodes, Argo CD, CrashLoops/OOMKills, Vault/ESO, critical alerts, TLS certs, and storage runway (--api-url).'),
    ('swirl_live_iam_sessions', '/v1/live/iam/sessions/summary', 'Read-only summary of all currently active Keycloak SSO sessions across enabled realm users (usernames, IPs, clients, timestamps) (--api-url).'),
    ('swirl_live_audit_pack', '/v1/live/compliance/audit-pack', 'Read-only SHA-256 checksummed Live Compliance & Sovereignty Audit Readiness Evidence Package across 7 live runtime pillars (--api-url).'),
    ('swirl_live_drain_readiness', '/v1/live/cluster/drain-readiness', 'Read-only Node Maintenance & Reboot Drain-Readiness Simulator (single-replica impact, StatefulSets, PDB blockers, release freezes, ordered checklist) (--api-url).'),
    ('swirl_live_configmaps_diff', '/v1/live/configmaps/diff', 'Read-only cross-environment ConfigMap drift diff comparing non-secret keys and values across apps-int, apps-uat, apps (prod), and corp (--api-url).'),
    ('swirl_live_alert_rules', '/v1/live/alerts/rules', 'Read-only catalog of all live Prometheus alerting rules across every rule group (firing/pending/inactive state, severity, duration, PromQL expression) (--api-url).'),
    ('swirl_live_throttling', '/v1/live/workloads/throttling', 'Read-only per-container CPU CFS throttling percentage and memory limit saturation pressure forensics from Prometheus (--api-url).'),
    ('swirl_live_dora', '/v1/live/dora/metrics', 'Read-only DORA Engineering & Delivery Metrics (Deployment Frequency, CI Lead Time, Change Failure Rate, SLO Reliability tier) computed live from Argo CD, GitLab CI, and Prometheus (--api-url).'),
    ('swirl_live_hygiene', '/v1/live/workloads/hygiene', 'Read-only SRE Production-Readiness Workload Hygiene Audit (liveness/readiness probes, CPU/Memory requests & limits, mutable :latest tags) across live workloads (--api-url).', _NS_PROP),
    ('swirl_live_api_metrics', '/v1/live/api/metrics', 'Read-only Console API runtime HTTP telemetry (uptime, requests, gzip KiB saved, 304 cache hits, slowest/busiest routes with P95 latency ms) (--api-url).'),
    ('swirl_live_cronjobs_health', '/v1/live/cronjobs/health', 'Read-only CronJob SLA & Missed-Run Monitor flagging failed recent jobs, stale schedules, suspended jobs, and never-scheduled CronJobs (--api-url).'),
    ('swirl_live_storage_health', '/v1/live/storage/health', 'Read-only Longhorn v1beta2 Volume robustness (healthy/degraded/faulted), attachment state, replica counts, and actual vs nominal GiB telemetry (--api-url).'),
    ('swirl_live_netpol_audit', '/v1/live/networkpolicies/audit', 'Read-only pod-level Zero-Trust NetworkPolicy selector coverage audit identifying Ingress/Egress protected vs unprotected running pods (--api-url).'),
    ('swirl_live_postmortem', '/v1/live/incidents/postmortem', 'Read-only chronological multi-source Incident Post-Mortem & Weekly Ops Review timeline (K8s warnings, container restarts, Argo CD deploys, audit log) in JSON + Markdown (--api-url).', {'hours': {'type': 'integer'}}),
    ('swirl_live_services_audit', '/v1/live/services/audit', 'Read-only Service Mesh & Dead-Backend Auditor identifying Ingress routes pointing to 0-ready-endpoint Services, NotReady pods, and exposed NodePort/LoadBalancer Services (--api-url).'),
    ('swirl_live_capacity_forecast', '/v1/live/observability/capacity-forecast', 'Read-only 30d/90d linear capacity saturation forecast (CPU, RAM, root disk, PVC pool, Prometheus TSDB) from Prometheus predict_linear (--api-url).'),
    ('swirl_live_externalsecrets_audit', '/v1/live/vault/externalsecrets/audit', 'Read-only ExternalSecrets sync age, Vault SecretStore ref, refresh interval, and staleness audit across readable namespaces (zero Secret reads) (--api-url).', _NS_PROP),
    ('swirl_live_mrs_audit', '/v1/live/gitlab/mrs/audit', 'Read-only open GitLab Merge Requests and Stale MR Radar (>7d without update, Draft/WIP detection) (--api-url).'),
    ('swirl_live_scheduling', '/v1/live/workloads/scheduling', 'Read-only Pod QoS class (Guaranteed/Burstable/BestEffort), PriorityClass distribution, host-namespace flags, and Pending pod root-cause diagnostics (--api-url).', _NS_PROP),
    ('swirl_live_sovereignty', '/v1/live/sovereignty/scorecard', 'Read-only 8-pillar Sovereign Cloud & Operational Maturity Scorecard (0-100 score + letter grade) computed live across TLS/Vault, Zero-Trust, PSS, Hygiene, Supply Chain, GitOps, SLOs, and Compliance/DR (--api-url).'),
    ('swirl_live_registry_hygiene', '/v1/live/gitlab/registry/hygiene', 'Read-only sovereign GitLab Container Registry hygiene cross-reference against live running Kubernetes pod images (active vs unused repos) (--api-url).'),
    ('swirl_live_rightsizing_patches', '/v1/live/finops/rightsizing/patches', 'Read-only Kubernetes resources YAML right-sizing patch generator with safe 35% headroom and reclaimable CPU/RAM summary from live Prometheus telemetry (--api-url).'),
    ('swirl_live_pod_age', '/v1/live/workloads/age-audit', 'Read-only running Pod runtime age audit flagging stale >30d pods needing refresh across readable namespaces (--api-url).', _NS_PROP),
    ('swirl_live_silences_audit', '/v1/live/alerts/silences/audit', 'Read-only Alertmanager silences audit flagging long-lived >7d silences and currently suppressed firing alerts (--api-url).'),
    {
        "name": "swirl_live_deployment_history",
        "description": "Read-only Kubernetes Deployment ReplicaSet revision history (revision numbers, images, active vs retired ReplicaSets) (--api-url).",
        "inputSchema": {"type": "object", "required": ["namespace", "deployment"], "properties": {"namespace": {"type": "string"}, "deployment": {"type": "string"}}},
    },
    ('swirl_live_quotas_audit', '/v1/live/quotas/audit', 'Read-only ResourceQuota utilization audit flagging namespace quota dimensions nearing exhaustion (>=75% warn, >=90% critical) (--api-url).'),
    ('swirl_live_weekly_digest', '/v1/live/slo/weekly-digest', 'Read-only Weekly Operations & SLA Digest generator (SLO availability, 7d deployments, runtime stability, compliance & DR proof) in JSON + Markdown (--api-url).'),
    ('swirl_live_efficiency', '/v1/live/workloads/efficiency', 'Read-only per-namespace CPU & Memory allocation efficiency matrix comparing actual Prometheus usage against Kubernetes requests (slack cores, slack GiB, efficiency %) (--api-url).'),
    ('swirl_live_host_info', '/v1/live/host/info', 'Read-only bare-metal host OS, kernel release, K3s kubelet, containerd, exact uptime days, CPU cores, total RAM GiB, and 1m/5m/15m load averages (--api-url).'),
    ('swirl_live_events_summary', '/v1/live/events/summary', 'Read-only aggregation of live Kubernetes Warning & Normal cluster events by reason, namespace, and noisiest recurring objects (--api-url).'),
    ('swirl_live_capabilities', '/v1/live/capabilities', 'Read-only machine-readable platform capabilities, OpenAPI surface count, connected backends, and caller RBAC permissions (--api-url).'),
    ('swirl_live_runbooks', '/v1/live/incidents/runbooks', 'Read-only contextual SRE remediation playbook matcher mapping active anomalies to CLI commands and Console deep-links (--api-url).'),
    ('swirl_live_iam_audit', '/v1/live/iam/security-audit', 'Read-only Keycloak realm IAM security posture audit (0-100 score across privileged MFA, user MFA coverage, unverified emails, dormant group members) (--api-url).'),
    ('swirl_live_health_matrix', '/v1/live/health/matrix', 'Read-only status-page-ready live health matrix across 10 core platform subsystems (K3s, Argo CD, Vault/ESO, Keycloak, GitLab, Longhorn, PG/Redis, Logging, Prometheus, Traefik) (--api-url).'),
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
    ('swirl_live_stuck_pods', '/v1/live/workloads/stuck-pods', 'Read-only live audit of Evicted, Failed, CrashLoopBackOff, ImagePullBackOff, Pending, Terminating, and stale Completed pods with safe cleanup hints (--api-url).', _NS_PROP),
    ('swirl_live_prometheus_cardinality', '/v1/live/prometheus/cardinality', 'Read-only live Prometheus TSDB metric cardinality inspector (/api/v1/status/tsdb): head series, top high-cardinality metrics, and label memory bytes (--api-url).'),
    ('swirl_live_argocd_drift', '/v1/live/argocd/drift', 'Read-only fleet-wide Argo CD GitOps resource drift inspector listing every OutOfSync or Unhealthy Kubernetes resource across all Applications (--api-url).'),
    ('swirl_live_probes_audit', '/v1/live/workloads/probes-audit', 'Read-only audit of Deployments, StatefulSets, and DaemonSets for readiness/liveness/startup probes, preStop hooks, and single-replica production resilience (--api-url).', _NS_PROP),
    ('swirl_live_alerts_noise', '/v1/live/alerts/noise', 'Read-only 7-day Prometheus alert fatigue and flapping noise leaderboard quantifying firing transitions per alertname (--api-url).'),
    ('swirl_live_backups_audit', '/v1/live/storage/backups/audit', 'Read-only Longhorn off-site backup RPO freshness and VolumeSnapshot coverage auditor per volume (--api-url).'),
    ('swirl_live_serviceaccounts_audit', '/v1/live/security/serviceaccounts', 'Read-only CIS K8s 5.1.5/5.1.6 ServiceAccount token automount exposure auditor across readable namespaces (--api-url).', _NS_PROP),
    ('swirl_live_image_policy', '/v1/live/security/image-policy', 'Read-only container image supply-chain policy auditor checking mutable tags, @sha256 digest pinning, pullPolicy, and sovereign registry share (--api-url).', _NS_PROP),
    ('swirl_live_routing_audit', '/v1/live/routing/audit', 'Read-only unified Kubernetes Ingress edge routing posture auditor checking TLS, backing Service existence, and Ready Endpoints (--api-url).'),
    ('swirl_live_datastores_saturation', '/v1/live/datastores/saturation', 'Read-only PostgreSQL, Redis, and Elasticsearch saturation advisor with cache hit, connection pool, JVM heap, and disk watermark signals (--api-url).'),
    ('swirl_live_rollouts_audit', '/v1/live/workloads/rollouts-audit', 'Read-only fleet-wide Deployment, StatefulSet, and DaemonSet rollout health detector flagging stalled rollouts and partial availability (--api-url).', _NS_PROP),
    ('swirl_live_security_posture', '/v1/live/security/posture', 'Read-only unified 6-pillar CISO Security Posture Scorecard (0-100 grade + Markdown brief) across NetworkPolicies, Image Policy, PSS, ServiceAccounts, Vault ESO, and TLS Routing (--api-url).'),
    ('swirl_live_finops_waste', '/v1/live/finops/waste', 'Read-only FinOps idle capacity & waste report identifying over-requested CPU/RAM slack per namespace and detached Longhorn volumes (--api-url).'),
    ('swirl_live_limits_audit', '/v1/live/workloads/limits-audit', 'Read-only audit of running containers for missing CPU/Memory requests/limits (OOM-bomb risk) and extreme burst ratios (--api-url).', _NS_PROP),
    ('swirl_live_dr_report', '/v1/live/dr/report', 'Read-only SHA-256 checksummed Disaster Recovery & Continuity Evidence Report (JSON + Markdown) fusing Longhorn volume health and off-site backup RPOs (--api-url).'),
    ('swirl_live_ci_failures', '/v1/live/gitlab/ci/failures', 'Read-only GitLab CI pipeline failure forensics and per-project build success rate analyzer (--api-url).'),
    ('swirl_live_blast_radius', '/v1/live/topology/blast-radius', 'Read-only blast-radius impact analyzer for a namespace/service across public HTTPS hosts, Deployments, StatefulSets, PVCs, and owning Argo CD apps (--api-url).', {'namespace': {'type': 'string'}, 'service': {'type': 'string'}}),
    ('swirl_live_host_security', '/v1/live/host/security', 'Read-only bare-metal host hardening & integrity scorecard (Lynis, SMART, OS security updates, AIDE, mail relay, pending reboot) (--api-url).'),
    ('swirl_live_sre_handover', '/v1/live/sre/handover', 'Read-only SHA-256 checksummed SRE On-Call Shift Handover Brief (JSON + GFM Markdown) summarizing alerts, rollouts, stuck pods, and GitOps convergence (--api-url).'),
    ('swirl_live_pdb_audit', '/v1/live/cluster/pdb-audit', 'Read-only PodDisruptionBudget coverage auditor for multi-replica workloads and drain-blocking PDBs (--api-url).'),
    ('swirl_live_configmaps_audit', '/v1/live/configmaps/audit', 'Read-only ConfigMap size (1 MiB etcd ceiling) and suspicious secret-like key name auditor (never reads values) (--api-url).'),
    ('swirl_live_audit_summary', '/v1/live/audit/summary', 'Read-only aggregated platform audit activity digest by actor, action, and allowed/denied outcome (--api-url).'),
    ('swirl_live_ephemeral_storage', '/v1/live/storage/ephemeral', 'Read-only top 20 Kubernetes pods consuming node ephemeral rootfs/EmptyDir storage from Prometheus cAdvisor (--api-url).'),
    ('swirl_live_slow_endpoints', '/v1/live/routing/slow-endpoints', 'Read-only ranking of slowest Traefik HTTP backends (P50/P95/P99 ms) and 4xx/5xx error hotspots over 1h/6h/24h (--api-url).', {'window': {'type': 'string', 'enum': ['1h', '6h', '24h']}}),
    ('swirl_live_namespaces_summary', '/v1/live/namespaces/summary', 'Read-only multi-tenant directory of readable Kubernetes namespaces with live Pods, Deployments, StatefulSets, Services, Ingresses, and NetworkPolicies (--api-url).'),
    ('swirl_live_gitlab_releases', '/v1/live/gitlab/releases', 'Read-only inventory of latest Git release tags and recent activity across sovereign GitLab projects (--api-url).'),
    ('swirl_live_notifications_health', '/v1/live/notifications/health', 'Read-only notification pipeline health check across Alertmanager, Postfix SMTP relay, active silences, and Console webhooks (--api-url).'),
    ('swirl_live_boot_times', '/v1/live/workloads/boot-times', 'Read-only Pod cold-start / boot duration profiler (PodScheduled -> Ready seconds) across running pods (--api-url).', _NS_PROP),
    ('swirl_live_rules_perf', '/v1/live/prometheus/rules-perf', 'Read-only Prometheus rule group evaluation latency profiler (ms vs interval) (--api-url).'),
    ('swirl_live_tls_audit', '/v1/live/routing/tls-audit', 'Read-only Ingress (host, path) collision and cert-manager TLS Certificate readiness auditor (--api-url).'),
    ('swirl_live_apps_parity', '/v1/live/apps/parity', 'Read-only multi-environment Deployment parity and image tag drift auditor across apps-int, apps-uat, and apps (prod) (--api-url).'),
    ('swirl_live_platform_scorecard', '/v1/live/platform/scorecard', 'Read-only single-number Executive Platform Health & Maturity Scorecard (0-100 Grade + SHA-256 Markdown) (--api-url).'),
    ('swirl_live_warning_events', '/v1/live/events/warnings', 'Read-only deduplicated live Kubernetes Warning events radar categorized by triage domain (scheduling, storage, image, probe, oom, network) (--api-url).'),
    ('swirl_live_network_drops', '/v1/live/network/drops', 'Read-only 24h Pod/CNI network packet drops, RX/TX errors, and host TCP retransmission rate profiler (--api-url).'),
    ('swirl_live_storage_iops', '/v1/live/storage/iops', 'Read-only bare-metal NVMe/SSD block device IOPS, read/write latency ms, and I/O utilization % profiler (--api-url).'),
    ('swirl_live_rotation_calendar', '/v1/live/security/rotation-calendar', 'Read-only 90-day unified Security Rotation Calendar combining expiring TLS/PKI certificates and aging Vault credentials (--api-url).'),
    ('swirl_live_memory_leaks', '/v1/live/workloads/memory-leaks', 'Read-only 6h container memory growth-slope & leak detector estimating hours until OOMKill (--api-url).'),
    ('swirl_live_workloads_headroom', '/v1/live/workloads/headroom', 'Read-only container memory limit headroom heatmap classifying tight (>80%), healthy, and under-utilized (<15%) containers (--api-url).'),
    ('swirl_live_prom_jobs', '/v1/live/prometheus/jobs', 'Read-only Prometheus scrape job breakdown by samples scraped, UP/DOWN targets, and average scrape duration ms (--api-url).'),
    ('swirl_live_cronjobs_schedule', '/v1/live/cronjobs/schedule', 'Read-only CronJob schedule collision, concurrencyPolicy, and history limit auditor (--api-url).'),
    ('swirl_live_exit_checklist', '/v1/live/exit/checklist', 'Read-only SHA-256 EU Data Act (Reg. 2023/2854) live exit & portability readiness proof (JSON + Markdown) (--api-url).'),
    ('swirl_live_security_privileges', '/v1/live/security/privileges', 'Read-only deep-scanner of running Pods for privileged containers, hostNetwork/PID/IPC, hostPath mounts, UID 0, and dangerous Linux capabilities (--api-url).', _NS_PROP),
    ('swirl_live_golden_signals', '/v1/live/observability/golden-signals', 'Read-only Google SRE Four Golden Signals live dashboard (Latency, Traffic, Errors, Saturation) from Prometheus (--api-url).'),
    ('swirl_live_cpu_limits', '/v1/live/workloads/cpu-limits', 'Read-only comparison of live 15m container CPU usage against configured CPU requests and limits for throttling risk (--api-url).'),
    ('swirl_live_apiserver_health', '/v1/live/cluster/apiserver', 'Read-only K3s API server deep-dive from Prometheus: request rate by verb, 5xx rate, P95 latency, and inflight count (--api-url).'),
    ('swirl_live_tls_compliance', '/v1/live/security/tls-compliance', 'Read-only TLS 1.2/1.3 compliance audit across all monitored HTTPS endpoints with minimum cert expiry runway (--api-url).'),
    ('swirl_live_finops_savings', '/v1/live/finops/savings-summary', 'Read-only Sovereign Cloud ROI & Annual EUR Savings calculator comparing bare-metal K3s cost against equivalent hyperscaler services (--api-url).', {'monthlyEur': {'type': 'number'}}),
    ('swirl_live_crash_rate', '/v1/live/workloads/crash-rate', 'Read-only active 1h and 24h container restart velocity detector from Prometheus (--api-url).'),
    ('swirl_live_storage_forecast', '/v1/live/storage/forecast', 'Read-only per-PVC 7d linear storage growth rate (GiB/day) and days until 85% full predictor (--api-url).'),
    ('swirl_live_argocd_velocity', '/v1/live/argocd/velocity', 'Read-only per-application GitOps deployment velocity (24h, 7d, 30d deploy counts) from live Argo CD history (--api-url).'),
    ('swirl_live_workloads_runtimes', '/v1/live/workloads/runtimes', 'Read-only live Architecture & Runtime Stack Bill-of-Materials categorizing running container images (--api-url).'),
    ('swirl_live_routing_sli', '/v1/live/routing/sli', 'Read-only 24h Edge HTTP Availability SLI ((total - 5xx) / total * 100%) across all Traefik services (--api-url).'),
    ('swirl_live_readiness_summary', '/v1/live/readiness/summary', 'Read-only single-call executive platform readiness summary across K3s, Argo CD, Vault ESO, Longhorn, NetPol, Image Policy, and Rollouts (--api-url).'),
    ('swirl_live_storage_recurring_jobs', '/v1/live/storage/recurring-jobs', 'Read-only Longhorn RecurringJob backup/snapshot/trim policy and live volume backup coverage inspector (--api-url).'),
    ('swirl_live_storage_mounts', '/v1/live/storage/mounts', 'Read-only Kubernetes Pod volume and mount topology auditor flagging writable hostPath and unbounded emptyDir mounts (--api-url).', _NS_PROP),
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
    ('swirl_live_probes_history', '/v1/live/probes/history', 'Read-only 6h/24h/7d synthetic HTTPS probe latency ms and uptime history for a monitored endpoint (--api-url).', {'target': {'type': 'string'}, 'window': {'type': 'string', 'enum': ['6h', '24h', '7d']}}),
    ('swirl_live_cluster_changes', '/v1/live/workloads/changes', "Read-only chronological 'What Changed Recently?' SRE timeline across Argo CD syncs, ReplicaSet rollouts, and Warning events (--api-url).", {'hours': {'type': 'integer'}}),
    ('swirl_live_cluster_density', '/v1/live/cluster/density', 'Read-only multi-namespace CPU, RAM, Pod, and PVC density and cluster resource share matrix (--api-url).'),
    ('swirl_live_termination_reasons', '/v1/live/workloads/termination-reasons', 'Read-only forensic breakdown of container termination exit codes (137 OOMKilled, 143 SIGTERM, 1 Error) and active Waiting states (--api-url).', _NS_PROP),
    ('swirl_live_routing_orphans', '/v1/live/routing/orphans', 'Read-only Ingress and Service orphan/broken-backend detector flagging 0-endpoint Services and missing Ingress targets (--api-url).'),
    ('swirl_live_host_kernel', '/v1/live/host/kernel', 'Read-only bare-metal Linux kernel saturation profiler: load average, file descriptors %, conntrack %, TCP sockets, and PSI (--api-url).'),
    ('swirl_live_executive_digest', '/v1/live/compliance/executive-digest', 'Read-only SHA-256 tamper-evident Executive Compliance & SRE Certification Digest (JSON + Markdown) (--api-url).'),
    ('swirl_live_vault_es_map', '/v1/live/vault/externalsecrets/map', 'Read-only Vault KV path to ExternalSecret & target Kubernetes Secret dependency map (zero secret values) (--api-url).', _NS_PROP),
    ('swirl_live_storage_classes', '/v1/live/storage/classes', 'Read-only Kubernetes StorageClass governance audit (provisioner, reclaimPolicy, expansion) joined with live PVC counts and GiB (--api-url).'),
    ('swirl_live_gitlab_branches', '/v1/live/gitlab/branches', 'Read-only GitLab branch hygiene audit: default-branch protection, stale unmerged branches (>30d), and merged-unpruned branches (--api-url).'),
    ('swirl_live_alerts_routing', '/v1/live/alerts/routing', 'Read-only live Alertmanager notification routing tree, receivers, and inhibit rules inspector (credentials redacted) (--api-url).'),
    ('swirl_live_security_registries', '/v1/live/security/registries', 'Read-only breakdown of running container images by upstream registry host with digest-pinning % and sovereign pull ratio (--api-url).'),
    ('swirl_live_prom_alerts_state', '/v1/live/prometheus/alerts-state', 'Read-only direct Prometheus /api/v1/alerts listing both firing AND early-warning pending alerts with activeAt timestamps (--api-url).'),
    ('swirl_live_routing_errors', '/v1/live/routing/errors', 'Read-only 6-hour Traefik HTTP 4xx/5xx error code distribution per backend service from Prometheus (--api-url).'),
    ('swirl_live_workloads_unready', '/v1/live/workloads/unready', 'Read-only zero-noise triage list of every active Pod whose Ready condition is False or has unready containers (--api-url).', _NS_PROP),
    ('swirl_live_storage_replicas', '/v1/live/storage/replicas', 'Read-only Longhorn Volume thin-provisioning ratio, replica count, robustness, and encryption coverage audit (--api-url).'),
    ('swirl_live_control_plane_self_check', '/v1/live/control-plane/self-check', 'Read-only Control Plane self-diagnostic: Python version, SQLite quick_check integrity, DB size, audit rows, active keys, and OpenAPI/MCP surface (--api-url).'),
    ('swirl_live_iam_realm_policy', '/v1/live/iam/realm-policy', 'Read-only Keycloak OIDC discovery cryptographic capabilities (PKCE S256, signing algs) combined with live MFA/admin security posture (--api-url).'),
    ('swirl_live_quotas_headroom', '/v1/live/quotas/headroom', 'Read-only ResourceQuota remaining CPU/RAM/Pod headroom and schedulable medium-pod capacity simulator alongside LimitRanges (--api-url).'),
    ('swirl_live_security_capabilities', '/v1/live/security/capabilities', 'Read-only CIS Kubernetes 5.2.x container securityContext audit: drop ALL capabilities, seccompProfile, readOnlyRootFilesystem, runAsNonRoot (--api-url).', _NS_PROP),
    ('swirl_live_backup_footprint', '/v1/live/storage/backups/footprint', 'Read-only Longhorn off-site BackupVolume storage footprint (GiB), completed backup count, and retention span days (--api-url).'),
    ('swirl_live_prom_targets_health', '/v1/live/prometheus/targets/health', 'Read-only zero-noise Prometheus /api/v1/targets triage listing every DOWN or slow (>2s) scrape target (--api-url).'),
    ('swirl_live_inventory_export', '/v1/live/inventory/export', 'Read-only ISO 27001 Annex A.5.9 CMDB Infrastructure Asset Register export (JSON + SHA-256 Markdown) (--api-url).'),
    ('swirl_live_workloads_sa', '/v1/live/security/workloads-sa', 'Read-only CIS 5.1.5 workload ServiceAccount audit flagging default SA token automounts and shared ServiceAccounts (--api-url).'),
    ('swirl_live_prom_tsdb', '/v1/live/prometheus/tsdb', 'Read-only Prometheus TSDB storage & health inspector: head series, chunks, blocks GiB, WAL corruptions, and top metric cardinality (--api-url).'),
    ('swirl_live_network_top_talkers', '/v1/live/network/top-talkers', 'Read-only Top 25 live Pod network bandwidth talkers (5m RX/TX KiB/s and cluster I/O share %) from Prometheus (--api-url).'),
    ('swirl_live_weekly_ops_report', '/v1/live/reports/weekly-ops', 'Read-only SHA-256 Weekly SRE & CTO Operations Brief (JSON + Markdown) (--api-url).'),
    ('swirl_live_events_timeline', '/v1/live/events/timeline', 'Read-only chronological Kubernetes events timeline (Normal + Warning) filterable by namespace, kind, and type (--api-url).', {'namespace': {'type': 'string'}, 'kind': {'type': 'string'}, 'type': {'type': 'string'}, 'limit': {'type': 'integer'}}),
    ('swirl_live_image_ages', '/v1/live/security/image-ages', 'Read-only container imagePullPolicy vs @sha256 digest pinning and pod runtime freshness (>30d stale pods) audit (--api-url).'),
    ('swirl_live_prom_ingestion', '/v1/live/prometheus/ingestion', 'Read-only Prometheus live sample ingestion rate (samples/s), query rate, concurrent queries, and dropped scrapes profiler (--api-url).'),
    ('swirl_live_service_ports', '/v1/live/routing/service-ports', 'Read-only Kubernetes Service exposure audit checking for unintended NodePort, LoadBalancer, or externalIPs bypasses (--api-url).'),
    ('swirl_live_status_latency', '/v1/live/status/latency', 'Read-only real-time millisecond RTT latency benchmark across all 6 live Control Plane backend integrations (--api-url).'),
    ('swirl_live_network_dns_audit', '/v1/live/network/dns-audit', 'Read-only Pod dnsPolicy/ndots audit combined with live CoreDNS QPS, cache hit ratio, and SERVFAIL/NXDOMAIN rates (--api-url).'),
    ('swirl_live_configmaps_usage', '/v1/live/configmaps/usage', 'Read-only application ConfigMap usage audit cross-referencing Pods to detect active vs unused/orphan ConfigMaps (--api-url).'),
    ('swirl_live_host_memory_breakdown', '/v1/live/host/memory-breakdown', 'Read-only bare-metal Linux RAM breakdown (Active workload vs Page Cache, Buffers, Slab Reclaimable, Swap, Dirty) (--api-url).'),
    ('swirl_live_argocd_governance', '/v1/live/argocd/governance', 'Read-only Argo CD GitOps governance audit checking automated sync, prune, selfHeal, ServerSideApply, and pinned targetRevision (--api-url).'),
    ('swirl_live_catalog_capabilities', '/v1/live/catalog/capabilities', 'Read-only Platform Capabilities Directory indexing all 380 OpenAPI endpoints by operational domain (--api-url).'),
    ('swirl_live_pss_labels', '/v1/live/security/pss-labels', 'Read-only Kubernetes Namespace Pod Security Standards (PSS) enforce/audit/warn label audit (--api-url).'),
    ('swirl_live_alerts_silences_expiry_audit', '/v1/live/alerts/silences-audit', 'Read-only Alertmanager silence hygiene audit flagging long-term (>30d) silences and 24h expirations (--api-url).'),
    ('swirl_live_deployment_strategies', '/v1/live/workloads/strategies', 'Read-only Deployment rollout strategy audit (RollingUpdate vs Recreate, maxUnavailable, maxSurge, revisionHistoryLimit) (--api-url).'),
    ('swirl_live_cronjob_durations', '/v1/live/cronjobs/durations', 'Read-only CronJob last-execution duration profiler and activeDeadlineSeconds safety check (--api-url).'),
    ('swirl_live_slo_summary', '/v1/live/slo/summary', 'Read-only executive SLA & 99.9% monthly error-budget dashboard fusing 24h Edge SLI, 6h probe uptime, and K3s API SLI (--api-url).'),
    ('swirl_live_workloads_stability', '/v1/live/workloads/stability', 'Read-only stability leaderboard (0-100) ranking Deployments, StatefulSets, and DaemonSets by replica readiness and restarts (--api-url).'),
    ('swirl_live_host_filesystems', '/v1/live/host/filesystems', 'Read-only bare-metal Linux filesystem space % AND inode exhaustion % audit across mounted block volumes (--api-url).'),
    ('swirl_live_cert_issuers', '/v1/live/certificates/issuers', 'Read-only cert-manager Certificate issuer breakdown with readiness counts and earliest renewal/expiry runway (--api-url).'),
    ('swirl_live_alerts_coverage', '/v1/live/alerts/coverage', 'Read-only categorization of live Prometheus alerting rules by operational domain and severity (--api-url).'),
    ('swirl_live_observability_coverage', '/v1/live/observability/coverage', 'Read-only end-to-end Observability Pipeline Health Matrix verifying Metrics, Logs, Alerts, Probes, and Control Plane (--api-url).'),
    ('swirl_live_init_containers', '/v1/live/workloads/init-containers', 'Read-only Pod initContainer duration (startedAt -> finishedAt) and exit-code profiler (--api-url).'),
    ('swirl_live_host_nics', '/v1/live/host/nics', 'Read-only bare-metal host NIC link speed, 5m RX/TX Mbps throughput, and 24h packet drop matrix (--api-url).'),
    ('swirl_live_argocd_unmanaged', '/v1/live/argocd/unmanaged', 'Read-only Shadow-IT detector listing Deployments, StatefulSets, and DaemonSets lacking Argo CD tracking annotations (--api-url).'),
    ('swirl_live_vault_mounts', '/v1/live/vault/mounts', 'Read-only HashiCorp Vault engine telemetry: active leases, token count, goroutines, audit failures, and barrier encryptions (--api-url).'),
    ('swirl_live_workloads_sidecars', '/v1/live/workloads/sidecars', 'Read-only multi-container Pod sidecar CPU/RAM request overhead analyzer (--api-url).'),
    ('swirl_live_prom_scrape_annotations', '/v1/live/prometheus/scrape-annotations', 'Read-only audit of Pods and Services exposing prometheus.io/scrape auto-discovery annotations (--api-url).'),
    ('swirl_live_cluster_overcommit', '/v1/live/cluster/overcommit', 'Read-only cluster CPU and RAM request/limit overcommit % against live node allocatable capacity (--api-url).'),
    ('swirl_live_shutdown_safety', '/v1/live/workloads/shutdown-safety', 'Read-only graceful shutdown audit checking terminationGracePeriodSeconds and lifecycle.preStop hooks (--api-url).'),
    ('swirl_live_gitlab_hygiene', '/v1/live/gitlab/hygiene', 'Read-only GitLab repository compliance audit verifying zero public visibility leaks and default branch hygiene (--api-url).'),
    ('swirl_live_platform_certificate', '/v1/live/platform/certificate', 'Read-only SHA-256 tamper-evident Swirl Sovereign Cloud Readiness Certificate (JSON + Markdown) (--api-url).'),
    ('swirl_live_nodes_detail', '/v1/live/cluster/nodes/detail', 'Read-only deep Kubernetes Node inspector: conditions, taints, kernel/runtime/kubelet versions, and capacity vs allocatable (--api-url).'),
    ('swirl_live_image_tags', '/v1/live/security/image-tags', 'Read-only classification of running container image tags into digest-pinned, semver, or mutable floating tags (--api-url).'),
    ('swirl_live_alerts_delivery', '/v1/live/alerts/delivery', 'Read-only 24h Alertmanager notification delivery and failure rate profiler per integration channel (--api-url).'),
    ('swirl_live_ha_posture', '/v1/live/workloads/ha-posture', 'Read-only Deployment/StatefulSet HA readiness audit: replicas>=2, antiAffinity/topologySpread, and readinessProbe (--api-url).'),
    ('swirl_live_emptydir_audit', '/v1/live/storage/emptydir-audit', 'Read-only audit of running Pod emptyDir volumes for missing sizeLimit and Memory tmpfs risk (--api-url).'),
    ('swirl_live_routing_rate_limits', '/v1/live/routing/rate-limits', 'Read-only 24h Traefik HTTP 401/403 auth-denial and 429 rate-limit hotspots per backend service (--api-url).'),
    ('swirl_live_env_secret_hygiene', '/v1/live/workloads/env-complexity', 'Read-only zero-secret scan of Deployment/StatefulSet env counts and secret-like literal env key hygiene (--api-url).'),
    ('swirl_live_prom_churn', '/v1/live/prometheus/churn', 'Read-only Prometheus TSDB 1h series creation/removal churn rate, head GC count, and symbol table MiB (--api-url).'),
    ('swirl_live_host_time_sync', '/v1/live/host/time-sync', 'Read-only bare-metal NTP/Chrony clock sync verification (sync status, offset ms, and uptime days) (--api-url).'),
    ('swirl_live_executive_pulse', '/v1/live/executive/pulse', 'Read-only ultra-fast Executive Platform Pulse across node pressure, pod readiness, env secret hygiene, and routing integrity (--api-url).'),
    ('swirl_live_container_ports', '/v1/live/routing/container-ports', 'Read-only inventory of exposed container ports and hostPort bypasses across running Pods (--api-url).'),
    ('swirl_live_workload_labels', '/v1/live/workloads/labels-audit', 'Read-only audit of Deployments, StatefulSets, and DaemonSets for standard Kubernetes app/ownership labels (--api-url).'),
    ('swirl_live_host_cpu_breakdown', '/v1/live/host/cpu-breakdown', 'Read-only bare-metal 5m Linux CPU utilization breakdown by mode (user, system, iowait, steal, idle) (--api-url).'),
    ('swirl_live_burst_ratios', '/v1/live/workloads/burst-ratios', 'Read-only detector of containers with extreme CPU or Memory limit-to-request burst ratios (>=4x) (--api-url).'),
    ('swirl_live_audit_velocity', '/v1/live/audit/velocity', 'Read-only durable SQLite audit_events velocity (24h/7d/30d), denied actions, and top action breakdown (--api-url).'),
    ('swirl_live_pdb_safety', '/v1/live/workloads/pdb-safety', 'Read-only PodDisruptionBudget drain safety simulator detecting zero-disruption node drain blockers (--api-url).'),
    ('swirl_live_storage_attachments', '/v1/live/storage/attachments', 'Read-only Longhorn volume attachment states, replica robustness, and backup freshness auditor (--api-url).'),
    ('swirl_live_prom_rule_latency', '/v1/live/prometheus/rule-latency', 'Read-only Prometheus recording & alerting rule group evaluation latency and missed-interval profiler (--api-url).'),
    ('swirl_live_tls_posture', '/v1/live/routing/tls-posture', 'Read-only cluster-wide Ingress TLS termination coverage and Traefik security middleware hygiene audit (--api-url).'),
    ('swirl_live_restart_velocity', '/v1/live/workloads/restart-velocity', 'Read-only 1h and 24h container restart velocity watchdog from Prometheus kube-state-metrics (--api-url).'),
    ('swirl_live_coredns_health', '/v1/live/network/coredns-health', 'Read-only live CoreDNS 5m QPS, rcode breakdown (NOERROR/NXDOMAIN/SERVFAIL), and p99 latency (--api-url).'),
    ('swirl_live_cronjob_collisions', '/v1/live/cronjobs/collisions', 'Read-only CronJob schedule collision detector and Allow concurrencyPolicy deadline audit (--api-url).'),
    ('swirl_live_readonly_rootfs', '/v1/live/security/readonly-rootfs', 'Read-only audit of running containers for readOnlyRootFilesystem, non-root, no-priv-escalation, and seccomp posture (--api-url).'),
    ('swirl_live_host_disk_io', '/v1/live/host/disk-io', 'Read-only bare-metal block device read/write MiB/s throughput, I/O util %, and queue depth (--api-url).'),
    ('swirl_live_startup_probes', '/v1/live/workloads/startup-probes', 'Read-only audit of Deployments and StatefulSets for startupProbe presence and aggressive liveness timings (--api-url).'),
    ('swirl_live_topology_spread', '/v1/live/workloads/topology-spread', 'Read-only audit of multi-replica Deployments and StatefulSets for topologySpreadConstraints and podAntiAffinity (--api-url).'),
    ('swirl_live_alert_mute_intervals', '/v1/live/alerts/mute-intervals', 'Read-only Alertmanager mute_time_intervals, inhibit_rules, and notification throttling audit (--api-url).'),
    ('swirl_live_namespaces_health', '/v1/live/cluster/namespaces-health', 'Read-only Kubernetes namespace lifecycle health, Terminating hang detector, PSS labels, and pod density (--api-url).'),
    ('swirl_live_host_tcp_states', '/v1/live/host/tcp-states', 'Read-only bare-metal Linux TCP socket state breakdown (Established, TIME_WAIT, Orphan, Alloc, retransmits/s) (--api-url).'),
    ('swirl_live_domains_scorecard', '/v1/live/platform/domains-scorecard', 'Read-only 8-domain Swirl Cloud Platform Executive Scorecard (Compute, Storage, Network, Security, Observability, GitOps, Host, Governance) (--api-url).'),
    ('swirl_live_unbounded_containers', '/v1/live/workloads/unbounded', 'Read-only detector for running containers missing CPU/RAM requests or memory limits (--api-url).'),
    ('swirl_live_storage_snapshots', '/v1/live/storage/snapshots-audit', 'Read-only Longhorn snapshot tree depth and disk overhead auditor per volume (--api-url).'),
    ('swirl_live_ingress_conflicts', '/v1/live/routing/ingress-conflicts', 'Read-only detector for duplicate (host, path) Ingress route collisions and missing ingressClassName (--api-url).'),
    ('swirl_live_prom_scrape_latency', '/v1/live/prometheus/scrape-latency', 'Read-only profiler of slowest Prometheus scrape exporters and sample counts per job (--api-url).'),
    ('swirl_live_host_memory_pressure', '/v1/live/host/memory-pressure', 'Read-only bare-metal Linux dirty-page writeback, swap usage, major page faults/s, and PSI memory stall profiler (--api-url).'),
    ('swirl_live_replicaset_debt', '/v1/live/workloads/replicaset-debt', 'Read-only audit of historical zero-replica ReplicaSets contributing to etcd object bloat (--api-url).'),
    ('swirl_live_job_hygiene', '/v1/live/workloads/job-hygiene', 'Read-only audit of batch/v1 Jobs for failed runs, active jobs, and missing ttlSecondsAfterFinished (--api-url).'),
    ('swirl_live_service_selectors', '/v1/live/routing/service-selectors', 'Read-only audit of cluster Services for headless configs, zero-ready backends, and notReady endpoints (--api-url).'),
    ('swirl_live_alertmanager_health', '/v1/live/alerts/engine-health', 'Read-only Alertmanager config-reload health, active/suppressed alert counts, invalid alerts, and active silences (--api-url).'),
    ('swirl_live_host_systemd', '/v1/live/host/systemd-health', 'Read-only bare-metal Linux failed systemd units detector, active unit count, and per-core load average profiler (--api-url).'),
    ('swirl_live_priority_audit', '/v1/live/workloads/priority-audit', 'Read-only audit of PriorityClasses and running Pod preemption protection across namespaces (--api-url).'),
    ('swirl_live_limitranges_audit', '/v1/live/cluster/limitranges-audit', 'Read-only audit of cluster namespaces for LimitRange default container CPU and memory guardrails (--api-url).'),
    ('swirl_live_es_freshness', '/v1/live/vault/es-freshness', 'Read-only ExternalSecret sync freshness, refreshInterval policy, and SecretSynced condition auditor (--api-url).'),
    ('swirl_live_oom_radar', '/v1/live/workloads/oom-radar', 'Read-only top 20 containers closest to memory limits (working_set / limit %) and recent OOMKill radar (--api-url).'),
    ('swirl_live_host_kernel_activity', '/v1/live/host/kernel-activity', 'Read-only bare-metal Linux entropy bits, context switches/s, fork rate/s, interrupts/s, and runnable/blocked processes (--api-url).'),
    ('swirl_live_image_skew', '/v1/live/workloads/image-skew', 'Read-only detector of mixed container image versions running simultaneously inside the same workload (--api-url).'),
    ('swirl_live_pvc_health', '/v1/live/storage/pvc-health', 'Read-only PersistentVolumeClaim health, Bound/Pending/Lost phase, RWX access modes, and claimed GiB per namespace (--api-url).'),
    ('swirl_live_edge_latency', '/v1/live/routing/edge-latency', 'Read-only Traefik edge P50/P95/P99 latency ms and top 10 slowest backend services from Prometheus (--api-url).'),
    ('swirl_live_prom_rules_health', '/v1/live/prometheus/rules-health', 'Read-only audit of all loaded Prometheus alerting & recording rules for evaluation health != ok and firing/pending counts (--api-url).'),
    ('swirl_live_host_thermals_fds', '/v1/live/host/thermals-fds', 'Read-only bare-metal Linux hardware thermal sensors (C) and kernel file-descriptor headroom % (--api-url).'),
    ('swirl_live_node_share', '/v1/live/workloads/node-share', 'Read-only top 20 pods consuming the largest share of cluster allocatable CPU & Memory requests (--api-url).'),
    ('swirl_live_scheduling_pins', '/v1/live/workloads/scheduling-pins', 'Read-only audit of running Pods for hostname nodeSelector pins and custom tolerations affecting portability (--api-url).'),
    ('swirl_live_prom_wal_health', '/v1/live/prometheus/wal-health', 'Read-only Prometheus TSDB WAL corruptions, compaction failures, truncation failures, and storage blocks GiB (--api-url).'),
    ('swirl_live_netpol_matrix', '/v1/live/network/netpol-matrix', 'Read-only per-namespace zero-trust NetworkPolicy Ingress & Egress enforcement matrix (--api-url).'),
    ('swirl_live_gitlab_ci_queue', '/v1/live/gitlab/ci-queue', 'Read-only live GitLab CI pipeline concurrency, pending queue depth, and recent pass-rate telemetry (--api-url).'),
    ('swirl_live_host_namespaces', '/v1/live/security/host-namespaces', 'Read-only CIS 5.2.2-5.2.5 audit of running Pods sharing hostNetwork, hostPID, hostIPC, or privileged containers (--api-url).'),
    ('swirl_live_evictions', '/v1/live/workloads/evictions', 'Read-only audit of Evicted/Failed pods and BestEffort vs Burstable vs Guaranteed QoS classes (--api-url).'),
    ('swirl_live_traefik_entrypoints', '/v1/live/routing/entrypoints', 'Read-only live Traefik entrypoint 5m request throughput and open connections breakdown (--api-url).'),
    ('swirl_live_prom_jobs_up', '/v1/live/prometheus/jobs-up', 'Read-only per-job Prometheus exporter availability matrix (up vs down target counts per job) (--api-url).'),
    ('swirl_live_host_net_stack', '/v1/live/host/net-stack', 'Read-only bare-metal Linux softnet drops, squeeze rate, ARP neighbor count, and sockets used (--api-url).'),
    ('swirl_live_pull_secrets', '/v1/live/security/pull-secrets', 'Read-only zero-secret inventory of imagePullSecrets names referenced by running Pods (--api-url).'),
    ('swirl_live_daemonsets_audit', '/v1/live/workloads/daemonsets-audit', 'Read-only cluster DaemonSet desired-vs-ready node coverage and misscheduled pod auditor (--api-url).'),
    ('swirl_live_statefulsets_audit', '/v1/live/workloads/statefulsets-audit', 'Read-only StatefulSet PVC retention policy (Retain vs Delete) and replica readiness auditor (--api-url).'),
    ('swirl_live_prom_runtime', '/v1/live/prometheus/runtime-health', 'Read-only Prometheus server Go runtime telemetry: goroutines, RSS MiB, GC pause rate, and active queries (--api-url).'),
    ('swirl_live_host_ro_mounts', '/v1/live/host/ro-mounts', 'Read-only bare-metal Linux filesystem read-only remount and device error guard (--api-url).'),
    ('swirl_live_terminating_pods', '/v1/live/workloads/terminating-pods', 'Read-only detector for Pods stuck in Terminating (finalizer hangs) or Pending/Unschedulable state (--api-url).'),
    ('swirl_live_ingress_ports', '/v1/live/routing/ingress-ports', 'Read-only audit of Ingress pathType distributions and named vs numeric service port backends (--api-url).'),
    ('swirl_live_backup_rpo', '/v1/live/storage/backup-rpo', 'Read-only Longhorn BackupVolume freshness and 26-hour off-site backup RPO compliance watchdog (--api-url).'),
    ('swirl_live_prom_rule_groups', '/v1/live/prometheus/rule-groups', 'Read-only Prometheus rule group evaluation interval, duration ms, headroom %, and rule counts (--api-url).'),
    ('swirl_live_host_oom_watchdog', '/v1/live/host/oom-watchdog', 'Read-only bare-metal Linux 7-day kernel OOM-killer watchdog, slab/reclaimable GiB, and kernel stack/page-tables MiB (--api-url).'),
    ('swirl_live_container_states', '/v1/live/workloads/container-states', 'Read-only live containerStatuses triage across all Pods (running, waiting reason, terminated, unready) (--api-url).'),
    ('swirl_live_argocd_sync_policies', '/v1/live/argocd/sync-policies', 'Read-only Argo CD Application sync-policy, OutOfSync drift, and health summary auditor (--api-url).'),
    ('swirl_live_service_affinity', '/v1/live/routing/service-affinity', 'Read-only cluster Service sessionAffinity, internalTrafficPolicy, and IPv4/IPv6 dual-stack auditor (--api-url).'),
    ('swirl_live_am_resources', '/v1/live/alerts/am-resources', 'Read-only Alertmanager server RSS MiB, Go goroutines, cluster members, and HTTP request rate (--api-url).'),
    ('swirl_live_host_cpu_freq', '/v1/live/host/cpu-freq', 'Read-only bare-metal Linux live CPU frequency MHz vs turbo max and 24h hardware thermal throttle watchdog (--api-url).'),
    ('swirl_live_pull_errors', '/v1/live/workloads/pull-errors', 'Read-only Warning event forensics for ErrImagePull, ImagePullBackOff, FailedScheduling, FailedMount, and probe failures (--api-url).'),
    ('swirl_live_deployments_health', '/v1/live/workloads/deployments-health', 'Read-only cluster Deployment unavailable replicas, paused rollouts, and outdated generation auditor (--api-url).'),
    ('swirl_live_backups_inventory', '/v1/live/storage/backups-inventory', 'Read-only Longhorn Backup object inventory: Completed vs Failed counts, volumes backed up, and stored GiB (--api-url).'),
    ('swirl_live_prom_query_errors', '/v1/live/prometheus/query-errors', 'Read-only Prometheus 24h query volume, HTTP 5xx errors, and on-disk TSDB retention span in days (--api-url).'),
    ('swirl_live_host_clocksource', '/v1/live/host/clocksource', 'Read-only bare-metal Linux active kernel clocksource (tsc vs hpet), kernel release, arch, and OS identity (--api-url).'),
    ('swirl_live_cpu_utilization', '/v1/live/finops/cpu-utilization', 'Read-only top 20 CPU-consuming containers with live 5m cores vs CPU request utilization % (--api-url).'),
    ('swirl_live_pod_net_errors', '/v1/live/network/pod-errors', 'Read-only 24-hour per-pod container network receive/transmit error and packet drop watchdog (--api-url).'),
    ('swirl_live_k3s_overhead', '/v1/live/cluster/k3s-overhead', 'Read-only K3s API server RSS memory, Go goroutines, and total stored etcd/kine object count (--api-url).'),
    ('swirl_live_ns_topology', '/v1/live/network/ns-topology', 'Read-only per-namespace network topology density summary fusing Pods, Services, Ingresses, and NetworkPolicies (--api-url).'),
    ('swirl_live_host_disk_headroom', '/v1/live/host/disk-headroom', 'Read-only bare-metal physical mountpoint free GiB, used %, and 30-day linear exhaustion forecast (--api-url).'),
    ('swirl_live_mem_utilization', '/v1/live/finops/mem-utilization', 'Read-only top 20 memory-consuming containers with live working-set MiB vs memory request utilization % (--api-url).'),
    ('swirl_live_volume_snapshots', '/v1/live/storage/volume-snapshots', 'Read-only inventory of CSI VolumeSnapshot objects across namespaces with readyToUse status and restoreSize (--api-url).'),
    ('swirl_live_quotas_saturation', '/v1/live/quotas/saturation', 'Read-only ResourceQuota used/hard % calculator across all tracked dimensions flagging >=80% saturation (--api-url).'),
    ('swirl_live_alert_notify_latency', '/v1/live/alerts/notify-latency', 'Read-only Alertmanager 24-hour notification delivery P95 latency ms, sent count, and failure rate (--api-url).'),
    ('swirl_live_platform_manifest', '/v1/live/platform/manifest', 'Read-only SHA-256 signed Swirl Cloud Enterprise Platform Manifest with live resource totals and 495 OpenAPI / 305 MCP surface (--api-url).'),
    ('swirl_live_uid_audit', '/v1/live/security/uid-audit', 'Read-only audit of running containers for explicit runAsUser=0 root execution vs non-zero UIDs (--api-url).'),
    ('swirl_live_probe_timeouts', '/v1/live/workloads/probe-timeouts', 'Read-only detector for livenessProbe/readinessProbe using fragile 1-second timeoutSeconds defaults (--api-url).'),
    ('swirl_live_storage_engines', '/v1/live/storage/engine-versions', 'Read-only verifier of Longhorn volume engine image consistency across all cluster volumes (--api-url).'),
    ('swirl_live_prom_metric_families', '/v1/live/prometheus/metric-families', 'Read-only top 15 highest-cardinality Prometheus metric families consuming TSDB memory and storage (--api-url).'),
    ('swirl_live_host_ephemeral_ports', '/v1/live/host/ephemeral-ports', 'Read-only bare-metal Linux IPv4 packet rate, conntrack saturation %, and UDP socket usage (--api-url).'),
    ('swirl_live_pull_policy_summary', '/v1/live/workloads/pull-policy-summary', 'Read-only classification of running containers by imagePullPolicy (IfNotPresent / Always / Never) per namespace (--api-url).'),
    ('swirl_live_wildcard_hosts', '/v1/live/routing/wildcard-hosts', 'Read-only audit of cluster Ingresses for wildcard hostnames and empty catch-all host rules (--api-url).'),
    ('swirl_live_prom_scrape_pools', '/v1/live/prometheus/scrape-pools', 'Read-only Prometheus scrape pool target counts per scrape_job (--api-url).'),
    ('swirl_live_host_commit_ratio', '/v1/live/host/commit-ratio', 'Read-only bare-metal Linux virtual memory Committed_AS vs CommitLimit ratio % and MemAvailable GiB (--api-url).'),
    ('swirl_live_platform_seal', '/v1/live/platform/seal-500', 'Read-only SHA-256 Swirl Cloud 505-OpenAPI / 315-MCP Enterprise Readiness Seal across all live platform subsystems (--api-url).'),
    ('swirl_live_workqueues', '/v1/live/cluster/workqueues', 'Read-only top 15 Kubernetes controller workqueue depth, 5m retry rate, and reconciliation add rate (--api-url).'),
    ('swirl_live_seccomp_audit', '/v1/live/security/seccomp-audit', 'Read-only per-namespace container seccompProfile compliance matrix (RuntimeDefault / Localhost / Unconfined / Unset) (--api-url).'),
    ('swirl_live_cronjob_freshness', '/v1/live/cronjobs/freshness', 'Read-only active CronJob lastScheduleTime, lastSuccessfulTime age (hours), and never-succeeded detector (--api-url).'),
    ('swirl_live_routing_status_mix', '/v1/live/routing/status-mix', 'Read-only 24-hour Traefik edge HTTP status class distribution (2xx / 3xx / 4xx / 5xx) and availability % (--api-url).'),
    ('swirl_live_host_swap_activity', '/v1/live/host/swap-activity', 'Read-only bare-metal Linux swap usage, 5m page-in/page-out rate, and page-fault activity watchdog (--api-url).'),
    ('swirl_live_ephemeral_limits', '/v1/live/storage/ephemeral-limits', 'Read-only audit of running Pod containers for explicit ephemeral-storage requests and limits (--api-url).'),
    ('swirl_live_automount_sa', '/v1/live/security/automount-sa', 'Read-only per-namespace Pod automountServiceAccountToken=false hardening audit (--api-url).'),
    ('swirl_live_rollout_params', '/v1/live/workloads/rollout-params', 'Read-only Deployment RollingUpdate maxUnavailable and maxSurge zero-downtime safety audit (--api-url).'),
    ('swirl_live_silences_forecast', '/v1/live/alerts/silences-forecast', 'Read-only Alertmanager active/pending/expired silence breakdown and 24-hour expiration forecast (--api-url).'),
    ('swirl_live_host_interrupts', '/v1/live/host/interrupts', 'Read-only bare-metal Linux CPU IRQ/SoftIRQ overhead % and top SoftIRQ vector rates (--api-url).'),
    ('swirl_live_lifecycle_hooks', '/v1/live/workloads/lifecycle-hooks', 'Read-only audit of Deployments & StatefulSets for preStop/postStart hooks and custom grace periods (--api-url).'),
    ('swirl_live_host_aliases', '/v1/live/network/host-aliases', 'Read-only audit of running Pods for custom /etc/hosts hostAliases, dnsPolicy, and dnsConfig overrides (--api-url).'),
    ('swirl_live_storage_security', '/v1/live/storage/volume-security', 'Read-only Longhorn volume encryption-at-rest, accessMode (RWO/RWX), and dataLocality posture audit (--api-url).'),
    ('swirl_live_cpu_throttling_top', '/v1/live/finops/cpu-throttling-top', 'Read-only top 20 CPU-throttled containers (5m CFS throttled periods %) from Prometheus (--api-url).'),
    ('swirl_live_host_disk_latency', '/v1/live/host/disk-latency', 'Read-only bare-metal physical block device read/write await latency (ms) and IOPS profiler (--api-url).'),
    ('swirl_live_node_affinity', '/v1/live/workloads/node-affinity', 'Read-only Pod nodeAffinity, podAffinity, podAntiAffinity, runtimeClassName, and schedulerName constraint inspector (--api-url).'),
    ('swirl_live_ingress_annotations', '/v1/live/network/ingress-annotations', 'Read-only Ingress Traefik middleware, auth-protection, entrypoint, and cert-manager issuer annotation audit (--api-url).'),
    ('swirl_live_pvc_resize_readiness', '/v1/live/storage/pvc-resize-readiness', 'Read-only PVC online volume-expansion readiness (StorageClass.allowVolumeExpansion) and pending resize audit (--api-url).'),
    ('swirl_live_mem_saturation_top', '/v1/live/finops/mem-saturation-top', 'Read-only FinOps top 20 containers by memory limit saturation % with WorkingSet vs RSS vs PageCache MiB split (--api-url).'),
    ('swirl_live_host_tcp_errors', '/v1/live/host/tcp-errors', 'Read-only bare-metal Linux 1h TCP retransmits, listen overflows/drops, timeouts, and UDP error watchdog (--api-url).'),
    ('swirl_live_env_sources', '/v1/live/workloads/env-sources', 'Read-only zero-secret container env/envFrom provenance audit (secretRef, configMapRef, fieldRef vs inline literals) (--api-url).'),
    ('swirl_live_endpoints_health', '/v1/live/network/endpoints-health', 'Read-only Kubernetes Endpoints address readiness & fan-out matrix (ready vs notReady IPs and SPOF vs HA services) (--api-url).'),
    ('swirl_live_pvc_utilization', '/v1/live/storage/pvc-utilization', 'Read-only live PVC disk usage % and inode saturation across all mounted PersistentVolumeClaims (--api-url).'),
    ('swirl_live_metrics_health', '/v1/live/observability/metrics-health', 'Read-only observability stack memory footprint, active Prometheus series per GiB RAM, and scrape health (--api-url).'),
    ('swirl_live_host_io_bandwidth', '/v1/live/host/io-bandwidth', 'Read-only bare-metal physical block device 5m Read/Write MiB/s throughput and merged I/O operations profiler (--api-url).'),
    ('swirl_live_image_pull_times', '/v1/live/workloads/image-pull-times', 'Read-only container image pull event cache-hit ratio and slowest recent pull durations from Pulled events (--api-url).'),
    ('swirl_live_pod_capabilities_summary', '/v1/live/security/pod-capabilities-summary', 'Read-only per-namespace 5-point PSS-Restricted container hardening compliance matrix (--api-url).'),
    ('swirl_live_pv_reclaim_audit', '/v1/live/storage/pv-reclaim-audit', 'Read-only Longhorn volume replica redundancy, robustness health, and detached orphan detector (--api-url).'),
    ('swirl_live_scrape_cardinality', '/v1/live/observability/scrape-cardinality', 'Read-only Prometheus per-job active samples scraped, samples/target ratio, and ingestion share % (--api-url).'),
    ('swirl_live_host_tcp_buffers', '/v1/live/host/tcp-buffers', 'Read-only bare-metal Linux socket allocations, TIME_WAIT pool, dirty/writeback MiB, and open FDs (--api-url).'),
    ('swirl_live_pod_qos_matrix', '/v1/live/workloads/pod-qos-matrix', 'Read-only per-namespace Pod QoS class matrix (Guaranteed, Burstable, BestEffort) for OOM-eviction protection (--api-url).'),
    ('swirl_live_probe_coverage_matrix', '/v1/live/workloads/probe-coverage-matrix', 'Read-only per-namespace container livenessProbe, readinessProbe, and startupProbe coverage matrix (--api-url).'),
    ('swirl_live_ingress_tls_secrets', '/v1/live/network/ingress-tls-secrets', 'Read-only zero-secret mapping of Ingress hosts to tls[].secretName and unencrypted host detector (--api-url).'),
    ('swirl_live_cpu_saturation_top', '/v1/live/finops/cpu-saturation-top', 'Read-only FinOps top 20 containers by 5m CPU limit saturation % and request utilization % (--api-url).'),
    ('swirl_live_host_cpu_load_balance', '/v1/live/host/cpu-load-balance', 'Read-only bare-metal per-CPU-core 5m utilization balance and hot-core skew profiler (--api-url).'),
    ('swirl_live_pod_ages', '/v1/live/workloads/pod-ages', 'Read-only running Pod uptime age profiler detecting freshly churned (<1h) and stale (>30d) pods (--api-url).'),
    ('swirl_live_container_images_inventory', '/v1/live/workloads/container-images-inventory', 'Read-only deduplicated fleet container image SBOM inventory with pod counts, registries, and digest flags (--api-url).'),
    ('swirl_live_ingress_backends_audit', '/v1/live/network/ingress-backends-audit', 'Read-only end-to-end Ingress -> Service -> Endpoints ready IP count route health matrix (--api-url).'),
    ('swirl_live_namespace_cost_split', '/v1/live/finops/namespace-cost-split', 'Read-only FinOps live per-namespace CPU + RAM actual utilization share and blended chargeback % (--api-url).'),
    ('swirl_live_host_kernel_pressure', '/v1/live/host/kernel-pressure', 'Read-only bare-metal Linux PSI (Pressure Stall Information) 5m CPU, Memory, and I/O stall watchdog (--api-url).'),
    ('swirl_live_container_resources_gap', '/v1/live/workloads/container-resources-gap', 'Read-only per-namespace container CPU/Memory requests and limits completeness matrix (--api-url).'),
    ('swirl_live_hostpath_volumes', '/v1/live/security/hostpath-volumes', 'Read-only CIS 5.2.x Pod hostPath volume, writable mount, and sensitive host path scanner (--api-url).'),
    ('swirl_live_service_ports_matrix', '/v1/live/network/service-ports-matrix', 'Read-only cluster Service type, headless, NodePort/LB exposure, and named vs unnamed port hygiene matrix (--api-url).'),
    ('swirl_live_prom_targets_latency', '/v1/live/observability/prom-targets-latency', 'Read-only Prometheus per-job max/avg scrape_duration_seconds and scrape_series_added profiler (--api-url).'),
    ('swirl_live_host_network_errors', '/v1/live/host/network-errors', 'Read-only bare-metal physical NIC 24h RX/TX errors, packet drops, and carrier status watchdog (--api-url).'),
    ('swirl_live_pod_dns_config', '/v1/live/workloads/pod-dns-config', 'Read-only Pod dnsPolicy, ndots tuning, and custom dnsConfig audit to reduce CoreDNS amplification (--api-url).'),
    ('swirl_live_pod_user_groups', '/v1/live/security/pod-user-groups', 'Read-only Pod fsGroup, OnRootMismatch policy, runAsGroup, and explicit root GID=0 audit (--api-url).'),
    ('swirl_live_pvc_access_modes', '/v1/live/storage/pvc-access-modes', 'Read-only PVC aggregation by StorageClass, AccessMode (RWO/RWX/ROX), VolumeMode, and claimed GiB (--api-url).'),
    ('swirl_live_prom_wal_compactions', '/v1/live/observability/prom-wal-compactions', 'Read-only Prometheus TSDB compaction count, failure rate, duration, loaded blocks, and query concurrency (--api-url).'),
    ('swirl_live_platform_seal_550', '/v1/live/platform/seal-550', 'Read-only SHA-256 executive readiness seal attesting 550+ OpenAPI paths, 360+ live MCP tools, and 203-audit Hub (--api-url).'),
    ('swirl_live_pod_restart_history', '/v1/live/workloads/pod-restart-history', 'Read-only forensic ledger of lifetime container restart counts and lastState.terminated reasons/exitCodes (--api-url).'),
    ('swirl_live_pod_volume_types', '/v1/live/workloads/pod-volume-types', 'Read-only cluster-wide Pod volume source type distribution (PVC, ConfigMap, Secret, Projected, EmptyDir, HostPath, CSI) (--api-url).'),
    ('swirl_live_pod_readiness_gates', '/v1/live/security/pod-readiness-gates', 'Read-only Pod lifecycle conditions (PodScheduled, Initialized, ContainersReady, Ready) and custom readinessGates triage (--api-url).'),
    ('swirl_live_pod_memory_headroom', '/v1/live/finops/pod-memory-headroom', 'Read-only FinOps top 20 over-provisioned containers by reclaimable RAM slack (request minus working-set MiB) (--api-url).'),
    ('swirl_live_host_memory_allocator', '/v1/live/host/memory-allocator', 'Read-only bare-metal Linux /proc/meminfo allocator breakdown (AnonPages, Cached, Buffers, Slab, PageTables, Shmem GiB) (--api-url).'),
    ('swirl_live_container_probes_detail', '/v1/live/workloads/container-probes-detail', 'Read-only container probe handler mix (httpGet, tcpSocket, exec, grpc) and aggressive <=5s period profiler (--api-url).'),
    ('swirl_live_pod_sysctls_ipc', '/v1/live/security/pod-sysctls-ipc', 'Read-only CIS 5.2 audit for Pod sysctls, shareProcessNamespace, unmasked procMount, and allowPrivilegeEscalation (--api-url).'),
    ('swirl_live_ingress_classes', '/v1/live/network/ingress-classes', 'Read-only IngressClass distribution, deprecated kubernetes.io/ingress.class annotation detector, and path rule totals (--api-url).'),
    ('swirl_live_pod_cpu_headroom', '/v1/live/finops/pod-cpu-headroom', 'Read-only FinOps top 20 over-provisioned containers by reclaimable CPU slack (request minus 5m usage millicores) (--api-url).'),
    ('swirl_live_host_context_switches', '/v1/live/host/context-switches', 'Read-only bare-metal Linux scheduler profiler (context switches/s, forks/s, running/blocked procs, load-per-core) (--api-url).'),
    ('swirl_live_container_args_audit', '/v1/live/workloads/container-args-audit', 'Read-only zero-secret audit of container command overrides and sh -c/bash -c shell-wrapper SIGTERM risks (--api-url).'),
    ('swirl_live_networkpolicy_coverage_detail', '/v1/live/security/networkpolicy-coverage-detail', 'Read-only per-namespace Zero-Trust default-deny-ingress and default-deny-egress NetworkPolicy verification (--api-url).'),
    ('swirl_live_longhorn_jobs_health', '/v1/live/storage/longhorn-jobs-health', 'Read-only Longhorn BackupVolume stored GiB, lastBackupAt, and backup target error flags (--api-url).'),
    ('swirl_live_prom_targets_health_summary', '/v1/live/observability/prom-targets-health-summary', 'Read-only Prometheus per-job sample relabeling drop ratio (scraped vs post_relabeling) and up/down summary (--api-url).'),
    ('swirl_live_host_disk_space_trends', '/v1/live/host/disk-space-trends', 'Read-only bare-metal physical mountpoint 24h disk growth delta (GiB/day) and days-to-85%-full forecaster (--api-url).'),
    ('swirl_live_pod_termination_grace', '/v1/live/workloads/pod-termination-grace', 'Read-only Pod terminationGracePeriodSeconds audit (0s SIGKILL risk, <30s short, 30s default, >30s extended drain) (--api-url).'),
    ('swirl_live_deployment_replicas_audit', '/v1/live/workloads/deployment-replicas-audit', 'Read-only Deployment replica tier (0 dormant, 1 single-replica, >=2 HA) and paused/unready audit (--api-url).'),
    ('swirl_live_pvc_orphan_claims', '/v1/live/storage/pvc-orphan-claims', 'Read-only unmounted/orphaned PersistentVolumeClaim FinOps detector cross-joined with running Pod mounts (--api-url).'),
    ('swirl_live_prom_series_churn', '/v1/live/observability/prom-series-churn', 'Read-only Prometheus TSDB 24h series creation/removal churn, head chunks, and symbol table MiB profiler (--api-url).'),
    ('swirl_live_host_uptime_boot_audit', '/v1/live/host/uptime-boot-audit', 'Read-only bare-metal host uptime days, ISO boot timestamp, kernel release, and >90d reboot-drift audit (--api-url).'),
    ('swirl_live_pod_phase_summary', '/v1/live/workloads/pod-phase-summary', 'Read-only per-namespace Pod phase breakdown (Running, Pending, Succeeded, Failed) and container readiness counts (--api-url).'),
    ('swirl_live_pod_image_digests', '/v1/live/security/pod-image-digests', 'Read-only per-namespace supply-chain audit of immutable @sha256: digest-pinned container images vs mutable tags (--api-url).'),
    ('swirl_live_ingress_hosts_inventory', '/v1/live/network/ingress-hosts-inventory', 'Read-only public attack-surface directory of all exposed Ingress FQDNs with apex domains, TLS & path counts (--api-url).'),
    ('swirl_live_prom_alert_rules_summary', '/v1/live/observability/prom-alert-rules-summary', 'Read-only Prometheus alerting vs recording rule inventory, severity breakdown, and firing/pending states (--api-url).'),
    ('swirl_live_host_cpu_steal_iowait', '/v1/live/host/cpu-steal-iowait', 'Read-only bare-metal 1h sustained CPU mode breakdown (user, system, iowait, steal, irq, softirq, idle %) (--api-url).'),
    ('swirl_live_pod_annotations_audit', '/v1/live/workloads/pod-annotations-audit', 'Read-only Pod observability, restart-trigger, checksum, and deprecated alpha seccomp annotations audit (--api-url).'),
    ('swirl_live_statefulset_storage_audit', '/v1/live/workloads/statefulset-storage-audit', 'Read-only StatefulSet podManagementPolicy, updateStrategy, headless serviceName, and volumeClaimTemplates audit (--api-url).'),
    ('swirl_live_externalsecrets_stores', '/v1/live/security/externalsecrets-stores', 'Read-only ExternalSecret SecretStore/ClusterSecretStore binding, sync health, and refreshInterval matrix (--api-url).'),
    ('swirl_live_namespace_requests_vs_limits', '/v1/live/finops/namespace-requests-vs-limits', 'Read-only FinOps per-namespace CPU and Memory Limits-to-Requests burst overcommit multiplier matrix (--api-url).'),
    ('swirl_live_host_disk_inodes_detail', '/v1/live/host/disk-inodes-detail', 'Read-only bare-metal physical mountpoint inode capacity, used/free counts, and exhaustion guard (--api-url).'),
    ('swirl_live_daemonset_tolerations', '/v1/live/workloads/daemonset-tolerations', 'Read-only DaemonSet updateStrategy, hostNetwork usage, and node-taint toleration breadth audit (--api-url).'),
    ('swirl_live_pod_serviceaccount_usage', '/v1/live/security/pod-serviceaccount-usage', "Read-only Pod ServiceAccount identity ranking and dedicated vs shared 'default' SA audit (--api-url)."),
    ('swirl_live_ingress_path_types', '/v1/live/network/ingress-path-types', 'Read-only Ingress HTTP pathType (Prefix/Exact/ImplementationSpecific) and deep-path audit (--api-url).'),
    ('swirl_live_prom_scrape_targets_by_ns', '/v1/live/observability/prom-scrape-targets-by-ns', 'Read-only Prometheus scraped target availability and sample volume grouped by Kubernetes namespace (--api-url).'),
    ('swirl_live_host_network_throughput_1h', '/v1/live/host/network-throughput-1h', 'Read-only bare-metal physical NIC 1h sustained RX/TX Mbps and 24h total GiB transferred profiler (--api-url).'),
    ('swirl_live_cronjob_history_limits', '/v1/live/workloads/cronjob-history-limits', 'Read-only CronJob history retention limits, concurrencyPolicy, and suspend status audit (--api-url).'),
    ('swirl_live_pod_apparmor_selinux', '/v1/live/security/pod-apparmor-selinux', 'Read-only Linux Security Module (AppArmor, SELinux, Seccomp) and privileged container audit (--api-url).'),
    ('swirl_live_storageclass_parameters', '/v1/live/storage/storageclass-parameters', 'Read-only Kubernetes StorageClass provisioner, reclaimPolicy, bindingMode, expansion, and default class audit (--api-url).'),
    ('swirl_live_cluster_utilization_summary', '/v1/live/finops/cluster-utilization-summary', 'Read-only executive FinOps funnel comparing Allocatable vs Requested vs Actual Live CPU cores & RAM GiB (--api-url).'),
    ('swirl_live_platform_seal_400_mcp', '/v1/live/platform/seal-400-mcp', 'Read-only tamper-evident SHA-256 executive readiness seal attesting 400+ live MCP tools & 590+ OpenAPI paths (--api-url).'),
    ('swirl_live_pod_init_containers', '/v1/live/workloads/pod-init-containers', 'Read-only Pod initContainers, K8s native sidecar initContainers (restartPolicy=Always), and init failures audit (--api-url).'),
    ('swirl_live_namespace_quotas_limitranges', '/v1/live/security/namespace-quotas-limitranges', 'Read-only namespace ResourceQuota and LimitRange governance guardrail coverage matrix (--api-url).'),
    ('swirl_live_service_clusterips', '/v1/live/network/service-clusterips', 'Read-only Service ClusterIP CIDR allocations, ipFamilyPolicy, ExternalName, and externalTrafficPolicy audit (--api-url).'),
    ('swirl_live_prom_targets_down_history', '/v1/live/observability/prom-targets-down-history', 'Read-only Prometheus 24h scrape target availability SLA (avg_over_time(up[24h])) per scrape job (--api-url).'),
    ('swirl_live_host_kernel_limits', '/v1/live/host/kernel-limits', 'Read-only bare-metal Linux kernel ceilings (conntrack, file descriptors, entropy pool) vs current usage (--api-url).'),
    ('swirl_live_pod_ephemeral_containers', '/v1/live/workloads/pod-ephemeral-containers', 'Read-only security watchdog scanning running Pods for active or historical kubectl-debug ephemeralContainers (--api-url).'),
    ('swirl_live_pod_host_ipc_pid_net', '/v1/live/security/pod-host-ipc-pid-net', 'Read-only per-namespace hostNetwork, hostPID, and hostIPC isolation matrix with app-namespace leak guard (--api-url).'),
    ('swirl_live_longhorn_snapshot_sizes', '/v1/live/storage/longhorn-snapshot-sizes', 'Read-only Longhorn Snapshot CRDs aggregated by volume, size GiB, and userCreated vs system snapshots (--api-url).'),
    ('swirl_live_prom_wal_size', '/v1/live/observability/prom-wal-size', 'Read-only Prometheus TSDB disk blocks GiB, retention time-span days, and WAL corruption status profiler (--api-url).'),
    ('swirl_live_platform_seal_600', '/v1/live/platform/seal-600', 'Read-only tamper-evident SHA-256 executive readiness seal attesting 600+ OpenAPI 3.1 paths & 410+ live MCP tools (--api-url).'),
    ('swirl_live_pod_node_distribution', '/v1/live/workloads/pod-node-distribution', 'Read-only active Pod count per Node vs kubelet allocatable.pods ceiling and free pod slot headroom (--api-url).'),
    ('swirl_live_pod_privileged_escalation', '/v1/live/security/pod-privileged-escalation', 'Read-only CIS 5.2.5 per-namespace audit of explicit allowPrivilegeEscalation=false container hardening (--api-url).'),
    ('swirl_live_networkpolicy_selectors', '/v1/live/network/networkpolicy-selectors', 'Read-only Zero-Trust NetworkPolicy ipBlock rules, wide 0.0.0.0/0 CIDR detector, and namespaceSelector counts (--api-url).'),
    ('swirl_live_namespace_pod_density', '/v1/live/finops/namespace-pod-density', 'Read-only FinOps average live mCPU and MiB working-set footprint per running Pod grouped by namespace (--api-url).'),
    ('swirl_live_host_vmstat_paging', '/v1/live/host/vmstat-paging', 'Read-only bare-metal Linux virtual memory paging profiler (5m page faults, major faults, pgpgin/pgpgout, active RAM %) (--api-url).'),
    ('swirl_live_pod_restart_policies', '/v1/live/workloads/pod-restart-policies', 'Read-only active Pod controller ownerKind (ReplicaSet, StatefulSet, DaemonSet, Job, Standalone) & restartPolicy audit (--api-url).'),
    ('swirl_live_pod_readonly_mounts', '/v1/live/security/pod-readonly-mounts', 'Read-only per-namespace audit of readOnly vs writable volumeMounts across running containers (--api-url).'),
    ('swirl_live_longhorn_volume_frontends', '/v1/live/storage/longhorn-volume-frontends', 'Read-only Longhorn volume provisioned vs actual thin-provisioned GiB space savings and staleReplicaTimeout audit (--api-url).'),
    ('swirl_live_prom_alertmanager_status', '/v1/live/observability/prom-alertmanager-status', 'Read-only Prometheus Alertmanager discovery status, active endpoints, and 24h dropped alert batch watchdog (--api-url).'),
    ('swirl_live_host_disk_queue_utilization', '/v1/live/host/disk-queue-utilization', 'Read-only bare-metal physical block device 5m busy utilization % and live in-flight I/O queue depth watchdog (--api-url).'),
    ('swirl_live_pod_automount_tokens', '/v1/live/workloads/pod-automount-tokens', 'Read-only Pod projected serviceAccountToken volumes, expirationSeconds, and zero-token hardening audit (--api-url).'),
    ('swirl_live_replicaset_active_summary', '/v1/live/workloads/replicaset-active-summary', 'Read-only per-namespace breakdown of active ReplicaSets vs retained zero-replica historical ReplicaSets (--api-url).'),
    ('swirl_live_ingress_tls_versions', '/v1/live/network/ingress-tls-versions', 'Read-only Ingress Traefik middleware security capabilities (security/HSTS, rate/upload limits, SSO/auth, rewrites) (--api-url).'),
    ('swirl_live_pod_network_io_top', '/v1/live/finops/pod-network-io-top', 'Read-only FinOps top 20 network-heavy Kubernetes pods by 5m RX + TX KiB/s throughput (--api-url).'),
    ('swirl_live_host_cpu_temperatures_power', '/v1/live/host/cpu-temperatures-power', 'Read-only bare-metal hardware thermal sensors (node_hwmon_temp_celsius) and thermal headroom matrix (--api-url).'),
    ('swirl_live_job_completions_audit', '/v1/live/workloads/job-completions-audit', 'Read-only Kubernetes Job active/succeeded/failed state, ttlSecondsAfterFinished, and activeDeadlineSeconds audit (--api-url).'),
    ('swirl_live_pod_runas_nonroot', '/v1/live/security/pod-runas-nonroot', 'Read-only CIS 5.2.6 per-namespace audit of runAsNonRoot=true enforcement across running containers (--api-url).'),
    ('swirl_live_ingress_default_backends', '/v1/live/network/ingress-default-backends', 'Read-only Ingress catch-all defaultBackend, hostless rule, and multi-Ingress shared FQDN detector (--api-url).'),
    ('swirl_live_prom_http_requests', '/v1/live/observability/prom-http-requests', 'Read-only Prometheus HTTP API 24h request volume and 5xx error rate grouped by handler endpoint (--api-url).'),
    ('swirl_live_host_time_ntp_drift', '/v1/live/host/time-ntp-drift', 'Read-only bare-metal Linux Chrony/NTP clock sync status, offset ms, estimated error, and max error watchdog (--api-url).'),
    ('swirl_live_pod_pull_secrets_audit', '/v1/live/workloads/pod-pull-secrets-audit', 'Read-only zero-secret audit of Pod imagePullSecrets references per namespace (names only, never Secret data) (--api-url).'),
    ('swirl_live_pod_capabilities_drop_all', '/v1/live/security/pod-capabilities-drop-all', "Read-only CIS 5.2.7/5.2.9 per-namespace audit of capabilities.drop=['ALL'] and elevated capabilities.add (--api-url)."),
    ('swirl_live_pvc_storageclass_usage', '/v1/live/storage/pvc-storageclass-usage', 'Read-only per-namespace PVC claimed GiB and Bound/Pending storage chargeback matrix (--api-url).'),
    ('swirl_live_namespace_limits_efficiency', '/v1/live/finops/namespace-limits-efficiency', 'Read-only FinOps per-namespace actual 5m CPU & Memory usage as % of configured container limits (--api-url).'),
    ('swirl_live_host_cpu_frequency_governor', '/v1/live/host/cpu-frequency-governor', 'Read-only bare-metal CPU scaling frequency (MHz), turbo max envelope, and 24h hardware thermal throttle watchdog (--api-url).'),
    ('swirl_live_platform_seal_loop_500', '/v1/live/platform/seal-loop-500', 'Read-only tamper-evident SHA-256 executive landmark seal attesting Loop 500, 630+ OpenAPI 3.1 paths, 440+ live MCP tools & 283-audit Hub (--api-url).'),
    ('swirl_live_pod_startup_readiness', '/v1/live/workloads/pod-startup-readiness', 'Read-only Pod startup-to-Ready transition latency profiler (p50/p95/max seconds & slowest booting pods) (--api-url).'),
    ('swirl_live_pod_seccomp_runtime_default', '/v1/live/security/pod-seccomp-runtime-default', 'Read-only CIS 5.7.2 per-namespace effective Seccomp profile matrix resolving container + pod inheritance (--api-url).'),
    ('swirl_live_longhorn_replica_locality', '/v1/live/storage/longhorn-replica-locality', 'Read-only Longhorn volume dataLocality, frontend mode, replica count & staleReplicaTimeout hygiene audit (--api-url).'),
    ('swirl_live_prom_tsdb_head_efficiency', '/v1/live/observability/prom-tsdb-head-efficiency', 'Read-only Prometheus TSDB head memory efficiency (KiB/series, chunks/series, RSS MiB & 1h samples appended) (--api-url).'),
    ('swirl_live_pod_termination_message_audit', '/v1/live/workloads/pod-termination-message-audit', 'Read-only container terminationMessagePolicy (FallbackToLogsOnError vs File) per-namespace hygiene audit (--api-url).'),
    ('swirl_live_pod_readonly_rootfs_by_ns', '/v1/live/security/pod-readonly-rootfs-by-ns', 'Read-only CIS 5.2.4 per-namespace readOnlyRootFilesystem=true compliance matrix (--api-url).'),
    ('swirl_live_service_endpoints_balance', '/v1/live/network/service-endpoints-balance', 'Read-only Service load-balancing health matrix (HA multi-endpoint vs SPOF vs zero-endpoint) (--api-url).'),
    ('swirl_live_pod_disk_io_top', '/v1/live/finops/pod-disk-io-top', 'Read-only FinOps Top 20 disk I/O read+write bandwidth pods (5m KiB/s) via Prometheus (--api-url).'),
    ('swirl_live_host_memory_fragmentation_numa', '/v1/live/host/memory-fragmentation-numa', 'Read-only bare-metal Linux kernel memory regions (Mapped, VmallocUsed, KernelStack, Unevictable & Mlocked MiB) (--api-url).'),
    ('swirl_live_pod_resource_requests_efficiency', '/v1/live/workloads/pod-resource-requests-efficiency', 'Read-only per-namespace K8s Pod spec CPU/RAM requests & limits totals and missing-requests audit (--api-url).'),
    ('swirl_live_pod_host_ports_audit', '/v1/live/security/pod-host-ports-audit', 'Read-only CIS hostPort network-bypass scanner across running pods (--api-url).'),
    ('swirl_live_pvc_volume_modes_audit', '/v1/live/storage/pvc-volume-modes-audit', 'Read-only PVC volumeMode (Filesystem vs Block), StorageClass and online resize condition audit (--api-url).'),
    ('swirl_live_prom_rule_eval_failures', '/v1/live/observability/prom-rule-eval-failures', 'Read-only Prometheus 24h rule evaluation failures, missed iterations & slowest rule-group durations (--api-url).'),
    ('swirl_live_host_filesystem_readonly_errors', '/v1/live/host/filesystem-readonly-errors', 'Read-only bare-metal physical mountpoint read-only remount, device-error & file-descriptor watchdog (--api-url).'),
    ('swirl_live_deployment_progress_deadlines', '/v1/live/workloads/deployment-progress-deadlines', 'Read-only Deployment revisionHistoryLimit, progressDeadlineSeconds & minReadySeconds rollout hygiene audit (--api-url).'),
    ('swirl_live_pod_privileged_containers_audit', '/v1/live/security/pod-privileged-containers-audit', 'Read-only CIS 5.2.1 explicit privileged=true scanner across running containers & initContainers (--api-url).'),
    ('swirl_live_ingress_backend_ports', '/v1/live/network/ingress-backend-ports', 'Read-only Ingress backend service port references (named vs numeric) and path density per namespace (--api-url).'),
    ('swirl_live_namespace_memory_rss_vs_cache', '/v1/live/finops/namespace-memory-rss-vs-cache', 'Read-only FinOps per-namespace live container memory split: active RSS heap vs reclaimable page cache MiB (--api-url).'),
    ('swirl_live_host_network_tcp_retransmits_detail', '/v1/live/host/network-tcp-retransmits-detail', 'Read-only bare-metal Linux 5m TCP retransmit ratio %, 24h TCP InErrs, Timeouts, ListenOverflows & UDP errors (--api-url).'),
    ('swirl_live_pod_env_var_density', '/v1/live/workloads/pod-env-var-density', 'Read-only zero-secret container environment variable density and envFrom Secret/ConfigMap coupling audit (--api-url).'),
    ('swirl_live_pod_proc_mount_and_umask', '/v1/live/security/pod-proc-mount-and-umask', 'Read-only CIS container kernel isolation audit (procMount=Unmasked & shareProcessNamespace checks) (--api-url).'),
    ('swirl_live_longhorn_backup_freshness_sla', '/v1/live/storage/longhorn-backup-freshness-sla', 'Read-only Longhorn BackupVolume off-site backup age SLA matrix (hours since lastBackupAt vs 26h RPO) (--api-url).'),
    ('swirl_live_prom_scrape_sample_limits', '/v1/live/observability/prom-scrape-sample-limits', 'Read-only Prometheus per-job max samples scraped per target vs post-relabeling kept samples cardinality audit (--api-url).'),
    ('swirl_live_platform_seal_650', '/v1/live/platform/seal-650', 'Read-only tamper-evident SHA-256 executive attestation sealing 650+ OpenAPI 3.1 paths, 460+ live MCP tools & 303-audit Hub (--api-url).'),
    ('swirl_live_pod_image_registries_breakdown', '/v1/live/workloads/pod-image-registries-breakdown', 'Read-only running container image registry host distribution & private/sovereign vs public registry share % (--api-url).'),
    ('swirl_live_externalsecrets_refresh_intervals', '/v1/live/security/externalsecrets-refresh-intervals', 'Read-only ExternalSecret refreshInterval cadence distribution & Owner creationPolicy hygiene (--api-url).'),
    ('swirl_live_service_type_distribution', '/v1/live/network/service-type-distribution', 'Read-only Kubernetes Service type mix (ClusterIP, Headless, NodePort, LoadBalancer, ExternalName) & traffic policy (--api-url).'),
    ('swirl_live_namespace_cpu_throttling_share', '/v1/live/finops/namespace-cpu-throttling-share', 'Read-only FinOps per-namespace 5m CFS CPU throttled periods % (--api-url).'),
    ('swirl_live_host_disk_inode_pressure_summary', '/v1/live/host/disk-inode-pressure-summary', 'Read-only bare-metal physical mountpoint combined space used % & inode saturation summary (--api-url).'),
    ('swirl_live_cronjob_schedule_catalog', '/v1/live/workloads/cronjob-schedule-catalog', 'Read-only complete live CronJob schedule catalog with concurrencyPolicy, suspend, active count & lastSuccessfulTime (--api-url).'),
    ('swirl_live_pod_volumes_projected_audit', '/v1/live/security/pod-volumes-projected-audit', 'Read-only audit of Pod projected volumes vs raw Secret and ConfigMap volume mounts per namespace (--api-url).'),
    ('swirl_live_pvc_namespace_density', '/v1/live/storage/pvc-namespace-density', 'Read-only cross-joined PVC and Running Pod stateful storage density (claimed GiB & avg GiB per stateful pod) (--api-url).'),
    ('swirl_live_prom_targets_relabel_efficiency', '/v1/live/observability/prom-targets-relabel-efficiency', 'Read-only Prometheus per-job metric_relabel_configs cardinality reduction % (--api-url).'),
    ('swirl_live_host_cpu_context_switch_rate', '/v1/live/host/cpu-context-switch-rate', 'Read-only bare-metal Linux 5m scheduler context switches/s, process forks/s, running & blocked processes (--api-url).'),
    ('swirl_live_pod_security_context_coverage', '/v1/live/workloads/pod-security-context-coverage', 'Read-only holistic 5-point per-namespace Pod+Container SecurityContext score (--api-url).'),
    ('swirl_live_ingress_tls_hosts_matrix', '/v1/live/network/ingress-tls-hosts-matrix', 'Read-only cross-validation of every Ingress rule host against spec.tls[].hosts (--api-url).'),
    ('swirl_live_longhorn_volume_engine_images', '/v1/live/storage/longhorn-volume-engine-images', 'Read-only Longhorn volume engine image drift detector comparing spec.image vs status.currentImage (--api-url).'),
    ('swirl_live_namespace_pvc_efficiency', '/v1/live/finops/namespace-pvc-efficiency', 'Read-only FinOps per-namespace live kubelet PVC used GiB vs capacity GiB and slack (--api-url).'),
    ('swirl_live_host_network_interface_bandwidth', '/v1/live/host/network-interface-bandwidth', 'Read-only bare-metal physical NIC 5m RX/TX Mbps throughput and operational carrier state (--api-url).'),
    ('swirl_live_pod_qos_eviction_risk', '/v1/live/workloads/pod-qos-eviction-risk', 'Read-only Pod QoS OOM-eviction risk audit listing BestEffort pods & Guaranteed/Burstable protection % (--api-url).'),
    ('swirl_live_networkpolicy_egress_rules', '/v1/live/security/networkpolicy-egress-rules', 'Read-only per-namespace Egress NetworkPolicy posture & default-deny-egress coverage audit (--api-url).'),
    ('swirl_live_pvc_resize_conditions', '/v1/live/storage/pvc-resize-conditions', 'Read-only PVC requested storage vs actual mounted capacity convergence check (--api-url).'),
    ('swirl_live_prom_targets_scrape_intervals', '/v1/live/observability/prom-targets-scrape-intervals', 'Read-only Prometheus per-job max & avg scrape duration (ms) to spot slow exporters (--api-url).'),
    ('swirl_live_host_kernel_entropy_and_load', '/v1/live/host/kernel-entropy-and-load', 'Read-only bare-metal Linux cryptographic entropy pool % & per-core normalized 1m/5m/15m CPU load average (--api-url).'),
    ('swirl_live_pod_restart_velocity_by_ns', '/v1/live/workloads/pod-restart-velocity-by-ns', 'Read-only per-namespace lifetime container restart ledger & zero-restart pod stability % (--api-url).'),
    ('swirl_live_pod_host_pid_ipc_net_summary', '/v1/live/security/pod-host-pid-ipc-net-summary', 'Read-only inventory of running pods using hostNetwork, hostPID or hostIPC with zero app-namespace leak guard (--api-url).'),
    ('swirl_live_ingress_tls_cert_expiry_map', '/v1/live/network/ingress-tls-cert-expiry-map', 'Read-only cert-manager.io/v1 TLS Certificate expiry countdown map ranked by soonest days remaining (--api-url).'),
    ('swirl_live_namespace_memory_limits_slack', '/v1/live/finops/namespace-memory-limits-slack', 'Read-only FinOps per-namespace memory limits vs working-set headroom slack GiB (--api-url).'),
    ('swirl_live_host_disk_io_latency_summary', '/v1/live/host/disk-io-latency-summary', 'Read-only bare-metal physical disk 5m read/write IOPS & average I/O await latency (ms) (--api-url).'),
    ('swirl_live_platform_seal_loop_550', '/v1/live/platform/seal-loop-550', 'Read-only tamper-evident SHA-256 executive attestation sealing Loop 550, 680+ OpenAPI 3.1 paths, 490+ live MCP tools & 333-audit Hub (--api-url).'),
    ('swirl_live_statefulset_pod_readiness', '/v1/live/workloads/statefulset-pod-readiness', 'Read-only StatefulSet replica readiness, updateStrategy, podManagementPolicy & revision convergence audit (--api-url).'),
    ('swirl_live_pod_image_pull_policy_audit', '/v1/live/security/pod-image-pull-policy-audit', 'Read-only container imagePullPolicy matrix & anti-pattern detector (--api-url).'),
    ('swirl_live_blackbox_tls_versions', '/v1/live/observability/blackbox-tls-versions', 'Read-only live Prometheus Blackbox HTTPS endpoint TLS 1.3 vs TLS 1.2 & HTTP/2 protocol audit (--api-url).'),
    ('swirl_live_host_systemd_and_boot_age', '/v1/live/host/systemd-and-boot-age', 'Read-only bare-metal Linux kernel uname, architecture, boot timestamp & continuous uptime days (--api-url).'),
    ('swirl_live_daemonset_pod_readiness', '/v1/live/workloads/daemonset-pod-readiness', 'Read-only cluster DaemonSet desired vs ready agent coverage, misscheduled pods & updateStrategy audit (--api-url).'),
    ('swirl_live_pod_seccomp_and_apparmor_gap', '/v1/live/security/pod-seccomp-and-apparmor-gap', 'Read-only list of exact running containers still missing an effective RuntimeDefault/Localhost seccompProfile (--api-url).'),
    ('swirl_live_ingress_rate_limit_coverage', '/v1/live/network/ingress-rate-limit-coverage', 'Read-only Ingress Traefik middleware protection coverage across all public routes (--api-url).'),
    ('swirl_live_blackbox_probe_latency_top', '/v1/live/observability/blackbox-probe-latency-top', 'Read-only live Prometheus Blackbox synthetic endpoint latency (ms), UP/DOWN status & HTTP status codes (--api-url).'),
    ('swirl_live_host_memory_swap_and_zram', '/v1/live/host/memory-swap-and-zram', 'Read-only bare-metal Linux physical RAM availability % and swap allocation/usage summary (--api-url).'),
    ('swirl_live_pod_startup_probes_audit', '/v1/live/workloads/pod-startup-probes-audit', 'Read-only per-namespace startupProbe, readinessProbe & livenessProbe coverage audit (--api-url).'),
    ('swirl_live_pod_writable_rootfs_gaps', '/v1/live/security/pod-writable-rootfs-gaps', 'Read-only targeted CIS 5.2.4 punch-list of running containers still missing readOnlyRootFilesystem=true (--api-url).'),
    ('swirl_live_longhorn_snapshot_count_top', '/v1/live/storage/longhorn-snapshot-count-top', 'Read-only ranking of Longhorn volumes by live snapshot count & snapshot GiB footprint (--api-url).'),
    ('swirl_live_prom_go_goroutines_mem', '/v1/live/observability/prom-go-goroutines-mem', 'Read-only live Go runtime telemetry (goroutines, heap alloc MiB & open FDs) across all scraped Go services (--api-url).'),
    ('swirl_live_platform_seal_500_mcp', '/v1/live/platform/seal-500-mcp', 'Read-only tamper-evident SHA-256 executive attestation sealing HISTORIC 500+ read-only live MCP tools, 690+ OpenAPI paths & 343-audit Hub (--api-url).'),
    ('swirl_live_pod_node_selector_audit', '/v1/live/workloads/pod-node-selector-audit', 'Read-only audit of running pods for nodeSelector constraints, hostname pins & custom schedulers (--api-url).'),
    ('swirl_live_pod_runas_user_gaps', '/v1/live/security/pod-runas-user-gaps', 'Read-only targeted CIS 5.2.6 punch-list of running containers still missing effective runAsNonRoot=true (--api-url).'),
    ('swirl_live_ingress_tls_secret_refs', '/v1/live/network/ingress-tls-secret-refs', 'Read-only zero-secret audit of Ingress spec.tls[].secretName references & shared wildcard vs ACME default (--api-url).'),
    ('swirl_live_namespace_network_bandwidth_split', '/v1/live/finops/namespace-network-bandwidth-split', 'Read-only FinOps per-namespace 5m live network RX + TX KiB/s bandwidth chargeback & share % (--api-url).'),
    ('swirl_live_host_disk_filesystem_types', '/v1/live/host/disk-filesystem-types', 'Read-only bare-metal Linux mounted filesystem inventory grouped by fstype (--api-url).'),
    ('swirl_live_pod_termination_grace_summary', '/v1/live/workloads/pod-termination-grace-summary', 'Read-only per-namespace Pod terminationGracePeriodSeconds distribution (--api-url).'),
    ('swirl_live_pod_capabilities_added_gaps', '/v1/live/security/pod-capabilities-added-gaps', 'Read-only CIS 5.2.9 punch-list of exact running containers granting explicit Linux capabilities.add (--api-url).'),
    ('swirl_live_longhorn_volume_access_modes', '/v1/live/storage/longhorn-volume-access-modes', 'Read-only Longhorn volume accessMode (RWO/RWX), encryption-at-rest & live-migration readiness audit (--api-url).'),
    ('swirl_live_prom_targets_by_job_health', '/v1/live/observability/prom-targets-by-job-health', 'Read-only live Prometheus per-job UP vs DOWN scrape target availability matrix (--api-url).'),
    ('swirl_live_platform_seal_700', '/v1/live/platform/seal-700', 'Read-only tamper-evident SHA-256 executive attestation sealing HISTORIC 700+ OpenAPI 3.1 paths, 510+ live MCP tools & 353-audit Hub (--api-url).'),
    ('swirl_live_pod_env_secret_refs_audit', '/v1/live/workloads/pod-env-secret-refs-audit', 'Read-only zero-secret audit of secretKeyRef & envFrom[].secretRef surface per namespace (--api-url).'),
    ('swirl_live_pod_automount_sa_gaps', '/v1/live/security/pod-automount-sa-gaps', 'Read-only CIS 5.1.6 punch-list of running pods still mounting a ServiceAccount token (--api-url).'),
    ('swirl_live_ingress_annotations_inventory', '/v1/live/network/ingress-annotations-inventory', 'Read-only inventory of distinct annotation keys across cluster Ingresses & legacy annotation detector (--api-url).'),
    ('swirl_live_pod_cpu_usage_top', '/v1/live/finops/pod-cpu-usage-top', 'Read-only FinOps Top 20 live 5m CPU-consuming pods (mCPU & cluster share %) (--api-url).'),
    ('swirl_live_host_disk_throughput_iops_top', '/v1/live/host/disk-throughput-iops-top', 'Read-only bare-metal physical block-device 5m Read + Write MiB/s throughput ranking (--api-url).'),
    ('swirl_live_pod_init_container_status', '/v1/live/workloads/pod-init-container-status', 'Read-only running pod initContainerStatuses audit (completed vs native sidecar vs restarted) (--api-url).'),
    ('swirl_live_pod_hostpath_mount_gaps', '/v1/live/security/pod-hostpath-mount-gaps', 'Read-only CIS 5.2 hostPath volume mount punch-list with read-only status & zero app guard (--api-url).'),
    ('swirl_live_pvc_pending_or_lost_guard', '/v1/live/storage/pvc-pending-or-lost-guard', 'Read-only instant PVC availability watchdog verifying zero Pending or Lost PVCs (--api-url).'),
    ('swirl_live_pod_memory_usage_top', '/v1/live/finops/pod-memory-usage-top', 'Read-only FinOps Top 20 live memory-consuming pods (working-set MiB & cluster share %) (--api-url).'),
    ('swirl_live_host_network_socket_states', '/v1/live/host/network-socket-states', 'Read-only bare-metal Linux kernel socket pool states (sockets_used, TCP_inuse, TIME_WAIT, orphan & UDP) (--api-url).'),
    ('swirl_live_pod_configmap_refs_audit', '/v1/live/workloads/pod-configmap-refs-audit', 'Read-only inventory of ConfigMap references (volume mounts, envFrom & configMapKeyRef) per namespace (--api-url).'),
    ('swirl_live_pod_privilege_escalation_gaps', '/v1/live/security/pod-privilege-escalation-gaps', 'Read-only CIS 5.2.5 punch-list of exact running containers still missing allowPrivilegeEscalation=false (--api-url).'),
    ('swirl_live_service_headless_inventory', '/v1/live/network/service-headless-inventory', 'Read-only inventory of Headless Services (clusterIP=None) & publishNotReadyAddresses (--api-url).'),
    ('swirl_live_prom_wal_replay_and_head', '/v1/live/observability/prom-wal-replay-and-head', 'Read-only live Prometheus TSDB WAL truncations, compactions, failures & head GC cycle counters (--api-url).'),
    ('swirl_live_host_cpu_user_sys_iowait_ratio', '/v1/live/host/cpu-user-sys-iowait-ratio', 'Read-only bare-metal Linux 5m CPU time mode distribution (user, system, iowait, irq, softirq, steal & idle %) (--api-url).'),
    ('swirl_live_pod_resource_limits_gaps', '/v1/live/workloads/pod-resource-limits-gaps', 'Read-only FinOps/reliability punch-list of exact running containers missing CPU or Memory limits (--api-url).'),
    ('swirl_live_externalsecrets_sync_errors', '/v1/live/security/externalsecrets-sync-errors', 'Read-only live ExternalSecret Ready/SecretSynced condition triage across all namespaces (--api-url).'),
    ('swirl_live_longhorn_volume_replica_count', '/v1/live/storage/longhorn-volume-replica-count', 'Read-only Longhorn volume numberOfReplicas, attached/detached state & robustness health matrix (--api-url).'),
    ('swirl_live_prom_alert_rules_firing_list', '/v1/live/observability/prom-alert-rules-firing-list', 'Read-only live Prometheus ALERTS firing & pending list grouped by alertname, severity & namespace (--api-url).'),
    ('swirl_live_host_disk_space_free_gib', '/v1/live/host/disk-space-free-gib', 'Read-only bare-metal physical mountpoint free GiB, total GiB, used % & block device map (--api-url).'),
    ('swirl_live_pod_resource_requests_gaps', '/v1/live/workloads/pod-resource-requests-gaps', 'Read-only scheduler/HPA punch-list of exact running containers missing CPU or Memory requests (--api-url).'),
    ('swirl_live_pod_default_sa_usage', '/v1/live/security/pod-default-sa-usage', "Read-only inventory of running pods using the shared 'default' ServiceAccount & token automount posture (--api-url)."),
    ('swirl_live_ingress_host_paths_count', '/v1/live/network/ingress-host-paths-count', 'Read-only complete Ingress routing complexity catalog (hosts, paths, TLS blocks & IngressClass) (--api-url).'),
    ('swirl_live_namespace_cpu_usage_share', '/v1/live/finops/namespace-cpu-usage-share', 'Read-only FinOps per-namespace 5m live CPU usage (cores & cluster share %) (--api-url).'),
    ('swirl_live_host_memory_active_inactive_split', '/v1/live/host/memory-active-inactive-split', 'Read-only bare-metal Linux memory active vs inactive & anonymous vs file-backed GiB + Dirty MiB (--api-url).'),
    ('swirl_live_platform_seal_loop_600', '/v1/live/platform/seal-loop-600', 'Read-only tamper-evident SHA-256 landmark executive attestation sealing Loop 600, 730+ OpenAPI 3.1 paths, 540+ live MCP tools & 383-audit Hub (--api-url).'),
    ('swirl_live_pod_ephemeral_storage_limits', '/v1/live/workloads/pod-ephemeral-storage-limits', 'Read-only per-namespace explicit container ephemeral-storage requests & limits coverage audit (--api-url).'),
    ('swirl_live_namespace_pss_enforcement', '/v1/live/security/namespace-pss-enforcement', 'Read-only Namespace Pod Security Standards enforce/audit/warn label audit (--api-url).'),
    ('swirl_live_storageclass_default_audit', '/v1/live/storage/storageclass-default-audit', 'Read-only cluster StorageClass single-default guard, reclaimPolicy, bindingMode & expansion audit (--api-url).'),
    ('swirl_live_coredns_rcodes_and_types', '/v1/live/observability/coredns-rcodes-and-types', 'Read-only live 5m CoreDNS response rcode mix (NOERROR/NXDOMAIN/SERVFAIL) & query type rates (--api-url).'),
    ('swirl_live_deployment_update_strategy_audit', '/v1/live/workloads/deployment-update-strategy-audit', 'Read-only Deployment rollout strategy audit (RollingUpdate vs Recreate, maxSurge & maxUnavailable) (--api-url).'),
    ('swirl_live_pod_uid_gid_summary', '/v1/live/security/pod-uid-gid-summary', 'Read-only per-namespace breakdown of explicit runAsUser UID=0 root vs non-root numeric UIDs (--api-url).'),
    ('swirl_live_service_selector_orphans', '/v1/live/network/service-selector-orphans', 'Read-only dead-backend detector listing selector Services resolving to zero ready Endpoints (--api-url).'),
    ('swirl_live_traefik_entrypoint_24h_codes', '/v1/live/observability/traefik-entrypoint-24h-codes', 'Read-only live 24h Traefik edge HTTP status code volume ledger & 5xx error ratio % (--api-url).'),
    ('swirl_live_host_cpu_softirq_steal_watch', '/v1/live/host/cpu-softirq-steal-watch', 'Read-only bare-metal Linux 5m CPU contention watchdog (irq, softirq, steal, iowait & nice %) (--api-url).'),
    ('swirl_live_platform_seal_550_mcp', '/v1/live/platform/seal-550-mcp', 'Read-only tamper-evident SHA-256 executive attestation sealing 550 live MCP tools & 740 OpenAPI 3.1 paths (--api-url).'),
    ('swirl_live_job_ttl_and_completions', '/v1/live/workloads/job-ttl-and-completions', 'Read-only Batch Job ttlSecondsAfterFinished, backoffLimit & stale finished/failed Job hygiene audit (--api-url).'),
    ('swirl_live_pod_host_aliases_and_dns', '/v1/live/security/pod-host-aliases-and-dns', 'Read-only Running pod custom /etc/hosts hostAliases & non-ClusterFirst dnsPolicy bypass audit (--api-url).'),
    ('swirl_live_pvc_orphan_unbound_watch', '/v1/live/storage/pvc-orphan-unbound-watch', 'Read-only detector for Bound PVCs currently mounted by ZERO active pods & stranded GiB storage leak (--api-url).'),
    ('swirl_live_prom_cardinality_by_job', '/v1/live/observability/prom-cardinality-by-job', 'Read-only Prometheus live scraped samples & target cardinality share % breakdown by scrape job (--api-url).'),
    ('swirl_live_statefulset_update_strategy', '/v1/live/workloads/statefulset-update-strategy', 'Read-only StatefulSet updateStrategy (RollingUpdate vs OnDelete), podManagementPolicy & VCT matrix (--api-url).'),
    ('swirl_live_pod_apparmor_annotations_audit', '/v1/live/security/pod-apparmor-annotations-audit', 'Read-only per-namespace Running pod AppArmor profile coverage & unconfined posture audit (--api-url).'),
    ('swirl_live_ingress_backend_services_verify', '/v1/live/network/ingress-backend-services-verify', 'Read-only cross-reference verifying every Ingress HTTP rule backend Service exists live (zero 503 routes) (--api-url).'),
    ('swirl_live_prom_targets_down_watch', '/v1/live/observability/prom-targets-down-watch', 'Read-only Prometheus zero-blindspot scrape target UP/DOWN availability watchdog (--api-url).'),
    ('swirl_live_host_disk_queue_in_flight_watch', '/v1/live/host/disk-queue-in-flight-watch', 'Read-only bare-metal NVMe/SATA/MD block device in-flight queue depth & 5m busy utilization % (--api-url).'),
    ('swirl_live_platform_seal_750', '/v1/live/platform/seal-750', 'Read-only tamper-evident SHA-256 executive attestation sealing 750 OpenAPI 3.1 paths, 560 live MCP tools & 403-audit Hub (--api-url).'),
    ('swirl_live_daemonset_update_strategy', '/v1/live/workloads/daemonset-update-strategy', 'Read-only DaemonSet updateStrategy (RollingUpdate vs OnDelete), maxUnavailable & node readiness matrix (--api-url).'),
    ('swirl_live_pod_ipc_pid_net_matrix', '/v1/live/security/pod-ipc-pid-net-matrix', 'Read-only per-namespace isolation matrix of Running pods using hostNetwork, hostPID, hostIPC or shareProcessNamespace (--api-url).'),
    ('swirl_live_namespace_memory_usage_share', '/v1/live/finops/namespace-memory-usage-share', 'Read-only FinOps live per-namespace container working-set RAM GiB & cluster memory share % (--api-url).'),
    ('swirl_live_host_network_interface_errors_watch', '/v1/live/host/network-interface-errors-watch', 'Read-only bare-metal physical NIC link carrier state & 24h RX/TX hardware packet error watchdog (--api-url).'),
    ('swirl_live_pod_priority_class_audit', '/v1/live/workloads/pod-priority-class-audit', 'Read-only Running pod priorityClassName distribution & preemption protection posture audit (--api-url).'),
    ('swirl_live_pod_volume_types_inventory', '/v1/live/security/pod-volume-types-inventory', 'Read-only cluster-wide inventory of Kubernetes volume types mounted across Running pods (--api-url).'),
    ('swirl_live_service_external_traffic_policy', '/v1/live/network/service-external-traffic-policy', 'Read-only LoadBalancer & NodePort externalTrafficPolicy (Local vs Cluster) client-IP preservation audit (--api-url).'),
    ('swirl_live_prom_series_churn_rate', '/v1/live/observability/prom-series-churn-rate', 'Read-only Prometheus live TSDB head series count, 5m creation/removal churn rate & active chunks (--api-url).'),
    ('swirl_live_host_memory_page_cache_and_slab', '/v1/live/host/memory-page-cache-and-slab', 'Read-only bare-metal Linux kernel Page Cache, Buffers, SReclaimable, SUnreclaim & PageTables GiB audit (--api-url).'),
    ('swirl_live_pod_dns_config_audit', '/v1/live/workloads/pod-dns-config-audit', 'Read-only Running pod explicit dnsConfig tuning audit (ndots, custom nameservers & search domains) (--api-url).'),
    ('swirl_live_pod_share_process_ns_audit', '/v1/live/security/pod-share-process-ns-audit', 'Read-only Running pod shareProcessNamespace & hostUsers=false PID/user isolation audit (--api-url).'),
    ('swirl_live_pvc_capacity_utilization_top', '/v1/live/storage/pvc-capacity-utilization-top', 'Read-only live PVC actual disk utilization % & used/capacity GiB top consumers from kubelet_volume_stats (--api-url).'),
    ('swirl_live_prom_storage_blocks_watch', '/v1/live/observability/prom-storage-blocks-watch', 'Read-only Prometheus TSDB on-disk block footprint (GiB), loaded blocks & compaction health watchdog (--api-url).'),
    ('swirl_live_host_cpu_interrupts_and_forks_rate', '/v1/live/host/cpu-interrupts-and-forks-rate', 'Read-only bare-metal Linux kernel 5m interrupts/s, context switches/s, forks/s & run/blocked queues (--api-url).'),
    ('swirl_live_pod_affinity_and_spread_audit', '/v1/live/workloads/pod-affinity-and-spread-audit', 'Read-only multi-replica Deployment (>=2) podAntiAffinity & topologySpreadConstraints HA scheduling audit (--api-url).'),
    ('swirl_live_serviceaccount_image_pull_secrets', '/v1/live/security/serviceaccount-image-pull-secrets', 'Read-only per-namespace ServiceAccount imagePullSecrets & automountServiceAccountToken hardening audit (--api-url).'),
    ('swirl_live_networkpolicy_default_deny_egress', '/v1/live/network/networkpolicy-default-deny-egress', 'Read-only zero-trust namespace coverage matrix for explicit default-deny egress NetworkPolicies (--api-url).'),
    ('swirl_live_prom_rule_groups_duration', '/v1/live/observability/prom-rule-groups-duration', 'Read-only Prometheus alert & recording rule group evaluation latency (ms) & rule counts top profiler (--api-url).'),
    ('swirl_live_host_filesystem_space_pressure_top', '/v1/live/host/filesystem-space-pressure-top', 'Read-only bare-metal physical mountpoint disk utilization %, size GiB & free GiB pressure watchdog (--api-url).'),
    ('swirl_live_pod_lifecycle_hooks_audit', '/v1/live/workloads/pod-lifecycle-hooks-audit', 'Read-only Running container graceful-shutdown preStop & postStart lifecycle hooks coverage audit (--api-url).'),
    ('swirl_live_pod_env_valuefrom_sources', '/v1/live/security/pod-env-valuefrom-sources', 'Read-only zero-secret structural breakdown of container env var sources (secretKeyRef/configMapKeyRef/fieldRef/literal) (--api-url).'),
    ('swirl_live_ingress_path_types_audit', '/v1/live/network/ingress-path-types-audit', 'Read-only Ingress HTTP rule pathType distribution (Prefix vs Exact vs ImplementationSpecific) hygiene audit (--api-url).'),
    ('swirl_live_blackbox_http_status_matrix', '/v1/live/observability/blackbox-http-status-matrix', 'Read-only live Blackbox Exporter HTTP status codes, probe_success & latency ledger across public endpoints (--api-url).'),
    ('swirl_live_host_network_tcp_established_and_tw', '/v1/live/host/network-tcp-established-and-tw', 'Read-only bare-metal Linux TCP CurrEstab, TIME_WAIT, Orphan sockets, total sockets & UDP inuse watchdog (--api-url).'),
    ('swirl_live_pod_restart_policy_audit', '/v1/live/workloads/pod-restart-policy-audit', 'Read-only Running pod restartPolicy distribution & container terminationMessagePolicy diagnostic audit (--api-url).'),
    ('swirl_live_pod_fsgroup_and_supplemental_gids', '/v1/live/security/pod-fsgroup-and-supplemental-gids', 'Read-only Running pod fsGroup, fsGroupChangePolicy (OnRootMismatch vs Always) & supplementalGroups audit (--api-url).'),
    ('swirl_live_pvc_inode_utilization_top', '/v1/live/storage/pvc-inode-utilization-top', 'Read-only live PVC inode utilization % top consumers from kubelet_volume_stats_inodes (--api-url).'),
    ('swirl_live_prom_http_requests_rate', '/v1/live/observability/prom-http-requests-rate', 'Read-only Prometheus live 5m HTTP API & query handler request rate breakdown (--api-url).'),
    ('swirl_live_host_disk_read_write_bytes_rate', '/v1/live/host/disk-read-write-bytes-rate', 'Read-only bare-metal block device live 5m read/write MiB/s throughput profiler (--api-url).'),
    ('swirl_live_platform_seal_loop_650', '/v1/live/platform/seal-loop-650', 'Read-only tamper-evident SHA-256 landmark attestation sealing Loop 650 across 780 OpenAPI paths & 590 live MCP tools (--api-url).'),
    ('swirl_live_pod_init_container_images', '/v1/live/workloads/pod-init-container-images', 'Read-only Running pod initContainers registry provenance, :latest tag & resource limits audit (--api-url).'),
    ('swirl_live_pod_capabilities_drop_matrix', '/v1/live/security/pod-capabilities-drop-matrix', 'Read-only per-namespace Running container Linux capabilities drop ALL vs added capabilities matrix (--api-url).'),
    ('swirl_live_service_ports_protocol_audit', '/v1/live/network/service-ports-protocol-audit', 'Read-only Service port TCP/UDP/SCTP protocol distribution, named ports & NodePort exposure audit (--api-url).'),
    ('swirl_live_prom_scrape_errors_watch', '/v1/live/observability/prom-scrape-errors-watch', 'Read-only Prometheus per-job scrape target UP/DOWN health & max scrape duration (ms) watchdog (--api-url).'),
    ('swirl_live_pod_termination_grace_distribution', '/v1/live/workloads/pod-termination-grace-distribution', 'Read-only Running pod terminationGracePeriodSeconds distribution across 0s..>60s bands (--api-url).'),
    ('swirl_live_pod_readonly_mounts_audit', '/v1/live/security/pod-readonly-mounts-audit', 'Read-only per-namespace Running container volumeMounts readOnly=true vs read-write coverage audit (--api-url).'),
    ('swirl_live_ingress_tls_hosts_coverage', '/v1/live/network/ingress-tls-hosts-coverage', 'Read-only cross-reference verifying every Ingress rule host is covered by spec.tls[].hosts (--api-url).'),
    ('swirl_live_prom_go_gc_pause_watch', '/v1/live/observability/prom-go-gc-pause-watch', 'Read-only platform Go services 5m GC pause time (ms/s) & live heap-in-use (MiB) runtime profiler (--api-url).'),
    ('swirl_live_host_cpu_load_per_core_ratio', '/v1/live/host/cpu-load-per-core-ratio', 'Read-only bare-metal Linux 1m/5m/15m load averages normalized against logical CPU core count (--api-url).'),
    ('swirl_live_platform_seal_600_mcp', '/v1/live/platform/seal-600-mcp', 'Read-only tamper-evident SHA-256 executive attestation sealing 600 live MCP tools & 790 OpenAPI 3.1 paths (--api-url).'),
    ('swirl_live_pod_liveness_readiness_matrix', '/v1/live/workloads/pod-liveness-readiness-matrix', 'Read-only per-namespace Running container coverage matrix across liveness, readiness & startup probes (--api-url).'),
    ('swirl_live_pod_allow_priv_esc_matrix', '/v1/live/security/pod-allow-priv-esc-matrix', 'Read-only per-namespace CIS 5.2.5 matrix of Running containers enforcing allowPrivilegeEscalation=false (--api-url).'),
    ('swirl_live_pvc_storageclass_distribution', '/v1/live/storage/pvc-storageclass-distribution', 'Read-only PVC counts & claimed GiB capacity breakdown grouped by StorageClass (--api-url).'),
    ('swirl_live_prom_process_fds_and_mem', '/v1/live/observability/prom-process-fds-and-mem', 'Read-only platform scraped services open file descriptors % & resident memory (MiB) watchdog (--api-url).'),
    ('swirl_live_pod_resource_ratio_overcommit', '/v1/live/workloads/pod-resource-ratio-overcommit', 'Read-only per-namespace CPU & Memory limits-to-requests burst overcommit ratios across Running containers (--api-url).'),
    ('swirl_live_pod_runas_nonroot_matrix', '/v1/live/security/pod-runas-nonroot-matrix', 'Read-only per-namespace CIS 5.2.6 matrix of Running containers enforcing runAsNonRoot=true (--api-url).'),
    ('swirl_live_ingress_tls_secret_refs_audit', '/v1/live/network/ingress-tls-secret-refs-audit', 'Read-only Ingress TLS termination modes audit (explicit spec.tls[].secretName vs Traefik ACME certResolver) (--api-url).'),
    ('swirl_live_prom_targets_scrape_pool_sizes', '/v1/live/observability/prom-targets-scrape-pool-sizes', 'Read-only Prometheus live service-discovery target pool sizes & largest scrape pool distribution (--api-url).'),
    ('swirl_live_host_network_interface_speed_and_mtu', '/v1/live/host/network-interface-speed-and-mtu', 'Read-only bare-metal physical NIC negotiated link speed (Gbps), MTU bytes & carrier link state inventory (--api-url).'),
    ('swirl_live_platform_seal_800', '/v1/live/platform/seal-800', 'Read-only tamper-evident SHA-256 executive attestation sealing 800 OpenAPI 3.1 paths, 610 live MCP tools & 453-audit Hub (--api-url).'),
    ('swirl_live_pod_qos_class_matrix', '/v1/live/workloads/pod-qos-class-matrix', 'Read-only per-namespace Kubernetes QoS class (Guaranteed / Burstable / BestEffort) OOM protection matrix (--api-url).'),
    ('swirl_live_pod_seccomp_profile_matrix', '/v1/live/security/pod-seccomp-profile-matrix', 'Read-only per-namespace CIS 5.7.2 Seccomp profile (RuntimeDefault / Localhost / Unconfined / Unset) matrix (--api-url).'),
    ('swirl_live_namespace_disk_io_share', '/v1/live/finops/namespace-disk-io-share', 'Read-only FinOps live per-namespace container disk I/O (Read + Write MiB/s) & cluster I/O share % (--api-url).'),
    ('swirl_live_host_memory_vmstat_page_faults', '/v1/live/host/memory-vmstat-page-faults', 'Read-only bare-metal Linux 5m vmstat page faults/s, major faults/s, page-ins & page-outs watchdog (--api-url).'),
    ('swirl_live_pod_env_from_inventory', '/v1/live/workloads/pod-env-from-inventory', 'Read-only zero-secret inventory of Running containers bulk-injecting ConfigMaps or Secrets via envFrom (--api-url).'),
    ('swirl_live_pod_hostpath_paths_breakdown', '/v1/live/security/pod-hostpath-paths-breakdown', 'Read-only exact node hostPath directory paths mounted by Running pods with system vs app scope (--api-url).'),
    ('swirl_live_service_session_affinity_audit', '/v1/live/network/service-session-affinity-audit', 'Read-only Service sessionAffinity (ClientIP vs None) & clientIP stickiness timeout audit (--api-url).'),
    ('swirl_live_prom_tsdb_retention_watch', '/v1/live/observability/prom-tsdb-retention-watch', 'Read-only Prometheus TSDB live retention window span (days), loaded blocks & storage footprint watch (--api-url).'),
    ('swirl_live_host_cpu_per_core_balance', '/v1/live/host/cpu-per-core-balance', 'Read-only bare-metal per-CPU-core 5m utilization % & hot-core skew profiler across logical cores (--api-url).'),
    ('swirl_live_deployment_revision_history_audit', '/v1/live/workloads/deployment-revision-history-audit', 'Read-only Deployment revisionHistoryLimit (<=5 vs default 10) hygiene audit preventing ReplicaSet bloat (--api-url).'),
    ('swirl_live_pod_image_digest_pinned_matrix', '/v1/live/security/pod-image-digest-pinned-matrix', 'Read-only per-namespace supply-chain immutability matrix of Running containers pinned to @sha256: digests (--api-url).'),
    ('swirl_live_longhorn_volume_size_and_actual', '/v1/live/storage/longhorn-volume-size-and-actual', 'Read-only Longhorn live volume allocated GiB vs actual thin-provisioned GiB & storage savings % (--api-url).'),
    ('swirl_live_prom_wal_size_and_samples', '/v1/live/observability/prom-wal-size-and-samples', 'Read-only Prometheus live 5m TSDB head samples appended/s, chunks created/s & symbol table MiB (--api-url).'),
    ('swirl_live_host_disk_iops_read_write_top', '/v1/live/host/disk-iops-read-write-top', 'Read-only bare-metal block device live 5m Read/Write IOPS & total IOPS top profiler (--api-url).'),
    ('swirl_live_pod_node_affinity_audit', '/v1/live/workloads/pod-node-affinity-audit', 'Read-only Running pod scheduling constraints (nodeSelector, nodeAffinity & custom tolerations) by namespace (--api-url).'),
    ('swirl_live_pod_readonly_rootfs_matrix', '/v1/live/security/pod-readonly-rootfs-matrix', 'Read-only per-namespace CIS matrix of Running containers enforcing readOnlyRootFilesystem=true (--api-url).'),
    ('swirl_live_ingress_class_distribution', '/v1/live/network/ingress-class-distribution', 'Read-only IngressClass assignment audit (explicit spec.ingressClassName vs legacy annotation/unset) (--api-url).'),
    ('swirl_live_prom_targets_scrape_timeout_headroom', '/v1/live/observability/prom-targets-scrape-timeout-headroom', 'Read-only Prometheus per-job max vs avg scrape latency jitter ratio & timeout headroom profiler (--api-url).'),
    ('swirl_live_host_memory_dirty_writeback_watch', '/v1/live/host/memory-dirty-writeback-watch', 'Read-only bare-metal Linux kernel Dirty pages, Writeback, Mapped, Unevictable & Mlocked MiB watchdog (--api-url).'),
    ('swirl_live_pod_container_ports_inventory', '/v1/live/workloads/pod-container-ports-inventory', 'Read-only cluster-wide inventory of declared containerPort specs, protocol mix & privileged (<1024) ports (--api-url).'),
    ('swirl_live_pod_automount_token_matrix', '/v1/live/security/pod-automount-token-matrix', 'Read-only per-namespace CIS 5.1.6 matrix of Running pods disabling automountServiceAccountToken (--api-url).'),
    ('swirl_live_pvc_volume_binding_modes', '/v1/live/storage/pvc-volume-binding-modes', 'Read-only StorageClass volumeBindingMode (WaitForFirstConsumer vs Immediate) & allowVolumeExpansion matrix (--api-url).'),
    ('swirl_live_prom_targets_by_namespace', '/v1/live/observability/prom-targets-by-namespace', 'Read-only Prometheus live scraped targets count & UP availability % grouped by Kubernetes namespace (--api-url).'),
    ('swirl_live_host_network_tcp_retransmits_rate', '/v1/live/host/network-tcp-retransmits-rate', 'Read-only bare-metal Linux 5m TCP OutSegs, RetransSegs ratio %, InErrs & ListenDrops watchdog (--api-url).'),
    ('swirl_live_pod_pull_policy_matrix', '/v1/live/workloads/pod-pull-policy-matrix', 'Read-only per-namespace Running container imagePullPolicy (IfNotPresent / Always / Never) matrix (--api-url).'),
    ('swirl_live_pod_host_ports_matrix', '/v1/live/security/pod-host-ports-matrix', 'Read-only per-namespace Running container node hostPort exposure matrix with system vs app scope (--api-url).'),
    ('swirl_live_service_clusterip_types_matrix', '/v1/live/network/service-clusterip-types-matrix', 'Read-only per-namespace Service type distribution matrix (ClusterIP, Headless, NodePort, LoadBalancer, ExternalName) (--api-url).'),
    ('swirl_live_prom_targets_scrape_samples_top', '/v1/live/observability/prom-targets-scrape-samples-top', 'Read-only top 25 individual Prometheus scrape target instances ranked by scraped sample volume (--api-url).'),
    ('swirl_live_host_memory_swap_and_committed_watch', '/v1/live/host/memory-swap-and-committed-watch', 'Read-only bare-metal Linux Committed_AS vs CommitLimit overcommit %, MemAvailable & Swap usage watchdog (--api-url).'),
    ('swirl_live_platform_seal_loop_700', '/v1/live/platform/seal-loop-700', 'Read-only tamper-evident SHA-256 landmark attestation sealing Loop 700 across 830 OpenAPI paths & 640 live MCP tools (--api-url).'),
    ('swirl_live_pod_ephemeral_containers_watch', '/v1/live/workloads/pod-ephemeral-containers-watch', 'Read-only watchdog detecting live ephemeralContainers (kubectl debug) attached to Running pods (--api-url).'),
    ('swirl_live_pod_privileged_matrix', '/v1/live/security/pod-privileged-matrix', 'Read-only per-namespace CIS 5.2.1 matrix of Running containers with privileged=true (system vs app scope) (--api-url).'),
    ('swirl_live_longhorn_volume_robustness_matrix', '/v1/live/storage/longhorn-volume-robustness-matrix', 'Read-only Longhorn live volume robustness (healthy/degraded/faulted) & attached state matrix (--api-url).'),
    ('swirl_live_prom_alertmanager_notifications_rate', '/v1/live/observability/prom-alertmanager-notifications-rate', 'Read-only Alertmanager notification delivery totals & failure ledger grouped by receiver integration (--api-url).'),
    ('swirl_live_pod_termination_log_paths', '/v1/live/workloads/pod-termination-log-paths', 'Read-only Running container terminationMessagePath & terminationMessagePolicy crash-diagnostics audit (--api-url).'),
    ('swirl_live_pod_selinux_and_sysctls_audit', '/v1/live/security/pod-selinux-and-sysctls-audit', 'Read-only Running pod custom Linux kernel sysctls & seLinuxOptions security context audit (--api-url).'),
    ('swirl_live_endpoints_notready_watch', '/v1/live/network/endpoints-notready-watch', 'Read-only watchdog pinpointing Kubernetes Endpoints carrying unready (notReadyAddresses) pods (--api-url).'),
    ('swirl_live_prom_targets_scrape_series_added', '/v1/live/observability/prom-targets-scrape-series-added', 'Read-only Prometheus per-job newly added time-series churn (scrape_series_added) watchdog (--api-url).'),
    ('swirl_live_host_disk_await_latency_top', '/v1/live/host/disk-await-latency-top', 'Read-only bare-metal block device live 5m Read & Write average I/O await latency (ms) top profiler (--api-url).'),
    ('swirl_live_platform_seal_650_mcp', '/v1/live/platform/seal-650-mcp', 'Read-only tamper-evident SHA-256 executive attestation sealing 650 live MCP tools & 840 OpenAPI 3.1 paths (--api-url).'),
    ('swirl_live_pod_volume_emptydir_limits', '/v1/live/workloads/pod-volume-emptydir-limits', 'Read-only Running pod emptyDir volume sizeLimit & RAM-backed (medium=Memory) audit (--api-url).'),
    ('swirl_live_pod_serviceaccount_usage_matrix', '/v1/live/security/pod-serviceaccount-usage-matrix', "Read-only per-namespace matrix of Running pods using dedicated vs shared 'default' ServiceAccount (--api-url)."),
    ('swirl_live_ingress_tls_certs_count_by_ns', '/v1/live/network/ingress-tls-certs-count-by-ns', 'Read-only per-namespace summary of Ingress count, routed hosts & TLS certificate blocks (--api-url).'),
    ('swirl_live_prom_targets_post_relabel_top', '/v1/live/observability/prom-targets-post-relabel-top', 'Read-only top 25 Prometheus scrape target instances ranked by post-relabeling kept sample volume (--api-url).'),
    ('swirl_live_pod_startup_probe_matrix', '/v1/live/workloads/pod-startup-probe-matrix', 'Read-only per-namespace Running container startupProbe adoption & liveness initialDelaySeconds audit (--api-url).'),
    ('swirl_live_pod_host_pid_ipc_matrix', '/v1/live/security/pod-host-pid-ipc-matrix', 'Read-only per-namespace Running pod hostPID & hostIPC kernel namespace isolation audit (system vs app) (--api-url).'),
    ('swirl_live_pvc_access_modes_matrix', '/v1/live/storage/pvc-access-modes-matrix', 'Read-only per-namespace PVC accessModes (ReadWriteOnce / ReadWriteMany / ReadOnlyMany) matrix (--api-url).'),
    ('swirl_live_prom_targets_scrape_relabel_drops', '/v1/live/observability/prom-targets-scrape-relabel-drops', 'Read-only Prometheus per-job raw scraped vs post-relabel kept samples & cardinality drop savings % (--api-url).'),
    ('swirl_live_host_network_interface_rx_tx_mbps', '/v1/live/host/network-interface-rx-tx-mbps', 'Read-only bare-metal physical Ethernet NIC live 5m RX & TX bandwidth throughput (Mbps) profiler (--api-url).'),
    ('swirl_live_platform_seal_850', '/v1/live/platform/seal-850', 'Read-only tamper-evident SHA-256 executive attestation sealing 850 OpenAPI 3.1 paths, 660 live MCP tools & 503-audit Hub (--api-url).'),
    ('swirl_live_pod_termination_grace_period_audit', '/v1/live/workloads/pod-termination-grace-period-audit', 'Read-only per-namespace Running pod terminationGracePeriodSeconds (short <10s, default 30s, long >60s) audit (--api-url).'),
    ('swirl_live_pod_host_network_matrix', '/v1/live/security/pod-host-network-matrix', 'Read-only per-namespace Running pod spec.hostNetwork isolation & non-system host-networking audit (--api-url).'),
    ('swirl_live_pvc_volume_mode_matrix', '/v1/live/storage/pvc-volume-mode-matrix', 'Read-only per-namespace PVC volumeMode (Filesystem vs Block) & requested GiB distribution matrix (--api-url).'),
    ('swirl_live_host_cpu_context_switches_and_procs', '/v1/live/host/cpu-context-switches-and-procs', 'Read-only bare-metal kernel CPU context switches/sec, runnable/blocked processes & open file descriptors (--api-url).'),
    ('swirl_live_pod_dns_policy_matrix', '/v1/live/workloads/pod-dns-policy-matrix', 'Read-only per-namespace Running pod spec.dnsPolicy (ClusterFirst / HostNet / Default / None) distribution (--api-url).'),
    ('swirl_live_pod_apparmor_profile_matrix', '/v1/live/security/pod-apparmor-profile-matrix', 'Read-only per-namespace Running pod AppArmor confinement & Unconfined escape detector (--api-url).'),
    ('swirl_live_service_port_protocols_matrix', '/v1/live/network/service-port-protocols-matrix', 'Read-only per-namespace Service ports, TCP/UDP/SCTP protocol mix & port-naming hygiene matrix (--api-url).'),
    ('swirl_live_prom_targets_scrape_duration_top', '/v1/live/observability/prom-targets-scrape-duration-top', 'Read-only top 25 slowest Prometheus scrape targets ranked by scrape_duration_seconds (--api-url).'),
    ('swirl_live_host_network_socket_states_summary', '/v1/live/host/network-socket-states-summary', 'Read-only bare-metal Linux kernel sockstat socket usage (TCP inuse/tw/alloc, UDP inuse, total) (--api-url).'),
    ('swirl_live_pod_tolerations_coverage_matrix', '/v1/live/workloads/pod-tolerations-coverage-matrix', 'Read-only per-namespace Running pod spec.tolerations (wildcard Exists, custom taints, default-only) matrix (--api-url).'),
    ('swirl_live_pod_hostpath_readonly_matrix', '/v1/live/security/pod-hostpath-readonly-matrix', 'Read-only per-namespace Running pod hostPath volumeMounts readOnly vs writable audit (system vs app) (--api-url).'),
    ('swirl_live_pvc_phase_and_age_summary', '/v1/live/storage/pvc-phase-and-age-summary', 'Read-only per-namespace PVC phase (Bound/Pending/Lost) health & oldest PVC age (days) summary (--api-url).'),
    ('swirl_live_prom_targets_up_ratio_by_job', '/v1/live/observability/prom-targets-up-ratio-by-job', 'Read-only per-job Prometheus scrape target availability (up vs total targets & availability %) (--api-url).'),
    ('swirl_live_host_memory_buffers_and_cached_ratio', '/v1/live/host/memory-buffers-and-cached-ratio', 'Read-only bare-metal Linux kernel memory composition (Total, Free, Buffers, Cached, Active, Inactive GiB) (--api-url).'),
    ('swirl_live_pod_image_tag_latest_matrix', '/v1/live/workloads/pod-image-tag-latest-matrix', 'Read-only per-namespace Running container image tag audit (:latest / untagged vs pinned / digest) (--api-url).'),
    ('swirl_live_pod_ipc_uts_userns_matrix', '/v1/live/security/pod-ipc-uts-userns-matrix', 'Read-only per-namespace Running pod Kubernetes User Namespaces (hostUsers: false) isolation adoption matrix (--api-url).'),
    ('swirl_live_service_external_ips_watch', '/v1/live/network/service-external-ips-watch', 'Read-only per-namespace Service externalIPs (CVE-2020-8554), LoadBalancer, NodePort & ExternalName audit (--api-url).'),
    ('swirl_live_prom_targets_scrape_pool_targets', '/v1/live/observability/prom-targets-scrape-pool-targets', 'Read-only Prometheus per-config service-discovery discovered target counts vs active pools (--api-url).'),
    ('swirl_live_host_disk_utilization_busy_pct_top', '/v1/live/host/disk-utilization-busy-pct-top', 'Read-only bare-metal block devices ranked by 5m I/O busy utilization % & weighted I/O queue time (--api-url).'),
    ('swirl_live_pod_env_vars_count_top', '/v1/live/workloads/pod-env-vars-count-top', 'Read-only top 25 Running containers ranked by environment variable count (env + envFrom sprawl detector) (--api-url).'),
    ('swirl_live_pod_capabilities_add_watch', '/v1/live/security/pod-capabilities-add-watch', 'Read-only per-namespace Running container securityContext.capabilities.add & risky Linux capability audit (--api-url).'),
    ('swirl_live_pvc_storageclass_reclaim_watch', '/v1/live/storage/pvc-storageclass-reclaim-watch', 'Read-only cluster PVCs grouped by StorageClass with Bound counts & total requested GiB (--api-url).'),
    ('swirl_live_prom_targets_scrape_interval_audit', '/v1/live/observability/prom-targets-scrape-interval-audit', 'Read-only per-job Prometheus average scrape duration (ms) & total scraped samples profiler (--api-url).'),
    ('swirl_live_host_cpu_softirq_and_steal_watch', '/v1/live/host/cpu-softirq-and-steal-watch', 'Read-only bare-metal Linux 5m CPU mode breakdown (user, system, iowait, irq, softirq, steal, idle %) (--api-url).'),
    ('swirl_live_pod_termination_message_policy_audit', '/v1/live/workloads/pod-termination-message-policy-audit', 'Read-only per-namespace Running container terminationMessagePolicy (FallbackToLogsOnError vs File) audit (--api-url).'),
    ('swirl_live_pod_proc_mount_and_masked_paths', '/v1/live/security/pod-proc-mount-and-masked-paths', 'Read-only per-namespace Running container securityContext.procMount (Default vs Unmasked) audit (--api-url).'),
    ('swirl_live_ingress_annotations_security_matrix', '/v1/live/network/ingress-annotations-security-matrix', 'Read-only per-namespace Ingress cert-manager issuer & Traefik security middleware annotations matrix (--api-url).'),
    ('swirl_live_prom_tsdb_head_series_and_chunks', '/v1/live/observability/prom-tsdb-head-series-and-chunks', 'Read-only Prometheus TSDB head active series, chunks, total compactions & compaction failure watchdog (--api-url).'),
    ('swirl_live_host_network_interface_errors_and_drops', '/v1/live/host/network-interface-errors-and-drops', 'Read-only bare-metal physical Ethernet NIC live 5m RX/TX packet errors & drops watchdog (--api-url).'),
    ('swirl_live_platform_seal_loop_750', '/v1/live/platform/seal-loop-750', 'Read-only tamper-evident SHA-256 executive attestation sealing Loop 750 Landmark (880 OpenAPI / 690 Live MCP / 533-Audit Hub) (--api-url).'),
    ('swirl_live_pod_working_dir_and_args_audit', '/v1/live/workloads/pod-working-dir-and-args-audit', 'Read-only per-namespace Running container custom command, args & workingDir override audit (--api-url).'),
    ('swirl_live_pod_runas_user_zero_watch', '/v1/live/security/pod-runas-user-zero-watch', 'Read-only per-namespace Running container explicit runAsUser: 0 (UID 0 root) watchdog (system vs app) (--api-url).'),
    ('swirl_live_longhorn_replica_health_ratio', '/v1/live/storage/longhorn-replica-health-ratio', 'Read-only Longhorn node storage pool capacity, used, reserved GiB & utilization % profiler (--api-url).'),
    ('swirl_live_host_filesystem_inode_pressure_top', '/v1/live/host/filesystem-inode-pressure-top', 'Read-only bare-metal mounted ext4/xfs filesystem inode utilization % pressure watchdog (--api-url).'),
    ('swirl_live_pod_resource_requests_ratio_matrix', '/v1/live/workloads/pod-resource-requests-ratio-matrix', 'Read-only per-namespace Running container CPU+memory requests coverage matrix (both/partial/none) (--api-url).'),
    ('swirl_live_pod_host_aliases_audit', '/v1/live/security/pod-host-aliases-audit', 'Read-only per-namespace Running pod spec.hostAliases (/etc/hosts injection) watchdog (--api-url).'),
    ('swirl_live_service_headless_vs_clusterip_matrix', '/v1/live/network/service-headless-vs-clusterip-matrix', 'Read-only per-namespace Service Headless (clusterIP=None) vs ClusterIP vs LoadBalancer matrix (--api-url).'),
    ('swirl_live_prom_targets_scrape_timeout_pct', '/v1/live/observability/prom-targets-scrape-timeout-pct', 'Read-only per-job Prometheus peak scrape duration vs 15s scrape timeout headroom % (--api-url).'),
    ('swirl_live_host_memory_anon_and_shmem_watch', '/v1/live/host/memory-anon-and-shmem-watch', 'Read-only bare-metal Linux kernel AnonPages, Shmem (/dev/shm), PageTables & KernelStack GiB (--api-url).'),
    ('swirl_live_platform_seal_700_mcp', '/v1/live/platform/seal-700-mcp', 'Read-only tamper-evident SHA-256 executive attestation sealing 700 live read-only MCP tools & 890 OpenAPI 3.1 paths (--api-url).'),
    ('swirl_live_pod_image_registry_domains', '/v1/live/workloads/pod-image-registry-domains', 'Read-only Running container image inventory grouped by container registry host domain (--api-url).'),
    ('swirl_live_pod_readonly_secret_mounts', '/v1/live/security/pod-readonly-secret-mounts', 'Read-only per-namespace Running pod secret volumeMounts readOnly: true hardening audit (--api-url).'),
    ('swirl_live_pvc_capacity_buckets_histogram', '/v1/live/storage/pvc-capacity-buckets-histogram', 'Read-only cluster PVC distribution histogram across requested capacity tiers (<=1Gi to >200Gi) (--api-url).'),
    ('swirl_live_prom_targets_scrape_errors_rate', '/v1/live/observability/prom-targets-scrape-errors-rate', 'Read-only per-job Prometheus down scrape targets (up == 0) & fleet scrape failure rate % (--api-url).'),
    ('swirl_live_pod_startup_and_liveness_thresholds', '/v1/live/workloads/pod-startup-and-liveness-thresholds', 'Read-only per-namespace Running container livenessProbe failureThreshold & timeoutSeconds tuning audit (--api-url).'),
    ('swirl_live_pod_hostpath_root_exposure', '/v1/live/security/pod-hostpath-root-exposure', 'Read-only per-namespace Running pod hostPath sensitive host-root (/etc, /proc, /sys, sockets) exposure watch (--api-url).'),
    ('swirl_live_ingress_backend_port_types', '/v1/live/network/ingress-backend-port-types', 'Read-only per-namespace Ingress named vs numeric backend ports & TLS secretName coverage matrix (--api-url).'),
    ('swirl_live_prom_targets_scrape_staleness_watch', '/v1/live/observability/prom-targets-scrape-staleness-watch', 'Read-only per-job Prometheus scrape freshness / staleness lag watchdog (seconds since last sample) (--api-url).'),
    ('swirl_live_host_disk_read_write_throughput_mbs', '/v1/live/host/disk-read-write-throughput-mbs', 'Read-only bare-metal block device live 5m Read & Write throughput (MB/s) top profiler (--api-url).'),
    ('swirl_live_platform_seal_900', '/v1/live/platform/seal-900', 'Read-only tamper-evident SHA-256 executive attestation sealing HISTORIC 900 OpenAPI 3.1 paths, 710 live MCP tools & 553-audit Hub (--api-url).'),
    ('swirl_live_pod_container_count_histogram', '/v1/live/workloads/pod-container-count-histogram', 'Read-only per-namespace Running pod container count histogram (1, 2 sidecar, 3+ multi) & initContainers (--api-url).'),
    ('swirl_live_pod_fsgroup_policy_matrix', '/v1/live/security/pod-fsgroup-policy-matrix', 'Read-only per-namespace Running pod securityContext.fsGroup & fsGroupChangePolicy (OnRootMismatch vs Always) matrix (--api-url).'),
    ('swirl_live_pvc_labels_and_annotations_hygiene', '/v1/live/storage/pvc-labels-and-annotations-hygiene', 'Read-only per-namespace PersistentVolumeClaim app-ownership labeling & annotation hygiene audit (--api-url).'),
    ('swirl_live_host_cpu_load_average_per_core', '/v1/live/host/cpu-load-average-per-core', 'Read-only bare-metal 1m/5m/15m Linux load averages normalized per logical CPU core (--api-url).'),
    ('swirl_live_deployment_max_surge_unavailable_audit', '/v1/live/workloads/deployment-max-surge-unavailable-audit', 'Read-only per-namespace Deployment RollingUpdate maxUnavailable=0 zero-downtime vs Recreate strategy audit (--api-url).'),
    ('swirl_live_pod_runas_group_and_fsgroup_audit', '/v1/live/security/pod-runas-group-and-fsgroup-audit', 'Read-only per-namespace Running container explicit runAsGroup (non-root GID vs GID 0 vs unspecified) audit (--api-url).'),
    ('swirl_live_service_endpoints_balance_ratio', '/v1/live/network/service-endpoints-balance-ratio', 'Read-only per-namespace Endpoints HA fan-out (>=2 ready IPs vs single vs zero ready) balance matrix (--api-url).'),
    ('swirl_live_prom_targets_scrape_series_per_job', '/v1/live/observability/prom-targets-scrape-series-per-job', 'Read-only per-job Prometheus post-relabel kept time-series share (%) cardinality breakdown (--api-url).'),
    ('swirl_live_host_network_tcp_estab_and_listen_watch', '/v1/live/host/network-tcp-estab-and-listen-watch', 'Read-only bare-metal Linux kernel TCP CurrEstab, ActiveOpens/s, PassiveOpens/s & In/OutSegs/s (--api-url).'),
    ('swirl_live_statefulset_volume_claim_templates', '/v1/live/workloads/statefulset-volume-claim-templates', 'Read-only per-namespace StatefulSet volumeClaimTemplates, projected GiB & podManagementPolicy audit (--api-url).'),
    ('swirl_live_pod_projected_volume_sources', '/v1/live/security/pod-projected-volume-sources', 'Read-only per-namespace Running pod projected volumes (bound SA token, configMap, secret, downwardAPI) (--api-url).'),
    ('swirl_live_ingress_host_tls_san_coverage', '/v1/live/network/ingress-host-tls-san-coverage', 'Read-only per-namespace Ingress routed hostnames matched by explicit spec.tls[].hosts SAN blocks (--api-url).'),
    ('swirl_live_prom_targets_scrape_sample_limit_headroom', '/v1/live/observability/prom-targets-scrape-sample-limit-headroom', 'Read-only per-job Prometheus peak single-target scraped sample spike watchdog (--api-url).'),
    ('swirl_live_host_memory_slab_reclaimable_ratio', '/v1/live/host/memory-slab-reclaimable-ratio', 'Read-only bare-metal Linux kernel Slab memory breakdown (Total, Reclaimable, Unreclaimable GiB & %) (--api-url).'),
    ('swirl_live_daemonset_update_strategy_audit', '/v1/live/workloads/daemonset-update-strategy-audit', 'Read-only per-namespace DaemonSet updateStrategy (RollingUpdate vs OnDelete) & readiness audit (--api-url).'),
    ('swirl_live_pod_volume_types_security_audit', '/v1/live/security/pod-volume-types-security-audit', 'Read-only cluster Running pod volume source types distribution (projected, emptyDir, PVC, secret, hostPath) (--api-url).'),
    ('swirl_live_networkpolicy_pod_selector_coverage', '/v1/live/network/networkpolicy-pod-selector-coverage', 'Read-only per-namespace NetworkPolicy blanket podSelector={} vs targeted selectors & Egress enforcement (--api-url).'),
    ('swirl_live_prom_targets_by_scrape_job_health', '/v1/live/observability/prom-targets-by-scrape-job-health', 'Read-only per-job Prometheus target count, average post-relabel samples/target & average scrape ms (--api-url).'),
    ('swirl_live_host_network_udp_and_icmp_rate', '/v1/live/host/network-udp-and-icmp-rate', 'Read-only bare-metal Linux kernel 5m UDP datagrams/errors & ICMP message rates (--api-url).'),
    ('swirl_live_cronjob_schedule_and_suspend_audit', '/v1/live/workloads/cronjob-schedule-and-suspend-audit', 'Read-only per-namespace CronJob active vs suspended status & concurrencyPolicy audit (--api-url).'),
    ('swirl_live_pod_host_ipc_pid_net_summary', '/v1/live/security/pod-host-ipc-pid-net-summary', 'Read-only unified per-namespace Running pod kernel isolation scorecard (hostNet/PID/IPC + hostUsers=false) (--api-url).'),
    ('swirl_live_pvc_unbound_and_terminating_watch', '/v1/live/storage/pvc-unbound-and-terminating-watch', 'Read-only watchdog for PVCs stuck in Pending/Lost phase or Terminating finalizer hang (--api-url).'),
    ('swirl_live_prom_targets_scrape_body_and_meta', '/v1/live/observability/prom-targets-scrape-body-and-meta', 'Read-only per-job Prometheus newly added series vs scraped samples churn ratio (%) (--api-url).'),
    ('swirl_live_host_cpu_entropy_and_boot_uptime', '/v1/live/host/cpu-entropy-and-boot-uptime', 'Read-only bare-metal Linux kernel entropy pool bits & continuous boot uptime days (--api-url).'),
    ('swirl_live_pod_image_pull_secrets_coverage', '/v1/live/workloads/pod-image-pull-secrets-coverage', 'Read-only per-namespace Running pod spec.imagePullSecrets private registry authentication coverage (--api-url).'),
    ('swirl_live_pod_readonly_configmap_mounts', '/v1/live/security/pod-readonly-configmap-mounts', 'Read-only per-namespace Running pod configMap volumeMounts explicit readOnly: true hardening audit (--api-url).'),
    ('swirl_live_service_internal_traffic_policy', '/v1/live/network/service-internal-traffic-policy', 'Read-only per-namespace Service internalTrafficPolicy (Local vs Cluster) & ipFamilyPolicy matrix (--api-url).'),
    ('swirl_live_prom_rule_eval_failures_watch', '/v1/live/observability/prom-rule-eval-failures-watch', 'Read-only Prometheus per-rule-group evaluation failures & missed iteration watchdog (--api-url).'),
    ('swirl_live_host_memory_hugepages_and_vmalloc_watch', '/v1/live/host/memory-hugepages-and-vmalloc-watch', 'Read-only bare-metal Linux kernel HardwareCorrupted RAM, VmallocUsed & DirectMap2M/1G GiB (--api-url).'),
    ('swirl_live_platform_seal_loop_800', '/v1/live/platform/seal-loop-800', 'Read-only tamper-evident SHA-256 executive attestation sealing Loop 800 Landmark (930 OpenAPI / 740 Live MCP / 583-Audit Hub) (--api-url).'),
    ('swirl_live_pod_restart_count_top', '/v1/live/workloads/pod-restart-count-top', 'Read-only top 25 Running containers ranked by cumulative restartCount across all namespaces (--api-url).'),
    ('swirl_live_pod_host_pid_ipc_net_exemptions', '/v1/live/security/pod-host-pid-ipc-net-exemptions', 'Read-only exact inventory of every Running pod sharing hostNetwork, hostPID or hostIPC (system vs app) (--api-url).'),
    ('swirl_live_longhorn_volume_actual_vs_provisioned', '/v1/live/storage/longhorn-volume-actual-vs-provisioned', 'Read-only top 25 Longhorn volumes ranked by actual disk usage vs provisioned capacity (thin-provisioning %) (--api-url).'),
    ('swirl_live_host_disk_queue_depth_and_merged_io', '/v1/live/host/disk-queue-depth-and-merged-io', 'Read-only bare-metal block device in-flight I/O queue depth & 5m merged Read/Write I/O rates (--api-url).'),
    ('swirl_live_pod_priority_and_preemption_audit', '/v1/live/workloads/pod-priority-and-preemption-audit', 'Read-only per-namespace Running pod priorityClassName (system-critical/custom/default) & preemptionPolicy audit (--api-url).'),
    ('swirl_live_pod_sysctls_allowlist_audit', '/v1/live/security/pod-sysctls-allowlist-audit', 'Read-only audit of Running pods declaring securityContext.sysctls against Kubernetes safe sysctl allowlist (--api-url).'),
    ('swirl_live_ingress_default_backend_watch', '/v1/live/network/ingress-default-backend-watch', 'Read-only per-namespace Ingress spec.defaultBackend fallback vs explicit host/path routing audit (--api-url).'),
    ('swirl_live_prom_targets_scrape_up_by_namespace', '/v1/live/observability/prom-targets-scrape-up-by-namespace', 'Read-only per-namespace Prometheus scrape target availability (up vs total targets & up %) (--api-url).'),
    ('swirl_live_host_network_softnet_processed_and_squeezed', '/v1/live/host/network-softnet-processed-and-squeezed', 'Read-only bare-metal Linux kernel 5m softnet packet ring processed/s, dropped/s & times_squeezed/s (--api-url).'),
    ('swirl_live_platform_seal_750_mcp', '/v1/live/platform/seal-750-mcp', 'Read-only tamper-evident SHA-256 executive attestation sealing 750 live read-only MCP tools & 940 OpenAPI 3.1 paths (--api-url).'),
    ('swirl_live_pod_termination_grace_over_60s_list', '/v1/live/workloads/pod-termination-grace-over-60s-list', 'Read-only exact inventory of Running pods with terminationGracePeriodSeconds > 60s for drain planning (--api-url).'),
    ('swirl_live_pod_seccomp_unconfined_list', '/v1/live/security/pod-seccomp-unconfined-list', 'Read-only exact inventory of Running pods lacking explicit RuntimeDefault/Localhost seccompProfile (--api-url).'),
    ('swirl_live_pvc_storage_capacity_top', '/v1/live/storage/pvc-storage-capacity-top', 'Read-only top 25 cluster PersistentVolumeClaims ranked by requested storage capacity (GiB) (--api-url).'),
    ('swirl_live_prom_targets_scrape_up_by_job_down_list', '/v1/live/observability/prom-targets-scrape-up-by-job-down-list', 'Read-only exact list of Prometheus scrape targets currently down (up == 0) across all jobs (--api-url).'),
    ('swirl_live_pod_oomkilled_history_watch', '/v1/live/workloads/pod-oomkilled-history-watch', 'Read-only watchdog scanning Running pods lastState.terminated for OOMKilled / Exit 137 history (--api-url).'),
    ('swirl_live_pod_nonroot_effective_matrix', '/v1/live/security/pod-nonroot-effective-matrix', 'Read-only per-namespace effective runAsNonRoot (pod + container override resolution) matrix (--api-url).'),
    ('swirl_live_service_session_affinity_timeout_audit', '/v1/live/network/service-session-affinity-timeout-audit', 'Read-only per-namespace Service ClientIP sessionAffinity & timeoutSeconds vs stateless None audit (--api-url).'),
    ('swirl_live_prom_tsdb_wal_corruptions_and_truncations', '/v1/live/observability/prom-tsdb-wal-corruptions-and-truncations', 'Read-only Prometheus TSDB WAL corruptions, truncations, failed truncations & fsync durability watchdog (--api-url).'),
    ('swirl_live_host_cpu_irq_and_steal_top_cores', '/v1/live/host/cpu-irq-and-steal-top-cores', 'Read-only per-logical-core 5m Linux kernel (system + irq + softirq) overhead % hot-core detector (--api-url).'),
    ('swirl_live_platform_seal_950', '/v1/live/platform/seal-950', 'Read-only tamper-evident SHA-256 executive attestation sealing 950 OpenAPI 3.1 paths, 760 live MCP tools & 603-Audit Hub (--api-url).'),
    ('swirl_live_pod_termination_log_fallback_list', '/v1/live/workloads/pod-termination-log-fallback-list', 'Read-only per-namespace Running container terminationMessagePolicy FallbackToLogsOnError vs File audit (--api-url).'),
    ('swirl_live_pod_seccomp_explicit_audit', '/v1/live/security/pod-seccomp-explicit-audit', 'Read-only per-namespace effective seccompProfile resolution (container override over pod securityContext) (--api-url).'),
    ('swirl_live_pvc_bound_volume_modes_summary', '/v1/live/storage/pvc-bound-volume-modes-summary', 'Read-only per-StorageClass Bound PVC summary split by volumeMode (Filesystem vs Block), RWX & GiB (--api-url).'),
    ('swirl_live_host_network_conntrack_ratio_watch', '/v1/live/host/network-conntrack-ratio-watch', 'Read-only bare-metal Linux kernel netfilter conntrack table utilization ratio %, active entries & limit headroom (--api-url).'),
    ('swirl_live_pod_evicted_and_failed_watch', '/v1/live/workloads/pod-evicted-and-failed-watch', 'Read-only cluster watchdog listing Failed or Evicted pods with reason & message (--api-url).'),
    ('swirl_live_pod_image_pull_backoff_watch', '/v1/live/workloads/pod-image-pull-backoff-watch', 'Read-only watchdog scanning containers for ImagePullBackOff, ErrImagePull, CrashLoopBackOff & config errors (--api-url).'),
    ('swirl_live_networkpolicy_namespace_gaps_list', '/v1/live/network/networkpolicy-namespace-gaps-list', 'Read-only per-namespace NetworkPolicy coverage audit spotting active namespaces with zero policies (--api-url).'),
    ('swirl_live_prom_alertmanager_silences_summary', '/v1/live/observability/prom-alertmanager-silences-summary', 'Read-only Alertmanager silences state breakdown (active, pending, expired) from Prometheus (--api-url).'),
    ('swirl_live_host_cpu_thermal_and_throttle_watch', '/v1/live/host/cpu-thermal-and-throttle-watch', 'Read-only bare-metal hardware hwmon temperature sensor audit (peak C, avg C & hot sensor watch) (--api-url).'),
    ('swirl_live_deployment_paused_rollouts_watch', '/v1/live/workloads/deployment-paused-rollouts-watch', 'Read-only watchdog detecting Deployments with spec.paused=true or stalled/unavailable rollouts (--api-url).'),
    ('swirl_live_pod_capabilities_drop_all_audit', '/v1/live/security/pod-capabilities-drop-all-audit', "Read-only per-namespace PSS-Restricted capabilities.drop=['ALL'] compliance across Running containers (--api-url)."),
    ('swirl_live_service_loadbalancer_ingress_watch', '/v1/live/network/service-loadbalancer-ingress-watch', 'Read-only inventory of LoadBalancer & NodePort Services verifying external IP assignment (--api-url).'),
    ('swirl_live_prom_tsdb_compactions_summary', '/v1/live/observability/prom-tsdb-compactions-summary', 'Read-only Prometheus TSDB compaction counters, failures & duration observations (--api-url).'),
    ('swirl_live_host_memory_page_faults_rate_watch', '/v1/live/host/memory-page-faults-rate-watch', 'Read-only bare-metal Linux 5m major/minor page-fault & page-in/page-out rate watchdog (--api-url).'),
    ('swirl_live_statefulset_ordered_vs_parallel_audit', '/v1/live/workloads/statefulset-ordered-vs-parallel-audit', 'Read-only StatefulSet podManagementPolicy (OrderedReady vs Parallel), updateStrategy & readiness audit (--api-url).'),
    ('swirl_live_pod_automount_token_explicit_audit', '/v1/live/security/pod-automount-token-explicit-audit', 'Read-only CIS 5.1.6 per-namespace audit of explicit automountServiceAccountToken=false hardening (--api-url).'),
    ('swirl_live_ingress_tls_secret_presence_audit', '/v1/live/network/ingress-tls-secret-presence-audit', 'Read-only Ingress spec.tls secretName coverage audit across all host routes (--api-url).'),
    ('swirl_live_prom_rule_group_missed_iterations', '/v1/live/observability/prom-rule-group-missed-iterations', 'Read-only Prometheus rule group missed evaluation iterations reliability watchdog (--api-url).'),
    ('swirl_live_host_memory_kernel_pagetables_overhead', '/v1/live/host/memory-kernel-pagetables-overhead', 'Read-only bare-metal Linux kernel PageTables, KernelStack & SUnreclaim memory overhead audit (--api-url).'),
    ('swirl_live_cronjob_concurrency_policy_audit', '/v1/live/workloads/cronjob-concurrency-policy-audit', 'Read-only CronJob concurrencyPolicy (Forbid/Replace/Allow) & history limits audit (--api-url).'),
    ('swirl_live_pod_readiness_probe_coverage_audit', '/v1/live/workloads/pod-readiness-probe-coverage-audit', 'Read-only per-namespace Running container readinessProbe coverage audit (--api-url).'),
    ('swirl_live_pvc_access_modes_breakdown_audit', '/v1/live/storage/pvc-access-modes-breakdown-audit', 'Read-only cluster PVC breakdown by access mode (RWO/RWX/ROX/RWOP) and total GiB (--api-url).'),
    ('swirl_live_prom_http_requests_handler_summary', '/v1/live/observability/prom-http-requests-handler-summary', 'Read-only top 10 Prometheus HTTP API handlers by cumulative request count (--api-url).'),
    ('swirl_live_host_network_physical_nic_throughput', '/v1/live/host/network-physical-nic-throughput', 'Read-only bare-metal physical NIC 5m Rx/Tx throughput in KB/s & Mbps (--api-url).'),
    ('swirl_live_pod_liveness_probe_coverage_audit', '/v1/live/workloads/pod-liveness-probe-coverage-audit', 'Read-only per-namespace Running container livenessProbe self-healing coverage audit (--api-url).'),
    ('swirl_live_pod_privileged_containers_watch', '/v1/live/security/pod-privileged-containers-watch', 'Read-only exact inventory of Running privileged=true containers (system vs workload violations) (--api-url).'),
    ('swirl_live_service_endpoint_port_mismatch_watch', '/v1/live/network/service-endpoint-port-mismatch-watch', 'Read-only cross-check of selector-backed Services vs Endpoints spotting zero-ready blackholes (--api-url).'),
    ('swirl_live_prom_tsdb_head_series_growth_watch', '/v1/live/observability/prom-tsdb-head-series-growth-watch', 'Read-only Prometheus TSDB head series, head chunks, chunks/series ratio & GC count watchdog (--api-url).'),
    ('swirl_live_host_cpu_context_switch_rate_watch', '/v1/live/host/cpu-context-switch-rate-watch', 'Read-only bare-metal Linux 5m context switches/s, hardware interrupts/s & process fork rate/s (--api-url).'),
    ('swirl_live_platform_seal_loop_850', '/v1/live/platform/seal-loop-850', 'Read-only tamper-evident SHA-256 executive attestation sealing Loop 850 (980 OpenAPI / 790 Live MCP / 633-Hub) (--api-url).'),
    ('swirl_live_daemonset_tolerations_coverage_audit', '/v1/live/workloads/daemonset-tolerations-coverage-audit', 'Read-only DaemonSet tolerations, control-plane coverage & node readiness audit (--api-url).'),
    ('swirl_live_pod_hostpath_mount_paths_audit', '/v1/live/security/pod-hostpath-mount-paths-audit', 'Read-only inventory of Running pod hostPath mounts flagging sensitive host paths & workload scope (--api-url).'),
    ('swirl_live_pvc_pending_claims_age_watch', '/v1/live/storage/pvc-pending-claims-age-watch', 'Read-only watchdog scanning PVCs for Pending or Lost claims with creation age in hours (--api-url).'),
    ('swirl_live_host_network_tcp_tw_and_orphan_watch', '/v1/live/host/network-tcp-tw-and-orphan-watch', 'Read-only bare-metal Linux TCP TIME_WAIT, orphaned, in-use & allocated sockets watchdog (--api-url).'),
    ('swirl_live_pod_startup_probe_coverage_audit', '/v1/live/workloads/pod-startup-probe-coverage-audit', 'Read-only per-namespace Running container startupProbe adoption & liveness-without-startup audit (--api-url).'),
    ('swirl_live_pod_readonly_rootfs_explicit_audit', '/v1/live/security/pod-readonly-rootfs-explicit-audit', 'Read-only inventory of Running containers with writable rootfs (system vs workload) (--api-url).'),
    ('swirl_live_service_clusterip_none_audit', '/v1/live/network/service-clusterip-none-audit', 'Read-only inventory of Headless Services (clusterIP=None) verifying selectors & publishNotReadyAddresses (--api-url).'),
    ('swirl_live_prom_alertmanager_notifications_total', '/v1/live/observability/prom-alertmanager-notifications-total', 'Read-only Alertmanager notification deliveries & failures per integration via Prometheus (--api-url).'),
    ('swirl_live_host_disk_io_time_weighted_watch', '/v1/live/host/disk-io-time-weighted-watch', 'Read-only bare-metal top-10 block devices 5m weighted I/O saturation time watchdog (--api-url).'),
    ('swirl_live_platform_seal_800_mcp', '/v1/live/platform/seal-800-mcp', 'Read-only tamper-evident SHA-256 executive attestation sealing 800 Live MCP tools, 990 OpenAPI & 643-Hub (--api-url).'),
    ('swirl_live_pod_container_envfrom_sources_audit', '/v1/live/workloads/pod-container-envfrom-sources-audit', 'Read-only zero-secret per-namespace audit of envFrom ConfigMap & Secret bulk sources (--api-url).'),
    ('swirl_live_pod_hostnetwork_exemptions_list', '/v1/live/security/pod-hostnetwork-exemptions-list', 'Read-only exact inventory of Running pods with hostNetwork=true (system vs workload) (--api-url).'),
    ('swirl_live_pvc_reclaim_policy_distribution', '/v1/live/storage/pvc-reclaim-policy-distribution', 'Read-only join of PVCs against StorageClasses auditing Retain vs Delete reclaim policies (--api-url).'),
    ('swirl_live_host_cpu_iowait_ratio_watch', '/v1/live/host/cpu-iowait-ratio-watch', 'Read-only bare-metal Linux 5m CPU mode breakdown (user %, system %, iowait %, idle %) (--api-url).'),
    ('swirl_live_deployment_min_ready_seconds_audit', '/v1/live/workloads/deployment-min-ready-seconds-audit', 'Read-only Deployment minReadySeconds soak-time & progressDeadlineSeconds audit (--api-url).'),
    ('swirl_live_pod_supplemental_groups_audit', '/v1/live/security/pod-supplemental-groups-audit', 'Read-only per-namespace Running pod fsGroup, fsGroupChangePolicy & supplementalGroups audit (--api-url).'),
    ('swirl_live_ingress_path_type_distribution', '/v1/live/network/ingress-path-type-distribution', 'Read-only distribution of Ingress HTTP rule pathType (Prefix, Exact, ImplementationSpecific) (--api-url).'),
    ('swirl_live_prom_scrape_duration_p95_watch', '/v1/live/observability/prom-scrape-duration-p95-watch', 'Read-only Prometheus fleet-wide scrape latency p95, max & avg milliseconds SLA watchdog (--api-url).'),
    ('swirl_live_host_memory_available_ratio_watch', '/v1/live/host/memory-available-ratio-watch', 'Read-only bare-metal Linux MemAvailable vs MemTotal & cached reclaimable RAM headroom (--api-url).'),
    ('swirl_live_platform_seal_1000', '/v1/live/platform/seal-1000', 'Read-only GRAND HISTORIC tamper-evident SHA-256 attestation sealing 1,000 OpenAPI 3.1 paths, 810 Live MCP tools & 653-Audit Hub (--api-url).'),
    ('swirl_live_pod_qos_class_breakdown_audit', '/v1/live/workloads/pod-qos-class-breakdown-audit', 'Read-only per-namespace Running pod QoS class breakdown (Guaranteed, Burstable, BestEffort) (--api-url).'),
    ('swirl_live_pod_init_container_images_audit', '/v1/live/workloads/pod-init-container-images-audit', 'Read-only audit of Running pod initContainers for :latest tag risk & resource limits (--api-url).'),
    ('swirl_live_pvc_mounted_vs_unmounted_audit', '/v1/live/storage/pvc-mounted-vs-unmounted-audit', 'Read-only cross-join of cluster PVCs vs Pod volume mounts detecting unmounted/orphaned PVCs (--api-url).'),
    ('swirl_live_prom_tsdb_head_chunks_ratio', '/v1/live/observability/prom-tsdb-head-chunks-ratio', 'Read-only Prometheus TSDB head chunks active, created, removed & chunks-per-series churn ledger (--api-url).'),
    ('swirl_live_pod_volume_subpath_usage_audit', '/v1/live/workloads/pod-volume-subpath-usage-audit', 'Read-only audit of Running container volumeMounts subPath/subPathExpr (ConfigMap live-reload caveats) (--api-url).'),
    ('swirl_live_pod_image_digest_vs_tag_audit', '/v1/live/security/pod-image-digest-vs-tag-audit', 'Read-only per-namespace audit of immutable @sha256: digest-pinned vs mutable :tag container images (--api-url).'),
    ('swirl_live_networkpolicy_egress_rules_audit', '/v1/live/network/networkpolicy-egress-rules-audit', 'Read-only per-namespace NetworkPolicy Egress vs Ingress-only policyTypes confinement audit (--api-url).'),
    ('swirl_live_prom_sd_discovered_targets_by_config', '/v1/live/observability/prom-sd-discovered-targets-by-config', 'Read-only Prometheus Service Discovery discovered targets per scrape config pool (--api-url).'),
    ('swirl_live_host_filefd_headroom_watch', '/v1/live/host/filefd-headroom-watch', 'Read-only bare-metal Linux kernel open file-descriptors & entropy pool headroom watchdog (--api-url).'),
    ('swirl_live_pod_container_lifecycle_hooks_list', '/v1/live/workloads/pod-container-lifecycle-hooks-list', 'Read-only inventory of Running containers with preStop/postStart graceful-shutdown hooks (--api-url).'),
    ('swirl_live_pod_runas_nonroot_explicit_list', '/v1/live/security/pod-runas-nonroot-explicit-list', 'Read-only inventory of Running containers lacking effective runAsNonRoot=true (system vs workload) (--api-url).'),
    ('swirl_live_pvc_storageclass_default_audit', '/v1/live/storage/pvc-storageclass-default-audit', 'Read-only StorageClass single-default hygiene, provisioner, binding mode & expansion audit (--api-url).'),
    ('swirl_live_prom_engine_queries_concurrency', '/v1/live/observability/prom-engine-queries-concurrency', 'Read-only Prometheus PromQL engine active queries, max concurrency budget & samples evaluated (--api-url).'),
    ('swirl_live_host_network_arp_and_neigh_watch', '/v1/live/host/network-arp-and-neigh-watch', 'Read-only bare-metal Linux L2 ARP/neighbor cache entries per network interface (--api-url).'),
    ('swirl_live_pod_env_valuefrom_fieldref_audit', '/v1/live/workloads/pod-env-valuefrom-fieldref-audit', 'Read-only zero-secret breakdown of Running container env sources (Downward API, CM, Secret, literal) (--api-url).'),
    ('swirl_live_pod_allow_priv_escalation_list', '/v1/live/security/pod-allow-priv-escalation-list', 'Read-only exact inventory of Running containers lacking allowPrivilegeEscalation=false (--api-url).'),
    ('swirl_live_service_external_name_audit', '/v1/live/network/service-external-name-audit', 'Read-only audit of Services for type=ExternalName SSRF guardrail & Service type distribution (--api-url).'),
    ('swirl_live_prom_engine_query_log_status', '/v1/live/observability/prom-engine-query-log-status', 'Read-only Prometheus PromQL engine query slice evaluations & query-log status (--api-url).'),
    ('swirl_live_host_disk_reads_writes_completed_watch', '/v1/live/host/disk-reads-writes-completed-watch', 'Read-only bare-metal block devices 5m Read & Write IOPS top consumers (--api-url).'),
    ('swirl_live_pod_container_imagepull_always_list', '/v1/live/workloads/pod-container-imagepull-always-list', 'Read-only exact inventory of Running containers with imagePullPolicy=Always (--api-url).'),
    ('swirl_live_pod_empty_dir_memory_medium_watch', '/v1/live/security/pod-empty-dir-memory-medium-watch', 'Read-only inventory of Running pods mounting RAM-backed emptyDir (medium=Memory) & sizeLimit bounds (--api-url).'),
    ('swirl_live_ingress_duplicate_hosts_watch', '/v1/live/network/ingress-duplicate-hosts-watch', 'Read-only Ingress conflict detector scanning for overlapping host+path routing collisions (--api-url).'),
    ('swirl_live_prom_tsdb_blocks_loaded_summary', '/v1/live/observability/prom-tsdb-blocks-loaded-summary', 'Read-only Prometheus TSDB on-disk blocks loaded & effective retention span in days (--api-url).'),
    ('swirl_live_host_cpu_load_vs_cores_watch', '/v1/live/host/cpu-load-vs-cores-watch', 'Read-only bare-metal Linux 1m/5m/15m load averages normalized by logical CPU cores (--api-url).'),
    ('swirl_live_pod_termination_grace_zero_list', '/v1/live/workloads/pod-termination-grace-zero-list', 'Read-only inventory of Running pods with terminationGracePeriodSeconds < 10s (abrupt SIGKILL risk) (--api-url).'),
    ('swirl_live_pod_runas_group_explicit_list', '/v1/live/security/pod-runas-group-explicit-list', 'Read-only per-namespace audit of explicit non-root runAsGroup (>0) vs GID 0 vs unset (--api-url).'),
    ('swirl_live_pvc_bound_without_storageclass_watch', '/v1/live/storage/pvc-bound-without-storageclass-watch', 'Read-only detector for PVCs missing an explicit storageClassName (static/legacy PV bindings) (--api-url).'),
    ('swirl_live_prom_tsdb_symbol_table_watch', '/v1/live/observability/prom-tsdb-symbol-table-watch', 'Read-only Prometheus TSDB symbol-table KiB size & head series created/removed churn ledger (--api-url).'),
    ('swirl_live_host_network_icmp_errors_rate_watch', '/v1/live/host/network-icmp-errors-rate-watch', 'Read-only bare-metal Linux 5m ICMP InErrors, InMsgs & OutMsgs packet rates watchdog (--api-url).'),
]

TOOLS = []
LIVE_READONLY_ROUTES = {}
for _spec in _TOOL_SPECS:
    if isinstance(_spec, dict):
        TOOLS.append(_spec)
    else:
        _name, _path, _desc = _spec[0], _spec[1], _spec[2]
        _props = _spec[3] if len(_spec) > 3 else {}
        TOOLS.append({'name': _name, 'description': _desc, 'inputSchema': {'type': 'object', 'properties': _props}})
        LIVE_READONLY_ROUTES[_name] = _path


def _strict_int(value, default, label):
    return cloud_validation.strict_int(value, label, default=default, allow_none=True)


def _format_live_api_http_error(err: HTTPError) -> str:
    with err:
        raw = err.read(65536).decode("utf-8", errors="replace")
        try:
            detail = json.loads(raw).get("error", raw)
        except json.JSONDecodeError:
            detail = raw
        return f"Live API HTTP {err.code}: {detail}"


def _build_live_api_request(api_url, path, *, token="", query=None):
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
    return Request(url, method="GET", headers=headers)


def _live_api_get(api_url, path, *, token="", query=None):
    req = _build_live_api_request(api_url, path, token=token, query=query)
    try:
        with urlopen(req, timeout=20) as resp:
            return json.loads(resp.read(16 * 1024 * 1024).decode("utf-8"))
    except HTTPError as err:
        raise cp.ControlPlaneError(_format_live_api_http_error(err)) from None
    except URLError as err:
        raise cp.ControlPlaneError(f"Live API connection error: {err.reason}") from None


_NS_QUERY_TOOLS = frozenset((
    "swirl_live_workloads", "swirl_live_cronjobs", "swirl_live_network_policies",
    "swirl_live_hardening", "swirl_live_services", "swirl_live_hygiene",
    "swirl_live_externalsecrets_audit", "swirl_live_scheduling", "swirl_live_pod_age",
))


def _req_str(args, key, err_msg):
    val = str(args.get(key) or "").strip()
    if not val:
        raise ValueError(err_msg)
    return val


def _req_pair_q(args, k1, k2, err_msg):
    v1, v2 = quote(str(args.get(k1) or ""), safe=""), quote(str(args.get(k2) or ""), safe="")
    if not v1 or not v2:
        raise ValueError(err_msg)
    return v1, v2


def _req_pos_ints(args, k1, k2):
    v1, v2 = _strict_int(args.get(k1), 0, k1), _strict_int(args.get(k2), 0, k2)
    if v1 <= 0 or v2 <= 0:
        raise ValueError(f"{k1} and {k2} must be positive integers")
    return v1, v2


class McpServer:
    def __init__(self, plane, principal, *, api_url=None, api_token=""):
        self.plane = plane
        self.principal = principal
        self.api_url = (api_url or "").strip() or None
        self.api_token = (api_token or "").strip()

    def _p(self):
        p = self.principal
        return p["org_id"], p["project_id"], p["actor"], p["role"], p.get("allowed_actions"), p.get("tag_scope")

    def _enforce(self, action="resource.list"):
        if self.plane is not None:
            org, proj, actor, role, allowed_actions, _ = self._p()
            self.plane._enforce(actor, role, action, org, proj, allowed_actions=allowed_actions)

    def _live_get(self, path, query=None):
        self._enforce("resource.list")
        return _live_api_get(self.api_url, path, token=self.api_token, query=query)

    def _mcp_live_route_trace(self, args):
        ns = _req_str(args, "namespace", "namespace is required")
        return self._live_get("/v1/live/routing/trace", query={
            "namespace": ns, "host": str(args.get("host") or ""), "service": str(args.get("service") or ""),
        })

    def _mcp_live_app_timeline(self, args):
        app = _req_str(args, "application", "application is required")
        return self._live_get(f"/v1/live/apps/{quote(app, safe='')}/timeline")

    def _mcp_live_promql(self, args):
        q_expr = _req_str(args, "query", "query is required")
        return self._live_get("/v1/live/prometheus/query", query={
            "query": q_expr, "mode": str(args.get("mode") or "instant"), "window": str(args.get("window") or "6h"),
        })

    def _mcp_live_workload_inspect(self, args):
        ns = str(args.get("namespace") or "").strip()
        kd = str(args.get("kind") or "").strip().lower()
        nm = str(args.get("name") or "").strip()
        if not ns or not kd or not nm:
            raise ValueError("namespace, kind, and name are required")
        return self._live_get(f"/v1/live/workloads/{quote(ns, safe='')}/{quote(kd, safe='')}/{quote(nm, safe='')}")

    def _mcp_live_deployment_env_keys(self, args):
        ns = str(args.get("namespace") or "").strip()
        dep = str(args.get("deployment") or "").strip()
        if not ns or not dep:
            raise ValueError("namespace and deployment are required")
        return self._live_get(
            f"/v1/live/workloads/{quote(ns, safe='')}/{quote(dep, safe='')}/env-keys",
            query={"compareNamespace": str(args.get("compareNamespace") or "").strip() or None},
        )

    def _mcp_live_argocd_details(self, args):
        app = _req_str(args, "application", "application is required")
        return self._live_get(f"/v1/live/argocd/applications/{quote(app, safe='')}/details")

    def _mcp_live_job_trace(self, args):
        pid, jid = _req_pos_ints(args, "project_id", "job_id")
        return self._live_get(f"/v1/live/gitlab/projects/{pid}/jobs/{jid}/trace")

    def _mcp_live_registry_tags(self, args):
        pid, rid = _req_pos_ints(args, "project_id", "repository_id")
        return self._live_get(f"/v1/live/gitlab/registry/{pid}/{rid}/tags")

    def _mcp_live_pipeline_jobs(self, args):
        pid, plid = _req_pos_ints(args, "project_id", "pipeline_id")
        return self._live_get(f"/v1/live/gitlab/pipelines/{pid}/{plid}/jobs")

    def _mcp_live_pod_detail(self, args):
        ns_q, pod_q = _req_pair_q(args, "namespace", "pod", "namespace and pod are required")
        return self._live_get(f"/v1/live/pods/{ns_q}/{pod_q}/detail")

    def _mcp_live_deployment_errors(self, args):
        ns_q, dep_q = _req_pair_q(args, "namespace", "deployment", "namespace and deployment are required")
        q_map = {"tail": _strict_int(args.get("tail"), 250, "tail")}
        raw_prev = args.get("previous")
        if raw_prev is not None:
            if not isinstance(raw_prev, bool):
                raise ValueError("previous must be a boolean")
            if raw_prev:
                q_map["previous"] = "true"
        return self._live_get(f"/v1/live/workloads/{ns_q}/{dep_q}/errors", query=q_map)

    def _mcp_live_deployment_history(self, args):
        ns_q, dep_q = _req_pair_q(args, "namespace", "deployment", "namespace and deployment are required")
        return self._live_get(f"/v1/live/workloads/{ns_q}/{dep_q}/history")

    def _mcp_driver_capabilities(self, args):
        caps_fn = getattr(self.plane.driver, "capabilities", None)
        return {
            "driver": "kubectl" if type(self.plane.driver).__name__ == "KubectlCozystackDriver" else "memory",
            "kinds": caps_fn() if callable(caps_fn) else {},
        }

    def _mcp_drift_status(self, args):
        org, proj, _, role, _, _ = self._p()
        self._enforce("resource.list")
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
            out_snap.update(missing_in_driver=scoped_missing, orphaned_in_driver=[], in_sync=len(scoped_missing) == 0, scoped_to_project=f"{org}/{proj}")
        return {"driver": "kubectl" if type(self.plane.driver).__name__ == "KubectlCozystackDriver" else "memory", **out_snap}

    def _mcp_render_manifests(self, args):
        org, proj, actor, role, allowed_actions, _ = self._p()
        res = self.plane.get_resource(args["resource_id"], actor=actor, role=role, allowed_actions=allowed_actions)
        if res["org_id"] != org or res["project_id"] != proj:
            raise cp.AuthorizationError("Resource belongs to another project")
        return self.plane.render_resource_manifests(args["resource_id"])

    def _mcp_create_sandbox_resource(self, args):
        org, proj, actor, role, allowed_actions, tag_scope = self._p()
        resource, job = self.plane.create_resource(
            org_id=org, project_id=proj, kind=args["kind"], name=args["name"],
            size=args.get("size", "standard"), region=args.get("region", "eu-west-1"),
            spec=args.get("spec"), tags={"env": str(args.get("env") or "sandbox").strip().lower(), "managed_by": "mcp"},
            idempotency_key=args.get("idempotency_key"), actor=actor, role=role,
            tag_scope=tag_scope, allowed_actions=allowed_actions,
        )
        return {"resource": resource, "operation": job}

    def _mcp_plan_deployment_waves(self, args):
        self._enforce("resource.list")
        raw_fail = args.get("failing_services")
        if raw_fail is not None and (isinstance(raw_fail, (str, bytes)) or not isinstance(raw_fail, (list, tuple, set))):
            raise ValueError("failing_services must be a list of service names, not a string")
        plan = app_deployment_order.plan_deployment_waves(args.get("services") or [])
        return {"plan": plan, "simulation": app_deployment_order.simulate_staged_deploy(plan, failing_services=set(raw_fail or []))}

    def _mcp_manage_ephemeral_preview(self, args):
        org, proj, actor, role, allowed_actions, _ = self._p()
        act = str(args.get("action") or "list").lower()
        if act == "list":
            self._enforce("resource.list")
            return {"items": console_governance.list_ephemeral_previews(self.plane, org_id=org, project_id=proj, actor=actor, role=role)}
        if act == "create":
            self._enforce("resource.create")
            return {"preview": console_governance.create_ephemeral_preview(
                self.plane, org_id=org, project_id=proj, app_name=str(args.get("app_name") or ""),
                mr_number=_strict_int(args.get("mr_number"), 0, "mr_number"),
                branch=str(args.get("branch") or ""), ttl_hours=_strict_int(args.get("ttl_hours"), 48, "ttl_hours"),
                actor=actor, role=role, allowed_actions=allowed_actions,
            )}
        raise ValueError(f"Unsupported preview action {act!r}")

    def _mcp_list_compliance_controls(self, args):
        self._enforce("resource.list")
        import yaml as _yaml  # noqa: PLC0415
        raw = _yaml.safe_load((ROOT / "k8s/files/compliance-controls.yaml").read_text(encoding="utf-8")) or {}
        fw_filter = str(args.get("framework") or "").strip().lower()
        ctrls = [
            {"id": c["id"], "title": c.get("title", ""), "frameworks": c.get("frameworks") or {}, "checks": len(c.get("checks") or [])}
            for c in (raw.get("controls") or [])
            if not fw_filter or fw_filter in (c.get("frameworks") or {})
        ]
        return {"frameworks": raw.get("frameworks") or {}, "controls": ctrls, "count": len(ctrls)}

    _LIVE_HANDLERS = {
        "swirl_live_route_trace": _mcp_live_route_trace,
        "swirl_live_app_timeline": _mcp_live_app_timeline,
        "swirl_live_promql": _mcp_live_promql,
        "swirl_live_workload_inspect": _mcp_live_workload_inspect,
        "swirl_live_deployment_env_keys": _mcp_live_deployment_env_keys,
        "swirl_live_argocd_details": _mcp_live_argocd_details,
        "swirl_live_job_trace": _mcp_live_job_trace,
        "swirl_live_registry_tags": _mcp_live_registry_tags,
        "swirl_live_pipeline_jobs": _mcp_live_pipeline_jobs,
        "swirl_live_pod_detail": _mcp_live_pod_detail,
        "swirl_live_deployment_errors": _mcp_live_deployment_errors,
        "swirl_live_deployment_history": _mcp_live_deployment_history,
    }

    _LOCAL_HANDLERS = {
        "swirl_list_sizes": lambda self, a: cloud_rate_card.effective_sizes(self.plane.conn, self.plane.catalog_path, a.get("category")),
        "swirl_get_rate_card": lambda self, a: cloud_rate_card.snapshot(self.plane.conn, self.plane.catalog_path),
        "swirl_driver_capabilities": _mcp_driver_capabilities,
        "swirl_drift_status": _mcp_drift_status,
        "swirl_render_golden_image_manifests": lambda self, a: cloud_images.render_golden_image_manifests(
            arch=str(a.get("arch") or "x86_64"), namespace=str(a.get("namespace") or "swirl-vm-images"),
            storage_class=str(a.get("storage_class") or "longhorn"),
        ),
        "swirl_list_resources": lambda self, a: self.plane.list_resources(self.principal["org_id"], self.principal["project_id"], kind=a.get("kind"), actor=self.principal["actor"], role=self.principal["role"], allowed_actions=self.principal.get("allowed_actions")),
        "swirl_get_quota": lambda self, a: (self._enforce("quota.read"), self.plane.get_quota(self.principal["org_id"], self.principal["project_id"]))[1],
        "swirl_get_metering": lambda self, a: self.plane.metering_report(self.principal["org_id"], self.principal["project_id"], actor=self.principal["actor"], role=self.principal["role"], allowed_actions=self.principal.get("allowed_actions")),
        "swirl_list_events": lambda self, a: self.plane.list_audit_events(self.principal["org_id"], self.principal["project_id"], limit=_strict_int(a.get("limit"), 50, "limit"), actor=self.principal["actor"], role=self.principal["role"], allowed_actions=self.principal.get("allowed_actions")),
        "swirl_render_manifests": _mcp_render_manifests,
        "swirl_list_hosts": lambda self, a: self.plane.list_hosts(region=a.get("region"), actor=self.principal["actor"], role=self.principal["role"], allowed_actions=self.principal.get("allowed_actions")),
        "swirl_create_sandbox_resource": _mcp_create_sandbox_resource,
        "swirl_plan_deployment_waves": _mcp_plan_deployment_waves,
        "swirl_list_deployments": lambda self, a: (self._enforce("resource.list"), {"items": console_governance.list_deployments(self.plane, org_id=self.principal["org_id"], project_id=self.principal["project_id"], actor=self.principal["actor"], role=self.principal["role"])})[1],
        "swirl_manage_ephemeral_preview": _mcp_manage_ephemeral_preview,
        "swirl_list_compliance_controls": _mcp_list_compliance_controls,
        "swirl_baremetal_providers": lambda self, a: eu_baremetal.list_provider_accounts(self.plane),
        "swirl_baremetal_offerings": lambda self, a: bm_cat.search_offerings(
            provider=a.get("provider"), country=a.get("country"),
            min_cores=_strict_int(a.get("min_cores"), 0, "min_cores"),
            min_ram_gib=_strict_int(a.get("min_ram_gib"), 0, "min_ram_gib"),
            max_monthly_eur=float(a["max_monthly_eur"]) if a.get("max_monthly_eur") is not None else None,
            require_gpu=bool(a.get("require_gpu", False)),
            sort_by=str(a.get("sort_by") or "monthly_eur"),
        ),
        "swirl_baremetal_recommend": lambda self, a: bm_cat.recommend_for_workload(
            str(a.get("workload_role") or ""),
            node_count=_strict_int(a.get("node_count"), 3, "node_count") if a.get("node_count") is not None else None,
            max_total_monthly_eur=float(a["max_total_monthly_eur"]) if a.get("max_total_monthly_eur") is not None else None,
            preferred_country=a.get("preferred_country"),
        ),
        "swirl_baremetal_topology": lambda self, a: bm_cat.analyze_topology_resilience([
            {"provider": s["provider"], "datacenter": s["datacenter"], "country": s["country"]}
            for s in eu_baremetal.list_servers(self.plane)
        ]),
        "swirl_baremetal_servers": lambda self, a: {"items": eu_baremetal.list_servers(self.plane)},
        "swirl_baremetal_summary": lambda self, a: eu_baremetal.summarize_fleet_finops(self.plane),
        "swirl_baremetal_network_plan": lambda self, a: eu_baremetal.render_private_network_plan(self.plane, provider=a.get("provider")),
        "swirl_baremetal_tofu_export": lambda self, a: (lambda fl: {"serverCount": len(fl), "hcl": eu_baremetal.render_baremetal_tofu_hcl(fl)})(eu_baremetal.list_servers(self.plane)),
        "swirl_baremetal_wipe_certificates": lambda self, a: (lambda cs: {"count": len(cs), "items": cs})(eu_baremetal.list_wipe_certificates(self.plane)),
        "swirl_baremetal_blueprints": lambda self, a: eu_baremetal.list_cluster_blueprints(),
        "swirl_baremetal_ansible_inventory": lambda self, a: eu_baremetal.render_ansible_inventory(
            self.plane, include_quarantined=bool(a.get("include_quarantined")), ansible_user=str(a.get("ansible_user") or "swirl"),
        ),
        "swirl_baremetal_compare": lambda self, a: eu_baremetal.compare_offerings_tco(a.get("skus"), months=int(a.get("months") or 12)),
        "swirl_baremetal_tco": lambda self, a: eu_baremetal.compute_fleet_tco(self.plane, months=int(a.get("months") or 12)),
        "swirl_baremetal_compliance_report": lambda self, a: eu_baremetal.build_baremetal_compliance_report(self.plane),
        "swirl_baremetal_auction_watchlists": lambda self, a: eu_baremetal.list_auction_watchlists(self.plane),
        "swirl_baremetal_auction_matches": lambda self, a: eu_baremetal.evaluate_auction_watchlists(self.plane, include_live_auction=bool(a.get("live"))),
        "swirl_baremetal_maintenance_plan": lambda self, a: eu_baremetal.build_maintenance_plan(
            self.plane, target_os=str(a.get("target_os") or "ubuntu-24.04-lts"),
            max_concurrent_workers=int(a.get("max_concurrent") or 1),
        ),
        "swirl_baremetal_scale_advisor": lambda self, a: eu_baremetal.advise_baremetal_expansion(
            self.plane,
            cpu_pct_override=float(a["cpu_pct"]) if a.get("cpu_pct") is not None else None,
            ram_pct_override=float(a["ram_pct"]) if a.get("ram_pct") is not None else None,
            node_count_override=int(a["nodes"]) if a.get("nodes") is not None else None,
            target_pct=float(a.get("target_pct") or 65.0),
            max_monthly_eur=float(a["max_monthly_eur"]) if a.get("max_monthly_eur") is not None else None,
        ),
        "swirl_baremetal_failover_plan": lambda self, a: eu_baremetal.build_failover_plan(
            self.plane,
            base_domain=str(a.get("base_domain") or "example.com"),
            bgp_asn=int(a.get("bgp_asn") or 64512),
        ),
        "swirl_baremetal_sustainability": lambda self, a: eu_baremetal.compute_fleet_sustainability(
            self.plane,
            horizon_years=int(a.get("horizon_years") or 4),
            pue_override=float(a["pue_override"]) if a.get("pue_override") is not None else None,
        ),
        "swirl_baremetal_ipxe_profile": lambda self, a: eu_baremetal.render_ipxe_netboot_profile(
            self.plane,
            os_profile=str(a.get("os_profile") or "ubuntu-24.04-lts"),
            kernel_mirror=str(a.get("kernel_mirror") or "https://boot.example.eu/ipxe"),
            seed_base_url=str(a.get("seed_base_url") or "https://cloud.example.eu/v1/baremetal/seed"),
        ),
        "swirl_baremetal_backup_placement": lambda self, a: eu_baremetal.plan_offsite_backup_targets(
            self.plane,
            retention_days=int(a.get("retention_days") or 35),
            storage_multiplier=float(a.get("storage_multiplier") or 1.5),
            require_worm=not bool(a.get("allow_non_worm")),
        ),
        "swirl_baremetal_incidents": lambda self, a: eu_baremetal.list_provider_incidents(
            self.plane, provider=str(a.get("provider") or "").strip() or None,
        ),
        "swirl_baremetal_sla_audit": lambda self, a: eu_baremetal.audit_provider_sla_credits(self.plane),
        "swirl_baremetal_latency_matrix": lambda self, a: eu_baremetal.build_latency_matrix(
            self.plane, target_rtt_ms=float(a.get("target_rtt_ms") or 15.0),
        ),
        "swirl_baremetal_renewals": lambda self, a: eu_baremetal.build_renewal_calendar(
            self.plane,
            refresh_horizon_months=int(a.get("refresh_horizon_months") or 36),
            notice_lead_days=int(a.get("notice_lead_days") or 30),
        ),
        "swirl_baremetal_migration_plan": lambda self, a: eu_baremetal.build_migration_plan(
            self.plane,
            target_provider=str(a.get("target_provider") or ""),
            max_monthly_eur=float(a["max_monthly_eur"]) if a.get("max_monthly_eur") is not None else None,
        ),
        "swirl_baremetal_benchmarks": lambda self, a: eu_baremetal.build_hardware_benchmarks(
            workload=str(a.get("workload") or "general"),
            provider=str(a.get("provider") or ""),
            max_monthly_eur=float(a["max_monthly_eur"]) if a.get("max_monthly_eur") is not None else None,
            limit=int(a.get("limit") or 25),
        ),
        "swirl_baremetal_dr_simulate": lambda self, a: eu_baremetal.simulate_dr_failover(
            self.plane,
            scenario=str(a.get("scenario") or "provider"),
            target=str(a.get("target") or ""),
        ),
        "swirl_baremetal_budget_forecast": lambda self, a: eu_baremetal.build_budget_forecast(
            self.plane,
            months=int(a.get("months") or 24),
            growth_nodes_per_quarter=int(a["growth_per_quarter"]) if a.get("growth_per_quarter") is not None else 1,
            vat_pct=float(a["vat_pct"]) if a.get("vat_pct") is not None else 20.0,
            avg_growth_node_eur=float(a.get("avg_node_eur") or 89.0),
        ),
        "swirl_baremetal_firmware_audit": lambda self, a: eu_baremetal.build_firmware_audit(
            self.plane, require_secure_boot=not bool(a.get("allow_no_secure_boot")),
        ),
        "swirl_baremetal_rfp_pack": lambda self, a: eu_baremetal.build_procurement_rfp_pack(
            org_name=str(a.get("org_name") or "Sovereign EU Platform"), node_count=int(a.get("nodes") or 3),
            min_cores=int(a.get("min_cores") or 8), min_ram_gib=int(a.get("min_ram_gib") or 64),
            min_storage_gib=int(a.get("min_storage_gib") or 900),
        ),
        "swirl_baremetal_rack_plan": lambda self, a: eu_baremetal.build_rack_power_plan(
            self.plane, rack_u=int(a.get("rack_u") or 42),
            voltage_v=int(a.get("voltage_v") or 230), pdu_breaker_amps=float(a.get("pdu_amps") or 16.0),
        ),
        "swirl_baremetal_jurisdiction_audit": lambda self, a: eu_baremetal.build_jurisdiction_audit(
            self.plane, require_eu_owned=not bool(a.get("allow_non_eu_parent")),
        ),
        "swirl_baremetal_burn_in_summary": lambda self, a: eu_baremetal.build_burn_in_summary(
            self.plane, max_wear_pct=float(a.get("max_wear_pct") or 80.0),
        ),
        "swirl_baremetal_wireguard_mesh": lambda self, a: eu_baremetal.build_wireguard_mesh_configs(
            self.plane, listen_port=int(a.get("port") or 51820),
            mtu=int(a.get("mtu") or 1420), rotation_days=int(a.get("rotation_days") or 90),
        ),
        "swirl_baremetal_readiness_seal": lambda self, a: eu_baremetal.build_readiness_seal(
            self.plane, org_name=str(a.get("org_name") or "Sovereign EU Platform"),
            require_secure_boot=not bool(a.get("allow_no_secure_boot")),
        ),
        "swirl_baremetal_bandwidth_audit": lambda self, a: eu_baremetal.build_bandwidth_audit(
            self.plane, monthly_egress_tb=float(a.get("egress_tb") or 20.0),
            hyperscaler_eur_per_gb=float(a.get("hyperscaler_rate") or 0.085),
        ),
        "swirl_baremetal_storage_layout": lambda self, a: eu_baremetal.build_storage_layout_plan(
            self.plane, layout=str(a.get("layout") or "raid1-nvme-luks"),
            longhorn_reserve_pct=float(a.get("reserve_pct") or 30.0), replica_count=int(a.get("replicas") or 3),
        ),
    }

    def _live_readonly_query(self, name, args):
        if name in _NS_QUERY_TOOLS:
            return {"namespace": args.get("namespace")}
        if name == "swirl_live_events":
            return {"namespace": args.get("namespace"), "type": args.get("type")}
        if name == "swirl_live_postmortem":
            return {"hours": args.get("hours")}
        return None

    def _call_tool(self, name, arguments):
        if arguments is None:
            args = {}
        elif isinstance(arguments, dict):
            args = arguments
        else:
            raise ValueError("Tool arguments must be a JSON object")

        live_fn = self._LIVE_HANDLERS.get(name)
        if live_fn is not None:
            return live_fn(self, args)
        if name in LIVE_READONLY_ROUTES:
            return self._live_get(LIVE_READONLY_ROUTES[name], query=self._live_readonly_query(name, args))
        if self.plane is None:
            raise cp.ControlPlaneError(f"Tool {name!r} requires local --db mode (only swirl_live_* tools run without --db)")
        local_fn = self._LOCAL_HANDLERS.get(name)
        if local_fn is not None:
            return local_fn(self, args)
        raise cp.ControlPlaneError(f"Unknown MCP tool {name!r}")

    def handle(self, request):
        req_id = request.get("id")
        method = request.get("method")
        raw_params = request.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected JSON object"},
            }
        params = raw_params or {}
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


def _resolve_mcp_principal(plane, args, api_key: str) -> dict | None:
    if plane is not None:
        if api_key:
            principal = plane.authenticate_api_key(api_key)
            if principal is None:
                print("ERROR: SWIRL_CLOUD_API_KEY is invalid, expired or revoked", file=sys.stderr)
            return principal
        if not args.org or not args.project:
            print("ERROR: Provide SWIRL_CLOUD_API_KEY or both --org and --project for read-only local mode", file=sys.stderr)
            return None
        return {
            "actor": "mcp:local-readonly",
            "role": "agent",
            "org_id": args.org,
            "project_id": args.project,
            "allowed_actions": set(cp.READ_ACTIONS),
            "tag_scope": None,
        }
    if not api_key:
        print("ERROR: Remote-only --api-url MCP mode requires SWIRL_CLOUD_API_KEY", file=sys.stderr)
        return None
    return {
        "actor": "mcp:remote-readonly",
        "role": "agent",
        "org_id": args.org or "default",
        "project_id": args.project or "default",
        "allowed_actions": set(cp.READ_ACTIONS),
        "tag_scope": None,
    }


def _serve_mcp_stdio(server: McpServer) -> None:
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
        principal = _resolve_mcp_principal(plane, args, api_key)
        if principal is None:
            return 1
        _serve_mcp_stdio(McpServer(plane, principal, api_url=args.api_url, api_token=api_key))
        return 0
    finally:
        if plane is not None:
            plane.close()


if __name__ == "__main__":
    sys.exit(main())
