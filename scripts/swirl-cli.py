#!/usr/bin/env python3
"""Swirl Cloud CLI for Cozystack/Ubicloud-style cloud resources (ADR 0043).

Supports both direct local SQLite mode (--db) and remote /v1 HTTP API client mode
(--api-url with bearer token supplied via SWIRL_CLOUD_API_KEY environment variable).

Examples:
  scripts/swirl-cli.py --db state.db sizes
  scripts/swirl-cli.py --api-url http://127.0.0.1:8090 --org acme --project web vm list
  scripts/swirl-cli.py --db state.db --org acme --project web vm create --name api-1 --size vm-standard-2
  scripts/swirl-cli.py --db state.db reconcile
  scripts/swirl-cli.py --db state.db render vm_...
"""

import argparse
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import shlex
import sys
import tarfile
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlparse
from urllib.request import Request, urlopen

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_billing  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cloud_images  # noqa: E402
import cloud_placement  # noqa: E402
import cloud_rate_card  # noqa: E402
import cloud_sizes  # noqa: E402
import cloud_tofu  # noqa: E402
import cloud_validation as cv  # noqa: E402
import cozystack_driver  # noqa: E402
import eu_baremetal  # noqa: E402
import eu_baremetal_catalog as bm_cat  # noqa: E402

KIND_MAP = {
    "vm": "vm",
    "network": "network",
    "volume": "volume",
    "firewall": "firewall",
    "db": "postgres",
    "k8s": "kubernetes",
    "bucket": "bucket",
    "runner": "runner",
    "lb": "loadbalancer",
    "ip": "public_ip",
    "valkey": "valkey",
    "clickhouse": "clickhouse",
    "mariadb": "mariadb",
    "kafka": "kafka",
    "rabbitmq": "rabbitmq",
    "nats": "nats",
    "opensearch": "opensearch",
    "qdrant": "qdrant",
    "ferretdb": "ferretdb",
}

# Declarative live GET subcommands: (action, api_path, help_text, mode[, arg_help])
# mode: '' = plain GET, 'ns' = optional --namespace query filter, 'md' = optional --markdown output
_LIVE_GET_SPECS = (
    ('summary', '/v1/live/cluster/summary', 'Show live cluster node, workload, ExternalSecret, and warning event summary', ''),
    ('workloads', '/v1/live/workloads', 'List live Deployments and Pods', 'ns', 'Filter workloads by namespace'),
    ('argocd', '/v1/live/argocd/applications', 'List live Argo CD GitOps Applications', ''),
    ('apps', '/v1/live/apps', 'Show Live Application 360 Service Catalog (Argo CD + Deployments + Pods + CPU/RAM + HTTPS URLs + 6h SLO)', ''),
    ('cronjobs', '/v1/live/cronjobs', 'List live Kubernetes CronJobs and recent Job status', 'ns', 'Filter CronJobs by namespace'),
    ('configmaps', '/v1/live/configmaps', 'List non-secret application ConfigMaps across apps/apps-int/apps-uat/corp', 'ns', 'Filter ConfigMaps by application namespace'),
    ('routing', '/v1/live/routing', 'List live Kubernetes Ingress routes and cert-manager TLS Certificates', ''),
    ('probes', '/v1/live/probes', 'Show live synthetic HTTPS availability probes, 6h SLO uptime, page probes, and Keycloak SSO sign-in probes', ''),
    ('certificates', '/v1/live/certificates', 'Show live HTTPS endpoint TLS certificates, Traefik TLS certificates, and K3s PKI certificate expiration inventory', ''),
    ('host-maintenance', '/v1/live/host/maintenance', 'Show live host systemd maintenance timers, audit seal, evidence pack, restore drill, AIDE file integrity, and mail relay health', ''),
    ('services', '/v1/live/services', 'List live Kubernetes Services and ready/not-ready Endpoint counts', 'ns', 'Filter Services by namespace'),
    ('quotas', '/v1/live/quotas', 'List live Kubernetes Namespace ResourceQuotas (used vs hard limits)', ''),
    ('netpols', '/v1/live/networkpolicies', 'List live Kubernetes NetworkPolicies and Zero-Trust default-deny posture', 'ns', 'Filter NetworkPolicies by namespace'),
    ('db-roles', '/v1/live/db-access/roles', 'List layered Vault dynamic PostgreSQL database roles', ''),
    ('metering', '/v1/live/metering', 'Show live per-namespace Prometheus resource & EUR metering', ''),
    ('rightsizing', '/v1/live/finops/rightsizing', 'Show live FinOps container right-sizing, OOM-risk, and reclaimable CPU/RAM headroom', ''),
    ('invoices', '/v1/live/finops/invoices', 'List sealed monthly metered EUR invoices', ''),
    ('compliance', '/v1/compliance/live', 'Show live Prometheus compliance proof scores and check statuses', ''),
    ('posture', '/v1/live/telemetry/posture', 'Show live bare-metal NVMe SMART, Lynis, TLS cert expiry, SLOs, and 14 governance duties', ''),
    ('alerts', '/v1/live/alerts', 'Show live firing and pending Prometheus alerts and rule-group health', ''),
    ('silences', '/v1/live/alerts/silences', 'List active and pending Alertmanager silences', ''),
    ('credential-ages', '/v1/live/vault/credential-ages', 'Show live Vault secret rotation ages from Prometheus (metadata only)', ''),
    ('vulnerabilities', '/v1/live/security/vulnerabilities', 'Show live Trivy container image and host package CVE summary from Prometheus', ''),
    ('hardening', '/v1/live/security/hardening', 'Audit live Kubernetes workloads against PSS-Restricted and resource-limit controls', 'ns', 'Filter hardening audit by namespace'),
    ('images', '/v1/live/images', 'Show live running container image supply-chain & SHA-256 digest pinning inventory', 'ns', 'Filter running pods by namespace'),
    ('datastores', '/v1/live/datastores', 'Show live PostgreSQL, Redis, Kafka, MongoDB, Elasticsearch, and Longhorn storage telemetry', ''),
    ('capacity', '/v1/live/capacity', 'Show live Kubernetes node and per-namespace CPU/RAM/pod headroom budget', ''),
    ('hotspots', '/v1/live/workloads/hotspots', 'Show live top CPU and RAM consuming Kubernetes pods from Prometheus', ''),
    ('pipelines', '/v1/live/gitlab/pipelines', 'Show recent live GitLab CI/CD pipelines across all group repositories', ''),
    ('registry', '/v1/live/gitlab/registry', 'List OCI container repositories in the live sovereign GitLab Container Registry', ''),
    ('iam-oidc', '/v1/live/iam/oidc-status', 'Show live Keycloak OIDC discovery and active public JWKS signing keys', ''),
    ('export-readiness', '/v1/live/export/readiness', 'Show live 11-domain sovereign exit export readiness matrix', ''),
    ('triage', '/v1/live/incidents/triage', 'Run automated live cluster incident triage and health score across alerts, pods, Argo CD, storage runway, OOM risk, and host timers', ''),
    ('status', '/v1/live/status', 'Probe live control plane backend integrations (Kubernetes, Prometheus, Alertmanager, Vault, Keycloak, GitLab) and latencies', ''),
    ('app-matrix', '/v1/live/apps/environments', 'Compare live application Git revisions and container image tags across int/uat/prod/corp environments', ''),
    ('dr-readiness', '/v1/live/dr/readiness', 'Compute live Disaster Recovery & RPO Confidence Scorecard across Longhorn backups, restore drills, audit seal, and backup timers', ''),
    ('governance', '/v1/live/governance', 'Inspect live Kubernetes PriorityClasses, PodDisruptionBudgets, LimitRanges, and StorageClasses', ''),
    ('prom-targets', '/v1/live/prometheus/targets', 'Inspect live Prometheus scrape targets health (UP/DOWN, latencies, errors) and TSDB series count', ''),
    ('host-storage', '/v1/live/host/storage', 'Inspect live bare-metal host filesystems, NVMe firmware/wear endurance, disk I/O MB/s, and thermal sensors', ''),
    ('logging', '/v1/live/observability/logging', 'Inspect live Elasticsearch cluster health, document count, JVM heap, disk fill, and Fluent Bit shipping rate', ''),
    ('vault-status', '/v1/live/vault/status', 'Inspect live Vault KMS seal/active/version status and External Secrets Operator 24h sync health (zero secret reads)', ''),
    ('argocd-metrics', '/v1/live/argocd/metrics', 'Inspect live Argo CD GitOps controller reconciliation rate, P95 latency, Git fetch ms, and 24h sync counts', ''),
    ('runners', '/v1/live/gitlab/runners', 'Inspect live GitLab CI Runner fleet concurrency slots, active jobs, 24h job pass rate, and queue P90 latency', ''),
    ('controlplane', '/v1/live/cluster/controlplane', 'Inspect live CoreDNS query rate/cache hit/P95 latency and K3s API server SLI telemetry', ''),
    ('restarts', '/v1/live/workloads/restarts', 'Forensic audit of live container restarts, OOMKills (exit 137), CrashLoopBackOff, and termination exit codes', 'ns'),
    ('slo', '/v1/live/slo/budgets', 'Show live multi-window SLO availability (5m/30m/1h/6h) and error-budget burn rates across all services', ''),
    ('network', '/v1/live/network/telemetry', 'Show live host NIC bandwidth (Mbps), TCP socket states, packet drops, and per-namespace pod traffic', ''),
    ('pvcs', '/v1/live/storage/pvcs', 'Show all live Kubernetes PVCs joined with Prometheus byte fill percentage, inode utilization, and fill runway days', ''),
    ('report', '/v1/live/executive/report', 'Generate live Executive Platform Health & Sovereignty Report (JSON or --markdown)', 'md', 'Print ready-to-share GFM Markdown instead of JSON'),
    ('topology', '/v1/live/topology/graph', 'Export live Kubernetes service dependency graph (Ingresses -> Services -> Deployments)', 'ns'),
    ('preflight', '/v1/live/deploy/preflight', 'Run the 8-gate live Release Pre-Flight check before deploying to production', ''),
    ('iam-sessions-summary', '/v1/live/iam/sessions/summary', 'Aggregate all currently active Keycloak SSO sessions across the realm', ''),
    ('drain-readiness', '/v1/live/cluster/drain-readiness', 'Simulate node maintenance and reboot drain readiness (PDB blockers, StatefulSets, single-replica impact)', ''),
    ('configmaps-diff', '/v1/live/configmaps/diff', 'Compare non-secret application ConfigMaps across apps-int, apps-uat, apps, and corp for cross-env drift', ''),
    ('alert-rules', '/v1/live/alerts/rules', 'List all configured live Prometheus alerting rules, states, severities, and PromQL queries', ''),
    ('throttling', '/v1/live/workloads/throttling', 'Inspect live per-container CPU CFS throttling and memory limit saturation pressure from Prometheus', ''),
    ('dora', '/v1/live/dora/metrics', 'Compute live DORA engineering metrics (Deployment Frequency, CI Lead Time, Change Failure Rate, SLO Reliability)', ''),
    ('hygiene', '/v1/live/workloads/hygiene', 'Audit live workloads for SRE production-readiness hygiene (probes, requests, memory limits, mutable tags)', 'ns'),
    ('api-metrics', '/v1/live/api/metrics', 'Inspect Console API runtime HTTP telemetry (requests, gzip bandwidth saved, 304 cache hits, slowest P95 routes)', ''),
    ('cronjobs-health', '/v1/live/cronjobs/health', 'Inspect CronJob SLA health (failed recent jobs, stale schedules, suspended, never-ran)', ''),
    ('storage-health', '/v1/live/storage/health', 'Inspect Longhorn Volume robustness (healthy, degraded, faulted), replicas, and actual vs nominal GiB', ''),
    ('netpol-audit', '/v1/live/networkpolicies/audit', 'Audit pod-level Zero-Trust NetworkPolicy Ingress and Egress selector coverage across namespaces', ''),
    ('services-audit', '/v1/live/services/audit', 'Audit Kubernetes Services for dead Ingress backends, zero-ready endpoints, and exposed NodePort or LoadBalancer types', ''),
    ('forecast', '/v1/live/observability/capacity-forecast', 'Compute 30-day and 90-day linear capacity saturation forecast (CPU, RAM, root disk, PVC pool, TSDB)', ''),
    ('es-audit', '/v1/live/vault/externalsecrets/audit', 'Audit ExternalSecrets sync age, Vault SecretStore refs, and staleness across readable namespaces', 'ns'),
    ('mrs-audit', '/v1/live/gitlab/mrs/audit', 'Inspect open GitLab Merge Requests and flag stale MRs older than 7 days', ''),
    ('scheduling', '/v1/live/workloads/scheduling', 'Classify live Pods by QoS class, PriorityClass distribution, and Pending pod causes', 'ns'),
    ('sovereignty', '/v1/live/sovereignty/scorecard', 'Compute live 8-pillar Sovereign Cloud and Operational Maturity Scorecard (0-100 + letter grade)', ''),
    ('registry-hygiene', '/v1/live/gitlab/registry/hygiene', 'Cross-reference sovereign GitLab Container Registry repositories against running cluster pod images', ''),
    ('rightsizing-patches', '/v1/live/finops/rightsizing/patches', 'Generate copy-paste Kubernetes resources YAML right-sizing patches from live Prometheus telemetry', ''),
    ('pod-age', '/v1/live/workloads/age-audit', 'Audit running Pod ages across readable namespaces to flag stale >30d runtimes', 'ns'),
    ('silences-audit', '/v1/live/alerts/silences/audit', 'Audit Alertmanager silences for long-lived >7d blind spots and suppressed firing alerts', ''),
    ('quotas-audit', '/v1/live/quotas/audit', 'Audit ResourceQuota utilization percentages and flag dimensions nearing exhaustion', ''),
    ('weekly-digest', '/v1/live/slo/weekly-digest', 'Generate a ready-to-share Weekly Operations and SLA Digest (JSON or Markdown)', 'md', 'Print Markdown digest instead of JSON'),
    ('efficiency', '/v1/live/workloads/efficiency', 'Inspect per-namespace CPU and Memory allocation efficiency (actual vs requested slack)', ''),
    ('host-info', '/v1/live/host/info', 'Inspect bare-metal host OS, kernel, K3s kubelet, containerd, uptime days, and load averages', ''),
    ('events-summary', '/v1/live/events/summary', 'Aggregate live Kubernetes Warning and Normal events by reason, namespace, and noisiest objects', ''),
    ('capabilities', '/v1/live/capabilities', 'Inspect live platform capabilities, connected backends, and caller RBAC permissions', ''),
    ('runbooks', '/v1/live/incidents/runbooks', 'Match live active anomalies to contextual SRE remediation playbooks and CLI commands', ''),
    ('iam-audit', '/v1/live/iam/security-audit', 'Run live Keycloak realm IAM security posture audit (0-100 score and remediation findings)', ''),
    ('health-matrix', '/v1/live/health/matrix', 'Display status-page-ready live health matrix across all 10 core platform subsystems', ''),
    ('stuck-pods', '/v1/live/workloads/stuck-pods', 'Detect Evicted, Failed, CrashLoopBackOff, ImagePullBackOff, Pending, Terminating, and stale Completed pods', 'ns', 'Optional namespace filter'),
    ('prom-cardinality', '/v1/live/prometheus/cardinality', 'Inspect live Prometheus TSDB metric cardinality, top metrics, and label memory bytes', ''),
    ('argocd-drift', '/v1/live/argocd/drift', 'Inspect fleet-wide Argo CD GitOps resource drift across all Applications', ''),
    ('probes-audit', '/v1/live/workloads/probes-audit', 'Audit Deployments, StatefulSets, and DaemonSets for readiness/liveness probes and preStop hooks', 'ns', 'Optional namespace filter'),
    ('alerts-noise', '/v1/live/alerts/noise', 'Run 7-day Prometheus alert fatigue and flapping noise leaderboard', ''),
    ('backups-audit', '/v1/live/storage/backups/audit', 'Audit Longhorn off-site backup RPO freshness and VolumeSnapshot coverage per volume', ''),
    ('sa-audit', '/v1/live/security/serviceaccounts', 'Audit running Pods for Kubernetes ServiceAccount token exposure (CIS 5.1.5 / 5.1.6)', 'ns', 'Optional namespace filter'),
    ('image-policy', '/v1/live/security/image-policy', 'Audit running container images for mutable tags, digest pinning, and sovereign registry share', 'ns', 'Optional namespace filter'),
    ('routing-audit', '/v1/live/routing/audit', 'Audit every Kubernetes Ingress route for TLS enablement, backing Service, and Ready Endpoints', ''),
    ('datastores-saturation', '/v1/live/datastores/saturation', 'Run live PostgreSQL, Redis, and Elasticsearch saturation and tuning advisor', ''),
    ('rollouts-audit', '/v1/live/workloads/rollouts-audit', 'Detect stalled Deployment/StatefulSet/DaemonSet rollouts and partial availability', 'ns', 'Optional namespace filter'),
    ('security-posture', '/v1/live/security/posture', 'Generate unified 6-pillar CISO Security Posture Scorecard (JSON or Markdown)', 'md', 'Print Markdown security brief instead of JSON'),
    ('finops-waste', '/v1/live/finops/waste', 'Generate live FinOps idle capacity, detached volume, and over-provisioned slack waste report', ''),
    ('limits-audit', '/v1/live/workloads/limits-audit', 'Audit running containers for missing CPU/Memory limits (OOM-bomb risk) and extreme burst ratios', 'ns', 'Optional namespace filter'),
    ('dr-report', '/v1/live/dr/report', 'Generate auditor-ready SHA-256 Disaster Recovery and Continuity Report (JSON or Markdown)', 'md', 'Print Markdown DR report instead of JSON'),
    ('ci-failures', '/v1/live/gitlab/ci/failures', 'Run live GitLab CI pipeline failure forensics and per-project success rate analysis', ''),
    ('host-security', '/v1/live/host/security', 'Inspect bare-metal host hardening & integrity scorecard (Lynis, SMART, updates, AIDE, reboot)', ''),
    ('handover', '/v1/live/sre/handover', 'Generate SHA-256 SRE on-call shift handover brief (JSON or Markdown)', 'md', 'Print Markdown handover brief instead of JSON'),
    ('pdb-audit', '/v1/live/cluster/pdb-audit', 'Audit HA workload PodDisruptionBudget coverage and identify drain-blocking PDBs', ''),
    ('cm-audit', '/v1/live/configmaps/audit', 'Audit ConfigMap sizes against the 1 MiB etcd limit and flag suspicious secret-like key names', ''),
    ('audit-summary', '/v1/live/audit/summary', 'Aggregate platform append-only audit activity by actor, action, and allowed/denied outcome', ''),
    ('ephemeral-storage', '/v1/live/storage/ephemeral', 'Inspect top 20 Kubernetes pods consuming node ephemeral rootfs/EmptyDir storage', ''),
    ('namespaces', '/v1/live/namespaces/summary', 'List multi-tenant directory of readable Kubernetes namespaces with live resource footprints', ''),
    ('gitlab-releases', '/v1/live/gitlab/releases', 'List latest Git release tags and recent activity across sovereign GitLab projects', ''),
    ('notifications-health', '/v1/live/notifications/health', 'Inspect Alertmanager, Postfix SMTP relay, and Console webhook notification pipeline health', ''),
    ('boot-times', '/v1/live/workloads/boot-times', 'Profile Pod cold-start / boot durations (PodScheduled -> Ready seconds)', 'ns', 'Optional namespace filter'),
    ('prom-rules-perf', '/v1/live/prometheus/rules-perf', 'Profile Prometheus alerting/recording rule group evaluation latency', ''),
    ('tls-audit', '/v1/live/routing/tls-audit', 'Detect Ingress (host, path) collisions and non-ready cert-manager TLS Certificates', ''),
    ('apps-parity', '/v1/live/apps/parity', 'Compare Deployments across apps-int, apps-uat, and apps (prod) for parity and tag drift', ''),
    ('platform-scorecard', '/v1/live/platform/scorecard', 'Generate single-number Executive Platform Scorecard (JSON or Markdown)', 'md', 'Print Markdown scorecard instead of JSON'),
    ('warning-events', '/v1/live/events/warnings', 'List deduplicated live Kubernetes Warning events grouped by triage category', ''),
    ('network-drops', '/v1/live/network/drops', 'Inspect 24h Pod/CNI network packet drops, errors, and host TCP retransmission rate', ''),
    ('storage-iops', '/v1/live/storage/iops', 'Inspect bare-metal NVMe/SSD block device IOPS, read/write latency ms, and I/O utilization', ''),
    ('rotation-calendar', '/v1/live/security/rotation-calendar', 'Display unified 90-day TLS certificate and Vault credential rotation calendar', ''),
    ('memory-leaks', '/v1/live/workloads/memory-leaks', 'Detect containers with steady 6h memory growth slopes and estimate hours to OOMKill', ''),
    ('workloads-headroom', '/v1/live/workloads/headroom', 'Classify containers by memory limit headroom (tight >80 pct, healthy, underutilized <15 pct)', ''),
    ('prom-jobs', '/v1/live/prometheus/jobs', 'Break down Prometheus scrape jobs by samples scraped, UP/DOWN targets, and scrape ms', ''),
    ('cronjobs-schedule', '/v1/live/cronjobs/schedule', 'Audit CronJobs for overlapping schedules, concurrencyPolicy, and history limits', ''),
    ('exit-checklist', '/v1/live/exit/checklist', 'Generate SHA-256 EU Data Act live exit and portability checklist (JSON or Markdown)', 'md', 'Print Markdown checklist instead of JSON'),
    ('security-privileges', '/v1/live/security/privileges', 'Deep-scan running Pods for privileged containers, hostNetwork/PID, hostPath, and dangerous capabilities', 'ns', 'Optional namespace filter'),
    ('golden-signals', '/v1/live/observability/golden-signals', 'Display Google SRE Four Golden Signals (Latency, Traffic, Errors, Saturation) live from Prometheus', ''),
    ('cpu-limits', '/v1/live/workloads/cpu-limits', 'Compare live 15m container CPU usage against CPU requests and limits for throttling risk', ''),
    ('apiserver-health', '/v1/live/cluster/apiserver', 'Inspect K3s API server request rate by HTTP verb, 5xx rate, P95 latency, and inflight count', ''),
    ('tls-compliance', '/v1/live/security/tls-compliance', 'Audit all monitored HTTPS endpoints for TLS 1.2/1.3 compliance and cert expiry runway', ''),
    ('crash-rate', '/v1/live/workloads/crash-rate', 'Detect active 1h and 24h container restart velocity from Prometheus', ''),
    ('storage-forecast', '/v1/live/storage/forecast', 'Calculate per-PVC 7d linear storage growth rate and days until 85 pct full', ''),
    ('argocd-velocity', '/v1/live/argocd/velocity', 'Compute per-application GitOps deployment velocity (24h, 7d, 30d) from Argo CD history', ''),
    ('runtimes-audit', '/v1/live/workloads/runtimes', 'Generate live Architecture and Runtime Stack Bill-of-Materials from running images', ''),
    ('routing-sli', '/v1/live/routing/sli', 'Compute 24h Edge HTTP Availability SLI across all Traefik services from Prometheus', ''),
    ('readiness-summary', '/v1/live/readiness/summary', 'Display single-call executive platform readiness summary across all subsystems', ''),
)
_LIVE_GET_ROUTES = {spec[0]: (spec[1], spec[3]) for spec in _LIVE_GET_SPECS}

SWIRL_CONFIG_PATH = Path(os.environ.get("SWIRL_CONFIG_FILE") or (Path.home() / ".config" / "swirl" / "config.json"))


def _load_saved_config():
    try:
        if SWIRL_CONFIG_PATH.is_file():
            return json.loads(SWIRL_CONFIG_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pass
    return {}


class RemoteApiError(RuntimeError):
    """Raised when the remote /v1 HTTP API returns a non-2xx error."""


def _validate_base_url(base_url):
    clean = str(base_url or "").strip().rstrip("/")
    parsed = urlparse(clean)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise RemoteApiError("Remote --api-url must use http:// or https:// with a host")
    return clean


def _format_remote_http_error(err: HTTPError) -> str:
    with err:
        raw = err.read(65536).decode("utf-8", errors="replace")
        try:
            detail = json.loads(raw).get("error", raw)
        except json.JSONDecodeError:
            detail = raw
        return f"HTTP {err.code}: {detail}"


def _build_remote_request(base_url, method, path, *, payload=None, query=None, idempotency_key=None):
    url = _validate_base_url(base_url) + path
    if query:
        qs = urlencode({k: v for k, v in query.items() if v is not None})
        if qs:
            url = f"{url}?{qs}"
    headers = {}
    token = os.environ.get("SWIRL_CLOUD_API_KEY", "").strip() or str(_load_saved_config().get("token") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    return Request(url, data=data, method=method, headers=headers)


def _remote_request(base_url, method, path, *, payload=None, query=None, idempotency_key=None):
    req = _build_remote_request(base_url, method, path, payload=payload, query=query, idempotency_key=idempotency_key)
    try:
        with urlopen(req, timeout=30) as resp:
            return json.loads(resp.read(16 * 1024 * 1024).decode("utf-8"))
    except HTTPError as err:
        raise RemoteApiError(_format_remote_http_error(err)) from None
    except URLError as err:
        raise RemoteApiError(f"Connection error: {err.reason}") from None


def parse_tags(items):
    tags = {}
    for entry in items or []:
        if "=" not in entry:
            raise ValueError(f"Tag must be KEY=VALUE, got {entry!r}")
        key, value = entry.split("=", 1)
        tags[key.strip()] = value.strip()
    return tags


def _add_org_policy_and_network_parsers(sub):
    org_p = sub.add_parser("org", help="Manage organization-wide quotas, spending policy, and suspension")
    org_sub = org_p.add_subparsers(dest="action", required=True)
    org_sub.add_parser("quotas")
    org_sub.add_parser("policy-show")
    opset = org_sub.add_parser("policy-set")
    opset.add_argument("--monthly-ceiling-eur", type=float)
    opset.add_argument("--dual-approval-threshold-eur", type=float)
    org_sub.add_parser("suspend").add_argument("--reason", default="policy-action")
    org_sub.add_parser("unsuspend")
    oexit = org_sub.add_parser("exit-bundle", help="Download a SHA-256-sealed EU Data Act .tar.gz portability bundle")
    oexit.add_argument("--output", required=True, help="Output .tar.gz file path")
    oexit.add_argument("--notice-days", type=int, default=30)
    oexit.add_argument("--transition-days", type=int, default=30)

    appr_p = sub.add_parser("approval", help="Manage two-person high-value order approvals")
    appr_sub = appr_p.add_subparsers(dest="action", required=True)
    appr_sub.add_parser("list")
    areq = appr_sub.add_parser("request")
    areq.add_argument("--kind", required=True)
    areq.add_argument("--name", required=True)
    areq.add_argument("--size", default="standard")
    areq.add_argument("--region", default="eu-west-1")
    areq.add_argument("--tag", action="append", default=[])
    areq.add_argument("--spec-json", default="{}")
    appr_sub.add_parser("approve").add_argument("approval_id")

    frz_p = sub.add_parser("freeze", help="Inspect, enable, or clear project environment release freezes")
    frz_sub = frz_p.add_subparsers(dest="action", required=True)
    frz_sub.add_parser("show").add_argument("--env", default="prod")
    fset = frz_sub.add_parser("set")
    fset.add_argument("--env", default="prod")
    fset.add_argument("--reason", default="scheduled release freeze")
    frz_sub.add_parser("clear").add_argument("--env", default="prod")

    peer_p = sub.add_parser("peering", help="Request or approve cross-project VPC peerings")
    peer_sub = peer_p.add_subparsers(dest="action", required=True)
    preq = peer_sub.add_parser("request")
    preq.add_argument("--source", dest="source_network_id", required=True)
    preq.add_argument("--target", dest="target_network_id", required=True)
    preq.add_argument("--endpoint-resource", dest="endpoint_resource_id")
    preq.add_argument("--endpoint-port", dest="endpoint_port", type=int)
    peer_sub.add_parser("approve").add_argument("peering_id")


def _add_governance_parsers(sub):
    sizes_p = sub.add_parser("sizes", help="List canonical fixed-price sizes")
    sizes_p.add_argument("--category", choices=cloud_sizes.CATEGORIES)

    quota_p = sub.add_parser("quota", help="Show or update project quota")
    quota_sub = quota_p.add_subparsers(dest="action", required=True)
    quota_sub.add_parser("show")
    qset = quota_sub.add_parser("set")
    for flag in ("--vcpu", "--memory-mib", "--volume-gib", "--bucket-gib", "--resources", "--public-ips", "--loadbalancers", "--gpus"):
        qset.add_argument(flag, type=int)
    qset.add_argument("--monthly-ceiling-eur", type=float)

    sub.add_parser("price-promise", help="Show published price promise and EUR price history ledger")

    rc_p = sub.add_parser("rate-card", help="Show, update or reset the enterprise pricing rate card")
    rc_sub = rc_p.add_subparsers(dest="action", required=True)
    rc_sub.add_parser("show")
    rc_set = rc_sub.add_parser("set")
    rc_set.add_argument("--currency", help="ISO 4217 currency code (e.g. EUR, CHF, GBP)")
    rc_set.add_argument("--metering", action="append", default=[], help="KEY=VALUE metering unit rate (repeatable)")
    rc_set.add_argument("--price", action="append", default=[], help="CATEGORY/SIZE=VALUE monthly price (repeatable)")
    rc_set.add_argument("--from-json", help="Load a full rate-card JSON file (replaces current overrides)")
    rc_sub.add_parser("reset")

    sub.add_parser("driver-capabilities", help="Show which resource kinds the active driver can provision")

    im_p = sub.add_parser("image-manifests", help="Render declarative CDI DataVolume/DataSource manifests for golden VM images")
    im_p.add_argument("--arch", choices=("x86_64", "arm64"), default="x86_64")
    im_p.add_argument("--namespace", default="swirl-vm-images")
    im_p.add_argument("--storage-class", default="longhorn")
    im_p.add_argument("--registry-prefix", default="registry.example.com/swirl-vm-images")
    im_p.add_argument("--yaml", action="store_true", help="Print raw multi-document YAML instead of JSON")
    _add_org_policy_and_network_parsers(sub)


def _add_postgres_kind_parsers(rsub):
    pg_rep = rsub.add_parser("replicas")
    pg_rep.add_argument("resource_id")
    pg_rep.add_argument("--count", type=int)
    pg_rep.add_argument("--standalone", action="store_true")
    pg_rep.add_argument("--name")
    pg_upg = rsub.add_parser("upgrade")
    pg_upg.add_argument("resource_id")
    pg_upg.add_argument("--target-version", required=True)
    pg_upg.add_argument("--dry-run", action="store_true")
    pg_fk = rsub.add_parser("fork")
    pg_fk.add_argument("resource_id")
    pg_fk.add_argument("--name", required=True)
    pg_fk.add_argument("--snapshot")
    pg_fk.add_argument("--target-time")
    rsub.add_parser("metrics").add_argument("resource_id")
    pg_psql = rsub.add_parser("psql")
    pg_psql.add_argument("resource_id")
    pg_psql.add_argument("--user", default="app")


def _add_k8s_kind_parsers(rsub):
    k8s_kc = rsub.add_parser("kubeconfig")
    k8s_kc.add_argument("resource_id")
    k8s_kc.add_argument("--output")
    k8s_ad = rsub.add_parser("addons")
    k8s_ad.add_argument("resource_id")
    k8s_ad.add_argument("--json", action="store_true", dest="as_json")
    k8s_np = rsub.add_parser("node-pools")
    k8s_np.add_argument("resource_id")
    k8s_np.add_argument("--add-name")
    k8s_np.add_argument("--vm-size", default="vm-standard-2")
    k8s_np.add_argument("--replicas", type=int, default=2)
    k8s_np.add_argument("--gpus", type=int, default=0)
    k8s_np.add_argument("--delete-name")
    k8s_up = rsub.add_parser("upgrade")
    k8s_up.add_argument("resource_id")
    k8s_up.add_argument("--target-version", required=True)


def _add_vm_kind_parsers(rsub):
    rsub.add_parser("stop").add_argument("resource_id")
    rsub.add_parser("start").add_argument("resource_id")
    rbt = rsub.add_parser("reboot")
    rbt.add_argument("resource_id")
    rbt.add_argument("--force", action="store_true")
    imds_p = rsub.add_parser("imds")
    imds_p.add_argument("resource_id")
    imds_p.add_argument("--path", default="")
    ssh_p = rsub.add_parser("ssh")
    ssh_p.add_argument("resource_id")
    ssh_p.add_argument("--user", default="ubuntu")
    for act in ("attach-volume", "detach-volume"):
        vp = rsub.add_parser(act)
        vp.add_argument("resource_id")
        vp.add_argument("--volume-id", required=True)
    rb = rsub.add_parser("rebuild")
    rb.add_argument("resource_id")
    rb.add_argument("--image", required=True)
    rb.add_argument("--ssh-key")
    cn = rsub.add_parser("console")
    cn.add_argument("resource_id")
    cn.add_argument("--protocol", choices=("serial", "vnc"), default="serial")
    cn.add_argument("--ttl", type=int, default=600)
    cn.add_argument("--connect", action="store_true", help="Open an interactive RFC 6455 WebSocket serial console immediately (requires --api-url)")


def _add_kind_create_flags(c, kind):
    if kind == "network":
        c.add_argument("--cidr", default="10.240.0.0/24")
    elif kind == "vm":
        c.add_argument("--network", dest="network_id")
        c.add_argument("--volume", dest="volume_ids", action="append", default=[])
        c.add_argument("--image", default="ubuntu-24.04-lts")
        c.add_argument("--ssh-public-key", default="")
    elif kind == "firewall":
        c.add_argument("--target", dest="target_id", required=True)
        c.add_argument("--port", type=int, required=True)
        c.add_argument("--protocol", default="TCP")
        c.add_argument("--cidr", default="10.0.0.0/8")
    elif kind == "postgres":
        c.add_argument("--backup-s3")


def _add_resource_kind_parsers(sub):
    resizable = ("vm", "volume", "postgres", "kubernetes", "bucket", "runner", "valkey", "clickhouse", "loadbalancer", "mariadb", "kafka", "rabbitmq", "nats", "opensearch", "qdrant", "ferretdb")
    for cmd, kind in KIND_MAP.items():
        rp = sub.add_parser(cmd, help=f"Manage {kind} resources")
        rsub = rp.add_subparsers(dest="action", required=True)
        rsub.add_parser("list")
        c = rsub.add_parser("create")
        c.add_argument("--name", required=True)
        c.add_argument("--size", default="standard")
        c.add_argument("--region", default="eu-west-1")
        c.add_argument("--tag", action="append", default=[])
        c.add_argument("--idempotency-key")
        c.add_argument("--spec-json", default="{}")
        _add_kind_create_flags(c, kind)
        rsub.add_parser("delete").add_argument("resource_id")
        if kind in resizable:
            rz = rsub.add_parser("resize")
            rz.add_argument("resource_id")
            rz.add_argument("--size", required=True)
        if kind == "postgres":
            _add_postgres_kind_parsers(rsub)
        elif kind == "kubernetes":
            _add_k8s_kind_parsers(rsub)
        elif kind == "bucket":
            bkt_pre = rsub.add_parser("presign")
            bkt_pre.add_argument("bucket_name")
            bkt_pre.add_argument("object_key")
            bkt_pre.add_argument("--method", choices=("GET", "PUT"), default="GET")
            bkt_pre.add_argument("--expires", type=int, default=3600)
        elif kind == "vm":
            _add_vm_kind_parsers(rsub)


def _add_platform_resource_parsers(sub):
    key_p = sub.add_parser("key", help="Manage hashed project API keys")
    key_sub = key_p.add_subparsers(dest="action", required=True)
    key_sub.add_parser("list")
    kc = key_sub.add_parser("create")
    kc.add_argument("--name", required=True)
    kc.add_argument("--key-role", default="developer", choices=cp.ROLES)
    kc.add_argument("--expires-days", type=int, default=90)
    kc.add_argument("--tag-scope", action="append", default=[])
    key_sub.add_parser("revoke").add_argument("key_id")

    host_p = sub.add_parser("host", help="Manage hypervisor hosts as capacity")
    host_sub = host_p.add_subparsers(dest="action", required=True)
    host_sub.add_parser("list").add_argument("--region")
    he = host_sub.add_parser("enroll")
    he.add_argument("--name", required=True)
    he.add_argument("--region", default="eu-west-1")
    he.add_argument("--zone", default="a")
    he.add_argument("--arch", default="x86_64", choices=("x86_64", "arm64"))
    he.add_argument("--vcpu", type=float, required=True)
    he.add_argument("--memory-mib", type=int, required=True)
    he.add_argument("--disk-gib", type=int, required=True)
    he.add_argument("--gpus", type=int, default=0)
    host_sub.add_parser("drain").add_argument("host_id")
    host_sub.add_parser("retire").add_argument("host_id")

    snap_p = sub.add_parser("snapshot", help="Manage VM and volume snapshots and clones")
    snap_sub = snap_p.add_subparsers(dest="action", required=True)
    snap_sub.add_parser("list")
    sc = snap_sub.add_parser("create")
    sc.add_argument("resource_id")
    sc.add_argument("--name", required=True)
    sc.add_argument("--retention-days", type=int, default=14)
    sr = snap_sub.add_parser("restore")
    sr.add_argument("snapshot_id")
    sr.add_argument("--name", required=True)


def _add_platform_parsers(sub):
    login_p = sub.add_parser("login", help="Save remote Swirl Cloud API endpoint and bearer token (~/.config/swirl/config.json)")
    login_p.add_argument("--endpoint", required=True)
    login_p.add_argument("--token", required=True)

    ai_p = sub.add_parser("ai-chat", help="Send a prompt to the Sovereign OpenAI-compatible AI Inference Gateway")
    ai_p.add_argument("prompt")
    ai_p.add_argument("--model", default="mistral-small-3.1-24b")
    ai_p.add_argument("--temperature", type=float, default=0.2)

    pkg_p = sub.add_parser("pkg", help="Manage SwirlCatalogPackage declarative cloud extensions")
    pkg_sub = pkg_p.add_subparsers(dest="action", required=True)
    pkg_sub.add_parser("list")
    pkg_inst = pkg_sub.add_parser("install")
    pkg_inst.add_argument("slug")
    pkg_inst.add_argument("--release")
    pkg_inst.add_argument("--values-json", default="{}")
    pkg_sub.add_parser("uninstall").add_argument("release")

    sub.add_parser("sync", help="Inspect or trigger live data-plane status & cluster node sync").add_argument("--run", action="store_true", help="Trigger an immediate live reconciliation sync")

    rag_p = sub.add_parser("rag", help="Manage project-scoped Sovereign RAG Workbench documents and vector queries")
    rag_sub = rag_p.add_subparsers(dest="action", required=True)
    rag_sub.add_parser("list")
    rag_ing = rag_sub.add_parser("ingest")
    rag_ing.add_argument("--title", required=True)
    rag_ing.add_argument("--content", required=True)
    rag_q = rag_sub.add_parser("query")
    rag_q.add_argument("question")
    rag_q.add_argument("--top-k", type=int, default=3)
    rag_q.add_argument("--model", default="")
    rag_sub.add_parser("delete").add_argument("document_id")

    sub.add_parser("render", help="Render Cozystack/Kubernetes YAML manifests for a resource").add_argument("resource_id")
    sub.add_parser("reconcile", help="Run durable job worker to drain queued jobs (local --db mode)").add_argument("--worker-id", default="cli-worker")
    sub.add_parser("meter", help="Show exact relational resource-hour metering report")
    inv_p = sub.add_parser("invoice", help="Generate monthly EUR invoice from order-time locked rates")
    inv_p.add_argument("--year", type=int)
    inv_p.add_argument("--month", type=int)
    inv_p.add_argument("--country", default="FR")
    inv_p.add_argument("--eu-vat-valid", action="store_true")
    sub.add_parser("events", help="Show append-only project audit events").add_argument("--role-filter", choices=cp.ROLES, help="Filter audit events by actor role (e.g. agent)")
    sub.add_parser("drift", help="Compare desired DB state against live driver state").add_argument("--refresh", action="store_true", help="Force an immediate live sweep in remote --api-url mode")
    sub.add_parser("export-tofu", help="Export project resources as OpenTofu HCL").add_argument("--endpoint", default="http://127.0.0.1:8090/v1")
    _add_platform_resource_parsers(sub)


def _add_live_ops_parsers(live_sub, _ns_arg):
    lpq = live_sub.add_parser("promql", help="Execute a read-only live Prometheus PromQL instant or range query")
    lpq.add_argument("query", help="PromQL expression (<= 600 chars)")
    lpq.add_argument("--range", dest="is_range", action="store_true", help="Run a query_range time-series query")
    lpq.add_argument("--window", choices=("1h", "6h", "24h", "7d"), default="6h")

    ldc = live_sub.add_parser("db-creds", help="Mint short-lived personal PostgreSQL credentials from Vault")
    ldc.add_argument("role", help="Vault database role name (e.g. app-swirl_demo_app_int-rw)")
    ldc.add_argument("--export-env", action="store_true", help="Emit shell PG* export lines for psql")

    ldr = live_sub.add_parser("db-restore", help="Launch a sandboxed PostgreSQL or MongoDB restore verify/clone Job")
    ldr.add_argument("engine", choices=("postgres", "mongodb"))
    ldr.add_argument("database")
    ldr.add_argument("--mode", choices=("verify", "clone"), default="verify")

    lsc = live_sub.add_parser("silence-create", help="Create a time-bounded audited Alertmanager silence")
    lsc.add_argument("--alertname", required=True)
    lsc.add_argument("--namespace")
    lsc.add_argument("--duration-minutes", type=int, default=60)
    lsc.add_argument("--comment", required=True)
    live_sub.add_parser("silence-expire", help="Expire an active or pending Alertmanager silence").add_argument("silence_id")

    laud = live_sub.add_parser("audit", help="Show platform-wide append-only live cluster & control-plane audit log")
    laud.add_argument("--limit", type=int, default=100)
    laud.add_argument("--action-prefix", help="Filter audit events by action prefix (e.g. live.)")

    lev = live_sub.add_parser("events", help="List recent live Kubernetes cluster events with namespace and type filters")
    lev.add_argument("--namespace", help="Filter events by namespace")
    lev.add_argument("--type", dest="event_type", choices=("Warning", "Normal"), help="Filter by event type")
    lev.add_argument("--limit", type=int, default=100)

    lpj = live_sub.add_parser("pipeline-jobs", help="List individual CI jobs and durations for a live GitLab pipeline")
    lpj.add_argument("project_id", type=int)
    lpj.add_argument("pipeline_id", type=int)
    ltp = live_sub.add_parser("trigger-pipeline", help="Trigger a new live GitLab CI/CD pipeline on a repository ref")
    ltp.add_argument("project_id", type=int)
    ltp.add_argument("--ref", default="main")
    ljt = live_sub.add_parser("job-trace", help="Fetch ANSI-stripped tail log trace for a live GitLab CI job")
    ljt.add_argument("project_id", type=int)
    ljt.add_argument("job_id", type=int)
    ljt.add_argument("--raw", action="store_true", help="Print raw trace text")
    lreg = live_sub.add_parser("registry-tags", help="List published OCI tags for a GitLab Container Registry repository")
    lreg.add_argument("project_id", type=int)
    lreg.add_argument("repository_id", type=int)
    live_sub.add_parser("iam-sessions", help="List active SSO sessions for a live Keycloak user").add_argument("user_id")
    live_sub.add_parser("iam-logout", help="Immediately revoke all active SSO sessions for a live Keycloak user").add_argument("user_id")
    live_sub.add_parser("diagnostics", help="Export a redacted SHA-256 checksummed live platform diagnostic snapshot").add_argument("--output", help="Optional output file path (prints JSON to stdout if omitted)")
    _ns_arg("pod-metrics", "pod", "Fetch live Prometheus CPU, memory, and network time-series metrics for a specific pod").add_argument("--window", choices=["1h", "6h", "24h"], default="1h")
    live_sub.add_parser("top", help="Show live SRE top-consuming pods by CPU, memory, network I/O, and restarts from Prometheus").add_argument("--limit", type=int, default=10)
    live_sub.add_parser("traffic", help="Show live Traefik Ingress HTTP RPS, 2xx/4xx/5xx error rates, and P95 latency ms per service").add_argument("--window", choices=["1h", "6h", "24h"], default="1h")
    _add_live_sre_parsers(live_sub, _ns_arg)


def _add_live_sre_parsers(live_sub, _ns_arg):
    lsrch = live_sub.add_parser("search", help="Unified live cluster-wide search across Pods, Deployments, StatefulSets, Ingresses, CronJobs, and Argo CD apps")
    lsrch.add_argument("query", nargs="?", default="")
    lsrch.add_argument("--limit", type=int, default=40)
    lep = live_sub.add_parser("env-power", help="Batch sleep (replicas=0) or wake (replicas=1) all Deployments in apps-int or apps-uat")
    lep.add_argument("namespace", choices=["apps-int", "apps-uat"])
    lep.add_argument("power_action", choices=["sleep", "wake"])
    _ns_arg("rollout", "deployment", "Inspect live Deployment rollout status (generation, updated/ready/available replicas, conditions, backing pods)")
    live_sub.add_parser("chargeback", help="Compute live per-namespace FinOps showback/chargeback EUR attribution from Prometheus").add_argument("--monthly-eur", type=float, default=149.0)
    live_sub.add_parser("check-host", help="Run live SSRF-safe HTTPS TLS and security-headers grade check on a published cluster Ingress host").add_argument("host")
    laso = live_sub.add_parser("argocd-sync-outofsync", help="Batch hard-refresh and sync all OutOfSync live Argo CD Applications")
    laso.add_argument("--dry-run", action="store_true", help="Preview OutOfSync applications without triggering sync")
    laso.add_argument("--include-unknown", action="store_true", help="Also include applications with Unknown sync status")
    lde = _ns_arg("dep-errors", "deployment", "Scan multi-pod Deployment logs and deduplicate FATAL, ERROR, and WARN signatures")
    lde.add_argument("--tail", type=int, default=250)
    lde.add_argument("--previous", action="store_true")
    lap = live_sub.add_parser("audit-pack", help="Generate a SHA-256 checksummed Live Compliance and Sovereignty Audit Evidence Package")
    lap.add_argument("--markdown", action="store_true", help="Print Markdown attestation instead of JSON")
    lap.add_argument("--output", help="Write evidence JSON or Markdown to file")
    lpm_p = live_sub.add_parser("postmortem", help="Generate a chronological multi-source Incident Post-Mortem and Operations Timeline")
    lpm_p.add_argument("--hours", type=int, default=24)
    lpm_p.add_argument("--markdown", action="store_true", help="Print Markdown post-mortem template instead of JSON")
    _ns_arg("dep-history", "deployment", "Inspect live Kubernetes Deployment ReplicaSet revision history")
    ldrb = live_sub.add_parser("dep-rollback", help="Roll back a non-production Deployment (apps-int or apps-uat) to a verified prior ReplicaSet revision")
    ldrb.add_argument("namespace", choices=["apps-int", "apps-uat"])
    ldrb.add_argument("deployment")
    ldrb.add_argument("--revision", type=int, required=True)
    lbr = live_sub.add_parser("blast-radius", help="Analyze blast-radius impact for a namespace and optional service")
    lbr.add_argument("namespace")
    lbr.add_argument("--service", default="", help="Optional service or deployment prefix")
    live_sub.add_parser("slow-endpoints", help="Rank slowest Traefik HTTP backends (P50/P95/P99 ms) and 4xx/5xx error hotspots").add_argument("--window", choices=["1h", "6h", "24h"], default="1h")
    live_sub.add_parser("finops-savings", help="Calculate Sovereign Cloud ROI and annual EUR savings vs equivalent hyperscaler services").add_argument("--monthly-eur", type=float, default=180.0, help="Bare-metal monthly EUR cost baseline")


def _add_live_parsers(sub):
    live_p = sub.add_parser("live", help="Operate the live Swirl Cloud cluster via --api-url (K8s, Argo CD, Vault DB creds, FinOps, compliance)")
    live_sub = live_p.add_subparsers(dest="action", required=True)
    for _spec in _LIVE_GET_SPECS:
        _act, _path, _help, _mode = _spec[:4]
        _arg_help = _spec[4] if len(_spec) > 4 else None
        _lp = live_sub.add_parser(_act, help=_help)
        if _mode == "ns":
            _lp.add_argument("--namespace", default="", help=_arg_help or "Optional namespace filter")
        elif _mode == "md":
            _lp.add_argument("--markdown", action="store_true", help=_arg_help or "Print Markdown instead of JSON")

    def _ns_arg(name, second, help_txt):
        p = live_sub.add_parser(name, help=help_txt)
        p.add_argument("namespace")
        p.add_argument(second)
        return p

    lwi = live_sub.add_parser("workload-inspect", help="Safely inspect a live Deployment, StatefulSet, or DaemonSet (strategy, probes, security, env key sources — zero secret values)")
    lwi.add_argument("namespace")
    lwi.add_argument("kind", choices=("deployment", "statefulset", "daemonset"))
    lwi.add_argument("name")
    ldl = _ns_arg("deployment-logs", "deployment", "Aggregate chronologically merged logs across all pods of a Deployment")
    ldl.add_argument("--tail", type=int, default=100)
    ldl.add_argument("--previous", action="store_true")
    ldl.add_argument("--raw", action="store_true")
    ll = _ns_arg("logs", "pod", "Fetch live pod container logs")
    ll.add_argument("--tail", type=int, default=100)
    ll.add_argument("--container")
    ll.add_argument("--previous", action="store_true", help="Fetch previous terminated container logs (--previous)")
    ll.add_argument("--raw", action="store_true", help="Print raw log lines instead of JSON wrapper")
    _ns_arg("pod-detail", "pod", "Inspect live pod status, container resources/security, volumes, and events")
    _ns_arg("delete-pod", "pod", "Safely delete a controller-owned pod in apps/apps-int/apps-uat/corp for recreation")
    le = _ns_arg("exec", "pod", "Execute an audited command inside a live app pod (prod requires JIT grant)")
    le.add_argument("--cmd", required=True, help="Shell/diagnostic command string to execute")
    le.add_argument("--container")
    le.add_argument("--jit", dest="jit_grant_id", help="Approved JIT grant ID (required for prod namespaces)")
    _ns_arg("restart", "deployment", "Trigger a rolling restart on a live Kubernetes Deployment")
    _ns_arg("scale", "deployment", "Scale a live non-prod Kubernetes Deployment").add_argument("--replicas", type=int, required=True)
    live_sub.add_parser("app-timeline", help="Show unified change & incident timeline (Argo CD deploys, K8s events, audit) for a live application").add_argument("application", help="Application name (e.g. shop, orders-prod)")
    live_sub.add_parser("argocd-details", help="Inspect a live Argo CD Application's managed resources, OutOfSync/Degraded items, conditions, and deployment history").add_argument("application", help="Argo CD Application name (e.g. swirl-cloud)")
    _ns_arg("trigger-cronjob", "name", "Trigger a manual one-off Job from a live CronJob")
    _ns_arg("sync-secret", "name", "Trigger an immediate ExternalSecret Vault sync (apps/apps-int/apps-uat/corp only)")
    lrt = live_sub.add_parser("route-trace", help="Trace a live published HTTPS route end-to-end across Probe, Ingress, Service, Pods, and NetworkPolicies")
    lrt.add_argument("namespace")
    lrt.add_argument("--host", default="")
    lrt.add_argument("--service", default="")
    live_sub.add_parser("trends", help="Show live Prometheus time-series telemetry trends (CPU, RAM, HTTP RPS, latency, disk)").add_argument("--window", choices=("1h", "6h", "24h", "7d"), default="6h")
    _add_live_ops_parsers(live_sub, _ns_arg)


def _add_baremetal_parsers(sub):
    bm_p = sub.add_parser("baremetal", help="Sovereign European bare-metal dedicated server provisioning (§68)")
    bm_sub = bm_p.add_subparsers(dest="action", required=True)
    bm_sub.add_parser("providers", help="List all 8 EU dedicated providers, Vault paths & spend guardrails")
    off = bm_sub.add_parser("offerings", help="Metal Radar: filter & rank EU bare-metal offerings")
    for flag, kw in (("--provider", {}), ("--country", {}), ("--min-cores", {"type": int, "default": 0}), ("--min-ram-gib", {"type": int, "default": 0}), ("--max-monthly-eur", {"type": float}), ("--gpu", {"action": "store_true"}), ("--auction-only", {"action": "store_true"}), ("--sort-by", {"default": "monthly_eur"})):
        off.add_argument(flag, **kw)
    rec = bm_sub.add_parser("recommend", help="Workload-to-Metal Auto-Matcher")
    rec.add_argument("--role", dest="workload_role", required=True, choices=sorted(bm_cat.WORKLOAD_PROFILES))
    rec.add_argument("--nodes", type=int)
    rec.add_argument("--max-total-eur", type=float)
    rec.add_argument("--country")
    bm_sub.add_parser("topology", help="Score cross-provider anti-correlation & EU sovereignty")
    bm_sub.add_parser("servers", help="List provisioned & adopted bare-metal dedicated servers")
    prov = bm_sub.add_parser("provision", help="Dry-run plan, order, or adopt a European dedicated server")
    for flag, kw in (("--provider", {"required": True}), ("--sku", {"required": True}), ("--hostname", {"required": True}), ("--datacenter", {"default": ""}), ("--k3s-role", {"default": "worker"}), ("--disk-layout", {"default": "raid1-nvme-luks"}), ("--mode", {"choices": ("order", "adopt"), "default": "order"}), ("--vlan-id", {"default": ""}), ("--approved-by", {"default": ""}), ("--dry-run", {"action": "store_true"})):
        prov.add_argument(flag, **kw)
    dec = bm_sub.add_parser("decommission", help="Drain, cryptographically wipe & emit SHA-256 destruction cert")
    dec.add_argument("server_id")
    dec.add_argument("--wipe-method", default="nvme-crypto-erase")
    dec.add_argument("--cancel-billing", action="store_true")
    pwr = bm_sub.add_parser("power", help="Execute audited out-of-band power, rescue, or OS reinstall action")
    pwr.add_argument("server_id")
    pwr.add_argument("--power-action", required=True, choices=sorted(eu_baremetal.ALLOWED_POWER_ACTIONS))
    pwr.add_argument("--reason", default="")
    pwr.add_argument("--live-dispatch", action="store_true")
    bmc = bm_sub.add_parser("bmc", help="Issue a time-boxed (<=60m) audited out-of-band BMC/KVM session")
    bmc.add_argument("server_id")
    bmc.add_argument("--ttl-minutes", type=int, default=30)
    bm_sub.add_parser("network-plan", help="Render provider-native L2 VLAN (vRack/RPN/vSwitch) & WireGuard mesh plan").add_argument("--provider")
    bm_sub.add_parser("tofu-export", help="Export active EU bare-metal fleet as secret-free OpenTofu HCL")
    ai_p = bm_sub.add_parser("ansible-inventory", help="Export active EU bare-metal fleet as secret-free Ansible INI inventory")
    ai_p.add_argument("--include-quarantined", action="store_true")
    ai_p.add_argument("--ansible-user", default="swirl")
    bm_sub.add_parser("wipe-certificates", help="List SHA-256 sealed ISO 27001 / GDPR Art. 17 wipe certificates")
    bm_sub.add_parser("summary", help="Summarize EU bare-metal physical capacity, EUR spend & sovereignty")
    bm_sub.add_parser("burn-in-script", help="Generate read-only SSH hardware burn-in probe script for a server").add_argument("server_id")
    bm_sub.add_parser("order-payload", help="Compile secret-free provider REST order payload & live preflight checks").add_argument("server_id")
    _add_baremetal_advisor_parsers(bm_sub)


def _add_baremetal_advisor_parsers(bm_sub):
    bm_sub.add_parser("blueprints", help="List curated multi-hoster sovereign EU cluster blueprints")
    bpp = bm_sub.add_parser("blueprint-plan", help="Preview a multi-hoster EU cluster blueprint EUR cost, resilience & HCL")
    bpp.add_argument("--blueprint", required=True, choices=sorted(eu_baremetal.CLUSTER_BLUEPRINTS))
    bpp.add_argument("--prefix", default="eu-prod")
    cmp_p = bm_sub.add_parser("compare", help="Compare 2-6 EU dedicated SKUs side-by-side on TCO & hyperscaler savings")
    cmp_p.add_argument("--skus", default="", help="Comma-separated SKU list (defaults to top 4 cheapest EU offers)")
    cmp_p.add_argument("--months", type=int, default=12)
    tco_p = bm_sub.add_parser("tco", help="Compute active EU dedicated fleet 12m/36m TCO vs hyperscaler equivalent")
    tco_p.add_argument("--months", type=int, default=12)
    bm_sub.add_parser("compliance-report", help="Generate SHA-256 sealed ISO 27001/NIS2/DORA/GDPR bare-metal compliance report")
    bm_sub.add_parser("watchlists", help="List saved EU bare-metal & Hetzner Server Auction deal watchlists")
    wla = bm_sub.add_parser("watchlist-add", help="Create or update a bare-metal auction deal watchlist")
    wla.add_argument("--name", required=True)
    wla.add_argument("--max-eur", type=float, required=True)
    wla.add_argument("--min-cores", type=int, default=8)
    wla.add_argument("--min-ram-gib", type=int, default=64)
    wla.add_argument("--provider", default="")
    wla.add_argument("--ecc", action="store_true")
    wla.add_argument("--gpu", action="store_true")
    wla.add_argument("--dcs", default="", help="Comma-separated preferred EU datacenters (e.g. FSN1,NBG1)")
    wld = bm_sub.add_parser("watchlist-delete", help="Delete a bare-metal auction watchlist by ID")
    wld.add_argument("watchlist_id")
    am = bm_sub.add_parser("auction-matches", help="Evaluate saved watchlists against EU offerings & optional live Hetzner Auction")
    am.add_argument("--live", action="store_true")
    mp = bm_sub.add_parser("maintenance-plan", help="Build quorum-safe rolling OS/kernel/firmware maintenance waves")
    mp.add_argument("--target-os", default="ubuntu-24.04-lts")
    mp.add_argument("--max-concurrent", type=int, default=1)
    sa = bm_sub.add_parser("scale-advisor", help="Recommend anti-correlated EU dedicated servers from cluster capacity headroom")
    sa.add_argument("--cpu-pct", type=float)
    sa.add_argument("--ram-pct", type=float)
    sa.add_argument("--nodes", type=int)
    sa.add_argument("--target-pct", type=float, default=65.0)
    sa.add_argument("--max-monthly-eur", type=float)
    fp = bm_sub.add_parser("failover-plan", help="Generate provider Floating/Failover IP, BGP Anycast, MetalLB YAML & PTR failover plan")
    fp.add_argument("--base-domain", default="example.com")
    fp.add_argument("--bgp-asn", type=int, default=64512)
    su = bm_sub.add_parser("sustainability", help="Estimate EU bare-metal fleet power draw, CSRD/ESG Scope 2+3 carbon footprint & amortization")
    su.add_argument("--horizon-years", type=int, default=4)
    su.add_argument("--pue-override", type=float)
    _add_baremetal_planning_parsers(bm_sub)


def _add_baremetal_planning_parsers(bm_sub):
    ipxe = bm_sub.add_parser("ipxe-profile", help="Generate HTTPS-only secret-free #!ipxe netboot menu & per-host PXE profiles")
    ipxe.add_argument("--os-profile", default="ubuntu-24.04-lts")
    ipxe.add_argument("--kernel-mirror", default="https://boot.example.eu/ipxe")
    ipxe.add_argument("--seed-base-url", default="https://cloud.example.eu/v1/baremetal/seed")
    bp_adv = bm_sub.add_parser("backup-placement", help="Recommend anti-correlated 3-2-1-1-0 EU off-site WORM S3/Restic backup targets")
    bp_adv.add_argument("--retention-days", type=int, default=35)
    bp_adv.add_argument("--storage-multiplier", type=float, default=1.5)
    bp_adv.add_argument("--allow-non-worm", action="store_true")
    inc_ls = bm_sub.add_parser("incidents", help="List recorded EU dedicated-server hoster outage incidents")
    inc_ls.add_argument("--provider", default="")
    inc_add = bm_sub.add_parser("incident-add", help="Record an audited EU hoster outage incident for SLA credit tracking")
    inc_add.add_argument("--provider", required=True)
    inc_add.add_argument("--downtime-minutes", type=int, required=True)
    inc_add.add_argument("--summary", required=True)
    inc_add.add_argument("--datacenter", default="")
    inc_add.add_argument("--category", default="network")
    inc_add.add_argument("--ticket-ref", default="")
    bm_sub.add_parser("sla-audit", help="Audit EU hoster monthly uptime % against contractual SLAs & calculate EUR credits")
    lat = bm_sub.add_parser("latency-matrix", help="Compute EU inter-datacenter RTT latency, IXP peering & etcd/Longhorn quorum matrix")
    lat.add_argument("--target-rtt-ms", type=float, default=15.0)
    ren = bm_sub.add_parser("renewals", help="Build EU dedicated-server contract renewal, notice deadline & hardware refresh calendar")
    ren.add_argument("--refresh-horizon-months", type=int, default=36)
    ren.add_argument("--notice-lead-days", type=int, default=30)
    mig = bm_sub.add_parser("migration-plan", help="Plan zero-downtime cross-hoster EU dedicated server migrations & EUR savings")
    mig.add_argument("--target-provider", default="")
    mig.add_argument("--max-monthly-eur", type=float)
    bn = bm_sub.add_parser("benchmarks", help="Rank EU dedicated server SKUs across 8 hosters by hardware benchmark & EUR value")
    bn.add_argument("--workload", default="general", choices=("general", "database", "ai", "storage", "edge"))
    bn.add_argument("--provider", default="")
    bn.add_argument("--max-monthly-eur", type=float)
    bn.add_argument("--limit", type=int, default=25)
    dr = bm_sub.add_parser("dr-simulate", help="Simulate a server, datacenter, or EU hoster outage & compute quorum/RTO runbook")
    dr.add_argument("--scenario", default="provider", choices=("server", "datacenter", "provider"))
    dr.add_argument("--target", default="")
    bf = bm_sub.add_parser("budget-forecast", help="Project 6-60m EU bare-metal fleet spend, VAT, growth nodes & hyperscaler savings")
    bf.add_argument("--months", type=int, default=24)
    bf.add_argument("--growth-per-quarter", type=int, default=1)
    bf.add_argument("--vat-pct", type=float, default=20.0)
    bf.add_argument("--avg-node-eur", type=float, default=89.0)
    _add_baremetal_governance_parsers(bm_sub)


def _add_baremetal_governance_parsers(bm_sub):
    fw = bm_sub.add_parser("firmware-audit", help="Audit Redfish/IPMI, UEFI Secure Boot, TPM 2.0 & microcode hygiene")
    fw.add_argument("--allow-no-secure-boot", action="store_true")
    rfp = bm_sub.add_parser("rfp-pack", help="Generate a SHA-256 sealed sovereign EU dedicated-server RFP & quote pack")
    rfp.add_argument("--org-name", default="Sovereign EU Platform")
    rfp.add_argument("--nodes", type=int, default=3)
    rfp.add_argument("--min-cores", type=int, default=8)
    rfp.add_argument("--min-ram-gib", type=int, default=64)
    rfp.add_argument("--min-storage-gib", type=int, default=900)
    rfp.add_argument("--max-unit-eur", type=float)
    rp = bm_sub.add_parser("rack-plan", help="Plan EU dedicated-server rack U-height, dual-PSU A+B amps/kW & cooling")
    rp.add_argument("--rack-u", type=int, default=42)
    rp.add_argument("--voltage-v", type=int, default=230)
    rp.add_argument("--pdu-amps", type=float, default=16.0)
    ja = bm_sub.add_parser("jurisdiction-audit", help="Audit EU dedicated hosters for Schrems II, CLOUD Act & DORA exit")
    ja.add_argument("--allow-non-eu-parent", action="store_true")
    bs = bm_sub.add_parser("burn-in-summary", help="Summarize EU dedicated-server NVMe SMART wear pct, ECC & RMA burn-in matrix")
    bs.add_argument("--max-wear-pct", type=float, default=80.0)
    wg = bm_sub.add_parser("wireguard-mesh", help="Generate zero-secret WireGuard full-mesh wg0.conf templates & Vault rotation plan")
    wg.add_argument("--port", type=int, default=51820)
    wg.add_argument("--mtu", type=int, default=1420)
    wg.add_argument("--rotation-days", type=int, default=90)
    rs = bm_sub.add_parser("readiness-seal", help="Generate SHA-256 5-pillar EU Bare-Metal Sovereignty & Readiness Seal")
    rs.add_argument("--org-name", default="Sovereign EU Platform")
    rs.add_argument("--allow-no-secure-boot", action="store_true")
    bw = bm_sub.add_parser("bandwidth-audit", help="Audit EU dedicated-server unmetered bandwidth & egress savings vs hyperscalers")
    bw.add_argument("--egress-tb", type=float, default=20.0)
    bw.add_argument("--hyperscaler-rate", type=float, default=0.085)
    sl = bm_sub.add_parser("storage-layout", help="Plan EU dedicated-server NVMe RAID/LUKS2 & Longhorn replicated PVC capacity")
    sl.add_argument("--layout", default="raid1-nvme-luks", choices=("raid1-nvme-luks", "raid10-nvme-luks", "zfs-mirror-luks", "single-nvme-luks"))
    sl.add_argument("--reserve-pct", type=float, default=30.0)
    sl.add_argument("--replicas", type=int, default=3)


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", help="Path to local durable control-plane SQLite database")
    parser.add_argument(
        "--api-url",
        default=os.environ.get("SWIRL_CLOUD_API_URL"),
        help="Remote Swirl Cloud /v1 API base URL (reads bearer token from SWIRL_CLOUD_API_KEY)",
    )
    parser.add_argument("--org", default="default")
    parser.add_argument("--project", default="default")
    parser.add_argument("--actor", default="cli-user")
    parser.add_argument("--role", default="developer", choices=cp.ROLES)
    parser.add_argument("--driver", choices=("memory", "kubectl"), default="memory")

    sub = parser.add_subparsers(dest="command", required=True)
    _add_governance_parsers(sub)
    _add_resource_kind_parsers(sub)
    _add_platform_parsers(sub)
    _add_live_parsers(sub)
    _add_baremetal_parsers(sub)
    return parser


def _build_resource_spec(args, kind):
    spec = json.loads(args.spec_json)
    if kind == "network":
        spec.setdefault("cidr", args.cidr)
    elif kind == "vm":
        spec.setdefault("image", args.image)
        spec.update({k: v for k, v in (("networkId", args.network_id), ("volumeIds", args.volume_ids), ("sshPublicKey", args.ssh_public_key)) if v})
    elif kind == "firewall":
        spec["targetResourceId"] = args.target_id
        spec["ingress"] = [{"protocol": args.protocol, "port": args.port, "cidr": args.cidr}]
    elif kind == "postgres" and args.backup_s3:
        spec["backupDestinationPath"] = args.backup_s3
    return spec


def _parse_opt_rate_float(raw_val: str):
    cleaned = raw_val.strip()
    return None if cleaned.lower() in ("", "null", "none") else float(cleaned)


def _parse_rate_card_prices(price_items):
    prices = []
    for item in price_items:
        if "=" not in item or "/" not in item.split("=", 1)[0]:
            raise ValueError(f"--price entry {item!r} must be CATEGORY/SIZE=VALUE")
        lhs, v = item.split("=", 1)
        cat, name = lhs.split("/", 1)
        prices.append({"category": cat.strip(), "name": name.strip(), "monthlyEur": _parse_opt_rate_float(v)})
    return prices


def _parse_rate_card_metering(entries):
    metering = {}
    for item in entries:
        if "=" not in item:
            raise ValueError(f"--metering entry {item!r} must be KEY=VALUE")
        k, v = item.split("=", 1)
        metering[k.strip()] = _parse_opt_rate_float(v)
    return metering


def _build_rate_card_payload(args):
    if args.from_json:
        raw = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("--from-json must contain a JSON object")
        return {"replace": True, **{k: raw[k] for k in ("currency", "metering", "prices") if k in raw}}
    body = {}
    if args.currency:
        body["currency"] = args.currency
    if args.metering:
        body["metering"] = _parse_rate_card_metering(args.metering)
    if args.price:
        body["prices"] = _parse_rate_card_prices(args.price)
    return body


def _safe_write_output(path, data):
    out_path = Path(path)
    if out_path.is_symlink() or out_path.parent.is_symlink():
        raise RemoteApiError(f"Refusing to overwrite symlink output path {out_path}")
    if isinstance(data, bytes):
        out_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(out_path, flags, 0o600), "wb") as handle:
            handle.write(data)
    else:
        cv.safe_write_text(out_path, str(data), mode=0o600, label="output", mkdir=True, error_cls=RemoteApiError)
    return out_path


def _print_json(obj):
    print(json.dumps(obj, indent=2, sort_keys=True))
    return 0


def _verify_exit_bundle_sha(raw_gz: bytes, sha: str, computed_sha: str) -> None:
    try:
        with tarfile.open(fileobj=io.BytesIO(raw_gz), mode="r:gz") as tf:
            manifest_member = next((m for m in tf.getmembers() if m.isfile() and m.name.endswith("/MANIFEST.json")), None)
            if manifest_member is None:
                raise RemoteApiError("Exit bundle archive is missing MANIFEST.json")
            extracted = tf.extractfile(manifest_member)
            if extracted is None:
                raise RemoteApiError("Exit bundle MANIFEST.json is unreadable")
            raw_manifest = extracted.read(4 * 1024 * 1024 + 1)
            if len(raw_manifest) > 4 * 1024 * 1024:
                raise RemoteApiError("Exit bundle MANIFEST.json exceeds 4 MiB safety limit")
            manifest_doc = json.loads(raw_manifest.decode("utf-8"))
    except (tarfile.TarError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RemoteApiError(f"Exit bundle archive is corrupt: {exc}") from None
    actual_bundle_sha = str(manifest_doc.get("bundleSha256") or "").strip().lower()
    if not hmac.compare_digest(actual_bundle_sha, sha) and not hmac.compare_digest(computed_sha, sha):
        raise RemoteApiError(
            f"Exit bundle SHA-256 mismatch (header={sha}, manifest={actual_bundle_sha}); refusing to save"
        )


def _run_remote_org_exit_bundle(args, base, org_q):
    url = f"{_validate_base_url(base)}/v1/orgs/{org_q}/data-act/exit-bundle"
    headers = {"Content-Type": "application/json"}
    tok = os.environ.get("SWIRL_CLOUD_API_KEY", "").strip()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    payload = json.dumps({
        "project_id": args.project,
        "notice_days": args.notice_days,
        "transition_days": args.transition_days,
        "switching_fee_eur": 0.0,
        "egress_fee_eur": 0.0,
    }).encode("utf-8")
    req = Request(url, data=payload, method="POST", headers=headers)
    try:
        with urlopen(req, timeout=30) as resp:
            raw_gz = resp.read(64 * 1024 * 1024)
            sha = (resp.headers.get("X-Swirl-Exit-Sha256") or "").strip().lower()
    except HTTPError as err:
        with err:
            raise RemoteApiError(f"HTTP {err.code}: {err.read(65536).decode('utf-8', errors='replace')[:240]}") from err
    computed_sha = hashlib.sha256(raw_gz).hexdigest()
    if sha:
        _verify_exit_bundle_sha(raw_gz, sha, computed_sha)
    out_path = _safe_write_output(args.output, raw_gz)
    return _print_json({"output": str(out_path), "bytes": len(raw_gz), "bundleSha256": sha or computed_sha})


def _run_remote_org(args, base, org_q):
    if args.action == "exit-bundle":
        return _run_remote_org_exit_bundle(args, base, org_q)
    if args.action == "policy-set":
        body = {
            k: v
            for k, v in (
                ("monthly_ceiling_eur", args.monthly_ceiling_eur),
                ("dual_approval_threshold_eur", args.dual_approval_threshold_eur),
            )
            if v is not None
        }
        return _print_json(_remote_request(base, "PUT", f"/v1/orgs/{org_q}/policy", payload=body))
    simple = {
        "quotas": ("GET", f"/v1/orgs/{org_q}/quotas", None),
        "policy-show": ("GET", f"/v1/orgs/{org_q}/policy", None),
        "suspend": ("POST", f"/v1/orgs/{org_q}/suspend", {"reason": getattr(args, "reason", None)}),
        "unsuspend": ("POST", f"/v1/orgs/{org_q}/unsuspend", {}),
    }
    if args.action in simple:
        method, path, payload = simple[args.action]
        return _print_json(_remote_request(base, method, path, payload=payload))
    raise ValueError(f"Unsupported org action: {args.action!r}")


def _q(val):
    return quote(str(val), safe="")


def _build_live_exec_or_silence_request(act, args):
    if act == "exec":
        payload = {"command": shlex.split(args.cmd)}
        if args.container:
            payload["container"] = args.container
        if args.jit_grant_id:
            payload["jit_grant_id"] = args.jit_grant_id
        return ("POST", f"/v1/live/pods/{_q(args.namespace)}/{_q(args.pod)}/exec", None, payload)
    if act == "silence-create":
        payload = {"alertname": args.alertname, "durationMinutes": args.duration_minutes, "comment": args.comment}
        if args.namespace:
            payload["namespace"] = args.namespace
        return ("POST", "/v1/live/alerts/silences", None, payload)
    return None


def _build_live_json_request(act, args):
    """Map simple JSON-returning live CLI actions to (method, path, query, payload) or None."""
    special = _build_live_exec_or_silence_request(act, args)
    if special is not None:
        return special
    simple = {
        "workload-inspect": lambda: ("GET", f"/v1/live/workloads/{_q(args.namespace)}/{_q(args.kind)}/{_q(args.name)}", None, None),
        "pod-detail": lambda: ("GET", f"/v1/live/pods/{_q(args.namespace)}/{_q(args.pod)}/detail", None, None),
        "delete-pod": lambda: ("DELETE", f"/v1/live/pods/{_q(args.namespace)}/{_q(args.pod)}", None, None),
        "restart": lambda: ("POST", f"/v1/live/workloads/{_q(args.namespace)}/{_q(args.deployment)}/restart", None, {}),
        "scale": lambda: ("POST", f"/v1/live/workloads/{_q(args.namespace)}/{_q(args.deployment)}/scale", None, {"replicas": args.replicas}),
        "app-timeline": lambda: ("GET", f"/v1/live/apps/{_q(args.application)}/timeline", None, None),
        "argocd-details": lambda: ("GET", f"/v1/live/argocd/applications/{_q(args.application)}/details", None, None),
        "trigger-cronjob": lambda: ("POST", f"/v1/live/cronjobs/{_q(args.namespace)}/{_q(args.name)}/trigger", None, {}),
        "sync-secret": lambda: ("POST", f"/v1/live/externalsecrets/{_q(args.namespace)}/{_q(args.name)}/sync", None, {}),
        "route-trace": lambda: ("GET", "/v1/live/routing/trace", {"namespace": args.namespace, "host": args.host, "service": args.service}, None),
        "trends": lambda: ("GET", "/v1/live/metrics/trends", {"window": args.window}, None),
        "promql": lambda: ("GET", "/v1/live/prometheus/query", {"query": args.query, "mode": "range" if args.is_range else "instant", "window": args.window}, None),
        "db-restore": lambda: ("POST", "/v1/live/backups/database-restore", None, {"engine": args.engine, "database": args.database, "mode": args.mode}),
        "silence-expire": lambda: ("DELETE", f"/v1/live/alerts/silences/{_q(args.silence_id)}", None, None),
        "audit": lambda: ("GET", "/v1/live/audit", {"limit": args.limit, "action": args.action_prefix}, None),
        "events": lambda: ("GET", "/v1/live/events", {"namespace": args.namespace, "type": args.event_type, "limit": args.limit}, None),
        "pipeline-jobs": lambda: ("GET", f"/v1/live/gitlab/pipelines/{args.project_id}/{args.pipeline_id}/jobs", None, None),
        "trigger-pipeline": lambda: ("POST", f"/v1/live/gitlab/projects/{args.project_id}/pipeline", None, {"ref": args.ref}),
        "registry-tags": lambda: ("GET", f"/v1/live/gitlab/registry/{args.project_id}/{args.repository_id}/tags", None, None),
        "iam-sessions": lambda: ("GET", f"/v1/live/iam/users/{_q(args.user_id)}/sessions", None, None),
        "iam-logout": lambda: ("POST", f"/v1/live/iam/users/{_q(args.user_id)}/logout", None, {}),
        "pod-metrics": lambda: ("GET", f"/v1/live/pods/{_q(args.namespace)}/{_q(args.pod)}/metrics?window={_q(args.window)}", None, None),
        "top": lambda: ("GET", f"/v1/live/metrics/top?limit={args.limit}", None, None),
        "traffic": lambda: ("GET", f"/v1/live/routing/traffic?window={_q(args.window)}", None, None),
        "search": lambda: ("GET", f"/v1/live/search?q={_q(args.query)}&limit={args.limit}", None, None),
        "env-power": lambda: ("POST", "/v1/live/apps/sleep-env", None, {"namespace": args.namespace, "action": args.power_action}),
        "rollout": lambda: ("GET", f"/v1/live/workloads/{_q(args.namespace)}/{_q(args.deployment)}/rollout", None, None),
        "chargeback": lambda: ("GET", f"/v1/live/finops/chargeback?monthlyEur={args.monthly_eur}", None, None),
        "check-host": lambda: ("GET", f"/v1/live/routing/check?host={_q(args.host)}", None, None),
        "argocd-sync-outofsync": lambda: ("POST", "/v1/live/argocd/sync-outofsync", None, {"dryRun": bool(args.dry_run), "includeUnknown": bool(args.include_unknown)}),
        "dep-errors": lambda: ("GET", f"/v1/live/workloads/{_q(args.namespace)}/{_q(args.deployment)}/errors?tail={args.tail}&previous={'true' if args.previous else 'false'}", None, None),
        "dep-history": lambda: ("GET", f"/v1/live/workloads/{_q(args.namespace)}/{_q(args.deployment)}/history", None, None),
        "dep-rollback": lambda: ("POST", f"/v1/live/workloads/{_q(args.namespace)}/{_q(args.deployment)}/rollback", None, {"revision": args.revision}),
        "blast-radius": lambda: ("GET", f"/v1/live/topology/blast-radius?namespace={_q(args.namespace)}" + (f"&service={_q(args.service)}" if args.service else ""), None, None),
        "slow-endpoints": lambda: ("GET", f"/v1/live/routing/slow-endpoints?window={_q(args.window)}", None, None),
        "finops-savings": lambda: ("GET", f"/v1/live/finops/savings-summary?monthlyEur={args.monthly_eur}", None, None),
    }
    builder = simple.get(act)
    return builder() if builder is not None else None


def _emit_or_write_text(output_path, text, receipt):
    if output_path:
        _safe_write_output(output_path, text)
        return _print_json(receipt)
    sys.stdout.write(text)
    return 0


def _run_remote_live_exports(act, args, base):
    if act == "audit-pack":
        res_ap = _remote_request(base, "GET", "/v1/live/compliance/audit-pack")
        out_txt = (res_ap.get("markdown") or "") if args.markdown else (json.dumps(res_ap, indent=2, sort_keys=True) + "\n")
        return _emit_or_write_text(args.output, out_txt, {"written": args.output, "integritySha256": res_ap.get("integritySha256")})
    if act == "postmortem":
        res_pm = _remote_request(base, "GET", f"/v1/live/incidents/postmortem?hours={args.hours}")
        if args.markdown:
            sys.stdout.write(res_pm.get("markdown") or "")
            return 0
        return _print_json(res_pm)
    if act == "diagnostics":
        res = _remote_request(base, "GET", "/v1/live/diagnostics/snapshot")
        payload = json.dumps(res, indent=2, sort_keys=True) + "\n"
        return _emit_or_write_text(args.output, payload, {"written": args.output, "sha256": res.get("sha256", "")})
    return None


def _print_pg_export_env(res: dict) -> int:
    cred = res.get("credentials") or res
    conn = cred.get("connection") or {}
    print("\n".join([
        f"export PGHOST={shlex.quote(str(conn.get('host') or 'postgres.infra.svc.cluster.local'))}",
        f"export PGPORT={shlex.quote(str(conn.get('port') or 5432))}",
        f"export PGDATABASE={shlex.quote(str(conn.get('database') or cred.get('database') or ''))}",
        f"export PGUSER={shlex.quote(str(cred.get('username') or ''))}",
        f"export PGPASSWORD={shlex.quote(str(cred.get('password') or ''))}",
    ]))
    return 0


def _emit_raw_or_json(res: dict, key: str, raw: bool, *, ensure_nl: bool = False) -> int:
    if not raw:
        return _print_json(res)
    text = str(res.get(key, ""))
    if ensure_nl:
        print(text, end="" if text.endswith("\n") else "\n")
    else:
        print(text)
    return 0


def _run_remote_live_logs_or_trace(act, args, base):
    if act == "deployment-logs":
        res = _remote_request(
            base, "GET", f"/v1/live/workloads/{_q(args.namespace)}/{_q(args.deployment)}/logs",
            query={"tail": args.tail, "previous": "true" if args.previous else None},
        )
        return _emit_raw_or_json(res, "logs", args.raw)
    if act == "logs":
        res = _remote_request(
            base, "GET", f"/v1/live/pods/{_q(args.namespace)}/{_q(args.pod)}/logs",
            query={"tail": args.tail, "container": args.container, "previous": "true" if args.previous else None},
        )
        return _emit_raw_or_json(res, "logs", args.raw, ensure_nl=True)
    if act == "job-trace":
        res = _remote_request(base, "GET", f"/v1/live/gitlab/projects/{args.project_id}/jobs/{args.job_id}/trace")
        return _emit_raw_or_json(res, "trace", args.raw)
    return None


def _run_remote_live_raw_or_export(act, args, base):
    log_rc = _run_remote_live_logs_or_trace(act, args, base)
    if log_rc is not None:
        return log_rc
    if act == "db-creds":
        res = _remote_request(base, "POST", "/v1/live/db-access/issue", payload={"role": args.role})
        return _print_pg_export_env(res) if args.export_env else _print_json(res)
    exp_rc = _run_remote_live_exports(act, args, base)
    if exp_rc is not None:
        return exp_rc
    raise ValueError(f"Unsupported live action: {act!r}")


def _run_remote_live(args, base):
    act = args.action
    if act in _LIVE_GET_ROUTES:
        _path, _mode = _LIVE_GET_ROUTES[act]
        _query = {"namespace": args.namespace} if (_mode == "ns" and args.namespace) else None
        _res = _remote_request(base, "GET", _path, query=_query)
        if _mode == "md" and getattr(args, "markdown", False):
            _md = _res.get("markdown") or ""
            sys.stdout.write(_md if (_md.endswith("\n") or not _md) else _md + "\n")
            return 0
        return _print_json(_res)
    spec = _build_live_json_request(act, args)
    if spec is not None:
        method, path, query, payload = spec
        return _print_json(_remote_request(base, method, path, query=query, payload=payload))
    return _run_remote_live_raw_or_export(act, args, base)


def _run_remote_node_pools(args, base, proj_prefix):
    if args.add_name:
        res = _remote_request(base, "POST", f"{proj_prefix}/resources/{args.resource_id}/node-pools", payload={
            "name": args.add_name, "vm_size": args.vm_size, "replicas": args.replicas, "gpus": args.gpus,
        })
    elif args.delete_name:
        res = _remote_request(base, "DELETE", f"{proj_prefix}/resources/{args.resource_id}/node-pools/{quote(args.delete_name, safe='')}")
    else:
        res = _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}/node-pools")
    return _print_json(res)


def _run_remote_console(args, base, proj_prefix):
    res = _remote_request(
        base, "POST", f"{proj_prefix}/resources/{args.resource_id}/console-session",
        payload={"protocol": args.protocol, "ttl_seconds": args.ttl},
    )
    if args.connect:
        if args.protocol != "serial":
            raise ValueError("--connect supports serial consoles only; open VNC via the Web Console")
        import cloud_console_session

        cloud_console_session.connect_serial_console(
            base,
            res["session"]["websocket_path"],
            ticket=res["ticket"],
            bearer_token=os.environ.get("SWIRL_CLOUD_API_KEY") or None,
        )
        return 0
    return _print_json(res)


def _run_remote_kubeconfig(args, base, proj_prefix):
    res = _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}/kubeconfig")
    kc_yaml = res.get("kubeconfig_yaml") or res.get("yaml") or ""
    if args.output:
        cv.safe_write_text(args.output, kc_yaml, mode=0o600, label="kubeconfig")
        print(json.dumps({"written": args.output, "bytes": len(kc_yaml)}, indent=2))
    else:
        sys.stdout.write(kc_yaml)
    return 0


def _run_remote_ssh_or_psql(args, base, proj_prefix, act):
    if act == "ssh":
        res = _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}")
        ep = res.get("endpoints") or {}
        host = ep.get("publicIpv6") or ep.get("privateIpv4") or ep.get("ip") or f"{res['name']}.tenant-{args.org}-{args.project}.svc"
        return _print_json({"resource_id": res["id"], "host": host, "command": f"ssh {args.user}@{host}"})
    if act == "psql":
        res = _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}/metrics")
        ep = res.get("endpoints") or {}
        host = ep.get("poolerHost") or ep.get("rwHost") or f"{args.resource_id}-rw.tenant-{args.org}-{args.project}.svc"
        return _print_json({"resource_id": args.resource_id, "host": host, "command": f"psql 'postgresql://{args.user}@{host}:5432/app?sslmode=require'"})
    return None


def _run_remote_resource_io(args, base, proj_prefix, act):
    conn_rc = _run_remote_ssh_or_psql(args, base, proj_prefix, act)
    if conn_rc is not None:
        return conn_rc
    if act == "addons":
        res = _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}/addons")
        if getattr(args, "as_json", False):
            return _print_json(res)
        sys.stdout.write(res.get("yaml") or "")
        return 0
    dispatch = {
        "kubeconfig": lambda: _run_remote_kubeconfig(args, base, proj_prefix),
        "node-pools": lambda: _run_remote_node_pools(args, base, proj_prefix),
        "console": lambda: _run_remote_console(args, base, proj_prefix),
        "presign": lambda: _print_json(_remote_request(base, "POST", f"{proj_prefix}/buckets/presign", payload={
            "bucket_name": args.bucket_name, "object_key": args.object_key, "method": args.method, "expires_seconds": args.expires,
        })),
    }
    fn = dispatch.get(act)
    return fn() if fn is not None else None


def _db_lifecycle_action_request(args, kind, act):
    if act == "replicas":
        return "replicas", {"standalone": args.standalone, **{k: v for k, v in (("count", args.count), ("name", args.name)) if v is not None and v != ""}}
    if act == "upgrade":
        return ("k8s-upgrade", {"target_version": args.target_version}) if kind == "kubernetes" else ("upgrade", {"target_version": args.target_version, "dry_run": args.dry_run})
    if act == "fork":
        return "fork", {"name": args.name, **{k: v for k, v in (("snapshot_name", args.snapshot), ("target_time", args.target_time)) if v}}
    return None, None


def _lifecycle_action_request(args, kind, act):
    if act == "rebuild":
        return "rebuild", {"image": args.image, **({"ssh_public_key": args.ssh_key} if args.ssh_key else {})}
    if act == "reboot":
        return "reboot", {"force": args.force}
    if act in ("attach-volume", "detach-volume"):
        return act, {"volume_id": args.volume_id}
    return _db_lifecycle_action_request(args, kind, act)


def _run_remote_resource_lifecycle(args, base, proj_prefix, kind, act):
    suffix, payload = _lifecycle_action_request(args, kind, act)
    if suffix is None:
        return None
    return _print_json(_remote_request(base, "POST", f"{proj_prefix}/resources/{args.resource_id}/{suffix}", payload=payload))


def _run_remote_resource_basic(args, base, proj_prefix, kind, act):
    dispatch = {
        "list": lambda: _remote_request(base, "GET", f"{proj_prefix}/resources", query={"kind": kind})["items"],
        "delete": lambda: _remote_request(base, "DELETE", f"{proj_prefix}/resources/{args.resource_id}"),
        "stop": lambda: _remote_request(base, "POST", f"{proj_prefix}/resources/{args.resource_id}/stop"),
        "start": lambda: _remote_request(base, "POST", f"{proj_prefix}/resources/{args.resource_id}/start"),
        "resize": lambda: _remote_request(base, "POST", f"{proj_prefix}/resources/{args.resource_id}/resize", payload={"size": args.size}),
        "metrics": lambda: _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}/metrics"),
        "imds": lambda: _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}/imds", query={"path": args.path} if args.path else None),
    }
    fn = dispatch.get(act)
    return _print_json(fn()) if fn is not None else None


def _run_remote_resource(args, base, proj_prefix, kind):
    act = args.action
    for handler in (_run_remote_resource_basic, _run_remote_resource_lifecycle):
        res = handler(args, base, proj_prefix, kind, act)
        if res is not None:
            return res
    io_res = _run_remote_resource_io(args, base, proj_prefix, act)
    if io_res is not None:
        return io_res
    return _print_json(_remote_request(
        base,
        "POST",
        f"{proj_prefix}/resources",
        payload={
            "kind": kind,
            "name": args.name,
            "size": args.size,
            "region": args.region,
            "spec": _build_resource_spec(args, kind),
            "tags": parse_tags(args.tag),
        },
        idempotency_key=args.idempotency_key,
    ))


def _quota_updates_from_args(args):
    return {k: v for k, v in {
        "vcpu": args.vcpu, "memory_mib": args.memory_mib, "volume_gib": args.volume_gib,
        "bucket_gib": args.bucket_gib, "resources": args.resources,
        "public_ips": args.public_ips, "loadbalancers": args.loadbalancers, "gpus": args.gpus,
        "monthly_ceiling_eur": args.monthly_ceiling_eur,
    }.items() if v is not None}


def _run_remote_host(args, base):
    if args.action == "list":
        return _print_json(_remote_request(base, "GET", "/v1/hosts", query={"region": args.region})["items"])
    if args.action == "enroll":
        return _print_json(_remote_request(base, "POST", "/v1/hosts", payload={
            "name": args.name, "region": args.region, "zone": args.zone, "arch": args.arch,
            "total_vcpu": args.vcpu, "total_memory_mib": args.memory_mib,
            "total_disk_gib": args.disk_gib, "total_gpus": args.gpus,
        })["host"])
    if args.action in ("drain", "retire"):
        return _print_json(_remote_request(base, "POST", f"/v1/hosts/{_q(args.host_id)}/{args.action}"))
    return None


def _run_remote_key(args, base, proj_prefix):
    if args.action == "list":
        return _print_json(_remote_request(base, "GET", f"{proj_prefix}/keys")["items"])
    if args.action == "revoke":
        return _print_json(_remote_request(base, "DELETE", f"{proj_prefix}/keys/{_q(args.key_id)}"))
    scope = parse_tags(args.tag_scope) if args.tag_scope else None
    return _print_json(_remote_request(base, "POST", f"{proj_prefix}/keys", payload={
        "name": args.name, "role": args.key_role, "expires_days": args.expires_days, "tag_scope": scope,
    }))


def _run_remote_host_or_key(args, base, proj_prefix):
    if args.command == "host":
        return _run_remote_host(args, base)
    if args.command == "key":
        return _run_remote_key(args, base, proj_prefix)
    return None


def _run_remote_snapshot(args, base, proj_prefix):
    if args.action == "list":
        return _print_json(_remote_request(base, "GET", f"{proj_prefix}/snapshots")["items"])
    if args.action == "create":
        return _print_json(_remote_request(base, "POST", f"{proj_prefix}/snapshots", payload={
            "resource_id": args.resource_id, "name": args.name, "retention_days": args.retention_days,
        }))
    if args.action == "restore":
        return _print_json(_remote_request(base, "POST", f"{proj_prefix}/snapshots/{_q(args.snapshot_id)}/restore", payload={"name": args.name}))
    return None


def _run_remote_peering(args, base, proj_prefix):
    if args.action == "request":
        payload = {"source_network_id": args.source_network_id, "target_network_id": args.target_network_id}
        if args.endpoint_resource_id:
            payload["endpoint_resource_id"] = args.endpoint_resource_id
        if args.endpoint_port is not None:
            payload["endpoint_port"] = args.endpoint_port
        return _print_json(_remote_request(base, "POST", f"{proj_prefix}/peerings", payload=payload))
    if args.action == "approve":
        return _print_json(_remote_request(base, "POST", f"{proj_prefix}/peerings/{_q(args.peering_id)}/approve", payload={}))
    return None


def _run_remote_peering_or_snapshot(cmd, args, base, proj_prefix):
    if cmd == "peering":
        return _run_remote_peering(args, base, proj_prefix)
    if cmd == "quota":
        if args.action == "show":
            return _print_json(_remote_request(base, "GET", f"{proj_prefix}/quotas"))
        return _print_json(_remote_request(base, "PUT", f"{proj_prefix}/quotas", payload=_quota_updates_from_args(args)))
    if cmd == "snapshot":
        return _run_remote_snapshot(args, base, proj_prefix)
    return None


def _run_remote_approval(args, base, proj_prefix):
    if args.action == "list":
        return _print_json(_remote_request(base, "GET", f"{proj_prefix}/approvals")["items"])
    if args.action == "request":
        return _print_json(_remote_request(base, "POST", f"{proj_prefix}/approvals", payload={
            "kind": args.kind, "name": args.name, "size": args.size, "region": args.region,
            "spec": json.loads(args.spec_json), "tags": parse_tags(args.tag),
        }))
    if args.action == "approve":
        return _print_json(_remote_request(base, "POST", f"{proj_prefix}/approvals/{_q(args.approval_id)}/approve", payload={}))
    return None


def _run_remote_governance(args, base, proj_prefix):
    cmd = args.command
    if cmd == "approval":
        return _run_remote_approval(args, base, proj_prefix)
    if cmd == "freeze":
        if args.action == "show":
            return _print_json(_remote_request(base, "GET", f"{proj_prefix}/freeze", query={"env": args.env}))
        frozen = args.action == "set"
        payload = {"env": args.env, "frozen": frozen, **({"reason": args.reason} if frozen else {})}
        return _print_json(_remote_request(base, "PUT", f"{proj_prefix}/freeze", payload=payload))
    ps_rc = _run_remote_peering_or_snapshot(cmd, args, base, proj_prefix)
    if ps_rc is not None:
        return ps_rc
    return _run_remote_host_or_key(args, base, proj_prefix)


def _run_remote_rag_or_pkg(cmd, args, base, proj_prefix):
    if cmd == "rag":
        rag_map = {
            "list": lambda: _remote_request(base, "GET", f"{proj_prefix}/rag/documents"),
            "ingest": lambda: _remote_request(base, "POST", f"{proj_prefix}/rag/ingest", payload={"title": args.title, "content": args.content}),
            "query": lambda: _remote_request(base, "POST", f"{proj_prefix}/rag/query", payload={"question": args.question, "top_k": args.top_k, "model": args.model}),
        }
        fn = rag_map.get(args.action, lambda: _remote_request(base, "DELETE", f"{proj_prefix}/rag/documents/{_q(args.document_id)}"))
        return _print_json(fn())
    if cmd == "pkg":
        pkg_map = {
            "list": lambda: _remote_request(base, "GET", "/v1/catalog/packages"),
            "install": lambda: _remote_request(base, "POST", f"{proj_prefix}/packages", payload={"slug": args.slug, "release_name": args.release, "values": json.loads(args.values_json)}),
        }
        fn = pkg_map.get(args.action, lambda: _remote_request(base, "DELETE", f"{proj_prefix}/packages/{_q(args.release)}"))
        return _print_json(fn())
    return None


def _run_remote_rate_card(args, base):
    if args.action == "show":
        return _print_json(_remote_request(base, "GET", "/v1/pricing/rate-card"))
    if args.action == "reset":
        return _print_json(_remote_request(base, "DELETE", "/v1/pricing/rate-card"))
    return _print_json(_remote_request(base, "PUT", "/v1/pricing/rate-card", payload=_build_rate_card_payload(args)))


def _run_remote_image_manifests(args, base):
    res = _remote_request(base, "GET", "/v1/images/manifests", query={
        "arch": args.arch, "namespace": args.namespace,
        "storageClass": args.storage_class, "registryPrefix": args.registry_prefix,
    })
    if args.yaml:
        print(res["yaml"])
        return 0
    return _print_json(res)


def _run_remote_catalog_or_ai(cmd, args, base, proj_prefix):
    if cmd == "ai-chat":
        return _print_json(_remote_request(base, "POST", "/v1/ai/openai/chat/completions", payload={
            "model": args.model, "temperature": args.temperature, "messages": [{"role": "user", "content": args.prompt}],
        }))
    if cmd == "sync":
        method, path, payload = ("POST", "/v1/sync/run", {}) if args.run else ("GET", "/v1/sync/status", None)
        return _print_json(_remote_request(base, method, path, payload=payload))
    rp_rc = _run_remote_rag_or_pkg(cmd, args, base, proj_prefix)
    if rp_rc is not None:
        return rp_rc
    simple_get = {"price-promise": "/v1/price-promise", "driver-capabilities": "/v1/driver/capabilities"}
    if cmd in simple_get:
        return _print_json(_remote_request(base, "GET", simple_get[cmd]))
    handlers = {
        "sizes": lambda: _print_json(_remote_request(base, "GET", "/v1/sizes", query={"category": args.category})["sizes"]),
        "image-manifests": lambda: _run_remote_image_manifests(args, base),
        "rate-card": lambda: _run_remote_rate_card(args, base),
    }
    return handlers[cmd]() if cmd in handlers else None


def _run_remote_invoice(args, base, proj_prefix):
    query = {"country": args.country, "eu_vat_valid": "true" if args.eu_vat_valid else "false"}
    for k, v in (("year", args.year), ("month", args.month)):
        if v:
            query[k] = str(v)
    return _print_json(_remote_request(base, "GET", f"{proj_prefix}/invoice", query=query))


def _run_remote_project_ops(cmd, args, base, proj_prefix):
    if cmd == "render":
        res = _remote_request(base, "GET", f"{proj_prefix}/manifests/{_q(args.resource_id)}")
        print("---\n".join(yaml.safe_dump(doc, sort_keys=False) for doc in res["manifests"]))
        return 0
    if cmd == "export-tofu":
        res = _remote_request(base, "GET", f"{proj_prefix}/resources", query={"limit": 500})
        print(cloud_tofu.render_opentofu(args.org, args.project, res["items"], endpoint=args.endpoint))
        return 0
    dispatch = {
        "invoice": lambda: _run_remote_invoice(args, base, proj_prefix),
        "events": lambda: _print_json(_remote_request(base, "GET", f"{proj_prefix}/events", query={"role": args.role_filter} if args.role_filter else None)["items"]),
        "reconcile": lambda: _print_json(_remote_request(base, "POST", f"{proj_prefix}/reconcile")),
        "meter": lambda: _print_json(_remote_request(base, "GET", f"{proj_prefix}/metering")),
        "drift": lambda: _print_json(_remote_request(base, *(("POST", f"{proj_prefix}/drift") if getattr(args, "refresh", False) else ("GET", "/v1/drift/status")))),
    }
    fn = dispatch.get(cmd)
    return fn() if fn is not None else None


def _run_remote_baremetal_server_action(args, base):
    act = args.action
    if act == "burn-in-script":
        return _print_json(_remote_request(base, "GET", f"/v1/baremetal/servers/{_q(args.server_id)}/burn-in-script"))
    if act == "order-payload":
        return _print_json(_remote_request(base, "GET", f"/v1/baremetal/servers/{_q(args.server_id)}/order-payload"))
    if act == "power":
        return _print_json(_remote_request(base, "POST", f"/v1/baremetal/servers/{_q(args.server_id)}/power", payload={
            "action": args.power_action, "reason": args.reason, "live_dispatch": args.live_dispatch,
        }))
    if act == "bmc":
        return _print_json(_remote_request(base, "POST", f"/v1/baremetal/servers/{_q(args.server_id)}/bmc", payload={
            "ttl_minutes": args.ttl_minutes,
        }))
    return _print_json(_remote_request(base, "POST", f"/v1/baremetal/servers/{_q(args.server_id)}/decommission", payload={
        "wipe_method": args.wipe_method, "cancel_provider_billing": args.cancel_billing,
    }))


def _remote_baremetal_planning_routes(args):
    g = lambda k, d=None: getattr(args, k, d)
    b = lambda k: (None, "true")[bool(g(k, False))]
    return {
        "sla-audit": ("GET", "/v1/baremetal/sla-audit", None, None),
        "latency-matrix": ("GET", "/v1/baremetal/latency-matrix", None, {"target_rtt_ms": g("target_rtt_ms", 15.0)}),
        "renewals": ("GET", "/v1/baremetal/renewals", None, {"refresh_horizon_months": g("refresh_horizon_months", 36), "notice_lead_days": g("notice_lead_days", 30)}),
        "migration-plan": ("GET", "/v1/baremetal/migration-plan", None, {"target_provider": g("target_provider", "") or None, "max_monthly_eur": g("max_monthly_eur")}),
        "benchmarks": ("GET", "/v1/baremetal/benchmarks", None, {"workload": g("workload", "general"), "provider": g("provider", "") or None, "max_monthly_eur": g("max_monthly_eur"), "limit": g("limit", 25)}),
        "dr-simulate": ("POST", "/v1/baremetal/dr-simulate", {"scenario": g("scenario", "provider"), "target": g("target", "")}, None),
        "budget-forecast": ("GET", "/v1/baremetal/budget-forecast", None, {"months": g("months", 24), "growth_per_quarter": g("growth_per_quarter", 1), "vat_pct": g("vat_pct", 20.0), "avg_node_eur": g("avg_node_eur", 89.0)}),
        "firmware-audit": ("GET", "/v1/baremetal/firmware-audit", None, {"allow_no_secure_boot": b("allow_no_secure_boot")}),
        "rfp-pack": ("GET", "/v1/baremetal/rfp-pack", None, {"org_name": g("org_name", "Sovereign EU Platform"), "nodes": g("nodes", 3), "min_cores": g("min_cores", 8), "min_ram_gib": g("min_ram_gib", 64), "min_storage_gib": g("min_storage_gib", 900), "max_unit_eur": g("max_unit_eur")}),
        "rack-plan": ("GET", "/v1/baremetal/rack-plan", None, {"rack_u": g("rack_u", 42), "voltage_v": g("voltage_v", 230), "pdu_amps": g("pdu_amps", 16.0)}),
        "jurisdiction-audit": ("GET", "/v1/baremetal/jurisdiction-audit", None, {"allow_non_eu_parent": b("allow_non_eu_parent")}),
        "burn-in-summary": ("GET", "/v1/baremetal/burn-in-summary", None, {"max_wear_pct": g("max_wear_pct", 80.0)}),
        "wireguard-mesh": ("GET", "/v1/baremetal/wireguard-mesh", None, {"port": g("port", 51820), "mtu": g("mtu", 1420), "rotation_days": g("rotation_days", 90)}),
        "readiness-seal": ("GET", "/v1/baremetal/readiness-seal", None, {"org_name": g("org_name", "Sovereign EU Platform"), "allow_no_secure_boot": b("allow_no_secure_boot")}),
        "bandwidth-audit": ("GET", "/v1/baremetal/bandwidth-audit", None, {"egress_tb": g("egress_tb", 20.0), "hyperscaler_rate": g("hyperscaler_rate", 0.085)}),
        "storage-layout": ("GET", "/v1/baremetal/storage-layout", None, {"layout": g("layout", "raid1-nvme-luks"), "reserve_pct": g("reserve_pct", 30.0), "replicas": g("replicas", 3)}),
    }


def _remote_baremetal_advisor_routes(args):
    return {
        "scale-advisor": ("GET", "/v1/baremetal/scale-advisor", None, {
            "cpu_pct": getattr(args, "cpu_pct", None), "ram_pct": getattr(args, "ram_pct", None),
            "nodes": getattr(args, "nodes", None), "target_pct": getattr(args, "target_pct", 65.0),
            "max_monthly_eur": getattr(args, "max_monthly_eur", None),
        }),
        "failover-plan": ("GET", "/v1/baremetal/failover-plan", None, {
            "base_domain": getattr(args, "base_domain", "example.com"),
            "bgp_asn": getattr(args, "bgp_asn", 64512),
        }),
        "sustainability": ("GET", "/v1/baremetal/sustainability", None, {
            "horizon_years": getattr(args, "horizon_years", 4),
            "pue_override": getattr(args, "pue_override", None),
        }),
        "ipxe-profile": ("GET", "/v1/baremetal/ipxe-profile", None, {
            "os_profile": getattr(args, "os_profile", "ubuntu-24.04-lts"),
            "kernel_mirror": getattr(args, "kernel_mirror", "https://boot.example.eu/ipxe"),
            "seed_base_url": getattr(args, "seed_base_url", "https://cloud.example.eu/v1/baremetal/seed"),
        }),
        "backup-placement": ("GET", "/v1/baremetal/backup-placement", None, {
            "retention_days": getattr(args, "retention_days", 35),
            "storage_multiplier": getattr(args, "storage_multiplier", 1.5),
            "allow_non_worm": (None, "true")[bool(getattr(args, "allow_non_worm", False))],
        }),
        "incidents": ("GET", "/v1/baremetal/incidents", None, {"provider": getattr(args, "provider", None) or None}),
        "incident-add": ("POST", "/v1/baremetal/incidents", {
            "provider": getattr(args, "provider", ""), "downtime_minutes": getattr(args, "downtime_minutes", 0),
            "summary": getattr(args, "summary", ""), "datacenter": getattr(args, "datacenter", ""),
            "category": getattr(args, "category", "network"), "ticket_ref": getattr(args, "ticket_ref", ""),
        }, None),
        **_remote_baremetal_planning_routes(args),
    }


def _run_remote_baremetal(args, base):
    act = args.action
    simple = {
        "providers": ("GET", "/v1/baremetal/providers", None, None),
        "servers": ("GET", "/v1/baremetal/servers", None, None),
        "topology": ("POST", "/v1/baremetal/topology/analyze", {"planned": []}, None),
        "tofu-export": ("GET", "/v1/baremetal/tofu-export", None, None),
        "wipe-certificates": ("GET", "/v1/baremetal/wipe-certificates", None, None),
        "summary": ("GET", "/v1/baremetal/summary", None, None),
        "blueprints": ("GET", "/v1/baremetal/blueprints", None, None),
        "blueprint-plan": ("POST", "/v1/baremetal/blueprints/plan", {"blueprint_id": getattr(args, "blueprint", ""), "prefix": getattr(args, "prefix", "eu-prod")}, None),
        "network-plan": ("GET", "/v1/baremetal/network/plan", None, {"provider": getattr(args, "provider", None)}),
        "ansible-inventory": ("GET", "/v1/baremetal/ansible-inventory", None, {"include_quarantined": (None, "true")[bool(getattr(args, "include_quarantined", False))], "ansible_user": getattr(args, "ansible_user", "swirl")}),
        "tco": ("GET", "/v1/baremetal/tco", None, {"months": getattr(args, "months", 12)}),
        "compliance-report": ("GET", "/v1/baremetal/compliance-report", None, None),
        "watchlists": ("GET", "/v1/baremetal/auction/watchlists", None, None),
        "auction-matches": ("GET", "/v1/baremetal/auction/matches", None, {"live": (None, "true")[bool(getattr(args, "live", False))]}),
        "maintenance-plan": ("GET", "/v1/baremetal/maintenance-plan", None, {"target_os": getattr(args, "target_os", "ubuntu-24.04-lts"), "max_concurrent": getattr(args, "max_concurrent", 1)}),
        "watchlist-add": ("POST", "/v1/baremetal/auction/watchlists", {
            "name": getattr(args, "name", ""), "max_monthly_eur": getattr(args, "max_eur", 0.0),
            "min_cores": getattr(args, "min_cores", 8), "min_ram_gib": getattr(args, "min_ram_gib", 64),
            "provider": getattr(args, "provider", ""), "require_ecc": getattr(args, "ecc", False),
            "require_gpu": getattr(args, "gpu", False),
            "preferred_dcs": [d.strip() for d in str(getattr(args, "dcs", "")).split(",") if d.strip()],
        }, None),
        "watchlist-delete": ("DELETE", f"/v1/baremetal/auction/watchlists/{_q(getattr(args, 'watchlist_id', ''))}", None, None),
        "compare": ("POST", "/v1/baremetal/compare", {"skus": [s.strip() for s in str(getattr(args, "skus", "")).split(",") if s.strip()] or None, "months": getattr(args, "months", 12)}, None),
        "recommend": ("POST", "/v1/baremetal/recommend", {"workload_role": getattr(args, "workload_role", ""), "node_count": getattr(args, "nodes", None), "max_total_monthly_eur": getattr(args, "max_total_eur", None), "preferred_country": getattr(args, "country", None)}, None),
        "provision": ("POST", "/v1/baremetal/servers", {
            "provider": getattr(args, "provider", ""), "sku": getattr(args, "sku", ""), "hostname": getattr(args, "hostname", ""),
            "datacenter": getattr(args, "datacenter", ""), "k3s_role": getattr(args, "k3s_role", "worker"),
            "disk_layout": getattr(args, "disk_layout", "raid1-nvme-luks"), "mode": getattr(args, "mode", "order"),
            "vlan_id": getattr(args, "vlan_id", ""), "approved_by": getattr(args, "approved_by", None) or None,
            "dry_run": getattr(args, "dry_run", False),
        }, None),
        **_remote_baremetal_advisor_routes(args),
    }
    if act in simple:
        method, path, payload, query = simple[act]
        return _print_json(_remote_request(base, method, path, payload=payload, query=query))
    if act == "offerings":
        return _print_json(_remote_request(base, "GET", "/v1/baremetal/offerings", query={
            "provider": args.provider, "country": args.country, "min_cores": args.min_cores or None,
            "min_ram_gib": args.min_ram_gib or None, "max_monthly_eur": args.max_monthly_eur,
            "require_gpu": "true" if args.gpu else None, "auction_only": "true" if args.auction_only else None,
            "sort_by": args.sort_by,
        }))
    return _run_remote_baremetal_server_action(args, base)


def _run_remote(args):
    base = args.api_url
    org_q = _q(args.org)
    proj_prefix = f"/v1/projects/{org_q}/{_q(args.project)}"
    cmd = args.command

    if cmd == "baremetal":
        return _run_remote_baremetal(args, base)
    cat_rc = _run_remote_catalog_or_ai(cmd, args, base, proj_prefix)
    if cat_rc is not None:
        return cat_rc
    if cmd == "org":
        return _run_remote_org(args, base, org_q)
    proj_rc = _run_remote_project_ops(cmd, args, base, proj_prefix)
    if proj_rc is not None:
        return proj_rc
    if cmd == "live":
        return _run_remote_live(args, base)
    gov_rc = _run_remote_governance(args, base, proj_prefix)
    if gov_rc is not None:
        return gov_rc
    return _run_remote_resource(args, base, proj_prefix, KIND_MAP[cmd])


def _run_local_resource_action(plane, args):
    if args.action == "delete":
        return plane.delete_resource(args.resource_id, actor=args.actor, role=args.role)
    if args.action in ("stop", "start"):
        target = "stopped" if args.action == "stop" else "running"
        return plane.set_resource_state(args.resource_id, target, actor=args.actor, role=args.role)
    if args.action == "resize":
        return plane.resize_resource(args.resource_id, args.size, actor=args.actor, role=args.role)
    if args.action == "rebuild":
        return plane.rebuild_vm(args.resource_id, args.image, ssh_public_key=args.ssh_key, actor=args.actor, role=args.role)
    return None


def _run_local_resource(plane, args, kind):
    if args.action == "list":
        return _print_json(plane.list_resources(args.org, args.project, kind=kind, actor=args.actor, role=args.role))
    mut = _run_local_resource_action(plane, args)
    if mut is not None:
        after, job = mut
        return _print_json({"resource": after, "operation": job})
    if args.action == "console":
        if getattr(args, "connect", False):
            raise ValueError("--connect requires --api-url targeting a live Swirl Cloud API")
        import cloud_console_session  # noqa: PLC0415
        return _print_json(cloud_console_session.open_console_session(
            plane, args.resource_id, protocol=args.protocol, ttl_seconds=args.ttl, actor=args.actor, role=args.role,
        ))
    created, job = plane.create_resource(
        org_id=args.org, project_id=args.project, kind=kind, name=args.name,
        size=args.size, region=args.region, spec=_build_resource_spec(args, kind),
        tags=parse_tags(args.tag), idempotency_key=args.idempotency_key, actor=args.actor, role=args.role,
    )
    return _print_json({"resource": created, "operation": job})


def _run_local_host(plane, args):
    if args.action == "list":
        return _print_json(plane.list_hosts(region=args.region, actor=args.actor, role=args.role))
    if args.action == "enroll":
        return _print_json(plane.enroll_host(
            name=args.name, region=args.region, zone=args.zone, arch=args.arch,
            total_vcpu=args.vcpu, total_memory_mib=args.memory_mib,
            total_disk_gib=args.disk_gib, total_gpus=args.gpus, actor=args.actor, role=args.role,
        ))
    if args.action == "drain":
        return _print_json(plane.drain_host(args.host_id, actor=args.actor, role=args.role))
    if args.action == "retire":
        return _print_json(plane.retire_host(args.host_id, actor=args.actor, role=args.role))
    return None


def _run_local_org_or_host(plane, args):
    if args.command == "org":
        org_ops = {
            "quotas": lambda: plane.get_org_quota_rollup(args.org),
            "policy-show": lambda: plane.get_org_order_policy(args.org),
            "policy-set": lambda: plane.set_org_order_policy(
                args.org, monthly_ceiling_eur=args.monthly_ceiling_eur,
                dual_approval_threshold_eur=args.dual_approval_threshold_eur, actor=args.actor, role=args.role,
            ),
            "suspend": lambda: plane.suspend_organization(args.org, reason=args.reason, actor=args.actor, role=args.role),
            "unsuspend": lambda: plane.unsuspend_organization(args.org, actor=args.actor, role=args.role),
        }
        fn = org_ops.get(args.action)
        return _print_json(fn()) if fn is not None else None
    if args.command == "host":
        return _run_local_host(plane, args)
    return None


def _run_local_peering_or_snapshot(plane, args):
    ops = {
        ("peering", "request"): lambda: {"peering": plane.request_peering(
            args.source_network_id, args.target_network_id,
            endpoint_resource_id=args.endpoint_resource_id, endpoint_port=args.endpoint_port,
            actor=args.actor, role=args.role,
        )},
        ("peering", "approve"): lambda: plane.approve_peering(
            args.peering_id, actor=args.actor, role=args.role, approver_org_id=args.org, approver_project_id=args.project,
        ),
        ("snapshot", "list"): lambda: plane.list_snapshots(args.org, args.project, actor=args.actor, role=args.role),
        ("snapshot", "create"): lambda: plane.create_snapshot(args.resource_id, name=args.name, retention_days=args.retention_days, actor=args.actor, role=args.role),
        ("snapshot", "restore"): lambda: (lambda rj: {"resource": rj[0], "operation": rj[1]})(plane.restore_snapshot(args.snapshot_id, new_name=args.name, actor=args.actor, role=args.role)),
    }
    fn = ops.get((args.command, getattr(args, "action", None)))
    return _print_json(fn()) if fn is not None else None


def _run_local_approval(plane, args):
    if args.action == "list":
        return _print_json(plane.list_order_approvals(args.org, args.project, actor=args.actor, role=args.role))
    if args.action == "request":
        return _print_json({"approval": plane.request_order_approval(
            org_id=args.org, project_id=args.project, kind=args.kind, name=args.name,
            size=args.size, region=args.region, spec=json.loads(args.spec_json),
            tags=parse_tags(args.tag), actor=args.actor, role=args.role,
        )})
    if args.action == "approve":
        return _print_json(plane.approve_order(args.approval_id, org_id=args.org, project_id=args.project, actor=args.actor, role=args.role))
    return None


def _run_local_freeze(plane, args):
    if args.action == "show":
        return _print_json(plane.get_release_freeze(args.org, args.project, env=args.env))
    frozen = args.action == "set"
    return _print_json(plane.set_release_freeze(
        args.org, args.project, env=args.env, frozen=frozen,
        reason=args.reason if frozen else "cleared", actor=args.actor, role=args.role,
    ))


def _run_local_governance(plane, args):
    for handler in (_run_local_org_or_host, _run_local_peering_or_snapshot):
        rc = handler(plane, args)
        if rc is not None:
            return rc
    cmd = args.command
    if cmd == "approval":
        return _run_local_approval(plane, args)
    if cmd == "freeze":
        return _run_local_freeze(plane, args)
    if cmd == "quota":
        if args.action == "show":
            return _print_json(plane.get_quota(args.org, args.project))
        return _print_json(plane.set_quota(args.org, args.project, _quota_updates_from_args(args), actor=args.actor, role=args.role))
    return None


def _run_local_rate_card(plane, args):
    if args.action == "show":
        return _print_json(cloud_rate_card.snapshot(plane.conn, plane.catalog_path))
    if args.role not in ("owner", "admin"):
        raise cp.AuthorizationError(f"Role {args.role!r} cannot change the rate card; owner or admin required")
    if args.action == "reset":
        before, after = cloud_rate_card.reset(plane.conn, plane.catalog_path, actor=args.actor)
        action_name, reason = "pricing.rate_card.reset", "rate card reset"
    else:
        before, after = cloud_rate_card.apply_changes(plane.conn, plane.catalog_path, _build_rate_card_payload(args), actor=args.actor)
        action_name, reason = "pricing.rate_card.update", "rate card updated"
    plane._record_audit(args.actor, args.role, action_name, args.org, "pricing", "rate-card",
                        cloud_rate_card.audit_summary(before), cloud_rate_card.audit_summary(after), "allowed", reason, None)
    plane.conn.commit()
    return _print_json(after)


def _run_local_key_command(plane, args):
    if args.action == "list":
        return _print_json(plane.list_api_keys(args.org, args.project, actor=args.actor, role=args.role))
    if args.action == "revoke":
        return _print_json(plane.revoke_api_key(args.key_id, org_id=args.org, project_id=args.project, actor=args.actor, role=args.role))
    scope = parse_tags(args.tag_scope) if args.tag_scope else None
    return _print_json(plane.create_api_key(
        org_id=args.org, project_id=args.project, name=args.name, role=args.key_role,
        tag_scope=scope, expires_days=args.expires_days, actor=args.actor, actor_role=args.role,
    ))


def _run_local_project_ops(plane, args):
    cmd = args.command
    if cmd == "render":
        print("---\n".join(yaml.safe_dump(doc, sort_keys=False) for doc in plane.render_resource_manifests(args.resource_id)))
        return 0
    if cmd == "export-tofu":
        resources = plane.list_resources(args.org, args.project, actor=args.actor, role=args.role)
        print(cloud_tofu.render_opentofu(args.org, args.project, resources, endpoint=args.endpoint))
        return 0
    json_ops = {
        "reconcile": lambda: {"reconciled": [{"job_id": j, "resource_id": r, "state": s} for j, r, s in plane.reconcile_all(worker_id=args.worker_id)]},
        "meter": lambda: plane.metering_report(args.org, args.project, actor=args.actor, role=args.role),
        "invoice": lambda: (lambda now_utc: cloud_billing.generate_monthly_invoice(
            plane, args.org, args.year or now_utc.year, args.month or now_utc.month,
            customer_country=args.country, eu_vat_valid=args.eu_vat_valid,
        ))(cp.utcnow()),
        "events": lambda: plane.list_audit_events(args.org, args.project, actor=args.actor, role=args.role, role_filter=args.role_filter),
        "drift": lambda: plane.reconcile_drift(actor=args.actor, role=args.role),
    }
    fn = json_ops.get(cmd)
    return _print_json(fn()) if fn is not None else None


def _local_baremetal_planning_handlers(plane, args):
    g = lambda k, d=None: getattr(args, k, d)
    return {
        "sla-audit": lambda: eu_baremetal.audit_provider_sla_credits(plane),
        "latency-matrix": lambda: eu_baremetal.build_latency_matrix(plane, target_rtt_ms=g("target_rtt_ms", 15.0)),
        "renewals": lambda: eu_baremetal.build_renewal_calendar(plane, refresh_horizon_months=g("refresh_horizon_months", 36), notice_lead_days=g("notice_lead_days", 30)),
        "migration-plan": lambda: eu_baremetal.build_migration_plan(plane, target_provider=g("target_provider", ""), max_monthly_eur=g("max_monthly_eur")),
        "benchmarks": lambda: eu_baremetal.build_hardware_benchmarks(workload=g("workload", "general"), provider=g("provider", ""), max_monthly_eur=g("max_monthly_eur"), limit=g("limit", 25)),
        "dr-simulate": lambda: eu_baremetal.simulate_dr_failover(plane, scenario=g("scenario", "provider"), target=g("target", "")),
        "budget-forecast": lambda: eu_baremetal.build_budget_forecast(plane, months=g("months", 24), growth_nodes_per_quarter=g("growth_per_quarter", 1), vat_pct=g("vat_pct", 20.0), avg_growth_node_eur=g("avg_node_eur", 89.0)),
        "firmware-audit": lambda: eu_baremetal.build_firmware_audit(plane, require_secure_boot=not bool(g("allow_no_secure_boot", False))),
        "rfp-pack": lambda: eu_baremetal.build_procurement_rfp_pack(org_name=g("org_name", "Sovereign EU Platform"), node_count=g("nodes", 3), min_cores=g("min_cores", 8), min_ram_gib=g("min_ram_gib", 64), min_storage_gib=g("min_storage_gib", 900), max_unit_monthly_eur=g("max_unit_eur")),
        "rack-plan": lambda: eu_baremetal.build_rack_power_plan(plane, rack_u=g("rack_u", 42), voltage_v=g("voltage_v", 230), pdu_breaker_amps=g("pdu_amps", 16.0)),
        "jurisdiction-audit": lambda: eu_baremetal.build_jurisdiction_audit(plane, require_eu_owned=not bool(g("allow_non_eu_parent", False))),
        "burn-in-summary": lambda: eu_baremetal.build_burn_in_summary(plane, max_wear_pct=g("max_wear_pct", 80.0)),
        "wireguard-mesh": lambda: eu_baremetal.build_wireguard_mesh_configs(plane, listen_port=g("port", 51820), mtu=g("mtu", 1420), rotation_days=g("rotation_days", 90)),
        "readiness-seal": lambda: eu_baremetal.build_readiness_seal(plane, org_name=g("org_name", "Sovereign EU Platform"), require_secure_boot=not bool(g("allow_no_secure_boot", False))),
        "bandwidth-audit": lambda: eu_baremetal.build_bandwidth_audit(plane, monthly_egress_tb=g("egress_tb", 20.0), hyperscaler_eur_per_gb=g("hyperscaler_rate", 0.085)),
        "storage-layout": lambda: eu_baremetal.build_storage_layout_plan(plane, layout=g("layout", "raid1-nvme-luks"), longhorn_reserve_pct=g("reserve_pct", 30.0), replica_count=g("replicas", 3)),
    }


def _local_baremetal_advisor_handlers(plane, args):
    return {
        "scale-advisor": lambda: eu_baremetal.advise_baremetal_expansion(
            plane, cpu_pct_override=getattr(args, "cpu_pct", None), ram_pct_override=getattr(args, "ram_pct", None),
            node_count_override=getattr(args, "nodes", None), target_pct=getattr(args, "target_pct", 65.0),
            max_monthly_eur=getattr(args, "max_monthly_eur", None),
        ),
        "failover-plan": lambda: eu_baremetal.build_failover_plan(
            plane, base_domain=getattr(args, "base_domain", "example.com"),
            bgp_asn=getattr(args, "bgp_asn", 64512),
        ),
        "sustainability": lambda: eu_baremetal.compute_fleet_sustainability(
            plane, horizon_years=getattr(args, "horizon_years", 4),
            pue_override=getattr(args, "pue_override", None),
        ),
        "ipxe-profile": lambda: eu_baremetal.render_ipxe_netboot_profile(
            plane, os_profile=getattr(args, "os_profile", "ubuntu-24.04-lts"),
            kernel_mirror=getattr(args, "kernel_mirror", "https://boot.example.eu/ipxe"),
            seed_base_url=getattr(args, "seed_base_url", "https://cloud.example.eu/v1/baremetal/seed"),
        ),
        "backup-placement": lambda: eu_baremetal.plan_offsite_backup_targets(
            plane, retention_days=getattr(args, "retention_days", 35),
            storage_multiplier=getattr(args, "storage_multiplier", 1.5),
            require_worm=not bool(getattr(args, "allow_non_worm", False)),
        ),
        "incidents": lambda: eu_baremetal.list_provider_incidents(plane, provider=getattr(args, "provider", None) or None),
        "incident-add": lambda: eu_baremetal.record_provider_incident(
            plane, provider=args.provider, downtime_minutes=args.downtime_minutes, summary=args.summary,
            datacenter=args.datacenter, category=args.category, ticket_ref=args.ticket_ref,
            actor=args.actor, role=args.role,
        ),
        **_local_baremetal_planning_handlers(plane, args),
    }


def _run_local_baremetal_read(plane, args):
    handlers = {
        "providers": lambda: eu_baremetal.list_provider_accounts(plane),
        "servers": lambda: {"items": eu_baremetal.list_servers(plane)},
        "summary": lambda: eu_baremetal.summarize_fleet_finops(plane),
        "network-plan": lambda: eu_baremetal.render_private_network_plan(plane, provider=args.provider),
        "tofu-export": lambda: (lambda fl: {"serverCount": len(fl), "hcl": eu_baremetal.render_baremetal_tofu_hcl(fl)})(eu_baremetal.list_servers(plane, include_decommissioned=False)),
        "ansible-inventory": lambda: eu_baremetal.render_ansible_inventory(
            plane, include_quarantined=bool(getattr(args, "include_quarantined", False)),
            ansible_user=getattr(args, "ansible_user", "swirl"),
        ),
        "wipe-certificates": lambda: (lambda cs: {"count": len(cs), "items": cs})(eu_baremetal.list_wipe_certificates(plane)),
        "topology": lambda: bm_cat.analyze_topology_resilience([{"provider": s["provider"], "datacenter": s["datacenter"], "country": s["country"]} for s in eu_baremetal.list_servers(plane)]),
        "burn-in-script": lambda: eu_baremetal.render_burn_in_collector_script(eu_baremetal.get_server(plane, args.server_id)),
        "order-payload": lambda: eu_baremetal.build_server_order_payload(plane, args.server_id),
        "blueprints": lambda: eu_baremetal.list_cluster_blueprints(),
        "blueprint-plan": lambda: eu_baremetal.plan_cluster_blueprint(plane, args.blueprint, prefix=args.prefix),
        "tco": lambda: eu_baremetal.compute_fleet_tco(plane, months=getattr(args, "months", 12)),
        "compliance-report": lambda: eu_baremetal.build_baremetal_compliance_report(plane),
        "watchlists": lambda: eu_baremetal.list_auction_watchlists(plane),
        "auction-matches": lambda: eu_baremetal.evaluate_auction_watchlists(plane, include_live_auction=bool(getattr(args, "live", False))),
        "maintenance-plan": lambda: eu_baremetal.build_maintenance_plan(
            plane, target_os=getattr(args, "target_os", "ubuntu-24.04-lts"),
            max_concurrent_workers=getattr(args, "max_concurrent", 1),
        ),
        "watchlist-add": lambda: eu_baremetal.create_auction_watchlist(
            plane, name=args.name, max_monthly_eur=args.max_eur, min_cores=args.min_cores,
            min_ram_gib=args.min_ram_gib, provider=args.provider, require_ecc=args.ecc,
            require_gpu=args.gpu, preferred_dcs=[d.strip() for d in str(args.dcs).split(",") if d.strip()],
            actor=args.actor, role=args.role,
        ),
        "watchlist-delete": lambda: eu_baremetal.delete_auction_watchlist(plane, args.watchlist_id, actor=args.actor, role=args.role),
        "compare": lambda: eu_baremetal.compare_offerings_tco(
            [s.strip() for s in str(getattr(args, "skus", "")).split(",") if s.strip()] or None,
            months=getattr(args, "months", 12),
        ),
        **_local_baremetal_advisor_handlers(plane, args),
    }
    fn = handlers.get(args.action)
    return _print_json(fn()) if fn is not None else None


def _run_local_baremetal(plane, args):
    read_rc = _run_local_baremetal_read(plane, args)
    if read_rc is not None:
        return read_rc
    act = args.action
    if act == "provision":
        return _print_json(eu_baremetal.provision_server(
            plane, provider=args.provider, sku=args.sku, hostname=args.hostname, datacenter=args.datacenter,
            k3s_role=args.k3s_role, disk_layout=args.disk_layout, mode=args.mode, vlan_id=args.vlan_id,
            approved_by=args.approved_by or None, dry_run=args.dry_run, actor=args.actor, role=args.role,
        ))
    if act == "power":
        return _print_json(eu_baremetal.run_power_action(
            plane, args.server_id, args.power_action, reason=args.reason,
            live_dispatch=args.live_dispatch, actor=args.actor, role=args.role,
        ))
    if act == "bmc":
        return _print_json(eu_baremetal.issue_bmc_session(
            plane, args.server_id, ttl_minutes=args.ttl_minutes, actor=args.actor, role=args.role,
        ))
    return _print_json(eu_baremetal.decommission_server(
        plane, args.server_id, wipe_method=args.wipe_method,
        cancel_provider_billing=args.cancel_billing, actor=args.actor, role=args.role,
    ))


def _run_local(plane, args):
    cmd = args.command
    if cmd == "baremetal":
        return _run_local_baremetal(plane, args)
    if cmd == "rate-card":
        return _run_local_rate_card(plane, args)
    proj_rc = _run_local_project_ops(plane, args)
    if proj_rc is not None:
        return proj_rc
    gov_rc = _run_local_governance(plane, args)
    if gov_rc is not None:
        return gov_rc
    if cmd == "key":
        return _run_local_key_command(plane, args)
    return _run_local_resource(plane, args, KIND_MAP[cmd])


def _run_local_db_main(args):
    driver = cozystack_driver.KubectlCozystackDriver() if args.driver == "kubectl" else cozystack_driver.InMemoryCozystackDriver()
    plane = cp.CloudControlPlane(args.db, driver=driver)
    try:
        return _run_local(plane, args)
    except (cp.ControlPlaneError, cloud_placement.CapacityError, cloud_sizes.SizeCatalogueError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        plane.close()


def _run_offline_baremetal_command(args):
    if args.action == "offerings":
        return _print_json(bm_cat.search_offerings(
            provider=args.provider, country=args.country, min_cores=args.min_cores,
            min_ram_gib=args.min_ram_gib, max_monthly_eur=args.max_monthly_eur,
            require_gpu=args.gpu, auction_only=args.auction_only, sort_by=args.sort_by,
        ))
    if args.action == "recommend":
        return _print_json(bm_cat.recommend_for_workload(
            args.workload_role, node_count=args.nodes,
            max_total_monthly_eur=args.max_total_eur, preferred_country=args.country,
        ))
    return None


def _run_offline_catalog_command(args):
    if args.command == "image-manifests":
        res = cloud_images.render_golden_image_manifests(
            arch=args.arch, namespace=args.namespace, storage_class=args.storage_class, registry_prefix=args.registry_prefix,
        )
        if args.yaml:
            print(res["yaml"])
            return 0
        return _print_json(res)
    dispatch = {
        "baremetal": lambda: _run_offline_baremetal_command(args),
        "sizes": lambda: _print_json(cloud_sizes.list_sizes(args.category)),
        "price-promise": lambda: _print_json(cloud_billing.load_and_validate_price_history()),
        "driver-capabilities": lambda: _print_json({
            "driver": args.driver, "available": True,
            "kinds": (cozystack_driver.KubectlCozystackDriver() if args.driver == "kubectl" else cozystack_driver.InMemoryCozystackDriver()).capabilities(),
        }),
    }
    fn = dispatch.get(args.command)
    return fn() if fn is not None else None


def _run_login_command(args):
    cfg = {"api_url": _validate_base_url(args.endpoint), "token": args.token.strip(), "org": args.org, "project": args.project}
    out = _safe_write_output(SWIRL_CONFIG_PATH, json.dumps(cfg, indent=2) + "\n")
    print(json.dumps({"saved": str(out), "api_url": cfg["api_url"], "org": cfg["org"], "project": cfg["project"]}, indent=2))
    return 0


def _run_remote_checked(args):
    try:
        return _run_remote(args)
    except (RemoteApiError, cp.ControlPlaneError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "login":
        return _run_login_command(args)
    if not args.db and not args.api_url:
        args.api_url = _load_saved_config().get("api_url") or args.api_url
    if args.api_url:
        return _run_remote_checked(args)
    if args.command in ("ai-chat", "sync", "rag", "pkg", "live"):
        print(f"ERROR: '{args.command}' commands require --api-url URL (or SWIRL_CLOUD_API_URL) targeting a live Swirl Cloud API", file=sys.stderr)
        return 1
    offline_rc = _run_offline_catalog_command(args)
    if offline_rc is not None:
        return offline_rc
    if not args.db:
        print("ERROR: specify either --db PATH or --api-url URL (or SWIRL_CLOUD_API_URL)", file=sys.stderr)
        return 1
    return _run_local_db_main(args)


if __name__ == "__main__":
    sys.exit(main())
