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
import json
import os
from pathlib import Path
import shlex
import sys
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
import cozystack_driver  # noqa: E402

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


def _remote_request(base_url, method, path, *, payload=None, query=None, idempotency_key=None):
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
    req = Request(url, data=data, method=method, headers=headers)
    try:
        with urlopen(req, timeout=30) as resp:
            return json.loads(resp.read(16 * 1024 * 1024).decode("utf-8"))
    except HTTPError as err:
        with err:
            raw = err.read(65536).decode("utf-8", errors="replace")
            try:
                detail = json.loads(raw).get("error", raw)
            except json.JSONDecodeError:
                detail = raw
            raise RemoteApiError(f"HTTP {err.code}: {detail}") from None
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

    sizes_p = sub.add_parser("sizes", help="List canonical fixed-price sizes")
    sizes_p.add_argument("--category", choices=cloud_sizes.CATEGORIES)

    quota_p = sub.add_parser("quota", help="Show or update project quota")
    quota_sub = quota_p.add_subparsers(dest="action", required=True)
    quota_sub.add_parser("show")
    qset = quota_sub.add_parser("set")
    qset.add_argument("--vcpu", type=int)
    qset.add_argument("--memory-mib", type=int)
    qset.add_argument("--volume-gib", type=int)
    qset.add_argument("--bucket-gib", type=int)
    qset.add_argument("--resources", type=int)
    qset.add_argument("--public-ips", type=int)
    qset.add_argument("--loadbalancers", type=int)
    qset.add_argument("--gpus", type=int)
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

    org_p = sub.add_parser("org", help="Manage organization-wide quotas, spending policy, and suspension")
    org_sub = org_p.add_subparsers(dest="action", required=True)
    org_sub.add_parser("quotas")
    org_sub.add_parser("policy-show")
    opset = org_sub.add_parser("policy-set")
    opset.add_argument("--monthly-ceiling-eur", type=float)
    opset.add_argument("--dual-approval-threshold-eur", type=float)
    osusp = org_sub.add_parser("suspend")
    osusp.add_argument("--reason", default="policy-action")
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
    aapp = appr_sub.add_parser("approve")
    aapp.add_argument("approval_id")

    frz_p = sub.add_parser("freeze", help="Inspect, enable, or clear project environment release freezes")
    frz_sub = frz_p.add_subparsers(dest="action", required=True)
    fshow = frz_sub.add_parser("show")
    fshow.add_argument("--env", default="prod")
    fset = frz_sub.add_parser("set")
    fset.add_argument("--env", default="prod")
    fset.add_argument("--reason", default="scheduled release freeze")
    fclr = frz_sub.add_parser("clear")
    fclr.add_argument("--env", default="prod")

    peer_p = sub.add_parser("peering", help="Request or approve cross-project VPC peerings")
    peer_sub = peer_p.add_subparsers(dest="action", required=True)
    preq = peer_sub.add_parser("request")
    preq.add_argument("--source", dest="source_network_id", required=True)
    preq.add_argument("--target", dest="target_network_id", required=True)
    preq.add_argument("--endpoint-resource", dest="endpoint_resource_id")
    preq.add_argument("--endpoint-port", dest="endpoint_port", type=int)
    papp = peer_sub.add_parser("approve")
    papp.add_argument("peering_id")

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
        d = rsub.add_parser("delete")
        d.add_argument("resource_id")
        if kind == "vm":
            st = rsub.add_parser("stop")
            st.add_argument("resource_id")
            sr = rsub.add_parser("start")
            sr.add_argument("resource_id")
        if kind in ("vm", "volume", "postgres", "kubernetes", "bucket", "runner", "valkey", "clickhouse", "loadbalancer", "mariadb", "kafka", "rabbitmq", "nats", "opensearch", "qdrant", "ferretdb"):
            rz = rsub.add_parser("resize")
            rz.add_argument("resource_id")
            rz.add_argument("--size", required=True)
        if kind == "postgres":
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
            pg_met = rsub.add_parser("metrics")
            pg_met.add_argument("resource_id")
            pg_psql = rsub.add_parser("psql")
            pg_psql.add_argument("resource_id")
            pg_psql.add_argument("--user", default="app")
        if kind == "kubernetes":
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
        if kind == "bucket":
            bkt_pre = rsub.add_parser("presign")
            bkt_pre.add_argument("bucket_name")
            bkt_pre.add_argument("object_key")
            bkt_pre.add_argument("--method", choices=("GET", "PUT"), default="GET")
            bkt_pre.add_argument("--expires", type=int, default=3600)
        if kind == "vm":
            rbt = rsub.add_parser("reboot")
            rbt.add_argument("resource_id")
            rbt.add_argument("--force", action="store_true")
            imds_p = rsub.add_parser("imds")
            imds_p.add_argument("resource_id")
            imds_p.add_argument("--path", default="")
            ssh_p = rsub.add_parser("ssh")
            ssh_p.add_argument("resource_id")
            ssh_p.add_argument("--user", default="ubuntu")
            av = rsub.add_parser("attach-volume")
            av.add_argument("resource_id")
            av.add_argument("--volume-id", required=True)
            dv = rsub.add_parser("detach-volume")
            dv.add_argument("resource_id")
            dv.add_argument("--volume-id", required=True)
            rb = rsub.add_parser("rebuild")
            rb.add_argument("resource_id")
            rb.add_argument("--image", required=True)
            rb.add_argument("--ssh-key")
            cn = rsub.add_parser("console")
            cn.add_argument("resource_id")
            cn.add_argument("--protocol", choices=("serial", "vnc"), default="serial")
            cn.add_argument("--ttl", type=int, default=600)
            cn.add_argument("--connect", action="store_true",
                            help="Open an interactive RFC 6455 WebSocket serial console immediately (requires --api-url)")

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
    pkg_un = pkg_sub.add_parser("uninstall")
    pkg_un.add_argument("release")

    sync_p = sub.add_parser("sync", help="Inspect or trigger live data-plane status & cluster node sync")
    sync_p.add_argument("--run", action="store_true", help="Trigger an immediate live reconciliation sync")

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
    rag_del = rag_sub.add_parser("delete")
    rag_del.add_argument("document_id")

    render_p = sub.add_parser("render", help="Render Cozystack/Kubernetes YAML manifests for a resource")
    render_p.add_argument("resource_id")

    rec_p = sub.add_parser("reconcile", help="Run durable job worker to drain queued jobs (local --db mode)")
    rec_p.add_argument("--worker-id", default="cli-worker")

    sub.add_parser("meter", help="Show exact relational resource-hour metering report")
    inv_p = sub.add_parser("invoice", help="Generate monthly EUR invoice from order-time locked rates")
    inv_p.add_argument("--year", type=int)
    inv_p.add_argument("--month", type=int)
    inv_p.add_argument("--country", default="FR")
    inv_p.add_argument("--eu-vat-valid", action="store_true")
    ev_p = sub.add_parser("events", help="Show append-only project audit events")
    ev_p.add_argument("--role-filter", choices=cp.ROLES, help="Filter audit events by actor role (e.g. agent)")
    drift_p = sub.add_parser("drift", help="Compare desired DB state against live driver state")
    drift_p.add_argument("--refresh", action="store_true", help="Force an immediate live sweep in remote --api-url mode")
    tofu_p = sub.add_parser("export-tofu", help="Export project resources as OpenTofu HCL")
    tofu_p.add_argument("--endpoint", default="http://127.0.0.1:8090/v1")

    key_p = sub.add_parser("key", help="Manage hashed project API keys")
    key_sub = key_p.add_subparsers(dest="action", required=True)
    key_sub.add_parser("list")
    kc = key_sub.add_parser("create")
    kc.add_argument("--name", required=True)
    kc.add_argument("--key-role", default="developer", choices=cp.ROLES)
    kc.add_argument("--expires-days", type=int, default=90)
    kc.add_argument("--tag-scope", action="append", default=[])
    kr = key_sub.add_parser("revoke")
    kr.add_argument("key_id")

    host_p = sub.add_parser("host", help="Manage hypervisor hosts as capacity")
    host_sub = host_p.add_subparsers(dest="action", required=True)
    hl = host_sub.add_parser("list")
    hl.add_argument("--region")
    he = host_sub.add_parser("enroll")
    he.add_argument("--name", required=True)
    he.add_argument("--region", default="eu-west-1")
    he.add_argument("--zone", default="a")
    he.add_argument("--arch", default="x86_64", choices=("x86_64", "arm64"))
    he.add_argument("--vcpu", type=float, required=True)
    he.add_argument("--memory-mib", type=int, required=True)
    he.add_argument("--disk-gib", type=int, required=True)
    he.add_argument("--gpus", type=int, default=0)
    hd = host_sub.add_parser("drain")
    hd.add_argument("host_id")
    hr = host_sub.add_parser("retire")
    hr.add_argument("host_id")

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

    live_p = sub.add_parser(
        "live",
        help="Operate the live Swirl Cloud cluster via --api-url (K8s, Argo CD, Vault DB creds, FinOps, compliance)",
    )
    live_sub = live_p.add_subparsers(dest="action", required=True)
    for _spec in _LIVE_GET_SPECS:
        _act, _path, _help, _mode = _spec[:4]
        _arg_help = _spec[4] if len(_spec) > 4 else None
        _lp = live_sub.add_parser(_act, help=_help)
        if _mode == "ns":
            _lp.add_argument("--namespace", default="", help=_arg_help or "Optional namespace filter")
        elif _mode == "md":
            _lp.add_argument("--markdown", action="store_true", help=_arg_help or "Print Markdown instead of JSON")
    lwi = live_sub.add_parser("workload-inspect", help="Safely inspect a live Deployment, StatefulSet, or DaemonSet (strategy, probes, security, env key sources — zero secret values)")
    lwi.add_argument("namespace")
    lwi.add_argument("kind", choices=("deployment", "statefulset", "daemonset"))
    lwi.add_argument("name")
    ldl = live_sub.add_parser("deployment-logs", help="Aggregate chronologically merged logs across all pods of a Deployment")
    ldl.add_argument("namespace")
    ldl.add_argument("deployment")
    ldl.add_argument("--tail", type=int, default=100)
    ldl.add_argument("--previous", action="store_true")
    ldl.add_argument("--raw", action="store_true")
    ll = live_sub.add_parser("logs", help="Fetch live pod container logs")
    ll.add_argument("namespace")
    ll.add_argument("pod")
    ll.add_argument("--tail", type=int, default=100)
    ll.add_argument("--container")
    ll.add_argument("--previous", action="store_true", help="Fetch previous terminated container logs (--previous)")
    ll.add_argument("--raw", action="store_true", help="Print raw log lines instead of JSON wrapper")
    lpd = live_sub.add_parser("pod-detail", help="Inspect live pod status, container resources/security, volumes, and events")
    lpd.add_argument("namespace")
    lpd.add_argument("pod")
    ldp = live_sub.add_parser("delete-pod", help="Safely delete a controller-owned pod in apps/apps-int/apps-uat/corp for recreation")
    ldp.add_argument("namespace")
    ldp.add_argument("pod")
    le = live_sub.add_parser("exec", help="Execute an audited command inside a live app pod (prod requires JIT grant)")
    le.add_argument("namespace")
    le.add_argument("pod")
    le.add_argument("--cmd", required=True, help="Shell/diagnostic command string to execute")
    le.add_argument("--container")
    le.add_argument("--jit", dest="jit_grant_id", help="Approved JIT grant ID (required for prod namespaces)")
    lr = live_sub.add_parser("restart", help="Trigger a rolling restart on a live Kubernetes Deployment")
    lr.add_argument("namespace")
    lr.add_argument("deployment")
    ls_p = live_sub.add_parser("scale", help="Scale a live non-prod Kubernetes Deployment")
    ls_p.add_argument("namespace")
    ls_p.add_argument("deployment")
    ls_p.add_argument("--replicas", type=int, required=True)
    lat = live_sub.add_parser("app-timeline", help="Show unified change & incident timeline (Argo CD deploys, K8s events, audit) for a live application")
    lat.add_argument("application", help="Application name (e.g. shop, orders-prod)")
    p_ad = live_sub.add_parser("argocd-details", help="Inspect a live Argo CD Application's managed resources, OutOfSync/Degraded items, conditions, and deployment history")
    p_ad.add_argument("application", help="Argo CD Application name (e.g. swirl-cloud)")
    ltcj = live_sub.add_parser("trigger-cronjob", help="Trigger a manual one-off Job from a live CronJob")
    ltcj.add_argument("namespace")
    ltcj.add_argument("name")
    lses = live_sub.add_parser("sync-secret", help="Trigger an immediate ExternalSecret Vault sync (apps/apps-int/apps-uat/corp only)")
    lses.add_argument("namespace")
    lses.add_argument("name")
    lrt = live_sub.add_parser("route-trace", help="Trace a live published HTTPS route end-to-end across Probe, Ingress, Service, Pods, and NetworkPolicies")
    lrt.add_argument("namespace")
    lrt.add_argument("--host", default="")
    lrt.add_argument("--service", default="")
    ltr = live_sub.add_parser("trends", help="Show live Prometheus time-series telemetry trends (CPU, RAM, HTTP RPS, latency, disk)")
    ltr.add_argument("--window", choices=("1h", "6h", "24h", "7d"), default="6h")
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
    lse = live_sub.add_parser("silence-expire", help="Expire an active or pending Alertmanager silence")
    lse.add_argument("silence_id")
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
    lrt = live_sub.add_parser("registry-tags", help="List published OCI tags for a GitLab Container Registry repository")
    lrt.add_argument("project_id", type=int)
    lrt.add_argument("repository_id", type=int)
    lis = live_sub.add_parser("iam-sessions", help="List active SSO sessions for a live Keycloak user")
    lis.add_argument("user_id")
    lil = live_sub.add_parser("iam-logout", help="Immediately revoke all active SSO sessions for a live Keycloak user")
    lil.add_argument("user_id")
    ldiag = live_sub.add_parser("diagnostics", help="Export a redacted SHA-256 checksummed live platform diagnostic snapshot")
    ldiag.add_argument("--output", help="Optional output file path (prints JSON to stdout if omitted)")
    lpm = live_sub.add_parser("pod-metrics", help="Fetch live Prometheus CPU, memory, and network time-series metrics for a specific pod")
    lpm.add_argument("namespace")
    lpm.add_argument("pod")
    lpm.add_argument("--window", choices=["1h", "6h", "24h"], default="1h")
    ltop = live_sub.add_parser("top", help="Show live SRE top-consuming pods by CPU, memory, network I/O, and restarts from Prometheus")
    ltop.add_argument("--limit", type=int, default=10)
    ltrf = live_sub.add_parser("traffic", help="Show live Traefik Ingress HTTP RPS, 2xx/4xx/5xx error rates, and P95 latency ms per service")
    ltrf.add_argument("--window", choices=["1h", "6h", "24h"], default="1h")
    lsrch = live_sub.add_parser("search", help="Unified live cluster-wide search across Pods, Deployments, StatefulSets, Ingresses, CronJobs, and Argo CD apps")
    lsrch.add_argument("query", nargs="?", default="")
    lsrch.add_argument("--limit", type=int, default=40)
    lep = live_sub.add_parser("env-power", help="Batch sleep (replicas=0) or wake (replicas=1) all Deployments in apps-int or apps-uat")
    lep.add_argument("namespace", choices=["apps-int", "apps-uat"])
    lep.add_argument("power_action", choices=["sleep", "wake"])
    lro = live_sub.add_parser("rollout", help="Inspect live Deployment rollout status (generation, updated/ready/available replicas, conditions, backing pods)")
    lro.add_argument("namespace")
    lro.add_argument("deployment")
    lcb = live_sub.add_parser("chargeback", help="Compute live per-namespace FinOps showback/chargeback EUR attribution from Prometheus")
    lcb.add_argument("--monthly-eur", type=float, default=149.0)
    lchk = live_sub.add_parser("check-host", help="Run live SSRF-safe HTTPS TLS and security-headers grade check on a published cluster Ingress host")
    lchk.add_argument("host")
    laso = live_sub.add_parser("argocd-sync-outofsync", help="Batch hard-refresh and sync all OutOfSync live Argo CD Applications")
    laso.add_argument("--dry-run", action="store_true", help="Preview OutOfSync applications without triggering sync")
    laso.add_argument("--include-unknown", action="store_true", help="Also include applications with Unknown sync status")
    lde = live_sub.add_parser("dep-errors", help="Scan multi-pod Deployment logs and deduplicate FATAL, ERROR, and WARN signatures")
    lde.add_argument("namespace")
    lde.add_argument("deployment")
    lde.add_argument("--tail", type=int, default=250)
    lde.add_argument("--previous", action="store_true")
    lap = live_sub.add_parser("audit-pack", help="Generate a SHA-256 checksummed Live Compliance and Sovereignty Audit Evidence Package")
    lap.add_argument("--markdown", action="store_true", help="Print Markdown attestation instead of JSON")
    lap.add_argument("--output", help="Write evidence JSON or Markdown to file")
    lpm = live_sub.add_parser("postmortem", help="Generate a chronological multi-source Incident Post-Mortem and Operations Timeline")
    lpm.add_argument("--hours", type=int, default=24)
    lpm.add_argument("--markdown", action="store_true", help="Print Markdown post-mortem template instead of JSON")
    ldh = live_sub.add_parser("dep-history", help="Inspect live Kubernetes Deployment ReplicaSet revision history")
    ldh.add_argument("namespace")
    ldh.add_argument("deployment")
    ldrb = live_sub.add_parser("dep-rollback", help="Roll back a non-production Deployment (apps-int or apps-uat) to a verified prior ReplicaSet revision")
    ldrb.add_argument("namespace", choices=["apps-int", "apps-uat"])
    ldrb.add_argument("deployment")
    ldrb.add_argument("--revision", type=int, required=True)
    lbr = live_sub.add_parser("blast-radius", help="Analyze blast-radius impact for a namespace and optional service")
    lbr.add_argument("namespace")
    lbr.add_argument("--service", default="", help="Optional service or deployment prefix")
    lse = live_sub.add_parser("slow-endpoints", help="Rank slowest Traefik HTTP backends (P50/P95/P99 ms) and 4xx/5xx error hotspots")
    lse.add_argument("--window", choices=["1h", "6h", "24h"], default="1h")
    lfs = live_sub.add_parser("finops-savings", help="Calculate Sovereign Cloud ROI and annual EUR savings vs equivalent hyperscaler services")
    lfs.add_argument("--monthly-eur", type=float, default=180.0, help="Bare-metal monthly EUR cost baseline")
    return parser


def _build_resource_spec(args, kind):
    spec = json.loads(args.spec_json)
    if kind == "network":
        spec.setdefault("cidr", args.cidr)
    elif kind == "vm":
        spec.setdefault("image", args.image)
        if args.network_id:
            spec["networkId"] = args.network_id
        if args.volume_ids:
            spec["volumeIds"] = args.volume_ids
        if args.ssh_public_key:
            spec["sshPublicKey"] = args.ssh_public_key
    elif kind == "firewall":
        spec["targetResourceId"] = args.target_id
        spec["ingress"] = [{"protocol": args.protocol, "port": args.port, "cidr": args.cidr}]
    elif kind == "postgres" and args.backup_s3:
        spec["backupDestinationPath"] = args.backup_s3
    return spec


def _build_rate_card_payload(args):
    if args.from_json:
        raw = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("--from-json must contain a JSON object")
        body = {"replace": True}
        for k in ("currency", "metering", "prices"):
            if k in raw:
                body[k] = raw[k]
        return body
    body = {}
    if args.currency:
        body["currency"] = args.currency
    if args.metering:
        metering = {}
        for item in args.metering:
            if "=" not in item:
                raise ValueError(f"--metering entry {item!r} must be KEY=VALUE")
            k, v = item.split("=", 1)
            metering[k.strip()] = None if v.strip().lower() in ("", "null", "none") else float(v.strip())
        body["metering"] = metering
    if args.price:
        prices = []
        for item in args.price:
            if "=" not in item or "/" not in item.split("=", 1)[0]:
                raise ValueError(f"--price entry {item!r} must be CATEGORY/SIZE=VALUE")
            lhs, v = item.split("=", 1)
            cat, name = lhs.split("/", 1)
            prices.append({
                "category": cat.strip(),
                "name": name.strip(),
                "monthlyEur": None if v.strip().lower() in ("", "null", "none") else float(v.strip()),
            })
        body["prices"] = prices
    return body


def _safe_write_output(path, data):
    out_path = Path(path)
    if out_path.is_symlink() or out_path.parent.is_symlink():
        raise RemoteApiError(f"Refusing to overwrite symlink output path {out_path}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    if isinstance(data, bytes):
        with os.fdopen(os.open(out_path, flags, 0o600), "wb") as handle:
            handle.write(data)
    else:
        with os.fdopen(os.open(out_path, flags, 0o600), "w", encoding="utf-8") as handle:
            handle.write(str(data))
    return out_path


def _run_remote(args):
    base = args.api_url
    org_q = quote(str(args.org), safe="")
    proj_prefix = f"/v1/projects/{org_q}/{quote(str(args.project), safe='')}"

    if args.command == "ai-chat":
        res = _remote_request(base, "POST", "/v1/ai/openai/chat/completions", payload={
            "model": args.model,
            "temperature": args.temperature,
            "messages": [{"role": "user", "content": args.prompt}],
        })
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.command == "sync":
        path = "/v1/sync/run" if args.run else "/v1/sync/status"
        res = _remote_request(base, "POST" if args.run else "GET", path, payload={} if args.run else None)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.command == "rag":
        if args.action == "list":
            res = _remote_request(base, "GET", f"{proj_prefix}/rag/documents")
        elif args.action == "ingest":
            res = _remote_request(base, "POST", f"{proj_prefix}/rag/ingest", payload={"title": args.title, "content": args.content})
        elif args.action == "query":
            res = _remote_request(base, "POST", f"{proj_prefix}/rag/query", payload={"question": args.question, "top_k": args.top_k, "model": args.model})
        else:
            res = _remote_request(base, "DELETE", f"{proj_prefix}/rag/documents/{quote(args.document_id, safe='')}")
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.command == "pkg":
        if args.action == "list":
            print(json.dumps(_remote_request(base, "GET", "/v1/catalog/packages"), indent=2, sort_keys=True))
            return 0
        if args.action == "install":
            print(json.dumps(_remote_request(base, "POST", f"{proj_prefix}/packages", payload={
                "slug": args.slug, "release_name": args.release, "values": json.loads(args.values_json),
            }), indent=2, sort_keys=True))
            return 0
        print(json.dumps(_remote_request(base, "DELETE", f"{proj_prefix}/packages/{quote(str(args.release), safe='')}"), indent=2, sort_keys=True))
        return 0
    if args.command == "sizes":
        res = _remote_request(base, "GET", "/v1/sizes", query={"category": args.category})
        print(json.dumps(res["sizes"], indent=2, sort_keys=True))
        return 0
    if args.command == "price-promise":
        print(json.dumps(_remote_request(base, "GET", "/v1/price-promise"), indent=2, sort_keys=True))
        return 0
    if args.command == "driver-capabilities":
        print(json.dumps(_remote_request(base, "GET", "/v1/driver/capabilities"), indent=2, sort_keys=True))
        return 0
    if args.command == "image-manifests":
        res = _remote_request(base, "GET", "/v1/images/manifests", query={
            "arch": args.arch,
            "namespace": args.namespace,
            "storageClass": args.storage_class,
            "registryPrefix": args.registry_prefix,
        })
        print(res["yaml"] if args.yaml else json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.command == "rate-card":
        if args.action == "show":
            print(json.dumps(_remote_request(base, "GET", "/v1/pricing/rate-card"), indent=2, sort_keys=True))
            return 0
        if args.action == "reset":
            print(json.dumps(_remote_request(base, "DELETE", "/v1/pricing/rate-card"), indent=2, sort_keys=True))
            return 0
        body = _build_rate_card_payload(args)
        print(json.dumps(_remote_request(base, "PUT", "/v1/pricing/rate-card", payload=body), indent=2, sort_keys=True))
        return 0
    if args.command == "org":
        if args.action == "exit-bundle":
            url = f"{_validate_base_url(base)}/v1/orgs/{quote(args.org, safe='')}/data-act/exit-bundle"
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
                import io
                import tarfile
                try:
                    with tarfile.open(fileobj=io.BytesIO(raw_gz), mode="r:gz") as tf:
                        manifest_member = next(
                            (m for m in tf.getmembers() if m.isfile() and m.name.endswith("/MANIFEST.json")),
                            None,
                        )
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
            out_path = _safe_write_output(args.output, raw_gz)
            print(json.dumps({"output": str(out_path), "bytes": len(raw_gz), "bundleSha256": sha or computed_sha}, indent=2, sort_keys=True))
            return 0
        if args.action == "quotas":
            print(json.dumps(_remote_request(base, "GET", f"/v1/orgs/{org_q}/quotas"), indent=2, sort_keys=True))
            return 0
        if args.action == "policy-show":
            print(json.dumps(_remote_request(base, "GET", f"/v1/orgs/{org_q}/policy"), indent=2, sort_keys=True))
            return 0
        if args.action == "policy-set":
            body = {}
            if args.monthly_ceiling_eur is not None:
                body["monthly_ceiling_eur"] = args.monthly_ceiling_eur
            if args.dual_approval_threshold_eur is not None:
                body["dual_approval_threshold_eur"] = args.dual_approval_threshold_eur
            print(json.dumps(_remote_request(base, "PUT", f"/v1/orgs/{org_q}/policy", payload=body), indent=2, sort_keys=True))
            return 0
        if args.action == "suspend":
            print(json.dumps(_remote_request(base, "POST", f"/v1/orgs/{org_q}/suspend", payload={"reason": args.reason}), indent=2, sort_keys=True))
            return 0
        if args.action == "unsuspend":
            print(json.dumps(_remote_request(base, "POST", f"/v1/orgs/{org_q}/unsuspend", payload={}), indent=2, sort_keys=True))
            return 0
    if args.command == "approval":
        if args.action == "list":
            res = _remote_request(base, "GET", f"{proj_prefix}/approvals")
            print(json.dumps(res["items"], indent=2, sort_keys=True))
            return 0
        if args.action == "request":
            res = _remote_request(base, "POST", f"{proj_prefix}/approvals", payload={
                "kind": args.kind, "name": args.name, "size": args.size, "region": args.region,
                "spec": json.loads(args.spec_json), "tags": parse_tags(args.tag),
            })
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0
        if args.action == "approve":
            print(json.dumps(_remote_request(base, "POST", f"{proj_prefix}/approvals/{quote(str(args.approval_id), safe='')}/approve", payload={}), indent=2, sort_keys=True))
            return 0
    if args.command == "freeze":
        if args.action == "show":
            print(json.dumps(_remote_request(base, "GET", f"{proj_prefix}/freeze", query={"env": args.env}), indent=2, sort_keys=True))
            return 0
        frozen = args.action == "set"
        payload = {"env": args.env, "frozen": frozen}
        if frozen:
            payload["reason"] = args.reason
        print(json.dumps(_remote_request(base, "PUT", f"{proj_prefix}/freeze", payload=payload), indent=2, sort_keys=True))
        return 0
    if args.command == "peering":
        if args.action == "request":
            payload = {
                "source_network_id": args.source_network_id,
                "target_network_id": args.target_network_id,
            }
            if args.endpoint_resource_id:
                payload["endpoint_resource_id"] = args.endpoint_resource_id
            if args.endpoint_port is not None:
                payload["endpoint_port"] = args.endpoint_port
            print(json.dumps(_remote_request(base, "POST", f"{proj_prefix}/peerings", payload=payload), indent=2, sort_keys=True))
            return 0
        if args.action == "approve":
            print(json.dumps(_remote_request(base, "POST", f"{proj_prefix}/peerings/{quote(str(args.peering_id), safe='')}/approve", payload={}), indent=2, sort_keys=True))
            return 0
    if args.command == "quota":
        if args.action == "show":
            print(json.dumps(_remote_request(base, "GET", f"{proj_prefix}/quotas"), indent=2, sort_keys=True))
            return 0
        updates = {k: v for k, v in {
            "vcpu": args.vcpu, "memory_mib": args.memory_mib, "volume_gib": args.volume_gib,
            "bucket_gib": args.bucket_gib, "resources": args.resources,
            "public_ips": args.public_ips, "loadbalancers": args.loadbalancers, "gpus": args.gpus,
            "monthly_ceiling_eur": args.monthly_ceiling_eur,
        }.items() if v is not None}
        print(json.dumps(_remote_request(base, "PUT", f"{proj_prefix}/quotas", payload=updates), indent=2, sort_keys=True))
        return 0
    if args.command == "render":
        res = _remote_request(base, "GET", f"{proj_prefix}/manifests/{quote(str(args.resource_id), safe='')}")
        print("---\n".join(yaml.safe_dump(doc, sort_keys=False) for doc in res["manifests"]))
        return 0
    if args.command == "reconcile":
        print(json.dumps(_remote_request(base, "POST", f"{proj_prefix}/reconcile"), indent=2, sort_keys=True))
        return 0
    if args.command == "drift":
        if getattr(args, "refresh", False):
            print(json.dumps(_remote_request(base, "POST", f"{proj_prefix}/drift"), indent=2, sort_keys=True))
        else:
            print(json.dumps(_remote_request(base, "GET", "/v1/drift/status"), indent=2, sort_keys=True))
        return 0
    if args.command == "meter":
        print(json.dumps(_remote_request(base, "GET", f"{proj_prefix}/metering"), indent=2, sort_keys=True))
        return 0
    if args.command == "invoice":
        query = {"country": args.country, "eu_vat_valid": "true" if args.eu_vat_valid else "false"}
        if args.year:
            query["year"] = str(args.year)
        if args.month:
            query["month"] = str(args.month)
        print(json.dumps(_remote_request(base, "GET", f"{proj_prefix}/invoice", query=query), indent=2, sort_keys=True))
        return 0
    if args.command == "events":
        query = {"role": args.role_filter} if args.role_filter else None
        res = _remote_request(base, "GET", f"{proj_prefix}/events", query=query)
        print(json.dumps(res["items"], indent=2, sort_keys=True))
        return 0
    if args.command == "export-tofu":
        res = _remote_request(base, "GET", f"{proj_prefix}/resources", query={"limit": 500})
        print(cloud_tofu.render_opentofu(args.org, args.project, res["items"], endpoint=args.endpoint))
        return 0
    if args.command == "snapshot":
        if args.action == "list":
            res = _remote_request(base, "GET", f"{proj_prefix}/snapshots")
            print(json.dumps(res["items"], indent=2, sort_keys=True))
            return 0
        if args.action == "create":
            res = _remote_request(
                base, "POST", f"{proj_prefix}/snapshots",
                payload={"resource_id": args.resource_id, "name": args.name, "retention_days": args.retention_days},
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0
        if args.action == "restore":
            res = _remote_request(
                base, "POST", f"{proj_prefix}/snapshots/{quote(str(args.snapshot_id), safe='')}/restore",
                payload={"name": args.name},
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0
    if args.command == "host":
        if args.action == "list":
            res = _remote_request(base, "GET", "/v1/hosts", query={"region": args.region})
            print(json.dumps(res["items"], indent=2, sort_keys=True))
            return 0
        if args.action == "enroll":
            res = _remote_request(base, "POST", "/v1/hosts", payload={
                "name": args.name, "region": args.region, "zone": args.zone, "arch": args.arch,
                "total_vcpu": args.vcpu, "total_memory_mib": args.memory_mib,
                "total_disk_gib": args.disk_gib, "total_gpus": args.gpus,
            })
            print(json.dumps(res["host"], indent=2, sort_keys=True))
            return 0
        if args.action == "drain":
            print(json.dumps(_remote_request(base, "POST", f"/v1/hosts/{quote(str(args.host_id), safe='')}/drain"), indent=2, sort_keys=True))
            return 0
        if args.action == "retire":
            print(json.dumps(_remote_request(base, "POST", f"/v1/hosts/{quote(str(args.host_id), safe='')}/retire"), indent=2, sort_keys=True))
            return 0
    if args.command == "live":
        if args.action in _LIVE_GET_ROUTES:
            _path, _mode = _LIVE_GET_ROUTES[args.action]
            _query = {"namespace": args.namespace} if (_mode == "ns" and args.namespace) else None
            _res = _remote_request(base, "GET", _path, query=_query)
            if _mode == "md" and getattr(args, "markdown", False):
                _md = _res.get("markdown") or ""
                sys.stdout.write(_md if (_md.endswith("\n") or not _md) else _md + "\n")
            else:
                print(json.dumps(_res, indent=2, sort_keys=True))
            return 0
        if args.action == "workload-inspect":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/workloads/{quote(args.namespace, safe='')}/{quote(args.kind, safe='')}/{quote(args.name, safe='')}"), indent=2, sort_keys=True))
            return 0
        if args.action == "deployment-logs":
            res = _remote_request(
                base, "GET", f"/v1/live/workloads/{quote(args.namespace, safe='')}/{quote(args.deployment, safe='')}/logs",
                query={"tail": args.tail, "previous": "true" if args.previous else None},
            )
            if args.raw:
                print(res.get("logs", ""))
            else:
                print(json.dumps(res, indent=2, sort_keys=True))
            return 0
        if args.action == "pod-detail":
            ns_q = quote(args.namespace, safe="")
            pod_q = quote(args.pod, safe="")
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/pods/{ns_q}/{pod_q}/detail"), indent=2, sort_keys=True))
            return 0
        if args.action == "delete-pod":
            ns_q = quote(args.namespace, safe="")
            pod_q = quote(args.pod, safe="")
            print(json.dumps(_remote_request(base, "DELETE", f"/v1/live/pods/{ns_q}/{pod_q}"), indent=2, sort_keys=True))
            return 0
        if args.action == "logs":
            ns_q = quote(args.namespace, safe="")
            pod_q = quote(args.pod, safe="")
            res = _remote_request(
                base, "GET", f"/v1/live/pods/{ns_q}/{pod_q}/logs",
                query={"tail": args.tail, "container": args.container, "previous": "true" if args.previous else None},
            )
            if args.raw:
                print(res.get("logs", ""), end="" if str(res.get("logs", "")).endswith("\n") else "\n")
            else:
                print(json.dumps(res, indent=2, sort_keys=True))
            return 0
        if args.action == "exec":
            ns_q = quote(args.namespace, safe="")
            pod_q = quote(args.pod, safe="")
            payload = {"command": shlex.split(args.cmd)}
            if args.container:
                payload["container"] = args.container
            if args.jit_grant_id:
                payload["jit_grant_id"] = args.jit_grant_id
            print(json.dumps(_remote_request(base, "POST", f"/v1/live/pods/{ns_q}/{pod_q}/exec", payload=payload), indent=2, sort_keys=True))
            return 0
        if args.action == "restart":
            ns_q = quote(args.namespace, safe="")
            dep_q = quote(args.deployment, safe="")
            print(json.dumps(_remote_request(base, "POST", f"/v1/live/workloads/{ns_q}/{dep_q}/restart", payload={}), indent=2, sort_keys=True))
            return 0
        if args.action == "scale":
            ns_q = quote(args.namespace, safe="")
            dep_q = quote(args.deployment, safe="")
            print(json.dumps(_remote_request(base, "POST", f"/v1/live/workloads/{ns_q}/{dep_q}/scale", payload={"replicas": args.replicas}), indent=2, sort_keys=True))
            return 0
        if args.action == "app-timeline":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/apps/{quote(args.application, safe='')}/timeline"), indent=2, sort_keys=True))
            return 0
        if args.action == "argocd-details":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/argocd/applications/{quote(args.application, safe='')}/details"), indent=2, sort_keys=True))
            return 0
        if args.action == "trigger-cronjob":
            ns_q = quote(args.namespace, safe="")
            cj_q = quote(args.name, safe="")
            print(json.dumps(_remote_request(base, "POST", f"/v1/live/cronjobs/{ns_q}/{cj_q}/trigger", payload={}), indent=2, sort_keys=True))
            return 0
        if args.action == "sync-secret":
            ns_q = quote(args.namespace, safe="")
            es_q = quote(args.name, safe="")
            print(json.dumps(_remote_request(base, "POST", f"/v1/live/externalsecrets/{ns_q}/{es_q}/sync", payload={}), indent=2, sort_keys=True))
            return 0
        if args.action == "route-trace":
            print(json.dumps(_remote_request(base, "GET", "/v1/live/routing/trace", query={"namespace": args.namespace, "host": args.host, "service": args.service}), indent=2, sort_keys=True))
            return 0
        if args.action == "trends":
            print(json.dumps(_remote_request(base, "GET", "/v1/live/metrics/trends", query={"window": args.window}), indent=2, sort_keys=True))
            return 0
        if args.action == "promql":
            print(json.dumps(_remote_request(base, "GET", "/v1/live/prometheus/query", query={"query": args.query, "mode": "range" if args.is_range else "instant", "window": args.window}), indent=2, sort_keys=True))
            return 0
        if args.action == "db-creds":
            res = _remote_request(base, "POST", "/v1/live/db-access/issue", payload={"role": args.role})
            if args.export_env:
                cred = res.get("credentials") or res
                conn = cred.get("connection") or {}
                lines = [
                    f"export PGHOST={shlex.quote(str(conn.get('host') or 'postgres.infra.svc.cluster.local'))}",
                    f"export PGPORT={shlex.quote(str(conn.get('port') or 5432))}",
                    f"export PGDATABASE={shlex.quote(str(conn.get('database') or cred.get('database') or ''))}",
                    f"export PGUSER={shlex.quote(str(cred.get('username') or ''))}",
                    f"export PGPASSWORD={shlex.quote(str(cred.get('password') or ''))}",
                ]
                print("\n".join(lines))
            else:
                print(json.dumps(res, indent=2, sort_keys=True))
            return 0
        if args.action == "db-restore":
            res = _remote_request(
                base, "POST", "/v1/live/backups/database-restore",
                payload={"engine": args.engine, "database": args.database, "mode": args.mode},
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0
        if args.action == "silence-create":
            payload = {"alertname": args.alertname, "durationMinutes": args.duration_minutes, "comment": args.comment}
            if args.namespace:
                payload["namespace"] = args.namespace
            print(json.dumps(_remote_request(base, "POST", "/v1/live/alerts/silences", payload=payload), indent=2, sort_keys=True))
            return 0
        if args.action == "silence-expire":
            print(json.dumps(_remote_request(base, "DELETE", f"/v1/live/alerts/silences/{quote(args.silence_id, safe='')}"), indent=2, sort_keys=True))
            return 0
        if args.action == "audit":
            print(json.dumps(_remote_request(base, "GET", "/v1/live/audit", query={"limit": args.limit, "action": args.action_prefix}), indent=2, sort_keys=True))
            return 0
        if args.action == "events":
            print(json.dumps(_remote_request(base, "GET", "/v1/live/events", query={"namespace": args.namespace, "type": args.event_type, "limit": args.limit}), indent=2, sort_keys=True))
            return 0
        if args.action == "pipeline-jobs":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/gitlab/pipelines/{args.project_id}/{args.pipeline_id}/jobs"), indent=2, sort_keys=True))
            return 0
        if args.action == "trigger-pipeline":
            print(json.dumps(_remote_request(base, "POST", f"/v1/live/gitlab/projects/{args.project_id}/pipeline", payload={"ref": args.ref}), indent=2, sort_keys=True))
            return 0
        if args.action == "job-trace":
            res = _remote_request(base, "GET", f"/v1/live/gitlab/projects/{args.project_id}/jobs/{args.job_id}/trace")
            if args.raw:
                print(res.get("trace", ""))
            else:
                print(json.dumps(res, indent=2, sort_keys=True))
            return 0
        if args.action == "registry-tags":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/gitlab/registry/{args.project_id}/{args.repository_id}/tags"), indent=2, sort_keys=True))
            return 0
        if args.action == "iam-sessions":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/iam/users/{quote(args.user_id, safe='')}/sessions"), indent=2, sort_keys=True))
            return 0
        if args.action == "iam-logout":
            print(json.dumps(_remote_request(base, "POST", f"/v1/live/iam/users/{quote(args.user_id, safe='')}/logout", payload={}), indent=2, sort_keys=True))
            return 0
        if args.action == "pod-metrics":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/pods/{quote(args.namespace, safe='')}/{quote(args.pod, safe='')}/metrics?window={quote(args.window, safe='')}"), indent=2, sort_keys=True))
            return 0
        if args.action == "top":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/metrics/top?limit={args.limit}"), indent=2, sort_keys=True))
            return 0
        if args.action == "traffic":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/routing/traffic?window={quote(args.window, safe='')}"), indent=2, sort_keys=True))
            return 0
        if args.action == "search":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/search?q={quote(args.query, safe='')}&limit={args.limit}"), indent=2, sort_keys=True))
            return 0
        if args.action == "env-power":
            print(json.dumps(_remote_request(base, "POST", "/v1/live/apps/sleep-env", payload={"namespace": args.namespace, "action": args.power_action}), indent=2, sort_keys=True))
            return 0
        if args.action == "rollout":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/workloads/{quote(args.namespace, safe='')}/{quote(args.deployment, safe='')}/rollout"), indent=2, sort_keys=True))
            return 0
        if args.action == "chargeback":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/finops/chargeback?monthlyEur={args.monthly_eur}"), indent=2, sort_keys=True))
            return 0
        if args.action == "check-host":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/routing/check?host={quote(args.host, safe='')}"), indent=2, sort_keys=True))
            return 0
        if args.action == "argocd-sync-outofsync":
            print(json.dumps(_remote_request(base, "POST", "/v1/live/argocd/sync-outofsync", payload={"dryRun": bool(args.dry_run), "includeUnknown": bool(args.include_unknown)}), indent=2, sort_keys=True))
            return 0
        if args.action == "dep-errors":
            q_err = f"?tail={args.tail}&previous={'true' if args.previous else 'false'}"
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/workloads/{quote(args.namespace, safe='')}/{quote(args.deployment, safe='')}/errors{q_err}"), indent=2, sort_keys=True))
            return 0
        if args.action == "audit-pack":
            res_ap = _remote_request(base, "GET", "/v1/live/compliance/audit-pack")
            out_txt = (res_ap.get("markdown") or "") if args.markdown else (json.dumps(res_ap, indent=2, sort_keys=True) + "\n")
            if args.output:
                _safe_write_output(args.output, out_txt)
                print(json.dumps({"written": args.output, "integritySha256": res_ap.get("integritySha256")}, indent=2))
            else:
                sys.stdout.write(out_txt)
            return 0
        if args.action == "postmortem":
            res_pm = _remote_request(base, "GET", f"/v1/live/incidents/postmortem?hours={args.hours}")
            if args.markdown:
                sys.stdout.write(res_pm.get("markdown") or "")
            else:
                print(json.dumps(res_pm, indent=2, sort_keys=True))
            return 0
        if args.action == "dep-history":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/workloads/{quote(args.namespace, safe='')}/{quote(args.deployment, safe='')}/history"), indent=2, sort_keys=True))
            return 0
        if args.action == "dep-rollback":
            print(json.dumps(_remote_request(base, "POST", f"/v1/live/workloads/{quote(args.namespace, safe='')}/{quote(args.deployment, safe='')}/rollback", payload={"revision": args.revision}), indent=2, sort_keys=True))
            return 0
        if args.action == "blast-radius":
            q = f"?namespace={quote(args.namespace, safe='')}" + (f"&service={quote(args.service, safe='')}" if args.service else "")
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/topology/blast-radius{q}"), indent=2, sort_keys=True))
            return 0
        if args.action == "slow-endpoints":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/routing/slow-endpoints?window={quote(args.window, safe='')}"), indent=2, sort_keys=True))
            return 0
        if args.action == "finops-savings":
            print(json.dumps(_remote_request(base, "GET", f"/v1/live/finops/savings-summary?monthlyEur={args.monthly_eur}"), indent=2, sort_keys=True))
            return 0
        if args.action == "diagnostics":
            res = _remote_request(base, "GET", "/v1/live/diagnostics/snapshot")
            payload = json.dumps(res, indent=2, sort_keys=True) + "\n"
            if args.output:
                _safe_write_output(args.output, payload)
                print(json.dumps({"written": args.output, "sha256": res.get("sha256", "")}, indent=2, sort_keys=True))
            else:
                print(payload, end="")
            return 0

    if args.command == "key":
        if args.action == "list":
            res = _remote_request(base, "GET", f"{proj_prefix}/keys")
            print(json.dumps(res["items"], indent=2, sort_keys=True))
            return 0
        if args.action == "revoke":
            print(json.dumps(_remote_request(base, "DELETE", f"{proj_prefix}/keys/{quote(str(args.key_id), safe='')}"), indent=2, sort_keys=True))
            return 0
        scope = parse_tags(args.tag_scope) if args.tag_scope else None
        res = _remote_request(base, "POST", f"{proj_prefix}/keys", payload={
            "name": args.name, "role": args.key_role, "expires_days": args.expires_days, "tag_scope": scope,
        })
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    kind = KIND_MAP[args.command]
    if args.action == "list":
        res = _remote_request(base, "GET", f"{proj_prefix}/resources", query={"kind": kind})
        print(json.dumps(res["items"], indent=2, sort_keys=True))
        return 0
    if args.action == "delete":
        res = _remote_request(base, "DELETE", f"{proj_prefix}/resources/{args.resource_id}")
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.action in ("stop", "start"):
        res = _remote_request(base, "POST", f"{proj_prefix}/resources/{args.resource_id}/{args.action}")
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.action == "resize":
        res = _remote_request(
            base, "POST", f"{proj_prefix}/resources/{args.resource_id}/resize", payload={"size": args.size}
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.action == "rebuild":
        payload = {"image": args.image}
        if args.ssh_key:
            payload["ssh_public_key"] = args.ssh_key
        res = _remote_request(base, "POST", f"{proj_prefix}/resources/{args.resource_id}/rebuild", payload=payload)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.action == "reboot":
        res = _remote_request(base, "POST", f"{proj_prefix}/resources/{args.resource_id}/reboot", payload={"force": args.force})
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.action in ("attach-volume", "detach-volume"):
        res = _remote_request(
            base, "POST", f"{proj_prefix}/resources/{args.resource_id}/{args.action}",
            payload={"volume_id": args.volume_id},
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.action == "replicas":
        payload = {"standalone": args.standalone}
        if args.count is not None:
            payload["count"] = args.count
        if args.name:
            payload["name"] = args.name
        res = _remote_request(base, "POST", f"{proj_prefix}/resources/{args.resource_id}/replicas", payload=payload)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.action == "upgrade":
        if kind == "kubernetes":
            res = _remote_request(
                base, "POST", f"{proj_prefix}/resources/{args.resource_id}/k8s-upgrade",
                payload={"target_version": args.target_version},
            )
        else:
            res = _remote_request(
                base, "POST", f"{proj_prefix}/resources/{args.resource_id}/upgrade",
                payload={"target_version": args.target_version, "dry_run": args.dry_run},
            )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.action == "fork":
        payload = {"name": args.name}
        if args.snapshot:
            payload["snapshot_name"] = args.snapshot
        if args.target_time:
            payload["target_time"] = args.target_time
        res = _remote_request(base, "POST", f"{proj_prefix}/resources/{args.resource_id}/fork", payload=payload)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.action == "metrics":
        res = _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}/metrics")
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.action == "imds":
        q = {"path": args.path} if args.path else None
        res = _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}/imds", query=q)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.action == "ssh":
        res = _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}")
        ep = res.get("endpoints") or {}
        host = ep.get("publicIpv6") or ep.get("privateIpv4") or ep.get("ip") or f"{res['name']}.tenant-{args.org}-{args.project}.svc"
        print(json.dumps({"resource_id": res["id"], "host": host, "command": f"ssh {args.user}@{host}"}, indent=2, sort_keys=True))
        return 0
    if args.action == "psql":
        res = _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}/metrics")
        ep = res.get("endpoints") or {}
        host = ep.get("poolerHost") or ep.get("rwHost") or f"{args.resource_id}-rw.tenant-{args.org}-{args.project}.svc"
        print(json.dumps({"resource_id": args.resource_id, "host": host, "command": f"psql 'postgresql://{args.user}@{host}:5432/app?sslmode=require'"}, indent=2, sort_keys=True))
        return 0
    if args.action == "kubeconfig":
        res = _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}/kubeconfig")
        kc_yaml = res.get("kubeconfig_yaml") or res.get("yaml") or ""
        if args.output:
            Path(args.output).write_text(kc_yaml, encoding="utf-8")
            os.chmod(args.output, 0o600)
            print(json.dumps({"written": args.output, "bytes": len(kc_yaml)}, indent=2))
        else:
            sys.stdout.write(kc_yaml)
        return 0
    if args.action == "addons":
        res = _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}/addons")
        if getattr(args, "as_json", False):
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            sys.stdout.write(res.get("yaml") or "")
        return 0
    if args.action == "node-pools":
        if args.add_name:
            res = _remote_request(base, "POST", f"{proj_prefix}/resources/{args.resource_id}/node-pools", payload={
                "name": args.add_name, "vm_size": args.vm_size, "replicas": args.replicas, "gpus": args.gpus,
            })
        elif args.delete_name:
            res = _remote_request(base, "DELETE", f"{proj_prefix}/resources/{args.resource_id}/node-pools/{quote(args.delete_name, safe='')}")
        else:
            res = _remote_request(base, "GET", f"{proj_prefix}/resources/{args.resource_id}/node-pools")
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.action == "presign":
        res = _remote_request(base, "POST", f"{proj_prefix}/buckets/presign", payload={
            "bucket_name": args.bucket_name, "object_key": args.object_key, "method": args.method, "expires_seconds": args.expires,
        })
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.action == "console":
        res = _remote_request(
            base,
            "POST",
            f"{proj_prefix}/resources/{args.resource_id}/console-session",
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
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    res = _remote_request(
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
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "login":
        cfg = {
            "api_url": _validate_base_url(args.endpoint),
            "token": args.token.strip(),
            "org": args.org,
            "project": args.project,
        }
        out = _safe_write_output(SWIRL_CONFIG_PATH, json.dumps(cfg, indent=2) + "\n")
        print(json.dumps({"saved": str(out), "api_url": cfg["api_url"], "org": cfg["org"], "project": cfg["project"]}, indent=2))
        return 0

    if not args.db and not args.api_url:
        saved = _load_saved_config()
        if saved.get("api_url"):
            args.api_url = saved["api_url"]

    if args.api_url:
        try:
            return _run_remote(args)
        except (RemoteApiError, cp.ControlPlaneError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    if args.command in ("ai-chat", "sync", "rag", "pkg"):
        print(f"ERROR: '{args.command}' commands require --api-url URL (or SWIRL_CLOUD_API_URL) targeting a live Swirl Cloud API", file=sys.stderr)
        return 1
    if args.command == "sizes":
        print(json.dumps(cloud_sizes.list_sizes(args.category), indent=2, sort_keys=True))
        return 0
    if args.command == "price-promise":
        print(json.dumps(cloud_billing.load_and_validate_price_history(), indent=2, sort_keys=True))
        return 0
    if args.command == "image-manifests":
        res = cloud_images.render_golden_image_manifests(
            arch=args.arch,
            namespace=args.namespace,
            storage_class=args.storage_class,
            registry_prefix=args.registry_prefix,
        )
        print(res["yaml"] if args.yaml else json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.command == "driver-capabilities":
        drv = cozystack_driver.KubectlCozystackDriver() if args.driver == "kubectl" else cozystack_driver.InMemoryCozystackDriver()
        print(json.dumps({"driver": args.driver, "available": True, "kinds": drv.capabilities()}, indent=2, sort_keys=True))
        return 0

    if args.command == "live":
        print("ERROR: 'live' commands require --api-url URL (or SWIRL_CLOUD_API_URL) targeting a live Swirl Cloud API", file=sys.stderr)
        return 1

    if not args.db:
        print("ERROR: specify either --db PATH or --api-url URL (or SWIRL_CLOUD_API_URL)", file=sys.stderr)
        return 1

    driver = cozystack_driver.KubectlCozystackDriver() if args.driver == "kubectl" else cozystack_driver.InMemoryCozystackDriver()
    plane = cp.CloudControlPlane(args.db, driver=driver)
    try:
        if args.command == "rate-card":
            if args.action == "show":
                print(json.dumps(cloud_rate_card.snapshot(plane.conn, plane.catalog_path), indent=2, sort_keys=True))
                return 0
            if args.role not in ("owner", "admin"):
                raise cp.AuthorizationError(f"Role {args.role!r} cannot change the rate card; owner or admin required")
            if args.action == "reset":
                before, after = cloud_rate_card.reset(plane.conn, plane.catalog_path, actor=args.actor)
                plane._record_audit(args.actor, args.role, "pricing.rate_card.reset", args.org, "pricing", "rate-card",
                                    cloud_rate_card.audit_summary(before), cloud_rate_card.audit_summary(after), "allowed", "rate card reset", None)
                plane.conn.commit()
                print(json.dumps(after, indent=2, sort_keys=True))
                return 0
            before, after = cloud_rate_card.apply_changes(plane.conn, plane.catalog_path, _build_rate_card_payload(args), actor=args.actor)
            plane._record_audit(args.actor, args.role, "pricing.rate_card.update", args.org, "pricing", "rate-card",
                                cloud_rate_card.audit_summary(before), cloud_rate_card.audit_summary(after), "allowed", "rate card updated", None)
            plane.conn.commit()
            print(json.dumps(after, indent=2, sort_keys=True))
            return 0
        if args.command == "org":
            if args.action == "quotas":
                print(json.dumps(plane.get_org_quota_rollup(args.org), indent=2, sort_keys=True))
                return 0
            if args.action == "policy-show":
                print(json.dumps(plane.get_org_order_policy(args.org), indent=2, sort_keys=True))
                return 0
            if args.action == "policy-set":
                print(json.dumps(plane.set_org_order_policy(
                    args.org,
                    monthly_ceiling_eur=args.monthly_ceiling_eur,
                    dual_approval_threshold_eur=args.dual_approval_threshold_eur,
                    actor=args.actor, role=args.role,
                ), indent=2, sort_keys=True))
                return 0
            if args.action == "suspend":
                print(json.dumps(plane.suspend_organization(args.org, reason=args.reason, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
            if args.action == "unsuspend":
                print(json.dumps(plane.unsuspend_organization(args.org, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
        if args.command == "approval":
            if args.action == "list":
                print(json.dumps(plane.list_order_approvals(args.org, args.project, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
            if args.action == "request":
                rec = plane.request_order_approval(
                    org_id=args.org, project_id=args.project, kind=args.kind, name=args.name,
                    size=args.size, region=args.region, spec=json.loads(args.spec_json),
                    tags=parse_tags(args.tag), actor=args.actor, role=args.role,
                )
                print(json.dumps({"approval": rec}, indent=2, sort_keys=True))
                return 0
            if args.action == "approve":
                print(json.dumps(plane.approve_order(
                    args.approval_id, org_id=args.org, project_id=args.project, actor=args.actor, role=args.role,
                ), indent=2, sort_keys=True))
                return 0
        if args.command == "freeze":
            if args.action == "show":
                print(json.dumps(plane.get_release_freeze(args.org, args.project, env=args.env), indent=2, sort_keys=True))
                return 0
            frozen = args.action == "set"
            reason = args.reason if frozen else "cleared"
            print(json.dumps(plane.set_release_freeze(
                args.org, args.project, env=args.env, frozen=frozen, reason=reason, actor=args.actor, role=args.role,
            ), indent=2, sort_keys=True))
            return 0
        if args.command == "peering":
            if args.action == "request":
                peer = plane.request_peering(
                    args.source_network_id, args.target_network_id,
                    endpoint_resource_id=args.endpoint_resource_id, endpoint_port=args.endpoint_port,
                    actor=args.actor, role=args.role,
                )
                print(json.dumps({"peering": peer}, indent=2, sort_keys=True))
                return 0
            if args.action == "approve":
                print(json.dumps(plane.approve_peering(
                    args.peering_id, actor=args.actor, role=args.role,
                    approver_org_id=args.org, approver_project_id=args.project,
                ), indent=2, sort_keys=True))
                return 0
        if args.command == "quota":
            if args.action == "show":
                print(json.dumps(plane.get_quota(args.org, args.project), indent=2, sort_keys=True))
                return 0
            updates = {k: v for k, v in {
                "vcpu": args.vcpu, "memory_mib": args.memory_mib, "volume_gib": args.volume_gib,
                "bucket_gib": args.bucket_gib, "resources": args.resources,
                "public_ips": args.public_ips, "loadbalancers": args.loadbalancers, "gpus": args.gpus,
                "monthly_ceiling_eur": args.monthly_ceiling_eur,
            }.items() if v is not None}
            print(json.dumps(plane.set_quota(args.org, args.project, updates, actor=args.actor, role=args.role),
                             indent=2, sort_keys=True))
            return 0
        if args.command == "render":
            manifests = plane.render_resource_manifests(args.resource_id)
            print("---\n".join(yaml.safe_dump(doc, sort_keys=False) for doc in manifests))
            return 0
        if args.command == "reconcile":
            done = plane.reconcile_all(worker_id=args.worker_id)
            print(json.dumps({"reconciled": [{"job_id": j, "resource_id": r, "state": s} for j, r, s in done]},
                             indent=2, sort_keys=True))
            return 0
        if args.command == "meter":
            print(json.dumps(plane.metering_report(args.org, args.project, actor=args.actor, role=args.role),
                             indent=2, sort_keys=True))
            return 0
        if args.command == "invoice":
            now_utc = cp.utcnow()
            inv = cloud_billing.generate_monthly_invoice(
                plane, args.org, args.year or now_utc.year, args.month or now_utc.month,
                customer_country=args.country, eu_vat_valid=args.eu_vat_valid,
            )
            print(json.dumps(inv, indent=2, sort_keys=True))
            return 0
        if args.command == "events":
            print(json.dumps(plane.list_audit_events(
                args.org, args.project, actor=args.actor, role=args.role, role_filter=args.role_filter
            ), indent=2, sort_keys=True))
            return 0
        if args.command == "drift":
            print(json.dumps(plane.reconcile_drift(actor=args.actor, role=args.role), indent=2, sort_keys=True))
            return 0
        if args.command == "export-tofu":
            resources = plane.list_resources(args.org, args.project, actor=args.actor, role=args.role)
            print(cloud_tofu.render_opentofu(args.org, args.project, resources, endpoint=args.endpoint))
            return 0
        if args.command == "snapshot":
            if args.action == "list":
                print(json.dumps(plane.list_snapshots(args.org, args.project, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
            if args.action == "create":
                print(json.dumps(plane.create_snapshot(
                    args.resource_id, name=args.name, retention_days=args.retention_days,
                    actor=args.actor, role=args.role,
                ), indent=2, sort_keys=True))
                return 0
            if args.action == "restore":
                res, job = plane.restore_snapshot(
                    args.snapshot_id, new_name=args.name, actor=args.actor, role=args.role,
                )
                print(json.dumps({"resource": res, "operation": job}, indent=2, sort_keys=True))
                return 0
        if args.command == "host":
            if args.action == "list":
                print(json.dumps(plane.list_hosts(region=args.region, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
            if args.action == "enroll":
                print(json.dumps(plane.enroll_host(
                    name=args.name, region=args.region, zone=args.zone, arch=args.arch,
                    total_vcpu=args.vcpu, total_memory_mib=args.memory_mib,
                    total_disk_gib=args.disk_gib, total_gpus=args.gpus,
                    actor=args.actor, role=args.role,
                ), indent=2, sort_keys=True))
                return 0
            if args.action == "drain":
                print(json.dumps(plane.drain_host(args.host_id, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
            if args.action == "retire":
                print(json.dumps(plane.retire_host(args.host_id, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
        if args.command == "key":
            if args.action == "list":
                print(json.dumps(plane.list_api_keys(args.org, args.project, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
            if args.action == "revoke":
                print(json.dumps(plane.revoke_api_key(args.key_id, org_id=args.org, project_id=args.project,
                                                      actor=args.actor, role=args.role), indent=2, sort_keys=True))
                return 0
            scope = parse_tags(args.tag_scope) if args.tag_scope else None
            print(json.dumps(plane.create_api_key(
                org_id=args.org, project_id=args.project, name=args.name, role=args.key_role,
                tag_scope=scope, expires_days=args.expires_days, actor=args.actor, actor_role=args.role,
            ), indent=2, sort_keys=True))
            return 0

        kind = KIND_MAP[args.command]
        if args.action == "list":
            print(json.dumps(plane.list_resources(args.org, args.project, kind=kind,
                                                  actor=args.actor, role=args.role), indent=2, sort_keys=True))
            return 0
        if args.action == "delete":
            after, job = plane.delete_resource(args.resource_id, actor=args.actor, role=args.role)
            print(json.dumps({"resource": after, "operation": job}, indent=2, sort_keys=True))
            return 0
        if args.action in ("stop", "start"):
            target = "stopped" if args.action == "stop" else "running"
            after, job = plane.set_resource_state(args.resource_id, target, actor=args.actor, role=args.role)
            print(json.dumps({"resource": after, "operation": job}, indent=2, sort_keys=True))
            return 0
        if args.action == "resize":
            after, job = plane.resize_resource(args.resource_id, args.size, actor=args.actor, role=args.role)
            print(json.dumps({"resource": after, "operation": job}, indent=2, sort_keys=True))
            return 0
        if args.action == "rebuild":
            after, job = plane.rebuild_vm(
                args.resource_id, args.image, ssh_public_key=args.ssh_key, actor=args.actor, role=args.role
            )
            print(json.dumps({"resource": after, "operation": job}, indent=2, sort_keys=True))
            return 0
        if args.action == "console":
            if getattr(args, "connect", False):
                raise ValueError("--connect requires --api-url targeting a live Swirl Cloud API")
            import cloud_console_session

            issued = cloud_console_session.open_console_session(
                plane,
                args.resource_id,
                protocol=args.protocol,
                ttl_seconds=args.ttl,
                actor=args.actor,
                role=args.role,
            )
            print(json.dumps(issued, indent=2, sort_keys=True))
            return 0
        created, job = plane.create_resource(
            org_id=args.org, project_id=args.project, kind=kind, name=args.name,
            size=args.size, region=args.region, spec=_build_resource_spec(args, kind),
            tags=parse_tags(args.tag), idempotency_key=args.idempotency_key,
            actor=args.actor, role=args.role,
        )
        print(json.dumps({"resource": created, "operation": job}, indent=2, sort_keys=True))
        return 0
    except (cp.ControlPlaneError, cloud_placement.CapacityError, cloud_sizes.SizeCatalogueError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        plane.close()


if __name__ == "__main__":
    sys.exit(main())
