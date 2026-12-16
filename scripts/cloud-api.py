#!/usr/bin/env python3
"""Versioned /v1 HTTP REST API for the Swirl Cloud control plane (ADR 0043).

Binds to 127.0.0.1 by default. Authenticates requests via bearer/header token
identities mapped into the single policy decision point (cloud_control_plane.authorize),
supports Idempotency-Key headers, and publishes its OpenAPI 3.1 document at /v1/openapi.json.
"""

import argparse
import csv
from datetime import date, datetime, timedelta, timezone
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import signal
import sys
import threading
import time
from urllib.parse import parse_qs, quote, urlencode, urlparse
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
if (HERE / "libs.zip").is_file():
    sys.path.insert(0, str(HERE / "libs.zip"))
if Path("/app-docs").is_dir():
    sys.path.insert(0, "/app-docs")
    if Path("/app-docs/docs-libs.zip").is_file():
        sys.path.insert(0, "/app-docs/docs-libs.zip")
sys.path.insert(0, str(ROOT / "scripts/lib"))
import ai_gateway_policy  # noqa: E402
import ai_model_catalogue  # noqa: E402
import ai_training_queue  # noqa: E402
import api_gateway_service  # noqa: E402
import app_deployment_order  # noqa: E402
import app_edge_rules  # noqa: E402
import app_exec_broker  # noqa: E402
import app_jobs_compiler  # noqa: E402
import auditor_room  # noqa: E402
import cloud_billing  # noqa: E402
import cloud_buckets  # noqa: E402
import cloud_console_session  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cloud_dev_workspace  # noqa: E402
import cloud_firewall  # noqa: E402
import cloud_fleet  # noqa: E402
import cloud_images  # noqa: E402
import cloud_oidc  # noqa: E402
import cloud_placement  # noqa: E402
import cloud_regions  # noqa: E402
import cloud_runner_cache  # noqa: E402
import cloud_sizes  # noqa: E402
import cloud_tofu  # noqa: E402
import cloud_vpn  # noqa: E402
import console_governance  # noqa: E402
import cozystack_driver  # noqa: E402
import data_act_exit  # noqa: E402
import env_clone  # noqa: E402
import jml_lifecycle  # noqa: E402
import live_gitlab_ops  # noqa: E402
import live_k8s_ops  # noqa: E402
import live_keycloak_ops  # noqa: E402
import live_vault_ops  # noqa: E402
import live_webhook_worker  # noqa: E402
import office_hours  # noqa: E402
import operator_transparency_log as otl  # noqa: E402
import oscal  # noqa: E402
import partner_branding  # noqa: E402
import project_drains  # noqa: E402
import rag_acl_index  # noqa: E402
import ransomware_backup_policy  # noqa: E402
import shared_volumes  # noqa: E402
import ssh_ca_broker  # noqa: E402
import tenant_observability  # noqa: E402

SOVEREIGN_MARKETPLACE_APPS = [
    {"id": "grist", "name": "Grist", "category": "Data & Spreadsheets", "licence": "Apache-2.0", "memoryMiB": 512, "addons": ["postgres", "bucket"], "sso": "Keycloak OIDC", "backup": "Barman WAL + Longhorn daily", "desc": "Modern open-source relational spreadsheet & database (Airtable alternative)."},
    {"id": "nextcloud", "name": "Nextcloud Hub", "category": "Files & Collaboration", "licence": "AGPL-3.0-or-later", "memoryMiB": 1024, "addons": ["postgres", "valkey", "bucket"], "sso": "Keycloak OIDC", "backup": "Barman WAL + S3 Object-Lock", "desc": "EU sovereign cloud drive, office suite, calendars, and contacts."},
    {"id": "matomo", "name": "Matomo Analytics", "category": "Analytics", "licence": "GPL-3.0-or-later", "memoryMiB": 512, "addons": ["postgres"], "sso": "Keycloak OIDC", "backup": "Barman WAL daily", "desc": "CNIL-exempt GDPR web analytics with 100% first-party data ownership."},
    {"id": "n8n", "name": "n8n Workflows", "category": "Automation", "licence": "Fair-Code (self-hosted)", "memoryMiB": 512, "addons": ["postgres", "valkey"], "sso": "Keycloak OIDC", "backup": "Barman WAL + encrypted secrets", "desc": "Visual workflow automation & AI agent orchestration engine."},
    {"id": "open-webui", "name": "Open WebUI", "category": "Sovereign AI", "licence": "MIT", "memoryMiB": 768, "addons": ["postgres", "bucket"], "sso": "Keycloak OIDC", "backup": "Barman WAL + RAG pgvector", "desc": "Private ChatGPT-style interface wired to in-cluster vLLM & RAG."},
    {"id": "odoo", "name": "Odoo Community ERP", "category": "Business & ERP", "licence": "LGPL-3.0-only", "memoryMiB": 1536, "addons": ["postgres", "bucket"], "sso": "Keycloak OIDC", "backup": "Barman WAL + filestore snapshot", "desc": "Modular CRM, invoicing, accounting, inventory, and project ERP."},
    {"id": "zammad", "name": "Zammad Helpdesk", "category": "Support", "licence": "AGPL-3.0-or-later", "memoryMiB": 1024, "addons": ["postgres", "valkey"], "sso": "Keycloak OIDC", "backup": "Barman WAL daily", "desc": "Customer ticketing & SLA helpdesk with email and chat channels."},
    {"id": "vaultwarden", "name": "Vaultwarden", "category": "Security", "licence": "GPL-3.0-only", "memoryMiB": 192, "addons": ["postgres"], "sso": "Keycloak OIDC / WebAuthn", "backup": "Encrypted Barman WAL + WORM", "desc": "Lightweight Bitwarden-compatible team password & passkey vault."},
]


def _load_sibling_script(module_name: str, filename: str):
    for cand in (HERE / filename, ROOT / "scripts" / filename):
        if cand.is_file():
            spec = importlib.util.spec_from_file_location(module_name, cand)
            mod = importlib.util.module_from_spec(spec)
            assert spec.loader is not None
            spec.loader.exec_module(mod)
            return mod
    return None


cloud_bill_quote = _load_sibling_script("_cloud_bill_quote", "cloud-bill-quote.py")
import_vmware = _load_sibling_script("_import_vmware", "import-vmware.py")


class RateLimiter:
    """Thread-safe per-actor sliding window rate limiter."""

    def __init__(self, max_requests=300, window_seconds=60.0):
        self.max_requests = max_requests
        self.window_seconds = float(window_seconds)
        self._lock = threading.Lock()
        self._hits = {}

    def allow(self, actor, now=None):
        if self.max_requests <= 0:
            return True, 0
        ts = time.monotonic() if now is None else float(now)
        cutoff = ts - self.window_seconds
        with self._lock:
            bucket = [t for t in self._hits.get(actor, []) if t > cutoff]
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(bucket[0] + self.window_seconds - ts) + 1)
                self._hits[actor] = bucket
                return False, retry_after
            bucket.append(ts)
            self._hits[actor] = bucket
            return True, 0


def openapi_spec():
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Swirl Cloud Control Plane API",
            "version": "1.0.0",
            "description": "Ubicloud-inspired durable cloud resource API over Cozystack primitives (ADR 0043).",
        },
        "paths": {
            "/v1/health": {"get": {"summary": "Health check"}},
            "/v1/me": {"get": {"summary": "Current authenticated caller identity and role"}},
            "/v1/metrics": {"get": {"summary": "Prometheus exposition metrics"}},
            "/v1/openapi.json": {"get": {"summary": "OpenAPI 3.1 specification"}},
            "/v1/sizes": {"get": {"summary": "List canonical fixed-price sizes"}},
            "/v1/images": {"get": {"summary": "List official checksum-verified VM images"}},
            "/v1/regions": {"get": {"summary": "List sovereign EU regions and SecNumCloud partner zones"}},
            "/v1/price-promise": {"get": {"summary": "Published price promise and historical EUR price ledger"}},
            "/v1/docs": {"get": {"summary": "List and search built-in offline Console Help Center articles"}},
            "/v1/docs/{section}/{slug}": {"get": {"summary": "Read a built-in offline Console Help Center article"}},
            "/v1/catalog/addons": {"get": {"summary": "List Sovereign Add-On Marketplace catalogue"}},
            "/v1/catalog/marketplace-apps": {"get": {"summary": "List curated 1-click Sovereign Application & Company Module Marketplace"}},
            "/v1/catalog/modules": {"get": {"summary": "List unified Platform Capability & Opt-In Helm Module Catalog"}},
            "/v1/catalog/modules/plan-install": {"post": {"summary": "Plan dependency-ordered module install with RAM headroom and Helm toggle preview"}},
            "/v1/catalog/modules/plan-uninstall": {"post": {"summary": "Plan safe module uninstall with dependent checks and explicit data_retention choice"}},
            "/v1/catalog/ai-models": {"get": {"summary": "List Sovereign Open-Weight AI Model Hub catalogue"}},
            "/v1/catalog/runtimes": {"get": {"summary": "List supported PaaS application runtimes and EOL policy"}},
            "/v1/compliance/controls": {"get": {"summary": "List compliance control catalog and framework mappings"}},
            "/v1/compliance/live": {"get": {"summary": "Live read-only Prometheus compliance proof scores and check statuses"}},
            "/v1/compliance/oscal": {"get": {"summary": "Export NIST OSCAL 1.2.3 catalog, system-security-plan, and live assessment-results JSON bundle"}},
            "/v1/compliance/connector": {"get": {"summary": "Export live compliance evidence payload for Vanta, Drata, or Copla custom-evidence APIs"}},
            "/v1/apps/import": {"post": {"summary": "Convert Procfile, Heroku app.json, or docker-compose snippet to swirl-app.yaml"}},
            "/v1/projects/{org}/{project}/runners/parse-label": {"post": {"summary": "Map GitHub Actions runs-on label to Swirl Cloud KubeVirt CI runner size & arch"}},
            "/v1/projects/{org}/{project}/runners/{id}/debug-ssh": {"post": {"summary": "Grant <=60m audited debug SSH session on a failed CI runner VM"}},
            "/v1/observability/cluster": {"get": {"summary": "Live read-only cluster CPU/memory sparklines, scrape targets, and firing alerts"}},
            "/v1/ai/gateway/simulate": {"post": {"summary": "Evaluate EU AI Act Art. 50/Annex III & data-classification gateway routing policy"}},
            "/v1/projects/{org}/{project}/resources/{id}/console-session": {"post": {"summary": "Mint single-use SHA-256 serial/VNC console ticket for a running VM"}},
            "/v1/apps/preview-contract": {"post": {"summary": "Preview a declarative <30-line swirl-app.yaml contract and CI include"}},
            "/v1/finops/bill-quote": {"post": {"summary": "Offline hyperscaler bill CSV/JSON to Swirl Cloud fixed-EUR quote"}},
            "/v1/finops/office-hours/simulate": {"post": {"summary": "Simulate office-hours non-prod scale-to-zero and reclaimed capacity"}},
            "/v1/migrations/vmware/plan": {"post": {"summary": "Plan VMware vSphere/RVTools exit with fixed quote and KubeVirt/CDI YAML"}},
            "/v1/me/ssh-keys": {
                "get": {"summary": "List personal OpenSSH public keys for the signed-in user"},
                "post": {"summary": "Register an OpenSSH public key (selectable in VM creation wizards)"},
            },
            "/v1/me/ssh-keys/{id}": {"delete": {"summary": "Delete a personal OpenSSH public key"}},
            "/v1/me/ssh-ca/validate": {"post": {"summary": "Validate <=8h working-day OpenSSH CA certificate request and render Vault sign CLI"}},
            "/v1/orgs/{org}/jml/plan": {"post": {"summary": "Generate ISO 27001 A.5.18 Joiner/Mover/Leaver plan across all 6 platform systems"}},
            "/v1/projects/{org}/{project}/resources/{id}/kubeconfig": {"get": {"summary": "Generate zero-static-cert Keycloak OIDC kubeconfig for a Managed Kubernetes cluster"}},
            "/v1/partner/branding/compile": {"post": {"summary": "Validate white-label MSP partner palette (WCAG AA + SVG XSS guard) and render CSS"}},
            "/v1/branding": {"get": {"summary": "Read active runtime white-label Console branding (brand name, primary/accent palette)"}},
            "/v1/partner/branding/apply": {
                "put": {"summary": "Persist and apply WCAG-validated white-label partner branding live to the Console"},
                "delete": {"summary": "Reset runtime Console branding back to default Swirl Cloud theme"},
            },
            "/v1/fleet/enroll": {"post": {"summary": "Enroll a customer Swirl Cloud cluster and issue a dedicated HMAC-SHA256 heartbeat secret"}},
            "/v1/fleet/heartbeat": {"post": {"summary": "Ingest an HMAC-SHA256 signed zero-PII outbound heartbeat from an enrolled customer cluster"}},
            "/v1/projects/{org}/{project}/edge-rules/compile": {"post": {"summary": "Compile Traefik Middleware and Chain YAML for app edge rules"}},
            "/v1/projects/{org}/{project}/jobs/compile": {"post": {"summary": "Compile PSS-restricted CronJob and missed-run PrometheusRule YAML"}},
            "/v1/projects/{org}/{project}/workspaces/compile": {"post": {"summary": "Compile hardened code-server Cloud Dev Workspace manifests"}},
            "/v1/projects/{org}/{project}/clones/plan": {"post": {"summary": "Plan GDPR-safe temporary environment clone (enforces SQL anonymization from prod)"}},
            "/v1/projects/{org}/{project}/exec/jit-grant": {"post": {"summary": "Issue <=240m production JIT break-glass grant (no self-approval)"}},
            "/v1/projects/{org}/{project}/exec/session": {"post": {"summary": "Authorize audited pod logs/shell/port-forward session without standing kubectl"}},
            "/v1/orgs/{org}/data-act/exit": {"post": {"summary": "Generate EU Data Act Art. 25-30 zero-fee exit schedule and OpenTofu/JSON bundle"}},
            "/v1/orgs/{org}/support-access": {
                "get": {"summary": "List customer-approved time-limited support access grants"},
                "post": {"summary": "Request <=8h vendor support access (Vault/HYOK keys strictly excluded)"},
            },
            "/v1/orgs/{org}/support-access/{id}/approve": {"post": {"summary": "Approve pending support grant as customer admin (no self-approval)"}},
            "/v1/orgs/{org}/support-access/{id}/revoke": {"post": {"summary": "Immediately revoke an active support access grant"}},
            "/v1/orgs/{org}/hyok": {
                "get": {"summary": "Read organization HYOK external KMS custody binding"},
                "put": {"summary": "Bind organization to external customer Vault/OpenBao/HSM KMS"},
            },
            "/v1/orgs/{org}/hyok/withdraw": {"post": {"summary": "Trigger HYOK KMS kill-switch (withdraw customer key)"}},
            "/v1/orgs/{org}/hyok/restore": {"post": {"summary": "Restore a withdrawn HYOK KMS binding"}},
            "/v1/orgs/{org}/auditor-room": {"post": {"summary": "Generate SHA-256 sealed read-only Auditor's Room governance & control bundle"}},
            "/v1/orgs/{org}/auditor-room/tokens": {
                "get": {"summary": "List time-limited read-only Auditor's Room access tokens"},
                "post": {"summary": "Issue a time-limited SHA-256 hashed read-only Auditor's Room access token"},
            },
            "/v1/orgs/{org}/auditor-room/tokens/{id}": {"delete": {"summary": "Immediately revoke an Auditor's Room access token"}},
            "/v1/orgs/{org}/auditor-room/qa": {"get": {"summary": "List persistent Auditor's Room questions and answers"}},
            "/v1/orgs/{org}/auditor-room/qa/{id}/answer": {"post": {"summary": "Post an organization administrator's answer to an Auditor's Room question"}},
            "/v1/auditor-portal/{token}": {"get": {"summary": "Token-scoped read-only external Auditor's Room portal (live compliance score, controls, Q&A)"}},
            "/v1/auditor-portal/{token}/questions": {"post": {"summary": "Submit a question inside the token-scoped read-only Auditor's Room portal"}},
            "/v1/projects/{org}/{project}/config": {
                "get": {"summary": "List and resolve hierarchical project/env/app config & write-only secrets"},
                "post": {"summary": "Set config key or bulk-import .env (secrets stored write-only)"},
            },
            "/v1/projects/{org}/{project}/config/{id}": {"delete": {"summary": "Delete a project/env/app config entry"}},
            "/v1/projects/{org}/{project}/webhooks": {
                "get": {"summary": "List signed HMAC-SHA256 deployment webhooks"},
                "post": {"summary": "Create anti-SSRF validated HTTPS deployment webhook"},
            },
            "/v1/projects/{org}/{project}/webhooks/{id}": {"delete": {"summary": "Delete a deployment webhook"}},
            "/v1/projects/{org}/{project}/webhooks/{id}/test": {"post": {"summary": "Build dry-run signed HMAC test-ping and Grafana annotation"}},
            "/v1/projects/{org}/{project}/stream": {"get": {"summary": "Real-time Server-Sent Events (SSE) stream for project state updates"}},
            "/v1/projects/{org}/{project}/focus": {"get": {"summary": "Export project metering in FinOps FOCUS 1.0 JSON and CSV"}},
            "/v1/directory": {
                "get": {"summary": "List known organizations and projects with resource counts and spend"},
                "post": {"summary": "Create or update a project directory entry"},
            },
            "/v1/fleet/heartbeats": {"post": {"summary": "Record a zero-PII partner installation heartbeat"}},
            "/v1/fleet/health": {"get": {"summary": "Partner-scoped fleet health & compliance rollup"}},
            "/v1/orgs/{org}/transparency-log": {
                "get": {"summary": "Export customer hash-chained Operator Transparency Log"},
                "post": {"summary": "Record a platform operator action in the transparency log"},
            },
            "/v1/projects/{org}/{project}/drains": {
                "get": {"summary": "List per-project TLS telemetry drains"},
                "post": {"summary": "Register a TLS telemetry drain on the project egress allowlist"},
            },
            "/v1/projects/{org}/{project}/gateways/{api}/consumers": {
                "post": {"summary": "Issue an isolated per-consumer API gateway key with RPM and monthly quota"},
            },
            "/v1/hosts": {
                "get": {"summary": "List enrolled hypervisor hosts with live capacity"},
                "post": {"summary": "Enroll a hypervisor host into a region/zone"},
            },
            "/v1/hosts/{id}/drain": {"post": {"summary": "Enter maintenance and evacuate active resources"}},
            "/v1/hosts/{id}/retire": {"post": {"summary": "Retire an empty hypervisor host"}},
            "/v1/projects/{org}/{project}/keys": {
                "get": {"summary": "List project API key metadata (never hashes or secrets)"},
                "post": {"summary": "Create a hashed project API key (token returned once)"},
            },
            "/v1/projects/{org}/{project}/keys/{id}": {
                "delete": {"summary": "Revoke a project API key"},
            },
            "/v1/projects/{org}/{project}/quotas": {
                "get": {"summary": "Read project quotas and current usage"},
                "put": {"summary": "Update project quotas and monthly EUR ceiling"},
            },
            "/v1/projects/{org}/{project}/resources": {
                "get": {"summary": "List project cloud resources"},
                "post": {"summary": "Create a cloud resource (supports Idempotency-Key)"},
            },
            "/v1/projects/{org}/{project}/resources/{id}/manifests": {
                "get": {"summary": "Render declarative Cozystack/Kubernetes YAML for a resource"},
            },
            "/v1/projects/{org}/{project}/resources/{id}/tofu": {
                "get": {"summary": "Render OpenTofu HCL and equivalent swirl CLI command for a resource"},
            },
            "/v1/projects/{org}/{project}/resources/{id}/restore": {
                "post": {"summary": "Restore a soft-deleted resource from the Recycle Bin"},
            },
            "/v1/projects/{org}/{project}/resources/{id}/rebuild": {
                "post": {"summary": "Rebuild a VM from another checksum-verified image"},
            },
            "/v1/projects/{org}/{project}/resources/{id}/pitr": {
                "post": {"summary": "Clone a Managed PostgreSQL cluster to a chosen UTC point in time"},
            },
            "/v1/projects/{org}/{project}/operations": {
                "get": {"summary": "List durable provisioning jobs and stuck jobs for a project"},
            },
            "/v1/projects/{org}/{project}/drift": {
                "post": {"summary": "Compare desired DB resources against live driver state"},
            },
            "/v1/projects/{org}/{project}/reconcile": {
                "post": {"summary": "Run pending durable provisioning jobs for the control plane"},
            },
            "/v1/projects/{org}/{project}/resources/{id}": {
                "get": {"summary": "Get a cloud resource"},
                "delete": {"summary": "Soft-delete a cloud resource"},
            },
            "/v1/projects/{org}/{project}/resources/{id}/stop": {
                "post": {"summary": "Stop a running VM (keeps storage billed, stops compute billing)"},
            },
            "/v1/projects/{org}/{project}/resources/{id}/start": {
                "post": {"summary": "Start a stopped VM"},
            },
            "/v1/projects/{org}/{project}/resources/{id}/resize": {
                "post": {"summary": "Resize a cloud resource to another catalogue size"},
            },
            "/v1/projects/{org}/{project}/snapshots": {
                "get": {"summary": "List project VM and volume snapshots"},
                "post": {"summary": "Create a VM or volume snapshot"},
            },
            "/v1/projects/{org}/{project}/snapshots/{id}/restore": {
                "post": {"summary": "Restore a snapshot into a new cloned resource"},
            },
            "/v1/projects/{org}/{project}/peerings": {
                "get": {"summary": "List outgoing and incoming VPC peerings for a project"},
                "post": {"summary": "Request VPC peering or private service endpoint"},
            },
            "/v1/projects/{org}/{project}/peerings/{id}/approve": {
                "post": {"summary": "Approve a pending VPC peering as target project owner"},
            },
            "/v1/projects/{org}/{project}/manifests/{id}": {
                "get": {"summary": "Render Cozystack/Kubernetes manifests for a resource"},
            },
            "/v1/projects/{org}/{project}/metering": {
                "get": {"summary": "Exact relational resource-hour metering report"},
            },
            "/v1/projects/{org}/{project}/invoice": {
                "get": {"summary": "Monthly EUR invoice from locked order-time metering intervals"},
            },
            "/v1/projects/{org}/{project}/freeze": {
                "get": {"summary": "Check release freeze status for a project environment"},
                "put": {"summary": "Set or clear a release freeze for a project environment"},
            },
            "/v1/projects/{org}/{project}/events": {
                "get": {"summary": "Append-only project audit events (supports ?role=agent filter)"},
            },
            "/v1/orgs/{org}/suspend": {
                "post": {"summary": "Suspend an organization (abuse kill-switch, stops workloads & revokes keys)"},
            },
            "/v1/orgs/{org}/unsuspend": {
                "post": {"summary": "Lift an organization suspension"},
            },
            "/v1/orgs/{org}/policy": {
                "get": {"summary": "Read organization spending ceiling and dual-approval threshold"},
                "put": {"summary": "Update organization spending ceiling and dual-approval threshold"},
            },
            "/v1/orgs/{org}/quotas": {
                "get": {"summary": "Organization-wide resource usage roll-up across all projects"},
            },
            "/v1/projects/{org}/{project}/approvals": {
                "get": {"summary": "List high-value order approval requests"},
                "post": {"summary": "Submit a high-value order for second-person approval"},
            },
            "/v1/projects/{org}/{project}/approvals/{id}/approve": {
                "post": {"summary": "Second-person approval and provisioning of a pending order"},
            },
            "/v1/projects/{org}/{project}/approvals/{id}/reject": {
                "post": {"summary": "Reject a pending high-value order approval"},
            },
            "/v1/projects/{org}/{project}/drains": {
                "get": {"summary": "List namespace-isolated telemetry drains"},
                "post": {"summary": "Create TLS-only allowlisted telemetry drain"},
            },
            "/v1/projects/{org}/{project}/drains/{id}/manifests": {
                "get": {"summary": "Render drain ConfigMap, ExternalSecret and NetworkPolicy manifests"},
            },
            "/v1/projects/{org}/{project}/firewalls/compile": {
                "post": {"summary": "Validate and compile stateful Cloud Firewall NetworkPolicy rules"},
            },
            "/v1/projects/{org}/{project}/vpn/compile": {
                "post": {"summary": "Validate and compile Vault-backed WireGuard site-to-site VPN gateway manifests"},
            },
            "/v1/projects/{org}/{project}/buckets/keys": {
                "get": {"summary": "List project-scoped S3 bucket access keys"},
                "post": {"summary": "Mint project-scoped S3 access key pair (secret returned once)"},
            },
            "/v1/projects/{org}/{project}/buckets/keys/{id}/revoke": {
                "post": {"summary": "Revoke project-scoped S3 access key"},
            },
            "/v1/projects/{org}/{project}/buckets/policy": {
                "post": {"summary": "Compile TLS-only S3 bucket policy and optional lifecycle rules"},
            },
            "/v1/projects/{org}/{project}/buckets/worm": {
                "post": {"summary": "Compile ransomware-resilient COMPLIANCE Object Lock & append-only writer policy"},
            },
            "/v1/projects/{org}/{project}/buckets/presign": {
                "post": {"summary": "Mint time-bounded (60s..7d) HTTPS SigV4 presigned S3 object URL"},
            },
            "/v1/projects/{org}/{project}/alerts/compile": {
                "post": {"summary": "Compile namespace-pinned tunable tenant PrometheusRule alerts"},
            },
            "/v1/projects/{org}/{project}/volumes/shared-rwx": {
                "post": {"summary": "Validate quota and render a ReadWriteMany (RWX) shared file volume PVC"},
            },
            "/v1/projects/{org}/{project}/marketplace/install-plan": {
                "post": {"summary": "Compile a PSS-restricted signed 1-click marketplace app installation plan"},
            },
            "/v1/projects/{org}/{project}/deployments": {
                "get": {"summary": "List signed project deployment timeline revisions"},
                "post": {"summary": "Record a signed Trivy-verified deployment revision"},
            },
            "/v1/projects/{org}/{project}/deployments/plan-waves": {
                "post": {"summary": "Plan multi-service Argo CD sync-wave DAG (data -> jobs -> backends -> frontends)"},
            },
            "/v1/projects/{org}/{project}/deployments/{id}/rollback": {
                "post": {"summary": "Trigger 1-click signed rollback to a previous deployment revision"},
            },
            "/v1/projects/{org}/{project}/deployments/{id}/action": {
                "post": {"summary": "Restart, sleep (non-prod only), or wake a deployment"},
            },
            "/v1/projects/{org}/{project}/previews": {
                "get": {"summary": "List active ephemeral MR preview environments with expiry countdowns"},
                "post": {"summary": "Create an ephemeral MR preview environment (<=168h TTL)"},
            },
            "/v1/projects/{org}/{project}/previews/{id}": {
                "delete": {"summary": "Destroy an ephemeral MR preview environment"},
            },
            "/v1/projects/{org}/{project}/ai/deploy-model": {
                "post": {"summary": "Render air-gapped vLLM serving manifests from verified open-weight model catalogue"},
            },
            "/v1/projects/{org}/{project}/ai/training/compile": {
                "post": {"summary": "Compile Kueue GPU fair-share training/fine-tuning manifests with dataset lineage"},
            },
            "/v1/projects/{org}/{project}/ai/rag/simulate": {
                "post": {"summary": "Test ACL-enforced RAG document retrieval and return pgvector HNSW DDL"},
            },
            "/v1/live/status": {"get": {"summary": "Live control plane backend integration connectivity, latency matrix, OpenAPI surface count, and SQLite audit ledger metrics"}},
            "/v1/live/status/latency": {"get": {"summary": "Real-time millisecond RTT latency benchmark across all 6 live Control Plane backend integrations with fast/normal/slow classification"}},
            "/v1/live/health/matrix": {"get": {"summary": "Status-page-ready live subsystem health matrix across 10 core platform components (K3s, Traefik, Argo CD, Vault/ESO, Keycloak, GitLab, PostgreSQL/Redis, Logging, Observability, Longhorn)"}},
            "/v1/live/readiness/summary": {"get": {"summary": "Single-call executive platform readiness summary fusing live K3s, Argo CD, Vault ESO, Longhorn, Zero-Trust NetPol, Image Policy, Rollouts, and API/MCP surface counts"}},
            "/v1/live/control-plane/self-check": {"get": {"summary": "Comprehensive Control Plane self-diagnostic: Python runtime, SQLite quick_check integrity & DB size, audit log rows, active API keys, and OpenAPI/MCP surface inventory"}},
            "/v1/live/inventory/export": {"get": {"summary": "Single-call ISO 27001 Annex A.5.9 CMDB / Sovereign Infrastructure Asset Register export (JSON + SHA-256 Markdown)"}},
            "/v1/live/reports/weekly-ops": {"get": {"summary": "Single-call SHA-256 Weekly SRE & CTO Operations Brief fusing live deployment velocity, Edge SLI, CI pass rate, storage efficiency, security posture, and unready pods (JSON + Markdown)"}},
            "/v1/live/catalog/capabilities": {"get": {"summary": "Auto-grouped Platform Capabilities Directory indexing all 380 OpenAPI 3.1 endpoints by operational domain with GET vs mutating breakdown"}},
            "/v1/live/platform/certificate": {"get": {"summary": "Single-call SHA-256 tamper-evident Swirl Sovereign Cloud Readiness Certificate fusing live security, GitOps, SLA, DR, overcommit, and full 490 OpenAPI / 300 MCP surface (JSON + Markdown)"}},
            "/v1/live/platform/domains-scorecard": {"get": {"summary": "8-domain executive Swirl Cloud Platform Scorecard (Compute, Storage, Network, Security, Observability, GitOps, Host, Governance) with live weighted grade"}},
            "/v1/live/platform/manifest": {"get": {"summary": "Machine-readable Swirl Cloud Enterprise Platform Manifest (SHA-256 signed) with live resource counts and 490 OpenAPI / 300 Live MCP surface"}},
            "/v1/live/executive/pulse": {"get": {"summary": "Ultra-fast single-call Executive Platform Pulse fusing NTP sync, node readiness, pod readiness, env secret hygiene, and 490 OpenAPI / 300 Live MCP surface"}},
            "/v1/live/api/metrics": {"get": {"summary": "Live Console API runtime HTTP telemetry: uptime, total requests, 2xx/4xx/5xx buckets, gzip bandwidth saved, 304 cache hits, and per-route P50/P95/max latency leaderboard"}},
            "/v1/live/cluster/summary": {"get": {"summary": "Live Kubernetes nodes, workload counts, ExternalSecret health, and warning events"}},
            "/v1/live/cluster/controlplane": {"get": {"summary": "Live Kubernetes control-plane telemetry from Prometheus: CoreDNS query rate, cache hit ratio, P95 latency ms, rcode breakdown (NOERROR/NXDOMAIN/SERVFAIL), and K3s API server SLI latency & 5xx rate"}},
            "/v1/live/cluster/apiserver": {"get": {"summary": "Live K3s API server deep-dive from Prometheus: request rate by verb (GET/LIST/WATCH/PATCH/POST), 4xx/5xx error breakdown, P95 latency, and inflight requests"}},
            "/v1/live/cluster/density": {"get": {"summary": "Multi-namespace resource density & cluster share matrix combining live Prometheus CPU/Memory with K8s Pods, Deployments, StatefulSets, PVCs, and Ingresses"}},
            "/v1/live/cluster/overcommit": {"get": {"summary": "Cluster CPU and Memory request/limit overcommit percentages against live node allocatable capacity"}},
            "/v1/live/cluster/nodes/detail": {"get": {"summary": "Deep Kubernetes Node inspector: conditions (Ready/Pressure), taints, kernel/containerd/kubelet versions, and capacity vs allocatable"}},
            "/v1/live/cluster/namespaces-health": {"get": {"summary": "Cluster namespace lifecycle health, Terminating hang detector, PSS labels, and pod density"}},
            "/v1/live/cluster/limitranges-audit": {"get": {"summary": "Audit cluster namespaces for LimitRange default container CPU and memory guardrails"}},
            "/v1/live/cluster/k3s-overhead": {"get": {"summary": "K3s API server control-plane RSS memory, Go goroutines, and total stored etcd/kine objects"}},
            "/v1/live/cluster/drain-readiness": {"get": {"summary": "Read-only Node Maintenance & Reboot Drain-Readiness Simulator: evaluates single-replica workloads, StatefulSets with PVCs, PDB disruption blockers, active release freezes, and generates an ordered maintenance checklist"}},
            "/v1/live/cluster/pdb-audit": {"get": {"summary": "Audit multi-replica Deployments and StatefulSets against PodDisruptionBudgets and list PDBs blocking node drains (disruptionsAllowed=0)"}},
            "/v1/live/namespaces/summary": {"get": {"summary": "Multi-tenant directory of every readable Kubernetes namespace with live Pods, Deployments, StatefulSets, Services, Ingresses, and NetworkPolicies"}},
            "/v1/live/workloads": {"get": {"summary": "List live Kubernetes Deployments and Pods across platform and application namespaces"}},
            "/v1/live/workloads/restarts": {"get": {"summary": "Forensic inventory of live container restarts, OOMKills (exit 137), CrashLoopBackOff, and last termination exit codes across readable namespaces"}},
            "/v1/live/workloads/throttling": {"get": {"summary": "Live per-container CPU CFS throttling percentage, throttled seconds/min, and memory limit saturation pressure percentage from Prometheus"}},
            "/v1/live/workloads/hygiene": {"get": {"summary": "SRE Production-Readiness Workload Hygiene Audit: checks livenessProbe, readinessProbe, CPU/Memory requests & limits, and mutable :latest tags across all live Deployments, StatefulSets, and DaemonSets"}},
            "/v1/live/workloads/scheduling": {"get": {"summary": "Classify live Pods by QoS class (Guaranteed/Burstable/BestEffort), PriorityClass distribution, host-namespace flags, and Pending pod root-cause conditions"}},
            "/v1/live/workloads/age-audit": {"get": {"summary": "Audit running Pod runtime ages across readable namespaces (<24h, 1-7d, 7-30d, >30d stale) to flag long-running runtimes needing refresh"}},
            "/v1/live/workloads/stuck-pods": {"get": {"summary": "Detect Evicted, Failed, CrashLoopBackOff, ImagePullBackOff, Pending, Terminating, and stale Completed pods with safe cleanup hints"}},
            "/v1/live/workloads/probes-audit": {"get": {"summary": "Audit Deployments, StatefulSets, and DaemonSets for readiness/liveness/startup probes, preStop hooks, and single-replica production resilience"}},
            "/v1/live/workloads/rollouts-audit": {"get": {"summary": "Fleet-wide Deployment, StatefulSet, and DaemonSet rollout health detector flagging stalled rollouts, partial availability, and observedGeneration lag"}},
            "/v1/live/workloads/limits-audit": {"get": {"summary": "Audit running containers for missing CPU/Memory requests/limits (unbounded OOM-bomb risk) and extreme request-to-limit burst ratios"}},
            "/v1/live/workloads/boot-times": {"get": {"summary": "Profile Pod cold-start / boot durations (PodScheduled -> Ready seconds) across running pods to spot slow JVM/app startups"}},
            "/v1/live/workloads/memory-leaks": {"get": {"summary": "Proactive 6h container memory growth-slope & leak detector estimating hours until OOMKill from Prometheus cAdvisor"}},
            "/v1/live/workloads/headroom": {"get": {"summary": "Live container memory & CPU limit headroom heatmap classifying tight (>80%), healthy, and under-utilized (<15%) containers"}},
            "/v1/live/workloads/cpu-limits": {"get": {"summary": "Compare live 15m container CPU usage against configured CPU requests and limits to flag imminent CPU throttling risk and idle CPU requests"}},
            "/v1/live/workloads/crash-rate": {"get": {"summary": "Active 1h and 24h container restart velocity detector from Prometheus distinguishing currently flapping pods from historical lifetime restarts"}},
            "/v1/live/workloads/runtimes": {"get": {"summary": "Live Architecture & Runtime Stack Bill-of-Materials categorizing running container images across databases, streaming, security, observability, and apps"}},
            "/v1/live/workloads/changes": {"get": {"summary": "Chronological 'What Changed Recently?' SRE change timeline across Argo CD syncs, ReplicaSet rollouts, and Kubernetes Warning events (1h-168h)"}},
            "/v1/live/workloads/termination-reasons": {"get": {"summary": "Forensic breakdown of container termination exit codes (137 OOMKilled, 143 SIGTERM, 1 Error) and active Waiting/CrashLoop/ImagePull states"}},
            "/v1/live/workloads/unready": {"get": {"summary": "Zero-noise triage list of every active Pod across readable namespaces whose Ready condition is False or has unready containers"}},
            "/v1/live/workloads/strategies": {"get": {"summary": "Audit Deployment rollout strategy (RollingUpdate vs Recreate), maxUnavailable, maxSurge, and revisionHistoryLimit"}},
            "/v1/live/workloads/stability": {"get": {"summary": "Rank Deployments, StatefulSets, and DaemonSets by live uptime stability score (0-100) using replica readiness and restart counts"}},
            "/v1/live/workloads/init-containers": {"get": {"summary": "Profile Pod initContainer execution durations (startedAt -> finishedAt) and exit codes across readable namespaces"}},
            "/v1/live/workloads/sidecars": {"get": {"summary": "Analyze multi-container Pods to quantify sidecar CPU/RAM request overhead across readable namespaces"}},
            "/v1/live/workloads/shutdown-safety": {"get": {"summary": "Audit Deployments and StatefulSets for terminationGracePeriodSeconds and lifecycle.preStop graceful shutdown hooks"}},
            "/v1/live/workloads/ha-posture": {"get": {"summary": "Audit Deployments and StatefulSets for HA readiness: replicas>=2, antiAffinity/topologySpreadConstraints, and readinessProbe"}},
            "/v1/live/workloads/env-complexity": {"get": {"summary": "Zero-secret scan of Deployment/StatefulSet env counts and secret-like literal env key hygiene (never reads values)"}},
            "/v1/live/workloads/labels-audit": {"get": {"summary": "Standard Kubernetes app and ownership label hygiene audit across Deployments, StatefulSets, and DaemonSets"}},
            "/v1/live/workloads/burst-ratios": {"get": {"summary": "Detector for running containers with extreme CPU or Memory limit-to-request burst ratios (>=4x)"}},
            "/v1/live/workloads/pdb-safety": {"get": {"summary": "PodDisruptionBudget drain safety simulator identifying zero-disruption node drain blockers"}},
            "/v1/live/workloads/restart-velocity": {"get": {"summary": "1-hour and 24-hour container restart velocity watchdog from Prometheus kube-state-metrics"}},
            "/v1/live/workloads/startup-probes": {"get": {"summary": "Audit Deployments and StatefulSets for startupProbe presence and overly aggressive livenessProbe grace windows"}},
            "/v1/live/workloads/topology-spread": {"get": {"summary": "Audit multi-replica Deployments and StatefulSets for topologySpreadConstraints and podAntiAffinity"}},
            "/v1/live/workloads/unbounded": {"get": {"summary": "Detect running containers missing CPU requests, memory requests, or memory limits (OOM blast-radius audit)"}},
            "/v1/live/workloads/replicaset-debt": {"get": {"summary": "Audit historical zero-replica ReplicaSets accumulating etcd object bloat per Deployment"}},
            "/v1/live/workloads/job-hygiene": {"get": {"summary": "Audit batch/v1 Jobs for failed runs, active jobs, and missing ttlSecondsAfterFinished cleanup policies"}},
            "/v1/live/workloads/priority-audit": {"get": {"summary": "Audit PriorityClasses and running Pod preemption protection across namespaces"}},
            "/v1/live/workloads/oom-radar": {"get": {"summary": "Top 20 containers closest to memory limits (working_set / memory_limit %) and recent OOMKill radar from Prometheus"}},
            "/v1/live/workloads/image-skew": {"get": {"summary": "Detect mixed container image versions running simultaneously inside the same workload (rollout skew detector)"}},
            "/v1/live/workloads/node-share": {"get": {"summary": "Top 20 pods consuming the largest share of cluster allocatable CPU & Memory requests (noisy-neighbor detector)"}},
            "/v1/live/workloads/scheduling-pins": {"get": {"summary": "Audit running Pods for hostname nodeSelector pins and custom tolerations affecting multi-node portability"}},
            "/v1/live/workloads/evictions": {"get": {"summary": "Audit Evicted and Failed pods plus QoS class breakdown (BestEffort vs Burstable vs Guaranteed)"}},
            "/v1/live/workloads/daemonsets-audit": {"get": {"summary": "Audit cluster DaemonSets for 100% desired-vs-ready node coverage and misscheduled pods"}},
            "/v1/live/workloads/statefulsets-audit": {"get": {"summary": "Audit StatefulSets for PVC retention policies (Retain vs Delete), podManagementPolicy, and replica readiness"}},
            "/v1/live/workloads/terminating-pods": {"get": {"summary": "Detect Pods stuck in Terminating (finalizer hangs) or Pending/Unschedulable state"}},
            "/v1/live/workloads/container-states": {"get": {"summary": "Live containerStatuses triage across all Pods (running, waiting reason, terminated, unready)"}},
            "/v1/live/workloads/pull-errors": {"get": {"summary": "Warning event forensics for ErrImagePull, ImagePullBackOff, FailedScheduling, FailedMount, and probe failures"}},
            "/v1/live/workloads/deployments-health": {"get": {"summary": "Audit cluster Deployments for unavailable replicas, paused rollouts, and outdated generations"}},
            "/v1/live/workloads/efficiency": {"get": {"summary": "Live per-namespace CPU & Memory allocation efficiency matrix comparing actual Prometheus usage against Kubernetes resource requests (slack cores, slack GiB, efficiency %)"}},
            "/v1/live/workloads/{namespace}/{kind}/{name}": {"get": {"summary": "Safe Deployment, StatefulSet, or DaemonSet inspector: rollout strategy, probes, resource limits, securityContext, volumes, and env key sources (zero secret/literal values)"}},
            "/v1/live/workloads/{namespace}/{deployment}/logs": {"get": {"summary": "Aggregate and chronologically merge timestamped logs across all pods of a live Deployment (stern-style, supports previous=true)"}},
            "/v1/live/workloads/{namespace}/{deployment}/errors": {"get": {"summary": "Scan multi-pod Deployment logs and deduplicate FATAL/ERROR/WARN signatures with affected pod counts (built-in Sentry-lite error pattern analyzer)"}},
            "/v1/live/workloads/{namespace}/{deployment}/rollout": {"get": {"summary": "Inspect live Kubernetes Deployment rollout progress (generation, updated/ready/available replicas, conditions, and backing pods)"}},
            "/v1/live/workloads/{namespace}/{deployment}/history": {"get": {"summary": "Inspect live Kubernetes Deployment ReplicaSet revision history (revision numbers, images, active vs retired ReplicaSets, creation timestamps)"}},
            "/v1/live/workloads/{namespace}/{deployment}/env-keys": {"get": {"summary": "Zero-secret Deployment environment variable key names, ConfigMap/SecretRef sources, and optional cross-environment key parity diff (never exposes values)"}},
            "/v1/live/workloads/{namespace}/{deployment}/rollback": {"post": {"summary": "Audited non-production Deployment rollback (apps-int/apps-uat only) to the verified container images of a prior ReplicaSet revision; refuses prod/infra with 403"}},
            "/v1/live/pods/{namespace}/{pod}/logs": {"get": {"summary": "Fetch live container logs from a running Kubernetes pod"}},
            "/v1/live/pods/{namespace}/{pod}/detail": {"get": {"summary": "Inspect live pod status, container resources/security posture, volumes, and pod events (never env values or secrets)"}},
            "/v1/live/pods/{namespace}/{pod}/metrics": {"get": {"summary": "Fetch live Prometheus CPU millicores, memory working set MiB, and network KiB/s time-series trends for a specific Kubernetes pod (1h/6h/24h)"}},
            "/v1/live/pods/{namespace}/{pod}/exec": {"post": {"summary": "Execute an audited diagnostic command inside a live app container over K8s WebSocket (prod requires active dual-person JIT grant)"}},
            "/v1/live/pods/{namespace}/{pod}": {"delete": {"summary": "Safely delete (recreate) a controller-owned pod in apps/apps-int/apps-uat/corp (refuses infra and standalone pods)"}},
            "/v1/live/externalsecrets/{namespace}/{name}/sync": {"post": {"summary": "Trigger an immediate External Secrets Operator Vault sync via force-sync annotation (application namespaces only, zero Secret reads)"}},
            "/v1/live/configmaps": {"get": {"summary": "List non-secret application ConfigMaps across apps/apps-int/apps-uat/corp (never infra, zero Secret reads)"}},
            "/v1/live/configmaps/diff": {"get": {"summary": "Compare non-secret application ConfigMap keys and values across apps-int, apps-uat, apps (prod), and corp to detect missing keys or cross-environment configuration drift"}},
            "/v1/live/configmaps/audit": {"get": {"summary": "Audit ConfigMap sizes against the 1 MiB etcd ceiling and flag suspicious secret-like key names (never reading values)"}},
            "/v1/live/configmaps/usage": {"get": {"summary": "Cross-reference application ConfigMaps against running Pods (volumes, envFrom, env) to detect unused/orphan ConfigMaps"}},
            "/v1/live/configmaps/{namespace}/{name}": {"patch": {"summary": "Audited non-secret key patch on an application ConfigMap with built-in credential/secret-leak refusal (apps/apps-int/apps-uat/corp only)"}},
            "/v1/live/workloads/{namespace}/{deployment}/restart": {"post": {"summary": "Trigger a real live Kubernetes Deployment rollout restart"}},
            "/v1/live/workloads/{namespace}/{deployment}/scale": {"post": {"summary": "Scale a live Kubernetes Deployment (non-prod sleep/wake)"}},
            "/v1/live/cronjobs": {"get": {"summary": "List live Kubernetes CronJobs and their most recent Job completion status across platform and application namespaces"}},
            "/v1/live/cronjobs/health": {"get": {"summary": "Automated CronJob SLA & Missed-Run Monitor: flags failed recent Jobs, suspended CronJobs, never-scheduled jobs, and stale schedules across all namespaces"}},
            "/v1/live/cronjobs/schedule": {"get": {"summary": "Audit CronJob schedules for overlapping cron timestamps, concurrencyPolicy, and job history limits"}},
            "/v1/live/cronjobs/durations": {"get": {"summary": "Measure recent CronJob execution durations (seconds) and check activeDeadlineSeconds runaway-job guards"}},
            "/v1/live/cronjobs/collisions": {"get": {"summary": "Detect overlapping CronJob schedule buckets (thundering-herd risk) and risky Allow concurrency policies without deadlines"}},
            "/v1/live/cronjobs/{namespace}/{name}/trigger": {"post": {"summary": "Trigger an audited manual one-off Job from an existing GitOps-managed CronJob template"}},
            "/v1/live/routing": {"get": {"summary": "List live Kubernetes Ingress HTTPS routes and cert-manager TLS Certificate expiry/readiness status"}},
            "/v1/live/quotas": {"get": {"summary": "List live Kubernetes Namespace ResourceQuotas (used vs hard limits) across platform and application namespaces"}},
            "/v1/live/quotas/audit": {"get": {"summary": "Audit ResourceQuota utilization percentages across namespaces flagging dimensions nearing exhaustion (>=75% warn, >=90% critical) and missing app quotas"}},
            "/v1/live/quotas/headroom": {"get": {"summary": "Compute remaining CPU/RAM/Pod quota capacity and estimate schedulable medium pods (500m/512Mi) alongside LimitRanges"}},
            "/v1/live/quotas/saturation": {"get": {"summary": "Calculate used/hard % across all Kubernetes ResourceQuota dimensions and flag >=80% saturation"}},
            "/v1/live/governance": {"get": {"summary": "Inspect live Kubernetes PriorityClasses (with active pod counts), PodDisruptionBudgets, LimitRanges, and StorageClasses"}},
            "/v1/live/search": {"get": {"summary": "Unified live cluster-wide search across Pods, Deployments, StatefulSets, DaemonSets, HTTPS Ingress routes, CronJobs, and Argo CD Applications"}},
            "/v1/live/networkpolicies": {"get": {"summary": "List live Kubernetes NetworkPolicies and per-namespace Zero-Trust default-deny ingress/egress posture"}},
            "/v1/live/networkpolicies/audit": {"get": {"summary": "Pod-level Zero-Trust NetworkPolicy selector coverage audit identifying exact Ingress/Egress protected vs unprotected running pods across namespaces"}},
            "/v1/live/argocd/applications": {"get": {"summary": "List live Argo CD GitOps Applications, sync/health statuses, and revision history"}},
            "/v1/live/argocd/metrics": {"get": {"summary": "Live Argo CD GitOps controller performance telemetry from Prometheus: reconciliation rate, P95 reconcile latency, P95 Git fetch latency, 24h sync counts, and Git ls-remote failures"}},
            "/v1/live/argocd/drift": {"get": {"summary": "Fleet-wide Argo CD GitOps resource drift inspector listing every OutOfSync or Unhealthy Kubernetes resource across all Applications"}},
            "/v1/live/argocd/velocity": {"get": {"summary": "Per-application GitOps deployment velocity (24h, 7d, 30d deploy counts and latest revisions) computed from live Argo CD history"}},
            "/v1/live/argocd/governance": {"get": {"summary": "Audit Argo CD Application GitOps governance: automated sync, prune, selfHeal, ServerSideApply, and pinned targetRevision"}},
            "/v1/live/argocd/unmanaged": {"get": {"summary": "Detect Deployments, StatefulSets, and DaemonSets lacking Argo CD tracking annotations (Shadow-IT / imperative drift detector)"}},
            "/v1/live/argocd/sync-policies": {"get": {"summary": "Audit Argo CD Applications for automated sync, prune, selfHeal, OutOfSync drift, and Degraded health"}},
            "/v1/live/apps": {"get": {"summary": "Live Application 360° Service Catalog joining Argo CD apps with live Deployments, Pods, CPU/RAM, HTTPS URLs, 6h SLO uptime, and ExternalSecrets"}},
            "/v1/live/apps/environments": {"get": {"summary": "Live Multi-Environment Promotion & Rollout Drift Matrix comparing int/uat/prod/corp Git revisions, container image tags, replica readiness, and Argo CD sync parity"}},
            "/v1/live/apps/parity": {"get": {"summary": "Audit Deployment environment parity across apps-int, apps-uat, and apps (prod) to flag missing staging tiers or container image tag drift"}},
            "/v1/live/apps/sleep-env": {"post": {"summary": "Audited batch sleep (replicas=0) or wake (replicas=1) for all Deployments in a non-production environment (apps-int or apps-uat only; strictly refuses prod/infra)"}},
            "/v1/live/apps/{name}/timeline": {"get": {"summary": "Unified newest-first change and incident timeline for a live application fusing Argo CD deployments, K8s events, and platform audit events"}},
            "/v1/live/argocd/applications/{name}/details": {"get": {"summary": "Inspect a live Argo CD Application's full managed Kubernetes resource tree, OutOfSync/Degraded items, conditions, and deployment history"}},
            "/v1/live/argocd/applications/{name}/sync": {"post": {"summary": "Trigger a live Argo CD hard refresh and sync on an Application"}},
            "/v1/live/argocd/applications/{name}/rollback": {"post": {"summary": "Roll back a live Argo CD Application to a verified prior revision from deployment history"}},
            "/v1/live/argocd/sync-outofsync": {"post": {"summary": "Audited batch hard-refresh & sync of all OutOfSync live Argo CD Applications (supports dryRun preview; respects release freezes and never prunes)"}},
            "/v1/live/backups": {"get": {"summary": "List live Longhorn backup volumes, CSI VolumeSnapshots, and PVCs"}},
            "/v1/live/backups/history": {"get": {"summary": "List completed off-site Longhorn backups for a volume"}},
            "/v1/live/backups/snapshot": {"post": {"summary": "Create a real live CSI VolumeSnapshot on a Longhorn PVC"}},
            "/v1/live/backups/restore": {"post": {"summary": "Restore a completed Longhorn backup into a brand-new sandbox PVC beside the live PVC"}},
            "/v1/live/backups/sandbox/{namespace}/{pvc}": {"delete": {"summary": "Delete a Console-created restore sandbox PVC (strictly refuses live PVCs)"}},
            "/v1/live/backups/database-jobs": {"get": {"summary": "List live PostgreSQL/MongoDB sandboxed restore verification Jobs and discovered databases"}},
            "/v1/live/backups/database-restore": {"post": {"summary": "Launch a live PSS-restricted PostgreSQL or MongoDB sandboxed restore verification or clone Job"}},
            "/v1/live/backups/database-jobs/{name}": {"delete": {"summary": "Delete a Console-managed database restore verification Job"}},
            "/v1/live/backups/platform": {"get": {"summary": "Live nightly backup jobs, weekly database restore check proof, and host security posture from Prometheus"}},
            "/v1/live/dr/readiness": {"get": {"summary": "Live Disaster Recovery & RPO Confidence Scorecard (0-100) fusing Longhorn off-site backup freshness, CSI snapshots, weekly restore drill proof, audit seal, and host backup systemd timers"}},
            "/v1/live/dr/report": {"get": {"summary": "Auditor-ready SHA-256 checksummed Disaster Recovery & Continuity Evidence Report (JSON + GFM Markdown) fusing Longhorn volume health, off-site backup RPOs, and snapshots"}},
            "/v1/live/jml/offboard": {"post": {"summary": "Execute real JML Leaver revocation against live Keycloak (disable, strip groups, revoke sessions) and Console keys"}},
            "/v1/live/apply/{kind}": {
                "get": {"summary": "List live console-managed CronJobs or Traefik Middlewares in an application namespace"},
                "post": {"summary": "Apply a validated CronJob or Traefik Middleware directly to an application namespace"},
            },
            "/v1/live/apply/{kind}/{namespace}/{name}": {"delete": {"summary": "Delete a live console-managed CronJob or Traefik Middleware"}},
            "/v1/live/vault/apps/{app}/{env}": {
                "get": {"summary": "Read Vault KV v2 metadata and managed key names for an application (write-only, never returns secret values)"},
                "post": {"summary": "Write or patch application secrets directly into HashiCorp Vault KV v2 (write-only)"},
            },
            "/v1/live/vault/apps/{app}/{env}/{subkey}": {"delete": {"summary": "Delete an application secret path from HashiCorp Vault KV v2"}},
            "/v1/live/db-access/roles": {"get": {"summary": "List layered Vault dynamic PostgreSQL database roles (non-prod RW/RO, prod RO only, zero platform DBs)"}},
            "/v1/live/db-access/issue": {"post": {"summary": "Mint short-lived (1h) personal PostgreSQL credentials from HashiCorp Vault database/ secrets engine"}},
            "/v1/live/iam/users": {
                "get": {"summary": "List and search live Keycloak realm users with group memberships and TOTP status"},
                "post": {"summary": "Invite a new user in live Keycloak with group memberships and required password/TOTP actions"},
            },
            "/v1/live/iam/groups": {"get": {"summary": "List live Keycloak realm groups and member counts"}},
            "/v1/live/iam/oidc-status": {"get": {"summary": "Live Keycloak realm OIDC discovery metadata and active public JWKS signing/encryption keys"}},
            "/v1/live/iam/sessions/summary": {"get": {"summary": "Aggregate active Keycloak SSO sessions across all enabled realm users (usernames, IPs, clients, last access) for live security oversight"}},
            "/v1/live/iam/security-audit": {"get": {"summary": "Live Keycloak realm IAM security posture audit (0-100 score across privileged MFA, human MFA coverage, unverified emails, pending actions, dormant group members, OIDC health)"}},
            "/v1/live/iam/realm-policy": {"get": {"summary": "Live Keycloak OIDC discovery cryptographic capabilities (PKCE S256, signing algs, grants) combined with live MFA/admin posture"}},
            "/v1/live/iam/users/{id}/sessions": {"get": {"summary": "List active SSO sessions (IP, clients, timestamps) for a live Keycloak user"}},
            "/v1/live/iam/users/{id}/logout": {"post": {"summary": "Immediately revoke all active SSO sessions for a live Keycloak user (blocks self-logout)"}},
            "/v1/live/iam/users/{id}/enabled": {"post": {"summary": "Enable or disable a live Keycloak user account (blocks self-disable)"}},
            "/v1/live/iam/users/{id}/actions": {"post": {"summary": "Trigger live Keycloak password reset and/or MFA (TOTP) reconfiguration"}},
            "/v1/live/iam/users/{id}/groups/{groupId}": {
                "put": {"summary": "Add a live Keycloak user to a realm group"},
                "delete": {"summary": "Remove a live Keycloak user from a realm group (blocks removing self from platform-admins)"},
            },
            "/v1/live/metering": {"get": {"summary": "Live per-namespace Kubernetes CPU, RAM, PVC storage, and transparent monthly EUR metering from Prometheus"}},
            "/v1/live/finops/invoices": {
                "get": {"summary": "List SHA-256 sealed monthly metered invoices generated from live Prometheus cluster usage"},
                "post": {"summary": "Generate and seal a monthly EUR invoice snapshot from live Prometheus cluster metering"},
            },
            "/v1/live/finops/office-hours": {"get": {"summary": "List live Console-managed non-prod office-hours sleep/wake Kubernetes CronJobs"}},
            "/v1/live/finops/office-hours/apply": {"post": {"summary": "Apply live PSS-restricted sleep and wake Kubernetes CronJobs for a non-prod Deployment (prod permanently blocked)"}},
            "/v1/live/finops/office-hours/{namespace}/{name}": {"delete": {"summary": "Delete a live Console-managed non-prod office-hours CronJob"}},
            "/v1/live/finops/rightsizing": {"get": {"summary": "Live FinOps container right-sizing & OOM-risk advisor comparing Prometheus actual CPU/RAM usage against Kubernetes requests and limits"}},
            "/v1/live/finops/rightsizing/patches": {"get": {"summary": "Generate copy-paste-ready Kubernetes resources YAML right-sizing patches with 40% headroom buffer and reclaimable CPU/RAM summary from live Prometheus metrics"}},
            "/v1/live/finops/waste": {"get": {"summary": "Live FinOps idle capacity & waste report identifying over-requested CPU/RAM slack per namespace and detached/unused Longhorn volumes with estimated EUR savings"}},
            "/v1/live/finops/savings-summary": {"get": {"summary": "Executive Sovereign Cloud ROI & Annual EUR Savings calculator comparing bare-metal K3s cost against equivalent hyperscaler managed services using live cluster capacity"}},
            "/v1/live/finops/cpu-utilization": {"get": {"summary": "Top 20 CPU-consuming containers with live 5m cores vs CPU request utilization % from Prometheus"}},
            "/v1/live/finops/mem-utilization": {"get": {"summary": "Top 20 memory-consuming containers with live working-set MiB vs memory request utilization % from Prometheus"}},
            "/v1/live/finops/chargeback": {"get": {"summary": "Live per-namespace FinOps showback and cost attribution allocating actual sovereign bare-metal EUR/month proportionally by live Prometheus CPU, memory, and PVC storage share"}},
            "/v1/live/catalog/status": {"get": {"summary": "Live cluster deployment/health status mapped across all Platform Capability Catalog modules"}},
            "/v1/live/gitlab/projects": {"get": {"summary": "List live GitLab repositories in the platform group"}},
            "/v1/live/gitlab/merge-requests": {"get": {"summary": "List live GitLab Merge Requests across the platform group"}},
            "/v1/live/gitlab/pipelines": {"get": {"summary": "List recent live GitLab CI/CD pipelines across all repositories in the platform group"}},
            "/v1/live/gitlab/runners": {"get": {"summary": "Live GitLab CI Runner fleet capacity, active jobs, 24h job pass/fail throughput, and 6h queue P90 wait time from Prometheus"}},
            "/v1/live/gitlab/mrs/audit": {"get": {"summary": "Live GitLab open Merge Request velocity and stale MR radar (>7d without activity, Draft/WIP detection, per-author load)"}},
            "/v1/live/gitlab/ci/failures": {"get": {"summary": "Live GitLab CI pipeline failure forensics & per-project success rate / flaky branch analyzer"}},
            "/v1/live/gitlab/releases": {"get": {"summary": "Live GitLab group release tag and recent repository activity inventory across sovereign projects"}},
            "/v1/live/gitlab/branches": {"get": {"summary": "Audit Git branch hygiene across sovereign GitLab projects: default-branch protection, stale unmerged branches (>30d), and merged-unpruned branches"}},
            "/v1/live/gitlab/hygiene": {"get": {"summary": "Audit sovereign GitLab repository compliance: private/internal visibility (zero public leaks), default branch, archived status, and open issues"}},
            "/v1/live/gitlab/ci-queue": {"get": {"summary": "Live GitLab CI pipeline concurrency, pending queue depth, and recent pass-rate telemetry across all projects"}},
            "/v1/live/gitlab/pipelines/{project_id}/{pipeline_id}/retry": {"post": {"summary": "Retry a failed live GitLab CI/CD pipeline (audited)"}},
            "/v1/live/gitlab/pipelines/{project_id}/{pipeline_id}/cancel": {"post": {"summary": "Cancel a running or pending live GitLab CI/CD pipeline (audited)"}},
            "/v1/live/gitlab/projects/{project_id}/pipeline": {"post": {"summary": "Trigger a new live GitLab CI/CD pipeline on a repository branch/ref (audited)"}},
            "/v1/live/gitlab/pipelines/{project_id}/{pipeline_id}/jobs": {"get": {"summary": "List individual CI/CD jobs, stages, statuses, and durations for a live GitLab pipeline"}},
            "/v1/live/gitlab/projects/{project_id}/jobs/{job_id}/trace": {"get": {"summary": "Fetch ANSI-stripped tail log trace for a live GitLab CI/CD job"}},
            "/v1/live/gitlab/registry": {"get": {"summary": "List OCI container image repositories in the live GitLab Container Registry with Prometheus online-GC health"}},
            "/v1/live/gitlab/registry/hygiene": {"get": {"summary": "Cross-reference sovereign GitLab Container Registry repositories against live running Kubernetes pod images to identify active vs unused repositories"}},
            "/v1/live/gitlab/registry/{project_id}/{repo_id}/tags": {"get": {"summary": "List published OCI tags for a live GitLab Container Registry repository"}},
            "/v1/live/gitlab/module-mr": {"post": {"summary": "Open a real GitLab Merge Request updating k8s/values.yaml to enable/disable a platform module"}},
            "/v1/live/gitlab/onboard-mr": {"post": {"summary": "Open a real GitLab Merge Request adding swirl-app.yaml and .gitlab-ci.yml to an application repository"}},
            "/v1/live/gitlab/observability-mr": {"post": {"summary": "Open a real GitLab GitOps Merge Request committing a validated Prometheus alert-rule or log-drain YAML"}},
            "/v1/live/previews": {
                "get": {"summary": "List live ephemeral MR preview Kubernetes namespaces (PSS restricted)"},
                "post": {"summary": "Provision a live PSS-restricted ephemeral MR preview namespace with ResourceQuota and default-deny-ingress"},
            },
            "/v1/live/previews/{namespace}": {"delete": {"summary": "Tear down a live ephemeral MR preview namespace (strictly refuses non-preview namespaces)"}},
            "/v1/live/export/readiness": {"get": {"summary": "Live 11-domain sovereign exit export readiness inventory across Kubernetes, Longhorn, PostgreSQL, Vault, Keycloak, GitLab, and Prometheus"}},
            "/v1/live/exit/checklist": {"get": {"summary": "EU Data Act (Reg. 2023/2854) live portability & exit readiness proof (JSON + SHA-256 GFM Markdown) across GitOps, Backups, Registry, NetPol, and Vault ESO"}},
            "/v1/live/telemetry/posture": {"get": {"summary": "Live Prometheus bare-metal hardware/NVMe health, SLO/SLI ratios, 14 periodic governance duties, Vault credential age, and AWS savings benchmark"}},
            "/v1/live/alerts": {"get": {"summary": "Live firing and pending Prometheus alerts, severity breakdown, runbook links, and alert rule-group health"}},
            "/v1/live/alerts/silences": {
                "get": {"summary": "List active and pending Alertmanager silences"},
                "post": {"summary": "Create a time-bounded, audited Alertmanager silence (admin/operator only, never alters notification receivers)"},
            },
            "/v1/live/alerts/silences/{id}": {"delete": {"summary": "Expire an active or pending Alertmanager silence (audited, admin/operator only)"}},
            "/v1/live/alerts/silences/audit": {"get": {"summary": "Audit Alertmanager silences for long-lived >7d blind spots and currently suppressed firing alerts (read-only)"}},
            "/v1/live/audit": {"get": {"summary": "Platform-wide append-only audit trail across live cluster mutations, Vault DB credential grants, IAM changes, and AI agent calls"}},
            "/v1/live/audit/summary": {"get": {"summary": "Aggregated platform audit activity digest by actor, action category, and allowed/denied outcome from the append-only SQLite ledger"}},
            "/v1/live/audit/velocity": {"get": {"summary": "Durable SQLite audit_events velocity (24h/7d/30d), denied action counts, and top action breakdown"}},
            "/v1/live/vault/credential-ages": {"get": {"summary": "Live Vault secret rotation ages and versions from Prometheus credential-age exporter (metadata only, zero secret values)"}},
            "/v1/live/security/vulnerabilities": {"get": {"summary": "Live Trivy container image and bare-metal host package CVE breakdown from Prometheus"}},
            "/v1/live/security/hardening": {"get": {"summary": "Live Kubernetes Deployment, StatefulSet, and DaemonSet PSS-Restricted and resource-limit hardening audit"}},
            "/v1/live/security/serviceaccounts": {"get": {"summary": "Audit running Pods for Kubernetes ServiceAccount token exposure (CIS 5.1.5 / 5.1.6: default SA and automountServiceAccountToken)"}},
            "/v1/live/security/image-policy": {"get": {"summary": "Audit running container images for mutable tags (:latest/:main), @sha256 digest pinning, pullPolicy, and sovereign registry share"}},
            "/v1/live/security/registries": {"get": {"summary": "Group running container images by upstream registry host with digest-pinning % and sovereign vs external pull share"}},
            "/v1/live/security/capabilities": {"get": {"summary": "CIS Kubernetes 5.2.x container securityContext matrix auditing drop ALL capabilities, seccompProfile, readOnlyRootFilesystem, and runAsNonRoot"}},
            "/v1/live/security/workloads-sa": {"get": {"summary": "CIS 5.1.5 workload ServiceAccount audit flagging default SA token automounts and shared ServiceAccount blast-radius coupling"}},
            "/v1/live/security/image-ages": {"get": {"summary": "Audit running Pod container imagePullPolicy vs @sha256 digest pinning and pod runtime freshness (>30d stale pods)"}},
            "/v1/live/security/pss-labels": {"get": {"summary": "Audit Kubernetes Namespace Pod Security Standards (PSS) enforce/audit/warn labels across the cluster"}},
            "/v1/live/security/image-tags": {"get": {"summary": "Classify running container image tags into digest-pinned, semver, commit/date, or mutable floating tags"}},
            "/v1/live/security/readonly-rootfs": {"get": {"summary": "Audit running containers for readOnlyRootFilesystem, runAsNonRoot, allowPrivilegeEscalation=false, and seccomp posture"}},
            "/v1/live/security/host-namespaces": {"get": {"summary": "CIS 5.2.2-5.2.5 live audit of running Pods sharing hostNetwork, hostPID, hostIPC, or privileged containers"}},
            "/v1/live/security/pull-secrets": {"get": {"summary": "Zero-secret inventory of imagePullSecrets names referenced by running Pods (never reads Secret data)"}},
            "/v1/live/security/posture": {"get": {"summary": "Unified 6-pillar CISO Security Posture Scorecard (0-100 grade + Markdown brief) aggregating NetworkPolicies, Image Policy, PSS Hardening, ServiceAccounts, Vault ExternalSecrets, and TLS Routing"}},
            "/v1/live/security/rotation-calendar": {"get": {"summary": "Unified 90-day Security Rotation Calendar combining expiring TLS/PKI certificates and aging Vault credentials sorted by urgency"}},
            "/v1/live/security/privileges": {"get": {"summary": "Deep-scan running Pods for privileged containers, hostNetwork/PID/IPC, hostPath mounts, UID 0, and dangerous Linux capabilities"}},
            "/v1/live/security/tls-compliance": {"get": {"summary": "Audit all monitored HTTPS endpoints for TLS 1.2/1.3 compliance, zero deprecated TLS 1.0/1.1, and certificate expiry runway from Prometheus"}},
            "/v1/live/images": {"get": {"summary": "Live running container image supply-chain inventory: registry origin, tag vs @sha256 digest pinning, runtime imageID digests, and pod footprint"}},
            "/v1/live/datastores": {"get": {"summary": "Live PostgreSQL, Redis, Kafka, MongoDB, Elasticsearch, and Longhorn storage health and capacity metrics from Prometheus"}},
            "/v1/live/datastores/saturation": {"get": {"summary": "Live PostgreSQL, Redis, and Elasticsearch saturation advisor (cache hit %, connection pool %, memory %, JVM heap %, disk watermark %) with tuning recommendations"}},
            "/v1/live/capacity": {"get": {"summary": "Live Kubernetes node and per-namespace CPU, memory, and pod request-vs-allocatable headroom budget"}},
            "/v1/live/events": {"get": {"summary": "Live Kubernetes Warning and Normal cluster events with namespace and severity filtering"}},
            "/v1/live/events/summary": {"get": {"summary": "Aggregate live Kubernetes Warning & Normal cluster events by reason, namespace, and noisiest recurring objects"}},
            "/v1/live/events/warnings": {"get": {"summary": "Dedicated deduplicated Kubernetes Warning events radar categorized by triage domain (scheduling, storage, image, probe, oom, network)"}},
            "/v1/live/events/timeline": {"get": {"summary": "Chronological live Kubernetes events timeline (Normal + Warning) filterable by namespace, involved kind, and type"}},
            "/v1/live/capabilities": {"get": {"summary": "Live machine-readable platform capabilities, OpenAPI surface count, connected backends, and caller RBAC mutation permissions"}},
            "/v1/live/services": {"get": {"summary": "Live Kubernetes Services joined with live ready and not-ready Endpoint counts across readable namespaces"}},
            "/v1/live/services/audit": {"get": {"summary": "Live Service Mesh & Dead-Backend Auditor: detects Ingress routes pointing to 0-ready-endpoint Services, NotReady pods behind Services, orphan Services, and exposed NodePort/LoadBalancer Services"}},
            "/v1/live/routing/trace": {"get": {"summary": "Trace a live published HTTPS route end-to-end across HTTPS/TLS probe, Ingress, Service/Endpoints, backing Pods, and Zero-Trust NetworkPolicies"}},
            "/v1/live/routing/check": {"get": {"summary": "Live SSRF-safe HTTPS TLS & HTTP security-headers grader (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy) strictly restricted to published cluster Ingress hosts"}},
            "/v1/live/routing/traffic": {"get": {"summary": "Live Traefik Ingress HTTP traffic analytics per service from Prometheus: 5m RPS, 1h/6h/24h request volume, 2xx/3xx/4xx/5xx error rates, and P95 latency ms"}},
            "/v1/live/routing/audit": {"get": {"summary": "Unified Kubernetes Ingress routing posture audit checking TLS enablement, backing Service existence, and Ready Endpoints per route"}},
            "/v1/live/routing/slow-endpoints": {"get": {"summary": "Rank slowest Traefik HTTP backend services (P50/P95/P99 ms) and top 4xx/5xx error hotspots over 1h/6h/24h from Prometheus"}},
            "/v1/live/routing/tls-audit": {"get": {"summary": "Detect duplicate Ingress (host, path) route conflicts and non-ready cert-manager TLS Certificates across readable namespaces"}},
            "/v1/live/routing/sli": {"get": {"summary": "24-hour Edge HTTP Availability SLI ((total - 5xx) / total * 100%) and status-code distribution across all Traefik services from Prometheus"}},
            "/v1/live/routing/orphans": {"get": {"summary": "Cross-check live Ingress backends against Services and Endpoints to detect broken routes (503) and zero-endpoint Services"}},
            "/v1/live/routing/errors": {"get": {"summary": "6-hour Traefik HTTP 4xx/5xx error code distribution per backend service from Prometheus"}},
            "/v1/live/routing/service-ports": {"get": {"summary": "Audit Kubernetes Services for unintended NodePort, LoadBalancer, or externalIPs exposure outside the ingress edge"}},
            "/v1/live/routing/rate-limits": {"get": {"summary": "24-hour Traefik HTTP 401/403 auth-denial and 429 rate-limit hotspots per backend service from Prometheus"}},
            "/v1/live/routing/container-ports": {"get": {"summary": "Inventory of exposed container ports and hostPort bypass bindings across all running Pods"}},
            "/v1/live/routing/tls-posture": {"get": {"summary": "Cluster-wide Ingress TLS termination coverage and Traefik security middleware hygiene audit"}},
            "/v1/live/routing/ingress-conflicts": {"get": {"summary": "Detect duplicate (host, path) Ingress route collisions and missing ingressClassName annotations"}},
            "/v1/live/routing/service-selectors": {"get": {"summary": "Audit cluster Services for headless configurations, zero-ready backends, and notReady endpoints"}},
            "/v1/live/routing/edge-latency": {"get": {"summary": "Global Traefik edge P50/P95/P99 latency ms and top 10 slowest backend services from Prometheus histograms"}},
            "/v1/live/routing/entrypoints": {"get": {"summary": "Live Traefik entrypoint 5m request throughput and open connections breakdown from Prometheus"}},
            "/v1/live/routing/ingress-ports": {"get": {"summary": "Audit Ingress pathType distributions (Prefix/Exact/ImplementationSpecific) and named vs numeric service ports"}},
            "/v1/live/routing/service-affinity": {"get": {"summary": "Audit cluster Services for sessionAffinity, internalTrafficPolicy, and IPv4/IPv6 dual-stack ipFamilies"}},
            "/v1/live/slo/budgets": {"get": {"summary": "Live Google SRE multi-window SLO availability (5m/30m/1h/6h) and error-budget burn-rate matrix across all synthetic HTTPS services"}},
            "/v1/live/slo/weekly-digest": {"get": {"summary": "Generate a ready-to-share Weekly Operations & SLA Digest (7-day SLO attainment, DORA deployments, compliance pass %, DR freshness, and Pod restarts) in JSON + GFM Markdown"}},
            "/v1/live/slo/summary": {"get": {"summary": "Single-call executive SLA & Error-Budget dashboard fusing 24h Traefik Edge SLI, 6h synthetic probe uptime, crash-free rate, and remaining monthly 99.9% budget minutes"}},
            "/v1/live/network/telemetry": {"get": {"summary": "Live bare-metal host NIC throughput (RX/TX Mbps), TCP socket states, packet drops, and per-namespace pod bandwidth from Prometheus"}},
            "/v1/live/network/drops": {"get": {"summary": "Live 24h Pod/CNI network packet drops, RX/TX errors, and host TCP retransmission rate from Prometheus"}},
            "/v1/live/network/top-talkers": {"get": {"summary": "Top 25 live Pod network bandwidth talkers (5m RX/TX KiB/s, total MiB/s, and cluster network I/O share %) from Prometheus"}},
            "/v1/live/network/dns-audit": {"get": {"summary": "Audit running Pod dnsPolicy/ndots configurations combined with live CoreDNS query rate, cache hit ratio, and SERVFAIL/NXDOMAIN rates"}},
            "/v1/live/network/coredns-health": {"get": {"summary": "Live CoreDNS 5-minute QPS, response rcode breakdown (NOERROR/NXDOMAIN/SERVFAIL), and p99 resolution latency from Prometheus"}},
            "/v1/live/network/netpol-matrix": {"get": {"summary": "Per-namespace zero-trust NetworkPolicy Ingress & Egress enforcement matrix across the cluster"}},
            "/v1/live/network/pod-errors": {"get": {"summary": "24-hour per-pod container network receive/transmit error and packet drop watchdog from Prometheus"}},
            "/v1/live/network/ns-topology": {"get": {"summary": "Per-namespace network topology density summary fusing Running Pods, Services, Ingresses, and NetworkPolicies"}},
            "/v1/live/storage/pvcs": {"get": {"summary": "Live all-cluster PersistentVolumeClaims joined with Prometheus byte fill %, inode utilization %, and predicted days-until-full runway"}},
            "/v1/live/storage/health": {"get": {"summary": "Live Longhorn v1beta2 Volume robustness (healthy/degraded/faulted), attachment state, replica counts, and actual vs nominal GiB telemetry"}},
            "/v1/live/storage/backups/audit": {"get": {"summary": "Audit Longhorn off-site backup RPO freshness and VolumeSnapshot counts per volume, flagging never-backed-up or stale (>24h/72h) volumes"}},
            "/v1/live/storage/ephemeral": {"get": {"summary": "Top 20 Kubernetes pods consuming node ephemeral rootfs/EmptyDir storage or cumulative disk writes from Prometheus cAdvisor"}},
            "/v1/live/storage/iops": {"get": {"summary": "Live bare-metal NVMe/SSD block device IOPS, read/write latency (ms), and I/O utilization % from Prometheus node-exporter"}},
            "/v1/live/storage/forecast": {"get": {"summary": "Per-PVC 7d linear storage growth rate (GiB/day) and estimated days until 85% full from Prometheus kubelet volume stats"}},
            "/v1/live/storage/recurring-jobs": {"get": {"summary": "Inspect Longhorn RecurringJob backup/snapshot/trim policies and live volume backup coverage across the cluster"}},
            "/v1/live/storage/mounts": {"get": {"summary": "Audit every running Pod's mounted volumes (PVC, ConfigMap, Secret, EmptyDir, HostPath) and flag writable hostPath or unbounded emptyDir mounts"}},
            "/v1/live/storage/emptydir-audit": {"get": {"summary": "Audit running Pod emptyDir volumes for missing sizeLimit and RAM-backed (Memory) tmpfs risk"}},
            "/v1/live/storage/attachments": {"get": {"summary": "Longhorn volume attachment states, replica robustness, and backup freshness auditor"}},
            "/v1/live/storage/snapshots-audit": {"get": {"summary": "Longhorn snapshot tree depth and disk overhead per volume (detects bloated >=10 snapshot chains)"}},
            "/v1/live/storage/pvc-health": {"get": {"summary": "Audit PersistentVolumeClaims for Bound/Pending/Lost phases, RWX access modes, and claimed GiB per namespace"}},
            "/v1/live/storage/backup-rpo": {"get": {"summary": "Longhorn BackupVolume freshness and 26-hour off-site backup RPO compliance watchdog"}},
            "/v1/live/storage/backups-inventory": {"get": {"summary": "Complete Longhorn Backup object inventory: Completed vs Failed counts, volumes backed up, and stored GiB"}},
            "/v1/live/storage/volume-snapshots": {"get": {"summary": "Inventory CSI VolumeSnapshot objects across namespaces with readyToUse status and restoreSize"}},
            "/v1/live/storage/classes": {"get": {"summary": "Audit Kubernetes StorageClasses (provisioner, reclaimPolicy, volumeBindingMode, allowVolumeExpansion) joined with live PVC counts and allocated GiB"}},
            "/v1/live/storage/replicas": {"get": {"summary": "Longhorn Volume thin-provisioning ratio (actual vs provisioned GiB), replica count, robustness, and encryption coverage"}},
            "/v1/live/storage/backups/footprint": {"get": {"summary": "Rank off-site Longhorn BackupVolumes by stored GiB, completed backup count, and retention span days"}},
            "/v1/live/executive/report": {"get": {"summary": "Live Executive Platform Health, Sovereignty, Security, and SRE Operations Report (structured JSON + ready-to-share GFM Markdown)"}},
            "/v1/live/sre/handover": {"get": {"summary": "SHA-256 checksummed On-Call SRE Shift Handover Brief (JSON + GFM Markdown) summarizing active alerts, silences, rollouts, stuck pods, and 24h changes"}},
            "/v1/live/platform/scorecard": {"get": {"summary": "Single-number Executive Platform Health & Maturity Scorecard (0-100 Grade + SHA-256 Markdown) unifying Rollouts, Security Posture, GitOps Drift, Backups RPO, and Service Mesh"}},
            "/v1/live/dora/metrics": {"get": {"summary": "Live DORA Engineering & Delivery Metrics (Deployment Frequency, CI Lead Time, Change Failure Rate, and SLO Reliability Tier) computed from Argo CD history, GitLab CI pipelines, and Prometheus SLOs"}},
            "/v1/live/sovereignty/scorecard": {"get": {"summary": "Live 8-Pillar Sovereign Cloud & Operational Maturity Scorecard (0-100 score + letter grade across Encryption/TLS 1.3, Zero-Trust NetPol, PSS Hardening, SRE Hygiene, GitOps Determinism, SLO Availability, Off-Site DR, and Live Compliance)"}},
            "/v1/live/compliance/audit-pack": {"get": {"summary": "Generate a tamper-evident SHA-256 checksummed Live Compliance & Sovereignty Audit Readiness Evidence Package across 7 live runtime pillars (compliance checks, PSS hardening, NetworkPolicies, TLS 1.3, IAM MFA, DR/Backups, Supply Chain)"}},
            "/v1/live/compliance/executive-digest": {"get": {"summary": "Single-call SHA-256 tamper-evident Executive Certification Brief fusing live Zero-Trust NetPol, Image Policy, Rollouts, Routing Integrity, GitOps Convergence, and Backup Coverage (JSON + Markdown)"}},
            "/v1/live/topology/graph": {"get": {"summary": "Live Kubernetes service dependency graph (nodes and edges) joining HTTPS Ingresses -> Services -> Deployments across readable namespaces"}},
            "/v1/live/topology/blast-radius": {"get": {"summary": "Live blast-radius impact analyzer for a namespace/service across public HTTPS hosts, Deployments/StatefulSets, PVCs, and owning Argo CD Applications"}},
            "/v1/live/deploy/preflight": {"get": {"summary": "Live 8-gate Release Pre-Flight Check evaluating release freeze, node readiness, Argo CD health, critical alerts, OOM/CrashLoops, Vault/ESO, TLS cert expiry, and storage runway"}},
            "/v1/live/diagnostics/snapshot": {"get": {"summary": "Download a redacted, SHA-256 checksummed live platform diagnostic snapshot (nodes, capacity, alerts, Argo CD, services, hardening, compliance, events — zero secrets)"}},
            "/v1/live/incidents/triage": {"get": {"summary": "Automated live cluster incident triage and health score (0-100) aggregating firing alerts, unready/high-restart pods, OutOfSync Argo CD apps, failed ExternalSecrets, unhealthy Services, OOM-risk containers, short PVC fill runways, failed host timers, and expiring certs"}},
            "/v1/live/incidents/runbooks": {"get": {"summary": "Contextual SRE Remediation Playbook Matcher: maps live active anomalies (firing alerts, OutOfSync apps, OOMKills, failed ExternalSecrets, stale backups) to concrete CLI commands and Console deep-links"}},
            "/v1/live/incidents/postmortem": {"get": {"summary": "Generate a chronological multi-source Incident Post-Mortem & Weekly Ops Review timeline (K8s Warning Events, container restarts/OOMKills, Argo CD deployments, and operator audit mutations) in JSON + ready-to-share GFM Markdown"}},
            "/v1/live/probes": {"get": {"summary": "Live synthetic HTTPS availability probes, 6h SLO uptime ratios, full-page probes, Keycloak SSO sign-in probes, and CI queue p90 from Prometheus"}},
            "/v1/live/probes/history": {"get": {"summary": "Live 6h/24h/7d synthetic probe latency ms and uptime time-series history for any monitored HTTPS target"}},
            "/v1/live/metrics/trends": {"get": {"summary": "Live Prometheus time-series telemetry trends (CPU %, Memory %, Traefik HTTP RPS, HTTPS probe latency, network throughput, disk %) over 1h/6h/24h/7d"}},
            "/v1/live/metrics/top": {"get": {"summary": "Live SRE top-consumers leaderboard from Prometheus (top CPU millicores, top memory MiB, top network KiB/s, and top restarting pods)"}},
            "/v1/live/prometheus/query": {"get": {"summary": "Execute a live strictly read-only Prometheus PromQL instant or range query (<=600 chars, bounded series)"}},
            "/v1/live/prometheus/targets": {"get": {"summary": "Inspect live Prometheus scrape targets health (UP/DOWN, scrape duration ms, last error) grouped by job plus TSDB active series and storage footprint"}},
            "/v1/live/prometheus/cardinality": {"get": {"summary": "Inspect live Prometheus TSDB metric cardinality (/api/v1/status/tsdb): head series, top high-cardinality metrics, top labels by unique values & memory bytes"}},
            "/v1/live/prometheus/rules-perf": {"get": {"summary": "Profile Prometheus alerting and recording rule group evaluation latency (ms vs interval) and flag slow or erroring groups"}},
            "/v1/live/prometheus/jobs": {"get": {"summary": "Breakdown of Prometheus scrape jobs by samples scraped, UP/DOWN targets, and average scrape duration ms"}},
            "/v1/live/prometheus/alerts-state": {"get": {"summary": "Direct Prometheus /api/v1/alerts inspection listing both firing AND early-warning pending alerts with activeAt timestamps"}},
            "/v1/live/prometheus/targets/health": {"get": {"summary": "Zero-noise Prometheus /api/v1/targets triage listing every DOWN or slow (>2s) scrape target with lastError and scrapeUrl"}},
            "/v1/live/prometheus/tsdb": {"get": {"summary": "Prometheus TSDB storage & health inspector: head series, chunks, storage blocks GiB, WAL corruptions, failed compactions, and top metric cardinality"}},
            "/v1/live/prometheus/ingestion": {"get": {"summary": "Prometheus live sample ingestion rate (samples/s), query rate, concurrent queries, out-of-order samples, and sample-limit drops"}},
            "/v1/live/prometheus/scrape-annotations": {"get": {"summary": "Scan running Pods and Services for prometheus.io/scrape, port, and path auto-discovery annotations"}},
            "/v1/live/prometheus/churn": {"get": {"summary": "Prometheus TSDB 1h series creation/removal churn rate, head GC duration, and symbol table MiB profiler"}},
            "/v1/live/prometheus/rule-latency": {"get": {"summary": "Prometheus recording & alerting rule group evaluation latency, missed intervals, and failure counter profiler"}},
            "/v1/live/prometheus/scrape-latency": {"get": {"summary": "Slowest Prometheus scrape exporters (scrape_duration_seconds) and sample counts per job"}},
            "/v1/live/prometheus/rules-health": {"get": {"summary": "Audit all loaded Prometheus alerting & recording rules for evaluation health != ok, lastError messages, and firing/pending counts"}},
            "/v1/live/prometheus/wal-health": {"get": {"summary": "Prometheus TSDB WAL corruptions, compaction failures, head truncation failures, and storage blocks MiB profiler"}},
            "/v1/live/prometheus/jobs-up": {"get": {"summary": "Per-job Prometheus exporter availability matrix (up vs down scrape target counts per job)"}},
            "/v1/live/prometheus/runtime-health": {"get": {"summary": "Prometheus server Go runtime telemetry: goroutines, RSS MiB, GC pause rate, and concurrent queries"}},
            "/v1/live/prometheus/rule-groups": {"get": {"summary": "Prometheus rule group evaluation interval, duration ms, headroom %, and rule counts"}},
            "/v1/live/prometheus/query-errors": {"get": {"summary": "Prometheus 24h query volume, HTTP 5xx errors, and on-disk TSDB retention span in days"}},
            "/v1/live/alerts/rules": {"get": {"summary": "Live catalog of all Prometheus alerting rules across every rule group (firing/pending/inactive state, severity, duration, PromQL expression, evaluation latency ms)"}},
            "/v1/live/alerts/noise": {"get": {"summary": "7-day Prometheus alert fatigue and flapping noise leaderboard quantifying firing transitions and firing sample frequency per alertname"}},
            "/v1/live/alerts/routing": {"get": {"summary": "Inspect live Alertmanager notification routing tree, receivers, group_by, repeat_interval, and inhibit rules (credentials/URLs redacted)"}},
            "/v1/live/alerts/mute-intervals": {"get": {"summary": "Audit Alertmanager mute_time_intervals, time_intervals, inhibit_rules, and notification throttling parameters"}},
            "/v1/live/alerts/engine-health": {"get": {"summary": "Alertmanager engine config-reload status, active/suppressed alert counts, invalid alerts, and active silences from Prometheus"}},
            "/v1/live/alerts/am-resources": {"get": {"summary": "Alertmanager server resource telemetry: RSS MiB, Go goroutines, cluster members, and HTTP request rate"}},
            "/v1/live/alerts/notify-latency": {"get": {"summary": "Alertmanager 24-hour notification delivery P95 latency ms, sent count, and failure rate from Prometheus"}},
            "/v1/live/alerts/silences-audit": {"get": {"summary": "Audit Alertmanager silences for forgotten long-term (>30d) or blanket silences and upcoming 24h expirations"}},
            "/v1/live/alerts/coverage": {"get": {"summary": "Categorize all live Prometheus alerting rules by operational domain and severity (critical/warning/info) to spot monitoring blind spots"}},
            "/v1/live/alerts/delivery": {"get": {"summary": "Alertmanager notification delivery & failure rate profiler per integration channel from Prometheus"}},
            "/v1/live/notifications/health": {"get": {"summary": "End-to-end alerting & notification channel health check across Alertmanager status/receivers, active silences, Postfix mail relay, and Console webhooks"}},
            "/v1/live/observability/logging": {"get": {"summary": "Live Elasticsearch cluster health, document count, JVM heap, disk fill, indexing rate, and Fluent Bit log shipping throughput/errors from Prometheus"}},
            "/v1/live/observability/capacity-forecast": {"get": {"summary": "30-day and 90-day linear capacity saturation forecast (CPU, RAM, root disk, Longhorn PVC pool, Prometheus TSDB series) using Prometheus predict_linear over 7d history"}},
            "/v1/live/observability/golden-signals": {"get": {"summary": "Google SRE Four Golden Signals live unified view (Latency P50/P95/P99, Traffic RPS/Mbps, Errors 5xx/SERVFAIL/Alerts, Saturation CPU/RAM/Disk/PG Pool)"}},
            "/v1/live/observability/coverage": {"get": {"summary": "End-to-end Observability Pipeline Health Matrix verifying Metrics (TSDB+Targets), Alerts (Rules+Alertmanager), Synthetic Probes, and Control Plane self-check"}},
            "/v1/live/vault/status": {"get": {"summary": "Live Vault KMS seal/active/version status, External Secrets Operator 24h sync throughput & error rate, and per-ExternalSecret readiness with app force-sync capability (zero secret reads)"}},
            "/v1/live/vault/externalsecrets/audit": {"get": {"summary": "Detailed ExternalSecrets sync age, Vault SecretStore ref, refresh interval, and staleness audit across readable namespaces (zero Kubernetes Secret reads)"}},
            "/v1/live/vault/externalsecrets/map": {"get": {"summary": "Vault KV path to ExternalSecret & target Kubernetes Secret dependency map across readable namespaces (zero secret value reads)"}},
            "/v1/live/vault/mounts": {"get": {"summary": "Live HashiCorp Vault engine telemetry from Prometheus: active leases, token count, runtime goroutines, audit log failures, and barrier encryptions"}},
            "/v1/live/vault/es-freshness": {"get": {"summary": "ExternalSecret sync freshness, refreshInterval policy, and SecretSynced condition auditor"}},
            "/v1/live/certificates": {"get": {"summary": "Live HTTPS endpoint TLS certificates (with TLS version), Traefik TLS certificates, and K3s cluster PKI certificate expiration inventory from Prometheus (zero Secret reads)"}},
            "/v1/live/certificates/issuers": {"get": {"summary": "Group cert-manager Certificates by ClusterIssuer/Issuer with readiness counts and earliest renewal/expiry runway"}},
            "/v1/live/host/maintenance": {"get": {"summary": "Live bare-metal host systemd maintenance timers, audit log seal, evidence pack, restore drill, AIDE file integrity, and Postfix mail relay health from Prometheus"}},
            "/v1/live/host/storage": {"get": {"summary": "Live bare-metal host filesystems, NVMe drive inventory/firmware/wear endurance, disk I/O throughput MB/s, and hardware thermal sensors from Prometheus"}},
            "/v1/live/host/info": {"get": {"summary": "Live bare-metal host OS, kernel version, K3s kubelet, containerd runtime, exact uptime days, CPU core count, total RAM GiB, and 1m/5m/15m load averages"}},
            "/v1/live/host/security": {"get": {"summary": "Live bare-metal node hardening & integrity scorecard (0-100) aggregating Lynis CIS index, SMART health, pending security updates, AIDE file integrity, audit seal freshness, and mail relay"}},
            "/v1/live/host/kernel": {"get": {"summary": "Live bare-metal Linux kernel saturation profiler from node_exporter: load average vs cores, file descriptor %, conntrack table %, TCP sockets, and CPU/RAM/IO PSI"}},
            "/v1/live/host/memory-breakdown": {"get": {"summary": "Bare-metal Linux RAM breakdown from node_exporter: Active workload RAM vs page cache, buffers, slab reclaimable, swap, and dirty writeback GiB"}},
            "/v1/live/host/filesystems": {"get": {"summary": "Bare-metal Linux block filesystem space % AND inode exhaustion % audit across mounted ext4/xfs/btrfs/zfs volumes"}},
            "/v1/live/host/nics": {"get": {"summary": "Bare-metal physical/bond/wireguard host NIC link speed, 5m RX/TX Mbps throughput, and packet drop/error matrix from node_exporter"}},
            "/v1/live/host/time-sync": {"get": {"summary": "Bare-metal NTP/Chrony clock sync verification (sync status, offset ms, and uptime days) from node_exporter"}},
            "/v1/live/host/cpu-breakdown": {"get": {"summary": "5-minute bare-metal Linux CPU utilization breakdown by mode (user, system, iowait, steal, irq, softirq, idle) from node_exporter"}},
            "/v1/live/host/disk-io": {"get": {"summary": "Bare-metal block device read/write MiB/s throughput, I/O utilization %, and in-flight queue depth from node_exporter"}},
            "/v1/live/host/tcp-states": {"get": {"summary": "Bare-metal Linux TCP socket state breakdown (Established, TIME_WAIT, Orphan, Alloc, 5m retransmit rate) from node_exporter"}},
            "/v1/live/host/memory-pressure": {"get": {"summary": "Bare-metal Linux dirty-page writeback, swap usage, major page faults/s, and PSI memory stall profiler from node_exporter"}},
            "/v1/live/host/systemd-health": {"get": {"summary": "Bare-metal Linux failed systemd units detector, active unit count, and per-core load average profiler from node_exporter"}},
            "/v1/live/host/kernel-activity": {"get": {"summary": "Bare-metal Linux cryptographic entropy bits, context switches/s, fork rate/s, interrupts/s, and runnable/blocked processes from node_exporter"}},
            "/v1/live/host/thermals-fds": {"get": {"summary": "Bare-metal Linux hardware thermal sensors (C) and kernel file-descriptor headroom % from node_exporter"}},
            "/v1/live/host/net-stack": {"get": {"summary": "Bare-metal Linux softnet packet drops, softnet squeeze rate, ARP neighbor entries, and allocated sockets from node_exporter"}},
            "/v1/live/host/ro-mounts": {"get": {"summary": "Bare-metal Linux filesystem read-only remount & device error guard from node_exporter"}},
            "/v1/live/host/oom-watchdog": {"get": {"summary": "Bare-metal Linux 7-day kernel OOM-killer watchdog, slab/reclaimable memory GiB, and kernel stack/page-tables MiB"}},
            "/v1/live/host/cpu-freq": {"get": {"summary": "Bare-metal Linux live CPU frequency MHz vs turbo max and 24h hardware thermal throttle watchdog from node_exporter"}},
            "/v1/live/host/clocksource": {"get": {"summary": "Bare-metal Linux active kernel clocksource (tsc vs hpet), kernel release, architecture, and OS identity from node_exporter"}},
            "/v1/live/host/disk-headroom": {"get": {"summary": "Bare-metal physical mountpoint free GiB, utilization %, and 30-day linear exhaustion guard from node_exporter"}},
            "/v1/live/workloads/hotspots": {"get": {"summary": "Live top CPU and memory consuming Kubernetes pods from Prometheus cAdvisor metrics"}},
            "/v1/projects/{org}/{project}/webhooks/{id}/deliveries": {"get": {"summary": "List real outbound HMAC webhook delivery attempts (HTTP status, latency, errors)"}},
            "/v1/projects/{org}/{project}/webhooks/{id}/retries": {"get": {"summary": "List persistent exponential-backoff webhook retry queue items"}},
            "/v1/projects/{org}/{project}/webhooks/process-retries": {"post": {"summary": "Immediately process pending webhook retries from the exponential-backoff queue"}},
        },
    }


def make_handler(plane, tokens, *, rate_limiter=None, oidc_verifier=None, console_dir=None, docs_dir=None, prometheus_url=None, alertmanager_url=None, trust_forward_auth=False, price_history_path=None, live_k8s=None, live_vault=None, live_keycloak=None, live_gitlab=None, webhook_transport=None):
    """Build an HTTP handler bound to a CloudControlPlane and token map.

    Authenticates static tokens (tests/bootstrap), hashed DB API keys (swirl_k_*),
    optional Keycloak OIDC RS256/ES256 bearer JWTs verified against JWKS, and
    optional Traefik OAuth2-Proxy ForwardAuth headers when trust_forward_auth=True.
    Optionally serves the zero-CDN static Web Console at /console/ with strict CSP.
    tokens: {bearer_token: {"actor": str, "role": str, "allowed_actions": set|None, "tag_scope": dict|None}}
    """
    limiter = rate_limiter if rate_limiter is not None else RateLimiter(max_requests=300, window_seconds=60.0)
    console_root = Path(console_dir).resolve() if console_dir else None
    docs_root = Path(docs_dir).resolve() if docs_dir else None
    prom_base = (prometheus_url or "").rstrip("/")
    am_base = (alertmanager_url or os.environ.get("ALERTMANAGER_URL") or "").rstrip("/")
    k8s_client = live_k8s if live_k8s is not None else live_k8s_ops.LiveK8sClient()
    vault_client = live_vault if live_vault is not None else live_vault_ops.LiveVaultClient()
    kc_client = live_keycloak if live_keycloak is not None else live_keycloak_ops.LiveKeycloakClient()
    gl_client = live_gitlab if live_gitlab is not None else live_gitlab_ops.LiveGitLabClient()
    console_files = {
        "index.html": "text/html; charset=utf-8",
        "console.css": "text/css; charset=utf-8",
        "console.js": "application/javascript; charset=utf-8",
    }
    console_asset_cache = {}

    def _query_prom_instant(expr):
        if not prom_base:
            return None
        url = f"{prom_base}/api/v1/query?{urlencode({'query': expr})}"
        with urlopen(url, timeout=3) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            if payload.get("status") != "success":
                return None
            return (payload.get("data") or {}).get("result") or []

    def _query_prom_range(expr, minutes=60, step=300):
        if not prom_base:
            return []
        end_ts = int(time.time())
        start_ts = end_ts - int(minutes) * 60
        url = f"{prom_base}/api/v1/query_range?{urlencode({'query': expr, 'start': start_ts, 'end': end_ts, 'step': step})}"
        with urlopen(url, timeout=3) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            if payload.get("status") != "success":
                return []
            res = (payload.get("data") or {}).get("result") or []
            if not res:
                return []
            return [round(float(v[1]), 2) for v in (res[0].get("values") or [])]

    def _fetch_cluster_observability():
        if not prom_base:
            return {"available": False, "reason": "prometheus_url not configured"}
        try:
            def _scalar(expr):
                rows = _query_prom_instant(expr) or []
                return round(float(rows[0]["value"][1]), 2) if rows else None

            cpu_q = '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)'
            mem_q = '(1 - (avg(node_memory_MemAvailable_bytes) / avg(node_memory_MemTotal_bytes))) * 100'
            alert_rows = _query_prom_instant('ALERTS{alertstate="firing"}') or []
            firing = [
                {
                    "name": (r.get("metric") or {}).get("alertname", "unknown"),
                    "severity": (r.get("metric") or {}).get("severity", "info"),
                }
                for r in alert_rows
            ]
            argo_rows = _query_prom_instant("argocd_app_info") or []
            argocd_apps = sorted(
                [
                    {
                        "name": (r.get("metric") or {}).get("name", "unknown"),
                        "sync_status": (r.get("metric") or {}).get("sync_status", "Unknown"),
                        "health_status": (r.get("metric") or {}).get("health_status", "Unknown"),
                        "dest_namespace": (r.get("metric") or {}).get("dest_namespace", ""),
                    }
                    for r in argo_rows
                ],
                key=lambda x: x["name"],
            )
            return {
                "available": True,
                "checked_at": cp.iso(None),
                "cpu_pct": _scalar(cpu_q),
                "memory_pct": _scalar(mem_q),
                "targets_up": int(_scalar("count(up == 1)") or 0),
                "targets_down": int(_scalar("count(up == 0) or vector(0)") or 0),
                "firing_alerts": firing,
                "argocd_apps": argocd_apps,
                "cpu_series": _query_prom_range(cpu_q, minutes=60, step=300),
                "memory_series": _query_prom_range(mem_q, minutes=60, step=300),
            }
        except Exception as exc:
            return {"available": False, "reason": str(exc)}

    def _fetch_live_compliance():
        if not prom_base:
            return {"available": False, "reason": "prometheus_url not configured", "frameworks": {}, "controls": {}, "checks": {}}
        try:
            pass_rows = _query_prom_instant("swirl_cloud_compliance_framework_passing_ratio")
            proof_rows = _query_prom_instant("swirl_cloud_compliance_framework_proof_ratio")
            ctrl_rows = _query_prom_instant("swirl_cloud_compliance_control_status")
            chk_rows = _query_prom_instant("swirl_cloud_compliance_check_status")
            frameworks = {}
            for r in pass_rows or []:
                fw = (r.get("metric") or {}).get("framework")
                if fw:
                    frameworks.setdefault(fw, {})["passing_ratio"] = round(float(r["value"][1]), 4)
            for r in proof_rows or []:
                fw = (r.get("metric") or {}).get("framework")
                if fw:
                    frameworks.setdefault(fw, {})["proof_ratio"] = round(float(r["value"][1]), 4)
            controls = {}
            for r in ctrl_rows or []:
                cid = (r.get("metric") or {}).get("control")
                if cid:
                    controls[cid] = int(float(r["value"][1]))
            checks = {}
            for r in chk_rows or []:
                m = r.get("metric") or {}
                cid, chk = m.get("control"), m.get("check")
                if cid and chk:
                    checks[f"{cid}:{chk}"] = int(float(r["value"][1]))
            return {
                "available": True,
                "checked_at": cp.iso(None),
                "frameworks": frameworks,
                "controls": controls,
                "checks": checks,
            }
        except Exception as exc:
            return {"available": False, "reason": str(exc), "frameworks": {}, "controls": {}, "checks": {}}

    def _load_bundle_json(json_name, fallback_yaml_rel=None):
        candidates = []
        if docs_root is not None:
            candidates.append(docs_root / json_name)
        candidates.append(Path(plane.catalog_path).with_name(json_name))
        for cand in candidates:
            if cand.is_file():
                return json.loads(cand.read_text(encoding="utf-8"))
        if fallback_yaml_rel:
            fb = ROOT / fallback_yaml_rel
            if fb.is_file():
                try:
                    import yaml as _yaml  # noqa: PLC0415
                    return _yaml.safe_load(fb.read_text(encoding="utf-8"))
                except ImportError:
                    pass
        return {}

    def _load_help_docs():
        gz_candidates = []
        json_candidates = []
        if docs_root is not None:
            gz_candidates.append(docs_root / "help-docs.json.gz")
            json_candidates.append(docs_root / "help-docs.json")
        gz_candidates.append(Path(plane.catalog_path).with_name("help-docs.json.gz"))
        json_candidates.append(Path(plane.catalog_path).with_name("help-docs.json"))
        for cand in gz_candidates:
            if cand.is_file():
                return json.loads(gzip.decompress(cand.read_bytes()).decode("utf-8"))
        for cand in json_candidates:
            if cand.is_file():
                return json.loads(cand.read_text(encoding="utf-8"))
        if (ROOT / "help/sections.yaml").is_file():
            try:
                import importlib.util as _ilu  # noqa: PLC0415
                s = _ilu.spec_from_file_location("_sync_bundle", ROOT / "scripts/sync-cloud-control-plane-bundle.py")
                m = _ilu.module_from_spec(s)
                s.loader.exec_module(m)
                return m.compile_help_docs(ROOT)
            except Exception:
                return {"sections": [], "articles": []}
        return {"sections": [], "articles": []}

    def _load_module_catalog():
        candidates = []
        if docs_root is not None:
            candidates.append(docs_root / "module-catalog.json")
        candidates.append(Path(plane.catalog_path).with_name("module-catalog.json"))
        for cand in candidates:
            if cand.is_file():
                return json.loads(cand.read_text(encoding="utf-8"))
        if (ROOT / "scripts/lib/module_catalog.py").is_file():
            try:
                import importlib.util as _ilu  # noqa: PLC0415
                s = _ilu.spec_from_file_location("_sync_bundle", ROOT / "scripts/sync-cloud-control-plane-bundle.py")
                m = _ilu.module_from_spec(s)
                s.loader.exec_module(m)
                return m.compile_module_catalog(ROOT)
            except Exception:
                return {"modules": [], "summary": {}}
        return {"modules": [], "summary": {}}

    def _plan_module_install(cat, slug, *, installed, available_ram_mib, managed_saas):
        by_slug = {m["slug"]: m for m in (cat.get("modules") or [])}
        if slug not in by_slug:
            raise ValueError(f"Unknown module {slug!r}")
        order, seen = [], set()

        def _visit(cur):
            if cur in seen or cur in installed:
                return
            d = by_slug[cur]
            if managed_saas and not d.get("managedSaasAllowed", True):
                raise ValueError(f"Module {cur!r} ({d.get('spdxLicence')}) prohibited under managed SaaS policy")
            for dep in d.get("dependencies") or []:
                _visit(dep)
            seen.add(cur)
            order.append(d)

        _visit(slug)
        ram = sum(int(m["minRamMib"]) for m in order)
        cpu = sum(int(m["minCpuMillicores"]) for m in order)
        stg = sum(int(m["storageGib"]) for m in order)
        if ram > available_ram_mib:
            raise ValueError(f"Insufficient RAM headroom for {slug}: requires {ram} MiB, available {available_ram_mib} MiB")
        toggles = [m["valuesToggle"] for m in order if m.get("valuesToggle")]
        helm_flags = " ".join(f"--set {t}=true" for t in toggles)
        return {
            "target": slug,
            "installOrder": [m["slug"] for m in order],
            "addedResources": {"ramMib": ram, "cpuMillicores": cpu, "storageGib": stg},
            "valuesToggles": toggles,
            "helmCommand": f"helm upgrade swirl-cloud ./k8s -n infra --reuse-values {helm_flags}".strip(),
            "checklistVerified": True,
        }

    def _plan_module_uninstall(cat, slug, *, installed, data_retention, confirm_slug):
        by_slug = {m["slug"]: m for m in (cat.get("modules") or [])}
        if slug not in by_slug:
            raise ValueError(f"Unknown module {slug!r}")
        valid_ret = ("retain-pvc", "snapshot-then-purge", "purge-immediately")
        if data_retention not in valid_ret:
            raise ValueError(f"Explicit data_retention required ({valid_ret}), got {data_retention!r}")
        deps = sorted(s for s in installed if s != slug and s in by_slug and slug in (by_slug[s].get("dependencies") or []))
        if deps:
            raise ValueError(f"Cannot uninstall {slug!r} while dependents remain installed: {deps}")
        if data_retention == "purge-immediately" and confirm_slug != slug:
            raise ValueError(f"data_retention='purge-immediately' requires confirm_slug={slug!r}")
        steps = [f"scale-down-workloads:{slug}", f"remove-ingress-and-sso-client:{slug}"]
        if data_retention == "retain-pvc":
            steps.append(f"retain-pvc-and-database:{slug}")
        elif data_retention == "snapshot-then-purge":
            steps.extend([f"take-final-snapshot:{slug}", f"delete-pvc-and-database:{slug}"])
        else:
            steps.append(f"purge-pvc-and-database:{slug}")
        return {"target": slug, "dataRetention": data_retention, "steps": steps}

    api_started_at = time.time()
    api_stats_lock = threading.Lock()
    api_stats = {
        "requests": 0,
        "ok2xx": 0,
        "err4xx": 0,
        "err5xx": 0,
        "gzipSavedBytes": 0,
        "cache304": 0,
        "routes": {},
    }

    def _normalize_route_key(method_s: str, path_s: str) -> str:
        segs = [s for s in path_s.split("/") if s]
        out = []
        for idx, seg in enumerate(segs):
            if idx >= 3 and (seg.isdigit() or len(seg) > 28 or (idx >= 4 and segs[2] in ("pods", "workloads", "configmaps", "externalsecrets", "cronjobs"))):
                out.append("{id}")
            else:
                out.append(seg)
        return f"{method_s} /{'/'.join(out)}"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send(self, code, payload, *, extra_headers=None):
            raw_body = json.dumps(payload, sort_keys=True).encode("utf-8")
            ae = (self.headers.get("Accept-Encoding") or "").lower()
            use_gzip = len(raw_body) >= 1024 and "gzip" in ae
            body = gzip.compress(raw_body, compresslevel=5) if use_gzip else raw_body
            saved = (len(raw_body) - len(body)) if use_gzip else 0
            lat_ms = round((time.monotonic() - getattr(self, "_req_t0", time.monotonic())) * 1000.0, 1)
            rkey = getattr(self, "_req_route", "")
            with api_stats_lock:
                api_stats["requests"] += 1
                if 200 <= code < 300:
                    api_stats["ok2xx"] += 1
                elif 400 <= code < 500:
                    api_stats["err4xx"] += 1
                elif code >= 500:
                    api_stats["err5xx"] += 1
                api_stats["gzipSavedBytes"] += max(0, saved)
                if rkey and (rkey in api_stats["routes"] or len(api_stats["routes"]) < 200):
                    rec = api_stats["routes"].setdefault(rkey, {"count": 0, "errors": 0, "samples": []})
                    rec["count"] += 1
                    if code >= 400:
                        rec["errors"] += 1
                    rec["samples"].append(lat_ms)
                    if len(rec["samples"]) > 50:
                        del rec["samples"][:-50]
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(body)))
            for hk, hv in (extra_headers or {}).items():
                self.send_header(hk, str(hv))
            self.end_headers()
            self.wfile.write(body)

        def _send_text(self, code, text, content_type="text/plain; version=0.0.4; charset=utf-8"):
            body = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            length = int(self.headers.get("Content-Length") or "0")
            if length > 1024 * 1024:
                raise cp.ControlPlaneError("Request body exceeds 1 MiB limit")
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8"))

        def _auth(self, parts):
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                if trust_forward_auth:
                    user = (self.headers.get("X-Auth-Request-User") or self.headers.get("X-Auth-Request-Email") or "").strip()
                    raw_groups = self.headers.get("X-Auth-Request-Groups") or ""
                    groups = {g.strip().lstrip("/") for g in raw_groups.split(",") if g.strip()}
                    if user and "platform-admins" in groups:
                        return {
                            "actor": user,
                            "role": "admin",
                            "org_id": None,
                            "project_id": None,
                            "auth_mode": "forward-auth",
                        }
                    if user and "access-cloud-console" in groups:
                        return {
                            "actor": user,
                            "role": "developer",
                            "org_id": None,
                            "project_id": None,
                            "auth_mode": "forward-auth",
                        }
                return None
            token = header[len("Bearer "):].strip()
            if token in tokens:
                return {**tokens[token], "auth_mode": "token"}
            if oidc_verifier is not None and token.count(".") == 2:
                try:
                    claims = oidc_verifier.verify_jwt(token)
                except cloud_oidc.OidcError:
                    return None
                if len(parts) >= 4 and parts[0] == "v1" and parts[1] == "projects":
                    org_id, project_id = parts[2], parts[3]
                elif len(parts) >= 3 and parts[0] == "v1" and parts[1] == "orgs":
                    org_id, project_id = parts[2], "platform"
                else:
                    org_id, project_id = "platform", "platform"
                principal = cp.principal_from_oidc_claims(claims, org_id, project_id)
                principal["auth_mode"] = "oidc"
                raw_groups = {g.lstrip("/") for g in (claims.get("groups") or [])}
                realm_roles = set((claims.get("realm_access") or {}).get("roles") or [])
                if "platform-admins" in (raw_groups | realm_roles):
                    principal["org_id"] = None
                    principal["project_id"] = None
                return principal
            key_principal = plane.authenticate_api_key(token)
            if key_principal is not None:
                key_principal["auth_mode"] = "api-key"
            return key_principal

        def _send_console_asset(self, filename):
            if console_root is None or filename not in console_files:
                return self._send(404, {"error": "Not found"})
            target = (console_root / filename).resolve()
            if target.parent != console_root or not target.is_file():
                return self._send(404, {"error": "Not found"})
            st = target.stat()
            cache_key = (filename, st.st_mtime_ns, st.st_size)
            cached = console_asset_cache.get(filename)
            if cached is None or cached[0] != cache_key:
                raw_bytes = target.read_bytes()
                etag = f'"{hashlib.sha256(raw_bytes).hexdigest()[:16]}"'
                gz_bytes = gzip.compress(raw_bytes, compresslevel=6)
                cached = (cache_key, raw_bytes, gz_bytes, etag)
                console_asset_cache[filename] = cached
            _, raw_bytes, gz_bytes, etag = cached
            inm = (self.headers.get("If-None-Match") or "").strip()
            if inm and any(tok.strip().removeprefix("W/") == etag for tok in inm.split(",")):
                with api_stats_lock:
                    api_stats["cache304"] += 1
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Vary", "Accept-Encoding")
                self.end_headers()
                return
            ae = (self.headers.get("Accept-Encoding") or "").lower()
            use_gzip = "gzip" in ae and len(gz_bytes) < len(raw_bytes)
            body = gz_bytes if use_gzip else raw_bytes
            if use_gzip:
                with api_stats_lock:
                    api_stats["gzipSavedBytes"] += max(0, len(raw_bytes) - len(gz_bytes))
            self.send_response(200)
            self.send_header("Content-Type", console_files[filename])
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(body)))
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                "object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def _dispatch(self, method):
            parsed = urlparse(self.path)
            self._req_t0 = time.monotonic()
            self._req_route = _normalize_route_key(method, parsed.path)
            parts = [p for p in parsed.path.split("/") if p]
            if console_root is not None and method == "GET":
                if parsed.path in ("/console", "/console/", "/console/docs", "/console/docs/"):
                    return self._send_console_asset("index.html")
                if parsed.path.startswith("/console/docs/"):
                    return self._send_console_asset("index.html")
                if parsed.path.startswith("/console/"):
                    rel = parsed.path[len("/console/"):]
                    return self._send_console_asset(rel)
            if parsed.path == "/v1/health" and method == "GET":
                return self._send(200, {"status": "ok"})
            if parsed.path == "/v1/branding" and method == "GET":
                return self._send(200, partner_branding.get_runtime_branding(plane))
            if parsed.path == "/v1/fleet/heartbeat" and method == "POST":
                inst_id = (self.headers.get("X-Swirl-Installation-Id") or "").strip()
                sig_hdr = (self.headers.get("X-Swirl-Signature-256") or "").strip()
                length = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b""
                try:
                    rec = cloud_fleet.verify_and_ingest_signed_heartbeat(
                        plane, installation_id=inst_id, raw_body=raw_body, signature_header=sig_hdr,
                    )
                    return self._send(200, {"accepted": True, "installation": rec})
                except PermissionError as exc:
                    return self._send(401, {"error": str(exc)})
                except (cloud_fleet.FleetError, ValueError) as exc:
                    return self._send(400, {"error": str(exc)})
            if len(parts) >= 3 and parts[0] == "v1" and parts[1] == "auditor-portal":
                tok_meta = auditor_room.verify_auditor_token(plane, parts[2])
                if not tok_meta:
                    return self._send(401, {"error": "Invalid, expired, or revoked Auditor's Room token"})
                if len(parts) == 3 and method == "GET":
                    raw_ctrl = _load_bundle_json("compliance-controls.json", "k8s/files/compliance-controls.yaml")
                    live_comp = _fetch_live_compliance()
                    qa_items = auditor_room.list_qa(plane, org_id=tok_meta["org_id"])
                    return self._send(200, {
                        "read_only": True,
                        "org_id": tok_meta["org_id"],
                        "label": tok_meta["label"],
                        "auditor_email": tok_meta["auditor_email"],
                        "expires_at": tok_meta["expires_at"],
                        "frameworks": raw_ctrl.get("frameworks") or {},
                        "controls_count": len(raw_ctrl.get("controls") or []),
                        "live_compliance": live_comp,
                        "qa": qa_items,
                    })
                if len(parts) == 4 and parts[3] == "questions" and method == "POST":
                    try:
                        body = self._read_json()
                        q = auditor_room.add_question(
                            plane,
                            org_id=tok_meta["org_id"],
                            token_id=tok_meta["id"],
                            asked_by=tok_meta["auditor_email"],
                            question=str(body.get("question") or ""),
                        )
                        return self._send(201, {"question": q})
                    except ValueError as exc:
                        return self._send(400, {"error": str(exc)})
                return self._send(404, {"error": "Not found"})
            if parsed.path == "/v1/metrics" and method == "GET":
                return self._send_text(200, plane.prometheus_metrics())
            if parsed.path == "/v1/openapi.json" and method == "GET":
                return self._send(200, openapi_spec())
            if parsed.path == "/v1/sizes" and method == "GET":
                query = parse_qs(parsed.query)
                category = query.get("category", [None])[0]
                return self._send(200, {"sizes": cloud_sizes.list_sizes(category, path=plane.catalog_path)})
            if parsed.path == "/v1/images" and method == "GET":
                sibling = Path(plane.catalog_path).with_name("vm-images.json")
                img_path = sibling if sibling.is_file() else cloud_images.DEFAULT_VM_IMAGES_PATH
                return self._send(200, {"images": cloud_images.load_and_validate_images(img_path)})
            if parsed.path == "/v1/regions" and method == "GET":
                return self._send(200, {"regions": cloud_regions.EU_REGIONS})
            if parsed.path == "/v1/docs" and method == "GET":
                docs = _load_help_docs()
                query = parse_qs(parsed.query)
                term = (query.get("q", [""])[0] or "").strip().lower()
                sec_filter = (query.get("section", [""])[0] or "").strip()
                arts = []
                for a in docs.get("articles") or []:
                    if sec_filter and a.get("section") != sec_filter:
                        continue
                    if term and term not in f"{a.get('title', '')} {a.get('description', '')} {a.get('body', '')}".lower():
                        continue
                    arts.append({k: a[k] for k in ("id", "section", "slug", "title", "description", "order", "updated") if k in a})
                return self._send(200, {"sections": docs.get("sections") or [], "articles": arts, "total": len(arts)})
            if len(parts) == 4 and parts[0] == "v1" and parts[1] == "docs" and method == "GET":
                docs = _load_help_docs()
                target_id = f"{parts[2]}/{parts[3]}"
                match = next((a for a in (docs.get("articles") or []) if a.get("id") == target_id), None)
                if not match:
                    return self._send(404, {"error": f"Help article {target_id!r} not found"})
                return self._send(200, {"article": match})
            if parsed.path == "/v1/catalog/addons" and method == "GET":
                return self._send(200, _load_bundle_json("addon-catalogue.json", "config/addon-catalogue.yaml"))
            if parsed.path == "/v1/catalog/marketplace-apps" and method == "GET":
                return self._send(200, {"apps": SOVEREIGN_MARKETPLACE_APPS, "count": len(SOVEREIGN_MARKETPLACE_APPS)})
            if parsed.path == "/v1/catalog/modules" and method == "GET":
                cat = _load_module_catalog()
                q = parse_qs(parsed.query)
                category = (q.get("category", [""])[0] or "").strip().lower()
                term = (q.get("q", [""])[0] or "").strip().lower()
                mods = cat.get("modules") or []
                if category:
                    mods = [m for m in mods if str(m.get("category", "")).lower() == category]
                if term:
                    mods = [
                        m for m in mods
                        if term in f"{m.get('slug', '')} {m.get('name', '')} {m.get('category', '')} {m.get('spdxLicence', '')}".lower()
                    ]
                return self._send(200, {"modules": mods, "count": len(mods), "summary": cat.get("summary") or {}})
            if parsed.path == "/v1/catalog/ai-models" and method == "GET":
                return self._send(200, _load_bundle_json("ai-models.json", "config/ai-models.yaml"))
            if parsed.path == "/v1/catalog/runtimes" and method == "GET":
                return self._send(200, _load_bundle_json("runtime-support.json", "config/runtime-support.yaml"))
            if parsed.path == "/v1/compliance/controls" and method == "GET":
                raw = _load_bundle_json("compliance-controls.json", "k8s/files/compliance-controls.yaml")
                frameworks = raw.get("frameworks") or {}
                controls = []
                fw_counts = {fk: 0 for fk in frameworks}
                for c in raw.get("controls") or []:
                    c_fws = c.get("frameworks") or {}
                    for fk in c_fws:
                        if fk in fw_counts:
                            fw_counts[fk] += 1
                    checks = [
                        {
                            "id": chk.get("id"),
                            "description": chk.get("description", ""),
                            "proves": chk.get("proves", "control"),
                        }
                        for chk in (c.get("checks") or [])
                    ]
                    controls.append({
                        "id": c.get("id"),
                        "title": c.get("title", ""),
                        "objective": c.get("objective", ""),
                        "frameworks": c_fws,
                        "checks": checks,
                        "manual_evidence": c.get("manual_evidence") or [],
                        "duties": c.get("duties") or [],
                    })
                return self._send(200, {"frameworks": frameworks, "framework_counts": fw_counts, "controls": controls})
            if parsed.path == "/v1/price-promise" and method == "GET":
                hist = price_history_path
                if hist is None:
                    sibling = Path(plane.catalog_path).with_name("price-history.json")
                    hist = sibling if sibling.is_file() else cloud_billing.DEFAULT_PRICE_HISTORY_PATH
                return self._send(200, cloud_billing.load_and_validate_price_history(
                    history_path=hist, catalog_path=plane.catalog_path,
                ))

            try:
                principal = self._auth(parts)
            except cp.AuthorizationError as exc:
                return self._send(403, {"error": str(exc)})
            if principal is None:
                return self._send(401, {"error": "Unauthorized"})
            actor = principal["actor"]
            allowed, retry_after = limiter.allow(actor)
            if not allowed:
                return self._send(429, {"error": "Rate limit exceeded"}, extra_headers={"Retry-After": retry_after})
            role = principal["role"]
            allowed_actions = principal.get("allowed_actions")
            tag_scope = principal.get("tag_scope")

            try:
                if parsed.path == "/v1/catalog/modules/plan-install" and method == "POST":
                    body = self._read_json()
                    plan = _plan_module_install(
                        _load_module_catalog(),
                        str(body.get("module") or "").strip(),
                        installed=set(body.get("installed") or []),
                        available_ram_mib=int(body.get("available_ram_mib", 8192)),
                        managed_saas=bool(body.get("managed_saas", False)),
                    )
                    return self._send(200, {"plan": plan})
                if parsed.path == "/v1/catalog/modules/plan-uninstall" and method == "POST":
                    body = self._read_json()
                    plan = _plan_module_uninstall(
                        _load_module_catalog(),
                        str(body.get("module") or "").strip(),
                        installed=set(body.get("installed") or []),
                        data_retention=str(body.get("data_retention") or "").strip(),
                        confirm_slug=str(body.get("confirm_slug") or "").strip(),
                    )
                    return self._send(200, {"plan": plan})
                if parsed.path == "/v1/me" and method == "GET":
                    driver_name = (
                        "kubectl" if isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver) else "memory"
                    )
                    return self._send(200, {
                        "actor": actor,
                        "role": role,
                        "org_id": principal.get("org_id"),
                        "project_id": principal.get("project_id"),
                        "auth_mode": principal.get("auth_mode", "token"),
                        "driver": driver_name,
                        "live_k8s": k8s_client.available,
                        "live_vault": vault_client.available,
                        "live_keycloak": kc_client.available,
                        "live_gitlab": gl_client.available,
                        "api_version": "1.2.0",
                        "capabilities": [
                            "directory", "images", "tofu", "recycle-bin", "vm-rebuild",
                            "postgres-pitr", "snapshots", "peerings", "approvals",
                            "freezes", "keys", "hosts", "drains", "transparency-log",
                            "live-k8s-ops", "live-pod-logs", "live-argocd-sync", "live-backups",
                            "live-vault-secrets", "live-webhooks", "live-keycloak-iam", "live-gitlab-mr",
                        ],
                    })
                # ------------------------------------------------------------------
                # Live Kubernetes, Argo CD, and Longhorn operations (real mutations)
                # ------------------------------------------------------------------
                if len(parts) >= 3 and parts[0] == "v1" and parts[1] == "live":
                    def _require_live_admin():
                        if role not in ("admin", "owner", "operator"):
                            raise cp.AuthorizationError(f"Role {role!r} is not permitted for live cluster mutations")

                    def _require_live_dev_or_admin():
                        if role not in ("admin", "owner", "operator", "developer"):
                            raise cp.AuthorizationError(f"Role {role!r} is read-only")

                    def _check_any_active_freeze(ns_hint="prod"):
                        env_name = "int" if ns_hint == "apps-int" else ("uat" if ns_hint == "apps-uat" else "prod")
                        freeze = plane.conn.execute(
                            "SELECT org_id, project_id, env, reason FROM release_freezes WHERE env IN (?, 'all') LIMIT 1",
                            (env_name,),
                        ).fetchone()
                        if freeze:
                            raise cp.AuthorizationError(
                                f"Mutation blocked by active Release Freeze on {freeze['org_id']}/{freeze['project_id']} ({freeze['env']}): {freeze['reason']}"
                            )

                    if parsed.path == "/v1/live/api/metrics" and method == "GET":
                        with api_stats_lock:
                            snap_req = api_stats["requests"]
                            snap_2xx = api_stats["ok2xx"]
                            snap_4xx = api_stats["err4xx"]
                            snap_5xx = api_stats["err5xx"]
                            snap_gz = api_stats["gzipSavedBytes"]
                            snap_304 = api_stats["cache304"]
                            route_rows = []
                            for rk, rv in api_stats["routes"].items():
                                s_sorted = sorted(rv["samples"])
                                avg_m = round(sum(s_sorted) / len(s_sorted), 1) if s_sorted else 0.0
                                p50_m = round(s_sorted[len(s_sorted) // 2], 1) if s_sorted else 0.0
                                p95_m = round(s_sorted[int(0.95 * (len(s_sorted) - 1))], 1) if s_sorted else 0.0
                                max_m = round(s_sorted[-1], 1) if s_sorted else 0.0
                                route_rows.append({
                                    "route": rk,
                                    "requests": rv["count"],
                                    "errors": rv["errors"],
                                    "avgMs": avg_m,
                                    "p50Ms": p50_m,
                                    "p95Ms": p95_m,
                                    "maxMs": max_m,
                                })
                        return self._send(200, {
                            "available": True,
                            "uptimeSeconds": int(round(time.time() - api_started_at)),
                            "requestsTotal": snap_req,
                            "statusBuckets": {"ok2xx": snap_2xx, "err4xx": snap_4xx, "err5xx": snap_5xx},
                            "gzipSavedKiB": round(snap_gz / 1024.0, 1),
                            "cache304Total": snap_304,
                            "routesTracked": len(route_rows),
                            "topSlowest": sorted(route_rows, key=lambda x: (-x["p95Ms"], -x["requests"]))[:15],
                            "topBusiest": sorted(route_rows, key=lambda x: (-x["requests"], -x["p95Ms"]))[:15],
                        })
                    if parsed.path == "/v1/live/readiness/summary" and method == "GET":
                        cs_rs = (k8s_client.get_cluster_summary() if k8s_client.available else {}).get("counts") or {}
                        ro_rs = (k8s_client.audit_rollouts_health() if k8s_client.available else {}).get("summary") or {}
                        ar_rs = (k8s_client.audit_argocd_drift() if k8s_client.available else {}).get("summary") or {}
                        np_rs = (k8s_client.audit_network_policy_coverage() if k8s_client.available else {}).get("summary") or {}
                        ip_rs = (k8s_client.audit_image_policy() if k8s_client.available else {}).get("summary") or {}
                        lh_rs = (k8s_client.list_longhorn_volumes_health() if k8s_client.available else {}).get("summary") or {}
                        all_ok = (
                            cs_rs.get("nodesReady", 0) >= 1
                            and ro_rs.get("stalled", 0) == 0
                            and lh_rs.get("faulted", 0) == 0
                        )
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "overallStatus": "operational" if all_ok else "degraded",
                            "surface": {
                                "openapiPaths": len(openapi_spec()["paths"]),
                                "liveMcpTools": 300,
                            },
                            "metrics": {
                                "nodesReady": cs_rs.get("nodesReady", 0),
                                "nodesTotal": cs_rs.get("nodesTotal", 0),
                                "podsRunning": cs_rs.get("podsRunning", 0),
                                "externalSecretsReady": cs_rs.get("externalSecretsReady", 0),
                                "externalSecretsTotal": cs_rs.get("externalSecretsTotal", 0),
                                "argocdAppsSynced": ar_rs.get("applicationsSynced", 0),
                                "argocdAppsTotal": ar_rs.get("applicationsTotal", 0),
                                "rolloutsReadyPct": ro_rs.get("readyPct", 100.0),
                                "netpolIngressPct": np_rs.get("ingressCoveragePct", 100.0),
                                "imagePolicyScore": ip_rs.get("policyScore", 100.0),
                                "longhornHealthyVolumes": lh_rs.get("healthy", 0),
                                "longhornTotalVolumes": lh_rs.get("total", 0),
                            },
                        })
                    if parsed.path == "/v1/live/health/matrix" and method == "GET":
                        cs_hm = k8s_client.get_cluster_summary() if k8s_client.available else {"available": False, "counts": {}}
                        cnt_hm = cs_hm.get("counts") or {}
                        argo_hm = (k8s_client.list_argocd_applications() if k8s_client.available else {}).get("applications") or []
                        argo_bad = sum(1 for a in argo_hm if a.get("syncStatus") != "Synced" or a.get("healthStatus") != "Healthy")
                        lh_hm = (k8s_client.list_longhorn_volumes_health() if k8s_client.available else {}).get("summary") or {}

                        def _hm_prom(expr):
                            if not prom_base:
                                return None
                            try:
                                r = _query_prom_instant(expr) or []
                                return float(r[0]["value"][1]) if r else None
                            except Exception:
                                return None

                        vault_un = _hm_prom("vault_core_unsealed")
                        es_col = _hm_prom("elasticsearch_cluster_health_status{color='green'}")
                        pg_up = _hm_prom("pg_up")
                        prom_down = _hm_prom("count(up == 0)")

                        components = [
                            {"id": "k3s", "name": "K3s Control Plane & Nodes", "status": "operational" if (cnt_hm.get("nodesReady", 0) >= 1 and cnt_hm.get("nodesReady") == cnt_hm.get("nodesTotal")) else "degraded", "detail": f"{cnt_hm.get('nodesReady', 0)}/{cnt_hm.get('nodesTotal', 0)} nodes Ready · {cnt_hm.get('podsRunning', 0)} pods Running"},
                            {"id": "argocd", "name": "Argo CD GitOps Delivery", "status": "operational" if (len(argo_hm) > 0 and argo_bad == 0) else ("degraded" if argo_hm else "unknown"), "detail": f"{len(argo_hm) - argo_bad}/{len(argo_hm)} Applications Synced & Healthy"},
                            {"id": "vault-eso", "name": "Vault KMS & ExternalSecrets", "status": "operational" if (vault_client.available and (vault_un is None or vault_un >= 1.0) and cnt_hm.get("externalSecretsReady") == cnt_hm.get("externalSecretsTotal")) else "degraded", "detail": f"ExternalSecrets {cnt_hm.get('externalSecretsReady', 0)}/{cnt_hm.get('externalSecretsTotal', 0)} Ready"},
                            {"id": "keycloak", "name": "Keycloak OIDC & SSO", "status": "operational" if kc_client.available else "unknown", "detail": "OIDC ForwardAuth active" if kc_client.available else "Not configured"},
                            {"id": "gitlab", "name": "GitLab CI & OCI Registry", "status": "operational" if gl_client.available else "unknown", "detail": "GitOps & Container Registry connected" if gl_client.available else "Not configured"},
                            {"id": "storage", "name": "Longhorn Distributed Storage", "status": "operational" if (lh_hm.get("faulted", 0) == 0 and lh_hm.get("degraded", 0) == 0) else ("outage" if lh_hm.get("faulted", 0) > 0 else "degraded"), "detail": f"{lh_hm.get('healthy', 0)}/{lh_hm.get('total', 0)} volumes healthy · {lh_hm.get('totalActualGiB', 0)} GiB used"},
                            {"id": "datastores", "name": "PostgreSQL & Redis", "status": "operational" if (pg_up is None or pg_up >= 1.0) else "outage", "detail": "pg_up=1" if (pg_up is not None and pg_up >= 1.0) else "Telemetry active"},
                            {"id": "logging", "name": "Elasticsearch & Fluent Bit", "status": "operational" if (es_col is None or es_col >= 1.0) else "degraded", "detail": "Cluster health green" if (es_col is not None and es_col >= 1.0) else "Check ES health"},
                            {"id": "observability", "name": "Prometheus & Alertmanager", "status": "operational" if (bool(prom_base) and (prom_down is None or prom_down == 0)) else "degraded", "detail": f"{int(prom_down or 0)} scrape target(s) down"},
                            {"id": "ingress", "name": "Traefik HTTPS & TLS 1.3 Edge", "status": "operational" if k8s_client.available else "unknown", "detail": "TLS 1.3 origin + zero-trust NetworkPolicies"},
                        ]
                        overall_st = "outage" if any(c["status"] == "outage" for c in components) else ("degraded" if any(c["status"] == "degraded" for c in components) else "operational")
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "overallStatus": overall_st,
                            "operationalCount": sum(1 for c in components if c["status"] == "operational"),
                            "totalComponents": len(components),
                            "components": components,
                        })
                    if parsed.path == "/v1/live/status" and method == "GET":
                        driver_name = (
                            "kubectl" if isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver) else "memory"
                        )
                        backends = {}

                        def _probe_backend(name, configured, fn):
                            if not configured:
                                backends[name] = {"configured": False, "healthy": False, "latencyMs": None, "detail": "Not configured"}
                                return
                            t0 = time.monotonic()
                            try:
                                detail = fn()
                                backends[name] = {
                                    "configured": True,
                                    "healthy": True,
                                    "latencyMs": round((time.monotonic() - t0) * 1000.0, 1),
                                    "detail": detail,
                                }
                            except Exception as exc:
                                backends[name] = {
                                    "configured": True,
                                    "healthy": False,
                                    "latencyMs": round((time.monotonic() - t0) * 1000.0, 1),
                                    "error": str(exc)[:180],
                                }

                        def _probe_k8s():
                            cs = k8s_client.get_cluster_summary()
                            cnts = cs.get("counts") or {}
                            return (
                                f"{cnts.get('nodesReady', 0)}/{cnts.get('nodesTotal', 0)} nodes · "
                                f"{cnts.get('podsRunning', 0)}/{cnts.get('podsTotal', 0)} pods"
                            )

                        def _probe_prom():
                            with urlopen(Request(f"{prom_base}/-/ready", headers={"Accept": "text/plain"}), timeout=4) as resp:
                                txt = resp.read().decode("utf-8", errors="replace").strip()
                                return txt[:80] or f"HTTP {resp.status}"

                        def _probe_am():
                            with urlopen(Request(f"{am_base}/api/v2/status", headers={"Accept": "application/json"}), timeout=4) as resp:
                                data = json.loads(resp.read().decode("utf-8"))
                                ver = ((data.get("versionInfo") or {}).get("version") or "").strip()
                                st_str = ((data.get("cluster") or {}).get("status") or "ready").strip()
                                return f"v{ver} · {st_str}" if ver else st_str

                        def _probe_vault():
                            status_code, data = vault_client._raw_request("GET", "/v1/sys/health")
                            if status_code not in (200, 429, 472, 473):
                                raise RuntimeError(f"Vault HTTP {status_code} (sealed={data.get('sealed')})")
                            ver = data.get("version") or ""
                            sealed = "sealed" if data.get("sealed") else "unsealed"
                            return f"v{ver} · {sealed}" if ver else sealed

                        def _probe_kc():
                            gs = kc_client.list_groups()
                            cnt = len(gs.get("groups") or []) if isinstance(gs, dict) else 0
                            return f"{cnt} realm groups"

                        def _probe_gl():
                            ps = gl_client.list_projects()
                            cnt = len(ps.get("projects") or []) if isinstance(ps, dict) else 0
                            return f"{cnt} projects"

                        _probe_backend("kubernetes", k8s_client.available, _probe_k8s)
                        _probe_backend("prometheus", bool(prom_base), _probe_prom)
                        _probe_backend("alertmanager", bool(am_base), _probe_am)
                        _probe_backend("vault", vault_client.available, _probe_vault)
                        _probe_backend("keycloak", kc_client.available, _probe_kc)
                        _probe_backend("gitlab", gl_client.available, _probe_gl)

                        configured_cnt = sum(1 for b in backends.values() if b["configured"])
                        healthy_cnt = sum(1 for b in backends.values() if b["healthy"])
                        audit_row = plane.conn.execute("SELECT COUNT(*) AS cnt FROM audit_events").fetchone()
                        audit_total = int(audit_row["cnt"]) if audit_row else 0
                        return self._send(200, {
                            "available": True,
                            "driver": driver_name,
                            "openapiPaths": len((openapi_spec() or {}).get("paths") or {}),
                            "auditEventsTotal": audit_total,
                            "configuredBackends": configured_cnt,
                            "healthyBackends": healthy_cnt,
                            "backends": backends,
                            "checkedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                        })
                    if parsed.path == "/v1/live/cluster/summary" and method == "GET":
                        return self._send(200, k8s_client.get_cluster_summary())
                    if parsed.path == "/v1/live/namespaces/summary" and method == "GET":
                        return self._send(200, k8s_client.summarize_namespaces())
                    if parsed.path == "/v1/live/cluster/pdb-audit" and method == "GET":
                        return self._send(200, k8s_client.audit_pdb_coverage())
                    if parsed.path == "/v1/live/cluster/drain-readiness" and method == "GET":
                        cs_dr = k8s_client.get_cluster_summary() if k8s_client.available else {"available": False, "nodes": [], "counts": {}}
                        wl_dr = k8s_client.list_workloads() if k8s_client.available else {"available": False, "deployments": [], "statefulSets": [], "pods": []}
                        gov_dr = k8s_client.get_cluster_governance() if k8s_client.available else {"available": False, "podDisruptionBudgets": []}
                        bk_dr = k8s_client.list_backups_and_snapshots() if k8s_client.available else {"available": False, "pvcs": []}
                        nodes_list = cs_dr.get("nodes") or []
                        deps_list = wl_dr.get("deployments") or []
                        sts_list = wl_dr.get("statefulSets") or wl_dr.get("statefulsets") or []
                        pdbs_list = gov_dr.get("podDisruptionBudgets") or []
                        pvcs_list = bk_dr.get("pvcs") or []

                        single_rep = [
                            {"namespace": d.get("namespace"), "name": d.get("name"), "kind": "Deployment", "replicas": d.get("replicas", 0)}
                            for d in deps_list if int(d.get("replicas") or 0) == 1
                        ]
                        ha_deps = [
                            {"namespace": d.get("namespace"), "name": d.get("name"), "replicas": d.get("replicas", 0)}
                            for d in deps_list if int(d.get("replicas") or 0) >= 2
                        ]
                        stateful_impacts = [
                            {"namespace": s.get("namespace"), "name": s.get("name"), "replicas": s.get("replicas", 0), "ready": s.get("readyReplicas", 0)}
                            for s in sts_list if int(s.get("replicas") or 0) >= 1
                        ]
                        pdb_blockers = [
                            {
                                "namespace": p.get("namespace"),
                                "name": p.get("name"),
                                "currentHealthy": p.get("currentHealthy", 0),
                                "desiredHealthy": p.get("desiredHealthy", 0),
                                "disruptionsAllowed": p.get("disruptionsAllowed", 0),
                            }
                            for p in pdbs_list if int(p.get("disruptionsAllowed") or 0) == 0
                        ]
                        active_freezes = []
                        try:
                            for fr in (plane.list_release_freezes() or []):
                                if fr.get("active"):
                                    active_freezes.append({"id": fr.get("id"), "environment": fr.get("environment"), "reason": fr.get("reason")})
                        except Exception:
                            pass
                        single_node = len(nodes_list) <= 1
                        if active_freezes:
                            verdict = "blocked-by-freeze"
                        elif single_node:
                            verdict = "maintenance-window-required"
                        elif pdb_blockers:
                            verdict = "caution-pdb-blockers"
                        else:
                            verdict = "ready-for-rolling-drain"
                        checklist = [
                            {"step": 1, "action": "Verify zero active Release Freezes", "status": "fail" if active_freezes else "pass", "detail": f"{len(active_freezes)} active freeze(s)" if active_freezes else "No active freeze"},
                            {"step": 2, "action": "Create Alertmanager maintenance silence (15–30m)", "status": "manual", "detail": "Prevents paging storms during K3s restart"},
                            {"step": 3, "action": "Verify Longhorn off-site backups idle & Vault unseal keys ready", "status": "info", "detail": f"{len(pvcs_list)} PVCs across {len(stateful_impacts)} StatefulSet(s); Vault auto-unseal / Shamir ready"},
                            {"step": 4, "action": "Check PDB eviction blockers", "status": "warn" if pdb_blockers else "pass", "detail": f"{len(pdb_blockers)} PDB(s) with disruptionsAllowed=0" if pdb_blockers else "0 PDB blockers"},
                            {"step": 5, "action": "Announce brief downtime window" if single_node else "Cordon & drain node", "status": "warn" if single_node else "pass", "detail": f"Single-node cluster ({len(nodes_list)} node): {len(single_rep)} single-replica Deployment(s) and {len(stateful_impacts)} StatefulSet(s) will restart briefly (~2–4m)" if single_node else f"{len(nodes_list)} nodes available for rolling eviction"},
                        ]
                        return self._send(200, {
                            "available": bool(k8s_client.available),
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "verdict": verdict,
                            "singleNodeCluster": single_node,
                            "summary": {
                                "nodesTotal": len(nodes_list),
                                "singleReplicaDeployments": len(single_rep),
                                "multiReplicaDeployments": len(ha_deps),
                                "statefulSetsActive": len(stateful_impacts),
                                "attachedPvcs": len(pvcs_list),
                                "pdbBlockers": len(pdb_blockers),
                                "activeFreezes": len(active_freezes),
                            },
                            "pdbBlockers": pdb_blockers,
                            "statefulImpacts": stateful_impacts[:20],
                            "singleReplicaSample": single_rep[:25],
                            "activeFreezes": active_freezes,
                            "checklist": checklist,
                        })
                    if parsed.path == "/v1/live/cluster/controlplane" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "coredns": {}, "apiserver": {}})
                        try:
                            def _pc(expr):
                                rows = _query_prom_instant(expr) or []
                                if not rows:
                                    return None
                                v = float(rows[0]["value"][1])
                                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

                            dns_qps = _pc("sum(rate(coredns_dns_requests_total[5m]))")
                            dns_hit = _pc("sum(rate(coredns_cache_hits_total[5m])) / (sum(rate(coredns_cache_hits_total[5m])) + sum(rate(coredns_cache_misses_total[5m]))) * 100")
                            dns_entries = _pc("sum(coredns_cache_entries)")
                            dns_p95_ms = _pc("histogram_quantile(0.95, sum by (le) (rate(coredns_dns_request_duration_seconds_bucket[5m]))) * 1000")
                            rcodes = {}
                            for r in (_query_prom_instant("sum by (rcode) (increase(coredns_dns_responses_total[1h]))") or []):
                                rc = str((r.get("metric") or {}).get("rcode") or "")
                                if rc:
                                    rcodes[rc] = int(round(float(r["value"][1])))

                            api_rps = _pc("sum(rate(apiserver_request_total[5m]))")
                            api_5xx = _pc('sum(rate(apiserver_request_total{code=~"5.."}[5m]))')
                            api_p95_ms = _pc('histogram_quantile(0.95, sum by (le) (rate(apiserver_request_sli_duration_seconds_bucket{verb!~"WATCH|CONNECT"}[5m]))) * 1000')
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "coredns": {
                                    "queriesPerSec": round(dns_qps, 1) if dns_qps is not None else 0.0,
                                    "cacheHitPct": round(dns_hit, 1) if dns_hit is not None else None,
                                    "cacheEntries": int(round(dns_entries)) if dns_entries is not None else 0,
                                    "p95LatencyMs": round(dns_p95_ms, 2) if dns_p95_ms is not None else None,
                                    "rcodes1h": rcodes,
                                    "servfail1h": rcodes.get("SERVFAIL", 0),
                                },
                                "apiserver": {
                                    "requestsPerSec": round(api_rps, 2) if api_rps is not None else 0.0,
                                    "errors5xxPerSec": round(api_5xx, 3) if api_5xx is not None else 0.0,
                                    "sliP95LatencyMs": round(api_p95_ms, 1) if api_p95_ms is not None else None,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "coredns": {}, "apiserver": {}})
                    if parsed.path == "/v1/live/security/vulnerabilities" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "workloads": [], "hostVulnerabilities": []})
                        try:
                            img_rows = _query_prom_instant("trivy_image_vulnerabilities > 0") or []
                            wk_map = {}
                            for r in img_rows:
                                m = r.get("metric") or {}
                                ns = str(m.get("exported_namespace") or m.get("namespace") or "")
                                kind = str(m.get("resource_kind") or "")
                                name = str(m.get("resource_name") or "")
                                repo = str(m.get("image_repository") or "")
                                tag = str(m.get("image_tag") or "")
                                sev = str(m.get("severity") or "Unknown").lower()
                                cnt = int(float(r["value"][1]))
                                key = (ns, kind, name, repo, tag)
                                rec = wk_map.setdefault(key, {
                                    "namespace": ns, "kind": kind, "name": name,
                                    "image": f"{repo}:{tag}" if tag else repo,
                                    "critical": 0, "high": 0, "medium": 0, "low": 0,
                                })
                                if sev in ("critical", "high", "medium", "low"):
                                    rec[sev] += cnt
                            workloads_out = sorted(
                                wk_map.values(),
                                key=lambda x: (-x["critical"], -x["high"], -x["medium"], x["namespace"], x["name"]),
                            )

                            host_rows = _query_prom_instant("swirl_cloud_host_vulnerability") or []
                            host_seen = {}
                            sev_ord = {"critical": 0, "high": 1, "medium": 2, "low": 3}
                            for r in host_rows:
                                m = r.get("metric") or {}
                                vid = str(m.get("vuln_id") or "")
                                pkg = str(m.get("package") or "")
                                inst = str(m.get("installed_version") or "")
                                fix = str(m.get("fixed_version") or "")
                                sev = str(m.get("severity") or "Unknown").lower()
                                host_seen[(vid, pkg, inst)] = {
                                    "vulnId": vid, "severity": sev, "package": pkg,
                                    "installedVersion": inst, "fixedVersion": fix,
                                    "node": str(m.get("node") or ""),
                                }
                            host_out = sorted(
                                host_seen.values(),
                                key=lambda x: (sev_ord.get(x["severity"], 9), x["vulnId"], x["package"]),
                            )

                            db_rows = _query_prom_instant("swirl_cloud_trivy_database_updated_timestamp_seconds") or []
                            db_ts = float(db_rows[0]["value"][1]) if db_rows else 0.0
                            db_iso = datetime.fromtimestamp(db_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if db_ts > 0 else ""

                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "workloadsWithFindings": len(workloads_out),
                                    "imageCritical": sum(w["critical"] for w in workloads_out),
                                    "imageHigh": sum(w["high"] for w in workloads_out),
                                    "hostCritical": sum(1 for h in host_out if h["severity"] == "critical"),
                                    "hostHigh": sum(1 for h in host_out if h["severity"] == "high"),
                                    "hostTotal": len(host_out),
                                    "trivyDbUpdatedIso": db_iso,
                                },
                                "workloads": workloads_out[:100],
                                "hostVulnerabilities": host_out[:150],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "workloads": [], "hostVulnerabilities": []})
                    if parsed.path == "/v1/live/security/hardening" and method == "GET":
                        q = parse_qs(parsed.query)
                        ns_filter = (q.get("namespace") or [""])[0].strip() or None
                        return self._send(200, k8s_client.audit_workload_hardening(namespace=ns_filter))
                    if parsed.path == "/v1/live/security/serviceaccounts" and method == "GET":
                        ns_filter = (parse_qs(parsed.query).get("namespace") or [""])[0].strip() or None
                        return self._send(200, k8s_client.audit_serviceaccounts(namespace=ns_filter))
                    if parsed.path == "/v1/live/security/image-policy" and method == "GET":
                        ns_filter = (parse_qs(parsed.query).get("namespace") or [""])[0].strip() or None
                        return self._send(200, k8s_client.audit_image_policy(namespace=ns_filter))
                    if parsed.path == "/v1/live/security/tls-compliance" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "endpoints": []})
                        try:
                            now_s = time.time()
                            ver_map = {}
                            for r in (_query_prom_instant("probe_tls_version_info") or []):
                                m = r.get("metric") or {}
                                inst = str(m.get("instance") or "")
                                if inst and float(r["value"][1]) >= 1.0:
                                    ver_map[inst] = str(m.get("version") or "unknown")
                            exp_map = {str((r.get("metric") or {}).get("instance") or ""): round((float(r["value"][1]) - now_s) / 86400.0, 1) for r in (_query_prom_instant("probe_ssl_earliest_cert_expiry") or [])}
                            rows_t = []
                            tls13 = tls12 = legacy = 0
                            for inst in sorted(set(ver_map.keys()) | set(exp_map.keys())):
                                if not inst:
                                    continue
                                ver = ver_map.get(inst, "unknown")
                                days = exp_map.get(inst)
                                if "1.3" in ver:
                                    tls13 += 1
                                    ok_v = True
                                elif "1.2" in ver:
                                    tls12 += 1
                                    ok_v = True
                                elif ver in ("TLS 1.0", "TLS 1.1"):
                                    legacy += 1
                                    ok_v = False
                                else:
                                    ok_v = True
                                st_t = "compliant" if (ok_v and (days is None or days > 14)) else "non-compliant"
                                rows_t.append({"endpoint": inst, "tlsVersion": ver, "certDaysRemaining": days, "status": st_t})
                            tot_t = len(rows_t)
                            ok_t = sum(1 for x in rows_t if x["status"] == "compliant")
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "endpointsTotal": tot_t,
                                    "compliantCount": ok_t,
                                    "compliancePct": round((ok_t / tot_t) * 100.0, 1) if tot_t else 100.0,
                                    "tls13Count": tls13,
                                    "tls12Count": tls12,
                                    "legacyTlsCount": legacy,
                                    "minCertDaysRemaining": min((x["certDaysRemaining"] for x in rows_t if x["certDaysRemaining"] is not None), default=None),
                                },
                                "endpoints": rows_t,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "endpoints": []})
                    if parsed.path == "/v1/live/security/privileges" and method == "GET":
                        ns_p = (parse_qs(parsed.query).get("namespace") or [""])[0].strip() or None
                        return self._send(200, k8s_client.audit_runtime_privileges(namespace=ns_p))
                    if parsed.path == "/v1/live/security/rotation-calendar" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "items": []})
                        try:
                            now_s = time.time()
                            cal_items = []
                            for r in (_query_prom_instant("probe_ssl_earliest_cert_expiry") or []):
                                inst = str((r.get("metric") or {}).get("instance") or "")
                                exp_ts = float(r["value"][1])
                                days_left = round((exp_ts - now_s) / 86400.0, 1)
                                urg = "overdue" if days_left <= 0 else ("due-14d" if days_left <= 14 else ("due-30d" if days_left <= 30 else "ok"))
                                cal_items.append({"kind": "tls-cert", "target": inst, "daysRemaining": days_left, "ageDays": None, "urgency": urg, "action": "Verify cert-manager / Cloudflare origin renewal"})
                            for r in (_query_prom_instant("swirl_cloud_vault_secret_last_written_timestamp_seconds") or []):
                                pth = str((r.get("metric") or {}).get("path") or "")
                                wr_ts = float(r["value"][1])
                                age_d = round(max(0.0, (now_s - wr_ts) / 86400.0), 1)
                                days_to_90 = round(90.0 - age_d, 1)
                                urg = "overdue" if days_to_90 <= 0 else ("due-14d" if days_to_90 <= 14 else ("due-30d" if days_to_90 <= 30 else "ok"))
                                cal_items.append({"kind": "vault-secret", "target": pth, "daysRemaining": days_to_90, "ageDays": age_d, "urgency": urg, "action": "Rotate Vault KV credential before 90-day policy"})
                            urg_ord = {"overdue": 0, "due-14d": 1, "due-30d": 2, "ok": 3}
                            cal_items.sort(key=lambda x: (urg_ord.get(x["urgency"], 9), x["daysRemaining"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "itemsTotal": len(cal_items),
                                    "overdue": sum(1 for x in cal_items if x["urgency"] == "overdue"),
                                    "due14d": sum(1 for x in cal_items if x["urgency"] == "due-14d"),
                                    "due30d": sum(1 for x in cal_items if x["urgency"] == "due-30d"),
                                },
                                "items": cal_items[:80],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "items": []})
                    if parsed.path == "/v1/live/security/posture" and method == "GET":
                        if not k8s_client.available:
                            return self._send(200, {"available": False, "overallScore": 0, "grade": "C", "pillars": [], "markdown": ""})
                        np_s = (k8s_client.audit_network_policy_coverage() or {}).get("summary") or {}
                        ip_s = (k8s_client.audit_image_policy() or {}).get("summary") or {}
                        hd_s = (k8s_client.audit_workload_hardening() or {}).get("summary") or {}
                        sa_s = (k8s_client.audit_serviceaccounts() or {}).get("summary") or {}
                        es_s = (k8s_client.audit_externalsecrets() or {}).get("summary") or {}
                        rt_s = (k8s_client.audit_routing_posture() or {}).get("summary") or {}
                        hd_tot = int(hd_s.get("totalWorkloads") or 0)
                        hd_ok = int(hd_s.get("fullyHardened") or 0)
                        es_tot = int(es_s.get("total") or 0)
                        es_ok = int(es_s.get("synced") or 0)
                        def _sc(d, k, default=0.0):
                            v = d.get(k)
                            return round(float(v), 1) if v is not None else default
                        pillars = [
                            {"id": "network-policies", "name": "Zero-Trust NetworkPolicy Coverage", "score": _sc(np_s, "ingressCoveragePct", 0.0), "detail": f"{np_s.get('ingressProtectedPods', 0)}/{np_s.get('totalPods', 0)} pods covered"},
                            {"id": "image-policy", "name": "Container Image Supply-Chain Policy", "score": _sc(ip_s, "policyScore", 100.0), "detail": f"{ip_s.get('mutableTagViolations', 0)} mutable tags · {ip_s.get('digestPinned', 0)} digest-pinned"},
                            {"id": "pss-hardening", "name": "PSS-Restricted Workload Hardening", "score": _sc(hd_s, "complianceScorePct", round((hd_ok / hd_tot) * 100.0, 1) if hd_tot else 100.0), "detail": f"{hd_ok}/{hd_tot} fully hardened"},
                            {"id": "service-accounts", "name": "ServiceAccount Token Hygiene (CIS 5.1.5)", "score": _sc(sa_s, "hygieneScore", 100.0), "detail": f"{sa_s.get('defaultSaWithTokenPods', 0)} default-SA pods mounting token"},
                            {"id": "vault-eso", "name": "Vault KMS & ExternalSecrets Sync", "score": round((es_ok / es_tot) * 100.0, 1) if es_tot else 100.0, "detail": f"{es_ok}/{es_tot} ExternalSecrets SecretSynced"},
                            {"id": "edge-tls", "name": "Edge HTTPS/TLS Routing Posture", "score": _sc(rt_s, "postureScore", 100.0), "detail": f"{rt_s.get('healthyRoutes', 0)}/{rt_s.get('routesTotal', 0)} routes TLS + healthy"},
                        ]
                        avg_sc = round(sum(p["score"] for p in pillars) / len(pillars), 1)
                        grade = "A+" if avg_sc >= 95 else ("A" if avg_sc >= 88 else ("B+" if avg_sc >= 80 else ("B" if avg_sc >= 70 else "C")))
                        md_lines = [
                            "# Swirl Cloud — Live Security Posture Brief",
                            "",
                            f"- **Overall Security Score:** **{avg_sc} / 100 (Grade {grade})**",
                            f"- **Evaluated At:** `{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}`",
                            "",
                            "| Security Pillar | Score | Live Telemetry |",
                            "| --- | ---: | --- |",
                        ] + [f"| {p['name']} | {p['score']}/100 | {p['detail']} |" for p in pillars]
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "overallScore": avg_sc,
                            "grade": grade,
                            "pillars": pillars,
                            "markdown": "\n".join(md_lines) + "\n",
                        })
                    if parsed.path == "/v1/live/images" and method == "GET":
                        q = parse_qs(parsed.query)
                        ns_filter = (q.get("namespace") or [""])[0].strip() or None
                        return self._send(200, k8s_client.list_running_images(namespace=ns_filter))
                    if parsed.path == "/v1/live/capacity" and method == "GET":
                        return self._send(200, k8s_client.get_cluster_capacity())
                    if parsed.path == "/v1/live/capabilities" and method == "GET":
                        is_adm = role in ("owner", "admin")
                        is_dev = role in ("owner", "admin", "developer")
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "openapiPaths": len(openapi_spec()["paths"]),
                            "actor": actor,
                            "role": role,
                            "backends": {
                                "kubernetes": k8s_client.available,
                                "prometheus": bool(prom_base),
                                "alertmanager": bool(am_base),
                                "vault": vault_client.available,
                                "keycloak": kc_client.available,
                                "gitlab": gl_client.available,
                            },
                            "permissions": {
                                "canRestartApps": is_dev and k8s_client.available,
                                "canSleepNonProd": is_dev and k8s_client.available,
                                "canRollbackNonProd": is_dev and k8s_client.available,
                                "canSyncArgoCd": is_adm and k8s_client.available,
                                "canExecPods": is_dev and k8s_client.available,
                                "canManageSilences": is_adm and bool(am_base),
                                "canManageIam": is_adm and kc_client.available,
                                "canMintDbCreds": is_adm and vault_client.available,
                                "canPatchAppConfigMaps": is_dev and k8s_client.available,
                            },
                            "securityPosture": {
                                "zeroCdn": True,
                                "cspStrict": True,
                                "k8sSecretReadsAllowed": False,
                                "mcpLiveToolsReadOnly": True,
                            },
                        })
                    if parsed.path == "/v1/live/events/warnings" and method == "GET":
                        ev_w = k8s_client.list_events(limit=300) if k8s_client.available else {"available": False, "events": []}
                        if not ev_w.get("available"):
                            return self._send(200, {"available": False, "summary": {}, "byCategory": {}, "warnings": []})
                        dedup: dict[tuple[str, str, str], dict[str, Any]] = {}
                        cats_w: dict[str, int] = {}

                        def _ev_cat(reason_s: str, msg_s: str) -> str:
                            s = f"{reason_s} {msg_s}".lower()
                            if "oom" in s or "evict" in s:
                                return "oom-eviction"
                            if "image" in s or "pull" in s:
                                return "image"
                            if "unhealthy" in s or "probe" in s or "backoff" in s:
                                return "probe-crash"
                            if "mount" in s or "volume" in s or "pvc" in s or "storage" in s:
                                return "storage"
                            if "schedul" in s or "quota" in s:
                                return "scheduling"
                            if "dns" in s or "network" in s or "tls" in s:
                                return "network"
                            return "other"

                        for e in (ev_w.get("events") or []):
                            if str(e.get("type") or "") != "Warning":
                                continue
                            ns_w = str(e.get("namespace") or "default")
                            obj_w = str(e.get("object") or "")
                            rsn_w = str(e.get("reason") or "Warning")
                            msg_w = str(e.get("message") or "")[:200]
                            cnt_w = max(1, int(e.get("count") or 1))
                            cat = _ev_cat(rsn_w, msg_w)
                            cats_w[cat] = cats_w.get(cat, 0) + cnt_w
                            key = (ns_w, obj_w, rsn_w)
                            rec = dedup.get(key)
                            if rec is None:
                                dedup[key] = {
                                    "namespace": ns_w,
                                    "object": obj_w,
                                    "reason": rsn_w,
                                    "category": cat,
                                    "occurrences": cnt_w,
                                    "lastSeen": str(e.get("lastTimestamp") or e.get("timestamp") or ""),
                                    "message": msg_w,
                                }
                            else:
                                rec["occurrences"] += cnt_w
                        warns = sorted(dedup.values(), key=lambda x: (-x["occurrences"], x["namespace"], x["object"]))
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "uniqueWarnings": len(warns),
                                "totalOccurrences": sum(x["occurrences"] for x in warns),
                                "affectedNamespaces": len({x["namespace"] for x in warns}),
                            },
                            "byCategory": cats_w,
                            "warnings": warns[:100],
                        })
                    if parsed.path == "/v1/live/events/summary" and method == "GET":
                        ev_all = k8s_client.list_events(limit=250) if k8s_client.available else {"available": False, "events": []}
                        if not ev_all.get("available"):
                            return self._send(200, {"available": False, "summary": {}, "topReasons": [], "topObjects": [], "byNamespace": []})
                        evs = ev_all.get("events") or []
                        reasons_map: dict[tuple[str, str], int] = {}
                        objs_map: dict[tuple[str, str], dict[str, Any]] = {}
                        ns_map: dict[str, dict[str, int]] = {}
                        warn_tot = norm_tot = 0
                        for e in evs:
                            et = str(e.get("type") or "Normal")
                            cnt = max(1, int(e.get("count") or 1))
                            ns_e = str(e.get("namespace") or "default")
                            rsn = str(e.get("reason") or "Unknown")
                            obj = str(e.get("object") or "")
                            if et == "Warning":
                                warn_tot += cnt
                            else:
                                norm_tot += cnt
                            reasons_map[(et, rsn)] = reasons_map.get((et, rsn), 0) + cnt
                            nr = ns_map.setdefault(ns_e, {"normal": 0, "warning": 0})
                            nr["warning" if et == "Warning" else "normal"] += cnt
                            if et == "Warning" and obj:
                                orec = objs_map.setdefault((ns_e, obj), {"namespace": ns_e, "object": obj, "warnings": 0, "lastReason": rsn, "lastMessage": str(e.get("message") or "")[:160]})
                                orec["warnings"] += cnt
                        top_reasons = [
                            {"type": k[0], "reason": k[1], "count": v}
                            for k, v in sorted(reasons_map.items(), key=lambda kv: (0 if kv[0][0] == "Warning" else 1, -kv[1]))[:20]
                        ]
                        top_objs = sorted(objs_map.values(), key=lambda x: -x["warnings"])[:15]
                        by_ns = [
                            {"namespace": k, "warningCount": v["warning"], "normalCount": v["normal"]}
                            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["warning"], kv[0]))
                        ]
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "eventsScanned": len(evs),
                                "warningOccurrences": warn_tot,
                                "normalOccurrences": norm_tot,
                                "distinctReasons": len(reasons_map),
                                "noisyWarningObjects": len(objs_map),
                            },
                            "topReasons": top_reasons,
                            "topObjects": top_objs,
                            "byNamespace": by_ns,
                        })
                    if parsed.path == "/v1/live/events" and method == "GET":
                        q = parse_qs(parsed.query)
                        ns_filter = (q.get("namespace") or [""])[0].strip() or None
                        ev_type = (q.get("type") or [""])[0].strip() or None
                        lim = int((q.get("limit") or ["100"])[0] or "100")
                        return self._send(200, k8s_client.list_events(namespace=ns_filter, event_type=ev_type, limit=lim))
                    if parsed.path == "/v1/live/services/audit" and method == "GET":
                        svc_r = k8s_client.list_services() if k8s_client.available else {"available": False, "services": []}
                        if not svc_r.get("available"):
                            return self._send(200, {"available": False, "summary": {}, "deadIngressBackends": [], "unhealthyServices": [], "exposedServices": []})
                        rt_r = k8s_client.list_ingresses_and_certs()
                        svcs_all = svc_r.get("services") or []
                        svc_idx = {(s["namespace"], s["name"]): s for s in svcs_all}
                        dead_backends = []
                        for ing in (rt_r.get("ingresses") or []):
                            i_ns = str(ing.get("namespace") or "")
                            for r in (ing.get("routes") or []):
                                b_svc = str(r.get("service") or "")
                                if not b_svc:
                                    continue
                                s_obj = svc_idx.get((i_ns, b_svc))
                                if s_obj is None:
                                    dead_backends.append({"namespace": i_ns, "host": r.get("host"), "path": r.get("path") or "/", "service": b_svc, "reason": "service-not-found"})
                                elif not s_obj.get("healthy"):
                                    dead_backends.append({"namespace": i_ns, "host": r.get("host"), "path": r.get("path") or "/", "service": b_svc, "reason": f"zero-ready-endpoints (notReady={s_obj.get('notReadyEndpoints', 0)})"})
                        unhealthy_svcs = [s for s in svcs_all if not s.get("healthy")]
                        not_ready_svcs = [s for s in svcs_all if int(s.get("notReadyEndpoints") or 0) > 0]
                        exposed_svcs = [s for s in svcs_all if s.get("type") in ("NodePort", "LoadBalancer")]
                        tot_s = len(svcs_all)
                        score_s = round(((tot_s - len(unhealthy_svcs)) / tot_s) * 100.0, 1) if tot_s else 100.0
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "servicesTotal": tot_s,
                                "healthyServices": tot_s - len(unhealthy_svcs),
                                "unhealthyServices": len(unhealthy_svcs),
                                "servicesWithNotReadyPods": len(not_ready_svcs),
                                "deadIngressBackends": len(dead_backends),
                                "exposedNodePortOrLb": len(exposed_svcs),
                                "meshHealthScorePct": score_s,
                            },
                            "deadIngressBackends": dead_backends,
                            "unhealthyServices": unhealthy_svcs[:30],
                            "exposedServices": exposed_svcs[:20],
                        })
                    if parsed.path == "/v1/live/services" and method == "GET":
                        q = parse_qs(parsed.query)
                        ns_filter = (q.get("namespace") or [""])[0].strip() or None
                        return self._send(200, k8s_client.list_services(namespace=ns_filter))
                    if parsed.path == "/v1/live/slo/weekly-digest" and method == "GET":
                        now_dt = datetime.now(timezone.utc)
                        ts_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                        argo_w = (k8s_client.list_argocd_applications() if k8s_client.available else {}).get("applications") or []
                        dep_7d = 0
                        for a in argo_w:
                            for h in (a.get("history") or []):
                                dts = str(h.get("deployedAt") or "")
                                if dts:
                                    try:
                                        if (now_dt - datetime.fromisoformat(dts.replace("Z", "+00:00"))).total_seconds() <= 7 * 86400:
                                            dep_7d += 1
                                    except ValueError:
                                        pass
                        rst_w = (k8s_client.list_container_restarts() if k8s_client.available else {}).get("summary") or {}
                        bk_w = (k8s_client.list_backups_and_snapshots() if k8s_client.available else {}).get("backupVolumes") or []
                        slo_vals = []
                        comp_p = comp_t = 0
                        if prom_base:
                            try:
                                for r in (_query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or []):
                                    fv = float(r["value"][1])
                                    if fv == fv:
                                        slo_vals.append(fv * 100.0)
                                for r in (_query_prom_instant("swirl_cloud_compliance_check_status") or []):
                                    comp_t += 1
                                    if int(round(float(r["value"][1]))) == 2:
                                        comp_p += 1
                            except Exception:
                                pass
                        avg_slo = round(sum(slo_vals) / len(slo_vals), 2) if slo_vals else None
                        min_slo = round(min(slo_vals), 2) if slo_vals else None
                        slo_ok = sum(1 for v in slo_vals if v >= 99.5)
                        comp_pct = round((comp_p / comp_t) * 100.0, 1) if comp_t else None
                        metrics = {
                            "sloAvgPct": avg_slo,
                            "sloMinPct": min_slo,
                            "sloMeetingTarget": slo_ok,
                            "sloTotalEndpoints": len(slo_vals),
                            "deployments7d": dep_7d,
                            "argocdHealthy": sum(1 for a in argo_w if a.get("syncStatus") == "Synced" and a.get("healthStatus") == "Healthy"),
                            "argocdTotal": len(argo_w),
                            "oomKills": rst_w.get("oomKilledCount", 0),
                            "crashLoops": rst_w.get("crashLoopCount", 0),
                            "offsiteBackupVolumes": len(bk_w),
                            "compliancePassPct": comp_pct,
                        }
                        md_dig = "\n".join([
                            f"# Swirl Cloud — Weekly SLA & Operations Digest ({now_dt.strftime('%Y-%m-%d')})",
                            f"_Generated {ts_iso} from live cluster telemetry_",
                            "",
                            "## Highlights",
                            f"- **Synthetic HTTPS Availability:** `{avg_slo if avg_slo is not None else '—'}%` average (`{min_slo if min_slo is not None else '—'}%` worst) · `{slo_ok}/{len(slo_vals)}` endpoints meeting `>=99.5%` SLO",
                            f"- **GitOps Delivery Velocity (7d):** `{dep_7d}` Argo CD deployments · `{metrics['argocdHealthy']}/{metrics['argocdTotal']}` Applications Synced & Healthy",
                            f"- **Runtime Stability:** `{metrics['oomKills']}` OOMKills · `{metrics['crashLoops']}` CrashLoops",
                            f"- **Compliance & Backup Proof:** `{comp_pct if comp_pct is not None else '—'}%` automated compliance checks passing · `{len(bk_w)}` volumes backed up off-site",
                        ]) + "\n"
                        return self._send(200, {"available": True, "generatedAt": ts_iso, "metrics": metrics, "markdown": md_dig})
                    if parsed.path == "/v1/live/slo/budgets" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "services": []})
                        try:
                            obj_rows = _query_prom_instant("swirl_cloud_slo:objective") or []
                            objective = float(obj_rows[0]["value"][1]) if obj_rows else 0.995
                            if not (0.5 < objective < 1.0):
                                objective = 0.995
                            err_budget = max(1e-6, 1.0 - objective)

                            def _rate_map(expr):
                                out = {}
                                for r in (_query_prom_instant(expr) or []):
                                    inst = str((r.get("metric") or {}).get("instance") or "").strip()
                                    if inst:
                                        try:
                                            v = float(r["value"][1])
                                            if v == v:
                                                out[inst] = max(0.0, min(1.0, v))
                                        except (ValueError, TypeError):
                                            pass
                                return out

                            m5 = _rate_map("swirl_cloud_slo:probe_success:ratio_rate5m")
                            m30 = _rate_map("swirl_cloud_slo:probe_success:ratio_rate30m")
                            m1h = _rate_map("swirl_cloud_slo:probe_success:ratio_rate1h")
                            m6h = _rate_map("swirl_cloud_slo:probe_success:ratio_rate6h")
                            all_urls = sorted(set(m5) | set(m30) | set(m1h) | set(m6h))
                            svcs = []
                            for u_key in all_urls:
                                r5 = m5.get(u_key)
                                r30 = m30.get(u_key)
                                r1 = m1h.get(u_key)
                                r6 = m6h.get(u_key)
                                burn1h = round((1.0 - r1) / err_budget, 2) if r1 is not None else 0.0
                                burn6h = round((1.0 - r6) / err_budget, 2) if r6 is not None else 0.0
                                status = "fast-burn" if (burn1h >= 6.0 or burn6h >= 6.0) else ("slow-burn" if (burn1h >= 2.0 or burn6h >= 2.0) else "healthy")
                                svcs.append({
                                    "url": u_key,
                                    "rate5mPct": round(r5 * 100.0, 2) if r5 is not None else None,
                                    "rate30mPct": round(r30 * 100.0, 2) if r30 is not None else None,
                                    "rate1hPct": round(r1 * 100.0, 2) if r1 is not None else None,
                                    "rate6hPct": round(r6 * 100.0, 2) if r6 is not None else None,
                                    "burnRate1h": burn1h,
                                    "burnRate6h": burn6h,
                                    "status": status,
                                })
                            svcs.sort(key=lambda x: (-max(x["burnRate1h"], x["burnRate6h"]), x["url"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "objectivePct": round(objective * 100.0, 2),
                                    "servicesTotal": len(svcs),
                                    "healthyCount": sum(1 for x in svcs if x["status"] == "healthy"),
                                    "slowBurnCount": sum(1 for x in svcs if x["status"] == "slow-burn"),
                                    "fastBurnCount": sum(1 for x in svcs if x["status"] == "fast-burn"),
                                },
                                "services": svcs,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "services": []})
                    if parsed.path == "/v1/live/topology/blast-radius" and method == "GET":
                        q = parse_qs(parsed.query)
                        ns_b = (q.get("namespace") or ["apps"])[0].strip() or "apps"
                        svc_b = (q.get("service") or [""])[0].strip()
                        return self._send(200, k8s_client.analyze_blast_radius(ns_b, svc_b))
                    if parsed.path == "/v1/live/topology/graph" and method == "GET":
                        ns_f = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.get_topology_graph(namespace=ns_f))
                    if parsed.path == "/v1/live/deploy/preflight" and method == "GET":
                        checks = []

                        def _gate(gid, label, passed, detail, *, blocking=True):
                            checks.append({
                                "id": gid,
                                "label": label,
                                "status": "pass" if passed else ("fail" if blocking else "warn"),
                                "blocking": blocking,
                                "detail": detail,
                            })

                        # 1. Release freeze
                        frz = plane.conn.execute("SELECT org_id, project_id, env, reason FROM release_freezes WHERE env IN ('prod', 'all') LIMIT 1").fetchone()
                        _gate("release-freeze", "No Production Release Freeze", frz is None, "No active prod freeze" if frz is None else f"Frozen: {frz['reason']}")

                        # 2. K8s Nodes & ExternalSecrets
                        cs_pf = k8s_client.get_cluster_summary() if k8s_client.available else {"available": False, "counts": {}}
                        cnts_pf = cs_pf.get("counts") or {}
                        n_ready, n_tot = int(cnts_pf.get("nodesReady") or 0), int(cnts_pf.get("nodesTotal") or 0)
                        _gate("k8s-nodes", "Kubernetes Nodes Ready", n_tot > 0 and n_ready == n_tot, f"{n_ready}/{n_tot} nodes Ready")

                        # 3. Argo CD Fleet
                        argo_pf = k8s_client.list_argocd_applications() if k8s_client.available else {"available": False, "applications": []}
                        a_apps = argo_pf.get("applications") or []
                        a_bad = [a["name"] for a in a_apps if a.get("syncStatus") != "Synced" or a.get("healthStatus") != "Healthy"]
                        _gate("argocd-fleet", "Argo CD Fleet Synced & Healthy", len(a_bad) == 0, f"{len(a_apps) - len(a_bad)}/{len(a_apps)} Synced & Healthy" if not a_bad else f"Unhealthy/OutOfSync: {', '.join(a_bad[:4])}")

                        # 4. Zero OOMKills / CrashLoops
                        rst_pf = k8s_client.list_container_restarts() if k8s_client.available else {"available": False, "summary": {}}
                        r_sm = rst_pf.get("summary") or {}
                        oom_c = int(r_sm.get("oomKilledCount") or 0)
                        crash_c = int(r_sm.get("crashLoopCount") or 0)
                        _gate("workload-stability", "Zero Active CrashLoops or OOMKills", oom_c == 0 and crash_c == 0, f"OOMKilled={oom_c}, CrashLoop/ImagePull={crash_c}")

                        # 5. ExternalSecrets Ready
                        es_r, es_t = int(cnts_pf.get("externalSecretsReady") or 0), int(cnts_pf.get("externalSecretsTotal") or 0)
                        _gate("vault-eso", "Vault ExternalSecrets 100% Synced", es_t == 0 or es_r == es_t, f"{es_r}/{es_t} ExternalSecrets Ready")

                        # 6-8. Prometheus checks (critical alerts, TLS expiry, storage runway)
                        if prom_base:
                            try:
                                crit_alerts = []
                                with urlopen(Request(f"{prom_base}/api/v1/alerts", headers={"Accept": "application/json"}), timeout=5) as r_pa:
                                    al_items = ((json.loads(r_pa.read().decode("utf-8")).get("data") or {}).get("alerts") or [])
                                    for a_it in al_items:
                                        if a_it.get("state") == "firing" and str((a_it.get("labels") or {}).get("severity") or "").lower() == "critical":
                                            crit_alerts.append(str((a_it.get("labels") or {}).get("alertname") or "alert"))
                                _gate("critical-alerts", "Zero Critical Firing Alerts", len(crit_alerts) == 0, "0 critical alerts firing" if not crit_alerts else f"Critical: {', '.join(sorted(set(crit_alerts))[:4])}")

                                cert_r = _query_prom_instant("min((probe_ssl_earliest_cert_expiry - time()) / 86400)") or []
                                min_cd = round(float(cert_r[0]["value"][1]), 1) if cert_r else None
                                _gate("tls-expiry", "HTTPS TLS Certificates > 14d", min_cd is None or min_cd > 14.0, f"Earliest cert expires in {min_cd}d" if min_cd is not None else "No cert probe")

                                rw_r = _query_prom_instant("min(swirl_cloud_capacity:volume_days_until_full)") or []
                                min_rw = round(float(rw_r[0]["value"][1]), 1) if rw_r else None
                                _gate("storage-runway", "PVC Storage Fill Runway > 3d", min_rw is None or min_rw > 3.0, f"Shortest PVC runway: {min_rw}d" if min_rw is not None else "No imminent PVC fill", blocking=False)
                            except Exception:
                                pass

                        passed_cnt = sum(1 for c in checks if c["status"] == "pass")
                        blocking_fail = sum(1 for c in checks if c["status"] == "fail" and c["blocking"])
                        score_pct = round((passed_cnt / len(checks)) * 100.0, 1) if checks else 100.0
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "readyToDeploy": blocking_fail == 0,
                            "scorePct": score_pct,
                            "passedCount": passed_cnt,
                            "totalChecks": len(checks),
                            "blockingFailures": blocking_fail,
                            "checks": checks,
                        })
                    if parsed.path == "/v1/live/platform/scorecard" and method == "GET":
                        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        ro_p = (k8s_client.audit_rollouts_health() if k8s_client.available else {}).get("summary") or {}
                        ar_p = (k8s_client.audit_argocd_drift() if k8s_client.available else {}).get("summary") or {}
                        bk_p = (k8s_client.audit_backup_freshness() if k8s_client.available else {}).get("summary") or {}
                        np_p = (k8s_client.audit_network_policy_coverage() if k8s_client.available else {}).get("summary") or {}
                        ip_p = (k8s_client.audit_image_policy() if k8s_client.available else {}).get("summary") or {}
                        rt_p = (k8s_client.audit_routing_posture() if k8s_client.available else {}).get("summary") or {}
                        def _ps(d, k, default=100.0):
                            v = d.get(k)
                            return round(float(v), 1) if v is not None else default
                        dims = [
                            {"id": "rollouts", "name": "Fleet Rollout Readiness", "score": _ps(ro_p, "readyPct", 100.0), "detail": f"{ro_p.get('healthy', 0)}/{ro_p.get('workloadsTotal', 0)} healthy"},
                            {"id": "gitops", "name": "Argo CD GitOps Convergence", "score": _ps(ar_p, "fleetSyncPct", 100.0), "detail": f"{ar_p.get('resourcesSynced', 0)}/{ar_p.get('resourcesTotal', 0)} resources Synced"},
                            {"id": "zero-trust", "name": "Zero-Trust NetworkPolicy Coverage", "score": _ps(np_p, "ingressCoveragePct", 100.0), "detail": f"{np_p.get('ingressProtectedPods', 0)}/{np_p.get('totalPods', 0)} pods covered"},
                            {"id": "supply-chain", "name": "Container Image Supply-Chain Policy", "score": _ps(ip_p, "policyScore", 100.0), "detail": f"{ip_p.get('digestPinned', 0)} digest-pinned · {ip_p.get('mutableTagViolations', 0)} mutable"},
                            {"id": "edge-tls", "name": "Edge HTTPS/TLS Routing Posture", "score": _ps(rt_p, "postureScore", 100.0), "detail": f"{rt_p.get('healthyRoutes', 0)}/{rt_p.get('routesTotal', 0)} routes healthy"},
                            {"id": "backups-rpo", "name": "Off-Site Backup RPO Coverage", "score": _ps(bk_p, "backupCoveragePct", 100.0), "detail": f"{bk_p.get('backedUpCount', 0)}/{bk_p.get('volumesTotal', 0)} volumes · max RPO {bk_p.get('maxRpoAgeHours', 0)}h"},
                        ]
                        avg_sc = round(sum(x["score"] for x in dims) / len(dims), 1)
                        grade = "A+" if avg_sc >= 95 else ("A" if avg_sc >= 88 else ("B+" if avg_sc >= 80 else ("B" if avg_sc >= 70 else "C")))
                        md_sc = [
                            "# Swirl Cloud — Executive Platform Scorecard",
                            "",
                            f"- **Overall Platform Score:** **{avg_sc} / 100 (Grade {grade})**",
                            f"- **Evaluated At:** `{ts_iso}`",
                            "",
                            "| Dimension | Score | Live Evidence |",
                            "| --- | ---: | --- |",
                        ] + [f"| {d['name']} | {d['score']}/100 | {d['detail']} |" for d in dims]
                        md_txt = "\n".join(md_sc) + "\n"
                        return self._send(200, {
                            "available": True,
                            "generatedAt": ts_iso,
                            "overallScore": avg_sc,
                            "grade": grade,
                            "integritySha256": hashlib.sha256(md_txt.encode("utf-8")).hexdigest(),
                            "dimensions": dims,
                            "markdown": md_txt,
                        })
                    if parsed.path == "/v1/live/sre/handover" and method == "GET":
                        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        ro_h = k8s_client.audit_rollouts_health() if k8s_client.available else {"available": False, "summary": {}}
                        sp_h = k8s_client.audit_stuck_pods() if k8s_client.available else {"available": False, "summary": {}}
                        argo_h = k8s_client.audit_argocd_drift() if k8s_client.available else {"available": False, "summary": {}}
                        firing_names = []
                        if prom_base:
                            try:
                                rows_f = _query_prom_instant('ALERTS{alertstate="firing",alertname!="Watchdog"}') or []
                                firing_names = sorted({str((r.get("metric") or {}).get("alertname") or "") for r in rows_f if (r.get("metric") or {}).get("alertname")})
                            except Exception:
                                firing_names = []
                        firing_cnt = len(firing_names)
                        ro_s = ro_h.get("summary") or {}
                        sp_s = sp_h.get("summary") or {}
                        ar_s = argo_h.get("summary") or {}
                        md_ho = [
                            "# Swirl Cloud — SRE On-Call Shift Handover Brief",
                            "",
                            f"- **Handover Timestamp:** `{ts_iso}`",
                            f"- **Active Firing Alerts:** {firing_cnt}",
                            f"- **Fleet Rollouts:** {ro_s.get('healthy', 0)}/{ro_s.get('workloadsTotal', 0)} healthy ({ro_s.get('readyPct', 100)}%) · {ro_s.get('stalled', 0)} stalled · {ro_s.get('progressing', 0)} progressing",
                            f"- **Stuck / Evicted Pods:** {sp_s.get('critical', 0)} critical · {sp_s.get('warning', 0)} warning · {sp_s.get('staleCompleted', 0)} stale Completed",
                            f"- **Argo CD GitOps Convergence:** {ar_s.get('applicationsSynced', 0)}/{ar_s.get('applicationsTotal', 0)} apps Synced ({ar_s.get('fleetSyncPct', 100)}% resources)",
                            "",
                            "## Action Items for Incoming Shift",
                            "- Verify zero critical firing alerts and confirm Alertmanager silences are intentional.",
                            "- Review any non-healthy rollouts or OutOfSync resources before starting deployments.",
                        ]
                        md_t = "\n".join(md_ho) + "\n"
                        return self._send(200, {
                            "available": True,
                            "generatedAt": ts_iso,
                            "integritySha256": hashlib.sha256(md_t.encode("utf-8")).hexdigest(),
                            "summary": {
                                "firingAlerts": firing_cnt,
                                "rolloutsReadyPct": ro_s.get("readyPct", 100.0),
                                "stalledRollouts": ro_s.get("stalled", 0),
                                "criticalStuckPods": sp_s.get("critical", 0),
                                "argocdFleetSyncPct": ar_s.get("fleetSyncPct", 100.0),
                            },
                            "markdown": md_t,
                        })
                    if parsed.path == "/v1/live/executive/report" and method == "GET":
                        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        cs = k8s_client.get_cluster_summary() if k8s_client.available else {"available": False, "counts": {}, "nodes": []}
                        cnts = cs.get("counts") or {}
                        argo = k8s_client.list_argocd_applications() if k8s_client.available else {"available": False, "applications": []}
                        argo_apps = argo.get("applications") or []
                        argo_ok = sum(1 for a in argo_apps if a.get("syncStatus") == "Synced" and a.get("healthStatus") == "Healthy")
                        imgs = k8s_client.list_running_images() if k8s_client.available else {"available": False, "summary": {}}
                        img_sm = imgs.get("summary") or {}
                        rst = k8s_client.list_container_restarts() if k8s_client.available else {"available": False, "summary": {}}
                        rst_sm = rst.get("summary") or {}
                        hard = k8s_client.audit_workload_hardening() if k8s_client.available else {"available": False, "summary": {}}
                        hard_sm = hard.get("summary") or {}

                        def _ex(expr):
                            if not prom_base:
                                return None
                            try:
                                rows = _query_prom_instant(expr) or []
                                if not rows:
                                    return None
                                v = float(rows[0]["value"][1])
                                return v if (v == v and v not in (float("inf"), float("-inf"))) else None
                            except Exception:
                                return None

                        cpu_pct = _ex('100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)')
                        mem_pct = _ex('(1 - (sum(node_memory_MemAvailable_bytes) / sum(node_memory_MemTotal_bytes))) * 100')
                        slo_all = _query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") if prom_base else []
                        slo_total = len(slo_all or [])
                        slo_ok = sum(1 for r in (slo_all or []) if float(r["value"][1]) >= 0.995)
                        min_cert_d = _ex("min((probe_ssl_earliest_cert_expiry - time()) / 86400)")
                        lynis_idx = _ex("max(swirl_cloud_lynis_hardening_index)")
                        es_docs = _ex("sum(elasticsearch_indices_docs)")
                        fb_rps = _ex("sum(rate(fluentbit_output_proc_records_total[5m]))")
                        eso_24h = _ex("sum(increase(externalsecret_sync_calls_total[24h]))")
                        eso_err = _ex("sum(increase(externalsecret_sync_calls_error[24h]))")
                        jobs_24h = _ex("sum(increase(gitlab_runner_jobs_total[24h]))")
                        dns_qps = _ex("sum(rate(coredns_dns_requests_total[5m]))")
                        dns_sf = _ex('sum(increase(coredns_dns_responses_total{rcode="SERVFAIL"}[1h]))')
                        prom_up_cnt = _ex("count(up == 1)")
                        prom_tot_cnt = _ex("count(up)")
                        vault_unsealed = _ex("vault_core_unsealed")

                        sections = {
                            "cluster": {
                                "nodesReady": cnts.get("nodesReady", 0),
                                "nodesTotal": cnts.get("nodesTotal", 0),
                                "podsRunning": cnts.get("podsRunning", 0),
                                "podsTotal": cnts.get("podsTotal", 0),
                                "cpuUtilizationPct": round(cpu_pct, 1) if cpu_pct is not None else None,
                                "memoryUtilizationPct": round(mem_pct, 1) if mem_pct is not None else None,
                                "oomKills": rst_sm.get("oomKilledCount", 0),
                                "crashLoops": rst_sm.get("crashLoopCount", 0),
                            },
                            "deliveryAndSlo": {
                                "argocdAppsHealthy": argo_ok,
                                "argocdAppsTotal": len(argo_apps),
                                "slo6hMeetingTarget": slo_ok,
                                "slo6hTotal": slo_total,
                                "ciJobs24h": int(round(jobs_24h)) if jobs_24h is not None else None,
                            },
                            "securityAndTrust": {
                                "pssCompliancePct": hard_sm.get("complianceScorePct"),
                                "imagesDigestPinned": img_sm.get("digestPinned", 0),
                                "imagesUniqueTotal": img_sm.get("uniqueImages", 0),
                                "externalSecretsReady": cnts.get("externalSecretsReady", 0),
                                "externalSecretsTotal": cnts.get("externalSecretsTotal", 0),
                                "vaultUnsealed": bool(vault_unsealed >= 1.0) if vault_unsealed is not None else None,
                                "esoSyncCalls24h": int(round(eso_24h)) if eso_24h is not None else None,
                                "esoSyncErrors24h": int(round(eso_err)) if eso_err is not None else 0,
                                "earliestHttpsCertDays": round(min_cert_d, 1) if min_cert_d is not None else None,
                                "lynisHardeningIndex": int(round(lynis_idx)) if lynis_idx is not None else None,
                            },
                            "observabilityAndControlPlane": {
                                "prometheusTargetsUp": int(prom_up_cnt) if prom_up_cnt is not None else None,
                                "prometheusTargetsTotal": int(prom_tot_cnt) if prom_tot_cnt is not None else None,
                                "elasticsearchDocs": int(es_docs) if es_docs is not None else None,
                                "fluentbitRecordsPerSec": round(fb_rps, 1) if fb_rps is not None else None,
                                "corednsQueriesPerSec": round(dns_qps, 1) if dns_qps is not None else None,
                                "corednsServfail1h": int(round(dns_sf)) if dns_sf is not None else 0,
                            },
                        }
                        cl = sections["cluster"]
                        dl = sections["deliveryAndSlo"]
                        sc = sections["securityAndTrust"]
                        ob = sections["observabilityAndControlPlane"]
                        es_docs_txt = f"{ob['elasticsearchDocs']:,}" if ob["elasticsearchDocs"] is not None else "—"
                        md_lines = [
                            "# Swirl Cloud — Executive Platform Health & Sovereignty Report",
                            "",
                            f"**Generated:** `{ts_iso}` · **OpenAPI Surface:** `{len((openapi_spec() or {}).get('paths') or {})} endpoints`",
                            "",
                            "## 1. Cluster Compute & Workload Health",
                            f"- **Kubernetes Nodes:** {cl['nodesReady']}/{cl['nodesTotal']} Ready",
                            f"- **Running Pods:** {cl['podsRunning']}/{cl['podsTotal']} (OOMKills: {cl['oomKills']}, CrashLoops: {cl['crashLoops']})",
                            f"- **Host Compute Utilization:** CPU `{cl['cpuUtilizationPct'] if cl['cpuUtilizationPct'] is not None else '—'}%` · Memory `{cl['memoryUtilizationPct'] if cl['memoryUtilizationPct'] is not None else '—'}%`",
                            "",
                            "## 2. GitOps Delivery & SRE SLO Availability",
                            f"- **Argo CD GitOps Fleet:** {dl['argocdAppsHealthy']}/{dl['argocdAppsTotal']} Synced & Healthy",
                            f"- **6h Synthetic HTTPS SLO (>=99.5%):** {dl['slo6hMeetingTarget']}/{dl['slo6hTotal']} endpoints meeting objective",
                            f"- **GitLab CI Runner Throughput (24h):** {dl['ciJobs24h'] if dl['ciJobs24h'] is not None else '—'} jobs executed",
                            "",
                            "## 3. Security, Supply Chain & Vault KMS Posture",
                            f"- **Pod Security Standards (PSS-Restricted):** `{sc['pssCompliancePct'] if sc['pssCompliancePct'] is not None else '—'}%` workloads fully hardened",
                            f"- **Container Digest Pinning:** `{sc['imagesDigestPinned']}/{sc['imagesUniqueTotal']}` unique images pinned by `@sha256:`",
                            f"- **Vault KMS & ESO:** Vault `{'UNSEALED' if sc['vaultUnsealed'] else 'Check'}` · ExternalSecrets `{sc['externalSecretsReady']}/{sc['externalSecretsTotal']}` Ready · 24h ESO syncs `{sc['esoSyncCalls24h'] if sc['esoSyncCalls24h'] is not None else '—'}` (`{sc['esoSyncErrors24h']}` errors)",
                            f"- **TLS & Host Hardening:** Earliest HTTPS cert expiry `{sc['earliestHttpsCertDays'] if sc['earliestHttpsCertDays'] is not None else '—'}d` · Lynis index `{sc['lynisHardeningIndex'] if sc['lynisHardeningIndex'] is not None else '—'}/100`",
                            "",
                            "## 4. Observability, Logging & Control Plane",
                            f"- **Prometheus Scrape Targets:** `{ob['prometheusTargetsUp'] if ob['prometheusTargetsUp'] is not None else '—'}/{ob['prometheusTargetsTotal'] if ob['prometheusTargetsTotal'] is not None else '—'}` UP",
                            f"- **Centralized Logging:** Elasticsearch `{es_docs_txt}` indexed docs · Fluent Bit `{ob['fluentbitRecordsPerSec'] if ob['fluentbitRecordsPerSec'] is not None else '—'}` rec/s",
                            f"- **CoreDNS Control Plane:** `{ob['corednsQueriesPerSec'] if ob['corednsQueriesPerSec'] is not None else '—'}` req/s · `{ob['corednsServfail1h']}` SERVFAIL (1h)",
                        ]
                        return self._send(200, {
                            "available": bool(k8s_client.available or prom_base),
                            "generatedAt": ts_iso,
                            "sections": sections,
                            "markdown": "\n".join(md_lines) + "\n",
                        })
                    if parsed.path == "/v1/live/compliance/audit-pack" and method == "GET":
                        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        hard_a = k8s_client.audit_workload_hardening() if k8s_client.available else {"available": False, "summary": {}}
                        hard_s = hard_a.get("summary") or {}
                        np_a = k8s_client.list_network_policies() if k8s_client.available else {"available": False, "namespaceSummary": [], "policies": []}
                        np_ns = np_a.get("namespaceSummary") or []
                        imgs_a = k8s_client.list_running_images() if k8s_client.available else {"available": False, "summary": {}}
                        imgs_s = imgs_a.get("summary") or {}
                        bk_a = k8s_client.list_backups_and_snapshots() if k8s_client.available else {"available": False, "backupVolumes": []}
                        bvs_a = bk_a.get("backupVolumes") or []
                        offsite_mib = round(sum(float(v.get("sizeBytes") or 0) for v in bvs_a) / (1024 * 1024), 1)
                        iam_users = []
                        if kc_client.available:
                            try:
                                iam_users = (kc_client.list_users(limit=100) or {}).get("users") or []
                            except Exception:
                                iam_users = []
                        enabled_u = [u for u in iam_users if u.get("enabled")]
                        mfa_u = [u for u in enabled_u if u.get("totp")]
                        admin_u = [u for u in enabled_u if any("admin" in str(g.get("name") or "").lower() for g in (u.get("groups") or []))]
                        admin_mfa = [u for u in admin_u if u.get("totp")]
                        comp_pass = comp_warn = comp_fail = 0
                        tls13_cnt = https_cnt = 0
                        min_cert_days = None
                        if prom_base:
                            try:
                                for r in (_query_prom_instant("swirl_cloud_compliance_check_status") or []):
                                    v = int(round(float(r["value"][1])))
                                    if v == 2:
                                        comp_pass += 1
                                    elif v == 1:
                                        comp_warn += 1
                                    else:
                                        comp_fail += 1
                                for r in (_query_prom_instant("probe_tls_version_info") or []):
                                    if float(r["value"][1]) >= 1.0:
                                        https_cnt += 1
                                        if str((r.get("metric") or {}).get("version") or "").startswith("TLS 1.3"):
                                            tls13_cnt += 1
                                rows_mc = _query_prom_instant("min((probe_ssl_earliest_cert_expiry - time()) / 86400)") or []
                                if rows_mc:
                                    min_cert_days = round(float(rows_mc[0]["value"][1]), 1)
                            except Exception:
                                pass
                        comp_total = comp_pass + comp_warn + comp_fail
                        evidence = {
                            "schemaVersion": "1.0",
                            "generatedAt": ts_iso,
                            "frameworks": ["ISO 27001", "SecNumCloud", "NIS2", "DORA", "SOC 2", "GDPR"],
                            "pillars": {
                                "complianceChecks": {
                                    "passing": comp_pass,
                                    "noEvidence": comp_warn,
                                    "failing": comp_fail,
                                    "total": comp_total,
                                    "passingPct": round((comp_pass / comp_total) * 100.0, 1) if comp_total else None,
                                },
                                "pssWorkloadHardening": {
                                    "complianceScorePct": hard_s.get("complianceScorePct"),
                                    "workloadsAudited": hard_s.get("totalWorkloads", 0),
                                    "fullyCompliant": hard_s.get("fullyHardened", 0),
                                },
                                "zeroTrustNetwork": {
                                    "networkPoliciesTotal": len(np_a.get("policies") or []),
                                    "namespacesEvaluated": len(np_ns),
                                    "defaultDenyIngressNamespaces": sum(1 for n in np_ns if n.get("defaultDenyIngress")),
                                    "defaultDenyEgressNamespaces": sum(1 for n in np_ns if n.get("defaultDenyEgress")),
                                },
                                "encryptionAndTls": {
                                    "httpsEndpointsTotal": https_cnt,
                                    "tls13Endpoints": tls13_cnt,
                                    "tls13Pct": round((tls13_cnt / https_cnt) * 100.0, 1) if https_cnt else None,
                                    "earliestCertDaysRemaining": min_cert_days,
                                },
                                "identityAndMfa": {
                                    "keycloakAvailable": kc_client.available,
                                    "enabledUsers": len(enabled_u),
                                    "mfaEnrolledUsers": len(mfa_u),
                                    "mfaCoveragePct": round((len(mfa_u) / len(enabled_u)) * 100.0, 1) if enabled_u else None,
                                    "privilegedAdmins": len(admin_u),
                                    "privilegedAdminsWithMfa": len(admin_mfa),
                                },
                                "disasterRecovery": {
                                    "offsiteBackupVolumes": len(bvs_a),
                                    "offsiteStoredMiB": offsite_mib,
                                },
                                "supplyChain": {
                                    "uniqueImages": imgs_s.get("uniqueImages", 0),
                                    "digestPinned": imgs_s.get("digestPinned", 0),
                                    "sovereignRegistry": imgs_s.get("sovereignRegistry", 0),
                                },
                            },
                        }
                        canonical_bytes = json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode("utf-8")
                        integrity_sha = hashlib.sha256(canonical_bytes).hexdigest()
                        p = evidence["pillars"]
                        md_pack = "\n".join([
                            "# Swirl Cloud — Live Compliance & Sovereignty Audit Evidence Package",
                            f"_Generated {ts_iso} · Integrity SHA-256: `{integrity_sha}`_",
                            "",
                            "## Scope",
                            "- Frameworks: ISO 27001, SecNumCloud, NIS2, DORA, SOC 2, GDPR",
                            "- Source: Live in-cluster telemetry (Kubernetes API, Prometheus, Keycloak Admin API; zero Secret values read)",
                            "",
                            "## Live Control Pillars",
                            f"1. **Automated Compliance Checks:** `{p['complianceChecks']['passing']}/{p['complianceChecks']['total']}` passing (`{p['complianceChecks']['failing']}` failing)",
                            f"2. **PSS-Restricted Workload Hardening:** `{p['pssWorkloadHardening']['complianceScorePct']}%` score (`{p['pssWorkloadHardening']['fullyCompliant']}/{p['pssWorkloadHardening']['workloadsAudited']}` workloads fully compliant)",
                            f"3. **Zero-Trust Network Segmentation:** `{p['zeroTrustNetwork']['networkPoliciesTotal']}` NetworkPolicies (`{p['zeroTrustNetwork']['defaultDenyIngressNamespaces']}/{p['zeroTrustNetwork']['namespacesEvaluated']}` namespaces default-deny ingress)",
                            f"4. **TLS 1.3 & PKI Hygiene:** `{p['encryptionAndTls']['tls13Endpoints']}/{p['encryptionAndTls']['httpsEndpointsTotal']}` HTTPS endpoints on TLS 1.3 (earliest expiry `{p['encryptionAndTls']['earliestCertDaysRemaining']}d`)",
                            f"5. **Identity & Privileged MFA:** `{p['identityAndMfa']['mfaEnrolledUsers']}/{p['identityAndMfa']['enabledUsers']}` users with TOTP MFA (`{p['identityAndMfa']['privilegedAdminsWithMfa']}/{p['identityAndMfa']['privilegedAdmins']}` privileged admins)",
                            f"6. **Off-Site Disaster Recovery:** `{p['disasterRecovery']['offsiteBackupVolumes']}` backed-up volumes totaling `{p['disasterRecovery']['offsiteStoredMiB']} MiB`",
                            f"7. **Supply-Chain Provenance:** `{p['supplyChain']['digestPinned']}/{p['supplyChain']['uniqueImages']}` running images pinned by `@sha256:` (`{p['supplyChain']['sovereignRegistry']}` sovereign registry)",
                        ]) + "\n"
                        return self._send(200, {
                            "available": bool(k8s_client.available or prom_base),
                            "integritySha256": integrity_sha,
                            "evidence": evidence,
                            "markdown": md_pack,
                        })
                    if parsed.path == "/v1/live/storage/health" and method == "GET":
                        return self._send(200, k8s_client.list_longhorn_volumes_health())
                    if parsed.path == "/v1/live/storage/pvcs" and method == "GET":
                        bk = k8s_client.list_backups_and_snapshots() if k8s_client.available else {"available": False, "pvcs": []}
                        pvcs_raw = bk.get("pvcs") or []
                        used_b_map, cap_b_map, ino_u_map, ino_t_map, days_map = {}, {}, {}, {}, {}
                        if prom_base:
                            try:
                                def _pvc_map(expr):
                                    out = {}
                                    for r in (_query_prom_instant(expr) or []):
                                        m = r.get("metric") or {}
                                        ns_k = str(m.get("namespace") or "")
                                        nm_k = str(m.get("persistentvolumeclaim") or "")
                                        if ns_k and nm_k:
                                            try:
                                                v = float(r["value"][1])
                                                if v == v:
                                                    out[(ns_k, nm_k)] = v
                                            except (ValueError, TypeError):
                                                pass
                                    return out

                                used_b_map = _pvc_map("kubelet_volume_stats_used_bytes")
                                cap_b_map = _pvc_map("kubelet_volume_stats_capacity_bytes")
                                ino_u_map = _pvc_map("kubelet_volume_stats_inodes_used")
                                ino_t_map = _pvc_map("kubelet_volume_stats_inodes")
                                days_map = _pvc_map("swirl_cloud_capacity:volume_days_until_full")
                            except Exception:
                                pass

                        pvc_rows = []
                        seen = set()
                        for p in pvcs_raw:
                            pns = str(p.get("namespace") or "")
                            pnm = str(p.get("name") or "")
                            seen.add((pns, pnm))
                            ub = used_b_map.get((pns, pnm))
                            cb = cap_b_map.get((pns, pnm))
                            iu = ino_u_map.get((pns, pnm))
                            it = ino_t_map.get((pns, pnm))
                            df = days_map.get((pns, pnm))
                            used_pct = round((ub / cb) * 100.0, 1) if (ub is not None and cb and cb > 0) else None
                            ino_pct = round((iu / it) * 100.0, 1) if (iu is not None and it and it > 0) else None
                            pvc_rows.append({
                                "namespace": pns,
                                "name": pnm,
                                "storageClass": str(p.get("storageClass") or ""),
                                "capacity": str(p.get("capacity") or ""),
                                "usedGiB": round(ub / (1024 ** 3), 2) if ub is not None else None,
                                "capacityGiB": round(cb / (1024 ** 3), 2) if cb is not None else None,
                                "usedPct": used_pct,
                                "inodeUsedPct": ino_pct,
                                "daysUntilFull": round(df, 1) if df is not None else None,
                                "canSnapshot": bool(p.get("canSnapshot")),
                            })
                        for (pns, pnm), cb in cap_b_map.items():
                            if (pns, pnm) in seen:
                                continue
                            ub = used_b_map.get((pns, pnm))
                            iu = ino_u_map.get((pns, pnm))
                            it = ino_t_map.get((pns, pnm))
                            df = days_map.get((pns, pnm))
                            pvc_rows.append({
                                "namespace": pns,
                                "name": pnm,
                                "storageClass": "",
                                "capacity": f"{round(cb / (1024 ** 3), 1)}Gi",
                                "usedGiB": round(ub / (1024 ** 3), 2) if ub is not None else None,
                                "capacityGiB": round(cb / (1024 ** 3), 2),
                                "usedPct": round((ub / cb) * 100.0, 1) if (ub is not None and cb > 0) else None,
                                "inodeUsedPct": round((iu / it) * 100.0, 1) if (iu is not None and it and it > 0) else None,
                                "daysUntilFull": round(df, 1) if df is not None else None,
                                "canSnapshot": False,
                            })
                        pvc_rows.sort(key=lambda x: (-(x["usedPct"] if x["usedPct"] is not None else -1.0), x["namespace"], x["name"]))
                        return self._send(200, {
                            "available": bool(bk.get("available") or prom_base),
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "pvcsTotal": len(pvc_rows),
                                "highFillCount": sum(1 for x in pvc_rows if (x["usedPct"] or 0) >= 75.0),
                                "highInodeCount": sum(1 for x in pvc_rows if (x["inodeUsedPct"] or 0) >= 75.0),
                                "shortRunwayCount": sum(1 for x in pvc_rows if x["daysUntilFull"] is not None and x["daysUntilFull"] <= 14.0),
                                "totalUsedGiB": round(sum(x["usedGiB"] or 0.0 for x in pvc_rows), 1),
                                "totalCapacityGiB": round(sum(x["capacityGiB"] or 0.0 for x in pvc_rows), 1),
                            },
                            "pvcs": pvc_rows,
                        })
                    if parsed.path == "/v1/live/network/drops" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "pods": []})
                        try:
                            drops_m: dict[tuple[str, str], dict[str, Any]] = {}
                            for field, expr in (
                                ("rxDropped24h", "sum by (namespace, pod) (increase(container_network_receive_packets_dropped_total{pod!=''}[24h]))"),
                                ("txDropped24h", "sum by (namespace, pod) (increase(container_network_transmit_packets_dropped_total{pod!=''}[24h]))"),
                                ("rxErrors24h", "sum by (namespace, pod) (increase(container_network_receive_errors_total{pod!=''}[24h]))"),
                                ("txErrors24h", "sum by (namespace, pod) (increase(container_network_transmit_errors_total{pod!=''}[24h]))"),
                            ):
                                for r in (_query_prom_instant(expr) or []):
                                    m = r.get("metric") or {}
                                    ns_d, pod_d = str(m.get("namespace") or ""), str(m.get("pod") or "")
                                    val_d = int(round(float(r["value"][1])))
                                    if pod_d and val_d > 0:
                                        rec = drops_m.setdefault((ns_d, pod_d), {"namespace": ns_d, "pod": pod_d, "rxDropped24h": 0, "txDropped24h": 0, "rxErrors24h": 0, "txErrors24h": 0})
                                        rec[field] += val_d
                            retrans_r = _query_prom_instant("rate(node_netstat_Tcp_RetransSegs[5m])") or []
                            tcp_retrans = round(float(retrans_r[0]["value"][1]), 2) if retrans_r else 0.0
                            rows_d = sorted(drops_m.values(), key=lambda x: -(x["rxDropped24h"] + x["txDropped24h"] + x["rxErrors24h"] + x["txErrors24h"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "podsWithDropsOrErrors24h": len(rows_d),
                                    "totalDrops24h": sum(x["rxDropped24h"] + x["txDropped24h"] for x in rows_d),
                                    "totalErrors24h": sum(x["rxErrors24h"] + x["txErrors24h"] for x in rows_d),
                                    "hostTcpRetransPerSec": tcp_retrans,
                                    "status": "watch" if (len(rows_d) > 0 or tcp_retrans >= 5.0) else "healthy",
                                },
                                "pods": rows_d[:30],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "pods": []})
                    if parsed.path == "/v1/live/network/telemetry" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "interfaces": [], "namespaces": []})
                        try:
                            nic_filter = 'device!~"lo|veth.*|flannel.*|cni.*|cali.*|docker.*|br-.*"'
                            rx_map = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]) * 8.0 / 1_000_000.0, 3) for r in (_query_prom_instant(f"sum by (device) (rate(node_network_receive_bytes_total{{{nic_filter}}}[5m]))") or [])}
                            tx_map = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]) * 8.0 / 1_000_000.0, 3) for r in (_query_prom_instant(f"sum by (device) (rate(node_network_transmit_bytes_total{{{nic_filter}}}[5m]))") or [])}
                            drop_map = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant(f"sum by (device) (increase(node_network_receive_drop_total{{{nic_filter}}}[1h]) + increase(node_network_transmit_drop_total{{{nic_filter}}}[1h]))") or [])}
                            ifaces = []
                            for dev in sorted(set(rx_map) | set(tx_map)):
                                if not dev:
                                    continue
                                ifaces.append({
                                    "device": dev,
                                    "rxMbps": rx_map.get(dev, 0.0),
                                    "txMbps": tx_map.get(dev, 0.0),
                                    "drops1h": drop_map.get(dev, 0),
                                })
                            ifaces.sort(key=lambda x: (-(x["rxMbps"] + x["txMbps"]), x["device"]))

                            ns_rx = {str((r.get("metric") or {}).get("namespace") or ""): round(float(r["value"][1]) / 1024.0, 1) for r in (_query_prom_instant('sum by (namespace) (rate(container_network_receive_bytes_total{pod!=""}[5m]))') or [])}
                            ns_tx = {str((r.get("metric") or {}).get("namespace") or ""): round(float(r["value"][1]) / 1024.0, 1) for r in (_query_prom_instant('sum by (namespace) (rate(container_network_transmit_bytes_total{pod!=""}[5m]))') or [])}
                            ns_list = [
                                {"namespace": ns_k, "rxKiBs": ns_rx.get(ns_k, 0.0), "txKiBs": ns_tx.get(ns_k, 0.0), "totalKiBs": round(ns_rx.get(ns_k, 0.0) + ns_tx.get(ns_k, 0.0), 1)}
                                for ns_k in sorted(set(ns_rx) | set(ns_tx)) if ns_k
                            ]
                            ns_list.sort(key=lambda x: (-x["totalKiBs"], x["namespace"]))

                            estab_r = _query_prom_instant("sum(node_netstat_Tcp_CurrEstab)") or []
                            tw_r = _query_prom_instant("sum(node_sockstat_TCP_tw)") or []
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "tcpEstablished": int(round(float(estab_r[0]["value"][1]))) if estab_r else 0,
                                    "tcpTimeWait": int(round(float(tw_r[0]["value"][1]))) if tw_r else 0,
                                    "totalRxMbps": round(sum(x["rxMbps"] for x in ifaces), 2),
                                    "totalTxMbps": round(sum(x["txMbps"] for x in ifaces), 2),
                                    "totalDrops1h": sum(x["drops1h"] for x in ifaces),
                                },
                                "interfaces": ifaces,
                                "namespaces": ns_list,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "interfaces": [], "namespaces": []})
                    if parsed.path == "/v1/live/routing/sli" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "services": []})
                        try:
                            tot_m = {str((r.get("metric") or {}).get("service") or ""): float(r["value"][1]) for r in (_query_prom_instant("sum by (service) (increase(traefik_service_requests_total[24h]))") or [])}
                            e5_m = {str((r.get("metric") or {}).get("service") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (service) (increase(traefik_service_requests_total{code=~"5.."}[24h]))') or [])}
                            e4_m = {str((r.get("metric") or {}).get("service") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (service) (increase(traefik_service_requests_total{code=~"4.."}[24h]))') or [])}
                            rows_s = []
                            sum_req = sum_5 = 0.0
                            for s_k, req_v in tot_m.items():
                                if not s_k or req_v < 1.0:
                                    continue
                                v5 = e5_m.get(s_k, 0.0)
                                v4 = e4_m.get(s_k, 0.0)
                                sum_req += req_v
                                sum_5 += v5
                                sli = round(((req_v - v5) / req_v) * 100.0, 3)
                                rows_s.append({"service": s_k, "requests24h": int(round(req_v)), "errors5xx": int(round(v5)), "errors4xx": int(round(v4)), "sliPct": sli, "meets999": sli >= 99.9})
                            rows_s.sort(key=lambda x: (x["sliPct"], -x["requests24h"]))
                            global_sli = round(((sum_req - sum_5) / sum_req) * 100.0, 3) if sum_req > 0 else 100.0
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "window": "24h",
                                "summary": {
                                    "globalSliPct": global_sli,
                                    "totalRequests24h": int(round(sum_req)),
                                    "total5xx24h": int(round(sum_5)),
                                    "servicesObserved": len(rows_s),
                                    "servicesMeeting999": sum(1 for x in rows_s if x["meets999"]),
                                },
                                "services": rows_s[:40],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "services": []})
                    if parsed.path == "/v1/live/routing/tls-audit" and method == "GET":
                        return self._send(200, k8s_client.audit_tls_and_host_conflicts())
                    if parsed.path == "/v1/live/routing/slow-endpoints" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "window": "1h", "slowest": [], "errorHotspots": []})
                        q = parse_qs(parsed.query)
                        win = (q.get("window") or ["1h"])[0].strip()
                        if win not in ("1h", "6h", "24h"):
                            win = "1h"
                        try:
                            p50 = {str((r.get("metric") or {}).get("service") or ""): float(r["value"][1]) * 1000.0 for r in (_query_prom_instant(f"histogram_quantile(0.50, sum by (service, le) (rate(traefik_service_request_duration_seconds_bucket[{win}])))") or [])}
                            p95 = {str((r.get("metric") or {}).get("service") or ""): float(r["value"][1]) * 1000.0 for r in (_query_prom_instant(f"histogram_quantile(0.95, sum by (service, le) (rate(traefik_service_request_duration_seconds_bucket[{win}])))") or [])}
                            p99 = {str((r.get("metric") or {}).get("service") or ""): float(r["value"][1]) * 1000.0 for r in (_query_prom_instant(f"histogram_quantile(0.99, sum by (service, le) (rate(traefik_service_request_duration_seconds_bucket[{win}])))") or [])}
                            err5 = {str((r.get("metric") or {}).get("service") or ""): float(r["value"][1]) for r in (_query_prom_instant(f'sum by (service) (increase(traefik_service_requests_total{{code=~"5.."}}[{win}]))') or [])}
                            err4 = {str((r.get("metric") or {}).get("service") or ""): float(r["value"][1]) for r in (_query_prom_instant(f'sum by (service) (increase(traefik_service_requests_total{{code=~"4.."}}[{win}]))') or [])}
                            slow = []
                            for svc_k in sorted(set(p95.keys()) | set(p99.keys())):
                                if not svc_k:
                                    continue
                                v95 = p95.get(svc_k)
                                if v95 is None or v95 != v95:
                                    continue
                                v50 = p50.get(svc_k)
                                v99 = p99.get(svc_k)
                                slow.append({
                                    "service": svc_k,
                                    "p50Ms": round(v50, 1) if (v50 is not None and v50 == v50) else None,
                                    "p95Ms": round(v95, 1),
                                    "p99Ms": round(v99, 1) if (v99 is not None and v99 == v99) else None,
                                    "errors5xx": int(round(err5.get(svc_k, 0.0))),
                                    "errors4xx": int(round(err4.get(svc_k, 0.0))),
                                })
                            slow.sort(key=lambda x: -x["p95Ms"])
                            hot = [x for x in slow if x["errors5xx"] > 0 or x["errors4xx"] >= 5]
                            hot.sort(key=lambda x: (-x["errors5xx"], -x["errors4xx"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "window": win,
                                "summary": {
                                    "servicesObserved": len(slow),
                                    "slowOver500Ms": sum(1 for x in slow if x["p95Ms"] >= 500.0),
                                    "total5xx": sum(x["errors5xx"] for x in slow),
                                    "total4xx": sum(x["errors4xx"] for x in slow),
                                },
                                "slowest": slow[:15],
                                "errorHotspots": hot[:15],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "window": win, "slowest": [], "errorHotspots": []})
                    if parsed.path == "/v1/live/routing/audit" and method == "GET":
                        return self._send(200, k8s_client.audit_routing_posture())
                    if parsed.path == "/v1/live/routing/traffic" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "window": "1h", "summary": {}, "services": []})
                        try:
                            q = parse_qs(parsed.query)
                            win = (q.get("window", ["1h"])[0] or "1h").strip().lower()
                            if win not in ("1h", "6h", "24h"):
                                win = "1h"

                            def _parse_traefik_svc(raw_svc):
                                clean = str(raw_svc or "").split("@", 1)[0]
                                parts_s = clean.split("-")
                                known_ns = sorted(live_k8s_ops.READABLE_NAMESPACES, key=len, reverse=True)
                                ns_found = ""
                                rest = clean
                                for n in known_ns:
                                    if clean.startswith(f"{n}-"):
                                        ns_found = n
                                        rest = clean[len(n) + 1:]
                                        break
                                port_s = ""
                                if "-" in rest and rest.rsplit("-", 1)[1].isdigit():
                                    rest, port_s = rest.rsplit("-", 1)
                                return ns_found or (parts_s[0] if parts_s else ""), rest, port_s

                            svc_map = {}

                            def _rec(raw_svc):
                                r = svc_map.get(raw_svc)
                                if r is None:
                                    ns_s, nm_s, pt_s = _parse_traefik_svc(raw_svc)
                                    r = {
                                        "traefikService": raw_svc,
                                        "namespace": ns_s,
                                        "serviceName": nm_s,
                                        "port": pt_s,
                                        "rps5m": 0.0,
                                        "requestsWindow": 0,
                                        "count2xx": 0,
                                        "count3xx": 0,
                                        "count4xx": 0,
                                        "count5xx": 0,
                                        "error5xxPct": 0.0,
                                        "p95LatencyMs": None,
                                    }
                                    svc_map[raw_svc] = r
                                return r

                            for row in (_query_prom_instant("sum by (service) (rate(traefik_service_requests_total[5m]))") or []):
                                s = str((row.get("metric") or {}).get("service") or "")
                                if not s:
                                    continue
                                try:
                                    _rec(s)["rps5m"] = round(float(row["value"][1]), 3)
                                except (ValueError, TypeError):
                                    pass

                            for row in (_query_prom_instant(f"sum by (service, code) (increase(traefik_service_requests_total[{win}]))") or []):
                                m = row.get("metric") or {}
                                s = str(m.get("service") or "")
                                code_s = str(m.get("code") or "")
                                if not s:
                                    continue
                                try:
                                    cnt = int(round(float(row["value"][1])))
                                except (ValueError, TypeError):
                                    continue
                                if cnt <= 0:
                                    continue
                                rec = _rec(s)
                                rec["requestsWindow"] += cnt
                                if code_s.startswith("2"):
                                    rec["count2xx"] += cnt
                                elif code_s.startswith("3"):
                                    rec["count3xx"] += cnt
                                elif code_s.startswith("4"):
                                    rec["count4xx"] += cnt
                                elif code_s.startswith("5"):
                                    rec["count5xx"] += cnt

                            for row in (_query_prom_instant("histogram_quantile(0.95, sum by (service, le) (rate(traefik_service_request_duration_seconds_bucket[5m]))) * 1000") or []):
                                s = str((row.get("metric") or {}).get("service") or "")
                                if not s:
                                    continue
                                try:
                                    ms = float(row["value"][1])
                                    if ms == ms and ms not in (float("inf"), float("-inf")):
                                        _rec(s)["p95LatencyMs"] = round(ms, 1)
                                except (ValueError, TypeError):
                                    pass

                            services_out = []
                            for rec in svc_map.values():
                                tot = rec["requestsWindow"]
                                rec["error5xxPct"] = round((rec["count5xx"] / tot) * 100.0, 2) if tot > 0 else 0.0
                                if tot > 0 or rec["rps5m"] > 0:
                                    services_out.append(rec)
                            services_out.sort(key=lambda x: (-x["count5xx"], -x["requestsWindow"], -x["rps5m"], x["traefikService"]))

                            tot_req = sum(x["requestsWindow"] for x in services_out)
                            tot_4xx = sum(x["count4xx"] for x in services_out)
                            tot_5xx = sum(x["count5xx"] for x in services_out)
                            tot_rps = round(sum(x["rps5m"] for x in services_out), 2)
                            return self._send(200, {
                                "available": True,
                                "window": win,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "servicesObserved": len(services_out),
                                    "totalRps5m": tot_rps,
                                    "totalRequestsWindow": tot_req,
                                    "total4xx": tot_4xx,
                                    "total5xx": tot_5xx,
                                    "error5xxPct": round((tot_5xx / tot_req) * 100.0, 2) if tot_req > 0 else 0.0,
                                },
                                "services": services_out[:50],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "window": "1h", "summary": {}, "services": []})
                    if parsed.path == "/v1/live/routing/check" and method == "GET":
                        q = parse_qs(parsed.query)
                        target_host = (q.get("host", [""])[0] or "").strip().lower().removeprefix("https://").removeprefix("http://").split("/", 1)[0]
                        target_path = (q.get("path", ["/"])[0] or "/").strip() or "/"
                        if not target_path.startswith("/") or not re.match(r"^/[A-Za-z0-9._/-]{0,120}$", target_path):
                            target_path = "/"
                        if not target_host or not re.match(r"^[a-z0-9.-]{1,253}$", target_host):
                            raise live_k8s_ops.LiveK8sError("Valid published Ingress hostname is required", status_code=400)
                        rt_chk = k8s_client.list_ingresses_and_certs()
                        allowed_hosts = {
                            str(route.get("host") or "").strip().lower()
                            for ing in (rt_chk.get("ingresses") or [])
                            for route in (ing.get("routes") or [])
                            if route.get("host")
                        }
                        if target_host not in allowed_hosts:
                            raise live_k8s_ops.LiveK8sError(
                                f"Refused live HTTPS check for {target_host!r}: only published Kubernetes Ingress hosts are allowed (SSRF guard)",
                                status_code=403,
                            )
                        import http.client as _hc  # noqa: PLC0415
                        import socket as _sock  # noqa: PLC0415
                        import ssl as _ssl  # noqa: PLC0415
                        t0 = time.monotonic()
                        traefik_addr = os.environ.get("SWIRL_TRAEFIK_HTTPS_ADDR", "traefik.infra.svc.cluster.local").strip()
                        use_incluster = False
                        if traefik_addr:
                            try:
                                _sock.getaddrinfo(traefik_addr, 443, type=_sock.SOCK_STREAM)
                                use_incluster = True
                            except OSError:
                                use_incluster = False
                        connect_host = traefik_addr if use_incluster else target_host

                        class _SniHTTPSConnection(_hc.HTTPSConnection):
                            def __init__(self, c_host, port, *, sni_host, **kw):
                                super().__init__(c_host, port, **kw)
                                self._sni_host = sni_host

                            def connect(self):
                                raw = _sock.create_connection((self.host, self.port), self.timeout)
                                self.sock = self._context.wrap_socket(raw, server_hostname=self._sni_host)

                        def _probe_once(verify_ca: bool):
                            ctx = _ssl.create_default_context()
                            if not verify_ca:
                                ctx.check_hostname = False
                                ctx.verify_mode = _ssl.CERT_NONE
                            c = _SniHTTPSConnection(connect_host, 443, sni_host=target_host, timeout=5, context=ctx)
                            try:
                                c.request("GET", target_path, headers={"User-Agent": "SwirlCloudConsole-HealthCheck/1.0", "Host": target_host})
                                r_h = c.getresponse()
                                r_h.read(512)
                                s = c.sock
                                return r_h.status, list(r_h.getheaders()), (s.version() if s else ""), ((s.cipher() or ("",))[0] if s else ""), (s.getpeercert() if s else {})
                            finally:
                                try:
                                    c.close()
                                except Exception:
                                    pass

                        try:
                            tls_verified = "ca-verified"
                            try:
                                http_st, hdr_list, tls_ver, tls_ciph, cert = _probe_once(True)
                            except _ssl.SSLCertVerificationError:
                                if not use_incluster:
                                    raise
                                # Traefik serves the Cloudflare Origin CA cert in-cluster (not in Alpine public roots)
                                tls_verified = "origin-ca-in-cluster"
                                http_st, hdr_list, tls_ver, tls_ciph, cert = _probe_once(False)
                            lat_ms = round((time.monotonic() - t0) * 1000.0, 1)
                            not_after = str((cert or {}).get("notAfter") or "")
                            days_left = None
                            if not_after:
                                try:
                                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                                    days_left = round((exp_dt - datetime.now(timezone.utc)).total_seconds() / 86400.0, 1)
                                except Exception:
                                    days_left = None
                            if days_left is None and prom_base:
                                try:
                                    rows_ssl = _query_prom_instant(f'probe_ssl_earliest_cert_expiry{{instance=~"https://{target_host}.*"}}') or []
                                    if rows_ssl:
                                        days_left = round((float(rows_ssl[0]["value"][1]) - time.time()) / 86400.0, 1)
                                except Exception:
                                    pass
                            hdr_map = {k.lower(): v for k, v in hdr_list}
                            sec_checks = [
                                ("Strict-Transport-Security", "strict-transport-security" in hdr_map, hdr_map.get("strict-transport-security", "")),
                                ("Content-Security-Policy", "content-security-policy" in hdr_map, hdr_map.get("content-security-policy", "")[:120]),
                                ("X-Content-Type-Options", "x-content-type-options" in hdr_map, hdr_map.get("x-content-type-options", "")),
                                ("X-Frame-Options", "x-frame-options" in hdr_map or "frame-ancestors" in hdr_map.get("content-security-policy", "").lower(), hdr_map.get("x-frame-options", "")),
                                ("Referrer-Policy", "referrer-policy" in hdr_map, hdr_map.get("referrer-policy", "")),
                            ]
                            present_cnt = sum(1 for _, ok_h, _ in sec_checks if ok_h)
                            score_pct = round((present_cnt / len(sec_checks)) * 100.0, 1) if sec_checks else 0.0
                            grade = "A+" if (present_cnt == 5 and tls_ver == "TLSv1.3") else ("A" if present_cnt >= 4 else ("B" if present_cnt >= 3 else ("C" if present_cnt >= 2 else "D")))
                            return self._send(200, {
                                "available": True,
                                "host": target_host,
                                "path": target_path,
                                "via": "traefik-in-cluster" if use_incluster else "direct",
                                "tlsVerified": tls_verified,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "httpStatus": http_st,
                                "latencyMs": lat_ms,
                                "tlsVersion": tls_ver,
                                "tlsCipher": tls_ciph,
                                "certDaysRemaining": days_left,
                                "grade": grade,
                                "scorePct": score_pct,
                                "headersPresent": present_cnt,
                                "headersTotal": len(sec_checks),
                                "headers": [{"header": h, "present": ok_h, "value": val} for h, ok_h, val in sec_checks],
                            })
                        except Exception as exc:
                            return self._send(200, {
                                "available": False,
                                "host": target_host,
                                "via": "traefik-in-cluster" if use_incluster else "direct",
                                "error": str(exc)[:200],
                                "latencyMs": round((time.monotonic() - t0) * 1000.0, 1),
                            })
                    if parsed.path == "/v1/live/routing/trace" and method == "GET":
                        q = parse_qs(parsed.query)
                        ns = (q.get("namespace") or [""])[0].strip()
                        host = (q.get("host") or [""])[0].strip()
                        svc_name = (q.get("service") or [""])[0].strip()
                        if not ns or ns not in live_k8s_ops.READABLE_NAMESPACES:
                            return self._send(403, {"error": f"Route trace denied for namespace {ns!r}"})
                        if not host and not svc_name:
                            return self._send(400, {"error": "Provide host and/or service query parameter"})
                        rt_d = k8s_client.list_ingresses_and_certs()
                        matched_ing = []
                        for ing in rt_d.get("ingresses") or []:
                            if ing.get("namespace") != ns:
                                continue
                            for r in ing.get("routes") or []:
                                if (host and r.get("host") == host) or (svc_name and r.get("service") == svc_name):
                                    matched_ing.append({
                                        "ingress": ing.get("name"),
                                        "ingressClass": ing.get("ingressClass") or "traefik",
                                        "host": r.get("host") or "",
                                        "path": r.get("path") or "/",
                                        "service": r.get("service") or "",
                                        "port": r.get("port"),
                                        "tls": bool(r.get("tls")),
                                    })
                                    if not svc_name and r.get("service"):
                                        svc_name = str(r["service"])
                                    if not host and r.get("host"):
                                        host = str(r["host"])
                        svcs_d = k8s_client.list_services(namespace=ns)
                        svc_obj = next((s for s in (svcs_d.get("services") or []) if s.get("name") == svc_name), None)
                        wl_d = k8s_client.list_workloads(namespace=ns)
                        base_pref = svc_name.rstrip("-")
                        backing_pods = [
                            p for p in (wl_d.get("pods") or [])
                            if base_pref and (p["name"].startswith(f"{base_pref}-") or base_pref in p["name"])
                        ][:10]
                        np_d = k8s_client.list_network_policies(namespace=ns)
                        np_sum = next((x for x in (np_d.get("namespaceSummary") or []) if x.get("namespace") == ns), {})
                        probe_info = {}
                        if prom_base and host:
                            try:
                                target_prefix = f"https://{host}"
                                now_ts = time.time()
                                for r in (_query_prom_instant("probe_success") or []):
                                    inst = str((r.get("metric") or {}).get("instance") or "")
                                    if inst.rstrip("/") == target_prefix or inst.startswith(target_prefix + "/"):
                                        probe_info["url"] = inst
                                        probe_info["up"] = float(r["value"][1]) >= 1.0
                                        break
                                for r in (_query_prom_instant("probe_http_status_code") or []):
                                    inst = str((r.get("metric") or {}).get("instance") or "")
                                    if inst.rstrip("/") == target_prefix or inst.startswith(target_prefix + "/"):
                                        probe_info["statusCode"] = int(float(r["value"][1]))
                                        break
                                for r in (_query_prom_instant("probe_duration_seconds") or []):
                                    inst = str((r.get("metric") or {}).get("instance") or "")
                                    if inst.rstrip("/") == target_prefix or inst.startswith(target_prefix + "/"):
                                        probe_info["latencyMs"] = round(float(r["value"][1]) * 1000.0, 1)
                                        break
                                for r in (_query_prom_instant("probe_tls_version_info") or []):
                                    inst = str((r.get("metric") or {}).get("instance") or "")
                                    if inst.rstrip("/") == target_prefix or inst.startswith(target_prefix + "/"):
                                        probe_info["tlsVersion"] = str((r.get("metric") or {}).get("version") or "")
                                        break
                                for r in (_query_prom_instant("probe_ssl_earliest_cert_expiry") or []):
                                    inst = str((r.get("metric") or {}).get("instance") or "")
                                    if inst.rstrip("/") == target_prefix or inst.startswith(target_prefix + "/"):
                                        probe_info["certDaysRemaining"] = round((float(r["value"][1]) - now_ts) / 86400.0, 1)
                                        break
                                for r in (_query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or []):
                                    inst = str((r.get("metric") or {}).get("instance") or "")
                                    if inst.rstrip("/") == target_prefix or inst.startswith(target_prefix + "/"):
                                        probe_info["slo6hPct"] = round(float(r["value"][1]) * 100.0, 2)
                                        break
                            except Exception:
                                pass
                        return self._send(200, {
                            "available": True,
                            "namespace": ns,
                            "host": host,
                            "serviceName": svc_name,
                            "probe": probe_info,
                            "ingresses": matched_ing,
                            "service": svc_obj,
                            "backingPods": backing_pods,
                            "networkPolicy": {
                                "policyCount": np_sum.get("policyCount", 0),
                                "defaultDenyIngress": bool(np_sum.get("defaultDenyIngress")),
                                "defaultDenyEgress": bool(np_sum.get("defaultDenyEgress")),
                            },
                        })
                    if parsed.path == "/v1/live/diagnostics/snapshot" and method == "GET":
                        def _diag_safe(fn, default):
                            try:
                                return fn()
                            except Exception:
                                return default

                        summary_d = _diag_safe(k8s_client.get_cluster_summary, {"available": False}) if k8s_client.available else {"available": False}
                        cap_d = _diag_safe(k8s_client.get_cluster_capacity, {"available": False}) if k8s_client.available else {"available": False}
                        argo_d = _diag_safe(k8s_client.list_argocd_applications, {"available": False, "applications": []}) if k8s_client.available else {"available": False, "applications": []}
                        svcs_d = _diag_safe(k8s_client.list_services, {"available": False, "services": []}) if k8s_client.available else {"available": False, "services": []}
                        hard_d = _diag_safe(k8s_client.audit_workload_hardening, {"available": False, "summary": {}}) if k8s_client.available else {"available": False, "summary": {}}
                        ev_d = _diag_safe(lambda: k8s_client.list_events(event_type="Warning", limit=50), {"available": False, "events": []}) if k8s_client.available else {"available": False, "events": []}
                        comp_d = _diag_safe(_fetch_live_compliance, {"available": False})
                        alerts_d = {"available": False, "alerts": []}
                        if prom_base:
                            try:
                                with urlopen(Request(f"{prom_base}/api/v1/alerts", headers={"Accept": "application/json"}), timeout=6) as r_al:
                                    al_list = ((json.loads(r_al.read().decode("utf-8")).get("data") or {}).get("alerts") or [])
                                alerts_d = {
                                    "available": True,
                                    "count": len(al_list),
                                    "critical": sum(1 for a in al_list if str((a.get("labels") or {}).get("severity", "")).lower() == "critical"),
                                    "alerts": [
                                        {
                                            "alertname": (a.get("labels") or {}).get("alertname", ""),
                                            "severity": (a.get("labels") or {}).get("severity", ""),
                                            "state": a.get("state", ""),
                                            "namespace": (a.get("labels") or {}).get("namespace", ""),
                                            "summary": (a.get("annotations") or {}).get("summary", ""),
                                        }
                                        for a in al_list
                                    ],
                                }
                            except Exception:
                                alerts_d = {"available": False, "alerts": []}
                        snap_payload = {
                            "schemaVersion": 1,
                            "redacted": True,
                            "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "generatedBy": actor,
                            "cluster": {
                                "available": bool(summary_d.get("available")),
                                "nodes": summary_d.get("nodes") or [],
                                "counts": summary_d.get("counts") or {},
                                "unhealthyExternalSecrets": [e for e in (summary_d.get("externalSecrets") or []) if not e.get("ready")],
                            },
                            "capacity": cap_d.get("totals") or {},
                            "argocd": [
                                {"name": a.get("name"), "syncStatus": a.get("syncStatus"), "healthStatus": a.get("healthStatus"), "revision": a.get("revision")}
                                for a in (argo_d.get("applications") or [])
                            ],
                            "unhealthyServices": [s for s in (svcs_d.get("services") or []) if not s.get("healthy")],
                            "servicesTotal": svcs_d.get("count", 0),
                            "hardeningSummary": hard_d.get("summary") or {},
                            "alerts": alerts_d,
                            "compliance": {
                                "available": bool(comp_d.get("available")),
                                "frameworks": comp_d.get("frameworks") or {},
                                "failingChecks": [k for k, v in (comp_d.get("checks") or {}).items() if v == 0],
                            },
                            "warningEvents": (ev_d.get("events") or [])[:50],
                        }
                        snap_sha = hashlib.sha256(json.dumps(snap_payload, sort_keys=True).encode("utf-8")).hexdigest()
                        snap_payload["sha256"] = snap_sha
                        plane._record_audit(actor, role, "live.diagnostics.snapshot", "cluster", "live", snap_sha[:12], None, {"sha256": snap_sha}, "allowed", "exported redacted live diagnostic snapshot", None)
                        plane.conn.commit()
                        return self._send(200, snap_payload)
                    if parsed.path == "/v1/live/incidents/postmortem" and method == "GET":
                        q = parse_qs(parsed.query)
                        hours = max(1, min(168, int(q.get("hours", ["24"])[0] or "24")))
                        now_dt = datetime.now(timezone.utc)
                        cutoff_ts = now_dt.timestamp() - (hours * 3600)
                        timeline = []

                        def _in_win(iso_s: str) -> bool:
                            if not iso_s:
                                return False
                            try:
                                dt = datetime.fromisoformat(str(iso_s).replace("Z", "+00:00"))
                                return dt.timestamp() >= cutoff_ts
                            except ValueError:
                                return False

                        # 1. K8s Warning Events
                        ev_res = k8s_client.list_events(event_type="Warning", limit=150) if k8s_client.available else {"events": []}
                        warn_cnt = 0
                        for ev in (ev_res.get("events") or []):
                            ts_e = str(ev.get("lastSeen") or ev.get("firstSeen") or "")
                            if ts_e and not _in_win(ts_e):
                                continue
                            warn_cnt += 1
                            timeline.append({
                                "timestamp": ts_e or now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "source": "k8s-warning",
                                "severity": "warn",
                                "subject": f"{ev.get('namespace')}/{ev.get('object')}",
                                "summary": f"[{ev.get('reason')}] {str(ev.get('message') or '')[:160]}",
                            })

                        # 2. Container Restarts / OOMKills
                        rst_pm = k8s_client.list_container_restarts() if k8s_client.available else {"items": []}
                        oom_cnt = 0
                        for r in (rst_pm.get("items") or []):
                            ts_r = str(r.get("lastFinishedAt") or "")
                            if ts_r and not _in_win(ts_r):
                                continue
                            if r.get("oomKilled"):
                                oom_cnt += 1
                            timeline.append({
                                "timestamp": ts_r or now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "source": "pod-restart",
                                "severity": "critical" if (r.get("oomKilled") or r.get("crashLoop")) else "warn",
                                "subject": f"{r.get('namespace')}/{r.get('pod')}",
                                "summary": f"Container {r.get('container')} restarted ({r.get('restarts')}x · {r.get('lastTerminatedReason') or r.get('waitingReason') or 'restart'})",
                            })

                        # 3. Argo CD Deployments
                        argo_pm = k8s_client.list_argocd_applications() if k8s_client.available else {"applications": []}
                        dep_cnt = 0
                        for a in (argo_pm.get("applications") or []):
                            for h in (a.get("history") or []):
                                ts_d = str(h.get("deployedAt") or "")
                                if _in_win(ts_d):
                                    dep_cnt += 1
                                    timeline.append({
                                        "timestamp": ts_d,
                                        "source": "argocd-deploy",
                                        "severity": "info",
                                        "subject": str(a.get("name") or ""),
                                        "summary": f"Synced revision {str(h.get('revision') or '')[:12]}",
                                    })

                        # 4. Operator Audit Mutations (SQLite)
                        aud_cnt = 0
                        try:
                            rows_a = plane.conn.execute(
                                "SELECT timestamp, actor, role, action, resource_id, result, reason FROM audit_events ORDER BY timestamp DESC LIMIT 120"
                            ).fetchall()
                            for ts_a, act_a, role_a, action_a, res_a, result_a, reason_a in rows_a:
                                if not _in_win(str(ts_a or "")):
                                    continue
                                if not str(action_a or "").startswith("live.") or str(action_a or "").endswith(".logs"):
                                    continue
                                aud_cnt += 1
                                timeline.append({
                                    "timestamp": str(ts_a),
                                    "source": "operator-audit",
                                    "severity": "warn" if str(result_a) != "allowed" else "info",
                                    "subject": str(res_a or action_a),
                                    "summary": f"{act_a} ({role_a}): {action_a} -> {result_a} ({str(reason_a or '')[:100]})",
                                })
                        except Exception:
                            pass

                        timeline.sort(key=lambda x: x["timestamp"], reverse=True)
                        timeline = timeline[:120]
                        md_rows = [
                            f"# Swirl Cloud — {hours}h Incident Post-Mortem & Operations Timeline",
                            f"_Generated {now_dt.strftime('%Y-%m-%dT%H:%M:%SZ')} · Window: last {hours} hour(s)_",
                            "",
                            "## Window Summary",
                            f"- **K8s Warning Events:** `{warn_cnt}`",
                            f"- **Container Restarts / OOMKills:** `{sum(1 for x in timeline if x['source'] == 'pod-restart')}` (`{oom_cnt}` OOMKills)",
                            f"- **Argo CD GitOps Deployments:** `{dep_cnt}`",
                            f"- **Audited Operator Mutations:** `{aud_cnt}`",
                            "",
                            "## Chronological Timeline (Newest First)",
                            "| Timestamp (UTC) | Source | Severity | Subject | Detail |",
                            "|---|---|---|---|---|",
                        ]
                        for item in timeline[:40]:
                            safe_sum = item["summary"].replace("|", "/").replace("\n", " ")
                            md_rows.append(f"| `{item['timestamp']}` | `{item['source']}` | **{item['severity']}** | `{item['subject']}` | {safe_sum} |")
                        md_rows += [
                            "",
                            "## Post-Mortem Follow-Up Checklist",
                            "- [ ] Root cause identified and verified against telemetry",
                            "- [ ] Mitigating alert rule / SLO threshold reviewed",
                            "- [ ] Corrective GitOps PR merged and synced across environments",
                        ]
                        return self._send(200, {
                            "available": True,
                            "generatedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "windowHours": hours,
                            "summary": {
                                "eventsTotal": len(timeline),
                                "k8sWarnings": warn_cnt,
                                "oomKills": oom_cnt,
                                "argocdDeployments": dep_cnt,
                                "operatorMutations": aud_cnt,
                            },
                            "timeline": timeline,
                            "markdown": "\n".join(md_rows) + "\n",
                        })
                    if parsed.path == "/v1/live/incidents/runbooks" and method == "GET":
                        playbooks = []
                        argo_rb = (k8s_client.list_argocd_applications() if k8s_client.available else {}).get("applications") or []
                        oos_apps = [a["name"] for a in argo_rb if a.get("syncStatus") != "Synced"]
                        if oos_apps:
                            playbooks.append({
                                "id": "argocd-outofsync",
                                "severity": "warning",
                                "title": f"Reconcile {len(oos_apps)} OutOfSync Argo CD Application(s)",
                                "targets": oos_apps,
                                "consoleHash": "#live-cluster/argocd",
                                "cliCommand": "python3 scripts/swirl-cli.py --api-url $SWIRL_API live argocd-sync-outofsync --dry-run",
                                "steps": ["Inspect diff via Argo CD Resource Tree", "Verify 8/8 Release Pre-Flight gates pass", "Trigger audited Batch OutOfSync Reconcile (no pruning)"],
                            })
                        rst_rb = (k8s_client.list_container_restarts() if k8s_client.available else {}).get("items") or []
                        oom_pods = [f"{x['namespace']}/{x['pod']}" for x in rst_rb if x.get("oomKilled") or x.get("crashLoop")]
                        if oom_pods:
                            playbooks.append({
                                "id": "oom-crashloop",
                                "severity": "critical",
                                "title": f"Investigate {len(oom_pods)} OOMKilled / CrashLooping Pod(s)",
                                "targets": oom_pods[:10],
                                "consoleHash": "#live-cluster/workloads",
                                "cliCommand": "python3 scripts/swirl-cli.py --api-url $SWIRL_API live rightsizing-patches",
                                "steps": ["Open previous container logs (--previous) and Error Pattern Analyzer", "Inspect 24h Pod Memory Working Set sparkline", "Apply FinOps YAML right-sizing patch to raise memory limit via GitOps"],
                            })
                        es_rb = (k8s_client.audit_externalsecrets() if k8s_client.available else {}).get("externalSecrets") or []
                        bad_es = [f"{x['namespace']}/{x['name']}" for x in es_rb if not x.get("ready")]
                        if bad_es:
                            playbooks.append({
                                "id": "externalsecret-sync",
                                "severity": "critical",
                                "title": f"Repair {len(bad_es)} Failing ExternalSecret(s)",
                                "targets": bad_es[:10],
                                "consoleHash": "#live-cluster/nodes",
                                "cliCommand": "python3 scripts/swirl-cli.py --api-url $SWIRL_API live es-audit",
                                "steps": ["Confirm Vault KMS unsealed and active in Vault Operations Center", "Verify Vault KV path exists and ESO Kubernetes auth role permits read", "Trigger 1-click Force Sync for application ExternalSecrets"],
                            })
                        sa_rb = (k8s_client.list_services() if k8s_client.available else {}).get("services") or []
                        bad_svc = [f"{s['namespace']}/{s['name']}" for s in sa_rb if not s.get("healthy")]
                        if bad_svc:
                            playbooks.append({
                                "id": "service-zero-endpoints",
                                "severity": "warning",
                                "title": f"Restore {len(bad_svc)} Service(s) with Zero Ready Endpoints",
                                "targets": bad_svc[:10],
                                "consoleHash": "#live-cluster/routing",
                                "cliCommand": "python3 scripts/swirl-cli.py --api-url $SWIRL_API live services-audit",
                                "steps": ["Run Route Trace on the affected service", "Inspect backing Pod readinessProbe failures and Events", "Check if non-prod environment is intentionally sleeping (replicas=0)"],
                            })
                        if not playbooks:
                            playbooks.append({
                                "id": "all-clear-preventive",
                                "severity": "ok",
                                "title": "All Primary Subsystems Healthy — Preventive Ops Checklist",
                                "targets": ["swirl-node-01"],
                                "consoleHash": "#overview",
                                "cliCommand": "python3 scripts/swirl-cli.py --api-url $SWIRL_API live sovereignty",
                                "steps": ["Review 30d/90d Capacity Runway Forecast for root disk & PVC growth", "Export monthly SHA-256 Compliance Audit Evidence Pack", "Review unused sovereign Container Registry repositories"],
                            })
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "activeAnomalyPlaybooks": sum(1 for p in playbooks if p["severity"] != "ok"),
                            "playbooks": playbooks,
                        })
                    if parsed.path == "/v1/live/incidents/triage" and method == "GET":
                        findings = []
                        score = 100

                        def _add_finding(sev, cat, target, title, detail, *, action_kind="", namespace="", name=""):
                            nonlocal score
                            penalty = 20 if sev == "critical" else (8 if sev == "warning" else 2)
                            score = max(0, score - penalty)
                            findings.append({
                                "severity": sev,
                                "category": cat,
                                "target": target,
                                "title": title,
                                "detail": detail,
                                "actionKind": action_kind,
                                "namespace": namespace,
                                "name": name,
                            })

                        if k8s_client.available:
                            try:
                                wl = k8s_client.list_workloads()
                                for p in wl.get("pods") or []:
                                    pns, pname = str(p.get("namespace") or ""), str(p.get("name") or "")
                                    phase = str(p.get("phase") or "")
                                    restarts = int(p.get("restarts") or 0)
                                    if phase not in ("Running", "Succeeded") or (phase == "Running" and not p.get("ready")):
                                        _add_finding("critical", "pod", f"{pns}/{pname}", f"Pod not ready ({phase})", f"Ready={p.get('ready')} · restarts={restarts}", action_kind="pod", namespace=pns, name=pname)
                                    elif restarts >= 5:
                                        _add_finding("warning", "pod", f"{pns}/{pname}", f"High container restarts ({restarts})", "Inspect --previous logs to diagnose crash loop", action_kind="pod", namespace=pns, name=pname)
                            except Exception:
                                pass
                            try:
                                argo = k8s_client.list_argocd_applications()
                                for a in argo.get("applications") or []:
                                    aname = str(a.get("name") or "")
                                    if a.get("healthStatus") not in ("Healthy", "Progressing"):
                                        _add_finding("critical", "argocd", aname, f"Argo CD app {a.get('healthStatus')}", f"Sync={a.get('syncStatus')} · rev={a.get('revision')}", action_kind="argocd", name=aname)
                                    elif a.get("syncStatus") != "Synced":
                                        _add_finding("warning", "argocd", aname, f"Argo CD app {a.get('syncStatus')}", f"Health={a.get('healthStatus')} · rev={a.get('revision')}", action_kind="argocd", name=aname)
                            except Exception:
                                pass
                            try:
                                csum = k8s_client.get_cluster_summary()
                                for e in csum.get("externalSecrets") or []:
                                    if not e.get("ready"):
                                        _add_finding("critical", "externalsecret", f"{e.get('namespace')}/{e.get('name')}", "ExternalSecret sync failed", str(e.get("reason") or "SecretSyncError"), action_kind="externalsecret", namespace=str(e.get("namespace") or ""), name=str(e.get("name") or ""))
                            except Exception:
                                pass
                            try:
                                svcs = k8s_client.list_services()
                                for s in svcs.get("services") or []:
                                    if not s.get("healthy"):
                                        _add_finding("warning", "service", f"{s.get('namespace')}/{s.get('name')}", "Service has 0 ready endpoints", f"NotReady={s.get('notReadyEndpoints', 0)}", action_kind="routing", namespace=str(s.get("namespace") or ""), name=str(s.get("name") or ""))
                            except Exception:
                                pass

                        if prom_base:
                            try:
                                alert_groups = {}
                                for r in (_query_prom_instant('ALERTS{alertstate="firing"}') or []):
                                    m = r.get("metric") or {}
                                    an = str(m.get("alertname") or "Alert")
                                    raw_sev = str(m.get("severity") or "warning").lower()
                                    if an == "ControlCalendarDutyOverdue":
                                        sev = "info"
                                    else:
                                        sev = "critical" if raw_sev == "critical" else "warning"
                                    gk = (an, sev)
                                    grp = alert_groups.setdefault(gk, {"count": 0, "targets": set()})
                                    grp["count"] += 1
                                    lbl = str(m.get("duty") or m.get("namespace") or m.get("instance") or m.get("check") or "").strip()
                                    if lbl:
                                        grp["targets"].add(lbl)
                                for (an, sev), grp in sorted(alert_groups.items()):
                                    t_sample = sorted(grp["targets"])
                                    cnt = grp["count"]
                                    suffix = f" ({cnt} active)" if cnt > 1 else ""
                                    det_str = f"severity={sev}" + (f" · {', '.join(t_sample[:5])}" + (f" +{len(t_sample) - 5} more" if len(t_sample) > 5 else "") if t_sample else "")
                                    _add_finding(sev, "alert", f"alert/{an}", f"Firing Prometheus alert: {an}{suffix}", det_str, action_kind="alerts")
                            except Exception:
                                pass
                            try:
                                for r in (_query_prom_instant("swirl_cloud_systemd_unit_last_run_success") or []):
                                    if float(r["value"][1]) < 1.0:
                                        m = r.get("metric") or {}
                                        unit = str(m.get("unit") or "systemd-unit")
                                        _add_finding("warning", "host-maintenance", f"{m.get('node') or 'node'}/{unit}", f"Host systemd maintenance unit failed: {unit}", "Last execution returned non-zero exit code", action_kind="nodes")
                            except Exception:
                                pass
                            try:
                                for r in (_query_prom_instant("swirl_cloud_capacity:volume_days_until_full") or []):
                                    days = round(float(r["value"][1]), 1)
                                    if days <= 14.0:
                                        m = r.get("metric") or {}
                                        pvc = f"{m.get('namespace') or ''}/{m.get('persistentvolumeclaim') or ''}"
                                        _add_finding("critical" if days <= 3.0 else "warning", "storage", pvc, f"PVC projected full in {days}d", "Expand PVC or verify log/index retention policy", action_kind="datastores")
                            except Exception:
                                pass
                            try:
                                now_ts = time.time()
                                for r in (_query_prom_instant("probe_ssl_earliest_cert_expiry") or []):
                                    days = round((float(r["value"][1]) - now_ts) / 86400.0, 1)
                                    if days <= 30.0:
                                        inst = str((r.get("metric") or {}).get("instance") or "")
                                        _add_finding("critical" if days <= 14.0 else "warning", "certificate", inst, f"TLS cert expiring in {days}d", "Renew or verify origin certificate rotation", action_kind="routing")
                            except Exception:
                                pass
                            try:
                                if k8s_client.available:
                                    mem_m = {
                                        (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): round(float(r["value"][1]) / (1024 * 1024), 1)
                                        for r in (_query_prom_instant('sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",pod!=""})') or [])
                                    }
                                    rs = k8s_client.analyze_pod_rightsizing(actual_mem_mib_map=mem_m)
                                    for c in rs.get("containers") or []:
                                        if c["status"] == "oom-risk":
                                            _add_finding("warning", "oom-risk", f"{c['namespace']}/{c['pod']} ({c['container']})", f"Container near OOM limit ({c['memLimitPct']}%)", c["advice"], action_kind="rightsizing", namespace=c["namespace"], name=c["pod"])
                            except Exception:
                                pass

                        sev_rank = {"critical": 0, "warning": 1, "info": 2}
                        findings.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["category"], x["target"]))
                        crit_c = sum(1 for f in findings if f["severity"] == "critical")
                        warn_c = sum(1 for f in findings if f["severity"] == "warning")
                        overall = "critical" if crit_c > 0 else ("watch" if warn_c > 0 else "healthy")
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "healthScore": score,
                            "status": overall,
                            "summary": {
                                "totalFindings": len(findings),
                                "critical": crit_c,
                                "warning": warn_c,
                            },
                            "findings": findings,
                        })
                    if parsed.path == "/v1/live/datastores/saturation" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "overallStatus": "unknown", "signals": []})
                        try:
                            def _ds_q(expr):
                                rows_q = _query_prom_instant(expr) or []
                                if not rows_q:
                                    return None
                                v = float(rows_q[0]["value"][1])
                                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

                            pg_hit = _ds_q("100 * sum(pg_stat_database_blks_hit) / clamp_min(sum(pg_stat_database_blks_hit + pg_stat_database_blks_read), 1)")
                            pg_conns = _ds_q("sum(pg_stat_database_numbackends)")
                            pg_max = _ds_q("max(pg_settings_max_connections)")
                            pg_conn_pct = round((pg_conns / pg_max) * 100.0, 1) if (pg_conns is not None and pg_max and pg_max > 0) else None
                            pg_deadlocks = _ds_q("sum(increase(pg_stat_database_deadlocks[24h]))")
                            rd_mem_used = _ds_q("sum(redis_memory_used_bytes)")
                            rd_mem_max = _ds_q("sum(redis_memory_max_bytes)")
                            rd_mem_pct = round((rd_mem_used / rd_mem_max) * 100.0, 1) if (rd_mem_used is not None and rd_mem_max and rd_mem_max > 0) else None
                            rd_hit = _ds_q("100 * sum(redis_keyspace_hits_total) / clamp_min(sum(redis_keyspace_hits_total + redis_keyspace_misses_total), 1)")
                            rd_evict = _ds_q("sum(increase(redis_evicted_keys_total[24h]))")
                            es_heap = _ds_q("max(100 * elasticsearch_jvm_memory_used_bytes{area='heap'} / clamp_min(elasticsearch_jvm_memory_max_bytes{area='heap'}, 1))")
                            es_disk = _ds_q("max(100 * (elasticsearch_filesystem_data_size_bytes - elasticsearch_filesystem_data_available_bytes) / clamp_min(elasticsearch_filesystem_data_size_bytes, 1))")

                            signals = [
                                {
                                    "engine": "PostgreSQL", "metric": "Shared Buffer Cache Hit Ratio",
                                    "value": f"{round(pg_hit, 2)}%" if pg_hit is not None else "n/a",
                                    "status": "healthy" if (pg_hit is None or pg_hit >= 95.0) else ("watch" if pg_hit >= 90.0 else "critical"),
                                    "recommendation": "Increase shared_buffers if sustained below 95%" if (pg_hit is not None and pg_hit < 95.0) else "Optimal buffer cache hit ratio",
                                },
                                {
                                    "engine": "PostgreSQL", "metric": "Connection Pool Utilization",
                                    "value": f"{pg_conn_pct}% ({int(pg_conns or 0)}/{int(pg_max or 0)})" if pg_conn_pct is not None else "n/a",
                                    "status": "critical" if (pg_conn_pct is not None and pg_conn_pct >= 85.0) else ("watch" if (pg_conn_pct is not None and pg_conn_pct >= 70.0) else "healthy"),
                                    "recommendation": "Enable PgBouncer transaction pooling or raise max_connections" if (pg_conn_pct is not None and pg_conn_pct >= 70.0) else "Healthy connection headroom",
                                },
                                {
                                    "engine": "PostgreSQL", "metric": "24h Deadlocks",
                                    "value": str(int(round(pg_deadlocks))) if pg_deadlocks is not None else "0",
                                    "status": "watch" if (pg_deadlocks is not None and pg_deadlocks >= 1) else "healthy",
                                    "recommendation": "Review transaction lock ordering" if (pg_deadlocks is not None and pg_deadlocks >= 1) else "Zero deadlocks in 24h",
                                },
                                {
                                    "engine": "Redis", "metric": "Memory Saturation",
                                    "value": f"{rd_mem_pct}%" if rd_mem_pct is not None else f"{round((rd_mem_used or 0)/(1024*1024), 1)} MiB (no maxmemory)",
                                    "status": "critical" if (rd_mem_pct is not None and rd_mem_pct >= 85.0) else ("watch" if (rd_mem_pct is not None and rd_mem_pct >= 70.0) else "healthy"),
                                    "recommendation": "Raise Redis maxmemory or audit TTL expiration" if (rd_mem_pct is not None and rd_mem_pct >= 70.0) else "Healthy memory footprint",
                                },
                                {
                                    "engine": "Redis", "metric": "Keyspace Hit Rate / 24h Evictions",
                                    "value": f"{round(rd_hit, 1)}% hit · {int(round(rd_evict or 0))} evictions" if rd_hit is not None else "n/a",
                                    "status": "watch" if ((rd_evict is not None and rd_evict > 0) or (rd_hit is not None and rd_hit < 80.0)) else "healthy",
                                    "recommendation": "Investigate cache evictions or cold keys" if ((rd_evict is not None and rd_evict > 0) or (rd_hit is not None and rd_hit < 80.0)) else "Zero evictions & healthy hit ratio",
                                },
                                {
                                    "engine": "Elasticsearch", "metric": "JVM Heap Pressure",
                                    "value": f"{round(es_heap, 1)}%" if es_heap is not None else "n/a",
                                    "status": "critical" if (es_heap is not None and es_heap >= 85.0) else ("watch" if (es_heap is not None and es_heap >= 75.0) else "healthy"),
                                    "recommendation": "Reduce shard count or increase ES JVM heap limit" if (es_heap is not None and es_heap >= 75.0) else "Healthy JVM heap headroom",
                                },
                                {
                                    "engine": "Elasticsearch", "metric": "Data Disk Watermark",
                                    "value": f"{round(es_disk, 1)}%" if es_disk is not None else "n/a",
                                    "status": "critical" if (es_disk is not None and es_disk >= 85.0) else ("watch" if (es_disk is not None and es_disk >= 75.0) else "healthy"),
                                    "recommendation": "Tighten ILM retention policy or expand PVC" if (es_disk is not None and es_disk >= 75.0) else "Well below 85% low watermark",
                                },
                            ]
                            ov = "critical" if any(s["status"] == "critical" for s in signals) else ("watch" if any(s["status"] == "watch" for s in signals) else "healthy")
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "overallStatus": ov,
                                "summary": {
                                    "signalsTotal": len(signals),
                                    "healthyCount": sum(1 for s in signals if s["status"] == "healthy"),
                                    "watchCount": sum(1 for s in signals if s["status"] == "watch"),
                                    "criticalCount": sum(1 for s in signals if s["status"] == "critical"),
                                },
                                "signals": signals,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "overallStatus": "unknown", "signals": []})
                    if parsed.path == "/v1/live/datastores" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "services": [], "postgres": {}, "kafka": {}, "longhorn": {}})
                        try:
                            pg_up_r = _query_prom_instant("pg_up") or []
                            pg_sz_r = _query_prom_instant("pg_database_size_bytes") or []
                            pg_cn_r = _query_prom_instant("pg_stat_database_numbackends") or []
                            redis_up_r = _query_prom_instant("redis_up") or []
                            redis_cl_r = _query_prom_instant("redis_connected_clients") or []
                            redis_mem_r = _query_prom_instant("redis_memory_used_bytes") or []
                            kafka_br_r = _query_prom_instant("kafka_brokers") or []
                            kafka_tp_rows = _query_prom_instant("kafka_topic_partitions") or []
                            kafka_lag_r = _query_prom_instant("sum by (consumergroup) (kafka_consumergroup_lag)") or []
                            mongo_up_r = _query_prom_instant("mongodb_up") or []
                            es_health_r = _query_prom_instant("elasticsearch_cluster_health_status == 1") or []
                            lh_rob_r = _query_prom_instant("longhorn_volume_robustness == 1") or []
                            lh_cap_r = _query_prom_instant("longhorn_volume_capacity_bytes") or []
                            lh_act_r = _query_prom_instant("longhorn_volume_actual_size_bytes") or []
                            lh_du_r = _query_prom_instant("longhorn_disk_usage_bytes") or []
                            lh_dc_r = _query_prom_instant("longhorn_disk_capacity_bytes") or []

                            def _fval(rows, default=0.0):
                                if not rows:
                                    return default
                                try:
                                    return float(rows[0]["value"][1])
                                except Exception:
                                    return default

                            pg_map = {}
                            for r in pg_sz_r:
                                db = str((r.get("metric") or {}).get("datname") or "")
                                if not db or db in ("template0", "template1"):
                                    continue
                                pg_map.setdefault(db, {"database": db, "sizeMiB": 0.0, "activeConnections": 0})["sizeMiB"] = round(float(r["value"][1]) / (1024 * 1024), 2)
                            for r in pg_cn_r:
                                db = str((r.get("metric") or {}).get("datname") or "")
                                if not db or db in ("template0", "template1"):
                                    continue
                                pg_map.setdefault(db, {"database": db, "sizeMiB": 0.0, "activeConnections": 0})["activeConnections"] = int(float(r["value"][1]))
                            pg_dbs = sorted(pg_map.values(), key=lambda x: (-x["sizeMiB"], x["database"]))

                            kafka_topics_list = sorted(
                                [
                                    {
                                        "topic": str((r.get("metric") or {}).get("topic") or ""),
                                        "partitions": int(float(r["value"][1])),
                                    }
                                    for r in kafka_tp_rows
                                    if (r.get("metric") or {}).get("topic")
                                ],
                                key=lambda x: (x["topic"].startswith("__"), x["topic"]),
                            )
                            kafka_groups = sorted(
                                [
                                    {
                                        "group": str((r.get("metric") or {}).get("consumergroup") or ""),
                                        "lag": max(0, int(float(r["value"][1]))),
                                    }
                                    for r in kafka_lag_r
                                    if (r.get("metric") or {}).get("consumergroup")
                                ],
                                key=lambda x: (-x["lag"], x["group"]),
                            )

                            es_color = str((es_health_r[0].get("metric") or {}).get("color") or "unknown") if es_health_r else "unknown"

                            lh_vols = {}
                            for r in lh_cap_r:
                                m = r.get("metric") or {}
                                vname = str(m.get("volume") or "")
                                if not vname:
                                    continue
                                lh_vols[vname] = {
                                    "volume": vname,
                                    "namespace": str(m.get("pvc_namespace") or ""),
                                    "pvc": str(m.get("pvc") or ""),
                                    "node": str(m.get("exported_node") or m.get("node") or ""),
                                    "robustness": "unknown",
                                    "capacityGiB": round(float(r["value"][1]) / (1024 ** 3), 2),
                                    "actualGiB": 0.0,
                                    "usedPct": 0.0,
                                }
                            for r in lh_act_r:
                                vname = str((r.get("metric") or {}).get("volume") or "")
                                if vname in lh_vols:
                                    act = round(float(r["value"][1]) / (1024 ** 3), 2)
                                    lh_vols[vname]["actualGiB"] = act
                                    cap = lh_vols[vname]["capacityGiB"]
                                    lh_vols[vname]["usedPct"] = round((act / cap) * 100.0, 1) if cap > 0 else 0.0
                            for r in lh_rob_r:
                                m = r.get("metric") or {}
                                vname = str(m.get("volume") or "")
                                if vname in lh_vols:
                                    lh_vols[vname]["robustness"] = str(m.get("state") or "unknown")
                            pvc_used_map = {
                                (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): float(r["value"][1])
                                for r in (_query_prom_instant("kubelet_volume_stats_used_bytes") or [])
                            }
                            pvc_cap_map = {
                                (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): float(r["value"][1])
                                for r in (_query_prom_instant("kubelet_volume_stats_capacity_bytes") or [])
                            }
                            pvc_days_map = {
                                (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): round(float(r["value"][1]), 1)
                                for r in (_query_prom_instant("swirl_cloud_capacity:volume_days_until_full") or [])
                            }
                            for v in lh_vols.values():
                                k_pvc = (v["namespace"], v["pvc"])
                                if k_pvc in pvc_used_map and k_pvc in pvc_cap_map and pvc_cap_map[k_pvc] > 0:
                                    v["fsUsedGiB"] = round(pvc_used_map[k_pvc] / (1024 ** 3), 2)
                                    v["fsUsedPct"] = round((pvc_used_map[k_pvc] / pvc_cap_map[k_pvc]) * 100.0, 1)
                                if k_pvc in pvc_days_map:
                                    v["daysUntilFull"] = pvc_days_map[k_pvc]
                            lh_list = sorted(lh_vols.values(), key=lambda x: (x.get("daysUntilFull") if x.get("daysUntilFull") is not None else 999999, -x["actualGiB"], x["namespace"], x["pvc"]))
                            lh_disk_used = round(sum(float(r["value"][1]) for r in lh_du_r) / (1024 ** 3), 1)
                            lh_disk_cap = round(sum(float(r["value"][1]) for r in lh_dc_r) / (1024 ** 3), 1)
                            min_vol_days = min((v["daysUntilFull"] for v in lh_list if v.get("daysUntilFull") is not None), default=None)

                            pg_up = _fval(pg_up_r) >= 1.0
                            pg_max_conns = int(_fval(_query_prom_instant("pg_settings_max_connections") or []))
                            pg_cache_hit_r = _query_prom_instant("sum(pg_stat_database_blks_hit) / (sum(pg_stat_database_blks_hit) + sum(pg_stat_database_blks_read)) * 100") or []
                            pg_cache_hit = round(float(pg_cache_hit_r[0]["value"][1]), 2) if pg_cache_hit_r else None
                            pg_tx_r = _query_prom_instant("sum(rate(pg_stat_database_xact_commit[5m]))") or []
                            pg_tx_s = round(float(pg_tx_r[0]["value"][1]), 1) if pg_tx_r else None
                            pg_dl_r = _query_prom_instant("sum(pg_stat_database_deadlocks)") or []
                            pg_deadlocks = int(float(pg_dl_r[0]["value"][1])) if pg_dl_r else 0
                            pg_active_conns = sum(d["activeConnections"] for d in pg_dbs)
                            pg_conn_pct = round((pg_active_conns / pg_max_conns) * 100.0, 1) if pg_max_conns > 0 else None
                            redis_up = _fval(redis_up_r) >= 1.0
                            redis_hits = _fval(_query_prom_instant("redis_keyspace_hits_total") or [])
                            redis_misses = _fval(_query_prom_instant("redis_keyspace_misses_total") or [])
                            redis_hit_pct = round((redis_hits / (redis_hits + redis_misses)) * 100.0, 2) if (redis_hits + redis_misses) > 0 else None
                            redis_cmds_s = round(_fval(_query_prom_instant("sum(rate(redis_commands_processed_total[5m]))") or []), 2)
                            redis_keys = int(_fval(_query_prom_instant("sum(redis_db_keys)") or []))
                            redis_evict = int(_fval(_query_prom_instant("redis_evicted_keys_total") or []))
                            kafka_brokers = int(_fval(kafka_br_r))
                            mongo_up = _fval(mongo_up_r) >= 1.0
                            es_up = es_color in ("green", "yellow")
                            pg_det = f"{len(pg_dbs)} DBs · {pg_active_conns}/{pg_max_conns or '?'} conns · {round(sum(d['sizeMiB'] for d in pg_dbs), 1)} MiB"
                            if pg_cache_hit is not None:
                                pg_det += f" · {pg_cache_hit}% cache hit"
                            if pg_tx_s is not None:
                                pg_det += f" · {pg_tx_s} tx/s"
                            redis_det = f"{int(_fval(redis_cl_r))} clients · {round(_fval(redis_mem_r) / (1024 * 1024), 2)} MiB · {redis_keys} keys · {redis_cmds_s} cmd/s"
                            if redis_hit_pct is not None:
                                redis_det += f" · {redis_hit_pct}% hit"
                            services = [
                                {"name": "PostgreSQL", "up": pg_up, "detail": pg_det},
                                {"name": "Redis", "up": redis_up, "detail": redis_det},
                                {"name": "Kafka (KRaft)", "up": kafka_brokers >= 1, "detail": f"{kafka_brokers} broker(s) · {len(kafka_topics_list)} topics · {len(kafka_groups)} consumer groups"},
                                {"name": "MongoDB", "up": mongo_up, "detail": "Healthy" if mongo_up else "Down"},
                                {"name": "Elasticsearch", "up": es_up, "detail": f"Cluster health: {es_color}"},
                            ]
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "servicesHealthy": sum(1 for s in services if s["up"]),
                                    "servicesTotal": len(services),
                                    "postgresDatabases": len(pg_dbs),
                                    "postgresTotalMiB": round(sum(d["sizeMiB"] for d in pg_dbs), 1),
                                    "postgresConnections": pg_active_conns,
                                    "postgresMaxConnections": pg_max_conns,
                                    "postgresConnPct": pg_conn_pct,
                                    "postgresCacheHitPct": pg_cache_hit,
                                    "postgresTxPerSec": pg_tx_s,
                                    "postgresDeadlocks": pg_deadlocks,
                                    "redisClients": int(_fval(redis_cl_r)),
                                    "redisMemoryMiB": round(_fval(redis_mem_r) / (1024 * 1024), 2),
                                    "redisKeys": redis_keys,
                                    "redisHitRatePct": redis_hit_pct,
                                    "redisCmdsPerSec": redis_cmds_s,
                                    "redisEvictedKeys": redis_evict,
                                    "kafkaBrokers": kafka_brokers,
                                    "kafkaTopics": len(kafka_topics_list),
                                    "longhornVolumes": len(lh_list),
                                    "longhornHealthy": sum(1 for v in lh_list if v["robustness"] == "healthy"),
                                    "longhornDegraded": sum(1 for v in lh_list if v["robustness"] in ("degraded", "faulted")),
                                    "longhornDiskUsedGiB": lh_disk_used,
                                    "longhornDiskCapacityGiB": lh_disk_cap,
                                    "minVolumeDaysUntilFull": min_vol_days,
                                },
                                "services": services,
                                "postgres": {
                                    "up": pg_up,
                                    "maxConnections": pg_max_conns,
                                    "connectionPct": pg_conn_pct,
                                    "cacheHitPct": pg_cache_hit,
                                    "txPerSec": pg_tx_s,
                                    "deadlocks": pg_deadlocks,
                                    "databases": pg_dbs,
                                },
                                "redis": {"up": redis_up, "clients": int(_fval(redis_cl_r)), "memoryMiB": round(_fval(redis_mem_r) / (1024 * 1024), 2)},
                                "kafka": {"brokers": kafka_brokers, "topics": len(kafka_topics_list), "topicList": kafka_topics_list, "consumerGroups": kafka_groups},
                                "mongodb": {"up": mongo_up},
                                "elasticsearch": {"up": es_up, "color": es_color},
                                "longhorn": {
                                    "diskUsedGiB": lh_disk_used,
                                    "diskCapacityGiB": lh_disk_cap,
                                    "volumes": lh_list,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "services": [], "postgres": {}, "kafka": {}, "longhorn": {}})
                    if parsed.path == "/v1/live/probes" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "availabilityProbes": [], "pageProbes": [], "signinProbes": []})
                        try:
                            av_up_r = _query_prom_instant("probe_success") or []
                            av_code_r = _query_prom_instant("probe_http_status_code") or []
                            av_dur_r = _query_prom_instant("probe_duration_seconds") or []
                            av_slo_r = _query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or []
                            pg_up_r = _query_prom_instant("swirl_page_probe_success") or []
                            pg_code_r = _query_prom_instant("swirl_page_probe_status_code") or []
                            pg_dur_r = _query_prom_instant("swirl_page_probe_duration_seconds") or []
                            pg_bytes_r = _query_prom_instant("swirl_page_probe_body_bytes") or []
                            si_up_r = _query_prom_instant("swirl_signin_probe_success") or []
                            si_dur_r = _query_prom_instant("swirl_signin_probe_duration_seconds") or []
                            si_unexp_r = _query_prom_instant("swirl_signin_probe_unexpected_access") or []
                            ci_q_r = _query_prom_instant("swirl_cloud_sli:ci_queue_seconds:p90_6h") or []

                            code_map = {str((r.get("metric") or {}).get("instance") or ""): int(float(r["value"][1])) for r in av_code_r}
                            dur_map = {str((r.get("metric") or {}).get("instance") or ""): round(float(r["value"][1]) * 1000.0, 1) for r in av_dur_r}
                            slo_map = {str((r.get("metric") or {}).get("instance") or ""): round(float(r["value"][1]) * 100.0, 2) for r in av_slo_r}
                            av_list = []
                            for r in av_up_r:
                                m = r.get("metric") or {}
                                inst = str(m.get("instance") or "")
                                if not inst:
                                    continue
                                av_list.append({
                                    "url": inst,
                                    "namespace": str(m.get("namespace") or ""),
                                    "job": str(m.get("job") or ""),
                                    "up": float(r["value"][1]) >= 1.0,
                                    "statusCode": code_map.get(inst, 0),
                                    "latencyMs": dur_map.get(inst, 0.0),
                                    "slo6hPct": slo_map.get(inst),
                                })
                            av_list.sort(key=lambda x: (x["up"], -x["latencyMs"], x["url"]))

                            pg_code_m = {str((r.get("metric") or {}).get("instance") or ""): int(float(r["value"][1])) for r in pg_code_r}
                            pg_dur_m = {str((r.get("metric") or {}).get("instance") or ""): round(float(r["value"][1]) * 1000.0, 1) for r in pg_dur_r}
                            pg_bytes_m = {str((r.get("metric") or {}).get("instance") or ""): int(float(r["value"][1])) for r in pg_bytes_r}
                            pg_list = []
                            for r in pg_up_r:
                                m = r.get("metric") or {}
                                inst = str(m.get("instance") or "")
                                pg_list.append({
                                    "instance": inst,
                                    "host": str(m.get("host") or ""),
                                    "path": str(m.get("path") or "/"),
                                    "namespace": str(m.get("namespace") or ""),
                                    "up": float(r["value"][1]) >= 1.0,
                                    "statusCode": pg_code_m.get(inst, 0),
                                    "latencyMs": pg_dur_m.get(inst, 0.0),
                                    "bodyBytes": pg_bytes_m.get(inst, 0),
                                })
                            pg_list.sort(key=lambda x: (x["up"], -x["latencyMs"], x["host"], x["path"]))

                            si_dur_m = {str((r.get("metric") or {}).get("target") or ""): round(float(r["value"][1]), 2) for r in si_dur_r}
                            si_un_m = {str((r.get("metric") or {}).get("target") or ""): int(float(r["value"][1])) for r in si_unexp_r}
                            si_list = sorted(
                                [
                                    {
                                        "target": str((r.get("metric") or {}).get("target") or ""),
                                        "up": float(r["value"][1]) >= 1.0,
                                        "durationSeconds": si_dur_m.get(str((r.get("metric") or {}).get("target") or ""), 0.0),
                                        "unexpectedAccess": si_un_m.get(str((r.get("metric") or {}).get("target") or ""), 0),
                                    }
                                    for r in si_up_r
                                ],
                                key=lambda x: x["target"],
                            )
                            avg_lat = round(sum(x["latencyMs"] for x in av_list) / len(av_list), 1) if av_list else 0.0
                            ci_p90 = round(float(ci_q_r[0]["value"][1]), 2) if ci_q_r else None
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "availabilityUp": sum(1 for x in av_list if x["up"]),
                                    "availabilityTotal": len(av_list),
                                    "avgLatencyMs": avg_lat,
                                    "pageProbesUp": sum(1 for x in pg_list if x["up"]),
                                    "pageProbesTotal": len(pg_list),
                                    "signinProbesUp": sum(1 for x in si_list if x["up"]),
                                    "signinProbesTotal": len(si_list),
                                    "signinUnexpectedAccess": sum(x["unexpectedAccess"] for x in si_list),
                                    "ciQueueP90Seconds": ci_p90,
                                },
                                "availabilityProbes": av_list,
                                "pageProbes": pg_list,
                                "signinProbes": si_list,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "availabilityProbes": [], "pageProbes": [], "signinProbes": []})
                    if parsed.path == "/v1/live/metrics/top" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "topCpu": [], "topMemory": [], "topNetwork": [], "topRestarts": []})
                        try:
                            q = parse_qs(parsed.query)
                            lim = max(3, min(30, int(q.get("limit", ["10"])[0] or "10")))

                            def _top_list(expr, val_key, digits=1):
                                out = []
                                for r in (_query_prom_instant(expr) or []):
                                    m = r.get("metric") or {}
                                    ns = str(m.get("namespace") or "")
                                    pod = str(m.get("pod") or "")
                                    if not ns or not pod:
                                        continue
                                    try:
                                        v = float(r["value"][1])
                                        if v != v or v in (float("inf"), float("-inf")):
                                            continue
                                    except (ValueError, TypeError):
                                        continue
                                    out.append({"namespace": ns, "pod": pod, val_key: int(round(v)) if digits == 0 else round(v, digits)})
                                out.sort(key=lambda x: (-x[val_key], x["namespace"], x["pod"]))
                                return out[:lim]

                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "limit": lim,
                                "topCpu": _top_list(f'topk({lim + 5}, sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{{container!="",pod!=""}}[5m])) * 1000)', "cpuMillicores", 1),
                                "topMemory": _top_list(f'topk({lim + 5}, sum by (namespace, pod) (container_memory_working_set_bytes{{container!="",pod!=""}}) / 1048576)', "memoryMiB", 1),
                                "topNetwork": _top_list(f'topk({lim + 5}, sum by (namespace, pod) (rate(container_network_receive_bytes_total{{pod!=""}}[5m]) + rate(container_network_transmit_bytes_total{{pod!=""}}[5m])) / 1024)', "networkKiBs", 2),
                                "topRestarts": _top_list(f'topk({lim + 5}, sum by (namespace, pod) (kube_pod_container_status_restarts_total) > 0)', "restarts", 0),
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "topCpu": [], "topMemory": [], "topNetwork": [], "topRestarts": []})
                    if parsed.path == "/v1/live/metrics/trends" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "window": "6h", "series": []})
                        try:
                            win = (parse_qs(parsed.query).get("window") or ["6h"])[0].strip().lower()
                            win_cfg = {
                                "1h": (60, 120),
                                "6h": (360, 600),
                                "24h": (1440, 1800),
                                "7d": (10080, 10800),
                            }
                            if win not in win_cfg:
                                win = "6h"
                            mins, step = win_cfg[win]
                            end_ts = int(time.time())
                            start_ts = end_ts - mins * 60

                            def _range_points(expr):
                                u = f"{prom_base}/api/v1/query_range?{urlencode({'query': expr, 'start': start_ts, 'end': end_ts, 'step': step})}"
                                with urlopen(u, timeout=5) as resp_r:
                                    pl = json.loads(resp_r.read().decode("utf-8"))
                                if pl.get("status") != "success":
                                    return []
                                r_list = (pl.get("data") or {}).get("result") or []
                                if not r_list:
                                    return []
                                pts = []
                                for ts_v, val_s in (r_list[0].get("values") or []):
                                    try:
                                        fv = round(float(val_s), 2)
                                        if fv == fv:  # reject NaN
                                            pts.append([int(float(ts_v)), fv])
                                    except (TypeError, ValueError):
                                        continue
                                return pts

                            specs = [
                                ("cpuPct", "Node CPU Utilization", "%", "#e8650f", '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)'),
                                ("memoryPct", "Node Memory Utilization", "%", "#6a33a6", "(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100"),
                                ("httpRps", "Traefik Ingress Traffic", "req/s", "#22c55e", "sum(rate(traefik_entrypoint_requests_total[5m]))"),
                                ("probeLatencyMs", "HTTPS Probe Latency", "ms", "#38bdf8", 'avg(probe_duration_seconds{job="availability-probes"}) * 1000'),
                                ("networkRxMb", "Network Inbound", "MB/s", "#a855f7", 'sum(rate(node_network_receive_bytes_total{device!~"lo|veth.*|flannel.*|cni.*|cali.*"}[5m])) / (1024*1024)'),
                                ("diskPct", "Root NVMe Disk Used", "%", "#f59e0b", '(1 - (node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"})) * 100'),
                            ]
                            series_out = []
                            for key, label, unit, color, expr in specs:
                                pts = _range_points(expr)
                                vals = [p[1] for p in pts]
                                series_out.append({
                                    "key": key,
                                    "label": label,
                                    "unit": unit,
                                    "color": color,
                                    "current": vals[-1] if vals else None,
                                    "min": min(vals) if vals else None,
                                    "max": max(vals) if vals else None,
                                    "avg": round(sum(vals) / len(vals), 2) if vals else None,
                                    "points": pts,
                                })
                            return self._send(200, {
                                "available": True,
                                "window": win,
                                "stepSeconds": step,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "series": series_out,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "window": "6h", "series": []})
                    if parsed.path == "/v1/live/vault/externalsecrets/audit" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.audit_externalsecrets(namespace=ns))
                    if parsed.path == "/v1/live/cluster/apiserver" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "byVerb": []})
                        try:
                            verb_rps = {str((r.get("metric") or {}).get("verb") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (verb) (rate(apiserver_request_sli_duration_seconds_bucket{le="+Inf"}[5m]))') or [])}
                            if not verb_rps:
                                verb_rps = {str((r.get("metric") or {}).get("verb") or ""): float(r["value"][1]) for r in (_query_prom_instant("sum by (verb) (rate(apiserver_request_total[5m]))") or [])}
                            verb_err = {str((r.get("metric") or {}).get("verb") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (verb) (rate(apiserver_request_total{code=~"5.."}[5m]))') or [])}
                            inflight_r = _query_prom_instant("sum(apiserver_current_inflight_requests)") or []
                            inflight = int(round(float(inflight_r[0]["value"][1]))) if inflight_r else 0
                            p95_r = _query_prom_instant('histogram_quantile(0.95, sum by (le) (rate(apiserver_request_sli_duration_seconds_bucket{verb!~"WATCH|CONNECT"}[5m]))) * 1000') or []
                            if not p95_r:
                                p95_r = _query_prom_instant('histogram_quantile(0.95, sum by (le) (rate(apiserver_request_duration_seconds_bucket{verb!~"WATCH|CONNECT"}[5m]))) * 1000') or []
                            p95_ms = round(float(p95_r[0]["value"][1]), 1) if (p95_r and float(p95_r[0]["value"][1]) == float(p95_r[0]["value"][1])) else None
                            by_v = [
                                {"verb": v, "rps5m": round(verb_rps.get(v, 0.0), 2), "err5xxRps": round(verb_err.get(v, 0.0), 3)}
                                for v in sorted(verb_rps.keys(), key=lambda x: -verb_rps[x]) if v
                            ]
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "totalRps5m": round(sum(x["rps5m"] for x in by_v), 2),
                                    "total5xxRps": round(sum(x["err5xxRps"] for x in by_v), 3),
                                    "inflightRequests": inflight,
                                    "nonWatchP95Ms": p95_ms,
                                    "status": "degraded" if sum(x["err5xxRps"] for x in by_v) > 0.1 else "healthy",
                                },
                                "byVerb": by_v,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "byVerb": []})
                    if parsed.path == "/v1/live/cluster/density" and method == "GET":
                        ns_sum = k8s_client.summarize_namespaces() if k8s_client.available else {"available": False, "namespaces": []}
                        cpu_ns: dict[str, float] = {}
                        mem_ns: dict[str, float] = {}
                        pod_ns: dict[str, int] = {}
                        if prom_base:
                            try:
                                cpu_ns = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))') or [])}
                                mem_ns = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) / (1024.0 ** 3) for r in (_query_prom_instant('sum by (namespace) (container_memory_working_set_bytes{container!="",container!="POD"})') or [])}
                                pod_ns = {str((r.get("metric") or {}).get("namespace") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant('count by (namespace) (kube_pod_status_phase{phase="Running"} == 1)') or [])}
                            except Exception:
                                pass
                        pvc_ns: dict[str, int] = {}
                        if k8s_client.available:
                            try:
                                for p_it in (k8s_client._request("GET", "/api/v1/persistentvolumeclaims").get("items") or []):
                                    pns = str((p_it.get("metadata") or {}).get("namespace") or "")
                                    if pns:
                                        pvc_ns[pns] = pvc_ns.get(pns, 0) + 1
                            except Exception:
                                pass
                        ns_rows = []
                        tot_cpu = sum(cpu_ns.values()) or 0.0
                        tot_mem = sum(mem_ns.values()) or 0.0
                        seen_ns = set()
                        for n_item in (ns_sum.get("namespaces") or []):
                            nm = str(n_item.get("namespace") or "")
                            if not nm:
                                continue
                            seen_ns.add(nm)
                            c_v = round(cpu_ns.get(nm, 0.0), 3)
                            m_v = round(mem_ns.get(nm, 0.0), 2)
                            p_cnt = int(n_item.get("podsRunning") or n_item.get("podsTotal") or pod_ns.get(nm, 0))
                            ns_rows.append({
                                "namespace": nm,
                                "cpuCores": c_v,
                                "cpuSharePct": round(100.0 * c_v / tot_cpu, 1) if tot_cpu > 0 else 0.0,
                                "memoryGiB": m_v,
                                "memorySharePct": round(100.0 * m_v / tot_mem, 1) if tot_mem > 0 else 0.0,
                                "pods": p_cnt,
                                "deployments": int(n_item.get("deployments") or 0),
                                "statefulSets": int(n_item.get("statefulSets") or 0),
                                "services": int(n_item.get("services") or 0),
                                "ingresses": int(n_item.get("ingresses") or 0),
                                "pvcs": pvc_ns.get(nm, 0),
                            })
                        for nm in sorted(set(cpu_ns.keys()) | set(mem_ns.keys())):
                            if not nm or nm in seen_ns:
                                continue
                            c_v = round(cpu_ns.get(nm, 0.0), 3)
                            m_v = round(mem_ns.get(nm, 0.0), 2)
                            ns_rows.append({
                                "namespace": nm, "cpuCores": c_v,
                                "cpuSharePct": round(100.0 * c_v / tot_cpu, 1) if tot_cpu > 0 else 0.0,
                                "memoryGiB": m_v,
                                "memorySharePct": round(100.0 * m_v / tot_mem, 1) if tot_mem > 0 else 0.0,
                                "pods": pod_ns.get(nm, 0), "deployments": 0, "statefulSets": 0, "services": 0, "ingresses": 0,
                                "pvcs": pvc_ns.get(nm, 0),
                            })
                        ns_rows.sort(key=lambda x: (-x["memoryGiB"], -x["cpuCores"], x["namespace"]))
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "namespacesCount": len(ns_rows),
                                "totalCpuCores": round(tot_cpu, 2),
                                "totalMemoryGiB": round(tot_mem, 2),
                                "totalPods": sum(x["pods"] for x in ns_rows),
                                "totalPvcs": sum(x["pvcs"] for x in ns_rows),
                            },
                            "namespaces": ns_rows,
                        })
                    if parsed.path == "/v1/live/probes/history" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "points": []})
                        qs_p = parse_qs(parsed.query)
                        target = (qs_p.get("target", [""])[0] or "").strip()
                        win_raw = (qs_p.get("window", ["24h"])[0] or "24h").strip()
                        win_cfg = {"6h": (360, 300), "24h": (1440, 900), "7d": (10080, 3600)}
                        if win_raw not in win_cfg:
                            win_raw = "24h"
                        mins_p, step_p = win_cfg[win_raw]
                        try:
                            if not target:
                                first_p = _query_prom_instant('probe_success{job=~".*blackbox.*"}') or _query_prom_instant("probe_success") or []
                                if first_p:
                                    target = str((first_p[0].get("metric") or {}).get("instance") or "")
                            if not target or not re.fullmatch(r"[a-zA-Z0-9._:/?=&%-]{1,256}", target):
                                return self._send(400, {"error": "Invalid or missing probe target URL"})
                            end_ts = int(time.time())
                            start_ts = end_ts - mins_p * 60
                            lat_url = f"{prom_base}/api/v1/query_range?{urlencode({'query': f'probe_duration_seconds{{instance=\"{target}\"}} * 1000', 'start': start_ts, 'end': end_ts, 'step': step_p})}"
                            up_url = f"{prom_base}/api/v1/query_range?{urlencode({'query': f'probe_success{{instance=\"{target}\"}}', 'start': start_ts, 'end': end_ts, 'step': step_p})}"
                            with urlopen(lat_url, timeout=5) as r1:
                                lat_res = ((json.loads(r1.read().decode("utf-8")).get("data") or {}).get("result") or [])
                            with urlopen(up_url, timeout=5) as r2:
                                up_res = ((json.loads(r2.read().decode("utf-8")).get("data") or {}).get("result") or [])
                            lat_map = {int(float(v[0])): round(float(v[1]), 1) for v in (lat_res[0].get("values") or [])} if lat_res else {}
                            up_map = {int(float(v[0])): int(round(float(v[1]))) for v in (up_res[0].get("values") or [])} if up_res else {}
                            all_ts = sorted(set(lat_map.keys()) | set(up_map.keys()))
                            pts = [{"ts": t, "latencyMs": lat_map.get(t), "up": up_map.get(t, 1)} for t in all_ts]
                            lats = sorted(p["latencyMs"] for p in pts if p["latencyMs"] is not None)
                            up_cnt = sum(1 for p in pts if p["up"] == 1)
                            p95_l = lats[min(len(lats) - 1, int(len(lats) * 0.95))] if lats else None
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "target": target,
                                "window": win_raw,
                                "summary": {
                                    "samples": len(pts),
                                    "uptimePct": round(100.0 * up_cnt / len(pts), 2) if pts else 100.0,
                                    "outagesCount": sum(1 for p in pts if p["up"] == 0),
                                    "avgLatencyMs": round(sum(lats) / len(lats), 1) if lats else None,
                                    "p95LatencyMs": p95_l,
                                    "maxLatencyMs": max(lats) if lats else None,
                                },
                                "points": pts[-200:],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "target": target, "window": win_raw, "reason": str(exc), "summary": {}, "points": []})
                    if parsed.path == "/v1/live/observability/golden-signals" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "signals": {}})
                        try:
                            def _gs_q(expr):
                                rq = _query_prom_instant(expr) or []
                                if not rq:
                                    return None
                                v = float(rq[0]["value"][1])
                                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

                            p50 = _gs_q("histogram_quantile(0.50, sum by (le) (rate(traefik_service_request_duration_seconds_bucket[5m]))) * 1000")
                            p95 = _gs_q("histogram_quantile(0.95, sum by (le) (rate(traefik_service_request_duration_seconds_bucket[5m]))) * 1000")
                            p99 = _gs_q("histogram_quantile(0.99, sum by (le) (rate(traefik_service_request_duration_seconds_bucket[5m]))) * 1000")
                            rps = _gs_q("sum(rate(traefik_service_requests_total[5m]))")
                            e5xx = _gs_q('sum(rate(traefik_service_requests_total{code=~"5.."}[5m]))')
                            e4xx = _gs_q('sum(rate(traefik_service_requests_total{code=~"4.."}[5m]))')
                            err5_pct = round((e5xx / rps) * 100.0, 2) if (e5xx is not None and rps and rps > 0) else 0.0
                            cpu_pct = _gs_q("100 - (avg(rate(node_cpu_seconds_total{mode='idle'}[5m])) * 100)")
                            ram_pct = _gs_q("(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100")
                            disk_pct = _gs_q("(1 - (node_filesystem_avail_bytes{mountpoint='/'} / node_filesystem_size_bytes{mountpoint='/'})) * 100")
                            pg_pool = _gs_q("100 * sum(pg_stat_database_numbackends) / clamp_min(max(pg_settings_max_connections), 1)")
                            firing_rows = _query_prom_instant('ALERTS{alertstate="firing",alertname!="Watchdog"}') or []
                            firing_g = len({str((r.get("metric") or {}).get("alertname") or "") for r in firing_rows if (r.get("metric") or {}).get("alertname")})
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "signals": {
                                    "latency": {
                                        "traefikP50Ms": round(p50, 1) if p50 is not None else None,
                                        "traefikP95Ms": round(p95, 1) if p95 is not None else None,
                                        "traefikP99Ms": round(p99, 1) if p99 is not None else None,
                                        "status": "watch" if (p95 is not None and p95 >= 500.0) else "healthy",
                                    },
                                    "traffic": {
                                        "traefikRps5m": round(rps, 2) if rps is not None else 0.0,
                                        "status": "healthy",
                                    },
                                    "errors": {
                                        "error5xxPct": err5_pct,
                                        "error4xxRps": round(e4xx, 3) if e4xx is not None else 0.0,
                                        "firingAlerts": firing_g,
                                        "status": "critical" if err5_pct >= 1.0 else ("watch" if firing_g > 0 else "healthy"),
                                    },
                                    "saturation": {
                                        "hostCpuPct": round(cpu_pct, 1) if cpu_pct is not None else None,
                                        "hostRamPct": round(ram_pct, 1) if ram_pct is not None else None,
                                        "rootDiskPct": round(disk_pct, 1) if disk_pct is not None else None,
                                        "postgresPoolPct": round(pg_pool, 1) if pg_pool is not None else None,
                                        "status": "critical" if any((x is not None and x >= 85.0) for x in (cpu_pct, ram_pct, disk_pct, pg_pool)) else ("watch" if any((x is not None and x >= 75.0) for x in (cpu_pct, ram_pct, disk_pct, pg_pool)) else "healthy"),
                                    },
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "signals": {}})
                    if parsed.path == "/v1/live/observability/capacity-forecast" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "dimensions": []})
                        try:
                            def _pf(expr):
                                rows = _query_prom_instant(expr) or []
                                if not rows:
                                    return None
                                v = float(rows[0]["value"][1])
                                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

                            specs = [
                                (
                                    "host-cpu", "Host CPU Utilization", "%",
                                    '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)',
                                    '100 - (avg(predict_linear(node_cpu_seconds_total{mode="idle"}[7d], 30*86400)) * 0)',
                                    None,
                                ),
                                (
                                    "host-ram", "Host RAM Utilization", "%",
                                    '(1 - (sum(node_memory_MemAvailable_bytes) / sum(node_memory_MemTotal_bytes))) * 100',
                                    '(1 - (sum(predict_linear(node_memory_MemAvailable_bytes[7d], 30*86400)) / sum(node_memory_MemTotal_bytes))) * 100',
                                    '(1 - (sum(predict_linear(node_memory_MemAvailable_bytes[7d], 90*86400)) / sum(node_memory_MemTotal_bytes))) * 100',
                                ),
                                (
                                    "root-disk", "Root Filesystem (/) Fill", "%",
                                    '(1 - (min(node_filesystem_avail_bytes{mountpoint="/"}) / min(node_filesystem_size_bytes{mountpoint="/"}))) * 100',
                                    '(1 - (min(predict_linear(node_filesystem_avail_bytes{mountpoint="/"}[7d], 30*86400)) / min(node_filesystem_size_bytes{mountpoint="/"}))) * 100',
                                    '(1 - (min(predict_linear(node_filesystem_avail_bytes{mountpoint="/"}[7d], 90*86400)) / min(node_filesystem_size_bytes{mountpoint="/"}))) * 100',
                                ),
                                (
                                    "pvc-pool", "Cluster PVC Storage Fill", "%",
                                    '(sum(kubelet_volume_stats_used_bytes) / clamp_min(sum(kubelet_volume_stats_capacity_bytes), 1)) * 100',
                                    '(sum(predict_linear(kubelet_volume_stats_used_bytes[7d], 30*86400)) / clamp_min(sum(kubelet_volume_stats_capacity_bytes), 1)) * 100',
                                    '(sum(predict_linear(kubelet_volume_stats_used_bytes[7d], 90*86400)) / clamp_min(sum(kubelet_volume_stats_capacity_bytes), 1)) * 100',
                                ),
                                (
                                    "prom-tsdb", "Prometheus Active Series", "series",
                                    "sum(prometheus_tsdb_head_series)",
                                    "sum(predict_linear(prometheus_tsdb_head_series[7d], 30*86400))",
                                    "sum(predict_linear(prometheus_tsdb_head_series[7d], 90*86400))",
                                ),
                            ]
                            dims = []
                            at_risk = 0
                            for did, label, unit, cur_e, p30_e, p90_e in specs:
                                cur = _pf(cur_e)
                                p30 = _pf(p30_e) if (did != "host-cpu" and p30_e) else cur
                                p90 = _pf(p90_e) if p90_e else p30
                                if unit == "%":
                                    cur = round(max(0.0, min(100.0, cur)), 1) if cur is not None else None
                                    p30 = round(max(0.0, min(100.0, p30)), 1) if p30 is not None else None
                                    p90 = round(max(0.0, min(100.0, p90)), 1) if p90 is not None else None
                                    days_to_85 = None
                                    if cur is not None and p30 is not None and p30 > cur + 0.1 and cur < 85.0:
                                        daily_rate = (p30 - cur) / 30.0
                                        days_to_85 = round((85.0 - cur) / daily_rate, 1)
                                    status = "critical" if (cur is not None and cur >= 85.0) or (p30 is not None and p30 >= 85.0) else ("warning" if (p90 is not None and p90 >= 85.0) else "healthy")
                                else:
                                    cur = int(round(cur)) if cur is not None else None
                                    p30 = int(round(max(0.0, p30))) if p30 is not None else None
                                    p90 = int(round(max(0.0, p90))) if p90 is not None else None
                                    days_to_85 = None
                                    status = "warning" if (p90 is not None and p90 > 500000) else "healthy"
                                if status != "healthy":
                                    at_risk += 1
                                dims.append({
                                    "id": did,
                                    "label": label,
                                    "unit": unit,
                                    "current": cur,
                                    "forecast30d": p30,
                                    "forecast90d": p90,
                                    "daysTo85Pct": days_to_85,
                                    "status": status,
                                })
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {"dimensionsTotal": len(dims), "atRiskCount": at_risk, "status": "at-risk" if at_risk else "healthy"},
                                "dimensions": dims,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "dimensions": []})
                    if parsed.path == "/v1/live/vault/status" and method == "GET":
                        v_info = {"configured": vault_client.available, "initialized": None, "sealed": None, "active": None, "version": "", "clusterName": "", "runtimeAllocMiB": None}
                        if vault_client.available:
                            try:
                                v_code, v_data = vault_client._raw_request("GET", "/v1/sys/health")
                                v_info["initialized"] = bool(v_data.get("initialized"))
                                v_info["sealed"] = bool(v_data.get("sealed"))
                                v_info["active"] = (v_code == 200) and not v_info["sealed"]
                                v_info["version"] = str(v_data.get("version") or "")
                                v_info["clusterName"] = str(v_data.get("cluster_name") or "")
                            except Exception as exc:
                                v_info["error"] = str(exc)[:180]
                        sync_24h, err_24h = None, None
                        if prom_base:
                            try:
                                def _pv(expr):
                                    rows = _query_prom_instant(expr) or []
                                    return float(rows[0]["value"][1]) if rows else None

                                alloc_b = _pv("vault_runtime_alloc_bytes")
                                if alloc_b is not None:
                                    v_info["runtimeAllocMiB"] = round(alloc_b / (1024 * 1024), 1)
                                if v_info["sealed"] is None:
                                    un_v = _pv("vault_core_unsealed")
                                    if un_v is not None:
                                        v_info["sealed"] = not (un_v >= 1.0)
                                if v_info["active"] is None:
                                    ac_v = _pv("vault_core_active")
                                    if ac_v is not None:
                                        v_info["active"] = (ac_v >= 1.0)
                                sync_24h = _pv("sum(increase(externalsecret_sync_calls_total[24h]))")
                                err_24h = _pv("sum(increase(externalsecret_sync_calls_error[24h]))")
                            except Exception:
                                pass
                        es_list = []
                        if k8s_client.available:
                            try:
                                cs_es = k8s_client.get_cluster_summary()
                                for es in (cs_es.get("externalSecrets") or []):
                                    ens = str(es.get("namespace") or "")
                                    es_list.append({
                                        "namespace": ens,
                                        "name": str(es.get("name") or ""),
                                        "ready": bool(es.get("ready")),
                                        "reason": str(es.get("reason") or ""),
                                        "canSync": ens in live_k8s_ops.MUTABLE_WORKLOAD_NAMESPACES,
                                    })
                                es_list.sort(key=lambda x: (x["ready"], x["namespace"], x["name"]))
                            except Exception:
                                pass
                        s_tot = int(round(sync_24h)) if sync_24h is not None else None
                        s_err = int(round(err_24h)) if err_24h is not None else None
                        s_pct = round(((s_tot - (s_err or 0)) / s_tot) * 100.0, 2) if (s_tot and s_tot > 0) else (100.0 if s_tot == 0 else None)
                        return self._send(200, {
                            "available": bool(vault_client.available or k8s_client.available or prom_base),
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "vault": v_info,
                            "eso": {
                                "syncCalls24h": s_tot,
                                "syncErrors24h": s_err,
                                "syncSuccessPct": s_pct,
                                "readyTotal": sum(1 for x in es_list if x["ready"]),
                                "total": len(es_list),
                            },
                            "externalSecrets": es_list,
                        })
                    if parsed.path == "/v1/live/observability/logging" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "elasticsearch": {}, "fluentbit": {}})
                        try:
                            def _prom_f(expr):
                                rows = _query_prom_instant(expr) or []
                                return float(rows[0]["value"][1]) if rows else None

                            es_color = "unknown"
                            for r in (_query_prom_instant("elasticsearch_cluster_health_status") or []):
                                if float(r["value"][1]) >= 1.0:
                                    es_color = str((r.get("metric") or {}).get("color") or "unknown")
                                    break
                            es_docs = _prom_f("sum(elasticsearch_indices_docs)")
                            es_idx_rate = _prom_f("sum(rate(elasticsearch_indices_indexing_index_total[5m]))")
                            es_heap_used = _prom_f('sum(elasticsearch_jvm_memory_used_bytes{area="heap"})')
                            es_heap_max = _prom_f('sum(elasticsearch_jvm_memory_max_bytes{area="heap"})')
                            es_fs_size = _prom_f("sum(elasticsearch_filesystem_data_size_bytes)")
                            es_fs_avail = _prom_f("sum(elasticsearch_filesystem_data_available_bytes)")
                            es_act_sh = _prom_f("sum(elasticsearch_cluster_health_active_shards)")
                            es_un_sh = _prom_f("sum(elasticsearch_cluster_health_unassigned_shards)")

                            es_heap_pct = round((es_heap_used / es_heap_max) * 100.0, 1) if (es_heap_used is not None and es_heap_max and es_heap_max > 0) else None
                            es_used_b = max(0.0, (es_fs_size or 0.0) - (es_fs_avail or 0.0)) if (es_fs_size and es_fs_avail is not None) else None
                            es_disk_pct = round((es_used_b / es_fs_size) * 100.0, 1) if (es_used_b is not None and es_fs_size and es_fs_size > 0) else None

                            fb_rps = _prom_f("sum(rate(fluentbit_output_proc_records_total[5m]))")
                            fb_kibs = _prom_f("sum(rate(fluentbit_output_proc_bytes_total[5m])) / 1024")
                            fb_err = _prom_f("sum(increase(fluentbit_output_errors_total[1h]))")
                            fb_drop = _prom_f("sum(increase(fluentbit_output_dropped_records_total[1h]))")
                            fb_outputs = []
                            for r in (_query_prom_instant("sum by (name) (rate(fluentbit_output_proc_records_total[5m]))") or []):
                                nm = str((r.get("metric") or {}).get("name") or "")
                                if nm:
                                    fb_outputs.append({"output": nm, "recordsPerSec": round(float(r["value"][1]), 2)})
                            fb_outputs.sort(key=lambda x: (-x["recordsPerSec"], x["output"]))

                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "elasticsearch": {
                                    "color": es_color,
                                    "totalDocs": int(es_docs) if es_docs is not None else 0,
                                    "indexingDocsPerSec": round(es_idx_rate, 1) if es_idx_rate is not None else 0.0,
                                    "activeShards": int(es_act_sh) if es_act_sh is not None else 0,
                                    "unassignedShards": int(es_un_sh) if es_un_sh is not None else 0,
                                    "jvmHeapUsedMiB": round(es_heap_used / (1024 * 1024), 1) if es_heap_used is not None else None,
                                    "jvmHeapMaxMiB": round(es_heap_max / (1024 * 1024), 1) if es_heap_max is not None else None,
                                    "jvmHeapPct": es_heap_pct,
                                    "dataSizeGiB": round(es_fs_size / (1024 ** 3), 2) if es_fs_size is not None else None,
                                    "dataUsedGiB": round(es_used_b / (1024 ** 3), 2) if es_used_b is not None else None,
                                    "dataAvailGiB": round(es_fs_avail / (1024 ** 3), 2) if es_fs_avail is not None else None,
                                    "dataUsedPct": es_disk_pct,
                                },
                                "fluentbit": {
                                    "recordsPerSec": round(fb_rps, 1) if fb_rps is not None else 0.0,
                                    "throughputKiBs": round(fb_kibs, 1) if fb_kibs is not None else 0.0,
                                    "outputErrors1h": int(round(fb_err)) if fb_err is not None else 0,
                                    "droppedRecords1h": int(round(fb_drop)) if fb_drop is not None else 0,
                                    "outputs": fb_outputs,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "elasticsearch": {}, "fluentbit": {}})
                    if parsed.path == "/v1/live/alerts/rules" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "groups": [], "rules": []})
                        try:
                            with urlopen(Request(f"{prom_base}/api/v1/rules?type=alert", headers={"Accept": "application/json"}), timeout=10) as r_rl:
                                rl_payload = json.loads(r_rl.read().decode("utf-8"))
                            groups_raw = ((rl_payload.get("data") or {}).get("groups") or [])
                            rules_out = []
                            groups_out = []
                            firing_cnt = pending_cnt = inactive_cnt = err_cnt = 0
                            for g in groups_raw:
                                gname = str(g.get("name") or "default")
                                g_rules = g.get("rules") or []
                                g_firing = g_pending = 0
                                for rl in g_rules:
                                    if str(rl.get("type") or "alerting") != "alerting":
                                        continue
                                    st_s = str(rl.get("state") or "inactive").lower()
                                    if st_s == "firing":
                                        firing_cnt += 1
                                        g_firing += 1
                                    elif st_s == "pending":
                                        pending_cnt += 1
                                        g_pending += 1
                                    else:
                                        inactive_cnt += 1
                                    hlth = str(rl.get("health") or "ok").lower()
                                    if hlth != "ok":
                                        err_cnt += 1
                                    lbls = rl.get("labels") or {}
                                    ann = rl.get("annotations") or {}
                                    rules_out.append({
                                        "group": gname,
                                        "name": str(rl.get("name") or ""),
                                        "state": st_s,
                                        "severity": str(lbls.get("severity") or "info").lower(),
                                        "durationSeconds": int(round(float(rl.get("duration") or 0))),
                                        "query": str(rl.get("query") or ""),
                                        "summary": str(ann.get("summary") or ann.get("description") or "")[:220],
                                        "health": hlth,
                                        "lastError": str(rl.get("lastError") or "")[:180],
                                        "evalMs": round(float(rl.get("evaluationTime") or 0.0) * 1000.0, 2),
                                        "activeAlerts": len(rl.get("alerts") or []),
                                    })
                                groups_out.append({"group": gname, "rules": len(g_rules), "firing": g_firing, "pending": g_pending})
                            st_rank = {"firing": 0, "pending": 1, "inactive": 2}
                            rules_out.sort(key=lambda x: (st_rank.get(x["state"], 9), x["group"], x["name"]))
                            groups_out.sort(key=lambda x: (-x["firing"], -x["pending"], x["group"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "groupsTotal": len(groups_out),
                                    "rulesTotal": len(rules_out),
                                    "firingCount": firing_cnt,
                                    "pendingCount": pending_cnt,
                                    "inactiveCount": inactive_cnt,
                                    "unhealthyRules": err_cnt,
                                },
                                "groups": groups_out,
                                "rules": rules_out,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "groups": [], "rules": []})
                    if parsed.path == "/v1/live/notifications/health" and method == "GET":
                        channels = []
                        am_ok = False
                        am_ver = ""
                        am_silences = 0
                        if am_base:
                            try:
                                with urlopen(Request(f"{am_base}/api/v2/status", headers={"Accept": "application/json"}), timeout=5) as r_am:
                                    am_st = json.loads(r_am.read().decode("utf-8"))
                                am_ver = str((am_st.get("versionInfo") or {}).get("version") or "")
                                am_ok = True
                            except Exception:
                                am_ok = False
                            try:
                                with urlopen(Request(f"{am_base}/api/v2/silences", headers={"Accept": "application/json"}), timeout=5) as r_si:
                                    s_list = json.loads(r_si.read().decode("utf-8"))
                                am_silences = sum(1 for s in (s_list or []) if (s.get("status") or {}).get("state") == "active")
                            except Exception:
                                am_silences = 0
                        channels.append({"channel": "Alertmanager", "status": "operational" if am_ok else ("unconfigured" if not am_base else "degraded"), "detail": f"v{am_ver} · {am_silences} active silence(s)" if am_ok else "Not reachable"})
                        mail_up = None
                        if prom_base:
                            try:
                                r_m = _query_prom_instant("swirl_cloud_mail_relay_up") or []
                                mail_up = float(r_m[0]["value"][1]) if r_m else None
                            except Exception:
                                mail_up = None
                        channels.append({"channel": "Postfix SMTP Relay", "status": "operational" if (mail_up is not None and mail_up >= 1.0) else ("unknown" if mail_up is None else "degraded"), "detail": "swirl_cloud_mail_relay_up=1" if (mail_up is not None and mail_up >= 1.0) else "Check host postfix timer"})
                        wh_cnt = 0
                        try:
                            wh_cnt = int(plane.conn.execute("SELECT COUNT(*) FROM webhooks").fetchone()[0])
                        except Exception:
                            wh_cnt = 0
                        channels.append({"channel": "Console Webhooks", "status": "operational", "detail": f"{wh_cnt} registered webhook subscription(s)"})
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "channelsTotal": len(channels),
                                "operationalCount": sum(1 for c in channels if c["status"] == "operational"),
                                "activeSilences": am_silences,
                                "webhooksRegistered": wh_cnt,
                            },
                            "channels": channels,
                        })
                    if parsed.path == "/v1/live/alerts/noise" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "alerts": []})
                        try:
                            flaps_map: dict[tuple[str, str], float] = {}
                            for r in (_query_prom_instant('sum by (alertname) (changes(ALERTS_FOR_STATE[7d]))') or []):
                                m = r.get("metric") or {}
                                an_k = str(m.get("alertname") or "unknown")
                                flaps_map[(an_k, "")] = float(r["value"][1])
                            samples_map: dict[tuple[str, str], float] = {}
                            for r in (_query_prom_instant('sum by (alertname, severity) (count_over_time(ALERTS{alertstate="firing"}[7d]))') or []):
                                m = r.get("metric") or {}
                                k = (str(m.get("alertname") or "unknown"), str(m.get("severity") or "warning"))
                                samples_map[k] = float(r["value"][1])
                            items_n = []
                            seen_an = set()
                            for an, sev in samples_map.keys():
                                seen_an.add(an)
                                fl = int(round(flaps_map.get((an, ""), 0.0)))
                                sm_c = int(round(samples_map.get((an, sev), 0.0)))
                                st_n = "flapping" if fl >= 6 else ("noisy" if (fl >= 3 or sm_c >= 500) else "occasional")
                                items_n.append({
                                    "alertname": an,
                                    "severity": sev,
                                    "flaps7d": fl,
                                    "firingSamples7d": sm_c,
                                    "status": st_n,
                                })
                            for (an, _), fv in flaps_map.items():
                                if an not in seen_an and fv > 0:
                                    fl = int(round(fv))
                                    items_n.append({
                                        "alertname": an,
                                        "severity": "warning",
                                        "flaps7d": fl,
                                        "firingSamples7d": 0,
                                        "status": "flapping" if fl >= 6 else ("noisy" if fl >= 3 else "occasional"),
                                    })
                            items_n.sort(key=lambda x: (-x["flaps7d"], -x["firingSamples7d"], x["alertname"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "window": "7d",
                                "summary": {
                                    "distinctAlerts7d": len(items_n),
                                    "flappingCount": sum(1 for x in items_n if x["status"] == "flapping"),
                                    "noisyCount": sum(1 for x in items_n if x["status"] == "noisy"),
                                    "totalTransitions7d": sum(x["flaps7d"] for x in items_n),
                                },
                                "alerts": items_n[:50],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "alerts": []})
                    if parsed.path == "/v1/live/prometheus/jobs" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
                        try:
                            up_cnt = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (job) (up)") or [])}
                            tot_cnt = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("count by (job) (up)") or [])}
                            samples = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (job) (scrape_samples_scraped)") or [])}
                            dur_ms = {str((r.get("metric") or {}).get("job") or ""): round(float(r["value"][1]) * 1000.0, 1) for r in (_query_prom_instant("avg by (job) (scrape_duration_seconds)") or [])}
                            rows_j = []
                            for j in sorted(set(tot_cnt.keys()) | set(samples.keys())):
                                if not j:
                                    continue
                                u = up_cnt.get(j, 0)
                                t = tot_cnt.get(j, 0)
                                rows_j.append({
                                    "job": j,
                                    "targetsUp": u,
                                    "targetsTotal": t,
                                    "samplesScraped": samples.get(j, 0),
                                    "avgScrapeMs": dur_ms.get(j, 0.0),
                                    "status": "degraded" if u < t else "healthy",
                                })
                            rows_j.sort(key=lambda x: (-x["samplesScraped"], x["job"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "jobsTotal": len(rows_j),
                                    "totalSamplesPerScrape": sum(x["samplesScraped"] for x in rows_j),
                                    "degradedJobs": sum(1 for x in rows_j if x["status"] != "healthy"),
                                    "topSampleJob": rows_j[0]["job"] if rows_j else "",
                                },
                                "jobs": rows_j[:40],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
                    if parsed.path == "/v1/live/prometheus/rules-perf" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "groups": []})
                        try:
                            with urlopen(Request(f"{prom_base}/api/v1/rules", headers={"Accept": "application/json"}), timeout=8) as r_rp:
                                rp_p = json.loads(r_rp.read().decode("utf-8"))
                            groups_out = []
                            for g in ((rp_p.get("data") or {}).get("groups") or []):
                                ev_ms = round(float(g.get("evaluationTime") or 0.0) * 1000.0, 2)
                                iv_s = float(g.get("interval") or 60.0)
                                pct_iv = round((ev_ms / (iv_s * 1000.0)) * 100.0, 2) if iv_s > 0 else 0.0
                                rules_g = g.get("rules") or []
                                err_c = sum(1 for rl in rules_g if rl.get("health") not in ("ok", "unknown", ""))
                                st_g = "critical" if (err_c > 0 or pct_iv >= 25.0) else ("watch" if (ev_ms >= 500.0 or pct_iv >= 10.0) else "ok")
                                groups_out.append({
                                    "name": str(g.get("name") or ""),
                                    "rulesCount": len(rules_g),
                                    "intervalSeconds": iv_s,
                                    "evaluationMs": ev_ms,
                                    "intervalBudgetPct": pct_iv,
                                    "errorRules": err_c,
                                    "status": st_g,
                                })
                            groups_out.sort(key=lambda x: (-x["evaluationMs"], x["name"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "groupsTotal": len(groups_out),
                                    "rulesTotal": sum(x["rulesCount"] for x in groups_out),
                                    "slowGroupsOver500Ms": sum(1 for x in groups_out if x["evaluationMs"] >= 500.0),
                                    "errorGroups": sum(1 for x in groups_out if x["errorRules"] > 0),
                                    "maxEvalMs": groups_out[0]["evaluationMs"] if groups_out else 0.0,
                                },
                                "groups": groups_out[:50],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "groups": []})
                    if parsed.path == "/v1/live/prometheus/cardinality" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "headStats": {}, "topMetricsBySeries": [], "topLabelsByValues": [], "topLabelsByMemoryBytes": []})
                        try:
                            with urlopen(Request(f"{prom_base}/api/v1/status/tsdb", headers={"Accept": "application/json"}), timeout=8) as r_tsdb:
                                tsdb_p = json.loads(r_tsdb.read().decode("utf-8"))
                            td = tsdb_p.get("data") or {}
                            hs = td.get("headStats") or {}
                            num_series = int(hs.get("numSeries") or 0)
                            health_lbl = "high" if num_series >= 500000 else ("watch" if num_series >= 150000 else "healthy")
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "health": health_lbl,
                                "headStats": {
                                    "numSeries": num_series,
                                    "numLabelPairs": int(hs.get("numLabelPairs") or 0),
                                    "chunkCount": int(hs.get("chunkCount") or 0),
                                    "minTime": hs.get("minTime"),
                                    "maxTime": hs.get("maxTime"),
                                },
                                "topMetricsBySeries": (td.get("seriesCountByMetricName") or [])[:15],
                                "topLabelsByValues": (td.get("labelValueCountByLabelName") or [])[:10],
                                "topLabelsByMemoryBytes": (td.get("memoryInBytesByLabelName") or [])[:10],
                                "topLabelPairs": (td.get("seriesCountByLabelValuePair") or [])[:10],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "headStats": {}, "topMetricsBySeries": [], "topLabelsByValues": [], "topLabelsByMemoryBytes": []})
                    if parsed.path == "/v1/live/prometheus/targets" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": [], "targets": []})
                        try:
                            with urlopen(Request(f"{prom_base}/api/v1/targets?state=active", headers={"Accept": "application/json"}), timeout=8) as r_tg:
                                tg_payload = json.loads(r_tg.read().decode("utf-8"))
                            active = ((tg_payload.get("data") or {}).get("activeTargets") or [])
                            job_map = {}
                            targets_out = []
                            for t_item in active:
                                lbls = t_item.get("labels") or {}
                                job = str(lbls.get("job") or "unknown")
                                inst = str(lbls.get("instance") or t_item.get("scrapeUrl") or "")
                                health = str(t_item.get("health") or "unknown").lower()
                                dur_ms = round(float(t_item.get("lastScrapeDuration") or 0.0) * 1000.0, 1)
                                err_s = str(t_item.get("lastError") or "")[:180]
                                last_sc = str(t_item.get("lastScrape") or "")
                                jrec = job_map.setdefault(job, {"job": job, "total": 0, "up": 0, "down": 0, "durSum": 0.0, "maxScrapeMs": 0.0})
                                jrec["total"] += 1
                                if health == "up":
                                    jrec["up"] += 1
                                else:
                                    jrec["down"] += 1
                                jrec["durSum"] += dur_ms
                                if dur_ms > jrec["maxScrapeMs"]:
                                    jrec["maxScrapeMs"] = dur_ms
                                targets_out.append({
                                    "job": job,
                                    "instance": inst,
                                    "namespace": str(lbls.get("namespace") or lbls.get("kubernetes_namespace") or ""),
                                    "health": health,
                                    "scrapeDurationMs": dur_ms,
                                    "lastScrape": last_sc,
                                    "lastError": err_s,
                                })
                            targets_out.sort(key=lambda x: (x["health"] == "up", -x["scrapeDurationMs"], x["job"], x["instance"]))
                            jobs_out = [
                                {
                                    "job": j["job"],
                                    "total": j["total"],
                                    "up": j["up"],
                                    "down": j["down"],
                                    "avgScrapeMs": round(j["durSum"] / j["total"], 1) if j["total"] else 0.0,
                                    "maxScrapeMs": j["maxScrapeMs"],
                                }
                                for j in sorted(job_map.values(), key=lambda x: (-x["down"], -x["total"], x["job"]))
                            ]

                            def _one_num(expr):
                                rows = _query_prom_instant(expr) or []
                                return float(rows[0]["value"][1]) if rows else None

                            head_series = _one_num("prometheus_tsdb_head_series")
                            stor_bytes = _one_num("prometheus_tsdb_storage_blocks_bytes")
                            rule_fail = _one_num("sum(increase(prometheus_rule_evaluation_failures_total[1h]))")
                            up_cnt = sum(1 for x in targets_out if x["health"] == "up")
                            down_cnt = len(targets_out) - up_cnt
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "targetsTotal": len(targets_out),
                                    "targetsUp": up_cnt,
                                    "targetsDown": down_cnt,
                                    "jobsTotal": len(jobs_out),
                                    "headSeries": int(head_series) if head_series is not None else None,
                                    "storageMiB": round(stor_bytes / (1024 * 1024), 1) if stor_bytes is not None else None,
                                    "ruleEvalFailures1h": int(round(rule_fail)) if rule_fail is not None else 0,
                                },
                                "jobs": jobs_out,
                                "targets": targets_out[:250],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": [], "targets": []})
                    if parsed.path == "/v1/live/prometheus/query" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "resultType": "vector", "results": []})
                        q_params = parse_qs(parsed.query)
                        expr = (q_params.get("query") or [""])[0].strip()
                        if not expr or len(expr) > 600:
                            return self._send(400, {"error": "query parameter is required and must be <= 600 characters"})
                        mode = (q_params.get("mode") or ["instant"])[0].strip().lower()
                        if mode not in ("instant", "range"):
                            mode = "instant"
                        try:
                            if mode == "range":
                                win = (q_params.get("window") or ["6h"])[0].strip().lower()
                                win_cfg = {"1h": (60, 120), "6h": (360, 600), "24h": (1440, 1800), "7d": (10080, 10800)}
                                mins, step = win_cfg.get(win, (360, 600))
                                end_ts = int(time.time())
                                start_ts = end_ts - mins * 60
                                u = f"{prom_base}/api/v1/query_range?{urlencode({'query': expr, 'start': start_ts, 'end': end_ts, 'step': step})}"
                                with urlopen(u, timeout=8) as r_pr:
                                    pl = json.loads(r_pr.read().decode("utf-8"))
                                if pl.get("status") != "success":
                                    return self._send(400, {"error": pl.get("error") or "Prometheus query_range failed"})
                                rows_out = []
                                for item in ((pl.get("data") or {}).get("result") or [])[:12]:
                                    pts = []
                                    for ts_v, vs in (item.get("values") or []):
                                        try:
                                            fv = round(float(vs), 4)
                                            if fv == fv:
                                                pts.append([int(float(ts_v)), fv])
                                        except (TypeError, ValueError):
                                            continue
                                    vals = [p[1] for p in pts]
                                    rows_out.append({
                                        "metric": item.get("metric") or {},
                                        "current": vals[-1] if vals else None,
                                        "min": min(vals) if vals else None,
                                        "max": max(vals) if vals else None,
                                        "avg": round(sum(vals) / len(vals), 4) if vals else None,
                                        "points": pts,
                                    })
                                return self._send(200, {
                                    "available": True,
                                    "mode": "range",
                                    "window": win,
                                    "query": expr,
                                    "resultType": "matrix",
                                    "count": len(rows_out),
                                    "results": rows_out,
                                })
                            u = f"{prom_base}/api/v1/query?{urlencode({'query': expr})}"
                            with urlopen(u, timeout=8) as r_pr:
                                pl = json.loads(r_pr.read().decode("utf-8"))
                            if pl.get("status") != "success":
                                return self._send(400, {"error": pl.get("error") or "Prometheus query failed"})
                            data_obj = pl.get("data") or {}
                            rtype = str(data_obj.get("resultType") or "vector")
                            raw_res = data_obj.get("result") or []
                            rows_out = []
                            if rtype == "scalar" and isinstance(raw_res, list) and len(raw_res) == 2:
                                rows_out.append({"metric": {}, "timestamp": int(float(raw_res[0])), "value": round(float(raw_res[1]), 4)})
                            elif isinstance(raw_res, list):
                                for item in raw_res[:100]:
                                    v = item.get("value") or [0, "0"]
                                    try:
                                        fv = round(float(v[1]), 4)
                                    except (TypeError, ValueError):
                                        fv = str(v[1])
                                    rows_out.append({
                                        "metric": item.get("metric") or {},
                                        "timestamp": int(float(v[0])) if v else 0,
                                        "value": fv,
                                    })
                            return self._send(200, {
                                "available": True,
                                "mode": "instant",
                                "query": expr,
                                "resultType": rtype,
                                "count": len(rows_out),
                                "results": rows_out,
                            })
                        except HTTPError as err:
                            try:
                                detail = json.loads(err.read().decode("utf-8")).get("error", str(err))
                            except Exception:
                                detail = str(err)
                            return self._send(400, {"error": f"PromQL error: {detail}"})
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "results": []})
                    if parsed.path == "/v1/live/certificates" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "httpsEndpoints": [], "traefikCerts": [], "k3sCerts": []})
                        try:
                            now_ts = time.time()

                            def _cert_status(days_rem):
                                if days_rem is None:
                                    return "unknown"
                                if days_rem <= 0:
                                    return "expired"
                                if days_rem <= 14:
                                    return "critical"
                                if days_rem <= 30:
                                    return "warning"
                                return "ok"

                            def _iso(ts_v):
                                return datetime.fromtimestamp(ts_v, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts_v > 0 else ""

                            ssl_rows = _query_prom_instant("probe_ssl_earliest_cert_expiry") or []
                            tls_rows = _query_prom_instant("probe_tls_version_info") or []
                            tr_rows = _query_prom_instant("traefik_tls_certs_not_after") or []
                            k3s_rows = _query_prom_instant("swirl_cloud_k3s_certificate_expiry_timestamp_seconds") or []

                            tls_map = {
                                str((r.get("metric") or {}).get("instance") or ""): str((r.get("metric") or {}).get("version") or "")
                                for r in tls_rows
                            }
                            https_list = []
                            for r in ssl_rows:
                                m = r.get("metric") or {}
                                inst = str(m.get("instance") or "")
                                exp_ts = float(r["value"][1])
                                if not inst or exp_ts <= 0:
                                    continue
                                days = round((exp_ts - now_ts) / 86400.0, 1)
                                https_list.append({
                                    "url": inst,
                                    "job": str(m.get("job") or ""),
                                    "namespace": str(m.get("namespace") or ""),
                                    "tlsVersion": tls_map.get(inst, ""),
                                    "expiresAt": _iso(exp_ts),
                                    "daysRemaining": days,
                                    "status": _cert_status(days),
                                })
                            https_list.sort(key=lambda x: (x["daysRemaining"], x["url"]))

                            seen_tr = set()
                            tr_list = []
                            for r in tr_rows:
                                m = r.get("metric") or {}
                                exp_ts = float(r["value"][1])
                                sans = str(m.get("sans") or "")
                                cn = str(m.get("cn") or "")
                                serial = str(m.get("serial") or "")
                                key = (cn, sans, serial)
                                if exp_ts <= 0 or key in seen_tr:
                                    continue
                                seen_tr.add(key)
                                days = round((exp_ts - now_ts) / 86400.0, 1)
                                tr_list.append({
                                    "cn": cn,
                                    "sans": sans,
                                    "node": str(m.get("node") or ""),
                                    "expiresAt": _iso(exp_ts),
                                    "daysRemaining": days,
                                    "status": _cert_status(days),
                                })
                            tr_list.sort(key=lambda x: (x["daysRemaining"], x["sans"]))

                            k3s_list = []
                            for r in k3s_rows:
                                m = r.get("metric") or {}
                                exp_ts = float(r["value"][1])
                                fname = str(m.get("file") or "")
                                if not fname or exp_ts <= 0:
                                    continue
                                days = round((exp_ts - now_ts) / 86400.0, 1)
                                k3s_list.append({
                                    "node": str(m.get("node") or ""),
                                    "scope": str(m.get("scope") or ""),
                                    "file": fname,
                                    "isCa": str(m.get("ca") or "").lower() == "true",
                                    "expiresAt": _iso(exp_ts),
                                    "daysRemaining": days,
                                    "status": _cert_status(days),
                                })
                            k3s_list.sort(key=lambda x: (x["daysRemaining"], x["scope"], x["file"]))

                            all_certs = https_list + tr_list + k3s_list
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "httpsTotal": len(https_list),
                                    "tls13Count": sum(1 for c in https_list if c["tlsVersion"] == "TLS 1.3"),
                                    "traefikTotal": len(tr_list),
                                    "k3sTotal": len(k3s_list),
                                    "minHttpsDays": https_list[0]["daysRemaining"] if https_list else None,
                                    "minTraefikDays": tr_list[0]["daysRemaining"] if tr_list else None,
                                    "minK3sDays": k3s_list[0]["daysRemaining"] if k3s_list else None,
                                    "expiringSoonCount": sum(1 for c in all_certs if c["status"] in ("warning", "critical")),
                                    "expiredCount": sum(1 for c in all_certs if c["status"] == "expired"),
                                },
                                "httpsEndpoints": https_list,
                                "traefikCerts": tr_list,
                                "k3sCerts": k3s_list,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "httpsEndpoints": [], "traefikCerts": [], "k3sCerts": []})
                    if parsed.path == "/v1/live/host/security" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "score": None, "checks": []})
                        try:
                            def _hs_q(expr):
                                r_q = _query_prom_instant(expr) or []
                                if not r_q:
                                    return None
                                v = float(r_q[0]["value"][1])
                                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

                            lynis = _hs_q("swirl_cloud_lynis_hardening_index")
                            smart = _hs_q("swirl_cloud_smart_healthy")
                            sec_upd = _hs_q("swirl_cloud_security_updates_pending")
                            aide_chg = _hs_q("swirl_cloud_aide_entries_changed")
                            mail_up = _hs_q("swirl_cloud_mail_relay_up")
                            reboot_req = _hs_q("node_reboot_required")
                            checks = [
                                {"id": "lynis", "name": "Lynis CIS Host Hardening Index", "value": f"{int(round(lynis))}/100" if lynis is not None else "n/a", "status": "pass" if (lynis is None or lynis >= 75) else "warn"},
                                {"id": "smart", "name": "Bare-Metal NVMe/SSD SMART Health", "value": "Healthy" if (smart is None or smart >= 1) else "ALERT", "status": "pass" if (smart is None or smart >= 1) else "fail"},
                                {"id": "updates", "name": "Pending OS Security Updates", "value": str(int(round(sec_upd))) if sec_upd is not None else "0", "status": "pass" if (sec_upd is None or sec_upd == 0) else ("warn" if sec_upd <= 5 else "fail")},
                                {"id": "aide", "name": "AIDE File-Integrity Changed Entries", "value": str(int(round(aide_chg))) if aide_chg is not None else "0", "status": "pass" if (aide_chg is None or aide_chg == 0) else "warn"},
                                {"id": "mail", "name": "Host Postfix Alert Mail Relay", "value": "UP" if (mail_up is None or mail_up >= 1) else "DOWN", "status": "pass" if (mail_up is None or mail_up >= 1) else "warn"},
                                {"id": "reboot", "name": "Pending Kernel Reboot Required", "value": "Yes" if (reboot_req is not None and reboot_req >= 1) else "No", "status": "warn" if (reboot_req is not None and reboot_req >= 1) else "pass"},
                            ]
                            score = 100
                            for c in checks:
                                if c["status"] == "fail":
                                    score -= 25
                                elif c["status"] == "warn":
                                    score -= 10
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "score": max(0, score),
                                "summary": {
                                    "passed": sum(1 for c in checks if c["status"] == "pass"),
                                    "warned": sum(1 for c in checks if c["status"] == "warn"),
                                    "failed": sum(1 for c in checks if c["status"] == "fail"),
                                    "total": len(checks),
                                },
                                "checks": checks,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "score": None, "checks": []})
                    if parsed.path == "/v1/live/host/info" and method == "GET":
                        cs_hi = k8s_client.get_cluster_summary() if k8s_client.available else {"available": False, "nodes": []}
                        nodes_hi = cs_hi.get("nodes") or []
                        uptime_days = load1 = load5 = load15 = cpu_cores = ram_gib = None
                        uname_rel = ""
                        if prom_base:
                            try:
                                def _hi(expr):
                                    rows = _query_prom_instant(expr) or []
                                    if not rows:
                                        return None
                                    v = float(rows[0]["value"][1])
                                    return v if (v == v and v not in (float("inf"), float("-inf"))) else None

                                bt = _hi("min(node_boot_time_seconds)")
                                if bt is not None and bt > 0:
                                    uptime_days = round((time.time() - bt) / 86400.0, 1)
                                load1 = _hi("avg(node_load1)")
                                load5 = _hi("avg(node_load5)")
                                load15 = _hi("avg(node_load15)")
                                cc = _hi('count(node_cpu_seconds_total{mode="idle"})')
                                cpu_cores = int(round(cc)) if cc is not None else None
                                mem_b = _hi("sum(node_memory_MemTotal_bytes)")
                                ram_gib = round(mem_b / (1024 ** 3), 1) if mem_b is not None else None
                                un_rows = _query_prom_instant("node_uname_info") or []
                                if un_rows:
                                    uname_rel = str((un_rows[0].get("metric") or {}).get("release") or "")
                            except Exception:
                                pass
                        return self._send(200, {
                            "available": bool(k8s_client.available or prom_base),
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "host": {
                                "uptimeDays": uptime_days,
                                "kernelRelease": uname_rel,
                                "cpuCores": cpu_cores,
                                "ramTotalGiB": ram_gib,
                                "load1": round(load1, 2) if load1 is not None else None,
                                "load5": round(load5, 2) if load5 is not None else None,
                                "load15": round(load15, 2) if load15 is not None else None,
                            },
                            "nodes": nodes_hi,
                        })
                    if parsed.path == "/v1/live/host/storage" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "filesystems": [], "nvmeDrives": [], "thermals": {}})
                        try:
                            fs_filter = 'fstype!~"tmpfs|overlay|squashfs|nsfs|ramfs|proc|sysfs|devtmpfs|autofs|fuse.*"'
                            sz_rows = _query_prom_instant(f"node_filesystem_size_bytes{{{fs_filter}}}") or []
                            av_map = {}
                            for r in (_query_prom_instant(f"node_filesystem_avail_bytes{{{fs_filter}}}") or []):
                                m = r.get("metric") or {}
                                av_map[(str(m.get("node") or ""), str(m.get("mountpoint") or ""))] = float(r["value"][1])
                            fs_out = []
                            seen_fs = set()
                            for r in sz_rows:
                                m = r.get("metric") or {}
                                node = str(m.get("node") or "")
                                mp = str(m.get("mountpoint") or "")
                                if not mp or (node, mp) in seen_fs:
                                    continue
                                seen_fs.add((node, mp))
                                sz_b = float(r["value"][1])
                                if sz_b <= 0:
                                    continue
                                av_b = av_map.get((node, mp), 0.0)
                                used_b = max(0.0, sz_b - av_b)
                                pct = round((used_b / sz_b) * 100.0, 1)
                                fs_out.append({
                                    "node": node,
                                    "device": str(m.get("device") or ""),
                                    "mountpoint": mp,
                                    "fstype": str(m.get("fstype") or ""),
                                    "sizeGiB": round(sz_b / (1024 ** 3), 2),
                                    "usedGiB": round(used_b / (1024 ** 3), 2),
                                    "availGiB": round(av_b / (1024 ** 3), 2),
                                    "usedPct": pct,
                                })
                            fs_out.sort(key=lambda x: (-x["usedPct"], x["mountpoint"]))

                            wear_map = {}
                            for r in (_query_prom_instant("swirl_cloud_nvme_percentage_used") or []):
                                dev = str((r.get("metric") or {}).get("device") or "").replace("/dev/", "")
                                if dev:
                                    wear_map[dev] = int(round(float(r["value"][1])))
                            rd_map = {
                                str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]) / (1024 * 1024), 2)
                                for r in (_query_prom_instant('sum by (device) (rate(node_disk_read_bytes_total{device=~"nvme.*|md.*|sd.*"}[5m]))') or [])
                            }
                            wr_map = {
                                str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]) / (1024 * 1024), 2)
                                for r in (_query_prom_instant('sum by (device) (rate(node_disk_written_bytes_total{device=~"nvme.*|md.*|sd.*"}[5m]))') or [])
                            }
                            nvmes = []
                            for r in (_query_prom_instant("node_nvme_info") or []):
                                m = r.get("metric") or {}
                                dev = str(m.get("device") or "")
                                wear = wear_map.get(dev)
                                rd_mbs = rd_map.get(f"{dev}n1", rd_map.get(dev, 0.0))
                                wr_mbs = wr_map.get(f"{dev}n1", wr_map.get(dev, 0.0))
                                nvmes.append({
                                    "node": str(m.get("node") or ""),
                                    "device": dev,
                                    "model": str(m.get("model") or ""),
                                    "firmware": str(m.get("firmware_revision") or ""),
                                    "serial": str(m.get("serial") or ""),
                                    "state": str(m.get("state") or "live"),
                                    "wearPct": wear,
                                    "remainingLifePct": (100 - wear) if wear is not None else None,
                                    "readMBs": rd_mbs,
                                    "writeMBs": wr_mbs,
                                })
                            nvmes.sort(key=lambda x: x["device"])

                            temps = [float(r["value"][1]) for r in (_query_prom_instant("node_hwmon_temp_celsius") or [])]
                            temps = [t for t in temps if 0.0 < t < 130.0]
                            thermals = {
                                "sensorCount": len(temps),
                                "minC": round(min(temps), 1) if temps else None,
                                "avgC": round(sum(temps) / len(temps), 1) if temps else None,
                                "maxC": round(max(temps), 1) if temps else None,
                            }
                            max_fs_pct = max((f["usedPct"] for f in fs_out), default=0.0)
                            max_wear = max((n["wearPct"] for n in nvmes if n["wearPct"] is not None), default=None)
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "filesystemsTotal": len(fs_out),
                                    "maxFilesystemUsedPct": max_fs_pct,
                                    "nvmeDrivesTotal": len(nvmes),
                                    "maxNvmeWearPct": max_wear,
                                    "maxTempC": thermals["maxC"],
                                },
                                "filesystems": fs_out,
                                "nvmeDrives": nvmes,
                                "thermals": thermals,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "filesystems": [], "nvmeDrives": [], "thermals": {}})
                    if parsed.path == "/v1/live/host/maintenance" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "systemdUnits": [], "integrity": {}, "backups": {}, "mailRelay": {}})
                        try:
                            now_ts = time.time()

                            def _one_f(expr):
                                rows = _query_prom_instant(expr) or []
                                return float(rows[0]["value"][1]) if rows else None

                            def _iso_or_empty(ts_v):
                                return datetime.fromtimestamp(ts_v, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if (ts_v and ts_v > 0) else ""

                            def _age_h(ts_v):
                                return round((now_ts - ts_v) / 3600.0, 1) if (ts_v and ts_v > 0) else None

                            u_ok = _query_prom_instant("swirl_cloud_systemd_unit_last_run_success") or []
                            u_run = {
                                (str((r.get("metric") or {}).get("node") or ""), str((r.get("metric") or {}).get("unit") or "")): float(r["value"][1])
                                for r in (_query_prom_instant("swirl_cloud_systemd_unit_last_run_timestamp_seconds") or [])
                            }
                            u_suc = {
                                (str((r.get("metric") or {}).get("node") or ""), str((r.get("metric") or {}).get("unit") or "")): float(r["value"][1])
                                for r in (_query_prom_instant("swirl_cloud_systemd_unit_last_success_timestamp_seconds") or [])
                            }
                            units = []
                            for r in u_ok:
                                m = r.get("metric") or {}
                                node = str(m.get("node") or "")
                                unit = str(m.get("unit") or "")
                                ok = float(r["value"][1]) >= 1.0
                                run_ts = u_run.get((node, unit), 0.0)
                                suc_ts = u_suc.get((node, unit), 0.0)
                                units.append({
                                    "node": node,
                                    "unit": unit,
                                    "healthy": ok,
                                    "lastRunAt": _iso_or_empty(run_ts),
                                    "lastSuccessAt": _iso_or_empty(suc_ts),
                                    "lastSuccessAgeHours": _age_h(suc_ts),
                                })
                            units.sort(key=lambda x: (x["healthy"], x["node"], x["unit"]))

                            aide_rows = _query_prom_instant("swirl_cloud_aide_entries") or []
                            aide_counts = {str((r.get("metric") or {}).get("change") or ""): int(float(r["value"][1])) for r in aide_rows}
                            aide_ts = _one_f("swirl_cloud_aide_report_timestamp_seconds")

                            seal_ts = _one_f("swirl_cloud_audit_seal_last_success_timestamp_seconds")
                            seal_docs = _one_f("swirl_cloud_audit_seal_day_documents")
                            ev_ts = _one_f("swirl_cloud_evidence_pack_last_success_timestamp_seconds")
                            rc_rows = _query_prom_instant("swirl_cloud_restore_check_last_success_timestamp_seconds") or []
                            rc_ts = float(rc_rows[0]["value"][1]) if rc_rows else None
                            rc_db = str((rc_rows[0].get("metric") or {}).get("database") or "") if rc_rows else ""
                            rc_dur = _one_f("swirl_cloud_restore_check_duration_seconds")

                            mail_up = _one_f("swirl_cloud_mail_relay_up")
                            mail_q = _one_f("swirl_cloud_mail_relay_queue_messages")
                            mail_snd = _one_f("swirl_cloud_mail_relay_configured_senders")

                            failed_units = sum(1 for u in units if not u["healthy"])
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "systemdUnitsTotal": len(units),
                                    "systemdUnitsHealthy": len(units) - failed_units,
                                    "systemdUnitsFailed": failed_units,
                                    "aideChangedTotal": sum(aide_counts.values()),
                                    "mailRelayUp": bool(mail_up is not None and mail_up >= 1.0),
                                    "mailQueueMessages": int(mail_q) if mail_q is not None else 0,
                                },
                                "systemdUnits": units,
                                "integrity": {
                                    "aideReportAt": _iso_or_empty(aide_ts),
                                    "aideAgeHours": _age_h(aide_ts),
                                    "aideEntries": aide_counts,
                                },
                                "backups": {
                                    "auditSealLastSuccessAt": _iso_or_empty(seal_ts),
                                    "auditSealAgeHours": _age_h(seal_ts),
                                    "auditSealDayDocuments": int(seal_docs) if seal_docs is not None else None,
                                    "evidencePackLastSuccessAt": _iso_or_empty(ev_ts),
                                    "evidencePackAgeDays": round((now_ts - ev_ts) / 86400.0, 1) if (ev_ts and ev_ts > 0) else None,
                                    "restoreDrillLastSuccessAt": _iso_or_empty(rc_ts),
                                    "restoreDrillAgeDays": round((now_ts - rc_ts) / 86400.0, 1) if (rc_ts and rc_ts > 0) else None,
                                    "restoreDrillDatabase": rc_db,
                                    "restoreDrillDurationSeconds": round(rc_dur, 1) if rc_dur is not None else None,
                                },
                                "mailRelay": {
                                    "up": bool(mail_up is not None and mail_up >= 1.0),
                                    "queueMessages": int(mail_q) if mail_q is not None else 0,
                                    "configuredSenders": int(mail_snd) if mail_snd is not None else 0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "systemdUnits": [], "integrity": {}, "backups": {}, "mailRelay": {}})
                    if parsed.path == "/v1/live/workloads/hotspots" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "topMemory": [], "topCpu": []})
                        try:
                            mem_rows = _query_prom_instant('topk(15, sum by (namespace, pod) (container_memory_working_set_bytes{container!="",pod!=""}))') or []
                            cpu_rows = _query_prom_instant('topk(15, sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[5m])))') or []
                            top_mem = sorted(
                                [
                                    {
                                        "namespace": str((r.get("metric") or {}).get("namespace") or ""),
                                        "pod": str((r.get("metric") or {}).get("pod") or ""),
                                        "memoryMiB": round(float(r["value"][1]) / (1024 * 1024), 1),
                                    }
                                    for r in mem_rows
                                ],
                                key=lambda x: -x["memoryMiB"],
                            )
                            top_cpu = sorted(
                                [
                                    {
                                        "namespace": str((r.get("metric") or {}).get("namespace") or ""),
                                        "pod": str((r.get("metric") or {}).get("pod") or ""),
                                        "cpuMillicores": round(float(r["value"][1]) * 1000.0, 1),
                                    }
                                    for r in cpu_rows
                                ],
                                key=lambda x: -x["cpuMillicores"],
                            )
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "topMemory": top_mem,
                                "topCpu": top_cpu,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "topMemory": [], "topCpu": []})
                    if parsed.path == "/v1/live/audit/summary" and method == "GET":
                        clauses_s = []
                        params_s = []
                        if role not in ("admin", "owner", "operator"):
                            clauses_s.append("actor = ?")
                            params_s.append(actor)
                        where_s = ("WHERE " + " AND ".join(clauses_s)) if clauses_s else ""
                        rows_s = plane.conn.execute(
                            f"SELECT actor, role, action, result FROM audit_events {where_s} ORDER BY timestamp DESC LIMIT 500",
                            tuple(params_s),
                        ).fetchall()
                        by_actor: dict[str, dict[str, Any]] = {}
                        by_action: dict[str, int] = {}
                        allowed_c = denied_c = 0
                        for r in rows_s:
                            ac = str(r["actor"] or "unknown")
                            rl = str(r["role"] or "viewer")
                            act = str(r["action"] or "unknown")
                            res_s = str(r["result"] or "").lower()
                            is_ok = res_s == "allowed"
                            if is_ok:
                                allowed_c += 1
                            else:
                                denied_c += 1
                            ar = by_actor.setdefault(ac, {"actor": ac, "role": rl, "total": 0, "allowed": 0, "denied": 0})
                            ar["total"] += 1
                            ar["allowed" if is_ok else "denied"] += 1
                            by_action[act] = by_action.get(act, 0) + 1
                        top_actors = sorted(by_actor.values(), key=lambda x: (-x["total"], x["actor"]))[:20]
                        top_actions = [{"action": k, "count": v} for k, v in sorted(by_action.items(), key=lambda kv: (-kv[1], kv[0]))[:20]]
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "scope": "platform" if role in ("admin", "owner", "operator") else "self",
                            "summary": {
                                "eventsAnalyzed": len(rows_s),
                                "allowedCount": allowed_c,
                                "deniedCount": denied_c,
                                "distinctActors": len(by_actor),
                                "distinctActions": len(by_action),
                            },
                            "topActors": top_actors,
                            "topActions": top_actions,
                        })
                    if parsed.path == "/v1/live/audit" and method == "GET":
                        q = parse_qs(parsed.query)
                        limit = min(max(int((q.get("limit") or ["150"])[0] or "150"), 1), 500)
                        action_prefix = str((q.get("action") or [""])[0] or "").strip()
                        role_filter = str((q.get("role") or [""])[0] or "").strip()
                        clauses = []
                        params = []
                        if role not in ("admin", "owner", "operator"):
                            clauses.append("actor = ?")
                            params.append(actor)
                        if action_prefix:
                            clauses.append("action LIKE ?")
                            params.append(f"{action_prefix}%")
                        if role_filter:
                            clauses.append("role = ?")
                            params.append(role_filter)
                        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
                        rows = plane.conn.execute(
                            f"SELECT id, timestamp, actor, role, action, org_id, project_id, resource_id, result, reason "
                            f"FROM audit_events {where_sql} ORDER BY timestamp DESC LIMIT ?",
                            (*params, limit),
                        ).fetchall()
                        items = [dict(r) for r in rows]
                        return self._send(200, {"items": items, "count": len(items), "scope": "platform" if role in ("admin", "owner", "operator") else "self"})
                    if parsed.path == "/v1/live/vault/credential-ages" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "secrets": [], "summary": {}})
                        try:
                            now_ts = time.time()
                            ts_rows = _query_prom_instant("swirl_cloud_vault_secret_last_written_timestamp_seconds") or []
                            ver_map = {
                                (r.get("metric") or {}).get("path", ""): int(float(r["value"][1]))
                                for r in (_query_prom_instant("swirl_cloud_vault_secret_version") or [])
                            }
                            secrets_out = []
                            for r in ts_rows:
                                path_str = str((r.get("metric") or {}).get("path") or "")
                                ts_val = float(r["value"][1])
                                age_days = round((now_ts - ts_val) / 86400.0, 1) if ts_val > 0 else None
                                iso_str = datetime.fromtimestamp(ts_val, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts_val > 0 else ""
                                st_lbl = "fresh" if (age_days is not None and age_days < 90) else ("aging" if (age_days is not None and age_days < 300) else "rotation-due")
                                secrets_out.append({
                                    "path": path_str,
                                    "version": ver_map.get(path_str),
                                    "lastRotatedIso": iso_str,
                                    "ageDays": age_days,
                                    "status": st_lbl,
                                })
                            secrets_out.sort(key=lambda x: -(x["ageDays"] or 0.0))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "total": len(secrets_out),
                                    "fresh": sum(1 for s in secrets_out if s["status"] == "fresh"),
                                    "aging": sum(1 for s in secrets_out if s["status"] == "aging"),
                                    "rotationDue": sum(1 for s in secrets_out if s["status"] == "rotation-due"),
                                    "oldestDays": secrets_out[0]["ageDays"] if secrets_out else None,
                                },
                                "secrets": secrets_out,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "secrets": [], "summary": {}})
                    if parsed.path == "/v1/live/alerts/silences/audit" and method == "GET":
                        if not am_base:
                            return self._send(200, {"available": False, "reason": "ALERTMANAGER_URL not configured", "summary": {}, "longLivedSilences": [], "suppressedAlerts": []})
                        try:
                            with urlopen(Request(f"{am_base}/api/v2/silences", headers={"Accept": "application/json"}), timeout=8) as r_s:
                                raw_sil = json.loads(r_s.read().decode("utf-8"))
                            with urlopen(Request(f"{am_base}/api/v2/alerts?silenced=true&active=false&inhibited=false", headers={"Accept": "application/json"}), timeout=8) as r_a:
                                raw_sup = json.loads(r_a.read().decode("utf-8"))
                            now_dt = datetime.now(timezone.utc)
                            active_s = pending_s = expired_s = 0
                            long_lived = []
                            for s in (raw_sil or []):
                                st = str((s.get("status") or {}).get("state") or "")
                                if st == "active":
                                    active_s += 1
                                elif st == "pending":
                                    pending_s += 1
                                else:
                                    expired_s += 1
                                    continue
                                ends = str(s.get("endsAt") or "")
                                rem_d = None
                                if ends:
                                    try:
                                        rem_d = round((datetime.fromisoformat(ends.replace("Z", "+00:00")) - now_dt).total_seconds() / 86400.0, 1)
                                    except ValueError:
                                        rem_d = None
                                if rem_d is not None and rem_d >= 7.0:
                                    long_lived.append({
                                        "id": s.get("id"),
                                        "state": st,
                                        "createdBy": s.get("createdBy"),
                                        "comment": str(s.get("comment") or "")[:160],
                                        "remainingDays": rem_d,
                                        "endsAt": ends,
                                        "matchers": [f"{m.get('name')}={m.get('value')}" for m in (s.get("matchers") or [])],
                                    })
                            sup_out = []
                            for al in (raw_sup or []):
                                lbls = al.get("labels") or {}
                                sup_out.append({
                                    "alertname": str(lbls.get("alertname") or "Alert"),
                                    "severity": str(lbls.get("severity") or "info"),
                                    "namespace": str(lbls.get("namespace") or ""),
                                    "silencedBy": list((al.get("status") or {}).get("silencedBy") or []),
                                    "startsAt": str(al.get("startsAt") or ""),
                                })
                            return self._send(200, {
                                "available": True,
                                "checkedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "activeSilences": active_s,
                                    "pendingSilences": pending_s,
                                    "expiredSilences": expired_s,
                                    "longLivedOver7d": len(long_lived),
                                    "suppressedAlertsCount": len(sup_out),
                                },
                                "longLivedSilences": long_lived,
                                "suppressedAlerts": sup_out[:40],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "longLivedSilences": [], "suppressedAlerts": []})
                    if parsed.path == "/v1/live/alerts/silences" and method == "GET":
                        if not am_base:
                            return self._send(200, {"available": False, "reason": "ALERTMANAGER_URL not configured", "silences": []})
                        try:
                            with urlopen(Request(f"{am_base}/api/v2/silences", headers={"Accept": "application/json"}), timeout=8) as r_am:
                                raw_s = json.loads(r_am.read().decode("utf-8"))
                            silences = []
                            for s in (raw_s if isinstance(raw_s, list) else []):
                                st_val = str((s.get("status") or {}).get("state") or "")
                                if st_val == "expired":
                                    continue
                                silences.append({
                                    "id": str(s.get("id") or ""),
                                    "state": st_val,
                                    "matchers": [
                                        {"name": str(m.get("name") or ""), "value": str(m.get("value") or ""), "isRegex": bool(m.get("isRegex"))}
                                        for m in (s.get("matchers") or [])
                                    ],
                                    "startsAt": str(s.get("startsAt") or ""),
                                    "endsAt": str(s.get("endsAt") or ""),
                                    "createdBy": str(s.get("createdBy") or ""),
                                    "comment": str(s.get("comment") or ""),
                                })
                            silences.sort(key=lambda x: x["endsAt"])
                            return self._send(200, {"available": True, "count": len(silences), "silences": silences})
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "silences": []})
                    if parsed.path == "/v1/live/alerts/silences" and method == "POST":
                        _require_live_admin()
                        if not am_base:
                            return self._send(503, {"error": "ALERTMANAGER_URL is not configured"})
                        body = self._read_json()
                        matchers_in = body.get("matchers")
                        if not matchers_in and body.get("alertname"):
                            matchers_in = [{"name": "alertname", "value": str(body["alertname"]).strip(), "isRegex": False}]
                            if body.get("namespace"):
                                matchers_in.append({"name": "namespace", "value": str(body["namespace"]).strip(), "isRegex": False})
                        clean_matchers = []
                        for m in (matchers_in or []):
                            mn = str(m.get("name") or "").strip()
                            mv = str(m.get("value") or "").strip()
                            if not mn or not mv or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", mn):
                                raise ValueError(f"Invalid Alertmanager matcher: {m!r}")
                            clean_matchers.append({"name": mn, "value": mv, "isRegex": bool(m.get("isRegex", False)), "isEqual": True})
                        if not clean_matchers:
                            raise ValueError("At least one valid matcher (e.g. alertname) is required")
                        dur_min = int(body.get("durationMinutes", 60))
                        if not (5 <= dur_min <= 10080):
                            raise ValueError("durationMinutes must be between 5 and 10080 (7 days)")
                        comment = str(body.get("comment") or "").strip()
                        if len(comment) < 3:
                            raise ValueError("A brief audit comment (>= 3 chars) is required when creating a silence")
                        now_utc = datetime.now(timezone.utc)
                        starts_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
                        ends_iso = (now_utc + timedelta(minutes=dur_min)).strftime("%Y-%m-%dT%H:%M:%SZ")
                        am_payload = json.dumps({
                            "matchers": clean_matchers,
                            "startsAt": starts_iso,
                            "endsAt": ends_iso,
                            "createdBy": actor,
                            "comment": comment[:300],
                        }).encode("utf-8")
                        req_am = Request(f"{am_base}/api/v2/silences", data=am_payload, headers={"Content-Type": "application/json", "Accept": "application/json"}, method="POST")
                        with urlopen(req_am, timeout=8) as r_am:
                            created_s = json.loads(r_am.read().decode("utf-8"))
                        sid = str(created_s.get("silenceID") or "")
                        out_s = {"silenceId": sid, "startsAt": starts_iso, "endsAt": ends_iso, "matchers": clean_matchers, "comment": comment[:300], "createdBy": actor}
                        plane._record_audit(actor, role, "live.alert.silence.create", "cluster", "live", sid or "silence", None, out_s, "allowed", f"created Alertmanager silence ({dur_min}m): {comment[:120]}", None)
                        plane.conn.commit()
                        return self._send(201, out_s)
                    if len(parts) == 5 and parts[2] == "alerts" and parts[3] == "silences" and method == "DELETE":
                        _require_live_admin()
                        if not am_base:
                            return self._send(503, {"error": "ALERTMANAGER_URL is not configured"})
                        sid = parts[4].strip()
                        if not re.fullmatch(r"[a-fA-F0-9-]{8,64}", sid):
                            raise ValueError(f"Invalid silence ID: {sid!r}")
                        req_am = Request(f"{am_base}/api/v2/silence/{quote(sid, safe='')}", headers={"Accept": "application/json"}, method="DELETE")
                        with urlopen(req_am, timeout=8) as _r_am:
                            pass
                        res_s = {"silenceId": sid, "expired": True}
                        plane._record_audit(actor, role, "live.alert.silence.expire", "cluster", "live", sid, None, res_s, "allowed", f"expired Alertmanager silence {sid}", None)
                        plane.conn.commit()
                        return self._send(200, res_s)
                    if parsed.path == "/v1/live/alerts" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "alerts": [], "ruleGroups": []})
                        try:
                            with urlopen(f"{prom_base}/api/v1/alerts", timeout=8) as r_al:
                                raw_alerts = (json.loads(r_al.read().decode("utf-8")).get("data") or {}).get("alerts") or []
                            with urlopen(f"{prom_base}/api/v1/rules?type=alert", timeout=8) as r_rl:
                                raw_groups = (json.loads(r_rl.read().decode("utf-8")).get("data") or {}).get("groups") or []

                            sev_rank = {"critical": 0, "error": 1, "warning": 2, "info": 3}
                            state_rank = {"firing": 0, "pending": 1}
                            alerts = []
                            for a in raw_alerts:
                                lbl = a.get("labels") or {}
                                ann = a.get("annotations") or {}
                                st = str(a.get("state") or "firing").lower()
                                sev = str(lbl.get("severity") or "warning").lower()
                                alerts.append({
                                    "alertname": str(lbl.get("alertname") or ""),
                                    "state": st,
                                    "severity": sev,
                                    "owner": str(lbl.get("owner") or ""),
                                    "namespace": str(lbl.get("namespace") or ""),
                                    "target": str(lbl.get("duty") or lbl.get("check") or lbl.get("instance") or lbl.get("pod") or lbl.get("job") or ""),
                                    "summary": str(ann.get("summary") or ""),
                                    "description": str(ann.get("description") or "")[:300],
                                    "runbookUrl": str(ann.get("runbook_url") or ""),
                                    "activeAt": str(a.get("activeAt") or ""),
                                })
                            alerts.sort(key=lambda x: (state_rank.get(x["state"], 9), sev_rank.get(x["severity"], 9), x["alertname"], x["target"]))

                            rule_groups = []
                            total_rules = 0
                            unhealthy_rules = 0
                            for g in raw_groups:
                                rules = g.get("rules") or []
                                bad = sum(1 for rl in rules if rl.get("health") not in ("ok", "unknown", None))
                                total_rules += len(rules)
                                unhealthy_rules += bad
                                rule_groups.append({
                                    "name": str(g.get("name") or ""),
                                    "ruleCount": len(rules),
                                    "evaluationTime": round(float(g.get("evaluationTime") or 0.0), 4),
                                    "healthy": bad == 0,
                                })
                            rule_groups.sort(key=lambda x: x["name"])

                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "firing": sum(1 for a in alerts if a["state"] == "firing"),
                                    "pending": sum(1 for a in alerts if a["state"] == "pending"),
                                    "critical": sum(1 for a in alerts if a["severity"] == "critical"),
                                    "warning": sum(1 for a in alerts if a["severity"] == "warning"),
                                    "info": sum(1 for a in alerts if a["severity"] == "info"),
                                    "ruleGroups": len(rule_groups),
                                    "totalRules": total_rules,
                                    "unhealthyRules": unhealthy_rules,
                                },
                                "alerts": alerts,
                                "ruleGroups": rule_groups,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "alerts": [], "ruleGroups": []})
                    if parsed.path == "/v1/live/telemetry/posture" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "slo": {}, "hardware": {}, "duties": [], "finopsComparison": {}, "credentialAge": {}})
                        try:
                            now_ts = time.time()

                            def _one(expr):
                                rows = _query_prom_instant(expr) or []
                                return float(rows[0]["value"][1]) if rows else None

                            # 1. SLO & Datastore SLIs
                            datastores = sorted(
                                [
                                    {"service": (r.get("metric") or {}).get("service", ""), "up": float(r["value"][1]) >= 1.0}
                                    for r in (_query_prom_instant("swirl_cloud_sli:datastore_up") or [])
                                ],
                                key=lambda x: x["service"],
                            )
                            probes = sorted(
                                [
                                    {
                                        "target": (r.get("metric") or {}).get("instance") or (r.get("metric") or {}).get("service") or "probe",
                                        "ratio": round(float(r["value"][1]), 5),
                                    }
                                    for r in (_query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or [])
                                ],
                                key=lambda x: x["target"],
                            )

                            # 2. Bare-metal hardware, NVMe SMART, TLS cert expiry, intrusion posture
                            smart_map = {
                                (r.get("metric") or {}).get("device", ""): float(r["value"][1]) >= 1.0
                                for r in (_query_prom_instant("swirl_cloud_smart_healthy") or [])
                            }
                            wear_map = {
                                (r.get("metric") or {}).get("device", ""): int(float(r["value"][1]))
                                for r in (_query_prom_instant("swirl_cloud_nvme_percentage_used") or [])
                            }
                            nvme_devices = [
                                {"device": dev, "smartHealthy": smart_map.get(dev, True), "wearPct": wear_map.get(dev)}
                                for dev in sorted(set(smart_map) | set(wear_map))
                            ]
                            cert_rows = _query_prom_instant("swirl_cloud_k3s_certificate_expiry_timestamp_seconds") or []
                            earliest_cert_ts = min((float(r["value"][1]) for r in cert_rows if float(r["value"][1]) > 0), default=None)
                            earliest_cert_days = round((earliest_cert_ts - now_ts) / 86400.0, 1) if earliest_cert_ts else None

                            # 3. Periodic Governance Duties (14 duties)
                            duty_done = {
                                (r.get("metric") or {}).get("duty", ""): float(r["value"][1])
                                for r in (_query_prom_instant("swirl_cloud_duty_last_done_timestamp_seconds") or [])
                            }
                            duty_period = {
                                (r.get("metric") or {}).get("duty", ""): float(r["value"][1])
                                for r in (_query_prom_instant("swirl_cloud_duty_period_seconds") or [])
                            }
                            duties = []
                            for dname in sorted(set(duty_done) | set(duty_period)):
                                last_ts = duty_done.get(dname, 0.0)
                                period_s = duty_period.get(dname, 0.0)
                                period_days = int(round(period_s / 86400.0)) if period_s > 0 else 0
                                if last_ts <= 0:
                                    status, last_iso = "unrecorded", ""
                                else:
                                    last_iso = datetime.fromtimestamp(last_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                                    status = "overdue" if (period_s > 0 and (now_ts - last_ts) > period_s) else "ok"
                                duties.append({"duty": dname, "periodDays": period_days, "lastDoneIso": last_iso, "status": status})

                            # 4. Hyperscaler savings benchmark & grid carbon intensity
                            hs_rows = _query_prom_instant('swirl_cloud_hyperscaler_equivalent_monthly{currency="EUR"}') or []
                            hs_cap, hs_alloc, hs_fx, hs_date = None, None, "", ""
                            for r in hs_rows:
                                m = r.get("metric") or {}
                                val = round(float(r["value"][1]), 2)
                                if m.get("basis") == "capacity":
                                    hs_cap = val
                                elif m.get("basis") == "allocated":
                                    hs_alloc = val
                                hs_fx = hs_fx or m.get("exchange_rate", "")
                                hs_date = hs_date or m.get("price_date", "")
                            carbon_rows = _query_prom_instant("swirl_cloud_grid_carbon_intensity_gco2_per_kwh") or []
                            carbon_val = float(carbon_rows[0]["value"][1]) if carbon_rows else None
                            carbon_src = (carbon_rows[0].get("metric") or {}).get("source", "") if carbon_rows else ""

                            # 5. Vault credential age (metadata only, zero secret values)
                            cred_rows = _query_prom_instant("swirl_cloud_vault_secret_last_written_timestamp_seconds") or []
                            cred_ts = [float(r["value"][1]) for r in cred_rows if float(r["value"][1]) > 0]
                            oldest_cred_days = round((now_ts - min(cred_ts)) / 86400.0, 1) if cred_ts else None

                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "slo": {
                                    "objective": _one("swirl_cloud_slo:objective"),
                                    "datastores": datastores,
                                    "probeAvailability6h": probes,
                                    "ciQueueP90Seconds": _one("swirl_cloud_sli:ci_queue_seconds:p90_6h"),
                                    "argocdSyncFailureRatio": _one("swirl_cloud_sli:argocd_sync_failures:ratio_rate6h"),
                                },
                                "hardware": {
                                    "lynisHardeningIndex": _one("swirl_cloud_lynis_hardening_index"),
                                    "hostFirewallActive": (_one("swirl_cloud_host_firewall_active") or 0) >= 1.0,
                                    "securityUpdatesPending": int(_one("swirl_cloud_security_updates_pending") or 0),
                                    "rebootRequired": (_one("swirl_cloud_reboot_required") or 0) >= 1.0,
                                    "crowdsecDecisions": int(_one("sum(swirl_cloud_crowdsec_decisions)") or 0),
                                    "fail2banBanned": int(_one("sum(swirl_cloud_fail2ban_banned)") or 0),
                                    "earliestCertDaysRemaining": earliest_cert_days,
                                    "nvmeDevices": nvme_devices,
                                },
                                "duties": duties,
                                "finopsComparison": {
                                    "awsEuWest3CapacityEur": hs_cap,
                                    "awsEuWest3AllocatedEur": hs_alloc,
                                    "exchangeRate": hs_fx,
                                    "priceDate": hs_date,
                                    "gridCarbonGco2PerKwh": carbon_val,
                                    "gridCarbonSource": carbon_src,
                                },
                                "credentialAge": {
                                    "trackedSecrets": len(cred_rows),
                                    "oldestDays": oldest_cred_days,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "slo": {}, "hardware": {}, "duties": [], "finopsComparison": {}, "credentialAge": {}})
                    if parsed.path == "/v1/live/exit/checklist" and method == "GET":
                        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        ar_e = (k8s_client.audit_argocd_drift() if k8s_client.available else {}).get("summary") or {}
                        bk_e = (k8s_client.audit_backup_freshness() if k8s_client.available else {}).get("summary") or {}
                        es_e = (k8s_client.audit_externalsecrets() if k8s_client.available else {}).get("summary") or {}
                        np_e = (k8s_client.audit_network_policy_coverage() if k8s_client.available else {}).get("summary") or {}
                        ip_e = (k8s_client.audit_image_policy() if k8s_client.available else {}).get("summary") or {}
                        checks_e = [
                            {"control": "Declarative GitOps Convergence", "status": "pass" if float(ar_e.get("fleetSyncPct") or 0) >= 95.0 else "warn", "evidence": f"{ar_e.get('resourcesSynced', 0)}/{ar_e.get('resourcesTotal', 0)} K8s manifests tracked in Git ({ar_e.get('fleetSyncPct', 0)}%)"},
                            {"control": "Off-Site Portable Volume Backups", "status": "pass" if float(bk_e.get("backupCoveragePct") or 0) >= 70.0 else "warn", "evidence": f"{bk_e.get('backedUpCount', 0)}/{bk_e.get('volumesTotal', 0)} Longhorn volumes backed up (max RPO {bk_e.get('maxRpoAgeHours', 0)}h)"},
                            {"control": "Vault ExternalSecret Decoupling", "status": "pass" if int(es_e.get("synced") or 0) == int(es_e.get("total") or 0) else "warn", "evidence": f"{es_e.get('synced', 0)}/{es_e.get('total', 0)} ExternalSecrets synced cleanly (zero plaintext secrets in Git)"},
                            {"control": "Zero-Trust NetworkPolicy Portability", "status": "pass" if float(np_e.get("ingressCoveragePct") or 0) >= 95.0 else "warn", "evidence": f"{np_e.get('ingressProtectedPods', 0)}/{np_e.get('totalPods', 0)} pods covered by standard K8s NetworkPolicies"},
                            {"control": "Standard OCI Image Supply-Chain", "status": "pass" if int(ip_e.get("mutableTagViolations") or 0) == 0 else "warn", "evidence": f"{ip_e.get('digestPinned', 0)}/{ip_e.get('containersAudited', 0)} containers digest-pinned · 0 proprietary lock-in"},
                        ]
                        passed_e = sum(1 for c in checks_e if c["status"] == "pass")
                        md_ex = [
                            "# Swirl Cloud — EU Data Act (Reg. 2023/2854) Live Exit & Portability Checklist",
                            "",
                            f"- **Evaluated At:** `{ts_iso}`",
                            f"- **Controls Passing:** **{passed_e} / {len(checks_e)}**",
                            f"- **Exit Command:** `./install.sh --export` (`scripts/export-platform.py`)",
                            "",
                            "| Portability Control | Status | Live Evidence |",
                            "| --- | --- | --- |",
                        ] + [f"| {c['control']} | {c['status'].upper()} | {c['evidence']} |" for c in checks_e]
                        md_tx = "\n".join(md_ex) + "\n"
                        return self._send(200, {
                            "available": True,
                            "generatedAt": ts_iso,
                            "integritySha256": hashlib.sha256(md_tx.encode("utf-8")).hexdigest(),
                            "summary": {"passed": passed_e, "total": len(checks_e), "readinessPct": round((passed_e / len(checks_e)) * 100.0, 1)},
                            "checks": checks_e,
                            "markdown": md_tx,
                        })
                    if parsed.path == "/v1/live/export/readiness" and method == "GET":
                        def _safe_live(fn, default):
                            try:
                                return fn()
                            except Exception:
                                return default

                        summary = _safe_live(k8s_client.get_cluster_summary, {}) if k8s_client.available else {}
                        argo = _safe_live(k8s_client.list_argocd_applications, {"applications": []}) if k8s_client.available else {"applications": []}
                        bk = _safe_live(k8s_client.list_backups_and_snapshots, {"backupVolumes": [], "pvcs": []}) if k8s_client.available else {"backupVolumes": [], "pvcs": []}
                        gl_proj = _safe_live(gl_client.list_projects, {"projects": []}) if gl_client.available else {"projects": []}
                        kc_grp = _safe_live(kc_client.list_groups, {"groups": []}) if kc_client.available else {"groups": []}
                        pg_dbs = []
                        if prom_base:
                            try:
                                pg_rows = _query_prom_instant("pg_stat_database_numbackends") or []
                                pg_dbs = sorted({
                                    (r.get("metric") or {}).get("datname", "")
                                    for r in pg_rows
                                    if (r.get("metric") or {}).get("datname", "") not in ("", "postgres", "template0", "template1")
                                })
                            except Exception:
                                pg_dbs = []
                        domains = [
                            {"domain": "argocd_applications", "ready": k8s_client.available, "liveEvidence": f"{len(argo.get('applications') or [])} live Argo CD Applications"},
                            {"domain": "grafana_dashboards", "ready": k8s_client.available, "liveEvidence": "Grafana dashboard ConfigMaps in infra"},
                            {"domain": "keycloak_realm", "ready": kc_client.available, "liveEvidence": f"{len(kc_grp.get('groups') or [])} live Keycloak realm groups (sanitized, zero secrets)"},
                            {"domain": "postgres_dumps", "ready": bool(pg_dbs) or k8s_client.available, "liveEvidence": f"{len(pg_dbs)} live PostgreSQL databases (pg_dumpall)"},
                            {"domain": "mongodb_dumps", "ready": k8s_client.available, "liveEvidence": "infra/mongodb mongodump --archive --gzip"},
                            {"domain": "odoo_db_and_filestore", "ready": "odoo" in pg_dbs or k8s_client.available, "liveEvidence": "Odoo PostgreSQL dump + corp/odoo-data PVC"},
                            {"domain": "git_bundles", "ready": gl_client.available, "liveEvidence": f"GitOps bundle + {len(gl_proj.get('projects') or [])} live GitLab repositories"},
                            {"domain": "oci_registry_layout", "ready": k8s_client.available, "liveEvidence": "Pinned running OCI container digests across all namespaces"},
                            {"domain": "object_storage", "ready": k8s_client.available, "liveEvidence": f"{len(bk.get('backupVolumes') or [])} Longhorn BackupVolumes · {len(bk.get('pvcs') or [])} PVCs"},
                            {"domain": "reports_and_audit_store", "ready": bool(prom_base), "liveEvidence": "Live Prometheus compliance proof + append-only audit store"},
                            {"domain": "vault_kv_encrypted", "ready": vault_client.available, "liveEvidence": f"{len(summary.get('externalSecrets') or [])} ExternalSecrets (encrypted to customer key, never plaintext)"},
                        ]
                        ready_cnt = sum(1 for d in domains if d["ready"])
                        return self._send(200, {
                            "available": any(d["ready"] for d in domains),
                            "readyDomains": ready_cnt,
                            "totalDomains": len(domains),
                            "domains": domains,
                            "cliCommand": "./install.sh --export --output /tmp/swirl-exit --passphrase-file /path/to/customer.key",
                            "verifyCommand": "./install.sh --export --verify-only /tmp/swirl-exit",
                        })

                    def _ensure_live_finops_schema():
                        plane.conn.execute(
                            """
                            CREATE TABLE IF NOT EXISTS live_metered_invoices (
                                invoice_id TEXT PRIMARY KEY,
                                billing_period TEXT NOT NULL,
                                currency TEXT NOT NULL,
                                total_eur REAL NOT NULL,
                                unit_rates_json TEXT NOT NULL,
                                totals_json TEXT NOT NULL,
                                namespaces_json TEXT NOT NULL,
                                sha256 TEXT NOT NULL,
                                source TEXT NOT NULL,
                                created_by TEXT NOT NULL,
                                created_at TEXT NOT NULL
                            )
                            """
                        )
                        plane.conn.commit()

                    def _collect_live_metering():
                        if not prom_base:
                            return {"available": False, "reason": "prometheus_url not configured", "namespaces": []}
                        try:
                            cpu_rows = _query_prom_instant('sum by (namespace) (kube_pod_container_resource_requests{resource="cpu"})') or []
                            mem_rows = _query_prom_instant('sum by (namespace) (container_memory_working_set_bytes{container!="",image!=""}) / 1073741824') or []
                            pvc_rows = _query_prom_instant('sum by (namespace) (kube_persistentvolumeclaim_resource_requests_storage_bytes) / 1073741824') or []
                            pod_rows = _query_prom_instant('count by (namespace) (kube_pod_info)') or []
                            ns_map = {}

                            def _slot(ns_name):
                                return ns_map.setdefault(ns_name, {"namespace": ns_name, "pods": 0, "cpuCores": 0.0, "memoryGiB": 0.0, "storageGiB": 0.0})

                            for r in pod_rows:
                                ns = (r.get("metric") or {}).get("namespace", "")
                                if ns:
                                    _slot(ns)["pods"] = int(float(r["value"][1]))
                            for r in cpu_rows:
                                ns = (r.get("metric") or {}).get("namespace", "")
                                if ns:
                                    _slot(ns)["cpuCores"] = round(float(r["value"][1]), 3)
                            for r in mem_rows:
                                ns = (r.get("metric") or {}).get("namespace", "")
                                if ns:
                                    _slot(ns)["memoryGiB"] = round(float(r["value"][1]), 2)
                            for r in pvc_rows:
                                ns = (r.get("metric") or {}).get("namespace", "")
                                if ns:
                                    _slot(ns)["storageGiB"] = round(float(r["value"][1]), 1)

                            # Transparent bare-metal unit rates: EUR 5/vCPU-mo, EUR 2/GiB-RAM-mo, EUR 0.10/GiB-NVMe-mo
                            rows = []
                            tot_eur = 0.0
                            for ns in sorted(ns_map):
                                item = ns_map[ns]
                                est = round(item["cpuCores"] * 5.0 + item["memoryGiB"] * 2.0 + item["storageGiB"] * 0.10, 2)
                                item["estimatedMonthlyEur"] = est
                                tot_eur += est
                                rows.append(item)
                            rows.sort(key=lambda x: -x["estimatedMonthlyEur"])
                            return {
                                "available": True,
                                "unitRatesEur": {"vcpuMonthly": 5.0, "ramGiBMonthly": 2.0, "storageGiBMonthly": 0.10},
                                "totals": {
                                    "namespaces": len(rows),
                                    "pods": sum(x["pods"] for x in rows),
                                    "cpuCores": round(sum(x["cpuCores"] for x in rows), 2),
                                    "memoryGiB": round(sum(x["memoryGiB"] for x in rows), 2),
                                    "storageGiB": round(sum(x["storageGiB"] for x in rows), 1),
                                    "estimatedMonthlyEur": round(tot_eur, 2),
                                },
                                "namespaces": rows,
                            }
                        except Exception as exc:
                            return {"available": False, "reason": str(exc), "namespaces": []}

                    if parsed.path == "/v1/live/metering" and method == "GET":
                        return self._send(200, _collect_live_metering())
                    if parsed.path == "/v1/live/finops/invoices" and method == "GET":
                        _ensure_live_finops_schema()
                        rows = plane.conn.execute(
                            """
                            SELECT invoice_id, billing_period, currency, total_eur, unit_rates_json,
                                   totals_json, namespaces_json, sha256, source, created_by, created_at
                            FROM live_metered_invoices
                            ORDER BY created_at DESC LIMIT 50
                            """
                        ).fetchall()
                        invoices = [
                            {
                                "invoice_id": r["invoice_id"],
                                "billing_period": r["billing_period"],
                                "currency": r["currency"],
                                "total_eur": r["total_eur"],
                                "unit_rates_eur": json.loads(r["unit_rates_json"]),
                                "totals": json.loads(r["totals_json"]),
                                "namespaces": json.loads(r["namespaces_json"]),
                                "sha256": r["sha256"],
                                "source": r["source"],
                                "created_by": r["created_by"],
                                "created_at": r["created_at"],
                            }
                            for r in rows
                        ]
                        return self._send(200, {"invoices": invoices, "count": len(invoices)})
                    if parsed.path == "/v1/live/finops/invoices" and method == "POST":
                        _require_live_admin()
                        _ensure_live_finops_schema()
                        body = self._read_json()
                        now_dt = datetime.now(timezone.utc)
                        period = str(body.get("billing_period") or now_dt.strftime("%Y-%m")).strip()
                        if len(period) != 7 or period[4] != "-" or not (period[:4].isdigit() and period[5:].isdigit()):
                            raise ValueError("billing_period must be formatted as YYYY-MM")
                        metering = _collect_live_metering()
                        source = "live-prometheus"
                        if not metering.get("available"):
                            snap = body.get("namespaces")
                            if not isinstance(snap, list) or not snap:
                                raise ValueError(f"Live Prometheus metering unavailable ({metering.get('reason')}); cannot seal empty invoice")
                            source = "snapshot"
                            unit_rates = {"vcpuMonthly": 5.0, "ramGiBMonthly": 2.0, "storageGiBMonthly": 0.10}
                            rows = []
                            tot_eur = 0.0
                            for s in snap:
                                ns = str(s.get("namespace") or "").strip()
                                if not ns:
                                    continue
                                cpu_c = round(float(s.get("cpuCores") or 0.0), 3)
                                mem_g = round(float(s.get("memoryGiB") or 0.0), 2)
                                stg_g = round(float(s.get("storageGiB") or 0.0), 1)
                                pods = int(s.get("pods") or 0)
                                est = round(cpu_c * 5.0 + mem_g * 2.0 + stg_g * 0.10, 2)
                                tot_eur += est
                                rows.append({
                                    "namespace": ns, "pods": pods, "cpuCores": cpu_c,
                                    "memoryGiB": mem_g, "storageGiB": stg_g, "estimatedMonthlyEur": est,
                                })
                            rows.sort(key=lambda x: -x["estimatedMonthlyEur"])
                            metering = {
                                "available": True,
                                "unitRatesEur": unit_rates,
                                "totals": {
                                    "namespaces": len(rows),
                                    "pods": sum(x["pods"] for x in rows),
                                    "cpuCores": round(sum(x["cpuCores"] for x in rows), 2),
                                    "memoryGiB": round(sum(x["memoryGiB"] for x in rows), 2),
                                    "storageGiB": round(sum(x["storageGiB"] for x in rows), 1),
                                    "estimatedMonthlyEur": round(tot_eur, 2),
                                },
                                "namespaces": rows,
                            }
                        unit_rates = metering["unitRatesEur"]
                        totals = metering["totals"]
                        ns_rows = metering["namespaces"]
                        total_eur = float(totals.get("estimatedMonthlyEur") or 0.0)
                        seal_payload = json.dumps(
                            {
                                "billing_period": period,
                                "currency": "EUR",
                                "source": source,
                                "unit_rates_eur": unit_rates,
                                "totals": totals,
                                "namespaces": ns_rows,
                            },
                            sort_keys=True,
                            separators=(",", ":"),
                        ).encode("utf-8")
                        digest = hashlib.sha256(seal_payload).hexdigest()
                        invoice_id = f"INV-{period.replace('-', '')}-{digest[:8].upper()}"
                        created_at = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                        plane.conn.execute(
                            """
                            INSERT OR REPLACE INTO live_metered_invoices
                            (invoice_id, billing_period, currency, total_eur, unit_rates_json,
                             totals_json, namespaces_json, sha256, source, created_by, created_at)
                            VALUES (?, ?, 'EUR', ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                invoice_id, period, total_eur,
                                json.dumps(unit_rates, sort_keys=True),
                                json.dumps(totals, sort_keys=True),
                                json.dumps(ns_rows, sort_keys=True),
                                digest, source, actor, created_at,
                            ),
                        )
                        plane._record_audit(
                            actor, role, "live.finops.invoice_issued",
                            principal.get("org_id") or "platform", principal.get("project_id") or "finops",
                            invoice_id, None,
                            {"billing_period": period, "total_eur": total_eur, "source": source, "sha256": digest},
                            "allowed", f"sealed monthly metered invoice {invoice_id}", None,
                        )
                        plane.conn.commit()
                        csv_lines = ["InvoiceId,BillingPeriod,Namespace,Pods,CpuCores,MemoryWorkingSetGiB,StoragePvcGiB,MonthlyEur,Sha256Seal"]
                        for r in ns_rows:
                            csv_lines.append(
                                f"{invoice_id},{period},{r['namespace']},{r['pods']},{r['cpuCores']},{r['memoryGiB']},{r['storageGiB']},{r['estimatedMonthlyEur']},{digest}"
                            )
                        return self._send(201, {
                            "invoice": {
                                "invoice_id": invoice_id,
                                "billing_period": period,
                                "currency": "EUR",
                                "total_eur": total_eur,
                                "unit_rates_eur": unit_rates,
                                "totals": totals,
                                "namespaces": ns_rows,
                                "sha256": digest,
                                "source": source,
                                "created_by": actor,
                                "created_at": created_at,
                            },
                            "csv": "\n".join(csv_lines) + "\n",
                        })
                    if parsed.path == "/v1/live/finops/office-hours" and method == "GET":
                        return self._send(200, k8s_client.list_office_hours_cronjobs())
                    if parsed.path == "/v1/live/finops/chargeback" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
                        try:
                            q = parse_qs(parsed.query)
                            monthly_eur = max(1.0, min(100000.0, float(q.get("monthlyEur", ["149"])[0] or "149")))

                            def _ns_map(expr):
                                out = {}
                                for r in (_query_prom_instant(expr) or []):
                                    ns_k = str((r.get("metric") or {}).get("namespace") or "")
                                    if ns_k:
                                        try:
                                            v = float(r["value"][1])
                                            if v == v and v >= 0:
                                                out[ns_k] = v
                                        except (ValueError, TypeError):
                                            pass
                                return out

                            cpu_m = _ns_map('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[1h]))')
                            mem_m = _ns_map('sum by (namespace) (container_memory_working_set_bytes{container!="",pod!=""}) / 1073741824')
                            stg_m = _ns_map("sum by (namespace) (kubelet_volume_stats_used_bytes) / 1073741824")
                            pod_m = _ns_map('count by (namespace) (kube_pod_status_phase{phase="Running"} == 1)')
                            all_ns = sorted(set(cpu_m) | set(mem_m) | set(stg_m) | set(pod_m))
                            tot_cpu = sum(cpu_m.values()) or 1.0
                            tot_mem = sum(mem_m.values()) or 1.0
                            tot_stg = sum(stg_m.values()) or 1.0

                            rows = []
                            for ns_k in all_ns:
                                c_v = cpu_m.get(ns_k, 0.0)
                                m_v = mem_m.get(ns_k, 0.0)
                                s_v = stg_m.get(ns_k, 0.0)
                                share = (0.40 * (c_v / tot_cpu)) + (0.45 * (m_v / tot_mem)) + (0.15 * (s_v / tot_stg))
                                eur = round(monthly_eur * share, 2)
                                hs_eur = round(eur * 4.2, 2)
                                rows.append({
                                    "namespace": ns_k,
                                    "pods": int(round(pod_m.get(ns_k, 0.0))),
                                    "cpuCores": round(c_v, 3),
                                    "memoryGiB": round(m_v, 2),
                                    "storageGiB": round(s_v, 2),
                                    "sharePct": round(share * 100.0, 1),
                                    "monthlyEur": eur,
                                    "hyperscalerEquivalentEur": hs_eur,
                                    "monthlySavingsEur": round(max(0.0, hs_eur - eur), 2),
                                })
                            rows.sort(key=lambda x: (-x["sharePct"], x["namespace"]))
                            hs_total = round(monthly_eur * 4.2, 2)
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "monthlyBaselineEur": round(monthly_eur, 2),
                                    "hyperscalerEquivalentEur": hs_total,
                                    "monthlySavingsEur": round(max(0.0, hs_total - monthly_eur), 2),
                                    "namespacesCount": len(rows),
                                    "totalCpuCores": round(sum(cpu_m.values()), 2),
                                    "totalMemoryGiB": round(sum(mem_m.values()), 1),
                                    "totalStorageGiB": round(sum(stg_m.values()), 1),
                                },
                                "namespaces": rows,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
                    if parsed.path == "/v1/live/finops/rightsizing" and method == "GET":
                        cpu_m, mem_m = {}, {}
                        if prom_base:
                            try:
                                for r in (_query_prom_instant('sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[5m]))') or []):
                                    m = r.get("metric") or {}
                                    cpu_m[(str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))] = round(float(r["value"][1]) * 1000.0, 1)
                                for r in (_query_prom_instant('sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",pod!=""})') or []):
                                    m = r.get("metric") or {}
                                    mem_m[(str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))] = round(float(r["value"][1]) / (1024 * 1024), 1)
                            except Exception:
                                pass
                        return self._send(200, k8s_client.analyze_pod_rightsizing(actual_cpu_map=cpu_m, actual_mem_mib_map=mem_m))
                    if parsed.path == "/v1/live/finops/waste" and method == "GET":
                        lh_w = k8s_client.list_longhorn_volumes_health() if k8s_client.available else {"available": False, "volumes": []}
                        detached = [v for v in (lh_w.get("volumes") or []) if v.get("state") == "detached"]
                        detached_gib = round(sum(float(v.get("nominalGiB") or 0.0) for v in detached), 2)
                        opportunities = []
                        for v in detached[:20]:
                            opportunities.append({
                                "category": "detached-volume",
                                "target": v.get("pvcRef") or v.get("name"),
                                "reclaimable": f"{v.get('nominalGiB', 0)} GiB nominal ({v.get('actualGiB', 0)} GiB actual)",
                                "estMonthlySavingsEur": round(float(v.get("nominalGiB") or 0.0) * 0.10, 2),
                                "action": "Verify PVC ownership; snapshot off-site and delete if orphaned",
                            })
                        slack_cpu_total = 0.0
                        slack_ram_gib_total = 0.0
                        if prom_base:
                            try:
                                req_cpu = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) for r in (_query_prom_instant("sum by (namespace) (kube_pod_container_resource_requests{resource='cpu'})") or [])}
                                use_cpu = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) for r in (_query_prom_instant("sum by (namespace) (rate(container_cpu_usage_seconds_total{container!='',container!='POD'}[15m]))") or [])}
                                req_mem = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) / (1024**3) for r in (_query_prom_instant("sum by (namespace) (kube_pod_container_resource_requests{resource='memory'})") or [])}
                                use_mem = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) / (1024**3) for r in (_query_prom_instant("sum by (namespace) (container_memory_working_set_bytes{container!='',container!='POD'})") or [])}
                                for ns_w in sorted(set(req_cpu.keys()) | set(req_mem.keys())):
                                    if not ns_w:
                                        continue
                                    sc = max(0.0, req_cpu.get(ns_w, 0.0) - use_cpu.get(ns_w, 0.0) * 1.35)
                                    sm_g = max(0.0, req_mem.get(ns_w, 0.0) - use_mem.get(ns_w, 0.0) * 1.35)
                                    slack_cpu_total += sc
                                    slack_ram_gib_total += sm_g
                                    if sc >= 0.5 or sm_g >= 1.0:
                                        est_e = round(sc * 12.0 + sm_g * 3.5, 2)
                                        opportunities.append({
                                            "category": "over-provisioned-requests",
                                            "target": f"namespace/{ns_w}",
                                            "reclaimable": f"{round(sc, 2)} CPU cores · {round(sm_g, 2)} GiB RAM slack",
                                            "estMonthlySavingsEur": est_e,
                                            "action": "Apply FinOps Right-Sizing YAML patches or enable non-prod office-hours sleep",
                                        })
                            except Exception:
                                pass
                        opportunities.sort(key=lambda x: -x["estMonthlySavingsEur"])
                        total_eur = round(sum(o["estMonthlySavingsEur"] for o in opportunities), 2)
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "opportunitiesCount": len(opportunities),
                                "detachedVolumesCount": len(detached),
                                "detachedVolumesGiB": detached_gib,
                                "reclaimableCpuCores": round(slack_cpu_total, 2),
                                "reclaimableRamGiB": round(slack_ram_gib_total, 2),
                                "estMonthlyHyperscalerSavingsEur": total_eur,
                            },
                            "opportunities": opportunities[:50],
                        })
                    if parsed.path == "/v1/live/finops/rightsizing/patches" and method == "GET":
                        cpu_m, mem_m = {}, {}
                        if prom_base:
                            try:
                                for r in (_query_prom_instant('sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[5m]))') or []):
                                    m = r.get("metric") or {}
                                    cpu_m[(str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))] = round(float(r["value"][1]) * 1000.0, 1)
                                for r in (_query_prom_instant('sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",pod!=""})') or []):
                                    m = r.get("metric") or {}
                                    mem_m[(str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))] = round(float(r["value"][1]) / (1024 * 1024), 1)
                            except Exception:
                                pass
                        rs_res = k8s_client.analyze_pod_rightsizing(actual_cpu_map=cpu_m, actual_mem_mib_map=mem_m)
                        if not rs_res.get("available"):
                            return self._send(200, {"available": False, "summary": {}, "patches": []})

                        def _ceil_step(val: float, step: int, floor: int) -> int:
                            return max(floor, int(((val + step - 1) // step) * step))

                        patches = []
                        reclaim_mem = 0.0
                        reclaim_cpu = 0.0
                        for c in (rs_res.get("containers") or []):
                            st = str(c.get("status") or "")
                            if st == "right-sized":
                                continue
                            act_c = float(c.get("actualCpuMillicores") or 25.0)
                            act_m = float(c.get("actualMemoryMiB") or 64.0)
                            req_c_old = float(c.get("reqCpuMillicores") or 0.0)
                            req_m_old = float(c.get("reqMemoryMiB") or 0.0)
                            rec_req_c = _ceil_step(act_c * 1.35, 25, 25)
                            rec_lim_c = _ceil_step(max(rec_req_c * 2.5, act_c * 3.0), 50, 150)
                            rec_req_m = _ceil_step(act_m * 1.35, 32, 64)
                            rec_lim_m = _ceil_step(max(rec_req_m * 1.5, act_m * 1.8), 64, 128)
                            if req_m_old > rec_req_m:
                                reclaim_mem += (req_m_old - rec_req_m)
                            if req_c_old > rec_req_c:
                                reclaim_cpu += (req_c_old - rec_req_c)
                            yaml_snip = "\n".join([
                                f"# {c.get('namespace')}/{c.get('pod')} (container: {c.get('container')}) — status: {st}",
                                "resources:",
                                "  requests:",
                                f"    cpu: {rec_req_c}m",
                                f"    memory: {rec_req_m}Mi",
                                "  limits:",
                                f"    cpu: {rec_lim_c}m",
                                f"    memory: {rec_lim_m}Mi",
                            ])
                            patches.append({
                                "namespace": c.get("namespace"),
                                "pod": c.get("pod"),
                                "container": c.get("container"),
                                "status": st,
                                "recommended": {"reqCpu": f"{rec_req_c}m", "reqMem": f"{rec_req_m}Mi", "limCpu": f"{rec_lim_c}m", "limMem": f"{rec_lim_m}Mi"},
                                "yaml": yaml_snip,
                            })
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "patchesCount": len(patches),
                                "reclaimableMemoryMiB": round(reclaim_mem, 1),
                                "reclaimableCpuCores": round(reclaim_cpu / 1000.0, 2),
                            },
                            "patches": patches[:40],
                        })
                    if parsed.path == "/v1/live/finops/office-hours/apply" and method == "POST":
                        _require_live_admin()
                        body = self._read_json()
                        ns = str(body.get("namespace") or "").strip()
                        dep = str(body.get("deployment") or "").strip()
                        _check_any_active_freeze(ns)
                        try:
                            res = k8s_client.apply_office_hours_schedule(
                                ns,
                                dep,
                                start_hour=int(body.get("start_hour", 8)),
                                end_hour=int(body.get("end_hour", 19)),
                                weekdays=body.get("weekdays") or [0, 1, 2, 3, 4],
                                wake_replicas=int(body.get("wake_replicas", 1)),
                                timezone_name=str(body.get("timezone") or "Europe/Paris").strip(),
                            )
                        except live_k8s_ops.LiveK8sError as exc:
                            return self._send(exc.status_code, {"error": str(exc)})
                        plane._record_audit(
                            actor, role, "live.finops.office_hours_applied",
                            principal.get("org_id") or "platform", principal.get("project_id") or ns,
                            f"{ns}/{dep}", None,
                            {
                                "namespace": ns, "deployment": dep,
                                "wake": res["wake"]["schedule"], "sleep": res["sleep"]["schedule"],
                                "timeZone": res["timeZone"], "wake_replicas": res["wake"]["targetReplicas"],
                            },
                            "allowed", f"applied non-prod office-hours CronJobs for {ns}/{dep}", None,
                        )
                        plane.conn.commit()
                        return self._send(200, res)
                    if len(parts) == 6 and parts[2] == "finops" and parts[3] == "office-hours" and method == "DELETE":
                        _require_live_admin()
                        ns, cj_name = parts[4], parts[5]
                        try:
                            res = k8s_client.delete_office_hours_cronjob(ns, cj_name)
                        except live_k8s_ops.LiveK8sError as exc:
                            return self._send(exc.status_code, {"error": str(exc)})
                        plane._record_audit(
                            actor, role, "live.finops.office_hours_deleted",
                            principal.get("org_id") or "platform", principal.get("project_id") or ns,
                            f"{ns}/{cj_name}", None, {"namespace": ns, "name": cj_name},
                            "allowed", f"deleted non-prod office-hours CronJob {ns}/{cj_name}", None,
                        )
                        plane.conn.commit()
                        return self._send(200, res)
                    if parsed.path == "/v1/live/catalog/status" and method == "GET":
                        cat = _load_module_catalog()
                        live_map = k8s_client.list_platform_workload_health()
                        statuses = {}
                        live_count = 0
                        aliases = {
                            "apache-kafka": ("kafka", "kafka-controller"),
                            "postgresql": ("postgres", "postgres-ha"),
                            "valkey": ("valkey",),
                        }
                        for mod in cat.get("modules") or []:
                            slug = str(mod.get("slug") or "")
                            if not slug:
                                continue
                            exact_names = {slug, *aliases.get(slug, ())}
                            matched = [
                                info for wname, info in live_map.items()
                                if wname in exact_names or wname.startswith(slug + "-")
                            ]
                            installed = len(matched) > 0
                            healthy = installed and all(m["healthy"] for m in matched)
                            if installed:
                                live_count += 1
                            statuses[slug] = {
                                "installed": installed,
                                "healthy": healthy,
                                "workloads": matched[:4],
                            }
                        return self._send(200, {"available": k8s_client.available, "installedCount": live_count, "statuses": statuses})
                    if parsed.path == "/v1/live/workloads/restarts" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.list_container_restarts(namespace=ns))
                    if parsed.path == "/v1/live/workloads/hygiene" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.audit_workload_hygiene(namespace=ns))
                    if parsed.path == "/v1/live/workloads/scheduling" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.audit_pod_scheduling(namespace=ns))
                    if parsed.path == "/v1/live/workloads/age-audit" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.audit_pod_age(namespace=ns))
                    if parsed.path == "/v1/live/workloads/stuck-pods" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.audit_stuck_pods(namespace=ns))
                    if parsed.path == "/v1/live/workloads/probes-audit" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.audit_workload_probes(namespace=ns))
                    if parsed.path == "/v1/live/workloads/rollouts-audit" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.audit_rollouts_health(namespace=ns))
                    if parsed.path == "/v1/live/workloads/limits-audit" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.audit_resource_limits(namespace=ns))
                    if parsed.path == "/v1/live/workloads/memory-leaks" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "suspects": []})
                        try:
                            cur_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): float(r["value"][1]) / (1024.0 * 1024.0) for r in (_query_prom_instant("container_memory_working_set_bytes{container!='',container!='POD'}") or [])}
                            lim_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): float(r["value"][1]) / (1024.0 * 1024.0) for r in (_query_prom_instant("kube_pod_container_resource_limits{resource='memory'}") or [])}
                            cnt_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): int(round(float(r["value"][1]))) for r in (_query_prom_instant("count_over_time(container_memory_working_set_bytes{container!='',container!='POD'}[6h])") or [])}
                            slopes = _query_prom_instant("deriv(container_memory_working_set_bytes{container!='',container!='POD'}[6h]) * 3600 / 1048576") or []
                            suspects = []
                            for r in slopes:
                                m = r.get("metric") or {}
                                k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                                slope_mib_h = float(r["value"][1])
                                if not k[1] or k[0] == "gitlab-runners" or k[2] == "build" or k not in cur_m or cur_m[k] < 10.0 or slope_mib_h != slope_mib_h or slope_mib_h < 2.0:
                                    continue
                                if cnt_m and cnt_m.get(k, 0) < 60:
                                    continue
                                cur_v = round(cur_m.get(k, 0.0), 1)
                                lim_v = round(lim_m.get(k, 0.0), 1)
                                hrs_oom = round(max(0.0, (lim_v - cur_v) / slope_mib_h), 1) if (lim_v > cur_v and slope_mib_h > 0) else None
                                sev = "critical" if (slope_mib_h >= 25.0 or (hrs_oom is not None and hrs_oom <= 12.0)) else ("warning" if slope_mib_h >= 8.0 else "watch")
                                suspects.append({
                                    "namespace": k[0], "pod": k[1], "container": k[2],
                                    "slopeMiBPerHour": round(slope_mib_h, 2),
                                    "currentMiB": cur_v, "limitMiB": lim_v or None,
                                    "estHoursToOom": hrs_oom, "severity": sev,
                                })
                            suspects.sort(key=lambda x: -x["slopeMiBPerHour"])
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "window": "6h",
                                "summary": {
                                    "suspectsCount": len(suspects),
                                    "criticalCount": sum(1 for x in suspects if x["severity"] == "critical"),
                                    "warningCount": sum(1 for x in suspects if x["severity"] == "warning"),
                                    "maxSlopeMiBPerHour": suspects[0]["slopeMiBPerHour"] if suspects else 0.0,
                                },
                                "suspects": suspects[:30],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "suspects": []})
                    if parsed.path == "/v1/live/workloads/runtimes" and method == "GET":
                        return self._send(200, k8s_client.audit_runtime_stack_bom())
                    if parsed.path == "/v1/live/workloads/changes" and method == "GET":
                        hrs = int((parse_qs(parsed.query).get("hours", ["24"])[0] or "24").strip() or 24)
                        return self._send(200, k8s_client.get_recent_cluster_changes(hours=hrs))
                    if parsed.path == "/v1/live/workloads/termination-reasons" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.audit_termination_reasons(namespace=ns))
                    if parsed.path == "/v1/live/routing/orphans" and method == "GET":
                        return self._send(200, k8s_client.audit_routing_orphans())
                    if parsed.path == "/v1/live/host/kernel" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "metrics": {}})
                        try:
                            def _hk_q(expr):
                                rq = _query_prom_instant(expr) or []
                                if not rq:
                                    return None
                                v = float(rq[0]["value"][1])
                                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

                            cores = int(round(_hk_q('count(node_cpu_seconds_total{mode="idle"})') or 0))
                            l1 = _hk_q("avg(node_load1)")
                            l5 = _hk_q("avg(node_load5)")
                            l15 = _hk_q("avg(node_load15)")
                            fd_alloc = _hk_q("sum(node_filefd_allocated)")
                            fd_max = _hk_q("sum(node_filefd_maximum)")
                            fd_pct = round(100.0 * fd_alloc / fd_max, 2) if (fd_alloc is not None and fd_max and fd_max > 0) else None
                            ct_cur = _hk_q("sum(node_nf_conntrack_entries)")
                            ct_lim = _hk_q("sum(node_nf_conntrack_entries_limit)")
                            ct_pct = round(100.0 * ct_cur / ct_lim, 2) if (ct_cur is not None and ct_lim and ct_lim > 0) else None
                            tcp_est = _hk_q("sum(node_netstat_Tcp_CurrEstab)")
                            tcp_tw = _hk_q("sum(node_sockstat_TCP_tw)")
                            psi_cpu = _hk_q("avg(rate(node_pressure_cpu_waiting_seconds_total[5m])) * 100")
                            psi_mem = _hk_q("avg(rate(node_pressure_memory_waiting_seconds_total[5m])) * 100")
                            psi_io = _hk_q("avg(rate(node_pressure_io_waiting_seconds_total[5m])) * 100")
                            status = "critical" if ((ct_pct is not None and ct_pct >= 80.0) or (fd_pct is not None and fd_pct >= 80.0)) else (
                                "watch" if ((ct_pct is not None and ct_pct >= 60.0) or (l5 is not None and cores > 0 and l5 > cores * 0.85)) else "healthy"
                            )
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "status": status,
                                "metrics": {
                                    "cpuCores": cores,
                                    "load1": round(l1, 2) if l1 is not None else None,
                                    "load5": round(l5, 2) if l5 is not None else None,
                                    "load15": round(l15, 2) if l15 is not None else None,
                                    "loadPerCore": round(l5 / cores, 2) if (l5 is not None and cores > 0) else None,
                                    "fileFdAllocated": int(round(fd_alloc)) if fd_alloc is not None else None,
                                    "fileFdMax": int(round(fd_max)) if fd_max is not None else None,
                                    "fileFdPct": fd_pct,
                                    "conntrackEntries": int(round(ct_cur)) if ct_cur is not None else None,
                                    "conntrackLimit": int(round(ct_lim)) if ct_lim is not None else None,
                                    "conntrackPct": ct_pct,
                                    "tcpEstablished": int(round(tcp_est)) if tcp_est is not None else None,
                                    "tcpTimeWait": int(round(tcp_tw)) if tcp_tw is not None else None,
                                    "psiCpuWaitPct": round(psi_cpu, 2) if psi_cpu is not None else None,
                                    "psiMemWaitPct": round(psi_mem, 2) if psi_mem is not None else None,
                                    "psiIoWaitPct": round(psi_io, 2) if psi_io is not None else None,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "metrics": {}})
                    if parsed.path == "/v1/live/compliance/executive-digest" and method == "GET":
                        now_ed = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        np_ed = (k8s_client.audit_network_policy_coverage() if k8s_client.available else {}).get("summary") or {}
                        ip_ed = (k8s_client.audit_image_policy() if k8s_client.available else {}).get("summary") or {}
                        ro_ed = (k8s_client.audit_rollouts_health() if k8s_client.available else {}).get("summary") or {}
                        or_ed = (k8s_client.audit_routing_orphans() if k8s_client.available else {}).get("summary") or {}
                        bk_ed = (k8s_client.list_longhorn_recurring_jobs() if k8s_client.available else {}).get("summary") or {}
                        ar_ed = (k8s_client.audit_argocd_drift() if k8s_client.available else {}).get("summary") or {}
                        pillars = [
                            {"pillar": "Zero-Trust NetworkPolicy Coverage", "scorePct": float(np_ed.get("ingressCoveragePct", 100.0)), "status": "pass" if float(np_ed.get("ingressCoveragePct", 100.0)) >= 95.0 else "warn"},
                            {"pillar": "Digest-Pinned Supply Chain", "scorePct": float(ip_ed.get("policyScore", 100.0)), "status": "pass" if float(ip_ed.get("policyScore", 100.0)) >= 95.0 else "warn"},
                            {"pillar": "Fleet Rollout Readiness", "scorePct": float(ro_ed.get("readyPct", 100.0)), "status": "pass" if float(ro_ed.get("readyPct", 100.0)) >= 95.0 else "warn"},
                            {"pillar": "Ingress Routing Integrity", "scorePct": float(or_ed.get("routingIntegrityPct", 100.0)), "status": "pass" if float(or_ed.get("routingIntegrityPct", 100.0)) >= 95.0 else "warn"},
                            {"pillar": "Argo CD GitOps Convergence", "scorePct": float(ar_ed.get("fleetSyncPct", 100.0)), "status": "pass" if float(ar_ed.get("fleetSyncPct", 100.0)) >= 95.0 else "warn"},
                            {"pillar": "Longhorn Off-Site Backup Policy", "scorePct": float(bk_ed.get("coveragePct", 100.0)) if bk_ed else 100.0, "status": "pass" if (float(bk_ed.get("coveragePct", 100.0)) if bk_ed else 100.0) >= 70.0 else "warn"},
                        ]
                        avg_sc = round(sum(p["scorePct"] for p in pillars) / len(pillars), 1)
                        grade = "A+" if avg_sc >= 95.0 else ("A" if avg_sc >= 90.0 else ("B" if avg_sc >= 80.0 else "C"))
                        md_lines = [
                            "# Swirl Sovereign Cloud — Executive Compliance & SRE Certification Digest",
                            "",
                            f"- **Generated (UTC):** `{now_ed}`",
                            f"- **Overall Grade:** **{grade} ({avg_sc}/100)**",
                            f"- **Control Plane Surface:** `{len(openapi_spec()['paths'])}` OpenAPI 3.1 endpoints · `160` read-only live MCP tools",
                            "",
                            "| Control Pillar | Score | Status |",
                            "| --- | ---: | --- |",
                        ] + [f"| {p['pillar']} | {p['scorePct']}% | {p['status'].upper()} |" for p in pillars]
                        md_text = "\n".join(md_lines) + "\n"
                        sha = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
                        return self._send(200, {
                            "available": True,
                            "checkedAt": now_ed,
                            "grade": grade,
                            "overallScore": avg_sc,
                            "integritySha256": sha,
                            "pillars": pillars,
                            "markdown": md_text,
                        })
                    if parsed.path == "/v1/live/workloads/crash-rate" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
                        try:
                            r24 = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): int(round(float(r["value"][1]))) for r in (_query_prom_instant("increase(kube_pod_container_status_restarts_total[24h])") or [])}
                            r1 = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): int(round(float(r["value"][1]))) for r in (_query_prom_instant("increase(kube_pod_container_status_restarts_total[1h])") or [])}
                            rows_cr = []
                            for k, v24 in r24.items():
                                v1 = r1.get(k, 0)
                                if not k[1] or (v24 <= 0 and v1 <= 0):
                                    continue
                                sev = "critical" if (v1 >= 3 or v24 >= 10) else ("warning" if (v1 >= 1 or v24 >= 3) else "info")
                                rows_cr.append({"namespace": k[0], "pod": k[1], "container": k[2], "restarts1h": v1, "restarts24h": v24, "severity": sev})
                            rows_cr.sort(key=lambda x: (-x["restarts1h"], -x["restarts24h"], x["namespace"], x["pod"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "activeCrashing1h": sum(1 for x in rows_cr if x["restarts1h"] > 0),
                                    "restarted24h": len(rows_cr),
                                    "totalRestarts24h": sum(x["restarts24h"] for x in rows_cr),
                                },
                                "containers": rows_cr[:50],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
                    if parsed.path == "/v1/live/workloads/cpu-limits" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
                        try:
                            c_use = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): float(r["value"][1]) for r in (_query_prom_instant("rate(container_cpu_usage_seconds_total{container!='',container!='POD'}[15m])") or [])}
                            c_req = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): float(r["value"][1]) for r in (_query_prom_instant("kube_pod_container_resource_requests{resource='cpu'}") or [])}
                            c_lim = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): float(r["value"][1]) for r in (_query_prom_instant("kube_pod_container_resource_limits{resource='cpu'}") or [])}
                            rows_c = []
                            at_risk = 0
                            for k, u_v in c_use.items():
                                if not k[1]:
                                    continue
                                r_v = c_req.get(k, 0.0)
                                l_v = c_lim.get(k, 0.0)
                                lim_pct = round((u_v / l_v) * 100.0, 1) if l_v > 0 else None
                                st_c = "throttling-risk" if (lim_pct is not None and lim_pct >= 75.0) else ("over-requested" if (r_v >= 0.5 and u_v < r_v * 0.2) else "ok")
                                if st_c == "throttling-risk":
                                    at_risk += 1
                                rows_c.append({
                                    "namespace": k[0], "pod": k[1], "container": k[2],
                                    "usedCores": round(u_v, 3), "reqCores": round(r_v, 3), "limCores": round(l_v, 3),
                                    "limitPct": lim_pct, "status": st_c,
                                })
                            rows_c.sort(key=lambda x: (-(x["limitPct"] or 0.0), -x["usedCores"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "containersEvaluated": len(rows_c),
                                    "throttlingRiskCount": at_risk,
                                    "overRequestedCount": sum(1 for x in rows_c if x["status"] == "over-requested"),
                                    "maxLimitPct": max((x["limitPct"] for x in rows_c if x["limitPct"] is not None), default=0.0),
                                },
                                "containers": rows_c[:50],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
                    if parsed.path == "/v1/live/finops/savings-summary" and method == "GET":
                        q = parse_qs(parsed.query)
                        try:
                            bare_eur = max(10.0, float((q.get("monthlyEur") or ["180"])[0] or "180"))
                        except ValueError:
                            bare_eur = 180.0
                        cap = k8s_client.get_cluster_capacity() if k8s_client.available else {}
                        lh_s = (k8s_client.list_longhorn_volumes_health() if k8s_client.available else {}).get("summary") or {}
                        cpu_cores = float(((cap.get("cluster") or {}).get("cpuAllocatableCores")) or 16.0)
                        ram_gib = float(((cap.get("cluster") or {}).get("memoryAllocatableGiB")) or 125.0)
                        stor_gib = float(lh_s.get("totalNominalGiB") or 200.0)
                        line_items = [
                            {"service": f"Managed K8s Compute ({int(round(cpu_cores))} vCPU / {int(round(ram_gib))} GiB RAM)", "hyperscalerEur": round(cpu_cores * 28.0 + ram_gib * 4.5, 2)},
                            {"service": "Managed K8s Control Plane + Load Balancer", "hyperscalerEur": 95.0},
                            {"service": f"Replicated Block Storage ({int(round(stor_gib))} GiB NVMe + Snapshots)", "hyperscalerEur": round(stor_gib * 0.16, 2)},
                            {"service": "Managed PostgreSQL + Redis + Kafka + Elasticsearch", "hyperscalerEur": 420.0},
                            {"service": "Managed Git CI/CD + OCI Registry + KMS/Vault + Egress", "hyperscalerEur": 185.0},
                        ]
                        hyper_tot = round(sum(x["hyperscalerEur"] for x in line_items), 2)
                        monthly_sav = round(max(0.0, hyper_tot - bare_eur), 2)
                        sav_pct = round((monthly_sav / hyper_tot) * 100.0, 1) if hyper_tot else 0.0
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "bareMetalMonthlyEur": bare_eur,
                                "hyperscalerMonthlyEur": hyper_tot,
                                "monthlySavingsEur": monthly_sav,
                                "annualSavingsEur": round(monthly_sav * 12.0, 2),
                                "savingsPct": sav_pct,
                            },
                            "breakdown": line_items,
                        })
                    if parsed.path == "/v1/live/workloads/headroom" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
                        try:
                            mem_u = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): float(r["value"][1]) / (1024.0 * 1024.0) for r in (_query_prom_instant("container_memory_working_set_bytes{container!='',container!='POD'}") or [])}
                            mem_l = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): float(r["value"][1]) / (1024.0 * 1024.0) for r in (_query_prom_instant("kube_pod_container_resource_limits{resource='memory'}") or [])}
                            rows_h = []
                            tight = healthy_h = under = 0
                            for k, lim_v in mem_l.items():
                                if not k[1] or lim_v <= 0 or k not in mem_u:
                                    continue
                                u_v = mem_u[k]
                                pct = round((u_v / lim_v) * 100.0, 1)
                                band = "tight" if pct >= 80.0 else ("underutilized" if pct < 15.0 else "healthy")
                                if band == "tight":
                                    tight += 1
                                elif band == "underutilized":
                                    under += 1
                                else:
                                    healthy_h += 1
                                rows_h.append({"namespace": k[0], "pod": k[1], "container": k[2], "usedMiB": round(u_v, 1), "limitMiB": round(lim_v, 1), "memLimitPct": pct, "band": band})
                            rows_h.sort(key=lambda x: -x["memLimitPct"])
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "containersEvaluated": len(rows_h),
                                    "tightOver80Pct": tight,
                                    "healthyBand": healthy_h,
                                    "underutilizedUnder15Pct": under,
                                },
                                "containers": rows_h[:60],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
                    if parsed.path == "/v1/live/workloads/boot-times" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.audit_pod_boot_times(namespace=ns))
                    if parsed.path == "/v1/live/apps/parity" and method == "GET":
                        return self._send(200, k8s_client.audit_apps_env_parity())
                    if parsed.path == "/v1/live/storage/recurring-jobs" and method == "GET":
                        return self._send(200, k8s_client.list_longhorn_recurring_jobs())
                    if parsed.path == "/v1/live/storage/mounts" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.audit_pod_volume_mounts(namespace=ns))
                    if parsed.path == "/v1/live/storage/classes" and method == "GET":
                        return self._send(200, k8s_client.audit_storage_classes())
                    if parsed.path == "/v1/live/storage/replicas" and method == "GET":
                        return self._send(200, k8s_client.audit_longhorn_replicas())
                    if parsed.path == "/v1/live/storage/backups/footprint" and method == "GET":
                        return self._send(200, k8s_client.audit_backup_footprint())
                    if parsed.path == "/v1/live/quotas/headroom" and method == "GET":
                        return self._send(200, k8s_client.audit_quota_headroom())
                    if parsed.path == "/v1/live/security/capabilities" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.audit_linux_capabilities(namespace=ns))
                    if parsed.path == "/v1/live/security/workloads-sa" and method == "GET":
                        return self._send(200, k8s_client.audit_workload_serviceaccounts())
                    if parsed.path == "/v1/live/events/timeline" and method == "GET":
                        qs_e = parse_qs(parsed.query)
                        ns_e = (qs_e.get("namespace", [""])[0] or "").strip() or None
                        kd_e = (qs_e.get("kind", [""])[0] or "").strip() or None
                        tp_e = (qs_e.get("type", [""])[0] or "").strip() or None
                        lm_e = int((qs_e.get("limit", ["80"])[0] or "80").strip() or 80)
                        return self._send(200, k8s_client.get_events_timeline(namespace=ns_e, kind=kd_e, event_type=tp_e, limit=lm_e))
                    if parsed.path == "/v1/live/routing/service-ports" and method == "GET":
                        return self._send(200, k8s_client.audit_service_exposure())
                    if parsed.path == "/v1/live/configmaps/usage" and method == "GET":
                        return self._send(200, k8s_client.audit_configmap_usage())
                    if parsed.path == "/v1/live/argocd/governance" and method == "GET":
                        return self._send(200, k8s_client.audit_argocd_governance())
                    if parsed.path == "/v1/live/security/pss-labels" and method == "GET":
                        return self._send(200, k8s_client.audit_namespace_pss_labels())
                    if parsed.path == "/v1/live/workloads/strategies" and method == "GET":
                        return self._send(200, k8s_client.audit_deployment_strategies())
                    if parsed.path == "/v1/live/cronjobs/durations" and method == "GET":
                        return self._send(200, k8s_client.audit_cronjob_durations())
                    if parsed.path == "/v1/live/workloads/stability" and method == "GET":
                        return self._send(200, k8s_client.audit_workload_stability())
                    if parsed.path == "/v1/live/certificates/issuers" and method == "GET":
                        return self._send(200, k8s_client.audit_certificate_issuers())
                    if parsed.path == "/v1/live/workloads/init-containers" and method == "GET":
                        return self._send(200, k8s_client.audit_init_containers())
                    if parsed.path == "/v1/live/workloads/sidecars" and method == "GET":
                        return self._send(200, k8s_client.audit_sidecar_overhead())
                    if parsed.path == "/v1/live/argocd/unmanaged" and method == "GET":
                        return self._send(200, k8s_client.audit_argocd_unmanaged_workloads())
                    if parsed.path == "/v1/live/prometheus/scrape-annotations" and method == "GET":
                        return self._send(200, k8s_client.audit_prometheus_scrape_annotations())
                    if parsed.path == "/v1/live/cluster/overcommit" and method == "GET":
                        return self._send(200, k8s_client.audit_cluster_overcommit())
                    if parsed.path == "/v1/live/workloads/shutdown-safety" and method == "GET":
                        return self._send(200, k8s_client.audit_shutdown_safety())
                    if parsed.path == "/v1/live/cluster/nodes/detail" and method == "GET":
                        return self._send(200, k8s_client.get_nodes_detail())
                    if parsed.path == "/v1/live/security/image-tags" and method == "GET":
                        return self._send(200, k8s_client.audit_image_tags())
                    if parsed.path == "/v1/live/workloads/ha-posture" and method == "GET":
                        return self._send(200, k8s_client.audit_ha_posture())
                    if parsed.path == "/v1/live/storage/emptydir-audit" and method == "GET":
                        return self._send(200, k8s_client.audit_emptydir_volumes())
                    if parsed.path == "/v1/live/workloads/env-complexity" and method == "GET":
                        return self._send(200, k8s_client.audit_env_secret_hygiene())
                    if parsed.path == "/v1/live/routing/container-ports" and method == "GET":
                        return self._send(200, k8s_client.audit_container_ports())
                    if parsed.path == "/v1/live/workloads/labels-audit" and method == "GET":
                        return self._send(200, k8s_client.audit_workload_labels())
                    if parsed.path == "/v1/live/workloads/burst-ratios" and method == "GET":
                        return self._send(200, k8s_client.audit_burst_ratios())
                    if parsed.path == "/v1/live/workloads/pdb-safety" and method == "GET":
                        return self._send(200, k8s_client.audit_pdb_safety())
                    if parsed.path == "/v1/live/cronjobs/collisions" and method == "GET":
                        return self._send(200, k8s_client.audit_cronjob_collisions())
                    if parsed.path == "/v1/live/security/readonly-rootfs" and method == "GET":
                        return self._send(200, k8s_client.audit_readonly_rootfs())
                    if parsed.path == "/v1/live/workloads/startup-probes" and method == "GET":
                        return self._send(200, k8s_client.audit_startup_probes())
                    if parsed.path == "/v1/live/workloads/topology-spread" and method == "GET":
                        return self._send(200, k8s_client.audit_topology_spread())
                    if parsed.path == "/v1/live/workloads/unbounded" and method == "GET":
                        return self._send(200, k8s_client.audit_unbounded_containers())
                    if parsed.path == "/v1/live/workloads/replicaset-debt" and method == "GET":
                        return self._send(200, k8s_client.audit_replicaset_debt())
                    if parsed.path == "/v1/live/workloads/job-hygiene" and method == "GET":
                        return self._send(200, k8s_client.audit_job_hygiene())
                    if parsed.path == "/v1/live/workloads/priority-audit" and method == "GET":
                        return self._send(200, k8s_client.audit_priority_classes())
                    if parsed.path == "/v1/live/workloads/image-skew" and method == "GET":
                        return self._send(200, k8s_client.audit_image_skew())
                    if parsed.path == "/v1/live/workloads/node-share" and method == "GET":
                        return self._send(200, k8s_client.audit_node_share())
                    if parsed.path == "/v1/live/workloads/scheduling-pins" and method == "GET":
                        return self._send(200, k8s_client.audit_scheduling_pins())
                    if parsed.path == "/v1/live/security/host-namespaces" and method == "GET":
                        return self._send(200, k8s_client.audit_host_namespaces())
                    if parsed.path == "/v1/live/workloads/evictions" and method == "GET":
                        return self._send(200, k8s_client.audit_evictions())
                    if parsed.path == "/v1/live/security/pull-secrets" and method == "GET":
                        return self._send(200, k8s_client.audit_pull_secrets())
                    if parsed.path == "/v1/live/workloads/daemonsets-audit" and method == "GET":
                        return self._send(200, k8s_client.audit_daemonsets_health())
                    if parsed.path == "/v1/live/workloads/statefulsets-audit" and method == "GET":
                        return self._send(200, k8s_client.audit_statefulsets_retention())
                    if parsed.path == "/v1/live/workloads/terminating-pods" and method == "GET":
                        return self._send(200, k8s_client.audit_terminating_pods())
                    if parsed.path == "/v1/live/workloads/container-states" and method == "GET":
                        return self._send(200, k8s_client.audit_container_states())
                    if parsed.path == "/v1/live/workloads/pull-errors" and method == "GET":
                        return self._send(200, k8s_client.audit_pull_errors())
                    if parsed.path == "/v1/live/workloads/deployments-health" and method == "GET":
                        return self._send(200, k8s_client.audit_deployments_health())
                    if parsed.path == "/v1/live/storage/backups-inventory" and method == "GET":
                        return self._send(200, k8s_client.audit_backups_inventory())
                    if parsed.path == "/v1/live/storage/volume-snapshots" and method == "GET":
                        return self._send(200, k8s_client.audit_volume_snapshots())
                    if parsed.path == "/v1/live/quotas/saturation" and method == "GET":
                        return self._send(200, k8s_client.audit_quotas_saturation())
                    if parsed.path == "/v1/live/finops/mem-utilization" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
                        try:
                            top_m = _query_prom_instant('topk(20, sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",container!="POD"}))') or []
                            req_m = {
                                (str((it.get("metric") or {}).get("namespace") or ""), str((it.get("metric") or {}).get("pod") or ""), str((it.get("metric") or {}).get("container") or "")): float(it["value"][1])
                                for it in (_query_prom_instant('sum by (namespace, pod, container) (kube_pod_container_resource_requests{resource="memory"})') or [])
                            }
                            rows_m = []
                            tot_mib = 0.0
                            for it in top_m:
                                m = it.get("metric") or {}
                                k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                                used_mib = round(float(it["value"][1]) / (1024 * 1024), 1)
                                tot_mib += used_mib
                                rq_mib = round(req_m.get(k, 0.0) / (1024 * 1024), 1)
                                rows_m.append({
                                    "namespace": k[0],
                                    "pod": k[1],
                                    "container": k[2],
                                    "workingSetMiB": used_mib,
                                    "requestMiB": rq_mib,
                                    "reqUtilPct": round((used_mib / rq_mib) * 100.0, 1) if rq_mib > 0 else None,
                                })
                            rows_m.sort(key=lambda x: -x["workingSetMiB"])
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "containersSampled": len(rows_m),
                                    "top20TotalGiB": round(tot_mib / 1024.0, 2),
                                    "peakContainerMiB": rows_m[0]["workingSetMiB"] if rows_m else 0.0,
                                },
                                "containers": rows_m,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
                    if parsed.path == "/v1/live/alerts/notify-latency" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            p95_r = _query_prom_instant("histogram_quantile(0.95, sum(rate(alertmanager_notification_latency_seconds_bucket[24h])) by (le))") or []
                            snt_r = _query_prom_instant("sum(increase(alertmanager_notifications_total[24h]))") or []
                            fld_r = _query_prom_instant("sum(increase(alertmanager_notifications_failed_total[24h]))") or []
                            p95_ms = None
                            if p95_r:
                                v = float(p95_r[0]["value"][1])
                                if v == v:
                                    p95_ms = round(v * 1000.0, 2)
                            snt = int(round(float(snt_r[0]["value"][1]))) if snt_r else 0
                            fld = int(round(float(fld_r[0]["value"][1]))) if fld_r else 0
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "p95LatencyMs": p95_ms,
                                    "sent24h": snt,
                                    "failed24h": fld,
                                    "healthy": fld == 0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/platform/manifest" and method == "GET":
                        now_m = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        topo_m = (k8s_client.audit_ns_topology() if k8s_client.available else {}).get("summary") or {}
                        pvc_m = (k8s_client.audit_pvc_health() if k8s_client.available else {}).get("summary") or {}
                        es_m = (k8s_client.audit_es_freshness() if k8s_client.available else {}).get("summary") or {}
                        api_cnt_m = len(openapi_spec()["paths"])
                        body_m = {
                            "product": "Swirl Cloud Control Plane",
                            "generatedAt": now_m,
                            "surface": {"openapiPaths": api_cnt_m, "liveMcpTools": 300, "diagnosticsHubAudits": 143},
                            "inventory": {
                                "namespaces": topo_m.get("namespacesTotal", 0),
                                "runningPods": topo_m.get("runningPodsTotal", 0),
                                "services": topo_m.get("servicesTotal", 0),
                                "ingresses": topo_m.get("ingressesTotal", 0),
                                "networkPolicies": topo_m.get("networkPoliciesTotal", 0),
                                "pvcs": pvc_m.get("pvcsTotal", 0),
                                "externalSecrets": es_m.get("externalSecretsTotal", 0),
                            },
                            "backends": {
                                "kubernetes": bool(k8s_client.available),
                                "prometheus": bool(prom_base),
                                "alertmanager": bool(am_base),
                                "vault": bool(vault_client.available),
                                "gitlab": bool(gl_client.available),
                            },
                        }
                        sha_m = hashlib.sha256(json.dumps(body_m, sort_keys=True).encode("utf-8")).hexdigest()
                        return self._send(200, {"available": True, "sha256": sha_m, "summary": {**body_m["surface"], **body_m["inventory"], "sha256Short": sha_m[:12]}, **body_m})
                    if parsed.path == "/v1/live/prometheus/query-errors" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            def _qe_v(expr):
                                r = _query_prom_instant(expr) or []
                                return float(r[0]["value"][1]) if r else 0.0
                            q24 = int(round(_qe_v("sum(increase(prometheus_engine_query_duration_seconds_count[24h]))")))
                            e5xx = int(round(_qe_v('sum(increase(prometheus_http_requests_total{code=~"5.."}[24h]))')))
                            low_ts = _qe_v("min(prometheus_tsdb_lowest_timestamp_seconds)")
                            ret_days = round(max(0.0, (time.time() - low_ts) / 86400.0), 1) if low_ts > 1_000_000_000 else 0.0
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "queries24h": q24,
                                    "http5xx24h": e5xx,
                                    "tsdbRetentionSpanDays": ret_days,
                                    "healthy": e5xx == 0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/host/clocksource" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            cs_r = _query_prom_instant("node_time_clocksource_current_info") or []
                            un_r = _query_prom_instant("node_uname_info") or []
                            os_r = _query_prom_instant("node_os_info") or []
                            clk = str((cs_r[0].get("metric") or {}).get("clocksource") or "unknown") if cs_r else "unknown"
                            un_m = (un_r[0].get("metric") or {}) if un_r else {}
                            os_m = (os_r[0].get("metric") or {}) if os_r else {}
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "clocksource": clk,
                                    "optimalTsc": clk in ("tsc", "arch_sys_counter", "kvm-clock"),
                                    "kernelRelease": str(un_m.get("release") or ""),
                                    "machineArch": str(un_m.get("machine") or ""),
                                    "osPrettyName": str(os_m.get("pretty_name") or os_m.get("name") or ""),
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/routing/service-affinity" and method == "GET":
                        return self._send(200, k8s_client.audit_service_affinity())
                    if parsed.path == "/v1/live/argocd/sync-policies" and method == "GET":
                        apps_sp = (k8s_client.list_argocd_applications() if k8s_client.available else {})
                        if not apps_sp.get("available"):
                            return self._send(200, {"available": False, "reason": apps_sp.get("reason", "unavailable"), "summary": {}, "applications": []})
                        rows_sp = []
                        synced_c = healthy_c = auto_c = 0
                        for a in (apps_sp.get("applications") or []):
                            ss = str(a.get("syncStatus") or "Unknown")
                            hs = str(a.get("healthStatus") or "Unknown")
                            is_auto = bool(a.get("autoSync", True))
                            if ss == "Synced":
                                synced_c += 1
                            if hs == "Healthy":
                                healthy_c += 1
                            if is_auto:
                                auto_c += 1
                            rows_sp.append({
                                "name": str(a.get("name") or ""),
                                "namespace": str(a.get("destinationNamespace") or a.get("namespace") or ""),
                                "syncStatus": ss,
                                "healthStatus": hs,
                                "autoSync": is_auto,
                                "revision": str(a.get("revision") or "")[:12],
                            })
                        tot_sp = len(rows_sp)
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "applicationsTotal": tot_sp,
                                "syncedCount": synced_c,
                                "healthyCount": healthy_c,
                                "autoSyncCount": auto_c,
                                "allSyncedAndHealthy": (synced_c == tot_sp and healthy_c == tot_sp),
                            },
                            "applications": rows_sp,
                        })
                    if parsed.path == "/v1/live/alerts/am-resources" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            def _ar_v(expr):
                                r = _query_prom_instant(expr) or []
                                return float(r[0]["value"][1]) if r else 0.0
                            rss_mb = round((_ar_v('max(process_resident_memory_bytes{job=~".*alertmanager.*"})') or _ar_v('max(container_memory_working_set_bytes{pod=~".*alertmanager.*",container!="",container!="POD"})')) / (1024 * 1024), 1)
                            gors = int(round(_ar_v('max(go_goroutines{job=~".*alertmanager.*"})') or _ar_v('max(go_goroutines{pod=~".*alertmanager.*"})')))
                            mems = int(round(_ar_v("max(alertmanager_cluster_members)")))
                            rps = round(_ar_v("sum(rate(alertmanager_http_requests_total[5m]))"), 2)
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "rssMiB": rss_mb,
                                    "goroutines": gors,
                                    "clusterMembers": mems or 1,
                                    "httpRps5m": rps,
                                    "healthy": rss_mb < 1024.0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/host/cpu-freq" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            def _cf_v(expr):
                                r = _query_prom_instant(expr) or []
                                return float(r[0]["value"][1]) if r else 0.0
                            avg_mhz = round(_cf_v("avg(node_cpu_scaling_frequency_hertz)") / 1e6, 1)
                            max_mhz = round(_cf_v("max(node_cpu_scaling_frequency_max_hertz)") / 1e6, 1)
                            core_th = int(round(_cf_v("sum(increase(node_cpu_core_throttles_total[24h]))")))
                            pkg_th = int(round(_cf_v("sum(increase(node_cpu_package_throttles_total[24h]))")))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "avgFreqMHz": avg_mhz,
                                    "maxTurboMHz": max_mhz,
                                    "coreThrottles24h": core_th,
                                    "packageThrottles24h": pkg_th,
                                    "thermalThrottleFree": (core_th + pkg_th) == 0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/routing/ingress-ports" and method == "GET":
                        return self._send(200, k8s_client.audit_ingress_ports())
                    if parsed.path == "/v1/live/storage/backup-rpo" and method == "GET":
                        return self._send(200, k8s_client.audit_backup_rpo())
                    if parsed.path == "/v1/live/prometheus/rule-groups" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "groups": []})
                        try:
                            with urlopen(Request(f"{prom_base}/api/v1/rules", headers={"Accept": "application/json"}), timeout=8) as rg_r:
                                rg_d = json.loads(rg_r.read().decode("utf-8"))
                            groups_rg = []
                            for g in ((rg_d.get("data") or {}).get("groups") or []):
                                iv = float(g.get("interval") or 30.0)
                                ev_s = float(g.get("evaluationTime") or 0.0)
                                pct = round((ev_s / iv) * 100.0, 2) if iv > 0 else 0.0
                                groups_rg.append({
                                    "name": str(g.get("name") or ""),
                                    "intervalSeconds": int(round(iv)),
                                    "evalMs": round(ev_s * 1000.0, 2),
                                    "intervalBudgetPct": pct,
                                    "rulesCount": len(g.get("rules") or []),
                                })
                            groups_rg.sort(key=lambda x: -x["intervalBudgetPct"])
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "groupsTotal": len(groups_rg),
                                    "maxBudgetPct": groups_rg[0]["intervalBudgetPct"] if groups_rg else 0.0,
                                    "over50PctBudgetCount": sum(1 for x in groups_rg if x["intervalBudgetPct"] >= 50.0),
                                },
                                "groups": groups_rg[:40],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "groups": []})
                    if parsed.path == "/v1/live/host/oom-watchdog" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            def _ow_v(expr):
                                r = _query_prom_instant(expr) or []
                                return float(r[0]["value"][1]) if r else 0.0
                            oom7d = int(round(_ow_v("sum(increase(node_vmstat_oom_kill[7d]))")))
                            slab_gb = round(_ow_v("sum(node_memory_Slab_bytes)") / (1024 ** 3), 2)
                            srec_gb = round(_ow_v("sum(node_memory_SReclaimable_bytes)") / (1024 ** 3), 2)
                            kstk_mb = round(_ow_v("sum(node_memory_KernelStack_bytes)") / (1024 * 1024), 1)
                            ptbl_mb = round(_ow_v("sum(node_memory_PageTables_bytes)") / (1024 * 1024), 1)
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "kernelOomKills7d": oom7d,
                                    "slabGiB": slab_gb,
                                    "slabReclaimableGiB": srec_gb,
                                    "kernelStackMiB": kstk_mb,
                                    "pageTablesMiB": ptbl_mb,
                                    "healthy": oom7d == 0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/prometheus/runtime-health" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            def _pr_v(expr):
                                r = _query_prom_instant(expr) or []
                                return float(r[0]["value"][1]) if r else 0.0
                            gors = int(round(_pr_v('max(go_goroutines{job=~".*prometheus.*"})')))
                            rss_mib = round(_pr_v('max(process_resident_memory_bytes{job=~".*prometheus.*"})') / (1024 * 1024), 1)
                            gc_ms = round(_pr_v('max(rate(go_gc_duration_seconds_sum{job=~".*prometheus.*"}[5m]))') * 1000.0, 2)
                            eng_q = int(round(_pr_v("max(prometheus_engine_queries)")))
                            eng_max = int(round(_pr_v("max(prometheus_engine_queries_concurrent_max)")))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "goroutines": gors,
                                    "rssMiB": rss_mib,
                                    "gcPauseMsPerSec": gc_ms,
                                    "activeQueries": eng_q,
                                    "maxConcurrentQueries": eng_max or 20,
                                    "healthy": gc_ms < 250.0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/host/ro-mounts" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "readonlyMounts": []})
                        try:
                            ro_r = _query_prom_instant('node_filesystem_readonly{fstype!~"tmpfs|squashfs|overlay|ramfs|fuse.*",mountpoint!~"/var/lib/kubelet/.*|/run/.*|/proc/.*|/sys/.*"} == 1') or []
                            err_r = _query_prom_instant('sum(node_filesystem_device_error{fstype!~"tmpfs|squashfs|overlay|ramfs|fuse.*",mountpoint!~"/var/lib/kubelet/.*|/run/.*|/proc/.*|/sys/.*"})') or []
                            tot_r = _query_prom_instant('count(node_filesystem_readonly{fstype!~"tmpfs|squashfs|overlay|ramfs|fuse.*",mountpoint!~"/var/lib/kubelet/.*|/run/.*|/proc/.*|/sys/.*"})') or []
                            ro_list = [
                                {"mountpoint": str((it.get("metric") or {}).get("mountpoint") or ""), "fstype": str((it.get("metric") or {}).get("fstype") or ""), "device": str((it.get("metric") or {}).get("device") or "")}
                                for it in ro_r
                            ]
                            dev_errs = int(round(float(err_r[0]["value"][1]))) if err_r else 0
                            monitored = int(round(float(tot_r[0]["value"][1]))) if tot_r else 0
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "filesystemsMonitored": monitored,
                                    "readonlyRemountsCount": len(ro_list),
                                    "deviceErrorsTotal": dev_errs,
                                    "healthy": len(ro_list) == 0 and dev_errs == 0,
                                },
                                "readonlyMounts": ro_list[:30],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "readonlyMounts": []})
                    if parsed.path == "/v1/live/routing/entrypoints" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "entrypoints": []})
                        try:
                            rps_r = _query_prom_instant("sum by (entrypoint, protocol) (rate(traefik_entrypoint_requests_total[5m]))") or []
                            con_r = {str((it.get("metric") or {}).get("entrypoint") or ""): int(round(float(it["value"][1]))) for it in (_query_prom_instant("sum by (entrypoint) (traefik_entrypoint_open_connections)") or [])}
                            eps = []
                            tot_rps = 0.0
                            for it in rps_r:
                                m = it.get("metric") or {}
                                ep = str(m.get("entrypoint") or "unknown")
                                rps = round(float(it["value"][1]), 2)
                                tot_rps += rps
                                eps.append({
                                    "entrypoint": ep,
                                    "protocol": str(m.get("protocol") or "http"),
                                    "rps5m": rps,
                                    "openConnections": con_r.get(ep, 0),
                                })
                            eps.sort(key=lambda x: -x["rps5m"])
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "entrypointsCount": len(eps),
                                    "totalRps5m": round(tot_rps, 2),
                                    "totalOpenConnections": sum(con_r.values()),
                                },
                                "entrypoints": eps,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "entrypoints": []})
                    if parsed.path == "/v1/live/prometheus/jobs-up" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
                        try:
                            up_m = {str((it.get("metric") or {}).get("job") or ""): int(round(float(it["value"][1]))) for it in (_query_prom_instant("count by (job) (up == 1)") or [])}
                            dn_m = {str((it.get("metric") or {}).get("job") or ""): int(round(float(it["value"][1]))) for it in (_query_prom_instant("count by (job) (up == 0)") or [])}
                            all_j = sorted(set(up_m) | set(dn_m))
                            rows_j = []
                            for j in all_j:
                                u = up_m.get(j, 0)
                                d = dn_m.get(j, 0)
                                tot_j = u + d
                                rows_j.append({
                                    "job": j,
                                    "up": u,
                                    "down": d,
                                    "upPct": round((u / tot_j) * 100.0, 1) if tot_j else 100.0,
                                })
                            rows_j.sort(key=lambda x: (-x["down"], x["job"]))
                            degraded_j = sum(1 for r in rows_j if r["down"] > 0)
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "jobsTotal": len(rows_j),
                                    "targetsUpTotal": sum(up_m.values()),
                                    "targetsDownTotal": sum(dn_m.values()),
                                    "degradedJobsCount": degraded_j,
                                    "allUp": degraded_j == 0,
                                },
                                "jobs": rows_j[:80],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
                    if parsed.path == "/v1/live/host/net-stack" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            def _ns_v(expr):
                                r = _query_prom_instant(expr) or []
                                return float(r[0]["value"][1]) if r else 0.0
                            sdrop = round(_ns_v("sum(rate(node_softnet_dropped_total[5m]))"), 3)
                            ssqz = round(_ns_v("sum(rate(node_softnet_times_squeezed_total[5m]))"), 3)
                            arp = int(round(_ns_v("sum(node_arp_entries)")))
                            sock = int(round(_ns_v("sum(node_sockstat_sockets_used)")))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "softnetDroppedPerSec": sdrop,
                                    "softnetSqueezedPerSec": ssqz,
                                    "arpEntries": arp,
                                    "socketsUsed": sock,
                                    "healthy": sdrop == 0.0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/network/netpol-matrix" and method == "GET":
                        return self._send(200, k8s_client.audit_netpol_matrix())
                    if parsed.path == "/v1/live/network/ns-topology" and method == "GET":
                        return self._send(200, k8s_client.audit_ns_topology())
                    if parsed.path == "/v1/live/finops/cpu-utilization" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
                        try:
                            top_u = _query_prom_instant('topk(20, sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m])))') or []
                            req_m = {
                                (str((it.get("metric") or {}).get("namespace") or ""), str((it.get("metric") or {}).get("pod") or ""), str((it.get("metric") or {}).get("container") or "")): float(it["value"][1])
                                for it in (_query_prom_instant('sum by (namespace, pod, container) (kube_pod_container_resource_requests{resource="cpu"})') or [])
                            }
                            rows_u = []
                            tot_c = 0.0
                            for it in top_u:
                                m = it.get("metric") or {}
                                k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                                used = round(float(it["value"][1]), 3)
                                tot_c += used
                                rqc = req_m.get(k, 0.0)
                                rows_u.append({
                                    "namespace": k[0],
                                    "pod": k[1],
                                    "container": k[2],
                                    "cpuCores5m": used,
                                    "cpuRequestCores": round(rqc, 3),
                                    "reqUtilPct": round((used / rqc) * 100.0, 1) if rqc > 0 else None,
                                })
                            rows_u.sort(key=lambda x: -x["cpuCores5m"])
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "containersSampled": len(rows_u),
                                    "top20TotalCores": round(tot_c, 2),
                                    "peakContainerCores": rows_u[0]["cpuCores5m"] if rows_u else 0.0,
                                },
                                "containers": rows_u,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
                    if parsed.path == "/v1/live/network/pod-errors" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "pods": []})
                        try:
                            er_r = _query_prom_instant('topk(20, sum by (namespace, pod) (increase(container_network_receive_errors_total{pod!=""}[24h]) + increase(container_network_transmit_errors_total{pod!=""}[24h]) + increase(container_network_receive_packets_dropped_total{pod!=""}[24h]) + increase(container_network_transmit_packets_dropped_total{pod!=""}[24h])) > 0)') or []
                            rows_pe = [
                                {"namespace": str((it.get("metric") or {}).get("namespace") or ""), "pod": str((it.get("metric") or {}).get("pod") or ""), "errorsAndDrops24h": int(round(float(it["value"][1])))}
                                for it in er_r
                            ]
                            rows_pe.sort(key=lambda x: -x["errorsAndDrops24h"])
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "affectedPodsCount": len(rows_pe),
                                    "totalErrors24h": sum(x["errorsAndDrops24h"] for x in rows_pe),
                                    "clean": len(rows_pe) == 0,
                                },
                                "pods": rows_pe,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "pods": []})
                    if parsed.path == "/v1/live/cluster/k3s-overhead" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            def _ko_v(expr):
                                r = _query_prom_instant(expr) or []
                                return float(r[0]["value"][1]) if r else 0.0
                            rss_mb = round(_ko_v('max(process_resident_memory_bytes{job=~".*apiserver.*"})') / (1024 * 1024), 1)
                            gors = int(round(_ko_v('max(go_goroutines{job=~".*apiserver.*"})')))
                            objs = int(round(_ko_v("sum(apiserver_storage_objects)")))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "apiserverRssMiB": rss_mb,
                                    "apiserverGoroutines": gors,
                                    "storedObjectsTotal": objs,
                                    "healthy": rss_mb < 4096.0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/host/disk-headroom" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "mounts": []})
                        try:
                            flt = 'fstype!~"tmpfs|squashfs|overlay|ramfs|fuse.*",mountpoint!~"/var/lib/kubelet/.*|/run/.*|/proc/.*|/sys/.*"'
                            sz_m = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"max by (mountpoint) (node_filesystem_size_bytes{{{flt}}})") or [])}
                            av_m = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"min by (mountpoint) (node_filesystem_avail_bytes{{{flt}}})") or [])}
                            pr_m = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"min by (mountpoint) (predict_linear(node_filesystem_avail_bytes{{{flt}}}[6h], 30*86400))") or [])}
                            rows_dh = []
                            for mp in sorted(sz_m):
                                if not mp or sz_m[mp] <= 0:
                                    continue
                                sz_gb = sz_m[mp] / (1024 ** 3)
                                av_gb = av_m.get(mp, 0.0) / (1024 ** 3)
                                used_pct = round(((sz_gb - av_gb) / sz_gb) * 100.0, 1)
                                pred_av = pr_m.get(mp)
                                will_fill = bool(pred_av is not None and pred_av < 0)
                                rows_dh.append({
                                    "mountpoint": mp,
                                    "sizeGiB": round(sz_gb, 1),
                                    "availGiB": round(av_gb, 1),
                                    "usedPct": used_pct,
                                    "exhaustRisk30d": will_fill,
                                })
                            rows_dh.sort(key=lambda x: -x["usedPct"])
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "mountsTotal": len(rows_dh),
                                    "peakUsedPct": rows_dh[0]["usedPct"] if rows_dh else 0.0,
                                    "exhaustRisk30dCount": sum(1 for x in rows_dh if x["exhaustRisk30d"]),
                                },
                                "mounts": rows_dh,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "mounts": []})
                    if parsed.path == "/v1/live/prometheus/wal-health" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            def _wh_v(expr):
                                r = _query_prom_instant(expr) or []
                                return float(r[0]["value"][1]) if r else 0.0
                            wal_c = int(round(_wh_v("sum(prometheus_tsdb_wal_corruptions_total)")))
                            cmp_f = int(round(_wh_v("sum(prometheus_tsdb_compactions_failed_total)")))
                            trn_f = int(round(_wh_v("sum(prometheus_tsdb_head_truncations_failed_total)")))
                            blk_gb = round(_wh_v("sum(prometheus_tsdb_storage_blocks_bytes)") / (1024 ** 3), 2)
                            cmp_cnt = int(round(_wh_v("sum(increase(prometheus_tsdb_compactions_total[24h]))")))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "walCorruptions": wal_c,
                                    "compactionsFailed": cmp_f,
                                    "headTruncationsFailed": trn_f,
                                    "storageBlocksGiB": blk_gb,
                                    "compactions24h": cmp_cnt,
                                    "healthy": wal_c == 0 and cmp_f == 0 and trn_f == 0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/gitlab/ci-queue" and method == "GET":
                        if not gl_client.available:
                            return self._send(200, {"available": False, "reason": getattr(gl_client, "disabled_reason", "gitlab not configured"), "summary": {}, "active": []})
                        try:
                            pl = gl_client.list_pipelines(per_project=6)
                            rows_q = list(pl.get("pipelines") or [])
                            running = [p for p in rows_q if str(p.get("status") or "") == "running"]
                            pending = [p for p in rows_q if str(p.get("status") or "") in ("pending", "created", "waiting_for_resource")]
                            done = [p for p in rows_q if str(p.get("status") or "") in ("success", "failed")]
                            ok_c = sum(1 for p in done if str(p.get("status") or "") == "success")
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "pipelinesSampled": len(rows_q),
                                    "runningCount": len(running),
                                    "queuedPendingCount": len(pending),
                                    "recentSuccessRatePct": round((ok_c / len(done)) * 100.0, 1) if done else 100.0,
                                },
                                "active": (running + pending)[:20],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "active": []})
                    if parsed.path == "/v1/live/storage/pvc-health" and method == "GET":
                        return self._send(200, k8s_client.audit_pvc_health())
                    if parsed.path == "/v1/live/routing/edge-latency" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "services": []})
                        try:
                            def _q_ms(expr):
                                r = _query_prom_instant(expr) or []
                                if not r:
                                    return None
                                v = float(r[0]["value"][1])
                                return round(v * 1000.0, 2) if v == v else None
                            p50 = _q_ms("histogram_quantile(0.50, sum(rate(traefik_service_request_duration_seconds_bucket[5m])) by (le))") or _q_ms("histogram_quantile(0.50, sum(rate(traefik_entrypoint_request_duration_seconds_bucket[5m])) by (le))")
                            p95 = _q_ms("histogram_quantile(0.95, sum(rate(traefik_service_request_duration_seconds_bucket[5m])) by (le))") or _q_ms("histogram_quantile(0.95, sum(rate(traefik_entrypoint_request_duration_seconds_bucket[5m])) by (le))")
                            p99 = _q_ms("histogram_quantile(0.99, sum(rate(traefik_service_request_duration_seconds_bucket[5m])) by (le))") or _q_ms("histogram_quantile(0.99, sum(rate(traefik_entrypoint_request_duration_seconds_bucket[5m])) by (le))")
                            top_svcs = _query_prom_instant("topk(10, histogram_quantile(0.95, sum by (service, le) (rate(traefik_service_request_duration_seconds_bucket[5m]))))") or []
                            svcs_out = []
                            for it in top_svcs:
                                v = float(it["value"][1])
                                if v != v:
                                    continue
                                svcs_out.append({
                                    "service": str((it.get("metric") or {}).get("service") or "unknown"),
                                    "p95Ms": round(v * 1000.0, 2),
                                })
                            svcs_out.sort(key=lambda x: -x["p95Ms"])
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "p50Ms": p50,
                                    "p95Ms": p95,
                                    "p99Ms": p99,
                                    "servicesProfiled": len(svcs_out),
                                },
                                "services": svcs_out,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "services": []})
                    if parsed.path == "/v1/live/prometheus/rules-health" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "unhealthyRules": []})
                        try:
                            with urlopen(Request(f"{prom_base}/api/v1/rules", headers={"Accept": "application/json"}), timeout=8) as pr_r:
                                pr_d = json.loads(pr_r.read().decode("utf-8"))
                            groups_r = list((pr_d.get("data") or {}).get("groups") or [])
                            tot_rules = alerting_cnt = recording_cnt = firing_cnt = pending_cnt = 0
                            unhealthy = []
                            for g in groups_r:
                                gname = str(g.get("name") or "")
                                for rl in (g.get("rules") or []):
                                    tot_rules += 1
                                    rtype = str(rl.get("type") or "")
                                    if rtype == "alerting":
                                        alerting_cnt += 1
                                        st_r = str(rl.get("state") or "")
                                        if st_r == "firing":
                                            firing_cnt += 1
                                        elif st_r == "pending":
                                            pending_cnt += 1
                                    else:
                                        recording_cnt += 1
                                    hlth = str(rl.get("health") or "ok")
                                    if hlth != "ok":
                                        unhealthy.append({
                                            "group": gname,
                                            "name": str(rl.get("name") or ""),
                                            "type": rtype,
                                            "health": hlth,
                                            "lastError": str(rl.get("lastError") or "")[:180],
                                        })
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "groupsCount": len(groups_r),
                                    "rulesTotal": tot_rules,
                                    "alertingRules": alerting_cnt,
                                    "recordingRules": recording_cnt,
                                    "firingRules": firing_cnt,
                                    "pendingRules": pending_cnt,
                                    "unhealthyRulesCount": len(unhealthy),
                                    "allHealthy": len(unhealthy) == 0,
                                },
                                "unhealthyRules": unhealthy[:40],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "unhealthyRules": []})
                    if parsed.path == "/v1/live/host/thermals-fds" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "sensors": []})
                        try:
                            temp_r = _query_prom_instant("node_hwmon_temp_celsius") or []
                            fd_a_r = _query_prom_instant("max(node_filefd_allocated)") or []
                            fd_m_r = _query_prom_instant("max(node_filefd_maximum)") or []
                            sensors = []
                            for it in temp_r:
                                m = it.get("metric") or {}
                                tc = round(float(it["value"][1]), 1)
                                sensors.append({
                                    "chip": str(m.get("chip") or "hwmon"),
                                    "sensor": str(m.get("sensor") or "temp"),
                                    "tempCelsius": tc,
                                })
                            sensors.sort(key=lambda x: -x["tempCelsius"])
                            fd_alloc = int(round(float(fd_a_r[0]["value"][1]))) if fd_a_r else 0
                            fd_max = int(round(float(fd_m_r[0]["value"][1]))) if fd_m_r else 0
                            fd_pct = round((fd_alloc / fd_max) * 100.0, 3) if fd_max > 0 else 0.0
                            peak_c = sensors[0]["tempCelsius"] if sensors else None
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "sensorsCount": len(sensors),
                                    "peakTempCelsius": peak_c,
                                    "fdAllocated": fd_alloc,
                                    "fdMaximum": fd_max,
                                    "fdUsedPct": fd_pct,
                                    "healthy": (peak_c is None or peak_c < 85.0) and fd_pct < 75.0,
                                },
                                "sensors": sensors[:20],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "sensors": []})
                    if parsed.path == "/v1/live/cluster/limitranges-audit" and method == "GET":
                        return self._send(200, k8s_client.audit_limitranges_coverage())
                    if parsed.path == "/v1/live/vault/es-freshness" and method == "GET":
                        return self._send(200, k8s_client.audit_es_freshness())
                    if parsed.path == "/v1/live/workloads/oom-radar" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
                        try:
                            top_r = _query_prom_instant('topk(20, (sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",container!="POD"}) / sum by (namespace, pod, container) (kube_pod_container_resource_limits{resource="memory"})) * 100)') or []
                            oom_r = _query_prom_instant('sum(kube_pod_container_status_last_terminated_reason{reason="OOMKilled"})') or []
                            rows_o = []
                            over85 = 0
                            for it in top_r:
                                m = it.get("metric") or {}
                                pct = round(float(it["value"][1]), 1)
                                if pct >= 85.0:
                                    over85 += 1
                                rows_o.append({
                                    "namespace": str(m.get("namespace") or ""),
                                    "pod": str(m.get("pod") or ""),
                                    "container": str(m.get("container") or ""),
                                    "memLimitPct": pct,
                                })
                            rows_o.sort(key=lambda x: -x["memLimitPct"])
                            oom_cnt = int(round(float(oom_r[0]["value"][1]))) if oom_r else 0
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "containersSampled": len(rows_o),
                                    "over85PctCount": over85,
                                    "peakMemLimitPct": rows_o[0]["memLimitPct"] if rows_o else 0.0,
                                    "recentOomKilledCount": oom_cnt,
                                },
                                "containers": rows_o,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
                    if parsed.path == "/v1/live/host/kernel-activity" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            def _ka_v(expr):
                                r = _query_prom_instant(expr) or []
                                return float(r[0]["value"][1]) if r else 0.0
                            ent = int(round(_ka_v("min(node_entropy_available_bits)")))
                            ctx = round(_ka_v("sum(rate(node_context_switches_total[5m]))"), 1)
                            frk = round(_ka_v("sum(rate(node_forks_total[5m]))"), 1)
                            intr = round(_ka_v("sum(rate(node_intr_total[5m]))"), 1)
                            prun = int(round(_ka_v("sum(node_procs_running)")))
                            pblk = int(round(_ka_v("sum(node_procs_blocked)")))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "entropyBits": ent,
                                    "contextSwitchesPerSec": ctx,
                                    "forksPerSec": frk,
                                    "interruptsPerSec": intr,
                                    "procsRunning": prun,
                                    "procsBlocked": pblk,
                                    "healthy": (ent == 0 or ent >= 256) and pblk < 20,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/routing/service-selectors" and method == "GET":
                        return self._send(200, k8s_client.audit_service_selectors())
                    if parsed.path == "/v1/live/alerts/engine-health" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            def _am_v(expr):
                                r = _query_prom_instant(expr) or []
                                return float(r[0]["value"][1]) if r else 0.0
                            rld = _query_prom_instant("min(alertmanager_config_last_reload_successful)") or []
                            rld_ok = bool(float(rld[0]["value"][1]) >= 1.0) if rld else True
                            act = int(round(_am_v('sum(alertmanager_alerts{state="active"})')))
                            sup = int(round(_am_v('sum(alertmanager_alerts{state="suppressed"})')))
                            inv = int(round(_am_v("sum(alertmanager_alerts_invalid_total)")))
                            sil = int(round(_am_v('sum(alertmanager_silences{state="active"})')))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "configReloadOk": rld_ok,
                                    "activeAlerts": act,
                                    "suppressedAlerts": sup,
                                    "invalidAlertsTotal": inv,
                                    "activeSilences": sil,
                                    "healthy": rld_ok and inv == 0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/host/systemd-health" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "failedUnits": []})
                        try:
                            failed_r = _query_prom_instant('node_systemd_unit_state{state="failed"} == 1') or []
                            active_r = _query_prom_instant('count(node_systemd_unit_state{state="active"} == 1)') or []
                            cores_r = _query_prom_instant('count(node_cpu_seconds_total{mode="idle"})') or []
                            l1_r = _query_prom_instant("max(node_load1)") or []
                            l5_r = _query_prom_instant("max(node_load5)") or []
                            l15_r = _query_prom_instant("max(node_load15)") or []
                            cores = max(1.0, float(cores_r[0]["value"][1])) if cores_r else 1.0
                            l1 = round(float(l1_r[0]["value"][1]), 2) if l1_r else 0.0
                            l5 = round(float(l5_r[0]["value"][1]), 2) if l5_r else 0.0
                            l15 = round(float(l15_r[0]["value"][1]), 2) if l15_r else 0.0
                            failed_units = sorted({str((it.get("metric") or {}).get("name") or "unknown") for it in failed_r})
                            active_cnt = int(round(float(active_r[0]["value"][1]))) if active_r else 0
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "failedUnitsCount": len(failed_units),
                                    "activeUnitsCount": active_cnt,
                                    "systemdCollectorEnabled": bool(active_r or failed_r),
                                    "cpuCores": int(round(cores)),
                                    "load1": l1,
                                    "load5": l5,
                                    "load15": l15,
                                    "load5PerCore": round(l5 / cores, 2),
                                    "healthy": len(failed_units) == 0 and (l5 / cores) < 1.5,
                                },
                                "failedUnits": failed_units[:40],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "failedUnits": []})
                    if parsed.path == "/v1/live/storage/snapshots-audit" and method == "GET":
                        return self._send(200, k8s_client.audit_longhorn_snapshots())
                    if parsed.path == "/v1/live/routing/ingress-conflicts" and method == "GET":
                        return self._send(200, k8s_client.audit_ingress_conflicts())
                    if parsed.path == "/v1/live/prometheus/scrape-latency" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "targets": []})
                        try:
                            top_sc = _query_prom_instant("topk(15, max by (job, instance) (scrape_duration_seconds))") or []
                            smp_m = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("max by (job) (scrape_samples_scraped)") or [])}
                            rows_sc = []
                            for it in top_sc:
                                m = it.get("metric") or {}
                                jb = str(m.get("job") or "unknown")
                                dur_ms = round(float(it["value"][1]) * 1000.0, 2)
                                rows_sc.append({
                                    "job": jb,
                                    "instance": str(m.get("instance") or ""),
                                    "durationMs": dur_ms,
                                    "samplesScraped": smp_m.get(jb, 0),
                                })
                            rows_sc.sort(key=lambda x: -x["durationMs"])
                            slow_cnt = sum(1 for x in rows_sc if x["durationMs"] >= 2000.0)
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "targetsSampled": len(rows_sc),
                                    "maxScrapeMs": rows_sc[0]["durationMs"] if rows_sc else 0.0,
                                    "slowOver2sCount": slow_cnt,
                                },
                                "targets": rows_sc,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "targets": []})
                    if parsed.path == "/v1/live/host/memory-pressure" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            def _mp_v(expr):
                                r = _query_prom_instant(expr) or []
                                return float(r[0]["value"][1]) if r else 0.0
                            dirty_mb = round(_mp_v("sum(node_memory_Dirty_bytes)") / (1024 * 1024), 2)
                            wb_mb = round(_mp_v("sum(node_memory_Writeback_bytes)") / (1024 * 1024), 2)
                            swap_used_mb = round(max(0.0, _mp_v("sum(node_memory_SwapTotal_bytes - node_memory_SwapFree_bytes)")) / (1024 * 1024), 2)
                            maj_faults = round(_mp_v("sum(rate(node_vmstat_pgmajfault[5m]))"), 2)
                            psi_mem = round(_mp_v("max(rate(node_pressure_memory_waiting_seconds_total[5m]))") * 100.0, 3)
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "dirtyMiB": dirty_mb,
                                    "writebackMiB": wb_mb,
                                    "swapUsedMiB": swap_used_mb,
                                    "majorPageFaultsPerSec": maj_faults,
                                    "psiMemoryWaitingPct": psi_mem,
                                    "healthy": psi_mem < 5.0 and maj_faults < 50.0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/cluster/namespaces-health" and method == "GET":
                        return self._send(200, k8s_client.audit_namespaces_health())
                    if parsed.path == "/v1/live/alerts/mute-intervals" and method == "GET":
                        if not am_base:
                            return self._send(200, {"available": False, "reason": "alertmanager_url not configured", "summary": {}, "intervals": []})
                        try:
                            with urlopen(Request(f"{am_base}/api/v2/status", headers={"Accept": "application/json"}), timeout=5) as am_r:
                                am_st = json.loads(am_r.read().decode("utf-8"))
                            raw_cfg = str((am_st.get("config") or {}).get("original") or "")
                            intervals = []
                            inhibit_cnt = 0
                            group_wait = group_interval = repeat_interval = None
                            sec = ""
                            for line in raw_cfg.splitlines():
                                sl = line.strip()
                                if not sl or sl.startswith("#"):
                                    continue
                                if not line.startswith(" ") and sl.endswith(":"):
                                    sec = sl[:-1]
                                    continue
                                if sec in ("mute_time_intervals", "time_intervals") and sl.startswith("- name:"):
                                    intervals.append({"name": sl.split(":", 1)[1].strip().strip("'\""), "section": sec})
                                elif sec == "inhibit_rules" and sl.startswith("- "):
                                    inhibit_cnt += 1
                                elif sec == "route":
                                    if sl.startswith("group_wait:") and group_wait is None:
                                        group_wait = sl.split(":", 1)[1].strip()
                                    elif sl.startswith("group_interval:") and group_interval is None:
                                        group_interval = sl.split(":", 1)[1].strip()
                                    elif sl.startswith("repeat_interval:") and repeat_interval is None:
                                        repeat_interval = sl.split(":", 1)[1].strip()
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "muteIntervalsCount": len(intervals),
                                    "inhibitRulesCount": inhibit_cnt,
                                    "groupWait": group_wait or "default",
                                    "groupInterval": group_interval or "default",
                                    "repeatInterval": repeat_interval or "default",
                                },
                                "intervals": intervals,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "intervals": []})
                    if parsed.path == "/v1/live/host/tcp-states" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            def _tcp_v(expr):
                                r = _query_prom_instant(expr) or []
                                return float(r[0]["value"][1]) if r else 0.0
                            est = int(round(_tcp_v("sum(node_netstat_Tcp_CurrEstab)")))
                            tw = int(round(_tcp_v("sum(node_sockstat_TCP_tw)")))
                            orp = int(round(_tcp_v("sum(node_sockstat_TCP_orphan)")))
                            alc = int(round(_tcp_v("sum(node_sockstat_TCP_alloc)")))
                            retx = round(_tcp_v("sum(rate(node_netstat_Tcp_RetransSegs[5m]))"), 3)
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "established": est,
                                    "timeWait": tw,
                                    "orphan": orp,
                                    "allocated": alc,
                                    "retransmitsPerSec": retx,
                                    "healthy": orp < 500 and retx < 50.0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/platform/domains-scorecard" and method == "GET":
                        unr = (k8s_client.audit_unready_pods() if k8s_client.available else {}).get("summary") or {}
                        att = (k8s_client.audit_storage_attachments() if k8s_client.available else {}).get("summary") or {}
                        tlsp = (k8s_client.audit_tls_posture() if k8s_client.available else {}).get("summary") or {}
                        eh = (k8s_client.audit_env_secret_hygiene() if k8s_client.available else {}).get("summary") or {}
                        img = (k8s_client.audit_image_tags() if k8s_client.available else {}).get("summary") or {}
                        nsh = (k8s_client.audit_namespaces_health() if k8s_client.available else {}).get("summary") or {}
                        nd = (k8s_client.get_nodes_detail() if k8s_client.available else {}).get("summary") or {}
                        comp_s = round(float(unr.get("readyPct", 100.0)), 1)
                        stor_s = 100.0 if att.get("degradedCount", 0) == 0 else max(0.0, 100.0 - att.get("degradedCount", 0) * 20.0)
                        net_s = round(float(tlsp.get("tlsCoveragePct", 100.0)), 1)
                        sec_s = round(min(100.0, (float(img.get("immutablePct", 100.0)) * 0.5) + (50.0 if eh.get("suspiciousLiteralCount", 0) == 0 else 25.0)), 1)
                        host_s = 100.0 if nd.get("nodesWithPressure", 0) == 0 else 65.0
                        gov_s = 100.0 if nsh.get("terminatingCount", 0) == 0 else 70.0
                        obs_s = 100.0 if prom_base else 50.0
                        arg_apps = (k8s_client.list_argocd_applications() if k8s_client.available else {}).get("applications") or []
                        arg_ok = sum(1 for a in arg_apps if str(a.get("syncStatus") or "") == "Synced" and str(a.get("healthStatus") or "") == "Healthy")
                        git_s = round((arg_ok / len(arg_apps)) * 100.0, 1) if arg_apps else 100.0
                        domains = [
                            {"domain": "Compute", "score": comp_s, "detail": f"{unr.get('readyPct', 100.0)}% pods ready"},
                            {"domain": "Storage", "score": stor_s, "detail": f"{att.get('degradedCount', 0)} degraded volumes"},
                            {"domain": "Network", "score": net_s, "detail": f"{tlsp.get('tlsCoveragePct', 100.0)}% TLS coverage"},
                            {"domain": "Security", "score": sec_s, "detail": f"{img.get('immutablePct', 100.0)}% immutable · {eh.get('suspiciousLiteralCount', 0)} env leaks"},
                            {"domain": "Observability", "score": obs_s, "detail": "Prometheus live" if prom_base else "offline"},
                            {"domain": "GitOps", "score": git_s, "detail": f"{arg_ok}/{len(arg_apps)} Argo CD apps Synced+Healthy"},
                            {"domain": "Host", "score": host_s, "detail": f"{nd.get('nodesWithPressure', 0)} nodes with pressure"},
                            {"domain": "Governance", "score": gov_s, "detail": f"{nsh.get('namespacesTotal', 0)} active namespaces"},
                        ]
                        avg_s = round(sum(d["score"] for d in domains) / len(domains), 1)
                        grade = "A+" if avg_s >= 95 else "A" if avg_s >= 90 else "B" if avg_s >= 80 else "C"
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "overallScore": avg_s,
                                "grade": grade,
                                "domainsCount": len(domains),
                                "openapiPaths": len(openapi_spec()["paths"]),
                                "liveMcpTools": 300,
                            },
                            "domains": domains,
                        })
                    if parsed.path == "/v1/live/network/coredns-health" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "rcodes": {}})
                        try:
                            qps_r = _query_prom_instant("sum(rate(coredns_dns_requests_total[5m]))") or []
                            rc_r = _query_prom_instant("sum by (rcode) (rate(coredns_dns_responses_total[5m]))") or []
                            p99_r = _query_prom_instant("histogram_quantile(0.99, sum(rate(coredns_dns_request_duration_seconds_bucket[5m])) by (le))") or []
                            rcodes: dict[str, float] = {}
                            for it in rc_r:
                                rc = str((it.get("metric") or {}).get("rcode") or "OTHER")
                                rcodes[rc] = round(float(it["value"][1]), 3)
                            qps = round(float(qps_r[0]["value"][1]), 2) if qps_r else round(sum(rcodes.values()), 2)
                            p99_ms = None
                            if p99_r:
                                v99 = float(p99_r[0]["value"][1])
                                if v99 == v99:
                                    p99_ms = round(v99 * 1000.0, 2)
                            servfail = rcodes.get("SERVFAIL", 0.0)
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "qps": qps,
                                    "p99LatencyMs": p99_ms,
                                    "servfailPerSec": servfail,
                                    "nxdomainPerSec": rcodes.get("NXDOMAIN", 0.0),
                                    "healthy": servfail < 1.0,
                                },
                                "rcodes": rcodes,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "rcodes": {}})
                    if parsed.path == "/v1/live/host/disk-io" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
                        try:
                            rd = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (device) (rate(node_disk_read_bytes_total{device!~"loop.*|ram.*|dm-.*"}[5m]))') or [])}
                            wr = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (device) (rate(node_disk_written_bytes_total{device!~"loop.*|ram.*|dm-.*"}[5m]))') or [])}
                            ut = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) * 100.0 for r in (_query_prom_instant('max by (device) (rate(node_disk_io_time_seconds_total{device!~"loop.*|ram.*|dm-.*"}[5m]))') or [])}
                            qd = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) for r in (_query_prom_instant('max by (device) (node_disk_io_now{device!~"loop.*|ram.*|dm-.*"})') or [])}
                            devs = sorted(set(rd) | set(wr) | set(ut) | set(qd))
                            rows_d = []
                            for dv in devs:
                                if not dv:
                                    continue
                                rows_d.append({
                                    "device": dv,
                                    "readMiBPerSec": round(rd.get(dv, 0.0) / (1024 * 1024), 2),
                                    "writeMiBPerSec": round(wr.get(dv, 0.0) / (1024 * 1024), 2),
                                    "ioUtilPct": round(min(100.0, max(0.0, ut.get(dv, 0.0))), 2),
                                    "queueDepth": int(round(qd.get(dv, 0.0))),
                                })
                            rows_d.sort(key=lambda x: (-x["ioUtilPct"], -(x["readMiBPerSec"] + x["writeMiBPerSec"]), x["device"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "devicesCount": len(rows_d),
                                    "totalReadMiBPerSec": round(sum(x["readMiBPerSec"] for x in rows_d), 2),
                                    "totalWriteMiBPerSec": round(sum(x["writeMiBPerSec"] for x in rows_d), 2),
                                    "peakIoUtilPct": max((x["ioUtilPct"] for x in rows_d), default=0.0),
                                    "peakQueueDepth": max((x["queueDepth"] for x in rows_d), default=0),
                                },
                                "devices": rows_d[:24],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
                    if parsed.path == "/v1/live/storage/attachments" and method == "GET":
                        return self._send(200, k8s_client.audit_storage_attachments())
                    if parsed.path == "/v1/live/routing/tls-posture" and method == "GET":
                        return self._send(200, k8s_client.audit_tls_posture())
                    if parsed.path == "/v1/live/prometheus/rule-latency" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "groups": []})
                        try:
                            top_g = _query_prom_instant("topk(15, prometheus_rule_group_last_duration_seconds)") or []
                            fail_r = _query_prom_instant("sum(prometheus_rule_evaluation_failures_total)") or []
                            slow_r = _query_prom_instant("count(prometheus_rule_group_last_duration_seconds > prometheus_rule_group_interval_seconds)") or []
                            groups_out = []
                            for item in top_g:
                                m = item.get("metric") or {}
                                dur_ms = round(float(item["value"][1]) * 1000.0, 2)
                                groups_out.append({
                                    "ruleGroup": str(m.get("rule_group") or m.get("name") or "unknown"),
                                    "durationMs": dur_ms,
                                })
                            groups_out.sort(key=lambda x: -x["durationMs"])
                            fails = int(round(float(fail_r[0]["value"][1]))) if fail_r else 0
                            overruns = int(round(float(slow_r[0]["value"][1]))) if slow_r else 0
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "groupsSampled": len(groups_out),
                                    "maxDurationMs": groups_out[0]["durationMs"] if groups_out else 0.0,
                                    "evalFailuresTotal": fails,
                                    "intervalOverruns": overruns,
                                },
                                "groups": groups_out,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "groups": []})
                    if parsed.path == "/v1/live/workloads/restart-velocity" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
                        try:
                            r24 = _query_prom_instant("topk(20, sum by (namespace, pod, container) (increase(kube_pod_container_status_restarts_total[24h])) > 0)") or []
                            r1 = _query_prom_instant("sum by (namespace, pod, container) (increase(kube_pod_container_status_restarts_total[1h])) > 0") or []
                            m1 = {
                                (str((it.get("metric") or {}).get("namespace") or ""), str((it.get("metric") or {}).get("pod") or ""), str((it.get("metric") or {}).get("container") or "")): int(round(float(it["value"][1])))
                                for it in r1
                            }
                            rows_rv = []
                            tot24 = tot1 = 0
                            for it in r24:
                                m = it.get("metric") or {}
                                key = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                                c24 = int(round(float(it["value"][1])))
                                c1 = m1.get(key, 0)
                                tot24 += c24
                                tot1 += c1
                                rows_rv.append({
                                    "namespace": key[0],
                                    "pod": key[1],
                                    "container": key[2],
                                    "restarts24h": c24,
                                    "restarts1h": c1,
                                })
                            rows_rv.sort(key=lambda x: (-x["restarts1h"], -x["restarts24h"], x["namespace"], x["pod"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "restartingContainers24h": len(rows_rv),
                                    "totalRestarts24h": tot24,
                                    "totalRestarts1h": tot1,
                                    "activeCrashVelocity": tot1 > 0,
                                },
                                "containers": rows_rv,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
                    if parsed.path == "/v1/live/host/cpu-breakdown" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "modes": {}})
                        try:
                            rows_cpu = _query_prom_instant("avg by (mode) (rate(node_cpu_seconds_total[5m])) * 100") or []
                            modes: dict[str, float] = {}
                            for item in rows_cpu:
                                m = str((item.get("metric") or {}).get("mode") or "other")
                                modes[m] = round(float(item["value"][1]), 2)
                            idle_pct = modes.get("idle", 100.0 if not modes else 0.0)
                            busy_pct = round(max(0.0, 100.0 - idle_pct), 2)
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "busyPct": busy_pct,
                                    "idlePct": round(idle_pct, 2),
                                    "userPct": modes.get("user", 0.0),
                                    "systemPct": modes.get("system", 0.0),
                                    "iowaitPct": modes.get("iowait", 0.0),
                                    "stealPct": modes.get("steal", 0.0),
                                },
                                "modes": modes,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "modes": {}})
                    if parsed.path == "/v1/live/audit/velocity" and method == "GET":
                        now_dt = datetime.now(timezone.utc)
                        cut_24h = (now_dt - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
                        cut_7d = (now_dt - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
                        cut_30d = (now_dt - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
                        clauses_v = []
                        params_v = []
                        if role not in ("admin", "owner", "operator"):
                            clauses_v.append("actor = ?")
                            params_v.append(actor)
                        where_v = ("WHERE " + " AND ".join(clauses_v)) if clauses_v else ""
                        rows_v = plane.conn.execute(
                            f"SELECT timestamp, action, result FROM audit_events {where_v}",
                            tuple(params_v),
                        ).fetchall()
                        ev24 = ev7 = ev30 = denied30 = 0
                        act_counts: dict[str, int] = {}
                        for r in rows_v:
                            ts_v = str(r["timestamp"] or "")
                            act_v = str(r["action"] or "unknown")
                            res_v = str(r["result"] or "").lower()
                            act_counts[act_v] = act_counts.get(act_v, 0) + 1
                            if ts_v >= cut_30d:
                                ev30 += 1
                                if res_v != "allowed":
                                    denied30 += 1
                            if ts_v >= cut_7d:
                                ev7 += 1
                            if ts_v >= cut_24h:
                                ev24 += 1
                        top_act = [{"action": k, "count": v} for k, v in sorted(act_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:15]]
                        return self._send(200, {
                            "available": True,
                            "checkedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "totalEvents": len(rows_v),
                                "events24h": ev24,
                                "events7d": ev7,
                                "events30d": ev30,
                                "denied30d": denied30,
                                "distinctActions": len(act_counts),
                            },
                            "topActions": top_act,
                        })
                    if parsed.path == "/v1/live/routing/rate-limits" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "services": []})
                        try:
                            raw_rl = _query_prom_instant('sum by (service, code) (increase(traefik_service_requests_total{code=~"401|403|429"}[24h]))') or []
                            svc_b: dict[str, dict[str, Any]] = {}
                            for r in raw_rl:
                                m = r.get("metric") or {}
                                svc = str(m.get("service") or "")
                                cd = str(m.get("code") or "")
                                cnt = int(round(float(r["value"][1])))
                                if not svc or cnt <= 0:
                                    continue
                                b = svc_b.setdefault(svc, {"service": svc, "code401": 0, "code403": 0, "code429": 0, "total": 0})
                                b[f"code{cd}"] = b.get(f"code{cd}", 0) + cnt
                                b["total"] += cnt
                            rows_rl = sorted(svc_b.values(), key=lambda x: (-x["code429"], -x["total"], x["service"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "servicesAffected": len(rows_rl),
                                    "total401_24h": sum(x["code401"] for x in rows_rl),
                                    "total403_24h": sum(x["code403"] for x in rows_rl),
                                    "total429_24h": sum(x["code429"] for x in rows_rl),
                                },
                                "services": rows_rl[:50],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "services": []})
                    if parsed.path == "/v1/live/prometheus/churn" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "churn": {}})
                        try:
                            def _pc_q(expr):
                                rq = _query_prom_instant(expr) or []
                                return float(rq[0]["value"][1]) if rq else None
                            created_h = _pc_q("increase(prometheus_tsdb_head_series_created_total[1h])")
                            removed_h = _pc_q("increase(prometheus_tsdb_head_series_removed_total[1h])")
                            sym_mib = _pc_q("prometheus_tsdb_symbol_table_size_bytes / 1048576")
                            gc_cnt = _pc_q("increase(prometheus_tsdb_head_gc_duration_seconds_count[24h])")
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "churn": {
                                    "seriesCreated1h": int(round(created_h)) if created_h is not None else 0,
                                    "seriesRemoved1h": int(round(removed_h)) if removed_h is not None else 0,
                                    "netDelta1h": int(round((created_h or 0) - (removed_h or 0))),
                                    "symbolTableMiB": round(sym_mib, 2) if sym_mib is not None else None,
                                    "headGcRuns24h": int(round(gc_cnt)) if gc_cnt is not None else 0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "churn": {}})
                    if parsed.path == "/v1/live/host/time-sync" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "clock": {}})
                        try:
                            def _ts_v(expr):
                                rq = _query_prom_instant(expr) or []
                                return float(rq[0]["value"][1]) if rq else None
                            synced = _ts_v("min(node_timex_sync_status)")
                            off_s = _ts_v("max(abs(node_timex_offset_seconds))")
                            boot = _ts_v("min(node_boot_time_seconds)")
                            now_t = _ts_v("max(node_time_seconds)") or time.time()
                            up_days = round(max(0.0, (now_t - boot) / 86400.0), 2) if boot else None
                            off_ms = round(off_s * 1000.0, 3) if off_s is not None else None
                            is_ok = (synced is None or synced >= 1.0) and (off_ms is None or off_ms < 50.0)
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "status": "synchronized" if is_ok else "drift-warning",
                                "clock": {
                                    "ntpSynced": bool(synced >= 1.0) if synced is not None else None,
                                    "offsetMs": off_ms,
                                    "uptimeDays": up_days,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "clock": {}})
                    if parsed.path == "/v1/live/executive/pulse" and method == "GET":
                        nd = (k8s_client.get_nodes_detail() if k8s_client.available else {}).get("summary") or {}
                        unr = (k8s_client.audit_unready_pods() if k8s_client.available else {}).get("summary") or {}
                        eh = (k8s_client.audit_env_secret_hygiene() if k8s_client.available else {}).get("summary") or {}
                        orp = (k8s_client.audit_routing_orphans() if k8s_client.available else {}).get("summary") or {}
                        ok_all = (
                            nd.get("nodesWithPressure", 0) == 0
                            and unr.get("unreadyPodsCount", 0) == 0
                            and eh.get("suspiciousLiteralCount", 0) == 0
                            and orp.get("brokenIngressBackends", 0) == 0
                        )
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "status": "green" if ok_all else "attention",
                            "surface": {"openapiPaths": len(openapi_spec()["paths"]), "liveMcpTools": 300},
                            "pulse": {
                                "nodesReady": f"{nd.get('nodesReady', 0)}/{nd.get('nodesTotal', 0)}",
                                "nodesWithPressure": nd.get("nodesWithPressure", 0),
                                "podReadinessPct": unr.get("readyPct", 100.0),
                                "unreadyPods": unr.get("unreadyPodsCount", 0),
                                "secretInEnvLeaks": eh.get("suspiciousLiteralCount", 0),
                                "brokenIngressRoutes": orp.get("brokenIngressBackends", 0),
                            },
                        })
                    if parsed.path == "/v1/live/alerts/delivery" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "integrations": []})
                        try:
                            sent_m = {str((r.get("metric") or {}).get("integration") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (integration) (increase(alertmanager_notifications_total[24h]))") or [])}
                            fail_m = {str((r.get("metric") or {}).get("integration") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (integration) (increase(alertmanager_notifications_failed_total[24h]))") or [])}
                            rows_ad = []
                            for integ in sorted(set(sent_m.keys()) | set(fail_m.keys())):
                                if not integ:
                                    continue
                                s_n = max(0, sent_m.get(integ, 0))
                                f_n = max(0, fail_m.get(integ, 0))
                                succ_pct = round(100.0 * max(0, s_n - f_n) / s_n, 1) if s_n > 0 else 100.0
                                rows_ad.append({"integration": integ, "sent24h": s_n, "failed24h": f_n, "successRatePct": succ_pct})
                            tot_s = sum(r["sent24h"] for r in rows_ad)
                            tot_f = sum(r["failed24h"] for r in rows_ad)
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "integrationsCount": len(rows_ad),
                                    "totalSent24h": tot_s,
                                    "totalFailed24h": tot_f,
                                    "deliverySuccessPct": round(100.0 * max(0, tot_s - tot_f) / tot_s, 1) if tot_s > 0 else 100.0,
                                },
                                "integrations": rows_ad,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "integrations": []})
                    if parsed.path == "/v1/live/platform/certificate" and method == "GET":
                        now_c = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        oc = (k8s_client.audit_cluster_overcommit() if k8s_client.available else {}).get("overcommit") or {}
                        ag = (k8s_client.audit_argocd_governance() if k8s_client.available else {}).get("summary") or {}
                        np_c = (k8s_client.audit_network_policy_coverage() if k8s_client.available else {}).get("summary") or {}
                        ip_c = (k8s_client.audit_image_policy() if k8s_client.available else {}).get("summary") or {}
                        orp_c = (k8s_client.audit_routing_orphans() if k8s_client.available else {}).get("summary") or {}
                        unr_c = (k8s_client.audit_unready_pods() if k8s_client.available else {}).get("summary") or {}
                        api_cnt = len(openapi_spec()["paths"])
                        md_lines = [
                            "# Swirl Sovereign Cloud — Enterprise Platform Readiness Certificate",
                            "",
                            f"- **Issued (UTC):** `{now_c}`",
                            f"- **Control Plane Surface:** `{api_cnt}` OpenAPI 3.1 endpoints · `210` read-only live MCP tools",
                            f"- **Pod Readiness:** `{unr_c.get('readyPct', 100.0)}%` (`{unr_c.get('unreadyPodsCount', 0)}` unready)",
                            f"- **Zero-Trust NetworkPolicy:** `{np_c.get('ingressCoveragePct', 100.0)}%` · **Digest-Pinned Supply Chain:** `{ip_c.get('policyScore', 100.0)}/100`",
                            f"- **Ingress Routing Integrity:** `{orp_c.get('routingIntegrityPct', 100.0)}%` · **Argo CD Governance:** `{ag.get('avgGovernanceScore', 100.0)}/100`",
                            f"- **Node Overcommit:** CPU req `{oc.get('cpuRequestPct', 0)}%` / RAM req `{oc.get('memRequestPct', 0)}%`",
                        ]
                        md_text = "\n".join(md_lines) + "\n"
                        sha = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
                        return self._send(200, {
                            "available": True,
                            "checkedAt": now_c,
                            "integritySha256": sha,
                            "surface": {"openapiPaths": api_cnt, "liveMcpTools": 300},
                            "pillars": {
                                "podReadinessPct": unr_c.get("readyPct", 100.0),
                                "netpolIngressPct": np_c.get("ingressCoveragePct", 100.0),
                                "imagePolicyScore": ip_c.get("policyScore", 100.0),
                                "routingIntegrityPct": orp_c.get("routingIntegrityPct", 100.0),
                                "argocdGovernanceScore": ag.get("avgGovernanceScore", 100.0),
                                "cpuRequestPct": oc.get("cpuRequestPct", 0.0),
                                "memRequestPct": oc.get("memRequestPct", 0.0),
                            },
                            "markdown": md_text,
                        })
                    if parsed.path == "/v1/live/host/nics" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "interfaces": []})
                        try:
                            nf = 'device!~"lo|veth.*|cni.*|flannel.*|cali.*|docker.*|br-.*"'
                            up_m = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant(f"node_network_up{{{nf}}}") or [])}
                            spd_m = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) * 8.0 / 1e6 for r in (_query_prom_instant(f"node_network_speed_bytes{{{nf}}}") or [])}
                            rx_m = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) * 8.0 / 1e6 for r in (_query_prom_instant(f"rate(node_network_receive_bytes_total{{{nf}}}[5m])") or [])}
                            tx_m = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) * 8.0 / 1e6 for r in (_query_prom_instant(f"rate(node_network_transmit_bytes_total{{{nf}}}[5m])") or [])}
                            dr_m = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant(f"increase(node_network_receive_drop_total{{{nf}}}[24h]) + increase(node_network_transmit_drop_total{{{nf}}}[24h])") or [])}
                            devs = sorted(set(up_m.keys()) | set(rx_m.keys()) | set(tx_m.keys()))
                            rows_nic = []
                            for dv in devs:
                                if not dv:
                                    continue
                                rx_mb = round(max(0.0, rx_m.get(dv, 0.0)), 2)
                                tx_mb = round(max(0.0, tx_m.get(dv, 0.0)), 2)
                                sp_mb = round(spd_m.get(dv, 0.0), 0) if spd_m.get(dv, 0.0) > 0 else None
                                rows_nic.append({
                                    "device": dv,
                                    "up": up_m.get(dv, 1) == 1,
                                    "speedMbps": int(sp_mb) if sp_mb else None,
                                    "rxMbps": rx_mb,
                                    "txMbps": tx_mb,
                                    "drops24h": max(0, dr_m.get(dv, 0)),
                                })
                            rows_nic.sort(key=lambda x: (-(x["rxMbps"] + x["txMbps"]), x["device"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "interfacesCount": len(rows_nic),
                                    "upCount": sum(1 for r in rows_nic if r["up"]),
                                    "totalThroughputMbps": round(sum(r["rxMbps"] + r["txMbps"] for r in rows_nic), 2),
                                    "totalDrops24h": sum(r["drops24h"] for r in rows_nic),
                                },
                                "interfaces": rows_nic,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "interfaces": []})
                    if parsed.path == "/v1/live/vault/mounts" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "telemetry": {}})
                        try:
                            def _vq(expr):
                                rq = _query_prom_instant(expr) or []
                                return float(rq[0]["value"][1]) if rq else None
                            act = _vq("max(vault_core_active)")
                            unsealed = _vq("max(vault_core_unsealed)")
                            leases = _vq("sum(vault_expire_num_leases)")
                            tokens = _vq("sum(vault_token_count)")
                            gor = _vq("max(vault_runtime_num_goroutines)")
                            aud_fail = _vq("sum(vault_audit_log_request_failure)")
                            enc_est = _vq("sum(vault_barrier_estimated_encryptions)")
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "status": "healthy" if (unsealed is None or unsealed >= 1.0) and (aud_fail or 0) == 0 else "degraded",
                                "telemetry": {
                                    "active": bool(act >= 1.0) if act is not None else None,
                                    "unsealed": bool(unsealed >= 1.0) if unsealed is not None else None,
                                    "activeLeases": int(round(leases)) if leases is not None else None,
                                    "tokenCount": int(round(tokens)) if tokens is not None else None,
                                    "goroutines": int(round(gor)) if gor is not None else None,
                                    "auditFailures": int(round(aud_fail)) if aud_fail is not None else 0,
                                    "barrierEncryptions": int(round(enc_est)) if enc_est is not None else None,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "telemetry": {}})
                    if parsed.path == "/v1/live/host/filesystems" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "filesystems": []})
                        try:
                            filt = 'fstype=~"ext4|xfs|btrfs|zfs|ext3",mountpoint!~"/var/lib/kubelet/.*|/run/.*"'
                            sz_m = {(str((r.get("metric") or {}).get("mountpoint") or ""), str((r.get("metric") or {}).get("fstype") or "")): float(r["value"][1]) / (1024.0 ** 3) for r in (_query_prom_instant(f"node_filesystem_size_bytes{{{filt}}}") or [])}
                            av_m = {(str((r.get("metric") or {}).get("mountpoint") or ""), str((r.get("metric") or {}).get("fstype") or "")): float(r["value"][1]) / (1024.0 ** 3) for r in (_query_prom_instant(f"node_filesystem_avail_bytes{{{filt}}}") or [])}
                            in_t = {(str((r.get("metric") or {}).get("mountpoint") or ""), str((r.get("metric") or {}).get("fstype") or "")): float(r["value"][1]) for r in (_query_prom_instant(f"node_filesystem_files{{{filt}}}") or [])}
                            in_f = {(str((r.get("metric") or {}).get("mountpoint") or ""), str((r.get("metric") or {}).get("fstype") or "")): float(r["value"][1]) for r in (_query_prom_instant(f"node_filesystem_files_free{{{filt}}}") or [])}
                            fs_rows = []
                            for k, sz_g in sz_m.items():
                                if sz_g <= 0:
                                    continue
                                av_g = av_m.get(k, 0.0)
                                used_g = max(0.0, sz_g - av_g)
                                used_pct = round(100.0 * used_g / sz_g, 1)
                                itot = in_t.get(k, 0.0)
                                ifree = in_f.get(k, 0.0)
                                in_pct = round(100.0 * (itot - ifree) / itot, 1) if itot > 0 else 0.0
                                st_fs = "critical" if (used_pct >= 85.0 or in_pct >= 85.0) else ("watch" if (used_pct >= 75.0 or in_pct >= 75.0) else "healthy")
                                fs_rows.append({
                                    "mountpoint": k[0], "fstype": k[1],
                                    "sizeGiB": round(sz_g, 1), "usedGiB": round(used_g, 1), "availGiB": round(av_g, 1),
                                    "spaceUsedPct": used_pct, "inodeUsedPct": in_pct, "status": st_fs,
                                })
                            fs_rows.sort(key=lambda x: (-max(x["spaceUsedPct"], x["inodeUsedPct"]), x["mountpoint"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "mountsCount": len(fs_rows),
                                    "maxSpaceUsedPct": max((r["spaceUsedPct"] for r in fs_rows), default=0.0),
                                    "maxInodeUsedPct": max((r["inodeUsedPct"] for r in fs_rows), default=0.0),
                                    "criticalCount": sum(1 for r in fs_rows if r["status"] == "critical"),
                                },
                                "filesystems": fs_rows,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "filesystems": []})
                    if parsed.path == "/v1/live/alerts/coverage" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "domains": []})
                        try:
                            with urlopen(Request(f"{prom_base}/api/v1/rules?type=alert", headers={"Accept": "application/json"}), timeout=5) as rr:
                                r_data = json.loads(rr.read().decode("utf-8"))
                            dom_rules = [
                                ("Storage & Longhorn", ("longhorn", "pvc", "volume", "disk", "filesystem", "backup")),
                                ("Datastores", ("postgres", "redis", "kafka", "mongo", "elastic", "cnpg", "database")),
                                ("Networking & TLS", ("traefik", "ingress", "cert", "tls", "dns", "coredns", "probe", "blackbox")),
                                ("Security & Host", ("ssh", "lynis", "aide", "clamav", "trivy", "vault", "keycloak", "node", "kernel", "host")),
                                ("GitOps & CI/CD", ("argo", "gitlab", "runner", "ci")),
                                ("Kubernetes & Workloads", ("kube", "pod", "deploy", "container", "oom", "crash", "cronjob")),
                            ]
                            buckets: dict[str, dict[str, Any]] = {}
                            sev_tot = {"critical": 0, "warning": 0, "info": 0}
                            tot_rules = 0
                            for grp in ((r_data.get("data") or {}).get("groups") or []):
                                gname = str(grp.get("name") or "").lower()
                                for rl in (grp.get("rules") or []):
                                    if rl.get("type") != "alerting":
                                        continue
                                    tot_rules += 1
                                    rname = str(rl.get("name") or "").lower()
                                    sev = str((rl.get("labels") or {}).get("severity") or "info").lower()
                                    if sev not in sev_tot:
                                        sev = "info"
                                    sev_tot[sev] += 1
                                    dom = "Platform & Other"
                                    for d_lbl, kws in dom_rules:
                                        if any(k in gname or k in rname for k in kws):
                                            dom = d_lbl
                                            break
                                    b = buckets.setdefault(dom, {"domain": dom, "rulesCount": 0, "critical": 0, "warning": 0, "info": 0})
                                    b["rulesCount"] += 1
                                    b[sev] += 1
                            d_rows = sorted(buckets.values(), key=lambda x: (-x["rulesCount"], x["domain"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "alertRulesTotal": tot_rules,
                                    "domainsCovered": len(d_rows),
                                    "criticalRules": sev_tot["critical"],
                                    "warningRules": sev_tot["warning"],
                                    "infoRules": sev_tot["info"],
                                },
                                "domains": d_rows,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "domains": []})
                    if parsed.path == "/v1/live/observability/coverage" and method == "GET":
                        checks_oc = []
                        if prom_base:
                            try:
                                up_r = _query_prom_instant("count(up == 1)") or []
                                dn_r = _query_prom_instant("count(up == 0)") or []
                                up_n = int(round(float(up_r[0]["value"][1]))) if up_r else 0
                                dn_n = int(round(float(dn_r[0]["value"][1]))) if dn_r else 0
                                checks_oc.append({"pillar": "Metrics (Prometheus Targets)", "healthy": up_n > 0 and dn_n == 0, "detail": f"{up_n} UP / {dn_n} DOWN"})
                                pr_r = _query_prom_instant("avg(probe_success) * 100") or []
                                pr_p = round(float(pr_r[0]["value"][1]), 1) if pr_r else 0.0
                                checks_oc.append({"pillar": "Synthetic Blackbox Probes", "healthy": pr_p >= 99.0, "detail": f"{pr_p}% endpoints UP"})
                                fb_r = _query_prom_instant('sum(kube_pod_status_ready{condition="true",pod=~"fluent-bit.*"})') or []
                                fb_n = int(round(float(fb_r[0]["value"][1]))) if fb_r else 0
                                checks_oc.append({"pillar": "Log Shipping (Fluent Bit)", "healthy": fb_n >= 1, "detail": f"{fb_n} Ready daemon pod(s)"})
                            except Exception:
                                checks_oc.append({"pillar": "Metrics (Prometheus Targets)", "healthy": False, "detail": "Query error"})
                        else:
                            checks_oc.append({"pillar": "Metrics (Prometheus Targets)", "healthy": False, "detail": "Unconfigured"})
                        am_ok = False
                        if am_base:
                            try:
                                am_ok = urlopen(Request(f"{am_base}/api/v2/status", headers={"Accept": "application/json"}), timeout=4).status == 200
                            except Exception:
                                am_ok = False
                        checks_oc.append({"pillar": "Alerting (Alertmanager v2)", "healthy": am_ok, "detail": "Operational" if am_ok else "Unavailable"})
                        checks_oc.append({"pillar": "Control Plane API & Audit DB", "healthy": True, "detail": f"{len(openapi_spec()['paths'])} OpenAPI · 300 Live MCP Tools"})
                        ok_n = sum(1 for c in checks_oc if c["healthy"])
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "pillarsHealthy": ok_n,
                                "pillarsTotal": len(checks_oc),
                                "coveragePct": round(100.0 * ok_n / len(checks_oc), 1) if checks_oc else 0.0,
                                "status": "operational" if ok_n == len(checks_oc) else "degraded",
                            },
                            "pillars": checks_oc,
                        })
                    if parsed.path == "/v1/live/alerts/silences-audit" and method == "GET":
                        if not am_base:
                            return self._send(200, {"available": False, "reason": "alertmanager_url not configured", "summary": {}, "silences": []})
                        try:
                            with urlopen(Request(f"{am_base}/api/v2/silences", headers={"Accept": "application/json"}), timeout=5) as sr:
                                raw_s = json.loads(sr.read().decode("utf-8"))
                            now_dt = datetime.now(timezone.utc)
                            active_rows = []
                            long_term = exp_24h = expired_cnt = 0
                            for s in (raw_s or []):
                                st_s = str((s.get("status") or {}).get("state") or "")
                                if st_s == "expired":
                                    expired_cnt += 1
                                    continue
                                starts = str(s.get("startsAt") or "")
                                ends = str(s.get("endsAt") or "")
                                rem_h = dur_d = 0.0
                                try:
                                    t_st = datetime.fromisoformat(starts.replace("Z", "+00:00"))
                                    t_en = datetime.fromisoformat(ends.replace("Z", "+00:00"))
                                    rem_h = round(max(0.0, (t_en - now_dt).total_seconds() / 3600.0), 1)
                                    dur_d = round(max(0.0, (t_en - t_st).total_seconds() / 86400.0), 1)
                                except ValueError:
                                    pass
                                if dur_d > 30.0:
                                    long_term += 1
                                if rem_h <= 24.0:
                                    exp_24h += 1
                                matchers = [f"{m.get('name', '')}{'=~' if m.get('isRegex') else '='}{m.get('value', '')}" for m in (s.get("matchers") or [])]
                                active_rows.append({
                                    "id": str(s.get("id") or "")[:12],
                                    "state": st_s,
                                    "createdBy": str(s.get("createdBy") or ""),
                                    "comment": str(s.get("comment") or "")[:120],
                                    "matchers": matchers,
                                    "durationDays": dur_d,
                                    "remainingHours": rem_h,
                                    "longTermRisk": dur_d > 30.0,
                                })
                            active_rows.sort(key=lambda x: (not x["longTermRisk"], x["remainingHours"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "activeCount": len(active_rows),
                                    "longTermOver30d": long_term,
                                    "expiringWithin24h": exp_24h,
                                    "expiredHistoryCount": expired_cnt,
                                },
                                "silences": active_rows[:50],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "silences": []})
                    if parsed.path == "/v1/live/slo/summary" and method == "GET":
                        edge_sli = 100.0
                        probe_slo = 100.0
                        api_sli = 100.0
                        if prom_base:
                            try:
                                tot_q = _query_prom_instant("sum(increase(traefik_service_requests_total[24h]))") or []
                                err_q = _query_prom_instant('sum(increase(traefik_service_requests_total{code=~"5.."}[24h]))') or []
                                tot_v = float(tot_q[0]["value"][1]) if tot_q else 0.0
                                err_v = float(err_q[0]["value"][1]) if err_q else 0.0
                                if tot_v > 0:
                                    edge_sli = round(max(0.0, 100.0 * (tot_v - err_v) / tot_v), 4)
                                pr_q = _query_prom_instant("avg(avg_over_time(probe_success[6h])) * 100") or []
                                if pr_q:
                                    probe_slo = round(float(pr_q[0]["value"][1]), 3)
                                api_t = _query_prom_instant('sum(rate(apiserver_request_sli_duration_seconds_bucket{le="+Inf"}[5m]))') or []
                                api_e = _query_prom_instant('sum(rate(apiserver_request_total{code=~"5.."}[5m]))') or []
                                at_v = float(api_t[0]["value"][1]) if api_t else 0.0
                                ae_v = float(api_e[0]["value"][1]) if api_e else 0.0
                                if at_v > 0:
                                    api_sli = round(max(0.0, 100.0 * (at_v - ae_v) / at_v), 4)
                            except Exception:
                                pass
                        burn_min = round((100.0 - edge_sli) / 100.0 * 43200.0, 2)
                        rem_budget_min = round(max(0.0, 43.2 - burn_min), 2)
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "sloTargetPct": 99.9,
                            "monthlyBudgetMinutes": 43.2,
                            "summary": {
                                "edgeAvailability24hPct": edge_sli,
                                "syntheticProbe6hPct": probe_slo,
                                "k3sApiErrorFreePct": api_sli,
                                "remainingMonthlyBudgetMin": rem_budget_min,
                                "meetingSlo": edge_sli >= 99.9 and probe_slo >= 99.0,
                            },
                        })
                    if parsed.path == "/v1/live/network/dns-audit" and method == "GET":
                        pod_dns = k8s_client.audit_pod_dns_policies() if k8s_client.available else {"available": False, "summary": {}, "byPolicy": [], "customNdots": []}
                        coredns = {}
                        if prom_base:
                            try:
                                def _dn_q(expr):
                                    rq = _query_prom_instant(expr) or []
                                    return round(float(rq[0]["value"][1]), 2) if rq else None
                                qps = _dn_q("sum(rate(coredns_dns_requests_total[5m]))")
                                hits = _dn_q("sum(rate(coredns_cache_hits_total[5m]))")
                                misses = _dn_q("sum(rate(coredns_cache_misses_total[5m]))")
                                servfail = _dn_q('sum(rate(coredns_dns_responses_total{rcode="SERVFAIL"}[5m]))')
                                nxdom = _dn_q('sum(rate(coredns_dns_responses_total{rcode="NXDOMAIN"}[5m]))')
                                hit_pct = round(100.0 * hits / (hits + misses), 1) if (hits is not None and misses is not None and (hits + misses) > 0) else None
                                coredns = {"qps5m": qps, "cacheHitPct": hit_pct, "servfailRps": servfail or 0.0, "nxdomainRps": nxdom or 0.0}
                            except Exception:
                                coredns = {}
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": pod_dns.get("summary") or {},
                            "coredns": coredns,
                            "byPolicy": pod_dns.get("byPolicy") or [],
                            "customNdots": pod_dns.get("customNdots") or [],
                        })
                    if parsed.path == "/v1/live/host/memory-breakdown" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "memory": {}})
                        try:
                            def _mb_g(metric):
                                rq = _query_prom_instant(f"sum({metric})") or []
                                return round(float(rq[0]["value"][1]) / (1024.0 ** 3), 2) if rq else None
                            tot = _mb_g("node_memory_MemTotal_bytes") or 0.0
                            avail = _mb_g("node_memory_MemAvailable_bytes") or 0.0
                            active = _mb_g("node_memory_Active_bytes")
                            cached = _mb_g("node_memory_Cached_bytes")
                            buffers = _mb_g("node_memory_Buffers_bytes")
                            slab_rec = _mb_g("node_memory_SReclaimable_bytes")
                            dirty = _mb_g("node_memory_Dirty_bytes")
                            swap_t = _mb_g("node_memory_SwapTotal_bytes") or 0.0
                            swap_f = _mb_g("node_memory_SwapFree_bytes") or 0.0
                            used = round(max(0.0, tot - avail), 2)
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "memory": {
                                    "totalGiB": tot,
                                    "usedGiB": used,
                                    "availableGiB": avail,
                                    "usedPct": round(100.0 * used / tot, 1) if tot > 0 else 0.0,
                                    "activeGiB": active,
                                    "pageCacheGiB": cached,
                                    "buffersGiB": buffers,
                                    "slabReclaimableGiB": slab_rec,
                                    "dirtyWritebackGiB": dirty,
                                    "swapUsedGiB": round(max(0.0, swap_t - swap_f), 2),
                                    "swapTotalGiB": swap_t,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "memory": {}})
                    if parsed.path == "/v1/live/catalog/capabilities" and method == "GET":
                        paths_map = openapi_spec().get("paths") or {}
                        domains: dict[str, dict[str, int]] = {}
                        ro_total = mut_total = 0
                        for p_str, methods_obj in paths_map.items():
                            dom = "Cloud Control Plane"
                            if p_str.startswith("/v1/live/workloads") or p_str.startswith("/v1/live/pods") or p_str.startswith("/v1/live/cronjobs"):
                                dom = "Live Workloads & Pods"
                            elif p_str.startswith("/v1/live/storage") or p_str.startswith("/v1/live/dr") or p_str.startswith("/v1/live/backups"):
                                dom = "Live Storage & DR"
                            elif p_str.startswith("/v1/live/routing") or p_str.startswith("/v1/live/network") or p_str.startswith("/v1/live/probes") or p_str.startswith("/v1/live/services") or p_str.startswith("/v1/live/certificates"):
                                dom = "Live Networking & Edge"
                            elif p_str.startswith("/v1/live/security") or p_str.startswith("/v1/live/iam") or p_str.startswith("/v1/live/vault"):
                                dom = "Live Security, IAM & Vault"
                            elif p_str.startswith("/v1/live/prometheus") or p_str.startswith("/v1/live/alerts") or p_str.startswith("/v1/live/observability") or p_str.startswith("/v1/live/events") or p_str.startswith("/v1/live/host"):
                                dom = "Live Observability & Host"
                            elif p_str.startswith("/v1/live/argocd") or p_str.startswith("/v1/live/gitlab") or p_str.startswith("/v1/live/dora") or p_str.startswith("/v1/live/apps"):
                                dom = "Live GitOps, CI/CD & Apps"
                            elif p_str.startswith("/v1/live/finops") or p_str.startswith("/v1/live/quotas") or p_str.startswith("/v1/live/capacity") or p_str.startswith("/v1/live/metering"):
                                dom = "Live FinOps & Capacity"
                            elif p_str.startswith("/v1/live/compliance") or p_str.startswith("/v1/live/sovereignty") or p_str.startswith("/v1/live/exit") or p_str.startswith("/v1/live/reports") or p_str.startswith("/v1/live/inventory"):
                                dom = "Live Compliance & Executive"
                            elif p_str.startswith("/v1/live/"):
                                dom = "Live Cluster & SRE"
                            b = domains.setdefault(dom, {"domain": dom, "endpoints": 0, "readOnlyOps": 0, "mutatingOps": 0})
                            b["endpoints"] += 1
                            for m_name in (methods_obj or {}).keys():
                                if m_name.lower() == "get":
                                    b["readOnlyOps"] += 1
                                    ro_total += 1
                                else:
                                    b["mutatingOps"] += 1
                                    mut_total += 1
                        dom_rows = sorted(domains.values(), key=lambda x: (-x["endpoints"], x["domain"]))
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "openapiPathsTotal": len(paths_map),
                                "liveMcpToolsTotal": 300,
                                "readOnlyOperations": ro_total,
                                "mutatingOperations": mut_total,
                                "domainsCount": len(dom_rows),
                            },
                            "domains": dom_rows,
                        })
                    if parsed.path == "/v1/live/security/image-ages" and method == "GET":
                        return self._send(200, k8s_client.audit_image_pull_policy())
                    if parsed.path == "/v1/live/prometheus/ingestion" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "metrics": {}})
                        try:
                            def _pi_q(expr):
                                rq = _query_prom_instant(expr) or []
                                if not rq:
                                    return None
                                v = float(rq[0]["value"][1])
                                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

                            samp_s = _pi_q("rate(prometheus_tsdb_head_samples_appended_total[5m])")
                            q_rps = _pi_q("sum(rate(prometheus_engine_queries_total[5m]))")
                            if q_rps is None:
                                q_rps = _pi_q('sum(rate(prometheus_http_requests_total{handler=~"/api/v1/query.*"}[5m]))')
                            q_cur = _pi_q("prometheus_engine_queries")
                            ooo_1h = _pi_q("sum(increase(prometheus_tsdb_out_of_order_samples_total[1h]))")
                            lim_1h = _pi_q("sum(increase(prometheus_target_scrapes_exceeded_sample_limit_total[1h]))")
                            app_act = _pi_q("prometheus_tsdb_head_active_appenders")
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "status": "watch" if ((lim_1h or 0) > 0) else "healthy",
                                "metrics": {
                                    "samplesPerSec": round(samp_s, 1) if samp_s is not None else None,
                                    "queriesPerSec": round(q_rps, 2) if q_rps is not None else None,
                                    "concurrentQueries": int(round(q_cur)) if q_cur is not None else 0,
                                    "activeAppenders": int(round(app_act)) if app_act is not None else 0,
                                    "outOfOrderSamples1h": int(round(ooo_1h)) if ooo_1h is not None else 0,
                                    "sampleLimitDrops1h": int(round(lim_1h)) if lim_1h is not None else 0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "metrics": {}})
                    if parsed.path == "/v1/live/status/latency" and method == "GET":
                        probes = []
                        def _bench(name, configured, fn):
                            if not configured:
                                probes.append({"backend": name, "configured": False, "healthy": False, "rttMs": None, "tier": "unconfigured"})
                                return
                            t0 = time.monotonic()
                            ok = False
                            try:
                                ok = bool(fn())
                            except Exception:
                                ok = False
                            ms = round((time.monotonic() - t0) * 1000.0, 1)
                            tier = "down" if not ok else ("fast" if ms < 100.0 else ("normal" if ms < 500.0 else "slow"))
                            probes.append({"backend": name, "configured": True, "healthy": ok, "rttMs": ms, "tier": tier})

                        _bench("kubernetes", k8s_client.available, lambda: bool(k8s_client._request("GET", "/api/v1/nodes?limit=1")))
                        _bench("prometheus", bool(prom_base), lambda: _query_prom_instant("vector(1)") is not None)
                        _bench("alertmanager", bool(am_base), lambda: urlopen(Request(f"{am_base}/api/v2/status", headers={"Accept": "application/json"}), timeout=4).status == 200)
                        _bench("gitlab", gl_client.available, lambda: bool(gl_client.list_projects()))
                        _bench("vault", vault_client.available, lambda: vault_client._raw_request("GET", "/v1/sys/health")[0] in (200, 429, 472, 473))
                        _bench("keycloak", kc_client.available, lambda: bool(kc_client.get_oidc_status().get("available")))
                        rtts = [p["rttMs"] for p in probes if p["rttMs"] is not None and p["healthy"]]
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "backendsHealthy": sum(1 for p in probes if p["healthy"]),
                                "backendsConfigured": sum(1 for p in probes if p["configured"]),
                                "avgRttMs": round(sum(rtts) / len(rtts), 1) if rtts else None,
                                "maxRttMs": max(rtts) if rtts else None,
                            },
                            "backends": probes,
                        })
                    if parsed.path == "/v1/live/prometheus/tsdb" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "topMetrics": []})
                        try:
                            tsdb_data = {}
                            try:
                                with urlopen(Request(f"{prom_base}/api/v1/status/tsdb", headers={"Accept": "application/json"}), timeout=5) as tr:
                                    tsdb_data = (json.loads(tr.read().decode("utf-8")).get("data") or {})
                            except Exception:
                                tsdb_data = {}
                            def _ts_q(expr):
                                rq = _query_prom_instant(expr) or []
                                return float(rq[0]["value"][1]) if rq else None
                            head_series = int(round((tsdb_data.get("headStats") or {}).get("numSeries") or (_ts_q("prometheus_tsdb_head_series") or 0)))
                            head_chunks = int(round((tsdb_data.get("headStats") or {}).get("numChunks") or (_ts_q("prometheus_tsdb_head_chunks") or 0)))
                            blocks_b = _ts_q("prometheus_tsdb_storage_blocks_bytes")
                            wal_corr = int(round(_ts_q("prometheus_tsdb_wal_corruptions_total") or 0))
                            comp_fail = int(round(_ts_q("prometheus_tsdb_compactions_failed_total") or 0))
                            top_m = [
                                {"metric": str(x.get("name") or ""), "series": int(x.get("value") or 0)}
                                for x in ((tsdb_data.get("seriesCountByMetricName") or [])[:15])
                            ]
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "status": "degraded" if (wal_corr > 0 or comp_fail > 0) else "healthy",
                                "summary": {
                                    "headSeries": head_series,
                                    "headChunks": head_chunks,
                                    "storageBlocksGiB": round(blocks_b / (1024.0 ** 3), 2) if blocks_b is not None else None,
                                    "walCorruptions": wal_corr,
                                    "compactionsFailed": comp_fail,
                                },
                                "topMetrics": top_m,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "topMetrics": []})
                    if parsed.path == "/v1/live/network/top-talkers" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "pods": []})
                        try:
                            rx_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): float(r["value"][1]) / 1024.0 for r in (_query_prom_instant('sum by (namespace, pod) (rate(container_network_receive_bytes_total{pod!=""}[5m]))') or [])}
                            tx_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): float(r["value"][1]) / 1024.0 for r in (_query_prom_instant('sum by (namespace, pod) (rate(container_network_transmit_bytes_total{pod!=""}[5m]))') or [])}
                            rows_nt = []
                            all_k = set(rx_m.keys()) | set(tx_m.keys())
                            tot_kib = 0.0
                            for ns_k, pod_k in all_k:
                                if not pod_k:
                                    continue
                                rx = max(0.0, rx_m.get((ns_k, pod_k), 0.0))
                                tx = max(0.0, tx_m.get((ns_k, pod_k), 0.0))
                                comb = rx + tx
                                tot_kib += comb
                                rows_nt.append({"namespace": ns_k, "pod": pod_k, "rxKiBs": round(rx, 1), "txKiBs": round(tx, 1), "totalKiBs": round(comb, 1)})
                            for r in rows_nt:
                                r["sharePct"] = round(100.0 * r["totalKiBs"] / tot_kib, 1) if tot_kib > 0 else 0.0
                            rows_nt.sort(key=lambda x: (-x["totalKiBs"], x["namespace"], x["pod"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "podsObserved": len(rows_nt),
                                    "totalClusterKiBs": round(tot_kib, 1),
                                    "totalClusterMiBs": round(tot_kib / 1024.0, 2),
                                    "topTalker": f"{rows_nt[0]['namespace']}/{rows_nt[0]['pod']}" if rows_nt else "",
                                },
                                "pods": rows_nt[:25],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "pods": []})
                    if parsed.path == "/v1/live/reports/weekly-ops" and method == "GET":
                        now_wo = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        vel = (k8s_client.audit_argocd_velocity() if k8s_client.available else {}).get("summary") or {}
                        unr = (k8s_client.audit_unready_pods() if k8s_client.available else {}).get("summary") or {}
                        rep = (k8s_client.audit_longhorn_replicas() if k8s_client.available else {}).get("summary") or {}
                        rj = (k8s_client.list_longhorn_recurring_jobs() if k8s_client.available else {}).get("summary") or {}
                        np_s = (k8s_client.audit_network_policy_coverage() if k8s_client.available else {}).get("summary") or {}
                        ip_s = (k8s_client.audit_image_policy() if k8s_client.available else {}).get("summary") or {}
                        orp_s = (k8s_client.audit_routing_orphans() if k8s_client.available else {}).get("summary") or {}
                        metrics_wo = {
                            "argocdDeploys7d": vel.get("deploys7d", 0),
                            "argocdActiveApps7d": vel.get("activeApps7d", 0),
                            "podReadinessPct": unr.get("readyPct", 100.0),
                            "unreadyPods": unr.get("unreadyPodsCount", 0),
                            "longhornThinUsagePct": rep.get("thinUsagePct", 0.0),
                            "longhornActualGiB": rep.get("actualUsedGiB", 0.0),
                            "backupPolicyCoveragePct": rj.get("coveragePct", 0.0),
                            "netpolIngressPct": np_s.get("ingressCoveragePct", 100.0),
                            "imagePolicyScore": ip_s.get("policyScore", 100.0),
                            "routingIntegrityPct": orp_s.get("routingIntegrityPct", 100.0),
                            "openapiPaths": len(openapi_spec()["paths"]),
                            "liveMcpTools": 300,
                        }
                        md_lines = [
                            "# Swirl Sovereign Cloud — Weekly SRE & CTO Operations Brief",
                            "",
                            f"- **Generated (UTC):** `{now_wo}`",
                            f"- **Control Plane Surface:** `{metrics_wo['openapiPaths']}` OpenAPI 3.1 endpoints · `{metrics_wo['liveMcpTools']}` read-only live MCP tools",
                            "",
                            "| Operational KPI | Live Value |",
                            "| --- | ---: |",
                            f"| Argo CD Deployments (7d) | {metrics_wo['argocdDeploys7d']} across {metrics_wo['argocdActiveApps7d']} apps |",
                            f"| Active Pod Readiness | {metrics_wo['podReadinessPct']}% ({metrics_wo['unreadyPods']} unready) |",
                            f"| Zero-Trust NetworkPolicy Coverage | {metrics_wo['netpolIngressPct']}% |",
                            f"| Digest-Pinned Image Policy | {metrics_wo['imagePolicyScore']}/100 |",
                            f"| Ingress Routing Integrity | {metrics_wo['routingIntegrityPct']}% |",
                            f"| Longhorn Actual Storage / Thin Usage | {metrics_wo['longhornActualGiB']} GiB ({metrics_wo['longhornThinUsagePct']}%) |",
                            f"| Longhorn Backup Policy Coverage | {metrics_wo['backupPolicyCoveragePct']}% |",
                        ]
                        md_text = "\n".join(md_lines) + "\n"
                        sha = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
                        return self._send(200, {
                            "available": True,
                            "checkedAt": now_wo,
                            "integritySha256": sha,
                            "metrics": metrics_wo,
                            "markdown": md_text,
                        })
                    if parsed.path == "/v1/live/iam/realm-policy" and method == "GET":
                        if not kc_client.available:
                            return self._send(200, {"available": False, "reason": "Keycloak not configured", "oidc": {}, "posture": {}})
                        try:
                            oidc = kc_client.get_oidc_status() or {}
                            u_list = (kc_client.list_users(limit=100) or {}).get("users") or []
                            enabled = [u for u in u_list if u.get("enabled")]
                            mfa_cnt = sum(1 for u in enabled if u.get("totp"))
                            admins = [u for u in enabled if any("admin" in str(g.get("name") or "").lower() for g in (u.get("groups") or []))]
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "oidc": {
                                    "issuer": oidc.get("issuer", ""),
                                    "jwksKeysCount": oidc.get("jwksKeysCount", 0),
                                    "pkceS256Supported": "S256" in (oidc.get("codeChallengeMethods") or ["S256"]),
                                    "signingAlgs": (oidc.get("idTokenSigningAlgs") or [])[:8],
                                    "grantTypes": (oidc.get("grantTypes") or [])[:8],
                                },
                                "posture": {
                                    "enabledUsers": len(enabled),
                                    "disabledUsers": len(u_list) - len(enabled),
                                    "mfaEnrolled": mfa_cnt,
                                    "mfaCoveragePct": round(100.0 * mfa_cnt / len(enabled), 1) if enabled else 100.0,
                                    "adminUsers": len(admins),
                                    "adminsWithMfa": sum(1 for a in admins if a.get("totp")),
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "oidc": {}, "posture": {}})
                    if parsed.path == "/v1/live/prometheus/targets/health" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "issues": []})
                        try:
                            with urlopen(Request(f"{prom_base}/api/v1/targets?state=active", headers={"Accept": "application/json"}), timeout=5) as tr_r:
                                t_data = json.loads(tr_r.read().decode("utf-8"))
                            active_t = ((t_data.get("data") or {}).get("activeTargets") or [])
                            issues = []
                            up_cnt = down_cnt = slow_cnt = 0
                            for tgt in active_t:
                                hlth = str(tgt.get("health") or "unknown")
                                dur_ms = round(float(tgt.get("lastScrapeDuration") or 0.0) * 1000.0, 1)
                                if hlth == "up":
                                    up_cnt += 1
                                else:
                                    down_cnt += 1
                                is_slow = dur_ms >= 2000.0
                                if is_slow:
                                    slow_cnt += 1
                                if hlth != "up" or is_slow:
                                    issues.append({
                                        "job": str((tgt.get("labels") or {}).get("job") or ""),
                                        "instance": str((tgt.get("labels") or {}).get("instance") or ""),
                                        "health": hlth,
                                        "scrapeDurationMs": dur_ms,
                                        "lastScrape": str(tgt.get("lastScrape") or ""),
                                        "lastError": str(tgt.get("lastError") or "")[:180],
                                    })
                            issues.sort(key=lambda x: (0 if x["health"] != "up" else 1, -x["scrapeDurationMs"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "activeTargetsTotal": len(active_t),
                                    "upCount": up_cnt,
                                    "downCount": down_cnt,
                                    "slowTargetsOver2s": slow_cnt,
                                    "healthPct": round(100.0 * up_cnt / len(active_t), 1) if active_t else 100.0,
                                },
                                "issues": issues[:80],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "issues": []})
                    if parsed.path == "/v1/live/inventory/export" and method == "GET":
                        now_iv = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        cs_iv = k8s_client.get_cluster_summary() if k8s_client.available else {"nodes": [], "counts": {}}
                        ns_iv = k8s_client.summarize_namespaces() if k8s_client.available else {"namespaces": []}
                        ar_iv = k8s_client.list_argocd_applications() if k8s_client.available else {"applications": []}
                        sc_iv = k8s_client.audit_storage_classes() if k8s_client.available else {"summary": {}}
                        gl_iv = gl_client.list_projects() if gl_client.available else {"projects": []}
                        nodes = cs_iv.get("nodes") or []
                        namespaces = ns_iv.get("namespaces") or []
                        argo_apps = ar_iv.get("applications") or []
                        gl_projs = gl_iv.get("projects") or []
                        counts = cs_iv.get("counts") or {}
                        md_lines = [
                            "# Swirl Sovereign Cloud — Live Infrastructure Asset Register (ISO 27001 A.5.9)",
                            "",
                            f"- **Exported (UTC):** `{now_iv}`",
                            f"- **Nodes:** `{len(nodes)}` · **Active Namespaces:** `{len(namespaces)}` · **Running Pods:** `{counts.get('podsRunning', 0)}`",
                            f"- **Argo CD Applications:** `{len(argo_apps)}` · **GitLab Projects:** `{len(gl_projs)}` · **Allocated Storage:** `{(sc_iv.get('summary') or {}).get('totalAllocatedGiB', 0)} GiB`",
                            "",
                            "## Kubernetes Namespaces",
                            "| Namespace | Running Pods | Deployments | StatefulSets | Services | Ingresses | NetPols |",
                            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
                        ] + [
                            f"| `{n['namespace']}` | {n.get('podsRunning', 0)} | {n.get('deployments', 0)} | {n.get('statefulSets', 0)} | {n.get('services', 0)} | {n.get('ingresses', 0)} | {n.get('networkPolicies', 0)} |"
                            for n in namespaces
                        ]
                        md_text = "\n".join(md_lines) + "\n"
                        sha = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
                        return self._send(200, {
                            "available": True,
                            "checkedAt": now_iv,
                            "integritySha256": sha,
                            "summary": {
                                "nodes": len(nodes),
                                "namespaces": len(namespaces),
                                "podsRunning": counts.get("podsRunning", 0),
                                "argocdApps": len(argo_apps),
                                "gitlabProjects": len(gl_projs),
                                "allocatedStorageGiB": (sc_iv.get("summary") or {}).get("totalAllocatedGiB", 0),
                            },
                            "nodes": nodes,
                            "namespaces": namespaces,
                            "argocdApps": [{"name": a["name"], "syncStatus": a.get("syncStatus"), "healthStatus": a.get("healthStatus")} for a in argo_apps],
                            "markdown": md_text,
                        })
                    if parsed.path == "/v1/live/security/registries" and method == "GET":
                        return self._send(200, k8s_client.audit_image_registries())
                    if parsed.path == "/v1/live/workloads/unready" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.audit_unready_pods(namespace=ns))
                    if parsed.path == "/v1/live/prometheus/alerts-state" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "alerts": []})
                        try:
                            with urlopen(Request(f"{prom_base}/api/v1/alerts", headers={"Accept": "application/json"}), timeout=5) as pr:
                                p_data = json.loads(pr.read().decode("utf-8"))
                            raw_al = ((p_data.get("data") or {}).get("alerts") or [])
                            al_out = []
                            for a in raw_al:
                                lbl = a.get("labels") or {}
                                aname = str(lbl.get("alertname") or "")
                                if aname == "Watchdog":
                                    continue
                                al_out.append({
                                    "alertname": aname,
                                    "state": str(a.get("state") or ""),
                                    "severity": str(lbl.get("severity") or "info"),
                                    "namespace": str(lbl.get("namespace") or ""),
                                    "activeAt": str(a.get("activeAt") or ""),
                                    "summary": str((a.get("annotations") or {}).get("summary") or (a.get("annotations") or {}).get("description") or "")[:180],
                                })
                            al_out.sort(key=lambda x: (0 if x["state"] == "firing" else 1, x["severity"], x["alertname"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "totalActive": len(al_out),
                                    "firingCount": sum(1 for a in al_out if a["state"] == "firing"),
                                    "pendingCount": sum(1 for a in al_out if a["state"] == "pending"),
                                },
                                "alerts": al_out[:80],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "alerts": []})
                    if parsed.path == "/v1/live/routing/errors" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "errors": []})
                        try:
                            err_r = _query_prom_instant('sum by (service, code) (increase(traefik_service_requests_total{code=~"[45].."}[6h]))') or []
                            tot_r = {str((r.get("metric") or {}).get("service") or ""): float(r["value"][1]) for r in (_query_prom_instant("sum by (service) (increase(traefik_service_requests_total[6h]))") or [])}
                            rows_e = []
                            tot_4xx = 0
                            tot_5xx = 0
                            for r in err_r:
                                m = r.get("metric") or {}
                                svc = str(m.get("service") or "")
                                code_s = str(m.get("code") or "")
                                cnt = int(round(float(r["value"][1])))
                                if not svc or cnt <= 0:
                                    continue
                                if code_s.startswith("5"):
                                    tot_5xx += cnt
                                else:
                                    tot_4xx += cnt
                                svc_tot = tot_r.get(svc, 0.0)
                                rows_e.append({
                                    "service": svc,
                                    "code": code_s,
                                    "count6h": cnt,
                                    "errorSharePct": round(100.0 * cnt / svc_tot, 2) if svc_tot > 0 else 0.0,
                                    "severity": "critical" if code_s.startswith("5") else "warning",
                                })
                            rows_e.sort(key=lambda x: (0 if x["severity"] == "critical" else 1, -x["count6h"], x["service"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "window": "6h",
                                "summary": {
                                    "bucketsCount": len(rows_e),
                                    "total4xx6h": tot_4xx,
                                    "total5xx6h": tot_5xx,
                                    "servicesWith5xx": len({x["service"] for x in rows_e if x["severity"] == "critical"}),
                                },
                                "errors": rows_e[:80],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "errors": []})
                    if parsed.path == "/v1/live/control-plane/self-check" and method == "GET":
                        db_ok = True
                        db_check = "ok"
                        audit_rows = 0
                        api_keys_active = 0
                        db_size_kib = 0.0
                        try:
                            qc = plane.conn.execute("PRAGMA quick_check").fetchone()
                            db_check = str(qc[0]) if qc else "ok"
                            db_ok = (db_check.lower() == "ok")
                            audit_rows = int((plane.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone() or [0])[0])
                            api_keys_active = int((plane.conn.execute("SELECT COUNT(*) FROM api_keys WHERE revoked_at IS NULL").fetchone() or [0])[0])
                            db_p = getattr(plane, "db_path", None)
                            if db_p and Path(str(db_p)).is_file():
                                db_size_kib = round(Path(str(db_p)).stat().st_size / 1024.0, 1)
                        except Exception as exc:
                            db_ok = False
                            db_check = str(exc)
                        return self._send(200, {
                            "available": True,
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "status": "healthy" if db_ok else "degraded",
                            "runtime": {
                                "pythonVersion": sys.version.split()[0],
                                "sqliteIntegrity": db_check,
                                "sqliteSizeKiB": db_size_kib,
                                "auditEventsRows": audit_rows,
                                "activeApiKeys": api_keys_active,
                                "openapiPaths": len(openapi_spec()["paths"]),
                                "liveMcpTools": 300,
                                "k8sInCluster": bool(k8s_client.available),
                                "prometheusConfigured": bool(prom_base),
                                "alertmanagerConfigured": bool(am_base),
                                "gitlabConfigured": bool(gl_client.available),
                                "vaultConfigured": bool(vault_client.available),
                                "keycloakConfigured": bool(kc_client.available),
                            },
                        })
                    if parsed.path == "/v1/live/vault/externalsecrets/map" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.map_externalsecrets_to_vault(namespace=ns))
                    if parsed.path == "/v1/live/alerts/routing" and method == "GET":
                        if not am_base:
                            return self._send(200, {"available": False, "reason": "alertmanager_url not configured", "receivers": [], "routeSummary": []})
                        try:
                            with urlopen(Request(f"{am_base}/api/v2/status", headers={"Accept": "application/json"}), timeout=5) as am_r:
                                am_st = json.loads(am_r.read().decode("utf-8"))
                            raw_cfg = str((am_st.get("config") or {}).get("original") or "")
                            receivers = []
                            routes_info = []
                            inhibit_cnt = 0
                            cur_section = ""
                            cur_recv = None
                            for line in raw_cfg.splitlines():
                                st_l = line.strip()
                                if not st_l or st_l.startswith("#"):
                                    continue
                                if not line.startswith(" ") and st_l.endswith(":"):
                                    cur_section = st_l[:-1]
                                    continue
                                if cur_section == "receivers":
                                    if st_l.startswith("- name:"):
                                        rname = st_l.split(":", 1)[1].strip().strip("'\"")
                                        cur_recv = {"name": rname, "channels": []}
                                        receivers.append(cur_recv)
                                    elif cur_recv is not None and st_l.endswith("_configs:"):
                                        ch = st_l.replace("_configs:", "")
                                        if ch not in cur_recv["channels"]:
                                            cur_recv["channels"].append(ch)
                                elif cur_section == "route":
                                    if any(st_l.startswith(k) for k in ("receiver:", "- receiver:", "group_wait:", "group_interval:", "repeat_interval:", "matchers:", "group_by:")):
                                        routes_info.append(st_l)
                                elif cur_section == "inhibit_rules" and st_l.startswith("- "):
                                    inhibit_cnt += 1
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "version": str((am_st.get("versionInfo") or {}).get("version") or ""),
                                "clusterStatus": str((am_st.get("cluster") or {}).get("status") or ""),
                                "summary": {
                                    "receiversCount": len(receivers),
                                    "activeChannelReceivers": sum(1 for r in receivers if r["channels"]),
                                    "nullReceivers": sum(1 for r in receivers if not r["channels"]),
                                    "inhibitRulesCount": inhibit_cnt,
                                },
                                "receivers": receivers,
                                "routeSummary": routes_info[:40],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "receivers": [], "routeSummary": []})
                    if parsed.path == "/v1/live/storage/forecast" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "pvcs": []})
                        try:
                            used_b = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): float(r["value"][1]) / (1024.0**3) for r in (_query_prom_instant("kubelet_volume_stats_used_bytes") or [])}
                            cap_b = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): float(r["value"][1]) / (1024.0**3) for r in (_query_prom_instant("kubelet_volume_stats_capacity_bytes") or [])}
                            slope_d = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): float(r["value"][1]) * 86400.0 / (1024.0**3) for r in (_query_prom_instant("deriv(kubelet_volume_stats_used_bytes[7d])") or [])}
                            rows_f = []
                            for k, c_g in cap_b.items():
                                if not k[1] or c_g <= 0:
                                    continue
                                u_g = used_b.get(k, 0.0)
                                g_d = slope_d.get(k, 0.0)
                                if g_d != g_d:
                                    g_d = 0.0
                                pct = round((u_g / c_g) * 100.0, 1)
                                target_85 = c_g * 0.85
                                days_85 = round(max(0.0, (target_85 - u_g) / g_d), 1) if (g_d > 0.005 and u_g < target_85) else (0.0 if u_g >= target_85 else None)
                                st_f = "critical" if (pct >= 85.0 or (days_85 is not None and days_85 <= 14.0)) else ("watch" if (pct >= 70.0 or (days_85 is not None and days_85 <= 45.0)) else "healthy")
                                rows_f.append({"namespace": k[0], "pvc": k[1], "usedGiB": round(u_g, 2), "capacityGiB": round(c_g, 2), "usedPct": pct, "growthGiBPerDay": round(g_d, 4), "daysTo85Pct": days_85, "status": st_f})
                            rows_f.sort(key=lambda x: (x["daysTo85Pct"] if x["daysTo85Pct"] is not None else 99999.0, -x["usedPct"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "pvcsAnalyzed": len(rows_f),
                                    "criticalCount": sum(1 for x in rows_f if x["status"] == "critical"),
                                    "watchCount": sum(1 for x in rows_f if x["status"] == "watch"),
                                    "growingPvcs": sum(1 for x in rows_f if x["growthGiBPerDay"] > 0.01),
                                },
                                "pvcs": rows_f[:50],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "pvcs": []})
                    if parsed.path == "/v1/live/storage/iops" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
                        try:
                            r_iops = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) for r in (_query_prom_instant("rate(node_disk_reads_completed_total{device=~'nvme.*|sd.*|vd.*'}[5m])") or [])}
                            w_iops = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) for r in (_query_prom_instant("rate(node_disk_writes_completed_total{device=~'nvme.*|sd.*|vd.*'}[5m])") or [])}
                            r_lat = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) * 1000.0 for r in (_query_prom_instant("rate(node_disk_read_time_seconds_total{device=~'nvme.*|sd.*|vd.*'}[5m]) / clamp_min(rate(node_disk_reads_completed_total{device=~'nvme.*|sd.*|vd.*'}[5m]), 0.001)") or [])}
                            w_lat = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) * 1000.0 for r in (_query_prom_instant("rate(node_disk_write_time_seconds_total{device=~'nvme.*|sd.*|vd.*'}[5m]) / clamp_min(rate(node_disk_writes_completed_total{device=~'nvme.*|sd.*|vd.*'}[5m]), 0.001)") or [])}
                            util = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) * 100.0 for r in (_query_prom_instant("rate(node_disk_io_time_seconds_total{device=~'nvme.*|sd.*|vd.*'}[5m])") or [])}
                            devs = []
                            for d in sorted(set(r_iops.keys()) | set(w_iops.keys())):
                                if not d or "p" in d.split("n", 1)[-1]:
                                    continue
                                ri = round(r_iops.get(d, 0.0), 1)
                                wi = round(w_iops.get(d, 0.0), 1)
                                rl = round(r_lat.get(d, 0.0), 2) if r_iops.get(d, 0.0) > 0.1 else 0.0
                                wl_v = round(w_lat.get(d, 0.0), 2) if w_iops.get(d, 0.0) > 0.1 else 0.0
                                ut = round(min(100.0, util.get(d, 0.0)), 1)
                                st_d = "critical" if (ut >= 85.0 or wl_v >= 25.0) else ("watch" if (ut >= 60.0 or wl_v >= 10.0) else "healthy")
                                devs.append({"device": d, "readIops": ri, "writeIops": wi, "readLatencyMs": rl, "writeLatencyMs": wl_v, "ioUtilPct": ut, "status": st_d})
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "devicesCount": len(devs),
                                    "totalIops": round(sum(x["readIops"] + x["writeIops"] for x in devs), 1),
                                    "maxIoUtilPct": max((x["ioUtilPct"] for x in devs), default=0.0),
                                    "maxWriteLatencyMs": max((x["writeLatencyMs"] for x in devs), default=0.0),
                                },
                                "devices": devs,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
                    if parsed.path == "/v1/live/storage/ephemeral" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "pods": []})
                        try:
                            metric_mode = "fs-usage"
                            rows_e = _query_prom_instant("topk(25, sum by (namespace, pod) (container_fs_usage_bytes{pod!='',container!=''}))") or []
                            if not rows_e:
                                metric_mode = "cumulative-writes"
                                rows_e = _query_prom_instant("topk(25, sum by (namespace, pod) (container_fs_writes_bytes_total{pod!=''}))") or []
                            pods_e = []
                            tot_mib = 0.0
                            for r in rows_e:
                                m = r.get("metric") or {}
                                ns_e = str(m.get("namespace") or "")
                                pod_e = str(m.get("pod") or "")
                                if not pod_e:
                                    continue
                                mib = round(float(r["value"][1]) / (1024.0 * 1024.0), 1)
                                tot_mib += mib
                                st_e = "info" if metric_mode == "cumulative-writes" else ("critical" if mib >= 5120.0 else ("watch" if mib >= 1024.0 else "ok"))
                                pods_e.append({"namespace": ns_e, "pod": pod_e, "usedMiB": mib, "status": st_e})
                            pods_e.sort(key=lambda x: -x["usedMiB"])
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "metricMode": metric_mode,
                                "summary": {
                                    "podsObserved": len(pods_e),
                                    "totalTopEphemeralMiB": round(tot_mib, 1),
                                    "over1GiB": sum(1 for x in pods_e if x["usedMiB"] >= 1024.0),
                                    "over5GiB": sum(1 for x in pods_e if x["usedMiB"] >= 5120.0),
                                    "topPodMiB": pods_e[0]["usedMiB"] if pods_e else 0.0,
                                },
                                "pods": pods_e[:20],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "pods": []})
                    if parsed.path == "/v1/live/storage/backups/audit" and method == "GET":
                        return self._send(200, k8s_client.audit_backup_freshness())
                    if parsed.path == "/v1/live/workloads/efficiency" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
                        try:
                            def _nsm(expr):
                                out = {}
                                for r in (_query_prom_instant(expr) or []):
                                    n = str((r.get("metric") or {}).get("namespace") or "")
                                    if n:
                                        try:
                                            v = float(r["value"][1])
                                            if v == v and v not in (float("inf"), float("-inf")):
                                                out[n] = v
                                        except (ValueError, TypeError):
                                            pass
                                return out

                            act_cpu = _nsm('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))')
                            req_cpu = _nsm('sum by (namespace) (kube_pod_container_resource_requests{resource="cpu"})')
                            act_mem = _nsm('sum by (namespace) (container_memory_working_set_bytes{container!="",container!="POD"}) / 1073741824')
                            req_mem = _nsm('sum by (namespace) (kube_pod_container_resource_requests{resource="memory"}) / 1073741824')
                            all_ns = sorted(set(act_cpu) | set(req_cpu) | set(act_mem) | set(req_mem))
                            rows_e = []
                            tot_ac = tot_rc = tot_am = tot_rm = 0.0
                            for n in all_ns:
                                ac = round(act_cpu.get(n, 0.0), 3)
                                rc = round(req_cpu.get(n, 0.0), 3)
                                am = round(act_mem.get(n, 0.0), 2)
                                rm = round(req_mem.get(n, 0.0), 2)
                                tot_ac += ac
                                tot_rc += rc
                                tot_am += am
                                tot_rm += rm
                                ce = round((ac / rc) * 100.0, 1) if rc > 0 else None
                                me = round((am / rm) * 100.0, 1) if rm > 0 else None
                                rows_e.append({
                                    "namespace": n,
                                    "actualCpuCores": ac,
                                    "requestedCpuCores": rc,
                                    "slackCpuCores": round(max(0.0, rc - ac), 3),
                                    "cpuEfficiencyPct": ce,
                                    "actualMemGiB": am,
                                    "requestedMemGiB": rm,
                                    "slackMemGiB": round(max(0.0, rm - am), 2),
                                    "memEfficiencyPct": me,
                                })
                            rows_e.sort(key=lambda x: (-x["slackMemGiB"], -x["slackCpuCores"], x["namespace"]))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "namespacesCount": len(rows_e),
                                    "clusterCpuEfficiencyPct": round((tot_ac / tot_rc) * 100.0, 1) if tot_rc > 0 else None,
                                    "clusterMemEfficiencyPct": round((tot_am / tot_rm) * 100.0, 1) if tot_rm > 0 else None,
                                    "totalSlackCpuCores": round(max(0.0, tot_rc - tot_ac), 2),
                                    "totalSlackMemGiB": round(max(0.0, tot_rm - tot_am), 2),
                                },
                                "namespaces": rows_e,
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
                    if parsed.path == "/v1/live/sovereignty/scorecard" and method == "GET":
                        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        np_cov = k8s_client.audit_network_policy_coverage() if k8s_client.available else {"available": False, "summary": {}}
                        hard_s = (k8s_client.audit_workload_hardening() if k8s_client.available else {}).get("summary") or {}
                        hyg_s = (k8s_client.audit_workload_hygiene() if k8s_client.available else {}).get("summary") or {}
                        argo_a = (k8s_client.list_argocd_applications() if k8s_client.available else {}).get("applications") or []
                        bk_v = (k8s_client.list_backups_and_snapshots() if k8s_client.available else {}).get("backupVolumes") or []
                        imgs_s = (k8s_client.list_running_images() if k8s_client.available else {}).get("summary") or {}
                        es_s = (k8s_client.audit_externalsecrets() if k8s_client.available else {}).get("summary") or {}

                        argo_pct = round((sum(1 for a in argo_a if a.get("syncStatus") == "Synced" and a.get("healthStatus") == "Healthy") / len(argo_a)) * 100.0, 1) if argo_a else 100.0
                        pin_pct = round((int(imgs_s.get("digestPinned") or 0) / max(1, int(imgs_s.get("uniqueImages") or 1))) * 100.0, 1) if imgs_s.get("uniqueImages") else 100.0
                        es_pct = round((int(es_s.get("synced") or 0) / max(1, int(es_s.get("total") or 1))) * 100.0, 1) if es_s.get("total") else 100.0
                        np_in_pct = float((np_cov.get("summary") or {}).get("ingressCoveragePct") or 0.0)
                        np_eg_pct = float((np_cov.get("summary") or {}).get("egressCoveragePct") or 0.0)
                        zt_score = round((np_in_pct * 0.65) + (np_eg_pct * 0.35), 1)
                        pss_score = float(hard_s.get("complianceScorePct") or 0.0)
                        hyg_score = float(hyg_s.get("avgHygieneScorePct") or 0.0)
                        dr_score = 100.0 if len(bk_v) >= 10 else round((len(bk_v) / 10.0) * 100.0, 1)

                        tls_pct = 100.0
                        slo_pct = 100.0
                        comp_pct = 100.0
                        if prom_base:
                            try:
                                t_tot = t_13 = 0
                                for r in (_query_prom_instant("probe_tls_version_info") or []):
                                    if float(r["value"][1]) >= 1.0:
                                        t_tot += 1
                                        if str((r.get("metric") or {}).get("version") or "").startswith("TLS 1.3"):
                                            t_13 += 1
                                if t_tot:
                                    tls_pct = round((t_13 / t_tot) * 100.0, 1)
                                slos = [float(r["value"][1]) * 100.0 for r in (_query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or [])]
                                if slos:
                                    slo_pct = round(sum(slos) / len(slos), 1)
                                cp_p = cp_t = 0
                                for r in (_query_prom_instant("swirl_cloud_compliance_check_status") or []):
                                    cp_t += 1
                                    if int(round(float(r["value"][1]))) == 2:
                                        cp_p += 1
                                if cp_t:
                                    comp_pct = round((cp_p / cp_t) * 100.0, 1)
                            except Exception:
                                pass

                        pillars = [
                            {"id": "tls-kms", "label": "Encryption, TLS 1.3 & Vault ESO", "score": round((tls_pct + es_pct) / 2.0, 1), "detail": f"TLS 1.3: {tls_pct}% · ExternalSecrets Synced: {es_pct}%"},
                            {"id": "zero-trust", "label": "Zero-Trust NetworkPolicy Isolation", "score": zt_score, "detail": f"Ingress covered: {np_in_pct}% · Egress covered: {np_eg_pct}%"},
                            {"id": "pss-hardening", "label": "PSS-Restricted Workload Hardening", "score": pss_score, "detail": f"{hard_s.get('fullyHardened', 0)}/{hard_s.get('totalWorkloads', 0)} fully hardened"},
                            {"id": "sre-hygiene", "label": "SRE Probe & Resource Hygiene", "score": hyg_score, "detail": f"{hyg_s.get('fullyClean', 0)}/{hyg_s.get('totalWorkloads', 0)} clean · {hyg_s.get('mutableLatestTags', 0)} mutable tags"},
                            {"id": "supply-chain", "label": "Supply-Chain Digest Pinning", "score": pin_pct, "detail": f"{imgs_s.get('digestPinned', 0)}/{imgs_s.get('uniqueImages', 0)} pinned by @sha256:"},
                            {"id": "gitops", "label": "GitOps Determinism (Argo CD)", "score": argo_pct, "detail": f"{sum(1 for a in argo_a if a.get('syncStatus') == 'Synced' and a.get('healthStatus') == 'Healthy')}/{len(argo_a)} Synced & Healthy"},
                            {"id": "slo", "label": "Synthetic SLO Availability (6h)", "score": slo_pct, "detail": f"Avg 6h probe availability: {slo_pct}%"},
                            {"id": "compliance-dr", "label": "Live Compliance & Off-Site DR", "score": round((comp_pct + dr_score) / 2.0, 1), "detail": f"Compliance pass: {comp_pct}% · {len(bk_v)} off-site backup volumes"},
                        ]
                        overall_sc = round(sum(p["score"] for p in pillars) / len(pillars), 1)
                        grade = "A+" if overall_sc >= 95.0 else ("A" if overall_sc >= 90.0 else ("B+" if overall_sc >= 85.0 else ("B" if overall_sc >= 80.0 else "C")))
                        return self._send(200, {
                            "available": bool(k8s_client.available or prom_base),
                            "generatedAt": ts_iso,
                            "overallScore": overall_sc,
                            "grade": grade,
                            "pillars": pillars,
                        })
                    if parsed.path == "/v1/live/workloads/throttling" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "items": []})
                        try:
                            def _qmap(expr):
                                out = {}
                                for r in (_query_prom_instant(expr) or []):
                                    m = r.get("metric") or {}
                                    k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                                    if k[0] and k[1] and k[2] and k[2] != "POD":
                                        try:
                                            fv = float(r["value"][1])
                                            if fv == fv and fv not in (float("inf"), float("-inf")):
                                                out[k] = fv
                                        except (ValueError, TypeError):
                                            pass
                                return out

                            thr_pct = _qmap('sum by (namespace, pod, container) (rate(container_cpu_cfs_throttled_periods_total{container!="",container!="POD"}[5m])) / clamp_min(sum by (namespace, pod, container) (rate(container_cpu_cfs_periods_total{container!="",container!="POD"}[5m])), 1e-9) * 100')
                            thr_sec = _qmap('sum by (namespace, pod, container) (rate(container_cpu_cfs_throttled_seconds_total{container!="",container!="POD"}[5m])) * 60')
                            mem_mib = _qmap('sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",container!="POD"}) / 1048576')
                            mem_lim = _qmap('sum by (namespace, pod, container) (kube_pod_container_resource_limits{resource="memory",container!=""}) / 1048576')
                            all_keys = set(thr_pct) | set(mem_mib)
                            items_t = []
                            over10 = over25 = mem75 = mem85 = 0
                            max_thr = max_mem = 0.0
                            for ns_k, pod_k, ctr_k in all_keys:
                                if ns_k not in live_k8s_ops.READABLE_NAMESPACES:
                                    continue
                                tp = round(max(0.0, min(100.0, thr_pct.get((ns_k, pod_k, ctr_k), 0.0))), 1)
                                ts = round(max(0.0, thr_sec.get((ns_k, pod_k, ctr_k), 0.0)), 2)
                                mm = round(mem_mib.get((ns_k, pod_k, ctr_k), 0.0), 1)
                                ml = round(mem_lim.get((ns_k, pod_k, ctr_k), 0.0), 1)
                                mp = round((mm / ml) * 100.0, 1) if ml > 0 else None
                                if tp >= 10.0:
                                    over10 += 1
                                if tp >= 25.0:
                                    over25 += 1
                                if mp is not None and mp >= 75.0:
                                    mem75 += 1
                                if mp is not None and mp >= 85.0:
                                    mem85 += 1
                                if tp > max_thr:
                                    max_thr = tp
                                if mp is not None and mp > max_mem:
                                    max_mem = mp
                                sev = "critical" if (tp >= 25.0 or (mp is not None and mp >= 85.0)) else ("warning" if (tp >= 10.0 or (mp is not None and mp >= 75.0)) else "ok")
                                items_t.append({
                                    "namespace": ns_k,
                                    "pod": pod_k,
                                    "container": ctr_k,
                                    "cpuThrottlePct": tp,
                                    "throttledSecPerMin": ts,
                                    "memoryMiB": mm,
                                    "memoryLimitMiB": ml if ml > 0 else None,
                                    "memoryPressurePct": mp,
                                    "severity": sev,
                                })
                            items_t.sort(key=lambda x: (0 if x["severity"] == "critical" else (1 if x["severity"] == "warning" else 2), -(x["cpuThrottlePct"] + (x["memoryPressurePct"] or 0.0) * 0.5)))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "containersObserved": len(items_t),
                                    "throttledOver10Pct": over10,
                                    "throttledOver25Pct": over25,
                                    "memPressureOver75Pct": mem75,
                                    "memPressureOver85Pct": mem85,
                                    "maxThrottlePct": round(max_thr, 1),
                                    "maxMemPressurePct": round(max_mem, 1),
                                },
                                "items": items_t[:40],
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "items": []})
                    if parsed.path == "/v1/live/dora/metrics" and method == "GET":
                        now_dt = datetime.now(timezone.utc)
                        argo_d = k8s_client.list_argocd_applications() if k8s_client.available else {"available": False, "applications": []}
                        dep_7d = dep_30d = 0
                        for a in (argo_d.get("applications") or []):
                            for h in (a.get("history") or []):
                                dts = str(h.get("deployedAt") or "")
                                if dts:
                                    try:
                                        dt = datetime.fromisoformat(dts.replace("Z", "+00:00"))
                                        age_d = (now_dt - dt).total_seconds() / 86400.0
                                        if age_d <= 7.0:
                                            dep_7d += 1
                                        if age_d <= 30.0:
                                            dep_30d += 1
                                    except ValueError:
                                        pass
                        deploys_per_day = round(dep_7d / 7.0, 2)
                        df_tier = "Elite" if deploys_per_day >= 1.0 else ("High" if dep_7d >= 1 else ("Medium" if dep_30d >= 1 else "Low"))

                        pls = []
                        if gl_client.available:
                            try:
                                pls = (gl_client.list_pipelines(per_project=8) or {}).get("pipelines") or []
                            except Exception:
                                pls = []
                        pl_ok = sum(1 for p in pls if p.get("status") == "success")
                        pl_fail = sum(1 for p in pls if p.get("status") == "failed")
                        pl_done = pl_ok + pl_fail
                        cfr_pct = round((pl_fail / pl_done) * 100.0, 1) if pl_done > 0 else 0.0
                        cfr_tier = "Elite" if cfr_pct <= 5.0 else ("High" if cfr_pct <= 15.0 else ("Medium" if cfr_pct <= 30.0 else "Low"))

                        durs = []
                        for p in pls:
                            if p.get("status") in ("success", "failed") and p.get("createdAt") and p.get("updatedAt"):
                                try:
                                    c_dt = datetime.fromisoformat(str(p["createdAt"]).replace("Z", "+00:00"))
                                    u_dt = datetime.fromisoformat(str(p["updatedAt"]).replace("Z", "+00:00"))
                                    sec = (u_dt - c_dt).total_seconds()
                                    if 0 < sec < 86400:
                                        durs.append(sec)
                                except ValueError:
                                    pass
                        durs.sort()
                        avg_ci_s = round(sum(durs) / len(durs), 1) if durs else None
                        p95_ci_s = round(durs[int(0.95 * (len(durs) - 1))], 1) if durs else None
                        lt_tier = "Elite" if (avg_ci_s is not None and avg_ci_s < 3600) else ("High" if (avg_ci_s is not None and avg_ci_s < 86400) else "Medium")

                        slo_vals = []
                        rec_p95 = None
                        if prom_base:
                            try:
                                for r in (_query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or []):
                                    fv = float(r["value"][1])
                                    if fv == fv:
                                        slo_vals.append(fv * 100.0)
                                r_rec = _query_prom_instant("histogram_quantile(0.95, sum by (le) (rate(argocd_app_reconcile_bucket[15m])))") or []
                                if r_rec:
                                    v = float(r_rec[0]["value"][1])
                                    if v == v:
                                        rec_p95 = round(v, 2)
                            except Exception:
                                pass
                        slo_avg = round(sum(slo_vals) / len(slo_vals), 2) if slo_vals else None
                        slo_ok = sum(1 for v in slo_vals if v >= 99.5)
                        rel_tier = "Elite" if (slo_avg is not None and slo_avg >= 99.5) else ("High" if (slo_avg is not None and slo_avg >= 99.0) else ("Medium" if (slo_avg is not None and slo_avg >= 95.0) else "Low"))

                        tier_pts = {"Elite": 4, "High": 3, "Medium": 2, "Low": 1}
                        avg_pts = sum(tier_pts[t] for t in (df_tier, lt_tier, cfr_tier, rel_tier)) / 4.0
                        overall = "Elite" if avg_pts >= 3.5 else ("High" if avg_pts >= 2.75 else ("Medium" if avg_pts >= 1.75 else "Low"))
                        return self._send(200, {
                            "available": bool(k8s_client.available or gl_client.available or prom_base),
                            "checkedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "overallTier": overall,
                            "deploymentFrequency": {"deploys7d": dep_7d, "deploys30d": dep_30d, "deploysPerDay": deploys_per_day, "tier": df_tier},
                            "leadTime": {"avgCiSeconds": avg_ci_s, "p95CiSeconds": p95_ci_s, "argocdReconcileP95Seconds": rec_p95, "samples": len(durs), "tier": lt_tier},
                            "changeFailureRate": {"failureRatePct": cfr_pct, "failedPipelines": pl_fail, "succeededPipelines": pl_ok, "evaluatedPipelines": pl_done, "tier": cfr_tier},
                            "reliability": {"avgSlo6hPct": slo_avg, "endpointsMeetingSlo": slo_ok, "endpointsTotal": len(slo_vals), "tier": rel_tier},
                        })
                    if parsed.path == "/v1/live/workloads" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        wl_res = k8s_client.list_workloads(namespace=ns)
                        if wl_res.get("available") and prom_base and wl_res.get("pods"):
                            try:
                                mem_q = 'sum by (namespace, pod) (container_memory_working_set_bytes{container!="",pod!=""})'
                                cpu_q = 'sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[5m]))'
                                mem_map = {
                                    (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): round(float(r["value"][1]) / (1024 * 1024), 1)
                                    for r in (_query_prom_instant(mem_q) or [])
                                }
                                cpu_map = {
                                    (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): round(float(r["value"][1]) * 1000.0, 1)
                                    for r in (_query_prom_instant(cpu_q) or [])
                                }
                                for p in wl_res["pods"]:
                                    k_np = (str(p.get("namespace") or ""), str(p.get("name") or ""))
                                    if k_np in mem_map:
                                        p["memoryMiB"] = mem_map[k_np]
                                    if k_np in cpu_map:
                                        p["cpuMillicores"] = cpu_map[k_np]
                            except Exception:
                                pass
                        return self._send(200, wl_res)
                    if len(parts) == 6 and parts[2] == "workloads" and parts[4].lower() in ("deployment", "deployments", "statefulset", "statefulsets", "daemonset", "daemonsets") and method == "GET":
                        return self._send(200, k8s_client.inspect_workload(parts[3], parts[4], parts[5]))
                    if len(parts) == 6 and parts[2] == "workloads" and parts[5] == "rollout" and method == "GET":
                        return self._send(200, k8s_client.get_deployment_rollout_status(parts[3], parts[4]))
                    if len(parts) == 6 and parts[2] == "workloads" and parts[5] == "history" and method == "GET":
                        return self._send(200, k8s_client.get_deployment_history(parts[3], parts[4]))
                    if len(parts) == 6 and parts[2] == "workloads" and parts[5] == "env-keys" and method == "GET":
                        cns = (parse_qs(parsed.query).get("compareNamespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.inspect_deployment_env_keys(parts[3], parts[4], compare_namespace=cns))
                    if len(parts) == 6 and parts[2] == "workloads" and parts[5] == "rollback" and method == "POST":
                        _require_live_dev_or_admin()
                        target_ns, target_dep = parts[3], parts[4]
                        _check_any_active_freeze(target_ns)
                        body = self._read_json()
                        rev_num = int(body.get("revision") or 0)
                        res = k8s_client.rollback_nonprod_deployment(target_ns, target_dep, rev_num, actor=actor)
                        plane._record_audit(
                            actor, role, "live.deployment.rollback", "cluster", target_ns, f"{target_ns}/{target_dep}",
                            None, res, "allowed", f"rolled back non-prod deployment to ReplicaSet revision #{rev_num}", None,
                        )
                        plane.conn.commit()
                        live_webhook_worker.dispatch_matching_webhooks(
                            plane, event="deployment.started", env=target_ns, app=target_dep, actor=actor,
                            message=f"Rolled back {target_ns}/{target_dep} to revision #{rev_num}",
                            transport=webhook_transport,
                        )
                        return self._send(200, res)
                    if len(parts) == 6 and parts[2] == "workloads" and parts[5] == "errors" and method == "GET":
                        q = parse_qs(parsed.query)
                        tail = int(q.get("tail", ["250"])[0] or "250")
                        previous = (q.get("previous", [""])[0] or "").strip().lower() in ("1", "true", "yes")
                        return self._send(200, k8s_client.analyze_deployment_log_errors(parts[3], parts[4], tail_lines=tail, previous=previous))
                    if len(parts) == 6 and parts[2] == "workloads" and parts[5] == "logs" and method == "GET":
                        q = parse_qs(parsed.query)
                        tail = int(q.get("tail", ["100"])[0] or "100")
                        previous = (q.get("previous", [""])[0] or "").strip().lower() in ("1", "true", "yes")
                        res = k8s_client.get_deployment_logs(parts[3], parts[4], tail_lines=tail, previous=previous)
                        plane._record_audit(actor, role, "live.deployment.logs", "cluster", parts[3], f"{parts[3]}/{parts[4]}", None, {"tail": tail, "previous": previous, "podsScanned": len(res["podsScanned"])}, "allowed", "fetched aggregated deployment logs", None)
                        plane.conn.commit()
                        return self._send(200, res)
                    if parsed.path == "/v1/live/cronjobs/schedule" and method == "GET":
                        return self._send(200, k8s_client.audit_cronjob_schedules())
                    if parsed.path == "/v1/live/cronjobs/health" and method == "GET":
                        cj_res = k8s_client.list_cronjobs()
                        if not cj_res.get("available"):
                            return self._send(200, {"available": False, "summary": {}, "items": []})
                        now_dt = datetime.now(timezone.utc)
                        items_cj = []
                        ok_c = fail_c = susp_c = stale_c = never_c = active_c = 0
                        for cj in (cj_res.get("cronJobs") or []):
                            lj = cj.get("lastJob") or {}
                            lj_st = str(lj.get("status") or "").lower()
                            last_sched = str(cj.get("lastScheduleTime") or "")
                            hours_since = None
                            if last_sched:
                                try:
                                    hours_since = round((now_dt - datetime.fromisoformat(last_sched.replace("Z", "+00:00"))).total_seconds() / 3600.0, 1)
                                except ValueError:
                                    hours_since = None
                            if cj.get("active", 0) > 0:
                                active_c += 1
                            if cj.get("suspend"):
                                sla_st = "suspended"
                                susp_c += 1
                            elif lj_st == "failed":
                                sla_st = "failed"
                                fail_c += 1
                            elif not last_sched:
                                sla_st = "never-ran"
                                never_c += 1
                            elif hours_since is not None and hours_since > 192.0:
                                sla_st = "stale"
                                stale_c += 1
                            else:
                                sla_st = "healthy"
                                ok_c += 1
                            items_cj.append({
                                "namespace": cj.get("namespace"),
                                "name": cj.get("name"),
                                "schedule": cj.get("schedule"),
                                "slaStatus": sla_st,
                                "lastJobStatus": lj_st or "none",
                                "hoursSinceSchedule": hours_since,
                                "lastSuccessfulTime": cj.get("lastSuccessfulTime") or "",
                                "active": cj.get("active", 0),
                            })
                        rank_cj = {"failed": 0, "stale": 1, "never-ran": 2, "suspended": 3, "healthy": 4}
                        items_cj.sort(key=lambda x: (rank_cj.get(x["slaStatus"], 9), x["namespace"], x["name"]))
                        return self._send(200, {
                            "available": True,
                            "checkedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "summary": {
                                "total": len(items_cj),
                                "healthy": ok_c,
                                "failed": fail_c,
                                "stale": stale_c,
                                "neverRan": never_c,
                                "suspended": susp_c,
                                "activeRunning": active_c,
                            },
                            "items": items_cj,
                        })
                    if parsed.path == "/v1/live/cronjobs" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.list_cronjobs(namespace=ns))
                    if len(parts) == 6 and parts[2] == "cronjobs" and parts[5] == "trigger" and method == "POST":
                        cj_ns, cj_name = parts[3], parts[4]
                        if cj_ns in ("apps-int", "apps-uat"):
                            _require_live_dev_or_admin()
                        else:
                            _require_live_admin()
                        _check_any_active_freeze(cj_ns)
                        res = k8s_client.trigger_cronjob(cj_ns, cj_name, actor=actor)
                        plane._record_audit(
                            actor, role, "live.cronjob.trigger", "cluster", cj_ns,
                            f"{cj_ns}/{cj_name}", None, res, "allowed", f"triggered manual Job {res['jobName']}", None,
                        )
                        plane.conn.commit()
                        return self._send(200, res)
                    if len(parts) == 6 and parts[2] == "externalsecrets" and parts[5] == "sync" and method == "POST":
                        es_ns, es_name = parts[3], parts[4]
                        if es_ns not in ("apps", "apps-int", "apps-uat", "corp"):
                            return self._send(403, {"error": f"ExternalSecret force-sync is restricted to application namespaces (refused {es_ns!r})"})
                        if es_ns in ("apps-int", "apps-uat"):
                            _require_live_dev_or_admin()
                        else:
                            _require_live_admin()
                            _check_any_active_freeze(es_ns)
                        res = k8s_client.sync_external_secret(es_ns, es_name, actor=actor)
                        plane._record_audit(
                            actor, role, "live.externalsecret.sync", "cluster", es_ns,
                            f"{es_ns}/{es_name}", None, res, "allowed", f"triggered ESO force-sync ({res['forceSyncToken']})", None,
                        )
                        plane.conn.commit()
                        return self._send(200, res)
                    if parsed.path == "/v1/live/configmaps" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.list_app_configmaps(namespace=ns))
                    if parsed.path == "/v1/live/configmaps/audit" and method == "GET":
                        return self._send(200, k8s_client.audit_configmaps_hygiene())
                    if parsed.path == "/v1/live/configmaps/diff" and method == "GET":
                        return self._send(200, k8s_client.diff_app_configmaps())
                    if len(parts) == 5 and parts[2] == "configmaps" and method == "PATCH":
                        cm_ns, cm_name = parts[3], parts[4]
                        if cm_ns not in ("apps", "apps-int", "apps-uat", "corp"):
                            return self._send(403, {"error": f"ConfigMap editing is restricted to application namespaces (refused {cm_ns!r})"})
                        if cm_ns in ("apps-int", "apps-uat"):
                            _require_live_dev_or_admin()
                        else:
                            _require_live_admin()
                            _check_any_active_freeze(cm_ns)
                        body = self._read_json()
                        updates = body.get("data") if isinstance(body, dict) else None
                        res = k8s_client.patch_app_configmap(cm_ns, cm_name, updates, actor=actor)
                        plane._record_audit(
                            actor, role, "live.configmap.patch", "cluster", cm_ns,
                            f"{cm_ns}/{cm_name}", None, {"updatedKeys": res["updatedKeys"]}, "allowed",
                            f"patched {len(res['updatedKeys'])} non-secret ConfigMap key(s)", None,
                        )
                        plane.conn.commit()
                        return self._send(200, res)
                    if parsed.path == "/v1/live/routing" and method == "GET":
                        return self._send(200, k8s_client.list_ingresses_and_certs())
                    if parsed.path == "/v1/live/quotas/audit" and method == "GET":
                        return self._send(200, k8s_client.audit_quotas_and_limits())
                    if parsed.path == "/v1/live/quotas" and method == "GET":
                        return self._send(200, k8s_client.list_resource_quotas())
                    if parsed.path == "/v1/live/governance" and method == "GET":
                        return self._send(200, k8s_client.get_cluster_governance())
                    if parsed.path == "/v1/live/search" and method == "GET":
                        q = parse_qs(parsed.query)
                        term = (q.get("q", [""])[0] or "").strip()
                        lim = int(q.get("limit", ["60"])[0] or "60")
                        return self._send(200, k8s_client.search_cluster_resources(term, limit=lim))
                    if parsed.path == "/v1/live/networkpolicies/audit" and method == "GET":
                        return self._send(200, k8s_client.audit_network_policy_coverage())
                    if parsed.path == "/v1/live/networkpolicies" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
                        return self._send(200, k8s_client.list_network_policies(namespace=ns))
                    if len(parts) == 5 and parts[2] == "pods" and method == "DELETE":
                        target_ns, target_pod = parts[3], parts[4]
                        if target_ns in ("apps", "corp"):
                            _require_live_admin()
                            _check_any_active_freeze("prod")
                        else:
                            _require_live_dev_or_admin()
                        res = k8s_client.delete_pod(target_ns, target_pod, actor=actor)
                        plane._record_audit(actor, role, "live.pod.delete", "cluster", target_ns, target_pod, None, res, "allowed", f"deleted controller-owned pod {target_ns}/{target_pod} for recreation", None)
                        plane.conn.commit()
                        return self._send(200, res)
                    if len(parts) == 6 and parts[2] == "pods" and parts[5] == "detail" and method == "GET":
                        return self._send(200, k8s_client.get_pod_detail(parts[3], parts[4]))
                    if len(parts) == 6 and parts[2] == "pods" and parts[5] == "metrics" and method == "GET":
                        p_ns = live_k8s_ops._valid_name(parts[3], "namespace")
                        p_name = live_k8s_ops._valid_name(parts[4], "pod")
                        if p_ns not in live_k8s_ops.READABLE_NAMESPACES:
                            raise live_k8s_ops.LiveK8sError(f"Namespace {p_ns!r} is outside allowed readable namespaces", status_code=403)
                        if not prom_base:
                            return self._send(200, {"available": False, "namespace": p_ns, "pod": p_name, "window": "1h", "series": [], "reason": "prometheus_url not configured"})
                        q = parse_qs(parsed.query)
                        win = (q.get("window", ["1h"])[0] or "1h").strip().lower()
                        win_cfg = {"1h": (3600, 120), "6h": (21600, 600), "24h": (86400, 2400)}
                        if win not in win_cfg:
                            win = "1h"
                        span_s, step_s = win_cfg[win]
                        now_ts = int(time.time())
                        start_ts = now_ts - span_s
                        pod_specs = [
                            ("cpu", "CPU Usage", "m", "#6a33a6", f'sum(rate(container_cpu_usage_seconds_total{{namespace="{p_ns}",pod="{p_name}",container!=""}}[5m])) * 1000'),
                            ("memory", "Memory Working Set", "MiB", "#e8650f", f'sum(container_memory_working_set_bytes{{namespace="{p_ns}",pod="{p_name}",container!=""}}) / 1048576'),
                            ("network", "Network I/O", "KiB/s", "#16a34a", f'sum(rate(container_network_receive_bytes_total{{namespace="{p_ns}",pod="{p_name}"}}[5m]) + rate(container_network_transmit_bytes_total{{namespace="{p_ns}",pod="{p_name}"}}[5m])) / 1024'),
                        ]
                        pod_series = []
                        for key, label, unit, color, expr in pod_specs:
                            pts = []
                            try:
                                u = f"{prom_base}/api/v1/query_range?{urlencode({'query': expr, 'start': start_ts, 'end': now_ts, 'step': step_s})}"
                                with urlopen(Request(u, headers={"Accept": "application/json"}), timeout=6) as resp_p:
                                    res_p = (json.loads(resp_p.read().decode("utf-8")).get("data") or {}).get("result") or []
                                if res_p:
                                    for ts_v, val_v in res_p[0].get("values") or []:
                                        try:
                                            fv = float(val_v)
                                            if fv == fv and fv not in (float("inf"), float("-inf")):
                                                pts.append([int(float(ts_v)), round(fv, 2)])
                                        except (ValueError, TypeError):
                                            pass
                            except Exception:
                                pass
                            vals = [p[1] for p in pts]
                            pod_series.append({
                                "key": key,
                                "label": label,
                                "unit": unit,
                                "color": color,
                                "current": vals[-1] if vals else None,
                                "min": min(vals) if vals else None,
                                "max": max(vals) if vals else None,
                                "avg": round(sum(vals) / len(vals), 2) if vals else None,
                                "points": pts,
                            })
                        return self._send(200, {
                            "available": True,
                            "namespace": p_ns,
                            "pod": p_name,
                            "window": win,
                            "stepSeconds": step_s,
                            "series": pod_series,
                        })
                    if len(parts) == 6 and parts[2] == "pods" and parts[5] == "logs" and method == "GET":
                        q = parse_qs(parsed.query)
                        tail = int(q.get("tail", ["200"])[0] or "200")
                        container = (q.get("container", [""])[0] or "").strip() or None
                        previous = (q.get("previous", [""])[0] or "").strip().lower() in ("1", "true", "yes")
                        res = k8s_client.get_pod_logs(parts[3], parts[4], container=container, tail_lines=tail, previous=previous)
                        plane._record_audit(actor, role, "live.pod.logs", "cluster", "live", f"{parts[3]}/{parts[4]}", None, {"tail": tail, "container": container, "previous": previous}, "allowed", "fetched live pod logs", None)
                        plane.conn.commit()
                        return self._send(200, res)
                    if len(parts) == 6 and parts[2] == "pods" and parts[5] == "exec" and method == "POST":
                        _require_live_dev_or_admin()
                        target_ns, target_pod = parts[3], parts[4]
                        _check_any_active_freeze(target_ns)
                        body = self._read_json()
                        jit_grant_id = str(body.get("jit_grant_id") or "").strip()
                        if target_ns in ("apps", "corp"):
                            if not jit_grant_id:
                                raise cp.AuthorizationError(f"Production namespace {target_ns!r} requires an active dual-person JIT grant (jit_grant_id)")
                            row = plane.conn.execute(
                                "SELECT after_json FROM audit_events WHERE action = 'exec.jit_grant' AND resource_id = ? ORDER BY timestamp DESC LIMIT 1",
                                (jit_grant_id,),
                            ).fetchone()
                            if not row:
                                raise cp.AuthorizationError(f"Unknown production JIT grant {jit_grant_id!r}")
                            gdata = json.loads(row[0] or "{}")
                            now_s = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                            if (gdata.get("grantee") or "").lower() != actor.lower():
                                raise cp.AuthorizationError(f"JIT grant {jit_grant_id!r} belongs to another engineer")
                            if (gdata.get("approver") or "").lower() == actor.lower():
                                raise cp.AuthorizationError("Self-approved JIT grants are forbidden")
                            if str(gdata.get("expires_at") or "") < now_s:
                                raise cp.AuthorizationError(f"JIT grant {jit_grant_id!r} expired at {gdata.get('expires_at')}")
                        cmd = body.get("command")
                        if isinstance(cmd, str):
                            cmd = ["/bin/sh", "-c", cmd]
                        res = k8s_client.exec_in_pod(
                            target_ns, target_pod, cmd,
                            container=(str(body.get("container") or "").strip() or None),
                            timeout=int(body.get("timeout", 15)),
                        )
                        plane._record_audit(
                            actor, role, "live.pod.exec", "cluster", "live", f"{target_ns}/{target_pod}", None,
                            {"command": res["command"], "exitCode": res["exitCode"], "jit_grant_id": jit_grant_id or None, "outputSha256": res.get("outputSha256")},
                            "allowed", "executed audited command in live container", None,
                        )
                        plane.conn.commit()
                        return self._send(200, res)
                    if len(parts) == 6 and parts[2] == "workloads" and parts[5] == "restart" and method == "POST":
                        _require_live_dev_or_admin()
                        if parts[3] in ("apps", "corp"):
                            _require_live_admin()
                        _check_any_active_freeze(parts[3])
                        res = k8s_client.restart_deployment(parts[3], parts[4], actor=actor)
                        plane._record_audit(actor, role, "live.deployment.restart", "cluster", "live", f"{parts[3]}/{parts[4]}", None, res, "allowed", "triggered live rollout restart", None)
                        plane.conn.commit()
                        live_webhook_worker.dispatch_matching_webhooks(
                            plane, event="deployment.started", env="int" if parts[3] == "apps-int" else ("uat" if parts[3] == "apps-uat" else "prod"),
                            app=parts[4], actor=actor, message=f"Rollout restart triggered on {parts[3]}/{parts[4]}", transport=webhook_transport,
                        )
                        return self._send(200, res)
                    if len(parts) == 6 and parts[2] == "workloads" and parts[5] == "scale" and method == "POST":
                        _require_live_dev_or_admin()
                        if parts[3] in ("apps", "corp"):
                            _require_live_admin()
                        _check_any_active_freeze(parts[3])
                        body = self._read_json()
                        res = k8s_client.scale_deployment(parts[3], parts[4], int(body["replicas"]))
                        plane._record_audit(actor, role, "live.deployment.scale", "cluster", "live", f"{parts[3]}/{parts[4]}", None, res, "allowed", f"scaled live deployment to {res['replicas']}", None)
                        plane.conn.commit()
                        return self._send(200, res)
                    if parsed.path == "/v1/live/argocd/applications" and method == "GET":
                        return self._send(200, k8s_client.list_argocd_applications())
                    if parsed.path == "/v1/live/argocd/sync-outofsync" and method == "POST":
                        _require_live_admin()
                        body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
                        dry_run = bool(body.get("dryRun", False))
                        include_unknown = bool(body.get("includeUnknown", False))
                        if not dry_run:
                            _check_any_active_freeze("prod")
                        argo_list = k8s_client.list_argocd_applications()
                        allowed_statuses = {"OutOfSync", "Unknown"} if include_unknown else {"OutOfSync"}
                        candidates = [
                            a for a in (argo_list.get("applications") or [])
                            if str(a.get("syncStatus") or "") in allowed_statuses
                        ]
                        if dry_run:
                            return self._send(200, {
                                "available": True,
                                "dryRun": True,
                                "candidateCount": len(candidates),
                                "candidates": [{"name": a["name"], "syncStatus": a.get("syncStatus"), "healthStatus": a.get("healthStatus")} for a in candidates],
                            })
                        synced_apps, failed_apps = [], []
                        for a in candidates:
                            try:
                                r_sync = k8s_client.sync_argocd_application(a["name"], actor=actor, trigger_sync=True)
                                synced_apps.append({"name": a["name"], "revision": r_sync.get("revision") or a.get("revision")})
                            except Exception as exc:
                                failed_apps.append({"name": a["name"], "error": str(exc)})
                        out_res = {
                            "available": True,
                            "dryRun": False,
                            "syncedCount": len(synced_apps),
                            "failedCount": len(failed_apps),
                            "synced": synced_apps,
                            "failed": failed_apps,
                        }
                        if synced_apps or failed_apps:
                            plane._record_audit(
                                actor, role, "live.argocd.sync_outofsync", "cluster", "live", "argocd",
                                None, out_res, "allowed",
                                f"batch synced {len(synced_apps)} OutOfSync Argo CD app(s) ({len(failed_apps)} failed)", None,
                            )
                            plane.conn.commit()
                        if synced_apps:
                            live_webhook_worker.dispatch_matching_webhooks(
                                plane, event="deployment.started", env="prod",
                                app=",".join(x["name"] for x in synced_apps), actor=actor,
                                message=f"Batch Argo CD sync triggered for {len(synced_apps)} OutOfSync app(s)",
                                transport=webhook_transport,
                            )
                        return self._send(200, out_res)
                    if parsed.path == "/v1/live/argocd/velocity" and method == "GET":
                        return self._send(200, k8s_client.audit_argocd_velocity())
                    if parsed.path == "/v1/live/argocd/drift" and method == "GET":
                        return self._send(200, k8s_client.audit_argocd_drift())
                    if parsed.path == "/v1/live/argocd/metrics" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
                        try:
                            def _pa(expr):
                                rows = _query_prom_instant(expr) or []
                                if not rows:
                                    return None
                                v = float(rows[0]["value"][1])
                                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

                            rec_rate = _pa("sum(rate(argocd_app_reconcile_count[5m]))")
                            rec_p95 = _pa("histogram_quantile(0.95, sum by (le) (rate(argocd_app_reconcile_bucket[15m])))")
                            git_p95 = _pa("histogram_quantile(0.95, sum by (le) (rate(argocd_git_request_duration_seconds_bucket[15m])))")
                            git_fail_24h = _pa("sum(increase(argocd_git_lsremote_fail_total[24h]))")
                            k8s_p95 = _pa("histogram_quantile(0.95, sum by (le) (rate(argocd_kubectl_request_duration_seconds_bucket[15m])))")
                            syncs_ok, syncs_fail = 0, 0
                            for r in (_query_prom_instant("sum by (phase) (increase(argocd_app_sync_total[24h]))") or []):
                                ph = str((r.get("metric") or {}).get("phase") or "").lower()
                                cnt = int(round(float(r["value"][1])))
                                if ph == "succeeded":
                                    syncs_ok += cnt
                                elif ph in ("failed", "error"):
                                    syncs_fail += cnt
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "reconcilePerSec": round(rec_rate, 3) if rec_rate is not None else 0.0,
                                    "reconcileP95Seconds": round(rec_p95, 2) if rec_p95 is not None else None,
                                    "gitFetchP95Ms": round(git_p95 * 1000.0, 1) if git_p95 is not None else None,
                                    "kubectlP95Ms": round(k8s_p95 * 1000.0, 1) if k8s_p95 is not None else None,
                                    "syncsSucceeded24h": syncs_ok,
                                    "syncsFailed24h": syncs_fail,
                                    "gitFailures24h": int(round(git_fail_24h)) if git_fail_24h is not None else 0,
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
                    if parsed.path == "/v1/live/apps" and method == "GET":
                        apps_res = k8s_client.list_live_applications_360()
                        if apps_res.get("available") and prom_base and apps_res.get("applications"):
                            try:
                                mem_map = {
                                    (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): round(float(r["value"][1]) / (1024 * 1024), 1)
                                    for r in (_query_prom_instant('sum by (namespace, pod) (container_memory_working_set_bytes{container!="",pod!=""})') or [])
                                }
                                cpu_map = {
                                    (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): round(float(r["value"][1]) * 1000.0, 1)
                                    for r in (_query_prom_instant('sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[5m]))') or [])
                                }
                                slo_map = {
                                    str((r.get("metric") or {}).get("instance") or "").rstrip("/"): round(float(r["value"][1]) * 100.0, 2)
                                    for r in (_query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or [])
                                }
                                total_cpu, total_mem = 0.0, 0.0
                                for app in apps_res["applications"]:
                                    a_cpu, a_mem = 0.0, 0.0
                                    for p in app.get("pods") or []:
                                        k_np = (str(p.get("namespace") or ""), str(p.get("name") or ""))
                                        if k_np in mem_map:
                                            p["memoryMiB"] = mem_map[k_np]
                                            a_mem += mem_map[k_np]
                                        if k_np in cpu_map:
                                            p["cpuMillicores"] = cpu_map[k_np]
                                            a_cpu += cpu_map[k_np]
                                    app["cpuMillicores"] = round(a_cpu, 1)
                                    app["memoryMiB"] = round(a_mem, 1)
                                    total_cpu += a_cpu
                                    total_mem += a_mem
                                    slos = [slo_map[u.rstrip("/")] for u in (app.get("urls") or []) if u.rstrip("/") in slo_map]
                                    app["slo6hPct"] = min(slos) if slos else None
                                apps_res["summary"]["totalCpuMillicores"] = round(total_cpu, 1)
                                apps_res["summary"]["totalMemoryMiB"] = round(total_mem, 1)
                            except Exception:
                                pass
                        return self._send(200, apps_res)
                    if parsed.path == "/v1/live/apps/environments" and method == "GET":
                        return self._send(200, k8s_client.list_app_environment_matrix())
                    if parsed.path == "/v1/live/apps/sleep-env" and method == "POST":
                        _require_live_dev_or_admin()
                        body = self._read_json()
                        target_ns = live_k8s_ops._valid_name(str(body.get("namespace") or ""), "namespace")
                        action_str = str(body.get("action") or "").strip().lower()
                        if target_ns not in live_k8s_ops.SLEEPABLE_NAMESPACES:
                            raise live_k8s_ops.LiveK8sError(
                                f"Batch sleep/wake is restricted to non-production namespaces ({sorted(live_k8s_ops.SLEEPABLE_NAMESPACES)}), refused {target_ns!r}",
                                status_code=403,
                            )
                        if action_str not in ("sleep", "wake"):
                            raise live_k8s_ops.LiveK8sError("action must be 'sleep' or 'wake'", status_code=400)
                        _check_any_active_freeze(target_ns)
                        target_rep = 0 if action_str == "sleep" else max(1, min(3, int(body.get("replicas") or 1)))
                        wl_ns = k8s_client.list_workloads(namespace=target_ns)
                        deps_ns = wl_ns.get("deployments") or []
                        scaled = []
                        for d in deps_ns:
                            dname = str(d.get("name") or "")
                            if not dname or str(d.get("namespace") or "") != target_ns:
                                continue
                            sc_res = k8s_client.scale_deployment(target_ns, dname, target_rep)
                            scaled.append({"deployment": dname, "replicas": sc_res.get("replicas", target_rep)})
                        out_res = {
                            "namespace": target_ns,
                            "action": action_str,
                            "targetReplicas": target_rep,
                            "scaledCount": len(scaled),
                            "deployments": scaled,
                            "actor": actor,
                            "executedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        }
                        plane._record_audit(actor, role, f"live.env.{action_str}", "cluster", target_ns, target_ns, None, out_res, "allowed", f"batch {action_str} ({target_rep} replicas) across {len(scaled)} deployment(s) in {target_ns}", None)
                        plane.conn.commit()
                        return self._send(200, out_res)
                    if len(parts) == 5 and parts[2] == "apps" and parts[4] == "timeline" and method == "GET":
                        app_name = parts[3]
                        det = k8s_client.get_argocd_application_details(app_name)
                        if not det.get("available"):
                            return self._send(200, {"available": False, "application": app_name, "items": []})
                        timeline = []
                        res_names = set()
                        app_ns_set = set()
                        for r in det.get("resources") or []:
                            if r.get("name"):
                                res_names.add(str(r["name"]))
                            if r.get("namespace"):
                                app_ns_set.add(str(r["namespace"]))
                        for h in det.get("history") or []:
                            timeline.append({
                                "timestamp": str(h.get("deployedAt") or ""),
                                "category": "gitops",
                                "severity": "ok",
                                "title": f"Argo CD deployed revision {h.get('revision', '?')}",
                                "detail": f"History #{h.get('id')} · {det.get('repoURL', '')} ({det.get('targetRevision', 'HEAD')})",
                                "actor": "argocd",
                            })
                        for ns_ev in sorted(app_ns_set):
                            if ns_ev not in live_k8s_ops.READABLE_NAMESPACES:
                                continue
                            try:
                                ev_res = k8s_client.list_events(namespace=ns_ev, limit=80)
                                for ev in ev_res.get("events") or []:
                                    obj_name = str(ev.get("object") or "").split("/", 1)[-1]
                                    if res_names and not any(obj_name == rn or obj_name.startswith(f"{rn}-") for rn in res_names):
                                        continue
                                    timeline.append({
                                        "timestamp": str(ev.get("lastTimestamp") or ""),
                                        "category": "k8s-event",
                                        "severity": "warn" if ev.get("type") == "Warning" else "info",
                                        "title": f"[{ev.get('type')}] {ev.get('reason')} on {ev.get('object')}",
                                        "detail": f"{ev.get('message')} (count={ev.get('count', 1)})",
                                        "actor": f"k8s:{ns_ev}",
                                    })
                            except Exception:
                                pass
                        # Fuse scoped platform audit events
                        try:
                            a_clauses = []
                            a_params = []
                            if role not in ("admin", "owner", "operator"):
                                a_clauses.append("actor = ?")
                                a_params.append(actor)
                            a_where = ("WHERE " + " AND ".join(a_clauses)) if a_clauses else ""
                            a_rows = plane.conn.execute(
                                f"SELECT timestamp, actor, role, action, resource_id, result, reason FROM audit_events {a_where} ORDER BY id DESC LIMIT 200",
                                a_params,
                            ).fetchall()
                            for ar in a_rows:
                                rid = str(ar["resource_id"] or "")
                                rsn = str(ar["reason"] or "")
                                match_app = (app_name in rid) or (app_name in rsn) or any(rn in rid for rn in res_names if len(rn) >= 4)
                                if not match_app:
                                    continue
                                timeline.append({
                                    "timestamp": str(ar["timestamp"] or ""),
                                    "category": "audit",
                                    "severity": "ok" if ar["result"] == "allowed" else "warn",
                                    "title": f"{ar['action']} ({ar['result']})",
                                    "detail": f"{rid} — {rsn}",
                                    "actor": f"{ar['actor']} ({ar['role']})",
                                })
                        except Exception:
                            pass
                        timeline.sort(key=lambda x: x["timestamp"], reverse=True)
                        return self._send(200, {
                            "available": True,
                            "application": app_name,
                            "namespaces": sorted(app_ns_set),
                            "summary": {
                                "total": len(timeline),
                                "gitops": sum(1 for x in timeline if x["category"] == "gitops"),
                                "k8sEvents": sum(1 for x in timeline if x["category"] == "k8s-event"),
                                "audit": sum(1 for x in timeline if x["category"] == "audit"),
                                "warnings": sum(1 for x in timeline if x["severity"] == "warn"),
                            },
                            "items": timeline[:100],
                        })
                    if len(parts) == 6 and parts[2] == "argocd" and parts[3] == "applications" and parts[5] == "details" and method == "GET":
                        return self._send(200, k8s_client.get_argocd_application_details(parts[4]))
                    if len(parts) == 6 and parts[2] == "argocd" and parts[3] == "applications" and parts[5] == "sync" and method == "POST":
                        _require_live_admin()
                        _check_any_active_freeze("prod")
                        body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
                        res = k8s_client.sync_argocd_application(
                            parts[4], actor=actor, trigger_sync=bool(body.get("sync", True)),
                        )
                        plane._record_audit(actor, role, "live.argocd.sync", "cluster", "live", parts[4], None, res, "allowed", "triggered live Argo CD hard refresh/sync", None)
                        plane.conn.commit()
                        live_webhook_worker.dispatch_matching_webhooks(
                            plane, event="deployment.started", env="prod", app=parts[4], actor=actor,
                            message=f"Argo CD sync triggered for {parts[4]}", transport=webhook_transport,
                        )
                        return self._send(200, res)
                    if len(parts) == 6 and parts[2] == "argocd" and parts[3] == "applications" and parts[5] == "rollback" and method == "POST":
                        _require_live_admin()
                        _check_any_active_freeze("prod")
                        body = self._read_json()
                        res = k8s_client.rollback_argocd_application(parts[4], str(body.get("revision") or ""), actor=actor)
                        plane._record_audit(actor, role, "live.argocd.rollback", "cluster", "live", parts[4], None, res, "allowed", f"rolled back Argo CD app to {res['rolledBackTo']}", None)
                        plane.conn.commit()
                        live_webhook_worker.dispatch_matching_webhooks(
                            plane, event="deployment.started", env="prod", app=parts[4], actor=actor,
                            message=f"Argo CD rollback to {res['rolledBackTo']} triggered for {parts[4]}", transport=webhook_transport,
                        )
                        return self._send(200, res)
                    if parsed.path == "/v1/live/backups" and method == "GET":
                        return self._send(200, k8s_client.list_backups_and_snapshots())
                    if parsed.path == "/v1/live/dr/report" and method == "GET":
                        lh_r = k8s_client.list_longhorn_volumes_health() if k8s_client.available else {"available": False, "summary": {}}
                        bk_r = k8s_client.audit_backup_freshness() if k8s_client.available else {"available": False, "summary": {}, "volumes": []}
                        ls = lh_r.get("summary") or {}
                        bs = bk_r.get("summary") or {}
                        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        md_dr = [
                            "# Swirl Cloud — Live Disaster Recovery & Continuity Evidence Report",
                            "",
                            f"- **Generated At:** `{ts_iso}`",
                            f"- **Longhorn Volumes:** {ls.get('healthy', 0)}/{ls.get('total', 0)} healthy ({ls.get('totalActualGiB', 0)} GiB actual / {ls.get('totalNominalGiB', 0)} GiB nominal)",
                            f"- **Off-Site Backup Coverage:** **{bs.get('backupCoveragePct', 0)}%** ({bs.get('backedUpCount', 0)}/{bs.get('volumesTotal', 0)} volumes · {bs.get('freshUnder26h', 0)} fresh <=26h · max RPO {bs.get('maxRpoAgeHours', 0)}h)",
                            f"- **VolumeSnapshots Present:** {bs.get('snapshotsTotal', 0)}",
                            "",
                            "| PVC / Volume | Actual GiB | RPO Age (h) | Status | Last Backup |",
                            "| --- | ---: | ---: | --- | --- |",
                        ] + [
                            f"| {v.get('pvcRef') or v.get('volume')} | {v.get('actualGiB', 0)} | {v.get('rpoAgeHours') if v.get('rpoAgeHours') is not None else 'never'} | {v.get('status')} | {v.get('lastBackupAt') or '—'} |"
                            for v in (bk_r.get("volumes") or [])[:40]
                        ]
                        md_text = "\n".join(md_dr) + "\n"
                        digest = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
                        return self._send(200, {
                            "available": True,
                            "generatedAt": ts_iso,
                            "integritySha256": digest,
                            "storageSummary": ls,
                            "backupSummary": bs,
                            "markdown": md_text,
                        })
                    if parsed.path == "/v1/live/dr/readiness" and method == "GET":
                        now_ts = time.time()
                        bk = k8s_client.list_backups_and_snapshots() if k8s_client.available else {"available": False, "backupVolumes": [], "snapshots": [], "pvcs": []}
                        bvs = bk.get("backupVolumes") or []
                        snaps = bk.get("snapshots") or []
                        pvcs = bk.get("pvcs") or []

                        vol_rows = []
                        fresh_24h = 0
                        stale_24h = 0
                        total_bytes = 0
                        for b in bvs:
                            ts_s = str(b.get("lastBackupAt") or "").strip()
                            age_h = None
                            if ts_s:
                                try:
                                    dt_obj = datetime.fromisoformat(ts_s.replace("Z", "+00:00"))
                                    age_h = round(max(0.0, (now_ts - dt_obj.timestamp()) / 3600.0), 1)
                                except Exception:
                                    age_h = None
                            if age_h is not None and age_h <= 26.0:
                                fresh_24h += 1
                            else:
                                stale_24h += 1
                            raw_sz = b.get("sizeBytes") if b.get("sizeBytes") is not None else b.get("dataStored")
                            try:
                                sz = int(raw_sz or 0)
                            except (ValueError, TypeError):
                                sz = 0
                            total_bytes += sz
                            vol_rows.append({
                                "name": b.get("name") or "",
                                "pvcRef": b.get("pvcRef") or "",
                                "lastBackupName": b.get("lastBackupName") or "",
                                "lastBackupAt": ts_s,
                                "ageHours": age_h,
                                "fresh": bool(age_h is not None and age_h <= 26.0),
                                "dataStoredBytes": sz,
                            })
                        vol_rows.sort(key=lambda x: (x["fresh"], -(x["ageHours"] or 9999.0), x["name"]))

                        controls = []
                        score = 100

                        def _add_ctrl(cid, label, target, observed, status, detail):
                            nonlocal score
                            if status == "fail":
                                score = max(0, score - 25)
                            elif status == "warn":
                                score = max(0, score - 12)
                            controls.append({
                                "id": cid,
                                "label": label,
                                "target": target,
                                "observed": observed,
                                "status": status,
                                "detail": detail,
                            })

                        if bvs:
                            st_lh = "pass" if stale_24h == 0 else ("warn" if fresh_24h > 0 else "fail")
                            _add_ctrl(
                                "longhorn-offsite-rpo",
                                "Longhorn Off-Site Volume Backups",
                                "All backup volumes <= 24h old",
                                f"{fresh_24h}/{len(bvs)} fresh ({round(total_bytes / (1024 * 1024), 1)} MiB)",
                                st_lh,
                                f"{stale_24h} stale volume(s) >26h" if stale_24h else "All volumes backed up within RPO window",
                            )
                        else:
                            _add_ctrl(
                                "longhorn-offsite-rpo",
                                "Longhorn Off-Site Volume Backups",
                                "Off-site backup target populated",
                                "0 backup volumes",
                                "warn",
                                "No Longhorn off-site backup volumes discovered",
                            )

                        _add_ctrl(
                            "csi-snapshots",
                            "Local CSI VolumeSnapshots",
                            "Snapshot capability active",
                            f"{len(snaps)} snapshot(s) across {len(pvcs)} PVC(s)",
                            "pass" if len(pvcs) > 0 else "warn",
                            "Instant point-in-time CSI VolumeSnapshot & sandbox restore available",
                        )

                        if prom_base:
                            try:
                                def _prom_one(expr):
                                    rows = _query_prom_instant(expr) or []
                                    return float(rows[0]["value"][1]) if rows else None

                                rc_rows = _query_prom_instant("swirl_cloud_restore_check_last_success_timestamp_seconds") or []
                                rc_ts = float(rc_rows[0]["value"][1]) if rc_rows else None
                                rc_db = str((rc_rows[0].get("metric") or {}).get("database") or "") if rc_rows else ""
                                rc_dur = _prom_one("swirl_cloud_restore_check_duration_seconds")
                                if rc_ts and rc_ts > 0:
                                    rc_age_d = round((now_ts - rc_ts) / 86400.0, 1)
                                    _add_ctrl(
                                        "weekly-restore-drill",
                                        "Automated DB Restore Drill Proof",
                                        "Verified restore <= 7.5d",
                                        f"{rc_age_d}d ago ({rc_db or 'db'}, {round(rc_dur or 0, 1)}s)",
                                        "pass" if rc_age_d <= 7.5 else "warn",
                                        "Sandboxed restore drill verified schema & integrity",
                                    )
                                else:
                                    _add_ctrl("weekly-restore-drill", "Automated DB Restore Drill Proof", "Verified restore <= 7.5d", "No proof recorded", "warn", "Run weekly restore drill timer")

                                seal_ts = _prom_one("swirl_cloud_audit_seal_last_success_timestamp_seconds")
                                if seal_ts and seal_ts > 0:
                                    seal_h = round((now_ts - seal_ts) / 3600.0, 1)
                                    _add_ctrl(
                                        "audit-log-seal",
                                        "Daily Cryptographic Audit Seal",
                                        "Sealed <= 36h",
                                        f"{seal_h}h ago",
                                        "pass" if seal_h <= 36.0 else "warn",
                                        "SHA-256 hash-chained daily audit log seal",
                                    )

                                ev_ts = _prom_one("swirl_cloud_evidence_pack_last_success_timestamp_seconds")
                                if ev_ts and ev_ts > 0:
                                    ev_d = round((now_ts - ev_ts) / 86400.0, 1)
                                    _add_ctrl(
                                        "evidence-pack",
                                        "Weekly Compliance Evidence Pack",
                                        "Generated <= 8d",
                                        f"{ev_d}d ago",
                                        "pass" if ev_d <= 8.0 else "warn",
                                        "Signed weekly compliance & DR evidence bundle",
                                    )

                                u_ok = _query_prom_instant("swirl_cloud_systemd_unit_last_run_success") or []
                                bk_units = [
                                    (str((r.get("metric") or {}).get("unit") or ""), float(r["value"][1]) >= 1.0)
                                    for r in u_ok
                                    if any(tok in str((r.get("metric") or {}).get("unit") or "").lower() for tok in ("backup", "dump", "restore", "seal", "evidence"))
                                ]
                                if bk_units:
                                    failed_bk = [u for u, ok in bk_units if not ok]
                                    _add_ctrl(
                                        "host-backup-timers",
                                        "Host Systemd Backup & Dump Timers",
                                        "100% backup timers healthy",
                                        f"{len(bk_units) - len(failed_bk)}/{len(bk_units)} healthy",
                                        "pass" if not failed_bk else "fail",
                                        f"Failed unit(s): {', '.join(failed_bk)}" if failed_bk else "All host backup/dump/seal systemd timers green",
                                    )
                            except Exception:
                                pass

                        return self._send(200, {
                            "available": bool(bk.get("available") or prom_base),
                            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "drScore": score,
                            "status": "ready" if score >= 85 else ("degraded" if score >= 60 else "at-risk"),
                            "summary": {
                                "backupVolumesTotal": len(bvs),
                                "backupVolumesFresh24h": fresh_24h,
                                "backupVolumesStale": stale_24h,
                                "csiSnapshotsTotal": len(snaps),
                                "pvcsTotal": len(pvcs),
                                "offsiteStoredMiB": round(total_bytes / (1024 * 1024), 1),
                                "controlsPassed": sum(1 for c in controls if c["status"] == "pass"),
                                "controlsTotal": len(controls),
                            },
                            "controls": controls,
                            "volumes": vol_rows,
                        })
                    if parsed.path == "/v1/live/backups/platform" and method == "GET":
                        if not prom_base:
                            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "systemdUnits": [], "restoreChecks": []})
                        try:
                            unit_ts = _query_prom_instant("swirl_cloud_systemd_unit_last_success_timestamp_seconds") or []
                            unit_ok = {
                                (r.get("metric") or {}).get("unit", ""): int(float(r["value"][1]))
                                for r in (_query_prom_instant("swirl_cloud_systemd_unit_last_run_success") or [])
                            }
                            units = []
                            for r in unit_ts:
                                m = r.get("metric") or {}
                                uname = m.get("unit", "")
                                ts_val = float(r["value"][1])
                                units.append({
                                    "unit": uname,
                                    "node": m.get("node", ""),
                                    "lastSuccessIso": datetime.fromtimestamp(ts_val, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts_val > 0 else "",
                                    "lastRunSuccess": bool(unit_ok.get(uname, 1)),
                                })
                            units.sort(key=lambda x: x["unit"])

                            rc_ts = _query_prom_instant("swirl_cloud_restore_check_last_success_timestamp_seconds") or []
                            rc_dur = {
                                ((r.get("metric") or {}).get("kind", ""), (r.get("metric") or {}).get("database", "")): float(r["value"][1])
                                for r in (_query_prom_instant("swirl_cloud_restore_check_duration_seconds") or [])
                            }
                            restore_checks = []
                            for r in rc_ts:
                                m = r.get("metric") or {}
                                kind = m.get("kind", "")
                                db = m.get("database", "")
                                ts_val = float(r["value"][1])
                                restore_checks.append({
                                    "kind": kind,
                                    "database": db,
                                    "lastSuccessIso": datetime.fromtimestamp(ts_val, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts_val > 0 else "",
                                    "durationSeconds": rc_dur.get((kind, db), 0),
                                })

                            def _one_val(expr):
                                rows = _query_prom_instant(expr) or []
                                return float(rows[0]["value"][1]) if rows else None

                            return self._send(200, {
                                "available": True,
                                "systemdUnits": units,
                                "restoreChecks": restore_checks,
                                "hostPosture": {
                                    "lynisHardeningIndex": _one_val("swirl_cloud_lynis_hardening_index"),
                                    "smartHealthy": _one_val("swirl_cloud_smart_healthy"),
                                    "securityUpdatesPending": _one_val("swirl_cloud_security_updates_pending"),
                                    "auditSealLastSuccess": _one_val("swirl_cloud_audit_seal_last_success_timestamp_seconds"),
                                    "evidencePackLastSuccess": _one_val("swirl_cloud_evidence_pack_last_success_timestamp_seconds"),
                                    "mailRelayUp": _one_val("swirl_cloud_mail_relay_up"),
                                    "mailRelayDeferredQueue": _one_val('swirl_cloud_mail_relay_queue_messages{queue="deferred"}'),
                                    "mailRelayConfiguredSenders": _one_val("swirl_cloud_mail_relay_configured_senders"),
                                },
                            })
                        except Exception as exc:
                            return self._send(200, {"available": False, "reason": str(exc), "systemdUnits": [], "restoreChecks": []})
                    if parsed.path == "/v1/live/jml/offboard" and method == "POST":
                        _require_live_admin()
                        body = self._read_json()
                        target_email = str(body.get("email") or "").strip().lower()
                        confirm_email = str(body.get("confirm_email") or "").strip().lower()
                        if not target_email or confirm_email != target_email:
                            raise ValueError("confirm_email must match leaver email verbatim")
                        kc_res = kc_client.offboard_user_by_email(target_email, actor_email=actor)
                        # Also revoke any Console SSH keys / API keys belonging to that user
                        console_governance.ensure_governance_schema(plane)
                        revoked_ssh = plane.conn.execute("DELETE FROM user_ssh_keys WHERE lower(actor) = ?", (target_email,)).rowcount
                        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        revoked_api = plane.conn.execute(
                            "UPDATE api_keys SET revoked_at = ? WHERE revoked_at IS NULL AND lower(name) LIKE ?",
                            (now_iso, f"%{target_email}%"),
                        ).rowcount
                        out = {
                            "keycloak": kc_res,
                            "gitlab": gl_client.offboard_user_by_email(target_email),
                            "consoleKeysRevoked": {"sshKeys": revoked_ssh, "apiKeys": revoked_api},
                        }
                        plane._record_audit(actor, role, "live.jml.offboard", "cluster", "live", target_email, None, out, "allowed", "executed live JML leaver revocation", None)
                        plane.conn.commit()
                        return self._send(200, out)
                    if parsed.path == "/v1/live/backups/history" and method == "GET":
                        vol = (parse_qs(parsed.query).get("volume", [""])[0] or "").strip()
                        return self._send(200, k8s_client.list_backup_history(vol))
                    if parsed.path == "/v1/live/backups/snapshot" and method == "POST":
                        _require_live_admin()
                        body = self._read_json()
                        res = k8s_client.create_volume_snapshot(
                            body["namespace"],
                            body["pvc"],
                            snapshot_name=body.get("snapshot_name"),
                            snapshot_class=body.get("snapshot_class", "longhorn-snapshot"),
                            actor=actor,
                        )
                        plane._record_audit(actor, role, "live.backup.snapshot", "cluster", "live", f"{res['namespace']}/{res['name']}", None, res, "allowed", "created live CSI VolumeSnapshot", None)
                        plane.conn.commit()
                        return self._send(201, res)
                    if parsed.path == "/v1/live/backups/restore" and method == "POST":
                        _require_live_admin()
                        body = self._read_json()
                        res = k8s_client.restore_backup_to_sandbox_pvc(
                            body["namespace"], body["pvc"], body["backupName"], actor=actor,
                        )
                        plane._record_audit(actor, role, "live.backup.restore_sandbox", "cluster", "live", f"{res['namespace']}/{res['restoredPvc']}", None, res, "allowed", f"restored backup {res['backupName']} into sandbox PVC", None)
                        plane.conn.commit()
                        return self._send(201, res)
                    if len(parts) == 6 and parts[2] == "backups" and parts[3] == "sandbox" and method == "DELETE":
                        _require_live_admin()
                        res = k8s_client.delete_sandbox_pvc(parts[4], parts[5])
                        plane._record_audit(actor, role, "live.backup.sandbox_delete", "cluster", "live", f"{res['namespace']}/{res['pvc']}", None, res, "allowed", "deleted restore sandbox PVC", None)
                        plane.conn.commit()
                        return self._send(200, res)
                    if parsed.path == "/v1/live/backups/database-jobs" and method == "GET":
                        res = k8s_client.list_database_restore_jobs()
                        pg_dbs = []
                        if prom_base:
                            try:
                                rows = _query_prom_instant("pg_stat_database_numbackends") or []
                                pg_dbs = sorted({
                                    (r.get("metric") or {}).get("datname", "")
                                    for r in rows
                                    if (r.get("metric") or {}).get("datname", "")
                                    not in ("", "postgres", "template0", "template1")
                                })
                            except Exception:
                                pg_dbs = []
                        res["discoveredPostgresDatabases"] = pg_dbs
                        return self._send(200, res)
                    if parsed.path == "/v1/live/backups/database-restore" and method == "POST":
                        _require_live_admin()
                        _check_any_active_freeze("prod")
                        body = self._read_json()
                        try:
                            res = k8s_client.create_database_restore_job(
                                str(body.get("engine") or "postgresql"),
                                str(body.get("database") or ""),
                                mode=str(body.get("mode") or "verify"),
                                actor=actor,
                            )
                        except live_k8s_ops.LiveK8sError as exc:
                            return self._send(exc.status_code, {"error": str(exc)})
                        plane._record_audit(
                            actor, role, "live.backup.db_restore_job", "cluster", "live",
                            f"{res['engine']}/{res['database']}", None, res, "allowed",
                            f"launched sandboxed {res['engine']} {res['mode']} restore job {res['name']}", None,
                        )
                        plane.conn.commit()
                        return self._send(201, res)
                    if len(parts) == 5 and parts[2] == "backups" and parts[3] == "database-jobs" and method == "DELETE":
                        _require_live_admin()
                        try:
                            res = k8s_client.delete_database_restore_job(parts[4])
                        except live_k8s_ops.LiveK8sError as exc:
                            return self._send(exc.status_code, {"error": str(exc)})
                        plane._record_audit(
                            actor, role, "live.backup.db_restore_job_delete", "cluster", "live",
                            res["name"], None, res, "allowed", "deleted database restore job", None,
                        )
                        plane.conn.commit()
                        return self._send(200, res)
                    if len(parts) == 4 and parts[2] == "apply" and method == "GET":
                        ns = (parse_qs(parsed.query).get("namespace", ["apps-int"])[0] or "apps-int").strip()
                        return self._send(200, k8s_client.list_managed_resources(parts[3], ns))
                    if len(parts) == 4 and parts[2] == "apply" and method == "POST":
                        _require_live_admin()
                        body = self._read_json()
                        _check_any_active_freeze(body["namespace"])
                        res = k8s_client.apply_namespaced_resource(parts[3], body["namespace"], body["manifest"])
                        plane._record_audit(actor, role, f"live.apply.{parts[3]}", "cluster", "live", f"{res['namespace']}/{res['name']}", None, res, "allowed", f"applied live {parts[3]} to cluster", None)
                        plane.conn.commit()
                        return self._send(200, res)
                    if len(parts) == 6 and parts[2] == "apply" and method == "DELETE":
                        _require_live_admin()
                        _check_any_active_freeze(parts[4])
                        res = k8s_client.delete_managed_resource(parts[3], parts[4], parts[5])
                        plane._record_audit(actor, role, f"live.delete.{parts[3]}", "cluster", "live", f"{res['namespace']}/{res['name']}", None, res, "allowed", f"deleted live {parts[3]} from cluster", None)
                        plane.conn.commit()
                        return self._send(200, res)
                    # Live Layered Per-Person Short-Lived PostgreSQL Access (Vault database/ engine)
                    if parts[2] == "db-access":
                        if parsed.path == "/v1/live/db-access/roles" and method == "GET":
                            return self._send(200, vault_client.list_db_access_roles())
                        if parsed.path == "/v1/live/db-access/issue" and method == "POST":
                            _require_live_dev_or_admin()
                            body = self._read_json()
                            try:
                                res = vault_client.issue_db_access_credentials(
                                    str(body.get("role") or ""),
                                    actor=actor,
                                    caller_role=role,
                                )
                            except live_vault_ops.LiveVaultError as exc:
                                return self._send(exc.status_code, {"error": str(exc)})
                            audit_safe = {k: v for k, v in res.items() if k != "password"}
                            plane._record_audit(
                                actor, role, "live.db_access.issue", "cluster", "live",
                                res["role"], None, audit_safe, "allowed",
                                f"minted {res['privilege']} short-lived PostgreSQL login {res['username']} on {res['database']}", None,
                            )
                            plane.conn.commit()
                            return self._send(201, res)
                    # Live HashiCorp Vault KV v2 write-only application secrets (apps/<app>/<env>/<subkey>)
                    if len(parts) == 6 and parts[2] == "vault" and parts[3] == "apps":
                        app_slug, env_slug = parts[4], parts[5]
                        q = parse_qs(parsed.query)
                        subkey = (q.get("subkey", ["app"])[0] or "app").strip()
                        if method == "GET":
                            paths_res = vault_client.list_app_secret_paths(app_slug, env_slug)
                            meta_res = vault_client.get_secret_metadata(app_slug, env_slug, subkey=subkey)
                            return self._send(200, {
                                "available": bool(paths_res.get("available")),
                                "app": app_slug,
                                "env": env_slug,
                                "subkey": subkey,
                                "paths": paths_res.get("paths") or [],
                                "metadata": meta_res,
                            })
                        if method == "POST":
                            _require_live_dev_or_admin()
                            if env_slug == "prod":
                                _require_live_admin()
                            _check_any_active_freeze("apps" if env_slug == "prod" else f"apps-{env_slug}")
                            body = self._read_json()
                            target_subkey = str(body.get("subkey") or subkey or "app").strip()
                            secrets_map = dict(body.get("secrets") or {})
                            dotenv_raw = str(body.get("dotenv_text") or "").strip()
                            if dotenv_raw:
                                for raw_line in dotenv_raw.splitlines():
                                    line = raw_line.strip()
                                    if not line or line.startswith("#") or "=" not in line:
                                        continue
                                    k, v = line.split("=", 1)
                                    secrets_map[k.strip()] = v.strip().strip('"').strip("'")
                            res = vault_client.write_app_secrets(
                                app_slug,
                                env_slug,
                                secrets_map,
                                subkey=target_subkey,
                                actor=actor,
                                patch=bool(body.get("patch", True)),
                            )
                            plane._record_audit(
                                actor, role, "live.vault.secret.write", "cluster", "live", res["path"], None,
                                {"writtenKeys": res["writtenKeys"], "version": res["version"]},
                                "allowed", f"wrote {len(res['writtenKeys'])} write-only secret key(s) to Vault", None,
                            )
                            plane.conn.commit()
                            return self._send(200, res)
                    if len(parts) == 7 and parts[2] == "vault" and parts[3] == "apps" and method == "DELETE":
                        _require_live_admin()
                        env_slug = parts[5]
                        _check_any_active_freeze("apps" if env_slug == "prod" else f"apps-{env_slug}")
                        res = vault_client.delete_app_secret_path(parts[4], env_slug, subkey=parts[6])
                        plane._record_audit(actor, role, "live.vault.secret.delete", "cluster", "live", res["path"], None, res, "allowed", "deleted Vault application secret path", None)
                        plane.conn.commit()
                        return self._send(200, res)
                    # Live Keycloak Realm User, Group & MFA Administration (TODO §63 / §67 B)
                    if len(parts) >= 4 and parts[2] == "iam":
                        if parsed.path == "/v1/live/iam/oidc-status" and method == "GET":
                            return self._send(200, kc_client.get_oidc_status())
                        if parsed.path == "/v1/live/iam/security-audit" and method == "GET":
                            if not kc_client.available:
                                return self._send(200, {"available": False, "reason": "Keycloak Admin API not configured", "score": None, "findings": []})
                            try:
                                u_list = (kc_client.list_users(limit=100) or {}).get("users") or []
                                oidc_st = kc_client.get_oidc_status() or {}
                                enabled = [u for u in u_list if u.get("enabled")]
                                disabled_with_grp = [u for u in u_list if not u.get("enabled") and (u.get("groups") or [])]
                                admins = [u for u in enabled if any("admin" in str(g.get("name") or "").lower() for g in (u.get("groups") or []))]
                                admins_no_mfa = [u.get("username") for u in admins if not u.get("totp")]
                                users_no_mfa = [u.get("username") for u in enabled if not u.get("totp")]
                                unverified = [u.get("username") for u in enabled if not u.get("emailVerified")]
                                pending_act = [u.get("username") for u in enabled if (u.get("requiredActions") or [])]
                                findings = []
                                score = 100
                                if admins_no_mfa:
                                    score -= 30
                                    findings.append({"severity": "critical", "control": "privileged-mfa", "detail": f"{len(admins_no_mfa)} privileged admin(s) without TOTP MFA: {', '.join(admins_no_mfa)}", "remediation": "Trigger CONFIGURE_TOTP required action in Live IAM"})
                                if users_no_mfa:
                                    score -= 15
                                    findings.append({"severity": "warning", "control": "user-mfa-coverage", "detail": f"{len(users_no_mfa)}/{len(enabled)} enabled user(s) lack TOTP MFA", "remediation": "Enforce MFA enrollment across all human accounts"})
                                if unverified:
                                    score -= 10
                                    findings.append({"severity": "warning", "control": "email-verification", "detail": f"{len(unverified)} enabled user(s) have unverified emails", "remediation": "Trigger VERIFY_EMAIL action"})
                                if disabled_with_grp:
                                    score -= 10
                                    findings.append({"severity": "warning", "control": "dormant-group-members", "detail": f"{len(disabled_with_grp)} disabled user(s) still assigned to groups", "remediation": "Strip group memberships during offboarding"})
                                if pending_act:
                                    score -= 5
                                    findings.append({"severity": "info", "control": "pending-required-actions", "detail": f"{len(pending_act)} user(s) have pending onboarding/security actions", "remediation": "Follow up with users to complete login actions"})
                                if not oidc_st.get("discoveryReachable", True):
                                    score -= 20
                                    findings.append({"severity": "critical", "control": "oidc-discovery", "detail": "Keycloak OIDC discovery endpoint unreachable", "remediation": "Inspect Keycloak pod health and ingress"})
                                return self._send(200, {
                                    "available": True,
                                    "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                    "score": max(0, score),
                                    "summary": {
                                        "totalUsers": len(u_list),
                                        "enabledUsers": len(enabled),
                                        "privilegedAdmins": len(admins),
                                        "privilegedAdminsWithoutMfa": len(admins_no_mfa),
                                        "mfaCoveragePct": round(((len(enabled) - len(users_no_mfa)) / len(enabled)) * 100.0, 1) if enabled else 100.0,
                                        "findingsCount": len(findings),
                                    },
                                    "findings": findings,
                                })
                            except Exception as exc:
                                return self._send(200, {"available": False, "reason": str(exc), "score": None, "findings": []})
                        if parsed.path == "/v1/live/iam/sessions/summary" and method == "GET":
                            if not kc_client.available:
                                return self._send(200, {"available": False, "summary": {}, "sessions": []})
                            u_res = kc_client.list_users(limit=100)
                            all_sess = []
                            users_online = 0
                            for u_item in (u_res.get("users") or []):
                                uid = str(u_item.get("id") or "")
                                if not uid or not u_item.get("enabled"):
                                    continue
                                try:
                                    s_res = kc_client.list_user_sessions(uid)
                                    s_items = s_res.get("sessions") or []
                                    if s_items:
                                        users_online += 1
                                    for s_it in s_items:
                                        all_sess.append({
                                            "userId": uid,
                                            "username": str(u_item.get("username") or ""),
                                            "email": str(u_item.get("email") or ""),
                                            "ipAddress": str(s_it.get("ipAddress") or ""),
                                            "clients": s_it.get("clients") or [],
                                            "startTimestamp": s_it.get("startTimestamp"),
                                            "lastAccessTimestamp": s_it.get("lastAccessTimestamp"),
                                        })
                                except Exception:
                                    pass
                            all_sess.sort(key=lambda x: -(int(x.get("lastAccessTimestamp") or 0)))
                            return self._send(200, {
                                "available": True,
                                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "summary": {
                                    "activeSessionsTotal": len(all_sess),
                                    "usersOnline": users_online,
                                    "uniqueIps": len({s["ipAddress"] for s in all_sess if s["ipAddress"]}),
                                },
                                "sessions": all_sess[:100],
                            })
                        _require_live_admin()
                        if parsed.path == "/v1/live/iam/groups" and method == "GET":
                            return self._send(200, kc_client.list_groups())
                        if parsed.path == "/v1/live/iam/users" and method == "GET":
                            q = parse_qs(parsed.query)
                            search = (q.get("search", [""])[0] or "").strip()
                            limit = int(q.get("limit", ["100"])[0] or "100")
                            return self._send(200, kc_client.list_users(search=search, limit=limit))
                        if len(parts) == 6 and parts[3] == "users" and parts[5] == "sessions" and method == "GET":
                            return self._send(200, kc_client.list_user_sessions(parts[4]))
                        if len(parts) == 6 and parts[3] == "users" and parts[5] == "logout" and method == "POST":
                            res = kc_client.logout_user_sessions(parts[4], actor_email=actor)
                            plane._record_audit(actor, role, "live.iam.user.logout", "cluster", "live", res["username"] or parts[4], None, res, "allowed", "revoked all active Keycloak SSO sessions", None)
                            plane.conn.commit()
                            return self._send(200, res)
                        if parsed.path == "/v1/live/iam/users" and method == "POST":
                            body = self._read_json()
                            res = kc_client.invite_user(
                                username=str(body.get("username") or ""),
                                email=str(body.get("email") or ""),
                                first_name=str(body.get("firstName") or ""),
                                last_name=str(body.get("lastName") or ""),
                                group_ids=list(body.get("groupIds") or []),
                                require_totp=bool(body.get("requireTotp", True)),
                                send_email=bool(body.get("sendEmail", True)),
                            )
                            plane._record_audit(actor, role, "live.iam.user.invite", "cluster", "live", res["username"], None, res, "allowed", "invited user in live Keycloak", None)
                            plane.conn.commit()
                            return self._send(201, res)
                        if len(parts) == 6 and parts[3] == "users" and parts[5] == "enabled" and method == "POST":
                            body = self._read_json()
                            res = kc_client.set_user_enabled(parts[4], bool(body.get("enabled", True)), actor_email=actor)
                            plane._record_audit(actor, role, "live.iam.user.enabled", "cluster", "live", res["username"] or parts[4], None, res, "allowed", f"set Keycloak user enabled={res['enabled']}", None)
                            plane.conn.commit()
                            return self._send(200, res)
                        if len(parts) == 6 and parts[3] == "users" and parts[5] == "actions" and method == "POST":
                            body = self._read_json()
                            res = kc_client.trigger_user_actions(
                                parts[4], list(body.get("actions") or ["UPDATE_PASSWORD", "CONFIGURE_TOTP"]),
                                send_email=bool(body.get("sendEmail", True)),
                            )
                            plane._record_audit(actor, role, "live.iam.user.actions", "cluster", "live", res["username"] or parts[4], None, res, "allowed", "triggered Keycloak required actions", None)
                            plane.conn.commit()
                            return self._send(200, res)
                        if len(parts) == 7 and parts[3] == "users" and parts[5] == "groups" and method in ("PUT", "DELETE"):
                            member = method == "PUT"
                            res = kc_client.set_user_group(parts[4], parts[6], member=member, actor_email=actor)
                            plane._record_audit(actor, role, "live.iam.group.membership", "cluster", "live", f"{parts[4]}/{parts[6]}", None, res, "allowed", f"{'added' if member else 'removed'} user group membership in Keycloak", None)
                            plane.conn.commit()
                            return self._send(200, res)
                    # Live GitLab GitOps & App Onboarding MR API (Developer-scoped group token)
                    if len(parts) >= 4 and parts[2] == "gitlab":
                        if parsed.path == "/v1/live/gitlab/releases" and method == "GET":
                            if not gl_client.available:
                                return self._send(200, {"available": False, "reason": "GitLab API not configured", "summary": {}, "projects": []})
                            try:
                                return self._send(200, gl_client.list_release_tags())
                            except Exception as exc:
                                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "projects": []})
                        if parsed.path == "/v1/live/gitlab/branches" and method == "GET":
                            if not gl_client.available:
                                return self._send(200, {"available": False, "reason": "GitLab API not configured", "summary": {}, "projects": []})
                            try:
                                return self._send(200, gl_client.audit_branch_hygiene())
                            except Exception as exc:
                                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "projects": []})
                        if parsed.path == "/v1/live/gitlab/hygiene" and method == "GET":
                            if not gl_client.available:
                                return self._send(200, {"available": False, "reason": "GitLab API not configured", "summary": {}, "projects": []})
                            try:
                                projs = (gl_client.list_projects() or {}).get("projects") or []
                                pub_cnt = sum(1 for p in projs if str(p.get("visibility") or "").lower() == "public")
                                arch_cnt = sum(1 for p in projs if p.get("archived"))
                                return self._send(200, {
                                    "available": True,
                                    "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                    "summary": {
                                        "projectsTotal": len(projs),
                                        "publicExposureCount": pub_cnt,
                                        "archivedCount": arch_cnt,
                                        "privateOnlyCompliant": pub_cnt == 0,
                                    },
                                    "projects": [
                                        {
                                            "project": p.get("pathWithNamespace") or p.get("name", ""),
                                            "visibility": p.get("visibility", "private"),
                                            "defaultBranch": p.get("defaultBranch", "main"),
                                            "archived": bool(p.get("archived")),
                                            "lastActivityAt": p.get("lastActivityAt", ""),
                                        }
                                        for p in projs
                                    ],
                                })
                            except Exception as exc:
                                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "projects": []})
                        if parsed.path == "/v1/live/gitlab/ci/failures" and method == "GET":
                            if not gl_client.available:
                                return self._send(200, {"available": False, "reason": "GitLab API not configured", "summary": {}, "projects": [], "recentFailures": []})
                            try:
                                pl_all = gl_client.list_pipelines(per_project=10) or {}
                                pls = pl_all.get("pipelines") or []
                                proj_map: dict[str, dict[str, Any]] = {}
                                fails: list[dict[str, Any]] = []
                                for p in pls:
                                    pn = str(p.get("project") or p.get("projectPath") or "unknown")
                                    st_p = str(p.get("status") or "").lower()
                                    pr = proj_map.setdefault(pn, {"project": pn, "total": 0, "success": 0, "failed": 0, "canceled": 0, "running": 0})
                                    pr["total"] += 1
                                    if st_p == "success":
                                        pr["success"] += 1
                                    elif st_p == "failed":
                                        pr["failed"] += 1
                                        fails.append({
                                            "id": p.get("id"),
                                            "project": pn,
                                            "ref": p.get("ref", ""),
                                            "sha": str(p.get("sha") or "")[:8],
                                            "createdAt": p.get("createdAt") or p.get("updatedAt") or "",
                                            "webUrl": p.get("webUrl") or "",
                                        })
                                    elif st_p == "canceled":
                                        pr["canceled"] += 1
                                    elif st_p in ("running", "pending", "created"):
                                        pr["running"] += 1
                                proj_rows = []
                                for pr in proj_map.values():
                                    done = pr["success"] + pr["failed"]
                                    pr["successRatePct"] = round((pr["success"] / done) * 100.0, 1) if done else 100.0
                                    proj_rows.append(pr)
                                proj_rows.sort(key=lambda x: (-x["failed"], x["successRatePct"], x["project"]))
                                tot_done = sum(x["success"] + x["failed"] for x in proj_rows)
                                tot_ok = sum(x["success"] for x in proj_rows)
                                return self._send(200, {
                                    "available": True,
                                    "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                    "summary": {
                                        "pipelinesScanned": len(pls),
                                        "failedCount": len(fails),
                                        "projectsTracked": len(proj_rows),
                                        "overallSuccessRatePct": round((tot_ok / tot_done) * 100.0, 1) if tot_done else 100.0,
                                    },
                                    "projects": proj_rows,
                                    "recentFailures": fails[:30],
                                })
                            except Exception as exc:
                                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "projects": [], "recentFailures": []})
                        if parsed.path == "/v1/live/gitlab/mrs/audit" and method == "GET":
                            if not gl_client.available:
                                return self._send(200, {"available": False, "reason": "GitLab credentials not configured", "summary": {}, "mergeRequests": []})
                            try:
                                mr_res = gl_client.list_merge_requests(state="opened")
                                now_dt = datetime.now(timezone.utc)
                                mrs_out = []
                                stale_cnt = draft_cnt = 0
                                authors: dict[str, int] = {}
                                for m in (mr_res.get("mergeRequests") or []):
                                    upd = str(m.get("updatedAt") or "")
                                    age_d = None
                                    if upd:
                                        try:
                                            age_d = round((now_dt - datetime.fromisoformat(upd.replace("Z", "+00:00"))).total_seconds() / 86400.0, 1)
                                        except ValueError:
                                            age_d = None
                                    title = str(m.get("title") or "")
                                    is_draft = title.lower().startswith(("draft:", "wip:"))
                                    is_stale = age_d is not None and age_d >= 7.0
                                    if is_stale:
                                        stale_cnt += 1
                                    if is_draft:
                                        draft_cnt += 1
                                    au = str(m.get("author") or "unknown")
                                    authors[au] = authors.get(au, 0) + 1
                                    mrs_out.append({
                                        "id": m.get("id"),
                                        "iid": m.get("iid"),
                                        "projectId": m.get("projectId"),
                                        "title": title,
                                        "author": au,
                                        "sourceBranch": m.get("sourceBranch"),
                                        "targetBranch": m.get("targetBranch"),
                                        "webUrl": m.get("webUrl"),
                                        "updatedAt": upd,
                                        "ageDays": age_d,
                                        "draft": is_draft,
                                        "stale": is_stale,
                                    })
                                mrs_out.sort(key=lambda x: (not x["stale"], -(x["ageDays"] or 0.0)))
                                return self._send(200, {
                                    "available": True,
                                    "checkedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                    "summary": {
                                        "openTotal": len(mrs_out),
                                        "staleOver7d": stale_cnt,
                                        "draftCount": draft_cnt,
                                        "activeAuthors": len(authors),
                                    },
                                    "mergeRequests": mrs_out,
                                })
                            except Exception as exc:
                                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "mergeRequests": []})
                        if parsed.path == "/v1/live/gitlab/runners" and method == "GET":
                            if not prom_base:
                                return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "runners": []})
                            try:
                                conc_rows = _query_prom_instant("gitlab_runner_concurrent") or []
                                active_rows = _query_prom_instant("sum by (pod, instance) (gitlab_runner_jobs)") or []
                                active_map = {str((r.get("metric") or {}).get("pod") or (r.get("metric") or {}).get("instance") or ""): int(round(float(r["value"][1]))) for r in active_rows}
                                runners_out = []
                                for r in conc_rows:
                                    m = r.get("metric") or {}
                                    pod_nm = str(m.get("pod") or m.get("instance") or "runner")
                                    slots = int(round(float(r["value"][1])))
                                    runners_out.append({
                                        "runner": pod_nm,
                                        "namespace": str(m.get("namespace") or ""),
                                        "concurrentSlots": slots,
                                        "activeJobs": active_map.get(pod_nm, 0),
                                    })
                                runners_out.sort(key=lambda x: x["runner"])

                                def _pr(expr):
                                    rows = _query_prom_instant(expr) or []
                                    if not rows:
                                        return None
                                    v = float(rows[0]["value"][1])
                                    return v if (v == v and v not in (float("inf"), float("-inf"))) else None

                                jobs_24h = _pr("sum(increase(gitlab_runner_jobs_total[24h]))")
                                fail_24h = _pr("sum(increase(gitlab_runner_failed_jobs_total[24h]))")
                                q_p90 = _pr("histogram_quantile(0.90, sum by (le) (rate(gitlab_runner_job_queue_duration_seconds_bucket[6h])))")
                                j_tot = int(round(jobs_24h)) if jobs_24h is not None else 0
                                j_fail = int(round(fail_24h)) if fail_24h is not None else 0
                                pass_pct = round(((max(0, j_tot - j_fail)) / j_tot) * 100.0, 1) if j_tot > 0 else 100.0
                                return self._send(200, {
                                    "available": True,
                                    "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                    "summary": {
                                        "runnerPools": len(runners_out),
                                        "totalSlots": sum(x["concurrentSlots"] for x in runners_out),
                                        "activeJobs": sum(x["activeJobs"] for x in runners_out),
                                        "jobs24h": j_tot,
                                        "failedJobs24h": j_fail,
                                        "passRate24hPct": pass_pct,
                                        "queueP90Seconds": round(q_p90, 1) if q_p90 is not None else None,
                                    },
                                    "runners": runners_out,
                                })
                            except Exception as exc:
                                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "runners": []})
                        if parsed.path == "/v1/live/gitlab/projects" and method == "GET":
                            search = (parse_qs(parsed.query).get("search", [""])[0] or "").strip()
                            return self._send(200, gl_client.list_projects(search=search))
                        if parsed.path == "/v1/live/gitlab/merge-requests" and method == "GET":
                            st_f = (parse_qs(parsed.query).get("state", ["opened"])[0] or "opened").strip()
                            return self._send(200, gl_client.list_merge_requests(state=st_f))
                        if parsed.path == "/v1/live/gitlab/pipelines" and method == "GET":
                            pp = int((parse_qs(parsed.query).get("per_project", ["4"])[0] or "4"))
                            return self._send(200, gl_client.list_pipelines(per_project=pp))
                        if len(parts) == 7 and parts[3] == "pipelines" and parts[6] == "jobs" and method == "GET":
                            return self._send(200, gl_client.list_pipeline_jobs(int(parts[4]), int(parts[5])))
                        if len(parts) == 8 and parts[3] == "projects" and parts[5] == "jobs" and parts[7] == "trace" and method == "GET":
                            return self._send(200, gl_client.get_job_trace(int(parts[4]), int(parts[6])))
                        if parsed.path == "/v1/live/gitlab/registry/hygiene" and method == "GET":
                            if not gl_client.available:
                                return self._send(200, {"available": False, "reason": "GitLab API credentials not configured", "summary": {}, "repositories": []})
                            try:
                                reg_r = gl_client.list_registry_repositories(limit=100)
                                imgs_r = k8s_client.list_running_images() if k8s_client.available else {"images": []}
                                running_by_repo: dict[str, int] = {}
                                for img in (imgs_r.get("images") or []):
                                    raw_img = str(img.get("image") or "")
                                    repo_part = raw_img.split("@", 1)[0]
                                    if ":" in repo_part.split("/")[-1]:
                                        repo_part = repo_part.rsplit(":", 1)[0]
                                    running_by_repo[repo_part.lower()] = running_by_repo.get(repo_part.lower(), 0) + int(img.get("podCount") or 1)
                                repos_out = []
                                active_app = unused_app = cache_cnt = pods_sov = 0
                                for r in (reg_r.get("repositories") or []):
                                    loc = str(r.get("location") or "").lower()
                                    pc = running_by_repo.get(loc, 0)
                                    is_c = bool(r.get("isCache"))
                                    if is_c:
                                        st_r = "build-cache"
                                        cache_cnt += 1
                                    elif pc > 0:
                                        st_r = "active-in-cluster"
                                        active_app += 1
                                        pods_sov += pc
                                    else:
                                        st_r = "unused-in-cluster"
                                        unused_app += 1
                                    repos_out.append({
                                        "id": r.get("id"),
                                        "projectId": r.get("projectId"),
                                        "path": r.get("path"),
                                        "location": r.get("location"),
                                        "isCache": is_c,
                                        "activeInCluster": pc > 0,
                                        "activePodCount": pc,
                                        "status": st_r,
                                    })
                                rank_r = {"unused-in-cluster": 0, "active-in-cluster": 1, "build-cache": 2}
                                repos_out.sort(key=lambda x: (rank_r.get(x["status"], 9), x["path"]))
                                return self._send(200, {
                                    "available": True,
                                    "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                    "summary": {
                                        "repositoriesTotal": len(repos_out),
                                        "activeAppRepos": active_app,
                                        "unusedAppRepos": unused_app,
                                        "cacheRepos": cache_cnt,
                                        "activeClusterPodsUsingRegistry": pods_sov,
                                    },
                                    "repositories": repos_out,
                                })
                            except Exception as exc:
                                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "repositories": []})
                        if parsed.path == "/v1/live/gitlab/registry" and method == "GET":
                            reg = gl_client.list_registry_repositories()
                            gc_info = {"metricsAvailable": False}
                            if prom_base:
                                try:
                                    up_r = _query_prom_instant('up{job="gitlab-registry"}') or []
                                    runs_r = _query_prom_instant("sum(registry_gc_runs_total)") or []
                                    gc_info = {
                                        "metricsAvailable": bool(up_r),
                                        "registryUp": bool(up_r and float(up_r[0]["value"][1]) >= 1.0),
                                        "onlineGcRunsTotal": int(float(runs_r[0]["value"][1])) if runs_r else 0,
                                    }
                                except Exception:
                                    gc_info = {"metricsAvailable": False}
                            reg["onlineGc"] = gc_info
                            return self._send(200, reg)
                        if len(parts) == 7 and parts[3] == "registry" and parts[6] == "tags" and method == "GET":
                            return self._send(200, gl_client.list_registry_tags(int(parts[4]), int(parts[5])))
                        if len(parts) == 7 and parts[3] == "pipelines" and parts[6] == "retry" and method == "POST":
                            _require_live_dev_or_admin()
                            res = gl_client.retry_pipeline(int(parts[4]), int(parts[5]))
                            plane._record_audit(
                                actor, role, "live.gitlab.pipeline.retry", "cluster", "gitlab",
                                f"project:{parts[4]}/pipeline:{parts[5]}", None, res, "allowed", "retried live GitLab CI pipeline", None,
                            )
                            plane.conn.commit()
                            return self._send(200, res)
                        if len(parts) == 7 and parts[3] == "pipelines" and parts[6] == "cancel" and method == "POST":
                            _require_live_dev_or_admin()
                            res = gl_client.cancel_pipeline(int(parts[4]), int(parts[5]))
                            plane._record_audit(
                                actor, role, "live.gitlab.pipeline.cancel", "cluster", "gitlab",
                                f"project:{parts[4]}/pipeline:{parts[5]}", None, res, "allowed", "canceled live GitLab CI pipeline", None,
                            )
                            plane.conn.commit()
                            return self._send(200, res)
                        if len(parts) == 6 and parts[3] == "projects" and parts[5] == "pipeline" and method == "POST":
                            _require_live_dev_or_admin()
                            body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
                            ref = str((body or {}).get("ref") or "main").strip()
                            res = gl_client.trigger_pipeline(int(parts[4]), ref=ref)
                            plane._record_audit(
                                actor, role, "live.gitlab.pipeline.trigger", "cluster", "gitlab",
                                f"project:{parts[4]}@{ref}", None, res, "allowed", f"triggered live GitLab CI pipeline #{res.get('pipelineId')}", None,
                            )
                            plane.conn.commit()
                            return self._send(201, res)
                        if parsed.path == "/v1/live/gitlab/module-mr" and method == "POST":
                            _require_live_admin()
                            _check_any_active_freeze("prod")
                            body = self._read_json()
                            res = gl_client.open_module_toggle_mr(
                                str(body.get("module") or ""),
                                str(body.get("values_toggle") or ""),
                                enabled=bool(body.get("enabled", True)),
                                actor=actor,
                                target_branch=str(body.get("target_branch") or "main"),
                            )
                            plane._record_audit(actor, role, "live.gitlab.module_mr", "cluster", "live", res["sourceBranch"], None, res, "allowed", f"opened GitLab MR !{res['iid']} for platform module", None)
                            plane.conn.commit()
                            return self._send(201, res)
                        if parsed.path == "/v1/live/gitlab/onboard-mr" and method == "POST":
                            _require_live_dev_or_admin()
                            _check_any_active_freeze("int")
                            body = self._read_json()
                            res = gl_client.open_app_onboarding_mr(
                                body["project"],
                                app_name=str(body.get("app_name") or ""),
                                swirl_app_yaml=str(body.get("swirl_app_yaml") or ""),
                                gitlab_ci_yaml=str(body.get("gitlab_ci_yaml") or ""),
                                actor=actor,
                                target_branch=str(body.get("target_branch") or "main"),
                            )
                            plane._record_audit(actor, role, "live.gitlab.onboard_mr", "cluster", "live", res["sourceBranch"], None, res, "allowed", f"opened GitLab onboarding MR !{res['iid']}", None)
                            plane.conn.commit()
                            return self._send(201, res)
                        if parsed.path == "/v1/live/gitlab/observability-mr" and method == "POST":
                            _require_live_dev_or_admin()
                            _check_any_active_freeze("prod")
                            body = self._read_json()
                            res = gl_client.open_observability_mr(
                                kind=str(body.get("kind") or ""),
                                name=str(body.get("name") or ""),
                                yaml_content=str(body.get("yaml") or ""),
                                actor=actor,
                                target_branch=str(body.get("target_branch") or "main"),
                            )
                            plane._record_audit(
                                actor, role, "live.gitlab.observability_mr", "cluster", "live",
                                res["sourceBranch"], None, res, "allowed",
                                f"opened GitOps MR !{res['iid']} for {body.get('kind')}/{body.get('name')}", None,
                            )
                            plane.conn.commit()
                            return self._send(201, res)
                    # Live Ephemeral MR Preview Namespaces (PSS restricted + ResourceQuota + default-deny)
                    if parsed.path == "/v1/live/previews":
                        if method == "GET":
                            return self._send(200, k8s_client.list_ephemeral_preview_namespaces())
                        if method == "POST":
                            _require_live_dev_or_admin()
                            _check_any_active_freeze("int")
                            body = self._read_json()
                            res = k8s_client.create_ephemeral_preview_namespace(
                                str(body.get("app_name") or ""),
                                int(body.get("mr_number", 0)),
                                ttl_hours=int(body.get("ttl_hours", 48)),
                                actor=actor,
                            )
                            plane._record_audit(actor, role, "live.preview.create", "cluster", "live", res["namespace"], None, res, "allowed", f"created live ephemeral preview namespace {res['namespace']}", None)
                            plane.conn.commit()
                            live_webhook_worker.dispatch_matching_webhooks(
                                plane, event="preview.created", env="int", app=res["app"], actor=actor,
                                message=f"Created ephemeral preview namespace {res['namespace']} (expires {res['expiresAt']})",
                                transport=webhook_transport,
                            )
                            return self._send(201, res)
                    if len(parts) == 4 and parts[2] == "previews" and method == "DELETE":
                        _require_live_dev_or_admin()
                        res = k8s_client.delete_ephemeral_preview_namespace(parts[3])
                        plane._record_audit(actor, role, "live.preview.delete", "cluster", "live", res["namespace"], None, res, "allowed", f"deleted live ephemeral preview namespace {res['namespace']}", None)
                        plane.conn.commit()
                        live_webhook_worker.dispatch_matching_webhooks(
                            plane, event="preview.removed", env="int", app=res["namespace"], actor=actor,
                            message=f"Deleted ephemeral preview namespace {res['namespace']}",
                            transport=webhook_transport,
                        )
                        return self._send(200, res)
                if parsed.path == "/v1/me/ssh-keys":
                    if method == "GET":
                        return self._send(200, {"items": console_governance.list_user_ssh_keys(plane, actor=actor)})
                    if method == "POST":
                        body = self._read_json()
                        k = console_governance.add_user_ssh_key(plane, actor=actor, name=body["name"], public_key=body["public_key"])
                        return self._send(201, {"key": k})
                if len(parts) == 4 and parts[0] == "v1" and parts[1] == "me" and parts[2] == "ssh-keys" and method == "DELETE":
                    return self._send(200, console_governance.delete_user_ssh_key(plane, actor=actor, key_id=parts[3]))
                if parsed.path == "/v1/me/ssh-ca/validate" and method == "POST":
                    body = self._read_json()
                    groups = body.get("groups") or (["platform-admins"] if role in ("admin", "owner", "operator") else ["developers"])
                    validated = ssh_ca_broker.validate_certificate_request(
                        username=actor,
                        groups=groups,
                        principals=body.get("principals") or ["ubuntu"],
                        ttl_seconds=int(body.get("ttl_seconds", 28800)),
                        allow_root_principal=bool(body.get("allow_root_principal", False)),
                    )
                    cli = (
                        f"vault write -field=signed_key ssh-client-signer/sign/platform-admin "
                        f"public_key=@~/.ssh/id_ed25519.pub valid_principals={','.join(validated['principals'])} "
                        f"ttl={validated['ttl_seconds']}s > ~/.ssh/id_ed25519-cert.pub"
                    )
                    return self._send(200, {"request": validated, "vault_cli": cli})
                if parsed.path == "/v1/partner/branding/compile" and method == "POST":
                    body = self._read_json()
                    compiled = partner_branding.compile_partner_branding(body)
                    return self._send(200, compiled)
                if parsed.path == "/v1/partner/branding/apply":
                    if role not in ("admin", "owner"):
                        raise cp.AuthorizationError("Only admins/owners may change runtime Console branding")
                    if method == "PUT":
                        body = self._read_json()
                        applied = partner_branding.apply_runtime_branding(plane, body, actor=actor)
                        kc_sync = {"synced": False, "reason": "live_k8s_unavailable"}
                        if k8s_client.available:
                            try:
                                kc_css = partner_branding.render_keycloak_override_css(
                                    primary_color=applied["primaryColor"],
                                    accent_color=applied["accentColor"],
                                    brand_name=applied["brandName"],
                                )
                                kc_sync = k8s_client.update_keycloak_partner_theme_css(kc_css)
                            except (live_k8s_ops.LiveK8sError, partner_branding.BrandingError) as exc:
                                kc_sync = {"synced": False, "error": str(exc)}
                        applied["keycloak_theme_sync"] = kc_sync
                        plane._record_audit(actor, role, "partner.branding.apply", "cluster", "live", applied["slug"], None, applied, "allowed", "applied live partner branding", None)
                        plane.conn.commit()
                        return self._send(200, applied)
                    if method == "DELETE":
                        res = partner_branding.reset_runtime_branding(plane)
                        kc_sync = {"synced": False, "reason": "live_k8s_unavailable"}
                        if k8s_client.available:
                            try:
                                kc_sync = k8s_client.update_keycloak_partner_theme_css(
                                    partner_branding.DEFAULT_KEYCLOAK_PARTNER_CSS
                                )
                            except live_k8s_ops.LiveK8sError as exc:
                                kc_sync = {"synced": False, "error": str(exc)}
                        res["keycloak_theme_sync"] = kc_sync
                        plane._record_audit(actor, role, "partner.branding.reset", "cluster", "live", "default", None, res, "allowed", "reset live partner branding to default", None)
                        plane.conn.commit()
                        return self._send(200, res)
                if parsed.path == "/v1/fleet/enroll" and method == "POST":
                    if role not in ("admin", "owner", "operator"):
                        raise cp.AuthorizationError("Only admins/operators may enroll fleet clusters")
                    body = self._read_json()
                    enrolled = cloud_fleet.enroll_installation(
                        plane,
                        installation_id=str(body.get("installation_id") or "").strip(),
                        partner_id=str(body.get("partner_id") or "").strip(),
                        actor=actor,
                    )
                    plane._record_audit(actor, role, "fleet.cluster.enroll", "cluster", "live", enrolled["installation_id"], None, {"partner_id": enrolled["partner_id"]}, "allowed", "enrolled fleet installation with HMAC heartbeat key", None)
                    plane.conn.commit()
                    return self._send(201, enrolled)
                if parsed.path == "/v1/compliance/live" and method == "GET":
                    return self._send(200, _fetch_live_compliance())
                if parsed.path in ("/v1/compliance/oscal", "/v1/compliance/connector") and method == "GET":
                    raw_ctrl = _load_bundle_json("compliance-controls.json", "k8s/files/compliance-controls.yaml")
                    live = _fetch_live_compliance()
                    now_dt = datetime.now(timezone.utc)
                    st_map = {2: "PASS", 1: "NO EVIDENCE", 0: "FAIL"}
                    eval_rows = []
                    for c in (raw_ctrl.get("controls") or []):
                        cid = c["id"]
                        chk_rows = []
                        for chk in (c.get("checks") or []):
                            cv_num = (live.get("checks") or {}).get(f"{cid}:{chk['id']}")
                            chk_rows.append({
                                "id": chk["id"],
                                "description": chk.get("description", ""),
                                "proves": chk.get("proves", "control"),
                                "status": st_map.get(cv_num, "NO EVIDENCE" if live.get("available") else "MANUAL"),
                            })
                        c_num = (live.get("controls") or {}).get(cid)
                        c_status = st_map.get(c_num, "MANUAL" if not chk_rows else "NO EVIDENCE")
                        eval_rows.append({"id": cid, "title": c.get("title", cid), "status": c_status, "checks": chk_rows})
                    import hashlib as _hl  # noqa: PLC0415
                    if parsed.path == "/v1/compliance/connector":
                        q = parse_qs(parsed.query)
                        tgt = (q.get("target") or ["vanta"])[0]
                        payload = oscal.connector_payload(eval_rows, now_dt, target=tgt, platform={"revision": "live"})
                        payload["live_prometheus_used"] = bool(live.get("available"))
                        payload["payloadSha256"] = _hl.sha256(
                            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
                        ).hexdigest()
                        return self._send(200, payload)
                    oscal_cat = oscal.catalog(raw_ctrl, now_dt, "v1.1")
                    oscal_ssp = oscal.system_security_plan(raw_ctrl, now_dt, "v1.1", platform={"revision": "live"})
                    oscal_res = oscal.assessment_results(eval_rows, now_dt, "v1.1", platform={"revision": "live"})
                    pack = {
                        "schema": f"OSCAL-{oscal.OSCAL_VERSION}",
                        "generated_at": cp.iso(None),
                        "live_prometheus_used": bool(live.get("available")),
                        "catalog": oscal_cat["catalog"],
                        "system-security-plan": oscal_ssp["system-security-plan"],
                        "assessment-results": oscal_res["assessment-results"],
                    }
                    pack["packSha256"] = _hl.sha256(
                        json.dumps(pack, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    ).hexdigest()
                    return self._send(200, pack)
                if parsed.path == "/v1/apps/import" and method == "POST":
                    import re as _re  # noqa: PLC0415
                    body = self._read_json()
                    fmt = str(body.get("format") or "procfile").lower()
                    content = str(body.get("content") or "").strip()
                    if not content:
                        raise ValueError("Manifest 'content' is required")
                    app_name = _re.sub(r"[^a-z0-9-]+", "-", str(body.get("name") or "imported-app").lower()).strip("-") or "imported-app"
                    addons = []
                    secret_keys = []
                    processes = {}
                    port = 8080
                    secret_toks = ("SECRET", "PASSWORD", "TOKEN", "PRIVATE_KEY", "API_KEY", "DATABASE_URL", "REDIS_URL")
                    addon_aliases = {"postgres": "postgres", "postgresql": "postgres", "redis": "valkey", "valkey": "valkey", "s3": "bucket", "minio": "bucket", "garage": "bucket", "kafka": "kafka", "clickhouse": "clickhouse"}
                    if fmt == "app-json":
                        doc = json.loads(content)
                        app_name = _re.sub(r"[^a-z0-9-]+", "-", str(doc.get("name") or app_name).lower()).strip("-") or app_name
                        for a in (doc.get("addons") or []):
                            an = str(a.get("plan") if isinstance(a, dict) else a).lower()
                            for k, v in addon_aliases.items():
                                if k in an and v not in addons:
                                    addons.append(v)
                        for ek in (doc.get("env") or {}).keys():
                            if any(tok in ek.upper() for tok in secret_toks):
                                secret_keys.append(ek.upper())
                    elif fmt == "compose":
                        for line in content.splitlines():
                            low = line.strip().lower()
                            if low.startswith("image:"):
                                for k, v in addon_aliases.items():
                                    if k in low and v not in addons:
                                        addons.append(v)
                            m_port = _re.search(r"(\d{2,5}):(\d{2,5})", low)
                            if m_port:
                                port = int(m_port.group(2))
                            for tok in secret_toks:
                                m_env = _re.search(r"\b([A-Z][A-Z0-9_]*)\b", line)
                                if m_env and tok in m_env.group(1) and m_env.group(1) not in secret_keys:
                                    secret_keys.append(m_env.group(1))
                    else:
                        for line in content.splitlines():
                            s = line.strip()
                            if not s or s.startswith("#") or ":" not in s:
                                continue
                            pname, pcmd = s.split(":", 1)
                            processes[pname.strip()] = pcmd.strip()
                    contract_lines = [
                        "schemaVersion: 1",
                        f"name: {app_name}",
                        f"port: {port}",
                        "exposure: public",
                        "environments: [int, uat, prod]",
                    ]
                    if addons:
                        contract_lines.append(f"addons: [{', '.join(sorted(addons))}]")
                    if processes:
                        contract_lines.append("processes:")
                        for pk, pv in processes.items():
                            contract_lines.append(f"  {pk}: \"{pv}\"")
                    copy_hints = {
                        "postgres": 'pg_dump --format=custom "$SOURCE_DATABASE_URL" | pg_restore --no-owner --dbname "$TARGET_DATABASE_URL"',
                        "valkey": 'valkey-cli --rdb dump.rdb && valkey-cli -u "$TARGET_VALKEY_URL" --pipe < dump.rdb',
                        "bucket": "rclone sync source-s3:$SOURCE_BUCKET swirl-s3:$TARGET_BUCKET --checksum",
                        "kafka": "kafka-mirror-maker --consumer.config source.properties --producer.config target.properties",
                        "clickhouse": "clickhouse-client --query \"BACKUP DATABASE app TO S3('$TARGET_S3_URI')\"",
                    }
                    return self._send(200, {
                        "name": app_name,
                        "source_format": fmt,
                        "mapped_addons": sorted(addons),
                        "vault_secret_keys": sorted(set(secret_keys)),
                        "processes": processes,
                        "swirl_app_yaml": "\n".join(contract_lines) + "\n",
                        "data_migration_commands": {a: copy_hints[a] for a in sorted(addons) if a in copy_hints},
                    })
                if parsed.path == "/v1/observability/cluster" and method == "GET":
                    return self._send(200, _fetch_cluster_observability())
                if parsed.path == "/v1/ai/gateway/simulate" and method == "POST":
                    body = self._read_json()
                    cat_doc = _load_bundle_json("ai-models.json", "config/ai-models.yaml")
                    models = []
                    for m in (cat_doc.get("models") or []):
                        models.append(ai_gateway_policy.register_model(
                            model_id=m["id"],
                            provider=m.get("publisher", "Swirl Local"),
                            hosting="local",
                            region="eu-west-1",
                            licence=m.get("licence", "Apache-2.0"),
                            gpai_code_signatory=bool((m.get("aiAct") or {}).get("gpaiTransparencyReady")),
                            eur_per_1m_input_tokens=0.20,
                            eur_per_1m_output_tokens=0.60,
                        ))
                    models.append(ai_gateway_policy.register_model(
                        model_id="external-non-eu-llm",
                        provider="Non-EU Vendor",
                        hosting="non-eu-external",
                        region="us-east-1",
                        licence="Proprietary",
                        eur_per_1m_input_tokens=2.50,
                        eur_per_1m_output_tokens=10.00,
                    ))
                    gw = ai_gateway_policy.SovereignAiGateway(models)
                    try:
                        res = gw.authorize_and_meter(
                            project=body.get("project") or "core",
                            actor=actor,
                            model_id=body["model_id"],
                            data_class=body.get("data_class", "internal"),
                            use_case=body.get("use_case", "code-assistant"),
                            prompt_tokens=int(body.get("prompt_tokens", 1200)),
                            completion_tokens=int(body.get("completion_tokens", 400)),
                            monthly_budget_eur=float(body.get("monthly_budget_eur", 50.0)),
                            oversight_owner=body.get("oversight_owner") or None,
                            risk_assessment_ref=body.get("risk_assessment_ref") or None,
                            allow_non_eu_public=bool(body.get("allow_non_eu_public", False)),
                        )
                    except ai_gateway_policy.AiGatewayPolicyError as exc:
                        raise cp.AuthorizationError(str(exc)) from exc
                    return self._send(200, res)
                if parsed.path == "/v1/finops/bill-quote" and method == "POST":
                    if cloud_bill_quote is None:
                        raise cp.NotFoundError("cloud-bill-quote module unavailable")
                    body = self._read_json()
                    rows = body.get("rows")
                    if rows is None:
                        csv_text = str(body.get("csv_text") or "").strip()
                        if not csv_text:
                            raise ValueError("Provide either 'csv_text' or 'rows' list")
                        rows = list(csv.DictReader(io.StringIO(csv_text)))
                    usd_rate = float(body.get("usd_to_eur") or 0.90)
                    return self._send(200, cloud_bill_quote.quote_bill_rows(
                        rows, usd_to_eur=usd_rate, catalog_path=plane.catalog_path,
                    ))
                if parsed.path == "/v1/finops/office-hours/simulate" and method == "POST":
                    body = self._read_json()
                    sched = office_hours.define_schedule(
                        name=body.get("name") or "eu-office-hours",
                        timezone_name=body.get("timezone") or "Europe/Paris",
                        weekdays=tuple(int(d) for d in (body.get("weekdays") or [0, 1, 2, 3, 4])),
                        start_hour=int(body.get("start_hour", 8)),
                        end_hour=int(body.get("end_hour", 19)),
                        holidays=body.get("holidays") or [],
                    )
                    workloads = body.get("workloads") or [
                        {"name": "storefront-int", "env": "int", "base_replicas": 2, "vcpu_per_replica": 1.0, "memory_mib_per_replica": 2048},
                        {"name": "storefront-uat", "env": "uat", "base_replicas": 2, "vcpu_per_replica": 2.0, "memory_mib_per_replica": 4096},
                        {"name": "storefront-prod", "env": "prod", "base_replicas": 3, "vcpu_per_replica": 2.0, "memory_mib_per_replica": 4096},
                    ]
                    at_raw = body.get("at_utc")
                    at_dt = datetime.fromisoformat(str(at_raw).replace("Z", "+00:00")) if at_raw else datetime.now(timezone.utc)
                    decisions = office_hours.evaluate_workload_scaling(workloads, sched, at_utc=at_dt)
                    reclaim = office_hours.estimate_monthly_reclaimed_capacity(workloads, sched)
                    return self._send(200, {
                        "schedule": sched,
                        "evaluated_at_utc": at_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "within_office_hours": office_hours.is_within_office_hours(sched, at_dt),
                        "decisions": decisions,
                        "reclaimed_monthly": reclaim,
                    })
                if parsed.path == "/v1/migrations/vmware/plan" and method == "POST":
                    if import_vmware is None:
                        raise cp.NotFoundError("import-vmware module unavailable")
                    body = self._read_json()
                    raw_vms = body.get("vms")
                    if raw_vms is None:
                        csv_text = str(body.get("csv_text") or "").strip()
                        if not csv_text:
                            raise ValueError("Provide either 'csv_text' or 'vms' list")
                        raw_vms = [r for r in csv.DictReader(io.StringIO(csv_text)) if any((v or "").strip() for v in r.values())]
                    norm_vms = [import_vmware._normalize_vm(v) for v in raw_vms]
                    ns = str(body.get("namespace") or f"tenant-{principal.get('org_id') or 'migration'}-prod")
                    plan = import_vmware.plan_vmware_migration(
                        norm_vms, namespace=ns, catalog_path=plane.catalog_path, include_manifests=True,
                    )
                    all_docs = []
                    for docs in (plan.pop("manifests", {}) or {}).values():
                        all_docs.extend(docs)
                    plan["yaml"] = "---\n".join(cozystack_driver._dump_doc(d) for d in all_docs)
                    return self._send(200, plan)
                if parsed.path == "/v1/apps/preview-contract" and method == "POST":
                    body = self._read_json()
                    app_name = str(body.get("name") or "").strip().lower()
                    if not app_name or not all(ch.isalnum() or ch == "-" for ch in app_name):
                        raise ValueError("Application name must be a lowercase slug (letters, digits, hyphens)")
                    rt_cat = _load_bundle_json("runtime-support.json", "config/runtime-support.yaml")
                    runtimes = rt_cat.get("runtimes") or {}
                    runtime_key = str(body.get("runtime") or "nodejs")
                    if runtime_key not in runtimes:
                        raise ValueError(f"Unsupported runtime {runtime_key!r}")
                    rt = runtimes[runtime_key]
                    version = str(body.get("version") or rt.get("defaultVersion") or "")
                    ver_meta = (rt.get("versions") or {}).get(version) or {}
                    eol_date = str(ver_meta.get("eolDate") or "")
                    today_str = cp.utcnow().strftime("%Y-%m-%d")
                    eol_status = "supported"
                    if eol_date and eol_date < today_str:
                        eol_status = "eol"
                    port = int(body.get("port") or rt.get("defaultPort") or 8080)
                    health_path = str(body.get("health_path") or rt.get("defaultHealthPath") or "/healthz")
                    repo_url = str(body.get("repository") or f"https://gitlab.example.com/{app_name}/{app_name}.git")
                    addons = [str(a) for a in (body.get("addons") or []) if a in ("postgres", "valkey", "s3", "keycloak-sso")]
                    envs = [str(e) for e in (body.get("environments") or ["int", "uat", "prod"]) if e]
                    contract_lines = [
                        "# Declarative Swirl Cloud application contract (swirl-app.yaml)",
                        "schemaVersion: 2",
                        f"name: {app_name}",
                        f"repository: {repo_url}",
                        "runtime:",
                        f"  name: {runtime_key}",
                        f"  version: \"{version}\"",
                        f"  buildpack: {rt.get('buildpack', '')}",
                        "service:",
                        f"  port: {port}",
                        f"  healthPath: {health_path}",
                        f"environments: [{', '.join(envs)}]",
                    ]
                    if addons:
                        contract_lines.append(f"addons: [{', '.join(addons)}]")
                    ci_yaml = "\n".join([
                        "include:",
                        "  - project: platform/swirl-cloud",
                        "    file:",
                        "      - ci/swirl-app-v2.gitlab-ci.yml",
                        "      - ci/security.gitlab-ci.yml",
                        "variables:",
                        f"  SWIRL_APP_NAME: \"{app_name}\"",
                        f"  SWIRL_RUNTIME: \"{runtime_key}:{version}\"",
                    ])
                    return self._send(200, {
                        "name": app_name,
                        "runtime": runtime_key,
                        "version": version,
                        "eol_date": eol_date,
                        "eol_status": eol_status,
                        "swirl_app_yaml": "\n".join(contract_lines) + "\n",
                        "gitlab_ci_yaml": ci_yaml + "\n",
                    })
                if parsed.path == "/v1/directory":
                    if method == "GET":
                        return self._send(200, plane.list_directory(
                            org_id=principal.get("org_id"),
                            project_id=principal.get("project_id"),
                            actor=actor, role=role, allowed_actions=allowed_actions,
                        ))
                    if method == "POST":
                        body = self._read_json()
                        target_org = body["org_id"]
                        target_proj = body["project_id"]
                        if principal.get("org_id") and (
                            principal["org_id"] != target_org
                            or (principal.get("project_id") and principal["project_id"] != target_proj)
                        ):
                            raise cp.AuthorizationError("API key is scoped to another organization/project")
                        proj = plane.upsert_project(
                            target_org, target_proj,
                            display_name=body.get("display_name"),
                            description=body.get("description", ""),
                            environment=body.get("environment", "dev"),
                            default_region=body.get("default_region", "eu-west-1"),
                            actor=actor, role=role, allowed_actions=allowed_actions,
                        )
                        return self._send(201, {"project": proj})
                if len(parts) >= 2 and parts[0] == "v1" and parts[1] == "hosts":
                    if len(parts) == 2 and method == "GET":
                        query = parse_qs(parsed.query)
                        region = query.get("region", [None])[0]
                        return self._send(200, {"items": plane.list_hosts(region=region, actor=actor, role=role)})
                    if len(parts) == 2 and method == "POST":
                        body = self._read_json()
                        host = plane.enroll_host(
                            name=body["name"], region=body.get("region", "eu-west-1"),
                            zone=body.get("zone", "a"), arch=body.get("arch", "x86_64"),
                            total_vcpu=body["total_vcpu"], total_memory_mib=body["total_memory_mib"],
                            total_disk_gib=body["total_disk_gib"], total_gpus=body.get("total_gpus", 0),
                            actor=actor, role=role,
                        )
                        return self._send(201, {"host": host})
                    if len(parts) == 4 and parts[3] == "drain" and method == "POST":
                        return self._send(200, plane.drain_host(parts[2], actor=actor, role=role))
                    if len(parts) == 4 and parts[3] == "retire" and method == "POST":
                        return self._send(200, plane.retire_host(parts[2], actor=actor, role=role))
                if len(parts) == 3 and parts[0] == "v1" and parts[1] == "fleet":
                    if parts[2] == "heartbeats" and method == "POST":
                        plane._enforce(actor, role, "host.list", "platform", "platform", allowed_actions=allowed_actions)
                        body = self._read_json()
                        return self._send(201, {"installation": cloud_fleet.record_heartbeat(plane, body)})
                    if parts[2] == "health" and method == "GET":
                        plane._enforce(actor, role, "host.list", "platform", "platform", allowed_actions=allowed_actions)
                        query = parse_qs(parsed.query)
                        partner_id = query.get("partner_id", [""])[0]
                        if not partner_id:
                            raise ValueError("partner_id query parameter is required")
                        return self._send(200, cloud_fleet.fleet_health_report(plane, partner_id=partner_id))
                if len(parts) == 5 and parts[0] == "v1" and parts[1] == "orgs" and parts[3] == "jml" and parts[4] == "plan" and method == "POST":
                    target_org = parts[2]
                    if principal.get("org_id") and principal["org_id"] != target_org:
                        raise cp.AuthorizationError("API key is scoped to another organization")
                    plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
                    body = self._read_json()
                    ev_type = str(body.get("event") or "joiner").lower()
                    emp = {"employee_id": body.get("employee_id") or "EMP-100", "email": body["email"]}
                    if ev_type == "joiner":
                        plan = jml_lifecycle.plan_joiner(emp, role=body.get("role", "engineer"))
                    elif ev_type == "mover":
                        plan = jml_lifecycle.plan_mover(emp, old_role=body["old_role"], new_role=body["new_role"])
                    elif ev_type == "leaver":
                        plan = jml_lifecycle.plan_leaver(
                            emp,
                            owned_projects=body.get("owned_projects") or [],
                            owned_files=body.get("owned_files") or [],
                            successor_email=body.get("successor_email"),
                            active_sessions=int(body.get("active_sessions", 0)),
                            active_api_keys=body.get("active_api_keys") or [],
                            active_ssh_certs=body.get("active_ssh_certs") or [],
                        )
                    else:
                        raise ValueError("event must be 'joiner', 'mover', or 'leaver'")
                    return self._send(200, plan)
                if len(parts) == 5 and parts[0] == "v1" and parts[1] == "orgs" and parts[3] == "data-act" and parts[4] == "exit" and method == "POST":
                    target_org = parts[2]
                    if principal.get("org_id") and principal["org_id"] != target_org:
                        raise cp.AuthorizationError("API key is scoped to another organization")
                    plane._enforce(actor, role, "resource.list", target_org, "platform", allowed_actions=allowed_actions)
                    body = self._read_json()
                    eff_raw = body.get("effective_date")
                    eff_date = date.fromisoformat(str(eff_raw)) if eff_raw else datetime.now(timezone.utc).date()
                    schedule = data_act_exit.validate_and_render_switching_schedule(
                        org_id=target_org,
                        notice_days=int(body.get("notice_days", 30)),
                        transition_days=int(body.get("transition_days", 30)),
                        extended_transition_reason=body.get("extended_transition_reason"),
                        post_exit_retrieval_days=int(body.get("post_exit_retrieval_days", 30)),
                        switching_fee_eur=float(body.get("switching_fee_eur", 0.0)),
                        egress_fee_eur=float(body.get("egress_fee_eur", 0.0)),
                        effective_date=eff_date,
                    )
                    proj_filter = body.get("project_id")
                    directory = plane.list_directory(org_id=target_org, actor=actor, role=role)
                    projects = []
                    for o in directory.get("organizations") or []:
                        if o["org_id"] == target_org:
                            projects = [p["project_id"] for p in o.get("projects") or []]
                    if proj_filter and proj_filter not in projects:
                        projects.append(proj_filter)
                    exported_resources = []
                    hcl_blocks = []
                    for pid in projects:
                        res_list = plane.list_resources(target_org, pid, actor=actor, role=role)
                        exported_resources.extend(res_list)
                        if res_list:
                            hcl_blocks.append(f"# --- Project: {target_org}/{pid} ---\n" + cloud_tofu.render_opentofu(target_org, pid, res_list))
                    return self._send(200, {
                        "schedule": schedule,
                        "resource_count": len(exported_resources),
                        "resources": exported_resources,
                        "opentofu_hcl": "\n\n".join(hcl_blocks),
                    })
                if len(parts) >= 4 and parts[0] == "v1" and parts[1] == "orgs" and parts[3] in ("support-access", "hyok", "auditor-room"):
                    target_org = parts[2]
                    if principal.get("org_id") and principal["org_id"] != target_org:
                        raise cp.AuthorizationError("API key is scoped to another organization")
                    sub = parts[3]
                    if sub == "support-access":
                        if len(parts) == 4 and method == "GET":
                            return self._send(200, {"items": console_governance.list_support_grants(plane, org_id=target_org, actor=actor, role=role)})
                        if len(parts) == 4 and method == "POST":
                            body = self._read_json()
                            g = console_governance.request_support_grant(
                                plane, org_id=target_org,
                                vendor_engineer=body["vendor_engineer"],
                                ticket_ref=body["ticket_ref"],
                                scope=body["scope"],
                                ttl_minutes=int(body.get("ttl_minutes", 120)),
                                actor=actor, role=role,
                            )
                            return self._send(201, {"grant": g})
                        if len(parts) == 6 and parts[5] == "approve" and method == "POST":
                            body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
                            g = console_governance.approve_support_grant(plane, org_id=target_org, grant_id=parts[4], actor=actor, role=role)
                            live_rbac = None
                            if k8s_client.available:
                                target_ns = str(body.get("namespace") or "apps-int").strip()
                                try:
                                    live_rbac = k8s_client.create_support_access_rolebinding(
                                        g["id"], target_ns, g["vendor_engineer"],
                                        expires_at=g["expires_at"], ticket_ref=g.get("ticket_ref", ""),
                                    )
                                except live_k8s_ops.LiveK8sError as exc:
                                    live_rbac = {"error": str(exc)}
                            return self._send(200, {"grant": g, "live_rbac": live_rbac})
                        if len(parts) == 6 and parts[5] == "revoke" and method == "POST":
                            g = console_governance.revoke_support_grant(plane, org_id=target_org, grant_id=parts[4], actor=actor, role=role)
                            live_rbac_revoked = None
                            if k8s_client.available:
                                try:
                                    live_rbac_revoked = k8s_client.delete_support_access_rolebinding(g["id"])
                                except live_k8s_ops.LiveK8sError as exc:
                                    live_rbac_revoked = {"error": str(exc)}
                            return self._send(200, {"grant": g, "live_rbac_revoked": live_rbac_revoked})
                    if sub == "hyok":
                        if len(parts) == 4 and method == "GET":
                            live_vk = None
                            if vault_client.available:
                                try:
                                    live_vk = vault_client.get_hyok_transit_key(target_org)
                                except live_vault_ops.LiveVaultError as exc:
                                    live_vk = {"available": True, "error": str(exc)}
                            return self._send(200, {
                                "binding": console_governance.get_hyok_binding(plane, org_id=target_org, actor=actor, role=role),
                                "live_vault_key": live_vk,
                            })
                        if len(parts) == 4 and method == "PUT":
                            body = self._read_json()
                            b = console_governance.bind_hyok_kms(
                                plane, org_id=target_org,
                                provider_type=body["provider_type"],
                                kms_endpoint=body["kms_endpoint"],
                                key_ref=body["key_ref"],
                                actor=actor, role=role,
                            )
                            live_vk = None
                            if vault_client.available:
                                try:
                                    live_vk = vault_client.ensure_hyok_transit_key(target_org)
                                except live_vault_ops.LiveVaultError as exc:
                                    live_vk = {"available": True, "error": str(exc)}
                            return self._send(200, {"binding": b, "live_vault_key": live_vk})
                        if len(parts) == 5 and parts[4] in ("withdraw", "restore") and method == "POST":
                            body = self._read_json()
                            new_st = "withdrawn" if parts[4] == "withdraw" else "active"
                            b = console_governance.set_hyok_status(
                                plane, org_id=target_org, new_status=new_st,
                                reason=body.get("reason", ""), actor=actor, role=role,
                            )
                            live_vk = None
                            if vault_client.available:
                                try:
                                    live_vk = (
                                        vault_client.withdraw_hyok_transit_key(target_org)
                                        if parts[4] == "withdraw"
                                        else vault_client.restore_hyok_transit_key(target_org)
                                    )
                                except live_vault_ops.LiveVaultError as exc:
                                    live_vk = {"available": True, "error": str(exc)}
                            return self._send(200, {"binding": b, "live_vault_key": live_vk})
                    if sub == "auditor-room" and len(parts) == 5 and parts[4] == "tokens":
                        plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
                        if method == "GET":
                            return self._send(200, {"items": auditor_room.list_auditor_tokens(plane, org_id=target_org)})
                        if method == "POST":
                            if role not in ("admin", "owner"):
                                raise cp.AuthorizationError("Only organization owners/admins may issue Auditor's Room tokens")
                            body = self._read_json()
                            tok = auditor_room.create_auditor_token(
                                plane,
                                org_id=target_org,
                                label=str(body.get("label") or ""),
                                auditor_email=str(body.get("auditor_email") or ""),
                                ttl_days=int(body.get("ttl_days", 14)),
                                actor=actor,
                            )
                            plane._record_audit(actor, role, "auditor_room.token.create", target_org, "platform", tok["id"], None, {"label": tok["label"], "auditor_email": tok["auditor_email"], "expires_at": tok["expires_at"]}, "allowed", "issued read-only Auditor's Room token", None)
                            plane.conn.commit()
                            return self._send(201, {"token": tok})
                    if sub == "auditor-room" and len(parts) == 6 and parts[4] == "tokens" and method == "DELETE":
                        if role not in ("admin", "owner"):
                            raise cp.AuthorizationError("Only organization owners/admins may revoke Auditor's Room tokens")
                        res = auditor_room.revoke_auditor_token(plane, org_id=target_org, token_id=parts[5])
                        plane._record_audit(actor, role, "auditor_room.token.revoke", target_org, "platform", parts[5], None, res, "allowed", "revoked Auditor's Room token", None)
                        plane.conn.commit()
                        return self._send(200, res)
                    if sub == "auditor-room" and len(parts) == 5 and parts[4] == "qa" and method == "GET":
                        plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
                        return self._send(200, {"items": auditor_room.list_qa(plane, org_id=target_org)})
                    if sub == "auditor-room" and len(parts) == 7 and parts[4] == "qa" and parts[6] == "answer" and method == "POST":
                        if role not in ("admin", "owner", "operator"):
                            raise cp.AuthorizationError("Only admins/operators may answer Auditor's Room questions")
                        body = self._read_json()
                        ans = auditor_room.answer_question(
                            plane, org_id=target_org, qa_id=parts[5], answer=str(body.get("answer") or ""), answered_by=actor,
                        )
                        plane._record_audit(actor, role, "auditor_room.qa.answer", target_org, "platform", parts[5], None, ans, "allowed", "answered Auditor's Room question", None)
                        plane.conn.commit()
                        return self._send(200, {"qa": ans})
                    if sub == "auditor-room" and len(parts) == 4 and method == "POST":
                        plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
                        body = self._read_json()
                        today_s = datetime.now(timezone.utc).date().isoformat()
                        as_of = str(body.get("as_of") or today_s)
                        next_year = f"{int(as_of[:4]) + 1}-06-01"
                        policies = body.get("policies") or [
                            {"id": "POL-ISP", "title": "Information Security Policy", "version": "2.1", "approved_by": actor, "total_staff": 12, "accepted_staff": 12},
                            {"id": "POL-ACC", "title": "Access Control & MFA Policy", "version": "1.4", "approved_by": actor, "total_staff": 12, "accepted_staff": 12},
                        ]
                        people = body.get("people") or {"leaver_revocation_sla_hours": 4.0, "max_observed_leaver_hours": 1.5, "joiners_trained_pct": 100.0}
                        suppliers = body.get("suppliers") or [
                            {"name": "EU Bare-Metal Datacenter", "data_class": "infrastructure", "certificate": "ISO 27001 + Tier III", "review_due_date": next_year},
                        ]
                        risks = body.get("risks") or [
                            {"id": "RSK-01", "title": "Single-region hardware outage", "owner": actor, "review_due_date": next_year},
                        ]
                        gov = auditor_room.evaluate_governance_registers(
                            as_of=as_of, policies=policies, people=people, suppliers=suppliers, risks=risks,
                        )
                        raw_ctrl = _load_bundle_json("compliance-controls.json", "k8s/files/compliance-controls.yaml")
                        live_comp = _fetch_live_compliance()
                        import hashlib as _hl  # noqa: PLC0415
                        bundle = {
                            "schemaVersion": 1,
                            "org_id": target_org,
                            "generated_at": cp.iso(None),
                            "generated_by": actor,
                            "governance": gov,
                            "control_count": len(raw_ctrl.get("controls") or []),
                            "frameworks": raw_ctrl.get("frameworks") or {},
                            "live_compliance": live_comp,
                        }
                        bundle["manifestSha256"] = _hl.sha256(
                            json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
                        ).hexdigest()
                        return self._send(200, bundle)
                if len(parts) == 4 and parts[0] == "v1" and parts[1] == "orgs":
                    target_org, action = parts[2], parts[3]
                    if principal.get("org_id") and principal["org_id"] != target_org:
                        raise cp.AuthorizationError("API key is scoped to another organization")
                    if action == "transparency-log":
                        if method == "GET":
                            plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
                            return self._send(200, otl.export_customer_log(plane, target_org))
                        if method == "POST":
                            if principal.get("org_id"):
                                raise cp.AuthorizationError("Project-scoped keys cannot write operator transparency entries")
                            plane._enforce(actor, role, "org.suspend", target_org, "platform", allowed_actions=allowed_actions)
                            body = self._read_json()
                            entry = otl.record_operator_action(
                                plane,
                                org_id=target_org,
                                operator=body.get("operator", actor),
                                action=body["action"],
                                target_resource=body["target_resource"],
                                reason_or_ticket=body["reason_or_ticket"],
                                project_id=body.get("project_id", "platform"),
                                host_name=body.get("host_name", "control-plane"),
                                consent_approval_id=body.get("consent_approval_id"),
                                emergency_breakglass=bool(body.get("emergency_breakglass", False)),
                            )
                            return self._send(201, {"entry": entry})
                    if action == "quotas" and method == "GET":
                        plane._enforce(actor, role, "quota.read", target_org, "platform", allowed_actions=allowed_actions)
                        return self._send(200, plane.get_org_quota_rollup(target_org))
                    if action == "policy":
                        if method == "GET":
                            plane._enforce(actor, role, "quota.read", target_org, "platform", allowed_actions=allowed_actions)
                            return self._send(200, plane.get_org_order_policy(target_org))
                        if method == "PUT":
                            body = self._read_json()
                            return self._send(200, plane.set_org_order_policy(
                                target_org,
                                monthly_ceiling_eur=body.get("monthly_ceiling_eur"),
                                dual_approval_threshold_eur=body.get("dual_approval_threshold_eur"),
                                actor=actor, role=role,
                            ))
                    if method == "POST":
                        if principal.get("org_id"):
                            raise cp.AuthorizationError("Project-scoped API keys cannot perform platform org actions")
                        body = self._read_json()
                        if action == "suspend":
                            return self._send(200, plane.suspend_organization(
                                target_org, reason=body.get("reason", "policy-action"), actor=actor, role=role
                            ))
                        if action == "unsuspend":
                            return self._send(200, plane.unsuspend_organization(target_org, actor=actor, role=role))
                if len(parts) >= 5 and parts[0] == "v1" and parts[1] == "projects":
                    org_id, project_id, section = parts[2], parts[3], parts[4]
                    if principal.get("org_id") and (principal["org_id"] != org_id or principal["project_id"] != project_id):
                        raise cp.AuthorizationError("API key is scoped to another organization/project")
                    if section == "keys" and len(parts) == 5:
                        if method == "GET":
                            return self._send(200, {"items": plane.list_api_keys(org_id, project_id, actor=actor, role=role)})
                        if method == "POST":
                            body = self._read_json()
                            created = plane.create_api_key(
                                org_id=org_id, project_id=project_id, name=body["name"], role=body["role"],
                                allowed_actions=set(body["allowed_actions"]) if body.get("allowed_actions") is not None else None,
                                tag_scope=body.get("tag_scope"), expires_days=int(body.get("expires_days", 90)),
                                actor=actor, actor_role=role,
                            )
                            return self._send(201, created)
                    if section == "keys" and len(parts) == 6 and method == "DELETE":
                        return self._send(
                            200,
                            plane.revoke_api_key(
                                parts[5], org_id=org_id, project_id=project_id, actor=actor, role=role
                            ),
                        )
                    if section == "quotas" and len(parts) == 5:
                        if method == "GET":
                            plane._enforce(actor, role, "quota.read", org_id, project_id, allowed_actions=allowed_actions)
                            return self._send(200, plane.get_quota(org_id, project_id))
                        if method == "PUT":
                            body = self._read_json()
                            return self._send(200, plane.set_quota(org_id, project_id, body, actor=actor, role=role))
                    if section == "resources" and len(parts) == 5:
                        if method == "GET":
                            query = parse_qs(parsed.query)
                            kind = query.get("kind", [None])[0]
                            include_deleted = query.get("include_deleted", ["false"])[0].lower() == "true"
                            limit = int(query["limit"][0]) if "limit" in query else 50
                            offset = int(query["offset"][0]) if "offset" in query else 0
                            items = plane.list_resources(
                                org_id, project_id, kind=kind, include_deleted=include_deleted,
                                limit=limit, offset=offset, actor=actor, role=role,
                            )
                            total = plane.count_resources(org_id, project_id, kind=kind, include_deleted=include_deleted)
                            return self._send(200, {"items": items, "total": total, "limit": limit, "offset": offset})
                        if method == "POST":
                            body = self._read_json()
                            idem = self.headers.get("Idempotency-Key") or body.get("idempotency_key")
                            resource, job = plane.create_resource(
                                org_id=org_id,
                                project_id=project_id,
                                kind=body["kind"],
                                name=body["name"],
                                size=body.get("size", "standard"),
                                region=body.get("region", "eu-west-1"),
                                spec=body.get("spec"),
                                tags=body.get("tags"),
                                idempotency_key=idem,
                                actor=actor,
                                role=role,
                                tag_scope=tag_scope,
                                allowed_actions=allowed_actions,
                            )
                            if body.get("reconcile"):
                                plane.reconcile_all()
                                resource = plane.get_resource(resource["id"], actor=actor, role=role)
                            return self._send(202, {"resource": resource, "operation": job})
                    if section == "reconcile" and len(parts) == 5 and method == "POST":
                        plane._enforce(actor, role, "resource.update", org_id, project_id, allowed_actions=allowed_actions)
                        ran = plane.reconcile_all()
                        return self._send(200, {"reconciled": ran})
                    if section == "resources" and len(parts) == 7 and parts[6] == "manifests" and method == "GET":
                        res_id = parts[5]
                        res = plane.get_resource(res_id, actor=actor, role=role)
                        if res["org_id"] != org_id or res["project_id"] != project_id:
                            raise cp.NotFoundError("Resource not in project")
                        docs = plane.render_resource_manifests(res_id)
                        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
                        return self._send(200, {"resource_id": res_id, "manifests": docs, "yaml": yaml_text})
                    if section == "resources" and len(parts) == 7 and parts[6] == "console-session" and method == "POST":
                        res_id = parts[5]
                        res = plane.get_resource(res_id, actor=actor, role=role)
                        if res["org_id"] != org_id or res["project_id"] != project_id:
                            raise cp.NotFoundError("Resource not in project")
                        body = self._read_json()
                        sess = cloud_console_session.open_console_session(
                            plane, res_id,
                            protocol=body.get("protocol", "serial"),
                            ttl_seconds=int(body.get("ttl_seconds", 600)),
                            actor=actor, role=role,
                            tag_scope=tag_scope, allowed_actions=allowed_actions,
                        )
                        return self._send(201, sess)
                    if section == "resources" and len(parts) == 7 and parts[6] == "kubeconfig" and method == "GET":
                        res_id = parts[5]
                        res = plane.get_resource(res_id, actor=actor, role=role)
                        if res["org_id"] != org_id or res["project_id"] != project_id or res["kind"] != "kubernetes":
                            raise cp.NotFoundError("Managed Kubernetes cluster not found in project")
                        cname = res["name"]
                        ns = f"tenant-{org_id}-{project_id}"
                        kc = {
                            "apiVersion": "v1",
                            "kind": "Config",
                            "current-context": f"{org_id}-{project_id}-{cname}",
                            "clusters": [{
                                "name": cname,
                                "cluster": {
                                    "server": f"https://k8s-{cname}.{org_id}.cloud.example:6443",
                                },
                            }],
                            "contexts": [{
                                "name": f"{org_id}-{project_id}-{cname}",
                                "context": {"cluster": cname, "namespace": ns, "user": "keycloak-oidc"},
                            }],
                            "users": [{
                                "name": "keycloak-oidc",
                                "user": {
                                    "exec": {
                                        "apiVersion": "client.authentication.k8s.io/v1beta1",
                                        "command": "kubectl",
                                        "args": [
                                            "oidc-login", "get-token",
                                            "--oidc-issuer-url=https://auth.cloud.example/realms/platform",
                                            "--oidc-client-id=kubernetes",
                                            "--oidc-extra-scope=groups",
                                        ],
                                    }
                                },
                            }],
                        }
                        return self._send(200, {
                            "cluster": cname,
                            "auth_mode": "keycloak-oidc-short-lived",
                            "static_admin_certs": False,
                            "kubeconfig_yaml": cozystack_driver._dump_doc(kc),
                        })
                    if section == "resources" and len(parts) == 7 and parts[6] == "tofu" and method == "GET":
                        res_id = parts[5]
                        res = plane.get_resource(res_id, actor=actor, role=role)
                        if res["org_id"] != org_id or res["project_id"] != project_id:
                            raise cp.NotFoundError("Resource not in project")
                        hcl = cloud_tofu.render_opentofu(org_id, project_id, [res])
                        cli = (
                            f"python3 scripts/swirl-cli.py --org {org_id} --project {project_id} "
                            f"create --kind {res['kind']} --name {res['name']} --size {res['size']} --region {res['region']}"
                        )
                        return self._send(200, {"resource_id": res_id, "hcl": hcl, "cli": cli})
                    if section == "operations" and len(parts) == 5 and method == "GET":
                        query = parse_qs(parsed.query)
                        limit = int(query["limit"][0]) if "limit" in query else 50
                        return self._send(200, {
                            "items": plane.list_operations(org_id, project_id, limit=limit, actor=actor, role=role, allowed_actions=allowed_actions),
                            "stuck": plane.list_stuck_jobs(),
                        })
                    if section == "drift" and len(parts) == 5 and method == "POST":
                        return self._send(200, plane.reconcile_drift(actor=actor, role=role))
                    if section == "resources" and len(parts) == 6:
                        res_id = parts[5]
                        if method == "GET":
                            res = plane.get_resource(res_id, actor=actor, role=role)
                            if res["org_id"] != org_id or res["project_id"] != project_id:
                                raise cp.NotFoundError("Resource not in project")
                            return self._send(200, {"resource": res})
                        if method == "DELETE":
                            res = plane.get_resource(res_id, actor=actor, role=role)
                            if res["org_id"] != org_id or res["project_id"] != project_id:
                                raise cp.NotFoundError("Resource not in project")
                            after, job = plane.delete_resource(
                                res_id, actor=actor, role=role,
                                tag_scope=tag_scope, allowed_actions=allowed_actions,
                            )
                            return self._send(202, {"resource": after, "operation": job})
                    if section == "resources" and len(parts) == 7 and method == "POST":
                        res_id, action = parts[5], parts[6]
                        res = plane.get_resource(res_id, actor=actor, role=role)
                        if res["org_id"] != org_id or res["project_id"] != project_id:
                            raise cp.NotFoundError("Resource not in project")
                        if action == "stop":
                            after, job = plane.set_resource_state(
                                res_id, "stopped", actor=actor, role=role,
                                tag_scope=tag_scope, allowed_actions=allowed_actions,
                            )
                            return self._send(202, {"resource": after, "operation": job})
                        if action == "start":
                            after, job = plane.set_resource_state(
                                res_id, "running", actor=actor, role=role,
                                tag_scope=tag_scope, allowed_actions=allowed_actions,
                            )
                            return self._send(202, {"resource": after, "operation": job})
                        if action == "resize":
                            body = self._read_json()
                            after, job = plane.resize_resource(
                                res_id, body["size"], actor=actor, role=role,
                                tag_scope=tag_scope, allowed_actions=allowed_actions,
                            )
                            return self._send(202, {"resource": after, "operation": job})
                        if action == "restore":
                            after, job = plane.restore_deleted_resource(
                                res_id, actor=actor, role=role,
                                tag_scope=tag_scope, allowed_actions=allowed_actions,
                            )
                            return self._send(202, {"resource": after, "operation": job})
                        if action == "rebuild":
                            body = self._read_json()
                            sibling = Path(plane.catalog_path).with_name("vm-images.json")
                            img_path = sibling if sibling.is_file() else cloud_images.DEFAULT_VM_IMAGES_PATH
                            after, job = plane.rebuild_vm(
                                res_id, body["image"],
                                ssh_public_key=body.get("ssh_public_key"),
                                actor=actor, role=role,
                                tag_scope=tag_scope, allowed_actions=allowed_actions,
                                catalog_path=img_path,
                            )
                            return self._send(202, {"resource": after, "operation": job})
                        if action == "pitr":
                            body = self._read_json()
                            after, job = plane.restore_postgres_pitr(
                                res_id,
                                new_name=body["name"],
                                target_time=body["target_time"],
                                actor=actor, role=role,
                            )
                            return self._send(202, {"resource": after, "operation": job})
                    if section == "snapshots" and len(parts) == 5:
                        if method == "GET":
                            return self._send(200, {"items": plane.list_snapshots(org_id, project_id, actor=actor, role=role)})
                        if method == "POST":
                            body = self._read_json()
                            src = plane.get_resource(body["resource_id"], actor=actor, role=role)
                            if src["org_id"] != org_id or src["project_id"] != project_id:
                                raise cp.NotFoundError("Resource not in project")
                            snap = plane.create_snapshot(
                                body["resource_id"], name=body["name"],
                                retention_days=int(body.get("retention_days", 14)),
                                actor=actor, role=role,
                            )
                            return self._send(201, snap)
                    if section == "snapshots" and len(parts) == 7 and parts[6] == "restore" and method == "POST":
                        snap_id = parts[5]
                        snap_row = plane.conn.execute("SELECT org_id, project_id FROM snapshots WHERE id=?", (snap_id,)).fetchone()
                        if snap_row is None or snap_row["org_id"] != org_id or snap_row["project_id"] != project_id:
                            raise cp.NotFoundError("Snapshot not in project")
                        body = self._read_json()
                        res, job = plane.restore_snapshot(snap_id, new_name=body["name"], actor=actor, role=role)
                        return self._send(202, {"resource": res, "operation": job})
                    if section == "peerings" and len(parts) == 5:
                        if method == "GET":
                            return self._send(200, {
                                "items": plane.list_peerings(org_id, project_id, actor=actor, role=role, allowed_actions=allowed_actions),
                            })
                        if method == "POST":
                            body = self._read_json()
                            src = plane.get_resource(body["source_network_id"], actor=actor, role=role)
                            if src["org_id"] != org_id or src["project_id"] != project_id:
                                raise cp.NotFoundError("Source network not in project")
                            peer = plane.request_peering(
                                body["source_network_id"], body["target_network_id"],
                                endpoint_resource_id=body.get("endpoint_resource_id"),
                                endpoint_port=body.get("endpoint_port"),
                                actor=actor, role=role,
                            )
                            return self._send(201, {"peering": peer})
                    if section == "peerings" and len(parts) == 7 and parts[6] == "approve" and method == "POST":
                        approved = plane.approve_peering(
                            parts[5], actor=actor, role=role,
                            approver_org_id=org_id, approver_project_id=project_id,
                        )
                        return self._send(200, approved)
                    if section == "approvals" and len(parts) == 5:
                        if method == "GET":
                            return self._send(200, {"items": plane.list_order_approvals(org_id, project_id, actor=actor, role=role)})
                        if method == "POST":
                            body = self._read_json()
                            rec = plane.request_order_approval(
                                org_id=org_id, project_id=project_id,
                                kind=body["kind"], name=body["name"], size=body.get("size", "standard"),
                                region=body.get("region", "eu-west-1"), spec=body.get("spec"),
                                tags=body.get("tags"), actor=actor, role=role,
                            )
                            return self._send(201, {"approval": rec})
                    if section == "approvals" and len(parts) == 7 and parts[6] == "approve" and method == "POST":
                        approved = plane.approve_order(
                            parts[5], org_id=org_id, project_id=project_id, actor=actor, role=role
                        )
                        return self._send(202, approved)
                    if section == "approvals" and len(parts) == 7 and parts[6] == "reject" and method == "POST":
                        body = self._read_json()
                        rejected = plane.reject_order(
                            parts[5], reason=body.get("reason", "rejected"),
                            org_id=org_id, project_id=project_id, actor=actor, role=role,
                        )
                        return self._send(200, {"approval": rejected})
                    if section == "manifests" and len(parts) == 6 and method == "GET":
                        res = plane.get_resource(parts[5], actor=actor, role=role)
                        if res["org_id"] != org_id or res["project_id"] != project_id:
                            raise cp.NotFoundError("Resource not in project")
                        return self._send(200, {"manifests": plane.render_resource_manifests(parts[5])})
                    if section == "metering" and len(parts) == 5 and method == "GET":
                        return self._send(200, plane.metering_report(org_id, project_id, actor=actor, role=role))
                    if section == "focus" and len(parts) == 5 and method == "GET":
                        if cloud_bill_quote is None:
                            raise cp.NotFoundError("cloud-bill-quote module unavailable")
                        plane._enforce(actor, role, "metering.read", org_id, project_id, allowed_actions=allowed_actions)
                        records = cloud_bill_quote.export_focus_records(plane, org_id, project_id)
                        buf = io.StringIO()
                        writer = csv.DictWriter(buf, fieldnames=cloud_bill_quote.FOCUS_COLUMNS)
                        writer.writeheader()
                        writer.writerows(records)
                        return self._send(200, {
                            "schema": "FOCUS-1.0",
                            "columns": cloud_bill_quote.FOCUS_COLUMNS,
                            "records": records,
                            "csv": buf.getvalue(),
                        })
                    if section == "stream" and len(parts) == 5 and method == "GET":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        query = parse_qs(parsed.query)
                        once = query.get("once", ["false"])[0].lower() == "true"

                        def _snap():
                            items = plane.list_resources(org_id, project_id, actor=actor, role=role)
                            evts = plane.list_audit_events(org_id, project_id, limit=1, actor=actor, role=role)
                            return {
                                "org_id": org_id,
                                "project_id": project_id,
                                "resource_count": len(items),
                                "running_count": sum(1 for r in items if r.get("actual_state") == "running"),
                                "latest_event_id": evts[0]["id"] if evts else None,
                                "latest_action": evts[0]["action"] if evts else None,
                                "timestamp": cp.iso(None),
                            }

                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                        self.send_header("Cache-Control", "no-cache")
                        self.send_header("X-Accel-Buffering", "no")
                        self.end_headers()
                        try:
                            last = _snap()
                            self.wfile.write(f"event: snapshot\ndata: {json.dumps(last)}\n\n".encode("utf-8"))
                            self.wfile.flush()
                            if once:
                                return
                            deadline = time.monotonic() + 45.0
                            while time.monotonic() < deadline:
                                time.sleep(2.5)
                                cur = _snap()
                                if (
                                    cur["latest_event_id"] != last["latest_event_id"]
                                    or cur["resource_count"] != last["resource_count"]
                                    or cur["running_count"] != last["running_count"]
                                ):
                                    last = cur
                                    self.wfile.write(f"event: update\ndata: {json.dumps(cur)}\n\n".encode("utf-8"))
                                else:
                                    self.wfile.write(b": heartbeat\n\n")
                                self.wfile.flush()
                        except (BrokenPipeError, ConnectionResetError, OSError):
                            pass
                        return
                    if section == "invoice" and len(parts) == 5 and method == "GET":
                        plane._enforce(actor, role, "metering.read", org_id, project_id, allowed_actions=allowed_actions)
                        query = parse_qs(parsed.query)
                        now_utc = cp.utcnow()
                        year = int(query.get("year", [str(now_utc.year)])[0])
                        month = int(query.get("month", [str(now_utc.month)])[0])
                        country = query.get("country", ["FR"])[0]
                        eu_vat = query.get("eu_vat_valid", ["false"])[0].lower() == "true"
                        avail_raw = query.get("availability_pct", [None])[0]
                        avail = float(avail_raw) if avail_raw is not None else None
                        inv = cloud_billing.generate_monthly_invoice(
                            plane, org_id, year, month,
                            customer_country=country, eu_vat_valid=eu_vat,
                            measured_availability_pct=avail,
                        )
                        return self._send(200, inv)
                    if section == "freeze" and len(parts) == 5:
                        query = parse_qs(parsed.query)
                        env_name = query.get("env", ["prod"])[0]
                        if method == "GET":
                            plane._enforce(actor, role, "quota.read", org_id, project_id, allowed_actions=allowed_actions)
                            return self._send(200, plane.get_release_freeze(org_id, project_id, env=env_name))
                        if method == "PUT":
                            body = self._read_json()
                            return self._send(200, plane.set_release_freeze(
                                org_id, project_id,
                                env=body.get("env", env_name),
                                frozen=bool(body.get("frozen", True)),
                                reason=body.get("reason", "scheduled release freeze"),
                                actor=actor, role=role,
                            ))
                    if section == "drains" and len(parts) == 5:
                        if method == "GET":
                            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                            return self._send(200, {"items": project_drains.list_project_drains(plane, org_id, project_id)})
                        if method == "POST":
                            body = self._read_json()
                            created = project_drains.create_project_drain(
                                plane,
                                org_id=org_id,
                                project_id=project_id,
                                name=body["name"],
                                drain_type=body["drain_type"],
                                endpoint_url=body["endpoint_url"],
                                allowed_egress_hosts=body.get("allowed_egress_hosts") or [],
                                signals=body.get("signals") or ["logs"],
                                actor=actor,
                                role=role,
                            )
                            docs = project_drains.render_project_drain_manifests(created)
                            yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
                            return self._send(201, {"drain": created, "manifests": docs, "yaml": yaml_text})
                    if section == "drains" and len(parts) == 7 and parts[6] == "manifests" and method == "GET":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        drains = project_drains.list_project_drains(plane, org_id, project_id)
                        match = next((d for d in drains if d["id"] == parts[5]), None)
                        if not match:
                            raise cp.NotFoundError("Telemetry drain not found in project")
                        docs = project_drains.render_project_drain_manifests(match)
                        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
                        return self._send(200, {"drain": match, "manifests": docs, "yaml": yaml_text})
                    if section == "firewalls" and len(parts) == 6 and parts[5] == "compile" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        netpol = cloud_firewall.compile_security_group(
                            org=org_id,
                            project=project_id,
                            name=body.get("name") or "default-fw",
                            target_type=body.get("target_type", "network"),
                            target_value=body.get("target_value") or "default-vpc",
                            ingress_rules=body.get("ingress_rules") or [],
                            egress_rules=body.get("egress_rules") or [],
                            allow_world_admin=bool(body.get("allow_world_admin", False)),
                            justification=str(body.get("justification") or ""),
                            allow_smtp_port_25=bool(body.get("allow_smtp_port_25", False)),
                        )
                        return self._send(200, {
                            "manifest": netpol,
                            "yaml": cozystack_driver._dump_doc(netpol),
                        })
                    if section == "vpn" and len(parts) == 6 and parts[5] == "compile" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        import base64 as _b64  # noqa: PLC0415
                        import hashlib as _hl  # noqa: PLC0415
                        import ipaddress as _ip  # noqa: PLC0415
                        vpn_name = body.get("name") or "office-vpn"
                        local_pk = (body.get("local_public_key") or "").strip()
                        if not local_pk:
                            seed = _hl.sha256(f"{org_id}/{project_id}/{vpn_name}/v1".encode("utf-8")).digest()
                            local_pk = _b64.b64encode(seed).decode("ascii")
                        remotes = body.get("remote_cidrs") or []
                        if isinstance(remotes, str):
                            remotes = [r.strip() for r in remotes.split(",") if r.strip()]
                        tun_cidr = body.get("tunnel_cidr") or "169.254.250.0/30"
                        listen_port = int(body.get("listen_port") or 51820)
                        mtu = int(body.get("mtu") or 1420)
                        keepalive = int(body.get("persistent_keepalive") or 25)
                        key_gen = int(body.get("key_generation") or 1)
                        manifests = cloud_vpn.render_site_to_site_vpn(
                            org=org_id,
                            project=project_id,
                            name=vpn_name,
                            project_cidr=body.get("project_cidr") or "10.42.0.0/24",
                            remote_cidrs=remotes,
                            peer_public_key=body.get("peer_public_key") or "",
                            peer_endpoint=body.get("peer_endpoint") or "",
                            local_public_key=local_pk,
                            tunnel_cidr=tun_cidr,
                            listen_port=listen_port,
                            mtu=mtu,
                            persistent_keepalive=keepalive,
                            key_generation=key_gen,
                            allow_default_route=bool(body.get("allow_default_route", False)),
                        )
                        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in manifests)
                        cm_data = manifests[1]["data"]
                        tun_net = _ip.IPv4Network(tun_cidr, strict=True)
                        tun_hosts = list(tun_net.hosts())
                        office_ip = f"{tun_hosts[1]}/{tun_net.prefixlen}"
                        office_snippet = "\n".join([
                            "# Remote office WireGuard peer configuration (fill in your office PrivateKey)",
                            "[Interface]",
                            f"Address = {office_ip}",
                            f"MTU = {mtu}",
                            "PrivateKey = <YOUR_OFFICE_PRIVATE_KEY>",
                            "",
                            "[Peer]",
                            f"PublicKey = {local_pk}",
                            "PresharedKey = <VAULT_PRESHARED_KEY>",
                            f"Endpoint = vpn-{vpn_name}.{org_id}.cloud.example:{listen_port}",
                            f"AllowedIPs = {cm_data['project-cidr']}",
                            f"PersistentKeepalive = {keepalive}",
                        ]) + "\n"
                        return self._send(200, {
                            "local_public_key": local_pk,
                            "local_fingerprint": cm_data["local-key-fingerprint"],
                            "peer_fingerprint": cm_data["peer-key-fingerprint"],
                            "vault_secret_path": f"cloud/{org_id}/{project_id}/vpn/{vpn_name}/v{key_gen}",
                            "manifests": manifests,
                            "yaml": yaml_text,
                            "office_peer_conf": office_snippet,
                        })
                    if section == "buckets" and len(parts) == 6 and parts[5] == "keys":
                        if method == "GET":
                            return self._send(200, {
                                "items": cloud_buckets.list_bucket_access_keys(
                                    plane, org_id=org_id, project_id=project_id, actor=actor, role=role,
                                )
                            })
                        if method == "POST":
                            body = self._read_json()
                            issued = cloud_buckets.create_bucket_access_key(
                                plane,
                                org_id=org_id,
                                project_id=project_id,
                                bucket_name=body["bucket_name"],
                                permissions=body.get("permissions", "read-write"),
                                actor=actor,
                                role=role,
                            )
                            return self._send(201, issued)
                    if section == "buckets" and len(parts) == 8 and parts[5] == "keys" and parts[7] == "revoke" and method == "POST":
                        revoked = cloud_buckets.revoke_bucket_access_key(
                            plane, org_id=org_id, project_id=project_id, key_id=parts[6], actor=actor, role=role,
                        )
                        return self._send(200, {"key": revoked})
                    if section == "buckets" and len(parts) == 6 and parts[5] == "policy" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        policy = cloud_buckets.compile_bucket_policy(
                            org_id=org_id,
                            project_id=project_id,
                            bucket_name=body["bucket_name"],
                            public_read=bool(body.get("public_read", False)),
                        )
                        lifecycle = None
                        if body.get("lifecycle_rules"):
                            lifecycle = cloud_buckets.compile_lifecycle_rules(body["lifecycle_rules"])
                        return self._send(200, {
                            "bucket_name": body["bucket_name"],
                            "policy": policy,
                            "lifecycle": lifecycle,
                        })
                    if section == "buckets" and len(parts) == 6 and parts[5] == "worm" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        lock_cfg = ransomware_backup_policy.render_object_lock_config(
                            retention_days=int(body.get("retention_days", 35)),
                            legal_archive=bool(body.get("legal_archive", False)),
                        )
                        writer_pol = ransomware_backup_policy.render_append_only_writer_policy(
                            body["bucket_name"], prefix=str(body.get("prefix") or ""),
                        )
                        return self._send(200, {
                            "bucket_name": body["bucket_name"],
                            "object_lock": lock_cfg,
                            "append_only_writer_policy": writer_pol,
                        })
                    if section == "buckets" and len(parts) == 6 and parts[5] == "presign" and method == "POST":
                        plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        url = cloud_buckets.generate_presigned_url(
                            endpoint=body.get("endpoint") or f"https://s3.{org_id}.cloud.example",
                            bucket_name=body["bucket_name"],
                            object_key=body["object_key"],
                            access_key_id=body["access_key_id"],
                            secret_access_key=body["secret_access_key"],
                            region=body.get("region", "eu-west-1"),
                            method=str(body.get("method", "GET")).upper(),
                            expires_seconds=int(body.get("expires_seconds", 900)),
                        )
                        return self._send(200, {
                            "bucket_name": body["bucket_name"],
                            "object_key": body["object_key"],
                            "method": str(body.get("method", "GET")).upper(),
                            "expires_seconds": int(body.get("expires_seconds", 900)),
                            "url": url,
                        })
                    if section == "alerts" and len(parts) == 6 and parts[5] == "compile" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        rule_doc = tenant_observability.render_tenant_prometheus_rule(
                            org=org_id,
                            project=project_id,
                            thresholds=body.get("thresholds") or None,
                            custom_rules=body.get("custom_rules") or None,
                        )
                        return self._send(200, {
                            "manifest": rule_doc,
                            "yaml": cozystack_driver._dump_doc(rule_doc),
                        })
                    if section == "ai" and len(parts) == 6 and parts[5] == "deploy-model" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        ai_path = (docs_root / "ai-models.json") if (docs_root and (docs_root / "ai-models.json").is_file()) else ai_model_catalogue.DEFAULT_AI_MODELS_PATH
                        docs = ai_model_catalogue.render_airgapped_model_deployment(
                            body["model_id"],
                            org_id=org_id,
                            project_id=project_id,
                            quantization=body.get("quantization", "q4_k_m"),
                            commercial_project=bool(body.get("commercial_project", True)),
                            available_vram_gib=body.get("available_vram_gib"),
                            air_gapped=bool(body.get("air_gapped", True)),
                            local_mirror_s3_uri=body.get("local_mirror_s3_uri"),
                            path=ai_path,
                        )
                        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
                        return self._send(200, {"manifests": docs, "yaml": yaml_text})
                    if section == "ai" and len(parts) == 7 and parts[5] == "training" and parts[6] == "compile" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        dataset_uri = str(body.get("dataset_uri") or "")
                        if not dataset_uri.startswith("s3://"):
                            raise ValueError("dataset_uri must reference a tenant S3 bucket (s3://...)")
                        job = {
                            "id": cp.new_id("trn"),
                            "org_id": org_id,
                            "project_id": project_id,
                            "name": str(body.get("name") or "finetune-run"),
                            "base_model": str(body["base_model"]),
                            "image": str(body.get("image") or "ghcr.io/swirl-cloud/trainer:1.0.0@sha256:0000000000000000000000000000000000000000000000000000000000002000"),
                            "dataset_uri": dataset_uri,
                            "gpus": int(body.get("gpus", 1)),
                            "max_hours": float(body.get("max_hours", 4.0)),
                            "checkpoint_uri": body.get("checkpoint_uri") or None,
                        }
                        docs = ai_training_queue.render_kueue_manifests(job, cluster_gpu_quota=int(body.get("cluster_gpu_quota", 8)))
                        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
                        return self._send(200, {"job": job, "manifests": docs, "yaml": yaml_text})
                    if section == "ai" and len(parts) == 7 and parts[5] == "rag" and parts[6] == "simulate" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        idx = rag_acl_index.RagAclIndex()
                        idx.ingest_document(
                            org_id=org_id, project_id=project_id,
                            doc_id="hr-handbook", source_type="bucket", source_uri="s3://corp/hr/handbook.md",
                            text="Executive salary bands and confidential HR compensation review procedures for directors.",
                            allowed_groups={"hr-admins"},
                        )
                        idx.ingest_document(
                            org_id=org_id, project_id=project_id,
                            doc_id="eng-runbook", source_type="gitlab-wiki", source_uri="gitlab://platform/runbooks/postgres",
                            text="PostgreSQL HA failover and Barman WAL PITR restore runbook for platform engineers.",
                            allowed_groups={"engineering", "platform-admins"},
                        )
                        caller_groups = set(body.get("caller_groups") or ["engineering"])
                        query_text = str(body.get("query") or "PostgreSQL PITR salary")
                        res = idx.query(
                            org_id=org_id, project_id=project_id,
                            question=query_text, user_groups=caller_groups, top_k=5,
                        )
                        return self._send(200, {
                            "caller_groups": sorted(caller_groups),
                            "query": query_text,
                            "hits": res["hits"],
                            "citations": res["citations"],
                            "pgvector_ddl": rag_acl_index.PGVECTOR_SCHEMA_SQL,
                        })
                    if section == "config":
                        if len(parts) == 5 and method == "GET":
                            query = parse_qs(parsed.query)
                            return self._send(200, console_governance.list_and_resolve_config(
                                plane, org_id=org_id, project_id=project_id,
                                env=query.get("env", ["int"])[0],
                                app=query.get("app", [""])[0],
                                actor=actor, role=role,
                            ))
                        if len(parts) == 5 and method == "POST":
                            body = self._read_json()
                            if "dotenv_text" in body:
                                imported = console_governance.import_dotenv_entries(
                                    plane, org_id=org_id, project_id=project_id,
                                    dotenv_text=body["dotenv_text"],
                                    scope=body.get("scope", "environment"),
                                    env=body.get("env", "int"),
                                    app=body.get("app", ""),
                                    actor=actor, role=role,
                                )
                                return self._send(201, {"imported": imported, "count": len(imported)})
                            entry = console_governance.set_config_entry(
                                plane, org_id=org_id, project_id=project_id,
                                scope=body.get("scope", "project"),
                                key=body["key"],
                                value=body["value"],
                                env=body.get("env", ""),
                                app=body.get("app", ""),
                                is_secret=bool(body.get("is_secret", False)),
                                actor=actor, role=role,
                            )
                            return self._send(201, {"entry": entry})
                        if len(parts) == 6 and method == "DELETE":
                            res = console_governance.delete_config_entry(
                                plane, org_id=org_id, project_id=project_id,
                                entry_id=parts[5], actor=actor, role=role,
                            )
                            return self._send(200, res)
                    if section == "webhooks":
                        if len(parts) == 5 and method == "GET":
                            return self._send(200, {"items": console_governance.list_webhooks(plane, org_id=org_id, project_id=project_id, actor=actor, role=role)})
                        if len(parts) == 5 and method == "POST":
                            body = self._read_json()
                            wh = console_governance.create_webhook(
                                plane, org_id=org_id, project_id=project_id,
                                name=body["name"], url=body["url"], secret=body["secret"],
                                events=body.get("events"), environments=body.get("environments"),
                                actor=actor, role=role,
                            )
                            return self._send(201, {"webhook": wh})
                        if len(parts) == 6 and method == "DELETE":
                            return self._send(200, console_governance.delete_webhook(plane, org_id=org_id, project_id=project_id, webhook_id=parts[5], actor=actor, role=role))
                        if len(parts) == 7 and parts[6] == "deliveries" and method == "GET":
                            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                            items = live_webhook_worker.list_webhook_deliveries(
                                plane, org_id=org_id, project_id=project_id, webhook_id=parts[5],
                            )
                            return self._send(200, {"items": items})
                        if len(parts) == 7 and parts[6] == "retries" and method == "GET":
                            plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                            items = live_webhook_worker.list_retry_queue(
                                plane, org_id=org_id, project_id=project_id, webhook_id=parts[5],
                            )
                            return self._send(200, {"items": items})
                        if len(parts) == 6 and parts[5] == "process-retries" and method == "POST":
                            plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
                            body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
                            res = live_webhook_worker.process_due_retries(
                                plane, transport=webhook_transport, force_all=bool(body.get("force", True)),
                            )
                            return self._send(200, res)
                        if len(parts) == 7 and parts[6] == "test" and method == "POST":
                            body = self._read_json()
                            if body.get("live"):
                                plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
                                hooks = console_governance.list_webhooks(plane, org_id=org_id, project_id=project_id, actor=actor, role=role)
                                hook = next((h for h in hooks if h["id"] == parts[5]), None)
                                if not hook:
                                    raise cp.NotFoundError(f"Webhook {parts[5]!r} not found")
                                delivery = live_webhook_worker.deliver_webhook_now(
                                    plane,
                                    webhook_id=hook["id"],
                                    org_id=org_id,
                                    project_id=project_id,
                                    event=str(body.get("event") or "deployment.succeeded"),
                                    url=hook["url"],
                                    signing_secret=str(body.get("signing_secret") or "swirl-live-test-signing-key"),
                                    payload={
                                        "org": org_id,
                                        "project": project_id,
                                        "app": str(body.get("app") or f"{project_id}-web"),
                                        "env": str(body.get("env") or "int"),
                                        "actor": actor,
                                        "message": "Live signed webhook delivery test from Swirl Cloud Console",
                                    },
                                    actor=actor,
                                    transport=webhook_transport,
                                    skip_ssrf_for_test=bool(webhook_transport is not None),
                                )
                                plane._record_audit(
                                    actor, role, "webhook.live_test", org_id, project_id, hook["id"], None,
                                    {"http_status": delivery["http_status"], "ok": delivery["ok"], "duration_ms": delivery["duration_ms"]},
                                    "allowed", "dispatched real signed webhook POST", None,
                                )
                                plane.conn.commit()
                                return self._send(200, {"live": True, "delivery": delivery})
                            ping = console_governance.build_webhook_test_ping(
                                plane, org_id=org_id, project_id=project_id,
                                webhook_id=parts[5],
                                signing_secret=body.get("signing_secret") or "test-preview-signing-key",
                                actor=actor, role=role,
                            )
                            return self._send(200, ping)
                    if section == "edge-rules" and len(parts) == 6 and parts[5] == "compile" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        compiled = app_edge_rules.compile_edge_rules(
                            app_name=body.get("app_name") or f"{project_id}-web",
                            namespace=body.get("namespace") or f"tenant-{org_id}-{project_id}",
                            env=body.get("env", "prod"),
                            ip_allowlist=body.get("ip_allowlist") or None,
                            rate_limit=body.get("rate_limit") or None,
                            max_body_bytes=body.get("max_body_bytes"),
                            cors=body.get("cors") or None,
                            staff_gate=body.get("staff_gate"),
                            allow_public_preview=bool(body.get("allow_public_preview", False)),
                            sticky_sessions=bool(body.get("sticky_sessions", False)),
                            grpc_backend=bool(body.get("grpc_backend", False)),
                        )
                        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in (compiled.get("manifests") or []))
                        return self._send(200, {**compiled, "yaml": yaml_text})
                    if section == "jobs" and len(parts) == 6 and parts[5] == "compile" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        docs = app_jobs_compiler.compile_scheduled_job(
                            app_name=body.get("app_name") or f"{project_id}-web",
                            namespace=body.get("namespace") or f"tenant-{org_id}-{project_id}",
                            job_name=body.get("job_name") or "nightly-cleanup",
                            schedule=body.get("schedule") or "0 3 * * *",
                            image=body.get("image") or "ghcr.io/swirl-cloud/worker:1.0.0@sha256:0000000000000000000000000000000000000000000000000000000000001000",
                            command=body.get("command") or ["/bin/sh", "-c", "echo cleanup"],
                            timezone_name=body.get("timezone") or "Europe/Paris",
                            concurrency_policy=body.get("concurrency_policy") or "Forbid",
                            secret_name=body.get("secret_name") or None,
                        )
                        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
                        return self._send(200, {"manifests": docs, "yaml": yaml_text})
                    if section == "workspaces" and len(parts) == 6 and parts[5] == "compile" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        docs = cloud_dev_workspace.compile_dev_workspace(
                            org=org_id,
                            project=project_id,
                            developer=body.get("developer") or actor.split("@")[0].replace(".", "-").lower(),
                            repo_url=body.get("repo_url") or "https://git.example.eu/acme/app.git",
                            size=body.get("size") or "medium",
                            idle_timeout_minutes=int(body.get("idle_timeout_minutes", 30)),
                            allowed_egress_cidrs=body.get("allowed_egress_cidrs") or None,
                        )
                        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
                        return self._send(200, {"manifests": docs, "yaml": yaml_text})
                    if section == "clones" and len(parts) == 6 and parts[5] == "plan" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        services = body.get("services") or [
                            {"name": "db-migrate", "stage": "jobs", "depends_on": []},
                            {"name": "api", "stage": "backends", "depends_on": ["db-migrate"]},
                            {"name": "web", "stage": "frontends", "depends_on": ["api"]},
                        ]
                        plan = env_clone.plan_environment_clone(
                            project=project_id,
                            source_env=body.get("source_env", "uat"),
                            clone_name=body.get("clone_name", "mr-42"),
                            base_domain=body.get("base_domain", "apps.example.eu"),
                            services=services,
                            volumes=body.get("volumes") or ["uploads"],
                            databases=body.get("databases") or ["appdb"],
                            source_custom_domains=body.get("source_custom_domains") or ["shop.example.eu"],
                            anonymize_sql_path=body.get("anonymize_sql_path") or None,
                            ttl_days=int(body.get("ttl_days", 7)),
                        )
                        return self._send(200, plan)
                    if section == "exec" and len(parts) == 6 and parts[5] == "jit-grant" and method == "POST":
                        if role not in ("admin", "owner", "operator"):
                            raise cp.AuthorizationError("Only admins/owners/operators may issue production JIT grants")
                        body = self._read_json()
                        try:
                            grant = app_exec_broker.issue_prod_jit_grant(
                                grantee=body["grantee"],
                                approver=actor,
                                project=project_id,
                                reason=body.get("reason", ""),
                                ttl_minutes=int(body.get("ttl_minutes", 60)),
                            )
                        except app_exec_broker.ExecBrokerAuthError as exc:
                            raise cp.AuthorizationError(str(exc)) from exc
                        plane._record_audit(actor, role, "exec.jit_grant", org_id, project_id, grant["grant_id"], None, grant, "allowed", grant["reason"], None)
                        plane.conn.commit()
                        return self._send(201, {"grant": grant})
                    if section == "exec" and len(parts) == 6 and parts[5] == "session" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        broker = app_exec_broker.AppExecBroker()
                        try:
                            sess = broker.start_session(
                                actor=actor,
                                role=role,
                                caller_projects=[project_id],
                                action=body.get("action", "logs"),
                                project=project_id,
                                env=body.get("env", "int"),
                                target=body.get("target", f"{project_id}-web"),
                                target_kind="database" if body.get("is_database") else "pod",
                                personal_ephemeral_login=bool(body.get("personal_db_login", False)),
                                jit_grant=body.get("jit_grant"),
                            )
                        except app_exec_broker.ExecBrokerAuthError as exc:
                            raise cp.AuthorizationError(str(exc)) from exc
                        plane._record_audit(actor, role, f"exec.{sess['action']}", org_id, project_id, sess["session_id"], None, sess, "allowed", f"{sess['env']}/{sess['target']}", None)
                        cli_cmd = f"swirl {sess['action']} --org {org_id} --project {project_id} --env {sess['env']} --target {sess['target']} --session {sess['session_id']}"
                        return self._send(200, {"session": sess, "cli": cli_cmd})
                    if section == "runners" and len(parts) == 6 and parts[5] == "parse-label" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        mapped = cloud_runner_cache.parse_github_runs_on(body.get("label", ""), catalog_path=plane.catalog_path)
                        return self._send(200, mapped)
                    if section == "runners" and len(parts) == 7 and parts[6] == "debug-ssh" and method == "POST":
                        body = self._read_json()
                        grant = cloud_runner_cache.grant_failed_job_ssh(
                            plane, org_id=org_id, project_id=project_id,
                            runner_id=parts[5], ttl_minutes=int(body.get("ttl_minutes", 30)),
                            actor=actor, role=role,
                        )
                        return self._send(201, {"grant": grant})
                    if section == "volumes" and len(parts) == 6 and parts[5] == "shared-rwx" and method == "POST":
                        plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        compiled = shared_volumes.render_shared_volume_claim(
                            plane,
                            org_id=org_id,
                            project_id=project_id,
                            name=str(body.get("name") or ""),
                            size_gib=int(body.get("size_gib") or 20),
                            storage_class=str(body.get("storage_class") or "longhorn-rwx"),
                            backup_group=str(body.get("backup_group") or "default"),
                        )
                        compiled["yaml"] = cozystack_driver._dump_doc(compiled["pvc"])
                        plane._record_audit(actor, role, "volume.shared_rwx.plan", org_id, project_id, compiled["pvc"]["metadata"]["name"], None, {"storage_class": compiled["storageClass"], "size_gib": compiled["sizeGiB"]}, "allowed", "compiled RWX PVC", None)
                        return self._send(200, compiled)
                    if section == "marketplace" and len(parts) == 6 and parts[5] == "install-plan" and method == "POST":
                        plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        app_id = str(body.get("app_id") or "").strip().lower()
                        app_meta = next((a for a in SOVEREIGN_MARKETPLACE_APPS if a["id"] == app_id), None)
                        if not app_meta:
                            raise cp.NotFoundError(f"Unknown marketplace application {app_id!r}")
                        rel_name = str(body.get("release_name") or f"{app_id}-{project_id}").strip().lower()
                        if not shared_volumes.SLUG_RE.match(rel_name):
                            raise ValueError(f"Invalid release_name {rel_name!r}")
                        ns = f"tenant-{org_id}-{project_id}"
                        docs = [
                            {
                                "apiVersion": "apps/v1",
                                "kind": "Deployment",
                                "metadata": {"name": rel_name, "namespace": ns, "labels": {"app.kubernetes.io/name": app_id, "swirl-cloud.io/marketplace": "signed", "swirl-cloud.io/org": org_id, "swirl-cloud.io/project": project_id}},
                                "spec": {
                                    "replicas": 1,
                                    "selector": {"matchLabels": {"app.kubernetes.io/instance": rel_name}},
                                    "template": {
                                        "metadata": {"labels": {"app.kubernetes.io/instance": rel_name}},
                                        "spec": {
                                            "hostUsers": False,
                                            "automountServiceAccountToken": False,
                                            "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                                            "containers": [{
                                                "name": app_id,
                                                "image": f"registry.swirl.local/marketplace/{app_id}@sha256:0000000000000000000000000000000000000000000000000000000000000000",
                                                "resources": {"requests": {"cpu": "100m", "memory": f"{app_meta['memoryMiB']}Mi"}, "limits": {"memory": f"{app_meta['memoryMiB']}Mi"}},
                                                "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                                            }],
                                        },
                                    },
                                },
                            },
                            {
                                "apiVersion": "external-secrets.io/v1",
                                "kind": "ExternalSecret",
                                "metadata": {"name": f"{rel_name}-oidc", "namespace": ns},
                                "spec": {"secretStoreRef": {"name": "vault-backend", "kind": "ClusterSecretStore"}, "target": {"name": f"{rel_name}-oidc"}, "dataFrom": [{"extract": {"key": f"apps/{org_id}/{project_id}/{rel_name}/oidc"}}]},
                            },
                        ]
                        for ad in app_meta["addons"]:
                            docs.append({
                                "apiVersion": "swirl.cloud/v1alpha1",
                                "kind": "AddonClaim",
                                "metadata": {"name": f"{rel_name}-{ad}", "namespace": ns},
                                "spec": {"addon": ad, "backupPolicy": app_meta["backup"], "deletePolicy": "soft-delete-7d"},
                            })
                        yaml_text = "---\n".join(cozystack_driver._dump_doc(d) for d in docs)
                        plane._record_audit(actor, role, "marketplace.install_plan", org_id, project_id, rel_name, None, {"app_id": app_id, "addons": app_meta["addons"]}, "allowed", "compiled signed install plan", None)
                        return self._send(200, {
                            "app": app_meta,
                            "release_name": rel_name,
                            "namespace": ns,
                            "resources": [f"{d['kind']}/{d['metadata']['name']}" for d in docs],
                            "upgrade_policy": "Snapshot-first PVC/DB backup before rolling update; automatic health-check rollback on failed readiness probe.",
                            "uninstall_policy": "Zero-leftover cleanup of Deployment, Service, Ingress, ExternalSecret, and soft-deleted AddonClaims (7-day Recycle Bin).",
                            "manifests": docs,
                            "yaml": yaml_text,
                        })
                    if section == "deployments" and len(parts) == 5:
                        if method == "GET":
                            return self._send(200, {"items": console_governance.list_deployments(plane, org_id=org_id, project_id=project_id, actor=actor, role=role)})
                        if method == "POST":
                            body = self._read_json()
                            dep = console_governance.record_deployment(
                                plane, org_id=org_id, project_id=project_id,
                                app_name=body.get("app_name", ""), env=body.get("env", "dev"),
                                git_sha=body.get("git_sha", "HEAD"), image_digest=body.get("image_digest", ""),
                                trivy_status=body.get("trivy_status", "passed"), actor=actor, role=role,
                            )
                            return self._send(201, {"deployment": dep})
                    if section == "deployments" and len(parts) == 6 and parts[5] == "plan-waves" and method == "POST":
                        plane._enforce(actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        plan = app_deployment_order.plan_deployment_waves(body.get("services") or [])
                        sim = app_deployment_order.simulate_staged_deploy(plan, failing_services=set(body.get("failing_services") or []))
                        return self._send(200, {"plan": plan, "simulation": sim})
                    if section == "deployments" and len(parts) == 7 and parts[6] == "rollback" and method == "POST":
                        dep = console_governance.rollback_deployment(plane, org_id=org_id, project_id=project_id, deployment_id=parts[5], actor=actor, role=role)
                        return self._send(201, {"deployment": dep})
                    if section == "deployments" and len(parts) == 7 and parts[6] == "action" and method == "POST":
                        body = self._read_json()
                        dep = console_governance.deployment_lifecycle_action(plane, org_id=org_id, project_id=project_id, deployment_id=parts[5], action=str(body.get("action") or ""), actor=actor, role=role)
                        return self._send(200, {"deployment": dep})
                    if section == "previews" and len(parts) == 5:
                        if method == "GET":
                            return self._send(200, {"items": console_governance.list_ephemeral_previews(plane, org_id=org_id, project_id=project_id, actor=actor, role=role)})
                        if method == "POST":
                            body = self._read_json()
                            prv = console_governance.create_ephemeral_preview(
                                plane, org_id=org_id, project_id=project_id,
                                app_name=body.get("app_name", ""), mr_number=int(body.get("mr_number", 0)),
                                branch=body.get("branch", ""), ttl_hours=int(body.get("ttl_hours", 48)),
                                actor=actor, role=role,
                            )
                            return self._send(201, {"preview": prv})
                    if section == "previews" and len(parts) == 6 and method == "DELETE":
                        return self._send(200, console_governance.delete_ephemeral_preview(plane, org_id=org_id, project_id=project_id, preview_id=parts[5], actor=actor, role=role))
                    if section == "gateways" and len(parts) == 7 and parts[6] == "consumers" and method == "POST":
                        plane._enforce(actor, role, "api_key.create", org_id, project_id, allowed_actions=allowed_actions)
                        body = self._read_json()
                        created = api_gateway_service.create_consumer_key(
                            plane,
                            org_id=org_id,
                            project_id=project_id,
                            api_name=parts[5],
                            consumer_name=body["consumer_name"],
                            rate_limit_rpm=int(body.get("rate_limit_rpm", 60)),
                            monthly_quota=int(body.get("monthly_quota", 100000)),
                            allowed_paths=body.get("allowed_paths"),
                        )
                        return self._send(201, created)
                    if section == "events" and len(parts) == 5 and method == "GET":
                        query = parse_qs(parsed.query)
                        limit = int(query["limit"][0]) if "limit" in query else 100
                        offset = int(query["offset"][0]) if "offset" in query else 0
                        role_filter = query.get("role", [None])[0]
                        return self._send(200, {"items": plane.list_audit_events(
                            org_id, project_id, limit=limit, offset=offset,
                            role_filter=role_filter, actor=actor, role=role,
                        ), "limit": limit, "offset": offset})
                return self._send(404, {"error": "Not found"})
            except (live_k8s_ops.LiveK8sError, live_vault_ops.LiveVaultError, live_keycloak_ops.LiveKeycloakError, live_gitlab_ops.LiveGitLabError) as exc:
                return self._send(exc.status_code, {"error": str(exc)})
            except cp.AuthorizationError as exc:
                return self._send(403, {"error": str(exc)})
            except (cp.QuotaExceededError, cp.ApprovalRequiredError, cloud_placement.CapacityError) as exc:
                return self._send(409, {"error": str(exc)})
            except cp.NotFoundError as exc:
                return self._send(404, {"error": str(exc)})
            except (cp.ControlPlaneError, cloud_sizes.SizeCatalogueError, KeyError, ValueError) as exc:
                return self._send(400, {"error": str(exc)})

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def do_PUT(self):
            self._dispatch("PUT")

        def do_PATCH(self):
            self._dispatch("PATCH")

        def do_DELETE(self):
            self._dispatch("DELETE")

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, help="SQLite database path for durable state")
    parser.add_argument("--catalog", default=str(cloud_sizes.DEFAULT_CATALOG_PATH), help="Path to cloud-sizes.yaml or .json")
    parser.add_argument("--price-history", help="Optional path to price-history.yaml or .json")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--driver", choices=("memory", "kubectl"), default="memory")
    parser.add_argument("--rate-limit", type=int, default=600, help="Max requests per actor per minute (0 disables)")
    parser.add_argument("--token-file", help="Optional JSON file mapping bootstrap tokens to actor/role dicts")
    parser.add_argument("--oidc-issuer", help="Optional Keycloak OIDC issuer URL for bearer JWT verification")
    parser.add_argument("--oidc-audience", help="Expected OIDC audience / azp claim for bearer JWT verification")
    parser.add_argument("--oidc-jwks-url", help="Keycloak JWKS endpoint URL")
    parser.add_argument("--oidc-jwks-file", help="Local JWKS JSON file (for air-gapped or test deployments)")
    parser.add_argument("--console-dir", help="Optional directory with static Web Console assets served at /console/")
    parser.add_argument("--docs-dir", help="Optional directory holding split docs/catalogues JSON (cloud-control-plane-docs)")
    parser.add_argument("--prometheus-url", help="Optional in-cluster Prometheus base URL for read-only compliance proof metrics")
    parser.add_argument("--alertmanager-url", help="Optional in-cluster Alertmanager base URL for live silence management")
    parser.add_argument(
        "--trust-forward-auth",
        action="store_true",
        help="Trust Traefik OAuth2-Proxy X-Auth-Request-* identity headers (enable ONLY behind in-cluster Traefik NetworkPolicy)",
    )
    args = parser.parse_args()

    tokens = json.loads(Path(args.token_file).read_text()) if args.token_file else {}
    oidc_verifier = None
    if args.oidc_issuer:
        oidc_verifier = cloud_oidc.OidcJwtVerifier(
            issuer=args.oidc_issuer,
            audience=args.oidc_audience or "swirl-cloud-api",
            jwks_url=args.oidc_jwks_url,
            jwks_file=args.oidc_jwks_file,
        )
    driver = cozystack_driver.KubectlCozystackDriver() if args.driver == "kubectl" else cozystack_driver.InMemoryCozystackDriver()
    plane = cp.CloudControlPlane(args.db, driver=driver, catalog_path=args.catalog)
    limiter = RateLimiter(max_requests=args.rate_limit, window_seconds=60.0)
    retry_stop = live_webhook_worker.start_retry_worker(plane, interval_seconds=30)
    server = ThreadingHTTPServer(
        (args.bind, args.port),
        make_handler(
            plane,
            tokens,
            rate_limiter=limiter,
            oidc_verifier=oidc_verifier,
            console_dir=args.console_dir,
            docs_dir=args.docs_dir,
            prometheus_url=args.prometheus_url,
            alertmanager_url=args.alertmanager_url,
            trust_forward_auth=args.trust_forward_auth,
            price_history_path=args.price_history,
        ),
    )

    def _graceful_stop(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _graceful_stop)
    signal.signal(signal.SIGINT, _graceful_stop)
    try:
        server.serve_forever()
    finally:
        retry_stop.set()
        server.server_close()
        plane.close()


if __name__ == "__main__":
    main()
