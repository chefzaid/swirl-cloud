# Cloud Control Plane (Ubicloud-Style Engine Over Cozystack)

Swirl Cloud provisions owned, metered cloud resources through a durable
relational control plane ([ADR 0043](../adr/0043-cloud-control-plane-cozystack-ubicloud.md))
paired with a Cozystack-first Kubernetes manifest driver
([ADRs 0044–0048](../adr/0044-immutable-node-os-talos-vs-ubuntu.md)).

## Core Control Plane & Driver

- **Fixed-price EUR size catalogue:** [`config/cloud-sizes.yaml`](../../config/cloud-sizes.yaml)
  defines dated monthly EUR sizes across 19 resource kinds (`vm`, `network`,
  `volume`, `firewall`, `postgres`, `valkey`, `clickhouse`, `mariadb`, `kafka`,
  `rabbitmq`, `nats`, `opensearch`, `qdrant`, `ferretdb`, `kubernetes`,
  `bucket`, `runner`, `loadbalancer` including `lb-l7-https`, `public_ip`
  including `ip-ipv6`), validated offline by `scripts/lib/cloud_sizes.py`.
- **Durable relational control plane & live status syncer:**
  [`scripts/lib/cloud_control_plane.py`](../../scripts/lib/cloud_control_plane.py)
  and [`scripts/lib/cloud_status_sync.py`](../../scripts/lib/cloud_status_sync.py)
  store desired/actual state, live endpoints, and CRD conditions for all 19
  typed resource kinds (`vm_`, `net_`, `vol_`, `pg_`, `k8s_`, `bkt_`, `fw_`,
  `run_`, `lb_`, `ip_`, `vk_`, `ch_`, `mdb_`, `kfk_`, `rmq_`, `nts_`, `os_`,
  `qd_`, `fdb_`), auto-enroll Kubernetes nodes into `/v1/hosts`, and expose `GET /v1/sync/status`
  and `POST /v1/sync/run` alongside atomic project & org monthly EUR ceilings,
  two-person order approvals (forbidding self-approval), release freezes,
  idempotency keys, single-policy-point RBAC (`owner`, `admin`, `developer`,
  `viewer`, `billing`, `agent`), append-only audit events, exact relational
  resource-hour metering, VM lifecycle (`stop`/`start`/`reboot`/`resize`/
  `rebuild`/hot `attach-volume`/`detach-volume`), PostgreSQL parity (read
  replicas, major version upgrades `16 -> 17 -> 18`, instant CoW forks, live
  CNPG metrics, WAL PITR), Managed Kubernetes parity (zero-secret Keycloak OIDC
  kubeconfig, multi-node-pool CRUD including GPU pools, skew-checked rolling
  upgrades via `scripts/lib/cloud_k8s_clusters.py`), VM/volume snapshots &
  clones, dual-owner VPC peering, abuse port-25 guard & org suspension,
  lease-based crash-resumable jobs, and drift sweeps.
- **Hosts as capacity & benchmark gate:**
  [`scripts/lib/cloud_placement.py`](../../scripts/lib/cloud_placement.py) handles
  overcommit- and architecture-aware placement, anti-affinity, atomic maintenance
  drain, and host retirement; [`scripts/benchmark-cloud-host.py`](../../scripts/benchmark-cloud-host.py)
  measures CPU/IOPS/fsync latency and auto-quarantines degraded hosts out of
  placement.
- **Cozystack manifest driver & operator substrate:**
  [`scripts/lib/cozystack_driver.py`](../../scripts/lib/cozystack_driver.py)
  renders declarative manifests for KubeVirt (`VirtualMachine`,
  `VirtualMachineSnapshot`, rootless PSS `baseline` `/dev/kvm`), Kube-OVN
  dual-stack IPv4+IPv6 (`Vpc`, `Subnet` with `cidrV6`, `OvnEip`, scoped peering
  `NetworkPolicy`), PVCs & CSI `VolumeSnapshot` (`longhorn` / `linstor-drbd`),
  CloudNativePG (`Cluster` with Barman S3 PITR, `-pooler-ro` read replicas, CoW
  forks, extension allowlist), Kamaji (`TenantControlPlane` with Keycloak OIDC
  flags + Cluster API `MachineDeployment` per node pool), COSI (`BucketClaim`
  backed by Garage v2.6.0 `k8s/templates/cosi-garage.yaml` or opt-in Apache-2.0
  SeaweedFS `k8s/templates/seaweedfs.yaml`), L4 MetalLB & L7 HTTPS TLS/ACME
  Traefik `Ingress` load balancers, Valkey, ClickHouse, MariaDB, Apache Kafka
  KRaft, RabbitMQ, NATS JetStream, and OpenSearch. Operators are installed
  idempotently via [`scripts/reconcile-iaas-substrate.sh`](../../scripts/reconcile-iaas-substrate.sh)
  (`cnpg`, `cosi`, `kubevirt`, `cdi`, `metallb`, `clickhouse`, `kamaji`, `capi`,
  `kueue`), golden VM images are checksum-synced via
  [`scripts/sync-vm-images.py`](../../scripts/sync-vm-images.py), and multi-node
  SDN/storage/microVM cutover (`kube-ovn`, `linstor`, `kata`, `metallb`,
  `cnpg-ha`) is managed by [`scripts/configure-multi-node-sdn.sh`](../../scripts/configure-multi-node-sdn.sh).
- **Sovereign AI Gateway, RAG Workbench, CI Runner Broker & Go OpenTofu Provider:**
  [`scripts/lib/cloud_ai_gateway.py`](../../scripts/lib/cloud_ai_gateway.py)
  exposes OpenAI-compatible `/v1/ai/openai/models|chat/completions|embeddings`
  and `/v1/ai/usage` EUR token metering over in-cluster Ollama/vLLM;
  [`scripts/lib/cloud_rag.py`](../../scripts/lib/cloud_rag.py) provides
  project-scoped zero-egress RAG document ingestion, vector retrieval, and
  grounded synthesis (`/v1/projects/{org}/{project}/rag/ingest|documents|query`);
  [`scripts/lib/cloud_catalog_packages.py`](../../scripts/lib/cloud_catalog_packages.py)
  provides extensible digest-pinned `SwirlCatalogPackage` registration and
  project installs (`/v1/catalog/packages`, `/v1/projects/{org}/{project}/packages`);
  [`scripts/cloud-runner-broker.py`](../../scripts/cloud-runner-broker.py)
  bridges HMAC-SHA256 GitHub Actions `workflow_job` webhooks to ephemeral
  KubeVirt VMs alongside a local `actions/cache` v2 server; and
  [`opentofu/providers/terraform-provider-swirlcloud/`](../../opentofu/providers/terraform-provider-swirlcloud/main.go)
  ships the compiled Go Terraform Plugin Framework provider covering all 17
  `swirlcloud_*` resources (`scripts/build-tofu-provider.sh`,
  `scripts/test-tofu-acceptance.sh`).
- **Live driver (`driver: kubectl`):** `KubectlCozystackDriver` talks to the
  Kubernetes API directly (server-side apply with field manager
  `swirl-cloud-control-plane`; the control-plane image needs no `kubectl`), so a
  workstation run of `swirl-cli.py --db … --driver kubectl` falls back to the
  local `kubectl`. Before a project's first resource it applies the
  `tenant-<org>-<project>` namespace (Pod Security `baseline` enforced,
  `restricted` warned/audited), a `tenant-default-deny` ingress policy, and a
  `tenant-quota` `ResourceQuota` mirroring the project's CPU, memory, storage,
  PVC, and LoadBalancer limits.
  `verify`, `delete` and the drift sweep cover every object type it renders
  (`VirtualMachine`, `Subnet`, CNPG `Cluster`, `TenantControlPlane`,
  `BucketClaim`, PVCs, Services, StatefulSets, …). API discovery (cached five
  minutes) tells which operators are installed: `GET /v1/driver/capabilities`
  lists every kind as available or missing its API, the Console's provisioner
  marks such kinds "operator missing", and the control plane refuses those
  orders instead of queuing jobs that cannot succeed. With `driver: kubectl`
  the chart adds `ClusterRole/cloud-control-plane-tenant-provisioner` (no
  Secrets, no wildcards) and `ValidatingAdmissionPolicy/swirl-cloud-tenant-provisioner-scope`,
  which confines the control plane's writes to `tenant-*` namespaces and to
  objects labelled `app.kubernetes.io/managed-by=swirl-cloud-control-plane`
  (the sandboxed backup restores keep their claims in the application
  namespaces).
- **Versioned HTTP API & Remote CLI:**
  [`scripts/cloud-api.py`](../../scripts/cloud-api.py) serves `/v1/*`
  (resources, stop/start/resize, snapshots, peerings, quotas, org policies &
  approvals, release freezes, hashed API keys, metering, invoices, rate card,
  driver capabilities, golden-image CDI manifests via `GET /v1/images/manifests`,
  signed EU Data Act `.tar.gz` exit bundles via
  `POST /v1/orgs/{org}/data-act/exit-bundle`, live `apply: true` reconciliation
  for Cloud Firewalls (`POST /v1/projects/{org}/{project}/firewalls/compile`),
  Project Telemetry Drains (`POST /v1/projects/{org}/{project}/drains`),
  WireGuard VPNs, Dev Workspaces, AI Models/Training, and VMware migrations,
  live RFC 6455 KubeVirt serial/VNC console WebSocket proxying via
  `GET /v1/vms/{id}/console/{protocol}` using same-origin `Origin` validation
  (refusing cross-origin CSWSH with HTTP `403` before ticket redemption) and
  single-use SHA-256 tickets passed via `X-Swirl-Console-Ticket` or
  `Sec-WebSocket-Protocol` and never in URLs,
  events with `?role=agent`, hosts, `/v1/metrics`, `/v1/openapi.json`) with rate
  limiting, strict JSON-object request roots, `X-Content-Type-Options: nosniff`
  and `Cache-Control: no-store` response headers, bounded upstream HTTP/PromQL
  reads (`math.isfinite` filtering against `NaN`/`Inf` values), clamped
  pagination (`limit <= 500`, `offset >= 0`), and strict multi-tenant
  project-scoped API key isolation (project keys
  are confined strictly to their own `org_id`/`project_id` and refused with
  `403` on platform-wide Rate Card, hypervisor host, partner fleet, runtime
  branding, cross-tenant VMware migration, sibling-project exit export, and live
  cluster mutations);
  [`scripts/swirl-cli.py`](../../scripts/swirl-cli.py) supports both local
  `--db` and remote `--api-url` (authenticating via `SWIRL_CLOUD_API_KEY`),
  including `rate-card show|set|reset`, `driver-capabilities`, `image-manifests`,
  `org exit-bundle`, `vm imds|ssh`, `db psql`, `k8s kubeconfig|node-pools|upgrade`,
  `bucket presign`, `rag list|ingest|query|delete`, and `sync`.
- **Golden VM Images, Burstable Micro VMs, IMDS & Runner Broker:**
  [`config/vm-images.yaml`](../../config/vm-images.yaml) and
  [`scripts/sync-vm-images.py`](../../scripts/sync-vm-images.py) maintain 8
  upstream SHA-256 verified x86_64/arm64 golden images (`ubuntu-26.04-lts`,
  `ubuntu-24.04-lts`, `debian-13`, `almalinux-10`, `almalinux-9`, `rocky-10`,
  `talos-1.15-immutable`, `talos-1.9-immutable`) imported into `swirl-vm-images`
  CDI `DataSource`s (with `swirl-cloud.io/volume-backup: excluded` on reproducible
  image PVCs). [`config/cloud-sizes.yaml`](../../config/cloud-sizes.yaml) includes
  Ubicloud-style burstable `vm-micro-1` (1 shared vCPU / 1024 MiB / 15 GiB,
  `250m` request / `1` limit). [`scripts/lib/cloud_imds.py`](../../scripts/lib/cloud_imds.py)
  serves cloud-init / EC2-compatible instance metadata at
  `GET /v1/projects/{org}/{project}/resources/{id}/imds`, and
  `GET /v1/projects/{org}/{project}/resources/{id}/metrics` exposes live
  tenant-scoped Prometheus CPU/RAM/restarts/PVC telemetry for all 17 kinds.
  The opt-in [`k8s/templates/runner-broker.yaml`](../../k8s/templates/runner-broker.yaml)
  Helm module (`runnerBroker.enabled: true`) deploys the HMAC-SHA256 GitHub
  Actions ephemeral KubeVirt VM runner broker and `actions/cache` v2 server
  under PSS `restricted`.
- **MCP Server (Agentic DevOps):** [`scripts/cloud-mcp.py`](../../scripts/cloud-mcp.py)
  speaks JSON-RPC 2.0 over stdio, authenticates via `SWIRL_CLOUD_API_KEY`,
  enforces the exact same `authorize()` decision point as the API/CLI, blocks
  `prod` mutations, and writes every call to `audit_events`.

## Ecosystem, Governance & Migration Tooling

- **Billing, FOCUS FinOps & Demo Lifecycle:**
  [`scripts/lib/cloud_billing.py`](../../scripts/lib/cloud_billing.py) generates
  monthly EUR invoices honoring order-time price promises with EU VAT reverse
  charge and automatic SLA credits; [`scripts/cloud-bill-quote.py`](../../scripts/cloud-bill-quote.py)
  maps hyperscaler FOCUS bills to fixed Swirl prices offline and exports FOCUS
  1.0; [`config/demo-terms.yaml`](../../config/demo-terms.yaml) +
  [`scripts/lib/cloud_demo.py`](../../scripts/lib/cloud_demo.py) manage demo
  guardrails, sweeps, and lossless conversion to paying accounts.
- **Evidence, Isolation & Compliance:**
  [`scripts/lib/cloud_evidence.py`](../../scripts/lib/cloud_evidence.py) seals
  daily control-plane audit & metering records into hash-chained `MANIFEST.json`
  directories and verifies hot SQLite backup/restore;
  [`scripts/verify-cloud-isolation.py`](../../scripts/verify-cloud-isolation.py)
  runs 8 ephemeral canary cross-tenant isolation checks;
  [`scripts/generate-dora-register.py`](../../scripts/generate-dora-register.py)
  exports validated ESA DORA ITS CSV tables;
  [`scripts/generate-trust-page.py`](../../scripts/generate-trust-page.py)
  publishes an opt-in static Trust Page from platform evidence.
- **Application DX, Add-ons, Multi-Client & Estates:**
  [`scripts/compile-app-contract.py`](../../scripts/compile-app-contract.py)
  compiles a `<30`-line `swirl-app.yaml` into hardened PSS-`restricted`
  manifests, version-2 onboarding, Argo CD Applications, and Ingress/HTTPRoute;
  [`scripts/import-app.py`](../../scripts/import-app.py) imports Heroku, Clever
  Cloud, Render, and Docker Compose apps;
  [`config/addon-catalogue.yaml`](../../config/addon-catalogue.yaml),
  [`config/ai-models.yaml`](../../config/ai-models.yaml), and
  [`config/sector-profiles.yaml`](../../config/sector-profiles.yaml) enforce
  sovereign licence/AI Act/sector rules as data;
  [`scripts/reconcile-tenant.py`](../../scripts/reconcile-tenant.py) reconciles
  Tier 1/Tier 2 multi-client tenants;
  [`scripts/configure-byoc-overlay.py`](../../scripts/configure-byoc-overlay.py)
  and [`scripts/generate-estate-tofu.py`](../../scripts/generate-estate-tofu.py)
  target existing Kubernetes, OpenStack, and CloudStack estates.

- **Sovereign compliance, governance & fleet operations:**
  [`scripts/lib/cloud_oidc.py`](../../scripts/lib/cloud_oidc.py) verifies live
  Keycloak JWKS `RS256`/`ES256` bearer JWTs directly in `/v1` API (rejecting
  `alg: none` and `HS256` with rotation-aware JWKS caching);
  [`scripts/lib/cloud_pg_schema.py`](../../scripts/lib/cloud_pg_schema.py)
  generates PostgreSQL 16+ DDL (`FOR UPDATE SKIP LOCKED` HA worker leases) and
  deterministic SQLite-to-PostgreSQL migration dumps;
  [`scripts/swirl-tofu-bridge.py`](../../scripts/swirl-tofu-bridge.py) plans and
  applies OpenTofu HCL across self-hosted and hosted `/v1` endpoints;
  [`scripts/lib/cloud_fleet.py`](../../scripts/lib/cloud_fleet.py) aggregates
  zero-PII multi-cluster partner heartbeats;
  [`scripts/lib/api_gateway_service.py`](../../scripts/lib/api_gateway_service.py)
  implements per-consumer isolated rate limits, monthly quotas, and OpenAPI
  validation ([ADR 0051](../adr/0051-api-management-gateway.md));
  [`scripts/lib/cloud_images.py`](../../scripts/lib/cloud_images.py),
  [`scripts/lib/cloud_runner_cache.py`](../../scripts/lib/cloud_runner_cache.py),
  [`scripts/lib/project_drains.py`](../../scripts/lib/project_drains.py),
  [`scripts/lib/cloud_sleep.py`](../../scripts/lib/cloud_sleep.py), and
  [`scripts/detect-app-source.py`](../../scripts/detect-app-source.py) cover VM
  images, CI build caches, TLS telemetry drains, sleeping non-prod services, and
  zero-Dockerfile 9-runtime EOL checks; all governance and cloud commands are
  wired directly into [`install.sh`](../../install.sh).

- **Sovereign portability, AI/GPU, edge/air-gap & partner edition:**
  [`scripts/lib/operator_transparency_log.py`](../../scripts/lib/operator_transparency_log.py)
  records Ed25519-signed hash-chained operator actions;
  [`scripts/lib/cloud_hyok.py`](../../scripts/lib/cloud_hyok.py) and
  [`scripts/lib/cloud_confidential_vm.py`](../../scripts/lib/cloud_confidential_vm.py)
  implement HYOK customer-held KMS envelope encryption and AMD SEV-SNP
  ECDSA-P384 attestation gates;
  [`scripts/lib/org_move.py`](../../scripts/lib/org_move.py) and
  [`scripts/lib/dr_second_site.py`](../../scripts/lib/dr_second_site.py)
  provide round-trip hosted-to-self-hosted organization moves and isolated
  quarterly second-site DR drills;
  [`scripts/import-vmware.py`](../../scripts/import-vmware.py) plans Linux and
  Windows vSphere/OVF exits onto KubeVirt;
  [`scripts/lib/gpu_scheduler.py`](../../scripts/lib/gpu_scheduler.py),
  [`scripts/lib/ai_training_queue.py`](../../scripts/lib/ai_training_queue.py)
  ([ADR 0052](../adr/0052-gpu-batch-queueing-kueue-vs-slurm.md)),
  [`scripts/lib/ai_workspaces.py`](../../scripts/lib/ai_workspaces.py), and
  [`scripts/lib/rag_acl_index.py`](../../scripts/lib/rag_acl_index.py) deliver
  shared/sleeping GPU inference showback, preemptible Kueue fine-tuning,
  hardened JupyterHub workspaces, and source-ACL RAG indexing;
  [`scripts/lib/edge_airgap_bundle.py`](../../scripts/lib/edge_airgap_bundle.py),
  [`scripts/lib/edge_sites.py`](../../scripts/lib/edge_sites.py),
  [`scripts/lib/app_marketplace.py`](../../scripts/lib/app_marketplace.py),
  [`scripts/lib/partner_branding.py`](../../scripts/lib/partner_branding.py),
  [`scripts/lib/cloud_arch.py`](../../scripts/lib/cloud_arch.py),
  [`scripts/lib/cloud_regions.py`](../../scripts/lib/cloud_regions.py),
  [`scripts/lib/app_auth_claim.py`](../../scripts/lib/app_auth_claim.py),
  [`scripts/lib/shared_volumes.py`](../../scripts/lib/shared_volumes.py),
  [`scripts/lib/image_rebase.py`](../../scripts/lib/image_rebase.py), and
  [`scripts/lib/price_promise_stress.py`](../../scripts/lib/price_promise_stress.py)
  complete air-gapped lifecycles, outbound edge sites, signed project
  marketplace packages, EN/FR/DE white-label MSP branding, `arm64`/`x86_64`
  placement, EU residency locks, sign-in claims, RWX volumes, OCI base rebasing,
  and +50% hardware-shock margin stress testing.
- **Operations, console, VPN, and EU regulatory tooling:**
  - `scripts/render-cloud-console.py` (`./install.sh --cloud-console`) generates
    a zero-CDN, CSP-strict static Web Console served live at `/console/` by
    `scripts/cloud-api.py` (`--console-dir`) and `scripts/swirl-dev.py`.
  - `scripts/upgrade-platform.py` (`./install.sh --upgrade`) enforces strict
    `N-1 -> N` version steps, fail-closed preflight gates, and rollback plans.
  - `scripts/ops-mcp.py` exposes group-gated, user-audited read-only triage
    tools (`prom_query`, `kibana_log_search`, `argocd_app_status`,
    `gitlab_issues`, `alert_runbook_lookup`, `odoo_leads`) over JSON-RPC 2.0
    stdio.
  - `scripts/lib/cloud_vpn.py` compiles per-project WireGuard site-to-site VPN
    gateways with Vault-backed `ExternalSecret` keys, CIDR overlap guards, and
    atomic key-rotation plans.
  - `scripts/verify-cozystack-parity.py` cross-verifies all 19 rendered
    Cozystack/Kubernetes resource kinds (including Qdrant v1.21 and FerretDB
    1.24.2 over CloudNativePG), 19 priced size categories, 42 platform catalog
    modules (including opt-in `qdrant.enabled`, `ferretdb.enabled`, and
    `runnerBroker.enabled`), add-on contracts, ADRs 0043–0048, and security
    invariants.
  - `scripts/lib/dsr_orchestrator.py` (GDPR Art. 15–17),
    `scripts/lib/cra_reporting.py` and `scripts/lib/cra_conformity.py` (EU CRA
    Art. 14 & Annex V DoC), `scripts/lib/data_act_exit.py` (EU Data Act
    Art. 25–30), `scripts/lib/security_awareness.py` (NIS2 Art. 21(2)(g)),
    `scripts/lib/support_sla.py` (`config/support-plans.yaml`),
    `scripts/pilot-report.py` (`./install.sh --pilot-report`),
    `scripts/lib/auditor_room.py` (zero-CDN read-only ISO 27001/NIS2/DORA
    Auditor Room & governance registers), and
    `scripts/lib/install_telemetry.py` (`./install.sh --telemetry show|on|off|rotate`,
    opt-in off-by-default zero-PII install counts, refused in strict/airgap
    sovereignty modes).
- **Compute, storage, networking, and enterprise lifecycle extensions:**
  - `scripts/lib/cloud_console_session.py` + `cloud_control_plane.rebuild_vm`
    add verified VM rebuild-from-image and single-use SHA-256 serial/VNC browser
    console sessions (`swirl-cli.py vm rebuild|console`).
  - `scripts/lib/cloud_capacity_orders.py` plans EU dedicated-server capacity
    orders under monthly hardware ceilings with dual approval and empty-host
    return guards.
  - `scripts/lib/cloud_buckets.py`, `scripts/lib/cloud_firewall.py`,
    `scripts/lib/tenant_observability.py`, `scripts/lib/gateway_api_compiler.py`,
    and `scripts/render-cloud-reference.py` (`./install.sh --cloud-reference`)
    cover project-isolated S3 policies/lifecycle/SigV4 presigned URLs, stateful
    security groups, cross-tenant-safe `PrometheusRule`/`AlertmanagerConfig`,
    Gateway API (`HTTPRoute`/`TCPRoute`/`UDPRoute` + `public`/`staff-only`/`private`
    exposure), and generated OpenAPI/size/runtime help-center pages.
  - `scripts/lib/office_hours.py`, `scripts/lib/jml_lifecycle.py`,
    `scripts/lib/ssh_ca_broker.py`, `scripts/lib/ransomware_backup_policy.py`,
    and `scripts/lib/cloud_dev_workspace.py` implement office-hours non-prod
    scale-to-zero, Joiner/Mover/Leaver automation, <=8h OpenSSH CA certificates,
    WORM Object-Lock backup verification, and PSS-restricted `code-server` dev
    workspaces.
- **Developer self-service & delivery primitives:**
  - `scripts/lib/app_deployment_order.py` (`data` -> `jobs` -> `backends` ->
    `frontends` DAG & Argo CD sync waves), `scripts/lib/app_jobs_compiler.py`
    (PSS-restricted `CronJob` + `PreSync`/`PostSync`/`PostDelete` lifecycle hooks),
    `scripts/lib/app_edge_rules.py` (declarative Traefik IP allowlist, rate-limit,
    CORS, preview staff-gate, and gRPC middlewares),
    `scripts/lib/deployment_webhooks.py` (HMAC-SHA256 webhooks & Grafana
    annotations), `scripts/lib/env_clone.py` (expiring clones with mandatory
    GDPR SQL anonymization for `prod` sources), `scripts/lib/team_config_store.py`
    (hierarchical settings with write-only secret masking),
    `scripts/lib/app_exec_broker.py` (`logs`/`shell`/`port-forward` with `prod`
    JIT grants), and `scripts/lib/custom_environments.py` (kind-driven custom
    deployment topologies).
- **Sovereign AI governance, customer-controlled support, licensing & full exit:**
  - `scripts/lib/ai_gateway_policy.py` pins `confidential`/`restricted` data
    strictly to in-cluster local models, enforces per-project EUR budgets with
    zero prompt-content logging, attaches EU AI Act Art. 50 headers, and gates
    Annex III high-risk uses on named human oversight.
  - `scripts/lib/support_access_broker.py` enforces customer-admin approval and
    <=8h auto-expiry for vendor support (never granting Vault/HYOK recovery keys)
    and plans full vendor-to-self-operated handovers.
  - `scripts/lib/offline_licence.py` verifies Ed25519 offline licences with zero
    phone-home while guaranteeing expiry never stops running workloads.
  - `scripts/lib/full_export_manifest.py` builds and offline-verifies 11-domain
    sovereign export manifests with mandatory customer-key-encrypted Vault KV.
  - `scripts/lib/cloud_validation.py` centralizes DNS-slug, CIDR, UTC ISO-8601,
    and anti-SSRF HTTPS URL validation across the cloud compiler and webhook
    modules.

## Enterprise Web Console & Live SRE Diagnostics Hub

`scripts/render-cloud-console.py` + `scripts/lib/console/{console.css,console.js}`
deliver a zero-CDN, CSP-strict (`default-src 'self'`, zero `innerHTML`) browser
console served live at `/console/` by `scripts/cloud-api.py` (with LZMA-packed
`cloud-api.py.xz` and `console.js.xz` artifacts synced via
`scripts/sync-cloud-control-plane-bundle.py --apply --restart` across two
ConfigMaps, `cloud-control-plane-bundle` and `cloud-control-plane-docs`, keeping
ample headroom below Kubernetes' `750 KiB` ConfigMap ceiling):

- **1,056 OpenAPI 3.1 endpoints & 6 live backends:** integrates directly with
  in-cluster Kubernetes (`live_k8s_ops.py`), Prometheus & Alertmanager,
  HashiCorp Vault (`live_vault_ops.py`, write-only on `secret/data/apps/*`,
  zero plaintext reads), Keycloak Admin API (`live_keycloak_ops.py`), and
  GitLab (`live_gitlab_ops.py`) with bounded response reads, clean socket
  cleanup on `HTTPError`, and a default per-actor rate limit of
  `2000 rpm` (`cloudControlPlane.rateLimit` in `k8s/values.yaml`).
- **Live-apply & export hardening:** console-applied CronJobs enforce Pod
  Security Standards `restricted` (`hostUsers: false`, `runAsNonRoot: true`,
  `runAsUser != 0`, `allowPrivilegeEscalation: false`, no `hostPath` volumes,
  only `NET_BIND_SERVICE` capability); live `log-drain` applies scan both
  structured `endpoint_url` fields and embedded YAML URLs for SSRF; all Console
  table exports and FOCUS billing CSV exports neutralize spreadsheet formula
  prefixes; and evidence/export/kubeconfig writers enforce `O_NOFOLLOW` symlink
  guards and mode `0600`.
- **11-tab Live Cluster Ops & self-service mutations:** live pod logs (3s
  auto-tail), safe Pod Describe/Events, zero-secret Deployment env-key parity
  diff, RFC 6455 audited WebSocket container `exec` (requiring dual-person JIT
  grants for `prod` and hard-refusing `infra`), Deployment rollout restart and
  non-prod sleep/wake, Argo CD sync & 1-click rollback, Longhorn backup
  history & sandboxed PostgreSQL/MongoDB restore verification jobs, Vault
  write-only secret editor, Keycloak IAM & JML leaver offboarding, live
  Prometheus FinOps metering & SHA-256 sealed monthly invoicing, and live
  HMAC-SHA256 webhook dispatch with persistent exponential-backoff retries.
- **Enterprise Rate Card (FinOps › Rate Card & Pricing):** owners and
  administrators override the published size prices of `config/cloud-sizes.yaml`,
  the display currency (ISO 4217 code, labels only, no conversion) and the
  live metering and AI token unit rates (vCPU, RAM GiB, volume GiB, off-site
  backup GiB, GPU card, and local AI gateway prompt/completion per 1M tokens)
  without editing the repository. Overrides are stored in the control-plane
  database (`rate_card_prices`, `rate_card_settings`), served by
  `GET/PUT/DELETE /v1/pricing/rate-card`, applied to `/v1/sizes`, new orders,
  approvals, resizes, namespace metering, sealed metered invoices, FinOps
  chargeback/savings currency labels, and `/v1/ai/gateway/simulate`, and every
  change or reset writes a `pricing.rate_card.*` audit event with before/after
  values. A price may not break the catalogue's family order (a larger size
  never costs less), and existing resources keep the price locked at order
  time (price promise). JSON export/import (import replaces every override)
  carries the card between installations.
- **Interactive SRE Diagnostics Hub (`Shift+D`):** 682 live read-only audits
  organized across 9 unified domains (`Executive`, `Compute`, `Storage`,
  `Network`, `Security`, `Observability`, `GitOps`, `Host`, `Governance`) with
  1-click `All-7`, `6-Pillar`, and per-domain parallel sweeps, `★ Pinned`
  favorites, `⏱ Recent` history, `1`–`9` category quick-jump, `/` search focus,
  `ArrowDown` card navigation, and Catalog CSV export.
- **10-key hands-free Audit Modal Cockpit:** every live audit modal exposes
  live RTT latency, refresh-delta badges, inline table search filtering,
  click-to-sort columns, filtered `CSV Visible` export, and keyboard shortcuts
  for every footer action (`H` Hub, `R` Refresh, `A` Auto 15s, `J` Raw JSON,
  `U` Copy cURL, `C` Copy MD, `O` Copy JSON, `E` Export JSON, `V` Export CSV,
  `/` Filter, `Esc` Close).
- **30-page built-in Offline Help Center (`/console/docs/`):** compiled
  directly from `docs/help/` into `ConfigMap/cloud-control-plane-docs` with instant
  client-side full-text search and contextual `?` Help Drawer links.
- **Scheduled drift sweep, Prometheus alerts & live tenant reconciliation:**
  a background drift-sweep daemon (`--drift-sweep-interval-seconds`, default
  `300`) publishes `/v1/drift/status`, `swirl_cloud_cp_drift_*` gauges,
  `CloudControlPlaneDriftDetected` / `CloudControlPlaneStuckJobs` Prometheus
  alerts (`docs/guides/alert-runbooks.md`), `swirl-cli.py drift|reconcile`, and
  the read-only `swirl_drift_status` MCP tool. Under `--driver kubectl`,
  `KubectlCozystackDriver.apply_tenant_manifests()` reconciles tenant-scoped
  WireGuard VPN (`external-secrets.io/v1`), `code-server` dev workspaces,
  air-gapped vLLM serving, Kueue GPU fair-share training (`LocalQueue` +
  PSS-restricted `Job`), and VMware VDDK CDI/KubeVirt migrations (gating missing
  CRDs with HTTP `503` and unresolved RDM blockers with HTTP `409`), strictly
  confined by `ClusterRole/cloud-control-plane-tenant-provisioner` and
  `ValidatingAdmissionPolicy/swirl-cloud-tenant-provisioner-scope`.
- **Live RFC 6455 VM serial/VNC WebSocket proxy:** `GET /v1/vms/{id}/console/{protocol}`
  bridges browser/CLI WebSockets to `subresources.kubevirt.io/v1` tenant VMI
  console subresources with same-origin `Origin` checks and single-use SHA-256
  tickets via header or `Sec-WebSocket-Protocol` (refusing cross-origin browser
  upgrades with HTTP `403`, query-string secrets, cross-VM reuse, and
  non-tenant path traversal) and logs `vm.console.open|connect|close` audit
  events.
- **Nightly atomic SQLite backup & PostgreSQL 16+ HA readiness:** in SQLite
  mode (`replicas: 1`), `Deployment/cloud-control-plane` carries
  `swirl-cloud.io/backup-sqlite: "/var/lib/swirl-cloud-cp/cloud.db"` so
  `scripts/backup-k3s.sh` captures a consistent `VACUUM INTO` snapshot nightly
  (verifiable in-cluster via `python3 -m cloud_pg_schema verify --db /var/lib/swirl-cloud-cp/cloud.db`).
  Setting `cloudControlPlane.databaseUrlSecret` enables PostgreSQL 16+ HA
  (`replicas >= 2`, `RollingUpdate`, PDB, `FOR UPDATE SKIP LOCKED`, 43-table
  schema validated by `scripts/lib/cloud_pg_schema.py export --snapshot`).
- **End-to-end live verification:** `python3 scripts/verify-live-console.py --json`
  probes health, OpenAPI spec counts, CSP and API `nosniff`/`no-store` headers,
  cross-origin WebSocket `403` refusal, zero-`innerHTML` invariant,
  and live cluster endpoints against the running pod.

## Enabling in-cluster and on Homepage

To expose the **Cloud Console** tile on Homepage (`https://cloud.<domain>/console/`)
and the `/v1` API behind Keycloak SSO (`access-cloud-console` / `platform-admins`,
zero extra DNS records or Cloudflare Access entries required):

```bash
# 1. Publish the stdlib-only runtime ConfigMap into infra
./install.sh --sync-cloud-bundle --apply

# 2. Enable cloudControlPlane in the installation Helm values (memory driver for
#    dry-run/sandbox, or driver: kubectl once KubeVirt/Kube-OVN/Kamaji are installed)
#    cloudControlPlane:
#      enabled: true
#      driver: memory   # switch to "kubectl" on KVM/Cozystack clusters
#      replicas: 1      # set >= 2 with databaseUrlSecret (PostgreSQL 16+ HA)
#      # databaseUrlSecret: cloud-control-plane-pg-dsn  # Secret key 'url' (enables RollingUpdate, PDB, FOR UPDATE SKIP LOCKED)
```

Once reconciled by Argo CD, the **Cloud Console** tile under **Cluster
Management** on Homepage (`k8s/platform/homepage.yaml`, localized in English or
French via `k8s/files/homepage-fr.yaml`) routes directly to the live console,
`portal-gate.mjs` enforces `access-cloud-console` / `platform-admins` visibility
via `k8s/files/portal-access.json`, and signed-in users can spawn VMs, private
VPCs, volumes, Managed PostgreSQL, Kamaji Kubernetes clusters, S3 buckets, and
CI runners directly from the browser with pre-order fixed EUR/month pricing.

## Quick start (5-minute local sandbox)

```bash
python3 scripts/swirl-dev.py --state-dir /tmp/swirl-dev-sandbox --serve --port 8090
```

`scripts/swirl-dev.py` enrolls two simulated EU hypervisor hosts, seeds a full
demo project (VPC, volume, KubeVirt VM, firewall, HA PostgreSQL with PITR,
Kamaji Kubernetes, S3 bucket, CI runner), writes mode `0600` developer and
read-only MCP keys, exports ready-to-apply Cozystack YAML and OpenTofu HCL
(`exports/main.tf`), and optionally serves `/v1/openapi.json` and `/v1/metrics`
on `127.0.0.1`.

Drive the running API remotely with `scripts/swirl-cli.py` (or `./install.sh --cloud`):

```bash
export SWIRL_CLOUD_API_KEY="$(cat /tmp/swirl-dev-sandbox/keys/developer.key)"
./install.sh --cloud --api-url http://127.0.0.1:8090 --org demo --project sandbox vm list
./install.sh --cloud --api-url http://127.0.0.1:8090 --org demo --project sandbox meter
./install.sh --cloud --api-url http://127.0.0.1:8090 --org demo --project sandbox export-tofu > /tmp/main.tf
python3 scripts/swirl-tofu-bridge.py plan /tmp/main.tf --endpoint http://127.0.0.1:8090/v1
```

## Verification

```bash
python3 tests/test-cloud-sizes.py
python3 tests/test-cloud-control-plane.py
python3 tests/test-cloud-api-full.py
python3 tests/test-cloud-oidc.py
python3 tests/test-cloud-pg-schema.py
python3 tests/test-tofu-bridge.py
python3 tests/test-cloud-isolation.py
python3 tests/test-cloud-policy-matrix.py
python3 tests/test-install-governance-flags.py
python3 scripts/verify-cozystack-parity.py --json
bash scripts/test-tofu-acceptance.sh
```
