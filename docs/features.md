# Features

Capabilities implemented in the source today. Planned work is in
[TODO.md](../TODO.md); the [architecture overview](architecture.md) shows how the
pieces fit together.

## Installation And Reconciliation

- `./install.sh` setup hub (terminal UI) in English, French or German (`--lang en|fr|de`), with a recommended component bundle and automatic dependency closure
- unattended runs from a saved input file (`./install.sh --env-file FILE`) or `install-control-plane.sh --yes`, with every input problem reported before any change
- Ansible: `install.yml` runs the shell installer on the same inputs; `deploy.yml` reconciles the full control-plane pipeline in parity with `install-control-plane.sh` (including `TLS_SOURCE=acme`, GitLab source, K3s audit/OIDC, platform mail, environments, outage watch, first-steps refresh, and final verification, guarded by `tests/test-ansible-deploy-parity.py`)
- scopes: `infra` (shared platform) or `apps` (adds Odoo in `corp`)
- local administrator password alignment across infrastructure services
- rerunnable steps that keep installed identity, exposure, topology and HA state
- operator commands on `./install.sh`: `--status`, `--plan`, `--support-bundle`, `--access-review`, `--credential-age`, `--vulnerability-report`, `--policy-report`, `--processing-records`, `--asset-inventory`, `--questionnaire`, `--contract-annex`, `--isms-kit`, `--admin-access`, `--admin-mfa`, `--game-day`, `--duty`, `--change-log`, `--checkpoint`, `--keycloak-keys`, `--notice`, `--data-subject`, `--acceptance`, `--service-report`, `--verify-profile`, `--wipe`, `--dora-register`, `--verify-isolation`, `--sovereignty-report`, `--proof-on-demand`, `--tenant`, `--trust-page`, `--continuity-pack`, `--fill-questionnaire`, `--cloud`, `--import-app`, `--import-vmware`, `--compile-app`, `--detect-app`, `--bill-quote`, `--tofu`, `--pg-schema`, `--sector-profile`, `--upgrade`, `--pilot-report`, `--cloud-console`, `--cozystack-parity`, `--cloud-reference`, `--telemetry`
- tooling for semantic [releases](guides/releases.md): a changelog, a CycloneDX SBOM, OpenVEX statements, third-party notices and SSH-signed bundles; a bundle refuses a component past its end of life. No release has been cut yet
- a record of every installer and Ansible run shown by `--status`, and the installation report emailed when platform mail is configured
- `./install.sh --wipe` erases the installation (platform data and K3s on every node, the host baseline kept) after the public domain is typed, and writes an [erasure record](operations.md#erasing-an-installation)
- a planned release channel, `stable`, each release supported until three months after the next ([support periods](guides/releases.md#support-periods)), and a [security policy](../SECURITY.md) with its contact and disclosure timeline

## Cluster Topology

- pinned K3s with secrets encryption and the bundled ingress disabled
- odd control-plane quorum planning; SQLite-to-embedded-etcd conversion with backup
- floating private API endpoint (keepalived VIP or Tailscale Service) that follows ready control planes
- remote or local enrollment of control planes and workers (`add-node.sh`)
- private transport over OVHcloud vRack, Tailscale or an existing LAN, with API-driven vRack attachment and tagged Tailscale keys
- schedulable or controller-only control planes; Longhorn replicas follow topology
- private SSH allowlists from registered control planes
- CoreDNS private service zone; containerd pulls from the platform Registry (`registry.<domain>`) inside the cluster, and other images from their public registries (nothing is cached)
- workload priorities: under memory pressure data stores and sign-in outlive delivery and monitoring, which outlive analysis tools and CI jobs

## Storage And Recovery

- Longhorn default StorageClass, daily trim and optional encrypted volume backups
- opt-in encrypted volumes (`longhorn-encrypted`): one key for the cluster, held in Vault and synced into a Kubernetes Secret for Longhorn, not yet rotated
- daily root-only recovery archive: datastore snapshot, K3s credentials, Vault Raft snapshot, PostgreSQL and MongoDB dumps, GitLab configuration and secrets, restore instructions
- optional restic encryption and upload with daily/weekly/monthly retention
- the backup stops before writing when it would leave less than 15 % of the disk free
- monthly compliance evidence packs signed with a key held in Vault and never written to disk, once `scripts/configure-evidence-schedule.sh` has set up the schedule (neither the installer nor Ansible does); the schedule reads the key with the Vault bootstrap token kept on the host ([monthly signed packs](guides/compliance-evidence.md#monthly-signed-packs))
- production-like test data: `uat` or `int` refreshed from `prod` in one transaction that runs the application's masking and refuses to commit real e-mail addresses or phone numbers ([guide](guides/application-onboarding.md#production-like-test-data))

## Edge, Ingress And DNS

- Cloudflare DNS, Origin CA TLS, DNSSEC, a custom WAF rule against common probe paths and methods (no managed rule set), a rate limit on the Odoo and GitLab sign-in and Live Chat session paths (not Keycloak's), cache rules, Smart Tiered Cache and Access
- origin firewall that accepts web traffic only from Cloudflare
- hybrid post-quantum key exchange (ML-KEM) only, from Cloudflare to the origin and for SSH ([ADR 0038](adr/0038-post-quantum-transport.md))
- platform-owned Traefik: native Ingress, ForwardAuth SSO, body limits, forwarded-header normalization, and the edge's HSTS and `nosniff` headers
- application DNS through onboarding, as A records or Tunnel CNAMEs
- opt-in HA ingress: a Traefik and `cloudflared` pair on every control plane

## Secrets

- Vault with Raft storage, two audit devices, Kubernetes and OIDC auth
- External Secrets into platform, corporate and environment namespaces
- automatic host unsealing; verified distribution of recovery material to control planes
- dark-themed Vault UI served by an isolated helper
- field encryption for applications through Vault's transit engine: a key per application and environment that never leaves Vault ([guide](guides/application-onboarding.md#field-encryption))
- the age of every Vault secret on the Compliance Evidence dashboard, read with a metadata-only policy ([credential age](security.md#credential-age))
- workloads restarted when a Secret they use changes, opt-in per namespace and workload ([Reloader](operations.md#restart-on-secret-change))

## Identity

- declarative Keycloak realm with password and brute-force policy
- 36 000 predictable passwords that pass the policy ("Password2026!") refused in both realms, from a generated list ([password policy](security.md#password-policy))
- sign-in and account pages in English, French and German, following the browser
- Swirl-branded sign-in pages in both realms: Keycloak's own theme in swirlit.dev's plum colours, light or dark following the system, headed by the Swirl mark and name, which is also the tab icon ([`k8s/files/keycloak-theme`](../k8s/files/keycloak-theme/))
- just-in-time administration: approved, recorded grants of 1-24 hours that end automatically
- login and admin events kept 90 days in Keycloak and a year in `identity-audit-*` indices
- PostgreSQL sign-ins and schema and role changes kept a year in `database-audit-*` indices ([database audit trail](security.md#database-audit-trail))
- native OIDC for GitLab, Grafana, Argo CD, Vault, Kafka UI, Portainer and Odoo
- OAuth2 Proxy for DBGate, Kibana, Longhorn, SonarQube and the portal
- Cloudflare Access backed by Keycloak
- `platform-admins` mapped to administrator roles in Argo CD, Grafana, Vault, Kafka UI and DBGate, and admitted to the tools behind OAuth2 Proxy; GitLab, Portainer and Odoo administrators are made in the tool (GitLab holds each new SSO account for an administrator's approval)
- an [access group](security.md#access-groups) per opened service (Grafana, Argo CD, the mail catcher): a person who is not an administrator opens a service only as a member of its group, and a new account opens nothing

## Data Services

- PostgreSQL 18, MongoDB 9, Redis 8 and Kafka KRaft in `infra`
- per-environment access, off by default (`applicationData.enabled`) and set up per environment with `scripts/configure-application-data.py`: PostgreSQL logins, Redis ACL prefixes, Kafka SCRAM users; nothing yet for MongoDB
- PostgreSQL guard rails: 30 connections per environment role, optional statement and lock timeouts, capped platform pools, slow statements logged without their values, and an alert before the server runs out
- opt-in PostgreSQL HA (CloudNativePG), Kafka HA (three controllers and brokers) and Redis Sentinel HA, with journaled migrations
- malware scanning for applications: ClamAV 1.5 (`clamd` on `clamav.<internal zone>:3310`, [guide](guides/application-onboarding.md#malware-scanning)), two replicas that take files only with a complete signature set, checked every hour and loaded without pausing scans; files up to 50 MB; macros, password-protected files and files past the scan limits refused too; every result in Grafana's ClamAV Malware Scanning dashboard, `MalwareDetected` naming the sending pod, and alerts on its availability, test scan and signature age; reachable from the application namespaces only

## Delivery

- GitLab CE with Container Registry, Package Registry and Dependency Proxy
- Kubernetes-executor runners, including project-scoped integration and release runners
- daily registry and package retention job
- central Argo CD with Keycloak login and a self-healing root Application
- platform CI that validates, then checks the exact reconciled revision and Registry push/read
- two-way GitHub/GitLab sync with token rotation
- declarative application onboarding with a verified first deployment
- `int`, `uat` and `prod` targets on the platform cluster or separate clusters
- a [mail catcher](guides/platform-mail.md#non-production-mail) for `int` and `uat`: test email is read on the portal and never reaches a real person
- an [application mail relay](guides/platform-mail.md#application-mail) for `prod`: one login per application that may send only as its own address
- [application-owned alerts](guides/application-onboarding.md#application-alerts): rules from the application's repository, checked to read only its own namespaces
- [traces and errors](guides/application-observability.md): applications send OpenTelemetry to one gateway, shown in Kibana's APM views and kept 7 days

## Observability And Quality

- Prometheus, Alertmanager to GitLab alerts (notifications paused since 2026-10-11), and Grafana dashboards for Kubernetes, delivery and security
- [platform mail](guides/platform-mail.md) through one SMTP relay: critical and warning alerts, Keycloak password resets, GitLab notifications and Odoo mail
- every alert has an owner and a runbook section
- alerts on node clock drift, inode exhaustion, cluster DNS errors and Kubernetes API server errors
- availability probes for every Ingress host, a 99.5 % objective, multi-window burn-rate alerts and a Service Levels dashboard
- an [outage watch](guides/service-levels.md#outage-watch) on Cloudflare that checks public endpoints from outside the cluster and emails on down and recovery (removed from the live installation on 2026-10-26)
- Registry API probes on the public and internal endpoints
- bare-metal hardware health: disk SMART, NVMe wear, software RAID, memory ECC, temperatures and BMC sensors over IPMI
- hourly availability, cost and compliance snapshots kept 13 months for the monthly Platform Report
- capacity planning: requests and usage, headroom after losing the largest server, capacity to add and days until storage fills
- Elasticsearch, Kibana, Logstash, Fluent Bit and Filebeat with retention policies
- Kubernetes events kept 30 days, in Kibana and on the incident report's timeline (the API server drops them after an hour)
- per-application Grafana and Kibana dashboards generated from namespace labels
- Trivy Operator vulnerability, configuration, RBAC, secret and compliance reports
- SonarQube with automatic project provisioning and freshness-driven analysis

## Security Detection

- GitLab incident template and `./install.sh --incident-report`: evidence timeline, NIS2/GDPR due times and report drafts
- alerts every five minutes for a login after repeated failures, RBAC changes outside GitOps, Secret reads by new identities, new platform administrators, an SSH login after repeated failures and sudo by a new user
- optional [SOC forwarding](guides/soc-forwarding.md) of identity, API and Vault audit events and detection findings as syslog over TLS

## Host Security

- UFW default deny on every node, IPv4/IPv6 forwarding guards
- Fail2ban and CrowdSec on internet-facing control planes
- SSH hardening: no root login, three attempts, hybrid post-quantum key exchange; internet-facing control planes reachable from the internet behind Fail2ban and CrowdSec; private-only SSH on internal nodes
- Lynis audits shipped to Kibana: scheduled on control planes, on demand on workers
- AppArmor profile for containerd

## Kubernetes Security

- application policy pack (pinned digests, platform Registry, resources, app and ownership labels) in warn and audit mode, with a report for existing workloads
- Pod Security Admission levels per namespace
- admission policies denying gitRepo volumes everywhere and hostPath volumes in the application, corporate and CI namespaces (`apps` and each application environment, `corp`, `gitlab-runners` and each project's runner namespace); platform namespaces such as `infra` are not covered
- mutating admission hardening for K3s and Longhorn system controllers
- default-deny ingress for application and corporate namespaces, and for `infra`, where other namespaces reach only the services and ports listed for them
- every platform image pinned by digest; every workload declares token mounting and resource budgets

## Compliance Evidence

- inventory of every external service contacted and the data it receives; vendor telemetry and update checks off in GitLab, Grafana, Kibana, SonarQube, Portainer, Longhorn, Traefik and Odoo
- control catalog mapped to NIS2, ISO/IEC 27001:2022 Annex A, DORA, GDPR, CIS, SOC 2 Trust Services Criteria, HDS, and BSI C5:2020, evaluated continuously in Prometheus
- Compliance Evidence dashboard and a drift alert when a control fails or loses its evidence
- `./install.sh --compliance` report and a hashed, optionally SSH-signed evidence pack that auditors verify offline
- [control calendar](guides/compliance-evidence.md#control-calendar): periodic duties (access reviews, drills, reviews) with their period and evidence, recorded by the commands that perform them or `./install.sh --duty done`, and overdue ones in `--status`
- licence register with each component's maintainer, jurisdiction and end of life; security questionnaire, contract annex, ISMS document kit and [exit plan](guides/exit-plan.md)

## Cost Showback

- each server's monthly cost split across environments, namespaces and workloads by the larger of requests and usage
- idle capacity, shared costs and a rightsizing view in Grafana
- the same capacity priced at AWS Paris on-demand list prices, for comparison

## Administration And Corporate Tools

- a portal for each person: administrators get the full dashboard; everyone else sees only the services their [access groups](security.md#access-groups) open, and the ones they can ask for, greyed
- Homepage portal titled `<company name> Cloud` with live Kubernetes status and app discovery, in the same plum colours as the sign-in pages (dark), with the Swirl mark as logo and favicon, a header search over the portal's apps and services (click, `/` or Ctrl+K), not the web, and a header **Docs** link to the public help center (`https://swirlit.dev/en/swirl-cloud/docs/`, also on the staff portal page) ([`k8s/files/homepage-custom.css`](../k8s/files/homepage-custom.css), [`homepage-custom.js`](../k8s/files/homepage-custom.js)), plus a **Cloud IaaS & Sovereign AI** tile section with live Kubernetes pod health and deep links into the Cloud Console
- Portainer, DBGate and Kafbat UI behind SSO; DBGate also signs in with Keycloak (`platform-admins`)

## Cloud IaaS, Managed DBaaS, Kubernetes And Sovereign AI

- **Cloud Control Plane & Web Console** (`cloudControlPlane.enabled`, `https://cloud.<domain>/console/` and `/v1` OpenAPI 3.1 API with 1,056 paths): self-service provisioning across **19 resource kinds** (`vm`, `volume`, `postgres`, `valkey`, `mariadb`, `clickhouse`, `kafka`, `rabbitmq`, `nats`, `opensearch`, `qdrant`, `ferretdb`, `bucket`, `kubernetes`, `loadbalancer`, `firewall`, `runner`, `network`, `public_ip`) with fixed EUR rate-card pricing, quotas, RBAC, drift detection, live status sync, `swirl` CLI, and a compiled Go OpenTofu/Terraform provider (`swirl-cloud/swirlcloud`, verified end-to-end by `scripts/test-tofu-acceptance.sh`)
- **Virtualization (KubeVirt & CDI):** hardware-virtualized `/dev/kvm` VMs from burstable `vm-micro-1` to dedicated and GPU shapes, 8 SHA-256 verified 2026 golden OS images (`ubuntu-26.04-lts`, `ubuntu-24.04-lts`, `debian-13`, `almalinux-10`, `almalinux-9`, `rocky-10`, `talos-1.15-immutable`, `talos-1.9-immutable`), Longhorn CoW snapshot cloning, hot-attach/detach block volumes, IMDS metadata, and an audited RFC 6455 WebSocket serial/VNC browser console
- **Managed Kubernetes-as-a-Service (Kamaji & Cluster API):** project-scoped tenant Kubernetes control planes, declarative worker & GPU node pools, zero-secret Keycloak OIDC kubeconfigs, and a tenant bootstrap add-ons bundle (KubeVirt CSI `swirl-block` default StorageClass, CCM config, Keycloak OIDC RBAC, default-deny NetworkPolicy)
- **Networking & Batch Queueing:** bare-metal L2/BGP load balancing (MetalLB), L7 HTTPS Traefik/Gateway API load balancers, stateful tenant firewalls, WireGuard VPN gateways, Kueue fair-share batch/GPU queueing, and multi-node Kube-OVN dual-stack VPC cutover tooling (`scripts/configure-multi-node-sdn.sh`)
- **Object Storage & 42-Module Platform Catalog:** sovereign Garage S3 (`objectStorage.garage.enabled`) with Kubernetes COSI `BucketClaim` provisioner, opt-in Apache-2.0 SeaweedFS (`objectStorage.seaweedfs.enabled`), opt-in Qdrant vector DB (`qdrant.enabled`), opt-in Apache-2.0 FerretDB MongoDB-compatible proxy over PostgreSQL (`ferretdb.enabled`), opt-in GitHub Actions ephemeral KubeVirt VM runner broker & `actions/cache` v2 (`runnerBroker.enabled`), and 37 additional declarative modules cataloged in `scripts/lib/module_catalog.py`
- **Sovereign AI & RAG Workbench:** private in-cluster Ollama inference (`aiAssistant.ollama.enabled`, zero external egress), OpenAI-compatible `/v1/ai/openai/chat/completions` gateway with per-project EUR token metering and EU AI Act Art. 50 headers, and project-scoped source-ACL RAG indexing & querying ([guide](guides/cloud-control-plane.md))
- Descheduler for manual rebalancing
- Odoo ERP with SSO and a persistent dark mode
- IT help desk (Zammad) at `support.<domain>`, in `corp` with Odoo: staff open tickets for help and access after signing in through Keycloak; its data sits in the platform PostgreSQL, so the nightly archive holds it
- staff password manager (Vaultwarden) at `passwords.<domain>` for the Bitwarden browser, desktop and mobile apps, signed in through Keycloak only, data in the platform PostgreSQL and a Longhorn volume ([guide](guides/passwords.md))
- [Odoo CRM and Live Chat](guides/odoo-website.md) for the company website: idempotent lead intake with a scoped key, and an English/French chatbot that turns out-of-hours chats into leads, in the website's plum colours

## Cloud Control Plane, Cozystack Substrate & Sovereign Tooling (Source-Implemented)

The following capabilities are implemented and verified offline in the repository
([Cloud Control Plane guide](guides/cloud-control-plane.md),
[SecNumCloud on partner IaaS](guides/secnumcloud-partner-iaas.md),
[ADRs 0043–0053](architecture.md#accepted-adrs)); live cluster deployment and
hardware rehearsals remain tracked in [TODO.md](../TODO.md):

- **Hybrid control plane & Enterprise Web Console:** relational resource store (`SQLite` + generated `PostgreSQL 16+` HA DDL with `FOR UPDATE SKIP LOCKED`), durable lease-based job engine, `1,025`-path `/v1` OpenAPI 3.1 API with Keycloak ForwardAuth/JWKS OIDC + hashed API keys, `swirl` CLI, `835` strictly read-only live MCP tools (`scripts/cloud-mcp.py`), local 5-minute `swirl-dev.py` sandbox, zero-CDN CSP-strict `/console/` web UI (11-tab Live Cluster Ops, Keycloak IAM/JML, Vault write-only secrets, FinOps metering & SHA-256 invoicing, 30-page offline Help Center, and the 682-audit 9-domain Interactive SRE Diagnostics Hub with 10-key keyboard modal cockpit & parallel sweeps), OpenTofu HCL bridge, and declarative Cozystack manifest rendering across 12 resource kinds (`vm`, `volume`, `network`, `firewall`, `postgres`, `valkey`, `clickhouse`, `kubernetes`, `bucket`, `runner`, `loadbalancer`, `public_ip`) verified by `./install.sh --cozystack-parity`
- **Compute, storage, networking & AI/GPU:** VM lifecycle (create/start/stop/resize/rebuild/snapshots/serial+VNC console sessions), Kube-OVN VPC peering, stateful security groups, WireGuard site-to-site VPN + key rotation, multi-tenant S3 bucket policies/lifecycle/SigV4 presigned URLs, provider capacity auto-order planning, VMware vSphere/RVTools exit planner, shared/sleeping GPU scheduling, Kueue training queue, ACL-enforced pgvector RAG index, and Sovereign AI Gateway policy with EU AI Act Art. 50 & Annex III guards
- **Developer self-service & DX:** zero-Dockerfile 9-runtime detector + EOL enforcement (Paketo CNB + rootless Buildah, ADR 0053), OCI base-image rebase planner, multi-platform importers (Heroku/Scalingo, Clever Cloud, Render, Qovery, Railway, Compose, K8s/Helm), staged deployment DAGs, scheduled `CronJob` + Argo CD lifecycle hook jobs, declarative Traefik edge rules & Gateway API (`HTTPRoute`/`TCPRoute`/`UDPRoute` + `public`/`staff-only`/`private` exposure), HMAC-SHA256 deployment webhooks, expiring environment clones with mandatory `prod` anonymization, hierarchical team config with write-only secret masking, `prod` JIT exec broker, PSS-restricted `code-server` dev workspaces, and kind-driven custom environment topologies
- **EU compliance, partner & exit tooling:** DORA register, GDPR Art. 15–17 DSR orchestrator, EU CRA Art. 14 reporting & Annex V conformity pack, EU Data Act Art. 25–30 switching terms, NIS2 Art. 21(2)(g) awareness tracker, zero-CDN read-only Auditor Room, WORM Object-Lock backup verifier, <=8h OpenSSH CA broker, Joiner/Mover/Leaver lifecycle, customer-approved support access + vendor handover, Ed25519 offline non-disruptive licences, 11-domain sovereign full-export manifest verifier, HYOK customer KMS kill-switch, AMD SEV-SNP confidential VMs, operator transparency log, white-label EN/FR/DE MSP partner branding, edge/air-gap transfer bundles, and opt-in zero-PII install telemetry (`--telemetry`)

## High Availability Readiness

- durable availability mode and downgrade protection
- read-only HA readiness verifier
- optional Redfish node fencing for persistent singletons
- storage-detach safety policy for HA control planes

## Current Technical Boundaries

- The live platform is one host; HA profiles and fencing are not activated.
- Alert notifications are paused (2026-10-11). Once restored, alerts reach GitLab and, with platform mail configured, email. There is no chat or paging receiver and no public status page.
- Pods inside `infra` still reach each other freely; only connections from other namespaces are limited.
- Remote application clusters lack central telemetry.

See [TODO.md](../TODO.md) for the complete list.

## Related Guides

- [Architecture](architecture.md)
- [Deployment](deployment.md)
- [Operations](operations.md)
- [Security](security.md)
