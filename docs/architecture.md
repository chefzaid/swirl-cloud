# Architecture Overview And ADR Index

How the bare-metal platform fits together, plus the index of architecture
decision records (ADRs) in [`adr/`](adr/).

## System Architecture At A Glance

```mermaid
flowchart LR
    accTitle: Platform request, secret and data paths
    accDescr: Visitors reach Traefik through Cloudflare. Administrative hosts pass Cloudflare Access and Keycloak. Vault supplies secrets through External Secrets to platform, corporate and application namespaces, which use the shared data services.
    visitor[Browser or CLI] --> edge[Cloudflare DNS, WAF, Access]
    edge --> traefik[Traefik ingress]
    traefik --> sso[OAuth2 Proxy / native OIDC]
    sso --> keycloak[Keycloak]
    traefik --> infra[infra: platform services]
    traefik --> corp[corp: Odoo]
    traefik --> apps[apps / apps-env: applications]
    vault[Vault] --> eso[External Secrets]
    eso --> infra
    eso --> corp
    eso --> apps
    infra --> data[(PostgreSQL, Redis, Kafka, MongoDB)]
    corp --> data
    apps --> data
    infra --> longhorn[(Longhorn volumes)]
```

## Platform Components

| Layer | Components | Installed by |
| --- | --- | --- |
| Kubernetes | K3s `v1.36.6+k3s1` with secrets encryption, SQLite or embedded etcd, CoreDNS private zone, floating API endpoint (keepalived VIP or Tailscale Service) | Installer and [node enrollment](guides/node-enrollment.md) |
| Storage | Longhorn 1.13.0, daily trim, optional encrypted off-node backups, opt-in encrypted volumes | Shared Helm helper |
| Ingress and edge | Traefik 3.7 (direct LoadBalancer or HA DaemonSet with `cloudflared`), Cloudflare DNS/TLS/WAF/Access | [`configure-ingress.sh`](../scripts/configure-ingress.sh), [`configure-cloudflare.sh`](../scripts/configure-cloudflare.sh) |
| Secrets | Vault 2.1 (Raft), External Secrets 2.11 | Shared Helm helper and [`configure-vault.sh`](../scripts/configure-vault.sh) |
| Data | PostgreSQL 18 (optional CloudNativePG HA), Redis 8 (optional Sentinel HA), Kafka KRaft (optional three-node quorum), MongoDB 9 | Platform chart |
| Identity | Keycloak 26, OAuth2 Proxy, Cloudflare Access IdP | Platform chart |
| Delivery | GitLab CE 19 with Registry and Dependency Proxy, GitLab Runner, Argo CD 3.5 | Platform chart and shared Helm helper |
| Observability | Prometheus, Alertmanager, Grafana, kube-state-metrics, node-exporter, Elasticsearch, Logstash, Kibana, Fluent Bit, Filebeat, Trivy Operator, SonarQube | Platform chart |
| Administration | Homepage portal, Cloud Console & Control Plane (`/console/`, `/v1`), Portainer, DBGate, Kafbat UI, Descheduler | Platform chart |
| Cloud IaaS & Sovereign AI | KubeVirt KVM & CDI golden images, Kamaji & Cluster API, MetalLB, Kueue, cert-manager, Garage S3 + COSI (opt-in SeaweedFS), CloudNativePG, Altinity ClickHouse, opt-in Qdrant / FerretDB / GitHub Actions Runner Broker, Ollama Sovereign AI | [`reconcile-iaas-substrate.sh`](../scripts/reconcile-iaas-substrate.sh) and opt-in platform chart templates |
| Corporate | Odoo 19, Zammad, and opt-in Ollama Sovereign AI in `corp` | Platform chart when `appsEnabled` |

Exact versions and digests live in [`config/platform.env`](../config/platform.env),
the [`config/`](../config/) values files and the manifests under [`k8s/`](../k8s/).

## Node topology

```mermaid
flowchart TB
    accTitle: Default and HA ingress over the private node network
    accDescr: Default public traffic enters the first control plane. Opt-in HA uses outbound Cloudflare Tunnel connectors beside ingress on each control plane. Control planes and workers communicate privately through vRack, Tailscale or a trusted LAN.
    Edge["Cloudflare<br/>Public hostnames and edge TLS"]
    subgraph Private["Private node network: vRack, Tailscale or LAN"]
        First["First control plane<br/>K3s API and ingress<br/>HA: co-located Tunnel connector"]
        Servers["Additional control planes<br/>K3s API and embedded etcd<br/>HA: ingress and Tunnel per host"]
        Workers["Workers, when configured<br/>Workloads and Longhorn storage"]
        First <-->|embedded etcd replication| Servers
        First <-->|K3s and storage traffic| Workers
        Servers <-->|K3s node traffic| Workers
        First -.->|private SSH enrollment| Servers
        First -.->|private SSH enrollment| Workers
    end
    Edge -->|default: public HTTPS| First
    First <-->|HA: outbound Tunnel| Edge
    Servers <-->|HA: outbound Tunnels| Edge
```

Solid links are runtime traffic; dotted links are enrollment. Public traffic
enters the first control plane until
[HA activation](guides/high-availability.md#activate-in-order) moves it to
independent Tunnel connectors. Adding nodes alone does not change that route.
With three or more control planes, the
[Kubernetes API endpoint](guides/node-enrollment.md#kubernetes-api-endpoint)
follows healthy servers. See also
[scheduling and storage](guides/node-enrollment.md#scheduling-and-storage) and
[control-plane administration](guides/node-enrollment.md#control-plane-administration).

### Namespaces

| Namespace | Responsibility |
| --- | --- |
| `infra` | Shared platform services and Argo CD Applications |
| `apps` | Workloads managed by application repositories; local `prod` |
| `apps-int`, `apps-uat` | Local `int` and `uat` environments, when registered |
| `corp` | Centrally managed Odoo |
| `host-agents` | Node-level telemetry agents with host access (node-exporter, Fluent Bit, Filebeat) |
| `gitlab-runners` | Isolated CI jobs |
| `longhorn-system` | Persistent storage management |
| `cnpg-system` | CloudNativePG operator for HA and tenant-managed PostgreSQL clusters |
| `kubevirt`, `cdi`, `swirl-vm-images` | KubeVirt KVM virtualization, CDI importer, and verified golden OS images |
| `kamaji-system`, `capi-system` | Managed tenant Kubernetes control planes (Kamaji) and worker node pools (Cluster API) |
| `metallb-system`, `kueue-system`, `clickhouse-system`, `cert-manager` | Bare-metal L2/BGP LoadBalancer, batch/GPU queueing, Altinity ClickHouse operator, and internal/ACME PKI |
| `tenant-<org>-<project>` | Project-isolated tenant VMs, managed databases, S3 buckets, and Kubernetes workloads |
| `kube-system` | Kubernetes networking and system components |

## Key Runtime Lifecycles

### Installation

The installer renders one configuration from its inputs, prepares hosts (K3s,
AppArmor, recovery archives, Longhorn prerequisites, host security), joins nodes
over the private transport, reconciles Longhorn, Traefik, Vault, External
Secrets and Cloudflare, seeds Vault, applies the data stores and platform
services, then installs Argo CD, whose root `swirl-cloud` Application takes over
the chart. [Deployment](deployment.md) owns the procedure.

### Administrative request

Cloudflare applies WAF and rate rules and requires an Access session backed by
Keycloak. Traefik accepts traffic only from Cloudflare (direct) or the loopback
Tunnel connector (HA). GitLab, Grafana, Argo CD, Vault, Kafka UI, Portainer and
Odoo sign in with native OIDC; the others go through the OAuth2 Proxy
ForwardAuth middleware. Membership in `platform-admins` grants administration.

### Secret delivery

[`configure-vault.sh`](../scripts/configure-vault.sh) writes credentials to
Vault KV-v2 under `secret/infra/*` and scoped `secret/apps/*`
([paths](data-model.md#vault-paths)). External Secrets authenticates with Vault
Kubernetes auth and projects namespace Secrets. Rotation writes Vault first,
then refreshes the ExternalSecrets.

### Platform change

A commit lands on GitLab `main` (synchronized with GitHub). Argo CD renders
`k8s/` with the installation's Helm parameters and applies it with automatic
sync, prune and self-heal. On the default branch, platform CI waits for that
exact revision to be `Synced`/`Healthy`, then checks the delivery services.

### Application delivery

An application's CI publishes immutable images, commits the environment's image
digests and pointer revision, and verifies revision, health and public smoke
checks after central Argo CD reconciles it into its registered namespace or
cluster.

## Ownership Rules

- `swirl-cloud` owns the cluster, shared services, platform hostnames and Odoo.
- Application repositories own their manifests, CI, Argo CD Applications,
  hostnames, availability profile and data migrations. The platform keeps no
  application inventory; applications declare an
  [onboarding contract](guides/application-onboarding.md).
- Vault is the source of truth for credentials; Kubernetes Secrets are projections.
- Git is the source of truth for desired state; manual cluster edits are reverted.
- Each data service manages its own replication; Longhorn replicates blocks, not
  application consistency.

## Platform Constraints

- Installation inputs define identity; the checkout stays organization-neutral.
- Installer and GitOps render the same resources from the same inputs.
- Every image is pinned by digest. Every workload declares token mounting,
  CPU/memory budgets and probes that tolerate a loaded node (see the
  [probe policy](code-quality.md#manifest-and-deployment-policy)). Each kubelet
  reserves memory for the host and K3s and evicts pods before the node swaps.
- Stateful migrations are explicit, journaled and refuse implicit downgrades.
- Docs separate implemented behavior from [planned work](../TODO.md).

## Specialized Guides

Procedures with no Swirl Demo App counterpart live under [`guides/`](guides/).
The [README](../README.md) lists them all; the main ones are:

- [Node enrollment and private networking](guides/node-enrollment.md)
- [High availability](guides/high-availability.md),
  [PostgreSQL HA](guides/postgres-ha.md), [Kafka HA](guides/kafka-ha.md) and
  [node fencing](guides/node-fencing.md)
- [Repository onboarding](guides/repository-onboarding.md) and the
  [application onboarding contract](guides/application-onboarding.md)

## ADR Process

Add an ADR when a change:

- adds, removes or replaces a platform service or runtime dependency
- changes namespace, repository or data ownership
- changes identity, authorization, secret flow or trust boundaries
- changes durability, replication, backup or recovery guarantees
- changes installation, reconciliation or delivery ownership
- constrains how application repositories integrate with the platform

Name it `NNNN-short-title.md` with the next sequence number. Statuses:
**Proposed** (under review), **Accepted** (current direction), **Superseded**
(kept for history, linked to its replacement).

## Accepted ADRs

- [ADR 0001: Mirror The Application Documentation Structure](./adr/0001-documentation-structure.md)
- [ADR 0002: Run One Bare-Metal K3s Platform Cluster](./adr/0002-bare-metal-k3s-platform.md)
- [ADR 0003: Use Longhorn For Replicated Persistent Storage](./adr/0003-longhorn-storage.md)
- [ADR 0006: Keep Credentials In Vault And Project Them With External Secrets](./adr/0006-vault-external-secrets.md)
- [ADR 0007: Scale Host Security Controls With Node Exposure](./adr/0007-host-security-by-exposure.md)
- [ADR 0008: Share One Contract And Renderer Between Installer, Ansible And GitOps](./adr/0008-shared-installation-contract.md)
- [ADR 0009: Front The Platform With Cloudflare And Lock The Origin](./adr/0009-cloudflare-edge.md)
- [ADR 0010: Keep Recovery Archives On The Host With Optional Encrypted Offsite Copies](./adr/0010-host-recovery-archives.md)
- [ADR 0011: Keep Nodes On A Private Transport With An Odd Embedded-etcd Quorum](./adr/0011-private-transport-and-quorum.md)
- [ADR 0012: Separate Platform, Application And Corporate Namespaces](./adr/0012-namespace-ownership.md)
- [ADR 0013: Deliver Through Self-Hosted GitLab And One Central Argo CD](./adr/0013-gitlab-argocd-delivery.md)
- [ADR 0014: Centralize Identity In Keycloak](./adr/0014-keycloak-identity.md)
- [ADR 0015: Build Observability From Prometheus, ELK, Trivy And Namespace Discovery](./adr/0015-observability-stack.md)
- [ADR 0017: Make High Availability Opt-In Through Explicit Migrations](./adr/0017-opt-in-high-availability.md)
- [ADR 0018: Require Physical Fencing Before Recovering Persistent Singletons](./adr/0018-singleton-fencing.md)
- [ADR 0019: Onboard Applications Through A Declarative Repository Contract](./adr/0019-application-onboarding-contract.md)
- [ADR 0020: Keep The Platform Organization-Neutral](./adr/0020-organization-neutral-identity.md)
- [ADR 0021: Route Through A Platform-Owned Traefik Release](./adr/0021-traefik-ingress.md)
- [ADR 0022: Pin Public Upstream Images By Digest](./adr/0022-upstream-images-by-digest.md)
- [ADR 0023: Keep A Small Permanent Deployment Safety Suite](./adr/0023-deployment-safety-suite.md)
- [ADR 0024: Serve Environments From Registered Targets With Isolated Shared Data](./adr/0024-deployment-environments.md)
- [ADR 0025: Isolate Host Agents So `infra` Can Enforce Baseline Pod Security](./adr/0025-host-agent-namespace-and-infra-pod-security.md)
- [ADR 0026: Drive Installation From One Versioned Input File](./adr/0026-installer-input-file.md)
- [ADR 0027: Native Admission Policy Packs, Audit First](./adr/0027-native-admission-policy-packs.md)
- [ADR 0028: Serve The Kubernetes API From A Floating Control-Plane Endpoint](./adr/0028-kubernetes-api-endpoint.md)
- [ADR 0029: Send Platform Email Through One Operator-Supplied SMTP Relay](./adr/0029-platform-transactional-mail.md)
- [ADR 0030: Watch Public Endpoints From Outside The Cluster](./adr/0030-outage-watch-outside-the-cluster.md)
- [ADR 0031: One Access Group Per Service, Refused Without It](./adr/0031-access-groups-per-service.md)
- [ADR 0032: Vaultwarden for Staff Passwords, Signed In Through Keycloak](./adr/0032-vaultwarden-for-staff-passwords.md)
- [ADR 0033: Realms, a Staff Realm and a Customer Realm (proposed)](./adr/0033-realms.md)
- [ADR 0034: Application Analytics and Monitoring (proposed)](./adr/0034-application-analytics-and-monitoring.md)
- [ADR 0035: Outbound Traffic of Applications Through an Egress Proxy (proposed)](./adr/0035-application-egress.md)
- [ADR 0036: Refuse Other Namespaces in `infra` Unless a Service Lists Them](./adr/0036-infra-ingress.md)
- [ADR 0037: Projects, a Namespace per Project and Environment (proposed)](./adr/0037-project-tenancy.md)
- [ADR 0038: Post-Quantum Key Exchange on Every Hop the Platform Controls](./adr/0038-post-quantum-transport.md)
- [ADR 0039: A Public Help Center Written Here, Rendered by the Website](./adr/0039-public-help-center.md)
- [ADR 0040: Encrypt Volume Backups Through an rclone Crypt Gateway](./adr/0040-encrypted-volume-backups.md)
- [ADR 0041: Ubuntu 26.04 on x86_64 Only, Until Another System Passes the Installation Test](./adr/0041-supported-systems.md)
- [ADR 0042: Trusted Certificates Without Cloudflare, Through cert-manager and ACME](./adr/0042-edge-without-cloudflare.md)
- [ADR 0043: Cloud Control Plane — Ubicloud-Style Durable Engine Over Cozystack Data Plane](./adr/0043-cloud-control-plane-cozystack-ubicloud.md)
- [ADR 0044: Immutable Node OS Evaluation — Talos Linux Alongside Ubuntu LTS](./adr/0044-immutable-node-os-talos-vs-ubuntu.md)
- [ADR 0045: Block Storage Tiers — Longhorn Default Plus LINSTOR/DRBD for High-IOPS VMs and DBaaS](./adr/0045-high-performance-storage-linstor-vs-longhorn.md)
- [ADR 0046: Tenant Virtualization — KubeVirt on Dedicated Hypervisor Workers](./adr/0046-tenant-virtualization-kubevirt.md)
- [ADR 0047: Tenant Networking — Kube-OVN Project VPCs and Default-Deny Isolation](./adr/0047-tenant-networking-kube-ovn.md)
- [ADR 0048: S3 Object Storage for Platform and Tenants — Garage Default, SeaweedFS/Ceph RGW Upgrade Path](./adr/0048-tenant-object-storage-garage-seaweedfs.md)
- [ADR 0049: Lighter Log Store — VictoriaLogs vs. Grafana Loki vs. Elasticsearch](./adr/0049-lighter-log-store-victorialogs-vs-loki.md)
- [ADR 0050: Certification Path — ISO/IEC 27001, HDS, SOC 2 Type II, and SecNumCloud](./adr/0050-certification-path-iso27001-hds-soc2-secnumcloud.md)
- [ADR 0051: API Management Gateway — Traefik Baseline Plus Apache APISIX / Otoroshi Tier](./adr/0051-api-management-gateway.md)
- [ADR 0052: GPU Batch Queueing — Kubernetes Kueue Default Over Slurm](./adr/0052-gpu-batch-queueing-kueue-vs-slurm.md)
- [ADR 0053: Zero-Dockerfile Builds and Maintained Image Builder — Paketo CNB + Rootless Buildah](./adr/0053-buildpacks-vs-railpack-zero-dockerfile.md)

## Superseded ADRs

- [ADR 0004: Route Public Traffic Through ingress-nginx](./adr/0004-ingress-nginx.md), superseded by ADR 0021
- [ADR 0005: Build With Jenkins And Store Artifacts In Nexus](./adr/0005-jenkins-nexus-delivery.md), superseded by ADR 0013
- [ADR 0016: Rebuild Vulnerable Platform Images In A Private Registry](./adr/0016-private-security-images.md), superseded by ADR 0022

## Proposed ADRs For Roadmap Work

Write these decisions before implementing:

- offsite backup activation, key separation and scheduled restore drills
- multi-factor authentication for platform administrators
- alert routing, paging and missing platform alerts
- HTTP intrusion detection
- remote application-cluster telemetry
- migration of version-1 applications to the environment contract
- installer secret resolution (Vault references) and the web front end
- mixed vRack/Tailscale transport and API-only (`--disable-etcd`) control planes
- directory and mail provider, once an LDAP need is warranted: Microsoft 365 and
  Exchange versus self-hosted LDAP and mailcow, replacing Resend and Cloudflare
  Email Routing ([current providers](guides/platform-mail.md#current-providers))
- virtualization layer: Apache CloudStack versus KubeVirt
- S3 object storage for backups and GitLab: MinIO versus alternatives
- application outbound control: an egress proxy with NetworkPolicies versus a network plugin with host-name policies
- realms: staff, customer and per-company realms (or Keycloak Organizations), and how single-instance tools admit them
- cluster network: flannel versus Cilium, decided before the expansion
- package proxy for builds: Pulp versus Nexus Repository Community Edition
- remote assistance on staff computers: MeshCentral versus RustDesk
- staff computer backup: UrBackup versus Kopia
- existing Kubernetes clusters as application targets: an outbound agent versus the Tailscale path of remote clusters

## ADR Template

```markdown
# ADR NNNN: Title

- Status: Proposed | Accepted | Superseded
- Date: YYYY-MM-DD

## Context

What forces, constraints, and current facts made this decision necessary?

## Decision

What did we decide?

## Rationale

Why this option over the alternatives?

## Consequences

What becomes easier, harder, riskier, or more constrained?
```

## Related Guides

[Features](./features.md), [Data Model](./data-model.md),
[Development](./development.md), [Testing](./testing.md),
[Code Quality](./code-quality.md), [Deployment](./deployment.md),
[Operations](./operations.md), [Security](./security.md),
[Public DNS And Ingress](./dns.md)
