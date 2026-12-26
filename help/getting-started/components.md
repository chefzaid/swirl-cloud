---
title: The components and what each does
description: Every component of the standard Swirl Cloud stack, what it does in the platform, where people reach it and where to find its vendor documentation.
order: 3
updated: 2026-12-26
---

Swirl Cloud is built from well-known open-source components. This page lists each one, says in a sentence or two what it does in Swirl Cloud and where people reach it, and links to the vendor's documentation for everything else. Use it as a map when you plan an installation or look for the right tool.

Addresses use `example.com`; yours use the domain you enter at installation. Hosts marked **(Access)** also ask for a Cloudflare Access sign-in before the service's own sign-in. Components without an address have no web interface of their own.

> **Note:** Every component runs at a pinned version, and every image is pinned by digest. The exact versions of a release are listed in its release notes and software bill of materials, not on this page. See [Upgrades and releases](../operations/upgrades.md).

## Infrastructure and storage

| Component | What it does in Swirl Cloud | Where to reach it | Vendor docs |
| --- | --- | --- | --- |
| Kubernetes | Runs every service. Swirl Cloud installs a lightweight, CNCF-certified Kubernetes distribution with secrets encrypted at rest, on one server or on three or more control planes for high availability. Cluster-only names such as `postgres.internal.example.com` resolve inside the cluster. | `kubectl` through the private API endpoint; administrators can sign in with Keycloak | [kubernetes.io](https://kubernetes.io/docs/) |
| Longhorn | Stores volumes on your servers' disks, replicated across servers when you have several. Provides the default storage class, an encrypted storage class, snapshots and, when off-site backup storage is configured, daily volume backups. | `longhorn.example.com` (Access) | [longhorn.io](https://longhorn.io/docs/) |
| Traefik | The ingress controller: routes each host name to its service, adds single sign-on in front of tools that need it, and sets security headers. | No interface | [Traefik](https://doc.traefik.io/traefik/) |
| Cloudflare | Public DNS, edge TLS, web application firewall, rate limits and the Access sign-in gate for administration hosts. With high availability, Cloudflare Tunnel connectors carry public traffic. Optional for an internal-only installation. | Your Cloudflare account | [Cloudflare](https://developers.cloudflare.com/) |
| Tailscale (optional) | A private network between servers in different locations or providers. Alternatives are OVHcloud vRack or an existing local network. | Your Tailscale account | [Tailscale](https://tailscale.com/kb) |
| Descheduler | Rebalances workloads across servers when an administrator runs it. | No interface | [Descheduler](https://github.com/kubernetes-sigs/descheduler) |

## Delivery

| Component | What it does in Swirl Cloud | Where to reach it | Vendor docs |
| --- | --- | --- | --- |
| GitLab (Community Edition) | Source code, issues, merge requests and CI for all your projects, with a container registry, a package registry and a Dependency Proxy that caches public images. Can import and mirror GitHub repositories both ways. | `gitlab.example.com`; images at `registry.example.com` | [GitLab](https://docs.gitlab.com/) |
| GitLab Runner | Runs CI jobs as Kubernetes pods. Each onboarded project gets its own runners in its own namespace. | No interface | [GitLab Runner](https://docs.gitlab.com/runner/) |
| Argo CD | One central instance that deploys the platform and every application from Git, and keeps the cluster matching Git. | `argocd.example.com` (Access) | [Argo CD](https://argo-cd.readthedocs.io/) |
| SonarQube (Community Build) | Code quality analysis. Projects are created automatically for each deployed repository and analysed at least once a day. | `sonarqube.example.com` (Access) | [SonarQube](https://docs.sonarsource.com/sonarqube-community-build/) |
| Mailpit | Catches the email that `int` and `uat` applications send, so test mail never reaches a real person. | `cloud.example.com/mailpit/` | [Mailpit](https://mailpit.axllent.org/docs/) |

## Identity and secrets

| Component | What it does in Swirl Cloud | Where to reach it | Vendor docs |
| --- | --- | --- | --- |
| Keycloak | Single sign-on for every service, in English and French. Holds the password policy, access groups, second factor and passkeys, and keeps sign-in and administration events. | `keycloak.example.com` (administration console under `/auth/admin/master/console/`) | [Keycloak](https://www.keycloak.org/documentation) |
| OAuth2 Proxy | Adds Keycloak sign-in in front of tools that have none of their own: the portal, DBGate, Kibana, Longhorn and SonarQube. | No interface | [OAuth2 Proxy](https://oauth2-proxy.github.io/oauth2-proxy/) |
| Cloudflare Access | A sign-in gate at the edge, backed by Keycloak, in front of administration hosts. | Shown before the service | [Cloudflare](https://developers.cloudflare.com/) |
| HashiCorp Vault | The single store for credentials. Also encrypts application fields with a key per application that never leaves Vault. | `vault.example.com` (Access) | [Vault](https://developer.hashicorp.com/vault/docs) |
| External Secrets | Copies credentials from Vault into the namespaces that need them, and refreshes them after a rotation. | No interface | [External Secrets](https://external-secrets.io/) |
| Reloader | Restarts an application when a secret it uses changes, for workloads that opt in. | No interface | [Reloader](https://github.com/stakater/Reloader) |

## Data services

| Component | What it does in Swirl Cloud | Where to reach it | Vendor docs |
| --- | --- | --- | --- |
| PostgreSQL | The shared relational database for the platform, Odoo and your applications, with a database and login per environment. Optional replicated mode with CloudNativePG. | Inside the cluster | [PostgreSQL](https://www.postgresql.org/docs/), [CloudNativePG](https://cloudnative-pg.io/documentation/) |
| Redis | A shared cache with per-environment users and key prefixes. Optional replicated mode with Sentinel. | Inside the cluster | [Redis](https://redis.io/docs/) |
| Kafka | Shared messaging with per-environment users and topic prefixes. Optional three-node mode. | Inside the cluster | [Kafka](https://kafka.apache.org/documentation/) |
| MongoDB | A shared document database. | Inside the cluster | [MongoDB](https://www.mongodb.com/docs/) |
| ClamAV | Scans files that applications receive for malware, with signatures checked every hour. | Inside the cluster | [ClamAV](https://docs.clamav.net/) |
| DBGate | Web administration for PostgreSQL, MongoDB and Redis, for platform administrators. | `dbgate.example.com` (Access) | [DBGate](https://dbgate.org/) |
| Kafbat UI | Web administration for Kafka topics, messages and consumer groups. | `kafka.example.com` (Access) | [Kafbat UI](https://ui.docs.kafbat.io/) |

## Observability

| Component | What it does in Swirl Cloud | Where to reach it | Vendor docs |
| --- | --- | --- | --- |
| Prometheus and Alertmanager | Collect metrics and evaluate alert rules (each with an owner and a runbook). In this release alert notifications are paused: alerts show in Grafana, Prometheus and Alertmanager only. Once notifications are turned on, they go to GitLab and, with platform mail, by email. | Through Grafana | [Prometheus](https://prometheus.io/docs/) |
| Exporters | node-exporter (server and hardware health), kube-state-metrics (Kubernetes objects) and the blackbox exporter (availability probes of every public host). | Through Grafana | [Prometheus](https://prometheus.io/docs/) |
| Grafana | Dashboards for Kubernetes, delivery, security, capacity, costs, service levels and compliance, plus one generated for each application. | `grafana.example.com` (Access) | [Grafana](https://grafana.com/docs/grafana/latest/) |
| Elasticsearch, Logstash and Kibana | Store and search container logs, host journals, Kubernetes events, audit trails and host audit reports. Kibana also shows application traces and errors. | `kibana.example.com` (Access) | [Elastic](https://www.elastic.co/docs) |
| Fluent Bit and Filebeat | Ship logs, journals, audit events and host audit reports from every server to Elasticsearch. | No interface | [Fluent Bit](https://docs.fluentbit.io/), [Elastic](https://www.elastic.co/docs) |
| APM gateway | Receives OpenTelemetry traces, errors and metrics from your applications and stores them for Kibana. | Inside the cluster | [OpenTelemetry](https://opentelemetry.io/docs/), [Elastic](https://www.elastic.co/docs) |

## Security

| Component | What it does in Swirl Cloud | Where to reach it | Vendor docs |
| --- | --- | --- | --- |
| Trivy Operator | Scans every running image and each server's packages for vulnerabilities, and reports on configuration, permissions, exposed secrets and compliance. | Grafana's Trivy dashboard | [Trivy](https://trivy.dev/) |
| UFW | The host firewall, default deny on every server. | On the server | [Ubuntu Server](https://ubuntu.com/server/docs) |
| Fail2ban and CrowdSec | Ban addresses that try to break into internet-facing servers; CrowdSec also uses a community block list. | On the server | [Fail2ban](https://github.com/fail2ban/fail2ban), [CrowdSec](https://docs.crowdsec.net/) |
| Lynis | Audits the servers' hardening; reports appear in Kibana. | Kibana's Lynis dashboard | [Lynis](https://cisofy.com/lynis/) |
| Host baseline | AppArmor for the container runtime, auditd, process accounting, AIDE file integrity and kernel hardening settings. | On the server | [Ubuntu Server](https://ubuntu.com/server/docs) |

## Company services

| Component | What it does in Swirl Cloud | Where to reach it | Vendor docs |
| --- | --- | --- | --- |
| Homepage | The portal: your service catalog with live status, titled with your company name. Each person sees only the services they can open. | `cloud.example.com` (Access) | [Homepage](https://gethomepage.dev/) |
| Odoo | ERP and CRM with Keycloak sign-in, including CRM and Live Chat for your website. Installed with the company applications (the default). | `odoo.example.com` | [Odoo](https://www.odoo.com/documentation/) |
| Zammad | The IT help desk: staff open tickets for help and access requests after signing in. | `support.example.com` | [Zammad](https://docs.zammad.org/) |
| Vaultwarden | The staff password manager, for the Bitwarden browser, desktop and mobile apps, signed in through Keycloak only. | `passwords.example.com` | [Vaultwarden](https://github.com/dani-garcia/vaultwarden/wiki) |
| Portainer | A web console for Kubernetes, for platform administrators. | `portainer.example.com` (Access) | [Portainer](https://docs.portainer.io/) |
| Mail relay (Postfix) | Sends production application email through your provider, with one login per application that may send only as that application's address. | Inside the cluster | [Postfix](https://www.postfix.org/documentation.html) |

## Cloud IaaS, managed DBaaS and sovereign AI

In addition to the core platform above, Swirl Cloud provides a full Ubicloud- and Cozystack-parity bare-metal cloud layer controlled from the **Cloud Console** (`https://cloud.example.com/console/`), the `swirl` CLI, and the Go OpenTofu provider (`swirl-cloud/swirlcloud`):

| Component | What it does in Swirl Cloud | Where to reach it | Vendor docs |
| --- | --- | --- | --- |
| Cloud Console & Control Plane | Self-service portal and `/v1` OpenAPI 3.1 API (1,056 paths) provisioning 19 cloud resource kinds with pre-order EUR rate cards, RBAC/quotas, drift sync, FinOps metering, compliance evidence, and 42 declarative platform catalog modules. | `cloud.example.com/console/` (`access-cloud-console` / `platform-admins`) | [Swirl Cloud Console](../using/cloud-console.md) |
| KubeVirt & CDI | Runs hardware-virtualized KVM virtual machines (from burstable `vm-micro-1` to dedicated and GPU shapes) with 8 SHA-256 verified 2026 golden images (Ubuntu 26.04 LTS & 24.04 LTS, Debian 13, AlmaLinux 10 & 9, Rocky 10, Talos 1.15 & 1.9), Longhorn CoW cloning, hot-attach volumes, IMDS metadata, and audited browser serial/VNC console. | `cloud.example.com/console/#resources` | [KubeVirt](https://kubevirt.io/user-guide/), [CDI](https://kubevirt.io/user-guide/storage/containerized_data_importer/) |
| Kamaji & Cluster API | Provisions managed multi-tenant Kubernetes control planes (Kamaji) and declarative worker node pools (Cluster API) with zero-secret Keycloak OIDC kubeconfigs and tenant bootstrap add-ons (KubeVirt CSI, CCM, OIDC RBAC, default-deny NetworkPolicy). | `cloud.example.com/console/#resources` | [Kamaji](https://kamaji.clastix.io/), [Cluster API](https://cluster-api.sigs.k8s.io/) |
| MetalLB | Provides bare-metal Layer-2 and BGP `LoadBalancer` IPs for tenant services and ingress. | `cloud.example.com/console/#resources` | [MetalLB](https://metallb.universe.tf/) |
| Kueue | Fair-share batch and GPU training job queueing with tenant-scoped admission webhooks. | `cloud.example.com/console/#ai-studio` | [Kueue](https://kueue.sigs.k8s.io/docs/) |
| Garage S3, COSI & SeaweedFS | Sovereign S3-compatible object storage (`objectStorage.garage.enabled`, plus Apache-2.0 opt-in `objectStorage.seaweedfs.enabled`) wired to Kubernetes COSI (`BucketClaim`) for automated per-project buckets and Vault-stored keys. | `cloud.example.com/console/#storage-drains` | [Garage](https://garagehq.deuxfleurs.fr/documentation/), [SeaweedFS](https://github.com/seaweedfs/seaweedfs/wiki) |
| Managed DBaaS & Messaging | Project-isolated CloudNativePG PostgreSQL (read replicas, major upgrades, instant forks, WAL PITR), Valkey, MariaDB, Altinity ClickHouse, Apache Kafka KRaft, RabbitMQ, NATS JetStream, OpenSearch, **Qdrant** vector database (`qdrant.enabled`), and **FerretDB** Apache-2.0 MongoDB-compatible proxy over PostgreSQL (`ferretdb.enabled`). | `cloud.example.com/console/#resources` | [CloudNativePG](https://cloudnative-pg.io/documentation/), [Qdrant](https://qdrant.tech/documentation/), [FerretDB](https://docs.ferretdb.io/) |
| GitHub Actions Runner Broker | Opt-in (`runnerBroker.enabled`) HMAC-SHA256 webhook broker spawning ephemeral KubeVirt VM runners per job with a local `actions/cache` v2 LRU server. | `cloud.example.com/console/#dev-studio` | [Cloud Console FinOps & IaaS](../using/console-finops-compliance-and-iaas.md) |
| Ollama Sovereign AI | Private in-cluster LLM inference (`aiAssistant.ollama.enabled`) exposed through the OpenAI-compatible `/v1/ai/openai/chat/completions` gateway with per-project EUR token metering and source-ACL RAG Workbench. | `cloud.example.com/console/#ai-studio` | [Ollama](https://github.com/ollama/ollama/tree/main/docs) |
| cert-manager | Issues internal PKI certificates for Kamaji/CAPI/webhooks and optional ACME Let's Encrypt TLS certificates for non-Cloudflare deployments. | Inside the cluster | [cert-manager](https://cert-manager.io/docs/) |

## Learn more

- [What Swirl Cloud is](overview.md)
- [What Swirl Cloud adds to each component](../reference/customizations.md)
- [The portal, sign-in and accounts](../using/portal-and-accounts.md)
- [Databases, cache, messaging and secrets for applications](../using/data-services.md)
- [Dashboards, alerts, logs and traces](../using/monitoring-and-logs.md)
- [Odoo and company services](../using/business-apps.md)
