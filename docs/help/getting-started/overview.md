---
title: What Swirl Cloud is
description: Swirl Cloud is a private company cloud on your own servers, with code, delivery, sign-in, secrets, data, monitoring, security and Odoo under your domain.
order: 1
updated: 2026-12-06
---

Swirl Cloud turns one or more servers that you rent or own into a private cloud for your organization. An installer sets up Kubernetes and a complete set of company services on them, under your own domain: source code and CI, application delivery, single sign-on, secrets, storage, databases, monitoring, security tooling and the Odoo business suite. Read this page to understand what you get and how the pieces fit together before you plan an installation.

## What you get

Everything is reachable from one portal at `https://cloud.example.com`, titled with your company name (for example "Example Company Cloud"). Each person sees the services they are allowed to open.

| Area | What Swirl Cloud provides |
| --- | --- |
| Portal | A service catalog with live status and a search box, in English or French. |
| Source code and CI | A self-hosted GitLab with container registry, package registry and build runners, at `gitlab.example.com`. |
| Application delivery | A central Argo CD that deploys applications from Git into `int`, `uat` and `prod` environments. |
| Sign-in | Keycloak single sign-on for every service, with a password policy, optional second factor and passkeys, and per-service access groups. |
| Secrets | HashiCorp Vault holds every credential and delivers it to applications through External Secrets. |
| Storage | Longhorn volumes on your servers' disks, with optional encryption and optional daily off-site backups. |
| Databases and messaging | Shared PostgreSQL, Redis, Kafka and MongoDB, with separate PostgreSQL, Redis and Kafka logins per environment, plus malware scanning for uploaded files. |
| Monitoring | Prometheus and Grafana for metrics and alerts; Elasticsearch and Kibana for logs, audit trails and application traces. |
| Security | Host firewall and intrusion protection, vulnerability scanning, admission policies, audit logs and compliance evidence for NIS2, ISO/IEC 27001, DORA, GDPR and CIS. |
| Company services | Odoo ERP and CRM, an IT help desk, a staff password manager and email for the platform and your applications. |

The [components page](components.md) lists every component with its address and a link to its vendor documentation.

## Who it is for

Swirl Cloud is for organizations that want the services of a public cloud while keeping their servers, data and domain under their own control. Typical readers of this help center are:

- **IT leads** who evaluate the platform, plan servers and answer security questionnaires.
- **Administrators** who install, update, back up and monitor the platform.
- **Developers** who deploy their applications through GitLab and Argo CD.

The installer, the portal and the sign-in pages work in English and French.

## How it fits together

<img src="../diagrams/platform.svg" alt="People reach Cloudflare, then the Traefik ingress on your servers, which routes to platform services, company services and your applications; Keycloak signs people in. Below them sit the data services, Vault, Longhorn storage and the servers, with encrypted backups going to optional off-site storage.">

Public traffic reaches your servers through Cloudflare, Traefik routes each host name to its service, and Keycloak signs every person in once for all services. Kubernetes runs the shared platform services, company services such as Odoo and your applications in separate namespaces, with their data on Longhorn volumes and their credentials in Vault. Git is the source of truth: Argo CD applies it to the cluster continuously.

[Architecture, in five diagrams](architecture.md) follows a request, a release, a backup and a new server through the platform.

## What stays yours

- **Your servers.** The platform runs on servers in your name, rented from any provider or on your own premises. One server is enough to start; you can add servers and turn on high availability later.
- **Your domain.** Every address uses your domain, and the DNS zone stays in your Cloudflare account.
- **Your data.** Databases, files, code and logs stay on your servers. Off-site backups go to storage you choose. Recovery archives and volume backups are encrypted before they leave the server, with the backup password you choose.
- **Your keys.** Vault keys and backup passwords are exported in an encrypted recovery kit that you keep. When Swirl installs the platform for you, every key is handed over and Swirl keeps no copy, unless a managed-service contract says otherwise.
- **Your independence.** Nothing in the running platform calls home to Swirl, and vendor usage reports are switched off in GitLab, Grafana, Kibana, SonarQube, Portainer, Longhorn, Traefik and Odoo. A documented exit plan explains how to keep running without Swirl or move your data elsewhere.

## Learn more

- [Architecture, in five diagrams](architecture.md)
- [The components and what each does](components.md)
- [Servers, network, domain and accounts you need](requirements.md)
- [Run the installer](../installation/install.md)
- [What Swirl Cloud adds to each component](../reference/customizations.md)
- [Frequently asked questions](../reference/faq.md)
- [Kubernetes documentation](https://kubernetes.io/docs/)
