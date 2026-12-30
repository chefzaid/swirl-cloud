---
title: Architecture, in five diagrams
description: How Swirl Cloud is built - its layers, how a request reaches a service, how applications are delivered, how data is backed up, and how it grows.
order: 2
updated: 2026-12-06
---

This page shows how Swirl Cloud fits together, one diagram per question: what runs where, how a request reaches a service, how an application gets to production, where the data and its backups live, and what changes when you add servers. Each section links to the page with the details.

## The layers

<img src="../diagrams/platform.svg" alt="People reach Cloudflare, then the Traefik ingress on your servers, which routes to platform services, company services and your applications; Keycloak signs people in. Below them sit the data services, Vault, Longhorn storage and the servers, with encrypted backups going to optional off-site storage.">

Every layer runs on servers that you rent or own, under your domain:

- **Edge.** Public traffic reaches your servers only through Cloudflare, which publishes your DNS records, terminates TLS, filters attacks and asks for a sign-in before anyone reaches an administration tool such as Grafana or Argo CD. If the platform is used only inside your network, you can install it without Cloudflare.
- **Ingress and sign-in.** Traefik, the ingress controller, routes each host name (such as `grafana.example.com`) to its service. Keycloak gives every person one account for every service.
- **Services.** Kubernetes runs the shared platform services in one namespace, company services such as Odoo in another, and your applications in their own namespaces for `int`, `uat` and `prod`.
- **Data and secrets.** Shared PostgreSQL, MongoDB, Redis and Kafka, with separate PostgreSQL, Redis and Kafka logins per environment, and malware scanning for uploaded files. Vault is the single place for credentials, and External Secrets copies each credential into the namespace that needs it.
- **Storage and servers.** Longhorn stores the data on your servers' disks, replicated when you have several servers. The first server runs Ubuntu LTS, servers you add run Ubuntu or Debian, and they talk to each other over a private network.

The [components page](components.md) lists every component with its address and its vendor documentation.

## How a request reaches a service

<img src="../diagrams/request-path.svg" alt="A browser request goes through Cloudflare, the server firewall, which admits only Cloudflare, and Traefik, to the service, which opens only for members of its access group. Keycloak signs people in, directly or through OAuth2 Proxy, and Cloudflare Access asks Keycloak first for administration hosts.">

1. **Cloudflare** answers for your domain, terminates TLS and filters attacks.
2. **The server firewall** accepts web traffic from Cloudflare networks only, so nobody can bypass the edge.
3. **Traefik** routes the host name to its service.
4. **The service** signs the person in with Keycloak: directly when it supports OpenID Connect (GitLab, Grafana, Argo CD and others), otherwise through the platform's sign-in proxy. Administration hosts, the portal included, also sit behind Cloudflare Access, which asks Keycloak before the request reaches your servers.
5. **Access groups** decide what opens. A new account opens nothing until an administrator adds it to the access group of a service.

Details: [the portal, sign-in and accounts](../using/portal-and-accounts.md).

## How an application is delivered

<img src="../diagrams/delivery.svg" alt="A commit pushed to GitLab runs a CI pipeline that tests, scans and pushes an immutable image; CI records the image digest in Git for an environment; Argo CD deploys that exact commit to int, uat or prod; CI then checks the revision, health, digests and public smoke tests.">

Git is the source of truth. Argo CD continuously applies what is in the Git repository to the cluster and reverts manual changes, so every change is a commit you can review and undo. Each application repository owns its own manifests, pipelines and deployments; the platform owns the cluster, the shared services and their host names.

By default the three environments are separate namespaces on the same cluster, each with its own Vault store, network rules and database logins. An environment can also get its own separate application cluster; GitLab, Argo CD, Vault, the registry, Keycloak and the data services stay shared.

Details: [deploy an application](../using/deploy-an-application.md).

## Where data lives and how it is backed up

<img src="../diagrams/backups.svg" alt="On your servers, a nightly recovery archive, six-hourly PostgreSQL dumps and a host snapshot go to off-site storage through restic, and daily volume backups go there through an encrypting gateway. Off-site storage is optional, and everything is encrypted before it leaves. A person keeps the recovery kit off the server.">

Databases, files, code and logs stay on your servers. Every night, the platform writes a recovery archive with the cluster state, the Vault snapshot and copies of the data stores. With off-site storage (an S3 bucket or an NFS export), the archives, dumps, a host snapshot and daily volume backups are encrypted with your backup password before they leave the server. The recovery kit, which holds the keys needed to restore, is the one copy that a person keeps away from the servers.

Details: [backups and restore](../operations/backups-and-restore.md).

## One server, then several

<img src="../diagrams/topology.svg" alt="On one server, Cloudflare reaches a single server that runs everything; losing it stops services until a restore. With high availability, Cloudflare Tunnel reaches three or more control planes, each an etcd member, ingress and Vault voter, on a private network, with replicated PostgreSQL, Kafka, Redis and Longhorn volumes.">

One server is enough to start: it runs the control plane, every platform service and your applications. You can add servers later over a private network (OVHcloud vRack, Tailscale or a LAN). With three or more control planes, the high-availability profile replicates the cluster datastore, ingress, Vault and the data services so that the platform is built to survive the loss of one server. Single-writer tools such as GitLab restart on a surviving server after an outage.

Details: [add servers](../installation/add-servers.md) and [high availability](../operations/high-availability.md).

## Learn more

- [What Swirl Cloud is](overview.md)
- [The components and what each does](components.md)
- [Servers, network, domain and accounts you need](requirements.md)
- [What Swirl Cloud adds to each component](../reference/customizations.md)
- [Kubernetes documentation](https://kubernetes.io/docs/concepts/overview/)
