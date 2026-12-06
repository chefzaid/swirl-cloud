---
title: What Swirl Cloud adds to each component
description: The Swirl-specific configuration, restrictions and integrations of each component, and why they differ from the vendor defaults.
order: 1
updated: 2026-12-06
---

Swirl Cloud uses standard components but not their vendor defaults. This page lists what it configures, restricts or connects in each component, with a one-line reason. Read it when a component behaves differently from its vendor documentation, or when you answer a security questionnaire. For what each component does, see [The components and what each does](../getting-started/components.md).

## Cloudflare edge

| What Swirl Cloud sets | Why |
| --- | --- |
| Proxied DNS, Full (strict) TLS with an ECDSA Origin CA certificate, and DNSSEC | Visitors reach your servers only through Cloudflare, over verified TLS, and DNS answers cannot be forged. |
| Server firewall accepts ports 80 and 443 only from Cloudflare networks | Nobody can bypass the edge's filtering by calling the server directly. |
| Web application firewall, login rate limiting and cache rules | Attacks and password guessing stop before they reach the servers. |
| Cloudflare Access, backed by Keycloak, in front of administration hosts | Administration tools need two sign-ins: one at the edge and one at the tool. |
| HSTS with subdomains and no preload (one year by default), and `nosniff` | Browsers refuse plain HTTP and content-type guessing. |
| Basic Bot Fight Mode off, and Super Bot Fight Mode skipped for the registry host | Container registry clients cannot answer browser challenges. |
| On platform hosts, incoming `X-Forwarded-For` replaced with the visitor's address | Rate limits and audit logs see the real visitor, not a forged header. |

## Post-quantum encryption

Every connection the platform controls uses a hybrid post-quantum key exchange and refuses classical ones, so traffic recorded today stays unreadable once quantum computers exist. Certificates stay classical for now.

| Connection | Key exchange |
| --- | --- |
| Browser to Cloudflare | TLS 1.3 only; X25519MLKEM768 for every client that offers it |
| Cloudflare to Traefik | TLS 1.3 with X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024 only |
| SSH to an internet-facing server | mlkem768x25519-sha256 or sntrup761x25519-sha512 only |

## Traefik

- **A platform-owned, pinned release replaces the ingress bundled with Kubernetes:** the platform controls its version and settings.
- **Shared header middleware removes `Forwarded`, `X-Real-IP` and routing overrides:** applications cannot be fooled by client-supplied routing headers.
- **HSTS and `nosniff` repeated on every routed response, replacing application values:** every host carries the same header policy, whatever the application sends.
- **Access logs keep only the user agent and Cloudflare's client address and Ray ID:** cookies, other headers and query strings are never logged.
- **An admission policy reserves the platform's host names:** an application cannot publish a route on `keycloak.example.com` or use a wildcard host to capture platform traffic.

## Kubernetes

- **Secrets encrypted in the datastore, with yearly key rotation commands:** a copied disk or backup does not reveal credentials.
- **API audit log at metadata level, kept 30 days:** you know who changed or read what, and secret values are never logged.
- **Sign-in with Keycloak for `kubectl`:** the audit log names the person instead of a shared administrator.
- **Memory reserved for the host, and priority classes:** under memory pressure the server stays reachable, and data stores and sign-in outlive monitoring, analysis tools and CI jobs.
- **Orderly shutdown:** CI jobs stop first and data stores last (up to 150 seconds), so databases and Vault close cleanly.
- **Pod Security levels per namespace, and admission policies refusing `hostPath` and `gitRepo` volumes:** a workload cannot reach the server's files.
- **Default-deny network rules for application and company namespaces; other namespaces reach platform services only on the ports listed for them:** a compromised application cannot probe the platform.

## Application policies

- **A policy pack checks pinned image digests, images from `registry.example.com`, resource requests and limits, and owner and data-classification labels:** what runs is what was scanned, and every workload has an owner. It warns and audits rather than refuses; `./install.sh --policy-report` lists violations.
- **In `prod`, checks for at least two replicas spread across servers:** one server failure should not stop a production application.
- **Each application reads only its own Vault keys:** one application's secrets are refused to another.
- **CI jobs cannot change the platform's own deployment or repoint another project's application:** a pipeline cannot take over the cluster.

## Servers

- **UFW default deny on IPv4 and IPv6; private-only SSH on internal servers:** only the ports the platform needs are open.
- **Fail2ban and CrowdSec on internet-facing servers, with repeat bans escalated:** password guessing and user enumeration are blocked.
- **SSH hardening: no root login, limited attempts and connection bursts:** protects the one public administration port.
- **Host baseline (kernel hardening, auditd, process accounting, a weekly rootkit scan) and monthly Lynis audits in Kibana:** closes common weaknesses and shows hardening drift.
- **Security updates installed automatically without rebooting, with an alert after a week of pending reboot:** fixes arrive fast and reboots stay planned.
- **Disk health, RAID, memory error, temperature and BMC sensor monitoring:** a failing disk or fan is noticed early.

## Longhorn

- **Encrypted storage class `longhorn-encrypted` (LUKS2), key held in Vault:** replicas, snapshots and backups of personal data hold only ciphertext.
- **Daily volume backups to your off-site storage when configured, 14 kept, caches excluded, encrypted by a gateway before they leave the server:** every volume can be restored after losing a server, and the storage provider reads nothing; Longhorn alone would encrypt only the backups of encrypted volumes.
- **Each Longhorn instance manager reserves 5 % of a server's CPU instead of Longhorn's default 12 %:** its measured use is far lower, so the rest goes to workloads.
- **Interface reachable only through Traefik and single sign-on:** Longhorn's API has no sign-in of its own.

## Vault and External Secrets

- **Automatic unsealing by a service on the control planes:** reboots need no person; an encrypted recovery kit keeps the keys off the server too.
- **Two audit devices, Kubernetes and Keycloak sign-in:** every access is recorded and people sign in as themselves.
- **Field encryption through the transit engine, one key per application and environment:** applications encrypt data with keys that never leave Vault.

## Keycloak

- **At least 12 characters, and 36,000 predictable passwords such as "Password2026!" refused:** passwords that satisfy the rules but are easy to guess are rejected.
- **Brute-force protection, optional second factor, and passkeys:** stolen or guessed passwords are not enough.
- **One access group per service; a new account opens nothing:** access is granted on purpose, never by default.
- **Time-limited administrator access (1 to 24 hours), and roles or guest accounts with an end date:** access ends on its own.
- **Sign-in events kept 90 days in Keycloak and over a year in Elasticsearch:** you can investigate and prove who signed in.
- **An IT charter accepted at first sign-in:** users accept your policy before they start.

## Delivery

- **GitLab signs in through Keycloak and creates new accounts blocked until approved:** nobody gets source code access by signing in.
- **Daily registry and package cleanup, protected tags and `latest` kept:** the registry does not fill the disk.
- **Runners per project, in their own namespace:** one project's jobs cannot read another's tokens.
- **One central Argo CD, Keycloak sign-in, local `admin` disabled, automatic sync with self-healing:** changes made outside Git to Argo CD-managed resources are reverted.

## Data services

- **Per-environment PostgreSQL logins, Redis users and Kafka users:** `int`, `uat` and `prod` cannot read each other's data.
- **PostgreSQL guard rails: 30 connections per environment role, and slow statements logged without their values:** one application cannot exhaust the database or leak data into logs.
- **PostgreSQL sign-ins and schema and role changes kept over a year:** database administration is auditable.
- **Database dumps every six hours in addition to the nightly backup:** at most six hours of database changes are at risk.

## Monitoring and logs

- **Every alert has an owner and a runbook; duplicates are silenced:** a node that is down raises one alert, not dozens.
- **Availability probes of every public host with a 99.5 % objective:** you see service levels, not only server health.
- **Retention by purpose:** container logs about a week (14 days in the large profile), metrics 15 days (30 in the large profile), API audit and Kubernetes events 30 days, identity and database audits over a year.

## Company services

- **Portal titled with your company name, showing each person only their services:** one starting point for everyone.
- **Test email from `int` and `uat` caught by Mailpit; production email through a relay with one sender address per application:** test mail never reaches customers, and an application cannot impersonate another.
- **Usage reports and update checks switched off in GitLab, Grafana, Kibana, SonarQube, Portainer, Longhorn, Traefik and Odoo:** no usage data leaves your installation.

## Learn more

- [Security and compliance](../operations/security.md)
- [Backups and restore](../operations/backups-and-restore.md)
- [The portal, sign-in and accounts](../using/portal-and-accounts.md)
- [Frequently asked questions](faq.md)
- [Kubernetes documentation](https://kubernetes.io/docs/)
- [Cloudflare documentation](https://developers.cloudflare.com/)
- [Keycloak documentation](https://www.keycloak.org/documentation)
