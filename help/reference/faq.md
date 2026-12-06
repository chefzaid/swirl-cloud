---
title: Frequently asked questions
description: "Short answers to what IT leads and administrators ask most about Swirl Cloud: servers, failures, data, Cloudflare, updates, access, compliance and costs."
order: 3
updated: 2026-12-06
---

These are the questions evaluators and administrators ask most often, with short answers and a link to the page that explains each topic in full.

## Planning

### Is one server enough?

Yes. Swirl Cloud supports one server, or three or more control planes with the high-availability profile. One server needs at least 8 CPU cores, 24 GiB of memory and 100 GiB of free disk; 16 cores, 64 GiB and a 500 GB NVMe disk are recommended, because the minimum leaves little room for your own applications. Keep in mind that a single server is a single point of failure. See [Requirements](../getting-started/requirements.md).

### Which hosting provider do we need?

None in particular. Swirl Cloud runs on Ubuntu LTS servers (x86_64) that you rent from any provider or own. When you have several servers, they talk over a private network: OVHcloud vRack, Tailscale (across providers or locations) or your own local network. See [Requirements](../getting-started/requirements.md#network-and-ports).

### Can we use our existing Kubernetes cluster?

No. Swirl Cloud installs and maintains its own Kubernetes cluster at a pinned version and does not adopt an existing one. Start from servers without Kubernetes. An application environment can also get its own separate cluster, which Swirl Cloud installs as well.

### Do we need Cloudflare?

For an installation reachable from the internet, yes. Cloudflare publishes your DNS, terminates TLS, filters attacks and puts a sign-in gate in front of administration tools, and your servers accept web traffic from Cloudflare only. An installation used only inside your network can run without Cloudflare, with local certificates. Cloudflare is the only supported public edge today. See [Prepare your server, domain and accounts](../installation/prepare.md).

### What does it cost to run?

Your running costs are mainly the servers, plus the domain, the off-site backup storage and the email relay you choose. The Cost Showback dashboard in Grafana splits each server's monthly price across environments, namespaces and workloads, shows idle capacity, and compares the same capacity with AWS on-demand list prices in Paris. See [Capacity, sizing and cost reporting](../operations/capacity-and-costs.md).

## Reliability and data

### What happens if a server fails?

On a single server, the platform stops until you rebuild it on a new server from the nightly archive and your off-site backups. With three or more control planes and the high-availability profile, the platform is designed to survive one server failure: replicated services such as PostgreSQL, Kafka, Vault, Keycloak and the ingress keep running, while single-writer tools such as GitLab, SonarQube and Odoo move to another server only once the failed one is proven to be off, which means an outage. The high-availability profile has not yet been drill-tested on three servers, so run a controlled failure drill before you rely on it. See [High availability](../operations/high-availability.md).

### Where is our data stored?

On your servers: Longhorn keeps volumes on their disks, and the nightly archive is written there first. With off-site backups, archives and volume backups also go to the S3-compatible or NFS storage you choose. The archives are encrypted by restic before they leave the server; volume backups are encrypted only for volumes that use the `longhorn-encrypted` storage class, so request it for personal data. For internet-facing installations, Cloudflare sees public web traffic decrypted at its edge. See [Security and compliance](../operations/security.md).

### How much data could we lose?

A nightly archive holds the cluster state, a Vault snapshot, database dumps, the Odoo files and GitLab's own backup, so the recovery point is up to 24 hours; PostgreSQL is also dumped every six hours. Off-site, the backup keeps 7 daily, 5 weekly and 12 monthly copies, plus the last copy of each year for 11 years, and Longhorn keeps 14 daily volume backups. Metrics, container logs, Kafka topics and Redis are not backed up. See [Backups and restore](../operations/backups-and-restore.md).

### Can we leave Swirl Cloud and take our data?

Yes. Everything runs from Git and standard upstream images, and nothing calls home to Swirl. You can export code with Git or GitLab's project export, images from the registry, databases as SQL or BSON dumps, users as a Keycloak realm export and secrets from Vault. Afterwards, `sudo ./install.sh --wipe` erases the installation and writes an erasure record. See [Take your data and leave](../migration/leave-swirl-cloud.md).

## Security and compliance

### Who can see what?

A new account opens nothing. A person who is not an administrator opens a service only as a member of its access group in Keycloak, and the portal shows only those services. Members of `platform-admins` administer everything; a read-only profile lets auditors look without changing anything. Administrator rights can also be granted for 1 to 24 hours with a reason and an approver. See [The portal, sign-in and accounts](../using/portal-and-accounts.md).

### Does Swirl keep access to our installation?

Not after handover, unless a managed-service contract says otherwise. When Swirl installs the platform for you, the servers and accounts are in your name, every key is handed over in an encrypted recovery kit, and Swirl keeps no copy. After acceptance, the installer's SSH keys, accounts and temporary grants are removed, and you can rotate every credential the installer knew. See [Security and compliance](../operations/security.md).

### Does it help with GDPR, NIS2 or ISO 27001?

Swirl Cloud evaluates a catalog of controls continuously and maps them to NIS2, ISO/IEC 27001:2022 Annex A, DORA, GDPR and the CIS benchmarks, with a Compliance Evidence dashboard and signed evidence packs for auditors. It drafts your GDPR records of processing, collects a person's data for an access request, plans an erasure, and prepares incident reports with NIS2 and GDPR deadlines. The evidence supports an audit; it does not certify compliance. See [Security and compliance](../operations/security.md).

### Does any data leave our installation?

Vendor usage reports and update checks are switched off in GitLab, Grafana, Kibana, SonarQube, Portainer, Longhorn, Traefik and Odoo. What does leave is documented: public traffic through Cloudflare, encrypted backups to your storage, email through your relay, optional GitHub mirroring and Tailscale coordination, and the addresses that attacked your servers, shared with CrowdSec in exchange for its block list. Software downloads come from the public image and package registries.

## Operations

### What does an update involve?

Releases use semantic versions and come as a signed bundle with release notes and a software bill of materials. You verify the bundle, take a checkpoint, then rerun the installer or the Ansible reconciliation on the new version; the release notes list any manual steps, such as moving Kubernetes one minor version at a time. Server security updates install automatically, and you reboot when convenient. See [Upgrades and releases](../operations/upgrades.md).

### How long is a release supported?

There is one release channel, `stable`. Each release gets security fixes until three months after the next release, so plan to move within those three months. A release refuses to ship a component that is past its end of life.

### Will we know when something breaks?

Prometheus alert rules cover capacity, workloads, storage, backups, certificates, security and availability, and each alert has a runbook. In this release, alert notifications are paused: alerts show in Grafana, Prometheus and Alertmanager, but nothing is sent, so check firing alerts in Grafana every day. There is no chat or paging integration and no public status page yet. See [Alerts and incident response](../operations/alerts-and-incidents.md).

### Can our developers deploy their own applications?

Yes. Each application repository keeps its own manifests, pipelines and Argo CD application, and the platform imports it from GitHub or GitLab. Developers deploy to `int`, `uat` and `prod` from GitLab, and get databases, secrets, email, dashboards and logs from the platform. See [Deploy an application](../using/deploy-an-application.md).

## Learn more

- [What Swirl Cloud is](../getting-started/overview.md)
- [What Swirl Cloud adds to each component](customizations.md)
- [Installer and maintenance commands](commands.md)
- [Kubernetes documentation](https://kubernetes.io/docs/)
- [Cloudflare documentation](https://developers.cloudflare.com/)
