---
title: Servers, network, domain and accounts you need
description: The servers, sizing, network ports, domain, Cloudflare token, email relay and backup storage that a Swirl Cloud installation needs.
order: 4
updated: 2026-12-06
---

Before you install Swirl Cloud, gather the servers, the domain and the accounts it relies on. This page lists what is required, what is optional, and how to size the servers. The setup hub checks most of these items for you (**Check this host** and **Test credentials**), but some of them, such as delegating your domain to Cloudflare, take time to arrange, so start early.

## Servers

Swirl Cloud installs its own Kubernetes cluster on servers that you rent or own. It does not adopt an existing Kubernetes cluster, so start from servers without one.

| Item | Supported |
| --- | --- |
| Operating system | Ubuntu 26.04 LTS. The installer refuses other systems unless you choose **Install anyway** in the setup hub (`--allow-untested-system`). |
| Architecture | x86_64. GitLab is available for amd64 only, so the installer refuses other architectures the same way. |
| Topology | One server, or three or more control planes with the high-availability profile (not yet drill-tested on three servers). The number of control planes must be odd (1, 3, 5, ...). |
| Access | A non-root user with `sudo` (passwordless for unattended runs). The installer refuses to run as root. |
| Clock | Synchronized with NTP: certificates and the cluster datastore need accurate time. |
| Tools | `python3`, `git` and `curl`. The setup hub offers to install `python3` and `whiptail` if they are missing. |

Servers you add later need Ubuntu or Debian, a unique name and address, SSH keys, and root or passwordless `sudo`. See [Add servers and turn on high availability](../installation/add-servers.md).

## Server size

These figures are for one server running every platform service plus a few applications. For comparison, a reference installation measured in December 2026 (16 cores, 128 GiB, `large` profile) reserves about 8 CPU cores and 42 GiB of memory for the platform services alone, and uses about 45 GiB on average, applications and CI jobs included; the `standard` profile reserves less.

| Size | CPU | Memory | Disk |
| --- | --- | --- | --- |
| Minimum (the host check passes) | 8 cores | 24 GiB | 100 GiB free under `/var/lib` |
| Recommended | 16 cores | 64 GiB | 500 GB NVMe |

At the minimum, the platform leaves little room for your applications or for rolling updates. On top of your data, keep 30 GiB of disk free for backups and upgrades. The host check fails below 4 cores, 12 GiB of memory or 40 GiB of free disk, and warns between those values and the minimum. Below them, a first installation stops, from the setup hub, an input file or Ansible alike, unless you choose **Install anyway** (`--allow-undersized-host`); reruns on an installed server are not checked.

### Sizing profiles

The installer sizes every service from a profile, which you choose in the setup hub under **Configure → Nodes** (input `SIZING_PROFILE`):

| Profile | For | What changes |
| --- | --- | --- |
| `standard` | The minimum server and up | Each service's own requests, limits and volume sizes; 110 pods per server. |
| `large` | One server with 16 or more threads and 96 GiB or more | Larger GitLab, PostgreSQL, Elasticsearch and Prometheus (metrics kept 30 days instead of 15), more memory for most services, six concurrent CI jobs of up to 4 CPUs and 8 GiB, and 200 pods per server. |

On a first installation, the installer suggests `large` when the server is big enough. Volumes only grow: the installer refuses a profile that would make an existing volume smaller. With several servers, it also checks that the profile still fits after the largest server fails, and stops if it would not.

### Planning headroom

Kubernetes places workloads by what they reserve, not by what they use. Keep reservations below 70 % of the cluster's CPU and memory, make sure everything still fits once the largest server is lost, and keep more than 30 days before any disk fills. The **Capacity Planning** dashboard tracks all three; see [Capacity, sizing and cost reporting](../operations/capacity-and-costs.md).

## Network and ports

### Public access

| Port | Direction | Purpose |
| --- | --- | --- |
| TCP 80 and 443 | Inbound to the first server, from Cloudflare only | Web traffic. The firewall refuses these ports to everyone else. |
| TCP 22 | Inbound to internet-facing servers | SSH administration, with post-quantum key exchange only (OpenSSH 8.5 or later, PuTTY 0.78 or later). |
| Outbound HTTPS | From every server | Container images, Kubernetes and Helm releases, Ubuntu updates and the Cloudflare API. The host check tests that GitHub, Docker Hub and the Helm download site are reachable. |

Ports 80, 443 and 6443 must be free on the first server before installation.

If the server sits behind a router on a local network, forward TCP 80 and 443 to the first server's local address and give the installer your public IPv4 address in the `CLOUDFLARE_ORIGIN_IP` environment variable: export it before you start `./install.sh`, because the input file does not accept it. Rerun the Cloudflare configuration when a dynamic address changes.

With high availability, public traffic arrives through outbound Cloudflare Tunnel connections instead, so the servers need no inbound web port.

### Between servers

Servers talk to each other over a private network. Choose one transport:

| Transport | Use when | You prepare |
| --- | --- | --- |
| OVHcloud vRack | Every server is an eligible OVHcloud dedicated server | An activated vRack, attached interfaces and an unused private subnet with one address per server |
| Tailscale | Servers span providers, locations or unrelated networks | A tailnet and a short-lived personal API token |
| Local network | Every server is on one on-premises network | A fixed private address per server and a trusted network range, ideally a dedicated VLAN |

On that network, control planes exchange the Kubernetes API (TCP 6443) and the cluster datastore (TCP 2379–2380), and all servers exchange Kubernetes and storage traffic. Workers accept SSH only from control planes.

## Domain and DNS

You need a domain whose DNS zone you can hand over to Cloudflare. The installer publishes one host name per service (`gitlab.example.com`, `grafana.example.com` and the others in [the components list](components.md)), issues the origin certificate and turns on DNSSEC.

- Before an unattended installation, delegate the domain's name servers to Cloudflare, turn on DNSSEC for the zone in Cloudflare and publish its DS record at your registrar. The interactive setup pauses and shows the values to enter.
- The zone apex (`example.com` itself) is left alone unless you opt in, so your website can stay where it is.
- Application addresses such as `demo-int.example.com` are covered by the standard wildcard certificate. Nested addresses such as `demo.int.example.com` need Advanced or Custom certificate coverage in Cloudflare, prepared in advance.

## Accounts and tokens

### Cloudflare API token

Create a **User API Token** (it starts with `cfut_`). Account API tokens and the Global API Key are refused. The token needs:

| Scope | Permission |
| --- | --- |
| User | Memberships: Read |
| Zone | Zone: Read and Edit; DNS: Edit; Zone Settings: Edit; SSL and Certificates: Edit; WAF: Edit; Cache Rules: Edit; Transform Rules: Edit; Bot Management: Read and Edit |
| Account | Access: Apps and Policies: Edit; Access: Organizations, Identity Providers, and Groups: Edit; Cloudflare Registrar Domains: Read |

For a new Cloudflare account, scope the zone permissions to all zones of the account: a token limited to one existing zone cannot create the zone. Some features need more:

| Feature | Extra permission |
| --- | --- |
| High-availability public ingress | Account: Cloudflare Tunnel: Edit |
| Outage watch from outside the cluster | Account: Workers Scripts: Edit |
| Website chat by email (Odoo) | Workers Scripts: Edit and Email Routing Rules: Edit |

You also give the email addresses allowed through Cloudflare Access to the administration tools, and a Zero Trust team name (an existing one, or a new one the installer creates).

### Email relay

Platform email (alerts, Keycloak password resets, GitLab notifications, Odoo mail) goes through one SMTP relay that you choose: your mail provider's submission server or a transactional email service. It needs a login, TLS (port 465 with implicit TLS or 587 with STARTTLS), and must accept any sender in your domain, because Odoo sends as its users. Verify the domain at the provider with SPF and DKIM. Without a relay, nobody can reset a forgotten password by email and alerts cannot be emailed. In this release alert notifications are paused in any case: alerts show in Grafana, Prometheus and Alertmanager only. See [Email from the platform and applications](../using/email.md).

### Off-site backup storage

Nightly backups stay on the server unless you add off-site storage, which is strongly recommended. Choose either:

- **S3-compatible storage:** endpoint, bucket, region, access key and secret key.
- **NFS version 3 export** (`host:/path`), such as a provider's backup storage, that admits your server's address.

You also choose a backup repository password of at least 16 characters (12 at the lowest, as an accepted risk). Keep a copy outside the platform: without it, nothing can be restored. See [Backups and restore](../operations/backups-and-restore.md).

### Other inputs

- **A Git repository** for the platform's configuration, reachable over HTTPS, which Argo CD reads.
- **The first administrator's login**, and your company name, which titles the portal.

## Optional pieces

| Piece | Needed for |
| --- | --- |
| GitHub token with admin access to the repositories | Importing repositories and mirroring them both ways |
| Tailscale personal API token | Servers across providers or locations |
| OVHcloud API keys | Attaching new servers to the vRack automatically |
| A syslog receiver over TLS (port 6514 by default) | Forwarding audit events to a security operations centre |
| Servers with a Redfish BMC | Automatic fencing of a failed server in high availability |
| Each server's monthly cost | The cost showback dashboard |

## Learn more

- [Prepare your server, domain and accounts](../installation/prepare.md)
- [Run the installer](../installation/install.md)
- [High availability](../operations/high-availability.md)
- [Capacity, sizing and cost reporting](../operations/capacity-and-costs.md)
- [Ubuntu Server documentation](https://ubuntu.com/server/docs)
- [Cloudflare documentation](https://developers.cloudflare.com/)
- [Tailscale documentation](https://tailscale.com/kb)
