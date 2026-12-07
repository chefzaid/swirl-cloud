---
title: Prepare your server, domain and accounts
description: Set up the first server, move your domain to Cloudflare, create the API token, and gather the mail, backup and identity details the installer asks for.
order: 1
updated: 2026-12-06
---

Swirl Cloud installs from one command on one server, but the installer needs a few things that only you can arrange: a fresh server, a domain managed by Cloudflare, a scoped Cloudflare API token, and, ideally, an email relay and off-site backup storage. This page walks through each of them and ends with a checklist. Start early: switching nameservers at your registrar can take time to propagate.

## Choose the first server

The first server becomes the first *control plane*: it runs the Kubernetes API and, until you add more servers, every platform service. Swirl Cloud installs its own Kubernetes (a lightweight, CNCF-certified distribution at a pinned version), so start from a fresh operating system. It does not adopt an existing cluster.

| Item | Supported |
| --- | --- |
| Operating system | Ubuntu LTS, tested on Ubuntu 26.04 LTS. The setup hub warns on other distributions. |
| Architecture | x86_64. GitLab is available for amd64 only; aarch64 passes the host check but is untested. |
| Topology | One server, or three or more control planes with the high-availability profile, not yet drill-tested on three servers ([add servers](add-servers.md)). |

| Size | CPU | Memory | Disk |
| --- | --- | --- | --- |
| Minimum (the host check passes) | 8 cores | 24 GiB | 100 GiB free |
| Recommended | 16 cores | 64 GiB | 500 GB NVMe |

The platform services alone reserve a large share of a minimum server (about 8 cores and 42 GiB on a reference installation with the `large` profile), so the minimum leaves little room for your applications. Keep 30 GiB of free disk for backups and upgrades on top of your data. A server with 16 or more threads and 96 GiB or more can use the `large` sizing profile, which gives GitLab, CI jobs, databases and logging more room. See [capacity and sizing](../operations/capacity-and-costs.md).

## Set up the server

1. Install Ubuntu LTS.
2. Create a regular user with `sudo` rights. The installer refuses to run as `root`. For unattended installations, give the user passwordless `sudo`; otherwise the installer asks for your password when it starts.
3. Make sure the clock is synchronized with NTP. Certificates and the cluster database need accurate time.
4. Install `git`, `curl` and `python3` if they are missing. The setup hub offers to install `python3` and `whiptail` itself.
5. Leave ports 80, 443 and 6443 free, and allow outbound HTTPS. The installer downloads from GitHub, Docker Hub and other container registries, the Kubernetes installer's download site, `get.helm.sh`, the Helm chart repositories, the Ubuntu archives and, on internet-exposed servers, the CrowdSec package repository.
6. Check that you have a way in that does not depend on SSH, such as your provider's console, KVM or rescue mode. You need it if a firewall or network change locks you out.

> **Warning:** On an internet-exposed server, the installer hardens SSH. Root login is disabled, authentication attempts are limited, Fail2ban and CrowdSec ban addresses that fail repeatedly, and only hybrid post-quantum key exchange is accepted. Only the user who runs the installer can sign in over SSH afterwards, so install as the account you will administer the server with. Use OpenSSH 8.5 or later, or PuTTY 0.78 or later, before you install, or your client will no longer connect.

### Internet-exposed or local

The installer asks whether the server is **internet**-exposed (the default) or **local**:

- **Internet:** public traffic reaches the server only through Cloudflare. The installer applies the UFW firewall, Fail2ban, CrowdSec, Lynis and SSH hardening, and configures Cloudflare DNS, TLS and Access by default.
- **Local:** for a server reachable only from your own network. The installer applies UFW and Lynis, skips Fail2ban, CrowdSec and Cloudflare, and creates a self-signed wildcard certificate for your domain.

If an internet-exposed server sits behind a NAT router, forward TCP 80 and 443 on the router to the server's LAN address, and give the router's public IPv4 address to the installer in the `CLOUDFLARE_ORIGIN_IP` environment variable. If that address is dynamic, rerun the Cloudflare configurator (`./scripts/configure-cloudflare.sh --origin-ip <new-address>`) whenever it changes.

## Move your domain to Cloudflare

Swirl Cloud publishes its services as subdomains of one public base domain, for example `cloud.example.com` (the portal), `gitlab.example.com`, `registry.example.com`, `keycloak.example.com` and `grafana.example.com`. That domain must be a Cloudflare zone, because Cloudflare provides the public DNS, edge TLS, firewall rules and the Access sign-in gate in front of administration tools.

The installer creates records only for its own hostnames, plus one unproxied administration record for the server (`node-01` by default). It leaves the zone apex and `www` to your website unless you choose otherwise.

You can prepare the zone in one of two ways:

- **Before installing (required for unattended runs):** add the domain to your Cloudflare account, replace the nameservers at your registrar with the two Cloudflare gives you, turn on DNSSEC for the zone in Cloudflare, and publish its DS record at your registrar.
- **During an interactive installation:** the installer creates the zone if it does not exist, then pauses and shows the nameservers and the DS record to enter at your registrar. It continues once public DNS shows them. If the change has not propagated yet, rerun the installer later.

Before you switch nameservers, make sure the Cloudflare zone already contains the records you rely on today, such as your website and your mail (MX) records.

Administration hosts are protected by Cloudflare Access, which needs a Zero Trust organization ("team"). If your account already has one, note its team label, the first part of `<team>.cloudflareaccess.com`. Otherwise the installer creates one named `swirl-cloud-<your-domain-with-hyphens>`.

## Create the Cloudflare API token

The installer accepts only a **User API Token**, whose value starts with `cfut_`. It rejects Account API Tokens (`cfat_`) and the Global API Key (`cfk_`). Create a custom token at `dash.cloudflare.com/profile/api-tokens` with these permissions:

| Scope | Permission | Access |
| --- | --- | --- |
| User | Memberships | Read |
| Zone | Zone | Read and Edit |
| Zone | DNS | Edit |
| Zone | Zone Settings | Edit |
| Zone | SSL and Certificates | Edit |
| Zone | WAF | Edit |
| Zone | Cache Rules | Edit |
| Zone | Transform Rules | Edit |
| Zone | Bot Management | Read and Edit |
| Account | Access: Apps and Policies | Edit |
| Account | Access: Organizations, Identity Providers, and Groups | Edit |
| Account | Cloudflare Registrar Domains | Read |

If the zone does not exist yet, scope the zone permissions to **all zones** in the account: a token limited to one existing zone cannot create it. Some features need more:

| Feature | Extra permission |
| --- | --- |
| High-availability public ingress (Cloudflare Tunnel) | Account: Cloudflare Tunnel Edit |
| Outage watch (a Cloudflare Worker that checks your public endpoints from outside; optional, deployed by an administrator once Cloudflare and platform email are configured) | Account: Workers Scripts Edit |
| Website chat by email for the Odoo website | Workers Scripts Edit and Email Routing Rules Edit |

If the token sees several Cloudflare accounts, also note the account ID. See the [Cloudflare documentation](https://developers.cloudflare.com/) for creating tokens.

## Choose an email relay

Platform email is optional but strongly recommended. Without it, Keycloak cannot send password resets, GitLab and Odoo cannot send notifications, alerts cannot be emailed, and the status report keeps a warning. The platform sends through one SMTP relay you choose: your mail provider's submission server or a transactional email service. The relay must:

- accept a login and TLS: implicit TLS (`ssl`, usually port 465) or `starttls` (usually port 587);
- accept any sender address in your domain, because Odoo sends as its users;
- have your domain verified with SPF and DKIM, so messages are not filtered as spam.

Note the host, TLS mode, port, username and password or API key. Optionally choose the sender address (default `cloud@example.com`), the sender name (default `<company name> Cloud`) and the alert recipients (default: the platform administrator's email). See [Email from the platform](../using/email.md).

## Prepare off-site backup storage

The platform writes a recovery archive every night on the server. To survive the loss of the server, add an encrypted off-site copy. Archives are encrypted with restic before they leave the server, and volume backups through an encrypting gateway, both with the backup password you choose. Choose one:

- **S3-compatible object storage:** an HTTPS endpoint, a region, a private bucket, an access key ID and a secret access key.
- **NFS version 3 export:** given as `host:/path`, for example a hosting provider's backup storage. The provider's access list must allow your server's address.

Also choose a backup encryption password of at least 16 characters, and keep a copy outside the platform: restores need it. By default the archive runs daily at 02:15 UTC and volume backups at 03:15 UTC; both are adjustable. See [Backups and restore](../operations/backups-and-restore.md).

## Collect the information the installer asks for

| Information | Example | Notes |
| --- | --- | --- |
| Company or organization name | `Example Company` | The portal is titled "Example Company Cloud". Can be changed later. |
| Public base domain | `example.com` | Fixed after installation: changing it is a migration. |
| GitOps repository URL | `https://git.example.com/example/swirl-cloud.git` | An HTTP(S) `.git` URL of your copy of the Swirl Cloud repository that Argo CD can read. Express setup suggests the checkout's GitHub remote. |
| Server exposure | `internet` or `local` | See above. |
| Administrator login | `platform-admin` or an email address | 3 to 128 characters: letters, digits, dot, underscore and hyphen, or a valid email address. A plain username gets the email `<login>@example.com`. |
| Administrator password | | At least 12 characters with lowercase, uppercase, a digit and a symbol, different from the login. Predictable passwords such as a word, a year and a symbol are refused. The hub can generate one. |
| Emails allowed into administration tools | `admin@example.com` | Cloudflare Access admits only these. Include the administrator's email. |
| Cloudflare token and, if any, team label and account ID | `cfut_...` | See above. |
| Email relay details | `smtp.example.com` | Optional. |
| Backup storage and encryption password | | Optional, recommended. |
| Additional servers | | Optional; see [Add servers](add-servers.md). |
| GitHub username, fine-grained token and repositories | | Optional, to import applications during installation ([bring your applications](../migration/bring-your-applications.md)). |
| Monthly server cost and currency | `89.90`, `EUR` | Optional, for [cost reporting](../operations/capacity-and-costs.md). |

The organization identifier, the single sign-on realm and the GitLab group path default to the first label of your domain (`example`). Like the domain, they should not change after installation, so set them now in advanced setup if you want different values.

## Express or advanced setup

The setup hub offers two ways to answer:

- **Express** asks only what a default installation needs: company name and domain, GitOps URL, exposure, administrator login and password, and, for internet-exposed servers, the Cloudflare token and Access emails. It then offers the optional parts: more servers, off-site backups, platform email and GitHub repositories.
- **Advanced** walks every input by section (Identity, Repositories, Exposure and scope, Nodes, Storage, Components, Backups, Email, Public access, Administrators) and asks only those that apply to your answers. Use it to change the identifiers above, choose the scope (`apps`, the default, also installs Odoo and the IT help desk; `infra` omits them), pick a sizing or storage profile, skip components, change the backup schedule or adjust the Cloudflare settings (all security features are on by default).

You can start with express and refine any answer under advanced later. Every secret can also come from a protected file instead of being typed: one line, owned by you or `root`, mode `600`.

## Checklist

- [ ] Fresh Ubuntu LTS server, x86_64, at least 8 cores, 24 GiB memory and 100 GiB free disk.
- [ ] Regular user with `sudo` (passwordless for unattended runs); clock synchronized.
- [ ] Console or rescue access tested; SSH client recent enough for post-quantum key exchange.
- [ ] Ports 80, 443 and 6443 free; outbound HTTPS allowed.
- [ ] Domain added to Cloudflare, or ready to change nameservers and DNSSEC during installation.
- [ ] Cloudflare User API Token (`cfut_`) with the permissions above.
- [ ] Email relay host, port, TLS mode, login, sender domain verified.
- [ ] Off-site backup storage and a 16+ character encryption password stored safely.
- [ ] Company name, domain, GitOps URL, administrator login and password, Access emails.
- [ ] Decision: express or advanced, internet or local, `apps` or `infra`.

## Learn more

- [Requirements](../getting-started/requirements.md)
- [Run the installer](install.md)
- [Add servers and turn on high availability](add-servers.md)
- [Security and compliance](../operations/security.md)
- [Cloudflare documentation](https://developers.cloudflare.com/)
- [Ubuntu Server documentation](https://ubuntu.com/server/docs)
