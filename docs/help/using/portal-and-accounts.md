---
title: The portal, sign-in and accounts
description: Use the Swirl Cloud portal, sign in once to every service, give people access through groups, and manage administrators, passwords and passkeys.
order: 1
updated: 2026-12-26
---

Swirl Cloud gives every person one account and one starting page. This page explains what the portal shows, how single sign-on works, how you open services to people through access groups, and how administrator rights, second factors and passwords work. Read it when you add your first colleagues or plan who may administer the platform.

## The portal

The portal at `https://cloud.example.com` is the starting page for everyone. It is titled `<company name> Cloud`, from the organization name you entered at installation, and is built on [Homepage](https://gethomepage.dev/).

What a person sees depends on who they are:

- **Administrators** see the full dashboard: every platform service, the **Cloud IaaS & Sovereign AI** engine tiles (KubeVirt KVM, CDI Golden Images, Kamaji Kubernetes, Cluster API, MetalLB, Kueue, Garage S3, COSI S3 Provisioner, CloudNativePG, ClickHouse Operator, Ollama Sovereign AI, and cert-manager), live Kubernetes status, cluster usage, pod status and the version each application runs. The setup steps the installation still owes, such as exporting the recovery kit, are listed by `./install.sh --status`.
- **Everyone else** sees the production applications, GitLab, Odoo, the help desk and the password manager (which decide access themselves), the services their access groups open, and greyed tiles for the services they could ask for, each linking to an access request email to the first administrator. Nothing else about the platform reaches their browser.

A search box in the header filters the portal's apps and services (click it, or press `/` or Ctrl+K); it does not search the web. The **Docs** link in the header opens this help center. The staff portal page and the sign-in pages appear in English or French, following the browser's language.

Administrators can post a notice about a service, for example before maintenance, with `./install.sh --notice add`. When shown, a notice appears at the top of the portal only to the people who can open that service, in their language and with times in their own time zone. In this release the portal shows no notices and no setup steps: they are recorded, and `--email` still sends notices, but the portal displays them only once `GATE_SHOW_NOTICES` on the `portal-gate` container (in your GitOps repository) is set to `"true"`. See [alerts and incidents](../operations/alerts-and-incidents.md).

## Single sign-on

Every service signs in through [Keycloak](https://www.keycloak.org/documentation), so a person has one username and password for the whole platform.

<img src="../diagrams/request-path.svg" alt="A browser request goes through Cloudflare, the server firewall, which admits only Cloudflare, and Traefik, to the service, which opens only for members of its access group. Keycloak signs people in, directly or through OAuth2 Proxy, and Cloudflare Access asks Keycloak first for administration hosts.">

| How the service signs in | Services |
| --- | --- |
| Directly with Keycloak (OpenID Connect) | GitLab, Grafana, Argo CD, Vault, Kafka UI, Portainer, Odoo |
| Through the platform's sign-in proxy ([OAuth2 Proxy](https://oauth2-proxy.github.io/oauth2-proxy/)) | The portal, DBGate, Kibana, Longhorn, SonarQube |

Administration hosts, including the portal, also sit behind Cloudflare Access, which uses Keycloak as its identity provider. Until the edge follows the access groups, a person's email must also be in the installation input `CLOUDFLARE_ACCESS_ALLOWED_EMAILS` (space-separated) before they can reach those hosts.

Keycloak's brute-force protection temporarily locks out repeated failed sign-ins. At their first sign-in, a person accepts the IT charter, and Keycloak records when; replace the default short charter with your company's own policy.

## People and access groups

Create people in the Keycloak administration console at `https://keycloak.example.com/auth/admin/master/console/`, in your organization's realm. **A new account opens nothing.** A person who is not an administrator opens a service only as a member of that service's access group. Add them under **Groups**; the change applies at their next sign-in, or within an hour for services behind the sign-in proxy.

| Group | Opens | With |
| --- | --- | --- |
| `access-portal` | The portal | Their own services; give it to every member of staff |
| `access-cloud-console` | Cloud Console (`https://cloud.example.com/console/`) | Self-service VMs, DBaaS, Kubernetes, S3 buckets, AI Studio, and project ops |
| `access-environments` | The `int` and `uat` applications on the portal | The links only; each application decides who signs in |
| `access-grafana` | Grafana | Viewer on every dashboard |
| `access-argocd` | Argo CD | Read-only on every application |
| `access-kubernetes-read` | The Kubernetes API with `kubectl` | Read everything except Secrets |
| `access-mailpit` | The test mail catcher | Read and delete caught messages |
| `platform-readers` | The read-only profile (below) | Read-only everywhere it reaches |

Every other tool admits administrators only. GitLab creates a blocked account at a person's first sign-in: approve it under **Admin > Users**. Staff ask for help and for access in the IT help desk at `https://support.example.com` (see [Odoo and company services](business-apps.md)).

### Read-only profile

Members of `platform-readers` see the platform without changing it: Grafana as Viewer, Argo CD without sync or delete, the Kubernetes API without Secrets, writes or exec, Kafka UI and Kibana read-only, GitLab as Reporter (no push, merge or deployment), and the `int` and `uat` applications. Vault, Portainer, DBGate, Longhorn, Mailpit and the Keycloak console stay closed. Give members `access-portal` too.

The platform's test account `readonly-test` holds this profile. Sign in once as that account, then run `./install.sh --verify-profile`: it asks each service what the account may do and fails when anything differs from the profile.

## Administrators

Members of `platform-admins` are administrators in every service, from Keycloak, GitLab, Vault and Argo CD to Odoo, SonarQube, Kibana and the Kubernetes cluster itself.

Keep permanent membership to a small number of break-glass accounts. `./install.sh --status` warns while `platform-admins` has only one enabled member, and the security detection job raises `NewPlatformAdministrator` whenever someone joins the group.

### Time-limited administration

Instead of permanent membership, grant administrator rights for a few hours, with a reason and an approver who is not the person themselves:

```bash
./install.sh --admin-access grant --user alice --hours 4 \
  --reason "INC-42: restore the billing database" --approved-by bob
./install.sh --admin-access list
./install.sh --admin-access revoke --user alice
```

Grants last 1 to 24 hours and are recorded in Elasticsearch. The membership is removed automatically within five minutes of expiry. Members you add directly in Keycloak are never removed automatically.

Contractors, interns and auditors get access with an end date the same way. Grant a service group until a date at most a year away, or give a guest account an end date and a sponsor among the staff:

```bash
./install.sh --admin-access grant-role --user carol --group access-grafana \
  --until 2027-03-31 --reason "Yearly security audit" --approved-by bob
./install.sh --admin-access guest --user dave --until 2027-01-31 \
  --sponsor bob --reason "Data migration contract"
```

Access ends at the end of that day (UTC): the role is removed, or the guest account is disabled and its sessions ended. A week before a grant longer than a week ends, the alert `TimedAccessEndingSoon` names the person and the sponsor, and with [platform mail](email.md) configured both get an email warning in English and French.

## Second factor and passkeys

A second factor is optional. People add an authenticator app in the Keycloak account console under **Account security > Signing in**. For administrators:

```bash
./install.sh --admin-mfa status    # who has an authenticator app, security key or passkey
./install.sh --admin-mfa require   # ask the others to set one up at next sign-in
```

Rerun `require` after adding administrators. Passkeys are enabled: a person who registers one under **Account security > Signing in > Passkey** signs in from the usual page without a password. Register a second passkey or keep the password as a way back; an administrator can remove a lost passkey from the user's **Credentials** in the Keycloak console.

## Passwords

Passwords need at least 12 characters. In your organization's realm they also need a digit, a symbol, upper and lower case, and must differ from the username. Rules like these are met by "Password2026!", so both realms also refuse a generated list of about 36,000 predictable passwords (common words, seasons, months, city and company names and keyboard walks followed by a year and a symbol, in English and French). Keycloak checks a password when it is set or changed.

People change their password in the account console. With [platform mail](email.md) configured, **Forgot password?** on the sign-in page sends a reset link.

For machine credentials, `./install.sh --credential-age` lists every secret in Vault with its last change, oldest first, and fails when one is older than `--max-age-days` (365 by default). The same ages appear in Grafana's **Compliance Evidence** dashboard.

## Password manager

Vaultwarden at `https://passwords.example.com` keeps staff passwords for outside services and works with the official Bitwarden browser, desktop and mobile apps. Machine secrets stay in Vault.

1. Open `https://passwords.example.com`, or in a Bitwarden app choose **Self-hosted** and enter that address.
2. Choose **Use single sign-on**. The SSO identifier can be any word.
3. Sign in through the usual page, then choose a **master password**. It encrypts the vault on the device and never reaches the server: nobody, administrators included, can recover it.

Only the platform's first administrator creates organizations (for example the company) and their collections; members see the collections they are given. Sign-ups and password hints are off. A lost master password cannot be reset, so ask each person to set up **Emergency access** or keep an encrypted export, and keep company logins in an organization collection so they survive a person leaving.

## Learn more

- [Using the Cloud Console and Diagnostics Hub](cloud-console.md)
- [Console: IAM, secrets, webhooks, apps and AI](console-iam-secrets-and-apps.md)
- [Odoo and company services](business-apps.md)
- [Security and compliance](../operations/security.md)
- [First steps after installation](../installation/first-steps.md)
- [Keycloak documentation](https://www.keycloak.org/documentation)
- [Homepage documentation](https://gethomepage.dev/)
- [Vaultwarden wiki](https://github.com/dani-garcia/vaultwarden/wiki)
