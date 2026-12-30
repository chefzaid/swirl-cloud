---
title: Email from the platform and applications
description: Configure the SMTP relay for platform mail, send production mail from applications, and catch test mail from int and uat environments.
order: 4
updated: 2026-12-06
---

Swirl Cloud sends email for password resets, GitLab notifications and Odoo, and lets your applications send mail too. This page explains how to connect the platform to a mail provider, how production applications send mail safely, and how test environments catch every message so nothing reaches a real person. You need it at installation, when you change mail provider, and when an application starts sending email.

## How platform mail works

The platform sends through **one SMTP relay you choose**: your mail provider's submission server or a transactional email service. Swirl Cloud hosts no mailboxes. Mail is off until you configure it.

| Service | Sends |
| --- | --- |
| Alertmanager | Nothing in this release: alert notifications are paused (see below) |
| Keycloak | Password resets and email verification |
| GitLab | Notifications such as failed pipelines, merge requests and invitations |
| Odoo | Quotes, invoices and other messages, through its "Platform mail" outgoing server |
| Installer | The installation report, with a link to every service |

In this release, alert notifications are paused: alerts show in Grafana, Prometheus and Alertmanager, but nothing is sent, by email or otherwise. Grafana has no mail server of its own: people sign in through Keycloak. Administrators can also email maintenance notices to the people who use a service (`./install.sh --notice add ... --email`).

## Choose a relay and prepare your domain

The relay needs:

- a login (username and password or API key);
- TLS, either implicit TLS (usually port 465) or STARTTLS (usually 587);
- permission to send as **any address in your domain**, because Odoo sends as its users' addresses.

At your provider, verify the sending domain with the SPF and DKIM records it gives you, then add those records to your DNS zone; without them, messages are likely to land in spam. When it publishes application hostnames, the platform's DNS automation keeps unrelated MX and TXT records, so your mail records stay in place.

The relay sees account emails, GitLab notifications and Odoo messages, so list it among the external services your company uses. Its sending limits are shared with anything else on the same provider account, such as a website contact form.

## Configure platform mail

During installation, answer the **Email** section of the setup hub, or set these inputs for an unattended run:

| Input | Meaning |
| --- | --- |
| `CONFIGURE_PLATFORM_MAIL` | `true` to configure the relay |
| `PLATFORM_MAIL_HOST` | Relay host, such as `smtp.example.com` |
| `PLATFORM_MAIL_TLS` | `ssl` (implicit TLS, default) or `starttls` |
| `PLATFORM_MAIL_PORT` | Default 465 for `ssl`, 587 for `starttls` |
| `PLATFORM_MAIL_USERNAME`, `PLATFORM_MAIL_PASSWORD` | Relay login; the password can come from a protected file (`PLATFORM_MAIL_PASSWORD_FILE`) |
| `PLATFORM_MAIL_FROM` | Sender address; default `cloud@<your-domain>` |
| `PLATFORM_MAIL_FROM_NAME` | Sender name; default `<organization> Cloud` |
| `PLATFORM_MAIL_ALERT_TO` | Comma-separated alert recipients; default the administrator's email |

On an installed platform, run the configurator on a control plane. Pass the password on standard input or in an owner-only file, never on the command line:

```bash
printf '%s\n' "$RELAY_PASSWORD" | scripts/configure-platform-mail.py \
  --host smtp.example.com --username apikey --password-stdin \
  --from cloud@example.com --alert-to ops@example.com --test-to you@example.com
```

It checks the relay's certificate, login and sender, stores the settings in Vault, sends a test message to `--test-to`, updates Alertmanager and Keycloak, and lists GitLab and Odoo, which read the settings only when they start. Restart them in a quiet period (GitLab is down for several minutes) or add `--restart-services`. `--refresh` repeats the update steps when the stored settings are unchanged, for example after an interrupted run.

## Check that each service sends

- **Relay:** `--test-to` sends a message with the stored settings.
- **Keycloak:** use **Forgot password?** on the sign-in page, or **Test connection** under **Realm settings > Email**.
- **GitLab:**

  ```bash
  kubectl -n infra exec deploy/gitlab -- gitlab-rails runner \
    "Notify.test_email('you@example.com', 'GitLab mail test', 'GitLab can send email.').deliver_now"
  ```

- **Odoo:** **Settings > Technical > Outgoing Mail Servers > Platform mail > Test Connection**. A more specific server, such as one for a website's domain, keeps precedence for its sender domain.

## Mail from production applications

Production applications never use the provider login. They send through the platform's own relay, a Postfix server in the platform namespace that forwards to your provider over TLS. Add `"mail": true` to the `deployment` block of the application's [onboarding contract](deploy-an-application.md#the-onboarding-contract). Onboarding then gives the application one login on the relay, and that login may send **only as `<application>@<your-domain>`**: the relay refuses any other sender address and any client that has not signed in.

Onboarding writes the settings to Vault at `apps/<app>/<env>/mail`, with the same keys in every environment:

| Field | `prod` | `int`, `uat` |
| --- | --- | --- |
| `host` | `mail-relay.<internal zone>` | `mailpit.<internal zone>` |
| `port` | `587` | `1025` |
| `tls` | `none` (inside the cluster) | `none` |
| `username`, `password` | The application's own login | The environment's name, no password |
| `from_address` | `<application>@<your-domain>` | The same, so messages look alike |

Your application reads these keys the same way everywhere and never needs to know which environment is real. Only the production namespace reaches the relay. A message the provider refuses stays in the relay's queue until it is delivered or expires; the queue is lost if the relay restarts. While platform mail is off, the relay waits and sends nothing.

## Test mail in int and uat

Applications in `int` and `uat` must not email real people, so they send to [Mailpit](https://mailpit.axllent.org/docs/), a mail catcher, instead of the relay:

| Setting | Value |
| --- | --- |
| SMTP host | `mailpit.<internal zone>` |
| Port | `1025`, no TLS |
| Login | Any; use the environment's name (`int`, `uat`) as the user to tag messages |

Mailpit accepts every message for any recipient and forwards nothing. Read caught messages at `https://cloud.example.com/mailpit/`, as an administrator or a member of the `access-mailpit` group. It keeps the newest 5,000 messages for seven days at most, and loses them when it restarts. It makes no outside calls and blocks remote styles and fonts in messages. Production environments cannot reach it.

## Change or turn off mail

To rotate the password or change provider, rerun the configurator with the new values, then restart GitLab and Odoo. To turn mail off:

```bash
scripts/configure-platform-mail.py --disable
```

This removes the stored password, clears Keycloak's mail server and leaves Alertmanager without an email target. GitLab stops sending and Odoo archives its "Platform mail" server at their next restart. Revoke the password or key at your provider too. If any copy of the password is exposed, rotate it at the provider and rerun the configurator.

## Troubleshooting

| Message | Cause |
| --- | --- |
| `refused the username or password` | Wrong login, a revoked key, or a key without sending permission |
| `could not be reached` | Wrong host or port, or outbound traffic to the relay is blocked |
| `certificate check failed` | The host name does not match the relay's certificate, or `ssl` was used on a STARTTLS port |
| `does not offer STARTTLS` | Use `--tls ssl` or the provider's STARTTLS port |
| `refused ... as the sender` | Verify the sender's domain at the provider or use an allowed address |

No alert arrives by email in this release: alert notifications are paused, so check firing alerts in Grafana instead (see [alerts](monitoring-and-logs.md#alerts)).

## Learn more

- [Dashboards, alerts, logs and traces](monitoring-and-logs.md)
- [Deploy an application](deploy-an-application.md)
- [Alerts and incidents](../operations/alerts-and-incidents.md)
- [Mailpit documentation](https://mailpit.axllent.org/docs/)
- [Keycloak documentation](https://www.keycloak.org/documentation)
- [Odoo documentation](https://www.odoo.com/documentation/)
