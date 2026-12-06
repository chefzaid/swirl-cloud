# Platform Mail

The platform sends email through one SMTP relay you choose: your mail provider's
submission server or a transactional email service. It is off until configured
([ADR 0029](../adr/0029-platform-transactional-mail.md)).

| Service | Sends |
| --- | --- |
| Alertmanager | Critical and warning alerts and their resolution. Paused since 2026-10-11 (see [Alert email](#alert-email)). |
| Keycloak | Password reset and email verification for the organization realm. |
| GitLab | Notifications such as failed pipelines, merge requests and invitations. |
| Odoo | Quotes, invoices and other messages through its "Platform mail" outgoing server. |

Grafana has no mail server: users sign in through Keycloak and alerts go through
Alertmanager.

## Current providers

This installation sends through [Resend](https://resend.com) and hosts no
mailbox. Cloudflare Email Routing receives the domain's incoming mail and
forwards it to existing mailboxes; `chat@` goes to the
[website chat Email Worker](odoo-website.md) instead. Both have a tile in
Homepage's Corporate group, for administrators.

Both are to be replaced with Exchange or mailcow once an LDAP need is warranted:
the mail service is chosen together with the directory
([proposed ADRs](../architecture.md#proposed-adrs-for-roadmap-work)).

## Choose a relay

The relay needs a login, TLS (implicit TLS, usually port 465, or STARTTLS, usually
587) and must accept any sender in the sender's domain, because Odoo sends as its
users' addresses. Verify that domain at the provider (SPF and DKIM) to avoid spam
filtering.

The relay sees alert text, account emails and Odoo messages; list it among your
[external services](external-services.md). Its sending limits are shared with
anything else on the same account, such as a website contact form.

## Configure

During installation, answer the **Email** section of the setup hub or set these
inputs. The installer configures the relay right after Vault starts, so every
service starts with it.

| Input | Meaning |
| --- | --- |
| `CONFIGURE_PLATFORM_MAIL` | `true` to configure the relay. |
| `PLATFORM_MAIL_HOST` | Relay host, such as `smtp.example.com`. |
| `PLATFORM_MAIL_TLS` | `ssl` (implicit TLS, default) or `starttls`. |
| `PLATFORM_MAIL_PORT` | Default 465 for `ssl`, 587 for `starttls`. |
| `PLATFORM_MAIL_USERNAME`, `PLATFORM_MAIL_PASSWORD` | Relay login. The password can come from a protected file (`PLATFORM_MAIL_PASSWORD_FILE`). |
| `PLATFORM_MAIL_FROM` | Sender address; default `cloud@<public domain>`. |
| `PLATFORM_MAIL_FROM_NAME` | Sender name; default `<organization> Cloud`. |
| `PLATFORM_MAIL_ALERT_TO` | Comma-separated alert recipients; default the platform administrator's email. |

On an installed platform, run the configurator on a control plane. The password
comes from stdin (`--password-stdin`) or an owner-only file (`--password-file`),
never the command line:

```bash
printf '%s\n' "$RELAY_PASSWORD" | scripts/configure-platform-mail.py \
  --host smtp.example.com --username apikey --password-stdin \
  --from cloud@example.com --alert-to ops@example.com --test-to you@example.com
```

Flags mirror the inputs (`--port`, `--tls`, `--from-name`). After checking the
relay's certificate, login and sender, it:

1. stores the settings in Vault `infra/smtp` (no further change if identical);
2. sends the test message to `--test-to`;
3. refreshes the `platform-mail` and `alertmanager-config` Secrets from Vault;
4. validates the Alertmanager configuration with `amtool` and restarts Alertmanager;
5. syncs the platform Application, whose Keycloak reconciliation sets the realm's
   mail server;
6. lists GitLab and Odoo, which read the settings at start. Restart them in a quiet
   period (GitLab is down for several minutes) or pass `--restart-services`.

`--refresh` repeats steps 3 to 6 when Vault is unchanged, e.g. after an interrupted
run.

## Alert email

Alert notifications are paused since 2026-10-11: Alertmanager routes every alert to
its `paused` receiver, which sends nothing, so neither GitLab nor email receives
alerts. The `gitlab` and `email` receivers stay defined; restoring their routes
needs the owner's approval ([TODO](../../TODO.md)).

Once restored, every alert reaches GitLab's **Monitor → Alerts**. With platform mail
on, `critical` and `warning` alerts are also emailed: one message per alert name,
sent a minute after the first alert, batched every 15 minutes while it changes,
repeated daily while it fires, then a resolution message.
`AlertNotificationsFailing` fires when every notification through one receiver
failed for an hour; it still reaches the other receiver. Alertmanager stops with the
cluster, so the [outage watch](service-levels.md#outage-watch) checks public
endpoints from outside and mails through the same relay.

## Installation report

At the end of each installation, after the verification report passes,
[`send-install-report.py`](../../scripts/send-install-report.py) emails it to the
alert recipients with a link to every service: the portal first, then the
platform, corporate and application hosts from their Ingresses. Nothing is sent
while platform mail is off; a relay error only prints a warning, and
`./install.sh --status` prints the report again.

## Verify

- **Relay:** `--test-to` sends a message with the stored settings.
- **Alerts** (only once alert routes are restored): post a test alert that ends after
  five minutes. The email arrives about a minute later, the resolution within 15
  minutes.

  ```bash
  kubectl -n infra exec deploy/alertmanager -- amtool alert add PlatformMailTest \
    severity=warning --annotation='summary="Platform mail test"' \
    --end="$(date -u -d '+5 minutes' +%Y-%m-%dT%H:%M:%SZ)" \
    --alertmanager.url=http://127.0.0.1:9093
  ```

- **Keycloak:** **Forgot password?** on the sign-in page, or **Test connection**
  under **Realm settings → Email** (mails the signed-in administrator, who needs an
  email address).
- **GitLab:**

  ```bash
  kubectl -n infra exec deploy/gitlab -- gitlab-rails runner \
    "Notify.test_email('you@example.com', 'GitLab mail test', 'GitLab can send email.').deliver_now"
  ```

- **Odoo:** **Settings → Technical → Outgoing Mail Servers → Platform mail → Test
  Connection**. A more specific server, such as a website's, keeps precedence for
  its sender domain.

## Change or turn off

To rotate the password or change provider, rerun the configurator with the new
values, then restart GitLab and Odoo. To turn mail off:

```bash
scripts/configure-platform-mail.py --disable
```

This removes the stored password, clears the Keycloak realm's mail server and leaves
Alertmanager without an email target. GitLab stops sending and Odoo archives its
"Platform mail" server at their next restart. Revoke the password or key at the
provider too.

## Non-production mail

Applications in `int` and `uat` must not send to real people. They use the mail
catcher instead of the relay:

| Setting | Value |
| --- | --- |
| SMTP host | `mailpit.<internal zone>` (for example `mailpit.example.internal`) |
| Port | `1025`, no TLS |
| Login | Any; use the environment's name (`int`, `uat`) as the user so messages are tagged with it |

Mailpit accepts every message for any recipient and forwards nothing. Read them at
`https://cloud.<your-domain>/mailpit/`, as an administrator or a member of
`access-mailpit` ([access groups](../security.md#access-groups)); the newest
5 000 are kept, for seven days at most, and are lost when the pod restarts.
Production keeps the relay. It makes no outside calls: its version check is off
and it blocks remote styles and fonts in messages. Only environments other than `prod` reach its SMTP port: their own outbound
policy (`application-connectivity`) and Mailpit's inbound one
([ingress into `infra`](../security.md#ingress-into-infra)) both admit 1025.

## Application mail

Production applications send through the platform's own relay, `mail-relay` in
`infra` (Postfix), never with the platform's provider login (owner's decision,
2026-11-29). Each application that declares `"mail": true` in its
[onboarding contract](application-onboarding.md#shared-platform-contract-version-2)
gets one login, and that login may send only as `<application>@<your domain>`:
Postfix refuses any other sender address, and any client that has not signed in.
The relay forwards to the provider configured above, over TLS.

Onboarding writes the settings to Vault `apps/<app>/<env>/mail`:

| Field | `prod` | `int`, `uat` |
| --- | --- | --- |
| `host` | `mail-relay.<internal zone>` | `mailpit.<internal zone>` |
| `port` | `587` | `1025` |
| `tls` | `none` (inside the cluster, like Kafka's listener) | `none` |
| `username`, `password` | the application's own login | the environment's name, no password |
| `from_address` | `<application>@<your domain>` | the same, so messages look alike |

So the application reads the same keys in every environment and never needs to
know which is real. Only the production `apps` namespace reaches the relay
(NetworkPolicy), and the relay reaches only the provider's ports 465 and 587.
The logins live in Vault and in the Secret `infra/mail-relay-users`, which
`scripts/configure-application-data.py` maintains; adding a login restarts the
relay. A message refused by the provider stays in the relay's queue until it is
delivered or expires, and the queue is lost if the pod restarts. The relay waits,
doing nothing, while platform mail is off.


Vault `infra/smtp` is the source. External Secrets copies it into the
`platform-mail` Secrets in `infra` and `corp` and the rendered `alertmanager-config`
Secret; the [outage watch](service-levels.md#outage-watch) holds it as a Cloudflare
Worker secret. Keycloak stores it in realm settings, GitLab in its generated
configuration on the `gitlab-data` volume and Odoo in its database, so the nightly
archive holds it in the Vault snapshot and database dumps. If any copy is exposed,
rotate it at the provider and rerun the configurator.

## Troubleshooting

| Message | Cause |
| --- | --- |
| `refused the username or password` | Wrong login, a revoked key, or a key without sending permission. |
| `could not be reached` | Wrong host or port, or outbound traffic to the relay is blocked. |
| `certificate check failed` | The host name does not match the relay's certificate, or `ssl` was used on a STARTTLS port. |
| `does not offer STARTTLS` | Use `--tls ssl` or the provider's STARTTLS port. |
| `refused ... as the sender` | Verify the sender's domain at the provider or use an allowed address. |
| No alert email | Alert notifications are [paused](#alert-email). Once restored: check the severity (only `critical` and `warning`), Alertmanager's logs and [AlertNotificationsFailing](alert-runbooks.md#alertnotificationsfailing). |

## Related Guides

- [Alert runbooks](alert-runbooks.md)
- [External services](external-services.md)
- [Security reference](../security.md)
- [Operations runbook](../operations.md)
