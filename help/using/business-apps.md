---
title: Odoo and company services
description: Use the company services that come with Swirl Cloud, including Odoo with website CRM and live chat, the IT help desk and the password manager.
order: 6
updated: 2026-12-06
---

Besides the platform for your developers, Swirl Cloud runs a few services for the whole company: Odoo for business management, an IT help desk and a password manager. All of them sign in through the same accounts as the rest of the platform. This page explains what each one does, how the company website connects to Odoo for leads and live chat, and what the platform manages for you.

## What is included

| Service | Address | For |
| --- | --- | --- |
| [Odoo](https://www.odoo.com/documentation/) 19 | `https://odoo.example.com` | ERP and CRM: sales, invoicing, accounting, website leads and live chat |
| IT help desk (Zammad) | `https://support.example.com` | Staff tickets for help and access requests |
| Password manager (Vaultwarden) | `https://passwords.example.com` | Staff passwords for outside services |

Odoo and the help desk are installed with the default installation scope, `INSTALL_SCOPE=apps`, in their own `corp` namespace, separate from the platform services and your applications. Choose `infra` at installation to leave them out. All three appear on the [portal](portal-and-accounts.md#the-portal) for signed-in staff.

## Odoo

Odoo is deployed and managed by the platform from Git, like any platform service. People sign in through Keycloak with their usual account; members of `platform-admins` are Odoo settings administrators, and Odoo decides what everyone else may do. Each user can turn on **Dark Mode** from the user menu; the choice is saved with their account.

What the platform sets up for you:

- **Single sign-on** through a managed Odoo add-on.
- **Outgoing mail** through a "Platform mail" outgoing server, once [platform mail](email.md) is configured. A more specific server, such as one for a website's domain, keeps precedence for its sender domain.
- **CRM and Live Chat**, installed at the first start, with **Leads** enabled so inquiries are qualified before they become opportunities.
- **Backups**: the Odoo database is in the nightly PostgreSQL dump and the six-hourly dumps, and its filestore (attachments) is archived each night right after the database, so the two match.

Odoo's sign-in page and its live chat endpoints are public by design and are not behind Cloudflare Access; Cloudflare's login rate limit protects them.

> **Note:** Take a database dump before you change the CRM configuration. Uninstalling CRM or Live Chat does not restore the earlier database schema; recovery means restoring the dump.

### Keeping accounting records

When off-site backups are configured, the off-site repository keeps the last snapshot of each year for eleven years, each holding the Odoo database and its filestore. This covers accounting records that must be kept ten years, as French commercial law requires. To open a past year, an administrator restores that year's snapshot into a scratch database and points a scratch Odoo of the same major version at it. Anyone who holds the backup repository password can delete snapshots, so guard it.

## Website leads and live chat

Your company website can use Odoo in two ways: contact-form inquiries become CRM leads, and visitors chat with your team through Odoo Live Chat. The website owns its form, consent text and chat button; the platform owns Odoo, the integration account, the network path, the chat channel and its chatbot.

### Contact forms become leads

An administrator connects the website, using its application name and public address:

```bash
python3 scripts/configure-odoo-website.py --application <website> \
  --website-origin https://www.example.com
```

This creates an Odoo integration user and an API key, checks that the key works but cannot read CRM records, and stores it in Vault at `apps/<website>/odoo`. The integration can only create leads: it cannot read, change or delete leads or read contacts. Only website pods in the `apps` namespace labelled `swirl-cloud.io/odoo-crm-intake: "true"` reach Odoo inside the cluster.

The website sends each inquiry with a unique `reference` that it reuses on every retry, so a retried request never creates a duplicate lead. Leads go to the first sales team with **Website** as the medium and the website's name as the source; stage, salesperson and tags stay with your sales staff. To rotate the key, rerun the command with `--rotate`, then with `--revoke-previous` once the website has picked up the new key.

### Live chat on the website

The default Live Chat channel is named after your organization. A chatbot answers while nobody from the team is online: it asks for the visitor's email address and request, then creates a lead with the conversation attached. It speaks English and French, following the page language and then the browser's. Your team answers chats in Odoo **Discuss**, in the browser or the mobile app, and changes who answers and the chatbot texts in **Live Chat > Configuration**. In this release the chat window's colours are fixed, apart from the chat button and window header.

The website shows the chat by framing a page served by Odoo:

```text
https://odoo.example.com/platform_crm_intake/chat/<channel id>?lang=<fr|en>
```

Only the website origin you configured may frame it, so the website's Content Security Policy needs only `frame-src https://odoo.example.com`. A persona file passed with `--chat-persona` names the chatbot, sets its avatar and messages, and can set the chat button and header colours.

### Answer chats by email

Your team can answer without Odoo open. New visitor messages are emailed to the team, a reply from a team mailbox appears in the chat, and a visitor who has left gets the answer by email and can reply. An administrator turns this on with the same configuration script, naming the addresses that receive the messages and the addresses whose replies are accepted. Incoming replies pass through a Cloudflare Email Worker; Odoo ignores wrongly signed reply addresses and refuses senders who are not allowed.

It needs:

- Cloudflare Email Routing receiving the mail of the chat address's domain, such as `chat@example.com`. Turning on Email Routing replaces the domain's MX records, so all incoming mail for that domain then goes through Cloudflare;
- a Cloudflare API token with **Workers Scripts: Edit** and **Email Routing Rules: Edit**;
- an outgoing mail relay that Odoo sends the chat emails through, allowed to send as the chat address.

## IT help desk

Staff ask for help and for access at `https://support.example.com`. Every member of the `access-portal` group may open it: they sign in through Keycloak and get a customer account the first time. The platform's first administrator signs in as the help desk administrator; give colleagues who answer tickets the matching role in Zammad's settings. The help desk's data lives in the platform PostgreSQL, so the nightly backup holds it, and the monthly service report includes its response times.

## Password manager

Staff keep passwords for outside services in Vaultwarden, using the official Bitwarden apps. It signs in through Keycloak only, and each person's vault is encrypted with a master password that never reaches the server. See [the password manager](portal-and-accounts.md#password-manager) for first sign-in and sharing.

## What the platform manages for you

| Managed centrally by the platform | Managed by your staff |
| --- | --- |
| Odoo installation, updates, single sign-on and managed add-ons | Odoo users' rights, sales teams, products, accounting and CRM stages |
| Outgoing mail settings and the lead intake integration | Who answers live chats and chatbot texts |
| Backups of Odoo, the help desk and the password manager | Help desk roles, ticket handling and password collections |
| Network rules and public access to these services | Who receives access through the access groups |

## Learn more

- [The portal, sign-in and accounts](portal-and-accounts.md)
- [Email from the platform and applications](email.md)
- [Backups and restore](../operations/backups-and-restore.md)
- [Odoo documentation](https://www.odoo.com/documentation/)
- [Vaultwarden wiki](https://github.com/dani-garcia/vaultwarden/wiki)
