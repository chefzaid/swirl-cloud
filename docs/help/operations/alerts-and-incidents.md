---
title: Alerts and incident response
description: How Swirl Cloud alerts you, how to read an alert and its runbook, the main alerts with their first action, and how to handle and report an incident.
order: 3
updated: 2026-12-06
---

Swirl Cloud watches its servers, services, backups and security events and raises an alert when something needs a person. This page explains who is notified, how to read an alert, what the main alerts mean and what to do first, and how to run an incident from the first alert to the post-incident review.

## How alerting works

[Prometheus](https://prometheus.io/docs/) evaluates the alert rules and sends firing alerts to Alertmanager. The **security detection** job adds alerts found in logs and audit events every five minutes (see [security and compliance](security.md#detection-and-soc-forwarding)).

Alertmanager notifies once per cause: a server that is not Ready silences the alerts about what runs on it, and a critical alert silences its own warning (a full disk silences "space low").

> **Note:** Notifications ship paused: Alertmanager routes every alert to a receiver that sends nothing, so alerts show only in Grafana, Prometheus and Alertmanager. Check firing alerts every day in Grafana (`https://grafana.example.com`) as part of your routine.

To turn notifications on, route alerts to the `gitlab` and `email` receivers in the Alertmanager configuration in your GitOps repository (`k8s/platform/monitoring.yaml`). Every alert then reaches the **Monitor → Alerts** page of the platform's GitLab project. With [platform mail](../using/email.md) configured, critical and warning alerts are also emailed to the alert recipients (`PLATFORM_MAIL_ALERT_TO`, by default the platform administrator's address), with a message when they resolve. `AlertNotificationsFailing` fires when every notification through one channel failed for an hour.

Alertmanager's own API can silence any alert, so it answers only the platform's pods; administrators reach it through `kubectl port-forward`. To silence the availability alerts of a service during planned work, declare a maintenance window with a notice (see [incident response](#incident-response)).

## Read an alert

Every alert carries:

| Field | Meaning |
| --- | --- |
| Name | What happened, such as `VaultSealed` |
| `severity` | `critical` (act now) or `warning` (act soon) |
| `owner` | `platform` (cluster, storage, shared services, host maintenance), `security` (firewall, intrusion, audits, vulnerabilities, identity, compliance) or `application` (workloads in `apps` and `apps-<environment>`: the application's team acts, the platform team helps) |
| `runbook_url` | The runbook: what the alert means and the first commands to run |
| Summary and description | The affected node, namespace, volume or user |

Start with `./install.sh --status`: its read-only report ends each problem with a `Next:` line naming the first command to run. Thresholds live in the platform's rule file (`k8s/files/prometheus/rules.yaml`); change them there, in Git, not in Alertmanager.

## Main alerts and first actions

| Alert | What it means | First action |
| --- | --- | --- |
| `NodeFilesystemSpaceLow` / `Critical` | A server disk has under 20 % / 10 % free | Find the largest folders, move old archives off the server, prune unused images |
| `NodeMaintenanceHeadroomLow` | Under 30 GiB free for backups and upgrades | Free space before the next backup |
| `PersistentVolumeSpaceLow` / `Critical` | A volume has under 20 % / 10 % free | Clean up through the service or expand the claim |
| `ClusterCapacityRequestsHigh` | Pods request over 90 % of CPU or memory | Lower oversized requests or add a server ([capacity](capacity-and-costs.md)) |
| `KubernetesNodeNotReady` | A server has been unreachable for five minutes | Check the host's disk, memory and private network |
| `KubernetesDeploymentUnavailable`, `KubernetesPodCrashLooping` | A workload has no available replica or keeps restarting | `kubectl describe` and `kubectl logs --previous`; roll back a bad release in Argo CD |
| `KubernetesContainerOOMKilled` | A container hit its memory limit | Compare usage with the limit; raise it or fix the leak |
| `VaultSealed` | Secrets cannot refresh | **Maintenance → Unseal Vault now** in `./install.sh` |
| `ExternalSecretNotReady` | A secret could not be read from Vault | `kubectl describe externalsecret`: sealed Vault, missing path or policy |
| `LonghornVolumeDegraded` / `Faulted` | A volume lost replicas / has none usable | Let the rebuild finish; if faulted, delete nothing and [restore it](backups-and-restore.md#restore-a-volume-from-its-backup) |
| `DatastoreDown` | PostgreSQL, MongoDB, Redis or Kafka is unreachable | Check the pod, its volume and its credentials in `infra` |
| `ArgoCDApplicationUnhealthy` / `OutOfSync` | A deployment is degraded or differs from Git | Read Argo CD's diff and sync error; revert manual changes |
| `TLSCertificateExpiringSoon` / `ExpiryCritical` | A certificate ends within 14 / 3 days | Rerun the installer, which reissues the origin certificate |
| `PlatformDateExpiring`, `PlatformTokenExpiring` | A recorded date (domain, provider token, contract) or a GitLab token of the platform's jobs ends soon | Renew the item and update its date in `k8s/files/expiry-dates.json`; for a token, rerun `scripts/configure-gitlab-ci.sh` |
| The recovery backup alert, `PostgresDumpMissing` | No nightly archive for 36 hours / no database dump for 8 hours | Read the backup's log, fix space or storage access, run a backup ([backups](backups-and-restore.md#check-your-backups)) |
| `HostMaintenanceServiceFailed` | A backup, backup check, Vault unseal or file-integrity run failed | Read its journal and rerun it |
| `NodeRebootRequired` | Updates installed a week ago need a reboot | Reboot in a quiet period after a fresh backup |
| `HostFirewallDisabled`, `HostIntrusionPreventionDown` | The firewall, Fail2ban or CrowdSec is off | Rerun `scripts/configure-node-security.sh --apply` or restart the stopped service, then find out why |
| `HostDiskSmartFailing`, `HostRaidDegraded` | A disk is failing or a RAID array lost redundancy (bare metal) | Confirm a fresh backup, ask the provider to replace the disk |
| `TrivyNewCriticalVulnerability` | A running image gained critical vulnerabilities | Update when a fix exists, or record an exception ([security](security.md#vulnerability-scanning)) |
| `IdentityBruteForceThenSuccess`, `HostSSHBruteForceThenSuccess` | Failed logins, then a successful one | Contact the account owner through another channel; if it was not them, lock the account |
| `EmergencyAccountUsed`, `NewPlatformAdministrator` | A break-glass account was used, or someone became administrator | Find who and why; if unexplained, treat it as an incident |
| `KubernetesRBACChangedOutsideGitOps`, `KubernetesSecretReadByNewIdentity` | Permissions changed outside Git, or a new identity read secrets | Back-port intended changes to Git; otherwise revert and rotate |
| `MalwareDetected` | ClamAV flagged a file an application sent it for scanning | Find the uploader; treat the account as possibly compromised |
| `SignInProbeFailing` | The test account cannot sign in, so people probably cannot either | Read the probe's log: it names the failing step |
| `SLOAvailabilityBudgetBurnFast` / `Slow` | A public endpoint fails often enough to exhaust its monthly error budget in about 2 / 5 days | Check the endpoint's status code; roll back a causing release; record an incident |
| `ComplianceControlRegressed` | A compliance control got worse | `./install.sh --compliance` names the check |
| `ComplianceCheckFailing`, `ComplianceCheckWithoutEvidence` | A compliance check keeps failing, or has had no evidence for a day | `./install.sh --compliance` names the check; fix the control or start the job that proves it |

## Incident response

1. **Assess.** Open the alert's runbook and run `./install.sh --status`. If you need administrator rights you do not hold, ask for a time-limited grant (`./install.sh --admin-access grant`).
2. **Tell the people affected.** Post a notice; `--email` emails the people who can open the service. The portal displays notices only once they are turned on ([the portal](../using/portal-and-accounts.md)). Times without a zone are UTC.

   ```bash
   ./install.sh --notice add --service GitLab --from 2026-11-20T22:00 --until 2026-11-20T23:00 \
     --en "GitLab is unavailable." --fr "GitLab est indisponible." --email
   ```

   For planned work, add `--maintenance`: the hours are left out of the monthly service report and the service's availability alerts are silenced. Remove a notice with `./install.sh --notice remove <id>`.
3. **Record it.** In the platform's GitLab project, open **Monitor → Incidents → Create incident** with the **Incident** template: awareness time, severity, services and people affected, personal data, the NIS2 significance test, deadlines, timeline and actions. Issues labelled `incident` form the incident register.
4. **Gather the evidence.** The report lists reporting deadlines, endpoints whose availability dropped, a timeline of alerts, detection findings and Kubernetes warnings, changes and sign-ins, and drafts of the NIS2 reports:

   ```bash
   ./install.sh --incident-report --start 2026-10-05T01:00Z --end 2026-10-05T03:00Z \
     --aware 2026-10-05T01:20Z --title "Registry unavailable"
   ```

   `--customer` drafts the notice to affected customers in English and French; `--format json` prints the raw evidence.
5. **Report on time** when the incident is significant or involves personal data:

   | Report | Deadline | Recipient |
   | --- | --- | --- |
   | NIS2 early warning | 24 hours after becoming aware | National CSIRT or competent authority |
   | NIS2 incident notification | 72 hours after becoming aware | Same |
   | NIS2 final report | One month after the notification | Same |
   | GDPR personal data breach | 72 hours after becoming aware, unless unlikely to result in a risk | Supervisory authority |

   Whether NIS2 applies, and which authority receives the reports, depends on your sector, size and country.
6. **Review.** Complete the post-incident review, open a follow-up issue per action and attach the evidence report. The monthly service report (`./install.sh --service-report --month YYYY-MM`) lists the month's incidents.

## Service levels and outage watch

Every public endpoint has an availability objective of 99.5 % per 30 days, about 3.6 hours of error budget a month. Probes call each Ingress host every 30 seconds through Cloudflare, the users' path. Grafana's **Service Levels** dashboard shows each endpoint's availability, remaining budget and certificate lifetime.

Alerts inside the cluster stop when the cluster stops. The **outage watch** is a small Cloudflare Worker that checks the public endpoints every five minutes from outside and emails the alert recipients when one goes down and when it recovers. The installer deploys it when Cloudflare and platform mail are both configured; `int`, `uat` and hosts behind Cloudflare Access are left out. On a control plane, with `CLOUDFLARE_API_TOKEN` exported (the token also needs **Workers Scripts Edit**):

```bash
scripts/configure-outage-watch.py              # deploy, or update hosts and mail settings
scripts/configure-outage-watch.py --drill 20   # a simulated endpoint fails for 20 minutes
scripts/configure-outage-watch.py --remove     # delete the Worker and its state
```

## Learn more

- [Dashboards, alerts, logs and traces](../using/monitoring-and-logs.md)
- [Backups and restore](backups-and-restore.md)
- [Security and compliance](security.md)
- [Installer and maintenance commands](../reference/commands.md)
- [Prometheus alerting](https://prometheus.io/docs/) · [Grafana](https://grafana.com/docs/grafana/latest/) · [Cloudflare Workers](https://developers.cloudflare.com/)
