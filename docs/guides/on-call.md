# On-Call Routing and Escalation Guide

This guide defines how Swirl Cloud routes alerts from Alertmanager to on-call
responders, how unacknowledged pages escalate to a secondary responder or
European NOC partner, and how paging drills are verified end to end.

## Severity Matrix

Response targets align with [`config/support-plans.yaml`](../../config/support-plans.yaml)
and the platform alert labels (`severity`, `owner`, `runbook_url`).

| Severity | Alertmanager `severity` | Examples | Paging hours | Primary response | Escalation delay | Secondary / Partner |
| --- | --- | --- | --- | --- | --- | --- |
| **P1 — Critical** | `critical` | Control plane down, datastore down (`DatastoreDown`), TLS expiry < 48h, active intrusion | 24×7 | 15 minutes | 15 minutes unacknowledged | Secondary engineer or 24×7 EU NOC partner |
| **P2 — High** | `high` | Single HA replica lost, backup job failed twice, compliance control regression | 24×7 (contracted) or 8×5 | 1 hour | 30 minutes unacknowledged | Secondary engineer |
| **P3 — Warning** | `warning` | Disk headroom < 20%, pod restarts, certificate < 14d, Kafka partitions > 100 | Business hours (08:00–19:00 CET/CEST) | 4 business hours | Next business morning | Platform queue (Zammad / Matrix) |
| **P4 — Info** | `info` | Scheduled maintenance reminders, periodic duty calendar notices | Business hours | 1 business day | None | Zammad ticket queue |

## Escalation Policy

1. **Tier 1 (Primary On-Call):** receives all `critical` alerts immediately via
   the configured HTTPS paging webhook (GoAlert, ntfy, Matrix bridge, or
   partner pager) with the alert's `runbook_url` and affected cluster identity.
2. **Tier 2 (Secondary / EU Partner NOC):** paged automatically if Tier 1 does
   not acknowledge the incident within the severity's escalation window
   (default **15 minutes** for `critical`). The primary and secondary contacts
   must always be distinct people or teams (`scripts/lib/oncall_routing.py`
   refuses identical primary and secondary targets).
3. **Quiet Hours:** `warning` and `info` routes attach a `mute_time_intervals`
   window outside business hours (`mon-fri 08:00-19:00 CET/CEST`) so on-call
   staff are paged overnight strictly for `critical` service-affecting events.
4. **Inhibition:** `DatastoreDown` or node-unreachable alerts inhibit downstream
   symptom alerts (`PodCrashLooping`) to prevent paging storms.

## Generating Alertmanager Routing Configuration

Use `scripts/lib/oncall_routing.py` to validate responder separation, HTTPS
endpoints, and render an Alertmanager `route` + `receivers` + `mute_time_intervals`
configuration block without embedding raw credentials in Git (webhook tokens
are mounted from Vault via `ExternalSecret`).

## End-to-End Paging Drill Procedure

Run a dated paging drill at least quarterly and record the result in the
control calendar (`./install.sh --duty done oncall-drill`):

1. Trigger a synthetic `WatchdogPagingDrill` alert with `severity=critical` and
   `drill=true`.
2. Confirm Tier 1 receives the page with its runbook link and note receipt time.
3. For escalation verification, intentionally leave one drill unacknowledged
   past `escalation_delay_minutes` and confirm Tier 2 receives the escalated
   page and acknowledges it inside the SLA target.
4. Silence/resolve the synthetic alert and archive the dated drill record
   (`fired_at`, `acked_at`, `acked_by`, `escalated`, `ack_seconds <= sla`).
