#!/usr/bin/env python3
"""Draft GDPR Article 30 records of processing from the running platform.

For each application deployed through Argo CD, lists what the platform knows:
environments and namespaces, owner and data-classification labels, public
endpoints (and therefore the edge processor), data services from its Vault
paths, persistent volumes, where it runs, backups and log retention. Platform
activities that hold personal data (identity, source code and CI, the ERP,
logs and audit) are listed too. Purposes, categories of data subjects and
personal data, legal bases, recipients and erasure deadlines are left for the
controller to complete. Read-only; Secret values are never read.
"""
import argparse
from datetime import datetime, timezone
import json
import os
import re
import subprocess
import sys

# Retention configured by the platform (docs/security.md, backup scripts).
# Container logs and local archives depend on the installation (sizing profile,
# backup disk), so retention() reads them from the running platform.
RETENTION = [
    ("Application traces and APM telemetry (Elasticsearch traces-*.otel-*)", "7 days after rollover (14 days in the large sizing profile; ILM policy swirl-cloud-apm)"),
    ("Kubernetes API audit log and Kubernetes events", "30 days"),
    ("Identity events (Keycloak database / identity-audit-*)", "90 days / at least 1 year"),
    ("Database sign-ins and schema and role changes (database-audit-*)", "at least 1 year"),
    ("Off-site recovery archives (restic), when configured", "7 daily, 5 weekly, 12 monthly, and the platform archive's last snapshot of each year for 11 years"),
]
# scripts/backup-k3s.sh: the newest RETENTION_COUNT archives, and on a backup
# filesystem of RETENTION_TIERS_MIN_GIB or more also daily, weekly and monthly tiers.
BACKUP_DIR = "/var/backups/swirl-cloud"
TIERS_MIN_GIB = 400


def retention():
    """The platform's retention, with the container log and local archive periods this installation uses."""
    config = kubectl_json("get", "configmap", "fluent-bit-config", "-n", "host-agents").get("data", {})
    try:
        phases = json.loads(config["ilm-policy.json"])["policy"]["phases"]
        logs = f"{phases['delete']['min_age']} after each daily index starts (ILM policy swirl-cloud-logs)"
    except (KeyError, ValueError):
        logs = "unknown: the swirl-cloud-logs policy could not be read"
    archives = "the newest 7 nightly archives"
    try:
        stats = os.statvfs(BACKUP_DIR)
        if stats.f_blocks * stats.f_frsize >= TIERS_MIN_GIB * 1024 ** 3:
            archives += ", plus the newest of each of the last 14 days, 8 weeks and 12 months"
    except OSError:
        archives += (f"; on a backup filesystem of {TIERS_MIN_GIB} GiB or more also the newest of each of the last"
                     " 14 days, 8 weeks and 12 months")
    return [("Container logs (Elasticsearch kubernetes-logs-*)", logs),
            ("Local recovery archives on the control plane", archives)] + RETENTION


SERVICES = [
    (r"(/database|/postgres|database_|datasource|postgres)", "PostgreSQL (shared server in infra)"),
    (r"(/redis|redis_)", "Redis (shared cache in infra)"),
    (r"(/kafka|kafka_)", "Kafka (shared cluster in infra)"),
    (r"mongo", "MongoDB (shared server in infra)"),
]
PROCESSORS = [
    (r"resend", "Resend (e-mail delivery)"), (r"sendgrid", "SendGrid (e-mail delivery)"),
    (r"mailgun", "Mailgun (e-mail delivery)"), (r"brevo|sendinblue", "Brevo (e-mail delivery)"),
    (r"stripe", "Stripe (payments)"), (r"openrouter", "OpenRouter (AI models)"), (r"openai", "OpenAI (AI models)"),
    (r"anthropic", "Anthropic (AI models)"), (r"twilio", "Twilio (messaging)"), (r"aws_|s3_", "S3-compatible storage"),
]


def kubectl_json(*args):
    try:
        result = subprocess.run(["kubectl", "--request-timeout=60s", *args, "-o", "json"],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as error:
        raise SystemExit(f"kubectl failed or timed out: {error}") from None
    if result.returncode:
        raise SystemExit(result.stderr.strip())
    return json.loads(result.stdout)


def labels_matching(table, texts):
    """The labels of the (pattern, label) table that any of the texts matches."""
    return {label for text in texts for pattern, label in table if re.search(pattern, text, re.I)}


def application(app):
    name = app["metadata"]["name"]
    resources = app.get("status", {}).get("resources", [])
    namespaces = sorted({r.get("namespace", "") for r in resources if r.get("namespace")})
    owners, classes, hosts, volumes, services, processors = set(), set(), set(), [], set(), set()
    for resource in resources:
        kind, namespace, rname = resource["kind"], resource.get("namespace", ""), resource["name"]
        if kind in ("Deployment", "StatefulSet", "CronJob", "DaemonSet"):
            labels = kubectl_json("get", kind.lower(), rname, "-n", namespace)["metadata"].get("labels", {})
            owners.add(labels.get("swirl-cloud.io/owner", ""))
            classes.add(labels.get("swirl-cloud.io/data-classification", ""))
        elif kind == "Ingress":
            spec = kubectl_json("get", "ingress", rname, "-n", namespace)["spec"]
            hosts.update(rule["host"] for rule in spec.get("rules", []) if rule.get("host"))
        elif kind == "PersistentVolumeClaim":
            claim = kubectl_json("get", "pvc", rname, "-n", namespace)
            volumes.append(f"{namespace}/{rname} ({claim['spec']['resources']['requests']['storage']}, "
                           f"{claim['spec'].get('storageClassName', 'default')})")
        elif kind == "ExternalSecret":
            # Vault paths and property names (never values) show the data
            # services and external processors an application uses.
            spec = kubectl_json("get", "externalsecret", rname, "-n", namespace)["spec"]
            names = [f"{d['remoteRef']['key']}:{d['remoteRef'].get('property', '')}" for d in spec.get("data", [])]
            names += [d.get("extract", {}).get("key", "") for d in spec.get("dataFrom", [])]
            texts = list(filter(None, names))
            services |= labels_matching(SERVICES, texts)
            processors |= labels_matching(PROCESSORS, texts)
    return {"name": name, "namespaces": namespaces, "owners": sorted(o for o in owners if o) or ["not labelled"],
            "classification": sorted(c for c in classes if c) or ["not labelled"], "hosts": sorted(hosts),
            "volumes": volumes, "services": sorted(services), "processors": sorted(processors)}


def render(organization, nodes, apps, kept):
    now = datetime.now(timezone.utc)
    lines = ["# Records of processing activities (GDPR Article 30): draft", "",
             f"Generated {now:%Y-%m-%d} from the running platform for {organization}. Items in [brackets] must be"
             " completed by the controller; the technical facts below come from the cluster.", "",
             f"Processing runs on: {', '.join(nodes)} [hosting provider and country].", "",
             "## Retention configured by the platform", "", "| Data | Kept |", "|---|---|"]
    lines += [f"| {data} | {period} |" for data, period in kept]
    lines += ["", "External processors and data flows: see docs/guides/external-services.md (Cloudflare receives all"
              " public web traffic when the edge is enabled; the off-site backup target receives encrypted archives;"
              " the SMTP relay, when platform mail is on, receives alerts, account emails and Odoo messages).", ""]
    platform = [
        ("Identity and single sign-on (Keycloak)", "Staff and application users: usernames, names, e-mail addresses, group"
         " memberships, password hashes, login events with IP addresses."),
        ("Source code, CI and registry (GitLab)", "Developer accounts, commit authorship, merge requests, CI logs."),
        ("Monitoring, logs and audit (Prometheus, Elasticsearch)", "IP addresses and identities in logs and audit events,"
         " including database sign-ins and schema changes."),
        ("IT help desk (Zammad)", "Staff names, e-mail addresses, and the content and attachments of their tickets."),
        ("Staff passwords (Vaultwarden)", "Account e-mail address and name; vault contents are encrypted with each person's"
         " master password and unreadable to the platform."),
        ("Business management (Odoo, when installed)", "[Customers, suppliers, employees: contacts, invoices, HR records]."),
    ]
    lines += ["## Platform activities", ""]
    for title, data in platform:
        lines += [f"### {title}", "", f"- Personal data held: {data}", "- Purposes: [ ]", "- Legal basis: [ ]",
                  "- Data subjects: [ ]", "- Recipients: [ ]", ""]
    lines += ["## Applications", ""]
    for app in apps:
        lines += [f"### {app['name']}", "",
                  f"- Environments and namespaces: {', '.join(app['namespaces']) or '-'}",
                  f"- Owner: {', '.join(app['owners'])}; data classification: {', '.join(app['classification'])}",
                  f"- Public endpoints: {', '.join(app['hosts']) or 'none'}",
                  f"- Data services: {', '.join(app['services']) or 'none found in its credentials'}",
                  f"- External processors found in its credentials: {', '.join(app['processors']) or 'none'} "
                  "[add processors used without platform credentials]",
                  f"- Persistent volumes: {', '.join(app['volumes']) or 'none'}",
                  "- Purposes: [ ]", "- Categories of data subjects and personal data: [ ]", "- Legal basis: [ ]",
                  "- Recipients and transfers outside the EEA: [ ]", "- Erasure deadlines: [ ]", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args()
    identity = kubectl_json("get", "configmap", "swirl-cloud-identity", "-n", "infra").get("data", {})
    organization = identity.get("ORGANIZATION_NAME") or identity.get("organizationName") or "[organization]"
    nodes = [n["metadata"]["name"] for n in kubectl_json("get", "nodes")["items"]]
    apps = [application(app) for app in kubectl_json("get", "applications.argoproj.io", "-n", "infra")["items"]
            if app["metadata"]["name"] != "swirl-cloud"]
    kept = retention()
    if args.format == "json":
        print(json.dumps({"organization": organization, "nodes": nodes, "retention": kept, "applications": apps}, indent=2))
    else:
        print(render(organization, nodes, apps, kept))
    return 0


if __name__ == "__main__":
    sys.exit(main())
