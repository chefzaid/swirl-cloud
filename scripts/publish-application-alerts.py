#!/usr/bin/env python3
"""Publish an application's Prometheus alert rules (custom or generated defaults).

  publish-application-alerts.py --application shop --checkout /path/to/shop
  publish-application-alerts.py --application shop --default-alerts [--namespaces apps-int,apps-uat,apps] [--dry-run]

Reads the contract (infra/onboarding.json) of a checkout of the application's
repository and does what onboarding does with its "alerts": checks the rules
file (namespace-locked, owner label, severity, runbook), has the running
Prometheus's promtool accept it, and applies it as the ConfigMap
infra/application-alerts-<application>, which Prometheus loads within a minute.
With --default-alerts, when the contract declares no custom "alerts" (or when
--checkout is omitted), generates the 8 default per-application alerts via
scripts/lib/default_app_alerts.py. With --dry-run, runs full schema and live
promtool validation without modifying any ConfigMap.
Docs: docs/guides/application-onboarding.md#application-alerts.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
from environment_onboarding import publish_application_alerts  # noqa: E402
from repository_onboarding import CONTRACT, OnboardingError, check_version, load_json, local_path  # noqa: E402

APPLICATION = re.compile(r"[a-z][a-z0-9-]{0,30}\Z")
NAMESPACE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
RESERVED_NAMESPACES = frozenset({
    "infra", "corp", "kube-system", "kube-public", "kube-node-lease",
    "longhorn-system", "cnpg-system", "host-agents", "trivy-system", "gitlab-runners",
})


def kubectl(*args, resource=None):
    kw = {"text": True, "capture_output": True, "timeout": 180}
    if resource is not None:
        kw["input"] = json.dumps(resource)
    else:
        kw["stdin"] = subprocess.DEVNULL
    try:
        result = subprocess.run(["kubectl", "--request-timeout=30s", *args], **kw)
    except (OSError, subprocess.SubprocessError):
        raise OnboardingError("kubectl " + " ".join(args) + " failed or timed out") from None
    if result.returncode:
        raise OnboardingError("kubectl " + " ".join(args) + " failed: " + (result.stderr.strip().splitlines() or ["no output"])[-1][:200])
    if result.stdout.strip().startswith("{"):
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            raise OnboardingError("kubectl returned invalid JSON") from None
    return None


def default_runbook_url(kubectl_fn):
    cm = kubectl_fn("get", "configmap", "swirl-cloud-identity", "-n", "infra", "--ignore-not-found", "-o", "json")
    data = (cm or {}).get("data") or {}
    domain = data.get("PLATFORM_DOMAIN") or data.get("PUBLIC_DOMAIN")
    group = data.get("GITLAB_GROUP_PATH")
    project = data.get("GITLAB_PROJECT_NAME")
    if not (domain and group and project):
        raise OnboardingError("Pass --runbook-base-url or ensure ConfigMap infra/swirl-cloud-identity is present")
    return f"https://gitlab.{domain}/{group}/{project}/-/blob/main/docs/guides/alert-runbooks.md"


def parse_namespaces(raw):
    items = [ns.strip() for ns in raw.split(",") if ns.strip()]
    if not items:
        raise OnboardingError("--namespaces must name at least one application namespace")
    for ns in items:
        if not NAMESPACE.fullmatch(ns) or ns in RESERVED_NAMESPACES:
            raise OnboardingError(f"Namespace {ns!r} is not an allowed application namespace")
    return set(items)


def _report_publish_outcome(args, path, namespaces, runbook_url, published) -> None:
    if args.dry_run:
        source = path or f"default alerts ({', '.join(sorted(namespaces))})"
        print(f"[DRY-RUN] Validated {source} for {args.application} with Prometheus promtool ({len(published or '')} bytes).")
    elif path:
        print(f"Published {path} as infra/application-alerts-{args.application}.")
    elif runbook_url:
        print(f"Published default alerts for {args.application} ({', '.join(sorted(namespaces))}) as infra/application-alerts-{args.application}.")
    else:
        print(f"No alerts declared: infra/application-alerts-{args.application} removed if it existed.")


def _resolve_checkout_alerts_path(args):
    contract = load_json(local_path(args.checkout, CONTRACT))
    check_version(contract)
    if contract["version"] != 1:
        raise OnboardingError("Version 2 rules read each registered environment's namespace: run add-repos.sh")
    application = kubectl("get", "application", args.application, "-n", "infra", "--ignore-not-found", "-o", "json")
    if not application or application.get("spec", {}).get("destination", {}).get("namespace") != "apps":
        raise OnboardingError(f"No Argo CD Application {args.application} deploys to apps")
    return contract.get("alerts")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--application", required=True, help="the name onboarding gave it (its Argo CD Application)")
    parser.add_argument("--checkout", type=Path, default=None, help="a checkout of the application's repository")
    parser.add_argument("--default-alerts", action="store_true",
                        help="generate the 8 default per-application alerts when no custom alerts file is declared")
    parser.add_argument("--namespaces", default="",
                        help="comma-separated application namespaces for --default-alerts (defaults to apps)")
    parser.add_argument("--runbook-base-url", default="",
                        help="HTTPS base runbook URL for --default-alerts (defaults to platform GitLab alert-runbooks.md)")
    parser.add_argument("--dry-run", action="store_true",
                        help="validate rules and run live promtool check without applying any ConfigMap")
    args = parser.parse_args(argv)
    if not APPLICATION.fullmatch(args.application):
        raise OnboardingError("Use the application's DNS label, such as shop")
    if args.checkout is None and not args.default_alerts:
        raise OnboardingError("Pass --checkout DIR (or --default-alerts to publish generated default alerts)")

    namespaces = parse_namespaces(args.namespaces) if args.namespaces else {"apps"}
    path = _resolve_checkout_alerts_path(args) if args.checkout is not None else None

    runbook_url = None
    if not path and args.default_alerts:
        runbook_url = args.runbook_base_url or default_runbook_url(kubectl)

    published = publish_application_alerts(
        kubectl,
        args.application,
        args.checkout,
        path,
        namespaces,
        default_alerts_runbook_url=runbook_url,
        dry_run=args.dry_run,
    )
    _report_publish_outcome(args, path, namespaces, runbook_url, published)


if __name__ == "__main__":
    try:
        main()
    except OnboardingError as error:
        raise SystemExit(f"[ERROR] {error}") from None
