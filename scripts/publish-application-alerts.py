#!/usr/bin/env python3
"""Publish a version-1 application's own alert rules without a full onboarding run.

  publish-application-alerts.py --application shop --checkout /path/to/shop

Reads the contract (infra/onboarding.json) of a checkout of the application's
repository and does what onboarding does with its "alerts": checks the rules
file (only the apps namespace, owner label, severity, runbook), has the running
Prometheus's promtool accept it, and applies it as the ConfigMap
infra/application-alerts-<application>, which Prometheus loads within a minute.
A contract without "alerts" removes that ConfigMap. For an application deployed
before it was onboarded, or a changed rules file; add-repos.sh runs the same
step. The application must have its Argo CD Application in infra, deploying to
apps. Docs: docs/guides/application-onboarding.md#application-alerts.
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


def kubectl(*args, resource=None):
    result = subprocess.run(["kubectl", "--request-timeout=30s", *args], input=None if resource is None else json.dumps(resource),
                            text=True, capture_output=True, timeout=180)
    if result.returncode:
        raise OnboardingError("kubectl " + " ".join(args) + " failed: " + (result.stderr.strip().splitlines() or ["no output"])[-1][:200])
    return json.loads(result.stdout) if result.stdout.strip().startswith("{") else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--application", required=True, help="the name onboarding gave it (its Argo CD Application)")
    parser.add_argument("--checkout", required=True, type=Path, help="a checkout of the application's repository")
    args = parser.parse_args(argv)
    if not APPLICATION.fullmatch(args.application):
        raise OnboardingError("Use the application's DNS label, such as shop")
    contract = load_json(local_path(args.checkout, CONTRACT))
    check_version(contract)
    if contract["version"] != 1:
        raise OnboardingError("Version 2 rules read each registered environment's namespace: run add-repos.sh")
    application = kubectl("get", "application", args.application, "-n", "infra", "--ignore-not-found", "-o", "json")
    if not application or application.get("spec", {}).get("destination", {}).get("namespace") != "apps":
        raise OnboardingError(f"No Argo CD Application {args.application} deploys to apps")
    path = contract.get("alerts")
    publish_application_alerts(kubectl, args.application, args.checkout, path, {"apps"})
    print(f"Published {path} as infra/application-alerts-{args.application}." if path
          else f"No alerts declared: infra/application-alerts-{args.application} removed if it existed.")


if __name__ == "__main__":
    try:
        main()
    except OnboardingError as error:
        raise SystemExit(f"[ERROR] {error}") from None
