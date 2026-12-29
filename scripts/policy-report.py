#!/usr/bin/env python3
"""Report admission policy violations of existing application workloads.

Admission policies only see new requests. This command submits every
Deployment, StatefulSet, DaemonSet and CronJob in application namespaces
(labelled swirl-cloud.io/application-workloads=true) as an unchanged
server-side dry-run update and collects the policy warnings, so existing
workloads are checked by the same rules (ADR 0027). In prod namespaces
(swirl-cloud.io/application-environment=prod) it also checks what a policy
cannot see, because it involves another object: a PodDisruptionBudget must
select each Deployment's and StatefulSet's pods without letting all of them go
at once, and the termination grace period must leave time to finish requests.
Nothing is changed.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys

_LIB_DIR = str(Path(__file__).resolve().parent / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
from cloud_validation import md_cell as _md_cell  # noqa: E402

KINDS = "deployments.apps,statefulsets.apps,daemonsets.apps,cronjobs.batch"
WARNING = re.compile(r"^Warning: Validation failed for ValidatingAdmissionPolicy '([^']+)' with binding '[^']+': (.*)$")


MINIMUM_GRACE_SECONDS = 10


def selects(selector, labels):
    """Whether a label selector (matchLabels and matchExpressions) selects these labels."""
    if not selector:
        return False
    if any(labels.get(key) != value for key, value in (selector.get("matchLabels") or {}).items()):
        return False
    for expression in selector.get("matchExpressions") or []:
        key, operator, values = expression["key"], expression["operator"], expression.get("values") or []
        if (operator == "In" and labels.get(key) not in values) or (operator == "NotIn" and labels.get(key) in values) \
                or (operator == "Exists" and key not in labels) or (operator == "DoesNotExist" and key in labels):
            return False
    return bool(selector.get("matchLabels") or selector.get("matchExpressions"))


def lets_all_go(budget, replicas):
    """Whether a PodDisruptionBudget allows every one of `replicas` pods to be evicted at once."""
    spec = budget.get("spec", {})
    def amount(value):
        if isinstance(value, str) and value.endswith("%"):
            return replicas * int(value[:-1]) / 100
        return int(value)
    if "minAvailable" in spec:
        return amount(spec["minAvailable"]) <= 0
    if "maxUnavailable" in spec:
        return amount(spec["maxUnavailable"]) >= replicas
    return True


def availability_findings(workload, budgets):
    """What a prod Deployment or StatefulSet lacks to survive a drained server."""
    if workload["kind"] not in ("Deployment", "StatefulSet"):
        return []
    template = workload.get("spec", {}).get("template", {})
    labels = (template.get("metadata") or {}).get("labels") or {}
    replicas = workload.get("spec", {}).get("replicas", 1)
    findings = []
    matching = [b for b in budgets if selects((b.get("spec") or {}).get("selector"), labels)]
    if not matching:
        findings.append("no PodDisruptionBudget selects its pods, so a drain may stop every replica at once")
    elif all(lets_all_go(budget, replicas) for budget in matching):
        findings.append("its PodDisruptionBudget lets every replica be evicted at once")
    grace = (template.get("spec") or {}).get("terminationGracePeriodSeconds")
    if grace is not None and grace < MINIMUM_GRACE_SECONDS:
        findings.append(f"terminationGracePeriodSeconds is {grace}, under {MINIMUM_GRACE_SECONDS}: requests in flight are cut off")
    return findings


def kubectl(*args, stdin=None):
    kwargs = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
    return subprocess.run(["kubectl", "--request-timeout=60s", *args], capture_output=True, text=True, timeout=120, **kwargs)


def namespace_results(namespace, production):
    """Every workload of one namespace, submitted as a dry run, with what it violates."""
    budgets = []
    if namespace in production:
        listing = kubectl("get", "poddisruptionbudgets.policy", "-n", namespace, "-o", "json")
        budgets = json.loads(listing.stdout)["items"] if listing.returncode == 0 else []
    listing = kubectl("get", KINDS, "-n", namespace, "-o", "json")
    if listing.returncode:
        raise SystemExit(listing.stderr.strip())
    results = []
    for item in json.loads(listing.stdout)["items"]:
        for field in ("status",):
            item.pop(field, None)
        item["metadata"].pop("managedFields", None)
        result = kubectl("replace", "--dry-run=server", "-f", "-", stdin=json.dumps(item))
        violations = [m.group(2) for line in result.stderr.splitlines() if (m := WARNING.match(line.strip()))]
        if namespace in production:
            violations += availability_findings(item, budgets)
        results.append({"namespace": namespace, "kind": item["kind"], "name": item["metadata"]["name"],
                        "violations": violations,
                        "error": "" if result.returncode == 0 else result.stderr.strip().splitlines()[-1]})
    return results


# _md_cell imported from cloud_validation.md_cell


def print_markdown(header, rules, failing):
    print(f"# Application policy report\n\n{header}\n\n| Rule | Workloads |\n|---|---|")
    print("\n".join(f"| {_md_cell(rule)} | {count} |" for rule, count in rules.most_common()))
    print("\n| Namespace | Workload | Violations |\n|---|---|---|")
    for r in failing:
        print(f"| {_md_cell(r['namespace'])} | {_md_cell(r['kind'])} {_md_cell(r['name'])} | {_md_cell('; '.join(r['violations']) or r['error'])} |")


def print_text(header, rules, failing):
    print(header)
    for rule, count in rules.most_common():
        print(f"  {count:3}  {rule}")
    for r in failing:
        print(f"\n{r['namespace']}/{r['kind']}/{r['name']}")
        for violation in r["violations"] or [r["error"]]:
            print(f"  - {violation}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    parser.add_argument("--namespace", action="append", help="limit to a namespace (repeatable)")
    args = parser.parse_args()
    if args.namespace:
        namespaces = args.namespace
    else:
        ns_res = kubectl("get", "namespaces", "-l", "swirl-cloud.io/application-workloads=true",
                         "-o", "jsonpath={.items[*].metadata.name}")
        if ns_res.returncode:
            raise SystemExit(ns_res.stderr.strip() or "Failed to list application namespaces")
        namespaces = ns_res.stdout.split()
    prod_res = kubectl("get", "namespaces", "-l", "swirl-cloud.io/application-environment=prod",
                       "-o", "jsonpath={.items[*].metadata.name}")
    if prod_res.returncode:
        raise SystemExit(prod_res.stderr.strip() or "Failed to list production namespaces")
    production = set(prod_res.stdout.split())
    results = []
    for namespace in namespaces:
        results += namespace_results(namespace, production)
    rules = Counter(v.rsplit(": ", 1)[0] for r in results for v in r["violations"])
    failing = [r for r in results if r["violations"] or r["error"]]
    if args.format == "json":
        print(json.dumps({"workloads": len(results), "violating": len(failing), "rules": rules, "results": results}, indent=2))
        return
    header = f"{len(results)} application workloads in {len(namespaces)} namespaces; {len(failing)} violate a policy."
    if args.format == "markdown":
        print_markdown(header, rules, failing)
    else:
        print_text(header, rules, failing)


if __name__ == "__main__":
    main()
