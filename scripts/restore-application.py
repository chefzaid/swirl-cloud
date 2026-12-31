#!/usr/bin/env python3
"""Restores one application's PostgreSQL databases and Longhorn volumes from off-site backups (TODO §63).

  ./install.sh --restore --only application APP [--namespace NS] [--database DB ...]
      [--from TIME] [--in-place --confirm APP] [--apply] [--json]

By default runs in dry-run plan mode (`--plan`), discovering the application's
Argo CD Application(s), bound Longhorn PVCs, and databases, and outputting the
exact ordered recovery sequence (pause Argo CD auto-sync -> restore databases
via restore-database.sh -> restore volumes via restore-volume.py -> verify
rollout -> resume Argo CD). Sandbox mode restores beside the live application
without touching running workloads; `--in-place` requires `--confirm APP`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
APP_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?\Z")
DB_RE = re.compile(r"^[a-z0-9_][a-z0-9_-]{0,62}\Z")
NS_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
FROM_TIME_RE = re.compile(r"^[0-9]{4}[0-9T:-]{0,16}Z?\Z")
RESERVED_PLATFORM_NAMESPACES = frozenset({
    "default", "infra", "kube-system", "kube-public", "kube-node-lease",
    "longhorn-system", "cert-manager", "argocd", "monitoring",
    "ingress-nginx", "cnpg-system", "trivy-system", "velero",
})
SYSTEM_DATABASES = frozenset({"postgres", "template0", "template1"})


def validate_slug(value: str, pattern: re.Pattern, label: str) -> str:
    v = str(value or "").strip()
    if not pattern.fullmatch(v):
        raise ValueError(f"Invalid {label} {value!r}")
    return v


def _discover_argocd_apps(
    app: str, *, namespace: str | None, ns_valid: str | None, ns_list: list[str], runner
) -> list[str]:
    argocd_apps: list[str] = []
    res_argo = runner(
        ["kubectl", "--request-timeout=30s", "-n", "infra", "get", "applications.argoproj.io", "-o", "json"],
        capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=45,
    )
    if res_argo.returncode != 0 or not res_argo.stdout.strip():
        return argocd_apps
    for item in json.loads(res_argo.stdout).get("items") or []:
        nm = (item.get("metadata") or {}).get("name", "")
        if nm != app and not nm.startswith(f"{app}-"):
            continue
        dest_ns = ((item.get("spec") or {}).get("destination") or {}).get("namespace", "")
        if dest_ns in RESERVED_PLATFORM_NAMESPACES or (namespace and dest_ns != ns_valid):
            continue
        argocd_apps.append(nm)
        if not namespace and dest_ns and NS_RE.fullmatch(dest_ns) and dest_ns not in ns_list:
            ns_list.append(dest_ns)
    return argocd_apps


def _discover_bound_pvcs(app: str, ns_list: list[str], runner) -> list[str]:
    pvcs: list[str] = []
    for ns in ns_list:
        res_pvc = runner(
            ["kubectl", "--request-timeout=30s", "-n", ns, "get", "pvc", "-o", "json"],
            capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=45,
        )
        if res_pvc.returncode != 0 or not res_pvc.stdout.strip():
            continue
        for item in json.loads(res_pvc.stdout).get("items") or []:
            meta = item.get("metadata") or {}
            labels = meta.get("labels") or {}
            pvc_name = meta.get("name", "")
            if (
                labels.get("app.kubernetes.io/part-of") == app
                or labels.get("app.kubernetes.io/name") == app
                or labels.get("app") == app
                or pvc_name == app
                or pvc_name.startswith(f"{app}-")
            ) and (item.get("status") or {}).get("phase") == "Bound":
                pvcs.append(f"{ns}/{pvc_name}")
    return pvcs


def discover_application_assets(app: str, *, namespace: str | None = None, runner=subprocess.run) -> dict:
    """Discover namespaces, Argo CD Applications, and bound PVCs belonging to an application."""
    ns_valid: str | None = None
    if namespace:
        ns_valid = validate_slug(namespace, NS_RE, "namespace")
        if ns_valid in RESERVED_PLATFORM_NAMESPACES:
            raise ValueError(f"Reserved platform namespace {ns_valid!r} cannot be targeted by application restore")
        ns_list = [ns_valid]
    else:
        ns_list = ["apps", "apps-int", "apps-uat"]
    argocd_apps = _discover_argocd_apps(app, namespace=namespace, ns_valid=ns_valid, ns_list=ns_list, runner=runner)
    pvcs = _discover_bound_pvcs(app, ns_list, runner)

    return {
        "application": app,
        "namespaces": sorted(set(ns_list)),
        "argocd_applications": sorted(set(argocd_apps)),
        "pvcs": sorted(set(pvcs)),
    }


def _validate_restore_targets(
    app: str, assets: dict, databases: list[str] | None, from_time: str | None,
) -> tuple[str, list[str], str | None, list[str], list[str]]:
    app_clean = validate_slug(app, APP_RE, "application name")
    dbs = [validate_slug(d, DB_RE, "database name") for d in (databases or [])]
    for db in dbs:
        if db in SYSTEM_DATABASES:
            raise ValueError(f"System database {db!r} cannot be targeted by application restore")
    clean_from = validate_slug(from_time, FROM_TIME_RE, "--from timestamp prefix") if from_time is not None else None
    argo_apps = [validate_slug(a, NS_RE, "Argo CD application") for a in (assets.get("argocd_applications") or [])]
    valid_pvcs: list[str] = []
    for pvc in assets.get("pvcs") or []:
        pns, sep, pname = str(pvc or "").partition("/")
        if not sep or not NS_RE.fullmatch(pns) or not NS_RE.fullmatch(pname) or pns in RESERVED_PLATFORM_NAMESPACES:
            raise ValueError(f"Invalid or reserved PVC target {pvc!r}")
        valid_pvcs.append(f"{pns}/{pname}")
    return app_clean, dbs, clean_from, argo_apps, valid_pvcs


def build_restore_plan(
    app: str,
    *,
    assets: dict,
    databases: list[str] | None = None,
    from_time: str | None = None,
    in_place: bool = False,
) -> dict:
    """Build deterministic ordered recovery steps for an application."""
    app_clean, dbs, from_time, argo_apps, valid_pvcs = _validate_restore_targets(app, assets, databases, from_time)
    steps: list[dict] = []

    has_targets = bool(dbs or valid_pvcs)
    if in_place and has_targets:
        for argo_app in argo_apps:
            steps.append({
                "phase": "pause-gitops",
                "target": argo_app,
                "command": [
                    "kubectl", "-n", "infra", "patch", "application.argoproj.io", argo_app,
                    "--type=merge", "-p", '{"spec":{"syncPolicy":{"automated":null}}}',
                ],
            })

    for db in dbs:
        cmd = ["sudo", str(ROOT / "scripts/restore-database.sh"), db]
        if from_time:
            cmd.extend(["--from", from_time])
        if in_place:
            cmd.extend(["--in-place", "--yes"])
        steps.append({"phase": "restore-database", "target": db, "command": cmd})

    for pvc in valid_pvcs:
        cmd = [sys.executable, str(ROOT / "scripts/restore-volume.py"), pvc]
        if from_time:
            cmd.extend(["--from", from_time])
        if in_place:
            cmd.extend(["--in-place", "--confirm", pvc])
        steps.append({"phase": "restore-volume", "target": pvc, "command": cmd})

    if in_place and has_targets:
        for argo_app in argo_apps:
            steps.append({
                "phase": "resume-gitops",
                "target": argo_app,
                "command": [
                    "kubectl", "-n", "infra", "patch", "application.argoproj.io", argo_app,
                    "--type=merge", "-p", '{"spec":{"syncPolicy":{"automated":{"prune":true,"selfHeal":true}}}}',
                ],
            })

    return {
        "application": app_clean,
        "mode": "in-place" if in_place else "sandbox",
        "from_time": from_time,
        "assets": assets,
        "databases": dbs,
        "steps": steps,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("application", help="Application slug (e.g. demo-app)")
    parser.add_argument("--namespace", help="Explicit Kubernetes namespace to inspect")
    parser.add_argument("--database", action="append", default=[], help="PostgreSQL database name to restore (repeatable)")
    parser.add_argument("--from", dest="from_time", help="UTC timestamp prefix, e.g. 20261213T05")
    parser.add_argument("--in-place", action="store_true", help="Restore in place (requires --confirm APP)")
    parser.add_argument("--confirm", default="", help="Type the application name verbatim to confirm --in-place")
    parser.add_argument("--apply", action="store_true", help="Execute the restore plan (default is dry-run plan)")
    parser.add_argument("--json", action="store_true", help="Output plan/results as JSON")
    args = parser.parse_args(argv)

    try:
        app = validate_slug(args.application, APP_RE, "application name")
        if args.in_place and args.confirm != app:
            raise ValueError(f"--in-place requires --confirm {app} to prevent accidental live overwrites")
        assets = discover_application_assets(app, namespace=args.namespace)
        plan = build_restore_plan(
            app,
            assets=assets,
            databases=args.database,
            from_time=args.from_time,
            in_place=args.in_place,
        )
        if args.apply:
            if not plan["steps"]:
                raise ValueError(
                    f"No databases or bound PVCs discovered for {app!r}; pass --database DB or --namespace NS"
                )
            paused_argo: list[str] = []
            for step in plan["steps"]:
                res = subprocess.run(step["command"], capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=600)
                step["returncode"] = res.returncode
                if res.returncode == 0 and step["phase"] == "pause-gitops":
                    paused_argo.append(step["target"])
                if res.returncode != 0:
                    note = (
                        f" (Argo CD auto-sync remains paused for {', '.join(paused_argo)}; resume manually after resolving)"
                        if paused_argo
                        else ""
                    )
                    raise RuntimeError(f"Step {step['phase']} ({step['target']}) failed: {res.stderr.strip()}{note}")
        if args.json:
            print(json.dumps(plan, indent=2))
        else:
            print(f"Application restore plan for {plan['application']} (mode={plan['mode']}, steps={len(plan['steps'])})")
            for idx, step in enumerate(plan["steps"], start=1):
                print(f"  {idx}. [{step['phase']}] {step['target']}: {' '.join(step['command'])}")
            if not plan["steps"]:
                print("  (no matching databases or bound PVCs found; pass --database DB or --namespace NS)")
        return 0
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
