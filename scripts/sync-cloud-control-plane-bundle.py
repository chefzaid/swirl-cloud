#!/usr/bin/env python3
"""Package the Swirl Cloud Control Plane + Web Console runtime into ConfigMap cloud-control-plane-bundle.

Converts YAML catalogues (`cloud-sizes.yaml`, `price-history.yaml`, `vm-images.yaml`)
into JSON so the in-cluster `python:3.14-alpine` pod runs 100% on the Python standard
library with zero external pip installs or PyYAML requirements.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]

BUNDLE_SCRIPTS = (
    "scripts/cloud-api.py",
    "scripts/cloud-bill-quote.py",
    "scripts/import-vmware.py",
    "scripts/render-cloud-console.py",
    "scripts/lib/api_gateway_service.py",
    "scripts/lib/app_edge_rules.py",
    "scripts/lib/app_jobs_compiler.py",
    "scripts/lib/auditor_room.py",
    "scripts/lib/cloud_billing.py",
    "scripts/lib/cloud_buckets.py",
    "scripts/lib/cloud_control_plane.py",
    "scripts/lib/cloud_dev_workspace.py",
    "scripts/lib/cloud_firewall.py",
    "scripts/lib/cloud_fleet.py",
    "scripts/lib/cloud_images.py",
    "scripts/lib/cloud_oidc.py",
    "scripts/lib/cloud_placement.py",
    "scripts/lib/cloud_regions.py",
    "scripts/lib/cloud_sizes.py",
    "scripts/lib/cloud_tofu.py",
    "scripts/lib/cloud_validation.py",
    "scripts/lib/cloud_vpn.py",
    "scripts/lib/console_governance.py",
    "scripts/lib/cozystack_driver.py",
    "scripts/lib/data_act_exit.py",
    "scripts/lib/deployment_webhooks.py",
    "scripts/lib/office_hours.py",
    "scripts/lib/operator_transparency_log.py",
    "scripts/lib/partner_branding.py",
    "scripts/lib/project_drains.py",
    "scripts/lib/support_access_broker.py",
    "scripts/lib/team_config_store.py",
)

DOCS_STATIC_FILES = (
    "scripts/lib/console/console.css",
    "scripts/lib/console/console.js",
)

YAML_TO_JSON_CONFIGS = (
    ("config/cloud-sizes.yaml", "cloud-sizes.json"),
    ("config/price-history.yaml", "price-history.json"),
    ("config/vm-images.yaml", "vm-images.json"),
)

DOCS_YAML_TO_JSON_CONFIGS = (
    ("config/addon-catalogue.yaml", "addon-catalogue.json"),
    ("config/ai-models.yaml", "ai-models.json"),
    ("config/runtime-support.yaml", "runtime-support.json"),
    ("k8s/files/compliance-controls.yaml", "compliance-controls.json"),
)


def compile_help_docs(root: Path = ROOT) -> dict:
    """Compile help/sections.yaml and all help/<section>/*.md pages into offline JSON."""
    help_root = root / "help"
    sections_raw = yaml.safe_load((help_root / "sections.yaml").read_text(encoding="utf-8")) or []
    sections = []
    articles = []
    for sec in sections_raw:
        sec_id = sec["id"]
        sec_dir = help_root / sec_id
        sec_articles = []
        if sec_dir.is_dir():
            for md_path in sorted(sec_dir.glob("*.md")):
                raw = md_path.read_text(encoding="utf-8")
                meta = {}
                body = raw
                if raw.startswith("---\n"):
                    parts = raw.split("\n---\n", 1)
                    if len(parts) == 2:
                        meta = yaml.safe_load(parts[0][4:]) or {}
                        body = parts[1].strip()
                slug = md_path.stem
                entry = {
                    "id": f"{sec_id}/{slug}",
                    "section": sec_id,
                    "slug": slug,
                    "title": str(meta.get("title") or slug.replace("-", " ").title()),
                    "description": str(meta.get("description") or ""),
                    "order": int(meta.get("order") or 99),
                    "updated": str(meta.get("updated") or ""),
                    "body": body,
                }
                sec_articles.append(entry)
        sec_articles.sort(key=lambda a: (a["order"], a["slug"]))
        sections.append({
            "id": sec_id,
            "title": str(sec.get("title") or sec_id),
            "description": str(sec.get("description") or ""),
            "count": len(sec_articles),
        })
        articles.extend(sec_articles)
    return {"schemaVersion": 1, "sections": sections, "articles": articles}


def _make_configmap(data: dict[str, str], *, namespace: str, name: str) -> dict:
    digest = hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {
                "app": "cloud-control-plane",
                "app.kubernetes.io/part-of": "swirl-cloud",
            },
            "annotations": {
                "argocd.argoproj.io/sync-options": "ServerSideApply=true",
                "swirl-cloud.io/bundle-sha256": digest,
            },
        },
        "data": data,
    }


def build_bundle_configmap(root: Path = ROOT, *, namespace: str = "infra", name: str = "cloud-control-plane-bundle") -> dict:
    """Build a flat Kubernetes ConfigMap holding runtime scripts & core pricing/image JSON."""
    data: dict[str, str] = {}
    for rel in BUNDLE_SCRIPTS:
        src = root / rel
        if not src.is_file():
            raise FileNotFoundError(f"Missing bundle script: {src}")
        data[src.name] = src.read_text(encoding="utf-8")

    for rel_yaml, json_name in YAML_TO_JSON_CONFIGS:
        src = root / rel_yaml
        if not src.is_file():
            raise FileNotFoundError(f"Missing bundle catalogue: {src}")
        parsed = yaml.safe_load(src.read_text(encoding="utf-8"))
        data[json_name] = json.dumps(parsed, separators=(",", ":"), sort_keys=True) + "\n"

    return _make_configmap(data, namespace=namespace, name=name)


def build_docs_configmap(root: Path = ROOT, *, namespace: str = "infra", name: str = "cloud-control-plane-docs") -> dict:
    """Build a dedicated ConfigMap holding compiled offline Help Center pages, UI assets & catalogues."""
    data: dict[str, str] = {}
    for rel in DOCS_STATIC_FILES:
        src = root / rel
        if not src.is_file():
            raise FileNotFoundError(f"Missing console UI asset: {src}")
        data[src.name] = src.read_text(encoding="utf-8")

    for rel_yaml, json_name in DOCS_YAML_TO_JSON_CONFIGS:
        src = root / rel_yaml
        if not src.is_file():
            raise FileNotFoundError(f"Missing docs catalogue: {src}")
        parsed = yaml.safe_load(src.read_text(encoding="utf-8"))
        data[json_name] = json.dumps(parsed, separators=(",", ":"), sort_keys=True) + "\n"

    if (root / "help/sections.yaml").is_file():
        docs_payload = compile_help_docs(root)
        data["help-docs.json"] = json.dumps(docs_payload, separators=(",", ":"), sort_keys=True) + "\n"

    return _make_configmap(data, namespace=namespace, name=name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--namespace", default="infra")
    parser.add_argument("--name", default="cloud-control-plane-bundle")
    parser.add_argument("--docs-name", default="cloud-control-plane-docs")
    parser.add_argument("--output", help="Write core bundle ConfigMap JSON to this path instead of stdout")
    parser.add_argument("--docs-output", help="Write docs/catalogues ConfigMap JSON to this path")
    parser.add_argument("--apply", action="store_true", help="Apply both ConfigMaps to the cluster via kubectl server-side apply")
    args = parser.parse_args(argv)

    cm = build_bundle_configmap(ROOT, namespace=args.namespace, name=args.name)
    docs_cm = build_docs_configmap(ROOT, namespace=args.namespace, name=args.docs_name)
    rendered = json.dumps(cm, indent=2, sort_keys=True) + "\n"
    rendered_docs = json.dumps(docs_cm, indent=2, sort_keys=True) + "\n"

    if args.apply:
        for payload in (rendered, rendered_docs):
            proc = subprocess.run(
                ["kubectl", "apply", "--server-side", "-f", "-"],
                input=payload,
                text=True,
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                sys.stderr.write(proc.stderr)
                return proc.returncode
            sys.stdout.write(proc.stdout)
        return 0

    if args.docs_output:
        dout = Path(args.docs_output)
        dout.parent.mkdir(parents=True, exist_ok=True)
        dout.write_text(rendered_docs, encoding="utf-8")

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")
    elif not args.docs_output:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
