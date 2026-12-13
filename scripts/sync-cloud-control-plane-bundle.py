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
    "scripts/render-cloud-console.py",
    "scripts/lib/console/console.css",
    "scripts/lib/console/console.js",
    "scripts/lib/api_gateway_service.py",
    "scripts/lib/cloud_billing.py",
    "scripts/lib/cloud_control_plane.py",
    "scripts/lib/cloud_fleet.py",
    "scripts/lib/cloud_images.py",
    "scripts/lib/cloud_oidc.py",
    "scripts/lib/cloud_placement.py",
    "scripts/lib/cloud_regions.py",
    "scripts/lib/cloud_sizes.py",
    "scripts/lib/cloud_tofu.py",
    "scripts/lib/cloud_validation.py",
    "scripts/lib/cozystack_driver.py",
    "scripts/lib/operator_transparency_log.py",
    "scripts/lib/project_drains.py",
)

YAML_TO_JSON_CONFIGS = (
    ("config/cloud-sizes.yaml", "cloud-sizes.json"),
    ("config/price-history.yaml", "price-history.json"),
    ("config/vm-images.yaml", "vm-images.json"),
)


def build_bundle_configmap(root: Path = ROOT, *, namespace: str = "infra", name: str = "cloud-control-plane-bundle") -> dict:
    """Build a flat Kubernetes ConfigMap manifest holding all runtime scripts & JSON catalogues."""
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
        data[json_name] = json.dumps(parsed, indent=2, sort_keys=True) + "\n"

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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--namespace", default="infra")
    parser.add_argument("--name", default="cloud-control-plane-bundle")
    parser.add_argument("--output", help="Write ConfigMap JSON to this path instead of stdout")
    parser.add_argument("--apply", action="store_true", help="Apply ConfigMap to the cluster via kubectl server-side apply")
    args = parser.parse_args(argv)

    cm = build_bundle_configmap(ROOT, namespace=args.namespace, name=args.name)
    rendered = json.dumps(cm, indent=2, sort_keys=True) + "\n"

    if args.apply:
        proc = subprocess.run(
            ["kubectl", "apply", "--server-side", "-f", "-"],
            input=rendered,
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr)
            return proc.returncode
        sys.stdout.write(proc.stdout)
        return 0

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
