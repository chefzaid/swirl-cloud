#!/usr/bin/env python3
"""Apply a Kubernetes manifest file, honoring Argo CD ServerSideApply=true annotations.

Objects larger than Kubernetes' 256 KiB annotation limit (such as the Keycloak
password blacklist and Prometheus configuration ConfigMaps) carry
`argocd.argoproj.io/sync-options: ServerSideApply=true` so Argo CD applies them
without a `last-applied-configuration` annotation. Client-side `kubectl apply`
would reject those objects during initial installation or Ansible reconciliation;
this wrapper splits them onto `kubectl apply --server-side --force-conflicts`
while keeping all other objects on standard client-side `kubectl apply`.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys

import yaml

DEFAULT_FIELD_MANAGER = "swirl-cloud-installer"


def uses_server_side_apply(doc: dict) -> bool:
    meta = doc.get("metadata") or {}
    annotations = meta.get("annotations") or {}
    raw_opts = annotations.get("argocd.argoproj.io/sync-options", "")
    return any(opt.strip() == "ServerSideApply=true" for opt in str(raw_opts).split(","))


def split_manifest_documents(raw_yaml: str) -> tuple[list[dict], list[dict]]:
    client_docs: list[dict] = []
    ssa_docs: list[dict] = []
    for doc in yaml.safe_load_all(raw_yaml):
        if not doc:
            continue
        if uses_server_side_apply(doc):
            ssa_docs.append(doc)
        else:
            client_docs.append(doc)
    return client_docs, ssa_docs


def _run_kubectl(args: list[str], payload: str) -> None:
    result = subprocess.run(
        ["kubectl", *args],
        input=payload,
        text=True,
        check=False,
        timeout=300,
    )
    if result.returncode != 0:
        raise SystemExit(result.returncode)


def apply_manifest_file(
    path: Path,
    *,
    dry_run: str = "",
    field_manager: str = DEFAULT_FIELD_MANAGER,
) -> tuple[int, int]:
    if path.is_symlink():
        raise ValueError(f"Refusing symlinked manifest file: {path}")
    raw = path.read_text(encoding="utf-8")
    client_docs, ssa_docs = split_manifest_documents(raw)
    dry_args = [f"--dry-run={dry_run}"] if dry_run else []
    if client_docs:
        _run_kubectl(["apply", *dry_args, "-f", "-"], yaml.safe_dump_all(client_docs, sort_keys=False))
    if ssa_docs:
        _run_kubectl(
            ["apply", "--server-side", "--force-conflicts", f"--field-manager={field_manager}", *dry_args, "-f", "-"],
            yaml.safe_dump_all(ssa_docs, sort_keys=False),
        )
    return len(client_docs), len(ssa_docs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path, help="Kubernetes manifest YAML file(s) to apply")
    parser.add_argument("--dry-run", default="", choices=("", "client", "server"), help="Optional kubectl --dry-run mode")
    parser.add_argument("--field-manager", default=DEFAULT_FIELD_MANAGER, help="Field manager for ServerSideApply objects")
    args = parser.parse_args(argv)
    for manifest in args.files:
        apply_manifest_file(manifest, dry_run=args.dry_run, field_manager=args.field_manager)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, yaml.YAMLError, subprocess.SubprocessError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        raise SystemExit(1)
