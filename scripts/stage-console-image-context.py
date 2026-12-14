#!/usr/bin/env python3
"""Stage a reproducible, zero-CDN OCI build context for cloud-control-plane + Web Console (ADR 0054).

Eliminates Kubernetes's 1 MiB ConfigMap ceiling when graduating to large vendored
zero-CDN browser assets (xterm.js, noVNC, TypeScript SPA) while keeping 100%
stdlib-only Python runtime, non-root UID 10001, readOnlyRootFilesystem, and zero
external network calls during container build.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
BASE_IMAGE = (
    "docker.io/library/python:3.14.10-alpine"
    "@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67"
)


def _load_sync_module():
    spec = importlib.util.spec_from_file_location(
        "sync_bundle_oci", ROOT / "scripts/sync-cloud-control-plane-bundle.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def stage_oci_context(output_dir: Path, *, root: Path = ROOT) -> dict:
    """Write Containerfile, /app, /app-docs, and deterministic MANIFEST.json into output_dir."""
    sync_mod = _load_sync_module()
    bundle_cm = sync_mod.build_bundle_configmap(root=root)
    docs_cm = sync_mod.build_docs_configmap(root=root)

    out = Path(output_dir)
    app_dir = out / "app"
    docs_dir = out / "app-docs"
    app_dir.mkdir(parents=True, exist_ok=True)
    docs_dir.mkdir(parents=True, exist_ok=True)

    checksums: dict[str, str] = {}
    for fname, content in sorted(bundle_cm["data"].items()):
        target = app_dir / fname
        target.write_text(content, encoding="utf-8")
        checksums[f"app/{fname}"] = hashlib.sha256(content.encode("utf-8")).hexdigest()

    for fname, b64 in sorted((bundle_cm.get("binaryData") or {}).items()):
        raw = base64.b64decode(b64)
        target = app_dir / fname
        target.write_bytes(raw)
        checksums[f"app/{fname}"] = hashlib.sha256(raw).hexdigest()

    for fname, content in sorted(docs_cm["data"].items()):
        target = docs_dir / fname
        target.write_text(content, encoding="utf-8")
        checksums[f"app-docs/{fname}"] = hashlib.sha256(content.encode("utf-8")).hexdigest()

    for fname, b64 in sorted((docs_cm.get("binaryData") or {}).items()):
        raw = base64.b64decode(b64)
        target = docs_dir / fname
        target.write_bytes(raw)
        checksums[f"app-docs/{fname}"] = hashlib.sha256(raw).hexdigest()

    containerfile = "\n".join([
        f"FROM {BASE_IMAGE}",
        "LABEL org.opencontainers.image.title=\"swirl-cloud-control-plane\"",
        "LABEL org.opencontainers.image.description=\"Swirl Cloud Control Plane and Zero-CDN Web Console\"",
        "ENV PYTHONPATH=\"/app:/app/libs.zip:/app-docs:/app-docs/docs-libs.zip\"",
        "COPY --chown=10001:10001 app/ /app/",
        "COPY --chown=10001:10001 app-docs/ /app-docs/",
        "USER 10001:10001",
        "EXPOSE 8090",
        "ENTRYPOINT [\"python3\", \"/app/cloud-api.py\"]",
        "",
    ])
    (out / "Containerfile").write_text(containerfile, encoding="utf-8")
    checksums["Containerfile"] = hashlib.sha256(containerfile.encode("utf-8")).hexdigest()

    manifest = {
        "schemaVersion": 1,
        "baseImage": BASE_IMAGE,
        "appFiles": len(bundle_cm["data"]) + len(bundle_cm.get("binaryData") or {}),
        "docsFiles": len(docs_cm["data"]) + len(docs_cm.get("binaryData") or {}),
        "totalBytes": sum(len(v.encode("utf-8")) for v in bundle_cm["data"].values())
        + sum(len(v.encode("utf-8")) for v in docs_cm["data"].values()),
        "files": checksums,
    }
    manifest["contextSha256"] = hashlib.sha256(
        json.dumps(checksums, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    (out / "MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="Directory where the OCI build context will be written")
    parser.add_argument("--json", action="store_true", help="Print MANIFEST summary as JSON")
    args = parser.parse_args(argv)
    manifest = stage_oci_context(Path(args.output))
    if args.json:
        print(json.dumps(manifest, indent=2, sort_keys=True))
    else:
        print(
            f"[OK] Staged OCI build context in {args.output}: "
            f"{manifest['appFiles']} /app files + {manifest['docsFiles']} /app-docs files "
            f"({manifest['totalBytes']} bytes, sha256={manifest['contextSha256'][:16]})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
