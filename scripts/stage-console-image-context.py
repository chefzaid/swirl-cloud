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
import os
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


def _safe_write_bytes(path: Path, data: bytes) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing to write staged OCI file through symlink: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags, 0o644), "wb") as handle:
        handle.write(data)


def _safe_filename(name: str) -> str:
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        raise ValueError(f"Unsafe staged filename: {name!r}")
    return name


def stage_oci_context(output_dir: Path, *, root: Path = ROOT) -> dict:
    """Write Containerfile, /app, /app-docs, and deterministic MANIFEST.json into output_dir."""
    sync_mod = _load_sync_module()
    bundle_cm = sync_mod.build_bundle_configmap(root=root)
    docs_cm = sync_mod.build_docs_configmap(root=root)

    out = Path(output_dir)
    if out.is_symlink():
        raise ValueError(f"Refusing to stage OCI build context through symlinked directory: {out}")
    app_dir = out / "app"
    docs_dir = out / "app-docs"
    if app_dir.is_symlink() or docs_dir.is_symlink():
        raise ValueError(f"Refusing to stage OCI build context through symlinked subdirectory under: {out}")
    app_dir.mkdir(parents=True, exist_ok=True)
    docs_dir.mkdir(parents=True, exist_ok=True)

    checksums: dict[str, str] = {}
    for fname, content in sorted(bundle_cm["data"].items()):
        _safe_filename(fname)
        raw = content.encode("utf-8")
        _safe_write_bytes(app_dir / fname, raw)
        checksums[f"app/{fname}"] = hashlib.sha256(raw).hexdigest()

    for fname, b64 in sorted((bundle_cm.get("binaryData") or {}).items()):
        _safe_filename(fname)
        raw = base64.b64decode(b64)
        _safe_write_bytes(app_dir / fname, raw)
        checksums[f"app/{fname}"] = hashlib.sha256(raw).hexdigest()

    for fname, content in sorted(docs_cm["data"].items()):
        _safe_filename(fname)
        raw = content.encode("utf-8")
        _safe_write_bytes(docs_dir / fname, raw)
        checksums[f"app-docs/{fname}"] = hashlib.sha256(raw).hexdigest()

    for fname, b64 in sorted((docs_cm.get("binaryData") or {}).items()):
        _safe_filename(fname)
        raw = base64.b64decode(b64)
        _safe_write_bytes(docs_dir / fname, raw)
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
    _safe_write_bytes(out / "Containerfile", containerfile.encode("utf-8"))
    checksums["Containerfile"] = hashlib.sha256(containerfile.encode("utf-8")).hexdigest()

    total_bytes = sum(
        (out / rel).stat().st_size for rel in checksums
    )
    manifest = {
        "schemaVersion": 1,
        "baseImage": BASE_IMAGE,
        "appFiles": len(bundle_cm["data"]) + len(bundle_cm.get("binaryData") or {}),
        "docsFiles": len(docs_cm["data"]) + len(docs_cm.get("binaryData") or {}),
        "totalBytes": total_bytes,
        "files": checksums,
    }
    manifest["contextSha256"] = hashlib.sha256(
        json.dumps(checksums, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    _safe_write_bytes(out / "MANIFEST.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"))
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
