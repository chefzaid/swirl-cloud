#!/usr/bin/env python3
"""Sync and verify Swirl Cloud VM golden images into CDI DataSources (Phase 1.2).

Replaces synthetic placeholder digests in config/vm-images.yaml with real
upstream SHA-256 checksums published by Ubuntu, Debian, AlmaLinux, and Talos,
and renders/applies CDI DataVolume + DataSource manifests into `swirl-vm-images`
so KubeVirt VMs clone from verified golden disks in seconds.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.request import Request, urlopen

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CATALOG = ROOT / "config" / "vm-images.yaml"
GOLDEN_NAMESPACE = "swirl-vm-images"

# Canonical upstream cloud-image sources & SHA256SUMS URLs.
UPSTREAM_SOURCES = {
    "ubuntu-26.04-lts": {
        "x86_64": {
            "url": "https://cloud-images.ubuntu.com/resolute/current/resolute-server-cloudimg-amd64.img",
            "sums_url": "https://cloud-images.ubuntu.com/resolute/current/SHA256SUMS",
            "filename": "resolute-server-cloudimg-amd64.img",
        },
        "arm64": {
            "url": "https://cloud-images.ubuntu.com/resolute/current/resolute-server-cloudimg-arm64.img",
            "sums_url": "https://cloud-images.ubuntu.com/resolute/current/SHA256SUMS",
            "filename": "resolute-server-cloudimg-arm64.img",
        },
    },
    "ubuntu-24.04-lts": {
        "x86_64": {
            "url": "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img",
            "sums_url": "https://cloud-images.ubuntu.com/noble/current/SHA256SUMS",
            "filename": "noble-server-cloudimg-amd64.img",
        },
        "arm64": {
            "url": "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-arm64.img",
            "sums_url": "https://cloud-images.ubuntu.com/noble/current/SHA256SUMS",
            "filename": "noble-server-cloudimg-arm64.img",
        },
    },
    "debian-13": {
        "x86_64": {
            "url": "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2",
            "sums_url": "https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS",
            "filename": "debian-13-genericcloud-amd64.qcow2",
        },
        "arm64": {
            "url": "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-arm64.qcow2",
            "sums_url": "https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS",
            "filename": "debian-13-genericcloud-arm64.qcow2",
        },
    },
    "almalinux-10": {
        "x86_64": {
            "url": "https://repo.almalinux.org/almalinux/10/cloud/x86_64/images/AlmaLinux-10-GenericCloud-latest.x86_64.qcow2",
            "sums_url": "https://repo.almalinux.org/almalinux/10/cloud/x86_64/images/CHECKSUM",
            "filename": "AlmaLinux-10-GenericCloud-latest.x86_64.qcow2",
        },
        "arm64": {
            "url": "https://repo.almalinux.org/almalinux/10/cloud/aarch64/images/AlmaLinux-10-GenericCloud-latest.aarch64.qcow2",
            "sums_url": "https://repo.almalinux.org/almalinux/10/cloud/aarch64/images/CHECKSUM",
            "filename": "AlmaLinux-10-GenericCloud-latest.aarch64.qcow2",
        },
    },
    "almalinux-9": {
        "x86_64": {
            "url": "https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-latest.x86_64.qcow2",
            "sums_url": "https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/CHECKSUM",
            "filename": "AlmaLinux-9-GenericCloud-latest.x86_64.qcow2",
        },
        "arm64": {
            "url": "https://repo.almalinux.org/almalinux/9/cloud/aarch64/images/AlmaLinux-9-GenericCloud-latest.aarch64.qcow2",
            "sums_url": "https://repo.almalinux.org/almalinux/9/cloud/aarch64/images/CHECKSUM",
            "filename": "AlmaLinux-9-GenericCloud-latest.aarch64.qcow2",
        },
    },
    "rocky-10": {
        "x86_64": {
            "url": "https://dl.rockylinux.org/pub/rocky/10/images/x86_64/Rocky-10-GenericCloud-Base.latest.x86_64.qcow2",
            "sums_url": "https://dl.rockylinux.org/pub/rocky/10/images/x86_64/CHECKSUM",
            "filename": "Rocky-10-GenericCloud-Base.latest.x86_64.qcow2",
        },
        "arm64": {
            "url": "https://dl.rockylinux.org/pub/rocky/10/images/aarch64/Rocky-10-GenericCloud-Base.latest.aarch64.qcow2",
            "sums_url": "https://dl.rockylinux.org/pub/rocky/10/images/aarch64/CHECKSUM",
            "filename": "Rocky-10-GenericCloud-Base.latest.aarch64.qcow2",
        },
    },
    "talos-1.15-immutable": {
        "x86_64": {
            "url": "https://github.com/siderolabs/talos/releases/download/v1.15.0/metal-amd64.raw.zst",
            "sums_url": "https://github.com/siderolabs/talos/releases/download/v1.15.0/sha256sum.txt",
            "filename": "metal-amd64.raw.zst",
        },
        "arm64": {
            "url": "https://github.com/siderolabs/talos/releases/download/v1.15.0/metal-arm64.raw.zst",
            "sums_url": "https://github.com/siderolabs/talos/releases/download/v1.15.0/sha256sum.txt",
            "filename": "metal-arm64.raw.zst",
        },
    },
    "talos-1.9-immutable": {
        "x86_64": {
            "url": "https://github.com/siderolabs/talos/releases/download/v1.9.6/metal-amd64.raw.zst",
            "sums_url": "https://github.com/siderolabs/talos/releases/download/v1.9.6/sha256sum.txt",
            "filename": "metal-amd64.raw.zst",
        },
        "arm64": {
            "url": "https://github.com/siderolabs/talos/releases/download/v1.9.6/metal-arm64.raw.zst",
            "sums_url": "https://github.com/siderolabs/talos/releases/download/v1.9.6/sha256sum.txt",
            "filename": "metal-arm64.raw.zst",
        },
    },
}

SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?(\S+)\s*$")
BSD_SHA256_RE = re.compile(r"^SHA256\s*\(([^)]+)\)\s*=\s*([0-9a-f]{64})\s*$")


def parse_checksum_manifest(text: str, filename: str) -> str | None:
    """Extract a 64-hex SHA-256 digest for filename from GNU or BSD checksum text."""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = SHA256_LINE_RE.match(line)
        if m and m.group(2).rsplit("/", 1)[-1] == filename:
            return m.group(1).lower()
        m2 = BSD_SHA256_RE.match(line)
        if m2 and m2.group(1).rsplit("/", 1)[-1] == filename:
            return m2.group(2).lower()
    return None


MAX_CHECKSUM_BYTES = 2 * 1024 * 1024


def fetch_text(url: str, *, timeout: float = 20.0, max_bytes: int = MAX_CHECKSUM_BYTES) -> str:
    req = Request(url, headers={"User-Agent": "swirl-cloud-image-sync/1.0"})
    with urlopen(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError(f"Checksum manifest at {url} exceeded {max_bytes} bytes")
        return raw.decode("utf-8", errors="replace")


def _cdi_namespace_and_rbac_docs() -> list[dict]:
    return [
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": GOLDEN_NAMESPACE,
                "labels": {
                    "app.kubernetes.io/part-of": "swirl-cloud",
                    "pod-security.kubernetes.io/enforce": "baseline",
                    "pod-security.kubernetes.io/warn": "restricted",
                },
            },
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "swirl-golden-image-cloner", "namespace": GOLDEN_NAMESPACE},
            "rules": [
                {"apiGroups": ["cdi.kubevirt.io"], "resources": ["datavolumes/source"], "verbs": ["create"]},
                {"apiGroups": [""], "resources": ["pods", "persistentvolumeclaims"], "verbs": ["get", "list"]},
            ],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "swirl-golden-image-cloner", "namespace": GOLDEN_NAMESPACE},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "swirl-golden-image-cloner"},
            "subjects": [{"kind": "Group", "apiGroup": "rbac.authorization.k8s.io", "name": "system:serviceaccounts"}],
        },
    ]


def _build_cdi_image_docs(
    img: dict,
    *,
    arch: str,
    storage_class: str,
    mirror_base_url: str | None,
) -> list[dict]:
    img_id = str(img.get("id") or "")
    arch_info = (img.get("architectures") or {}).get(arch)
    if not arch_info:
        return []
    src_url = arch_info.get("sourceUrl") or (UPSTREAM_SOURCES.get(img_id, {}).get(arch, {}).get("url"))
    if mirror_base_url:
        fname = UPSTREAM_SOURCES.get(img_id, {}).get(arch, {}).get("filename") or f"{img_id}-{arch}.img"
        src_url = f"{mirror_base_url.rstrip('/')}/{img_id}/{fname}"
    if not src_url:
        return []
    size_mib = int(arch_info.get("sizeMiB") or 1024)
    # Allocate generous PVC headroom (RHEL/AlmaLinux/Rocky GenericCloud virtual disks are 10GiB -> 12Gi; Ubuntu/Debian -> >=5Gi).
    min_gib = 12 if img.get("osFamily") in ("almalinux", "rocky") else 5
    pvc_gib = max(min_gib, min(20, (size_mib * 6 + 1023) // 1024))
    kname = re.sub(r"[^a-z0-9-]+", "-", img_id.lower()).strip("-")[:63]
    labels = {
        "app.kubernetes.io/part-of": "swirl-cloud",
        "app.kubernetes.io/managed-by": "swirl-vm-image-sync",
        "swirl-cloud.io/vm-image": img_id,
        "swirl-cloud.io/arch": arch,
        "swirl-cloud.io/volume-backup": "excluded",
    }
    return [
        {
            "apiVersion": "cdi.kubevirt.io/v1beta1",
            "kind": "DataVolume",
            "metadata": {
                "name": kname,
                "namespace": GOLDEN_NAMESPACE,
                "labels": labels,
                "annotations": {
                    "cdi.kubevirt.io/storage.bind.immediate.completed": "true",
                    "swirl-cloud.io/sha256": str(arch_info.get("sha256") or ""),
                },
            },
            "spec": {
                "source": {"http": {"url": src_url}},
                "storage": {
                    "accessModes": ["ReadWriteOnce"],
                    "volumeMode": "Filesystem",
                    "storageClassName": storage_class,
                    "resources": {"requests": {"storage": f"{pvc_gib}Gi"}},
                },
            },
        },
        {
            "apiVersion": "cdi.kubevirt.io/v1beta1",
            "kind": "DataSource",
            "metadata": {"name": kname, "namespace": GOLDEN_NAMESPACE, "labels": labels},
            "spec": {"source": {"pvc": {"name": kname, "namespace": GOLDEN_NAMESPACE}}},
        },
    ]


def render_cdi_manifests(
    catalog: dict,
    *,
    arch: str = "x86_64",
    storage_class: str = "longhorn",
    only_ids: set[str] | None = None,
    mirror_base_url: str | None = None,
) -> list[dict]:
    """Render CDI DataVolume + DataSource manifests in swirl-vm-images."""
    docs = _cdi_namespace_and_rbac_docs()
    for img in catalog.get("images") or []:
        img_id = str(img.get("id") or "")
        if not img_id or (only_ids and img_id not in only_ids):
            continue
        docs.extend(_build_cdi_image_docs(img, arch=arch, storage_class=storage_class, mirror_base_url=mirror_base_url))
    return docs


def _update_image_arches(img: dict, sources: dict, cache: dict[str, str], today: str, updated: dict) -> None:
    img_id = img["id"]
    for arch, meta in sources.items():
        if arch not in (img.get("architectures") or {}):
            continue
        surl = meta["sums_url"]
        if surl not in cache:
            cache[surl] = fetch_text(surl)
        digest = parse_checksum_manifest(cache[surl], meta["filename"])
        if digest:
            img["architectures"][arch]["sha256"] = digest
            img["architectures"][arch]["sourceUrl"] = meta["url"]
            img["builtAt"] = today
            updated[f"{img_id}/{arch}"] = digest


def update_digests_from_upstream(catalog_path: Path, *, only_ids: set[str] | None = None) -> dict:
    doc = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    updated = {}
    cache: dict[str, str] = {}
    for img in doc.get("images") or []:
        img_id = img["id"]
        if only_ids and img_id not in only_ids:
            continue
        sources = UPSTREAM_SOURCES.get(img_id)
        if not sources:
            continue
        _update_image_arches(img, sources, cache, today, updated)
    catalog_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return updated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", default=str(DEFAULT_CATALOG))
    parser.add_argument("--arch", default="x86_64", choices=("x86_64", "arm64"))
    parser.add_argument("--storage-class", default="longhorn")
    parser.add_argument("--only", help="Comma-separated image IDs to process")
    parser.add_argument("--mirror-base-url", help="Optional internal S3/HTTP mirror base URL")
    parser.add_argument("--verify-upstream", action="store_true", help="Fetch real upstream SHA-256 digests and update catalog")
    parser.add_argument("--render-cdi", action="store_true", help="Print CDI DataVolume + DataSource YAML to stdout")
    parser.add_argument("--apply-cdi", action="store_true", help="Apply CDI DataVolume + DataSource manifests via kubectl")
    args = parser.parse_args()

    only_ids = {x.strip() for x in args.only.split(",") if x.strip()} if args.only else None
    cat_path = Path(args.catalog)

    if args.verify_upstream:
        res = update_digests_from_upstream(cat_path, only_ids=only_ids)
        print(json.dumps({"updated_digests": res}, indent=2))

    catalog = yaml.safe_load(cat_path.read_text(encoding="utf-8"))
    if args.render_cdi or args.apply_cdi:
        docs = render_cdi_manifests(
            catalog,
            arch=args.arch,
            storage_class=args.storage_class,
            only_ids=only_ids,
            mirror_base_url=args.mirror_base_url,
        )
        rendered = yaml.safe_dump_all(docs, sort_keys=False)
        if args.render_cdi:
            sys.stdout.write(rendered)
        if args.apply_cdi:
            subprocess.run(
                ["kubectl", "--request-timeout=30s", "apply", "-f", "-"],
                input=rendered, text=True, check=True, timeout=120,
            )


if __name__ == "__main__":
    main()
