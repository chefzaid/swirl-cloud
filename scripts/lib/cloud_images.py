#!/usr/bin/env python3
"""VM image catalogue, custom org-shared image registry & hardened cloud-init renderer (TODO §54)."""

from datetime import date
import ipaddress
import json
from pathlib import Path
import re

try:
    import yaml
except ImportError:
    yaml = None

import cloud_control_plane as cp
import cloud_validation as cv

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_VM_IMAGES_PATH = ROOT / "config/vm-images.yaml"
SHA256_RE = cv.SHA256_RE
HOSTNAME_RE = cv.DNS_LABEL_RE
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\Z")
S3_URI_RE = re.compile(r"^s3://[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]/[^\s\x00-\x1f\x7f]+\Z")
REGISTRY_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:/_-]{1,200}\Z")
PASSWORD_DOWNGRADE_RE = re.compile(r"passwordauthentication\s+yes|\bchpasswd\b", re.IGNORECASE)
RESERVED_NAMESPACES = frozenset({"infra", "kube-system", "kube-public", "kube-node-lease", "default"})
SSH_KEY_PREFIXES = ("ssh-ed25519 ", "ecdsa-sha2-nistp256 ", "ecdsa-sha2-nistp384 ", "ssh-rsa ")

CUSTOM_IMAGE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS vm_images (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    format TEXT NOT NULL,
    arch TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    source_uri TEXT NOT NULL,
    share_with_org INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
"""


class VmImageError(cp.ControlPlaneError):
    """Raised on invalid VM image metadata, architecture mismatch, or unsafe cloud-init."""


def ensure_vm_image_schema(plane):
    plane.conn.executescript(CUSTOM_IMAGE_SCHEMA_SQL)


def _validate_image_entry(entry: dict) -> str:
    iid = str(entry.get("id") or "")
    if not iid:
        raise VmImageError("VM image entry missing id")
    if entry.get("format") not in ("qcow2", "raw"):
        raise VmImageError(f"Image {iid!r} format must be qcow2 or raw")
    date.fromisoformat(str(entry["builtAt"]))
    date.fromisoformat(str(entry["eolDate"]))
    archs = entry.get("architectures") or {}
    if not archs:
        raise VmImageError(f"Image {iid!r} must declare at least one architecture")
    for arch, meta in archs.items():
        if arch not in ("x86_64", "arm64"):
            raise VmImageError(f"Image {iid!r} unsupported architecture {arch!r}")
        if not SHA256_RE.fullmatch(str(meta.get("sha256") or "")):
            raise VmImageError(f"Image {iid!r} ({arch}) requires a 64-hex sha256 checksum")
    return iid


def load_and_validate_images(path=DEFAULT_VM_IMAGES_PATH):
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    data = json.loads(raw) if (p.suffix.lower() == ".json" or yaml is None) else yaml.safe_load(raw)
    if not isinstance(data, dict) or data.get("schemaVersion") != 1:
        raise VmImageError(f"Invalid VM image catalogue schema in {p}")
    return {_validate_image_entry(entry): entry for entry in (data.get("images") or [])}


def _validate_custom_image_source_uri(source_uri) -> str:
    clean_uri = str(source_uri or "").strip()
    if not clean_uri:
        raise VmImageError("source_uri is required")
    if clean_uri.startswith("s3://"):
        if not S3_URI_RE.fullmatch(clean_uri) or ".." in clean_uri:
            raise VmImageError(f"Invalid S3 source_uri {source_uri!r}")
        return clean_uri
    if clean_uri.startswith("https://"):
        cv.validate_https_url_no_ssrf(clean_uri, label="source_uri", error_cls=VmImageError)
        return clean_uri
    raise VmImageError("source_uri must use 's3://' or external 'https://'")


def _validate_custom_image_inputs(image_format, arch, sha256, source_uri, share_with_org) -> str:
    if not isinstance(share_with_org, bool):
        raise VmImageError("share_with_org must be a boolean")
    if image_format not in ("qcow2", "raw"):
        raise VmImageError("Custom VM image format must be 'qcow2' or 'raw'")
    if arch not in ("x86_64", "arm64"):
        raise VmImageError(f"Unsupported architecture {arch!r}")
    if not SHA256_RE.fullmatch(str(sha256 or "")):
        raise VmImageError("Custom VM image must provide a verified 64-hex SHA-256 checksum")
    return _validate_custom_image_source_uri(source_uri)


def register_custom_image(plane, *, org_id, project_id, name, image_format, arch, sha256,
                          source_uri, share_with_org=False, actor="developer", role="developer",
                          allowed_actions=None, now=None):
    """Register a checksum-verified project or org-shared custom VM image (qcow2/raw)."""
    ensure_vm_image_schema(plane)
    plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions, now=now)
    clean_uri = _validate_custom_image_inputs(image_format, arch, sha256, source_uri, share_with_org)

    img_id = cp.new_id("img")
    ts = cp.iso(now)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO vm_images
               (id, org_id, project_id, name, format, arch, sha256, source_uri, share_with_org, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (img_id, org_id, project_id, name, image_format, arch, sha256, clean_uri,
             1 if share_with_org else 0, ts),
        )
        rec = dict(plane.conn.execute("SELECT * FROM vm_images WHERE id=?", (img_id,)).fetchone())
        plane._record_audit(actor, role, "image.register", org_id, project_id, img_id,
                            None, rec, "allowed", "custom VM image registered", now)
        plane.conn.execute("COMMIT")
        return rec
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def resolve_image(plane, *, org_id, project_id, image_id, arch="x86_64",
                  catalog_path=DEFAULT_VM_IMAGES_PATH):
    """Resolve an official catalogue image or accessible custom image for (org, project, arch)."""
    official = load_and_validate_images(catalog_path)
    if image_id in official:
        entry = official[image_id]
        if arch not in entry["architectures"]:
            raise VmImageError(f"Official image {image_id!r} has no {arch!r} build")
        return {
            "id": image_id,
            "origin": "official",
            "format": entry["format"],
            "arch": arch,
            "sha256": entry["architectures"][arch]["sha256"],
            "defaultUser": entry["defaultUser"],
        }

    ensure_vm_image_schema(plane)
    row = plane.conn.execute("SELECT * FROM vm_images WHERE id=?", (image_id,)).fetchone()
    if row is None:
        raise cp.NotFoundError(f"VM image {image_id!r} not found")
    if row["org_id"] != org_id:
        raise cp.AuthorizationError("Cross-organization VM image access is forbidden")
    if row["project_id"] != project_id and not row["share_with_org"]:
        raise cp.AuthorizationError("Custom VM image is private to another project in this organization")
    if row["arch"] != arch:
        raise VmImageError(f"Custom image {image_id!r} is {row['arch']!r}, cannot boot on {arch!r} host")
    return {
        "id": row["id"],
        "origin": "custom",
        "format": row["format"],
        "arch": row["arch"],
        "sha256": row["sha256"],
        "source_uri": row["source_uri"],
        "defaultUser": "ubuntu",
    }


def _parse_nameservers(nameservers) -> list[str]:
    if not isinstance(nameservers, (list, tuple)):
        raise VmImageError("nameservers must be a list of IP addresses")
    ns_addrs = []
    for ns_raw in nameservers:
        try:
            ns_addrs.append(str(ipaddress.ip_address(str(ns_raw).strip())))
        except ValueError as exc:
            raise VmImageError(f"Invalid nameserver IP {ns_raw!r}: {exc}") from None
    return ns_addrs


def _build_cloud_init_network_config(ipv4_cidr, gateway, nameservers):
    network_cfg = {"version": 2, "ethernets": {"eth0": {"dhcp4": True}}}
    if not ipv4_cidr:
        return network_cfg
    try:
        iface = ipaddress.IPv4Interface(str(ipv4_cidr).strip())
    except ValueError as exc:
        raise VmImageError(f"Invalid ipv4_cidr {ipv4_cidr!r}: {exc}") from None
    eth = {"dhcp4": False, "addresses": [str(iface)]}
    if gateway:
        try:
            gw_ip = ipaddress.IPv4Address(str(gateway).strip())
        except ValueError as exc:
            raise VmImageError(f"Invalid gateway IP {gateway!r}: {exc}") from None
        eth["routes"] = [{"to": "default", "via": str(gw_ip)}]
    if nameservers is not None:
        ns_addrs = _parse_nameservers(nameservers)
        if ns_addrs:
            eth["nameservers"] = {"addresses": ns_addrs}
    network_cfg["ethernets"]["eth0"] = eth
    return network_cfg


def _validate_cloud_init_ssh_keys(ssh_public_keys) -> list[str]:
    if not isinstance(ssh_public_keys, (list, tuple)):
        raise VmImageError("ssh_public_keys must be a list of SSH public key strings")
    keys = [str(k).strip() for k in ssh_public_keys if str(k).strip()]
    if not keys:
        raise VmImageError("At least one SSH public key is required (password login is disabled by default)")
    for k in keys:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in k):
            raise VmImageError("SSH public key must be a single line without control characters")
        if not k.startswith(SSH_KEY_PREFIXES):
            raise VmImageError(f"Unsupported or malformed SSH public key prefix: {k[:24]!r}")
    return keys


def _validate_cloud_init_commands(user_data_commands):
    if user_data_commands is not None and not isinstance(user_data_commands, (list, tuple)):
        raise VmImageError("user_data_commands must be a list of commands")
    cmds = list(user_data_commands or [])
    for cmd in cmds:
        if PASSWORD_DOWNGRADE_RE.search(str(cmd)):
            raise VmImageError("User-data may not enable SSH password authentication by default")
    return cmds


def render_cloud_init(*, hostname, ssh_public_keys, default_user="ubuntu",
                      user_data_commands=None, ipv4_cidr=None, gateway=None, nameservers=None):
    """Render hardened #cloud-config with key-only SSH (no password login by default)."""
    if not HOSTNAME_RE.fullmatch(str(hostname or "")):
        raise VmImageError(f"Invalid VM hostname {hostname!r}")
    clean_user = str(default_user or "").strip()
    if not USERNAME_RE.fullmatch(clean_user) or clean_user == "root":
        raise VmImageError(f"Invalid or forbidden default_user {default_user!r}")
    keys = _validate_cloud_init_ssh_keys(ssh_public_keys)
    cmds = _validate_cloud_init_commands(user_data_commands)

    cloud_cfg = {
        "hostname": hostname,
        "manage_etc_hosts": True,
        "ssh_pwauth": False,
        "disable_root": True,
        "users": [
            {
                "name": clean_user,
                "sudo": "ALL=(ALL) NOPASSWD:ALL",
                "lock_passwd": True,
                "ssh_authorized_keys": keys,
            }
        ],
    }
    if cmds:
        cloud_cfg["runcmd"] = cmds

    network_cfg = _build_cloud_init_network_config(ipv4_cidr, gateway, nameservers)
    body = yaml.safe_dump(cloud_cfg, sort_keys=False) if yaml is not None else json.dumps(cloud_cfg, indent=2)
    return {"user_data": "#cloud-config\n" + body, "network_config": network_cfg}


def _safe_dns_name(raw):
    return re.sub(r"[^a-z0-9-]+", "-", str(raw or "").lower()).strip("-")[:63].rstrip("-")


def _build_golden_image_docs(iid, entry, arch, arch_meta, ns, reg, sc, base_labels):
    ds_name = _safe_dns_name(iid)
    dv_name = _safe_dns_name(f"{iid}-{arch}")
    size_mib = int(arch_meta.get("sizeMiB") or 1024)
    size_gib = max(2, (size_mib + 1023) // 1024 + 1)
    digest = str(arch_meta["sha256"])
    img_labels = {**base_labels, "swirl-cloud.io/image-id": ds_name, "swirl-cloud.io/arch": arch}
    dv_doc = {
        "apiVersion": "cdi.kubevirt.io/v1beta1",
        "kind": "DataVolume",
        "metadata": {
            "name": dv_name,
            "namespace": ns,
            "labels": img_labels,
            "annotations": {
                "swirl-cloud.io/eol-date": str(entry["eolDate"]),
                "swirl-cloud.io/built-at": str(entry["builtAt"]),
                "swirl-cloud.io/sha256": digest,
            },
        },
        "spec": {
            "source": {
                "registry": {
                    "url": f"docker://{reg}/{ds_name}-{arch}@sha256:{digest}",
                    "pullMethod": "node",
                },
            },
            "storage": {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": sc,
                "resources": {"requests": {"storage": f"{size_gib}Gi"}},
            },
        },
    }
    ds_doc = {
        "apiVersion": "cdi.kubevirt.io/v1beta1",
        "kind": "DataSource",
        "metadata": {"name": ds_name, "namespace": ns, "labels": img_labels},
        "spec": {"source": {"pvc": {"name": dv_name, "namespace": ns}}},
    }
    summary = {
        "id": iid, "dataSource": ds_name, "dataVolume": dv_name,
        "arch": arch, "sizeGiB": size_gib, "eolDate": str(entry["eolDate"]),
    }
    return dv_doc, ds_doc, summary


def _validate_golden_image_render_args(arch, namespace, registry_prefix, storage_class):
    if arch not in ("x86_64", "arm64"):
        raise VmImageError(f"Unsupported architecture {arch!r}; choose 'x86_64' or 'arm64'")
    ns = str(namespace or "").strip()
    if not HOSTNAME_RE.fullmatch(ns) or ns in RESERVED_NAMESPACES:
        raise VmImageError(f"Invalid or reserved golden-image namespace {ns!r}")
    reg = str(registry_prefix or "").strip().rstrip("/")
    if not REGISTRY_PREFIX_RE.fullmatch(reg) or ".." in reg or "://" in reg:
        raise VmImageError(f"Invalid registry_prefix {registry_prefix!r}")
    sc = str(storage_class or "longhorn").strip()
    if not HOSTNAME_RE.fullmatch(sc):
        raise VmImageError(f"Invalid storage_class {sc!r}")
    return ns, reg, sc


def render_golden_image_manifests(
    catalog_path=DEFAULT_VM_IMAGES_PATH,
    *,
    arch="x86_64",
    namespace="swirl-vm-images",
    storage_class="longhorn",
    registry_prefix="registry.example.com/swirl-vm-images",
    as_of=None,
):
    """Render declarative CDI DataVolume + DataSource manifests for all non-EOL VM images.

    Every DataSource name matches cozystack_driver._k8s_name(image_id) inside
    ``swirl-vm-images`` so KubeVirt VirtualMachine.spec.dataVolumeTemplates
    clones directly from digest-pinned, checksum-verified golden disks.
    """
    ns, reg, sc = _validate_golden_image_render_args(arch, namespace, registry_prefix, storage_class)

    today = date.fromisoformat(as_of) if isinstance(as_of, str) else (as_of or date.today())
    images = load_and_validate_images(catalog_path)
    base_labels = {
        "app.kubernetes.io/managed-by": "swirl-cloud-control-plane",
        "swirl-cloud.io/component": "vm-golden-images",
    }
    docs = [{
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": ns,
            "labels": {
                **base_labels,
                "pod-security.kubernetes.io/enforce": "restricted",
                "pod-security.kubernetes.io/warn": "restricted",
                "pod-security.kubernetes.io/audit": "restricted",
            },
        },
    }]
    skipped_eol, included = [], []
    for iid in sorted(images):
        entry = images[iid]
        if date.fromisoformat(str(entry["eolDate"])) < today:
            skipped_eol.append(iid)
            continue
        arch_meta = (entry.get("architectures") or {}).get(arch)
        if not arch_meta:
            continue
        dv_doc, ds_doc, summary = _build_golden_image_docs(iid, entry, arch, arch_meta, ns, reg, sc, base_labels)
        docs.extend([dv_doc, ds_doc])
        included.append(summary)

    if not included:
        raise VmImageError(f"No non-EOL VM images available for arch {arch!r} as of {today.isoformat()}")

    yaml_text = "\n---\n".join(
        (yaml.safe_dump(d, sort_keys=True) if yaml is not None else json.dumps(d, indent=2, sort_keys=True) + "\n")
        for d in docs
    )
    return {
        "namespace": ns,
        "arch": arch,
        "storageClass": sc,
        "registryPrefix": reg,
        "images": included,
        "skippedEol": skipped_eol,
        "count": len(docs),
        "manifests": docs,
        "yaml": yaml_text,
    }
