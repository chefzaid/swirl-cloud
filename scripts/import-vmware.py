#!/usr/bin/env python3
"""VMware vSphere / RVTools / OVF exit & KubeVirt migration planner (TODO §66, ADR 0046).

Reads a vSphere inventory export (CSV or JSON) or an OVF XML file, maps each Linux
and Windows VM onto canonical fixed-price Swirl Cloud sizes (config/cloud-sizes.yaml),
flags migration blockers (active snapshots, RDMs), generates KubeVirt VirtualMachine
and CDI DataVolume manifests (including VirtIO drivers + TPM 2.0 + Hyper-V enlightenments
for Windows guests), and writes a fixed-price migration quote and rehearsal report.
"""

from __future__ import annotations

import argparse
import csv
import json
import pathlib
import re
import sys
from urllib.parse import urlparse
import xml.etree.ElementTree as ET

try:
    import yaml
except ImportError:
    yaml = None

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_sizes  # noqa: E402
from cloud_validation import DNS_LABEL_RE as NS_RE, md_cell as _cv_md_cell, safe_write_text as _cv_safe_write_text  # noqa: E402

MIGRATION_FEE_LINUX_EUR = 150.0
MIGRATION_FEE_WINDOWS_EUR = 250.0
SLUG_RE = re.compile(r"[^a-z0-9-]+")
MAX_OVF_BYTES = 10 * 1024 * 1024


class VmwareImportError(ValueError):
    """Raised when the vSphere inventory or OVF input is malformed."""


def _safe_write_text(path: pathlib.Path, text: str) -> None:
    _cv_safe_write_text(path, text, mode=0o600, label="migration artifact", error_cls=VmwareImportError)


def _slug(name: str) -> str:
    s = SLUG_RE.sub("-", name.lower()).strip("-")[:50].strip("-")
    if not s or not s[0].isalnum():
        s = f"vm-{s}" if s else "vm"
    return s[:50].rstrip("-")


def _parse_positive_int(val: object, field: str, default: int) -> int:
    if val is None or val == "":
        return default
    if isinstance(val, bool):
        raise VmwareImportError(f"VM {field} must be an integer, not boolean")
    try:
        parsed = int(val)
    except (TypeError, ValueError) as exc:
        raise VmwareImportError(f"VM {field} must be an integer, got {val!r}") from exc
    if parsed <= 0:
        raise VmwareImportError(f"VM {field} must be positive, got {parsed}")
    return parsed


def _is_windows(guest_os: str) -> bool:
    low = guest_os.lower()
    return any(tok in low for tok in ("windows", "win20", "win10", "win11", "msdos", "microsoft"))


def _parse_bool(val: object) -> bool:
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in ("1", "true", "yes", "y")


def _load_json_inventory(p: pathlib.Path) -> list[dict]:
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VmwareImportError(f"Malformed JSON inventory {p}: {exc}") from None
    items = raw.get("vms", raw) if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise VmwareImportError("JSON inventory must be a list of VMs or {'vms': [...]}")
    return [_normalize_vm(item) for item in items]


def load_vsphere_inventory(path: str | pathlib.Path) -> list[dict]:
    """Load VMs from a vSphere CSV (RVTools-compatible), JSON list, or OVF XML file."""
    p = pathlib.Path(path)
    if p.is_symlink() or not p.is_file():
        raise VmwareImportError(f"Inventory file not found or is a symlink: {p}")
    suffix = p.suffix.lower()
    if suffix == ".json":
        return _load_json_inventory(p)
    if suffix == ".csv":
        try:
            with p.open("r", encoding="utf-8", newline="") as fh:
                reader = csv.DictReader(fh)
                return [_normalize_vm(row) for row in reader if any((v or "").strip() for v in row.values())]
        except (OSError, csv.Error) as exc:
            raise VmwareImportError(f"Malformed CSV inventory {p}: {exc}") from None
    if suffix == ".ovf":
        return [_parse_ovf(p)]
    raise VmwareImportError(f"Unsupported inventory format {suffix!r}; use .csv, .json, or .ovf")


def _parse_ovf_item(el) -> tuple[str | None, int | None]:
    rtype, qty = None, None
    for child in el:
        ctag = child.tag.split("}")[-1]
        if ctag == "ResourceType" and child.text:
            rtype = child.text.strip()
        elif ctag == "VirtualQuantity" and child.text:
            try:
                qty = int(child.text.strip())
            except ValueError as exc:
                raise VmwareImportError(f"Malformed OVF VirtualQuantity {child.text!r}") from exc
    return rtype, qty


def _extract_ovf_hardware(vs) -> tuple[str, int, int]:
    guest_os = "linux"
    vcpus = 2
    memory_mib = 4096
    for el in vs.iter():
        tag = el.tag.split("}")[-1]
        if tag == "OperatingSystemSection":
            for child in el:
                if child.tag.split("}")[-1] == "Description" and child.text:
                    guest_os = child.text.strip()
        elif tag == "Item":
            rtype, qty = _parse_ovf_item(el)
            if rtype == "3" and qty:
                vcpus = qty
            elif rtype == "4" and qty:
                memory_mib = qty
    return guest_os, vcpus, memory_mib


def _parse_ovf(path: pathlib.Path) -> dict:
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > MAX_OVF_BYTES:
        raise VmwareImportError(f"OVF file exceeds maximum size ({MAX_OVF_BYTES} bytes)")
    raw_text = raw_bytes.decode("utf-8", errors="strict")
    if re.search(r"<!(?:DOCTYPE|ENTITY)\b", raw_text, re.IGNORECASE):
        raise VmwareImportError("OVF XML must not contain DOCTYPE or ENTITY declarations")
    try:
        root = ET.fromstring(raw_text)
    except ET.ParseError as exc:
        raise VmwareImportError(f"Malformed OVF XML: {exc}") from exc
    vs = next((el for el in root.iter() if el.tag.endswith("VirtualSystem")), None)
    if vs is None:
        raise VmwareImportError("OVF file missing VirtualSystem element")
    name = vs.attrib.get("{http://schemas.dmtf.org/ovf/envelope/1}id") or vs.attrib.get("id") or path.stem
    guest_os, vcpus, memory_mib = _extract_ovf_hardware(vs)
    disks_gib: list[int] = []
    for el in root.iter():
        if el.tag.split("}")[-1] == "Disk":
            cap = el.attrib.get("{http://schemas.dmtf.org/ovf/envelope/1}capacity") or el.attrib.get("capacity")
            if cap and cap.isdigit():
                disks_gib.append(max(10, int(cap)))
    return _normalize_vm({
        "name": name,
        "guest_os": guest_os,
        "vcpus": vcpus,
        "memory_mib": memory_mib,
        "disks_gib": disks_gib or [40],
        "firmware": "efi",
        "network": "default",
    })


def _parse_vm_disks(raw_disks) -> list[int]:
    if raw_disks is None or raw_disks == "":
        return [40]
    if isinstance(raw_disks, list):
        disks = [_parse_positive_int(d, "disks_gib", 40) for d in raw_disks]
    else:
        disks = [_parse_positive_int(x.strip(), "disks_gib", 40) for x in str(raw_disks).split(";") if x.strip()]
    return disks or [40]


def _normalize_vm(raw: dict) -> dict:
    name = str(raw.get("name") or raw.get("VM") or "").strip()
    if not name:
        raise VmwareImportError("VM entry missing 'name'")
    guest_os = str(raw.get("guest_os") or raw.get("OS") or "ubuntu-24.04").strip()
    vcpus = _parse_positive_int(raw.get("vcpus") if "vcpus" in raw else raw.get("CPUs"), "vcpus", 2)
    memory_mib = _parse_positive_int(
        raw.get("memory_mib") if "memory_mib" in raw else raw.get("Memory"), "memory_mib", 4096
    )
    disks = _parse_vm_disks(raw.get("disks_gib") if "disks_gib" in raw else raw.get("DisksGiB"))
    return {
        "name": name,
        "slug": _slug(name),
        "guest_os": guest_os,
        "os_family": "windows" if _is_windows(guest_os) else "linux",
        "vcpus": max(1, vcpus),
        "memory_mib": max(512, memory_mib),
        "disks_gib": disks,
        "firmware": str(raw.get("firmware") or ("efi" if _is_windows(guest_os) else "bios")).lower(),
        "network": str(raw.get("network") or "vm-network").strip(),
        "has_snapshots": _parse_bool(raw.get("has_snapshots", False)),
        "has_rdm": _parse_bool(raw.get("has_rdm", False)),
        "power_state": str(raw.get("power_state") or "poweredOn").strip(),
    }


def _select_vm_size(vm: dict, vm_sizes: list[dict]) -> dict:
    ordered = sorted(vm_sizes, key=lambda s: (s["vcpu"], s["memoryMiB"], s["monthlyEur"]))
    for s in ordered:
        if s["vcpu"] >= vm["vcpus"] and s["memoryMiB"] >= vm["memory_mib"]:
            return s
    return ordered[-1]


def _select_volume_sizes(extra_disks_gib: list[int], vol_sizes: list[dict]) -> list[dict]:
    replicated = sorted(
        [v for v in vol_sizes if v.get("family") == "replicated"],
        key=lambda v: v["sizeGiB"],
    )
    chosen: list[dict] = []
    for gib in extra_disks_gib:
        picked = next((v for v in replicated if v["sizeGiB"] >= gib), replicated[-1])
        chosen.append({"requestedGiB": gib, "size": picked["name"], "monthlyEur": picked["monthlyEur"]})
    return chosen


def _build_vddk_source(
    vm: dict,
    *,
    vcenter_url: str | None,
    vcenter_secret_ref: str | None,
    vcenter_thumbprint: str | None,
) -> dict:
    vddk_src: dict = {"backingFile": f"[{vm['network']}] {vm['name']}/{vm['name']}.vmdk"}
    if vcenter_url:
        raw_vc = str(vcenter_url).strip()
        parsed_vc = urlparse(raw_vc)
        if (
            parsed_vc.scheme != "https"
            or not parsed_vc.hostname
            or parsed_vc.username is not None
            or parsed_vc.password is not None
            or any(ch.isspace() or ord(ch) < 32 for ch in raw_vc)
        ):
            raise VmwareImportError("vcenter_url must be a credential-free https:// URL with a valid hostname")
        vddk_src["url"] = raw_vc
    if vcenter_secret_ref:
        vddk_src["secretRef"] = str(vcenter_secret_ref)
    if vcenter_thumbprint:
        vddk_src["thumbprint"] = str(vcenter_thumbprint)
    if vm.get("uuid"):
        vddk_src["uuid"] = str(vm["uuid"])
    return vddk_src


def _build_cdi_datavolume(name: str, namespace: str, labels: dict, source: dict, size_gib: int, storage_class: str) -> dict:
    return {
        "apiVersion": "cdi.kubevirt.io/v1beta1",
        "kind": "DataVolume",
        "metadata": {"name": name, "namespace": namespace, "labels": dict(labels)},
        "spec": {
            "source": source,
            "storage": {
                "accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": f"{size_gib}Gi"}},
                "storageClassName": storage_class,
            },
        },
    }


def _build_vm_domain_spec(vm: dict, mapped_size: dict, disks: list[dict], volumes: list[dict]) -> dict:
    """Build KubeVirt domain spec (CPU, memory, firmware, Hyper-V/TPM for Windows guests)."""
    features: dict = {"acpi": {}}
    devices: dict = {"disks": disks, "interfaces": [{"name": "default", "masquerade": {}}]}
    firmware: dict = {}

    if vm["os_family"] == "windows":
        # Windows guests require Hyper-V enlightenments, UEFI, TPM 2.0, and VirtIO driver ISO
        features["hyperv"] = {
            "relaxed": {}, "vapic": {}, "spinlocks": {"spinlocks": 8191},
            "synic": {}, "synictimer": {"direct": {}}, "reset": {},
        }
        firmware = {"bootloader": {"efi": {"secureBoot": True}}}
        devices["tpm"] = {}
        disks.append({"name": "virtio-drivers", "cdrom": {"bus": "sata"}})
        volumes.append({
            "name": "virtio-drivers",
            "containerDisk": {"image": "quay.io/kubevirt/virtio-container-disk:v1.4.0"},
        })
    elif vm["firmware"] == "efi":
        firmware = {"bootloader": {"efi": {"secureBoot": False}}}

    domain: dict = {
        "cpu": {"cores": int(mapped_size["vcpu"])},
        "memory": {"guest": f"{int(mapped_size['memoryMiB'])}Mi"},
        "features": features,
        "devices": devices,
    }
    if firmware:
        domain["firmware"] = firmware
    return domain


def render_kubevirt_migration_manifests(
    vm: dict,
    mapped_size: dict,
    extra_vols: list[dict],
    *,
    namespace: str,
    vcenter_url: str | None = None,
    vcenter_secret_ref: str | None = None,
    vcenter_thumbprint: str | None = None,
    storage_class: str = "longhorn",
) -> list[dict]:
    """Render CDI DataVolume(s) + KubeVirt VirtualMachine tailored for Linux or Windows guests."""
    if not NS_RE.fullmatch(str(namespace or "")):
        raise VmwareImportError(f"Invalid Kubernetes namespace {namespace!r}")
    slug = vm["slug"]
    root_gib = max(vm["disks_gib"][0], int(mapped_size["rootDiskGiB"]))
    vddk_src = _build_vddk_source(
        vm, vcenter_url=vcenter_url, vcenter_secret_ref=vcenter_secret_ref, vcenter_thumbprint=vcenter_thumbprint,
    )
    managed_labels = {
        "app.kubernetes.io/managed-by": "swirl-cloud-control-plane",
        "swirl.cloud/migrated-from": "vmware-vsphere",
        "swirl.cloud/os-family": vm["os_family"],
    }

    docs: list[dict] = [
        _build_cdi_datavolume(f"{slug}-root", namespace, managed_labels, {"vddk": vddk_src}, root_gib, storage_class),
    ]
    disks: list[dict] = [{"name": "rootdisk", "disk": {"bus": "virtio"}, "bootOrder": 1}]
    volumes: list[dict] = [{"name": "rootdisk", "dataVolume": {"name": f"{slug}-root"}}]

    for idx, ev in enumerate(extra_vols, start=1):
        dv_name = f"{slug}-data-{idx}"
        docs.append(_build_cdi_datavolume(dv_name, namespace, managed_labels, {"blank": {}}, ev["requestedGiB"], storage_class))
        disks.append({"name": f"datadisk-{idx}", "disk": {"bus": "virtio"}})
        volumes.append({"name": f"datadisk-{idx}", "dataVolume": {"name": dv_name}})

    domain = _build_vm_domain_spec(vm, mapped_size, disks, volumes)
    docs.append({
        "apiVersion": "kubevirt.io/v1",
        "kind": "VirtualMachine",
        "metadata": {
            "name": slug,
            "namespace": namespace,
            "labels": {**managed_labels, "swirl.cloud/size": mapped_size["name"]},
        },
        "spec": {
            "running": False,  # Start after rehearsal verification & virt-v2v cut-over
            "template": {
                "metadata": {"labels": {"swirl.cloud/vm": slug}},
                "spec": {
                    "domain": domain,
                    "networks": [{"name": "default", "pod": {}}],
                    "volumes": volumes,
                },
            },
        },
    })
    return docs


def _plan_single_vm(
    vm: dict,
    vm_sizes: list[dict],
    vol_sizes: list[dict],
    *,
    namespace: str,
    vcenter_url: str | None,
    vcenter_secret_ref: str | None,
    vcenter_thumbprint: str | None,
    storage_class: str,
) -> tuple[dict, list[dict], list[str], list[str]]:
    mapped = _select_vm_size(vm, vm_sizes)
    extra_vols = _select_volume_sizes(vm["disks_gib"][1:], vol_sizes)
    monthly = round(float(mapped["monthlyEur"]) + sum(v["monthlyEur"] for v in extra_vols), 2)
    mig_fee = MIGRATION_FEE_WINDOWS_EUR if vm["os_family"] == "windows" else MIGRATION_FEE_LINUX_EUR

    vm_blockers: list[str] = []
    vm_warnings: list[str] = []
    vm_notes: list[str] = []
    if vm["has_rdm"]:
        msg = f"{vm['name']}: Raw Device Mapping (RDM) must be converted to VMDK or iSCSI/Longhorn volume before migration"
        vm_blockers.append(msg)
        vm_notes.append(msg)
    if vm["has_snapshots"]:
        msg = f"{vm['name']}: consolidate active VMware snapshots in vSphere prior to final VDDK/virt-v2v sync"
        vm_warnings.append(msg)
        vm_notes.append(msg)
    if vm["os_family"] == "windows":
        vm_notes.append("Windows guest: VirtIO drivers ISO, UEFI+SecureBoot, TPM 2.0, Hyper-V enlightenments, BYOL/SPLA licence check & VSS backup enabled")
    else:
        vm_notes.append("Linux guest: VirtIO bus + qemu-guest-agent enabled")

    manifests = render_kubevirt_migration_manifests(
        vm, mapped, extra_vols, namespace=namespace,
        vcenter_url=vcenter_url,
        vcenter_secret_ref=vcenter_secret_ref,
        vcenter_thumbprint=vcenter_thumbprint,
        storage_class=storage_class,
    )
    planned = {
        "name": vm["name"],
        "slug": vm["slug"],
        "guest_os": vm["guest_os"],
        "os_family": vm["os_family"],
        "source_vcpus": vm["vcpus"],
        "source_memory_mib": vm["memory_mib"],
        "source_disks_gib": vm["disks_gib"],
        "target_size": mapped["name"],
        "extra_volumes": extra_vols,
        "monthly_hosting_eur": monthly,
        "fixed_migration_fee_eur": mig_fee,
        "notes": vm_notes,
    }
    return planned, manifests, vm_blockers, vm_warnings


def _write_migration_outputs(
    output_dir: str | pathlib.Path,
    report: dict,
    all_manifests: dict[str, list[dict]],
) -> None:
    out = pathlib.Path(output_dir)
    if out.is_symlink():
        raise VmwareImportError(f"Refusing symlinked output directory: {out}")
    man_dir = out / "manifests"
    if man_dir.is_symlink():
        raise VmwareImportError(f"Refusing symlinked manifests subdirectory: {man_dir}")
    man_dir.mkdir(parents=True, exist_ok=True)
    for slug, docs in all_manifests.items():
        _safe_write_text(
            man_dir / f"{slug}.yaml",
            "---\n".join(yaml.safe_dump(d, sort_keys=False) for d in docs),
        )
    _safe_write_text(out / "migration-plan.json", json.dumps(report, indent=2, sort_keys=True) + "\n")
    md_lines = [
        "# VMware vSphere -> Swirl Cloud KubeVirt Migration Report",
        "",
        f"- **Total VMs:** {report['vm_count']} ({report['linux_vm_count']} Linux, {report['windows_vm_count']} Windows)",
        f"- **Estimated Fixed Monthly Hosting:** EUR {report['monthly_hosting_eur']:.2f}/month",
        f"- **Fixed-Price Packaged Migration Fee:** EUR {report['fixed_migration_fee_eur']:.2f} (EUR 150/Linux VM, EUR 250/Windows VM)",
        "",
        "## Blockers (must resolve before cut-over)",
    ]
    md_lines.extend([f"- {b}" for b in report["blockers"]] or ["- None"])
    md_lines.extend([
        "",
        "## VM Mapping",
        "| VM | OS | Target Size | Monthly EUR | Migration Fee EUR |",
        "|---|---|---|---:|---:|",
    ])
    for v in report["vms"]:
        md_lines.append(
            f"| `{_cv_md_cell(v['name'])}` | {_cv_md_cell(v['guest_os'])} ({_cv_md_cell(v['os_family'])}) | `{_cv_md_cell(v['target_size'])}` | "
            f"{v['monthly_hosting_eur']:.2f} | {v['fixed_migration_fee_eur']:.2f} |"
        )
    _safe_write_text(out / "migration-report.md", "\n".join(md_lines) + "\n")


def plan_vmware_migration(
    vms: list[dict],
    *,
    namespace: str = "tenant-migration-prod",
    output_dir: str | pathlib.Path | None = None,
    catalog_path: str | pathlib.Path = cloud_sizes.DEFAULT_CATALOG_PATH,
    vm_sizes: list[dict] | None = None,
    vol_sizes: list[dict] | None = None,
    currency: str = "EUR",
    include_manifests: bool = False,
    vcenter_url: str | None = None,
    vcenter_secret_ref: str | None = None,
    vcenter_thumbprint: str | None = None,
    storage_class: str = "longhorn",
) -> dict:
    """Produce sizing, fixed-price quote, blocker audit, and KubeVirt manifests for a vSphere estate."""
    vm_sizes = vm_sizes if vm_sizes is not None else cloud_sizes.list_sizes("vm", path=catalog_path)
    vol_sizes = vol_sizes if vol_sizes is not None else cloud_sizes.list_sizes("volume", path=catalog_path)
    cur = str(currency or "EUR").upper()

    planned_vms: list[dict] = []
    blockers: list[str] = []
    warnings: list[str] = []
    total_hosting_eur = 0.0
    total_migration_eur = 0.0
    all_manifests: dict[str, list[dict]] = {}

    for vm in vms:
        planned, manifests, vm_blockers, vm_warnings = _plan_single_vm(
            vm, vm_sizes, vol_sizes,
            namespace=namespace,
            vcenter_url=vcenter_url,
            vcenter_secret_ref=vcenter_secret_ref,
            vcenter_thumbprint=vcenter_thumbprint,
            storage_class=storage_class,
        )
        total_hosting_eur = round(total_hosting_eur + planned["monthly_hosting_eur"], 2)
        total_migration_eur = round(total_migration_eur + planned["fixed_migration_fee_eur"], 2)
        blockers.extend(vm_blockers)
        warnings.extend(vm_warnings)
        all_manifests[vm["slug"]] = manifests
        planned_vms.append(planned)

    report = {
        "schemaVersion": 1,
        "currency": cur,
        "namespace": namespace,
        "vm_count": len(planned_vms),
        "linux_vm_count": sum(1 for v in planned_vms if v["os_family"] == "linux"),
        "windows_vm_count": sum(1 for v in planned_vms if v["os_family"] == "windows"),
        "monthly_hosting_eur": total_hosting_eur,
        "fixed_migration_fee_eur": total_migration_eur,
        "blockers": blockers,
        "warnings": warnings,
        "vms": planned_vms,
    }
    if include_manifests:
        report["manifests"] = all_manifests
    if output_dir is not None:
        _write_migration_outputs(output_dir, report, all_manifests)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", help="Path to vSphere inventory (.csv, .json, or .ovf)")
    parser.add_argument("--output", required=True, help="Output directory for manifests and migration report")
    parser.add_argument("--namespace", default="tenant-migration-prod")
    parser.add_argument("--vcenter-url", help="Credential-free https:// vCenter URL for CDI VDDK DataVolumes")
    parser.add_argument("--vcenter-secret-ref", help="Kubernetes Secret name holding vCenter VDDK credentials")
    parser.add_argument("--vcenter-thumbprint", help="vCenter TLS SHA-1 thumbprint for VDDK verification")
    parser.add_argument("--storage-class", default="longhorn", help="Target Kubernetes StorageClass (default: longhorn)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        vms = load_vsphere_inventory(args.inventory)
        report = plan_vmware_migration(
            vms,
            namespace=args.namespace,
            output_dir=args.output,
            vcenter_url=args.vcenter_url,
            vcenter_secret_ref=args.vcenter_secret_ref,
            vcenter_thumbprint=args.vcenter_thumbprint,
            storage_class=args.storage_class,
        )
    except VmwareImportError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"Planned {report['vm_count']} VMs ({report['linux_vm_count']} Linux, {report['windows_vm_count']} Windows): "
            f"EUR {report['monthly_hosting_eur']:.2f}/mo hosting, EUR {report['fixed_migration_fee_eur']:.2f} fixed migration."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
