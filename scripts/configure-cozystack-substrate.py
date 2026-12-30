#!/usr/bin/env python3
"""Cozystack substrate readiness checker and host enrollment planner (ADR 0043, TODO §54).

Inspects a Kubernetes cluster read-only via kubectl to determine which Cozystack
data-plane capabilities (KubeVirt VMs, Kube-OVN VPCs, CloudNativePG Postgres,
Kamaji Kubernetes, COSI Buckets, Longhorn/LINSTOR storage) are ready, warns when
tenant VMs would share control-plane nodes, and produces a host enrollment plan
for scripts/swirl-cli.py host enroll.
"""

import argparse
import json
import math
import re
import shlex
import subprocess
import sys

REQUIRED_CRDS = {
    "vm": ("virtualmachines.kubevirt.io", "virtualmachineinstances.kubevirt.io"),
    "network": ("subnets.kubeovn.io",),
    "firewall": (),
    "volume": (),
    "postgres": ("clusters.postgresql.cnpg.io",),
    "kubernetes": ("tenantcontrolplanes.kamaji.clastix.io", "machinedeployments.cluster.x-k8s.io"),
    "bucket": ("bucketclaims.objectstorage.k8s.io",),
    "runner": ("virtualmachineinstances.kubevirt.io",),
}

QTY_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)(Ki|Mi|Gi|Ti|m|k|M|G|T)?\Z")
MEM_FACTOR = {
    None: 1 / (1024 * 1024),
    "Ki": 1 / 1024,
    "Mi": 1.0,
    "Gi": 1024.0,
    "Ti": 1024.0 * 1024.0,
    "k": 1e3 / (1024 * 1024),
    "M": 1e6 / (1024 * 1024),
    "G": 1e9 / (1024 * 1024),
    "T": 1e12 / (1024 * 1024),
}


def parse_cpu(value):
    text = str(value).strip()
    try:
        raw = float(text[:-1]) / 1000.0 if text.endswith("m") else float(text)
    except ValueError:
        return 0.0
    if not math.isfinite(raw) or raw < 0:
        return 0.0
    return round(raw, 2)


def parse_mib(value):
    match = QTY_RE.fullmatch(str(value).strip())
    if not match:
        return 0
    return int(float(match[1]) * MEM_FACTOR.get(match[2], 0))


def parse_gib(value):
    return max(0, parse_mib(value) // 1024)


def _kubectl_json(kubectl_cmd, *args):
    result = subprocess.run(
        [*kubectl_cmd, *args, "-o", "json"],
        capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed: {result.stderr.strip()}")
    return json.loads(result.stdout or "{}")


def _assess_cluster_nodes(nodes, default_region):
    kvm_nodes, dedicated_workers, enroll_plan = [], [], []
    for node in nodes:
        meta = node.get("metadata", {})
        name = meta.get("name", "")
        labels = meta.get("labels", {})
        alloc = node.get("status", {}).get("allocatable", {})
        conds = node.get("status", {}).get("conditions", [])
        is_ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)
        is_cp = any(k in labels for k in ("node-role.kubernetes.io/control-plane", "node-role.kubernetes.io/master"))
        raw_arch = labels.get("kubernetes.io/arch", "amd64")
        arch = "arm64" if raw_arch == "arm64" else "x86_64"
        kvm_count = int(alloc.get("devices.kubevirt.io/kvm", "0") or 0)
        gpu_count = int(alloc.get("nvidia.com/gpu", "0") or 0) + int(alloc.get("amd.com/gpu", "0") or 0)
        region = labels.get("topology.kubernetes.io/region", default_region)
        zone = labels.get("topology.kubernetes.io/zone", "a")

        if is_ready and kvm_count > 0:
            kvm_nodes.append(name)
        if is_ready and not is_cp:
            dedicated_workers.append(name)
        if is_ready:
            enroll_plan.append({
                "name": name,
                "region": region,
                "zone": zone,
                "arch": arch,
                "total_vcpu": parse_cpu(alloc.get("cpu", "0")),
                "total_memory_mib": parse_mib(alloc.get("memory", "0")),
                "total_disk_gib": parse_gib(alloc.get("ephemeral-storage", "0")),
                "total_gpus": gpu_count,
                "kvm_capable": kvm_count > 0,
                "control_plane": is_cp,
            })
    return kvm_nodes, dedicated_workers, enroll_plan


def assess_cluster(crds, storage_classes, nodes, *, default_region="eu-west-1"):
    """Pure assessment function over Kubernetes API lists (easy to unit-test offline)."""
    crd_names = {item["metadata"]["name"] for item in crds}
    sc_names = sorted({item["metadata"]["name"] for item in storage_classes})
    sc_set = set(sc_names)

    kvm_nodes, dedicated_workers, enroll_plan = _assess_cluster_nodes(nodes, default_region)
    warnings = []

    if enroll_plan and not dedicated_workers:
        warnings.append(
            "No dedicated worker nodes found: tenant VMs should run on dedicated hypervisor workers "
            "so platform recovery does not depend on hosted tenant VMs (ADR 0043 / TODO §30)."
        )
    if "linstor-nvme" not in sc_set:
        warnings.append(
            "High-IOPS StorageClass 'linstor-nvme' is absent; only standard replicated storage is available."
        )

    capabilities = {}
    for kind, needed_crds in REQUIRED_CRDS.items():
        missing_crds = [c for c in needed_crds if c not in crd_names]
        extra_missing = []
        if kind in ("vm", "runner") and not kvm_nodes:
            extra_missing.append("node allocatable devices.kubevirt.io/kvm > 0")
        if kind == "volume" and not (sc_set & {"longhorn", "linstor-nvme"}):
            extra_missing.append("StorageClass 'longhorn' or 'linstor-nvme'")
        capabilities[kind] = {
            "ready": not missing_crds and not extra_missing,
            "missing_crds": missing_crds,
            "missing_prerequisites": extra_missing,
        }

    return {
        "capabilities": capabilities,
        "storage_classes": sc_names,
        "kvm_nodes": sorted(kvm_nodes),
        "dedicated_workers": sorted(dedicated_workers),
        "warnings": warnings,
        "enroll_plan": enroll_plan,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubectl", default="kubectl", help="kubectl binary or command string")
    parser.add_argument("--region", default="eu-west-1", help="Fallback region label for nodes")
    parser.add_argument("--require", default="", help="Comma-separated capabilities that must be ready (exits 1 otherwise)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report")
    args = parser.parse_args(argv)

    kubectl_cmd = shlex.split(args.kubectl)
    try:
        crds = _kubectl_json(kubectl_cmd, "get", "customresourcedefinitions").get("items", [])
        scs = _kubectl_json(kubectl_cmd, "get", "storageclasses").get("items", [])
        nodes = _kubectl_json(kubectl_cmd, "get", "nodes").get("items", [])
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    report = assess_cluster(crds, scs, nodes, default_region=args.region)
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print("Cozystack substrate capability matrix:")
        for kind, info in sorted(report["capabilities"].items()):
            status = "READY" if info["ready"] else "MISSING"
            gaps = ", ".join(info["missing_crds"] + info["missing_prerequisites"])
            print(f"  {kind:12s} {status:8s} {gaps}".rstrip())
        for warn in report["warnings"]:
            print(f"[WARN] {warn}")
        print(f"Eligible nodes for enrollment: {len(report['enroll_plan'])} "
              f"(KVM: {len(report['kvm_nodes'])}, dedicated workers: {len(report['dedicated_workers'])})")

    required = [k.strip() for k in args.require.split(",") if k.strip()]
    missing_req = [k for k in required if not report["capabilities"].get(k, {}).get("ready")]
    if missing_req:
        print(f"ERROR: Required Cozystack capabilities not ready: {', '.join(missing_req)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
