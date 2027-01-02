#!/usr/bin/env python3
"""Cozystack adopt-first substrate parity verifier (ADRs 0043-0048, TODO §54/§66).

Cross-verifies every resource rendered by `scripts/lib/cozystack_driver.py` against
the Cozystack/Kubernetes upstream CRD contracts, ADRs 0043-0048, `config/cloud-sizes.yaml`,
`config/addon-catalogue.yaml`, and mandatory tenant hardening invariants.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import addon_contract  # noqa: E402
import cloud_sizes  # noqa: E402
import cozystack_driver as driver  # noqa: E402

REQUIRED_ADRS = (
    "docs/adr/0043-cloud-control-plane-cozystack-ubicloud.md",
    "docs/adr/0044-immutable-node-os-talos-vs-ubuntu.md",
    "docs/adr/0045-high-performance-storage-linstor-vs-longhorn.md",
    "docs/adr/0046-tenant-virtualization-kubevirt.md",
    "docs/adr/0047-tenant-networking-kube-ovn.md",
    "docs/adr/0048-tenant-object-storage-garage-seaweedfs.md",
)

EXPECTED_COZYSTACK_CONTRACTS = {
    "network": {
        "adr": "0047",
        "required_gvks": {("kubeovn.io/v1", "Subnet"), ("networking.k8s.io/v1", "NetworkPolicy")},
    },
    "firewall": {
        "adr": "0047",
        "required_gvks": {("networking.k8s.io/v1", "NetworkPolicy")},
    },
    "volume": {
        "adr": "0045",
        "required_gvks": {("v1", "PersistentVolumeClaim")},
    },
    "vm": {
        "adr": "0046",
        "required_gvks": {("kubevirt.io/v1", "VirtualMachine")},
    },
    "postgres": {
        "adr": "0043",
        "required_gvks": {("postgresql.cnpg.io/v1", "Cluster")},
    },
    "valkey": {
        "adr": "0043",
        "required_gvks": {("v1", "Service"), ("apps/v1", "StatefulSet")},
    },
    "clickhouse": {
        "adr": "0043",
        "required_gvks": {("clickhouse.altinity.com/v1", "ClickHouseInstallation")},
    },
    "kubernetes": {
        "adr": "0043",
        "required_gvks": {
            ("kamaji.clastix.io/v1alpha1", "TenantControlPlane"),
            ("cluster.x-k8s.io/v1beta1", "MachineDeployment"),
        },
    },
    "bucket": {
        "adr": "0048",
        "required_gvks": {("objectstorage.k8s.io/v1alpha1", "BucketClaim")},
    },
    "runner": {
        "adr": "0046",
        "required_gvks": {("kubevirt.io/v1", "VirtualMachineInstance")},
    },
    "loadbalancer": {
        "adr": "0047",
        "required_gvks": {("v1", "Service")},
    },
    "public_ip": {
        "adr": "0047",
        "required_gvks": {("kubeovn.io/v1", "OvnEip")},
    },
    "mariadb": {
        "adr": "0043",
        "required_gvks": {("v1", "Service"), ("apps/v1", "StatefulSet")},
    },
    "kafka": {
        "adr": "0043",
        "required_gvks": {("v1", "Service"), ("apps/v1", "StatefulSet")},
    },
    "rabbitmq": {
        "adr": "0043",
        "required_gvks": {("v1", "Service"), ("apps/v1", "StatefulSet")},
    },
    "nats": {
        "adr": "0043",
        "required_gvks": {("v1", "Service"), ("apps/v1", "StatefulSet")},
    },
    "opensearch": {
        "adr": "0043",
        "required_gvks": {("v1", "Service"), ("apps/v1", "StatefulSet")},
    },
    "qdrant": {
        "adr": "0043",
        "required_gvks": {("v1", "Service"), ("apps/v1", "StatefulSet")},
    },
    "ferretdb": {
        "adr": "0043",
        "required_gvks": {("postgresql.cnpg.io/v1", "Cluster"), ("v1", "Service"), ("apps/v1", "StatefulSet")},
    },
}

CORE_ADDON_KINDS = ("postgres", "valkey", "clickhouse", "bucket")


def _sample_resource(kind: str) -> dict:
    return {
        "id": f"res-{kind.replace('_', '-')}-01",
        "org_id": "demo-org",
        "project_id": "demo-proj",
        "kind": kind,
        "name": f"sample-{kind.replace('_', '-')}",
        "desired_state": "running",
        "spec": {},
    }


def _check_vm_invariants(docs: list[dict]) -> list[str]:
    failures: list[str] = []
    vm = next((d for d in docs if d["kind"] == "VirtualMachine"), None)
    vols = (vm or {}).get("spec", {}).get("template", {}).get("spec", {}).get("volumes", [])
    ci = next((v.get("cloudInitNoCloud", {}).get("userData", "") for v in vols if "cloudInitNoCloud" in v), "")
    if "ssh_pwauth: false" not in ci.lower():
        failures.append("vm: cloud-init must disable ssh_pwauth")
    # A bootable root disk: a CDI DataVolume cloned from a golden-image DataSource.
    dvts = (vm or {}).get("spec", {}).get("dataVolumeTemplates", [])
    root_dv = next((t for t in dvts if t.get("spec", {}).get("sourceRef", {}).get("kind") == "DataSource"), None)
    if not root_dv or not any(v.get("dataVolume", {}).get("name") == root_dv["metadata"]["name"] for v in vols):
        failures.append("vm: root disk must be a DataVolume cloned from a golden-image DataSource")
    return failures


def _check_valkey_invariants(docs: list[dict]) -> list[str]:
    failures: list[str] = []
    sts = next((d for d in docs if d["kind"] == "StatefulSet"), None)
    pod_spec = (sts or {}).get("spec", {}).get("template", {}).get("spec", {})
    if pod_spec.get("automountServiceAccountToken") is not False:
        failures.append("valkey: StatefulSet must disable automountServiceAccountToken")
    if not pod_spec.get("securityContext", {}).get("runAsNonRoot"):
        failures.append("valkey: StatefulSet must set runAsNonRoot=True")
    containers = pod_spec.get("containers") or []
    if not containers or "@sha256:" not in str(containers[0].get("image", "")):
        failures.append("valkey: StatefulSet container must pin a digest-immutable image")
    if not any(m.get("mountPath") == "/data" for m in (containers[0].get("volumeMounts") or [] if containers else [])):
        failures.append("valkey: StatefulSet container must mount /data volume")
    return failures


def _check_postgres_invariants(docs: list[dict]) -> list[str]:
    failures: list[str] = []
    pg = next((d for d in docs if d["kind"] == "Cluster"), None)
    spec = (pg or {}).get("spec", {})
    if spec.get("enableSuperuserAccess") is not False:
        failures.append("postgres: CNPG Cluster must set enableSuperuserAccess=False")
    seccomp = (spec.get("seccompProfile") or {}).get("type")
    if int(spec.get("postgresUID") or 0) <= 0 or int(spec.get("postgresGID") or 0) <= 0 or seccomp != "RuntimeDefault":
        failures.append("postgres: CNPG Cluster missing non-root UID/GID or RuntimeDefault seccomp hardening")
    return failures


def _check_network_invariants(docs: list[dict]) -> list[str]:
    subnet = next((d for d in docs if d["kind"] == "Subnet"), None)
    if not subnet or not subnet["spec"].get("private"):
        return ["network: Kube-OVN Subnet must set spec.private=True"]
    return []


def _check_public_ip_invariants(docs: list[dict]) -> list[str]:
    eip = next((d for d in docs if d["kind"] == "OvnEip"), None)
    ann = (eip or {}).get("metadata", {}).get("annotations", {})
    if ann.get("swirl-cloud.io/block-smtp-port-25") != "true":
        return ["public_ip: OvnEip must block outbound SMTP port 25 by default"]
    return []


_KIND_INVARIANT_CHECKS = {
    "network": _check_network_invariants,
    "vm": _check_vm_invariants,
    "postgres": _check_postgres_invariants,
    "valkey": _check_valkey_invariants,
    "public_ip": _check_public_ip_invariants,
}


def _check_security_invariants(kind: str, docs: list[dict]) -> list[str]:
    failures: list[str] = []
    for doc in docs:
        labels = doc.get("metadata", {}).get("labels", {})
        if labels.get("app.kubernetes.io/managed-by") != "swirl-cloud-control-plane":
            failures.append(f"{kind}/{doc.get('kind')}: missing managed-by label")
        for req_label in ("swirl-cloud.io/org", "swirl-cloud.io/project", "swirl-cloud.io/resource-id"):
            if not labels.get(req_label):
                failures.append(f"{kind}/{doc.get('kind')}: missing {req_label} label")
    checker = _KIND_INVARIANT_CHECKS.get(kind)
    if checker is not None:
        failures.extend(checker(docs))
    return failures


def _verify_single_cozystack_kind(kind: str, contract: dict, sizes_by_cat: dict, failures: list[str]) -> dict | None:
    size_entries = sizes_by_cat.get(kind, [])
    if kind in cloud_sizes.CATEGORIES and not size_entries:
        failures.append(f"config/cloud-sizes.yaml has no sizes for category {kind!r}")
        return None
    size_entry = size_entries[0] if size_entries else {}
    docs = driver.render_manifests(_sample_resource(kind), size_entry)
    actual_gvks = {(d.get("apiVersion", ""), d.get("kind", "")) for d in docs}
    missing_gvks = contract["required_gvks"] - actual_gvks
    if missing_gvks:
        failures.append(
            f"{kind}: rendered GVKs {sorted(actual_gvks)} missing expected {sorted(missing_gvks)}"
        )
    inv_errors = _check_security_invariants(kind, docs)
    failures.extend(inv_errors)
    return {
        "check": f"kind:{kind}",
        "adr": contract["adr"],
        "passed": (not missing_gvks) and (not inv_errors),
        "gvks": [f"{api}/{k}" for api, k in sorted(actual_gvks)],
    }


def verify_cozystack_parity(root: Path = ROOT) -> dict:
    checks: list[dict] = []
    failures: list[str] = []

    # 1. Verify adopt-first ADRs exist
    missing_adrs = [rel for rel in REQUIRED_ADRS if not (root / rel).is_file()]
    if missing_adrs:
        failures.append(f"Missing required Cozystack/cloud ADRs: {', '.join(missing_adrs)}")
    checks.append(
        {
            "check": "adrs_present",
            "passed": not missing_adrs,
            "count": len(REQUIRED_ADRS) - len(missing_adrs),
            "expected": len(REQUIRED_ADRS),
        }
    )

    # 2. Verify every priced size category is backed by a Cozystack contract & renders
    sizes_by_cat = cloud_sizes.list_sizes(path=root / "config/cloud-sizes.yaml")
    uncovered_cats = [cat for cat in cloud_sizes.CATEGORIES if cat not in EXPECTED_COZYSTACK_CONTRACTS]
    if uncovered_cats:
        failures.append(f"cloud_sizes.CATEGORIES missing Cozystack parity contracts: {', '.join(uncovered_cats)}")

    for kind, contract in EXPECTED_COZYSTACK_CONTRACTS.items():
        chk = _verify_single_cozystack_kind(kind, contract, sizes_by_cat, failures)
        if chk is not None:
            checks.append(chk)

    # 3. Verify add-on catalogue alignment for core Cozystack data services
    addons = addon_contract.load_and_validate_addons(root / "config/addon-catalogue.yaml")
    addon_names = {a.get("name") for a in addons}
    missing_addons = [name for name in CORE_ADDON_KINDS if name not in addon_names]
    if missing_addons:
        failures.append(f"config/addon-catalogue.yaml missing core Cozystack data addons: {', '.join(missing_addons)}")
    checks.append(
        {
            "check": "addon_catalogue_parity",
            "passed": not missing_addons,
            "verified_addons": list(CORE_ADDON_KINDS),
        }
    )

    return {
        "passed": not failures,
        "verified_kinds": len(EXPECTED_COZYSTACK_CONTRACTS),
        "priced_categories": len(cloud_sizes.CATEGORIES),
        "checks": checks,
        "failures": failures,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Verify Cozystack adopt-first substrate parity")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    args = parser.parse_args(argv)
    report = verify_cozystack_parity(ROOT)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "PASS" if report["passed"] else "FAIL"
        print(
            f"Cozystack parity verification: {status} "
            f"({report['verified_kinds']} resource kinds, {report['priced_categories']} priced categories)"
        )
        for fail in report["failures"]:
            print(f"  - FAIL: {fail}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
