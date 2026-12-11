#!/usr/bin/env python3
"""Tests for the Cozystack substrate readiness checker and enrollment planner."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("cozy_sub", ROOT / "scripts/configure-cozystack-substrate.py")
COZY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COZY)


def _node(name, *, cp=False, kvm=0, arch="amd64", cpu="16", mem="65536Mi", disk="500Gi", gpus=0):
    labels = {"kubernetes.io/arch": arch, "topology.kubernetes.io/region": "eu-west-1", "topology.kubernetes.io/zone": "a"}
    if cp:
        labels["node-role.kubernetes.io/control-plane"] = "true"
    alloc = {"cpu": cpu, "memory": mem, "ephemeral-storage": disk}
    if kvm:
        alloc["devices.kubevirt.io/kvm"] = str(kvm)
    if gpus:
        alloc["nvidia.com/gpu"] = str(gpus)
    return {
        "metadata": {"name": name, "labels": labels},
        "status": {"allocatable": alloc, "conditions": [{"type": "Ready", "status": "True"}]},
    }


class CozystackSubstrateTests(unittest.TestCase):
    def test_full_cozystack_cluster_reports_all_capabilities_ready(self):
        crds = [{"metadata": {"name": n}} for names in COZY.REQUIRED_CRDS.values() for n in names]
        scs = [{"metadata": {"name": "longhorn"}}, {"metadata": {"name": "linstor-nvme"}}]
        nodes = [
            _node("cp-1", cp=True, kvm=0, cpu="8", mem="32768Mi", disk="200Gi"),
            _node("hv-1", cp=False, kvm=100, cpu="32", mem="131072Mi", disk="2000Gi", gpus=2),
        ]
        report = COZY.assess_cluster(crds, scs, nodes)
        self.assertTrue(all(v["ready"] for v in report["capabilities"].values()))
        self.assertEqual(report["warnings"], [])
        self.assertEqual(report["kvm_nodes"], ["hv-1"])
        hv = next(e for e in report["enroll_plan"] if e["name"] == "hv-1")
        self.assertEqual(hv["total_vcpu"], 32.0)
        self.assertEqual(hv["total_memory_mib"], 131072)
        self.assertEqual(hv["total_disk_gib"], 2000)
        self.assertEqual(hv["total_gpus"], 2)

    def test_stock_k3s_cluster_flags_missing_crds_and_require_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "kubectl"
            stub.write_text(f"""#!/usr/bin/env python3
import json, sys
kind = sys.argv[2]
if kind == "customresourcedefinitions":
    print(json.dumps({{"items": [{{"metadata": {{"name": "clusters.postgresql.cnpg.io"}}}}]}}))
elif kind == "storageclasses":
    print(json.dumps({{"items": [{{"metadata": {{"name": "longhorn"}}}}]}}))
elif kind == "nodes":
    print(json.dumps({{"items": [{json.dumps(_node("cp-only", cp=True, kvm=0))}]}}))
""")
            stub.chmod(0o700)
            ok = subprocess.run(
                [sys.executable, str(ROOT / "scripts/configure-cozystack-substrate.py"),
                 "--kubectl", str(stub), "--require", "postgres,volume", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            report = json.loads(ok.stdout)
            self.assertTrue(report["capabilities"]["postgres"]["ready"])
            self.assertTrue(report["capabilities"]["volume"]["ready"])
            self.assertFalse(report["capabilities"]["vm"]["ready"])
            self.assertTrue(any("dedicated worker" in w for w in report["warnings"]))

            fail = subprocess.run(
                [sys.executable, str(ROOT / "scripts/configure-cozystack-substrate.py"),
                 "--kubectl", str(stub), "--require", "vm,kubernetes"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(fail.returncode, 1)
            self.assertIn("vm, kubernetes", fail.stderr)


if __name__ == "__main__":
    unittest.main()
