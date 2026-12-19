#!/usr/bin/env python3
"""Tests for scripts/reconcile-tenant.py (declarative multi-client tenant reconciler, TODO §50)."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/reconcile-tenant.py"


def load_mod():
    spec = importlib.util.spec_from_file_location("reconcile_tenant", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


TENANT_SPEC = {
    "schemaVersion": 1,
    "slug": "acme-fin",
    "legalName": "Acme Finance SAS",
    "tier": 1,
    "environments": ["int", "prod"],
    "domains": ["app.acme-fin.example"],
    "seatLimit": 50,
    "quota": {"vcpu": 16, "memoryGiB": 32, "storageGiB": 500, "pods": 60},
    "byokTransitKey": True,
}


class TenantReconcilerTests(unittest.TestCase):
    def test_renders_tier1_upgrades_to_tier2_kamaji_suspends_and_offboards_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            tfile = Path(tmp) / "acme-fin.yaml"
            out1 = Path(tmp) / "out-t1"
            out2 = Path(tmp) / "out-t2"
            tfile.write_text(yaml.safe_dump(TENANT_SPEC), encoding="utf-8")

            # 1. Tier 1 render
            p1 = subprocess.run(
                [sys.executable, str(SCRIPT), str(tfile), "--action", "render", "--output", str(out1), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr)
            docs1 = list(yaml.safe_load_all((out1 / "tenant-acme-fin.yaml").read_text(encoding="utf-8")))
            ns_docs = [d for d in docs1 if d["kind"] == "Namespace"]
            self.assertEqual({d["metadata"]["name"] for d in ns_docs}, {"tenant-acme-fin-int", "tenant-acme-fin-prod"})
            for ns in ns_docs:
                self.assertEqual(ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"], "restricted")
            self.assertTrue(any(
                d["kind"] == "AppProject"
                and d["metadata"]["name"] == "tenant-acme-fin"
                and d["metadata"]["namespace"] == "infra"
                for d in docs1
            ))
            self.assertFalse(any(d["kind"] == "TenantControlPlane" for d in docs1))

            vpol = json.loads((out1 / "vault-policy-acme-fin.json").read_text(encoding="utf-8"))
            self.assertEqual(vpol["transitKey"], "tenant-acme-fin-kms")
            self.assertTrue(vpol["byok"])

            # 2. Seamless Tier 1 -> Tier 2 upgrade adds Kamaji TenantControlPlane
            tfile.write_text(yaml.safe_dump({**TENANT_SPEC, "tier": 2}), encoding="utf-8")
            p2 = subprocess.run(
                [sys.executable, str(SCRIPT), str(tfile), "--action", "render", "--output", str(out2), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr)
            docs2 = list(yaml.safe_load_all((out2 / "tenant-acme-fin.yaml").read_text(encoding="utf-8")))
            self.assertTrue(any(d["kind"] == "TenantControlPlane" and d["metadata"]["name"] == "tcp-acme-fin" for d in docs2))

            # 3. Suspend quarantine blocks all ingress/egress without deleting data
            out_susp = Path(tmp) / "out-susp"
            ps = subprocess.run(
                [sys.executable, str(SCRIPT), str(tfile), "--action", "suspend", "--output", str(out_susp),
                 "--reason", "incident-42", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ps.returncode, 0, ps.stderr)
            sjson = json.loads(ps.stdout)
            self.assertFalse(sjson["data_deleted"])
            qdocs = list(yaml.safe_load_all((out_susp / "quarantine-acme-fin.yaml").read_text(encoding="utf-8")))
            self.assertEqual(len(qdocs), 2)
            for q in qdocs:
                self.assertEqual(q["spec"]["ingress"], [])
                self.assertEqual(q["spec"]["egress"], [])

            # 4. Offboard refused without --export-verified; succeeds with cryptographic erasure when verified
            out_off = Path(tmp) / "out-off"
            po_fail = subprocess.run(
                [sys.executable, str(SCRIPT), str(tfile), "--action", "offboard", "--output", str(out_off)],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(po_fail.returncode, 0)
            po_ok = subprocess.run(
                [sys.executable, str(SCRIPT), str(tfile), "--action", "offboard", "--output", str(out_off),
                 "--export-verified", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(po_ok.returncode, 0, po_ok.stderr)
            plan = json.loads(po_ok.stdout)
            self.assertTrue(plan["cryptographic_erasure"])
            self.assertTrue(any(s["op"] == "destroy_vault_transit_key" for s in plan["steps"]))
            self.assertTrue(any(
                s["op"] == "delete_argocd_appproject" and s["target"] == "infra/tenant-acme-fin"
                for s in plan["steps"]
            ))

    def test_rejects_reserved_platform_slugs_and_invalid_tier(self):
        mod = load_mod()
        with self.assertRaises(mod.TenantContractError):
            mod.validate_tenant({**TENANT_SPEC, "slug": "infra"})
        with self.assertRaises(mod.TenantContractError):
            mod.validate_tenant({**TENANT_SPEC, "tier": 4})
        with self.assertRaises(mod.TenantContractError):
            mod.validate_tenant({**TENANT_SPEC, "tier": True})
        with self.assertRaises(mod.TenantContractError):
            mod.validate_tenant({**TENANT_SPEC, "environments": ["prod/../kube-system"]})
        with self.assertRaises(mod.TenantContractError):
            mod.validate_tenant({**TENANT_SPEC, "environments": ["PROD"]})
        with self.assertRaises(mod.TenantContractError):
            mod.validate_tenant({**TENANT_SPEC, "seatLimit": 0})
        with self.assertRaises(mod.TenantContractError):
            mod.validate_tenant({**TENANT_SPEC, "quota": {"vcpu": True, "memoryGiB": 16, "storageGiB": 100, "pods": 10}})
        with self.assertRaises(mod.TenantContractError):
            mod.validate_tenant({**TENANT_SPEC, "gitGroupUrl": "file:///etc/passwd"})
        cfg = mod.validate_tenant(TENANT_SPEC)
        with self.assertRaises(mod.TenantContractError):
            mod.validate_tenant({**TENANT_SPEC, "schemaVersion": True})
        with self.assertRaises(mod.TenantContractError):
            mod.validate_tenant({**TENANT_SPEC, "byokTransitKey": "false"})
        with self.assertRaises(mod.TenantContractError):
            mod.validate_tenant({**TENANT_SPEC, "untrustedWorkloads": "false"})
        with self.assertRaises(mod.TenantContractError):
            mod.render_tenant_manifests(cfg, argocd_namespace="Bad_NS")
        with self.assertRaises(mod.TenantContractError):
            mod.plan_offboard_erasure(cfg, export_verified=True, argocd_namespace="../infra")
        # NetworkPolicy must scope ingress to infra/traefik and DNS egress to kube-system/kube-dns
        rendered = mod.render_tenant_manifests(cfg)
        netpols = [d for d in rendered["manifests"] if d["kind"] == "NetworkPolicy"]
        self.assertTrue(netpols)
        for np in netpols:
            ing_from = np["spec"]["ingress"][1]["from"][0]
            self.assertEqual(ing_from["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], "infra")
            self.assertEqual(ing_from["podSelector"]["matchLabels"]["app.kubernetes.io/name"], "traefik")
            dns_to = np["spec"]["egress"][1]["to"][0]
            self.assertEqual(dns_to["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], "kube-system")
            self.assertEqual(dns_to["podSelector"]["matchLabels"]["k8s-app"], "kube-dns")


if __name__ == "__main__":
    unittest.main()
