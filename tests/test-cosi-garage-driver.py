#!/usr/bin/env python3
"""Unit tests for the Kubernetes COSI Garage S3 provisioner and substrate script."""

import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))


def _load_driver():
    spec = importlib.util.spec_from_file_location("cosi_garage_driver", ROOT / "scripts" / "cosi-garage-driver.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeK8s:
    def __init__(self, claims):
        self.claims = claims
        self.calls = []

    def _request(self, method, path, body=None, **_kw):
        self.calls.append((method, path, body))
        if method == "GET" and path.endswith("/bucketclaims"):
            return {"items": list(self.claims)}
        return body or {}


class _FakeGarage:
    def __init__(self):
        self.buckets = {}
        self.keys = {}
        self.grants = []
        self.deleted_keys = []
        self.deleted_buckets = []

    def get_bucket_by_alias(self, alias):
        return self.buckets.get(alias)

    def ensure_bucket(self, alias, *, quota_gib=25):
        b = {"id": f"bid-{alias}", "alias": alias, "quota_gib": quota_gib}
        self.buckets[alias] = b
        return b

    def create_key(self, name):
        k = {"accessKeyId": f"GK{len(self.keys) + 1:06d}", "secretAccessKey": f"sec-{name}"}
        self.keys[k["accessKeyId"]] = k
        return k

    def allow_key(self, bucket_id, access_key_id):
        self.grants.append((bucket_id, access_key_id))
        return {}

    def delete_key(self, access_key_id):
        self.deleted_keys.append(access_key_id)

    def delete_bucket(self, bucket_id):
        self.deleted_buckets.append(bucket_id)


class TestCosiGarageDriver(unittest.TestCase):
    def test_sanitize_bucket_name(self):
        drv = _load_driver()
        self.assertEqual(drv.sanitize_bucket_name("tenant-acme-prod", "bkt-media"), "tenant-acme-prod-bkt-media")
        long_name = drv.sanitize_bucket_name("tenant-" + "a" * 40, "bucket-" + "b" * 40)
        self.assertLessEqual(len(long_name), 63)
        self.assertRegex(long_name, r"^[a-z0-9][a-z0-9-]+[a-z0-9]$")

    def test_reconcile_create_and_delete(self):
        drv = _load_driver()
        claim = {
            "metadata": {
                "name": "bkt-123",
                "namespace": "tenant-acme-prod",
                "uid": "uid-1",
                "annotations": {"swirl-cloud.io/quota-gib": "50"},
            },
            "spec": {"bucketClassName": "swirl-s3-standard", "protocols": ["s3"]},
            "status": {},
        }
        k8s = _FakeK8s([claim])
        garage = _FakeGarage()
        rec = drv.CosiGarageReconciler(k8s, garage)
        summary = rec.reconcile_once()
        self.assertEqual(summary, {"total": 1, "ready": 1, "errors": 0})
        self.assertIn("tenant-acme-prod-bkt-123", garage.buckets)
        self.assertEqual(garage.buckets["tenant-acme-prod-bkt-123"]["quota_gib"], 50)
        self.assertEqual(len(garage.grants), 1)
        # Ensure S3 Secret, Bucket, finalizer, and BucketClaim status were patched.
        paths = [c[1] for c in k8s.calls]
        self.assertTrue(any("/secrets/bkt-123-s3-credentials" in p for p in paths))
        self.assertTrue(any("/buckets/tenant-acme-prod-bkt-123" in p for p in paths))
        self.assertTrue(any("/bucketclaims/bkt-123/status" in p for p in paths))

        # Now test deletion cleanup via finalizer.
        del_claim = {
            "metadata": {
                "name": "bkt-123",
                "namespace": "tenant-acme-prod",
                "deletionTimestamp": "2026-12-25T18:00:00Z",
                "finalizers": [drv.FINALIZER],
                "annotations": {"swirl-cloud.io/garage-key-id": "GK000001"},
            },
            "status": {"bucketReady": True, "bucketName": "tenant-acme-prod-bkt-123"},
        }
        k8s2 = _FakeK8s([del_claim])
        rec2 = drv.CosiGarageReconciler(k8s2, garage)
        summary2 = rec2.reconcile_once()
        self.assertEqual(summary2["errors"], 0)
        self.assertEqual(garage.deleted_keys, ["GK000001"])
        self.assertEqual(garage.deleted_buckets, ["bid-tenant-acme-prod-bkt-123"])
        self.assertTrue(any(m == "DELETE" and "/secrets/bkt-123-s3-credentials" in p for m, p, _ in k8s2.calls))

    def test_reconcile_iaas_substrate_script_list_and_dry_run(self):
        script = ROOT / "scripts" / "reconcile-iaas-substrate.sh"
        out = subprocess.check_output(["bash", str(script), "--list"], text=True)
        for comp in ("cnpg", "cosi", "kubevirt", "cdi", "metallb", "kamaji"):
            self.assertIn(comp, out)
        dry = subprocess.check_output(["bash", str(script), "--dry-run", "cnpg", "cosi"], text=True)
        self.assertIn("cloudnative-pg", dry)
        self.assertIn("BucketClass", dry)


if __name__ == "__main__":
    unittest.main()
