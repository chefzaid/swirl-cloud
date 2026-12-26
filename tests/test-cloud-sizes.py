#!/usr/bin/env python3
"""Tests for the canonical fixed-price cloud size catalogue (ADR 0043)."""
import copy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_sizes  # noqa: E402


class CloudSizesTests(unittest.TestCase):
    def test_shipped_catalogue_validates_and_covers_all_categories(self):
        data = cloud_sizes.load_catalogue()
        self.assertEqual(data["currency"], "EUR")
        for category in cloud_sizes.CATEGORIES:
            entries = cloud_sizes.list_sizes(category)
            self.assertTrue(entries, f"expected sizes in {category}")
        pg_ha = cloud_sizes.get_size("postgres", "pg-standard-2")
        self.assertTrue(pg_ha["ha"])
        self.assertTrue(pg_ha["pitr"])
        self.assertEqual(pg_ha["instances"], 2)
        k8s = cloud_sizes.get_size("kubernetes", "k8s-starter")
        self.assertEqual(k8s["controlPlaneMode"], "kamaji")

    def test_quota_footprint_accounts_for_replicas_and_worker_nodes(self):
        pg = cloud_sizes.get_size("postgres", "pg-standard-4")
        fp_pg = cloud_sizes.quota_footprint("postgres", pg)
        self.assertEqual(fp_pg, {
            "vcpu": 12, "memory_mib": 49152, "volume_gib": 480, "bucket_gib": 0,
            "public_ips": 0, "loadbalancers": 0, "gpus": 0, "resources": 1,
        })

        k8s = cloud_sizes.get_size("kubernetes", "k8s-production")
        fp_k8s = cloud_sizes.quota_footprint("kubernetes", k8s)
        self.assertEqual(fp_k8s, {
            "vcpu": 12, "memory_mib": 49152, "volume_gib": 300, "bucket_gib": 0,
            "public_ips": 0, "loadbalancers": 0, "gpus": 0, "resources": 1,
        })

    def test_rejects_price_inversion_duplicate_names_and_bad_overcommit(self):
        base = cloud_sizes.load_catalogue()

        inverted = copy.deepcopy(base)
        inverted["catalog"]["vm"][1]["monthlyEur"] = 1.0
        with self.assertRaisesRegex(cloud_sizes.SizeCatalogueError, "Price inversion"):
            cloud_sizes.validate_catalogue(inverted)

        dup = copy.deepcopy(base)
        dup["catalog"]["volume"][0]["name"] = dup["catalog"]["vm"][0]["name"]
        with self.assertRaisesRegex(cloud_sizes.SizeCatalogueError, "Duplicate size name"):
            cloud_sizes.validate_catalogue(dup)

        bad_dedicated = copy.deepcopy(base)
        next(v for v in bad_dedicated["catalog"]["vm"] if v["cpuClass"] == "dedicated")["overcommitRatio"] = 2.0
        with self.assertRaisesRegex(cloud_sizes.SizeCatalogueError, "overcommitRatio == 1.0"):
            cloud_sizes.validate_catalogue(bad_dedicated)

        bad_ha = copy.deepcopy(base)
        bad_ha["catalog"]["postgres"][1]["instances"] = 1
        with self.assertRaisesRegex(cloud_sizes.SizeCatalogueError, "instances >= 2"):
            cloud_sizes.validate_catalogue(bad_ha)

        with self.assertRaises(cloud_sizes.SizeCatalogueError):
            cloud_sizes.get_size("vm", "vm-nonexistent")


if __name__ == "__main__":
    unittest.main()
