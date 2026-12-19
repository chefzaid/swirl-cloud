#!/usr/bin/env python3
"""Tests for the offline cloud-bill-to-fixed-price estimator and FinOps FOCUS 1.0 exporter."""

import csv
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402


class CloudBillQuoteAndFocusTests(unittest.TestCase):
    def test_quote_maps_hyperscaler_csv_flags_unmapped_and_calculates_savings(self):
        bill_csv = "\n".join([
            "ServiceName,ServiceCategory,ResourceId,vCPU,MemoryGiB,StorageGiB,HA,BilledCost,BillingCurrency",
            "Amazon EC2,Compute,i-web-1,2,8,50,false,95.00,USD",
            "Amazon RDS PostgreSQL,Databases,db-prod,2,8,50,true,210.00,USD",
            "Amazon EBS,Storage,vol-1,0,0,80,false,12.00,USD",
            "Amazon S3,Storage,bkt-media,0,0,250,false,15.00,USD",
            "Amazon DynamoDB,Databases,tbl-1,0,0,10,false,40.00,USD",
        ]) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            bill_path = Path(tmp) / "aws-bill.csv"
            bill_path.write_text(bill_csv, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts/cloud-bill-quote.py"),
                 "quote", "--input", str(bill_path), "--usd-to-eur", "0.90"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            quote = json.loads(proc.stdout)
            self.assertEqual(len(quote["mapped"]), 4)
            self.assertEqual(len(quote["unmapped"]), 1)
            self.assertEqual(quote["unmapped"][0]["service"], "Amazon DynamoDB")
            sizes = {m["source_resource"]: m["swirl_size"] for m in quote["mapped"]}
            self.assertEqual(sizes["i-web-1"], "vm-standard-2")
            self.assertEqual(sizes["db-prod"], "pg-standard-2")
            self.assertEqual(sizes["vol-1"], "vol-replicated-100")
            self.assertEqual(sizes["bkt-media"], "bkt-standard-1000")
            self.assertGreater(quote["estimated_monthly_savings_eur"], 100.0)

    def test_focus_1_0_csv_export_matches_exact_metering(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "cloud.db"
            t0 = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
            t1 = t0 + timedelta(hours=73)
            plane = cp.CloudControlPlane(db)
            vm, _ = plane.create_resource(org_id="acme", project_id="fin", kind="vm", name="v1", size="vm-standard-2", now=t0)
            plane.reconcile_all(now=t0)
            plane.delete_resource(vm["id"], now=t1)
            plane.reconcile_all(now=t1)
            plane.close()

            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts/cloud-bill-quote.py"),
                 "export-focus", "--db", str(db), "--org", "acme", "--project", "fin", "--format", "csv"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rows = list(csv.DictReader(io.StringIO(proc.stdout)))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["ProviderName"], "Swirl Cloud")
            self.assertEqual(rows[0]["SkuId"], "vm-standard-2")
            self.assertEqual(rows[0]["BillingCurrency"], "EUR")
            self.assertAlmostEqual(float(rows[0]["BilledCost"]), 3.8, places=2)

    def test_focus_csv_neutralizes_formulas_and_rejects_non_finite_rates(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("cbq_mod", ROOT / "scripts/cloud-bill-quote.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        csv_text = mod.format_focus_csv([{"BillingAccountId": "=CMD()", "SubAccountId": " +1+1", "ResourceId": "r1"}])
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertEqual(rows[0]["BillingAccountId"], "'=CMD()")
        self.assertEqual(rows[0]["SubAccountId"], "' +1+1")
        with self.assertRaises(ValueError):
            mod.quote_bill_rows([], usd_to_eur=float("nan"))
        with self.assertRaises(ValueError):
            mod.quote_bill_rows([], usd_to_eur=True)


if __name__ == "__main__":
    unittest.main()
