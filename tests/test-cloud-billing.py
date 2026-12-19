#!/usr/bin/env python3
"""Tests for order-time price-promise enforcement, EU VAT reverse charge, and automatic SLA credits."""

from datetime import datetime, timezone
from pathlib import Path
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_billing  # noqa: E402
import cloud_control_plane as cp  # noqa: E402


class CloudBillingTests(unittest.TestCase):
    def test_catalogue_price_increase_leaves_existing_customer_invoice_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            cat_path = Path(tmp) / "cloud-sizes.yaml"
            cat_data = yaml.safe_load((ROOT / "config/cloud-sizes.yaml").read_text())
            cat_path.write_text(yaml.safe_dump(cat_data))

            t0 = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
            plane = cp.CloudControlPlane(Path(tmp) / "cloud.db", catalog_path=cat_path)
            self.addCleanup(plane.close)
            plane.create_resource(org_id="acme", project_id="web", kind="vm", name="v1", size="vm-standard-2", now=t0)
            plane.reconcile_all(now=t0)

            # Raise the list price in the catalogue after the order was placed.
            for item in cat_data["catalog"]["vm"]:
                if item["name"] == "vm-standard-2":
                    item["monthlyEur"] = 55.00
            cat_path.write_text(yaml.safe_dump(cat_data))

            # Customer's December invoice stays strictly at the order-time 38.00 EUR + 20% FR VAT.
            inv = cloud_billing.generate_monthly_invoice(plane, "acme", 2026, 12, customer_country="FR")
            self.assertEqual(inv["subtotal_eur"], 38.00)
            self.assertEqual(inv["vat_eur"], 7.60)
            self.assertEqual(inv["total_eur"], 45.60)

            # Attempting to bill at the new higher rate raises PricePromiseViolationError.
            with self.assertRaises(cloud_billing.PricePromiseViolationError):
                cloud_billing.generate_monthly_invoice(
                    plane, "acme", 2026, 12, override_rates={"vm-standard-2": 55.00}
                )

            # EU B2B reverse charge (DE with valid VAT) + automatic SLA credit (98.8% < 99.5% -> 10% credit).
            inv_de = cloud_billing.generate_monthly_invoice(
                plane, "acme", 2026, 12, customer_country="DE", eu_vat_valid=True,
                measured_availability_pct=98.8, sla_target_pct=99.5,
            )
            self.assertTrue(inv_de["reverse_charge"])
            self.assertEqual(inv_de["vat_eur"], 0.0)
            self.assertEqual(len(inv_de["credits"]), 1)
            self.assertEqual(inv_de["credits"][0]["amount_eur"], -3.80)
            self.assertEqual(inv_de["total_eur"], 34.20)

            # NaN/negative override rates, out-of-range VAT, and NaN/bool SLA percentages refused
            for bad_kwargs in (
                {"override_rates": {"vm-standard-2": float("nan")}},
                {"override_rates": {"vm-standard-2": -5.0}},
                {"vat_rate": float("nan")},
                {"vat_rate": 1.5},
                {"measured_availability_pct": float("nan")},
                {"measured_availability_pct": True},
            ):
                with self.assertRaises(ValueError, msg=f"Should reject {bad_kwargs}"):
                    cloud_billing.generate_monthly_invoice(plane, "acme", 2026, 12, **bad_kwargs)


if __name__ == "__main__":
    unittest.main()
