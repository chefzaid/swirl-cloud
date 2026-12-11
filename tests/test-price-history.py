#!/usr/bin/env python3
"""Tests for config/price-history.yaml, /v1/price-promise, and catalogue price-change isolation (TODO §61)."""

import copy
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from urllib.request import urlopen

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_billing  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cloud_sizes  # noqa: E402


class PricePromiseAndHistoryTests(unittest.TestCase):
    def test_shipped_price_history_matches_every_cloud_size_and_serves_over_api(self):
        data = cloud_billing.load_and_validate_price_history()
        self.assertEqual(data["promise"]["dataActExitFeeEur"], 0.0)
        self.assertGreaterEqual(data["promise"]["advanceNoticeDays"], 90)
        self.assertIn("vm-standard-2", data["history"])

        spec = importlib.util.spec_from_file_location("cloud_api_pp", ROOT / "scripts/cloud-api.py")
        api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api)
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(Path(tmp) / "pp.sqlite3")
            server = ThreadingHTTPServer(("127.0.0.1", 0), api.make_handler(plane, {}))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with urlopen(f"http://127.0.0.1:{server.server_address[1]}/v1/price-promise", timeout=5) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(payload["promise"]["fixedTermMonths"], 12)
                self.assertEqual(payload["history"]["vm-standard-2"][-1]["monthlyEur"], 38.0)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                plane.close()

    def test_catalogue_price_increase_leaves_existing_customer_invoice_unchanged_and_catches_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "cust.sqlite3"
            t0 = datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc)
            plane = cp.CloudControlPlane(db)
            try:
                plane.create_resource(
                    org_id="loyal-co", project_id="prod", kind="vm", name="web-1",
                    size="vm-standard-2", role="admin", now=t0,
                )
            finally:
                plane.close()

            # Simulate a future +20% catalogue price increase on vm-standard-2 (38 -> 45.60 EUR).
            bumped_cat = copy.deepcopy(cloud_sizes.load_catalogue())
            for item in bumped_cat["catalog"]["vm"]:
                if item["name"] == "vm-standard-2":
                    item["monthlyEur"] = 45.60
            cat_file = Path(tmp) / "cloud-sizes-v2.yaml"
            cat_file.write_text(yaml.safe_dump(bumped_cat), encoding="utf-8")

            # Existing customer opened against the NEW catalogue still gets billed at 38.00 EUR!
            plane2 = cp.CloudControlPlane(db, catalog_path=cat_file)
            try:
                inv = cloud_billing.generate_monthly_invoice(plane2, "loyal-co", 2026, 11)
                self.assertEqual(inv["lines"][0]["promised_monthly_eur"], 38.0)
                self.assertEqual(inv["subtotal_eur"], 38.0)
                with self.assertRaises(cloud_billing.PricePromiseViolationError):
                    cloud_billing.generate_monthly_invoice(
                        plane2, "loyal-co", 2026, 11, override_rates={"vm-standard-2": 45.60}
                    )
            finally:
                plane2.close()

            # Unannounced catalogue drift against price-history.yaml must fail validation!
            with self.assertRaises(cloud_billing.PriceHistoryError):
                cloud_billing.load_and_validate_price_history(catalog_path=cat_file)


if __name__ == "__main__":
    unittest.main()
