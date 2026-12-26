#!/usr/bin/env python3
"""Tests for the operator-editable enterprise rate card (TODO §67 B).

Covers the library (validation, price-inversion guard, defaults collapsing,
replace/reset), the price promise (existing resources keep their order-time
price while new orders use the rate card) and the /v1 API (public effective
sizes, owner/admin-only writes with audit events, metering rates).
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import cloud_rate_card as rc  # noqa: E402
import cozystack_driver  # noqa: E402


def _load_api_module():
    spec = importlib.util.spec_from_file_location("cloud_api_rate_card_mod", ROOT / "scripts/cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _req(url, method="GET", *, token=None, payload=None):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        with urlopen(Request(url, data=data, method=method, headers=headers), timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        with err:
            return err.code, json.loads(err.read().decode("utf-8"))


class RateCardLibraryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(str(pathlib.Path(self.tmp.name) / "rc.db"),
                                          driver=cozystack_driver.InMemoryCozystackDriver())
        self.cat = self.plane.catalog_path

    def tearDown(self):
        self.plane.close()
        self.tmp.cleanup()

    def _price(self, snap, category, name):
        return next(s for s in snap["sizes"] if s["category"] == category and s["name"] == name)

    def test_defaults_without_overrides(self):
        snap = rc.snapshot(self.plane.conn, self.cat)
        self.assertEqual(snap["currency"], "EUR")
        self.assertEqual(snap["overrideCount"], 0)
        self.assertEqual({m["key"]: m["value"] for m in snap["metering"]}, rc.DEFAULT_METERING_RATES)
        self.assertFalse(any(s["overridden"] for s in snap["sizes"]))

    def test_override_currency_metering_and_price(self):
        _, after = rc.apply_changes(self.plane.conn, self.cat, {
            "currency": "chf",
            "metering": {"vcpuMonthly": 7.5},
            "prices": [{"category": "volume", "name": "vol-replicated-20", "monthlyEur": 3.0}],
        }, actor="alice")
        self.assertEqual(after["currency"], "CHF")
        self.assertEqual(rc.metering_rates(self.plane.conn)["vcpuMonthly"], 7.5)
        vol = self._price(after, "volume", "vol-replicated-20")
        self.assertTrue(vol["overridden"])
        self.assertEqual(vol["monthlyEur"], 3.0)
        self.assertEqual(vol["catalogueMonthlyEur"], 2.5)
        self.assertEqual(after["overrideCount"], 3)
        sizes = rc.effective_sizes(self.plane.conn, self.cat, "volume")
        self.assertEqual(next(s for s in sizes if s["name"] == "vol-replicated-20")["monthlyEur"], 3.0)

    def test_value_equal_to_default_or_null_removes_override(self):
        rc.apply_changes(self.plane.conn, self.cat, {
            "metering": {"ramGiBMonthly": 3.0},
            "prices": [{"category": "vm", "name": "vm-burstable-1", "monthlyEur": 10.0}],
        }, actor="alice")
        _, after = rc.apply_changes(self.plane.conn, self.cat, {
            "metering": {"ramGiBMonthly": rc.DEFAULT_METERING_RATES["ramGiBMonthly"]},
            "prices": [{"category": "vm", "name": "vm-burstable-1", "monthlyEur": None}],
            "currency": "EUR",
        }, actor="alice")
        self.assertEqual(after["overrideCount"], 0)

    def test_invalid_inputs_rejected_and_nothing_written(self):
        bad = [
            {"currency": "EURO"},
            {"currency": "1AB"},
            {"metering": {"unknownRate": 1}},
            {"metering": {"vcpuMonthly": -1}},
            {"metering": {"vcpuMonthly": "nan"}},
            {"prices": [{"category": "vm", "name": "no-such-size", "monthlyEur": 5}]},
            {"prices": [{"category": "vm", "name": "vm-burstable-1", "monthlyEur": 0}]},
            {"prices": [{"category": "vm", "name": "vm-burstable-1", "monthlyEur": True}]},
            {"prices": [{"category": "vm", "name": "vm-burstable-1", "monthlyEur": 2_000_000}]},
            {"replace": "false"},
            {"unexpected": 1},
            [],
        ]
        for body in bad:
            with self.subTest(body=body):
                with self.assertRaises(rc.RateCardError):
                    rc.apply_changes(self.plane.conn, self.cat, body, actor="alice")
        self.assertEqual(rc.snapshot(self.plane.conn, self.cat)["overrideCount"], 0)

    def test_price_inversion_inside_family_rejected(self):
        # vm-burstable-2 (17.00) may not cost less than vm-burstable-1.
        with self.assertRaisesRegex(rc.RateCardError, "inversion"):
            rc.apply_changes(self.plane.conn, self.cat, {
                "prices": [{"category": "vm", "name": "vm-burstable-1", "monthlyEur": 20.0}],
            }, actor="alice")

    def test_replace_and_reset(self):
        rc.apply_changes(self.plane.conn, self.cat, {
            "currency": "GBP", "metering": {"vcpuMonthly": 6},
            "prices": [{"category": "bucket", "name": "bkt-standard-100", "monthlyEur": 2.2}],
        }, actor="alice")
        _, after = rc.apply_changes(self.plane.conn, self.cat, {
            "replace": True, "prices": [{"category": "public_ip", "name": "ip-ipv4", "monthlyEur": 3.0}],
        }, actor="alice")
        self.assertEqual(after["currency"], "EUR")
        self.assertEqual(rc.metering_rates(self.plane.conn), rc.DEFAULT_METERING_RATES)
        self.assertEqual(after["overrideCount"], 1)
        _, reset = rc.reset(self.plane.conn, self.cat, actor="alice")
        self.assertEqual(reset["overrideCount"], 0)

    def test_price_promise_existing_resources_keep_locked_price(self):
        vol, _ = self.plane.create_resource(org_id="acme", project_id="web", kind="volume", name="before",
                                            size="vol-replicated-20", actor="alice", role="developer")
        rc.apply_changes(self.plane.conn, self.cat, {
            "prices": [{"category": "volume", "name": "vol-replicated-20", "monthlyEur": 4.0}],
        }, actor="owner")
        new_vol, _ = self.plane.create_resource(org_id="acme", project_id="web", kind="volume", name="after",
                                                size="vol-replicated-20", actor="alice", role="developer")
        prices = {r["id"]: r["monthly_eur"] for r in
                  self.plane.conn.execute("SELECT id, monthly_eur FROM resources").fetchall()}
        self.assertEqual(prices[vol["id"]], 2.5)
        self.assertEqual(prices[new_vol["id"]], 4.0)


class RateCardApiTests(unittest.TestCase):
    def test_rate_card_endpoints(self):
        api_mod = _load_api_module()
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(str(pathlib.Path(tmp) / "api.db"),
                                         driver=cozystack_driver.InMemoryCozystackDriver())
            dev_key = plane.create_api_key(org_id="acme", project_id="web", name="dev", role="developer",
                                           actor="root", actor_role="owner")["token"]
            proj_admin_key = plane.create_api_key(org_id="acme", project_id="web", name="adm", role="admin",
                                                  actor="root", actor_role="owner")["token"]
            admin_key = "platform-admin-bootstrap-token"
            srv = api_mod.ThreadingHTTPServer(
                ("127.0.0.1", 0),
                api_mod.make_handler(plane, {admin_key: {"actor": "platform-admin@example.eu", "role": "admin"}}),
            )
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            try:
                code, spec = _req(f"{base}/v1/openapi.json")
                self.assertEqual(code, 200)
                self.assertEqual(set(spec["paths"]["/v1/pricing/rate-card"]), {"get", "put", "delete"})

                code, _ = _req(f"{base}/v1/pricing/rate-card")
                self.assertEqual(code, 401)
                code, card = _req(f"{base}/v1/pricing/rate-card", token=dev_key)
                self.assertEqual(code, 200)
                self.assertEqual(card["currency"], "EUR")

                change = {
                    "currency": "CHF",
                    "metering": {
                        "storageGiBMonthly": 0.2,
                        "backupGiBMonthly": 0.05,
                        "gpuMonthly": 320.0,
                        "aiInputPer1MTokens": 1.0,
                        "aiOutputPer1MTokens": 3.0,
                    },
                    "prices": [{"category": "loadbalancer", "name": "lb-standard", "monthlyEur": 9.5}],
                }
                code, err = _req(f"{base}/v1/pricing/rate-card", "PUT", token=dev_key, payload=change)
                self.assertEqual(code, 403, err)
                # Project-scoped admin API key cannot mutate global platform Rate Card
                code, err = _req(f"{base}/v1/pricing/rate-card", "PUT", token=proj_admin_key, payload=change)
                self.assertEqual(code, 403, err)
                code, err = _req(f"{base}/v1/pricing/rate-card", "DELETE", token=proj_admin_key)
                self.assertEqual(code, 403, err)
                code, err = _req(f"{base}/v1/pricing/rate-card", "PUT", token=admin_key,
                                 payload={"currency": "EURO"})
                self.assertEqual(code, 400, err)
                code, card = _req(f"{base}/v1/pricing/rate-card", "PUT", token=admin_key, payload=change)
                self.assertEqual(code, 200, card)
                self.assertEqual(card["currency"], "CHF")
                self.assertEqual(card["overrideCount"], 7)

                code, sav = _req(f"{base}/v1/live/finops/savings-summary?monthlyEur=180", token=dev_key)
                self.assertEqual(code, 200, sav)
                self.assertEqual(sav["currency"], "CHF")

                code, sim = _req(f"{base}/v1/ai/gateway/simulate", "POST", token=dev_key, payload={
                    "model_id": "mistral-small-3.1-24b",
                    "prompt_tokens": 1_000_000,
                    "completion_tokens": 1_000_000,
                })
                self.assertEqual(code, 200, sim)
                self.assertEqual(sim["currency"], "CHF")
                self.assertAlmostEqual(sim["cost_eur"], 4.0, places=4)

                code, sizes = _req(f"{base}/v1/sizes?category=loadbalancer")
                self.assertEqual(code, 200)
                self.assertEqual(sizes["currency"], "CHF")
                self.assertEqual(sizes["sizes"][0]["monthlyEur"], 9.5)
                self.assertEqual(sizes["sizes"][0]["catalogueMonthlyEur"], 8.0)

                # Bill quote, monthly invoice, and FOCUS 1.0 export honor Rate Card currency & size overrides
                code, bq = _req(f"{base}/v1/finops/bill-quote", "POST", token=dev_key, payload={
                    "rows": [{"ServiceName": "AWS Application Load Balancer", "ResourceId": "alb-1", "BilledCost": "25.00", "BillingCurrency": "EUR"}],
                })
                self.assertEqual(code, 200, bq)
                self.assertEqual(bq["currency"], "CHF")
                self.assertEqual(bq["swirl_fixed_monthly_eur"], 9.5)

                code, inv = _req(f"{base}/v1/projects/acme/web/invoice", token=admin_key)
                self.assertEqual(code, 200, inv)
                self.assertEqual(inv["currency"], "CHF")

                plane.create_resource(org_id="acme", project_id="web", kind="loadbalancer", name="lb-chf", size="lb-standard", actor="alice", role="developer")
                plane.reconcile_all()
                code, foc = _req(f"{base}/v1/projects/acme/web/focus", token=dev_key)
                self.assertEqual(code, 200, foc)
                self.assertTrue(foc["records"])
                self.assertEqual(foc["records"][0]["BillingCurrency"], "CHF")

                code, vmw = _req(f"{base}/v1/migrations/vmware/plan", "POST", token=dev_key, payload={
                    "org_id": "acme", "project_id": "web",
                    "vms": [{"name": "app-1", "guest_os": "Ubuntu 24.04", "vcpus": 1, "memory_mib": 1024, "disks_gib": [20]}],
                })
                self.assertEqual(code, 200, vmw)
                self.assertEqual(vmw["currency"], "CHF")
                # Cross-tenant / cross-project VMware migration plan is refused for project-scoped API keys
                code, vmw_err = _req(f"{base}/v1/migrations/vmware/plan", "POST", token=proj_admin_key, payload={
                    "org_id": "other-org", "project_id": "prod",
                    "vms": [{"name": "app-1", "guest_os": "Ubuntu 24.04", "vcpus": 1, "memory_mib": 1024, "disks_gib": [20]}],
                })
                self.assertEqual(code, 403, vmw_err)
                code, vmw_err2 = _req(f"{base}/v1/migrations/vmware/plan", "POST", token=proj_admin_key, payload={
                    "org_id": "acme", "project_id": "other-proj",
                    "vms": [{"name": "app-1", "guest_os": "Ubuntu 24.04", "vcpus": 1, "memory_mib": 1024, "disks_gib": [20]}],
                })
                self.assertEqual(code, 403, vmw_err2)
                self.assertEqual(plane.metering_report("acme", "web", actor="alice", role="billing")["currency"], "CHF")
                self.assertEqual(plane.get_org_quota_rollup("acme")["currency"], "CHF")

                code, card = _req(f"{base}/v1/pricing/rate-card", "DELETE", token=admin_key)
                self.assertEqual(code, 200)
                self.assertEqual(card["overrideCount"], 0)

                events = plane.conn.execute(
                    "SELECT action, actor, before_json, after_json FROM audit_events "
                    "WHERE action LIKE 'pricing.rate_card.%' ORDER BY timestamp, rowid").fetchall()
                self.assertEqual([e["action"] for e in events],
                                 ["pricing.rate_card.update", "pricing.rate_card.reset"])
                self.assertEqual(json.loads(events[0]["after_json"])["prices"], {"loadbalancer/lb-standard": 9.5})
                self.assertEqual(json.loads(events[1]["after_json"]), {"currency": "EUR", "metering": {}, "prices": {}})
            finally:
                srv.shutdown()
                srv.server_close()
                plane.close()

    def test_cli_rate_card_driver_capabilities_and_image_manifests(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            db = str(pathlib.Path(tmp) / "cli.db")
            cli = [sys.executable, str(ROOT / "scripts/swirl-cli.py")]
            r1 = subprocess.run([*cli, "--db", db, "--role", "admin", "rate-card", "set",
                                 "--currency", "GBP", "--metering", "vcpuMonthly=6.5",
                                 "--price", "loadbalancer/lb-standard=10.0"],
                                capture_output=True, text=True, check=True)
            out1 = json.loads(r1.stdout)
            self.assertEqual(out1["currency"], "GBP")
            self.assertEqual(out1["overrideCount"], 3)

            r2 = subprocess.run([*cli, "driver-capabilities"], capture_output=True, text=True, check=True)
            out2 = json.loads(r2.stdout)
            self.assertEqual(out2["driver"], "memory")
            self.assertTrue(out2["kinds"]["vm"]["available"])

            r3 = subprocess.run([*cli, "image-manifests", "--arch", "arm64"], capture_output=True, text=True, check=True)
            out3 = json.loads(r3.stdout)
            self.assertEqual(out3["arch"], "arm64")
            self.assertEqual(len(out3["images"]), 8)


if __name__ == "__main__":
    unittest.main()
