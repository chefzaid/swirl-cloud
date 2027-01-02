#!/usr/bin/env python3
"""Comprehensive tests for Sovereign European Bare-Metal Provisioning Fabric (TODO §68)."""

from __future__ import annotations

from http.server import ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import eu_baremetal as bm  # noqa: E402
import eu_baremetal_catalog as bm_cat  # noqa: E402


def _load_script(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


CLOUD_API = _load_script("cloud_api_bm_test", "scripts/cloud-api.py")
CLOUD_MCP = _load_script("cloud_mcp_bm_test", "scripts/cloud-mcp.py")


class EuBareMetalCatalogTests(unittest.TestCase):
    def test_catalogue_contains_all_eight_eu_dedicated_providers(self):
        cat = bm_cat.load_catalog()
        expected = {"ovhcloud", "scaleway", "hetzner", "leaseweb", "ikoula", "ionos", "contabo", "redfish-byo"}
        self.assertEqual(expected, set(cat["providers"]))
        for pid, meta in cat["providers"].items():
            self.assertTrue(meta["euOwned"], pid)
            self.assertTrue(meta["cloudActFree"], pid)
            self.assertEqual("EU", meta["jurisdiction"], pid)
            self.assertTrue(meta["vaultSecretPath"].startswith("infra/baremetal-providers/"), pid)

    def test_metal_radar_filters_and_hetzner_auction_normalizer(self):
        sample_auction = {
            "server": [
                {
                    "id": 2499001,
                    "datacenter": "FSN1-DC14",
                    "cpu": "AMD Ryzen 9 5950X",
                    "cpu_count": 2,
                    "ram_size": 128,
                    "is_ecc": True,
                    "price": 62.5,
                    "hdd_arr": ["2x 3.84 TB NVMe"],
                    "serverDiskData": {"nvme": [3840, 3840], "sata": [], "hdd": []},
                },
                {
                    "id": 2499002,
                    "datacenter": "US-ASH1",  # non-EU must be filtered out!
                    "cpu": "AMD EPYC",
                    "cpu_count": 2,
                    "ram_size": 128,
                    "price": 45.0,
                },
            ]
        }
        live_rows, err = bm_cat.fetch_hetzner_auction_offerings(
            transport=lambda _url: json.dumps(sample_auction).encode("utf-8")
        )
        self.assertIsNone(err)
        self.assertEqual(1, len(live_rows))
        self.assertEqual("hetzner-sb-2499001", live_rows[0]["sku"])
        self.assertTrue(live_rows[0]["auction"])
        self.assertEqual(0.0, live_rows[0]["setupFeeEur"])

        res = bm_cat.search_offerings(auction_only=True, extra_offerings=live_rows, sort_by="monthly_eur")
        self.assertGreaterEqual(res["count"], 2)
        self.assertEqual("hetzner-sb-2499001", res["items"][0]["sku"])

        gpu_res = bm_cat.search_offerings(require_gpu=True)
        self.assertGreaterEqual(gpu_res["count"], 3)
        self.assertTrue(all(r["gpuCount"] > 0 for r in gpu_res["items"]))

    def test_workload_auto_matcher_and_topology_advisor(self):
        for role in bm_cat.WORKLOAD_PROFILES:
            rec = bm_cat.recommend_for_workload(role)
            self.assertGreaterEqual(rec["recommendationCount"], 1, role)
            top = rec["recommendations"][0]
            self.assertGreater(top["headroom"]["totalAllocatableRamGib"], 0)
            self.assertGreater(top["headroom"]["totalLonghornSchedulableGib"], 0)

        single = bm_cat.analyze_topology_resilience([{"provider": "ovhcloud", "datacenter": "GRA", "country": "FR"}])
        self.assertLessEqual(single["resilienceScore"], 60)
        self.assertTrue(single["warnings"])

        multi = bm_cat.analyze_topology_resilience([
            {"provider": "ovhcloud", "datacenter": "GRA", "country": "FR"},
            {"provider": "scaleway", "datacenter": "fr-par-2", "country": "FR"},
            {"provider": "hetzner", "datacenter": "FSN1", "country": "DE"},
        ])
        self.assertEqual(100, multi["resilienceScore"])
        self.assertEqual("A", multi["grade"])

        non_eu = bm_cat.analyze_topology_resilience([
            {"provider": "other", "datacenter": "US-EAST", "country": "US"},
            {"provider": "other2", "datacenter": "EU-1", "country": "FR"},
        ])
        self.assertTrue(any("Non-EU" in w for w in non_eu["warnings"]))


class EuBareMetalLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(f"{self.tmp.name}/cloud.db")

    def tearDown(self):
        self.plane.close()
        self.tmp.cleanup()

    def test_budget_ceiling_dual_approval_burn_in_and_wipe_certificate(self):
        bm.configure_provider_account(
            self.plane, "ovhcloud",
            monthly_budget_eur=450.0,
            approval_threshold_eur=150.0,
            default_datacenter="GRA",
            default_vlan_id="vrack-101",
            vault_bound=True,
        )
        # Exceeds 150 EUR/mo approval threshold without distinct approver -> refused
        with self.assertRaises(bm.BareMetalError):
            bm.provision_server(
                self.plane, provider="ovhcloud", sku="ovh-scale-a3",
                hostname="bm-gra-01", datacenter="GRA", k3s_role="hypervisor", actor="alice",
            )
        # Self-approval also refused
        with self.assertRaises(bm.BareMetalError):
            bm.provision_server(
                self.plane, provider="ovhcloud", sku="ovh-scale-a3",
                hostname="bm-gra-01", datacenter="GRA", k3s_role="hypervisor", actor="alice", approved_by="alice",
            )
        # Distinct second approver succeeds
        res = bm.provision_server(
            self.plane, provider="ovhcloud", sku="ovh-scale-a3",
            hostname="bm-gra-01", datacenter="GRA", k3s_role="hypervisor",
            vlan_id="vrack-101", actor="alice", approved_by="bob",
        )
        sid = res["server"]["id"]
        self.assertIn("ssh_pwauth: false", res["bootstrap"]["cloudInitYaml"])
        self.assertIn("node-enrollment.sh", res["bootstrap"]["enrollCommand"])
        self.assertIn("./opentofu/modules/baremetal-eu", res["bootstrap"]["tofuHcl"])

        # Second order would push spend to 399 + 119 = 518 > 450 budget -> refused
        with self.assertRaises(bm.BareMetalError):
            bm.provision_server(
                self.plane, provider="ovhcloud", sku="ovh-advance-2",
                hostname="bm-gra-02", datacenter="GRA", actor="alice",
            )

        # Adopting an existing server costs 0 EUR/mo and works within budget
        adopted = bm.provision_server(
            self.plane, provider="ovhcloud", sku="ovh-advance-2",
            hostname="bm-gra-adopted", datacenter="GRA", mode="adopt", actor="alice",
        )
        self.assertEqual(0.0, adopted["server"]["monthly_eur"])
        self.assertEqual("burn-in", adopted["server"]["status"])

        # Failed burn-in quarantines server & emits provider RMA ticket
        bad_bi = bm.evaluate_burn_in(
            self.plane, adopted["server"]["id"],
            {"smart_passed": False, "nvme_wear_pct": 92, "media_errors": 3, "ecc_uncorrected_errors": 1, "kvm_available": True, "ntp_synced": True},
        )
        self.assertFalse(bad_bi["burnIn"]["passed"])
        self.assertEqual("quarantined", bad_bi["server"]["status"])
        self.assertIsNotNone(bad_bi["burnIn"]["rmaTicket"])

        # Passing burn-in auto-enrolls into /v1/hosts
        ok_bi = bm.evaluate_burn_in(
            self.plane, sid,
            {"smart_passed": True, "nvme_wear_pct": 2, "media_errors": 0, "ecc_uncorrected_errors": 0, "kvm_available": True, "ntp_synced": True},
        )
        self.assertTrue(ok_bi["burnIn"]["passed"])
        self.assertEqual("enrolled", ok_bi["server"]["status"])
        host_id = ok_bi["server"]["enrolled_host_id"]
        self.assertTrue(any(h["id"] == host_id for h in self.plane.list_hosts()))

        # Power, rescue & BMC session (TTL > 60m refused)
        self.assertEqual("rescue", bm.run_power_action(self.plane, sid, "rescue")["server"]["status"])
        with self.assertRaises(bm.BareMetalError):
            bm.issue_bmc_session(self.plane, sid, ttl_minutes=120)
        bmc = bm.issue_bmc_session(self.plane, sid, ttl_minutes=30)
        self.assertEqual(30, bmc["ttlMinutes"])

        # Safe decommission retires linked host & issues SHA-256 wipe certificate
        dec = bm.decommission_server(self.plane, sid, wipe_method="nvme-crypto-erase", cancel_provider_billing=True)
        self.assertEqual("decommissioned", dec["server"]["status"])
        self.assertEqual(64, len(dec["wipeCertificate"]["certificateSha256"]))
        self.assertEqual(1, len(bm.list_wipe_certificates(self.plane)))


class EuBareMetalApiCliMcpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = f"{self.tmp.name}/cloud.db"
        self.plane = cp.CloudControlPlane(self.db_path)
        self.proj_key = self.plane.create_api_key(
            org_id="acme", project_id="web", name="proj-dev", role="developer", actor="platform-admin", actor_role="admin",
        )["token"]
        self.srv = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            CLOUD_API.make_handler(
                self.plane,
                {
                    "admin-tok": {"actor": "platform-admin", "role": "admin", "org_id": None, "project_id": None},
                    "viewer-tok": {"actor": "auditor", "role": "viewer", "org_id": None, "project_id": None},
                },
            ),
        )
        self.port = self.srv.server_port
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.plane.close()
        self.tmp.cleanup()

    def _req(self, method: str, path: str, body=None, token: str = "admin-tok"):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_http_api_rbac_end_to_end_and_mcp_readonly_tools(self):
        st, provs = self._req("GET", "/v1/baremetal/providers")
        self.assertEqual(200, st)
        self.assertEqual(8, provs["count"])

        # RBAC: viewer & project-scoped key must receive 403 on mutations
        st_v, _ = self._req("PUT", "/v1/baremetal/providers/hetzner", {"monthly_budget_eur": 999}, token="viewer-tok")
        self.assertEqual(403, st_v)
        st_p, _ = self._req("POST", "/v1/baremetal/servers", {"provider": "hetzner", "sku": "hetzner-ax42", "hostname": "bm-nope"}, token=self.proj_key)
        self.assertEqual(403, st_p)

        # Dry-run & real provision via HTTP API
        st_dry, dry = self._req("POST", "/v1/baremetal/servers", {
            "provider": "scaleway", "sku": "scw-em-a610r-nvme", "hostname": "bm-par-01",
            "datacenter": "fr-par-1", "k3s_role": "worker", "dry_run": True,
        })
        self.assertEqual(200, st_dry)
        self.assertTrue(dry["dryRun"])

        st_cr, cr = self._req("POST", "/v1/baremetal/servers", {
            "provider": "scaleway", "sku": "scw-em-a610r-nvme", "hostname": "bm-par-01",
            "datacenter": "fr-par-1", "k3s_role": "worker",
        })
        self.assertEqual(201, st_cr)
        sid = cr["server"]["id"]

        st_kit, kit = self._req("GET", f"/v1/baremetal/servers/{sid}/bootstrap")
        self.assertEqual(200, st_kit)
        self.assertIn("bm-par-01", kit["enrollCommand"])

        st_topo, topo = self._req("POST", "/v1/baremetal/topology/analyze", {"planned": []})
        self.assertEqual(200, st_topo)
        self.assertEqual(1, topo["totalNodes"])

        # OpenAPI advertises all /v1/baremetal/* paths
        st_oa, oa = self._req("GET", "/v1/openapi.json")
        self.assertEqual(200, st_oa)
        self.assertIn("/v1/baremetal/providers", oa["paths"])
        self.assertIn("/v1/baremetal/servers/{id}/decommission", oa["paths"])

        # MCP server exposes 5 strictly read-only baremetal tools (zero order/mutation tools)
        mcp = CLOUD_MCP.McpServer(
            self.plane,
            {"actor": "agent-1", "role": "agent", "org_id": "acme", "project_id": "web", "allowed_actions": set(cp.READ_ACTIONS)},
        )
        bm_tools = [t["name"] for t in CLOUD_MCP.TOOLS if t["name"].startswith("swirl_baremetal_")]
        self.assertEqual(5, len(bm_tools))
        r_off = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "swirl_baremetal_offerings", "arguments": {"provider": "ovhcloud"}}})
        self.assertFalse(r_off["result"]["isError"])
        r_rec = mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "swirl_baremetal_recommend", "arguments": {"workload_role": "ai-gpu-ollama", "node_count": 1}}})
        self.assertFalse(r_rec["result"]["isError"])

        # CLI remote & local parity
        cli_out = subprocess.run(
            [sys.executable, str(ROOT / "scripts/swirl-cli.py"), "--db", self.db_path, "baremetal", "servers"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("bm-par-01", cli_out.stdout)


if __name__ == "__main__":
    unittest.main()
