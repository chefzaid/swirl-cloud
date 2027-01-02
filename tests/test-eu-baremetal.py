#!/usr/bin/env python3
"""Comprehensive tests for Sovereign European Bare-Metal Provisioning Fabric (TODO §68)."""

from __future__ import annotations

from http.server import ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import shutil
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
import eu_baremetal_adapters as bm_adapters  # noqa: E402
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
        class _MockLiveK8s:
            available = True

            def get_cluster_capacity(self):
                return {
                    "available": True,
                    "nodes": [{"name": "eu-node-01"}],
                    "totals": {
                        "cpuRequestPct": 79.5,
                        "memoryRequestPct": 72.0,
                        "allocatableCpuCores": 16.0,
                        "allocatableMemoryGiB": 64.0,
                    },
                }

        self.srv = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            CLOUD_API.make_handler(
                self.plane,
                {
                    "admin-tok": {"actor": "platform-admin", "role": "admin", "org_id": None, "project_id": None},
                    "viewer-tok": {"actor": "auditor", "role": "viewer", "org_id": None, "project_id": None},
                },
                live_k8s=_MockLiveK8s(),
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

        # MCP server exposes 39 strictly read-only baremetal tools (zero order/mutation tools)
        mcp = CLOUD_MCP.McpServer(
            self.plane,
            {"actor": "agent-1", "role": "agent", "org_id": "acme", "project_id": "web", "allowed_actions": set(cp.READ_ACTIONS)},
        )
        bm_tools = [t["name"] for t in CLOUD_MCP.TOOLS if t["name"].startswith("swirl_baremetal_")]
        self.assertEqual(39, len(bm_tools))
        self.assertTrue(all(k not in name for name in bm_tools for k in ("order", "provision", "decommission", "power", "wipe_server")))
        for idx, (tname, targs) in enumerate((
            ("swirl_baremetal_offerings", {"provider": "ovhcloud"}),
            ("swirl_baremetal_recommend", {"workload_role": "ai-gpu-ollama", "node_count": 1}),
            ("swirl_baremetal_summary", {}),
            ("swirl_baremetal_network_plan", {}),
            ("swirl_baremetal_tofu_export", {}),
            ("swirl_baremetal_wipe_certificates", {}),
            ("swirl_baremetal_blueprints", {}),
            ("swirl_baremetal_ansible_inventory", {}),
            ("swirl_baremetal_compare", {"months": 24}),
            ("swirl_baremetal_tco", {"months": 36}),
            ("swirl_baremetal_compliance_report", {}),
            ("swirl_baremetal_auction_watchlists", {}),
            ("swirl_baremetal_auction_matches", {}),
            ("swirl_baremetal_maintenance_plan", {"target_os": "ubuntu-24.04-lts"}),
            ("swirl_baremetal_scale_advisor", {"cpu_pct": 88.0, "ram_pct": 82.0, "nodes": 1}),
            ("swirl_baremetal_failover_plan", {"base_domain": "infra.example.eu", "bgp_asn": 64520}),
            ("swirl_baremetal_sustainability", {"horizon_years": 5}),
            ("swirl_baremetal_ipxe_profile", {"os_profile": "talos-linux"}),
            ("swirl_baremetal_backup_placement", {"retention_days": 60}),
            ("swirl_baremetal_incidents", {}),
            ("swirl_baremetal_sla_audit", {}),
            ("swirl_baremetal_latency_matrix", {"target_rtt_ms": 15.0}),
            ("swirl_baremetal_renewals", {"refresh_horizon_months": 36}),
            ("swirl_baremetal_migration_plan", {"target_provider": "hetzner"}),
            ("swirl_baremetal_benchmarks", {"workload": "database", "limit": 10}),
            ("swirl_baremetal_dr_simulate", {"scenario": "provider", "target": "hetzner"}),
            ("swirl_baremetal_budget_forecast", {"months": 24, "growth_per_quarter": 1, "vat_pct": 20.0}),
            ("swirl_baremetal_firmware_audit", {}),
            ("swirl_baremetal_rfp_pack", {"org_name": "Acme EU", "node_count": 3, "min_cores": 8, "min_ram_gib": 64}),
            ("swirl_baremetal_rack_plan", {"rack_u": 42, "voltage_v": 230, "pdu_amps": 16}),
            ("swirl_baremetal_jurisdiction_audit", {}),
            ("swirl_baremetal_burn_in_summary", {"max_wear_pct": 80}),
            ("swirl_baremetal_wireguard_mesh", {"port": 51820, "mtu": 1420, "rotation_days": 90}),
            ("swirl_baremetal_readiness_seal", {"org_name": "Acme EU"}),
            ("swirl_baremetal_bandwidth_audit", {"egress_tb": 25.0}),
            ("swirl_baremetal_storage_layout", {"layout": "raid1-nvme-luks", "replicas": 3}),
        ), 1):
            r_mcp = mcp.handle({"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": tname, "arguments": targs}})
            self.assertFalse(r_mcp["result"]["isError"], tname)

        # CLI remote & local parity
        cli_out = subprocess.run(
            [sys.executable, str(ROOT / "scripts/swirl-cli.py"), "--db", self.db_path, "baremetal", "servers"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("bm-par-01", cli_out.stdout)

        # Write-only Vault credential bind & idempotent provider server sync API + RBAC
        st_vc_forbid, _ = self._req(
            "POST", "/v1/baremetal/providers/hetzner/credentials",
            {"HETZNER_ROBOT_USER": "u", "HETZNER_ROBOT_PASSWORD": "secret-password-never-stored"},
            token="viewer-tok",
        )
        self.assertEqual(403, st_vc_forbid)
        st_sync_forbid, _ = self._req(
            "POST", "/v1/baremetal/providers/hetzner/sync",
            {"servers": []}, token=self.proj_key,
        )
        self.assertEqual(403, st_sync_forbid)

        sentinel_secret = "SUPER-SECRET-HETZNER-ROBOT-PASS-999"
        st_bind, bind_res = self._req(
            "POST", "/v1/baremetal/providers/hetzner/credentials",
            {"HETZNER_ROBOT_USER": "robot-user", "HETZNER_ROBOT_PASSWORD": sentinel_secret},
        )
        self.assertEqual(200, st_bind)
        self.assertTrue(bind_res["vaultBound"])
        self.assertEqual(["HETZNER_ROBOT_PASSWORD", "HETZNER_ROBOT_USER"], bind_res["keysValidated"])
        self.assertNotIn(sentinel_secret, json.dumps(bind_res))
        db_dump = json.dumps([
            dict(r) for r in self.plane.conn.execute("SELECT * FROM baremetal_provider_accounts").fetchall()
        ]) + json.dumps([
            dict(r) for r in self.plane.conn.execute("SELECT * FROM audit_events").fetchall()
        ])
        self.assertNotIn(sentinel_secret, db_dump)

        discovered_batch = [
            {"hostname": "hz-sync-01", "provider_server_ref": "900101", "datacenter": "FSN1", "sku": "hetzner-ax42"},
            {"hostname": "hz-sync-02", "provider_server_ref": "900102", "datacenter": "HEL1", "sku": "hetzner-ax42"},
        ]
        st_s1, s1 = self._req("POST", "/v1/baremetal/providers/hetzner/sync", {"servers": discovered_batch})
        self.assertEqual(200, st_s1)
        self.assertEqual(2, s1["imported"])
        self.assertEqual(0, s1["skipped"])
        st_s2, s2 = self._req("POST", "/v1/baremetal/providers/hetzner/sync", {"servers": discovered_batch})
        self.assertEqual(200, st_s2)
        self.assertEqual(0, s2["imported"])
        self.assertEqual(2, s2["skipped"])
        self.assertIn("/v1/baremetal/providers/{provider}/credentials", oa["paths"])
        self.assertIn("/v1/baremetal/providers/{provider}/sync", oa["paths"])
        self.assertIn("/v1/baremetal/network/plan", oa["paths"])
        self.assertIn("/v1/baremetal/tofu-export", oa["paths"])
        self.assertIn("/v1/baremetal/summary", oa["paths"])
        self.assertIn("/v1/baremetal/servers/{id}/burn-in-script", oa["paths"])
        self.assertIn("/v1/baremetal/servers/{id}/order-payload", oa["paths"])
        self.assertIn("/v1/baremetal/blueprints", oa["paths"])
        self.assertIn("/v1/baremetal/blueprints/plan", oa["paths"])
        self.assertIn("/v1/baremetal/blueprints/apply", oa["paths"])
        self.assertIn("/v1/baremetal/ansible-inventory", oa["paths"])
        self.assertIn("/v1/baremetal/compare", oa["paths"])
        self.assertIn("/v1/baremetal/tco", oa["paths"])
        self.assertIn("/v1/baremetal/compliance-report", oa["paths"])

        # Multi-hoster EU cluster blueprints list, Grade A plan, RBAC & batch apply
        st_bp, bp_list = self._req("GET", "/v1/baremetal/blueprints")
        self.assertEqual(200, st_bp)
        self.assertEqual(4, bp_list["count"])
        st_pl, bp_plan = self._req("POST", "/v1/baremetal/blueprints/plan", {"blueprint_id": "ha-control-plane-3", "prefix": "sov-eu"})
        self.assertEqual(200, st_pl)
        self.assertEqual(3, bp_plan["nodeCount"])
        self.assertEqual(100, bp_plan["resilience"]["resilienceScore"])
        self.assertEqual("A", bp_plan["resilience"]["grade"])
        st_bp_forbid, _ = self._req("POST", "/v1/baremetal/blueprints/apply", {"blueprint_id": "ha-control-plane-3"}, token="viewer-tok")
        self.assertEqual(403, st_bp_forbid)
        st_ap, bp_ap = self._req("POST", "/v1/baremetal/blueprints/apply", {"blueprint_id": "ha-control-plane-3", "prefix": "sov-eu"})
        self.assertEqual(201, st_ap)
        self.assertEqual(3, bp_ap["provisionedCount"])

        # Order payload & 5-check preflight readiness via HTTP API
        st_op, op_res = self._req("GET", f"/v1/baremetal/servers/{sid}/order-payload")
        self.assertEqual(200, st_op)
        self.assertEqual("POST", op_res["request"]["method"])
        self.assertIn("/zones/fr-par-1/servers", op_res["request"]["endpoint"])
        self.assertEqual(64, len(op_res["payloadSha256"]))
        self.assertTrue(op_res["preflight"]["euJurisdiction"])
        self.assertFalse(op_res["readyForLiveOrder"])  # not yet vault-bound & no ssh key

        # Burn-in collector bash probe script is valid bash syntax (bash -n)
        st_bi, bi_res = self._req("GET", f"/v1/baremetal/servers/{sid}/burn-in-script")
        self.assertEqual(200, st_bi)
        self.assertEqual(64, len(bi_res["scriptSha256"]))
        chk_bash = subprocess.run(["bash", "-n"], input=bi_res["script"], text=True, capture_output=True, check=False)
        self.assertEqual(0, chk_bash.returncode, chk_bash.stderr)

        # Fleet FinOps & physical capacity summary
        st_sum, sum_res = self._req("GET", "/v1/baremetal/summary")
        self.assertEqual(200, st_sum)
        self.assertGreaterEqual(sum_res["activeServers"], 3)
        self.assertGreater(sum_res["totalPhysicalCores"], 0)
        self.assertGreater(sum_res["totalRamGib"], 0)
        self.assertIn("EU/EEA", sum_res["sovereignty"])

        # Private L2 / WireGuard network plan (scaleway + hetzner + ovhcloud -> cross-provider WireGuard mesh enabled!)
        st_np, np_res = self._req("GET", "/v1/baremetal/network/plan")
        self.assertEqual(200, st_np)
        self.assertTrue(np_res["crossProviderWireGuardMesh"])
        self.assertEqual(3, np_res["providerSegmentCount"])
        self.assertEqual(64, len(np_res["planSha256"]))

        # OpenTofu HCL fleet export
        st_tf, tf_res = self._req("GET", "/v1/baremetal/tofu-export")
        self.assertEqual(200, st_tf)
        self.assertGreaterEqual(tf_res["serverCount"], 3)
        self.assertIn("./opentofu/modules/baremetal-eu", tf_res["hcl"])
        self.assertNotIn(sentinel_secret, tf_res["hcl"])

        # Ansible INI fleet export (secret-free, user sanitized, parseable by ansible-inventory)
        st_ai, ai_res = self._req("GET", "/v1/baremetal/ansible-inventory?ansible_user=ops;bad")
        self.assertEqual(200, st_ai)
        self.assertEqual("opsbad", ai_res["ansibleUser"])
        self.assertGreaterEqual(ai_res["serverCount"], 6)
        self.assertGreaterEqual(ai_res["groupCounts"]["control_plane"], 3)
        self.assertEqual(64, len(ai_res["inventorySha256"]))
        self.assertIn("[swirl_cluster:children]", ai_res["inventoryIni"])
        self.assertIn("swirl_sovereignty_zone=EU", ai_res["inventoryIni"])
        self.assertNotIn(sentinel_secret, ai_res["inventoryIni"])
        inv_path = Path(self.tmp.name) / "inventory-eu.ini"
        inv_path.write_text(ai_res["inventoryIni"], encoding="utf-8")
        if shutil.which("ansible-inventory"):
            chk_inv = subprocess.run(["ansible-inventory", "-i", str(inv_path), "--list"], capture_output=True, text=True, check=False)
            self.assertEqual(0, chk_inv.returncode, chk_inv.stderr)
            parsed_inv = json.loads(chk_inv.stdout)
            self.assertIn("control_plane", parsed_inv)

        # Side-by-side SKU TCO comparator & fleet hyperscaler savings benchmark
        st_cmp, cmp_res = self._req("POST", "/v1/baremetal/compare", {"skus": ["hetzner-ax42", "ovh-rise-2", "scw-em-a610r-nvme"], "months": 36})
        self.assertEqual(200, st_cmp)
        self.assertEqual(3, cmp_res["count"])
        self.assertEqual(36, cmp_res["months"])
        self.assertEqual(64, len(cmp_res["comparisonSha256"]))
        self.assertTrue(all(r["savingsPct"] > 50.0 for r in cmp_res["items"]))
        st_tco, tco_res = self._req("GET", "/v1/baremetal/tco?months=24")
        self.assertEqual(200, st_tco)
        self.assertEqual(24, tco_res["months"])
        self.assertGreater(tco_res["savingsTcoEur"], 0)
        self.assertGreater(tco_res["savingsPct"], 50.0)
        self.assertEqual(64, len(tco_res["tcoSha256"]))

        # 8-control ISO 27001 / NIS2 / DORA / GDPR Sovereign Bare-Metal Compliance Report (plus empty-fleet regression)
        empty_topo = bm_cat.analyze_topology_resilience([])
        self.assertEqual(0, empty_topo["uniqueProviders"])
        empty_plane = cp.CloudControlPlane(f"{self.tmp.name}/empty.db")
        try:
            empty_cr = bm.build_baremetal_compliance_report(empty_plane)
            self.assertEqual(8, empty_cr["totalControls"])
            self.assertEqual(0, empty_cr["activeServers"])
        finally:
            empty_plane.close()
        st_cr, cr_res = self._req("GET", "/v1/baremetal/compliance-report")
        self.assertEqual(200, st_cr)
        self.assertEqual(8, cr_res["totalControls"])
        self.assertGreaterEqual(cr_res["passedCount"], 7)
        self.assertIn("DORA Art. 28", cr_res["frameworks"])
        self.assertEqual(64, len(cr_res["reportSha256"]))
        self.assertIn("# Swirl Cloud Sovereign EU Bare-Metal Compliance Report", cr_res["reportMarkdown"])
        self.assertNotIn(sentinel_secret, cr_res["reportMarkdown"])

        # Persistent EU bare-metal & Hetzner Auction Watchlists + scored deal matcher
        st_wl_post, wl_res = self._req("POST", "/v1/baremetal/auction/watchlists", {
            "name": "eu-bargain-epyc", "max_monthly_eur": 120.0, "min_cores": 8,
            "min_ram_gib": 64, "preferred_dcs": ["FSN1", "NBG1"], "require_ecc": False,
        })
        self.assertEqual(201, st_wl_post)
        wl_id = wl_res["watchlist"]["id"]
        st_wl_get, wl_list = self._req("GET", "/v1/baremetal/auction/watchlists")
        self.assertEqual(200, st_wl_get)
        self.assertEqual(1, wl_list["count"])
        st_match, m_res = self._req("GET", "/v1/baremetal/auction/matches")
        self.assertEqual(200, st_match)
        self.assertEqual(1, m_res["watchlistsEvaluated"])
        self.assertGreater(m_res["totalMatches"], 0)
        self.assertIsNotNone(m_res["bestDeal"])
        self.assertGreaterEqual(m_res["bestDeal"]["dealScore"], 50)
        self.assertEqual(64, len(m_res["evaluationSha256"]))
        st_wl_del, del_res = self._req("DELETE", f"/v1/baremetal/auction/watchlists/{wl_id}")
        self.assertEqual(200, st_wl_del)
        self.assertTrue(del_res["deleted"])

        # Quorum-safe rolling OS/firmware maintenance wave planner
        st_mp, mp_res = self._req("GET", "/v1/baremetal/maintenance-plan?target_os=ubuntu-24.04-lts&max_concurrent=2")
        self.assertEqual(200, st_mp)
        self.assertTrue(mp_res["etcdQuorumSafe"])
        self.assertGreaterEqual(mp_res["controlPlaneCount"], 3)
        self.assertGreaterEqual(mp_res["waveCount"], 4)
        self.assertEqual(64, len(mp_res["planSha256"]))
        cp_waves = [w for w in mp_res["waves"] if w["role"] == "control-plane"]
        self.assertTrue(all(w["serialQuorumGuard"] and w["serverCount"] == 1 for w in cp_waves))

        # Live cluster capacity -> anti-correlated EU bare-metal Scale-Up Advisor (live ctx.k8s_client + overrides)
        st_sa_live, sa_live = self._req("GET", "/v1/baremetal/scale-advisor")
        self.assertEqual(200, st_sa_live)
        self.assertTrue(sa_live["liveTelemetrySource"])
        self.assertEqual("scale-soon", sa_live["pressureTier"])
        self.assertEqual(79.5, sa_live["clusterTelemetry"]["cpuRequestPct"])
        self.assertTrue(sa_live["scaleRecommended"])
        st_sa, sa_res = self._req("GET", "/v1/baremetal/scale-advisor?cpu_pct=88&ram_pct=84&nodes=1&target_pct=65")
        self.assertEqual(200, st_sa)
        self.assertEqual("critical", sa_res["pressureTier"])
        self.assertTrue(sa_res["scaleRecommended"])
        self.assertGreater(sa_res["candidateCount"], 0)
        self.assertTrue(sa_res["candidates"][0]["improvesAntiCorrelation"])
        self.assertEqual(64, len(sa_res["advisorSha256"]))
        st_sa_ok, sa_ok = self._req("GET", "/v1/baremetal/scale-advisor?cpu_pct=35&ram_pct=40&nodes=3&target_pct=65")
        self.assertEqual(200, st_sa_ok)
        self.assertEqual("healthy", sa_ok["pressureTier"])
        self.assertFalse(sa_ok["scaleRecommended"])

        # DNS PTR, Floating/Failover IP & MetalLB BGP Failover Planner
        self.assertIn("/v1/baremetal/failover-plan", oa["paths"])
        st_fp, fp_res = self._req("GET", "/v1/baremetal/failover-plan?base_domain=infra.example.eu&bgp_asn=64520")
        self.assertEqual(200, st_fp)
        self.assertEqual("A", fp_res["grade"])
        self.assertTrue(fp_res["crossProviderFailoverReady"])
        self.assertEqual("infra.example.eu", fp_res["baseDomain"])
        self.assertEqual(64520, fp_res["bgpAsn"])
        self.assertGreaterEqual(len(fp_res["ptrRecords"]), 6)
        self.assertTrue(all(p["crossProvider"] for p in fp_res["failoverPairs"]))
        self.assertIn("myASN: 64520", fp_res["metallbBgpYaml"])
        self.assertEqual(64, len(fp_res["planSha256"]))

        # EU Carbon Footprint, Power Draw & CSRD/ESG Sustainability Estimator
        self.assertIn("/v1/baremetal/sustainability", oa["paths"])
        st_su, su_res = self._req("GET", "/v1/baremetal/sustainability?horizon_years=5")
        self.assertEqual(200, st_su)
        self.assertEqual(5, su_res["amortizationYears"])
        self.assertTrue(su_res["csrdScope2Ready"])
        self.assertGreater(su_res["totalFacilityWatts"], 0)
        self.assertGreater(su_res["annualTotalKwh"], 0)
        self.assertGreater(su_res["annualTotalCo2Kg"], 0)
        self.assertIn(su_res["esgGrade"], ("A", "B", "C"))
        self.assertEqual(64, len(su_res["sustainabilitySha256"]))

        # Offline HTTPS-only #!ipxe netboot menu & per-host PXE profiles
        self.assertIn("/v1/baremetal/ipxe-profile", oa["paths"])
        st_pxe, pxe_res = self._req("GET", "/v1/baremetal/ipxe-profile?os_profile=talos-linux")
        self.assertEqual(200, st_pxe)
        self.assertEqual("talos-linux", pxe_res["osProfile"])
        self.assertTrue(pxe_res["ipxeScript"].startswith("#!ipxe\n"))
        self.assertIn("talos.platform=metal", pxe_res["ipxeScript"])
        self.assertGreaterEqual(pxe_res["targetCount"], 6)
        self.assertEqual(64, len(pxe_res["profileSha256"]))
        self.assertNotIn(sentinel_secret, pxe_res["ipxeScript"])
        st_pxe_bad, _ = self._req("GET", "/v1/baremetal/ipxe-profile?kernel_mirror=http://insecure.example")
        self.assertEqual(400, st_pxe_bad)

        # Anti-correlated 3-2-1-1-0 EU off-site WORM backup placement advisor
        self.assertIn("/v1/baremetal/backup-placement", oa["paths"])
        st_bp, bp_res = self._req("GET", "/v1/baremetal/backup-placement?retention_days=60&storage_multiplier=2.0")
        self.assertEqual(200, st_bp)
        self.assertEqual(60, bp_res["retentionDays"])
        self.assertTrue(bp_res["requireWorm"])
        self.assertTrue(bp_res["crossProviderAndCountryCompliant"])
        self.assertGreater(bp_res["totalEstimatedBackupTb"], 0)
        self.assertGreater(bp_res["totalEstimatedMonthlyEur"], 0)
        self.assertTrue(all(p["wormObjectLock"] and p["crossProvider"] and p["crossCountry"] for p in bp_res["placements"]))
        self.assertEqual(64, len(bp_res["planSha256"]))

        # Provider Incident & Contractual SLA Credit Tracker
        self.assertIn("/v1/baremetal/incidents", oa["paths"])
        self.assertIn("/v1/baremetal/sla-audit", oa["paths"])
        st_inc_403, _ = self._req("POST", "/v1/baremetal/incidents", {"provider": "ovhcloud", "downtime_minutes": 60, "summary": "blocked viewer"}, token="viewer-tok")
        self.assertEqual(403, st_inc_403)
        st_inc, inc_res = self._req("POST", "/v1/baremetal/incidents", {
            "provider": "ovhcloud", "downtime_minutes": 90, "datacenter": "GRA",
            "category": "network", "summary": "Gravelines spine uplink drop", "ticket_ref": "OVH-INC-42",
        })
        self.assertEqual(201, st_inc)
        self.assertEqual("ovhcloud", inc_res["incident"]["provider"])
        st_inc_ls, inc_ls = self._req("GET", "/v1/baremetal/incidents?provider=ovhcloud")
        self.assertEqual(200, st_inc_ls)
        self.assertEqual(1, inc_ls["count"])
        self.assertEqual(90, inc_ls["totalDowntimeMinutes"])
        st_sla, sla_res = self._req("GET", "/v1/baremetal/sla-audit")
        self.assertEqual(200, st_sla)
        self.assertGreaterEqual(sla_res["breachedProviders"], 1)
        self.assertGreater(sla_res["totalClaimableCreditEur"], 0)
        ovh_sla = next(p for p in sla_res["providers"] if p["provider"] == "ovhcloud")
        self.assertTrue(ovh_sla["slaBreached"])
        self.assertEqual(5, ovh_sla["creditPct"])
        self.assertEqual(64, len(sla_res["auditSha256"]))

        # EU Datacenter Latency, IXP Peering & Quorum Matrix
        self.assertIn("/v1/baremetal/latency-matrix", oa["paths"])
        st_lat, lat_res = self._req("GET", "/v1/baremetal/latency-matrix?target_rtt_ms=15")
        self.assertEqual(200, st_lat)
        self.assertEqual("active-fleet", lat_res["mode"])
        self.assertGreaterEqual(lat_res["siteCount"], 2)
        self.assertGreaterEqual(lat_res["pairCount"], 1)
        self.assertGreater(lat_res["maxRttMs"], 0)
        self.assertEqual(64, len(lat_res["matrixSha256"]))
        self.assertTrue(all(p["replicationMode"] in ("sync-quorum", "async-dr") for p in lat_res["pairs"]))

        # EU Dedicated Server Contract Renewals & Hardware Refresh Calendar
        self.assertIn("/v1/baremetal/renewals", oa["paths"])
        st_ren, ren_res = self._req("GET", "/v1/baremetal/renewals?refresh_horizon_months=36&notice_lead_days=30")
        self.assertEqual(200, st_ren)
        self.assertGreaterEqual(ren_res["serverCount"], 1)
        self.assertGreater(ren_res["totalAnnualEur"], 0)
        self.assertEqual(64, len(ren_res["calendarSha256"]))
        self.assertTrue(all(x["refreshStatus"] in ("healthy", "plan-refresh", "overdue") for x in ren_res["items"]))

        # Zero-Downtime EU Dedicated Server Migration & Cutover Planner
        self.assertIn("/v1/baremetal/migration-plan", oa["paths"])
        st_mig, mig_res = self._req("GET", "/v1/baremetal/migration-plan")
        self.assertEqual(200, st_mig)
        self.assertEqual("active-fleet", mig_res["mode"])
        self.assertGreaterEqual(mig_res["migrationCount"], 1)
        self.assertEqual(64, len(mig_res["planSha256"]))
        self.assertTrue(all(len(m["cutoverSteps"]) == 6 for m in mig_res["migrations"]))

        # EU Dedicated Server Hardware Benchmark & EUR Price/Performance Index
        self.assertIn("/v1/baremetal/benchmarks", oa["paths"])
        st_bn, bn_res = self._req("GET", "/v1/baremetal/benchmarks?workload=database&limit=10")
        self.assertEqual(200, st_bn)
        self.assertEqual("database", bn_res["workload"])
        self.assertGreaterEqual(bn_res["evaluatedCount"], 15)
        self.assertEqual(8, len(bn_res["providerWinners"]))
        self.assertGreater(bn_res["topValue"]["monthlyEur"], 0)
        self.assertEqual(64, len(bn_res["benchmarkSha256"]))
        st_bn_bad, _ = self._req("GET", "/v1/baremetal/benchmarks?workload=invalid")
        self.assertEqual(400, st_bn_bad)

        # EU Bare-Metal DR Failover Drill Simulator
        self.assertIn("/v1/baremetal/dr-simulate", oa["paths"])
        st_dr, dr_res = self._req("POST", "/v1/baremetal/dr-simulate", {"scenario": "provider", "target": "hetzner"})
        self.assertEqual(200, st_dr)
        self.assertEqual("active-fleet", dr_res["mode"])
        self.assertEqual(6, len(dr_res["recoverySteps"]))
        self.assertEqual(64, len(dr_res["drillSha256"]))
        st_dr_bad, _ = self._req("POST", "/v1/baremetal/dr-simulate", {"scenario": "invalid"})
        self.assertEqual(400, st_dr_bad)

        # EU Bare-Metal Fleet Capacity Forecast & Budget Projection
        self.assertIn("/v1/baremetal/budget-forecast", oa["paths"])
        st_bf, bf_res = self._req("GET", "/v1/baremetal/budget-forecast?months=24&growth_per_quarter=1&vat_pct=20")
        self.assertEqual(200, st_bf)
        self.assertEqual("active-fleet", bf_res["mode"])
        self.assertEqual(24, len(bf_res["schedule"]))
        self.assertGreater(bf_res["totalGrossWithVatEur"], bf_res["totalNetEur"])
        self.assertEqual(64, len(bf_res["forecastSha256"]))

        # DMTF Redfish / IPMI Out-of-Band Firmware & BIOS Audit Advisor
        self.assertIn("/v1/baremetal/firmware-audit", oa["paths"])
        st_fw, fw_res = self._req("GET", "/v1/baremetal/firmware-audit")
        self.assertEqual(200, st_fw)
        self.assertEqual("active-fleet", fw_res["mode"])
        self.assertGreaterEqual(fw_res["serverCount"], 1)
        self.assertEqual(64, len(fw_res["auditSha256"]))

        # EU Dedicated-Server Procurement Quote & Sovereign RFP Pack
        self.assertIn("/v1/baremetal/rfp-pack", oa["paths"])
        st_rfp, rfp_res = self._req("GET", "/v1/baremetal/rfp-pack?org_name=Acme+EU&node_count=3&min_cores=8&min_ram_gib=64")
        self.assertEqual(200, st_rfp)
        self.assertEqual("Acme EU", rfp_res["orgName"])
        self.assertEqual(3, rfp_res["nodeCount"])
        self.assertGreaterEqual(rfp_res["shortlistCount"], 1)
        self.assertGreater(rfp_res["lowest36mBudgetEur"], 0)
        self.assertIn("# Sovereign EU Dedicated Server RFP — Acme EU", rfp_res["markdown"])
        self.assertEqual(64, len(rfp_res["rfpSha256"]))

        # EU Bare-Metal Rack Elevation, Dual-PSU Power & Colocation PDU Planner
        self.assertIn("/v1/baremetal/rack-plan", oa["paths"])
        st_rp, rp_res = self._req("GET", "/v1/baremetal/rack-plan?rack_u=42&voltage_v=230&pdu_amps=16")
        self.assertEqual(200, st_rp)
        self.assertEqual("active-fleet", rp_res["mode"])
        self.assertEqual(42, rp_res["rackUnitsTotal"])
        self.assertGreaterEqual(rp_res["rackUnitsUsed"], 4)
        self.assertTrue(rp_res["pduRedundancySafe"])
        self.assertIn("EU SOVEREIGN RACK (42U", rp_res["rackDiagramAscii"])
        self.assertEqual(64, len(rp_res["planSha256"]))

        # EU Bare-Metal Sovereignty & Schrems II / CLOUD Act Legal Risk Matrix
        self.assertIn("/v1/baremetal/jurisdiction-audit", oa["paths"])
        st_ja, ja_res = self._req("GET", "/v1/baremetal/jurisdiction-audit")
        self.assertEqual(200, st_ja)
        self.assertEqual("active-fleet", ja_res["mode"])
        self.assertEqual(8, ja_res["providersEvaluated"])
        self.assertEqual(0, ja_res["cloudActExposedCount"])
        self.assertEqual("A", ja_res["grade"])
        self.assertEqual(64, len(ja_res["auditSha256"]))

        # EU Dedicated Server Hardware Burn-In & Acceptance Fleet Matrix
        self.assertIn("/v1/baremetal/burn-in-summary", oa["paths"])
        st_bs, bs_res = self._req("GET", "/v1/baremetal/burn-in-summary?max_wear_pct=80")
        self.assertEqual(200, st_bs)
        self.assertEqual("active-fleet", bs_res["mode"])
        self.assertGreaterEqual(bs_res["serverCount"], 1)
        self.assertEqual(80.0, bs_res["wearThresholdPct"])
        self.assertEqual(64, len(bs_res["summarySha256"]))

        # EU Bare-Metal Private WireGuard Mesh Key Rotation & Peer Config Generator
        self.assertIn("/v1/baremetal/wireguard-mesh", oa["paths"])
        st_wg, wg_res = self._req("GET", "/v1/baremetal/wireguard-mesh?port=51820&mtu=1420&rotation_days=90")
        self.assertEqual(200, st_wg)
        self.assertEqual("active-fleet", wg_res["mode"])
        self.assertTrue(wg_res["zeroSecretsVerified"])
        self.assertEqual(51820, wg_res["listenPort"])
        self.assertEqual(1420, wg_res["mtu"])
        self.assertEqual(90, wg_res["keyRotationDays"])
        self.assertGreaterEqual(wg_res["nodeCount"], 1)
        self.assertIn("<VAULT_KV_INJECTED_AT_BOOT>", wg_res["configs"][0]["wg0Conf"])
        self.assertEqual(64, len(wg_res["meshSha256"]))

        # EU Bare-Metal Sovereignty & Operational Readiness Seal
        self.assertIn("/v1/baremetal/readiness-seal", oa["paths"])
        st_rs, rs_res = self._req("GET", "/v1/baremetal/readiness-seal?org_name=Acme+EU")
        self.assertEqual(200, st_rs)
        self.assertEqual("Acme EU", rs_res["orgName"])
        self.assertEqual(5, len(rs_res["pillars"]))
        self.assertEqual(0, rs_res["cloudActExposedCount"])
        self.assertIn("# EU Bare-Metal Sovereignty & Readiness Seal — Acme EU", rs_res["markdown"])
        self.assertEqual(64, len(rs_res["sealSha256"]))

        # EU Dedicated-Server Network Egress & Unmetered Bandwidth Audit
        self.assertIn("/v1/baremetal/bandwidth-audit", oa["paths"])
        st_bw, bw_res = self._req("GET", "/v1/baremetal/bandwidth-audit?egress_tb=25")
        self.assertEqual(200, st_bw)
        self.assertEqual("active-fleet", bw_res["mode"])
        self.assertGreater(bw_res["monthlyEgressSavingsEur"], 2000.0)
        self.assertGreater(bw_res["annualEgressSavingsEur"], 24000.0)
        self.assertEqual(64, len(bw_res["auditSha256"]))

        # EU Dedicated-Server NVMe RAID / LUKS2 & Longhorn Storage Layout Planner (52nd /v1/baremetal/* route)
        self.assertIn("/v1/baremetal/storage-layout", oa["paths"])
        self.assertEqual(52, len([p for p in oa["paths"] if p.startswith("/v1/baremetal")]))
        st_sl, sl_res = self._req("GET", "/v1/baremetal/storage-layout?layout=raid1-nvme-luks&replicas=3")
        self.assertEqual(200, st_sl)
        self.assertEqual("active-fleet", sl_res["mode"])
        self.assertEqual("raid1-nvme-luks", sl_res["layout"])
        self.assertGreater(sl_res["totalLonghornSchedulableGib"], 0)
        self.assertEqual(64, len(sl_res["planSha256"]))
        st_sl_bad, _ = self._req("GET", "/v1/baremetal/storage-layout?layout=invalid")
        self.assertEqual(400, st_sl_bad)

        # New CLI subcommands parity (network-plan, tofu-export, ansible-inventory, compare, tco, compliance-report, watchlists, maintenance-plan, scale-advisor, failover-plan, sustainability, ipxe-profile, backup-placement, incidents, sla-audit, latency-matrix, renewals, migration-plan, benchmarks, dr-simulate, budget-forecast, firmware-audit, rfp-pack, rack-plan, jurisdiction-audit, burn-in-summary, wireguard-mesh, readiness-seal, bandwidth-audit, storage-layout, bmc, power, summary, burn-in-script)
        for sub_args in (
            ["baremetal", "network-plan"],
            ["baremetal", "tofu-export"],
            ["baremetal", "ansible-inventory"],
            ["baremetal", "compare", "--months", "12"],
            ["baremetal", "tco", "--months", "36"],
            ["baremetal", "compliance-report"],
            ["baremetal", "maintenance-plan", "--target-os", "ubuntu-24.04-lts"],
            ["baremetal", "scale-advisor", "--cpu-pct", "82", "--ram-pct", "78", "--nodes", "1"],
            ["baremetal", "failover-plan", "--base-domain", "infra.example.eu", "--bgp-asn", "64520"],
            ["baremetal", "sustainability", "--horizon-years", "5"],
            ["baremetal", "ipxe-profile", "--os-profile", "ubuntu-24.04-lts"],
            ["baremetal", "backup-placement", "--retention-days", "60"],
            ["baremetal", "incident-add", "--provider", "hetzner", "--downtime-minutes", "50", "--summary", "FSN1 switch reboot"],
            ["baremetal", "incidents"],
            ["baremetal", "sla-audit"],
            ["baremetal", "latency-matrix", "--target-rtt-ms", "15"],
            ["baremetal", "renewals", "--refresh-horizon-months", "36"],
            ["baremetal", "migration-plan"],
            ["baremetal", "benchmarks", "--workload", "database", "--limit", "5"],
            ["baremetal", "dr-simulate", "--scenario", "provider", "--target", "hetzner"],
            ["baremetal", "budget-forecast", "--months", "12", "--growth-per-quarter", "1"],
            ["baremetal", "firmware-audit"],
            ["baremetal", "rfp-pack", "--org-name", "Acme EU", "--nodes", "3", "--min-cores", "8", "--min-ram-gib", "64"],
            ["baremetal", "rack-plan", "--rack-u", "42", "--voltage-v", "230", "--pdu-amps", "16"],
            ["baremetal", "jurisdiction-audit"],
            ["baremetal", "burn-in-summary", "--max-wear-pct", "80"],
            ["baremetal", "wireguard-mesh", "--port", "51820", "--mtu", "1420", "--rotation-days", "90"],
            ["baremetal", "readiness-seal", "--org-name", "Acme EU"],
            ["baremetal", "bandwidth-audit", "--egress-tb", "25"],
            ["baremetal", "storage-layout", "--layout", "raid1-nvme-luks", "--replicas", "3"],
            ["baremetal", "watchlist-add", "--name", "cli-rule", "--max-eur", "130", "--min-cores", "8", "--min-ram-gib", "64", "--dcs", "FSN1"],
            ["baremetal", "watchlists"],
            ["baremetal", "auction-matches"],
            ["baremetal", "summary"],
            ["baremetal", "burn-in-script", sid],
            ["baremetal", "order-payload", sid],
            ["baremetal", "blueprints"],
            ["baremetal", "blueprint-plan", "--blueprint", "sovereign-ai-cluster", "--prefix", "ai-eu"],
            ["baremetal", "bmc", sid, "--ttl-minutes", "15"],
            ["baremetal", "power", sid, "--power-action", "soft-reboot", "--reason", "kernel-patch"],
            ["baremetal", "wipe-certificates"],
        ):
            out = subprocess.run(
                [sys.executable, str(ROOT / "scripts/swirl-cli.py"), "--db", self.db_path, "--role", "admin", *sub_args],
                capture_output=True, text=True, check=True,
            )
            self.assertTrue(json.loads(out.stdout))


class _MockVaultClient:
    available = True
    mount = "secret"

    def __init__(self):
        self.writes = []
        self.store = {}

    def _ensure_token(self):
        return "mock-vault-token"

    def _raw_request(self, method, path, body=None, token=None):
        if method == "POST":
            self.writes.append((method, path, body, token))
            self.store[path] = (body or {}).get("data") or {}
            return 200, {"data": {"version": 1}}
        if method == "GET" and path in self.store:
            return 200, {"data": {"data": self.store[path]}}
        return 404, {"errors": ["not found"]}


class EuBareMetalAdapterAndVaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(f"{self.tmp.name}/cloud.db")

    def tearDown(self):
        self.plane.close()
        self.tmp.cleanup()

    def test_ovh_scaleway_hetzner_leaseweb_redfish_adapters_and_power_dispatch(self):
        # OVHcloud SHA-1 signature format & discovery + reboot
        sig = bm_adapters.ovh_signature("appsec", "ckey", "GET", "https://eu.api.ovh.com/1.0/dedicated/server", "", 1700000000)
        self.assertTrue(sig.startswith("$1$"))
        self.assertEqual(43, len(sig))

        ovh_calls = []

        def ovh_transport(method, url, headers, body):
            ovh_calls.append((method, url, headers, body))
            if url.endswith("/dedicated/server"):
                return 200, json.dumps(["ns1001.ip-1-2-3.eu"])
            if url.endswith("/reboot"):
                return 200, json.dumps({"taskId": 77})
            return 200, json.dumps({"datacenter": "gra", "reverse": "node-gra-01.example.eu"})

        ovh_creds = {"OVH_APPLICATION_KEY": "ak", "OVH_APPLICATION_SECRET": "as", "OVH_CONSUMER_KEY": "ck"}
        ovh_srvs = bm_adapters.discover_provider_servers("ovhcloud", ovh_creds, transport=ovh_transport)
        self.assertEqual(1, len(ovh_srvs))
        self.assertEqual("GRA", ovh_srvs[0]["datacenter"])
        self.assertTrue(ovh_calls[0][2]["X-Ovh-Signature"].startswith("$1$"))
        ovh_pwr = bm_adapters.dispatch_provider_power("ovhcloud", "ns1001.ip-1-2-3.eu", "reboot", ovh_creds, transport=ovh_transport)
        self.assertEqual(200, ovh_pwr["httpStatus"])

        # Scaleway Bare Metal discovery & reboot
        def scw_transport(method, url, headers, body):
            self.assertEqual("scw-tok", headers["X-Auth-Token"])
            if method == "POST":
                return 202, json.dumps({"status": "rebooting"})
            if "/zones/fr-par-1/servers" in url:
                return 200, json.dumps({"servers": [{"id": "scw-1", "name": "par-metal-01"}]})
            return 200, json.dumps({"servers": []})

        scw_creds = {"SCW_ACCESS_KEY": "scw-ak", "SCW_SECRET_KEY": "scw-tok", "SCW_DEFAULT_PROJECT_ID": "p1"}
        scw_srvs = bm_adapters.discover_provider_servers("scaleway", scw_creds, transport=scw_transport)
        self.assertEqual(1, len(scw_srvs))
        self.assertEqual("fr-par-1", scw_srvs[0]["datacenter"])
        scw_pwr = bm_adapters.dispatch_provider_power("scaleway", "scw-1", "reboot", scw_creds, datacenter="fr-par-1", transport=scw_transport)
        self.assertEqual(202, scw_pwr["httpStatus"])

        # Hetzner Robot discovery, hard reset & rescue boot
        hz_paths = []

        def hz_transport(method, url, headers, body):
            self.assertTrue(headers["Authorization"].startswith("Basic "))
            hz_paths.append((method, url, body))
            if method == "GET":
                return 200, json.dumps([{"server": {"server_number": 5511, "server_name": "fsn-01", "dc": "FSN1-DC14"}}])
            return 200, json.dumps({"ok": True})

        hz_creds = {"HETZNER_ROBOT_USER": "u", "HETZNER_ROBOT_PASSWORD": "p"}
        hz_srvs = bm_adapters.discover_provider_servers("hetzner", hz_creds, transport=hz_transport)
        self.assertEqual("5511", hz_srvs[0]["provider_server_ref"])
        bm_adapters.dispatch_provider_power("hetzner", "5511", "hard-power-cycle", hz_creds, transport=hz_transport)
        bm_adapters.dispatch_provider_power("hetzner", "5511", "rescue", hz_creds, transport=hz_transport)
        self.assertTrue(any("/reset/5511" in u and b"type=hw" in (b or b"") for _, u, b in hz_paths))
        self.assertTrue(any("/boot/5511/rescue" in u for _, u, _ in hz_paths))

        # Leaseweb & DMTF Redfish discovery + missing key guard
        lsw_srvs = bm_adapters.discover_provider_servers(
            "leaseweb", {"LEASEWEB_API_KEY": "lk"},
            transport=lambda m, u, h, b: (200, json.dumps({"bareMetals": [{"id": "LW-9", "reference": "ams-01", "location": {"site": "AMS-01"}}]})),
        )
        self.assertEqual("LW-9", lsw_srvs[0]["provider_server_ref"])
        rf_srvs = bm_adapters.discover_provider_servers(
            "redfish-byo", {"REDFISH_BASE_URL": "https://bmc.local/redfish/v1", "REDFISH_USERNAME": "root", "REDFISH_PASSWORD": "pw"},
            transport=lambda m, u, h, b: (200, json.dumps({"Members": [{"@odata.id": "/redfish/v1/Systems/System.Embedded.1"}]})),
        )
        self.assertEqual("/redfish/v1/Systems/System.Embedded.1", rf_srvs[0]["provider_server_ref"])
        with self.assertRaises(bm_adapters.ProviderAdapterError):
            bm_adapters.discover_provider_servers("ovhcloud", {"OVH_APPLICATION_KEY": "only-one"})

    def test_bind_provider_credentials_write_only_to_vault_never_sqlite(self):
        vault = _MockVaultClient()
        secret_val = "WRITE-ONLY-VAULT-SECRET-KEY-42"
        with self.assertRaises(bm.BareMetalError):
            bm.bind_provider_credentials(self.plane, "leaseweb", {}, vault_client=vault)
        res = bm.bind_provider_credentials(
            self.plane, "leaseweb", {"LEASEWEB_API_KEY": secret_val}, vault_client=vault, actor="alice",
        )
        self.assertTrue(res["vaultSynced"])
        self.assertTrue(res["vaultBound"])
        self.assertEqual(1, len(vault.writes))
        self.assertEqual("/v1/secret/data/infra/baremetal-providers/leaseweb", vault.writes[0][1])
        self.assertEqual(secret_val, vault.writes[0][2]["data"]["LEASEWEB_API_KEY"])
        # Confirm zero secret leakage into SQLite tables
        for tbl in ("baremetal_provider_accounts", "audit_events"):
            rows = [dict(r) for r in self.plane.conn.execute(f"SELECT * FROM {tbl}").fetchall()]
            self.assertNotIn(secret_val, json.dumps(rows))

        # Live Vault-backed power dispatch uses in-memory Vault secret and never leaks it
        hz_pass = "HZ-VAULT-ONLY-POWER-PASS-777"
        bm.bind_provider_credentials(
            self.plane, "hetzner", {"HETZNER_ROBOT_USER": "hz-u", "HETZNER_ROBOT_PASSWORD": hz_pass}, vault_client=vault,
        )
        srv = bm.provision_server(
            self.plane, provider="hetzner", sku="hetzner-ax42", hostname="hz-live-pwr-01",
            datacenter="FSN1", mode="adopt", provider_server_ref="888123",
        )["server"]
        dispatched_urls = []
        pwr = bm.run_power_action(
            self.plane, srv["id"], "hard-power-cycle", reason="hung-bmc",
            live_dispatch=True, vault_client=vault,
            transport=lambda m, u, h, b: (dispatched_urls.append((m, u, b)), (200, '{"reset": true}'))[1],
        )
        self.assertTrue(pwr["liveDispatch"]["dispatched"])
        self.assertEqual("live-provider-api", pwr["liveDispatch"]["mode"])
        self.assertTrue(any("/reset/888123" in u for _, u, _ in dispatched_urls))
        self.assertNotIn(hz_pass, json.dumps(pwr))

        # Order payload compiler supports all 8 EU dedicated hosters with zero secrets
        cat = bm_cat.load_catalog()
        for pid, meta in cat["providers"].items():
            sku = next(o["sku"] for o in cat["offerings"] if o["provider"] == pid)
            sample = {
                "provider": pid, "sku": sku, "hostname": f"bm-{pid[:4]}-01",
                "datacenter": meta["datacenters"][0]["id"], "k3s_role": "worker",
                "os_template": meta["osTemplates"][0], "disk_layout": "raid1-nvme-luks", "vlan_id": "vlan-10",
            }
            compiled = bm_adapters.compile_provider_order_payload(sample, ssh_public_key="ssh-ed25519 AAAA test@eu")
            self.assertEqual("POST", compiled["request"]["method"], pid)
            self.assertTrue(compiled["request"]["endpoint"].startswith("https://"), pid)
            self.assertNotIn(hz_pass, json.dumps(compiled))


if __name__ == "__main__":
    unittest.main()
