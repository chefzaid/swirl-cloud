#!/usr/bin/env python3
"""Parity tests for swirl-cli.py governance subcommands in both local (--db) and remote (--api-url) modes."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CLI = ROOT / "scripts/swirl-cli.py"
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


def _load_api_module():
    spec = importlib.util.spec_from_file_location("cloud_api_mod", ROOT / "scripts/cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def run_cli(*args: str, api_key: str | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.pop("SWIRL_CLOUD_API_URL", None)
    if api_key is not None:
        env["SWIRL_CLOUD_API_KEY"] = api_key
    else:
        env.pop("SWIRL_CLOUD_API_KEY", None)
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=str(ROOT),
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


class CliGovernanceTests(unittest.TestCase):
    def test_stateless_sizes_and_price_promise(self) -> None:
        r_sizes = run_cli("sizes")
        self.assertEqual(r_sizes.returncode, 0, r_sizes.stderr)
        self.assertTrue(any(s["name"] == "vm-standard-2" for s in json.loads(r_sizes.stdout)["vm"]))

        r_pp = run_cli("price-promise")
        self.assertEqual(r_pp.returncode, 0, r_pp.stderr)
        pp = json.loads(r_pp.stdout)
        self.assertEqual(pp["currency"], "EUR")
        self.assertIn("vm-standard-2", pp["history"])

    def test_local_mode_governance_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = str(pathlib.Path(tmp) / "cloud.db")
            base = ["--db", db, "--org", "acme", "--project", "core", "--actor", "alice", "--role", "admin"]

            # Extended quota flags
            r_q = run_cli(*base, "quota", "set", "--public-ips", "4", "--loadbalancers", "2", "--gpus", "1")
            self.assertEqual(r_q.returncode, 0, r_q.stderr)
            qdata = json.loads(r_q.stdout)
            self.assertEqual(qdata["limits"]["public_ips"], 4)
            self.assertEqual(qdata["limits"]["gpus"], 1)

            # Org policy & dual approval
            r_pol = run_cli(*base, "org", "policy-set", "--monthly-ceiling-eur", "500", "--dual-approval-threshold-eur", "50")
            self.assertEqual(r_pol.returncode, 0, r_pol.stderr)
            self.assertEqual(json.loads(r_pol.stdout)["dual_approval_threshold_eur"], 50.0)

            r_req = run_cli(
                "--db", db, "--org", "acme", "--project", "core", "--actor", "dev-1", "--role", "developer",
                "approval", "request", "--kind", "vm", "--name", "big-vm", "--size", "vm-standard-8",
            )
            self.assertEqual(r_req.returncode, 0, r_req.stderr)
            appr_id = json.loads(r_req.stdout)["approval"]["id"]

            r_list = run_cli(*base, "approval", "list")
            self.assertEqual(r_list.returncode, 0, r_list.stderr)
            self.assertEqual(len(json.loads(r_list.stdout)), 1)

            # Self-approval refused
            r_self = run_cli(
                "--db", db, "--org", "acme", "--project", "core", "--actor", "dev-1", "--role", "admin",
                "approval", "approve", appr_id,
            )
            self.assertNotEqual(r_self.returncode, 0)

            # Second person approves
            r_ok = run_cli(*base, "approval", "approve", appr_id)
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertEqual(json.loads(r_ok.stdout)["resource"]["name"], "big-vm")

            # Org quotas rollup
            r_oq = run_cli(*base, "org", "quotas")
            self.assertEqual(r_oq.returncode, 0, r_oq.stderr)
            oq = json.loads(r_oq.stdout)
            self.assertEqual(oq["org_id"], "acme")
            self.assertGreaterEqual(oq["totals"]["vcpu"], 8)

            # Release freeze blocks prod mutation until cleared
            r_fset = run_cli(*base, "freeze", "set", "--env", "prod", "--reason", "year-end close")
            self.assertEqual(r_fset.returncode, 0, r_fset.stderr)
            self.assertTrue(json.loads(r_fset.stdout)["frozen"])

            r_blocked = run_cli(*base, "vm", "create", "--name", "prod-vm", "--size", "vm-standard-2", "--tag", "env=prod")
            self.assertNotEqual(r_blocked.returncode, 0)
            self.assertIn("freeze", r_blocked.stderr.lower())

            r_fclr = run_cli(*base, "freeze", "clear", "--env", "prod")
            self.assertEqual(r_fclr.returncode, 0, r_fclr.stderr)
            self.assertFalse(json.loads(r_fclr.stdout)["frozen"])

            # Cross-project VPC peering request + approve
            net_a = json.loads(run_cli(*base, "network", "create", "--name", "net-a", "--cidr", "10.10.0.0/24").stdout)["resource"]["id"]
            net_b = json.loads(run_cli(
                "--db", db, "--org", "acme", "--project", "data", "--actor", "bob", "--role", "admin",
                "network", "create", "--name", "net-b", "--cidr", "10.20.0.0/24",
            ).stdout)["resource"]["id"]
            r_peer = run_cli(*base, "peering", "request", "--source", net_a, "--target", net_b)
            self.assertEqual(r_peer.returncode, 0, r_peer.stderr)
            peer_id = json.loads(r_peer.stdout)["peering"]["id"]

            r_papp = run_cli(
                "--db", db, "--org", "acme", "--project", "data", "--actor", "bob", "--role", "admin",
                "peering", "approve", peer_id,
            )
            self.assertEqual(r_papp.returncode, 0, r_papp.stderr)
            self.assertEqual(json.loads(r_papp.stdout)["peering"]["status"], "active")

            # Agent audit filter
            run_cli(
                "--db", db, "--org", "acme", "--project", "core", "--actor", "mcp-bot", "--role", "agent",
                "vm", "create", "--name", "stg-bot", "--size", "vm-standard-2", "--tag", "env=staging",
            )
            r_ev = run_cli(*base, "events", "--role-filter", "agent")
            self.assertEqual(r_ev.returncode, 0, r_ev.stderr)
            events = json.loads(r_ev.stdout)
            self.assertGreaterEqual(len(events), 1)
            self.assertTrue(all(e["role"] == "agent" for e in events))

    def test_remote_api_mode_governance_parity(self) -> None:
        api_mod = _load_api_module()
        with tempfile.TemporaryDirectory() as tmp:
            db = str(pathlib.Path(tmp) / "remote.db")
            plane = cp.CloudControlPlane(db, driver=cozystack_driver.InMemoryCozystackDriver())
            admin_key = plane.create_api_key(
                org_id="acme", project_id="web", name="admin-key", role="admin", actor="root", actor_role="owner"
            )["token"]
            dev_key = plane.create_api_key(
                org_id="acme", project_id="web", name="dev-key", role="developer", actor="root", actor_role="owner"
            )["token"]
            owner_tok = "platform-owner-secret"
            srv = api_mod.ThreadingHTTPServer(
                ("127.0.0.1", 0),
                api_mod.make_handler(plane, {owner_tok: {"actor": "platform-root", "role": "owner"}}),
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base_url = f"http://127.0.0.1:{port}"
            try:
                # Price promise via HTTP
                r_pp = run_cli("--api-url", base_url, "price-promise")
                self.assertEqual(r_pp.returncode, 0, r_pp.stderr)
                self.assertEqual(json.loads(r_pp.stdout)["currency"], "EUR")

                # Org policy set requires org/platform scope (project-scoped admin key is refused with 403)
                r_ps_denied = run_cli(
                    "--api-url", base_url, "--org", "acme", "--project", "web",
                    "org", "policy-set", "--monthly-ceiling-eur", "600", "--dual-approval-threshold-eur", "40",
                    api_key=admin_key,
                )
                self.assertNotEqual(r_ps_denied.returncode, 0)
                self.assertIn("403", r_ps_denied.stderr)
                r_ps = run_cli(
                    "--api-url", base_url, "--org", "acme", "--project", "web",
                    "org", "policy-set", "--monthly-ceiling-eur", "600", "--dual-approval-threshold-eur", "40",
                    api_key=owner_tok,
                )
                self.assertEqual(r_ps.returncode, 0, r_ps.stderr)
                r_pg = run_cli("--api-url", base_url, "--org", "acme", "org", "policy-show", api_key=admin_key)
                self.assertEqual(r_pg.returncode, 0, r_pg.stderr)
                self.assertEqual(json.loads(r_pg.stdout)["monthly_ceiling_eur"], 600.0)

                # Two-person approval over HTTP
                r_req = run_cli(
                    "--api-url", base_url, "--org", "acme", "--project", "web",
                    "approval", "request", "--kind", "vm", "--name", "remote-big", "--size", "vm-standard-8",
                    api_key=dev_key,
                )
                self.assertEqual(r_req.returncode, 0, r_req.stderr)
                appr_id = json.loads(r_req.stdout)["approval"]["id"]

                r_app = run_cli(
                    "--api-url", base_url, "--org", "acme", "--project", "web",
                    "approval", "approve", appr_id,
                    api_key=admin_key,
                )
                self.assertEqual(r_app.returncode, 0, r_app.stderr)
                self.assertEqual(json.loads(r_app.stdout)["resource"]["name"], "remote-big")

                # Org quotas rollup via HTTP
                r_oq = run_cli("--api-url", base_url, "--org", "acme", "org", "quotas", api_key=admin_key)
                self.assertEqual(r_oq.returncode, 0, r_oq.stderr)
                self.assertGreaterEqual(json.loads(r_oq.stdout)["totals"]["vcpu"], 8)

                # Freeze set/show/clear via HTTP
                r_fs = run_cli(
                    "--api-url", base_url, "--org", "acme", "--project", "web",
                    "freeze", "set", "--env", "prod", "--reason", "incident",
                    api_key=admin_key,
                )
                self.assertEqual(r_fs.returncode, 0, r_fs.stderr)
                r_fg = run_cli(
                    "--api-url", base_url, "--org", "acme", "--project", "web",
                    "freeze", "show", "--env", "prod",
                    api_key=admin_key,
                )
                self.assertTrue(json.loads(r_fg.stdout)["frozen"])
                r_fc = run_cli(
                    "--api-url", base_url, "--org", "acme", "--project", "web",
                    "freeze", "clear", "--env", "prod",
                    api_key=admin_key,
                )
                self.assertFalse(json.loads(r_fc.stdout)["frozen"])

                # Org suspend & unsuspend via platform owner token
                r_su = run_cli(
                    "--api-url", base_url, "--org", "acme",
                    "org", "suspend", "--reason", "abuse-review",
                    api_key=owner_tok,
                )
                self.assertEqual(r_su.returncode, 0, r_su.stderr)
                self.assertTrue(json.loads(r_su.stdout)["suspended"])

                r_un = run_cli(
                    "--api-url", base_url, "--org", "acme",
                    "org", "unsuspend",
                    api_key=owner_tok,
                )
                self.assertEqual(r_un.returncode, 0, r_un.stderr)
                self.assertFalse(json.loads(r_un.stdout)["suspended"])

                # Live platform subcommands over HTTP (summary, compliance, export-readiness, invoices, db-roles)
                r_live_local = run_cli("live", "summary")
                self.assertNotEqual(r_live_local.returncode, 0)
                self.assertIn("--api-url", r_live_local.stderr)

                r_comp = run_cli("--api-url", base_url, "live", "compliance", api_key=owner_tok)
                self.assertEqual(r_comp.returncode, 0, r_comp.stderr)
                self.assertIn("frameworks", json.loads(r_comp.stdout))

                r_exp = run_cli("--api-url", base_url, "live", "export-readiness", api_key=owner_tok)
                self.assertEqual(r_exp.returncode, 0, r_exp.stderr)
                exp_data = json.loads(r_exp.stdout)
                self.assertEqual(exp_data["totalDomains"], 11)

                r_inv = run_cli("--api-url", base_url, "live", "invoices", api_key=owner_tok)
                self.assertEqual(r_inv.returncode, 0, r_inv.stderr)
                self.assertIn("invoices", json.loads(r_inv.stdout))

                r_dbr = run_cli("--api-url", base_url, "live", "db-roles", api_key=owner_tok)
                self.assertEqual(r_dbr.returncode, 0, r_dbr.stderr)
                self.assertIn("roles", json.loads(r_dbr.stdout))

                r_bad_scheme = run_cli("--api-url", "file:///etc/passwd", "price-promise")
                self.assertNotEqual(r_bad_scheme.returncode, 0)
                self.assertIn("http:// or https://", r_bad_scheme.stderr)
            finally:
                srv.shutdown()
                srv.server_close()
                plane.close()


if __name__ == "__main__":
    unittest.main()
