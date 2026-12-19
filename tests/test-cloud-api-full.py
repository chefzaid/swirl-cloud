#!/usr/bin/env python3
"""End-to-end tests for expanded /v1 HTTP API endpoints and remote swirl-cli.py --api-url client mode."""

from http.server import ThreadingHTTPServer
import importlib.util
import json
import os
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
import cozystack_driver  # noqa: E402


def load_cloud_api():
    spec = importlib.util.spec_from_file_location("cloud_api_full", ROOT / "scripts/cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def http_json(base_url, method, path, token, payload=None):
    headers = {"Authorization": f"Bearer {token}"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = Request(f"{base_url}{path}", data=data, method=method, headers=headers)
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        with err:
            return err.code, json.loads(err.read().decode("utf-8"))


class CloudApiFullAndRemoteCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "api.sqlite3"
        self.plane = cp.CloudControlPlane(self.db, driver=cozystack_driver.InMemoryCozystackDriver())
        self.cloud_api = load_cloud_api()
        self.platform_token = "platform-admin-bootstrap"
        tokens = {self.platform_token: {"actor": "ops-admin", "role": "admin"}}
        handler = self.cloud_api.make_handler(
            self.plane, tokens, rate_limiter=self.cloud_api.RateLimiter(max_requests=0)
        )
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.plane.close()
        self.tmp.cleanup()

    def _run_cli(self, args, token):
        env = dict(os.environ)
        env["SWIRL_CLOUD_API_KEY"] = token
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/swirl-cli.py"), "--api-url", self.base_url] + args,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        return proc

    def test_remote_cli_vm_lifecycle_snapshot_and_invoice(self):
        key = self.plane.create_api_key(org_id="acme", project_id="web", name="dev-cli", role="admin")
        tok = key["token"]

        # Create VM via remote CLI
        p = self._run_cli(
            ["--org", "acme", "--project", "web", "vm", "create", "--name", "app-1", "--size", "vm-standard-2"],
            tok,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        vm_id = json.loads(p.stdout)["resource"]["id"]
        self.plane.reconcile_all()

        # Stop -> Start -> Resize via remote CLI
        for sub_args, expected_state in (
            (["--org", "acme", "--project", "web", "vm", "stop", vm_id], "stopped"),
            (["--org", "acme", "--project", "web", "vm", "start", vm_id], "running"),
        ):
            r = self._run_cli(sub_args, tok)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["resource"]["desired_state"], expected_state)
            self.plane.reconcile_all()

        rz = self._run_cli(
            ["--org", "acme", "--project", "web", "vm", "resize", vm_id, "--size", "vm-standard-4"], tok
        )
        self.assertEqual(rz.returncode, 0, rz.stderr)
        self.assertEqual(json.loads(rz.stdout)["resource"]["size"], "vm-standard-4")
        self.plane.reconcile_all()

        # Snapshot create, list, restore via remote CLI
        sc = self._run_cli(
            ["--org", "acme", "--project", "web", "snapshot", "create", vm_id, "--name", "before-upgrade"], tok
        )
        self.assertEqual(sc.returncode, 0, sc.stderr)
        snap_id = json.loads(sc.stdout)["snapshot"]["id"]

        sl = self._run_cli(["--org", "acme", "--project", "web", "snapshot", "list"], tok)
        self.assertEqual(sl.returncode, 0, sl.stderr)
        self.assertEqual(len(json.loads(sl.stdout)), 1)

        sr = self._run_cli(
            ["--org", "acme", "--project", "web", "snapshot", "restore", snap_id, "--name", "app-1-clone"], tok
        )
        self.assertEqual(sr.returncode, 0, sr.stderr)
        self.assertEqual(json.loads(sr.stdout)["resource"]["name"], "app-1-clone")

        # Raise project memory quota via remote CLI, then create Valkey + invoice + OpenTofu export
        qs = self._run_cli(["--org", "acme", "--project", "web", "quota", "set", "--memory-mib", "65536"], tok)
        self.assertEqual(qs.returncode, 0, qs.stderr)
        vk = self._run_cli(
            ["--org", "acme", "--project", "web", "valkey", "create", "--name", "cache", "--size", "vk-standard-1"],
            tok,
        )
        self.assertEqual(vk.returncode, 0, vk.stderr)
        inv = self._run_cli(["--org", "acme", "--project", "web", "invoice", "--country", "DE", "--eu-vat-valid"], tok)
        self.assertEqual(inv.returncode, 0, inv.stderr)
        inv_json = json.loads(inv.stdout)
        self.assertTrue(inv_json["reverse_charge"])
        self.assertEqual(inv_json["vat_eur"], 0.0)

        tf = self._run_cli(["--org", "acme", "--project", "web", "export-tofu"], tok)
        self.assertEqual(tf.returncode, 0, tf.stderr)
        self.assertIn('resource "swirlcloud_vm" "app_1"', tf.stdout)
        self.assertIn('resource "swirlcloud_valkey" "cache"', tf.stdout)

    def test_peering_dual_owner_and_org_suspend_endpoints(self):
        key_a = self.plane.create_api_key(org_id="org-a", project_id="p1", name="a", role="owner", actor_role="owner")["token"]
        key_b = self.plane.create_api_key(org_id="org-b", project_id="p2", name="b", role="owner", actor_role="owner")["token"]
        net_a, _ = self.plane.create_resource(
            org_id="org-a", project_id="p1", kind="network", name="net-a", spec={"cidr": "10.10.0.0/16"}, role="owner"
        )
        net_b, _ = self.plane.create_resource(
            org_id="org-b", project_id="p2", kind="network", name="net-b", spec={"cidr": "10.20.0.0/16"}, role="owner"
        )
        self.plane.reconcile_all()

        # Request peering from org-a -> org-b
        st, body = http_json(
            self.base_url, "POST", "/v1/projects/org-a/p1/peerings", key_a,
            {"source_network_id": net_a["id"], "target_network_id": net_b["id"]},
        )
        self.assertEqual(st, 201, body)
        peer_id = body["peering"]["id"]

        # org-a cannot self-approve
        st_self, _ = http_json(
            self.base_url, "POST", f"/v1/projects/org-a/p1/peerings/{peer_id}/approve", key_a, {}
        )
        self.assertEqual(st_self, 403)

        # org-b approves -> active + NetworkPolicy rendered
        st_ok, approved = http_json(
            self.base_url, "POST", f"/v1/projects/org-b/p2/peerings/{peer_id}/approve", key_b, {}
        )
        self.assertEqual(st_ok, 200, approved)
        self.assertEqual(approved["peering"]["status"], "active")
        self.assertEqual(approved["policy"]["kind"], "NetworkPolicy")

        # Project key cannot call /v1/orgs/{org}/suspend; platform admin can
        st_deny, _ = http_json(self.base_url, "POST", "/v1/orgs/org-b/suspend", key_a, {"reason": "nope"})
        self.assertEqual(st_deny, 403)
        st_susp, susp = http_json(
            self.base_url, "POST", "/v1/orgs/org-b/suspend", self.platform_token, {"reason": "abuse"}
        )
        self.assertEqual(st_susp, 200, susp)
        self.assertTrue(susp["suspended"])

        # OpenAPI spec advertises all new paths
        st_spec, spec = http_json(self.base_url, "GET", "/v1/openapi.json", self.platform_token)
        self.assertEqual(st_spec, 200)
        for path in (
            "/v1/projects/{org}/{project}/resources/{id}/stop",
            "/v1/projects/{org}/{project}/snapshots",
            "/v1/projects/{org}/{project}/peerings",
            "/v1/projects/{org}/{project}/invoice",
            "/v1/orgs/{org}/suspend",
        ):
            self.assertIn(path, spec["paths"])

    def test_central_exception_mapping_no_socket_drops(self):
        from unittest import mock
        import cozystack_driver as cd
        import cloud_billing

        cases = [
            (PermissionError("restricted policy denied"), 403, "restricted policy denied"),
            (cloud_billing.PricePromiseViolationError("price lock violated"), 409, "price lock violated"),
            (cd.DriverCapabilityError("missing crd"), 503, "missing crd"),
            (cd._ApiError("upstream k8s error", status_code=502), 502, "upstream k8s error"),
            (RuntimeError("secret-internal-detail"), 500, "Internal control-plane error"),
        ]
        for exc, expected_code, expected_msg in cases:
            with mock.patch.object(self.plane, "list_resources", side_effect=exc):
                st, body = http_json(self.base_url, "GET", "/v1/projects/org-a/p1/resources", self.platform_token)
            self.assertEqual(st, expected_code, (exc, body))
            self.assertEqual(body.get("error"), expected_msg)
            self.assertNotIn("secret-internal-detail", json.dumps(body))

    def test_strict_json_booleans_and_string_sets_reject_coercion(self):
        # String "false" must NOT coerce to True on boolean security flags
        st_b, body_b = http_json(
            self.base_url,
            "POST",
            "/v1/projects/org-a/p1/buckets/policy",
            self.platform_token,
            {"bucket_name": "assets", "public_read": "false"},
        )
        self.assertEqual(st_b, 400, body_b)
        self.assertIn("boolean", body_b.get("error", ""))

        # Bare string for allowed_actions must NOT become a character set
        st_s, body_s = http_json(
            self.base_url,
            "POST",
            "/v1/projects/org-a/p1/keys",
            self.platform_token,
            {"name": "bad-key", "role": "developer", "allowed_actions": "resource.read"},
        )
        self.assertEqual(st_s, 400, body_s)
        self.assertIn("list of strings", body_s.get("error", ""))

        # Booleans and non-numeric JSON types on int fields must return HTTP 400 (never coerce or HTTP 500)
        for bad_exp in (True, []):
            st_i, body_i = http_json(
                self.base_url,
                "POST",
                "/v1/projects/org-a/p1/keys",
                self.platform_token,
                {"name": "bad-exp", "role": "developer", "expires_days": bad_exp},
            )
            self.assertEqual(st_i, 400, body_i)
            self.assertIn("integer", body_i.get("error", ""))

        # NaN / Infinity strings on float fields must return HTTP 400
        for bad_num in ("nan", "inf"):
            st_f, body_f = http_json(
                self.base_url,
                "POST",
                "/v1/ai/gateway/simulate",
                self.platform_token,
                {"model_id": "mistral-small", "monthly_budget_eur": bad_num},
            )
            self.assertEqual(st_f, 400, body_f)
            self.assertIn("finite number", body_f.get("error", ""))

        # Query-string NaN/Inf and non-int guards on /invoice and /v1/live/finops/savings-summary
        st_inv, body_inv = http_json(
            self.base_url,
            "GET",
            "/v1/projects/org-a/p1/invoice?availability_pct=nan",
            self.platform_token,
        )
        self.assertEqual(st_inv, 400, body_inv)
        st_inv2, body_inv2 = http_json(
            self.base_url,
            "GET",
            "/v1/projects/org-a/p1/invoice?year=notayear",
            self.platform_token,
        )
        self.assertEqual(st_inv2, 400, body_inv2)
        st_sav, body_sav = http_json(
            self.base_url,
            "GET",
            "/v1/live/finops/savings-summary?monthlyEur=inf",
            self.platform_token,
        )
        self.assertEqual(st_sav, 200, body_sav)
        self.assertEqual((body_sav.get("summary") or {}).get("bareMetalMonthlyEur"), 180.0)

        # Non-object JSON bodies (arrays/primitives) must return HTTP 400 instead of AttributeError HTTP 500
        for bad_json in ([], "hello", 42, True):
            st_obj, body_obj = http_json(
                self.base_url,
                "POST",
                "/v1/projects/org-a/p1/keys",
                self.platform_token,
                bad_json,
            )
            self.assertEqual(st_obj, 400, body_obj)
            self.assertIn("JSON object", body_obj.get("error", ""))

        # Pagination query bounds: huge limit clamps to 500, negative offset clamps to 0, non-int -> 400
        st_pg, body_pg = http_json(
            self.base_url,
            "GET",
            "/v1/projects/org-a/p1/resources?limit=99999&offset=-5",
            self.platform_token,
        )
        self.assertEqual(st_pg, 200, body_pg)
        self.assertEqual(body_pg["limit"], 500)
        self.assertEqual(body_pg["offset"], 0)
        st_pg_bad, _ = http_json(
            self.base_url,
            "GET",
            "/v1/projects/org-a/p1/resources?limit=notanint",
            self.platform_token,
        )
        self.assertEqual(st_pg_bad, 400)

        # Strict API key expires_days/allowed_actions and resource spec/ports type guards
        st_kb, _ = http_json(
            self.base_url,
            "POST",
            "/v1/projects/org-a/p1/keys",
            self.platform_token,
            {"name": "bad-exp", "role": "viewer", "expires_days": True},
        )
        self.assertEqual(st_kb, 400)
        st_ka, _ = http_json(
            self.base_url,
            "POST",
            "/v1/projects/org-a/p1/keys",
            self.platform_token,
            {"name": "bad-act", "role": "viewer", "allowed_actions": "resource.read"},
        )
        self.assertEqual(st_ka, 400)
        st_rs, _ = http_json(
            self.base_url,
            "POST",
            "/v1/projects/org-a/p1/resources",
            self.platform_token,
            {"kind": "loadbalancer", "name": "lb-bad", "spec": {"ports": [25]}},
        )
        self.assertEqual(st_rs, 400)
        st_rs2, _ = http_json(
            self.base_url,
            "POST",
            "/v1/projects/org-a/p1/resources",
            self.platform_token,
            {"kind": "vm", "name": "vm-bad-spec", "spec": ["not-a-dict"]},
        )
        self.assertEqual(st_rs2, 400)


if __name__ == "__main__":
    unittest.main()
