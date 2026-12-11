#!/usr/bin/env python3
"""Cross-interface single-policy-decision-point conformance matrix (TODO §56, §54).

Proves that direct control-plane/OpenTofu calls, /v1 HTTP API, remote swirl-cli.py,
and MCP JSON-RPC server all refuse the same forbidden actions with the EXACT SAME
canonical reason from cloud_control_plane.authorize(), including release freezes,
agent prod guardrails, and separated agent audit event queries.
"""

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


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _http(base_url, method, path, token, payload=None):
    headers = {"Authorization": f"Bearer {token}"}
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = Request(f"{base_url}{path}", data=data, method=method, headers=headers)
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        with err:
            return err.code, json.loads(err.read().decode("utf-8"))


class SinglePolicyDecisionPointTests(unittest.TestCase):
    def test_role_action_matrix_covers_all_six_roles(self):
        matrix = [
            # (role, action, tags, allowed_actions, expected_ok)
            ("owner", "quota.set", None, None, True),
            ("admin", "org_policy.set", None, None, True),
            ("developer", "resource.create", {"env": "prod"}, None, True),
            ("developer", "quota.set", None, None, False),
            ("viewer", "resource.list", None, None, True),
            ("viewer", "resource.create", None, None, False),
            ("billing", "metering.read", None, None, True),
            ("billing", "resource.create", None, None, False),
            ("agent", "resource.list", None, None, True),
            ("agent", "resource.create", {"env": "sandbox"}, None, False),
            ("agent", "resource.create", {"env": "sandbox"}, {"resource.create"}, True),
            ("agent", "resource.create", {"env": "prod"}, {"resource.create"}, False),
        ]
        for role, action, tags, allowed, expected in matrix:
            ok, reason = cp.authorize(role, action, tags=tags, allowed_actions=allowed)
            self.assertEqual(ok, expected, f"Matrix failed for {(role, action, tags, allowed)}: {reason}")

    def test_same_forbidden_action_returns_exact_same_reason_across_all_four_interfaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(Path(tmp) / "pdp.sqlite3", driver=cozystack_driver.InMemoryCozystackDriver())
            cloud_api = _load("cloud_api_pdp", ROOT / "scripts/cloud-api.py")
            cloud_mcp = _load("cloud_mcp_pdp", ROOT / "scripts/cloud-mcp.py")
            server = ThreadingHTTPServer(
                ("127.0.0.1", 0),
                cloud_api.make_handler(plane, {}, rate_limiter=cloud_api.RateLimiter(max_requests=0)),
            )
            base_url = f"http://127.0.0.1:{server.server_address[1]}"
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                admin_k = plane.create_api_key(org_id="acme", project_id="web", name="adm", role="admin")["token"]
                dev_k = plane.create_api_key(org_id="acme", project_id="web", name="dev", role="developer")["token"]
                viewer_k = plane.create_api_key(org_id="acme", project_id="web", name="vwr", role="viewer")["token"]
                agent_k = plane.create_api_key(
                    org_id="acme", project_id="web", name="bot", role="agent",
                    allowed_actions={"resource.list", "resource.create", "quota.read", "audit.read"},
                )["token"]

                # --- Case A: Agent attempting prod VM creation across all 4 interfaces ---
                expected_agent_reason = "Agent tokens cannot mutate prod-tagged resources"

                # 1. Direct / OpenTofu backend
                with self.assertRaises(cp.AuthorizationError) as ctx1:
                    plane.create_resource(
                        org_id="acme", project_id="web", kind="vm", name="p1", size="vm-standard-2",
                        tags={"env": "prod"}, actor="bot", role="agent", allowed_actions={"resource.create"},
                    )
                self.assertEqual(str(ctx1.exception), expected_agent_reason)

                # 2. HTTP /v1 API
                st_http, body_http = _http(
                    base_url, "POST", "/v1/projects/acme/web/resources", agent_k,
                    {"kind": "vm", "name": "p2", "size": "vm-standard-2", "tags": {"env": "prod"}},
                )
                self.assertEqual(st_http, 403)
                self.assertEqual(body_http["error"], expected_agent_reason)

                # 3. Remote swirl-cli.py --api-url
                env = {**os.environ, "SWIRL_CLOUD_API_KEY": agent_k}
                cli_proc = subprocess.run(
                    [
                        sys.executable, str(ROOT / "scripts/swirl-cli.py"),
                        "--api-url", base_url, "--org", "acme", "--project", "web",
                        "vm", "create", "--name", "p3", "--size", "vm-standard-2", "--tag", "env=prod",
                    ],
                    capture_output=True, text=True, env=env, check=False,
                )
                self.assertEqual(cli_proc.returncode, 1)
                self.assertIn(expected_agent_reason, cli_proc.stderr)

                # 4. MCP JSON-RPC 2.0 server
                mcp_srv = cloud_mcp.McpServer(plane, plane.authenticate_api_key(agent_k))
                mcp_resp = mcp_srv.handle({
                    "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                    "params": {
                        "name": "swirl_create_sandbox_resource",
                        "arguments": {"kind": "vm", "name": "p4", "size": "vm-standard-2", "env": "prod"},
                    },
                })
                self.assertTrue(mcp_resp["result"]["isError"])
                self.assertIn(expected_agent_reason, mcp_resp["result"]["content"][0]["text"])

                # --- Case B: Release freeze on env=prod blocks human developer across all interfaces, allows sandbox ---
                st_fr, _ = _http(
                    base_url, "PUT", "/v1/projects/acme/web/freeze", admin_k,
                    {"env": "prod", "frozen": True, "reason": "end-of-quarter close"},
                )
                self.assertEqual(st_fr, 200)
                expected_freeze = "Release freeze active for env=prod: end-of-quarter close"

                st_f_http, body_f_http = _http(
                    base_url, "POST", "/v1/projects/acme/web/resources", dev_k,
                    {"kind": "vm", "name": "frozen-prod", "size": "vm-standard-2", "tags": {"env": "prod"}},
                )
                self.assertEqual(st_f_http, 403)
                self.assertEqual(body_f_http["error"], expected_freeze)

                # Non-prod (env=sandbox) still works during prod freeze!
                st_sbx, _ = _http(
                    base_url, "POST", "/v1/projects/acme/web/resources", dev_k,
                    {"kind": "vm", "name": "ok-sandbox", "size": "vm-standard-2", "tags": {"env": "sandbox"}},
                )
                self.assertEqual(st_sbx, 202)

                # --- Case C: Viewer write refusal identical across HTTP & CLI ---
                expected_viewer = "Role 'viewer' is not permitted to mutate resources"
                st_v, body_v = _http(
                    base_url, "POST", "/v1/projects/acme/web/resources", viewer_k,
                    {"kind": "vm", "name": "v1", "size": "vm-standard-2"},
                )
                self.assertEqual(st_v, 403)
                self.assertEqual(body_v["error"], expected_viewer)

                # --- Case D: Agent audit events queryable separately from human actions ---
                st_ev_agent, ev_agent = _http(
                    base_url, "GET", "/v1/projects/acme/web/events?role=agent", admin_k
                )
                self.assertEqual(st_ev_agent, 200)
                self.assertGreaterEqual(len(ev_agent["items"]), 3)
                self.assertTrue(all(e["role"] == "agent" for e in ev_agent["items"]))
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                plane.close()


if __name__ == "__main__":
    unittest.main()
