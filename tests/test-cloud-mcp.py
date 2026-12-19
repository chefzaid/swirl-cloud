#!/usr/bin/env python3
"""Tests for the read-only-first Swirl Cloud MCP server and agent audit trail."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402


class CloudMcpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="swirl-cloud-mcp-")
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "cloud.db"
        self.plane = cp.CloudControlPlane(self.db_path)
        self.addCleanup(self.plane.close)

    def _run_mcp(self, requests, *, api_key=None, extra_args=()):
        env = dict(os.environ)
        if api_key is not None:
            env["SWIRL_CLOUD_API_KEY"] = api_key
        else:
            env.pop("SWIRL_CLOUD_API_KEY", None)
        stdin = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/cloud-mcp.py"), "--db", str(self.db_path), *extra_args],
            input=stdin, capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]

    def test_readonly_agent_reads_state_and_is_refused_mutations_with_audit_trail(self):
        vm, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="vm", name="app-1", size="vm-burstable-1"
        )
        self.plane.reconcile_all()
        ro_key = self.plane.create_api_key(
            org_id="acme", project_id="web", name="claude-readonly", role="agent",
            actor="alice", actor_role="admin",
        )["token"]

        responses = self._run_mcp([
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "swirl_list_resources", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                "name": "swirl_render_manifests", "arguments": {"resource_id": vm["id"]}
            }},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
                "name": "swirl_create_sandbox_resource",
                "arguments": {"kind": "vm", "name": "unauthorized", "size": "vm-burstable-1"},
            }},
        ], api_key=ro_key)

        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "swirl-cloud-mcp")
        tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
        self.assertIn("swirl_render_manifests", tool_names)
        self.assertTrue({"swirl_get_rate_card", "swirl_driver_capabilities", "swirl_render_golden_image_manifests"} <= tool_names)
        self.assertFalse(responses[2]["result"]["isError"])
        listed = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertEqual(listed[0]["id"], vm["id"])
        self.assertIn("VirtualMachine", responses[3]["result"]["content"][0]["text"])

        # Mutation refused by single policy decision point and recorded in audit_events.
        self.assertTrue(responses[4]["result"]["isError"])
        self.assertIn("read-only", responses[4]["result"]["content"][0]["text"])
        events = self.plane.list_audit_events("acme", "web", role="viewer")
        self.assertTrue(any(e["actor"] == "key:claude-readonly" and e["result"] == "denied" for e in events))

    def test_write_scoped_agent_can_create_sandbox_but_is_refused_prod(self):
        scoped_key = self.plane.create_api_key(
            org_id="acme", project_id="web", name="cursor-sandbox", role="agent",
            allowed_actions={"resource.create", "resource.list", "resource.read", "audit.read"},
            actor="alice", actor_role="admin",
        )["token"]

        responses = self._run_mcp([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "swirl_create_sandbox_resource",
                "arguments": {"kind": "vm", "name": "pr-42", "size": "vm-burstable-1", "env": "sandbox"},
            }},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "swirl_create_sandbox_resource",
                "arguments": {"kind": "vm", "name": "prod-hack", "size": "vm-burstable-1", "env": "prod"},
            }},
        ], api_key=scoped_key)

        self.assertFalse(responses[0]["result"]["isError"])
        created = json.loads(responses[0]["result"]["content"][0]["text"])
        self.assertTrue(created["resource"]["id"].startswith("vm_"))
        self.assertEqual(created["resource"]["tags"]["env"], "sandbox")

        self.assertTrue(responses[1]["result"]["isError"])
        self.assertIn("prod", responses[1]["result"]["content"][0]["text"])
        events = self.plane.list_audit_events("acme", "web", role="viewer")
        self.assertTrue(any(e["actor"] == "key:cursor-sandbox" and e["result"] == "allowed" for e in events))
        self.assertTrue(any(e["actor"] == "key:cursor-sandbox" and e["result"] == "denied" for e in events))

    def test_agent_deployment_waves_compliance_and_ephemeral_previews(self):
        ro_key = self.plane.create_api_key(
            org_id="acme", project_id="web", name="agent-ro", role="agent",
            actor="alice", actor_role="admin",
        )["token"]
        wr_key = self.plane.create_api_key(
            org_id="acme", project_id="web", name="agent-wr", role="agent",
            allowed_actions={"resource.create", "resource.list", "resource.read", "audit.read"},
            actor="alice", actor_role="admin",
        )["token"]

        ro_res = self._run_mcp([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "swirl_plan_deployment_waves",
                "arguments": {"services": [{"name": "db", "stage": "data"}, {"name": "api", "stage": "backends", "depends_on": ["db"]}]},
            }},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "swirl_list_compliance_controls", "arguments": {"framework": "nis2"},
            }},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "swirl_manage_ephemeral_preview",
                "arguments": {"action": "create", "app_name": "shop", "mr_number": 9, "branch": "feat/x"},
            }},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                "name": "swirl_drift_status", "arguments": {},
            }},
        ], api_key=ro_key)
        self.assertFalse(ro_res[0]["result"]["isError"])
        self.assertEqual("1", json.loads(ro_res[0]["result"]["content"][0]["text"])["plan"]["argocd_sync_waves"]["api"])
        self.assertFalse(ro_res[1]["result"]["isError"])
        self.assertGreaterEqual(json.loads(ro_res[1]["result"]["content"][0]["text"])["count"], 20)
        self.assertTrue(ro_res[2]["result"]["isError"])
        self.assertFalse(ro_res[3]["result"]["isError"])
        drift_out = json.loads(ro_res[3]["result"]["content"][0]["text"])
        self.assertEqual(drift_out["driver"], "memory")
        self.assertTrue(drift_out["in_sync"])

        wr_res = self._run_mcp([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "swirl_manage_ephemeral_preview",
                "arguments": {"action": "create", "app_name": "shop", "mr_number": 9, "branch": "feat/x", "ttl_hours": 24},
            }},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "swirl_manage_ephemeral_preview", "arguments": {"action": "list"},
            }},
        ], api_key=wr_key)
        self.assertFalse(wr_res[0]["result"]["isError"])
        self.assertIn("mr-9", json.loads(wr_res[0]["result"]["content"][0]["text"])["preview"]["preview_url"])
        self.assertEqual(1, len(json.loads(wr_res[1]["result"]["content"][0]["text"])["items"]))

    def test_live_readonly_mcp_tools_over_remote_api(self):
        spec = importlib.util.spec_from_file_location("cloud_api_mcp_test", ROOT / "scripts/cloud-api.py")
        api_mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(api_mod)
        ro_key = self.plane.create_api_key(
            org_id="acme", project_id="web", name="mcp-live-ro", role="agent",
            actor="alice", actor_role="admin",
        )["token"]
        srv = api_mod.ThreadingHTTPServer(("127.0.0.1", 0), api_mod.make_handler(self.plane, {}))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base_url = f"http://127.0.0.1:{port}"
            env = dict(os.environ)
            env["SWIRL_CLOUD_API_KEY"] = ro_key
            stdin = "\n".join(json.dumps(r) for r in [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "swirl_live_export_readiness", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "swirl_live_compliance", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "swirl_live_db_roles", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "swirl_list_resources", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}},
            ]) + "\n"
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts/cloud-mcp.py"), "--api-url", base_url],
                input=stdin, capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            res = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            self.assertFalse(res[0]["result"]["isError"])
            self.assertEqual(json.loads(res[0]["result"]["content"][0]["text"])["totalDomains"], 11)
            self.assertFalse(res[1]["result"]["isError"])
            self.assertIn("frameworks", json.loads(res[1]["result"]["content"][0]["text"]))
            self.assertFalse(res[2]["result"]["isError"])
            self.assertIn("roles", json.loads(res[2]["result"]["content"][0]["text"]))
            # Non-live tool cleanly reports that --db is required in remote-only mode
            self.assertTrue(res[3]["result"]["isError"])
            self.assertIn("--db", res[3]["result"]["content"][0]["text"])
            live_names = {t["name"] for t in res[4]["result"]["tools"] if t["name"].startswith("swirl_live_")}
            self.assertGreaterEqual(len(live_names), 835)
            self.assertTrue({"swirl_live_container_ports", "swirl_live_workload_labels", "swirl_live_host_cpu_breakdown", "swirl_live_burst_ratios", "swirl_live_audit_velocity"} <= live_names)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_mcp_enforces_allowed_actions_on_reads_and_handles_bad_json(self):
        # Create a resource so swirl_render_manifests exercises resource.read
        res, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="network", name="mcp-net",
            size="net-standard", region="eu-west-1", actor="alice", role="owner",
        )
        # Key restricted ONLY to quota.read must be denied on resource.list, metering.read, audit.read, resource.read, host.list
        narrow_key = self.plane.create_api_key(
            org_id="acme", project_id="web", name="quota-only", role="agent",
            allowed_actions={"quota.read"}, actor="alice", actor_role="admin",
        )["token"]
        replies = self._run_mcp([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "swirl_get_quota", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "swirl_list_resources", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "swirl_get_metering", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "swirl_list_events", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "swirl_render_manifests", "arguments": {"resource_id": res["id"]}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "swirl_list_hosts", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "swirl_drift_status", "arguments": {}}},
        ], api_key=narrow_key)
        self.assertFalse(replies[0]["result"]["isError"], replies[0])
        for idx in range(1, 7):
            self.assertTrue(replies[idx]["result"]["isError"], f"Expected denial on reply {idx}: {replies[idx]}")

        # Malformed JSON / non-object line on stdin must return JSON-RPC error instead of crashing
        env = dict(os.environ)
        env["SWIRL_CLOUD_API_KEY"] = narrow_key
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/cloud-mcp.py"), "--db", str(self.db_path)],
            input="{not-json\n[1,2,3]\n" + json.dumps({"jsonrpc": "2.0", "id": 9, "method": "initialize"}) + "\n",
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(out[0]["error"]["code"], -32700)
        self.assertEqual(out[1]["error"]["code"], -32600)
        self.assertEqual(out[2]["id"], 9)

    def test_mcp_drift_status_scopes_out_other_tenants_and_rejects_bad_params(self):
        # Create a resource in another org/project and reconcile it to running in DB
        other_vm, _ = self.plane.create_resource(
            org_id="beta", project_id="secret-app", kind="vm", name="secret-1",
            size="vm-burstable-1", actor="bob", role="owner",
        )
        self.plane.reconcile_all()
        # In the subprocess, the fresh InMemoryCozystackDriver has no live objects, so
        # beta/secret-app's VM is missing_in_driver cluster-wide — yet acme/web must NOT see it!
        acme_key = self.plane.create_api_key(
            org_id="acme", project_id="web", name="acme-reader", role="agent",
            actor="alice", actor_role="admin",
        )["token"]
        replies = self._run_mcp([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "swirl_drift_status", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": ["not-an-object"]},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "swirl_list_resources", "arguments": ["bad"]}},
        ], api_key=acme_key)
        drift_out = json.loads(replies[0]["result"]["content"][0]["text"])
        self.assertNotIn(other_vm["id"], drift_out["missing_in_driver"])
        self.assertEqual(drift_out["missing_in_driver"], [])
        self.assertEqual(drift_out["orphaned_in_driver"], [])
        self.assertTrue(drift_out["in_sync"])
        self.assertEqual(drift_out["scoped_to_project"], "acme/web")
        self.assertEqual(replies[1]["error"]["code"], -32602)
        self.assertTrue(replies[2]["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
