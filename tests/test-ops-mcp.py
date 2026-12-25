#!/usr/bin/env python3
"""Tests for the read-only Operations MCP server (scripts/ops-mcp.py)."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ops_mcp", ROOT / "scripts/ops-mcp.py")
OPS_MCP = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(OPS_MCP)


class StubBackends:
    def prom_query(self, query: str) -> dict:
        return {
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{"metric": {"pod": "payments-0", "query": query}, "value": [1700000000, "5"]}],
            },
        }

    def kibana_log_search(self, query: str, namespace: str | None = None, minutes: int = 60, limit: int = 20) -> dict:
        return {
            "query": query,
            "namespace": namespace or "",
            "minutes": minutes,
            "total": 1,
            "entries": [{"kubernetes": {"namespace_name": namespace or "apps", "pod_name": "payments-0"}, "log": f"OOMKilled matching {query}"}],
        }

    def argocd_app_status(self, app_name: str) -> dict:
        return {
            "app_name": app_name,
            "sync_status": "OutOfSync",
            "health_status": "Degraded",
            "health_message": "CrashLoopBackOff on payments-0",
            "conditions": [{"type": "SyncError", "message": "manifest mismatch"}],
        }

    def gitlab_issues(self, project: str, kind: str = "issues", state: str = "opened", limit: int = 20) -> list:
        return [{"project": project, "kind": kind, "state": state, "iid": 42, "title": "Fix OOM"}]

    def odoo_leads(self, stage: str | None = None, limit: int = 20) -> list:
        return [{"id": 7, "name": "EU Sovereign Pilot", "stage": stage or "Qualified"}]


class OpsMcpTest(unittest.TestCase):
    def test_operations_group_can_triage_degraded_app_and_audit_logs_username(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "ops-audit.jsonl"
            srv = OPS_MCP.OpsMcpServer(
                username="alice.ops",
                groups=["operations"],
                backends=StubBackends(),
                audit_log_path=audit_path,
            )

            listed = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            names = [t["name"] for t in listed["result"]["tools"]]
            self.assertEqual(names, ["prom_query", "kibana_log_search", "argocd_app_status", "gitlab_issues", "alert_runbook_lookup"])
            self.assertNotIn("odoo_leads", names)

            argo = srv.handle(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "argocd_app_status", "arguments": {"app_name": "payments"}},
                }
            )
            argo_payload = json.loads(argo["result"]["content"][0]["text"])
            self.assertEqual(argo_payload["health_status"], "Degraded")

            prom = srv.handle(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "prom_query",
                        "arguments": {"query": 'kube_pod_container_status_restarts_total{pod="payments-0"}'},
                    },
                }
            )
            prom_payload = json.loads(prom["result"]["content"][0]["text"])
            self.assertEqual(prom_payload["status"], "success")

            denied_sales = srv.handle(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "odoo_leads", "arguments": {"stage": "Qualified"}},
                }
            )
            self.assertEqual(denied_sales["error"]["code"], -32003)

            lines = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(lines), 3)
            self.assertTrue(all(row["username"] == "alice.ops" for row in lines))
            self.assertEqual([row["allowed"] for row in lines], [True, True, False])
            self.assertEqual(lines[2]["reason"], "group_denied")

            rb = srv.handle(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "alert_runbook_lookup", "arguments": {"alert_name": "CloudControlPlaneDriftDetected"}},
                }
            )
            rb_payload = json.loads(rb["result"]["content"][0]["text"])
            self.assertTrue(rb_payload["found"])
            self.assertTrue(rb_payload["advisory_only"])
            self.assertEqual(rb_payload["matches"][0]["alert"], "CloudControlPlaneDriftDetected")
            self.assertIn("swirl_cloud_cp_drift_in_sync", rb_payload["matches"][0]["content"])

            kb = srv.handle(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "kibana_log_search", "arguments": {"query": "OOMKilled", "namespace": "apps", "minutes": 30}},
                }
            )
            kb_payload = json.loads(kb["result"]["content"][0]["text"])
            self.assertEqual(kb_payload["total"], 1)
            self.assertEqual(kb_payload["namespace"], "apps")

            bad_ns = srv.handle(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "kibana_log_search", "arguments": {"query": "err", "namespace": "../infra"}},
                }
            )
            self.assertEqual(bad_ns["error"]["code"], -32000)

    def test_sales_user_cannot_see_or_call_operations_tools(self):
        srv = OPS_MCP.OpsMcpServer(
            username="bob.sales",
            groups=["sales"],
            backends=StubBackends(),
        )
        listed = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual([t["name"] for t in listed["result"]["tools"]], ["odoo_leads"])

        denied_prom = srv.handle(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "prom_query", "arguments": {"query": "up"}},
            }
        )
        self.assertEqual(denied_prom["error"]["code"], -32003)

        allowed_leads = srv.handle(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "odoo_leads", "arguments": {"limit": 5}},
            }
        )
        leads = json.loads(allowed_leads["result"]["content"][0]["text"])
        self.assertEqual(leads[0]["name"], "EU Sovereign Pilot")

    def test_rejects_unknown_or_invalid_inputs_and_missing_username(self):
        with self.assertRaises(OPS_MCP.OpsAuthorizationError):
            OPS_MCP.OpsMcpServer(username="   ", groups=["operations"], backends=StubBackends())

        srv = OPS_MCP.OpsMcpServer(
            username="ops.admin",
            groups=["platform-admins"],
            backends=StubBackends(),
        )
        resp = srv.handle(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "argocd_app_status", "arguments": {"app_name": "../secret"}},
            }
        )
        self.assertEqual(resp["error"]["code"], -32000)

        unknown = srv.handle(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "delete_cluster", "arguments": {}},
            }
        )
        self.assertEqual(unknown["error"]["code"], -32000)

        bad_params = srv.handle(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "kibana_log_search", "arguments": {"query": "error", "minutes": "not-a-number"}},
            }
        )
        self.assertEqual(bad_params["error"]["code"], -32602)

        list_params = srv.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": ["not-dict"]})
        self.assertEqual(list_params["error"]["code"], -32602)

        bool_limit = srv.handle(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "odoo_leads", "arguments": {"limit": True}},
            }
        )
        self.assertEqual(bool_limit["error"]["code"], -32602)

        nl_ns = srv.handle(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "kibana_log_search", "arguments": {"query": "err", "namespace": "apps\n"}},
            }
        )
        self.assertEqual(nl_ns["error"]["code"], -32000)

        bad_kind = srv.handle(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "gitlab_issues", "arguments": {"project": "org/app", "kind": "secrets"}},
            }
        )
        self.assertEqual(bad_kind["error"]["code"], -32000)
        self.assertTrue(any(e["tool"] == "gitlab_issues" and e["reason"] == "invalid_kind" for e in srv.audit_events))

        for bad_url in ("file:///etc/passwd", "http:///no-host", "https://prom.example.eu/api\r\nX: 1"):
            with self.assertRaises(OPS_MCP.OpsMcpError):
                OPS_MCP._validate_http_url(bad_url)
        with self.assertRaises(OPS_MCP.OpsAuthorizationError):
            OPS_MCP.OpsMcpServer(username="ops.admin", groups="platform-admins", backends=StubBackends())  # type: ignore[arg-type]
        bad_stage = srv.handle(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "odoo_leads", "arguments": {"stage": "x" * 81}},
            }
        )
        self.assertEqual(bad_stage["error"]["code"], -32000)

        with tempfile.TemporaryDirectory() as tmp:
            real_rb = Path(tmp) / "rb.md"
            real_rb.write_text("### HighCpu\nCheck nodes\n", encoding="utf-8")
            link_rb = Path(tmp) / "link.md"
            link_rb.symlink_to(real_rb)
            be = OPS_MCP.DefaultReadOnlyBackends(env={"ALERT_RUNBOOKS_PATH": str(link_rb)})
            with self.assertRaisesRegex(OPS_MCP.OpsMcpError, "symlinked"):
                be.alert_runbook_lookup("HighCpu")

            real_dir = Path(tmp) / "real-log-dir"
            real_dir.mkdir()
            link_dir = Path(tmp) / "link-log-dir"
            link_dir.symlink_to(real_dir)
            srv_sym = OPS_MCP.OpsMcpServer(
                username="ops.admin",
                groups=["platform-admins"],
                backends=StubBackends(),
                audit_log_path=link_dir / "audit.jsonl",
            )
            with self.assertRaisesRegex(OPS_MCP.OpsMcpError, "symlinked"):
                srv_sym._record_audit(tool="prom_query", allowed=True, arguments={"query": "up"})


if __name__ == "__main__":
    unittest.main()
