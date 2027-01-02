#!/usr/bin/env python3
"""Tests for the extended /v1 Console API endpoints (TODO §67):
/v1/me driver metadata, /v1/images, /v1/directory, ?include_deleted=true Recycle Bin
restore, /tofu HCL+CLI parity, /rebuild, /pitr, GET /peerings, /approvals/reject,
/operations, and /drift."""

from __future__ import annotations

from http.server import ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402

spec = importlib.util.spec_from_file_location("cloud_api", ROOT / "scripts/cloud-api.py")
cloud_api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cloud_api)


class CloudConsoleApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "cloud.db"
        self.plane = cp.CloudControlPlane(self.db)
        self.tokens = {
            "admin-tok": {"actor": "alice@example.com", "role": "admin", "org_id": None, "project_id": None},
            "ro-platform-admin-tok": {
                "actor": "monitor@example.com",
                "role": "admin",
                "org_id": None,
                "project_id": None,
                "allowed_actions": ["host.list"],
            },
            "viewer-tok": {"actor": "bob@example.com", "role": "viewer", "org_id": "acme", "project_id": "web"},
        }
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), cloud_api.make_handler(self.plane, self.tokens))
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.plane.close()
        self.tmp.cleanup()

    def req(self, method, path, body=None, token="admin-tok"):
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        r = Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as err:
            with err:
                return err.code, json.loads(err.read().decode("utf-8"))

    def test_me_images_directory_and_recycle_bin(self):
        code, me = self.req("GET", "/v1/me")
        self.assertEqual(200, code)
        self.assertEqual("memory", me["driver"])
        self.assertIn("recycle-bin", me["capabilities"])

        code, imgs = self.req("GET", "/v1/images", token=None)
        self.assertEqual(200, code)
        self.assertIn("ubuntu-24.04-lts", imgs["images"])

        code, created_proj = self.req("POST", "/v1/directory", {
            "org_id": "acme",
            "project_id": "web",
            "display_name": "Acme Web",
            "description": "Public storefront",
            "environment": "prod",
            "default_region": "eu-west-1",
        })
        self.assertEqual(201, code, created_proj)
        self.assertEqual("Acme Web", created_proj["project"]["display_name"])

        code, created_vm = self.req("POST", "/v1/projects/acme/web/resources", {
            "kind": "vm", "name": "web-01", "size": "vm-standard-2", "region": "eu-west-1", "reconcile": True,
        })
        self.assertEqual(202, code, created_vm)
        vm_id = created_vm["resource"]["id"]

        # OpenTofu HCL + CLI parity
        code, tofu = self.req("GET", f"/v1/projects/acme/web/resources/{vm_id}/tofu")
        self.assertEqual(200, code, tofu)
        self.assertIn('resource "swirlcloud_vm"', tofu["hcl"])
        self.assertIn("swirl-cli.py", tofu["cli"])

        # VM rebuild
        code, rebuilt = self.req("POST", f"/v1/projects/acme/web/resources/{vm_id}/rebuild", {
            "image": "debian-13",
        })
        self.assertEqual(202, code, rebuilt)
        self.assertEqual("debian-13", rebuilt["resource"]["spec"]["image"])

        # Operations & drift
        code, ops = self.req("GET", "/v1/projects/acme/web/operations")
        self.assertEqual(200, code)
        self.assertGreaterEqual(len(ops["items"]), 2)
        code, drift = self.req("POST", "/v1/projects/acme/web/drift", {})
        self.assertEqual(200, code)
        self.assertIn("in_sync", drift)

        # Soft-delete -> visible only with include_deleted=true -> restore from Recycle Bin
        code, _ = self.req("DELETE", f"/v1/projects/acme/web/resources/{vm_id}")
        self.assertEqual(202, code)
        code, active_list = self.req("GET", "/v1/projects/acme/web/resources")
        self.assertEqual(0, len(active_list["items"]))
        code, all_list = self.req("GET", "/v1/projects/acme/web/resources?include_deleted=true")
        self.assertEqual(1, len(all_list["items"]))
        self.assertIsNotNone(all_list["items"][0]["deleted_at"])

        code, restored = self.req("POST", f"/v1/projects/acme/web/resources/{vm_id}/restore", {})
        self.assertEqual(202, code, restored)
        self.assertIsNone(restored["resource"]["deleted_at"])

        # Directory lists acme/web with active resource count and respects viewer scope
        code, directory = self.req("GET", "/v1/directory", token="viewer-tok")
        self.assertEqual(200, code)
        self.assertEqual(1, len(directory["organizations"]))
        self.assertEqual(1, directory["organizations"][0]["projects"][0]["active_resources"])

        # Viewer cannot upsert project in another org
        code, _ = self.req("POST", "/v1/directory", {
            "org_id": "other", "project_id": "p1",
        }, token="viewer-tok")
        self.assertEqual(403, code)

    def test_pitr_peerings_and_approval_reject(self):
        # PostgreSQL PITR clone
        code, pg = self.req("POST", "/v1/projects/acme/data/resources", {
            "kind": "postgres", "name": "orders-db", "size": "pg-standard-2",
            "region": "eu-west-1", "spec": {"backupDestinationPath": "s3://backups/orders-db"}, "reconcile": True,
        })
        self.assertEqual(202, code, pg)
        pg_id = pg["resource"]["id"]
        code, cloned = self.req("POST", f"/v1/projects/acme/data/resources/{pg_id}/pitr", {
            "name": "orders-db-pitr", "target_time": "2026-12-13T12:00:00Z",
        })
        self.assertEqual(202, code, cloned)
        self.assertEqual("orders-db-pitr", cloned["resource"]["name"])

        # Peerings list
        _, n1 = self.req("POST", "/v1/projects/acme/net1/resources", {
            "kind": "network", "name": "vpc-a", "region": "eu-west-1", "spec": {"cidr": "10.60.0.0/24"}, "reconcile": True,
        })
        _, n2 = self.req("POST", "/v1/projects/acme/net2/resources", {
            "kind": "network", "name": "vpc-b", "region": "eu-west-1", "spec": {"cidr": "10.61.0.0/24"}, "reconcile": True,
        })
        code, pr = self.req("POST", "/v1/projects/acme/net1/peerings", {
            "source_network_id": n1["resource"]["id"], "target_network_id": n2["resource"]["id"],
        })
        self.assertEqual(201, code, pr)
        code, incoming = self.req("GET", "/v1/projects/acme/net2/peerings")
        self.assertEqual(200, code)
        self.assertEqual(1, len(incoming["items"]))
        self.assertEqual("incoming", incoming["items"][0]["direction"])

        # Approval reject
        code, appr = self.req("POST", "/v1/projects/acme/web/approvals", {
            "kind": "vm", "name": "big-vm", "size": "vm-standard-8", "region": "eu-west-1",
        })
        self.assertEqual(201, code, appr)
        code, rej = self.req("POST", f"/v1/projects/acme/web/approvals/{appr['approval']['id']}/reject", {
            "reason": "budget review",
        })
        self.assertEqual(200, code, rej)
        self.assertEqual("rejected", rej["approval"]["status"])

    def test_docs_catalogs_compliance_and_app_contract_preview(self):
        # Built-in offline Help Center listing, search, section filter, and article read
        code, docs = self.req("GET", "/v1/docs", token=None)
        self.assertEqual(200, code, docs)
        self.assertGreaterEqual(len(docs["sections"]), 4)
        self.assertGreaterEqual(len(docs["articles"]), 15)
        first = docs["articles"][0]
        code, art = self.req("GET", f"/v1/docs/{first['section']}/{first['slug']}", token=None)
        self.assertEqual(200, code, art)
        self.assertIn("body", art["article"])
        self.assertGreater(len(art["article"]["body"]), 40)

        code, filtered = self.req("GET", f"/v1/docs?section={first['section']}&q={first['title'].split()[0]}", token=None)
        self.assertEqual(200, code)
        self.assertTrue(any(a["id"] == first["id"] for a in filtered["articles"]))

        code, missing = self.req("GET", "/v1/docs/nonexistent/nope", token=None)
        self.assertEqual(404, code, missing)

        # Catalogues (Marketplace add-ons, Sovereign AI models, PaaS runtimes) and Compliance Controls
        code, addons = self.req("GET", "/v1/catalog/addons", token=None)
        self.assertEqual(200, code, addons)
        self.assertGreaterEqual(len(addons["addons"]), 5)

        code, models = self.req("GET", "/v1/catalog/ai-models", token=None)
        self.assertEqual(200, code, models)
        self.assertGreaterEqual(len(models["models"]), 3)

        code, runtimes = self.req("GET", "/v1/catalog/runtimes", token=None)
        self.assertEqual(200, code, runtimes)
        self.assertGreaterEqual(len(runtimes["runtimes"]), 5)

        code, comp = self.req("GET", "/v1/compliance/controls", token=None)
        self.assertEqual(200, code, comp)
        self.assertGreaterEqual(len(comp["controls"]), 5)

        # App contract preview (<30-line swirl-app.yaml + CI include)
        code, preview = self.req("POST", "/v1/apps/preview-contract", {
            "name": "storefront",
            "repo": "https://git.example.eu/acme/storefront.git",
            "runtime": "nodejs",
            "version": "24",
            "port": 3000,
            "exposure": "public",
            "environments": ["int", "uat", "prod"],
            "addons": ["postgres", "valkey"],
        })
        self.assertEqual(200, code, preview)
        self.assertIn("name: storefront", preview["swirl_app_yaml"])
        self.assertIn("addons: [postgres, valkey]", preview["swirl_app_yaml"])
        self.assertIn("SWIRL_APP_NAME", preview["gitlab_ci_yaml"])
        self.assertLessEqual(len(preview["swirl_app_yaml"].splitlines()), 30)

        # Viewer cannot call authenticated preview-contract without auth
        code, _ = self.req("POST", "/v1/apps/preview-contract", {"name": "x"}, token=None)
        self.assertEqual(401, code)

    def test_firewall_vpn_buckets_and_drain_manifests(self):
        # 1. Stateful Cloud Firewall compiler + guardrails
        code, fw = self.req("POST", "/v1/projects/acme/web/firewalls/compile", {
            "name": "web-sg",
            "target_type": "network",
            "target_value": "vpc-1",
            "ingress_rules": [{"protocol": "TCP", "port": 443, "cidr": "0.0.0.0/0"}],
            "egress_rules": [{"protocol": "TCP", "port": 443, "cidr": "0.0.0.0/0"}],
        })
        self.assertEqual(200, code, fw)
        self.assertIn("kind: NetworkPolicy", fw["yaml"])

        # World-open SSH without justification must be refused
        code, bad_ssh = self.req("POST", "/v1/projects/acme/web/firewalls/compile", {
            "name": "bad-ssh",
            "target_type": "network",
            "target_value": "vpc-1",
            "ingress_rules": [{"protocol": "TCP", "port": 22, "cidr": "0.0.0.0/0"}],
        })
        self.assertEqual(400, code, bad_ssh)

        # Outbound SMTP port 25 must be refused by abuse policy
        code, bad_smtp = self.req("POST", "/v1/projects/acme/web/firewalls/compile", {
            "name": "bad-smtp",
            "target_type": "network",
            "target_value": "vpc-1",
            "egress_rules": [{"protocol": "TCP", "port": 25, "cidr": "0.0.0.0/0"}],
        })
        self.assertEqual(400, code, bad_smtp)

        # 2. WireGuard Site-to-Site VPN compiler + CIDR overlap validation
        import base64
        peer_pk = base64.b64encode(bytes(range(1, 33))).decode("ascii")
        code, vpn = self.req("POST", "/v1/projects/acme/web/vpn/compile", {
            "name": "hq",
            "project_cidr": "10.42.0.0/24",
            "remote_cidrs": ["192.168.10.0/24"],
            "peer_public_key": peer_pk,
            "peer_endpoint": "vpn.office.example:51820",
        })
        self.assertEqual(200, code, vpn)
        self.assertEqual(5, len(vpn["manifests"]))
        self.assertIn("[Interface]", vpn["office_peer_conf"])
        self.assertIn("ExternalSecret", vpn["yaml"])

        # Overlapping CIDR must be refused
        code, bad_vpn = self.req("POST", "/v1/projects/acme/web/vpn/compile", {
            "name": "hq-bad",
            "project_cidr": "10.42.0.0/24",
            "remote_cidrs": ["10.42.0.128/25"],
            "peer_public_key": peer_pk,
            "peer_endpoint": "vpn.office.example:51820",
        })
        self.assertEqual(400, code, bad_vpn)

        # 3. Project-scoped S3 bucket access keys (mint, list, revoke) + TLS-only bucket policy
        code, issued = self.req("POST", "/v1/projects/acme/web/buckets/keys", {
            "bucket_name": "acme-assets",
            "permissions": "read-write",
        })
        self.assertEqual(201, code, issued)
        self.assertTrue(issued["key"]["access_key_id"].startswith("SWIRL"))
        self.assertGreater(len(issued["secret_access_key"]), 16)

        code, listed = self.req("GET", "/v1/projects/acme/web/buckets/keys")
        self.assertEqual(200, code, listed)
        self.assertEqual(1, len(listed["items"]))
        self.assertNotIn("secret_hash", listed["items"][0])

        code, revoked = self.req("POST", f"/v1/projects/acme/web/buckets/keys/{issued['key']['id']}/revoke", {})
        self.assertEqual(200, code, revoked)
        self.assertIsNotNone(revoked["key"]["revoked_at"])

        code, pol = self.req("POST", "/v1/projects/acme/web/buckets/policy", {
            "bucket_name": "acme-assets",
            "public_read": False,
            "lifecycle_rules": [{"id": "exp-90", "prefix": "logs/", "expiration_days": 90}],
        })
        self.assertEqual(200, code, pol)
        self.assertEqual("DenyInsecureTransport", pol["policy"]["Statement"][0]["Sid"])
        self.assertEqual(90, pol["lifecycle"]["Rules"][0]["Expiration"]["Days"])

        # 4. Telemetry drain create + manifests endpoint
        code, dr = self.req("POST", "/v1/projects/acme/web/drains", {
            "name": "siem",
            "drain_type": "otlp-http",
            "endpoint_url": "https://siem.example.eu/v1/logs",
            "allowed_egress_hosts": ["siem.example.eu"],
            "signals": ["logs"],
        })
        self.assertEqual(201, code, dr)
        self.assertIn("ExternalSecret", dr["yaml"])

        code, dm = self.req("GET", f"/v1/projects/acme/web/drains/{dr['drain']['id']}/manifests")
        self.assertEqual(200, code, dm)
        self.assertEqual(3, len(dm["manifests"]))

    def test_live_compliance_prometheus_proxy(self):
        # Unconfigured Prometheus returns available=False gracefully
        code, off = self.req("GET", "/v1/compliance/live")
        self.assertEqual(200, code, off)
        self.assertFalse(off["available"])

        # Spin up a mock Prometheus server returning fixed compliance metrics
        from http.server import BaseHTTPRequestHandler
        from urllib.parse import parse_qs, urlparse

        class MockProm(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_GET(self):
                q = parse_qs(urlparse(self.path).query).get("query", [""])[0]
                if q == "swirl_cloud_compliance_framework_passing_ratio":
                    res = [{"metric": {"framework": "nis2"}, "value": [1, "0.95"]}]
                elif q == "swirl_cloud_compliance_framework_proof_ratio":
                    res = [{"metric": {"framework": "nis2"}, "value": [1, "0.85"]}]
                elif q == "swirl_cloud_compliance_control_status":
                    res = [{"metric": {"control": "backup-verification"}, "value": [1, "2"]}]
                elif q == "swirl_cloud_compliance_check_status":
                    res = [{"metric": {"control": "backup-verification", "check": "longhorn-backup"}, "value": [1, "2"]}]
                else:
                    res = []
                body = json.dumps({"status": "success", "data": {"result": res}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

        prom_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockProm)
        prom_t = threading.Thread(target=prom_srv.serve_forever, daemon=True)
        prom_t.start()
        api_srv = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            cloud_api.make_handler(self.plane, self.tokens, prometheus_url=f"http://127.0.0.1:{prom_srv.server_port}"),
        )
        api_t = threading.Thread(target=api_srv.serve_forever, daemon=True)
        api_t.start()
        try:
            r = Request(
                f"http://127.0.0.1:{api_srv.server_port}/v1/compliance/live",
                headers={"Authorization": "Bearer admin-tok"},
                method="GET",
            )
            with urlopen(r, timeout=5) as resp:
                live = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(live["available"])
            self.assertAlmostEqual(0.95, live["frameworks"]["nis2"]["passing_ratio"])
            self.assertAlmostEqual(0.85, live["frameworks"]["nis2"]["proof_ratio"])
            self.assertEqual(2, live["controls"]["backup-verification"])
            self.assertEqual(2, live["checks"]["backup-verification:longhorn-backup"])
        finally:
            api_srv.shutdown()
            api_srv.server_close()
            prom_srv.shutdown()
            prom_srv.server_close()

    def test_sse_stream_focus_bill_quote_office_hours_vmware_and_data_act_exit(self):
        # Create one VM so FOCUS, SSE, and Data Act Exit have live resources
        code, vm = self.req("POST", "/v1/projects/acme/web/resources", {
            "kind": "vm", "name": "app-01", "size": "vm-standard-2", "region": "eu-west-1", "reconcile": True,
        })
        self.assertEqual(202, code, vm)

        # 1. Real-time SSE stream snapshot (?once=true)
        req = Request(
            f"http://127.0.0.1:{self.port}/v1/projects/acme/web/stream?once=true",
            headers={"Authorization": "Bearer admin-tok"},
            method="GET",
        )
        with urlopen(req, timeout=5) as resp:
            self.assertEqual(200, resp.status)
            self.assertIn("text/event-stream", resp.headers.get("Content-Type", ""))
            sse_body = resp.read().decode("utf-8")
        self.assertIn("event: snapshot", sse_body)
        self.assertIn('"resource_count": 1', sse_body)

        # 2. FinOps FOCUS 1.0 export
        code, focus = self.req("GET", "/v1/projects/acme/web/focus")
        self.assertEqual(200, code, focus)
        self.assertEqual("FOCUS-1.0", focus["schema"])
        self.assertIn("BillingPeriodStart", focus["csv"])

        # 3. Hyperscaler Bill-to-Swirl Fixed-Price Quote
        code, quote = self.req("POST", "/v1/finops/bill-quote", {
            "csv_text": (
                "ServiceName,ResourceId,vCPU,MemoryGiB,StorageGiB,HA,BilledCost,BillingCurrency\n"
                "Amazon EC2,web-01,4,8,80,false,120.00,USD\n"
                "AWS Lambda,cron-fn,0,0,0,false,15.00,USD\n"
            ),
            "usd_to_eur": 0.90,
        })
        self.assertEqual(200, code, quote)
        self.assertEqual(1, len(quote["mapped"]))
        self.assertEqual(1, len(quote["unmapped"]))
        self.assertGreater(quote["swirl_fixed_monthly_eur"], 0)

        # 4. Office-Hours Non-Prod Scheduler simulation (prod protected!)
        code, oh = self.req("POST", "/v1/finops/office-hours/simulate", {
            "timezone": "Europe/Paris",
            "start_hour": 8,
            "end_hour": 19,
            "at_utc": "2026-12-13T21:00:00Z",
        })
        self.assertEqual(200, code, oh)
        self.assertFalse(oh["within_office_hours"])
        actions = {d["env"]: d["action"] for d in oh["decisions"]}
        self.assertEqual("keep_prod_running", actions["prod"])
        self.assertEqual("scale_to_zero", actions["int"])
        self.assertGreater(oh["reclaimed_monthly"]["monthly_reclaimed_vcpu_hours"], 0)

        # 5. VMware vSphere / RVTools migration planner
        code, vmw = self.req("POST", "/v1/migrations/vmware/plan", {
            "csv_text": (
                "VM,OS,CPUs,Memory,DisksGiB,firmware,network,has_snapshots,has_rdm\n"
                "web-lnx,Ubuntu 24.04,2,4096,60,efi,corp,false,false\n"
                "dc-win,Windows Server 2022,4,16384,120,efi,corp,true,true\n"
            ),
            "namespace": "tenant-acme-web",
        })
        self.assertEqual(200, code, vmw)
        self.assertEqual(2, vmw["vm_count"])
        self.assertAlmostEqual(400.0, vmw["fixed_migration_fee_eur"])
        self.assertEqual(1, len(vmw["blockers"]))
        self.assertEqual(1, len(vmw["warnings"]))
        self.assertIn("kind: VirtualMachine", vmw["yaml"])
        self.assertIn("kind: DataVolume", vmw["yaml"])

        # 6. EU Data Act Zero-Fee Exit Schedule & OpenTofu bundle
        code, ex = self.req("POST", "/v1/orgs/acme/data-act/exit", {
            "notice_days": 30,
            "transition_days": 30,
            "post_exit_retrieval_days": 30,
            "switching_fee_eur": 0.0,
            "egress_fee_eur": 0.0,
            "project_id": "web",
        })
        self.assertEqual(200, code, ex)
        self.assertTrue(ex["schedule"]["zeroSwitchingChargesGuaranteed"])
        self.assertEqual(1, ex["resource_count"])
        self.assertIn('resource "swirlcloud_vm"', ex["opentofu_hcl"])

        # Notice > 60 days violates Data Act Art. 25(2)(d) -> 400
        code, bad_ex = self.req("POST", "/v1/orgs/acme/data-act/exit", {
            "notice_days": 90, "transition_days": 30, "post_exit_retrieval_days": 30,
        })
        self.assertEqual(400, code, bad_ex)

    def test_config_secrets_webhooks_support_hyok_and_auditor_room(self):
        # 1. Hierarchical Config & Write-Only Secrets
        code, p1 = self.req("POST", "/v1/projects/acme/web/config", {
            "scope": "project", "key": "LOG_LEVEL", "value": "warn",
        })
        self.assertEqual(201, code, p1)
        code, e1 = self.req("POST", "/v1/projects/acme/web/config", {
            "scope": "environment", "env": "int", "key": "LOG_LEVEL", "value": "debug",
        })
        self.assertEqual(201, code, e1)
        code, s1 = self.req("POST", "/v1/projects/acme/web/config", {
            "scope": "environment", "env": "int", "key": "STRIPE_API_KEY", "value": "sk_test_123456",
        })
        self.assertEqual(201, code, s1)
        self.assertEqual("********", s1["entry"]["value"])
        self.assertTrue(s1["entry"]["is_secret"])

        code, resolved = self.req("GET", "/v1/projects/acme/web/config?env=int")
        self.assertEqual(200, code, resolved)
        by_key = {x["key"]: x for x in resolved["resolved"]}
        self.assertEqual("debug", by_key["LOG_LEVEL"]["value"])
        self.assertEqual("********", by_key["STRIPE_API_KEY"]["value"])

        # Bulk .env import
        code, imp = self.req("POST", "/v1/projects/acme/web/config", {
            "dotenv_text": "FEATURE_A=true\nDB_PASSWORD=supersecret\n",
            "scope": "environment", "env": "int",
        })
        self.assertEqual(201, code, imp)
        self.assertEqual(2, imp["count"])

        # Delete entry
        code, deleted = self.req("DELETE", f"/v1/projects/acme/web/config/{p1['entry']['id']}")
        self.assertEqual(200, code, deleted)

        # 2. Signed HMAC Deployment Webhooks (SSRF refused, valid + test-ping ok)
        code, bad_wh = self.req("POST", "/v1/projects/acme/web/webhooks", {
            "name": "ssrf", "url": "https://169.254.169.254/hook", "secret": "a-very-long-webhook-secret-1234",
        })
        self.assertEqual(400, code, bad_wh)

        code, wh = self.req("POST", "/v1/projects/acme/web/webhooks", {
            "name": "deploys", "url": "https://hooks.example.eu/deploy", "secret": "a-very-long-webhook-secret-1234",
        })
        self.assertEqual(201, code, wh)
        code, ping = self.req("POST", f"/v1/projects/acme/web/webhooks/{wh['webhook']['id']}/test", {})
        self.assertEqual(200, code, ping)
        self.assertTrue(ping["headers"]["X-Swirl-Signature-256"].startswith("sha256="))
        self.assertIn("tags", ping["grafana_annotation"])

        code, _ = self.req("DELETE", f"/v1/projects/acme/web/webhooks/{wh['webhook']['id']}")
        self.assertEqual(200, code)

        # 3. Customer-Approved Support Access Grants (viewers cannot create requests)
        code, v_denied = self.req("POST", "/v1/orgs/acme/support-access", {
            "vendor_engineer": "eng@vendor.example", "ticket_ref": "ZAM-0", "scope": "read-only-diagnostics", "ttl_minutes": 60,
        }, token="viewer-tok")
        self.assertEqual(403, code, v_denied)

        code, forb = self.req("POST", "/v1/orgs/acme/support-access", {
            "vendor_engineer": "eng@vendor.example", "ticket_ref": "ZAM-1", "scope": "vault-recovery-keys", "ttl_minutes": 60,
        })
        self.assertEqual(403, code, forb)

        code, req_g = self.req("POST", "/v1/orgs/acme/support-access", {
            "vendor_engineer": "eng@vendor.example", "ticket_ref": "ZAM-2", "scope": "read-only-diagnostics", "ttl_minutes": 120,
        })
        self.assertEqual(201, code, req_g)
        gid = req_g["grant"]["id"]

        code, appr_g = self.req("POST", f"/v1/orgs/acme/support-access/{gid}/approve", {})
        self.assertEqual(200, code, appr_g)
        self.assertEqual("active", appr_g["grant"]["status"])

        code, rev_g = self.req("POST", f"/v1/orgs/acme/support-access/{gid}/revoke", {})
        self.assertEqual(200, code, rev_g)
        self.assertEqual("revoked", rev_g["grant"]["status"])

        # 4. HYOK External Customer KMS Binding & Kill-Switch
        code, bound = self.req("PUT", "/v1/orgs/acme/hyok", {
            "provider_type": "vault", "kms_endpoint": "https://kms.customer.example.eu/v1/transit", "key_ref": "kek-acme-1",
        })
        self.assertEqual(200, code, bound)
        self.assertEqual("active", bound["binding"]["status"])

        code, wd = self.req("POST", "/v1/orgs/acme/hyok/withdraw", {"reason": "drill"})
        self.assertEqual(200, code, wd)
        self.assertEqual("withdrawn", wd["binding"]["status"])

        code, rs = self.req("POST", "/v1/orgs/acme/hyok/restore", {"reason": "drill done"})
        self.assertEqual(200, code, rs)
        self.assertEqual("active", rs["binding"]["status"])

        # 5. Read-Only Auditor's Room Bundle
        code, aud = self.req("POST", "/v1/orgs/acme/auditor-room", {})
        self.assertEqual(200, code, aud)
        self.assertEqual(64, len(aud["manifestSha256"]))
        self.assertGreaterEqual(aud["control_count"], 20)

    def test_ssh_keys_workspaces_edge_rules_jobs_and_partner_branding(self):
        # 1. Personal SSH keys (add, list, reject invalid/CRLF/bad-b64, delete)
        code, bad_ssh = self.req("POST", "/v1/me/ssh-keys", {"name": "bad", "public_key": "not-an-ssh-key"})
        self.assertEqual(400, code, bad_ssh)
        code, crlf_ssh = self.req("POST", "/v1/me/ssh-keys", {
            "name": "crlf", "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData\rcommand=\"id\"",
        })
        self.assertEqual(400, code, crlf_ssh)
        code, bad_b64_ssh = self.req("POST", "/v1/me/ssh-keys", {
            "name": "badb64", "public_key": "ssh-ed25519 not$valid$base64!! alice@laptop",
        })
        self.assertEqual(400, code, bad_b64_ssh)

        code, added = self.req("POST", "/v1/me/ssh-keys", {
            "name": "laptop",
            "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForTestingOnly alice@laptop",
        })
        self.assertEqual(201, code, added)
        self.assertTrue(added["key"]["fingerprint"].startswith("SHA256:"))

        code, listed = self.req("GET", "/v1/me/ssh-keys")
        self.assertEqual(200, code, listed)
        self.assertEqual(1, len(listed["items"]))

        code, _ = self.req("DELETE", f"/v1/me/ssh-keys/{added['key']['id']}")
        self.assertEqual(200, code)

        # 2. Cloud Dev Workspace compiler
        code, ws = self.req("POST", "/v1/projects/acme/web/workspaces/compile", {
            "developer": "alice", "repo_url": "https://git.example.eu/acme/web.git", "size": "medium", "idle_timeout_minutes": 30,
        })
        self.assertEqual(200, code, ws)
        self.assertIn("kind: StatefulSet", ws["yaml"])

        # 3. Gateway Edge Rules compiler
        code, edge = self.req("POST", "/v1/projects/acme/web/edge-rules/compile", {
            "app_name": "storefront", "env": "preview", "ip_allowlist": ["198.51.100.0/24"],
            "rate_limit": {"average": 100, "burst": 200, "period": "1s"},
        })
        self.assertEqual(200, code, edge)
        self.assertIn("kind: Middleware", edge["yaml"])

        # 4. Scheduled CronJob + Alert compiler
        code, job = self.req("POST", "/v1/projects/acme/web/jobs/compile", {
            "app_name": "storefront", "job_name": "cleanup", "schedule": "0 3 * * *", "timezone": "Europe/Paris",
        })
        self.assertEqual(200, code, job)
        self.assertIn("kind: CronJob", job["yaml"])

        # 5. White-label Partner Branding compiler (WCAG AA + reseller margin)
        code, brand = self.req("POST", "/v1/partner/branding/compile", {
            "brandName": "Nordic Sovereign Cloud", "slug": "nordic-cloud", "domain": "cloud.nordic.example",
            "supportEmail": "noc@nordic.example", "primaryColor": "#1B4332", "accentColor": "#6A33A6",
            "marginPct": 25, "languages": ["en"],
        })
        self.assertEqual(200, code, brand)
        self.assertGreaterEqual(brand["contrast"]["primary"]["ratio"], 4.5)
        self.assertIn("#1B4332", brand["portalCss"])

    def test_env_clone_prod_guard_and_exec_jit_broker(self):
        # 1. GDPR-safe Env Clone: prod without anonymization SQL must fail with 400
        code, bad_clone = self.req("POST", "/v1/projects/acme/web/clones/plan", {
            "source_env": "prod", "clone_name": "bugfix-1", "ttl_days": 5,
        })
        self.assertEqual(400, code, bad_clone)

        code, ok_clone = self.req("POST", "/v1/projects/acme/web/clones/plan", {
            "source_env": "prod", "clone_name": "bugfix-1", "ttl_days": 5,
            "anonymize_sql_path": "sql/mask-pii.sql",
        })
        self.assertEqual(200, code, ok_clone)
        self.assertIn("apps-clone-web-bugfix-1", ok_clone["target_namespace"])

        # 2. Prod JIT Grant: self-approval refused (403); distinct grantee succeeds (201)
        code, self_jit = self.req("POST", "/v1/projects/acme/web/exec/jit-grant", {
            "grantee": "alice@example.com", "reason": "self test", "ttl_minutes": 30,
        })
        self.assertEqual(403, code, self_jit)

        code, jit = self.req("POST", "/v1/projects/acme/web/exec/jit-grant", {
            "grantee": "dev@example.com", "reason": "INC-99 debug", "ttl_minutes": 30,
        })
        self.assertEqual(201, code, jit)
        self.assertTrue(jit["grant"]["grant_id"].startswith("jit_"))

        # 3. Audited Exec Session: non-prod shell succeeds; prod shell without JIT refused (403)
        code, s_int = self.req("POST", "/v1/projects/acme/web/exec/session", {
            "action": "shell", "env": "int", "target": "web-api",
        })
        self.assertEqual(200, code, s_int)
        self.assertIn("swirl shell", s_int["cli"])

        code, s_prod_denied = self.req("POST", "/v1/projects/acme/web/exec/session", {
            "action": "shell", "env": "prod", "target": "web-api",
        })
        self.assertEqual(403, code, s_prod_denied)

    def test_console_ticket_observability_and_ai_gateway_policy(self):
        # 1. VM Console Ticket Broker (single-use SHA-256 ticket on running VM)
        code, vm = self.req("POST", "/v1/projects/acme/web/resources", {
            "kind": "vm", "name": "cvm-01", "size": "vm-standard-2", "region": "eu-west-1",
            "spec": {"confidentialVm": "amd-sev-snp"}, "reconcile": True,
        })
        self.assertEqual(202, code, vm)
        vm_id = vm["resource"]["id"]

        code, ticket = self.req("POST", f"/v1/projects/acme/web/resources/{vm_id}/console-session", {
            "protocol": "serial", "ttl_seconds": 300,
        })
        self.assertEqual(201, code, ticket)
        self.assertTrue(ticket["ticket"].startswith("swirl_con_"))
        self.assertEqual("serial", ticket["session"]["protocol"])

        # 2. Cluster Observability graceful fallback when Prometheus is unconfigured
        code, obs = self.req("GET", "/v1/observability/cluster")
        self.assertEqual(200, code, obs)
        self.assertFalse(obs["available"])

        # 3. AI Gateway Policy: local confidential OK, non-EU confidential refused (403), Annex III without owner refused (403)
        code, models = self.req("GET", "/v1/catalog/ai-models", token=None)
        local_id = models["models"][0]["id"]
        code, ok_ai = self.req("POST", "/v1/ai/gateway/simulate", {
            "project": "web", "model_id": local_id, "data_class": "confidential", "use_case": "code-assistant",
        })
        self.assertEqual(200, code, ok_ai)
        self.assertFalse(ok_ai["log_entry"]["prompt_content_logged"])
        self.assertEqual("true", ok_ai["response_headers"]["X-Swirl-AI-Generated"])

        code, bad_geo = self.req("POST", "/v1/ai/gateway/simulate", {
            "project": "web", "model_id": "external-non-eu-llm", "data_class": "confidential", "use_case": "summary",
        })
        self.assertEqual(403, code, bad_geo)

        code, bad_annex = self.req("POST", "/v1/ai/gateway/simulate", {
            "project": "web", "model_id": local_id, "data_class": "internal", "use_case": "recruitment",
        })
        self.assertEqual(403, code, bad_annex)

    def test_worm_backup_policy_and_ai_deploy_training_rag(self):
        # 1. WORM Object-Lock COMPLIANCE policy (rejects <30d; accepts 35d operational)
        code, bad_w = self.req("POST", "/v1/projects/acme/web/buckets/worm", {
            "bucket_name": "acme-backups", "retention_days": 7,
        })
        self.assertEqual(400, code, bad_w)

        code, ok_w = self.req("POST", "/v1/projects/acme/web/buckets/worm", {
            "bucket_name": "acme-backups", "retention_days": 35,
        })
        self.assertEqual(200, code, ok_w)
        self.assertEqual("COMPLIANCE", ok_w["object_lock"]["Rule"]["DefaultRetention"]["Mode"])

        # 2. Air-gapped vLLM model serving compiler
        code, models = self.req("GET", "/v1/catalog/ai-models", token=None)
        m = models["models"][0]
        qname = next(iter(m["quantizations"].keys()))
        code, dep = self.req("POST", "/v1/projects/acme/web/ai/deploy-model", {
            "model_id": m["id"], "quantization": qname, "air_gapped": True,
        })
        self.assertEqual(200, code, dep)
        self.assertGreaterEqual(len(dep["manifests"]), 1)

        # 3. Kueue GPU training manifests compiler
        code, trn = self.req("POST", "/v1/projects/acme/web/ai/training/compile", {
            "name": "lora-1", "base_model": m["id"], "dataset_uri": "s3://acme-ds/train/", "gpus": 2,
        })
        self.assertEqual(200, code, trn)
        self.assertIn("kind: ClusterQueue", trn["yaml"])

        # 4. ACL-enforced RAG simulation (engineering must NOT retrieve hr-admins doc)
        code, rag = self.req("POST", "/v1/projects/acme/web/ai/rag/simulate", {
            "caller_groups": ["engineering"], "query": "executive salary PostgreSQL PITR",
        })
        self.assertEqual(200, code, rag)
        self.assertTrue(all(h["doc_id"] != "hr-handbook" for h in rag["hits"]))
        self.assertIn("CREATE EXTENSION IF NOT EXISTS vector", rag["pgvector_ddl"])

    def test_oscal_export_app_importer_and_ci_runner_debug_ssh(self):
        # 1. NIST OSCAL 1.2.3 export
        code, osc = self.req("GET", "/v1/compliance/oscal")
        self.assertEqual(200, code, osc)
        self.assertEqual("OSCAL-1.2.3", osc["schema"])
        self.assertEqual(64, len(osc["packSha256"]))
        self.assertIn("controls", osc["catalog"])
        self.assertIn("results", osc["assessment-results"])

        # 2. App Importer (docker-compose -> swirl-app.yaml + Vault secrets + add-ons)
        code, imp = self.req("POST", "/v1/apps/import", {
            "format": "compose",
            "name": "shop",
            "content": "services:\n  web:\n    image: node:24\n    ports: ['3000:3000']\n    environment:\n      - DATABASE_URL=postgres://x\n  db:\n    image: postgres:17\n",
        })
        self.assertEqual(200, code, imp)
        self.assertIn("postgres", imp["mapped_addons"])
        self.assertIn("DATABASE_URL", imp["vault_secret_keys"])
        self.assertIn("name: shop", imp["swirl_app_yaml"])

        # 3. CI Runner runs-on label parser + audited debug SSH grant
        code, sizes = self.req("GET", "/v1/sizes", token=None)
        runner_size = sizes["sizes"]["runner"][0]["name"]
        code, parsed = self.req("POST", "/v1/projects/acme/web/runners/parse-label", {"label": f"{runner_size}-arm64"})
        self.assertEqual(200, code, parsed)
        self.assertEqual("arm64", parsed["arch"])

        code, rn = self.req("POST", "/v1/projects/acme/web/resources", {
            "kind": "runner", "name": "ci-01", "size": runner_size, "region": "eu-west-1", "reconcile": True,
        })
        self.assertEqual(202, code, rn)
        code, dbg = self.req("POST", f"/v1/projects/acme/web/runners/{rn['resource']['id']}/debug-ssh", {"ttl_minutes": 30})
        self.assertEqual(201, code, dbg)
        self.assertTrue(dbg["grant"]["session_id"].startswith("ssh_"))

    def test_kamaji_oidc_kubeconfig_jml_and_ssh_ca(self):
        # 1. Managed Kubernetes (Kamaji) zero-static-cert OIDC kubeconfig
        code, sizes = self.req("GET", "/v1/sizes", token=None)
        k8s_size = sizes["sizes"]["kubernetes"][0]["name"]
        code, k8s = self.req("POST", "/v1/projects/acme/web/resources", {
            "kind": "kubernetes", "name": "prod-k8s", "size": k8s_size, "region": "eu-west-1", "reconcile": True,
        })
        self.assertEqual(202, code, k8s)
        code, kc = self.req("GET", f"/v1/projects/acme/web/resources/{k8s['resource']['id']}/kubeconfig")
        self.assertEqual(200, code, kc)
        self.assertFalse(kc["static_admin_certs"])
        self.assertIn("oidc-login", kc["kubeconfig_yaml"])

        # 2. Working-day <=8h OpenSSH CA validator (rejects >8h TTL, root without override, and group spoofing)
        code, bad_ca = self.req("POST", "/v1/me/ssh-ca/validate", {"principals": ["root"], "ttl_seconds": 3600})
        self.assertEqual(400, code, bad_ca)
        code, ok_ca = self.req("POST", "/v1/me/ssh-ca/validate", {"principals": ["ubuntu"], "ttl_seconds": 28800})
        self.assertEqual(200, code, ok_ca)
        self.assertIn("ssh-client-signer/sign", ok_ca["vault_cli"])
        # Viewer/developer cannot spoof platform-admins group via request body
        code, spoof_ca = self.req(
            "POST", "/v1/me/ssh-ca/validate",
            {"principals": ["ubuntu"], "ttl_seconds": 3600, "groups": ["platform-admins"]},
            token="viewer-tok",
        )
        self.assertEqual(400, code, spoof_ca)

        # Project-scoped API key cannot read cluster-wide /v1/drift/status or invoke shell exec with read-only allowed_actions
        code, ro_key = self.req("POST", "/v1/projects/acme/web/keys", {
            "name": "ro-ci", "role": "developer", "allowed_actions": ["resource.list"],
        })
        self.assertEqual(201, code, ro_key)
        ro_tok = ro_key["token"]
        code, drift_denied = self.req("GET", "/v1/drift/status", token=ro_tok)
        self.assertEqual(403, code, drift_denied)
        code, shell_denied = self.req("POST", "/v1/projects/acme/web/exec/session", {
            "action": "shell", "env": "int", "target": "web-0",
        }, token=ro_tok)
        self.assertEqual(403, code, shell_denied)

        # 3. Joiner / Mover / Leaver (JML) ISO 27001 A.5.18 planner
        code, j_plan = self.req("POST", "/v1/orgs/acme/jml/plan", {
            "event": "joiner", "employee_id": "E1", "email": "claire@example.eu", "role": "engineer",
        })
        self.assertEqual(200, code, j_plan)
        self.assertEqual(64, len(j_plan["record_sha256"]))

        code, l_bad = self.req("POST", "/v1/orgs/acme/jml/plan", {
            "event": "leaver", "employee_id": "E1", "email": "claire@example.eu", "owned_projects": ["web"],
        })
        self.assertEqual(400, code, l_bad)

    def test_s3_presign_and_tenant_alert_thresholds(self):
        # 1. SigV4 presigned URL minter
        code, ps = self.req("POST", "/v1/projects/acme/web/buckets/presign", {
            "bucket_name": "acme-assets", "object_key": "docs/a.pdf",
            "access_key_id": "SWIRL1234567890AB", "secret_access_key": "super-secret-signing-key",
            "method": "GET", "expires_seconds": 900,
        })
        self.assertEqual(200, code, ps)
        self.assertIn("X-Amz-Signature=", ps["url"])

        # Reject > 7 days expiry
        code, bad_ps = self.req("POST", "/v1/projects/acme/web/buckets/presign", {
            "bucket_name": "acme-assets", "object_key": "docs/a.pdf",
            "access_key_id": "SWIRL1234567890AB", "secret_access_key": "super-secret-signing-key",
            "expires_seconds": 999999,
        })
        self.assertEqual(400, code, bad_ps)

        # 2. Tenant-scoped PrometheusRule alert thresholds compiler
        code, al = self.req("POST", "/v1/projects/acme/web/alerts/compile", {
            "thresholds": {"vm_cpu_steal_ratio": 0.15, "volume_used_ratio": 0.80, "postgres_lag_seconds": 45},
        })
        self.assertEqual(200, code, al)
        self.assertIn("kind: PrometheusRule", al["yaml"])
        self.assertIn('namespace="tenant-acme-web"', al["yaml"])

        # Foreign namespace custom PromQL must be refused
        code, bad_al = self.req("POST", "/v1/projects/acme/web/alerts/compile", {
            "custom_rules": [{"alert": "Leak", "expr": 'up{namespace="infra"} == 0'}],
        })
        self.assertEqual(400, code, bad_al)

    def test_shared_rwx_volumes_and_sovereign_marketplace_install(self):
        # 1. Shared RWX file volume claim compiler
        code, rwx = self.req("POST", "/v1/projects/acme/web/volumes/shared-rwx", {
            "name": "cms-media", "size_gib": 30, "storage_class": "longhorn-rwx",
        })
        self.assertEqual(200, code, rwx)
        self.assertEqual("ReadWriteMany", rwx["pvc"]["spec"]["accessModes"][0])
        self.assertIn("kind: PersistentVolumeClaim", rwx["yaml"])

        code, bad_rwx = self.req("POST", "/v1/projects/acme/web/volumes/shared-rwx", {
            "name": "cms-media", "size_gib": 30, "storage_class": "local-path",
        })
        self.assertEqual(400, code, bad_rwx)

        # 2. Sovereign Marketplace catalogue & signed 1-click install plan
        code, mkt = self.req("GET", "/v1/catalog/marketplace-apps")
        self.assertEqual(200, code, mkt)
        self.assertGreaterEqual(mkt["count"], 8)

        code, plan = self.req("POST", "/v1/projects/acme/web/marketplace/install-plan", {
            "app_id": "grist", "release_name": "grist-web",
        })
        self.assertEqual(200, code, plan)
        self.assertIn("hostUsers: false", plan["yaml"])
        self.assertIn("kind: ExternalSecret", plan["yaml"])
        self.assertIn("kind: AddonClaim", plan["yaml"])

        code, missing = self.req("POST", "/v1/projects/acme/web/marketplace/install-plan", {
            "app_id": "nonexistent-app",
        })
        self.assertEqual(404, code, missing)

    def test_deployment_timeline_rollback_waves_and_ephemeral_previews(self):
        # 1. Record signed deployment & trigger 1-click rollback + non-prod sleep guard
        code, d1 = self.req("POST", "/v1/projects/acme/web/deployments", {
            "app_name": "orders-api", "env": "dev", "git_sha": "abc1234",
        })
        self.assertEqual(201, code, d1)
        self.assertEqual(1, d1["deployment"]["revision"])

        code, rb = self.req("POST", f"/v1/projects/acme/web/deployments/{d1['deployment']['id']}/rollback", {})
        self.assertEqual(201, code, rb)
        self.assertEqual("rolled_back", rb["deployment"]["state"])

        code, slp = self.req("POST", f"/v1/projects/acme/web/deployments/{d1['deployment']['id']}/action", {"action": "sleep"})
        self.assertEqual(200, code, slp)
        self.assertEqual("sleeping", slp["deployment"]["state"])

        # Prod sleep must be refused; developer cannot roll back prod (403)
        code, dp = self.req("POST", "/v1/projects/acme/web/deployments", {"app_name": "orders-api", "env": "prod", "git_sha": "def5678"})
        self.assertEqual(201, code, dp)
        code, bad_slp = self.req("POST", f"/v1/projects/acme/web/deployments/{dp['deployment']['id']}/action", {"action": "sleep"})
        self.assertEqual(400, code, bad_slp)
        dev_rb_key = self.plane.create_api_key(
            org_id="acme", project_id="web", name="dev-rb", role="developer",
            actor="alice@example.com", actor_role="owner",
        )["token"]
        code, dev_prod_rb = self.req(
            "POST", f"/v1/projects/acme/web/deployments/{dp['deployment']['id']}/rollback", {}, token=dev_rb_key,
        )
        self.assertEqual(403, code, dev_prod_rb)
        # Developer CAN roll back dev deployment
        code, dev_ok_rb = self.req(
            "POST", f"/v1/projects/acme/web/deployments/{d1['deployment']['id']}/rollback", {}, token=dev_rb_key,
        )
        self.assertEqual(201, code, dev_ok_rb)

        # 2. Staged Argo CD sync-wave DAG planner
        code, w = self.req("POST", "/v1/projects/acme/web/deployments/plan-waves", {
            "services": [
                {"name": "pg", "stage": "data"},
                {"name": "api", "stage": "backends", "depends_on": ["pg"]},
            ],
        })
        self.assertEqual(200, code, w)
        self.assertEqual("0", w["plan"]["argocd_sync_waves"]["pg"])
        self.assertEqual("1", w["plan"]["argocd_sync_waves"]["api"])

        # 3. Ephemeral MR previews
        code, prv = self.req("POST", "/v1/projects/acme/web/previews", {
            "app_name": "web-ui", "mr_number": 77, "branch": "feat/hero", "ttl_hours": 24,
        })
        self.assertEqual(201, code, prv)
        self.assertIn("mr-77", prv["preview"]["preview_url"])

        code, dl = self.req("DELETE", f"/v1/projects/acme/web/previews/{prv['preview']['id']}")
        self.assertEqual(200, code, dl)

    def test_oscal_ssp_and_external_compliance_connectors(self):
        code, pack = self.req("GET", "/v1/compliance/oscal")
        self.assertEqual(200, code, pack)
        self.assertIn("system-security-plan", pack)
        self.assertGreaterEqual(len(pack["system-security-plan"]["control-implementation"]["implemented-requirements"]), 27)

        for tgt in ("vanta", "drata", "copla"):
            code, payload = self.req("GET", f"/v1/compliance/connector?target={tgt}")
            self.assertEqual(200, code, payload)
            self.assertEqual(tgt, payload["connector"])
            self.assertEqual(64, len(payload["payloadSha256"]))
            self.assertGreaterEqual(payload["total_controls"], 27)

        code, bad = self.req("GET", "/v1/compliance/connector?target=invalid")
        self.assertEqual(400, code, bad)

    def test_platform_module_catalog_api(self):
        code, cat = self.req("GET", "/v1/catalog/modules", token=None)
        self.assertEqual(200, code, cat)
        self.assertGreaterEqual(cat["count"], 36)
        self.assertGreaterEqual(cat["summary"]["optInModules"], 33)

        code, filtered = self.req("GET", "/v1/catalog/modules?category=workplace&q=bookstack", token=None)
        self.assertEqual(200, code, filtered)
        self.assertEqual([m["slug"] for m in filtered["modules"]], ["bookstack"])

        code, plan = self.req("POST", "/v1/catalog/modules/plan-install", {
            "module": "collabora",
            "installed": ["postgresql"],
            "available_ram_mib": 4096,
        })
        self.assertEqual(200, code, plan)
        self.assertEqual(plan["plan"]["installOrder"], ["valkey", "nextcloud", "collabora"])
        self.assertIn("--set office.collabora.enabled=true", plan["plan"]["helmCommand"])

        code, low_ram = self.req("POST", "/v1/catalog/modules/plan-install", {
            "module": "collabora",
            "installed": [],
            "available_ram_mib": 256,
        })
        self.assertEqual(400, code, low_ram)

        code, blocked_un = self.req("POST", "/v1/catalog/modules/plan-uninstall", {
            "module": "nextcloud",
            "installed": ["nextcloud", "collabora"],
            "data_retention": "retain-pvc",
        })
        self.assertEqual(400, code, blocked_un)

        code, ok_un = self.req("POST", "/v1/catalog/modules/plan-uninstall", {
            "module": "collabora",
            "installed": ["nextcloud", "collabora"],
            "data_retention": "snapshot-then-purge",
        })
        self.assertEqual(200, code, ok_un)
        self.assertIn("take-final-snapshot:collabora", ok_un["plan"]["steps"])

    def test_no_duplicate_dict_keys_in_api_and_verifier(self):
        import ast

        for rel in ("scripts/cloud-api.py", "scripts/verify-live-console.py"):
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"), filename=rel)
            dups = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Dict):
                    seen = set()
                    for k in node.keys:
                        if isinstance(k, ast.Constant) and isinstance(k.value, (str, int)):
                            if k.value in seen:
                                dups.append(f"{rel}:{k.lineno}:{k.value!r}")
                            seen.add(k.value)
            self.assertEqual([], dups, f"Duplicate dict keys detected in {rel}: {dups[:10]}")

    def test_project_scoped_admin_key_blocked_from_org_governance_mutations(self):
        proj_admin = self.plane.create_api_key(
            org_id="acme", project_id="web", name="web-adm", role="admin",
            actor="alice@example.com", actor_role="owner",
        )["token"]

        # Create a support grant with platform admin first so we can test approve/revoke denial
        code, created = self.req("POST", "/v1/orgs/acme/support-access", {
            "vendor_engineer": "vendor@example.eu", "ticket_ref": "SUP-1", "scope": "read-only-diagnostics", "ttl_minutes": 60,
        })
        self.assertEqual(201, code, created)
        gid = created["grant"]["id"]

        for method, path, body in (
            ("POST", "/v1/orgs/acme/support-access", {"vendor_engineer": "v@e.eu", "ticket_ref": "T-1", "scope": "read-only-diagnostics"}),
            ("POST", f"/v1/orgs/acme/support-access/{gid}/approve", {"namespace": "apps-int"}),
            ("POST", f"/v1/orgs/acme/support-access/{gid}/revoke", {}),
            ("PUT", "/v1/orgs/acme/hyok", {"provider_type": "vault-transit", "kms_endpoint": "https://kms.example.eu", "key_ref": "k1"}),
            ("POST", "/v1/orgs/acme/hyok/withdraw", {"reason": "unauth"}),
            ("POST", "/v1/orgs/acme/hyok/restore", {"reason": "unauth"}),
            ("POST", "/v1/orgs/acme/auditor-room/tokens", {"label": "ext", "auditor_email": "aud@example.eu"}),
            ("DELETE", "/v1/orgs/acme/auditor-room/tokens/tok-1", None),
            ("POST", "/v1/orgs/acme/auditor-room/qa/qa-1/answer", {"answer": "nope"}),
            ("PUT", "/v1/orgs/acme/policy", {"monthly_ceiling_eur": 99999.0}),
        ):
            c, resp = self.req(method, path, body, token=proj_admin)
            self.assertEqual(403, c, f"Expected 403 for project-scoped admin on {method} {path}, got {c}: {resp}")

    def test_rate_limiter_evicts_stale_keys_and_throttles_public_token_endpoints(self):
        rl = cloud_api.RateLimiter(max_requests=2, window_seconds=10.0, max_keys=16)
        for i in range(25):
            ok, _ = rl.allow(f"actor-{i}", now=float(i))
            self.assertTrue(ok)
        self.assertLessEqual(len(rl._hits), 16)

        tight = cloud_api.RateLimiter(max_requests=2, window_seconds=60.0)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), cloud_api.make_handler(self.plane, self.tokens, rate_limiter=tight))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            codes = []
            for _ in range(3):
                r = Request(f"http://127.0.0.1:{srv.server_port}/v1/auditor-portal/invalid-tok", method="GET")
                try:
                    with urlopen(r, timeout=5) as resp:
                        codes.append(resp.status)
                except HTTPError as exc:
                    with exc:
                        codes.append(exc.code)
                        exc.read()
            self.assertEqual(codes, [401, 401, 429])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_api_key_minting_blocks_role_escalation_and_scope_widening(self):
        # Admin cannot mint an owner-role API key
        code, resp = self.req("POST", "/v1/projects/acme/web/keys", {"name": "esc", "role": "owner"})
        self.assertEqual(403, code, resp)

        # Restricted admin key (only api_key.create) cannot mint unrestricted key or widen allowed_actions
        narrow = self.plane.create_api_key(
            org_id="acme", project_id="web", name="narrow-adm", role="admin",
            allowed_actions={"api_key.create"}, actor="alice@example.com", actor_role="admin",
        )["token"]
        code, wide1 = self.req(
            "POST", "/v1/projects/acme/web/keys", {"name": "wide", "role": "developer"}, token=narrow,
        )
        self.assertEqual(403, code, wide1)
        code, wide2 = self.req(
            "POST", "/v1/projects/acme/web/keys",
            {"name": "wide2", "role": "developer", "allowed_actions": ["resource.create"]},
            token=narrow,
        )
        self.assertEqual(403, code, wide2)
        # Restricted admin key also cannot set quotas (outside its allowed_actions)
        code, q_deny = self.req("PUT", "/v1/projects/acme/web/quotas", {"vcpu": 32}, token=narrow)
        self.assertEqual(403, code, q_deny)
        # Negative quota rejected (400)
        code, q_neg = self.req("PUT", "/v1/projects/acme/web/quotas", {"vcpu": -5})
        self.assertEqual(400, code, q_neg)

        # Stuck jobs in /operations must be strictly scoped to the queried org/project (no cross-tenant leak)
        other_res, other_job = self.plane.create_resource(
            org_id="victim", project_id="prod", kind="volume", name="secret-vol", size="vol-replicated-20",
            actor="alice@example.com", role="admin",
        )
        self.plane.conn.execute("UPDATE durable_jobs SET status='failed', last_error='victim-internal-err' WHERE id=?", (other_job["id"],))
        self.plane.conn.commit()
        code, ops = self.req("GET", "/v1/projects/acme/web/operations")
        self.assertEqual(200, code, ops)
        self.assertEqual([], [j for j in ops["stuck"] if j["resource_id"] == other_res["id"]])

        # Project-scoped admin key cannot trigger platform-wide drift sweep (403)
        proj_admin = self.plane.create_api_key(
            org_id="acme", project_id="web", name="adm-drift", role="admin",
            actor="alice@example.com", actor_role="owner",
        )["token"]
        code, dr_deny = self.req("POST", "/v1/projects/acme/web/drift", {}, token=proj_admin)
        self.assertEqual(403, code, dr_deny)

    def test_prod_exec_session_rejects_forged_or_tampered_jit_grant(self):
        dev_key = self.plane.create_api_key(
            org_id="acme", project_id="web", name="dev-exec", role="developer",
            actor="alice@example.com", actor_role="owner",
        )["token"]

        # 1. Completely forged client-supplied JIT grant must be refused (403)
        code, forged = self.req("POST", "/v1/projects/acme/web/exec/session", {
            "action": "shell",
            "env": "prod",
            "target": "web-api",
            "jit_grant": {
                "grant_id": "jit_forged_1234",
                "grantee": "key:dev-exec",
                "approver": "alice@example.com",
                "project": "web",
                "env": "prod",
                "expires_at": "2099-01-01T00:00:00Z",
            },
        }, token=dev_key)
        self.assertEqual(403, code, forged)

        # 2. Issue a genuine grant for a DIFFERENT grantee; tampering grantee in request body must fail (403)
        code, g_other = self.req("POST", "/v1/projects/acme/web/exec/jit-grant", {
            "grantee": "someone-else@example.eu", "reason": "INC-100", "ttl_minutes": 30,
        })
        self.assertEqual(201, code, g_other)
        tampered = dict(g_other["grant"], grantee="key:dev-exec")
        code, tamp_res = self.req("POST", "/v1/projects/acme/web/exec/session", {
            "action": "shell", "env": "prod", "target": "web-api", "jit_grant": tampered,
        }, token=dev_key)
        self.assertEqual(403, code, tamp_res)

        # 3. Genuine server-issued grant for key:dev-exec succeeds (200)
        code, g_real = self.req("POST", "/v1/projects/acme/web/exec/jit-grant", {
            "grantee": "key:dev-exec", "reason": "INC-101", "ttl_minutes": 30,
        })
        self.assertEqual(201, code, g_real)
        code, ok_sess = self.req("POST", "/v1/projects/acme/web/exec/session", {
            "action": "shell", "env": "prod", "target": "web-api", "jit_grant": g_real["grant"],
        }, token=dev_key)
        self.assertEqual(200, code, ok_sess)
        self.assertEqual("shell", ok_sess["session"]["action"])

    def test_scoped_readonly_developer_key_cannot_bypass_allowed_actions(self):
        # Create one resource so read endpoints (GET /resources/{id}, /manifests, /tofu) are genuinely tested
        code, sizes = self.req("GET", "/v1/sizes", token=None)
        vm_size = sizes["sizes"]["vm"][0]["name"]
        code, created = self.req("POST", "/v1/projects/acme/web/resources", {
            "kind": "vm", "name": "ro-target-vm", "size": vm_size, "region": "eu-west-1",
        })
        self.assertEqual(202, code, created)
        res_id = created["resource"]["id"]

        ro_dev = self.plane.create_api_key(
            org_id="acme", project_id="web", name="ro-dev", role="developer",
            allowed_actions={"resource.list"}, actor="alice@example.com", actor_role="owner",
        )["token"]

        for method, path, body in (
            ("GET", "/v1/hosts", None),
            ("GET", f"/v1/projects/acme/web/resources/{res_id}", None),
            ("GET", f"/v1/projects/acme/web/resources/{res_id}/manifests", None),
            ("GET", f"/v1/projects/acme/web/resources/{res_id}/tofu", None),
            ("GET", f"/v1/projects/acme/web/manifests/{res_id}", None),
            ("GET", "/v1/projects/acme/web/metering", None),
            ("GET", "/v1/projects/acme/web/events", None),
            ("PUT", "/v1/projects/acme/web/freeze", {"env": "prod", "frozen": True}),
            ("POST", "/v1/projects/acme/web/drains", {"name": "siem", "drain_type": "otlp-http", "endpoint_url": "https://otlp.eu.example/v1/logs", "allowed_egress_hosts": ["otlp.eu.example"]}),
            ("POST", "/v1/projects/acme/web/snapshots", {"resource_id": "vol_1", "name": "s1"}),
            ("POST", "/v1/projects/acme/web/snapshots/snp_1/restore", {"name": "restored"}),
            ("POST", "/v1/projects/acme/web/peerings", {"source_network_id": "n1", "target_network_id": "n2"}),
            ("POST", "/v1/projects/acme/web/approvals", {"kind": "vm", "name": "v1", "size": "vm-standard-2"}),
            ("POST", "/v1/projects/acme/web/buckets/keys", {"bucket_name": "b1"}),
            ("POST", "/v1/projects/acme/web/buckets/keys/bk_1/revoke", {}),
            ("POST", "/v1/projects/acme/web/config", {"scope": "project", "key": "LOG_LEVEL", "value": "info"}),
            ("DELETE", "/v1/projects/acme/web/config/cfg_1", None),
            ("POST", "/v1/projects/acme/web/webhooks", {"name": "w1", "url": "https://hooks.example.eu/a", "secret": "strong-secret-12345"}),
            ("DELETE", "/v1/projects/acme/web/webhooks/whk_1", None),
            ("POST", "/v1/projects/acme/web/runners/run_1/debug-ssh", {"ttl_minutes": 15}),
            ("POST", "/v1/projects/acme/web/deployments", {"app_name": "api", "env": "dev", "git_sha": "abc"}),
            ("POST", "/v1/projects/acme/web/deployments/dep_1/rollback", {}),
            ("POST", "/v1/projects/acme/web/deployments/dep_1/action", {"action": "restart"}),
            ("POST", "/v1/projects/acme/web/previews", {"app_name": "api", "mr_number": 5, "branch": "feat/a"}),
            ("DELETE", "/v1/projects/acme/web/previews/prv_1", None),
        ):
            code, resp = self.req(method, path, body, token=ro_dev)
            self.assertEqual(403, code, f"Expected 403 for allowed_actions={{resource.list}} on {method} {path}, got {code}: {resp}")

    def test_scoped_readonly_platform_admin_token_cannot_bypass_allowed_actions(self):
        # Platform-wide admin token restricted to allowed_actions=["host.list"] can list hosts
        code, resp = self.req("GET", "/v1/hosts", token="ro-platform-admin-tok")
        self.assertEqual(200, code, resp)

        # ...but must get 403 on every platform/org/live mutation and unauthorized read
        for method, path, body in (
            ("POST", "/v1/hosts", {"name": "hv-bad", "total_vcpu": 32, "total_memory_mib": 65536, "total_disk_gib": 500}),
            ("POST", "/v1/hosts/host_1/drain", {}),
            ("POST", "/v1/hosts/host_1/retire", {}),
            ("PUT", "/v1/orgs/acme/policy", {"monthly_ceiling_eur": 999}),
            ("POST", "/v1/orgs/acme/suspend", {"reason": "test"}),
            ("POST", "/v1/orgs/acme/unsuspend", {}),
            ("POST", "/v1/orgs/acme/data-act/exit-bundle", {}),
            ("GET", "/v1/orgs/acme/support-access", None),
            ("POST", "/v1/orgs/acme/support-access", {"vendor_engineer": "eng@vendor.eu", "ticket_ref": "T-1", "scope": "cluster-logs-readonly"}),
            ("POST", "/v1/orgs/acme/support-access/sup_1/approve", {}),
            ("POST", "/v1/orgs/acme/support-access/sup_1/revoke", {}),
            ("GET", "/v1/orgs/acme/hyok", None),
            ("PUT", "/v1/orgs/acme/hyok", {"provider_type": "aws-kms-eu", "kms_endpoint": "https://kms.eu-west-3.example", "key_ref": "k1"}),
            ("POST", "/v1/orgs/acme/hyok/withdraw", {"reason": "test"}),
            ("POST", "/v1/orgs/acme/auditor-room/tokens", {"label": "iso", "auditor_email": "aud@firm.eu"}),
            ("DELETE", "/v1/orgs/acme/auditor-room/tokens/tok_1", None),
            ("POST", "/v1/orgs/acme/auditor-room/qa/qa_1/answer", {"answer": "done"}),
            ("PUT", "/v1/pricing/rate-card", {"currency": "EUR", "overrides": {}}),
            ("DELETE", "/v1/pricing/rate-card", None),
            ("PUT", "/v1/partner/branding/apply", {"slug": "acme", "brandName": "Acme", "primaryColor": "#6a33a6", "accentColor": "#e8650f", "portalDomain": "cloud.acme.eu"}),
            ("DELETE", "/v1/partner/branding/apply", None),
            ("POST", "/v1/fleet/enroll", {"installation_id": "inst-1", "partner_id": "partner-1"}),
            ("POST", "/v1/me/ssh-keys", {"name": "k1", "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey user@host"}),
            ("DELETE", "/v1/me/ssh-keys/key_1", None),
            ("POST", "/v1/live/argocd/sync-outofsync", {}),
            ("POST", "/v1/live/alerts/silences", {"matchers": [{"name": "alertname", "value": "Test"}], "duration_minutes": 10, "comment": "x"}),
            ("DELETE", "/v1/live/pods/apps-int/demo-pod", None),
        ):
            code, resp = self.req(method, path, body, token="ro-platform-admin-tok")
            self.assertEqual(403, code, f"Expected 403 for ro-platform-admin-tok on {method} {path}, got {code}: {resp}")

    def test_every_static_console_js_api_path_exists_in_cloud_api(self):
        import re as _re

        js_src_dir = ROOT / "scripts/lib/console/src"
        if js_src_dir.is_dir():
            js_src = "".join(p.read_text(encoding="utf-8") for p in sorted(js_src_dir.glob("*.js")))
        else:
            js_src = (ROOT / "scripts/lib/console/console.js").read_text(encoding="utf-8")
        api_parts = [(ROOT / "scripts/cloud-api.py").read_text(encoding="utf-8")]
        api_pkg_dir = ROOT / "scripts/lib/cloud_api"
        if api_pkg_dir.is_dir():
            for py_f in sorted(api_pkg_dir.glob("*.py")):
                api_parts.append(py_f.read_text(encoding="utf-8"))
        api_src = "\n".join(api_parts)

        static_routes = set()
        for m in _re.finditer(r'"(/v1/[^"]+)"\s*:\s*(?:\{|\(|")', api_src):
            p = m.group(1)
            if "{" not in p:
                static_routes.add(p)
        for m in _re.finditer(r'parsed\.path\s*==\s*"(/v1/[^"]+)"', api_src):
            static_routes.add(m.group(1))
        for m in _re.finditer(r'parsed\.path\s+in\s*\(([^)]+)\)', api_src):
            for p in _re.findall(r'"(/v1/[^"]+)"', m.group(1)):
                static_routes.add(p)

        # Known parameterized prefixes that accept static kind suffixes (e.g. /v1/live/apply/{kind})
        param_prefixes = ("/v1/live/apply/",)

        missing = []
        for lineno, line in enumerate(js_src.splitlines(), 1):
            for m in _re.finditer(r'["\'](/v1/[A-Za-z0-9_./-]+)(?:\?[^"\']*)?["\']', line):
                path = m.group(1)
                if path.endswith("/"):
                    continue
                if path in static_routes or any(path.startswith(pfx) for pfx in param_prefixes):
                    continue
                missing.append(f"L{lineno}: {path}")
        self.assertEqual([], missing, f"Broken static /v1/ endpoints in console.js: {missing}")

    def test_no_duplicate_function_definitions_in_scripts_or_console(self):
        import ast as _ast
        import re as _re

        py_dups = []
        py_files = sorted(
            list((ROOT / "scripts").glob("*.py"))
            + list((ROOT / "scripts/lib").rglob("*.py"))
        )
        for path in py_files:
            rel = path.relative_to(ROOT)
            tree = _ast.parse(path.read_text(encoding="utf-8"), filename=str(rel))
            seen_mod = {}
            for node in tree.body:
                if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                    if node.name in seen_mod:
                        py_dups.append(f"{rel}:{node.name} (L{seen_mod[node.name]}, L{node.lineno})")
                    seen_mod[node.name] = node.lineno
                elif isinstance(node, _ast.ClassDef):
                    seen_cls = {}
                    for member in node.body:
                        if isinstance(member, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                            if member.name in seen_cls:
                                py_dups.append(
                                    f"{rel}::{node.name}.{member.name} (L{seen_cls[member.name]}, L{member.lineno})"
                                )
                            seen_cls[member.name] = member.lineno
        self.assertEqual([], py_dups, f"Shadowed duplicate Python definitions: {py_dups}")

        js_dups = []
        seen_js = {}
        for path in sorted((ROOT / "scripts/lib/console/src").glob("*.js")):
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                m = _re.match(r"^(?:async\s+)?function\s+([A-Za-z0-9_$]+)\s*\(", line)
                if m:
                    fn = m.group(1)
                    if fn in seen_js:
                        js_dups.append(f"{fn} ({seen_js[fn]}, {path.name}:{lineno})")
                    seen_js[fn] = f"{path.name}:{lineno}"
        self.assertEqual([], js_dups, f"Shadowed duplicate Console JS definitions: {js_dups}")

    def test_all_diagnostics_hub_modals_render_without_runtime_errors(self):
        import shutil as _shutil
        import subprocess as _subprocess

        if not _shutil.which("node"):
            self.skipTest("node not installed")
        js_probe = r"""
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const srcDir = path.join(process.cwd(), "scripts/lib/console/src");
const code = fs.readdirSync(srcDir).filter((f) => f.endsWith(".js")).sort()
  .map((f) => fs.readFileSync(path.join(srcDir, f), "utf8")).join("\n");
class MockNode {
  constructor(tag) {
    this.tagName = (tag || "div").toUpperCase();
    this.style = {}; this.dataset = {}; this.className = "";
    this.children = []; this.childNodes = this.children; this.listeners = {}; this.isConnected = true;
    this.value = ""; this.textContent = ""; this.attributes = {};
    this.classList = { add() {}, remove() {}, toggle() {}, contains() { return false; } };
  }
  setAttribute(k, v) { this.attributes[k] = v; }
  getAttribute(k) { return this.attributes[k]; }
  appendChild(c) { if (c) { this.children.push(c); c.parentNode = this; } return c; }
  insertBefore(c) { this.children.unshift(c); return c; }
  remove() {}
  addEventListener(ev, fn) { this.listeners[ev] = fn; }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  click() {} focus() {} select() {}
}
const sandbox = {
  console, Node: MockNode, Proxy,
  addEventListener: () => {}, removeEventListener: () => {},
  setTimeout: () => 0, clearTimeout: () => {}, setInterval: () => 0, clearInterval: () => {},
  Date, Math, JSON, Object, Array, String, Number, Boolean, RegExp, Map, Set, Promise, Error,
  encodeURIComponent, decodeURIComponent, URLSearchParams,
  navigator: { clipboard: { writeText: async () => {} } },
  localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  location: { href: "https://console.example.test/", origin: "https://console.example.test", pathname: "/", search: "", hash: "" },
  history: { replaceState() {}, pushState() {} },
  document: {
    documentElement: new MockNode("html"),
    createElement: (tag) => new MockNode(tag),
    createElementNS: (_ns, tag) => new MockNode(tag),
    createTextNode: (t) => { const n = new MockNode("#text"); n.textContent = String(t); return n; },
    getElementById: () => new MockNode("div"),
    querySelector: () => new MockNode("div"),
    querySelectorAll: () => [],
    addEventListener: () => {},
    body: new MockNode("body"),
  },
  fetch: async () => ({ ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => ({ available: true, summary: {} }), text: async () => "{}" }),
};
sandbox.window = sandbox; sandbox.globalThis = sandbox;
const ctx = vm.createContext(sandbox);
vm.runInContext(code.replace(/boot\(\);\s*$/, "\n"), ctx);
vm.runInContext(`(async () => {
  const errs = [];
  let cur = "";
  state.me = { actor: "admin@swirlit.dev", role: "admin", live_k8s: true, live_gitlab: true, live_keycloak: true, live_vault: true };
  state.org = "swirl"; state.project = "default";
  state.directory = [{ org_id: "swirl", name: "Swirl", projects: [{ project_id: "default", name: "Default" }] }];
  state.sizes = { vm: [], postgres: [], valkey: [], kubernetes: [], bucket: [], network: [], loadbalancer: [], firewall: [], volume: [], public_ip: [] };
  state.regions = { "eu-west-1": { name: "EU West", country: "FR", zones: ["a"] } };
  state.images = {}; state.resources = []; state.deletedResources = []; state.approvals = [];
  state.docsSections = []; state.docsArticles = []; state.sshKeys = [];
  apiRequest = async () => ({
    available: true, summary: {}, items: [], applications: [], deployments: [], statefulSets: [], daemonSets: [],
    pods: [], nodes: [], groups: [], users: [], roles: [], projects: [], pipelines: [], domains: [], namespaces: [],
    articles: [], sections: [], controls: [], sizes: {}, modules: [], alerts: [], silences: [], rules: [], checks: [],
    metrics: {}, series: [], filesystems: [], nvmeDrives: [], thermals: {}, policies: [], namespaceSummary: [],
    ingresses: [], certificates: [], services: [], cronJobs: [], images: [], backups: [], snapshots: [], pvcs: [],
    volumes: [], events: [], configMaps: [], families: [], workloads: [], hosts: [], endpoints: [], entries: [],
    invoices: [], recommendations: [], channels: [], webhooks: [], jobs: [], releases: [], packs: [],
  });
  const __origErr = renderActionableError;
  renderActionableError = (e) => { errs.push("RENDER " + cur + ": " + (e && e.name) + ": " + (e && e.message)); return __origErr(e); };
  for (const item of DIAGNOSTICS_HUB_CATALOG) {
    cur = item.title + " (" + (item.run && item.run.name) + ")";
    try {
      const r = item.run();
      if (r && typeof r.then === "function") await r.catch((e) => errs.push("ASYNC " + cur + ": " + e.name + ": " + e.message));
      await Promise.resolve(); await Promise.resolve();
    } catch (e) { errs.push("SYNC " + cur + ": " + e.name + ": " + e.message); }
  }
  const viewNames = [
    "overview", "live-cluster", "live-iam", "directory", "resources", "topology", "firewalls", "vpn",
    "storage-drains", "vmware", "org-exit", "snapshots", "peerings", "hosts", "apps", "config-webhooks",
    "dev-studio", "ai-hub", "finops", "approvals", "keys", "compliance", "security-trust", "partner",
    "audit", "transparency", "regions", "docs", "recycle",
  ];
  for (const v of viewNames) {
    cur = "view:" + v; state.view = v;
    try { renderView(); await Promise.resolve(); await Promise.resolve(); }
    catch (e) { errs.push("SYNC " + cur + ": " + e.name + ": " + e.message); }
  }
  const liveTabs = ["apps360", "workloads", "routing", "argocd", "db-access", "backups", "security", "cves", "observability", "alerts", "finops", "host", "gitlab", "events", "console"];
  for (const tab of liveTabs) {
    cur = "liveTab:" + tab; state.view = "live-cluster"; state.liveTab = tab;
    try { renderView(); await Promise.resolve(); await Promise.resolve(); }
    catch (e) { errs.push("SYNC " + cur + ": " + e.name + ": " + e.message); }
  }
  const extraModals = [
    openExecutiveReportModal, openImageAgesModal, openLiveAuditPackModal, openNewProjectModal,
    openReleasePreflightModal, openSovereigntyScorecardModal, openDiagnosticsHubModal, openCommandPalette,
  ];
  for (const fn of extraModals) {
    cur = "extraModal:" + fn.name;
    try {
      const r = fn();
      if (r && typeof r.then === "function") await r.catch((e) => errs.push("ASYNC " + cur + ": " + e.name + ": " + e.message));
      await Promise.resolve(); await Promise.resolve();
    } catch (e) { errs.push("SYNC " + cur + ": " + e.name + ": " + e.message); }
  }
  const emptyRow = {};
  const proxyRes = new Proxy({
    available: true, summary: { healthy: true, overallScore: 95 }, counts: { nodesReady: 1, nodesTotal: 1 },
    backendsLive: { k8s: true }, overcommit: {}, metrics: [], thermals: {}, nvme: {}, memory: {}, cpu: {},
    usage: {}, limits: {}, quota: { limits: {}, used: {} }, totals: { monthly_eur: 12 }, policy: {},
    hyok: { configured: false }, branding: {}, sync: {}, status: "ok", grade: "A", score: 95,
  }, {
    get(target, prop) {
      if (prop in target) return target[prop];
      if (typeof prop === "symbol" || prop === "then" || prop === "toJSON") return undefined;
      if (/(?:Count|Total|Pct|Score|Days|Hours|Seconds|Ms|Bytes|GiB|MiB|Cores|Avg|Max|Min|Rate|Ratio|Depth|Size|Eur)$/.test(prop)) return 1;
      if (/(?:At|Date|Iso|Time|Timestamp|Version|Status|Grade|Sha|Hash|Markdown|Yaml|Text|Message|Reason|Title|Milestone|Url|Domain|Id|Name)$/.test(prop)) return "ok";
      if (/^(?:is|has|all|zero|healthy|clean|ready|enabled|active|ok|frozen)[A-Z]?/.test(prop)) return true;
      return [emptyRow];
    }
  });
  apiRequest = async () => proxyRes;
  for (const item of DIAGNOSTICS_HUB_CATALOG) {
    cur = "rowFuzz:" + item.title + " (" + (item.run && item.run.name) + ")";
    try {
      const r = item.run();
      if (r && typeof r.then === "function") await r.catch((e) => errs.push("ASYNC " + cur + ": " + e.name + ": " + e.message));
      await Promise.resolve(); await Promise.resolve();
    } catch (e) { errs.push("SYNC " + cur + ": " + e.name + ": " + e.message); }
  }
  state.resources = [{ id: "res-1", kind: "vm", name: "web-1", size: "vm-s", region: "eu-west-1", state: "running", monthly_eur: 12, spec: {}, tags: {} }];
  const flush = async () => { for (let i = 0; i < 6; i++) await Promise.resolve(); };
  for (const v of viewNames) {
    cur = "viewFuzz:" + v; state.view = v;
    try { renderView(); await flush(); }
    catch (e) { errs.push("SYNC " + cur + ": " + e.name + ": " + e.message); }
  }
  for (const tab of liveTabs) {
    cur = "liveTabFuzz:" + tab; state.view = "live-cluster"; state.liveTab = tab;
    try { renderView(); await flush(); }
    catch (e) { errs.push("SYNC " + cur + ": " + e.name + ": " + e.message); }
  }
  console.log(JSON.stringify({ tested: DIAGNOSTICS_HUB_CATALOG.length, views: viewNames.length, tabs: liveTabs.length, extraModals: extraModals.length, errs }));
})();`, ctx);
"""
        proc = _subprocess.run(
            ["node", "-e", js_probe], cwd=ROOT, capture_output=True, text=True, timeout=30, check=True,
        )
        res = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertGreaterEqual(res["tested"], 600)
        self.assertGreaterEqual(res["views"], 29)
        self.assertGreaterEqual(res["tabs"], 15)
        self.assertGreaterEqual(res["extraModals"], 8)
        self.assertEqual([], res["errs"], f"Console runtime errors: {res['errs'][:10]}")

    def test_every_table_audit_modal_rows_key_matches_backend_handler(self):
        import ast as _ast
        import re as _re

        modals = []
        for js_path in sorted((ROOT / "scripts/lib/console/src").glob("*.js")):
            src = js_path.read_text(encoding="utf-8")
            for m in _re.finditer(r"function (open\w+Modal)\([^)]*\)\s*\{\s*openTableAuditModal\(", src):
                i = m.end()
                args = []
                while len(args) < 5 and i < len(src):
                    while i < len(src) and src[i] in " \t\n,":
                        i += 1
                    if i < len(src) and src[i] in ('"', "'"):
                        q = src[i]; i += 1; buf = []
                        while i < len(src) and src[i] != q:
                            if src[i] == "\\":
                                i += 1
                            buf.append(src[i]); i += 1
                        i += 1
                        args.append("".join(buf))
                    else:
                        break
                if len(args) == 5 and args[2].startswith("/v1/"):
                    modals.append((m.group(1), args[2], args[4], js_path.name))

        func_bodies: dict[str, str] = {}
        route_to_fn: dict[str, str] = {}
        py_files = (
            list((ROOT / "scripts/lib/cloud_api").glob("*.py"))
            + list((ROOT / "scripts/lib/live_k8s").glob("*.py"))
            + list((ROOT / "scripts/lib").glob("live_*_ops.py"))
        )
        for pf in py_files:
            src = pf.read_text(encoding="utf-8")
            lines = src.splitlines()
            for node in _ast.walk(_ast.parse(src)):
                if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                    func_bodies[node.name] = func_bodies.get(node.name, "") + "\n" + "\n".join(lines[node.lineno - 1:node.end_lineno])
            for m in _re.finditer(r'"(/v1/[^"]+)"\s*:\s*\(?\s*"?(\w+)"?', src):
                if m.group(2) in func_bodies or m.group(1) not in route_to_fn:
                    route_to_fn[m.group(1)] = m.group(2)

        checked = 0
        mismatches = []
        for fn, path, rk, jf in modals:
            target = route_to_fn.get(path)
            if not target or target not in func_bodies:
                continue
            checked += 1
            body = func_bodies[target]
            extra = body
            for m2 in _re.finditer(r'(?:k8s_client|gl_client|kc_client|vault_client|self)\.(\w+)\(|k8s_call\("(\w+)"|\b(_\w+)\(', body):
                sub = m2.group(1) or m2.group(2) or m2.group(3)
                if sub in func_bodies:
                    extra += "\n" + func_bodies[sub]
            if f'"{rk}"' not in extra and f"'{rk}'" not in extra:
                mismatches.append(f"{jf}:{fn} ({path} -> {target}) missing rowsKey {rk!r}")
        self.assertGreaterEqual(checked, 550)
        self.assertEqual([], mismatches, f"Modal/backend rowsKey mismatches: {mismatches[:10]}")

    def test_console_js_and_python_complexity_invariants(self):
        import ast as _ast
        import re as _re

        long_js = []
        for js_path in sorted((ROOT / "scripts/lib/console/src").glob("*.js")):
            lines = js_path.read_text(encoding="utf-8").splitlines()
            for start, line in enumerate(lines):
                m = _re.match(r"^(?:async\s+)?function\s+([A-Za-z0-9_$]+)\s*\(", line)
                if not m:
                    continue
                for end in range(start + 1, len(lines)):
                    if lines[end] == "}":
                        length = end - start + 1
                        if length >= 30:
                            long_js.append(f"{js_path.name}:{start + 1} {m.group(1)} ({length}L)")
                        break
        self.assertEqual([], long_js, f"Console JS functions >= 30L: {long_js}")

        branch_nodes = (_ast.If, _ast.For, _ast.AsyncFor, _ast.While, _ast.ExceptHandler, _ast.With, _ast.AsyncWith, _ast.IfExp)
        complex_py = []
        strict_br8_paths = (
            sorted((ROOT / "scripts").glob("*.py"))
            + sorted((ROOT / "scripts/lib/cloud_api").rglob("*.py"))
            + sorted((ROOT / "scripts/lib/cloud_cp").rglob("*.py"))
            + sorted((ROOT / "scripts/lib/live_k8s").rglob("*.py"))
        )
        strict_set = set(strict_br8_paths)
        other_lib_paths = [p for p in sorted((ROOT / "scripts/lib").rglob("*.py")) if p not in strict_set]
        for py_path, limit in [(p, 8) for p in strict_br8_paths] + [(p, 9) for p in other_lib_paths]:
            tree = _ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in _ast.walk(tree):
                if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                    br = sum(1 for n in _ast.walk(node) if isinstance(n, branch_nodes))
                    if br >= limit:
                        complex_py.append(f"{py_path.relative_to(ROOT)}:{node.lineno} {node.name} (br={br} >= {limit})")
        self.assertEqual([], complex_py, f"Python functions exceeding branch limit: {complex_py}")

    def test_no_undefined_python_names_in_scripts(self):
        import ast as _ast
        import builtins as _builtins

        builtin_names = set(dir(_builtins)) | {
            "__file__", "__name__", "__doc__", "__package__", "__spec__", "__cached__", "__annotations__",
        }

        def collect_defs(stmts):
            defs = set()
            for node in stmts:
                if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.ClassDef)):
                    defs.add(node.name)
                elif isinstance(node, _ast.Import):
                    defs.update(a.asname or a.name.split(".")[0] for a in node.names)
                elif isinstance(node, _ast.ImportFrom):
                    if any(a.name == "*" for a in node.names):
                        return None
                    defs.update(a.asname or a.name for a in node.names)
                elif isinstance(node, (_ast.Assign, _ast.AnnAssign, _ast.AugAssign)):
                    targets = node.targets if isinstance(node, _ast.Assign) else [node.target]
                    for t in targets:
                        defs.update(n.id for n in _ast.walk(t) if isinstance(n, _ast.Name))
                elif isinstance(node, (_ast.For, _ast.AsyncFor)):
                    defs.update(n.id for n in _ast.walk(node.target) if isinstance(n, _ast.Name))
                    sub = collect_defs(node.body + node.orelse)
                    if sub is None:
                        return None
                    defs |= sub
                elif isinstance(node, (_ast.If, _ast.While)):
                    sub = collect_defs(node.body + node.orelse)
                    if sub is None:
                        return None
                    defs |= sub
                elif isinstance(node, (_ast.With, _ast.AsyncWith)):
                    for item in node.items:
                        if item.optional_vars:
                            defs.update(n.id for n in _ast.walk(item.optional_vars) if isinstance(n, _ast.Name))
                    sub = collect_defs(node.body)
                    if sub is None:
                        return None
                    defs |= sub
                elif isinstance(node, _ast.Try):
                    for h in node.handlers:
                        if h.name:
                            defs.add(h.name)
                        sub = collect_defs(h.body)
                        if sub is None:
                            return None
                        defs |= sub
                    sub = collect_defs(node.body + node.orelse + node.finalbody)
                    if sub is None:
                        return None
                    defs |= sub
            return defs

        issues = []
        py_paths = sorted((ROOT / "scripts").glob("*.py")) + sorted((ROOT / "scripts/lib").rglob("*.py"))
        for py_path in py_paths:
            tree = _ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            mod_defs = collect_defs(tree.body)
            if mod_defs is None:
                continue
            rel = str(py_path.relative_to(ROOT))

            def check_expr(expr, env, fn_name):
                if expr is None:
                    return
                if isinstance(expr, _ast.Name):
                    if isinstance(expr.ctx, _ast.Load) and expr.id not in env:
                        issues.append(f"{rel}:{expr.lineno} in {fn_name}: undefined name {expr.id!r}")
                elif isinstance(expr, _ast.Lambda):
                    lam_env = set(env) | {a.arg for a in expr.args.posonlyargs + expr.args.args + expr.args.kwonlyargs}
                    if expr.args.vararg:
                        lam_env.add(expr.args.vararg.arg)
                    if expr.args.kwarg:
                        lam_env.add(expr.args.kwarg.arg)
                    for d in expr.args.defaults + expr.args.kw_defaults:
                        check_expr(d, env, fn_name)
                    check_expr(expr.body, lam_env, fn_name)
                elif isinstance(expr, (_ast.ListComp, _ast.SetComp, _ast.GeneratorExp, _ast.DictComp)):
                    c_env = set(env)
                    for gen in expr.generators:
                        check_expr(gen.iter, c_env, fn_name)
                        c_env.update(n.id for n in _ast.walk(gen.target) if isinstance(n, _ast.Name))
                        for flt in gen.ifs:
                            check_expr(flt, c_env, fn_name)
                    if isinstance(expr, _ast.DictComp):
                        check_expr(expr.key, c_env, fn_name)
                        check_expr(expr.value, c_env, fn_name)
                    else:
                        check_expr(expr.elt, c_env, fn_name)
                elif isinstance(expr, _ast.NamedExpr):
                    check_expr(expr.value, env, fn_name)
                    env.add(expr.target.id)
                else:
                    for child in _ast.iter_child_nodes(expr):
                        check_expr(child, env, fn_name)

            def walk_stmts(stmts, env, fn_name):
                for st in stmts:
                    if isinstance(st, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                        for dec in st.decorator_list:
                            check_expr(dec, env, fn_name)
                        for d in st.args.defaults + st.args.kw_defaults:
                            check_expr(d, env, fn_name)
                        local_defs = collect_defs(st.body)
                        if local_defs is None:
                            continue
                        fn_env = set(env) | local_defs | {st.name}
                        fn_env.update(a.arg for a in st.args.posonlyargs + st.args.args + st.args.kwonlyargs)
                        if st.args.vararg:
                            fn_env.add(st.args.vararg.arg)
                        if st.args.kwarg:
                            fn_env.add(st.args.kwarg.arg)
                        fn_env.update(n.target.id for n in _ast.walk(st) if isinstance(n, _ast.NamedExpr))
                        walk_stmts(st.body, fn_env, st.name)
                    elif isinstance(st, _ast.ClassDef):
                        for dec in st.decorator_list:
                            check_expr(dec, env, fn_name)
                        for b in st.bases:
                            check_expr(b, env, fn_name)
                        cls_defs = collect_defs(st.body) or set()
                        for item in st.body:
                            if isinstance(item, (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.ClassDef)):
                                walk_stmts([item], env, f"{st.name}.{item.name}")
                            else:
                                check_expr(item, env | cls_defs, st.name)
                    elif isinstance(st, (_ast.If, _ast.While)):
                        check_expr(st.test, env, fn_name)
                        walk_stmts(st.body, env, fn_name)
                        walk_stmts(st.orelse, env, fn_name)
                    elif isinstance(st, (_ast.For, _ast.AsyncFor)):
                        check_expr(st.iter, env, fn_name)
                        walk_stmts(st.body, env, fn_name)
                        walk_stmts(st.orelse, env, fn_name)
                    elif isinstance(st, (_ast.With, _ast.AsyncWith)):
                        for item in st.items:
                            check_expr(item.context_expr, env, fn_name)
                        walk_stmts(st.body, env, fn_name)
                    elif isinstance(st, _ast.Try):
                        walk_stmts(st.body, env, fn_name)
                        for h in st.handlers:
                            check_expr(h.type, env, fn_name)
                            walk_stmts(h.body, env, fn_name)
                        walk_stmts(st.orelse, env, fn_name)
                        walk_stmts(st.finalbody, env, fn_name)
                    elif isinstance(st, (_ast.Import, _ast.ImportFrom, _ast.Global, _ast.Nonlocal, _ast.Pass, _ast.Break, _ast.Continue)):
                        pass
                    elif isinstance(st, _ast.AnnAssign):
                        check_expr(st.value, env, fn_name)
                    else:
                        check_expr(st, env, fn_name)

            walk_stmts(tree.body, builtin_names | mod_defs, "<module>")
        self.assertEqual([], issues, f"Undefined Python names: {issues[:10]}")

    def test_no_unused_imports_in_scripts(self):
        import ast as _ast

        reexport_facades = {
            "scripts/cloud-api.py",
            "scripts/lib/cloud_control_plane.py",
            "scripts/lib/live_k8s_ops.py",
        }
        unused = []
        py_paths = sorted((ROOT / "scripts").glob("*.py")) + sorted((ROOT / "scripts/lib").rglob("*.py"))
        for py_path in py_paths:
            rel = str(py_path.relative_to(ROOT))
            if py_path.name == "__init__.py" or rel in reexport_facades:
                continue
            src = py_path.read_text(encoding="utf-8")
            if "__all__" in src:
                continue
            tree = _ast.parse(src, filename=rel)
            used = set()
            for n in _ast.walk(tree):
                if isinstance(n, _ast.Name) and isinstance(n.ctx, _ast.Load):
                    used.add(n.id)
                elif isinstance(n, _ast.Attribute):
                    cur = n
                    while isinstance(cur, _ast.Attribute):
                        cur = cur.value
                    if isinstance(cur, _ast.Name):
                        used.add(cur.id)
            for node in tree.body:
                if isinstance(node, _ast.Import):
                    for a in node.names:
                        nm = a.asname or a.name.split(".")[0]
                        if nm not in used and nm != "__future__":
                            unused.append(f"{rel}:{node.lineno} import {a.name}")
                elif isinstance(node, _ast.ImportFrom) and node.module != "__future__":
                    for a in node.names:
                        if a.name != "*" and (a.asname or a.name) not in used:
                            unused.append(f"{rel}:{node.lineno} from {node.module} import {a.name}")
        self.assertEqual([], unused, f"Unused top-level imports: {unused[:15]}")


if __name__ == "__main__":
    unittest.main()
