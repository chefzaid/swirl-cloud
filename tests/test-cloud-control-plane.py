#!/usr/bin/env python3
"""Tests for the Ubicloud-style durable control plane, Cozystack driver, /v1 API and swirl CLI."""

from datetime import datetime, timedelta, timezone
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
import cozystack_driver  # noqa: E402

API_SPEC = importlib.util.spec_from_file_location("cloud_api", ROOT / "scripts/cloud-api.py")
CLOUD_API = importlib.util.module_from_spec(API_SPEC)
API_SPEC.loader.exec_module(CLOUD_API)


class CloudControlPlaneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="swirl-cloud-cp-")
        self.addCleanup(self.tmp.cleanup)
        self.driver = cozystack_driver.InMemoryCozystackDriver()
        self.plane = cp.CloudControlPlane(Path(self.tmp.name) / "cloud.db", driver=self.driver)
        self.addCleanup(self.plane.close)

    def test_first_milestone_vm_network_volume_firewall_and_cross_project_isolation(self):
        """TODO §54 First Milestone: project creates private network, volume, VM and firewall;
        another project cannot reference its network or volume."""
        net, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="network", name="web-net",
            spec={"cidr": "10.240.10.0/24"}, actor="alice", role="developer",
        )
        vol, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="volume", name="web-data",
            size="vol-replicated-20", actor="alice", role="developer",
        )
        vm, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="vm", name="api-1",
            size="vm-standard-2",
            spec={"networkId": net["id"], "volumeIds": [vol["id"]], "sshPublicKey": "ssh-ed25519 AAAAC3NzaTest alice@acme"},
            tags={"env": "int"}, actor="alice", role="developer",
        )
        fw, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="firewall", name="allow-ssh",
            spec={"targetResourceId": vm["id"], "ingress": [{"protocol": "TCP", "port": 22, "cidr": "10.240.10.0/24"}]},
            actor="alice", role="developer",
        )
        reconciled = self.plane.reconcile_all(worker_id="w1")
        self.assertEqual(len(reconciled), 4)
        self.assertTrue(all(state == "running" for _, _, state in reconciled))

        # Rendered KubeVirt VM disables password SSH, mounts attached PVC and binds Kube-OVN subnet.
        vm_manifests = self.driver.applied[vm["id"]]
        kv = next(m for m in vm_manifests if m["kind"] == "VirtualMachine")
        self.assertEqual(kv["metadata"]["namespace"], "tenant-acme-web")
        self.assertIn("ovn.kubernetes.io/logical_switch", kv["metadata"]["annotations"])
        cloud_init = next(v["cloudInitNoCloud"]["userData"] for v in kv["spec"]["template"]["spec"]["volumes"] if "cloudInitNoCloud" in v)
        self.assertIn("ssh_pwauth: false", cloud_init)
        self.assertIn("ssh-ed25519 AAAAC3NzaTest", cloud_init)

        # Rendered network includes Kube-OVN Subnet + default-deny project NetworkPolicy.
        net_manifests = self.driver.applied[net["id"]]
        self.assertEqual({m["kind"] for m in net_manifests}, {"Subnet", "NetworkPolicy"})

        # Cross-project VM trying to attach acme/web's network must fail validation.
        bad_vm, _ = self.plane.create_resource(
            org_id="acme", project_id="other", kind="vm", name="intruder",
            size="vm-burstable-1", spec={"networkId": net["id"]}, actor="bob", role="developer",
        )
        job = self.plane.claim_next_job("w1")
        with self.assertRaises(cp.AuthorizationError):
            self.plane.run_job_step(job, "w1")
        self.assertNotIn(bad_vm["id"], self.driver.applied)

    def test_durable_worker_crash_recovery_completes_exactly_one_vm(self):
        """TODO §54 Durable job engine Done criterion: killing worker halfway through VM creation
        and restarting ends with exactly one running VM and nothing left over."""
        t0 = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)
        net, _ = self.plane.create_resource(org_id="acme", project_id="ops", kind="network", name="n1", now=t0)
        self.plane.reconcile_all(worker_id="w1", now=t0)

        vm, _ = self.plane.create_resource(
            org_id="acme", project_id="ops", kind="vm", name="resilient-vm",
            size="vm-burstable-2", spec={"networkId": net["id"]}, now=t0,
        )
        # Worker 1 claims job and crashes right before verify_driver (after apply_driver already ran).
        job1 = self.plane.claim_next_job("worker-crash", lease_seconds=30, now=t0)
        self.assertIsNotNone(job1)
        with self.assertRaisesRegex(RuntimeError, "Simulated worker crash"):
            self.plane.run_job_step(job1, "worker-crash", now=t0, fail_on_step="verify_driver")

        # Lease is still held at t0+10s, so worker-2 cannot double-claim.
        self.assertIsNone(self.plane.claim_next_job("worker-2", lease_seconds=30, now=t0 + timedelta(seconds=10)))
        # After lease expiry at t0+40s, worker-2 sees stuck job and finishes from step_index=2.
        stuck = self.plane.list_stuck_jobs(now=t0 + timedelta(seconds=40))
        self.assertEqual([j["id"] for j in stuck], [job1["id"]])

        job2 = self.plane.claim_next_job("worker-2", lease_seconds=30, now=t0 + timedelta(seconds=40))
        self.assertEqual(job2["id"], job1["id"])
        self.assertEqual(job2["step_index"], 2)  # resumed at verify_driver, did not re-run earlier steps
        final_state = self.plane.run_job_step(job2, "worker-2", now=t0 + timedelta(seconds=41))
        self.assertEqual(final_state, "running")

        vms = self.plane.list_resources("acme", "ops", kind="vm")
        self.assertEqual(len(vms), 1)
        self.assertEqual(vms[0]["actual_state"], "running")
        self.assertEqual(self.plane.reconcile_drift(role="admin")["in_sync"], True)

        # Deleting a resource whose prior job failed removes it from stuck_jobs metrics.
        vol, vjob = self.plane.create_resource(org_id="acme", project_id="ops", kind="volume", name="bad-vol", size="vol-replicated-20")
        self.plane.conn.execute("UPDATE durable_jobs SET status='failed', last_error='boom' WHERE id=?", (vjob["id"],))
        self.plane.conn.commit()
        self.assertEqual(len(self.plane.list_stuck_jobs()), 1)
        self.plane.delete_resource(vol["id"])
        self.plane.reconcile_all()
        self.assertEqual(self.plane.list_stuck_jobs(), [])
        self.assertIn("swirl_cloud_cp_stuck_jobs 0", self.plane.prometheus_metrics())

    def test_atomic_quotas_monthly_ceiling_and_idempotency_keys(self):
        self.plane.set_quota("acme", "tiny", {"vcpu": 2, "memory_mib": 8192, "monthly_ceiling_eur": 40.0}, role="admin")

        vm1, _ = self.plane.create_resource(
            org_id="acme", project_id="tiny", kind="vm", name="one",
            size="vm-standard-2", idempotency_key="req-123",
        )
        # Replaying with same idempotency key returns same VM and does not double-count quota.
        vm1_replay, _ = self.plane.create_resource(
            org_id="acme", project_id="tiny", kind="vm", name="one",
            size="vm-standard-2", idempotency_key="req-123",
        )
        self.assertEqual(vm1["id"], vm1_replay["id"])

        # A second VM exceeds vCPU quota (and monthly ceiling) and must leave DB unchanged.
        with self.assertRaises(cp.QuotaExceededError):
            self.plane.create_resource(
                org_id="acme", project_id="tiny", kind="vm", name="two", size="vm-burstable-1"
            )
        self.assertEqual(len(self.plane.list_resources("acme", "tiny")), 1)

        # Ceiling enforcement alone when vCPU has room.
        self.plane.set_quota("acme", "capped", {"vcpu": 32, "memory_mib": 65536, "monthly_ceiling_eur": 20.0}, role="admin")
        with self.assertRaisesRegex(cp.QuotaExceededError, "Monthly spending ceiling"):
            self.plane.create_resource(org_id="acme", project_id="capped", kind="vm", name="big", size="vm-standard-2")

    def test_single_policy_decision_point_and_audit_trail(self):
        # Viewer cannot create resources; denial is recorded in audit_events.
        with self.assertRaises(cp.AuthorizationError):
            self.plane.create_resource(
                org_id="acme", project_id="sec", kind="vm", name="nope",
                size="vm-burstable-1", actor="auditor", role="viewer",
            )
        # Agent token is read-only by default, and even when scoped cannot touch env=prod.
        with self.assertRaises(cp.AuthorizationError):
            self.plane.create_resource(
                org_id="acme", project_id="sec", kind="vm", name="ai-unscoped",
                size="vm-burstable-1", actor="mcp-bot", role="agent",
            )
        with self.assertRaisesRegex(cp.AuthorizationError, "prod"):
            self.plane.create_resource(
                org_id="acme", project_id="sec", kind="vm", name="ai-prod",
                size="vm-burstable-1", tags={"env": "prod"}, actor="mcp-bot",
                role="agent", allowed_actions={"resource.create"},
            )
        # Agent with explicit scope on env=test succeeds.
        vm_test, _ = self.plane.create_resource(
            org_id="acme", project_id="sec", kind="vm", name="ai-test",
            size="vm-burstable-1", tags={"env": "test"}, actor="mcp-bot",
            role="agent", allowed_actions={"resource.create"},
        )
        self.assertTrue(vm_test["id"].startswith("vm_"))
        # Tag-scoped developer cannot mutate resources outside env=test.
        with self.assertRaisesRegex(cp.AuthorizationError, "env=test"):
            self.plane.create_resource(
                org_id="acme", project_id="sec", kind="vm", name="prod-vm",
                size="vm-burstable-1", tags={"env": "prod"}, actor="dev",
                role="developer", tag_scope={"env": "test"},
            )
        events = self.plane.list_audit_events("acme", "sec", role="viewer")
        denied = [e for e in events if e["result"] == "denied"]
        self.assertEqual(len(denied), 4)

    def test_exact_relational_metering_and_drift_detection(self):
        t0 = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(hours=73)  # exactly 10% of 730 hours/month
        vm, _ = self.plane.create_resource(
            org_id="acme", project_id="fin", kind="vm", name="m1", size="vm-standard-2", now=t0
        )
        self.plane.reconcile_all(now=t0)
        self.plane.delete_resource(vm["id"], now=t1)
        self.plane.reconcile_all(now=t1)

        report = self.plane.metering_report("acme", "fin", as_of=t1 + timedelta(hours=10), role="billing")
        self.assertEqual(report["items"][0]["hours"], 73.0)
        self.assertAlmostEqual(report["total_accrued_eur"], 3.8, places=3)

        # Drift sweep detects an orphaned object in the driver.
        self.driver.applied["vm_orphan"] = [{"kind": "VirtualMachine"}]
        drift = self.plane.reconcile_drift(role="admin")
        self.assertFalse(drift["in_sync"])
        self.assertEqual(drift["orphaned_in_driver"], ["vm_orphan"])

    def test_cozystack_renders_postgres_pitr_kamaji_bucket_and_runner(self):
        pg, _ = self.plane.create_resource(
            org_id="acme", project_id="data", kind="postgres", name="orders-db",
            size="pg-standard-2", spec={"backupDestinationPath": "s3://acme-backups/orders"},
        )
        k8s, _ = self.plane.create_resource(
            org_id="acme", project_id="data", kind="kubernetes", name="app-cluster", size="k8s-starter",
        )
        bkt, _ = self.plane.create_resource(
            org_id="acme", project_id="data", kind="bucket", name="uploads", size="bkt-standard-100",
        )
        run, _ = self.plane.create_resource(
            org_id="acme", project_id="data", kind="runner", name="ci-1", size="swirl-2x8",
        )
        self.plane.reconcile_all()

        pg_doc = self.driver.applied[pg["id"]][0]
        self.assertEqual(pg_doc["kind"], "Cluster")
        self.assertEqual(pg_doc["spec"]["instances"], 2)
        self.assertEqual(pg_doc["spec"]["backup"]["barmanObjectStore"]["destinationPath"], "s3://acme-backups/orders")

        k8s_docs = self.driver.applied[k8s["id"]]
        self.assertEqual([d["kind"] for d in k8s_docs], ["TenantControlPlane", "MachineDeployment"])
        self.assertEqual(self.driver.applied[bkt["id"]][0]["kind"], "BucketClaim")
        self.assertEqual(self.driver.applied[run["id"]][0]["metadata"]["labels"]["swirl-cloud.io/runner-label"], "swirl-2x8")

    def test_v1_http_api_openapi_and_swirl_cli(self):
        tokens = {
            "dev-tok": {"actor": "alice", "role": "developer"},
            "view-tok": {"actor": "bob", "role": "viewer"},
        }
        server = ThreadingHTTPServer(("127.0.0.1", 0), CLOUD_API.make_handler(self.plane, tokens))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def call(method, path, token=None, body=None, headers=None):
            hdrs = dict(headers or {})
            if token:
                hdrs["Authorization"] = f"Bearer {token}"
            data = None
            if body is not None:
                data = json.dumps(body).encode()
                hdrs["Content-Type"] = "application/json"
            req = Request(f"http://127.0.0.1:{port}{path}", data=data, headers=hdrs, method=method)
            try:
                with urlopen(req, timeout=5) as resp:
                    return resp.status, json.loads(resp.read().decode())
            except HTTPError as err:
                with err:
                    return err.code, json.loads(err.read().decode())

        status, spec = call("GET", "/v1/openapi.json")
        self.assertEqual(status, 200)
        self.assertEqual(spec["openapi"], "3.1.0")

        status, _ = call("POST", "/v1/projects/acme/api/resources", token="view-tok",
                         body={"kind": "vm", "name": "denied", "size": "vm-burstable-1"})
        self.assertEqual(status, 403)

        status, created = call("POST", "/v1/projects/acme/api/resources", token="dev-tok",
                               body={"kind": "vm", "name": "api-vm", "size": "vm-burstable-1"},
                               headers={"Idempotency-Key": "http-idem-1"})
        self.assertEqual(status, 202)
        vm_id = created["resource"]["id"]
        status, manifests = call("GET", f"/v1/projects/acme/api/manifests/{vm_id}", token="view-tok")
        self.assertEqual(status, 200)
        self.assertTrue(any(m["kind"] == "VirtualMachine" for m in manifests["manifests"]))

        # Exercise swirl-cli.py end-to-end against a fresh DB.
        cli_db = str(Path(self.tmp.name) / "cli.db")
        out = subprocess.check_output(
            [sys.executable, str(ROOT / "scripts/swirl-cli.py"), "--db", cli_db,
             "--org", "acme", "--project", "cli", "vm", "create", "--name", "cli-vm", "--size", "vm-burstable-1"],
            text=True,
        )
        cli_vm = json.loads(out)["resource"]["id"]
        rec = subprocess.check_output(
            [sys.executable, str(ROOT / "scripts/swirl-cli.py"), "--db", cli_db, "reconcile"], text=True
        )
        self.assertEqual(json.loads(rec)["reconciled"][0]["state"], "running")
        rendered = subprocess.check_output(
            [sys.executable, str(ROOT / "scripts/swirl-cli.py"), "--db", cli_db, "render", cli_vm], text=True
        )
        self.assertIn("kind: VirtualMachine", rendered)

    def test_hashed_api_keys_oidc_mapping_pagination_rate_limit_and_metrics(self):
        t0 = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)
        issued = self.plane.create_api_key(
            org_id="acme", project_id="web", name="ci-deploy", role="developer",
            expires_days=30, actor="alice", actor_role="admin", now=t0,
        )
        token = issued["token"]
        key_id = issued["key"]["id"]
        self.assertTrue(token.startswith("swirl_k_"))
        # Plaintext token must never exist anywhere in the SQLite table.
        raw_rows = self.plane.conn.execute("SELECT key_hash, key_prefix FROM api_keys WHERE id=?", (key_id,)).fetchone()
        self.assertNotEqual(raw_rows["key_hash"], token)
        self.assertEqual(raw_rows["key_hash"], cp.hash_api_key(token))

        principal = self.plane.authenticate_api_key(token, now=t0 + timedelta(hours=1))
        self.assertEqual(principal["role"], "developer")
        self.assertEqual(principal["project_id"], "web")
        # Expired key is rejected.
        self.assertIsNone(self.plane.authenticate_api_key(token, now=t0 + timedelta(days=31)))

        # OIDC claims mapping.
        self.assertEqual(cp.principal_from_oidc_claims({"preferred_username": "root", "groups": ["/platform-admins"]}, "acme", "web")["role"], "admin")
        self.assertEqual(cp.principal_from_oidc_claims({"preferred_username": "dev", "groups": ["project-web-dev"]}, "acme", "web")["role"], "developer")
        self.assertEqual(cp.principal_from_oidc_claims({"preferred_username": "aud", "groups": ["platform-readers"]}, "acme", "web")["role"], "viewer")
        with self.assertRaises(cp.AuthorizationError):
            cp.principal_from_oidc_claims({"preferred_username": "stranger", "groups": ["unrelated"]}, "acme", "web")

        # Pagination + cross-project key isolation + HTTP 429 rate limit + /v1/metrics.
        for i in range(3):
            self.plane.create_resource(org_id="acme", project_id="web", kind="network", name=f"net-{i}", now=t0)
        page1 = self.plane.list_resources("acme", "web", limit=2, offset=0)
        page2 = self.plane.list_resources("acme", "web", limit=2, offset=2)
        self.assertEqual(len(page1), 2)
        self.assertEqual(len(page2), 1)

        limiter = CLOUD_API.RateLimiter(max_requests=3, window_seconds=60.0)
        server = ThreadingHTTPServer(("127.0.0.1", 0), CLOUD_API.make_handler(self.plane, {}, rate_limiter=limiter))
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def call_raw(method, path, bearer=None):
            hdrs = {"Authorization": f"Bearer {bearer}"} if bearer else {}
            req = Request(f"http://127.0.0.1:{port}{path}", headers=hdrs, method=method)
            try:
                with urlopen(req, timeout=5) as resp:
                    return resp.status, resp.read().decode()
            except HTTPError as err:
                with err:
                    return err.code, err.read().decode()

        # Key works on acme/web with pagination, is blocked on acme/other, and hits 429 on 4th call.
        s1, body1 = call_raw("GET", "/v1/projects/acme/web/resources?limit=2&offset=0", token)
        self.assertEqual(s1, 200)
        self.assertEqual(json.loads(body1)["total"], 3)
        s2, _ = call_raw("GET", "/v1/projects/acme/other/resources", token)
        self.assertEqual(s2, 403)
        s3, _ = call_raw("GET", "/v1/projects/acme/web/quotas", token)
        self.assertEqual(s3, 200)
        s4, _ = call_raw("GET", "/v1/projects/acme/web/quotas", token)
        self.assertEqual(s4, 429)

        # /v1/metrics returns Prometheus exposition lines.
        sm, metrics = call_raw("GET", "/v1/metrics")
        self.assertEqual(sm, 200)
        self.assertIn("swirl_cloud_cp_resources{", metrics)
        self.assertIn("swirl_cloud_cp_stuck_jobs 0", metrics)

        # Revoking the key immediately blocks authentication.
        self.plane.revoke_api_key(key_id, actor="alice", role="admin", now=t0 + timedelta(hours=2))
        self.assertIsNone(self.plane.authenticate_api_key(token, now=t0 + timedelta(hours=3)))

    def test_smtp_port25_range_and_quota_nan_and_freeze_bool_guards(self):
        # Firewall egress port range [1..100] covering port 25 must be blocked unless admin sets allowSmtpPort25=True
        with self.assertRaises(cp.AuthorizationError):
            self.plane.create_resource(
                org_id="acme", project_id="web", kind="firewall", name="range-smtp",
                spec={"egress": [{"protocol": "TCP", "port": 1, "endPort": 100, "cidr": "198.51.100.0/24"}]},
                actor="dev", role="developer",
            )
        # String "false" for allowSmtpPort25 must NOT bypass port-25 block even for admin
        with self.assertRaises(cp.AuthorizationError):
            self.plane.create_resource(
                org_id="acme", project_id="web", kind="firewall", name="str-smtp",
                spec={"allowSmtpPort25": "false", "egress": [{"protocol": "TCP", "port": 25, "cidr": "198.51.100.0/24"}]},
                actor="root", role="admin",
            )
        # NaN / Inf / bool quota limits must be rejected
        for bad_q in ({"monthly_ceiling_eur": float("nan")}, {"monthly_ceiling_eur": float("inf")}, {"vcpu": True}):
            with self.assertRaises(cp.ControlPlaneError):
                self.plane.set_quota("acme", "web", bad_q, actor="root", role="admin")
        # Non-bool frozen flag must be rejected
        with self.assertRaises(cp.ControlPlaneError):
            self.plane.set_release_freeze("acme", "web", frozen="false", actor="root", role="admin")
        # Bare-string postgres extensions must be rejected
        with self.assertRaises(cp.ControlPlaneError):
            self.plane.create_resource(
                org_id="acme", project_id="web", kind="postgres", name="bad-ext",
                size="pg-dev-1", spec={"extensions": "pgvector"}, actor="dev", role="developer",
            )

    def test_order_approval_case_insensitive_self_approval_and_atomic_claim(self):
        self.plane.set_org_order_policy("acme", dual_approval_threshold_eur=1.0, actor="owner", role="owner")
        self.plane.set_quota("acme", "web", {"vcpu": 64, "memory_mib": 131072, "resources": 10}, actor="owner", role="owner")
        # Direct high-value create_resource without approval is refused
        with self.assertRaises(cp.ApprovalRequiredError):
            self.plane.create_resource(
                org_id="acme", project_id="web", kind="vm", name="big-vm", size="vm-standard-2",
                actor="Alice@Example.com", role="developer",
            )
        pending = self.plane.request_order_approval(
            org_id="acme", project_id="web", kind="vm", name="big-vm", size="vm-standard-2",
            actor="Alice@Example.com", role="developer",
        )
        approval_id = pending["id"]
        # Unapproved pending approval_id must NOT bypass approve_order
        with self.assertRaises(cp.ApprovalRequiredError):
            self.plane.create_resource(
                org_id="acme", project_id="web", kind="vm", name="big-vm", size="vm-standard-2",
                approval_id=approval_id, actor="Alice@Example.com", role="developer",
            )
        # Case/whitespace variant of requester must still be refused self-approval
        with self.assertRaises(cp.AuthorizationError):
            self.plane.approve_order(approval_id, actor=" alice@example.com ", role="owner")
        # Empty/blank approver must also be refused
        with self.assertRaises(cp.AuthorizationError):
            self.plane.approve_order(approval_id, actor="   ", role="owner")
        # Second person approves cleanly; subsequent approve/reject both fail
        approved = self.plane.approve_order(approval_id, actor="bob@example.com", role="owner")
        self.assertEqual(approved["approval"]["status"], "executed")
        with self.assertRaises(cp.ControlPlaneError):
            self.plane.approve_order(approval_id, actor="carol@example.com", role="owner")
        with self.assertRaises(cp.ControlPlaneError):
            self.plane.reject_order(approval_id, actor="carol@example.com", role="owner")


if __name__ == "__main__":
    unittest.main()
