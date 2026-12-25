#!/usr/bin/env python3
"""Multi-tenant cloud isolation canary verifier (ADR 0043, TODO §50/§55/§61).

Provisions two ephemeral canary organizations/projects (canary-alpha and canary-beta),
verifies 8 cross-tenant isolation invariants across the control plane, /v1 HTTP API,
MCP server, and rendered Cozystack manifests, and removes all canary state before
exiting (0 = all checks passed, 1 = isolation breach detected).
"""

import argparse
from http.server import ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


def _load_script(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _http_call(base_url, method, path, token, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = Request(f"{base_url}{path}", data=data, method=method, headers=headers)
    try:
        with urlopen(req, timeout=5) as resp:
            raw_bytes = resp.read(8 * 1024 * 1024 + 1)
            if len(raw_bytes) > 8 * 1024 * 1024:
                raise RuntimeError(f"HTTP response for {method} {path} exceeded 8 MiB safety limit")
            return resp.status, json.loads(raw_bytes.decode("utf-8"))
    except HTTPError as err:
        with err:
            raw = err.read(65_536).decode("utf-8", errors="replace")
            return err.code, json.loads(raw) if raw else {}


def _cleanup_canaries(plane, orgs):
    placeholders = ",".join("?" for _ in orgs)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        res_ids = [
            r["id"]
            for r in plane.conn.execute(
                f"SELECT id FROM resources WHERE org_id IN ({placeholders})", orgs
            ).fetchall()
        ]
        if res_ids:
            r_ph = ",".join("?" for _ in res_ids)
            plane.conn.execute(f"DELETE FROM durable_jobs WHERE resource_id IN ({r_ph})", res_ids)
        plane.conn.execute(f"DELETE FROM metering_intervals WHERE org_id IN ({placeholders})", orgs)
        plane.conn.execute(
            f"DELETE FROM peerings WHERE source_org_id IN ({placeholders}) OR target_org_id IN ({placeholders})",
            orgs + orgs,
        )
        plane.conn.execute(f"DELETE FROM snapshots WHERE org_id IN ({placeholders})", orgs)
        plane.conn.execute(f"DELETE FROM api_keys WHERE org_id IN ({placeholders})", orgs)
        plane.conn.execute(f"DELETE FROM project_quotas WHERE org_id IN ({placeholders})", orgs)
        plane.conn.execute(f"DELETE FROM org_suspensions WHERE org_id IN ({placeholders})", orgs)
        plane.conn.execute(f"DELETE FROM audit_events WHERE org_id IN ({placeholders})", orgs)
        plane.conn.execute(f"DELETE FROM resources WHERE org_id IN ({placeholders})", orgs)
        plane.conn.execute("COMMIT")
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def run_isolation_checks(*, db_path=None):
    """Run all 8 multi-tenant isolation checks and return a structured report."""
    cloud_api = _load_script("cloud_api_mod", ROOT / "scripts/cloud-api.py")
    cloud_mcp = _load_script("cloud_mcp_mod", ROOT / "scripts/cloud-mcp.py")

    ephemeral_dir = None
    if db_path is None:
        ephemeral_dir = tempfile.TemporaryDirectory(prefix="swirl-iso-")
        target_db = Path(ephemeral_dir.name) / "isolation-canary.sqlite3"
    else:
        target_db = Path(db_path)
        if target_db.is_symlink() or any(parent.is_symlink() for parent in target_db.parents):
            raise ValueError(f"Refusing symlinked isolation check database path: {target_db}")

    org_a, proj_a = "canary-alpha", "proj-a"
    org_b, proj_b = "canary-beta", "proj-b"
    checks = []
    driver = cozystack_driver.InMemoryCozystackDriver()
    plane = cp.CloudControlPlane(target_db, driver=driver)
    server = None
    thread = None

    def record(name, passed, detail):
        checks.append({"name": name, "passed": bool(passed), "detail": detail})

    try:
        key_a = plane.create_api_key(org_id=org_a, project_id=proj_a, name="canary-a-admin", role="admin")
        key_b = plane.create_api_key(org_id=org_b, project_id=proj_b, name="canary-b-admin", role="admin")
        agent_a = plane.create_api_key(
            org_id=org_a,
            project_id=proj_a,
            name="canary-a-agent",
            role="developer",
            allowed_actions={"resource.list", "resource.read", "resource.create", "quota.read", "audit.list"},
            tag_scope={"env": "sandbox"},
        )

        net_a, _ = plane.create_resource(
            org_id=org_a, project_id=proj_a, kind="network", name="vpc-a",
            spec={"cidr": "10.201.0.0/16"}, role="admin",
        )
        net_b, _ = plane.create_resource(
            org_id=org_b, project_id=proj_b, kind="network", name="vpc-b",
            spec={"cidr": "10.202.0.0/16"}, role="admin",
        )
        vol_b, _ = plane.create_resource(
            org_id=org_b, project_id=proj_b, kind="volume", name="data-b", size="vol-replicated-20", role="admin",
        )
        vm_a, _ = plane.create_resource(
            org_id=org_a, project_id=proj_a, kind="vm", name="app-a", size="vm-standard-2",
            spec={"networkId": net_a["id"]}, role="admin",
        )
        vm_b, _ = plane.create_resource(
            org_id=org_b, project_id=proj_b, kind="vm", name="app-b", size="vm-standard-2",
            spec={"networkId": net_b["id"], "volumeIds": [vol_b["id"]]}, role="admin",
        )
        plane.reconcile_all()

        # Start ephemeral HTTP API bound strictly to loopback on an OS-assigned port.
        handler = cloud_api.make_handler(plane, {}, rate_limiter=cloud_api.RateLimiter(max_requests=0))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        base_url = f"http://127.0.0.1:{server.server_address[1]}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        # 1. Cross-project HTTP read refusal (resources, quotas, manifests, events).
        st_list, _ = _http_call(base_url, "GET", f"/v1/projects/{org_b}/{proj_b}/resources", key_a["token"])
        st_get, _ = _http_call(base_url, "GET", f"/v1/projects/{org_a}/{proj_a}/resources/{vm_b['id']}", key_a["token"])
        st_man, _ = _http_call(base_url, "GET", f"/v1/projects/{org_a}/{proj_a}/manifests/{vm_b['id']}", key_a["token"])
        st_own, body_own = _http_call(base_url, "GET", f"/v1/projects/{org_a}/{proj_a}/resources", key_a["token"])
        record(
            "api_cross_project_read_refused",
            st_list == 403 and st_get == 404 and st_man == 404 and st_own == 200 and len(body_own["items"]) == 2,
            f"list={st_list}, get_other={st_get}, manifest_other={st_man}, own={st_own}",
        )

        # 2. Cross-project API key revocation refusal (IDOR check).
        st_rev, _ = _http_call(
            base_url, "DELETE", f"/v1/projects/{org_a}/{proj_a}/keys/{key_b['key']['id']}", key_a["token"]
        )
        st_b_still_valid, _ = _http_call(base_url, "GET", f"/v1/projects/{org_b}/{proj_b}/resources", key_b["token"])
        record(
            "api_cross_project_key_revoke_refused",
            st_rev in (403, 404) and st_b_still_valid == 200,
            f"revoke_other={st_rev}, beta_key_still_valid={st_b_still_valid}",
        )

        # 3. MCP cross-project manifest render refusal.
        mcp_a = cloud_mcp.McpServer(plane, plane.authenticate_api_key(key_a["token"]))
        resp_mcp_other = mcp_a.handle({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "swirl_render_manifests", "arguments": {"resource_id": vm_b["id"]}},
        })
        mcp_other_blocked = bool(resp_mcp_other.get("result", {}).get("isError"))
        record(
            "mcp_cross_project_render_refused",
            mcp_other_blocked,
            f"isError={mcp_other_blocked}",
        )

        # 4. MCP agent prod mutation refusal + audit event recorded.
        mcp_agent = cloud_mcp.McpServer(plane, plane.authenticate_api_key(agent_a["token"]))
        resp_prod = mcp_agent.handle({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "swirl_create_sandbox_resource",
                "arguments": {"kind": "vm", "name": "illegal-prod", "size": "vm-standard-2", "env": "prod"},
            },
        })
        events_a = plane.list_audit_events(org_a, proj_a, limit=20)
        denied_logged = any(e["result"] == "denied" and e["action"] == "resource.create" for e in events_a)
        record(
            "mcp_agent_prod_mutation_refused",
            bool(resp_prod.get("result", {}).get("isError")) and denied_logged,
            f"isError={resp_prod.get('result', {}).get('isError')}, denied_logged={denied_logged}",
        )

        # 5. Cross-project network/volume dependency attachment refusal.
        bad_vm, _ = plane.create_resource(
            org_id=org_a, project_id=proj_a, kind="vm", name="steal-net", size="vm-standard-2",
            spec={"networkId": net_b["id"], "volumeIds": [vol_b["id"]]}, role="admin",
        )
        cross_dep_blocked = False
        try:
            plane._validate_dependencies(bad_vm)
        except cp.AuthorizationError:
            cross_dep_blocked = True
        record(
            "cross_project_network_volume_attach_refused",
            cross_dep_blocked,
            f"authorization_error_raised={cross_dep_blocked}",
        )

        # 6. Cross-project VPC peering self-approval refusal.
        peer = plane.request_peering(net_a["id"], net_b["id"], actor="alice", role="owner")
        self_approve_blocked = False
        try:
            plane.approve_peering(
                peer["id"], actor="alice", role="owner",
                approver_org_id=org_a, approver_project_id=proj_a,
            )
        except cp.AuthorizationError:
            self_approve_blocked = True
        record(
            "cross_project_peering_self_approval_refused",
            self_approve_blocked,
            f"self_approval_blocked={self_approve_blocked}",
        )

        # 7. Rendered Cozystack manifest namespace + Kube-OVN VPC + default-deny NetworkPolicy isolation.
        mans_a = plane.render_resource_manifests(net_a["id"])
        mans_b = plane.render_resource_manifests(net_b["id"])
        ns_a = {m["metadata"]["namespace"] for m in mans_a if "namespace" in m["metadata"]}
        ns_b = {m["metadata"]["namespace"] for m in mans_b if "namespace" in m["metadata"]}
        vpcs_a = {m["metadata"]["name"] for m in mans_a if m["kind"] == "Vpc"}
        vpcs_b = {m["metadata"]["name"] for m in mans_b if m["kind"] == "Vpc"}
        has_netpol_a = any(m["kind"] == "NetworkPolicy" for m in mans_a)
        has_netpol_b = any(m["kind"] == "NetworkPolicy" for m in mans_b)
        record(
            "manifest_namespace_and_network_isolation",
            bool(ns_a) and bool(ns_b) and ns_a.isdisjoint(ns_b) and vpcs_a.isdisjoint(vpcs_b) and has_netpol_a and has_netpol_b,
            f"ns_a={sorted(ns_a)}, ns_b={sorted(ns_b)}, netpol=({has_netpol_a},{has_netpol_b})",
        )

        # 8. Org suspension isolates blast radius to suspended org only.
        plane.suspend_organization(org_b, reason="canary-abuse-test", actor="secops", role="admin")
        st_b_after, _ = _http_call(base_url, "GET", f"/v1/projects/{org_b}/{proj_b}/resources", key_b["token"])
        st_a_after, _ = _http_call(base_url, "GET", f"/v1/projects/{org_a}/{proj_a}/resources", key_a["token"])
        vm_b_after = plane.get_resource(vm_b["id"])
        vm_a_after = plane.get_resource(vm_a["id"])
        record(
            "org_suspension_revokes_access",
            st_b_after == 401 and st_a_after == 200 and vm_b_after["desired_state"] == "stopped" and vm_a_after["desired_state"] == "running",
            f"beta_http={st_b_after}, alpha_http={st_a_after}, vm_b={vm_b_after['desired_state']}, vm_a={vm_a_after['desired_state']}",
        )

    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=5)
        try:
            _cleanup_canaries(plane, [org_a, org_b])
        finally:
            plane.close()
        if ephemeral_dir is not None:
            ephemeral_dir.cleanup()

    all_passed = all(c["passed"] for c in checks)
    return {
        "passed": all_passed,
        "total": len(checks),
        "failed": sum(1 for c in checks if not c["passed"]),
        "checks": checks,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", help="Optional existing control-plane SQLite DB (canary rows are cleaned up)")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = parser.parse_args()

    report = run_isolation_checks(db_path=args.db)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for chk in report["checks"]:
            tag = "PASS" if chk["passed"] else "FAIL"
            print(f"[{tag}] {chk['name']}: {chk['detail']}")
        print(f"Summary: {report['total'] - report['failed']}/{report['total']} passed")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
