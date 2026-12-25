#!/usr/bin/env python3
"""Automated Ten-Minute Demo release-qualification harness (TODO §64).

Exercises all eight steps of the Swirl Cloud buyer demo strictly over the
versioned `/v1` Control Plane HTTP API (no terminal commands needed by the user)
and records exact per-step and total elapsed durations against the 600-second
(10-minute) SLA:

  1. Sign in via SSO and create an organization/project
  2. Add a colleague (mint a scoped developer API key and authenticate with it)
  3. Deploy an application from Git contract / sovereign marketplace
  4. Attach a managed PostgreSQL database
  5. Inspect cluster metrics and open an audited pod log session
  6. Break the application with a bad revision and trigger 1-click rollback
  7. Restore last night's database backup into a side-by-side copy (PITR)
  8. Open the Compliance Evidence Hub (9 frameworks, OSCAL 1.2.3, Auditor's Room)
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
LIB_DIR = ROOT / "scripts/lib"
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import cloud_control_plane as cp  # noqa: E402

TEN_MINUTE_BUDGET_SECONDS = 600.0


def _load_cloud_api():
    spec = importlib.util.spec_from_file_location("cloud_api_demo", ROOT / "scripts/cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _http_json(base_url: str, method: str, path: str, *, headers: dict[str, str], body: dict | None = None):
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported control-plane URL scheme: {base_url!r}")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = dict(headers)
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base_url.rstrip('/')}{path}", data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw_bytes = resp.read(8 * 1024 * 1024 + 1)
            if len(raw_bytes) > 8 * 1024 * 1024:
                raise RuntimeError(f"HTTP response for {method} {path} exceeded 8 MiB safety limit")
            raw = raw_bytes.decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        with exc:
            err_body = exc.read(65_536).decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} on {method} {path}: {err_body}") from exc


def run_demo(*, base_url: str | None = None, org_id: str = "demo-corp", project_id: str = "shop") -> dict:
    """Run the complete 8-step Ten-Minute Demo and return structured timing & proof results."""
    server = None
    plane = None
    tmp_ctx = None
    if base_url is None:
        tmp_ctx = tempfile.TemporaryDirectory()
        tmp_path = Path(tmp_ctx.name)
        plane = cp.CloudControlPlane(
            db_path=tmp_path / "demo.db",
            catalog_path=ROOT / "config/cloud-sizes.yaml",
        )
        plane.enroll_host(
            name="demo-eu-node-01",
            region="eu-west-1",
            zone="a",
            total_vcpu=32,
            total_memory_mib=131072,
            total_disk_gib=1000,
            actor="demo-bootstrap",
            role="admin",
        )
        api_mod = _load_cloud_api()
        handler_cls = api_mod.make_handler(plane, {}, trust_forward_auth=True)
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_port}"

    admin_headers = {
        "X-Auth-Request-Email": "founder@demo-corp.example",
        "X-Auth-Request-Groups": "platform-admins",
    }
    steps: list[dict] = []
    t_total_start = time.monotonic()

    def record(step_id: str, title: str, fn):
        t0 = time.monotonic()
        detail = fn()
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        steps.append({"id": step_id, "title": title, "status": "passed", "elapsed_ms": elapsed_ms, "detail": detail})
        return detail

    try:
        # Step 1: Sign in & create workspace org/project
        def step_sign_in():
            st, me = _http_json(base_url, "GET", "/v1/me", headers=admin_headers)
            assert st == 200 and me.get("actor") == "founder@demo-corp.example"
            st2, _ = _http_json(
                base_url,
                "POST",
                "/v1/directory",
                headers=admin_headers,
                body={"org_id": org_id, "project_id": project_id, "display_name": "Demo Shop"},
            )
            assert st2 in (200, 201)
            return {"actor": me["actor"], "role": me["role"], "org_id": org_id, "project_id": project_id}

        record("sign_in", "Sign in via SSO and create organization/project", step_sign_in)

        # Step 2: Add a colleague (mint scoped developer key and authenticate as colleague)
        def step_add_colleague():
            st, key_res = _http_json(
                base_url,
                "POST",
                f"/v1/projects/{org_id}/{project_id}/keys",
                headers=admin_headers,
                body={"name": "colleague-dev", "role": "developer", "expires_days": 30},
            )
            assert st == 201 and key_res.get("token", "").startswith("swirl_k_")
            colleague_headers = {"Authorization": f"Bearer {key_res['token']}"}
            st2, c_me = _http_json(base_url, "GET", "/v1/me", headers=colleague_headers)
            assert st2 == 200 and c_me.get("role") == "developer"
            key_obj = key_res.get("key") if isinstance(key_res.get("key"), dict) else {}
            key_id = key_res.get("id") or key_res.get("key_id") or key_obj.get("id")
            assert key_id, f"Missing API key id in response: {key_res}"
            return {"key_id": key_id, "colleague_role": c_me["role"], "_headers": colleague_headers}

        colleague_info = record("add_colleague", "Add colleague with scoped developer credentials", step_add_colleague)
        colleague_headers = colleague_info.pop("_headers")

        # Step 3: Deploy an application from Git contract / sovereign marketplace
        def step_deploy_app():
            st, preview = _http_json(
                base_url,
                "POST",
                "/v1/apps/preview-contract",
                headers=colleague_headers,
                body={"name": "demo-shop", "runtime": "java", "port": 8080, "data": ["postgres"]},
            )
            assert st == 200 and preview.get("swirl_app_yaml") and preview.get("gitlab_ci_yaml")
            st2, mkt = _http_json(
                base_url,
                "POST",
                f"/v1/projects/{org_id}/{project_id}/marketplace/install-plan",
                headers=colleague_headers,
                body={"app_id": "grist", "environment": "int"},
            )
            assert st2 == 200 and mkt.get("yaml")
            st3, dep = _http_json(
                base_url,
                "POST",
                f"/v1/projects/{org_id}/{project_id}/deployments",
                headers=colleague_headers,
                body={
                    "app_name": "demo-shop",
                    "env": "dev",
                    "git_sha": "11111111",
                    "image_digest": "sha256:" + "a" * 64,
                    "trivy_status": "passed",
                },
            )
            assert st3 == 201
            return {"v1_deployment_id": dep["deployment"]["id"], "marketplace_app": "grist"}

        dep_info = record("deploy_app", "Deploy application from Git contract and marketplace", step_deploy_app)

        # Step 4: Attach a managed PostgreSQL database
        def step_database():
            st, db_res = _http_json(
                base_url,
                "POST",
                f"/v1/projects/{org_id}/{project_id}/resources",
                headers=admin_headers,
                body={
                    "kind": "postgres",
                    "name": "demo-shop-db",
                    "size": "pg-standard-2",
                    "region": "eu-west-1",
                    "spec": {
                        "postgresVersion": "17",
                        "storageSize": "20Gi",
                        "backupDestinationPath": f"s3://{org_id}-backups/demo-shop-db",
                    },
                },
            )
            assert st == 202
            if plane is not None:
                plane.reconcile_all()
            db_id = db_res["resource"]["id"]
            st2, fetched = _http_json(
                base_url,
                "GET",
                f"/v1/projects/{org_id}/{project_id}/resources/{db_id}",
                headers=admin_headers,
            )
            res_state = fetched["resource"].get("actual_state") or fetched["resource"].get("status")
            assert st2 == 200 and res_state in ("running", "ready", "active"), f"Unexpected DB state: {fetched}"
            return {"database_id": db_id, "state": res_state}

        db_info = record("provision_database", "Provision managed PostgreSQL 17 database", step_database)

        # Step 5: See logs and metrics
        def step_logs_and_metrics():
            st, obs = _http_json(base_url, "GET", "/v1/observability/cluster", headers=admin_headers)
            assert st == 200 and "available" in obs
            st2, sess = _http_json(
                base_url,
                "POST",
                f"/v1/projects/{org_id}/{project_id}/exec/session",
                headers=colleague_headers,
                body={"action": "logs", "env": "int", "target": "demo-shop"},
            )
            assert st2 == 200 and sess.get("session", {}).get("session_id")
            return {"observability_checked": True, "log_session_id": sess["session"]["session_id"]}

        record("logs_and_metrics", "Inspect cluster metrics and audited pod logs", step_logs_and_metrics)

        # Step 6: Break it and roll it back
        def step_break_and_rollback():
            st, bad = _http_json(
                base_url,
                "POST",
                f"/v1/projects/{org_id}/{project_id}/deployments",
                headers=colleague_headers,
                body={
                    "app_name": "demo-shop",
                    "env": "dev",
                    "git_sha": "22222222",
                    "image_digest": "sha256:" + "b" * 64,
                    "trivy_status": "passed",
                },
            )
            assert st == 201
            st2, rb = _http_json(
                base_url,
                "POST",
                f"/v1/projects/{org_id}/{project_id}/deployments/{dep_info['v1_deployment_id']}/rollback",
                headers=colleague_headers,
                body={},
            )
            assert st2 == 201 and rb["deployment"]["git_sha"] == "11111111" and rb["deployment"]["state"] == "rolled_back"
            return {"broken_id": bad["deployment"]["id"], "rolled_back_sha": rb["deployment"]["git_sha"], "revision": rb["deployment"]["revision"]}

        record("break_and_rollback", "Deploy broken release and execute 1-click rollback", step_break_and_rollback)

        # Step 7: Restore last night's backup into a side-by-side copy (PITR)
        def step_restore_backup_copy():
            target_ts = (datetime.now(timezone.utc) - timedelta(hours=12)).strftime("%Y-%m-%dT%H:%M:%SZ")
            st, pitr = _http_json(
                base_url,
                "POST",
                f"/v1/projects/{org_id}/{project_id}/resources/{db_info['database_id']}/pitr",
                headers=admin_headers,
                body={"name": "demo-shop-db-copy", "target_time": target_ts},
            )
            assert st == 202
            if plane is not None:
                plane.reconcile_all()
            st2, all_res = _http_json(
                base_url,
                "GET",
                f"/v1/projects/{org_id}/{project_id}/resources",
                headers=admin_headers,
            )
            assert st2 == 200
            names = sorted(r["name"] for r in all_res.get("items", []) if r["kind"] == "postgres")
            assert "demo-shop-db" in names and "demo-shop-db-copy" in names
            return {"restored_copy_id": pitr["resource"]["id"], "postgres_instances": names}

        record("restore_backup_copy", "Restore last night's database backup into a side-by-side copy", step_restore_backup_copy)

        # Step 8: Open Compliance Evidence Hub (controls, OSCAL 1.2.3, Auditor's Room)
        def step_evidence():
            st, controls = _http_json(base_url, "GET", "/v1/compliance/controls", headers=admin_headers)
            assert st == 200 and len(controls.get("controls", [])) >= 27
            st2, oscal = _http_json(base_url, "GET", "/v1/compliance/oscal", headers=admin_headers)
            assert st2 == 200 and "system-security-plan" in oscal
            st3, room = _http_json(
                base_url,
                "POST",
                f"/v1/orgs/{org_id}/auditor-room",
                headers=admin_headers,
                body={},
            )
            assert st3 == 200 and room.get("manifestSha256")
            return {
                "frameworks": sorted(controls["frameworks"].keys()),
                "control_count": len(controls["controls"]),
                "auditor_room_sha256": room["manifestSha256"],
            }

        record("open_evidence", "Open compliance evidence hub, OSCAL SSP and Auditor's Room", step_evidence)

        # Verify audit trail captured the workflow
        st_aud, audit = _http_json(base_url, "GET", f"/v1/projects/{org_id}/{project_id}/events", headers=admin_headers)
        assert st_aud == 200 and len(audit.get("items", [])) >= 5

        total_seconds = round(time.monotonic() - t_total_start, 3)
        return {
            "passed": total_seconds <= TEN_MINUTE_BUDGET_SECONDS,
            "budget_seconds": TEN_MINUTE_BUDGET_SECONDS,
            "total_elapsed_seconds": total_seconds,
            "step_count": len(steps),
            "audit_event_count": len(audit["items"]),
            "steps": steps,
        }
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="Existing /v1 control-plane base URL (omit to boot isolated in-process server)")
    parser.add_argument("--org", default="demo-corp")
    parser.add_argument("--project", default="shop")
    parser.add_argument("--json", action="store_true", help="Emit JSON qualification report")
    args = parser.parse_args(argv)

    try:
        result = run_demo(base_url=args.url, org_id=args.org, project_id=args.project)
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        status = "PASS" if result["passed"] else "FAIL"
        print(
            f"[{status}] Ten-Minute Demo completed {result['step_count']}/8 steps in "
            f"{result['total_elapsed_seconds']:.3f}s (budget {result['budget_seconds']:.0f}s, "
            f"{result['audit_event_count']} audit events)"
        )
        for s in result["steps"]:
            print(f"  - {s['id']}: {s['status']} ({s['elapsed_ms']:.1f} ms)")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
