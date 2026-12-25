#!/usr/bin/env python3
"""Unit and HTTP API tests for Live GitLab GitOps & App Onboarding MR workflows (TODO §67 B)."""

from __future__ import annotations

import base64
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
import live_gitlab_ops  # noqa: E402

SPEC = importlib.util.spec_from_file_location("cloud_api_gl_test", ROOT / "scripts/cloud-api.py")
cloud_api = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(cloud_api)


def make_mock_gitlab():
    commits: list[dict] = []
    mrs: list[dict] = []
    values_yaml = "publicDomain: example.eu\npulp:\n  enabled: false\n"

    def transport(method: str, path: str, body: dict | None, headers: dict[str, str]) -> tuple[int, str]:
        if headers.get("PRIVATE-TOKEN") != "glpat-mock":
            return 401, json.dumps({"message": "401 Unauthorized"})
        if method == "GET" and path.startswith("/groups/acme/projects"):
            return 200, json.dumps([
                {"id": 10, "name": "swirl-cloud", "path_with_namespace": "acme/swirl-cloud", "default_branch": "main", "web_url": "https://git.example.eu/acme/swirl-cloud"},
                {"id": 11, "name": "shop-api", "path_with_namespace": "acme/shop-api", "default_branch": "main", "web_url": "https://git.example.eu/acme/shop-api"},
            ])
        if method == "GET" and path.startswith("/groups/acme/merge_requests"):
            return 200, json.dumps(mrs)
        if method == "GET" and path.startswith("/projects/10/pipelines"):
            return 200, json.dumps([
                {"id": 4200, "iid": 200, "status": "success", "ref": "main", "sha": "aaaaaaaa1111", "web_url": "https://git.example.eu/acme/swirl-cloud/-/pipelines/4200", "created_at": "2026-12-19T01:10:00Z"},
                {"id": 4199, "iid": 199, "status": "failed", "ref": "main", "sha": "7e7dd40a1111", "web_url": "https://git.example.eu/acme/swirl-cloud/-/pipelines/4199", "created_at": "2026-12-19T01:05:00Z"},
            ])
        if method == "GET" and path.startswith("/projects/11/pipelines"):
            return 200, json.dumps([])
        if method == "GET" and "/repository/files/k8s%2Fvalues.yaml" in path:
            return 200, json.dumps({"content": base64.b64encode(values_yaml.encode("utf-8")).decode("ascii")})
        if method == "GET" and "/repository/files/swirl-app.yaml" in path:
            return 404, json.dumps({"message": "404 File Not Found"})
        if method == "GET" and "/repository/files/.gitlab-ci.yml" in path:
            return 200, json.dumps({"content": base64.b64encode(b"stages: [test]\n").decode("ascii")})
        if method == "POST" and path.endswith("/repository/commits"):
            commits.append(body or {})
            return 201, json.dumps({"id": "deadbeef1234567890"})
        if method == "POST" and path.endswith("/merge_requests"):
            iid = len(mrs) + 1
            mr = {
                "id": 100 + iid,
                "iid": iid,
                "project_id": 10,
                "title": (body or {}).get("title", ""),
                "state": "opened",
                "source_branch": (body or {}).get("source_branch", ""),
                "target_branch": (body or {}).get("target_branch", "main"),
                "web_url": f"https://git.example.eu/acme/repo/-/merge_requests/{iid}",
                "author": {"username": "console-bot"},
                "updated_at": "2026-12-14T16:20:00Z",
            }
            mrs.append(mr)
            return 201, json.dumps(mr)
        return 404, json.dumps({"message": f"unhandled {method} {path}"})

    client = live_gitlab_ops.LiveGitLabClient(
        base_url="http://gitlab.internal",
        token="glpat-mock",
        group_path="acme",
        gitops_project="acme/swirl-cloud",
        transport=transport,
    )
    return client, commits, mrs


class LiveGitLabOpsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(Path(self.tmp.name) / "cloud.db")
        self.gl, self.commits, self.mrs = make_mock_gitlab()
        self.tokens = {
            "admin-tok": {"actor": "alice@example.eu", "role": "admin"},
            "dev-tok": {"actor": "bob@example.eu", "role": "developer"},
            "viewer-tok": {"actor": "eve@example.eu", "role": "viewer"},
        }
        handler = cloud_api.make_handler(self.plane, self.tokens, live_gitlab=self.gl)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.srv.server_port
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.plane.close()
        self.tmp.cleanup()

    def req(self, method: str, path: str, body: dict | None = None, token: str = "admin-tok") -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {token}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        r = Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_values_toggle_patching_and_branch_guard(self) -> None:
        patched = live_gitlab_ops.patch_values_yaml_toggle("pulp:\n  enabled: false\n", "pulp.enabled", True)
        self.assertIn("  enabled: true", patched)

        nested = live_gitlab_ops.patch_values_yaml_toggle("publicDomain: example.eu\n", "autoscaling.keda.enabled", True)
        self.assertIn("autoscaling:\n  keda:\n    enabled: true", nested)

        with self.assertRaises(live_gitlab_ops.LiveGitLabError):
            self.gl.create_commit_mr("acme/swirl-cloud", branch="main", title="bad", description="", actions=[{"action": "update", "file_path": "a", "content": "b"}])
        with self.assertRaises(live_gitlab_ops.LiveGitLabError):
            self.gl.create_commit_mr("acme/swirl-cloud", branch="console/../../main", title="bad", description="", actions=[{"action": "update", "file_path": "a", "content": "b"}])
        with self.assertRaises(live_gitlab_ops.LiveGitLabError):
            self.gl.create_commit_mr("acme/swirl-cloud", branch="console/valid-branch", target_branch="../evil", title="bad", description="", actions=[{"action": "update", "file_path": "a", "content": "b"}])

        # YAML block injection & empty/control segments in values_toggle must be rejected
        for bad_toggle in (
            "foo:\n  bar: evil\nbaz.enabled",
            "foo: true # comment.enabled",
            "foo..enabled",
            "foo/bar.enabled",
            "a.b.c.d.e.f.g.h.enabled",
        ):
            with self.assertRaises(live_gitlab_ops.LiveGitLabError, msg=bad_toggle):
                live_gitlab_ops.patch_values_yaml_toggle("publicDomain: example.eu\n", bad_toggle, True)

    def test_gitlab_projects_module_mr_and_onboard_mr(self) -> None:
        code, me = self.req("GET", "/v1/me")
        self.assertEqual(200, code)
        self.assertTrue(me["live_gitlab"])

        code, projs = self.req("GET", "/v1/live/gitlab/projects")
        self.assertEqual(200, code, projs)
        self.assertEqual(len(projs["projects"]), 2)

        # Developer cannot open platform module MR; admin can
        code, denied = self.req("POST", "/v1/live/gitlab/module-mr", {"module": "pulp", "values_toggle": "pulp.enabled", "enabled": True}, token="dev-tok")
        self.assertEqual(403, code, denied)

        code, mod_mr = self.req("POST", "/v1/live/gitlab/module-mr", {"module": "pulp", "values_toggle": "pulp.enabled", "enabled": True}, token="admin-tok")
        self.assertEqual(201, code, mod_mr)
        self.assertEqual(mod_mr["iid"], 1)
        self.assertTrue(mod_mr["sourceBranch"].startswith("console/module-enable-pulp-"))
        self.assertIn("  enabled: true", self.commits[-1]["actions"][0]["content"])

        # Developer can open onboarding MR (creates swirl-app.yaml and updates .gitlab-ci.yml)
        code, app_mr = self.req(
            "POST",
            "/v1/live/gitlab/onboard-mr",
            {
                "project": 11,
                "app_name": "shop-api",
                "swirl_app_yaml": "name: shop-api\n",
                "gitlab_ci_yaml": "include: []\n",
            },
            token="dev-tok",
        )
        self.assertEqual(201, code, app_mr)
        self.assertEqual(app_mr["iid"], 2)
        actions = {a["file_path"]: a["action"] for a in self.commits[-1]["actions"]}
        self.assertEqual(actions, {"swirl-app.yaml": "create", ".gitlab-ci.yml": "update"})

        # Open MRs list returns both MRs
        code, mrs = self.req("GET", "/v1/live/gitlab/merge-requests?state=opened")
        self.assertEqual(200, code, mrs)
        self.assertEqual(len(mrs["mergeRequests"]), 2)

        # CI failure forensics returns real pipelineId and projectId (never null)
        code, cif = self.req("GET", "/v1/live/gitlab/ci/failures", token="dev-tok")
        self.assertEqual(200, code, cif)
        self.assertTrue(cif["available"])
        self.assertEqual(len(cif["recentFailures"]), 1)
        self.assertEqual(cif["recentFailures"][0]["id"], 4199)
        self.assertEqual(cif["recentFailures"][0]["projectId"], 10)

    def test_offboard_user_by_email_handles_removal_403_and_absent(self) -> None:
        # 1. Direct removal succeeds
        def tx_ok(method, path, body, headers):
            if method == "GET" and "/members/all" in path:
                return 200, json.dumps([{"id": 77, "username": "claire", "email": "claire@example.eu", "access_level": 30}])
            if method == "DELETE" and path.endswith("/members/77"):
                return 204, ""
            return 404, "{}"

        gl1 = live_gitlab_ops.LiveGitLabClient(base_url="http://gitlab", token="t", group_path="swirl", transport=tx_ok)
        r1 = gl1.offboard_user_by_email("claire@example.eu")
        self.assertTrue(r1["found"])
        self.assertTrue(r1["removed"])
        self.assertEqual(r1["status"], "removed")

        # 2. Developer-scoped 403 reports honestly
        def tx_403(method, path, body, headers):
            if method == "GET" and "/members/all" in path:
                return 200, json.dumps([{"id": 88, "username": "bob", "access_level": 30}])
            if method == "DELETE":
                return 403, json.dumps({"message": "403 Forbidden"})
            return 404, "{}"

        gl2 = live_gitlab_ops.LiveGitLabClient(base_url="http://gitlab", token="t", group_path="swirl", transport=tx_403)
        r2 = gl2.offboard_user_by_email("bob@example.eu")
        self.assertTrue(r2["found"])
        self.assertFalse(r2["removed"])
        self.assertEqual(r2["status"], "insufficient_token_scope")

        # 3. Absent member
        def tx_none(method, path, body, headers):
            return 200, "[]"

        gl3 = live_gitlab_ops.LiveGitLabClient(base_url="http://gitlab", token="t", group_path="swirl", transport=tx_none)
        r3 = gl3.offboard_user_by_email("nobody@example.eu")
        self.assertFalse(r3["found"])
        self.assertEqual(r3["status"], "no_direct_group_membership")

        # 4. Mismatched email must NEVER fall back to username local-part collision
        deleted_ids: list[str] = []

        def tx_collision(method, path, body, headers):
            if method == "GET" and "/members/all" in path:
                return 200, json.dumps([
                    {"id": 91, "username": "alice", "email": "alice@company.eu", "access_level": 40},
                ])
            if method == "DELETE":
                deleted_ids.append(path)
                return 204, ""
            return 404, "{}"

        gl4 = live_gitlab_ops.LiveGitLabClient(base_url="http://gitlab", token="t", group_path="swirl", transport=tx_collision)
        r4 = gl4.offboard_user_by_email("alice@vendor.example")
        self.assertFalse(r4["found"])
        self.assertFalse(r4["removed"])
        self.assertEqual(r4["status"], "no_direct_group_membership")
        self.assertEqual(deleted_ids, [])

    def test_open_observability_mr_for_alert_rule_and_log_drain(self) -> None:
        code, mr = self.req(
            "POST",
            "/v1/live/gitlab/observability-mr",
            {"kind": "alert-rule", "name": "shop-nightly", "yaml": "groups:\n  - name: shop\n"},
        )
        self.assertEqual(201, code, mr)
        self.assertTrue(mr["sourceBranch"].startswith("console/alert-rule-shop-nightly-"))

    def test_list_and_retry_gitlab_pipelines(self) -> None:
        def tx(method, path, body, headers):
            if method == "GET" and "/groups/" in path and "/projects" in path:
                return 200, json.dumps([{"id": 2, "name": "swirl-cloud", "path_with_namespace": "swirl/swirl-cloud", "default_branch": "main", "web_url": "https://gitlab.example.eu/swirl/swirl-cloud"}])
            if method == "GET" and path.startswith("/projects/2/pipelines/901/jobs"):
                return 200, json.dumps([{"id": 5001, "name": "validate:repository", "stage": "validate", "status": "success", "duration": 182.4, "allow_failure": False, "runner": {"description": "swirl-runner"}, "web_url": "https://gitlab.example.eu/swirl/swirl-cloud/-/jobs/5001"}])
            if method == "GET" and path == "/projects/2/jobs/5001/trace":
                return 200, "\x1b[32mALL 356 TESTS PASSED\x1b[0m\n"
            if method == "GET" and path.startswith("/projects/2/pipelines?"):
                return 200, json.dumps([
                    {"id": 901, "iid": 90, "status": "success", "ref": "main", "sha": "abcdef1234567890", "web_url": "https://gitlab.example.eu/swirl/swirl-cloud/-/pipelines/901", "created_at": "2026-12-14T18:00:00Z", "updated_at": "2026-12-14T18:05:00Z"},
                    {"id": 900, "iid": 89, "status": "failed", "ref": "main", "sha": "1111222233334444", "web_url": "https://gitlab.example.eu/swirl/swirl-cloud/-/pipelines/900", "created_at": "2026-12-14T17:00:00Z", "updated_at": "2026-12-14T17:02:00Z"},
                ])
            if method == "POST" and path == "/projects/2/pipelines/900/retry":
                return 201, json.dumps({"id": 900, "status": "pending", "ref": "main", "web_url": "https://gitlab.example.eu/swirl/swirl-cloud/-/pipelines/900"})
            if method == "POST" and path == "/projects/2/pipelines/901/cancel":
                return 200, json.dumps({"id": 901, "status": "canceled", "ref": "main", "web_url": "https://gitlab.example.eu/swirl/swirl-cloud/-/pipelines/901"})
            if method == "POST" and path == "/projects/2/pipeline":
                return 201, json.dumps({"id": 902, "status": "created", "ref": body["ref"], "sha": "fedcba9876543210", "web_url": "https://gitlab.example.eu/swirl/swirl-cloud/-/pipelines/902"})
            return 404, "{}"

        gl = live_gitlab_ops.LiveGitLabClient(base_url="http://gitlab", token="t", group_path="swirl", transport=tx)
        res = gl.list_pipelines(per_project=4)
        self.assertTrue(res["available"])
        self.assertEqual(res["summary"]["total"], 2)
        self.assertEqual(res["summary"]["success"], 1)
        self.assertEqual(res["summary"]["failed"], 1)
        ret = gl.retry_pipeline(2, 900)
        self.assertEqual(ret["status"], "pending")
        jobs = gl.list_pipeline_jobs(2, 901)
        self.assertEqual(jobs["count"], 1)
        self.assertEqual(jobs["jobs"][0]["name"], "validate:repository")
        tr = gl.get_job_trace(2, 5001)
        self.assertEqual(tr["trace"], "ALL 356 TESTS PASSED\n")
        can = gl.cancel_pipeline(2, 901)
        self.assertEqual(can["status"], "canceled")
        trg = gl.trigger_pipeline(2, ref="main")
        self.assertEqual(trg["pipelineId"], 902)
        self.assertEqual(trg["status"], "created")
        with self.assertRaises(live_gitlab_ops.LiveGitLabError):
            gl.trigger_pipeline(2, ref="../bad")
        with self.assertRaises(live_gitlab_ops.LiveGitLabError):
            gl.trigger_pipeline(2, ref="-evil-flag")
        with self.assertRaises(live_gitlab_ops.LiveGitLabError):
            gl.retry_pipeline(True, 900)
        with self.assertRaises(live_gitlab_ops.LiveGitLabError):
            live_gitlab_ops.LiveGitLabClient(base_url="file:///etc/passwd", token="t", group_path="swirl")
        with self.assertRaises(live_gitlab_ops.LiveGitLabError):
            live_gitlab_ops.patch_values_yaml_toggle("", "pulp.enabled", "false")  # type: ignore[arg-type]

    def test_list_registry_repositories_and_tags(self) -> None:
        def tx(method, path, body, headers):
            if method == "GET" and path.startswith("/groups/swirl/registry/repositories"):
                return 200, json.dumps([
                    {"id": 15, "project_id": 4, "name": "api", "path": "swirl/shop/api", "location": "registry.example.eu/swirl/shop/api", "created_at": "2026-12-01T00:00:00Z"},
                    {"id": 24, "project_id": 4, "name": "api/cache", "path": "swirl/shop/api/cache", "location": "registry.example.eu/swirl/shop/api/cache", "created_at": "2026-12-01T00:00:00Z"},
                ])
            if method == "GET" and path.startswith("/projects/4/registry/repositories/15/tags"):
                return 200, json.dumps([{"name": "1.2.0", "path": "swirl/shop/api:1.2.0", "location": "registry.example.eu/swirl/shop/api:1.2.0"}])
            return 404, "{}"

        gl = live_gitlab_ops.LiveGitLabClient(base_url="http://gitlab", token="t", group_path="swirl", transport=tx)
        repos = gl.list_registry_repositories()
        self.assertTrue(repos["available"])
        self.assertEqual(repos["appRepoCount"], 1)
        self.assertEqual(repos["cacheRepoCount"], 1)
        tags = gl.list_registry_tags(4, 15)
        self.assertEqual(tags["count"], 1)
        self.assertEqual(tags["tags"][0]["name"], "1.2.0")


if __name__ == "__main__":
    unittest.main()
