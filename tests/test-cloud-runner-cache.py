#!/usr/bin/env python3
"""Tests for VM CI runner build cache, GitHub runs-on labels, change-skip & audited debug SSH (TODO §57)."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cloud_runner_cache as rc  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudRunnerCacheTests(unittest.TestCase):
    def test_runs_on_mapping_cache_lru_expiry_skip_and_audited_debug_ssh(self):
        # 1. GitHub runs-on: swirl-<size> mapping
        m1 = rc.parse_github_runs_on("swirl-2x8")
        self.assertEqual((m1["size"], m1["arch"], m1["vcpu"]), ("swirl-2x8", "x86_64", 2))
        m2 = rc.parse_github_runs_on("swirl-4x16-arm64")
        self.assertEqual((m2["size"], m2["arch"], m2["vcpu"]), ("swirl-4x16", "arm64", 4))
        with self.assertRaises(rc.RunnerCacheError):
            rc.parse_github_runs_on("swirl-nonexistent-99")

        # 2. Change-based build skip
        self.assertTrue(rc.compute_skip_decision(["docs/guide.md", "README.md"], ["src/*", "pom.xml"])["skip"])
        self.assertFalse(rc.compute_skip_decision(["docs/guide.md", "src/main.py"], ["src/*", "pom.xml"])["skip"])

        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(Path(tmp) / "rc.sqlite3", driver=cozystack_driver.InMemoryCozystackDriver())
            try:
                t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
                # 3. Runner manifest renders persistent cache PVC + GitHub runs-on label
                runner, _ = plane.create_resource(
                    org_id="acme", project_id="web", kind="runner", name="gh-runner-1",
                    size="swirl-2x8", spec={"cacheVolumeGiB": 20, "githubRunsOnLabel": "swirl-2x8"},
                    role="admin", now=t0,
                )
                plane.reconcile_all(now=t0)
                docs = plane.render_resource_manifests(runner["id"])
                self.assertEqual([d["kind"] for d in docs], ["VirtualMachineInstance", "PersistentVolumeClaim"])
                self.assertEqual(docs[0]["metadata"]["labels"]["swirl-cloud.io/github-runs-on"], "swirl-2x8")
                self.assertEqual(docs[1]["spec"]["resources"]["requests"]["storage"], "20Gi")

                # 4. Persistent project/branch cache with LRU eviction & TTL expiry
                rc.put_cache_entry(
                    plane, org_id="acme", project_id="web", branch="main", cache_key="maven-v1",
                    size_mib=600, digest="sha256:aaa", ttl_days=7, max_project_cache_mib=1000, now=t0,
                )
                hit = rc.get_cache_entry(
                    plane, org_id="acme", project_id="web", branch="main", cache_key="maven-v1",
                    now=t0 + timedelta(hours=1),
                )
                self.assertIsNotNone(hit)
                self.assertEqual(hit["digest"], "sha256:aaa")

                # Second entry pushes over 1000 MiB -> LRU evicts maven-v1 cleanly
                put2 = rc.put_cache_entry(
                    plane, org_id="acme", project_id="web", branch="main", cache_key="maven-v2",
                    size_mib=700, digest="sha256:bbb", ttl_days=7, max_project_cache_mib=1000,
                    now=t0 + timedelta(hours=2),
                )
                self.assertEqual(put2["evicted"], ["maven-v1"])
                # Expired past 7 days returns None
                self.assertIsNone(rc.get_cache_entry(
                    plane, org_id="acme", project_id="web", branch="main", cache_key="maven-v2",
                    now=t0 + timedelta(days=9),
                ))

                # 5. Time-bounded debug SSH on failed runner: viewer refused, >60m refused, developer granted & audited
                with self.assertRaises(cp.AuthorizationError):
                    rc.grant_failed_job_ssh(
                        plane, org_id="acme", project_id="web", runner_id=runner["id"],
                        ttl_minutes=15, actor="bob", role="viewer", now=t0,
                    )
                with self.assertRaises(rc.RunnerCacheError):
                    rc.grant_failed_job_ssh(
                        plane, org_id="acme", project_id="web", runner_id=runner["id"],
                        ttl_minutes=180, actor="alice", role="developer", now=t0,
                    )
                with self.assertRaises(rc.RunnerCacheError):
                    rc.grant_failed_job_ssh(
                        plane, org_id="acme", project_id="web", runner_id=runner["id"],
                        ttl_minutes=True, actor="alice", role="developer", now=t0,
                    )
                with self.assertRaises(cp.AuthorizationError):
                    rc.grant_failed_job_ssh(
                        plane, org_id="acme", project_id="web", runner_id=runner["id"],
                        ttl_minutes=15, actor="alice", role="developer",
                        allowed_actions={"resource.read"}, now=t0,
                    )
                with self.assertRaises(rc.RunnerCacheError):
                    rc.put_cache_entry(
                        plane, org_id="acme", project_id="web", branch="main", cache_key="bad-ttl",
                        size_mib=10, digest="sha256:bad", ttl_days=0, now=t0,
                    )
                grant = rc.grant_failed_job_ssh(
                    plane, org_id="acme", project_id="web", runner_id=runner["id"],
                    ttl_minutes=30, actor="alice", role="developer", now=t0,
                )
                self.assertEqual(grant["ttl_minutes"], 30)
                events = plane.list_audit_events("acme", "web", limit=20)
                self.assertTrue(any(e["action"] == "runner.debug_ssh" and e["actor"] == "alice" for e in events))
            finally:
                plane.close()


if __name__ == "__main__":
    unittest.main()
