#!/usr/bin/env python3
"""Guards for the control calendar: the catalog is valid, a duty never done or past
its period is overdue and one done within it is not, recording keeps other duties,
and the status report names each overdue duty with how to do it."""
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import duties  # noqa: E402

NOW = datetime(2026, 11, 14, tzinfo=timezone.utc)


class ControlCalendarTest(unittest.TestCase):
    def test_catalog(self):
        catalog = duties.catalog()
        self.assertIn("access-review", catalog)
        for duty in catalog.values():
            self.assertTrue(duty["name"] and duty["done_by"] and duty["evidence"], duty["id"])
            self.assertGreater(duty["every_days"], 0)

    def test_overdue(self):
        catalog = duties.catalog()
        rows = {duty["id"]: days for duty, _, days in duties.status(catalog, {
            "access-review": {"done": "2026-10-01T00:00:00Z"},   # within 92 days
            "game-day": {"done": "2026-09-01T00:00:00Z"},        # 31-day period passed
        }, NOW)}
        self.assertIsNone(rows["access-review"])
        self.assertEqual(43, rows["game-day"])
        self.assertEqual(-1, rows["restore-drill"])               # never done

    def test_record_keeps_other_duties(self):
        stored = {"completions": json.dumps({"game-day": {"done": "2026-11-01T00:00:00Z", "by": "ops", "note": ""}})}
        applied = []
        def kubectl(*args, stdin=None):
            if args[2] == "get":
                return stored["completions"]
            applied.append(json.loads(stdin))
            return ""
        with mock.patch.object(duties, "kubectl", side_effect=kubectl), mock.patch.object(duties, "journal") as journal:
            entry = duties.record("access-review", "sheets", by="ada", when=NOW)
            with self.assertRaises(ValueError):
                duties.record("not-a-duty")
        journal.assert_called_once_with("access-review", entry)
        completions = json.loads(applied[0]["data"]["completions"])
        self.assertEqual({"game-day", "access-review"}, set(completions))
        self.assertEqual({"done": "2026-11-14T00:00:00Z", "by": "ada", "note": "sheets"}, entry)
        self.assertEqual(("infra", "swirl-cloud-duties"), (applied[0]["metadata"]["namespace"], applied[0]["metadata"]["name"]))

    def test_each_completion_goes_to_the_host_journal(self):
        entry = {"done": "2026-11-14T00:00:00Z", "by": "ada", "note": "sheets"}
        with mock.patch.object(duties.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="")) as run:
            duties.journal("access-review", entry)
        command = run.call_args.args[0]
        self.assertEqual(["logger", "--tag", "swirl-cloud-duty", "--priority", "auth.notice", "--"], command[:6])
        self.assertEqual({"duty": "access-review", **entry}, json.loads(command[6]))
        # No logger (a pod) or a refusal: the ConfigMap keeps it, and the person is told.
        for effect in (FileNotFoundError("logger"), None):
            with self.subTest(effect=effect), mock.patch("sys.stderr") as stderr, \
                    mock.patch.object(duties.subprocess, "run", side_effect=effect,
                                      return_value=mock.Mock(returncode=1, stderr="no /dev/log")):
                duties.journal("access-review", entry)
            self.assertIn("ConfigMap only", "".join(call.args[0] for call in stderr.write.call_args_list))

    def test_status_report_names_overdue_duties(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("verify", ROOT / "scripts/verify-platform.py")
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)
        report = verify.Report()
        with mock.patch.object(duties, "recorded", return_value={}), \
                mock.patch.object(duties, "publish_catalog") as pub, \
                mock.patch.object(duties, "kubectl", side_effect=AssertionError("unit test must never hit live cluster")):
            verify.check_duties(report)
        pub.assert_called_once()
        result = report.results[0]
        self.assertEqual(("WARN", "Periodic duties"), (result["status"], result["check"]))
        self.assertTrue(any(line.startswith("restore-drill - never done - ") for line in result["details"]))

    def test_publish_catalog_patches_catalog_only_without_touching_completions(self):
        calls = []
        def kubectl(*args, stdin=None):
            calls.append((args, stdin))
            if "get" in args:
                return "configmap/swirl-cloud-duties\n"
            return ""
        with mock.patch.object(duties, "kubectl", side_effect=kubectl):
            duties.publish_catalog()
        self.assertEqual(2, len(calls))
        patch_args, _ = calls[1]
        self.assertIn("patch", patch_args)
        payload = json.loads(patch_args[patch_args.index("-p") + 1])
        self.assertIn("catalog", payload["data"])
        self.assertNotIn("completions", payload["data"])


    def test_status_report_shows_the_storage_profile_and_space(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("verify", ROOT / "scripts/verify-platform.py")
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)
        gib = 2 ** 30
        def node(scheduling=True, disk_scheduling=True):
            return {"spec": {"allowScheduling": scheduling, "disks": {"d": {"allowScheduling": disk_scheduling, "storageReserved": 200 * gib}}},
                    "status": {"diskStatus": {"d": {"storageMaximum": 1000 * gib}}}}
        # Two schedulable disks of 1000 GiB with a 200 GiB reserve each; the other two are excluded.
        nodes = [node(), node(), node(scheduling=False), node(disk_scheduling=False)]
        self.assertEqual((1600, 800), verify.longhorn_space.storage_space(nodes, 2))
        self.assertEqual((1600, 533), verify.longhorn_space.storage_space(nodes, 3))
        topology = {"data": {"longhornStorageProfile": "two-copies", "longhornReplicaCount": "2"}}
        report = verify.Report()
        with mock.patch.object(verify, "kubectl", return_value=topology), mock.patch.object(verify, "items", return_value=nodes):
            verify.check_storage_profile(report)
        self.assertEqual(("PASS", "two-copies, 2 copies of each volume: about 800 GiB for data of 1600 GiB usable"),
                         (report.results[0]["status"], report.results[0]["summary"]))
        report = verify.Report()
        with mock.patch.object(verify, "kubectl", side_effect=RuntimeError("not found")):
            verify.check_storage_profile(report)
        self.assertEqual("WARN", report.results[0]["status"])


if __name__ == "__main__":
    unittest.main()
