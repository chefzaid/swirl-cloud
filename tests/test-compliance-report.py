#!/usr/bin/env python3
"""Guards for the compliance report: a control passes only with evidence and no
failing series, fails on any failing series, has no evidence when a query fails
or finds nothing, a manual control is attested only while every duty it names is
done, every PromQL expression of the control catalog parses, and every automated
check has a promtool test that turns it red when its control is turned off."""
import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("compliance", ROOT / "scripts/compliance-report.py")
compliance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compliance)
CATALOG = yaml.safe_load((ROOT / "k8s/files/compliance-controls.yaml").read_text())


class FakePrometheus:
    def __init__(self, answers):
        self.answers = answers

    def query(self, expr):
        answer = self.answers.get(expr, [])
        if isinstance(answer, Exception):
            raise answer
        return {"result": answer}


def series(value="1", **labels):
    return {"metric": labels, "value": [0, value]}


class ComplianceReport(unittest.TestCase):
    def test_statuses(self):
        catalog = {"frameworks": {"nis2": "NIS2"}, "controls": [
            {"id": "ok", "title": "OK", "objective": "", "frameworks": {"nis2": ["21"]},
             "checks": [{"id": "a", "description": "", "present": "up_a", "failing": "down_a"}]},
            {"id": "bad", "title": "Bad", "objective": "", "frameworks": {"nis2": ["21"]},
             "checks": [{"id": "b", "description": "", "present": "up_b", "failing": "down_b"}]},
            {"id": "none", "title": "None", "objective": "", "frameworks": {},
             "checks": [{"id": "c", "description": "", "present": "up_c", "failing": "down_c"},
                        {"id": "d", "description": "", "present": "up_d", "failing": "down_d"}]},
            {"id": "paper", "title": "Paper", "objective": "", "frameworks": {"nis2": ["20"]}, "manual": ["Signed policy"]}]}
        prometheus = FakePrometheus({"up_a": [series()], "up_b": [series()], "down_b": [series(node="n1")],
                                     "up_c": [], "up_d": RuntimeError("timeout")})
        results = {r["id"]: r for r in compliance.evaluate(catalog, prometheus)}
        self.assertEqual(results["ok"]["status"], compliance.PASS)
        self.assertEqual(results["bad"]["status"], compliance.FAIL)
        self.assertEqual(results["bad"]["checks"][0]["details"], ["node=n1 (1)"])
        self.assertEqual(results["none"]["status"], compliance.NO_EVIDENCE)
        self.assertEqual(results["paper"]["status"], compliance.MANUAL)
        summary = compliance.framework_summary(catalog, list(results.values()))["nis2"]
        self.assertEqual((summary["controls"], summary["automated"], summary["passing"], summary["failing"], summary["manual"]), (3, 2, 1, 1, 1))

    def test_a_manual_control_is_attested_only_while_every_duty_is_done(self):
        catalog = {"frameworks": {"dora": "DORA"}, "controls": [
            {"id": "continuity", "title": "C", "objective": "", "frameworks": {"dora": ["Art. 12"]},
             "duties": ["restore-drill", "game-day"], "manual": ["Plan"]},
            {"id": "paper", "title": "P", "objective": "", "frameworks": {"dora": ["Art. 5"]}, "manual": ["Policy"]}]}
        cases = (({"restore-drill": "done", "game-day": "done"}, compliance.ATTESTED),
                 ({"restore-drill": "done", "game-day": "overdue by 3 days"}, compliance.MANUAL),
                 ({"restore-drill": "done", "game-day": "never done"}, compliance.MANUAL),
                 (None, compliance.MANUAL))
        for states, expected in cases:
            with self.subTest(states=states):
                results = {r["id"]: r for r in compliance.evaluate(catalog, FakePrometheus({}), states)}
                self.assertEqual(expected, results["continuity"]["status"])
                self.assertEqual(compliance.MANUAL, results["paper"]["status"])
        results = compliance.evaluate(catalog, FakePrometheus({}), {"restore-drill": "done", "game-day": "done"})
        summary = compliance.framework_summary(catalog, results)["dora"]
        self.assertEqual((summary["controls"], summary["passing"], summary["attested"], summary["manual"]), (2, 0, 1, 1))
        self.assertIn("0 measured, 1 attested, 1 not proven of 2", compliance.render_text(results, {"dora": summary},
                                                                                           __import__("datetime").datetime(2026, 12, 8)))

    def test_duties_name_calendar_duties_of_controls_without_checks(self):
        calendar = {d["id"] for d in yaml.safe_load((ROOT / "config/control-calendar.yaml").read_text())["duties"]}
        named = [(c["id"], d) for c in CATALOG["controls"] for d in c.get("duties", [])]
        self.assertTrue(named, "no control is attested by a duty")
        for control, duty in named:
            self.assertIn(duty, calendar, f"{control} names an unknown duty")
        self.assertEqual([], [c["id"] for c in CATALOG["controls"] if c.get("duties") and c.get("checks")],
                         "a measured control is not attested")

    def test_the_pack_carries_the_change_log_when_asked(self):
        from datetime import datetime, timezone
        import tarfile
        from unittest import mock
        calls = []

        def output(*command, timeout=300):
            calls.append(command)
            return '{"changes": []}' if "change-log.py" in command[1] else "{}"
        generated = datetime(2026, 12, 1, 4, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as name, mock.patch.object(compliance, "command_output", side_effect=output), \
                mock.patch.object(compliance, "trivy_compliance", return_value={}), \
                mock.patch.object(compliance, "duty_records", return_value={"duties": []}):
            for since in (None, "2026-11-01"):
                calls.clear()
                path, _ = compliance.write_pack(Path(name) / str(since), "controls: []", [], {}, generated, {}, {}, None,
                                                change_log_since=since)
                with tarfile.open(path) as archive:
                    members = {m.name.split("/", 1)[1] for m in archive.getmembers()}
                    sums = archive.extractfile(next(m for m in archive.getmembers() if m.name.endswith("SHA256SUMS"))).read().decode()
                logged = [c for c in calls if "change-log.py" in c[1]]
                self.assertIn("context/duties.json", members)
                if since:
                    self.assertIn("context/change-log.json", members)
                    self.assertIn("context/change-log.json", sums)
                    self.assertEqual(logged[0][2:], ("--since", "2026-11-01", "--format", "json"))
                else:
                    self.assertNotIn("context/change-log.json", members)
                    self.assertEqual(logged, [])
            calls.clear()
            path_sd, _ = compliance.write_pack(Path(name) / "sd", "controls: []", [], {}, generated, {}, {}, None,
                                               secure_defaults=True, secure_defaults_decisions=Path("/tmp/decisions.yaml"),
                                               proof_on_demand=True)
            with tarfile.open(path_sd) as archive:
                members_sd = {m.name.split("/", 1)[1] for m in archive.getmembers()}
                sums_sd = archive.extractfile(next(m for m in archive.getmembers() if m.name.endswith("SHA256SUMS"))).read().decode()
            sd_calls = [c for c in calls if "check-secure-defaults.py" in c[1]]
            pod_calls = [c for c in calls if "run-proof-on-demand.py" in c[1]]
            self.assertIn("context/secure-defaults.json", members_sd)
            self.assertIn("context/secure-defaults.json", sums_sd)
            self.assertEqual(sd_calls[0][2:], ("--live", "--json", "--decisions", "/tmp/decisions.yaml"))
            self.assertIn("context/proof-on-demand.json", members_sd)
            self.assertIn("context/proof-on-demand.json", sums_sd)
            self.assertEqual(pod_calls[0][2:], ("--json",))

    def test_the_pack_lists_every_duty_with_its_last_completion(self):
        from datetime import datetime, timezone
        import sys
        from types import SimpleNamespace
        sys.path.insert(0, str(ROOT / "scripts/lib"))
        import duties as real
        catalog = {"access-review": {"id": "access-review", "name": "Access review", "every_days": 90, "evidence": "A.5.18"},
                   "restore-drill": {"id": "restore-drill", "name": "Restore drill", "every_days": 180},
                   "risk-review": {"id": "risk-review", "name": "Risk review", "every_days": 365}}
        completions = {"access-review": {"done": "2026-10-01T09:00:00Z", "by": "ada", "note": "Q4"},
                       "restore-drill": {"done": "2026-01-01T09:00:00Z", "by": "bob", "note": ""}}
        fake = SimpleNamespace(catalog=lambda: catalog, recorded=lambda: completions, status=real.status)
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        records = {row["id"]: row for row in compliance.duty_records(now, fake)["duties"]}
        self.assertEqual(records["access-review"]["status"], "done")
        self.assertEqual((records["access-review"]["recorded_by"], records["access-review"]["evidence"]), ("ada", "A.5.18"))
        self.assertEqual(records["restore-drill"]["status"], "overdue by 153 days")
        self.assertEqual((records["risk-review"]["status"], records["risk-review"]["last_done"]), ("never done", None))
        def broken():
            raise RuntimeError("no cluster")
        self.assertEqual(compliance.duty_records(now, SimpleNamespace(catalog=lambda: catalog, recorded=broken, status=real.status)),
                         {"error": "no cluster"})

    @unittest.skipUnless(shutil.which("promtool"), "promtool is required")
    def test_every_catalog_expression_parses(self):
        rules = [{"record": f"check:{check['id'].replace('-', '_')}:{part}", "expr": check[part]}
                 for control in CATALOG["controls"] for check in control.get("checks", []) for part in ("present", "failing")]
        self.assertTrue(rules)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "catalog.yaml"
            path.write_text(yaml.safe_dump({"groups": [{"name": "catalog", "rules": rules}]}))
            result = subprocess.run(["promtool", "check", "rules", str(path)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_check_proving_only_that_a_tool_runs_is_labelled_so(self):
        self.assertTrue({check.get("proves", "control") for control in CATALOG["controls"]
                         for check in control.get("checks", [])} <= {"control", "tool"})
        catalog = {"frameworks": {"nis2": "NIS2"}, "controls": [
            {"id": "backup", "title": "Backup", "objective": "", "frameworks": {"nis2": ["21"]},
             "checks": [{"id": "copied", "proves": "tool", "description": "A copy was made.", "present": "copy", "failing": "none"},
                        {"id": "restored", "description": "A restore was read back.", "present": "restore", "failing": "none"}]}]}
        results = compliance.evaluate(catalog, FakePrometheus({"copy": [series()], "restore": [series()]}))
        self.assertEqual([check["proves"] for check in results[0]["checks"]], ["tool", "control"])
        self.assertEqual([check["id"] for check in compliance.tool_only(results)], ["copied"])
        summary = compliance.framework_summary(catalog, results)
        generated = __import__("datetime").datetime(2026, 12, 8)
        text = compliance.render_text(results, summary, generated)
        self.assertIn("copied passing, proves only that the tool runs: A copy was made.", text)
        self.assertNotIn("restored passing", text)
        self.assertIn("1 passing checks prove only that a tool runs.", text)
        markdown = compliance.render_markdown(results, summary, generated, {})
        self.assertIn("- **PASS** `copied` *(tool only)*: A copy was made.", markdown)
        self.assertIn("- **PASS** `restored`: A restore was read back.", markdown)

    def test_every_check_turns_red_when_its_control_is_turned_off(self):
        """tests/prometheus/compliance-checks*.yaml: for every automated check, one test
        in which it passes (2) and then, its control turned off, fails (0)."""
        proven = set()
        for path in sorted((ROOT / "tests/prometheus").glob("compliance-checks*.yaml")):
            for test in yaml.safe_load(path.read_text())["tests"]:
                states = {}
                for case in test["promql_expr_test"]:
                    for sample in case["exp_samples"]:
                        found = re.fullmatch(r'swirl_cloud_compliance_check_status\{check="([^"]+)",control="([^"]+)"\}',
                                             sample["labels"])
                        if found:
                            states.setdefault(found.groups(), []).append((compliance_duration(case["eval_time"]), sample["value"]))
                for key, seen in states.items():
                    seen.sort()
                    if [value for _, value in seen] == [2, 0]:
                        proven.add(key)
        checks = {(check["id"], control["id"]) for control in CATALOG["controls"] for check in control.get("checks", [])}
        self.assertTrue(checks)
        self.assertEqual(set(), checks - proven, "checks with no test that passes, then fails once the control is off")
        self.assertEqual(set(), proven - checks, "tests for checks the catalog no longer has")

    def test_verify_pack_rejects_empty_manifest_and_prometheus_rejects_file_url(self):
        import io
        import tarfile

        with self.assertRaises(ValueError):
            compliance.Prometheus("file:///etc/passwd")
        with tempfile.TemporaryDirectory() as td:
            empty_tar = Path(td) / "empty-manifest.tar.gz"
            with tarfile.open(empty_tar, "w:gz") as tf:
                ti = tarfile.TarInfo("swirl-cloud-evidence-20261219T000000Z/SHA256SUMS")
                ti.size = 0
                tf.addfile(ti, io.BytesIO(b""))
            self.assertEqual(1, compliance.verify_pack(empty_tar, None, "evidence"))


class PerCheckTestsRun(unittest.TestCase):
    def test_the_profiles_that_run_them_exist(self):
        """validate-manifests.py runs the per-check tests only in these profiles: a renamed
        profile must not leave them running nowhere."""
        import sys
        sys.path.insert(0, str(ROOT / "scripts/lib"))
        spec = importlib.util.spec_from_file_location("validate_manifests", ROOT / "scripts/validate-manifests.py")
        manifests = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(manifests)
        import manifest_checks
        labels = {manifests.profile_label(*profile) for profile in manifests.PROFILES}
        self.assertTrue(manifest_checks.COMPLIANCE_CHECK_PROFILES)
        self.assertEqual(set(), manifest_checks.COMPLIANCE_CHECK_PROFILES - labels)


def compliance_duration(text):
    """A promtool duration such as 1h30m, in seconds."""
    units = {"d": 86400, "h": 3600, "m": 60, "s": 1}
    parts = re.findall(r"(\d+)([dhms])", text)
    assert parts and "".join(n + u for n, u in parts) == text, text
    return sum(int(number) * units[unit] for number, unit in parts)


if __name__ == "__main__":
    unittest.main()
