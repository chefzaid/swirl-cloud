#!/usr/bin/env python3
"""Guards for customer assurance documents: a questionnaire never silently drops a
catalog control or shows an unverified mapping without saying so, a contract annex
lists every sub-processor in the external-services inventory and never reads
Secrets, a generic annex never touches the cluster, the ISMS kit covers every
control, supplier and backup gap and reports unsigned documents as unsigned, and
sheets cannot run as spreadsheet formulas."""
import csv
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("assurance_pack", ROOT / "scripts/assurance-pack.py")
pack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pack)
NODE = {"metadata": {"name": "node-1", "labels": {"topology.kubernetes.io/region": "=eu-west-gra"}},
        "status": {"capacity": {}, "addresses": [], "nodeInfo": {}}}


class AssurancePackTest(unittest.TestCase):
    def run_pack(self, *arguments):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        log = directory / "calls.log"
        kubectl = directory / "kubectl"
        kubectl.write_text(textwrap.dedent(f"""\
            #!{sys.executable}
            import json, sys
            open({str(log)!r}, "a").write(" ".join(sys.argv[1:]) + "\\n")
            if any("secret" in arg.lower() for arg in sys.argv[1:]):
                sys.exit("Secrets must never be read")
            print(json.dumps({{"items": [{json.dumps(NODE)}]}}))
            """))
        kubectl.chmod(0o755)
        result = subprocess.run([sys.executable, str(ROOT / "scripts/assurance-pack.py"), *arguments], capture_output=True,
                                text=True, cwd=directory, env={**os.environ, "PATH": f"{directory}:{os.environ['PATH']}"})
        return result, log.read_text() if log.exists() else "", directory

    def test_every_catalog_control_reaches_the_questionnaire(self):
        catalog = yaml.safe_load(pack.CATALOG.read_text())
        for name in (p.stem for p in pack.QUESTIONNAIRES.glob("*.yaml")):
            with self.subTest(name):
                document = pack.questionnaire(name, live=False)
                answered = {a["control"] for q in document["questions"] for a in q["answers"]}
                self.assertEqual({c["id"] for c in catalog["controls"]}, answered | set(document["unmapped_controls"]))
        broken = {"controls": {"identity-sso": ["IAM-1"]}}
        original = pack.QUESTIONNAIRES
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "broken.yaml").write_text(yaml.safe_dump(broken))
            pack.QUESTIONNAIRES = Path(directory)
            try:
                with self.assertRaises(SystemExit) as raised:
                    pack.load_mapping("broken", catalog)
            finally:
                pack.QUESTIONNAIRES = original
        self.assertIn("admin-mfa: missing from broken.yaml", str(raised.exception))
        self.assertIn("IAM-1 is not a CCM v4 control ID", str(raised.exception))

    def test_unverified_mapping_is_marked_everywhere(self):
        mapping = yaml.safe_load((pack.QUESTIONNAIRES / "caiq-v4.yaml").read_text())
        if mapping.get("verified"):
            self.skipTest("the mapping has been verified")
        result, calls, directory = self.run_pack("questionnaire", "caiq-v4", "--output-dir", "out")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("", calls)  # Without --live the questionnaire never contacts the cluster.
        self.assertIn("Unverified mapping", result.stdout)
        self.assertIn("unverified", result.stderr)
        [written] = (directory / "out").iterdir()
        self.assertEqual(0o700, stat.S_IMODE(written.stat().st_mode))
        rows = list(csv.DictReader(io.StringIO((written / "caiq-v4.csv").read_text())))
        self.assertTrue(rows and all(row["mapping"] == "unverified" for row in rows))
        self.assertFalse(json.loads((written / "caiq-v4.json").read_text())["verified"])

    def test_annex_lists_every_sub_processor_and_reads_no_secret(self):
        result, calls, directory = self.run_pack("contract-annex", "--format", "json", "--provider-name", "Example SAS",
                                                 "--output-dir", "out")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertNotIn("secret", calls.lower())
        annex = json.loads(result.stdout)
        inventory = pack.load_script("asset-inventory")
        expected = [s["service"] for s in inventory.external_services(inventory.EXTERNAL_SERVICES.read_text())
                    if s["category"] in pack.SUB_PROCESSOR_SECTIONS]
        self.assertTrue(expected)
        self.assertEqual([pack.plain(s) for s in expected], [s["service"] for s in annex["sub_processors"]])
        self.assertEqual(len(expected) + 1, len(annex["register_of_information"]))
        self.assertEqual("=eu-west-gra", annex["register_of_information"][0]["data_locations"])
        self.assertEqual({"Example SAS"}, {r["subcontractor_of"] for r in annex["register_of_information"][1:]})
        self.assertFalse(any("](" in json.dumps(s) for s in annex["sub_processors"]))  # No dangling guide links.
        [written] = (directory / "out").iterdir()
        for path in written.iterdir():
            self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode), path)
        markdown = (written / "contract-annex.md").read_text()
        self.assertIn("| node-1 | worker | =eu-west-gra |", markdown)
        register = list(csv.DictReader(io.StringIO((written / "register-of-information.csv").read_text())))
        self.assertEqual("'=eu-west-gra", register[0]["data_locations"])

    def test_generic_annex_never_touches_the_cluster(self):
        result, calls, _ = self.run_pack("contract-annex", "--generic")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("", calls)
        self.assertIn("[to complete]: the servers and their locations", result.stdout)

    def test_csv_cells_cannot_run_as_formulas(self):
        sheet = pack.to_csv(["a"], [{"a": "=HYPERLINK(1)"}, {"a": "@SUM(1)"}, {"a": " =1+1"}, {"a": "plain"}])
        self.assertEqual(["'=HYPERLINK(1)", "'@SUM(1)", "' =1+1", "plain"], [row["a"] for row in csv.DictReader(io.StringIO(sheet))])

    def test_questionnaire_includes_sovereignty_report_in_offline_and_live_modes(self):
        offline = pack.questionnaire("caiq-v4", live=False)
        self.assertIn("--sovereignty-report", offline["sovereignty_report"])
        self.assertNotIn("not available yet", offline["sovereignty_report"])
        self.assertNotIn("sovereignty", offline)

        orig_load = pack.load_script
        orig_live_sov = pack._live_sovereignty

        class FakeCompliance:
            class Prometheus:
                pass

            @staticmethod
            def evaluate(catalog, _prom):
                return [{"id": c["id"], "status": "pass"} for c in catalog["controls"]]

        pack.load_script = lambda name: FakeCompliance if name == "compliance-report" else orig_load(name)
        pack._live_sovereignty = lambda: (
            "SEAL-2 (Data Sovereignty) (mean 2.00, mode strict, residency FR, non-EU paths: 0); full breakdown via ./install.sh --sovereignty-report --live",
            {
                "mode": "strict",
                "data_country": "FR",
                "iaas_provider": "on-premise-eu",
                "overall_seal": "SEAL-2 (Data Sovereignty)",
                "mean_seal": 2.0,
                "meets_commission_tender_floor": False,
                "non_eu_paths": [],
                "passed": True,
            },
        )
        try:
            live_doc = pack.questionnaire("caiq-v4", live=True)
        finally:
            pack.load_script = orig_load
            pack._live_sovereignty = orig_live_sov

        self.assertIn("SEAL-2 (Data Sovereignty)", live_doc["sovereignty_report"])
        self.assertEqual(live_doc["sovereignty"]["mode"], "strict")
        self.assertEqual(live_doc["sovereignty"]["data_country"], "FR")
        self.assertTrue(live_doc["sovereignty"]["passed"])


class IsmsKitTest(unittest.TestCase):
    def test_kit_covers_controls_suppliers_and_backup_gaps(self):
        sys.path.insert(0, str(ROOT / "scripts/lib"))
        import isms_kit
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        result = subprocess.run([sys.executable, str(ROOT / "scripts/assurance-pack.py"), "isms-kit", "--output-dir",
                                 str(directory / "out")], capture_output=True, text=True, cwd=directory)
        self.assertEqual(0, result.returncode, result.stderr)
        [kit] = (directory / "out").iterdir()
        self.assertEqual(set(isms_kit.DOCUMENTS), {path.name for path in kit.iterdir()})
        for path in kit.iterdir():
            self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode), path)
        catalog = yaml.safe_load(pack.CATALOG.read_text())
        policy, risks = (kit / "information-security-policy.md").read_text(), (kit / "risk-register.md").read_text()
        for control in catalog["controls"]:
            self.assertIn(f"### {control['title']}\n", policy)
            self.assertIn(f"`{control['id']}`", risks)
        gaps = [row for row in isms_kit.coverage((ROOT / "docs/operations.md").read_text()) if row[2].lower().startswith("none")]
        self.assertTrue(gaps)
        for data, *_ in gaps:
            self.assertIn(f"Loss of data: {isms_kit.plain(data)}", risks)
        inventory = pack.load_script("asset-inventory")
        suppliers = (kit / "supplier-register.md").read_text()
        for service in inventory.external_services(inventory.EXTERNAL_SERVICES.read_text()):
            self.assertIn(f"| {isms_kit.cell(isms_kit.plain(service['service']))} |", suppliers)
        self.assertNotIn("](", suppliers)  # No guide links that would not resolve outside the repository.

    def test_evidence_pack_tells_signed_from_unsigned(self):
        sys.path.insert(0, str(ROOT / "scripts/lib"))
        import isms_kit
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        rendered = pack.isms_kit()
        (directory / "risk-register.md").write_text(rendered["risk-register.md"])
        (directory / "information-security-policy.md").write_text(rendered["information-security-policy.md"].replace(
            "- Approved by: [to complete]", "- Approved by: Jane Doe, CEO").replace(
            "- Approved on: [to complete]", "- Approved on: 2026-10-27"))
        status = {entry["file"]: entry for entry in isms_kit.approvals(directory)}
        self.assertEqual("approved", status["information-security-policy.md"]["status"])
        self.assertEqual(("Jane Doe, CEO", "2026-10-27"), (status["information-security-policy.md"]["approved_by"],
                                                         status["information-security-policy.md"]["approved_on"]))
        self.assertEqual("not approved", status["risk-register.md"]["status"])
        self.assertGreater(status["risk-register.md"]["unfilled"], 0)
        self.assertEqual("missing", status["supplier-register.md"]["status"])
        # Symlinked approval directory must be refused as missing
        link_dir = directory.parent / f"{directory.name}-link"
        link_dir.symlink_to(directory)
        try:
            link_status = {entry["file"]: entry["status"] for entry in isms_kit.approvals(link_dir)}
            self.assertTrue(all(v == "missing" for v in link_status.values()))
        finally:
            link_dir.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
