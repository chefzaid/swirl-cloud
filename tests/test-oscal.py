#!/usr/bin/env python3
"""Guards for the OSCAL export (scripts/lib/oscal.py): the control catalog and an
evaluation of it, as the evidence pack carries them, validate against NIST's
published OSCAL schemas (tests/oscal/, version 1.2.3); every control is in the
catalog with its checks, every control gets a finding whose state follows its
status, every check an observation; broken documents are refused, so the
validation itself is checked."""
import copy
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import oscal  # noqa: E402

try:
    import jsonschema
except ImportError:  # CI installs py3-jsonschema.
    jsonschema = None

CONTROLS = yaml.safe_load((ROOT / "k8s/files/compliance-controls.yaml").read_text())
GENERATED = datetime(2026, 12, 8, 9, 0, tzinfo=timezone.utc)
spec = importlib.util.spec_from_file_location("compliance", ROOT / "scripts/compliance-report.py")
compliance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compliance)


def validator(name):
    """The schema, with the two Unicode classes it uses written as Python's re reads
    them (\\p{L}: a letter; \\p{N}: a digit, which is all the export writes)."""
    text = (ROOT / "tests/oscal" / name).read_text().replace("\\\\p{L}", "[^\\\\W\\\\d_]").replace("\\\\p{N}", "\\\\d")
    return jsonschema.Draft7Validator(json.loads(text))


def errors(document, name):
    return [f"{list(error.absolute_path)}: {error.message}" for error in validator(name).iter_errors(document)]


class FakePrometheus:
    def __init__(self, answers):
        self.answers = answers

    def query(self, expr):
        return {"result": self.answers.get(expr, [])}


def evaluation():
    """Every check passes but the first control's, which fails."""
    first = CONTROLS["controls"][0]["checks"][0]
    answers = {check["present"]: [{"metric": {}, "value": [0, "1"]}]
               for control in CONTROLS["controls"] for check in control.get("checks", [])}
    answers[first["failing"]] = [{"metric": {"node": "n1"}, "value": [0, "1"]}]
    return compliance.evaluate(CONTROLS, FakePrometheus(answers), {})


@unittest.skipUnless(jsonschema, "jsonschema is needed")
class Oscal(unittest.TestCase):
    def test_the_schemas_are_the_version_written(self):
        for name in ("oscal_catalog_schema.json", "oscal_assessment-results_schema.json"):
            schema = json.loads((ROOT / "tests/oscal" / name).read_text())
            self.assertIn(f"/oscal/{oscal.OSCAL_VERSION}/", schema["$id"], name)

    def test_the_catalog_validates_and_holds_every_control_and_check(self):
        catalog = oscal.catalog(CONTROLS, GENERATED, "abc1234")
        self.assertEqual([], errors(catalog, "oscal_catalog_schema.json"))
        controls = {control["id"]: control for control in catalog["catalog"]["controls"]}
        self.assertEqual([control["id"] for control in CONTROLS["controls"]], list(controls))
        for control in CONTROLS["controls"]:
            parts = {part["id"] for part in controls[control["id"]]["parts"]}
            for check in control.get("checks", []):
                self.assertIn(f"{control['id']}_chk.{check['id']}", parts)
            requirements = {(prop["class"], prop["value"]) for prop in controls[control["id"]]["props"] if prop["name"] == "requirement"}
            self.assertEqual({(framework, str(item)) for framework, items in control.get("frameworks", {}).items() for item in items},
                             requirements)

    def test_the_results_validate_with_a_finding_per_control_and_an_observation_per_check(self):
        results = evaluation()
        document = oscal.assessment_results(results, GENERATED, "abc1234", {"revision": "abc1234"})
        self.assertEqual([], errors(document, "oscal_assessment-results_schema.json"))
        result = document["assessment-results"]["results"][0]
        states = {finding["target"]["target-id"]: finding["target"]["status"]["state"] for finding in result["findings"]}
        first = CONTROLS["controls"][0]["id"]
        self.assertEqual("not-satisfied", states[f"{first}_smt"])
        for item in results:
            expected = "satisfied" if item["status"] in (compliance.PASS, compliance.ATTESTED) else "not-satisfied"
            self.assertEqual(expected, states[f"{item['id']}_smt"], item["id"])
        checks = sum(len(control.get("checks", [])) for control in CONTROLS["controls"])
        duties = sum(len(control.get("duties", [])) for control in CONTROLS["controls"])
        self.assertEqual(checks + duties, len(result["observations"]))
        failing = next(o for o in result["observations"] if o["title"] == CONTROLS["controls"][0]["checks"][0]["id"])
        self.assertIn("node=n1", failing["remarks"])

    def test_the_evidence_pack_carries_all_three_oscal_documents(self):
        results = evaluation()
        files = compliance.oscal_files((ROOT / "k8s/files/compliance-controls.yaml").read_text(), results, GENERATED,
                                       {"revision": "abc1234"})
        self.assertEqual({"oscal/catalog.json", "oscal/system-security-plan.json", "oscal/assessment-results.json"}, set(files))
        self.assertEqual([], errors(json.loads(files["oscal/catalog.json"]), "oscal_catalog_schema.json"))
        self.assertEqual([], errors(json.loads(files["oscal/assessment-results.json"]), "oscal_assessment-results_schema.json"))
        ssp = json.loads(files["oscal/system-security-plan.json"])["system-security-plan"]
        self.assertEqual(oscal.OSCAL_VERSION, ssp["metadata"]["oscal-version"])
        self.assertEqual(len(CONTROLS["controls"]), len(ssp["control-implementation"]["implemented-requirements"]))
        self.assertGreaterEqual(len(ssp["system-implementation"]["components"]), 7)

    def test_external_compliance_connectors_format_vanta_drata_and_copla(self):
        results = evaluation()
        for tgt, key in (("vanta", "uniqueId"), ("drata", "externalId"), ("copla", "control_ref")):
            payload = oscal.connector_payload(results, GENERATED, target=tgt, platform={"revision": "abc1234"})
            self.assertEqual(tgt, payload["connector"])
            self.assertEqual(len(results), payload["total_controls"])
            self.assertIn(key, payload["records"][0])
        with self.assertRaises(ValueError):
            oscal.connector_payload(results, GENERATED, target="unknown-tool")

    def test_broken_documents_are_refused(self):
        catalog = oscal.catalog(CONTROLS, GENERATED, "abc1234")
        missing = copy.deepcopy(catalog)
        del missing["catalog"]["metadata"]["oscal-version"]
        self.assertTrue(errors(missing, "oscal_catalog_schema.json"))
        bad_id = copy.deepcopy(catalog)
        bad_id["catalog"]["controls"][0]["id"] = "1 bad id"
        self.assertTrue(errors(bad_id, "oscal_catalog_schema.json"))
        results = oscal.assessment_results(evaluation(), GENERATED, "abc1234")
        results["assessment-results"]["results"][0]["findings"][0]["target"]["status"]["state"] = "maybe"
        self.assertTrue(errors(results, "oscal_assessment-results_schema.json"))


if __name__ == "__main__":
    unittest.main()
