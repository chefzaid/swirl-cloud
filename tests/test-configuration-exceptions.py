#!/usr/bin/env python3
"""Guards for k8s/files/configuration-exceptions.yaml's one rule-wide form: an entry
may accept the user and group ID checks (KSV-0020, KSV-0021) for every workload with
kind and namespace "*" and names [".+"] (owner's decision, 2026-12-11), and nothing
else may use the wildcard: another check, a narrower name or a single "*" field is
refused."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import manifest_checks  # noqa: E402

SOURCE = yaml.safe_load((ROOT / "k8s/files/configuration-exceptions.yaml").read_text())


def validate(document):
    with tempfile.TemporaryDirectory() as folder:
        target = Path(folder) / "k8s/files/configuration-exceptions.yaml"
        target.parent.mkdir(parents=True)
        target.write_text(yaml.safe_dump(document))
        with mock.patch.object(manifest_checks, "ROOT", Path(folder)):
            return manifest_checks.configuration_exceptions()


class RuleWide(unittest.TestCase):
    def wide(self):
        return next(entry for entry in SOURCE["exceptions"] if entry["kind"] == "*")

    def test_the_committed_file_is_valid_and_has_one_rule_wide_entry(self):
        self.assertEqual(len(SOURCE["exceptions"]), len(validate(SOURCE)))
        self.assertEqual(1, sum(entry["kind"] == "*" for entry in SOURCE["exceptions"]))
        self.assertEqual({"KSV-0020", "KSV-0021"}, set(self.wide()["checks"]))

    def test_the_wildcard_takes_no_other_check_or_shape(self):
        for change in ({"checks": ["KSV-0020", "KSV-0017"]}, {"checks": []}, {"names": ["postgres-.*"]},
                       {"namespace": "infra"}, {"namespace": "*", "kind": "Deployment"}):
            document = copy.deepcopy(SOURCE)
            entry = next(entry for entry in document["exceptions"] if entry["kind"] == "*")
            entry.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(document)


if __name__ == "__main__":
    unittest.main()
