#!/usr/bin/env python3
"""Guards for the First steps of ./install.sh --status: one enabled platform
administrator leaves "Add a second platform administrator" to do, two clear it,
a disabled second one does not count, and an unreachable Keycloak marks the
step unknown rather than done."""
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("verify", ROOT / "scripts/verify-platform.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)
IDENTITY = {"data": {"KEYCLOAK_REALM": "staff"}}


class SecondAdministrator(unittest.TestCase):
    def administrators(self, stdout, returncode=0):
        with mock.patch.object(verify, "kubectl", return_value=IDENTITY), \
                mock.patch.object(verify.subprocess, "run", return_value=mock.Mock(returncode=returncode, stdout=stdout)) as run:
            found = verify.enabled_administrators()
        return found, run

    def test_enabled_members_only(self):
        found, run = self.administrators("zaid,true\nformer,false\n")
        self.assertEqual(["zaid"], found)
        self.assertEqual("staff\n", run.call_args.kwargs["input"])
        self.assertEqual((["bob", "zaid"]), sorted(self.administrators("zaid,true\nbob,true\n")[0]))

    def test_unknown_when_keycloak_cannot_answer(self):
        self.assertIsNone(self.administrators("", returncode=1)[0])
        self.assertIsNone(self.administrators("NO_GROUP\n")[0])

    def test_the_step(self):
        def steps(administrators):
            with mock.patch.object(verify, "enabled_administrators", return_value=administrators), \
                    mock.patch.object(verify.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="")), \
                    mock.patch.object(verify, "kubectl", side_effect=RuntimeError("no Alertmanager")):
                return {step: done for done, step, _ in verify.first_steps()}
        self.assertFalse(steps(["zaid"])["Add a second platform administrator"])
        self.assertTrue(steps(["zaid", "bob"])["Add a second platform administrator"])
        self.assertIsNone(steps(None)["Add a second platform administrator"])


if __name__ == "__main__":
    unittest.main()
