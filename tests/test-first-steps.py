#!/usr/bin/env python3
"""Guards for the First steps of ./install.sh --status: one enabled platform
administrator leaves "Add a second platform administrator" to do, two clear it,
a disabled second one does not count, and an unreachable Keycloak marks the
step unknown rather than done. Alert notifications are no step while the owner
keeps them paused. The result is published for the administrators' portal,
unless nothing could be checked. A step the owner accepted in
/etc/swirl-cloud/accepted-steps is neither owed nor published, unless it is done.
The daily refresh (--first-steps) checks as root without sudo, runs no other
check, and fails when nothing could be checked or published."""
import importlib.util
from pathlib import Path
import tempfile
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
                    mock.patch.object(verify.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="")):
                return {step: done for done, step, _ in verify.first_steps()}
        self.assertFalse(steps(["zaid"])["Add a second platform administrator"])
        self.assertEqual(["Export the recovery kit and store it off this host", "Copy the nightly archives off site",
                          "Add a second platform administrator"], list(steps(["zaid"])))
        self.assertTrue(steps(["zaid", "bob"])["Add a second platform administrator"])
        self.assertIsNone(steps(None)["Add a second platform administrator"])


class Publishing(unittest.TestCase):
    def test_pending_and_unknown_steps_are_published(self):
        from datetime import datetime, timezone
        import json
        steps = [(False, "Export the recovery kit", "scripts/export-recovery-kit.sh"), (True, "Copy the archives off site", "x"),
                 (None, "Add a second platform administrator", "y")]
        with mock.patch.object(verify.subprocess, "run") as run:
            record = verify.publish_first_steps(steps, now=datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc))
        self.assertEqual({"checked_at": "2026-11-30T10:00:00Z", "unknown": ["Add a second platform administrator"],
                          "pending": [{"step": "Export the recovery kit", "command": "scripts/export-recovery-kit.sh"}]}, record)
        document = json.loads(run.call_args.kwargs["input"])
        self.assertEqual(("infra", "swirl-cloud-first-steps"), (document["metadata"]["namespace"], document["metadata"]["name"]))
        self.assertEqual(record, json.loads(document["data"]["steps.json"]))
        # A cluster that cannot be written to only skips the publication.
        with mock.patch.object(verify.subprocess, "run", side_effect=verify.subprocess.CalledProcessError(1, "kubectl")):
            self.assertIsNone(verify.publish_first_steps(steps))

    def test_nothing_known_publishes_nothing(self):
        report = mock.Mock()
        for steps, published in (([(None, "a", "x"), (None, "b", "y")], False), ([(None, "a", "x"), (False, "b", "y")], True)):
            with mock.patch.object(verify, "first_steps", return_value=steps), \
                    mock.patch.object(verify, "publish_first_steps") as publish:
                verify.check_first_steps(report)
            self.assertEqual(published, publish.called)


class AcceptedSteps(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "accepted-steps"
        patch = mock.patch.object(verify, "ACCEPTED_STEPS", self.path)
        patch.start()
        self.addCleanup(patch.stop)

    def test_names_comments_and_unknown_names(self):
        self.assertEqual(set(), verify.accepted_steps())
        self.path.write_text("# owner, 2026-12-06\nrecovery-kit  # kept in the backups\n\nsecond-administrator\nalerts\n")
        self.assertEqual({verify.RECOVERY_KIT_STEP, verify.ADMINISTRATOR_STEP}, verify.accepted_steps())

    def check(self, steps):
        report = mock.Mock()
        with mock.patch.object(verify, "first_steps", return_value=steps), \
                mock.patch.object(verify, "publish_first_steps") as publish:
            verify.check_first_steps(report)
        return publish.call_args.args[0], report.add.call_args.args

    def test_accepted_steps_leave_the_portal_and_the_warning(self):
        self.path.write_text("recovery-kit\nsecond-administrator\n")
        published, (status, _, summary, details) = self.check([
            (False, verify.RECOVERY_KIT_STEP, "kit"), (True, verify.OFF_SITE_STEP, "off"), (None, verify.ADMINISTRATOR_STEP, "admin")])
        self.assertEqual([(True, verify.OFF_SITE_STEP, "off")], published)
        self.assertEqual(verify.PASS, status)
        self.assertIn("accepted", summary)
        self.assertEqual([f"Accepted on this installation: {verify.RECOVERY_KIT_STEP}",
                          f"Accepted on this installation: {verify.ADMINISTRATOR_STEP}"], details)

    def test_other_steps_are_still_owed(self):
        self.path.write_text("second-administrator\n")
        published, (status, _, summary, _) = self.check([
            (False, verify.RECOVERY_KIT_STEP, "kit"), (True, verify.OFF_SITE_STEP, "off"), (True, verify.ADMINISTRATOR_STEP, "admin")])
        self.assertEqual(3, len(published))
        self.assertEqual((verify.WARN, "1 of 3 safety steps still to do"), (status, summary))

    def test_permission_error_falls_back_to_sudo_for_non_root(self):
        with mock.patch.object(Path, "read_text", side_effect=PermissionError("denied")), \
                mock.patch.object(verify.os, "geteuid", return_value=1000), \
                mock.patch.object(verify.subprocess, "run",
                                  return_value=mock.Mock(returncode=0, stdout="recovery-kit\nsecond-administrator\n")) as run:
            accepted = verify.accepted_steps()
        self.assertEqual({verify.RECOVERY_KIT_STEP, verify.ADMINISTRATOR_STEP}, accepted)
        self.assertEqual(["sudo", "-n", "cat", "--", str(self.path)], run.call_args.args[0])
        with mock.patch.object(Path, "read_text", side_effect=PermissionError("denied")), \
                mock.patch.object(verify.os, "geteuid", return_value=1000), \
                mock.patch.object(verify.subprocess, "run", return_value=mock.Mock(returncode=1, stdout="")):
            self.assertEqual(set(), verify.accepted_steps())


class DailyRefresh(unittest.TestCase):
    def root_commands(self, euid):
        with mock.patch.object(verify.os, "geteuid", return_value=euid), \
                mock.patch.object(verify, "enabled_administrators", return_value=["zaid"]), \
                mock.patch.object(verify.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="")) as run:
            verify.first_steps()
        return [call.args[0] for call in run.call_args_list]

    def test_root_checks_without_sudo(self):
        self.assertEqual([["test", "-s", "/var/lib/swirl-cloud/recovery-kit.json"],
                          ["grep", "-Eqs", "^(RESTIC_REPOSITORY|BACKUP_NFS_EXPORT)=.", "/etc/swirl-cloud/backup.env"]],
                         self.root_commands(0))
        self.assertTrue(all(command[:2] == ["sudo", "-n"] for command in self.root_commands(1000)))

    def run_refresh(self, steps, published):
        with mock.patch.object(verify.sys, "argv", ["verify-platform.py", "--first-steps"]), \
                mock.patch.object(verify, "first_steps", return_value=steps), \
                mock.patch.object(verify, "accepted_steps", return_value=set()), \
                mock.patch.object(verify, "publish_first_steps", return_value={} if published else None) as publish, \
                mock.patch.object(verify, "check_nodes") as nodes, mock.patch.object(verify, "check_backup") as backup, \
                mock.patch("builtins.print"):
            code = verify.main()
        self.assertFalse(nodes.called or backup.called, "the refresh runs no other check")
        return code, publish.called

    def test_exit_code(self):
        known = [(False, verify.RECOVERY_KIT_STEP, "kit"), (True, verify.OFF_SITE_STEP, "off")]
        self.assertEqual((0, True), self.run_refresh(known, published=True))
        # The cluster refused the ConfigMap: the unit fails, so the journal shows it.
        self.assertEqual((1, True), self.run_refresh(known, published=False))
        # Nothing could be checked: nothing is published, and the unit fails.
        self.assertEqual((1, False), self.run_refresh([(None, verify.RECOVERY_KIT_STEP, "kit")], published=True))


if __name__ == "__main__":
    unittest.main()
