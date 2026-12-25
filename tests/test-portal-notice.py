#!/usr/bin/env python3
"""Guards for portal notices, run with a fake kubectl: a notice needs a service
the portal lists (or *), an end after its start and in the future, at most 31
days away; times without a zone are UTC; adding one drops ended notices; a
maintenance notice records its window and silences its alerts in Alertmanager
for that time, and removing it expires the silence."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
SERVICES = "- DevOps & Delivery:\n    - GitLab:\n        href: https://gitlab.example.com\n- Observability:\n    - Grafana:\n        href: https://grafana.example.com\n"
FAKE = textwrap.dedent("""\
    #!/usr/bin/env python3
    import json, os, sys
    from pathlib import Path
    args = [a for a in sys.argv[1:] if not a.startswith("--request-timeout")]
    store = Path(os.environ["STORE"])
    if args[:2] == ["apply", "-f"]:
        text = sys.stdin.read()
        name = json.loads(text)["metadata"]["name"]
        (store if name == "portal-notices" else store.with_name(name + ".json")).write_text(text)
    elif "amtool" in args:
        with open(store.with_name("amtool.log"), "a") as log:
            log.write(json.dumps(args[args.index("amtool") + 1:]) + "\\n")
        if os.environ.get("AMTOOL_FAIL"):
            sys.exit(1)
        if "add" in args:
            print("8a6d1e2c-0b5e-4f6a-9d1c-2f0e7c3b4a51")
    elif "swirl-cloud-maintenance-windows" in args:
        windows = store.with_name("swirl-cloud-maintenance-windows.json")
        if not windows.exists():
            sys.exit(1)
        print(windows.read_text())
    elif "homepage-config" in args:
        print(json.dumps({"data": {"services.yaml": os.environ["SERVICES"]}}))
    elif "portal-notices" in args:
        if not store.exists():
            sys.exit(1)
        print(store.read_text())
    """)


class PortalNotice(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        fake = self.directory / "kubectl"
        fake.write_text(FAKE)
        fake.chmod(0o755)
        self.env = dict(os.environ, PATH=f"{self.directory}:{os.environ['PATH']}", STORE=str(self.directory / "store.json"), SERVICES=SERVICES)

    def notice(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "scripts/portal-notice.py"), *args], env=self.env, capture_output=True, text=True, timeout=60)

    def stored(self):
        return json.loads(json.loads((self.directory / "store.json").read_text())["data"]["notices.json"])

    def test_add_checks_service_and_times(self):
        from datetime import datetime, timedelta, timezone
        soon = datetime.now(timezone.utc) + timedelta(hours=2)
        start, end = soon.strftime("%Y-%m-%dT%H:%M"), (soon + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M")
        self.assertIn("No service 'Kibana'", self.notice("add", "--service", "Kibana", "--from", start, "--until", end, "--en", "Down").stderr)
        self.assertIn("after --from", self.notice("add", "--service", "GitLab", "--from", end, "--until", start, "--en", "Down").stderr)
        far = (soon + timedelta(days=40)).strftime("%Y-%m-%dT%H:%M")
        self.assertIn("at most 31 days", self.notice("add", "--service", "GitLab", "--from", start, "--until", far, "--en", "Down").stderr)
        result = self.notice("add", "--service", "GitLab", "--from", start, "--until", end, "--en", "GitLab  upgrade", "--fr", "Mise à jour", "--de", "GitLab-Aktualisierung")
        self.assertEqual(result.returncode, 0, result.stderr)
        [notice] = self.stored()
        self.assertEqual((notice["service"], notice["en"], notice["fr"], notice["de"]), ("GitLab", "GitLab upgrade", "Mise à jour", "GitLab-Aktualisierung"))
        self.assertTrue(notice["starts"].endswith("+00:00"))

    def test_adding_drops_ended_notices_and_remove_works(self):
        old = [{"id": "old", "service": "GitLab", "starts": "2020-01-01T00:00:00+00:00", "ends": "2020-01-01T01:00:00+00:00", "en": "Past"}]
        (self.directory / "store.json").write_text(json.dumps({"data": {"notices.json": json.dumps(old)}}))
        result = self.notice("add", "--service", "*", "--from", "2026-01-01T00:00", "--until", "2999-01-01T00:00+01:00", "--en", "Everything")
        self.assertIn("at most 31 days", result.stderr)
        from datetime import datetime, timedelta, timezone
        end = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
        self.assertEqual(self.notice("add", "--service", "*", "--from", "2026-01-01T00:00", "--until", end, "--en", "Everything").returncode, 0)
        [notice] = self.stored()
        self.assertEqual(notice["service"], "*")
        self.assertEqual(self.notice("remove", notice["id"]).returncode, 0)
        self.assertEqual(self.stored(), [])
        self.assertNotEqual(self.notice("remove", "nope").returncode, 0)


class MaintenanceSilence(PortalNotice):
    def amtool(self):
        log = self.directory / "amtool.log"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def window(self, service, *extra):
        from datetime import datetime, timedelta, timezone
        soon = datetime.now(timezone.utc) + timedelta(hours=1)
        return self.notice("add", "--service", service, "--from", soon.strftime("%Y-%m-%dT%H:%M"),
                           "--until", (soon + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M"), "--en", "Upgrade", *extra)

    def test_a_service_window_silences_its_address_only(self):
        result = self.window("GitLab", "--maintenance")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("alerts silenced (8a6d1e2c-0b5e-4f6a-9d1c-2f0e7c3b4a51)", result.stdout)
        [call] = self.amtool()
        self.assertEqual(call[:3], ["--alertmanager.url=http://127.0.0.1:9093", "silence", "add"])
        [notice] = self.stored()
        self.assertIn(f"--start={notice['starts']}", call)
        self.assertIn(f"--end={notice['ends']}", call)
        self.assertEqual(call[-1], 'instance=~"https://gitlab\\.example\\.com(:[0-9]+)?(/.*)?"')
        self.assertEqual(notice["silence"], "8a6d1e2c-0b5e-4f6a-9d1c-2f0e7c3b4a51")
        windows = json.loads(json.loads((self.directory / "swirl-cloud-maintenance-windows.json").read_text())["data"]["windows.json"])
        self.assertEqual([w["id"] for w in windows], [notice["id"]])
        # Removing the notice ends the silence.
        self.assertEqual(self.notice("remove", notice["id"]).returncode, 0)
        self.assertEqual(self.amtool()[-1][-2:], ["expire", "8a6d1e2c-0b5e-4f6a-9d1c-2f0e7c3b4a51"])

    def test_the_whole_platform_silences_everything(self):
        self.assertEqual(self.window("*", "--maintenance").returncode, 0)
        self.assertEqual(self.amtool()[0][-1], 'alertname=~".+"')

    def test_no_silence_without_maintenance_and_nothing_saved_when_it_fails(self):
        self.assertEqual(self.window("GitLab").returncode, 0)
        self.assertEqual(self.amtool(), [])
        self.assertNotIn("silence", self.stored()[0])
        (self.directory / "store.json").unlink()
        self.env["AMTOOL_FAIL"] = "1"
        result = self.window("Grafana", "--maintenance")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.directory / "store.json").exists())
        self.assertFalse((self.directory / "swirl-cloud-maintenance-windows.json").exists())

    def test_a_service_without_an_address_is_refused_before_anything_is_saved(self):
        self.env["SERVICES"] = "- Tools:\n    - Notes:\n        description: no link\n"
        result = self.window("Notes", "--maintenance")
        self.assertIn("no address on the portal", result.stderr)
        self.assertFalse((self.directory / "store.json").exists())
        self.assertEqual(self.amtool(), [])


class NoticeEmail(unittest.TestCase):
    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("notice", ROOT / "scripts/portal-notice.py")
        self.notice = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.notice)

    def test_audience_follows_the_portal_rules(self):
        rules = json.loads((ROOT / "k8s/files/portal-access.json").read_text())
        self.assertEqual(self.notice.audience("*"), ["*"])
        self.assertEqual(self.notice.audience(rules["open"][0]), ["*"])
        self.assertEqual(self.notice.audience("Mailpit"), ["access-mailpit", "platform-admins"])
        self.assertEqual(self.notice.audience("Grafana"), ["access-grafana", "platform-readers", "platform-admins"])
        self.assertEqual(self.notice.audience("Kibana"), ["platform-readers", "platform-admins"])
        self.assertEqual(self.notice.audience("Portainer"), ["platform-admins"])

    def test_recipients_merge_groups_and_skip_disabled_accounts(self):
        from types import SimpleNamespace
        from unittest import mock
        answers = [SimpleNamespace(stdout=json.dumps({"data": {"KEYCLOAK_REALM": "staff"}})),
                   SimpleNamespace(stdout='[ {"email": "Ada@Example.com", "enabled": true}, {"email": "old@example.com", "enabled": false} ]\n'
                                          '[ {"email": "ada@example.com"}, {"email": "bob@example.com", "enabled": true}, {"enabled": true} ]')]
        with mock.patch.object(self.notice, "kubectl", side_effect=answers) as call:
            self.assertEqual(self.notice.recipients(["access-grafana", "platform-admins"]), ["ada@example.com", "bob@example.com"])
        self.assertIn("access-grafana", call.call_args_list[1].args)

    def test_message_keeps_recipients_in_bcc(self):
        relay = {"sender": "noreply@example.com", "name": "Platform"}
        notice = {"service": "GitLab", "starts": "2026-11-20T22:00:00+00:00", "ends": "2026-11-20T23:00:00+00:00",
                  "en": "GitLab upgrade", "fr": "Mise à jour de GitLab", "de": "GitLab-Aktualisierung"}
        mail = self.notice.message(notice, relay, ["ada@example.com", "bob@example.com"])
        self.assertEqual(mail["To"], "noreply@example.com")
        self.assertEqual(mail["Bcc"], "ada@example.com, bob@example.com")
        self.assertIn("2026-11-20 22:00 - 2026-11-20 23:00 UTC", mail.get_content())
        self.assertIn("Mise à jour de GitLab", mail.get_content())
        self.assertIn("GitLab-Aktualisierung", mail.get_content())


if __name__ == "__main__":
    unittest.main()
