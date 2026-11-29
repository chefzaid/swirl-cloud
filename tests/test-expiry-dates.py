#!/usr/bin/env python3
"""Guards for recorded expiry dates (k8s/files/expiry-dates.json): the daily
token-expiry job raises PlatformDateExpiring 30 days ahead, critical within 7
days or once past, and nothing for later dates; an unreadable entry fails the
run; ./install.sh --status reports the next date, warns within 30 days, fails
once one has passed and warns when nothing is recorded."""
from datetime import date
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("verify", ROOT / "scripts/verify-platform.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)
MOCK = textwrap.dedent("""\
    import { writeFileSync } from "node:fs";
    const posted = [];
    Date.now = () => Date.parse("2026-11-29T06:17:00Z");
    globalThis.fetch = async (url, options = {}) => {
      if (url.endsWith("/api/v2/alerts")) { posted.push(...JSON.parse(options.body)); return new Response("{}"); }
      return new Response("", { status: 404 });
    };
    process.on("exit", () => writeFileSync(process.env.RESULT, JSON.stringify(posted)));
    """)


@unittest.skipUnless(shutil.which("node"), "Node.js is required")
class Job(unittest.TestCase):
    def run_job(self, dates):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / "mock.mjs").write_text(MOCK)
        (directory / "dates.json").write_text(json.dumps({"dates": dates}))
        env = {"PATH": "/usr/bin:/bin", "RESULT": str(directory / "result.json"), "DATES_FILE": str(directory / "dates.json"),
               "GITLAB_API_URL": "http://gitlab/api/v4", "ALERTMANAGER_URL": "http://am", "RUNBOOK_BASE_URL": "https://runbooks"}
        result = subprocess.run([shutil.which("node"), "--import", str(directory / "mock.mjs"), str(ROOT / "k8s/files/token-expiry.mjs")],
                                capture_output=True, text=True, env=env, timeout=60)
        posted = json.loads((directory / "result.json").read_text()) if (directory / "result.json").exists() else []
        return result, posted

    def test_alerts_by_days_left(self):
        result, posted = self.run_job([
            {"name": "Domain registration", "expires": "2026-12-20", "renew": "Renew at the registrar."},
            {"name": "Cloudflare token", "expires": "2026-12-03", "renew": "Create a new token."},
            {"name": "GitHub sync token", "expires": "2026-11-01"},
            {"name": "Support contract", "expires": "2027-06-30"}])
        self.assertEqual(0, result.returncode, result.stderr)
        found = {(a["labels"]["item"], a["labels"]["severity"]) for a in posted if a["labels"]["alertname"] == "PlatformDateExpiring"}
        self.assertEqual({("Domain registration", "warning"), ("Cloudflare token", "critical"), ("GitHub sync token", "critical")}, found)
        domain = next(a for a in posted if a["labels"].get("item") == "Domain registration")
        self.assertIn("expires on 2026-12-20 (20 days). Renew at the registrar.", domain["annotations"]["description"])
        self.assertTrue(domain["annotations"]["runbook_url"].endswith("#platformdateexpiring"))
        past = next(a for a in posted if a["labels"].get("item") == "GitHub sync token")
        self.assertIn("expired on 2026-11-01", past["annotations"]["description"])
        self.assertIn("Support contract: expires 2027-06-30", result.stdout)

    def test_an_unreadable_entry_fails_the_run(self):
        result, _ = self.run_job([{"name": "Domain", "expires": "soon"}])
        self.assertNotEqual(0, result.returncode)
        self.assertIn("unreadable entry", result.stderr)


class Status(unittest.TestCase):
    def check(self, dates):
        report = verify.Report() if hasattr(verify, "Report") else None
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / "dates.json").write_text(json.dumps({"dates": dates}))
        verify.check_expiry_dates(report, directory / "dates.json", today=date(2026, 11, 29))
        return report.results[-1]

    def test_statuses(self):
        self.assertEqual("PASS", self.check([{"name": "Domain", "expires": "2027-09-14"}])["status"].upper())
        soon = self.check([{"name": "Domain", "expires": "2027-09-14"}, {"name": "Token", "expires": "2026-12-10"}])
        self.assertEqual(("WARN", ["Token: 11 days left (2026-12-10)"]), (soon["status"].upper(), soon["details"]))
        self.assertIn("the next is Token in 11 days", soon["summary"])
        self.assertEqual("FAIL", self.check([{"name": "Token", "expires": "2026-11-01"}])["status"].upper())
        self.assertIn("no date recorded", self.check([])["summary"])
        self.assertEqual("WARN", self.check([{"name": "x"}])["status"].upper())

    def test_the_committed_file_is_valid(self):
        document = json.loads((ROOT / "k8s/files/expiry-dates.json").read_text())
        for entry in document["dates"]:
            date.fromisoformat(entry["expires"])
            self.assertTrue(entry["name"])


if __name__ == "__main__":
    unittest.main()
