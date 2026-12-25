#!/usr/bin/env python3
"""Guards for data subject exports: every source is collected or reported as
not collected without stopping the others, secrets never reach the export,
the files are private, and the recorded request holds no email address."""
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("dsr", ROOT / "scripts/data-subject.py")
dsr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dsr)

ACCOUNT = [{"account": {"id": "u1", "username": "ada", "email": "ada@example.com"},
            "credentials": [{"type": "password", "createdDate": 1, "secretData": "x", "credentialData": "y"}], "groups": []}]


def rows(database, sql, email):
    if database == "odoo":
        raise RuntimeError("database \"odoo\" does not exist")
    return [{"id": 3, "email": email, "password": "$2a$hash", "login": "ada"}]


class DataSubject(unittest.TestCase):
    def collect(self):
        searches = []
        def search(index, query):
            searches.append((index, query))
            return [{"keycloak": {"type": "LOGIN", "username": "ada"}}]
        with mock.patch.object(dsr, "identity", return_value={"KEYCLOAK_REALM": "staff", "PUBLIC_DOMAIN": "example.com"}), \
                mock.patch.object(dsr, "keycloak", return_value=ACCOUNT), mock.patch.object(dsr, "elasticsearch", side_effect=search), \
                mock.patch.object(dsr, "postgres_rows", side_effect=rows), \
                mock.patch.object(dsr, "gitlab", return_value=[{"username": "ada", "ssh_keys": [{"title": "laptop"}]}]):
            return dsr.collect("ada@example.com"), searches

    def test_sources_are_collected_or_reported(self):
        found, searches = self.collect()
        self.assertNotIn("secretData", json.dumps(found))
        self.assertNotIn("credentialData", json.dumps(found))
        self.assertNotIn("$2a$hash", json.dumps(found))
        self.assertEqual("password", found["keycloak"][0]["credentials"][0]["type"])
        self.assertIn("does not exist", found["odoo-contacts"]["error"])
        self.assertEqual("ada@example.com", found["zammad-users"][0]["email"])
        self.assertEqual("laptop", found["gitlab"][0]["ssh_keys"][0]["title"])
        self.assertEqual({"identity-audit-*", "access-grants"}, {index for index, _ in searches})
        self.assertIn({"terms": {"keycloak.username": ["ada"]}}, searches[0][1]["bool"]["should"])

    def test_export_files_are_private_and_summarised(self):
        found, _ = self.collect()
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name) / "out"
            dsr.write_export(directory, "ada@example.com", found, "DSR-1", datetime(2026, 11, 24, tzinfo=timezone.utc))
            summary = (directory / "SUMMARY.md").read_text()
            self.assertIn("Answer due by 2026-12-24", summary)
            self.assertIn("| odoo-contacts | not collected:", summary)
            self.assertEqual("0o700", oct(directory.stat().st_mode & 0o777))
            self.assertTrue(all(oct(path.stat().st_mode & 0o777) == "0o600" for path in directory.iterdir()))

    def test_queries_take_the_email_as_a_variable(self):
        for queries in dsr.SQL.values():
            for sql in queries.values():
                self.assertIn(":'email'", sql)
                self.assertNotIn("{", sql)

    def test_erasure_plan_orders_and_keeps_security_records(self):
        found, _ = self.collect()
        text = dsr.erasure_plan("ada@example.com", found, datetime(2026, 11, 24, tzinfo=timezone.utc))
        self.assertIn("nothing was changed", text)
        self.assertIn("| 1 | gitlab | gitlab: 1 | erase |", text)
        self.assertIn("| 3 | odoo | odoo-contacts: not checked; odoo-users: not checked | anonymize |", text)
        self.assertIn("| 5 | keycloak | keycloak: 1 | erase |", text)
        self.assertIn("| 6 | identity-events | identity-events: 1 | keep |", text)
        self.assertIsNone(dsr.EMAIL.fullmatch("ada\x07@example.com"))
        with self.assertRaises(ValueError):
            dsr.postgres_rows("postgres", "SELECT 1;", "ada@example.com")

    def test_erase_plan_records_failed_sources_and_exits_nonzero(self):
        found, _ = self.collect()
        recorded = []
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(dsr, "collect", return_value=found), \
                mock.patch.object(dsr, "identity", return_value={"PUBLIC_DOMAIN": "example.com"}), \
                mock.patch.object(dsr, "record_request", side_effect=recorded.append), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            rc = dsr.main(["erase", "--subject", "ada@example.com", "--plan", "--reference", "DSR-9"])
        self.assertEqual(1, rc)
        self.assertIn("# Erasure plan for ada@example.com", stdout.getvalue())
        self.assertIn("not collected: odoo-contacts:", stderr.getvalue())
        self.assertEqual(1, len(recorded))
        entry = recorded[0]
        self.assertEqual("erase-plan", entry["action"])
        self.assertEqual("DSR-9", entry["reference"])
        self.assertEqual(["odoo-contacts", "odoo-users"], entry["failed"])
        self.assertNotIn("odoo-contacts", entry["collected"])
        self.assertIn("keycloak", entry["collected"])
        self.assertNotIn("ada@example.com", json.dumps(entry))
        self.assertEqual(16, len(entry["subject"]))

    def test_erase_plan_succeeds_cleanly_when_every_source_responds(self):
        found = {k: [] for k in ("keycloak", "identity-events", "access-grants", "gitlab",
                                 "zammad-users", "zammad-tickets", "zammad-messages",
                                 "odoo-contacts", "odoo-users", "vaultwarden-account")}
        recorded = []
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(dsr, "collect", return_value=found), \
                mock.patch.object(dsr, "identity", return_value={"PLATFORM_DOMAIN": "example.com"}), \
                mock.patch.object(dsr, "record_request", side_effect=recorded.append), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            rc = dsr.main(["erase", "--subject", "ada@example.com", "--plan"])
        self.assertEqual(0, rc)
        self.assertEqual("", stderr.getvalue())
        self.assertEqual([], recorded[0]["failed"])
        self.assertEqual(10, len(recorded[0]["collected"]))
        import hashlib
        expected_digest = hashlib.sha256(b"example.comada@example.com").hexdigest()[:16]
        self.assertEqual(expected_digest, recorded[0]["subject"])


if __name__ == "__main__":
    unittest.main()
