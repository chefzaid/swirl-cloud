#!/usr/bin/env python3
"""Guards for time-limited access: end dates are the end of a day at most a year
away, access groups are only access-* groups, and older administrator grants
without a kind still read as platform administration; a grant is recorded
before its membership is added, and closed when Keycloak refuses it, so no
membership ever outlives its record."""
from datetime import date, datetime, timezone
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("admin_access", ROOT / "scripts/admin-access.py")
access = importlib.util.module_from_spec(spec)
spec.loader.exec_module(access)


class AdminAccess(unittest.TestCase):
    def test_end_of_day_within_a_year(self):
        today = date(2026, 11, 15)
        self.assertEqual(access.end_of_day("2026-11-15", today), datetime(2026, 11, 16, tzinfo=timezone.utc))
        self.assertEqual(access.end_of_day("2027-11-16", today), datetime(2027, 11, 17, tzinfo=timezone.utc))
        for bad in ("2026-11-14", "2027-11-17", "31/12/2026"):
            with self.assertRaises(SystemExit):
                access.end_of_day(bad, today)

    def test_access_groups_and_old_records(self):
        self.assertTrue(access.ACCESS_GROUP.fullmatch("access-grafana"))
        for bad in ("platform-admins", "access-", "Access-GitLab", "access-x;rm"):
            self.assertFalse(access.ACCESS_GROUP.fullmatch(bad))
        old = {"user": "alice", "approved_by": "bob"}
        self.assertEqual((access.kind_of(old), access.group_of(old)), ("admin", "platform-admins"))
        self.assertIn("guest account, sponsor erin", access.describe({"kind": "guest", "sponsor": "erin"}))
        self.assertIn("access-grafana (role)", access.describe({"kind": "role", "group": "access-grafana"}))

    def run_grant(self, *argv, keycloak_add=None):
        events = []
        def keycloak(realm, user, action, group=""):
            events.append(("keycloak", action, group))
            if action == "add" and keycloak_add:
                raise keycloak_add
            return "member=0" if action == "status" else "ok"
        def elasticsearch(method, path, body=None):
            events.append(("elasticsearch", method, path.split("?")[0], (body or {}).get("state") or (body or {}).get("doc", {}).get("state")))
            return {"hits": {"hits": []}}
        with patch.object(access, "keycloak", keycloak), patch.object(access, "elasticsearch", elasticsearch), \
                patch.object(access, "platform_realm", return_value="staff"), patch.object(sys, "argv", ["admin-access.py", *argv]), \
                patch("sys.stdout"):
            try:
                access.main()
            except RuntimeError:
                pass
        return events

    def test_grants_are_recorded_before_the_membership(self):
        for argv, group in ((["grant", "--user", "alice", "--hours", "2"], "platform-admins"),
                            (["grant-role", "--user", "alice", "--group", "access-grafana", "--until",
                              date.today().isoformat()], "access-grafana")):
            argv += ["--reason", "INC-1234 investigation", "--approved-by", "bob"]
            with self.subTest(command=argv[0]):
                events = self.run_grant(*argv)
                writes = [e for e in events if e[0] == "keycloak" and e[1] == "add" or e[0] == "elasticsearch" and e[1] == "PUT"]
                self.assertEqual([e[0] for e in writes], ["elasticsearch", "keycloak"])
                self.assertEqual(writes[1][2], group)
                events = self.run_grant(*argv, keycloak_add=RuntimeError("kcadm failed"))
                self.assertEqual(events[-1][:3], ("elasticsearch", "POST", next(e[2] for e in events if e[1] == "PUT")
                                                   .replace("_doc", "_update")))
                self.assertEqual(events[-1][3], "failed")


if __name__ == "__main__":
    unittest.main()
