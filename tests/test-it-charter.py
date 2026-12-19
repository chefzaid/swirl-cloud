#!/usr/bin/env python3
"""Tests for IT charter versioning & access-review non-acceptance reporting (TODO §47)."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from it_charter import plan_charter_version_bump, validate_charter_version  # noqa: E402

spec = importlib.util.spec_from_file_location("access_review", ROOT / "scripts/access-review.py")
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)


class ItCharterTests(unittest.TestCase):
    def test_version_validation(self) -> None:
        self.assertEqual(validate_charter_version("2026-12-13"), "2026-12-13")
        self.assertEqual(validate_charter_version("v2.1"), "v2.1")
        with self.assertRaises(ValueError):
            validate_charter_version("draft version!")
        with self.assertRaises(ValueError):
            validate_charter_version("2026-12-13\n")
        with self.assertRaises(ValueError):
            plan_charter_version_bump(realm="acme --evil", new_version="2026-12-13", users=[])
        with self.assertRaises(ValueError):
            plan_charter_version_bump(
                realm="acme",
                new_version="2026-12-13",
                users=[{"id": "../admin", "username": "eve", "enabled": True, "attributes": {}, "requiredActions": []}],
            )
        with self.assertRaises(ValueError):
            plan_charter_version_bump(
                realm="acme",
                new_version="2026-12-13",
                users=[{"id": "u1", "username": "eve", "enabled": True, "attributes": {}, "requiredActions": "CONFIGURE_TOTP"}],
            )

    def test_version_bump_reprompts_outdated_and_unaccepted_active_users_only(self) -> None:
        plan = plan_charter_version_bump(
            realm="acme",
            new_version="2026-12-13",
            users=[
                {
                    "id": "u1",
                    "username": "alice",
                    "enabled": True,
                    "attributes": {"terms_and_conditions": ["1797100000"], "it_charter_version": ["2026-12-13"]},
                    "requiredActions": [],
                },
                {
                    "id": "u2",
                    "username": "bob",
                    "enabled": True,
                    "attributes": {"terms_and_conditions": ["1790000000"], "it_charter_version": ["2026-01-01"]},
                    "requiredActions": ["CONFIGURE_TOTP"],
                },
                {
                    "id": "u3",
                    "username": "carol",
                    "enabled": True,
                    "attributes": {},
                    "requiredActions": [],
                },
                {
                    "id": "u4",
                    "username": "former",
                    "enabled": False,
                    "attributes": {},
                    "requiredActions": [],
                },
            ],
        )
        self.assertEqual(plan["alreadyCurrent"], ["alice"])
        self.assertEqual(plan["skippedDisabled"], ["former"])
        reprompt_names = [u["username"] for u in plan["repromptUsers"]]
        self.assertEqual(reprompt_names, ["bob", "carol"])
        self.assertIn("TERMS_AND_CONDITIONS", plan["repromptUsers"][0]["requiredActions"])
        self.assertIn("CONFIGURE_TOTP", plan["repromptUsers"][0]["requiredActions"])
        self.assertAlmostEqual(plan["complianceRatio"], 1 / 3, places=4)

    def test_access_review_flags_missing_and_outdated_charter_and_renders_section(self) -> None:
        kc_output = "\n".join(
            [
                "##REALM acme",
                '{"eventsEnabled": true, "eventsExpiration": 7776000}',
                "##OLDEST",
                '[{"time": 1760000000000}]',
                "##USERS",
                '[{"id":"u1","username":"alice","email":"a@example.eu","enabled":true,"attributes":{"terms_and_conditions":["1797100000"],"it_charter_version":["2026-12-13"]},"requiredActions":[]},'
                '{"id":"u2","username":"bob","email":"b@example.eu","enabled":true,"attributes":{},"requiredActions":["TERMS_AND_CONDITIONS"]}]',
                "##USER u1",
                "[]",
                "##ROLES",
                "[]",
                "##LOGIN",
                '[{"time": 1797100000000}]',
                "##USER u2",
                "[]",
                "##ROLES",
                "[]",
                "##LOGIN",
                '[{"time": 1797100000000}]',
            ]
        )
        now = review.datetime(2026, 12, 13, tzinfo=review.timezone.utc)
        with mock.patch.object(review, "run", return_value=kc_output):
            realms, identities = review.keycloak(now)
        by_name = {i["identity"]: i for i in identities}
        self.assertFalse(by_name["alice"]["charter_pending"])
        self.assertEqual(by_name["alice"]["charter_version"], "2026-12-13")
        self.assertTrue(by_name["bob"]["charter_pending"])

        doc = {
            "generated_at": "2026-12-13T22:00",
            "identities": identities,
            "argocd_admin_enabled": False,
            "argocd_default_role": "role:readonly",
            "keycloak_realms": realms,
            "gitlab_requires_2fa": True,
            "it_charter_version": "2026-12-13",
        }
        doc["findings"] = review.findings(doc)
        self.assertTrue(any("bob has not accepted the IT charter" in f for f in doc["findings"]))
        md = review.render_markdown(doc)
        self.assertIn("## IT charter acceptance", md)
        self.assertIn("| acme | bob | not accepted |", md)
        self.assertIn("| acme | alice | accepted | 2026-12-13 |", md)


if __name__ == "__main__":
    unittest.main()
