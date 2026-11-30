#!/usr/bin/env python3
"""--credential-age lists the cluster's own keys by the rotation their script
recorded, flags one over the limit, and shows one never rotated without a date
or an error."""
from datetime import datetime, timezone
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("credential_age", ROOT / "scripts/credential-age.py")
credential_age = importlib.util.module_from_spec(spec)
spec.loader.exec_module(credential_age)
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)


class ClusterKeys(unittest.TestCase):
    def rows(self, recorded, limit=365):
        return credential_age.cluster_keys(NOW, limit, read=lambda name: recorded.get(name, ""))

    def test_a_recorded_rotation_is_dated(self):
        row, token = self.rows({"k3s-secrets-encryption": "2026-11-20T08:30:00Z"})
        self.assertEqual((row["updated"], row["age_days"], row["overdue"]), ("2026-11-20T08:30+00:00", 10, False))
        self.assertIn("rotate-k3s-secrets-key.sh", row["path"])
        self.assertEqual((token["updated"], token["overdue"]), ("never rotated", False))
        self.assertIn("rotate-k3s-token.sh", token["path"])

    def test_an_old_rotation_is_over_the_limit(self):
        row, _ = self.rows({"k3s-secrets-encryption": "2025-06-01T00:00:00Z"})
        self.assertTrue(row["overdue"])
        self.assertFalse(self.rows({"k3s-secrets-encryption": "2025-06-01T00:00:00Z"}, limit=1000)[0]["overdue"])

    def test_never_rotated_or_unreadable_has_no_date(self):
        for recorded in ({}, {"k3s-secrets-encryption": "garbage"}):
            for row in self.rows(recorded):
                self.assertEqual((row["updated"], row["age_days"], row["overdue"]), ("never rotated", None, False))

    def test_the_script_writes_what_the_report_reads(self):
        self.assertEqual(credential_age.ROTATIONS, "/var/lib/swirl-cloud/key-rotations")
        for name, script in (("k3s-secrets-encryption", "rotate-k3s-secrets-key.sh"), ("k3s-server-token", "rotate-k3s-token.sh")):
            text = (ROOT / "scripts" / script).read_text()
            self.assertIn(f'"$STATE_DIR/key-rotations/{name}"', text)
            self.assertIn('STATE_DIR="${SWIRL_STATE_DIR:-/var/lib/swirl-cloud}"', text)
            self.assertIn(name, credential_age.CLUSTER_KEYS)


if __name__ == "__main__":
    unittest.main()
