#!/usr/bin/env python3
"""Tests for opt-in install telemetry: off by default, strict mode refusal, rotatable ID, and zero-PII guard (TODO §44)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import install_telemetry as tel  # noqa: E402


class InstallTelemetryTests(unittest.TestCase):
    def test_off_by_default_strict_refusal_rotation_and_zero_pii_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sf = pathlib.Path(tmp) / "telemetry.json"
            # Off by default -> build returns None
            self.assertIsNone(tel.build_telemetry_payload(
                state_file=sf, release_version="v1.4.0", sizing_profile="light",
                node_count=1, size_class="16GiB", phase_durations_seconds={"k3s": 42.1},
            ))

            # Enabling in strict mode MUST fail
            with self.assertRaises(tel.TelemetryPolicyError):
                tel.set_telemetry_enabled(sf, enabled=True, sovereignty_mode="strict")

            # Opt-in in default mode works & rotates UUID cleanly
            st1 = tel.set_telemetry_enabled(sf, enabled=True, sovereignty_mode="default")
            payload = tel.build_telemetry_payload(
                state_file=sf, release_version="v1.4.0", sizing_profile="light",
                node_count=1, size_class="16GiB",
                phase_durations_seconds={"k3s": 42.1, "vault": 18.5},
                error_codes=[], verification_passed=32, verification_failed=0,
            )
            self.assertIsNotNone(payload)
            self.assertEqual(payload["installationUuid"], st1["installationUuid"])

            st2 = tel.set_telemetry_enabled(sf, enabled=True, rotate_id=True)
            self.assertNotEqual(st1["installationUuid"], st2["installationUuid"])

            # Privacy guard refuses IP, domain, email, or extra keys
            for bad_codes in (["err-10.0.0.5"], ["err-ops@client.fr"], ["err-node01.client.eu"]):
                with self.assertRaises(tel.TelemetryPolicyError):
                    tel.build_telemetry_payload(
                        state_file=sf, release_version="v1.4.0", sizing_profile="light",
                        node_count=1, size_class="16GiB", phase_durations_seconds={"k3s": 10.0},
                        error_codes=bad_codes,
                    )

            bad_extra = dict(payload, hostname="secret-host")
            with self.assertRaises(tel.TelemetryPolicyError):
                tel.validate_telemetry_payload(bad_extra)


if __name__ == "__main__":
    unittest.main()
