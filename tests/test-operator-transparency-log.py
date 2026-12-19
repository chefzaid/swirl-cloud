#!/usr/bin/env python3
"""Tests for the tamper-evident customer Operator Transparency Log (TODO §61)."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402
import operator_transparency_log as otl  # noqa: E402


class OperatorTransparencyLogTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(
            str(pathlib.Path(self._tmp.name) / "otl.db"),
            driver=cozystack_driver.InMemoryCozystackDriver(),
        )
        self.t0 = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)

    def tearDown(self) -> None:
        self.plane.close()
        self._tmp.cleanup()

    def test_consent_and_reason_guards(self) -> None:
        # Missing reason rejected
        with self.assertRaises(otl.TransparencyLogError):
            otl.record_operator_action(
                self.plane, org_id="acme", operator="ops-1", action="host.patch",
                target_resource="hv-eu-01", reason_or_ticket="   ", now=self.t0,
            )

        # Sensitive host.ssh without consent or emergency flag rejected (including case/whitespace bypasses)
        with self.assertRaises(otl.TransparencyLogError):
            otl.record_operator_action(
                self.plane, org_id="acme", operator="ops-1", action="host.ssh",
                target_resource="hv-eu-01", reason_or_ticket="TICKET-401", now=self.t0,
            )
        with self.assertRaises(otl.TransparencyLogError):
            otl.record_operator_action(
                self.plane, org_id="acme", operator="ops-1", action=" HOST.SSH ",
                target_resource="hv-eu-01", reason_or_ticket="TICKET-401",
                consent_approval_id="   ", now=self.t0,
            )
        # String "false" emergency_breakglass must NOT bypass customer consent
        with self.assertRaises(otl.TransparencyLogError):
            otl.record_operator_action(
                self.plane, org_id="acme", operator="ops-1", action="host.ssh",
                target_resource="hv-eu-01", reason_or_ticket="TICKET-401",
                emergency_breakglass="false",  # type: ignore[arg-type]
                now=self.t0,
            )

        # Leading '-' flag injection on ssh-keygen args and invalid summary months rejected
        with self.assertRaises(otl.TransparencyLogError):
            otl.export_customer_log(self.plane, "acme", sign_key="-evil-flag")
        with self.assertRaises(otl.TransparencyLogError):
            otl.verify_transparency_log(
                {"org_id": "acme", "entry_count": 0, "head_hash": otl.GENESIS_HASH, "entries": []},
                allowed_signers_file="-bad-signers",
            )
        with self.assertRaises(otl.TransparencyLogError):
            otl.monthly_service_summary(self.plane, "acme", 2026, True)

        # Accepted with customer consent_approval_id
        e = otl.record_operator_action(
            self.plane, org_id="acme", operator="ops-1", action="host.ssh",
            target_resource="hv-eu-01", host_name="hv-eu-01",
            reason_or_ticket="TICKET-401: kernel livepatch check",
            consent_approval_id="CONSENT-2026-99", now=self.t0,
        )
        self.assertEqual(e["seq"], 1)
        self.assertFalse(e["emergency"])

    def test_hash_chain_tamper_deletion_and_ed25519_verification(self) -> None:
        # Record 3 entries for acme and 1 for beta (must never leak into acme export)
        otl.record_operator_action(
            self.plane, org_id="acme", operator="ops-1", action="host.patch",
            target_resource="hv-eu-01", reason_or_ticket="MAINT-101", now=self.t0,
        )
        otl.record_operator_action(
            self.plane, org_id="beta", operator="ops-2", action="host.patch",
            target_resource="hv-eu-02", reason_or_ticket="MAINT-202", now=self.t0,
        )
        otl.record_operator_action(
            self.plane, org_id="acme", operator="ops-2", action="host.ssh",
            target_resource="hv-eu-01", reason_or_ticket="TICKET-502",
            consent_approval_id="CONSENT-502", now=self.t0,
        )
        e3 = otl.record_operator_action(
            self.plane, org_id="acme", operator="ops-1", action="db.console",
            target_resource="pg_123", reason_or_ticket="INC-999 emergency recovery",
            emergency_breakglass=True, now=self.t0,
        )

        # Generate ephemeral Ed25519 key for signing/verification
        key_path = pathlib.Path(self._tmp.name) / "otl_ed25519"
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path)],
            check=True, capture_output=True,
        )
        pub = (key_path.with_suffix(".pub")).read_text(encoding="utf-8").strip()
        allowed_signers = pathlib.Path(self._tmp.name) / "allowed_signers"
        allowed_signers.write_text(f"swirl-cloud-transparency {pub}\n", encoding="utf-8")

        exported = otl.export_customer_log(self.plane, "acme", sign_key=key_path)
        self.assertEqual(exported["entry_count"], 3)
        self.assertTrue(all(e["org_id"] == "acme" for e in exported["entries"]))

        # Clean signed log passes offline verification
        ok, errs = otl.verify_transparency_log(exported, allowed_signers_file=allowed_signers)
        self.assertTrue(ok, errs)

        # Deleting a middle entry MUST fail verification
        deleted_one = copy.deepcopy(exported)
        del deleted_one["entries"][1]
        deleted_one["entry_count"] = 2
        ok_del, errs_del = otl.verify_transparency_log(deleted_one)
        self.assertFalse(ok_del)
        self.assertTrue(any("sequence" in e or "chain" in e for e in errs_del))

        # Silently editing a reason MUST fail both hash and signature verification
        edited = copy.deepcopy(exported)
        edited["entries"][0]["reason_or_ticket"] = "rewritten history"
        ok_ed, errs_ed = otl.verify_transparency_log(edited, allowed_signers_file=allowed_signers)
        self.assertFalse(ok_ed)
        self.assertTrue(any("tampering" in e for e in errs_ed))
        self.assertTrue(any("signature" in e.lower() for e in errs_ed))

        # Monthly service summary & RFC 5424 syslog export
        summary = otl.monthly_service_summary(self.plane, "acme", 2026, 12)
        self.assertEqual(summary["total_actions"], 3)
        self.assertEqual(summary["emergency_breakglass_actions"], 1)
        self.assertEqual(summary["head_hash"], e3["entry_hash"])

        syslog_line = otl.format_rfc5424_syslog(e3)
        self.assertIn("<134>1 ", syslog_line)
        self.assertIn('org="acme"', syslog_line)
        self.assertIn('action="db.console"', syslog_line)

        # Signature generated under a different OpenSSH namespace must fail verification (domain separation)
        wrong_ns = otl.export_customer_log(self.plane, "acme", sign_key=key_path, namespace="other-domain")
        ok_ns, errs_ns = otl.verify_transparency_log(wrong_ns, allowed_signers_file=allowed_signers)
        self.assertFalse(ok_ns)
        self.assertTrue(any("namespace" in e.lower() or "signature" in e.lower() for e in errs_ns))

        # RFC 5424 syslog escapes quotes/brackets and strips CRLF log injection
        crafted = dict(e3)
        crafted["target_resource"] = 'pg"1]evil'
        crafted["reason_or_ticket"] = "INC-1\n<134>1 forged-line"
        escaped_line = otl.format_rfc5424_syslog(crafted)
        self.assertNotIn("\n", escaped_line)
        self.assertNotIn("\r", escaped_line)
        self.assertIn(r'target="pg\"1\]evil"', escaped_line)


if __name__ == "__main__":
    unittest.main()
