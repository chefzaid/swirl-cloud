#!/usr/bin/env python3
"""Tests for scripts/lib/cloud_evidence.py (audit hash chain + hot SQLite backup/restore)."""

from datetime import datetime, timezone
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cloud_evidence as ev  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudEvidenceTests(unittest.TestCase):
    def test_multi_day_seal_chain_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "cp.sqlite3"
            seals = Path(tmp) / "seals"
            plane = cp.CloudControlPlane(db, driver=cozystack_driver.InMemoryCozystackDriver())
            try:
                day1 = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)
                day2 = datetime(2026, 12, 11, 14, 30, tzinfo=timezone.utc)
                vm1, _ = plane.create_resource(
                    org_id="acme", project_id="prod", kind="vm", name="api-1",
                    size="vm-standard-2", role="admin", now=day1,
                )
                plane.reconcile_all(now=day1)
                plane.create_resource(
                    org_id="acme", project_id="prod", kind="postgres", name="main-db",
                    size="pg-standard-2", role="admin", now=day2,
                )
                plane.reconcile_all(now=day2)

                s1 = ev.seal_control_plane_day(plane, seals, day="2026-12-10")
                s2 = ev.seal_control_plane_day(plane, seals, day="2026-12-11")
                self.assertIsNone(s1["manifest"]["previous_manifest_sha256"])
                self.assertEqual(s2["manifest"]["previous_day"], "2026-12-10")
                self.assertEqual(s2["manifest"]["previous_manifest_sha256"], s1["manifest_sha256"])
                self.assertGreaterEqual(s1["manifest"]["files"]["audit_events.ndjson.gz"]["count"], 1)
                self.assertGreaterEqual(s2["manifest"]["files"]["metering_intervals.ndjson.gz"]["count"], 2)

                ok = ev.verify_evidence_chain(seals)
                self.assertTrue(ok["valid"], ok["errors"])
                self.assertEqual(ok["days_checked"], 2)

                # Tamper with a sealed gzip file on day 1 -> chain verification must fail.
                tampered = Path(tmp) / "seals-tampered"
                shutil.copytree(seals, tampered)
                f = tampered / "2026-12-10/audit_events.ndjson.gz"
                f.write_bytes(f.read_bytes() + b"\x00")
                bad = ev.verify_evidence_chain(tampered)
                self.assertFalse(bad["valid"])
                self.assertTrue(any("sha256 mismatch" in e for e in bad["errors"]))

                # Delete day 1 -> day 2 chain link must fail.
                pruned = Path(tmp) / "seals-pruned"
                shutil.copytree(seals, pruned)
                shutil.rmtree(pruned / "2026-12-10")
                broken = ev.verify_evidence_chain(pruned)
                self.assertFalse(broken["valid"])
                self.assertTrue(any("chain link broken" in e for e in broken["errors"]))

                # Emptied files map or path traversal in MANIFEST.json must fail verification
                trav = Path(tmp) / "seals-traversal"
                shutil.copytree(seals, trav)
                import json
                mp = trav / "2026-12-10/MANIFEST.json"
                mdoc = json.loads(mp.read_text(encoding="utf-8"))
                mdoc["files"]["../escape.gz"] = {"sha256": "0" * 64, "count": 0}
                mp.write_text(json.dumps(mdoc), encoding="utf-8")
                bad_trav = ev.verify_evidence_chain(trav)
                self.assertFalse(bad_trav["valid"])
                self.assertTrue(any("invalid sealed filename" in e for e in bad_trav["errors"]))

                empty_f = Path(tmp) / "seals-empty-files"
                shutil.copytree(seals, empty_f)
                mp2 = empty_f / "2026-12-10/MANIFEST.json"
                mdoc2 = json.loads(mp2.read_text(encoding="utf-8"))
                mdoc2["files"] = {}
                mp2.write_text(json.dumps(mdoc2), encoding="utf-8")
                bad_empty = ev.verify_evidence_chain(empty_f)
                self.assertFalse(bad_empty["valid"])
                self.assertTrue(any("missing required sealed files" in e for e in bad_empty["errors"]))

                # Unlisted extra file in sealed day directory must be detected
                extra_f = Path(tmp) / "seals-extra"
                shutil.copytree(seals, extra_f)
                (extra_f / "2026-12-10/injected.ndjson.gz").write_bytes(b"rogue")
                bad_extra = ev.verify_evidence_chain(extra_f)
                self.assertFalse(bad_extra["valid"])
                self.assertTrue(any("unlisted file" in e for e in bad_extra["errors"]))
                self.assertIsNotNone(vm1["id"])
            finally:
                plane.close()

    def test_online_backup_restore_and_tamper_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "live.sqlite3"
            bkp = Path(tmp) / "backups/live-2026-12-11.sqlite3"
            restored = Path(tmp) / "restore/restored.sqlite3"
            plane = cp.CloudControlPlane(db, driver=cozystack_driver.InMemoryCozystackDriver())
            try:
                plane.enroll_host(
                    name="eu-node-1", region="eu-west-1", zone="a",
                    total_vcpu=32, total_memory_mib=65536, total_disk_gib=1000, role="admin",
                )
                plane.create_api_key(org_id="acme", project_id="prod", name="ops", role="admin")
                plane.create_resource(
                    org_id="acme", project_id="prod", kind="vm", name="web-1", size="vm-standard-2", role="admin"
                )
                plane.reconcile_all()

                bmeta = ev.backup_control_plane_db(plane, bkp)
                self.assertTrue(bmeta["integrity_ok"])
                self.assertEqual(bmeta["counts"]["resources"], 1)
                self.assertEqual(bmeta["counts"]["hosts"], 1)
                self.assertEqual(bmeta["counts"]["api_keys"], 1)

                rmeta = ev.restore_and_verify_backup(bkp, restored)
                self.assertTrue(rmeta["integrity_ok"])
                self.assertEqual(rmeta["counts"], bmeta["counts"])

                # Corrupt a byte in the backup -> restore must refuse with EvidenceTamperError.
                raw = bytearray(bkp.read_bytes())
                raw[-1] ^= 0xFF
                bkp.write_bytes(bytes(raw))
                with self.assertRaises(ev.EvidenceTamperError):
                    ev.restore_and_verify_backup(bkp, Path(tmp) / "restore/bad.sqlite3")

                # Symlinked backup/restore destination must be refused
                sym_bkp = Path(tmp) / "backups/symlink.sqlite3"
                sym_bkp.symlink_to(Path(tmp) / "backups/target.sqlite3")
                with self.assertRaises(ev.EvidenceError):
                    ev.backup_control_plane_db(plane, sym_bkp)

                # Symlinked evidence seal artifact must be refused
                seal_dir = Path(tmp) / "seals-sym/2026-12-11"
                seal_dir.mkdir(parents=True, exist_ok=True)
                outside = Path(tmp) / "outside.bin"
                outside.write_bytes(b"keep")
                (seal_dir / "audit_events.ndjson.gz").symlink_to(outside)
                with self.assertRaises(ev.EvidenceError):
                    ev.seal_control_plane_day(plane, Path(tmp) / "seals-sym", day="2026-12-11")
                self.assertEqual(outside.read_bytes(), b"keep")
            finally:
                plane.close()


if __name__ == "__main__":
    unittest.main()
