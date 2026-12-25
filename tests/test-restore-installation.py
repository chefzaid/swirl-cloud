#!/usr/bin/env python3
"""Tests for whole-installation restore command (scripts/restore-installation.py, TODO §63)."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/restore-installation.py"


def _make_archive(path: Path, files: dict[str, bytes], *, write_sha256: bool = True) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    if write_sha256:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        Path(str(path) + ".sha256").write_text(f"{digest}  {path.name}\n", encoding="utf-8")


class RestoreInstallationTests(unittest.TestCase):
    def test_inspects_sqlite_and_etcd_archives_and_builds_ordered_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            arc = td / "swirl-backup.tar.gz"
            _make_archive(arc, {
                "backup/k3s-db/state.db": b"sqlite-bytes",
                "backup/vault/raft.snap": b"raft",
                "backup/application-data/postgresql.sql.gz": b"pg",
                "backup/application-data/mongodb.archive.gz": b"mg",
                "backup/application-data/mongodb-databases/shop.archive.gz": b"mg-shop",
                "backup/application-data/mariadb.sql.gz": b"maria",
                "backup/application-data/mariadb-databases/billing.sql.gz": b"maria-billing",
                "backup/gitlab/gitlab_backup.tar": b"gl",
                "backup/application-data/apps/infra/cloud-control-plane/var_lib_swirl-cloud-cp_cloud.db": b"cp-db",
            })
            res = subprocess.run(
                [sys.executable, str(SCRIPT), "--archive", str(arc), "--target-domain", "cloud.example.eu", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(0, res.returncode, res.stderr)
            plan = json.loads(res.stdout)
            self.assertEqual("sqlite", plan["inventory"]["datastore"])
            self.assertTrue(plan["inventory"]["checksum"]["verified"])
            self.assertTrue(plan["inventory"]["has_cloud_control_plane"])
            self.assertEqual(["shop"], plan["inventory"]["mongodb_databases"])
            self.assertTrue(plan["inventory"]["has_mariadb"])
            self.assertEqual(["billing"], plan["inventory"]["mariadb_databases"])
            phases = [s["phase"] for s in plan["steps"]]
            self.assertEqual(
                ["stop-k3s", "restore-k3s-sqlite", "start-k3s", "restore-vault",
                 "restore-postgresql", "restore-mongodb", "restore-mariadb", "restore-gitlab",
                 "restore-cloud-control-plane", "verify-platform"],
                phases,
            )

            # Embedded etcd detection
            arc_etcd = td / "etcd-backup.tar.gz"
            _make_archive(arc_etcd, {"backup/k3s-db/swirl-cloud-20261213T050000Z-node-1": b"etcd"})
            res_e = subprocess.run(
                [sys.executable, str(SCRIPT), "--archive", str(arc_etcd), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(0, res_e.returncode, res_e.stderr)
            plan_e = json.loads(res_e.stdout)
            self.assertEqual("etcd", plan_e["inventory"]["datastore"])
            self.assertIn("restore-k3s-etcd", [s["phase"] for s in plan_e["steps"]])

    def test_refuses_tampered_checksum_path_traversal_and_unconfirmed_apply(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            arc = td / "bad-sha.tar.gz"
            _make_archive(arc, {"backup/k3s-db/state.db": b"ok"})
            Path(str(arc) + ".sha256").write_text("0" * 64 + "  bad-sha.tar.gz\n", encoding="utf-8")
            r1 = subprocess.run([sys.executable, str(SCRIPT), "--archive", str(arc)], capture_output=True, text=True)
            self.assertEqual(1, r1.returncode)
            self.assertIn("SHA-256 mismatch", r1.stderr)

            arc_trav = td / "trav.tar.gz"
            _make_archive(arc_trav, {"../etc/passwd": b"bad"}, write_sha256=False)
            r2 = subprocess.run([sys.executable, str(SCRIPT), "--archive", str(arc_trav)], capture_output=True, text=True)
            self.assertEqual(1, r2.returncode)
            self.assertIn("unsafe member path", r2.stderr)

            arc_sym = td / "symlink.tar.gz"
            with tarfile.open(arc_sym, "w:gz") as tf:
                ti = tarfile.TarInfo(name="backup/k3s-db/state.db")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/shadow"
                tf.addfile(ti)
            r_sym = subprocess.run([sys.executable, str(SCRIPT), "--archive", str(arc_sym)], capture_output=True, text=True)
            self.assertEqual(1, r_sym.returncode)
            self.assertIn("unsafe link target", r_sym.stderr)

            # Option-like member paths (leading '-') must be rejected to prevent CLI option injection
            arc_dash = td / "dash.tar.gz"
            _make_archive(arc_dash, {"-evil/k3s-db/state.db": b"bad"}, write_sha256=False)
            r_dash = subprocess.run([sys.executable, str(SCRIPT), "--archive", str(arc_dash)], capture_output=True, text=True)
            self.assertEqual(1, r_dash.returncode)
            self.assertIn("option-like member path", r_dash.stderr)

            arc_ok = td / "ok.tar.gz"
            _make_archive(arc_ok, {"backup/k3s-db/state.db": b"ok"})
            r3 = subprocess.run(
                [sys.executable, str(SCRIPT), "--archive", str(arc_ok), "--target-domain", "example.eu", "--apply"],
                capture_output=True, text=True,
            )
            self.assertEqual(1, r3.returncode)
            self.assertIn("--confirm example.eu", r3.stderr)

            # Non-root --apply with matching --confirm must also be refused before mutating host
            import os
            if os.geteuid() != 0:
                r4 = subprocess.run(
                    [sys.executable, str(SCRIPT), "--archive", str(arc_ok), "--target-domain", "example.eu",
                     "--apply", "--confirm", "example.eu"],
                    capture_output=True, text=True,
                )
                self.assertEqual(1, r4.returncode)
                self.assertIn("requires root", r4.stderr)

        install_txt = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("scripts/restore-installation.py", install_txt)


if __name__ == "__main__":
    unittest.main()
