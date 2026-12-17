#!/usr/bin/env python3
"""Tests for PostgreSQL 16+ schema generation and deterministic SQLite->PostgreSQL export."""

from __future__ import annotations

import json
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import cloud_demo  # noqa: E402
import cloud_images  # noqa: E402
import cloud_pg_schema as pg  # noqa: E402
import cloud_runner_cache  # noqa: E402
import cloud_sleep  # noqa: E402
import cozystack_driver  # noqa: E402
import project_drains  # noqa: E402


class CloudPgSchemaTests(unittest.TestCase):
    def test_ddl_covers_all_modules_with_postgres_types(self) -> None:
        canonical = pg.collect_canonical_tables()
        self.assertGreaterEqual(len(canonical), 18)
        self.assertEqual(set(canonical), set(pg.TABLE_EXPORT_ORDER))

        ddl = pg.generate_postgres_ddl()
        self.assertNotIn("AUTOINCREMENT", ddl.upper())
        self.assertNotIn("WITHOUT ROWID", ddl.upper())
        self.assertIn("DOUBLE PRECISION", ddl)
        self.assertIn("JSONB", ddl)
        self.assertIn("TIMESTAMPTZ", ddl)
        self.assertIn("timestamp TIMESTAMPTZ", ddl)
        self.assertIn("purge_after TIMESTAMPTZ", ddl)
        self.assertIn("swirl_cloud_schema_migrations", ddl)
        for tbl in canonical:
            self.assertEqual(
                ddl.count(f"CREATE TABLE IF NOT EXISTS {tbl} ("),
                1,
                f"Expected table {tbl!r} exactly once in PostgreSQL DDL",
            )

        sample = pg.translate_sqlite_ddl_to_postgres(
            "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, payload_json TEXT DEFAULT '{}');"
        )
        self.assertIn("BIGSERIAL PRIMARY KEY", sample)
        self.assertIn("DEFAULT '{}'::jsonb", sample)

    def test_ha_worker_claim_sql_uses_skip_locked(self) -> None:
        self.assertIn("FOR UPDATE SKIP LOCKED", pg.PG_CLAIM_JOB_SQL)
        self.assertIn("RETURNING j.*", pg.PG_CLAIM_JOB_SQL)
        self.assertIn("lease_expires_at <= NOW()", pg.PG_REAP_EXPIRED_LEASES_SQL)

    def test_deterministic_sqlite_to_pg_export_with_escaping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = pathlib.Path(tmp) / "plane.db"
            plane = cp.CloudControlPlane(str(db), driver=cozystack_driver.InMemoryCozystackDriver())
            try:
                cloud_demo.ensure_demo_schema(plane)
                cloud_runner_cache.ensure_runner_cache_schema(plane)
                cloud_images.ensure_vm_image_schema(plane)
                project_drains.ensure_drain_schema(plane)
                cloud_sleep.ensure_sleep_schema(plane)

                plane.enroll_host(
                    name="hv-eu-01", region="eu-west-1", zone="a", arch="x86_64",
                    total_vcpu=64, total_memory_mib=131072, total_disk_gib=2000,
                    actor="root", role="owner",
                )
                res, _job = plane.create_resource(
                    org_id="acme", project_id="web", kind="vm", name="api-o-connor",
                    size="vm-standard-2", region="eu-west-1",
                    spec={"note": "O'Reilly\nline2"},
                    tags={"env": "staging"},
                    actor="alice", role="developer",
                )
                plane.reconcile_all()
                cloud_sleep.configure_sleep_policy(
                    plane, res["id"], idle_timeout_minutes=30, actor="alice", role="developer",
                )
            finally:
                plane.close()

            sql1, sum1 = pg.export_sqlite_to_pg_sql(db)
            sql2, sum2 = pg.export_sqlite_to_pg_sql(db)
            self.assertEqual(sql1, sql2)
            self.assertEqual(sum1["dumpSha256"], sum2["dumpSha256"])
            self.assertGreater(sum1["totalRows"], 4)
            self.assertEqual(sum1["tables"]["resources"], 1)
            self.assertEqual(sum1["tables"]["hosts"], 1)
            self.assertEqual(sum1["tables"]["sleep_policies"], 1)

            # Verify transaction wrapping, conflict safety, escaping, casts & sequence reset
            self.assertIn("BEGIN;", sql1)
            self.assertIn("COMMIT;", sql1)
            self.assertIn("ON CONFLICT DO NOTHING;", sql1)
            self.assertIn("O''Reilly", sql1)
            self.assertIn("::jsonb", sql1)
            self.assertIn("::timestamptz", sql1)
            self.assertIn("swirl_cloud_schema_migrations", sql1)

            # Verify parent table 'hosts' appears before child 'resources', and 'resources' before 'durable_jobs'
            idx_hosts = sql1.index('INSERT INTO "hosts"')
            idx_res = sql1.index('INSERT INTO "resources"')
            idx_jobs = sql1.index('INSERT INTO "durable_jobs"')
            self.assertLess(idx_hosts, idx_res)
            self.assertLess(idx_res, idx_jobs)

            # CLI export verification
            out_sql = pathlib.Path(tmp) / "dump.sql"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/lib/cloud_pg_schema.py"),
                    "export", "--db", str(db), "--output", str(out_sql), "--summary-json",
                ],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            cli_sum = json.loads(proc.stdout)
            self.assertEqual(cli_sum["dumpSha256"], sum1["dumpSha256"])
            self.assertEqual(out_sql.read_text(encoding="utf-8"), sql1)

    def test_unknown_table_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = pathlib.Path(tmp) / "rogue.db"
            conn = sqlite3.connect(str(db))
            conn.execute("CREATE TABLE unexpected_table (id INTEGER PRIMARY KEY)")
            conn.commit()
            conn.close()
            with self.assertRaises(pg.SchemaMigrationError):
                pg.export_sqlite_to_pg_sql(db)

    def test_every_sqlite_table_in_control_plane_is_registered(self) -> None:
        """Fail if any control-plane module adds a SQLite table without registering it in cloud_pg_schema."""
        import re
        tbl_re = re.compile(r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z0-9_]+)\s*\(", re.IGNORECASE)
        excluded_files = {"cloud_pg_schema.py", "rag_acl_index.py"}
        found: set[str] = set()
        for path in [ROOT / "scripts/cloud-api.py", *sorted((ROOT / "scripts/lib").glob("*.py"))]:
            if path.name in excluded_files:
                continue
            found.update(tbl_re.findall(path.read_text(encoding="utf-8")))
        missing = sorted(found - set(pg.TABLE_EXPORT_ORDER))
        self.assertEqual(missing, [], f"SQLite tables missing from cloud_pg_schema.TABLE_EXPORT_ORDER: {missing}")

    def test_wal_snapshot_export_and_verify_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = pathlib.Path(tmp) / "wal-live.db"
            plane = cp.CloudControlPlane(db, driver=cozystack_driver.InMemoryCozystackDriver())
            # Keep an open WAL writer with uncheckpointed rows to simulate a live control plane
            plane.conn.execute("PRAGMA wal_autocheckpoint=0")
            plane.create_resource(
                org_id="acme", project_id="web", kind="volume", name="wal-vol",
                size="vol-replicated-20", actor="alice", role="developer",
            )
            try:
                ver = subprocess.run(
                    [sys.executable, str(ROOT / "scripts/lib/cloud_pg_schema.py"), "verify", "--db", str(db)],
                    text=True, capture_output=True, check=False,
                )
                self.assertEqual(ver.returncode, 0, ver.stderr)
                ver_json = json.loads(ver.stdout)
                self.assertEqual(ver_json["integrityCheck"], "ok")
                self.assertEqual(ver_json["tables"]["resources"], 1)
                self.assertGreaterEqual(ver_json["nonEmptyTables"]["resources"], 1)

                out_sql = pathlib.Path(tmp) / "wal-export.sql"
                exp = subprocess.run(
                    [
                        sys.executable, str(ROOT / "scripts/lib/cloud_pg_schema.py"),
                        "export", "--db", str(db), "--snapshot", "--output", str(out_sql), "--summary-json",
                    ],
                    text=True, capture_output=True, check=False,
                )
                self.assertEqual(exp.returncode, 0, exp.stderr)
                exp_json = json.loads(exp.stdout)
                self.assertEqual(exp_json["dumpSha256"], ver_json["dumpSha256"])
                self.assertIn("wal-vol", out_sql.read_text(encoding="utf-8"))
            finally:
                plane.close()


if __name__ == "__main__":
    unittest.main()
