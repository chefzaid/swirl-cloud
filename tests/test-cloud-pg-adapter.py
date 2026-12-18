#!/usr/bin/env python3
"""Tests for the PostgreSQL 16+ HA runtime adapter and SKIP LOCKED job claiming (TODO §67 C)."""

from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import cloud_pg_adapter as pga  # noqa: E402
import cloud_pg_schema as pgs  # noqa: E402
import cozystack_driver  # noqa: E402


class _FakePgCursor:
    def __init__(self, conn):
        self.conn = conn
        self.description = None
        self._rows = []
        self.rowcount = 0

    def execute(self, sql, params=None):
        self.conn.executed.append((sql, params))
        if "FOR UPDATE SKIP LOCKED" in sql:
            self.description = [("id",), ("resource_id",), ("operation",), ("status",), ("lease_owner",)]
            self._rows = [("job_pg1", "vm_1", "create", "running", (params or {}).get("worker_id", "w"))]
            self.rowcount = 1
        elif "information_schema.columns" in sql:
            self.description = [("name",)]
            self._rows = [("id",), ("host_id",), ("public_ips",), ("loadbalancers",), ("gpus",)]
            self.rowcount = len(self._rows)
        else:
            self.description = None
            self._rows = []
            self.rowcount = 0

    def fetchall(self):
        return list(self._rows)

    def close(self):
        pass


class _FakePgRawConn:
    def __init__(self):
        self.executed = []
        self.closed = False

    def cursor(self):
        return _FakePgCursor(self)

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        self.closed = True


class CloudPgAdapterTests(unittest.TestCase):
    def test_dml_translation_placeholders_upsert_and_ignore(self):
        self.assertTrue(pga.is_postgres_dsn("postgresql://user:pw@postgres-ha-rw.infra.svc:5432/cloud"))
        self.assertTrue(pga.is_postgres_dsn("postgres://localhost/cloud"))
        self.assertFalse(pga.is_postgres_dsn("/var/lib/swirl-cloud-cp/cloud.db"))

        # Single-quoted '?' and '%' stay untouched while bind '?' becomes '%s'
        q = pga.translate_dml_to_postgres("SELECT * FROM resources WHERE name = '?' AND id = ? AND note LIKE '100%'")
        self.assertEqual(q, "SELECT * FROM resources WHERE name = '?' AND id = %s AND note LIKE '100%'")

        self.assertEqual(pga.translate_dml_to_postgres("BEGIN IMMEDIATE"), "BEGIN")

        ign = pga.translate_dml_to_postgres("INSERT OR IGNORE INTO org_suspensions (org_id, reason) VALUES (?, ?)")
        self.assertEqual(ign, "INSERT INTO org_suspensions (org_id, reason) VALUES (%s, %s) ON CONFLICT DO NOTHING")

        rep = pga.translate_dml_to_postgres(
            "INSERT OR REPLACE INTO rate_card_settings (key, value_json, updated_by, updated_at) VALUES (?, ?, ?, ?)"
        )
        self.assertIn("INSERT INTO rate_card_settings", rep)
        self.assertIn("ON CONFLICT (key) DO UPDATE SET value_json=EXCLUDED.value_json", rep)
        self.assertEqual(rep.count("%s"), 4)

    def test_postgres_row_supports_dict_and_positional_index(self):
        row = pga.PostgresRow(["id", "monthly_eur"], ("vol_1", 11.0))
        self.assertEqual(row["id"], "vol_1")
        self.assertEqual(row[0], "vol_1")
        self.assertEqual(row[1], 11.0)
        self.assertEqual(dict(row), {"id": "vol_1", "monthly_eur": 11.0})

    def test_control_plane_pg_backend_initializes_ddl_and_uses_skip_locked(self):
        raw = _FakePgRawConn()
        pg_conn = pga.PostgresConnection(raw_conn=raw)
        plane = cp.CloudControlPlane(
            "postgresql://cloud:secret@postgres-ha-rw.infra.svc:5432/cloud",
            driver=cozystack_driver.InMemoryCozystackDriver(),
            pg_conn=pg_conn,
        )
        try:
            self.assertEqual(plane.db_backend, "postgresql")
            # Canonical PostgreSQL DDL statements were executed on startup
            ddl_stmts = [sql for sql, _ in raw.executed if "CREATE TABLE IF NOT EXISTS" in sql]
            self.assertGreaterEqual(len(ddl_stmts), len(pgs.TABLE_EXPORT_ORDER))

            # PRAGMA journal_mode is safely skipped, PRAGMA quick_check probes live PG, PRAGMA table_info maps to information_schema
            self.assertEqual(plane.conn.execute("PRAGMA journal_mode=WAL").fetchall(), [])
            plane.conn.execute("PRAGMA quick_check")
            self.assertTrue(any("SELECT 'ok' AS quick_check" in sql for sql, _ in raw.executed))
            cols = [r["name"] for r in plane.conn.execute("PRAGMA table_info(resources)").fetchall()]
            self.assertIn("host_id", cols)

            # Multi-replica HA job claim uses FOR UPDATE SKIP LOCKED
            claimed = plane.claim_next_job("replica-2", lease_seconds=45)
            self.assertEqual(claimed["id"], "job_pg1")
            self.assertEqual(claimed["lease_owner"], "replica-2")
            skip_calls = [(s, p) for s, p in raw.executed if "FOR UPDATE SKIP LOCKED" in s]
            self.assertEqual(len(skip_calls), 1)
            self.assertEqual(skip_calls[0][1], {"worker_id": "replica-2", "lease_seconds": 45})
        finally:
            plane.close()
        self.assertTrue(raw.closed)


if __name__ == "__main__":
    unittest.main()
