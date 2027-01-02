#!/usr/bin/env python3
"""PostgreSQL 16+ schema generator and deterministic SQLite-to-PostgreSQL migrator (ADR 0043, TODO §54).

Derives canonical PostgreSQL DDL directly from the SQLite schemas across every
Swirl Cloud control-plane module so single-node SQLite deployments and HA
CloudNativePG PostgreSQL deployments never drift. Also provides multi-worker
``FOR UPDATE SKIP LOCKED`` job-lease SQL and an idempotent SQLite->PostgreSQL
data migration exporter.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import sqlite3
import sys
import tempfile
from urllib.parse import quote

LIB_DIR = pathlib.Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import ai_training_queue  # noqa: E402
import api_gateway_service  # noqa: E402
import auditor_room  # noqa: E402
import cloud_ai_gateway  # noqa: E402
import cloud_billing  # noqa: E402
import cloud_buckets  # noqa: E402
import cloud_catalog_packages  # noqa: E402
import cloud_capacity_orders  # noqa: E402
import cloud_console_session  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cloud_demo  # noqa: E402
import cloud_fleet  # noqa: E402
import cloud_hyok  # noqa: E402
from cloud_validation import safe_write_text  # noqa: E402
import cloud_images  # noqa: E402
import cloud_rate_card  # noqa: E402
import cloud_rag  # noqa: E402
import cloud_runner_broker  # noqa: E402
import cloud_runner_cache  # noqa: E402
import cloud_sleep  # noqa: E402
import console_governance  # noqa: E402
import eu_baremetal  # noqa: E402
import live_webhook_worker  # noqa: E402
import operator_transparency_log  # noqa: E402
import partner_branding  # noqa: E402
import project_drains  # noqa: E402

ALL_SQLITE_SCHEMAS: tuple[tuple[str, str], ...] = (
    ("cloud_control_plane", cp.SCHEMA_SQL),
    ("cloud_demo", cloud_demo.DEMO_SCHEMA_SQL),
    ("cloud_runner_cache", cloud_runner_cache.CACHE_SCHEMA_SQL),
    ("cloud_images", cloud_images.CUSTOM_IMAGE_SCHEMA_SQL),
    ("project_drains", project_drains.DRAIN_SCHEMA_SQL),
    ("cloud_sleep", cloud_sleep.SLEEP_SCHEMA_SQL),
    ("cloud_fleet", cloud_fleet.FLEET_SCHEMA_SQL),
    ("api_gateway_service", api_gateway_service.GATEWAY_SCHEMA_SQL),
    ("operator_transparency_log", operator_transparency_log.TRANSPARENCY_SCHEMA_SQL),
    ("cloud_hyok", cloud_hyok.HYOK_SCHEMA_SQL),
    ("ai_training_queue", ai_training_queue.TRAINING_SCHEMA_SQL),
    ("cloud_console_session", cloud_console_session.CONSOLE_SESSION_SCHEMA_SQL),
    ("cloud_capacity_orders", cloud_capacity_orders.CAPACITY_ORDER_SCHEMA_SQL),
    ("cloud_buckets", cloud_buckets.BUCKET_KEY_SCHEMA_SQL),
    ("cloud_rate_card", cloud_rate_card.SCHEMA_SQL),
    ("console_governance", console_governance.GOVERNANCE_SCHEMA_SQL),
    ("auditor_room", auditor_room.AUDITOR_ROOM_SCHEMA_SQL),
    ("live_webhook_worker", live_webhook_worker.WEBHOOK_WORKER_SCHEMA_SQL),
    ("partner_branding", partner_branding.PARTNER_BRANDING_SCHEMA_SQL),
    ("cloud_billing", cloud_billing.LIVE_FINOPS_SCHEMA_SQL),
    ("cloud_ai_gateway", cloud_ai_gateway.AI_USAGE_SCHEMA_SQL),
    ("cloud_catalog_packages", cloud_catalog_packages.PACKAGE_SCHEMA_SQL),
    ("cloud_runner_broker", cloud_runner_broker.RUNNER_BROKER_SCHEMA_SQL),
    ("cloud_rag", cloud_rag.RAG_SCHEMA),
    ("eu_baremetal", eu_baremetal.BAREMETAL_SCHEMA_SQL),
)

# Tables ordered so foreign-key parents are always inserted before children.
TABLE_EXPORT_ORDER: tuple[str, ...] = (
    "projects_directory",
    "project_quotas",
    "org_suspensions",
    "org_order_policies",
    "release_freezes",
    "hosts",
    "api_keys",
    "resources",
    "durable_jobs",
    "metering_intervals",
    "order_approvals",
    "snapshots",
    "peerings",
    "audit_events",
    "demo_accounts",
    "runner_caches",
    "vm_images",
    "project_drains",
    "sleep_policies",
    "fleet_installations",
    "fleet_enrollment_keys",
    "api_gateway_consumers",
    "operator_transparency_log",
    "hyok_bindings",
    "ai_training_jobs",
    "console_sessions",
    "capacity_orders",
    "bucket_access_keys",
    "rate_card_prices",
    "rate_card_settings",
    "project_config_entries",
    "project_webhooks",
    "support_access_grants",
    "user_ssh_keys",
    "project_deployments",
    "ephemeral_previews",
    "auditor_room_tokens",
    "auditor_room_qa",
    "webhook_deliveries",
    "webhook_retry_queue",
    "active_partner_branding",
    "live_metered_invoices",
    "ai_inference_usage",
    "catalog_packages",
    "package_installs",
    "runner_leases",
    "actions_cache_entries",
    "rag_documents",
    "rag_chunks",
    "baremetal_provider_accounts",
    "baremetal_servers",
    "baremetal_wipe_certificates",
    "baremetal_auction_watchlists",
    "baremetal_incidents",
)

TIMESTAMP_COL_RE = re.compile(
    r"^(?:[a-z0-9_]+_at|grace_until|timestamp|purge_after)$"
)

JSON_COL_RE = re.compile(r"^[a-z0-9_]+_json\Z")

# Multi-worker HA PostgreSQL job-lease claim query (prevents double-execution across replicas).
PG_CLAIM_JOB_SQL = """
WITH next_job AS (
    SELECT id
      FROM durable_jobs
     WHERE status IN ('queued', 'running')
       AND next_run_at <= NOW()
       AND (lease_expires_at IS NULL OR lease_expires_at <= NOW())
     ORDER BY created_at ASC
     FOR UPDATE SKIP LOCKED
     LIMIT 1
)
UPDATE durable_jobs j
   SET status = 'running',
       lease_owner = %(worker_id)s,
       lease_expires_at = NOW() + make_interval(secs => %(lease_seconds)s),
       attempts = j.attempts + 1,
       updated_at = NOW()
  FROM next_job
 WHERE j.id = next_job.id
RETURNING j.*;
""".strip()

PG_REAP_EXPIRED_LEASES_SQL = """
UPDATE durable_jobs
   SET status = 'queued',
       lease_owner = NULL,
       lease_expires_at = NULL,
       updated_at = NOW()
 WHERE status = 'running'
   AND lease_expires_at IS NOT NULL
   AND lease_expires_at <= NOW()
RETURNING id, resource_id, operation;
""".strip()

PG_MIGRATIONS_TABLE_DDL = """
CREATE TABLE IF NOT EXISTS swirl_cloud_schema_migrations (
    version TEXT PRIMARY KEY,
    schema_sha256 TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
""".strip()


class SchemaMigrationError(RuntimeError):
    """Raised when SQLite schema introspection or PostgreSQL translation fails."""


def _translate_column_line(line: str) -> str:
    """Translate a single SQLite DDL line into PostgreSQL syntax."""
    stripped = line.strip()
    if not stripped or stripped.startswith("--"):
        return line

    out = re.sub(
        r"\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b",
        "BIGSERIAL PRIMARY KEY",
        line,
        flags=re.IGNORECASE,
    )
    out = re.sub(r"\bREAL\b", "DOUBLE PRECISION", out)

    def _replace_typed_col(match: re.Match[str]) -> str:
        prefix, col, space, rest = match.groups()
        if JSON_COL_RE.match(col):
            rest = re.sub(r"DEFAULT\s+'(\{\}|\[\])'", r"DEFAULT '\1'::jsonb", rest)
            return f"{prefix}{col}{space}JSONB{rest}"
        if TIMESTAMP_COL_RE.match(col):
            return f"{prefix}{col}{space}TIMESTAMPTZ{rest}"
        return match.group(0)

    out = re.sub(
        r"((?:^|[(,])\s*)([a-zA-Z_][a-zA-Z0-9_]*)(\s+)TEXT\b([^,)]*)",
        _replace_typed_col,
        out,
    )
    return out


def translate_sqlite_ddl_to_postgres(sqlite_sql: str) -> str:
    """Deterministically translate SQLite DDL statements to PostgreSQL 16+ DDL."""
    translated_lines = [_translate_column_line(line) for line in sqlite_sql.splitlines()]
    result = "\n".join(translated_lines).strip()
    if re.search(r"\bAUTOINCREMENT\b", result, flags=re.IGNORECASE):
        raise SchemaMigrationError("Leftover SQLite AUTOINCREMENT token after translation")
    if re.search(r"\bWITHOUT\s+ROWID\b", result, flags=re.IGNORECASE):
        raise SchemaMigrationError("Leftover SQLite WITHOUT ROWID clause after translation")
    return result


def collect_canonical_tables() -> dict[str, list[dict[str, object]]]:
    """Initialize all module schemas in memory and return column metadata per table."""
    conn = sqlite3.connect(":memory:")
    try:
        for _name, sql in ALL_SQLITE_SCHEMAS:
            conn.executescript(sql)
        tables = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        meta: dict[str, list[dict[str, object]]] = {}
        for tbl in tables:
            cols = conn.execute(f'PRAGMA table_info("{tbl}")').fetchall()
            meta[tbl] = [
                {
                    "name": c[1],
                    "sqlite_type": c[2],
                    "notnull": bool(c[3]),
                    "default": c[4],
                    "pk": int(c[5]),
                }
                for c in cols
            ]
        return meta
    finally:
        conn.close()


_CREATE_TABLE_RE = re.compile(r"^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?\"?([a-z0-9_]+)\"?", re.IGNORECASE)


def generate_postgres_ddl() -> str:
    """Render the full PostgreSQL 16+ schema across every control-plane module."""
    canonical = collect_canonical_tables()
    missing_from_order = sorted(set(canonical) - set(TABLE_EXPORT_ORDER))
    if missing_from_order:
        raise SchemaMigrationError(
            f"Tables missing from TABLE_EXPORT_ORDER: {', '.join(missing_from_order)}"
        )

    sections = [
        "-- Swirl Cloud Control Plane PostgreSQL 16+ Schema (auto-derived from SQLite schemas)",
        "-- Idempotent: safe to re-run against an existing CloudNativePG database.",
        "",
        PG_MIGRATIONS_TABLE_DDL,
    ]
    seen_tables: set[str] = set()
    for module_name, sql in ALL_SQLITE_SCHEMAS:
        translated = translate_sqlite_ddl_to_postgres(sql)
        kept_stmts: list[str] = []
        for stmt_clean in (s.strip() for s in translated.split(";") if s.strip()):
            m = _CREATE_TABLE_RE.match(stmt_clean)
            if m:
                tname = m.group(1).lower()
                if tname in seen_tables:
                    continue
                seen_tables.add(tname)
            kept_stmts.append(stmt_clean + ";")
        if kept_stmts:
            sections.append("")
            sections.append(f"-- Module: {module_name}")
            sections.append("\n\n".join(kept_stmts))
    ddl = "\n".join(sections).strip() + "\n"
    return ddl


def schema_sha256() -> str:
    return hashlib.sha256(generate_postgres_ddl().encode("utf-8")).hexdigest()


def _pg_literal(val: object, col_name: str) -> str:
    if val is None:
        return "NULL"
    if isinstance(val, bool):
        return ("FALSE", "TRUE")[val]
    if isinstance(val, (int, float)):
        return repr(val)
    text = str(val)
    escaped = text.replace("'", "''")
    if "\n" in text or "\r" in text or "\\" in text:
        escaped_e = (
            text.replace("\\", "\\\\")
            .replace("'", "''")
            .replace("\r", "\\r")
            .replace("\n", "\\n")
        )
        lit = f"E'{escaped_e}'"
    else:
        lit = f"'{escaped}'"

    if JSON_COL_RE.match(col_name):
        # Validate JSON integrity before casting to JSONB
        json.loads(text)
        return f"{lit}::jsonb"
    if TIMESTAMP_COL_RE.match(col_name):
        return f"{lit}::timestamptz"
    return lit


def _export_table_rows_sql(
    conn: sqlite3.Connection,
    table: str,
    canonical_table_cols: list[dict],
) -> tuple[list[str], int, str | None]:
    col_info = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
    cols = [c[1] for c in col_info]
    canonical_cols = {c["name"] for c in canonical_table_cols}
    unknown_cols = sorted(set(cols) - canonical_cols)
    if unknown_cols:
        raise SchemaMigrationError(f"Unknown columns in {table}: {', '.join(unknown_cols)}")

    order_cols = [c[1] for c in sorted((c for c in col_info if c[5] > 0), key=lambda x: x[5])]
    order_clause = ", ".join(f'"{c}"' for c in order_cols) if order_cols else "rowid"
    rows = conn.execute(
        f'SELECT {", ".join(f"\"{c}\"" for c in cols)} FROM "{table}" ORDER BY {order_clause}'
    ).fetchall()
    if not rows:
        return [], 0, None

    col_list = ", ".join(f'"{c}"' for c in cols)
    out = [f"-- Table: {table} ({len(rows)} rows)"]
    for row in rows:
        vals = ", ".join(_pg_literal(row[c], c) for c in cols)
        out.append(f'INSERT INTO "{table}" ({col_list}) VALUES ({vals}) ON CONFLICT DO NOTHING;')
    out.append("")

    serial_reset = None
    if len(order_cols) == 1 and order_cols[0] == "id":
        id_col = next(c for c in col_info if c[1] == "id")
        if str(id_col[2]).upper() == "INTEGER":
            serial_reset = (
                f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), "
                f"COALESCE((SELECT MAX(id) FROM \"{table}\"), 1), true);"
            )
    return out, len(rows), serial_reset


def _export_all_tables_sql(
    conn: sqlite3.Connection, canonical: dict[str, list[str]], present_tables: set[str]
) -> tuple[list[str], dict[str, int], list[str]]:
    lines: list[str] = []
    row_counts: dict[str, int] = {}
    serial_resets: list[str] = []
    for table in TABLE_EXPORT_ORDER:
        if table not in present_tables:
            row_counts[table] = 0
            continue
        tbl_lines, count, reset_sql = _export_table_rows_sql(conn, table, canonical[table])
        row_counts[table] = count
        lines.extend(tbl_lines)
        if reset_sql:
            serial_resets.append(reset_sql)
    return lines, row_counts, serial_resets


def export_sqlite_to_pg_sql(
    sqlite_db_path: str | pathlib.Path,
    *,
    include_ddl: bool = True,
) -> tuple[str, dict[str, object]]:
    """Export a live SQLite control-plane database to an idempotent PostgreSQL SQL script."""
    db_path = pathlib.Path(sqlite_db_path)
    if not db_path.is_file():
        raise SchemaMigrationError(f"SQLite database not found: {db_path}")

    canonical = collect_canonical_tables()
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        present_tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        unknown_tables = sorted(present_tables - set(canonical))
        if unknown_tables:
            raise SchemaMigrationError(
                f"Unknown SQLite tables not present in canonical schema: {', '.join(unknown_tables)}"
            )

        digest = schema_sha256()
        lines: list[str] = [
            "-- Swirl Cloud SQLite -> PostgreSQL 16+ deterministic migration dump",
            f"-- Schema SHA-256: {digest}",
            "BEGIN;",
            "",
        ]
        if include_ddl:
            lines.append(generate_postgres_ddl())

        tbl_sql, row_counts, serial_resets = _export_all_tables_sql(conn, canonical, present_tables)
        lines.extend(tbl_sql)
        if serial_resets:
            lines.append("-- Synchronize BIGSERIAL sequences")
            lines.extend(serial_resets)
            lines.append("")

        lines.append(
            "INSERT INTO swirl_cloud_schema_migrations (version, schema_sha256) "
            f"VALUES ('v1-sqlite-export', '{digest}') ON CONFLICT (version) DO NOTHING;"
        )
        lines.append("COMMIT;")
        sql_text = "\n".join(lines) + "\n"
        summary = {
            "schemaVersion": "v1",
            "schemaSha256": digest,
            "dumpSha256": hashlib.sha256(sql_text.encode("utf-8")).hexdigest(),
            "tables": row_counts,
            "totalRows": sum(row_counts.values()),
        }
        return sql_text, summary
    finally:
        conn.close()


def snapshot_sqlite_db(sqlite_db_path: str | pathlib.Path, dest_path: str | pathlib.Path) -> pathlib.Path:
    """Take a WAL-consistent online SQLite snapshot via VACUUM INTO and verify integrity_check."""
    src_path = pathlib.Path(sqlite_db_path)
    if not src_path.is_file():
        raise SchemaMigrationError(f"SQLite database not found: {src_path}")
    dst_path = pathlib.Path(dest_path)
    if dst_path.is_symlink():
        raise SchemaMigrationError(f"Refusing to write SQLite snapshot through symlink: {dst_path}")
    if dst_path.exists():
        dst_path.unlink()
    conn = sqlite3.connect(str(src_path), timeout=60.0)
    try:
        conn.execute("PRAGMA busy_timeout = 60000")
        escaped_dest = str(dst_path).replace("'", "''")
        conn.execute(f"VACUUM INTO '{escaped_dest}'")
    finally:
        conn.close()
    os.chmod(dst_path, 0o600)
    check_conn = sqlite3.connect(f"file:{quote(str(dst_path), safe='/')}?mode=ro", uri=True)
    try:
        integrity = check_conn.execute("PRAGMA integrity_check;").fetchone()[0]
    finally:
        check_conn.close()
    if integrity != "ok":
        dst_path.unlink(missing_ok=True)
        raise SchemaMigrationError(f"SQLite snapshot failed PRAGMA integrity_check: {integrity}")
    return dst_path


def _run_export_command(args) -> int:
    if args.snapshot:
        with tempfile.TemporaryDirectory(prefix="swirl-pg-export-") as tmpdir:
            snap = snapshot_sqlite_db(args.db, pathlib.Path(tmpdir) / "snapshot.db")
            sql_text, summary = export_sqlite_to_pg_sql(snap, include_ddl=not args.no_ddl)
    else:
        sql_text, summary = export_sqlite_to_pg_sql(args.db, include_ddl=not args.no_ddl)
    if args.output:
        try:
            safe_write_text(args.output, sql_text, mode=0o600, label="SQL export")
        except (OSError, ValueError) as exc:
            raise SystemExit(f"ERROR: {exc}") from None
        if args.summary_json:
            print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        sys.stdout.write(sql_text)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("ddl", help="Print canonical PostgreSQL 16+ DDL for all control-plane modules")
    exp = sub.add_parser("export", help="Export a SQLite control-plane DB to PostgreSQL SQL")
    exp.add_argument("--db", required=True, help="Source SQLite database path")
    exp.add_argument("--output", help="Write SQL to file instead of stdout")
    exp.add_argument("--no-ddl", action="store_true", help="Omit CREATE TABLE statements")
    exp.add_argument("--snapshot", action="store_true", help="Take an atomic WAL-consistent VACUUM INTO snapshot before exporting")
    exp.add_argument("--summary-json", action="store_true", help="Print JSON summary to stdout (requires --output)")
    ver = sub.add_parser("verify", help="Verify WAL-consistent snapshot, integrity_check, schema registration, and PostgreSQL export readiness")
    ver.add_argument("--db", required=True, help="Source SQLite database path")
    args = parser.parse_args(argv)

    if args.command == "ddl":
        sys.stdout.write(generate_postgres_ddl())
        return 0

    if args.command == "verify":
        with tempfile.TemporaryDirectory(prefix="swirl-pg-verify-") as tmpdir:
            snap = snapshot_sqlite_db(args.db, pathlib.Path(tmpdir) / "snapshot.db")
            _sql, summary = export_sqlite_to_pg_sql(snap, include_ddl=True)
        summary["integrityCheck"] = "ok"
        summary["nonEmptyTables"] = {k: v for k, v in summary["tables"].items() if v > 0}
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    return _run_export_command(args)


if __name__ == "__main__":
    raise SystemExit(main())
