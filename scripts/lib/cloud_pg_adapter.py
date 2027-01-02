#!/usr/bin/env python3
"""PostgreSQL 16+ runtime DB-API adapter for multi-replica HA CloudControlPlane (TODO §67 C).

Provides a drop-in thread-safe connection wrapper matching SQLite's Row/Cursor
contract so CloudControlPlane and all satellite modules run unchanged against
either single-node SQLite or HA CloudNativePG PostgreSQL 16+, while enabling
``FOR UPDATE SKIP LOCKED`` lease claiming across 2+ replicas.

Zero external packages are imported when running on SQLite; ``psycopg`` (v3) or
``psycopg2`` is imported lazily only when opening a live ``postgresql://`` DSN.
"""

from __future__ import annotations

import re
import threading
from typing import Any

import cloud_pg_schema

PG_DSN_PREFIXES = ("postgresql://", "postgres://")
_PRAGMA_TABLE_INFO_RE = re.compile(r"^\s*PRAGMA\s+table_info\(\s*['\"]?([a-z0-9_]+)['\"]?\s*\)(?:\s*;)?\s*$", re.IGNORECASE)
_PRAGMA_HEALTH_CHECK_RE = re.compile(r"^\s*PRAGMA\s+(?:quick_check|integrity_check)(?:\s*;)?\s*$", re.IGNORECASE)
_PRAGMA_ANY_RE = re.compile(r"^\s*PRAGMA\b", re.IGNORECASE)
_BEGIN_IMMEDIATE_RE = re.compile(r"^\s*BEGIN\s+(?:IMMEDIATE|EXCLUSIVE)(?:\s*;)?\s*$", re.IGNORECASE)
_INSERT_OR_IGNORE_RE = re.compile(r"\bINSERT\s+OR\s+IGNORE\s+INTO\b", re.IGNORECASE)
_INSERT_OR_REPLACE_RE = re.compile(
    r"^\s*INSERT\s+OR\s+REPLACE\s+INTO\s+([a-z0-9_]+)\s*\(([^)]+)\)\s*(VALUES\s*\(.+\))(?:\s*;)?\s*$",
    re.IGNORECASE | re.DOTALL,
)


def is_postgres_dsn(value: Any) -> bool:
    return isinstance(value, str) and value.strip().lower().startswith(PG_DSN_PREFIXES)


def _canonical_primary_keys() -> dict[str, list[str]]:
    meta = cloud_pg_schema.collect_canonical_tables()
    pks: dict[str, list[str]] = {}
    for tbl, cols in meta.items():
        pk_cols = [c["name"] for c in sorted((c for c in cols if c["pk"] > 0), key=lambda c: c["pk"])]
        if pk_cols:
            pks[tbl] = pk_cols
    return pks


_PK_CACHE: dict[str, list[str]] | None = None


def primary_keys_for(table: str) -> list[str]:
    global _PK_CACHE
    if _PK_CACHE is None:
        _PK_CACHE = _canonical_primary_keys()
    return list(_PK_CACHE.get(table, []))


def _replace_qmark_placeholders(sql: str) -> str:
    """Convert SQLite '?' placeholders to PostgreSQL '%s' outside string literals."""
    out: list[str] = []
    in_single = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_single and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_single = not in_single
        elif not in_single and ch == "?":
            out.append("%s")
        elif not in_single and ch == "%":
            out.append("%%")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _rewrite_insert_or_replace(m_rep: re.Match, primary_keys: dict[str, list[str]] | None) -> str | None:
    tbl = m_rep.group(1).lower()
    cols = [c.strip().strip('"') for c in m_rep.group(2).split(",")]
    values_clause = m_rep.group(3)
    pks = (primary_keys or {}).get(tbl) if primary_keys is not None else primary_keys_for(tbl)
    if not pks:
        return None
    non_pk = [c for c in cols if c not in pks]
    conflict_cols = ", ".join(pks)
    if non_pk:
        updates = ", ".join(f"{c}=EXCLUDED.{c}" for c in non_pk)
        rewritten = (
            f"INSERT INTO {tbl} ({', '.join(cols)}) {values_clause} "
            f"ON CONFLICT ({conflict_cols}) DO UPDATE SET {updates}"
        )
    else:
        rewritten = (
            f"INSERT INTO {tbl} ({', '.join(cols)}) {values_clause} "
            f"ON CONFLICT ({conflict_cols}) DO NOTHING"
        )
    return _replace_qmark_placeholders(rewritten)


def translate_dml_to_postgres(sql: str, primary_keys: dict[str, list[str]] | None = None) -> str:
    """Translate SQLite DML/DDL statements used by the control plane to PostgreSQL 16+."""
    stripped = sql.strip()
    if not stripped:
        return ""
    if _BEGIN_IMMEDIATE_RE.match(stripped):
        return "BEGIN"
    if re.match(r"^\s*CREATE\s+(?:TABLE|INDEX)\b", stripped, re.IGNORECASE):
        return cloud_pg_schema.translate_sqlite_ddl_to_postgres(stripped)

    m_rep = _INSERT_OR_REPLACE_RE.match(stripped)
    if m_rep:
        rewritten = _rewrite_insert_or_replace(m_rep, primary_keys)
        if rewritten is not None:
            return rewritten

    if _INSERT_OR_IGNORE_RE.search(stripped):
        body = _INSERT_OR_IGNORE_RE.sub("INSERT INTO", stripped).rstrip(";")
        return _replace_qmark_placeholders(f"{body} ON CONFLICT DO NOTHING")

    return _replace_qmark_placeholders(stripped)


class PostgresRow(dict):
    """Dict-like row also supporting integer indexing (matching sqlite3.Row)."""

    def __init__(self, columns: list[str], values: tuple[Any, ...]):
        super().__init__(zip(columns, values))
        self._values = tuple(values)

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


class _ResultCursor:
    """Minimal cursor wrapper returning PostgresRow instances from fetchone/fetchall."""

    def __init__(self, rows: list[PostgresRow], rowcount: int = 0):
        self._rows = rows
        self._idx = 0
        self.rowcount = rowcount

    def fetchone(self) -> PostgresRow | None:
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return row

    def fetchall(self) -> list[PostgresRow]:
        rest = self._rows[self._idx :]
        self._idx = len(self._rows)
        return rest


def _open_psycopg_connection(dsn: str) -> Any:
    """Lazily connect via psycopg (v3) or psycopg2 with autocommit enabled."""
    try:
        import psycopg  # type: ignore[import-not-found]
        return psycopg.connect(dsn, autocommit=True)
    except ImportError:
        pass
    try:
        import psycopg2  # type: ignore[import-not-found]
        conn = psycopg2.connect(dsn)
        conn.autocommit = True
        return conn
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL control-plane DSN requires 'psycopg' (v3) or 'psycopg2' installed in the runtime image"
        ) from exc


class PostgresConnection:
    """Thread-safe DB-API 2.0 wrapper matching CloudControlPlane's SQLite connection interface."""

    backend = "postgresql"

    def __init__(self, dsn: str | None = None, *, raw_conn: Any = None):
        if raw_conn is None:
            if not dsn or not is_postgres_dsn(dsn):
                raise ValueError("A postgresql:// DSN or raw DB-API connection is required")
            raw_conn = _open_psycopg_connection(dsn)
        self._raw = raw_conn
        self._lock = threading.RLock()
        self._in_tx = False

    def _run_raw(self, sql: str, params: Any = None) -> _ResultCursor:
        cur = self._raw.cursor()
        try:
            if params is None or params == () or params == []:
                cur.execute(sql)
            else:
                cur.execute(sql, params)
            desc = getattr(cur, "description", None)
            if desc:
                cols = [d[0] for d in desc]
                rows = [PostgresRow(cols, tuple(r)) for r in cur.fetchall()]
            else:
                rows = []
            return _ResultCursor(rows, getattr(cur, "rowcount", 0))
        finally:
            cur.close()

    def _execute_pragma(self, stripped: str) -> _ResultCursor | None:
        m_ti = _PRAGMA_TABLE_INFO_RE.match(stripped)
        if m_ti:
            tbl = m_ti.group(1).lower()
            return self._run_raw(
                "SELECT column_name AS name FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = %s ORDER BY ordinal_position",
                (tbl,),
            )
        if _PRAGMA_HEALTH_CHECK_RE.match(stripped):
            return self._run_raw("SELECT 'ok' AS quick_check")
        if _PRAGMA_ANY_RE.match(stripped):
            return _ResultCursor([])
        return None

    def _execute_tx_control(self, upper: str) -> _ResultCursor | None:
        if upper in ("BEGIN", "BEGIN IMMEDIATE", "BEGIN EXCLUSIVE"):
            self._lock.acquire()
            self._in_tx = True
            try:
                return self._run_raw("BEGIN")
            except Exception:
                self._in_tx = False
                self._lock.release()
                raise
        if upper in ("COMMIT", "ROLLBACK"):
            try:
                return self._run_raw(upper)
            finally:
                if self._in_tx:
                    self._in_tx = False
                    self._lock.release()
        return None

    def execute(self, sql: str, params: Any = ()) -> _ResultCursor:
        with self._lock:
            stripped = sql.strip()
            pragma_res = self._execute_pragma(stripped)
            if pragma_res is not None:
                return pragma_res
            tx_res = self._execute_tx_control(stripped.upper().rstrip(";"))
            if tx_res is not None:
                return tx_res
            pg_sql = translate_dml_to_postgres(stripped)
            return self._run_raw(pg_sql, params)

    def execute_pg(self, sql: str, params: Any = None) -> _ResultCursor:
        """Execute native PostgreSQL SQL (e.g. PG_CLAIM_JOB_SQL with %(name)s binds) directly."""
        with self._lock:
            return self._run_raw(sql, params)

    def executescript(self, sql: str) -> None:
        with self._lock:
            translated = cloud_pg_schema.translate_sqlite_ddl_to_postgres(sql)
            for stmt in [s.strip() for s in translated.split(";") if s.strip()]:
                if not stmt.startswith("--") or "\n" in stmt:
                    self._run_raw(stmt)

    def commit(self) -> None:
        with self._lock:
            if self._in_tx:
                try:
                    self._run_raw("COMMIT")
                finally:
                    self._in_tx = False
                    self._lock.release()
            elif hasattr(self._raw, "commit"):
                self._raw.commit()

    def rollback(self) -> None:
        with self._lock:
            if self._in_tx:
                try:
                    self._run_raw("ROLLBACK")
                finally:
                    self._in_tx = False
                    self._lock.release()
            elif hasattr(self._raw, "rollback"):
                self._raw.rollback()

    def close(self) -> None:
        with self._lock:
            if hasattr(self._raw, "close"):
                self._raw.close()
