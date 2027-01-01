#!/usr/bin/env python3
"""Ephemeral GitHub Actions KubeVirt VM Runner Broker & actions/cache v2 server (Phase 1.4).

Implements Ubicloud-style ephemeral bare-metal CI runners:
  1. Verifies GitHub `workflow_job` webhooks with HMAC-SHA256 (`X-Hub-Signature-256`).
  2. Maps `swirl-*` runner labels (`swirl-2c-4g`, `swirl-4c-8g`, `swirl-8c-16g`, `swirl-gpu-1`)
     to Swirl Cloud `/v1` `runner` resources (ephemeral KubeVirt VMIs).
  3. Spawns a fresh VM on `queued` and destroys it immediately on `completed` (zero cross-job reuse).
  4. Serves a local high-speed GitHub `actions/cache` v2 compatible HTTP cache API
     (reserve -> upload chunk -> commit -> prefix lookup -> download) with LRU eviction.
"""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
import threading
import time
import uuid
from pathlib import Path

RUNNER_BROKER_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runner_leases (
    job_id TEXT PRIMARY KEY,
    repository TEXT NOT NULL,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    runner_label TEXT NOT NULL,
    size TEXT NOT NULL,
    resource_id TEXT,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS actions_cache_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    version TEXT NOT NULL,
    file_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT,
    committed INTEGER NOT NULL DEFAULT 0,
    hits INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_accessed_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_actions_cache_lookup
    ON actions_cache_entries (scope, version, committed, created_at DESC);
"""

LABEL_TO_SIZE = {
    "swirl-2c-4g": "runner-2c-4g",
    "swirl-4c-8g": "runner-4c-8g",
    "swirl-8c-16g": "runner-8c-16g",
    "swirl-gpu-1": "runner-gpu-1",
    "swirl-ubuntu-26.04": "runner-2c-4g",
    "swirl-ubuntu-26.04-4c": "runner-4c-8g",
    "swirl-ubuntu-26.04-8c": "runner-8c-16g",
    "swirl-ubuntu-24.04": "runner-2c-4g",
    "swirl-ubuntu-24.04-4c": "runner-4c-8g",
    "swirl-ubuntu-24.04-8c": "runner-8c-16g",
}


def verify_github_signature(secret: str, payload: bytes, signature_header: str) -> bool:
    """Constant-time verification of GitHub X-Hub-Signature-256 header."""
    if not secret or not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


def resolve_runner_size(labels: list[str]) -> tuple[str, str] | None:
    """Return (matched_label, swirl_runner_size) for the first matching Swirl runner label."""
    for raw in labels or []:
        lbl = str(raw).strip().lower()
        if lbl in LABEL_TO_SIZE:
            return lbl, LABEL_TO_SIZE[lbl]
    return None


class RunnerBrokerStore:
    """Thread-safe SQLite store for ephemeral runner leases and actions/cache entries."""

    def __init__(self, db_path: str | Path, cache_dir: str | Path, *, max_cache_bytes: int = 10 * 1024**3):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.max_cache_bytes = max(1024 * 1024, int(max_cache_bytes))
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(RUNNER_BROKER_SCHEMA_SQL)

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    def _handle_queued_job(self, job_id, repo, labels, now_iso, org_id, project_id, provision_fn) -> dict:
        matched = resolve_runner_size(labels)
        if matched is None:
            return {"handled": False, "reason": "no matching swirl-* label"}
        lbl, size = matched
        with self._lock:
            existing = self.conn.execute("SELECT * FROM runner_leases WHERE job_id=?", (job_id,)).fetchone()
            if existing is not None:
                return {"handled": True, "action": "duplicate", "job_id": job_id, "resource_id": existing["resource_id"]}
        res_id = provision_fn(
            org_id=org_id,
            project_id=project_id,
            name=f"gh-runner-{job_id}",
            size=size,
            spec={"githubRunsOnLabel": lbl, "githubJobId": job_id, "githubRepo": repo, "ephemeral": True},
        )
        with self._lock:
            self.conn.execute(
                """INSERT INTO runner_leases
                   (job_id, repository, org_id, project_id, runner_label, size, resource_id, status, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?)""",
                (job_id, repo, org_id, project_id, lbl, size, res_id, now_iso),
            )
            self.conn.commit()
        return {"handled": True, "action": "provisioned", "job_id": job_id, "size": size, "resource_id": res_id}

    def _handle_completed_job(self, job_id, now_iso, destroy_fn) -> dict:
        with self._lock:
            row = self.conn.execute("SELECT * FROM runner_leases WHERE job_id=?", (job_id,)).fetchone()
            if row is None:
                return {"handled": False, "reason": "unknown job_id"}
            res_id = row["resource_id"]
        if res_id:
            destroy_fn(org_id=row["org_id"], project_id=row["project_id"], resource_id=res_id)
        with self._lock:
            self.conn.execute(
                "UPDATE runner_leases SET status='completed', completed_at=? WHERE job_id=?",
                (now_iso, job_id),
            )
            self.conn.commit()
        return {"handled": True, "action": "destroyed", "job_id": job_id, "resource_id": res_id}

    def handle_workflow_job(
        self,
        payload: dict,
        *,
        org_id: str,
        project_id: str,
        provision_fn,
        destroy_fn,
    ) -> dict:
        """Process a GitHub workflow_job webhook event."""
        action = str(payload.get("action") or "").strip()
        job = payload.get("workflow_job") or {}
        job_id = str(job.get("id") or "").strip()
        repo = str((payload.get("repository") or {}).get("full_name") or "unknown/repo")
        labels = [str(x) for x in (job.get("labels") or [])]
        if not job_id:
            return {"handled": False, "reason": "missing workflow_job.id"}
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if action == "queued":
            return self._handle_queued_job(job_id, repo, labels, now_iso, org_id, project_id, provision_fn)
        if action == "completed":
            return self._handle_completed_job(job_id, now_iso, destroy_fn)
        return {"handled": False, "reason": f"ignored action {action!r}"}

    def list_leases(self, *, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM runner_leases ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    # -- GitHub actions/cache v2 compatible storage --------------------------
    def reserve_cache(self, scope: str, cache_key: str, version: str) -> int:
        now = int(time.time())
        blob = self.cache_dir / f"{uuid.uuid4().hex}.blob"
        blob.write_bytes(b"")
        with self._lock:
            cur = self.conn.execute(
                """INSERT INTO actions_cache_entries
                   (scope, cache_key, version, file_path, size_bytes, committed, created_at, last_accessed_at)
                   VALUES (?, ?, ?, ?, 0, 0, ?, ?)""",
                (scope, cache_key, version, str(blob), now, now),
            )
            self.conn.commit()
            return int(cur.lastrowid)

    def upload_cache_chunk(self, cache_id: int, offset: int, data: bytes) -> int:
        with self._lock:
            row = self.conn.execute("SELECT file_path, committed FROM actions_cache_entries WHERE id=?", (cache_id,)).fetchone()
            if row is None or row["committed"]:
                raise KeyError(f"Cache reservation {cache_id} not open")
            fpath = Path(row["file_path"])
        with fpath.open("r+b") as fh:
            fh.seek(max(0, int(offset)))
            fh.write(data)
        return fpath.stat().st_size

    def commit_cache(self, cache_id: int) -> dict:
        with self._lock:
            row = self.conn.execute("SELECT * FROM actions_cache_entries WHERE id=?", (cache_id,)).fetchone()
            if row is None:
                raise KeyError(f"Cache {cache_id} not found")
            fpath = Path(row["file_path"])
            h = hashlib.sha256()
            size = 0
            with fpath.open("rb") as fh:
                while chunk := fh.read(65536):
                    h.update(chunk)
                    size += len(chunk)
            digest = h.hexdigest()
            self.conn.execute(
                "UPDATE actions_cache_entries SET size_bytes=?, sha256=?, committed=1, last_accessed_at=? WHERE id=?",
                (size, digest, int(time.time()), cache_id),
            )
            self.conn.commit()
            self._evict_if_needed()
            return {"id": cache_id, "size_bytes": size, "sha256": digest}

    def lookup_cache(self, scope: str, keys: list[str], version: str) -> dict | None:
        with self._lock:
            for key in keys:
                # Exact match first, then prefix match (matches GitHub actions/cache semantics).
                row = self.conn.execute(
                    """SELECT * FROM actions_cache_entries
                       WHERE scope=? AND version=? AND committed=1 AND (cache_key=? OR cache_key LIKE ?)
                       ORDER BY (CASE WHEN cache_key=? THEN 0 ELSE 1 END), created_at DESC LIMIT 1""",
                    (scope, version, key, f"{key}%", key),
                ).fetchone()
                if row is not None:
                    self.conn.execute(
                        "UPDATE actions_cache_entries SET hits=hits+1, last_accessed_at=? WHERE id=?",
                        (int(time.time()), row["id"]),
                    )
                    self.conn.commit()
                    return dict(row)
        return None

    def get_cache_file(self, cache_id: int) -> Path | None:
        with self._lock:
            row = self.conn.execute("SELECT file_path FROM actions_cache_entries WHERE id=? AND committed=1", (cache_id,)).fetchone()
            if row is None:
                return None
            p = Path(row["file_path"])
            return p if p.is_file() else None

    def _evict_if_needed(self) -> None:
        total = int(
            self.conn.execute("SELECT COALESCE(SUM(size_bytes), 0) FROM actions_cache_entries WHERE committed=1").fetchone()[0]
        )
        if total <= self.max_cache_bytes:
            return
        rows = self.conn.execute(
            "SELECT id, file_path, size_bytes FROM actions_cache_entries WHERE committed=1 ORDER BY last_accessed_at ASC"
        ).fetchall()
        for r in rows:
            if total <= self.max_cache_bytes:
                break
            p = Path(r["file_path"])
            if p.is_file():
                p.unlink(missing_ok=True)
            self.conn.execute("DELETE FROM actions_cache_entries WHERE id=?", (r["id"],))
            total -= int(r["size_bytes"])
        self.conn.commit()

    def stats(self) -> dict:
        with self._lock:
            active = int(self.conn.execute("SELECT COUNT(*) FROM runner_leases WHERE status='running'").fetchone()[0])
            completed = int(self.conn.execute("SELECT COUNT(*) FROM runner_leases WHERE status='completed'").fetchone()[0])
            cache_row = self.conn.execute(
                "SELECT COUNT(*) AS cnt, COALESCE(SUM(size_bytes), 0) AS bytes, COALESCE(SUM(hits), 0) AS hits "
                "FROM actions_cache_entries WHERE committed=1"
            ).fetchone()
            return {
                "active_runners": active,
                "completed_runners": completed,
                "cache_entries": int(cache_row["cnt"]),
                "cache_bytes": int(cache_row["bytes"]),
                "cache_hits": int(cache_row["hits"]),
            }
