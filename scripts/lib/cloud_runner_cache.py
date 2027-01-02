#!/usr/bin/env python3
"""VM CI Runner build cache, change-skip, GitHub runs-on mapping & audited debug SSH (TODO §57)."""

from datetime import timedelta
from fnmatch import fnmatch
import secrets

import cloud_control_plane as cp
import cloud_sizes

CACHE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runner_caches (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    branch TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    size_mib INTEGER NOT NULL,
    digest TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_hit_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE (org_id, project_id, branch, cache_key)
);
"""


class RunnerCacheError(cp.ControlPlaneError):
    """Raised on invalid runner labels, cache quota violations, or SSH grant errors."""


def ensure_runner_cache_schema(plane):
    plane.conn.executescript(CACHE_SCHEMA_SQL)


def parse_github_runs_on(label, *, catalog_path=cloud_sizes.DEFAULT_CATALOG_PATH):
    """Map a GitHub Actions `runs-on:` label (e.g. swirl-2x8, swirl-4x16-arm64) to a runner size + arch."""
    raw = str(label or "").strip().lower()
    arch = "x86_64"
    size_name = raw
    if raw.endswith("-arm64"):
        arch = "arm64"
        size_name = raw[:-len("-arm64")]
    elif raw.endswith(("-x64", "-x86_64")):
        size_name = raw.rsplit("-", 1)[0]
    try:
        entry = cloud_sizes.get_size("runner", size_name, path=catalog_path)
    except cloud_sizes.SizeCatalogueError as exc:
        raise RunnerCacheError(f"Unsupported runs-on label {label!r}: {exc}") from None
    return {"label": raw, "size": entry["name"], "arch": arch, "vcpu": entry["vcpu"], "memoryMiB": entry["memoryMiB"]}


def compute_skip_decision(changed_files, watch_globs):
    """Return skip=True when no changed file matches any declared build dependency glob."""
    matched = []
    for f in changed_files or []:
        for pattern in watch_globs or []:
            if fnmatch(str(f), str(pattern)):
                matched.append(str(f))
                break
    return {"skip": len(matched) == 0, "matched_files": matched}


def _evict_lru_cache_entries(plane, org_id, project_id, size_mib, max_project_cache_mib):
    evicted = []
    while True:
        used = plane.conn.execute(
            "SELECT COALESCE(SUM(size_mib), 0) AS s FROM runner_caches WHERE org_id=? AND project_id=?",
            (org_id, project_id),
        ).fetchone()["s"]
        if used + int(size_mib) <= int(max_project_cache_mib):
            return evicted
        oldest = plane.conn.execute(
            "SELECT id, cache_key FROM runner_caches WHERE org_id=? AND project_id=? ORDER BY last_hit_at ASC LIMIT 1",
            (org_id, project_id),
        ).fetchone()
        if oldest is None:
            return evicted
        plane.conn.execute("DELETE FROM runner_caches WHERE id=?", (oldest["id"],))
        evicted.append(oldest["cache_key"])


def put_cache_entry(plane, *, org_id, project_id, branch, cache_key, size_mib, digest,
                    ttl_days=14, max_project_cache_mib=10240, now=None):
    """Store or refresh a persistent branch build cache entry with LRU eviction under project quota."""
    ensure_runner_cache_schema(plane)
    if isinstance(size_mib, bool) or isinstance(ttl_days, bool) or isinstance(max_project_cache_mib, bool):
        raise RunnerCacheError("Cache size_mib, ttl_days, and max_project_cache_mib must be integers, not booleans")
    if int(ttl_days) < 1 or int(ttl_days) > 365:
        raise RunnerCacheError("Cache ttl_days must be between 1 and 365")
    if int(size_mib) <= 0 or int(size_mib) > int(max_project_cache_mib):
        raise RunnerCacheError(f"Cache entry size {size_mib} MiB exceeds project limit {max_project_cache_mib} MiB")
    current = cp.utcnow(now)
    ts = cp.iso(current)
    exp = cp.iso(current + timedelta(days=int(ttl_days)))

    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        # Remove expired entries first.
        plane.conn.execute(
            "DELETE FROM runner_caches WHERE org_id=? AND project_id=? AND expires_at <= ?",
            (org_id, project_id, ts),
        )
        # Replace existing key if present before computing quota headroom.
        plane.conn.execute(
            "DELETE FROM runner_caches WHERE org_id=? AND project_id=? AND branch=? AND cache_key=?",
            (org_id, project_id, branch, cache_key),
        )
        # Evict least-recently-used entries until new entry fits under max_project_cache_mib.
        evicted = _evict_lru_cache_entries(plane, org_id, project_id, size_mib, max_project_cache_mib)

        cid = cp.new_id("cache")
        plane.conn.execute(
            """INSERT INTO runner_caches
               (id, org_id, project_id, branch, cache_key, size_mib, digest, created_at, last_hit_at, expires_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (cid, org_id, project_id, branch, cache_key, int(size_mib), str(digest), ts, ts, exp),
        )
        rec = dict(plane.conn.execute("SELECT * FROM runner_caches WHERE id=?", (cid,)).fetchone())
        plane.conn.execute("COMMIT")
        return {"entry": rec, "evicted": evicted}
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def get_cache_entry(plane, *, org_id, project_id, branch, cache_key, now=None):
    """Look up a non-expired build cache entry and refresh its LRU timestamp."""
    ensure_runner_cache_schema(plane)
    ts = cp.iso(cp.utcnow(now))
    row = plane.conn.execute(
        """SELECT * FROM runner_caches
           WHERE org_id=? AND project_id=? AND branch=? AND cache_key=? AND expires_at > ?""",
        (org_id, project_id, branch, cache_key, ts),
    ).fetchone()
    if row is None:
        return None
    plane.conn.execute("UPDATE runner_caches SET last_hit_at=? WHERE id=?", (ts, row["id"]))
    plane.conn.commit()
    return dict(plane.conn.execute("SELECT * FROM runner_caches WHERE id=?", (row["id"],)).fetchone())


def grant_failed_job_ssh(plane, *, org_id, project_id, runner_id, ttl_minutes=30,
                         actor="developer", role="developer", allowed_actions=None, now=None):
    """Grant time-bounded audited SSH inspection access to a failed CI runner VM."""
    if isinstance(ttl_minutes, bool) or int(ttl_minutes) < 1 or int(ttl_minutes) > 60:
        raise RunnerCacheError("Debug SSH ttl_minutes must be an integer between 1 and 60")
    res = plane.get_resource(runner_id, actor=actor, role=role, allowed_actions=allowed_actions, now=now)
    if res["org_id"] != org_id or res["project_id"] != project_id or res["kind"] != "runner":
        raise cp.NotFoundError(f"Runner {runner_id!r} not found in {org_id}/{project_id}")
    plane._enforce(
        actor, role, "resource.update", org_id, project_id,
        resource_id=runner_id, allowed_actions=allowed_actions, now=now,
    )

    current = cp.utcnow(now)
    expires = cp.iso(current + timedelta(minutes=int(ttl_minutes)))
    grant = {
        "session_id": f"ssh_{secrets.token_hex(6)}",
        "runner_id": runner_id,
        "actor": actor,
        "expires_at": expires,
        "ttl_minutes": int(ttl_minutes),
        "command_hint": f"ssh -o StrictHostKeyChecking=yes ci-debug@{runner_id}.runners.internal",
    }
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane._record_audit(
            actor, role, "runner.debug_ssh", org_id, project_id, runner_id,
            None, grant, "allowed", f"time-bounded debug SSH granted for {ttl_minutes}m", current,
        )
        plane.conn.execute("COMMIT")
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise
    return grant
