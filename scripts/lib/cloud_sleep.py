#!/usr/bin/env python3
"""Sleeping non-prod services & GPU endpoints with freed-capacity accounting (TODO §56, §58)."""

from datetime import timedelta
import json

import cloud_control_plane as cp

SLEEP_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sleep_policies (
    resource_id TEXT PRIMARY KEY,
    idle_timeout_minutes INTEGER NOT NULL,
    allow_prod_sleep INTEGER NOT NULL DEFAULT 0,
    last_request_at TEXT NOT NULL,
    slept_at TEXT,
    wake_count INTEGER NOT NULL DEFAULT 0,
    last_wake_latency_ms INTEGER
);
"""


class SleepPolicyError(cp.ControlPlaneError):
    """Raised when a sleep policy violates production safety or parameter bounds."""


def ensure_sleep_schema(plane):
    plane.conn.executescript(SLEEP_SCHEMA_SQL)


def configure_sleep_policy(plane, resource_id, *, idle_timeout_minutes=30, allow_prod_sleep=False,
                           actor="developer", role="developer", allowed_actions=None, now=None):
    """Attach an idle-sleep policy to a resource; prod resources require explicit allow_prod_sleep=True."""
    ensure_sleep_schema(plane)
    if isinstance(idle_timeout_minutes, bool) or int(idle_timeout_minutes) < 5 or int(idle_timeout_minutes) > 10080:
        raise SleepPolicyError("idle_timeout_minutes must be between 5 and 10080 (7 days)")
    res = plane.get_resource(resource_id, actor=actor, role=role, allowed_actions=allowed_actions, now=now)
    plane._enforce(actor, role, "resource.update", res["org_id"], res["project_id"],
                   resource_id=resource_id, tags=res["tags"], allowed_actions=allowed_actions, now=now)

    allow_prod = allow_prod_sleep is True
    if str(res["tags"].get("env") or "").strip().lower() in ("prod", "production") and not allow_prod:
        raise SleepPolicyError(
            "Production resources never sleep by default; pass allow_prod_sleep=True explicitly to override"
        )

    ts = cp.iso(now)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO sleep_policies
               (resource_id, idle_timeout_minutes, allow_prod_sleep, last_request_at, slept_at, wake_count, last_wake_latency_ms)
               VALUES (?, ?, ?, ?, NULL, 0, NULL)
               ON CONFLICT(resource_id) DO UPDATE SET
                 idle_timeout_minutes=excluded.idle_timeout_minutes,
                 allow_prod_sleep=excluded.allow_prod_sleep,
                 last_request_at=excluded.last_request_at""",
            (resource_id, int(idle_timeout_minutes), 1 if allow_prod else 0, ts),
        )
        rec = dict(plane.conn.execute("SELECT * FROM sleep_policies WHERE resource_id=?", (resource_id,)).fetchone())
        plane._record_audit(actor, role, "sleep_policy.set", res["org_id"], res["project_id"], resource_id,
                            None, rec, "allowed", "idle sleep policy configured", now)
        plane.conn.execute("COMMIT")
        return rec
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def record_request_activity(plane, resource_id, *, now=None):
    ensure_sleep_schema(plane)
    plane.conn.execute(
        "UPDATE sleep_policies SET last_request_at=? WHERE resource_id=?",
        (cp.iso(now), resource_id),
    )
    plane.conn.commit()


def sweep_idle_resources(plane, *, now=None):
    """Put idle non-prod resources (and opted-in prod resources) to sleep and report freed capacity."""
    ensure_sleep_schema(plane)
    current = cp.utcnow(now)
    ts = cp.iso(current)
    slept = []

    rows = plane.conn.execute(
        """SELECT sp.*, r.org_id, r.project_id, r.kind, r.size, r.spec_json, r.desired_state, r.tags_json
           FROM sleep_policies sp
           JOIN resources r ON r.id = sp.resource_id
           WHERE r.deleted_at IS NULL AND r.desired_state = 'running'"""
    ).fetchall()

    for row in rows:
        tags = json.loads(row["tags_json"])
        if str(tags.get("env") or "").strip().lower() in ("prod", "production") and not row["allow_prod_sleep"]:
            continue
        last_req = cp.parse_iso(row["last_request_at"])
        if current >= last_req + timedelta(minutes=int(row["idle_timeout_minutes"])):
            plane.set_resource_state(
                row["resource_id"], "stopped", actor="sleep-sweeper", role="admin", now=current
            )
            plane.conn.execute(
                "UPDATE sleep_policies SET slept_at=? WHERE resource_id=?",
                (ts, row["resource_id"]),
            )
            plane.conn.commit()
            slept.append(row["resource_id"])

    return {"slept_resources": slept, "freed_capacity": freed_capacity_report(plane)}


def wake_resource_on_request(plane, resource_id, *, wake_latency_ms=1800, now=None):
    """Wake a sleeping resource on first incoming request and record wake latency."""
    ensure_sleep_schema(plane)
    if isinstance(wake_latency_ms, bool) or int(wake_latency_ms) < 0:
        raise SleepPolicyError("wake_latency_ms must be a non-negative integer")
    row = plane.conn.execute("SELECT * FROM sleep_policies WHERE resource_id=?", (resource_id,)).fetchone()
    if row is None:
        raise cp.NotFoundError(f"No sleep policy found for {resource_id!r}")
    current = cp.utcnow(now)
    ts = cp.iso(current)
    res = plane.get_resource(resource_id)
    if res["desired_state"] != "running":
        plane.set_resource_state(resource_id, "running", actor="sleep-waker", role="admin", now=current)
    plane.conn.execute(
        """UPDATE sleep_policies
           SET slept_at=NULL, last_request_at=?, wake_count=wake_count+1, last_wake_latency_ms=?
           WHERE resource_id=?""",
        (ts, int(wake_latency_ms), resource_id),
    )
    plane.conn.commit()
    return dict(plane.conn.execute("SELECT * FROM sleep_policies WHERE resource_id=?", (resource_id,)).fetchone())


def freed_capacity_report(plane):
    """Compute vCPU, RAM and GPU capacity currently freed by sleeping services for Capacity Planning."""
    ensure_sleep_schema(plane)
    rows = plane.conn.execute(
        """SELECT sp.wake_count, sp.last_wake_latency_ms, r.kind, r.size, r.spec_json
           FROM sleep_policies sp
           JOIN resources r ON r.id = sp.resource_id
           WHERE r.deleted_at IS NULL AND sp.slept_at IS NOT NULL"""
    ).fetchall()
    freed = {"sleeping_count": len(rows), "vcpu": 0, "memory_mib": 0, "gpus": 0}
    for row in rows:
        entry = plane._size_entry(row["kind"], row["size"])
        fp = plane._footprint(row["kind"], entry, json.loads(row["spec_json"]))
        freed["vcpu"] += fp["vcpu"]
        freed["memory_mib"] += fp["memory_mib"]
        freed["gpus"] += fp["gpus"]
    return freed
