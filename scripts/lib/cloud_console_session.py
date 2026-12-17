#!/usr/bin/env python3
"""Audited browser serial/VNC console session broker for KubeVirt VMs (TODO §54).

Issues short-lived, single-use, SHA-256 hashed console tickets behind Keycloak/RBAC,
never passes tickets in URLs, enforces active-VM and role guardrails, and writes
every open, connect, and close event to `audit_events`.
"""

from __future__ import annotations

from datetime import timedelta
import hashlib
import secrets

import cloud_control_plane as cp
import cozystack_driver

ALLOWED_PROTOCOLS = frozenset({"serial", "vnc"})
MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 900


def kubevirt_subresource_path(org_id: str, project_id: str, resource_id: str, protocol: str) -> str:
    """Return the KubeVirt API WebSocket subresource path for serial or VNC console streaming."""
    if protocol not in ALLOWED_PROTOCOLS:
        raise cp.ControlPlaneError(f"Unsupported console protocol {protocol!r}; expected serial or vnc")
    ns = cozystack_driver.tenant_namespace(org_id, project_id)
    vmi = cozystack_driver._k8s_name(resource_id)
    sub = "console" if protocol == "serial" else "vnc"
    return f"/apis/subresources.kubevirt.io/v1/namespaces/{ns}/virtualmachineinstances/{vmi}/{sub}"

CONSOLE_SESSION_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS console_sessions (
    id TEXT PRIMARY KEY,
    resource_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    actor TEXT NOT NULL,
    role TEXT NOT NULL,
    ticket_hash TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    redeemed_at TEXT,
    closed_at TEXT
);
"""


def ensure_console_session_schema(plane) -> None:
    plane.conn.executescript(CONSOLE_SESSION_SCHEMA_SQL)


def _hash_ticket(ticket: str) -> str:
    return hashlib.sha256(ticket.encode("utf-8")).hexdigest()


def open_console_session(
    plane,
    resource_id: str,
    *,
    protocol: str = "serial",
    ttl_seconds: int = 600,
    actor: str = "developer",
    role: str = "developer",
    tag_scope=None,
    allowed_actions=None,
    now=None,
) -> dict:
    """Create a single-use hashed serial/VNC console ticket for a running VM."""
    ensure_console_session_schema(plane)
    if protocol not in ALLOWED_PROTOCOLS:
        raise cp.ControlPlaneError(f"Unsupported console protocol {protocol!r}; expected serial or vnc")
    if not isinstance(ttl_seconds, int) or not (MIN_TTL_SECONDS <= ttl_seconds <= MAX_TTL_SECONDS):
        raise cp.ControlPlaneError(f"ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}")

    row = plane.conn.execute(
        "SELECT * FROM resources WHERE id=? AND kind='vm' AND deleted_at IS NULL",
        (resource_id,),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"VM {resource_id!r} not found")
    vm = plane._row_to_resource(row)
    plane._check_not_suspended(vm["org_id"])
    plane._enforce(
        actor, role, "resource.update", vm["org_id"], vm["project_id"],
        resource_id=resource_id, tags=vm["tags"],
        tag_scope=tag_scope, allowed_actions=allowed_actions, now=now,
    )
    if vm["actual_state"] != "running":
        raise cp.ControlPlaneError(
            f"Cannot open {protocol} console for VM {resource_id!r} in state {vm['actual_state']!r}"
        )

    current = cp.utcnow(now)
    created_at = cp.iso(current)
    expires_at = cp.iso(current + timedelta(seconds=ttl_seconds))
    session_id = cp.new_id("con")
    ticket = f"swirl_con_{secrets.token_hex(24)}"
    ticket_hash = _hash_ticket(ticket)

    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO console_sessions
               (id, resource_id, org_id, project_id, protocol, actor, role,
                ticket_hash, status, created_at, expires_at, redeemed_at, closed_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'issued', ?, ?, NULL, NULL)""",
            (
                session_id, resource_id, vm["org_id"], vm["project_id"],
                protocol, actor, role, ticket_hash, created_at, expires_at,
            ),
        )
        meta = {
            "session_id": session_id,
            "resource_id": resource_id,
            "protocol": protocol,
            "websocket_path": f"/v1/vms/{resource_id}/console/{protocol}",
            "auth_header": "X-Swirl-Console-Ticket",
            "expires_at": expires_at,
            "status": "issued",
        }
        plane._record_audit(
            actor, role, "vm.console.open", vm["org_id"], vm["project_id"],
            resource_id, None, meta, "allowed", f"{protocol} console ticket issued", now,
        )
        plane.conn.execute("COMMIT")
        return {"session": meta, "ticket": ticket}
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def redeem_console_ticket(plane, ticket: str, *, now=None) -> dict:
    """Atomically redeem a single-use console ticket for an active browser session."""
    ensure_console_session_schema(plane)
    if not ticket or not str(ticket).startswith("swirl_con_"):
        raise cp.AuthorizationError("Invalid console ticket format")

    digest = _hash_ticket(str(ticket))
    row = plane.conn.execute("SELECT * FROM console_sessions WHERE ticket_hash=?", (digest,)).fetchone()
    if row is None:
        raise cp.AuthorizationError("Unknown console ticket")
    if row["status"] != "issued" or row["redeemed_at"] is not None:
        raise cp.AuthorizationError("Console ticket already used or closed")

    current = cp.utcnow(now)
    if cp.parse_iso(row["expires_at"]) <= current:
        plane.conn.execute(
            "UPDATE console_sessions SET status='expired' WHERE id=?",
            (row["id"],),
        )
        raise cp.AuthorizationError("Console ticket has expired")

    ts = cp.iso(current)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        updated = plane.conn.execute(
            "UPDATE console_sessions SET status='connected', redeemed_at=? WHERE id=? AND status='issued'",
            (ts, row["id"]),
        ).rowcount
        if updated != 1:
            raise cp.AuthorizationError("Console ticket already redeemed")
        plane._record_audit(
            row["actor"], row["role"], "vm.console.connect",
            row["org_id"], row["project_id"], row["resource_id"],
            {"status": "issued"}, {"session_id": row["id"], "protocol": row["protocol"], "status": "connected"},
            "allowed", f"{row['protocol']} console connected", now,
        )
        plane.conn.execute("COMMIT")
        return {
            "session_id": row["id"],
            "resource_id": row["resource_id"],
            "org_id": row["org_id"],
            "project_id": row["project_id"],
            "protocol": row["protocol"],
            "kubevirt_subresource": kubevirt_subresource_path(
                row["org_id"], row["project_id"], row["resource_id"], row["protocol"]
            ),
            "actor": row["actor"],
            "status": "connected",
            "redeemed_at": ts,
        }
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def close_console_session(plane, session_id: str, *, actor: str = "developer", role: str = "developer",
                          reason: str = "closed", now=None) -> dict:
    """Close an active or issued console session and log total session duration."""
    ensure_console_session_schema(plane)
    row = plane.conn.execute("SELECT * FROM console_sessions WHERE id=?", (session_id,)).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Console session {session_id!r} not found")
    plane._enforce(actor, role, "resource.update", row["org_id"], row["project_id"],
                   resource_id=row["resource_id"], now=now)

    current = cp.utcnow(now)
    ts = cp.iso(current)
    duration_seconds = 0
    if row["redeemed_at"]:
        duration_seconds = max(0, int((current - cp.parse_iso(row["redeemed_at"])).total_seconds()))

    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            "UPDATE console_sessions SET status='closed', closed_at=? WHERE id=?",
            (ts, session_id),
        )
        summary = {
            "session_id": session_id,
            "resource_id": row["resource_id"],
            "protocol": row["protocol"],
            "status": "closed",
            "duration_seconds": duration_seconds,
            "closed_at": ts,
            "reason": reason,
        }
        plane._record_audit(
            actor, role, "vm.console.close",
            row["org_id"], row["project_id"], row["resource_id"],
            {"status": row["status"]}, summary, "allowed", reason, now,
        )
        plane.conn.execute("COMMIT")
        return summary
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise
