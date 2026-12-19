#!/usr/bin/env python3
"""Customer-approved time-limited support access & vendor-to-self handover engine (TODO §39/§42).

Enforces customer-admin approval in the customer's own Keycloak before any vendor
support session starts, caps TTL to <= 8h, keeps Vault recovery keys strictly off-limits
to support, records every action visibly to the customer, and plans complete
vendor-to-self-operated handovers with credential rotation and SHA-256 receipts.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import secrets

ALLOWED_SCOPES = frozenset({"read-only-diagnostics", "cluster-maintenance", "database-recovery"})
FORBIDDEN_SCOPES = frozenset({"vault-recovery-keys", "vault-unseal-keys", "customer-hyok-keys"})
MAX_TTL_MINUTES = 480  # 8 hours


class SupportAccessError(ValueError):
    pass


class SupportAccessAuthError(PermissionError):
    pass


def _utc(now: datetime | None = None) -> datetime:
    dt = now or datetime.now(timezone.utc)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class SupportAccessBroker:
    """Customer-controlled support session approval and audit broker."""

    def __init__(self, customer_org: str):
        self.customer_org = customer_org
        self.sessions: dict[str, dict] = {}
        self.customer_visible_log: list[dict] = []

    def request_session(
        self,
        *,
        vendor_engineer: str,
        ticket_ref: str,
        scope: str,
        ttl_minutes: int = 120,
        now: datetime | None = None,
    ) -> dict:
        if scope in FORBIDDEN_SCOPES:
            raise SupportAccessAuthError(
                f"Scope {scope!r} is forbidden: customer always retains exclusive control of Vault/HYOK keys"
            )
        if scope not in ALLOWED_SCOPES:
            raise SupportAccessError(f"Unknown support scope {scope!r}")
        if isinstance(ttl_minutes, bool) or not (15 <= int(ttl_minutes) <= MAX_TTL_MINUTES):
            raise SupportAccessError(f"ttl_minutes must be between 15 and {MAX_TTL_MINUTES}")
        if not vendor_engineer.strip() or not ticket_ref.strip():
            raise SupportAccessError("vendor_engineer and ticket_ref are required")

        ts = _utc(now)
        sid = f"sup_{secrets.token_hex(6)}"
        sess = {
            "session_id": sid,
            "customer_org": self.customer_org,
            "vendor_engineer": vendor_engineer.strip(),
            "ticket_ref": ticket_ref.strip(),
            "scope": scope,
            "ttl_minutes": int(ttl_minutes),
            "status": "pending_customer_approval",
            "requested_at": _iso(ts),
            "approved_by": None,
            "expires_at": None,
            "actions": [],
        }
        self.sessions[sid] = sess
        self.customer_visible_log.append(
            {"timestamp": _iso(ts), "event": "support.requested", "session_id": sid, "actor": vendor_engineer.strip()}
        )
        return dict(sess)

    def approve_session(
        self,
        session_id: str,
        *,
        customer_admin: str,
        approver_role: str = "customer-admin",
        now: datetime | None = None,
    ) -> dict:
        sess = self.sessions.get(session_id)
        if not sess:
            raise SupportAccessError(f"Unknown support session {session_id!r}")
        if approver_role != "customer-admin":
            raise SupportAccessAuthError("Only a customer-admin may approve vendor support access")
        if not str(customer_admin or "").strip():
            raise SupportAccessAuthError("customer_admin identity is required to approve support access")
        if customer_admin.strip().lower() == sess["vendor_engineer"].strip().lower():
            raise SupportAccessAuthError("Vendor engineer cannot self-approve customer support access")
        if sess["status"] != "pending_customer_approval":
            raise SupportAccessError(f"Session {session_id!r} cannot be approved from state {sess['status']!r}")

        ts = _utc(now)
        exp = ts + timedelta(minutes=sess["ttl_minutes"])
        sess["status"] = "active"
        sess["approved_by"] = customer_admin.strip()
        sess["approved_at"] = _iso(ts)
        sess["expires_at"] = _iso(exp)
        self.customer_visible_log.append(
            {
                "timestamp": _iso(ts),
                "event": "support.approved",
                "session_id": session_id,
                "approved_by": customer_admin.strip(),
                "expires_at": sess["expires_at"],
            }
        )
        return dict(sess)

    def record_action(self, session_id: str, *, action: str, now: datetime | None = None) -> dict:
        sess = self.sessions.get(session_id)
        if not sess:
            raise SupportAccessError(f"Unknown support session {session_id!r}")
        ts = _utc(now)
        if sess["status"] != "active":
            raise SupportAccessAuthError(f"Support session {session_id!r} is not active ({sess['status']})")
        exp = datetime.fromisoformat(sess["expires_at"].replace("Z", "+00:00"))
        if ts >= exp:
            sess["status"] = "expired"
            raise SupportAccessAuthError(f"Support session {session_id!r} expired at {sess['expires_at']}")

        entry = {"timestamp": _iso(ts), "actor": sess["vendor_engineer"], "action": action}
        sess["actions"].append(entry)
        self.customer_visible_log.append(
            {"timestamp": _iso(ts), "event": "support.action", "session_id": session_id, **entry}
        )
        return entry

    def revoke_session(self, session_id: str, *, revoked_by: str, now: datetime | None = None) -> dict:
        sess = self.sessions.get(session_id)
        if not sess:
            raise SupportAccessError(f"Unknown support session {session_id!r}")
        if not str(revoked_by or "").strip():
            raise SupportAccessError("revoked_by identity is required")
        ts = _utc(now)
        sess["status"] = "revoked"
        sess["revoked_by"] = revoked_by.strip()
        sess["revoked_at"] = _iso(ts)
        self.customer_visible_log.append(
            {"timestamp": _iso(ts), "event": "support.revoked", "session_id": session_id, "revoked_by": revoked_by.strip()}
        )
        return dict(sess)


def _str_list(values: object, label: str) -> list[str]:
    if isinstance(values, (str, bytes)) or not isinstance(values, (list, tuple, set)):
        raise SupportAccessError(f"{label} must be a list of strings")
    return [str(v) for v in values]


def plan_vendor_to_self_handover(
    *,
    customer_org: str,
    customer_admin: str,
    vendor_accounts: list[str],
    vendor_ssh_keys: list[str],
    vendor_api_keys: list[str],
    credentials_to_rotate: list[str],
    fleet_agent_enabled: bool = True,
    recovery_kit_verified: bool = False,
    now: datetime | None = None,
) -> dict:
    """Plan complete disconnection of vendor access and transfer to customer self-operation."""
    if recovery_kit_verified is not True:
        raise SupportAccessError(
            "Handover refused until the customer has verified their offline recovery kit and Vault keys"
        )
    if not str(customer_org or "").strip():
        raise SupportAccessError("customer_org is required")
    if not str(customer_admin or "").strip():
        raise SupportAccessError("customer_admin sign-off is required")

    accounts = _str_list(vendor_accounts, "vendor_accounts")
    ssh_keys = _str_list(vendor_ssh_keys, "vendor_ssh_keys")
    api_keys = _str_list(vendor_api_keys, "vendor_api_keys")
    creds = _str_list(credentials_to_rotate, "credentials_to_rotate")

    steps = []
    for acct in accounts:
        steps.append({"step": "disable_vendor_account", "account": acct})
    for key in ssh_keys:
        steps.append({"step": "remove_vendor_ssh_key", "key_id": key})
    for api_key in api_keys:
        steps.append({"step": "revoke_vendor_api_key", "key_id": api_key})
    if fleet_agent_enabled:
        steps.append({"step": "disconnect_outbound_fleet_agent", "target": "swirl-fleet-agent"})
    for cred in creds:
        steps.append({"step": "rotate_shared_credential", "credential": cred})

    record = {
        "customer_org": customer_org,
        "customer_admin": customer_admin.strip(),
        "handover_at": _iso(_utc(now)),
        "recovery_kit_verified": True,
        "vendor_access_remaining": 0,
        "steps": steps,
    }
    record["handover_sha256"] = hashlib.sha256(
        json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return record
