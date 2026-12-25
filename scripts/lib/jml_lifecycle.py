#!/usr/bin/env python3
"""Joiner, Mover, and Leaver (JML) HR-to-platform identity lifecycle engine (TODO §45).

Translates HR role records into deterministic, idempotent provisioning, role-change
group diffs, and full-surface offboarding across Keycloak, GitLab, Odoo, Chat, Wiki,
and Mail, with mandatory asset/project successor transfer and ISO 27001 A.5.18 audit records.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re

SYSTEMS = ("keycloak", "gitlab", "odoo", "chat", "wiki", "mail")
EMAIL_RE = re.compile(r"^[^@\s\x00-\x08\x0e-\x1f\x7f]+@[^@\s.\x00-\x08\x0e-\x1f\x7f]+(?:\.[^@\s.\x00-\x08\x0e-\x1f\x7f]+)+\Z")

ROLE_GROUP_MATRIX: dict[str, dict[str, list[str]]] = {
    "engineer": {
        "keycloak": ["staff", "engineering"],
        "gitlab": ["developers"],
        "odoo": ["employee"],
        "chat": ["all-staff", "engineering"],
        "wiki": ["editors"],
        "mail": ["staff-mail"],
    },
    "operations": {
        "keycloak": ["staff", "operations", "platform-admins"],
        "gitlab": ["maintainers", "infra-ops"],
        "odoo": ["employee"],
        "chat": ["all-staff", "ops-alerts"],
        "wiki": ["editors", "runbooks"],
        "mail": ["staff-mail", "ops-oncall"],
    },
    "sales": {
        "keycloak": ["staff", "sales"],
        "gitlab": [],
        "odoo": ["employee", "crm-sales"],
        "chat": ["all-staff", "sales"],
        "wiki": ["readers"],
        "mail": ["staff-mail", "sales-team"],
    },
    "finance": {
        "keycloak": ["staff", "finance"],
        "gitlab": [],
        "odoo": ["employee", "accounting"],
        "chat": ["all-staff", "finance"],
        "wiki": ["readers"],
        "mail": ["staff-mail", "billing"],
    },
    "auditor": {
        "keycloak": ["auditors-readonly"],
        "gitlab": ["reporters"],
        "odoo": [],
        "chat": [],
        "wiki": ["readers"],
        "mail": [],
    },
}


class JmlError(ValueError):
    pass


def _utc_now(now: datetime | None = None) -> str:
    dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_employee(employee: dict) -> tuple[str, str]:
    email = str(employee.get("email", "")).strip().lower()
    emp_id = str(employee.get("employee_id", "")).strip()
    if not EMAIL_RE.fullmatch(email) or len(email) > 254:
        raise JmlError(f"Invalid employee email {email!r}")
    if not emp_id:
        raise JmlError("employee_id is required")
    return emp_id, email


def _validate_role(role: str) -> dict[str, list[str]]:
    if role not in ROLE_GROUP_MATRIX:
        raise JmlError(f"Unknown HR role {role!r}; allowed: {sorted(ROLE_GROUP_MATRIX)}")
    return ROLE_GROUP_MATRIX[role]


def _audit_digest(record: dict) -> str:
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def plan_joiner(employee: dict, *, role: str, now: datetime | None = None) -> dict:
    """Create a deterministic onboarding plan across all 6 platform systems."""
    emp_id, email = _validate_employee(employee)
    mapping = _validate_role(role)
    actions = []
    for system in SYSTEMS:
        groups = list(mapping[system])
        if groups:
            actions.append(
                {
                    "system": system,
                    "operation": "provision_account",
                    "email": email,
                    "groups": groups,
                }
            )
    plan = {
        "event": "joiner",
        "timestamp": _utc_now(now),
        "employee_id": emp_id,
        "email": email,
        "role": role,
        "actions": actions,
    }
    plan["record_sha256"] = _audit_digest(plan)
    return plan


def plan_mover(employee: dict, *, old_role: str, new_role: str, now: datetime | None = None) -> dict:
    """Compute minimal group additions and removals across all systems on role transfer."""
    emp_id, email = _validate_employee(employee)
    old_map = _validate_role(old_role)
    new_map = _validate_role(new_role)
    if old_role == new_role:
        raise JmlError("old_role and new_role must differ for a mover event")

    actions = []
    for system in SYSTEMS:
        old_set = set(old_map[system])
        new_set = set(new_map[system])
        to_add = sorted(new_set - old_set)
        to_remove = sorted(old_set - new_set)
        if to_add or to_remove:
            actions.append(
                {
                    "system": system,
                    "operation": "update_groups",
                    "email": email,
                    "add_groups": to_add,
                    "remove_groups": to_remove,
                }
            )
    plan = {
        "event": "mover",
        "timestamp": _utc_now(now),
        "employee_id": emp_id,
        "email": email,
        "old_role": old_role,
        "new_role": new_role,
        "actions": actions,
    }
    plan["record_sha256"] = _audit_digest(plan)
    return plan


def _as_str_list(values: list[str] | None, label: str) -> list[str]:
    if values is None:
        return []
    if isinstance(values, (str, bytes)) or not isinstance(values, (list, tuple, set)):
        raise JmlError(f"{label} must be a list of strings, not {type(values).__name__}")
    return [str(v) for v in values]


def plan_leaver(
    employee: dict,
    *,
    owned_projects: list[str] | None = None,
    owned_files: list[str] | None = None,
    successor_email: str | None = None,
    active_sessions: int = 0,
    active_api_keys: list[str] | None = None,
    active_ssh_certs: list[str] | None = None,
    now: datetime | None = None,
) -> dict:
    """Build a complete offboarding, revocation, and ownership-transfer plan."""
    emp_id, email = _validate_employee(employee)
    projects = _as_str_list(owned_projects, "owned_projects")
    files = _as_str_list(owned_files, "owned_files")
    api_keys = _as_str_list(active_api_keys, "active_api_keys")
    ssh_certs = _as_str_list(active_ssh_certs, "active_ssh_certs")
    if isinstance(active_sessions, bool) or int(active_sessions) < 0:
        raise JmlError(f"active_sessions must be a non-negative integer, got {active_sessions!r}")
    succ = str(successor_email or "").strip().lower()
    if (projects or files) and (not succ or not EMAIL_RE.fullmatch(succ) or succ == email):
        raise JmlError(
            "Leaver with owned projects or files requires a distinct valid successor_email"
        )

    actions = []
    for proj in projects:
        actions.append(
            {
                "system": "gitlab",
                "operation": "transfer_project_ownership",
                "project": proj,
                "from_email": email,
                "to_email": succ,
            }
        )
    for fpath in files:
        actions.append(
            {
                "system": "wiki",
                "operation": "transfer_file_ownership",
                "path": fpath,
                "from_email": email,
                "to_email": succ,
            }
        )

    actions.append(
        {
            "system": "keycloak",
            "operation": "revoke_sessions_and_tokens",
            "email": email,
            "sessions_revoked": int(active_sessions),
        }
    )
    for key_id in api_keys:
        actions.append({"system": "platform-api", "operation": "revoke_api_key", "key_id": key_id})
    for cert_id in ssh_certs:
        actions.append({"system": "vault-ssh", "operation": "revoke_ssh_cert", "cert_id": cert_id})
    actions.append({"system": "staff-vpn", "operation": "revoke_vpn_access", "email": email})

    for system in SYSTEMS:
        actions.append({"system": system, "operation": "disable_account", "email": email})

    plan = {
        "event": "leaver",
        "timestamp": _utc_now(now),
        "employee_id": emp_id,
        "email": email,
        "successor_email": succ or None,
        "transferred_projects": len(projects),
        "transferred_files": len(files),
        "actions": actions,
    }
    plan["record_sha256"] = _audit_digest(plan)
    return plan


class InMemoryDirectoryState:
    """Deterministic multi-system state used to test and rehearse JML plans end-to-end."""

    def __init__(self) -> None:
        self.accounts: dict[str, dict[str, dict]] = {s: {} for s in SYSTEMS}
        self.projects: dict[str, str] = {}
        self.files: dict[str, str] = {}
        self.revoked_keys: set[str] = set()
        self.revoked_certs: set[str] = set()
        self.vpn_disabled: set[str] = set()
        self.audit_log: list[dict] = []

    def apply(self, plan: dict) -> None:
        for act in plan["actions"]:
            op = act["operation"]
            sys_name = act["system"]
            if op == "provision_account":
                self.accounts[sys_name][act["email"]] = {
                    "enabled": True,
                    "groups": sorted(act["groups"]),
                    "sessions": 1,
                }
            elif op == "update_groups":
                acct = self.accounts[sys_name].setdefault(
                    act["email"], {"enabled": True, "groups": [], "sessions": 1}
                )
                current = set(acct["groups"])
                current.update(act["add_groups"])
                current.difference_update(act["remove_groups"])
                acct["groups"] = sorted(current)
            elif op == "transfer_project_ownership":
                self.projects[act["project"]] = act["to_email"]
            elif op == "transfer_file_ownership":
                self.files[act["path"]] = act["to_email"]
            elif op == "revoke_sessions_and_tokens":
                if act["email"] in self.accounts["keycloak"]:
                    self.accounts["keycloak"][act["email"]]["sessions"] = 0
            elif op == "revoke_api_key":
                self.revoked_keys.add(act["key_id"])
            elif op == "revoke_ssh_cert":
                self.revoked_certs.add(act["cert_id"])
            elif op == "revoke_vpn_access":
                self.vpn_disabled.add(act["email"])
            elif op == "disable_account":
                acct = self.accounts[sys_name].setdefault(
                    act["email"], {"enabled": False, "groups": [], "sessions": 0}
                )
                acct["enabled"] = False
                acct["groups"] = []
                acct["sessions"] = 0
        self.audit_log.append(
            {
                "event": plan["event"],
                "email": plan["email"],
                "record_sha256": plan["record_sha256"],
            }
        )
