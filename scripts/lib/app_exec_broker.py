#!/usr/bin/env python3
"""Project-scoped swirl shell / port-forward / logs session & JIT grant broker (TODO §52).

Replaces standing `kubectl` access with audited, role- and environment-gated
developer sessions: allows `shell`/`port-forward` in non-prod (`int`, `uat`,
`preview`), strictly requires an approved time-limited JIT grant in `prod`,
mandates personal short-lived DB logins for database port-forwards, and logs
both allowed and refused attempts naming the caller.
"""

from __future__ import annotations

from datetime import datetime, timedelta
import secrets

from cloud_validation import parse_iso_utc, utc_datetime as _utc, utc_now_iso as _iso

ALLOWED_ACTIONS = frozenset({"logs", "shell", "port-forward"})
NON_PROD_ENVS = frozenset({"int", "uat", "preview", "dev", "sandbox"})


class ExecBrokerAuthError(PermissionError):
    pass


class ExecBrokerError(ValueError):
    pass


def issue_prod_jit_grant(
    *,
    grantee: str,
    approver: str,
    project: str,
    reason: str,
    ttl_minutes: int = 60,
    now: datetime | None = None,
) -> dict:
    """Issue a time-bounded (<= 240 min) production JIT break-glass grant; forbids self-approval."""
    if (
        not isinstance(grantee, str) or not grantee.strip()
        or not isinstance(approver, str) or not approver.strip()
        or grantee.strip().lower() == approver.strip().lower()
    ):
        raise ExecBrokerAuthError("Production JIT grant requires a distinct approver")
    if not isinstance(project, str) or not project.strip():
        raise ExecBrokerError("Production JIT grant requires a non-empty project")
    if not isinstance(reason, str) or not reason.strip():
        raise ExecBrokerError("Production JIT grant requires a documented reason")
    if isinstance(ttl_minutes, bool) or not isinstance(ttl_minutes, int) or not (5 <= ttl_minutes <= 240):
        raise ExecBrokerError("JIT grant ttl_minutes must be an integer between 5 and 240")
    start = _utc(now)
    end = start + timedelta(minutes=int(ttl_minutes))
    return {
        "grant_id": f"jit_{secrets.token_hex(6)}",
        "grantee": grantee.strip(),
        "approver": approver.strip(),
        "project": project.strip(),
        "env": "prod",
        "reason": reason.strip(),
        "issued_at": _iso(start),
        "expires_at": _iso(end),
    }


class AppExecBroker:
    """Policy decision point and session auditor for swirl logs/shell/port-forward."""

    def __init__(self) -> None:
        self.audit_log: list[dict] = []
        self.sessions: dict[str, dict] = {}

    def _audit(self, *, actor: str, role: str, action: str, project: str, env: str,
               target: str, allowed: bool, reason: str, now: datetime, session_id: str | None = None) -> None:
        self.audit_log.append(
            {
                "timestamp": _iso(now),
                "actor": actor,
                "role": role,
                "action": action,
                "project": project,
                "env": env,
                "target": target,
                "allowed": allowed,
                "reason": reason,
                "session_id": session_id,
            }
        )

    def _deny_session(
        self,
        *,
        actor: str,
        role: str,
        action: str,
        project: str,
        env: str,
        target: str,
        reason: str,
        message: str,
        now: datetime,
    ) -> None:
        self._audit(
            actor=actor, role=role, action=action, project=project, env=env,
            target=target, allowed=False, reason=reason, now=now,
        )
        raise ExecBrokerAuthError(message)

    def _validate_prod_jit_grant(
        self,
        *,
        jit_grant: dict | None,
        actor: str,
        role: str,
        action: str,
        project: str,
        target: str,
        now: datetime,
    ) -> None:
        ctx = dict(actor=actor, role=role, action=action, project=project, env="prod", target=target, now=now)
        if not isinstance(jit_grant, dict) or not jit_grant:
            self._deny_session(
                **ctx, reason="prod_jit_grant_required",
                message=f"Action {action!r} in prod requires an active approved JIT grant",
            )
        try:
            exp = parse_iso_utc(jit_grant["expires_at"], to_utc=True)
            issued_raw = jit_grant.get("issued_at")
            issued = parse_iso_utc(issued_raw, to_utc=True) if issued_raw else None
        except (KeyError, TypeError, ValueError):
            self._deny_session(
                **ctx, reason="prod_jit_grant_malformed",
                message="Production JIT grant has missing or malformed timestamps",
            )
        approver_norm = str(jit_grant.get("approver") or "").strip().lower()
        actor_norm = actor.strip().lower()
        if (
            not approver_norm
            or str(jit_grant.get("grantee") or "").strip().lower() != actor_norm
            or jit_grant.get("project") != project
            or jit_grant.get("env") != "prod"
            or approver_norm == actor_norm
            or exp <= now
            or (issued is not None and issued > now)
        ):
            self._deny_session(
                **ctx, reason="prod_jit_grant_invalid_or_expired",
                message="Production JIT grant is invalid, mismatched, or expired",
            )

    def _authorize_interactive_session(
        self,
        *,
        ctx: dict,
        role: str,
        action: str,
        target_kind_norm: str,
        personal_ephemeral_login: bool,
        env_norm: str,
        jit_grant: dict | None,
    ) -> None:
        if role not in ("developer", "owner", "admin"):
            self._deny_session(**ctx, reason="role_denied", message=f"Role {role!r} may not run {action}")
        if target_kind_norm == "database" and personal_ephemeral_login is not True:
            self._deny_session(
                **ctx, reason="shared_db_credentials_forbidden",
                message="Database port-forward requires a personal short-lived login, never shared app credentials",
            )
        if env_norm == "prod":
            self._validate_prod_jit_grant(
                jit_grant=jit_grant, actor=ctx["actor"], role=role, action=action,
                project=ctx["project"], target=ctx["target"], now=ctx["now"],
            )
        elif env_norm not in NON_PROD_ENVS:
            raise ExecBrokerError(f"Unknown environment {env_norm!r}")

    @staticmethod
    def _validate_session_inputs(actor: str, target: str, action: str, caller_projects) -> None:
        if not isinstance(actor, str) or not actor.strip():
            raise ExecBrokerAuthError("Session actor must be non-empty")
        if not isinstance(target, str) or not target.strip():
            raise ExecBrokerError("Session target must be non-empty")
        if action not in ALLOWED_ACTIONS:
            raise ExecBrokerError(f"Unsupported action {action!r}")
        if isinstance(caller_projects, (str, bytes)) or not isinstance(caller_projects, (set, frozenset, list, tuple)):
            raise ExecBrokerAuthError("caller_projects must be a set or list of project identifiers")

    def start_session(
        self,
        *,
        actor: str,
        role: str,
        caller_projects: set[str] | list[str],
        project: str,
        env: str,
        action: str,
        target: str,
        target_kind: str = "pod",
        personal_ephemeral_login: bool = False,
        jit_grant: dict | None = None,
        now: datetime | None = None,
    ) -> dict:
        ts = _utc(now)
        self._validate_session_inputs(actor, target, action, caller_projects)
        env_norm = str(env).strip().lower()
        target_kind_norm = str(target_kind or "").strip().lower()

        ctx = dict(actor=actor, role=role, action=action, project=project, env=env_norm, target=target, now=ts)
        if project not in set(caller_projects):
            self._deny_session(**ctx, reason="project_not_assigned", message=f"Caller {actor!r} is not a member of project {project!r}")

        if action == "logs":
            if role not in ("viewer", "developer", "owner", "admin"):
                self._deny_session(**ctx, reason="role_denied", message=f"Role {role!r} may not stream logs")
        else:
            self._authorize_interactive_session(
                ctx=ctx, role=role, action=action, target_kind_norm=target_kind_norm,
                personal_ephemeral_login=personal_ephemeral_login, env_norm=env_norm, jit_grant=jit_grant,
            )

        sid = f"exec_{secrets.token_hex(6)}"
        session = {
            "session_id": sid,
            "actor": actor,
            "role": role,
            "project": project,
            "env": env_norm,
            "action": action,
            "target": target,
            "target_kind": target_kind,
            "started_at": _iso(ts),
            "ended_at": None,
            "status": "active",
        }
        self.sessions[sid] = session
        self._audit(
            actor=actor, role=role, action=action, project=project, env=env_norm,
            target=target, allowed=True, reason="session_started", now=ts, session_id=sid,
        )
        return dict(session)

    def end_session(self, session_id: str, *, now: datetime | None = None) -> dict:
        ts = _utc(now)
        sess = self.sessions.get(session_id)
        if not sess:
            raise ExecBrokerError(f"Unknown session {session_id!r}")
        start = datetime.fromisoformat(sess["started_at"].replace("Z", "+00:00"))
        sess["ended_at"] = _iso(ts)
        sess["status"] = "ended"
        sess["duration_seconds"] = max(0, int((ts - start).total_seconds()))
        self._audit(
            actor=sess["actor"], role=sess["role"], action=f"{sess['action']}.end",
            project=sess["project"], env=sess["env"], target=sess["target"],
            allowed=True, reason="session_ended", now=ts, session_id=session_id,
        )
        return dict(sess)
