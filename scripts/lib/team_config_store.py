#!/usr/bin/env python3
"""Team-managed hierarchical settings & write-only secrets store (TODO §52).

Resolves configuration across `project < environment < application` scopes (narrowest
wins), enforces write-only secret masking (never reading secret values back), gates
`prod` mutations to owners/admins, imports `.env` files, and emits value-free audit
events plus deterministic config-checksum annotations for Reloader restarts.
"""

from __future__ import annotations

import hashlib
import json
import re

from cloud_validation import utc_now_iso as _now_iso

KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}\Z")
SECRET_NAME_RE = re.compile(r"(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|DSN)", re.I)
SCOPES = ("project", "environment", "application")
MASKED_VALUE = "********"


class TeamConfigError(ValueError):
    pass


class TeamConfigAuthError(PermissionError):
    pass


def _validate_key(key: str) -> str:
    if not isinstance(key, str) or not KEY_RE.fullmatch(key):
        raise TeamConfigError(f"Invalid config key {key!r}; expected UPPER_SNAKE_CASE")
    return key


class TeamConfigStore:
    """In-memory hierarchical team settings & write-only secrets engine."""

    def __init__(self, project: str):
        self.project = project
        # Map: (scope, env_or_empty, app_or_empty, key) -> entry
        self._entries: dict[tuple[str, str, str, str], dict] = {}
        self.audit_log: list[dict] = []

    def _check_write_rbac(self, *, role: str, env: str) -> None:
        if role not in ("owner", "admin", "developer"):
            raise TeamConfigAuthError(f"Role {role!r} may not modify configuration")
        if str(env or "").strip().lower() == "prod" and role == "developer":
            raise TeamConfigAuthError("Developers may not modify production settings or secrets")

    @staticmethod
    def _validate_set_args(scope: str, clean_env: str, clean_app: str, is_secret: object, mount_as_file: object, build_time: object) -> None:
        if scope not in SCOPES:
            raise TeamConfigError(f"Invalid scope {scope!r}; expected {SCOPES}")
        if scope in ("environment", "application") and not clean_env:
            raise TeamConfigError(f"Scope {scope!r} requires env")
        if scope == "application" and not clean_app:
            raise TeamConfigError("Scope 'application' requires app")
        if not isinstance(is_secret, bool) or not isinstance(mount_as_file, bool) or not isinstance(build_time, bool):
            raise TeamConfigError("is_secret, mount_as_file, and build_time must be booleans")

    def set_value(
        self,
        *,
        scope: str,
        key: str,
        value: str,
        env: str = "",
        app: str = "",
        is_secret: bool = False,
        mount_as_file: bool = False,
        build_time: bool = False,
        actor: str = "developer",
        role: str = "developer",
    ) -> dict:
        clean_env = str(env or "").strip()
        clean_app = str(app or "").strip()
        self._validate_set_args(scope, clean_env, clean_app, is_secret, mount_as_file, build_time)
        _validate_key(key)
        self._check_write_rbac(role=role, env=clean_env)

        # Store only digest for secrets so plaintext is never returned on reads
        stored_secret_sha256 = hashlib.sha256(str(value).encode("utf-8")).hexdigest() if is_secret else None
        entry = {
            "scope": scope,
            "env": clean_env if scope != "project" else "",
            "app": clean_app if scope == "application" else "",
            "key": key,
            "is_secret": is_secret,
            "value": None if is_secret else str(value),
            "secret_sha256": stored_secret_sha256,
            "mount_as_file": mount_as_file,
            "build_time": build_time,
            "updated_at": _now_iso(),
            "updated_by": actor,
        }
        self._entries[(scope, entry["env"], entry["app"], key)] = entry
        self.audit_log.append(
            {
                "timestamp": entry["updated_at"],
                "actor": actor,
                "role": role,
                "action": "config.set",
                "scope": scope,
                "env": entry["env"],
                "app": entry["app"],
                "key": key,
                "is_secret": is_secret,
            }
        )
        return {k: v for k, v in entry.items() if k != "value"} if is_secret else dict(entry)

    def unset_value(
        self,
        *,
        scope: str,
        key: str,
        env: str = "",
        app: str = "",
        actor: str = "developer",
        role: str = "developer",
    ) -> bool:
        if scope not in SCOPES:
            raise TeamConfigError(f"Invalid scope {scope!r}; expected {SCOPES}")
        clean_env = str(env or "").strip()
        clean_app = str(app or "").strip()
        self._check_write_rbac(role=role, env=clean_env)
        lookup = (scope, clean_env if scope != "project" else "", clean_app if scope == "application" else "", key)
        existed = lookup in self._entries
        if existed:
            del self._entries[lookup]
            self.audit_log.append(
                {
                    "timestamp": _now_iso(),
                    "actor": actor,
                    "role": role,
                    "action": "config.unset",
                    "scope": scope,
                    "env": lookup[1],
                    "app": lookup[2],
                    "key": key,
                }
            )
        return existed

    @staticmethod
    def _format_effective_entry(key: str, sc: str, entry: dict, *, clean_env: str, role: str) -> dict:
        if entry["is_secret"] and clean_env.lower() == "prod" and role in ("developer", "viewer"):
            return {
                "key": key,
                "value": MASKED_VALUE,
                "is_secret": True,
                "scope": sc,
                "mount_as_file": entry["mount_as_file"],
                "redacted_for_role": True,
            }
        return {
            "key": key,
            "value": MASKED_VALUE if entry["is_secret"] else entry["value"],
            "is_secret": entry["is_secret"],
            "scope": sc,
            "mount_as_file": entry["mount_as_file"],
        }

    def _compute_effective_checksum(self, resolved: dict[str, dict], clean_env: str, clean_app: str) -> str:
        fingerprint_input = []
        for key in sorted(resolved):
            winner_scope = resolved[key]["scope"]
            w_env = "" if winner_scope == "project" else clean_env
            w_app = clean_app if winner_scope == "application" else ""
            raw_entry = self._entries[(winner_scope, w_env, w_app, key)]
            fingerprint_input.append((key, raw_entry["secret_sha256"] if raw_entry["is_secret"] else raw_entry["value"]))
        return hashlib.sha256(json.dumps(fingerprint_input).encode("utf-8")).hexdigest()[:16]

    def list_effective(
        self,
        *,
        env: str,
        app: str,
        actor: str = "developer",
        role: str = "developer",
        include_build_only: bool = False,
    ) -> dict:
        """Resolve effective config (`project < environment < application`) with secrets ALWAYS masked."""
        if role not in ("owner", "admin", "developer", "viewer"):
            raise TeamConfigAuthError(f"Role {role!r} cannot view config")
        if not isinstance(include_build_only, bool):
            raise TeamConfigError("include_build_only must be a boolean")
        clean_env = str(env or "").strip()
        clean_app = str(app or "").strip()

        resolved: dict[str, dict] = {}
        for sc, e, a in (("project", "", ""), ("environment", clean_env, ""), ("application", clean_env, clean_app)):
            for (es, ee, ea, key), entry in sorted(self._entries.items()):
                if (es, ee, ea) != (sc, e, a) or (entry["build_time"] and not include_build_only):
                    continue
                resolved[key] = self._format_effective_entry(key, sc, entry, clean_env=clean_env, role=role)

        # Deterministic checksum changes whenever any value or secret digest changes (triggers Reloader)
        checksum = self._compute_effective_checksum(resolved, clean_env, clean_app)

        return {
            "project": self.project,
            "env": clean_env,
            "app": clean_app,
            "reloader_checksum": checksum,
            "entries": resolved,
        }

    @staticmethod
    def _parse_dotenv_lines(dotenv_text: str) -> list[tuple[str, str, bool]]:
        if not isinstance(dotenv_text, str):
            raise TeamConfigError("dotenv_text must be a string")
        parsed_pairs: list[tuple[str, str, bool]] = []
        for raw_line in dotenv_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise TeamConfigError(f"Malformed .env line: {line!r}")
            k, v = line.split("=", 1)
            k = _validate_key(k.strip())
            v = v.strip().strip('"').strip("'")
            parsed_pairs.append((k, v, bool(SECRET_NAME_RE.search(k))))
        return parsed_pairs

    def import_dotenv(
        self,
        dotenv_text: str,
        *,
        scope: str,
        env: str = "",
        app: str = "",
        actor: str = "developer",
        role: str = "developer",
    ) -> dict:
        """Parse and import a .env file atomically, classifying secret-like keys as write-only secrets."""
        parsed_pairs = self._parse_dotenv_lines(dotenv_text)
        # Validate scope & RBAC up front so an invalid import makes zero partial mutations
        if scope not in SCOPES:
            raise TeamConfigError(f"Invalid scope {scope!r}; expected {SCOPES}")
        clean_env = str(env or "").strip()
        clean_app = str(app or "").strip()
        if scope in ("environment", "application") and not clean_env:
            raise TeamConfigError(f"Scope {scope!r} requires env")
        if scope == "application" and not clean_app:
            raise TeamConfigError("Scope 'application' requires app")
        self._check_write_rbac(role=role, env=clean_env)
        imported = []
        for k, v, is_sec in parsed_pairs:
            self.set_value(
                scope=scope, key=k, value=v, env=clean_env, app=clean_app,
                is_secret=is_sec, actor=actor, role=role,
            )
            imported.append({"key": k, "is_secret": is_sec})
        return {"imported_count": len(imported), "items": imported}

    def export_dotenv(self, *, env: str, app: str, actor: str = "developer", role: str = "developer") -> str:
        """Export resolved configuration in .env format with every secret strictly masked."""
        eff = self.list_effective(env=env, app=app, actor=actor, role=role)
        lines = []
        for k in sorted(eff["entries"]):
            val = str(eff["entries"][k]["value"])
            if "\n" in val or "\r" in val:
                val = json.dumps(val)
            lines.append(f"{k}={val}")
        return "\n".join(lines) + ("\n" if lines else "")
