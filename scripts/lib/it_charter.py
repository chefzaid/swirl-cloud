#!/usr/bin/env python3
"""IT charter (charte informatique) versioning & evidence helper (TODO §47).

Plans Keycloak `TERMS_AND_CONDITIONS` re-prompting when the acceptable-use
policy version changes and produces auditor-ready acceptance summaries for
the compliance evidence pack.
"""

from __future__ import annotations

import json
import re
from typing import Any

_VERSION_RE = re.compile(r"^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}(?:-[a-z0-9]+)?|v[0-9]+\.[0-9]+(?:\.[0-9]+)?)\Z")
_REALM_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\Z")
_USER_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\Z")
# Automated synthetic probe accounts must never receive interactive TERMS_AND_CONDITIONS prompts.
SERVICE_ACCOUNTS = frozenset({"signin-probe"})


def validate_charter_version(version: str) -> str:
    if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
        raise ValueError(
            f"Invalid IT charter version {version!r}; use YYYY-MM-DD or vMAJOR.MINOR[.PATCH]"
        )
    return version


def _plan_user_charter_action(
    user: dict[str, Any],
    realm: str,
    new_version: str,
) -> tuple[str, Any]:
    username = str(user.get("username") or user.get("id") or "")
    if user.get("enabled", True) is False:
        return "disabled", username
    if username in SERVICE_ACCOUNTS:
        return "service", username
    attrs = user.get("attributes") or {}
    accepted_ts = (attrs.get("terms_and_conditions") or [""])[0]
    accepted_ver = (attrs.get("it_charter_version") or [""])[0]
    raw_req_actions = user.get("requiredActions")
    if raw_req_actions is not None and (
        isinstance(raw_req_actions, (str, bytes)) or not isinstance(raw_req_actions, (list, tuple, set))
    ):
        raise ValueError(f"User {username!r} requiredActions must be a list of strings")
    req_actions = [str(a) for a in (raw_req_actions or [])]

    if accepted_ts and accepted_ver == new_version and "TERMS_AND_CONDITIONS" not in req_actions:
        return "current", username

    user_id = str(user.get("id") or "")
    if not _USER_ID_RE.fullmatch(user_id):
        raise ValueError(f"Invalid Keycloak user id {user_id!r} for user {username!r}")

    updated_actions = sorted(set(req_actions) | {"TERMS_AND_CONDITIONS"})
    return "reprompt", {
        "id": user_id,
        "username": username,
        "previousVersion": accepted_ver or None,
        "requiredActions": updated_actions,
        "kcadmArgs": [
            "update",
            f"users/{user_id}",
            "-r",
            realm,
            "-s",
            f"requiredActions={json.dumps(updated_actions)}",
        ],
    }


def plan_charter_version_bump(
    *,
    realm: str,
    new_version: str,
    users: list[dict[str, Any]],
) -> dict[str, Any]:
    """Return the exact accounts that must re-accept `TERMS_AND_CONDITIONS`.

    Disabled accounts are skipped. Active accounts whose `it_charter_version`
    attribute differs from `new_version` (or which have no recorded
    `terms_and_conditions` acceptance timestamp) receive the
    `TERMS_AND_CONDITIONS` required action so Keycloak blocks portal entry
    until they accept the updated charter.
    """
    validate_charter_version(new_version)
    if not isinstance(realm, str) or not _REALM_RE.fullmatch(realm) or realm == "master":
        raise ValueError("IT charter version bump applies to a valid staff/platform realm, not master")

    buckets: dict[str, list[Any]] = {"reprompt": [], "current": [], "disabled": [], "service": []}
    for user in users:
        bucket, item = _plan_user_charter_action(user, realm, new_version)
        buckets[bucket].append(item)

    reprompt = buckets["reprompt"]
    already_current = buckets["current"]
    return {
        "realm": realm,
        "targetVersion": new_version,
        "repromptUsers": reprompt,
        "alreadyCurrent": sorted(already_current),
        "skippedDisabled": sorted(buckets["disabled"]),
        "skippedServiceAccounts": sorted(buckets["service"]),
        "complianceRatio": (
            round(len(already_current) / (len(already_current) + len(reprompt)), 4)
            if (already_current or reprompt)
            else 1.0
        ),
    }
