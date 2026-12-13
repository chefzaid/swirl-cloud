#!/usr/bin/env python3
"""IT charter (charte informatique) versioning & evidence helper (TODO §47).

Plans Keycloak `TERMS_AND_CONDITIONS` re-prompting when the acceptable-use
policy version changes and produces auditor-ready acceptance summaries for
the compliance evidence pack.
"""

from __future__ import annotations

import re
from typing import Any

_VERSION_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}(?:-[a-z0-9]+)?$|^v[0-9]+\.[0-9]+(?:\.[0-9]+)?$")


def validate_charter_version(version: str) -> str:
    if not _VERSION_RE.match(version):
        raise ValueError(
            f"Invalid IT charter version {version!r}; use YYYY-MM-DD or vMAJOR.MINOR[.PATCH]"
        )
    return version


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
    if not realm or realm == "master":
        raise ValueError("IT charter version bump applies to a staff/platform realm, not master")

    reprompt: list[dict[str, Any]] = []
    already_current: list[str] = []
    skipped_disabled: list[str] = []

    for user in users:
        username = str(user.get("username") or user.get("id") or "")
        if not user.get("enabled", True):
            skipped_disabled.append(username)
            continue
        attrs = user.get("attributes") or {}
        accepted_ts = (attrs.get("terms_and_conditions") or [""])[0]
        accepted_ver = (attrs.get("it_charter_version") or [""])[0]
        req_actions = list(user.get("requiredActions") or [])

        if accepted_ts and accepted_ver == new_version and "TERMS_AND_CONDITIONS" not in req_actions:
            already_current.append(username)
            continue

        updated_actions = sorted(set(req_actions) | {"TERMS_AND_CONDITIONS"})
        reprompt.append(
            {
                "id": user.get("id", ""),
                "username": username,
                "previousVersion": accepted_ver or None,
                "requiredActions": updated_actions,
                "kcadmArgs": [
                    "update",
                    f"users/{user.get('id', '')}",
                    "-r",
                    realm,
                    "-s",
                    f'requiredActions={updated_actions!r}'.replace("'", '"'),
                ],
            }
        )

    return {
        "realm": realm,
        "targetVersion": new_version,
        "repromptUsers": reprompt,
        "alreadyCurrent": sorted(already_current),
        "skippedDisabled": sorted(skipped_disabled),
        "complianceRatio": (
            round(len(already_current) / (len(already_current) + len(reprompt)), 4)
            if (already_current or reprompt)
            else 1.0
        ),
    }
