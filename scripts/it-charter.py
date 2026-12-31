#!/usr/bin/env python3
"""IT charter (charte informatique) acceptance status and version bump (TODO §47).

  it-charter.py status [--format text|json]
  it-charter.py bump --version YYYY-MM-DD [--apply] [--format text|json]

Reads active accounts in the platform Keycloak realm (`swirl-cloud-identity`)
and either prints who accepted `TERMS_AND_CONDITIONS` or plans/applies a
charter version bump that assigns `TERMS_AND_CONDITIONS` to every active
account whose recorded `it_charter_version` differs (preserving existing
required actions). Dry-run by default; pass `--apply` to mutate Keycloak.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
from it_charter import SERVICE_ACCOUNTS, plan_charter_version_bump, validate_charter_version  # noqa: E402
from keycloak_admin import kcadm_script  # noqa: E402

REALM_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\Z")
REQUEST_TIMEOUT = "--request-timeout=60s"

FETCH_USERS_SCRIPT = kcadm_script(r'''
$kc get users -r "$1" --config "$cfg" -q briefRepresentation=false -q max=10000
''')

APPLY_ACTIONS_SCRIPT = kcadm_script(r'''
realm="$1"
while IFS=$'\t' read -r uid actions; do
  [ -n "$uid" ] || continue
  $kc update "users/$uid" -r "$realm" --config "$cfg" -s "requiredActions=$actions" >/dev/null
done
''')


def run(*command: str, stdin: str | None = None) -> str:
    kw: dict = {"capture_output": True, "text": True, "timeout": 120}
    if stdin is not None:
        kw["input"] = stdin
    else:
        kw["stdin"] = subprocess.DEVNULL
    try:
        result = subprocess.run(command, **kw)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"command failed or timed out: {exc}") from None
    if result.returncode:
        raise RuntimeError((result.stderr.strip() or result.stdout.strip() or "command failed").splitlines()[-1][:300])
    return result.stdout


def platform_realm() -> str:
    raw = run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "get", "configmap", "swirl-cloud-identity", "-o", "json")
    try:
        realm = json.loads(raw)["data"]["KEYCLOAK_REALM"]
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise RuntimeError(f"Malformed swirl-cloud-identity ConfigMap: {exc}") from None
    if not isinstance(realm, str) or not REALM_RE.fullmatch(realm):
        raise ValueError(f"Invalid platform realm: {realm!r}")
    return realm


def fetch_realm_users(realm: str) -> list[dict]:
    out = run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "exec", "-i", "deploy/keycloak", "--",
              "sh", "-s", "--", realm, stdin=FETCH_USERS_SCRIPT)
    start = out.find("[")
    if start < 0:
        raise RuntimeError("Keycloak returned no user list")
    try:
        users = json.loads(out[start:])
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Keycloak returned invalid JSON: {exc}") from None
    if not isinstance(users, list):
        raise RuntimeError("Keycloak returned non-list user payload")
    return users


def apply_reprompts(realm: str, reprompts: list[dict]) -> int:
    if not reprompts:
        return 0
    payload = "\n".join(f"{u['id']}\t{json.dumps(u['requiredActions'])}" for u in reprompts) + "\n"
    run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "exec", "-i", "deploy/keycloak", "--",
        "sh", "-c", APPLY_ACTIONS_SCRIPT, "it-charter", realm, stdin=payload)
    return len(reprompts)


def summarize_status(realm: str, users: list[dict]) -> dict:
    rows = []
    accepted = 0
    pending = 0
    for user in sorted(users, key=lambda u: str(u.get("username") or "")):
        if user.get("enabled", True) is False or str(user.get("username") or "") in SERVICE_ACCOUNTS:
            continue
        attrs = user.get("attributes") or {}
        accepted_ts = (attrs.get("terms_and_conditions") or [""])[0]
        version = (attrs.get("it_charter_version") or [""])[0]
        req_actions = [str(a) for a in (user.get("requiredActions") or [])]
        is_pending = (not accepted_ts) or ("TERMS_AND_CONDITIONS" in req_actions)
        if is_pending:
            pending += 1
        else:
            accepted += 1
        rows.append({
            "username": str(user.get("username") or ""),
            "accepted": not is_pending,
            "acceptedAt": accepted_ts or None,
            "version": version or None,
            "pendingRequiredAction": "TERMS_AND_CONDITIONS" in req_actions,
        })
    return {"realm": realm, "accepted": accepted, "pending": pending, "users": rows}


def _print_charter_status(realm: str, summary: dict, fmt: str) -> None:
    if fmt == "json":
        print(json.dumps(summary, indent=2))
        return
    print(f"IT charter status for realm '{realm}': {summary['accepted']} accepted, {summary['pending']} pending.")
    for u in summary["users"]:
        state = "accepted" if u["accepted"] else "pending TERMS_AND_CONDITIONS"
        ver = f" (version {u['version']})" if u["version"] else ""
        print(f"  {u['username']:24}  {state}{ver}")


def _print_charter_bump_plan(realm: str, plan: dict, *, apply: bool, fmt: str) -> None:
    if fmt == "json":
        print(json.dumps(plan, indent=2))
        return
    mode = "Applied" if apply else "Dry-run plan"
    print(
        f"{mode} for realm '{realm}' -> charter version {plan['targetVersion']}: "
        f"{len(plan['repromptUsers'])} account(s) to re-prompt, "
        f"{len(plan['alreadyCurrent'])} already current, "
        f"{len(plan['skippedDisabled'])} disabled skipped."
    )
    for u in plan["repromptUsers"]:
        print(f"  {u['username']:24}  previous={u['previousVersion'] or 'none'} -> requiredActions={u['requiredActions']}")
    if not apply and plan["repromptUsers"]:
        print("Re-run with --apply to assign TERMS_AND_CONDITIONS in Keycloak.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="action", required=True)

    p_status = sub.add_parser("status", help="Show IT charter acceptance status for active accounts")
    p_status.add_argument("--realm", help="Keycloak realm (defaults to platform realm)")
    p_status.add_argument("--format", choices=("text", "json"), default="text")

    p_bump = sub.add_parser("bump", help="Plan or apply a charter version bump requiring re-acceptance")
    p_bump.add_argument("--version", required=True, help="New charter version (YYYY-MM-DD or vMAJOR.MINOR[.PATCH])")
    p_bump.add_argument("--realm", help="Keycloak realm (defaults to platform realm)")
    p_bump.add_argument("--apply", action="store_true", help="Apply TERMS_AND_CONDITIONS required action in Keycloak")
    p_bump.add_argument("--format", choices=("text", "json"), default="text")

    args = parser.parse_args(argv)
    try:
        realm = args.realm or platform_realm()
        if not REALM_RE.fullmatch(realm):
            raise ValueError(f"Invalid Keycloak realm: {realm!r}")

        if args.action == "status":
            _print_charter_status(realm, summarize_status(realm, fetch_realm_users(realm)), args.format)
            return 0

        validate_charter_version(args.version)
        users = fetch_realm_users(realm)
        plan = plan_charter_version_bump(realm=realm, new_version=args.version, users=users)
        plan["applied"] = args.apply
        plan["updatedCount"] = apply_reprompts(realm, plan["repromptUsers"]) if args.apply else 0
    except (ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    _print_charter_bump_plan(realm, plan, apply=args.apply, fmt=args.format)
    return 0


if __name__ == "__main__":
    sys.exit(main())
