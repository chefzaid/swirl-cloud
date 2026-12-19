#!/usr/bin/env python3
"""Second factor for platform administrators: optional by default.

  admin-mfa.py status     which platform-admins members have a one-time-password authenticator or a passkey
  admin-mfa.py require    ask every member without one to set it up at their next sign-in

Any user can add an authenticator app in the Keycloak account console
(Account security -> Signing in); from then on Keycloak's browser flow asks for
a code at every sign-in. `require` adds Keycloak's "Configure OTP" required
action to members who have none, so enrolment happens at their next sign-in; it
does not change the sign-in flow, and members who already use a second factor
are unaffected. A security key or passkey (Keycloak's WebAuthn credentials)
counts as a second factor too. Run it again after adding administrators.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
from keycloak_admin import kcadm_script  # noqa: E402

SCRIPT = kcadm_script(r'''
group=$($kc get groups -r "$1" --config "$cfg" -q search=platform-admins -q exact=true --fields id --format csv --noquotes | head -n 1)
[ -n "$group" ] || exit 0
for user in $($kc get "groups/$group/members" -r "$1" --config "$cfg" -q max=10000 --fields id --format csv --noquotes); do
  name=$($kc get "users/$user" -r "$1" --config "$cfg" --fields username --format csv --noquotes)
  actions=$($kc get "users/$user" -r "$1" --config "$cfg" --fields requiredActions --format csv --noquotes)
  otp=$($kc get "users/$user/credentials" -r "$1" --config "$cfg" --fields type --format csv --noquotes | grep -cxE 'otp|webauthn|webauthn-passwordless' || true)
  if [ "$2" = require ] && [ "$otp" = 0 ] && ! echo "$actions" | grep -q CONFIGURE_TOTP; then
    # Only set it when no other required action is pending, so none is dropped.
    if echo "$actions" | grep -q '[A-Za-z]'; then
      actions="OTHER_ACTIONS_PENDING"
    else
      $kc update "users/$user" -r "$1" --config "$cfg" -s 'requiredActions=["CONFIGURE_TOTP"]' >/dev/null
      actions=CONFIGURE_TOTP
    fi
  fi
  echo "$name $otp $actions"
done
''')


def second_factor_state(otp, pending):
    if otp != "0":
        return "second factor set up"
    if "CONFIGURE_TOTP" in pending:
        return "must set up a second factor at next sign-in"
    if "OTHER_ACTIONS" in pending:
        return "no second factor; other required actions pending, add Configure OTP in the console"
    return "no second factor"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("status", "require"))
    args = parser.parse_args()
    identity = json.loads(subprocess.run(["kubectl", "-n", "infra", "get", "configmap", "swirl-cloud-identity", "-o", "json"],
                                         capture_output=True, text=True, check=True, stdin=subprocess.DEVNULL, timeout=30).stdout)["data"]
    realm = identity["KEYCLOAK_REALM"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", realm):
        raise SystemExit(f"Invalid Keycloak realm: {realm!r}")
    result = subprocess.run(["kubectl", "--request-timeout=120s", "-n", "infra", "exec", "-i", "deploy/keycloak", "--", "sh", "-s",
                             "--", realm, args.action], input=SCRIPT, capture_output=True, text=True, timeout=300)
    if result.returncode:
        raise SystemExit(result.stderr.strip() or "Keycloak query failed")
    print(f"platform-admins in realm {realm}:")
    for line in result.stdout.splitlines():
        name, otp, *actions = line.split(" ", 2) + [""]
        print(f"  {name}: {second_factor_state(otp, ' '.join(actions))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
