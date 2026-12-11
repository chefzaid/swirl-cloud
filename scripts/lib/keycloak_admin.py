"""Shared Keycloak kcadm.sh session prelude for in-pod administration scripts.

Creates a private temporary session config with umask 077 and mktemp, cleans it
up on EXIT/HUP/INT/TERM, and passes KC_BOOTSTRAP_ADMIN_PASSWORD only through
KC_CLI_PASSWORD (never in process arguments).
"""

KCADM_LOGIN = r'''
set -eu
umask 077
kc=/opt/keycloak/bin/kcadm.sh
cfg="$(mktemp "${TMPDIR:-/tmp}/swirl-cloud-kcadm.XXXXXX")"
trap 'rm -f -- "$cfg"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# The password reaches kcadm through its environment, not its arguments.
KC_CLI_PASSWORD="$KC_BOOTSTRAP_ADMIN_PASSWORD" "$kc" config credentials --config "$cfg" --server http://localhost:8080/auth --realm master \
  --user "$KC_BOOTSTRAP_ADMIN_USERNAME" >/dev/null 2>&1
'''


def kcadm_script(body):
    """Return a POSIX sh script that signs into Keycloak with kcadm and runs body.

    Inside body, $kc is the kcadm.sh path and $cfg is the private session config.
    """
    return KCADM_LOGIN + body.lstrip("\n")
