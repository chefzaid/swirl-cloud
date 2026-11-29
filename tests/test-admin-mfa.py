#!/usr/bin/env python3
"""Guards for ./install.sh --admin-mfa, with a stand-in for Keycloak's kcadm.sh:
status counts one-time passwords and passkeys as a second factor and changes
nothing; require adds Configure OTP only to members without one, never to a
member who already has it pending, and never drops another pending required
action; the report says what each member must do."""
import importlib.util
import io
import json
import os
from contextlib import redirect_stdout
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("mfa", ROOT / "scripts/admin-mfa.py")
mfa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mfa)
USERS = {"u1": ("zaid", "", "otp\npassword"), "u2": ("bob", "", "password"), "u3": ("eve", "UPDATE_PASSWORD", "password"),
         "u4": ("ada", "", "webauthn-passwordless"), "u5": ("tom", "CONFIGURE_TOTP", "password")}
KCADM = textwrap.dedent('''\
    #!/usr/bin/env bash
    # Stand-in for kcadm.sh: answers from $FIXTURE, records updates in $UPDATES.
    case "$1 $2" in
      "config credentials") exit 0 ;;
    esac
    if [ "$1" = update ]; then echo "$2 $*" >> "$UPDATES"; exit 0; fi
    python3 - "$FIXTURE" "$@" <<'PY'
    import json, sys
    users = json.load(open(sys.argv[1]))
    args = sys.argv[2:]
    path = args[1]
    fields = args[args.index("--fields") + 1] if "--fields" in args else ""
    if path == "groups":
        print("g1")
    elif path == "groups/g1/members":
        print("\\n".join(users))
    elif path.endswith("/credentials"):
        print(users[path.split("/")[1]][2])
    elif path.startswith("users/"):
        name, actions, _ = users[path.split("/")[1]]
        print(name if fields == "username" else actions)
    PY
    ''')


class AdminMfa(unittest.TestCase):
    def run_script(self, action):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / "kcadm.sh").write_text(KCADM)
        (directory / "kcadm.sh").chmod(0o755)
        (directory / "users.json").write_text(json.dumps(USERS))
        script = mfa.SCRIPT.replace("/opt/keycloak/bin/kcadm.sh", str(directory / "kcadm.sh")).replace('"/tmp/swirl-cloud-admin-mfa', '"' + str(directory) + '/swirl-cloud-admin-mfa')
        env = {**os.environ, "FIXTURE": str(directory / "users.json"), "UPDATES": str(directory / "updates"),
               "KC_BOOTSTRAP_ADMIN_USERNAME": "admin", "KC_BOOTSTRAP_ADMIN_PASSWORD": "x"}
        result = subprocess.run(["sh", "-s", "--", "staff", action], input=script, capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(0, result.returncode, result.stderr)
        updates = (directory / "updates").read_text().splitlines() if (directory / "updates").exists() else []
        return result.stdout.splitlines(), updates

    def test_status_changes_nothing(self):
        lines, updates = self.run_script("status")
        self.assertEqual([], updates)
        self.assertIn("zaid 1 ", lines)
        self.assertIn("ada 1 ", lines, "a passkey counts as a second factor")
        self.assertIn("bob 0 ", lines)

    def test_require_adds_configure_otp_only_where_safe(self):
        lines, updates = self.run_script("require")
        self.assertEqual(["users/u2"], [line.split()[0] for line in updates], "only bob gets the required action")
        self.assertIn('requiredActions=["CONFIGURE_TOTP"]', updates[0])
        self.assertIn("bob 0 CONFIGURE_TOTP", lines)
        self.assertIn("eve 0 OTHER_ACTIONS_PENDING", lines)
        self.assertIn("tom 0 CONFIGURE_TOTP", lines)

    def test_report_wording(self):
        lines, _ = self.run_script("require")
        identity = json.dumps({"data": {"KEYCLOAK_REALM": "staff"}})
        answers = [mock.Mock(stdout=identity, returncode=0), mock.Mock(stdout="\n".join(lines), returncode=0, stderr="")]
        out = io.StringIO()
        with mock.patch.object(mfa.subprocess, "run", side_effect=answers), mock.patch("sys.argv", ["admin-mfa.py", "require"]), \
                redirect_stdout(out):
            self.assertEqual(0, mfa.main())
        text = out.getvalue()
        self.assertIn("zaid: second factor set up", text)
        self.assertIn("bob: must set up a second factor at next sign-in", text)
        self.assertIn("eve: no second factor; other required actions pending", text)


if __name__ == "__main__":
    unittest.main()
