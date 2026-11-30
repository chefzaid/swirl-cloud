#!/usr/bin/env python3
"""Passwords never ride in a process's arguments, which every user of the server
can read in its process list (containers included). The commands that run
inside the pods are executed here with stub tools: Keycloak's kcadm gets the
bootstrap password from KC_CLI_PASSWORD, mongodump from a YAML config on a pipe
for the length of the dump, and the MongoDB password rotation signs in from its
script; each stub checks it received the exact password, quotes and backslashes
included. Vault writes carry their values as JSON or one value on standard input.
Static sweeps refuse the patterns anywhere in the scripts."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import textwrap
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "p'a\"ss\\w$0rd `x`"


def shell_word(source):
    """The value of one shell word as written in a script (quotes and all)."""
    return subprocess.run(["bash", "-c", "printf %s " + source], capture_output=True, text=True, check=True).stdout


def stub(directory, name, body):
    path = directory / name
    path.write_text("#!/usr/bin/env python3\nimport json, os, sys\n" + textwrap.dedent(body))
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


class SecretArguments(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        self.record = self.directory / "record.json"

    def env(self, **extra):
        return dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", RECORD=str(self.record), **extra)

    def test_mongodump_reads_the_password_from_a_config_pipe(self):
        source = (ROOT / "scripts/backup-k3s.sh").read_text()
        word = re.search(r"deployment/mongodb -- sh -ceu ('.*?')\s*> \"\$staging_dir/application-data/mongodb", source, re.S)[1]
        stub(self.bin, "mongodump", """\
            config = next(a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--config="))
            json.dump({"args": sys.argv[1:], "config": open(config).read()}, open(os.environ["RECORD"], "w"))
            sys.stdout.write("ARCHIVE")
            """)
        result = subprocess.run(["sh", "-ceu", shell_word(word)], input=f"root\n{PASSWORD}\n", env=self.env(),
                                capture_output=True, text=True, timeout=30)
        self.assertEqual((result.returncode, result.stdout), (0, "ARCHIVE"), result.stderr)
        record = json.loads(self.record.read_text())
        self.assertNotIn(PASSWORD, " ".join(record["args"]))
        self.assertTrue(all("w$0rd" not in a for a in record["args"]))
        self.assertEqual(yaml.safe_load(record["config"]), {"password": PASSWORD})
        self.assertIn("--username", record["args"])

    def test_the_mongodb_rotation_signs_in_from_its_script(self):
        source = (ROOT / "scripts/rotate-local-admin-passwords.sh").read_text()
        block = re.search(r"deployment/mongodb -- sh -ec ('.*?') sh ('.*?')\n  vault_store", source, re.S)
        stub(self.bin, "mongosh", """\
            json.dump({"args": sys.argv[1:], "current": os.environ.get("CURRENT_PASSWORD"),
                       "new": os.environ.get("NEW_PASSWORD")}, open(os.environ["RECORD"], "w"))
            """)
        evaluation = shell_word(block[2])
        result = subprocess.run(["sh", "-ec", shell_word(block[1]), "sh", evaluation], input=f"{PASSWORD}\nnew-{PASSWORD}\n",
                                env=self.env(MONGO_INITDB_ROOT_USERNAME="admin"), capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads(self.record.read_text())
        self.assertTrue(all("w$0rd" not in a for a in record["args"]), record["args"])
        self.assertNotIn("--password", record["args"])
        self.assertEqual((record["current"], record["new"]), (PASSWORD, "new-" + PASSWORD))
        self.assertIn("admin.auth(process.env.MONGO_INITDB_ROOT_USERNAME, process.env.CURRENT_PASSWORD)", evaluation)
        self.assertIn("changeUserPassword(process.env.MONGO_INITDB_ROOT_USERNAME, process.env.NEW_PASSWORD)", evaluation)

    def test_kcadm_gets_the_bootstrap_password_from_its_environment(self):
        source = (ROOT / "scripts/verify-platform.py").read_text()
        script = re.search(r"^ADMINISTRATORS = r'''(.*?)'''", source, re.S | re.M)[1]
        kcadm = self.bin / "kcadm.sh"
        stub(self.bin, "kcadm.sh", """\
            with open(os.environ["RECORD"], "a") as log:
                log.write(json.dumps({"args": sys.argv[1:], "password": os.environ.get("KC_CLI_PASSWORD")}) + "\\n")
            if sys.argv[1:3] == ["get", "groups"]:
                print("group-id")
            """)
        result = subprocess.run(["sh", "-c", script.replace("/opt/keycloak/bin/kcadm.sh", str(kcadm))], input="staff\n",
                                env=self.env(KC_BOOTSTRAP_ADMIN_USERNAME="admin", KC_BOOTSTRAP_ADMIN_PASSWORD=PASSWORD),
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = [json.loads(line) for line in self.record.read_text().splitlines()]
        login = next(call for call in calls if call["args"][:2] == ["config", "credentials"])
        self.assertEqual(login["password"], PASSWORD)
        for call in calls:
            self.assertTrue(all("w$0rd" not in a for a in call["args"]), call["args"])
        # Only the sign-in carries it; later calls use the saved session.
        self.assertTrue(all(call["password"] is None for call in calls if call is not login))

    def test_host_scripts_keep_credentials_out_of_curl_and_jq_arguments(self):
        pattern = re.compile(r'--user "[A-Za-z_]+:\$|--header "(Authorization: (Bearer|Basic) |PRIVATE-TOKEN: )\$'
                             r'|--arg [a-z_]+ "\$[A-Za-z_]*(password|PASSWORD|secret|SECRET|token|TOKEN)')
        # Names and public values that only look like secrets.
        allowed = {"--arg secret \"$TLS_SECRET_NAME\"", "--arg secret \"$credential_secret\"", "--arg name \"$SYNC_TOKEN_NAME\"",
                   "--arg encrypted_value \"$encrypted_admin_token\""}
        offenders = [f"{path.name}:{number}" for path in sorted((ROOT / "scripts").rglob("*.sh"))
                     for number, line in enumerate(path.read_text().splitlines(), 1)
                     if pattern.search(line) and not any(name in line for name in allowed)]
        self.assertEqual([], offenders)

    def test_vault_writes_carry_their_values_on_stdin(self):
        source = (ROOT / "scripts/configure-vault.sh").read_text()
        functions = "".join(re.search(rf"^{name}\(\) {{\n.*?^}}\n", source, re.S | re.M)[0]
                            for name in ("vault_stdin_auth", "json_string", "vault_kv_write"))
        stub(self.bin, "kubectl", """\
            json.dump({"args": sys.argv[1:], "stdin": sys.stdin.read()}, open(os.environ["RECORD"], "w"))
            """)
        values = {"plain": "abc", "quoted": PASSWORD, "json": '{"realm": "x", "list": [1, 2]}', "tab": "a\tb", "empty": ""}
        script = ('error() { echo "$*" >&2; exit 1; }\nNAMESPACE=infra VAULT_POD=vault-0 VAULT_ADDR=http://127.0.0.1:8200\n'
                  + functions + 'vault_kv_write root-token put secret/infra/test "$@"\n')
        arguments = [item for pair in values.items() for item in pair]
        result = subprocess.run(["bash", "-c", script, "bash", *arguments], env=self.env(), capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads(self.record.read_text())
        joined = " ".join(record["args"])
        for value in values.values():
            if value:
                self.assertNotIn(value, joined)
        self.assertEqual(record["args"][-3:], ["kv", "put", "secret/infra/test"])
        self.assertTrue(any('exec vault "$@" -' in argument for argument in record["args"]))
        token, body = record["stdin"].split("\n", 1)
        self.assertEqual(token, "root-token")
        self.assertEqual(json.loads(body), values)
        bad = subprocess.run(["bash", "-c", script, "bash", "key", "line\x01feed"], env=self.env(), capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0)

    def test_no_vault_write_or_form_field_carries_a_value_argument(self):
        patterns = {"vault_cmd_auth kv put/patch with values": re.compile(r'vault_cmd_auth "\$[a-z_]+" kv (put|patch)'),
                    "in-pod vault kv put/patch with a value": re.compile(r'vault kv (put|patch) [^|\n]*[a-z_]+="?\$'),
                    "a secret form field": re.compile(r'--form-string "(value|token|password)=\$')}
        offenders = []
        for path in sorted([*(ROOT / "scripts").rglob("*.sh"), *(ROOT / "scripts").rglob("*.py")]):
            for number, line in enumerate(path.read_text().splitlines(), 1):
                offenders += [f"{path.name}:{number} ({name})" for name, pattern in patterns.items() if pattern.search(line)]
        self.assertEqual([], offenders)

    def test_no_kcadm_sign_in_passes_a_password_argument(self):
        offenders = []
        for path in sorted([*(ROOT / "scripts").rglob("*"), *(ROOT / "k8s").rglob("*.yaml"), *(ROOT / "k8s/files").rglob("*")]):
            if not path.is_file() or path.suffix not in (".py", ".sh", ".yaml", ".mjs", ""):
                continue
            text = path.read_text(errors="replace")
            for match in re.finditer(r"config credentials[^\n]*(?:\\\n[^\n]*)*", text):
                if "--password" in match[0]:
                    offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual([], offenders)


if __name__ == "__main__":
    unittest.main()
