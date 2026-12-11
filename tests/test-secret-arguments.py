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
        import importlib.util
        spec = importlib.util.spec_from_file_location("verify_platform", ROOT / "scripts/verify-platform.py")
        verify_platform = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify_platform)
        script = verify_platform.ADMINISTRATORS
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
                             r'|--arg [a-z_]+ "\$[A-Za-z_]*(password|PASSWORD|secret|SECRET|token|TOKEN)'
                             r'|openssl passwd (?!.*-stdin)')
        # Names and public values that only look like secrets.
        allowed = {"--arg secret \"$TLS_SECRET_NAME\"", "--arg secret \"$credential_secret\"", "--arg name \"$SYNC_TOKEN_NAME\"",
                   "--arg encrypted_value \"$encrypted_admin_token\""}
        targets = [
            *sorted((ROOT / "scripts").rglob("*.sh")),
            ROOT / ".gitlab-ci.yml",
            *sorted((ROOT / "ci").glob("*.yml")),
            *sorted((ROOT / ".github/workflows").glob("*.y*ml")),
        ]
        offenders = [f"{path.relative_to(ROOT)}:{number}" for path in targets if path.is_file()
                     for number, line in enumerate(path.read_text().splitlines(), 1)
                     if pattern.search(line) and not any(name in line for name in allowed)]
        self.assertEqual(offenders, [])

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
        self.assertEqual(offenders, [])

    def elk_scripts(self):
        """The probes' and the security bootstrap Job's shell scripts, as rendered."""
        text = (ROOT / "k8s/platform/elk.yaml").read_text().replace("__INTERNAL_DNS_ZONE__", "internal.example.com")
        documents = [d for d in yaml.safe_load_all(text.replace("{{", "").replace("}}", "")) if d]
        statefulset = next(d for d in documents if d["kind"] in ("StatefulSet", "Deployment") and d["metadata"]["name"] == "elasticsearch")
        container = next(c for c in statefulset["spec"]["template"]["spec"]["containers"] if c["name"] == "elasticsearch")
        job = next(d for d in documents if d["kind"] == "Job"
                   and any(c["name"] == "configure-security" for c in d["spec"]["template"]["spec"]["containers"]))
        bootstrap = next(c for c in job["spec"]["template"]["spec"]["containers"] if c["name"] == "configure-security")
        return ([container[probe]["exec"]["command"][2] for probe in ("readinessProbe", "livenessProbe")],
                bootstrap["command"][2])

    def run_with_recording_curl(self, script, shell, **env):
        stub(self.bin, "curl", """\
            args = sys.argv[1:]
            config = open(args[args.index("-K") + 1]).read() if "-K" in args else ""
            headers = "".join(open(a[1:]).read() for a in args if a.startswith("@/dev/fd/"))
            body = sys.stdin.read() if "@-" in args else ""
            with open(os.environ["RECORD"], "a") as log:
                log.write(json.dumps({"args": args, "config": config, "headers": headers, "body": body}) + "\\n")
            if "-w" in args:
                sys.stdout.write("200")
            else:
                sys.stdout.write('{"success":true,"acknowledged":true}')
            """)
        stub(self.bin, "sleep", "")
        self.record.write_text("")
        result = subprocess.run([*shell, "-c", script], env=self.env(**env), capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        return [json.loads(line) for line in self.record.read_text().splitlines()]

    def test_elasticsearch_probes_and_bootstrap_keep_passwords_out_of_arguments(self):
        import shutil
        sys_path = str(ROOT / "scripts/lib")
        import sys
        sys.path.insert(0, sys_path)
        from elastic_shell import ES_CURL
        probes, bootstrap = self.elk_scripts()
        shells = [["busybox", "ash"]] if shutil.which("busybox") else []
        shells.append(["sh"])
        users = {"KIBANA_SYSTEM_PASSWORD": "kibana-" + PASSWORD, "LOGSTASH_WRITER_PASSWORD": "logstash-pass",
                 "ELASTIC_PASSWORD": PASSWORD}
        for shell in shells:
            for probe in probes:
                self.assertIn(ES_CURL.strip(), probe)
                [call] = self.run_with_recording_curl(probe, shell, ELASTIC_PASSWORD=PASSWORD)
                self.assertNotIn("w$0rd", " ".join(call["args"]))
                self.assertIn("_cluster/health", " ".join(call["args"]))
            self.assertIn(ES_CURL.strip(), bootstrap)
            environment = {name: f"value-{name.lower()}" for name in re.findall(r"\$\{?([A-Z][A-Z0-9_]+)", bootstrap)}
            environment.update(users)
            calls = self.run_with_recording_curl(bootstrap, shell, **environment)
            self.assertGreater(len(calls), 10)
            for call in calls:
                joined = " ".join(call["args"])
                for secret in users.values():
                    self.assertNotIn(secret, joined, f"{shell}: a password in {call['args'][:6]}")
                if "kubernetes.default.svc" in joined:
                    # The ServiceAccount token as a header file, not an argument.
                    self.assertNotIn("Bearer", joined)
                    self.assertTrue(call["headers"].startswith("Authorization: Bearer"))
                else:
                    self.assertTrue(call["config"].startswith('user = "elastic:'), call["args"][:6])
            # curl's config unescapes \\ and \\" back to the password.
            config = calls[0]["config"].strip()[len('user = "elastic:'):-1]
            characters, unescaped = iter(config), []
            for character in characters:
                unescaped.append(next(characters) if character == "\\" else character)
            self.assertEqual("".join(unescaped), PASSWORD)
            kibana = next(c for c in calls if "/_security/user/kibana_system/_password" in " ".join(c["args"]))
            self.assertEqual(json.loads(kibana["body"])["password"], "kibana-" + PASSWORD)

    def test_the_sonarqube_bootstrap_sends_its_token_as_a_header_file(self):
        text = (ROOT / "k8s/platform/sonarqube.yaml").read_text().replace("__INTERNAL_DNS_ZONE__", "internal.example.com")
        documents = [d for d in yaml.safe_load_all(text.replace("{{", "").replace("}}", "")) if d]
        script = next(c["command"][2] for d in documents if d["kind"] == "Job"
                      for c in d["spec"]["template"]["spec"]["containers"] if c["name"] == "bootstrap" and "sonar_curl" in c["command"][2])
        calls = self.run_with_recording_curl(script, ["sh"], SONAR_ADMIN_TOKEN="squ_" + PASSWORD)
        self.assertGreaterEqual(len(calls), 3)
        for call in calls:
            self.assertNotIn("squ_", " ".join(call["args"]))
            self.assertEqual(call["headers"], f"Authorization: Bearer squ_{PASSWORD}\n")

    def test_every_job_signing_in_with_curl_as_keeps_the_password_off_its_arguments(self):
        import shutil
        import sys
        sys.path.insert(0, str(ROOT / "scripts/lib"))
        from elastic_shell import CURL_AS
        shell = ["busybox", "ash"] if shutil.which("busybox") else ["sh"]
        checked = 0
        for path in sorted((ROOT / "k8s/platform").glob("*.yaml")):
            text = path.read_text().replace("__INTERNAL_DNS_ZONE__", "internal.example.com").replace("__PUBLIC_DOMAIN__", "example.com")
            for document in yaml.safe_load_all(text.replace("{{", "").replace("}}", "")):
                if not isinstance(document, dict):
                    continue
                spec = document.get("spec") or {}
                spec = (spec.get("jobTemplate") or {}).get("spec", spec)
                pod = ((spec.get("template") or {}).get("spec")) or {}
                for container in pod.get("containers", []) + pod.get("initContainers", []):
                    command = container.get("command") or []
                    script = command[2] if len(command) == 3 and command[:2] == ["sh", "-c"] else ""
                    if "curl_as()" not in script:
                        continue
                    with self.subTest(f"{path.name}: {document['metadata']['name']}/{container['name']}"):
                        self.assertIn(CURL_AS.strip(), script)
                        secrets = {name: f"{name.lower()}-{PASSWORD}" for name in re.findall(r'curl_as "\$\{[A-Z_]+\}" "\$\{([A-Z_]+)\}"', script)}
                        users = {name: name.lower() for name in re.findall(r'curl_as "\$\{([A-Z_]+)\}"', script)}
                        calls = self.run_with_recording_curl(script, shell, **secrets, **users)
                        signed = [call for call in calls if call["config"]]
                        self.assertTrue(signed)
                        for call in calls:
                            for secret in secrets.values():
                                self.assertNotIn(secret, " ".join(call["args"]))
                        checked += 1
        self.assertGreaterEqual(checked, 5)

    def test_no_psql_variable_sed_or_vault_field_carries_a_secret_argument(self):
        """psql reads passwords with \\getenv, the runner token is substituted by the
        shell, and Vault's OIDC client secret goes as JSON on standard input."""
        patterns = {"a psql --set password": re.compile(r'--set=[a-z_]*(password|secret|token)='),
                    "a sed substitution of a secret": re.compile(r'\bsed [^\n]*\$\{?[A-Z_]*(TOKEN|PASSWORD|SECRET)'),
                    "a Vault field holding a secret": re.compile(r'(client_secret|password|token)="\$[a-z_]*(secret|password|token)" \\$')}
        paths = [*(ROOT / "scripts").rglob("*.sh"), *(ROOT / "k8s").rglob("*.yaml"), *(ROOT / "k8s/files").rglob("*.sh")]
        offenders = [f"{path.relative_to(ROOT)}:{number} ({name})" for path in sorted(set(paths)) if "charts" not in path.parts
                     for number, line in enumerate(path.read_text().splitlines(), 1)
                     for name, pattern in patterns.items() if pattern.search(line)]
        self.assertEqual(offenders, [])

    def test_no_kcadm_sign_in_passes_a_password_argument(self):
        offenders = []
        for path in sorted([*(ROOT / "scripts").rglob("*"), *(ROOT / "k8s").rglob("*.yaml"), *(ROOT / "k8s/files").rglob("*")]):
            if not path.is_file() or path.suffix not in (".py", ".sh", ".yaml", ".mjs", ""):
                continue
            text = path.read_text(errors="replace")
            for match in re.finditer(r"config credentials[^\n]*(?:\\\n[^\n]*)*", text):
                if "--password" in match[0]:
                    offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
