#!/usr/bin/env python3
"""Guards for scripts/install-inputs.py, the installer's entry to its input file:
`names` lists every input, `check` reports every problem and exits 1, `pairs`
emits NUL-separated name/value pairs with secret file references resolved and
only schema inputs, secrets merge from standard input, and a wrong call prints
the usage and exits 2."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import install_inputs  # noqa: E402

PASSWORD = "Tq9#vLm2!xRw-K4"
VALID = {"ORGANIZATION_NAME": "Example Co", "PLATFORM_DOMAIN": "example.com", "SERVER_EXPOSURE": "local",
         "GITOPS_REPOSITORY_URL": "https://github.com/example/swirl-cloud.git",
         "KEYCLOAK_SSO_BOOTSTRAP_USERNAME": "platform-admin", "KEYCLOAK_SSO_BOOTSTRAP_PASSWORD": PASSWORD}


def cli(*args, stdin=None):
    return subprocess.run([sys.executable, "-B", str(ROOT / "scripts/install-inputs.py"), *args], input=stdin,
                          capture_output=True, timeout=60)


class InstallInputsCli(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def write(self, values):
        path = self.dir / "inputs.env"
        install_inputs.write(path, values)
        return path

    def test_names(self):
        names = cli("names").stdout.decode().split()
        self.assertIn("PLATFORM_DOMAIN", names)
        self.assertIn("KEYCLOAK_SSO_BOOTSTRAP_PASSWORD", names)
        self.assertIn("GITHUB_OWNER", names, "legacy aliases are listed so the file replaces them")

    def test_check(self):
        self.assertEqual(0, cli("check", str(self.write(VALID))).returncode)
        broken = cli("check", str(self.write({**VALID, "PLATFORM_DOMAIN": "not a domain", "SERVER_EXPOSURE": "sideways"})))
        self.assertEqual(1, broken.returncode)
        problems = broken.stdout.decode().splitlines()
        self.assertGreaterEqual(len(problems), 2, "every problem is reported, not only the first")

    def test_pairs_resolve_secret_files_and_keep_schema_inputs(self):
        secret = self.dir / "password"
        secret.write_text(PASSWORD + "\n")
        secret.chmod(0o600)
        values = {key: value for key, value in VALID.items() if key != "KEYCLOAK_SSO_BOOTSTRAP_PASSWORD"}
        path = self.write({**values, "KEYCLOAK_SSO_BOOTSTRAP_PASSWORD_FILE": str(secret)})
        output = cli("pairs", str(path)).stdout
        fields = output.split(b"\0")[:-1]
        pairs = dict(zip(fields[0::2], fields[1::2]))
        self.assertEqual(PASSWORD.encode(), pairs[b"KEYCLOAK_SSO_BOOTSTRAP_PASSWORD"])
        self.assertEqual(b"example.com", pairs[b"PLATFORM_DOMAIN"])
        self.assertNotIn(b"KEYCLOAK_SSO_BOOTSTRAP_PASSWORD_FILE", pairs)

    def test_secrets_from_standard_input(self):
        values = {key: value for key, value in VALID.items() if key != "KEYCLOAK_SSO_BOOTSTRAP_PASSWORD"}
        path = self.write(values)
        stdin = f"KEYCLOAK_SSO_BOOTSTRAP_PASSWORD={PASSWORD}\n".encode()
        self.assertEqual(0, cli("check", str(path), "--secrets-stdin", stdin=stdin).returncode)
        pairs = cli("pairs", str(path), "--secrets-stdin", stdin=stdin).stdout
        self.assertIn(b"KEYCLOAK_SSO_BOOTSTRAP_PASSWORD\0" + PASSWORD.encode() + b"\0", pairs)

    def test_usage(self):
        for args in ((), ("check",), ("pairs", "a", "b"), ("delete", "x")):
            with self.subTest(args):
                result = cli(*args)
                self.assertEqual(2, result.returncode)
                self.assertIn(b"Validate or import", result.stderr)


if __name__ == "__main__":
    unittest.main()
