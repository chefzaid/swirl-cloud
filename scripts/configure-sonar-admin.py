#!/usr/bin/env python3
"""Ensure SonarQube's automation token, Vault secret/infra/sonarqube admin_token.

A new SonarQube starts with admin/admin, and nothing else creates the token that
its SSO bootstrap Job and namespace discovery use. Keep a token that still signs in
as admin; otherwise set the admin password to Vault's admin_password (generated and
stored first when missing), generate a user token and store it. Secrets reach
kubectl and Vault through stdin only.
"""
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import string
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_PASSWORD = "admin"
TOKEN_NAME = "swirl-cloud-automation"
VAULT_PATH = "secret/infra/sonarqube"


class SonarError(RuntimeError):
    pass


def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def bearer(token):
    return "Bearer " + token


class Sonar:
    def __init__(self, base):
        parsed = urllib.parse.urlparse(base)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise SonarError("SonarQube base URL must use http:// or https://")
        self.base = base.rstrip("/")

    @staticmethod
    def _parse_json_body(response, method, path):
        body = response.read(4 * 1024 * 1024 + 1)
        if len(body) > 4 * 1024 * 1024:
            raise SonarError(f"SonarQube {method} {path}: response exceeded 4 MiB safety limit")
        parsed = json.loads(body) if body else {}
        return parsed if isinstance(parsed, dict) else {}

    def call(self, method, path, authorization=None, data=None):
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if authorization:
            headers["Authorization"] = authorization
        request = urllib.request.Request(f"{self.base}/{path}", method=method, headers=headers,
                                         data=None if data is None else urllib.parse.urlencode(data).encode())
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return self._parse_json_body(response, method, path)
        except urllib.error.HTTPError as error:
            with error:
                raise SonarError(f"SonarQube {method} {path}: HTTP {error.code}") from None
        except OSError as error:
            raise SonarError(f"SonarQube {method} {path}: {error}") from None

    def login(self, authorization):
        """The login these credentials sign in as, or None."""
        try:
            current = self.call("GET", "api/users/current", authorization)
        except SonarError:
            return None
        return current.get("login") if current.get("isLoggedIn") else None

    def wait_until_up(self, timeout=600):
        deadline = time.monotonic() + timeout
        while True:
            try:
                if self.call("GET", "api/system/status").get("status") == "UP":
                    return
            except SonarError:
                pass
            if time.monotonic() > deadline:
                raise SonarError("SonarQube did not report status UP")
            time.sleep(5)


def generate_password(length=32):
    """A password that meets SonarQube's policy: every character class, 12+ characters."""
    alphabet = string.ascii_letters + string.digits + "!#%+-=?@_"
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in value) and any(c.isupper() for c in value)
                and any(c.isdigit() for c in value) and any(not c.isalnum() for c in value)):
            return value


def ensure(sonar, stored, store, new_password=generate_password, now=None):
    """Make stored["admin_token"] a working admin token; returns "unchanged" or "created".

    stored holds the current Vault fields; store(field, value) writes one to Vault."""
    token = stored.get("admin_token")
    if token and sonar.login(bearer(token)) == "admin":
        return "unchanged"
    password = stored.get("admin_password")
    if not password:
        password = new_password()
        # Store it before SonarQube changes, so a failure never loses the password.
        store("admin_password", password)
    admin = basic("admin", password)
    if sonar.login(admin) != "admin":
        default = basic("admin", DEFAULT_PASSWORD)
        if sonar.login(default) != "admin":
            raise SonarError("SonarQube's admin password matches neither Vault infra/sonarqube admin_password "
                             "nor the default; restore it, or store a working admin_token")
        sonar.call("POST", "api/users/change_password", default,
                   {"login": "admin", "previousPassword": DEFAULT_PASSWORD, "password": password})
    moment = now or datetime.now(timezone.utc)
    created = sonar.call("POST", "api/user_tokens/generate", admin, {"name": f"{TOKEN_NAME}-{moment:%Y%m%dT%H%M%SZ}"})
    store("admin_token", created["token"])
    return "created"


def kubectl(*args, stdin=None):
    kw = {"capture_output": True, "text": True, "check": True, "timeout": 120}
    if stdin is not None:
        kw["input"] = stdin
    else:
        kw["stdin"] = subprocess.DEVNULL
    return subprocess.run(["kubectl", *args], **kw).stdout


def _vault_pod():
    explicit = os.environ.get("VAULT_POD", "").strip()
    if explicit:
        return explicit
    vault_lib = Path(__file__).resolve().parent / "lib/vault-access.sh"
    if vault_lib.is_file():
        res = subprocess.run(
            ["bash", "-c", 'source "$1"; vault_runtime_pod', "sonar-admin", str(vault_lib)],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30, check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    return "vault-0"


def main():
    namespace = os.environ.get("SONAR_NAMESPACE", "infra")
    pod = _vault_pod()
    token_file = os.environ.get("VAULT_TOKEN_FILE", "/var/lib/swirl-cloud/vault-bootstrap-token")
    vault_token = subprocess.run(
        ["sudo", "cat", "--", token_file],
        capture_output=True, text=True, check=True, stdin=subprocess.DEVNULL, timeout=30,
    ).stdout.strip()

    def vault(script, values=()):
        return kubectl("-n", "infra", "exec", "-i", pod, "-c", "vault", "--", "sh", "-ceu",
                       "IFS= read -r VAULT_TOKEN; export VAULT_TOKEN VAULT_ADDR=http://127.0.0.1:8200; " + script,
                       stdin="\n".join([vault_token, *values]) + "\n")

    def store(field, value):
        if field not in ("admin_password", "admin_token") or not isinstance(value, str) or any(c in value for c in "\r\n\x00"):
            raise SonarError("Invalid SonarQube Vault field or credential value")
        # field=- reads the value from standard input, not from vault's arguments.
        vault(f'IFS= read -r value; printf "%s" "$value" | vault kv patch {VAULT_PATH} {field}=- >/dev/null', [value])

    stored = json.loads(vault(f"vault kv get -format=json {VAULT_PATH}"))["data"]["data"]
    service = json.loads(kubectl("-n", namespace, "get", "service", "sonarqube", "-o", "json"))
    sonar = Sonar(os.environ.get("SONAR_URL") or f"http://{service['spec']['clusterIP']}:9000")
    sonar.wait_until_up()
    result = ensure(sonar, stored, store)
    if result == "created":
        # The SSO bootstrap Job waits for this Secret; refresh it now rather than at the next interval.
        kubectl("-n", namespace, "annotate", "externalsecret", "sonarqube-sso-admin-token",
                f"force-sync={int(time.time())}", "--overwrite")
        print("Created SonarQube's automation token and stored it in Vault infra/sonarqube")
    else:
        print("SonarQube's automation token in Vault is valid")


if __name__ == "__main__":
    try:
        main()
    except (SonarError, subprocess.CalledProcessError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        sys.exit(1)
