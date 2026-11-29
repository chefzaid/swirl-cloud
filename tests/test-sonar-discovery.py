#!/usr/bin/env python3
"""Guards for the Sonar discovery token rotation (configure-sonar-discovery.sh),
running its embedded Python with fake GitLab, Sonar, Vault and kubectl: a token
valid for more than 30 days is kept and only Sonar is reconfigured; otherwise a
new group token is created, stored in Vault and its External Secret refreshed
before any older token of the same name is revoked, and tokens of other names
are never touched; Sonar's GitLab setting is updated when it exists, created
otherwise."""
import datetime
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest import mock
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "scripts/configure-sonar-discovery.sh").read_text()
CODE = SCRIPT[SCRIPT.index("python3 - <<'PY'\n") + len("python3 - <<'PY'\n"):SCRIPT.rindex("\nPY")]


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class World:
    def __init__(self, old_expiry, sonar_settings=()):
        self.events, self.old_expiry, self.sonar_settings = [], old_expiry, list(sonar_settings)
        self.vault = {"sonar_discovery_api_token": "old-token" if old_expiry else ""}

    def urlopen(self, request, timeout=None):
        url, method = request.full_url, request.get_method()
        body = json.loads(request.data) if request.data and "/api/v4/" in url else request.data
        path = url.split("/api/v4/", 1)[1] if "/api/v4/" in url else url.split(":9000/", 1)[1]
        self.events.append((method, path))
        if path == "personal_access_tokens/self":
            return Response(json.dumps({"expires_at": self.old_expiry}).encode())
        if path == "groups/acme":
            return Response(b'{"id": 7}')
        if path.startswith("groups/7/access_tokens?"):
            return Response(json.dumps([{"id": 1, "name": "swirl-cloud-sonar-apps-discovery", "revoked": False},
                                        {"id": 2, "name": "another-token", "revoked": False},
                                        {"id": 3, "name": "swirl-cloud-sonar-apps-discovery", "revoked": True}]).encode())
        if path == "groups/7/access_tokens" and method == "POST":
            self.created = body
            return Response(json.dumps({"token": "new-token", "expires_at": body["expires_at"]}).encode())
        if path.startswith("groups/7/access_tokens/") and method == "DELETE":
            return Response(b"")
        if path == "api/alm_settings/list_definitions":
            return Response(json.dumps({"gitlab": [{"key": key} for key in self.sonar_settings]}).encode())
        return Response(b"{}")

    def check_output(self, command, input=None, **kwargs):
        if command[:2] == ["sudo", "cat"]:
            return b"root-token\n"
        if "get" in command and "service" in command:
            return b'{"spec": {"clusterIP": "10.0.0.1"}}'
        script = command[-1]
        if "vault kv get -field=sonar_discovery_api_token" in script:
            return self.vault["sonar_discovery_api_token"].encode()
        if "vault kv get -field=admin_token" in script:
            return b"sonar-admin"
        if "vault kv patch" in script:
            self.vault["sonar_discovery_api_token"] = input.decode().splitlines()[1]
            self.events.append(("VAULT", "stored " + self.vault["sonar_discovery_api_token"]))
            return b""
        raise AssertionError(command)

    def run(self, command, **kwargs):
        self.events.append(("KUBECTL", " ".join(command[3:6])))
        return subprocess.CompletedProcess(command, 0)


def execute(world):
    env = {"GITLAB_ADMIN_TOKEN": "admin", "SONAR_ALM_SETTING": "gitlab-platform", "INTERNAL_DNS_ZONE": "internal.test",
           "GITLAB_GROUP_PATH": "acme", "VAULT_POD": "vault-0", "GITLAB_API_URL": "http://gitlab/api/v4"}
    out = io.StringIO()
    with mock.patch.dict("os.environ", env), mock.patch.object(urllib.request, "urlopen", side_effect=world.urlopen), \
            mock.patch.object(subprocess, "check_output", side_effect=world.check_output), \
            mock.patch.object(subprocess, "run", side_effect=world.run), mock.patch("sys.stdout", out):
        try:
            exec(compile(CODE, "configure-sonar-discovery", "exec"), {"__name__": "__main__"})
        except SystemExit as stop:
            assert stop.code in (0, None), stop.code
    return out.getvalue()


class Rotation(unittest.TestCase):
    def test_a_token_valid_beyond_30_days_is_kept(self):
        world = World(str(datetime.date.today() + datetime.timedelta(days=100)), sonar_settings=["gitlab-platform"])
        output = execute(world)
        self.assertIn("valid through", output)
        self.assertFalse([e for e in world.events if e[0] in ("DELETE", "VAULT") or e[1].startswith("groups/")])
        self.assertIn(("POST", "api/alm_settings/update_gitlab"), world.events)

    def test_an_expiring_token_is_replaced_before_the_old_one_is_revoked(self):
        world = World(str(datetime.date.today() + datetime.timedelta(days=10)))
        execute(world)
        self.assertEqual("new-token", world.vault["sonar_discovery_api_token"])
        self.assertEqual((40, ["api"]), (world.created["access_level"], world.created["scopes"]))
        stored = world.events.index(("VAULT", "stored new-token"))
        refreshed = next(i for i, e in enumerate(world.events) if e[0] == "KUBECTL" and "sonar-apps-discovery-token" in e[1])
        deletes = [i for i, e in enumerate(world.events) if e[0] == "DELETE"]
        self.assertEqual([("DELETE", "groups/7/access_tokens/1")], [world.events[i] for i in deletes],
                         "only the active token of the same name is revoked")
        self.assertTrue(stored < refreshed < deletes[0], world.events)
        self.assertIn(("POST", "api/alm_settings/create_gitlab"), world.events)

    def test_no_stored_token_creates_one(self):
        world = World(None)
        execute(world)
        self.assertNotIn(("GET", "personal_access_tokens/self"), world.events)
        self.assertEqual("new-token", world.vault["sonar_discovery_api_token"])


if __name__ == "__main__":
    unittest.main()
