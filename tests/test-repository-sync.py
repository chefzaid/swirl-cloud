#!/usr/bin/env python3
"""configure-repository-sync.sh against a fake GitLab and GitHub, with the real
curl and libsodium: the first run creates the repository's sync user (an
ordinary user, Maintainer of the project and Guest of its top-level group, so
its pipelines may pull through the group's Dependency Proxy, which refuses
project bots; its mail is off) and a least-privilege token for it, stores that
(and the GitHub token) as sealed GitHub Actions secrets that open to
the exact values, creates the dispatch webhook with its Authorization header,
starts the first reconciliation and sets GitLab's default branch; a rerun keeps
a current token and updates the variables and webhook in place; a rotation
revokes the old token first; a project bot's token from before is revoked
when the user's is issued, and an account of that name that is not the sync
user is refused; a cancelled sync run is retried and a failed one
stops the run. No token ever reaches curl's arguments, and the temporary
directory with the curl configurations is removed."""
import base64
import ctypes
import ctypes.util
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]
SODIUM = ctypes.util.find_library("sodium")
GITHUB_TOKEN = "github_pat_SECRET-gh"
GITLAB_TOKEN = "glpat-SECRET-admin"
SYNC_TOKEN = "glpat-SECRET-sync"
# Split so the repository credential scan does not match this synthetic fixture.
SETUP_TOKEN = "glpat" + "-SECRET-impersonation"


def keypair():
    sodium = ctypes.cdll.LoadLibrary(SODIUM)
    public, secret = (ctypes.c_ubyte * 32)(), (ctypes.c_ubyte * 32)()
    assert sodium.crypto_box_keypair(public, secret) == 0
    return bytes(public), bytes(secret)


def unseal(sealed, public, secret):
    sodium = ctypes.cdll.LoadLibrary(SODIUM)
    data = base64.b64decode(sealed)
    output = (ctypes.c_ubyte * (len(data) - 48))()
    cipher = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    sodium.crypto_box_seal_open.argtypes = [ctypes.POINTER(ctypes.c_ubyte)] * 2 + [ctypes.c_ulonglong] + [ctypes.POINTER(ctypes.c_ubyte)] * 2
    if sodium.crypto_box_seal_open(output, cipher, len(data), (ctypes.c_ubyte * 32).from_buffer_copy(public),
                                   (ctypes.c_ubyte * 32).from_buffer_copy(secret)):
        raise ValueError("the secret does not open")
    return bytes(output).decode()


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, value=None):
        body = json.dumps({} if value is None else value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            data = b""
            while size := int(self.rfile.readline().strip().split(b";")[0], 16):
                data += self.rfile.read(size)
                self.rfile.readline()
            self.rfile.readline()
            return data
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def fields(self, body):
        kind = self.headers.get("Content-Type", "")
        if kind.startswith("multipart/"):
            message = BytesParser(policy=default).parsebytes(f"Content-Type: {kind}\r\n\r\n".encode() + body)
            pairs = [(part.get_param("name", header="content-disposition"), part.get_content()) for part in message.iter_parts()]
            result = {}
            for name, value in pairs:
                result.setdefault(name, []).append(value) if name.endswith("[]") else result.__setitem__(name, value)
            return result
        return json.loads(body) if body else {}

    def handle_any(self):
        state = self.server.state
        url = urlparse(self.path)
        path, query = url.path, parse_qs(url.query)
        data = self.fields(self.body())
        state["requests"].append((self.command, path, data))
        if path.startswith("/api/v4/"):
            if path == "/api/v4/notification_settings" and self.headers.get("PRIVATE-TOKEN") == SETUP_TOKEN:
                state["notifications"] = data["level"]
                return self.reply(200, {"level": data["level"]})
            if self.headers.get("PRIVATE-TOKEN") != GITLAB_TOKEN:
                return self.reply(401)
            return self.gitlab(state, self.command, path[len("/api/v4/"):], query, data)
        if self.headers.get("Authorization") != f"Bearer {GITHUB_TOKEN}":
            return self.reply(401)
        return self.github(state, self.command, path[len("/gh/"):], query, data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

    def gitlab(self, state, method, path, query, data):
        if path == "projects/group%2Fapp" and method == "GET":
            return self.reply(200, {"id": 7, "namespace": {"kind": "group", "full_path": "group/sub"}})
        if path == "projects/7" and method == "PUT":
            state["default_branch"] = data["default_branch"]
            return self.reply(200, {})
        if path == "users" and method == "GET":
            return self.reply(200, [user for user in state["users"] if user["username"] == query["username"][0]])
        if path == "users" and method == "POST":
            user = {"id": 55, "username": data["username"], "name": data["name"], "bot": False, "fields": data}
            state["users"].append(user)
            return self.reply(201, user)
        for scope in ("projects/7", "groups/group"):
            if path == f"{scope}/members/55" and method == "GET":
                return self.reply(200, {"access_level": state["members"][scope]}) if scope in state["members"] else self.reply(404)
            if path in (f"{scope}/members", f"{scope}/members/55") and method in ("POST", "PUT"):
                state["members"][scope] = int(data["access_level"])
                return self.reply(201, {})
        if path == "users/55/impersonation_tokens" and method == "POST":
            assert data["scopes[]"] == ["api"]
            state["setup_tokens"] += 1
            return self.reply(201, {"id": 3, "token": SETUP_TOKEN})
        if path == "users/55/impersonation_tokens/3" and method == "DELETE":
            state["setup_tokens"] -= 1
            return self.reply(204)
        if path == "personal_access_tokens" and method == "GET":
            assert query["user_id"] == ["55"] and query["state"] == ["active"]
            return self.reply(200, [token for token in state["tokens"] if token["active"]])
        if path == "users/55/personal_access_tokens" and method == "POST":
            token = {"id": 100 + len(state["tokens"]), "name": data["name"], "active": True, "revoked": False,
                     "scopes": data["scopes[]"], "expires_at": data["expires_at"], "user_id": 55}
            state["tokens"].append(token)
            return self.reply(201, dict(token, token=SYNC_TOKEN))
        for prefix, tokens in (("personal_access_tokens/", state["tokens"]), ("projects/7/access_tokens/", state["bot_tokens"])):
            if path.startswith(prefix) and method == "DELETE":
                for token in tokens:
                    if str(token["id"]) == path.rsplit("/", 1)[1]:
                        token.update(active=False, revoked=True)
                return self.reply(204)
        if path == "projects/7/access_tokens" and method == "GET":
            return self.reply(200, state["bot_tokens"])
        if path == "projects/7/hooks" and method == "GET":
            return self.reply(200, list(state["hooks"].values()))
        if path == "projects/7/hooks" and method == "POST":
            hook = dict(data, id=9, custom_headers=[])
            state["hooks"][9] = hook
            return self.reply(201, hook)
        parts = path.split("/")
        if parts[:3] == ["projects", "7", "hooks"]:
            hook = state["hooks"][int(parts[3])]
            if len(parts) == 4 and method == "PUT":
                hook.update(data)
                return self.reply(200, hook)
            if len(parts) == 4:
                shown = {key: value for key, value in hook.items() if key != "header_values"}
                for flag in ("push_events", "tag_push_events", "enable_ssl_verification"):
                    shown[flag] = shown.get(flag) == "true"
                if state.get("break_hook"):
                    shown["enable_ssl_verification"] = False
                return self.reply(200, shown)
            if parts[4] == "custom_headers":
                hook.setdefault("header_values", {})[parts[5]] = data["value"]
                hook["custom_headers"] = [{"key": key} for key in sorted(hook["header_values"])]
                return self.reply(200, {})
            if parts[4] == "test":
                state["hook_tested"] = True
                return self.reply(201, {})
        return self.reply(404, {"path": path})

    def github(self, state, method, path, query, data):
        repo = "repos/owner/app"
        if path == f"{repo}" and method == "GET":
            return self.reply(200, {"default_branch": "main"})
        if path == f"{repo}/actions/secrets" and method == "GET":
            return self.reply(200, {"secrets": [{"name": name} for name in state["secrets"]]})
        if path == f"{repo}/actions/secrets/public-key":
            return self.reply(200, {"key_id": "k1", "key": base64.b64encode(state["public"]).decode()})
        if path.startswith(f"{repo}/actions/secrets/") and method == "PUT":
            assert data["key_id"] == "k1"
            state["secrets"][path.rsplit("/", 1)[1]] = data["encrypted_value"]
            return self.reply(201, {})
        if path.startswith(f"{repo}/actions/variables/") and method == "GET":
            return self.reply(200 if path.rsplit("/", 1)[1] in state["variables"] else 404)
        if path.startswith(f"{repo}/actions/variables/") and method == "PATCH":
            state["variables"][path.rsplit("/", 1)[1]] = data["value"]
            state["patched"].append(data["name"])
            return self.reply(204)
        if path == f"{repo}/actions/variables" and method == "POST":
            state["variables"][data["name"]] = data["value"]
            return self.reply(201, {})
        workflow = f"{repo}/actions/workflows/sync-gitlab.yml"
        if path == f"{workflow}/runs":
            assert query["event"] == ["workflow_dispatch"]
            return self.reply(200, {"workflow_runs": [{"id": run["id"], "head_branch": "main"} for run in state["runs"]]})
        if path == f"{workflow}/dispatches" and method == "POST":
            assert data == {"ref": "main"}
            conclusion = state["conclusions"].pop(0)
            state["runs"].append({"id": 500 + len(state["runs"]), "conclusion": conclusion})
            return self.reply(204)
        if path.startswith(f"{repo}/actions/runs/"):
            run = next(run for run in state["runs"] if str(run["id"]) == path.rsplit("/", 1)[1])
            return self.reply(200, {"status": "completed", "conclusion": run["conclusion"]})
        return self.reply(404, {"path": path})


@unittest.skipUnless(SODIUM and shutil.which("curl") and shutil.which("jq"), "libsodium, curl and jq are needed")
class RepositorySync(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        public, secret = keypair()
        self.secret_key = secret
        self.server.state = {"requests": [], "tokens": [], "bot_tokens": [], "users": [], "members": {}, "setup_tokens": 0,
                             "secrets": {}, "variables": {}, "patched": [], "hooks": {},
                             "runs": [{"id": 400, "conclusion": "success"}], "conclusions": [], "public": public}
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        bin_dir = self.directory / "bin"
        bin_dir.mkdir()
        real_curl = shutil.which("curl")
        (bin_dir / "curl").write_text(f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{self.directory}/argv"\nexec {real_curl} "$@"\n')
        # No waiting between polls, and no local GitLab to mint a token from.
        (bin_dir / "sleep").write_text('#!/usr/bin/env bash\necho "sleep $*" >> "$SLEEPS"\n')
        (bin_dir / "kubectl").write_text("#!/usr/bin/env bash\nexit 1\n")
        for tool in bin_dir.iterdir():
            tool.chmod(0o755)
        self.name = f"sync-test-{os.getpid()}"
        base = f"http://127.0.0.1:{self.server.server_port}"
        self.env = {key: value for key, value in os.environ.items() if not key.startswith(("GITLAB", "GITHUB"))}
        self.env.update(PATH=f"{bin_dir}:{os.environ['PATH']}", SLEEPS=str(self.directory / "sleeps"),
                        REPOSITORY_NAME=self.name, GITLAB_PROJECT_PATH="group/app", GITLAB_URL="https://gitlab.example.test",
                        GITLAB_API_BASE_URL=base, GITHUB_API_URL=f"{base}/gh", GITHUB_OWNER="owner", GITHUB_REPOSITORY="app",
                        GITLAB_ADMIN_TOKEN=GITLAB_TOKEN, GITHUB_ADMIN_TOKEN=GITHUB_TOKEN, PLATFORM_DOMAIN="example.test")

    @property
    def state(self):
        return self.server.state

    def run_sync(self, **extra):
        result = subprocess.run(["bash", str(ROOT / "scripts/configure-repository-sync.sh")], env=dict(self.env, **extra),
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        self.assertEqual(list(Path("/tmp").glob(f"{self.name}-repository-sync.*")), [], "the work directory is left behind")
        argv = (self.directory / "argv").read_text() if (self.directory / "argv").exists() else ""
        for token in (GITHUB_TOKEN, GITLAB_TOKEN, SYNC_TOKEN, SETUP_TOKEN):
            self.assertNotIn(token, argv, f"{token} reached curl's arguments")
        return result

    def opened(self, name):
        return unseal(self.state["secrets"][name], self.state["public"], self.secret_key)

    def writes(self, method, prefix):
        return [request for request in self.state["requests"] if request[0] == method and request[1].startswith(prefix)]

    def created_users(self):
        return [request for request in self.state["requests"] if request[:2] == ("POST", "/api/v4/users")]

    def test_first_run_then_rerun_then_rotation(self):
        self.state["conclusions"] = ["success"]
        result = self.run_sync()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        # An ordinary user, not a project bot: Maintainer of the project, Guest of
        # its top-level group (whose Dependency Proxy answers members only), no mail.
        [user] = self.state["users"]
        self.assertEqual((user["username"], user["name"], user["fields"]["email"], user["fields"]["projects_limit"]),
                         (f"{self.name}-sync", f"{self.name} repository sync", f"repository-sync+{self.name}@example.test", "0"))
        self.assertEqual(self.state["members"], {"projects/7": 40, "groups/group": 10})
        self.assertEqual((self.state["notifications"], self.state["setup_tokens"]), ("disabled", 0))
        created = self.writes("POST", "/api/v4/users/55/personal_access_tokens")
        self.assertEqual(len(created), 1)
        fields = created[0][2]
        self.assertEqual((fields["name"], fields["scopes[]"]), ("github-actions-sync", ["write_repository", "self_rotate"]))
        self.assertEqual(self.opened("GITLAB_SYNC_TOKEN"), SYNC_TOKEN)
        self.assertEqual(self.opened("GITLAB_SYNC_USERNAME"), f"{self.name}-sync")
        self.assertEqual(self.opened("REPOSITORY_SYNC_ADMIN_TOKEN"), GITHUB_TOKEN)
        self.assertEqual(self.state["variables"], {
            "GITLAB_API_URL": "https://gitlab.example.test/api/v4", "GITLAB_HOST": "gitlab.example.test",
            "GITLAB_REPOSITORY": "https://gitlab.example.test/group/app.git",
            "REPOSITORY_SYNC_EMAIL": "repository-sync@example.test"})
        hook = self.state["hooks"][9]
        self.assertEqual(hook["url"], f"http://127.0.0.1:{self.server.server_port}/gh/repos/owner/app/dispatches")
        self.assertEqual(json.loads(hook["custom_webhook_template"])["event_type"], "gitlab_push")
        self.assertEqual(hook["header_values"], {"Authorization": f"Bearer {GITHUB_TOKEN}",
                                                 "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
        self.assertEqual(self.state["default_branch"], "main")
        self.assertIn("verified matching branches and tags (run 501)", result.stdout)
        self.assertNotIn("hook_tested", self.state)

        # A rerun with a current token: nothing is created or revoked; the
        # variables and webhook are updated in place and the GitHub token
        # stored again.
        self.state["requests"].clear()
        self.state["secrets"].pop("REPOSITORY_SYNC_ADMIN_TOKEN")
        self.state["secrets"]["REPOSITORY_SYNC_ADMIN_TOKEN"] = "stale"
        result = self.run_sync(INITIALIZE_REPOSITORY_SYNC="false", TEST_REPOSITORY_SYNC_WEBHOOK="true")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("token and GitHub Actions secrets are current", result.stdout)
        self.assertEqual(self.created_users() + self.writes("DELETE", "/api/v4/personal_access_tokens")
                         + self.writes("POST", "/api/v4/projects/7/members") + self.writes("POST", "/api/v4/groups"), [])
        self.assertEqual(sorted(self.state["patched"]), sorted(self.state["variables"]))
        self.assertEqual(self.writes("POST", "/api/v4/projects/7/hooks"), self.writes("POST", "/api/v4/projects/7/hooks/9/test"))
        self.assertEqual(len(self.writes("PUT", "/api/v4/projects/7/hooks/9")), 4)
        self.assertEqual(self.opened("REPOSITORY_SYNC_ADMIN_TOKEN"), GITHUB_TOKEN)
        self.assertTrue(self.state["hook_tested"])
        self.assertEqual(self.writes("POST", "/gh/repos/owner/app/actions/workflows"), [])

        # A rotation revokes the active token before creating its successor.
        self.state["requests"].clear()
        result = self.run_sync(INITIALIZE_REPOSITORY_SYNC="false", ROTATE_SYNC_TOKEN="true")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        order = [(method, path) for method, path, _ in self.state["requests"] if "access_tokens" in path and method != "GET"]
        self.assertEqual(order, [("DELETE", "/api/v4/personal_access_tokens/100"), ("POST", "/api/v4/users/55/personal_access_tokens")])
        self.assertEqual([token["revoked"] for token in self.state["tokens"]], [True, False])

    def sync_user(self):
        self.state["users"] = [{"id": 55, "username": f"{self.name}-sync", "name": f"{self.name} repository sync", "bot": False}]
        self.state["members"] = {"projects/7": 40, "groups/group": 10}

    def test_a_missing_secret_replaces_the_token(self):
        self.sync_user()
        self.state["tokens"] = [{"id": 1, "name": "github-actions-sync", "active": True, "revoked": False, "user_id": 55,
                                 "scopes": ["write_repository", "self_rotate"], "expires_at": "2999-01-01"}]
        self.state["secrets"] = {"GITLAB_SYNC_USERNAME": "x", "REPOSITORY_SYNC_ADMIN_TOKEN": "x"}
        result = self.run_sync(INITIALIZE_REPOSITORY_SYNC="false")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(len(self.writes("DELETE", "/api/v4/personal_access_tokens/1")), 1)
        self.assertEqual(self.created_users(), [])
        self.assertEqual(self.opened("GITLAB_SYNC_TOKEN"), SYNC_TOKEN)

    def test_a_token_near_expiry_is_replaced(self):
        self.sync_user()
        self.state["tokens"] = [{"id": 1, "name": "github-actions-sync", "active": True, "revoked": False, "user_id": 55,
                                 "scopes": ["write_repository", "self_rotate"], "expires_at": "2000-01-01"}]
        self.state["secrets"] = dict.fromkeys(("GITLAB_SYNC_USERNAME", "GITLAB_SYNC_TOKEN", "REPOSITORY_SYNC_ADMIN_TOKEN"), "x")
        result = self.run_sync(INITIALIZE_REPOSITORY_SYNC="false")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(len(self.writes("POST", "/api/v4/users/55/personal_access_tokens")), 1)

    def test_a_project_bot_sync_moves_to_a_sync_user(self):
        # Before sync users, a project bot's token synchronized the repository.
        self.state["bot_tokens"] = [{"id": 1, "name": "github-actions-sync", "active": True, "revoked": False, "user_id": 20,
                                     "scopes": ["write_repository", "self_rotate"], "expires_at": "2999-01-01"}]
        self.state["secrets"] = dict.fromkeys(("GITLAB_SYNC_USERNAME", "GITLAB_SYNC_TOKEN", "REPOSITORY_SYNC_ADMIN_TOKEN"), "x")
        self.state["members"] = {"groups/group": 30}
        result = self.run_sync(INITIALIZE_REPOSITORY_SYNC="false")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        order = [(method, path) for method, path, _ in self.state["requests"] if "access_tokens" in path and method != "GET"]
        self.assertEqual(order, [("DELETE", "/api/v4/projects/7/access_tokens/1"), ("POST", "/api/v4/users/55/personal_access_tokens")])
        self.assertEqual(self.state["members"], {"projects/7": 40, "groups/group": 10})
        self.assertEqual(self.opened("GITLAB_SYNC_USERNAME"), f"{self.name}-sync")

    def test_someone_elses_account_of_that_name_is_not_used(self):
        self.state["users"] = [{"id": 55, "username": f"{self.name}-sync", "name": "A person", "bot": False}]
        result = self.run_sync(INITIALIZE_REPOSITORY_SYNC="false")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("is not this repository's sync user", result.stderr)
        self.assertEqual([request for request in self.state["requests"] if request[0] != "GET" and "/api/v4/" in request[1]], [])

    def test_a_cancelled_run_is_retried(self):
        self.state["conclusions"] = ["cancelled", "success"]
        result = self.run_sync()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("retrying (2/3)", result.stdout)
        self.assertIn("(run 502)", result.stdout)
        self.assertEqual(self.state["default_branch"], "main")

    def test_a_failed_run_stops(self):
        self.state["conclusions"] = ["failure"]
        result = self.run_sync()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Repository synchronization failed: https://github.com/owner/app/actions/runs/501", result.stderr)
        self.assertNotIn("default_branch", self.state)

    def test_three_cancellations_stop(self):
        self.state["conclusions"] = ["cancelled"] * 3
        result = self.run_sync()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Repository synchronization failed", result.stderr)

    def test_an_unverified_hook_stops(self):
        self.state["break_hook"] = True
        result = self.run_sync()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("webhook did not validate", result.stderr)
        self.assertEqual(self.writes("POST", "/gh/repos/owner/app/actions/workflows"), [])

    def test_invalid_settings_are_refused_before_any_request(self):
        for extra, message in ((dict(GITLAB_API_BASE_URL="http://user:pw@127.0.0.1"), "GITLAB_API_BASE_URL"),
                               (dict(GITLAB_API_BASE_URL="http://127.0.0.1/api"), "GITLAB_API_BASE_URL"),
                               (dict(GITLAB_URL="http://gitlab.example.test"), "public HTTPS"),
                               (dict(INITIALIZE_REPOSITORY_SYNC="yes"), "INITIALIZE_REPOSITORY_SYNC"),
                               (dict(GITHUB_ADMIN_TOKEN=""), "GITHUB_ADMIN_TOKEN")):
            with self.subTest(message):
                result = self.run_sync(**extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
        self.assertEqual(self.state["requests"], [])


if __name__ == "__main__":
    unittest.main()
