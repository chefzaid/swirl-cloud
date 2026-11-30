#!/usr/bin/env python3
"""configure-gitlab-ci.sh's CI variables, run with the real curl against a fake
GitLab: a new variable is created and an existing one updated, protected and
masked, with the exact value (quotes, spaces, an at sign and a leading "<" or
"@" included), which reaches curl on a file descriptor and never in its
arguments; an unexpected status stops the run."""
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]


def form_fields(headers, body):
    message = BytesParser(policy=default).parsebytes(
        f"Content-Type: {headers['Content-Type']}\r\n\r\n".encode() + body)
    return {part.get_param("name", header="content-disposition"): part.get_content() for part in message.iter_parts()}


class FakeGitLab(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body=b"{}"):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.requests.append(("GET", self.path, self.headers.get("PRIVATE-TOKEN"), {}))
        key = self.path.rsplit("/", 1)[-1]
        self.reply(self.server.status.get(key, 404))

    def body(self):
        if self.headers.get("Transfer-Encoding", "").lower() != "chunked":
            return self.rfile.read(int(self.headers["Content-Length"]))
        # A value read from a pipe has no known length: curl sends it chunked.
        data = b""
        while True:
            size = int(self.rfile.readline().strip().split(b";")[0], 16)
            if not size:
                self.rfile.readline()
                return data
            data += self.rfile.read(size)
            self.rfile.readline()

    def handle_write(self):
        body = self.body()
        self.server.requests.append((self.command, self.path, self.headers.get("PRIVATE-TOKEN"), form_fields(self.headers, body)))
        self.reply(201 if self.command == "POST" else 200)

    do_POST = do_PUT = handle_write


class Variables(unittest.TestCase):
    @unittest.skipUnless(shutil.which("curl"), "curl is needed")
    def test_values_go_on_a_descriptor(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), FakeGitLab)
        server.requests, server.status = [], {"EXISTING": 200, "BROKEN": 500}
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        real_curl = shutil.which("curl")
        (directory / "curl").write_text(f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{directory}/argv"\nexec {real_curl} "$@"\n')
        (directory / "curl").chmod(0o755)
        source = (ROOT / "scripts/configure-gitlab-ci.sh").read_text()
        functions = "".join(re.search(rf"^{name}\(\) {{\n.*?^}}\n", source, re.S | re.M)[0]
                            for name in ("api_json", "upsert_project_variable"))
        secret = '<p@ss "w0rd" with spaces'
        script = (f'set -euo pipefail\nfail() {{ echo "$*" >&2; exit 1; }}\n'
                  f'GITLAB_URL=http://127.0.0.1:{server.server_port} project_id=7 api_config="{directory}/api.conf"\n'
                  f'printf \'silent\\nshow-error\\nheader = "PRIVATE-TOKEN: admin-token"\\n\' > "$api_config"\n'
                  + functions + 'upsert_project_variable "$1" "$2"\n')
        env = dict(os.environ, PATH=f"{directory}:{os.environ['PATH']}")
        for key, method in (("NEW", "POST"), ("EXISTING", "PUT")):
            with self.subTest(key):
                server.requests.clear()
                result = subprocess.run(["bash", "-c", script, "bash", key, secret], env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)
                write = next(r for r in server.requests if r[0] == method)
                self.assertEqual(write[2], "admin-token")
                fields = write[3]
                self.assertEqual(fields["value"], secret)
                self.assertEqual((fields["protected"], fields["masked"], fields["raw"]), ("true", "true", "true"))
                if method == "POST":
                    self.assertEqual(fields["key"], "NEW")
        self.assertNotIn("w0rd", (directory / "argv").read_text())
        self.assertNotIn("admin-token", (directory / "argv").read_text())
        broken = subprocess.run(["bash", "-c", script, "bash", "BROKEN", secret], env=env, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(broken.returncode, 0)
        self.assertIn("HTTP 500", broken.stderr)


if __name__ == "__main__":
    unittest.main()
