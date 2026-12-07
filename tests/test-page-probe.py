#!/usr/bin/env python3
"""Guards for the page probe, run against a fake entry point: a whole page
passes, also through a redirect and gzip; an empty page, a page cut off before
its announced length, a page that stops before its end and a 5xx fail; a sign-in
hides the page until the Ingress names one that loads without a session; and
every platform Ingress behind a sign-in names such a page or opts out."""
import gzip
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import shutil
import subprocess
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
PAGE = b"<!doctype html><html><body>" + b"x" * 2000 + b"</body></html>"


class Entry(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, status, body=b"", headers=None, announce=None, kind="text/html; charset=utf-8"):
        self.send_response(status)
        if kind:
            self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body) if announce is None else announce))
        self.send_header("Connection", "close")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        host = self.headers.get("Host", "")
        if host == "ok.test":
            if self.path == "/":
                return self.answer(302, headers={"Location": "/home", "Set-Cookie": "seen=1; Path=/"})
            if self.path == "/home" and "seen=1" in self.headers.get("Cookie", ""):
                return self.answer(200, PAGE)
        if host == "gzip.test":
            return self.answer(200, gzip.compress(PAGE), headers={"Content-Encoding": "gzip"})
        if host == "cut.test":
            # Vault 2.2's fault: a length is announced, then the connection closes.
            return self.answer(200, PAGE[:10], announce=len(PAGE) + 63)
        if host == "empty.test":
            return self.answer(200)
        if host == "half.test":
            return self.answer(200, PAGE[:500])
        if host == "error.test":
            return self.answer(502, b"Bad Gateway", kind="text/plain")
        if host == "sso.test":
            if self.path == "/login-page":
                return self.answer(200, PAGE)
            return self.answer(302, headers={"Location": "https://keycloak.test/oauth2/start?rd=https%3A%2F%2Fsso.test%2F"})
        if host == "www.test":
            return self.answer(301, headers={"Location": "https://canonical.test/"})
        if host == "api.test":
            return self.answer(401, b"", kind=None)
        return self.answer(404, b"not found", kind="text/plain")


@unittest.skipUnless(shutil.which("node"), "node is required")
class PageProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Entry)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def run_probe(self, *targets):
        env = dict(os.environ, PAGE_PROBE_ENTRY=f"http://127.0.0.1:{self.server.server_address[1]}",
                   PROBE_TIMEOUT_SECONDS="10", PROBE_ONCE=json.dumps(list(targets)))
        result = subprocess.run(["node", str(ROOT / "k8s/files/page-probe.mjs")], env=env, capture_output=True, text=True,
                                timeout=120, check=True)
        lines = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
        outcomes = {entry["host"]: entry for entry in lines if "outcome" in entry}
        reasons = {entry["host"]: entry["reason"] for entry in lines if entry.get("success") is False}
        return outcomes, reasons

    def test_whole_pages_pass(self):
        outcomes, reasons = self.run_probe({"host": "ok.test"}, {"host": "gzip.test"})
        self.assertEqual(outcomes["ok.test"]["outcome"], "page")
        self.assertEqual(outcomes["ok.test"]["bytes"], len(PAGE))
        self.assertEqual(outcomes["gzip.test"]["outcome"], "page")
        self.assertEqual(outcomes["gzip.test"]["bytes"], len(PAGE))
        self.assertEqual(reasons, {})

    def test_empty_cut_off_and_error_pages_fail(self):
        outcomes, reasons = self.run_probe({"host": "cut.test", "path": "/ui/"}, {"host": "empty.test"},
                                           {"host": "half.test"}, {"host": "error.test"})
        for host in ("cut.test", "empty.test", "half.test", "error.test"):
            self.assertEqual(outcomes[host]["outcome"], "failed", host)
        self.assertIn("before the whole answer arrived", reasons["cut.test"])
        self.assertEqual(reasons["empty.test"], "an empty page")
        self.assertEqual(reasons["half.test"], "the page stops before its end")
        self.assertEqual(reasons["error.test"], "HTTP 502")

    def test_sign_in_hides_the_page_until_one_is_named(self):
        outcomes, _ = self.run_probe({"host": "sso.test"})
        self.assertEqual(outcomes["sso.test"]["outcome"], "sign-in")
        outcomes, _ = self.run_probe({"host": "sso.test", "pages": ["/missing", "/login-page"]})
        self.assertEqual(outcomes["sso.test"]["outcome"], "page")
        outcomes, reasons = self.run_probe({"host": "sso.test", "namespace": "infra", "backend": "http://elsewhere"})
        self.assertEqual(outcomes["sso.test"]["outcome"], "failed")
        self.assertIn("service:port", reasons["sso.test"])

    def test_other_answers_are_neither_pages_nor_failures(self):
        outcomes, reasons = self.run_probe({"host": "www.test"}, {"host": "api.test", "path": "/api"}, {"host": "none.test"})
        self.assertEqual(outcomes["www.test"]["outcome"], "redirect")
        self.assertEqual(outcomes["api.test"]["outcome"], "refused")
        self.assertEqual(outcomes["none.test"]["outcome"], "answered")
        self.assertEqual(reasons, {})


class PageProbeWiring(unittest.TestCase):
    def test_alerts_and_scrape_job_exist(self):
        rules = (ROOT / "k8s/files/prometheus/rules.yaml").read_text()
        for alert in ("PageProbeFailing", "PageProbeBlind", "PageProbeStale"):
            self.assertIn(f"alert: {alert}", rules)
        config = (ROOT / "k8s/files/prometheus/prometheus.yml").read_text()
        self.assertIn("job_name: page-probes", config)
        self.assertIn("page-probe.__INTERNAL_DNS_ZONE__:9465", config)
        self.assertIn("platform/page-probe.yaml", (ROOT / "config/platform.env").read_text())

    def test_every_host_behind_a_sign_in_names_a_page_or_opts_out(self):
        guarded, named = set(), set()
        for path in sorted((ROOT / "k8s").glob("*/*.yaml")):
            for document in path.read_text().split("\n---"):
                if not re.search(r"^kind: Ingress$", document, re.M):
                    continue
                hosts = set(re.findall(r"^\s*- host: (\S+)", document, re.M))
                middlewares = re.search(r"router\.middlewares: (.*)", document)
                if middlewares and re.search(r"-sso@|-access", middlewares.group(1)):
                    guarded |= hosts
                if re.search(r"swirl-cloud\.io/page-probe(-backend|-path)?: ", document):
                    named |= hosts
        self.assertTrue(guarded)
        self.assertEqual(guarded - named, set(), "name a page that loads without a session (swirl-cloud.io/page-probe-backend "
                         "or -path) on one Ingress of each host, or opt out with swirl-cloud.io/page-probe: \"off\"")


if __name__ == "__main__":
    unittest.main()
