#!/usr/bin/env python3
"""Live HTTP serving & security header tests for /console/ on cloud-api.py and swirl-dev.py."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class CloudConsoleLiveTests(unittest.TestCase):
    def test_console_served_with_strict_headers_and_traversal_refused(self) -> None:
        api = _load("cloud_api_console_live", "scripts/cloud-api.py")
        dev = _load("swirl_dev_console_live", "scripts/swirl-dev.py")

        with tempfile.TemporaryDirectory() as tmp:
            summary = dev.seed_sandbox(tmp, org="demo", project="starter")
            self.assertTrue((pathlib.Path(summary["console_dir"]) / "index.html").is_file())

            plane = cp.CloudControlPlane(summary["db_path"], driver=cozystack_driver.InMemoryCozystackDriver())
            srv = api.ThreadingHTTPServer(
                ("127.0.0.1", 0),
                api.make_handler(plane, {}, console_dir=summary["console_dir"], trust_forward_auth=True),
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                with urlopen(f"{base}/console/", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))
                    self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                    self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
                    body = resp.read().decode("utf-8")
                    self.assertIn("Swirl Cloud Console", body)

                with urlopen(f"{base}/console/console.js", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn("application/javascript", resp.headers.get("Content-Type", ""))

                with urlopen(f"{base}/console/docs/getting-started/overview", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    docs_html = resp.read().decode("utf-8")
                    self.assertIn('href="/console/console.css"', docs_html)
                    self.assertIn('src="/console/console.js"', docs_html)

                # Path traversal & arbitrary file access MUST return 404
                for bad in ("/console/../keys.json", "/console/../../etc/passwd", "/console/nonexistent.txt"):
                    with self.assertRaises(HTTPError) as ctx:
                        urlopen(f"{base}{bad}", timeout=5)
                    self.assertEqual(ctx.exception.code, 404)
                    ctx.exception.close()

                # ForwardAuth SSO session from Homepage OAuth2 Proxy -> /v1/me + spawn VPC & inspect YAML
                sso_headers = {
                    "X-Auth-Request-User": "alice.ops",
                    "X-Auth-Request-Groups": "access-portal,access-cloud-console",
                }
                with urlopen(Request(f"{base}/v1/me", headers=sso_headers), timeout=5) as resp:
                    self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                    self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
                    me = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(me["actor"], "alice.ops")
                    self.assertEqual(me["role"], "developer")
                    self.assertEqual(me["auth_mode"], "forward-auth")

                # Cross-origin WebSocket console upgrade MUST be refused with 403 before ticket check
                ws_base_hdrs = {
                    "Upgrade": "websocket",
                    "Connection": "Upgrade",
                    "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                }
                for bad_origin in ("https://evil.example", "null", "http://127.0.0.1:9999"):
                    with self.assertRaises(HTTPError) as ctx:
                        urlopen(
                            Request(
                                f"{base}/v1/vms/res_demo/console/serial",
                                headers={**ws_base_hdrs, "Origin": bad_origin},
                            ),
                            timeout=5,
                        )
                    self.assertEqual(ctx.exception.code, 403, bad_origin)
                    ctx.exception.close()

                # Same-origin WebSocket request passes Origin gate and reaches ticket check (401)
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(
                        Request(
                            f"{base}/v1/vms/res_demo/console/serial",
                            headers={**ws_base_hdrs, "Origin": base},
                        ),
                        timeout=5,
                    )
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

                # Helper unit assertions: _ws_origin_allowed & _read_http_bytes cap
                self.assertTrue(api._ws_origin_allowed("https://cloud.example.eu", "cloud.example.eu:8090", "cloud.example.eu"))
                self.assertFalse(api._ws_origin_allowed("https://evil.example", "cloud.example.eu", "cloud.example.eu"))
                self.assertTrue(api._ws_origin_allowed("", "cloud.example.eu"))

                class _BigResp:
                    def read(self, n=-1):
                        return b"x" * (n if n > 0 else 100)

                with self.assertRaises(ValueError):
                    api._read_http_bytes(_BigResp(), limit=16)

                create_req = Request(
                    f"{base}/v1/projects/acme/core/resources",
                    data=json.dumps({
                        "kind": "network", "name": "vpc-prod", "size": "standard",
                        "region": "eu-west-1", "spec": {"cidr": "10.90.0.0/24"}, "reconcile": True,
                    }).encode("utf-8"),
                    headers={**sso_headers, "Content-Type": "application/json", "Idempotency-Key": "k-net-1"},
                    method="POST",
                )
                with urlopen(create_req, timeout=5) as resp:
                    created = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(created["resource"]["actual_state"], "running")
                    res_id = created["resource"]["id"]

                with urlopen(Request(f"{base}/v1/projects/acme/core/resources/{res_id}/manifests", headers=sso_headers), timeout=5) as resp:
                    man = json.loads(resp.read().decode("utf-8"))
                    self.assertIn("Subnet", man["yaml"])

                # Unauthorized group is rejected
                bad_headers = {"X-Auth-Request-User": "bob.sales", "X-Auth-Request-Groups": "sales"}
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(Request(f"{base}/v1/me", headers=bad_headers), timeout=5)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()
            finally:
                srv.shutdown()
                srv.server_close()
                plane.close()


if __name__ == "__main__":
    unittest.main()
