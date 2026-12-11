#!/usr/bin/env python3
"""Live HTTP serving & security header tests for /console/ on cloud-api.py and swirl-dev.py."""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import urlopen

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
                api.make_handler(plane, {}, console_dir=summary["console_dir"]),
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

                # Path traversal & arbitrary file access MUST return 404
                for bad in ("/console/../keys.json", "/console/../../etc/passwd", "/console/nonexistent.txt"):
                    with self.assertRaises(HTTPError) as ctx:
                        urlopen(f"{base}{bad}", timeout=5)
                    self.assertEqual(ctx.exception.code, 404)
                    ctx.exception.close()
            finally:
                srv.shutdown()
                srv.server_close()
                plane.close()


if __name__ == "__main__":
    unittest.main()
