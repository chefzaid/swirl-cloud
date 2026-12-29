#!/usr/bin/env python3
"""Tests for shared cloud validation primitives (scripts/lib/cloud_validation.py)."""

from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_validation as cv  # noqa: E402


class CloudValidationTest(unittest.TestCase):
    def test_strict_bool_strict_int_safe_write_and_md_cell(self):
        self.assertTrue(cv.strict_bool(True, "flag"))
        self.assertFalse(cv.strict_bool(None, "flag", default=False))
        with self.assertRaises(ValueError):
            cv.strict_bool("false", "flag")
        with self.assertRaises(ValueError):
            cv.strict_bool(1, "flag")

        self.assertEqual(cv.strict_int("42", "count"), 42)
        self.assertEqual(cv.strict_int(None, "count", default=7, allow_none=True), 7)
        self.assertEqual(cv.strict_int(3.0, "count", allow_whole_float=True), 3)
        with self.assertRaises(ValueError):
            cv.strict_int(True, "count")
        with self.assertRaises(ValueError):
            cv.strict_int(3.5, "count", allow_whole_float=True)

        self.assertEqual(cv.md_cell("a|b\nc\\d"), "a\\|b c\\\\d")
        self.assertEqual(cv.md_cell("a|b", escape_backslashes=False, pipe_replacement="/"), "a/b")
        self.assertEqual(cv.md_cell("`x`|y", escape_backslashes=False, escape_backticks=True), "\\`x\\`\\|y")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "sub/file.txt"
            cv.safe_write_text(out, "hello", mode=0o600, mkdir=True, base=root)
            self.assertEqual(out.read_text(encoding="utf-8"), "hello")
            link = root / "link.txt"
            link.symlink_to(out)
            with self.assertRaises(ValueError):
                cv.safe_write_text(link, "nope", label="artifact")

    def test_slug_cidr_and_ssrf_guards(self):
        self.assertEqual(cv.validate_slug("acme-web-01", "project"), "acme-web-01")
        self.assertEqual(cv.validate_slug("a", "label"), "a")
        for bad in ("", "-bad", "bad-", "BadUpper", "a" * 64, "acme\n"):
            with self.assertRaises(ValueError):
                cv.validate_slug(bad, "slug")

        net = cv.validate_cidr("198.51.100.0/24")
        self.assertEqual(str(net), "198.51.100.0/24")
        with self.assertRaises(ValueError):
            cv.validate_cidr("198.51.100.5/24", strict=True)
        with self.assertRaises(ValueError):
            cv.validate_cidr(True)  # type: ignore[arg-type]

        self.assertEqual(
            cv.validate_https_url_no_ssrf("https://hooks.acme.example.eu/deploy"),
            "https://hooks.acme.example.eu/deploy",
        )
        for bad_url in (
            "http://hooks.acme.example.eu/deploy",
            "https://localhost:8443/hook",
            "https://app.localhost/hook",
            "https://vault:8200/v1/sys/health",
            "https://prometheus:9090/api/v1/query",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://vault.infra.svc:8200/v1",
            "https://svc.infra.svc.cluster.local/api",
            "https://127.0.0.1/hook",
            "https://[::1]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[::ffff:10.43.0.1]/api",
            "https://169.254.169.254/latest/meta-data",
            "https://10.43.0.1/api",
            "https://100.64.0.1/api",
            "https://[2002:7f00:0001::1]/hook",
            "https://hooks.acme.example.eu/deploy\r\nX-Evil: 1",
        ):
            with self.assertRaises(ValueError, msg=f"Should have blocked {bad_url}"):
                cv.validate_https_url_no_ssrf(bad_url)


if __name__ == "__main__":
    unittest.main()
