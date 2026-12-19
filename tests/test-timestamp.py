#!/usr/bin/env python3
"""Guards for RFC 3161 time-stamp tokens (scripts/lib/timestamp.py): a token from
the TSA is checked and kept beside the file, states its time, and verifies only for
the same content and the TSA's own authority; a foreign or unreachable TSA leaves
no token. Only the file's digest is sent."""
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
sys.path.insert(0, str(ROOT / "tests"))
import timestamp  # noqa: E402
from tsa_fixture import LocalTSA  # noqa: E402


class Tokens(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.tsa = LocalTSA(Path(cls.folder.name) / "tsa")
        cls.other = LocalTSA(Path(cls.folder.name) / "other")

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.file = Path(work.name) / "MANIFEST.json"
        self.file.write_text('{"day": "2026-12-09"}\n')

    def test_a_token_is_kept_and_verifies(self):
        when = timestamp.stamp(self.file, "https://tsa.example/", self.tsa.ca, send=self.tsa.send)
        self.assertLess(abs(datetime.now(timezone.utc) - when), timedelta(minutes=2))
        self.assertTrue(timestamp.token_path(self.file).is_file())
        self.assertEqual(when, timestamp.verify(self.file, self.tsa.ca))
        url, query = self.tsa.queries[-1]
        self.assertEqual("https://tsa.example/", url)
        # The query carries the digest, never the content.
        self.assertIn(hashlib.sha256(self.file.read_bytes()).digest(), query)
        self.assertNotIn(b"2026-12-09", query)

    def test_changed_content_does_not_verify(self):
        timestamp.stamp(self.file, "https://tsa.example/", self.tsa.ca, send=self.tsa.send)
        self.file.write_text('{"day": "2026-12-08"}\n')
        with self.assertRaises(timestamp.TimestampError):
            timestamp.verify(self.file, self.tsa.ca)

    def test_another_authority_is_refused_and_nothing_is_kept(self):
        with self.assertRaises(timestamp.TimestampError):
            timestamp.stamp(self.file, "https://tsa.example/", self.tsa.ca, send=self.other.send)
        self.assertFalse(timestamp.token_path(self.file).exists())
        timestamp.stamp(self.file, "https://tsa.example/", self.other.ca, send=self.other.send)
        with self.assertRaises(timestamp.TimestampError):
            timestamp.verify(self.file, self.tsa.ca)

    def test_an_unreachable_or_garbled_tsa_leaves_no_token(self):
        def unreachable(url, query):
            raise OSError("connection refused")
        for send in (unreachable, lambda url, query: b"not a reply"):
            with self.subTest(send=send), self.assertRaises(timestamp.TimestampError):
                timestamp.stamp(self.file, "https://tsa.example/", self.tsa.ca, send=send)
            self.assertFalse(timestamp.token_path(self.file).exists())
        with self.assertRaises(timestamp.TimestampError):
            timestamp.verify(self.file, self.tsa.ca)

    def test_command_line(self):
        self.assertEqual(1, timestamp.main(["verify", str(self.file), "--tsa-ca", str(self.tsa.ca)]))
        with self.assertRaises(timestamp.TimestampError):
            timestamp.post("file:///etc/passwd", b"query")

    def test_symlink_token_target_refused(self):
        target = timestamp.token_path(self.file)
        decoy = self.file.parent / "decoy.txt"
        decoy.write_text("keep")
        target.symlink_to(decoy)
        with self.assertRaises(timestamp.TimestampError):
            timestamp.stamp(self.file, "https://tsa.example/", self.tsa.ca, send=self.tsa.send)
        self.assertEqual(decoy.read_text(), "keep")


if __name__ == "__main__":
    unittest.main()
