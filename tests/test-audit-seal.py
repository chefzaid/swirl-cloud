#!/usr/bin/env python3
"""Guards for the daily audit seal (scripts/audit-seal.py) against a fake
Elasticsearch: a day's documents are paged through a point in time, oldest
first, and the point in time is released; each manifest names its files'
hashes and links to the previous day's manifest; verify finds a changed file,
an extra file, a removed or reordered day and a bad signature; a sealed day is
never rewritten and an earlier day cannot be added after a later one; after
downtime every missing day is sealed in order. With a time-stamping authority each
manifest gets an RFC 3161 token; a failed stamp leaves the day sealed and `stamp`
retries it; from the first stamped day on, a missing, foreign or other-content
token is a problem, and earlier days are not."""
from datetime import date
import gzip
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from tsa_fixture import LocalTSA  # noqa: E402
spec = importlib.util.spec_from_file_location("seal", ROOT / "scripts/audit-seal.py")
seal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seal)


class FakeElasticsearch:
    def __init__(self, documents=5):
        self.documents, self.calls = documents, []

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path.endswith("/_pit?keep_alive=5m&ignore_unavailable=true&allow_no_indices=true"):
            return {"id": f"pit-{path.split('/')[1]}"}
        if path == "/_search":
            start = body.get("search_after", [-1])[0] + 1
            hits = [{"_index": "identity-audit-2026.11", "_id": f"d{n}", "_source": {"@timestamp": n, "user": f"u{n}"},
                     "sort": [n]} for n in range(start, min(start + seal.PAGE, self.documents))]
            return {"pit_id": body["pit"]["id"], "hits": {"hits": hits}}
        if path == "/_pit" and method == "DELETE":
            return {}
        raise AssertionError(path)


class Seal(unittest.TestCase):
    def setUp(self):
        self.output = Path(self.enterContext(tempfile.TemporaryDirectory())) / "seals"
        self.enterContext(mock.patch.object(seal, "PAGE", 2))

    def seal_day(self, day, documents=5, **kwargs):
        return seal.seal(date.fromisoformat(day), self.output, request=FakeElasticsearch(documents), **kwargs)

    def test_export_pages_oldest_first_and_releases_the_point_in_time(self):
        fake = FakeElasticsearch(5)
        target = self.output.parent / "x.ndjson.gz"
        self.assertEqual(5, seal.export("identity-audit-*", date(2026, 11, 28), target, fake))
        lines = [json.loads(line) for line in gzip.open(target, "rt")]
        self.assertEqual(["d0", "d1", "d2", "d3", "d4"], [line["_id"] for line in lines])
        searches = [body for method, path, body in fake.calls if path == "/_search"]
        self.assertEqual(3, len(searches))
        self.assertEqual([1], searches[1]["search_after"])
        self.assertEqual({"gte": "2026-11-28T00:00:00+00:00", "lt": "2026-11-29T00:00:00+00:00"},
                         searches[0]["query"]["bool"]["filter"][0]["range"]["@timestamp"])
        self.assertEqual(("DELETE", "/_pit"), fake.calls[-1][:2])

    def test_the_chain_links_each_day_to_the_previous_one(self):
        first, manifest1 = self.seal_day("2026-11-27")
        second, manifest2 = self.seal_day("2026-11-28")
        self.assertIsNone(manifest1["previous_manifest_sha256"])
        self.assertEqual(seal.sha256(first / "MANIFEST.json"), manifest2["previous_manifest_sha256"])
        self.assertEqual({"identity.ndjson.gz", "kubernetes.ndjson.gz", "database.ndjson.gz", "security-findings.ndjson.gz",
                          "vault.ndjson.gz", "gitlab.ndjson.gz", "host.ndjson.gz"}, set(manifest2["files"]))

    def test_vault_records_come_from_its_container_only(self):
        fake = FakeElasticsearch(1)
        seal.seal(date(2026, 11, 28), self.output, request=fake)
        pits = [path for method, path, body in fake.calls if "_pit?" in path]
        self.assertIn("/kubernetes-logs-v2-*/_pit?keep_alive=5m&ignore_unavailable=true&allow_no_indices=true", pits)
        filters = [body["query"]["bool"]["filter"] for method, path, body in fake.calls
                   if path == "/_search" and len(body["query"]["bool"]["filter"]) == 2]
        self.assertTrue(filters)
        self.assertEqual({"term": {"kubernetes.container_name": "vault"}}, filters[0][1])
        self.assertEqual([], seal.verify(self.output))

    def test_tampering_shows(self):
        first, _ = self.seal_day("2026-11-26")
        second, _ = self.seal_day("2026-11-27")
        third, _ = self.seal_day("2026-11-28")
        target = second / "identity.ndjson.gz"
        target.chmod(0o600)
        with gzip.open(target, "at") as handle:
            handle.write('{"forged": true}\n')
        (third / "extra.txt").write_text("x")
        problems = seal.verify(self.output)
        self.assertIn("2026-11-27: identity.ndjson.gz was changed", problems)
        self.assertIn("2026-11-28: extra.txt is not in the manifest", problems)
        shutil.rmtree(second)
        self.assertIn("2026-11-28: does not follow 2026-11-26 (a day was removed or changed)", seal.verify(self.output))

        # Path traversal entry in MANIFEST.json must be rejected
        mpath = first / "MANIFEST.json"
        mpath.chmod(0o600)
        mdoc = json.loads(mpath.read_text())
        mdoc["files"]["../escape.gz"] = {"sha256": "0" * 64, "documents": 0}
        mpath.write_text(json.dumps(mdoc))
        trav_problems = seal.file_problems(first, mdoc)
        self.assertTrue(any("invalid manifest filename" in p for p in trav_problems))

        # Flag injection on ssh-keygen args and non-date day dir names must be rejected
        with self.assertRaises(ValueError):
            seal.ssh_sign("-evil-key", first / "MANIFEST.json")
        sig_probs = seal.signature_problems(first, "-bad-signers", "evidence")
        self.assertTrue(sig_probs)
        (self.output / "not-a-date").mkdir()
        self.assertNotIn(self.output / "not-a-date", seal.days(self.output))

    def test_a_sealed_day_is_never_rewritten_and_no_day_is_added_before_the_last(self):
        self.seal_day("2026-11-28")
        with self.assertRaisesRegex(SystemExit, "already sealed"):
            self.seal_day("2026-11-28")
        with self.assertRaisesRegex(SystemExit, "would break the chain"):
            self.seal_day("2026-11-20")

    def test_failed_seal_cleans_up_partial_dir_and_refuses_symlinked_output(self):
        def failing_request(method, path, body=None):
            raise RuntimeError("elasticsearch unreachable")

        with self.assertRaisesRegex(RuntimeError, "unreachable"):
            seal.seal(date(2026, 11, 29), self.output, request=failing_request)
        self.assertFalse((self.output / ".2026-11-29.partial").exists())

        sym_out = self.output.parent / "sym-seals"
        sym_out.symlink_to(self.output)
        with self.assertRaisesRegex(SystemExit, "symlinked directory"):
            seal.seal(date(2026, 11, 29), sym_out, request=FakeElasticsearch(1))

    def test_pending_days_after_downtime(self):
        self.assertEqual([date(2026, 11, 29)], seal.pending_days(self.output, today=date(2026, 11, 30)))
        self.seal_day("2026-11-25")
        self.assertEqual([date(2026, 11, 26), date(2026, 11, 27), date(2026, 11, 28), date(2026, 11, 29)],
                         seal.pending_days(self.output, today=date(2026, 11, 30)))
        self.assertEqual([], seal.pending_days(self.output, today=date(2026, 11, 26)))
        after_long_downtime = date(2027, 1, 30)
        with self.assertRaisesRegex(SystemExit, "have no seal"):
            seal.pending_days(self.output, today=after_long_downtime)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen is required")
    def test_a_missing_signing_key_stops_before_any_export(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(seal, "seal") as sealing:
            with self.assertRaisesRegex(SystemExit, "is not a readable file"):
                seal.main(["seal", "--day", "2026-11-01", "--output-dir", directory, "--sign-key", str(Path(directory) / "missing")])
            sealing.assert_not_called()
            self.assertEqual([], list(Path(directory).iterdir()))

    def test_signatures(self):
        keys = self.output.parent / "keys"
        keys.mkdir()
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(keys / "k")], check=True)
        signers = keys / "allowed_signers"
        signers.write_text(f'evidence namespaces="{seal.NAMESPACE}" {(keys / "k.pub").read_text()}')
        self.seal_day("2026-11-27", sign_key=keys / "k")
        second, _ = self.seal_day("2026-11-28", sign_key=keys / "k")
        self.assertEqual([], seal.verify(self.output, signers))
        unsigned = self.seal_day("2026-11-29")[0]
        self.assertIn("2026-11-29: unsigned", seal.verify(self.output, signers))
        shutil.rmtree(unsigned)
        manifest = second / "MANIFEST.json"
        manifest.chmod(0o600)
        manifest.write_text(manifest.read_text().replace('"documents": 5', '"documents": 4', 1))
        self.assertIn("2026-11-28: the signature does not verify", seal.verify(self.output, signers))


class Timestamps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.tsa = LocalTSA(Path(cls.folder.name) / "tsa")
        cls.other = LocalTSA(Path(cls.folder.name) / "other")

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def setUp(self):
        self.output = Path(self.enterContext(tempfile.TemporaryDirectory())) / "seals"
        self.enterContext(mock.patch.object(seal, "PAGE", 2))
        self.failing = False

    def stamper(self, path, tsa=None):
        if self.failing:
            raise seal.timestamp.TimestampError("the TSA did not answer")
        return seal.timestamp.stamp(path, "https://tsa.example/", (tsa or self.tsa).ca, send=(tsa or self.tsa).send)

    def seal_day(self, day, stamped=True):
        return seal.seal(date.fromisoformat(day), self.output, request=FakeElasticsearch(3),
                         stamper=self.stamper if stamped else None)[0]

    def test_each_day_is_stamped_from_the_first_stamped_one(self):
        self.seal_day("2026-11-26", stamped=False)
        first = self.seal_day("2026-11-27")
        self.seal_day("2026-11-28")
        self.assertTrue((first / seal.TOKEN).is_file())
        self.assertEqual([], seal.verify(self.output, tsa_ca=self.tsa.ca))
        self.assertEqual([], seal.file_problems(first, json.loads((first / "MANIFEST.json").read_text())))
        # A day after it without a token, or with one from another authority, is a problem.
        (self.output / "2026-11-28" / seal.TOKEN).unlink()
        self.assertEqual(["2026-11-28: " + str(self.output / "2026-11-28" / "MANIFEST.json") + " has no time-stamp token"],
                         seal.verify(self.output, tsa_ca=self.tsa.ca))
        self.stamper(self.output / "2026-11-28" / "MANIFEST.json", tsa=self.other)
        self.assertEqual(1, len(seal.verify(self.output, tsa_ca=self.tsa.ca)))
        # Without --tsa-ca nothing about tokens is checked.
        self.assertEqual([], seal.verify(self.output))

    def test_a_failed_stamp_leaves_the_day_sealed_and_is_retried(self):
        self.seal_day("2026-11-27")
        self.failing = True
        missed = self.seal_day("2026-11-28")
        self.assertFalse((missed / seal.TOKEN).exists())
        self.assertEqual(1, len(seal.verify(self.output, tsa_ca=self.tsa.ca)))
        self.failing = False
        self.assertEqual(["2026-11-28"], seal.stamp(self.output, self.stamper))
        self.assertEqual([], seal.verify(self.output, tsa_ca=self.tsa.ca))
        self.assertEqual([], seal.stamp(self.output, self.stamper))

    def test_a_changed_manifest_breaks_its_token(self):
        day = self.seal_day("2026-11-27")
        manifest = day / "MANIFEST.json"
        manifest.chmod(0o600)
        manifest.write_text(manifest.read_text().replace('"documents": 3', '"documents": 2', 1))
        self.assertTrue(any("2026-11-27" in problem and "verif" in problem.lower()
                            for problem in seal.verify(self.output, tsa_ca=self.tsa.ca)))

    def test_stamping_needs_the_authority(self):
        with self.assertRaises(SystemExit):
            seal.main(["stamp", "--output-dir", str(self.output), "--tsa-url", "https://tsa.example/",
                       "--tsa-ca", str(self.output / "missing.pem")])


if __name__ == "__main__":
    unittest.main()
