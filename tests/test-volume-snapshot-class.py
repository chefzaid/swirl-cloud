#!/usr/bin/env python3
"""Tests for Longhorn CSI VolumeSnapshotClass definitions (TODO §49)."""

from __future__ import annotations

import json
import pathlib
import subprocess
import tempfile
import unittest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE_VALUES = {
    "publicDomain": "example.com",
    "internalDnsZone": "internal.example.com",
    "gitopsRepositoryURL": "https://example.com/swirl-cloud.git",
    "cloudflareAccessTeamName": "team",
    "organizationName": "Example",
    "organizationSlug": "example",
    "tlsSecretName": "example-origin-tls",
}


class VolumeSnapshotClassTests(unittest.TestCase):
    def test_renders_local_snapshot_and_offsite_backup_classes(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump(BASE_VALUES, f)
            f.flush()
            r = subprocess.run(
                ["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--namespace", "infra",
                 "--values", f.name, "--show-only", "templates/volume-snapshot-class.yaml"],
                capture_output=True, text=True, check=True,
            )
        docs = [d for d in yaml.safe_load_all(r.stdout) if d]
        by_name = {d["metadata"]["name"]: d for d in docs}
        self.assertEqual({"longhorn-snapshot", "longhorn-backup"}, set(by_name))

        snap = by_name["longhorn-snapshot"]
        self.assertEqual("driver.longhorn.io", snap["driver"])
        self.assertEqual("Delete", snap["deletionPolicy"])
        self.assertEqual("snap", snap["parameters"]["type"])

        bak = by_name["longhorn-backup"]
        self.assertEqual("driver.longhorn.io", bak["driver"])
        self.assertEqual("Retain", bak["deletionPolicy"])
        self.assertEqual("bak", bak["parameters"]["type"])


if __name__ == "__main__":
    unittest.main()
