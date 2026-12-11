#!/usr/bin/env python3
"""Tests for the 16 GiB small-company sizing profile k8s/files/sizing/light.yaml (TODO §63)."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
VALUES = {
    "publicDomain": "example.com",
    "internalDnsZone": "internal.example.com",
    "gitopsRepositoryURL": "https://example.com/swirl-cloud.git",
    "cloudflareAccessTeamName": "team",
    "appsEnabled": False,
    "deschedulerEnabled": True,
    "organizationName": "Example",
    "organizationSlug": "example",
}


def _to_mib(val):
    s = str(val)
    if s.endswith("Gi"):
        return int(float(s[:-2]) * 1024)
    if s.endswith("Mi"):
        return int(float(s[:-2]))
    if s.endswith("G"):
        return int(float(s[:-1]) * 953)
    if s.endswith("M"):
        return int(float(s[:-1]) * 0.953)
    return 0


class LightSizingProfileTests(unittest.TestCase):
    def test_light_profile_renders_cleanly_under_12_gib_memory_requests(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump({**VALUES, "sizingProfile": "light"}, f)
            f.flush()
            proc = subprocess.run(
                ["helm", "template", "swirl-cloud", str(ROOT / "k8s"),
                 "--namespace", "infra", "--skip-tests", "--values", f.name],
                capture_output=True, text=True, check=False,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        docs = [d for d in yaml.safe_load_all(proc.stdout) if d]

        total_mib = 0
        clamav_replicas = None
        gitlab_req_mib = None
        for d in docs:
            if d.get("kind") not in ("Deployment", "StatefulSet"):
                continue
            reps = d.get("spec", {}).get("replicas", 1) or 1
            name = d["metadata"]["name"]
            if name == "clamav":
                clamav_replicas = reps
            for c in d["spec"]["template"]["spec"]["containers"]:
                req_mib = _to_mib(c.get("resources", {}).get("requests", {}).get("memory", "0"))
                lim_mib = _to_mib(c.get("resources", {}).get("limits", {}).get("memory", "0"))
                if lim_mib > 0:
                    self.assertLessEqual(req_mib, lim_mib, f"{name}/{c['name']} request > limit")
                total_mib += req_mib * reps
                if name == "gitlab" and c["name"] == "gitlab":
                    gitlab_req_mib = req_mib

        self.assertEqual(clamav_replicas, 1)
        self.assertEqual(gitlab_req_mib, 2560)
        # Must stay strictly under 12 GiB (12288 MiB) so >= 4 GiB remains on a 16 GiB server!
        self.assertLessEqual(total_mib, 12288, f"light profile requested {total_mib} MiB (> 12 GiB budget)")

        # Root Application records sizingProfile: light
        root_app = next(d for d in docs if d["kind"] == "Application" and d["metadata"]["name"] == "swirl-cloud")
        self.assertEqual(root_app["spec"]["source"]["helm"]["valuesObject"]["sizingProfile"], "light")


if __name__ == "__main__":
    unittest.main()
