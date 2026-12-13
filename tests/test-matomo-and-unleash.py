#!/usr/bin/env python3
"""Tests for opt-in Matomo (GPL-3.0-or-later) and Unleash (Apache-2.0) templates."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")


class MatomoAndUnleashTemplateTests(unittest.TestCase):
    def _render(self, template: str, extra: dict | None = None) -> list[dict]:
        vals = {
            "publicDomain": "example.eu",
            "internalDnsZone": "internal.example.eu",
            "gitopsRepositoryURL": "https://example.eu/swirl-cloud.git",
            "cloudflareAccessTeamName": "team",
            "organizationName": "Example",
            "organizationSlug": "example",
            "tlsSecretName": "example-tls",
        }
        if extra:
            vals.update(extra)
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump(vals, f)
            f.flush()
            proc = subprocess.run(
                [
                    "helm", "template", "swirl-cloud", str(ROOT / "k8s"),
                    "--namespace", "infra", "--values", f.name,
                    "--show-only", template,
                ],
                capture_output=True, text=True, check=False,
            )
        if proc.returncode != 0:
            if "could not find template" in proc.stderr or not proc.stdout.strip():
                return []
            self.fail(proc.stderr)
        return [d for d in yaml.safe_load_all(proc.stdout) if d]

    def test_matomo_opt_in_enforces_cnil_config_cronjob_archiving_and_split_ingress(self) -> None:
        self.assertEqual(self._render("templates/matomo.yaml"), [])
        docs = self._render("templates/matomo.yaml", {"matomo": {"enabled": True}})
        kinds = [d["kind"] for d in docs]
        self.assertIn("CronJob", kinds)
        self.assertEqual(kinds.count("Ingress"), 2)

        cm = next(d for d in docs if d["kind"] == "ConfigMap")
        ini = cm["data"]["cnil.ini.php"]
        self.assertIn("enable_browser_archiving_triggering = 0", ini)
        self.assertIn("enable_marketplace = 0", ini)
        self.assertIn("ip_address_mask_length = 2", ini)
        self.assertIn("delete_reports_older_than = 25", ini)

        cj = next(d for d in docs if d["kind"] == "CronJob")
        self.assertEqual(cj["spec"]["concurrencyPolicy"], "Forbid")
        self.assertGreater(cj["spec"]["startingDeadlineSeconds"], 0)
        self.assertRegex(cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["image"], DIGEST_RE)

        ingresses = {d["metadata"]["name"]: d for d in docs if d["kind"] == "Ingress"}
        self.assertIn("matomo-tracking-ratelimit", ingresses["matomo-tracking"]["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.middlewares"])
        self.assertIn("platform-access-matomo", ingresses["matomo-ui"]["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.middlewares"])

    def test_unleash_opt_in_enforces_no_telemetry_ro_fs_and_digest_pin(self) -> None:
        self.assertEqual(self._render("templates/unleash.yaml"), [])
        docs = self._render("templates/unleash.yaml", {"featureFlags": {"enabled": True}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "Service", "Deployment", "Ingress", "NetworkPolicy"})
        dep = by_kind["Deployment"]
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        c = pod_spec["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        env = {e["name"]: e["value"] for e in c["env"]}
        self.assertEqual(env["CHECK_VERSION"], "false")
        self.assertEqual(env["TELEMETRY_ENABLED"], "false")
        self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "flags.example.eu")


if __name__ == "__main__":
    unittest.main()
