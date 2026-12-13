#!/usr/bin/env python3
"""Tests for ci/swirl-app-v2.gitlab-ci.yml shared CI template and pinned images (TODO §52, §64)."""

from pathlib import Path
import re
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "ci/swirl-app-v2.gitlab-ci.yml"
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")


class SharedAppCiTemplateTests(unittest.TestCase):
    def test_template_uses_digest_pinned_licensed_images_and_protected_promotion(self):
        data = yaml.safe_load(TEMPLATE.read_text(encoding="utf-8"))
        self.assertIn("stages", data)
        self.assertEqual(
            data["stages"],
            ["validate", "test", "package", "deploy-int", "dast-int", "promote-uat", "promote-prod"],
        )

        # Every image declared in the shared CI template must be pinned by @sha256 digest
        # and registered in config/third-party-licences.yaml.
        licences = yaml.safe_load((ROOT / "config/third-party-licences.yaml").read_text(encoding="utf-8"))
        known_repos = {c["name"] for c in licences.get("components") or licences.get("images") or []}
        for job_name, job in data.items():
            if not isinstance(job, dict) or "image" not in job:
                continue
            img = job["image"]["name"] if isinstance(job["image"], dict) else str(job["image"])
            self.assertRegex(img, DIGEST_RE, f"{job_name} image {img!r} is not pinned by @sha256")
            repo = img.split(":", 1)[0]
            self.assertIn(repo, known_repos, f"{job_name} image {repo!r} missing from third-party-licences.yaml")

        # Rootless BuildKit replaces archived Kaniko with registry layer caching & digest metadata.
        self.assertIn("swirl-package-image", data)
        self.assertIn("moby/buildkit", data[".swirl-buildkit"]["image"]["name"])
        self.assertIn("rootless", data[".swirl-buildkit"]["image"]["name"])
        self.assertNotIn("kaniko", TEMPLATE.read_text(encoding="utf-8").lower())
        pkg_script = "\n".join(data["swirl-package-image"]["script"])
        self.assertIn("buildctl-daemonless.sh", pkg_script)
        self.assertIn("--metadata-file", pkg_script)
        self.assertIn("--export-cache", pkg_script)

        # OWASP ZAP baseline DAST runs against int after deploy-int with optional high-finding gate.
        self.assertIn("swirl-dast-int", data)
        self.assertIn("zaproxy/zaproxy", data[".swirl-zap"]["image"]["name"])
        dast_script = "\n".join(data["swirl-dast-int"]["script"])
        self.assertIn("zap-baseline.py", dast_script)
        self.assertIn("SWIRL_DAST_BLOCK_ON_HIGH", dast_script)

        # Cosign signs pushed image digests via Vault/key without leaking to public transparency logs.
        self.assertIn("swirl-sign-image", data)
        self.assertIn("sigstore/cosign", data[".swirl-cosign"]["image"]["name"])
        sign_script = "\n".join(data["swirl-sign-image"]["script"])
        self.assertIn("cosign sign", sign_script)
        self.assertIn("--tlog-upload=false", sign_script)

        # int deploys automatically on default branch; uat & prod require tags and manual confirmation.
        self.assertNotEqual(data["swirl-deploy-int"].get("when"), "manual")
        self.assertEqual(data["swirl-deploy-int"]["environment"]["deployment_tier"], "development")
        # Doc-only commits skip deployment; monorepo path filter limits deploys to changed apps.
        deploy_rules = data["swirl-deploy-int"]["rules"]
        self.assertEqual(deploy_rules[0]["when"], "never")
        self.assertIn("**/*.md", deploy_rules[0]["changes"])
        self.assertIn("$SWIRL_APP_DIR/**/*", deploy_rules[1]["changes"])
        self.assertEqual(data["swirl-promote-uat"]["when"], "manual")
        self.assertEqual(data["swirl-promote-uat"]["environment"]["deployment_tier"], "staging")
        self.assertEqual(data["swirl-promote-prod"]["when"], "manual")
        self.assertEqual(data["swirl-promote-prod"]["environment"]["deployment_tier"], "production")
        self.assertEqual(data["swirl-promote-prod"]["rules"], [{"if": "$CI_COMMIT_TAG"}])


if __name__ == "__main__":
    unittest.main()
