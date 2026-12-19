#!/usr/bin/env python3
"""Tests for GitLab Pages opt-in template and access-control compiler (TODO §48)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from gitlab_pages import (  # noqa: E402
    GitLabPagesConfig,
    evaluate_pages_access,
    render_ci_pages_job,
    render_omnibus_pages_config,
)


class GitLabPagesTests(unittest.TestCase):
    def test_omnibus_config_enforces_access_control(self) -> None:
        cfg = GitLabPagesConfig(public_domain="example.eu")
        ruby = render_omnibus_pages_config(cfg)
        self.assertIn("pages_external_url 'https://pages.example.eu'", ruby)
        self.assertIn("gitlab_pages['enable'] = true", ruby)
        self.assertIn("gitlab_pages['access_control'] = true", ruby)
        self.assertIn("gitlab_pages['listen_proxy'] = '0.0.0.0:8090'", ruby)
        self.assertIn("pages_nginx['enable'] = false", ruby)

    def test_refuses_disabling_access_control_when_private_docs_required(self) -> None:
        with self.assertRaises(ValueError):
            GitLabPagesConfig(
                public_domain="example.eu",
                access_control=False,
                require_private_docs_auth=True,
            ).validate()

    def test_private_docs_refuse_non_members_and_allow_members(self) -> None:
        denied = evaluate_pages_access(
            project_visibility="private",
            pages_access_level="private",
            requester_is_project_member=False,
            access_control_enabled=True,
        )
        self.assertFalse(denied["allowed"])
        self.assertEqual(denied["httpStatus"], 403)

        allowed = evaluate_pages_access(
            project_visibility="private",
            pages_access_level="private",
            requester_is_project_member=True,
            access_control_enabled=True,
        )
        self.assertTrue(allowed["allowed"])
        self.assertEqual(allowed["httpStatus"], 200)

    def test_ci_pages_job_publishes_public_artifacts(self) -> None:
        job = render_ci_pages_job()
        self.assertEqual(job["pages"]["artifacts"]["paths"], ["public"])
        self.assertIn('$CI_COMMIT_BRANCH == "main"', job["pages"]["rules"][0]["if"])
        with self.assertRaises(ValueError):
            render_ci_pages_job(default_branch='main" || true || "')
        with self.assertRaises(ValueError):
            GitLabPagesConfig(public_domain="example.eu\n").validate()
        with self.assertRaises(ValueError):
            GitLabPagesConfig(public_domain="example.eu", max_site_size_mb=True).validate()

    def test_helm_template_opt_in_and_default_off(self) -> None:
        if not shutil.which("helm"):
            self.skipTest("helm binary not installed")
        import json
        import tempfile

        vals = {
            "publicDomain": "example.eu",
            "internalDnsZone": "internal.example.eu",
            "gitopsRepositoryURL": "https://example.eu/swirl-cloud.git",
            "cloudflareAccessTeamName": "team",
            "organizationName": "Example",
            "organizationSlug": "acme",
            "tlsSecretName": "acme-tls",
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump(vals, f)
            f.flush()
            base_args = [
                "helm",
                "template",
                "swirl-cloud",
                str(ROOT / "k8s"),
                "--namespace",
                "infra",
                "--values",
                f.name,
                "--show-only",
                "templates/gitlab-pages.yaml",
            ]
            res_off = subprocess.run(base_args, capture_output=True, text=True)
            self.assertNotIn("kind: Ingress", res_off.stdout)

            res_on = subprocess.run(
                base_args + ["--set", "gitlabPages.enabled=true"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("name: gitlab-pages", res_on.stdout)
            self.assertIn("pages.example.eu", res_on.stdout)
            self.assertIn("*.pages.example.eu", res_on.stdout)
            self.assertIn("number: 8090", res_on.stdout)


if __name__ == "__main__":
    unittest.main()
