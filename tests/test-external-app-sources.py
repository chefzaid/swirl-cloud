#!/usr/bin/env python3
"""Tests for allowlisted Helm chart & prebuilt OCI image source compiler (TODO §52)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from external_app_sources import (  # noqa: E402
    compile_helm_chart_source,
    compile_prebuilt_image_source,
)

DIGEST = "sha256:" + "a" * 64


class ExternalAppSourcesTests(unittest.TestCase):
    def test_prebuilt_image_mirrors_and_pins_by_digest(self) -> None:
        plan = compile_prebuilt_image_source(
            app_name="docs-site",
            upstream_image=f"ghcr.io/example-org/docs:1.4.2@{DIGEST}",
            internal_registry="registry.example.eu",
            internal_group="platform",
            allowed_registries={"ghcr.io", "docker.io"},
        )
        self.assertEqual(
            plan["internalImageRef"],
            f"registry.example.eu/platform/mirrors/example-org/docs@{DIGEST}",
        )
        self.assertEqual(plan["mirrorCommand"][0], "crane")
        self.assertEqual(plan["trivyScanCommand"][0], "trivy")

    def test_refuses_unallowlisted_registry_or_latest_tag(self) -> None:
        with self.assertRaises(ValueError):
            compile_prebuilt_image_source(
                app_name="docs-site",
                upstream_image=f"evil.invalid/app:1.0@{DIGEST}",
                internal_registry="registry.example.eu",
                internal_group="platform",
                allowed_registries={"ghcr.io"},
            )
        with self.assertRaises(ValueError):
            compile_prebuilt_image_source(
                app_name="docs-site",
                upstream_image="ghcr.io/example-org/docs:LATEST",
                resolved_digest=DIGEST,
                internal_registry="registry.example.eu",
                internal_group="platform",
                allowed_registries={"ghcr.io"},
            )
        with self.assertRaises(ValueError):
            compile_prebuilt_image_source(
                app_name="docs-site",
                upstream_image=f"ghcr.io/example-org/docs:1.0@{DIGEST}",
                internal_registry="--insecure",
                internal_group="platform",
                allowed_registries={"ghcr.io"},
            )
        with self.assertRaises(ValueError):
            compile_helm_chart_source(
                app_name="wiki",
                namespace="wiki-int",
                chart_repo_url="https://charts.example.eu/stable",
                chart_name="bookstack",
                chart_version="2.3.1",
                values_file="infra/values.yaml",
                project_repo_url="https://user:pass@gitlab.example.eu/team/wiki.git",
                allowed_chart_repos={"https://charts.example.eu/stable"},
                internal_registry="registry.example.eu",
                internal_group="platform",
                images=[{"upstream": "ghcr.io/example-org/bookstack:24.10.1", "digest": DIGEST}],
                allowed_registries={"ghcr.io"},
            )

    def test_helm_chart_source_renders_multisource_app_and_internal_mirror(self) -> None:
        plan = compile_helm_chart_source(
            app_name="wiki",
            namespace="wiki-int",
            chart_repo_url="https://charts.example.eu/stable",
            chart_name="bookstack",
            chart_version="2.3.1",
            values_file="infra/values-int.yaml",
            project_repo_url="https://gitlab.example.eu/team/wiki.git",
            allowed_chart_repos={"https://charts.example.eu/stable"},
            internal_registry="registry.example.eu",
            internal_group="platform",
            images=[{"upstream": "ghcr.io/example-org/bookstack:24.10.1", "digest": DIGEST}],
            allowed_registries={"ghcr.io"},
        )
        app = plan["argocdApplication"]
        self.assertEqual(app["spec"]["sources"][0]["chart"], "bookstack")
        self.assertEqual(app["spec"]["sources"][0]["targetRevision"], "2.3.1")
        self.assertEqual(app["spec"]["sources"][1]["ref"], "values")
        self.assertEqual(len(plan["mirroredImages"]), 1)

    def test_refuses_unallowlisted_chart_repo_or_path_traversal(self) -> None:
        with self.assertRaises(ValueError):
            compile_helm_chart_source(
                app_name="wiki",
                namespace="wiki-int",
                chart_repo_url="https://unknown.invalid/charts",
                chart_name="bookstack",
                chart_version="2.3.1",
                values_file="infra/values.yaml",
                project_repo_url="https://gitlab.example.eu/team/wiki.git",
                allowed_chart_repos={"https://charts.example.eu/stable"},
                internal_registry="registry.example.eu",
                internal_group="platform",
                images=[{"upstream": "ghcr.io/example-org/bookstack:24.10.1", "digest": DIGEST}],
                allowed_registries={"ghcr.io"},
            )
        with self.assertRaises(ValueError):
            compile_helm_chart_source(
                app_name="wiki",
                namespace="wiki-int",
                chart_repo_url="https://charts.example.eu/stable",
                chart_name="bookstack",
                chart_version="2.3.1",
                values_file="../../etc/passwd",
                project_repo_url="https://gitlab.example.eu/team/wiki.git",
                allowed_chart_repos={"https://charts.example.eu/stable"},
                internal_registry="registry.example.eu",
                internal_group="platform",
                images=[{"upstream": "ghcr.io/example-org/bookstack:24.10.1", "digest": DIGEST}],
                allowed_registries={"ghcr.io"},
            )
        # Reserved platform namespace and non-HTTPS project_repo_url must be rejected
        for bad_ns, bad_proj_url in (
            ("infra", "https://gitlab.example.eu/team/wiki.git"),
            ("kube-system", "https://gitlab.example.eu/team/wiki.git"),
            ("wiki-int", "http://insecure.example.eu/team/wiki.git"),
        ):
            with self.assertRaises(ValueError):
                compile_helm_chart_source(
                    app_name="wiki",
                    namespace=bad_ns,
                    chart_repo_url="https://charts.example.eu/stable",
                    chart_name="bookstack",
                    chart_version="2.3.1",
                    values_file="infra/values.yaml",
                    project_repo_url=bad_proj_url,
                    allowed_chart_repos={"https://charts.example.eu/stable"},
                    internal_registry="registry.example.eu",
                    internal_group="platform",
                    images=[{"upstream": "ghcr.io/example-org/bookstack:24.10.1", "digest": DIGEST}],
                    allowed_registries={"ghcr.io"},
                )
        with self.assertRaises(ValueError):
            compile_prebuilt_image_source(
                app_name="wiki",
                upstream_image="ghcr.io/example-org/bookstack:24.10.1",
                internal_registry="registry.example.eu",
                internal_group="platform",
                allowed_registries="ghcr.io",  # type: ignore[arg-type]
                resolved_digest=DIGEST,
            )


if __name__ == "__main__":
    unittest.main()
