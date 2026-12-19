#!/usr/bin/env python3
"""Tests for temporary environment clone planner."""

from datetime import datetime, timezone
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import env_clone as ec  # noqa: E402


class EnvCloneTest(unittest.TestCase):
    def test_clones_uat_and_prod_stripping_domains_and_secrets_and_requiring_prod_masking(self):
        services = [
            {"name": "db", "stage": "data"},
            {"name": "api", "stage": "backends", "depends_on": ["db"]},
            {"name": "web", "stage": "frontends", "depends_on": ["api"]},
        ]
        t0 = datetime(2026, 9, 1, 10, 0, 0, tzinfo=timezone.utc)

        uat_clone = ec.plan_environment_clone(
            project="shop",
            source_env="uat",
            clone_name="bugfix-99",
            base_domain="example.eu",
            services=services,
            volumes=["media-pvc"],
            databases=["shop_uat"],
            source_custom_domains=["uat.shop.example.eu"],
            source_vault_path="apps/shop/uat",
            ttl_days=5,
            now=t0,
        )
        self.assertEqual(uat_clone["clone_hostname"], "bugfix-99.shop.preview.example.eu")
        self.assertEqual(uat_clone["stripped_custom_domains"], ["uat.shop.example.eu"])
        self.assertFalse(uat_clone["source_vault_path_copied"])
        self.assertEqual(uat_clone["expires_at"], "2026-09-06T10:00:00Z")

        # Cloning prod WITHOUT anonymization SQL is strictly refused
        with self.assertRaises(ec.EnvCloneError):
            ec.plan_environment_clone(
                project="shop",
                source_env="prod",
                clone_name="repro-1",
                base_domain="example.eu",
                services=services,
                databases=["shop_prod"],
            )

        # Cloning prod WITH anonymization SQL injects anonymize_database before deploy_staged_waves
        prod_clone = ec.plan_environment_clone(
            project="shop",
            source_env="prod",
            clone_name="repro-1",
            base_domain="example.eu",
            services=services,
            databases=["shop_prod"],
            anonymize_sql_path="infra/anonymize.sql",
            ttl_days=3,
            now=t0,
        )
        step_names = [s["step"] for s in prod_clone["steps"]]
        self.assertIn("anonymize_database", step_names)
        self.assertLess(step_names.index("anonymize_database"), step_names.index("deploy_staged_waves"))

        # Path traversal or absolute anonymize_sql_path refused
        for bad_sql in ("/etc/passwd", "../../outside.sql", "infra/run.sh"):
            with self.assertRaises(ec.EnvCloneError):
                ec.plan_environment_clone(
                    project="shop", source_env="prod", clone_name="repro-2",
                    base_domain="example.eu", services=services, databases=["shop_prod"],
                    anonymize_sql_path=bad_sql,
                )

        # "production" alias also requires anonymization SQL; bool ttl_days and bad base_domain refused
        with self.assertRaises(ec.EnvCloneError):
            ec.plan_environment_clone(
                project="shop", source_env="production", clone_name="repro-3",
                base_domain="example.eu", services=services, databases=["shop_prod"],
            )
        with self.assertRaises(ec.EnvCloneError):
            ec.plan_environment_clone(
                project="shop", source_env="uat", clone_name="repro-4",
                base_domain="example.eu", services=services, ttl_days=True,
            )
        with self.assertRaises(ec.EnvCloneError):
            ec.plan_environment_clone(
                project="shop", source_env="uat", clone_name="repro-5",
                base_domain="bad domain!", services=services,
            )


if __name__ == "__main__":
    unittest.main()
