#!/usr/bin/env python3
"""Tests for unified Module Catalog schema, repo cross-auditor & managed-service docs (TODO §39, §40)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from module_catalog import (  # noqa: E402
    BUILTIN_MODULES,
    audit_catalog_against_repo,
    catalog_summary,
    plan_module_install,
    plan_module_uninstall,
)


class ModuleCatalogAndManagedDocsTests(unittest.TestCase):
    def test_all_builtin_modules_pass_platform_capability_checklist(self) -> None:
        self.assertGreaterEqual(len(BUILTIN_MODULES), 32)
        for desc in BUILTIN_MODULES.values():
            desc.validate()

    def test_repo_cross_audit_passes_for_every_opt_in_helm_template(self) -> None:
        report = audit_catalog_against_repo(ROOT)
        self.assertTrue(
            report["ok"],
            f"Catalog/repo cross-audit failed:\n" + "\n".join(report["errors"]),
        )
        self.assertGreaterEqual(report["optInTemplatesVerified"], 29)
        self.assertEqual(report["errors"], [])

        summary = catalog_summary()
        self.assertEqual(summary["totalModules"], len(BUILTIN_MODULES))
        self.assertGreaterEqual(summary["optInModules"], 29)
        self.assertIn("ai", summary["categories"])
        self.assertIn("messaging", summary["categories"])
        self.assertIn("workplace", summary["categories"])
        self.assertEqual(BUILTIN_MODULES["open-webui"].spdx_licence, "Open-WebUI-License")
        self.assertFalse(BUILTIN_MODULES["open-webui"].osi_approved)

    def test_install_resolves_dependencies_and_enforces_ram_headroom(self) -> None:
        plan = plan_module_install("bookstack", installed=set(), available_ram_mib=2048)
        self.assertEqual(plan["installOrder"], ["mariadb", "bookstack"])
        self.assertEqual(plan["addedResources"]["ramMib"], 512 + 256)

        superset_plan = plan_module_install("superset", installed=set(), available_ram_mib=4096)
        self.assertEqual(superset_plan["installOrder"], ["postgresql", "valkey", "superset"])

        fleet_plan = plan_module_install("fleet", installed={"mariadb"}, available_ram_mib=2048)
        self.assertEqual(fleet_plan["installOrder"], ["valkey", "fleet"])

        with self.assertRaises(ValueError):
            plan_module_install("bookstack", installed=set(), available_ram_mib=300)

    def test_uninstall_blocks_active_dependents_and_requires_explicit_retention_choice(self) -> None:
        with self.assertRaises(ValueError):
            plan_module_uninstall("mariadb", installed={"mariadb", "bookstack"}, data_retention="retain-pvc")

        with self.assertRaises(ValueError):
            plan_module_uninstall("valkey", installed={"valkey", "paperless-ngx"}, data_retention="retain-pvc")

        with self.assertRaises(ValueError):
            plan_module_uninstall("bookstack", installed={"mariadb", "bookstack"}, data_retention="")

        with self.assertRaises(ValueError):
            plan_module_uninstall(
                "bookstack",
                installed={"mariadb", "bookstack"},
                data_retention="purge-immediately",
                confirm_slug="",
            )

        safe = plan_module_uninstall(
            "bookstack",
            installed={"mariadb", "bookstack"},
            data_retention="snapshot-then-purge",
        )
        self.assertIn("take-final-snapshot:bookstack", safe["steps"])
        self.assertIn("delete-pvc-and-database:bookstack", safe["steps"])

    def test_managed_service_and_support_policy_docs_cover_required_clauses(self) -> None:
        managed = (ROOT / "docs/guides/managed-service.md").read_text()
        self.assertIn("ADR 0080", managed)
        self.assertIn("Elastic-2.0", managed)
        self.assertIn("SSPL-1.0", managed)
        self.assertIn("Operator Transparency Log", managed)
        self.assertIn("24 hours", managed)
        self.assertIn("72 hours", managed)

        support = (ROOT / "docs/support-policy.md").read_text()
        self.assertIn("Zammad", support)
        self.assertIn("P1 — Critical", support)
        self.assertIn("12-month", support)
        self.assertIn("90 days", support)


if __name__ == "__main__":
    unittest.main()
