#!/usr/bin/env python3
"""Offline unit tests for scripts/provision-mariadb-login.py (TODO §48)."""
from __future__ import annotations

import base64
import importlib.util
import io
from contextlib import redirect_stdout
from pathlib import Path
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("mariadb_login", ROOT / "scripts/provision-mariadb-login.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class MariaDBLoginTests(unittest.TestCase):
    def test_derive_identifiers_and_refuse_platform_or_unsafe_names(self) -> None:
        self.assertEqual(("wordpress_prod", "wordpress_prod"), mod.derive_identifiers("wordpress", "prod"))
        self.assertEqual(("my_shop_int", "my_shop_int"), mod.derive_identifiers("my-shop", "int"))
        for bad_app in ("mysql", "root", "admin", "odoo", "matomo", "bookstack", "BAD", "a;drop", "../x"):
            with self.subTest(app=bad_app), self.assertRaises(mod.MariaDBProvisionError):
                mod.derive_identifiers(bad_app, "int")
        with self.assertRaises(mod.MariaDBProvisionError):
            mod.derive_identifiers("shop", "bad;env")

    def test_build_provision_sql_enforces_least_privilege_and_connection_cap(self) -> None:
        pw = "A" * 40
        sql = mod.build_provision_sql("shop_uat", "shop_uat", pw, max_connections=25)
        self.assertIn("CREATE DATABASE IF NOT EXISTS `shop_uat` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;", sql)
        self.assertIn("WITH MAX_USER_CONNECTIONS 25;", sql)
        self.assertIn("REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'shop_uat'@'%';", sql)
        self.assertIn("GRANT ALL PRIVILEGES ON `shop_uat`.* TO 'shop_uat'@'%';", sql)
        self.assertNotIn("ON *.*", sql)
        self.assertNotIn("SUPER", sql)
        self.assertNotIn("GRANT OPTION TO", sql)

        with self.assertRaises(mod.MariaDBProvisionError):
            mod.build_provision_sql("shop_uat", "shop_uat", "short")
        with self.assertRaises(mod.MariaDBProvisionError):
            mod.build_provision_sql("shop_uat", "shop_uat", pw, max_connections=0)
        with self.assertRaises(mod.MariaDBProvisionError):
            mod.build_provision_sql("shop_uat", "shop_uat", pw, max_connections=500)

    def test_dry_run_redacts_password_and_touches_no_cluster(self) -> None:
        out = io.StringIO()
        with mock.patch.object(mod, "execute_sql_in_cluster") as exec_fn, redirect_stdout(out):
            rc = mod.main(["--application", "wordpress", "--environment", "uat", "--dry-run"])
        self.assertEqual(0, rc)
        exec_fn.assert_not_called()
        self.assertIn("<GENERATED_PASSWORD>", out.getvalue())
        self.assertIn("GRANT ALL PRIVILEGES ON `wordpress_uat`.*", out.getvalue())

    def test_execute_sql_passes_root_password_on_stdin_never_argv(self) -> None:
        seen = []

        def fake_run(cmd, **kwargs):
            seen.append((cmd, kwargs.get("input")))
            if "get" in cmd and "secret" in cmd:
                return mock.Mock(returncode=0, stdout=base64.b64encode(b"maria-root-secret").decode(), stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        mod.execute_sql_in_cluster("SELECT 1;\n", runner=fake_run)
        self.assertEqual(2, len(seen))
        exec_cmd, exec_stdin = seen[1]
        self.assertNotIn("maria-root-secret", " ".join(exec_cmd))
        self.assertTrue(exec_stdin.startswith("maria-root-secret\nSELECT 1;\n"))


if __name__ == "__main__":
    unittest.main()
