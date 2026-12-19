#!/usr/bin/env python3
"""Tests for Vault dynamic PostgreSQL logins & FreeRADIUS equipment auth (TODO §36, §46, §48)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from equipment_radius import compile_radius_clients_conf, evaluate_equipment_login  # noqa: E402
from vault_db_rotation import (  # noqa: E402
    compile_static_rotation_role,
    compile_vault_postgres_dynamic_role,
)


class VaultDbRotationAndRadiusTests(unittest.TestCase):
    def test_vault_dynamic_postgres_role_enforces_bounded_ttl_and_no_superuser(self) -> None:
        role = compile_vault_postgres_dynamic_role(
            role_name="shop_prod_ro",
            database="shop_prod",
            access_level="readonly",
            default_ttl_hours=2,
            max_ttl_hours=8,
        )
        self.assertEqual(role["vaultPath"], "database/roles/shop_prod_ro")
        self.assertFalse(role["superuserAllowed"])
        self.assertIn("VALID UNTIL '{{expiration}}'", role["creation_statements"][0])
        self.assertIn("pg_terminate_backend", role["revocation_statements"][0])

        with self.assertRaises(ValueError):
            compile_vault_postgres_dynamic_role(
                role_name="bad", database="shop", default_ttl_hours=2, max_ttl_hours=72
            )
        with self.assertRaises(ValueError):
            compile_vault_postgres_dynamic_role(
                role_name="sys_ro", database="postgres", default_ttl_hours=2, max_ttl_hours=4
            )
        with self.assertRaises(ValueError):
            compile_vault_postgres_dynamic_role(
                role_name="kc_ro", database="keycloak", default_ttl_hours=2, max_ttl_hours=4
            )

    def test_static_rotation_refuses_superuser_accounts(self) -> None:
        with self.assertRaises(ValueError):
            compile_static_rotation_role(app_name="shop", environment="prod", db_username="postgres")
        with self.assertRaises(ValueError):
            compile_static_rotation_role(app_name="shop", environment="prod", db_username="pg_monitor")
        with self.assertRaises(ValueError):
            compile_static_rotation_role(app_name="../roles/admin", environment="prod", db_username="shop_app")
        with self.assertRaises(ValueError):
            compile_static_rotation_role(app_name="shop", environment="prod", db_username="shop_app\n")
        with self.assertRaises(ValueError):
            compile_vault_postgres_dynamic_role(role_name="shop_ro\n", database="shop")
        rot = compile_static_rotation_role(
            app_name="shop", environment="prod", db_username="shop_prod_app", rotation_period_days=30
        )
        self.assertEqual(rot["rotation_period"], "720h")

    def test_radius_refuses_shared_secrets_and_public_ips_and_blocks_disabled_users(self) -> None:
        with self.assertRaises(ValueError):
            compile_radius_clients_conf(
                [{"name": "ap-1", "type": "wifi-ap", "ip": "0.0.0.0/0", "secretEnvVar": "RADIUS_SECRET_AP1"}]
            )
        # Config injection in secretEnvVar and loopback/link-local IPs must be rejected
        with self.assertRaises(ValueError):
            compile_radius_clients_conf(
                [{"name": "ap-1", "type": "wifi-ap", "ip": "10.0.1.10/32", "secretEnvVar": "RADIUS_SECRET_A}\n  secret = weak\n#"}]
            )
        with self.assertRaises(ValueError):
            compile_radius_clients_conf(
                [{"name": "ap-1", "type": "wifi-ap", "ip": "127.0.0.1/32", "secretEnvVar": "RADIUS_SECRET_LOOP"}]
            )
        with self.assertRaises(ValueError):
            compile_radius_clients_conf(
                [
                    {"name": "ap-1", "type": "wifi-ap", "ip": "10.0.1.10/32", "secretEnvVar": "RADIUS_SECRET_SHARED"},
                    {"name": "ap-2", "type": "wifi-ap", "ip": "10.0.1.11/32", "secretEnvVar": "RADIUS_SECRET_SHARED"},
                ]
            )
        conf = compile_radius_clients_conf(
            [
                {"name": "office-ap-01", "type": "wifi-ap", "ip": "10.10.0.5/32", "secretEnvVar": "RADIUS_SECRET_OFFICE_AP_01"},
                {"name": "office-nas-01", "type": "nas", "ip": "10.10.0.20/32", "secretEnvVar": "RADIUS_SECRET_OFFICE_NAS_01"},
            ]
        )
        self.assertEqual(conf["deviceCount"], 2)
        self.assertIn("require_message_authenticator = yes", conf["clientsConf"])

        ok = evaluate_equipment_login(
            username="alice",
            device_name="office-ap-01",
            directory_user={"enabled": True, "groups": ["staff"]},
        )
        self.assertEqual(ok["access"], "Access-Accept")

        revoked = evaluate_equipment_login(
            username="alice",
            device_name="office-ap-01",
            directory_user={"enabled": False, "groups": ["staff"]},
        )
        self.assertEqual(revoked["access"], "Access-Reject")
        self.assertEqual(revoked["reason"], "account-disabled")
        # String "false" enabled or trailing newline in device name must be rejected
        str_false = evaluate_equipment_login(
            username="alice",
            device_name="office-ap-01",
            directory_user={"enabled": "false", "groups": ["staff"]},
        )
        self.assertEqual(str_false["access"], "Access-Reject")
        with self.assertRaises(ValueError):
            compile_radius_clients_conf(
                [{"name": "ap-1\n", "type": "wifi-ap", "ip": "10.0.1.10/32", "secretEnvVar": "RADIUS_SECRET_AP1"}]
            )


if __name__ == "__main__":
    unittest.main()
