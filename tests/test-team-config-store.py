#!/usr/bin/env python3
"""Tests for team-managed hierarchical settings & write-only secrets store."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import team_config_store as tcs  # noqa: E402


class TeamConfigStoreTest(unittest.TestCase):
    def test_precedence_write_only_secrets_dotenv_and_prod_guard(self):
        store = tcs.TeamConfigStore("storefront")
        store.set_value(scope="project", key="LOG_LEVEL", value="info", actor="alice", role="developer")
        store.set_value(scope="environment", env="uat", key="LOG_LEVEL", value="debug", actor="alice", role="developer")
        store.set_value(scope="application", env="uat", app="api", key="LOG_LEVEL", value="trace", actor="alice", role="developer")
        store.set_value(
            scope="environment", env="uat", key="PAYMENT_API_KEY", value="demo_payment_secret_v1",
            is_secret=True, actor="alice", role="developer",
        )

        eff = store.list_effective(env="uat", app="api", actor="alice", role="developer")
        self.assertEqual(eff["entries"]["LOG_LEVEL"]["value"], "trace")
        self.assertEqual(eff["entries"]["LOG_LEVEL"]["scope"], "application")
        self.assertEqual(eff["entries"]["PAYMENT_API_KEY"]["value"], "********")
        first_checksum = eff["reloader_checksum"]

        # Secret value NEVER leaks in export or audit log
        exported = store.export_dotenv(env="uat", app="api", actor="alice", role="developer")
        self.assertNotIn("demo_payment_secret_v1", exported)
        self.assertIn("PAYMENT_API_KEY=********", exported)
        self.assertNotIn("demo_payment_secret_v1", str(store.audit_log))

        # Updating secret rotates reloader checksum
        store.set_value(
            scope="environment", env="uat", key="PAYMENT_API_KEY", value="demo_payment_secret_v2",
            is_secret=True, actor="alice", role="developer",
        )
        eff2 = store.list_effective(env="uat", app="api", actor="alice", role="developer")
        self.assertNotEqual(first_checksum, eff2["reloader_checksum"])

        # Developer cannot mutate prod
        with self.assertRaises(tcs.TeamConfigAuthError):
            store.set_value(scope="environment", env="prod", key="DB_PASSWORD", value="p", is_secret=True, role="developer")

        # Owner imports .env into prod; secret-named key auto-classified as write-only
        imp = store.import_dotenv(
            "# prod vars\nAPP_MODE=strict\nPAYMENT_TOKEN=tok_live_999\n",
            scope="environment", env="prod", actor="owner", role="owner",
        )
        self.assertEqual(imp["imported_count"], 2)
        prod_eff = store.list_effective(env="prod", app="api", actor="alice", role="developer")
        self.assertEqual(prod_eff["entries"]["PAYMENT_TOKEN"]["value"], "********")
        self.assertTrue(prod_eff["entries"]["PAYMENT_TOKEN"]["redacted_for_role"])

        # Unknown/unauthenticated roles refused even on non-prod; viewers also get prod secret redaction flag
        with self.assertRaises(tcs.TeamConfigAuthError):
            store.list_effective(env="uat", app="api", actor="anon", role="guest")
        viewer_prod = store.list_effective(env="prod", app="api", actor="bob", role="viewer")
        self.assertTrue(viewer_prod["entries"]["PAYMENT_TOKEN"]["redacted_for_role"])

        # Whitespace-padded "prod " must still enforce developer write restriction
        with self.assertRaises(tcs.TeamConfigAuthError):
            store.set_value(scope="environment", env=" prod ", key="DB_PASSWORD", value="p", is_secret=True, role="developer")
        # Multiline non-secret values are safely JSON-quoted on .env export
        store.set_value(scope="environment", env="uat", key="BANNER_TEXT", value="line1\nINJECTED=1", role="developer")
        exported_multi = store.export_dotenv(env="uat", app="api", role="developer")
        self.assertNotIn("\nINJECTED=1", exported_multi)

        # Atomic import_dotenv: malformed second line must leave zero partial writes
        with self.assertRaises(tcs.TeamConfigError):
            store.import_dotenv("ATOMIC_KEY=ok\nMALFORMED_LINE_NO_EQUALS\n", scope="environment", env="uat", role="developer")
        self.assertNotIn("ATOMIC_KEY", store.list_effective(env="uat", app="api", role="developer")["entries"])


if __name__ == "__main__":
    unittest.main()
