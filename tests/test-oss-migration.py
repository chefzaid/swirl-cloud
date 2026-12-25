#!/usr/bin/env python3
"""Tests for cp-kafka->apache/kafka, Vault->OpenBao, and Redis->Valkey migration readiness (TODO §32)."""

from pathlib import Path
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import oss_migration as om  # noqa: E402


class OssMigrationTests(unittest.TestCase):
    def test_translates_real_kafka_manifest_env_to_pure_asf_properties(self):
        docs = list(yaml.safe_load_all((ROOT / "k8s/datastores/kafka.yaml").read_text(encoding="utf-8")))
        sts_list = [d for d in docs if d and d.get("kind") == "StatefulSet"]
        self.assertGreaterEqual(len(sts_list), 2)
        for sts in sts_list:
            container = sts["spec"]["template"]["spec"]["containers"][0]
            env_map = {e["name"]: e["value"] for e in container.get("env", []) if "value" in e}
            translated = om.translate_cp_kafka_env_to_properties(env_map)
            self.assertEqual(translated["target_licence"], "Apache-2.0")
            self.assertIn("process.roles", translated["properties"])
            self.assertIn("log.dirs", translated["properties"])
            self.assertNotIn("io.confluent.", translated["properties_text"])

        script = om.render_asf_kafka_start_script()
        self.assertIn("/opt/kafka/bin/kafka-storage.sh format", script)
        self.assertIn("/opt/kafka/bin/kafka-server-start.sh", script)
        self.assertIn("Existing Kafka storage identity differs; refusing startup/reformat", script)

    def test_vault_to_openbao_detects_logical_migration_and_non_exportable_transit_keys(self):
        plan = om.plan_vault_to_openbao_migration({
            "vault_version": "2.1.0",
            "kv_mounts": ["secret/"],
            "policies": ["platform-admin", "swirl-evidence-signer"],
            "auth_methods": ["kubernetes-int", "kubernetes-uat", "kubernetes-prod", "oidc"],
            "audit_devices": ["file/"],
            "transit_keys": [{"name": "shop-prod", "exportable": False}],
        })
        self.assertEqual(plan["from_licence"], "BUSL-1.1")
        self.assertEqual(plan["to_licence"], "MPL-2.0")
        self.assertFalse(plan["direct_raft_compatible"])
        self.assertEqual(plan["strategy"], "logical-export-import")
        self.assertEqual(plan["counts"]["non_exportable_transit"], 1)
        self.assertEqual(len(plan["warnings"]), 2)

        # Older 1.14 Vault supports direct Raft snapshot migration
        old = om.plan_vault_to_openbao_migration({"vault_version": "1.14.8", "kv_mounts": ["secret/"]})
        self.assertTrue(old["direct_raft_compatible"])
        self.assertEqual(old["strategy"], "direct-raft-snapshot")

    def test_real_redis_manifest_is_drop_in_compatible_with_valkey_bsd3(self):
        docs = list(yaml.safe_load_all((ROOT / "k8s/datastores/redis.yaml").read_text(encoding="utf-8")))
        dep = next(d for d in docs if d and d.get("kind") == "Deployment")
        args = dep["spec"]["template"]["spec"]["containers"][0].get("args", [])
        acls = [
            "user default on #deadbeef ~* &* +@all",
            "user shop_int on #cafebabe ~shop:int:* -@all +@read +@write",
        ]
        res = om.verify_redis_to_valkey_parity(args, acls)
        self.assertTrue(res["drop_in_compatible"], res["blockers"])
        self.assertEqual(res["to_licence"], "BSD-3-Clause")
        self.assertEqual(res["checked_acl_rules"], 2)

        bad = om.verify_redis_to_valkey_parity(["redis-server", "--loadmodule", "/opt/redisearch.so"])
        self.assertFalse(bad["drop_in_compatible"])
        self.assertGreaterEqual(len(bad["blockers"]), 2)
        with self.assertRaises(om.OssMigrationError):
            om.verify_redis_to_valkey_parity("redis-server --loadmodule /opt/redisearch.so")  # type: ignore[arg-type]
        str_false_key = om.plan_vault_to_openbao_migration({
            "vault_version": "2.1.0",
            "transit_keys": [{"name": "k1", "exportable": "false"}],
        })
        self.assertEqual(str_false_key["counts"]["non_exportable_transit"], 1)
        # Unparseable Vault version must not silently pass as direct Raft compatible
        with self.assertRaises(om.OssMigrationError):
            om.plan_vault_to_openbao_migration({"vault_version": "latest"})
        with self.assertRaises(om.OssMigrationError):
            om.plan_vault_to_openbao_migration({"vault_version": "2.1.0", "transit_keys": ["bad"]})


if __name__ == "__main__":
    unittest.main()
