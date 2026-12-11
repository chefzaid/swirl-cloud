#!/usr/bin/env python3
"""Tests for Managed Postgres PITR restore-to-minute, PgBouncer Pooler, extension allowlist, Valkey & ClickHouse."""

from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudManagedServicesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="swirl-cloud-ms-")
        self.addCleanup(self.tmp.cleanup)
        self.driver = cozystack_driver.InMemoryCozystackDriver()
        self.plane = cp.CloudControlPlane(Path(self.tmp.name) / "cloud.db", driver=self.driver)
        self.addCleanup(self.plane.close)

    def test_postgres_ha_pooler_extension_allowlist_and_pitr_restore(self):
        self.plane.set_quota("acme", "app", {"memory_mib": 65536}, role="admin")
        pg, _ = self.plane.create_resource(
            org_id="acme", project_id="app", kind="postgres", name="main-db",
            size="pg-standard-2",
            spec={"backupDestinationPath": "s3://acme-wal/main-db", "extensions": ["vector", "pgcrypto"]},
        )
        self.plane.reconcile_all()
        docs = self.driver.applied[pg["id"]]
        self.assertEqual([d["kind"] for d in docs], ["Cluster", "Pooler"])
        self.assertEqual(docs[0]["metadata"]["annotations"]["swirl-cloud.io/pg-extensions"], "pgcrypto,vector")
        self.assertEqual(docs[1]["spec"]["pgbouncer"]["poolMode"], "transaction")

        # PITR restore creates a new CNPG cluster targeting the chosen minute.
        restored, _ = self.plane.restore_postgres_pitr(
            pg["id"], new_name="main-db-pitr", target_time="2026-12-11T14:32:00Z", actor="alice"
        )
        self.plane.reconcile_all()
        r_cluster = self.driver.applied[restored["id"]][0]
        self.assertEqual(
            r_cluster["spec"]["bootstrap"]["recovery"]["recoveryTarget"]["targetTime"],
            "2026-12-11T14:32:00Z",
        )
        self.assertEqual(
            r_cluster["spec"]["externalClusters"][0]["barmanObjectStore"]["destinationPath"],
            "s3://acme-wal/main-db",
        )

        # Disallowed PostgreSQL extension is rejected synchronously before queuing.
        with self.assertRaisesRegex(cp.ControlPlaneError, "Disallowed PostgreSQL extension"):
            self.plane.create_resource(
                org_id="acme", project_id="app", kind="postgres", name="bad-ext",
                size="pg-hobby-1", spec={"extensions": ["plpython3u"]},
            )

    def test_valkey_bsd_and_clickhouse_managed_addons(self):
        vk, _ = self.plane.create_resource(
            org_id="acme", project_id="app", kind="valkey", name="sessions", size="vk-ha-2"
        )
        ch, _ = self.plane.create_resource(
            org_id="acme", project_id="app", kind="clickhouse", name="events", size="ch-starter-2"
        )
        self.plane.reconcile_all()

        vk_doc = self.driver.applied[vk["id"]][0]
        self.assertEqual(vk_doc["kind"], "StatefulSet")
        self.assertEqual(vk_doc["spec"]["replicas"], 3)
        self.assertEqual(vk_doc["metadata"]["labels"]["swirl-cloud.io/engine"], "valkey")
        self.assertTrue(vk_doc["spec"]["template"]["spec"]["containers"][0]["securityContext"]["readOnlyRootFilesystem"])

        ch_doc = self.driver.applied[ch["id"]][0]
        self.assertEqual(ch_doc["kind"], "ClickHouseInstallation")
        self.assertEqual(ch_doc["metadata"]["labels"]["swirl-cloud.io/engine"], "clickhouse")


if __name__ == "__main__":
    unittest.main()
