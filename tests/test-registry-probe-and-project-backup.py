#!/usr/bin/env python3
"""Tests for synthetic registry push/pull probe & per-project backup/restore (TODO §38)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from project_backup import (  # noqa: E402
    build_project_backup_manifest,
    plan_cross_cluster_migration,
    plan_sandbox_restore,
)
from registry_push_probe import (  # noqa: E402
    SERVICE_SLA_TARGETS,
    RegistryProbeConfig,
    render_prometheus_metrics,
    run_synthetic_probe,
)


class RegistryProbeAndProjectBackupTests(unittest.TestCase):
    def test_probe_refuses_admin_or_overly_broad_credentials(self) -> None:
        with self.assertRaises(ValueError):
            RegistryProbeConfig(
                registry_url="https://registry.example.eu",
                repository="platform/registry-probe",
                username="root",
            ).validate()
        with self.assertRaises(ValueError):
            RegistryProbeConfig(
                registry_url="https://registry.example.eu",
                repository="platform/registry-probe",
                username="registry-probe-bot",
                scopes=("read_registry", "write_registry", "api"),
            ).validate()

    def test_probe_push_pull_verify_delete_lifecycle_and_metrics(self) -> None:
        store: dict[str, bytes] = {}

        def fake_oci(method: str, path: str, body: bytes | None, headers: dict[str, str]):
            if method == "POST" and path.endswith("/blobs/uploads/"):
                return 202, {"Location": "/v2/platform/registry-probe/blobs/uploads/u1"}, b""
            if method == "PUT" and "/blobs/uploads/" in path:
                store["blob"] = body or b""
                return 201, {}, b""
            if method == "PUT" and "/manifests/" in path:
                store["manifest"] = body or b""
                return 201, {}, b""
            if method == "GET" and "/manifests/" in path:
                return 200, {}, store["manifest"]
            if method == "DELETE" and "/manifests/" in path:
                store.pop("manifest", None)
                return 202, {}, b""
            return 404, {}, b""

        cfg = RegistryProbeConfig(
            registry_url="https://registry.example.eu",
            repository="platform/registry-probe",
            username="registry-probe-bot",
        )
        res = run_synthetic_probe(cfg, http_call=fake_oci, stamp="20261213")
        self.assertTrue(res["ok"], res)
        self.assertNotIn("manifest", store, "synthetic manifest must be deleted after verification")
        metrics = render_prometheus_metrics(res)
        self.assertIn('swirl_registry_push_pull_probe_success{repository="platform/registry-probe"} 1', metrics)
        self.assertGreaterEqual(SERVICE_SLA_TARGETS["managed-postgresql-ha"]["availabilityPct"], 99.9)

    def test_probe_fixed_tag_allows_401_delete_for_least_privilege_write_registry(self) -> None:
        store: dict[str, bytes] = {}

        def fake_gitlab_oci(method: str, path: str, body: bytes | None, headers: dict[str, str]):
            if method == "POST" and path.endswith("/blobs/uploads/"):
                return 202, {"Location": "/v2/platform/registry-probe/blobs/uploads/u2"}, b""
            if method == "PUT" and "/blobs/uploads/" in path:
                store["blob"] = body or b""
                return 201, {}, b""
            if method == "PUT" and path.endswith("/manifests/probe-latest"):
                store["manifest"] = body or b""
                return 201, {}, b""
            if method == "GET" and path.endswith("/manifests/probe-latest"):
                return 200, {}, store["manifest"]
            if method == "DELETE" and "/manifests/" in path:
                return 401, {}, b""
            return 404, {}, b""

        cfg = RegistryProbeConfig(
            registry_url="https://registry.example.eu",
            repository="platform/registry-probe",
            username="project_2_bot",
        )
        res = run_synthetic_probe(cfg, http_call=fake_gitlab_oci, stamp="20261225", fixed_tag="probe-latest")
        self.assertTrue(res["ok"], res)
        self.assertEqual("probe-latest", res["tag"])
        self.assertEqual("overwrite-in-place (least-privilege write_registry scope)", res["steps"][-1]["note"])
        # Without fixed_tag, 401 DELETE must still fail
        res_fail = run_synthetic_probe(cfg, http_call=fake_gitlab_oci, stamp="20261225")
        self.assertFalse(res_fail["ok"])

    def test_project_backup_sandbox_restore_isolates_from_prod_and_plans_migration(self) -> None:
        backup = build_project_backup_manifest(
            project="shop",
            source_namespace="shop-prod",
            source_cluster="eu-cluster-01",
            manifests=[
                {
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": "shop", "namespace": "shop-prod", "uid": "abc-123"},
                    "spec": {"clusterIP": "10.43.0.99", "ports": [{"port": 8080}]},
                    "status": {"loadBalancer": {}},
                },
                {
                    "apiVersion": "networking.k8s.io/v1",
                    "kind": "Ingress",
                    "metadata": {"name": "shop", "namespace": "shop-prod"},
                    "spec": {
                        "rules": [{"host": "shop.example.eu"}],
                        "tls": [{"hosts": ["shop.example.eu"], "secretName": "shop-prod-tls"}],
                    },
                },
                {
                    "apiVersion": "external-secrets.io/v1",
                    "kind": "ExternalSecret",
                    "metadata": {"name": "shop-secret", "namespace": "shop-prod"},
                    "spec": {
                        "data": [{"secretKey": "DB_PASS", "remoteRef": {"key": "apps/shop/prod/db"}}],
                        "dataFrom": [{"extract": {"key": "apps/shop/prod/app"}}],
                    },
                },
                {
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {"name": "shop-route", "namespace": "shop-prod"},
                    "spec": {"hostnames": ["shop.example.eu"]},
                },
            ],
            volumes=[{"pvc": "shop-uploads", "snapshotId": "snap-001"}],
            databases=[{"engine": "postgresql", "name": "shop_prod", "sha256": "a" * 64}],
            created_at="2026-12-13T22:00:00Z",
        )
        # Cluster-bound fields scrubbed
        svc = backup["manifests"][0]
        self.assertNotIn("uid", svc["metadata"])
        self.assertNotIn("clusterIP", svc["spec"])
        self.assertNotIn("status", svc)

        # Sandbox restore remaps namespace, Ingress host/TLS, HTTPRoute hostnames, Vault data/dataFrom paths, and DB name
        sandbox = plan_sandbox_restore(backup, sandbox_suffix="drill1", sandbox_domain="sandbox.example.eu")
        self.assertEqual(sandbox["targetNamespace"], "shop-sandbox-drill1")
        self.assertEqual(sandbox["remappedHosts"], ["shop-sandbox-drill1.sandbox.example.eu"])
        ing = sandbox["manifests"][1]
        self.assertEqual(ing["spec"]["tls"][0]["hosts"], ["shop-sandbox-drill1.sandbox.example.eu"])
        self.assertEqual(ing["spec"]["tls"][0]["secretName"], "shop-sandbox-drill1-tls")
        ext_secret = sandbox["manifests"][2]
        self.assertEqual(
            ext_secret["spec"]["data"][0]["remoteRef"]["key"],
            "sandbox/drill1/apps/shop/prod/db",
        )
        self.assertEqual(
            ext_secret["spec"]["dataFrom"][0]["extract"]["key"],
            "sandbox/drill1/apps/shop/prod/app",
        )
        http_route = sandbox["manifests"][3]
        self.assertEqual(http_route["spec"]["hostnames"], ["shop-sandbox-drill1.sandbox.example.eu"])
        self.assertEqual(sandbox["databaseRestores"][0]["targetDatabase"], "shop_prod_sandbox_drill1")

        # Cross-cluster migration plan
        mig = plan_cross_cluster_migration(
            backup,
            target_cluster="eu-cluster-02",
            target_storage_class="linstor-nvme",
            target_domain="shop.eu-cluster-02.example.eu",
        )
        self.assertEqual(mig["targetCluster"], "eu-cluster-02")
        self.assertEqual(len(mig["steps"]), 6)

        # Raw Kubernetes Secret manifests must never be exported or restored into sandbox
        with self.assertRaises(ValueError):
            build_project_backup_manifest(
                project="shop",
                source_namespace="shop-prod",
                source_cluster="eu-cluster-01",
                manifests=[{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "prod-creds"}, "data": {"k": "dmFs"}}],
                volumes=[],
                databases=[],
                created_at="2026-12-13T22:00:00Z",
            )
        with self.assertRaises(ValueError):
            plan_sandbox_restore(backup, sandbox_suffix="drill2", sandbox_domain="bad domain!")
        # Case-variant Secret kind and invalid target_storage_class rejected
        with self.assertRaises(ValueError):
            build_project_backup_manifest(
                project="shop",
                source_namespace="shop-prod",
                source_cluster="eu-cluster-01",
                manifests=[{"apiVersion": "v1", "kind": "secret", "metadata": {"name": "creds"}}],
                volumes=[],
                databases=[],
                created_at="2026-12-13T22:00:00Z",
            )
        with self.assertRaises(ValueError):
            plan_cross_cluster_migration(backup, target_cluster="eu-cluster-02", target_storage_class="bad class!")


if __name__ == "__main__":
    unittest.main()
