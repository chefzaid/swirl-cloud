#!/usr/bin/env python3
"""Tests for scripts/lib/project_drains.py (per-project telemetry drains, TODO §56)."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import project_drains as pd  # noqa: E402


class ProjectDrainsTests(unittest.TestCase):
    def test_enforces_tls_allowlist_vault_credentials_and_namespace_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(Path(tmp) / "drains.sqlite3")
            try:
                allow = ["logs.customer.example", "otlp.eu.example"]

                # Plaintext HTTP refused
                with self.assertRaises(pd.DrainPolicyError):
                    pd.create_project_drain(
                        plane, org_id="acme", project_id="web", name="bad-http",
                        drain_type="otlp-http", endpoint_url="http://otlp.eu.example:4318",
                        allowed_egress_hosts=allow,
                    )

                # Host not on project egress allowlist refused
                with self.assertRaises(pd.DrainPolicyError):
                    pd.create_project_drain(
                        plane, org_id="acme", project_id="web", name="exfil",
                        drain_type="otlp-http", endpoint_url="https://evil.attacker.example/v1/logs",
                        allowed_egress_hosts=allow,
                    )

                # Embedded credentials in URL refused
                with self.assertRaises(pd.DrainPolicyError):
                    pd.create_project_drain(
                        plane, org_id="acme", project_id="web", name="cred-leak",
                        drain_type="loki", endpoint_url="https://user:secret@logs.customer.example/loki/api/v1/push",
                        allowed_egress_hosts=allow,
                    )

                # Valid TLS allowlisted drain succeeds and renders strictly namespace-scoped manifests
                drain = pd.create_project_drain(
                    plane, org_id="acme", project_id="web", name="siem-otlp",
                    drain_type="otlp-http", endpoint_url="https://otlp.eu.example:4318/v1/logs",
                    allowed_egress_hosts=allow, signals=("logs", "traces"),
                )
                self.assertEqual(drain["vault_secret_path"], "apps/acme/web/drains/siem-otlp")

                docs = pd.render_project_drain_manifests(drain)
                self.assertEqual([d["kind"] for d in docs], ["ConfigMap", "ExternalSecret", "NetworkPolicy"])
                cfg = json.loads(docs[0]["data"]["drain.json"])
                self.assertEqual(cfg["tenant_namespace_filter"], "tenant-acme-web")
                self.assertTrue(cfg["strict_namespace_isolation"])
                self.assertEqual(docs[1]["spec"]["dataFrom"][0]["extract"]["key"], "apps/acme/web/drains/siem-otlp")
                # Egress NetworkPolicy blocks RFC1918 cluster/other-tenant networks!
                egress_except = docs[2]["spec"]["egress"][1]["to"][0]["ipBlock"]["except"]
                self.assertIn("10.0.0.0/8", egress_except)

                # External-services inventory export includes active drain
                inv = pd.export_drains_for_external_inventory(plane)
                self.assertEqual(len(inv), 1)
                self.assertEqual(inv[0]["provider"], "otlp.eu.example")
                self.assertIn("tenant-acme-web", inv[0]["data_received"])
            finally:
                plane.close()


if __name__ == "__main__":
    unittest.main()
