#!/usr/bin/env python3
"""Tests for declarative per-application Traefik edge-rules compiler."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import app_edge_rules as er  # noqa: E402


class AppEdgeRulesTest(unittest.TestCase):
    def test_preview_defaults_to_staff_gate_and_renders_allowlist_ratelimit_cors_grpc(self):
        out = er.compile_edge_rules(
            app_name="checkout",
            namespace="apps-preview-42",
            env="preview",
            ip_allowlist=["198.51.100.0/24"],
            rate_limit={"average": 50, "burst": 100, "period": "1s"},
            max_body_bytes=5 * 1024 * 1024,
            cors={"allowed_origins": ["https://app.example.eu"], "allow_credentials": True},
            sticky_sessions=True,
            grpc_backend=True,
        )
        self.assertTrue(out["staff_gate_enabled"])
        self.assertEqual(out["middleware_refs"][0]["name"], "oauth2-proxy-staff")
        self.assertEqual(len(out["manifests"]), 4)
        self.assertEqual(out["service_options"]["scheme"], "h2c")
        self.assertTrue(out["service_options"]["sticky"]["cookie"]["secure"])

    def test_rejects_cors_wildcard_with_credentials_and_invalid_cidr_or_rate(self):
        with self.assertRaises(er.EdgeRulesError):
            er.compile_edge_rules(
                app_name="api", namespace="apps", env="prod",
                cors={"allowed_origins": ["*"], "allow_credentials": True},
            )
        with self.assertRaises(er.EdgeRulesError):
            er.compile_edge_rules(
                app_name="api", namespace="apps", env="prod",
                cors={"allowed_origins": ["null"], "allow_credentials": True},
            )
        with self.assertRaises(er.EdgeRulesError):
            er.compile_edge_rules(
                app_name="api", namespace="apps", env="prod",
                cors={"allowed_origins": ["https://app.example.eu"], "allowed_methods": ["GET", "TRACE"]},
            )
        with self.assertRaises(er.EdgeRulesError):
            er.compile_edge_rules(
                app_name="api", namespace="apps", env="prod",
                ip_allowlist=["not-a-cidr"],
            )
        with self.assertRaises(er.EdgeRulesError):
            er.compile_edge_rules(
                app_name="api", namespace="apps", env="prod",
                rate_limit={"average": 0, "burst": 10},
            )
        with self.assertRaises(er.EdgeRulesError):
            er.compile_edge_rules(
                app_name="api", namespace="apps", env="prod",
                rate_limit={"average": True, "burst": 10},
            )
        with self.assertRaises(er.EdgeRulesError):
            er.compile_edge_rules(
                app_name="api", namespace="apps", env="prod",
                cors={"allowed_origins": ["https://app.example.eu/path?q=1"]},
            )
        with self.assertRaises(er.EdgeRulesError):
            er.compile_edge_rules(app_name="api", namespace="infra", env="prod")
        with self.assertRaises(er.EdgeRulesError):
            er.compile_edge_rules(app_name="api", namespace="apps", env="prod", ip_allowlist="198.51.100.0/24")
        with self.assertRaises(er.EdgeRulesError):
            er.compile_edge_rules(app_name="api", namespace="apps", env="preview", allow_public_preview="false")  # type: ignore[arg-type]
        with self.assertRaises(er.EdgeRulesError):
            er.compile_edge_rules(app_name="api", namespace="apps", env="prod", staff_gate="false")  # type: ignore[arg-type]
        with self.assertRaises(er.EdgeRulesError):
            er.compile_edge_rules(
                app_name="api", namespace="apps", env="prod",
                cors={"allowed_origins": ["https://app.example.eu"], "allow_credentials": "false"},
            )


if __name__ == "__main__":
    unittest.main()
