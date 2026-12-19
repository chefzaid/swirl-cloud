#!/usr/bin/env python3
"""Tests for API Management Gateway per-consumer isolated quotas, rate limits, and OpenAPI validation."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import api_gateway_service as gw  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402

SAMPLE_OPENAPI = {
    "openapi": "3.1.0",
    "info": {"title": "Payments <EU> API", "version": "2.1.0"},
    "paths": {
        "/v1/payments": {
            "get": {"summary": "List payments"},
            "post": {
                "summary": "Create payment",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {"type": "object", "required": ["amount_eur", "iban"]}
                        }
                    },
                },
            },
        },
        "/v1/health": {"get": {"summary": "Health check"}},
    },
}


class ApiGatewayServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(
            str(pathlib.Path(self._tmp.name) / "gw.db"),
            driver=cozystack_driver.InMemoryCozystackDriver(),
        )
        self.clock = [1000.0]
        self.enforcer = gw.ApiGatewayEnforcer(self.plane, SAMPLE_OPENAPI, clock=lambda: self.clock[0])

    def tearDown(self) -> None:
        self.plane.close()
        self._tmp.cleanup()

    def test_consumer_a_limit_never_affects_consumer_b(self) -> None:
        a = gw.create_consumer_key(
            self.plane, org_id="acme", project_id="pay", api_name="payments",
            consumer_name="partner-a", rate_limit_rpm=2, monthly_quota=5,
        )
        b = gw.create_consumer_key(
            self.plane, org_id="acme", project_id="pay", api_name="payments",
            consumer_name="partner-b", rate_limit_rpm=10, monthly_quota=100,
        )

        # Consumer A makes 2 valid requests -> allowed, 3rd hits RPM 429
        for _ in range(2):
            r = self.enforcer.evaluate_request(
                org_id="acme", project_id="pay", api_name="payments",
                raw_api_key=a["api_key"], method="GET", path="/v1/payments",
            )
            self.assertTrue(r["allowed"])

        blocked_rpm = self.enforcer.evaluate_request(
            org_id="acme", project_id="pay", api_name="payments",
            raw_api_key=a["api_key"], method="GET", path="/v1/payments",
        )
        self.assertFalse(blocked_rpm["allowed"])
        self.assertEqual(blocked_rpm["status"], 429)

        # Consumer B is completely unaffected
        ok_b = self.enforcer.evaluate_request(
            org_id="acme", project_id="pay", api_name="payments",
            raw_api_key=b["api_key"], method="GET", path="/v1/payments",
        )
        self.assertTrue(ok_b["allowed"])
        self.assertEqual(ok_b["quota_remaining"], 99)

        # Advance 2 minutes and exhaust Consumer A's monthly quota (5 total)
        self.clock[0] += 120.0
        for _ in range(2):
            self.assertTrue(
                self.enforcer.evaluate_request(
                    org_id="acme", project_id="pay", api_name="payments",
                    raw_api_key=a["api_key"], method="GET", path="/v1/payments",
                )["allowed"]
            )
        self.clock[0] += 120.0
        self.assertTrue(
            self.enforcer.evaluate_request(
                org_id="acme", project_id="pay", api_name="payments",
                raw_api_key=a["api_key"], method="GET", path="/v1/payments",
            )["allowed"]
        )
        exhausted = self.enforcer.evaluate_request(
            org_id="acme", project_id="pay", api_name="payments",
            raw_api_key=a["api_key"], method="GET", path="/v1/payments",
        )
        self.assertFalse(exhausted["allowed"])
        self.assertEqual(exhausted["status"], 429)
        self.assertIn("monthly quota", exhausted["reason"])

        # Consumer B STILL unaffected
        self.assertTrue(
            self.enforcer.evaluate_request(
                org_id="acme", project_id="pay", api_name="payments",
                raw_api_key=b["api_key"], method="GET", path="/v1/payments",
            )["allowed"]
        )

    def test_openapi_validation_path_scope_and_revocation(self) -> None:
        c = gw.create_consumer_key(
            self.plane, org_id="acme", project_id="pay", api_name="payments",
            consumer_name="scoped-client", rate_limit_rpm=20, monthly_quota=50,
            allowed_paths=["/v1/payments"],
        )

        # Missing required OpenAPI body fields or non-object JSON body -> 400
        bad_body = self.enforcer.evaluate_request(
            org_id="acme", project_id="pay", api_name="payments",
            raw_api_key=c["api_key"], method="POST", path="/v1/payments",
            body={"amount_eur": 42.0},
        )
        self.assertEqual(bad_body["status"], 400)
        self.assertIn("iban", bad_body["reason"])
        non_obj = self.enforcer.evaluate_request(
            org_id="acme", project_id="pay", api_name="payments",
            raw_api_key=c["api_key"], method="POST", path="/v1/payments",
            body=[],
        )
        self.assertEqual(non_obj["status"], 400)

        # Valid POST body -> 200
        good_post = self.enforcer.evaluate_request(
            org_id="acme", project_id="pay", api_name="payments",
            raw_api_key=c["api_key"], method="POST", path="/v1/payments",
            body={"amount_eur": 42.0, "iban": "FR7630006000011234567890189"},
        )
        self.assertTrue(good_post["allowed"])

        # Method not declared -> 405
        bad_method = self.enforcer.evaluate_request(
            org_id="acme", project_id="pay", api_name="payments",
            raw_api_key=c["api_key"], method="DELETE", path="/v1/payments",
        )
        self.assertEqual(bad_method["status"], 405)

        # Path outside consumer scope -> 403
        out_scope = self.enforcer.evaluate_request(
            org_id="acme", project_id="pay", api_name="payments",
            raw_api_key=c["api_key"], method="GET", path="/v1/health",
        )
        self.assertEqual(out_scope["status"], 403)

        # Revoked key -> 401
        gw.revoke_consumer_key(self.plane, c["consumer"]["id"])
        revoked = self.enforcer.evaluate_request(
            org_id="acme", project_id="pay", api_name="payments",
            raw_api_key=c["api_key"], method="GET", path="/v1/payments",
        )
        self.assertEqual(revoked["status"], 401)

    def test_traefik_manifests_and_escaped_developer_portal(self) -> None:
        docs = gw.render_gateway_manifests(
            org_id="acme", project_id="pay", api_name="payments",
            hostname="api.acme.example.eu", backend_service="payments-svc",
        )
        self.assertEqual([d["kind"] for d in docs], ["Middleware", "IngressRoute"])
        self.assertEqual(
            docs[0]["spec"]["rateLimit"]["sourceCriterion"]["requestHeaderName"],
            "X-Swirl-Consumer-Id",
        )

        page = gw.render_developer_portal_html(
            api_name="payments",
            openapi_spec=SAMPLE_OPENAPI,
            keycloak_realm_url="https://auth.example.eu/realms/customers",
        )
        self.assertIn("Payments &lt;EU&gt; API", page)
        self.assertNotIn("cdn.", page.lower())
        self.assertIn("/v1/payments", page)

        # Traefik IngressRoute Host() rule injection and invalid ports rejected
        for bad_host in ("a.example`) || Host(`admin.example", "localhost", "bad host"):
            with self.assertRaises(gw.GatewayError):
                gw.render_gateway_manifests(
                    org_id="acme", project_id="pay", api_name="payments",
                    hostname=bad_host, backend_service="payments-svc",
                )
        with self.assertRaises(gw.GatewayError):
            gw.render_gateway_manifests(
                org_id="acme", project_id="pay", api_name="payments",
                hostname="api.acme.example.eu", backend_service="payments-svc", backend_port=70000,
            )
        with self.assertRaises(gw.GatewayError):
            gw.render_gateway_manifests(
                org_id="acme", project_id="pay", api_name="payments",
                hostname="api.acme.example.eu", backend_service="payments-svc", backend_port=True,
            )
        with self.assertRaises(gw.GatewayError):
            gw.create_consumer_key(
                self.plane, org_id="acme", project_id="pay", api_name="payments",
                consumer_name="bool-client", rate_limit_rpm=True, monthly_quota=10,
            )


if __name__ == "__main__":
    unittest.main()
