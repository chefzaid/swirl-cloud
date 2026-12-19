#!/usr/bin/env python3
"""Tests for signed HMAC-SHA256 deployment event webhook & Grafana annotation dispatcher."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import deployment_webhooks as dw  # noqa: E402


class DeploymentWebhooksTest(unittest.TestCase):
    def test_signs_deduplicates_repeated_failures_sends_recovery_and_grafana_annotation(self):
        secret = "swirl_demo_webhook_signing_key_01"
        sub = dw.validate_subscription(
            name="mattermost-int",
            url="https://chat.acme.example.eu/hooks/deploy",
            secret=secret,
            projects=["storefront"],
            environments=["int"],
        )
        disp = dw.DeploymentEventDispatcher([sub])

        # First failure dispatches once with valid HMAC signature
        r1 = disp.emit(
            event_type="deployment.failed", project="storefront", env="int",
            app="checkout", revision="abc123", actor="alice", message="OOMKilled",
        )
        self.assertFalse(r1["suppressed_duplicate_failure"])
        self.assertEqual(len(r1["dispatched"]), 1)
        sig = r1["dispatched"][0]["headers"]["X-Swirl-Signature-256"]
        body = r1["dispatched"][0]["body"].encode("utf-8")
        self.assertTrue(dw.verify_signature(body, secret, sig))
        self.assertFalse(dw.verify_signature(body, "wrong-secret-000000", sig))
        self.assertIn("swirl-deployment", r1["grafana_annotation"]["tags"])

        # Repeated failure is deduplicated
        r2 = disp.emit(
            event_type="deployment.failed", project="storefront", env="int",
            app="checkout", revision="abc124", actor="alice", message="OOMKilled again",
        )
        self.assertTrue(r2["suppressed_duplicate_failure"])
        self.assertEqual(r2["dispatched"], [])

        # Subsequent success marks recovery and dispatches
        r3 = disp.emit(
            event_type="deployment.succeeded", project="storefront", env="int",
            app="checkout", revision="abc125", actor="alice",
        )
        self.assertTrue(r3["recovered"])
        self.assertEqual(len(r3["dispatched"]), 1)

        # Unmatched env is filtered out
        r4 = disp.emit(
            event_type="deployment.succeeded", project="storefront", env="prod",
            app="checkout", revision="abc125", actor="alice",
        )
        self.assertEqual(r4["dispatched"], [])

    def test_rejects_ssrf_non_https_and_short_secret(self):
        with self.assertRaises(dw.WebhookError):
            dw.validate_subscription(name="bad1", url="http://chat.example.eu/hook", secret="0123456789abcdef")
        with self.assertRaises(dw.WebhookError):
            dw.validate_subscription(name="bad2", url="https://vault.infra.svc:8200/v1", secret="0123456789abcdef")
        with self.assertRaises(dw.WebhookError):
            dw.validate_subscription(name="bad3", url="https://chat.example.eu/hook", secret="short")
        with self.assertRaises(dw.WebhookError):
            dw.validate_subscription(name="bad4", url="https://chat.example.eu/hook", secret=" " * 20)
        with self.assertRaises(dw.WebhookError):
            dw.validate_subscription(
                name="bad5", url="https://chat.example.eu/hook", secret="0123456789abcdef", projects="storefront"
            )
        self.assertFalse(dw.verify_signature(b"{}", "", "sha256=deadbeef"))


if __name__ == "__main__":
    unittest.main()
