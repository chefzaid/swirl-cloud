#!/usr/bin/env python3
"""Tests for Progressive Delivery (Canary & Blue-Green Argo Rollouts + Prometheus Analysis, TODO §35)."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import progressive_delivery as pd  # noqa: E402

IMG = "registry.example.internal/team/shop:2.0.0@sha256:" + "a" * 64


class ProgressiveDeliveryTests(unittest.TestCase):
    def test_compiles_pss_restricted_canary_rollout_and_namespace_pinned_analysis(self):
        docs = pd.compile_rollout(
            app_name="shop",
            namespace="apps-shop-prod",
            image=IMG,
            replicas=3,
            strategy="canary",
            canary_weights=[10, 30, 60],
            max_error_rate=0.01,
            max_p95_latency_seconds=0.4,
        )
        self.assertEqual([d["kind"] for d in docs], ["AnalysisTemplate", "Rollout"])
        tpl, rollout = docs
        self.assertEqual(tpl["metadata"]["name"], "shop-slo-analysis")
        for m in tpl["spec"]["metrics"]:
            self.assertIn("apps-shop-prod-shop-", m["provider"]["prometheus"]["query"])
            self.assertEqual(m["provider"]["prometheus"]["address"], pd.PROMETHEUS_INTERNAL_URL)

        steps = rollout["spec"]["strategy"]["canary"]["steps"]
        weights = [s["setWeight"] for s in steps if "setWeight" in s]
        self.assertEqual(weights, [10, 30, 60])
        analyses = [s for s in steps if "analysis" in s]
        self.assertEqual(len(analyses), 3)
        self.assertFalse(rollout["spec"]["template"]["spec"]["hostUsers"])
        sc = rollout["spec"]["template"]["spec"]["containers"][0]["securityContext"]
        self.assertTrue(sc["readOnlyRootFilesystem"])
        self.assertFalse(sc["allowPrivilegeEscalation"])
        self.assertEqual(sc["capabilities"]["drop"], ["ALL"])

    def test_compiles_bluegreen_rollout_with_preview_service_and_release_freeze_guard(self):
        docs = pd.compile_rollout(
            app_name="checkout",
            namespace="apps-checkout-prod",
            image=IMG,
            replicas=2,
            strategy="blueGreen",
            auto_promote_blue_green=False,
        )
        self.assertEqual([d["kind"] for d in docs], ["AnalysisTemplate", "Rollout", "Service"])
        rollout, preview_svc = docs[1], docs[2]
        bg = rollout["spec"]["strategy"]["blueGreen"]
        self.assertEqual(bg["activeService"], "checkout")
        self.assertEqual(bg["previewService"], "checkout-preview")
        self.assertFalse(bg["autoPromotionEnabled"])
        self.assertEqual(preview_svc["metadata"]["name"], "checkout-preview")

        freezes = [{
            "id": "year-end-freeze",
            "environments": ["prod"],
            "starts_at": "2026-12-20T00:00:00Z",
            "ends_at": "2027-01-03T00:00:00Z",
            "reason": "Year-end commercial freeze",
            "owner": "ops-lead",
        }]
        blocked = pd.check_release_freeze(freezes, env="prod", at_utc="2026-12-24T12:00:00Z")
        self.assertTrue(blocked["frozen"])
        self.assertEqual(blocked["active_freezes"][0]["id"], "year-end-freeze")
        non_prod = pd.check_release_freeze(freezes, env="int", at_utc="2026-12-24T12:00:00Z")
        self.assertFalse(non_prod["frozen"])

    def test_refuses_unpinned_image_single_replica_and_bad_weights(self):
        with self.assertRaises(pd.ProgressiveDeliveryError):
            pd.compile_rollout(app_name="shop", namespace="apps-shop-prod", image="reg/shop:latest", replicas=2)
        with self.assertRaises(pd.ProgressiveDeliveryError):
            pd.compile_rollout(app_name="shop", namespace="apps-shop-prod", image=IMG, replicas=1)
        with self.assertRaises(pd.ProgressiveDeliveryError):
            pd.compile_rollout(app_name="shop", namespace="apps-shop-prod", image=IMG, replicas=2, canary_weights=[50, 10])
        with self.assertRaises(pd.ProgressiveDeliveryError):
            pd.compile_rollout(app_name="shop", namespace="infra", image=IMG, replicas=2)
        with self.assertRaises(pd.ProgressiveDeliveryError):
            pd.compile_rollout(app_name="shop", namespace="apps-shop-prod", image=IMG, replicas=2, pause_duration="2m;evil")
        with self.assertRaises(pd.ProgressiveDeliveryError):
            pd.compile_rollout(app_name="shop", namespace="apps-shop-prod", image=IMG, replicas=2, max_error_rate=float("nan"))
        with self.assertRaises(pd.ProgressiveDeliveryError):
            pd.compile_rollout(app_name="shop", namespace="apps-shop-prod", image=IMG, replicas=2, canary_weights=[True, 50])
        with self.assertRaises(pd.ProgressiveDeliveryError):
            pd.compile_analysis_template(app_name="shop", namespace="apps-shop-prod", prometheus_url="file:///etc/passwd")
        with self.assertRaises(pd.ProgressiveDeliveryError):
            pd.compile_rollout(
                app_name="shop", namespace="apps-shop-prod", image=IMG, replicas=2,
                strategy="blueGreen", auto_promote_blue_green="false",  # type: ignore[arg-type]
            )
        with self.assertRaises(pd.ProgressiveDeliveryError):
            pd.check_release_freeze(
                [{"id": "f1", "environments": "prod", "starts_at": "2026-12-20T00:00:00Z", "ends_at": "2027-01-03T00:00:00Z"}],
                env="prod", at_utc="2026-12-24T12:00:00Z",
            )


if __name__ == "__main__":
    unittest.main()
