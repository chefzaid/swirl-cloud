#!/usr/bin/env python3
"""Tests for contract scheduled CronJob & lifecycle-hook Job compiler."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import app_jobs_compiler as ajc  # noqa: E402

IMG = "registry.example.eu/acme/api:1.2.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


class AppJobsCompilerTest(unittest.TestCase):
    def test_compiles_hardened_cronjob_with_alert_and_pre_deploy_migration_hook(self):
        docs = ajc.compile_scheduled_job(
            app_name="billing-api",
            namespace="apps-int",
            job_name="daily-reconcile",
            schedule="0 3 * * *",
            timezone_name="Europe/Paris",
            image=IMG,
            command=["/app/reconcile"],
            secret_name="billing-api-env",
        )
        self.assertEqual([d["kind"] for d in docs], ["CronJob", "PrometheusRule"])
        cj, pr = docs
        self.assertEqual(cj["spec"]["timeZone"], "Europe/Paris")
        self.assertEqual(cj["spec"]["concurrencyPolicy"], "Forbid")
        pod_spec = cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        self.assertFalse(pod_spec["automountServiceAccountToken"])
        self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
        self.assertIn('cronjob="billing-api-daily-reconcile"', pr["spec"]["groups"][0]["rules"][0]["expr"])

        mig = ajc.compile_lifecycle_job(
            app_name="billing-api",
            namespace="apps-int",
            job_name="migrate",
            lifecycle="pre-deploy",
            image=IMG,
            command=["/app/migrate", "--up"],
        )
        self.assertEqual(mig["metadata"]["annotations"]["argocd.argoproj.io/hook"], "PreSync")
        self.assertEqual(mig["spec"]["backoffLimit"], 0)

    def test_rejects_unpinned_image_bad_cron_and_unknown_lifecycle(self):
        with self.assertRaises(ajc.AppJobError):
            ajc.compile_lifecycle_job(
                app_name="api", namespace="apps-int", job_name="mig",
                lifecycle="pre-deploy", image="registry.example.eu/api:latest", command=["migrate"],
            )
        with self.assertRaises(ajc.AppJobError):
            ajc.compile_scheduled_job(
                app_name="api", namespace="apps-int", job_name="bad",
                schedule="* * *", image=IMG, command=["run"],
            )
        with self.assertRaises(ajc.AppJobError):
            ajc.compile_scheduled_job(
                app_name="api", namespace="apps-int", job_name="bad-cron-chars",
                schedule="0 3 * * ;rm", image=IMG, command=["run"],
            )
        with self.assertRaises(ajc.AppJobError):
            ajc.compile_scheduled_job(
                app_name="a" * 30, namespace="apps-int", job_name="b" * 30,
                schedule="0 3 * * *", image=IMG, command=["run"],
            )
        with self.assertRaises(ajc.AppJobError):
            ajc.compile_lifecycle_job(
                app_name="api", namespace="apps-int", job_name="mig",
                lifecycle="unknown-hook", image=IMG, command=["migrate"],
            )
        # Short digest, reserved platform namespace, and bool active_deadline_seconds refused
        with self.assertRaises(ajc.AppJobError):
            ajc.compile_lifecycle_job(
                app_name="api", namespace="apps-int", job_name="mig",
                lifecycle="pre-deploy", image="registry.example.eu/api@sha256:1234", command=["migrate"],
            )
        with self.assertRaises(ajc.AppJobError):
            ajc.compile_scheduled_job(
                app_name="api", namespace="infra", job_name="run",
                schedule="0 3 * * *", image=IMG, command=["run"],
            )
        with self.assertRaises(ajc.AppJobError):
            ajc.compile_lifecycle_job(
                app_name="api", namespace="apps-int", job_name="mig",
                lifecycle="pre-deploy", image=IMG, command=["migrate"], active_deadline_seconds=True,
            )
        with self.assertRaises(ajc.AppJobError):
            ajc.compile_lifecycle_job(
                app_name="api", namespace="apps-int", job_name="mig",
                lifecycle="pre-deploy", image=IMG, command="/bin/sh",  # type: ignore[arg-type]
            )


if __name__ == "__main__":
    unittest.main()
