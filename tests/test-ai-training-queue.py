#!/usr/bin/env python3
"""Tests for Kueue GPU training queue, preemption/checkpoint resume, and EU AI Act lineage (TODO §58)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import ai_training_queue as atq  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


class AiTrainingQueueTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(
            str(pathlib.Path(self._tmp.name) / "train.db"),
            driver=cozystack_driver.InMemoryCozystackDriver(),
        )

    def tearDown(self) -> None:
        self.plane.close()
        self._tmp.cleanup()

    def test_preempt_resume_and_provenance_lineage(self) -> None:
        job = atq.submit_training_job(
            self.plane,
            org_id="acme",
            project_id="ml",
            name="mistral-legal-lora",
            base_model="mistral-small-3.1-24b",
            image="registry.eu.internal/ml/axolotl@sha256:" + "a" * 64,
            dataset_uri="s3://acme-ml-datasets/legal-fr-v2.jsonl",
            gpus=2,
            max_hours=6.0,
            hyperparams={"lora_r": 16, "lr": 2e-4, "epochs": 3},
            submitted_by="marie",
        )
        self.assertEqual(job["status"], "queued")

        running = atq.start_training_job(self.plane, job["id"])
        self.assertEqual(running["status"], "running")

        # Inference spike preempts training job -> saves checkpoint
        preempted = atq.preempt_for_inference(
            self.plane, job["id"],
            checkpoint_uri="s3://acme-ml-checkpoints/lora-step-500",
            checkpoint_step=500,
            checkpoint_sha256="b" * 64,
        )
        self.assertEqual(preempted["status"], "preempted")
        self.assertEqual(preempted["preemption_count"], 1)

        # Rendered Kueue Job carries --resume-checkpoint argument, managed-by label, and PSS-restricted securityContext
        manifests = atq.render_kueue_manifests(preempted, cluster_gpu_quota=8)
        self.assertEqual([m["kind"] for m in manifests], ["ClusterQueue", "LocalQueue", "Job"])
        self.assertEqual(manifests[1]["metadata"]["labels"]["app.kubernetes.io/managed-by"], "swirl-cloud-control-plane")
        self.assertEqual(manifests[2]["metadata"]["labels"]["app.kubernetes.io/managed-by"], "swirl-cloud-control-plane")
        pod_spec = manifests[2]["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        self.assertFalse(pod_spec["automountServiceAccountToken"])
        self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
        self.assertEqual(pod_spec["securityContext"]["seccompProfile"]["type"], "RuntimeDefault")
        ctr = pod_spec["containers"][0]
        self.assertFalse(ctr["securityContext"]["allowPrivilegeEscalation"])
        self.assertTrue(ctr["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(ctr["securityContext"]["capabilities"]["drop"], ["ALL"])
        args = ctr["args"]
        self.assertIn("--resume-checkpoint", args)
        self.assertIn("s3://acme-ml-checkpoints/lora-step-500", args)

        # Resume & complete -> emits immutable lineage & gateway model ID
        resumed = atq.start_training_job(self.plane, job["id"])
        self.assertEqual(resumed["status"], "running")
        done = atq.complete_training_job(
            self.plane, job["id"],
            output_weights_uri="s3://acme-ml-registry/mistral-legal-lora-v1.safetensors",
            output_sha256="c" * 64,
        )
        self.assertEqual(done["status"], "completed")
        self.assertTrue(done["output_model_id"].startswith("acme/ml/mistral-legal-lora:"))
        prov = done["provenance"]
        self.assertEqual(prov["baseModel"], "mistral-small-3.1-24b")
        self.assertEqual(prov["submittedBy"], "marie")
        self.assertEqual(prov["preemptionCount"], 1)
        self.assertEqual(prov["resumedFromCheckpoint"], "s3://acme-ml-checkpoints/lora-step-500")
        self.assertEqual(len(prov["lineageDigestSha256"]), 64)

    def test_nc_model_in_commercial_project_and_gpu_quota_refused(self) -> None:
        with self.assertRaisesRegex(atq.TrainingQueueError, "non-commercial"):
            atq.submit_training_job(
                self.plane, org_id="acme", project_id="ml", name="bad-nc",
                base_model="research-eval-7b-nc",
                image="registry.eu.internal/ml/trainer@sha256:" + "1" * 64,
                dataset_uri="s3://acme-ml/data.jsonl", gpus=1, commercial_project=True,
            )

        with self.assertRaises(cp.QuotaExceededError):
            atq.submit_training_job(
                self.plane, org_id="acme", project_id="ml", name="too-many-gpus",
                base_model="mistral-small-3.1-24b",
                image="registry.eu.internal/ml/trainer@sha256:" + "1" * 64,
                dataset_uri="s3://acme-ml/data.jsonl", gpus=16,
            )

        # DNS label, S3 traversal, and 64-hex digest validation
        with self.assertRaises(atq.TrainingQueueError):
            atq.submit_training_job(
                self.plane, org_id="../kube-system", project_id="ml", name="bad-org",
                base_model="mistral-small-3.1-24b",
                image="registry.eu.internal/ml/trainer@sha256:" + "1" * 64,
                dataset_uri="s3://acme-ml/data.jsonl", gpus=1,
            )
        with self.assertRaises(atq.TrainingQueueError):
            atq.submit_training_job(
                self.plane, org_id="acme", project_id="ml", name="bad-uri",
                base_model="mistral-small-3.1-24b",
                image="registry.eu.internal/ml/trainer@sha256:" + "1" * 64,
                dataset_uri="s3://acme-ml/../other/data.jsonl", gpus=1,
            )
        job = atq.submit_training_job(
            self.plane, org_id="acme", project_id="ml", name="ok-job",
            base_model="mistral-small-3.1-24b",
            image="registry.eu.internal/ml/trainer@sha256:" + "1" * 64,
            dataset_uri="s3://acme-ml/data.jsonl", gpus=1,
        )
        atq.start_training_job(self.plane, job["id"])
        with self.assertRaises(atq.TrainingQueueError):
            atq.preempt_for_inference(
                self.plane, job["id"],
                checkpoint_uri="s3://acme-ml/ckpt-1",
                checkpoint_step=True,
                checkpoint_sha256="b" * 64,
            )
        with self.assertRaises(atq.TrainingQueueError):
            atq.complete_training_job(
                self.plane, job["id"],
                output_weights_uri="s3://acme-ml/out.safetensors",
                output_sha256="not-a-sha256",
            )
        with self.assertRaises(atq.TrainingQueueError):
            atq.submit_training_job(
                self.plane, org_id="acme", project_id="ml", name="bad-bool",
                base_model="mistral-small-3.1-24b",
                image="registry.eu.internal/ml/trainer@sha256:" + "1" * 64,
                dataset_uri="s3://acme-ml/data.jsonl", gpus=1, commercial_project="false",  # type: ignore[arg-type]
            )


if __name__ == "__main__":
    unittest.main()
