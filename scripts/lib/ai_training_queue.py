#!/usr/bin/env python3
"""Sovereign AI Training/Fine-Tuning Queue (Kueue CRDs), preemption/checkpoint resume,
and EU AI Act model provenance ledger (TODO §58).
"""

from __future__ import annotations

import json
import math
import pathlib
import sys

LIB_DIR = pathlib.Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import ai_model_catalogue as amc  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cloud_validation as cv  # noqa: E402

_DNS_LABEL_RE = cv.DNS_LABEL_RE
_SHA256_RE = cv.SHA256_RE

TRAINING_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ai_training_jobs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    base_model TEXT NOT NULL,
    commercial_project INTEGER NOT NULL DEFAULT 1,
    image TEXT NOT NULL,
    dataset_uri TEXT NOT NULL,
    gpus INTEGER NOT NULL,
    max_hours REAL NOT NULL,
    hyperparams_json TEXT NOT NULL,
    submitted_by TEXT NOT NULL,
    status TEXT NOT NULL,
    checkpoint_uri TEXT,
    checkpoint_step INTEGER NOT NULL DEFAULT 0,
    checkpoint_sha256 TEXT,
    preemption_count INTEGER NOT NULL DEFAULT 0,
    output_model_id TEXT,
    output_sha256 TEXT,
    provenance_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


class TrainingQueueError(ValueError):
    """Raised when a training job violates model licence, quota, or state transition rules."""


def _validate_s3_uri(uri: str, field: str) -> str:
    if (
        not isinstance(uri, str)
        or not uri.startswith("s3://")
        or any(ch.isspace() or ord(ch) < 32 for ch in uri)
    ):
        raise TrainingQueueError(f"{field} must reference a clean tenant S3 URI (s3://<bucket>/...)")
    rest = uri[5:]
    parts = rest.split("/")
    if not parts[0] or any(seg == ".." for seg in parts):
        raise TrainingQueueError(f"Invalid {field} {uri!r}")
    return uri


def _validate_sha256(digest: str, field: str) -> str:
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        raise TrainingQueueError(f"{field} must be a 64-hex SHA-256 digest, got {digest!r}")
    return digest


def ensure_training_schema(plane: cp.CloudControlPlane) -> None:
    plane.conn.executescript(TRAINING_SCHEMA_SQL)


def _validate_training_model_and_quota(
    plane: cp.CloudControlPlane,
    org_id: str,
    project_id: str,
    base_model: str,
    gpus: int,
    commercial_project: bool,
    models_path,
) -> None:
    catalogue = amc.load_and_validate_models(models_path)
    model_entry = catalogue.get(base_model) if isinstance(catalogue, dict) else None
    if model_entry is None:
        raise TrainingQueueError(f"Base model {base_model!r} is not in the approved AI model catalogue")
    if commercial_project and not model_entry["commercialUseAllowed"]:
        raise TrainingQueueError(
            f"Base model {base_model!r} ({model_entry['licence']}) is non-commercial and refused in a commercial project"
        )
    gpu_limit = int(plane.get_quota(org_id, project_id)["limits"].get("gpus", 0))
    if gpus > gpu_limit:
        raise cp.QuotaExceededError(f"Requested {gpus} GPUs exceeds project GPU quota ({gpu_limit})")


def _validate_training_submission(
    plane: cp.CloudControlPlane,
    org_id: str,
    project_id: str,
    name: str,
    base_model: str,
    image: str,
    dataset_uri: str,
    gpus: int,
    max_hours: float,
    submitted_by: str,
    commercial_project: bool,
    models_path,
) -> None:
    for field, val in (("org_id", org_id), ("project_id", project_id), ("name", name)):
        if not isinstance(val, str) or not _DNS_LABEL_RE.fullmatch(val):
            raise TrainingQueueError(f"Invalid {field} {val!r}: must be a DNS-1123 label")
    if not isinstance(image, str) or not image.strip() or any(ch.isspace() or ord(ch) < 32 for ch in image):
        raise TrainingQueueError(f"Invalid training container image {image!r}")
    if not isinstance(commercial_project, bool):
        raise TrainingQueueError("commercial_project must be a boolean")
    if not isinstance(submitted_by, str) or not submitted_by.strip():
        raise TrainingQueueError("submitted_by must be non-empty")
    if (
        isinstance(gpus, bool) or not isinstance(gpus, int) or isinstance(max_hours, bool)
        or not isinstance(max_hours, (int, float)) or not math.isfinite(float(max_hours))
        or gpus < 1 or float(max_hours) <= 0
    ):
        raise TrainingQueueError("gpus must be an integer >= 1 and max_hours must be finite and > 0")
    _validate_s3_uri(dataset_uri, "dataset_uri")
    _validate_training_model_and_quota(plane, org_id, project_id, base_model, gpus, commercial_project, models_path)


def submit_training_job(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    project_id: str,
    name: str,
    base_model: str,
    image: str,
    dataset_uri: str,
    gpus: int,
    max_hours: float = 4.0,
    hyperparams: dict | None = None,
    submitted_by: str = "ml-engineer",
    commercial_project: bool = True,
    models_path=amc.DEFAULT_AI_MODELS_PATH,
    now=None,
) -> dict:
    """Validate base model licence & project GPU quota, then queue a preemptible training job."""
    ensure_training_schema(plane)
    _validate_training_submission(
        plane, org_id, project_id, name, base_model, image, dataset_uri,
        gpus, max_hours, submitted_by, commercial_project, models_path,
    )

    jid = cp.new_id("trn")
    ts = cp.iso(now)
    hp = hyperparams or {}
    plane.conn.execute(
        """INSERT INTO ai_training_jobs (
               id, org_id, project_id, name, base_model, commercial_project, image, dataset_uri,
               gpus, max_hours, hyperparams_json, submitted_by, status, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?)""",
        (
            jid, org_id, project_id, name, base_model, 1 if commercial_project else 0,
            image, dataset_uri, int(gpus), float(max_hours), json.dumps(hp, sort_keys=True),
            submitted_by, ts, ts,
        ),
    )
    plane.conn.commit()
    return get_training_job(plane, jid)


def get_training_job(plane: cp.CloudControlPlane, job_id: str) -> dict:
    ensure_training_schema(plane)
    row = plane.conn.execute("SELECT * FROM ai_training_jobs WHERE id=?", (job_id,)).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Training job {job_id!r} not found")
    d = dict(row)
    d["commercial_project"] = bool(d["commercial_project"])
    d["hyperparams"] = json.loads(d.pop("hyperparams_json"))
    prov = d.pop("provenance_json")
    d["provenance"] = json.loads(prov) if prov else None
    return d


def start_training_job(plane: cp.CloudControlPlane, job_id: str, *, now=None) -> dict:
    job = get_training_job(plane, job_id)
    if job["status"] not in ("queued", "preempted"):
        raise TrainingQueueError(f"Cannot start job in status {job['status']!r}")
    cur = plane.conn.execute(
        "UPDATE ai_training_jobs SET status='running', updated_at=? WHERE id=? AND status IN ('queued', 'preempted')",
        (cp.iso(now), job_id),
    )
    plane.conn.commit()
    if cur.rowcount != 1:
        raise TrainingQueueError(f"Training job {job_id!r} status changed concurrently")
    return get_training_job(plane, job_id)


def preempt_for_inference(
    plane: cp.CloudControlPlane,
    job_id: str,
    *,
    checkpoint_uri: str,
    checkpoint_step: int,
    checkpoint_sha256: str,
    now=None,
) -> dict:
    """Preempt a running training job for higher-priority inference, preserving its checkpoint."""
    job = get_training_job(plane, job_id)
    if job["status"] != "running":
        raise TrainingQueueError(f"Only running jobs can be preempted (got {job['status']!r})")
    _validate_s3_uri(checkpoint_uri, "checkpoint_uri")
    if isinstance(checkpoint_step, bool) or not isinstance(checkpoint_step, int) or checkpoint_step <= 0:
        raise TrainingQueueError("Preemption requires a positive integer checkpoint_step")
    _validate_sha256(checkpoint_sha256, "checkpoint_sha256")
    cur = plane.conn.execute(
        """UPDATE ai_training_jobs
              SET status='preempted', checkpoint_uri=?, checkpoint_step=?, checkpoint_sha256=?,
                  preemption_count=preemption_count + 1, updated_at=?
            WHERE id=? AND status='running'""",
        (checkpoint_uri, int(checkpoint_step), checkpoint_sha256, cp.iso(now), job_id),
    )
    plane.conn.commit()
    if cur.rowcount != 1:
        raise TrainingQueueError(f"Training job {job_id!r} is no longer running")
    return get_training_job(plane, job_id)


def complete_training_job(
    plane: cp.CloudControlPlane,
    job_id: str,
    *,
    output_weights_uri: str,
    output_sha256: str,
    now=None,
) -> dict:
    """Finalize a fine-tuned model version and emit an immutable EU AI Act lineage record."""
    job = get_training_job(plane, job_id)
    if job["status"] != "running":
        raise TrainingQueueError(f"Only running jobs can complete (got {job['status']!r})")
    _validate_s3_uri(output_weights_uri, "output_weights_uri")
    _validate_sha256(output_sha256, "output_sha256")
    ts = cp.iso(now)
    gateway_model_id = f"{job['org_id']}/{job['project_id']}/{job['name']}:{job['id'][-6:]}"
    provenance = {
        "schemaVersion": 1,
        "gatewayModelId": gateway_model_id,
        "jobId": job["id"],
        "baseModel": job["base_model"],
        "datasetUri": job["dataset_uri"],
        "hyperparams": job["hyperparams"],
        "submittedBy": job["submitted_by"],
        "preemptionCount": job["preemption_count"],
        "resumedFromCheckpoint": job["checkpoint_uri"],
        "outputWeightsUri": output_weights_uri,
        "outputSha256": output_sha256,
        "completedAt": ts,
    }
    provenance["lineageDigestSha256"] = cv.sha256_canonical_json(provenance)

    cur = plane.conn.execute(
        """UPDATE ai_training_jobs
              SET status='completed', output_model_id=?, output_sha256=?,
                  provenance_json=?, updated_at=?
            WHERE id=? AND status='running'""",
        (gateway_model_id, output_sha256, json.dumps(provenance, sort_keys=True), ts, job_id),
    )
    plane.conn.commit()
    if cur.rowcount != 1:
        raise TrainingQueueError(f"Training job {job_id!r} is no longer running")
    return get_training_job(plane, job_id)


def render_kueue_manifests(job: dict, *, cluster_gpu_quota: int = 8) -> list[dict]:
    """Render Kueue ClusterQueue, LocalQueue, and preemptible Kubernetes Job manifests."""
    if isinstance(cluster_gpu_quota, bool) or not isinstance(cluster_gpu_quota, int) or cluster_gpu_quota < 1:
        raise TrainingQueueError("cluster_gpu_quota must be an integer >= 1")
    ns = f"tenant-{job['org_id']}-{job['project_id']}"
    cmd_args = ["--base-model", job["base_model"], "--dataset", job["dataset_uri"]]
    if job.get("checkpoint_uri"):
        cmd_args.extend(["--resume-checkpoint", job["checkpoint_uri"]])
    tenant_labels = {
        "app.kubernetes.io/managed-by": "swirl-cloud-control-plane",
        "swirl-cloud.io/org": job["org_id"],
        "swirl-cloud.io/project": job["project_id"],
    }
    return [
        {
            "apiVersion": "kueue.x-k8s.io/v1beta1",
            "kind": "ClusterQueue",
            "metadata": {"name": "swirl-gpu-fairshare"},
            "spec": {
                "namespaceSelector": {},
                "fairSharing": {"weight": 1},
                "preemption": {"withinClusterQueue": "LowerPriority", "reclaimWithinCohort": "Any"},
                "resourceGroups": [
                    {
                        "coveredResources": ["nvidia.com/gpu"],
                        "flavors": [{"name": "default-gpu", "resources": [{"name": "nvidia.com/gpu", "nominalQuota": cluster_gpu_quota}]}],
                    }
                ],
            },
        },
        {
            "apiVersion": "kueue.x-k8s.io/v1beta1",
            "kind": "LocalQueue",
            "metadata": {
                "name": f"{job['project_id']}-gpu-queue",
                "namespace": ns,
                "labels": dict(tenant_labels),
            },
            "spec": {"clusterQueue": "swirl-gpu-fairshare"},
        },
        {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": job["name"],
                "namespace": ns,
                "labels": {
                    **tenant_labels,
                    "kueue.x-k8s.io/queue-name": f"{job['project_id']}-gpu-queue",
                    "swirl.cloud/training-job-id": job["id"],
                },
            },
            "spec": {
                "suspend": True,  # Kueue unsuspends when GPU quota admits
                "activeDeadlineSeconds": int(job["max_hours"] * 3600),
                "template": {
                    "spec": {
                        "priorityClassName": "swirl-batch-preemptible",
                        "restartPolicy": "OnFailure",
                        "hostUsers": False,
                        "automountServiceAccountToken": False,
                        "securityContext": {
                            "runAsNonRoot": True,
                            "runAsUser": 10001,
                            "seccompProfile": {"type": "RuntimeDefault"},
                        },
                        "containers": [
                            {
                                "name": "trainer",
                                "image": job["image"],
                                "args": cmd_args,
                                "securityContext": {
                                    "allowPrivilegeEscalation": False,
                                    "readOnlyRootFilesystem": True,
                                    "capabilities": {"drop": ["ALL"]},
                                },
                                "resources": {"limits": {"nvidia.com/gpu": job["gpus"]}},
                            }
                        ],
                    }
                },
            },
        },
    ]
