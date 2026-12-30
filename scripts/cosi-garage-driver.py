#!/usr/bin/env python3
"""Kubernetes COSI (objectstorage.k8s.io/v1alpha1) Garage S3 provisioner.

Reconciles BucketClaim resources across Swirl Cloud tenant namespaces against
a live Garage v2 Admin API, creating per-bucket Garage buckets with byte quotas,
scoped S3 access keys, tenant credential Secrets (<claim>-s3-credentials), and
corresponding cluster-scoped Bucket objects. Handles deletion finalizer cleanup
and exposes /healthz + Prometheus /metrics.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
import re
import signal
import sys
import threading
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

SCRIPT_DIR = Path(__file__).resolve().parent
LIB_DIR = SCRIPT_DIR / "lib"
if LIB_DIR.is_dir() and str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import live_k8s_ops  # noqa: E402

COSI_GROUP = "objectstorage.k8s.io"
COSI_VERSION = "v1alpha1"
FINALIZER = "objectstorage.k8s.io/bucketclaim-protection"
DEFAULT_QUOTA_GIB = 25


def sanitize_bucket_name(namespace: str, claim_name: str) -> str:
    """Derive a deterministic, DNS-compliant S3 bucket name <= 63 chars."""
    raw = re.sub(r"[^a-z0-9-]+", "-", f"{namespace}-{claim_name}".lower()).strip("-")
    raw = re.sub(r"-{2,}", "-", raw)
    if len(raw) <= 63 and len(raw) >= 3:
        return raw
    suffix = hashlib.sha256(f"{namespace}/{claim_name}".encode()).hexdigest()[:8]
    prefix = (raw[:54].rstrip("-") or "bkt")
    return f"{prefix}-{suffix}"


class GarageAdminClient:
    """Minimal Garage v2 Admin HTTP API client using stdlib urllib."""

    def __init__(self, base_url: str, admin_token: str, *, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.admin_token = admin_token
        self.timeout = timeout

    def _call(self, method: str, path: str, body: dict | None = None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {self.admin_token}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = Request(f"{self.base_url}{path}", data=data, method=method, headers=headers)
        try:
            with urlopen(req, timeout=self.timeout) as resp:
                raw_bytes = resp.read(4 * 1024 * 1024 + 1)
                if len(raw_bytes) > 4 * 1024 * 1024:
                    raise RuntimeError(f"Garage API {method} {path} response exceeded 4 MiB")
                raw = raw_bytes.decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            exc.close()
            raise RuntimeError(f"Garage API {method} {path} failed ({exc.code}): {err_body[:240]}") from None

    def get_bucket_by_alias(self, alias: str) -> dict | None:
        try:
            return self._call("GET", f"/v2/GetBucketInfo?globalAlias={quote(alias)}")
        except RuntimeError as exc:
            if "(404)" in str(exc):
                return None
            raise

    def ensure_bucket(self, alias: str, *, quota_gib: int = DEFAULT_QUOTA_GIB) -> dict:
        existing = self.get_bucket_by_alias(alias)
        if existing is None:
            existing = self._call("POST", "/v2/CreateBucket", {"globalAlias": alias})
        bid = existing["id"]
        max_bytes = max(1, int(quota_gib)) * 1024 * 1024 * 1024
        self._call("POST", f"/v2/UpdateBucket?id={quote(bid)}", {
            "quotas": {"maxSize": max_bytes, "maxObjects": 1000000},
        })
        return existing

    def create_key(self, name: str) -> dict:
        return self._call("POST", "/v2/CreateKey", {"name": name})

    def allow_key(self, bucket_id: str, access_key_id: str) -> dict:
        return self._call("POST", "/v2/AllowBucketKey", {
            "bucketId": bucket_id,
            "accessKeyId": access_key_id,
            "permissions": {"read": True, "write": True, "owner": True},
        })

    def delete_key(self, access_key_id: str) -> None:
        try:
            self._call("POST", f"/v2/DeleteKey?id={quote(access_key_id)}", {})
        except RuntimeError as exc:
            if "(404)" not in str(exc):
                raise

    def delete_bucket(self, bucket_id: str) -> None:
        try:
            self._call("POST", f"/v2/DeleteBucket?id={quote(bucket_id)}", {})
        except RuntimeError as exc:
            if "(404)" not in str(exc):
                raise


class CosiGarageReconciler:
    """Reconciles objectstorage.k8s.io/v1alpha1 BucketClaims against Garage S3."""

    def __init__(
        self,
        k8s_client,
        garage_client: GarageAdminClient,
        *,
        s3_endpoint: str = "http://garage.infra.svc.cluster.local:3900",
        s3_region: str = "eu-west-1",
    ):
        self.k8s = k8s_client
        self.garage = garage_client
        self.s3_endpoint = s3_endpoint
        self.s3_region = s3_region
        self.metrics = {
            "buckets_ready": 0,
            "reconcile_runs": 0,
            "reconcile_errors": 0,
            "last_run_epoch": 0,
        }

    def _claim_path(self, ns: str, name: str) -> str:
        return f"/apis/{COSI_GROUP}/{COSI_VERSION}/namespaces/{ns}/bucketclaims/{name}"

    def _bucket_path(self, name: str) -> str:
        return f"/apis/{COSI_GROUP}/{COSI_VERSION}/buckets/{name}"

    def _upsert_secret(self, ns: str, name: str, data: dict[str, str], labels: dict[str, str]) -> None:
        secret = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": name, "namespace": ns, "labels": labels},
            "type": "Opaque",
            "data": {k: base64.b64encode(v.encode("utf-8")).decode("ascii") for k, v in data.items()},
        }
        path = f"/api/v1/namespaces/{ns}/secrets/{name}?fieldManager=swirl-cosi-garage&force=true"
        self.k8s._request("PATCH", path, secret, content_type="application/apply-patch+yaml")

    def _delete_if_exists(self, path: str) -> None:
        try:
            self.k8s._request("DELETE", path)
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "status_code", None) != 404:
                raise

    def _reconcile_deletion(self, claim: dict) -> None:
        meta = claim.get("metadata") or {}
        ns = meta["namespace"]
        name = meta["name"]
        finalizers = list(meta.get("finalizers") or [])
        if FINALIZER not in finalizers:
            return
        status = claim.get("status") or {}
        bucket_name = status.get("bucketName") or sanitize_bucket_name(ns, name)
        key_id = (meta.get("annotations") or {}).get("swirl-cloud.io/garage-key-id")
        if key_id:
            self.garage.delete_key(key_id)
        info = self.garage.get_bucket_by_alias(bucket_name)
        if info and info.get("id"):
            try:
                self.garage.delete_bucket(info["id"])
            except RuntimeError as exc:
                # Non-empty buckets must not block namespace cleanup forever; log and detach.
                sys.stderr.write(f"[cosi-garage] bucket {bucket_name} cleanup note: {exc}\n")
        self._delete_if_exists(self._bucket_path(bucket_name))
        self._delete_if_exists(f"/api/v1/namespaces/{ns}/secrets/{name}-s3-credentials")
        remaining = [f for f in finalizers if f != FINALIZER]
        self.k8s._request(
            "PATCH",
            self._claim_path(ns, name),
            {"metadata": {"finalizers": remaining}},
            content_type="application/merge-patch+json",
        )

    def _build_cosi_bucket_manifest(
        self, bucket_name: str, ns: str, name: str, claim: dict, labels: dict,
    ) -> dict:
        meta = claim.get("metadata") or {}
        return {
            "apiVersion": f"{COSI_GROUP}/{COSI_VERSION}",
            "kind": "Bucket",
            "metadata": {"name": bucket_name, "labels": labels},
            "spec": {
                "driverName": "garage.cosi.swirl-cloud.io",
                "bucketClassName": (claim.get("spec") or {}).get("bucketClassName", "swirl-s3-standard"),
                "bucketClaim": {"name": name, "namespace": ns, "uid": meta.get("uid", "")},
                "protocols": ["s3"],
                "deletionPolicy": "Delete",
                "parameters": {"endpoint": self.s3_endpoint, "region": self.s3_region},
            },
        }

    def _bind_claim_and_bucket(
        self, ns: str, name: str, meta: dict, claim: dict,
        bucket_name: str, bucket_info: dict, access_key: str, labels: dict,
    ) -> None:
        # Create/update cluster-scoped COSI Bucket object.
        self.k8s._request(
            "PATCH",
            f"{self._bucket_path(bucket_name)}?fieldManager=swirl-cosi-garage&force=true",
            self._build_cosi_bucket_manifest(bucket_name, ns, name, claim, labels),
            content_type="application/apply-patch+yaml",
        )

        # Ensure finalizer + record Garage key ID on BucketClaim metadata.
        finalizers = list(meta.get("finalizers") or [])
        if FINALIZER not in finalizers:
            finalizers.append(FINALIZER)
        self.k8s._request(
            "PATCH",
            self._claim_path(ns, name),
            {
                "metadata": {
                    "finalizers": finalizers,
                    "annotations": {
                        "swirl-cloud.io/garage-bucket-id": bucket_info["id"],
                        "swirl-cloud.io/garage-key-id": access_key,
                        "swirl-cloud.io/s3-credentials-secret": f"{name}-s3-credentials",
                    },
                }
            },
            content_type="application/merge-patch+json",
        )

        # Patch BucketClaim status subresource.
        self.k8s._request(
            "PATCH",
            f"{self._claim_path(ns, name)}/status",
            {
                "status": {
                    "bucketReady": True,
                    "bucketName": bucket_name,
                    "bucketInitialized": True,
                }
            },
            content_type="application/merge-patch+json",
        )

    def reconcile_claim(self, claim: dict) -> bool:
        meta = claim.get("metadata") or {}
        ns = meta.get("namespace") or ""
        name = meta.get("name") or ""
        if not ns.startswith("tenant-") or not name:
            return False
        if meta.get("deletionTimestamp"):
            self._reconcile_deletion(claim)
            return False

        status = claim.get("status") or {}
        if status.get("bucketReady") and status.get("bucketName"):
            return True

        annotations = dict(meta.get("annotations") or {})
        try:
            quota_gib = int(annotations.get("swirl-cloud.io/quota-gib") or DEFAULT_QUOTA_GIB)
        except ValueError:
            quota_gib = DEFAULT_QUOTA_GIB

        bucket_name = sanitize_bucket_name(ns, name)
        bucket_info = self.garage.ensure_bucket(bucket_name, quota_gib=quota_gib)
        key_info = self.garage.create_key(f"swirl-{bucket_name}")
        access_key = key_info["accessKeyId"]
        secret_key = key_info["secretAccessKey"]
        self.garage.allow_key(bucket_info["id"], access_key)

        labels = {
            "app.kubernetes.io/managed-by": "swirl-cosi-garage",
            "swirl-cloud.io/bucket-claim": name,
        }
        self._upsert_secret(
            ns,
            f"{name}-s3-credentials",
            {
                "AWS_ACCESS_KEY_ID": access_key,
                "AWS_SECRET_ACCESS_KEY": secret_key,
                "S3_BUCKET": bucket_name,
                "S3_ENDPOINT": self.s3_endpoint,
                "S3_REGION": self.s3_region,
            },
            labels,
        )
        self._bind_claim_and_bucket(ns, name, meta, claim, bucket_name, bucket_info, access_key, labels)
        return True

    def reconcile_once(self) -> dict:
        self.metrics["reconcile_runs"] += 1
        self.metrics["last_run_epoch"] = int(time.time())
        resp = self.k8s._request("GET", f"/apis/{COSI_GROUP}/{COSI_VERSION}/bucketclaims") or {}
        items = resp.get("items") or []
        ready = 0
        errors = 0
        for claim in items:
            try:
                if self.reconcile_claim(claim):
                    ready += 1
            except Exception as exc:  # noqa: BLE001
                errors += 1
                self.metrics["reconcile_errors"] += 1
                meta = claim.get("metadata") or {}
                sys.stderr.write(
                    f"[cosi-garage] error reconciling {meta.get('namespace')}/{meta.get('name')}: {exc}\n"
                )
                sys.stderr.flush()
        self.metrics["buckets_ready"] = ready
        return {"total": len(items), "ready": ready, "errors": errors}


class _CosiHealthHandler(http.server.BaseHTTPRequestHandler):
    _reconciler: CosiGarageReconciler = None  # type: ignore[assignment]

    def log_message(self, _fmt, *_args):
        return

    def _send_raw(self, code: int, content_type: str, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        if path == "/healthz":
            body = json.dumps({"status": "ok", **self._reconciler.metrics}).encode("utf-8")
            return self._send_raw(200, "application/json", body)
        if path == "/metrics":
            m = self._reconciler.metrics
            lines = [
                "# HELP swirl_cosi_buckets_ready Ready COSI buckets backed by Garage S3",
                "# TYPE swirl_cosi_buckets_ready gauge",
                f"swirl_cosi_buckets_ready {m['buckets_ready']}",
                "# HELP swirl_cosi_reconcile_runs_total Total COSI reconcile sweeps",
                "# TYPE swirl_cosi_reconcile_runs_total counter",
                f"swirl_cosi_reconcile_runs_total {m['reconcile_runs']}",
                "# HELP swirl_cosi_reconcile_errors_total Total COSI reconcile errors",
                "# TYPE swirl_cosi_reconcile_errors_total counter",
                f"swirl_cosi_reconcile_errors_total {m['reconcile_errors']}",
                "",
            ]
            return self._send_raw(200, "text/plain; version=0.0.4", "\n".join(lines).encode("utf-8"))
        self._send_raw(404, "application/json", b'{"error":"Not found"}')


def make_health_handler(reconciler: CosiGarageReconciler):
    return type("_Handler", (_CosiHealthHandler,), {"_reconciler": reconciler})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--garage-admin-url", default=os.environ.get("GARAGE_ADMIN_URL", "http://garage.infra.svc.cluster.local:3903"))
    parser.add_argument("--s3-endpoint", default=os.environ.get("GARAGE_S3_ENDPOINT", "http://garage.infra.svc.cluster.local:3900"))
    parser.add_argument("--s3-region", default=os.environ.get("GARAGE_S3_REGION", "eu-west-1"))
    parser.add_argument("--interval-seconds", type=int, default=10)
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8095)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()

    admin_token = os.environ.get("GARAGE_ADMIN_TOKEN", "").strip()
    if not admin_token:
        raise SystemExit("GARAGE_ADMIN_TOKEN environment variable is required")

    k8s = live_k8s_ops.LiveK8sClient()
    garage = GarageAdminClient(args.garage_admin_url, admin_token)
    reconciler = CosiGarageReconciler(k8s, garage, s3_endpoint=args.s3_endpoint, s3_region=args.s3_region)

    if args.once:
        print(json.dumps(reconciler.reconcile_once()))
        return

    stop = threading.Event()

    def _loop():
        while not stop.is_set():
            try:
                reconciler.reconcile_once()
            except Exception as exc:  # noqa: BLE001
                reconciler.metrics["reconcile_errors"] += 1
                sys.stderr.write(f"[cosi-garage] loop error: {exc}\n")
                sys.stderr.flush()
            stop.wait(max(2, args.interval_seconds))

    worker = threading.Thread(target=_loop, name="cosi-garage-reconcile", daemon=True)
    worker.start()

    srv = http.server.ThreadingHTTPServer((args.bind, args.port), make_health_handler(reconciler))

    def _stop(_sig, _frame):
        stop.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        srv.serve_forever()
    finally:
        stop.set()
        srv.server_close()


if __name__ == "__main__":
    main()
