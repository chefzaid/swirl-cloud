#!/usr/bin/env python3
"""Tests for multi-tenant S3 bucket policies, lifecycle rules & presigned URLs."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_buckets as bkt  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudBucketsTest(unittest.TestCase):
    def test_project_key_isolation_blocks_second_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            with cp.CloudControlPlane(
                Path(tmp) / "cp.sqlite",
                driver=cozystack_driver.InMemoryCozystackDriver(),
            ) as plane:
                t0 = datetime(2026, 8, 1, 10, 0, 0, tzinfo=timezone.utc)
                issued_a = bkt.create_bucket_access_key(
                    plane, org_id="acme", project_id="proj-a", bucket_name="acme-assets",
                    permissions="read-write", actor="alice", role="developer", now=t0,
                )
                issued_b = bkt.create_bucket_access_key(
                    plane, org_id="acme", project_id="proj-b", bucket_name="proj-b-data",
                    permissions="read-only", actor="bob", role="developer", now=t0,
                )

                ok = bkt.authorize_bucket_request(
                    plane,
                    access_key_id=issued_a["key"]["access_key_id"],
                    secret_access_key=issued_a["secret_access_key"],
                    org_id="acme", project_id="proj-a", bucket_name="acme-assets", action="write",
                )
                self.assertTrue(ok["authorized"])

                # Second project's key is strictly refused on proj-a's bucket
                with self.assertRaises(cp.AuthorizationError):
                    bkt.authorize_bucket_request(
                        plane,
                        access_key_id=issued_b["key"]["access_key_id"],
                        secret_access_key=issued_b["secret_access_key"],
                        org_id="acme", project_id="proj-a", bucket_name="acme-assets", action="read",
                    )

                # Read-only key cannot write to its own bucket
                with self.assertRaises(cp.AuthorizationError):
                    bkt.authorize_bucket_request(
                        plane,
                        access_key_id=issued_b["key"]["access_key_id"],
                        secret_access_key=issued_b["secret_access_key"],
                        org_id="acme", project_id="proj-b", bucket_name="proj-b-data", action="write",
                    )

    def test_bucket_policy_lifecycle_and_sigv4_presigned_url_verification(self):
        private_pol = bkt.compile_bucket_policy(org_id="acme", project_id="web", bucket_name="acme-private")
        self.assertEqual(len(private_pol["Statement"]), 2)
        self.assertEqual(private_pol["Statement"][0]["Sid"], "DenyInsecureTransport")

        pub_pol = bkt.compile_bucket_policy(
            org_id="acme", project_id="web", bucket_name="acme-public", public_read=True
        )
        self.assertEqual(pub_pol["Statement"][2]["Action"], ["s3:GetObject"])

        lc = bkt.compile_lifecycle_rules(
            [
                {"id": "expire-tmp", "prefix": "tmp/", "expiration_days": 30, "noncurrent_version_expiration_days": 7},
            ]
        )
        self.assertEqual(lc["Rules"][0]["Expiration"]["Days"], 30)
        self.assertEqual(lc["Rules"][0]["NoncurrentVersionExpiration"]["NoncurrentDays"], 7)

        t0 = datetime(2026, 8, 1, 12, 0, 0, tzinfo=timezone.utc)
        url = bkt.generate_presigned_url(
            endpoint="https://s3.eu-west-1.example.eu",
            bucket_name="acme-private",
            object_key="reports/2026-q2.pdf",
            access_key_id="SWIRLTESTKEY1234",
            secret_access_key="super-secret-signing-key",
            region="eu-west-1",
            method="GET",
            expires_seconds=900,
            now=t0,
        )
        self.assertTrue(
            bkt.verify_presigned_url(
                url, secret_access_key="super-secret-signing-key", method="GET",
                now=t0 + timedelta(seconds=300),
            )
        )
        # Wrong method or expired or tampered URL fails verification
        self.assertFalse(
            bkt.verify_presigned_url(
                url, secret_access_key="super-secret-signing-key", method="PUT",
                now=t0 + timedelta(seconds=300),
            )
        )
        self.assertFalse(
            bkt.verify_presigned_url(
                url, secret_access_key="super-secret-signing-key", method="GET",
                now=t0 + timedelta(seconds=901),
            )
        )
        self.assertFalse(
            bkt.verify_presigned_url(
                url.replace("2026-q2.pdf", "2026-q3.pdf"),
                secret_access_key="super-secret-signing-key", method="GET",
                now=t0 + timedelta(seconds=300),
            )
        )
        # Path traversal in object_key must be rejected and malformed X-Amz-Date returns False cleanly
        with self.assertRaises(bkt.CloudBucketError):
            bkt.generate_presigned_url(
                endpoint="https://s3.eu-west-1.example.eu",
                bucket_name="acme-private",
                object_key="../other-bucket/secret.txt",
                access_key_id="SWIRLTESTKEY1234",
                secret_access_key="super-secret-signing-key",
            )
        self.assertFalse(
            bkt.verify_presigned_url(
                url.replace("20260801T120000Z", "NOTADATE"),
                secret_access_key="super-secret-signing-key", method="GET",
                now=t0 + timedelta(seconds=300),
            )
        )
        # Duplicate query params and malformed query strings fail closed cleanly
        self.assertFalse(
            bkt.verify_presigned_url(
                url + "&X-Amz-Expires=999999",
                secret_access_key="super-secret-signing-key", method="GET",
                now=t0 + timedelta(seconds=300),
            )
        )
        self.assertFalse(
            bkt.verify_presigned_url(
                "https://s3.eu-west-1.example.eu/acme-private/obj?malformed",
                secret_access_key="super-secret-signing-key", method="GET",
                now=t0 + timedelta(seconds=300),
            )
        )

    def test_hardening_allowed_actions_bool_lifecycle_and_endpoint_validation(self):
        with self.assertRaises(bkt.CloudBucketError):
            bkt.validate_bucket_name("acme-assets\n")
        with self.assertRaises(bkt.CloudBucketError):
            bkt.compile_lifecycle_rules([{"id": "r1", "expiration_days": True}])
        with self.assertRaises(bkt.CloudBucketError):
            bkt.compile_lifecycle_rules([{"id": "r1", "expiration_days": 5, "abort_incomplete_multipart_days": True}])
        with self.assertRaises(bkt.CloudBucketError):
            bkt.generate_presigned_url(
                endpoint="https://user:pass@s3.eu-west-1.example.eu",
                bucket_name="acme-private",
                object_key="a.txt",
                access_key_id="SWIRLTESTKEY1234",
                secret_access_key="secret",
            )
        with self.assertRaises(bkt.CloudBucketError):
            bkt.compile_bucket_policy(
                org_id="acme", project_id="web", bucket_name="acme-private", public_read="false",  # type: ignore[arg-type]
            )
        with self.assertRaises(bkt.CloudBucketError):
            bkt.compile_bucket_policy(org_id="acme/evil", project_id="web", bucket_name="acme-private")
        with self.assertRaises(bkt.CloudBucketError):
            bkt.generate_presigned_url(
                endpoint="https://s3.eu-west-1.example.eu",
                bucket_name="acme-private",
                object_key="a.txt",
                access_key_id="BAD/KEY",
                secret_access_key="secret",
            )
        with tempfile.TemporaryDirectory() as tmp:
            with cp.CloudControlPlane(
                Path(tmp) / "cp.sqlite",
                driver=cozystack_driver.InMemoryCozystackDriver(),
            ) as plane:
                with self.assertRaises(cp.AuthorizationError):
                    bkt.create_bucket_access_key(
                        plane,
                        org_id="acme",
                        project_id="proj-a",
                        bucket_name="acme-assets",
                        actor="alice",
                        role="developer",
                        allowed_actions=frozenset({"resource.list"}),
                    )
                with self.assertRaises(cp.AuthorizationError):
                    bkt.list_bucket_access_keys(
                        plane,
                        org_id="acme",
                        project_id="proj-a",
                        actor="alice",
                        role="developer",
                        allowed_actions=frozenset({"billing.read"}),
                    )


if __name__ == "__main__":
    unittest.main()
