#!/usr/bin/env python3
"""Multi-tenant object storage bucket policies, lifecycle rules & SigV4 presigned URLs (TODO §54).

Provides project-scoped S3 access keys (hashed at rest, strictly isolated per project),
TLS-enforcing S3 bucket policy compilation, validated lifecycle expiration/versioning
rules, and constant-time verified SigV4-style presigned URLs with 7-day max expiry.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import re
import secrets
import urllib.parse

import cloud_control_plane as cp
import cloud_validation as cv

BUCKET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\Z")
MAX_PRESIGN_SECONDS = 7 * 24 * 3600
MIN_PRESIGN_SECONDS = 60

BUCKET_KEY_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS bucket_access_keys (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    bucket_name TEXT NOT NULL,
    access_key_id TEXT NOT NULL UNIQUE,
    secret_hash TEXT NOT NULL,
    permissions TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);
"""


class CloudBucketError(cp.ControlPlaneError):
    pass


def ensure_bucket_key_schema(plane) -> None:
    plane.conn.executescript(BUCKET_KEY_SCHEMA_SQL)


def validate_bucket_name(bucket_name: str) -> str:
    if not isinstance(bucket_name, str) or not BUCKET_NAME_RE.fullmatch(bucket_name) or ".." in bucket_name:
        raise CloudBucketError(f"Invalid S3 bucket name {bucket_name!r}")
    return bucket_name


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def create_bucket_access_key(
    plane,
    *,
    org_id: str,
    project_id: str,
    bucket_name: str,
    permissions: str = "read-write",
    actor: str = "developer",
    role: str = "developer",
    allowed_actions: set[str] | frozenset[str] | None = None,
    now=None,
) -> dict:
    """Create a project-scoped S3 key pair; stores only SHA-256 hash of the secret key."""
    ensure_bucket_key_schema(plane)
    validate_bucket_name(bucket_name)
    if permissions not in ("read-only", "read-write"):
        raise CloudBucketError(f"Unsupported bucket permissions {permissions!r}")
    plane._check_not_suspended(org_id)
    plane._enforce(
        actor, role, "resource.create", org_id, project_id, now=now, allowed_actions=allowed_actions
    )

    key_row_id = cp.new_id("s3k")
    access_key_id = f"SWIRL{secrets.token_hex(8).upper()}"
    secret_access_key = secrets.token_urlsafe(32)
    ts = cp.iso(now)

    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO bucket_access_keys
               (id, org_id, project_id, bucket_name, access_key_id, secret_hash, permissions, created_at, revoked_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)""",
            (key_row_id, org_id, project_id, bucket_name, access_key_id, _hash_secret(secret_access_key), permissions, ts),
        )
        meta = {
            "id": key_row_id,
            "org_id": org_id,
            "project_id": project_id,
            "bucket_name": bucket_name,
            "access_key_id": access_key_id,
            "permissions": permissions,
            "created_at": ts,
        }
        plane._record_audit(
            actor, role, "bucket.key.create", org_id, project_id, key_row_id,
            None, meta, "allowed", f"S3 key issued for {bucket_name}", now,
        )
        plane.conn.execute("COMMIT")
        return {"key": meta, "secret_access_key": secret_access_key}
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def list_bucket_access_keys(
    plane,
    *,
    org_id: str,
    project_id: str,
    actor: str = "viewer",
    role: str = "viewer",
    allowed_actions: set[str] | frozenset[str] | None = None,
) -> list[dict]:
    """List project-scoped S3 access key metadata (never exposing secret hashes)."""
    ensure_bucket_key_schema(plane)
    plane._enforce(
        actor, role, "resource.list", org_id, project_id, allowed_actions=allowed_actions
    )
    rows = plane.conn.execute(
        """SELECT id, org_id, project_id, bucket_name, access_key_id, permissions, created_at, revoked_at
           FROM bucket_access_keys
           WHERE org_id=? AND project_id=?
           ORDER BY created_at DESC""",
        (org_id, project_id),
    ).fetchall()
    return [dict(r) for r in rows]


def revoke_bucket_access_key(
    plane,
    *,
    org_id: str,
    project_id: str,
    key_id: str,
    actor: str = "developer",
    role: str = "developer",
    allowed_actions: set[str] | frozenset[str] | None = None,
    now=None,
) -> dict:
    """Revoke a project-scoped S3 access key and record an audit event."""
    ensure_bucket_key_schema(plane)
    plane._enforce(
        actor, role, "resource.delete", org_id, project_id, now=now, allowed_actions=allowed_actions
    )
    row = plane.conn.execute(
        """SELECT id, org_id, project_id, bucket_name, access_key_id, permissions, created_at, revoked_at
           FROM bucket_access_keys
           WHERE id=? AND org_id=? AND project_id=?""",
        (key_id, org_id, project_id),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"S3 access key {key_id!r} not found in {org_id}/{project_id}")
    ts = cp.iso(now)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            "UPDATE bucket_access_keys SET revoked_at=? WHERE id=? AND org_id=? AND project_id=?",
            (ts, key_id, org_id, project_id),
        )
        updated = dict(plane.conn.execute(
            """SELECT id, org_id, project_id, bucket_name, access_key_id, permissions, created_at, revoked_at
               FROM bucket_access_keys WHERE id=?""",
            (key_id,),
        ).fetchone())
        plane._record_audit(
            actor, role, "bucket.key.revoke", org_id, project_id, key_id,
            dict(row), updated, "allowed", f"S3 key revoked for {updated['bucket_name']}", now,
        )
        plane.conn.execute("COMMIT")
        return updated
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def authorize_bucket_request(
    plane,
    *,
    access_key_id: str,
    secret_access_key: str,
    org_id: str,
    project_id: str,
    bucket_name: str,
    action: str = "read",
) -> dict:
    """Verify project-scoped S3 credentials and strictly refuse cross-project access."""
    ensure_bucket_key_schema(plane)
    row = plane.conn.execute(
        "SELECT * FROM bucket_access_keys WHERE access_key_id=?",
        (access_key_id,),
    ).fetchone()
    if row is None or row["revoked_at"] is not None:
        raise cp.AuthorizationError("Unknown or revoked S3 access key")
    if not hmac.compare_digest(row["secret_hash"], _hash_secret(secret_access_key)):
        raise cp.AuthorizationError("Invalid S3 secret key")
    if row["org_id"] != org_id or row["project_id"] != project_id or row["bucket_name"] != bucket_name:
        raise cp.AuthorizationError(
            f"S3 access key {access_key_id} is not authorized for {org_id}/{project_id}/{bucket_name}"
        )
    if action not in ("read", "write"):
        raise CloudBucketError(f"Unsupported S3 bucket action {action!r}; expected 'read' or 'write'")
    if action == "write" and row["permissions"] != "read-write":
        raise cp.AuthorizationError("Read-only S3 access key cannot write objects")
    return {
        "authorized": True,
        "access_key_id": access_key_id,
        "org_id": org_id,
        "project_id": project_id,
        "bucket_name": bucket_name,
        "action": action,
    }


def compile_bucket_policy(
    *,
    org_id: str,
    project_id: str,
    bucket_name: str,
    public_read: bool = False,
) -> dict:
    """Compile a TLS-only, project-isolated S3 bucket policy document."""
    cv.validate_slug(org_id, "org_id", error_cls=CloudBucketError)
    cv.validate_slug(project_id, "project_id", error_cls=CloudBucketError)
    validate_bucket_name(bucket_name)
    if not isinstance(public_read, bool):
        raise CloudBucketError("public_read must be a boolean")
    bucket_arn = f"arn:aws:s3:::{bucket_name}"
    object_arn = f"arn:aws:s3:::{bucket_name}/*"
    principal_arn = f"arn:swirl:iam::{org_id}:project/{project_id}/*"

    statements = [
        {
            "Sid": "DenyInsecureTransport",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": [bucket_arn, object_arn],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        },
        {
            "Sid": "AllowProjectOwnerAccess",
            "Effect": "Allow",
            "Principal": {"AWS": principal_arn},
            "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"],
            "Resource": [bucket_arn, object_arn],
        },
    ]
    if public_read:
        statements.append(
            {
                "Sid": "AllowExplicitPublicReadObjectsOnly",
                "Effect": "Allow",
                "Principal": "*",
                "Action": ["s3:GetObject"],
                "Resource": [object_arn],
            }
        )

    return {
        "Version": "2012-10-17",
        "Statement": statements,
    }


def _require_lifecycle_int(value, field_name: str, *, minimum: int, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CloudBucketError(f"{field_name} must be an integer, got {value!r}")
    if value < minimum or (maximum is not None and value > maximum):
        bound = f"between {minimum} and {maximum}" if maximum is not None else f">= {minimum}"
        raise CloudBucketError(f"{field_name} must be {bound}")
    return value


def compile_lifecycle_rules(rules: list[dict]) -> dict:
    """Validate and compile S3 lifecycle configuration rules."""
    if not isinstance(rules, list) or not rules:
        raise CloudBucketError("At least one lifecycle rule is required")
    seen_ids: set[str] = set()
    compiled = []
    for raw in rules:
        if not isinstance(raw, dict):
            raise CloudBucketError("Each lifecycle rule must be a JSON object")
        rid = str(raw.get("id", "")).strip()
        if not rid or rid in seen_ids:
            raise CloudBucketError(f"Duplicate or missing lifecycle rule id {rid!r}")
        seen_ids.add(rid)
        prefix = str(raw.get("prefix", ""))
        expire_days = raw.get("expiration_days")
        noncurrent_days = raw.get("noncurrent_version_expiration_days")
        abort_days = _require_lifecycle_int(
            raw.get("abort_incomplete_multipart_days", 7),
            "abort_incomplete_multipart_days",
            minimum=1,
            maximum=30,
        )
        if expire_days is None and noncurrent_days is None:
            raise CloudBucketError(f"Lifecycle rule {rid!r} must define expiration_days or noncurrent_version_expiration_days")
        entry: dict = {
            "ID": rid,
            "Status": "Enabled",
            "Filter": {"Prefix": prefix},
            "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": abort_days},
        }
        if expire_days is not None:
            entry["Expiration"] = {
                "Days": _require_lifecycle_int(expire_days, "expiration_days", minimum=1),
            }
        if noncurrent_days is not None:
            entry["NoncurrentVersionExpiration"] = {
                "NoncurrentDays": _require_lifecycle_int(
                    noncurrent_days, "noncurrent_version_expiration_days", minimum=1
                ),
            }
        compiled.append(entry)
    return {"Rules": compiled}


def _sign_presign(
    *,
    secret_access_key: str,
    date_stamp: str,
    region: str,
    canonical_request: str,
) -> str:
    k_date = hmac.new(f"AWS4{secret_access_key}".encode("utf-8"), date_stamp.encode("utf-8"), hashlib.sha256).digest()
    k_region = hmac.new(k_date, region.encode("utf-8"), hashlib.sha256).digest()
    k_service = hmac.new(k_region, b"s3", hashlib.sha256).digest()
    k_signing = hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()
    return hmac.new(k_signing, canonical_request.encode("utf-8"), hashlib.sha256).hexdigest()


def _validate_sigv4_token(value: str, label: str) -> None:
    if (
        not isinstance(value, str)
        or not value.strip()
        or "/" in value
        or any(ch.isspace() or ord(ch) < 32 for ch in value)
    ):
        raise CloudBucketError(f"Invalid S3 {label} {value!r}")


def _validate_presign_inputs(
    endpoint: str,
    bucket_name: str,
    object_key: str,
    access_key_id: str,
    region: str,
    method: str,
    expires_seconds: int,
) -> tuple[str, urllib.parse.ParseResult, str]:
    validate_bucket_name(bucket_name)
    if method not in ("GET", "PUT"):
        raise CloudBucketError(f"Presigned URL method must be GET or PUT, got {method!r}")
    if (
        isinstance(expires_seconds, bool)
        or not isinstance(expires_seconds, int)
        or not (MIN_PRESIGN_SECONDS <= expires_seconds <= MAX_PRESIGN_SECONDS)
    ):
        raise CloudBucketError(f"expires_seconds must be in {MIN_PRESIGN_SECONDS}..{MAX_PRESIGN_SECONDS}")
    if (
        not isinstance(endpoint, str)
        or not endpoint.startswith("https://")
        or any(ch.isspace() or ord(ch) < 32 for ch in endpoint)
    ):
        raise CloudBucketError("Presigned URLs require a clean https:// endpoint without whitespace or control chars")
    clean_ep = endpoint.rstrip("/")
    parsed_ep = urllib.parse.urlparse(clean_ep)
    if (
        parsed_ep.scheme != "https"
        or not parsed_ep.hostname
        or parsed_ep.username is not None
        or parsed_ep.password is not None
        or parsed_ep.query
        or parsed_ep.fragment
    ):
        raise CloudBucketError(f"Invalid presigned URL endpoint {endpoint!r}")
    _validate_sigv4_token(access_key_id, "access_key_id")
    _validate_sigv4_token(region, "region")
    clean_key = str(object_key or "").lstrip("/")
    if (
        not clean_key
        or any(seg == ".." for seg in clean_key.split("/"))
        or any(ord(ch) < 32 for ch in clean_key)
    ):
        raise CloudBucketError(f"Invalid S3 object_key {object_key!r}: must be non-empty without '..' segments or control chars")
    return clean_ep, parsed_ep, clean_key


def generate_presigned_url(
    *,
    endpoint: str,
    bucket_name: str,
    object_key: str,
    access_key_id: str,
    secret_access_key: str,
    region: str = "eu-west-1",
    method: str = "GET",
    expires_seconds: int = 900,
    now: datetime | None = None,
) -> str:
    """Generate an AWS SigV4-style HMAC-SHA256 presigned S3 URL (max 7 days)."""
    clean_ep, parsed_ep, clean_key = _validate_presign_inputs(
        endpoint, bucket_name, object_key, access_key_id, region, method, expires_seconds
    )
    ts = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    amz_date = ts.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = ts.strftime("%Y%m%d")
    credential = f"{access_key_id}/{date_stamp}/{region}/s3/aws4_request"
    params = {
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": credential,
        "X-Amz-Date": amz_date,
        "X-Amz-Expires": str(int(expires_seconds)),
        "X-Amz-SignedHeaders": "host",
    }
    canonical_qs = urllib.parse.urlencode(sorted(params.items()))
    canonical_uri = f"/{bucket_name}/{urllib.parse.quote(clean_key, safe='/')}"
    canonical_req = f"{method}\n{canonical_uri}\n{canonical_qs}\nhost:{parsed_ep.netloc}\n\nhost\nUNSIGNED-PAYLOAD"
    sig = _sign_presign(
        secret_access_key=secret_access_key,
        date_stamp=date_stamp,
        region=region,
        canonical_request=canonical_req,
    )
    return f"{clean_ep}{canonical_uri}?{canonical_qs}&X-Amz-Signature={sig}"


def _parse_presigned_params(url: str) -> tuple[urllib.parse.ParseResult, dict[str, list[str]], str, str, str, datetime, int] | None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        return None
    try:
        qs = urllib.parse.parse_qs(parsed.query, strict_parsing=True)
        if any(len(vals) != 1 for vals in qs.values()):
            return None
        sig = qs["X-Amz-Signature"][0]
        parts = qs["X-Amz-Credential"][0].split("/")
        issued_at = datetime.strptime(qs["X-Amz-Date"][0], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        expires = int(qs["X-Amz-Expires"][0])
    except (KeyError, IndexError, ValueError):
        return None
    if len(parts) != 5 or not (MIN_PRESIGN_SECONDS <= expires <= MAX_PRESIGN_SECONDS):
        return None
    return parsed, qs, sig, parts[1], parts[2], issued_at, expires


def verify_presigned_url(
    url: str,
    *,
    secret_access_key: str,
    method: str = "GET",
    now: datetime | None = None,
) -> bool:
    """Verify SigV4-style presigned URL signature and expiry in constant time."""
    parsed_params = _parse_presigned_params(url)
    if parsed_params is None:
        return False
    parsed, qs, sig, date_stamp, region, issued_at, expires = parsed_params
    check_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if (check_now - issued_at).total_seconds() > expires or check_now < issued_at:
        return False

    unsigned_params = {k: v[0] for k, v in qs.items() if k != "X-Amz-Signature"}
    canonical_qs = urllib.parse.urlencode(sorted(unsigned_params.items()))
    canonical_req = f"{method}\n{parsed.path}\n{canonical_qs}\nhost:{parsed.netloc}\n\nhost\nUNSIGNED-PAYLOAD"
    expected_sig = _sign_presign(
        secret_access_key=secret_access_key,
        date_stamp=date_stamp,
        region=region,
        canonical_request=canonical_req,
    )
    return hmac.compare_digest(sig, expected_sig)
