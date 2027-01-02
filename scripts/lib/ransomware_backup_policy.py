#!/usr/bin/env python3
"""Ransomware-resilient WORM / S3 Object-Lock backup policy generator & verifier (TODO §37/§46).

Generates append-only least-privilege backup writer policies and verifies that
off-site S3 backup targets enforce `COMPLIANCE`-mode Object Lock, versioning,
minimum retention (30d operational / 3650d French L123-22 legal archive), and
zero delete/bypass rights for cluster-held credentials.
"""

from __future__ import annotations

from fnmatch import fnmatch
import re

BUCKET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\Z")

FORBIDDEN_WRITER_ACTIONS = frozenset(
    {
        "s3:*",
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
        "s3:DeleteBucket",
        "s3:PutObjectRetention",
        "s3:PutObjectLegalHold",
        "s3:BypassGovernanceRetention",
        "s3:PutBucketObjectLockConfiguration",
        "s3:PutBucketVersioning",
    }
)

MIN_OPERATIONAL_RETENTION_DAYS = 30
MIN_LEGAL_ARCHIVE_RETENTION_DAYS = 3650  # 10 years (French Code de commerce art. L123-22)


class BackupResilienceError(ValueError):
    pass


def render_object_lock_config(*, retention_days: int = 35, legal_archive: bool = False) -> dict:
    """Render an S3 Object Lock COMPLIANCE-mode configuration."""
    if not isinstance(legal_archive, bool):
        raise BackupResilienceError("legal_archive must be a boolean")
    if isinstance(retention_days, bool):
        raise BackupResilienceError("retention_days must be an integer, not boolean")
    min_days = MIN_LEGAL_ARCHIVE_RETENTION_DAYS if legal_archive else MIN_OPERATIONAL_RETENTION_DAYS
    if int(retention_days) < min_days:
        raise BackupResilienceError(
            f"Retention {retention_days}d is below required minimum {min_days}d "
            f"({'legal archive' if legal_archive else 'operational'})"
        )
    return {
        "ObjectLockEnabled": "Enabled",
        "Versioning": "Enabled",
        "Rule": {
            "DefaultRetention": {
                "Mode": "COMPLIANCE",
                "Days": int(retention_days),
            }
        },
    }


def render_append_only_writer_policy(bucket_name: str, *, prefix: str = "") -> dict:
    """Render a least-privilege S3 policy allowing append/read while explicitly denying destruction."""
    if not isinstance(bucket_name, str) or any(ord(c) < 32 or ord(c) == 127 for c in bucket_name):
        raise BackupResilienceError(f"Invalid S3 bucket_name {bucket_name!r}")
    bkt = bucket_name.strip()
    if not BUCKET_NAME_RE.fullmatch(bkt) or ".." in bkt:
        raise BackupResilienceError(f"Invalid S3 bucket_name {bucket_name!r}")
    clean_prefix = str(prefix or "")
    if "*" in clean_prefix or ".." in clean_prefix or any(ord(c) < 32 or ord(c) == 127 for c in clean_prefix):
        raise BackupResilienceError(f"Invalid backup key prefix {prefix!r}")
    obj_arn = f"arn:aws:s3:::{bkt}/{clean_prefix.lstrip('/')}*" if clean_prefix else f"arn:aws:s3:::{bkt}/*"
    bkt_arn = f"arn:aws:s3:::{bkt}"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowAppendAndVerifyBackups",
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": [bkt_arn, obj_arn],
            },
            {
                "Sid": "DenyDestructiveAndLockBypassActions",
                "Effect": "Deny",
                "Action": sorted(FORBIDDEN_WRITER_ACTIONS - {"s3:*"}),
                "Resource": [bkt_arn, obj_arn],
            },
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Action": "s3:*",
                "Resource": [bkt_arn, obj_arn],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
        ],
    }


def _normalize_actions(raw) -> set[str]:
    if isinstance(raw, str):
        return {raw}
    return {str(a) for a in (raw or [])}


def _collect_writer_policy_sets(writer_iam_policy: dict, failures: list[str]) -> tuple[set[str], set[str], bool]:
    allowed_actions: set[str] = set()
    denied_actions: set[str] = set()
    tls_denied = False
    for stmt in writer_iam_policy.get("Statement") or []:
        effect = stmt.get("Effect")
        acts = _normalize_actions(stmt.get("Action"))
        cond = stmt.get("Condition") or {}
        if effect == "Allow":
            if stmt.get("NotAction"):
                failures.append("Writer policy must not use Allow with NotAction")
            allowed_actions.update(acts)
        elif effect == "Deny":
            sec_val = cond.get("Bool", {}).get("aws:SecureTransport")
            if sec_val in ("false", False) and any(a.lower() in ("s3:*", "*") for a in acts):
                tls_denied = True
            elif not cond:
                denied_actions.update(a.lower() for a in acts)
    return allowed_actions, denied_actions, tls_denied


def _audit_writer_iam_policy(writer_iam_policy: dict, failures: list[str]) -> None:
    allowed_actions, denied_actions, tls_denied = _collect_writer_policy_sets(writer_iam_policy, failures)

    forbidden_lower = {a.lower(): a for a in FORBIDDEN_WRITER_ACTIONS}
    dangerous_allowed_set: set[str] = set()
    for act in allowed_actions:
        al = act.lower()
        for fl, canonical in forbidden_lower.items():
            if al == fl or fnmatch(fl, al):
                dangerous_allowed_set.add(act if al != fl else canonical)
    dangerous_allowed = sorted(dangerous_allowed_set)
    if dangerous_allowed:
        failures.append(f"Writer policy allows destructive/wildcard actions: {', '.join(dangerous_allowed)}")

    required_denies = FORBIDDEN_WRITER_ACTIONS - {"s3:*"}
    missing_denies = sorted(
        a for a in required_denies if not any(fnmatch(a.lower(), d) for d in denied_actions)
    )
    if missing_denies:
        failures.append(f"Writer policy missing unconditional Deny for: {', '.join(missing_denies)}")

    if not tls_denied:
        failures.append("Writer policy must explicitly Deny insecure non-TLS transport")


def _parse_retention_days(retention: dict) -> int:
    raw_days = retention.get("Days")
    if isinstance(raw_days, bool):
        return 0
    try:
        return int(raw_days or 0)
    except (TypeError, ValueError):
        return 0


def verify_backup_target_resilience(
    bucket_config: dict,
    writer_iam_policy: dict,
    *,
    legal_archive: bool = False,
) -> dict:
    """Audit Object Lock config and writer IAM policy for ransomware immutability."""
    failures: list[str] = []

    if bucket_config.get("ObjectLockEnabled") != "Enabled":
        failures.append("S3 ObjectLockEnabled must be 'Enabled'")
    if bucket_config.get("Versioning") != "Enabled":
        failures.append("S3 bucket Versioning must be 'Enabled'")

    retention = (bucket_config.get("Rule") or {}).get("DefaultRetention") or {}
    mode = retention.get("Mode")
    days = _parse_retention_days(retention)
    if mode != "COMPLIANCE":
        failures.append(f"Object Lock Mode must be 'COMPLIANCE' (cannot be bypassed), got {mode!r}")

    if not isinstance(legal_archive, bool):
        raise BackupResilienceError("legal_archive must be a boolean")
    min_days = MIN_LEGAL_ARCHIVE_RETENTION_DAYS if legal_archive else MIN_OPERATIONAL_RETENTION_DAYS
    if days < min_days:
        failures.append(f"Retention {days}d is below required {min_days}d")

    _audit_writer_iam_policy(writer_iam_policy, failures)

    return {
        "passed": not failures,
        "legal_archive": legal_archive,
        "retention_days": days,
        "lock_mode": mode,
        "failures": failures,
    }
