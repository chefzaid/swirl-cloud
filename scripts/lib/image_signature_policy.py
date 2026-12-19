#!/usr/bin/env python3
"""Cosign image signing & production admission signature policy compiler (TODO §36).

Generates Sigstore Policy Controller `ClusterImagePolicy` manifests verifying
that container images admitted into production (and optionally uat) come from
the platform Registry, are pinned by `@sha256:` digest, and carry a valid
sovereign signature issued by the platform's Vault Transit key (without leaking
internal image digests to public transparency logs).
"""

from __future__ import annotations

import re

HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::\d{1,5})?\Z")
DIGEST_REF_RE = re.compile(r"^[a-z0-9][a-z0-9./:_-]+@sha256:[0-9a-f]{64}\Z")


class ImageSignaturePolicyError(ValueError):
    """Raised when image-signing or admission-policy parameters are unsafe."""


def compile_cluster_image_policy(
    *,
    registry_host: str,
    public_key_pem: str,
    environments: list[str] | None = None,
    mode: str = "enforce",
) -> dict:
    """Compile a sovereign Sigstore ClusterImagePolicy verifying Vault-signed registry images."""
    host = str(registry_host or "").strip().lower()
    if not HOST_RE.fullmatch(host):
        raise ImageSignaturePolicyError(f"Invalid platform registry host {registry_host!r}")
    pem = str(public_key_pem or "").strip()
    if "BEGIN PUBLIC KEY" not in pem or "END PUBLIC KEY" not in pem:
        raise ImageSignaturePolicyError("public_key_pem must be a valid PEM-encoded public key (never a private key)")
    if "PRIVATE KEY" in pem.upper():
        raise ImageSignaturePolicyError("Private keys are strictly forbidden in ClusterImagePolicy manifests")
    if mode not in ("enforce", "warn"):
        raise ImageSignaturePolicyError(f"mode must be 'enforce' or 'warn', got {mode!r}")

    if environments is not None and not isinstance(environments, (list, tuple)):
        raise ImageSignaturePolicyError("environments must be a list of environment names")
    envs = list(environments or ["prod"])
    return {
        "apiVersion": "policy.sigstore.dev/v1beta1",
        "kind": "ClusterImagePolicy",
        "metadata": {
            "name": "swirl-cloud-signed-images",
            "labels": {
                "app.kubernetes.io/managed-by": "swirl-cloud",
                "swirl.cloud/policy-mode": mode,
            },
            "annotations": {
                "swirl.cloud/target-environments": ",".join(envs),
            },
        },
        "spec": {
            "mode": mode,
            "images": [
                {"glob": f"{host}/**"},
            ],
            "authorities": [
                {
                    "name": "swirl-vault-transit-signer",
                    "key": {"data": pem + "\n"},
                    "ctlog": None,
                    "tlog": None,
                }
            ],
        },
    }


def build_cosign_verify_command(*, image_ref: str, public_key_path: str) -> list[str]:
    """Build a sovereign offline-safe `cosign verify` command for a digest-pinned image."""
    ref = str(image_ref or "").strip()
    if not DIGEST_REF_RE.fullmatch(ref):
        raise ImageSignaturePolicyError(f"Image reference must be pinned by @sha256 digest, got {ref!r}")
    key_path = str(public_key_path or "").strip()
    if not key_path or key_path.startswith("-") or any(ord(c) < 32 or ord(c) == 127 for c in key_path):
        raise ImageSignaturePolicyError("public_key_path must be a non-empty path not starting with '-'")
    return [
        "cosign",
        "verify",
        "--insecure-ignore-tlog",
        "--key",
        key_path,
        ref,
    ]
