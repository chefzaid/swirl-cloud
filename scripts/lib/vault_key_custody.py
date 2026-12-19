#!/usr/bin/env python3
"""Vault key custody hardening, off-host unseal config, and dedicated evidence-signer policy (TODO §63).

Separates Vault's keys from its lock so a copy of the control-plane disk plus a
nightly backup archive cannot unseal or administer Vault:
  - Enforces Shamir multi-share (>= 2-of-3) or external EU KMS/Transit auto-unseal
  - Verifies the permanent bootstrap root token is revoked and absent from disk/archives
  - Renders a dedicated non-exportable Ed25519 Transit key + least-privilege HCL
    policy for signing compliance evidence packs without using the root token
  - Verifies internal TLS is enabled on Vault's listener (ADR 0056)
"""

from __future__ import annotations

import re

import cloud_validation as cv

HCL_UNSAFE_RE = re.compile(r'["\\\x00-\x1f\x7f]')
SAFE_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}\Z")
SAFE_MOUNT_RE = re.compile(r"^[A-Za-z0-9._/-]{1,80}\Z")
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")

EVIDENCE_SIGNER_KEY = "swirl-evidence-signer"
EVIDENCE_SIGNER_POLICY_NAME = "swirl-evidence-signer"
EVIDENCE_SIGNER_ROLE_NAME = "swirl-evidence-signer"

FORBIDDEN_ON_DISK_PATTERNS = (
    "vault-unseal-key",
    "vault-bootstrap-token",
    "vault-root-token",
    "root_token",
    "unseal_keys",
)


class VaultCustodyError(ValueError):
    """Raised when Vault unseal or custody configuration is unsafe."""


def validate_shamir_params(*, key_shares: int, key_threshold: int) -> dict:
    """Validate product-hardened Shamir unseal parameters (forbids single-key 1-of-1)."""
    if isinstance(key_shares, bool) or isinstance(key_threshold, bool):
        raise VaultCustodyError("key_shares and key_threshold must be integers, not bool")
    shares = int(key_shares)
    threshold = int(key_threshold)
    if shares < 3:
        raise VaultCustodyError(f"Hardened Shamir unseal requires key_shares >= 3, got {shares}")
    if threshold < 2 or threshold > shares:
        raise VaultCustodyError(
            f"Hardened Shamir unseal requires 2 <= key_threshold ({threshold}) <= key_shares ({shares})"
        )
    return {
        "mode": "shamir",
        "key_shares": shares,
        "key_threshold": threshold,
        "init_command": [
            "vault",
            "operator",
            "init",
            f"-key-shares={shares}",
            f"-key-threshold={threshold}",
            "-format=json",
        ],
    }


def _check_hcl_safe(value: str, label: str) -> str:
    clean = str(value or "").strip()
    if not clean or HCL_UNSAFE_RE.search(clean) or "${" in clean or "%{" in clean:
        raise VaultCustodyError(f"Invalid {label} {value!r}: quotes, backslashes, HCL interpolations, and control characters are forbidden")
    return clean


def render_transit_autounseal_hcl(
    *,
    kms_address: str,
    key_name: str = "swirl-vault-autounseal",
    mount_path: str = "transit/",
    ca_cert_path: str = "/vault/tls/kms-ca.crt",
) -> str:
    """Render an external EU Vault/OpenBao Transit auto-unseal stanza enforcing strict HTTPS."""
    addr = _check_hcl_safe(kms_address, "kms_address")
    cv.validate_https_url_no_ssrf(addr, label="Auto-unseal kms_address", error_cls=VaultCustodyError)
    if not isinstance(key_name, str) or not SAFE_KEY_NAME_RE.fullmatch(key_name):
        raise VaultCustodyError(f"Invalid auto-unseal key_name {key_name!r}")
    mount = _check_hcl_safe(mount_path, "mount_path")
    if not SAFE_MOUNT_RE.fullmatch(mount) or ".." in mount:
        raise VaultCustodyError(f"Invalid auto-unseal mount_path {mount_path!r}")
    if not mount.endswith("/"):
        mount = mount + "/"
    ca_path = _check_hcl_safe(ca_cert_path, "ca_cert_path")
    if ".." in ca_path or not ca_path.startswith("/"):
        raise VaultCustodyError(f"Invalid auto-unseal ca_cert_path {ca_cert_path!r}")
    return (
        'seal "transit" {\n'
        f'  address         = "{addr.rstrip("/")}"\n'
        f'  key_name        = "{key_name}"\n'
        f'  mount_path      = "{mount}"\n'
        f'  tls_ca_cert     = "{ca_path}"\n'
        '  tls_skip_verify = "false"\n'
        '}\n'
    )


def render_evidence_signer_bundle(
    *,
    key_name: str = EVIDENCE_SIGNER_KEY,
    service_account: str = "compliance-evidence-signer",
    namespace: str = "infra",
) -> dict:
    """Render the dedicated non-exportable Transit key, least-privilege HCL policy, and K8s auth role."""
    if not isinstance(key_name, str) or not SAFE_KEY_NAME_RE.fullmatch(key_name):
        raise VaultCustodyError(f"Invalid evidence signer key_name {key_name!r}")
    if not isinstance(service_account, str) or not DNS_LABEL_RE.fullmatch(service_account):
        raise VaultCustodyError(f"Invalid evidence signer service_account {service_account!r}")
    if not isinstance(namespace, str) or not DNS_LABEL_RE.fullmatch(namespace):
        raise VaultCustodyError(f"Invalid evidence signer namespace {namespace!r}")
    policy_hcl = (
        f'# Dedicated compliance evidence signer (TODO §63): signs packs without root token.\n'
        f'path "transit/sign/{key_name}" {{\n'
        '  capabilities = ["update"]\n'
        '}\n'
        f'path "transit/verify/{key_name}" {{\n'
        '  capabilities = ["update"]\n'
        '}\n'
        f'path "transit/keys/{key_name}" {{\n'
        '  capabilities = ["read"]\n'
        '}\n'
    )
    return {
        "key_name": key_name,
        "key_create_payload": {
            "type": "ed25519",
            "exportable": False,
            "allow_plaintext_backup": False,
        },
        "key_config_payload": {
            "deletion_allowed": False,
            "min_decryption_version": 1,
        },
        "policy_name": EVIDENCE_SIGNER_POLICY_NAME,
        "policy_hcl": policy_hcl,
        "k8s_auth_role_name": EVIDENCE_SIGNER_ROLE_NAME,
        "k8s_auth_role_payload": {
            "bound_service_account_names": [service_account],
            "bound_service_account_namespaces": [namespace],
            "audience": "vault",
            "token_policies": [EVIDENCE_SIGNER_POLICY_NAME],
            "token_ttl": "15m",
            "token_max_ttl": "1h",
        },
    }


def _find_forbidden_paths(paths: list[str] | None, label: str = "paths") -> list[str]:
    if paths is None:
        return []
    if isinstance(paths, (str, bytes)) or not isinstance(paths, (list, tuple, set)):
        raise VaultCustodyError(f"{label} must be a list of file paths")
    found = []
    for p in paths:
        low = str(p).lower()
        if any(tok in low for tok in FORBIDDEN_ON_DISK_PATTERNS):
            found.append(str(p))
    return sorted(found)


def _safe_int(value: object, default: int) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def audit_vault_custody(state: dict) -> dict:
    """Audit Vault key custody against the five invariants of TODO §63.

    Returns `disk_and_archive_cannot_open_vault = True` only when:
      1. Unseal keys are off-host (Shamir threshold >= 2 or external auto-unseal) and no key files sit on disk
      2. Nightly backup archives contain zero unseal keys or root tokens
      3. The permanent bootstrap root token has been revoked
      4. Evidence packs are signed by the dedicated Transit signer (not root token)
      5. Vault serves internal TLS on its cluster listener
    """
    seal_type = str(state.get("seal_type") or "shamir").strip().lower()
    key_threshold = _safe_int(state.get("key_threshold"), 1)
    key_shares = _safe_int(state.get("key_shares"), 1)
    disk_leaks = _find_forbidden_paths(state.get("host_secret_files"), "host_secret_files")
    archive_leaks = _find_forbidden_paths(state.get("archive_entries"), "archive_entries")
    root_revoked = state.get("root_token_revoked") is True
    signer_mode = str(state.get("evidence_signer_mode") or "root-token").strip().lower()
    listener_tls = state.get("listener_tls_enabled") is True

    checks = {
        "unseal_keys_off_host": (
            (
                seal_type in ("transit", "awskms", "gcpckms", "azurekeyvault", "pkcs11", "ocikms")
                or (key_shares >= 3 and 2 <= key_threshold <= key_shares)
            )
            and len(disk_leaks) == 0
        ),
        "archive_free_of_vault_keys": len(archive_leaks) == 0,
        "root_token_revoked": root_revoked and len(disk_leaks) == 0,
        "dedicated_evidence_signer": signer_mode == "dedicated-transit-key",
        "listener_tls_enabled": listener_tls,
    }
    findings = []
    if not checks["unseal_keys_off_host"]:
        findings.append(
            f"Unseal material is not separated from host (seal={seal_type}, {key_threshold}-of-{key_shares}, disk_leaks={disk_leaks})"
        )
    if not checks["archive_free_of_vault_keys"]:
        findings.append(f"Backup archive contains Vault key/root material: {archive_leaks}")
    if not checks["root_token_revoked"]:
        findings.append("Permanent bootstrap root token is still active or stored on disk")
    if not checks["dedicated_evidence_signer"]:
        findings.append(f"Compliance evidence signing uses {signer_mode!r} instead of 'dedicated-transit-key'")
    if not checks["listener_tls_enabled"]:
        findings.append("Vault cluster listener is serving plain HTTP without internal TLS (ADR 0056)")

    # Core Done-when invariant: disk + archive copy alone cannot unseal or open Vault
    cannot_open = (
        checks["unseal_keys_off_host"]
        and checks["archive_free_of_vault_keys"]
        and checks["root_token_revoked"]
    )
    return {
        "seal_type": seal_type,
        "key_shares": key_shares,
        "key_threshold": key_threshold,
        "checks": checks,
        "disk_leaks": disk_leaks,
        "archive_leaks": archive_leaks,
        "disk_and_archive_cannot_open_vault": cannot_open,
        "fully_hardened": all(checks.values()),
        "findings": findings,
    }
