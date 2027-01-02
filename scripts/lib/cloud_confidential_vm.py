#!/usr/bin/env python3
"""AMD SEV-SNP Confidential VM KubeVirt renderer & ECDSA-P384 attestation gate (TODO §61)."""

from __future__ import annotations

import base64
import hmac

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

import cloud_validation as cv

_DNS_LABEL_RE = cv.DNS_LABEL_RE

DEFAULT_MIN_TCB = {
    "bootloader": 3,
    "tee": 0,
    "snp": 14,
    "microcode": 209,
}


class AttestationError(ValueError):
    """Raised when an AMD SEV-SNP attestation report fails signature or policy checks."""


def render_sev_snp_vm_manifest(
    *,
    org_id: str,
    project_id: str,
    name: str,
    vcpu: int = 4,
    memory_mib: int = 16384,
    disk_gib: int = 80,
    image: str = "ubuntu-24.04-lts-cvm",
    expected_measurement: str = "",
) -> dict:
    """Render a KubeVirt VirtualMachine configured for AMD SEV-SNP hardware memory encryption."""
    for field, val in (("org_id", org_id), ("project_id", project_id), ("name", name)):
        if not isinstance(val, str) or not _DNS_LABEL_RE.fullmatch(val):
            raise ValueError(f"Invalid {field} {val!r}: must be a DNS-1123 label")
    if (
        isinstance(vcpu, bool) or not isinstance(vcpu, int)
        or isinstance(memory_mib, bool) or not isinstance(memory_mib, int)
        or vcpu < 2 or memory_mib < 4096
    ):
        raise ValueError("Confidential VMs require at least 2 vCPU and 4096 MiB RAM")
    if isinstance(disk_gib, bool) or not isinstance(disk_gib, int) or disk_gib < 10:
        raise ValueError("Confidential VMs require disk_gib >= 10")
    ns = f"tenant-{org_id}-{project_id}"
    return {
        "apiVersion": "kubevirt.io/v1",
        "kind": "VirtualMachine",
        "metadata": {
            "name": name,
            "namespace": ns,
            "labels": {
                "swirl.cloud/org": org_id,
                "swirl.cloud/project": project_id,
                "swirl.cloud/confidential-vm": "amd-sev-snp",
            },
            "annotations": {
                "swirl.cloud/sev-snp-expected-measurement": expected_measurement,
            },
        },
        "spec": {
            "running": True,
            "template": {
                "metadata": {
                    "labels": {
                        "swirl.cloud/vm": name,
                        "swirl.cloud/confidential-vm": "amd-sev-snp",
                    }
                },
                "spec": {
                    "nodeSelector": {
                        "swirl.cloud/amd-sev-snp": "true",
                        "kubernetes.io/arch": "amd64",
                    },
                    "domain": {
                        "cpu": {"cores": int(vcpu), "dedicatedCpuPlacement": True},
                        "memory": {"guest": f"{int(memory_mib)}Mi"},
                        "launchSecurity": {
                            "sev": {
                                "policy": {
                                    "encryptedState": True,
                                    "noDebug": True,
                                }
                            }
                        },
                        "firmware": {
                            "bootloader": {"efi": {"secureBoot": False}},
                        },
                        "devices": {
                            "autoattachMemBalloon": False,
                            "disks": [
                                {"name": "rootdisk", "disk": {"bus": "virtio"}},
                            ],
                        },
                    },
                    "volumes": [
                        {
                            "name": "rootdisk",
                            "dataVolume": {"name": f"{name}-root-{int(disk_gib)}gi"},
                        }
                    ],
                },
            },
        },
    }


def canonical_report_bytes(report: dict) -> bytes:
    body = {k: v for k, v in report.items() if k != "signature_b64"}
    return cv.canonical_json(body).encode("utf-8")


def sign_attestation_report(report: dict, vcek_private_key: ec.EllipticCurvePrivateKey) -> dict:
    """Sign an AMD SEV-SNP attestation report with an ECDSA P-384 VCEK key (for testing/simulators)."""
    sig = vcek_private_key.sign(canonical_report_bytes(report), ec.ECDSA(hashes.SHA384()))
    signed = dict(report)
    signed["signature_b64"] = base64.b64encode(sig).decode("ascii")
    return signed


def _check_sev_snp_tcb_floor(report: dict, min_tcb: dict[str, int] | None, errors: list[str]) -> dict | None:
    tcb_floor = min_tcb if min_tcb is not None else DEFAULT_MIN_TCB
    reported_tcb = report.get("reported_tcb")
    if not isinstance(reported_tcb, dict):
        errors.append("Attestation report missing reported_tcb mapping")
        return reported_tcb
    for field, minimum in tcb_floor.items():
        raw_val = reported_tcb.get(field, -1)
        if isinstance(raw_val, bool) or not isinstance(raw_val, int):
            errors.append(f"Invalid TCB field {field}: {raw_val!r}")
        elif raw_val < minimum:
            errors.append(f"TCB rollback/below floor for {field}: {raw_val} < {minimum}")
    return reported_tcb


def _check_sev_snp_policy_and_tcb(
    report: dict,
    valid_measurements: set[str],
    expected_nonce: str,
    min_tcb: dict[str, int] | None,
) -> tuple[str, dict | None, list[str]]:
    errors: list[str] = []
    if report.get("platform") != "amd-sev-snp":
        errors.append(f"Unsupported confidential platform {report.get('platform')!r}")
    if report.get("policy_debug_allowed", True) is not False:
        errors.append("Guest debug mode is enabled (policy_debug_allowed must be false)")
    vmpl_raw = report.get("vmpl", -1)
    if isinstance(vmpl_raw, bool) or not isinstance(vmpl_raw, int) or vmpl_raw != 0:
        errors.append(f"Invalid VMPL {vmpl_raw!r}; expected integer 0")
    nonce_raw = report.get("report_data_nonce")
    if not isinstance(nonce_raw, str) or not hmac.compare_digest(nonce_raw, expected_nonce):
        errors.append("Challenge nonce mismatch (possible replay attack)")
    measurement = str(report.get("measurement_sha384", ""))
    if not measurement or measurement not in valid_measurements:
        errors.append(f"Unexpected guest launch measurement {measurement!r}")
    reported_tcb = _check_sev_snp_tcb_floor(report, min_tcb, errors)
    return measurement, reported_tcb, errors


def _validate_sev_snp_inputs(
    report: dict,
    vcek_public_key: ec.EllipticCurvePublicKey,
    allowed_measurements: set[str],
    expected_nonce: str,
) -> set[str]:
    if not isinstance(report, dict) or not report.get("signature_b64"):
        raise AttestationError("Attestation report missing VCEK signature")
    if not isinstance(expected_nonce, str) or not expected_nonce.strip():
        raise AttestationError("expected_nonce must be a non-empty challenge string")
    if isinstance(allowed_measurements, (str, bytes)) or not isinstance(allowed_measurements, (set, frozenset, list, tuple)):
        raise AttestationError("allowed_measurements must be a set or list of measurement digests")
    valid_measurements = {str(m) for m in allowed_measurements if str(m).strip()}
    if not valid_measurements:
        raise AttestationError("allowed_measurements must contain at least one non-empty measurement")
    if not isinstance(vcek_public_key.curve, ec.SECP384R1):
        raise AttestationError("AMD SEV-SNP VCEK public key must use NIST P-384 (SECP384R1)")
    return valid_measurements


def verify_sev_snp_attestation(
    report: dict,
    *,
    vcek_public_key: ec.EllipticCurvePublicKey,
    allowed_measurements: set[str],
    expected_nonce: str,
    min_tcb: dict[str, int] | None = None,
) -> dict:
    """Verify ECDSA-P384 VCEK signature, no-debug policy, measurement, TCB floor, and nonce."""
    valid_measurements = _validate_sev_snp_inputs(report, vcek_public_key, allowed_measurements, expected_nonce)

    try:
        sig = base64.b64decode(str(report["signature_b64"]).encode("ascii"), validate=True)
        vcek_public_key.verify(sig, canonical_report_bytes(report), ec.ECDSA(hashes.SHA384()))
    except (InvalidSignature, ValueError, TypeError):
        raise AttestationError("VCEK ECDSA-P384 signature verification failed") from None

    measurement, reported_tcb, errors = _check_sev_snp_policy_and_tcb(
        report, valid_measurements, expected_nonce, min_tcb,
    )
    if errors:
        raise AttestationError("; ".join(errors))

    return {
        "verified": True,
        "platform": "amd-sev-snp",
        "measurement_sha384": measurement,
        "reported_tcb": reported_tcb,
        "chip_id": report.get("chip_id"),
    }


def release_secret_if_attested(
    report: dict,
    *,
    vcek_public_key: ec.EllipticCurvePublicKey,
    allowed_measurements: set[str],
    expected_nonce: str,
    secret_payload: dict,
    min_tcb: dict[str, int] | None = None,
) -> dict:
    """Release customer secrets to a Confidential VM ONLY after attestation verification passes."""
    verification = verify_sev_snp_attestation(
        report,
        vcek_public_key=vcek_public_key,
        allowed_measurements=allowed_measurements,
        expected_nonce=expected_nonce,
        min_tcb=min_tcb,
    )
    return {
        "attestation": verification,
        "released": True,
        "secret": secret_payload,
    }
