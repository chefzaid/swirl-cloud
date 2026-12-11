#!/usr/bin/env python3
"""AMD SEV-SNP Confidential VM KubeVirt renderer & ECDSA-P384 attestation gate (TODO §61)."""

from __future__ import annotations

import base64
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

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
    if vcpu < 2 or memory_mib < 4096:
        raise ValueError("Confidential VMs require at least 2 vCPU and 4096 MiB RAM")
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
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_attestation_report(report: dict, vcek_private_key: ec.EllipticCurvePrivateKey) -> dict:
    """Sign an AMD SEV-SNP attestation report with an ECDSA P-384 VCEK key (for testing/simulators)."""
    sig = vcek_private_key.sign(canonical_report_bytes(report), ec.ECDSA(hashes.SHA384()))
    signed = dict(report)
    signed["signature_b64"] = base64.b64encode(sig).decode("ascii")
    return signed


def verify_sev_snp_attestation(
    report: dict,
    *,
    vcek_public_key: ec.EllipticCurvePublicKey,
    allowed_measurements: set[str],
    expected_nonce: str,
    min_tcb: dict[str, int] | None = None,
) -> dict:
    """Verify ECDSA-P384 VCEK signature, no-debug policy, measurement, TCB floor, and nonce."""
    if not isinstance(report, dict) or not report.get("signature_b64"):
        raise AttestationError("Attestation report missing VCEK signature")

    if not isinstance(vcek_public_key.curve, ec.SECP384R1):
        raise AttestationError("AMD SEV-SNP VCEK public key must use NIST P-384 (SECP384R1)")

    try:
        sig = base64.b64decode(str(report["signature_b64"]).encode("ascii"))
        vcek_public_key.verify(sig, canonical_report_bytes(report), ec.ECDSA(hashes.SHA384()))
    except (InvalidSignature, ValueError):
        raise AttestationError("VCEK ECDSA-P384 signature verification failed") from None

    errors: list[str] = []
    if report.get("platform") != "amd-sev-snp":
        errors.append(f"Unsupported confidential platform {report.get('platform')!r}")
    if report.get("policy_debug_allowed", True) is not False:
        errors.append("Guest debug mode is enabled (policy_debug_allowed must be false)")
    if int(report.get("vmpl", -1)) != 0:
        errors.append(f"Invalid VMPL {report.get('vmpl')!r}; expected 0")
    if report.get("report_data_nonce") != expected_nonce:
        errors.append("Challenge nonce mismatch (possible replay attack)")
    measurement = str(report.get("measurement_sha384", ""))
    if measurement not in allowed_measurements:
        errors.append(f"Unexpected guest launch measurement {measurement!r}")

    tcb_floor = min_tcb if min_tcb is not None else DEFAULT_MIN_TCB
    reported_tcb = report.get("reported_tcb") or {}
    for field, minimum in tcb_floor.items():
        actual = int(reported_tcb.get(field, -1))
        if actual < minimum:
            errors.append(f"TCB rollback/below floor for {field}: {actual} < {minimum}")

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
