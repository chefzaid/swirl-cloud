#!/usr/bin/env python3
"""Ed25519-signed offline commercial licence verifier with non-disruption guarantee (TODO §39).

Verifies signed offline licence documents with zero external phone-home. Expiry or
absence disables ONLY optional commercial add-on flags while strictly guaranteeing
that core platform services and running customer workloads are never stopped.
"""

from __future__ import annotations

import base64
from datetime import date
import json

from cloud_validation import canonical_json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

COMMERCIAL_FEATURES = frozenset(
    {
        "partner_whitelabel",
        "fleet_console",
        "dedicated_sla_24x7",
        "enterprise_support_desk",
    }
)


class OfflineLicenceError(ValueError):
    pass


def _canonical_bytes(payload: dict) -> bytes:
    return canonical_json(payload).encode("utf-8")


def sign_offline_licence(
    *,
    private_key: Ed25519PrivateKey,
    licence_id: str,
    customer: str,
    tier: str,
    features: list[str],
    issued_on: str,
    expires_on: str,
    max_nodes: int = 10,
) -> dict:
    """Create an Ed25519-signed offline licence envelope."""
    if not str(licence_id or "").strip() or not str(customer or "").strip() or not str(tier or "").strip():
        raise OfflineLicenceError("licence_id, customer, and tier are required")
    if isinstance(features, (str, bytes)) or not isinstance(features, (list, tuple, set)):
        raise OfflineLicenceError("features must be a list of commercial feature names")
    bad_features = sorted(set(features) - COMMERCIAL_FEATURES)
    if bad_features:
        raise OfflineLicenceError(f"Unknown commercial feature(s): {', '.join(bad_features)}")
    iss_d = date.fromisoformat(issued_on)
    exp_d = date.fromisoformat(expires_on)
    if exp_d <= iss_d:
        raise OfflineLicenceError("expires_on must be strictly after issued_on")
    if isinstance(max_nodes, bool) or int(max_nodes) < 1:
        raise OfflineLicenceError("max_nodes must be an integer >= 1")

    payload = {
        "schemaVersion": 1,
        "licenceId": licence_id.strip(),
        "customer": customer.strip(),
        "tier": tier,
        "features": sorted(set(features)),
        "issuedOn": iss_d.isoformat(),
        "expiresOn": exp_d.isoformat(),
        "maxNodes": int(max_nodes),
    }
    sig = private_key.sign(_canonical_bytes(payload))
    return {
        "payload": payload,
        "signature": base64.b64encode(sig).decode("ascii"),
        "algorithm": "Ed25519",
    }


def _community_fallback(status: str, reason: str) -> dict:
    return {
        "status": status,
        "reason": reason,
        "offline_verified": True,
        "core_platform_enabled": True,
        "running_workloads_affected": False,
        "enabled_commercial_features": [],
        "disabled_commercial_features": sorted(COMMERCIAL_FEATURES),
    }


def _verify_and_parse_licence_payload(
    envelope: dict | None,
    public_key: Ed25519PublicKey,
) -> tuple[dict | None, dict | None]:
    if not envelope:
        return None, _community_fallback("unlicensed", "No licence file present; community core active")

    payload = envelope.get("payload")
    sig_b64 = envelope.get("signature")
    if not isinstance(payload, dict) or not isinstance(sig_b64, str):
        return None, _community_fallback("invalid", "Malformed licence envelope")

    alg = envelope.get("algorithm")
    if alg is not None and alg != "Ed25519":
        return None, _community_fallback("invalid", f"Unsupported licence signature algorithm {alg!r}")

    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
        public_key.verify(sig_bytes, _canonical_bytes(payload))
    except (ValueError, InvalidSignature):
        return None, _community_fallback("invalid_signature", "Ed25519 signature verification failed")

    try:
        iss_date = date.fromisoformat(str(payload["issuedOn"]))
        exp_date = date.fromisoformat(str(payload["expiresOn"]))
        licence_id = str(payload["licenceId"]).strip()
        customer = str(payload["customer"]).strip()
        tier = str(payload["tier"]).strip()
        if not licence_id or not customer or not tier or exp_date <= iss_date:
            raise ValueError("invalid licence metadata")
    except (KeyError, ValueError, TypeError):
        return None, _community_fallback("invalid", "Signed licence payload has missing or malformed fields")

    return {
        "iss_date": iss_date,
        "exp_date": exp_date,
        "licence_id": licence_id,
        "customer": customer,
        "tier": tier,
        "raw_features": payload.get("features"),
    }, None


def evaluate_offline_licence(
    envelope: dict | None,
    *,
    public_key: Ed25519PublicKey,
    as_of: str,
) -> dict:
    """Verify an offline licence locally; NEVER stops core platform or running workloads."""
    check_date = date.fromisoformat(as_of)
    parsed, fallback = _verify_and_parse_licence_payload(envelope, public_key)
    if fallback is not None:
        return fallback

    if check_date < parsed["iss_date"]:
        return _community_fallback(
            "not_yet_valid",
            f"Commercial licence is not valid until {parsed['iss_date'].isoformat()}; running workloads untouched",
        )

    if check_date > parsed["exp_date"]:
        return _community_fallback(
            "expired",
            f"Commercial licence expired on {parsed['exp_date'].isoformat()}; running workloads untouched",
        )

    raw_features = parsed["raw_features"]
    if raw_features is not None and not isinstance(raw_features, list):
        return _community_fallback("invalid", "Signed licence features field must be a list")
    granted = sorted({str(f) for f in (raw_features or [])} & COMMERCIAL_FEATURES)
    days_remaining = (parsed["exp_date"] - check_date).days
    return {
        "status": "active",
        "reason": "Valid offline Ed25519 licence",
        "offline_verified": True,
        "licence_id": parsed["licence_id"],
        "customer": parsed["customer"],
        "tier": parsed["tier"],
        "days_remaining": days_remaining,
        "core_platform_enabled": True,
        "running_workloads_affected": False,
        "enabled_commercial_features": granted,
        "disabled_commercial_features": sorted(COMMERCIAL_FEATURES - set(granted)),
    }
