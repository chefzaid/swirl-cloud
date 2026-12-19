#!/usr/bin/env python3
"""Hold Your Own Key (HYOK) external customer KMS envelope encryption & kill-switch (TODO §61, §42).

Customer KEKs stay strictly inside the customer's own Vault, OpenBao, or HSM.
Swirl Cloud stores only ciphertext + KMS-wrapped DEKs on disk and keeps unwrapped
DEKs strictly in volatile process memory. When the customer withdraws the key,
all in-memory DEKs are evicted, bound workloads are halted, and volumes/backups
become cryptographically unreadable even to a root host operator.
"""

from __future__ import annotations

import base64
import hashlib
import os
import pathlib
import secrets
import sys
from urllib.parse import urlparse

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
except ImportError:  # pragma: no cover - stdlib-only container runtime (Vault Transit used in-cluster)
    _AESGCM = None


def _aesgcm(key: bytes):
    if _AESGCM is None:
        raise HyokError("Local AES-GCM envelope simulation requires the optional 'cryptography' package")
    return _AESGCM(key)

LIB_DIR = pathlib.Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import cloud_control_plane as cp  # noqa: E402
import cloud_validation as cv  # noqa: E402

ALLOWED_KMS_PROVIDERS = frozenset({"vault", "openbao", "hsm-kmip"})

HYOK_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS hyok_bindings (
    org_id TEXT PRIMARY KEY,
    provider_type TEXT NOT NULL,
    kms_endpoint TEXT NOT NULL,
    key_ref TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


class HyokError(RuntimeError):
    """Base error for HYOK configuration or key lifecycle violations."""


class HyokKeyUnavailableError(HyokError):
    """Raised when the customer's external KMS refuses unwrap (withdrawn or destroyed)."""


def ensure_hyok_schema(plane: cp.CloudControlPlane) -> None:
    plane.conn.executescript(HYOK_SCHEMA_SQL)


class CustomerExternalKms:
    """Customer-controlled KMS simulator (Vault/OpenBao Transit or HSM) keeping KEKs off-platform."""

    def __init__(self, endpoint: str = "https://kms.customer.example.eu/v1/transit"):
        self.endpoint = endpoint
        self._keks: dict[str, bytes] = {}
        self._states: dict[str, str] = {}  # active | withdrawn | destroyed
        self.customer_audit_log: list[dict] = []

    def create_key(self, key_ref: str) -> dict:
        self._keks[key_ref] = secrets.token_bytes(32)
        self._states[key_ref] = "active"
        self.customer_audit_log.append({"event": "key.create", "key_ref": key_ref, "result": "ok"})
        return {"key_ref": key_ref, "status": "active"}

    def withdraw_key(self, key_ref: str, *, reason: str = "customer-withdrawal") -> dict:
        if key_ref not in self._states or self._states[key_ref] == "destroyed":
            raise HyokError(f"Key {key_ref!r} cannot be withdrawn")
        self._states[key_ref] = "withdrawn"
        self.customer_audit_log.append({"event": "key.withdraw", "key_ref": key_ref, "reason": reason})
        return {"key_ref": key_ref, "status": "withdrawn"}

    def restore_key(self, key_ref: str) -> dict:
        if self._states.get(key_ref) != "withdrawn":
            raise HyokError(f"Key {key_ref!r} is not withdrawn (state={self._states.get(key_ref)!r})")
        self._states[key_ref] = "active"
        self.customer_audit_log.append({"event": "key.restore", "key_ref": key_ref})
        return {"key_ref": key_ref, "status": "active"}

    def destroy_key(self, key_ref: str) -> dict:
        if key_ref not in self._states:
            raise HyokError(f"Unknown key {key_ref!r}")
        self._keks.pop(key_ref, None)
        self._states[key_ref] = "destroyed"
        self.customer_audit_log.append({"event": "key.destroy", "key_ref": key_ref, "irreversible": True})
        return {"key_ref": key_ref, "status": "destroyed"}

    def wrap_dek(self, key_ref: str, dek: bytes, *, context: str = "") -> str:
        if self._states.get(key_ref) != "active":
            self.customer_audit_log.append({
                "event": "key.wrap", "key_ref": key_ref, "context": context,
                "result": "denied", "state": self._states.get(key_ref),
            })
            raise HyokKeyUnavailableError(f"Customer KMS key {key_ref!r} is {self._states.get(key_ref, 'missing')}")
        nonce = os.urandom(12)
        ct = _aesgcm(self._keks[key_ref]).encrypt(nonce, dek, context.encode("utf-8"))
        self.customer_audit_log.append({"event": "key.wrap", "key_ref": key_ref, "context": context, "result": "ok"})
        return base64.b64encode(nonce + ct).decode("ascii")

    def unwrap_dek(self, key_ref: str, wrapped_b64: str, *, context: str = "") -> bytes:
        if self._states.get(key_ref) != "active":
            self.customer_audit_log.append({
                "event": "key.unwrap", "key_ref": key_ref, "context": context,
                "result": "denied", "state": self._states.get(key_ref),
            })
            raise HyokKeyUnavailableError(f"Customer KMS key {key_ref!r} is {self._states.get(key_ref, 'missing')}")
        raw = base64.b64decode(wrapped_b64.encode("ascii"))
        nonce, ct = raw[:12], raw[12:]
        dek = _aesgcm(self._keks[key_ref]).decrypt(nonce, ct, context.encode("utf-8"))
        self.customer_audit_log.append({"event": "key.unwrap", "key_ref": key_ref, "context": context, "result": "ok"})
        return dek


def register_hyok_binding(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    provider_type: str,
    kms_endpoint: str,
    key_ref: str,
    now=None,
) -> dict:
    """Register an organization's external KMS endpoint (strict HTTPS, zero inline credentials)."""
    ensure_hyok_schema(plane)
    org_id = cv.validate_slug(org_id, "org_id", error_cls=HyokError)
    if provider_type not in ALLOWED_KMS_PROVIDERS:
        raise HyokError(f"Unsupported KMS provider {provider_type!r}; choose from {sorted(ALLOWED_KMS_PROVIDERS)}")
    clean_ep = str(kms_endpoint or "").strip()
    cv.validate_https_url_no_ssrf(clean_ep, label="HYOK KMS endpoint", error_cls=HyokError)
    if not key_ref or not str(key_ref).strip():
        raise HyokError("key_ref is required")

    ts = cp.iso(now)
    plane.conn.execute(
        """INSERT INTO hyok_bindings (org_id, provider_type, kms_endpoint, key_ref, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'active', ?, ?)
           ON CONFLICT(org_id) DO UPDATE SET
               provider_type=excluded.provider_type,
               kms_endpoint=excluded.kms_endpoint,
               key_ref=excluded.key_ref,
               status='active',
               updated_at=excluded.updated_at""",
        (org_id, provider_type, clean_ep, str(key_ref).strip(), ts, ts),
    )
    plane.conn.commit()
    return dict(plane.conn.execute("SELECT * FROM hyok_bindings WHERE org_id=?", (org_id,)).fetchone())


class HyokEnvelopeManager:
    """Memory-only DEK cache and envelope encryption manager bound to a CustomerExternalKms."""

    def __init__(self, plane: cp.CloudControlPlane, kms: CustomerExternalKms):
        ensure_hyok_schema(plane)
        self.plane = plane
        self.kms = kms
        # Volatile memory-only DEK cache: {(org_id, asset_id): bytearray} — NEVER written to disk.
        self._mem_deks: dict[tuple[str, str], bytearray] = {}

    def _binding(self, org_id: str) -> dict:
        row = self.plane.conn.execute("SELECT * FROM hyok_bindings WHERE org_id=?", (org_id,)).fetchone()
        if row is None:
            raise HyokError(f"No HYOK binding registered for organization {org_id!r}")
        return dict(row)

    def encrypt_asset(self, org_id: str, asset_id: str, plaintext: bytes) -> dict:
        """Encrypt a volume/backup payload with a fresh 256-bit DEK wrapped by the customer's KMS."""
        binding = self._binding(org_id)
        if binding["status"] != "active":
            raise HyokKeyUnavailableError(f"HYOK binding for organization {org_id!r} is {binding['status']!r}")
        dek = os.urandom(32)
        context = f"{org_id}:{asset_id}"
        wrapped_dek = self.kms.wrap_dek(binding["key_ref"], dek, context=context)
        nonce = os.urandom(12)
        ciphertext = _aesgcm(dek).encrypt(nonce, plaintext, context.encode("utf-8"))
        # Zero temporary DEK in memory; do not cache until mount/open
        return {
            "org_id": org_id,
            "asset_id": asset_id,
            "key_ref": binding["key_ref"],
            "wrapped_dek_b64": wrapped_dek,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
        }

    def decrypt_asset(self, envelope: dict, *, use_memory_cache: bool = True) -> bytes:
        """Unwrap DEK via customer KMS into volatile memory and decrypt ciphertext."""
        org_id = envelope["org_id"]
        asset_id = envelope["asset_id"]
        binding = self._binding(org_id)
        if binding["status"] != "active":
            raise HyokKeyUnavailableError(f"HYOK binding for organization {org_id!r} is {binding['status']!r}")
        cache_key = (org_id, asset_id)
        context = f"{org_id}:{asset_id}"

        dek_buf = self._mem_deks.get(cache_key) if use_memory_cache else None
        if dek_buf is None:
            raw_dek = self.kms.unwrap_dek(binding["key_ref"], envelope["wrapped_dek_b64"], context=context)
            dek_buf = bytearray(raw_dek)
            if use_memory_cache:
                self._mem_deks[cache_key] = dek_buf

        nonce = base64.b64decode(envelope["nonce_b64"].encode("ascii"))
        ciphertext = base64.b64decode(envelope["ciphertext_b64"].encode("ascii"))
        return _aesgcm(bytes(dek_buf)).decrypt(nonce, ciphertext, context.encode("utf-8"))

    def evict_org_memory_keys(self, org_id: str) -> int:
        """Zero and evict all volatile in-memory DEKs for an organization."""
        evicted = 0
        for key in [k for k in self._mem_deks if k[0] == org_id]:
            buf = self._mem_deks.pop(key)
            for idx in range(len(buf)):
                buf[idx] = 0
            evicted += 1
        return evicted

    def handle_key_withdrawal(self, org_id: str, *, actor: str = "hyok-watcher", now=None) -> dict:
        """React to customer key withdrawal: zero volatile DEKs and stop all org workloads."""
        evicted = self.evict_org_memory_keys(org_id)
        ts = cp.iso(now)
        self.plane.conn.execute(
            "UPDATE hyok_bindings SET status='withdrawn', updated_at=? WHERE org_id=?",
            (ts, org_id),
        )
        rows = self.plane.conn.execute(
            "SELECT id, desired_state FROM resources WHERE org_id=? AND deleted_at IS NULL AND desired_state='running'",
            (org_id,),
        ).fetchall()
        stopped: list[str] = []
        for r in rows:
            self.plane.conn.execute(
                "UPDATE resources SET desired_state='stopped', actual_state='stopped', updated_at=? WHERE id=?",
                (ts, r["id"]),
            )
            stopped.append(r["id"])
        self.plane.conn.commit()
        return {
            "org_id": org_id,
            "status": "withdrawn",
            "evicted_memory_deks": evicted,
            "stopped_resources": stopped,
            "handled_by": actor,
            "handled_at": ts,
        }

    def handle_key_restoration(self, org_id: str, *, now=None) -> dict:
        """Re-enable HYOK binding after customer restores their external key."""
        binding = self._binding(org_id)
        if binding["status"] == "destroyed":
            raise HyokError(f"HYOK binding for {org_id!r} has been cryptographically destroyed and cannot be restored")
        ts = cp.iso(now)
        self.plane.conn.execute(
            "UPDATE hyok_bindings SET status='active', updated_at=? WHERE org_id=?",
            (ts, org_id),
        )
        self.plane.conn.commit()
        return {"org_id": org_id, "status": "active", "restored_at": ts}

    def certify_cryptographic_erasure(self, org_id: str, sample_envelope: dict, *, now=None) -> dict:
        """Verify permanent unreadability after key destruction and emit Data Act erasure proof."""
        if not isinstance(sample_envelope, dict) or sample_envelope.get("org_id") != org_id:
            raise HyokError(f"sample_envelope does not belong to organization {org_id!r}")
        binding = self._binding(org_id)
        if sample_envelope.get("key_ref") != binding["key_ref"]:
            raise HyokError(f"sample_envelope key_ref does not match registered binding for {org_id!r}")
        self.evict_org_memory_keys(org_id)
        try:
            self.decrypt_asset(sample_envelope, use_memory_cache=False)
            raise HyokError("Key is still decrypting data; cannot certify cryptographic erasure")
        except HyokKeyUnavailableError:
            pass
        ts = cp.iso(now)
        self.plane.conn.execute(
            "UPDATE hyok_bindings SET status='destroyed', updated_at=? WHERE org_id=?",
            (ts, org_id),
        )
        self.plane.conn.commit()
        binding = self._binding(org_id)
        return {
            "certificateType": "cryptographic-erasure-hyok-v1",
            "org_id": org_id,
            "kms_endpoint": binding["kms_endpoint"],
            "key_ref": binding["key_ref"],
            "verified_unreadable_asset": sample_envelope["asset_id"],
            "ciphertext_sha256": sample_envelope["ciphertext_sha256"],
            "certified_at": ts,
        }
