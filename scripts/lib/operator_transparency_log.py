#!/usr/bin/env python3
"""Tamper-evident customer Operator Transparency Log (TODO §61, §39, §50).

Records every action a Swirl Cloud operator or automation takes on a customer's
resources or the hosts carrying them, chained per customer with SHA-256 so that
deleting, inserting, reordering, or altering any entry fails offline verification.
Supports optional Ed25519 signing via ``ssh-keygen -Y sign``, monthly service-report
summaries, and RFC 5424 syslog export for forwarding to a customer's SOC.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import pathlib
import subprocess
import sys
import tempfile

LIB_DIR = pathlib.Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

try:
    from .cloud_validation import canonical_json, validate_ssh_arg as _cv_validate_ssh_arg
except ImportError:
    from cloud_validation import canonical_json, validate_ssh_arg as _cv_validate_ssh_arg  # noqa: E402

import cloud_control_plane as cp  # noqa: E402

GENESIS_HASH = "0" * 64

CONSENT_REQUIRED_ACTIONS = frozenset({
    "host.ssh",
    "volume.inspect",
    "db.console",
    "secret.breakglass",
    "vm.console",
})

TRANSPARENCY_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS operator_transparency_log (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    operator TEXT NOT NULL,
    operator_role TEXT NOT NULL,
    project_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    host_name TEXT NOT NULL,
    reason_or_ticket TEXT NOT NULL,
    consent_approval_id TEXT,
    emergency INTEGER NOT NULL DEFAULT 0,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    UNIQUE (org_id, seq)
);
"""


class TransparencyLogError(ValueError):
    """Raised when an operator action violates transparency policy."""


def _validate_ssh_arg(value: str | pathlib.Path, field: str) -> str:
    return _cv_validate_ssh_arg(value, field, error_cls=TransparencyLogError)


def ensure_transparency_schema(plane: cp.CloudControlPlane) -> None:
    plane.conn.executescript(TRANSPARENCY_SCHEMA_SQL)


def _compute_entry_hash(entry: dict) -> str:
    canonical_fields = {
        "org_id": entry["org_id"],
        "seq": int(entry["seq"]),
        "timestamp": entry["timestamp"],
        "operator": entry["operator"],
        "operator_role": entry["operator_role"],
        "project_id": entry["project_id"],
        "action": entry["action"],
        "target_resource": entry["target_resource"],
        "host_name": entry["host_name"],
        "reason_or_ticket": entry["reason_or_ticket"],
        "consent_approval_id": entry["consent_approval_id"],
        "emergency": bool(entry["emergency"]),
        "prev_hash": entry["prev_hash"],
    }
    blob = canonical_json(canonical_fields).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _validate_transparency_action(
    org_id: str,
    operator: str,
    action: str,
    target_resource: str,
    reason_or_ticket: str,
    consent_approval_id: str | None,
    emergency_breakglass: bool,
) -> tuple[str, str | None, bool]:
    if (
        not isinstance(org_id, str) or not org_id.strip()
        or not isinstance(operator, str) or not operator.strip()
        or not isinstance(action, str) or not action.strip()
        or not isinstance(target_resource, str) or not target_resource.strip()
    ):
        raise TransparencyLogError("org_id, operator, action, and target_resource are required")
    if not isinstance(reason_or_ticket, str) or not reason_or_ticket.strip():
        raise TransparencyLogError("Every operator action must state a ticket or maintenance reason")
    action_clean = action.strip()
    consent_clean = consent_approval_id.strip() if isinstance(consent_approval_id, str) and consent_approval_id.strip() else None
    is_emergency = emergency_breakglass is True
    if action_clean.lower() in CONSENT_REQUIRED_ACTIONS and not consent_clean and not is_emergency:
        raise TransparencyLogError(
            f"Action {action_clean!r} requires customer consent_approval_id (or explicit emergency_breakglass=True)"
        )
    return action_clean, consent_clean, is_emergency


def record_operator_action(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    operator: str,
    action: str,
    target_resource: str,
    reason_or_ticket: str,
    project_id: str = "platform",
    operator_role: str = "platform-admin",
    host_name: str = "control-plane",
    consent_approval_id: str | None = None,
    emergency_breakglass: bool = False,
    now=None,
) -> dict:
    """Append a hash-chained operator action to a customer's transparency log."""
    ensure_transparency_schema(plane)
    action_clean, consent_clean, is_emergency = _validate_transparency_action(
        org_id, operator, action, target_resource, reason_or_ticket, consent_approval_id, emergency_breakglass,
    )

    ts = cp.iso(now)
    eid = cp.new_id("otl")
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        prev = plane.conn.execute(
            "SELECT seq, entry_hash FROM operator_transparency_log WHERE org_id=? ORDER BY seq DESC LIMIT 1",
            (org_id,),
        ).fetchone()
        seq = 1 if prev is None else int(prev["seq"]) + 1
        prev_hash = GENESIS_HASH if prev is None else str(prev["entry_hash"])
        entry = {
            "id": eid,
            "org_id": org_id,
            "seq": seq,
            "timestamp": ts,
            "operator": operator,
            "operator_role": operator_role,
            "project_id": project_id,
            "action": action_clean,
            "target_resource": target_resource,
            "host_name": host_name,
            "reason_or_ticket": reason_or_ticket.strip(),
            "consent_approval_id": consent_clean,
            "emergency": is_emergency,
            "prev_hash": prev_hash,
        }
        entry["entry_hash"] = _compute_entry_hash(entry)
        plane.conn.execute(
            """INSERT INTO operator_transparency_log (
                   id, org_id, seq, timestamp, operator, operator_role, project_id,
                   action, target_resource, host_name, reason_or_ticket,
                   consent_approval_id, emergency, prev_hash, entry_hash
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                entry["id"], entry["org_id"], entry["seq"], entry["timestamp"],
                entry["operator"], entry["operator_role"], entry["project_id"],
                entry["action"], entry["target_resource"], entry["host_name"],
                entry["reason_or_ticket"], entry["consent_approval_id"],
                1 if entry["emergency"] else 0, entry["prev_hash"], entry["entry_hash"],
            ),
        )
        plane.conn.execute("COMMIT")
        return entry
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def _canonical_export_bytes(doc: dict) -> bytes:
    payload = {k: v for k, v in doc.items() if k != "signature"}
    return canonical_json(payload).encode("utf-8")


def export_customer_log(
    plane: cp.CloudControlPlane,
    org_id: str,
    *,
    sign_key: str | pathlib.Path | None = None,
    namespace: str = "swirl-cloud-transparency",
) -> dict:
    """Export one customer's complete chained transparency log with optional Ed25519 signature."""
    ensure_transparency_schema(plane)
    rows = plane.conn.execute(
        "SELECT * FROM operator_transparency_log WHERE org_id=? ORDER BY seq ASC",
        (org_id,),
    ).fetchall()
    entries = []
    for r in rows:
        d = dict(r)
        d["emergency"] = bool(d["emergency"])
        entries.append(d)

    head_hash = entries[-1]["entry_hash"] if entries else GENESIS_HASH
    doc: dict[str, object] = {
        "schemaVersion": 1,
        "org_id": org_id,
        "entry_count": len(entries),
        "head_hash": head_hash,
        "entries": entries,
    }
    if sign_key is not None:
        safe_key = _validate_ssh_arg(sign_key, "sign_key")
        safe_ns = _validate_ssh_arg(namespace, "namespace")
        with tempfile.TemporaryDirectory() as td:
            payload_path = pathlib.Path(td) / "log.json"
            payload_path.write_bytes(_canonical_export_bytes(doc))
            try:
                res = subprocess.run(
                    ["ssh-keygen", "-Y", "sign", "-f", safe_key, "-n", safe_ns, str(payload_path)],
                    capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=30,
                )
            except subprocess.TimeoutExpired:
                raise TransparencyLogError("ssh-keygen signing timed out after 30s") from None
            if res.returncode != 0:
                raise TransparencyLogError(f"ssh-keygen signing failed: {res.stderr.strip()}")
            doc["signature"] = {
                "algorithm": "ssh-ed25519",
                "namespace": safe_ns,
                "sig": (payload_path.with_suffix(".json.sig")).read_text(encoding="utf-8"),
            }
    return doc


def _verify_transparency_signature(
    export_doc: dict,
    allowed_signers_file: str | pathlib.Path,
    signer_identity: str,
    expected_namespace: str,
    errors: list[str],
) -> None:
    safe_signers = _validate_ssh_arg(allowed_signers_file, "allowed_signers_file")
    safe_identity = _validate_ssh_arg(signer_identity, "signer_identity")
    safe_expected_ns = _validate_ssh_arg(expected_namespace, "expected_namespace")
    sig_block = export_doc.get("signature")
    if not isinstance(sig_block, dict) or not sig_block.get("sig"):
        errors.append("Missing Ed25519 signature block")
        return
    ns_claim = str(sig_block.get("namespace") or "")
    if ns_claim != safe_expected_ns:
        errors.append(
            f"Ed25519 signature namespace mismatch: got {ns_claim!r}, expected {safe_expected_ns!r}"
        )
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td) / "log.json"
        s = pathlib.Path(td) / "log.json.sig"
        p.write_bytes(_canonical_export_bytes(export_doc))
        s.write_text(str(sig_block["sig"]), encoding="utf-8")
        with p.open("rb") as fh:
            try:
                res = subprocess.run(
                    [
                        "ssh-keygen", "-Y", "verify",
                        "-f", safe_signers,
                        "-I", safe_identity,
                        "-n", safe_expected_ns,
                        "-s", str(s),
                    ],
                    stdin=fh, capture_output=True, text=True, check=False, timeout=30,
                )
            except subprocess.TimeoutExpired:
                errors.append("Ed25519 signature verification timed out after 30s")
                res = None
        if res is not None and res.returncode != 0:
            errors.append(f"Ed25519 signature verification failed: {res.stderr.strip()}")


def _verify_transparency_entry(idx: int, entry, org_id, expected_prev: str, errors: list[str]) -> str:
    if not isinstance(entry, dict):
        errors.append(f"position {idx}: entry must be an object")
        return expected_prev
    if entry.get("org_id") != org_id:
        errors.append(f"seq {idx}: cross-org contamination ({entry.get('org_id')!r} != {org_id!r})")
    raw_seq = entry.get("seq", -1)
    if isinstance(raw_seq, bool) or not isinstance(raw_seq, int) or raw_seq != idx:
        errors.append(f"position {idx}: sequence gap/reordering (got seq={raw_seq!r})")
    prev_val = entry.get("prev_hash")
    if not isinstance(prev_val, str) or not hmac.compare_digest(prev_val, expected_prev):
        errors.append(f"seq {idx}: prev_hash chain break")
    computed = _compute_entry_hash(entry)
    entry_val = entry.get("entry_hash")
    if not isinstance(entry_val, str) or not hmac.compare_digest(entry_val, computed):
        errors.append(f"seq {idx}: entry_hash tampering detected")
    return str(entry_val or "")


def verify_transparency_log(
    export_doc: dict,
    *,
    allowed_signers_file: str | pathlib.Path | None = None,
    signer_identity: str = "swirl-cloud-transparency",
    expected_namespace: str = "swirl-cloud-transparency",
) -> tuple[bool, list[str]]:
    """Verify hash-chain continuity, integrity, and optional Ed25519 signature offline."""
    errors: list[str] = []
    org_id = export_doc.get("org_id")
    entries = export_doc.get("entries")
    if not isinstance(entries, list):
        return False, ["Missing entries list"]
    if export_doc.get("entry_count") != len(entries):
        errors.append(
            f"entry_count mismatch: header says {export_doc.get('entry_count')}, got {len(entries)}"
        )

    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries, start=1):
        expected_prev = _verify_transparency_entry(idx, entry, org_id, expected_prev, errors)

    head_val = export_doc.get("head_hash")
    if not isinstance(head_val, str) or not hmac.compare_digest(head_val, expected_prev):
        errors.append("head_hash does not match final entry_hash (possible tail truncation)")

    if allowed_signers_file is not None:
        _verify_transparency_signature(export_doc, allowed_signers_file, signer_identity, expected_namespace, errors)

    return len(errors) == 0, errors


def monthly_service_summary(plane: cp.CloudControlPlane, org_id: str, year: int, month: int) -> dict:
    """Summarize operator actions for a customer's monthly service report."""
    ensure_transparency_schema(plane)
    if (
        isinstance(year, bool) or not isinstance(year, int) or year < 1970 or year > 9999
        or isinstance(month, bool) or not isinstance(month, int) or not (1 <= month <= 12)
    ):
        raise TransparencyLogError(f"Invalid summary period year={year!r}, month={month!r}")
    prefix = f"{year:04d}-{month:02d}-"
    rows = plane.conn.execute(
        "SELECT * FROM operator_transparency_log WHERE org_id=? AND timestamp LIKE ? ORDER BY seq ASC",
        (org_id, prefix + "%"),
    ).fetchall()
    by_action: dict[str, int] = {}
    operators: set[str] = set()
    emergency_count = 0
    for r in rows:
        by_action[r["action"]] = by_action.get(r["action"], 0) + 1
        operators.add(r["operator"])
        if r["emergency"]:
            emergency_count += 1
    return {
        "org_id": org_id,
        "period": f"{year:04d}-{month:02d}",
        "total_actions": len(rows),
        "emergency_breakglass_actions": emergency_count,
        "unique_operators": sorted(operators),
        "actions_by_type": by_action,
        "head_hash": rows[-1]["entry_hash"] if rows else GENESIS_HASH,
    }


def _escape_sd_param(value: object) -> str:
    """Escape RFC 5424 §6.3.3 SD-PARAM value (`\\`, `\"`, `]`) and strip CRLF injection."""
    s = str(value).replace("\r", " ").replace("\n", " ")
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def _sanitize_syslog_token(value: object, default: str = "-") -> str:
    s = "".join(ch for ch in str(value or "") if 33 <= ord(ch) <= 126)
    return s or default


def format_rfc5424_syslog(entry: dict) -> str:
    """Format a transparency log entry as an RFC 5424 structured syslog line for customer SOCs."""
    sd = (
        f'[swirl@32473 org="{_escape_sd_param(entry["org_id"])}" seq="{_escape_sd_param(entry["seq"])}" '
        f'operator="{_escape_sd_param(entry["operator"])}" action="{_escape_sd_param(entry["action"])}" '
        f'target="{_escape_sd_param(entry["target_resource"])}" hash="{_escape_sd_param(str(entry["entry_hash"])[:16])}"]'
    )
    msg = str(entry["reason_or_ticket"]).replace("\r", " ").replace("\n", " ")
    return (
        f'<134>1 {_sanitize_syslog_token(entry["timestamp"])} {_sanitize_syslog_token(entry["host_name"])} '
        f'swirl-transparency - {_sanitize_syslog_token(entry["id"])} '
        f'{sd} {msg}'
    )
