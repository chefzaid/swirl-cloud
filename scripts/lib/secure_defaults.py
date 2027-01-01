#!/usr/bin/env python3
"""Secure-by-default product baseline and recorded-decision evaluator (TODO §63 / §32).

Defines the seven security controls enabled by default on every new Swirl Cloud
installation and requires any relaxation (such as an owner keeping alert
notifications paused or single-factor admin login on a personal node) to be
backed by a dated, non-expired recorded decision surfaced in the compliance
evidence pack.
"""

from __future__ import annotations

from datetime import date
import json
from pathlib import Path
import sys

_LIB_DIR = str(Path(__file__).resolve().parent)
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
from cloud_validation import md_cell as _md_cell  # noqa: E402

try:
    import yaml
except ImportError:
    yaml = None

SECURE_BY_DEFAULT_CONTROLS = (
    {
        "id": "admin-mfa",
        "title": "Second factor required for platform administrators",
        "compliance_control": "admin-mfa",
        "env_key": "ADMIN_MFA_REQUIRED",
        "expected": True,
        "remediation": "./install.sh --admin-mfa enforce",
    },
    {
        "id": "ssh-key-only",
        "title": "SSH key-only authentication on public nodes (password auth disabled)",
        "compliance_control": "host-hardening",
        "env_key": "SSH_PASSWORD_AUTH",
        "expected": False,
        "remediation": "scripts/harden-host-ssh.sh --key-only",
    },
    {
        "id": "alert-notifications",
        "title": "Alert notifications active to the administrator email (reduced alert set)",
        "compliance_control": "security-monitoring",
        "env_key": "ALERT_NOTIFICATIONS_ENABLED",
        "expected": True,
        "remediation": "scripts/configure-alertmanager.sh --enable-notifications",
    },
    {
        "id": "offsite-backups",
        "title": "Off-site encrypted backup target configured and verified",
        "compliance_control": "backup",
        "env_key": "OFFSITE_BACKUP_CONFIGURED",
        "expected": True,
        "remediation": "./install.sh --backup-target",
    },
    {
        "id": "evidence-pack-timer",
        "title": "Scheduled compliance evidence-pack timer installed and enabled",
        "compliance_control": "effectiveness-review",
        "env_key": "EVIDENCE_PACK_TIMER_ENABLED",
        "expected": True,
        "remediation": "scripts/configure-evidence-schedule.sh --enable",
    },
    {
        "id": "prod-policy-enforce",
        "title": "Application admission policy pack enforcing (Deny) in production",
        "compliance_control": "workload-isolation",
        "env_key": "PROD_POLICY_ACTION",
        "expected": "Deny",
        "remediation": "Set policyPack.prodAction=Deny in installation values and sync Argo CD",
    },
    {
        "id": "app-egress-restricted",
        "title": "Default-deny egress NetworkPolicy enforced in application namespaces",
        "compliance_control": "network-segmentation",
        "env_key": "APP_EGRESS_RESTRICTED",
        "expected": True,
        "remediation": "Enable application egress allowlists per ADR 0035",
    },
)

CONTROL_IDS = frozenset(c["id"] for c in SECURE_BY_DEFAULT_CONTROLS)


class SecureDefaultsError(ValueError):
    """Raised when a recorded decision or secure-defaults input is invalid."""


def default_product_config() -> dict:
    """Return the normative secure-by-default installation configuration (0 exceptions)."""
    return {c["id"]: c["expected"] for c in SECURE_BY_DEFAULT_CONTROLS}


def _parse_iso_date(value: str, label: str) -> date:
    try:
        return date.fromisoformat(str(value).strip())
    except ValueError as exc:
        raise SecureDefaultsError(f"{label} must be an ISO YYYY-MM-DD date, got {value!r}") from exc


def load_data_file(path: str | Path) -> dict | list:
    p = Path(path)
    if p.is_symlink():
        raise SecureDefaultsError(f"Refusing to read symlinked file: {p}")
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise SecureDefaultsError(f"Failed to read {p}: {exc}") from None
    try:
        if p.suffix.lower() == ".json" or yaml is None:
            data = json.loads(raw)
        else:
            data = yaml.safe_load(raw)
    except Exception as exc:
        raise SecureDefaultsError(f"Malformed data file {p}: {exc}") from None
    if not isinstance(data, (dict, list)):
        raise SecureDefaultsError(f"Data file {p} must contain a mapping or list")
    return data


def _validate_decision_entry(entry: object, by_control: dict[str, dict]) -> tuple[str, dict]:
    if not isinstance(entry, dict):
        raise SecureDefaultsError("Each recorded decision must be a mapping")
    cid = str(entry.get("control") or "").strip()
    if cid not in CONTROL_IDS:
        raise SecureDefaultsError(f"Unknown control {cid!r}; expected one of {sorted(CONTROL_IDS)}")
    if cid in by_control:
        raise SecureDefaultsError(f"Duplicate recorded decision for control {cid!r}")
    owner = str(entry.get("owner") or "").strip()
    reason = str(entry.get("reason") or "").strip()
    if not owner:
        raise SecureDefaultsError(f"Recorded decision for {cid!r} requires a non-empty 'owner'")
    if len(reason) < 10:
        raise SecureDefaultsError(
            f"Recorded decision for {cid!r} requires a substantive 'reason' (>= 10 characters)"
        )
    decided_at = _parse_iso_date(entry.get("decided_at", ""), f"{cid}.decided_at")
    review_by = _parse_iso_date(entry.get("review_by", ""), f"{cid}.review_by")
    if review_by < decided_at:
        raise SecureDefaultsError(f"Recorded decision for {cid!r} has review_by before decided_at")
    return cid, {
        "control": cid,
        "owner": owner,
        "reason": reason,
        "decided_at": decided_at.isoformat(),
        "review_by": review_by.isoformat(),
    }


def validate_recorded_decisions(decisions: list[dict] | dict | None) -> dict[str, dict]:
    """Validate recorded-decision entries relaxing one or more secure defaults."""
    if decisions is None:
        return {}
    if isinstance(decisions, dict):
        entries = decisions.get("decisions")
        if not isinstance(entries, list):
            raise SecureDefaultsError("Recorded decisions mapping must contain a 'decisions' list")
    elif isinstance(decisions, list):
        entries = decisions
    else:
        raise SecureDefaultsError("Recorded decisions must be a list or {decisions: [...]} mapping")

    by_control: dict[str, dict] = {}
    for entry in entries:
        cid, validated = _validate_decision_entry(entry, by_control)
        by_control[cid] = validated
    return by_control


def evaluate_secure_defaults(
    observed: dict,
    recorded_decisions: list[dict] | dict | None = None,
    *,
    today: date | None = None,
) -> dict:
    """Evaluate observed installation posture against the 7 secure-by-default controls."""
    if not isinstance(observed, dict):
        raise SecureDefaultsError("Observed installation posture must be a mapping")
    ref_day = today or date.today()
    decisions = validate_recorded_decisions(recorded_decisions)

    results = []
    counts = {
        "enforced": 0,
        "accepted_exception": 0,
        "expired_exception": 0,
        "unrecorded_deviation": 0,
    }

    for spec in SECURE_BY_DEFAULT_CONTROLS:
        cid = spec["id"]
        actual = observed.get(cid)
        expected = spec["expected"]
        decision = decisions.get(cid)

        if type(actual) is type(expected) and actual == expected:
            status = "enforced"
        elif decision is not None:
            review_day = date.fromisoformat(decision["review_by"])
            status = "accepted_exception" if review_day >= ref_day else "expired_exception"
        else:
            status = "unrecorded_deviation"

        counts[status] += 1
        results.append({
            "id": cid,
            "title": spec["title"],
            "compliance_control": spec["compliance_control"],
            "expected": expected,
            "observed": actual,
            "status": status,
            "decision": decision if status in ("accepted_exception", "expired_exception") else None,
            "remediation": None if status == "enforced" else spec["remediation"],
        })

    compliant = counts["unrecorded_deviation"] == 0 and counts["expired_exception"] == 0
    zero_exception_default = counts["enforced"] == len(SECURE_BY_DEFAULT_CONTROLS)

    return {
        "evaluated_on": ref_day.isoformat(),
        "total_controls": len(SECURE_BY_DEFAULT_CONTROLS),
        "counts": counts,
        "compliant": compliant,
        "zero_exception_default": zero_exception_default,
        "controls": results,
    }


# _md_cell imported from cloud_validation.md_cell


def render_evidence_markdown(evaluation: dict) -> str:
    """Render an auditor-ready Markdown section for the compliance evidence pack."""
    c = evaluation["counts"]
    lines = [
        "## Secure-by-Default Posture & Recorded Decisions",
        "",
        f"- **Evaluated on:** {evaluation['evaluated_on']}",
        f"- **Controls enforced:** {c['enforced']} / {evaluation['total_controls']}",
        f"- **Accepted recorded decisions:** {c['accepted_exception']}",
        f"- **Expired decisions:** {c['expired_exception']}",
        f"- **Unrecorded deviations:** {c['unrecorded_deviation']}",
        "",
        "| Control | Catalog ID | Expected | Observed | Status | Decision / Remediation |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for item in evaluation["controls"]:
        if item["status"] == "enforced":
            note = "Enforced by default"
        elif item["decision"]:
            d = item["decision"]
            note = f"{_md_cell(d['owner'])} ({d['decided_at']}, review by {d['review_by']}): {_md_cell(d['reason'])}"
        else:
            note = f"Remediation: `{_md_cell(item['remediation'])}`"
        lines.append(
            f"| `{_md_cell(item['id'])}` | `{_md_cell(item['compliance_control'])}` | `{_md_cell(item['expected'])}` | "
            f"`{_md_cell(item['observed'])}` | **{item['status']}** | {note} |"
        )
    return "\n".join(lines) + "\n"
