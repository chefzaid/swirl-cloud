#!/usr/bin/env python3
"""Generate DORA Register of Information CSV tables (ITS EU 2024/2956) for Swirl Cloud (TODO §60).

Produces supervisor-ready CSV templates ready to merge into a financial entity's
DORA Register of Information:
  - B_02.01.csv  Contractual arrangements (general)
  - B_02.02.csv  Contractual arrangements (specific ICT services & data locations)
  - B_05.01.csv  ICT third-party service providers
  - B_05.02.csv  ICT service supply chains (subcontractors parsed from docs/guides/external-services.md)
  - B_07.01.csv  Substitutability, Data Act exit plan, and last exit/restore test

Includes a built-in validator checking required columns, ISO-8601 dates, ISO-3166-1
alpha-2 country codes, and cross-table foreign keys.
"""

import argparse
import csv
from datetime import date, datetime, timezone
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import quote, urlencode

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts/lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts/lib"))
from cloud_validation import spreadsheet_safe as _spreadsheet_safe  # noqa: E402

EXTERNAL_SERVICES_DOC = ROOT / "docs/guides/external-services.md"
ISO_COUNTRY_RE = re.compile(r"^[A-Z]{2}\Z")

TABLE_SCHEMAS = {
    "B_02.01.csv": [
        "contract_reference_number",
        "contract_type",
        "currency",
        "annual_expense_eur",
        "start_date",
        "end_date",
        "notice_period_days",
        "governing_law_country",
        "exit_plan_reference",
    ],
    "B_02.02.csv": [
        "contract_reference_number",
        "entity_lei",
        "provider_id",
        "ict_service_type",
        "supported_function",
        "critical_or_important",
        "data_storage_country",
        "data_processing_country",
        "personal_data_processed",
    ],
    "B_05.01.csv": [
        "provider_id",
        "provider_name",
        "provider_type",
        "hq_country",
        "currency",
        "ultimate_parent_name",
    ],
    "B_05.02.csv": [
        "contract_reference_number",
        "ict_service_type",
        "provider_id",
        "rank_in_chain",
        "subcontractor_name",
        "subcontractor_service",
        "data_received",
    ],
    "B_07.01.csv": [
        "contract_reference_number",
        "provider_id",
        "ict_service_type",
        "substitutability_assessment",
        "reason_if_not_substitutable",
        "last_audit_date",
        "exit_plan_exists",
        "exit_plan_reference",
        "last_exit_test_date",
        "reintegration_possibility",
        "impact_of_discontinuing",
    ],
}

DEFAULT_SERVICES = [
    ("S06", "IaaS Compute, Virtual Machines & Private Networking"),
    ("S07", "PaaS Managed Kubernetes, CI/CD & Application Platform"),
    ("S10", "Managed Databases (PostgreSQL/Valkey/ClickHouse) & Sovereign S3 Storage"),
    ("S14", "Identity (Keycloak SSO), Secrets (Vault), Audit Sealing & Compliance Evidence"),
]


class DoraRegisterError(ValueError):
    """Raised when DORA register inputs or generated tables fail validation."""


def _load_external_services(doc_path=EXTERNAL_SERVICES_DOC):
    spec = importlib.util.spec_from_file_location("asset_inventory", ROOT / "scripts/asset-inventory.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.external_services(Path(doc_path).read_text(encoding="utf-8"))


def _validate_iso_date(label, val):
    try:
        date.fromisoformat(str(val))
    except ValueError as exc:
        raise DoraRegisterError(f"Invalid ISO date for {label}: {val!r}") from exc
    return str(val)


def _validate_country(label, code):
    c = str(code or "").strip().upper()
    if not ISO_COUNTRY_RE.fullmatch(c):
        raise DoraRegisterError(f"Invalid ISO-3166-1 alpha-2 country code for {label}: {code!r}")
    return c


def _build_dora_service_tables(contract_ref, entity_lei, provider_id, data_cc, audit_s, exit_test_s, critical_or_important):
    b_02_02 = [
        {
            "contract_reference_number": contract_ref,
            "entity_lei": entity_lei,
            "provider_id": provider_id,
            "ict_service_type": svc_code,
            "supported_function": func_desc,
            "critical_or_important": ("no", "yes")[bool(critical_or_important)],
            "data_storage_country": data_cc,
            "data_processing_country": data_cc,
            "personal_data_processed": "yes",
        }
        for svc_code, func_desc in DEFAULT_SERVICES
    ]
    b_07_01 = [
        {
            "contract_reference_number": contract_ref,
            "provider_id": provider_id,
            "ict_service_type": svc_code,
            "substitutability_assessment": "easily_substitutable",
            "reason_if_not_substitutable": "",
            "last_audit_date": audit_s,
            "exit_plan_exists": "yes",
            "exit_plan_reference": "docs/guides/exit-plan.md",
            "last_exit_test_date": exit_test_s,
            "reintegration_possibility": "easy",
            "impact_of_discontinuing": "medium",
        }
        for svc_code, _func_desc in DEFAULT_SERVICES
    ]
    return b_02_02, b_07_01


def _build_dora_tables(
    *,
    contract_ref,
    entity_lei,
    provider_name,
    provider_id,
    prov_cc,
    data_cc,
    law_cc,
    annual_expense_eur,
    start_s,
    end_s,
    notice_period_days,
    audit_s,
    exit_test_s,
    critical_or_important,
    subcontractors,
):
    b_02_01 = [{
        "contract_reference_number": contract_ref,
        "contract_type": "standalone_arrangement",
        "currency": "EUR",
        "annual_expense_eur": f"{float(annual_expense_eur):.2f}",
        "start_date": start_s,
        "end_date": end_s,
        "notice_period_days": str(int(notice_period_days)),
        "governing_law_country": law_cc,
        "exit_plan_reference": "docs/guides/exit-plan.md",
    }]
    b_02_02, b_07_01 = _build_dora_service_tables(
        contract_ref, entity_lei, provider_id, data_cc, audit_s, exit_test_s, critical_or_important,
    )
    b_05_01 = [{
        "provider_id": provider_id,
        "provider_name": provider_name,
        "provider_type": "legal_person",
        "hq_country": prov_cc,
        "currency": "EUR",
        "ultimate_parent_name": provider_name,
    }]
    b_05_02 = [
        {
            "contract_reference_number": contract_ref,
            "ict_service_type": "S07",
            "provider_id": provider_id,
            "rank_in_chain": str(idx),
            "subcontractor_name": sub["provider"] or sub["service"],
            "subcontractor_service": sub["service"],
            "data_received": sub["data_received"],
        }
        for idx, sub in enumerate(subcontractors, start=1)
    ]
    return {
        "B_02.01.csv": b_02_01,
        "B_02.02.csv": b_02_02,
        "B_05.01.csv": b_05_01,
        "B_05.02.csv": b_05_02,
        "B_07.01.csv": b_07_01,
    }


def _validate_dora_inputs(
    *,
    contract_ref,
    entity_lei,
    provider_country,
    data_country,
    governing_law,
    annual_expense_eur,
    start_date,
    end_date,
    notice_period_days,
    last_audit_date,
    last_exit_test_date,
    critical_or_important,
):
    if not str(contract_ref).strip():
        raise DoraRegisterError("contract_ref is required")
    if not str(entity_lei).strip() or len(str(entity_lei).strip()) < 8:
        raise DoraRegisterError("entity_lei must be a valid LEI or entity identifier (>= 8 chars)")
    prov_cc = _validate_country("provider_country", provider_country)
    data_cc = _validate_country("data_country", data_country)
    law_cc = _validate_country("governing_law", governing_law)
    start_s = _validate_iso_date("start_date", start_date)
    end_s = _validate_iso_date("end_date", end_date)
    if end_s < start_s:
        raise DoraRegisterError("end_date cannot precede start_date")
    if isinstance(annual_expense_eur, bool) or not math.isfinite(float(annual_expense_eur)) or float(annual_expense_eur) < 0:
        raise DoraRegisterError(f"annual_expense_eur must be a finite non-negative number, got {annual_expense_eur!r}")
    if isinstance(notice_period_days, bool) or int(notice_period_days) < 0:
        raise DoraRegisterError(f"notice_period_days must be a non-negative integer, got {notice_period_days!r}")
    if not isinstance(critical_or_important, bool):
        raise DoraRegisterError(f"critical_or_important must be a boolean, got {critical_or_important!r}")
    audit_s = _validate_iso_date("last_audit_date", last_audit_date or start_s)
    exit_test_s = _validate_iso_date("last_exit_test_date", last_exit_test_date or start_s)
    return prov_cc, data_cc, law_cc, start_s, end_s, audit_s, exit_test_s


def _write_dora_csv_tables(out: Path, tables: dict) -> None:
    if out.is_symlink():
        raise DoraRegisterError(f"Refusing to write DORA register through symlinked directory: {out}")
    out.mkdir(parents=True, exist_ok=True)
    for fname, rows in tables.items():
        cols = TABLE_SCHEMAS[fname]
        dest = out / fname
        if dest.is_symlink():
            raise DoraRegisterError(f"Refusing to write DORA register CSV through symlink: {dest}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(dest, flags, 0o600), "w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=cols)
            writer.writeheader()
            for r in rows:
                writer.writerow({k: _spreadsheet_safe(r.get(k, "")) for k in cols})


def generate_dora_register(
    output_dir,
    *,
    contract_ref,
    entity_lei,
    provider_name,
    provider_id,
    provider_country="FR",
    data_country="FR",
    governing_law="FR",
    annual_expense_eur=0.0,
    start_date,
    end_date,
    notice_period_days=90,
    last_audit_date=None,
    last_exit_test_date=None,
    critical_or_important=True,
    external_services_doc=EXTERNAL_SERVICES_DOC,
):
    """Render DORA ITS Register of Information CSV tables into output_dir."""
    prov_cc, data_cc, law_cc, start_s, end_s, audit_s, exit_test_s = _validate_dora_inputs(
        contract_ref=contract_ref,
        entity_lei=entity_lei,
        provider_country=provider_country,
        data_country=data_country,
        governing_law=governing_law,
        annual_expense_eur=annual_expense_eur,
        start_date=start_date,
        end_date=end_date,
        notice_period_days=notice_period_days,
        last_audit_date=last_audit_date,
        last_exit_test_date=last_exit_test_date,
        critical_or_important=critical_or_important,
    )
    tables = _build_dora_tables(
        contract_ref=contract_ref,
        entity_lei=entity_lei,
        provider_name=provider_name,
        provider_id=provider_id,
        prov_cc=prov_cc,
        data_cc=data_cc,
        law_cc=law_cc,
        annual_expense_eur=annual_expense_eur,
        start_s=start_s,
        end_s=end_s,
        notice_period_days=notice_period_days,
        audit_s=audit_s,
        exit_test_s=exit_test_s,
        critical_or_important=critical_or_important,
        subcontractors=_load_external_services(external_services_doc),
    )
    out = Path(output_dir)
    _write_dora_csv_tables(out, tables)
    validation = validate_dora_register(out)
    if not validation["valid"]:
        raise DoraRegisterError(f"Generated register failed self-validation: {validation['errors']}")
    return {
        "output_dir": str(out),
        "tables": {k: len(v) for k, v in tables.items()},
        "subcontractors_exported": len(tables["B_05.02.csv"]),
        "validation": validation,
    }


def _validate_dora_table_rules(loaded):
    errors = [
        f"B_02.02.csv: invalid data_storage_country {r['data_storage_country']!r}"
        for r in loaded["B_02.02.csv"]
        if not ISO_COUNTRY_RE.fullmatch(r["data_storage_country"])
    ]
    errors.extend(
        "B_07.01.csv: exit plan must exist and be referenced"
        for r in loaded["B_07.01.csv"]
        if r["exit_plan_exists"] != "yes" or not r["exit_plan_reference"]
    )
    return errors


def _validate_dora_cross_refs(loaded):
    errors = []
    contracts = {r["contract_reference_number"] for r in loaded["B_02.01.csv"]}
    providers = {r["provider_id"] for r in loaded["B_05.01.csv"]}
    for fname in ("B_02.02.csv", "B_05.02.csv", "B_07.01.csv"):
        for r in loaded[fname]:
            if r["contract_reference_number"] not in contracts:
                errors.append(f"{fname}: unknown contract_reference_number {r['contract_reference_number']!r}")
            if r["provider_id"] not in providers:
                errors.append(f"{fname}: unknown provider_id {r['provider_id']!r}")
    errors.extend(_validate_dora_table_rules(loaded))
    return errors


def _load_dora_table(root, fname, expected_cols):
    fpath = root / fname
    if fpath.is_symlink() or not fpath.is_file():
        return None, f"Missing or invalid required table {fname}"
    with open(fpath, "r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != expected_cols:
            return None, f"{fname}: columns {reader.fieldnames} != expected {expected_cols}"
        rows = list(reader)
        return rows, (f"{fname}: table has zero rows" if not rows else None)


def validate_dora_register(register_dir):
    """Validate all 5 ESA DORA Register of Information CSV tables and cross-table references."""
    root = Path(register_dir)
    if root.is_symlink() or not root.is_dir():
        return {"valid": False, "tables_checked": 0, "errors": [f"Register directory not found or invalid: {root}"]}
    errors = []
    loaded = {}

    for fname, expected_cols in TABLE_SCHEMAS.items():
        rows, err = _load_dora_table(root, fname, expected_cols)
        if err:
            errors.append(err)
        if rows is not None:
            loaded[fname] = rows

    if not errors:
        errors.extend(_validate_dora_cross_refs(loaded))

    return {"valid": len(errors) == 0, "tables_checked": len(loaded), "errors": errors}


def _query_live_prom_metric(kctl, expr):
    qs = urlencode({"query": expr}, quote_via=quote)
    rc, out = kctl("get", "--raw", f"/api/v1/namespaces/infra/services/prometheus:9090/proxy/api/v1/query?{qs}")
    if rc != 0 or not out.strip():
        return None
    try:
        res = json.loads(out).get("data", {}).get("result") or []
        if not res:
            return None
        val = float(res[0]["value"][1])
        return val if math.isfinite(val) else None
    except (ValueError, KeyError, IndexError, TypeError):
        return None


def _default_dora_kubectl(*args):
    res = subprocess.run(
        ["kubectl", "--request-timeout=30s", *args],
        capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=45,
    )
    return res.returncode, res.stdout


def _parse_iso_day(raw):
    text = str(raw or "").strip()[:10]
    try:
        date.fromisoformat(text)
        return text
    except ValueError:
        return None


def _collect_dora_duties_dates(kctl):
    audit_candidates = []
    exit_test_date = None
    rc_du, out_du = kctl("-n", "infra", "get", "configmap", "swirl-cloud-duties", "--ignore-not-found", "-o", "json")
    if rc_du != 0 or not out_du.strip():
        return exit_test_date, audit_candidates
    try:
        completions = json.loads((json.loads(out_du).get("data") or {}).get("completions") or "{}")
    except ValueError:
        completions = {}
    exit_test_date = _parse_iso_day((completions.get("restore-drill") or {}).get("done"))
    for duty_id in ("access-review", "risk-review", "supplier-review", "policy-review", "game-day"):
        done_day = _parse_iso_day((completions.get(duty_id) or {}).get("done"))
        if done_day:
            audit_candidates.append(done_day)
    return exit_test_date, audit_candidates


def _read_live_provider_name(kctl):
    rc_id, out_id = kctl("-n", "infra", "get", "configmap", "swirl-cloud-identity", "-o", "json")
    if rc_id != 0 or not out_id.strip():
        return None
    try:
        data = json.loads(out_id).get("data") or {}
    except ValueError:
        return None
    name = str(data.get("ORGANIZATION_NAME") or "").strip()
    return name or None


def _format_prom_day(ts):
    if ts and math.isfinite(ts) and ts > 0:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
    return None


def collect_live_dora_metadata(*, kubectl_runner=None, prom_query=None):
    """Collect non-sensitive provider and test/audit dates from the live cluster.

    Reads ConfigMap/infra/swirl-cloud-identity, ConfigMap/infra/swirl-cloud-duties,
    and Prometheus restore-check / audit-seal timestamps. Never reads Secrets.
    """
    kctl = kubectl_runner or _default_dora_kubectl

    def _prom(expr):
        return prom_query(expr) if prom_query is not None else _query_live_prom_metric(kctl, expr)

    meta = {}
    provider_name = _read_live_provider_name(kctl)
    if provider_name:
        meta["provider_name"] = provider_name

    exit_test_date, audit_candidates = _collect_dora_duties_dates(kctl)
    exit_day = exit_test_date or _format_prom_day(
        _prom("max(swirl_cloud_restore_check_last_success_timestamp_seconds)")
    )
    if exit_day:
        meta["last_exit_test_date"] = exit_day

    seal_day = _format_prom_day(_prom("max(swirl_cloud_audit_seal_day_timestamp_seconds)"))
    if seal_day:
        audit_candidates.append(seal_day)

    if audit_candidates:
        meta["last_audit_date"] = max(audit_candidates)

    return meta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="Output directory for DORA CSV tables")
    parser.add_argument("--contract-ref", required=True, help="Contract reference number (e.g. CTR-2026-001)")
    parser.add_argument("--entity-lei", required=True, help="Customer financial entity 20-char LEI")
    parser.add_argument("--provider-name", help="ICT provider legal name (or auto-detected via --live)")
    parser.add_argument("--provider-id", required=True, help="ICT provider LEI or EUID")
    parser.add_argument("--provider-country", default="FR")
    parser.add_argument("--data-country", default="FR")
    parser.add_argument("--governing-law", default="FR")
    parser.add_argument("--annual-expense-eur", type=float, default=24000.0)
    parser.add_argument("--start-date", required=True, help="YYYY-MM-DD")
    parser.add_argument("--end-date", required=True, help="YYYY-MM-DD")
    parser.add_argument("--last-audit-date")
    parser.add_argument("--last-exit-test-date")
    parser.add_argument("--live", action="store_true", help="Auto-populate provider name, audit date, and exit-test date from live cluster metadata")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    live_meta = collect_live_dora_metadata() if args.live else {}
    provider_name = args.provider_name or live_meta.get("provider_name")
    if not provider_name:
        print("ERROR: --provider-name is required unless --live resolves ORGANIZATION_NAME from swirl-cloud-identity", file=sys.stderr)
        return 1
    last_audit_date = args.last_audit_date or live_meta.get("last_audit_date")
    last_exit_test_date = args.last_exit_test_date or live_meta.get("last_exit_test_date")

    try:
        res = generate_dora_register(
            args.output,
            contract_ref=args.contract_ref,
            entity_lei=args.entity_lei,
            provider_name=provider_name,
            provider_id=args.provider_id,
            provider_country=args.provider_country,
            data_country=args.data_country,
            governing_law=args.governing_law,
            annual_expense_eur=args.annual_expense_eur,
            start_date=args.start_date,
            end_date=args.end_date,
            last_audit_date=last_audit_date,
            last_exit_test_date=last_exit_test_date,
        )
    except DoraRegisterError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.live:
        res["live_metadata"] = live_meta
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(f"Generated DORA Register of Information in {res['output_dir']} ({res['subcontractors_exported']} subcontractors)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
