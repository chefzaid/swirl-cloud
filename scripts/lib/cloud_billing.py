#!/usr/bin/env python3
"""Monthly EUR invoicing with order-time price-promise enforcement and automatic SLA credits (TODO §55, §60, §61)."""

from calendar import monthrange
from datetime import datetime, timezone
import json
import math
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

import cloud_control_plane as cp
import cloud_rate_card
import cloud_sizes

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PRICE_HISTORY_PATH = ROOT / "config/price-history.yaml"

LIVE_FINOPS_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS live_metered_invoices (
    invoice_id TEXT PRIMARY KEY,
    billing_period TEXT NOT NULL,
    currency TEXT NOT NULL,
    total_eur REAL NOT NULL,
    unit_rates_json TEXT NOT NULL,
    totals_json TEXT NOT NULL,
    namespaces_json TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    source TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


class PricePromiseViolationError(RuntimeError):
    """Raised if an invoice line attempts to bill above the order-time promised monthly rate."""


class PriceHistoryError(ValueError):
    """Raised when config/price-history.yaml drifts from config/cloud-sizes.yaml or promise rules."""


def _validate_size_history_entries(cat: str, item: dict, history: dict) -> None:
    name = item["name"]
    entries = history.get(name)
    if not entries:
        raise PriceHistoryError(f"Size {name!r} ({cat}) missing from price-history.yaml")
    prev_date = ""
    for e in entries:
        d = str(e.get("effectiveDate") or "")
        if d < prev_date or len(d) != 10:
            raise PriceHistoryError(f"Non-chronological or invalid effectiveDate {d!r} for {name!r}")
        prev_date = d
    latest_eur = float(entries[-1]["monthlyEur"])
    if abs(latest_eur - float(item["monthlyEur"])) > 1e-6:
        raise PriceHistoryError(
            f"Unannounced price drift for {name!r}: cloud-sizes.yaml={item['monthlyEur']} "
            f"!= price-history.yaml latest={latest_eur}"
        )


def _validate_price_promise_terms(promise):
    if abs(float(promise.get("dataActExitFeeEur", -1))) > 1e-9:
        raise PriceHistoryError("dataActExitFeeEur must be 0.0 (EU Data Act)")
    if abs(float(promise.get("egressFeeInAllowanceEur", -1))) > 1e-9:
        raise PriceHistoryError("egressFeeInAllowanceEur must be 0.0")
    if int(promise.get("advanceNoticeDays", 0)) < 60:
        raise PriceHistoryError("advanceNoticeDays must be at least 60 days")
    if int(promise.get("fixedTermMonths", 0)) < 1:
        raise PriceHistoryError("fixedTermMonths must be at least 1 month")


def load_and_validate_price_history(history_path=DEFAULT_PRICE_HISTORY_PATH,
                                    catalog_path=cloud_sizes.DEFAULT_CATALOG_PATH):
    """Verify price-promise terms and ensure every cloud-sizes.yaml price matches its latest history entry."""
    p = Path(history_path)
    raw = p.read_text(encoding="utf-8")
    data = json.loads(raw) if (p.suffix.lower() == ".json" or yaml is None) else yaml.safe_load(raw)
    if not isinstance(data, dict) or data.get("schemaVersion") != 1:
        raise PriceHistoryError(f"Invalid price history schema in {p}")
    _validate_price_promise_terms(data.get("promise") or {})

    history = data.get("history") or {}
    catalog = cloud_sizes.load_catalogue(catalog_path)["catalog"]
    for cat, items in catalog.items():
        for item in items:
            _validate_size_history_entries(cat, item, history)
    return data


def _month_bounds(year, month):
    start = datetime(year, month, 1, 0, 0, 0, tzinfo=timezone.utc)
    if month == 12:
        end = datetime(year + 1, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    else:
        end = datetime(year, month + 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    return start, end, monthrange(year, month)[1] * 24.0


def _finite_number(raw, label):
    if isinstance(raw, bool):
        raise ValueError(f"{label} must be a finite number, not bool")
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError(f"{label} must be finite, got {raw!r}")
    return val


def sla_credit_fraction(measured_pct, target_pct=99.5):
    """Return automatic SLA credit fraction (0.0 to 0.5) when availability drops below target."""
    measured = _finite_number(measured_pct, "measured_availability_pct")
    target = _finite_number(target_pct, "sla_target_pct")
    if not (0.0 <= measured <= 100.0) or not (0.0 < target <= 100.0):
        raise ValueError("SLA percentages must be within [0, 100] with target > 0")
    if measured >= target:
        return 0.0
    shortfall = target - measured
    if shortfall >= 4.5:
        return 0.50
    if shortfall >= 1.5:
        return 0.25
    return 0.10


def _validate_invoice_inputs(customer_country, eu_vat_valid, vat_rate, override_rates):
    if not isinstance(eu_vat_valid, bool):
        raise ValueError("eu_vat_valid must be a boolean")
    if not isinstance(customer_country, str) or not customer_country.strip():
        raise ValueError("customer_country must be a non-empty country code")
    vat_val = _finite_number(vat_rate, "vat_rate")
    if not (0.0 <= vat_val <= 1.0):
        raise ValueError(f"vat_rate must be within [0.0, 1.0], got {vat_val}")
    clean_overrides = dict(override_rates or {})
    for sz_key, raw_rate in clean_overrides.items():
        val = _finite_number(raw_rate, f"override_rates[{sz_key!r}]")
        if val < 0.0:
            raise ValueError(f"override_rates[{sz_key!r}] must be non-negative, got {val}")
    return vat_val, clean_overrides


def _build_invoice_line(row, period_start, period_end, month_hours, override_rates):
    iv_start = cp.parse_iso(row["started_at"])
    iv_end = cp.parse_iso(row["ended_at"]) if row["ended_at"] else period_end
    overlap_start = max(iv_start, period_start)
    overlap_end = min(iv_end, period_end)
    if overlap_end <= overlap_start:
        return None
    promised_rate = float(row["monthly_eur"])
    billed_rate = float(override_rates.get(row["size"], promised_rate))
    if billed_rate > promised_rate + 1e-9:
        raise PricePromiseViolationError(
            f"Refusing invoice line for {row['resource_id']} ({row['size']}): "
            f"rate {billed_rate:.2f} EUR exceeds order-time promised rate {promised_rate:.2f} EUR"
        )
    hours = (overlap_end - overlap_start).total_seconds() / 3600.0
    amount = round(billed_rate * (hours / month_hours), 2)
    return {
        "project_id": row["project_id"],
        "resource_id": row["resource_id"],
        "kind": row["kind"],
        "size": row["size"],
        "hours": round(hours, 4),
        "promised_monthly_eur": promised_rate,
        "billed_monthly_eur": billed_rate,
        "amount_eur": amount,
    }


def generate_monthly_invoice(plane, org_id, year, month, *,
                             customer_country="FR", eu_vat_valid=False,
                             vat_rate=0.20, override_rates=None,
                             measured_availability_pct=None, sla_target_pct=99.5):
    """Generate a deterministic monthly EUR invoice directly from locked metering_intervals.

    Never reads current catalog list prices for existing intervals (honors the order-time
    price promise of TODO §61). If override_rates supplies a higher rate than the locked
    order-time rate, raises PricePromiseViolationError.
    """
    period_start, period_end, month_hours = _month_bounds(year, month)
    vat_val, override_rates = _validate_invoice_inputs(
        customer_country, eu_vat_valid, vat_rate, override_rates
    )
    rows = plane.conn.execute(
        "SELECT * FROM metering_intervals WHERE org_id=? ORDER BY project_id ASC, started_at ASC",
        (org_id,),
    ).fetchall()

    lines = []
    subtotal_eur = 0.0
    for row in rows:
        line = _build_invoice_line(row, period_start, period_end, month_hours, override_rates)
        if line is None:
            continue
        subtotal_eur = round(subtotal_eur + line["amount_eur"], 2)
        lines.append(line)

    credit_items = []
    if measured_availability_pct is not None:
        frac = sla_credit_fraction(measured_availability_pct, target_pct=sla_target_pct)
        if frac > 0 and subtotal_eur > 0:
            credit_amt = round(-subtotal_eur * frac, 2)
            credit_items.append({
                "reason": (f"Automatic SLA credit: measured {measured_availability_pct:.2f}% "
                           f"< target {sla_target_pct:.2f}% ({int(frac * 100)}%)"),
                "amount_eur": credit_amt,
            })
            subtotal_eur = round(subtotal_eur + credit_amt, 2)

    reverse_charge = customer_country.upper() != "FR" and bool(eu_vat_valid)
    effective_vat_rate = 0.0 if reverse_charge else vat_val
    vat_eur = round(subtotal_eur * effective_vat_rate, 2)
    total_eur = round(subtotal_eur + vat_eur, 2)

    return {
        "org_id": org_id,
        "period": f"{year:04d}-{month:02d}",
        "currency": cloud_rate_card.currency(plane.conn),
        "lines": lines,
        "credits": credit_items,
        "subtotal_eur": subtotal_eur,
        "reverse_charge": reverse_charge,
        "vat_rate": effective_vat_rate,
        "vat_eur": vat_eur,
        "total_eur": total_eur,
    }
