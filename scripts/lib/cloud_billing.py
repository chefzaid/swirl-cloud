#!/usr/bin/env python3
"""Monthly EUR invoicing with order-time price-promise enforcement and automatic SLA credits (TODO §55, §60, §61)."""

from calendar import monthrange
from datetime import datetime, timezone

import cloud_control_plane as cp


class PricePromiseViolationError(RuntimeError):
    """Raised if an invoice line attempts to bill above the order-time promised monthly rate."""


def _month_bounds(year, month):
    start = datetime(year, month, 1, 0, 0, 0, tzinfo=timezone.utc)
    if month == 12:
        end = datetime(year + 1, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    else:
        end = datetime(year, month + 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    return start, end, monthrange(year, month)[1] * 24.0


def sla_credit_fraction(measured_pct, target_pct=99.5):
    """Return automatic SLA credit fraction (0.0 to 0.5) when availability drops below target."""
    if measured_pct >= target_pct:
        return 0.0
    shortfall = target_pct - measured_pct
    if shortfall >= 4.5:
        return 0.50
    if shortfall >= 1.5:
        return 0.25
    return 0.10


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
    override_rates = dict(override_rates or {})
    rows = plane.conn.execute(
        "SELECT * FROM metering_intervals WHERE org_id=? ORDER BY project_id ASC, started_at ASC",
        (org_id,),
    ).fetchall()

    lines = []
    subtotal_eur = 0.0
    for row in rows:
        iv_start = cp.parse_iso(row["started_at"])
        iv_end = cp.parse_iso(row["ended_at"]) if row["ended_at"] else period_end
        overlap_start = max(iv_start, period_start)
        overlap_end = min(iv_end, period_end)
        if overlap_end <= overlap_start:
            continue

        promised_rate = float(row["monthly_eur"])
        billed_rate = float(override_rates.get(row["size"], promised_rate))
        if billed_rate > promised_rate + 1e-9:
            raise PricePromiseViolationError(
                f"Refusing invoice line for {row['resource_id']} ({row['size']}): "
                f"rate {billed_rate:.2f} EUR exceeds order-time promised rate {promised_rate:.2f} EUR"
            )
        hours = (overlap_end - overlap_start).total_seconds() / 3600.0
        amount = round(billed_rate * (hours / month_hours), 2)
        subtotal_eur = round(subtotal_eur + amount, 2)
        lines.append({
            "project_id": row["project_id"],
            "resource_id": row["resource_id"],
            "kind": row["kind"],
            "size": row["size"],
            "hours": round(hours, 4),
            "promised_monthly_eur": promised_rate,
            "billed_monthly_eur": billed_rate,
            "amount_eur": amount,
        })

    credits = []
    if measured_availability_pct is not None:
        frac = sla_credit_fraction(float(measured_availability_pct), target_pct=float(sla_target_pct))
        if frac > 0 and subtotal_eur > 0:
            credit_amt = round(-subtotal_eur * frac, 2)
            credits.append({
                "reason": (f"Automatic SLA credit: measured {measured_availability_pct:.2f}% "
                           f"< target {sla_target_pct:.2f}% ({int(frac * 100)}%)"),
                "amount_eur": credit_amt,
            })
            subtotal_eur = round(subtotal_eur + credit_amt, 2)

    reverse_charge = customer_country.upper() != "FR" and bool(eu_vat_valid)
    effective_vat_rate = 0.0 if reverse_charge else float(vat_rate)
    vat_eur = round(subtotal_eur * effective_vat_rate, 2)
    total_eur = round(subtotal_eur + vat_eur, 2)

    return {
        "org_id": org_id,
        "period": f"{year:04d}-{month:02d}",
        "currency": "EUR",
        "lines": lines,
        "credits": credits,
        "subtotal_eur": subtotal_eur,
        "reverse_charge": reverse_charge,
        "vat_rate": effective_vat_rate,
        "vat_eur": vat_eur,
        "total_eur": total_eur,
    }
