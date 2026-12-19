#!/usr/bin/env python3
"""Hardware-inflation margin stress-tester for the Swirl Cloud Price Promise (TODO §66, §61).

Separates the fixed-for-term Swirl Cloud platform & support fee from underlying
server hardware cost:
  - ``byos``: customer brings own servers -> upstream rented-server hikes have EUR 0.00 impact.
  - ``rented-passthrough``: platform fee locked for term; rented bare-metal cost billed at
    transparent provider pass-through (zero hidden markup) so upstream hikes never create a loss.
  - ``owned-or-committed``: hardware owned or on multi-year fixed commitment -> fixed price
    for term with zero upstream spot-price exposure.
  - ``fixed-all-in-rented`` (legacy anti-pattern): detects underwater contracts immediately.
"""

from __future__ import annotations

import math

ALLOWED_MODELS = frozenset({
    "byos",
    "rented-passthrough",
    "owned-or-committed",
    "fixed-all-in-rented",
})


class PricingStressError(ValueError):
    """Raised on malformed contract or shock parameters."""


def _nonneg_finite_float(value: object, label: str) -> float:
    if isinstance(value, bool):
        raise PricingStressError(f"{label} must be a finite non-negative number, not boolean")
    try:
        num = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise PricingStressError(f"{label} must be a finite non-negative number, got {value!r}") from None
    if not math.isfinite(num) or num < 0.0:
        raise PricingStressError(f"{label} must be a finite non-negative number, got {value!r}")
    return num


def simulate_server_cost_shock(
    contracts: list[dict],
    *,
    rented_server_increase_pct: float = 50.0,
) -> dict:
    """Simulate an upstream rented-server price increase across a portfolio of contracts."""
    shock_pct = _nonneg_finite_float(rented_server_increase_pct, "rented_server_increase_pct")
    factor = 1.0 + (shock_pct / 100.0)
    results: list[dict] = []
    underwater: list[str] = []

    for c in contracts:
        cid = str(c["contract_id"])
        model = str(c["hardware_model"])
        if model not in ALLOWED_MODELS:
            raise PricingStressError(f"Unknown hardware_model {model!r} on contract {cid!r}")
        platform_fee = round(_nonneg_finite_float(c["platform_fee_eur"], f"{cid}.platform_fee_eur"), 2)
        base_hw_cost = round(_nonneg_finite_float(c.get("base_hardware_cost_eur", 0.0), f"{cid}.base_hardware_cost_eur"), 2)
        op_overhead = round(_nonneg_finite_float(c.get("support_delivery_cost_eur", 0.0), f"{cid}.support_delivery_cost_eur"), 2)

        if model == "byos":
            new_hw_cost = 0.0
            customer_hw_bill = 0.0
            customer_total = platform_fee
            hw_passthrough_delta = 0.0
        elif model == "owned-or-committed":
            new_hw_cost = base_hw_cost
            customer_hw_bill = round(
                _nonneg_finite_float(c.get("billed_hardware_eur", base_hw_cost), f"{cid}.billed_hardware_eur"),
                2,
            )
            customer_total = round(platform_fee + customer_hw_bill, 2)
            hw_passthrough_delta = 0.0
        elif model == "rented-passthrough":
            new_hw_cost = round(base_hw_cost * factor, 2)
            customer_hw_bill = new_hw_cost
            customer_total = round(platform_fee + customer_hw_bill, 2)
            hw_passthrough_delta = round(new_hw_cost - base_hw_cost, 2)
        else:  # fixed-all-in-rented (anti-pattern)
            new_hw_cost = round(base_hw_cost * factor, 2)
            customer_hw_bill = round(
                _nonneg_finite_float(c.get("billed_hardware_eur", base_hw_cost), f"{cid}.billed_hardware_eur"),
                2,
            )
            customer_total = round(platform_fee + customer_hw_bill, 2)
            hw_passthrough_delta = 0.0

        gross_margin = round(customer_total - new_hw_cost - op_overhead, 2)
        if gross_margin < 0.0:
            underwater.append(cid)

        results.append({
            "contract_id": cid,
            "hardware_model": model,
            "fixed_platform_fee_eur": platform_fee,
            "base_hardware_cost_eur": base_hw_cost,
            "shocked_hardware_cost_eur": new_hw_cost,
            "customer_hardware_line_eur": customer_hw_bill,
            "passthrough_delta_shown_eur": hw_passthrough_delta,
            "customer_total_eur": customer_total,
            "gross_margin_eur": gross_margin,
            "profitable": gross_margin >= 0.0,
        })

    return {
        "rented_server_increase_pct": shock_pct,
        "total_contracts": len(results),
        "underwater_contracts": underwater,
        "survives_shock_without_loss": len(underwater) == 0,
        "total_gross_margin_eur": round(sum(r["gross_margin_eur"] for r in results), 2),
        "contracts": results,
    }
