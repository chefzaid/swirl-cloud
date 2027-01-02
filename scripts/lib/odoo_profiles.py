#!/usr/bin/env python3
"""Declarative Odoo Community business profiles with French localization (TODO §40).

Every profile uses strictly Community (LGPL-3) add-ons verified present in
Swirl Cloud's pinned Odoo Community image — zero Enterprise-only modules.
"""

from __future__ import annotations

from typing import Any

# Enterprise-only addons that must never enter a Community bootstrap profile.
FORBIDDEN_ENTERPRISE_MODULES: frozenset[str] = frozenset(
    {
        "account_accountant",
        "account_reports",
        "documents",
        "helpdesk",
        "knowledge",
        "planning",
        "sign",
        "studio",
        "timesheet_grid",
        "web_enterprise",
    }
)

ODOO_BUSINESS_PROFILES: dict[str, dict[str, Any]] = {
    "crm-sales": {
        "title": "CRM and Sales",
        "description": "Lead pipeline, customer directory, quotations, sales orders, and email templates.",
        "modules": ["contacts", "crm", "sale_management", "mail"],
        "requires": [],
    },
    "invoicing-accounting": {
        "title": "Invoicing and French Accounting",
        "description": "Invoicing, French chart of accounts (PCG), FEC export, Factur-X, and Community PDP e-invoicing readiness.",
        "modules": [
            "account",
            "l10n_fr_account",
            "l10n_fr_facturx_chorus_pro",
            "l10n_fr_pdp",
            "account_edi_ubl_cii",
        ],
        "requires": ["crm-sales"],
        "frenchLocalization": {
            "countryCode": "FR",
            "currency": "EUR",
            "lang": "fr_FR",
            "pdpModule": "l10n_fr_pdp",
            "pdpLicence": "LGPL-3",
        },
    },
    "projects-timesheets": {
        "title": "Projects and Timesheets",
        "description": "Project boards, task tracking, and billable employee timesheets.",
        "modules": ["project", "hr_timesheet", "sale_timesheet"],
        "requires": ["crm-sales"],
    },
    "hr": {
        "title": "Human Resources",
        "description": "Employee directory, departments, time off, expenses, and recruitment.",
        "modules": ["hr", "hr_holidays", "hr_expense", "hr_recruitment"],
        "requires": [],
    },
}


def _resolve_profile_order(selected_profiles: list[str]) -> list[str]:
    resolved_order: list[str] = []

    def _visit(name: str) -> None:
        if name not in ODOO_BUSINESS_PROFILES:
            raise ValueError(
                f"Unknown Odoo business profile {name!r}; expected one of {sorted(ODOO_BUSINESS_PROFILES)}"
            )
        if name in resolved_order:
            return
        for dep in ODOO_BUSINESS_PROFILES[name]["requires"]:
            _visit(dep)
        resolved_order.append(name)

    for prof in selected_profiles:
        _visit(prof)
    return resolved_order


def _append_unique_modules(modules: list[str], items: list[str]) -> None:
    for mod in items:
        if mod not in modules:
            modules.append(mod)


def _collect_odoo_modules(
    resolved_order: list[str],
    extra_modules: list[str] | None,
    include_french_localization: bool,
) -> list[str]:
    modules: list[str] = ["base"]
    for prof in resolved_order:
        _append_unique_modules(modules, ODOO_BUSINESS_PROFILES[prof]["modules"])
    if include_french_localization and "l10n_fr_account" not in modules:
        modules.append("l10n_fr_account")
    for mod in extra_modules or []:
        if mod in FORBIDDEN_ENTERPRISE_MODULES:
            raise ValueError(f"Module {mod!r} is Odoo Enterprise-only and forbidden in Community profiles")
        if mod not in modules:
            modules.append(mod)
    bad = [m for m in modules if m in FORBIDDEN_ENTERPRISE_MODULES]
    if bad:
        raise ValueError(f"Forbidden Enterprise-only modules detected: {bad}")
    return modules


def resolve_odoo_profiles(
    selected_profiles: list[str],
    *,
    extra_modules: list[str] | None = None,
    include_french_localization: bool = True,
) -> dict[str, Any]:
    """Resolve business profile names into a deduplicated Community module install list."""
    if not selected_profiles:
        raise ValueError("Select at least one Odoo business profile")

    resolved_order = _resolve_profile_order(selected_profiles)
    modules = _collect_odoo_modules(resolved_order, extra_modules, include_french_localization)

    return {
        "profiles": resolved_order,
        "modules": modules,
        "installArg": ",".join(modules),
        "frenchLocalization": include_french_localization,
        "countryCode": "FR" if include_french_localization else None,
        "currency": "EUR",
        "bootstrapCommand": [
            "odoo",
            "-d",
            "odoo",
            "--stop-after-init",
            "--without-demo=all",
            "-i",
            ",".join(modules),
        ],
    }
