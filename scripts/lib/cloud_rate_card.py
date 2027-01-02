#!/usr/bin/env python3
"""Operator-editable rate card layered over the canonical size catalogue (TODO §67 B).

Enterprises that host Swirl Cloud on their own servers set their own currency,
per-size monthly prices and live metering unit rates without editing
``config/cloud-sizes.yaml``. Overrides live in the control-plane database:

- ``rate_card_prices`` holds one monthly price per (category, size) that
  replaces the catalogue price for new orders, quotes and resizes;
- ``rate_card_settings`` holds the display currency and the unit rates used by
  live Prometheus namespace metering and sealed metered invoices.

Existing resources keep the price locked at order time (price promise), because
the control plane stores ``monthly_eur`` on each resource and metering interval
and never re-reads the rate card for them.
"""

import copy
import json
import math
import re

import cloud_sizes
from cloud_validation import utc_now_iso as _now_iso

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS rate_card_prices (
    category TEXT NOT NULL,
    size_name TEXT NOT NULL,
    monthly_eur REAL NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (category, size_name)
);
CREATE TABLE IF NOT EXISTS rate_card_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

DEFAULT_CURRENCY = "EUR"
# Transparent unit rates: cluster metering (vCPU, RAM GiB, PVC GiB, off-site
# backup GiB, GPU card per month) and local sovereign AI gateway token prices.
DEFAULT_METERING_RATES = {
    "vcpuMonthly": 5.0,
    "ramGiBMonthly": 2.0,
    "storageGiBMonthly": 0.10,
    "backupGiBMonthly": 0.03,
    "gpuMonthly": 250.0,
    "aiInputPer1MTokens": 0.20,
    "aiOutputPer1MTokens": 0.60,
}
METERING_LABELS = {
    "vcpuMonthly": "vCPU requested (per core, per month)",
    "ramGiBMonthly": "RAM in use (per GiB, per month)",
    "storageGiBMonthly": "Persistent volume requested (per GiB, per month)",
    "backupGiBMonthly": "Off-site backup storage (per GiB, per month)",
    "gpuMonthly": "Dedicated GPU accelerator (per card, per month)",
    "aiInputPer1MTokens": "Local AI gateway prompt input (per 1M tokens)",
    "aiOutputPer1MTokens": "Local AI gateway completion output (per 1M tokens)",
}
MAX_MONTHLY_PRICE = 1_000_000.0
MAX_UNIT_RATE = 100_000.0
CURRENCY_RE = re.compile(r"^[A-Z]{3}\Z")


class RateCardError(ValueError):
    """Raised when a rate-card change is invalid."""


def ensure_schema(conn):
    conn.executescript(SCHEMA_SQL)


def _number(value, label, *, minimum, maximum, allow_zero):
    if isinstance(value, bool):
        raise RateCardError(f"{label} must be a number")
    try:
        num = float(value)
    except (TypeError, ValueError):
        raise RateCardError(f"{label} must be a number") from None
    if not math.isfinite(num):
        raise RateCardError(f"{label} must be finite")
    if num < minimum or (num == 0 and not allow_zero):
        raise RateCardError(f"{label} must be {'at least' if allow_zero else 'greater than'} {minimum}")
    if num > maximum:
        raise RateCardError(f"{label} must not exceed {maximum:g}")
    return round(num, 4)


def _price_overrides(conn):
    rows = conn.execute("SELECT category, size_name, monthly_eur FROM rate_card_prices").fetchall()
    return {(r["category"], r["size_name"]): float(r["monthly_eur"]) for r in rows}


def _settings(conn):
    rows = conn.execute("SELECT key, value_json FROM rate_card_settings").fetchall()
    return {r["key"]: json.loads(r["value_json"]) for r in rows}


def currency(conn):
    return str(_settings(conn).get("currency") or DEFAULT_CURRENCY)


def metering_rates(conn):
    """Return the effective live-metering unit rates (defaults merged with overrides)."""
    stored = _settings(conn).get("metering") or {}
    return {key: float(stored.get(key, default)) for key, default in DEFAULT_METERING_RATES.items()}


def apply_to_entry(conn, category, entry):
    """Return a copy of one catalogue size entry with its effective monthly price."""
    out = dict(entry)
    override = _price_overrides(conn).get((category, out.get("name")))
    if override is not None:
        out["catalogueMonthlyEur"] = float(entry["monthlyEur"])
        out["monthlyEur"] = override
    return out


def effective_sizes(conn, catalogue_path, category=None):
    """Return list_sizes()-shaped data with overrides applied (all categories or one)."""
    overrides = _price_overrides(conn)

    def _apply(cat, entries):
        result = []
        for entry in entries:
            item = dict(entry)
            price = overrides.get((cat, item["name"]))
            if price is not None:
                item["catalogueMonthlyEur"] = float(entry["monthlyEur"])
                item["monthlyEur"] = price
            result.append(item)
        return result

    if category is None:
        data = cloud_sizes.list_sizes(None, path=catalogue_path)
        return {cat: _apply(cat, entries) for cat, entries in data.items()}
    return _apply(category, cloud_sizes.list_sizes(category, path=catalogue_path))


def snapshot(conn, catalogue_path):
    """Full rate card: currency, metering rates and every size with its catalogue and effective price."""
    overrides = _price_overrides(conn)
    stored = _settings(conn)
    data = cloud_sizes.list_sizes(None, path=catalogue_path)
    sizes = []
    for cat in cloud_sizes.CATEGORIES:
        for entry in data.get(cat, []):
            key = (cat, entry["name"])
            sizes.append({
                "category": cat,
                "name": entry["name"],
                "catalogueMonthlyEur": float(entry["monthlyEur"]),
                "monthlyEur": overrides.get(key, float(entry["monthlyEur"])),
                "overridden": key in overrides,
            })
    rates = metering_rates(conn)
    return {
        "currency": str(stored.get("currency") or DEFAULT_CURRENCY),
        "defaultCurrency": DEFAULT_CURRENCY,
        "metering": [
            {"key": key, "label": METERING_LABELS[key], "default": DEFAULT_METERING_RATES[key],
             "value": rates[key], "overridden": key in (stored.get("metering") or {})}
            for key in DEFAULT_METERING_RATES
        ],
        "sizes": sizes,
        "overrideCount": len(overrides) + len(stored.get("metering") or {}) + (1 if "currency" in stored else 0),
        "pricePromise": "Existing resources keep the price locked at order time; changes apply to new orders, quotes, resizes and metering.",
    }


def _validate_effective_catalogue(catalogue_path, prices):
    """Reject overrides that break the catalogue's own rules (price inversion inside a family)."""
    raw = cloud_sizes.load_catalogue(catalogue_path)
    candidate = copy.deepcopy(raw)
    for cat, entries in candidate["catalog"].items():
        for entry in entries:
            price = prices.get((cat, entry["name"]))
            if price is not None:
                entry["monthlyEur"] = price
    try:
        cloud_sizes.validate_catalogue(candidate)
    except cloud_sizes.SizeCatalogueError as exc:
        raise RateCardError(str(exc)) from None


def _apply_metering_overrides(new_metering, metering):
    if not isinstance(metering, dict):
        raise RateCardError("metering must be an object of unit rates")
    for key, value in metering.items():
        if key not in DEFAULT_METERING_RATES:
            raise RateCardError(f"Unknown metering rate {key!r}; choose from {', '.join(DEFAULT_METERING_RATES)}")
        if value is None:
            new_metering.pop(key, None)
            continue
        rate = _number(value, f"metering.{key}", minimum=0.0, maximum=MAX_UNIT_RATE, allow_zero=True)
        if rate == DEFAULT_METERING_RATES[key]:
            new_metering.pop(key, None)
        else:
            new_metering[key] = rate


def _apply_single_price_override(prices, item, defaults, known_sizes):
    if not isinstance(item, dict):
        raise RateCardError("each price must be an object")
    key = (str(item.get("category") or ""), str(item.get("name") or ""))
    if key not in known_sizes:
        raise RateCardError(f"Unknown size {key[0]}/{key[1]}")
    value = item.get("monthlyEur")
    if value is None:
        prices.pop(key, None)
        return
    price = _number(value, f"{key[0]}/{key[1]} monthly price", minimum=0.0,
                    maximum=MAX_MONTHLY_PRICE, allow_zero=False)
    if price == defaults[key]:
        prices.pop(key, None)
    else:
        prices[key] = price


def _apply_price_overrides(prices, items, catalogue, known_sizes):
    if not isinstance(items, list):
        raise RateCardError("prices must be a list of {category, name, monthlyEur}")
    if len(items) > 1000:
        raise RateCardError("prices accepts at most 1000 entries per change")
    defaults = {(cat, e["name"]): float(e["monthlyEur"]) for cat, entries in catalogue.items() for e in entries}
    for item in items:
        _apply_single_price_override(prices, item, defaults, known_sizes)


def _persist_rate_card(conn, prices, new_currency, new_metering, *, actor, ts):
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("DELETE FROM rate_card_prices")
        for (cat, name), price in sorted(prices.items()):
            conn.execute(
                "INSERT INTO rate_card_prices (category, size_name, monthly_eur, updated_by, updated_at) VALUES (?, ?, ?, ?, ?)",
                (cat, name, price, actor, ts),
            )
        conn.execute("DELETE FROM rate_card_settings")
        if new_currency:
            conn.execute(
                "INSERT INTO rate_card_settings (key, value_json, updated_by, updated_at) VALUES ('currency', ?, ?, ?)",
                (json.dumps(new_currency), actor, ts),
            )
        if new_metering:
            conn.execute(
                "INSERT INTO rate_card_settings (key, value_json, updated_by, updated_at) VALUES ('metering', ?, ?, ?)",
                (json.dumps(new_metering, sort_keys=True), actor, ts),
            )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


def _parse_currency_override(raw_currency) -> str | None:
    code = str(raw_currency or "").strip().upper()
    if not CURRENCY_RE.fullmatch(code):
        raise RateCardError("currency must be a three-letter ISO 4217 code, for example EUR or CHF")
    return None if code == DEFAULT_CURRENCY else code


def _validate_apply_body(body) -> bool:
    if not isinstance(body, dict):
        raise RateCardError("Request body must be a JSON object")
    unknown = set(body) - {"currency", "metering", "prices", "replace"}
    if unknown:
        raise RateCardError(f"Unknown field(s): {', '.join(sorted(unknown))}")
    raw_replace = body.get("replace", False)
    if not isinstance(raw_replace, bool):
        raise RateCardError("replace must be a boolean")
    return raw_replace


def apply_changes(conn, catalogue_path, body, *, actor):
    """Validate and persist a rate-card change atomically; return (before, after) snapshots.

    ``body`` keys (all optional): ``currency`` (ISO 4217 code), ``metering``
    ({key: rate}), ``prices`` ([{category, name, monthlyEur}]; a null or
    missing ``monthlyEur`` removes that override), ``replace`` (true resets
    every override first, for imports).
    """
    replace = _validate_apply_body(body)
    catalogue = cloud_sizes.list_sizes(None, path=catalogue_path)
    known_sizes = {(cat, e["name"]) for cat, entries in catalogue.items() for e in entries}

    prices = {} if replace else _price_overrides(conn)
    stored = {} if replace else _settings(conn)
    new_currency = stored.get("currency")
    new_metering = dict(stored.get("metering") or {})

    if "currency" in body:
        new_currency = _parse_currency_override(body["currency"])

    if "metering" in body:
        _apply_metering_overrides(new_metering, body["metering"])
    if "prices" in body:
        _apply_price_overrides(prices, body["prices"], catalogue, known_sizes)

    _validate_effective_catalogue(catalogue_path, prices)

    before = snapshot(conn, catalogue_path)
    _persist_rate_card(conn, prices, new_currency, new_metering, actor=actor, ts=_now_iso())
    return before, snapshot(conn, catalogue_path)


def reset(conn, catalogue_path, *, actor):
    """Remove every override; return (before, after) snapshots."""
    return apply_changes(conn, catalogue_path, {"replace": True}, actor=actor)


def audit_summary(snap):
    """Compact, diff-friendly view of a snapshot for audit_events before/after JSON."""
    return {
        "currency": snap["currency"],
        "metering": {m["key"]: m["value"] for m in snap["metering"] if m["overridden"]},
        "prices": {f"{s['category']}/{s['name']}": s["monthlyEur"] for s in snap["sizes"] if s["overridden"]},
    }
