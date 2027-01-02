#!/usr/bin/env python3
"""White-label MSP Partner Edition branding compiler, SVG XSS guard, WCAG contrast
calculator, EN/FR/DE Keycloak theme overrides, and reseller margin calculator (TODO §59, §66).
"""

from __future__ import annotations

import math
import re

import cloud_validation as cv

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}\Z")
DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9.-]+\.[a-z]{2,}\Z")
HEX_COLOR_RE = re.compile(r"^#([0-9a-fA-F]{6})\Z")
EMAIL_RE = cv.EMAIL_RE
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
MAX_SVG_BYTES = 65536
DANGEROUS_SVG_RE = re.compile(
    r"(<\s*(?:[a-z0-9_-]+:)?(?:script|iframe|foreignobject|object|embed|applet|animate[a-z]*|set|style|meta|link|base|handler|feimage)\b"
    r"|<\?"
    r"|<!\s*(?:doctype|entity)\b"
    r"|\bon[a-z]+\s*="
    r"|(?:javascript|vbscript|data)\s*:"
    r"|url\s*\(\s*['\"]?\s*(?:https?:|//|data:)"
    r"|(?:xlink:)?href\s*=\s*['\"]?\s*(?:https?:|//))",
    flags=re.IGNORECASE,
)
SUPPORTED_LANGUAGES = frozenset({"en", "fr", "de"})


class BrandingError(ValueError):
    """Raised when partner white-label branding violates security, format, or accessibility rules."""


def _srgb_channel(hex_pair: str) -> float:
    v = int(hex_pair, 16) / 255.0
    return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4


def relative_luminance(hex_color: str) -> float:
    m = HEX_COLOR_RE.fullmatch(hex_color)
    if not m:
        raise BrandingError(f"Color must be #RRGGBB hex, got {hex_color!r}")
    h = m.group(1)
    r = _srgb_channel(h[0:2])
    g = _srgb_channel(h[2:4])
    b = _srgb_channel(h[4:6])
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast_ratio(hex_a: str, hex_b: str) -> float:
    la = relative_luminance(hex_a)
    lb = relative_luminance(hex_b)
    hi, lo = (la, lb) if la >= lb else (lb, la)
    return round((hi + 0.05) / (lo + 0.05), 2)


def pick_wcag_foreground(bg_hex: str) -> tuple[str, float]:
    """Return a WCAG AA (>=4.5:1) foreground color (#FFFFFF or #111827) for bg_hex."""
    c_white = contrast_ratio(bg_hex, "#FFFFFF")
    c_dark = contrast_ratio(bg_hex, "#111827")
    if c_white >= c_dark and c_white >= 4.5:
        return "#FFFFFF", c_white
    if c_dark >= 4.5:
        return "#111827", c_dark
    raise BrandingError(
        f"Color {bg_hex!r} fails WCAG AA 4.5:1 contrast against both white ({c_white}) and dark ({c_dark})"
    )


def validate_svg_logo(svg: str) -> str:
    text = str(svg or "").strip()
    if not text:
        return ""
    if len(text.encode("utf-8")) > MAX_SVG_BYTES:
        raise BrandingError(f"logoSvg exceeds maximum size of {MAX_SVG_BYTES} bytes")
    if not (text.startswith("<svg") and text.endswith("</svg>")):
        raise BrandingError("logoSvg must be a complete <svg>...</svg> element")
    if DANGEROUS_SVG_RE.search(text):
        raise BrandingError("logoSvg contains forbidden element, event handler, external reference, or active URI")
    return text


def _parse_finite_float(raw, label: str) -> float:
    if isinstance(raw, bool):
        raise BrandingError(f"{label} must be a finite number")
    try:
        val = float(raw)
    except (TypeError, ValueError):
        raise BrandingError(f"{label} must be a finite number") from None
    if not math.isfinite(val):
        raise BrandingError(f"{label} must be a finite number")
    return val


_KEYCLOAK_MSG_TEMPLATES = {
    "en": ("Sign in to {brand}", "{brand} Cloud Portal"),
    "fr": ("Connexion a {brand}", "Portail Cloud {brand}"),
    "de": ("Anmeldung bei {brand}", "{brand} Cloud-Portal"),
}


def _parse_partner_languages(raw_languages) -> list[str]:
    if raw_languages is None:
        languages = ["en", "fr"]
    elif isinstance(raw_languages, list):
        languages = list(raw_languages)
    else:
        raise BrandingError("languages must be a list of language codes")
    unknown_langs = sorted(set(languages) - SUPPORTED_LANGUAGES)
    if unknown_langs:
        raise BrandingError(f"Unsupported languages: {', '.join(unknown_langs)}")
    return languages


def _validate_partner_spec(spec: dict) -> tuple[str, str, str, str, str, str, list[str], float]:
    brand_name = str(spec.get("brandName", "")).strip()
    slug = str(spec.get("slug", "")).strip().lower()
    domain = str(spec.get("domain", "")).strip().lower()
    support_email = str(spec.get("supportEmail", "")).strip()
    primary = str(spec.get("primaryColor", "#0F4C81")).strip()
    accent = str(spec.get("accentColor", "#1B7A6E")).strip()
    languages = _parse_partner_languages(spec.get("languages"))
    margin_pct = _parse_finite_float(spec.get("marginPct", 20.0), "marginPct")

    if not brand_name or len(brand_name) > 80 or CONTROL_CHAR_RE.search(brand_name):
        raise BrandingError("brandName must be 1..80 single-line characters without control characters")
    if not SLUG_RE.fullmatch(slug):
        raise BrandingError(f"Invalid partner slug {slug!r}")
    if not DOMAIN_RE.fullmatch(domain) or ".." in domain:
        raise BrandingError(f"Invalid partner domain {domain!r}")
    if not EMAIL_RE.fullmatch(support_email) or len(support_email) > 254 or CONTROL_CHAR_RE.search(support_email):
        raise BrandingError(f"Invalid supportEmail {support_email!r}")
    if not (0.0 <= margin_pct <= 80.0):
        raise BrandingError(f"marginPct must be in [0, 80], got {margin_pct}")
    return brand_name, slug, domain, support_email, primary, accent, languages, margin_pct


def compile_partner_branding(spec: dict) -> dict:
    """Validate white-label partner specification and render portal CSS + Keycloak i18n properties."""
    brand_name, slug, domain, support_email, primary, accent, languages, margin_pct = _validate_partner_spec(spec)
    fg_primary, ratio_primary = pick_wcag_foreground(primary)
    fg_accent, ratio_accent = pick_wcag_foreground(accent)
    safe_svg = validate_svg_logo(spec.get("logoSvg", ""))

    portal_css = (
        ":root {\n"
        f"  --brand-primary: {primary};\n"
        f"  --brand-primary-fg: {fg_primary};\n"
        f"  --brand-accent: {accent};\n"
        f"  --brand-accent-fg: {fg_accent};\n"
        "}\n"
    )
    prop_brand = brand_name.replace("\\", "\\\\")
    prop_email = support_email.replace("\\", "\\\\")
    keycloak_messages = {
        f"messages_{lang}.properties": (
            f"loginTitle={title_tpl.format(brand=prop_brand)}\n"
            f"loginAccountTitle={acct_tpl.format(brand=prop_brand)}\n"
            f"supportContact={prop_email}\n"
        )
        for lang, (title_tpl, acct_tpl) in _KEYCLOAK_MSG_TEMPLATES.items()
        if lang in languages
    }

    return {
        "brandName": brand_name,
        "slug": slug,
        "domain": domain,
        "supportEmail": support_email,
        "languages": sorted(languages),
        "marginPct": margin_pct,
        "contrast": {
            "primary": {"foreground": fg_primary, "ratio": ratio_primary},
            "accent": {"foreground": fg_accent, "ratio": ratio_accent},
        },
        "logoSvg": safe_svg,
        "portalCss": portal_css,
        "keycloakMessages": keycloak_messages,
    }


def compute_partner_invoice_margin(wholesale_eur: float, margin_pct: float) -> dict:
    """Calculate transparent partner wholesale, margin, and retail customer pricing."""
    wholesale_eur = _parse_finite_float(wholesale_eur, "wholesale_eur")
    margin_pct = _parse_finite_float(margin_pct, "margin_pct")
    if wholesale_eur < 0 or not (0.0 <= margin_pct <= 80.0):
        raise BrandingError("Invalid wholesale_eur or margin_pct")
    margin_eur = round(wholesale_eur * (margin_pct / 100.0), 2)
    retail_eur = round(wholesale_eur + margin_eur, 2)
    return {
        "currency": "EUR",
        "wholesale_eur": round(wholesale_eur, 2),
        "margin_pct": margin_pct,
        "partner_margin_eur": margin_eur,
        "customer_retail_eur": retail_eur,
    }


PARTNER_BRANDING_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS active_partner_branding (
    id TEXT PRIMARY KEY,
    brand_name TEXT NOT NULL,
    slug TEXT NOT NULL,
    domain TEXT NOT NULL,
    support_email TEXT NOT NULL,
    primary_color TEXT NOT NULL,
    accent_color TEXT NOT NULL,
    portal_css TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def ensure_branding_schema(plane) -> None:
    plane.conn.executescript(PARTNER_BRANDING_SCHEMA_SQL)
    plane.conn.commit()


def apply_runtime_branding(plane, spec: dict, *, actor: str = "admin") -> dict:
    compiled = compile_partner_branding(spec)
    ensure_branding_schema(plane)
    now_s = cv.utc_now_iso()
    primary = str(spec.get("primaryColor", "#0F4C81")).strip()
    accent = str(spec.get("accentColor", "#1B7A6E")).strip()
    plane.conn.execute(
        """
        INSERT INTO active_partner_branding
          (id, brand_name, slug, domain, support_email, primary_color, accent_color, portal_css, updated_by, updated_at)
        VALUES ('default', ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          brand_name = excluded.brand_name,
          slug = excluded.slug,
          domain = excluded.domain,
          support_email = excluded.support_email,
          primary_color = excluded.primary_color,
          accent_color = excluded.accent_color,
          portal_css = excluded.portal_css,
          updated_by = excluded.updated_by,
          updated_at = excluded.updated_at
        """,
        (
            compiled["brandName"], compiled["slug"], compiled["domain"], compiled["supportEmail"],
            primary, accent, compiled["portalCss"], actor, now_s,
        ),
    )
    plane.conn.commit()
    return {
        "active": True,
        "brandName": compiled["brandName"],
        "slug": compiled["slug"],
        "domain": compiled["domain"],
        "supportEmail": compiled["supportEmail"],
        "primaryColor": primary,
        "accentColor": accent,
        "updatedBy": actor,
        "updatedAt": now_s,
    }


def get_runtime_branding(plane) -> dict:
    ensure_branding_schema(plane)
    row = plane.conn.execute(
        "SELECT brand_name, slug, domain, support_email, primary_color, accent_color, updated_by, updated_at FROM active_partner_branding WHERE id = 'default'"
    ).fetchone()
    if not row:
        return {"active": False}
    return {
        "active": True,
        "brandName": row[0],
        "slug": row[1],
        "domain": row[2],
        "supportEmail": row[3],
        "primaryColor": row[4],
        "accentColor": row[5],
        "updatedBy": row[6],
        "updatedAt": row[7],
    }


DEFAULT_KEYCLOAK_PARTNER_CSS = (
    "/* Default login theme (managed dynamically by Cloud Console Partner Studio) */\n"
)


def render_keycloak_override_css(*, primary_color: str, accent_color: str, brand_name: str = "") -> str:
    """Render sanitized Keycloak login CSS variable overrides from validated hex colors."""
    p = str(primary_color or "").strip()
    a = str(accent_color or "").strip()
    if not HEX_COLOR_RE.fullmatch(p) or not HEX_COLOR_RE.fullmatch(a):
        raise BrandingError("primaryColor and accentColor must be #RRGGBB hex values")
    safe_brand = re.sub(r"[^A-Za-z0-9 ._-]+", "", str(brand_name or "Partner")).strip()[:64] or "Partner"
    return (
        f"/* Dynamic partner login theme override ({safe_brand}) */\n"
        ":root,\n"
        ":root.pf-v5-theme-dark {\n"
        f"    --swirl-primary: {p};\n"
        f"    --swirl-cta: {p};\n"
        f"    --swirl-cta-hover: {a};\n"
        f"    --swirl-highlight: {a};\n"
        f"    --keycloak-card-top-color: {p};\n"
        "}\n"
    )


def reset_runtime_branding(plane) -> dict:
    ensure_branding_schema(plane)
    plane.conn.execute("DELETE FROM active_partner_branding WHERE id = 'default'")
    plane.conn.commit()
    return {"active": False, "reset": True}
