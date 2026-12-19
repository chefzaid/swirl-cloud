#!/usr/bin/env python3
"""Tests for white-label MSP Partner Edition branding compiler, SVG XSS guard, and reseller margins."""

from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import partner_branding as pb  # noqa: E402


class PartnerBrandingTests(unittest.TestCase):
    def test_trilingual_white_label_compilation_and_margin(self) -> None:
        out = pb.compile_partner_branding({
            "brandName": "AlpenCloud GmbH",
            "slug": "alpencloud",
            "domain": "cloud.alpen-msp.de",
            "supportEmail": "support@alpen-msp.de",
            "primaryColor": "#0A3D62",
            "accentColor": "#0B6E4F",
            "languages": ["en", "fr", "de"],
            "marginPct": 25.0,
            "logoSvg": '<svg viewBox="0 0 32 32"><rect width="32" height="32" fill="#0A3D62"/></svg>',
        })
        self.assertEqual(out["contrast"]["primary"]["foreground"], "#FFFFFF")
        self.assertGreaterEqual(out["contrast"]["primary"]["ratio"], 4.5)
        self.assertIn("messages_de.properties", out["keycloakMessages"])
        self.assertIn("Anmeldung bei AlpenCloud GmbH", out["keycloakMessages"]["messages_de.properties"])
        self.assertNotIn("swirl", out["portalCss"].lower())
        for msg in out["keycloakMessages"].values():
            self.assertNotIn("swirl", msg.lower())

        m = pb.compute_partner_invoice_margin(1000.0, 25.0)
        self.assertEqual(m["partner_margin_eur"], 250.0)
        self.assertEqual(m["customer_retail_eur"], 1250.0)

    def test_svg_xss_vectors_rejected(self) -> None:
        base = {
            "brandName": "Test MSP",
            "slug": "test-msp",
            "domain": "cloud.test-msp.eu",
            "supportEmail": "ops@test-msp.eu",
            "primaryColor": "#0F4C81",
        }
        for bad_svg in (
            '<svg><script>alert(1)</script></svg>',
            '<svg onload="fetch(1)"></svg>',
            '<svg><a href="javascript:alert(1)">x</a></svg>',
            '<svg><foreignObject><div>xss</div></foreignObject></svg>',
            '<svg><animate onbegin="alert(1)" attributeName="x"/></svg>',
            '<svg><set attributeName="href" to="javascript:alert(1)"/></svg>',
            '<svg><object data="data:text/html,<script>alert(1)</script>"></object></svg>',
            '<svg><embed src="https://evil.example/x.svg"/></svg>',
            '<svg><style>@import url(https://evil.example/x.css);</style></svg>',
            '<svg><use href="https://evil.example/sprite.svg#a"/></svg>',
            '<svg><image xlink:href="data:image/svg+xml;base64,PHN2Zz4="/></svg>',
            '<svg><!DOCTYPE foo [<!ENTITY xxe "boom">]></svg>',
            '<svg><svg:script>alert(1)</svg:script></svg>',
            '<svg><?xml-stylesheet type="text/xsl" href="https://evil.example/x.xsl"?></svg>',
            '<svg>' + ('a' * 70000) + '</svg>',
        ):
            with self.assertRaises(pb.BrandingError, msg=f"Should reject SVG: {bad_svg[:60]}"):
                pb.compile_partner_branding({**base, "logoSvg": bad_svg})

    def test_brand_name_properties_injection_and_non_finite_margin_rejected(self) -> None:
        base = {
            "brandName": "Safe MSP",
            "slug": "safe-msp",
            "domain": "cloud.safe-msp.eu",
            "supportEmail": "ops@safe-msp.eu",
            "primaryColor": "#0F4C81",
        }
        for bad_name in ("Acme\nloginTitle=Hacked", "Acme\r\nfoo=bar", "A" * 81):
            with self.assertRaises(pb.BrandingError):
                pb.compile_partner_branding({**base, "brandName": bad_name})
        for bad_margin in (float("nan"), float("inf"), True, "twenty"):
            with self.assertRaises(pb.BrandingError):
                pb.compile_partner_branding({**base, "marginPct": bad_margin})
        with self.assertRaises(pb.BrandingError):
            pb.compute_partner_invoice_margin(float("nan"), 10.0)


if __name__ == "__main__":
    unittest.main()
