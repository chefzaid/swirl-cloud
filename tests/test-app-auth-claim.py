#!/usr/bin/env python3
"""Tests for Sign-In as a Claim (Keycloak customer-realm & dedicated-realm OIDC compiler)."""

from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import app_auth_claim as aac  # noqa: E402


class AppAuthClaimTests(unittest.TestCase):
    def test_customer_realm_and_dedicated_realm_compilation(self) -> None:
        # 1) Shared customer realm confidential client
        shared = aac.compile_auth_claim(
            org_id="acme",
            app_name="portal",
            namespace="tenant-acme-prod",
            keycloak_base_url="https://auth.example.eu",
            claim={
                "mode": "customer-realm",
                "redirectUris": ["https://portal.acme.example.eu/auth/callback"],
                "branding": {"displayName": "Acme Portal", "primaryColor": "#1A5FB4"},
            },
        )
        self.assertEqual(shared["realm"], "customers")
        self.assertIsNone(shared["keycloakRealm"])
        self.assertEqual(shared["keycloakClient"]["attributes"]["pkce.code.challenge.method"], "S256")
        self.assertFalse(shared["keycloakClient"]["directAccessGrantsEnabled"])
        self.assertEqual(shared["configMap"]["data"]["OIDC_ISSUER_URL"], "https://auth.example.eu/realms/customers")
        self.assertIsNotNone(shared["externalSecret"])

        # 2) Dedicated realm with self-registration, FranceConnect/ProConnect, branded colors
        ded = aac.compile_auth_claim(
            org_id="acme",
            app_name="citizen-app",
            namespace="tenant-acme-prod",
            keycloak_base_url="https://auth.example.eu",
            claim={
                "mode": "dedicated-realm",
                "selfRegistration": True,
                "verifyEmail": True,
                "socialProviders": ["franceconnect", "proconnect"],
                "redirectUris": ["https://citizen.acme.example.eu/oidc/cb"],
                "branding": {
                    "displayName": "Citizen App",
                    "primaryColor": "#000091",
                    "logoUrl": "https://citizen.acme.example.eu/logo.svg",
                },
            },
        )
        self.assertEqual(ded["realm"], "app-acme-citizen-app")
        self.assertIsNotNone(ded["keycloakRealm"])
        self.assertTrue(ded["keycloakRealm"]["registrationAllowed"])
        self.assertTrue(ded["keycloakRealm"]["verifyEmail"])
        self.assertTrue(ded["keycloakRealm"]["bruteForceProtected"])
        self.assertEqual([p["alias"] for p in ded["keycloakRealm"]["identityProviders"]], ["franceconnect", "proconnect"])

    def test_security_guardrails_refuse_open_redirects_unverified_reg_and_xss_logo(self) -> None:
        # Wildcard open redirect refused
        with self.assertRaises(aac.AuthClaimError):
            aac.compile_auth_claim(
                org_id="acme", app_name="shop", namespace="ns", keycloak_base_url="https://auth.example.eu",
                claim={"redirectUris": ["*"]},
            )
        with self.assertRaises(aac.AuthClaimError):
            aac.compile_auth_claim(
                org_id="acme", app_name="shop", namespace="ns", keycloak_base_url="https://auth.example.eu",
                claim={"redirectUris": ["https://*.acme.example.eu/cb"]},
            )

        # Self-registration without email verification refused
        with self.assertRaises(aac.AuthClaimError):
            aac.compile_auth_claim(
                org_id="acme", app_name="shop", namespace="ns", keycloak_base_url="https://auth.example.eu",
                claim={
                    "mode": "dedicated-realm",
                    "selfRegistration": True,
                    "verifyEmail": False,
                    "redirectUris": ["https://shop.acme.example.eu/cb"],
                },
            )

        # javascript:, protocol-relative //, credentials, and control chars refused
        for bad_logo in ("javascript:alert(1)", "//evil.example/logo.svg", "https://user:pass@cdn.example.eu/a.svg", "https://cdn.example.eu/a.svg\nX"):
            with self.assertRaises(aac.AuthClaimError):
                aac.compile_auth_claim(
                    org_id="acme", app_name="shop", namespace="ns", keycloak_base_url="https://auth.example.eu",
                    claim={
                        "redirectUris": ["https://shop.acme.example.eu/cb"],
                        "branding": {"logoUrl": bad_logo},
                    },
                )
        for bad_redir in ("https://user:pass@shop.acme.example.eu/cb", "https://shop.acme.example.eu/cb#frag"):
            with self.assertRaises(aac.AuthClaimError):
                aac.compile_auth_claim(
                    org_id="acme", app_name="shop", namespace="ns", keycloak_base_url="https://auth.example.eu",
                    claim={"redirectUris": [bad_redir]},
                )
        # Reserved platform namespaces, master realm, and non-HTTPS Keycloak base URL refused
        with self.assertRaises(aac.AuthClaimError):
            aac.compile_auth_claim(
                org_id="acme", app_name="shop", namespace="infra", keycloak_base_url="https://auth.example.eu",
                claim={"redirectUris": ["https://shop.acme.example.eu/cb"]},
            )
        with self.assertRaises(aac.AuthClaimError):
            aac.compile_auth_claim(
                org_id="acme", app_name="shop", namespace="ns", keycloak_base_url="https://auth.example.eu",
                customer_realm_name="master",
                claim={"redirectUris": ["https://shop.acme.example.eu/cb"]},
            )
        with self.assertRaises(aac.AuthClaimError):
            aac.compile_auth_claim(
                org_id="acme", app_name="shop", namespace="ns", keycloak_base_url="http://auth.example.eu",
                claim={"redirectUris": ["https://shop.acme.example.eu/cb"]},
            )


if __name__ == "__main__":
    unittest.main()
