#!/usr/bin/env python3
"""Tests for isolated client Keycloak realm, delegated admin & BYO-IdP/SCIM (TODO §47, §50)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from tenant_realm_compiler import (  # noqa: E402
    apply_scim_sync_event,
    compile_byo_idp_config,
    compile_client_realm,
    evaluate_delegated_action,
)


class TenantRealmCompilerTests(unittest.TestCase):
    def test_compiles_isolated_client_realm_with_mfa_and_it_charter(self) -> None:
        realm = compile_client_realm(
            tenant_slug="acme",
            display_name="Acme SAS",
            entitled_apps=["portal", "odoo"],
            public_domain="cloud.example.eu",
        )
        self.assertEqual(realm["realm"], "client-acme")
        self.assertEqual(realm["cookieName"], "_oauth2_proxy_acme")
        self.assertFalse(realm["registrationAllowed"])
        self.assertTrue(realm["eventsEnabled"])
        aliases = {a["alias"] for a in realm["requiredActions"]}
        self.assertEqual(aliases, {"TERMS_AND_CONDITIONS", "VERIFY_EMAIL", "CONFIGURE_TOTP"})

    def test_delegated_admin_boundaries_block_escalation_and_cross_realm(self) -> None:
        ok = evaluate_delegated_action(
            actor_role="realm-admin",
            actor_realm="client-acme",
            target_realm="client-acme",
            action="groups.assign_entitled",
            target_role="access-odoo",
        )
        self.assertTrue(ok["allowed"])

        esc = evaluate_delegated_action(
            actor_role="realm-admin",
            actor_realm="client-acme",
            target_realm="client-acme",
            action="groups.assign_entitled",
            target_role="platform-admins",
        )
        self.assertFalse(esc["allowed"])
        # Case/leading-slash variations of forbidden roles must also be blocked
        for variant in ("/platform-admins", "Platform-Admins", "CLUSTER-ADMIN"):
            self.assertFalse(
                evaluate_delegated_action(
                    actor_role="realm-admin",
                    actor_realm="client-acme",
                    target_realm="client-acme",
                    action="groups.assign_entitled",
                    target_role=variant,
                )["allowed"]
            )

        cross = evaluate_delegated_action(
            actor_role="realm-admin",
            actor_realm="client-acme",
            target_realm="client-other",
            action="users.suspend",
        )
        self.assertFalse(cross["allowed"])

        support_grant = evaluate_delegated_action(
            actor_role="support-agent",
            actor_realm="client-acme",
            target_realm="client-acme",
            action="groups.assign_entitled",
            target_role="access-odoo",
        )
        self.assertFalse(support_grant["allowed"])

    def test_byo_idp_and_scim_enforce_entitlements_and_deprovision_automatically(self) -> None:
        with self.assertRaises(ValueError):
            compile_byo_idp_config(
                tenant_slug="acme",
                provider_type="entra-id",
                issuer_url="https://login.microsoftonline.com/tenant/v2.0",
                email_domains=["acme.fr"],
                group_role_map={"IT-Admins": "platform-admins"},
                entitled_apps=["odoo"],
            )
        for bad_issuer in (
            "https://169.254.169.254/realms/x",
            "https://127.0.0.1/realms/x",
            "https://keycloak.infra.svc.cluster.local/realms/x",
            "https://user:pass@idp.example.eu/realms/x",
        ):
            with self.assertRaises(ValueError):
                compile_byo_idp_config(
                    tenant_slug="acme",
                    provider_type="oidc",
                    issuer_url=bad_issuer,
                    email_domains=["acme.fr"],
                    group_role_map={"Finance": "access-odoo"},
                    entitled_apps=["odoo"],
                )

        with self.assertRaises(ValueError):
            compile_byo_idp_config(
                tenant_slug="acme",
                provider_type="entra-id",
                issuer_url="https://login.microsoftonline.com/tenant/v2.0",
                email_domains=["acme.fr"],
                group_role_map={"Finance": "access-odoo"},
                entitled_apps=["odoo"],
                scim_enabled="false",  # type: ignore[arg-type]
            )
        byo = compile_byo_idp_config(
            tenant_slug="acme",
            provider_type="entra-id",
            issuer_url="https://login.microsoftonline.com/tenant/v2.0",
            email_domains=["acme.fr"],
            group_role_map={"Finance": "access-odoo", "IT-Lead": "realm-admin"},
            entitled_apps=["odoo"],
        )
        synced = apply_scim_sync_event(
            user_email="claire@acme.fr",
            upstream_active=True,
            upstream_groups=["Finance", "UnmappedGroup"],
            byo_config=byo,
        )
        self.assertTrue(synced["enabled"])
        self.assertEqual(synced["assignedGroups"], ["access-odoo"])

        deprov = apply_scim_sync_event(
            user_email="claire@acme.fr",
            upstream_active=False,
            upstream_groups=[],
            byo_config=byo,
        )
        self.assertFalse(deprov["enabled"])
        self.assertTrue(deprov["revokeAllSessions"])
        self.assertEqual(deprov["assignedGroups"], [])
        # Invalid app slugs and reserved tenant slugs refused
        with self.assertRaises(ValueError):
            compile_client_realm(
                tenant_slug="acme", display_name="Acme", entitled_apps=["../platform-admins"], public_domain="cloud.example.eu"
            )
        with self.assertRaises(ValueError):
            compile_byo_idp_config(
                tenant_slug="master", provider_type="oidc", issuer_url="https://idp.example.eu",
                email_domains=["acme.fr"], group_role_map={}, entitled_apps=["odoo"],
            )
        # String "false" upstream_active must still deprovision; bare-string entitled_apps refused
        str_deprov = apply_scim_sync_event(
            user_email="claire@acme.fr",
            upstream_active="false",  # type: ignore[arg-type]
            upstream_groups=["Finance"],
            byo_config=byo,
        )
        self.assertFalse(str_deprov["enabled"])
        self.assertTrue(str_deprov["revokeAllSessions"])
        with self.assertRaises(ValueError):
            compile_client_realm(
                tenant_slug="acme", display_name="Acme", entitled_apps="odoo", public_domain="cloud.example.eu"  # type: ignore[arg-type]
            )


if __name__ == "__main__":
    unittest.main()
