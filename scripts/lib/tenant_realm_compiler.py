#!/usr/bin/env python3
"""Isolated per-client Keycloak realm, delegated admin & BYO-IdP/SCIM compiler (TODO §47, §50).

Generates hardened `client-<slug>` Keycloak realm definitions with:
  - Isolated sessions, password blacklist, MFA/passkeys, IT charter step, and
    login/admin event auditing.
  - Delegated realm roles (`realm-admin`, `app-owner`, `support-agent`) that
    never hold `platform-admins` or cross-realm permissions.
  - Bring-Your-Own-IdP (OIDC/SAML: Entra ID, Google Workspace, Okta, generic)
    with email-domain home-realm discovery and entitlement-bounded group mapping.
  - SCIM 2.0 upstream deprovisioning planner that disables users and revokes
    active sessions automatically when removed upstream.
"""

from __future__ import annotations

import re
from typing import Any

import cloud_validation as cv

_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,36}[a-z0-9])?\Z")
_DOMAIN_RE = cv.DOMAIN_RE
_RESERVED_SLUGS = {"master", "infra", "platform", "swirl", "operator"}

FORBIDDEN_DELEGATED_ROLES = frozenset(
    {
        "platform-admins",
        "platform-admin",
        "cluster-admin",
        "master-admin",
        "create-realm",
    }
)

DELEGATED_ROLE_PERMISSIONS: dict[str, dict[str, Any]] = {
    "realm-admin": {
        "allowed": [
            "users.create",
            "users.suspend",
            "users.delete",
            "users.reset_mfa",
            "groups.assign_entitled",
            "roles.view_audit",
        ],
        "denied": [
            "groups.assign_platform_admins",
            "clients.modify_secret",
            "realms.access_other",
            "entitlements.modify",
        ],
    },
    "app-owner": {
        "allowed": ["app_roles.grant_own_app", "app_roles.revoke_own_app", "app_roles.list_own_app"],
        "denied": [
            "app_roles.grant_other_app",
            "groups.assign_platform_admins",
            "users.delete",
            "realms.access_other",
        ],
    },
    "support-agent": {
        "allowed": [
            "users.reset_password",
            "users.reset_mfa_with_ticket",
            "users.unlock",
            "users.view_roles",
            "users.view_failed_logins",
        ],
        "denied": [
            "groups.assign_entitled",
            "groups.assign_platform_admins",
            "users.delete",
            "clients.modify_secret",
            "realms.access_other",
        ],
    },
}


def compile_client_realm(
    *,
    tenant_slug: str,
    display_name: str,
    entitled_apps: list[str],
    public_domain: str,
    require_mfa: bool = True,
    session_idle_seconds: int = 1800,
    session_max_seconds: int = 28800,
) -> dict[str, Any]:
    """Build an isolated Keycloak `client-<slug>` realm JSON with delegated roles."""
    if not isinstance(tenant_slug, str) or not _SLUG_RE.fullmatch(tenant_slug) or tenant_slug in _RESERVED_SLUGS:
        raise ValueError(f"Invalid tenant_slug: {tenant_slug!r}")
    if not isinstance(public_domain, str) or not _DOMAIN_RE.fullmatch(public_domain):
        raise ValueError(f"Invalid public_domain: {public_domain!r}")
    if isinstance(entitled_apps, (str, bytes)) or not isinstance(entitled_apps, (list, tuple, set)) or not entitled_apps:
        raise ValueError("Client realm must declare a non-empty list of entitled applications")
    if not isinstance(require_mfa, bool):
        raise ValueError("require_mfa must be a boolean")
    for app in entitled_apps:
        if not isinstance(app, str) or not _SLUG_RE.fullmatch(app):
            raise ValueError(f"Invalid entitled application slug: {app!r}")
    if isinstance(session_idle_seconds, bool) or isinstance(session_max_seconds, bool):
        raise ValueError("Session timeouts must be integers, not booleans")
    if int(session_idle_seconds) < 60 or int(session_max_seconds) < int(session_idle_seconds):
        raise ValueError("session_idle_seconds must be >= 60 and <= session_max_seconds")

    realm_id = f"client-{tenant_slug}"
    groups = [{"name": f"access-{app}", "path": f"/access-{app}"} for app in sorted(set(entitled_apps))]
    for role_name in ("realm-admin", "app-owner", "support-agent"):
        groups.append({"name": role_name, "path": f"/{role_name}"})

    required_actions = [
        {"alias": "TERMS_AND_CONDITIONS", "name": "IT Charter", "enabled": True, "defaultAction": True},
        {"alias": "VERIFY_EMAIL", "name": "Verify Email", "enabled": True, "defaultAction": True},
    ]
    if require_mfa:
        required_actions.append(
            {"alias": "CONFIGURE_TOTP", "name": "Configure OTP / Passkey", "enabled": True, "defaultAction": True}
        )

    return {
        "realm": realm_id,
        "displayName": display_name,
        "enabled": True,
        "registrationAllowed": False,
        "verifyEmail": True,
        "loginWithEmailAllowed": True,
        "bruteForceProtected": True,
        "eventsEnabled": True,
        "eventsExpiration": 7776000,  # 90 days
        "adminEventsEnabled": True,
        "adminEventsDetailsEnabled": True,
        "ssoSessionIdleTimeout": session_idle_seconds,
        "ssoSessionMaxLifespan": session_max_seconds,
        "passwordPolicy": "length(12) and digits(1) and lowerCase(1) and upperCase(1) and specialChars(1) and passwordBlacklist(password-blacklist.txt)",
        "cookieName": f"_oauth2_proxy_{tenant_slug}",
        "issuerUrl": f"https://keycloak.{public_domain}/auth/realms/{realm_id}",
        "groups": groups,
        "entitledApps": sorted(set(entitled_apps)),
        "requiredActions": required_actions,
        "delegatedPermissions": DELEGATED_ROLE_PERMISSIONS,
    }


def evaluate_delegated_action(
    *,
    actor_role: str,
    actor_realm: str,
    target_realm: str,
    action: str,
    target_role: str = "",
) -> dict[str, Any]:
    """Enforce delegated realm administration boundaries without `platform-admins`."""
    clean_actor = str(actor_realm or "").strip()
    clean_target = str(target_realm or "").strip()
    if not clean_actor or not clean_target or clean_actor != clean_target or clean_target.lower() == "master":
        return {"allowed": False, "reason": "cross-realm-or-master-access-refused"}
    norm_target = str(target_role or "").strip().lstrip("/").lower()
    if norm_target in FORBIDDEN_DELEGATED_ROLES:
        return {"allowed": False, "reason": f"escalation-to-{norm_target}-refused"}
    spec = DELEGATED_ROLE_PERMISSIONS.get(actor_role)
    if spec is None:
        return {"allowed": False, "reason": f"unknown-delegated-role:{actor_role}"}
    if action in spec["allowed"]:
        return {"allowed": True, "reason": "delegated-permission-granted"}
    return {"allowed": False, "reason": f"action-denied-for-{actor_role}:{action}"}


def _validate_byo_idp_inputs(
    tenant_slug: str,
    provider_type: str,
    issuer_url: str,
    email_domains: list[str],
    group_role_map: dict[str, str],
    entitled_apps: list[str],
    scim_enabled: bool,
) -> str:
    if not isinstance(tenant_slug, str) or not _SLUG_RE.fullmatch(tenant_slug) or tenant_slug in _RESERVED_SLUGS:
        raise ValueError(f"Invalid tenant_slug: {tenant_slug!r}")
    if provider_type not in ("entra-id", "google-workspace", "okta", "oidc", "saml"):
        raise ValueError(f"Unsupported BYO-IdP provider_type: {provider_type!r}")
    clean_issuer = cv.validate_https_url_no_ssrf(
        str(issuer_url or "").strip(), label="BYO-IdP issuer_url", error_cls=ValueError
    )
    if isinstance(email_domains, (str, bytes)) or not isinstance(email_domains, (list, tuple, set)) or not email_domains:
        raise ValueError("At least one verified email domain list is required for home-realm discovery")
    for dom in email_domains:
        if not isinstance(dom, str) or not _DOMAIN_RE.fullmatch(dom):
            raise ValueError(f"Invalid home-realm discovery domain: {dom!r}")
    if isinstance(entitled_apps, (str, bytes)) or not isinstance(entitled_apps, (list, tuple, set)) or not entitled_apps:
        raise ValueError("entitled_apps must be a non-empty list of application slugs")
    for app in entitled_apps:
        if not isinstance(app, str) or not _SLUG_RE.fullmatch(app):
            raise ValueError(f"Invalid entitled application slug: {app!r}")
    if not isinstance(scim_enabled, bool):
        raise ValueError("scim_enabled must be a boolean")
    if not isinstance(group_role_map, dict):
        raise ValueError("group_role_map must be a dict mapping external groups to target roles")
    return clean_issuer


def compile_byo_idp_config(
    *,
    tenant_slug: str,
    provider_type: str,
    issuer_url: str,
    email_domains: list[str],
    group_role_map: dict[str, str],
    entitled_apps: list[str],
    scim_enabled: bool = True,
) -> dict[str, Any]:
    """Compile BYO-IdP OIDC/SAML broker + home-realm discovery + SCIM rules."""
    issuer_url = _validate_byo_idp_inputs(
        tenant_slug, provider_type, issuer_url, email_domains, group_role_map, entitled_apps, scim_enabled
    )

    allowed_targets = {f"access-{a}" for a in entitled_apps} | {"realm-admin", "app-owner", "support-agent"}
    for ext_group, target in group_role_map.items():
        norm_t = str(target or "").strip().lstrip("/").lower()
        if norm_t in FORBIDDEN_DELEGATED_ROLES or target not in allowed_targets:
            raise ValueError(
                f"External group {ext_group!r} cannot map to unentitled/privileged role {target!r}"
            )

    return {
        "realm": f"client-{tenant_slug}",
        "alias": f"byo-{provider_type}",
        "providerType": provider_type,
        "protocol": "saml" if provider_type == "saml" else "oidc",
        "issuerUrl": issuer_url,
        "homeRealmDiscoveryDomains": sorted(set(email_domains)),
        "syncMode": "FORCE",
        "mappers": [
            {
                "externalGroup": ext,
                "targetGroup": target,
            }
            for ext, target in sorted(group_role_map.items())
        ],
        "scim": {
            "enabled": scim_enabled,
            "autoDisableOnUpstreamDeprovision": True,
            "revokeSessionsOnDisable": True,
        },
    }


def apply_scim_sync_event(
    *,
    user_email: str,
    upstream_active: bool,
    upstream_groups: list[str],
    byo_config: dict[str, Any],
) -> dict[str, Any]:
    """Compute Keycloak group & session actions for a SCIM 2.0 upstream user event."""
    if upstream_active is not True:
        return {
            "email": user_email,
            "enabled": False,
            "assignedGroups": [],
            "revokeAllSessions": True,
            "reason": "upstream-scim-deprovisioned",
        }
    if isinstance(upstream_groups, (str, bytes)) or not isinstance(upstream_groups, (list, tuple, set)):
        raise ValueError("upstream_groups must be a list of group names")
    mapping = {m["externalGroup"]: m["targetGroup"] for m in byo_config["mappers"]}
    assigned = sorted({mapping[g] for g in upstream_groups if g in mapping})
    return {
        "email": user_email,
        "enabled": True,
        "assignedGroups": assigned,
        "revokeAllSessions": False,
        "reason": "upstream-scim-synced",
    }
