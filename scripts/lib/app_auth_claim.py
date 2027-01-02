#!/usr/bin/env python3
"""Sign-in as a Claim: Keycloak customer-realm & dedicated-realm OIDC compiler (TODO §56, §47)."""

from __future__ import annotations

import re
from urllib.parse import urlparse

import cloud_validation as cv

ALLOWED_MODES = frozenset({"customer-realm", "dedicated-realm"})
ALLOWED_PROVIDERS = frozenset({"google", "github", "microsoft", "franceconnect", "proconnect"})
HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}\Z")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}\Z")
NS_RE = cv.DNS_LABEL_RE
REALM_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")
RESERVED_NAMESPACES = frozenset({
    "infra", "kube-system", "kube-public", "kube-node-lease", "argocd", "cert-manager", "longhorn-system",
})


class AuthClaimError(ValueError):
    """Raised when an application auth claim violates security or schema policy."""


def _validate_redirect_uri(uri: str) -> str:
    s = str(uri).strip()
    if not s or s == "*" or "://*" in s or s.startswith("http://*") or any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        raise AuthClaimError(f"Open-redirect wildcard or control-char URI refused: {uri!r}")
    parsed = urlparse(s)
    if parsed.username or parsed.password or parsed.fragment:
        raise AuthClaimError(f"Redirect URI must not contain embedded credentials or fragments: {uri!r}")
    if parsed.scheme == "https" and parsed.hostname and "*" not in parsed.hostname:
        return s
    if parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1"):
        return s
    raise AuthClaimError(f"Redirect URI must use https:// with an exact host (or localhost): {uri!r}")


def _validate_auth_branding(branding: dict, app_name: str) -> tuple[str, str, str]:
    primary_color = str(branding.get("primaryColor", "#0F4C81"))
    if not HEX_COLOR_RE.fullmatch(primary_color):
        raise AuthClaimError(f"branding.primaryColor must be #RRGGBB hex, got {primary_color!r}")
    logo_url = str(branding.get("logoUrl", "")).strip()
    if logo_url:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in logo_url) or logo_url.startswith("//"):
            raise AuthClaimError(f"branding.logoUrl must be https:// or relative path without control chars, got {logo_url!r}")
        lp = urlparse(logo_url)
        if lp.username or lp.password:
            raise AuthClaimError(f"branding.logoUrl must not embed credentials: {logo_url!r}")
        if (lp.scheme and lp.scheme != "https") or (not lp.scheme and lp.netloc):
            raise AuthClaimError(f"branding.logoUrl must be https:// or relative path, got {logo_url!r}")
    display_name = str(branding.get("displayName") or app_name)
    return primary_color, logo_url, display_name


def _build_keycloak_client_and_realm(
    *,
    mode: str,
    realm_name: str,
    client_id: str,
    display_name: str,
    public_client: bool,
    redirects: list[str],
    web_origins: list[str],
    primary_color: str,
    logo_url: str,
    self_reg: bool,
    verify_email: bool,
    providers: list[str],
) -> tuple[dict, dict | None]:
    keycloak_client = {
        "clientId": client_id,
        "name": display_name,
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": public_client,
        "standardFlowEnabled": True,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "redirectUris": redirects,
        "webOrigins": web_origins,
        "attributes": {
            "pkce.code.challenge.method": "S256",
            "swirl.cloud/branding-primary-color": primary_color,
            "swirl.cloud/branding-logo-url": logo_url,
        },
    }
    keycloak_realm = None
    if mode == "dedicated-realm":
        keycloak_realm = {
            "realm": realm_name,
            "displayName": display_name,
            "enabled": True,
            "sslRequired": "external",
            "registrationAllowed": self_reg,
            "verifyEmail": verify_email,
            "resetPasswordAllowed": True,
            "bruteForceProtected": True,
            "passwordPolicy": "length(12) and digits(1) and upperCase(1) and notUsername",
            "attributes": {
                "swirlPrimaryColor": primary_color,
                "swirlLogoUrl": logo_url,
            },
            "identityProviders": [
                {"alias": p, "providerId": p, "enabled": True} for p in sorted(providers)
            ],
            "clients": [keycloak_client],
        }
    return keycloak_client, keycloak_realm


def _build_auth_k8s_manifests(
    *,
    app_name: str,
    ns_clean: str,
    mode: str,
    issuer_url: str,
    client_id: str,
    realm_name: str,
    vault_path: str,
    public_client: bool,
) -> tuple[dict, dict | None]:
    configmap = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": f"{app_name}-oidc-config",
            "namespace": ns_clean,
            "labels": {"swirl.cloud/app": app_name, "swirl.cloud/auth-mode": mode},
        },
        "data": {
            "OIDC_ISSUER_URL": issuer_url,
            "OIDC_CLIENT_ID": client_id,
            "OIDC_SCOPES": "openid profile email",
            "OIDC_REALM": realm_name,
        },
    }
    external_secret = None
    if not public_client:
        external_secret = {
            "apiVersion": "external-secrets.io/v1",
            "kind": "ExternalSecret",
            "metadata": {
                "name": f"{app_name}-oidc-secret",
                "namespace": ns_clean,
                "labels": {"swirl.cloud/app": app_name},
            },
            "spec": {
                "refreshInterval": "1h",
                "secretStoreRef": {"name": "vault-backend", "kind": "ClusterSecretStore"},
                "target": {"name": f"{app_name}-oidc-secret", "creationPolicy": "Owner"},
                "data": [
                    {
                        "secretKey": "OIDC_CLIENT_SECRET",
                        "remoteRef": {"key": vault_path, "property": "client_secret"},
                    }
                ],
            },
        }
    return configmap, external_secret


def _validate_keycloak_base_url(keycloak_base_url: str) -> str:
    kc_base = str(keycloak_base_url or "").strip()
    kc_parsed = urlparse(kc_base)
    if (
        not kc_base.startswith("https://")
        or not kc_parsed.hostname
        or kc_parsed.username
        or kc_parsed.password
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in kc_base)
    ):
        raise AuthClaimError("keycloak_base_url must be a credential-free https:// URL without whitespace")
    return kc_base


def _validate_social_providers(raw_providers) -> list[str]:
    if raw_providers is not None and not isinstance(raw_providers, (list, tuple)):
        raise AuthClaimError("socialProviders must be a list of provider names")
    providers = list(raw_providers or [])
    unknown_p = sorted(set(providers) - ALLOWED_PROVIDERS)
    if unknown_p:
        raise AuthClaimError(f"Unsupported socialProviders: {', '.join(unknown_p)}")
    return providers


def _validate_auth_claim_inputs(
    *,
    org_id: str,
    app_name: str,
    namespace: str,
    keycloak_base_url: str,
    claim: dict,
    customer_realm_name: str,
) -> tuple[str, str, str, list[str], list[str], bool, bool, bool, list[str]]:
    if not SLUG_RE.fullmatch(str(org_id or "")) or not SLUG_RE.fullmatch(str(app_name or "")):
        raise AuthClaimError("org_id and app_name must be lowercase DNS slugs")
    ns_clean = str(namespace or "").strip()
    if not NS_RE.fullmatch(ns_clean) or ns_clean in RESERVED_NAMESPACES:
        raise AuthClaimError(f"Invalid or reserved platform namespace {namespace!r}")
    if not REALM_RE.fullmatch(str(customer_realm_name or "")) or str(customer_realm_name).lower() == "master":
        raise AuthClaimError(f"Invalid or reserved customer_realm_name {customer_realm_name!r}")
    kc_base = _validate_keycloak_base_url(keycloak_base_url)
    mode = str(claim.get("mode", "customer-realm"))
    if mode not in ALLOWED_MODES:
        raise AuthClaimError(f"Unsupported auth mode {mode!r}; expected {sorted(ALLOWED_MODES)}")

    raw_redirects = claim.get("redirectUris") or []
    if not isinstance(raw_redirects, list) or not raw_redirects:
        raise AuthClaimError("auth claim requires at least one explicit redirectUris entry")
    redirects = [_validate_redirect_uri(u) for u in raw_redirects]
    web_origins = sorted({f"{urlparse(u).scheme}://{urlparse(u).netloc}" for u in redirects})

    self_reg = bool(claim.get("selfRegistration", False))
    verify_email = bool(claim.get("verifyEmail", True))
    if self_reg and not verify_email:
        raise AuthClaimError("selfRegistration=true requires verifyEmail=true to prevent account abuse")

    public_client = bool(claim.get("publicClient", False))
    providers = _validate_social_providers(claim.get("socialProviders"))
    return ns_clean, kc_base, mode, redirects, web_origins, self_reg, verify_email, public_client, providers


def compile_auth_claim(
    *,
    org_id: str,
    app_name: str,
    namespace: str,
    keycloak_base_url: str,
    claim: dict,
    customer_realm_name: str = "customers",
) -> dict:
    """Validate an application sign-in claim and emit Keycloak + Vault/K8s manifests."""
    (
        ns_clean, kc_base, mode, redirects, web_origins,
        self_reg, verify_email, public_client, providers,
    ) = _validate_auth_claim_inputs(
        org_id=org_id,
        app_name=app_name,
        namespace=namespace,
        keycloak_base_url=keycloak_base_url,
        claim=claim,
        customer_realm_name=customer_realm_name,
    )
    primary_color, logo_url, display_name = _validate_auth_branding(claim.get("branding") or {}, app_name)

    realm_name = customer_realm_name if mode == "customer-realm" else f"app-{org_id}-{app_name}"
    client_id = f"{org_id}-{app_name}"
    issuer_url = f"{kc_base.rstrip('/')}/realms/{realm_name}"
    vault_path = f"apps/{org_id}/{app_name}/auth"

    keycloak_client, keycloak_realm = _build_keycloak_client_and_realm(
        mode=mode,
        realm_name=realm_name,
        client_id=client_id,
        display_name=display_name,
        public_client=public_client,
        redirects=redirects,
        web_origins=web_origins,
        primary_color=primary_color,
        logo_url=logo_url,
        self_reg=self_reg,
        verify_email=verify_email,
        providers=providers,
    )
    configmap, external_secret = _build_auth_k8s_manifests(
        app_name=app_name,
        ns_clean=ns_clean,
        mode=mode,
        issuer_url=issuer_url,
        client_id=client_id,
        realm_name=realm_name,
        vault_path=vault_path,
        public_client=public_client,
    )

    return {
        "mode": mode,
        "realm": realm_name,
        "clientId": client_id,
        "issuerUrl": issuer_url,
        "vaultPath": vault_path,
        "keycloakClient": keycloak_client,
        "keycloakRealm": keycloak_realm,
        "configMap": configmap,
        "externalSecret": external_secret,
    }
