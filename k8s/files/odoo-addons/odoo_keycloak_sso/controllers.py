import base64
import hashlib
import json
import os
import secrets
from urllib.parse import parse_qs, urlencode, urlsplit

import requests

from odoo import http
from odoo.http import request
from odoo.addons.auth_oauth.controllers.main import OAuthController, OAuthLogin

CLIENT_ID = 'odoo'
BASE_URL = 'https://odoo.__PUBLIC_DOMAIN__'
CALLBACK = '/auth_oauth/keycloak/callback'
SESSION_KEY = 'swirl_cloud_pkce'


def pkce_pair():
    """(verifier, S256 challenge) for one sign-in (RFC 7636)."""
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest()).rstrip(b'=').decode('ascii')
    return verifier, challenge


def code_flow_link(auth_link, challenge):
    """auth_oauth's implicit-flow link turned into an authorization code request,
    keeping its state (the database, provider and CSRF token it checks on return)."""
    endpoint, _, query = auth_link.partition('?')
    params = {key: values[0] for key, values in parse_qs(query).items()}
    params.update(response_type='code', redirect_uri=BASE_URL + CALLBACK,
                  code_challenge=challenge, code_challenge_method='S256')
    return '%s?%s' % (endpoint, urlencode(params))


def token_endpoint(auth_endpoint):
    """Keycloak's token endpoint beside its authorization endpoint."""
    parts = urlsplit(auth_endpoint)
    if not parts.path.endswith('/protocol/openid-connect/auth'):
        raise ValueError('unexpected authorization endpoint')
    return auth_endpoint[:-len('/auth')] + '/token'


def exchange_code(auth_endpoint, code, verifier, client_secret, post=requests.post):
    """The access token for an authorization code, from Keycloak over TLS with the
    confidential client's secret and the PKCE verifier; None when refused."""
    response = post(token_endpoint(auth_endpoint), timeout=15, data={
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': BASE_URL + CALLBACK,
        'client_id': CLIENT_ID,
        'client_secret': client_secret,
        'code_verifier': verifier,
    })
    if response.status_code != 200:
        return None
    return response.json().get('access_token') or None


class KeycloakAutoLogin(OAuthLogin):
    def list_providers(self):
        # Odoo 19's auth_oauth only builds implicit-flow links (the access token in
        # the URL fragment); the platform's client signs in with a code instead.
        providers = super().list_providers()
        for provider in providers:
            if provider.get('client_id') == CLIENT_ID:
                verifier, challenge = pkce_pair()
                request.session[SESSION_KEY] = verifier
                provider['auth_link'] = code_flow_link(provider['auth_link'], challenge)
        return providers

    @http.route('/web/login', type='http', auth='none')
    def web_login(self, *args, **kwargs):
        local_login = kwargs.get('local') == '1'
        oauth_error = kwargs.get('oauth_error')
        if request.httprequest.method == 'GET' and not request.session.uid and not local_login and not oauth_error:
            providers = self.list_providers()
            if providers:
                # request.redirect strips external origins such as Keycloak's
                # unless local=False.
                return request.redirect(providers[0]['auth_link'], 303, local=False)
        return super().web_login(*args, **kwargs)

    @http.route('/web/session/logout', type='http', auth='none')
    def logout(self, redirect='/web', **kwargs):
        request.session.logout(keep_db=True)
        query = urlencode({
            'client_id': CLIENT_ID,
            'post_logout_redirect_uri': BASE_URL + '/',
        })
        return request.redirect(
            'https://keycloak.__PUBLIC_DOMAIN__/auth/realms/__KEYCLOAK_REALM__/protocol/openid-connect/logout?' + query,
            303,
            local=False,
        )


class KeycloakCodeCallback(http.Controller):
    @http.route(CALLBACK, type='http', auth='none')
    def keycloak_callback(self, code=None, state=None, error=None, **kwargs):
        verifier = request.session.pop(SESSION_KEY, None)
        if error or not code or not state or not verifier:
            return request.redirect('/web/login?oauth_error=2', 303)
        try:
            provider_id = int(json.loads(state)['p'])
        except (ValueError, KeyError, TypeError):
            return request.redirect('/web/login?oauth_error=2', 303)
        provider = request.env['auth.oauth.provider'].sudo().browse(provider_id).exists()
        secret = os.environ.get('ODOO_SSO_CLIENT_SECRET', '')
        if not provider or provider.client_id != CLIENT_ID or not secret:
            return request.redirect('/web/login?oauth_error=2', 303)
        try:
            access_token = exchange_code(provider.auth_endpoint, code, verifier, secret)
        except (requests.RequestException, ValueError):
            access_token = None
        if not access_token:
            return request.redirect('/web/login?oauth_error=2', 303)
        # auth_oauth's own sign-in checks the state's CSRF token, validates the
        # access token at the userinfo endpoint and opens the session.
        return OAuthController().signin(access_token=access_token, state=state)
