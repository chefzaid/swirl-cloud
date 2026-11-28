#!/usr/bin/env python3
"""Guards for Odoo's sign-in through Keycloak (odoo_keycloak_sso), without Odoo:
the link asks for an authorization code with PKCE and keeps auth_oauth's state,
the code is exchanged with the client secret and the verifier over the token
endpoint beside the authorization endpoint, every failure returns to the sign-in
page instead of signing anyone in, and the Keycloak client is confidential with
the implicit flow off."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import types
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
# The add-on is chart content: no bytecode may be written beside it.
sys.dont_write_bytecode = True
ADDON = ROOT / "k8s/files/odoo-addons/odoo_keycloak_sso/controllers.py"


class Session(dict):
    uid = None


class Request:
    def __init__(self):
        self.session = Session()
        self.redirects = []
        self.env = {}

    def redirect(self, url, code=303, local=True):
        self.redirects.append(url)
        return ("redirect", url)


def load():
    """controllers.py with stand-ins for the odoo modules it imports."""
    request = Request()
    http = types.SimpleNamespace(route=lambda *a, **k: (lambda f: f), Controller=object)
    signed_in = []

    class OAuthLogin:
        providers = []

        def list_providers(self):
            return [dict(p) for p in self.providers]

    class OAuthController:
        def signin(self, **kw):
            signed_in.append(kw)
            return ("signed in", kw)
    modules = {"odoo": types.ModuleType("odoo"), "odoo.http": types.ModuleType("odoo.http"),
               "odoo.addons": types.ModuleType("odoo.addons"), "odoo.addons.auth_oauth": types.ModuleType("odoo.addons.auth_oauth"),
               "odoo.addons.auth_oauth.controllers": types.ModuleType("odoo.addons.auth_oauth.controllers"),
               "odoo.addons.auth_oauth.controllers.main": types.ModuleType("odoo.addons.auth_oauth.controllers.main")}
    modules["odoo"].http = http
    modules["odoo.http"].request = request
    modules["odoo.addons.auth_oauth.controllers.main"].OAuthLogin = OAuthLogin
    modules["odoo.addons.auth_oauth.controllers.main"].OAuthController = OAuthController
    with mock.patch.dict(sys.modules, modules):
        spec = importlib.util.spec_from_file_location("controllers", ADDON)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module, request, OAuthLogin, signed_in


AUTH = "https://keycloak.example.com/auth/realms/staff/protocol/openid-connect/auth"
STATE = json.dumps({"d": "odoo", "p": 3, "r": "/web", "t": "csrf-token"})
IMPLICIT = AUTH + "?" + "response_type=token&client_id=odoo&redirect_uri=https%3A%2F%2Fodoo.example.com%2Fauth_oauth%2Fsignin" \
    + "&scope=openid+profile+email&state=" + __import__("urllib.parse").parse.quote(STATE)


class Helpers(unittest.TestCase):
    def setUp(self):
        self.module, self.request, self.login, self.signed_in = load()

    def test_pkce_challenge_is_the_s256_of_the_verifier(self):
        verifier, challenge = self.module.pkce_pair()
        self.assertGreaterEqual(len(verifier), 43)
        expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        self.assertEqual(expected, challenge)
        self.assertNotEqual(verifier, self.module.pkce_pair()[0])

    def test_the_link_asks_for_a_code_and_keeps_the_state(self):
        link = self.module.code_flow_link(IMPLICIT, "challenge")
        parts = urlsplit(link)
        params = {key: values[0] for key, values in parse_qs(parts.query).items()}
        self.assertEqual(AUTH, f"{parts.scheme}://{parts.netloc}{parts.path}")
        self.assertEqual("code", params["response_type"])
        self.assertEqual(STATE, params["state"])
        self.assertEqual(("challenge", "S256"), (params["code_challenge"], params["code_challenge_method"]))
        self.assertEqual("https://odoo.__PUBLIC_DOMAIN__/auth_oauth/keycloak/callback", params["redirect_uri"])
        self.assertEqual("openid profile email", params["scope"])

    def test_token_endpoint(self):
        self.assertEqual(AUTH[:-len("auth")] + "token", self.module.token_endpoint(AUTH))
        with self.assertRaises(ValueError):
            self.module.token_endpoint("https://evil.example.com/authorize")

    def test_the_code_is_exchanged_with_the_secret_and_verifier(self):
        post = mock.Mock(return_value=mock.Mock(status_code=200, json=lambda: {"access_token": "at", "id_token": "it"}))
        self.assertEqual("at", self.module.exchange_code(AUTH, "the-code", "the-verifier", "s3cret", post=post))
        url, = post.call_args.args
        data = post.call_args.kwargs["data"]
        self.assertTrue(url.endswith("/protocol/openid-connect/token"))
        self.assertEqual({"grant_type": "authorization_code", "code": "the-code", "code_verifier": "the-verifier",
                          "client_id": "odoo", "client_secret": "s3cret",
                          "redirect_uri": "https://odoo.__PUBLIC_DOMAIN__/auth_oauth/keycloak/callback"}, data)
        self.assertEqual(15, post.call_args.kwargs["timeout"])
        refused = mock.Mock(return_value=mock.Mock(status_code=400, json=lambda: {"error": "invalid_grant"}))
        self.assertIsNone(self.module.exchange_code(AUTH, "c", "v", "s", post=refused))


class Flow(unittest.TestCase):
    def setUp(self):
        self.module, self.request, self.login, self.signed_in = load()
        self.login.providers = [{"client_id": "odoo", "auth_link": IMPLICIT}, {"client_id": "other", "auth_link": "https://x?a=1"}]
        provider = mock.Mock(client_id="odoo", auth_endpoint=AUTH)
        provider.exists.return_value = provider
        model = mock.Mock()
        model.sudo.return_value.browse.return_value = provider
        self.request.env = {"auth.oauth.provider": model}
        self.provider = provider

    def test_listing_providers_stores_a_verifier_for_the_platform_client_only(self):
        providers = self.module.KeycloakAutoLogin().list_providers()
        self.assertIn("response_type=code", providers[0]["auth_link"])
        self.assertEqual("https://x?a=1", providers[1]["auth_link"])
        verifier = self.request.session[self.module.SESSION_KEY]
        challenge = parse_qs(urlsplit(providers[0]["auth_link"]).query)["code_challenge"][0]
        self.assertEqual(base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode(), challenge)

    def callback(self, environ=None, **kwargs):
        with mock.patch.dict(self.module.os.environ, environ if environ is not None else {"ODOO_SSO_CLIENT_SECRET": "s3cret"}, clear=True):
            return self.module.KeycloakCodeCallback().keycloak_callback(**kwargs)

    def test_a_valid_code_signs_in_through_auth_oauth(self):
        self.request.session[self.module.SESSION_KEY] = "the-verifier"
        with mock.patch.object(self.module, "exchange_code", return_value="at") as exchange:
            result = self.callback(code="the-code", state=STATE)
        self.assertEqual(("signed in", {"access_token": "at", "state": STATE}), result)
        self.assertEqual((AUTH, "the-code", "the-verifier", "s3cret"), exchange.call_args.args)
        self.assertNotIn(self.module.SESSION_KEY, self.request.session, "a verifier must serve one sign-in only")

    def test_every_failure_returns_to_the_sign_in_page(self):
        cases = {
            "error from Keycloak": ({"error": "access_denied", "state": STATE}, True, "at", None),
            "no code": ({"state": STATE}, True, "at", None),
            "no verifier in the session": ({"code": "c", "state": STATE}, False, "at", None),
            "unreadable state": ({"code": "c", "state": "{not json"}, True, "at", None),
            "refused code": ({"code": "c", "state": STATE}, True, None, None),
            "no client secret": ({"code": "c", "state": STATE}, True, "at", {}),
        }
        for label, (kwargs, verifier, token, environ) in cases.items():
            with self.subTest(label):
                self.signed_in.clear()
                self.request.session.clear()
                if verifier:
                    self.request.session[self.module.SESSION_KEY] = "v"
                with mock.patch.object(self.module, "exchange_code", return_value=token):
                    result = self.callback(environ=environ, **kwargs)
                self.assertEqual(("redirect", "/web/login?oauth_error=2"), result)
                self.assertEqual([], self.signed_in)

    def test_another_client_is_refused(self):
        self.provider.client_id = "someone-else"
        self.request.session[self.module.SESSION_KEY] = "v"
        with mock.patch.object(self.module, "exchange_code", return_value="at") as exchange:
            self.assertEqual(("redirect", "/web/login?oauth_error=2"), self.callback(code="c", state=STATE))
        exchange.assert_not_called()


class KeycloakClient(unittest.TestCase):
    def test_the_odoo_client_is_confidential_without_implicit_flow(self):
        script = (ROOT / "k8s/platform/keycloak-sso.yaml").read_text()
        lines = script[script.index("ensure_client odoo "):].split("\n")
        call = "\n".join(lines[:next(i for i, line in enumerate(lines) if not line.rstrip().endswith("\\")) + 1])
        self.assertIn('ensure_client odoo false "$ODOO_CLIENT_SECRET"', call)
        self.assertIn("/auth_oauth/keycloak/callback", call)
        self.assertNotIn("/auth_oauth/signin", call)
        self.assertTrue(call.rstrip().endswith("false"), "the implicit flow stays off")


if __name__ == "__main__":
    unittest.main()
