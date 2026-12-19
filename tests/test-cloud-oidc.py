#!/usr/bin/env python3
"""Security and integration tests for Keycloak OIDC/JWKS RS256 & ES256 verification on /v1 API."""

from __future__ import annotations

import base64
import importlib.util
import json
import pathlib
import sys
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import cloud_oidc  # noqa: E402
import cozystack_driver  # noqa: E402


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _uint_b64u(val: int, length: int | None = None) -> str:
    size = length if length is not None else max(1, (val.bit_length() + 7) // 8)
    return _b64u(val.to_bytes(size, "big"))


def _rsa_jwk(priv_key: rsa.RSAPrivateKey, kid: str) -> dict:
    pub = priv_key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _uint_b64u(pub.n),
        "e": _uint_b64u(pub.e),
    }


def _ec_jwk(priv_key: ec.EllipticCurvePrivateKey, kid: str) -> dict:
    pub = priv_key.public_key().public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "use": "sig",
        "alg": "ES256",
        "kid": kid,
        "x": _uint_b64u(pub.x, 32),
        "y": _uint_b64u(pub.y, 32),
    }


def _sign_jwt(header: dict, payload: dict, priv_key=None) -> str:
    h_b64 = _b64u(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    alg = header.get("alg")
    if alg == "RS256":
        sig = priv_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "ES256":
        der = priv_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        sig = b"forged"
    return f"{h_b64}.{p_b64}.{_b64u(sig)}"


def _load_api_module():
    spec = importlib.util.spec_from_file_location("cloud_api_oidc_mod", ROOT / "scripts/cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _http_json(url: str, method: str = "GET", *, token: str | None = None, payload: dict | None = None):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = Request(url, data=data, method=method, headers=headers)
    try:
        with urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        with err:
            return err.code, json.loads(err.read().decode("utf-8"))


class CloudOidcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rsa_k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.rsa_k2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.ec_k1 = ec.generate_private_key(ec.SECP256R1())
        cls.issuer = "https://auth.example.eu/realms/swirl"
        cls.audience = "swirl-cloud-api"

    def _base_claims(self, now: float, **extra) -> dict:
        c = {
            "iss": self.issuer,
            "aud": self.audience,
            "sub": "user-123",
            "preferred_username": "alice",
            "iat": int(now) - 10,
            "exp": int(now) + 300,
            "groups": ["/project-web-developer"],
        }
        c.update(extra)
        return c

    def test_rs256_es256_and_security_rejections(self) -> None:
        now = 1_800_000_000.0
        jwks = {"keys": [_rsa_jwk(self.rsa_k1, "rsa-1"), _ec_jwk(self.ec_k1, "ec-1")]}
        verifier = cloud_oidc.OidcJwtVerifier(
            issuer=self.issuer, audience=self.audience, static_jwks=jwks, clock=lambda: now
        )

        # Valid RS256
        tok_rsa = _sign_jwt({"alg": "RS256", "kid": "rsa-1", "typ": "JWT"}, self._base_claims(now), self.rsa_k1)
        claims = verifier.verify_jwt(tok_rsa)
        self.assertEqual(claims["preferred_username"], "alice")

        # Valid ES256 with Keycloak azp fallback (aud="account", azp="swirl-cloud-api")
        tok_ec = _sign_jwt(
            {"alg": "ES256", "kid": "ec-1", "typ": "JWT"},
            self._base_claims(now, aud="account", azp=self.audience),
            self.ec_k1,
        )
        self.assertEqual(verifier.verify_jwt(tok_ec)["sub"], "user-123")

        # Reject alg: none
        with self.assertRaises(cloud_oidc.OidcError):
            verifier.verify_jwt(_sign_jwt({"alg": "none", "kid": "rsa-1"}, self._base_claims(now)))

        # Reject HS256 algorithm-confusion attack
        with self.assertRaises(cloud_oidc.OidcError):
            verifier.verify_jwt(_sign_jwt({"alg": "HS256", "kid": "rsa-1"}, self._base_claims(now)))

        # Reject tampered payload
        h, _p, s = tok_rsa.split(".")
        tampered_p = _b64u(json.dumps(self._base_claims(now, groups=["/platform-admins"])).encode("utf-8"))
        with self.assertRaises(cloud_oidc.OidcError):
            verifier.verify_jwt(f"{h}.{tampered_p}.{s}")

        # Reject expired token
        expired = _sign_jwt({"alg": "RS256", "kid": "rsa-1"}, self._base_claims(now, exp=int(now) - 120), self.rsa_k1)
        with self.assertRaises(cloud_oidc.OidcError):
            verifier.verify_jwt(expired)

        # Reject future nbf
        future_nbf = _sign_jwt({"alg": "RS256", "kid": "rsa-1"}, self._base_claims(now, nbf=int(now) + 120), self.rsa_k1)
        with self.assertRaises(cloud_oidc.OidcError):
            verifier.verify_jwt(future_nbf)

        # Reject wrong issuer / audience
        bad_iss = _sign_jwt({"alg": "RS256", "kid": "rsa-1"}, self._base_claims(now, iss="https://evil.example"), self.rsa_k1)
        with self.assertRaises(cloud_oidc.OidcError):
            verifier.verify_jwt(bad_iss)
        bad_aud = _sign_jwt({"alg": "RS256", "kid": "rsa-1"}, self._base_claims(now, aud="other-app"), self.rsa_k1)
        with self.assertRaises(cloud_oidc.OidcError):
            verifier.verify_jwt(bad_aud)

        # Reject boolean exp/nbf and non-standard JSON Infinity/NaN constants
        bool_exp = _sign_jwt({"alg": "RS256", "kid": "rsa-1"}, self._base_claims(now, exp=True), self.rsa_k1)
        with self.assertRaises(cloud_oidc.OidcError):
            verifier.verify_jwt(bool_exp)
        hdr_b64 = _b64u(json.dumps({"alg": "RS256", "kid": "rsa-1"}).encode("utf-8"))
        inf_payload = (
            '{"iss":"' + self.issuer + '","aud":"' + self.audience + '","sub":"u1","exp":Infinity}'
        ).encode("utf-8")
        inf_b64 = _b64u(inf_payload)
        sig_inf = self.rsa_k1.sign(f"{hdr_b64}.{inf_b64}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        with self.assertRaises(cloud_oidc.OidcError):
            verifier.verify_jwt(f"{hdr_b64}.{inf_b64}.{_b64u(sig_inf)}")

        # Missing or invalid JWK components raise OidcError rather than raw KeyError/ValueError
        with self.assertRaises(cloud_oidc.OidcError):
            cloud_oidc.jwk_to_public_key({"kty": "RSA", "n": "AQAB"})
        with self.assertRaises(cloud_oidc.OidcError):
            cloud_oidc.jwk_to_public_key({"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"})

        # Reject non-HTTP(S) JWKS URLs (blocks file:// SSRF) and bad numeric config
        with self.assertRaises(ValueError):
            cloud_oidc.OidcJwtVerifier(
                issuer=self.issuer, audience=self.audience, jwks_url="file:///etc/passwd"
            )
        with self.assertRaises(ValueError):
            cloud_oidc.OidcJwtVerifier(
                issuer=self.issuer, audience=self.audience, static_jwks=jwks, cache_ttl_seconds=True
            )
        with self.assertRaises(ValueError):
            cloud_oidc.OidcJwtVerifier(
                issuer=self.issuer, audience=self.audience, static_jwks=jwks, clock_skew_seconds=float("nan")
            )
        with self.assertRaises(ValueError):
            cloud_oidc.OidcJwtVerifier(
                issuer=self.issuer, audience=self.audience, static_jwks=jwks, refresh_cooldown_seconds=-5.0
            )

    def test_jwks_key_rotation_refresh(self) -> None:
        clock_val = [1_800_000_000.0]
        active_jwks = [{"keys": [_rsa_jwk(self.rsa_k1, "kid-old")]}]
        fetch_count = [0]

        def fake_fetch(_url: str) -> dict:
            fetch_count[0] += 1
            return active_jwks[0]

        verifier = cloud_oidc.OidcJwtVerifier(
            issuer=self.issuer,
            audience=self.audience,
            jwks_url="https://auth.example.eu/realms/swirl/protocol/openid-connect/certs",
            cache_ttl_seconds=300.0,
            refresh_cooldown_seconds=10.0,
            fetcher=fake_fetch,
            clock=lambda: clock_val[0],
        )

        t1 = _sign_jwt({"alg": "RS256", "kid": "kid-old"}, self._base_claims(clock_val[0]), self.rsa_k1)
        verifier.verify_jwt(t1)
        self.assertEqual(fetch_count[0], 1)

        # Rotate Keycloak signing key to kid-new and advance clock past cooldown
        active_jwks[0] = {"keys": [_rsa_jwk(self.rsa_k1, "kid-old"), _rsa_jwk(self.rsa_k2, "kid-new")]}
        clock_val[0] += 15.0
        t2 = _sign_jwt({"alg": "RS256", "kid": "kid-new"}, self._base_claims(clock_val[0]), self.rsa_k2)
        claims = verifier.verify_jwt(t2)
        self.assertEqual(claims["preferred_username"], "alice")
        self.assertEqual(fetch_count[0], 2)

    def test_cloud_api_live_oidc_bearer_enforcement(self) -> None:
        api_mod = _load_api_module()
        now = time.time()
        jwks = {"keys": [_rsa_jwk(self.rsa_k1, "rsa-live")]}
        verifier = cloud_oidc.OidcJwtVerifier(
            issuer=self.issuer, audience=self.audience, static_jwks=jwks
        )
        with tempfile.TemporaryDirectory() as tmp:
            db = str(pathlib.Path(tmp) / "oidc.db")
            plane = cp.CloudControlPlane(db, driver=cozystack_driver.InMemoryCozystackDriver())
            srv = api_mod.ThreadingHTTPServer(
                ("127.0.0.1", 0),
                api_mod.make_handler(plane, {}, oidc_verifier=verifier),
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                dev_jwt = _sign_jwt(
                    {"alg": "RS256", "kid": "rsa-live"},
                    self._base_claims(now, groups=["/project-web-developer"]),
                    self.rsa_k1,
                )
                admin_jwt = _sign_jwt(
                    {"alg": "RS256", "kid": "rsa-live"},
                    self._base_claims(now, preferred_username="ops-admin", groups=["/platform-admins"]),
                    self.rsa_k1,
                )
                forged_jwt = _sign_jwt(
                    {"alg": "none", "kid": "rsa-live"},
                    self._base_claims(now, groups=["/platform-admins"]),
                )

                # Forged JWT -> 401
                code, _ = _http_json(f"{base}/v1/projects/acme/web/resources", token=forged_jwt)
                self.assertEqual(code, 401)

                # Developer JWT creates VM in acme/web -> 202
                code, body = _http_json(
                    f"{base}/v1/projects/acme/web/resources",
                    method="POST",
                    token=dev_jwt,
                    payload={"kind": "vm", "name": "oidc-vm", "size": "vm-standard-2"},
                )
                self.assertEqual(code, 202, body)
                self.assertEqual(body["resource"]["name"], "oidc-vm")

                # Same developer JWT denied on acme/other -> 403
                code, _ = _http_json(f"{base}/v1/projects/acme/other/resources", token=dev_jwt)
                self.assertEqual(code, 403)

                # Platform admin JWT lists /v1/hosts -> 200
                code, body = _http_json(f"{base}/v1/hosts", token=admin_jwt)
                self.assertEqual(code, 200, body)
                self.assertIn("items", body)
            finally:
                srv.shutdown()
                srv.server_close()
                plane.close()

    def test_non_object_jwks_rejected_with_oidc_error(self) -> None:
        now = 1_800_000_000.0
        tok = _sign_jwt({"alg": "RS256", "kid": "rsa-1"}, self._base_claims(now), self.rsa_k1)
        for bad_doc in (["not-an-object"], "string", 123):
            verifier = cloud_oidc.OidcJwtVerifier(
                issuer=self.issuer,
                audience=self.audience,
                jwks_url="https://auth.example.eu/jwks",
                fetcher=lambda _u, d=bad_doc: d,
                clock=lambda: now,
            )
            with self.assertRaises(cloud_oidc.OidcError):
                verifier.verify_jwt(tok)


if __name__ == "__main__":
    unittest.main()
