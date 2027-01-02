#!/usr/bin/env python3
"""Keycloak OIDC / JWKS RS256 & ES256 JWT verifier for Swirl Cloud /v1 API (ADR 0043, TODO §54).

Strictly enforces asymmetric verification (RS256, ES256) against a JWKS keyset
(remote URL with cached TTL + key-rotation refresh, or static file/dict),
rejects ``alg: none`` and symmetric ``HS*`` algorithm-confusion tokens, and
validates ``iss``, ``aud``/``azp``, ``exp``, and ``nbf``.
"""

from __future__ import annotations

import base64
import json
import math
import pathlib
import threading
import time
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
    _HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - stdlib-only container runtime
    InvalidSignature = Exception
    hashes = ec = padding = rsa = utils = None
    _HAS_CRYPTOGRAPHY = False

ALLOWED_ALGS = frozenset({"RS256", "ES256"})


def _validate_jwks_url(url: str) -> str:
    if not isinstance(url, str) or not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ValueError(f"Invalid JWKS URL {url!r}")
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError(f"JWKS URL must use http:// or https:// with a valid hostname: {url!r}")
    return url


def _validate_non_negative_seconds(value, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a finite non-negative number, got {value!r}")
    return float(value)


class OidcError(ValueError):
    """Raised when a bearer JWT fails format, signature, key, or claim validation."""


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise OidcError("Empty base64url segment")
    pad = "=" * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(segment + pad)
    except Exception as exc:
        raise OidcError(f"Invalid base64url encoding: {exc}") from None


def _b64url_uint(segment: str) -> int:
    raw = _b64url_decode(segment)
    if not raw:
        raise OidcError("Empty JWK integer component")
    return int.from_bytes(raw, "big")


def _ec_jwk_to_public_key(jwk: dict):
    if jwk.get("crv") != "P-256":
        raise OidcError(f"Unsupported EC curve {jwk.get('crv')!r}; only P-256 is accepted")
    if "x" not in jwk or "y" not in jwk:
        raise OidcError("EC JWK missing required 'x' or 'y' parameter")
    return ec.EllipticCurvePublicNumbers(
        x=_b64url_uint(jwk["x"]), y=_b64url_uint(jwk["y"]), curve=ec.SECP256R1(),
    ).public_key()


def jwk_to_public_key(jwk: dict):
    """Convert an RSA or P-256 EC JWK dict to a cryptography public key object."""
    kty = jwk.get("kty")
    try:
        if kty == "RSA":
            if "n" not in jwk or "e" not in jwk:
                raise OidcError("RSA JWK missing required 'n' or 'e' parameter")
            n = _b64url_uint(jwk["n"])
            e = _b64url_uint(jwk["e"])
            return rsa.RSAPublicNumbers(e=e, n=n).public_key()
        if kty == "EC":
            return _ec_jwk_to_public_key(jwk)
    except OidcError:
        raise
    except (ValueError, TypeError) as exc:
        raise OidcError(f"Malformed {kty!r} JWK parameters: {exc}") from None
    raise OidcError(f"Unsupported JWK kty {kty!r}")


def _verify_signature(alg: str, public_key, signing_input: bytes, signature: bytes) -> None:
    try:
        if alg == "RS256":
            if not isinstance(public_key, rsa.RSAPublicKey):
                raise OidcError("RS256 token matched non-RSA key")
            public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            return
        if alg == "ES256":
            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                raise OidcError("ES256 token matched non-EC key")
            if len(signature) != 64:
                raise OidcError("ES256 raw R||S signature must be 64 bytes")
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            der_sig = utils.encode_dss_signature(r, s)
            public_key.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
            return
    except InvalidSignature:
        raise OidcError("JWT cryptographic signature verification failed") from None
    raise OidcError(f"Unsupported JWT algorithm {alg!r}")


class OidcJwtVerifier:
    """Thread-safe Keycloak JWKS verifier with TTL cache and rotation-aware refresh."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks_url: str | None = None,
        jwks_file: str | pathlib.Path | None = None,
        static_jwks: dict | None = None,
        cache_ttl_seconds: float = 300.0,
        refresh_cooldown_seconds: float = 30.0,
        clock_skew_seconds: float = 30.0,
        fetcher=None,
        clock=None,
    ):
        if not issuer:
            raise ValueError("OIDC issuer must be non-empty")
        if not audience:
            raise ValueError("OIDC audience must be non-empty")
        if not any((jwks_url, jwks_file, static_jwks)):
            raise ValueError("Specify one of jwks_url, jwks_file, or static_jwks")
        if jwks_url is not None:
            _validate_jwks_url(jwks_url)

        self.issuer = issuer.rstrip("/")
        self.audience = audience
        self.jwks_url = jwks_url
        self.jwks_file = pathlib.Path(jwks_file) if jwks_file else None
        self._static_jwks = static_jwks
        self.cache_ttl_seconds = _validate_non_negative_seconds(cache_ttl_seconds, "cache_ttl_seconds")
        self.refresh_cooldown_seconds = _validate_non_negative_seconds(
            refresh_cooldown_seconds, "refresh_cooldown_seconds"
        )
        self.clock_skew_seconds = _validate_non_negative_seconds(clock_skew_seconds, "clock_skew_seconds")
        self._fetcher = fetcher or self._http_fetch_jwks
        self._clock = clock or time.time

        self._lock = threading.Lock()
        self._keys_by_kid: dict[str, dict] = {}
        self._last_loaded: float = 0.0

    def _http_fetch_jwks(self, url: str) -> dict:
        _validate_jwks_url(url)
        req = Request(url, headers={"Accept": "application/json"})
        try:
            with urlopen(req, timeout=10) as resp:
                raw = resp.read(1_048_576 + 1)
                if len(raw) > 1_048_576:
                    raise OidcError("JWKS response exceeded 1 MiB safety limit")
                return json.loads(raw.decode("utf-8"))
        except OidcError:
            raise
        except HTTPError as exc:
            with exc:
                raise OidcError(f"Failed to fetch JWKS from {url}: HTTP {exc.code}") from None
        except (OSError, ValueError) as exc:
            raise OidcError(f"Failed to fetch JWKS from {url}: {exc}") from None

    def _read_jwks_file(self) -> Any:
        assert self.jwks_file is not None
        try:
            with self.jwks_file.open("rb") as fh:
                raw = fh.read(1_048_576 + 1)
            if len(raw) > 1_048_576:
                raise OidcError(f"JWKS file {self.jwks_file} exceeded 1 MiB safety limit")
            return json.loads(raw.decode("utf-8"))
        except OidcError:
            raise
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise OidcError(f"Failed to load JWKS file {self.jwks_file}: {exc}") from None

    @staticmethod
    def _index_jwks_keys(raw_keys: list) -> dict[str, dict]:
        indexed: dict[str, dict] = {}
        for item in raw_keys:
            if not isinstance(item, dict):
                continue
            if item.get("use") and item["use"] != "sig":
                continue
            kid = item.get("kid")
            if kid:
                indexed[str(kid)] = item
        return indexed

    def _load_jwks_unlocked(self) -> None:
        if self._static_jwks is not None:
            doc = self._static_jwks
        elif self.jwks_file is not None:
            doc = self._read_jwks_file()
        else:
            assert self.jwks_url is not None
            doc = self._fetcher(self.jwks_url)

        if not isinstance(doc, dict):
            raise OidcError("JWKS document must be a JSON object")
        raw_keys = doc.get("keys")
        if not isinstance(raw_keys, list) or not raw_keys:
            raise OidcError("JWKS document contains no keys")
        self._keys_by_kid = self._index_jwks_keys(raw_keys)
        self._last_loaded = self._clock()

    def _get_jwk(self, kid: str) -> dict:
        now = self._clock()
        with self._lock:
            stale = (now - self._last_loaded) >= self.cache_ttl_seconds or not self._keys_by_kid
            if stale:
                self._load_jwks_unlocked()
            jwk = self._keys_by_kid.get(kid)
            if jwk is None and (now - self._last_loaded) >= self.refresh_cooldown_seconds:
                self._load_jwks_unlocked()
                jwk = self._keys_by_kid.get(kid)
            if jwk is None:
                raise OidcError(f"Unknown signing key id (kid={kid!r})")
            return jwk

    @staticmethod
    def _reject_json_constant(val: str):
        raise OidcError(f"Non-standard JSON constant {val!r} is forbidden in JWT")

    @classmethod
    def _decode_jwt_segments(cls, token: str) -> tuple[dict, dict, str, str, str]:
        if not isinstance(token, str):
            raise OidcError("JWT must be a string")
        parts = token.split(".")
        if len(parts) != 3:
            raise OidcError("JWT must have three dot-separated segments")
        header_b64, payload_b64, sig_b64 = parts
        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"), parse_constant=cls._reject_json_constant)
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"), parse_constant=cls._reject_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OidcError(f"Malformed JWT JSON: {exc}") from None
        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise OidcError("JWT header and payload must be JSON objects")
        return header, payload, header_b64, payload_b64, sig_b64

    def verify_jwt(self, token: str) -> dict:
        """Verify JWT signature and standard OIDC claims, returning the decoded payload."""
        if not _HAS_CRYPTOGRAPHY:
            raise OidcError("cryptography package is required for OIDC JWKS verification")
        header, payload, header_b64, payload_b64, sig_b64 = self._decode_jwt_segments(token)

        alg = header.get("alg")
        if alg not in ALLOWED_ALGS:
            raise OidcError(f"Disallowed JWT algorithm {alg!r}; allowed: {sorted(ALLOWED_ALGS)}")
        kid = header.get("kid")
        if not kid or not isinstance(kid, str):
            raise OidcError("JWT header missing required kid")

        jwk = self._get_jwk(kid)
        if jwk.get("alg") and jwk["alg"] != alg:
            raise OidcError(f"JWT alg {alg!r} does not match JWK alg {jwk['alg']!r}")

        public_key = jwk_to_public_key(jwk)
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = _b64url_decode(sig_b64)
        _verify_signature(alg, public_key, signing_input, signature)

        self._validate_claims(payload)
        return payload

    @staticmethod
    def _finite_timestamp(val, name: str) -> float:
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
            raise OidcError(f"JWT {name} claim must be a finite numeric timestamp")
        return float(val)

    def _validate_claim_timestamps(self, claims: dict, now: float) -> None:
        exp = claims.get("exp")
        if exp is None:
            raise OidcError("JWT missing numeric exp claim")
        if now > self._finite_timestamp(exp, "exp") + self.clock_skew_seconds:
            raise OidcError("JWT has expired")

        nbf = claims.get("nbf")
        if nbf is not None and now + self.clock_skew_seconds < self._finite_timestamp(nbf, "nbf"):
            raise OidcError("JWT is not yet valid (nbf)")

        iat = claims.get("iat")
        if iat is not None and self._finite_timestamp(iat, "iat") > now + self.clock_skew_seconds:
            raise OidcError("JWT iat is in the future")

    def _validate_claims(self, claims: dict) -> None:
        now = self._clock()
        iss = str(claims.get("iss", "")).rstrip("/")
        if iss != self.issuer:
            raise OidcError(f"JWT issuer mismatch: got {iss!r}, expected {self.issuer!r}")

        aud = claims.get("aud")
        azp = claims.get("azp")
        aud_list = [aud] if isinstance(aud, str) else (list(aud) if isinstance(aud, list) else [])
        if self.audience not in aud_list and azp != self.audience:
            raise OidcError(f"JWT audience mismatch: expected {self.audience!r}")
        self._validate_claim_timestamps(claims, now)
