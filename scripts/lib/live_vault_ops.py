#!/usr/bin/env python3
"""Least-privilege pure-stdlib HashiCorp Vault KV v2 client for application secrets (TODO §67 B).

Authenticates to in-cluster Vault via Kubernetes Auth (`auth/kubernetes/login`) using
the pod's projected `audience: vault` JWT (`/var/run/secrets/vault/token`).
By design (policy `cloud-control-plane-apps-kv`):
  - Scoped strictly to `secret/data/apps/*` (create/update/patch/delete ONLY — NO read!)
    and `secret/metadata/apps/*` (list/read/delete).
  - Never accesses `secret/infra/*` or returns plaintext secret values to the browser.
"""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

VAULT_JWT_PATH = Path("/var/run/secrets/vault/token")
SLUG_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\Z")
SECRET_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,127}\Z")
ALLOWED_ENVS = frozenset({"int", "uat", "prod", "preview", "dev", "staging"})


class LiveVaultError(RuntimeError):
    def __init__(self, message: str, *, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def _valid_app_env(app: str, env: str, subkey: str = "app") -> tuple[str, str, str]:
    a = (app or "").strip().lower()
    e = (env or "").strip().lower()
    s = (subkey or "app").strip().lower()
    if not SLUG_RE.fullmatch(a):
        raise LiveVaultError(f"Invalid application slug: {a!r}", status_code=400)
    if e not in ALLOWED_ENVS:
        raise LiveVaultError(f"Invalid environment {e!r} (allowed: {sorted(ALLOWED_ENVS)})", status_code=400)
    if not SLUG_RE.fullmatch(s):
        raise LiveVaultError(f"Invalid Vault secret subpath: {s!r}", status_code=400)
    return a, e, s


def _valid_secret_keys(secrets: dict[str, str]) -> dict[str, str]:
    if not isinstance(secrets, dict) or not secrets:
        raise LiveVaultError("At least one secret key/value pair is required", status_code=400)
    cleaned: dict[str, str] = {}
    for k, v in secrets.items():
        ks = str(k).strip()
        if not SECRET_KEY_RE.fullmatch(ks):
            raise LiveVaultError(f"Invalid secret key name: {ks!r}", status_code=400)
        if not isinstance(v, str) or not v:
            raise LiveVaultError(f"Secret value for {ks!r} must be a non-empty string", status_code=400)
        cleaned[ks] = v
    return cleaned


class LiveVaultClient:
    """Write-only + metadata-read HashiCorp Vault KV v2 client over in-cluster HTTP/HTTPS."""

    def __init__(
        self,
        *,
        vault_addr: str | None = None,
        role: str = "cloud-control-plane",
        jwt_path: Path = VAULT_JWT_PATH,
        mount: str = "secret",
        transport: Callable[[str, str, dict[str, Any] | None, dict[str, str]], tuple[int, str]] | None = None,
        timeout: int = 10,
    ):
        self._transport = transport
        self._timeout = timeout
        self.vault_addr = (vault_addr or os.environ.get("VAULT_ADDR") or "").rstrip("/")
        if self.vault_addr and self._transport is None:
            parsed = urlparse(self.vault_addr)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise LiveVaultError(f"Invalid VAULT_ADDR {self.vault_addr!r}: must use http:// or https://", status_code=400)
        if not isinstance(mount, str) or not SLUG_RE.fullmatch(mount):
            raise LiveVaultError(f"Invalid Vault KV mount name: {mount!r}", status_code=400)
        self.role = role
        self.jwt_path = jwt_path
        self.mount = mount
        self._token: str = ""
        self._token_expires_at: float = 0.0
        self._token_lock = threading.Lock()

    @property
    def available(self) -> bool:
        return bool(self._transport or (self.vault_addr and self.jwt_path.is_file()))

    @staticmethod
    def _decode_vault_http_error(exc: HTTPError) -> tuple[int, dict[str, Any]]:
        with exc:
            raw = exc.read(65536).decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = {"errors": [raw[:200]]}
            return exc.code, parsed

    def _send_vault_http(
        self, method: str, path: str, body: dict[str, Any] | None, headers: dict[str, str]
    ) -> tuple[int, dict[str, Any]]:
        if not self.vault_addr:
            raise LiveVaultError("VAULT_ADDR is not configured", status_code=503)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = Request(f"{self.vault_addr}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=self._timeout) as resp:
                raw = resp.read(8 * 1024 * 1024).decode("utf-8", errors="replace")
                return resp.status, (json.loads(raw) if raw else {})
        except HTTPError as exc:
            return self._decode_vault_http_error(exc)
        except URLError as exc:
            raise LiveVaultError(f"Vault unreachable: {exc.reason}", status_code=503) from exc

    def _raw_request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        token: str | None = None,
        content_type: str = "application/json",
    ) -> tuple[int, dict[str, Any]]:
        headers = {"Accept": "application/json"}
        if token:
            headers["X-Vault-Token"] = token
        if body is not None:
            headers["Content-Type"] = content_type

        if self._transport is not None:
            status, text = self._transport(method, path, body, headers)
            return status, (json.loads(text) if text else {})

        return self._send_vault_http(method, path, body, headers)

    def _read_service_account_jwt(self) -> str:
        if self._transport is not None:
            return "mock-vault-jwt"
        if not self.jwt_path.is_file():
            raise LiveVaultError("Projected Vault ServiceAccount JWT is not mounted", status_code=503)
        return self.jwt_path.read_text(encoding="utf-8").strip()

    def _ensure_token(self) -> str:
        now = time.monotonic()
        if self._token and now < self._token_expires_at:
            return self._token
        with self._token_lock:
            now = time.monotonic()
            if self._token and now < self._token_expires_at:
                return self._token
            jwt = self._read_service_account_jwt()

            status, payload = self._raw_request(
                "POST",
                "/v1/auth/kubernetes/login",
                {"role": self.role, "jwt": jwt},
            )
            if status >= 400:
                errs = "; ".join(payload.get("errors") or [f"HTTP {status}"])
                raise LiveVaultError(f"Vault Kubernetes auth failed: {errs}", status_code=502 if status >= 500 else 403)
            auth = payload.get("auth") or {}
            tok = auth.get("client_token") or ""
            if not tok:
                raise LiveVaultError("Vault auth response missing client_token", status_code=502)
            ttl = int(auth.get("lease_duration") or 300)
            self._token = tok
            self._token_expires_at = now + max(15, ttl - 30)
            return tok

    def list_app_secret_paths(self, app: str, env: str) -> dict[str, Any]:
        """List secret subpaths under secret/metadata/apps/<app>/<env> (no values)."""
        if not self.available:
            return {"available": False, "reason": "Vault JWT or VAULT_ADDR not configured", "paths": []}
        a, e, _ = _valid_app_env(app, env)
        tok = self._ensure_token()
        status, payload = self._raw_request("LIST", f"/v1/{self.mount}/metadata/apps/{a}/{e}", token=tok)
        if status == 404:
            return {"available": True, "app": a, "env": e, "paths": []}
        if status >= 400:
            errs = "; ".join(payload.get("errors") or [f"HTTP {status}"])
            raise LiveVaultError(f"Vault metadata list failed: {errs}", status_code=status)
        keys = sorted((payload.get("data") or {}).get("keys") or [])
        return {"available": True, "app": a, "env": e, "paths": keys}

    def get_secret_metadata(self, app: str, env: str, subkey: str = "app") -> dict[str, Any]:
        """Return KV v2 metadata (version, timestamps, custom_metadata) — NEVER secret values."""
        if not self.available:
            return {"available": False, "exists": False, "reason": "Vault JWT or VAULT_ADDR not configured"}
        a, e, s = _valid_app_env(app, env, subkey)
        tok = self._ensure_token()
        status, payload = self._raw_request("GET", f"/v1/{self.mount}/metadata/apps/{a}/{e}/{s}", token=tok)
        if status == 404:
            return {"available": True, "exists": False, "path": f"apps/{a}/{e}/{s}", "currentVersion": 0, "keys": []}
        if status >= 400:
            errs = "; ".join(payload.get("errors") or [f"HTTP {status}"])
            raise LiveVaultError(f"Vault metadata read failed: {errs}", status_code=status)
        data = payload.get("data") or {}
        custom = data.get("custom_metadata") or {}
        tracked_keys = [k for k in str(custom.get("managed_keys") or "").split(",") if k]
        return {
            "available": True,
            "exists": True,
            "path": f"apps/{a}/{e}/{s}",
            "currentVersion": int(data.get("current_version") or 0),
            "createdTime": data.get("created_time", ""),
            "updatedTime": data.get("updated_time", ""),
            "managedKeys": sorted(tracked_keys),
            "updatedBy": custom.get("updated_by", ""),
            "plaintextReadable": False,
        }

    def write_app_secrets(
        self,
        app: str,
        env: str,
        secrets: dict[str, str],
        *,
        subkey: str = "app",
        actor: str = "admin",
        patch: bool = True,
    ) -> dict[str, Any]:
        """Write or patch write-only secret keys directly into Vault KV v2 (secret/data/apps/...)."""
        if not isinstance(patch, bool):
            raise LiveVaultError("patch must be a boolean", status_code=400)
        a, e, s = _valid_app_env(app, env, subkey)
        cleaned = _valid_secret_keys(secrets)
        tok = self._ensure_token()
        path = f"/v1/{self.mount}/data/apps/{a}/{e}/{s}"

        if patch:
            status, payload = self._raw_request(
                "PATCH", path, {"data": cleaned}, token=tok, content_type="application/merge-patch+json",
            )
            if status == 404:
                # Secret path does not exist yet -> create via POST
                status, payload = self._raw_request("POST", path, {"data": cleaned}, token=tok)
        else:
            status, payload = self._raw_request("POST", path, {"data": cleaned}, token=tok)

        if status >= 400:
            errs = "; ".join(payload.get("errors") or [f"HTTP {status}"])
            raise LiveVaultError(f"Vault secret write failed: {errs}", status_code=status)

        version = int((payload.get("data") or {}).get("version") or 1)
        # Update custom_metadata with the list of managed key names (NEVER values!) so the UI can display keys safely.
        meta_now = self.get_secret_metadata(a, e, s)
        existing_keys = set(meta_now.get("managedKeys") or [])
        all_keys = sorted(existing_keys | set(cleaned.keys())) if patch else sorted(cleaned.keys())
        self._raw_request(
            "POST",
            f"/v1/{self.mount}/metadata/apps/{a}/{e}/{s}",
            {
                "custom_metadata": {
                    "managed_keys": ",".join(all_keys)[:512],
                    "updated_by": actor[:120],
                    "managed_by": "cloud-control-plane",
                }
            },
            token=tok,
        )
        return {
            "path": f"apps/{a}/{e}/{s}",
            "version": version,
            "writtenKeys": sorted(cleaned.keys()),
            "managedKeys": all_keys,
            "writtenAt": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "plaintextReturned": False,
        }

    def delete_app_secret_path(self, app: str, env: str, subkey: str = "app") -> dict[str, Any]:
        """Delete a secret subpath under secret/metadata/apps/<app>/<env>/<subkey>."""
        a, e, s = _valid_app_env(app, env, subkey)
        tok = self._ensure_token()
        status, payload = self._raw_request("DELETE", f"/v1/{self.mount}/metadata/apps/{a}/{e}/{s}", token=tok)
        if status >= 400 and status != 404:
            errs = "; ".join(payload.get("errors") or [f"HTTP {status}"])
            raise LiveVaultError(f"Vault secret delete failed: {errs}", status_code=status)
        return {"deleted": True, "path": f"apps/{a}/{e}/{s}"}

    # ------------------------------------------------------------------
    # Live HYOK Vault Transit Key Lifecycle & Cryptographic Kill-Switch
    # Scoped strictly to transit/keys/hyok-* (NO export, NO decrypt/encrypt).
    # ------------------------------------------------------------------
    @staticmethod
    def _hyok_key_name(org_id: str) -> str:
        slug = (org_id or "").strip().lower()
        if not SLUG_RE.fullmatch(slug):
            raise LiveVaultError(f"Invalid organization slug for HYOK key: {org_id!r}", status_code=400)
        return f"hyok-{slug}"

    @staticmethod
    def _format_transit_key(key_name: str, data: dict[str, Any]) -> dict[str, Any]:
        latest = int(data.get("latest_version") or 1)
        min_dec = int(data.get("min_decryption_version") or 1)
        return {
            "available": True,
            "exists": True,
            "keyName": key_name,
            "type": data.get("type", "aes256-gcm96"),
            "exportable": bool(data.get("exportable", False)),
            "latestVersion": latest,
            "minDecryptionVersion": min_dec,
            "cryptographicallyLocked": bool(latest > 1 and min_dec >= latest),
        }

    def get_hyok_transit_key(self, org_id: str) -> dict[str, Any]:
        """Inspect live Vault Transit HYOK key status (metadata only, never key material)."""
        if not self.available:
            return {"available": False, "exists": False, "reason": "Vault JWT or VAULT_ADDR not configured"}
        key_name = self._hyok_key_name(org_id)
        tok = self._ensure_token()
        status, payload = self._raw_request("GET", f"/v1/transit/keys/{key_name}", token=tok)
        if status == 404:
            return {"available": True, "exists": False, "keyName": key_name, "cryptographicallyLocked": False}
        if status >= 400:
            errs = "; ".join(payload.get("errors") or [f"HTTP {status}"])
            raise LiveVaultError(f"Vault Transit HYOK read failed: {errs}", status_code=status)
        return self._format_transit_key(key_name, payload.get("data") or {})

    def ensure_hyok_transit_key(self, org_id: str) -> dict[str, Any]:
        """Ensure a non-exportable AES-256-GCM96 Vault Transit HYOK key exists for the org."""
        if not self.available:
            return {"available": False, "exists": False, "reason": "Vault JWT or VAULT_ADDR not configured"}
        key_name = self._hyok_key_name(org_id)
        tok = self._ensure_token()
        status, payload = self._raw_request(
            "POST",
            f"/v1/transit/keys/{key_name}",
            {"type": "aes256-gcm96", "exportable": False},
            token=tok,
        )
        if status >= 400:
            errs = "; ".join(payload.get("errors") or [f"HTTP {status}"])
            raise LiveVaultError(f"Vault Transit HYOK create failed: {errs}", status_code=status)
        return self.get_hyok_transit_key(org_id)

    def withdraw_hyok_transit_key(self, org_id: str) -> dict[str, Any]:
        """Trigger real Vault Transit HYOK kill-switch: rotate key & raise min_decryption_version.

        Rotating to V_new and setting min_decryption_version=V_new makes all existing
        ciphertexts (encrypted under v1..V_new-1) immediately undecryptable until restored.
        """
        if not self.available:
            return {"available": False, "exists": False, "reason": "Vault JWT or VAULT_ADDR not configured"}
        key_name = self._hyok_key_name(org_id)
        self.ensure_hyok_transit_key(org_id)
        tok = self._ensure_token()
        rot_st, rot_payload = self._raw_request("POST", f"/v1/transit/keys/{key_name}/rotate", {}, token=tok)
        if rot_st >= 400:
            errs = "; ".join(rot_payload.get("errors") or [f"HTTP {rot_st}"])
            raise LiveVaultError(f"Vault Transit HYOK rotate failed: {errs}", status_code=rot_st)
        latest = int((rot_payload.get("data") or {}).get("latest_version") or 0)
        if latest < 2:
            info = self.get_hyok_transit_key(org_id)
            latest = int(info.get("latestVersion") or 2)
        cfg_st, cfg_payload = self._raw_request(
            "POST",
            f"/v1/transit/keys/{key_name}/config",
            {"min_decryption_version": latest},
            token=tok,
        )
        if cfg_st >= 400:
            errs = "; ".join(cfg_payload.get("errors") or [f"HTTP {cfg_st}"])
            raise LiveVaultError(f"Vault Transit HYOK lock failed: {errs}", status_code=cfg_st)
        res = self.get_hyok_transit_key(org_id)
        res["action"] = "withdrawn"
        return res

    def restore_hyok_transit_key(self, org_id: str) -> dict[str, Any]:
        """Restore decryptability of prior ciphertext versions by resetting min_decryption_version=1."""
        if not self.available:
            return {"available": False, "exists": False, "reason": "Vault JWT or VAULT_ADDR not configured"}
        key_name = self._hyok_key_name(org_id)
        tok = self._ensure_token()
        cfg_st, cfg_payload = self._raw_request(
            "POST",
            f"/v1/transit/keys/{key_name}/config",
            {"min_decryption_version": 1},
            token=tok,
        )
        if cfg_st >= 400:
            errs = "; ".join(cfg_payload.get("errors") or [f"HTTP {cfg_st}"])
            raise LiveVaultError(f"Vault Transit HYOK restore failed: {errs}", status_code=cfg_st)
        res = self.get_hyok_transit_key(org_id)
        res["action"] = "restored"
        return res

    # ------------------------------------------------------------------
    # Live Layered Per-Person Dynamic PostgreSQL Access (Vault database/ engine)
    # Scoped strictly to database/creds/app-* (ZERO platform DBs, ZERO database/config/*).
    # ------------------------------------------------------------------
    _DB_ROLE_RE = re.compile(r"^app-([a-z][a-z0-9_]{0,39})-(ro|rw)\Z")
    _EXCLUDED_PLATFORM_DBS = frozenset({
        "postgres", "template0", "template1", "keycloak", "odoo",
        "sonarqube", "vaultwarden", "zammad", "unleash",
        "gitlab", "grafana", "dbgate", "matomo", "cloud_control_plane", "swirl_cloud",
    })

    @classmethod
    def _parse_db_role_entry(cls, rname: str) -> dict[str, Any] | None:
        m = cls._DB_ROLE_RE.fullmatch(rname)
        if not m:
            return None
        db_name, mode = m.group(1), m.group(2)
        if db_name in cls._EXCLUDED_PLATFORM_DBS:
            return None
        env_name = "int" if db_name.endswith("_int") else ("uat" if db_name.endswith("_uat") else "prod")
        return {
            "role": rname,
            "database": db_name,
            "environment": env_name,
            "mode": mode,
            "privilege": "READ-WRITE" if mode == "rw" else "READ-ONLY",
            "defaultTtl": "1h",
            "maxTtl": "4h",
        }

    def list_db_access_roles(self) -> dict[str, Any]:
        """List configured Vault dynamic application database roles (metadata only)."""
        if not self.available:
            return {"available": False, "roles": [], "reason": "Vault JWT or VAULT_ADDR not configured"}
        tok = self._ensure_token()
        status, payload = self._raw_request("LIST", "/v1/database/roles", token=tok)
        if status == 404:
            return {"available": True, "roles": []}
        if status >= 400:
            errs = "; ".join(payload.get("errors") or [f"HTTP {status}"])
            raise LiveVaultError(f"Vault database role list failed: {errs}", status_code=status)
        keys = sorted((payload.get("data") or {}).get("keys") or [])
        roles = [entry for rname in keys if (entry := self._parse_db_role_entry(rname)) is not None]
        return {"available": True, "roles": roles}

    def _validate_db_role_access(self, role_name: str, caller_role: str) -> tuple[str, str, str, str]:
        rname = (role_name or "").strip()
        m = self._DB_ROLE_RE.fullmatch(rname)
        if not m:
            raise LiveVaultError(
                f"Invalid dynamic DB role {rname!r}; expected app-<database>-(ro|rw)",
                status_code=400,
            )
        db_name, mode = m.group(1), m.group(2)
        if db_name in self._EXCLUDED_PLATFORM_DBS:
            raise LiveVaultError(
                f"Platform database {db_name!r} is strictly excluded from Console dynamic credentials",
                status_code=403,
            )
        env_name = "int" if db_name.endswith("_int") else ("uat" if db_name.endswith("_uat") else "prod")
        if caller_role not in ("admin", "owner", "operator", "developer"):
            raise LiveVaultError(f"Role {caller_role!r} is not permitted to mint database credentials", status_code=403)
        if mode == "rw" and env_name == "prod":
            raise LiveVaultError(
                f"Read-write dynamic credentials are forbidden on production database {db_name!r}; use {f'app-{db_name}-ro'} (read-only)",
                status_code=403,
            )
        return rname, db_name, env_name, mode

    def issue_db_access_credentials(
        self,
        role_name: str,
        *,
        actor: str,
        caller_role: str,
    ) -> dict[str, Any]:
        """Mint short-lived personal PostgreSQL credentials from Vault database/creds/app-*."""
        rname, db_name, env_name, mode = self._validate_db_role_access(role_name, caller_role)

        tok = self._ensure_token()
        status, payload = self._raw_request("GET", f"/v1/database/creds/{rname}", token=tok)
        if status >= 400:
            errs = "; ".join(payload.get("errors") or [f"HTTP {status}"])
            raise LiveVaultError(f"Vault dynamic DB credential mint failed: {errs}", status_code=status)
        data = payload.get("data") or {}
        username = str(data.get("username") or "")
        password = str(data.get("password") or "")
        lease_id = str(payload.get("lease_id") or "")
        ttl = int(payload.get("lease_duration") or 3600)
        expires_at = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=ttl)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "role": rname,
            "database": db_name,
            "environment": env_name,
            "mode": mode,
            "privilege": "READ-WRITE" if mode == "rw" else "READ-ONLY",
            "username": username,
            "password": password,
            "leaseId": lease_id,
            "leaseDurationSeconds": ttl,
            "expiresAt": expires_at,
            "issuedTo": actor,
            "psqlCommand": f"PGPASSWORD='<copied>' psql -h postgres.infra.svc.cluster.local -p 5432 -U {username} -d {db_name}",
        }
