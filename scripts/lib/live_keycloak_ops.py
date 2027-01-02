#!/usr/bin/env python3
"""Least-privilege pure-stdlib Keycloak Admin REST API client (TODO §63 / §67 B).

Authenticates via OAuth2 `client_credentials` using the dedicated realm-scoped
service-account client (`cloud-control-plane-iam`), granted ONLY the
`realm-management` roles `view-users`, `manage-users`, `query-users`, and
`query-groups` (never `realm-admin` and never `master` realm).

Provides everyday administration without a terminal:
  - List / search users with their group memberships and TOTP status
  - Invite new users (temporary password / required actions email + group assignment)
  - Enable / disable user accounts (blocks self-disable lockout)
  - Trigger password reset and/or MFA (TOTP) reconfiguration
  - List realm groups and add/remove user group memberships (blocks removing self
    from `platform-admins`)
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlparse
from urllib.request import Request, urlopen

import cloud_validation as cv

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}\Z")
EMAIL_RE = cv.EMAIL_RE
UUID_RE = re.compile(r"^[a-fA-F0-9-]{8,64}\Z")
ALLOWED_ACTIONS = frozenset({"UPDATE_PASSWORD", "CONFIGURE_TOTP", "VERIFY_EMAIL", "UPDATE_PROFILE"})


def _matches_actor(user: dict[str, Any], actor_email: str) -> bool:
    actor = (actor_email or "").strip().lower()
    if not actor:
        return False
    u_email = str(user.get("email") or "").strip().lower()
    u_name = str(user.get("username") or "").strip().lower()
    return actor == u_email or (bool(u_name) and actor == u_name)


class LiveKeycloakError(RuntimeError):
    def __init__(self, message: str, *, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


class LiveKeycloakClient:
    """Pure-stdlib Keycloak Admin REST client scoped to the application realm."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        realm: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        transport: Callable[[str, str, bytes | None, dict[str, str]], tuple[int, str]] | None = None,
        timeout: int = 10,
    ):
        self._transport = transport
        self._timeout = timeout
        self.base_url = (base_url or os.environ.get("KEYCLOAK_URL") or "").rstrip("/")
        if self.base_url and self._transport is None:
            parsed = urlparse(self.base_url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise LiveKeycloakError(f"Invalid KEYCLOAK_URL {self.base_url!r}: must use http:// or https://", status_code=400)
        self.realm = (realm or os.environ.get("KEYCLOAK_REALM") or "").strip()
        if self.realm.lower() == "master":
            raise LiveKeycloakError("Keycloak master realm is forbidden for cloud-control-plane IAM management", status_code=403)
        self.client_id = (client_id or os.environ.get("KEYCLOAK_CLIENT_ID") or "cloud-control-plane-iam").strip()
        self._client_secret = (client_secret if client_secret is not None else os.environ.get("KEYCLOAK_CLIENT_SECRET") or "").strip()
        self._token: str = ""
        self._token_expires_at: float = 0.0
        self._token_lock = threading.Lock()

    @property
    def available(self) -> bool:
        if self._transport is not None:
            return True
        return bool(self.base_url and self.realm and self.client_id and self._client_secret)

    def _raw(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        hdrs = dict(headers or {})
        if self._transport is not None:
            return self._transport(method, path, body, hdrs)
        if not self.base_url:
            raise LiveKeycloakError("KEYCLOAK_URL is not configured", status_code=503)
        url = f"{self.base_url}{path}"
        req = Request(url, data=body, headers=hdrs, method=method)
        try:
            with urlopen(req, timeout=self._timeout) as resp:
                return resp.status, resp.read(16 * 1024 * 1024).decode("utf-8", errors="replace")
        except HTTPError as exc:
            with exc:
                return exc.code, exc.read(65536).decode("utf-8", errors="replace")
        except URLError as exc:
            raise LiveKeycloakError(f"Keycloak unreachable: {exc.reason}", status_code=503) from exc

    def _fetch_token_unlocked(self, now: float) -> str:
        form = urlencode({
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_secret": self._client_secret,
        }).encode("utf-8")
        status, text = self._raw(
            "POST",
            f"/realms/{quote(self.realm, safe='')}/protocol/openid-connect/token",
            body=form,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        )
        if status >= 400:
            raise LiveKeycloakError(f"Keycloak token exchange failed ({status}): {text[:200]}", status_code=502 if status >= 500 else 403)
        payload = json.loads(text) if text else {}
        tok = payload.get("access_token") or ""
        if not tok:
            raise LiveKeycloakError("Keycloak token response missing access_token", status_code=502)
        ttl = int(payload.get("expires_in") or 60)
        self._token = tok
        self._token_expires_at = now + max(10, ttl - 15)
        return tok

    def _ensure_token(self) -> str:
        if not self.available:
            raise LiveKeycloakError("Keycloak Admin service account is not configured", status_code=503)
        now = time.monotonic()
        if self._token and now < self._token_expires_at:
            return self._token
        with self._token_lock:
            now = time.monotonic()
            if self._token and now < self._token_expires_at:
                return self._token
            return self._fetch_token_unlocked(now)

    @staticmethod
    def _decode_admin_error(status: int, text: str) -> str:
        try:
            parsed = json.loads(text)
            return parsed.get("errorMessage") or parsed.get("error") or text[:240]
        except Exception:
            return text[:240] or f"HTTP {status}"

    def _admin_json(self, method: str, subpath: str, body: Any = None) -> tuple[int, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        path = f"/admin/realms/{quote(self.realm, safe='')}{subpath}"
        for attempt in range(2):
            tok = self._ensure_token()
            headers = {"Authorization": f"Bearer {tok}", "Accept": "application/json"}
            if body is not None:
                headers["Content-Type"] = "application/json"
            status, text = self._raw(method, path, body=data, headers=headers)
            if status == 401 and attempt == 0:
                self._token = ""
                self._token_expires_at = 0.0
                continue
            break
        if status >= 400:
            msg = self._decode_admin_error(status, text)
            raise LiveKeycloakError(f"Keycloak API {method} {subpath} failed ({status}): {msg}", status_code=status)
        if not text:
            return status, None
        try:
            return status, json.loads(text)
        except Exception:
            return status, text

    def list_groups(self) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "realm": self.realm, "groups": []}
        _, raw_groups = self._admin_json("GET", "/groups?briefRepresentation=true&max=200")
        groups = []
        for g in raw_groups or []:
            gid = g.get("id", "")
            member_count = 0
            if gid:
                try:
                    _, members = self._admin_json("GET", f"/groups/{quote(gid, safe='')}/members?max=200")
                    member_count = len(members or [])
                except LiveKeycloakError:
                    member_count = 0
            groups.append({
                "id": gid,
                "name": g.get("name", ""),
                "path": g.get("path", ""),
                "memberCount": member_count,
            })
        groups.sort(key=lambda x: x["name"].lower())
        return {"available": True, "realm": self.realm, "groups": groups}

    def list_users(self, *, search: str = "", limit: int = 100) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "realm": self.realm, "users": []}
        if isinstance(limit, bool):
            raise LiveKeycloakError("limit must be an integer", status_code=400)
        max_n = max(1, min(int(limit), 200))
        q = f"?max={max_n}"
        if search.strip():
            q += f"&search={quote(search.strip(), safe='')}"
        _, raw_users = self._admin_json("GET", f"/users{q}")
        users = []
        for u in raw_users or []:
            uid = u.get("id", "")
            # Skip internal service-account-* technical identities in human user view
            uname = u.get("username", "")
            if uname.startswith("service-account-"):
                continue
            ugroups = []
            if uid:
                try:
                    _, glist = self._admin_json("GET", f"/users/{quote(uid, safe='')}/groups?briefRepresentation=true")
                    ugroups = [{"id": g.get("id", ""), "name": g.get("name", "")} for g in (glist or [])]
                except LiveKeycloakError:
                    ugroups = []
            users.append({
                "id": uid,
                "username": uname,
                "email": u.get("email", ""),
                "firstName": u.get("firstName", ""),
                "lastName": u.get("lastName", ""),
                "enabled": bool(u.get("enabled", False)),
                "emailVerified": bool(u.get("emailVerified", False)),
                "totp": bool(u.get("totp", False)),
                "requiredActions": list(u.get("requiredActions") or []),
                "createdTimestamp": u.get("createdTimestamp"),
                "groups": sorted(ugroups, key=lambda x: x["name"].lower()),
            })
        users.sort(key=lambda x: (x["username"] or "").lower())
        return {"available": True, "realm": self.realm, "users": users}

    def _assign_groups_and_send_invite(
        self, uid: str, group_ids: list[str] | None, req_actions: list[str], send_email: bool
    ) -> tuple[list[str], bool, str]:
        assigned = []
        for gid in group_ids or []:
            g = str(gid).strip()
            if g and UUID_RE.fullmatch(g):
                self._admin_json("PUT", f"/users/{quote(uid, safe='')}/groups/{quote(g, safe='')}", {})
                assigned.append(g)
        email_sent, email_note = False, ""
        if send_email:
            try:
                self._admin_json("PUT", f"/users/{quote(uid, safe='')}/execute-actions-email", req_actions)
                email_sent = True
            except LiveKeycloakError as exc:
                email_note = f"User created with required actions {req_actions}; invite email skipped ({exc})"
        return assigned, email_sent, email_note

    def invite_user(
        self,
        *,
        username: str,
        email: str,
        first_name: str = "",
        last_name: str = "",
        group_ids: list[str] | None = None,
        require_totp: bool = True,
        send_email: bool = True,
    ) -> dict[str, Any]:
        if not isinstance(require_totp, bool) or not isinstance(send_email, bool):
            raise LiveKeycloakError("require_totp and send_email must be booleans", status_code=400)
        if group_ids is not None and not isinstance(group_ids, list):
            raise LiveKeycloakError("group_ids must be a list of group UUIDs", status_code=400)
        uname = (username or "").strip().lower()
        mail = (email or "").strip().lower()
        if not USERNAME_RE.fullmatch(uname):
            raise LiveKeycloakError(f"Invalid username {uname!r} (2-64 alphanumeric/._-)", status_code=400)
        if not EMAIL_RE.fullmatch(mail):
            raise LiveKeycloakError(f"Invalid email address {mail!r}", status_code=400)
        req_actions = ["UPDATE_PASSWORD"] + (["CONFIGURE_TOTP"] if require_totp else [])
        self._admin_json(
            "POST",
            "/users",
            {
                "username": uname,
                "email": mail,
                "firstName": (first_name or "").strip(),
                "lastName": (last_name or "").strip(),
                "enabled": True,
                "emailVerified": False,
                "requiredActions": req_actions,
            },
        )
        _, found = self._admin_json("GET", f"/users?username={quote(uname, safe='')}&exact=true")
        if not found:
            raise LiveKeycloakError("User created in Keycloak but could not be resolved by username", status_code=502)
        uid = found[0]["id"]
        assigned, email_sent, email_note = self._assign_groups_and_send_invite(uid, group_ids, req_actions, send_email)
        return {
            "id": uid,
            "username": uname,
            "email": mail,
            "requiredActions": req_actions,
            "assignedGroupIds": assigned,
            "emailSent": email_sent,
            "emailNote": email_note,
        }

    def set_user_enabled(self, user_id: str, enabled: bool, *, actor_email: str = "") -> dict[str, Any]:
        if not isinstance(enabled, bool):
            raise LiveKeycloakError("enabled must be a boolean", status_code=400)
        uid = (user_id or "").strip()
        if not UUID_RE.fullmatch(uid):
            raise LiveKeycloakError(f"Invalid Keycloak user id: {uid!r}", status_code=400)
        _, user = self._admin_json("GET", f"/users/{quote(uid, safe='')}")
        if not enabled and _matches_actor(user, actor_email):
            raise LiveKeycloakError("Refusing to disable your own administrator account", status_code=403)
        self._admin_json("PUT", f"/users/{quote(uid, safe='')}", {"enabled": bool(enabled)})
        return {"id": uid, "username": user.get("username", ""), "enabled": bool(enabled)}

    def trigger_user_actions(self, user_id: str, actions: list[str], *, send_email: bool = True) -> dict[str, Any]:
        if not isinstance(send_email, bool):
            raise LiveKeycloakError("send_email must be a boolean", status_code=400)
        if not isinstance(actions, list):
            raise LiveKeycloakError("actions must be a list of action names", status_code=400)
        uid = (user_id or "").strip()
        if not UUID_RE.fullmatch(uid):
            raise LiveKeycloakError(f"Invalid Keycloak user id: {uid!r}", status_code=400)
        cleaned = [a.strip() for a in (actions or []) if a and a.strip() in ALLOWED_ACTIONS]
        if not cleaned:
            raise LiveKeycloakError(f"At least one valid action required ({sorted(ALLOWED_ACTIONS)})", status_code=400)
        _, user = self._admin_json("GET", f"/users/{quote(uid, safe='')}")
        merged = sorted(set(user.get("requiredActions") or []) | set(cleaned))
        self._admin_json("PUT", f"/users/{quote(uid, safe='')}", {"requiredActions": merged})
        email_sent = False
        email_note = ""
        if send_email:
            try:
                self._admin_json("PUT", f"/users/{quote(uid, safe='')}/execute-actions-email", cleaned)
                email_sent = True
            except LiveKeycloakError as exc:
                email_note = f"Required actions set for next sign-in; email skipped ({exc})"
        return {
            "id": uid,
            "username": user.get("username", ""),
            "requiredActions": merged,
            "emailSent": email_sent,
            "emailNote": email_note,
        }

    def set_user_group(
        self,
        user_id: str,
        group_id: str,
        *,
        member: bool,
        actor_email: str = "",
    ) -> dict[str, Any]:
        if not isinstance(member, bool):
            raise LiveKeycloakError("member must be a boolean", status_code=400)
        uid = (user_id or "").strip()
        gid = (group_id or "").strip()
        if not UUID_RE.fullmatch(uid) or not UUID_RE.fullmatch(gid):
            raise LiveKeycloakError("Invalid Keycloak user or group id", status_code=400)
        if not member and actor_email:
            _, user = self._admin_json("GET", f"/users/{quote(uid, safe='')}")
            _, group = self._admin_json("GET", f"/groups/{quote(gid, safe='')}")
            if _matches_actor(user, actor_email) and group.get("name") == "platform-admins":
                raise LiveKeycloakError("Refusing to remove your own account from platform-admins", status_code=403)
        if member:
            self._admin_json("PUT", f"/users/{quote(uid, safe='')}/groups/{quote(gid, safe='')}", {})
        else:
            self._admin_json("DELETE", f"/users/{quote(uid, safe='')}/groups/{quote(gid, safe='')}")
        return {"userId": uid, "groupId": gid, "member": bool(member)}

    def offboard_user_by_email(self, email: str, *, actor_email: str = "") -> dict[str, Any]:
        """JML Leaver live revocation: disable user, strip all realm groups, and terminate active sessions."""
        target = (email or "").strip().lower()
        if not EMAIL_RE.fullmatch(target):
            raise LiveKeycloakError(f"Valid leaver email is required, got {target!r}", status_code=400)
        if actor_email and target == actor_email.strip().lower():
            raise LiveKeycloakError("Refusing to offboard your own administrator account", status_code=403)
        _, found = self._admin_json("GET", f"/users?email={quote(target, safe='')}&exact=true")
        if not found:
            raise LiveKeycloakError(f"No Keycloak user found with email {target!r}", status_code=404)
        user = found[0]
        uid = user["id"]
        uname = user.get("username", "")
        # 1. Disable account immediately
        self._admin_json("PUT", f"/users/{quote(uid, safe='')}", {"enabled": False})
        # 2. Strip every realm group membership
        _, glist = self._admin_json("GET", f"/users/{quote(uid, safe='')}/groups?briefRepresentation=true")
        removed_groups = []
        for g in glist or []:
            gid = g.get("id", "")
            if gid:
                self._admin_json("DELETE", f"/users/{quote(uid, safe='')}/groups/{quote(gid, safe='')}")
                removed_groups.append(g.get("name", gid))
        # 3. Terminate all active SSO sessions
        sessions_revoked = False
        try:
            self._admin_json("POST", f"/users/{quote(uid, safe='')}/logout", {})
            sessions_revoked = True
        except LiveKeycloakError:
            sessions_revoked = False
        return {
            "id": uid,
            "username": uname,
            "email": target,
            "disabled": True,
            "removedGroups": sorted(removed_groups),
            "sessionsRevoked": sessions_revoked,
        }

    def list_user_sessions(self, user_id: str) -> dict[str, Any]:
        """List active SSO sessions for a Keycloak user (metadata only, zero tokens)."""
        uid = (user_id or "").strip()
        if not UUID_RE.fullmatch(uid):
            raise LiveKeycloakError("Invalid Keycloak user id", status_code=400)
        _, raw = self._admin_json("GET", f"/users/{quote(uid, safe='')}/sessions")
        sessions = []
        for s in (raw if isinstance(raw, list) else []):
            clients_map = s.get("clients") or {}
            start_ms = int(s.get("start") or 0)
            last_ms = int(s.get("lastAccess") or 0)
            sessions.append({
                "id": str(s.get("id") or ""),
                "ipAddress": str(s.get("ipAddress") or ""),
                "startTimestamp": start_ms // 1000 if start_ms > 0 else 0,
                "lastAccessTimestamp": last_ms // 1000 if last_ms > 0 else 0,
                "clients": sorted(str(v) for v in clients_map.values()) if isinstance(clients_map, dict) else [],
            })
        return {"available": True, "userId": uid, "count": len(sessions), "sessions": sessions}

    def logout_user_sessions(self, user_id: str, *, actor_email: str = "") -> dict[str, Any]:
        """Immediately terminate all active SSO sessions for a user (blocks self-logout lockout)."""
        uid = (user_id or "").strip()
        if not UUID_RE.fullmatch(uid):
            raise LiveKeycloakError("Invalid Keycloak user id", status_code=400)
        _, user = self._admin_json("GET", f"/users/{quote(uid, safe='')}")
        if _matches_actor(user, actor_email):
            raise LiveKeycloakError("Refusing to revoke your own active administrator sessions", status_code=403)
        self._admin_json("POST", f"/users/{quote(uid, safe='')}/logout", {})
        return {"id": uid, "username": user.get("username", ""), "sessionsRevoked": True}

    def get_oidc_status(self) -> dict[str, Any]:
        """Read public OIDC discovery metadata and active JWKS signing/encryption keys (zero private keys)."""
        if not self.available:
            return {"available": False, "reason": "Keycloak is not configured", "keys": []}
        st_d, txt_d = self._raw("GET", f"/realms/{quote(self.realm, safe='')}/.well-known/openid-configuration")
        disc = json.loads(txt_d) if st_d == 200 and txt_d else {}
        st_k, txt_k = self._raw("GET", f"/realms/{quote(self.realm, safe='')}/protocol/openid-connect/certs")
        raw_keys = (json.loads(txt_k).get("keys") or []) if st_k == 200 and txt_k else []
        keys = [
            {
                "kid": str(k.get("kid") or ""),
                "kty": str(k.get("kty") or ""),
                "alg": str(k.get("alg") or ""),
                "use": str(k.get("use") or ""),
            }
            for k in raw_keys
        ]
        return {
            "available": True,
            "realm": self.realm,
            "issuer": str(disc.get("issuer") or ""),
            "jwksUri": str(disc.get("jwks_uri") or ""),
            "idTokenSigningAlgs": list(disc.get("id_token_signing_alg_values_supported") or []),
            "keyCount": len(keys),
            "signingKeyCount": sum(1 for k in keys if k["use"] == "sig"),
            "keys": keys,
        }
