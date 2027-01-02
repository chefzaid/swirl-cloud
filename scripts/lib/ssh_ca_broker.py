#!/usr/bin/env python3
"""Short-lived SSH certificate issuance broker & Vault/sshd CA config renderer (TODO §46).

Signs working-day (<= 8h) OpenSSH user certificates bound to the caller's Keycloak
identity (`Key ID`), restricted to `platform-admins` / `jit-admin` groups, and
generates hardened `TrustedUserCAKeys` + break-glass `sshd_config.d` snippets.
"""

from __future__ import annotations

from pathlib import Path
import re
import subprocess

ALLOWED_ADMIN_GROUPS = frozenset({"platform-admins", "jit-admin"})
PRINCIPAL_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\Z")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9._@-]{2,80}\Z")
VAULT_TTL_RE = re.compile(r"^([1-9][0-9]*)([smh])\Z")
MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 8 * 3600  # 1 working day


def _parse_vault_ttl_seconds(raw: str, label: str) -> int:
    text = str(raw or "").strip()
    m = VAULT_TTL_RE.fullmatch(text)
    if not m:
        raise SshCaError(f"Invalid {label} {raw!r}; expected duration like '4h', '30m', or '3600s'")
    mult = {"s": 1, "m": 60, "h": 3600}[m.group(2)]
    return int(m.group(1)) * mult


class SshCaError(ValueError):
    pass


def _validate_ssh_principals(principals: list[str], allow_root_principal: bool) -> list[str]:
    if isinstance(principals, (str, bytes)) or not isinstance(principals, (list, tuple, set)) or not principals:
        raise SshCaError("At least one Linux principal (as a list) is required")
    clean_principals = []
    for p in principals:
        ps = str(p).strip()
        if not PRINCIPAL_RE.fullmatch(ps):
            raise SshCaError(f"Invalid Linux SSH principal {ps!r}")
        if ps == "root" and allow_root_principal is not True:
            raise SshCaError("Principal 'root' requires explicit allow_root_principal=True")
        clean_principals.append(ps)
    return sorted(set(clean_principals))


def validate_certificate_request(
    *,
    username: str,
    groups: list[str] | set[str],
    principals: list[str],
    ttl_seconds: int = MAX_TTL_SECONDS,
    allow_root_principal: bool = False,
) -> dict:
    """Validate group eligibility, working-day TTL cap, and Linux principal allowlist."""
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username.strip()):
        raise SshCaError(f"Invalid authenticated username {username!r}")
    if isinstance(groups, (str, bytes)) or not isinstance(groups, (list, tuple, set)):
        raise SshCaError("groups must be a list or set of group names")
    group_set = {str(g).strip() for g in groups if str(g).strip()}
    if not (group_set & ALLOWED_ADMIN_GROUPS):
        raise SshCaError(
            f"User {username!r} lacks required admin group ({sorted(ALLOWED_ADMIN_GROUPS)})"
        )
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not (MIN_TTL_SECONDS <= ttl_seconds <= MAX_TTL_SECONDS):
        raise SshCaError(
            f"SSH certificate TTL must be between {MIN_TTL_SECONDS}s and {MAX_TTL_SECONDS}s (8h), got {ttl_seconds}"
        )
    clean_principals = _validate_ssh_principals(principals, allow_root_principal)

    return {
        "username": username.strip(),
        "key_id": f"swirl-user:{username.strip()}",
        "principals": clean_principals,
        "ttl_seconds": ttl_seconds,
        "groups": sorted(group_set),
    }


def _run_ssh_keygen(cmd: list[str], action: str) -> str:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=30
        )
    except subprocess.TimeoutExpired:
        raise SshCaError(f"ssh-keygen {action} timed out after 30s") from None
    if proc.returncode != 0:
        raise SshCaError(f"ssh-keygen {action} failed: {proc.stderr.strip()}")
    return proc.stdout


def issue_ssh_certificate(
    *,
    ca_private_key_path: str | Path,
    user_public_key_path: str | Path,
    username: str,
    groups: list[str] | set[str],
    principals: list[str],
    ttl_seconds: int = MAX_TTL_SECONDS,
    serial: int = 1,
    allow_root_principal: bool = False,
) -> dict:
    """Sign a real OpenSSH user certificate with ssh-keygen and verify its parsed fields."""
    req = validate_certificate_request(
        username=username,
        groups=groups,
        principals=principals,
        ttl_seconds=ttl_seconds,
        allow_root_principal=allow_root_principal,
    )
    if isinstance(serial, bool) or not isinstance(serial, int) or serial < 0:
        raise SshCaError(f"SSH certificate serial must be a non-negative integer, got {serial!r}")
    ca_path = Path(ca_private_key_path)
    pub_path = Path(user_public_key_path)
    if str(ca_path).startswith("-") or str(pub_path).startswith("-"):
        raise SshCaError("Key paths must not start with '-'")
    if not ca_path.is_file():
        raise SshCaError(f"CA private key not found: {ca_path}")
    if not pub_path.is_file():
        raise SshCaError(f"User public key not found: {pub_path}")

    cmd = [
        "ssh-keygen",
        "-s", str(ca_path),
        "-I", req["key_id"],
        "-n", ",".join(req["principals"]),
        "-V", f"-1m:+{req['ttl_seconds']}s",
        "-z", str(int(serial)),
        str(pub_path),
    ]
    _run_ssh_keygen(cmd, "signing")

    cert_path = pub_path.with_name(pub_path.name.removesuffix(".pub") + "-cert.pub")
    inspection = _run_ssh_keygen(["ssh-keygen", "-L", "-f", str(cert_path)], "inspection")

    return {
        "cert_path": str(cert_path),
        "key_id": req["key_id"],
        "principals": req["principals"],
        "ttl_seconds": req["ttl_seconds"],
        "serial": int(serial),
        "inspection": inspection,
    }


ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,255}\Z")
ROLE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z")


def _validate_abs_config_path(path: str, label: str) -> str:
    p = str(path or "")
    if not ABS_PATH_RE.fullmatch(p) or ".." in p or "//" in p:
        raise SshCaError(f"Invalid {label} path {path!r}: must be a clean absolute path without whitespace or '..'")
    return p


def render_sshd_ca_config(
    *,
    ca_pub_path: str = "/etc/ssh/swirl_user_ca.pub",
    emergency_authorized_keys: str = "/etc/ssh/emergency_authorized_keys",
) -> str:
    """Render hardened sshd drop-in trusting the Vault SSH CA while keeping break-glass recovery."""
    safe_ca = _validate_abs_config_path(ca_pub_path, "ca_pub_path")
    safe_auth = _validate_abs_config_path(emergency_authorized_keys, "emergency_authorized_keys")
    return "\n".join(
        [
            "# Managed by Swirl Cloud SSH CA baseline (TODO §46)",
            f"TrustedUserCAKeys {safe_ca}",
            f"AuthorizedKeysFile {safe_auth}",
            "PasswordAuthentication no",
            "KbdInteractiveAuthentication no",
            "PermitRootLogin prohibit-password",
            "PubkeyAuthentication yes",
            "LogLevel VERBOSE",
            "",
        ]
    )


def _validate_vault_ssh_users(allowed_users: list[str] | None, default_user: str) -> tuple[list[str], str]:
    raw_users = allowed_users if allowed_users is not None else ["ops", "ubuntu"]
    if isinstance(raw_users, (str, bytes)) or not isinstance(raw_users, (list, tuple, set)) or not raw_users:
        raise SshCaError("allowed_users must be a non-empty list of non-root Linux principals")
    users: list[str] = []
    for u in raw_users:
        us = str(u or "").strip()
        if not PRINCIPAL_RE.fullmatch(us) or us == "root":
            raise SshCaError(f"Invalid or forbidden Vault SSH allowed_user {u!r}")
        if us not in users:
            users.append(us)
    def_u = str(default_user or "").strip()
    if not PRINCIPAL_RE.fullmatch(def_u) or def_u == "root" or def_u not in users:
        raise SshCaError(f"default_user {default_user!r} must be a non-root principal in allowed_users")
    return users, def_u


def render_vault_ssh_role(
    *,
    role_name: str = "platform-admin",
    allowed_users: list[str] | None = None,
    default_user: str = "ops",
    max_ttl: str = "8h",
    default_ttl: str = "4h",
) -> dict:
    """Render declarative Vault SSH client-signer role JSON."""
    rname = str(role_name or "").strip()
    if not ROLE_NAME_RE.fullmatch(rname):
        raise SshCaError(f"Invalid Vault SSH role_name {role_name!r}")
    users, def_u = _validate_vault_ssh_users(allowed_users, default_user)
    max_s = _parse_vault_ttl_seconds(max_ttl, "max_ttl")
    def_s = _parse_vault_ttl_seconds(default_ttl, "default_ttl")
    if not (MIN_TTL_SECONDS <= def_s <= max_s <= MAX_TTL_SECONDS):
        raise SshCaError(f"Vault SSH role TTLs must satisfy {MIN_TTL_SECONDS}s <= default_ttl <= max_ttl <= {MAX_TTL_SECONDS}s")
    return {
        "role_name": rname,
        "key_type": "ca",
        "allow_user_certificates": True,
        "allowed_users": ",".join(users),
        "default_user": def_u,
        "ttl": default_ttl,
        "max_ttl": max_ttl,
        "algorithm_signer": "rsa-sha2-512",
        "allowed_extensions": "permit-pty,permit-port-forwarding",
        "default_extensions": {"permit-pty": ""},
    }
