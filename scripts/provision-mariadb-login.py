#!/usr/bin/env python3
"""Provision a per-environment least-privilege MariaDB database and user (TODO §48).

  scripts/provision-mariadb-login.py --application wordpress --environment prod [--max-connections 30] [--dry-run]

Creates database `<app>_<env>` (utf8mb4_unicode_ci) and user `<app>_<env>`
scoped strictly to that database with a connection limit (`MAX_USER_CONNECTIONS`)
and zero global/administrative privileges (no SUPER, FILE, PROCESS, or cross-DB
access). Credentials are passed strictly over stdin via `MYSQL_PWD` and never
appear in command-line arguments.
"""
from __future__ import annotations

import argparse
import base64
import re
import secrets
import subprocess
import sys

PLATFORM_NAMES = frozenset({
    "admin", "root", "mysql", "mariadb", "sys", "information_schema", "performance_schema",
    "keycloak", "gitlab", "odoo", "zammad", "vaultwarden", "sonarqube", "grafana",
    "dbgate", "matomo", "bookstack", "swirl_cloud", "cloud_control_plane",
})
APP_RE = re.compile(r"^[a-z][a-z0-9-]{0,20}\Z")
ENV_RE = re.compile(r"^[a-z][a-z0-9-]{0,10}\Z")
IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}\Z")
PASS_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}\Z")
DEFAULT_MAX_CONNECTIONS = 30


class MariaDBProvisionError(ValueError):
    """Raised when MariaDB provisioning inputs or execution fail validation."""


def derive_identifiers(application: str, environment: str) -> tuple[str, str]:
    """Derive safe MariaDB database and user names (`<app>_<env>`)."""
    if not isinstance(application, str) or not APP_RE.fullmatch(application):
        raise MariaDBProvisionError(f"Invalid application name {application!r}: use a lowercase DNS label (max 21 chars)")
    if not isinstance(environment, str) or not ENV_RE.fullmatch(environment):
        raise MariaDBProvisionError(f"Invalid environment name {environment!r}: use a lowercase DNS label (max 11 chars)")
    base = application.replace("-", "_")
    env_slug = environment.replace("-", "_")
    if base in PLATFORM_NAMES:
        raise MariaDBProvisionError(f"Application name {application!r} is reserved for platform services")
    ident = f"{base}_{env_slug}"
    if not IDENT_RE.fullmatch(ident) or ident in PLATFORM_NAMES:
        raise MariaDBProvisionError(f"Derived identifier {ident!r} is invalid or reserved")
    return ident, ident


def build_provision_sql(database: str, username: str, password: str, *, max_connections: int = DEFAULT_MAX_CONNECTIONS) -> str:
    """Return idempotent, least-privilege MariaDB SQL statements."""
    if not IDENT_RE.fullmatch(database) or database in PLATFORM_NAMES:
        raise MariaDBProvisionError(f"Invalid MariaDB database name {database!r}")
    if not IDENT_RE.fullmatch(username) or username in PLATFORM_NAMES:
        raise MariaDBProvisionError(f"Invalid MariaDB username {username!r}")
    if not PASS_RE.fullmatch(password):
        raise MariaDBProvisionError("Password must be 32-128 URL-safe alphanumeric/-/_ characters")
    if isinstance(max_connections, bool) or not isinstance(max_connections, int) or not (1 <= max_connections <= 200):
        raise MariaDBProvisionError(f"max_connections must be between 1 and 200, not {max_connections!r}")

    statements = [
        f"CREATE DATABASE IF NOT EXISTS `{database}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;",
        f"CREATE USER IF NOT EXISTS '{username}'@'%' IDENTIFIED BY '{password}';",
        f"ALTER USER '{username}'@'%' IDENTIFIED BY '{password}' WITH MAX_USER_CONNECTIONS {max_connections};",
        f"REVOKE ALL PRIVILEGES, GRANT OPTION FROM '{username}'@'%';",
        f"GRANT ALL PRIVILEGES ON `{database}`.* TO '{username}'@'%';",
        "FLUSH PRIVILEGES;",
    ]
    return "\n".join(statements) + "\n"


def execute_sql_in_cluster(sql: str, *, namespace: str = "infra", runner=subprocess.run) -> None:
    """Execute SQL inside infra/statefulset/mariadb passing root password strictly via stdin."""
    try:
        secret_res = runner(
            ["kubectl", "--request-timeout=30s", "-n", namespace, "get", "secret", "mariadb-credentials",
             "-o", "jsonpath={.data.MARIADB_ROOT_PASSWORD}"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise MariaDBProvisionError(f"Could not query MariaDB credentials Secret: {exc}") from None
    if secret_res.returncode != 0 or not secret_res.stdout.strip():
        raise MariaDBProvisionError(
            "Could not read MARIADB_ROOT_PASSWORD from Secret infra/mariadb-credentials "
            "(is mariadb.enabled=true?)"
        )
    try:
        root_pw = base64.b64decode(secret_res.stdout.strip(), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        raise MariaDBProvisionError("Secret infra/mariadb-credentials contains invalid base64 MARIADB_ROOT_PASSWORD") from None
    try:
        exec_res = runner(
            [
                "kubectl", "--request-timeout=60s", "-n", namespace, "exec", "-i",
                "statefulset/mariadb", "-c", "mariadb", "--",
                "sh", "-ceu",
                'IFS= read -r MYSQL_PWD; export MYSQL_PWD; exec mariadb --host=127.0.0.1 --user=root',
            ],
            input=root_pw + "\n" + sql,
            capture_output=True, text=True, timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise MariaDBProvisionError(f"MariaDB provisioning command failed or timed out: {exc}") from None
    if exec_res.returncode != 0:
        err = (exec_res.stderr or exec_res.stdout or "mariadb exec failed").strip().splitlines()[-1][:200]
        raise MariaDBProvisionError(f"MariaDB provisioning failed: {err}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--application", required=True, help="application DNS label (e.g. wordpress)")
    parser.add_argument("--environment", default="int", help="environment DNS label (default: int)")
    parser.add_argument("--max-connections", type=int, default=DEFAULT_MAX_CONNECTIONS,
                        help=f"per-user MAX_USER_CONNECTIONS cap (default: {DEFAULT_MAX_CONNECTIONS})")
    parser.add_argument("--dry-run", action="store_true", help="validate and print redacted SQL without touching the cluster")
    args = parser.parse_args(argv)

    database, username = derive_identifiers(args.application, args.environment)
    password = secrets.token_urlsafe(36)
    sql = build_provision_sql(database, username, password, max_connections=args.max_connections)
    if args.dry_run:
        redacted = sql.replace(password, "<GENERATED_PASSWORD>")
        print(f"# Dry-run MariaDB provisioning plan for {args.application} ({args.environment})")
        print(redacted, end="")
    else:
        execute_sql_in_cluster(sql)
        print(f"Provisioned MariaDB database `{database}` and user `{username}` (MAX_USER_CONNECTIONS={args.max_connections}).")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except MariaDBProvisionError as err:
        raise SystemExit(f"[ERROR] {err}") from None
