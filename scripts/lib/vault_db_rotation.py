#!/usr/bin/env python3
"""Vault PostgreSQL dynamic personal logins & credential rotation compiler (TODO §36, §46).

Generates Vault `database/` secret engine roles so administrators & engineers
receive short-lived personal PostgreSQL credentials (`<= 8h` default TTL)
mapped directly to their Keycloak identity in `database-audit-*`, instead of
sharing static `postgres` superuser logins, plus rotation configs for static
application database credentials.
"""

from __future__ import annotations

import re
from typing import Any

_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}\Z")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}\Z")
_SYSTEM_DATABASES = frozenset({
    "postgres", "template0", "template1",
    "keycloak", "gitlab", "gitlabhq_production", "sonarqube", "zammad",
    "odoo", "nextcloud", "harbor", "vault", "cloud_control_plane",
})
_SAFE_ACCESS_LEVELS = ("readonly", "readwrite", "schema_admin")


def compile_vault_postgres_dynamic_role(
    *,
    role_name: str,
    database: str,
    schema: str = "public",
    access_level: str = "readonly",
    default_ttl_hours: int = 2,
    max_ttl_hours: int = 8,
) -> dict[str, Any]:
    """Compile a Vault PostgreSQL dynamic role enforcing bounded personal TTLs."""
    if (
        not isinstance(role_name, str) or not _IDENT_RE.fullmatch(role_name)
        or not isinstance(database, str) or not _IDENT_RE.fullmatch(database)
        or not isinstance(schema, str) or not _IDENT_RE.fullmatch(schema)
    ):
        raise ValueError("role_name, database, and schema must be safe lowercase SQL identifiers")
    if database in _SYSTEM_DATABASES:
        raise ValueError(f"Refusing dynamic DB role on system database {database!r}")
    if access_level not in _SAFE_ACCESS_LEVELS:
        raise ValueError(f"Unsupported access_level {access_level!r}; expected {_SAFE_ACCESS_LEVELS}")
    if (
        isinstance(default_ttl_hours, bool)
        or isinstance(max_ttl_hours, bool)
        or not (1 <= default_ttl_hours <= max_ttl_hours <= 24)
    ):
        raise ValueError("Dynamic DB role TTL must satisfy 1 <= default_ttl_hours <= max_ttl_hours <= 24")

    if access_level == "readonly":
        grants = [
            f'GRANT USAGE ON SCHEMA "{schema}" TO "{{{{name}}}}";',
            f'GRANT SELECT ON ALL TABLES IN SCHEMA "{schema}" TO "{{{{name}}}}";',
        ]
    elif access_level == "readwrite":
        grants = [
            f'GRANT USAGE ON SCHEMA "{schema}" TO "{{{{name}}}}";',
            f'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA "{schema}" TO "{{{{name}}}}";',
        ]
    else:
        grants = [
            f'GRANT USAGE, CREATE ON SCHEMA "{schema}" TO "{{{{name}}}}";',
            f'GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA "{schema}" TO "{{{{name}}}}";',
        ]

    creation_statements = [
        'CREATE ROLE "{{name}}" WITH LOGIN PASSWORD \'{{password}}\' VALID UNTIL \'{{expiration}}\' CONNECTION LIMIT 5;',
        f'GRANT CONNECT ON DATABASE "{database}" TO "{{{{name}}}}";',
        *grants,
    ]
    revocation_statements = [
        'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = \'{{name}}\';',
        'REASSIGN OWNED BY "{{name}}" TO postgres;',
        'DROP OWNED BY "{{name}}";',
        'DROP ROLE IF EXISTS "{{name}}";',
    ]

    return {
        "vaultPath": f"database/roles/{role_name}",
        "db_name": database,
        "accessLevel": access_level,
        "default_ttl": f"{default_ttl_hours}h",
        "max_ttl": f"{max_ttl_hours}h",
        "creation_statements": creation_statements,
        "revocation_statements": revocation_statements,
        "superuserAllowed": False,
    }


def compile_static_rotation_role(
    *,
    app_name: str,
    environment: str,
    db_username: str,
    rotation_period_days: int = 30,
) -> dict[str, Any]:
    """Compile a Vault `database/static-roles/` automatic rotation definition."""
    if not _SLUG_RE.fullmatch(str(app_name or "")) or not _SLUG_RE.fullmatch(str(environment or "")):
        raise ValueError("app_name and environment must match ^[a-z0-9][a-z0-9_-]{0,40}$")
    if (
        not isinstance(db_username, str)
        or not _IDENT_RE.fullmatch(db_username)
        or db_username in {"postgres", "root", "admin"}
        or db_username.startswith("pg_")
    ):
        raise ValueError(f"Refusing static rotation role for invalid/superuser account {db_username!r}")
    if isinstance(rotation_period_days, bool) or not (1 <= rotation_period_days <= 90):
        raise ValueError("rotation_period_days must be between 1 and 90 days")
    return {
        "vaultPath": f"database/static-roles/{app_name}-{environment}",
        "username": db_username,
        "rotation_period": f"{rotation_period_days * 24}h",
        "rotation_statements": [
            'ALTER USER "{{name}}" WITH PASSWORD \'{{password}}\';',
        ],
    }
