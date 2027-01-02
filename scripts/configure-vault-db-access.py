#!/usr/bin/env python3
"""Configure HashiCorp Vault dynamic layered PostgreSQL database access (TODO §18, §46).

Enforces database-level isolation directly inside PostgreSQL and HashiCorp Vault:
  1. Revokes PUBLIC CONNECT on every non-template PostgreSQL database (granting
     explicit CONNECT to each database's owner, `odoo` on `postgres`, and all
     application `*_provisioner` roles on `postgres` so existing services and
     app `*-db-setup` Jobs keep working while newly minted dynamic roles can
     ONLY connect to their assigned database).
  2. Enables Vault's `database/` secrets engine.
  3. Configures per-database `postgresql-database-plugin` connections for application
     databases ONLY (strictly excluding platform DBs: keycloak, odoo, vaultwarden,
     sonarqube, zammad, unleash, postgres).
  4. Creates short-lived (1h default / 4h max) dynamic Vault roles:
       - Non-prod (`*_int`, `*_uat`): `app-<db>-rw` (read/write) + `app-<db>-ro` (read-only)
       - Production application DBs: `app-<db>-ro` ONLY (strictly read-only SELECT)
  5. Passes all credentials strictly over stdin/env, never in CLI arguments or logs.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable
import json
import os
from pathlib import Path
import re
import subprocess
import sys

PLATFORM_EXCLUDED_DBS = frozenset({
    "postgres",
    "template0",
    "template1",
    "keycloak",
    "odoo",
    "sonarqube",
    "vaultwarden",
    "zammad",
    "unleash",
    "gitlab",
    "grafana",
    "dbgate",
    "matomo",
    "cloud_control_plane",
    "swirl_cloud",
})
DB_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}\Z")
ROLE_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}\Z")
PG_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z")


def _run(cmd: list[str], *, input_text: str | None = None, env: dict[str, str] | None = None) -> str:
    kw: dict = {"text": True, "capture_output": True, "env": env, "timeout": 60, "check": False}
    if input_text is not None:
        kw["input"] = input_text
    else:
        kw["stdin"] = subprocess.DEVNULL
    proc = subprocess.run(cmd, **kw)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd[:5])}: {proc.stderr[:300]}")
    return proc.stdout


ROOT = Path(__file__).resolve().parents[1]


def _postgres_target() -> str:
    try:
        out = _run([
            "bash", "-c", 'source "$1"; postgres_runtime_target infra',
            "vault-db", str(ROOT / "scripts/lib/postgres-access.sh"),
        ]).strip()
        if out:
            return out
    except RuntimeError:
        pass
    return "deploy/postgres"


def _vault_target() -> str:
    try:
        out = _run([
            "bash", "-c", 'source "$1"; vault_runtime_pod',
            "vault-db", str(ROOT / "scripts/lib/vault-access.sh"),
        ]).strip()
        if out:
            return out
    except RuntimeError:
        pass
    return "statefulset/vault"


def _vault_exec(root_token: str, args: list[str], *, stdin_text: str | None = None) -> str:
    # Pass VAULT_TOKEN via stdin shell wrapper or env inside pod — never in outer argv if avoidable;
    # here we pass via kubectl exec stdin/env without echoing.
    env = dict(os.environ)
    cmd = [
        "kubectl", "-n", "infra", "exec", "-i", _vault_target(), "-c", "vault", "--",
        "sh", "-c",
        'read -r VAULT_TOKEN; export VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN; exec vault "$@"',
        "_",
        *args,
    ]
    payload = root_token.strip() + "\n" + (stdin_text or "")
    return _run(cmd, input_text=payload, env=env)


def _psql_exec(sql: str, *, database: str = "postgres") -> str:
    if not DB_IDENT_RE.fullmatch(database):
        raise ValueError(f"Unsafe SQL database identifier: {database!r}")
    return _run(
        [
            "kubectl", "-n", "infra", "exec", "-i", _postgres_target(), "-c", "postgres", "--",
            "sh", "-c", 'exec psql -X -qAt -v ON_ERROR_STOP=1 -U "${POSTGRES_USER:-postgres}" -d "$1"',
            "_",
            database,
        ],
        input_text=sql,
    )


def build_role_statements(database: str, owner: str, *, mode: str) -> tuple[list[str], list[str]]:
    """Build SQL creation and revocation statements enforcing database-level isolation."""
    if not DB_IDENT_RE.fullmatch(database) or not DB_IDENT_RE.fullmatch(owner):
        raise ValueError(f"Unsafe SQL identifier: database={database!r}, owner={owner!r}")
    if mode not in ("ro", "rw"):
        raise ValueError(f"Unsupported mode: {mode!r}")

    if mode == "ro":
        grants = [
            'GRANT USAGE ON SCHEMA public TO "{{name}}";',
            'GRANT SELECT ON ALL TABLES IN SCHEMA public TO "{{name}}";',
        ]
    else:
        grants = [
            'GRANT USAGE, CREATE ON SCHEMA public TO "{{name}}";',
            'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "{{name}}";',
            'GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO "{{name}}";',
        ]

    creation = [
        "SET log_statement = 'none';",
        "SET log_min_duration_statement = -1;",
        "SET log_min_error_statement = panic;",
        'CREATE ROLE "{{name}}" WITH LOGIN PASSWORD \'{{password}}\' VALID UNTIL \'{{expiration}}\' CONNECTION LIMIT 5;',
        "RESET log_statement;",
        "RESET log_min_duration_statement;",
        "RESET log_min_error_statement;",
        f'GRANT CONNECT ON DATABASE "{database}" TO "{{{{name}}}}";',
        *grants,
    ]
    revocation = [
        'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = \'{{name}}\';',
        f'REASSIGN OWNED BY "{{{{name}}}}" TO "{owner}";',
        'DROP OWNED BY "{{name}}";',
        'DROP ROLE IF EXISTS "{{name}}";',
    ]
    return creation, revocation


def _validate_provisioner_roles(provisioner_roles: Iterable[str]) -> list[str]:
    validated: list[str] = []
    for role in sorted(set(provisioner_roles)):
        if not ROLE_IDENT_RE.fullmatch(role) or not role.endswith("_provisioner"):
            raise ValueError(f"Unsafe or non-provisioner role identifier: {role!r}")
        validated.append(role)
    return validated


def _postgres_extra_connect_grants(
    owner: str,
    db_owners: dict[str, str],
    validated_provisioners: list[str],
) -> list[str]:
    grants: list[str] = []
    if "odoo" in db_owners.values() and owner != "odoo":
        grants.append('GRANT CONNECT ON DATABASE "postgres" TO "odoo";')
    grants.extend(
        f'GRANT CONNECT ON DATABASE "postgres" TO "{role}";'
        for role in validated_provisioners
        if role != owner
    )
    return grants


def build_hardening_statements(
    db_owners: dict[str, str],
    provisioner_roles: Iterable[str] = (),
) -> list[str]:
    """Build SQL statements revoking PUBLIC CONNECT while preserving owner, odoo, and *_provisioner access."""
    validated_provisioners = _validate_provisioner_roles(provisioner_roles)
    statements: list[str] = []
    for dn, ow in sorted(db_owners.items()):
        if not DB_IDENT_RE.fullmatch(dn) or not ROLE_IDENT_RE.fullmatch(ow):
            raise ValueError(f"Unsafe SQL identifier: database={dn!r}, owner={ow!r}")
        statements.append(f'GRANT CONNECT ON DATABASE "{dn}" TO "{ow}";')
        if dn == "postgres":
            statements.extend(_postgres_extra_connect_grants(ow, db_owners, validated_provisioners))
        statements.append(f'REVOKE CONNECT ON DATABASE "{dn}" FROM PUBLIC;')
    return statements


def _discover_live_databases_and_provisioners() -> tuple[dict[str, str], list[str]]:
    rows_raw = _psql_exec(
        "SELECT d.datname || ':' || pg_get_userbyid(d.datdba) "
        "FROM pg_database d WHERE d.datistemplate = false ORDER BY d.datname;"
    )
    db_owners: dict[str, str] = {}
    for line in rows_raw.splitlines():
        if ":" in line:
            dn, ow = line.strip().split(":", 1)
            if DB_IDENT_RE.fullmatch(dn) and ROLE_IDENT_RE.fullmatch(ow):
                db_owners[dn] = ow

    prov_raw = _psql_exec(
        "SELECT rolname FROM pg_roles "
        "WHERE rolcanlogin AND NOT rolsuper AND rolcreatedb AND rolcreaterole "
        "AND rolname LIKE '%\\_provisioner' ESCAPE '\\' ORDER BY rolname;"
    )
    provisioner_roles = sorted({
        line.strip()
        for line in prov_raw.splitlines()
        if ROLE_IDENT_RE.fullmatch(line.strip()) and line.strip().endswith("_provisioner")
    })
    return db_owners, provisioner_roles


def _configure_vault_app_database(
    root_token: str,
    *,
    db: str,
    owner: str,
    internal_host: str,
    pg_user: str,
    pg_pass: str,
) -> list[str]:
    is_non_prod = db.endswith(("_int", "_uat"))
    modes = ["rw", "ro"] if is_non_prod else ["ro"]
    role_names = [f"app-{db}-{m}" for m in modes]

    cfg_payload = {
        "plugin_name": "postgresql-database-plugin",
        "allowed_roles": role_names,
        "connection_url": f"postgresql://{{{{username}}}}:{{{{password}}}}@{internal_host}:5432/{db}?sslmode=disable",
        "username": pg_user,
        "password": pg_pass,
    }
    _vault_exec(root_token, ["write", f"database/config/{db}", "-"], stdin_text=json.dumps(cfg_payload))

    configured: list[str] = []
    for mode in modes:
        rname = f"app-{db}-{mode}"
        creation, revocation = build_role_statements(db, owner, mode=mode)
        role_payload = {
            "db_name": db,
            "creation_statements": creation,
            "revocation_statements": revocation,
            "default_ttl": "1h",
            "max_ttl": "4h",
        }
        _vault_exec(root_token, ["write", f"database/roles/{rname}", "-"], stdin_text=json.dumps(role_payload))
        configured.append(rname)
    return configured


def _load_live_vault_inputs(token_file: Path, internal_host: str) -> tuple[str, str]:
    host = str(internal_host or "").strip().lower()
    if not PG_HOST_RE.fullmatch(host) or ".." in host:
        raise ValueError(f"Unsafe PostgreSQL host: {internal_host!r}")
    if token_file.is_symlink():
        raise ValueError(f"Refusing symlinked Vault bootstrap token file: {token_file}")
    root_token = _run(["sudo", "cat", "--", str(token_file)]).strip()
    if not root_token:
        raise RuntimeError(f"Empty Vault bootstrap token in {token_file}")
    return host, root_token


def configure_live(*, token_file: Path, internal_host: str = "postgres.infra.svc.cluster.local") -> dict:
    internal_host, root_token = _load_live_vault_inputs(token_file, internal_host)

    # 1. Discover all live databases, their owners, and application *_provisioner roles
    db_owners, provisioner_roles = _discover_live_databases_and_provisioners()

    # 2. Hardening: revoke PUBLIC CONNECT on every non-template DB while preserving owner & *_provisioner CONNECT
    revoke_sql_lines = build_hardening_statements(db_owners, provisioner_roles)
    if revoke_sql_lines:
        _psql_exec("\n".join(revoke_sql_lines))

    # 3. Enable Vault database/ secrets engine idempotently
    mounts = json.loads(_vault_exec(root_token, ["secrets", "list", "-format=json"]))
    if "database/" not in mounts:
        _vault_exec(root_token, ["secrets", "enable", "database"])

    # 4. Read Postgres superuser credentials directly from Vault KV (never printed)
    pg_kv = json.loads(_vault_exec(root_token, ["kv", "get", "-format=json", "secret/infra/postgres"]))
    pg_data = (pg_kv.get("data") or {}).get("data") or {}
    pg_user = str(pg_data.get("username") or "").strip()
    pg_pass = str(pg_data.get("password") or "").strip()
    if not pg_user or not pg_pass:
        raise RuntimeError("Missing username/password in Vault secret/infra/postgres")

    # 5. Configure per-database Vault connections & layered dynamic roles for app DBs ONLY
    app_dbs = sorted(dn for dn in db_owners if dn not in PLATFORM_EXCLUDED_DBS)
    configured_roles: list[str] = []
    for db in app_dbs:
        configured_roles.extend(
            _configure_vault_app_database(
                root_token,
                db=db,
                owner=db_owners[db],
                internal_host=internal_host,
                pg_user=pg_user,
                pg_pass=pg_pass,
            )
        )

    return {
        "hardenedDatabases": sorted(db_owners.keys()),
        "preservedProvisionerRoles": provisioner_roles,
        "appDatabases": app_dbs,
        "excludedPlatformDatabases": sorted(dn for dn in db_owners if dn in PLATFORM_EXCLUDED_DBS),
        "configuredRoles": sorted(configured_roles),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Configure layered Vault PostgreSQL dynamic DB roles (TODO §18/§46)")
    parser.add_argument("--token-file", default="/var/lib/swirl-cloud/vault-bootstrap-token")
    parser.add_argument("--postgres-host", default="postgres.infra.svc.cluster.local")
    args = parser.parse_args(argv)
    try:
        res = configure_live(token_file=Path(args.token_file), internal_host=args.postgres_host)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
