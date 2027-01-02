#!/usr/bin/env python3
"""Give an application, or one of its environments, its own PostgreSQL provisioning login.

Applications create their own database and role, with their own setup Job, so
each stays deployable on its own. On the shared server that Job signs in with
this login instead of the platform's administrator: it may create databases and
roles (CREATEDB, CREATEROLE) and, since PostgreSQL 16, manage only the roles it
created or was given, never another application's or the platform's. It cannot
create a superuser or grant itself any platform role.

Version 1: the login is <application>_provisioner, its password in Vault at
apps/<application>/postgres-admin (username, password), which the application's
ExternalSecret reads like any of its own paths. --adopt-role hands an existing
role of the application (created earlier by the administrator) to the login, so
its Job can keep updating that role's password and its database's grants.

Version 2 (--environment): the login is <application>_<environment>_provisioner,
its password at apps/<application>/<environment>/postgres-admin, read through the
environment's secret store; it may adopt only the environment's role
<application>_<environment>. configure-application-data.py provides it.

  scripts/provision-postgres-login.py --application shop --adopt-role shop_user
"""
import argparse
import importlib.util
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
# Imported as configure-application-data.py imports it, so both raise one ServiceError.
sys.path.insert(0, str(ROOT / "scripts"))
from lib.onboarding_services import Services, ServiceError  # noqa: E402

# The platform's own database roles; never handed to an application.
PLATFORM_ROLES = {"admin", "postgres", "keycloak", "vaultwarden", "sonar", "sonarqube", "odoo", "zammad", "gitlab",
                  "grafana", "dbgate", "unleash", "matomo", "cloud_control_plane", "swirl_cloud",
                  "readonly", "replication", "streaming_replica"}
APPLICATION = re.compile(r"[a-z][a-z0-9-]{0,30}\Z")
_PG_ROLE_RE = re.compile(r"[a-z_][a-z0-9_]{0,62}")
ENVIRONMENTS = ("int", "uat", "prod")
CONNECTION_LIMIT = 5


def application_data():
    spec = importlib.util.spec_from_file_location("application_data", ROOT / "scripts/configure-application-data.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def claimed_applications(api):
    """Every application with a folder under apps/ in Vault: onboarding and these
    logins keep each one's credentials there."""
    listing = api.request("GET", "/v1/secret/metadata/apps?list=true", missing=True)
    keys = (listing or {}).get("data", {}).get("keys", [])
    if not isinstance(keys, list) or not all(isinstance(key, str) for key in keys):
        raise ServiceError("Vault returned a malformed list of applications")
    return [key[:-1] for key in keys if key.endswith("/") and APPLICATION.fullmatch(key[:-1])]


def holder(role, applications):
    """The application a role is named after: the longest name whose base the role
    equals or starts with, so swirl_website_user is swirl-website's, not swirl's."""
    for application in sorted(set(applications), key=len, reverse=True):
        base = application.replace("-", "_")
        if role == base or role.startswith(base + "_"):
            return application
    return None


def own_role(role, base, owner, environment):
    """Whether a role is named after the application, or is the environment's own role."""
    return role == owner if environment else (role == base or role.startswith(base + "_"))


def _validate_adopt_role(role, application, base, owner, environment, login, claimed):
    own = own_role(role, base, owner, environment)
    if not _PG_ROLE_RE.fullmatch(role) or role in PLATFORM_ROLES or role == login or not own:
        allowed = owner if environment else f"{base} or {base}_..."
        raise ServiceError(f"--adopt-role {role}: only {allowed} roles of this application can be adopted")
    other = holder(role, [*claimed, application])
    if other != application:
        raise ServiceError(f"--adopt-role {role}: named after the application {other}, not {application}")


def names(application, adopt, environment=None, claimed=()):
    """The login's name and the roles it may adopt, refused unless each is the
    application's own: named after it, not one of the platform's, and not named
    after another claimed application whose name extends this one's (swirl may not
    adopt swirl_website_user). An environment's login may adopt only that
    environment's role."""
    if not APPLICATION.fullmatch(application):
        raise ServiceError("Use the application's DNS label")
    if environment is not None and environment not in ENVIRONMENTS:
        raise ServiceError("Use int, uat or prod")
    base = application.replace("-", "_")
    owner = base + ("_" + environment if environment else "")
    login = owner + "_provisioner"
    if base in PLATFORM_ROLES:
        raise ServiceError(f"{application} is a platform name; its database roles are the platform's")
    for role in adopt:
        _validate_adopt_role(role, application, base, owner, environment, login, claimed)
    return login, list(dict.fromkeys(adopt))


def vault_path(application, environment=None):
    return f"apps/{application}/{environment}/postgres-admin" if environment else f"apps/{application}/postgres-admin"


def login_sql(login, password, exists):
    """Create or update the login. Its own statements and those of the Job that
    signs in with it are kept out of the server log: they carry passwords."""
    if not isinstance(login, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", login):
        raise ServiceError("Invalid PostgreSQL provisioning login name")
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,}", password):
        raise ServiceError("Invalid generated credential")
    statements = ["SET log_statement = 'none'; SET log_min_duration_statement = -1; SET log_min_error_statement = panic;"]
    verb = "ALTER" if exists else "CREATE"
    statements.append(f"{verb} ROLE {login} LOGIN NOSUPERUSER CREATEDB CREATEROLE NOREPLICATION NOBYPASSRLS "
                      f"CONNECTION LIMIT {CONNECTION_LIMIT} PASSWORD '{password}';")
    # Roles it creates are its own to use (to own their database, grant on it).
    # Keep CONNECT on postgres so setup Jobs can connect to -d postgres after PUBLIC CONNECT is revoked.
    statements += [f"ALTER ROLE {login} SET createrole_self_grant = 'set, inherit';",
                   f"ALTER ROLE {login} SET log_statement = 'none';",
                   f"ALTER ROLE {login} SET log_min_error_statement = 'panic';",
                   f'GRANT CONNECT ON DATABASE "postgres" TO "{login}";']
    return "\n".join(statements) + "\n"


def adoptable(row, role):
    """A role the administrator created for the application: a plain login, in no
    other role and with no members but this login, so handing it over grants
    nothing else (and a rerun finds it already handed over)."""
    if not row:
        raise ServiceError(f"--adopt-role {role}: no such role")
    if row != f"{role}:false":
        raise ServiceError(f"--adopt-role {role} has elevated attributes or role memberships; migrate it explicitly")


def provide(api, data, application, adopt=(), environment=None):
    """Create or update the login and hand it the roles to adopt. data supplies
    postgres_target, postgres and credentials (configure-application-data.py).
    Returns the login's credential and the roles adopted."""
    login, adopt = names(application, list(adopt), environment, claimed_applications(api))
    path = vault_path(application, environment)
    admin, _ = Services._kv_get(api, "infra/postgres")
    target = data.postgres_target()
    current = data.postgres(f"SELECT rolname || ':' || (rolsuper OR rolreplication OR rolbypassrls)::text FROM pg_roles WHERE rolname='{login}';\n",
                            target, admin)
    if current and current != login + ":false":
        raise ServiceError(f"{login} exists with elevated attributes; migrate it explicitly")
    # A login whose password is not at this path is someone else's (the same name
    # from another application or environment): never take it over.
    if current and not Services._kv_get(api, path)[0]:
        raise ServiceError(f"{login} exists but {path} holds no credential for it; migrate it explicitly")
    present = []
    for role in adopt:
        row = data.postgres(
            f"SELECT rolname || ':' || (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR NOT rolcanlogin "
            f"OR EXISTS (SELECT FROM pg_auth_members WHERE member = pg_roles.oid OR (roleid = pg_roles.oid AND member <> "
            f"COALESCE((SELECT oid FROM pg_roles WHERE rolname = '{login}'), 0))))::text "
            f"FROM pg_roles WHERE rolname='{role}';\n", target, admin)
        # A role not created yet (a fresh installation) is the setup Job's to
        # create, and then the login's own: nothing to hand over.
        if row:
            adoptable(row, role)
            present.append(role)
    adopt = present
    value = data.credentials(api, path, {"username": login})
    data.postgres(login_sql(login, value["password"], bool(current)), target, admin)
    for role in adopt:
        data.postgres(f"GRANT {role} TO {login} WITH ADMIN TRUE, SET TRUE, INHERIT TRUE;\n", target, admin)
    if data.postgres("SELECT current_user;\n", target, value) != login:
        raise ServiceError("The provisioning login could not authenticate")
    return value, adopt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--application", required=True)
    parser.add_argument("--environment", choices=ENVIRONMENTS,
                        help="a version-2 environment's login (configure-application-data.py provides it)")
    parser.add_argument("--adopt-role", action="append", default=[], metavar="ROLE",
                        help="an existing role of the application to hand to the login (repeatable)")
    args = parser.parse_args(argv)
    names(args.application, args.adopt_role, args.environment)
    data = application_data()
    services = Services(None, data.kubectl, {"APPLICATION_NAME": args.application, "GITLAB_PROJECT_ID": "data",
                                             "GITLAB_PROJECT_PATH": "application-data"})
    with services._vault() as api:
        value, adopt = provide(api, data, args.application, args.adopt_role, args.environment)
    scope = f"{args.application}/{args.environment}" if args.environment else args.application
    adopted = f", with {', '.join(adopt)}" if adopt else ""
    print(f"{value['username']} can create {scope}'s database and roles{adopted}; its password is in Vault "
          f"{vault_path(args.application, args.environment)} (username, password).")


if __name__ == "__main__":
    try:
        main()
    except ServiceError as error:
        raise SystemExit(f"[ERROR] {error}") from None
