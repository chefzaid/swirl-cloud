#!/usr/bin/env python3
"""Provision isolated application data on the existing shared platform.

Commands use the current central-platform kubeconfig. Credentials remain in
Vault/Kubernetes Secrets and are passed to subprocesses through stdin only.
"""
import argparse
import base64
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from types import SimpleNamespace
import yaml

from lib.deployment_environments import InventoryError, load_inventory
from lib.onboarding_services import ServiceError, Services

IDENTIFIER = re.compile(r"[a-z][a-z0-9_]{0,62}\Z")
APP_DNS_LABEL = re.compile(r"[a-z][a-z0-9-]{0,30}")
CREDENTIAL_PASSWORD = re.compile(r"[A-Za-z0-9_-]{32,}")
REDIS_ACL_SCOPED = re.compile(r"user [a-z][a-z0-9_]+ on #[0-9a-f]{64} ~[a-z0-9:-]+\* resetchannels -@all [a-z+| ]+")
REDIS_ACL_LEGACY = re.compile(r"user legacy_platform on #[0-9a-f]{64} ~\* &\* \+@all")
KAFKA_QUOTA_RE = re.compile(r"\b(producer_byte_rate|consumer_byte_rate|controller_mutation_rate)=([0-9.]+(?:E[0-9]+)?)")
KAFKA_ACL_RESOURCE_RE = re.compile(r"Current ACLs for resource `ResourcePattern\(resourceType=([A-Z_]+), name=([^,]+), patternType=([A-Z_]+)\)`:")
KAFKA_ACL_RULE_RE = re.compile(r"\(principal=([^,]+), host=([^,]+), operation=([A-Z_]+), permissionType=([A-Z_]+)\)")
REDIS_SECRET = "application-redis-auth"
REDIS_ADMIN_PATH = "infra/application-redis"
REDIS_LEGACY_PATH = "infra/application-redis-legacy"
REDIS_LEGACY_SECRET = "application-redis-legacy-auth"
REDIS_LEGACY_USER = "legacy_platform"
KAFKA_BOOTSTRAP = "localhost:9092"
KAFKA_USER = "User:"


def run(args, payload=None):
    try:
        kw = {"capture_output": True, "text": True, "timeout": 180}
        if payload is not None:
            kw["input"] = payload
        else:
            kw["stdin"] = subprocess.DEVNULL
        result = subprocess.run(args, **kw)
        if result.returncode:
            raise ServiceError("A shared data operation failed; check service readiness and administrator access")
        return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        raise ServiceError("A shared data operation failed or timed out") from None


def kubectl(*args):
    value = run(["kubectl", "--request-timeout=30s", *args])
    return json.loads(value) if value else {}


def apply(document):
    command = ["replace"] if document.get("metadata", {}).get("resourceVersion") else ["apply", "--server-side", "--field-manager=application-data"]
    run(["kubectl", *command, "-f", "-"], json.dumps(document))


def identity(application, environment, database=None):
    if not APP_DNS_LABEL.fullmatch(application) or environment not in ("int", "uat", "prod"):
        raise ServiceError("Use an application DNS label and int, uat or prod")
    username = application.replace("-", "_") + "_" + environment
    database = database or username
    if not IDENTIFIER.fullmatch(database):
        raise ServiceError("Database names must be lowercase SQL identifiers")
    return {"application": application, "environment": environment, "username": username,
            "database": database, "prefix": application + "." + environment + ".",
            "cachePrefix": application + ":" + environment + ":"}


def credentials(api, path, expected):
    existing, version = Services._kv_get(api, path)
    if existing:
        if any(existing.get(key) != value for key, value in expected.items()):
            raise ServiceError("Existing Vault credentials belong to another application/data identity")
        if not CREDENTIAL_PASSWORD.fullmatch(existing.get("password", "")):
            raise ServiceError("Existing application credentials are invalid; perform an explicit credential migration")
        return existing
    value = {**expected, "password": secrets.token_urlsafe(36)}
    Services._kv_write(api, path, value, version)
    return value


def redis_acl_user(username, password, key_prefix):
    # KEYS serves cache clears and INFO health checks. Key rules guard every
    # read and write, but KEYS/SCAN still list other prefixes' key names.
    return (f"user {username} on #{hashlib.sha256(password.encode()).hexdigest()} "
            f"~{key_prefix}* resetchannels -@all +get +mget +set +del +unlink +exists "
            "+expire +pexpire +ttl +pttl +ping +info +hello +select +keys +scan +client|setinfo +client|setname")


def redis_secret(admin, current=None, user_line=None):
    lines = [f"user default on #{hashlib.sha256(admin.encode()).hexdigest()} ~* &* +@all"]
    if current:
        try:
            previous = base64.b64decode(current["data"]["users.acl"], validate=True).decode().splitlines()
            for line in previous:
                if line.startswith("user default "):
                    continue
                scoped = REDIS_ACL_SCOPED.fullmatch(line)
                legacy = REDIS_ACL_LEGACY.fullmatch(line)
                if not scoped and not legacy:
                    raise ValueError()
                lines.append(line)
        except (KeyError, ValueError):
            raise ServiceError("The managed Redis ACL Secret is malformed; preserve it and recover explicitly") from None
    if user_line:
        prefix = " ".join(user_line.split(" ")[:2]) + " "
        lines = [line for line in lines if not line.startswith(prefix)] + [user_line]
    metadata = {"name": REDIS_SECRET, "namespace": "infra"}
    if current and current.get("metadata", {}).get("resourceVersion"):
        metadata["resourceVersion"] = current["metadata"]["resourceVersion"]
    return {"apiVersion": "v1", "kind": "Secret", "metadata": metadata,
            "type": "Opaque", "stringData": {"auth": admin, "users.acl": "\n".join(lines) + "\n"}}


def redis_pods():
    service = kubectl("-n", "infra", "get", "service", "redis", "-o", "json")
    selector = service.get("spec", {}).get("selector", {})
    if selector == {"app": "redis"}:
        label = "app=redis"
    elif selector.get("app") == "redis-ha-haproxy" and selector.get("release") == "swirl-cloud":
        label = "app=redis-ha,release=swirl-cloud"
    else:
        raise ServiceError("Unrecognized canonical Redis selector; refusing to guess the data service")
    pods = kubectl("-n", "infra", "get", "pods", "-l", label, "-o", "json").get("items", [])
    if not pods or any(not any(c.get("type") == "Ready" and c.get("status") == "True"
                              for c in p.get("status", {}).get("conditions", [])) for p in pods):
        raise ServiceError("All shared Redis peers must be Ready")
    return [p["metadata"]["name"] for p in pods]


def redis_command(pod, password, *args):
    return run(["kubectl", "-n", "infra", "exec", "-i", pod, "-c", "redis", "--", "sh", "-ec",
                'IFS= read -r REDISCLI_AUTH; export REDISCLI_AUTH; exec redis-cli --raw "$@"',
                "redis-cli", *args], password + "\n")


def require_ready(inventory, admin):
    data = kubectl("-n", "infra", "get", "configmap", "application-data-access", "-o", "json").get("data", {})
    brokers = inventory["platform"]["services"]["kafka"].get("brokers", [])
    endpoints = ",".join(f"{broker['host']}:{broker['port']}" for broker in brokers)
    if not brokers or data.get("BM_KAFKA_REMOTE_BROKERS") != endpoints or data.get("BM_REDIS_AUTH_ENABLED") != "true":
        raise ServiceError("Apply the prepared application-data Helm profile with the inventory's broker endpoints first")
    cluster = kubectl("-n", "infra", "get", "statefulset", "kafka", "-o", "json")
    if cluster.get("spec", {}).get("replicas") != len(brokers) or cluster.get("status", {}).get("readyReplicas") != len(brokers):
        raise ServiceError("All declared Kafka brokers must be Ready and match the shared StatefulSet replica count")
    for pod in redis_pods():
        anonymous = run(["kubectl", "-n", "infra", "exec", pod, "-c", "redis", "--", "redis-cli", "--raw", "PING"])
        if not anonymous.startswith("NOAUTH") or redis_command(pod, admin, "PING") != "PONG":
            raise ServiceError("Shared Redis must reject anonymous clients and accept its managed platform credential")
    for broker in brokers:
        text = run(["kubectl", "-n", "infra", "exec", f"kafka-{broker['id']}", "--", "cat", "/etc/kafka/kafka.properties"])
        config = {key: value for key, _, value in (line.partition("=") for line in text.splitlines() if "=" in line and not line.startswith("#"))}
        expected = f"REMOTE://{broker['host']}:{broker['port']}"
        if (expected not in config.get("advertised.listeners", "").split(",") or
                "REMOTE:SASL_PLAINTEXT" not in config.get("listener.security.protocol.map", "").split(",") or
                config.get("listener.name.remote.sasl.enabled.mechanisms") != "SCRAM-SHA-512" or
                config.get("authorizer.class.name") != "org.apache.kafka.metadata.authorizer.StandardAuthorizer" or
                config.get("allow.everyone.if.no.acl.found") != "false" or config.get("super.users") != "User:ANONYMOUS"):
            raise ServiceError("Every Kafka broker must run the authenticated REMOTE listener and deny ungranted principals")


def postgres_target():
    helper = Path(__file__).parent / "lib/postgres-access.sh"
    return run(["bash", "-c", 'source "$1"; postgres_runtime_target infra', "application-data", str(helper)])


def postgres(sql, target, admin, database="postgres"):
    username, password = admin["username"], admin["password"]
    if not IDENTIFIER.fullmatch(username) or not IDENTIFIER.fullmatch(database) or not password or "\n" in password:
        raise ServiceError("Invalid platform PostgreSQL credentials")
    # The official image trusts loopback connections. Use the application-facing
    # Service so credential checks exercise network password authentication.
    return run(["kubectl", "-n", "infra", "exec", "-i", target, "--", "sh", "-ec",
                'IFS= read -r PGPASSWORD; export PGPASSWORD; export PGCONNECT_TIMEOUT=10; exec psql -X -qAt --set=ON_ERROR_STOP=1 -h postgres.infra.svc.cluster.local -U "$1" -d "$2"',
                "psql", username, database], password + "\n" + sql)


CONNECTION_LIMIT = 30
IDLE_IN_TRANSACTION = "10min"


def guard_rails_sql(spec):
    """The platform's caps on an environment's role, whoever created it."""
    role = spec["username"]
    if not IDENTIFIER.fullmatch(role):
        raise ServiceError("Invalid database identity")
    # Guard rails on the shared server (100 connections): one environment cannot take
    # every connection, and a transaction left open cannot hold locks for long.
    statements = [f"ALTER ROLE {role} CONNECTION LIMIT {CONNECTION_LIMIT};",
                  f"ALTER ROLE {role} SET idle_in_transaction_session_timeout = '{IDLE_IN_TRANSACTION}';"]
    # Optional per environment (settings.json databaseTimeouts); unset means none,
    # so removing the setting removes the limit at the next run.
    for setting, seconds in (("statement_timeout", spec.get("statementTimeout")), ("lock_timeout", spec.get("lockTimeout"))):
        if seconds is None:
            statements.append(f"ALTER ROLE {role} RESET {setting};")
        elif isinstance(seconds, int) and not isinstance(seconds, bool) and seconds > 0:
            statements.append(f"ALTER ROLE {role} SET {setting} = '{seconds}s';")
        else:
            raise ServiceError(f"Invalid {setting}")
    return "\n".join(statements) + "\n"


def provisioning_login():
    """scripts/provision-postgres-login.py: the login an application's setup Job
    creates its database and role with."""
    spec = importlib.util.spec_from_file_location("provision_postgres_login", Path(__file__).resolve().parent / "provision-postgres-login.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def provision_database(api, spec):
    """The application creates its environment's database and role with its own
    setup Job; the platform does not (owner's decision, 2026-12-02). The platform
    keeps the role's credential at apps/<app>/<env>/database, which the Job sets
    and the application signs in with, provides the Job's login
    <app>_<env>_provisioner at apps/<app>/<env>/postgres-admin, hands it a role
    that already exists, and caps that role on the shared server."""
    path = f"apps/{spec['application']}/{spec['environment']}/database"
    stored, _ = Services._kv_get(api, path)
    admin, _ = Services._kv_get(api, "infra/postgres")
    target = postgres_target()
    role, database = spec["username"], spec["database"]
    if not IDENTIFIER.fullmatch(role) or not IDENTIFIER.fullmatch(database):
        raise ServiceError("Invalid database identity")
    ownership = postgres(f"SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='{database}';\n", target, admin)
    existing_role = postgres(f"SELECT rolname || ':' || (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR NOT rolcanlogin OR EXISTS (SELECT FROM pg_auth_members WHERE member=pg_roles.oid))::text FROM pg_roles WHERE rolname='{role}';\n", target, admin)
    if (ownership and ownership != role) or (existing_role and existing_role != role + ":false"):
        raise ServiceError("Existing database/role ownership is incompatible; migrate it explicitly before adoption")
    if (ownership or existing_role) and not stored:
        raise ServiceError("Existing database/role has no matching scoped Vault credential; explicit adoption requires restoring that credential first")
    value = credentials(api, path, {"username": role, "database": database})
    data = SimpleNamespace(postgres_target=postgres_target, postgres=postgres, credentials=credentials)
    provisioning_login().provide(api, data, spec["application"], [role] if existing_role else [], spec["environment"])
    if existing_role:
        postgres(guard_rails_sql(spec), target, admin)
    if ownership and postgres("SELECT current_user;\n", target, value, database) != role:
        raise ServiceError("The scoped PostgreSQL credential could not authenticate to its database")
    return bool(ownership)


MAIL_SECRET = "mail-relay-users"
MAIL_LOGIN = re.compile(r"[a-z][a-z0-9-]{0,30}@[a-z0-9.-]+\Z")
MAIL_PASSWORD = re.compile(r"[A-Za-z0-9_-]{32,}\Z")


def mail_settings(spec, domain, zone):
    """What the application's Vault mail path holds: the relay in prod, with a
    login that may send only as <application>@<domain>; the mail catcher in int
    and uat, which forwards nothing."""
    sender = f"{spec['application']}@{domain}"
    if not MAIL_LOGIN.fullmatch(sender):
        raise ServiceError("Application mail sender must be a valid lowercase email address")
    if spec["environment"] == "prod":
        return {"host": f"mail-relay.{zone}", "port": "587", "tls": "none", "username": sender, "from_address": sender}
    return {"host": f"mailpit.{zone}", "port": "1025", "tls": "none", "username": spec["environment"],
            "from_address": sender, "password": ""}


def mail_users(current):
    """{login: password} from the relay's Secret, refusing anything malformed."""
    if not current:
        return {}
    try:
        text = base64.b64decode(current["data"].get("SMTPD_SASL_USERS", ""), validate=True).decode()
        users = {}
        for entry in filter(None, text.split(",")):
            login, _, password = entry.partition(":")
            if not MAIL_LOGIN.fullmatch(login) or not MAIL_PASSWORD.fullmatch(password) or login in users:
                raise ValueError()
            users[login] = password
        return users
    except (KeyError, ValueError):
        raise ServiceError("The mail relay's login Secret is malformed; preserve it and recover explicitly") from None


def mail_secret(users, current=None):
    """The relay's logins and, for Postfix, each login's only allowed sender (itself)."""
    metadata = {"name": MAIL_SECRET, "namespace": "infra"}
    if current and current.get("metadata", {}).get("resourceVersion"):
        metadata["resourceVersion"] = current["metadata"]["resourceVersion"]
    ordered = sorted(users)
    return {"apiVersion": "v1", "kind": "Secret", "metadata": metadata, "type": "Opaque",
            "stringData": {"SMTPD_SASL_USERS": ",".join(f"{login}:{users[login]}" for login in ordered),
                           "sender_login_maps": "".join(f"{login} {login}\n" for login in ordered)}}


def provision_mail(api, spec, domain, zone):
    expected = mail_settings(spec, domain, zone)
    path = f"apps/{spec['application']}/{spec['environment']}/mail"
    if spec["environment"] != "prod":
        stored, version = Services._kv_get(api, path)
        if stored != expected:
            Services._kv_write(api, path, expected, version)
        return expected
    value = credentials(api, path, expected)
    current = kubectl("-n", "infra", "get", "secret", MAIL_SECRET, "--ignore-not-found", "-o", "json")
    users = mail_users(current or None)
    if users.get(value["username"]) != value["password"]:
        users[value["username"]] = value["password"]
        apply(mail_secret(users, current or None))
        # Postfix reads its logins at start.
        run(["kubectl", "-n", "infra", "rollout", "restart", "deployment/mail-relay"])
    return value


def observability_settings(spec, zone, tracing, rate=None):
    """What the application's Vault observability path holds: the standard
    OpenTelemetry SDK variables for the APM gateway (ADR 0034), or the SDK turned
    off, so an application can always read the path."""
    if not tracing:
        return {"OTEL_SDK_DISABLED": "true"}
    if rate is None:
        rate = 0.1 if spec["environment"] == "prod" else 1.0
    elif isinstance(rate, bool) or not isinstance(rate, (int, float)) or not math.isfinite(rate) or not 0 < rate <= 1:
        raise ServiceError("--trace-sample-rate must be a finite number above 0 and at most 1")
    return {"OTEL_SDK_DISABLED": "false",
            "OTEL_EXPORTER_OTLP_ENDPOINT": f"http://apm-gateway.{zone}:4318",
            "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
            "OTEL_SERVICE_NAME": spec["application"],
            "OTEL_RESOURCE_ATTRIBUTES": f"deployment.environment.name={spec['environment']}",
            "OTEL_TRACES_SAMPLER": "parentbased_traceidratio",
            "OTEL_TRACES_SAMPLER_ARG": f"{rate:g}"}


def provision_observability(api, spec, zone, tracing, rate=None):
    expected = observability_settings(spec, zone, tracing, rate)
    path = f"apps/{spec['application']}/{spec['environment']}/observability"
    stored, version = Services._kv_get(api, path)
    if stored != expected:
        Services._kv_write(api, path, expected, version)
    return expected


def remove_mail(application):
    """Drop the application's relay login, for offboarding; its Vault paths go with the others."""
    current = kubectl("-n", "infra", "get", "secret", MAIL_SECRET, "--ignore-not-found", "-o", "json")
    users = mail_users(current or None)
    remaining = {login: password for login, password in users.items() if not login.startswith(application + "@")}
    if remaining == users:
        return False
    apply(mail_secret(remaining, current))
    run(["kubectl", "-n", "infra", "rollout", "restart", "deployment/mail-relay"])
    return True


SERVICE_ACCOUNT = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\Z")


def transit_names(spec):
    key = f"{spec['application']}-{spec['environment']}"
    return key, f"application-transit-{key}", f"{spec['application']}-transit"


def transit_policy(key):
    """Encrypt, decrypt and rewrap with one key; the key itself is never readable."""
    return "".join(f'path "transit/{operation}/{key}" {{ capabilities = ["update"] }}\n'
                   for operation in ("encrypt", "decrypt", "rewrap"))


def provision_transit(api, spec, service_account, namespace, rotate=False):
    """Field encryption (TODO §46): a transit key per application and environment
    that the application uses through Vault and never holds, and a role on the
    environment's Kubernetes auth mount for the application's service account."""
    if not SERVICE_ACCOUNT.fullmatch(service_account or "") or not SERVICE_ACCOUNT.fullmatch(namespace or ""):
        raise ServiceError("Field encryption needs a valid service account and namespace")
    if not APP_DNS_LABEL.fullmatch(spec.get("application", "")) or spec.get("environment") not in ("int", "uat", "prod"):
        raise ServiceError("Field encryption needs a valid application DNS label and environment")
    key, policy, role = transit_names(spec)
    mounts = api.request("GET", "/v1/sys/mounts") or {}
    mounts = mounts.get("data", mounts)
    if "transit/" not in mounts:
        api.request("POST", "/v1/sys/mounts/transit", {"type": "transit", "description": "Application field encryption"})
    elif mounts["transit/"].get("type") != "transit":
        raise ServiceError("Vault's transit/ path is not a transit engine")
    if api.request("GET", f"/v1/transit/keys/{key}", missing=True) is None:
        api.request("POST", f"/v1/transit/keys/{key}", {"type": "aes256-gcm96", "exportable": False,
                                                        "allow_plaintext_backup": False})
    # Old ciphertexts keep decrypting after a rotation; rewrap moves them to the newest version.
    api.request("POST", f"/v1/transit/keys/{key}/config", {"deletion_allowed": False, "min_decryption_version": 1})
    if rotate:
        api.request("POST", f"/v1/transit/keys/{key}/rotate")
    api.request("PUT", f"/v1/sys/policies/acl/{policy}", {"policy": transit_policy(key)})
    api.request("POST", f"/v1/auth/kubernetes-{spec['environment']}/role/{role}", {
        "bound_service_account_names": [service_account], "bound_service_account_namespaces": [namespace],
        "audience": "vault", "token_policies": [policy], "token_ttl": "1h", "token_max_ttl": "4h"})
    return key, role


def resp(*parts):
    return f"*{len(parts)}\r\n" + "".join(f"${len(part.encode())}\r\n{part}\r\n" for part in parts)


def provision_redis(api, spec, admin):
    value = credentials(api, f"apps/{spec['application']}/{spec['environment']}/redis", {"username": spec["username"]})
    line = redis_acl_user(spec["username"], value["password"], spec["cachePrefix"])
    current = kubectl("-n", "infra", "get", "secret", REDIS_SECRET, "-o", "json")
    apply(redis_secret(admin, current, line))
    payload = resp("AUTH", admin) + resp("ACL", "SETUSER", spec["username"], "reset", *line.split(" ")[2:])
    for pod in redis_pods():
        run(["kubectl", "-n", "infra", "exec", "-i", pod, "-c", "redis", "--", "redis-cli", "--pipe"], payload)
        if redis_command(pod, value["password"], "--user", spec["username"], "PING") != "PONG":
            raise ServiceError("The application Redis credential could not authenticate on every shared peer")


def prepare_legacy_redis(api):
    """Stage compatibility credentials without disabling existing anonymous clients.

    The fixed full-access user serves existing platform clients during the auth
    rollout; environment workloads never get its credentials. The saved ACL file
    is ready for the authenticated profile.
    """
    admin = credentials(api, REDIS_ADMIN_PATH, {"username": "default"})
    legacy = credentials(api, REDIS_LEGACY_PATH, {"username": REDIS_LEGACY_USER})
    line = (f"user {REDIS_LEGACY_USER} on #{hashlib.sha256(legacy['password'].encode()).hexdigest()} "
            "~* &* +@all")
    current = kubectl("-n", "infra", "get", "secret", REDIS_SECRET, "--ignore-not-found", "-o", "json")
    apply(redis_secret(admin["password"], current or None, line))
    apply({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": REDIS_LEGACY_SECRET, "namespace": "infra"},
           "type": "Opaque", "stringData": legacy})
    for pod in redis_pods():
        anonymous = run(["kubectl", "-n", "infra", "exec", pod, "-c", "redis", "--", "redis-cli", "--raw", "PING"])
        if anonymous == "PONG":
            authentication = ""
        elif anonymous.startswith("NOAUTH"):
            if redis_command(pod, admin["password"], "PING") != "PONG":
                raise ServiceError("The current Redis administrator credential cannot authenticate")
            authentication = resp("AUTH", admin["password"])
        else:
            raise ServiceError("Cannot determine the current Redis authentication state")
        payload = authentication + resp("ACL", "SETUSER", REDIS_LEGACY_USER, "reset", *line.split(" ")[2:])
        run(["kubectl", "-n", "infra", "exec", "-i", pod, "-c", "redis", "--", "redis-cli", "--pipe"], payload)
        if redis_command(pod, legacy["password"], "--user", REDIS_LEGACY_USER, "PING") != "PONG":
            raise ServiceError("The legacy Redis credential could not authenticate on every shared peer")


def kafka(*args, payload=None):
    return run(["kubectl", "-n", "infra", "exec", "-i", "kafka-0", "--", *args], payload)


def kafka_acls(spec):
    principal = KAFKA_USER + spec["username"]
    base = ["/opt/kafka/bin/kafka-acls.sh", "--bootstrap-server", KAFKA_BOOTSTRAP, "--add", "--allow-principal", principal]
    return [base + ["--topic", spec["prefix"], "--resource-pattern-type", "prefixed", "--operation", "Read", "--operation", "Write", "--operation", "Describe", "--operation", "Create"],
            base + ["--group", spec["prefix"], "--resource-pattern-type", "prefixed", "--operation", "Read", "--operation", "Describe"],
            base + ["--cluster", "--operation", "IdempotentWrite"]]


# Guard rails on the shared brokers, per broker and per environment user: one
# environment's runaway producer or consumer is throttled before it fills the
# disk or the network, and topic and partition creation is rate limited.
MIB = 1024 * 1024
KAFKA_QUOTAS = {"prod": {"producer_byte_rate": 16 * MIB, "consumer_byte_rate": 32 * MIB, "controller_mutation_rate": 10},
                "uat": {"producer_byte_rate": 4 * MIB, "consumer_byte_rate": 8 * MIB, "controller_mutation_rate": 5},
                "int": {"producer_byte_rate": 4 * MIB, "consumer_byte_rate": 8 * MIB, "controller_mutation_rate": 5}}


def kafka_quotas(spec):
    quotas = KAFKA_QUOTAS[spec["environment"]]
    return ["/opt/kafka/bin/kafka-configs.sh", "--bootstrap-server", KAFKA_BOOTSTRAP, "--alter", "--entity-type", "users",
            "--entity-name", spec["username"], "--add-config", ",".join(f"{key}={value}" for key, value in quotas.items())]


def validate_kafka_quotas(output, spec):
    found = dict(KAFKA_QUOTA_RE.findall(output))
    if {key: float(value) for key, value in found.items()} != {key: float(value) for key, value in KAFKA_QUOTAS[spec["environment"]].items()}:
        raise ServiceError("Kafka did not keep the environment's quotas")


def kafka_acl_rules(output, principal):
    """Each ACL of a kafka-acls listing as (resource, principal, host, operation, permission)."""
    resource = None
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        if line == f"ACLs for principal `{principal}`":
            continue
        match = KAFKA_ACL_RESOURCE_RE.fullmatch(line)
        if match:
            resource = match.groups()
            continue
        rule = KAFKA_ACL_RULE_RE.fullmatch(line)
        if not resource or not rule:
            raise ServiceError("Unrecognized Kafka ACL output; verify the managed principal before proceeding")
        yield resource, *rule.groups()


def validate_kafka_acls(output, spec, *, complete=False, wildcard=False):
    expected = {("TOPIC", spec["prefix"], "PREFIXED", operation) for operation in ("READ", "WRITE", "DESCRIBE", "CREATE")}
    expected |= {("GROUP", spec["prefix"], "PREFIXED", operation) for operation in ("READ", "DESCRIBE")}
    expected.add(("CLUSTER", "kafka-cluster", "LITERAL", "IDEMPOTENT_WRITE"))
    found = set()
    principal = "User:*" if wildcard else KAFKA_USER + spec["username"]
    for resource, actual, host, operation, permission in kafka_acl_rules(output, principal):
        if actual != principal:
            raise ServiceError("Kafka returned ACLs for an unexpected principal")
        entry = (*resource, operation)
        if wildcard and permission == "DENY":
            continue
        if wildcard or entry not in expected or host != "*" or permission != "ALLOW":
            raise ServiceError("Kafka has incompatible or overbroad ACLs; explicitly migrate existing grants before provisioning this environment")
        found.add(entry)
    if complete and found != expected:
        raise ServiceError("Kafka did not retain the complete environment topic/group permissions")


def provision_kafka(api, spec):
    for principal, wildcard in (("User:*", True), (KAFKA_USER + spec["username"], False)):
        listing = kafka("/opt/kafka/bin/kafka-acls.sh", "--bootstrap-server", KAFKA_BOOTSTRAP, "--list", "--principal", principal)
        validate_kafka_acls(listing, spec, wildcard=wildcard)
    value = credentials(api, f"apps/{spec['application']}/{spec['environment']}/kafka", {"username": spec["username"]})
    # Keep the generated password out of process arguments and kubectl audit URLs.
    script = ('set -eu; umask 077; cfg=$(mktemp); trap \'rm -f "$cfg"\' EXIT; cat > "$cfg"; '
              '/opt/kafka/bin/kafka-configs.sh --bootstrap-server localhost:9092 --alter --entity-type users --entity-name "$1" --add-config-file "$cfg"')
    kafka("sh", "-ec", script, "scram", spec["username"],
          payload="SCRAM-SHA-512=iterations=8192,password=" + value["password"] + "\n")
    for args in kafka_acls(spec):
        kafka(*args)
    listing = kafka("/opt/kafka/bin/kafka-acls.sh", "--bootstrap-server", KAFKA_BOOTSTRAP, "--list", "--principal", KAFKA_USER + spec["username"])
    validate_kafka_acls(listing, spec, complete=True)
    kafka(*kafka_quotas(spec))
    validate_kafka_quotas(kafka("/opt/kafka/bin/kafka-configs.sh", "--bootstrap-server", KAFKA_BOOTSTRAP, "--describe", "--entity-type", "users",
                                "--entity-name", spec["username"]), spec)


def check_options(args, inventory):
    if args.output_values and not args.prepare_auth:
        raise ServiceError("--output-values belongs to --prepare-auth")
    # Checked before Vault, PostgreSQL, Redis or Kafka changes.
    if args.output_values and (
        args.output_values.exists()
        or args.output_values.is_symlink()
        or any(parent.is_symlink() for parent in args.output_values.parents)
    ):
        raise ServiceError("Choose a new writable --output-values path; existing files are never overwritten")
    for option, seconds in (("--statement-timeout", args.statement_timeout), ("--lock-timeout", args.lock_timeout)):
        if seconds is not None and seconds <= 0:
            raise ServiceError(f"{option} must be a positive number of seconds")
    check_tracing(args, inventory)
    if args.field_encryption and not SERVICE_ACCOUNT.fullmatch(args.field_encryption):
        raise ServiceError("Field encryption needs a valid service account and namespace")
    if args.environment and args.environment not in inventory["environments"]:
        raise ServiceError("The selected application environment is not registered")
    if (args.environment or args.remove_mail) and not args.application:
        raise ServiceError("Name the application with --application (its DNS label)")


def check_tracing(args, inventory):
    if args.trace_sample_rate is not None and (args.tracing != "on" or not math.isfinite(args.trace_sample_rate) or not 0 < args.trace_sample_rate <= 1):
        raise ServiceError("--trace-sample-rate goes with --tracing on and is above 0 and at most 1")
    if (args.tracing == "on" and args.environment
            and inventory["environments"].get(args.environment, {}).get("mode") == "remote"):
        raise ServiceError("The APM gateway is reachable only from environments on the platform cluster")


def require_inventory_platform(inventory):
    installed = kubectl("-n", "infra", "get", "configmap", "swirl-cloud-identity", "-o", "json").get("data", {})
    if (installed.get("PLATFORM_DOMAIN") != inventory["platform"]["domain"] or
            installed.get("INTERNAL_DNS_ZONE") != inventory["platform"]["internalDomain"]):
        raise ServiceError("The selected kubeconfig is not the inventory's shared platform")
    if inventory["platform"]["services"]["kafka"].get("securityProtocol") != "SASL_PLAINTEXT":
        raise ServiceError("The managed Kafka listener requires SASL_PLAINTEXT inside the shared cluster or registered encrypted transport")


def write_values_profile(path, inventory):
    path = Path(path)
    if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
        raise ServiceError("Choose a new writable --output-values path; existing files are never overwritten")
    profile = yaml.safe_load((Path(__file__).resolve().parents[1] / "config/application-data-values.yaml").read_text())
    profile["applicationData"]["kafkaBrokers"] = inventory["platform"]["services"]["kafka"]["brokers"]
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(descriptor, "w") as output:
            yaml.safe_dump(profile, output, sort_keys=False)
    except OSError:
        raise ServiceError("Choose a new writable --output-values path; existing files are never overwritten") from None


def prepare_auth(api, args, inventory):
    if not args.legacy_clients_migrated:
        raise ServiceError("Review and migrate existing Redis clients first; --legacy-clients-migrated acknowledges that prerequisite")
    admin = credentials(api, REDIS_ADMIN_PATH, {"username": "default"})
    current = kubectl("-n", "infra", "get", "secret", REDIS_SECRET, "--ignore-not-found", "-o", "json")
    apply(redis_secret(admin["password"], current or None))
    if args.output_values:
        write_values_profile(args.output_values, inventory)
    profile_path = args.output_values or "config/application-data-values.yaml with the inventory's Kafka brokers"
    print(f"Redis authentication Secret prepared. Complete the legacy client credential migration, then activate {profile_path}; authentication is not enabled by this command.")


def _format_reconcile_summary(args, spec, database_ready):
    parts = [f"Shared data credentials reconciled for {args.application}/{args.environment}; database {spec['database']}"
             + ("" if database_ready else f" to be created by the application with {spec['username']}_provisioner")]
    if args.mail:
        parts.append(f"mail at apps/{args.application}/{args.environment}/mail")
    if args.tracing:
        parts.append(f"tracing {args.tracing} at apps/{args.application}/{args.environment}/observability")
    return "; ".join(parts) + "."


def reconcile_environment(api, args, inventory, admin_password):
    if not args.environment:
        raise ServiceError("Choose --environment int, uat or prod")
    if args.adopt_existing_database and args.environment != "prod":
        raise ServiceError("Existing database adoption is limited to an explicit production migration")
    spec = identity(args.application, args.environment, args.adopt_existing_database)
    spec.update(statementTimeout=args.statement_timeout, lockTimeout=args.lock_timeout)
    database_ready = provision_database(api, spec)
    provision_redis(api, spec, admin_password)
    provision_kafka(api, spec)
    if args.mail:
        provision_mail(api, spec, inventory["platform"]["domain"], inventory["platform"]["internalDomain"])
    if args.tracing:
        provision_observability(api, spec, inventory["platform"]["internalDomain"], args.tracing == "on",
                                args.trace_sample_rate)
    if args.field_encryption:
        namespace = inventory["environments"][args.environment].get("namespace") or (
            "apps" if args.environment == "prod" else "apps-" + args.environment)
        key, role = provision_transit(api, spec, args.field_encryption, namespace, args.rotate_transit_key)
        print(f"Field encryption: key transit/keys/{key}, Vault role {role} on auth/kubernetes-{args.environment}.")
    print(_format_reconcile_summary(args, spec, database_ready))


def _reconcile_with_vault(api, args, inventory):
    if args.prepare_legacy_auth:
        prepare_legacy_redis(api)
        print("Legacy Redis credentials staged. Migrate existing trusted clients to application-redis-legacy-auth, then prepare and activate the authenticated profile.")
        return
    if args.prepare_auth:
        prepare_auth(api, args, inventory)
        return
    admin, _ = Services._kv_get(api, REDIS_ADMIN_PATH)
    if not admin.get("password"):
        raise ServiceError("Prepare shared Redis authentication and apply the application-data Helm profile first")
    require_ready(inventory, admin["password"])
    if args.check:
        print("Shared Redis authentication and Kafka application listeners are ready.")
        return
    reconcile_environment(api, args, inventory, admin["password"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", "--inventory", dest="config", required=True)
    parser.add_argument("--application", help="The application's name (its DNS label); needed with --environment and --remove-mail")
    parser.add_argument("--environment", choices=("int", "uat", "prod"))
    parser.add_argument("--adopt-existing-database")
    preparation = parser.add_mutually_exclusive_group()
    preparation.add_argument("--prepare-auth", action="store_true")
    preparation.add_argument("--prepare-legacy-auth", action="store_true",
                             help="Stage the compatibility user while preserving the current anonymous/default behavior")
    parser.add_argument("--output-values", type=Path, help="Write the public auth profile with broker endpoints from this inventory")
    parser.add_argument("--legacy-clients-migrated", action="store_true")
    parser.add_argument("--check", "--check-ready", action="store_true", dest="check")
    parser.add_argument("--mail", action="store_true",
                        help="Also provision mail settings (the application relay in prod, Mailpit in int and uat)")
    parser.add_argument("--remove-mail", action="store_true", help="Remove the application's mail relay login (offboarding)")
    parser.add_argument("--field-encryption", metavar="SERVICE_ACCOUNT",
                        help="Give this service account a Vault transit key for the environment (field encryption)")
    parser.add_argument("--rotate-transit-key", action="store_true", help="With --field-encryption: rotate the key")
    parser.add_argument("--statement-timeout", type=int, metavar="SECONDS", help="End statements of this environment's role after this long")
    parser.add_argument("--lock-timeout", type=int, metavar="SECONDS", help="End lock waits of this environment's role after this long")
    parser.add_argument("--tracing", choices=("on", "off"),
                        help="Write the application's OpenTelemetry settings for the APM gateway, or turn its SDK off")
    parser.add_argument("--trace-sample-rate", type=float, metavar="SHARE",
                        help="With --tracing on: the share of requests traced (default 1 outside prod, 0.1 in prod)")
    args = parser.parse_args()
    inventory = load_inventory(args.config, allow_partial=True)
    check_options(args, inventory)
    require_inventory_platform(inventory)
    if args.remove_mail:
        if not APP_DNS_LABEL.fullmatch(args.application):
            raise ServiceError("Use the application's DNS label")
        print(f"Removed {args.application}'s mail relay login." if remove_mail(args.application)
              else f"{args.application} has no mail relay login.")
        return
    services = Services(None, kubectl, {"APPLICATION_NAME": args.application or "application-data",
                        "GITLAB_PROJECT_ID": "data", "GITLAB_PROJECT_PATH": "application-data"})
    with services._vault() as api:
        _reconcile_with_vault(api, args, inventory)


if __name__ == "__main__":
    try:
        main()
    except (ServiceError, InventoryError, ValueError, KeyError, OSError) as error:
        print("ERROR: " + (str(error) if isinstance(error, (ServiceError, InventoryError)) else "Malformed shared data configuration"), file=sys.stderr)
        sys.exit(1)
