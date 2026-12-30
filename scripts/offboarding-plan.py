#!/usr/bin/env python3
"""What the platform holds for one application, before removing it (TODO §46).

  offboarding-plan.py --application shop [--format markdown|json]

Read-only. It lists, for the application as onboarding named it: its Argo CD
Applications and their namespaces, the hostnames of their Ingresses (the DNS
records to remove), their volume claims, the Vault paths its External Secrets
read, its PostgreSQL roles and databases, its MongoDB databases and users, its
Redis ACL users, its Kafka users and topics, its login on the application mail
relay, its alert rules on the platform's Prometheus, its cluster-local
vulnerability exceptions, its GitLab project and Container Registry path, and
the Keycloak clients named after it. It then prints the export to take first and
the removal steps in order. Nothing is changed; a source it cannot read is
listed as not checked. Docs: docs/guides/application-onboarding.md#offboarding.
"""
import argparse
import base64
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
NAME = re.compile(r"[a-z][a-z0-9-]{0,30}")
_GIT_SUFFIX_RE = re.compile(r"\.git$")
_KAFKA_USER_PRINCIPAL_RE = re.compile(r"user-principal '([^']+)'")
_REPO_PATH_RE = re.compile(r"^https?://[^/]+/(.+?)(?:\.git)?/?$")
REQUEST_TIMEOUT = "--request-timeout=60s"


def run(*command, stdin=None):
    kw = {"capture_output": True, "text": True, "timeout": 300}
    if stdin is not None:
        kw["input"] = stdin
    else:
        kw["stdin"] = subprocess.DEVNULL
    result = subprocess.run(command, **kw)
    if result.returncode:
        raise RuntimeError((result.stderr.strip() or result.stdout.strip() or "command failed").splitlines()[-1][:300])
    return result.stdout


def kubectl_json(*args):
    return json.loads(run("kubectl", REQUEST_TIMEOUT, *args, "-o", "json"))


def applications(app):
    """Argo CD Applications of the application: named <app>-<environment> or <app>, or built from its repository."""
    found = []
    for item in kubectl_json("-n", "infra", "get", "applications.argoproj.io")["items"]:
        name = item["metadata"]["name"]
        source = item["spec"].get("source") or (item["spec"].get("sources") or [{}])[0]
        repository = _GIT_SUFFIX_RE.sub("", source.get("repoURL", "")).rsplit("/", 1)[-1]
        if name == app or name.startswith(app + "-") and name.rsplit("-", 1)[-1] in ("int", "uat", "prod") or repository == app:
            found.append({"name": name, "namespace": item["spec"].get("destination", {}).get("namespace", ""),
                          "repository": source.get("repoURL", "")})
    return found


def vault_keys(namespace, app, shared):
    """The Vault keys the namespace's External Secrets read; in a shared namespace, only the application's."""
    keys = set()
    for secret in kubectl_json("-n", namespace, "get", "externalsecrets.external-secrets.io")["items"]:
        for entry in secret["spec"].get("data", []) + secret["spec"].get("dataFrom", []):
            key = (entry.get("remoteRef") or entry.get("extract") or {}).get("key")
            if key and (not shared or key.startswith(f"apps/{app}/")):
                keys.add(key)
    return keys


SHARED_NAMESPACES = frozenset({"apps", "apps-int", "apps-uat", "apps-dev", "apps-staging", "apps-prod", "corp", "infra"})


def matches_app_name(name, app):
    return name == app or name.startswith((app + "-", app + "_"))


def matches_app_or_underscore(name, app):
    underscore_app = app.replace("-", "_")
    return matches_app_name(name, app) or matches_app_name(name, underscore_app)


def matches_app_object(obj, app):
    meta = obj.get("metadata") or {}
    if matches_app_name(meta.get("name", ""), app):
        return True
    labels = meta.get("labels") or {}
    return any(
        matches_app_name(str(labels.get(label, "")), app)
        for label in ("app.kubernetes.io/part-of", "app.kubernetes.io/instance")
    )


def namespaced(namespaces, app):
    hosts, claims, vault = set(), [], set()
    for namespace in sorted(namespaces):
        shared = namespace in SHARED_NAMESPACES
        for ingress in kubectl_json("-n", namespace, "get", "ingress")["items"]:
            if shared and not matches_app_object(ingress, app):
                continue
            hosts |= {rule["host"] for rule in ingress["spec"].get("rules", []) if rule.get("host")}
        for claim in kubectl_json("-n", namespace, "get", "pvc")["items"]:
            if shared and not matches_app_object(claim, app):
                continue
            claims.append(f"{namespace}/{claim['metadata']['name']} ({claim['spec'].get('resources', {}).get('requests', {}).get('storage', '?')})")
        vault |= vault_keys(namespace, app, shared)
    return sorted(hosts), claims, sorted(vault)


def postgres(app):
    # Underscores are LIKE wildcards; match them literally.
    prefix = app.replace("-", "_").replace("_", "\\_") + "\\_"
    target = run("bash", "-c", 'source "$1"; postgres_runtime_target infra', "plan", str(ROOT / "scripts/lib/postgres-access.sh")).strip()
    sql = (f"SELECT 'role ' || rolname FROM pg_roles WHERE rolname LIKE '{prefix}%' ESCAPE '\\' "
           f"UNION ALL SELECT 'database ' || datname FROM pg_database WHERE datname LIKE '{prefix}%' ESCAPE '\\' ORDER BY 1;")
    out = run("kubectl", "-n", "infra", "exec", "-i", target, "-c", "postgres", "--", "sh", "-c",
              'exec psql -X -qAt -U "${POSTGRES_USER:-postgres}" -d postgres', stdin=sql)
    return [line for line in out.splitlines() if line.strip()]


def kafka(app):
    """Kafka SCRAM users and topics named after the application (skipped when Kafka is not deployed)."""
    deployed = run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "get", "pod", "kafka-0", "--ignore-not-found", "-o", "name").strip()
    if not deployed:
        return []
    users = run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "exec", "kafka-0", "--", "/opt/kafka/bin/kafka-configs.sh", "--bootstrap-server", "localhost:9092",
                "--describe", "--entity-type", "users")
    topics = run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "exec", "kafka-0", "--", "/opt/kafka/bin/kafka-topics.sh", "--bootstrap-server", "localhost:9092", "--list")
    prefix = app.replace("-", "_") + "_"
    found = sorted({f"user {match}" for match in _KAFKA_USER_PRINCIPAL_RE.findall(users) if match.startswith(prefix)})
    return found + sorted(f"topic {topic}" for topic in topics.split() if topic.startswith(app + "."))


def mongodb(app):
    """MongoDB databases and users named after the application (skipped when MongoDB is not deployed)."""
    deployed = run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "get", "deploy", "mongodb", "--ignore-not-found", "-o", "name").strip()
    if not deployed:
        return []
    eval_js = (
        'db.getSiblingDB("admin").auth(process.env.MONGO_INITDB_ROOT_USERNAME, process.env.MONGO_INITDB_ROOT_PASSWORD); '
        'JSON.stringify({dbs: db.adminCommand({listDatabases:1}).databases.map(d=>d.name),'
        ' users: db.getSiblingDB("admin").system.users.find({}, {_id:0, user:1, db:1}).toArray()})'
    )
    out = run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "exec", "deploy/mongodb", "-c", "mongodb", "--",
              "mongosh", "--quiet", "--eval", eval_js)
    payload = json.loads(out.splitlines()[-1])
    dbs = sorted(f"database {name}" for name in payload.get("dbs", [])
                 if name not in ("admin", "config", "local") and matches_app_or_underscore(name, app))
    users = sorted(f"user {u['user']} (db {u.get('db', '?')})" for u in payload.get("users", [])
                   if u.get("user") and (matches_app_or_underscore(u["user"], app) or matches_app_or_underscore(u.get("db", ""), app)))
    return dbs + users


def mariadb(app):
    """MariaDB databases and users named after the application (skipped when MariaDB is not deployed)."""
    deployed = run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "get", "deploy", "mariadb", "--ignore-not-found", "-o", "name").strip()
    if not deployed:
        return []
    sql = (
        "SELECT CONCAT('database ', schema_name) FROM information_schema.schemata "
        "WHERE schema_name NOT IN ('information_schema','mysql','performance_schema','sys') "
        "UNION ALL "
        "SELECT DISTINCT CONCAT('user ', user) FROM mysql.user "
        "WHERE user NOT IN ('root','mariadb.sys','mysql','PUBLIC','') ORDER BY 1;"
    )
    out = run(
        "kubectl", REQUEST_TIMEOUT, "-n", "infra", "exec", "-i", "deploy/mariadb", "-c", "mariadb", "--",
        "sh", "-ceu",
        'MYSQL_PWD="${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:-}}" '
        'exec mariadb -N -B -u "${MARIADB_ROOT_USER:-root}"',
        stdin=sql,
    )
    found = []
    for line in out.splitlines():
        parts = line.strip().split(" ", 1)
        if len(parts) == 2 and parts[0] in ("database", "user") and matches_app_or_underscore(parts[1], app):
            found.append(f"{parts[0]} {parts[1]}")
    return sorted(found)


def redis_users(app):
    """Per-application Redis ACL users in Secret/infra/application-redis-auth (usernames and prefixes only)."""
    found = json.loads(run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "get", "secret", "application-redis-auth",
                           "--ignore-not-found", "-o", "json") or "{}")
    raw = found.get("data", {}).get("users.acl", "")
    if not raw:
        return []
    entries = []
    for line in base64.b64decode(raw).decode().splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "user" and matches_app_or_underscore(parts[1], app):
            prefix = next((token for token in parts[2:] if token.startswith("~")), "")
            entries.append(f"user {parts[1]} ({prefix})" if prefix else f"user {parts[1]}")
    return sorted(entries)


def vulnerability_exceptions(app):
    """Cluster-local vulnerability exceptions matching the application's images."""
    found = json.loads(run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "get", "configmap",
                           "application-vulnerability-exceptions", "--ignore-not-found", "-o", "json") or "{}")
    raw = found.get("data", {}).get("exceptions.json", "")
    if not raw:
        return []
    entries = []
    for item in json.loads(raw).get("exceptions", []):
        image = str(item.get("image", ""))
        segments = [seg for seg in image.split("/") if seg]
        if any(matches_app_name(seg, app) for seg in segments):
            entries.append(f"{image} {item.get('vulnerability', '?')} (expires {item.get('expires', '?')})")
    return sorted(entries)


def registry_projects(argocd_apps):
    """GitLab project and Container Registry paths derived from the application's Argo CD repositories."""
    paths = set()
    for item in argocd_apps:
        repo = str(item.get("repository", "")).strip()
        match = _REPO_PATH_RE.match(repo)
        if match:
            paths.add(match.group(1))
    return sorted(paths)


def mail_logins(app):
    """The application's login on the mail relay (configure-application-data.py --mail)."""
    found = json.loads(run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "get", "secret", "mail-relay-users",
                           "--ignore-not-found", "-o", "json") or "{}")
    users = base64.b64decode(found.get("data", {}).get("SMTPD_SASL_USERS", "")).decode()
    return sorted(f"login {entry.split(':', 1)[0]}" for entry in users.split(",") if entry.startswith(app + "@"))


def alert_rules(app):
    """The application's own alert rules that onboarding published (infra/application-alerts-<name>)."""
    found = json.loads(run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "get", "configmap", "application-alerts-" + app,
                           "--ignore-not-found", "-o", "json") or "{}")
    if not found:
        return []
    rules = sum(text.count("- alert:") for text in found.get("data", {}).values())
    return [f"ConfigMap infra/application-alerts-{app} ({rules} rule{'s' if rules != 1 else ''})"]


def keycloak_clients(app):
    sys.path.insert(0, str(ROOT / "scripts/lib"))
    from keycloak_admin import kcadm_script
    script = kcadm_script(r'''
for realm in $($kc get realms --config "$cfg" --fields realm --format csv --noquotes); do
  $kc get clients -r "$realm" --config "$cfg" --fields clientId --format csv --noquotes | sed "s|^|$realm |"
done
''')
    out = run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "exec", "-i", "deploy/keycloak", "--", "sh", "-s", stdin=script)
    return [f"{line.split(' ', 1)[0]}: {line.split(' ', 1)[1]}" for line in out.splitlines()
            if " " in line and matches_app_name(line.split(" ", 1)[1], app)]


def plan(app, sources=None):
    defaults = {
        "applications": applications, "namespaced": namespaced, "postgres": postgres, "mongodb": mongodb,
        "mariadb": mariadb, "redis": redis_users, "kafka": kafka, "mail": mail_logins, "alerts": alert_rules,
        "vulnerability_exceptions": vulnerability_exceptions, "keycloak": keycloak_clients,
    }
    if sources is None:
        sources = defaults
    else:
        sources = {key: sources.get(key, lambda *_: []) for key in defaults}
    result = {"application": app, "argocd": [], "hosts": [], "volumes": [], "vault": [], "postgres": [],
              "mongodb": [], "mariadb": [], "redis": [], "kafka": [], "mail": [], "alerts": [],
              "vulnerability_exceptions": [], "registry_projects": [], "keycloak": [], "not_checked": []}

    def attempt(label, function, *args):
        try:
            return function(*args)
        except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            result["not_checked"].append(f"{label}: {error}")
            return None
    result["argocd"] = attempt("Argo CD", sources["applications"], app) or []
    result["registry_projects"] = registry_projects(result["argocd"])
    found = attempt("namespaces", sources["namespaced"], {a["namespace"] for a in result["argocd"] if a["namespace"]}, app)
    if found:
        result["hosts"], result["volumes"], result["vault"] = found
    for key, label in (("postgres", "PostgreSQL"), ("mongodb", "MongoDB"), ("mariadb", "MariaDB"),
                       ("redis", "Redis"), ("kafka", "Kafka"), ("mail", "Mail relay"), ("alerts", "Alert rules"),
                       ("vulnerability_exceptions", "Vulnerability exceptions"), ("keycloak", "Keycloak")):
        result[key] = attempt(label, sources[key], app) or []
    return result


def _render_section(title, items):
    return [f"## {title}", ""] + ([f"- {item}" for item in items] or ["None found."]) + [""]


def render(result):
    app = result["application"]
    lines = [f"# Offboarding plan: {app}", "", "Read-only inventory; nothing was changed.", ""]
    lines += _render_section("Argo CD Applications", [f"{a['name']} -> {a['namespace']} ({a['repository']})" for a in result["argocd"]])
    lines += _render_section("GitLab projects and Container Registry paths", result["registry_projects"])
    lines += _render_section("Public hostnames (DNS records and availability probes)", result["hosts"])
    lines += _render_section("Volumes (export, then delete)", result["volumes"])
    lines += _render_section("Vault paths", result["vault"])
    lines += _render_section("PostgreSQL roles and databases", result["postgres"])
    lines += _render_section("MongoDB databases and users", result["mongodb"])
    if result.get("mariadb"):
        lines += _render_section("MariaDB databases and users", result["mariadb"])
    lines += _render_section("Redis ACL users", result["redis"])
    lines += _render_section("Kafka users and topics", result["kafka"])
    lines += _render_section("Mail relay login", result["mail"])
    lines += _render_section("Alert rules", result["alerts"])
    lines += _render_section("Vulnerability exceptions", result["vulnerability_exceptions"])
    lines += _render_section("Keycloak clients", result["keycloak"])
    if result["not_checked"]:
        lines += _render_section("Not checked", result["not_checked"])
    lines += ["## Order", "",
              "1. Export: a dump of each database above (PostgreSQL and MongoDB), a copy of each volume (checkpoint or Longhorn backup), and the GitLab"
              " project export with its Container Registry images. Keep them as long as the processing records say.",
              "2. Delete the Argo CD Applications (their resources, namespaces, auto-discovered Grafana/Kibana dashboards and availability probes go with them) and any project-specific runners.",
              "3. Remove the DNS records above, the Keycloak clients, the Vault paths, the PostgreSQL/MongoDB roles and databases, the Redis ACL users,"
              " the Kafka users and topics, the mail relay login (`scripts/configure-application-data.py --config INVENTORY"
              f" --application {app} --remove-mail`), its alert rules (`kubectl -n infra delete configmap"
              f" application-alerts-{app}`; Prometheus drops them within a minute), and any cluster-local vulnerability"
              " exceptions (`scripts/publish-application-vulnerability-exceptions.py --remove --image IMAGE --vulnerability CVE`).",
              "4. Delete leftover Container Registry image tags if no longer needed and archive the GitLab project.",
              "5. Check: `./install.sh --status`, `./install.sh --access-review` and the DNS zone show nothing of it, and"
              " rerun this plan, which should find nothing.", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--application", required=True)
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args()
    if not NAME.fullmatch(args.application):
        parser.error("--application is the application's DNS label, as onboarding named it")
    result = plan(args.application)
    print(json.dumps(result, indent=2) if args.format == "json" else render(result), end="" if args.format == "markdown" else "\n")
    return 1 if result["not_checked"] else 0


if __name__ == "__main__":
    sys.exit(main())
