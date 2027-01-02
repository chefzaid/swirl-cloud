#!/usr/bin/env python3
"""Periodic access review: who can do what across the platform.

Collects, read-only, every Keycloak user with groups, effective roles and last
recorded login (all realms); every GitLab user with administrator flag, 2FA,
last activity and group/project memberships; Kubernetes subjects bound to
cluster-admin, admin or edit; Argo CD role mappings and local accounts; and the
local break-glass administrator accounts; Vault's sign-in roles with the
groups or service accounts they admit and the policies they grant; and every
Grafana account with its organization role, server-administrator flag and last
visit. Findings flag administrators, disabled or blocked accounts that keep
access, accounts without recent activity, missing two-factor authentication,
non-system cluster-admin bindings and local Grafana accounts outside SSO.

Owners mark each identity Keep or Revoke in the Markdown or CSV sheet and sign
it; the signed sheet is the review evidence (docs/guides/compliance-evidence.md).
With --output-dir it also writes one sheet per access group of the platform
realm for the group's owner (config/access-owners.yaml), with each member's
time-limited grant (approver, end) or permanent membership.
Keycloak and GitLab are queried with their own in-pod administrator tools.
The one Kubernetes Secret read is grafana-admin-secret: Grafana's image has no
shell, so its admin API is called through a short kubectl port-forward in a
sign-in session of that login (Grafana refuses basic authentication), signed
out at the end; the password is never printed or stored.
"""
import argparse
import base64
from contextlib import contextmanager
import csv
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import re

_SAFE_GROUP_RE = re.compile(r"[^A-Za-z0-9._-]+")
import select
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
from cloud_validation import md_cell as _cv_md_cell, spreadsheet_safe  # noqa: E402
from elastic_shell import ES_CURL  # noqa: E402
import grafana_session  # noqa: E402

STATE = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "swirl-cloud"
INACTIVE_DAYS = 90
ADMIN_GROUPS = {"platform-admins"}
ADMIN_ROLES = {"platform-admin", "admin", "realm-admin"}
IGNORED_ROLES = {"offline_access", "uma_authorization"}
ACCESS_LEVELS = {10: "guest", 15: "planner", 20: "reporter", 30: "developer", 40: "maintainer", 50: "owner"}
ARGO_CD = "Argo CD"
REQUEST_TIMEOUT = "--request-timeout=30s"
LONG_REQUEST_TIMEOUT = "--request-timeout=60s"
RAILS_REQUEST_TIMEOUT = "--request-timeout=120s"
# Local administrators that exist outside single sign-on (rotated by
# scripts/rotate-local-admin-passwords.sh; credentials are kept in Vault).
LOCAL_ADMINS = [
    ("PostgreSQL", "postgres superuser"), ("MongoDB", "root"), ("GitLab", "root"), ("Grafana", "admin"),
    ("Keycloak", "master realm bootstrap administrator"), ("Portainer", "admin"), ("SonarQube", "admin"),
    ("Elasticsearch", "elastic and admin superusers"), (ARGO_CD, "admin (when enabled)"),
]

# kcadm prints JSON without a final newline; every marker starts on a new line.
from keycloak_admin import kcadm_script  # noqa: E402

KEYCLOAK_SCRIPT = kcadm_script(r'''
for realm in $($kc get realms --config "$cfg" --fields realm --format csv --noquotes); do
  echo; echo "##REALM $realm"
  $kc get "realms/$realm/events/config" --config "$cfg"
  echo; echo "##OLDEST"
  $kc get "realms/$realm/events" --config "$cfg" -q type=LOGIN -q first=0 -q max=1 -q direction=asc 2>/dev/null || echo "[]"
  echo; echo "##USERS"
  $kc get users -r "$realm" --config "$cfg" -q max=10000 -q briefRepresentation=false
  for id in $($kc get users -r "$realm" --config "$cfg" -q max=10000 --fields id --format csv --noquotes); do
    echo; echo "##USER $id"
    $kc get "users/$id/groups" -r "$realm" --config "$cfg" --fields name,path
    echo; echo "##ROLES"
    $kc get "users/$id/role-mappings/realm/composite" -r "$realm" --config "$cfg" --fields name
    echo; echo "##LOGIN"
    $kc get events -r "$realm" --config "$cfg" -q user="$id" -q type=LOGIN -q max=1 --fields time
  done
done
''')

GITLAB_SCRIPT = r'''
require "json"
users = User.where(user_type: [nil, 0, "human"]).order(:id).map do |u|
  { username: u.username, name: u.name, email: u.email, state: u.state, admin: u.admin?,
    two_factor: u.two_factor_enabled?, created_at: u.created_at, last_sign_in_at: u.last_sign_in_at,
    last_activity_on: u.last_activity_on, identities: u.identities.map(&:provider),
    memberships: u.members.map { |m| { source: m.source&.full_path, type: m.source_type, access: m.access_level } } }
end
puts "SWIRL_JSON" + { users: users, require_two_factor: Gitlab::CurrentSettings.require_two_factor_authentication }.to_json
'''


def run(*command, timeout=300, stdin=None):
    kw = {"capture_output": True, "text": True, "timeout": timeout}
    if stdin is not None:
        kw["input"] = stdin
    else:
        kw["stdin"] = subprocess.DEVNULL
    result = subprocess.run(command, **kw)
    if result.returncode:
        raise RuntimeError((result.stderr.strip() or result.stdout.strip()).splitlines()[-1] if (result.stderr + result.stdout).strip()
                           else f"{command[0]} failed")
    return result.stdout


def kubectl_json(*args):
    return json.loads(run("kubectl", REQUEST_TIMEOUT, *args, "-o", "json", timeout=60))


def parse_sections(text):
    """Split kcadm output into (marker, argument, json) sections."""
    sections, marker, argument, buffer = [], None, None, []
    for line in text.splitlines():
        if line.startswith("##"):
            if marker:
                sections.append((marker, argument, "\n".join(buffer)))
            parts = line[2:].split(" ", 1)
            marker, argument, buffer = parts[0], parts[1] if len(parts) > 1 else None, []
        else:
            buffer.append(line)
    if marker:
        sections.append((marker, argument, "\n".join(buffer)))
    return sections


def loads(text, default):
    try:
        return json.loads(text) if text.strip() else default
    except ValueError:
        return default


def iso(milliseconds):
    return datetime.fromtimestamp(milliseconds / 1000, timezone.utc).isoformat(timespec="minutes") if milliseconds else ""


def first_event_time(body):
    events = loads(body, [])
    return iso(events[0]["time"]) if events else ""


def flag_keycloak_identities(identities, realms, now):
    """Administrators, access summaries and inactivity, judged only where the realm's login history reaches back far enough."""
    for identity in identities:
        identity["admin"] = bool(ADMIN_ROLES & set(identity["roles"])) or any(
            g.strip("/") in ADMIN_GROUPS for g in identity["groups"])
        identity["access"] = ", ".join(identity["groups"] + identity["roles"]) or "sign-in only"
        coverage = realms[identity["scope"]]
        oldest = coverage.get("oldest_login_event")
        covered = oldest and datetime.fromisoformat(oldest) <= now - timedelta(days=INACTIVE_DAYS)
        identity["inactive"] = (not identity["last_activity"] and bool(covered)) or bool(
            identity["last_activity"] and datetime.fromisoformat(identity["last_activity"]) < now - timedelta(days=INACTIVE_DAYS))


def _build_keycloak_user(realm, argument, body, users_by_id):
    source = users_by_id.get(argument, {"id": argument})
    attrs = source.get("attributes") or {}
    terms_raw = (attrs.get("terms_and_conditions") or [""])[0]
    try:
        charter_accepted_at = iso(int(terms_raw) * 1000) if terms_raw else ""
    except (TypeError, ValueError):
        charter_accepted_at = ""
    charter_version = (attrs.get("it_charter_version") or [""])[0]
    required_actions = source.get("requiredActions") or []
    charter_pending = realm != "master" and (not charter_accepted_at or "TERMS_AND_CONDITIONS" in required_actions)
    return {
        "system": "Keycloak", "scope": realm, "identity": source.get("username", argument),
        "email": source.get("email", ""), "active": bool(source.get("enabled", True)),
        "created": iso(source.get("createdTimestamp")), "groups": [g.get("path", g.get("name")) for g in loads(body, [])],
        "roles": [], "last_activity": "", "federated": bool(source.get("federationLink")),
        "charter_accepted_at": charter_accepted_at, "charter_version": charter_version, "charter_pending": charter_pending,
    }


def _apply_keycloak_section(marker, argument, body, state):
    if marker == "REALM":
        config = loads(body, {})
        state["realm"] = argument
        state["realms"][argument] = {"events_stored": bool(config.get("eventsEnabled")), "event_days": config.get("eventsExpiration", 0) // 86400}
    elif marker == "OLDEST":
        state["realms"][state["realm"]]["oldest_login_event"] = first_event_time(body)
    elif marker == "USERS":
        state["users_by_id"] = {u["id"]: u for u in loads(body, [])}
    elif marker == "USER":
        state["user"] = _build_keycloak_user(state["realm"], argument, body, state["users_by_id"])
        state["identities"].append(state["user"])
    elif marker == "ROLES":
        state["user"]["roles"] = sorted(r["name"] for r in loads(body, [])
                                        if r["name"] not in IGNORED_ROLES and not r["name"].startswith("default-roles-"))
    elif marker == "LOGIN":
        state["user"]["last_activity"] = first_event_time(body)


def keycloak(now):
    output = run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "exec", "-i", "deploy/keycloak", "--", "sh", "-s",
                 stdin=KEYCLOAK_SCRIPT, timeout=900)
    state = {"realms": {}, "identities": [], "realm": None, "user": None, "users_by_id": {}}
    for marker, argument, body in parse_sections(output):
        _apply_keycloak_section(marker, argument, body, state)
    flag_keycloak_identities(state["identities"], state["realms"], now)
    return state["realms"], state["identities"]


def gitlab(now):
    output = run("kubectl", RAILS_REQUEST_TIMEOUT, "-n", "infra", "exec", "deploy/gitlab", "--", "gitlab-rails", "runner",
                 GITLAB_SCRIPT, timeout=900)
    line = next(line for line in output.splitlines() if line.startswith("SWIRL_JSON"))
    data = json.loads(line.removeprefix("SWIRL_JSON"))
    identities = []
    for user in data["users"]:
        memberships = [f"{m['source']} ({ACCESS_LEVELS.get(m['access'], m['access'])})" for m in user["memberships"] if m["source"]]
        last = user.get("last_activity_on") or (user.get("last_sign_in_at") or "")[:10]
        identities.append({
            "system": "GitLab", "scope": "instance", "identity": user["username"], "email": user.get("email", ""),
            "active": user["state"] == "active", "created": (user.get("created_at") or "")[:16], "admin": user["admin"],
            "groups": memberships, "roles": ["administrator"] if user["admin"] else [], "last_activity": last,
            "two_factor": user["two_factor"], "federated": bool(user["identities"]),
            "access": ", ".join((["administrator"] if user["admin"] else []) + memberships) or "no memberships",
            "inactive": bool(last) and datetime.fromisoformat(last).replace(tzinfo=timezone.utc) < now - timedelta(days=INACTIVE_DAYS)})
    return data["require_two_factor"], identities


def kubernetes():
    identities = []
    bindings = kubectl_json("get", "clusterrolebindings")["items"] + kubectl_json("get", "rolebindings", "-A")["items"]
    for binding in bindings:
        role = binding["roleRef"]["name"]
        if role not in ("cluster-admin", "admin", "edit"):
            continue
        scope = binding["metadata"].get("namespace") or "cluster"
        for subject in binding.get("subjects") or []:
            name = subject["name"]
            if subject["kind"] == "ServiceAccount":
                name = f"{subject.get('namespace', scope)}/{name}"
            system = name.startswith("system:") or subject.get("namespace") == "kube-system"
            identities.append({"system": "Kubernetes", "scope": scope, "identity": f"{subject['kind']} {name}", "email": "",
                               "active": True, "created": binding["metadata"].get("creationTimestamp", "")[:16],
                               "admin": role == "cluster-admin", "groups": [], "roles": [role],
                               "access": f"{role} via {binding['kind']} {binding['metadata']['name']}",
                               "last_activity": "", "inactive": False, "kubernetes_system": system})
    return identities


def argocd():
    rbac = kubectl_json("-n", "infra", "get", "configmap", "argocd-rbac-cm")["data"]
    settings = kubectl_json("-n", "infra", "get", "configmap", "argocd-cm")["data"]
    identities = []
    for line in rbac.get("policy.csv", "").splitlines():
        parts = [p.strip() for p in line.split(",")]
        if parts and parts[0] == "g" and len(parts) >= 3:
            identities.append({"system": ARGO_CD, "scope": "sso group", "identity": parts[1], "email": "", "active": True,
                               "created": "", "admin": parts[2] == "role:admin", "groups": [], "roles": [parts[2]],
                               "access": parts[2], "last_activity": "", "inactive": False})
    accounts = {key.split(".", 1)[1].split(".")[0] for key in settings if key.startswith("accounts.")}
    for account in sorted(accounts):
        identities.append({"system": ARGO_CD, "scope": "local account", "identity": account, "email": "",
                           "active": settings.get(f"accounts.{account}.enabled", "true") != "false", "created": "",
                           "admin": False, "groups": [], "roles": [settings.get(f"accounts.{account}", "")],
                           "access": settings.get(f"accounts.{account}", ""), "last_activity": "", "inactive": False})
    default = rbac.get("policy.default", "")
    return identities, settings.get("admin.enabled", "true") != "false", default


@contextmanager
def port_forward(target, port, namespace="infra", timeout=30):
    """A local URL to a Service for the duration of the block (Grafana's image has no shell to exec into)."""
    process = subprocess.Popen(["kubectl", "-n", namespace, "port-forward", "--address", "127.0.0.1", target, f":{port}"],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        ready, _, _ = select.select([process.stdout], [], [], timeout)
        match = re.search(r"Forwarding from 127\.0\.0\.1:(\d+) ", process.stdout.readline() if ready else "")
        if not match:
            raise RuntimeError(f"kubectl port-forward {target} did not start")
        yield f"http://127.0.0.1:{match.group(1)}"
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        if process.stdout:
            process.stdout.close()
        if process.stderr:
            process.stderr.close()


def grafana_read(get, path):
    status, body = get(path)
    if status != 200:
        raise RuntimeError(f"Grafana answered {status} to {path.split('?')[0]}")
    return body


def grafana_seen(user):
    """(date, datetime) the account was last seen."""
    seen = (user.get("lastSeenAt") or "")[:10]
    # Grafana reports an account never seen as seen in 2013 or later than its age; keep real dates only.
    try:
        seen_on = datetime.fromisoformat(seen).replace(tzinfo=timezone.utc) if seen else None
    except ValueError:
        seen_on = None
    if seen_on and seen_on.year < 2020:
        seen, seen_on = "", None
    return seen, seen_on


def grafana(now, session=grafana_session.session, forward=port_forward):
    """Grafana's accounts with their organization role and server-administrator flag, from its admin API."""
    secret = kubectl_json("-n", "infra", "get", "secret", "grafana-admin-secret")
    password = base64.b64decode(secret["data"]["GF_SECURITY_ADMIN_PASSWORD"]).decode()
    with forward("svc/grafana", 3000) as base, session(base, password) as get:
        users = grafana_read(get, "/api/users/search?perpage=1000&page=1")["users"]
        roles = {u["userId"]: u["role"] for u in grafana_read(get, "/api/org/users")}
    identities = []
    for user in users:
        seen, seen_on = grafana_seen(user)
        role = roles.get(user["id"], "none")
        labels = user.get("authLabels") or []
        server_admin = bool(user.get("isAdmin"))
        local = not labels
        identities.append({
            "system": "Grafana", "scope": "organization", "identity": user["login"], "email": user.get("email", ""),
            "active": not user.get("isDisabled"), "created": "", "admin": server_admin or role == "Admin", "groups": [],
            "roles": [role] + (["server administrator"] if server_admin else []),
            "access": role + (", server administrator" if server_admin else "") + (", local account" if local else ""),
            "last_activity": seen, "grafana_local": local and user["login"] != "admin",
            "inactive": bool(seen_on) and seen_on < now - timedelta(days=INACTIVE_DAYS)})
    return identities


def _keycloak_charter_finding(item, review, label):
    if not (item["system"] == "Keycloak" and item["scope"] != "master" and item["active"]):
        return None
    if item.get("charter_pending"):
        return f"{label} has not accepted the IT charter; require TERMS_AND_CONDITIONS at next sign-in."
    if review.get("it_charter_version") and item.get("charter_version") != review["it_charter_version"]:
        return (
            f"{label} accepted IT charter version {item.get('charter_version') or 'unversioned'} "
            f"instead of current {review['it_charter_version']}."
        )
    return None


def identity_findings(item, review):
    label = f"{item['system']} {item['scope']}: {item['identity']}"
    admin_suffix = ("", " (administrator)")[bool(item["admin"])]
    charter_msg = _keycloak_charter_finding(item, review, label)
    rules = (
        (not item["active"] and bool(item["groups"] or item["roles"]), f"{label} is disabled or blocked but keeps {item['access']}; remove the memberships."),
        (bool(item["inactive"]), f"{label} has no recorded activity in {INACTIVE_DAYS} days; confirm it is still needed."),
        (item["system"] == "GitLab" and item["active"] and not item.get("two_factor") and not review["gitlab_requires_2fa"],
         f"{label} has no two-factor authentication and GitLab does not require it{admin_suffix}."),
        (item["system"] == "Grafana" and bool(item.get("grafana_local")) and item["active"],
         f"{label} is a local Grafana account outside single sign-on; remove it or move the person to SSO."),
        (item["system"] == "Kubernetes" and item["admin"] and not item.get("kubernetes_system"),
         f"{label} holds cluster-admin; narrow it to the permissions it needs."),
        (bool(charter_msg), charter_msg or ""),
    )
    return [msg for hit, msg in rules if hit]


def findings(review):
    found = []
    for item in review["identities"]:
        found += identity_findings(item, review)
    if review["argocd_admin_enabled"]:
        found.append("Argo CD's local admin account is enabled; disable it once SSO administration is verified.")
    for role in review.get("vault_roles", []):
        if role["mount"] == "oidc" and role["admits"] == "any account of the realm" and role["policies"]:
            found.append(f"Vault OIDC role {role['role']} grants {', '.join(role['policies'])} to any account of the realm;"
                         " bind it to a group.")
    for realm, coverage in review["keycloak_realms"].items():
        if not coverage.get("events_stored"):
            found.append(f"Keycloak realm {realm} does not store login events, so inactivity cannot be checked.")
    return found


def rows(review):
    return [{"system": i["system"], "scope": i["scope"], "identity": i["identity"], "email": i["email"],
             "status": "active" if i["active"] else "disabled", "administrator": "yes" if i["admin"] else "",
             "access": i["access"], "last_activity": i["last_activity"] or "not recorded", "decision": "", "reviewer": ""}
            for i in review["identities"]]


def md_cell(value):
    return _cv_md_cell(value, escape_backslashes=False, pipe_replacement="/")


def render_markdown(review):
    lines = ["# Access review", "", f"Generated {review['generated_at']} UTC. Mark each identity **Keep** or **Revoke**,"
             " apply the revocations, then sign below.", "", "## Findings", ""]
    lines += [f"- [ ] {f}" for f in review["findings"]] or ["- None."]
    coverage = [f"{realm}: since {c.get('oldest_login_event') or 'no login recorded yet'} ({c['event_days']}-day retention)"
                for realm, c in review["keycloak_realms"].items()]
    lines += ["", "Keycloak login history: " + "; ".join(coverage) + ".", "", "## Identities", "",
              "| System | Scope | Identity | Status | Admin | Access | Last activity | Keep / Revoke |", "|---|---|---|---|---|---|---|---|"]
    for row in rows(review):
        lines.append(f"| {md_cell(row['system'])} | {md_cell(row['scope'])} | {md_cell(row['identity'])} | {md_cell(row['status'])} | {md_cell(row['administrator'])} | "
                     f"{md_cell(row['access'])} | {md_cell(row['last_activity'])} | |")
    lines += ["", "## Local administrator accounts", "",
              "These accounts sit outside single sign-on for break-glass use; their passwords are in Vault and rotated with"
              " `scripts/rotate-local-admin-passwords.sh`. Confirm who can read them.", ""]
    lines += [f"- {service}: {account}" for service, account in LOCAL_ADMINS]
    lines += ["", "## Vault sign-in roles", "", "| Method | Role | Admits | Policies | Keep / Revoke |", "|---|---|---|---|---|"]
    lines += [f"| {md_cell(r['mount'])} | {md_cell(r['role'])} | {md_cell(r['admits'])} | {md_cell(', '.join(r['policies']) or 'none')} | |" for r in review.get("vault_roles", [])] \
        or ["| | Not collected | | | |"]
    kc_staff = [i for i in review["identities"] if i["system"] == "Keycloak" and i["scope"] != "master" and i["active"]]
    if kc_staff:
        lines += ["", "## IT charter acceptance", ""]
        if review.get("it_charter_version"):
            lines += [f"Current IT charter version: `{review['it_charter_version']}`.", ""]
        lines += ["| Realm | Identity | Status | Version | Accepted at (UTC) |", "|---|---|---|---|---|"]
        for item in kc_staff:
            pending = bool(item.get("charter_pending"))
            if not pending and review.get("it_charter_version") and item.get("charter_version") != review["it_charter_version"]:
                status = "outdated"
            else:
                status = "not accepted" if pending else "accepted"
            lines.append(
                f"| {md_cell(item['scope'])} | {md_cell(item['identity'])} | {md_cell(status)} | "
                f"{md_cell(item.get('charter_version') or '—')} | {md_cell(item.get('charter_accepted_at') or '—')} |"
            )
    lines += ["", f"Argo CD default role for signed-in users: `{review['argocd_default_role'] or 'none'}`.", "",
              "## Sign-off", "", "Reviewer: ____________________  Date: ____________  Signature: ____________________", ""]
    return "\n".join(lines)


# Runs inside the Vault pod with the bootstrap token on standard input: every
# role of the oidc and kubernetes auth mounts, as JSON lines.
VAULT_ROLES = r'''
IFS= read -r token
export VAULT_TOKEN="$token" VAULT_ADDR=http://127.0.0.1:8200
unset token
for mount in oidc kubernetes; do
  for role in $(vault list -format=json "auth/$mount/role" 2>/dev/null | tr -d '[]",' ); do
    printf '##ROLE %s %s\n' "$mount" "$role"
    vault read -format=json "auth/$mount/role/$role" 2>/dev/null || echo '{}'
  done
done
'''


def vault_roles():
    """[{mount, role, admits, policies}] for Vault's OIDC and Kubernetes sign-in roles."""
    token = subprocess.run(["sudo", "-n", "cat", "/var/lib/swirl-cloud/vault-bootstrap-token"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=30)
    if token.returncode or not token.stdout.strip():
        raise RuntimeError("the Vault bootstrap token cannot be read with passwordless sudo")
    pod = run("bash", "-c", 'source "$1"; vault_runtime_pod', "vault-roles",
              str(Path(__file__).resolve().parent / "lib/vault-access.sh")).strip()
    output = run("kubectl", LONG_REQUEST_TIMEOUT, "-n", "infra", "exec", "-i", pod, "-c", "vault", "--", "sh", "-c", VAULT_ROLES,
                 stdin=token.stdout.strip() + "\n")
    roles = []
    for marker, argument, body in parse_sections(output):
        if marker != "ROLE":
            continue
        mount, _, name = argument.partition(" ")
        data = loads(body, {}).get("data", {})
        if mount == "oidc":
            admits = ", ".join(f"{claim}={value}" for claim, value in (data.get("bound_claims") or {}).items()) or "any account of the realm"
        else:
            admits = ", ".join(f"{namespace}/{account}" for namespace in data.get("bound_service_account_namespaces") or []
                               for account in data.get("bound_service_account_names") or [])
        roles.append({"mount": mount, "role": name, "admits": admits,
                      "policies": sorted(set(data.get("token_policies") or data.get("policies") or []))})
    return roles


def active_grants():
    script = ES_CURL + ('es_curl -sS -H "Content-Type: application/json" --data-binary @- '
              '"localhost:9200/access-grants/_search?ignore_unavailable=true"')
    body = json.dumps({"size": 1000, "query": {"term": {"state": "active"}}})
    response = json.loads(run("kubectl", LONG_REQUEST_TIMEOUT, "-n", "infra", "exec", "-i", "deploy/elasticsearch", "--",
                              "sh", "-c", script, stdin=body))
    return [hit["_source"] for hit in response.get("hits", {}).get("hits", [])]


def write_private(path, content):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(content)


def collect_identities(review, now):
    for name, collect in (("Keycloak", lambda: keycloak(now)), ("GitLab", lambda: gitlab(now)),
                          ("Kubernetes", lambda: (None, kubernetes())), (ARGO_CD, argocd),
                          ("Grafana", lambda: (None, grafana(now)))):
        try:
            result = collect()
        except (RuntimeError, OSError, ValueError, KeyError, StopIteration, subprocess.SubprocessError) as error:
            review["errors"].append(f"{name}: {error}")
            continue
        if name == "Keycloak":
            review["keycloak_realms"], identities = result
        elif name == "GitLab":
            review["gitlab_requires_2fa"], identities = result
        elif name == ARGO_CD:
            identities, review["argocd_admin_enabled"], review["argocd_default_role"] = result
        else:
            identities = result[1]
        review["identities"] += identities


def print_review(review, output_format, markdown, table):
    if output_format == "json":
        print(json.dumps(review, indent=2))
    elif output_format == "markdown":
        print(markdown)
    elif output_format == "csv":
        print(table.getvalue(), end="")
    else:
        counts = {}
        for item in review["identities"]:
            counts[item["system"]] = counts.get(item["system"], 0) + 1
        print(f"Access review - {review['generated_at']} UTC")
        print("Identities: " + ", ".join(f"{system} {count}" for system, count in counts.items()))
        print(f"Administrators: {sum(i['admin'] for i in review['identities'])}")
        print("Findings:" if review["findings"] else "Findings: none")
        for finding in review["findings"]:
            print(f"  - {finding}")


def open_tickets(access_sheets, group_sheets, stamp, review):
    """A Zammad ticket per access group for its owner (config/access-owners.yaml)."""
    requests, skipped = access_sheets.ticket_requests(group_sheets, access_sheets.owners(), stamp)
    try:
        output = run("kubectl", RAILS_REQUEST_TIMEOUT, "-n", "corp", "exec", "-i", "deploy/zammad", "-c", "railsserver", "--",
                     "sh", "/zammad-config/run.sh", "bundle", "exec", "rails", "r", access_sheets.ZAMMAD_TICKETS,
                     stdin=json.dumps(requests), timeout=900) if requests else ""
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        review["errors"].append(f"Zammad tickets: {error}")
    else:
        for line in output.splitlines():
            if line.startswith("SWIRL_TICKET "):
                _, group, number = line.split(" ", 2)
                print(f"  ticket {number} for {group}", file=sys.stderr)
            elif line.startswith("SWIRL_SKIPPED "):
                skipped.append(line.removeprefix("SWIRL_SKIPPED "))
    for reason in skipped:
        print(f"  no ticket for {reason}", file=sys.stderr)


def _write_group_sheets(args, review, stamp, access_sheets, realm, grants):
    group_sheets = access_sheets.sheets(review, grants, realm)
    out_root = args.output_dir.resolve()
    for group, sheet in group_sheets.items():
        safe_group = _SAFE_GROUP_RE.sub("_", str(group)).strip("._") or "group"
        target = (args.output_dir / f"access-review-{stamp}-{safe_group}.md").resolve()
        if not target.is_relative_to(out_root):
            raise RuntimeError(f"Unsafe group sheet filename for {group!r}")
        write_private(target, sheet)
    print(f"Group sheets for their owners: {args.output_dir}/access-review-{stamp}-<group>.md", file=sys.stderr)
    if args.tickets:
        open_tickets(access_sheets, group_sheets, stamp, review)


def write_sheets(args, review, markdown, table, now):
    if args.output_dir.is_symlink():
        raise SystemExit(f"Refusing to write access review sheets through symlinked directory: {args.output_dir}")
    args.output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    for suffix, content in (("md", markdown), ("csv", table.getvalue()), ("json", json.dumps(review, indent=2))):
        write_private(args.output_dir / f"access-review-{stamp}.{suffix}", content)
    print(f"Review sheets: {args.output_dir}/access-review-{stamp}.{{md,csv,json}}", file=sys.stderr)
    import access_sheets
    try:
        realm = kubectl_json("-n", "infra", "get", "configmap", "swirl-cloud-identity")["data"]["KEYCLOAK_REALM"]
        grants = active_grants()
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        review["errors"].append(f"Group sheets: {error}")
    else:
        _write_group_sheets(args, review, stamp, access_sheets, realm, grants)
    # Complete sheets written for signing count as the quarter's review (control calendar).
    if not review["errors"]:
        record_duty("access-review", f"sheets access-review-{stamp}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--format", choices=("text", "markdown", "json", "csv"), default="text")
    parser.add_argument("--output-dir", type=Path, help="also write Markdown, CSV and JSON files (mode 0600) here")
    parser.add_argument("--tickets", action="store_true",
                        help="with --output-dir: open a Zammad ticket per access group for its owner (config/access-owners.yaml)")
    args = parser.parse_args()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    review = {"generated_at": now.isoformat(timespec="minutes"), "identities": [], "errors": []}
    print("Collecting identities (GitLab takes about a minute)...", file=sys.stderr)
    review["keycloak_realms"] = {}
    collect_identities(review, now)
    try:
        review["vault_roles"] = vault_roles()
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
        review["vault_roles"] = []
        review["errors"].append(f"Vault roles: {error}")
    review.setdefault("gitlab_requires_2fa", True)
    review.setdefault("argocd_admin_enabled", False)
    review.setdefault("argocd_default_role", "")
    review["findings"] = findings(review) + [f"Not collected: {e}" for e in review["errors"]]
    markdown = render_markdown(review)
    review_rows = rows(review)
    table = io.StringIO()
    writer = csv.DictWriter(table, fieldnames=list(review_rows[0]) if review_rows else ["system"])
    writer.writeheader()
    writer.writerows({k: spreadsheet_safe(v) for k, v in row.items()} for row in review_rows)
    print_review(review, args.format, markdown, table)
    if args.output_dir:
        write_sheets(args, review, markdown, table, now)
    return 0


def record_duty(duty, note):
    import duties
    try:
        duties.record(duty, note)
    except (RuntimeError, ValueError) as error:
        print(f"[WARN] Not recorded in the control calendar: {error}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
