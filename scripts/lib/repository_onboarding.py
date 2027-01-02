"""Generic, resumable application onboarding from repository-owned declarations."""

from contextlib import contextmanager
import base64
import fcntl
from fnmatch import fnmatchcase
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlparse, urlencode
import uuid

import yaml

from onboarding_services import Services

CONTRACT = "infra/onboarding.json"
SETTINGS = "infra/onboarding-values.json"
PLACEHOLDER = re.compile(r"\{\{([A-Z][A-Z0-9_]*)\}\}")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_PG_ROLE_RE = re.compile(r"[a-z_][a-z0-9_]{0,62}")
_INPUT_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_PIPELINE_VAR_RE = re.compile(r"[A-Z][A-Z0-9_]*")
_SENSITIVE_VAR_RE = re.compile(r"TOKEN|PASSWORD|SECRET|CREDENTIAL|PRIVATE_KEY")
_PUBLIC_DOMAIN_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}")
RBAC = "rbac.authorization.k8s.io"
BOOTSTRAP_OWNER = "swirl-cloud.io/onboarding-application"
# Version 1 bootstrap (applied with the operator's credentials) may only add to
# the shared apps namespace: no infra, where vault-backend reads every platform
# credential and a RoleBinding would reach them.
BOOTSTRAP_API = {"Namespace": "v1", "Role": f"{RBAC}/v1", "RoleBinding": f"{RBAC}/v1",
                 "ExternalSecret": "external-secrets.io/v1"}
READ = {"get", "list", "watch"}
# What an application's own Role may grant in apps, which version-1 applications
# share: reading configuration, finding its peers, recording events and electing
# a leader. Secrets, workloads, RBAC, exec, port-forward and tokens stay with the platform.
BOOTSTRAP_RULES = {("", "configmaps"): READ, ("", "pods"): READ, ("", "services"): READ, ("", "endpoints"): READ,
                   ("discovery.k8s.io", "endpointslices"): READ, ("apps", "deployments"): READ, ("apps", "statefulsets"): READ,
                   ("", "events"): {"create", "patch"}, ("events.k8s.io", "events"): {"create", "patch"},
                   ("coordination.k8s.io", "leases"): READ | {"create", "update", "patch"}}


class OnboardingError(Exception):
    pass


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def expand(value, context):
    if isinstance(value, str):
        def substitute(match):
            if match[1] not in context:
                raise OnboardingError(f"Undeclared onboarding value: {match[1]}")
            return str(context[match[1]])
        return PLACEHOLDER.sub(substitute, value)
    if isinstance(value, list):
        return [expand(item, context) for item in value]
    if isinstance(value, dict):
        return {key: expand(item, context) for key, item in value.items()}
    return value


def local_path(root, name, *, existing=True):
    if not isinstance(name, str) or not name or "\\" in name:
        raise OnboardingError("Onboarding paths must be repository-local file names")
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or ".git" in path.parts:
        raise OnboardingError(f"Path leaves the repository: {name}")
    target = root / path
    current = root
    for part in path.parts:
        current /= part
        if current.is_symlink():
            raise OnboardingError(f"Symlinks are not permitted in onboarding paths: {name}")
    if existing and not target.is_file():
        raise OnboardingError(f"Required onboarding file is missing: {name}")
    return target


def load_json(path):
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise OnboardingError(f"Cannot read valid JSON from {path.name}") from error
    if not isinstance(value, dict):
        raise OnboardingError(f"{path.name} must contain a JSON object")
    return value


def check_version(contract):
    allowed = {"version", "application", "inputs", "files", "replacements", "registry",
               "vault", "keycloak", "dns", "bootstrap", "postgres", "pipeline", "readiness", "deployment", "alerts"}
    if contract.get("version") not in (1, 2) or set(contract) - allowed:
        raise OnboardingError("Unsupported onboarding contract version or fields")
    from environment_onboarding import check_alerts_path, validate_declaration
    if contract["version"] == 2:
        if "alerts" in contract:
            raise OnboardingError('Version 2 declares "alerts" under "deployment"')
        validate_declaration(contract)
    elif "deployment" in contract:
        raise OnboardingError("Multiple deployment environments require contract version 2")
    else:
        check_alerts_path(contract.get("alerts"))


def check_postgres(contract):
    postgres = contract.get("postgres")
    if postgres is not None:
        # The application creates its own database and role; it asks only for a
        # login that may do so (scripts/provision-postgres-login.py).
        if contract["version"] != 1:
            raise OnboardingError("postgres is for version 1; each version-2 environment gets its own login from configure-application-data.py")
        roles = postgres.get("adoptRoles", []) if isinstance(postgres, dict) else None
        if (not isinstance(postgres, dict) or set(postgres) - {"adoptRoles"} or not isinstance(roles, list)
                or not all(isinstance(role, str) and _PG_ROLE_RE.fullmatch(role) for role in roles)):
            raise OnboardingError("postgres may only list adoptRoles, the application's existing PostgreSQL roles")


def check_files(root, contract):
    app_path = contract.get("application")
    if app_path not in ("infra/argocd/application.yaml", "argocd/application.yaml"):
        raise OnboardingError("Declare one supported Argo CD Application path")
    local_path(root, app_path)
    files = contract.get("files")
    if (not isinstance(files, list) or not files or any(not isinstance(name, str) for name in files)
            or len(set(files)) != len(files)):
        raise OnboardingError("Declare a nonempty, unique list of public configuration files")
    for name in files:
        local_path(root, name)
        if name in (CONTRACT, SETTINGS) or name.endswith((".pem", ".key", ".env")):
            raise OnboardingError("Contract, settings and credential files cannot be replacement targets")


def check_inputs(contract):
    inputs = contract.get("inputs", [])
    if not isinstance(inputs, list):
        raise OnboardingError("inputs must be a list")
    names = set()
    for item in inputs:
        if (not isinstance(item, dict) or not isinstance(item.get("name"), str)
                or not _INPUT_NAME_RE.fullmatch(item["name"])
                or item["name"] in names or item.get("type", "string") not in {"string", "subdomain", "cidrs"}
                or not isinstance(item.get("label", item["name"]), str)
                or any(type(item.get(flag, False)) is not bool for flag in ("secret", "required"))):
            raise OnboardingError("Invalid or duplicate onboarding input")
        names.add(item["name"])
        if item.get("secret") and item.get("default", ""):
            raise OnboardingError("Secret inputs cannot have committed default values")


def check_replacements(contract):
    sources = set()
    if not isinstance(contract.get("replacements", []), list):
        raise OnboardingError("replacements must be a list")
    for binding in contract.get("replacements", []):
        if (not isinstance(binding, dict) or set(binding) != {"from", "to"}
                or not isinstance(binding["from"], str) or not binding["from"]
                or not isinstance(binding["to"], str) or binding["from"] in sources):
            raise OnboardingError("Invalid or duplicate public configuration replacement")
        sources.add(binding["from"])


def check_pipeline(contract):
    pipeline = contract.get("pipeline", {})
    if not isinstance(pipeline, dict):
        raise OnboardingError("pipeline must be an object")
    jobs = pipeline.get("jobs")
    variables = pipeline.get("variables", {})
    if (not isinstance(jobs, list) or not jobs or any(not isinstance(job, str) or not job for job in jobs)
            or len(set(jobs)) != len(jobs) or not isinstance(variables, dict)
            or variables.get("APP_ONBOARDING") != "true"):
        raise OnboardingError("Declare automatic onboarding pipeline variables and required delivery jobs")
    for key, value in variables.items():
        if (not _PIPELINE_VAR_RE.fullmatch(key) or not isinstance(value, str)
                or _SENSITIVE_VAR_RE.search(key)):
            raise OnboardingError("Pipeline variables must contain public configuration only")
    if set(variables) & {"ONBOARDING_EXPECTED_SHA", "ONBOARDING_RUN_ID"} or variables.get("SONAR_SCAN_ONLY") == "true":
        raise OnboardingError("Onboarding must run delivery with an orchestrator-owned expected revision")


def check_local_declarations(root, contract):
    """The bootstrap and Keycloak files the contract names exist in the repository."""
    if not isinstance(contract.get("bootstrap", []), list):
        raise OnboardingError("bootstrap must be a list")
    for name in contract.get("bootstrap", []):
        local_path(root, name)
    keycloak = contract.get("keycloak")
    if keycloak:
        local_path(root, keycloak.get("file") if isinstance(keycloak, dict) else None)


def check_platform_declarations(contract):
    """What the platform provides the application: readiness checks, registry, Vault and DNS."""
    if not isinstance(contract.get("readiness"), dict):
        raise OnboardingError("readiness must be an object")
    deployments = contract.get("readiness", {}).get("deployments", [])
    if not isinstance(deployments, list) or not deployments or any(not isinstance(name, str) or not LABEL.fullmatch(name) for name in deployments):
        raise OnboardingError("Declare the application Deployments to verify")
    if not isinstance(contract.get("registry"), dict) or not isinstance(contract["registry"].get("path"), str):
        raise OnboardingError("Declare the application's registry credentials path")
    if (not isinstance(contract.get("vault", []), list)
            or any(not isinstance(item, dict) or not isinstance(item.get("path"), str) for item in contract.get("vault", []))):
        raise OnboardingError("vault must be a list of declarations")
    if (not isinstance(contract.get("dns"), dict) or not isinstance(contract["dns"].get("hosts"), list)
            or not contract["dns"]["hosts"] or any(not isinstance(host, str) for host in contract["dns"]["hosts"])):
        raise OnboardingError("Declare the application's DNS hosts")


def validate_contract(root):
    contract = load_json(local_path(root, CONTRACT))
    check_version(contract)
    check_postgres(contract)
    check_files(root, contract)
    check_inputs(contract)
    check_replacements(contract)
    check_pipeline(contract)
    check_local_declarations(root, contract)
    check_platform_declarations(contract)
    return contract


def public_context(runner, slug, project):
    domain = os.environ.get("PLATFORM_DOMAIN") or urlparse(runner.public_url).hostname.removeprefix("gitlab.")
    if not _PUBLIC_DOMAIN_RE.fullmatch(domain):
        raise OnboardingError("PLATFORM_DOMAIN must be a public DNS zone")
    internal = "http://gitlab." + runner.internal_zone
    return {
        "PUBLIC_DOMAIN": domain, "INTERNAL_DNS_ZONE": runner.internal_zone,
        "TLS_SECRET_NAME": os.environ.get("TLS_SECRET_NAME") or domain.replace(".", "-") + "-tls",
        "GITLAB_PROJECT_PATH": project["path_with_namespace"], "GITLAB_PROJECT_ID": str(project["id"]),
        "GITLAB_PUBLIC_URL": runner.public_url, "GITLAB_INTERNAL_URL": internal,
        "GITLAB_REPOSITORY_URL": internal + "/" + project["path_with_namespace"] + ".git",
        "REGISTRY_HOST": "registry." + domain,
        "REGISTRY_PUSH_HOST": "gitlab-registry." + runner.internal_zone + ":5050",
        "GITHUB_OWNER": slug.split("/")[0], "GITHUB_REPOSITORY": slug.split("/")[1],
        "DEFAULT_BRANCH": project["default_branch"], "KEYCLOAK_REALM": os.environ.get("KEYCLOAK_REALM", ""),
        "POD_CIDR": os.environ.get("K3S_CLUSTER_CIDR", "10.42.0.0/16"),
        "PLATFORM_SECURITY_PROJECT_PATH": os.environ.get("PLATFORM_SECURITY_PROJECT_PATH", ""),
        "SONAR_PROJECT_KEY": project["path_with_namespace"].replace("/", ":"),
    }


def input_value(name, item, secret, context, previous, supplied, interactive):
    """The input as supplied, else as typed when interactive, else its default (for public
    inputs, the value saved by an earlier run)."""
    default = expand(item.get("default", ""), context)
    if not secret:
        default = previous.get("context", {}).get(name, default)
    value = supplied.get(name)
    if value is None and interactive:
        label = item.get("label", name)
        if secret:
            value = getpass.getpass(f"{label} (leave empty to retain/skip): ")
        else:
            value = input(f"{label} [{default}]: ") or default
    if value is None:
        value = default
    return value


def check_input_value(name, item, value):
    if not isinstance(value, str) or "\x00" in value or len(value) > 16384:
        raise OnboardingError(f"Invalid input value: {name}")
    if not value and item.get("required", True):
        raise OnboardingError(f"Missing required input: {name}; supply a per-repository inputs file")
    kind = item.get("type", "string")
    if kind == "subdomain" and value and value != "@" and not LABEL.fullmatch(value):
        raise OnboardingError(f"{name} must be one DNS label, or @ for the zone apex")
    if kind == "cidrs" and value:
        try:
            for part in value.split(","):
                ipaddress.ip_network(part.strip(), strict=False)
        except ValueError as error:
            raise OnboardingError(f"{name} must contain comma-separated IP networks") from error


def collect_inputs(contract, base, previous, supplied, interactive):
    context, secrets = dict(base), {}
    definitions = {item["name"]: item for item in contract.get("inputs", [])}
    if set(supplied) - set(definitions):
        raise OnboardingError("Unknown per-repository input: " + ", ".join(sorted(set(supplied) - set(definitions))))
    for name, item in definitions.items():
        if name in base:
            raise OnboardingError(f"Application input cannot override platform context: {name}")
        secret = item.get("secret", False)
        value = input_value(name, item, secret, context, previous, supplied, interactive)
        check_input_value(name, item, value)
        (context, secrets)[bool(secret)][name] = value
        if name == "APP_SUBDOMAIN":
            context["APP_HOST"] = (value + "." + base["PUBLIC_DOMAIN"], base["PUBLIC_DOMAIN"])[value == "@"]
    if "APP_HOST" not in context:
        raise OnboardingError("Declare the public APP_SUBDOMAIN input")
    return context, secrets


def replacements(contract, context, previous):
    """{current text: new text} for the public files, and {declared text: new text} to save;
    the current text is what the previous run wrote, or the declared text on a first run."""
    substitutions, bindings = {}, {}
    for item in contract.get("replacements", []):
        original = item["from"]
        old = previous.get("bindings", {}).get(original, original)
        new = expand(item["to"], context)
        if old in substitutions and substitutions[old] != new:
            raise OnboardingError("Previous public settings produce ambiguous replacements; review the app's contract")
        substitutions[old] = new
        bindings[original] = new
    return substitutions, bindings


def replace_in_files(root, contract, substitutions):
    pattern = re.compile("|".join(re.escape(key) for key in sorted(substitutions, key=len, reverse=True))) if substitutions else None
    for name in contract["files"]:
        path = local_path(root, name)
        source = path.read_text()
        updated = pattern.sub(lambda match: substitutions[match[0]], source) if pattern else source
        if source != updated:
            path.write_text(updated)


def load_application(root, contract):
    """The repository's one Argo CD Application: a plain repository-local source deployed to apps."""
    app_path = local_path(root, contract["application"])
    documents = list(yaml.safe_load_all(app_path.read_text()))
    if len(documents) != 1 or not isinstance(documents[0], dict):
        raise OnboardingError("Declare exactly one Argo CD Application")
    app = documents[0]
    if app.get("apiVersion") != "argoproj.io/v1alpha1" or app.get("kind") != "Application":
        raise OnboardingError("Invalid Argo CD Application")
    spec = app.get("spec", {})
    source = spec.get("source", {})
    if not isinstance(source, dict) or set(source) - {"repoURL", "path", "targetRevision"}:
        raise OnboardingError("Version 1 requires a plain local Kustomize source or Helm chart using its defaults")
    if (spec.get("sources") or source.get("chart") or not source.get("path")
            or (contract.get("version", 1) == 1 and spec.get("destination", {}).get("server") != "https://kubernetes.default.svc")
            or spec.get("destination", {}).get("namespace") != "apps" or not spec.get("project")):
        raise OnboardingError("Onboarding requires one repository-local Application in the apps namespace")
    source_path = local_path(root, source["path"], existing=False)
    if not source_path.is_dir():
        raise OnboardingError("Argo CD source directory is missing")
    return app_path, app, spec, source


def render(root, contract, context, previous):
    substitutions, bindings = replacements(contract, context, previous)
    replace_in_files(root, contract, substitutions)
    app_path, app, spec, source = load_application(root, contract)
    old_revision = source.get("targetRevision", "HEAD")
    allowed_revisions = ["HEAD", context["DEFAULT_BRANCH"]]
    previous_branch = previous.get("context", {}).get("DEFAULT_BRANCH")
    if isinstance(previous_branch, str) and previous_branch:
        allowed_revisions.append(previous_branch)
    if old_revision not in allowed_revisions:
        raise OnboardingError("Onboarding release pipelines require the Application to follow the default branch")
    if not LABEL.fullmatch(app.get("metadata", {}).get("name", "")):
        raise OnboardingError("Invalid Application name")
    app["metadata"]["namespace"] = "infra"
    source["repoURL"] = context["GITLAB_REPOSITORY_URL"]
    source["targetRevision"] = context["DEFAULT_BRANCH"]
    if contract.get("version", 1) == 2:
        # This is a public template, never a fallback into the shared platform.
        spec["destination"] = {"name": "select-environment-in-ci", "namespace": "apps"}
        spec["project"] = "applications-unconfigured"
        policy = spec.setdefault("syncPolicy", {})
        policy["syncOptions"] = [item for item in policy.get("syncOptions", []) if not item.startswith("CreateNamespace=")]
    options = spec.setdefault("syncPolicy", {}).setdefault("syncOptions", [])
    if "FailOnSharedResource=true" not in options:
        options.append("FailOnSharedResource=true")
    app_path.write_text(yaml.safe_dump(app, sort_keys=False))
    settings = {"version": 1, "context": context, "bindings": bindings}
    local_path(root, SETTINGS, existing=False).write_text(json.dumps(settings, indent=2, sort_keys=True) + "\n")
    return app, settings


def atomic_json(path, value):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(value, stream, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


@contextmanager
def journal(project, cluster_uid):
    base = Path(os.environ.get("REPOSITORY_STATE_DIR") or str(Path.home() / ".local/state/swirl-cloud/repositories"))
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    if base.is_symlink() or base.stat().st_mode & 0o077:
        raise OnboardingError("REPOSITORY_STATE_DIR must be a private directory (mode 0700)")
    key = digest({"project": project["id"], "path": project["path_with_namespace"]})[:24]
    path = base / (key + ".json")
    lock_path = base / (key + ".lock")
    if path.is_symlink() or lock_path.is_symlink():
        raise OnboardingError("Onboarding state cannot be a symlink")
    with lock_path.open("a") as lock:
        os.chmod(lock_path, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise OnboardingError("This repository is already being configured by another local process") from error
        state = load_json(path) if path.exists() else {}
        identity = {"cluster_uid": cluster_uid, "project_id": project["id"], "project_path": project["path_with_namespace"]}
        if any(state.get(name, value) != value for name, value in identity.items()):
            raise OnboardingError("Saved onboarding state belongs to another cluster or project; choose another state directory")
        state.update(identity)
        yield state, lambda: atomic_json(path, state)


class Checkout:
    def __init__(self, url, branch, token):
        self.url, self.branch, self.token = url, branch, token

    def __enter__(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="swirl-cloud-repository-")
        directory = Path(self.temporary.name)
        self.root = directory / "checkout"
        helper = directory / "askpass"
        helper.write_text("#!/usr/bin/env python3\nimport os,sys\nprint('oauth2' if 'Username' in sys.argv[1] else os.environ['ONBOARDING_GIT_TOKEN'])\n")
        helper.chmod(0o700)
        self.environment = {key: value for key, value in os.environ.items() if key in ("PATH", "HOME", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR")}
        self.environment.update(GIT_TERMINAL_PROMPT="0", GIT_ASKPASS=str(helper), ONBOARDING_GIT_TOKEN=self.token,
                                GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")
        try:
            self.git("clone", "--quiet", "--single-branch", "--no-tags", "--branch", self.branch, "--", self.url, str(self.root), cwd=directory)
            self.sha = self.git("rev-parse", "HEAD")
            return self
        except BaseException:
            self.temporary.cleanup()
            raise

    def __exit__(self, *_args):
        self.environment.pop("ONBOARDING_GIT_TOKEN", None)
        self.temporary.cleanup()

    def git(self, *args, cwd=None):
        result = subprocess.run(["git", "-c", "credential.helper=", "-c", "core.hooksPath=/dev/null",
                                 "-c", "http.followRedirects=false", *args], cwd=cwd or self.root,
                                env=self.environment, stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=300)
        if result.returncode:
            raise OnboardingError("Git operation failed (" + args[0] + "); check repository access or concurrent branch changes")
        return result.stdout.strip()

    def remote_head(self):
        return self.git("ls-remote", "origin", "refs/heads/" + self.branch).split()[0]

    def release_head(self, pipeline):
        """Return only a source tip or the GitOps tip produced by this pipeline."""
        self.git("fetch", "--quiet", "origin", "refs/heads/" + self.branch)
        tip = self.git("rev-parse", "FETCH_HEAD")
        if tip == pipeline["sha"]:
            return tip
        message = self.git("show", "-s", "--format=%B", tip)
        if (re.findall(r"^Onboarding-Pipeline: (\d+)$", message, re.M) != [str(pipeline["id"])]
                or re.findall(r"^Onboarding-Source: ([0-9a-f]{40})$", message, re.M) != [pipeline["sha"]]):
            return None
        self.git("merge-base", "--is-ancestor", pipeline["sha"], tip)
        if pipeline["sha"] not in self.git("rev-list", "--first-parent", tip).splitlines():
            return None
        return tip

    def publish(self, paths):
        if self.remote_head() != self.sha:
            raise OnboardingError("The default branch changed during setup; rerun against its new revision")
        self.git("add", "--", *sorted(set(paths)))
        changed = self.git("diff", "--cached", "--name-only")
        if not changed:
            return self.sha
        self.git("diff", "--cached", "--check")
        self.git("-c", "user.name=Application onboarding", "-c", "user.email=onboarding@localhost",
                 "commit", "--quiet", "-m", "Configure application deployment settings [skip ci]")
        self.git("push", "--quiet", "origin", "HEAD:refs/heads/" + self.branch)
        self.sha = self.git("rev-parse", "HEAD")
        return self.sha


def all_jobs(api, project_id, pipeline_id):
    jobs = []
    for page in range(1, 51):
        batch = api.call("GET", f"projects/{project_id}/pipelines/{pipeline_id}/jobs?per_page=100&page={page}")
        jobs.extend(batch)
        if len(batch) < 100:
            return jobs
    raise OnboardingError("Pipeline job inventory is too large")


def delivery_status(jobs, required):
    latest = {}
    for job in jobs:
        if job.get("name") in required and job.get("id", 0) > latest.get(job["name"], {}).get("id", -1):
            latest[job["name"]] = job
    return {name: latest.get(name, {}).get("status", "missing") for name in required}


def destination_matches(destinations, destination):
    """Whether an AppProject destination admits the Application's, and whether one denies it."""
    matches, denied = False, False
    for item in destinations:
        server, namespace = item.get("server", ""), item.get("namespace", "")
        if not server and item.get("name") in ("in-cluster", "*"):
            server = destination["server"]
        if fnmatchcase(destination["server"], server.lstrip("!")) and fnmatchcase(destination["namespace"], namespace.lstrip("!")):
            if server.startswith("!") or namespace.startswith("!"):
                denied = True
            else:
                matches = True
    return matches, denied


def project_allows(project, app):
    spec = project.get("spec", {})
    source = app["spec"]["source"]["repoURL"]
    patterns = spec.get("sourceRepos", [])
    allowed_source = any(not item.startswith("!") and fnmatchcase(source, item) for item in patterns)
    denied_source = any(item.startswith("!") and fnmatchcase(source, item[1:]) for item in patterns)
    matches, denied = destination_matches(spec.get("destinations", []), app["spec"]["destination"])
    if not allowed_source or denied_source or not matches or denied:
        raise OnboardingError("The Argo CD AppProject does not permit this repository and apps destination")


def string_list(value):
    return isinstance(value, list) and bool(value) and all(isinstance(item, str) and item for item in value)


def check_role(role):
    rules = role.get("rules")
    if not isinstance(rules, list) or set(role) - {"apiVersion", "kind", "metadata", "rules"}:
        raise OnboardingError("A bootstrap Role must only list rules")
    for rule in rules:
        check_rule(rule)


def check_rule(rule):
    if not isinstance(rule, dict) or set(rule) - {"apiGroups", "resources", "verbs", "resourceNames"}:
        raise OnboardingError("Bootstrap Role rules may only name apiGroups, resources, verbs and resourceNames")
    groups, resources, verbs = rule.get("apiGroups"), rule.get("resources"), rule.get("verbs")
    if not (string_list(resources) and string_list(verbs) and isinstance(groups, list) and groups
            and all(isinstance(group, str) for group in groups)):
        raise OnboardingError("Bootstrap Role rules need explicit apiGroups, resources and verbs")
    if "resourceNames" in rule and not string_list(rule["resourceNames"]):
        raise OnboardingError("Bootstrap Role resourceNames must be a list of names")
    check_rule_grants(groups, resources, verbs)


def check_rule_grants(groups, resources, verbs):
    for group in groups:
        for resource in resources:
            allowed = BOOTSTRAP_RULES.get((group, resource), set())
            if not set(verbs) <= allowed:
                raise OnboardingError(f"A bootstrap Role may not grant {','.join(sorted(set(verbs) - allowed))} on "
                                      f"{resource}{'.' + group if group else ''}; ask the platform operator")


# The instance runner's job account: a version-1 pipeline may watch its own
# rollout through it, so it may be bound, to a Role that only reads.
CI_JOB = {"kind": "ServiceAccount", "name": "gitlab-ci-job", "namespace": "gitlab-runners"}


def _check_binding_subject(subject, roles, role_name):
    if subject == CI_JOB:
        if any(set(rule.get("verbs", [])) - READ for rule in roles[role_name].get("rules", [])):
            raise OnboardingError("The CI job account may only be bound to a Role that reads")
        return
    if (not isinstance(subject, dict) or subject.get("kind") != "ServiceAccount" or not isinstance(subject.get("name"), str)
            or not LABEL.match(subject["name"]) or subject.get("namespace", "apps") != "apps"
            or set(subject) - {"kind", "name", "namespace", "apiGroup"} or subject.get("apiGroup", "") != ""):
        raise OnboardingError("Bootstrap RoleBindings may only bind service accounts in apps (or the CI job account to a reading Role)")


def check_binding(binding, roles):
    if set(binding) - {"apiVersion", "kind", "metadata", "roleRef", "subjects"}:
        raise OnboardingError("A bootstrap RoleBinding must only name roleRef and subjects")
    ref = binding.get("roleRef")
    if not isinstance(ref, dict) or ref != {"apiGroup": RBAC, "kind": "Role", "name": ref.get("name")} or ref["name"] not in roles:
        raise OnboardingError("A bootstrap RoleBinding may only grant a Role declared in the same bootstrap files")
    subjects = binding.get("subjects")
    if not isinstance(subjects, list) or not subjects:
        raise OnboardingError("A bootstrap RoleBinding needs subjects")
    for subject in subjects:
        _check_binding_subject(subject, roles, ref["name"])


def check_external_secret(resource, application):
    """A bootstrap ExternalSecret reads only its own application's Vault keys
    (apps/<application>/...) through the platform store, never another's."""
    spec = resource.get("spec")
    prefix = f"apps/{application}/"
    def own(key):
        return isinstance(key, str) and key.startswith(prefix) and ".." not in key.split("/")
    store = spec.get("secretStoreRef") if isinstance(spec, dict) else None
    data = spec.get("data", []) if isinstance(spec, dict) else None
    data_from = spec.get("dataFrom", []) if isinstance(spec, dict) else None
    if (store != {"name": "vault-backend", "kind": "ClusterSecretStore"} or not isinstance(data, list) or not isinstance(data_from, list)
            or not all(isinstance(item, dict) and "sourceRef" not in item and own((item.get("remoteRef") or {}).get("key"))
                       for item in data)
            or not all(isinstance(item, dict) and set(item) == {"extract"} and own((item.get("extract") or {}).get("key"))
                       for item in data_from)):
        raise OnboardingError(f"A bootstrap ExternalSecret may only read {prefix}... through vault-backend")


def _check_bootstrap_namespace(resource, metadata):
    if resource["kind"] == "Namespace":
        if metadata != {"name": "apps"} or set(resource) - {"apiVersion", "kind", "metadata"}:
            raise OnboardingError("Application bootstrap can only create the apps namespace, unlabelled")
        return
    if metadata.setdefault("namespace", "apps") != "apps":
        if resource["kind"] == "ExternalSecret" and metadata["namespace"] == "infra":
            raise OnboardingError(f"Application bootstrap resources must stay in apps: ExternalSecret {metadata['name']} "
                                  "is in infra, and onboarding creates the Argo CD repository credential itself; "
                                  "remove that file from bootstrap")
        raise OnboardingError("Application bootstrap resources must stay in apps")


def check_bootstrap_resource(resource):
    """A supported kind and API version, a valid name, and apps as its namespace (or itself)."""
    if not isinstance(resource, dict) or resource.get("kind") not in BOOTSTRAP_API:
        raise OnboardingError("Bootstrap files may only contain Namespace, Role, RoleBinding and ExternalSecret resources")
    if resource.get("apiVersion") != BOOTSTRAP_API[resource["kind"]]:
        raise OnboardingError(f"A bootstrap {resource['kind']} must use {BOOTSTRAP_API[resource['kind']]}")
    metadata = resource.get("metadata")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("name"), str) or not LABEL.match(metadata["name"]):
        raise OnboardingError("Bootstrap resources need a valid metadata.name")
    _check_bootstrap_namespace(resource, metadata)


def bootstrap_resources(root, contract, application=None):
    """The version-1 bootstrap resources, refused unless each only adds to apps
    what an application needs: no other namespace, no secrets, workloads or RBAC
    beyond its own reading Role, and only its own application's Vault keys."""
    resources = []
    for name in contract.get("bootstrap", []):
        try:
            loaded = [item for item in yaml.safe_load_all(local_path(root, name).read_text()) if item]
        except yaml.YAMLError as error:
            raise OnboardingError(f"Bootstrap file {name} is not valid YAML") from error
        for resource in loaded:
            check_bootstrap_resource(resource)
            resources.append(resource)
    roles = {item["metadata"]["name"]: item for item in resources if item["kind"] == "Role"}
    validators = {
        "Role": check_role,
        "RoleBinding": lambda r: check_binding(r, roles),
        **({"ExternalSecret": lambda r: check_external_secret(r, application)} if application is not None else {}),
    }
    for resource in resources:
        fn = validators.get(resource["kind"])
        if fn is not None:
            fn(resource)
    return resources


def render_manifests(root, app):
    """The Application's manifests, rendered from its Kustomize directory or Helm chart."""
    source = root / app["spec"]["source"]["path"]
    if (source / "kustomization.yaml").is_file() or (source / "kustomization.yml").is_file():
        command = ["kubectl", "kustomize", str(source)]
    elif (source / "Chart.yaml").is_file():
        command = ["helm", "template", app["metadata"]["name"], str(source), "--namespace", "apps"]
    else:
        raise OnboardingError("Declare a repository-local Kustomize directory or Helm chart")
    result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise OnboardingError("Application manifests do not render; run its local deployment checks")
    return result.stdout


def require_security_project_path(base, contract):
    """The platform's helper-image project path, asked for when the contract uses it and
    the environment does not set it; it must be a GitLab project path."""
    if "{{PLATFORM_SECURITY_PROJECT_PATH}}" in json.dumps(contract) and not base["PLATFORM_SECURITY_PROJECT_PATH"]:
        if os.environ.get("REPOSITORY_NONINTERACTIVE") != "true":
            base["PLATFORM_SECURITY_PROJECT_PATH"] = input("Shared platform helper-image project path (group/project/security): ").strip()
        if not base["PLATFORM_SECURITY_PROJECT_PATH"]:
            raise OnboardingError("Set PLATFORM_SECURITY_PROJECT_PATH to the installed platform's helper-image path")
    if base["PLATFORM_SECURITY_PROJECT_PATH"] and not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+", base["PLATFORM_SECURITY_PROJECT_PATH"]):
        raise OnboardingError("PLATFORM_SECURITY_PROJECT_PATH must be a GitLab project/image path")


def saved_settings(root):
    """The settings an earlier run saved in the repository, empty on a first run."""
    settings_path = local_path(root, SETTINGS, existing=False)
    previous = load_json(settings_path) if settings_path.exists() else {}
    if previous and (previous.get("version") != 1 or not isinstance(previous.get("context"), dict)
                     or not isinstance(previous.get("bindings"), dict)
                     or any(not isinstance(value, str) or not value for value in previous["bindings"].values())):
        raise OnboardingError("Unsupported saved onboarding settings version")
    return previous


def served_hosts(root, contract, previous_context):
    """The hosts the application served before this run: from its saved settings, else
    from the Ingresses in its public Kubernetes files."""
    if previous_context:
        return expand(contract["dns"]["hosts"], previous_context)
    hosts = []
    for filename in contract["files"]:
        if filename.endswith((".yaml", ".yml")) and "/k8s/" in filename:
            for document in yaml.safe_load_all(local_path(root, filename).read_text()):
                if isinstance(document, dict) and document.get("kind") == "Ingress":
                    hosts.extend(rule.get("host") for rule in document.get("spec", {}).get("rules", []) if rule.get("host"))
    return hosts


def cloudflare_token():
    token = os.environ.get("CLOUDFLARE_API_TOKEN", "")
    if not token and os.environ.get("REPOSITORY_NONINTERACTIVE") != "true":
        token = getpass.getpass("Cloudflare token for application DNS (input hidden): ")
    if not token:
        raise OnboardingError("Set CLOUDFLARE_API_TOKEN to configure the declared DNS records")
    return token


class Onboarding:
    def __init__(self, runner):
        self.runner = runner
        self.api = runner.gitlab
        self.kubectl = runner.kubectl
        self.environments = None
        try:
            self.timeout = int(os.environ.get("ONBOARDING_TIMEOUT", "3600"))
        except ValueError:
            raise OnboardingError("ONBOARDING_TIMEOUT must be an integer number of seconds") from None
        if not 30 <= self.timeout <= 43200:
            raise OnboardingError("ONBOARDING_TIMEOUT must be between 30 and 43200 seconds")

    def supplied_inputs(self, slug):
        filename = os.environ.get("REPOSITORY_INPUTS_FILE")
        if not filename:
            return {}
        path = Path(filename)
        if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
            raise OnboardingError("REPOSITORY_INPUTS_FILE must be a private regular JSON file (mode 0600)")
        values = load_json(path).get(slug, {})
        if not isinstance(values, dict):
            raise OnboardingError("Per-repository inputs must be a JSON object keyed by owner/repository")
        return values

    def validate_local(self, checkout, contract, app):
        if self.environments:
            return self.environments.validate(checkout)
        root = checkout.root
        ci = local_path(root, ".gitlab-ci.yml").read_text()
        if not isinstance(yaml.load(ci, Loader=yaml.BaseLoader), dict):
            raise OnboardingError("Missing or invalid .gitlab-ci.yml")
        self.bootstrap_resources(root, contract, app["metadata"]["name"])
        self.check_apps_platform()
        project = self.kubectl("get", "appproject", app["spec"]["project"], "-n", "infra", "-o", "json")
        project_allows(project, app)
        self.kubectl("apply", "--dry-run=server", "-f", "-", resource=app)
        for document in yaml.safe_load_all(render_manifests(root, app)):
            if document and document.get("kind") == "Ingress":
                self.check_ingress(document, contract)
        return ci

    def check_apps_platform(self):
        """The shared apps namespace, its default-deny policy and the Vault secret store are in place."""
        namespace = self.kubectl("get", "namespace", "apps", "-o", "json")
        if (namespace.get("status", {}).get("phase") != "Active"
                or namespace.get("metadata", {}).get("labels", {}).get("pod-security.kubernetes.io/enforce") not in ("baseline", "restricted")):
            raise OnboardingError("Reconcile the platform apps namespace and its security policy before adding applications")
        self.kubectl("get", "networkpolicy", "default-deny-ingress", "-n", "apps", "-o", "json")
        store = self.kubectl("get", "clustersecretstore", "vault-backend", "-o", "json")
        if not any(item.get("type") == "Ready" and item.get("status") == "True" for item in store.get("status", {}).get("conditions", [])):
            raise OnboardingError("The platform Vault External Secrets store is not Ready")

    def check_ingress(self, document, contract):
        """An application Ingress uses an existing class, declared hosts and a valid platform certificate."""
        ingress = document.get("spec", {})
        if ingress.get("ingressClassName"):
            self.kubectl("get", "ingressclass", ingress["ingressClassName"], "-o", "json")
        for rule in document.get("spec", {}).get("rules", []):
            if rule.get("host") not in contract["dns"]["hosts"]:
                raise OnboardingError("An application Ingress hostname is missing from its DNS declaration")
        for tls in ingress.get("tls", []):
            self.check_tls_secret(tls)

    def check_tls_secret(self, tls):
        secret = self.kubectl("get", "secret", tls["secretName"], "-n", "apps", "-o", "json")
        if secret.get("type") != "kubernetes.io/tls" or not all(secret.get("data", {}).get(key) for key in ("tls.crt", "tls.key")):
            raise OnboardingError("The platform must provision the application TLS certificate before onboarding")
        certificate = base64.b64decode(secret["data"]["tls.crt"]).decode()
        current = subprocess.run(["openssl", "x509", "-noout", "-checkend", "0"],
                                 input=certificate, capture_output=True, text=True, timeout=10)
        for host in tls.get("hosts", []):
            # OpenSSL 3.5 stops after -checkend, so the host check needs its own call.
            checked = subprocess.run(["openssl", "x509", "-noout", "-checkhost", host],
                                     input=certificate, capture_output=True, text=True, timeout=10)
            if current.returncode or checked.returncode or "does match certificate" not in checked.stdout:
                raise OnboardingError("The platform TLS certificate is expired or does not cover an application hostname")

    def bootstrap_resources(self, root, contract, application=None):
        return bootstrap_resources(root, contract, application)

    def postgres_login(self, name, roles):
        """The application's PostgreSQL provisioning login, after its name is
        claimed and before its setup Job first runs."""
        command = [sys.executable, str(Path(__file__).resolve().parents[1] / "provision-postgres-login.py"),
                   "--application", name, *(argument for role in roles for argument in ("--adopt-role", role))]
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
        if result.returncode:
            raise OnboardingError("The PostgreSQL provisioning login failed: "
                                  + (result.stderr.strip().splitlines() or ["unknown error"])[-1][:300])
        print(result.stdout.strip(), flush=True)

    def registered_environments(self):
        """The deployment environments' names from the platform's inventory, none without one."""
        document = self.kubectl("get", "configmap", "deployment-environments", "-n", "infra", "--ignore-not-found", "-o", "json")
        if not document:
            return []
        try:
            return list(json.loads(document["data"]["environments.json"]).get("environments", {}))
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise OnboardingError("The deployment inventory cannot be read") from error

    def check_name_claim(self, name, context, project):
        """Refuse an application name whose Argo CD Application, bare or for any
        registered environment, deploys another repository."""
        environments = self.registered_environments()
        permitted_hosts = {urlparse(context["GITLAB_REPOSITORY_URL"]).hostname, urlparse(self.runner.public_url).hostname}
        for candidate, environment in [(name, None), *((name + "-" + environment, environment) for environment in environments)]:
            existing = self.kubectl("get", "application", candidate, "-n", "infra", "--ignore-not-found", "-o", "json")
            if not existing:
                continue
            spec = existing.get("spec", {})
            # <name>-<environment> is this name's only as a version-2 environment
            # Application; an unrelated application may simply be called that.
            sources = [spec.get("source") or {}, *(spec.get("sources") or [])]
            if environment and not any(item.get("path") == "infra/environments/" + environment for item in sources):
                continue
            urls = [spec.get("source", {}).get("repoURL", "")] + [item.get("repoURL", "") for item in spec.get("sources", []) or []]
            if any(urlparse(url).hostname not in permitted_hosts
                   or urlparse(url).path.removesuffix(".git") != "/" + project["path_with_namespace"] for url in urls if url) \
                    or not any(urls):
                raise OnboardingError(f"Application name already belongs to another repository ({candidate})")

    def bootstrap(self, root, contract, application):
        """Apply the bootstrap objects, each marked with its application. Applications
        share apps, so an object of the same name marked for, or deployed by,
        another application is refused instead of overwritten."""
        resources = self.bootstrap_resources(root, contract, application)
        for resource in resources:
            if resource["kind"] == "Namespace":
                continue
            existing = self.kubectl("get", resource["kind"].lower(), resource["metadata"]["name"], "-n", "apps",
                                    "--ignore-not-found", "-o", "json")
            metadata = (existing or {}).get("metadata", {})
            annotations, labels = metadata.get("annotations") or {}, metadata.get("labels") or {}
            owners = {annotations.get(BOOTSTRAP_OWNER), annotations.get("argocd.argoproj.io/tracking-id", "").split(":")[0],
                      labels.get("argocd.argoproj.io/instance")} - {None, ""}
            if owners - {application}:
                raise OnboardingError(f"Bootstrap {resource['kind']} {resource['metadata']['name']} belongs to another application")
            resource["metadata"].setdefault("annotations", {})[BOOTSTRAP_OWNER] = application
        for resource in resources:
            self.kubectl("apply", "-f", "-", resource=resource)

    def repository_credentials(self, contract, context):
        url = context["GITLAB_REPOSITORY_URL"]
        name = "repository-" + hashlib.sha256(url.encode()).hexdigest()[:16]
        resource = {"apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret",
                    "metadata": {"name": name, "namespace": "infra"}, "spec": {
                        "refreshInterval": "1h", "secretStoreRef": {"name": "vault-backend", "kind": "ClusterSecretStore"},
                        "target": {"name": name, "creationPolicy": "Owner", "template": {
                            "metadata": {"labels": {"argocd.argoproj.io/secret-type": "repository"}},
                            "data": {"type": "git", "url": url, "username": "{{ .username }}", "password": "{{ .password }}"}}},
                        "data": [{"secretKey": key, "remoteRef": {"key": contract["registry"]["path"], "property": key}}
                                 for key in ("username", "password")]}}
        self.kubectl("apply", "-f", "-", resource=resource)

    def refresh_credentials(self, contract):
        paths = {contract["registry"]["path"], *(item["path"] for item in contract.get("vault", []))}
        inventory = self.kubectl("get", "externalsecrets", "-A", "-o", "json")
        for resource in inventory.get("items", []):
            metadata, spec = resource["metadata"], resource["spec"]
            references = {item.get("remoteRef", {}).get("key") for item in spec.get("data", [])}
            references.update(item.get("extract", {}).get("key") for item in spec.get("dataFrom", []))
            if metadata.get("namespace") in ("apps", "infra") and references & paths:
                self.refresh_external_secret(metadata["name"], metadata["namespace"])

    def refresh_external_secret(self, name, namespace, kubectl=None):
        kubectl = kubectl or self.kubectl
        before = kubectl("get", "externalsecret", name, "-n", namespace, "-o", "json")
        old_refresh = before.get("status", {}).get("refreshTime")
        # ESO's refreshTime has whole-second precision. A first reconciliation
        # and our forced refresh must be distinguishable even on a fast cluster.
        if old_refresh:
            time.sleep(1.05)
        kubectl("annotate", "externalsecret", name, "-n", namespace, "force-sync=" + str(time.time_ns()), "--overwrite")
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            current = kubectl("get", "externalsecret", name, "-n", namespace, "-o", "json")
            status = current.get("status", {})
            if (status.get("refreshTime") and status["refreshTime"] != old_refresh
                    and any(item.get("type") == "Ready" and item.get("status") == "True" for item in status.get("conditions", []))):
                target = current.get("spec", {}).get("target", {}).get("name", name)
                secret = kubectl("get", "secret", target, "-n", namespace, "-o", "json")
                if secret.get("data"):
                    return
            time.sleep(2)
        raise OnboardingError(f"ExternalSecret {namespace}/{name} did not refresh its target credentials")

    def wait_pipeline(self, project_id, pipeline_id, required):
        deadline, last = time.monotonic() + self.timeout, None
        while time.monotonic() < deadline:
            pipeline = self.api.call("GET", f"projects/{project_id}/pipelines/{pipeline_id}")
            jobs = delivery_status(all_jobs(self.api, project_id, pipeline_id), required)
            observed = (pipeline["status"], tuple(jobs.items()))
            if observed != last:
                print("[DELIVERY] " + ", ".join(name + "=" + status for name, status in jobs.items()), flush=True)
                last = observed
            if all(status == "success" for status in jobs.values()):
                return
            if pipeline["status"] in ("failed", "canceled", "skipped", "success", "manual") or any(status == "manual" for status in jobs.values()):
                raise OnboardingError("Required delivery jobs did not all succeed; inspect the recorded pipeline and rerun after correcting it")
            time.sleep(10)
        raise OnboardingError("Timed out waiting for delivery; the pipeline is retained and a rerun resumes it")

    def wait_application(self, app, contract, expected_revision):
        name = app["metadata"]["name"]
        self.kubectl("annotate", "application", name, "-n", "infra", "argocd.argoproj.io/refresh=hard", "--overwrite")
        deadline = time.monotonic() + min(self.timeout, 900)
        while time.monotonic() < deadline:
            current = self.kubectl("get", "application", name, "-n", "infra", "-o", "json")
            source = current.get("spec", {}).get("source", {})
            if self.environments and (current.get("spec", {}).get("destination") != app["spec"]["destination"]
                                     or current.get("spec", {}).get("project") != app["spec"]["project"]):
                raise OnboardingError("The deployed Application changed environment destination or project")
            if any(source.get(key) != app["spec"]["source"].get(key) for key in ("repoURL", "path", "targetRevision")):
                raise OnboardingError("The deployed Application does not match this repository's selected source")
            status = current.get("status", {})
            if (status.get("sync", {}).get("revision") == expected_revision
                    and status.get("sync", {}).get("status") == "Synced" and status.get("health", {}).get("status") == "Healthy"):
                self.wait_rollouts(contract)
                return status.get("sync", {}).get("revision", "")
            time.sleep(10)
        raise OnboardingError("Application did not become Synced/Healthy; rerun after resolving its rollout")

    def wait_rollouts(self, contract):
        if self.environments:
            self.environments.wait_deployments(contract)
        else:
            for deployment in contract["readiness"]["deployments"]:
                self.kubectl("rollout", "status", "deployment/" + deployment, "-n", "apps", "--timeout=120s")

    def recover_pipeline(self, project_id, state, save):
        intent = state.get("pipeline_intent")
        if not intent:
            return
        candidates = []
        for page in range(1, 51):
            batch = self.api.call("GET", f"projects/{project_id}/pipelines?" + urlencode({
                "sha": intent["sha"], "source": "api", "per_page": 100, "page": page}))
            candidates.extend(
                pipeline for pipeline in batch
                if any(
                    item.get("key") == "ONBOARDING_RUN_ID" and item.get("value") == intent["id"]
                    for item in self.api.call("GET", f"projects/{project_id}/pipelines/{pipeline['id']}/variables")
                )
            )
            if len(batch) < 100:
                break
        else:
            raise OnboardingError("Too many pipelines to recover the pending creation safely")
        if len(candidates) > 1:
            raise OnboardingError("Multiple pipelines match the interrupted request; resolve them in GitLab before rerunning")
        if candidates:
            pipeline = candidates[0]
            state.update(pipeline_id=pipeline["id"], pipeline_sha=pipeline["sha"], pipeline_configuration=intent["configuration"])
            state.pop("pipeline_intent")
            save()
        else:
            raise OnboardingError("The interrupted pipeline request has no confirmed result yet; check GitLab before clearing pipeline_intent in the private journal")

    def restore_unpublished_pause(self, checkout, state, save):
        pause = state.get("paused_application")
        if not isinstance(pause, dict) or checkout.remote_head() != pause["source_sha"]:
            return
        current = self.kubectl("get", "application", pause["name"], "-n", "infra", "-o", "json")
        automated = current.get("spec", {}).get("syncPolicy", {}).get("automated")
        if current["metadata"]["uid"] != pause["uid"] or automated not in (None, pause["automated"]):
            raise OnboardingError("Application changed while setup was paused; review its sync policy before rerunning")
        if automated == pause["automated"]:
            state.pop("paused_application")
            save()
            return
        self.kubectl("patch", "application", pause["name"], "-n", "infra", "--type=json", "-p", json.dumps([
            {"op": "test", "path": "/metadata/resourceVersion", "value": current["metadata"]["resourceVersion"]},
            {"op": "add", "path": "/spec/syncPolicy/automated", "value": pause["automated"]}]))
        state.pop("paused_application")
        save()

    def clone_url(self, project):
        clone_url = os.environ.get("GITLAB_URL", self.runner.public_url).rstrip("/") + "/" + project["path_with_namespace"] + ".git"
        parsed_url = urlparse(clone_url)
        if parsed_url.scheme not in ("https", "http") or not parsed_url.hostname or parsed_url.username or parsed_url.password or parsed_url.query or parsed_url.fragment:
            raise OnboardingError("GitLab clone access must use an HTTP(S) URL without embedded credentials")
        return clone_url

    def select_environment(self, checkout, contract, resolved, context, app, settings):
        """For version 2, the deployment environment this run configures and its Application."""
        self.environments = None
        if contract["version"] == 2:
            from environment_onboarding import EnvironmentOnboarding
            from deployment_environments import InventoryError
            try:
                self.environments = EnvironmentOnboarding(self, checkout, resolved, context)
            except InventoryError as error:
                raise OnboardingError(str(error)) from error
            app = self.environments.application(app)
            settings["deploymentInventory"] = self.environments.inventory
            settings["deploymentEnvironment"] = self.environments.environment
        return app

    def require_finished_pipeline(self, project_id, state, configuration):
        """Settings change only once the pipeline of the previous settings has finished."""
        if state.get("pipeline_id") and state.get("configuration") != configuration:
            pipeline = self.api.call("GET", f"projects/{project_id}/pipelines/{state['pipeline_id']}")
            if pipeline["status"] not in ("failed", "canceled", "success", "skipped"):
                raise OnboardingError("An earlier onboarding pipeline is still active; finish it before changing settings")

    def reusable_pipeline(self, project_id, state, configuration, changed, checkout, sha):
        """The recorded pipeline when it already releases this configuration and revision
        (retried if it failed), else None."""
        reuse = False
        if state.get("pipeline_id") and state.get("pipeline_configuration") == configuration:
            previous_pipeline = self.api.call("GET", f"projects/{project_id}/pipelines/{state['pipeline_id']}")
            reuse = (not changed and checkout.release_head(previous_pipeline) == sha) or sha == state.get("pipeline_sha")
            if not reuse and previous_pipeline["status"] not in ("failed", "canceled", "success", "skipped"):
                raise OnboardingError("An earlier onboarding pipeline is still active for another source revision")
        if not reuse:
            return None
        pipeline = self.api.call("GET", f"projects/{project_id}/pipelines/{state['pipeline_id']}")
        if pipeline.get("sha") != state.get("pipeline_sha"):
            raise OnboardingError("Saved pipeline identity no longer matches its source revision")
        if pipeline["status"] == "failed":
            self.api.call("POST", f"projects/{project_id}/pipelines/{pipeline['id']}/retry")
        elif pipeline["status"] in ("canceled", "skipped"):
            return None
        return pipeline

    def start_pipeline(self, project, checkout, sha, configuration, resolved, state, save):
        """A new delivery pipeline for this revision, its request journaled so an interrupted run can recover it."""
        project_id = project["id"]
        if checkout.remote_head() != sha:
            raise OnboardingError("The source branch changed before release; rerun to configure its latest revision")
        intent = {"id": str(uuid.uuid4()), "sha": sha, "configuration": configuration}
        state["pipeline_intent"] = intent
        save()
        variables = {**resolved["pipeline"]["variables"], "ONBOARDING_EXPECTED_SHA": sha, "ONBOARDING_RUN_ID": intent["id"]}
        if self.environments:
            variables["DEPLOYMENT_ENVIRONMENT"] = self.environments.environment
        pipeline = self.api.call("POST", f"projects/{project_id}/pipeline", {
            "ref": project["default_branch"], "variables": [{"key": key, "value": value} for key, value in variables.items()]})
        state.update(pipeline_id=pipeline["id"], pipeline_sha=pipeline["sha"], pipeline_configuration=configuration)
        state.pop("pipeline_intent")
        save()
        if pipeline["sha"] != sha:
            self.api.call("POST", f"projects/{project_id}/pipelines/{pipeline['id']}/cancel")
            raise OnboardingError("Pipeline selected a different revision and was canceled; rerun")
        return pipeline

    def verify_release(self, checkout, pipeline, project_id, resolved, app, state, save):
        """Wait for the delivery jobs, then for the Application to run the release they produced."""
        state["phase"] = "pipeline"
        save()
        print(f"[PIPELINE] {pipeline['web_url']}", flush=True)
        self.wait_pipeline(project_id, pipeline["id"], resolved["pipeline"]["jobs"])
        release_head = checkout.release_head(pipeline)
        if not release_head:
            raise OnboardingError("The branch tip is not a verified output of this onboarding pipeline; rerun for its current source")
        state["head_after_release"] = release_head
        save()
        runtime_revision = release_head
        if self.environments:
            app = self.environments.release_application(checkout, release_head)
            runtime_revision = app["spec"]["source"]["targetRevision"]
        revision = self.wait_application(app, resolved, runtime_revision)
        if checkout.remote_head() != release_head:
            raise OnboardingError("The source changed during rollout verification; rerun for its current revision")
        state.update(phase="complete", deployed_revision=revision)
        state.pop("paused_application", None)
        save()

    def _pause_and_publish_checkout(self, checkout, contract, app, existing, state, save):
        paths = [*contract["files"], contract["application"], SETTINGS]
        if self.environments:
            paths.extend(self.environments.paths)
        changed = bool(checkout.git("status", "--porcelain", "--", *paths))
        if not self.environments and changed and existing and existing.get("spec", {}).get("syncPolicy", {}).get("automated") is not None:
            state["paused_application"] = {"name": app["metadata"]["name"], "uid": existing["metadata"]["uid"],
                "automated": existing["spec"]["syncPolicy"]["automated"], "source_sha": checkout.sha}
            save()
            self.kubectl("patch", "application", app["metadata"]["name"], "-n", "infra", "--type=json", "-p", json.dumps([
                {"op": "test", "path": "/metadata/resourceVersion", "value": existing["metadata"]["resourceVersion"]},
                {"op": "remove", "path": "/spec/syncPolicy/automated"}]))
        try:
            return checkout.publish(paths), changed
        except BaseException:
            self.restore_unpublished_pause(checkout, state, save)
            raise

    def run(self, slug, project):
        cluster = self.kubectl("get", "namespace", "kube-system", "-o", "json")["metadata"]["uid"]
        base = public_context(self.runner, slug, project)
        clone_url = self.clone_url(project)
        with journal(project, cluster) as (state, save), Checkout(clone_url, project["default_branch"], os.environ["GITLAB_ADMIN_TOKEN"]) as checkout:
            self.recover_pipeline(project["id"], state, save)
            self.restore_unpublished_pause(checkout, state, save)
            contract = validate_contract(checkout.root)
            require_security_project_path(base, contract)
            previous = saved_settings(checkout.root)
            previous_hosts = served_hosts(checkout.root, contract, previous.get("context", {}))
            context, secrets = collect_inputs(contract, base, previous, self.supplied_inputs(slug),
                                              os.environ.get("REPOSITORY_NONINTERACTIVE") != "true")
            app, settings = render(checkout.root, contract, context, previous)
            resolved = expand(contract, context)
            context = {**context, "APPLICATION_NAME": app["metadata"]["name"], "PREVIOUS_HOSTS": previous_hosts}
            app = self.select_environment(checkout, contract, resolved, context, app, settings)
            print(f"[SETUP] {slug}@{checkout.sha[:12]} -> {', '.join(resolved['dns']['hosts'])}", flush=True)
            ci = self.validate_local(checkout, resolved, app)
            # Before anything is written: the name is this repository's under every
            # scheme it is used with (version 1 <name>, version 2 <name>-<environment>),
            # since Vault paths, databases, alert rules and delivery rights follow it.
            self.check_name_claim(context["APPLICATION_NAME"], context, project)
            existing = self.kubectl("get", "application", app["metadata"]["name"], "-n", "infra", "--ignore-not-found", "-o", "json")
            secrets["CLOUDFLARE_API_TOKEN"] = cloudflare_token()
            services = self.environments.services(secrets) if self.environments else Services(self.api, self.kubectl, context, secrets)
            services.preflight(resolved, checkout.root)
            services.claim_name()
            if contract.get("postgres") is not None:
                self.postgres_login(context["APPLICATION_NAME"], contract["postgres"].get("adoptRoles", []))
            project_id = project["id"]
            previous_builds = project.get("builds_access_level", "enabled")
            self.api.call("PUT", f"projects/{project_id}", {"builds_access_level": "enabled"})
            lint = self.api.call("POST", f"projects/{project_id}/ci/lint", {"content": ci, "ref": project["default_branch"]})
            if not lint.get("valid"):
                self.api.call("PUT", f"projects/{project_id}", {"builds_access_level": previous_builds})
                raise OnboardingError("GitLab rejected the rendered pipeline configuration")
            configuration = digest(settings)
            self.require_finished_pipeline(project_id, state, configuration)
            sha, changed = self._pause_and_publish_checkout(checkout, contract, app, existing, state, save)
            state.update(configuration=configuration, configured_sha=sha, phase="configured")
            save()
            services.provision(resolved, checkout.root)
            self._finalize_post_provision(project_id, checkout, resolved, context)
            services.publish_dns(resolved)
            state["phase"] = "provisioned"
            save()
            pipeline = self.reusable_pipeline(project_id, state, configuration, changed, checkout, sha)
            if pipeline is None:
                pipeline = self.start_pipeline(project, checkout, sha, configuration, resolved, state, save)
            self.verify_release(checkout, pipeline, project_id, resolved, app, state, save)
            print(f"[READY] {slug}: required delivery jobs succeeded; Application is Synced/Healthy and deployments are available", flush=True)

    def _finalize_post_provision(self, project_id, checkout, resolved, context):
        if not self.environments:
            # Version 2 publishes its alert rules while provisioning; version 1
            # runs in the shared apps namespace only.
            from environment_onboarding import publish_application_alerts
            publish_application_alerts(self.kubectl, context["APPLICATION_NAME"], checkout.root, resolved.get("alerts"), {"apps"})
        self.repository_credentials(resolved, context)
        if not self.environments:
            self.bootstrap(checkout.root, resolved, context["APPLICATION_NAME"])
        self.refresh_credentials(resolved)
        if self.environments:
            self.environments.refresh_credentials()
            self.environments.configure_delivery()
        else:
            self.api.call("PUT", f"projects/{project_id}", {"shared_runners_enabled": True,
                          "ci_config_path": ".gitlab-ci.yml", "ci_push_repository_for_job_token_allowed": True})
