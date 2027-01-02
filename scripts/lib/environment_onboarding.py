"""Trusted onboarding operations for applications using the shared delivery platform."""
import base64
from contextlib import contextmanager
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import yaml

from cloud_validation import safe_write_text
from deployment_environments import validate_inventory, environment_context, inventory_json, application_hostname
from onboarding_services import Services, ServiceError


def repository_permitted(patterns, repository):
    """Match exact/*/** HTTP repository rules with Argo's slash separator semantics."""
    def matches(pattern):
        # Argo normalizes Git URLs to lowercase and removes the optional .git suffix.
        pattern = pattern.strip().lower().removesuffix(".git")
        value = repository.strip().lower().removesuffix(".git")
        if pattern == "*":
            return True
        expression = "".join(".*" if part == "**" else "[^/]*" if part == "*" else re.escape(part)
                             for part in re.split(r"(\*\*|\*)", pattern))
        return re.fullmatch(expression, value) is not None
    return (any(not pattern.startswith("!") and matches(pattern) for pattern in patterns)
            and not any(pattern.startswith("!") and matches(pattern[1:]) for pattern in patterns))


# Upper bounds keep a typo from disabling the guard rail it sets.
DATABASE_TIMEOUTS = {"statementSeconds": 3600, "lockSeconds": 600}


def database_timeouts(value):
    """configure-application-data.py arguments for an environment's optional
    databaseTimeouts setting: {"statementSeconds": N, "lockSeconds": N}."""
    if value is None:
        return []
    from repository_onboarding import OnboardingError
    if not isinstance(value, dict) or set(value) - set(DATABASE_TIMEOUTS) or not value:
        raise OnboardingError('databaseTimeouts takes "statementSeconds" and "lockSeconds"')
    arguments = []
    for key, limit in DATABASE_TIMEOUTS.items():
        if key not in value:
            continue
        seconds = value[key]
        if isinstance(seconds, bool) or not isinstance(seconds, int) or not 1 <= seconds <= limit:
            raise OnboardingError(f"databaseTimeouts.{key} must be a whole number of seconds from 1 to {limit}")
        arguments += ["--statement-timeout" if key == "statementSeconds" else "--lock-timeout", str(seconds)]
    return arguments


# What an application turns on in the platform's monitoring (ADR 0034), each off
# by default: traces and exceptions through the APM gateway today; browser errors
# and web analytics once their services exist.
OBSERVABILITY = ("tracing", "errors", "analytics")
NOT_YET = {"errors": "browser error tracking", "analytics": "web analytics (Matomo)"}


def validate_observability(value, *, setting=False):
    """The contract's observability block, or an environment's override in
    settings.json, which may also set traceSampleRate (more than 0, at most 1)."""
    from repository_onboarding import OnboardingError
    if value is None:
        return {}
    keys = set(OBSERVABILITY) | (set(), {"traceSampleRate"})[bool(setting)]
    if not isinstance(value, dict) or set(value) - keys:
        raise OnboardingError('"observability" takes ' + ", ".join(f'"{key}"' for key in sorted(keys)))
    for key in OBSERVABILITY:
        if key in value and not isinstance(value[key], bool):
            raise OnboardingError(f'"observability.{key}" must be true or false')
        if value.get(key) and key in NOT_YET:
            raise OnboardingError(f'"observability.{key}" is not available yet: the platform has no {NOT_YET[key]} (TODO §53)')
    rate = value.get("traceSampleRate")
    if "traceSampleRate" in value and (isinstance(rate, bool) or not isinstance(rate, (int, float)) or not 0 < rate <= 1):
        raise OnboardingError('"observability.traceSampleRate" must be a number above 0 and at most 1')
    return value


def observability_arguments(declared, setting, environment):
    """configure-application-data.py arguments for one environment: tracing on or off
    and its sample rate (all requests outside prod, a tenth in prod unless set), or
    none when neither the contract nor the environment mentions observability."""
    if declared is None and setting is None:
        return []
    effective = {**validate_observability(declared), **validate_observability(setting, setting=True)}
    rate = effective.get("traceSampleRate", 0.1 if environment == "prod" else 1.0)
    return ["--tracing", "on" if effective.get("tracing") else "off", "--trace-sample-rate", f"{rate:g}"]


def check_alerts_path(alerts):
    """A contract's "alerts": absent, or a YAML file under infra/ (version 1 at the
    top level, version 2 under "deployment")."""
    from repository_onboarding import OnboardingError
    if alerts is not None and (not isinstance(alerts, str) or not re.fullmatch(r"infra/[A-Za-z0-9._/-]+\.ya?ml", alerts)
                               or ".." in alerts.split("/")):
        raise OnboardingError('"alerts" names a YAML file under infra/, such as infra/alerts.yaml')


def _load_application_alert_rules(application, root, path, namespaces, default_alerts_runbook_url):
    from application_alerts import AlertRulesError, validate
    from default_app_alerts import render_default_application_alerts
    from repository_onboarding import OnboardingError, local_path
    if not path:
        try:
            return render_default_application_alerts(
                app_name=application,
                namespaces=sorted(namespaces),
                runbook_base_url=default_alerts_runbook_url,
            )
        except (AlertRulesError, ValueError) as error:
            raise OnboardingError(f"default alerts: {error}") from None
    try:
        return validate(local_path(root, path).read_text(), application, namespaces)
    except (AlertRulesError, OSError) as error:
        raise OnboardingError(f"{path}: {error}") from None


def publish_application_alerts(
    kubectl,
    application,
    root,
    path,
    namespaces,
    *,
    default_alerts_runbook_url=None,
    dry_run=False,
):
    """The application's own alert rules, checked and handed to the platform's
    Prometheus as a labelled ConfigMap in infra (its rules sidecar loads them);
    without a rules file, uses default_app_alerts when default_alerts_runbook_url
    is supplied, else deletes the ConfigMap. namespaces are the application's own
    namespaces on the shared cluster, the only ones its rules may read."""
    from repository_onboarding import OnboardingError
    name = "application-alerts-" + application
    source_label = path or "default-alerts"
    if not path and not default_alerts_runbook_url:
        if not dry_run:
            kubectl("delete", "configmap", name, "-n", "infra", "--ignore-not-found")
        return None
    rules = _load_application_alert_rules(application, root, path, namespaces, default_alerts_runbook_url)
    # A rule Prometheus cannot load would stop it at its next start: check with
    # the promtool of the running server first.
    check = subprocess.run(["kubectl", "--request-timeout=60s", "-n", "infra", "exec", "-i", "deploy/prometheus", "-c", "prometheus",
                            "--", "sh", "-c", "f=$(mktemp /tmp/application-rules.XXXXXX) && trap 'rm -f \"$f\"' EXIT && cat > \"$f\" && promtool check rules \"$f\""],
                           input=rules, capture_output=True, text=True, timeout=120)
    if check.returncode:
        reason = (check.stdout + check.stderr).strip().splitlines()[-1:] or ["promtool failed"]
        raise OnboardingError(f"{source_label}: Prometheus refuses the rules ({reason[0][:200]})")
    if dry_run:
        return rules
    kubectl("apply", "--server-side", "--field-manager=application-alerts", "-f", "-", resource={
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": name, "namespace": "infra",
                     "labels": {"swirl-cloud.io/prometheus-rules": "true", "swirl-cloud.io/application": application}},
        "data": {application + ".yaml": rules}})
    return rules


def validate_declaration(contract):
    from repository_onboarding import OnboardingError
    declaration = dict(contract.get("deployment") or {})
    validate_observability(declaration.pop("observability", None))
    # Mail is opt-in (TODO §28): "mail": true asks for the application relay in prod.
    mail = declaration.pop("mail", False)
    if not isinstance(mail, bool):
        raise OnboardingError('"mail" must be true or false')
    # Alert rules the application owns (TODO §46), checked before publication.
    check_alerts_path(declaration.pop("alerts", None))
    # Field encryption through Vault's transit engine, for one service account.
    encryption = declaration.pop("fieldEncryption", None)
    if encryption is not None and (not isinstance(encryption, dict) or set(encryption) != {"serviceAccount"}
                                   or not isinstance(encryption["serviceAccount"], str)
                                   or not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", encryption["serviceAccount"])):
        raise OnboardingError('"fieldEncryption" takes {"serviceAccount": "<name>"}')
    # The masking scripts/refresh-test-data.py runs on a copy of production.
    anonymize = declaration.pop("anonymize", None)
    if anonymize is not None and (not isinstance(anonymize, str) or not re.fullmatch(r"infra/[A-Za-z0-9._/-]+\.sql", anonymize)
                                  or ".." in anonymize.split("/")):
        raise OnboardingError('"anonymize" names a SQL file under infra/, such as infra/anonymize.sql')
    if declaration != {"inventory": "infra/deployment-environments.json", "settingsDirectory": "infra/environments",
                       "defaultEnvironment": "int", "dataServices": ["postgres", "redis", "kafka"]}:
        raise OnboardingError("Version 2 requires the shared environment inventory, int default and scoped Postgres/Redis/Kafka services")
    if contract.get("bootstrap") or contract.get("vault"):
        raise OnboardingError("Version 2 provisions scoped data centrally; application bootstrap/admin secrets are unsupported")
    if "DEPLOYMENT_ENVIRONMENT" in contract.get("pipeline", {}).get("variables", {}):
        raise OnboardingError("Select the deployment environment in CI, not in onboarding variables")


def check_saved_inventory(path, inventory):
    """Refuse a saved inventory whose shared services or environment clusters differ from the registered ones."""
    from repository_onboarding import load_json, OnboardingError
    old = validate_inventory(load_json(path), allow_partial=True)
    if old["platform"] != inventory["platform"]:
        raise OnboardingError("Shared service inventory changed; migrate existing app settings explicitly")
    for env, target in old["environments"].items():
        new = inventory["environments"].get(env)
        if not new or any(new[key] != target[key] for key in ("clusterName", "server", "namespace")):
            raise OnboardingError("A saved environment changed cluster identity; migration must be explicit")


class EnvironmentServices(Services):
    """Retain the existing registry/identity reconciler, with an environment-specific client."""
    def __init__(self, *args, target, **kwargs):
        super().__init__(*args, **kwargs)
        self.target = target

    def _dns_read(self, contract):
        # DNS follows the selected environment target, whether local or remote.
        return None

    def _client(self, contract, checkout):
        client = super()._client(contract, checkout)
        if not client:
            return None
        realm, desired = client
        old_host = self.context["APP_HOST"]
        subdomain = self.context["APP_SUBDOMAIN"]
        new_host = application_hostname(self.target, subdomain)
        client_id = self.context["APPLICATION_NAME"] + "-" + self.target["environment"] + "-web"
        desired["clientId"] = client_id
        for field in (f for f in ("rootUrl", "baseUrl", "webOrigins", "redirectUris") if f in desired):
            value = desired[field]
            desired[field] = value.replace(old_host, new_host) if isinstance(value, str) else [item.replace(old_host, new_host) for item in value]
        logout = desired["attributes"].get("post.logout.redirect.uris")
        if logout:
            desired["attributes"]["post.logout.redirect.uris"] = logout.replace(old_host, new_host)
        for mapper in (m for m in desired.get("protocolMappers", []) if m["protocolMapper"] == "oidc-audience-mapper"):
            mapper["config"]["included.client.audience"] = client_id
        return realm, desired


class EnvironmentOnboarding:
    def _prepare_environment_settings(self, checkout, contract, context, profile):
        from repository_onboarding import local_path, load_json, OnboardingError
        pending_settings = []
        for env, target in self.targets.items():
            self.registrations[env] = self.registration(env)
            settings_path = f"{contract['deployment']['settingsDirectory']}/{env}/settings.json"
            settings_file = local_path(checkout.root, settings_path, existing=False)
            settings = load_json(settings_file) if settings_file.exists() else {}
            if set(settings) - {"appSubdomain", "trustedProxyCIDRs", "highAvailability", "databaseName", "databaseTimeouts",
                                "observability"}:
                raise OnboardingError("Unknown application environment setting")
            database_timeouts(settings.get("databaseTimeouts"))
            validate_observability(settings.get("observability"), setting=True)
            if "appSubdomain" in settings and settings["appSubdomain"] != context["APP_SUBDOMAIN"]:
                raise OnboardingError(f"Changing {env}'s saved application label requires an explicit hostname migration; "
                                      "pinned deployments still need their existing DNS and identity callbacks")
            settings.update(appSubdomain=context["APP_SUBDOMAIN"])
            settings.setdefault("trustedProxyCIDRs", target["podCIDR"])
            settings.setdefault("highAvailability", profile == "infra/overlays/ha")
            pending_settings.append((settings_file, settings))
            self.paths.append(settings_path)
        return pending_settings

    def __init__(self, onboarding, checkout, contract, context):
        from repository_onboarding import local_path, OnboardingError
        self.onboarding, self.checkout, self.contract, self.context = onboarding, checkout, contract, context
        document = onboarding.kubectl("get", "configmap", "deployment-environments", "-n", "infra", "-o", "json")
        self.inventory = validate_inventory(json.loads(document["data"]["environments.json"]), allow_partial=True)
        if (self.inventory["platform"]["domain"] != context["PUBLIC_DOMAIN"] or
                self.inventory["platform"]["internalDomain"] != context["INTERNAL_DNS_ZONE"] or
                self.inventory["platform"]["services"]["keycloak"]["realm"] != context["KEYCLOAK_REALM"] or
                self.inventory["platform"]["services"]["keycloak"]["url"] != "https://keycloak." + context["PUBLIC_DOMAIN"] + "/auth"):
            raise OnboardingError("The registered environments belong to another shared platform")
        self.environment = os.environ.get("ONBOARDING_DEPLOYMENT_ENVIRONMENT", contract["deployment"]["defaultEnvironment"])
        self.target = environment_context(self.inventory, self.environment)
        self.name = context["APPLICATION_NAME"]
        inventory_path = contract["deployment"]["inventory"]
        path = local_path(checkout.root, inventory_path, existing=False)
        if path.exists():
            check_saved_inventory(path, self.inventory)
        self.paths = [inventory_path]
        template = yaml.safe_load((checkout.root / contract["application"]).read_text())
        profile = template["spec"]["source"]["path"]
        if profile not in ("infra/k8s", "infra/overlays/ha"):
            raise OnboardingError("Version 2 supports the common runtime base and its HA profile")
        self.targets = {name: environment_context(self.inventory, name) for name in sorted(self.inventory["environments"])}
        self.registrations = {}
        pending_settings = self._prepare_environment_settings(checkout, contract, context, profile)
        # Validate every saved label before changing public settings or shared
        # clients: only the selected environment will receive a new deployment.
        path.write_text(inventory_json(self.inventory) + "\n")
        for settings_file, settings in pending_settings:
            settings_file.parent.mkdir(parents=True, exist_ok=True)
            settings_file.write_text(json.dumps(settings, sort_keys=True, indent=2) + "\n")

    def registration(self, environment):
        from repository_onboarding import OnboardingError
        target = self.targets[environment]
        secret = self.onboarding.kubectl("get", "secret", "application-cluster-" + environment, "-n", "infra", "-o", "json")
        data = {key: base64.b64decode(value).decode() for key, value in secret.get("data", {}).items()}
        metadata = secret.get("metadata", {})
        if (data.get("name") != target["clusterName"] or data.get("server") != target["server"] or
                data.get("namespaces") != target["namespace"] or data.get("clusterResources") != "false" or
                data.get("project") != target["project"] or
                metadata.get("labels", {}).get("swirl-cloud.io/application-environment") != environment):
            raise OnboardingError("Registered Argo cluster does not match the selected environment")
        local = target.get("mode", "remote") == "local"
        registration_type = metadata.get("labels", {}).get("argocd.argoproj.io/secret-type")
        if (local and registration_type is not None) or (not local and registration_type != "cluster"):
            raise OnboardingError("Local operator credentials must not replace Argo CD's built-in cluster registration")
        if local:
            # The public Argo destination is stable, while operator requests use
            # the currently selected kubeconfig's verified, reachable endpoint.
            current = self.onboarding.kubectl("config", "view", "--minify", "-o", "json")
            cluster = current["clusters"][0]["cluster"]
            if (cluster.get("insecure-skip-tls-verify") or not data.get("apiServer") or
                    data["apiServer"].rstrip("/") != cluster["server"].rstrip("/")):
                raise OnboardingError("Local environment credentials belong to another platform endpoint")
        elif data.get("apiServer"):
            raise OnboardingError("Remote environment credentials cannot override their registered endpoint")
        config = json.loads(data["config"])
        tls = config.get("tlsClientConfig", {})
        if set(config) - {"bearerToken", "tlsClientConfig"} or not config.get("bearerToken") or tls.get("insecure") or not tls.get("caData"):
            raise OnboardingError("Application cluster registration must use a scoped token and verified CA")
        return data

    @contextmanager
    def target_kubeconfig(self, environment):
        # Recheck registration at the operation boundary; no bearer token reaches argv or Git.
        data = self.registration(environment)
        config = json.loads(data["config"])
        with tempfile.TemporaryDirectory(prefix="onboarding-target-") as directory:
            path = Path(directory) / "kubeconfig"
            payload = json.dumps({"apiVersion": "v1", "kind": "Config", "current-context": "target",
                "clusters": [{"name": "target", "cluster": {"server": data.get("apiServer", data["server"]), "certificate-authority-data": config["tlsClientConfig"]["caData"]}}],
                "users": [{"name": "target", "user": {"token": config["bearerToken"]}}],
                "contexts": [{"name": "target", "context": {"cluster": "target", "user": "target", "namespace": self.targets[environment]["namespace"]}}]})
            safe_write_text(path, payload, mode=0o600, label="target kubeconfig")
            yield str(path)

    def invoke(self, script, *arguments, environment=None):
        result = subprocess.run(["python3", str(Path(__file__).resolve().parents[1] / script), *arguments],
                                env=environment, stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=600)
        if result.returncode:
            raise ServiceError(result.stderr.strip() or f"{script} did not complete; run its documented prerequisite check before retrying onboarding")
        if result.stdout.strip():
            print(result.stdout.strip(), flush=True)

    def application(self, template):
        app = copy.deepcopy(template)
        app["metadata"]["name"] = self.name + "-" + self.environment
        app["spec"]["project"] = self.target["project"]
        app["spec"]["destination"] = {"name": self.target["clusterName"], "namespace": self.target["namespace"]}
        app["spec"]["source"]["path"] = "infra/environments/" + self.environment
        return app

    def validate(self, checkout):
        from repository_onboarding import local_path, OnboardingError
        ci = local_path(checkout.root, ".gitlab-ci.yml").read_text()
        data = yaml.load(ci, Loader=yaml.BaseLoader)
        selector = data.get("variables", {}).get("DEPLOYMENT_ENVIRONMENT", {})
        if selector.get("value") != "int" or set(selector.get("options", [])) != {"int", "uat", "prod"}:
            raise OnboardingError("CI must provide the int/uat/prod selector with int as the safe initial target")
        for env, target in self.targets.items():
            project = self.onboarding.kubectl("get", "appproject", target["project"], "-n", "infra", "-o", "json")["spec"]
            destinations = project.get("destinations", [])
            if destinations not in ([{"name": target["clusterName"], "namespace": target["namespace"]}],
                                    [{"server": target["server"], "namespace": target["namespace"]}]):
                raise OnboardingError("Application project must permit exactly its registered environment destination")
            patterns = project.get("sourceRepos", [])
            url = self.context["GITLAB_REPOSITORY_URL"]
            if not repository_permitted(patterns, url):
                raise OnboardingError("Application project does not allow this shared GitLab repository")
            with self.target_kubeconfig(env) as path:
                namespace = subprocess.run(["kubectl", "--kubeconfig", path, "get", "namespace", target["namespace"], "-o", "json"],
                                           stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=30, check=True)
                if json.loads(namespace.stdout)["metadata"].get("labels", {}).get("swirl-cloud.io/application-environment") != env:
                    raise OnboardingError("Target namespace environment identity does not match registration")
        return ci

    def services(self, secret_inputs):
        self.secret_inputs = secret_inputs
        self.clients = {env: EnvironmentServices(self.onboarding.api, self.onboarding.kubectl, self.context,
                        secret_inputs, target=target) for env, target in self.targets.items()}
        return self

    def claim_name(self):
        return Services(self.onboarding.api, self.onboarding.kubectl, self.context, self.secret_inputs).claim_name()

    def dns(self, env, *, check=False):
        with self.target_kubeconfig(env) as path:
            self.invoke("configure-application-dns.py", "--config", str(self.checkout.root / self.contract["deployment"]["inventory"]),
                        "--environment", env, "--target-kubeconfig", path, "--host-label", self.context["APP_SUBDOMAIN"],
                        "--application-name", self.name,
                        *(["--check"] if check else []),
                        environment={**os.environ, "CLOUDFLARE_API_TOKEN": self.secret_inputs["CLOUDFLARE_API_TOKEN"]})

    def preflight(self, contract, checkout):
        for env, client in self.clients.items():
            client.preflight(contract, checkout)
            self.invoke("configure-application-data.py", "--config", str(self.checkout.root / contract["deployment"]["inventory"]),
                        "--environment", env, "--check")
            self.dns(env, check=True)

    def provision(self, contract, checkout):
        for env, client in self.clients.items():
            settings = json.loads((self.checkout.root / f"infra/environments/{env}/settings.json").read_text())
            database = settings.get("databaseName", self.name.replace("-", "_") + "_" + env)
            adopt = [] if database == self.name.replace("-", "_") + "_" + env else ["--adopt-existing-database", database]
            mail = ["--mail"] if contract["deployment"].get("mail") is True else []
            timeouts = database_timeouts(settings.get("databaseTimeouts"))
            encryption = contract["deployment"].get("fieldEncryption")
            timeouts += ["--field-encryption", encryption["serviceAccount"]] if encryption else []
            timeouts += observability_arguments(contract["deployment"].get("observability"), settings.get("observability"), env)
            self.invoke("configure-application-data.py", "--config", str(self.checkout.root / contract["deployment"]["inventory"]),
                        "--environment", env, "--application", self.name, *adopt, *mail, *timeouts)
            client.provision(contract, checkout)
        self.publish_alerts(contract)

    def publish_alerts(self, contract):
        from repository_onboarding import OnboardingError
        path = contract["deployment"].get("alerts")
        # Central Prometheus sees only the shared cluster; remote targets keep their own.
        namespaces = {target["namespace"] for target in self.targets.values() if target.get("mode") == "local"}
        if path and not namespaces:
            raise OnboardingError("Application alerts need an environment on the shared platform cluster")
        publish_application_alerts(self.onboarding.kubectl, self.name, self.checkout.root, path, namespaces)

    def publish_dns(self, contract):
        for env in self.targets:
            self.dns(env)

    def configure_delivery(self):
        from application_delivery import ApplicationDelivery
        ApplicationDelivery(self).reconcile()

    def refresh_credentials(self):
        for env in self.targets:
            with self.target_kubeconfig(env) as path:
                def kubectl(*arguments):
                    result = subprocess.run(["kubectl", "--kubeconfig", path, *arguments], stdin=subprocess.DEVNULL, text=True,
                                            capture_output=True, timeout=60)
                    if result.returncode:
                        raise ServiceError("Cannot refresh the target application's External Secrets")
                    return json.loads(result.stdout) if arguments[-2:] == ("-o", "json") else None
                resources = kubectl("get", "externalsecrets", "-n", self.targets[env]["namespace"], "-o", "json")
                paths = {self.contract["registry"]["path"], *(f"apps/{self.name}/{env}/{service}" for service in ("database", "redis", "kafka"))}
                for item in resources.get("items", []):
                    spec = item.get("spec", {})
                    references = {field.get("remoteRef", {}).get("key") for field in spec.get("data", [])}
                    references.update(field.get("extract", {}).get("key") for field in spec.get("dataFrom", []))
                    if references & paths:
                        self.onboarding.refresh_external_secret(item["metadata"]["name"], self.targets[env]["namespace"], kubectl)

    def release_application(self, checkout, release_head):
        from repository_onboarding import OnboardingError
        app = yaml.safe_load(checkout.git("show", release_head + ":infra/argocd/" + self.environment + ".yaml"))
        expected = self.application(yaml.safe_load((checkout.root / self.contract["application"]).read_text()))
        if (app["metadata"]["name"] != expected["metadata"]["name"] or app["metadata"].get("namespace") != "infra" or
                any(app["spec"].get(key) != expected["spec"][key] for key in ("project", "destination")) or
                any(app["spec"]["source"].get(key) != expected["spec"]["source"][key] for key in ("repoURL", "path"))):
            raise OnboardingError("Published Application does not match the selected registered environment")
        revision = app["spec"]["source"].get("targetRevision", "")
        if not re.fullmatch(r"[0-9a-f]{40}", revision) or revision == release_head:
            raise OnboardingError("Application must pin the preceding immutable runtime configuration commit")
        checkout.git("merge-base", "--is-ancestor", revision, release_head)
        return app

    def wait_deployments(self, contract):
        with self.target_kubeconfig(self.environment) as path:
            for deployment in contract["readiness"]["deployments"]:
                result = subprocess.run(["kubectl", "--kubeconfig", path, "rollout", "status", "deployment/" + deployment,
                    "-n", self.target["namespace"], "--timeout=120s"], stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=150)
                if result.returncode:
                    raise ServiceError("A selected application environment deployment is not available")
