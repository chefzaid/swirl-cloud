#!/usr/bin/env python3
"""Outbound traffic from infra (TODO §6, default-deny egress staged per service):
each workload limited so far may reach cluster DNS, the infra Services its *_URL
settings name, on the port each listens on, and, only if it mounts a service account
token, the Kubernetes API's port, and, only if it loads the platform mail Secret
(or a job writes it into the workload's own mail settings), the mail relay's
submission ports; nothing else, unless OUTSIDE names the hosts it calls outside the
cluster, which it then reaches on port 443 only. Prometheus and the page probe,
whose in-cluster targets other repositories choose, reach every pod (CLUSTER_WIDE),
and Prometheus node addresses on its node targets' ports. A URL added to
the job without its rule fails here before the job fails in production. Releases
installed outside this chart (scripts/reconcile-platform-release.sh) carry their
pods' policies in their values' extraObjects (RELEASE_VALUES), read with the chart's."""
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from urllib.parse import urlparse

import yaml

ROOT = Path(__file__).resolve().parents[1]
BASE = "publicDomain=example.com,internalDnsZone=internal.example.com,gitopsRepositoryURL=https://example.com/repo.git,cloudflareAccessTeamName=example,appsEnabled=true"
# Workloads whose outbound traffic is limited, by their pods' app label.
LIMITED = {"security-detection", "platform-reports-snapshot", "token-expiry", "gitlab-registry-retention",
           "kibana-keycloak-user-sync", "sonar-apps-discovery", "checkpoint-expiry",
           "kafka-exporter", "elasticsearch-exporter", "kube-state-metrics", "credential-age", "reloader", "snapshot-controller",
           "kibana", "postgres", "mongodb", "redis", "kafka", "kafka-controller", "logstash", "apm-gateway",
           "signin-probe", "oauth2-proxy", "kafka-ui", "vault", "portainer",
           "homepage", "mailpit", "dbgate", "clamav", "vaultwarden", "keycloak", "sonarqube",
           "prometheus", "alertmanager", "grafana", "blackbox-exporter", "page-probe", "elasticsearch", "gitlab",
           "mail-relay", "vault-ui-theme", "keycloak-sso-reconcile", "sonarqube-sso-admin-bootstrap",
           "corp-postgres-bootstrap", "postgres-audit-settings", "elasticsearch-security-bootstrap",
           "kibana-applications-namespace-bootstrap", "kibana-lynis-bootstrap",
           "portainer-bootstrap", "signin-probe-account", "descheduler",
           "argocd-application-controller", "argocd-repo-server", "argocd-server", "argocd-applicationset-controller",
           "argocd-notifications-controller", "argocd-redis",
           "argocd-redis-secret-init", "argocd-redis-ha-server", "argocd-redis-ha-haproxy",
           "external-secrets", "external-secrets-webhook", "external-secrets-cert-controller",
           "traefik"}
# Pods of releases outside this chart: their labels and the port clients call (None
# when no pod calls them). Argo CD's are selected by name alone: Redis HA's HAProxy
# (config/argocd-ha-values.yaml) has no instance label.
RELEASED = {"vault": ({"app.kubernetes.io/instance": "vault", "app.kubernetes.io/name": "vault", "component": "server"}, 8200),
            "argocd-application-controller": ({"app.kubernetes.io/name": "argocd-application-controller"}, None),
            "argocd-repo-server": ({"app.kubernetes.io/name": "argocd-repo-server"}, 8081),
            "argocd-server": ({"app.kubernetes.io/name": "argocd-server"}, 8080),
            "argocd-applicationset-controller": ({"app.kubernetes.io/name": "argocd-applicationset-controller"}, None),
            "argocd-notifications-controller": ({"app.kubernetes.io/name": "argocd-notifications-controller"}, None),
            "argocd-redis": ({"app.kubernetes.io/name": "argocd-redis"}, 6379),
            "argocd-redis-secret-init": ({"app.kubernetes.io/name": "argocd-redis-secret-init"}, None),
            "argocd-redis-ha-server": ({"app": "redis-ha", "release": "argocd"}, (6379, 26379)),
            "argocd-redis-ha-haproxy": ({"app.kubernetes.io/name": "argocd-redis-ha-haproxy"}, 6379),
            "external-secrets": ({"app.kubernetes.io/instance": "external-secrets", "app.kubernetes.io/name": "external-secrets"}, None),
            "external-secrets-webhook": ({"app.kubernetes.io/instance": "external-secrets", "app.kubernetes.io/name": "external-secrets-webhook"}, None),
            "external-secrets-cert-controller": ({"app.kubernetes.io/instance": "external-secrets",
                                                  "app.kubernetes.io/name": "external-secrets-cert-controller"}, None),
            "traefik": ({"app.kubernetes.io/name": "traefik"}, None),
            "descheduler": ({"app": "descheduler"}, None),
            "shared-redis-ha-server": ({"app": "redis-ha", "release": "swirl-cloud"}, (6379, 26379)),
            "shared-redis-ha-haproxy": ({"app": "redis-ha-haproxy", "release": "swirl-cloud", "component": "haproxy"}, 6379)}
# Releases whose values file adds their pods' policies (extraObjects); the overlays
# scripts/reconcile-platform-release.sh layers on it (config/<release>-*-values.yaml)
# must not replace that list.
RELEASE_VALUES = ("argocd", "external-secrets", "traefik")
DNS = {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
               "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
       "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]}
# Calls no setting of the pod names: Kafka brokers replicate from each other on the
# broker listener, at addresses the controllers hand out. Keycloak's distributed
# caches find their members in the database (jdbc-ping) and talk over JGroups'
# transport (7800) and failure detection (FD_SOCK2, 57800), Keycloak's defaults: two
# pods in HA, and during a rolling update otherwise.
PEERS = {"kafka": {((("app", "kafka"),), 9092)},
         "keycloak": {((("app", "keycloak"),), 7800), ((("app", "keycloak"),), 57800)}}
# The API server's addresses are the control planes', different on every installation.
API = {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"port": 6443, "protocol": "TCP"}]}
# Hosts outside the cluster each workload calls, on example.com's installation. A
# NetworkPolicy cannot name a host, and the public sign-in address is the public
# edge's (Cloudflare's networks, which change, or the node's own address without
# Cloudflare), so these workloads reach any address on HTTPS's port only (EDGE):
# every other port and every cluster service that does not listen on 443 stay closed.
OUTSIDE = {
    # Signs in as a person would, at Keycloak's public address, and clones the
    # platform repository over HTTPS at GitLab's public address (signin-probe.mjs).
    "signin-probe": {"keycloak.example.com", "gitlab.example.com"},
    # The OIDC issuer: discovery, signing keys, code exchange and session refresh.
    "oauth2-proxy": {"keycloak.example.com"},
    # The OIDC issuer; Kafbat also asks GitHub's API for its latest release.
    "kafka-ui": {"keycloak.example.com", "api.github.com"},
    # The OIDC discovery URL scripts/configure-vault.sh writes into Vault's own storage.
    "vault": {"keycloak.example.com"},
    # The OAuth settings the bootstrap job writes into Portainer's database, and the
    # upstream sites in its binary: its latest release, application templates, its
    # message of the day and its default Helm repository.
    "portainer": {"keycloak.example.com", "api.github.com", "raw.githubusercontent.com",
                  "portainer-io-assets.sfo2.digitaloceanspaces.com", "charts.bitnami.com"},
    # The OIDC issuer (SSO_AUTHORITY) and the icons of the sites saved in vaults,
    # which Vaultwarden fetches from each site (any host, HTTPS only here).
    "vaultwarden": {"keycloak.example.com"},
    # freshclam's signature mirror (DatabaseMirror in freshclam.conf), a CDN.
    "clamav": {"database.clamav.net"},
    # The update center (sonar.updatecenter.url's default, in its binary); telemetry is off.
    "sonarqube": {"downloads.sonarsource.com"},
    # Argo CD's OIDC issuer (oidc.config in config/argocd-values.yaml).
    "argocd-server": {"keycloak.example.com"},
    # The repositories the projects allow outside the cluster: this test's GitOps
    # repository and https://gitlab.<domain>/ (any HTTPS repository or Helm chart
    # repository, as a policy cannot name a host).
    "argocd-repo-server": {"example.com", "gitlab.example.com"},
    # The OIDC token and user information endpoints.
    "grafana": {"keycloak.example.com"},
    # Prometheus's registry probe, and every public Ingress host (availability probes).
    "blackbox-exporter": {"registry.example.com"},
    # The OIDC issuer (its Omnibus configuration), and from what it stores: the
    # webhooks to GitHub's API that start the repository sync
    # (scripts/configure-repository-sync.sh), Docker Hub for the Dependency Proxy
    # and gitlab.com, where it reads the runners' latest releases.
    "gitlab": {"keycloak.example.com", "api.github.com", "registry-1.docker.io", "auth.docker.io",
               "production.cloudfront.docker.com", "production.cloudflare.docker.com", "gitlab.com"},
}
EDGE = {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"port": 443, "protocol": "TCP"}]}
# The platform mail relay (Vault infra/smtp, Secret platform-mail) is outside the
# cluster at an address and port each installation chooses; the policies allow the
# submission ports the installer defaults to (465 for implicit TLS, 587 for
# STARTTLS) to any address, and only to workloads that load that Secret.
MAIL = {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"port": 465, "protocol": "TCP"}, {"port": 587, "protocol": "TCP"}]}
# The same ports outside private networks only: the application mail relay, which
# forwards applications' mail out to the platform relay.
MAIL_OUTSIDE = {"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]}}],
                "ports": MAIL["ports"]}
# Settings that name no call the pod makes: links people's browsers follow, and the
# names a server answers to.
NOT_CALLS = {"ACCOUNT_URL", "SIGN_OUT_URL", "HOMEPAGE_ALLOWED_HOSTS", "GF_SERVER_ROOT_URL", "KIBANA_PUBLIC_URL"}
# Every pod of every namespace, on any port: for workloads whose in-cluster targets
# other repositories choose (Prometheus scrapes the port a pod's prometheus.io/port
# names; the page probe reads the backend an Ingress's page-probe-backend names).
# Outside the cluster they stay closed.
CLUSTER = {"to": [{"namespaceSelector": {}}]}
CLUSTER_WIDE = {"prometheus", "page-probe", "traefik"}
# Prometheus's node targets: the kubelet (jobs with node discovery) and exporters on
# the host network, at each node's own address (test_prometheus_reaches_its_node_targets_ports).
NODES = {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"port": 9100, "protocol": "TCP"}, {"port": 10250, "protocol": "TCP"}]}


def vault_calls(docs):
    """Vault's release, whose pods this chart does not render: whether it calls the
    API (it registers itself there and reviews clients' tokens), the ports its Raft
    peers call (join on the API port, replicate on the cluster port) and the hosts
    outside the cluster it calls, read from its values and configuration script."""
    values = [(ROOT / name).read_text() for name in ("config/vault-values.yaml", "config/vault-ha-values.yaml")]
    token = all('service_registration "kubernetes"' in text for text in values)
    ports = {int(port) for port in re.findall(r'leader_api_addr = "http://[^"]+:(\d+)"', values[1])}
    ports |= {int(port) for port in re.findall(r'cluster_address = "\[::\]:(\d+)"', values[1])}
    script = (ROOT / "scripts/configure-vault.sh").read_text()
    outside = {host + ".example.com" for host in re.findall(r'discovery_url="https://([a-z0-9.-]+)\.\$PLATFORM_DOMAIN/', script)}
    # Vault database/ secrets engine connects to PostgreSQL for dynamic per-person DB logins (configure-vault-db-access.py).
    return {"vault": (token, ports, outside, {"postgres"})}


def argocd_calls(docs):
    """Argo CD's release, read from its values and this chart's projects: the
    controller, the repo server and the server call Redis (the chart's redis.server;
    in HA the HAProxy in front of Redis HA); the controllers and the server call the
    repo server (repo.server, --argocd-repo-server); the server calls the OIDC issuer
    and the repo server the repositories the projects and the root Application name.
    All but Redis and the repo server call the API. No notification service is
    configured."""
    values = yaml.safe_load((ROOT / "config/argocd-values.yaml").read_text())
    ha = yaml.safe_load((ROOT / "config/argocd-ha-values.yaml").read_text())
    redis = {"argocd-redis"} if values["redis"]["enabled"] else set()
    if ha["redis-ha"]["enabled"] and ha["redis-ha"]["haproxy"]["enabled"]:
        redis.add("argocd-redis-ha-haproxy")
    issuer = re.search(r"^issuer: (\S+)$", values["configs"]["cm"]["oidc.config"], re.M)[1]
    repositories = [source for project in infra(docs, "AppProject") for source in project["spec"]["sourceRepos"] if not source.startswith("!")]
    repositories += [application["spec"]["source"]["repoURL"] for application in infra(docs, "Application")]
    services, outside = set(), set()
    for repository in repositories:
        host = urlparse(repository).hostname
        name = cluster_name(host)
        if name:
            services.add(name)
        else:
            outside.add(host)
    repo = {"argocd-repo-server"}
    return {"argocd-application-controller": (True, set(), set(), repo | redis),
            "argocd-repo-server": (False, set(), outside, services | redis),
            "argocd-server": (True, set(), {urlparse(issuer.replace("__PUBLIC_DOMAIN__", "example.com")).hostname}, repo | redis),
            "argocd-applicationset-controller": (True, set(), set(), repo),
            "argocd-notifications-controller": (True, set(), set(), repo),
            "argocd-redis": (False, set(), set(), set()),
            "argocd-redis-secret-init": (True, set(), set(), set()),
            "argocd-redis-ha-server": (False, {6379, 26379}, set(), set()),
            "argocd-redis-ha-haproxy": (False, set(), set(), {"argocd-redis-ha-server"})}


def traefik_calls(docs):
    """Traefik's release: watches Ingresses/CRDs via the Kubernetes API and routes
    to every backend pod across namespaces (CLUSTER_WIDE); version checks and
    anonymous usage telemetry stay disabled."""
    values = yaml.safe_load((ROOT / "config/traefik-values.yaml").read_text())
    assert values["global"]["checkNewVersion"] is False
    assert values["global"]["sendAnonymousUsage"] is False
    return {"traefik": (True, set(), set(), set()),
            "descheduler": (True, set(), set(), set()),
            "shared-redis-ha-server": (False, {6379, 26379}, set(), set()),
            "shared-redis-ha-haproxy": (False, set(), set(), {"shared-redis-ha-server"})}


def external_secrets_calls(docs):
    """External Secrets' release: the controller calls the API and the secret stores'
    Vault servers; the certificate controller the API only; the webhook nothing."""
    stores = [doc for doc in docs if doc["kind"] in ("ClusterSecretStore", "SecretStore")]
    servers = set()
    for store in stores:
        provider = store["spec"]["provider"]
        if set(provider) != {"vault"}:
            raise AssertionError(f"{store['metadata']['name']}: a provider other than Vault needs its rule")
        servers.add(cluster_name(urlparse(provider["vault"]["server"]).hostname))
    return {"external-secrets": (True, set(), set(), servers),
            "external-secrets-webhook": (False, set(), set(), set()),
            "external-secrets-cert-controller": (True, set(), set(), set())}


# Calls of the released workloads that are limited, by RELEASED name: whether each
# calls the API, the ports its own peers call, the hosts outside the cluster and the
# infra Services or RELEASED pods it calls.
RELEASED_CALLS = (vault_calls, argocd_calls, external_secrets_calls, traefik_calls)


def released_policies(releases=RELEASE_VALUES):
    """The NetworkPolicies the releases outside this chart add through extraObjects."""
    return [doc for release in releases
            for doc in yaml.safe_load((ROOT / f"config/{release}-values.yaml").read_text()).get("extraObjects") or []
            if doc["kind"] == "NetworkPolicy"]


def selected(selector):
    """The label sets a pod selector picks: its matchLabels, and with a single In
    expression one set per value."""
    labels = dict(selector.get("matchLabels") or {})
    expressions = selector.get("matchExpressions") or []
    if not expressions:
        return [tuple(sorted(labels.items()))]
    (expression,) = expressions
    assert expression["operator"] == "In", expression
    return [tuple(sorted({**labels, expression["key"]: value}.items())) for value in expression["values"]]


def sonarqube_stored_calls():
    """The infra Services SonarQube's GitLab integration calls: the URL
    scripts/configure-sonar-discovery.sh stores in its database."""
    script = (ROOT / "scripts/configure-sonar-discovery.sh").read_text()
    return set(re.findall(r"'url': 'https?://([a-z0-9-]+)\.' \+ os\.environ\['INTERNAL_DNS_ZONE'\]", script))


def blackbox_probed_calls(outside):
    """The infra Services the blackbox exporter probes: the static targets of
    Prometheus's jobs that send it their targets; hosts outside go to the outside set."""
    config = yaml.safe_load((ROOT / "k8s/files/prometheus/prometheus.yml").read_text())
    names = set()
    for job in config["scrape_configs"]:
        if not any("blackbox-exporter." in str(rule.get("replacement", "")) for rule in job.get("relabel_configs", [])):
            continue
        for static in job.get("static_configs", []):
            for target in static["targets"]:
                host = urlparse(target.replace("__PUBLIC_DOMAIN__", "example.com")).hostname
                if host.endswith(".infra.svc.cluster.local"):
                    names.add(host.split(".")[0])
                else:
                    outside.add(host)
    return names


# Infra Services a workload calls from settings kept in its own storage, not its pod's.
STORED_CALLS = {"sonarqube": sonarqube_stored_calls}
# Infra Services a workload calls from another workload's configuration.
PROBED_CALLS = {"blackbox-exporter": blackbox_probed_calls}


def render(profile):
    values = {}
    if profile == "ha":
        values.update(yaml.safe_load((ROOT / "config/application-data-values.yaml").read_text()))
        values["applicationData"]["kafkaBrokers"] = [{"id": 0, "host": "100.100.0.10", "port": 30940}]
        values["highAvailabilityEnabled"] = True
    with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
        json.dump(values, handle)
        handle.flush()
        # The release's namespace, as Argo CD deploys it: subcharts' resources (Redis HA) land there.
        output = subprocess.check_output(["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--namespace", "infra", "--set", BASE,
                                          "--values", handle.name])
    return [doc for doc in yaml.safe_load_all(output) if doc]


def infra(docs, kind):
    return [d for d in docs if d["kind"] == kind and d["metadata"].get("namespace") == "infra"]


def pod_template(doc):
    spec = doc["spec"]["jobTemplate"]["spec"] if doc["kind"] == "CronJob" else doc["spec"]
    return spec["template"]


def workloads(docs):
    return [d for kind in ("Deployment", "StatefulSet", "DaemonSet", "CronJob") for d in infra(docs, kind)]


URL = re.compile(r"[a-z][a-z0-9+.-]*://[^\s\"'\],;)`]+")


def addresses(container):
    """Addresses a container is told to call: *_URL, *_ADDR, *_URI, *_HOSTS,
    *SERVERS and *_AUTHORITY settings, an OAuth token URL, DBGate's predefined
    connections and the URLs GitLab's Omnibus configuration calls (links in alerts,
    OAuth redirects and NOT_CALLS excluded) and
    --option=URL or --option=host:port arguments."""
    env = {variable["name"]: variable["value"] for variable in container.get("env", []) if "value" in variable}
    for variable in container.get("env", []):
        # Links in alerts and OAuth redirect addresses are where people's browsers go.
        if (variable["name"].endswith(("_URL", "_ADDR", "_URI", "_HOSTS", "SERVERS", "_AUTHORITY")) or variable["name"] == "OAUTH_TOKEN") \
                and "value" in variable and variable["name"] not in NOT_CALLS \
                and not any(word in variable["name"] for word in ("RUNBOOK", "REDIRECT")):
            # $(VARIABLE) references (a password in a database URL) are not part of the address.
            value = re.sub(r"\$\([A-Za-z0-9_]+\)", "x", variable["value"])
            yield from URL.findall(value) or [value]
        # DBGate's predefined connections: SERVER_<id> on PORT_<id>, with ENGINE_<id>.
        connection = variable["name"].removeprefix("SERVER_")
        if variable["name"].startswith("SERVER_") and "value" in variable and "ENGINE_" + connection in env:
            yield variable["value"] + ":" + env.get("PORT_" + connection, "")
        # GitLab's Omnibus configuration: the URLs it calls (its OIDC issuer), not the
        # addresses it serves (external_url, registry_external_url) or sends browsers
        # back to (redirect_uri).
        if variable["name"] == "GITLAB_OMNIBUS_CONFIG" and "value" in variable:
            for line in variable["value"].splitlines():
                if not re.match(r"\s*(?:external_url|registry_external_url|redirect_uri:)", line):
                    yield from URL.findall(line)
        # Kafka's controller quorum: id@host:port, comma-separated.
        if variable["name"].endswith("_VOTERS") and "value" in variable:
            yield from (voter.partition("@")[2] for voter in variable["value"].split(",") if "@" in voter)
    for argument in container.get("args", []) + container.get("command", []):
        # Servers that client tools in a script are told to call (pg_isready, psql).
        yield from re.findall(r"--host[= ]([a-z0-9.-]+)", argument)
        option, _, value = argument.partition("=")
        if option == "--redirect-url":
            continue
        if re.match(r"^[a-z][a-z0-9+.-]*://", value) or re.fullmatch(r"[a-z0-9.-]+:\d+", value):
            yield value


def mounted_addresses(template, docs):
    """URLs in the ConfigMaps a pod mounts, each with whether it is a call: proxy
    configurations and the scripts' own defaults. Outside links in them
    (documentation, runbooks) are not calls the pod makes on its own, so only
    cluster names count, except settings that only name hosts to call (freshclam's
    DatabaseMirror)."""
    names = {volume["configMap"]["name"] for volume in template["spec"].get("volumes", []) if "configMap" in volume}
    for doc in infra(docs, "ConfigMap"):
        if doc["metadata"]["name"] in names:
            for text in (doc.get("data") or {}).values():
                for address in URL.findall(text):
                    yield address, False
                # host:port settings in quotes (Logstash's bootstrap_servers, for one).
                for address in re.findall(r'"([a-z0-9.-]+:\d+)"', text):
                    yield address, False
                for host in re.findall(r"^(?:DatabaseMirror|PrivateMirror)\s+(\S+)", text, re.M):
                    yield host, True
    # Configuration rendered into a mounted Secret (Alertmanager's receivers).
    for external in mounted_secret_templates(template, docs):
        for text in (external["spec"]["target"].get("template", {}).get("data") or {}).values():
            for address in URL.findall(text):
                yield address, False


def cluster_name(host, zone="internal.example.com"):
    """The infra Service a host names, or None for a host outside the cluster."""
    for suffix in ("." + zone, ".infra.svc.cluster.local", ".infra.svc"):
        if host.endswith(suffix):
            host = host[:-len(suffix)]
            break
    else:
        if "." in host:
            return None
    # A StatefulSet pod behind its headless Service: pod-0.service.
    return host.rsplit(".", 1)[-1]


def destinations(template, docs=(), zone="internal.example.com", outside=None):
    """The infra Service names a pod is told to call; hosts outside the cluster its
    settings name go to the outside set given, or fail."""
    names = set()

    def add(address, strict):
        host = urlparse(address if "://" in address else "tcp://" + address).hostname or ""
        # Loopback, listen addresses (--http-address=0.0.0.0:4180) and OAuth2 Proxy's
        # static answers (--upstream=static://202) are no calls.
        if address.startswith("static://") or host in ("localhost", "127.0.0.1", "0.0.0.0") or not re.fullmatch(r"[a-z0-9.-]+", host):
            return
        name = cluster_name(host, zone)
        if name is None:
            if strict:
                if outside is None:
                    raise AssertionError(f"{address} is outside the cluster")
                outside.add(host)
            return
        names.add(name)

    for container in template["spec"].get("initContainers", []) + template["spec"]["containers"]:
        for address in addresses(container):
            add(address, strict=True)
    for address, strict in mounted_addresses(template, docs):
        add(address, strict)
    return names


def mounted_secret_templates(template, docs):
    """The ExternalSecrets that render the Secrets a pod mounts."""
    names = {volume["secret"]["secretName"] for volume in template["spec"].get("volumes", []) if "secret" in volume}
    return [doc for doc in infra(docs, "ExternalSecret")
            if doc["spec"].get("target", {}).get("name", doc["metadata"]["name"]) in names]


def loads_mail_secret(template, docs=()):
    """Whether a pod's containers read the platform mail relay's Secret, or mount a
    Secret rendered from its Vault path (Alertmanager's configuration)."""
    for external in mounted_secret_templates(template, docs):
        keys = [source.get("extract", {}).get("key") for source in external["spec"].get("dataFrom", [])]
        keys += [item.get("remoteRef", {}).get("key") for item in external["spec"].get("data", [])]
        if "infra/smtp" in keys:
            return True
    for container in template["spec"].get("initContainers", []) + template["spec"]["containers"]:
        if any(source.get("secretRef", {}).get("name") == "platform-mail" for source in container.get("envFrom", [])):
            return True
        if any(variable.get("valueFrom", {}).get("secretKeyRef", {}).get("name") == "platform-mail" for variable in container.get("env", [])):
            return True
    return False


def mail_writers(docs):
    """Jobs that write the platform mail Secret into a workload's own mail settings
    (keycloak-sso-reconcile sets each realm's smtpServer); they load the Secret but
    do not send mail."""
    maps = {doc["metadata"]["name"]: doc.get("data") or {} for doc in infra(docs, "ConfigMap")}
    for job in infra(docs, "Job"):
        template = job["spec"]["template"]
        mounted = {volume["configMap"]["name"] for volume in template["spec"].get("volumes", []) if "configMap" in volume}
        if loads_mail_secret(template) and any("smtpServer" in text for name in mounted for text in maps.get(name, {}).values()):
            yield template


def mail_configured(docs):
    """Workloads whose own mail settings a job writes from the platform mail Secret:
    the infra Services the scripts of such jobs call."""
    names = set()
    for template in mail_writers(docs):
        names |= destinations(template, docs)
    return names


def listening(docs, selector, target):
    """The container port a Service's targetPort reaches on the pods it selects."""
    for doc in workloads(docs):
        template = pod_template(doc)
        if all(template["metadata"].get("labels", {}).get(k) == v for k, v in selector.items()):
            for container in template["spec"]["containers"]:
                for port in container.get("ports", []):
                    if target in (port["containerPort"], port.get("name")):
                        return port["containerPort"]
    return None


class InfraEgress(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = {profile: render(profile) for profile in ("standard", "ha")}

    def test_limited_workloads_reach_dns_and_the_services_they_call_only(self):
        for profile, docs in self.docs.items():
            released = {tuple(sorted(selector.items())): name for name, (selector, _) in RELEASED.items()}
            limited = {}
            released_calls = {}
            for calls in RELEASED_CALLS:
                released_calls.update(calls(docs))
            for p in infra(docs, "NetworkPolicy") + released_policies():
                if p["spec"].get("policyTypes") == ["Egress"]:
                    if p["metadata"]["name"] == "default-deny-egress":
                        continue
                    labels = p["spec"]["podSelector"]["matchLabels"]
                    limited[released.get(tuple(sorted(labels.items()))) or labels["app"]] = p
            expected = set(LIMITED)
            if profile == "ha":
                expected |= {"shared-redis-ha-server", "shared-redis-ha-haproxy"}
            self.assertEqual(expected, set(limited), profile)
            services = {s["metadata"]["name"]: s for s in infra(docs, "Service")}
            mailing = mail_configured(docs)
            self.assertIn("keycloak", mailing, f"{profile}: keycloak-sso-reconcile writes Keycloak's realm mail settings")
            writers = {template["metadata"]["labels"]["app"] for template in mail_writers(docs)}
            self.assertIn("keycloak-sso-reconcile", writers, profile)
            for app, policy in limited.items():
                rules = policy["spec"]["egress"]
                self.assertEqual(DNS, rules[0], f"{profile}: {app} must reach cluster DNS first")
                outside = set()
                needed = set(PEERS.get(app, set()))
                if app in RELEASED:
                    token, ports, outside, called = released_calls[app]
                    needed |= {(released_labels, port) for released_labels, name in released.items() if name == app
                               for port in ports}
                else:
                    template = next(pod_template(d) for d in workloads(docs) + infra(docs, "Job")
                                    if pod_template(d)["metadata"].get("labels", {}).get("app") == app)
                    token = template["spec"].get("automountServiceAccountToken") is True
                    called = destinations(template, docs, outside=outside) | STORED_CALLS.get(app, set)()
                    if app in PROBED_CALLS:
                        called |= PROBED_CALLS[app](outside)
                    self.assertEqual((loads_mail_secret(template, docs) and app not in writers) or app in mailing,
                                     MAIL in rules or MAIL_OUTSIDE in rules,
                                     f"{profile}: {app} reaches the mail relay's ports if and only if it sends with its Secret or a job writes it into its settings")
                self.assertEqual(token, API in rules, f"{profile}: {app} reaches the API if and only if it calls it")
                # Outside hosts its settings name are listed, and only listed workloads reach the edge.
                self.assertLessEqual(outside, OUTSIDE.get(app, set()), f"{profile}: {app} calls these outside the cluster")
                self.assertEqual(app in OUTSIDE, EDGE in rules, f"{profile}: {app} reaches port 443 outside if and only if OUTSIDE names its hosts")
                # Every pod of the cluster, and Prometheus's node targets, for the workloads named.
                self.assertEqual(app in CLUSTER_WIDE, CLUSTER in rules, f"{profile}: {app} reaches every pod if and only if CLUSTER_WIDE names it")
                self.assertEqual(app == "prometheus", NODES in rules, f"{profile}: only Prometheus reaches node addresses")
                if app in CLUSTER_WIDE:
                    self.assertEqual(set(), {json.dumps(r) for r in rules[1:] if r not in (API, CLUSTER, NODES)},
                                     f"{profile}: {app} needs no rule for single pods")
                    continue
                allowed = set()
                for rule in (r for r in rules[1:] if r not in (API, EDGE, MAIL, MAIL_OUTSIDE)):
                    self.assertEqual(1, len(rule["to"]), f"{profile}: {app}")
                    self.assertEqual({"podSelector"}, set(rule["to"][0]), f"{profile}: {app} may reach infra pods only")
                    for labels in selected(rule["to"][0]["podSelector"]):
                        allowed |= {(labels, port["port"]) for port in rule["ports"]}
                for name in called:
                    if name in RELEASED:
                        selector, port = RELEASED[name]
                        ports = port if isinstance(port, tuple) else (port,)
                        for p in ports:
                            needed.add((tuple(sorted(selector.items())), p))
                        continue
                    service = services.get(name)
                    self.assertIsNotNone(service, f"{profile}: {app} calls {name}, which is no infra Service")
                    for port in service["spec"]["ports"]:
                        number = listening(docs, service["spec"]["selector"], port.get("targetPort", port["port"]))
                        self.assertIsNotNone(number, f"{profile}: nothing listens behind {name}:{port['port']}")
                        needed.add((tuple(sorted(service["spec"]["selector"].items())), number))
                # Every rule serves a call, and every call the job can make is allowed on one of the Service's ports.
                for labels, port in allowed:
                    self.assertIn((labels, port), needed, f"{profile}: {app} may reach {dict(labels)}:{port}, which it never calls")
                for labels in {labels for labels, _ in needed}:
                    self.assertTrue(any(found == labels for found, _ in allowed), f"{profile}: {app} cannot reach {dict(labels)}")

    def test_release_overlays_keep_the_egress_policies(self):
        """Helm replaces lists across values files: an overlay's extraObjects would
        drop the base values' policies."""
        for release in RELEASE_VALUES:
            self.assertTrue(released_policies((release,)), release)
            for overlay in ROOT.glob(f"config/{release}-*-values.yaml"):
                self.assertNotIn("extraObjects", yaml.safe_load(overlay.read_text()) or {}, overlay.name)

    def test_prometheus_reaches_its_node_targets_ports(self):
        """The kubelet's port for jobs with node discovery, and the ports of exporters
        on the host network: the node addresses Prometheus scrapes."""
        config = yaml.safe_load((ROOT / "k8s/files/prometheus/prometheus.yml").read_text())
        for profile, docs in self.docs.items():
            ports = set()
            if any(sd.get("role") == "node" for job in config["scrape_configs"] for sd in job.get("kubernetes_sd_configs", [])):
                ports.add(10250)
            for doc in docs:
                if doc["kind"] in ("Deployment", "StatefulSet", "DaemonSet"):
                    template = doc["spec"]["template"]
                    if template["spec"].get("hostNetwork"):
                        ports |= {port["containerPort"] for container in template["spec"]["containers"] for port in container.get("ports", [])}
            self.assertEqual(ports, {port["port"] for port in NODES["ports"]}, profile)

    def test_default_deny_egress_and_full_infra_coverage(self):
        """Namespace-wide default-deny-egress is enforced in infra, and every rendered
        workload and Job in infra matches a specific egress policy."""
        for profile, docs in self.docs.items():
            egress_policies = [p for p in infra(docs, "NetworkPolicy") + released_policies()
                               if "Egress" in (p["spec"].get("policyTypes") or [])]
            deny = [p for p in egress_policies if p["metadata"]["name"] == "default-deny-egress"]
            self.assertEqual(1, len(deny), profile)
            self.assertEqual({"podSelector": {}, "policyTypes": ["Egress"]}, deny[0]["spec"], profile)
            selectors = [p["spec"]["podSelector"].get("matchLabels") or {}
                         for p in egress_policies if p["metadata"]["name"] != "default-deny-egress"]
            for doc in workloads(docs) + infra(docs, "Job"):
                labels = pod_template(doc)["metadata"].get("labels") or {}
                matched = any(sel and all(labels.get(k) == v for k, v in sel.items()) for sel in selectors)
                self.assertTrue(matched, f"{profile}: {doc['kind']}/{doc['metadata']['name']} ({labels}) lacks an egress policy")


if __name__ == "__main__":
    unittest.main()
