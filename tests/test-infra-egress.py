#!/usr/bin/env python3
"""Outbound traffic from infra (TODO §6, default-deny egress staged per service):
each workload limited so far may reach cluster DNS, the infra Services its *_URL
settings name, on the port each listens on, and, only if it mounts a service account
token, the Kubernetes API's port, and, only if it loads the platform mail Secret
(or a job writes it into the workload's own mail settings), the mail relay's
submission ports; nothing else, unless OUTSIDE names the hosts it calls outside the
cluster, which it then reaches on port 443 only. A URL added to
the job without its rule fails here before the job fails in production."""
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from urllib.parse import urlparse

import yaml

ROOT = Path(__file__).resolve().parents[1]
BASE = "publicDomain=example.com,internalDnsZone=internal.example.com,gitopsRepositoryURL=https://example.com/repo.git,cloudflareAccessTeamName=example"
# Workloads whose outbound traffic is limited, by their pods' app label.
LIMITED = {"security-detection", "platform-reports-snapshot", "token-expiry", "gitlab-registry-retention",
           "kibana-keycloak-user-sync", "sonar-apps-discovery", "checkpoint-expiry",
           "kafka-exporter", "elasticsearch-exporter", "kube-state-metrics", "credential-age", "reloader", "snapshot-controller",
           "kibana", "postgres", "mongodb", "redis", "kafka", "kafka-controller", "logstash", "apm-gateway",
           "signin-probe", "oauth2-proxy", "kafka-ui", "vault", "portainer",
           "homepage", "mailpit", "dbgate", "clamav", "vaultwarden", "keycloak", "sonarqube"}
# Services of releases outside this chart: their pods' labels and the port clients call.
RELEASED = {"vault": ({"app.kubernetes.io/instance": "vault", "app.kubernetes.io/name": "vault", "component": "server"}, 8200)}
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
    # Signs in as a person would, at Keycloak's public address, which its script
    # builds from PUBLIC_DOMAIN (k8s/files/signin-probe.mjs).
    "signin-probe": {"keycloak.example.com"},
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
}
EDGE = {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"port": 443, "protocol": "TCP"}]}
# The platform mail relay (Vault infra/smtp, Secret platform-mail) is outside the
# cluster at an address and port each installation chooses; the policies allow the
# submission ports the installer defaults to (465 for implicit TLS, 587 for
# STARTTLS) to any address, and only to workloads that load that Secret.
MAIL = {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"port": 465, "protocol": "TCP"}, {"port": 587, "protocol": "TCP"}]}
# Settings that name no call the pod makes: links people's browsers follow, and the
# names a server answers to.
NOT_CALLS = {"ACCOUNT_URL", "SIGN_OUT_URL", "HOMEPAGE_ALLOWED_HOSTS"}


def vault_calls():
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
    return token, ports, outside


# Calls of the released workloads that are limited, by RELEASED name.
RELEASED_CALLS = {"vault": vault_calls}


def sonarqube_stored_calls():
    """The infra Services SonarQube's GitLab integration calls: the URL
    scripts/configure-sonar-discovery.sh stores in its database."""
    script = (ROOT / "scripts/configure-sonar-discovery.sh").read_text()
    return set(re.findall(r"'url': 'https?://([a-z0-9-]+)\.' \+ os\.environ\['INTERNAL_DNS_ZONE'\]", script))


# Infra Services a workload calls from settings kept in its own storage, not its pod's.
STORED_CALLS = {"sonarqube": sonarqube_stored_calls}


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
    *SERVERS and *_AUTHORITY settings, an OAuth token URL and DBGate's predefined
    connections (links in alerts, OAuth redirects and NOT_CALLS excluded) and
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
        # Kafka's controller quorum: id@host:port, comma-separated.
        if variable["name"].endswith("_VOTERS") and "value" in variable:
            yield from (voter.partition("@")[2] for voter in variable["value"].split(",") if "@" in voter)
    for argument in container.get("args", []) + container.get("command", []):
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
        for suffix in ("." + zone, ".infra.svc.cluster.local", ".infra.svc"):
            if host.endswith(suffix):
                host = host[:-len(suffix)]
                break
        else:
            if "." in host:
                if strict:
                    if outside is None:
                        raise AssertionError(f"{address} is outside the cluster")
                    outside.add(host)
                return
        # A StatefulSet pod behind its headless Service: pod-0.service.
        names.add(host.rsplit(".", 1)[-1])

    for container in template["spec"].get("initContainers", []) + template["spec"]["containers"]:
        for address in addresses(container):
            add(address, strict=True)
    for address, strict in mounted_addresses(template, docs):
        add(address, strict)
    return names


def loads_mail_secret(template):
    """Whether a pod's containers read the platform mail relay's Secret."""
    for container in template["spec"].get("initContainers", []) + template["spec"]["containers"]:
        if any(source.get("secretRef", {}).get("name") == "platform-mail" for source in container.get("envFrom", [])):
            return True
        if any(variable.get("valueFrom", {}).get("secretKeyRef", {}).get("name") == "platform-mail" for variable in container.get("env", [])):
            return True
    return False


def mail_configured(docs):
    """Workloads whose own mail settings a job writes from the platform mail Secret
    (keycloak-sso-reconcile sets each realm's smtpServer): the infra Services the
    scripts of such jobs call."""
    names = set()
    maps = {doc["metadata"]["name"]: doc.get("data") or {} for doc in infra(docs, "ConfigMap")}
    for job in infra(docs, "Job"):
        template = job["spec"]["template"]
        mounted = {volume["configMap"]["name"] for volume in template["spec"].get("volumes", []) if "configMap" in volume}
        if loads_mail_secret(template) and any("smtpServer" in text for name in mounted for text in maps.get(name, {}).values()):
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
            for p in infra(docs, "NetworkPolicy"):
                if p["spec"].get("policyTypes") == ["Egress"]:
                    labels = p["spec"]["podSelector"]["matchLabels"]
                    limited[labels.get("app") or released[tuple(sorted(labels.items()))]] = p
            self.assertEqual(LIMITED, set(limited), profile)
            services = {s["metadata"]["name"]: s for s in infra(docs, "Service")}
            mailing = mail_configured(docs)
            self.assertIn("keycloak", mailing, f"{profile}: keycloak-sso-reconcile writes Keycloak's realm mail settings")
            for app, policy in limited.items():
                rules = policy["spec"]["egress"]
                self.assertEqual(DNS, rules[0], f"{profile}: {app} must reach cluster DNS first")
                outside = set()
                needed = set(PEERS.get(app, set()))
                if app in RELEASED:
                    token, ports, outside = RELEASED_CALLS[app]()
                    needed |= {(released_labels, port) for released_labels, name in released.items() if name == app
                               for port in ports}
                    called = set()
                else:
                    template = next(pod_template(d) for d in workloads(docs)
                                    if pod_template(d)["metadata"].get("labels", {}).get("app") == app)
                    token = template["spec"].get("automountServiceAccountToken") is True
                    called = destinations(template, docs, outside=outside) | STORED_CALLS.get(app, set)()
                    self.assertEqual(loads_mail_secret(template) or app in mailing, MAIL in rules,
                                     f"{profile}: {app} reaches the mail relay's ports if and only if it loads its Secret or a job writes it into its settings")
                self.assertEqual(token, API in rules, f"{profile}: {app} reaches the API if and only if it calls it")
                # Outside hosts its settings name are listed, and only listed workloads reach the edge.
                self.assertLessEqual(outside, OUTSIDE.get(app, set()), f"{profile}: {app} calls these outside the cluster")
                self.assertEqual(app in OUTSIDE, EDGE in rules, f"{profile}: {app} reaches port 443 outside if and only if OUTSIDE names its hosts")
                allowed = set()
                for rule in (r for r in rules[1:] if r not in (API, EDGE, MAIL)):
                    self.assertEqual(1, len(rule["to"]), f"{profile}: {app}")
                    self.assertEqual({"podSelector"}, set(rule["to"][0]), f"{profile}: {app} may reach infra pods only")
                    labels = tuple(sorted(rule["to"][0]["podSelector"]["matchLabels"].items()))
                    allowed |= {(labels, port["port"]) for port in rule["ports"]}
                for name in called:
                    if name in RELEASED:
                        selector, port = RELEASED[name]
                        needed.add((tuple(sorted(selector.items())), port))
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


if __name__ == "__main__":
    unittest.main()
