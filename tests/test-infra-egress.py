#!/usr/bin/env python3
"""Outbound traffic from infra (TODO §6, default-deny egress staged per service):
each workload limited so far may reach cluster DNS, the infra Services its *_URL
settings name, on the port each listens on, and, only if it mounts a service account
token, the Kubernetes API's port; nothing else. A URL added to the job without its
rule fails here before the job fails in production."""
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
           "kibana", "postgres", "mongodb", "redis", "kafka", "kafka-controller", "logstash", "apm-gateway"}
# Services of releases outside this chart: their pods' labels and the port clients call.
RELEASED = {"vault": ({"app.kubernetes.io/instance": "vault", "app.kubernetes.io/name": "vault", "component": "server"}, 8200)}
DNS = {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
               "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
       "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]}
# Calls no setting of the pod names: Kafka brokers replicate from each other on the
# broker listener, at addresses the controllers hand out.
PEERS = {"kafka": {((("app", "kafka"),), 9092)}}
# The API server's addresses are the control planes', different on every installation.
API = {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"port": 6443, "protocol": "TCP"}]}


def render(profile):
    values = {}
    if profile == "ha":
        values.update(yaml.safe_load((ROOT / "config/application-data-values.yaml").read_text()))
        values["applicationData"]["kafkaBrokers"] = [{"id": 0, "host": "100.100.0.10", "port": 30940}]
        values["highAvailabilityEnabled"] = True
    with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
        json.dump(values, handle)
        handle.flush()
        output = subprocess.check_output(["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--set", BASE,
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
    """Addresses a container is told to call: *_URL, *_ADDR, *_URI and *_HOSTS settings
    (links in alerts excluded) and --option=URL or --option=host:port arguments."""
    for variable in container.get("env", []):
        if variable["name"].endswith(("_URL", "_ADDR", "_URI", "_HOSTS")) and "RUNBOOK" not in variable["name"] \
                and "value" in variable:
            yield from URL.findall(variable["value"]) or [variable["value"]]
        # Kafka's controller quorum: id@host:port, comma-separated.
        if variable["name"].endswith("_VOTERS") and "value" in variable:
            yield from (voter.partition("@")[2] for voter in variable["value"].split(",") if "@" in voter)
    for argument in container.get("args", []) + container.get("command", []):
        value = argument.partition("=")[2]
        if re.match(r"^[a-z][a-z0-9+.-]*://", value) or re.fullmatch(r"[a-z0-9.-]+:\d+", value):
            yield value


def mounted_addresses(template, docs):
    """In-cluster URLs in the ConfigMaps a pod mounts: proxy configurations and the
    scripts' own defaults. Outside links in them (documentation, runbooks) are not
    calls the pod makes on its own, so only cluster names count here."""
    names = {volume["configMap"]["name"] for volume in template["spec"].get("volumes", []) if "configMap" in volume}
    for doc in infra(docs, "ConfigMap"):
        if doc["metadata"]["name"] in names:
            for text in (doc.get("data") or {}).values():
                yield from URL.findall(text)
                # host:port settings in quotes (Logstash's bootstrap_servers, for one).
                yield from re.findall(r'"([a-z0-9.-]+:\d+)"', text)


def destinations(template, docs=(), zone="internal.example.com"):
    """The infra Service names a pod is told to call."""
    names = set()

    def add(address, strict):
        host = urlparse(address if "://" in address else "tcp://" + address).hostname or ""
        if host in ("localhost", "127.0.0.1") or not re.fullmatch(r"[a-z0-9.-]+", host):
            return
        for suffix in ("." + zone, ".infra.svc.cluster.local", ".infra.svc"):
            if host.endswith(suffix):
                host = host[:-len(suffix)]
                break
        else:
            if "." in host:
                if strict:
                    raise AssertionError(f"{address} is outside the cluster")
                return
        # A StatefulSet pod behind its headless Service: pod-0.service.
        names.add(host.rsplit(".", 1)[-1])

    for container in template["spec"].get("initContainers", []) + template["spec"]["containers"]:
        for address in addresses(container):
            add(address, strict=True)
    for address in mounted_addresses(template, docs):
        add(address, strict=False)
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
            limited = {p["spec"]["podSelector"]["matchLabels"]["app"]: p for p in infra(docs, "NetworkPolicy")
                       if p["spec"].get("policyTypes") == ["Egress"]}
            self.assertEqual(LIMITED, set(limited), profile)
            services = {s["metadata"]["name"]: s for s in infra(docs, "Service")}
            for app, policy in limited.items():
                template = next(pod_template(d) for d in workloads(docs)
                                if pod_template(d)["metadata"].get("labels", {}).get("app") == app)
                rules = policy["spec"]["egress"]
                self.assertEqual(DNS, rules[0], f"{profile}: {app} must reach cluster DNS first")
                token = template["spec"].get("automountServiceAccountToken") is True
                self.assertEqual(token, API in rules, f"{profile}: {app} reaches the API if and only if it mounts a token")
                allowed = set()
                for rule in (r for r in rules[1:] if r != API):
                    self.assertEqual(1, len(rule["to"]), f"{profile}: {app}")
                    self.assertEqual({"podSelector"}, set(rule["to"][0]), f"{profile}: {app} may reach infra pods only")
                    labels = tuple(sorted(rule["to"][0]["podSelector"]["matchLabels"].items()))
                    allowed |= {(labels, port["port"]) for port in rule["ports"]}
                needed = set(PEERS.get(app, set()))
                for name in destinations(template, docs):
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
