#!/usr/bin/env python3
"""Ingress into infra (k8s/templates/infra-ingress.yaml): every pod there refuses
other namespaces unless a policy admits them; infra pods keep reaching each other,
except where a service's own policy admits fewer, which the namespace-wide allow
must not widen. Each service's policy is complete on its own, so applying it before
the rest never cuts the service off, and the namespace-wide pair comes later."""
import ipaddress
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
BASE = "publicDomain=example.com,internalDnsZone=internal.example.com,gitopsRepositoryURL=https://example.com/repo.git,cloudflareAccessTeamName=example"
WAVE = "argocd.argoproj.io/sync-wave"
# Argo CD's chart (config/argocd-values.yaml, outside this chart) narrows these to
# Argo CD's own components or to their metrics port.
ARGOCD_NARROW = {"argocd-application-controller", "argocd-notifications-controller", "argocd-redis", "argocd-repo-server"}
NEW = {"traefik-entry-points", "postgres-clients", "redis-clients", "keycloak-clients", "vault-clients", "mailpit-clients",
       "apm-gateway-clients", "elasticsearch-clients", "logstash-clients", "gitlab-clients", "sonarqube-clients", "prometheus-clients",
       "grafana-clients", "postgres-ha-clients", "kafka-clients"}
INFRA = {"podSelector": {}}
APPLICATIONS = {"namespaceSelector": {"matchLabels": {"swirl-cloud.io/application-workloads": "true"}}}
CORP = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "corp"}}}


def values(profile):
    """The validate-manifests.py value sets this policy differs across."""
    result = {}
    if profile in ("shared", "ha"):
        result.update(yaml.safe_load((ROOT / "config/application-data-values.yaml").read_text()))
        result["applicationData"]["kafkaBrokers"] = [{"id": 0, "host": "100.100.0.10", "port": 30940}]
    if profile == "ha":
        result["highAvailabilityEnabled"] = True
        result.update(yaml.safe_load((ROOT / "config/postgres-ha-values.yaml").read_text()))
        result["postgresHa"]["active"] = True
    return result


def render(profile="standard", extra=()):
    with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
        json.dump(values(profile), handle)
        handle.flush()
        output = subprocess.check_output(["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--set", BASE,
                                          "--values", handle.name, *extra])
    return [doc for doc in yaml.safe_load_all(output) if doc]


def policies(docs):
    return {d["metadata"]["name"]: d for d in docs
            if d["kind"] == "NetworkPolicy" and d["metadata"].get("namespace") == "infra"}


def gateway_policy():
    """The remote-cluster service gateway's policy comes from a script, not the chart:
    it admits node addresses and local environments, never infra's pods."""
    source = (ROOT / "scripts/configure-deployment-environments.py").read_text()
    assert 'object_("NetworkPolicy", "application-service-gateway"' in source
    assert '"from": [{"ipBlock": {"cidr": cidr}} for cidr in cidrs]' in source
    return {"metadata": {"name": "application-service-gateway"},
            "spec": {"podSelector": {"matchLabels": {"app": "application-service-gateway"}}, "ingress": []}}


def admits_all_infra(policy):
    """True when some rule admits every infra pod on every port."""
    everyone = ({}, INFRA, {"namespaceSelector": {}},
                {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "infra"}}})
    return any(not rule.get("ports") and any(source in everyone for source in rule.get("from", [{}]))
               for rule in policy["spec"].get("ingress", []))


def workload_labels(docs):
    return [doc["spec"]["template"]["metadata"].get("labels", {}) for doc in docs
            if doc["kind"] in ("Deployment", "StatefulSet", "DaemonSet") and doc["metadata"].get("namespace") == "infra"]


def excluded(allow, labels):
    """Whether allow-infra-internal's selector leaves out a pod with these labels."""
    return any(item["operator"] == "NotIn" and labels.get(item["key"]) in item["values"]
               for item in allow["spec"]["podSelector"]["matchExpressions"])


def container_ports(docs, selector):
    """Container ports of the chart's infra workloads whose pods match selector."""
    ports = set()
    for doc in docs:
        if doc["kind"] not in ("Deployment", "StatefulSet", "DaemonSet") or doc["metadata"].get("namespace") != "infra":
            continue
        labels = doc["spec"]["template"]["metadata"].get("labels", {})
        if all(labels.get(key) == value for key, value in selector.items()):
            for container in doc["spec"]["template"]["spec"]["containers"]:
                ports.update(port["containerPort"] for port in container.get("ports", []))
    return ports


class InfraIngress(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = {profile: render(profile) for profile in ("standard", "shared", "ha")}

    def test_namespace_denies_by_default_and_infra_reaches_itself(self):
        for profile, docs in self.docs.items():
            found = policies(docs)
            self.assertEqual(found["default-deny-ingress"]["spec"], {"podSelector": {}, "policyTypes": ["Ingress"]}, profile)
            self.assertEqual(found["allow-infra-internal"]["spec"]["ingress"], [{"from": [INFRA]}], profile)

    def test_no_policy_is_widened_by_the_namespace_wide_allow(self):
        for profile, docs in self.docs.items():
            found = policies(docs)
            allow = found["allow-infra-internal"]
            # Egress-only policies (tests/test-infra-egress.py) leave the pods' ingress alone.
            narrow = [p for name, p in found.items() if name not in ("allow-infra-internal", "default-deny-ingress")
                      and p["spec"].get("policyTypes") != ["Egress"] and not admits_all_infra(p)] + [gateway_policy()]
            for policy in narrow:
                labels = policy["spec"]["podSelector"]["matchLabels"]
                self.assertTrue(excluded(allow, labels), f"{profile}: allow-infra-internal widens {policy['metadata']['name']}")
            for name in ARGOCD_NARROW:
                self.assertTrue(excluded(allow, {"app.kubernetes.io/name": name}), name)
            # A pod left out with no narrower policy of its own would be cut off.
            narrow_labels = [p["spec"]["podSelector"]["matchLabels"] for p in narrow]
            running = workload_labels(docs)
            for item in allow["spec"]["podSelector"]["matchExpressions"]:
                for value in item["values"]:
                    if item["key"] == "app.kubernetes.io/name" and value in ARGOCD_NARROW:
                        continue
                    covered = any(labels.get(item["key"]) == value for labels in narrow_labels)
                    present = any(labels.get(item["key"]) == value for labels in running)
                    self.assertTrue(covered or not present, f"{profile}: {item['key']}={value} is left out with no policy")

    def test_kafka_keeps_its_clients_with_or_without_application_data(self):
        standard, shared = policies(self.docs["standard"]), policies(self.docs["shared"])
        self.assertNotIn("kafka-application-access", standard)
        self.assertEqual(standard["kafka-clients"]["spec"]["ingress"][1], {
            "from": [{"namespaceSelector": {"matchExpressions": [
                {"key": "kubernetes.io/metadata.name", "operator": "In", "values": ["apps", "corp"]}]}}],
            "ports": [{"port": 9092, "protocol": "TCP"}, {"port": 9094, "protocol": "TCP"}]})
        self.assertFalse(excluded(standard["allow-infra-internal"], {"app": "kafka"}))
        self.assertNotIn("kafka-clients", shared)
        self.assertIn("kafka-application-access", shared)
        # With applicationData enabled, unauthenticated PLAINTEXT (9092) is restricted strictly
        # to explicit infra Kafka client pods (never arbitrary infra pods, apps, or corp).
        kafka_ing = shared["kafka-application-access"]["spec"]["ingress"]
        for rule in kafka_ing:
            ports = {p["port"] for p in rule.get("ports") or []}
            if 9092 in ports:
                self.assertEqual(
                    rule["from"],
                    [{"podSelector": {"matchExpressions": [{"key": "app", "operator": "In",
                      "values": ["kafka", "kafka-controller", "kafka-exporter", "kafka-ui", "logstash", "keda-operator"]}]}}],
                    "Kafka plaintext port 9092 must only admit explicit infra Kafka client pods",
                )
        ctrl_ing = shared["kafka-controller-access"]["spec"]["ingress"]
        self.assertEqual(
            ctrl_ing,
            [{"from": [{"podSelector": {"matchExpressions": [{"key": "app", "operator": "In",
              "values": ["kafka", "kafka-controller"]}]}}],
              "ports": [{"protocol": "TCP", "port": 9093}]}],
        )
        self.assertTrue(excluded(shared["allow-infra-internal"], {"app": "kafka"}))
        self.assertTrue(excluded(shared["allow-infra-internal"], {"app": "kafka-controller"}))

    def test_each_service_policy_stands_alone_and_comes_first(self):
        for profile, docs in self.docs.items():
            found = policies(docs)
            namespace_wide = {found[name]["metadata"]["annotations"][WAVE] for name in ("allow-infra-internal", "default-deny-ingress")}
            self.assertEqual(namespace_wide, {"-9"})
            # Argo CD applies one wave by kind, then name: the allow lands before the deny.
            self.assertLess("allow-infra-internal", "default-deny-ingress")
            for name in NEW & set(found):
                policy = found[name]
                self.assertEqual(policy["metadata"]["annotations"][WAVE], "-10", name)
                self.assertEqual(policy["spec"]["ingress"][0], {"from": [INFRA]}, f"{name} must admit infra on its own")

    def test_only_traefik_entry_points_admit_any_source(self):
        broad = ({"namespaceSelector": {}}, {"ipBlock": {"cidr": "0.0.0.0/0"}})
        for profile, docs in self.docs.items():
            for name, policy in policies(docs).items():
                for rule in policy["spec"].get("ingress", []):
                    for source in rule.get("from", []):
                        if source in broad:
                            self.assertEqual(name, "traefik-entry-points", f"{profile}: {name} admits {source}")
                            self.assertEqual(rule["ports"], [{"port": 8080, "protocol": "TCP"}, {"port": 8444, "protocol": "TCP"}])
                        self.assertNotIn("::", json.dumps(source), "K3s's policy controller here is IPv4-only")

    def test_no_policy_admits_the_internet(self):
        """K3s forwards web traffic to Traefik's pod past the host firewall, so a
        policy here admitting the Internet would bypass the origin lock: Internet
        sources come only from the Traefik release (scripts/configure-ingress.sh)."""
        private = [ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]
        for profile, docs in self.docs.items():
            found = policies(docs)
            for name, policy in found.items():
                for rule in policy["spec"].get("ingress", []):
                    for source in rule.get("from", []):
                        if "ipBlock" in source:
                            network = ipaddress.ip_network(source["ipBlock"]["cidr"])
                            self.assertTrue(any(network.subnet_of(block) for block in private), f"{profile}: {name} admits {network}")
            self.assertEqual(found["traefik-entry-points"]["spec"]["ingress"][1]["from"],
                             [{"namespaceSelector": {}}] + [{"ipBlock": {"cidr": str(block)}} for block in private], profile)

    def test_admitted_ports_are_ports_the_service_listens_on(self):
        traefik = yaml.safe_load((ROOT / "config/traefik-values.yaml").read_text())["ports"]
        released = {"traefik-entry-points": {traefik["web"]["port"], traefik["websecure"]["port"]},
                    "vault-clients": {8200}}  # The Vault chart's API port (config/vault-values.yaml).
        for profile, docs in self.docs.items():
            for name, policy in policies(docs).items():
                if name not in NEW:
                    continue
                listening = released.get(name) or container_ports(docs, policy["spec"]["podSelector"]["matchLabels"])
                if name == "postgres-ha-clients":
                    listening = {5432, 8000}  # CloudNativePG's instance manager: PostgreSQL and its status API.
                if not listening:
                    # Only a replaced workload may be missing (the single PostgreSQL once HA is active).
                    self.assertEqual((profile, name), ("ha", "postgres-clients"))
                    continue
                for rule in policy["spec"]["ingress"][1:]:
                    for port in rule["ports"]:
                        self.assertIn(port["port"], listening, f"{profile}: {name} admits port {port['port']}")

    def test_application_namespaces_reach_only_data_identity_secrets_and_telemetry(self):
        reached = set()
        for name, policy in policies(self.docs["standard"]).items():
            for rule in policy["spec"].get("ingress", []):
                if APPLICATIONS in rule.get("from", []):
                    reached.add((name, tuple(port["port"] for port in rule["ports"])))
        self.assertEqual(reached, {("postgres-clients", (5432,)), ("redis-clients", (6379,)), ("keycloak-clients", (8080,)),
                                   ("vault-clients", (8200,)), ("clamav-application-access", (3310,)),
                                   ("apm-gateway-clients", (4317, 4318))})
        mailpit = policies(self.docs["standard"])["mailpit-clients"]["spec"]["ingress"][1]
        self.assertEqual(mailpit["from"][0]["namespaceSelector"]["matchExpressions"],
                         [{"key": "swirl-cloud.io/application-environment", "operator": "NotIn", "values": ["prod"]}])
        self.assertEqual(mailpit["ports"], [{"port": 1025, "protocol": "TCP"}])

    def test_monitoring_admits_only_the_platform_repositorys_jobs(self):
        docs = render("standard", ["--set", "gitlabGroupPath=acme/platform,gitlabProjectName=cloud"])
        found = policies(docs)
        expected = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "gitlab-runners"}},
                    "podSelector": {"matchLabels": {"app": "gitlab-ci-job", "project.runner.gitlab.com/name": "cloud",
                                                    "project.runner.gitlab.com/root-namespace": "acme"}}}
        for name in ("prometheus-clients", "grafana-clients", "elasticsearch-clients"):
            self.assertIn(expected, found[name]["spec"]["ingress"][1]["from"], name)
        for name in ("prometheus-clients", "grafana-clients"):
            self.assertEqual(found[name]["spec"]["ingress"][1]["from"], [expected], name)
        # The runner must not let a job overwrite the labels that select it.
        for path in ("k8s/platform/gitlab-runner.yaml",):
            self.assertNotIn("overwrite_allowed", (ROOT / path).read_text())

    def test_trivy_system_admits_only_the_servers_clients_and_prometheus(self):
        """Every namespace running pods denies ingress by default (the segmentation
        control's check); trivy-system's server answers its scan jobs, the host
        package scan and CI jobs, and the operator only Prometheus's scrape."""
        found = {d["metadata"]["name"]: d for d in self.docs["standard"]
                 if d["kind"] == "NetworkPolicy" and d["metadata"].get("namespace") == "trivy-system"}
        self.assertEqual({"default-deny-ingress", "trivy-server-clients", "allow-prometheus"}, set(found))
        self.assertEqual({"podSelector": {}, "policyTypes": ["Ingress"]}, found["default-deny-ingress"]["spec"])
        server = found["trivy-server-clients"]["spec"]
        self.assertEqual([{"port": 4954, "protocol": "TCP"}], server["ingress"][0]["ports"])
        self.assertEqual([{"podSelector": {}},
                          {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "host-agents"}},
                           "podSelector": {"matchLabels": {"app": "host-package-scan"}}},
                          {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "gitlab-runners"}}},
                          {"namespaceSelector": {"matchLabels": {"app.kubernetes.io/managed-by": "swirl-cloud-application-delivery"}}}],
                         server["ingress"][0]["from"])
        metrics = found["allow-prometheus"]["spec"]
        self.assertEqual({"matchLabels": {"app.kubernetes.io/name": "trivy-operator"}}, metrics["podSelector"])
        self.assertEqual([{"port": 8080, "protocol": "TCP"}], metrics["ingress"][0]["ports"])
        self.assertEqual(1, len(metrics["ingress"][0]["from"]))

    def test_longhorn_system_denies_by_default_and_admits_nfs_from_nodes_only(self):
        found = {d["metadata"]["name"]: d for d in self.docs["standard"]
                 if d["kind"] == "NetworkPolicy" and d["metadata"].get("namespace") == "longhorn-system"}
        self.assertEqual({"podSelector": {}, "policyTypes": ["Ingress"]}, found["default-deny-ingress"]["spec"])
        nfs = found["share-manager-nfs"]["spec"]
        self.assertEqual({"matchLabels": {"longhorn.io/component": "share-manager"}}, nfs["podSelector"])
        self.assertEqual([{"port": 2049, "protocol": "TCP"}], nfs["ingress"][0]["ports"])
        sources = [source["ipBlock"]["cidr"] for source in nfs["ingress"][0]["from"]]
        self.assertEqual(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"], sources)
        self.assertTrue(all(ipaddress.ip_network(cidr).is_private for cidr in sources[:3]))

    def test_ha_postgres_has_the_same_clients_plus_its_operator(self):
        self.assertNotIn("postgres-ha-clients", policies(self.docs["standard"]))
        ha = policies(self.docs["ha"])["postgres-ha-clients"]
        plain = policies(self.docs["ha"])["postgres-clients"]
        self.assertEqual(ha["spec"]["podSelector"], {"matchLabels": {"cnpg.io/cluster": "postgres-ha"}})
        self.assertEqual(ha["spec"]["ingress"][1], plain["spec"]["ingress"][1])
        self.assertEqual(ha["spec"]["ingress"][2], {
            "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "cnpg-system"}}}],
            "ports": [{"port": 8000, "protocol": "TCP"}]})
        cluster = next(d for d in self.docs["ha"] if d["kind"] == "Cluster" and d["metadata"]["name"] == "postgres-ha")
        self.assertEqual(cluster["metadata"]["namespace"], "infra")


if __name__ == "__main__":
    unittest.main()
