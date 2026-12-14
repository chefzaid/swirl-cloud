#!/usr/bin/env python3
"""Monitoring holds only the rights it uses. Prometheus scrapes each kubelet's
/metrics and /metrics/cadvisor directly (nodes/metrics), verifying the kubelet's
certificate against the cluster CA, and has no nodes/proxy, which would also reach
the kubelet's exec, attach and run endpoints on every node. kube-state-metrics
neither lists nor exports Secrets or ConfigMaps, and every resource it does export
is one its role may list, so no collector fails for want of a right."""
import json
from pathlib import Path
import re
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = {"nodes/proxy", "pods/exec", "pods/attach", "pods/portforward", "secrets", "serviceaccounts/token", "*"}
# kube-state-metrics resource names that differ from the API's, or need a group.
GROUPS = {"certificatesigningrequests": "certificates.k8s.io", "cronjobs": "batch", "jobs": "batch", "daemonsets": "apps",
          "deployments": "apps", "replicasets": "apps", "statefulsets": "apps", "endpointslices": "discovery.k8s.io",
          "horizontalpodautoscalers": "autoscaling", "ingresses": "networking.k8s.io", "networkpolicies": "networking.k8s.io",
          "ingressclasses": "networking.k8s.io", "leases": "coordination.k8s.io", "poddisruptionbudgets": "policy",
          "storageclasses": "storage.k8s.io", "volumeattachments": "storage.k8s.io"}


def documents():
    text = re.sub(r"^( *)# swirl-cloud:file .*$", r"\1{}", (ROOT / "k8s/platform/monitoring.yaml").read_text(), flags=re.M)
    return [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]


def named(kind, name):
    return next(d for d in documents() if d["kind"] == kind and d["metadata"]["name"] == name)


def granted(role):
    return {(group, resource): set(rule["verbs"]) for rule in role["rules"] for group in rule.get("apiGroups", [])
            for resource in rule.get("resources", [])}


class Prometheus(unittest.TestCase):
    def setUp(self):
        self.config = yaml.safe_load((ROOT / "k8s/files/prometheus/prometheus.yml").read_text())

    def test_no_node_proxy_or_secret_rights(self):
        rights = granted(named("ClusterRole", "prometheus"))
        self.assertFalse(FORBIDDEN & {resource for _, resource in rights})
        self.assertEqual({"get", "list", "watch"}, rights[("", "nodes/metrics")])

    def test_kubelets_are_scraped_directly_with_verified_tls(self):
        for name, path in (("kubernetes-nodes", "/metrics"), ("kubernetes-cadvisor", "/metrics/cadvisor")):
            with self.subTest(job=name):
                job = next(j for j in self.config["scrape_configs"] if j["job_name"] == name)
                self.assertEqual("https", job["scheme"])
                self.assertEqual(path, job["metrics_path"])
                self.assertEqual([{"role": "node"}], job["kubernetes_sd_configs"])
                self.assertEqual("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt", job["tls_config"]["ca_file"])
                self.assertNotIn("insecure_skip_verify", job["tls_config"])
                for rule in job["relabel_configs"]:
                    self.assertNotIn(rule.get("target_label"), ("__address__", "__metrics_path__"), rule)
        self.assertNotIn("/proxy", yaml.safe_dump(self.config))


class KubeStateMetrics(unittest.TestCase):
    def setUp(self):
        self.rights = granted(named("ClusterRole", "kube-state-metrics"))
        container = named("Deployment", "kube-state-metrics")["spec"]["template"]["spec"]["containers"][0]
        flags = [a.split("=", 1)[1] for a in container["args"] if a.startswith("--resources=")]
        self.assertEqual(1, len(flags), "without --resources it exports Secrets and ConfigMaps")
        self.resources = flags[0].split(",")

    def test_no_secrets_or_configmaps(self):
        self.assertFalse({"secrets", "configmaps"} & set(self.resources))
        self.assertFalse({"secrets", "configmaps"} & {resource for _, resource in self.rights})
        self.assertFalse(FORBIDDEN & {resource for _, resource in self.rights})

    def test_every_exported_resource_may_be_listed(self):
        self.assertEqual(len(self.resources), len(set(self.resources)))
        for resource in self.resources:
            group = GROUPS.get(resource, "admissionregistration.k8s.io" if "admission" in resource or "webhook" in resource else "")
            with self.subTest(resource=resource):
                self.assertLessEqual({"list", "watch"}, self.rights.get((group, resource), set()))

    def test_every_custom_resource_may_be_listed(self):
        """The node reports the cis-kubernetes check reads (swirl_cloud_trivy_node_infra_failures)."""
        container = named("Deployment", "kube-state-metrics")["spec"]["template"]["spec"]["containers"][0]
        configs = [yaml.safe_load(a.split("=", 1)[1]) for a in container["args"]
                   if a.startswith("--custom-resource-state-config=")]
        self.assertEqual(1, len(configs))
        metrics = set()
        for resource in configs[0]["spec"]["resources"]:
            gvk = resource["groupVersionKind"]
            with self.subTest(kind=gvk["kind"]):
                self.assertLessEqual({"list", "watch"}, self.rights.get((gvk["group"], gvk["kind"].lower() + "s"), set()))
            metrics |= {f"{resource['metricNamePrefix']}_{metric['name']}" for metric in resource["metrics"]}
        catalog = (ROOT / "k8s/files/compliance-controls.yaml").read_text()
        self.assertIn("swirl_cloud_trivy_node_infra_failures", metrics)
        self.assertIn("swirl_cloud_trivy_node_infra_failures", catalog)

    def test_what_the_rules_and_dashboards_read_is_still_exported(self):
        used = set()
        for path in [ROOT / "k8s/files/prometheus/rules.yaml", *sorted((ROOT / "k8s/files/dashboards").glob("*.json"))]:
            used |= set(re.findall(r"\bkube_([a-z]+)_", path.read_text()))
        exported = {resource.rstrip("s") for resource in self.resources} | {"persistentvolumeclaim", "persistentvolume"}
        # kube_reserved_* is K3s's own metric, not kube-state-metrics'.
        self.assertLessEqual(used - {"reserved"}, exported)


class Alertmanager(unittest.TestCase):
    def test_only_the_platforms_own_pods_reach_its_api(self):
        """Its API silences alerts without a sign-in: an application's pod in another
        namespace must not reach it."""
        policy = named("NetworkPolicy", "alertmanager-platform-only")
        self.assertEqual("infra", policy["metadata"]["namespace"])
        self.assertEqual({"matchLabels": {"app": "alertmanager"}}, policy["spec"]["podSelector"])
        self.assertEqual(["Ingress"], policy["spec"]["policyTypes"])
        self.assertEqual([{"from": [{"podSelector": {}}]}], policy["spec"]["ingress"])
        deployment = named("Deployment", "alertmanager")
        self.assertEqual("alertmanager", deployment["spec"]["template"]["metadata"]["labels"]["app"])
        # Every in-cluster client of its API runs in infra.
        clients = []
        for path in sorted((ROOT / "k8s").rglob("*.yaml")):
            if "charts" in path.parts:
                continue
            text = path.read_text()
            if "alertmanager." in text and ":9093" in text:
                cleaned = re.sub(r"^( *)# swirl-cloud:file .*$", r"\1{}", text, flags=re.M)
                if "templates" in path.parts:
                    cleaned = re.sub(r"^\s*\{\{.*\}\}\s*$", "", cleaned, flags=re.M)
                    cleaned = re.sub(r"\{\{[^}]*\}\}", '"template"', cleaned)
                for doc in yaml.safe_load_all(cleaned):
                    if isinstance(doc, dict) and doc.get("kind") in ("Deployment", "CronJob", "Job", "StatefulSet") \
                            and ("alertmanager." in json.dumps(doc) or "ALERTMANAGER_URL" in json.dumps(doc)):
                        clients.append(doc["metadata"]["name"])
                        with self.subTest(path=path.name, workload=doc["metadata"]["name"]):
                            self.assertEqual("infra", doc["metadata"].get("namespace"))
        self.assertLessEqual({"security-detection", "token-expiry", "cloud-control-plane"}, set(clients))


class LonghornUi(unittest.TestCase):
    def test_only_traefik_reaches_the_ui(self):
        """The UI forwards Longhorn's API with no sign-in; another namespace's pod
        must not reach it, only Traefik, which serves it behind single sign-on."""
        policy = named("NetworkPolicy", "longhorn-ui-traefik-only")
        self.assertEqual("longhorn-system", policy["metadata"]["namespace"])
        self.assertEqual({"matchLabels": {"app": "longhorn-ui"}}, policy["spec"]["podSelector"])
        self.assertEqual([{"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "infra"}},
                                     "podSelector": {"matchLabels": {"app.kubernetes.io/name": "traefik"}}}]}],
                         policy["spec"]["ingress"])
        # The platform's route to the UI is Traefik's, behind the SSO gate.
        ingress = (ROOT / "k8s/platform/ingress.yaml").read_text()
        self.assertIn("name: longhorn-frontend", ingress)


if __name__ == "__main__":
    unittest.main()
