#!/usr/bin/env python3
"""Guard for every workload in the chart's manifests: each container and init
container forbids privilege escalation, drops all capabilities, is not
privileged and declares its resources, unless it is listed below with the
reason; and only the workloads that call the Kubernetes API mount a service
account token; every Job has a deadline. A new workload that forgets either
fails here instead of reaching the cluster."""
from pathlib import Path
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKLOADS = ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob")
# (manifest, workload, container): why it keeps the default capabilities.
EXCEPTIONS = {
    ("k8s/platform/gitlab.yaml", "gitlab", "gitlab"):
        "GitLab Omnibus starts its own root services (nginx, Puma, Sidekiq, Gitaly) and drops privileges itself",
}


# Workloads that call the Kubernetes API, so they mount a service account token.
TOKEN_USERS = {
    ("k8s/corp/postgres-bootstrap.yaml", "corp-postgres-bootstrap"),
    ("k8s/platform/checkpoint-expiry.yaml", "checkpoint-expiry"), ("k8s/platform/elk.yaml", "elasticsearch-security-bootstrap"),
    ("k8s/platform/elk.yaml", "kibana-keycloak-user-sync"), ("k8s/platform/gitlab-registry-retention.yaml", "gitlab-registry-retention"),
    ("k8s/platform/gitlab-runner.yaml", "gitlab-runner"),
    ("k8s/platform/homepage.yaml", "homepage"), ("k8s/platform/logging-agent.yaml", "fluent-bit"),
    ("k8s/platform/logging-agent.yaml", "kubernetes-events"), ("k8s/platform/monitoring.yaml", "kube-state-metrics"),
    ("k8s/platform/monitoring.yaml", "prometheus"), ("k8s/platform/monitoring.yaml", "grafana"),
    ("k8s/platform/portainer.yaml", "portainer"), ("k8s/platform/reloader.yaml", "reloader"),
    ("k8s/platform/sonar-apps-discovery.yaml", "sonar-apps-discovery"), ("k8s/platform/volume-snapshots.yaml", "snapshot-controller"),
    ("k8s/addons/descheduler-run-job.yaml", "descheduler-manual-"),
}


def pods():
    for directory in ("base", "platform", "corp", "datastores", "addons"):
        for path in sorted((ROOT / "k8s" / directory).glob("*.yaml")):
            for document in yaml.safe_load_all(path.read_text().replace("{{", "").replace("}}", "")):
                if not isinstance(document, dict) or document.get("kind") not in WORKLOADS:
                    continue
                spec = document.get("spec") or {}
                if document["kind"] == "CronJob":
                    spec = spec.get("jobTemplate", {}).get("spec", {})
                metadata = document["metadata"]
                yield (str(path.relative_to(ROOT)), metadata.get("name") or metadata.get("generateName"),
                       (spec.get("template") or {}).get("spec") or {})


# Images that write into their own installation at start (generated configuration,
# keystores, plugins), so their root filesystem stays writable.
WRITABLE_ROOT = {
    ("k8s/platform/elk.yaml", "elasticsearch", "elasticsearch"): "Elasticsearch writes its keystore and configuration",
    ("k8s/platform/elk.yaml", "logstash", "logstash"): "Logstash writes its settings and keystore",
    ("k8s/platform/elk.yaml", "kibana", "kibana"): "Kibana writes optimised bundles and its keystore",
    ("k8s/platform/gitlab.yaml", "gitlab", "gitlab"): "GitLab Omnibus reconfigures itself at every start",
    ("k8s/platform/keycloak.yaml", "keycloak", "keycloak"): "Keycloak's start builds its server under /opt/keycloak",
    ("k8s/platform/mail-relay.yaml", "mail-relay", "postfix"): "the image writes Postfix's configuration at start",
}


# Containers that run as root, and why.
ROOT_USERS = {
    ("k8s/platform/gitlab.yaml", "gitlab", "gitlab"): "GitLab Omnibus starts its services as root",
    ("k8s/platform/host-package-scan.yaml", "host-package-scan", "scan"): "reads every server's package database",
    ("k8s/platform/k3s-certificates.yaml", "k3s-certificates", "check"): "reads K3s's root-only certificates",
    ("k8s/platform/logging-agent.yaml", "fluent-bit", "fluent-bit"): "reads the host journal and container logs",
    ("k8s/platform/logging-agent.yaml", "filebeat-lynis", "filebeat"): "reads the root-only Lynis reports",
    ("k8s/platform/mail-relay.yaml", "mail-relay", "postfix"): "Postfix's master runs as root and drops to postfix",
}


def containers():
    for directory in ("base", "platform", "corp", "datastores", "addons"):
        for path in sorted((ROOT / "k8s" / directory).glob("*.yaml")):
            # Helm markers are not YAML; the checks only read the security contexts.
            for document in yaml.safe_load_all(path.read_text().replace("{{", "").replace("}}", "")):
                if not isinstance(document, dict) or document.get("kind") not in WORKLOADS:
                    continue
                spec = document.get("spec") or {}
                if document["kind"] == "CronJob":
                    spec = spec.get("jobTemplate", {}).get("spec", {})
                pod = (spec.get("template") or {}).get("spec") or {}
                for container in (pod.get("containers") or []) + (pod.get("initContainers") or []):
                    metadata = document["metadata"]
                    yield str(path.relative_to(ROOT)), metadata.get("name") or metadata.get("generateName"), container


class Hardening(unittest.TestCase):
    def test_every_container_is_hardened(self):
        problems, seen = [], set()
        for path, workload, container in containers():
            key = (path, workload, container["name"])
            context = container.get("securityContext") or {}
            drops = (context.get("capabilities") or {}).get("drop") or []
            if context.get("allowPrivilegeEscalation") is not False:
                problems.append(f"{key}: allowPrivilegeEscalation is not false")
            if context.get("privileged"):
                problems.append(f"{key}: privileged")
            if "ALL" not in drops:
                if key in EXCEPTIONS:
                    seen.add(key)
                else:
                    problems.append(f"{key}: does not drop all capabilities")
        self.assertEqual([], problems)
        self.assertEqual(set(EXCEPTIONS), seen, "an exception no longer needed must be removed")

    def test_root_filesystems_are_read_only(self):
        writable = {(path, workload, c["name"]) for path, workload, c in containers()
                    if not (c.get("securityContext") or {}).get("readOnlyRootFilesystem")}
        self.assertEqual(set(), writable - set(WRITABLE_ROOT), "mount an emptyDir where it writes, or list it with a reason")
        self.assertEqual(set(), set(WRITABLE_ROOT) - writable, "a listed container is read-only now; remove it")

    def test_seccomp_and_users(self):
        unconfined, root = [], set()
        for path, workload, pod in pods():
            pod_context = pod.get("securityContext") or {}
            for container in (pod.get("containers") or []) + (pod.get("initContainers") or []):
                context = container.get("securityContext") or {}
                profile = (context.get("seccompProfile") or pod_context.get("seccompProfile") or {}).get("type")
                if profile not in ("RuntimeDefault", "Localhost"):
                    unconfined.append((path, workload, container["name"]))
                if not context.get("runAsNonRoot", pod_context.get("runAsNonRoot")):
                    root.add((path, workload, container["name"]))
        self.assertEqual([], unconfined, "every container needs a seccomp profile")
        self.assertEqual(set(), root - set(ROOT_USERS), "set runAsNonRoot, or list the container with a reason")
        self.assertEqual(set(), set(ROOT_USERS) - root, "a listed container runs as non-root now; remove it")

    def test_every_pod_has_a_defined_priority_class(self):
        defined = {document["metadata"]["name"] for directory in ("base", "platform", "corp", "datastores")
                   for path in (ROOT / "k8s" / directory).glob("*.yaml")
                   for document in yaml.safe_load_all(path.read_text().replace("{{", "").replace("}}", "")) if isinstance(document, dict)
                   and document.get("kind") == "PriorityClass"}
        self.assertLessEqual({"platform-critical", "platform-standard", "platform-background"}, defined, defined)
        wrong = [(path, workload, pod.get("priorityClassName")) for path, workload, pod in pods()
                 if pod.get("priorityClassName") not in defined]
        self.assertEqual([], wrong, "set priorityClassName to one of the platform's classes")

    def test_resources_are_declared(self):
        missing = [(path, workload, c["name"]) for path, workload, c in containers()
                   if not (c.get("resources") or {}).get("requests") or not ((c.get("resources") or {}).get("limits") or {}).get("memory")]
        self.assertEqual([], missing)

    def test_only_api_callers_mount_a_token(self):
        mounting = {(path, workload) for path, workload, pod in pods() if pod.get("automountServiceAccountToken") is not False}
        self.assertEqual(set(), mounting - TOKEN_USERS, "set automountServiceAccountToken: false, or list the workload with a reason")
        self.assertEqual(set(), TOKEN_USERS - mounting, "a listed workload no longer mounts a token; remove it")
        argocd_vals = yaml.safe_load((ROOT / "config/argocd-values.yaml").read_text())
        self.assertIs(argocd_vals["redis"]["automountServiceAccountToken"], False)

    def test_every_job_has_a_deadline(self):
        """A Job that hangs (an API or service that never answers) is stopped by
        activeDeadlineSeconds instead of holding its slot and resources forever."""
        unbounded = []
        for directory in ("base", "platform", "corp", "datastores", "addons"):
            for path in sorted((ROOT / "k8s" / directory).glob("*.yaml")):
                for document in yaml.safe_load_all(path.read_text().replace("{{", "").replace("}}", "")):
                    if not isinstance(document, dict) or document.get("kind") not in ("Job", "CronJob"):
                        continue
                    spec = document.get("spec") or {}
                    if document["kind"] == "CronJob":
                        spec = spec.get("jobTemplate", {}).get("spec", {})
                    if not isinstance(spec.get("activeDeadlineSeconds"), int):
                        metadata = document["metadata"]
                        unbounded.append((str(path.relative_to(ROOT)), metadata.get("name") or metadata.get("generateName")))
        self.assertEqual([], unbounded)

    def test_monitoring_exporters_have_readiness_and_liveness_probes(self):
        exporters = {"blackbox-exporter", "elasticsearch-exporter", "kafka-exporter"}
        found = set()
        for path, workload, c in containers():
            if path == "k8s/platform/monitoring.yaml" and workload in exporters:
                found.add(workload)
                self.assertIn("readinessProbe", c, f"{workload} missing readinessProbe")
                self.assertIn("livenessProbe", c, f"{workload} missing livenessProbe")
        self.assertEqual(exporters, found)

    def test_no_unbounded_emptydir_volumes(self):
        unbounded = []
        for directory in ("platform", "corp", "datastores", "templates"):
            for path in sorted((ROOT / "k8s" / directory).glob("*.yaml")):
                for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                    if line.strip() == "emptyDir: {}":
                        unbounded.append(f"{path.relative_to(ROOT)}:{idx}")
        self.assertEqual([], unbounded, "Every emptyDir volume must declare a sizeLimit")

    def test_the_scan_sees_the_workloads(self):
        self.assertGreater(len(list(containers())), 40)


if __name__ == "__main__":
    unittest.main()
