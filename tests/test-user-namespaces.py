#!/usr/bin/env python3
"""Guard user namespaces (hostUsers: false, TODO §6, owner decision 2026-12-11):
every platform workload runs in its own Linux user namespace unless it is listed
with its explicit reason (host-level DaemonSets using hostNetwork/hostPID/hostPath,
or later rollout stages not yet migrated)."""
from pathlib import Path
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKLOADS = ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob")

# Workloads that cannot run in a user namespace (hostNetwork/hostPID/hostPath).
HOST_EXEMPT = {
    ("k8s/platform/host-package-scan.yaml", "DaemonSet", "host-package-scan"):
        "reads the host dpkg/APT package database via hostPath",
    ("k8s/platform/k3s-certificates.yaml", "DaemonSet", "k3s-certificates"):
        "reads host K3s TLS certificates via hostPath",
    ("k8s/platform/logging-agent.yaml", "DaemonSet", "fluent-bit"):
        "reads host container logs and systemd journal via hostPath",
    ("k8s/platform/logging-agent.yaml", "DaemonSet", "filebeat-lynis"):
        "reads host Lynis audit reports via hostPath",
    ("k8s/platform/monitoring.yaml", "DaemonSet", "node-exporter"):
        "uses hostNetwork, hostPID and hostPath /proc /sys /",
}

# Workloads queued for Stage 2 (stateful platform/corp + root mail-relay/gitlab)
# and Stage 3 (core datastores) per the staged rollout in TODO.md §6.
STAGED_REMAINING = {
    # Stage 2: stateful platform services, mail-relay, gitlab and corp apps
    ("k8s/platform/clamav.yaml", "StatefulSet", "clamav"): "Stage 2: stateful PVC workload",
    ("k8s/platform/dbgate.yaml", "Deployment", "dbgate"): "Stage 2: stateful PVC workload",
    ("k8s/platform/elk.yaml", "Deployment", "elasticsearch"): "Stage 2: stateful PVC workload",
    ("k8s/platform/gitlab.yaml", "Deployment", "gitlab"): "Stage 2/3: Omnibus multi-service root container with PVCs",
    ("k8s/platform/mail-relay.yaml", "Deployment", "mail-relay"): "Stage 2: root Postfix container",
    ("k8s/platform/monitoring.yaml", "Deployment", "prometheus"): "Stage 2: stateful PVC workload",
    ("k8s/platform/monitoring.yaml", "Deployment", "grafana"): "Stage 2: stateful PVC workload",
    ("k8s/platform/portainer.yaml", "Deployment", "portainer"): "Stage 2: stateful PVC workload",
    ("k8s/platform/sonarqube.yaml", "Deployment", "sonarqube"): "Stage 2: stateful PVC workload",
    ("k8s/platform/vaultwarden.yaml", "Deployment", "vaultwarden"): "Stage 2: stateful PVC workload",
    ("k8s/corp/odoo.yaml", "Deployment", "odoo"): "Stage 2: corp stateful PVC workload",
    ("k8s/corp/zammad.yaml", "Deployment", "zammad"): "Stage 2: corp workload",
    ("k8s/corp/zammad.yaml", "Deployment", "zammad-redis"): "Stage 2: corp workload",
    # Stage 3: core datastores
    ("k8s/datastores/kafka.yaml", "StatefulSet", "kafka-controller"): "Stage 3: core datastore",
    ("k8s/datastores/kafka.yaml", "StatefulSet", "kafka"): "Stage 3: core datastore",
    ("k8s/datastores/mongodb.yaml", "Deployment", "mongodb"): "Stage 3: core datastore",
    ("k8s/datastores/postgres.yaml", "Deployment", "postgres"): "Stage 3: core datastore",
    ("k8s/datastores/postgres.yaml", "Job", "postgres-audit-settings"): "Stage 3: core datastore hook",
    ("k8s/datastores/redis.yaml", "Deployment", "redis"): "Stage 3: core datastore",
}


def iter_workloads():
    for group in ("base", "platform", "datastores", "corp", "addons"):
        for path in sorted((ROOT / "k8s" / group).glob("*.yaml")):
            for doc in yaml.safe_load_all(path.read_text().replace("{{", "").replace("}}", "")):
                if not isinstance(doc, dict) or doc.get("kind") not in WORKLOADS:
                    continue
                kind = doc["kind"]
                name = doc["metadata"].get("name") or doc["metadata"].get("generateName")
                spec = doc.get("spec") or {}
                if kind == "CronJob":
                    spec = spec.get("jobTemplate", {}).get("spec", {})
                pod_spec = (spec.get("template") or {}).get("spec") or {}
                yield (str(path.relative_to(ROOT)), kind, name), pod_spec


class UserNamespacesTests(unittest.TestCase):
    def test_workloads_use_user_namespaces_unless_exempt_or_staged(self):
        exempt_or_staged = set(HOST_EXEMPT) | set(STAGED_REMAINING)
        without_userns = set()
        with_userns = set()

        for key, pod_spec in iter_workloads():
            if pod_spec.get("hostUsers") is False:
                with_userns.add(key)
                self.assertFalse(pod_spec.get("hostNetwork"), f"{key} cannot combine hostUsers: false with hostNetwork")
                self.assertFalse(pod_spec.get("hostPID"), f"{key} cannot combine hostUsers: false with hostPID")
                self.assertFalse(pod_spec.get("hostIPC"), f"{key} cannot combine hostUsers: false with hostIPC")
            else:
                without_userns.add(key)

        self.assertEqual(
            set(),
            without_userns - exempt_or_staged,
            "New or migrated workloads must set hostUsers: false (or list an explicit reason in HOST_EXEMPT)",
        )
        self.assertEqual(
            set(),
            exempt_or_staged - without_userns,
            "Remove workloads from HOST_EXEMPT/STAGED_REMAINING once they enable hostUsers: false",
        )
        self.assertGreaterEqual(len(with_userns), 38)


if __name__ == "__main__":
    unittest.main()
