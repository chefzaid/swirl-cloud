#!/usr/bin/env python3
"""Guard for every workload in the chart's manifests: each container and init
container forbids privilege escalation, drops all capabilities and is not
privileged, unless it is listed below with the reason. A new workload that
forgets its security context fails here instead of reaching the cluster."""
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

    def test_the_scan_sees_the_workloads(self):
        self.assertGreater(len(list(containers())), 40)


if __name__ == "__main__":
    unittest.main()
