#!/usr/bin/env python3
"""Tests for opt-in KEDA 2.21.1 and Pulp 3 3.118.10 Helm templates (TODO §48, §49)."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

BASE_VALUES = {
    "publicDomain": "example.eu",
    "internalDnsZone": "internal.example.eu",
    "gitopsRepositoryURL": "https://git.example.eu/platform/swirl-cloud.git",
    "cloudflareAccessTeamName": "example-team",
    "organizationName": "Example Org",
    "organizationSlug": "example-org",
    "tlsSecretName": "example-tls",
}


def render_template(template_name: str, extra: dict) -> list[dict]:
    values = {**BASE_VALUES, **extra}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=True) as fh:
        json.dump(values, fh)
        fh.flush()
        res = subprocess.run(
            [
                "helm",
                "template",
                "swirl-cloud",
                str(ROOT / "k8s"),
                "-f",
                fh.name,
                "--show-only",
                f"templates/{template_name}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    if res.returncode != 0:
        if "could not find template" in res.stderr or not res.stdout.strip():
            return []
        raise AssertionError(f"helm template failed: {res.stderr}")
    return [doc for doc in yaml.safe_load_all(res.stdout) if doc]


class KedaAndPulpTemplateTests(unittest.TestCase):
    def test_keda_disabled_by_default_and_hardened_when_enabled(self) -> None:
        self.assertEqual(render_template("keda.yaml", {}), [])
        docs = render_template("keda.yaml", {"autoscaling": {"keda": {"enabled": True}}})
        kinds = {d["kind"] for d in docs}
        self.assertTrue({"ServiceAccount", "ClusterRole", "ClusterRoleBinding", "Deployment", "Service", "NetworkPolicy"}.issubset(kinds))

        deploys = {d["metadata"]["name"]: d for d in docs if d["kind"] == "Deployment"}
        self.assertEqual(set(deploys), {"keda-operator", "keda-metrics-apiserver"})
        for name, dep in deploys.items():
            pod_spec = dep["spec"]["template"]["spec"]
            self.assertFalse(pod_spec["hostUsers"], f"{name} must set hostUsers: false")
            self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
            c = pod_spec["containers"][0]
            self.assertIn("@sha256:", c["image"])
            self.assertFalse(c["securityContext"]["allowPrivilegeEscalation"])
            self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
            self.assertEqual(c["securityContext"]["capabilities"]["drop"], ["ALL"])

    def test_pulp_disabled_by_default_and_hardened_when_enabled(self) -> None:
        self.assertEqual(render_template("pulp.yaml", {}), [])
        docs = render_template("pulp.yaml", {"packageProxy": {"pulp": {"enabled": True}}})
        kinds = {d["kind"] for d in docs}
        self.assertTrue({"ExternalSecret", "PersistentVolumeClaim", "ServiceAccount", "Deployment", "Service", "NetworkPolicy"}.issubset(kinds))

        dep = next(d for d in docs if d["kind"] == "Deployment")
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
        c = pod_spec["containers"][0]
        self.assertIn("docker.io/pulp/pulp-minimal:3.118.10@sha256:", c["image"])
        self.assertFalse(c["securityContext"]["allowPrivilegeEscalation"])
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        env = {e["name"]: e.get("value") for e in c["env"]}
        self.assertEqual(env["PULP_ANALYTICS"], "false")

        np = next(d for d in docs if d["kind"] == "NetworkPolicy")
        egress_cidrs = [
            peer["ipBlock"]["cidr"]
            for rule in np["spec"]["egress"]
            for peer in rule.get("to", [])
            if "ipBlock" in peer
        ]
        self.assertEqual(egress_cidrs, ["0.0.0.0/0"])
        self.assertIn("10.0.0.0/8", np["spec"]["egress"][-1]["to"][0]["ipBlock"]["except"])


if __name__ == "__main__":
    unittest.main()
