#!/usr/bin/env python3
"""Tests for opt-in Ollama 0.40.22 and SearXNG 2026.12.12 Helm templates (TODO §28)."""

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


class OllamaAndSearxngTemplateTests(unittest.TestCase):
    def test_ollama_disabled_by_default_zero_ingress_and_zero_egress(self) -> None:
        self.assertEqual(render_template("ollama.yaml", {}), [])
        docs = render_template("ollama.yaml", {"aiAssistant": {"ollama": {"enabled": True}}})
        kinds = {d["kind"] for d in docs}
        self.assertTrue({"PersistentVolumeClaim", "ServiceAccount", "Deployment", "Service", "NetworkPolicy"}.issubset(kinds))
        self.assertNotIn("Ingress", kinds)

        dep = next(d for d in docs if d["kind"] == "Deployment")
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertEqual(pod_spec["priorityClassName"], "platform-background")
        self.assertFalse(pod_spec["hostUsers"])
        self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
        c = pod_spec["containers"][0]
        self.assertIn("docker.io/ollama/ollama:0.40.22@sha256:", c["image"])
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        env = {e["name"]: e.get("value") for e in c["env"]}
        self.assertEqual(env["OLLAMA_KEEP_ALIVE"], "5m")

        # Default allowModelPull=false must have ZERO external egress
        np = next(d for d in docs if d["kind"] == "NetworkPolicy")
        self.assertNotIn("0.0.0.0/0", yaml.safe_dump(np))

        # When allowModelPull=true, TCP 443 excluding RFC1918 is permitted for initial pull
        docs_pull = render_template("ollama.yaml", {"aiAssistant": {"ollama": {"enabled": True, "allowModelPull": True}}})
        np_pull = next(d for d in docs_pull if d["kind"] == "NetworkPolicy")
        self.assertIn("0.0.0.0/0", yaml.safe_dump(np_pull))

    def test_searxng_disabled_by_default_zero_ingress_and_openwebui_only(self) -> None:
        self.assertEqual(render_template("searxng.yaml", {}), [])
        docs = render_template("searxng.yaml", {"aiAssistant": {"searxng": {"enabled": True}}})
        kinds = {d["kind"] for d in docs}
        self.assertTrue({"ExternalSecret", "ConfigMap", "ServiceAccount", "Deployment", "Service", "NetworkPolicy"}.issubset(kinds))
        self.assertNotIn("Ingress", kinds)

        dep = next(d for d in docs if d["kind"] == "Deployment")
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
        c = pod_spec["containers"][0]
        self.assertIn("docker.io/searxng/searxng:2026.12.12-24d2ed53d@sha256:", c["image"])
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])

        cm = next(d for d in docs if d["kind"] == "ConfigMap")
        self.assertIn("limiter: true", cm["data"]["settings.yml"])
        self.assertIn("public_instance: false", cm["data"]["settings.yml"])

        np = next(d for d in docs if d["kind"] == "NetworkPolicy")
        ingress_apps = [
            p["podSelector"]["matchLabels"]["app"]
            for rule in np["spec"]["ingress"]
            for p in rule["from"]
        ]
        self.assertEqual(ingress_apps, ["open-webui"])


if __name__ == "__main__":
    unittest.main()
