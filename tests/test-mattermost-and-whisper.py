#!/usr/bin/env python3
"""Tests for opt-in Mattermost 12.2.0 and Whisper ASR v1.9.1 Helm templates (TODO §28, §29)."""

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


class MattermostAndWhisperTemplateTests(unittest.TestCase):
    def test_mattermost_disabled_by_default_and_telemetry_free(self) -> None:
        self.assertEqual(render_template("mattermost.yaml", {}), [])
        docs = render_template("mattermost.yaml", {"chat": {"mattermost": {"enabled": True}}})
        kinds = {d["kind"] for d in docs}
        self.assertTrue({"ExternalSecret", "PersistentVolumeClaim", "ServiceAccount", "Deployment", "Service", "Ingress", "NetworkPolicy"}.issubset(kinds))

        dep = next(d for d in docs if d["kind"] == "Deployment")
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
        c = pod_spec["containers"][0]
        self.assertIn("docker.io/mattermost/mattermost-team-edition:12.2.0@sha256:", c["image"])
        env = {e["name"]: e.get("value") for e in c["env"]}
        self.assertEqual(env["MM_LOGSETTINGS_ENABLEDIAGNOSTICS"], "false")
        self.assertEqual(env["MM_SERVICESETTINGS_ENABLESECURITYFIXALERT"], "false")
        self.assertEqual(env["MM_EMAILSETTINGS_ENABLESIGNUPWITHEMAIL"], "false")

        np = next(d for d in docs if d["kind"] == "NetworkPolicy")
        self.assertNotIn("0.0.0.0/0", yaml.safe_dump(np))

    def test_whisper_disabled_by_default_offline_and_zero_ingress(self) -> None:
        self.assertEqual(render_template("whisper-asr.yaml", {}), [])
        docs = render_template("whisper-asr.yaml", {"aiAssistant": {"whisperAsr": {"enabled": True}}})
        kinds = {d["kind"] for d in docs}
        self.assertTrue({"PersistentVolumeClaim", "ServiceAccount", "Deployment", "Service", "NetworkPolicy"}.issubset(kinds))
        self.assertNotIn("Ingress", kinds)

        dep = next(d for d in docs if d["kind"] == "Deployment")
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertEqual(pod_spec["priorityClassName"], "platform-background")
        self.assertFalse(pod_spec["hostUsers"])
        self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
        c = pod_spec["containers"][0]
        self.assertIn("docker.io/onerahmet/openai-whisper-asr-webservice:v1.9.1@sha256:", c["image"])
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        env = {e["name"]: e.get("value") for e in c["env"]}
        self.assertEqual(env["HF_HUB_OFFLINE"], "1")

        np = next(d for d in docs if d["kind"] == "NetworkPolicy")
        self.assertNotIn("0.0.0.0/0", yaml.safe_dump(np))


if __name__ == "__main__":
    unittest.main()
