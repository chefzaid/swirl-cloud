#!/usr/bin/env python3
"""Parity and syntax guards for ansible/deploy.yml against install-control-plane.sh."""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEPLOY_YML = ROOT / "ansible/deploy.yml"
INSTALL_YML = ROOT / "ansible/install.yml"


class AnsibleDeployParityTests(unittest.TestCase):
    def test_ansible_syntax_check(self) -> None:
        ansible_pb = shutil.which("ansible-playbook")
        if ansible_pb is None:
            self.skipTest("ansible-playbook not installed")
        for pb in (DEPLOY_YML, INSTALL_YML):
            res = subprocess.run(
                [ansible_pb, "-i", "localhost,", "--syntax-check", str(pb)],
                cwd=str(ROOT),
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{pb.name} syntax check failed:\n{res.stdout}\n{res.stderr}")

    def test_deploy_yml_parity_with_install_control_plane(self) -> None:
        raw = DEPLOY_YML.read_text(encoding="utf-8")
        plays = yaml.safe_load(raw)
        self.assertIsInstance(plays, list)
        self.assertGreaterEqual(len(plays), 1)
        play = plays[0]

        # Environment exports TLS_SOURCE and REPOSITORY_SOURCE
        env = play.get("environment") or {}
        self.assertIn("TLS_SOURCE", env)
        self.assertIn("REPOSITORY_SOURCE", env)

        # Required scripts & stages wired into deploy.yml
        for required_snippet in (
            "configure-k3s-audit.sh",
            "configure-k3s-oidc.sh",
            "cert-manager",
            "configure-node-cost.sh",
            "configure-platform-mail.py",
            "--password-stdin",
            "configure-deployment-environments.py",
            "--gitlab",
            "gitlab_projects",
            "configure-outage-watch.py",
            "--if-deployed",
            "configure-first-steps-refresh.sh",
            "verify-platform.py",
            "send-install-report.py",
        ):
            self.assertIn(required_snippet, raw, f"Missing {required_snippet!r} in ansible/deploy.yml")

        # Verify block/always cleanup of rendered_configuration and no_log on mail task
        tasks = play.get("tasks") or []
        block_tasks = [t for t in tasks if isinstance(t, dict) and "block" in t]
        self.assertTrue(block_tasks, "Expected block/always wrapper in ansible/deploy.yml")
        always_yaml = yaml.safe_dump(block_tasks[-1].get("always") or [])
        self.assertIn("rendered_configuration.path", always_yaml)
        self.assertIn("absent", always_yaml)

        mail_tasks = [
            t for t in (block_tasks[-1].get("block") or [])
            if isinstance(t, dict) and "configure-platform-mail.py" in yaml.safe_dump(t)
        ]
        self.assertEqual(len(mail_tasks), 1)
        self.assertTrue(mail_tasks[0].get("no_log"), "Mail relay task must set no_log: true")
        self.assertIn("stdin", mail_tasks[0].get("ansible.builtin.command", {}))


if __name__ == "__main__":
    unittest.main()
