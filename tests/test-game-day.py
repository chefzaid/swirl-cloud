#!/usr/bin/env python3
"""Guards for ./install.sh --game-day on a stubbed cluster: it refuses prod and
unlabelled namespaces (unless --force), deletes one running pod per
Deployment, reports a deployment that does not recover as a failed drill, and
skips one with no running pod."""
import importlib.util
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("gameday", ROOT / "scripts/game-day.py")
gameday = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gameday)


class Cluster:
    def __init__(self, environment, recovering=("web",)):
        self.environment, self.recovering, self.deleted = environment, set(recovering), []

    def json(self, *args):
        if args[:2] == ("get", "namespace"):
            labels = {} if self.environment is None else {"swirl-cloud.io/application-environment": self.environment}
            return {"metadata": {"labels": labels}}
        if args[:2] == ("get", "ingress"):
            return {"items": [{"spec": {"rules": [{"host": "shop-int.example.com"}]}}]}
        if args[:2] == ("get", "deployments"):
            return {"items": [{"metadata": {"name": name}, "spec": {"selector": {"matchLabels": {"app": name}}}}
                              for name in ("web", "worker", "idle")]}
        if args[:2] == ("get", "pods"):
            app = args[-1].split("=")[1]
            phase = "Pending" if app == "idle" else "Running"
            return {"items": [{"metadata": {"name": f"{app}-1"}, "status": {"phase": phase}}]}
        raise AssertionError(args)

    def run(self, command, **kwargs):
        if "delete" in command:
            self.deleted.append(command[command.index("pod") + 1])
            return mock.Mock(returncode=0)
        if "rollout" in command:
            name = command[command.index("status") + 1].split("/")[1]
            return mock.Mock(returncode=0 if name in self.recovering else 1, stdout="", stderr="")
        raise AssertionError(command)


class GameDay(unittest.TestCase):
    def drill(self, cluster, *argv):
        out = io.StringIO()
        with mock.patch.object(gameday, "kubectl_json", side_effect=cluster.json), \
                mock.patch.object(gameday.subprocess, "run", side_effect=cluster.run), \
                mock.patch.object(gameday, "probe", return_value=True), \
                mock.patch.object(gameday.time, "sleep"), \
                mock.patch("sys.argv", ["game-day.py", *argv]), redirect_stdout(out):
            code = gameday.main()
        return code, out.getvalue()

    def test_prod_and_unlabelled_namespaces_are_refused(self):
        for environment in ("prod", None):
            cluster = Cluster(environment)
            with self.subTest(environment), self.assertRaisesRegex(SystemExit, "game days run outside prod"):
                self.drill(cluster, "--namespace", "apps")
            self.assertEqual([], cluster.deleted)
        cluster = Cluster("prod")
        with self.assertRaisesRegex(SystemExit, "outside prod"):
            self.drill(cluster, "--namespace", "apps", "--force")

    def test_a_deployment_that_does_not_recover_fails_the_drill(self):
        cluster = Cluster("int", recovering=("web",))
        code, out = self.drill(cluster, "--namespace", "apps-int")
        self.assertEqual(1, code)
        self.assertEqual(["web-1", "worker-1"], cluster.deleted, "one pod per Deployment, none for one without a running pod")
        self.assertIn("web: recovered", out)
        self.assertIn("worker: not recovered", out)
        self.assertIn("Drill FAILED", out)

    def test_a_clean_drill_passes(self):
        code, out = self.drill(Cluster(None, recovering=("web", "worker")), "--namespace", "apps-int", "--force")
        self.assertEqual(0, code)
        self.assertIn("Drill passed.", out)
        json.dumps(out)


if __name__ == "__main__":
    unittest.main()
