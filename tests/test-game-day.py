#!/usr/bin/env python3
"""Guards for ./install.sh --game-day on a stubbed cluster: it refuses prod and
unlabelled namespaces (unless --force), requires --disposable-host for
cluster-wide scenarios (dns-failure, node-loss, storage-degradation) unless
--plan, supports dry-run --plan, deletes one running pod per Deployment,
drains only non-control-plane workers and always uncordons in finally, and
requires healthy multi-replica Longhorn volumes for storage-degradation."""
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
    def __init__(self, environment, recovering=("web",), nodes=None, volumes=None, replicas=None):
        self.environment, self.recovering = environment, set(recovering)
        self.deleted, self.drained, self.uncordoned, self.deleted_replicas = [], [], [], []
        self.nodes = nodes if nodes is not None else [
            {"metadata": {"name": "cp-1", "labels": {"node-role.kubernetes.io/control-plane": "true"}},
             "status": {"conditions": [{"type": "Ready", "status": "True"}]}},
            {"metadata": {"name": "worker-1", "labels": {}},
             "status": {"conditions": [{"type": "Ready", "status": "True"}]}},
        ]
        self.volumes = volumes if volumes is not None else [
            {"metadata": {"name": "pvc-app-1"}, "spec": {"numberOfReplicas": 2},
             "status": {"robustness": "healthy", "state": "attached"}}
        ]
        self.replicas = replicas if replicas is not None else [
            {"metadata": {"name": "pvc-app-1-r-a"}, "spec": {"volumeName": "pvc-app-1"},
             "status": {"currentState": "running"}},
            {"metadata": {"name": "pvc-app-1-r-b"}, "spec": {"volumeName": "pvc-app-1"},
             "status": {"currentState": "running"}},
        ]
        self._vol_polls = 0

    def json(self, *args):
        if args[:2] == ("get", "namespace"):
            labels = {} if self.environment is None else {"swirl-cloud.io/application-environment": self.environment}
            return {"metadata": {"labels": labels}}
        if args[:2] == ("get", "ingress"):
            return {"items": [{"spec": {"rules": [{"host": "shop-int.example.com"}]}}]}
        if args[:2] == ("get", "deployments"):
            return {"items": [{"metadata": {"name": name}, "spec": {"selector": {"matchLabels": {"app": name}}}}
                              for name in ("web", "worker", "idle")]}
        if args[:2] == ("get", "deployment") and args[2:] == ("-n", "kube-system", "coredns"):
            return {"metadata": {"name": "coredns"}, "spec": {"replicas": 2}}
        if args[:2] == ("get", "pods") and "-n" in args and "kube-system" in args:
            return {"items": [{"metadata": {"name": "coredns-1"}, "status": {"phase": "Running"}}]}
        if args[:2] == ("get", "pods"):
            app = args[-1].split("=")[1]
            phase = "Pending" if app == "idle" else "Running"
            return {"items": [{"metadata": {"name": f"{app}-1"}, "status": {"phase": phase}}]}
        if args[:2] == ("get", "nodes"):
            return {"items": self.nodes}
        if args[:2] == ("get", "volumes.longhorn.io") and len(args) == 4:
            return {"items": self.volumes}
        if args[:2] == ("get", "volumes.longhorn.io") and len(args) == 5:
            self._vol_polls += 1
            return self.volumes[0]
        if args[:2] == ("get", "replicas.longhorn.io"):
            if self._vol_polls >= 1:
                return {"items": [
                    {"metadata": {"name": "pvc-app-1-r-b"}, "spec": {"volumeName": "pvc-app-1"}, "status": {"currentState": "running"}},
                    {"metadata": {"name": "pvc-app-1-r-c"}, "spec": {"volumeName": "pvc-app-1"}, "status": {"currentState": "running"}},
                ]}
            return {"items": self.replicas}
        raise AssertionError(args)

    def run(self, command, **kwargs):
        if "delete" in command and "pod" in command:
            self.deleted.append(command[command.index("pod") + 1])
            return mock.Mock(returncode=0)
        if "delete" in command and "replicas.longhorn.io" in command:
            self.deleted_replicas.append(command[command.index("replicas.longhorn.io") + 1])
            return mock.Mock(returncode=0)
        if "rollout" in command:
            name = command[command.index("status") + 1].split("/")[1]
            return mock.Mock(returncode=0 if name in self.recovering else 1, stdout="", stderr="")
        if "drain" in command:
            self.drained.append(command[command.index("drain") + 1])
            return mock.Mock(returncode=0, stdout="", stderr="")
        if "uncordon" in command:
            self.uncordoned.append(command[command.index("uncordon") + 1])
            return mock.Mock(returncode=0, stdout="", stderr="")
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

    def test_plan_mode_changes_nothing(self):
        cluster = Cluster("int")
        code, out = self.drill(cluster, "--namespace", "apps-int", "--plan")
        self.assertEqual(0, code)
        self.assertEqual([], cluster.deleted)
        self.assertIn("[PLAN] Would delete apps-int/web-1", out)
        self.assertIn("No changes made.", out)

    def test_cluster_wide_scenarios_require_disposable_host_unless_plan(self):
        for scenario in ("dns-failure", "node-loss", "storage-degradation"):
            cluster = Cluster("int")
            with self.subTest(scenario=scenario), self.assertRaisesRegex(SystemExit, "--disposable-host"):
                self.drill(cluster, "--scenario", scenario, "--namespace", "apps-int")
            code, out = self.drill(cluster, "--scenario", scenario, "--namespace", "apps-int", "--plan")
            self.assertEqual(0, code)
            self.assertIn("No changes made.", out)
            self.assertEqual([], cluster.deleted)
            self.assertEqual([], cluster.drained)
            self.assertEqual([], cluster.deleted_replicas)

    def test_dns_failure_restarts_coredns_on_disposable_host(self):
        cluster = Cluster("int", recovering=("coredns",))
        code, out = self.drill(cluster, "--scenario", "dns-failure", "--namespace", "apps-int", "--disposable-host")
        self.assertEqual(0, code)
        self.assertEqual(["coredns-1"], cluster.deleted)
        self.assertIn("kube-system/coredns: recovered", out)

    def test_node_loss_refuses_single_node_and_control_plane_and_always_uncordons(self):
        single = Cluster("int", nodes=[{"metadata": {"name": "cp-1", "labels": {"node-role.kubernetes.io/control-plane": "true"}},
                                        "status": {"conditions": [{"type": "Ready", "status": "True"}]}}])
        with self.assertRaisesRegex(SystemExit, "fewer than 2 nodes"):
            self.drill(single, "--scenario", "node-loss", "--namespace", "apps-int", "--disposable-host")

        multi = Cluster("int", recovering=("web", "worker", "idle"))
        with self.assertRaisesRegex(SystemExit, "control-plane node"):
            self.drill(multi, "--scenario", "node-loss", "--namespace", "apps-int", "--node", "cp-1", "--disposable-host")

        code, out = self.drill(multi, "--scenario", "node-loss", "--namespace", "apps-int", "--disposable-host")
        self.assertEqual(0, code)
        self.assertEqual(["worker-1"], multi.drained)
        self.assertEqual(["worker-1"], multi.uncordoned)
        self.assertIn("node worker-1: recovered", out)

        failing = Cluster("int", recovering=("web",))
        code, _ = self.drill(failing, "--scenario", "node-loss", "--namespace", "apps-int", "--disposable-host")
        self.assertEqual(1, code)
        self.assertEqual(["worker-1"], failing.uncordoned, "worker must be uncordoned even on failure")

    def test_storage_degradation_requires_multi_replica_and_times_rebuild(self):
        single_rep = Cluster("int", volumes=[{"metadata": {"name": "pvc-1"}, "spec": {"numberOfReplicas": 1},
                                              "status": {"robustness": "healthy", "state": "attached"}}])
        with self.assertRaisesRegex(SystemExit, "multi-replica"):
            self.drill(single_rep, "--scenario", "storage-degradation", "--namespace", "apps-int", "--disposable-host")

        multi_rep = Cluster("int")
        code, out = self.drill(multi_rep, "--scenario", "storage-degradation", "--namespace", "apps-int", "--disposable-host")
        self.assertEqual(0, code)
        self.assertEqual(["pvc-app-1-r-a"], multi_rep.deleted_replicas)
        self.assertIn("volume pvc-app-1: recovered", out)


if __name__ == "__main__":
    unittest.main()
