#!/usr/bin/env python3
"""Guards for scripts/reconcile-cluster-topology.sh with a stub kubectl: Longhorn
keeps one copy per worker outside HA and three in HA; HA needs three control
planes and three storage-eligible nodes; a persisted HA mode is inherited and
cannot be dropped without --allow-ha-disable; expected counts and readiness are
checked before anything changes; mixed control-plane scheduling and a
controller-only cluster without a Ready worker are refused; and a reconcile
removes or sets the control-plane taint and records the topology; the Longhorn
Helm step's prerequisites are checked before any node is tainted."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/reconcile-cluster-topology.sh"
KUBECTL = textwrap.dedent("""\
    #!/usr/bin/env bash
    echo "kubectl $*" >> "$FIXTURE/calls"
    case "$*" in
      "cluster-info") exit 0 ;;
      "get nodes -o json") cat "$FIXTURE/nodes.json" ;;
      *"create configmap swirl-cloud-topology"*) echo "$*" > "$FIXTURE/topology" ;;
      *"configmap swirl-cloud-topology"*"highAvailabilityEnabled"*) printf '%s' "${STORED_HA:-}" ;;
      *"configmap swirl-cloud-topology"*"longhornStorageProfileChosen"*) printf '%s' "${STORED_PROFILE_CHOSEN:-}" ;;
      *"configmap swirl-cloud-topology"*"longhornStorageProfile}"*) printf '%s' "${STORED_PROFILE:-}" ;;
      *"configmap swirl-cloud-topology"*"controlPlaneSchedulable"*) printf '%s' "${STORED_SCHEDULABLE:-}" ;;
      "get namespace infra") exit 0 ;;
      *"get settings.longhorn.io default-replica-count"*) [[ -n "${LONGHORN:-}" ]] ;;
      apply*) cat >/dev/null ;;
      taint*|label*) ;;
      *) exit 1 ;;
    esac
    """)


def node(name, control_plane=False, ready=True, tainted=False):
    labels = {"node-role.kubernetes.io/control-plane": "true"} if control_plane else {}
    taints = [{"key": "node-role.kubernetes.io/control-plane", "effect": "NoSchedule"}] if tainted else []
    return {"metadata": {"name": name, "labels": labels}, "spec": {"taints": taints},
            "status": {"conditions": [{"type": "Ready", "status": "True" if ready else "False"}]}}


class Topology(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.directory / "bin").mkdir()
        stub = self.directory / "bin/kubectl"
        stub.write_text(KUBECTL)
        stub.chmod(0o755)
        helm = self.directory / "bin/helm"
        helm.write_text('#!/usr/bin/env bash\necho "helm $*" >> "$FIXTURE/calls"\n')
        helm.chmod(0o755)

    def run_script(self, nodes, *args, **env):
        (self.directory / "nodes.json").write_text(json.dumps({"items": nodes}))
        (self.directory / "calls").write_text("")
        environment = {key: value for key, value in os.environ.items() if key not in ("HIGH_AVAILABILITY_ENABLED", "CLUSTER_NODE_COUNT")}
        environment.update(PATH=f"{self.directory / 'bin'}:{os.environ['PATH']}", FIXTURE=str(self.directory), **env)
        return subprocess.run(["bash", str(SCRIPT), *args], env=environment, capture_output=True, text=True, timeout=60)

    def replicas(self, nodes, **env):
        result = self.run_script(nodes, "--print-longhorn-replicas", **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        return int(result.stdout.strip())

    def refused(self, nodes, says, *args, **env):
        result = self.run_script(nodes, *args, **env)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(says, result.stderr)
        calls = (self.directory / "calls").read_text()
        self.assertNotRegex(calls, r"kubectl (taint|label|apply)", "changed the cluster before refusing")

    def test_longhorn_helm_prerequisites_before_any_taint(self):
        nodes = [node("cp1", True), node("w1")]
        self.refused(nodes, "--longhorn-timeout must be a duration", "--control-plane-schedulable", "false",
                     "--update-longhorn-helm", "--longhorn-timeout", "1200", LONGHORN="1")
        self.refused(nodes, "The Longhorn chart version is required", "--control-plane-schedulable", "false",
                     "--update-longhorn-helm", "--longhorn-chart-version", "", LONGHORN="1")
        # Without Longhorn there is no Helm step, so nothing to refuse.
        result = self.run_script(nodes, "--control-plane-schedulable", "false", "--update-longhorn-helm",
                                 "--longhorn-timeout", "1200")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_storage_profiles(self):
        workers = [node("cp1", True, tainted=True)] + [node(f"w{i}") for i in range(1, 5)]
        # Without a choice: one copy per storage node up to three.
        self.assertEqual(self.replicas([node("cp1", True)]), 1)
        self.assertEqual(self.replicas([node("cp1", True, tainted=True), node("w1"), node("w2")]), 2)
        self.assertEqual(self.replicas(workers), 3)
        for profile, copies in (("capacity", 1), ("two-copies", 2), ("three-copies", 3)):
            self.assertEqual(self.replicas(workers, LONGHORN_STORAGE_PROFILE=profile), copies)
        # A recorded choice is kept until another is given.
        self.assertEqual(self.replicas(workers, STORED_PROFILE="capacity", STORED_PROFILE_CHOSEN="true"), 1)
        self.assertEqual(self.replicas(workers, STORED_PROFILE="capacity", STORED_PROFILE_CHOSEN="false"), 3)
        self.assertEqual(self.replicas(workers, STORED_PROFILE="capacity", STORED_PROFILE_CHOSEN="true",
                                       LONGHORN_STORAGE_PROFILE="two-copies"), 2)
        self.refused([node("cp1", True)], "only 1 storage node(s) exist", "--print-longhorn-replicas",
                     LONGHORN_STORAGE_PROFILE="two-copies")
        self.refused(workers, "must be capacity, two-copies or three-copies", LONGHORN_STORAGE_PROFILE="four-copies")
        planes = [node(f"cp{i}", True) for i in range(1, 4)]
        self.assertEqual(self.replicas(planes, HIGH_AVAILABILITY_ENABLED="true"), 3)
        self.refused(planes, "HA keeps three copies", "--print-longhorn-replicas", HIGH_AVAILABILITY_ENABLED="true",
                     LONGHORN_STORAGE_PROFILE="two-copies")
        # A reconcile records the profile and whether it was chosen.
        result = self.run_script(workers, "--control-plane-schedulable", "false", "--storage-profile", "two-copies")
        self.assertEqual(result.returncode, 0, result.stderr)
        topology = (self.directory / "topology").read_text()
        self.assertIn("longhornStorageProfile=two-copies", topology)
        self.assertIn("longhornStorageProfileChosen=true", topology)

    def test_offline_calculator(self):
        for workers, expected in (("0", "1"), ("1", "1"), ("2", "2"), ("4", "3")):
            result = subprocess.run(["bash", str(SCRIPT), "--replicas-for-worker-count", workers], capture_output=True, text=True)
            self.assertEqual(result.stdout.strip(), expected)
        self.assertNotEqual(subprocess.run(["bash", str(SCRIPT), "--replicas-for-worker-count", "-1"], capture_output=True).returncode, 0)

    def test_one_copy_per_worker_outside_ha(self):
        self.assertEqual(self.replicas([node("cp1", True)]), 1)
        self.assertEqual(self.replicas([node("cp1", True, tainted=True), node("w1"), node("w2")]), 2)

    def test_three_copies_in_ha_on_enough_nodes(self):
        planes = [node(f"cp{i}", True) for i in range(1, 4)]
        self.assertEqual(self.replicas(planes, HIGH_AVAILABILITY_ENABLED="true"), 3)
        self.refused(planes[:1] + [node("w1"), node("w2")], "three registered control-plane", "--print-longhorn-replicas",
                     HIGH_AVAILABILITY_ENABLED="true")
        # Controller-only control planes do not hold data: two workers are not enough.
        tainted = [node(f"cp{i}", True, tainted=True) for i in range(1, 4)]
        self.refused(tainted + [node("w1"), node("w2")], "three registered storage-eligible", "--print-longhorn-replicas",
                     HIGH_AVAILABILITY_ENABLED="true")
        self.assertEqual(self.replicas(tainted + [node(f"w{i}") for i in range(1, 4)], HIGH_AVAILABILITY_ENABLED="true"), 3)

    def test_a_persisted_ha_mode_is_kept(self):
        planes = [node(f"cp{i}", True) for i in range(1, 4)]
        self.assertEqual(self.replicas(planes, STORED_HA="true"), 3)
        self.refused(planes, "--allow-ha-disable", "--print-longhorn-replicas", STORED_HA="true", HIGH_AVAILABILITY_ENABLED="false")
        self.refused(planes, "requires explicit HIGH_AVAILABILITY_ENABLED=false", "--allow-ha-disable")
        result = self.run_script(planes, "--print-longhorn-replicas", "--allow-ha-disable", STORED_HA="true",
                                 HIGH_AVAILABILITY_ENABLED="false")
        # Three control planes still hold the data: the default keeps three copies.
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "3"), result.stderr)
        self.refused(planes, "must be true or false", STORED_HA="maybe")

    def test_counts_and_readiness_are_checked_first(self):
        nodes = [node("cp1", True), node("w1"), node("w2", ready=False)]
        self.refused(nodes, "Expected 2 registered nodes", "--expected-node-count", "2")
        self.refused(nodes, "Expected 3 Ready nodes", "--expected-node-count", "3")
        self.refused(nodes, "Expected 3 registered control-plane", "--expected-control-plane-count", "3")
        for bad in (("--expected-control-plane-count", "2"), ("--expected-node-count", "0"),
                    ("--expected-node-count", "1", "--expected-control-plane-count", "3"),
                    ("--control-plane-schedulable", "sometimes")):
            with self.subTest(bad):
                self.refused(nodes, "[ERROR]", *bad)
        self.refused([node("cp1", True, ready=False)], "No Ready Kubernetes node")

    def test_scheduling_is_preserved_or_refused_when_unclear(self):
        mixed = [node("cp1", True, tainted=True), node("cp2", True), node("cp3", True), node("w1")]
        self.refused(mixed, "scheduling is mixed")
        self.refused([node("cp1", True, tainted=True)], "requires at least one Ready worker")
        self.refused([node("cp1", True)], "requires at least one Ready worker", "--control-plane-schedulable", "false")
        # The recorded choice wins over the taints.
        result = self.run_script(mixed, STORED_SCHEDULABLE="false")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("controller-only", result.stdout)

    def test_a_reconcile_sets_taints_labels_and_records_the_topology(self):
        nodes = [node("cp1", True, tainted=True), node("w1")]
        result = self.run_script(nodes, "--control-plane-schedulable", "true")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = (self.directory / "calls").read_text()
        self.assertIn("kubectl taint nodes cp1 node-role.kubernetes.io/control-plane:NoSchedule-", calls)
        self.assertIn("kubectl label nodes cp1 node.swirl-cloud.io/control-plane-mode=controller-worker --overwrite", calls)
        topology = (self.directory / "topology").read_text()
        self.assertIn("controlPlaneSchedulable=true", topology)
        self.assertIn("highAvailabilityEnabled=false", topology)
        result = self.run_script(nodes, "--control-plane-schedulable", "false")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("kubectl taint nodes cp1 node-role.kubernetes.io/control-plane:NoSchedule --overwrite",
                      (self.directory / "calls").read_text())


if __name__ == "__main__":
    unittest.main()
