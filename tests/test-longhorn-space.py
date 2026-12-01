#!/usr/bin/env python3
"""The disk space behind the storage profile choice (scripts/lib/longhorn_space.py):
only schedulable disks of schedulable nodes count, less their reserve; each
profile's line in the setup hub says what it survives and, when Longhorn's disks
can be read, the data that fits, in English and French; the Capacity Planning
dashboard's space per profile counts only disks of nodes Longhorn schedules on."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import longhorn_space  # noqa: E402
import tui_i18n  # noqa: E402

GIB = 2 ** 30


def node(scheduling=True, disk_scheduling=True, maximum=1000, reserved=200):
    return {"spec": {"allowScheduling": scheduling, "disks": {"d": {"allowScheduling": disk_scheduling,
                                                                    "storageReserved": reserved * GIB}}},
            "status": {"diskStatus": {"d": {"storageMaximum": maximum * GIB}}}}


class Space(unittest.TestCase):
    def test_only_schedulable_disks_count(self):
        nodes = [node(), node(), node(scheduling=False), node(disk_scheduling=False)]
        self.assertEqual((1600, 1600), longhorn_space.storage_space(nodes, 1))
        self.assertEqual((1600, 800), longhorn_space.storage_space(nodes, 2))
        self.assertEqual((1600, 533), longhorn_space.storage_space(nodes, 3))
        self.assertEqual((0, 0), longhorn_space.storage_space([node(maximum=100, reserved=200)], 1))

    def test_hub_notes_with_and_without_disks(self):
        notes = longhorn_space.profile_notes([node(), node()])
        self.assertEqual("about 1600 GiB for data, survives no disk or node loss", notes["capacity"])
        self.assertEqual("about 800 GiB for data, survives the loss of one node", notes["two-copies"])
        self.assertEqual("about 533 GiB for data, survives the loss of two nodes", notes["three-copies"])
        self.assertEqual(longhorn_space.SURVIVES, longhorn_space.profile_notes(None))
        tui_i18n.set_language("fr")
        try:
            self.assertEqual("environ 800 Gio de données, résiste à la perte d'un nœud", tui_i18n.t(notes["two-copies"]))
            self.assertEqual("résiste à la perte de deux nœuds", tui_i18n.t(longhorn_space.SURVIVES["three-copies"]))
        finally:
            tui_i18n.set_language("en")


    @unittest.skipUnless(shutil.which("promtool"), "promtool is needed")
    def test_the_dashboard_counts_schedulable_nodes_per_profile(self):
        dashboard = json.loads((ROOT / "k8s/files/dashboards/capacity-planning.json").read_text())
        panel = next(p for p in dashboard["panels"] if p["title"] == "Space for data by storage profile")
        self.assertEqual(["capacity (1 copy)", "two-copies", "three-copies"], [t["legendFormat"] for t in panel["targets"]])
        rules = "groups:\n- name: dashboard\n  rules:\n" + "".join(
            f"  - record: space:{i}\n    expr: {json.dumps(t['expr'])}\n" for i, t in enumerate(panel["targets"]))
        series = []
        for node, scheduling in (("a", 1), ("b", 1), ("c", 0)):
            labels = f'job="longhorn",node="{node}",pod="manager-{node}"'
            series += [(f"longhorn_node_storage_capacity_bytes{{{labels}}}", 1000 * GIB),
                       (f"longhorn_node_storage_reservation_bytes{{{labels}}}", 200 * GIB),
                       (f'longhorn_node_status{{{labels},condition="allowScheduling",condition_reason=""}}', scheduling)]
        inputs = "".join(f"      - series: '{name}'\n        values: '{value}x3'\n" for name, value in series)
        checks = "".join(f"      - expr: space:{i}\n        eval_time: 2m\n        exp_samples: [{{labels: 'space:{i}', value: {1600 * GIB // (i + 1)}}}]\n"
                         for i in range(2))
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "rules.yaml").write_text(rules)
            Path(directory, "test.yaml").write_text("rule_files: [rules.yaml]\nevaluation_interval: 1m\ntests:\n  - interval: 1m\n"
                                                    "    input_series:\n" + inputs + "    promql_expr_test:\n" + checks)
            result = subprocess.run(["promtool", "test", "rules", "test.yaml"], cwd=directory, capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
