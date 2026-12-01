#!/usr/bin/env python3
"""The disk space behind the storage profile choice (scripts/lib/longhorn_space.py):
only schedulable disks of schedulable nodes count, less their reserve; each
profile's line in the setup hub says what it survives and, when Longhorn's disks
can be read, the data that fits, in English and French."""
from pathlib import Path
import sys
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


if __name__ == "__main__":
    unittest.main()
