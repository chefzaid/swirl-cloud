#!/usr/bin/env python3
"""Structural checks for shipped Grafana dashboards under k8s/files/dashboards/."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
DASHBOARDS_DIR = ROOT / "k8s/files/dashboards"


def _walk_panels(panels):
    for panel in panels or []:
        yield panel
        yield from _walk_panels(panel.get("panels"))


class GrafanaDashboardTests(unittest.TestCase):
    def test_dashboards_have_unique_uids_panel_ids_ref_ids_and_non_overlapping_layout(self):
        files = sorted(DASHBOARDS_DIR.glob("*.json"))
        self.assertGreater(len(files), 0, "Expected at least one Grafana dashboard JSON file")

        seen_uids: dict[str, str] = {}
        for path in files:
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict, f"{path.name}: top-level JSON must be an object")

            uid = data.get("uid")
            self.assertTrue(isinstance(uid, str) and uid.strip(), f"{path.name}: missing dashboard uid")
            self.assertNotIn(uid, seen_uids, f"Duplicate dashboard uid {uid!r} in {path.name} and {seen_uids.get(uid)}")
            seen_uids[uid] = path.name
            self.assertTrue(data.get("title"), f"{path.name}: missing dashboard title")

            seen_panel_ids: dict[int, str] = {}
            rects: list[tuple[int, int, int, int, str]] = []
            for panel in _walk_panels(data.get("panels")):
                pid = panel.get("id")
                title = str(panel.get("title") or "<untitled>")
                self.assertIsInstance(pid, int, f"{path.name}: panel {title!r} must have an integer id")
                self.assertNotIn(
                    pid,
                    seen_panel_ids,
                    f"{path.name}: duplicate panel id {pid} on {seen_panel_ids.get(pid)!r} and {title!r}",
                )
                seen_panel_ids[pid] = title

                refs = [t["refId"] for t in (panel.get("targets") or []) if isinstance(t, dict) and "refId" in t]
                self.assertEqual(
                    len(refs),
                    len(set(refs)),
                    f"{path.name}: duplicate target refId in panel {pid} ({title!r}): {refs}",
                )

                if panel.get("type") != "row" and isinstance(panel.get("gridPos"), dict):
                    gp = panel["gridPos"]
                    x, y, w, h = int(gp.get("x", 0)), int(gp.get("y", 0)), int(gp.get("w", 0)), int(gp.get("h", 0))
                    for ox, oy, ow, oh, ot in rects:
                        overlaps = x < ox + ow and x + w > ox and y < oy + oh and y + h > oy
                        self.assertFalse(
                            overlaps,
                            f"{path.name}: overlapping panels {ot!r} and {title!r}",
                        )
                    rects.append((x, y, w, h, title))


if __name__ == "__main__":
    unittest.main()
