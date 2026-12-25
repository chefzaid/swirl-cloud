#!/usr/bin/env python3
"""Tests for Edge Site one-time enrollment, 24h offline operation, lossless replay, and staged roll-outs (TODO §59)."""

from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import edge_sites as es  # noqa: E402


class EdgeSitesTests(unittest.TestCase):
    def test_one_time_enrollment_24h_offline_survival_and_lossless_replay(self) -> None:
        hub = es.EdgeHub()
        t0 = 1_800_000_000.0

        code = hub.issue_enrollment_code(site_id="clinic-lyon-01", group="clinics", region="fr-ara", now=t0)
        self.assertGreaterEqual(len(code), len("SWIRL-EDGE-") + 32)
        enrolled = hub.enroll_site(enrollment_code=code, git_revision="v1.4.0", now=t0 + 10)
        self.assertEqual(enrolled["connection_mode"], "outbound-only")

        # Replaying a consumed code MUST fail
        with self.assertRaisesRegex(es.EdgeSiteError, "replay"):
            hub.enroll_site(enrollment_code=code, git_revision="v1.4.0", now=t0 + 20)

        # Site goes offline for 24 hours: local auth works & logs/evidence buffer locally
        agent = es.EdgeSiteAgent("clinic-lyon-01", "v1.4.0", cached_users={"dr-martin", "nurse-lea"})
        agent.online = False
        self.assertTrue(agent.authenticate_local("dr-martin"))
        self.assertFalse(agent.authenticate_local("unknown-guest"))

        for hour in range(24):
            agent.record_telemetry_or_log(
                f"ev-h{hour:02d}", "audit_log", {"hour": hour, "status": "serving"}, ts=t0 + hour * 3600
            )
        with self.assertRaises(es.EdgeSiteError):
            agent.sync_outbound(hub, now=t0 + 12 * 3600)

        # Link returns after 24h -> all 24 buffered records arrive with zero loss (and dedup on retry)
        agent.online = True
        sync = agent.sync_outbound(hub, now=t0 + 24 * 3600)
        self.assertEqual(sync["accepted_events"], 24)
        self.assertEqual(sync["total_ingested"], 24)

        # Re-sending duplicate event IDs never duplicates records on hub
        dup = hub.receive_outbound_sync(
            site_id="clinic-lyon-01", applied_revision="v1.4.0", healthy=True,
            buffered_events=[{"event_id": "ev-h00", "kind": "audit_log", "payload": {}, "ts": t0}],
            now=t0 + 24 * 3600 + 5,
        )
        self.assertEqual(dup["accepted_events"], 0)
        self.assertEqual(dup["total_ingested"], 24)

    def test_staged_rollout_halts_on_unhealthy_canary(self) -> None:
        hub = es.EdgeHub()
        t0 = 1_800_000_000.0
        for sid in ("plant-01", "plant-02", "plant-03"):
            c = hub.issue_enrollment_code(site_id=sid, group="plants", region="de-by", now=t0)
            hub.enroll_site(enrollment_code=c, git_revision="v1.4.0", now=t0 + 1)

        # Healthy canary -> full staged roll-out succeeds
        ok = hub.staged_rollout(group="plants", target_revision="v1.5.0", canary_count=1)
        self.assertEqual(ok["stage"], "completed")
        self.assertEqual(ok["canary_sites"], ["plant-01"])
        self.assertEqual(ok["wave_sites"], ["plant-02", "plant-03"])

        # Unhealthy canary halts v1.6.0 roll-out immediately
        hub.sites["plant-01"]["healthy"] = False
        halted = hub.staged_rollout(group="plants", target_revision="v1.6.0", canary_count=1)
        self.assertEqual(halted["stage"], "halted_canary_unhealthy")
        self.assertEqual(halted["updated_sites"], [])

        # NaN/non-positive ttl_seconds and bool canary_count refused
        with self.assertRaises(es.EdgeSiteError):
            hub.issue_enrollment_code(site_id="x", group="g", region="r", now=t0, ttl_seconds=float("nan"))
        with self.assertRaises(es.EdgeSiteError):
            hub.issue_enrollment_code(site_id="x", group="g", region="r", now=t0, ttl_seconds=0)
        with self.assertRaises(es.EdgeSiteError):
            hub.staged_rollout(group="plants", target_revision="v1.7.0", canary_count=True)
        # String "false" healthy flag must fail closed (unhealthy) so canary rollout halts
        hub.receive_outbound_sync(
            site_id="plant-01", applied_revision="v1.5.0",
            healthy="false",  # type: ignore[arg-type]
            buffered_events=[], now=t0 + 100,
        )
        self.assertFalse(hub.sites["plant-01"]["healthy"])
        self.assertEqual(
            hub.staged_rollout(group="plants", target_revision="v1.8.0", canary_count=1)["stage"],
            "halted_canary_unhealthy",
        )


if __name__ == "__main__":
    unittest.main()
