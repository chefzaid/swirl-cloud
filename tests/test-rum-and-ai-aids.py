#!/usr/bin/env python3
"""Tests for browser RUM intake compiler and sovereign meeting/translation aids (TODO §45, §53)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from rum_intake import compile_rum_intake_config  # noqa: E402
from sovereign_ai_aids import (  # noqa: E402
    MeetingTranscriptPolicy,
    plan_meeting_transcription,
    plan_private_translation,
)


class RumAndSovereignAiAidsTests(unittest.TestCase):
    def test_rum_intake_enforces_explicit_https_origins_and_rate_limits(self) -> None:
        with self.assertRaises(ValueError):
            compile_rum_intake_config(
                app_name="shop-web",
                service_version="1.2.3",
                allowed_origins=["*"],
                apm_public_url="https://apm.example.eu",
            )
        cfg = compile_rum_intake_config(
            app_name="shop-web",
            service_version="1.2.3",
            allowed_origins=["https://shop.example.eu"],
            apm_public_url="https://apm.example.eu",
        )
        names = [m["metadata"]["name"] for m in cfg["traefikMiddlewares"]]
        self.assertEqual(names, ["shop-web-rum-cors", "shop-web-rum-ratelimit", "shop-web-rum-buffering"])
        self.assertEqual(cfg["sourceMapUpload"]["endpoint"], "https://apm.example.eu/assets/v1/sourcemaps")

        # SSRF apm_public_url, credentials in origin, and zero rate limit rejected
        for bad_kwargs in (
            {"allowed_origins": ["https://shop.example.eu"], "apm_public_url": "https://169.254.169.254"},
            {"allowed_origins": ["https://user:pass@shop.example.eu"], "apm_public_url": "https://apm.example.eu"},
            {"allowed_origins": ["https://shop.example.eu"], "apm_public_url": "https://apm.example.eu", "rate_limit_avg": 0},
            {"allowed_origins": "https://shop.example.eu", "apm_public_url": "https://apm.example.eu"},
        ):
            with self.assertRaises(ValueError):
                compile_rum_intake_config(app_name="shop-web", service_version="1.2.3", **bad_kwargs)

    def test_meeting_transcription_requires_opt_in_indicator_and_local_whisper(self) -> None:
        with self.assertRaises(PermissionError):
            plan_meeting_transcription(
                MeetingTranscriptPolicy(
                    meeting_id="m-1",
                    opt_in_confirmed=False,
                    visible_indicator_active=True,
                    allowed_participants=("alice@example.eu",),
                ),
                started_at="2026-12-13T10:00:00Z",
            )
        with self.assertRaises(ValueError):
            plan_meeting_transcription(
                MeetingTranscriptPolicy(
                    meeting_id="m-1",
                    opt_in_confirmed=True,
                    visible_indicator_active=True,
                    allowed_participants=("alice@example.eu",),
                    whisper_model="cloud/openai-whisper",
                ),
                started_at="2026-12-13T10:00:00Z",
            )
        rec = plan_meeting_transcription(
            MeetingTranscriptPolicy(
                meeting_id="m-42",
                opt_in_confirmed=True,
                visible_indicator_active=True,
                allowed_participants=("alice@example.eu", "bob@example.eu"),
                retention_days=30,
            ),
            started_at="2026-12-13T10:00:00Z",
        )
        self.assertFalse(rec["externalEgressAllowed"])
        self.assertEqual(rec["purgeAt"], "2027-01-12T10:00:00Z")

        # String "false" opt-in, bool retention_days, and bare-string participants rejected
        with self.assertRaises(PermissionError):
            MeetingTranscriptPolicy(
                meeting_id="m-2",
                opt_in_confirmed="false",  # type: ignore[arg-type]
                visible_indicator_active=True,
                allowed_participants=("alice@example.eu",),
            ).validate()
        with self.assertRaises(ValueError):
            MeetingTranscriptPolicy(
                meeting_id="m-3",
                opt_in_confirmed=True,
                visible_indicator_active=True,
                allowed_participants=("alice@example.eu",),
                retention_days=True,  # type: ignore[arg-type]
            ).validate()
        with self.assertRaises(ValueError):
            MeetingTranscriptPolicy(
                meeting_id="m-4",
                opt_in_confirmed=True,
                visible_indicator_active=True,
                allowed_participants="alice@example.eu",  # type: ignore[arg-type]
            ).validate()

    def test_private_translation_blocks_external_saas_and_keeps_zero_logging(self) -> None:
        with self.assertRaises(PermissionError):
            plan_private_translation(
                source_lang="fr", target_lang="en", data_classification="confidential", backend="deepl-cloud"
            )
        res = plan_private_translation(
            source_lang="fr", target_lang="en", data_classification="confidential", backend="libretranslate-local"
        )
        self.assertEqual(res["externalApiCalls"], 0)
        self.assertFalse(res["promptLogged"])
        with self.assertRaises(ValueError):
            plan_private_translation(
                source_lang="FR ", target_lang="fr", data_classification="confidential", backend="libretranslate-local"
            )


if __name__ == "__main__":
    unittest.main()
