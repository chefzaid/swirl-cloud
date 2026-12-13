#!/usr/bin/env python3
"""Sovereign local meeting transcription (Whisper) & private translation guards (TODO §45).

Enforces privacy-by-design controls for everyday AI company aids:
  - Jitsi meeting transcription (local Whisper) is strictly opt-in per meeting,
    requires a visible participant indicator, inherits the meeting's access
    ACL, and deletes audio/transcripts automatically on a bounded retention
    schedule (`<= 90 days`).
  - Document/text translation (LibreTranslate or local AI gateway model) keeps
    confidential corporate text strictly inside the EU cluster with zero
    external SaaS egress and zero prompt logging by default.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any


@dataclass(frozen=True)
class MeetingTranscriptPolicy:
    meeting_id: str
    opt_in_confirmed: bool
    visible_indicator_active: bool
    allowed_participants: tuple[str, ...]
    retention_days: int = 30
    whisper_model: str = "local/whisper-large-v3-turbo"

    def validate(self) -> None:
        if not self.meeting_id:
            raise ValueError("meeting_id is required")
        if not self.opt_in_confirmed:
            raise PermissionError("Meeting transcription is strictly opt-in per meeting")
        if not self.visible_indicator_active:
            raise PermissionError("Visible recording/transcription indicator must be active for all participants")
        if not self.allowed_participants:
            raise ValueError("Meeting transcript must inherit explicit meeting participant ACL")
        if not (1 <= self.retention_days <= 90):
            raise ValueError("Transcript retention_days must be bounded between 1 and 90 days")
        if not self.whisper_model.startswith("local/"):
            raise ValueError(f"Speech model must run locally ('local/...'), got {self.whisper_model!r}")


def plan_meeting_transcription(
    policy: MeetingTranscriptPolicy,
    *,
    started_at: str,
) -> dict[str, Any]:
    """Produce a compliant local-Whisper transcription & auto-purge record."""
    policy.validate()
    start_dt = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
    purge_dt = start_dt + timedelta(days=policy.retention_days)
    return {
        "meetingId": policy.meeting_id,
        "model": policy.whisper_model,
        "externalEgressAllowed": False,
        "visibleIndicator": True,
        "aclParticipants": sorted(set(policy.allowed_participants)),
        "startedAt": start_dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "purgeAt": purge_dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "aiActArt50Disclosure": "Automated local speech-to-text summary (human review recommended).",
    }


def plan_private_translation(
    *,
    source_lang: str,
    target_lang: str,
    data_classification: str,
    backend: str = "libretranslate-local",
) -> dict[str, Any]:
    """Validate a private translation / writing-aid request stays inside the cluster."""
    allowed_backends = ("libretranslate-local", "local-ai-gateway")
    if backend not in allowed_backends:
        raise PermissionError(
            f"Translation backend {backend!r} refused; confidential text must stay on {allowed_backends}"
        )
    if source_lang == target_lang:
        raise ValueError("source_lang and target_lang must differ")
    return {
        "sourceLang": source_lang,
        "targetLang": target_lang,
        "dataClassification": data_classification,
        "backend": backend,
        "externalApiCalls": 0,
        "promptLogged": False,
        "aiActArt50Notice": True,
    }
