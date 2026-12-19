#!/usr/bin/env python3
"""Design-partner Pilot Scorecard generator (FR/EN) with Ed25519 signing (TODO §44)."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import pathlib
import subprocess
import sys

REQUIRED_MILESTONES = (
    "strict_verify_passed",
    "first_app_in_int",
    "first_app_in_prod",
    "first_evidence_pack",
    "first_restore_drill_passed",
)


def _finite_float(val, field, *, lo=None, hi=None) -> float:
    if isinstance(val, bool):
        raise ValueError(f"{field} must be a number, not boolean")
    num = float(val)
    if not math.isfinite(num):
        raise ValueError(f"{field} must be finite, got {val!r}")
    if lo is not None and num < lo:
        raise ValueError(f"{field} must be >= {lo}, got {val!r}")
    if hi is not None and num > hi:
        raise ValueError(f"{field} must be <= {hi}, got {val!r}")
    return num


def _non_neg_int(val, field) -> int:
    if isinstance(val, bool):
        raise ValueError(f"{field} must be an integer, not boolean")
    num = int(val)
    if num < 0:
        raise ValueError(f"{field} must be non-negative, got {val!r}")
    return num


def evaluate_pilot_scorecard(
    *,
    partner_name: str,
    window_start: str,
    window_end: str,
    milestones: dict[str, bool],
    metrics: dict,
    lang: str = "en",
) -> dict:
    """Evaluate pilot activation milestones and operational SLOs into a Go/No-Go scorecard."""
    if lang not in ("en", "fr"):
        raise ValueError(f"Unsupported language {lang!r}; expected 'en' or 'fr'")

    missing_milestones = [m for m in REQUIRED_MILESTONES if milestones.get(m) is not True]
    availability = _finite_float(metrics.get("availability_pct", 0.0), "availability_pct", lo=0.0, hi=100.0)
    deploys = _non_neg_int(metrics.get("deploy_count", 0), "deploy_count")
    drill_days = _non_neg_int(metrics.get("last_restore_drill_age_days", 999), "last_restore_drill_age_days")
    overdue_crit = _non_neg_int(metrics.get("open_overdue_critical_cves", 0), "open_overdue_critical_cves")
    proof_ratio = _finite_float(metrics.get("compliance_proof_ratio", 0.0), "compliance_proof_ratio", lo=0.0, hi=1.0)

    blockers: list[str] = []
    if missing_milestones:
        blockers.append(f"incomplete_milestones: {', '.join(missing_milestones)}")
    if availability < 99.5:
        blockers.append(f"availability_below_99_5 ({availability:.2f}%)")
    if drill_days > 183:
        blockers.append(f"restore_drill_overdue ({drill_days}d > 183d)")
    if overdue_crit > 0:
        blockers.append(f"overdue_critical_cves ({overdue_crit})")
    if proof_ratio < 0.85:
        blockers.append(f"compliance_proof_below_85pct ({proof_ratio * 100:.1f}%)")

    ready = len(blockers) == 0
    if lang == "fr":
        title = f"Bilan de pilote Swirl Cloud — {partner_name}"
        verdict = "PRÊT POUR PRODUCTION" if ready else "BLOQUANTS À RÉSOUDRE"
        md = (
            f"# {title}\n\n"
            f"- **Période :** {window_start} → {window_end}\n"
            f"- **Verdict :** {verdict}\n"
            f"- **Disponibilité :** {availability:.2f} %\n"
            f"- **Déploiements :** {deploys}\n"
            f"- **Dernier test de restauration :** il y a {drill_days} jours\n"
            f"- **Preuve de conformité :** {proof_ratio * 100:.1f} %\n"
            f"- **Bloquants :** {', '.join(blockers) if blockers else 'Aucun'}\n"
        )
    else:
        title = f"Swirl Cloud Pilot Scorecard — {partner_name}"
        verdict = "READY FOR PRODUCTION" if ready else "BLOCKERS REMAINING"
        md = (
            f"# {title}\n\n"
            f"- **Window:** {window_start} -> {window_end}\n"
            f"- **Verdict:** {verdict}\n"
            f"- **Availability:** {availability:.2f}%\n"
            f"- **Deployments:** {deploys}\n"
            f"- **Last restore drill:** {drill_days} days ago\n"
            f"- **Compliance proof ratio:** {proof_ratio * 100:.1f}%\n"
            f"- **Blockers:** {', '.join(blockers) if blockers else 'None'}\n"
        )

    doc = {
        "schemaVersion": 1,
        "partnerName": partner_name,
        "windowStart": window_start,
        "windowEnd": window_end,
        "language": lang,
        "readyForProduction": ready,
        "verdict": verdict,
        "blockers": blockers,
        "milestones": {m: (milestones.get(m) is True) for m in REQUIRED_MILESTONES},
        "metrics": {
            "availability_pct": availability,
            "deploy_count": deploys,
            "last_restore_drill_age_days": drill_days,
            "open_overdue_critical_cves": overdue_crit,
            "compliance_proof_ratio": proof_ratio,
        },
        "markdown": md,
    }
    doc["scorecardSha256"] = hashlib.sha256(
        json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="JSON file with partner pilot milestones and metrics")
    parser.add_argument("--lang", choices=("en", "fr"), default="en")
    parser.add_argument("--output", help="Optional output directory for scorecard.json + scorecard.md")
    parser.add_argument("--sign-key", help="Optional Ed25519 private key to sign scorecard.json")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    data = json.loads(pathlib.Path(args.input).read_text(encoding="utf-8"))
    card = evaluate_pilot_scorecard(
        partner_name=data["partnerName"],
        window_start=data["windowStart"],
        window_end=data["windowEnd"],
        milestones=data.get("milestones") or {},
        metrics=data.get("metrics") or {},
        lang=args.lang,
    )

    if args.output:
        out = pathlib.Path(args.output)
        out.mkdir(parents=True, exist_ok=True)
        jpath = out / "pilot-scorecard.json"
        mpath = out / f"pilot-scorecard-{args.lang}.md"
        for target, payload in (
            (jpath, json.dumps(card, indent=2, sort_keys=True) + "\n"),
            (mpath, card["markdown"]),
        ):
            if target.is_symlink():
                print(f"ERROR: refusing to write through symlink: {target}", file=sys.stderr)
                return 1
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(os.open(target, flags, 0o600), "w", encoding="utf-8") as handle:
                handle.write(payload)
        if args.sign_key:
            if str(args.sign_key).startswith("-") or str(jpath).startswith("-"):
                print("ERROR: invalid --sign-key or output path", file=sys.stderr)
                return 1
            res = subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-f", args.sign_key, "-n", "swirl-cloud-pilot", str(jpath)],
                capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=30,
            )
            if res.returncode != 0:
                print(f"ERROR: signing failed: {res.stderr.strip()}", file=sys.stderr)
                return 1

    if args.json:
        print(json.dumps(card, indent=2, sort_keys=True))
    else:
        print(card["markdown"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
