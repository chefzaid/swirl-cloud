#!/usr/bin/env python3
"""Design-partner Pilot Scorecard generator (EN/FR/DE) with Ed25519 signing (TODO §44, §66)."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import math
import os
import pathlib
import subprocess
import sys
from urllib.parse import quote, urlencode

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT / "scripts/lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts/lib"))
from cloud_validation import safe_write_text, sha256_canonical_json  # noqa: E402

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


_PILOT_SCORECARD_I18N: dict[str, dict[str, str]] = {
    "fr": {
        "title": "Bilan de pilote Swirl Cloud — {partner}",
        "ready": "PRÊT POUR PRODUCTION",
        "blocked": "BLOQUANTS À RÉSOUDRE",
        "window": "**Période :** {start} → {end}",
        "verdict": "**Verdict :** {verdict}",
        "avail": "**Disponibilité :** {avail:.2f} %",
        "deploys": "**Déploiements :** {deploys}",
        "drill": "**Dernier test de restauration :** il y a {days} jours",
        "proof": "**Preuve de conformité :** {proof:.1f} %",
        "blockers": "**Bloquants :** {blockers}",
        "none": "Aucun",
    },
    "de": {
        "title": "Swirl Cloud Pilot-Scorecard — {partner}",
        "ready": "PRODUKTIONSBEREIT",
        "blocked": "OFFENE BLOCKER",
        "window": "**Zeitraum:** {start} → {end}",
        "verdict": "**Bewertung:** {verdict}",
        "avail": "**Verfügbarkeit:** {avail:.2f} %",
        "deploys": "**Bereitstellungen:** {deploys}",
        "drill": "**Letzter Wiederherstellungstest:** vor {days} Tagen",
        "proof": "**Compliance-Nachweisquote:** {proof:.1f} %",
        "blockers": "**Blocker:** {blockers}",
        "none": "Keine",
    },
    "en": {
        "title": "Swirl Cloud Pilot Scorecard — {partner}",
        "ready": "READY FOR PRODUCTION",
        "blocked": "BLOCKERS REMAINING",
        "window": "**Window:** {start} -> {end}",
        "verdict": "**Verdict:** {verdict}",
        "avail": "**Availability:** {avail:.2f}%",
        "deploys": "**Deployments:** {deploys}",
        "drill": "**Last restore drill:** {days} days ago",
        "proof": "**Compliance proof ratio:** {proof:.1f}%",
        "blockers": "**Blockers:** {blockers}",
        "none": "None",
    },
}


def _render_scorecard_markdown(
    lang: str,
    *,
    partner_name: str,
    window_start: str,
    window_end: str,
    ready: bool,
    availability: float,
    deploys: int,
    drill_days: int,
    proof_ratio: float,
    blockers: list[str],
) -> tuple[str, str]:
    tr = _PILOT_SCORECARD_I18N[lang]
    verdict = tr["ready"] if ready else tr["blocked"]
    lines = [
        f"# {tr['title'].format(partner=partner_name)}",
        "",
        f"- {tr['window'].format(start=window_start, end=window_end)}",
        f"- {tr['verdict'].format(verdict=verdict)}",
        f"- {tr['avail'].format(avail=availability)}",
        f"- {tr['deploys'].format(deploys=deploys)}",
        f"- {tr['drill'].format(days=drill_days)}",
        f"- {tr['proof'].format(proof=proof_ratio * 100)}",
        f"- {tr['blockers'].format(blockers=', '.join(blockers) if blockers else tr['none'])}",
        "",
    ]
    return verdict, "\n".join(lines)


def _pilot_scorecard_blockers(missing_milestones: list[str], availability: float, drill_days: int, overdue_crit: int, proof_ratio: float) -> list[str]:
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
    return blockers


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
    if lang not in _PILOT_SCORECARD_I18N:
        raise ValueError(f"Unsupported language {lang!r}; expected 'en', 'fr', or 'de'")
    missing_milestones = [m for m in REQUIRED_MILESTONES if milestones.get(m) is not True]
    availability = _finite_float(metrics.get("availability_pct", 0.0), "availability_pct", lo=0.0, hi=100.0)
    deploys = _non_neg_int(metrics.get("deploy_count", 0), "deploy_count")
    drill_days = _non_neg_int(metrics.get("last_restore_drill_age_days", 999), "last_restore_drill_age_days")
    overdue_crit = _non_neg_int(metrics.get("open_overdue_critical_cves", 0), "open_overdue_critical_cves")
    proof_ratio = _finite_float(metrics.get("compliance_proof_ratio", 0.0), "compliance_proof_ratio", lo=0.0, hi=1.0)
    blockers = _pilot_scorecard_blockers(missing_milestones, availability, drill_days, overdue_crit, proof_ratio)
    ready = len(blockers) == 0
    verdict, md = _render_scorecard_markdown(
        lang, partner_name=partner_name, window_start=window_start, window_end=window_end,
        ready=ready, availability=availability, deploys=deploys, drill_days=drill_days, proof_ratio=proof_ratio, blockers=blockers,
    )
    doc = {
        "schemaVersion": 1, "partnerName": partner_name, "windowStart": window_start, "windowEnd": window_end,
        "language": lang, "readyForProduction": ready, "verdict": verdict, "blockers": blockers,
        "milestones": {m: (milestones.get(m) is True) for m in REQUIRED_MILESTONES},
        "metrics": {
            "availability_pct": availability, "deploy_count": deploys, "last_restore_drill_age_days": drill_days,
            "open_overdue_critical_cves": overdue_crit, "compliance_proof_ratio": proof_ratio,
        },
        "markdown": md,
    }
    doc["scorecardSha256"] = sha256_canonical_json(doc)
    return doc


def _collect_argocd_milestones(kctl) -> tuple[bool, bool, bool, int]:
    rc_apps, out_apps = kctl("-n", "infra", "get", "applications.argoproj.io", "-o", "json")
    apps = json.loads(out_apps).get("items", []) if rc_apps == 0 and out_apps.strip() else []
    first_int = False
    first_prod = False
    deploy_count = 0
    all_apps_healthy = bool(apps)
    for app in apps:
        name = (app.get("metadata") or {}).get("name", "")
        dest = ((app.get("spec") or {}).get("destination") or {}).get("namespace", "")
        sync_st = ((app.get("status") or {}).get("sync") or {}).get("status", "")
        health_st = ((app.get("status") or {}).get("health") or {}).get("status", "")
        if sync_st != "Synced" or health_st != "Healthy":
            all_apps_healthy = False
        if name != "swirl-cloud" and sync_st == "Synced" and health_st == "Healthy":
            if dest == "apps-int":
                first_int = True
            elif dest == "apps":
                first_prod = True
        deploy_count += len(((app.get("status") or {}).get("history") or []))
    return all_apps_healthy, first_int, first_prod, deploy_count


def _has_evidence_pack(evidence_dir: pathlib.Path) -> bool:
    try:
        evidence_dir.stat()
        return any(evidence_dir.glob("swirl-cloud-evidence-*.tar.gz"))
    except FileNotFoundError:
        return False
    except PermissionError:
        if os.geteuid() != 0:
            r_ev = subprocess.run(
                ["sudo", "-n", "find", str(evidence_dir), "-maxdepth", "1", "-name", "swirl-cloud-evidence-*.tar.gz"],
                capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=15,
            )
            return r_ev.returncode == 0 and bool(r_ev.stdout.strip())
        return False


def _collect_restore_drill_age_days(kctl, prom, now: datetime) -> int:
    rc_du, out_du = kctl("-n", "infra", "get", "configmap", "swirl-cloud-duties", "--ignore-not-found", "-o", "json")
    if rc_du == 0 and out_du.strip():
        completions = json.loads((json.loads(out_du).get("data") or {}).get("completions") or "{}")
        rd = (completions.get("restore-drill") or {}).get("done")
        if rd:
            dt = datetime.strptime(str(rd)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
            return max(0, (now - dt).days)
    ts_restore = prom("max(swirl_cloud_restore_check_last_success_timestamp_seconds)")
    if ts_restore and math.isfinite(ts_restore) and ts_restore > 0:
        return max(0, int((now.timestamp() - ts_restore) // 86400))
    return 999


def _default_pilot_kctl(*args: str) -> tuple[int, str]:
    res = subprocess.run(
        ["kubectl", "--request-timeout=30s", *args],
        capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=45,
    )
    return res.returncode, res.stdout


def _default_pilot_prom(kctl, expr: str) -> float | None:
    qs = urlencode({"query": expr}, quote_via=quote)
    rc, out = kctl("get", "--raw", f"/api/v1/namespaces/infra/services/prometheus:9090/proxy/api/v1/query?{qs}")
    if rc != 0 or not out.strip():
        return None
    try:
        res = json.loads(out).get("data", {}).get("result") or []
        if not res:
            return None
        val = float(res[0]["value"][1])
        return val if math.isfinite(val) else None
    except (ValueError, KeyError, IndexError, TypeError):
        return None


def collect_live_pilot_data(
    *,
    partner_name: str,
    window_start: str | None = None,
    window_end: str | None = None,
    kubectl_runner=None,
    prom_query=None,
    evidence_dir: pathlib.Path = pathlib.Path("/var/lib/swirl-cloud/evidence"),
    now: datetime | None = None,
) -> dict:
    """Gather live pilot milestones and operational SLO metrics from the cluster (read-only)."""
    now = now or datetime.now(timezone.utc)
    end_str = window_end or now.strftime("%Y-%m-%d")
    start_str = window_start or (now - timedelta(days=30)).strftime("%Y-%m-%d")

    _kctl = kubectl_runner or _default_pilot_kctl
    _prom = prom_query or (lambda expr: _default_pilot_prom(_kctl, expr))

    all_apps_healthy, first_int, first_prod, deploy_count = _collect_argocd_milestones(_kctl)
    has_evidence = _has_evidence_pack(evidence_dir)
    drill_age_days = _collect_restore_drill_age_days(_kctl, _prom, now)

    avail_raw = _prom('avg(avg_over_time(probe_success{job="availability-probes"}[30d]) and probe_success{job="availability-probes"})')
    availability_pct = round(avail_raw * 100.0, 2) if (avail_raw is not None and math.isfinite(avail_raw)) else 0.0

    proof_raw = _prom("avg(swirl_cloud_compliance_framework_passing_ratio)")
    proof_ratio = round(max(0.0, min(1.0, proof_raw)), 4) if (proof_raw is not None and math.isfinite(proof_raw)) else 0.0

    crit_check = _prom('min(swirl_cloud_compliance_check_status{check="critical-within-deadline"})')
    overdue_crit = 0 if (crit_check is not None and math.isclose(crit_check, 2.0)) else 1

    return {
        "partnerName": partner_name,
        "windowStart": start_str,
        "windowEnd": end_str,
        "milestones": {
            "strict_verify_passed": all_apps_healthy,
            "first_app_in_int": first_int,
            "first_app_in_prod": first_prod,
            "first_evidence_pack": has_evidence,
            "first_restore_drill_passed": drill_age_days <= 183,
        },
        "metrics": {
            "availability_pct": availability_pct,
            "deploy_count": deploy_count,
            "last_restore_drill_age_days": drill_age_days,
            "open_overdue_critical_cves": overdue_crit,
            "compliance_proof_ratio": proof_ratio,
        },
    }


def _write_and_sign_pilot_outputs(out_dir: str, card: dict, lang: str, sign_key: str | None) -> str | None:
    out = pathlib.Path(out_dir)
    if out.is_symlink():
        return f"refusing to write through symlinked directory: {out}"
    out.mkdir(parents=True, exist_ok=True)
    jpath = out / "pilot-scorecard.json"
    mpath = out / f"pilot-scorecard-{lang}.md"
    for target, payload in ((jpath, json.dumps(card, indent=2, sort_keys=True) + "\n"), (mpath, card["markdown"])):
        try:
            safe_write_text(target, payload, mode=0o600, label="pilot scorecard")
        except (OSError, ValueError) as exc:
            return str(exc)
    if sign_key:
        if str(sign_key).startswith("-") or str(jpath).startswith("-"):
            return "invalid --sign-key or output path"
        res = subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", sign_key, "-n", "swirl-cloud-pilot", str(jpath)],
            capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=30,
        )
        if res.returncode != 0:
            return res.stderr.strip() or "ssh-keygen signing failed"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", help="JSON file with partner pilot milestones and metrics")
    source.add_argument("--live", action="store_true", help="Collect live milestones and SLO metrics from the cluster")
    parser.add_argument("--partner-name", default="Pilot Partner", help="Partner name when using --live")
    parser.add_argument("--window-start", help="Window start YYYY-MM-DD (default: 30 days ago)")
    parser.add_argument("--window-end", help="Window end YYYY-MM-DD (default: today UTC)")
    parser.add_argument("--lang", choices=("en", "fr", "de"), default="en")
    parser.add_argument("--output", help="Optional output directory for scorecard.json + scorecard.md")
    parser.add_argument("--sign-key", help="Optional Ed25519 private key to sign scorecard.json")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.live:
            data = collect_live_pilot_data(
                partner_name=args.partner_name,
                window_start=args.window_start,
                window_end=args.window_end,
            )
        else:
            data = json.loads(pathlib.Path(args.input).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Pilot scorecard input must be a JSON object")
        card = evaluate_pilot_scorecard(
            partner_name=data["partnerName"],
            window_start=data["windowStart"],
            window_end=data["windowEnd"],
            milestones=data.get("milestones") or {},
            metrics=data.get("metrics") or {},
            lang=args.lang,
        )
    except (OSError, ValueError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.output:
        err = _write_and_sign_pilot_outputs(args.output, card, args.lang, args.sign_key)
        if err is not None:
            print(f"ERROR: {err}", file=sys.stderr)
            return 1

    if args.json:
        print(json.dumps(card, indent=2, sort_keys=True))
    else:
        print(card["markdown"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
