#!/usr/bin/env python3
"""Answer cyber-insurance and customer questionnaires directly from Swirl Cloud compliance evidence (TODO §61).

Reads a questionnaire mapping YAML (e.g. config/questionnaires/cyber-insurance-fr.yaml
or sig-lite.yaml) alongside k8s/files/compliance-controls.yaml and an optional live
evidence status JSON, outputs dated answers per question, and lists the exact controls
that would improve the insurance premium or supplier score if enabled or attested.
"""

import argparse
import csv
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import re
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = ROOT / "k8s/files/compliance-controls.yaml"
QUESTIONNAIRES_DIR = ROOT / "config/questionnaires/forms"


class QuestionnaireError(ValueError):
    """Raised when a questionnaire template references unknown controls or is malformed."""


def _spreadsheet_safe(value):
    text = str(value if value is not None else "")
    stripped = text.lstrip(" ")
    if text[:1] in ("=", "+", "-", "@", "\t", "\r", "\n") or stripped[:1] in ("=", "+", "-", "@", "\t", "\r", "\n"):
        return "'" + text
    return text


def load_catalog(catalog_path=CATALOG_PATH):
    data = yaml.safe_load(Path(catalog_path).read_text(encoding="utf-8"))
    return {c["id"]: c for c in data.get("controls") or []}


def load_form(form_path):
    raw = str(form_path)
    p = Path(raw)
    if not p.exists() and re.fullmatch(r"[A-Za-z0-9._-]+", raw):
        candidate = QUESTIONNAIRES_DIR / f"{raw}.yaml"
        if candidate.is_file():
            p = candidate
    if not p.is_file():
        raise QuestionnaireError(f"Questionnaire template not found: {form_path}")
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schemaVersion") != 1 or not data.get("questions"):
        raise QuestionnaireError(f"Invalid questionnaire template {p}")
    return data


def fill_questionnaire(form_path, *, evidence_map=None, catalog_path=CATALOG_PATH, as_of=None):
    """Fill every question from the control catalog + evidence statuses with dates and improvement hints."""
    controls = load_catalog(catalog_path)
    form = load_form(form_path)
    evidence_map = dict(evidence_map or {})
    default_date = as_of or datetime.now(timezone.utc).strftime("%Y-%m-%d")

    answers = []
    improvements = []
    passing_questions = 0

    for q in form["questions"]:
        q_controls = list(q.get("controls") or [])
        if not q_controls:
            raise QuestionnaireError(f"Question {q.get('id')!r} has no mapped controls")
        for cid in q_controls:
            if cid not in controls:
                raise QuestionnaireError(f"Question {q.get('id')!r} references unknown control {cid!r}")

        per_ctrl = []
        missing_or_failing = []
        dates = []
        for cid in q_controls:
            c = controls[cid]
            ev = evidence_map.get(cid)
            if ev is not None:
                status = str(ev.get("status", "no_evidence"))
                ev_date = str(ev.get("date") or default_date)
            else:
                # Offline catalog baseline: automated checks count as configured, manual as attestation_needed.
                status = "passing" if c.get("checks") else "manual"
                ev_date = default_date
            dates.append(ev_date)
            per_ctrl.append({"control": cid, "title": c["title"], "status": status, "date": ev_date})
            if status not in ("passing", "attested"):
                missing_or_failing.append(cid)

        if not missing_or_failing:
            verdict = "Yes"
            passing_questions += 1
        elif len(missing_or_failing) < len(q_controls):
            verdict = "Partial"
        else:
            verdict = "No"

        evidence_summary = "; ".join(f"{x['control']}={x['status']} ({x['date']})" for x in per_ctrl)
        answers.append({
            "id": q["id"],
            "domain": q["domain"],
            "question": q["question"],
            "answer": verdict,
            "evidence_date": max(dates),
            "impact": q.get("impact", "medium"),
            "controls": per_ctrl,
            "evidence_summary": evidence_summary,
        })
        if missing_or_failing:
            improvements.append({
                "question_id": q["id"],
                "impact": q.get("impact", "medium"),
                "blocking_controls": missing_or_failing,
                "action": q.get("improvementHint", f"Verify or attest controls: {', '.join(missing_or_failing)}"),
            })

    total = len(answers)
    score_pct = round((passing_questions / total) * 100.0, 1) if total else 0.0
    return {
        "schemaVersion": 1,
        "formId": form["formId"],
        "title": form["title"],
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scorePct": score_pct,
        "answeredYes": passing_questions,
        "totalQuestions": total,
        "answers": answers,
        "improvements": improvements,
    }


def render_csv(filled):
    cols = ["id", "domain", "question", "answer", "evidence_date", "impact", "evidence_summary"]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=cols)
    writer.writeheader()
    for row in filled["answers"]:
        writer.writerow({k: _spreadsheet_safe(row.get(k, "")) for k in cols})
    return buf.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("form", help="Form name (cyber-insurance-fr, sig-lite) or path to YAML")
    parser.add_argument("--evidence-json", help="Optional JSON mapping control_id -> {status, date}")
    parser.add_argument("--format", choices=("json", "csv"), default="json")
    parser.add_argument("--output", help="Optional output file path")
    args = parser.parse_args()

    ev_map = json.loads(Path(args.evidence_json).read_text(encoding="utf-8")) if args.evidence_json else None
    try:
        filled = fill_questionnaire(args.form, evidence_map=ev_map)
    except QuestionnaireError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    text = render_csv(filled) if args.format == "csv" else json.dumps(filled, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
