#!/usr/bin/env python3
"""Evaluate an installation against Swirl Cloud's secure-by-default product baseline (TODO §63).

Usage:
  scripts/check-secure-defaults.py --default-profile [--json | --markdown]
  scripts/check-secure-defaults.py --config observed.yaml [--decisions accepted-decisions.yaml] [--json | --markdown]
"""

from __future__ import annotations

import argparse
from datetime import date
import json
from pathlib import Path
import sys

_LIB_DIR = str(Path(__file__).resolve().parent / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

import secure_defaults as sd  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--default-profile", action="store_true", help="Evaluate the normative default product profile")
    group.add_argument("--config", help="Path to YAML/JSON file containing observed control states")
    parser.add_argument("--decisions", help="Path to YAML/JSON file containing recorded owner decisions")
    parser.add_argument("--date", help="Reference ISO date (YYYY-MM-DD) for decision expiry checks")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument("--markdown", action="store_true", help="Emit Markdown evidence-pack section")
    args = parser.parse_args(argv)

    try:
        observed = sd.default_product_config() if args.default_profile else sd.load_data_file(args.config)
        if not isinstance(observed, dict):
            raise sd.SecureDefaultsError("--config file must contain a mapping")
        decisions = sd.load_data_file(args.decisions) if args.decisions else None
        ref_day = date.fromisoformat(args.date) if args.date else None
        result = sd.evaluate_secure_defaults(observed, decisions, today=ref_day)
    except (sd.SecureDefaultsError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif args.markdown:
        print(sd.render_evidence_markdown(result), end="")
    else:
        c = result["counts"]
        print(
            f"Secure-by-default: enforced={c['enforced']}/{result['total_controls']} "
            f"accepted={c['accepted_exception']} expired={c['expired_exception']} "
            f"unrecorded={c['unrecorded_deviation']} compliant={result['compliant']}"
        )
    return 0 if result["compliant"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
