#!/usr/bin/env python3
"""Audit Vault key custody and render dedicated evidence-signer / external auto-unseal configs (TODO §63).

Usage:
  scripts/audit-vault-custody.py --audit-config state.json [--json]
  scripts/audit-vault-custody.py --render-signer-policy [--json]
  scripts/audit-vault-custody.py --render-autounseal-hcl --kms-address https://kms.eu.example:8200
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

_LIB_DIR = str(Path(__file__).resolve().parent / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

import vault_key_custody as vkc  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--audit-config", help="Path to JSON file describing Vault host/archive custody state")
    mode.add_argument("--render-signer-policy", action="store_true", help="Render dedicated evidence-signer Transit bundle")
    mode.add_argument("--render-autounseal-hcl", action="store_true", help="Render external Transit auto-unseal HCL stanza")
    parser.add_argument("--kms-address", help="External HTTPS Vault/OpenBao KMS URL for --render-autounseal-hcl")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    try:
        if args.render_signer_policy:
            bundle = vkc.render_evidence_signer_bundle()
            if args.json:
                print(json.dumps(bundle, indent=2, sort_keys=True))
            else:
                print(bundle["policy_hcl"], end="")
            return 0
        if args.render_autounseal_hcl:
            print(vkc.render_transit_autounseal_hcl(kms_address=args.kms_address or ""), end="")
            return 0
        state = json.loads(Path(args.audit_config).read_text(encoding="utf-8"))
        report = vkc.audit_vault_custody(state)
    except (vkc.VaultCustodyError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "PASS" if report["fully_hardened"] else ("PARTIAL" if report["disk_and_archive_cannot_open_vault"] else "FAIL")
        print(
            f"[{status}] Vault custody: disk_and_archive_cannot_open_vault={report['disk_and_archive_cannot_open_vault']} "
            f"fully_hardened={report['fully_hardened']} findings={len(report['findings'])}"
        )
        for f in report["findings"]:
            print(f"  - {f}")
    return 0 if report["fully_hardened"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
