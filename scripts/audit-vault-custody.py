#!/usr/bin/env python3
"""Audit Vault key custody and render dedicated evidence-signer / external auto-unseal configs (TODO §63).

Usage:
  scripts/audit-vault-custody.py --live [--json]
  scripts/audit-vault-custody.py --audit-config state.json [--json]
  scripts/audit-vault-custody.py --render-signer-policy [--json]
  scripts/audit-vault-custody.py --render-autounseal-hcl --kms-address https://kms.eu.example:8200
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

_SCRIPT_DIR = Path(__file__).resolve().parent
_LIB_DIR = str(_SCRIPT_DIR / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

import vault_key_custody as vkc  # noqa: E402


def _run(cmd: list[str], *, stdin: str | None = None, runner=subprocess.run, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return runner(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)


def _path_exists(path: str, *, runner=subprocess.run) -> bool:
    p = Path(path)
    try:
        p.stat()
        return True
    except FileNotFoundError:
        return False
    except PermissionError:
        if os.geteuid() == 0:
            return False
        return _run(["sudo", "-n", "test", "-e", path], runner=runner).returncode == 0
    except OSError:
        return False


def collect_live_custody_state(*, runner=subprocess.run) -> dict:
    """Inspect live Vault unseal parameters, host files, TLS, and evidence-signer custody read-only."""
    pod_res = _run(
        ["bash", "-c", 'source "$1"; vault_runtime_pod', "_", str(_SCRIPT_DIR / "lib/vault-access.sh")],
        runner=runner,
    )
    pod = pod_res.stdout.strip() or "vault-0"

    status_res = _run(
        ["kubectl", "--request-timeout=20s", "-n", "infra", "exec", pod, "-c", "vault", "--",
         "vault", "status", "-format=json"],
        runner=runner,
    )
    seal_type = "shamir"
    key_shares = 1
    key_threshold = 1
    if status_res.stdout.strip().startswith("{"):
        st = json.loads(status_res.stdout)
        seal_type = str(st.get("type") or "shamir")
        key_shares = int(st.get("n") or 1)
        key_threshold = int(st.get("t") or 1)

    host_secret_files = [
        p for p in ("/var/lib/swirl-cloud/vault-unseal-key", "/var/lib/swirl-cloud/vault-bootstrap-token")
        if _path_exists(p, runner=runner)
    ]

    # Recovery-kit presence decides whether nightly archives still copy Vault keys
    kit_exported = False
    if _path_exists("/var/lib/swirl-cloud/recovery-kit.json", runner=runner):
        cat_cmd = (["cat", "/var/lib/swirl-cloud/recovery-kit.json"] if os.geteuid() == 0
                   else ["sudo", "-n", "cat", "/var/lib/swirl-cloud/recovery-kit.json"])
        kit_res = _run(cat_cmd, runner=runner)
        if kit_res.returncode == 0:
            try:
                kit_exported = bool(json.loads(kit_res.stdout).get("exported"))
            except ValueError:
                kit_exported = False
    archive_entries = [] if kit_exported else [f"vault/{Path(p).name}" for p in host_secret_files]

    # Listener TLS: check pod VAULT_ADDR / container env
    pod_json_res = _run(
        ["kubectl", "--request-timeout=20s", "-n", "infra", "get", "pod", pod, "-o", "json"],
        runner=runner,
    )
    listener_tls = False
    if pod_json_res.returncode == 0:
        try:
            pod_obj = json.loads(pod_json_res.stdout)
            for c in pod_obj.get("spec", {}).get("containers", []):
                if c.get("name") == "vault":
                    env_map = {e["name"]: e.get("value", "") for e in c.get("env", [])}
                    listener_tls = env_map.get("VAULT_ADDR", "").startswith("https://")
        except ValueError:
            pass

    # Evidence signer mode: dedicated Transit key vs KV/root-token signing
    root_token_present = "/var/lib/swirl-cloud/vault-bootstrap-token" in host_secret_files
    signer_mode = "root-token" if root_token_present else "dedicated-transit-key"
    if root_token_present:
        tok_cmd = (["cat", "/var/lib/swirl-cloud/vault-bootstrap-token"] if os.geteuid() == 0
                   else ["sudo", "-n", "cat", "/var/lib/swirl-cloud/vault-bootstrap-token"])
        tok_res = _run(tok_cmd, runner=runner)
        if tok_res.returncode == 0 and tok_res.stdout.strip():
            key_res = _run(
                ["kubectl", "--request-timeout=20s", "-n", "infra", "exec", "-i", pod, "-c", "vault", "--",
                 "sh", "-c", 'IFS= read -r VAULT_TOKEN; export VAULT_TOKEN; vault read -format=json transit/keys/swirl-evidence-signer >/dev/null 2>&1'],
                stdin=tok_res.stdout.strip() + "\n",
                runner=runner,
            )
            if key_res.returncode == 0:
                signer_mode = "dedicated-transit-key"

    return {
        "seal_type": seal_type,
        "key_shares": key_shares,
        "key_threshold": key_threshold,
        "host_secret_files": host_secret_files,
        "archive_entries": archive_entries,
        "root_token_revoked": not root_token_present,
        "evidence_signer_mode": signer_mode,
        "listener_tls_enabled": listener_tls,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true", help="Inspect live Vault custody posture read-only")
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
        state = collect_live_custody_state() if args.live else json.loads(Path(args.audit_config).read_text(encoding="utf-8"))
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
