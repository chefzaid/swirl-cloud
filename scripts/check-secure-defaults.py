#!/usr/bin/env python3
"""Evaluate an installation against Swirl Cloud's secure-by-default product baseline (TODO §63).

Usage:
  scripts/check-secure-defaults.py --default-profile [--json | --markdown]
  scripts/check-secure-defaults.py --live [--decisions accepted-decisions.yaml] [--json | --markdown]
  scripts/check-secure-defaults.py --config observed.yaml [--decisions accepted-decisions.yaml] [--json | --markdown]
"""

from __future__ import annotations

import argparse
from datetime import date
import json
import os
from pathlib import Path
import re
import subprocess
import sys

_SCRIPT_DIR = Path(__file__).resolve().parent
_LIB_DIR = str(_SCRIPT_DIR / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

import secure_defaults as sd  # noqa: E402


def _run(cmd: list[str], *, runner=subprocess.run, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return runner(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=timeout)


def _file_nonempty(path: str, *, runner=subprocess.run) -> bool:
    import stat as _stat
    p = Path(path)
    try:
        st = p.stat()
        return _stat.S_ISREG(st.st_mode) and st.st_size > 0
    except PermissionError:
        if os.geteuid() == 0:
            return False
        res = _run(["sudo", "-n", "test", "-s", path], runner=runner)
        return res.returncode == 0
    except OSError:
        return False


def collect_live_observed(*, runner=subprocess.run) -> dict:
    """Inspect all 7 secure-by-default controls read-only from the live host and cluster."""
    # 1. admin-mfa: every enabled platform-admins member has OTP/WebAuthn (via admin-mfa.py status)
    mfa_res = _run([sys.executable, str(_SCRIPT_DIR / "admin-mfa.py"), "status"], runner=runner, timeout=60)
    mfa_lines = [line.strip() for line in mfa_res.stdout.splitlines() if line.strip() and not line.startswith("platform-admins")]
    admin_mfa_ok = (
        mfa_res.returncode == 0
        and bool(mfa_lines)
        and all("no second factor" not in line.lower() and "required at next sign-in" not in line.lower() for line in mfa_lines)
    )

    # 2. ssh-key-only: sshd -T reports passwordauthentication no (expected SSH_PASSWORD_AUTH == False)
    sshd_cmd = ["sshd", "-T"] if os.geteuid() == 0 else ["sudo", "-n", "sshd", "-T"]
    sshd_res = _run(sshd_cmd, runner=runner)
    ssh_password_auth = True
    if sshd_res.returncode == 0:
        m = re.search(r"(?im)^passwordauthentication\s+(yes|no)\s*$", sshd_res.stdout)
        if m:
            ssh_password_auth = m.group(1).lower() == "yes"

    # 3. alert-notifications: Alertmanager active route receiver is not "paused"
    am_res = _run(
        ["kubectl", "--request-timeout=20s", "-n", "infra", "exec", "deploy/alertmanager", "--",
         "wget", "-qO-", "http://127.0.0.1:9093/api/v2/status"],
        runner=runner, timeout=45,
    )
    alerts_enabled = False
    if am_res.returncode == 0:
        try:
            original = json.loads(am_res.stdout).get("config", {}).get("original", "")
            # Active notifications when root route does not route solely to receiver: paused
            m_recv = re.search(r"(?m)^\s*receiver:\s*['\"]?([A-Za-z0-9_-]+)['\"]?\s*$", original)
            alerts_enabled = bool(m_recv) and m_recv.group(1) != "paused"
        except ValueError:
            alerts_enabled = False

    # 4. offsite-backups: /etc/swirl-cloud/backup.env non-empty and verify timer enabled
    verify_timer = _run(["systemctl", "is-enabled", "swirl-cloud-k3s-backup-verify.timer"], runner=runner)
    offsite_ok = _file_nonempty("/etc/swirl-cloud/backup.env", runner=runner) and verify_timer.returncode == 0

    # 5. evidence-pack-timer: swirl-cloud-evidence-pack.timer enabled
    ev_timer = _run(["systemctl", "is-enabled", "swirl-cloud-evidence-pack.timer"], runner=runner)
    evidence_timer_ok = ev_timer.returncode == 0

    # 6. prod-policy-enforce: ValidatingAdmissionPolicyBinding swirl-cloud-application-workloads has Deny
    vapb_res = _run(
        ["kubectl", "--request-timeout=20s", "get", "validatingadmissionpolicybindings.admissionregistration.k8s.io", "-o", "json"],
        runner=runner, timeout=45,
    )
    prod_action = "Warn"
    if vapb_res.returncode == 0:
        try:
            items = json.loads(vapb_res.stdout).get("items", [])
            for item in items:
                spec = item.get("spec") or {}
                if spec.get("policyName") == "swirl-cloud-application-workloads":
                    actions = spec.get("validationActions") or []
                    if "Deny" in actions:
                        prod_action = "Deny"
                    elif actions:
                        prod_action = str(actions[0])
        except ValueError:
            pass

    # 7. app-egress-restricted: default-deny egress NetworkPolicy present in apps
    np_res = _run(
        ["kubectl", "--request-timeout=20s", "-n", "apps", "get", "networkpolicies.networking.k8s.io", "-o", "json"],
        runner=runner, timeout=45,
    )
    app_egress_ok = False
    if np_res.returncode == 0:
        try:
            for np in json.loads(np_res.stdout).get("items", []):
                spec = np.get("spec") or {}
                selector = spec.get("podSelector")
                ptypes = spec.get("policyTypes") or []
                if selector == {} and "Egress" in ptypes and not spec.get("egress"):
                    app_egress_ok = True
                    break
        except ValueError:
            pass

    return {
        "admin-mfa": admin_mfa_ok,
        "ssh-key-only": ssh_password_auth,
        "alert-notifications": alerts_enabled,
        "offsite-backups": offsite_ok,
        "evidence-pack-timer": evidence_timer_ok,
        "prod-policy-enforce": prod_action,
        "app-egress-restricted": app_egress_ok,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--default-profile", action="store_true", help="Evaluate the normative default product profile")
    group.add_argument("--live", action="store_true", help="Inspect the running host and cluster read-only")
    group.add_argument("--config", help="Path to YAML/JSON file containing observed control states")
    parser.add_argument("--decisions", help="Path to YAML/JSON file containing recorded owner decisions")
    parser.add_argument("--date", help="Reference ISO date (YYYY-MM-DD) for decision expiry checks")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument("--markdown", action="store_true", help="Emit Markdown evidence-pack section")
    args = parser.parse_args(argv)

    try:
        if args.default_profile:
            observed = sd.default_product_config()
        elif args.live:
            observed = collect_live_observed()
        else:
            observed = sd.load_data_file(args.config)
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
