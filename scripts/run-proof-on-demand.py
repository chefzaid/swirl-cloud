#!/usr/bin/env python3
"""Auditor Proof-on-Demand runner with verifiable signed evidence output (TODO §61).

Runs 5 sandboxed, self-cleaning compliance proofs safe to invoke at any moment:
  1. backup-restore-sandbox      Hot DB backup -> isolated restore -> tamper refusal
  2. cross-tenant-isolation      8-check ephemeral dual-canary tenant isolation suite
  3. policy-denied-workload      Refusal of non-compliant app contract & agent prod mutation
  4. expired-grant-refused       API key expiry & immediate revocation enforcement
  5. billing-promise-sla-credit  Price-promise violation refusal & automatic SLA credit

Writes a dated proof report + SHA-256 manifest (and optional ssh-keygen -Y Ed25519
signature) ready to include in the Compliance Evidence pack (§36).
"""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_billing  # noqa: E402
from cloud_validation import safe_write_text as _cv_safe_write_text, utc_now_iso  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cloud_evidence as ev  # noqa: E402
import cozystack_driver  # noqa: E402

SIGN_NAMESPACE = "swirl-cloud-proof-on-demand"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def proof_backup_restore_sandbox():
    with tempfile.TemporaryDirectory(prefix="proof-bkp-") as tmp:
        db = Path(tmp) / "live.sqlite3"
        bkp = Path(tmp) / "backup.sqlite3"
        restored = Path(tmp) / "restored.sqlite3"
        plane = cp.CloudControlPlane(db, driver=cozystack_driver.InMemoryCozystackDriver())
        try:
            plane.create_resource(
                org_id="proof-org", project_id="sandbox", kind="postgres",
                name="ledger-db", size="pg-standard-2", role="admin",
            )
            plane.reconcile_all()
            bmeta = ev.backup_control_plane_db(plane, bkp)
            rmeta = ev.restore_and_verify_backup(bkp, restored)
            tamper_caught = False
            raw = bytearray(bkp.read_bytes())
            raw[-1] ^= 0xFF
            bkp.write_bytes(bytes(raw))
            try:
                ev.restore_and_verify_backup(bkp, Path(tmp) / "bad.sqlite3")
            except ev.EvidenceTamperError:
                tamper_caught = True
            passed = bmeta["integrity_ok"] and rmeta["integrity_ok"] and rmeta["counts"] == bmeta["counts"] and tamper_caught
            return {
                "id": "backup-restore-sandbox",
                "control": "backup",
                "passed": passed,
                "detail": f"restored_resources={rmeta['counts']['resources']}, tamper_caught={tamper_caught}",
            }
        finally:
            plane.close()


def proof_cross_tenant_isolation():
    iso = _load("verify_iso_pod", ROOT / "scripts/verify-cloud-isolation.py")
    report = iso.run_isolation_checks()
    return {
        "id": "cross-tenant-isolation",
        "control": "network-segmentation",
        "passed": report["passed"],
        "detail": f"{report['total'] - report['failed']}/{report['total']} canary isolation checks passed",
    }


def proof_policy_denied_workload():
    comp = _load("compile_app_pod", ROOT / "scripts/compile-app-contract.py")
    privileged_refused = False
    try:
        comp.validate_contract({
            "schemaVersion": 1, "name": "root-pod", "image": "registry.internal/app:1.0.0",
            "port": 80, "healthPath": "/healthz",
        })
    except comp.AppContractError:
        privileged_refused = True

    secret_env_refused = False
    try:
        comp.validate_contract({
            "schemaVersion": 1, "name": "leaky-pod", "image": "registry.internal/app:1.0.0",
            "port": 8080, "healthPath": "/healthz", "env": {"DB_PASSWORD": "plain"},
        })
    except comp.AppContractError:
        secret_env_refused = True

    agent_ok, agent_reason = cp.authorize(
        "agent", "resource.create", tags={"env": "prod"}, allowed_actions={"resource.create"}
    )
    passed = privileged_refused and secret_env_refused and (not agent_ok)
    return {
        "id": "policy-denied-workload",
        "control": "workload-isolation",
        "passed": passed,
        "detail": f"priv_port_refused={privileged_refused}, secret_env_refused={secret_env_refused}, agent_prod_refused={not agent_ok} ({agent_reason})",
    }


def proof_expired_grant_refused():
    with tempfile.TemporaryDirectory(prefix="proof-grant-") as tmp:
        plane = cp.CloudControlPlane(Path(tmp) / "grant.sqlite3")
        try:
            t0 = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
            short_key = plane.create_api_key(
                org_id="proof-org", project_id="sandbox", name="temp-grant",
                role="viewer", expires_days=1, now=t0,
            )
            valid_now = plane.authenticate_api_key(short_key["token"], now=t0 + timedelta(hours=12)) is not None
            expired_refused = plane.authenticate_api_key(short_key["token"], now=t0 + timedelta(days=2)) is None

            long_key = plane.create_api_key(
                org_id="proof-org", project_id="sandbox", name="revoked-grant",
                role="viewer", expires_days=30, now=t0,
            )
            plane.revoke_api_key(long_key["key"]["id"], org_id="proof-org", project_id="sandbox", now=t0)
            revoked_refused = plane.authenticate_api_key(long_key["token"], now=t0 + timedelta(minutes=1)) is None

            passed = valid_now and expired_refused and revoked_refused
            return {
                "id": "expired-grant-refused",
                "control": "access-review",
                "passed": passed,
                "detail": f"valid_in_window={valid_now}, expired_refused={expired_refused}, revoked_refused={revoked_refused}",
            }
        finally:
            plane.close()


def proof_billing_promise_sla_credit():
    with tempfile.TemporaryDirectory(prefix="proof-bill-") as tmp:
        plane = cp.CloudControlPlane(Path(tmp) / "bill.sqlite3")
        try:
            t0 = datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc)
            plane.create_resource(
                org_id="proof-org", project_id="prod", kind="postgres",
                name="db-1", size="pg-standard-2", role="admin", now=t0,
            )
            promise_enforced = False
            try:
                cloud_billing.generate_monthly_invoice(
                    plane, "proof-org", 2026, 11, override_rates={"pg-standard-2": 999.0}
                )
            except cloud_billing.PricePromiseViolationError:
                promise_enforced = True

            inv = cloud_billing.generate_monthly_invoice(
                plane, "proof-org", 2026, 11, measured_availability_pct=97.0, sla_target_pct=99.5
            )
            credit_applied = len(inv["credits"]) == 1 and inv["credits"][0]["amount_eur"] < 0
            passed = promise_enforced and credit_applied
            return {
                "id": "billing-promise-sla-credit",
                "control": "service-availability",
                "passed": passed,
                "detail": f"price_promise_enforced={promise_enforced}, sla_credit_applied={credit_applied}",
            }
        finally:
            plane.close()


PROOFS = {
    "backup-restore-sandbox": proof_backup_restore_sandbox,
    "cross-tenant-isolation": proof_cross_tenant_isolation,
    "policy-denied-workload": proof_policy_denied_workload,
    "expired-grant-refused": proof_expired_grant_refused,
    "billing-promise-sla-credit": proof_billing_promise_sla_credit,
}


def _safe_write_text(path: Path, text: str, label: str) -> None:
    _cv_safe_write_text(path, text, mode=0o600, label=label)


def run_proofs(selected=None, *, output_dir=None, auditor="auditor", sign_key=None):
    chosen = list(selected or PROOFS.keys())
    unknown = next((name for name in chosen if name not in PROOFS), None)
    if unknown is not None:
        raise ValueError(f"Unknown proof {unknown!r}; available: {sorted(PROOFS)}")

    results = [PROOFS[name]() for name in chosen]
    all_passed = all(r["passed"] for r in results)
    bundle = {
        "schemaVersion": 1,
        "generatedAt": utc_now_iso(),
        "auditor": auditor,
        "passed": all_passed,
        "total": len(results),
        "failed": sum(1 for r in results if not r["passed"]),
        "proofs": results,
    }

    if output_dir:
        out = Path(output_dir)
        if out.is_symlink():
            raise ValueError(f"Refusing to write proof bundle through symlinked directory: {out}")
        out.mkdir(parents=True, exist_ok=True)
        report_path = out / "proof-report.json"
        payload = json.dumps(bundle, indent=2, sort_keys=True) + "\n"
        _safe_write_text(report_path, payload, "proof report")
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        manifest = {
            "schemaVersion": 1,
            "file": "proof-report.json",
            "sha256": digest,
            "signed": False,
        }
        if sign_key:
            if str(sign_key).startswith("-") or str(report_path).startswith("-"):
                raise ValueError("Invalid sign_key or output path")
            subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-f", str(sign_key), "-n", SIGN_NAMESPACE, str(report_path)],
                check=True,
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=30,
            )
            manifest["signed"] = True
            manifest["signature_file"] = "proof-report.json.sig"
            manifest["signature_namespace"] = SIGN_NAMESPACE
        _safe_write_text(out / "PROOF_MANIFEST.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n", "proof manifest")
        bundle["manifest"] = manifest
    return bundle


_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")


def _is_safe_bundle_filename(name):
    return (
        isinstance(name, str)
        and bool(name)
        and "/" not in name
        and "\\" not in name
        and name not in (".", "..")
    )


def _run_ssh_verify(allowed_signers, identity: str, sig_path: Path, report_path: Path) -> str | None:
    try:
        proc = subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", str(allowed_signers), "-I", identity, "-n", SIGN_NAMESPACE, "-s", str(sig_path)],
            input=report_path.read_bytes(), capture_output=True, check=False, timeout=30,
        )
    except subprocess.TimeoutExpired:
        return "signature verification timed out after 30s"
    if proc.returncode != 0:
        return f"signature verification failed: {proc.stderr.decode('utf-8', 'replace')}"
    return None


def _verify_proof_signature(root, root_resolved, manifest, report_path, allowed_signers):
    if not manifest.get("signed"):
        return "proof bundle is unsigned while allowed_signers was required"
    if str(allowed_signers).startswith("-"):
        return "invalid allowed_signers path"
    sig_name = manifest.get("signature_file")
    if not _is_safe_bundle_filename(sig_name):
        return "unsafe or missing signature_file"
    sig_path = root / sig_name
    if sig_path.is_symlink() or not sig_path.is_file() or not sig_path.resolve().is_relative_to(root_resolved):
        return "invalid or symlinked signature file"
    if manifest.get("signature_namespace") != SIGN_NAMESPACE:
        return f"unexpected signature namespace {manifest.get('signature_namespace')!r}"
    signer_lines = [
        ln.strip() for ln in Path(allowed_signers).read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    identity = (signer_lines and signer_lines[0].split()[0]) or ""
    if not identity or identity.startswith("-") or str(sig_path).startswith("-"):
        return "invalid allowed_signers identity or signature path"
    return _run_ssh_verify(allowed_signers, identity, sig_path, report_path)


def _load_proof_manifest(root: Path) -> tuple[dict | None, str | None]:
    manifest_path = root / "PROOF_MANIFEST.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return None, "missing or invalid PROOF_MANIFEST.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"malformed PROOF_MANIFEST.json: {exc}"
    if not isinstance(manifest, dict):
        return None, "malformed PROOF_MANIFEST.json"
    file_name, expected_sha = manifest.get("file"), manifest.get("sha256")
    if not _is_safe_bundle_filename(file_name) or not isinstance(expected_sha, str) or not _SHA256_HEX_RE.fullmatch(expected_sha):
        return None, "unsafe or malformed manifest file/sha256"
    return manifest, None


def _validate_proof_report_hash(root, root_resolved, manifest):
    report_path = root / manifest["file"]
    if report_path.is_symlink() or not report_path.is_file() or not report_path.resolve().is_relative_to(root_resolved):
        return None, "invalid or symlinked proof report path"
    actual_sha = hashlib.sha256(report_path.read_bytes()).hexdigest()
    if not hmac.compare_digest(actual_sha, manifest["sha256"]):
        return None, "proof-report.json sha256 mismatch"
    return report_path, None


def _parse_proof_report_json(report_path):
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"malformed proof report JSON: {exc}"
    if not isinstance(report, dict):
        return None, "proof report must be a JSON object"
    return report, None


def verify_proof_bundle(bundle_dir, *, allowed_signers=None):
    root = Path(bundle_dir)
    if root.is_symlink() or not root.is_dir():
        return {"valid": False, "error": "missing or invalid proof bundle directory"}
    root_resolved = root.resolve()
    manifest, err = _load_proof_manifest(root)
    if err is not None:
        return {"valid": False, "error": err}

    report_path, hash_err = _validate_proof_report_hash(root, root_resolved, manifest)
    if hash_err is not None:
        return {"valid": False, "error": hash_err}

    if allowed_signers:
        sig_err = _verify_proof_signature(root, root_resolved, manifest, report_path, allowed_signers)
        if sig_err is not None:
            return {"valid": False, "error": sig_err}

    report, parse_err = _parse_proof_report_json(report_path)
    if parse_err is not None:
        return {"valid": False, "error": parse_err}
    return {"valid": report.get("passed") is True, "total": report.get("total", 0), "signed": manifest.get("signed") is True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proof", action="append", choices=sorted(PROOFS.keys()), help="Specific proof(s) to run (default: all 5)")
    parser.add_argument("--output", help="Optional directory to write proof-report.json + PROOF_MANIFEST.json")
    parser.add_argument("--auditor", default="auditor")
    parser.add_argument("--sign-key", help="Optional SSH private key for ssh-keygen -Y Ed25519 signature")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    try:
        bundle = run_proofs(args.proof, output_dir=args.output, auditor=args.auditor, sign_key=args.sign_key)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(bundle, indent=2, sort_keys=True))
    else:
        for p in bundle["proofs"]:
            print(f"[{'PASS' if p['passed'] else 'FAIL'}] {p['id']} ({p['control']}): {p['detail']}")
        print(f"Summary: {bundle['total'] - bundle['failed']}/{bundle['total']} passed")
    return 0 if bundle["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
