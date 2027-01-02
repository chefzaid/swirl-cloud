#!/usr/bin/env python3
"""Compliance report and evidence pack for an installed Swirl Cloud platform.

Evaluates the control catalog (k8s/files/compliance-controls.yaml) against live
Prometheus data and prints each control's status: PASS (evidence present, nothing
failing), FAIL, NO EVIDENCE, ATTESTED (a manual control whose control-calendar
duties were each done within their period) or MANUAL (not proven: documents an
operator supplies, and no current duty).
Controls map to NIS2, ISO/IEC 27001:2022 Annex A, DORA, GDPR and CIS requirements.

--evidence-pack writes a private archive with the report (JSON and Markdown), the
catalog, every query and its raw result, recent status history, the platform
verification report, the asset inventory and Trivy compliance summaries (plus the
access review with --access-review, and with --isms-documents DIR whether each
signed ISMS document is there, who approved it and when), and a SHA256SUMS manifest.
--sign-key signs the manifest with an SSH key (ssh-keygen -Y sign); an auditor
checks an archive with --verify ARCHIVE [--allowed-signers FILE --signer ID].
Everything is read-only; Kubernetes Secrets are never read.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import quote, urlencode, urlparse
from urllib.request import urlopen

import yaml

ROOT = Path(__file__).resolve().parents[1]
_LIB_DIR = str(ROOT / "scripts/lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
from cloud_validation import SHA256_RE, validate_ssh_arg as _validate_ssh_arg  # noqa: E402
CATALOG = ROOT / "k8s/files/compliance-controls.yaml"
STATE = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "swirl-cloud"
PROXY = "/api/v1/namespaces/infra/services/prometheus:9090/proxy"
SIGNATURE_NAMESPACE = "swirl-cloud-evidence"
PASS, FAIL, NO_EVIDENCE, ATTESTED, MANUAL = "PASS", "FAIL", "NO EVIDENCE", "ATTESTED", "MANUAL"


class Prometheus:
    def __init__(self, url=None):
        if url:
            clean = str(url).strip().rstrip("/")
            parsed = urlparse(clean)
            if parsed.scheme not in ("http", "https") or not parsed.hostname or any(ch.isspace() or ord(ch) < 32 for ch in clean):
                raise ValueError(f"Invalid Prometheus URL {url!r}: must use http:// or https://")
            self.url = clean
        else:
            self.url = None

    def get(self, path, params):
        query = urlencode(params, quote_via=quote)
        if self.url:
            with urlopen(f"{self.url}{path}?{query}", timeout=30) as response:
                body = response.read(16 * 1024 * 1024 + 1)
                if len(body) > 16 * 1024 * 1024:
                    raise RuntimeError("Prometheus response exceeded 16 MiB safety limit")
        else:
            result = subprocess.run(["kubectl", "--request-timeout=30s", "get", "--raw", f"{PROXY}{path}?{query}"],
                                    capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
            if result.returncode:
                raise RuntimeError(result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "kubectl failed")
            body = result.stdout
        response = json.loads(body)
        if not isinstance(response, dict) or response.get("status") != "success":
            err = response.get("error", "Prometheus query failed") if isinstance(response, dict) else "Prometheus query failed"
            raise RuntimeError(err)
        return response["data"]

    def query(self, expr):
        return self.get("/api/v1/query", {"query": expr})

    def query_range(self, expr, hours, step="15m"):
        end = time.time()
        return self.get("/api/v1/query_range", {"query": expr, "start": f"{end - hours * 3600:.0f}", "end": f"{end:.0f}",
                                                "step": step})


def series_text(series):
    labels = {k: v for k, v in series["metric"].items()
              if k not in ("__name__", "instance", "job", "pod", "container", "alertstate", "severity", "description", "status")}
    shown = ", ".join(f"{k}={v}" for k, v in sorted(labels.items()))
    return f"{shown or 'value'} ({series['value'][1]})"


def check_status(present, failing):
    if failing["result"]:
        return FAIL
    return PASS if present["result"] else NO_EVIDENCE


def duty_state(now=None, duties=None):
    """{duty id: "done" | "never done" | "overdue by N days"} from the control calendar,
    or None when the completions cannot be read (every manual control is then MANUAL)."""
    if duties is None:
        import duties
    try:
        rows = duties.status(duties.catalog(), duties.recorded(), now)
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError):
        return None
    return {duty["id"]: duty_status(overdue) for duty, _, overdue in rows}


def evaluate(catalog, prometheus, duty_states=None):
    """Return one result per control, with the raw query responses for the evidence pack.
    A control without checks is ATTESTED while every duty it names is done."""
    results = []
    for control in catalog["controls"]:
        checks = []
        for check in control.get("checks", []):
            entry = {"id": check["id"], "description": check["description"], "proves": check.get("proves", "control"),
                     "present_query": check["present"], "failing_query": check["failing"]}
            try:
                present, failing = prometheus.query(check["present"]), prometheus.query(check["failing"])
                # Keep every failing series but only a sample of the presence proof.
                entry.update(present={"series": len(present["result"]), "sample": present["result"][:5]}, failing=failing,
                             status=check_status(present, failing),
                             details=[series_text(s) for s in failing["result"]][:10])
            except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
                entry.update(status=NO_EVIDENCE, details=[f"query failed: {error}"])
            checks.append(entry)
        order = [FAIL, NO_EVIDENCE, PASS]
        status = min((c["status"] for c in checks), key=order.index) if checks else MANUAL
        duties = [{"id": duty, "status": (duty_states or {}).get(duty, "not readable")} for duty in control.get("duties", [])]
        if not checks and duties and all(duty["status"] == "done" for duty in duties):
            status = ATTESTED
        results.append({"id": control["id"], "title": control["title"], "objective": control["objective"],
                        "frameworks": control.get("frameworks", {}), "status": status, "checks": checks,
                        "duties": duties, "manual": control.get("manual", [])})
    return results


def framework_summary(catalog, results, selected=None):
    summary = {}
    for key, name in catalog["frameworks"].items():
        if selected and key != selected:
            continue
        mapped = [r for r in results if key in r["frameworks"]]
        automated = [r for r in mapped if r["status"] not in (MANUAL, ATTESTED)]
        summary[key] = {"name": name, "controls": len(mapped), "automated": len(automated),
                        "passing": sum(r["status"] == PASS for r in automated),
                        "failing": sum(r["status"] == FAIL for r in automated),
                        "no_evidence": sum(r["status"] == NO_EVIDENCE for r in automated),
                        "attested": sum(r["status"] == ATTESTED for r in mapped),
                        "manual": sum(r["status"] == MANUAL for r in mapped)}
    return summary


def counts(results):
    return {status: sum(r["status"] == status for r in results) for status in (PASS, FAIL, NO_EVIDENCE, ATTESTED, MANUAL)}


def tool_only(results):
    """Passing checks that show only that a tool runs (proves: tool in the catalog)."""
    return [check for result in results for check in result["checks"] if check["status"] == PASS and check["proves"] == "tool"]


TOOL_ONLY = "proves only that the tool runs"


def render_text(results, summary, generated):
    lines = [f"Swirl Cloud compliance report - {generated:%Y-%m-%d %H:%M} UTC", "",
             "Controls by framework: proven by measurement, attested by a person, not proven:"]
    for item in summary.values():
        unproven = item["controls"] - item["passing"] - item["attested"]
        lines.append(f"  {item['name']}: {item['passing']} measured, {item['attested']} attested, {unproven} not proven"
                     f" of {item['controls']} ({item['failing']} failing, {item['no_evidence']} without evidence,"
                     f" {item['manual']} manual)")
    lines.append("")
    for result in results:
        lines.append(f"[{result['status']}] {result['id']}: {result['title']}")
        for check in result["checks"]:
            if check["status"] != PASS:
                lines.append(f"       {check['id']} {check['status'].lower()}: {check['description']}")
                lines += [f"         {detail}" for detail in check["details"]]
            elif check["proves"] == "tool":
                lines.append(f"       {check['id']} passing, {TOOL_ONLY}: {check['description']}")
        lines += [f"       duty {duty['id']}: {duty['status']}" for duty in result["duties"]]
        lines += [f"       manual evidence: {item}" for item in result["manual"]]
    total = counts(results)
    lines += ["", f"Summary: {total[PASS]} passing, {total[FAIL]} failing, {total[NO_EVIDENCE]} without evidence, "
                  f"{total[ATTESTED]} attested, {total[MANUAL]} manual and not proven",
              f"{len(tool_only(results))} passing checks prove only that a tool runs."]
    return "\n".join(lines)


def natural_key(text):
    """Order A.5.9 before A.5.15 and 21(2)(b) before 23."""
    return [(0, int(part), "") if part.isdigit() else (1, 0, part) for part in re.split(r"(\d+)", str(text))]


def render_markdown(results, summary, generated, platform):
    lines = ["# Compliance evidence report", "",
             f"Generated {generated:%Y-%m-%d %H:%M:%S} UTC from the live platform"
             f" (revision `{platform.get('revision', 'unknown')}`).", "",
             "Status: **PASS** evidence present and nothing failing; **FAIL** a check is failing;"
             " **NO EVIDENCE** the signal is missing; **ATTESTED** a person did the control's periodic duties in time;"
             " **MANUAL** not proven, documents listed below. A check marked *tool only* shows that a tool runs or a"
             " job completed, not that the control's objective is met.", "",
             "## Frameworks", "", "| Framework | Measured | Attested | Not proven | Failing | No evidence |",
             "|---|---|---|---|---|---|"]
    for item in summary.values():
        unproven = item["controls"] - item["passing"] - item["attested"]
        lines.append(f"| {item['name']} | {item['passing']}/{item['controls']} | {item['attested']} | {unproven} | "
                     f"{item['failing']} | {item['no_evidence']} |")
    for key, item in summary.items():
        lines += ["", f"### {item['name']}", "", "| Requirement | Control | Status |", "|---|---|---|"]
        rows = sorted(((requirement, r) for r in results for requirement in r["frameworks"].get(key, [])),
                      key=lambda row: (natural_key(row[0]), row[1]["id"]))
        lines += [f"| {requirement} | {r['title']} (`{r['id']}`) | {r['status']} |" for requirement, r in rows]
    lines += ["", "## Controls"]
    for result in results:
        lines += ["", f"### {result['title']} (`{result['id']}`): {result['status']}", "", result["objective"], ""]
        for check in result["checks"]:
            marker = " *(tool only)*" if check["proves"] == "tool" else ""
            lines.append(f"- **{check['status']}** `{check['id']}`{marker}: {check['description']}")
            lines += [f"  - {detail}" for detail in check["details"]]
        lines += [f"- Duty `{duty['id']}`: {duty['status']}" for duty in result["duties"]]
        if result["manual"]:
            lines.append("- Manual evidence to attach:")
            lines += [f"  - [ ] {item}" for item in result["manual"]]
    return "\n".join(lines) + "\n"


def command_output(*command, timeout=300):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, cwd=ROOT)
        return result.stdout if result.returncode in (0, 1) else result.stdout + result.stderr
    except (OSError, subprocess.SubprocessError) as error:
        return str(error)


def platform_context():
    # The monthly timer runs from a source snapshot without .git; its REVISION
    # file names the commit it was taken from.
    snapshot = ROOT / "REVISION"
    if snapshot.is_file() and not (ROOT / ".git").exists():
        revision = snapshot.read_text().strip()
    else:
        revision = command_output("git", "-C", str(ROOT), "describe", "--always", "--dirty").strip()
    nodes = command_output("kubectl", "--request-timeout=20s", "get", "nodes", "-o",
                           "jsonpath={range .items[*]}{.metadata.name} {.status.nodeInfo.kubeletVersion} "
                           "{.status.nodeInfo.osImage}{'\\n'}{end}")
    return {"revision": revision, "nodes": [line for line in nodes.splitlines() if line.strip()]}


def trivy_compliance():
    raw = command_output("kubectl", "--request-timeout=30s", "get", "clustercompliancereports.aquasecurity.github.io", "-o", "json")
    try:
        reports = json.loads(raw)["items"]
    except (ValueError, KeyError):
        return {"error": raw.strip()[:500]}
    summary = []
    for report in reports:
        status = report.get("status", {})
        failed = [f"{c.get('id')} {c.get('name')}" for c in status.get("detailReport", {}).get("results", [])
                  if any(check.get("success") is False for check in c.get("checks", []))]
        summary.append({"name": report["metadata"]["name"], "title": report.get("spec", {}).get("compliance", {}).get("title"),
                        "summary": status.get("summary"), "updated": status.get("updateTimestamp"), "failing_checks": failed})
    return summary


def duty_status(overdue):
    if overdue == -1:
        return "never done"
    return f"overdue by {overdue} days" if overdue is not None else "done"


def duty_records(now, duties=None):
    """The control calendar's periodic duties (config/control-calendar.yaml) with
    their last recorded completion, for the evidence pack."""
    if duties is None:
        import duties
    try:
        catalog, completions = duties.catalog(), duties.recorded()
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        return {"error": str(error)}
    rows = []
    for duty, last, overdue in duties.status(catalog, completions, now):
        done = completions.get(duty["id"], {})
        rows.append({"id": duty["id"], "name": duty["name"], "every_days": duty["every_days"],
                     "evidence": duty.get("evidence", ""), "done_by": duty.get("done_by", ""),
                     "last_done": last.strftime("%Y-%m-%dT%H:%M:%SZ") if last else None,
                     "recorded_by": done.get("by"), "note": done.get("note"),
                     "status": duty_status(overdue)})
    return {"generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "duties": rows}


def oscal_files(catalog_text, results, generated, platform):
    """oscal/catalog.json, oscal/system-security-plan.json, and oscal/assessment-results.json."""
    import oscal
    version = platform.get("revision", "unknown")
    parsed = yaml.safe_load(catalog_text)
    return {
        "oscal/catalog.json": json.dumps(oscal.catalog(parsed, generated, version), indent=2),
        "oscal/system-security-plan.json": json.dumps(oscal.system_security_plan(parsed, generated, version, platform), indent=2),
        "oscal/assessment-results.json": json.dumps(oscal.assessment_results(results, generated, version, platform), indent=2),
    }


def _archive_evidence_dir(output_dir, name, base, generated):
    if output_dir.is_symlink():
        raise SystemExit(f"Refusing to write evidence pack through symlinked directory: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    archive_path = output_dir / f"{name}.tar.gz"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(archive_path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle, tarfile.open(fileobj=handle, mode="w:gz") as archive:
            for path in sorted(base.rglob("*")):
                if path.is_file():
                    info = archive.gettarinfo(str(path), f"{name}/{path.relative_to(base)}")
                    info.mode, info.uid, info.gid, info.uname, info.gname = 0o600, 0, 0, "", ""
                    info.mtime = int(generated.timestamp())
                    with path.open("rb") as content:
                        archive.addfile(info, content)
    except BaseException:
        archive_path.unlink(missing_ok=True)
        raise
    return archive_path


def _collect_optional_pack_files(access_review, isms_documents, change_log_since, secure_defaults,
                                 secure_defaults_decisions, proof_on_demand):
    extra = {}
    if isms_documents:
        import isms_kit
        extra["context/isms-documents.json"] = json.dumps(isms_kit.approvals(isms_documents), indent=2)
    if change_log_since:
        extra["context/change-log.json"] = command_output(sys.executable, str(ROOT / "scripts/change-log.py"),
                                                          "--since", change_log_since, "--format", "json")
    if access_review:
        extra["context/access-review.json"] = command_output(sys.executable, str(ROOT / "scripts/access-review.py"),
                                                             "--format", "json", timeout=1200)
    if secure_defaults or secure_defaults_decisions:
        sd_cmd = [sys.executable, str(ROOT / "scripts/check-secure-defaults.py"), "--live", "--json"]
        if secure_defaults_decisions:
            sd_cmd += ["--decisions", str(secure_defaults_decisions)]
        extra["context/secure-defaults.json"] = command_output(*sd_cmd)
    if proof_on_demand:
        extra["context/proof-on-demand.json"] = command_output(
            sys.executable, str(ROOT / "scripts/run-proof-on-demand.py"), "--json", timeout=300
        )
    return extra


def write_pack(output_dir, catalog_text, results, summary, generated, platform, history, sign_key, access_review=False,
               isms_documents=None, change_log_since=None, secure_defaults=False, secure_defaults_decisions=None,
               proof_on_demand=False):
    stamp = f"{generated:%Y%m%dT%H%M%SZ}"
    name = f"swirl-cloud-evidence-{stamp}"
    files = {
        "report.json": json.dumps({"generated_at": generated.isoformat(), "platform": platform, "frameworks": summary,
                                   "controls": [dict(r) for r in results]}, indent=2),
        "report.md": render_markdown(results, summary, generated, platform),
        "controls.yaml": catalog_text,
        "history.json": json.dumps(history, indent=2),
        # The same catalog and results in OSCAL, for compliance tools to import.
        **oscal_files(catalog_text, results, generated, platform),
        "context/verification.json": command_output(sys.executable, str(ROOT / "scripts/verify-platform.py"), "--json",
                                                    "--skip-endpoints"),
        "context/trivy-compliance.json": json.dumps(trivy_compliance(), indent=2),
        "context/asset-inventory.json": command_output(sys.executable, str(ROOT / "scripts/asset-inventory.py"),
                                                       "--format", "json"),
        "context/duties.json": json.dumps(duty_records(generated), indent=2),
        **_collect_optional_pack_files(access_review, isms_documents, change_log_since, secure_defaults,
                                       secure_defaults_decisions, proof_on_demand),
    }
    with tempfile.TemporaryDirectory(prefix="swirl-cloud-evidence.") as directory:
        base = Path(directory) / name
        for path, text in files.items():
            target = base / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        manifest = "".join(f"{hashlib.sha256((base / p).read_bytes()).hexdigest()}  {p}\n" for p in sorted(files))
        (base / "SHA256SUMS").write_text(manifest)
        if sign_key:
            safe_key = _validate_ssh_arg(sign_key, "sign_key")
            subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", safe_key, "-n", SIGNATURE_NAMESPACE,
                            str(base / "SHA256SUMS")], check=True, stdin=subprocess.DEVNULL, timeout=30)
        archive_path = _archive_evidence_dir(output_dir, name, base, generated)
    return archive_path, hashlib.sha256(manifest.encode()).hexdigest()


def _verify_pack_signature(sums_path, signature, allowed_signers, signer):
    if not signature.exists():
        print("UNSIGNED: no SHA256SUMS.sig in the archive")
        return 1 if allowed_signers else 0
    if not allowed_signers:
        print("SIGNED: pass --allowed-signers FILE --signer ID to verify the signature")
        return 0
    try:
        safe_signers = _validate_ssh_arg(allowed_signers, "allowed_signers")
        safe_signer = _validate_ssh_arg(signer, "signer")
    except ValueError as error:
        print(f"FAIL: {error}")
        return 1
    with sums_path.open("rb") as manifest:
        try:
            result = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", safe_signers, "-I", safe_signer,
                                     "-n", SIGNATURE_NAMESPACE, "-s", str(signature)], stdin=manifest,
                                    capture_output=True, text=True, timeout=30)
        except subprocess.TimeoutExpired:
            print("FAIL: ssh-keygen signature verification timed out")
            return 1
    print(("PASS: " if result.returncode == 0 else "FAIL: ") + (result.stdout + result.stderr).strip())
    return result.returncode


def _parse_sha256sums(sums_path):
    listed, problems = {}, []
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, sep, path = line.partition("  ")
        if not sep or not path or not SHA256_RE.fullmatch(digest):
            problems.append(f"malformed SHA256SUMS entry: {line!r}")
        elif path in listed or path.startswith("/") or ".." in Path(path).parts:
            problems.append(f"invalid or duplicate manifest path: {path!r}")
        else:
            listed[path] = digest
    if not listed:
        problems.append("SHA256SUMS manifest is empty")
    return listed, problems


def verify_pack(archive_path, allowed_signers, signer):
    with tempfile.TemporaryDirectory(prefix="swirl-cloud-evidence-verify.") as directory, \
            tarfile.open(archive_path, "r:gz") as archive:
        archive.extractall(directory, filter="data")
        entries = list(Path(directory).iterdir())
        if len(entries) != 1 or not entries[0].is_dir() or entries[0].is_symlink():
            print("FAIL: the archive must contain exactly one evidence directory")
            return 1
        base = entries[0]
        sums_path = base / "SHA256SUMS"
        if not sums_path.is_file() or sums_path.is_symlink():
            print("FAIL: missing SHA256SUMS manifest in evidence archive")
            return 1
        listed, problems = _parse_sha256sums(sums_path)
        present = {str(p.relative_to(base)) for p in base.rglob("*") if p.is_file()} - {"SHA256SUMS", "SHA256SUMS.sig"}
        problems += [f"not in manifest: {p}" for p in sorted(present - set(listed))]
        problems += [f"missing: {p}" for p in sorted(set(listed) - present)]
        problems += [f"altered: {p}" for p in sorted(set(listed) & present)
                     if not hmac.compare_digest(hashlib.sha256((base / p).read_bytes()).hexdigest(), listed[p])]
        if problems:
            print("FAIL: " + "; ".join(problems))
            return 1
        print(f"PASS: {len(listed)} files match SHA256SUMS ({base.name})")
        return _verify_pack_signature(sums_path, base / "SHA256SUMS.sig", allowed_signers, signer)


def evidence_pack(args, prometheus, catalog_text, results, summary, generated, platform):
    try:
        history = prometheus.query_range("swirl_cloud_compliance_control_status", args.history_hours)
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
        history = {"error": str(error)}
    path, digest = write_pack(args.output_dir, catalog_text, results, summary, generated, platform, history,
                              args.sign_key, args.access_review, args.isms_documents, args.change_log_since,
                              args.secure_defaults, args.secure_defaults_decisions, args.proof_on_demand)
    print(f"\nEvidence pack: {path}\nManifest SHA-256: {digest}"
          f"{' (signed)' if args.sign_key else ''}. Verify with: {Path(sys.argv[0]).name} --verify {path}",
          file=sys.stderr)


def _emit_compliance_output(fmt, results, summary, generated, platform):
    if fmt == "json":
        print(json.dumps({"generated_at": generated.isoformat(), "platform": platform, "frameworks": summary,
                          "controls": [{k: v for k, v in r.items() if k != "checks"} |
                                       {"checks": [{k: v for k, v in c.items() if k not in ("present", "failing")}
                                                   for c in r["checks"]]} for r in results]}, indent=2))
    elif fmt == "markdown":
        print(render_markdown(results, summary, generated, platform), end="")
    else:
        print(render_text(results, summary, generated))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    parser.add_argument("--framework", help="limit the summary to one framework key (nis2, iso27001, dora, gdpr, cis, soc2, hds, bsi_c5, bsi_grundschutz)")
    parser.add_argument("--evidence-pack", action="store_true", help="also write a private evidence archive")
    parser.add_argument("--output-dir", type=Path, default=STATE / "compliance")
    parser.add_argument("--sign-key", type=Path, help="SSH private key that signs the evidence manifest")
    parser.add_argument("--history-hours", type=int, default=24, help="status history included in the pack")
    parser.add_argument("--access-review", action="store_true",
                        help="include the access review (scripts/access-review.py, about two minutes) in the pack")
    parser.add_argument("--isms-documents", type=Path, metavar="DIR",
                        help="directory of the signed ISMS documents (./install.sh --isms-kit) to record in the pack")
    parser.add_argument("--change-log-since", metavar="DATE",
                        help="include the change records since this date (scripts/change-log.py) in the pack")
    parser.add_argument("--secure-defaults", action="store_true",
                        help="include live secure-by-default compliance evaluation (scripts/check-secure-defaults.py --live)")
    parser.add_argument("--secure-defaults-decisions", type=Path, metavar="FILE",
                        help="recorded secure-default deviation decisions file (implies --secure-defaults)")
    parser.add_argument("--proof-on-demand", action="store_true",
                        help="include sandboxed proof-on-demand results (scripts/run-proof-on-demand.py --json) in the pack")
    parser.add_argument("--prometheus-url", help="query Prometheus directly instead of through the Kubernetes API")
    parser.add_argument("--strict", action="store_true", help="exit 1 when a control fails or lacks evidence")
    parser.add_argument("--verify", type=Path, metavar="ARCHIVE", help="check an evidence archive and its signature")
    parser.add_argument("--allowed-signers", type=Path, help="ssh-keygen allowed signers file for --verify")
    parser.add_argument("--signer", default="evidence", help="signer identity in the allowed signers file")
    args = parser.parse_args()
    if args.verify:
        return verify_pack(args.verify, args.allowed_signers, args.signer)
    catalog_text = CATALOG.read_text()
    catalog = yaml.safe_load(catalog_text)
    if args.framework and args.framework not in catalog["frameworks"]:
        parser.error(f"unknown framework {args.framework}; choose from {', '.join(catalog['frameworks'])}")
    if args.sign_key and not shutil.which("ssh-keygen"):
        parser.error("--sign-key needs ssh-keygen (OpenSSH)")
    prometheus = Prometheus(args.prometheus_url)
    generated = datetime.now(timezone.utc).replace(microsecond=0)
    results = evaluate(catalog, prometheus, duty_state(generated))
    if args.framework:
        results = [r for r in results if args.framework in r["frameworks"]]
    summary = framework_summary(catalog, results, args.framework)
    platform = platform_context()
    _emit_compliance_output(args.format, results, summary, generated, platform)
    if args.evidence_pack:
        evidence_pack(args, prometheus, catalog_text, results, summary, generated, platform)
    total = counts(results)
    return 1 if args.strict and (total[FAIL] or total[NO_EVIDENCE]) else 0


if __name__ == "__main__":
    sys.exit(main())
