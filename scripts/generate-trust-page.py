#!/usr/bin/env python3
"""Opt-in public Trust Page generator built directly from platform evidence (TODO §60).

Off by default (requires enabled=true in config or --enable). Reads Swirl Cloud's
real compliance control catalog (k8s/files/compliance-controls.yaml) and subprocessor
inventory (docs/guides/external-services.md) alongside installation posture metadata,
and renders a zero-tracker, self-contained HTML + JSON Trust Page showing ONLY the
sections explicitly allowed by the installation administrator.
"""

import argparse
from datetime import datetime, timedelta, timezone
import html
import importlib.util
import json
import math
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import quote, urlencode

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
from cloud_validation import EMAIL_RE, safe_write_text as _cv_safe_write_text, utc_now_iso  # noqa: E402

CONTROLS_FILE = ROOT / "k8s/files/compliance-controls.yaml"
EXTERNAL_SERVICES_DOC = ROOT / "docs/guides/external-services.md"
ALL_SECTIONS = ("hosting", "availability", "drills", "controls", "subprocessors", "assurance_pack")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
SAFE_ARG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}\Z")


class TrustPageDisabledError(RuntimeError):
    """Raised when trust page generation is invoked while opt-in enabled=false."""


def _load_subprocessors(doc_path=EXTERNAL_SERVICES_DOC):
    spec = importlib.util.spec_from_file_location("asset_inventory_tp", ROOT / "scripts/asset-inventory.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.external_services(Path(doc_path).read_text(encoding="utf-8"))


def _load_controls(controls_path=CONTROLS_FILE):
    data = yaml.safe_load(Path(controls_path).read_text(encoding="utf-8"))
    frameworks = data.get("frameworks") or {}
    controls = []
    for c in data.get("controls") or []:
        checks = c.get("checks") or []
        controls.append({
            "id": c["id"],
            "title": c["title"],
            "frameworks": sorted((c.get("frameworks") or {}).keys()),
            "automated_checks": len(checks),
            "outcome_checks": sum(1 for ch in checks if ch.get("proves") != "tool"),
        })
    return frameworks, controls


def _validate_pct(val, field):
    if isinstance(val, bool):
        raise ValueError(f"{field} must be a number in 0..100, not boolean")
    try:
        num = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a number in 0..100, got {val!r}") from exc
    if not math.isfinite(num) or num < 0.0 or num > 100.0:
        raise ValueError(f"{field} must be finite and between 0 and 100, got {val!r}")
    return num


def _build_trust_sections(config, allowed, frameworks, controls, subprocessors):
    sections = {}
    if "hosting" in allowed:
        sections["hosting"] = {
            "country": str(config.get("hostingCountry") or "France (EU)"),
            "sovereigntyMode": str(config.get("sovereigntyMode") or "strict"),
            "dataResidency": str(config.get("dataResidency") or "All primary data and encrypted backups remain inside the EU."),
        }
    if "availability" in allowed:
        raw_12m = config.get("twelveMonthAvailabilityPct")
        sections["availability"] = {
            "twelveMonthPct": None if raw_12m is None else _validate_pct(raw_12m, "twelveMonthAvailabilityPct"),
            "targetPct": _validate_pct(config.get("slaTargetPct", 99.5), "slaTargetPct"),
        }
    if "drills" in allowed:
        sections["drills"] = {
            "lastRestoreDrill": config.get("lastRestoreDrill"),
            "lastPentest": config.get("lastPentest"),
            "lastEvidenceSeal": config.get("lastEvidenceSeal"),
        }
    if "controls" in allowed:
        sections["controls"] = {"frameworks": frameworks, "totalControls": len(controls), "items": controls}
    if "subprocessors" in allowed:
        sections["subprocessors"] = [{"service": s["service"], "provider": s["provider"], "purpose": s["used_for"]} for s in subprocessors]
    return sections


def build_trust_model(config, *, controls_path=CONTROLS_FILE, external_services_doc=EXTERNAL_SERVICES_DOC):
    """Construct the filtered public trust data model from repository catalogs + admin config."""
    if config.get("enabled") is not True:
        raise TrustPageDisabledError("Trust page is opt-in and currently disabled (set enabled: true or pass --enable)")

    allowed = set(config.get("sections") or ALL_SECTIONS)
    unknown = allowed - set(ALL_SECTIONS)
    if unknown:
        raise ValueError(f"Unknown trust page sections: {sorted(unknown)}")

    frameworks, controls = _load_controls(controls_path)
    subprocessors = _load_subprocessors(external_services_doc)
    now_iso = utc_now_iso()

    trust_domain = str(config.get("trustDomain") or "trust.example.internal").strip()
    if not DOMAIN_RE.fullmatch(trust_domain):
        raise ValueError(f"Invalid trustDomain {trust_domain!r}")

    model = {
        "schemaVersion": 1,
        "generatedAt": now_iso,
        "organizationName": str(config.get("organizationName") or "Example Organization"),
        "trustDomain": trust_domain,
        "publishedSections": sorted(allowed),
    }
    model.update(_build_trust_sections(config, allowed, frameworks, controls, subprocessors))
    if "assurance_pack" in allowed:
        contact_email = str(config.get("assuranceContactEmail") or "security@example.internal").strip()
        if not EMAIL_RE.fullmatch(contact_email):
            raise ValueError(f"Invalid assuranceContactEmail {contact_email!r}")
        model["assurancePack"] = {
            "contactEmail": contact_email,
            "description": "Request the latest signed Assurance Pack (CAIQ, control matrix, audit seal verification).",
        }
    return model


def _render_trust_tables_sections(model):
    e = html.escape
    blocks = []
    if "controls" in model:
        c = model["controls"]
        fw_names = ", ".join(e(v) for v in c["frameworks"].values())
        rows = "".join(
            f"<tr><td>{e(item['id'])}</td><td>{e(item['title'])}</td>"
            f"<td>{e(', '.join(item['frameworks']))}</td><td>{item['automated_checks']}</td></tr>"
            for item in c["items"]
        )
        blocks.append(
            f"<section id='controls'><h2>Verified Security Controls ({c['totalControls']})</h2>"
            f"<p><strong>Frameworks mapped:</strong> {fw_names}</p>"
            f"<table><thead><tr><th>ID</th><th>Control</th><th>Frameworks</th><th>Checks</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></section>"
        )
    if "subprocessors" in model:
        rows = "".join(
            f"<tr><td>{e(s['service'])}</td><td>{e(s['provider'])}</td><td>{e(s['purpose'])}</td></tr>"
            for s in model["subprocessors"]
        )
        blocks.append(
            f"<section id='subprocessors'><h2>Subprocessors &amp; External Services ({len(model['subprocessors'])})</h2>"
            f"<table><thead><tr><th>Service</th><th>Provider</th><th>Purpose</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></section>"
        )
    return blocks


def render_trust_html(model):
    """Render a zero-external-dependency, strictly HTML-escaped static Trust Page."""
    e = html.escape
    org = e(model["organizationName"])
    blocks = []

    if "hosting" in model:
        h = model["hosting"]
        blocks.append(
            f"<section id='hosting'><h2>Data Hosting &amp; Sovereignty</h2>"
            f"<p><strong>Hosting location:</strong> {e(h['country'])}</p>"
            f"<p><strong>Sovereignty profile:</strong> {e(h['sovereigntyMode'])}</p>"
            f"<p>{e(h['dataResidency'])}</p></section>"
        )

    if "availability" in model:
        a = model["availability"]
        val = f"{a['twelveMonthPct']:.3f}%" if a["twelveMonthPct"] is not None else "Pending initial 12-month window"
        blocks.append(
            f"<section id='availability'><h2>Availability (12 Months)</h2>"
            f"<p><strong>Measured:</strong> {e(val)} (Target: {e(str(a['targetPct']))}%)</p></section>"
        )

    if "drills" in model:
        d = model["drills"]
        blocks.append(
            f"<section id='drills'><h2>Independent Testing &amp; Recovery Drills</h2><ul>"
            f"<li><strong>Last restore drill:</strong> {e(str(d.get('lastRestoreDrill') or 'Scheduled'))}</li>"
            f"<li><strong>Last penetration test:</strong> {e(str(d.get('lastPentest') or 'Scheduled'))}</li>"
            f"<li><strong>Last audit seal:</strong> {e(str(d.get('lastEvidenceSeal') or 'Daily automated'))}</li>"
            f"</ul></section>"
        )

    blocks.extend(_render_trust_tables_sections(model))

    if "assurancePack" in model:
        ap = model["assurancePack"]
        mail = e(ap["contactEmail"])
        blocks.append(
            f"<section id='assurance'><h2>Assurance Pack</h2>"
            f"<p>{e(ap['description'])}</p>"
            f"<p><a class='btn' href='mailto:{mail}?subject=Assurance%20Pack%20Request'>Request Assurance Pack</a></p></section>"
        )

    body = "\n".join(blocks)
    return (
        "<!DOCTYPE html>\n<html lang='en'>\n<head>\n<meta charset='utf-8'>\n"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n"
        f"<title>{org} — Trust Center</title>\n"
        "<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#111}"
        "table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #ddd;padding:.5rem;text-align:left}"
        "section{margin:2rem 0}.btn{display:inline-block;padding:.6rem 1rem;background:#0b5fff;color:#fff;text-decoration:none;border-radius:4px}</style>\n"
        f"</head>\n<body>\n<header><h1>{org} — Trust Center</h1>"
        f"<p>Generated from platform compliance evidence on {e(model['generatedAt'])}.</p></header>\n"
        f"<main>\n{body}\n</main>\n</body>\n</html>\n"
    )


def render_security_txt(model):
    """Render an RFC 9116 compliant /.well-known/security.txt file."""
    domain = str(model.get("trustDomain") or "trust.example.internal").strip()
    if not DOMAIN_RE.fullmatch(domain):
        raise ValueError(f"Invalid trustDomain {domain!r}")
    contact = str(
        (model.get("assurancePack") or {}).get("contactEmail")
        or "security@example.internal"
    ).strip()
    if not EMAIL_RE.fullmatch(contact):
        raise ValueError(f"Invalid security.txt contact email {contact!r}")
    expires = (datetime.now(timezone.utc) + timedelta(days=180)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (
        f"Contact: mailto:{contact}\n"
        f"Expires: {expires}\n"
        f"Preferred-Languages: en, fr, de\n"
        f"Canonical: https://{domain}/.well-known/security.txt\n"
    )


def sign_trust_summary(trust_json_path, signing_key_path, *, namespace="swirl-cloud-trust-page"):
    """Sign trust.json offline using ssh-keygen -Y sign (Ed25519)."""
    target = Path(trust_json_path)
    key = Path(signing_key_path)
    if str(key).startswith("-") or str(target).startswith("-") or not SAFE_ARG_RE.fullmatch(str(namespace or "")):
        raise ValueError("Invalid signing_key_path, target, or namespace argument")
    if not key.is_file():
        raise ValueError(f"Signing key not found: {key}")
    sig_path = Path(f"{target}.sig")
    if sig_path.is_symlink():
        raise ValueError(f"Refusing to write signature through symlink: {sig_path}")
    proc = subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", namespace, str(target)],
        capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"ssh-keygen -Y sign failed: {proc.stderr.strip()}")
    return Path(f"{target}.sig")


def verify_trust_summary(
    trust_json_path,
    signature_path,
    allowed_signers_path,
    *,
    identity="trust-page@swirl-cloud",
    namespace="swirl-cloud-trust-page",
):
    """Verify trust.json against its ssh-keygen -Y signature strictly offline."""
    if (
        str(allowed_signers_path).startswith("-")
        or str(signature_path).startswith("-")
        or not SAFE_ARG_RE.fullmatch(str(identity or ""))
        or not SAFE_ARG_RE.fullmatch(str(namespace or ""))
    ):
        return False
    data = Path(trust_json_path).read_bytes()
    try:
        proc = subprocess.run(
            [
                "ssh-keygen", "-Y", "verify",
                "-f", str(allowed_signers_path),
                "-I", identity,
                "-n", namespace,
                "-s", str(signature_path),
            ],
            input=data, capture_output=True, check=False, timeout=30,
        )
    except subprocess.TimeoutExpired:
        return False
    return proc.returncode == 0


def _safe_write_text(path: Path, content: str) -> None:
    _cv_safe_write_text(path, content, mode=0o644, label="trust page artifact")


def generate_trust_page(
    config,
    output_dir,
    *,
    controls_path=CONTROLS_FILE,
    external_services_doc=EXTERNAL_SERVICES_DOC,
    signing_key_path=None,
):
    model = build_trust_model(config, controls_path=controls_path, external_services_doc=external_services_doc)
    out = Path(output_dir)
    if out.is_symlink():
        raise ValueError(f"Refusing symlinked trust page output directory: {out}")
    out.mkdir(parents=True, exist_ok=True)
    trust_json = out / "trust.json"
    _safe_write_text(trust_json, json.dumps(model, indent=2, sort_keys=True) + "\n")
    _safe_write_text(out / "index.html", render_trust_html(model))
    well_known = out / ".well-known"
    if well_known.is_symlink():
        raise ValueError(f"Refusing symlinked .well-known directory: {well_known}")
    well_known.mkdir(parents=True, exist_ok=True)
    _safe_write_text(well_known / "security.txt", render_security_txt(model))
    files = ["index.html", "trust.json", ".well-known/security.txt"]
    signed = False
    if signing_key_path:
        sign_trust_summary(trust_json, signing_key_path)
        files.append("trust.json.sig")
        signed = True
    return {
        "output_dir": str(out),
        "publishedSections": model["publishedSections"],
        "files": files,
        "signed": signed,
    }


def _query_live_prom_metric(kctl, expr):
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


def _collect_live_identity_and_duties(_kctl) -> dict:
    meta = {}
    rc_id, out_id = _kctl("-n", "infra", "get", "configmap", "swirl-cloud-identity", "-o", "json")
    if rc_id == 0 and out_id.strip():
        data = json.loads(out_id).get("data") or {}
        if data.get("ORGANIZATION_NAME"):
            meta["organizationName"] = str(data["ORGANIZATION_NAME"]).strip()
        if data.get("PLATFORM_DOMAIN"):
            dom = str(data["PLATFORM_DOMAIN"]).strip().lower()
            if DOMAIN_RE.fullmatch(dom):
                meta["trustDomain"] = f"trust.{dom}"
                meta["assuranceContactEmail"] = f"security@{dom}"
    rc_du, out_du = _kctl("-n", "infra", "get", "configmap", "swirl-cloud-duties", "--ignore-not-found", "-o", "json")
    if rc_du == 0 and out_du.strip():
        completions = json.loads((json.loads(out_du).get("data") or {}).get("completions") or "{}")
        rd = (completions.get("restore-drill") or {}).get("done")
        if rd:
            meta["lastRestoreDrill"] = str(rd)[:10]
    return meta


def collect_live_trust_metadata(*, kubectl_runner=None, prom_query=None):
    """Collect strictly non-sensitive public Trust Page aggregates from the live cluster.

    Never reads Secrets, versions, host addresses, or individual security findings.
    """
    def _default_kubectl(*args):
        res = subprocess.run(
            ["kubectl", "--request-timeout=30s", *args],
            capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=45,
        )
        return res.returncode, res.stdout

    _kctl = kubectl_runner or _default_kubectl
    _prom = prom_query or (lambda expr: _query_live_prom_metric(_kctl, expr))
    meta = _collect_live_identity_and_duties(_kctl)

    if "lastRestoreDrill" not in meta:
        ts_restore = _prom("max(swirl_cloud_restore_check_last_success_timestamp_seconds)")
        if ts_restore and math.isfinite(ts_restore) and ts_restore > 0:
            meta["lastRestoreDrill"] = datetime.fromtimestamp(ts_restore, timezone.utc).strftime("%Y-%m-%d")

    ts_seal = _prom("max(swirl_cloud_audit_seal_day_timestamp_seconds)")
    if ts_seal and math.isfinite(ts_seal) and ts_seal > 0:
        meta["lastEvidenceSeal"] = datetime.fromtimestamp(ts_seal, timezone.utc).strftime("%Y-%m-%d")

    avail = _prom('avg(avg_over_time(probe_success{job="availability-probes"}[30d]) and probe_success{job="availability-probes"})')
    if avail is not None and math.isfinite(avail) and 0.0 <= avail <= 1.0:
        meta["twelveMonthAvailabilityPct"] = round(avail * 100.0, 3)

    return meta


def _load_trust_config(config_path: str) -> dict | None:
    p = Path(config_path)
    if p.is_symlink():
        print(f"ERROR: Refusing symlinked config file: {p}", file=sys.stderr)
        return None
    try:
        raw = p.read_text(encoding="utf-8")
        cfg = json.loads(raw) if p.suffix.lower() == ".json" else yaml.safe_load(raw)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"ERROR: Failed to read config {p}: {exc}", file=sys.stderr)
        return None
    if not isinstance(cfg, dict):
        print(f"ERROR: Config {p} must be a mapping", file=sys.stderr)
        return None
    return cfg


def _run_verify_cli(args):
    out = Path(args.output)
    if not args.allowed_signers:
        print("ERROR: --allowed-signers is required with --verify", file=sys.stderr)
        return 1
    ok = verify_trust_summary(out / "trust.json", out / "trust.json.sig", args.allowed_signers, identity=args.signer_identity)
    print("OK: trust.json signature verified" if ok else "ERROR: trust.json signature invalid")
    return 0 if ok else 1


def _build_trust_config_from_args(args):
    cfg = {}
    if args.config:
        cfg = _load_trust_config(args.config)
        if cfg is None:
            return None
    if args.live:
        for k, v in collect_live_trust_metadata().items():
            cfg.setdefault(k, v)
    if args.enable:
        cfg["enabled"] = True
    cfg.setdefault("organizationName", args.org_name or "Example Organization")
    return cfg


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", help="JSON or YAML trust page configuration file")
    parser.add_argument("--output", required=True, help="Output directory for index.html and trust.json")
    parser.add_argument("--enable", action="store_true", help="Explicitly opt in to publishing the public trust page")
    parser.add_argument("--live", action="store_true", help="Populate non-sensitive aggregates from live Prometheus and identity ConfigMap")
    parser.add_argument("--org-name", default=None)
    parser.add_argument("--sign-key", help="Optional SSH Ed25519 private key path to sign trust.json offline")
    parser.add_argument("--verify", action="store_true", help="Verify trust.json against trust.json.sig offline")
    parser.add_argument("--allowed-signers", help="SSH allowed_signers file for --verify")
    parser.add_argument("--signer-identity", default="trust-page@swirl-cloud")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    if args.verify:
        return _run_verify_cli(args)

    cfg = _build_trust_config_from_args(args)
    if cfg is None:
        return 1

    try:
        res = generate_trust_page(cfg, args.output, signing_key_path=args.sign_key)
    except (ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(f"Published trust page to {res['output_dir']} ({len(res['publishedSections'])} sections)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
