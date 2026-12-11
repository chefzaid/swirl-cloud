#!/usr/bin/env python3
"""Verify SOVEREIGNTY_MODE=strict and generate a Sovereignty Report for EU / SecNumCloud-IaaS deployments (TODO §33, §60).

Checks installation settings against strict EU sovereignty rules (refusing non-EU
control-plane dependencies such as Cloudflare proxy, Tailscale coordination, or
GitHub mirroring) and classifies every entry in docs/guides/external-services.md
so operators on ANSSI SecNumCloud-qualified IaaS zones (3DS Outscale, Cloud Temple,
OVHcloud SecNumCloud) can audit zero non-EU data paths before installation.
"""

import argparse
import importlib.util
import json
from pathlib import Path
import sys

try:
    import yaml
except ImportError:
    yaml = None

ROOT = Path(__file__).resolve().parents[1]
EXTERNAL_SERVICES_DOC = ROOT / "docs/guides/external-services.md"

QUALIFIED_IAAS_PROVIDERS = {
    "3ds-outscale": {"jurisdiction": "FR", "qualification": "ANSSI SecNumCloud 3.2"},
    "cloud-temple": {"jurisdiction": "FR", "qualification": "ANSSI SecNumCloud 3.2"},
    "ovhcloud-secnumcloud": {"jurisdiction": "FR", "qualification": "ANSSI SecNumCloud 3.2"},
    "on-premise-eu": {"jurisdiction": "EU", "qualification": "Customer-owned EU bare metal"},
}

EU_COUNTRIES = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU",
    "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
}


def _load_external_services(doc_path=EXTERNAL_SERVICES_DOC):
    spec = importlib.util.spec_from_file_location("asset_inventory_sov", ROOT / "scripts/asset-inventory.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.external_services(Path(doc_path).read_text(encoding="utf-8"))


def classify_external_services(doc_path=EXTERNAL_SERVICES_DOC):
    """Classify each external service by EU jurisdiction vs disabled/mirrored in strict mode."""
    rows = _load_external_services(doc_path)
    classified = []
    for row in rows:
        prov = row["provider"].lower()
        svc = row["service"].lower()
        if any(k in svc for k in ("cloudflare", "tailscale", "github")):
            disposition = "disabled_in_strict_mode"
        elif any(k in prov for k in ("france", "eu", "netherlands")) or "chosen by the operator" in prov:
            disposition = "eu_or_operator_controlled"
        elif any(k in svc for k in ("docker.io", "quay.io", "ghcr.io", "gcr.io", "registry.k8s.io", "ecr.aws", "elastic.co", "fluentbit", "ubuntu", "clamav", "helm", "raw.githubusercontent")):
            disposition = "mirrored_locally_in_strict_mode"
        else:
            disposition = "review_required"
        classified.append({
            "service": row["service"],
            "provider": row["provider"],
            "disposition": disposition,
        })
    return classified


def evaluate_sovereignty(config, *, external_services_doc=EXTERNAL_SERVICES_DOC):
    """Validate installation config against SOVEREIGNTY_MODE=strict and build a sovereignty report."""
    mode = str(config.get("SOVEREIGNTY_MODE", "standard")).strip().lower()
    violations = []
    warnings = []

    tls_source = str(config.get("TLS_SOURCE", "cloudflare")).strip().lower()
    transport = str(config.get("K3S_NODE_TRANSPORT", "tailscale")).strip().lower()
    iaas = str(config.get("IAAS_PROVIDER", "")).strip().lower()
    data_country = str(config.get("DATA_COUNTRY", "FR")).strip().upper()
    backup_country = str(config.get("BACKUP_COUNTRY", data_country)).strip().upper()
    image_mirror = str(config.get("IMAGE_MIRROR_REGISTRY", "")).strip()
    github_mirror = str(config.get("GITHUB_MIRROR_ENABLED", "false")).strip().lower() == "true"
    cf_watch = str(config.get("OUTAGE_WATCH_CLOUDFLARE", "false")).strip().lower() == "true"

    if mode == "strict":
        if tls_source == "cloudflare":
            violations.append("TLS_SOURCE=cloudflare is forbidden in SOVEREIGNTY_MODE=strict; use acme or private-ca")
        if transport == "tailscale":
            violations.append("K3S_NODE_TRANSPORT=tailscale is forbidden in SOVEREIGNTY_MODE=strict; use wireguard or private-vpc")
        if github_mirror:
            violations.append("GITHUB_MIRROR_ENABLED=true is forbidden in SOVEREIGNTY_MODE=strict")
        if cf_watch:
            violations.append("OUTAGE_WATCH_CLOUDFLARE=true is forbidden in SOVEREIGNTY_MODE=strict")
        if data_country not in EU_COUNTRIES:
            violations.append(f"DATA_COUNTRY={data_country!r} is outside the EU/EEA")
        if backup_country not in EU_COUNTRIES:
            violations.append(f"BACKUP_COUNTRY={backup_country!r} is outside the EU/EEA")
        if not image_mirror:
            violations.append("IMAGE_MIRROR_REGISTRY must point to a local/EU registry mirror in SOVEREIGNTY_MODE=strict")
        if iaas and iaas not in QUALIFIED_IAAS_PROVIDERS:
            warnings.append(f"IAAS_PROVIDER={iaas!r} is not in the pre-catalogued SecNumCloud/EU partner list")

    services = classify_external_services(external_services_doc)
    counts = {}
    for s in services:
        counts[s["disposition"]] = counts.get(s["disposition"], 0) + 1

    return {
        "schemaVersion": 1,
        "sovereigntyMode": mode,
        "iaasProvider": iaas or "unspecified",
        "iaasQualification": QUALIFIED_IAAS_PROVIDERS.get(iaas, {}).get("qualification", "unverified"),
        "dataCountry": data_country,
        "backupCountry": backup_country,
        "passed": len(violations) == 0,
        "violations": violations,
        "warnings": warnings,
        "externalServiceCounts": counts,
        "externalServices": services,
    }


def _load_config(path):
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        return json.loads(raw)
    if p.suffix.lower() in (".yaml", ".yml") and yaml is not None:
        return yaml.safe_load(raw)
    cfg = {}
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, help="Path to .env, .json, or .yaml installation config")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    report = evaluate_sovereignty(_load_config(args.config))
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "PASS" if report["passed"] else "FAIL"
        print(f"[{status}] Sovereignty mode={report['sovereigntyMode']} IaaS={report['iaasProvider']} ({report['iaasQualification']})")
        for v in report["violations"]:
            print(f"  VIOLATION: {v}")
        for w in report["warnings"]:
            print(f"  WARNING: {w}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
