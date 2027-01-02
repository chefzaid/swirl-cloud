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
import subprocess
import sys

try:
    import yaml
except ImportError:
    yaml = None

ROOT = Path(__file__).resolve().parents[1]
EXTERNAL_SERVICES_DOC = ROOT / "docs/guides/external-services.md"
LICENCES_REGISTER = ROOT / "config/third-party-licences.yaml"

SEAL_LABELS = {
    0: "SEAL-0 (No Sovereignty)",
    1: "SEAL-1 (Jurisdictional Sovereignty)",
    2: "SEAL-2 (Data Sovereignty)",
    3: "SEAL-3 (Digital Resilience)",
    4: "SEAL-4 (Full Digital Sovereignty)",
}

EU_JURISDICTION_TOKENS = (
    "france", "germany", "netherlands", "belgium", "sweden", "finland", "denmark",
    "austria", "ireland", "italy", "spain", "poland", "portugal", "czech", "estonia",
    "european union", "eu", "switzerland", "norway",
)
NON_OSI_LICENCE_TOKENS = ("busl", "elastic-2.0", "sspl", "rsalv2", "proprietary")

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


def summarize_component_jurisdictions(licences_path=LICENCES_REGISTER):
    """Tally maintainer jurisdictions and non-OSI licences from config/third-party-licences.yaml."""
    p = Path(licences_path)
    if not p.is_file() or yaml is None:
        return {"total": 0, "eu": 0, "ossFoundation": 0, "nonEuCommercial": 0, "nonOsiLicences": []}
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    components = data.get("components") or []
    eu = oss = non_eu_comm = 0
    non_osi = []
    for comp in components:
        jur = str(comp.get("jurisdiction") or "").lower()
        lic = str(comp.get("licence") or "").lower()
        name = str(comp.get("name") or "")
        if any(tok in jur for tok in EU_JURISDICTION_TOKENS):
            eu += 1
        elif any(tok in jur for tok in ("foundation", "apache", "cncf", "eclipse", "community", "project")):
            oss += 1
        else:
            non_eu_comm += 1
        if any(tok in lic for tok in NON_OSI_LICENCE_TOKENS):
            non_osi.append({"name": name, "licence": comp.get("licence", "")})
    return {
        "total": len(components),
        "eu": eu,
        "ossFoundation": oss,
        "nonEuCommercial": non_eu_comm,
        "nonOsiLicences": non_osi,
    }


def _score_sov4_operational(*, strict_clean, transport, tls_source):
    op_gaps = []
    if transport == "tailscale":
        op_gaps.append("K3S_NODE_TRANSPORT=tailscale relies on non-EU coordination servers")
    if tls_source == "cloudflare":
        op_gaps.append("TLS_SOURCE=cloudflare routes public ingress through a US edge provider")
    if strict_clean and not op_gaps:
        return (3, "Day-2 operations, GitOps, IAM (Keycloak), and node mesh run autonomously on EU infrastructure without non-EU SaaS control planes.", [])
    if not op_gaps:
        return (2, "Core control plane is self-hosted in the EU, but strict-mode enforcement is not enabled.", ["Enable SOVEREIGNTY_MODE=strict"])
    return (1, "Control plane is self-hosted, but networking or edge ingress depends on non-EU managed services.", op_gaps)


def _score_sov1_strategic(*, strict_clean, secnumcloud_iaas, iaas, in_eu, data_country, backup_country):
    if strict_clean and secnumcloud_iaas:
        return (4 if iaas == "on-premise-eu" else 3, "Self-hosted platform operated under EU/customer authority on qualified EU infrastructure.", [])
    if in_eu:
        return (2, "Customer-operated platform hosted in the EU, but infrastructure provider qualification or strict isolation is not asserted.", ["Declare an EU/SecNumCloud IaaS or on-premise EU host and enable SOVEREIGNTY_MODE=strict"])
    return (0, f"Primary or backup residency ({data_country}/{backup_country}) falls outside the EU/EEA.", ["Move DATA_COUNTRY and BACKUP_COUNTRY inside the EU/EEA"])


def _score_sov2_legal(*, strict_clean, in_eu, non_eu_paths):
    if strict_clean and not non_eu_paths:
        return (3, "EU/EEA residency enforced with zero active US/non-EU edge, tunnel, SMTP relay, or worker paths.", [])
    if in_eu and len(non_eu_paths) <= 2:
        return (2, f"EU/EEA data residency applies, with {len(non_eu_paths)} remaining non-EU control/edge path(s).", list(non_eu_paths))
    if in_eu:
        return (1, f"EU/EEA data residency applies, but {len(non_eu_paths)} non-EU third-party dependencies expose edge/control metadata.", list(non_eu_paths))
    return (0, "Data or backups reside outside EU jurisdiction.", ["Relocate data and backups to EU/EEA jurisdiction"])


def _score_sov_governance_pillars(*, strict_clean, secnumcloud_iaas, iaas, in_eu, data_country, backup_country, non_eu_paths, transport, tls_source):
    sov1 = _score_sov1_strategic(
        strict_clean=strict_clean, secnumcloud_iaas=secnumcloud_iaas, iaas=iaas,
        in_eu=in_eu, data_country=data_country, backup_country=backup_country,
    )
    sov2 = _score_sov2_legal(strict_clean=strict_clean, in_eu=in_eu, non_eu_paths=non_eu_paths)

    if in_eu and strict_clean:
        sov3 = (4, "All databases, object storage, Vault KMS keys, and optional local AI weights stay strictly inside customer-controlled EU storage.", [])
    elif in_eu:
        sov3 = (2, "Application data and Vault KMS stay on customer EU nodes, while edge/relay metadata may transit configured non-EU services.", [p for p in non_eu_paths if any(k in p.lower() for k in ("cloudflare", "smtp", "email"))])
    else:
        sov3 = (0, "Data residency is outside the EU/EEA.", ["Enforce EU/EEA DATA_COUNTRY and BACKUP_COUNTRY"])

    sov4 = _score_sov4_operational(strict_clean=strict_clean, transport=transport, tls_source=tls_source)

    return [
        ("SOV-1", "Strategic Sovereignty", sov1),
        ("SOV-2", "Legal & Jurisdictional Sovereignty", sov2),
        ("SOV-3", "Data & AI Sovereignty", sov3),
        ("SOV-4", "Operational Sovereignty", sov4),
    ]


def _score_sov5_supply_chain(*, strict_clean, in_eu, image_mirror, component_summary):
    sc_gaps = []
    if not image_mirror:
        sc_gaps.append("IMAGE_MIRROR_REGISTRY is unset (container images pull from global upstream registries)")
    if component_summary["nonEuCommercial"] > 0:
        sc_gaps.append(
            f"{component_summary['nonEuCommercial']}/{component_summary['total']} registered components have non-EU commercial maintainers"
        )
    if image_mirror and strict_clean:
        return (3, f"Local pull-through/offline image mirror configured ({image_mirror}) with pinned digests and SBOM/VEX register ({component_summary['total']} components); capped at SEAL-3 due to global server silicon and upstream OSS maintainers.", sc_gaps)
    if image_mirror:
        return (2, f"Image mirror configured ({image_mirror}) with pinned digests and SBOM register.", sc_gaps)
    return (2 if in_eu else 1, f"Pinned image digests and SBOM/VEX register ({component_summary['total']} components) are active, but runtime pulls rely on external upstream registries.", sc_gaps)


def _score_sov_technical_pillars(*, strict_clean, in_eu, image_mirror, component_summary, non_eu_paths, energy_metering):
    sov5 = _score_sov5_supply_chain(strict_clean=strict_clean, in_eu=in_eu, image_mirror=image_mirror, component_summary=component_summary)
    non_osi_count = len(component_summary["nonOsiLicences"])
    tech_gaps = (
        [f"{non_osi_count} component(s) use non-OSI source-available licences (tracked in config/third-party-licences.yaml)"]
        if non_osi_count
        else []
    )
    sov6 = (
        3 if non_osi_count <= 6 else 2,
        "Open-standards Kubernetes, OpenTofu HCL export, NIST OSCAL evidence, and EU Data Act exit tooling eliminate hyperscaler lock-in.",
        tech_gaps,
    )
    if strict_clean:
        sov7 = (3, "Self-hosted SIEM, Prometheus compliance checks, Vault KMS, Trivy scanning, and hash-chained signed audit seals operate entirely inside EU control.", [])
    else:
        sov7 = (2, "Security tooling and compliance evidence pack are self-hosted, while non-strict mode permits external edge/outage integrations.", [p for p in non_eu_paths if any(k in p.lower() for k in ("outage", "status", "acme"))])
    if energy_metering:
        sov8 = (3, "Bare-metal consolidation, right-sized light/standard profiles, office-hours non-prod scheduling, and active per-node energy/carbon metering.", [])
    else:
        sov8 = (2, "Bare-metal consolidation, right-sized profiles, and office-hours non-prod scheduling reduce idle waste; hardware RAPL/BMC carbon metering is not yet enabled.", ["Enable ENERGY_METERING_ENABLED=true once per-node RAPL/BMC carbon showback (§34) is deployed"])
    return [
        ("SOV-5", "Supply Chain Sovereignty", sov5),
        ("SOV-6", "Technological Sovereignty", sov6),
        ("SOV-7", "Security & Compliance Sovereignty", sov7),
        ("SOV-8", "Environmental Sustainability", sov8),
    ]


def score_eu_sovereignty_framework(config, *, violations, non_eu_paths, component_summary):
    """Score the installation against the 8 European Commission Cloud Sovereignty Framework objectives (SEAL-0..SEAL-4)."""
    mode = str(config.get("SOVEREIGNTY_MODE", "standard")).strip().lower()
    iaas = str(config.get("IAAS_PROVIDER", "")).strip().lower()
    data_country = str(config.get("DATA_COUNTRY", "FR")).strip().upper()
    backup_country = str(config.get("BACKUP_COUNTRY", data_country)).strip().upper()
    image_mirror = str(config.get("IMAGE_MIRROR_REGISTRY", "")).strip()
    tls_source = str(config.get("TLS_SOURCE", "cloudflare")).strip().lower()
    transport = str(config.get("K3S_NODE_TRANSPORT", "tailscale")).strip().lower()
    energy_metering = str(config.get("ENERGY_METERING_ENABLED", "false")).strip().lower() == "true"

    in_eu = data_country in EU_COUNTRIES and backup_country in EU_COUNTRIES
    secnumcloud_iaas = iaas in QUALIFIED_IAAS_PROVIDERS
    strict_clean = mode == "strict" and not violations

    defs = (
        _score_sov_governance_pillars(
            strict_clean=strict_clean, secnumcloud_iaas=secnumcloud_iaas, iaas=iaas,
            in_eu=in_eu, data_country=data_country, backup_country=backup_country,
            non_eu_paths=non_eu_paths, transport=transport, tls_source=tls_source,
        )
        + _score_sov_technical_pillars(
            strict_clean=strict_clean, in_eu=in_eu, image_mirror=image_mirror,
            component_summary=component_summary, non_eu_paths=non_eu_paths,
            energy_metering=energy_metering,
        )
    )
    objectives = [
        {
            "id": oid,
            "name": name,
            "seal": level,
            "sealLabel": SEAL_LABELS[level],
            "rationale": rationale,
            "gaps": gaps,
        }
        for oid, name, (level, rationale, gaps) in defs
    ]
    overall = min(o["seal"] for o in objectives)
    mean_seal = round(sum(o["seal"] for o in objectives) / len(objectives), 2)
    return {
        "framework": "European Commission Cloud Sovereignty Framework (v1.2.1)",
        "overallSeal": overall,
        "overallSealLabel": SEAL_LABELS[overall],
        "meanSeal": mean_seal,
        "meetsCommissionTenderFloor": overall >= 2,
        "objectives": objectives,
    }


def _collect_sovereignty_findings(mode: str, config: dict) -> tuple[list[str], list[str], list[str], str, str, str]:
    tls_source = str(config.get("TLS_SOURCE", "cloudflare")).strip().lower()
    transport = str(config.get("K3S_NODE_TRANSPORT", "tailscale")).strip().lower()
    iaas = str(config.get("IAAS_PROVIDER", "")).strip().lower()
    data_country = str(config.get("DATA_COUNTRY", "FR")).strip().upper()
    backup_country = str(config.get("BACKUP_COUNTRY", data_country)).strip().upper()
    image_mirror = str(config.get("IMAGE_MIRROR_REGISTRY", "")).strip()
    github_mirror = str(config.get("GITHUB_MIRROR_ENABLED", "false")).strip().lower() == "true"
    cf_watch = str(config.get("OUTAGE_WATCH_CLOUDFLARE", "false")).strip().lower() == "true"
    cf_email_worker = str(config.get("EMAIL_WORKER_CLOUDFLARE", "false")).strip().lower() == "true"
    smtp_country = str(config.get("SMTP_PROVIDER_COUNTRY", "")).strip().upper()
    acme_country = str(config.get("ACME_ISSUER_COUNTRY", "")).strip().upper()
    status_country = str(config.get("STATUS_PAGE_COUNTRY", "")).strip().upper()

    non_eu_rules = (
        (tls_source == "cloudflare", "TLS_SOURCE=cloudflare (US edge proxy & DNS)", "TLS_SOURCE=cloudflare is forbidden in SOVEREIGNTY_MODE=strict; use acme or private-ca"),
        (transport == "tailscale", "K3S_NODE_TRANSPORT=tailscale (US coordination plane)", "K3S_NODE_TRANSPORT=tailscale is forbidden in SOVEREIGNTY_MODE=strict; use wireguard or private-vpc"),
        (github_mirror, "GITHUB_MIRROR_ENABLED=true (US GitHub mirror)", "GITHUB_MIRROR_ENABLED=true is forbidden in SOVEREIGNTY_MODE=strict"),
        (cf_watch, "OUTAGE_WATCH_CLOUDFLARE=true (US Cloudflare Worker outage watch)", "OUTAGE_WATCH_CLOUDFLARE=true is forbidden in SOVEREIGNTY_MODE=strict"),
        (cf_email_worker, "EMAIL_WORKER_CLOUDFLARE=true (US Cloudflare Email Worker)", "EMAIL_WORKER_CLOUDFLARE=true is forbidden in SOVEREIGNTY_MODE=strict; use an EU mail handler"),
        (bool(smtp_country and smtp_country not in EU_COUNTRIES), f"SMTP_PROVIDER_COUNTRY={smtp_country} (non-EU SMTP relay)", f"SMTP_PROVIDER_COUNTRY={smtp_country!r} is outside the EU/EEA; use an EU SMTP relay or self-hosted mail"),
        (bool(tls_source == "acme" and acme_country and acme_country not in EU_COUNTRIES), f"ACME_ISSUER_COUNTRY={acme_country} (non-EU ACME CA)", f"ACME_ISSUER_COUNTRY={acme_country!r} is outside the EU/EEA; choose an EU ACME CA or private-ca"),
        (bool(status_country and status_country not in EU_COUNTRIES), f"STATUS_PAGE_COUNTRY={status_country} (non-EU external status page)", f"STATUS_PAGE_COUNTRY={status_country!r} is outside the EU/EEA; host the status page in the EU"),
    )

    non_eu_paths = [path_msg for active, path_msg, _ in non_eu_rules if active]
    violations: list[str] = []
    warnings: list[str] = []
    if mode == "strict":
        violations.extend(viol_msg for active, _, viol_msg in non_eu_rules if active)
        if data_country not in EU_COUNTRIES:
            violations.append(f"DATA_COUNTRY={data_country!r} is outside the EU/EEA")
        if backup_country not in EU_COUNTRIES:
            violations.append(f"BACKUP_COUNTRY={backup_country!r} is outside the EU/EEA")
        if not image_mirror:
            violations.append("IMAGE_MIRROR_REGISTRY must point to a local/EU registry mirror in SOVEREIGNTY_MODE=strict")
        if iaas and iaas not in QUALIFIED_IAAS_PROVIDERS:
            warnings.append(f"IAAS_PROVIDER={iaas!r} is not in the pre-catalogued SecNumCloud/EU partner list")
    return non_eu_paths, violations, warnings, iaas, data_country, backup_country


def evaluate_sovereignty(config, *, external_services_doc=EXTERNAL_SERVICES_DOC, licences_path=LICENCES_REGISTER):
    """Validate installation config against SOVEREIGNTY_MODE=strict and build a sovereignty report."""
    mode = str(config.get("SOVEREIGNTY_MODE", "standard")).strip().lower()
    non_eu_paths, violations, warnings, iaas, data_country, backup_country = _collect_sovereignty_findings(mode, config)

    services = classify_external_services(external_services_doc)
    counts = {}
    for s in services:
        counts[s["disposition"]] = counts.get(s["disposition"], 0) + 1
    comp_summary = summarize_component_jurisdictions(licences_path)
    csf = score_eu_sovereignty_framework(
        config,
        violations=violations,
        non_eu_paths=non_eu_paths,
        component_summary=comp_summary,
    )

    return {
        "schemaVersion": 2,
        "sovereigntyMode": mode,
        "iaasProvider": iaas or "unspecified",
        "iaasQualification": QUALIFIED_IAAS_PROVIDERS.get(iaas, {}).get("qualification", "unverified"),
        "dataCountry": data_country,
        "backupCountry": backup_country,
        "passed": len(violations) == 0,
        "violations": violations,
        "warnings": warnings,
        "nonEuPaths": non_eu_paths,
        "componentJurisdictions": comp_summary,
        "cloudSovereigntyFramework": csf,
        "externalServiceCounts": counts,
        "externalServices": services,
    }


def render_markdown_report(report):
    """Render an executive-ready European Commission Cloud Sovereignty Framework self-assessment."""
    csf = report["cloudSovereigntyFramework"]
    cj = report["componentJurisdictions"]
    lines = [
        "# Swirl Cloud Sovereignty Self-Assessment",
        "",
        f"- **Framework:** {csf['framework']}",
        f"- **Profile mode:** `{report['sovereigntyMode']}`",
        f"- **IaaS / Host:** `{report['iaasProvider']}` ({report['iaasQualification']})",
        f"- **Residency:** Data `{report['dataCountry']}`, Backups `{report['backupCountry']}`",
        f"- **Overall SEAL (weakest link):** **{csf['overallSealLabel']}** (mean SEAL {csf['meanSeal']}, Commission SEAL-2 tender floor: **{'PASS' if csf['meetsCommissionTenderFloor'] else 'FAIL'}**)",
        f"- **Registered components:** {cj['total']} total ({cj['eu']} EU/EEA, {cj['ossFoundation']} open-source foundations, {cj['nonEuCommercial']} non-EU commercial, {len(cj['nonOsiLicences'])} non-OSI)",
        "",
        "## Eight Sovereignty Objectives (SOV-1 to SOV-8)",
        "",
        "| Objective | Name | Level | Rationale |",
        "| --- | --- | --- | --- |",
    ]
    for obj in csf["objectives"]:
        lines.append(f"| `{obj['id']}` | {obj['name']} | **{obj['sealLabel']}** | {obj['rationale']} |")
    if report["nonEuPaths"]:
        lines += ["", "## Remaining Non-EU External Paths", ""]
        for p in report["nonEuPaths"]:
            lines.append(f"- {p}")
    if report["violations"]:
        lines += ["", "## Strict-Mode Violations", ""]
        for v in report["violations"]:
            lines.append(f"- {v}")
    return "\n".join(lines) + "\n"


def _load_config(path):
    p = Path(path)
    if p.is_symlink():
        raise ValueError(f"Refusing symlinked config file: {p}")
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError(f"Config {p} must be a JSON object")
        return parsed
    if p.suffix.lower() in (".yaml", ".yml") and yaml is not None:
        parsed = yaml.safe_load(raw)
        if not isinstance(parsed, dict):
            raise ValueError(f"Config {p} must be a YAML mapping")
        return parsed
    cfg = {}
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


def collect_live_config(*, mode="standard", iaas="on-premise-eu", data_country="FR", runner=subprocess.run):
    """Derive installation sovereignty settings read-only from the running cluster and host."""
    id_res = runner(
        ["kubectl", "--request-timeout=20s", "-n", "infra", "get", "configmap", "swirl-cloud-identity", "-o", "json"],
        capture_output=True, text=True, timeout=45,
    )
    data = {}
    if id_res.returncode == 0 and id_res.stdout.strip().startswith("{"):
        data = json.loads(id_res.stdout).get("data") or {}

    tls_source = (data.get("TLS_SOURCE") or "cloudflare").strip().lower()
    gitops_url = (data.get("GITOPS_REPOSITORY_URL") or "").strip().lower()
    github_mirror = "true" if "github.com" in gitops_url else "false"

    ts_res = runner(["systemctl", "is-active", "tailscaled"], capture_output=True, text=True, timeout=15)
    transport = "tailscale" if ts_res.returncode == 0 and ts_res.stdout.strip() == "active" else "wireguard"

    # Check if pull-through registry mirror is deployed in infra
    reg_res = runner(
        ["kubectl", "--request-timeout=20s", "-n", "infra", "get", "deploy", "-l", "app.kubernetes.io/component=registry-pull-through", "-o", "name"],
        capture_output=True, text=True, timeout=30,
    )
    image_mirror = f"registry.{data.get('PLATFORM_DOMAIN', '')}" if reg_res.returncode == 0 and reg_res.stdout.strip() else ""

    # Check if BMC power metering (Watts) is exported in textfile metrics
    smart_prom = Path("/var/lib/node_exporter/textfile_collector/swirl_cloud_smart.prom")
    energy_metering = False
    try:
        if not smart_prom.is_symlink() and smart_prom.is_file():
            energy_metering = 'unit="Watts"' in smart_prom.read_text(encoding="utf-8", errors="replace")
    except OSError:
        energy_metering = False

    return {
        "SOVEREIGNTY_MODE": mode,
        "IAAS_PROVIDER": iaas,
        "DATA_COUNTRY": data_country,
        "BACKUP_COUNTRY": data_country,
        "TLS_SOURCE": tls_source,
        "K3S_NODE_TRANSPORT": transport,
        "IMAGE_MIRROR_REGISTRY": image_mirror,
        "GITHUB_MIRROR_ENABLED": github_mirror,
        "OUTAGE_WATCH_CLOUDFLARE": "false",
        "ENERGY_METERING_ENABLED": "true" if energy_metering else "false",
    }


def _print_sovereignty_summary(report):
    status = "PASS" if report["passed"] else "FAIL"
    csf = report["cloudSovereigntyFramework"]
    print(
        f"[{status}] Sovereignty mode={report['sovereigntyMode']} IaaS={report['iaasProvider']} "
        f"({report['iaasQualification']}) overall={csf['overallSealLabel']} "
        f"tenderFloor={csf['meetsCommissionTenderFloor']}"
    )
    for v in report["violations"]:
        print(f"  VIOLATION: {v}")
    for w in report["warnings"]:
        print(f"  WARNING: {w}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--config", help="Path to .env, .json, or .yaml installation config")
    src.add_argument("--live", action="store_true", help="Inspect the running cluster and host read-only")
    parser.add_argument("--mode", choices=("standard", "strict"), default="standard",
                        help="Sovereignty mode for --live evaluation (default: standard)")
    parser.add_argument("--iaas", default="on-premise-eu",
                        help="IaaS provider identifier for --live (default: on-premise-eu)")
    parser.add_argument("--data-country", default="FR",
                        help="ISO country code for --live residency (default: FR)")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--markdown", action="store_true", help="Emit Markdown EU Cloud Sovereignty Framework report")
    args = parser.parse_args(argv)

    try:
        cfg = (collect_live_config(mode=args.mode, iaas=args.iaas, data_country=args.data_country)
               if args.live else _load_config(args.config))
    except Exception as exc:
        print(f"ERROR: Failed to load sovereignty config: {exc}", file=sys.stderr)
        return 1
    report = evaluate_sovereignty(cfg)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    elif args.markdown:
        print(render_markdown_report(report), end="")
    else:
        _print_sovereignty_summary(report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
