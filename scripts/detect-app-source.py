#!/usr/bin/env python3
"""Zero-Dockerfile source language detector, EOL policy gate & swirl-app.yaml generator (TODO §56).

Detects Java, Node.js, Python, Go, Rust, PHP, Ruby, .NET, and static sites directly
from source repositories, validates runtime versions against config/runtime-support.yaml
(warning within 90 days of EOL and refusing builds past EOL), and generates a compact
swirl-app.yaml contract plus Paketo Cloud Native Buildpacks build plan.
"""

import argparse
from datetime import date, timedelta
import json
from pathlib import Path
import re
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]
RUNTIME_SUPPORT_PATH = ROOT / "config/runtime-support.yaml"


class RuntimeEolError(ValueError):
    """Raised when a detected runtime version is past its end-of-life date or unsupported."""


def load_runtime_support(path=RUNTIME_SUPPORT_PATH):
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schemaVersion") != 1:
        raise RuntimeEolError(f"Invalid runtime support table {path}")
    return data


def _slugify(name):
    slug = re.sub(r"[^a-z0-9-]+", "-", str(name or "app").strip().lower()).strip("-")
    if not slug or not slug[0].isalnum():
        slug = f"app-{slug}"
    return slug[:40].rstrip("-")


def detect_runtime(src_dir):
    """Inspect a source directory and return (runtime_id, detected_version_or_None)."""
    root = Path(src_dir)
    if (root / "pom.xml").exists() or (root / "build.gradle").exists() or (root / "build.gradle.kts").exists():
        ver = None
        if (root / "pom.xml").exists():
            m = re.search(r"<java\.version>\s*([0-9]+)\s*</java\.version>", (root / "pom.xml").read_text(encoding="utf-8"))
            if m:
                ver = m.group(1)
        return "java", ver
    if (root / "package.json").exists():
        ver = None
        if (root / ".nvmrc").exists():
            m = re.search(r"([0-9]+)", (root / ".nvmrc").read_text(encoding="utf-8"))
            if m:
                ver = m.group(1)
        else:
            pkg = json.loads((root / "package.json").read_text(encoding="utf-8"))
            eng = str((pkg.get("engines") or {}).get("node") or "")
            m = re.search(r"([0-9]+)", eng)
            if m:
                ver = m.group(1)
        return "nodejs", ver
    if (root / "pyproject.toml").exists() or (root / "requirements.txt").exists():
        ver = None
        if (root / ".python-version").exists():
            m = re.search(r"([0-9]+\.[0-9]+)", (root / ".python-version").read_text(encoding="utf-8"))
            if m:
                ver = m.group(1)
        return "python", ver
    if (root / "go.mod").exists():
        m = re.search(r"^go\s+([0-9]+\.[0-9]+)", (root / "go.mod").read_text(encoding="utf-8"), re.M)
        return "go", (m.group(1) if m else None)
    if (root / "Cargo.toml").exists():
        return "rust", None
    if (root / "composer.json").exists():
        return "php", None
    if (root / "Gemfile").exists():
        return "ruby", None
    if list(root.glob("*.csproj")):
        cs = list(root.glob("*.csproj"))[0].read_text(encoding="utf-8")
        m = re.search(r"<TargetFramework>net([0-9]+\.[0-9]+)</TargetFramework>", cs)
        return "dotnet", (m.group(1) if m else None)
    if (root / "index.html").exists() or (root / "public/index.html").exists():
        return "static", None
    raise RuntimeEolError(f"Could not detect supported language/runtime in {root}")


def evaluate_runtime_eol(runtime_id, version, *, today=None, support_path=RUNTIME_SUPPORT_PATH):
    """Check runtime version against config/runtime-support.yaml; refuse past-EOL versions."""
    table = load_runtime_support(support_path)
    runtimes = table["runtimes"]
    if runtime_id not in runtimes:
        raise RuntimeEolError(f"Unsupported runtime {runtime_id!r}")
    rt = runtimes[runtime_id]
    chosen_ver = str(version or rt["defaultVersion"])
    versions = rt["versions"]
    if chosen_ver not in versions:
        raise RuntimeEolError(
            f"Unsupported {runtime_id} version {chosen_ver!r}; supported versions: {sorted(versions)}"
        )

    as_of = today if isinstance(today, date) else (date.fromisoformat(today) if today else date.today())
    eol = date.fromisoformat(str(versions[chosen_ver]["eolDate"]))
    warn_days = int(table.get("warnBeforeEolDays", 90))
    if as_of > eol:
        raise RuntimeEolError(
            f"Refusing build: {runtime_id} {chosen_ver} reached end of life on {eol.isoformat()} "
            f"(upgrade to {rt['defaultVersion']})"
        )
    warning = None
    if as_of >= eol - timedelta(days=warn_days):
        warning = f"{runtime_id} {chosen_ver} reaches end of life on {eol.isoformat()} (< {warn_days} days)"
    return {
        "runtime": runtime_id,
        "version": chosen_ver,
        "eolDate": eol.isoformat(),
        "buildpack": rt["buildpack"],
        "defaultPort": int(rt["defaultPort"]),
        "defaultHealthPath": rt["defaultHealthPath"],
        "warning": warning,
        "rebaseSupported": True,
    }


def generate_source_contract(src_dir, output_dir, *, app_name=None, today=None, support_path=RUNTIME_SUPPORT_PATH):
    """Detect source repo, verify runtime EOL, and write swirl-app.yaml + CNB build-plan.json."""
    root = Path(src_dir)
    runtime_id, detected_ver = detect_runtime(root)
    eval_res = evaluate_runtime_eol(runtime_id, detected_ver, today=today, support_path=support_path)
    name = _slugify(app_name or root.name)

    contract = {
        "schemaVersion": 1,
        "name": name,
        "image": f"registry.internal/builds/{name}:0.1.0",
        "port": eval_res["defaultPort"],
        "healthPath": eval_res["defaultHealthPath"],
        "environments": ["int", "uat", "prod"],
        "replicas": {"int": 1, "uat": 2, "prod": 2},
    }

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    contract_path = out / "swirl-app.yaml"
    contract_path.write_text(yaml.safe_dump(contract, sort_keys=False), encoding="utf-8")

    plan = {
        "schemaVersion": 1,
        "applicationName": name,
        "contractPath": str(contract_path),
        **eval_res,
    }
    (out / "build-plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_dir", help="Application source directory with no Dockerfile")
    parser.add_argument("--output", required=True, help="Output directory for swirl-app.yaml and build-plan.json")
    parser.add_argument("--name", help="Override application name")
    parser.add_argument("--as-of", help="Override current date YYYY-MM-DD for EOL checks")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    try:
        plan = generate_source_contract(args.source_dir, args.output, app_name=args.name, today=args.as_of)
    except RuntimeEolError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(plan, indent=2, sort_keys=True))
    else:
        print(f"Detected {plan['runtime']} {plan['version']} ({plan['buildpack']}) -> {plan['contractPath']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
