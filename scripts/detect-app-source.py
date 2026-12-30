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
sys.path.insert(0, str(ROOT / "scripts/lib"))
from cloud_validation import safe_write_text as _cv_safe_write_text  # noqa: E402

RUNTIME_SUPPORT_PATH = ROOT / "config/runtime-support.yaml"


class RuntimeEolError(ValueError):
    """Raised when a detected runtime version is past its end-of-life date or unsupported."""


def _safe_write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    _cv_safe_write_text(path, text, mode=mode, label="artifact", check_parents=True, error_cls=RuntimeEolError)


def load_runtime_support(path=RUNTIME_SUPPORT_PATH):
    target = Path(path)
    if target.is_symlink():
        raise RuntimeEolError(f"Refusing symlinked runtime support table: {target}")
    try:
        data = yaml.safe_load(target.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RuntimeEolError(f"Invalid runtime support table {path}: {exc}") from None
    if not isinstance(data, dict) or data.get("schemaVersion") != 1:
        raise RuntimeEolError(f"Invalid runtime support table {path}")
    return data


_SLUG_RE = re.compile(r"[^a-z0-9-]+")
_POM_JAVA_RE = re.compile(r"<java\.version>\s*([0-9]+)\s*</java\.version>")
_GRADLE_JAVA_RE = re.compile(r"JavaLanguageVersion\.of\(\s*([0-9]+)\s*\)")
_GRADLE_COMPAT_RE = re.compile(r"sourceCompatibility\s*=\s*['\"]?(?:JavaVersion\.VERSION_)?([0-9]+)['\"]?")
_NODE_VER_RE = re.compile(r"([0-9]+)")
_PY_VER_RE = re.compile(r"\b([0-9]+\.[0-9]+)")
_PYPROJECT_REQ_RE = re.compile(r'requires-python\s*=\s*["\'][^"\'0-9]*([0-9]+\.[0-9]+)')
_GO_VER_RE = re.compile(r"^go\s+([0-9]+\.[0-9]+)", re.M)
_CSPROJ_NET_RE = re.compile(r"<TargetFramework>net([0-9]+\.[0-9]+)</TargetFramework>")


def _slugify(name):
    slug = _SLUG_RE.sub("-", str(name or "app").strip().lower()).strip("-")
    if not slug or not slug[0].isalnum():
        slug = f"app-{slug}"
    return slug[:40].rstrip("-")


def _detect_java_version(root: Path):
    if (root / "pom.xml").exists():
        m = _POM_JAVA_RE.search((root / "pom.xml").read_text(encoding="utf-8"))
        return m.group(1) if m else None
    for gfile in ("build.gradle.kts", "build.gradle"):
        if (root / gfile).exists():
            gtext = (root / gfile).read_text(encoding="utf-8")
            gm = _GRADLE_JAVA_RE.search(gtext) or _GRADLE_COMPAT_RE.search(gtext)
            return gm.group(1) if gm else None
    return None


def _detect_node_version(root: Path):
    if (root / ".nvmrc").exists():
        m = _NODE_VER_RE.search((root / ".nvmrc").read_text(encoding="utf-8"))
        return m.group(1) if m else None
    try:
        pkg = json.loads((root / "package.json").read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeEolError(f"Malformed package.json in {root}: {exc}") from exc
    eng = str((pkg.get("engines") or {}).get("node") or "") if isinstance(pkg, dict) else ""
    m = _NODE_VER_RE.search(eng)
    return m.group(1) if m else None


def _detect_python_version(root: Path):
    if (root / ".python-version").exists():
        m = _PY_VER_RE.search((root / ".python-version").read_text(encoding="utf-8"))
        return m.group(1) if m else None
    if (root / "pyproject.toml").exists():
        m = _PYPROJECT_REQ_RE.search((root / "pyproject.toml").read_text(encoding="utf-8"))
        return m.group(1) if m else None
    return None


def detect_runtime(src_dir):
    """Inspect a source directory and return (runtime_id, detected_version_or_None)."""
    root = Path(src_dir)
    if (root / "pom.xml").exists() or (root / "build.gradle").exists() or (root / "build.gradle.kts").exists():
        return "java", _detect_java_version(root)
    if (root / "package.json").exists():
        return "nodejs", _detect_node_version(root)
    if (root / "pyproject.toml").exists() or (root / "requirements.txt").exists():
        return "python", _detect_python_version(root)
    if (root / "go.mod").exists():
        m = _GO_VER_RE.search((root / "go.mod").read_text(encoding="utf-8"))
        return "go", (m.group(1) if m else None)
    if (root / "Cargo.toml").exists():
        return "rust", None
    if (root / "composer.json").exists():
        return "php", None
    if (root / "Gemfile").exists():
        return "ruby", None
    csproj = next(root.glob("*.csproj"), None)
    if csproj is not None:
        m = _CSPROJ_NET_RE.search(csproj.read_text(encoding="utf-8"))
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

    if isinstance(today, date):
        as_of = today
    elif today:
        try:
            as_of = date.fromisoformat(str(today))
        except ValueError as exc:
            raise RuntimeEolError(f"Invalid --as-of date {today!r}; expected YYYY-MM-DD") from exc
    else:
        as_of = date.today()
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
    if root.is_symlink():
        raise RuntimeEolError(f"Refusing symlinked source directory: {root}")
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
    if out.is_symlink() or any(parent.is_symlink() for parent in out.parents):
        raise RuntimeEolError(f"Refusing symlinked output directory: {out}")
    out.mkdir(parents=True, exist_ok=True)
    contract_path = out / "swirl-app.yaml"
    _safe_write_text(contract_path, yaml.safe_dump(contract, sort_keys=False), mode=0o644)

    plan = {
        "schemaVersion": 1,
        "applicationName": name,
        "contractPath": str(contract_path),
        **eval_res,
    }
    _safe_write_text(out / "build-plan.json", json.dumps(plan, indent=2, sort_keys=True) + "\n")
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
    except (RuntimeEolError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(plan, indent=2, sort_keys=True))
    else:
        print(f"Detected {plan['runtime']} {plan['version']} ({plan['buildpack']}) -> {plan['contractPath']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
