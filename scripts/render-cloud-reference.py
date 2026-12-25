#!/usr/bin/env python3
"""Generate help-center cloud reference Markdown from OpenAPI 3.1, size catalogue & runtime support (TODO §54/§56).

Reads `scripts/cloud-api.py` (`openapi_spec()`), `config/cloud-sizes.yaml`,
`config/runtime-support.yaml`, and `config/support-plans.yaml` so published
help-center pages never drift from the actual API, fixed EUR prices, or EOL dates.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys

try:
    import yaml
except ImportError:
    yaml = None

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_sizes  # noqa: E402
import support_sla  # noqa: E402


def _load_openapi_spec(root: Path = ROOT) -> dict:
    spec_loader = importlib.util.spec_from_file_location("cloud_api_mod", root / "scripts/cloud-api.py")
    mod = importlib.util.module_from_spec(spec_loader)
    assert spec_loader.loader is not None
    spec_loader.loader.exec_module(mod)
    return mod.openapi_spec()


def _load_runtime_support(root: Path = ROOT) -> dict:
    path = root / "config/runtime-support.yaml"
    raw = path.read_text(encoding="utf-8")
    return yaml.safe_load(raw) if yaml is not None else json.loads(raw)


def render_reference_markdown(root: Path = ROOT) -> str:
    openapi = _load_openapi_spec(root)
    sizes = cloud_sizes.list_sizes(path=root / "config/cloud-sizes.yaml")
    runtimes = _load_runtime_support(root)
    plans = support_sla.load_and_validate_support_plans(root / "config/support-plans.yaml")

    lines = [
        "# Swirl Cloud Reference",
        "",
        "> Auto-generated from `scripts/cloud-api.py` (OpenAPI 3.1), `config/cloud-sizes.yaml`,",
        "> `config/runtime-support.yaml`, and `config/support-plans.yaml`.",
        "",
        "## Platform architecture",
        "",
        "```mermaid",
        "flowchart TD",
        '  API["Swirl Cloud /v1 API & CLI & OpenTofu"] --> CP["Relational Control Plane & Durable Jobs"]',
        '  CP --> KubeVirt["KubeVirt VMs & Ephemeral CI Runners"]',
        '  CP --> KubeOVN["Kube-OVN VPCs, Firewalls & WireGuard VPN"]',
        '  CP --> Data["CNPG PostgreSQL, Valkey, ClickHouse & S3 Buckets"]',
        '  CP --> Kamaji["Kamaji Managed Kubernetes"]',
        "```",
        "",
        "## Fixed-price resource sizes and limits",
        "",
    ]

    for category in cloud_sizes.CATEGORIES:
        entries = sizes.get(category) or []
        if not entries:
            continue
        lines.append(f"### `{category}`")
        lines.append("")
        lines.append("| Size | Monthly EUR | Key limits |")
        lines.append("|---|---:|---|")
        for entry in entries:
            limits = []
            for field in (
                "vcpu", "memoryMiB", "rootDiskGiB", "sizeGiB", "storageGiB",
                "quotaGiB", "instances", "workerNodes", "maxConnections", "ha", "pitr", "storageClass",
            ):
                if field in entry:
                    limits.append(f"{field}={entry[field]}")
            lines.append(f"| `{entry['name']}` | {float(entry['monthlyEur']):.2f} | {', '.join(limits)} |")
        lines.append("")

    lines.extend(
        [
            "## Zero-Dockerfile runtime support table",
            "",
            "| Runtime | Supported versions & EOL |",
            "|---|---|",
        ]
    )
    rt_entries = runtimes.get("runtimes") or {}
    if isinstance(rt_entries, dict):
        for rt_name in sorted(rt_entries):
            rt_cfg = rt_entries[rt_name]
            vers = rt_cfg.get("versions") or []
            rendered = ", ".join(
                f"{v.get('version')} (EOL {v.get('eolDate')})"
                for v in vers if isinstance(v, dict)
            )
            lines.append(f"| `{rt_name}` | {rendered or 'static'} |")
    lines.append("")

    lines.extend(
        [
            "## Support plans and response SLAs",
            "",
            "| Plan | Monthly EUR | Coverage | P1 SLA | P2 SLA | Languages |",
            "|---|---:|---|---:|---:|---|",
        ]
    )
    for plan in plans.values():
        slas = plan.get("responseTimeMinutes") or {}
        p1 = f"{slas['P1']}m" if slas.get("P1") is not None else "Best effort"
        p2 = f"{slas['P2']}m" if slas.get("P2") is not None else "Best effort"
        langs = ", ".join(plan.get("languages") or [])
        lines.append(
            f"| `{plan['id']}` | {float(plan['monthlyEurPerInstallation']):.2f} | {plan['hours']} | {p1} | {p2} | {langs} |"
        )
    lines.append("")

    lines.extend(
        [
            f"## REST API reference (`{openapi.get('info', {}).get('version', 'v1')}`)",
            "",
            "| Method | Path | Summary |",
            "|---|---|---|",
        ]
    )
    paths = openapi.get("paths") or {}
    for path in sorted(paths):
        ops = paths[path]
        if not isinstance(ops, dict):
            continue
        for method in sorted(ops):
            op = ops[method]
            if isinstance(op, dict):
                lines.append(f"| `{method.upper()}` | `{path}` | {op.get('summary', '')} |")
    lines.append("")

    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Render Swirl Cloud help-center Markdown reference")
    parser.add_argument("--output", help="Optional output file path (defaults to stdout)")
    args = parser.parse_args(argv)
    md = render_reference_markdown(ROOT)
    if args.output:
        out = Path(args.output)
        if out.is_symlink() or out.parent.is_symlink():
            print(f"ERROR: Refusing to write cloud reference through symlink: {out}", file=sys.stderr)
            return 1
        out.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(out, flags, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(md)
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
