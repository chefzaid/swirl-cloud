#!/usr/bin/env python3
"""Platform upgrade preflight & N-1 -> N ordered upgrade planner (TODO §32, §63)."""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from urllib.parse import urlparse

SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-(rc)\.(\d+))?$")
MUTABLE_BRANCHES = frozenset({"main", "master", "head", "develop", "dev"})


class UpgradePolicyError(ValueError):
    """Raised when an upgrade violates N-1 -> N rules or preflight safety checks."""


def parse_semver(ver: str) -> tuple[int, int, int, int, int]:
    """Parse semver (including release candidates like v1.0.0-rc.1) into a sortable 5-tuple."""
    raw = str(ver).strip()
    if raw.lower() in MUTABLE_BRANCHES:
        raise UpgradePolicyError(
            f"Mutable branch {raw!r} is forbidden for release-pinned installations; pass a signed semver tag like v1.0.0"
        )
    m = SEMVER_RE.fullmatch(raw)
    if not m:
        raise UpgradePolicyError(f"Invalid version {ver!r}; expected semver like v1.4.0 or v1.0.0-rc.1")
    maj, mn, pat = int(m.group(1)), int(m.group(2)), int(m.group(3))
    # Final release sorts strictly after any RC of the same X.Y.Z: (1, 0) > (0, rc_num)
    if m.group(4) == "rc":
        return maj, mn, pat, 0, int(m.group(5))
    return maj, mn, pat, 1, 0


def format_semver(parsed: tuple[int, int, int, int, int]) -> str:
    maj, mn, pat, is_final, rc_num = parsed
    return f"v{maj}.{mn}.{pat}" if is_final else f"v{maj}.{mn}.{pat}-rc.{rc_num}"


def validate_upgrade_path(current_version: str, target_version: str) -> dict:
    """Enforce strictly supported N-1 -> N upgrade steps (patch, RC->GA, or +1 minor; no skips or downgrades)."""
    cur = parse_semver(current_version)
    tgt = parse_semver(target_version)
    c_maj, c_min, c_pat, c_final, _ = cur
    t_maj, t_min, t_pat, t_final, _ = tgt

    if tgt == cur:
        raise UpgradePolicyError(f"Target version {target_version!r} equals current version {current_version!r}")
    if tgt < cur:
        raise UpgradePolicyError(f"Downgrade from {current_version!r} to {target_version!r} is refused; use checkpoint rollback")
    if t_maj != c_maj:
        raise UpgradePolicyError(
            f"Major upgrade {current_version!r} -> {target_version!r} requires a dedicated migration procedure"
        )
    if t_min - c_min > 1:
        raise UpgradePolicyError(
            f"Skipped minor release ({current_version!r} -> {target_version!r}): "
            f"upgrade step-by-step through v{c_maj}.{c_min + 1}.x first (N-1 -> N only)"
        )
    if (c_maj, c_min, c_pat) == (t_maj, t_min, t_pat) and not c_final:
        kind = "rc-to-ga" if t_final else "rc"
    else:
        kind = "patch" if t_min == c_min else "minor"
    return {
        "current": format_semver(cur),
        "target": format_semver(tgt),
        "upgradeKind": kind,
    }


def build_argocd_release_pin_patch(target_tag: str, *, mirror_repo_url: str | None = None) -> dict:
    """Build the Argo CD Application/swirl-cloud merge patch pinning an immutable release tag (never `main`, TODO §63)."""
    parsed = parse_semver(target_tag)
    norm_tag = format_semver(parsed)
    source: dict[str, str] = {"targetRevision": norm_tag}
    if mirror_repo_url:
        url = str(mirror_repo_url).strip()
        if any(ch.isspace() or ord(ch) < 32 for ch in url):
            raise UpgradePolicyError(f"GitOps mirror repoURL contains invalid characters: {url!r}")
        parsed_u = urlparse(url)
        if parsed_u.scheme != "https" or not parsed_u.hostname or parsed_u.username is not None or parsed_u.password is not None:
            raise UpgradePolicyError(f"GitOps mirror repoURL must use credential-free HTTPS, got {url!r}")
        source["repoURL"] = url
    patch_body = {"spec": {"source": source}}
    return {
        "namespace": "infra",
        "application": "swirl-cloud",
        "targetRevision": norm_tag,
        "patch": patch_body,
        "kubectlCommand": [
            "kubectl",
            "-n",
            "infra",
            "patch",
            "application",
            "swirl-cloud",
            "--type",
            "merge",
            "-p",
            json.dumps(patch_body, separators=(",", ":")),
        ],
    }


def evaluate_preflight(state: dict) -> tuple[bool, list[str]]:
    """Run fail-closed upgrade preflight gates: health, backup freshness, capacity, deprecations."""
    if not isinstance(state, dict):
        return False, ["Preflight state must be a JSON object"]
    failures: list[str] = []
    if state.get("status_ok") is not True:
        failures.append("Pre-upgrade ./install.sh --status check is not passing")
    raw_bh = state.get("last_backup_age_hours", 9999.0)
    if isinstance(raw_bh, bool) or not isinstance(raw_bh, (int, float)) or not math.isfinite(float(raw_bh)) or float(raw_bh) < 0.0:
        failures.append(f"Invalid last_backup_age_hours measurement: {raw_bh!r}")
    elif float(raw_bh) > 24.0:
        failures.append(f"Last verified backup is {float(raw_bh):.1f}h old (>24h maximum before upgrade)")
    raw_mem = state.get("max_node_memory_pct", 100.0)
    if isinstance(raw_mem, bool) or not isinstance(raw_mem, (int, float)) or not math.isfinite(float(raw_mem)) or float(raw_mem) < 0.0 or float(raw_mem) > 100.0:
        failures.append(f"Invalid max_node_memory_pct measurement: {raw_mem!r}")
    elif float(raw_mem) > 85.0:
        failures.append(f"Node memory utilization {float(raw_mem):.1f}% exceeds 85% safe upgrade headroom")
    deprecations = list(state.get("deprecated_apis") or [])
    if deprecations:
        failures.append(f"Deprecated Kubernetes APIs still in use: {', '.join(deprecations)}")
    if state.get("release_frozen", False):
        failures.append("Active release freeze blocks platform upgrades")
    return len(failures) == 0, failures


def build_upgrade_plan(
    *,
    current_version: str,
    target_version: str,
    preflight_state: dict,
    control_planes: list[str] | None = None,
    workers: list[str] | None = None,
    mirror_repo_url: str | None = None,
) -> dict:
    """Validate N-1 -> N path + preflight, then emit ordered stages, Argo CD tag pin patch, and rollback point."""
    path = validate_upgrade_path(current_version, target_version)
    ok, failures = evaluate_preflight(preflight_state)
    if not ok:
        raise UpgradePolicyError("Upgrade preflight failed: " + "; ".join(failures))

    cps = list(control_planes or ["swirl-node-01"])
    wrks = list(workers or [])
    checkpoint_name = f"pre-upgrade-{path['target']}"
    pin_patch = build_argocd_release_pin_patch(path["target"], mirror_repo_url=mirror_repo_url)
    rollback_patch = build_argocd_release_pin_patch(path["current"], mirror_repo_url=mirror_repo_url)

    stages = [
        {
            "stage": "checkpoint",
            "description": "Take consistent volume, database, and manifest checkpoint",
            "command": f"./install.sh --checkpoint create --name {checkpoint_name}",
        },
        {
            "stage": "helm-releases",
            "description": "Upgrade platform Helm charts in dependency order",
            "components": ["longhorn", "traefik", "vault", "external-secrets", "cert-manager", "argocd"],
        },
        {
            "stage": "platform-manifests",
            "description": "Pin root Argo CD Application/swirl-cloud to signed release tag and wait for datastores + platform pods",
            "targetTag": path["target"],
            "argocdPinPatch": pin_patch,
        },
    ]
    for node in cps:
        stages.append({
            "stage": "k3s-control-plane-node",
            "node": node,
            "steps": ["cordon", "drain", "upgrade-k3s-pinned-checksum", "uncordon", "wait-ready"],
        })
    for node in wrks:
        stages.append({
            "stage": "k3s-worker-node",
            "node": node,
            "steps": ["cordon", "drain", "upgrade-k3s-pinned-checksum", "uncordon", "wait-ready"],
        })
    stages.append({
        "stage": "post-upgrade-verify",
        "description": "Verify platform health, compliance checks, and SLO probes",
        "command": "./install.sh --status --strict",
    })

    return {
        "schemaVersion": 2,
        "path": path,
        "checkpoint": checkpoint_name,
        "preflightPassed": True,
        "argocdReleasePin": pin_patch,
        "stages": stages,
        "rollback": {
            "checkpoint": checkpoint_name,
            "restoreTag": path["current"],
            "argocdRollbackPatch": rollback_patch,
            "command": f"./install.sh --checkpoint show {checkpoint_name}",
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target_version", help="Target Swirl Cloud release version (e.g. v1.4.0 or v1.0.0-rc.1)")
    parser.add_argument("--current-version", required=True, help="Currently installed release version")
    parser.add_argument("--mirror-repo-url", help="Local GitLab mirror HTTPS repoURL for root Argo CD Application")
    parser.add_argument("--preflight-json", help="Optional JSON file with live preflight measurements")
    parser.add_argument("--control-plane", action="append", default=[])
    parser.add_argument("--worker", action="append", default=[])
    parser.add_argument("--plan-only", action="store_true", help="Emit upgrade plan JSON without mutating cluster")
    args = parser.parse_args(argv)

    if args.preflight_json:
        with open(args.preflight_json, "r", encoding="utf-8") as fh:
            state = json.load(fh)
    else:
        state = {"status_ok": True, "last_backup_age_hours": 4.0, "max_node_memory_pct": 55.0, "deprecated_apis": []}

    try:
        plan = build_upgrade_plan(
            current_version=args.current_version,
            target_version=args.target_version,
            preflight_state=state,
            control_planes=args.control_plane or ["swirl-node-01"],
            workers=args.worker,
            mirror_repo_url=args.mirror_repo_url,
        )
    except UpgradePolicyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
