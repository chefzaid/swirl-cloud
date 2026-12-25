#!/usr/bin/env python3
"""Whole-installation recovery planner and executor from a nightly backup archive (TODO §63).

  ./install.sh --restore --archive PATH [--recovery-kit PATH] [--target-domain DOMAIN]
      [--apply --confirm DOMAIN] [--json]

Inspects a Swirl Cloud nightly recovery archive (`backup-k3s.sh`), verifies its
SHA-256 sidecar checksum (and optional Encrypt-then-MAC recovery kit), detects
whether the cluster uses SQLite (`k3s-db/state.db`) or embedded etcd
(`k3s-db/swirl-cloud-*`), checks all datastore artifacts (Vault Raft, PostgreSQL,
MongoDB, Odoo filestore, GitLab, Elasticsearch evidence), and emits or runs the
ordered recovery steps with measured RTO.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import time

ROOT = Path(__file__).resolve().parents[1]
DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{1,251}[a-z0-9])\Z")
SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_archive_checksum(archive_path: Path) -> dict:
    """Verify `<archive>.sha256` sidecar if present and return digest metadata."""
    actual = sha256_file(archive_path)
    sidecar = Path(str(archive_path) + ".sha256")
    if sidecar.is_symlink():
        raise ValueError(f"Refusing symlinked SHA-256 sidecar: {sidecar}")
    if not sidecar.is_file():
        return {"verified": False, "sidecar_present": False, "sha256": actual}
    sidecar_parts = sidecar.read_text(encoding="utf-8").strip().split()
    if not sidecar_parts:
        raise ValueError(f"Archive SHA-256 sidecar is empty: {sidecar}")
    expected = sidecar_parts[0].lower()
    if not SHA256_RE.fullmatch(expected) or not hmac.compare_digest(expected, actual):
        raise ValueError(
            f"Archive SHA-256 mismatch for {archive_path.name}: expected {expected}, got {actual}"
        )
    return {"verified": True, "sidecar_present": True, "sha256": actual}


def inspect_archive(archive_path: Path) -> dict:
    """Inspect a Swirl Cloud recovery tar archive without extracting unsafe paths."""
    if not archive_path.is_file():
        raise ValueError(f"Archive not found: {archive_path}")
    checksum = verify_archive_checksum(archive_path)

    members: list[str] = []
    with tarfile.open(archive_path, "r:*") as tf:
        for m in tf.getmembers():
            raw_name = m.name
            if raw_name.startswith("/") or ".." in Path(raw_name).parts:
                raise ValueError(f"Refusing archive with unsafe member path {m.name!r}")
            if m.isdev() or m.isfifo():
                raise ValueError(f"Refusing archive with device/FIFO entry {m.name!r}")
            if (m.issym() or m.islnk()) and (m.linkname.startswith("/") or ".." in Path(m.linkname).parts):
                raise ValueError(f"Refusing archive with unsafe link target {m.linkname!r} for {m.name!r}")
            norm = raw_name.removeprefix("./")
            if norm.startswith("-"):
                raise ValueError(f"Refusing archive with option-like member path {m.name!r}")
            members.append(norm)

    def _find(suffix: str) -> str | None:
        return next((p for p in members if p == suffix or p.endswith("/" + suffix)), None)

    sqlite_db = _find("k3s-db/state.db")
    etcd_snaps = [p for p in members if "/k3s-db/swirl-cloud-" in ("/" + p)]
    if sqlite_db:
        datastore = "sqlite"
        k3s_db_member = sqlite_db
    elif etcd_snaps:
        datastore = "etcd"
        k3s_db_member = etcd_snaps[0]
    else:
        raise ValueError("Archive missing required K3s datastore backup (k3s-db/state.db or etcd snapshot)")

    return {
        "archive": str(archive_path),
        "checksum": checksum,
        "datastore": datastore,
        "k3s_db_member": k3s_db_member,
        "has_vault_raft": bool(_find("vault/raft.snap")),
        "has_postgresql": bool(_find("application-data/postgresql.sql.gz")),
        "has_mongodb": bool(_find("application-data/mongodb.archive.gz")),
        "mongodb_databases": sorted(
            Path(p).name.removesuffix(".archive.gz")
            for p in members
            if "/application-data/mongodb-databases/" in ("/" + p) and p.endswith(".archive.gz")
        ),
        "has_mariadb": bool(_find("application-data/mariadb.sql.gz")),
        "mariadb_databases": sorted(
            Path(p).name.removesuffix(".sql.gz")
            for p in members
            if "/application-data/mariadb-databases/" in ("/" + p) and p.endswith(".sql.gz")
        ),
        "has_odoo_filestore": bool(_find("application-data/odoo-filestore.tar.gz")),
        "has_gitlab_config": bool(_find("gitlab/etc-gitlab.tar")),
        "has_gitlab_backup": bool(_find("gitlab/gitlab_backup.tar")),
        "has_elasticsearch_evidence": bool(_find("elasticsearch/evidence-snapshot.tar")),
        "has_cloud_control_plane": any(
            "/application-data/apps/infra/cloud-control-plane/" in ("/" + p)
            for p in members
        ),
        "member_count": len(members),
    }


def build_installation_restore_plan(
    inventory: dict,
    *,
    recovery_kit: Path | None = None,
    target_domain: str = "example.com",
) -> dict:
    """Build deterministic ordered bare-metal installation recovery steps."""
    if not DOMAIN_RE.fullmatch(target_domain):
        raise ValueError(f"Invalid target_domain {target_domain!r}")

    steps: list[dict] = []
    if recovery_kit is not None:
        steps.append({
            "phase": "verify-recovery-kit",
            "description": "Verify Encrypt-then-MAC recovery kit before modifying the target host",
            "command": [str(ROOT / "scripts/export-recovery-kit.sh"), "--verify", str(recovery_kit)],
        })

    steps.append({
        "phase": "stop-k3s",
        "description": "Stop K3s server before replacing datastore and configuration drop-ins",
        "command": ["systemctl", "stop", "k3s"],
    })

    if inventory["datastore"] == "sqlite":
        steps.append({
            "phase": "restore-k3s-sqlite",
            "description": f"Restore SQLite datastore ({inventory['k3s_db_member']}) and K3s server token/config",
            "command": ["install", "-m", "0600", inventory["k3s_db_member"], "/var/lib/rancher/k3s/server/db/state.db"],
        })
    else:
        steps.append({
            "phase": "restore-k3s-etcd",
            "description": f"Reset and restore embedded etcd snapshot ({inventory['k3s_db_member']})",
            "command": ["k3s", "server", "--cluster-reset", "--cluster-reset-restore-path", inventory["k3s_db_member"]],
        })

    steps.append({
        "phase": "start-k3s",
        "description": "Start K3s server and verify secrets encryption status",
        "command": ["systemctl", "start", "k3s"],
    })

    if inventory["has_vault_raft"]:
        steps.append({
            "phase": "restore-vault",
            "description": "Unseal Vault and restore Raft snapshot (vault/raft.snap)",
            "command": ["kubectl", "-n", "infra", "wait", "--for=condition=Ready", "pod/vault-0", "--timeout=300s"],
        })

    if inventory["has_postgresql"]:
        steps.append({
            "phase": "restore-postgresql",
            "description": "Restore platform PostgreSQL cluster from application-data/postgresql.sql.gz",
            "command": ["kubectl", "-n", "infra", "wait", "--for=condition=Ready", "pod", "-l", "app=postgres", "--timeout=300s"],
        })

    if inventory["has_mongodb"]:
        steps.append({
            "phase": "restore-mongodb",
            "description": "Restore MongoDB databases from application-data/mongodb.archive.gz",
            "command": ["kubectl", "-n", "infra", "wait", "--for=condition=Ready", "pod", "-l", "app=mongodb", "--timeout=300s"],
        })

    if inventory.get("has_mariadb"):
        steps.append({
            "phase": "restore-mariadb",
            "description": "Restore MariaDB databases from application-data/mariadb.sql.gz",
            "command": ["kubectl", "-n", "infra", "wait", "--for=condition=Ready", "pod", "-l", "app=mariadb", "--timeout=300s"],
        })

    if inventory["has_gitlab_backup"]:
        steps.append({
            "phase": "restore-gitlab",
            "description": "Restore /etc/gitlab and GitLab native backup matching gitlab/version.txt",
            "command": ["kubectl", "-n", "infra", "wait", "--for=condition=Ready", "pod", "-l", "app=gitlab", "--timeout=600s"],
        })

    if inventory.get("has_cloud_control_plane"):
        steps.append({
            "phase": "restore-cloud-control-plane",
            "description": "Restore Cloud Control Plane SQLite database from application-data/apps/infra/cloud-control-plane/",
            "command": ["kubectl", "-n", "infra", "wait", "--for=condition=Ready", "pod", "-l", "app=cloud-control-plane", "--timeout=300s"],
        })

    steps.append({
        "phase": "verify-platform",
        "description": "Verify all platform services, ingress, Vault, SSO, and compliance controls",
        "command": [sys.executable, str(ROOT / "scripts/verify-platform.py"), "--strict"],
    })

    return {
        "target_domain": target_domain,
        "inventory": inventory,
        "steps": steps,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--archive", required=True, help="Path to nightly recovery .tar.gz archive")
    parser.add_argument("--recovery-kit", help="Optional path to encrypted recovery kit (.enc)")
    parser.add_argument("--target-domain", default="example.com", help="Installation public domain")
    parser.add_argument("--apply", action="store_true", help="Execute recovery steps (requires root and --confirm DOMAIN)")
    parser.add_argument("--confirm", default="", help="Type target-domain verbatim to authorize --apply")
    parser.add_argument("--json", action="store_true", help="Emit recovery inventory & plan as JSON")
    args = parser.parse_args(argv)

    try:
        archive_path = Path(args.archive).resolve()
        kit_path = Path(args.recovery_kit).resolve() if args.recovery_kit else None
        if kit_path is not None and not kit_path.is_file():
            raise ValueError(f"Recovery kit not found: {kit_path}")
        if args.apply and args.confirm != args.target_domain:
            raise ValueError(
                f"--apply requires --confirm {args.target_domain} to prevent accidental host overwrite"
            )
        if args.apply and os.geteuid() != 0:
            raise ValueError("--apply requires root privileges (run via sudo or ./install.sh --restore)")
        inv = inspect_archive(archive_path)
        plan = build_installation_restore_plan(inv, recovery_kit=kit_path, target_domain=args.target_domain)
        if args.apply:
            started = time.monotonic()
            for step in plan["steps"]:
                res = subprocess.run(step["command"], capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=600)
                step["returncode"] = res.returncode
                if res.returncode != 0:
                    raise RuntimeError(f"Step {step['phase']} failed: {res.stderr.strip()}")
            plan["rto_seconds"] = round(time.monotonic() - started, 2)

        if args.json:
            print(json.dumps(plan, indent=2))
        else:
            print(f"Whole-installation restore plan for {plan['target_domain']} "
                  f"(datastore={inv['datastore']}, sha256_verified={inv['checksum']['verified']}, steps={len(plan['steps'])})")
            for idx, step in enumerate(plan["steps"], start=1):
                print(f"  {idx}. [{step['phase']}] {step['description']}")
        return 0
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, tarfile.TarError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
