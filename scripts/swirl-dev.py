#!/usr/bin/env python3
"""Zero-friction local Swirl Cloud sandbox launcher (ADR 0043, TODO §64).

Boots a complete local evaluation environment in seconds with no root, no 48 GiB
server and no Cloudflare account:
  - Enrolls two simulated EU hypervisor hosts (eu-west-1a, eu-west-1b)
  - Seeds a demo/starter project with Network, Volume, KubeVirt VM, Firewall,
    HA Managed PostgreSQL (PITR), Kamaji Kubernetes cluster, S3 Bucket & CI runner
  - Reconciles all durable jobs and verifies zero drift
  - Issues a developer API key and a read-only AI agent MCP API key (mode 0600)
  - Exports rendered Cozystack YAML manifests and OpenTofu HCL into <state-dir>/exports/
  - Optionally serves the /v1 HTTP API & Prometheus /v1/metrics on 127.0.0.1
"""

import argparse
from http.server import ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cloud_tofu  # noqa: E402
from cloud_validation import safe_write_text as _cv_safe_write_text  # noqa: E402


def _load_api_module():
    spec = importlib.util.spec_from_file_location("cloud_api", ROOT / "scripts/cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _safe_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    _cv_safe_write_text(path, text, mode=mode, label="sandbox file")


def _seed_sandbox_hosts_and_resources(plane, org: str, project: str) -> None:
    if not plane.list_hosts():
        for name, zone in (("eu-par-hv-01", "a"), ("eu-par-hv-02", "b")):
            plane.enroll_host(
                name=name, region="eu-west-1", zone=zone, arch="x86_64",
                total_vcpu=32, total_memory_mib=131072, total_disk_gib=2000, role="admin",
            )
        plane.set_quota(
            org, project,
            {"vcpu": 32, "memory_mib": 65536, "volume_gib": 1000, "bucket_gib": 2000,
             "resources": 50, "monthly_ceiling_eur": 500.0},
            actor="swirl-dev", role="admin",
        )

    if plane.list_resources(org, project):
        return
    net, _ = plane.create_resource(
        org_id=org, project_id=project, kind="network", name="starter-vpc",
        spec={"cidr": "10.240.10.0/24"}, tags={"env": "sandbox"}, actor="swirl-dev", role="developer",
    )
    vol, _ = plane.create_resource(
        org_id=org, project_id=project, kind="volume", name="app-data",
        size="vol-replicated-20", tags={"env": "sandbox"}, actor="swirl-dev", role="developer",
    )
    vm, _ = plane.create_resource(
        org_id=org, project_id=project, kind="vm", name="web-vm-1",
        size="vm-standard-2",
        spec={"networkId": net["id"], "volumeIds": [vol["id"]], "image": "ubuntu-24.04-lts"},
        tags={"env": "sandbox", "anti_affinity_group": "web"}, actor="swirl-dev", role="developer",
    )
    for kind, name, size, spec in (
        ("firewall", "allow-https", "standard", {"targetResourceId": vm["id"], "ingress": [{"protocol": "TCP", "port": 443, "cidr": "0.0.0.0/0"}]}),
        ("postgres", "starter-pg", "pg-standard-2", {"backupDestinationPath": "s3://demo-backups/starter-pg"}),
        ("kubernetes", "starter-k8s", "k8s-starter", None),
        ("bucket", "starter-assets", "bkt-standard-100", None),
        ("runner", "starter-ci", "swirl-2x8", None),
    ):
        plane.create_resource(
            org_id=org, project_id=project, kind=kind, name=name, size=size,
            spec=spec, tags={"env": "sandbox"}, actor="swirl-dev", role="developer",
        )
    plane.reconcile_all(worker_id="swirl-dev-worker")


def _write_sandbox_artifacts(plane, base: Path, org: str, project: str):
    keys_path = base / "sandbox-keys.json"
    if not keys_path.exists():
        keys = {
            f"{slot}_token": plane.create_api_key(
                org_id=org, project_id=project, name=kname, role=krole,
                expires_days=30, actor="swirl-dev", actor_role="admin",
            )["token"]
            for slot, kname, krole in (
                ("admin", "sandbox-admin", "admin"),
                ("developer", "sandbox-developer", "developer"),
                ("mcp_readonly", "sandbox-mcp-readonly", "agent"),
            )
        }
        _safe_write_text(keys_path, json.dumps(keys, indent=2, sort_keys=True) + "\n", mode=0o600)

    exports = base / "exports"
    if exports.is_symlink():
        raise ValueError(f"Refusing symlinked exports directory: {exports}")
    exports.mkdir(parents=True, exist_ok=True)
    resources = plane.list_resources(org, project)
    all_docs = [doc for res in resources for doc in plane.render_resource_manifests(res["id"])]
    _safe_write_text(
        exports / "cozystack-manifests.yaml",
        "---\n".join(yaml.safe_dump(doc, sort_keys=False) for doc in all_docs),
        mode=0o644,
    )
    _safe_write_text(exports / "main.tf", cloud_tofu.render_opentofu(org, project, resources), mode=0o644)

    console_dir = base / "console"
    if console_dir.is_symlink():
        raise ValueError(f"Refusing symlinked console directory: {console_dir}")
    spec_c = importlib.util.spec_from_file_location("render_cloud_console", ROOT / "scripts/render-cloud-console.py")
    mod_c = importlib.util.module_from_spec(spec_c)
    spec_c.loader.exec_module(mod_c)
    mod_c.render_console_bundle(console_dir, api_base="/v1", default_org=org, default_project=project)
    return keys_path, exports, console_dir, resources


def seed_sandbox(state_dir, *, org="demo", project="starter"):
    """Create and reconcile a full local sandbox inside state_dir; return summary dict."""
    raw_base = Path(state_dir)
    if raw_base.is_symlink():
        raise ValueError(f"Refusing symlinked sandbox state directory: {raw_base}")
    base = raw_base.resolve()
    base.mkdir(parents=True, exist_ok=True)
    db_path = base / "cloud.db"
    plane = cp.CloudControlPlane(db_path)
    try:
        _seed_sandbox_hosts_and_resources(plane, org, project)
        keys_path, exports, console_dir, resources = _write_sandbox_artifacts(plane, base, org, project)
        quota = plane.get_quota(org, project)
        drift = plane.reconcile_drift(role="admin")
        return {
            "state_dir": str(base),
            "db_path": str(db_path),
            "org": org,
            "project": project,
            "hosts": len(plane.list_hosts()),
            "resources": len(resources),
            "monthly_committed_eur": quota["used"]["monthly_eur"],
            "drift_in_sync": drift["in_sync"],
            "keys_file": str(keys_path),
            "manifests_file": str(exports / "cozystack-manifests.yaml"),
            "opentofu_file": str(exports / "main.tf"),
            "console_dir": str(console_dir),
        }
    finally:
        plane.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state-dir", required=True, help="Directory for durable DB, private keys and exports")
    parser.add_argument("--org", default="demo")
    parser.add_argument("--project", default="starter")
    parser.add_argument("--serve", action="store_true", help="Keep serving the /v1 HTTP API on 127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args(argv)
    if args.port < 1 or args.port > 65535:
        parser.error("--port must be between 1 and 65535")

    summary = seed_sandbox(args.state_dir, org=args.org, project=args.project)
    print(json.dumps(summary, indent=2, sort_keys=True))
    if args.serve:
        api = _load_api_module()
        plane = cp.CloudControlPlane(summary["db_path"])
        stop_drift = plane.start_drift_sweep_worker(interval_seconds=60.0)
        server = ThreadingHTTPServer(
            ("127.0.0.1", args.port),
            api.make_handler(plane, {}, console_dir=summary["console_dir"]),
        )
        print(f"Serving Swirl Cloud /v1 API + Web Console on http://127.0.0.1:{args.port}/console/ (tokens in {summary['keys_file']})", file=sys.stderr)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop_drift.set()
            server.server_close()
            plane.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
