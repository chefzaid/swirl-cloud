#!/usr/bin/env python3
"""Swirl Cloud CLI for Cozystack/Ubicloud-style cloud resources (ADR 0043).

Examples:
  scripts/swirl-cli.py --db state.db sizes
  scripts/swirl-cli.py --db state.db --org acme --project web network create --name main --cidr 10.240.1.0/24
  scripts/swirl-cli.py --db state.db --org acme --project web vm create --name api-1 --size vm-standard-2 --network net_...
  scripts/swirl-cli.py --db state.db reconcile
  scripts/swirl-cli.py --db state.db render vm_...
"""

import argparse
import json
from pathlib import Path
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cloud_placement  # noqa: E402
import cloud_sizes  # noqa: E402
import cloud_tofu  # noqa: E402
import cozystack_driver  # noqa: E402


def parse_tags(items):
    tags = {}
    for entry in items or []:
        if "=" not in entry:
            raise ValueError(f"Tag must be KEY=VALUE, got {entry!r}")
        key, value = entry.split("=", 1)
        tags[key.strip()] = value.strip()
    return tags


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", required=True, help="Path to durable control-plane SQLite database")
    parser.add_argument("--org", default="default")
    parser.add_argument("--project", default="default")
    parser.add_argument("--actor", default="cli-user")
    parser.add_argument("--role", default="developer", choices=cp.ROLES)
    parser.add_argument("--driver", choices=("memory", "kubectl"), default="memory")

    sub = parser.add_subparsers(dest="command", required=True)

    sizes_p = sub.add_parser("sizes", help="List canonical fixed-price sizes")
    sizes_p.add_argument("--category", choices=cloud_sizes.CATEGORIES)

    quota_p = sub.add_parser("quota", help="Show or update project quota")
    quota_sub = quota_p.add_subparsers(dest="action", required=True)
    quota_sub.add_parser("show")
    qset = quota_sub.add_parser("set")
    qset.add_argument("--vcpu", type=int)
    qset.add_argument("--memory-mib", type=int)
    qset.add_argument("--volume-gib", type=int)
    qset.add_argument("--bucket-gib", type=int)
    qset.add_argument("--resources", type=int)
    qset.add_argument("--monthly-ceiling-eur", type=float)

    for cmd, kind in (("vm", "vm"), ("network", "network"), ("volume", "volume"),
                      ("firewall", "firewall"), ("db", "postgres"), ("k8s", "kubernetes"),
                      ("bucket", "bucket"), ("runner", "runner")):
        rp = sub.add_parser(cmd, help=f"Manage {kind} resources")
        rsub = rp.add_subparsers(dest="action", required=True)
        rsub.add_parser("list")
        c = rsub.add_parser("create")
        c.add_argument("--name", required=True)
        c.add_argument("--size", default="standard")
        c.add_argument("--region", default="eu-west-1")
        c.add_argument("--tag", action="append", default=[])
        c.add_argument("--idempotency-key")
        c.add_argument("--spec-json", default="{}")
        if kind == "network":
            c.add_argument("--cidr", default="10.240.0.0/24")
        elif kind == "vm":
            c.add_argument("--network", dest="network_id")
            c.add_argument("--volume", dest="volume_ids", action="append", default=[])
            c.add_argument("--image", default="ubuntu-24.04-lts")
            c.add_argument("--ssh-public-key", default="")
        elif kind == "firewall":
            c.add_argument("--target", dest="target_id", required=True)
            c.add_argument("--port", type=int, required=True)
            c.add_argument("--protocol", default="TCP")
            c.add_argument("--cidr", default="10.0.0.0/8")
        elif kind == "postgres":
            c.add_argument("--backup-s3")
        d = rsub.add_parser("delete")
        d.add_argument("resource_id")
        if kind == "vm":
            st = rsub.add_parser("stop")
            st.add_argument("resource_id")
            sr = rsub.add_parser("start")
            sr.add_argument("resource_id")
        if kind in ("vm", "volume", "postgres", "kubernetes", "bucket", "runner"):
            rz = rsub.add_parser("resize")
            rz.add_argument("resource_id")
            rz.add_argument("--size", required=True)

    render_p = sub.add_parser("render", help="Render Cozystack/Kubernetes YAML manifests for a resource")
    render_p.add_argument("resource_id")

    rec_p = sub.add_parser("reconcile", help="Run durable job worker to drain queued jobs")
    rec_p.add_argument("--worker-id", default="cli-worker")

    sub.add_parser("meter", help="Show exact relational resource-hour metering report")
    sub.add_parser("events", help="Show append-only project audit events")
    sub.add_parser("drift", help="Compare desired DB state against live driver state")
    tofu_p = sub.add_parser("export-tofu", help="Export project resources as OpenTofu HCL")
    tofu_p.add_argument("--endpoint", default="http://127.0.0.1:8090/v1")

    key_p = sub.add_parser("key", help="Manage hashed project API keys")
    key_sub = key_p.add_subparsers(dest="action", required=True)
    key_sub.add_parser("list")
    kc = key_sub.add_parser("create")
    kc.add_argument("--name", required=True)
    kc.add_argument("--key-role", default="developer", choices=cp.ROLES)
    kc.add_argument("--expires-days", type=int, default=90)
    kc.add_argument("--tag-scope", action="append", default=[])
    kr = key_sub.add_parser("revoke")
    kr.add_argument("key_id")

    host_p = sub.add_parser("host", help="Manage hypervisor hosts as capacity")
    host_sub = host_p.add_subparsers(dest="action", required=True)
    hl = host_sub.add_parser("list")
    hl.add_argument("--region")
    he = host_sub.add_parser("enroll")
    he.add_argument("--name", required=True)
    he.add_argument("--region", default="eu-west-1")
    he.add_argument("--zone", default="a")
    he.add_argument("--arch", default="x86_64", choices=("x86_64", "arm64"))
    he.add_argument("--vcpu", type=float, required=True)
    he.add_argument("--memory-mib", type=int, required=True)
    he.add_argument("--disk-gib", type=int, required=True)
    he.add_argument("--gpus", type=int, default=0)
    hd = host_sub.add_parser("drain")
    hd.add_argument("host_id")
    hr = host_sub.add_parser("retire")
    hr.add_argument("host_id")

    snap_p = sub.add_parser("snapshot", help="Manage VM and volume snapshots and clones")
    snap_sub = snap_p.add_subparsers(dest="action", required=True)
    snap_sub.add_parser("list")
    sc = snap_sub.add_parser("create")
    sc.add_argument("resource_id")
    sc.add_argument("--name", required=True)
    sc.add_argument("--retention-days", type=int, default=14)
    sr = snap_sub.add_parser("restore")
    sr.add_argument("snapshot_id")
    sr.add_argument("--name", required=True)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    driver = cozystack_driver.KubectlCozystackDriver() if args.driver == "kubectl" else cozystack_driver.InMemoryCozystackDriver()
    plane = cp.CloudControlPlane(args.db, driver=driver)
    try:
        if args.command == "sizes":
            print(json.dumps(cloud_sizes.list_sizes(args.category), indent=2, sort_keys=True))
            return 0
        if args.command == "quota":
            if args.action == "show":
                print(json.dumps(plane.get_quota(args.org, args.project), indent=2, sort_keys=True))
                return 0
            updates = {k: v for k, v in {
                "vcpu": args.vcpu, "memory_mib": args.memory_mib, "volume_gib": args.volume_gib,
                "bucket_gib": args.bucket_gib, "resources": args.resources,
                "monthly_ceiling_eur": args.monthly_ceiling_eur,
            }.items() if v is not None}
            print(json.dumps(plane.set_quota(args.org, args.project, updates, actor=args.actor, role=args.role),
                             indent=2, sort_keys=True))
            return 0
        if args.command == "render":
            manifests = plane.render_resource_manifests(args.resource_id)
            print("---\n".join(yaml.safe_dump(doc, sort_keys=False) for doc in manifests))
            return 0
        if args.command == "reconcile":
            done = plane.reconcile_all(worker_id=args.worker_id)
            print(json.dumps({"reconciled": [{"job_id": j, "resource_id": r, "state": s} for j, r, s in done]},
                             indent=2, sort_keys=True))
            return 0
        if args.command == "meter":
            print(json.dumps(plane.metering_report(args.org, args.project, actor=args.actor, role=args.role),
                             indent=2, sort_keys=True))
            return 0
        if args.command == "events":
            print(json.dumps(plane.list_audit_events(args.org, args.project, actor=args.actor, role=args.role),
                             indent=2, sort_keys=True))
            return 0
        if args.command == "drift":
            print(json.dumps(plane.reconcile_drift(actor=args.actor, role=args.role), indent=2, sort_keys=True))
            return 0
        if args.command == "export-tofu":
            resources = plane.list_resources(args.org, args.project, actor=args.actor, role=args.role)
            print(cloud_tofu.render_opentofu(args.org, args.project, resources, endpoint=args.endpoint))
            return 0
        if args.command == "snapshot":
            if args.action == "list":
                print(json.dumps(plane.list_snapshots(args.org, args.project, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
            if args.action == "create":
                print(json.dumps(plane.create_snapshot(
                    args.resource_id, name=args.name, retention_days=args.retention_days,
                    actor=args.actor, role=args.role,
                ), indent=2, sort_keys=True))
                return 0
            if args.action == "restore":
                res, job = plane.restore_snapshot(
                    args.snapshot_id, new_name=args.name, actor=args.actor, role=args.role,
                )
                print(json.dumps({"resource": res, "operation": job}, indent=2, sort_keys=True))
                return 0
        if args.command == "host":
            if args.action == "list":
                print(json.dumps(plane.list_hosts(region=args.region, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
            if args.action == "enroll":
                print(json.dumps(plane.enroll_host(
                    name=args.name, region=args.region, zone=args.zone, arch=args.arch,
                    total_vcpu=args.vcpu, total_memory_mib=args.memory_mib,
                    total_disk_gib=args.disk_gib, total_gpus=args.gpus,
                    actor=args.actor, role=args.role,
                ), indent=2, sort_keys=True))
                return 0
            if args.action == "drain":
                print(json.dumps(plane.drain_host(args.host_id, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
            if args.action == "retire":
                print(json.dumps(plane.retire_host(args.host_id, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
        if args.command == "key":
            if args.action == "list":
                print(json.dumps(plane.list_api_keys(args.org, args.project, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
            if args.action == "revoke":
                print(json.dumps(plane.revoke_api_key(args.key_id, actor=args.actor, role=args.role),
                                 indent=2, sort_keys=True))
                return 0
            scope = parse_tags(args.tag_scope) if args.tag_scope else None
            print(json.dumps(plane.create_api_key(
                org_id=args.org, project_id=args.project, name=args.name, role=args.key_role,
                tag_scope=scope, expires_days=args.expires_days, actor=args.actor, actor_role=args.role,
            ), indent=2, sort_keys=True))
            return 0

        kind_map = {"vm": "vm", "network": "network", "volume": "volume", "firewall": "firewall",
                    "db": "postgres", "k8s": "kubernetes", "bucket": "bucket", "runner": "runner"}
        kind = kind_map[args.command]
        if args.action == "list":
            print(json.dumps(plane.list_resources(args.org, args.project, kind=kind,
                                                  actor=args.actor, role=args.role), indent=2, sort_keys=True))
            return 0
        if args.action == "delete":
            after, job = plane.delete_resource(args.resource_id, actor=args.actor, role=args.role)
            print(json.dumps({"resource": after, "operation": job}, indent=2, sort_keys=True))
            return 0
        if args.action in ("stop", "start"):
            target = "stopped" if args.action == "stop" else "running"
            after, job = plane.set_resource_state(args.resource_id, target, actor=args.actor, role=args.role)
            print(json.dumps({"resource": after, "operation": job}, indent=2, sort_keys=True))
            return 0
        if args.action == "resize":
            after, job = plane.resize_resource(args.resource_id, args.size, actor=args.actor, role=args.role)
            print(json.dumps({"resource": after, "operation": job}, indent=2, sort_keys=True))
            return 0
        spec = json.loads(args.spec_json)
        if kind == "network":
            spec.setdefault("cidr", args.cidr)
        elif kind == "vm":
            spec.setdefault("image", args.image)
            if args.network_id:
                spec["networkId"] = args.network_id
            if args.volume_ids:
                spec["volumeIds"] = args.volume_ids
            if args.ssh_public_key:
                spec["sshPublicKey"] = args.ssh_public_key
        elif kind == "firewall":
            spec["targetResourceId"] = args.target_id
            spec["ingress"] = [{"protocol": args.protocol, "port": args.port, "cidr": args.cidr}]
        elif kind == "postgres" and args.backup_s3:
            spec["backupDestinationPath"] = args.backup_s3
        created, job = plane.create_resource(
            org_id=args.org, project_id=args.project, kind=kind, name=args.name,
            size=args.size, region=args.region, spec=spec, tags=parse_tags(args.tag),
            idempotency_key=args.idempotency_key, actor=args.actor, role=args.role,
        )
        print(json.dumps({"resource": created, "operation": job}, indent=2, sort_keys=True))
        return 0
    except (cp.ControlPlaneError, cloud_placement.CapacityError, cloud_sizes.SizeCatalogueError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        plane.close()


if __name__ == "__main__":
    sys.exit(main())
