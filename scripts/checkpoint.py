#!/usr/bin/env python3
"""Checkpoints before a risky change (upgrade, migration, module removal).

  checkpoint.py create [--label TEXT] [--hours 72] [--namespace NS ...] [--dump-dir DIR]
  checkpoint.py list
  checkpoint.py show ID
  checkpoint.py delete ID
  checkpoint.py rollback ID [--namespace NS ...] [--apply --confirm ID] [--resume-argocd] [--format text|json]

create takes a Longhorn snapshot of every Longhorn volume claim (all namespaces,
or the ones named), waits until each is ready, and records the Git revision
Argo CD deploys and every Helm release's revision in the ConfigMap
checkpoint-<ID> in infra. A volume snapshot is crash-consistent, which
PostgreSQL, MongoDB, Kafka and Elasticsearch recover from as after a power cut;
snapshots of different volumes are taken one after another, not at one instant.
Checkpoints expire (72 hours by default, at most 14 days): the checkpoint-expiry
CronJob deletes their snapshots and record. Snapshots live on the volumes' own
replicas and count against the node's disk; they are not backups. --dump-dir
also writes a logical dump of the platform PostgreSQL (pg_dumpall, gzip, mode
0600) there first, so one database can be restored without reverting a volume;
the dump is not expired with the checkpoint. Restoring is described in
docs/operations.md#checkpoints.
"""
import argparse
from datetime import datetime, timedelta, timezone
import getpass
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

CLASS = "longhorn-snapshot"
LABEL = "swirl-cloud.io/checkpoint"
EXPIRES = "swirl-cloud.io/checkpoint-expires-at"
MAX_HOURS = 14 * 24
REQUEST_TIMEOUT = "--request-timeout=60s"
# The key of the ConfigMap that records a checkpoint.
RECORD_FILE = "checkpoint.json"
CHECKPOINT_ID_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?\Z")


def validate_checkpoint_id(checkpoint):
    if not isinstance(checkpoint, str) or not CHECKPOINT_ID_RE.fullmatch(checkpoint):
        raise SystemExit(f"Invalid checkpoint id: {checkpoint!r}")
    return checkpoint


def run(*command, stdin=None, check=True):
    kw = {"capture_output": True, "text": True, "timeout": 300}
    if stdin is not None:
        kw["input"] = stdin
    else:
        kw["stdin"] = subprocess.DEVNULL
    result = subprocess.run(command, **kw)
    if check and result.returncode:
        raise SystemExit((result.stderr.strip() or result.stdout.strip() or "command failed").splitlines()[-1])
    return result


def kubectl_json(*args):
    return json.loads(run("kubectl", REQUEST_TIMEOUT, *args, "-o", "json").stdout)


def snapshot_name(checkpoint, claim):
    """A DNS label of at most 63 characters, unique per checkpoint and claim."""
    name = f"{checkpoint}-{claim}"
    if len(name) <= 63:
        return name
    return f"{name[:54]}-{hashlib.sha256(name.encode()).hexdigest()[:8]}"


def longhorn_claims(claims, namespaces):
    selected = []
    for claim in claims:
        meta, spec = claim["metadata"], claim.get("spec", {})
        if namespaces and meta["namespace"] not in namespaces:
            continue
        if not (spec.get("storageClassName") or "").startswith("longhorn") or claim.get("status", {}).get("phase") != "Bound":
            continue
        selected.append({"namespace": meta["namespace"], "claim": meta["name"], "storageClass": spec["storageClassName"],
                         "size": claim.get("status", {}).get("capacity", {}).get("storage", "")})
    return sorted(selected, key=lambda item: (item["namespace"], item["claim"]))


def releases():
    if not shutil.which("helm"):
        return []
    result = run("helm", "list", "--all-namespaces", "--output", "json", check=False)
    if result.returncode:
        return []
    return [{"name": r["name"], "namespace": r["namespace"], "revision": r["revision"], "chart": r["chart"],
             "app_version": r.get("app_version", "")} for r in json.loads(result.stdout or "[]")]


def argocd():
    result = run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "get", "application", "swirl-cloud", "-o", "json", check=False)
    if result.returncode:
        return {}
    app = json.loads(result.stdout)
    source = app.get("spec", {}).get("source", {})
    return {"revision": app.get("status", {}).get("sync", {}).get("revision", ""), "targetRevision": source.get("targetRevision", ""),
            "repoURL": source.get("repoURL", ""), "parameters": source.get("helm", {}).get("parameters", [])}


def snapshot(checkpoint, item, expires):
    return {"apiVersion": "snapshot.storage.k8s.io/v1", "kind": "VolumeSnapshot",
            "metadata": {"name": snapshot_name(checkpoint, item["claim"]), "namespace": item["namespace"],
                         "labels": {LABEL: checkpoint}, "annotations": {EXPIRES: expires}},
            "spec": {"volumeSnapshotClassName": CLASS, "source": {"persistentVolumeClaimName": item["claim"]}}}


def record(checkpoint, expires, data):
    return {"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": f"checkpoint-{checkpoint}", "namespace": "infra", "labels": {LABEL: checkpoint},
                         "annotations": {EXPIRES: expires}},
            "data": {RECORD_FILE: json.dumps(data, indent=2, sort_keys=True)}}


def wait_ready(items, timeout):
    deadline = time.monotonic() + timeout
    pending = {(item["namespace"], item["snapshot"]) for item in items}
    while pending:
        for namespace, name in sorted(pending):
            status = kubectl_json("-n", namespace, "get", "volumesnapshot", name).get("status", {})
            if status.get("error", {}).get("message"):
                raise SystemExit(f"Snapshot {namespace}/{name} failed: {status['error']['message']}")
            if status.get("readyToUse"):
                pending.discard((namespace, name))
        if pending and time.monotonic() > deadline:
            raise SystemExit("Snapshots not ready in time: " + ", ".join(f"{n}/{s}" for n, s in sorted(pending)))
        if pending:
            time.sleep(3)


def load(checkpoint):
    validate_checkpoint_id(checkpoint)
    result = run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "get", "configmap", f"checkpoint-{checkpoint}", "-o", "json", check=False)
    if result.returncode:
        raise SystemExit(f"No checkpoint {checkpoint} (./install.sh --checkpoint list).")
    return json.loads(json.loads(result.stdout)["data"][RECORD_FILE])


def database_dump(directory, checkpoint):
    """pg_dumpall of the platform PostgreSQL into directory; returns its path and digest."""
    if directory.is_symlink():
        raise SystemExit(f"Refusing to write database dump through symlinked directory: {directory}")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = run("bash", "-c", 'source "$1"; postgres_runtime_target infra', "checkpoint",
                 str(Path(__file__).resolve().parent / "lib/postgres-access.sh")).stdout.strip()
    path = directory / f"{checkpoint}-postgresql.sql.gz"
    digest = hashlib.sha256()
    env = dict(os.environ, KUBECTL_REMOTE_COMMAND_WEBSOCKETS="false")
    tail = b""
    with tempfile.TemporaryFile() as stderr_file:
        process = subprocess.Popen(
            ["kubectl", "-n", "infra", "exec", target, "-c", "postgres", "--", "sh", "-c",
             'exec pg_dumpall -U "${POSTGRES_USER:-postgres}" --clean --if-exists'],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=stderr_file, env=env)
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(descriptor, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb") as out:
                for chunk in iter(lambda: process.stdout.read(1 << 20), b""):
                    out.write(chunk)
                    tail = (tail + chunk)[-512:]
        except BaseException:
            process.kill()
            process.wait()
            path.unlink(missing_ok=True)
            raise
        finally:
            if process.stdout:
                process.stdout.close()
        if process.wait() != 0:
            path.unlink(missing_ok=True)
            stderr_file.seek(0)
            raise SystemExit("pg_dumpall failed: " + stderr_file.read().decode(errors="replace").strip()[-300:])
        if not any(line.startswith(b"-- PostgreSQL database cluster dump complete") for line in tail.splitlines()):
            path.unlink(missing_ok=True)
            raise SystemExit("pg_dumpall did not finish; the truncated dump was discarded.")
    with path.open("rb") as written:
        for block in iter(lambda: written.read(1 << 20), b""):
            digest.update(block)
    return {"path": str(path), "sha256": digest.hexdigest()}


def create(args, now):
    if not 1 <= args.hours <= MAX_HOURS:
        raise SystemExit(f"--hours must be between 1 and {MAX_HOURS}")
    if not 30 <= args.timeout <= 7200:
        raise SystemExit("--timeout must be between 30 and 7200 seconds")
    kubectl_json("get", "volumesnapshotclass", CLASS)
    checkpoint = now.strftime("cp-%Y%m%d-%H%M%S")
    expires = (now + timedelta(hours=args.hours)).isoformat()
    items = longhorn_claims(kubectl_json("get", "pvc", "--all-namespaces")["items"], set(args.namespace or []))
    if not items:
        raise SystemExit("No bound Longhorn volume claims to snapshot.")
    data = {"id": checkpoint, "label": args.label, "created": now.isoformat(), "expires": expires,
            "operator": f"{getpass.getuser()}@{socket.gethostname()}", "argocd": argocd(), "helm": releases(), "snapshots": []}
    for item in items:
        item["snapshot"] = snapshot_name(checkpoint, item["claim"])
        data["snapshots"].append(item)
    if args.dump_dir:
        print("Dumping the platform PostgreSQL...")
        data["database_dump"] = database_dump(Path(args.dump_dir), checkpoint)
    # The record first, so the expiry job also finds snapshots of a checkpoint that failed halfway.
    run("kubectl", "apply", "-f", "-", stdin=json.dumps(record(checkpoint, expires, data)))
    print(f"Checkpoint {checkpoint}: snapshotting {len(items)} volume(s)...")
    for item in items:
        run("kubectl", "apply", "-f", "-", stdin=json.dumps(snapshot(checkpoint, item, expires)))
    wait_ready(data["snapshots"], args.timeout)
    print(f"Checkpoint {checkpoint} is ready; it expires at {expires[:16].replace('T', ' ')} UTC.")
    if data.get("database_dump"):
        print(f"Database dump: {data['database_dump']['path']} (delete it when the change is accepted)")
    if data["argocd"].get("revision"):
        print(f"Deployed revision: {data['argocd']['revision']}")


def delete(checkpoint):
    validate_checkpoint_id(checkpoint)
    for namespace in {item["namespace"] for item in load(checkpoint)["snapshots"]}:
        run("kubectl", "-n", namespace, "delete", "volumesnapshot", "-l", f"{LABEL}={checkpoint}", "--ignore-not-found")
    run("kubectl", "-n", "infra", "delete", "configmap", f"checkpoint-{checkpoint}", "--ignore-not-found")
    print(f"Deleted checkpoint {checkpoint}.")


def rollback_clone_name(checkpoint, claim):
    """A temporary PVC name <= 63 chars, distinct from the live claim."""
    digest = hashlib.sha256(f"{checkpoint}/{claim}".encode()).hexdigest()[:8]
    prefix = claim[:48].rstrip("-") or "vol"
    return f"{prefix}-rb-{digest}"


def referencing_workloads(namespace, claim_name):
    """Return list of (kind, name, replicas) for Deployments/StatefulSets mounting claim_name."""
    refs = []
    for kind in ("deployments", "statefulsets"):
        res = run("kubectl", REQUEST_TIMEOUT, "-n", namespace, "get", kind, "-o", "json", check=False)
        if res.returncode:
            continue
        for obj in json.loads(res.stdout).get("items", []):
            wname = obj["metadata"]["name"]
            vols = obj.get("spec", {}).get("template", {}).get("spec", {}).get("volumes") or []
            vcts = obj.get("spec", {}).get("volumeClaimTemplates") or []
            uses_pvc = any((v.get("persistentVolumeClaim") or {}).get("claimName") == claim_name for v in vols)
            uses_vct = any(
                re.fullmatch(rf"{re.escape(vct_name)}-{re.escape(wname)}-[0-9]+", claim_name) is not None
                for t in vcts
                for vct_name in [(t.get("metadata") or {}).get("name", "")]
                if vct_name
            )
            if uses_pvc or uses_vct:
                replicas = int((obj.get("spec") or {}).get("replicas", 1))
                refs.append((kind, wname, replicas))
    return refs


def affected_argocd_apps(namespaces):
    """Return Argo CD Applications targeting any namespace in namespaces (including swirl-cloud for infra/corp)."""
    res = run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "get", "applications.argoproj.io", "-o", "json", check=False)
    if res.returncode:
        return []
    found = []
    for app in json.loads(res.stdout).get("items", []):
        name = app["metadata"]["name"]
        dest = (app.get("spec") or {}).get("destination", {}).get("namespace", "")
        automated = ((app.get("spec") or {}).get("syncPolicy") or {}).get("automated")
        if dest in namespaces or (name == "swirl-cloud" and namespaces & {"infra", "corp"}):
            found.append({"name": name, "destination": dest, "automated": automated})
    return sorted(found, key=lambda item: item["name"])


def wait_for(what, predicate, timeout, pause=3):
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise SystemExit(f"{what} did not finish within {timeout} s")
        time.sleep(pause)


def plan_rollback(checkpoint, namespaces=None):
    """Verify checkpoint snapshots and live claims, returning a structured rollback plan."""
    data = load(checkpoint)
    selected = [s for s in data.get("snapshots", []) if not namespaces or s["namespace"] in namespaces]
    if not selected:
        raise SystemExit(f"Checkpoint {checkpoint} has no snapshots in the selected namespace(s).")

    volumes = []
    workloads = {}
    target_namespaces = set()
    for item in selected:
        ns, claim_name, snap_name = item["namespace"], item["claim"], item["snapshot"]
        snap_res = run("kubectl", REQUEST_TIMEOUT, "-n", ns, "get", "volumesnapshot", snap_name, "-o", "json", check=False)
        if snap_res.returncode:
            raise SystemExit(f"Snapshot {ns}/{snap_name} is missing (checkpoint may have expired).")
        snap_status = json.loads(snap_res.stdout).get("status", {})
        if not snap_status.get("readyToUse"):
            raise SystemExit(f"Snapshot {ns}/{snap_name} is not readyToUse.")
        pvc_res = run("kubectl", REQUEST_TIMEOUT, "-n", ns, "get", "pvc", claim_name, "-o", "json", check=False)
        if pvc_res.returncode:
            raise SystemExit(f"Live PVC {ns}/{claim_name} no longer exists.")
        pvc = json.loads(pvc_res.stdout)
        old_pv = (pvc.get("spec") or {}).get("volumeName")
        if not old_pv:
            raise SystemExit(f"Live PVC {ns}/{claim_name} is not bound.")
        target_namespaces.add(ns)
        volumes.append({
            "namespace": ns,
            "claim": claim_name,
            "snapshot": snap_name,
            "cloneClaim": rollback_clone_name(checkpoint, claim_name),
            "oldVolume": old_pv,
            "storageClass": (pvc.get("spec") or {}).get("storageClassName"),
            "accessModes": (pvc.get("spec") or {}).get("accessModes") or ["ReadWriteOnce"],
            "storage": (pvc.get("status") or {}).get("capacity", {}).get("storage")
            or (pvc.get("spec") or {}).get("resources", {}).get("requests", {}).get("storage", ""),
            "labels": {k: v for k, v in ((pvc.get("metadata") or {}).get("labels") or {}).items() if k != LABEL},
        })
        for kind, wname, replicas in referencing_workloads(ns, claim_name):
            workloads[(ns, kind, wname)] = replicas

    apps = affected_argocd_apps(target_namespaces)
    return {
        "checkpoint": checkpoint,
        "label": data.get("label", ""),
        "argocd": data.get("argocd", {}),
        "helm": data.get("helm", []),
        "argocdApps": apps,
        "volumes": volumes,
        "workloads": [
            {"namespace": ns, "kind": kind, "name": wname, "replicas": replicas}
            for (ns, kind, wname), replicas in sorted(workloads.items())
        ],
        "applied": False,
    }


def execute_rollback(plan, timeout=900, resume_argocd=False):
    """Clone every checkpoint snapshot first, then pause Argo CD, scale down, swap PVs (Retain), and scale up."""
    # Phase 1: pre-clone every VolumeSnapshot BEFORE pausing Argo CD or stopping live pods.
    cloned = []
    for vol in plan["volumes"]:
        ns, clone_name = vol["namespace"], vol["cloneClaim"]
        existing = run("kubectl", REQUEST_TIMEOUT, "-n", ns, "get", "pvc", clone_name, "-o", "json", check=False)
        if existing.returncode == 0:
            raise SystemExit(f"Temporary rollback PVC {ns}/{clone_name} already exists; remove it first.")
        clone_pvc = {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": clone_name, "namespace": ns, "labels": {LABEL: plan["checkpoint"]}},
            "spec": {
                "storageClassName": vol["storageClass"],
                "accessModes": vol["accessModes"],
                "resources": {"requests": {"storage": vol["storage"]}},
                "dataSource": {
                    "apiGroup": "snapshot.storage.k8s.io",
                    "kind": "VolumeSnapshot",
                    "name": vol["snapshot"],
                },
            },
        }
        run("kubectl", REQUEST_TIMEOUT, "apply", "-f", "-", stdin=json.dumps(clone_pvc))
        cloned.append(vol)

    for vol in cloned:
        ns, clone_name = vol["namespace"], vol["cloneClaim"]

        def is_bound(n=ns, c=clone_name):
            cur = kubectl_json("-n", n, "get", "pvc", c)
            return cur["spec"].get("volumeName") if cur.get("status", {}).get("phase") == "Bound" else None

        vol["restoredVolume"] = wait_for(f"Clone PVC {ns}/{clone_name}", is_bound, timeout)

    # Phase 2: pause automated Argo CD sync on affected applications.
    paused_apps = []
    for app in plan["argocdApps"]:
        if app.get("automated") is not None:
            run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "patch", "application", app["name"],
                "--type=json", "-p", '[{"op":"remove","path":"/spec/syncPolicy/automated"}]')
            paused_apps.append(app)

    # Phase 3: scale down referencing workloads.
    scaled = [w for w in plan["workloads"] if w["replicas"] > 0]
    for w in scaled:
        run("kubectl", REQUEST_TIMEOUT, "-n", w["namespace"], "scale", w["kind"], w["name"], "--replicas=0")

    try:
        # Wait until pods mounting any target PVC have terminated so volumes detach cleanly.
        target_claims = {(v["namespace"], v["claim"]) for v in plan["volumes"]}
        for ns in sorted({v["namespace"] for v in plan["volumes"]}):
            claims_in_ns = {c for n, c in target_claims if n == ns}

            def pods_stopped(n=ns, claims=claims_in_ns):
                pods = kubectl_json("-n", n, "get", "pods").get("items", [])
                for pod in pods:
                    for pv in (pod.get("spec") or {}).get("volumes") or []:
                        if (pv.get("persistentVolumeClaim") or {}).get("claimName") in claims:
                            return False
                return True

            wait_for(f"Pods in {ns} mounting target claims to stop", pods_stopped, timeout)

        # Phase 4: protect both old and restored PVs with Retain, then rebind live PVC to restored PV.
        for vol in plan["volumes"]:
            ns, claim_name = vol["namespace"], vol["claim"]
            old_pv, new_pv = vol["oldVolume"], vol["restoredVolume"]
            for pv_name in (old_pv, new_pv):
                run("kubectl", REQUEST_TIMEOUT, "patch", "pv", pv_name, "--type=merge",
                    "-p", '{"spec":{"persistentVolumeReclaimPolicy":"Retain"}}')
            run("kubectl", REQUEST_TIMEOUT, "-n", ns, "delete", "pvc", vol["cloneClaim"])
            run("kubectl", REQUEST_TIMEOUT, "-n", ns, "delete", "pvc", claim_name)
            run("kubectl", REQUEST_TIMEOUT, "patch", "pv", new_pv, "--type=merge",
                "-p", '{"spec":{"claimRef":null}}')
            meta = {"name": claim_name, "namespace": ns}
            if vol["labels"]:
                meta["labels"] = vol["labels"]
            rebound = {
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": meta,
                "spec": {
                    "storageClassName": vol["storageClass"],
                    "accessModes": vol["accessModes"],
                    "volumeName": new_pv,
                    "resources": {"requests": {"storage": vol["storage"]}},
                },
            }
            run("kubectl", REQUEST_TIMEOUT, "apply", "-f", "-", stdin=json.dumps(rebound))
    finally:
        # Phase 5: always restore original workload replica counts.
        for w in scaled:
            run("kubectl", REQUEST_TIMEOUT, "-n", w["namespace"], "scale", w["kind"], w["name"],
                f"--replicas={w['replicas']}")

    # Phase 6: resume Argo CD auto-sync only if explicitly requested.
    if resume_argocd:
        for app in paused_apps:
            patch = json.dumps({"spec": {"syncPolicy": {"automated": app["automated"]}}})
            run("kubectl", REQUEST_TIMEOUT, "-n", "infra", "patch", "application", app["name"],
                "--type=merge", "-p", patch)

    plan["applied"] = True
    plan["pausedArgocdApps"] = [a["name"] for a in paused_apps]
    plan["resumedArgocd"] = resume_argocd
    return plan


def rollback(args):
    validate_checkpoint_id(args.id)
    if args.apply and args.confirm != args.id:
        raise SystemExit(f"--apply requires --confirm {args.id} to prevent accidental live rollbacks.")
    if not 30 <= args.timeout <= 7200:
        raise SystemExit("--timeout must be between 30 and 7200 seconds")
    plan = plan_rollback(args.id, set(args.namespace or []))
    if args.apply:
        plan = execute_rollback(plan, timeout=args.timeout, resume_argocd=args.resume_argocd)
    if args.format == "json":
        print(json.dumps(plan, indent=2, sort_keys=True))
        return
    mode = "Rolled back" if plan["applied"] else "Dry-run rollback plan for"
    print(f"{mode} checkpoint {plan['checkpoint']} ({len(plan['volumes'])} volume(s), {len(plan['workloads'])} workload(s)).")
    for vol in plan["volumes"]:
        suffix = f" -> PV {vol['restoredVolume']}" if vol.get("restoredVolume") else ""
        print(f"  volume    {vol['namespace']}/{vol['claim']} <- snapshot {vol['snapshot']} (old PV {vol['oldVolume']} kept Retain){suffix}")
    for w in plan["workloads"]:
        print(f"  workload  {w['namespace']}/{w['kind']}/{w['name']} (replicas={w['replicas']})")
    for app in plan["argocdApps"]:
        state = "automated sync" if app.get("automated") is not None else "manual sync"
        print(f"  argocd    {app['name']} ({state})")
    if plan["argocd"].get("revision"):
        print(f"Recorded Git revision: {plan['argocd']['revision']}")
    if not plan["applied"]:
        print(f"Re-run with --apply --confirm {plan['checkpoint']} to execute this rollback.")
    elif not plan.get("resumedArgocd") and plan.get("pausedArgocdApps"):
        print("Argo CD automated sync remains paused on: " + ", ".join(plan["pausedArgocdApps"])
              + " (revert Git first, then re-enable automated sync).")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("create")
    make.add_argument("--label", default="", help="what the checkpoint is for, such as the change's ticket")
    make.add_argument("--hours", type=int, default=72, help="how long to keep it (default 72, at most 336)")
    make.add_argument("--namespace", action="append", help="only claims in this namespace (repeatable)")
    make.add_argument("--timeout", type=int, default=900, help="seconds to wait for the snapshots")
    make.add_argument("--dump-dir", help="also write a pg_dumpall of the platform PostgreSQL here, first")
    commands.add_parser("list")
    show = commands.add_parser("show")
    show.add_argument("id")
    remove = commands.add_parser("delete")
    remove.add_argument("id")
    rb = commands.add_parser("rollback", help="plan or execute a volume rollback to a checkpoint")
    rb.add_argument("id")
    rb.add_argument("--namespace", action="append", help="only roll back claims in this namespace (repeatable)")
    rb.add_argument("--apply", action="store_true", help="execute the rollback (requires --confirm ID)")
    rb.add_argument("--confirm", default="", help="checkpoint ID verbatim to confirm --apply")
    rb.add_argument("--resume-argocd", action="store_true", help="re-enable paused Argo CD auto-sync after scaling back up")
    rb.add_argument("--timeout", type=int, default=900, help="seconds to wait for clones and pod shutdown")
    rb.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    if args.command == "create":
        create(args, now)
    elif args.command == "show":
        print(json.dumps(load(args.id), indent=2, sort_keys=True))
    elif args.command == "delete":
        delete(args.id)
    elif args.command == "rollback":
        rollback(args)
    else:
        maps = kubectl_json("-n", "infra", "get", "configmap", "-l", LABEL)["items"]
        if not maps:
            print("No checkpoints.")
        for item in sorted(maps, key=lambda m: m["metadata"]["name"]):
            data = json.loads(item["data"][RECORD_FILE])
            print(f"{data['id']}  expires {data['expires'][:16].replace('T', ' ')}  {len(data['snapshots'])} volume(s)  "
                  f"{data['argocd'].get('revision', '')[:12]}  {data['label']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
