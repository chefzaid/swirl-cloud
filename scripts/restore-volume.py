#!/usr/bin/env python3
"""Restores one Longhorn volume from its off-node backup, beside the live one.

  ./install.sh --restore --only volume NAMESPACE/CLAIM [--list] [--from TIME] [--in-place --confirm NAMESPACE/CLAIM] [--timeout SECONDS]

The newest completed backup of the claim's volume (or the first whose UTC time
starts with --from, such as 20261208T05) comes back as a new claim,
CLAIM-restored-<backup time>, in the same namespace, through a CSI snapshot of
the backup whose deletion policy is Retain, so removing it never removes the
backup. The command waits until Longhorn has restored the data, removes the
snapshot objects and leaves the claim: mount it in a pod to compare or copy
from, then delete it, which frees its space. Nothing of the live claim changes;
to put a volume back in place, scale its workload to zero and point it at the
restored claim (docs/operations.md). --list shows the backups.
"""
import argparse
from datetime import datetime
import json
import re
import subprocess
import sys
import time

DRIVER = "driver.longhorn.io"
REQUEST_TIMEOUT = "--request-timeout=60s"
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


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


def kubectl_json(*args, check=True):
    result = run("kubectl", REQUEST_TIMEOUT, *args, "-o", "json", check=check)
    return json.loads(result.stdout) if result.returncode == 0 else None


def stamp(created):
    """A backup's UTC time as 20261208T050006."""
    return datetime.strptime(created[:19], "%Y-%m-%dT%H:%M:%S").strftime("%Y%m%dT%H%M%S")


def backups(volume):
    """Completed backups of a Longhorn volume, newest first."""
    items = kubectl_json("get", "backups.longhorn.io", "-n", "longhorn-system")["items"]
    found = [item for item in items if item.get("status", {}).get("volumeName") == volume
             and item["status"].get("state") == "Completed" and item["status"].get("backupCreatedAt")]
    return sorted(found, key=lambda item: item["status"]["backupCreatedAt"], reverse=True)


def restored_name(claim, when):
    suffix = f"-restored-{when.lower()}"
    return claim[:63 - len(suffix)].rstrip("-") + suffix


def manifests(namespace, name, volume, backup, claim):
    """The retained snapshot content of the backup, its snapshot and the new claim."""
    content = f"restore-{namespace}-{name}"[:253]
    return [
        {"apiVersion": "snapshot.storage.k8s.io/v1", "kind": "VolumeSnapshotContent",
         "metadata": {"name": content, "labels": {"swirl-cloud.io/restore": name}},
         # Retain: deleting this object must never delete the backup it names.
         "spec": {"deletionPolicy": "Retain", "driver": DRIVER,
                  "source": {"snapshotHandle": f"bak://{volume}/{backup}"},
                  "volumeSnapshotRef": {"name": name, "namespace": namespace}}},
        {"apiVersion": "snapshot.storage.k8s.io/v1", "kind": "VolumeSnapshot",
         "metadata": {"name": name, "namespace": namespace, "labels": {"swirl-cloud.io/restore": name}},
         "spec": {"source": {"volumeSnapshotContentName": content}}},
        {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
         "metadata": {"name": name, "namespace": namespace, "labels": {"swirl-cloud.io/restore": name}},
         "spec": {"storageClassName": claim["spec"].get("storageClassName"),
                  "accessModes": claim["spec"].get("accessModes") or ["ReadWriteOnce"],
                  "resources": {"requests": {"storage": claim["status"]["capacity"]["storage"]}},
                  "dataSource": {"apiGroup": "snapshot.storage.k8s.io", "kind": "VolumeSnapshot", "name": name}}},
    ], content


def wait(what, check, timeout, pause=5):
    deadline = time.monotonic() + timeout
    while True:
        value = check()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise SystemExit(f"{what} did not happen within {timeout} s")
        time.sleep(pause)


def referencing_workloads(namespace, claim_name):
    """Return list of (kind, name, replicas) for Deployments/StatefulSets mounting claim_name."""
    refs = []
    for kind in ("deployments", "statefulsets"):
        items = (kubectl_json("get", kind, "-n", namespace, check=False) or {}).get("items") or []
        for obj in items:
            wname = obj["metadata"]["name"]
            vols = (obj.get("spec", {}).get("template", {}).get("spec", {}).get("volumes") or [])
            vcts = (obj.get("spec", {}).get("volumeClaimTemplates") or [])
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


def swap_volume_in_place(namespace, name, old_volume, restored, restored_volume, claim, timeout=300):
    """Safely swap restored_volume into live PVC `namespace/name`, preserving old_volume as Retain."""
    workloads = referencing_workloads(namespace, name)
    for kind, wname, replicas in workloads:
        if replicas > 0:
            run("kubectl", REQUEST_TIMEOUT, "scale", kind, wname, "-n", namespace, "--replicas=0")
    try:
        def pods_stopped():
            pods = (kubectl_json("get", "pods", "-n", namespace, check=False) or {}).get("items") or []
            return not any(
                (vol.get("persistentVolumeClaim") or {}).get("claimName") == name
                for pod in pods
                for vol in ((pod.get("spec") or {}).get("volumes") or [])
            )

        wait(f"pods releasing {namespace}/{name}", pods_stopped, min(timeout, 300), pause=2)
        # Protect both old and restored PVs so deleting PVCs never deletes underlying volumes.
        for pv_name in (old_volume, restored_volume):
            run("kubectl", REQUEST_TIMEOUT, "patch", "pv", pv_name, "--type=merge",
                "-p", '{"spec":{"persistentVolumeReclaimPolicy":"Retain"}}')
        run("kubectl", REQUEST_TIMEOUT, "delete", "pvc", restored, "-n", namespace)
        run("kubectl", REQUEST_TIMEOUT, "delete", "pvc", name, "-n", namespace)
        run("kubectl", REQUEST_TIMEOUT, "patch", "pv", restored_volume, "--type=merge",
            "-p", '{"spec":{"claimRef":null}}')
        preserved_labels = {
            k: v
            for k, v in ((claim.get("metadata") or {}).get("labels") or {}).items()
            if k != "swirl-cloud.io/restore"
        }
        rebound_meta = {"name": name, "namespace": namespace}
        if preserved_labels:
            rebound_meta["labels"] = preserved_labels
        rebound_pvc = {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": rebound_meta,
            "spec": {
                "storageClassName": claim["spec"].get("storageClassName"),
                "accessModes": claim["spec"].get("accessModes") or ["ReadWriteOnce"],
                "volumeName": restored_volume,
                "resources": {"requests": {"storage": claim["status"]["capacity"]["storage"]}},
            },
        }
        run("kubectl", REQUEST_TIMEOUT, "apply", "-f", "-", stdin=json.dumps(rebound_pvc))
    finally:
        for kind, wname, replicas in workloads:
            if replicas > 0:
                run("kubectl", REQUEST_TIMEOUT, "scale", kind, wname, "-n", namespace, f"--replicas={replicas}")
    return workloads


def _parse_restore_args(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("claim", help="NAMESPACE/CLAIM")
    parser.add_argument("--list", action="store_true", help="list the backups and change nothing")
    parser.add_argument("--from", dest="start", help="the backup whose UTC time starts with this, e.g. 20261208T05")
    parser.add_argument("--in-place", action="store_true", help="swap the restored volume into the live claim (requires --confirm NAMESPACE/CLAIM)")
    parser.add_argument("--confirm", default="", help="type NAMESPACE/CLAIM verbatim to confirm --in-place")
    parser.add_argument("--timeout", type=int, default=3600, help="seconds to wait for the data (default 3600)")
    args = parser.parse_args(argv)
    namespace, _, name = args.claim.partition("/")
    if not namespace or not name or not DNS_LABEL_RE.fullmatch(namespace) or not DNS_LABEL_RE.fullmatch(name):
        raise SystemExit("Name the claim as NAMESPACE/CLAIM using valid lowercase DNS-1123 labels.")
    if args.timeout < 1:
        raise SystemExit("--timeout must be a positive number of seconds.")
    if args.in_place and args.confirm != args.claim:
        raise SystemExit(f"--in-place requires --confirm {args.claim} to prevent accidental live overwrites.")
    return args, namespace, name


def _resolve_claim_and_backups(namespace, name):
    claim = kubectl_json("get", "pvc", name, "-n", namespace, check=False)
    if not claim or not claim["spec"].get("volumeName"):
        raise SystemExit(f"No bound claim {namespace}/{name}.")
    volume = claim["spec"]["volumeName"]
    persistent = kubectl_json("get", "pv", volume)
    if persistent["spec"].get("csi", {}).get("driver") != DRIVER:
        raise SystemExit(f"{namespace}/{name} is not a Longhorn volume; only Longhorn volumes have backups.")
    found = backups(volume)
    if not found:
        raise SystemExit(f"{namespace}/{name} has no completed backup (excluded volumes have none).")
    return claim, volume, found


def main(argv=None):
    args, namespace, name = _parse_restore_args(argv)
    claim, volume, found = _resolve_claim_and_backups(namespace, name)
    if args.list:
        for item in found:
            size = int(item["status"].get("size") or 0) / 2**30
            print(f"{stamp(item['status']['backupCreatedAt'])}  {size:.2f} GiB  {item['metadata']['name']}")
        return 0
    chosen = next((item for item in found if not args.start or stamp(item["status"]["backupCreatedAt"]).startswith(args.start)), None)
    if not chosen:
        raise SystemExit(f"No backup of {namespace}/{name} starts at {args.start}; see --list.")
    when = stamp(chosen["status"]["backupCreatedAt"])
    restored = restored_name(name, when)
    if kubectl_json("get", "pvc", restored, "-n", namespace, check=False):
        raise SystemExit(f"{namespace}/{restored} already exists; delete it first.")
    documents, content = manifests(namespace, restored, chosen["status"]["volumeName"], chosen["metadata"]["name"], claim)
    size = int(chosen["status"].get("size") or 0) / 2**30
    print(f"Restoring {namespace}/{name} from its backup of {when} ({size:.2f} GiB of data) as {namespace}/{restored}...")
    started = time.monotonic()
    run("kubectl", REQUEST_TIMEOUT, "apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": documents}))

    def bound():
        current = kubectl_json("get", "pvc", restored, "-n", namespace)
        return current["spec"].get("volumeName") if current.get("status", {}).get("phase") == "Bound" else None

    restored_volume = wait("The restored claim's binding", bound, args.timeout)

    def restored_data():
        status = (kubectl_json("get", "volumes.longhorn.io", restored_volume, "-n", "longhorn-system", check=False) or {}).get("status", {})
        return status.get("restoreRequired") is False and status.get("state") in ("detached", "attached")

    wait("Longhorn's restore of the data", restored_data, args.timeout)
    # The backup stays: the content's deletion policy is Retain.
    run("kubectl", REQUEST_TIMEOUT, "delete", "volumesnapshot", restored, "-n", namespace, "--ignore-not-found")
    run("kubectl", REQUEST_TIMEOUT, "delete", "volumesnapshotcontent", content, "--ignore-not-found")
    if args.in_place:
        scaled = swap_volume_in_place(namespace, name, volume, restored, restored_volume, claim, timeout=args.timeout)
        print(f"Swapped {namespace}/{name} in place in {time.monotonic() - started:.0f} s "
              f"(new PV {restored_volume}, previous PV {volume} kept with reclaimPolicy=Retain, "
              f"rescaled {len(scaled)} workload(s)).")
        return 0
    print(f"Restored in {time.monotonic() - started:.0f} s. Mount {namespace}/{restored} in a pod to compare or copy, "
          f"then delete it: kubectl delete pvc {restored} -n {namespace}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
