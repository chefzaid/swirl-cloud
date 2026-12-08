#!/usr/bin/env python3
"""Restores one Longhorn volume from its off-node backup, beside the live one.

  ./install.sh --restore --only volume NAMESPACE/CLAIM [--list] [--from TIME] [--timeout SECONDS]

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
import subprocess
import sys
import time

DRIVER = "driver.longhorn.io"
REQUEST_TIMEOUT = "--request-timeout=60s"


def run(*command, stdin=None, check=True):
    result = subprocess.run(command, input=stdin, capture_output=True, text=True, timeout=300)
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("claim", help="NAMESPACE/CLAIM")
    parser.add_argument("--list", action="store_true", help="list the backups and change nothing")
    parser.add_argument("--from", dest="start", help="the backup whose UTC time starts with this, e.g. 20261208T05")
    parser.add_argument("--timeout", type=int, default=3600, help="seconds to wait for the data (default 3600)")
    args = parser.parse_args(argv)
    namespace, _, name = args.claim.partition("/")
    if not namespace or not name:
        raise SystemExit("Name the claim as NAMESPACE/CLAIM.")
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
    print(f"Restored in {time.monotonic() - started:.0f} s. Mount {namespace}/{restored} in a pod to compare or copy, "
          f"then delete it: kubectl delete pvc {restored} -n {namespace}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
