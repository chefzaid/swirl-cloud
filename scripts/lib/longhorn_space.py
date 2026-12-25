"""Disk space Longhorn can use, and the data that fits with a number of copies.

Used by ./install.sh --status (verify-platform.py) and the setup hub's storage
profile choice (install-tui.py). Reads only.
"""
import json
import subprocess

GIB = 2 ** 30
# What each storage profile keeps (scripts/reconcile-cluster-topology.sh).
COPIES = {"capacity": 1, "two-copies": 2, "three-copies": 3}
SURVIVES = {"capacity": "survives no disk or node loss", "two-copies": "survives the loss of one node",
            "three-copies": "survives the loss of two nodes"}


def storage_space(nodes, copies):
    """GiB Longhorn may schedule on its schedulable disks (each disk less its
    reserve), and roughly how much data fits when it keeps this many copies."""
    usable = 0
    for node in nodes:
        spec, status = node.get("spec", {}), node.get("status", {}).get("diskStatus") or {}
        if spec.get("allowScheduling", True) is False:
            continue
        for name, disk in (spec.get("disks") or {}).items():
            if disk.get("allowScheduling", True) is not False and name in status:
                usable += max(int(status[name].get("storageMaximum", 0)) - int(disk.get("storageReserved", 0)), 0)
    gib = usable / GIB
    return round(gib), round(gib / max(copies, 1))


def live_nodes():
    """Longhorn's nodes on the current cluster, or None when it cannot be read
    (no cluster yet, Longhorn not installed, no kubectl)."""
    try:
        result = subprocess.run(["kubectl", "--request-timeout=10s", "-n", "longhorn-system", "get", "nodes.longhorn.io",
                                 "-o", "json"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
        return json.loads(result.stdout)["items"] if result.returncode == 0 else None
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        return None


def profile_notes(nodes):
    """One line per profile for the setup hub: the data that fits, when the disks
    are known, and what the profile survives."""
    notes = {}
    for profile, copies in COPIES.items():
        survives = SURVIVES[profile]
        if nodes:
            usable, data = storage_space(nodes, copies)
            notes[profile] = f"about {data} GiB for data, {survives}" if usable else survives
        else:
            notes[profile] = survives
    return notes
