#!/usr/bin/env python3
"""Sizing profiles (k8s/files/sizing/<profile>.yaml, TODO §26) outside Helm.

    sizing.py resolve [--explicit NAME]   print the profile: explicit, recorded, else suggested
    sizing.py recorded                    print the profile the root Application records, if any
    sizing.py kubelet-max-pods [--profile NAME]
                                          print the profile's pods per node (empty: K3s's 110);
                                          the profile defaults to SIZING_PROFILE, else the recorded one
    sizing.py check-volumes --root DIR [--profile NAME]
                                          fail if DIR's PVCs, sized by the profile (default
                                          SIZING_PROFILE, else standard), would shrink live ones
    sizing.py check-capacity --root DIR [--profile NAME] [--apps-enabled true|false]
                             [--planned-servers N] [--allow-undersized-host]
                                          fail if, with more than one server, the profile's
                                          requests or Longhorn copies no longer fit after
                                          the largest server fails; with one, if they do not
                                          fit it with room left, or before K3s runs if the
                                          rendered ones do not fit this host (lib/capacity.py);
                                          --allow-undersized-host only warns for one server
    sizing.py record --root DIR           put DIR's profile on the live root Application

The chart applies profiles in templates/_sizing.tpl; apply_replacements() repeats its
text replacements for helpers that start from the raw manifests (application delivery).
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import yaml

ROOT = Path(__file__).resolve().parents[2]
STANDARD = "standard"
NAME = re.compile(r"[a-z][a-z0-9-]{0,30}\Z")
# A suggestion only; the operator's choice and the recorded profile win.
LARGE_MIN_THREADS = 16
LARGE_MIN_MEMORY_GIB = 96


class SizingError(ValueError):
    pass


def available(root=ROOT):
    return [STANDARD] + sorted(path.stem for path in (root / "k8s/files/sizing").glob("*.yaml"))


def load(profile, root=ROOT):
    """The profile's definition; standard is empty."""
    if profile == STANDARD:
        return {"values": {}, "manifests": {}, "node": {}}
    if not NAME.fullmatch(profile or "") or profile not in available(root):
        raise SizingError(f"Unknown sizing profile {profile!r}; choose one of {', '.join(available(root))}")
    data = yaml.safe_load((root / "k8s/files/sizing" / f"{profile}.yaml").read_text()) or {}
    return {"values": data.get("values") or {}, "manifests": data.get("manifests") or {},
            "node": data.get("node") or {}}


def kubelet_max_pods(profile, root=ROOT):
    """The pods each node's kubelet runs on the profile; None keeps K3s's default (110).
    scripts/configure-k3s-kubelet-memory.sh writes it and checks it against the node's pod range."""
    value = load(profile, root)["node"].get("kubeletMaxPods")
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise SizingError(f"sizing {profile}: node.kubeletMaxPods must be a positive whole number")
    return value


def apply_replacements(text, path, key, profile, root=ROOT):
    """Apply a document's exact-text replacements, as templates/_sizing.tpl does."""
    for edit in load(profile, root)["manifests"].get(path, {}).get(key, {}).get("replace", []):
        if text.count(edit["from"]) != 1:
            raise SizingError(f"sizing {path} {key}: {edit['from']!r} must occur exactly once")
        text = text.replace(edit["from"], edit["to"])
    return text


def kubectl_json(*args):
    try:
        result = subprocess.run(["kubectl", "--request-timeout=10s", *args, "-o", "json"],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode:
        return None
    try:
        return json.loads(result.stdout)
    except ValueError:
        return None


def values_object(application):
    return application.get("spec", {}).get("source", {}).get("helm", {}).get("valuesObject") or {}


def recorded():
    """The profile on the live root Application; None when it cannot be read."""
    application = kubectl_json("-n", "infra", "get", "application", "swirl-cloud")
    if application is None:
        return None
    return values_object(application).get("sizingProfile") or STANDARD


def recording_patch(live, rendered):
    """The merge patch that moves the live root Application's valuesObject to the
    rendered profile, or None when it already records it. The previous profile's
    subchart values are removed; the rendered profile's are set."""
    current = values_object(live).get("sizingProfile") or STANDARD
    wanted = values_object(rendered)
    profile = wanted.get("sizingProfile") or STANDARD
    if profile == current:
        return None
    try:
        patch = dict.fromkeys(load(current)["values"])
    except SizingError:
        patch = {}
    patch["sizingProfile"] = None if profile == STANDARD else profile
    patch.update({key: wanted[key] for key in load(profile)["values"]})
    return {"spec": {"source": {"helm": {"valuesObject": patch}}}}


def record(root):
    """Record the rendered profile on the live root Application before the installer
    applies sized manifests: Argo CD renders the platform from that Application, so
    its self-sync would otherwise put the previous sizes back. A first installation
    has no Application yet and applies the rendered one later."""
    live = kubectl_json("-n", "infra", "get", "application", "swirl-cloud")
    if live is None:
        return None
    path = Path(root) / "k8s/addons/swirl-cloud-application.yaml"
    rendered = next(document for document in yaml.safe_load_all(path.read_text())
                    if isinstance(document, dict) and document.get("kind") == "Application")
    patch = recording_patch(live, rendered)
    if patch is None:
        return None
    result = subprocess.run(["kubectl", "--request-timeout=10s", "-n", "infra", "patch", "application",
                             "swirl-cloud", "--type", "merge", "-p", json.dumps(patch)],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise SizingError(f"Could not record the sizing profile on the root Application: {result.stderr.strip()}")
    return values_object(rendered).get("sizingProfile") or STANDARD


def suggested(threads=None, memory_gib=None):
    threads = os.cpu_count() if threads is None else threads
    if memory_gib is None:
        try:
            kib = next(int(line.split()[1]) for line in Path("/proc/meminfo").read_text().splitlines()
                       if line.startswith("MemTotal:"))
            memory_gib = kib / 1024 / 1024
        except (OSError, StopIteration, ValueError):
            memory_gib = 0
    return "large" if threads >= LARGE_MIN_THREADS and memory_gib >= LARGE_MIN_MEMORY_GIB else STANDARD


def resolve(explicit=""):
    """(profile, reason): the operator's choice, else the recorded one, else a suggestion."""
    if explicit:
        load(explicit)
        return explicit, "chosen"
    current = recorded()
    if current:
        return current, "recorded on the installed platform"
    return suggested(), "suggested from this host's CPU threads and memory"


QUANTITY = re.compile(r"^([0-9.]+)(Ki|Mi|Gi|Ti|Pi|k|M|G|T|P)?\Z")
FACTOR = {None: 1, "k": 10**3, "M": 10**6, "G": 10**9, "T": 10**12, "P": 10**15,
          "Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40, "Pi": 2**50}


def quantity(value):
    match = QUANTITY.match(str(value))
    if not match:
        raise SizingError(f"Unreadable storage quantity {value!r}")
    return float(match[1]) * FACTOR[match[2]]


def shrinking(rendered, live):
    """[(namespace/name, live, rendered)] for PVCs the render would make smaller."""
    return [(name, live[name], size) for name, size in sorted(rendered.items())
            if name in live and quantity(size) < quantity(live[name])]


def rendered_claims(root, profile=STANDARD):
    """{namespace/name: storage} of DIR's PVCs with the profile's sizes, as the chart renders them.
    The installer's rendered directory already holds sized claims (render-platform-ha.py);
    applying the profile again changes nothing there and sizes a plain checkout too."""
    manifests = load(profile, Path(root))["manifests"]
    claims = {}
    for path in (Path(root) / "k8s").rglob("*.yaml"):
        overrides = manifests.get(path.relative_to(Path(root) / "k8s").as_posix(), {})
        try:
            documents = list(yaml.safe_load_all(path.read_text()))
        except yaml.YAMLError:
            continue
        for document in documents:
            if isinstance(document, dict) and document.get("kind") == "PersistentVolumeClaim":
                meta = document.get("metadata", {})
                size = document.get("spec", {}).get("resources", {}).get("requests", {}).get("storage")
                size = overrides.get(f"PersistentVolumeClaim/{meta.get('name')}", {}).get("storage") or size
                if size and meta.get("name"):
                    claims[f"{meta.get('namespace', 'default')}/{meta['name']}"] = size
    return claims


def live_claims():
    claims = kubectl_json("get", "persistentvolumeclaims", "-A")
    if claims is None:
        return {}
    return {f"{item['metadata']['namespace']}/{item['metadata']['name']}":
            item.get("status", {}).get("capacity", {}).get("storage") or item["spec"]["resources"]["requests"]["storage"]
            for item in claims.get("items", [])}


# A K3s server's unit: present once K3s is installed on this host.
K3S_UNIT = Path("/etc/systemd/system/k3s.service")
# Longhorn's default data path, else the directory it will be created in.
LONGHORN_PATHS = (Path("/var/lib/longhorn"), Path("/var/lib"), Path("/"))


def host_memory():
    """MemTotal in bytes, as the kubelet reads the node's memory capacity."""
    try:
        return next(int(line.split()[1]) * 1024 for line in Path("/proc/meminfo").read_text().splitlines()
                    if line.startswith("MemTotal:"))
    except (OSError, StopIteration, ValueError):
        return 0


def filesystem_size(paths=LONGHORN_PATHS):
    """(path, bytes) of the filesystem Longhorn's default disk will be on."""
    path = next(p for p in paths if p.exists())
    stat = os.statvfs(path)
    return path, stat.f_blocks * stat.f_frsize


def capacity_check(root, profile, apps_enabled=True, planned_servers=1):
    """(lines, problems, scope): the one-host-failure budget against the live cluster
    ("failover"), or one server's own ("server"), or the fresh host's before K3s runs."""
    import capacity
    workloads = capacity.rendered_workloads(root, load(profile, Path(root))["manifests"], quantity, apps_enabled)
    templates, elsewhere = capacity.rendered_claim_details(root, apps_enabled)
    claims = {name: size for name, size in rendered_claims(root, profile).items()
              if (apps_enabled or not name.startswith("corp/")) and name not in elsewhere}
    claims.update({name: size for name, size in templates.items() if name not in claims})
    nodes = kubectl_json("get", "nodes")
    if nodes is None:
        if K3S_UNIT.exists():
            return ["The cluster cannot be read yet; the capacity is checked on reruns."], [], "server"
        if planned_servers > 1:
            return [f"{planned_servers} servers planned: the capacity is checked on a rerun once they have joined."], [], "server"
        host = capacity.host_allocatable(os.cpu_count() or 0, host_memory(), quantity,
                                         os.environ.get("KUBE_RESERVED_MEMORY", ""), os.environ.get("SYSTEM_RESERVED_MEMORY", ""))
        path, size = filesystem_size()
        lines, problems = capacity.check_fresh_host(workloads, claims, host, size, quantity)
        return lines + [f"Longhorn's disk measured at {path}."], problems, "server"
    pods = kubectl_json("get", "pods", "-A") or {"items": []}
    replica_sets = {(item["metadata"]["namespace"], item["metadata"]["name"]): reference["name"]
                    for item in (kubectl_json("get", "replicasets", "-A") or {"items": []})["items"]
                    for reference in item["metadata"].get("ownerReferences") or [] if reference.get("kind") == "Deployment"}
    volumes = kubectl_json("-n", "longhorn-system", "get", "volumes.longhorn.io") or {"items": []}
    longhorn_nodes = kubectl_json("-n", "longhorn-system", "get", "nodes.longhorn.io") or {"items": []}
    schedulable = sum(1 for node in nodes["items"] if capacity.schedulable(node))
    if schedulable == 1 and planned_servers > 1:
        return [f"{planned_servers} servers planned and one schedulable: the capacity is checked on a rerun "
                "once they have joined."], [], "server"
    lines, problems = capacity.check(workloads, nodes["items"], pods["items"], replica_sets, volumes["items"],
                                     longhorn_nodes["items"], claims, quantity)
    return lines, problems, "failover" if schedulable > 1 else "server"


def print_kubelet_max_pods(explicit):
    profile = explicit or os.environ.get("SIZING_PROFILE") or recorded()
    if not profile:
        raise SizingError("Cannot read the platform's sizing profile; set SIZING_PROFILE or KUBELET_MAX_PODS.")
    print(kubelet_max_pods(profile) or "")


def report_capacity(root, explicit, apps_enabled, planned_servers=1, allow_undersized=False):
    profile = explicit or os.environ.get("SIZING_PROFILE") or STANDARD
    lines, problems, scope = capacity_check(root, profile, apps_enabled, planned_servers)
    print("\n".join(lines))
    if scope == "failover":
        for problem in problems:
            print(f"After one server fails: {problem}", file=sys.stderr)
        if problems:
            raise SizingError(f"Sizing profile {profile} does not fit after one server fails: choose a smaller "
                              "profile or add capacity (docs/guides/capacity-planning.md#failover-budget).")
        return
    for problem in problems:
        print(f"{'[WARN] ' if allow_undersized else ''}On this server: {problem}", file=sys.stderr)
    if problems and allow_undersized:
        print(f"[WARN] Sizing profile {profile} does not fit this server; continuing (--allow-undersized-host).", file=sys.stderr)
    elif problems:
        raise SizingError(f"Sizing profile {profile} does not fit this server: choose a smaller profile, a larger "
                          "server or fewer applications, or pass --allow-undersized-host to install anyway "
                          "(docs/guides/capacity-planning.md#server-budget).")


def report_volumes(root, explicit):
    profile = explicit or os.environ.get("SIZING_PROFILE") or STANDARD
    problems = shrinking(rendered_claims(root, profile), live_claims())
    for name, live, size in problems:
        print(f"{name} is {live}; the selected profile renders {size}", file=sys.stderr)
    if problems:
        raise SizingError("Volumes only grow: keep the larger sizing profile (SIZING_PROFILE) "
                          "or set these sizes explicitly before changing it.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("resolve").add_argument("--explicit", default="")
    commands.add_parser("recorded")
    commands.add_parser("kubelet-max-pods").add_argument("--profile", default="")
    check_volumes = commands.add_parser("check-volumes")
    check_volumes.add_argument("--root", required=True)
    check_volumes.add_argument("--profile", default="")
    check_capacity = commands.add_parser("check-capacity")
    check_capacity.add_argument("--root", required=True)
    check_capacity.add_argument("--profile", default="")
    check_capacity.add_argument("--apps-enabled", choices=("true", "false"), default="true")
    check_capacity.add_argument("--planned-servers", type=int, default=1)
    check_capacity.add_argument("--allow-undersized-host", action="store_true")
    commands.add_parser("record").add_argument("--root", required=True)
    args = parser.parse_args()
    try:
        if args.command == "resolve":
            profile, reason = resolve(args.explicit)
            print(f"{profile}\t{reason}")
        elif args.command == "recorded":
            print(recorded() or "")
        elif args.command == "kubelet-max-pods":
            print_kubelet_max_pods(args.profile)
        elif args.command == "record":
            print(record(args.root) or "")
        elif args.command == "check-capacity":
            report_capacity(args.root, args.profile, args.apps_enabled == "true", args.planned_servers,
                            args.allow_undersized_host)
        else:
            report_volumes(args.root, args.profile)
    except SizingError as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
