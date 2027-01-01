"""Multi-server budget for a sizing profile (TODO §26): can the platform still be
scheduled, and its volumes still hold every copy, after the largest server fails?

Requests are what the scheduler counts, so the budget is in requests, not limits:
- the platform's Deployments and StatefulSets as rendered in DIR with the profile:
  its containers' requests merged as templates/_sizing.tpl does, times the rendered
  replicas or the live pod count when HA runs more;
- every other running or pending pod with an owner (Helm releases, applications)
  at its live requests. DaemonSet pods are left out of the need and taken off each
  node's allocatable instead, since they run per node. Bare pods (CI jobs) and Jobs
  are transient and not counted: keep room for the runner's concurrent jobs.
- storage: each Longhorn volume's size, or the profile's larger claim size, times
  its copies, plus rendered claims not created yet, against Longhorn's schedulable
  disk space.

A single server has no host to fail over to: the same requests must stay within
SINGLE_SERVER_LIMIT of its allocatable (after DaemonSets), the rest left for rollouts
and CI jobs, and its Longhorn copies within its schedulable disk space. Before K3s
runs (a fresh host), only what is rendered can be counted: the platform's workloads
against the host's cores and memory less the kubelet's reservations
(scripts/configure-k3s-kubelet-memory.sh), and its claims against the filesystem
Longhorn will use less Longhorn's default-disk reserve; the Helm releases the
installer adds, K3s's own pods, DaemonSets and applications are not.
"""
from pathlib import Path
import re

import yaml

CPU = re.compile(r"^([0-9.]+)(m)?\Z")
WORKLOADS = ("Deployment", "StatefulSet")
GIB = 2 ** 30
MIB = 2 ** 20
# One server: requests above this share of its allocatable are refused (the
# ClusterCapacityRequestsHigh threshold), above the target noted (capacity guide).
SINGLE_SERVER_LIMIT = 0.9
SINGLE_SERVER_TARGET = 0.7
# What scripts/configure-k3s-kubelet-memory.sh keeps from pods besides K3s's scaled
# share: the system's default reservation and the hard eviction threshold.
SYSTEM_RESERVED_DEFAULT = "1Gi"
EVICTION_HARD = 500 * MIB
# Longhorn's storage-reserved-percentage-for-default-disk, which the platform keeps.
LONGHORN_DEFAULT_DISK_RESERVE = 0.30


def cpu(value):
    """Cores, from a Kubernetes CPU quantity."""
    match = CPU.match(str(value))
    if not match:
        raise ValueError(f"Unreadable CPU quantity {value!r}")
    return float(match[1]) / (1000 if match[2] else 1)


def requests_of(resources, quantity):
    requests = (resources or {}).get("requests") or {}
    return {"cpu": cpu(requests["cpu"]) if "cpu" in requests else 0.0,
            "memory": quantity(requests["memory"]) if "memory" in requests else 0.0}


def merged(resources, override):
    result = {key: dict(value) for key, value in (resources or {}).items()}
    for key, value in (override or {}).items():
        result.setdefault(key, {}).update(value)
    return result


def workload_requests(spec, override, quantity):
    """Total requests per replica of a workload's containers, with the profile's overrides merged."""
    total = {"cpu": 0.0, "memory": 0.0}
    for container in ((spec.get("template") or {}).get("spec") or {}).get("containers") or []:
        resources = merged(container.get("resources"), (override.get(container.get("name")) or {}).get("resources"))
        for key, value in requests_of(resources, quantity).items():
            total[key] += value
    return total


def document_workloads(documents, entries, quantity):
    """((namespace, kind, name), (replicas, total requests per replica)) of the documents' workloads."""
    for document in documents:
        if not isinstance(document, dict) or document.get("kind") not in WORKLOADS:
            continue
        meta = document.get("metadata") or {}
        spec = document.get("spec") or {}
        override = (entries.get(f"{document['kind']}/{meta.get('name')}") or {}).get("containers") or {}
        total = workload_requests(spec, override, quantity)
        replicas = spec.get("replicas", 1)
        if isinstance(replicas, int):
            yield (meta.get("namespace", "infra"), document["kind"], meta.get("name")), (replicas, total)


def rendered_workloads(root, manifests, quantity, apps_enabled=True):
    """{(namespace, kind, name): (replicas, total requests per replica)} of DIR's platform;
    corp/ renders only with the company applications (appsEnabled)."""
    found = {}
    for path in (Path(root) / "k8s").rglob("*.yaml"):
        relative = path.relative_to(Path(root) / "k8s").as_posix()
        if relative.startswith("corp/") and not apps_enabled:
            continue
        entries = manifests.get(relative, {})
        try:
            documents = list(yaml.safe_load_all(path.read_text()))
        except yaml.YAMLError:
            continue
        found.update(document_workloads(documents, entries, quantity))
    return found


def owner(pod, replica_sets):
    """(namespace, kind, name) of the pod's workload, or None for bare pods and Jobs."""
    references = pod["metadata"].get("ownerReferences") or []
    if not references:
        return None
    reference = next((r for r in references if r.get("controller")), references[0])
    namespace = pod["metadata"].get("namespace", "default")
    if reference["kind"] == "ReplicaSet":
        deployment = replica_sets.get((namespace, reference["name"]))
        return (namespace, "Deployment", deployment) if deployment else (namespace, "ReplicaSet", reference["name"])
    if reference["kind"] == "Job":
        return None
    return namespace, reference["kind"], reference["name"]


def pod_requests(pod, quantity):
    total = {"cpu": 0.0, "memory": 0.0}
    for container in pod.get("spec", {}).get("containers") or []:
        for key, value in requests_of(container.get("resources"), quantity).items():
            total[key] += value
    return total


def schedulable(node):
    taints = node.get("spec", {}).get("taints") or []
    return not node.get("spec", {}).get("unschedulable") and not any(t.get("effect") in ("NoSchedule", "NoExecute") for t in taints)


def take_daemon_set_pod(hosts, pod, requests):
    """DaemonSet pods run per node: their requests come off their node's allocatable."""
    host = hosts.get(pod.get("spec", {}).get("nodeName"))
    if host:
        for key in host:
            host[key] -= requests[key]


def _account_live_pods(workloads, hosts, pods, replica_sets, quantity, need):
    live = {}
    for pod in pods:
        if pod.get("status", {}).get("phase") not in ("Running", "Pending"):
            continue
        workload = owner(pod, replica_sets)
        if workload is None:
            continue
        if workload in workloads:
            live[workload] = live.get(workload, 0) + 1
            continue
        requests = pod_requests(pod, quantity)
        if workload[1] == "DaemonSet":
            take_daemon_set_pod(hosts, pod, requests)
            continue
        for key in need:
            need[key] += requests[key]
    return live


def compute_budget(workloads, nodes, pods, replica_sets, quantity):
    """{"need": {...}, "nodes": {node: usable}, "after_loss": {...}, "lost": node} in cores and bytes."""
    hosts = {n["metadata"]["name"]: {"cpu": cpu(n["status"]["allocatable"]["cpu"]),
                                     "memory": quantity(n["status"]["allocatable"]["memory"])}
             for n in nodes if schedulable(n)}
    need = {"cpu": 0.0, "memory": 0.0}
    live = _account_live_pods(workloads, hosts, pods, replica_sets, quantity, need)
    # The rendered replicas, or more where a profile or HA scaled the workload live.
    for workload, (replicas, requests) in workloads.items():
        for key in need:
            need[key] += max(replicas, live.get(workload, 0)) * requests[key]
    lost = max(hosts, key=lambda name: (hosts[name]["memory"], hosts[name]["cpu"])) if hosts else None
    after = {key: sum(h[key] for name, h in hosts.items() if name != lost) for key in ("cpu", "memory")}
    return {"need": need, "nodes": hosts, "after_loss": after, "lost": lost}


def schedulable_space(longhorn_nodes):
    """{node: Longhorn's schedulable disk space} of the nodes that accept replicas."""
    space = {}
    for node in longhorn_nodes:
        if not node["spec"].get("allowScheduling", True):
            continue
        disks = node["spec"].get("disks") or {}
        statuses = (node.get("status") or {}).get("diskStatus") or {}
        space[node["metadata"]["name"]] = sum(
            float(statuses.get(name, {}).get("storageMaximum", 0)) - float(disk.get("storageReserved", 0))
            for name, disk in disks.items() if disk.get("allowScheduling", True))
    return space


def storage_need(volumes, claims, quantity):
    """(bytes, default copies): each Longhorn volume's size, or its claim's larger rendered
    size, times its copies, plus the rendered claims no volume holds yet."""
    def size(value):
        return float(value) if str(value).isdigit() else quantity(value)
    copies_default = max([v["spec"].get("numberOfReplicas", 1) for v in volumes] or [1])
    need = 0.0
    seen = set()
    for volume in volumes:
        if volume["metadata"].get("deletionTimestamp"):
            continue
        status = (volume.get("status") or {}).get("kubernetesStatus") or {}
        claim = f"{status.get('namespace')}/{status.get('pvcName')}" if status.get("pvcName") else None
        seen.add(claim)
        bytes_ = max(size(volume["spec"]["size"]), quantity(claims[claim]) if claim in claims else 0)
        need += bytes_ * volume["spec"].get("numberOfReplicas", 1)
    need += sum(quantity(value) * copies_default for name, value in claims.items() if name not in seen)
    return need, copies_default


def storage_budget(volumes, longhorn_nodes, claims, quantity):
    """Longhorn copies needed against schedulable disk space after losing the largest storage host."""
    need, copies_default = storage_need(volumes, claims, quantity)
    space = schedulable_space(longhorn_nodes)
    lost = max(space, key=space.get) if space else None
    return {"need": need, "after_loss": sum(v for name, v in space.items() if name != lost), "lost": lost,
            "hosts": len(space), "copies": copies_default}


def on_longhorn(spec):
    """Whether Longhorn holds a claim: a longhorn* class, or none (the default)."""
    return (spec.get("storageClassName") or "longhorn").startswith("longhorn")


def _collect_manifest_claims(document, templates, elsewhere):
    if not isinstance(document, dict):
        return
    meta, spec = document.get("metadata") or {}, document.get("spec") or {}
    namespace = meta.get("namespace", "infra")
    if document.get("kind") == "PersistentVolumeClaim" and not on_longhorn(spec):
        elsewhere.add(f"{meta.get('namespace', 'default')}/{meta.get('name')}")
    if document.get("kind") != "StatefulSet" or not isinstance(spec.get("replicas", 1), int):
        return
    for template in spec.get("volumeClaimTemplates") or []:
        storage = ((template.get("spec") or {}).get("resources") or {}).get("requests", {}).get("storage")
        if storage and on_longhorn(template.get("spec") or {}):
            for ordinal in range(spec.get("replicas", 1)):
                templates[f"{namespace}/{template['metadata']['name']}-{meta.get('name')}-{ordinal}"] = storage


def rendered_claim_details(root, apps_enabled=True):
    """({namespace/name: storage} of the StatefulSets' volume claim templates on Longhorn,
    one per replica, {namespace/name} of claims Longhorn does not hold), from DIR."""
    templates, elsewhere = {}, set()
    for path in (Path(root) / "k8s").rglob("*.yaml"):
        if path.relative_to(Path(root) / "k8s").as_posix().startswith("corp/") and not apps_enabled:
            continue
        try:
            documents = list(yaml.safe_load_all(path.read_text()))
        except yaml.YAMLError:
            continue
        for document in documents:
            _collect_manifest_claims(document, templates, elsewhere)
    return templates, elsewhere


def kube_reserved_bytes(total):
    """K3s's memory reservation, scaled as scripts/configure-k3s-kubelet-memory.sh's
    kube_reserved_mib does: 25 % of the first 4 GiB, 20 % of the next 4, 10 % of the
    next 8, 6 % up to 128 GiB and 2 % above, in whole MiB."""
    left, reserved = int(total // MIB), 0
    for size, rate in ((4096, 25), (4096, 20), (8192, 10), (114688, 6), (0, 2)):
        size = left if size == 0 or size > left else size
        reserved += size * rate // 100
        left -= size
    return reserved * MIB


def host_allocatable(cpus, memory, quantity, kube_reserved="", system_reserved=""):
    """{"cpu", "memory"} the kubelet will offer pods on a host of CPUS cores and MEMORY
    bytes (MemTotal): K3s reserves no CPU; memory loses K3s's share (KUBE_RESERVED_MEMORY
    or scaled), the system's (SYSTEM_RESERVED_MEMORY or 1Gi) and the hard eviction threshold."""
    reserved = (quantity(kube_reserved) if kube_reserved else kube_reserved_bytes(memory)) + \
        quantity(system_reserved or SYSTEM_RESERVED_DEFAULT) + EVICTION_HARD
    return {"cpu": float(cpus), "memory": max(memory - reserved, 0.0)}


def percent(share):
    return f"{share * 100:.0f} %"


def fit(need, offer, where):
    """(lines, problems) of requests NEED against what one server offers."""
    share = {key: need[key] / offer[key] if offer[key] else float("inf") for key in need}
    lines = [f"{where}: requests need {need['cpu']:.1f} CPU and {need['memory'] / GIB:.1f} GiB of the "
             f"{offer['cpu']:.1f} CPU and {offer['memory'] / GIB:.1f} GiB it offers pods "
             f"({percent(share['cpu'])} and {percent(share['memory'])})."]
    problems = []
    for key, label, unit, suffix in (("cpu", "CPU", 1, " CPU"), ("memory", "Memory", GIB, " GiB")):
        if share[key] > SINGLE_SERVER_LIMIT:
            problems.append(f"{label} requests ({need[key] / unit:.1f}{suffix}) exceed {percent(SINGLE_SERVER_LIMIT)} of what "
                            f"the server offers pods ({offer[key] / unit:.1f}{suffix}); the rest is kept for rollouts and CI jobs")
        elif share[key] > SINGLE_SERVER_TARGET:
            lines.append(f"Note: {label} requests are above the {percent(SINGLE_SERVER_TARGET)} target; little is left for "
                         "rollouts, CI jobs and applications.")
    return lines, problems


def disk_fit(need, space, where, copies):
    lines = [f"{where}: Longhorn copies need {need / GIB:.0f} GiB ({copies} {'copy' if copies == 1 else 'copies'} per volume)"
             f" of {space / GIB:.0f} GiB of schedulable disk space."]
    problems = [] if need <= space else [
        f"Longhorn copies ({need / GIB:.0f} GiB) exceed the schedulable disk space ({space / GIB:.0f} GiB)"]
    return lines, problems


def check_fresh_host(workloads, claims, host, disk_size, quantity):
    """(lines, problems) before K3s runs: the rendered workloads against HOST
    (host_allocatable), and the rendered claims, one copy each as on a single server,
    against DISK_SIZE less Longhorn's default-disk reserve."""
    need = {key: sum(replicas * requests[key] for replicas, requests in workloads.values()) for key in ("cpu", "memory")}
    lines, problems = fit(need, host, "This host, before K3s runs")
    space = disk_size * (1 - LONGHORN_DEFAULT_DISK_RESERVE)
    disk_lines, disk_problems = disk_fit(sum(quantity(value) for value in claims.values()), space,
                                         "This host's filesystem for Longhorn", 1)
    lines += disk_lines + ["Not counted until K3s runs: the releases the installer adds with Helm (Argo CD, Vault, "
                           "Traefik, Longhorn, External Secrets, cert-manager, Trivy Operator), K3s's own pods, "
                           "DaemonSets and applications; a rerun counts them."]
    return lines, problems + disk_problems


def check(workloads, nodes, pods, replica_sets, volumes, longhorn_nodes, claims, quantity):
    """(report lines, problems): the failover budget with more than one schedulable
    server, the server's own budget with one."""
    budget = compute_budget(workloads, nodes, pods, replica_sets, quantity)
    if not budget["nodes"]:
        return ["No schedulable server: nothing to check."], []
    if len(budget["nodes"]) == 1:
        return check_single(budget, volumes, longhorn_nodes, claims, quantity)
    gib = GIB
    lines = [f"Without {budget['lost']}: requests need {budget['need']['cpu']:.1f} CPU and {budget['need']['memory'] / gib:.1f} GiB;"
             f" the other servers offer {budget['after_loss']['cpu']:.1f} CPU and {budget['after_loss']['memory'] / gib:.1f} GiB."]
    problems = [f"{label} requests ({budget['need'][key] / unit:.1f}{suffix}) exceed what the servers other than "
                f"{budget['lost']} offer ({budget['after_loss'][key] / unit:.1f}{suffix})"
                for key, label, unit, suffix in (("cpu", "CPU", 1, " CPU"), ("memory", "Memory", gib, " GiB"))
                if budget["need"][key] > budget["after_loss"][key]]
    if longhorn_nodes:
        storage = storage_budget(volumes, longhorn_nodes, claims, quantity)
        lines.append(f"Without {storage['lost']}: Longhorn copies need {storage['need'] / gib:.0f} GiB;"
                     f" the other storage servers offer {storage['after_loss'] / gib:.0f} GiB.")
        if storage["need"] > storage["after_loss"]:
            problems.append(f"Longhorn copies ({storage['need'] / gib:.0f} GiB) exceed the schedulable disk space of the storage "
                            f"servers other than {storage['lost']} ({storage['after_loss'] / gib:.0f} GiB)")
        if storage["hosts"] - 1 < storage["copies"]:
            lines.append(f"Note: volumes keep {storage['copies']} copies on {storage['hosts']} storage servers; after a loss they"
                         " run degraded until the server returns.")
    return lines, problems


def check_single(budget, volumes, longhorn_nodes, claims, quantity):
    """One schedulable server: a host failure stops the platform whatever the profile,
    so the requests must fit the server itself, with room left, and its copies its disk."""
    (name, offer), = budget["nodes"].items()
    lines, problems = fit(budget["need"], offer, f"On {name}")
    if longhorn_nodes:
        need, copies = storage_need(volumes, claims, quantity)
        disk_lines, disk_problems = disk_fit(need, sum(schedulable_space(longhorn_nodes).values()), f"On {name}", copies)
        lines, problems = lines + disk_lines, problems + disk_problems
    lines.append("One schedulable server: a host failure stops the platform, so no failover budget applies.")
    return lines, problems
