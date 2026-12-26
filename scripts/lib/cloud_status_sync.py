#!/usr/bin/env python3
"""Live Kubernetes/Cozystack status & node capacity reconciler for Swirl Cloud.

Reads runtime status conditions, IPs, and service endpoints from live Kubernetes
objects managed by KubectlCozystackDriver and synchronizes them back into the
relational control-plane database (resources.actual_state, endpoints_json,
live_conditions_json, last_synced_at), plus keeps the `hosts` capacity table
aligned with real cluster Node allocatable resources (CPU, RAM, disk, GPUs, KVM).
"""

from __future__ import annotations

import json
import math
import re
import sys
import threading

import cloud_control_plane as cp

_QTY_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)(Ki|Mi|Gi|Ti|m|k|M|G|T)?\Z")
_MEM_FACTOR = {
    None: 1 / (1024 * 1024),
    "Ki": 1 / 1024,
    "Mi": 1.0,
    "Gi": 1024.0,
    "Ti": 1024.0 * 1024.0,
    "k": 1e3 / (1024 * 1024),
    "M": 1e6 / (1024 * 1024),
    "G": 1e9 / (1024 * 1024),
    "T": 1e12 / (1024 * 1024),
}


def parse_k8s_cpu(value) -> float:
    text = str(value or "0").strip()
    try:
        raw = float(text[:-1]) / 1000.0 if text.endswith("m") else float(text)
    except ValueError:
        return 0.0
    if not math.isfinite(raw) or raw < 0:
        return 0.0
    return round(raw, 2)


def parse_k8s_mib(value) -> int:
    match = _QTY_RE.fullmatch(str(value or "").strip())
    if not match:
        return 0
    return max(0, int(float(match[1]) * _MEM_FACTOR.get(match[2], 0)))


def _compact_conditions(raw_conditions) -> list[dict]:
    out = []
    for cond in raw_conditions or []:
        if not isinstance(cond, dict):
            continue
        out.append({
            "type": str(cond.get("type") or ""),
            "status": str(cond.get("status") or ""),
            "reason": str(cond.get("reason") or ""),
            "message": str(cond.get("message") or "")[:240],
        })
    return out


def _extract_vm_status(obj: dict, secondary: dict | None = None) -> dict:
    status = obj.get("status") or {}
    printable = str(status.get("printableStatus") or "").strip()
    ready = bool(status.get("ready"))
    vmi_status = (secondary or {}).get("status") or {}
    interfaces = vmi_status.get("interfaces") or []
    ipv4 = ""
    ipv6 = ""
    for iface in interfaces:
        for ip in [iface.get("ipAddress"), *(iface.get("ipAddresses") or [])]:
            if not ip or not isinstance(ip, str):
                continue
            if ":" in ip and not ipv6 and not ip.startswith("fe80:"):
                ipv6 = ip
            elif "." in ip and not ipv4:
                ipv4 = ip
    state_map = {
        "Running": "running",
        "Stopped": "stopped",
        "Paused": "stopped",
        "Terminating": "deleting",
    }
    if printable in state_map:
        actual = state_map[printable]
    elif ready:
        actual = "running"
    elif printable in ("CrashLoopBackOff", "ErrImagePull", "ImagePullBackOff", "DataVolumeError", "Unschedulable"):
        actual = "error"
    else:
        actual = "provisioning"
    endpoints = {
        "printableStatus": printable or actual,
        "nodeName": str(vmi_status.get("nodeName") or ""),
        "privateIpv4": ipv4,
        "publicIpv6": ipv6,
    }
    return {
        "actual_state": actual,
        "endpoints": {k: v for k, v in endpoints.items() if v},
        "live_conditions": _compact_conditions(status.get("conditions")),
    }


def _extract_runner_status(obj: dict) -> dict:
    status = obj.get("status") or {}
    phase = str(status.get("phase") or "").strip()
    phase_map = {
        "Running": "running",
        "Succeeded": "stopped",
        "Failed": "error",
    }
    actual = phase_map.get(phase, "provisioning")
    endpoints = {"phase": phase or actual, "nodeName": str(status.get("nodeName") or "")}
    return {
        "actual_state": actual,
        "endpoints": {k: v for k, v in endpoints.items() if v},
        "live_conditions": _compact_conditions(status.get("conditions")),
    }


def _extract_volume_status(obj: dict) -> dict:
    status = obj.get("status") or {}
    phase = str(status.get("phase") or "").strip()
    actual = "running" if phase == "Bound" else ("error" if phase == "Lost" else "provisioning")
    cap = (status.get("capacity") or {}).get("storage") or ""
    endpoints = {"phase": phase or "Pending", "capacity": str(cap)}
    return {
        "actual_state": actual,
        "endpoints": {k: v for k, v in endpoints.items() if v},
        "live_conditions": _compact_conditions(status.get("conditions")),
    }


def _extract_postgres_status(obj: dict) -> dict:
    meta = obj.get("metadata") or {}
    name = str(meta.get("name") or "")
    ns = str(meta.get("namespace") or "")
    status = obj.get("status") or {}
    phase = str(status.get("phase") or "").strip()
    ready = int(status.get("readyInstances") or 0)
    desired = int(status.get("instances") or (obj.get("spec") or {}).get("instances") or 1)
    if "healthy" in phase.lower() or (ready > 0 and ready >= desired):
        actual = "running"
    elif "error" in phase.lower() or "failed" in phase.lower():
        actual = "error"
    else:
        actual = "provisioning"
    endpoints = {
        "phase": phase or actual,
        "currentPrimary": str(status.get("currentPrimary") or ""),
        "readyInstances": ready,
        "instances": desired,
        "rwHost": f"{name}-rw.{ns}.svc" if name and ns else "",
        "roHost": f"{name}-ro.{ns}.svc" if name and ns else "",
        "poolerHost": f"{name}-pooler.{ns}.svc" if name and ns else "",
        "port": 5432,
    }
    return {
        "actual_state": actual,
        "endpoints": {k: v for k, v in endpoints.items() if v != ""},
        "live_conditions": _compact_conditions(status.get("conditions")),
    }


def _extract_statefulset_status(obj: dict, *, default_port: int = 6379) -> dict:
    meta = obj.get("metadata") or {}
    name = str(meta.get("name") or "")
    ns = str(meta.get("namespace") or "")
    status = obj.get("status") or {}
    desired = int((obj.get("spec") or {}).get("replicas") or 0)
    ready = int(status.get("readyReplicas") or 0)
    if desired == 0:
        actual = "stopped"
    elif ready >= desired:
        actual = "running"
    else:
        actual = "provisioning"
    endpoints = {
        "host": f"{name}.{ns}.svc" if name and ns else "",
        "port": default_port,
        "readyReplicas": ready,
        "replicas": desired,
    }
    return {
        "actual_state": actual,
        "endpoints": {k: v for k, v in endpoints.items() if v != ""},
        "live_conditions": _compact_conditions(status.get("conditions")),
    }


def _extract_loadbalancer_status(obj: dict) -> dict:
    meta = obj.get("metadata") or {}
    spec = obj.get("spec") or {}
    status = obj.get("status") or {}
    svc_type = str(spec.get("type") or "ClusterIP")
    ing = (status.get("loadBalancer") or {}).get("ingress") or []
    ext_ips = [str(i.get("ip")) for i in ing if i.get("ip")]
    ext_hosts = [str(i.get("hostname")) for i in ing if i.get("hostname")]
    cluster_ip = str(spec.get("clusterIP") or "")
    if svc_type == "LoadBalancer":
        actual = "running" if (ext_ips or ext_hosts) else "provisioning"
    else:
        actual = "running" if cluster_ip else "provisioning"
    endpoints = {
        "serviceType": svc_type,
        "clusterIp": cluster_ip,
        "dnsName": f"{meta.get('name', '')}.{meta.get('namespace', '')}.svc",
        "externalIps": ext_ips,
        "externalHostnames": ext_hosts,
    }
    return {
        "actual_state": actual,
        "endpoints": {k: v for k, v in endpoints.items() if v},
        "live_conditions": _compact_conditions(status.get("conditions")),
    }


def _extract_kubernetes_status(obj: dict) -> dict:
    status = obj.get("status") or {}
    k8s_ver = status.get("kubernetes") or {}
    ver_status = str((k8s_ver.get("version") or {}).get("status") or "").strip()
    endpoint = str(status.get("controlPlaneEndpoint") or "")
    actual = "running" if ver_status in ("Ready", "Provisioned") and endpoint else "provisioning"
    endpoints = {
        "controlPlaneEndpoint": endpoint,
        "versionStatus": ver_status or actual,
        "kubeconfigSecret": str((status.get("kubeconfig") or {}).get("admin", {}).get("secretName") or ""),
    }
    return {
        "actual_state": actual,
        "endpoints": {k: v for k, v in endpoints.items() if v},
        "live_conditions": _compact_conditions(status.get("conditions")),
    }


def _extract_bucket_status(obj: dict) -> dict:
    status = obj.get("status") or {}
    ready = bool(status.get("bucketReady"))
    bucket_name = str(status.get("bucketName") or "")
    actual = "running" if ready else "provisioning"
    endpoints = {
        "bucketReady": ready,
        "bucketName": bucket_name,
    }
    return {
        "actual_state": actual,
        "endpoints": {k: v for k, v in endpoints.items() if v != ""},
        "live_conditions": _compact_conditions(status.get("conditions")),
    }


def _extract_public_ip_status(obj: dict) -> dict:
    status = obj.get("status") or {}
    ready = bool(status.get("ready"))
    v4 = str(status.get("v4Ip") or "")
    v6 = str(status.get("v6Ip") or "")
    actual = "running" if (ready or v4 or v6) else "provisioning"
    endpoints = {"ipv4": v4, "ipv6": v6}
    return {
        "actual_state": actual,
        "endpoints": {k: v for k, v in endpoints.items() if v},
        "live_conditions": _compact_conditions(status.get("conditions")),
    }


def _extract_network_status(obj: dict) -> dict:
    spec = obj.get("spec") or {}
    status = obj.get("status") or {}
    conds = _compact_conditions(status.get("conditions"))
    ready = any(c["type"] == "Ready" and c["status"] == "True" for c in conds)
    actual = "running" if (ready or not conds) else "provisioning"
    endpoints = {"cidrBlock": str(spec.get("cidrBlock") or ""), "protocol": str(spec.get("protocol") or "IPv4")}
    return {
        "actual_state": actual,
        "endpoints": {k: v for k, v in endpoints.items() if v},
        "live_conditions": conds,
    }


def _extract_clickhouse_status(obj: dict) -> dict:
    status = obj.get("status") or {}
    st = str(status.get("status") or "").strip().lower()
    endpoint = str(status.get("endpoint") or "")
    if st in ("completed", "ready"):
        actual = "running"
    elif st in ("error", "failed"):
        actual = "error"
    else:
        actual = "provisioning"
    return {
        "actual_state": actual,
        "endpoints": {"endpoint": endpoint} if endpoint else {},
        "live_conditions": [],
    }


def extract_live_status(kind: str, obj: dict, *, secondary: dict | None = None) -> dict:
    """Map a live Kubernetes/Cozystack object into canonical control-plane state and endpoints."""
    if kind == "vm":
        return _extract_vm_status(obj, secondary=secondary)
    if kind == "runner":
        return _extract_runner_status(obj)
    if kind == "volume":
        return _extract_volume_status(obj)
    if kind == "postgres":
        return _extract_postgres_status(obj)
    if kind == "valkey":
        return _extract_statefulset_status(obj, default_port=6379)
    if kind == "mariadb":
        return _extract_statefulset_status(obj, default_port=3306)
    if kind == "kafka":
        return _extract_statefulset_status(obj, default_port=9092)
    if kind == "rabbitmq":
        return _extract_statefulset_status(obj, default_port=5672)
    if kind == "nats":
        return _extract_statefulset_status(obj, default_port=4222)
    if kind == "opensearch":
        return _extract_statefulset_status(obj, default_port=9200)
    if kind == "qdrant":
        return _extract_statefulset_status(obj, default_port=6333)
    if kind == "ferretdb":
        return _extract_statefulset_status(obj, default_port=27017)
    if kind == "loadbalancer":
        return _extract_loadbalancer_status(obj)
    if kind == "kubernetes":
        return _extract_kubernetes_status(obj)
    if kind == "bucket":
        return _extract_bucket_status(obj)
    if kind == "public_ip":
        return _extract_public_ip_status(obj)
    if kind == "network":
        return _extract_network_status(obj)
    if kind == "clickhouse":
        return _extract_clickhouse_status(obj)
    if kind == "firewall":
        meta = obj.get("metadata") or {}
        return {
            "actual_state": "running",
            "endpoints": {"networkPolicy": f"{meta.get('namespace', '')}/{meta.get('name', '')}"},
            "live_conditions": [],
        }
    return {"actual_state": "running", "endpoints": {}, "live_conditions": []}


def sync_resources_once(plane: cp.CloudControlPlane, *, now=None) -> dict:
    """Sync live K8s status, endpoints, and conditions back into control-plane DB."""
    inspect = getattr(plane.driver, "inspect_resource", None)
    ts = cp.iso(now)
    if not callable(inspect):
        return {"supported": False, "synced": 0, "updated": 0, "missing": 0, "errors": 0, "checkedAt": ts}

    rows = plane.conn.execute(
        "SELECT * FROM resources WHERE deleted_at IS NULL ORDER BY created_at ASC"
    ).fetchall()
    active_job_ids = {
        r["resource_id"]
        for r in plane.conn.execute(
            "SELECT DISTINCT resource_id FROM durable_jobs WHERE status IN ('queued', 'running')"
        ).fetchall()
    }

    synced = updated = missing = errors = 0
    for row in rows:
        res = plane._row_to_resource(row)
        rid = res["id"]
        if rid in active_job_ids:
            continue
        try:
            inspected = inspect(res)
        except Exception:  # noqa: BLE001
            errors += 1
            continue
        if inspected is None:
            missing += 1
            continue
        primary = inspected.get("primary") if isinstance(inspected, dict) and "primary" in inspected else inspected
        secondary = inspected.get("secondary") if isinstance(inspected, dict) and "primary" in inspected else None
        if not isinstance(primary, dict):
            missing += 1
            continue
        extracted = extract_live_status(res["kind"], primary, secondary=secondary)
        synced += 1
        new_state = extracted["actual_state"]
        new_ep_json = json.dumps(extracted["endpoints"], sort_keys=True)
        new_cond_json = json.dumps(extracted["live_conditions"], sort_keys=True)
        changed = (
            new_state != res["actual_state"]
            or new_ep_json != row["endpoints_json"]
            or new_cond_json != row["live_conditions_json"]
        )
        plane.conn.execute(
            """UPDATE resources
               SET actual_state=?, endpoints_json=?, live_conditions_json=?, last_synced_at=?, updated_at=?
               WHERE id=? AND deleted_at IS NULL""",
            (new_state, new_ep_json, new_cond_json, ts, ts if changed else row["updated_at"], rid),
        )
        if changed:
            updated += 1
    return {
        "supported": True,
        "synced": synced,
        "updated": updated,
        "missing": missing,
        "errors": errors,
        "checkedAt": ts,
    }


def sync_nodes_once(plane: cp.CloudControlPlane, *, default_region: str = "eu-west-1", now=None) -> dict:
    """Upsert live Kubernetes cluster nodes into the control-plane `hosts` capacity table."""
    list_nodes = getattr(plane.driver, "list_cluster_nodes", None)
    ts = cp.iso(now)
    if not callable(list_nodes):
        return {"supported": False, "nodes": 0, "enrolled": 0, "updated": 0, "checkedAt": ts}

    nodes = list_nodes() or []
    enrolled = updated = 0
    for node in nodes:
        meta = node.get("metadata") or {}
        name = str(meta.get("name") or "").strip()
        if not name:
            continue
        labels = meta.get("labels") or {}
        alloc = (node.get("status") or {}).get("allocatable") or {}
        conds = (node.get("status") or {}).get("conditions") or []
        is_ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)
        raw_arch = str(labels.get("kubernetes.io/arch") or "amd64")
        arch = "arm64" if raw_arch == "arm64" else "x86_64"
        region = str(labels.get("topology.kubernetes.io/region") or default_region)
        zone = str(labels.get("topology.kubernetes.io/zone") or "a")
        total_vcpu = max(0.5, parse_k8s_cpu(alloc.get("cpu", "1")))
        total_mem = max(512, parse_k8s_mib(alloc.get("memory", "1Gi")))
        total_disk = max(10, parse_k8s_mib(alloc.get("ephemeral-storage", "20Gi")) // 1024)
        total_gpus = int(alloc.get("nvidia.com/gpu", "0") or 0) + int(alloc.get("amd.com/gpu", "0") or 0)
        desired_status = "ready" if is_ready else "maintenance"

        with plane.conn:
            existing = plane.conn.execute("SELECT id, status FROM hosts WHERE name=?", (name,)).fetchone()
            if existing is None:
                host_id = cp.new_id("host")
                plane.conn.execute(
                    """INSERT INTO hosts
                       (id, name, region, zone, arch, total_vcpu, total_memory_mib, total_disk_gib,
                        total_gpus, status, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (host_id, name, region, zone, arch, total_vcpu, total_mem, total_disk,
                     total_gpus, desired_status, ts, ts),
                )
                enrolled += 1
            else:
                # Never overwrite explicit operator maintenance/retired state on live sync.
                keep_status = existing["status"] if existing["status"] in ("maintenance", "retired") else desired_status
                plane.conn.execute(
                    """UPDATE hosts
                       SET region=?, zone=?, arch=?, total_vcpu=?, total_memory_mib=?,
                           total_disk_gib=?, total_gpus=?, status=?, updated_at=?
                       WHERE id=?""",
                    (region, zone, arch, total_vcpu, total_mem, total_disk, total_gpus,
                     keep_status, ts, existing["id"]),
                )
                updated += 1
    return {
        "supported": True,
        "nodes": len(nodes),
        "enrolled": enrolled,
        "updated": updated,
        "checkedAt": ts,
    }


def start_status_sync_worker(
    plane: cp.CloudControlPlane,
    *,
    interval_seconds: int = 20,
    node_sync_every: int = 3,
    state_holder: dict | None = None,
) -> threading.Event:
    """Start periodic live status and node capacity sync daemon thread."""
    stop_event = threading.Event()
    interval = int(interval_seconds or 0)
    if interval <= 0:
        return stop_event

    def _loop():
        tick = 0
        while not stop_event.is_set():
            try:
                res_summary = sync_resources_once(plane)
                node_summary = None
                if tick % max(1, node_sync_every) == 0:
                    node_summary = sync_nodes_once(plane)
                if state_holder is not None:
                    state_holder["resources"] = res_summary
                    if node_summary is not None:
                        state_holder["nodes"] = node_summary
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(f"[status-sync] sync failed: {exc}\n")
                sys.stderr.flush()
            tick += 1
            stop_event.wait(interval)

    thread = threading.Thread(target=_loop, name="swirl-status-sync", daemon=True)
    thread.start()
    return stop_event
