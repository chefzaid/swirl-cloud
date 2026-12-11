#!/usr/bin/env python3
"""Cozystack-first Kubernetes declarative manifest driver (ADR 0043, TODO §54).

Renders hardened, declarative manifests for Cozystack/Kubernetes primitives:
  - vm         -> KubeVirt VirtualMachine (kubevirt.io/v1)
  - network    -> Kube-OVN Subnet + project default-deny NetworkPolicy
  - firewall   -> Scoped Kubernetes NetworkPolicy
  - volume     -> PersistentVolumeClaim (Longhorn or LINSTOR/DRBD)
  - postgres   -> CloudNativePG Cluster (with HA quorum & Barman S3 PITR)
  - kubernetes -> Kamaji TenantControlPlane + CAPI worker spec
  - bucket     -> COSI/Cozystack BucketClaim
  - runner     -> KubeVirt ephemeral VM CI runner (swirl-<size>)

Supports both InMemoryCozystackDriver (offline tests + crash simulation) and
KubectlCozystackDriver (applies manifests to a live Cozystack/K3s cluster).
"""

import json
import re
import subprocess

try:
    import yaml
except ImportError:
    yaml = None

SAFE_DNS = re.compile(r"[^a-z0-9-]+")
ALLOWED_PG_EXTENSIONS = frozenset({
    "pg_stat_statements", "pgcrypto", "uuid-ossp", "pg_trgm", "citext", "hstore", "vector",
})


def tenant_namespace(org_id, project_id):
    raw = f"tenant-{org_id}-{project_id}".lower()
    cleaned = SAFE_DNS.sub("-", raw).strip("-")
    return cleaned[:63].rstrip("-")


def _k8s_name(resource_id):
    return SAFE_DNS.sub("-", resource_id.lower()).strip("-")[:63].rstrip("-")


def _dump_doc(doc):
    if yaml is not None:
        return yaml.safe_dump(doc, sort_keys=True)
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def _labels(resource):
    return {
        "app.kubernetes.io/managed-by": "swirl-cloud-control-plane",
        "swirl-cloud.io/org": resource["org_id"],
        "swirl-cloud.io/project": resource["project_id"],
        "swirl-cloud.io/resource-id": resource["id"],
        "swirl-cloud.io/resource-kind": resource["kind"],
    }


def render_manifests(resource, size_entry):
    """Return a list of declarative Kubernetes/Cozystack dicts for a resource."""
    kind = resource["kind"]
    ns = tenant_namespace(resource["org_id"], resource["project_id"])
    name = _k8s_name(resource["id"])
    spec = resource.get("spec") or {}
    labels = _labels(resource)

    if kind == "network":
        cidr = spec.get("cidr", "10.240.0.0/24")
        return [
            {
                "apiVersion": "kubeovn.io/v1",
                "kind": "Subnet",
                "metadata": {"name": name, "labels": labels},
                "spec": {
                    "protocol": "IPv4",
                    "cidrBlock": cidr,
                    "namespaces": [ns],
                    "private": True,
                    "natOutgoing": bool(spec.get("natOutgoing", True)),
                },
            },
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": f"{name}-isolate", "namespace": ns, "labels": labels},
                "spec": {
                    "podSelector": {},
                    "policyTypes": ["Ingress", "Egress"],
                    "ingress": [{"from": [{"podSelector": {}}]}],
                    "egress": [
                        {"to": [{"podSelector": {}}]},
                        {
                            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}],
                            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
                        },
                    ],
                },
            },
        ]

    if kind == "volume":
        return [{
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": name, "namespace": ns, "labels": labels},
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": size_entry["storageClass"],
                "resources": {"requests": {"storage": f"{size_entry['sizeGiB']}Gi"}},
            },
        }]

    if kind == "vm":
        image = spec.get("image", "ubuntu-24.04-lts")
        ssh_key = spec.get("sshPublicKey", "")
        network_id = spec.get("networkId", "")
        attached_volumes = list(spec.get("volumeIds") or [])
        disks = [{"name": "rootdisk", "disk": {"bus": "virtio"}}]
        volumes = [{
            "name": "rootdisk",
            "persistentVolumeClaim": {"claimName": f"{name}-root"},
        }]
        for idx, vol_id in enumerate(attached_volumes):
            vname = f"data-{idx}"
            disks.append({"name": vname, "disk": {"bus": "virtio"}})
            volumes.append({"name": vname, "persistentVolumeClaim": {"claimName": _k8s_name(vol_id)}})
        cloud_init = {"ssh_pwauth": False, "hostname": resource["name"]}
        if ssh_key:
            cloud_init["ssh_authorized_keys"] = [ssh_key]
        volumes.append({
            "name": "cloudinitdisk",
            "cloudInitNoCloud": {"userData": "#cloud-config\n" + _dump_doc(cloud_init)},
        })
        disks.append({"name": "cloudinitdisk", "disk": {"bus": "virtio"}})

        annotations = {"swirl-cloud.io/image": image}
        if network_id:
            annotations["ovn.kubernetes.io/logical_switch"] = _k8s_name(network_id)
        return [
            {
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": f"{name}-root", "namespace": ns, "labels": labels},
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": spec.get("storageClass", "longhorn"),
                    "resources": {"requests": {"storage": f"{size_entry['rootDiskGiB']}Gi"}},
                },
            },
            {
                "apiVersion": "kubevirt.io/v1",
                "kind": "VirtualMachine",
                "metadata": {"name": name, "namespace": ns, "labels": labels, "annotations": annotations},
                "spec": {
                    "runStrategy": "Always" if resource["desired_state"] == "running" else "Halted",
                    "template": {
                        "metadata": {"labels": {**labels, "kubevirt.io/vm": name}},
                        "spec": {
                            "domain": {
                                "cpu": {"cores": size_entry["vcpu"]},
                                "resources": {
                                    "requests": {
                                        "memory": f"{size_entry['memoryMiB']}Mi",
                                        "cpu": str(size_entry["vcpu"] if size_entry["cpuClass"] == "dedicated"
                                                   else max(1, int(size_entry["vcpu"] / size_entry["overcommitRatio"]))),
                                    },
                                    "limits": {
                                        "memory": f"{size_entry['memoryMiB']}Mi",
                                        "cpu": str(size_entry["vcpu"]),
                                    },
                                },
                                "devices": {"disks": disks},
                            },
                            "volumes": volumes,
                        },
                    },
                },
            },
        ]

    if kind == "firewall":
        rules = spec.get("ingress") or [{"protocol": "TCP", "port": 22, "cidr": "10.0.0.0/8"}]
        target_id = spec.get("targetResourceId", "")
        selector = {"swirl-cloud.io/resource-id": target_id} if target_id else {}
        ingress_entries = []
        for rule in rules:
            entry = {"ports": [{"protocol": str(rule.get("protocol", "TCP")).upper(), "port": int(rule["port"])}]}
            if rule.get("cidr"):
                entry["from"] = [{"ipBlock": {"cidr": rule["cidr"]}}]
            ingress_entries.append(entry)
        return [{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": name, "namespace": ns, "labels": labels},
            "spec": {
                "podSelector": {"matchLabels": selector},
                "policyTypes": ["Ingress"],
                "ingress": ingress_entries,
            },
        }]

    if kind == "postgres":
        extensions = list(spec.get("extensions") or [])
        disallowed = [ext for ext in extensions if ext not in ALLOWED_PG_EXTENSIONS]
        if disallowed:
            raise ValueError(f"Disallowed PostgreSQL extension(s): {', '.join(disallowed)}")
        pg_spec = {
            "instances": size_entry["instances"],
            "enableSuperuserAccess": False,
            "enablePDB": size_entry["ha"],
            "storage": {
                "storageClass": spec.get("storageClass", "longhorn"),
                "size": f"{size_entry['storageGiB']}Gi",
            },
            "postgresql": {
                "parameters": {
                    "max_connections": str(size_entry["maxConnections"]),
                    "log_statement": "ddl",
                }
            },
            "resources": {
                "requests": {"cpu": str(size_entry["vcpu"]), "memory": f"{size_entry['memoryMiB']}Mi"},
                "limits": {"cpu": str(size_entry["vcpu"]), "memory": f"{size_entry['memoryMiB']}Mi"},
            },
            "securityContext": {
                "runAsNonRoot": True,
                "allowPrivilegeEscalation": False,
                "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"]},
                "seccompProfile": {"type": "RuntimeDefault"},
            },
        }
        if size_entry["ha"]:
            pg_spec["postgresql"]["synchronous"] = {"method": "any", "number": 1, "dataDurability": "required"}
        if spec.get("pitrTargetTime") and spec.get("sourceBackupPath"):
            pg_spec["bootstrap"] = {
                "recovery": {
                    "source": "origin-backup",
                    "recoveryTarget": {"targetTime": spec["pitrTargetTime"]},
                }
            }
            pg_spec["externalClusters"] = [{
                "name": "origin-backup",
                "barmanObjectStore": {
                    "destinationPath": spec["sourceBackupPath"],
                    "s3Credentials": {
                        "accessKeyId": {"name": spec.get("sourceBackupSecret", f"{name}-restore-s3"), "key": "ACCESS_KEY_ID"},
                        "secretAccessKey": {"name": spec.get("sourceBackupSecret", f"{name}-restore-s3"), "key": "ACCESS_SECRET_KEY"},
                    },
                },
            }]
        if size_entry.get("pitr") and spec.get("backupDestinationPath"):
            pg_spec["backup"] = {
                "retentionPolicy": spec.get("retentionPolicy", "30d"),
                "barmanObjectStore": {
                    "destinationPath": spec["backupDestinationPath"],
                    "s3Credentials": {
                        "accessKeyId": {"name": spec.get("backupSecret", f"{name}-backup-s3"), "key": "ACCESS_KEY_ID"},
                        "secretAccessKey": {"name": spec.get("backupSecret", f"{name}-backup-s3"), "key": "ACCESS_SECRET_KEY"},
                    },
                    "wal": {"compression": "gzip"},
                },
            }
        pg_annotations = {}
        if extensions:
            pg_annotations["swirl-cloud.io/pg-extensions"] = ",".join(sorted(extensions))
        docs = [{
            "apiVersion": "postgresql.cnpg.io/v1",
            "kind": "Cluster",
            "metadata": {"name": name, "namespace": ns, "labels": labels,
                         **({"annotations": pg_annotations} if pg_annotations else {})},
            "spec": pg_spec,
        }]
        if spec.get("pooler", size_entry["ha"]):
            docs.append({
                "apiVersion": "postgresql.cnpg.io/v1",
                "kind": "Pooler",
                "metadata": {"name": f"{name}-pooler", "namespace": ns, "labels": labels},
                "spec": {
                    "cluster": {"name": name},
                    "instances": 2 if size_entry["ha"] else 1,
                    "type": "rw",
                    "pgbouncer": {
                        "poolMode": "transaction",
                        "parameters": {
                            "max_client_conn": str(size_entry["maxConnections"] * 4),
                            "default_pool_size": "25",
                        },
                    },
                },
            })
        return docs

    if kind == "valkey":
        return [{
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": name, "namespace": ns, "labels": {**labels, "swirl-cloud.io/engine": "valkey"}},
            "spec": {
                "serviceName": name,
                "replicas": size_entry["instances"],
                "selector": {"matchLabels": {"swirl-cloud.io/resource-id": resource["id"]}},
                "template": {
                    "metadata": {"labels": labels},
                    "spec": {
                        "automountServiceAccountToken": False,
                        "securityContext": {"runAsNonRoot": True, "runAsUser": 999, "seccompProfile": {"type": "RuntimeDefault"}},
                        "containers": [{
                            "name": "valkey",
                            "args": ["--maxmemory", f"{int(size_entry['memoryMiB'] * 0.75)}mb", "--maxmemory-policy", "noeviction"],
                            "resources": {
                                "requests": {"cpu": str(size_entry["vcpu"]), "memory": f"{size_entry['memoryMiB']}Mi"},
                                "limits": {"cpu": str(size_entry["vcpu"]), "memory": f"{size_entry['memoryMiB']}Mi"},
                            },
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]},
                            },
                        }],
                    },
                },
                "volumeClaimTemplates": [{
                    "metadata": {"name": "data"},
                    "spec": {
                        "accessModes": ["ReadWriteOnce"],
                        "storageClassName": spec.get("storageClass", "longhorn"),
                        "resources": {"requests": {"storage": f"{size_entry['storageGiB']}Gi"}},
                    },
                }],
            },
        }]

    if kind == "clickhouse":
        return [{
            "apiVersion": "clickhouse.altinity.com/v1",
            "kind": "ClickHouseInstallation",
            "metadata": {"name": name, "namespace": ns, "labels": {**labels, "swirl-cloud.io/engine": "clickhouse"}},
            "spec": {
                "configuration": {
                    "clusters": [{
                        "name": "default",
                        "layout": {"shardsCount": 1, "replicasCount": size_entry["instances"]},
                    }]
                },
                "defaults": {
                    "templates": {
                        "dataVolumeClaimTemplate": f"{name}-data",
                    }
                },
                "templates": {
                    "volumeClaimTemplates": [{
                        "name": f"{name}-data",
                        "spec": {
                            "accessModes": ["ReadWriteOnce"],
                            "storageClassName": spec.get("storageClass", "longhorn"),
                            "resources": {"requests": {"storage": f"{size_entry['storageGiB']}Gi"}},
                        },
                    }],
                },
            },
        }]

    if kind == "kubernetes":
        k8s_version = spec.get("version", "v1.36.4")
        return [
            {
                "apiVersion": "kamaji.clastix.io/v1alpha1",
                "kind": "TenantControlPlane",
                "metadata": {"name": name, "namespace": ns, "labels": labels},
                "spec": {
                    "controlPlane": {
                        "deployment": {"replicas": 2 if size_entry["workerNodes"] >= 3 else 1},
                        "service": {"serviceType": "ClusterIP"},
                    },
                    "kubernetes": {"version": k8s_version},
                    "networkProfile": {"port": 6443},
                },
            },
            {
                "apiVersion": "cluster.x-k8s.io/v1beta1",
                "kind": "MachineDeployment",
                "metadata": {"name": f"{name}-workers", "namespace": ns, "labels": labels},
                "spec": {
                    "clusterName": name,
                    "replicas": size_entry["workerNodes"],
                    "template": {
                        "metadata": {"labels": labels},
                        "spec": {
                            "version": k8s_version,
                            "infrastructureRef": {
                                "kind": "KubevirtMachineTemplate",
                                "name": f"{name}-worker-{size_entry['workerVcpu']}x{size_entry['workerMemoryMiB']}",
                            },
                        },
                    },
                },
            },
        ]

    if kind == "bucket":
        return [{
            "apiVersion": "objectstorage.k8s.io/v1alpha1",
            "kind": "BucketClaim",
            "metadata": {
                "name": name,
                "namespace": ns,
                "labels": labels,
                "annotations": {
                    "swirl-cloud.io/quota-gib": str(size_entry["quotaGiB"]),
                    "swirl-cloud.io/versioning": str(bool(size_entry["versioning"])).lower(),
                },
            },
            "spec": {
                "bucketClassName": spec.get("bucketClass", "swirl-s3-standard"),
                "protocols": ["s3"],
            },
        }]

    if kind == "runner":
        runner_labels = {
            **labels,
            "swirl-cloud.io/runner-label": size_entry["name"],
            "swirl-cloud.io/github-runs-on": str(spec.get("githubRunsOnLabel") or size_entry["name"]),
        }
        vmi = {
            "apiVersion": "kubevirt.io/v1",
            "kind": "VirtualMachineInstance",
            "metadata": {"name": name, "namespace": ns, "labels": runner_labels},
            "spec": {
                "domain": {
                    "cpu": {"cores": size_entry["vcpu"]},
                    "resources": {
                        "requests": {"memory": f"{size_entry['memoryMiB']}Mi", "cpu": str(size_entry["vcpu"])},
                        "limits": {"memory": f"{size_entry['memoryMiB']}Mi", "cpu": str(size_entry["vcpu"])},
                    },
                },
                "terminationGracePeriodSeconds": 30,
            },
        }
        docs = [vmi]
        cache_gib = int(spec.get("cacheVolumeGiB") or 0)
        if cache_gib > 0:
            cache_pvc_name = f"{name}-cache"
            vmi["spec"]["volumes"] = [{"name": "build-cache", "persistentVolumeClaim": {"claimName": cache_pvc_name}}]
            vmi["spec"]["domain"]["devices"] = {"disks": [{"name": "build-cache", "disk": {"bus": "virtio"}}]}
            docs.append({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": cache_pvc_name, "namespace": ns, "labels": runner_labels},
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": spec.get("cacheStorageClass", "longhorn"),
                    "resources": {"requests": {"storage": f"{cache_gib}Gi"}},
                },
            })
        return docs

    if kind == "loadbalancer":
        visibility = spec.get("visibility", "public")
        ports = spec.get("ports") or [{"name": "https", "protocol": "TCP", "port": 443, "targetPort": 443}]
        svc_ports = [{
            "name": str(p.get("name", f"p{p['port']}")),
            "protocol": str(p.get("protocol", "TCP")).upper(),
            "port": int(p["port"]),
            "targetPort": int(p.get("targetPort", p["port"])),
        } for p in ports]
        target_selector = dict(spec.get("targetSelector") or {"swirl-cloud.io/project": resource["project_id"]})
        svc_spec = {
            "type": "LoadBalancer" if visibility == "public" else "ClusterIP",
            "selector": target_selector,
            "ports": svc_ports,
        }
        if visibility == "public":
            svc_spec["externalTrafficPolicy"] = "Local"
        annotations = {"swirl-cloud.io/health-check-path": str(spec.get("healthCheckPath", "/healthz"))}
        if spec.get("floatingIpId"):
            annotations["ovn.kubernetes.io/eip"] = _k8s_name(spec["floatingIpId"])
        return [{
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": name, "namespace": ns, "labels": labels, "annotations": annotations},
            "spec": svc_spec,
        }]

    if kind == "public_ip":
        annotations = {
            "swirl-cloud.io/block-smtp-port-25": "false" if spec.get("allowSmtpPort25") else "true",
        }
        if spec.get("reverseDns"):
            annotations["swirl-cloud.io/reverse-dns"] = str(spec["reverseDns"])
        return [{
            "apiVersion": "kubeovn.io/v1",
            "kind": "OvnEip",
            "metadata": {"name": name, "labels": labels, "annotations": annotations},
            "spec": {
                "externalSubnet": spec.get("externalSubnet", "ovn-external"),
                "type": "nat",
            },
        }]

    raise ValueError(f"Unsupported cloud resource kind {kind!r}")


def render_peering_policy(peering, source_net, target_net):
    """Render narrow cross-namespace NetworkPolicy for an approved VPC peering or private endpoint."""
    src_ns = tenant_namespace(source_net["org_id"], source_net["project_id"])
    dst_ns = tenant_namespace(target_net["org_id"], target_net["project_id"])
    name = _k8s_name(peering["id"])
    labels = {
        "app.kubernetes.io/managed-by": "swirl-cloud-control-plane",
        "swirl-cloud.io/peering-id": peering["id"],
    }
    pod_selector = (
        {"matchLabels": {"swirl-cloud.io/resource-id": peering["endpoint_resource_id"]}}
        if peering.get("endpoint_resource_id") else {}
    )
    ingress_rule = {
        "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": src_ns}}}],
    }
    if peering.get("endpoint_port"):
        ingress_rule["ports"] = [{"protocol": "TCP", "port": int(peering["endpoint_port"])}]
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": dst_ns, "labels": labels},
        "spec": {
            "podSelector": pod_selector,
            "policyTypes": ["Ingress"],
            "ingress": [ingress_rule],
        },
    }


def render_snapshot_manifest(snapshot, source_resource):
    """Render KubeVirt VirtualMachineSnapshot or CSI VolumeSnapshot manifest."""
    ns = tenant_namespace(source_resource["org_id"], source_resource["project_id"])
    name = _k8s_name(snapshot["id"])
    src_name = _k8s_name(source_resource["id"])
    labels = {
        "app.kubernetes.io/managed-by": "swirl-cloud-control-plane",
        "swirl-cloud.io/org": source_resource["org_id"],
        "swirl-cloud.io/project": source_resource["project_id"],
        "swirl-cloud.io/snapshot-id": snapshot["id"],
        "swirl-cloud.io/source-resource-id": source_resource["id"],
    }
    if source_resource["kind"] == "vm":
        return {
            "apiVersion": "snapshot.kubevirt.io/v1beta1",
            "kind": "VirtualMachineSnapshot",
            "metadata": {"name": name, "namespace": ns, "labels": labels},
            "spec": {
                "source": {
                    "apiGroup": "kubevirt.io",
                    "kind": "VirtualMachine",
                    "name": src_name,
                }
            },
        }
    return {
        "apiVersion": "snapshot.storage.k8s.io/v1",
        "kind": "VolumeSnapshot",
        "metadata": {"name": name, "namespace": ns, "labels": labels},
        "spec": {
            "volumeSnapshotClassName": snapshot.get("snapshot_class", "longhorn-snapshot"),
            "source": {"persistentVolumeClaimName": src_name},
        },
    }


class InMemoryCozystackDriver:
    """In-memory Cozystack/Kubernetes driver for offline reconciliation and crash tests."""

    def __init__(self):
        self.applied = {}  # resource_id -> list[manifest dict]
        self.step_calls = []

    def apply(self, resource, size_entry):
        manifests = render_manifests(resource, size_entry)
        self.applied[resource["id"]] = manifests
        self.step_calls.append(("apply", resource["id"], resource["kind"]))
        return manifests

    def verify(self, resource):
        self.step_calls.append(("verify", resource["id"], resource["kind"]))
        return resource["id"] in self.applied

    def delete(self, resource_id):
        self.step_calls.append(("delete", resource_id, "any"))
        self.applied.pop(resource_id, None)

    def live_resource_ids(self):
        return set(self.applied.keys())


class KubectlCozystackDriver:
    """Applies rendered Cozystack/Kubernetes manifests to a live cluster via kubectl."""

    def __init__(self, kubectl="kubectl"):
        self.kubectl = kubectl

    def apply(self, resource, size_entry):
        manifests = render_manifests(resource, size_entry)
        payload = "\n---\n".join(_dump_doc(doc) for doc in manifests)
        result = subprocess.run([self.kubectl, "apply", "-f", "-"], input=payload,
                                capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"kubectl apply failed for {resource['id']}: {result.stderr.strip()}")
        return manifests

    def verify(self, resource):
        ns = tenant_namespace(resource["org_id"], resource["project_id"])
        result = subprocess.run(
            [self.kubectl, "get", "all,pvc,networkpolicy", "-n", ns,
             "-l", f"swirl-cloud.io/resource-id={resource['id']}", "-o", "json"],
            capture_output=True, text=True, check=False,
        )
        return result.returncode == 0 and bool(json.loads(result.stdout or "{}").get("items"))

    def delete(self, resource_id):
        result = subprocess.run(
            [self.kubectl, "delete", "all,pvc,networkpolicy", "-A",
             "-l", f"swirl-cloud.io/resource-id={resource_id}", "--ignore-not-found=true"],
            capture_output=True, text=True, check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(f"kubectl delete failed for {resource_id}: {result.stderr.strip()}")

    def live_resource_ids(self):
        result = subprocess.run(
            [self.kubectl, "get", "all,pvc,networkpolicy", "-A",
             "-l", "app.kubernetes.io/managed-by=swirl-cloud-control-plane", "-o", "json"],
            capture_output=True, text=True, check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(f"kubectl drift query failed: {result.stderr.strip()}")
        items = json.loads(result.stdout or "{}").get("items", [])
        return {item.get("metadata", {}).get("labels", {}).get("swirl-cloud.io/resource-id")
                for item in items if item.get("metadata", {}).get("labels", {}).get("swirl-cloud.io/resource-id")}
