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
KubectlCozystackDriver (server-side applies manifests through the Kubernetes API).
"""

import ipaddress
import json
import os
import re
import subprocess
import time
from urllib.parse import quote

try:
    import yaml
except ImportError:
    yaml = None

SAFE_DNS = re.compile(r"[^a-z0-9-]+")
DNS_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,63}\Z")
DIGEST_IMAGE_RE = re.compile(r"^[^\s]+@sha256:[0-9a-f]{64}\Z")
# Namespace holding one CDI DataSource per catalogue image (config/vm-images.yaml).
GOLDEN_IMAGE_NAMESPACE = "swirl-vm-images"
# Digest-pinned Valkey 8.1 image aligned with k8s/templates/valkey.yaml and config/third-party-licences.yaml.
DEFAULT_VALKEY_IMAGE = "docker.io/valkey/valkey:8.1.13-alpine@sha256:bed06242130285d540e3ab29a3a4128b72a05aeef0753d89320d5c1bd9a3998f"
# Digest-pinned CloudNativePG PostgreSQL 18.7 image aligned with config/postgres-ha-values.yaml & third-party-licences.yaml.
DEFAULT_CNPG_POSTGRES_IMAGE = (
    "ghcr.io/cloudnative-pg/postgresql:18.7-system-bookworm"
    "@sha256:5774670ec4a849c08d14f9db34320dff32a1a5f4ad6d41601ac492966ded3ad9"
)
# Digest-pinned Cozystack DBaaS engine images (all registered in config/third-party-licences.yaml).
DEFAULT_MARIADB_IMAGE = "docker.io/library/mariadb:11.8.5@sha256:345fa26d595e8c7fe298e0c4098ed400356f502458769c8902229b3437d6da2b"
DEFAULT_KAFKA_IMAGE = "docker.io/apache/kafka:4.4.0@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f"
DEFAULT_RABBITMQ_IMAGE = "docker.io/library/rabbitmq:4.3.8-management-alpine@sha256:24914092bd3229a0ac677be6b6fe832d8ec71f83d90fcdcc10208a5e2c94c7d8"
DEFAULT_NATS_IMAGE = "docker.io/library/nats:2.15.3-alpine@sha256:558394a23dd3c36f2d3a64b51865fd09908010e80a542cea5e75c2af543ed62a"
DEFAULT_OPENSEARCH_IMAGE = "docker.io/opensearchproject/opensearch:3.10.1@sha256:02358b2be62b268a404a54581184d027ac0dfa8f875be15fe4c4fa3f8884f464"
DEFAULT_QDRANT_IMAGE = "docker.io/qdrant/qdrant:v1.21@sha256:2cbc4543e574deb7df55e41eea0acfe577765ed5c3eebd850e9b6000466aeb23"
DEFAULT_FERRETDB_IMAGE = "docker.io/ferretdb/ferretdb:1.24.2@sha256:78497e6209865382781ff4d113ae61353f34c5cf2b49359dbd960748437c9c46"
ALLOWED_VOLUME_ACCESS_MODES = frozenset({"ReadWriteOnce", "ReadWriteMany"})
ALLOWED_FIREWALL_PROTOCOLS = frozenset({"TCP", "UDP", "SCTP"})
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


def _strict_bool(value, *, default=False, field="flag"):
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ValueError(f"{field} must be a boolean, got {value!r}")
    return value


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
        raw_cidr = str(spec.get("cidr", "10.240.0.0/24")).strip()
        try:
            net = ipaddress.IPv4Network(raw_cidr, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid network IPv4 CIDR {raw_cidr!r}") from exc
        if net.prefixlen < 8 or net.is_loopback or net.is_link_local or net.is_multicast:
            raise ValueError(f"Disallowed network CIDR {raw_cidr!r}")
        cidr = str(net)
        subnet_spec = {
            "protocol": "IPv4",
            "cidrBlock": cidr,
            "namespaces": [ns],
            "private": True,
            "natOutgoing": _strict_bool(spec.get("natOutgoing"), default=True, field="natOutgoing"),
        }
        if spec.get("cidrV6"):
            try:
                net6 = ipaddress.IPv6Network(str(spec["cidrV6"]), strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid network IPv6 CIDR {spec['cidrV6']!r}") from exc
            if net6.is_loopback or net6.is_link_local or net6.is_multicast:
                raise ValueError(f"Disallowed network IPv6 CIDR {spec['cidrV6']!r}")
            subnet_spec["protocol"] = "Dual"
            subnet_spec["cidrBlock"] = f"{cidr},{net6}"
        return [
            {
                "apiVersion": "kubeovn.io/v1",
                "kind": "Subnet",
                "metadata": {"name": name, "labels": labels},
                "spec": subnet_spec,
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
                            "to": [{
                                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                            }],
                            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
                        },
                    ],
                },
            },
        ]

    if kind == "volume":
        access_mode = str(spec.get("accessMode") or "ReadWriteOnce").strip()
        if access_mode not in ALLOWED_VOLUME_ACCESS_MODES:
            raise ValueError(
                f"Unsupported volume accessMode {access_mode!r}; expected one of {sorted(ALLOWED_VOLUME_ACCESS_MODES)}"
            )
        storage_class = str(spec.get("storageClass") or size_entry["storageClass"]).strip()
        return [{
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": name, "namespace": ns, "labels": labels},
            "spec": {
                "accessModes": [access_mode],
                "storageClassName": storage_class,
                "resources": {"requests": {"storage": f"{size_entry['sizeGiB']}Gi"}},
            },
        }]

    if kind == "vm":
        image = spec.get("image", "ubuntu-24.04-lts")
        ssh_key = spec.get("sshPublicKey", "")
        network_id = spec.get("networkId", "")
        raw_vols = spec.get("volumeIds")
        if raw_vols is None:
            attached_volumes = []
        elif isinstance(raw_vols, (list, tuple)):
            attached_volumes = list(raw_vols)
        else:
            raise ValueError("VM spec.volumeIds must be a list of volume IDs")
        disks = [{"name": "rootdisk", "disk": {"bus": "virtio"}}]
        # The root disk is cloned by CDI from the checksum-verified golden image
        # (a DataSource per catalogue image); an empty claim would not boot.
        volumes = [{"name": "rootdisk", "dataVolume": {"name": f"{name}-root"}}]
        for idx, vol_id in enumerate(attached_volumes):
            vname = f"data-{idx}"
            disks.append({"name": vname, "disk": {"bus": "virtio"}})
            volumes.append({"name": vname, "persistentVolumeClaim": {"claimName": _k8s_name(vol_id)}})
        cloud_init = {"ssh_pwauth": False, "hostname": resource["name"], "packages": ["qemu-guest-agent"]}
        if ssh_key:
            key_str = str(ssh_key).strip()
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in key_str) or "PRIVATE KEY" in key_str.upper():
                raise ValueError("Invalid sshPublicKey: must be a single-line public key")
            cloud_init["ssh_authorized_keys"] = [key_str]
        volumes.append({
            "name": "cloudinitdisk",
            "cloudInitNoCloud": {"userData": "#cloud-config\n" + _dump_doc(cloud_init)},
        })
        disks.append({"name": "cloudinitdisk", "disk": {"bus": "virtio"}})

        annotations = {"swirl-cloud.io/image": image}
        if network_id:
            annotations["ovn.kubernetes.io/logical_switch"] = _k8s_name(network_id)
        raw_spec_gpus = spec.get("gpus")
        if isinstance(raw_spec_gpus, bool) or (raw_spec_gpus is not None and int(raw_spec_gpus) < 0):
            raise ValueError(f"Invalid VM gpus value {raw_spec_gpus!r}")
        gpu_count = max(int(raw_spec_gpus or 0), int(size_entry.get("gpus") or 0))
        confidential = (spec.get("confidential") is True) or (spec.get("sevSnp") is True)
        devices = {"disks": disks}
        cpu_spec = {"cores": size_entry["vcpu"]}
        domain = {
            "cpu": cpu_spec,
            "resources": {
                "requests": {
                    "memory": f"{size_entry['memoryMiB']}Mi",
                    "cpu": (
                        str(size_entry["vcpu"])
                        if (size_entry["cpuClass"] == "dedicated" or confidential or size_entry["overcommitRatio"] <= 1)
                        else f"{max(100, int(round(size_entry['vcpu'] * 1000 / size_entry['overcommitRatio'])))}m"
                    ),
                },
                "limits": {
                    "memory": f"{size_entry['memoryMiB']}Mi",
                    "cpu": str(size_entry["vcpu"]),
                },
            },
            "devices": devices,
        }
        node_selector = {}
        if gpu_count > 0:
            gpu_dev = str(spec.get("gpuDeviceName") or "nvidia.com/AD102_GEFORCE_RTX_4090").strip()
            if not re.fullmatch(r"[a-z0-9.-]+/[A-Za-z0-9._-]+", gpu_dev):
                raise ValueError(f"Invalid gpuDeviceName {gpu_dev!r}")
            devices["gpus"] = [{"name": f"gpu-{idx}", "deviceName": gpu_dev} for idx in range(gpu_count)]
            node_selector["swirl-cloud.io/gpu"] = "true"
            annotations["swirl-cloud.io/gpu-device"] = gpu_dev
        if confidential:
            cpu_spec["dedicatedCpuPlacement"] = True
            devices["autoattachMemBalloon"] = False
            domain["launchSecurity"] = {"sev": {"policy": {"encryptedState": True, "noDebug": True}}}
            domain["firmware"] = {"bootloader": {"efi": {"secureBoot": False}}}
            node_selector["swirl-cloud.io/amd-sev-snp"] = "true"
            annotations["swirl-cloud.io/confidential-vm"] = "amd-sev-snp"
        tpl_spec = {"domain": domain, "volumes": volumes}
        if node_selector:
            tpl_spec["nodeSelector"] = node_selector
        image_ns = str(spec.get("imageNamespace") or GOLDEN_IMAGE_NAMESPACE).strip()
        if image_ns not in (GOLDEN_IMAGE_NAMESPACE, ns):
            raise ValueError(
                f"Disallowed imageNamespace {image_ns!r}; VMs may only clone from {GOLDEN_IMAGE_NAMESPACE!r} or project namespace {ns!r}"
            )
        return [
            {
                "apiVersion": "kubevirt.io/v1",
                "kind": "VirtualMachine",
                "metadata": {"name": name, "namespace": ns, "labels": labels, "annotations": annotations},
                "spec": {
                    "runStrategy": "Always" if resource["desired_state"] == "running" else "Halted",
                    "dataVolumeTemplates": [{
                        "metadata": {"name": f"{name}-root", "labels": labels},
                        "spec": {
                            "sourceRef": {
                                "kind": "DataSource",
                                "name": _k8s_name(image),
                                "namespace": image_ns,
                            },
                            "storage": {
                                "accessModes": ["ReadWriteOnce"],
                                "volumeMode": "Filesystem",
                                "storageClassName": spec.get("storageClass", "longhorn"),
                                "resources": {"requests": {"storage": f"{size_entry['rootDiskGiB']}Gi"}},
                            },
                        },
                    }],
                    "template": {
                        "metadata": {"labels": {**labels, "kubevirt.io/vm": name}},
                        "spec": tpl_spec,
                    },
                },
            },
        ]

    if kind == "firewall":
        def _compile_fw_rules(raw_rules, peer_key):
            entries = []
            for rule in raw_rules:
                proto = str(rule.get("protocol", "TCP")).upper()
                if proto not in ALLOWED_FIREWALL_PROTOCOLS:
                    raise ValueError(f"Unsupported firewall protocol {proto!r}")
                raw_port = rule["port"]
                if isinstance(raw_port, bool):
                    raise ValueError("Firewall port must be an integer, not bool")
                port = int(raw_port)
                if not (1 <= port <= 65535):
                    raise ValueError(f"Firewall port out of range: {port}")
                port_obj = {"protocol": proto, "port": port}
                if rule.get("endPort") is not None:
                    raw_end = rule["endPort"]
                    if isinstance(raw_end, bool):
                        raise ValueError("Firewall endPort must be an integer, not bool")
                    end_port = int(raw_end)
                    if not (port <= end_port <= 65535):
                        raise ValueError(f"Firewall endPort {end_port} must be in {port}..65535")
                    port_obj["endPort"] = end_port
                entry = {"ports": [port_obj]}
                if rule.get("cidr"):
                    net = ipaddress.ip_network(str(rule["cidr"]), strict=False)
                    ip_block = {"cidr": str(net)}
                    if rule.get("except") is not None:
                        raw_exc = rule["except"]
                        if isinstance(raw_exc, (str, bytes)) or not isinstance(raw_exc, (list, tuple, set)):
                            raise ValueError("Firewall rule 'except' must be a list of CIDRs")
                        if raw_exc:
                            ip_block["except"] = [str(ipaddress.ip_network(str(c), strict=False)) for c in raw_exc]
                    entry[peer_key] = [{"ipBlock": ip_block}]
                entries.append(entry)
            return entries

        raw_ingress = spec.get("ingress")
        raw_egress = spec.get("egress")
        if raw_ingress is None and raw_egress is None:
            raw_ingress = [{"protocol": "TCP", "port": 22, "cidr": "10.0.0.0/8"}]
        target_id = spec.get("targetResourceId", "")
        selector = {"swirl-cloud.io/resource-id": target_id} if target_id else {}
        policy_types = []
        np_spec = {"podSelector": {"matchLabels": selector}, "policyTypes": policy_types}
        if raw_ingress is not None:
            policy_types.append("Ingress")
            np_spec["ingress"] = _compile_fw_rules(raw_ingress, "from")
        if raw_egress is not None:
            policy_types.append("Egress")
            np_spec["egress"] = _compile_fw_rules(raw_egress, "to")
        return [{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": name, "namespace": ns, "labels": labels},
            "spec": np_spec,
        }]

    if kind == "postgres":
        raw_exts = spec.get("extensions")
        if raw_exts is not None and (isinstance(raw_exts, (str, bytes)) or not isinstance(raw_exts, (list, tuple, set))):
            raise ValueError("PostgreSQL extensions must be a list of extension names")
        extensions = list(raw_exts or [])
        disallowed = [ext for ext in extensions if ext not in ALLOWED_PG_EXTENSIONS]
        if disallowed:
            raise ValueError(f"Disallowed PostgreSQL extension(s): {', '.join(disallowed)}")
        pg_image = str(spec.get("imageName") or DEFAULT_CNPG_POSTGRES_IMAGE).strip()
        if not DIGEST_IMAGE_RE.fullmatch(pg_image):
            raise ValueError(f"PostgreSQL imageName must be pinned to a 64-hex @sha256 digest: {pg_image!r}")
        raw_rr = spec.get("readReplicas")
        if raw_rr is not None and (isinstance(raw_rr, bool) or not isinstance(raw_rr, int) or raw_rr < 0 or raw_rr > 5):
            raise ValueError(f"PostgreSQL readReplicas must be an integer 0..5, got {raw_rr!r}")
        read_replicas = int(raw_rr or 0)
        total_instances = max(1, int(size_entry["instances"]) + read_replicas)
        pg_spec = {
            "instances": total_instances,
            "imageName": pg_image,
            "enableSuperuserAccess": False,
            "enablePDB": size_entry["ha"] or total_instances > 1,
            "postgresUID": 26,
            "postgresGID": 26,
            "seccompProfile": {"type": "RuntimeDefault"},
            "storage": {
                "storageClass": spec.get("storageClass", "longhorn"),
                "size": f"{size_entry['storageGiB']}Gi",
            },
            "postgresql": {
                "parameters": {
                    "max_connections": str(size_entry["maxConnections"]),
                    "log_statement": "ddl",
                    "pg_stat_statements.max": "5000",
                    "pg_stat_statements.track": "top",
                }
            },
            "resources": {
                "requests": {"cpu": str(size_entry["vcpu"]), "memory": f"{size_entry['memoryMiB']}Mi"},
                "limits": {"cpu": str(size_entry["vcpu"]), "memory": f"{size_entry['memoryMiB']}Mi"},
            },
        }
        if size_entry["ha"]:
            pg_spec["postgresql"]["synchronous"] = {"method": "any", "number": 1, "dataDurability": "required"}
        if spec.get("forkFromSnapshot"):
            snap_name = str(spec["forkFromSnapshot"]).strip()
            if not DNS_NAME_RE.fullmatch(snap_name):
                raise ValueError(f"Invalid forkFromSnapshot name {snap_name!r}")
            pg_spec["bootstrap"] = {
                "recovery": {
                    "volumeSnapshots": {
                        "storage": {
                            "name": snap_name,
                            "kind": "VolumeSnapshot",
                            "apiGroup": "snapshot.storage.k8s.io",
                        }
                    }
                }
            }
        elif spec.get("pitrTargetTime") and spec.get("sourceBackupPath"):
            barman_src = {
                "destinationPath": spec["sourceBackupPath"],
                "s3Credentials": {
                    "accessKeyId": {"name": spec.get("sourceBackupSecret", f"{name}-restore-s3"), "key": "ACCESS_KEY_ID"},
                    "secretAccessKey": {"name": spec.get("sourceBackupSecret", f"{name}-restore-s3"), "key": "ACCESS_SECRET_KEY"},
                },
            }
            if spec.get("sourceBackupEndpointURL"):
                barman_src["endpointURL"] = str(spec["sourceBackupEndpointURL"]).strip()
            pg_spec["bootstrap"] = {
                "recovery": {
                    "source": "origin-backup",
                    "recoveryTarget": {"targetTime": spec["pitrTargetTime"]},
                }
            }
            pg_spec["externalClusters"] = [{"name": "origin-backup", "barmanObjectStore": barman_src}]
        if spec.get("replicaOf"):
            src_cluster = str(spec["replicaOf"]).strip()
            if not DNS_NAME_RE.fullmatch(src_cluster):
                raise ValueError(f"Invalid replicaOf cluster name {src_cluster!r}")
            pg_spec["replica"] = {"enabled": True, "source": "primary-cluster"}
            pg_spec["externalClusters"] = [{
                "name": "primary-cluster",
                "connectionParameters": {"host": f"{src_cluster}-rw.{ns}.svc", "user": "streaming_replica", "sslmode": "require"},
            }]
        if size_entry.get("pitr") and spec.get("backupDestinationPath"):
            barman_dst = {
                "destinationPath": spec["backupDestinationPath"],
                "s3Credentials": {
                    "accessKeyId": {"name": spec.get("backupSecret", f"{name}-backup-s3"), "key": "ACCESS_KEY_ID"},
                    "secretAccessKey": {"name": spec.get("backupSecret", f"{name}-backup-s3"), "key": "ACCESS_SECRET_KEY"},
                },
                "wal": {"compression": "gzip"},
            }
            if spec.get("backupEndpointURL"):
                barman_dst["endpointURL"] = str(spec["backupEndpointURL"]).strip()
            pg_spec["backup"] = {
                "retentionPolicy": spec.get("retentionPolicy", "30d"),
                "barmanObjectStore": barman_dst,
            }
        pg_annotations = {}
        if extensions:
            pg_annotations["swirl-cloud.io/pg-extensions"] = ",".join(sorted(extensions))
        if spec.get("pgVersion"):
            pg_annotations["swirl-cloud.io/pg-version"] = str(spec["pgVersion"])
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
        if read_replicas > 0:
            docs.append({
                "apiVersion": "postgresql.cnpg.io/v1",
                "kind": "Pooler",
                "metadata": {"name": f"{name}-pooler-ro", "namespace": ns, "labels": labels},
                "spec": {
                    "cluster": {"name": name},
                    "instances": min(2, read_replicas),
                    "type": "ro",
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
        valkey_image = str(spec.get("image") or DEFAULT_VALKEY_IMAGE).strip()
        if not DIGEST_IMAGE_RE.fullmatch(valkey_image):
            raise ValueError(f"Valkey container image must be pinned to a 64-hex @sha256 digest: {valkey_image!r}")
        maxmem_mb = max(32, int(size_entry["memoryMiB"] * 0.75))
        password_secret = str(spec.get("passwordSecret") or "").strip()
        if password_secret and not DNS_NAME_RE.fullmatch(password_secret):
            raise ValueError(f"Invalid Valkey passwordSecret {password_secret!r}")
        valkey_container = {
            "name": "valkey",
            "image": valkey_image,
            "ports": [{"name": "redis", "containerPort": 6379}],
            "volumeMounts": [{"name": "data", "mountPath": "/data"}],
            "readinessProbe": {
                "tcpSocket": {"port": 6379},
                "initialDelaySeconds": 5,
                "periodSeconds": 10,
                "timeoutSeconds": 3,
            },
            "livenessProbe": {
                "tcpSocket": {"port": 6379},
                "initialDelaySeconds": 15,
                "periodSeconds": 20,
                "timeoutSeconds": 3,
            },
            "resources": {
                "requests": {"cpu": str(size_entry["vcpu"]), "memory": f"{size_entry['memoryMiB']}Mi"},
                "limits": {"cpu": str(size_entry["vcpu"]), "memory": f"{size_entry['memoryMiB']}Mi"},
            },
            "securityContext": {
                "allowPrivilegeEscalation": False,
                "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"]},
            },
        }
        if password_secret:
            valkey_container["command"] = [
                "sh", "-ec",
                f'exec valkey-server --dir /data --appendonly yes --maxmemory {maxmem_mb}mb --maxmemory-policy noeviction --requirepass "$VALKEY_PASSWORD"',
            ]
            valkey_container["envFrom"] = [{"secretRef": {"name": password_secret}}]
        else:
            valkey_container["args"] = [
                "--dir", "/data",
                "--appendonly", "yes",
                "--maxmemory", f"{maxmem_mb}mb",
                "--maxmemory-policy", "noeviction",
            ]
        valkey_labels = {**labels, "swirl-cloud.io/engine": "valkey"}
        return [
            {
                "apiVersion": "apps/v1",
                "kind": "StatefulSet",
                "metadata": {"name": name, "namespace": ns, "labels": valkey_labels},
                "spec": {
                    "serviceName": name,
                    "replicas": size_entry["instances"],
                    "selector": {"matchLabels": {"swirl-cloud.io/resource-id": resource["id"]}},
                    "template": {
                        "metadata": {"labels": valkey_labels},
                        "spec": {
                            "hostUsers": False,
                            "automountServiceAccountToken": False,
                            "securityContext": {
                                "runAsNonRoot": True,
                                "runAsUser": 999,
                                "runAsGroup": 1000,
                                "fsGroup": 1000,
                                "seccompProfile": {"type": "RuntimeDefault"},
                            },
                            "containers": [valkey_container],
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
            },
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": name, "namespace": ns, "labels": valkey_labels},
                "spec": {
                    "clusterIP": "None",
                    "selector": {"swirl-cloud.io/resource-id": resource["id"]},
                    "ports": [{"name": "redis", "port": 6379, "targetPort": 6379}],
                },
            },
        ]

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

    if kind in ("mariadb", "kafka", "rabbitmq", "nats", "opensearch", "qdrant"):
        engine_cfg = {
            "mariadb": (DEFAULT_MARIADB_IMAGE, 3306, "mysql", "/var/lib/mysql", 999, []),
            "kafka": (DEFAULT_KAFKA_IMAGE, 9092, "kafka", "/var/lib/kafka/data", 1000, []),
            "rabbitmq": (DEFAULT_RABBITMQ_IMAGE, 5672, "amqp", "/var/lib/rabbitmq", 999, []),
            "nats": (DEFAULT_NATS_IMAGE, 4222, "client", "/data", 1000, ["-js", "-sd", "/data"]),
            "opensearch": (DEFAULT_OPENSEARCH_IMAGE, 9200, "http", "/usr/share/opensearch/data", 1000, []),
            "qdrant": (DEFAULT_QDRANT_IMAGE, 6333, "http", "/qdrant/storage", 1000, []),
        }
        default_img, port, port_name, data_dir, run_uid, default_args = engine_cfg[kind]
        img = str(spec.get("image") or default_img).strip()
        if not DIGEST_IMAGE_RE.fullmatch(img):
            raise ValueError(f"{kind} image must be pinned to a 64-hex @sha256 digest: {img!r}")
        eng_labels = {**labels, "swirl-cloud.io/engine": kind}
        ctr = {
            "name": kind,
            "image": img,
            "ports": [{"name": port_name, "containerPort": port}],
            "volumeMounts": [{"name": "data", "mountPath": data_dir}, {"name": "tmp", "mountPath": "/tmp"}],
            "readinessProbe": {"tcpSocket": {"port": port}, "initialDelaySeconds": 10, "periodSeconds": 10, "timeoutSeconds": 3},
            "livenessProbe": {"tcpSocket": {"port": port}, "initialDelaySeconds": 20, "periodSeconds": 20, "timeoutSeconds": 3},
            "resources": {
                "requests": {"cpu": str(size_entry["vcpu"]), "memory": f"{size_entry['memoryMiB']}Mi"},
                "limits": {"cpu": str(size_entry["vcpu"]), "memory": f"{size_entry['memoryMiB']}Mi"},
            },
            "securityContext": {
                "allowPrivilegeEscalation": False,
                "readOnlyRootFilesystem": kind in ("nats", "qdrant"),
                "capabilities": {"drop": ["ALL"]},
            },
        }
        if default_args:
            ctr["args"] = default_args
        if kind == "mariadb":
            db_name = re.sub(r"[^a-z0-9_]+", "_", resource["name"].lower()).strip("_") or "app"
            ctr["env"] = [
                {"name": "MARIADB_RANDOM_ROOT_PASSWORD", "value": "yes"},
                {"name": "MARIADB_DATABASE", "value": db_name},
            ]
        if kind == "opensearch":
            ctr["env"] = [
                {"name": "discovery.type", "value": "single-node" if size_entry["instances"] == 1 else "zen"},
                {"name": "OPENSEARCH_JAVA_OPTS", "value": f"-Xms{max(512, size_entry['memoryMiB'] // 2)}m -Xmx{max(512, size_entry['memoryMiB'] // 2)}m"},
            ]
        if kind == "qdrant":
            ctr["env"] = [
                {"name": "QDRANT__STORAGE__STORAGE_PATH", "value": "/qdrant/storage/data"},
                {"name": "QDRANT__STORAGE__SNAPSHOTS_PATH", "value": "/qdrant/storage/snapshots"},
                {"name": "QDRANT__TELEMETRY_DISABLED", "value": "true"},
            ]
        return [
            {
                "apiVersion": "apps/v1",
                "kind": "StatefulSet",
                "metadata": {"name": name, "namespace": ns, "labels": eng_labels},
                "spec": {
                    "serviceName": name,
                    "replicas": size_entry["instances"],
                    "selector": {"matchLabels": {"swirl-cloud.io/resource-id": resource["id"]}},
                    "template": {
                        "metadata": {"labels": eng_labels},
                        "spec": {
                            "hostUsers": False,
                            "automountServiceAccountToken": False,
                            "securityContext": {
                                "runAsNonRoot": True,
                                "runAsUser": run_uid,
                                "runAsGroup": run_uid,
                                "fsGroup": run_uid,
                                "seccompProfile": {"type": "RuntimeDefault"},
                            },
                            "containers": [ctr],
                            "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "256Mi"}}],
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
            },
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": name, "namespace": ns, "labels": eng_labels},
                "spec": {
                    "clusterIP": "None",
                    "selector": {"swirl-cloud.io/resource-id": resource["id"]},
                    "ports": [{"name": port_name, "port": port, "targetPort": port}],
                },
            },
        ]

    if kind == "ferretdb":
        img = str(spec.get("image") or DEFAULT_FERRETDB_IMAGE).strip()
        if not DIGEST_IMAGE_RE.fullmatch(img):
            raise ValueError(f"ferretdb image must be pinned to a 64-hex @sha256 digest: {img!r}")
        pg_img = str(spec.get("postgresImage") or DEFAULT_CNPG_POSTGRES_IMAGE).strip()
        if not DIGEST_IMAGE_RE.fullmatch(pg_img):
            raise ValueError(f"ferretdb postgresImage must be pinned to a 64-hex @sha256 digest: {pg_img!r}")
        pg_name = f"{name}-pg"[:63].rstrip("-")
        eng_labels = {**labels, "swirl-cloud.io/engine": "ferretdb"}
        return [
            {
                "apiVersion": "postgresql.cnpg.io/v1",
                "kind": "Cluster",
                "metadata": {"name": pg_name, "namespace": ns, "labels": eng_labels},
                "spec": {
                    "instances": size_entry["instances"],
                    "imageName": pg_img,
                    "enableSuperuserAccess": False,
                    "storage": {
                        "storageClass": spec.get("storageClass", "longhorn"),
                        "size": f"{size_entry['storageGiB']}Gi",
                    },
                    "resources": {
                        "requests": {"cpu": str(size_entry["vcpu"]), "memory": f"{size_entry['memoryMiB']}Mi"},
                        "limits": {"cpu": str(size_entry["vcpu"]), "memory": f"{size_entry['memoryMiB']}Mi"},
                    },
                },
            },
            {
                "apiVersion": "apps/v1",
                "kind": "StatefulSet",
                "metadata": {"name": name, "namespace": ns, "labels": eng_labels},
                "spec": {
                    "serviceName": name,
                    "replicas": size_entry["instances"],
                    "selector": {"matchLabels": {"swirl-cloud.io/resource-id": resource["id"], "swirl-cloud.io/engine": "ferretdb"}},
                    "template": {
                        "metadata": {"labels": eng_labels},
                        "spec": {
                            "hostUsers": False,
                            "automountServiceAccountToken": False,
                            "securityContext": {
                                "runAsNonRoot": True,
                                "runAsUser": 1000,
                                "runAsGroup": 1000,
                                "fsGroup": 1000,
                                "seccompProfile": {"type": "RuntimeDefault"},
                            },
                            "containers": [{
                                "name": "ferretdb",
                                "image": img,
                                "ports": [{"name": "mongodb", "containerPort": 27017}],
                                "env": [
                                    {"name": "FERRETDB_LISTEN_ADDR", "value": ":27017"},
                                    {"name": "FERRETDB_TELEMETRY", "value": "disable"},
                                    {
                                        "name": "FERRETDB_POSTGRESQL_URL",
                                        "valueFrom": {"secretKeyRef": {"name": f"{pg_name}-app", "key": "uri"}},
                                    },
                                ],
                                "readinessProbe": {"tcpSocket": {"port": 27017}, "initialDelaySeconds": 5, "periodSeconds": 10, "timeoutSeconds": 3},
                                "livenessProbe": {"tcpSocket": {"port": 27017}, "initialDelaySeconds": 15, "periodSeconds": 15, "timeoutSeconds": 5, "failureThreshold": 4},
                                "resources": {
                                    "requests": {"cpu": "250m", "memory": "256Mi"},
                                    "limits": {"cpu": str(size_entry["vcpu"]), "memory": f"{min(1024, size_entry['memoryMiB'])}Mi"},
                                },
                                "securityContext": {
                                    "allowPrivilegeEscalation": False,
                                    "readOnlyRootFilesystem": True,
                                    "capabilities": {"drop": ["ALL"]},
                                },
                                "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
                            }],
                            "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}}],
                        },
                    },
                },
            },
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": name, "namespace": ns, "labels": eng_labels},
                "spec": {
                    "clusterIP": "None",
                    "selector": {"swirl-cloud.io/resource-id": resource["id"], "swirl-cloud.io/engine": "ferretdb"},
                    "ports": [{"name": "mongodb", "port": 27017, "targetPort": 27017}],
                },
            },
        ]

    if kind == "kubernetes":
        k8s_version = spec.get("version", "v1.36.4")
        cp_deploy = {"replicas": 2 if size_entry["workerNodes"] >= 3 else 1}
        if spec.get("oidcIssuerUrl"):
            cp_deploy["extraArgs"] = {
                "apiServer": [
                    f"--oidc-issuer-url={spec['oidcIssuerUrl']}",
                    f"--oidc-client-id={spec.get('oidcClientId', 'swirl-k8s-oidc')}",
                    "--oidc-username-claim=email",
                    "--oidc-groups-claim=groups",
                ]
            }
        docs = [
            {
                "apiVersion": "kamaji.clastix.io/v1alpha1",
                "kind": "TenantControlPlane",
                "metadata": {"name": name, "namespace": ns, "labels": labels},
                "spec": {
                    "dataStore": str(spec.get("dataStore", "default")),
                    "controlPlane": {
                        "deployment": cp_deploy,
                        "service": {"serviceType": "ClusterIP"},
                    },
                    "kubernetes": {
                        "version": k8s_version,
                        "kubelet": {"cgroupfs": "systemd"},
                    },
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
                    "selector": {"matchLabels": {"cluster.x-k8s.io/cluster-name": name, "swirl-cloud.io/node-pool": "default"}},
                    "template": {
                        "metadata": {"labels": {**labels, "cluster.x-k8s.io/cluster-name": name, "swirl-cloud.io/node-pool": "default"}},
                        "spec": {
                            "clusterName": name,
                            "version": k8s_version,
                            "bootstrap": {
                                "configRef": {
                                    "apiVersion": "bootstrap.cluster.x-k8s.io/v1beta1",
                                    "kind": "KubeadmConfigTemplate",
                                    "name": f"{name}-bootstrap",
                                },
                            },
                            "infrastructureRef": {
                                "apiVersion": "infrastructure.cluster.x-k8s.io/v1alpha1",
                                "kind": "KubevirtMachineTemplate",
                                "name": f"{name}-worker-{size_entry['workerVcpu']}x{size_entry['workerMemoryMiB']}",
                            },
                        },
                    },
                },
            },
        ]
        for pool in (spec.get("nodePools") or []):
            pname = _k8s_name(str(pool.get("name") or "pool"))
            pool_labels = {
                **labels,
                "cluster.x-k8s.io/cluster-name": name,
                "swirl-cloud.io/node-pool": pname,
                **(pool.get("labels") or {}),
            }
            pool_ann = {}
            if int(pool.get("gpus") or 0) > 0:
                pool_ann["swirl-cloud.io/gpus-per-node"] = str(int(pool["gpus"]))
            docs.append({
                "apiVersion": "cluster.x-k8s.io/v1beta1",
                "kind": "MachineDeployment",
                "metadata": {
                    "name": f"{name}-pool-{pname}",
                    "namespace": ns,
                    "labels": pool_labels,
                    **({"annotations": pool_ann} if pool_ann else {}),
                },
                "spec": {
                    "clusterName": name,
                    "replicas": int(pool.get("replicas", 1)),
                    "selector": {"matchLabels": {"cluster.x-k8s.io/cluster-name": name, "swirl-cloud.io/node-pool": pname}},
                    "template": {
                        "metadata": {"labels": pool_labels},
                        "spec": {
                            "clusterName": name,
                            "version": k8s_version,
                            "bootstrap": {
                                "configRef": {
                                    "apiVersion": "bootstrap.cluster.x-k8s.io/v1beta1",
                                    "kind": "KubeadmConfigTemplate",
                                    "name": f"{name}-bootstrap",
                                },
                            },
                            "infrastructureRef": {
                                "apiVersion": "infrastructure.cluster.x-k8s.io/v1alpha1",
                                "kind": "KubevirtMachineTemplate",
                                "name": f"{name}-pool-{pname}-{pool.get('vcpu', 2)}x{pool.get('memoryMiB', 4096)}",
                            },
                        },
                    },
                },
            })
        return docs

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
        raw_cache_gib = spec.get("cacheVolumeGiB")
        if isinstance(raw_cache_gib, bool) or (raw_cache_gib is not None and int(raw_cache_gib) < 0):
            raise ValueError(f"Invalid cacheVolumeGiB {raw_cache_gib!r}")
        cache_gib = int(raw_cache_gib or 0)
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
        visibility = str(spec.get("visibility", "public")).strip().lower()
        if visibility not in ("public", "private", "internal"):
            raise ValueError(f"Unsupported loadbalancer visibility {visibility!r}")
        ports = spec.get("ports") or [{"name": "https", "protocol": "TCP", "port": 443, "targetPort": 443}]
        svc_ports = []
        for p in ports:
            proto = str(p.get("protocol", "TCP")).upper()
            if proto not in ALLOWED_FIREWALL_PROTOCOLS:
                raise ValueError(f"Unsupported loadbalancer protocol {proto!r}")
            raw_port = p["port"]
            raw_target = p.get("targetPort", raw_port)
            if isinstance(raw_port, bool) or isinstance(raw_target, bool):
                raise ValueError("Loadbalancer port and targetPort must be integers, not bool")
            port_num, target_num = int(raw_port), int(raw_target)
            if not (1 <= port_num <= 65535) or not (1 <= target_num <= 65535):
                raise ValueError(f"Loadbalancer port out of range: {port_num}->{target_num}")
            svc_ports.append({
                "name": str(p.get("name", f"p{port_num}")),
                "protocol": proto,
                "port": port_num,
                "targetPort": target_num,
            })
        target_selector = dict(spec.get("targetSelector") or {"swirl-cloud.io/project": resource["project_id"]})
        mode = str(spec.get("mode") or ("l7" if spec.get("hostname") or size_entry.get("family") == "l7" else "l4")).strip().lower()
        if mode not in ("l4", "l7"):
            raise ValueError(f"Unsupported loadbalancer mode {mode!r}; expected l4 or l7")
        svc_spec = {
            "type": "LoadBalancer" if (visibility == "public" and mode == "l4") else "ClusterIP",
            "selector": target_selector,
            "ports": svc_ports,
        }
        if spec.get("dualStack") is True:
            svc_spec["ipFamilyPolicy"] = "PreferDualStack"
        if svc_spec["type"] == "LoadBalancer":
            svc_spec["externalTrafficPolicy"] = "Local"
        annotations = {
            "swirl-cloud.io/lb-mode": mode,
            "swirl-cloud.io/health-check-path": str(spec.get("healthCheckPath", "/healthz")),
        }
        if spec.get("stickySessions") is True:
            annotations["traefik.ingress.kubernetes.io/service.sticky.cookie"] = "true"
            annotations["traefik.ingress.kubernetes.io/service.sticky.cookie.httponly"] = "true"
            annotations["traefik.ingress.kubernetes.io/service.sticky.cookie.secure"] = "true"
        if spec.get("floatingIpId"):
            annotations["ovn.kubernetes.io/eip"] = _k8s_name(spec["floatingIpId"])
        docs = [{
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": name, "namespace": ns, "labels": labels, "annotations": annotations},
            "spec": svc_spec,
        }]
        if mode == "l7" and spec.get("hostname"):
            host = str(spec["hostname"]).strip().lower()
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", host):
                raise ValueError(f"Invalid loadbalancer hostname {host!r}")
            ing_annotations = {
                "traefik.ingress.kubernetes.io/router.entrypoints": "websecure",
                "traefik.ingress.kubernetes.io/router.tls": "true",
                "cert-manager.io/cluster-issuer": str(spec.get("tlsIssuer", "letsencrypt-prod")),
            }
            docs.append({
                "apiVersion": "networking.k8s.io/v1",
                "kind": "Ingress",
                "metadata": {"name": name, "namespace": ns, "labels": labels, "annotations": ing_annotations},
                "spec": {
                    "ingressClassName": "traefik",
                    "tls": [{"hosts": [host], "secretName": f"{name}-tls"}],
                    "rules": [{
                        "host": host,
                        "http": {
                            "paths": [{
                                "path": str(spec.get("pathPrefix", "/")),
                                "pathType": "Prefix",
                                "backend": {"service": {"name": name, "port": {"number": svc_ports[0]["port"]}}},
                            }]
                        },
                    }],
                },
            })
        return docs

    if kind == "public_ip":
        annotations = {
            "swirl-cloud.io/block-smtp-port-25": "false" if spec.get("allowSmtpPort25") is True else "true",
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
    if peering.get("endpoint_port") is not None:
        raw_ep = peering["endpoint_port"]
        if isinstance(raw_ep, bool) or not (1 <= int(raw_ep) <= 65535):
            raise ValueError(f"Invalid peering endpoint_port {raw_ep!r}")
        ingress_rule["ports"] = [{"protocol": "TCP", "port": int(raw_ep)}]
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


def render_live_migration_manifest(resource, *, migration_id=None):
    """Render a KubeVirt VirtualMachineInstanceMigration to evacuate a running VM cleanly."""
    if resource["kind"] != "vm":
        raise ValueError(f"Live migration applies only to 'vm' resources, not {resource['kind']!r}")
    ns = tenant_namespace(resource["org_id"], resource["project_id"])
    vmi_name = _k8s_name(resource["id"])
    mig_name = _k8s_name(migration_id or f"{resource['id']}-migrate")
    labels = {
        **_labels(resource),
        "swirl-cloud.io/migration-id": str(migration_id or mig_name),
    }
    return {
        "apiVersion": "kubevirt.io/v1",
        "kind": "VirtualMachineInstanceMigration",
        "metadata": {"name": mig_name, "namespace": ns, "labels": labels},
        "spec": {"vmiName": vmi_name},
    }


class InMemoryCozystackDriver:
    """In-memory Cozystack/Kubernetes driver for offline reconciliation and crash tests."""

    def __init__(self):
        self.applied = {}  # resource_id -> list[manifest dict]
        self.snapshots = {}  # snapshot_id -> manifest dict
        self.peerings = {}  # peering_id -> NetworkPolicy dict
        self.migrations = []  # list[VirtualMachineInstanceMigration dict]
        self.step_calls = []

    def apply(self, resource, size_entry, quota=None):
        manifests = render_manifests(resource, size_entry)
        self.applied[resource["id"]] = manifests
        self.step_calls.append(("apply", resource["id"], resource["kind"]))
        return manifests

    def apply_snapshot(self, snapshot, source_resource):
        manifest = render_snapshot_manifest(snapshot, source_resource)
        self.snapshots[snapshot["id"]] = manifest
        self.step_calls.append(("apply_snapshot", snapshot["id"], source_resource["kind"]))
        return manifest

    def apply_peering(self, peering, source_net, target_net):
        policy = render_peering_policy(peering, source_net, target_net)
        self.peerings[peering["id"]] = policy
        self.step_calls.append(("apply_peering", peering["id"], "network"))
        return policy

    def trigger_live_migration(self, resource, *, migration_id=None):
        manifest = render_live_migration_manifest(resource, migration_id=migration_id)
        self.migrations.append(manifest)
        self.step_calls.append(("live_migrate", resource["id"], resource["kind"]))
        return manifest

    def apply_tenant_manifests(self, org_id, project_id, manifests, *, required_apis=(), quota=None):
        ns = tenant_namespace(org_id, project_id)
        self.tenant_manifests = getattr(self, "tenant_manifests", [])
        for doc in manifests:
            if (doc.get("metadata") or {}).get("namespace") != ns:
                raise ValueError(f"Refused manifest outside tenant namespace {ns!r}")
            self.tenant_manifests.append(doc)
        self.step_calls.append(("apply_tenant_manifests", ns, str(len(manifests))))
        return list(manifests)

    def verify(self, resource):
        self.step_calls.append(("verify", resource["id"], resource["kind"]))
        return resource["id"] in self.applied

    def delete(self, resource_id):
        self.step_calls.append(("delete", resource_id, "any"))
        self.applied.pop(resource_id, None)

    def live_resource_ids(self):
        return set(self.applied.keys())

    def capabilities(self):
        """Sandbox: every kind validates and renders; nothing reaches a cluster."""
        return {kind: {"available": True, "missing": []} for kind in sorted(PRIMARY_OBJECT)}

    def inspect_resource(self, resource):
        return None

    def list_cluster_nodes(self):
        return []


# (apiVersion, kind) -> (plural, namespaced) for every object render_manifests() emits.
RESOURCE_TYPES = {
    ("v1", "Namespace"): ("namespaces", False),
    ("v1", "ResourceQuota"): ("resourcequotas", True),
    ("v1", "ConfigMap"): ("configmaps", True),
    ("v1", "PersistentVolumeClaim"): ("persistentvolumeclaims", True),
    ("v1", "Service"): ("services", True),
    ("networking.k8s.io/v1", "NetworkPolicy"): ("networkpolicies", True),
    ("networking.k8s.io/v1", "Ingress"): ("ingresses", True),
    ("apps/v1", "Deployment"): ("deployments", True),
    ("apps/v1", "StatefulSet"): ("statefulsets", True),
    ("batch/v1", "Job"): ("jobs", True),
    ("kueue.x-k8s.io/v1beta1", "LocalQueue"): ("localqueues", True),
    ("external-secrets.io/v1", "ExternalSecret"): ("externalsecrets", True),
    ("kubevirt.io/v1", "VirtualMachine"): ("virtualmachines", True),
    ("kubevirt.io/v1", "VirtualMachineInstance"): ("virtualmachineinstances", True),
    ("kubevirt.io/v1", "VirtualMachineInstanceMigration"): ("virtualmachineinstancemigrations", True),
    ("snapshot.kubevirt.io/v1beta1", "VirtualMachineSnapshot"): ("virtualmachinesnapshots", True),
    ("snapshot.storage.k8s.io/v1", "VolumeSnapshot"): ("volumesnapshots", True),
    ("cdi.kubevirt.io/v1beta1", "DataVolume"): ("datavolumes", True),
    ("kubeovn.io/v1", "Subnet"): ("subnets", False),
    ("kubeovn.io/v1", "OvnEip"): ("ovn-eips", False),
    ("postgresql.cnpg.io/v1", "Cluster"): ("clusters", True),
    ("postgresql.cnpg.io/v1", "Pooler"): ("poolers", True),
    ("clickhouse.altinity.com/v1", "ClickHouseInstallation"): ("clickhouseinstallations", True),
    ("kamaji.clastix.io/v1alpha1", "TenantControlPlane"): ("tenantcontrolplanes", True),
    ("cluster.x-k8s.io/v1beta1", "MachineDeployment"): ("machinedeployments", True),
    ("objectstorage.k8s.io/v1alpha1", "BucketClaim"): ("bucketclaims", True),
}

# The object whose presence confirms a resource exists, per resource kind.
PRIMARY_OBJECT = {
    "vm": ("kubevirt.io/v1", "VirtualMachine"),
    "runner": ("kubevirt.io/v1", "VirtualMachineInstance"),
    "volume": ("v1", "PersistentVolumeClaim"),
    "network": ("kubeovn.io/v1", "Subnet"),
    "firewall": ("networking.k8s.io/v1", "NetworkPolicy"),
    "postgres": ("postgresql.cnpg.io/v1", "Cluster"),
    "valkey": ("apps/v1", "StatefulSet"),
    "clickhouse": ("clickhouse.altinity.com/v1", "ClickHouseInstallation"),
    "mariadb": ("apps/v1", "StatefulSet"),
    "kafka": ("apps/v1", "StatefulSet"),
    "rabbitmq": ("apps/v1", "StatefulSet"),
    "nats": ("apps/v1", "StatefulSet"),
    "opensearch": ("apps/v1", "StatefulSet"),
    "qdrant": ("apps/v1", "StatefulSet"),
    "ferretdb": ("apps/v1", "StatefulSet"),
    "kubernetes": ("kamaji.clastix.io/v1alpha1", "TenantControlPlane"),
    "bucket": ("objectstorage.k8s.io/v1alpha1", "BucketClaim"),
    "loadbalancer": ("v1", "Service"),
    "public_ip": ("kubeovn.io/v1", "OvnEip"),
}

# Operator APIs (CRDs) each resource kind needs beyond built-in Kubernetes; a live
# order for a kind whose API the cluster does not serve is refused.
KIND_REQUIRED_APIS = {
    "vm": ["cdi.kubevirt.io/v1beta1", "kubevirt.io/v1"],
    "runner": ["kubevirt.io/v1"],
    "volume": [],
    "firewall": [],
    "valkey": [],
    "mariadb": [],
    "kafka": [],
    "rabbitmq": [],
    "nats": [],
    "opensearch": [],
    "qdrant": [],
    "ferretdb": ["postgresql.cnpg.io/v1"],
    "loadbalancer": [],
    "network": ["kubeovn.io/v1"],
    "public_ip": ["kubeovn.io/v1"],
    "postgres": ["postgresql.cnpg.io/v1"],
    "clickhouse": ["clickhouse.altinity.com/v1"],
    "kubernetes": ["cluster.x-k8s.io/v1beta1", "kamaji.clastix.io/v1alpha1"],
    "bucket": ["objectstorage.k8s.io/v1alpha1"],
}
BUILTIN_APIS = frozenset({"v1", "apps/v1", "networking.k8s.io/v1"})

FIELD_MANAGER = "swirl-cloud-control-plane"
MANAGED_SELECTOR = "app.kubernetes.io/managed-by=swirl-cloud-control-plane"


class DriverCapabilityError(RuntimeError):
    """Raised when the cluster lacks the API (CRD) a resource kind needs."""


def _is_core(api_version):
    return api_version in BUILTIN_APIS


def _collection_path(api_version, plural, namespace=None):
    prefix = f"/api/{api_version}" if api_version == "v1" else f"/apis/{api_version}"
    if namespace:
        return f"{prefix}/namespaces/{namespace}/{plural}"
    return f"{prefix}/{plural}"


def tenant_namespace_manifests(org_id, project_id, quota=None):
    """Namespace, baseline isolation and optional ResourceQuota every tenant project gets."""
    ns = tenant_namespace(org_id, project_id)
    labels = {
        "app.kubernetes.io/managed-by": "swirl-cloud-control-plane",
        "swirl-cloud.io/org": org_id,
        "swirl-cloud.io/project": project_id,
        "swirl-cloud.io/tenant": "true",
    }
    docs = [
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": ns,
                "labels": {
                    **labels,
                    # KubeVirt's virt-launcher pods need baseline; restricted is
                    # reported so workloads that could tighten are visible.
                    "pod-security.kubernetes.io/enforce": "baseline",
                    "pod-security.kubernetes.io/warn": "restricted",
                    "pod-security.kubernetes.io/audit": "restricted",
                },
            },
        },
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "default-deny-ingress", "namespace": ns, "labels": labels},
            "spec": {"podSelector": {}, "policyTypes": ["Ingress"]},
        },
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "tenant-default-deny", "namespace": ns, "labels": labels},
            "spec": {
                "podSelector": {},
                "policyTypes": ["Ingress"],
                "ingress": [
                    {"from": [{"podSelector": {}}]},
                    # Allow CloudNativePG operator in cnpg-system to poll instance status (:8000).
                    {
                        "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "cnpg-system"}}}],
                        "ports": [{"protocol": "TCP", "port": 8000}],
                    },
                    # Allow platform Prometheus in infra to scrape tenant DB exporters (:9187, :9121).
                    {
                        "from": [{
                            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "infra"}},
                            "podSelector": {"matchLabels": {"app": "prometheus"}},
                        }],
                        "ports": [{"protocol": "TCP", "port": 9187}, {"protocol": "TCP", "port": 9121}],
                    },
                ],
            },
        },
    ]
    if quota:
        limits = quota.get("limits", quota) if isinstance(quota, dict) else {}
        hard = {}
        if limits.get("vcpu") is not None:
            hard["requests.cpu"] = str(int(limits["vcpu"]))
            hard["limits.cpu"] = str(int(limits["vcpu"]))
        if limits.get("memory_mib") is not None:
            hard["requests.memory"] = f"{int(limits['memory_mib'])}Mi"
            hard["limits.memory"] = f"{int(limits['memory_mib'])}Mi"
        if limits.get("volume_gib") is not None:
            hard["requests.storage"] = f"{int(limits['volume_gib'])}Gi"
        if limits.get("resources") is not None:
            hard["persistentvolumeclaims"] = str(int(limits["resources"]))
        if limits.get("loadbalancers") is not None:
            hard["services.loadbalancers"] = str(int(limits["loadbalancers"]))
        if hard:
            docs.append({
                "apiVersion": "v1",
                "kind": "ResourceQuota",
                "metadata": {"name": "tenant-quota", "namespace": ns, "labels": labels},
                "spec": {"hard": hard},
            })
    return docs


class _ApiError(RuntimeError):
    def __init__(self, message, status_code):
        super().__init__(message)
        self.status_code = status_code


class KubectlCliClient:
    """Workstation fallback for the CLI: the same _request interface through the local kubectl.

    GET and DELETE use ``kubectl get|delete --raw``; server-side apply uses
    ``kubectl apply --server-side`` with the same field manager.
    """

    def __init__(self, kubectl="kubectl"):
        self.kubectl = kubectl

    def _run(self, args, payload=None):
        kw = {"capture_output": True, "text": True, "check": False, "timeout": 60}
        if payload is not None:
            kw["input"] = payload
        else:
            kw["stdin"] = subprocess.DEVNULL
        try:
            result = subprocess.run([self.kubectl, *args], **kw)
        except subprocess.TimeoutExpired:
            raise _ApiError(f"kubectl {args[0]} timed out after 60s", 504) from None
        if result.returncode != 0:
            err = result.stderr.strip()
            status = 404 if ("NotFound" in err or "not found" in err.lower()) else 500
            raise _ApiError(f"kubectl {args[0]} failed: {err[:240]}", status)
        return result.stdout

    def _request(self, method, path, body=None, *, content_type="application/json", expect_json=True):
        if method == "GET":
            out = self._run(["get", "--raw", path])
            return json.loads(out) if expect_json and out else out
        if method == "DELETE":
            self._run(["delete", "--raw", path])
            return {}
        if method == "PATCH" and content_type == "application/apply-patch+yaml":
            self._run(["apply", "--server-side", "--force-conflicts", f"--field-manager={FIELD_MANAGER}", "-f", "-"],
                      payload=json.dumps(body))
            return body
        raise ValueError(f"KubectlCliClient does not support {method} {content_type}")


class KubectlCozystackDriver:
    """Reconciles rendered Cozystack/Kubernetes manifests against the live cluster API.

    Talks to the Kubernetes API directly (server-side apply), so the control-plane
    image needs no kubectl binary. ``client`` is any object with
    ``_request(method, path, body=None, *, content_type=..., expect_json=True)``
    raising an exception carrying ``status_code`` on HTTP errors, such as
    ``live_k8s_ops.LiveK8sClient``. Kinds whose API group is not installed are
    refused with DriverCapabilityError instead of half-applying.
    """

    # Discovery answers are kept this long, so an operator installed later is
    # picked up without restarting the control plane.
    API_CACHE_SECONDS = 300

    def __init__(self, client=None):
        if client is None:
            if os.environ.get("KUBERNETES_SERVICE_HOST"):
                import live_k8s_ops  # imported lazily: the sandbox driver never needs it
                client = live_k8s_ops.LiveK8sClient()
            else:
                client = KubectlCliClient()
        self.client = client
        self._api_cache = {}

    # -- discovery -----------------------------------------------------------
    def _api_available(self, api_version):
        if _is_core(api_version):
            return True
        cached = self._api_cache.get(api_version)
        if cached and time.monotonic() - cached[1] < self.API_CACHE_SECONDS:
            return cached[0]
        try:
            self.client._request("GET", f"/apis/{api_version}")
            served = True
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "status_code", None) != 404:
                raise
            served = False
        self._api_cache[api_version] = (served, time.monotonic())
        return served

    def capabilities(self):
        """Return {kind: {"available": bool, "missing": [apiVersion, ...]}} for every resource kind."""
        out = {}
        for kind in sorted(PRIMARY_OBJECT):
            missing = [api for api in KIND_REQUIRED_APIS.get(kind, []) if not self._api_available(api)]
            out[kind] = {"available": not missing, "missing": missing}
        return out

    def _require_apis(self, kind, manifests):
        needed = set(KIND_REQUIRED_APIS.get(kind, [])) | {
            m["apiVersion"] for m in manifests if not _is_core(m["apiVersion"])
        }
        missing = sorted(api for api in needed if not self._api_available(api))
        if missing:
            raise DriverCapabilityError(
                f"Cannot provision {kind!r}: the cluster does not serve {', '.join(missing)}; "
                "install the operator first (TODO §67 C)"
            )

    # -- object helpers ------------------------------------------------------
    def _object_path(self, manifest):
        key = (manifest["apiVersion"], manifest["kind"])
        if key not in RESOURCE_TYPES:
            raise ValueError(f"Unregistered manifest type {key}")
        plural, namespaced = RESOURCE_TYPES[key]
        ns = manifest["metadata"].get("namespace") if namespaced else None
        return f"{_collection_path(manifest['apiVersion'], plural, ns)}/{manifest['metadata']['name']}"

    def _server_side_apply(self, manifest):
        self.client._request(
            "PATCH",
            f"{self._object_path(manifest)}?fieldManager={FIELD_MANAGER}&force=true",
            manifest,
            content_type="application/apply-patch+yaml",
        )

    def _list(self, api_version, plural, selector):
        path = f"{_collection_path(api_version, plural)}?labelSelector={quote(selector, safe='=,')}"
        return (self.client._request("GET", path) or {}).get("items") or []

    # -- driver interface ----------------------------------------------------
    def apply(self, resource, size_entry, quota=None):
        manifests = render_manifests(resource, size_entry)
        self._require_apis(resource["kind"], manifests)
        for doc in tenant_namespace_manifests(resource["org_id"], resource["project_id"], quota=quota):
            self._server_side_apply(doc)
        for doc in manifests:
            self._server_side_apply(doc)
        return manifests

    def apply_snapshot(self, snapshot, source_resource):
        manifest = render_snapshot_manifest(snapshot, source_resource)
        api_ver = manifest["apiVersion"]
        if not self._api_available(api_ver):
            raise DriverCapabilityError(
                f"Cannot create {manifest['kind']}: cluster does not serve {api_ver}"
            )
        self._server_side_apply(manifest)
        return manifest

    def apply_peering(self, peering, source_net, target_net):
        policy = render_peering_policy(peering, source_net, target_net)
        self._server_side_apply(policy)
        return policy

    def trigger_live_migration(self, resource, *, migration_id=None):
        manifest = render_live_migration_manifest(resource, migration_id=migration_id)
        if not self._api_available("kubevirt.io/v1"):
            raise DriverCapabilityError(
                "Cannot trigger live migration: cluster does not serve kubevirt.io/v1"
            )
        self._server_side_apply(manifest)
        return manifest

    def apply_tenant_manifests(self, org_id, project_id, manifests, *, required_apis=(), quota=None):
        """Server-side apply validated tenant-scoped manifests (e.g. WireGuard VPN or code-server)."""
        ns = tenant_namespace(org_id, project_id)
        needed = set(required_apis) | {
            m["apiVersion"] for m in manifests if not _is_core(m["apiVersion"])
        }
        missing = sorted(api for api in needed if not self._api_available(api))
        if missing:
            raise DriverCapabilityError(
                f"Cannot apply tenant manifests: cluster does not serve {', '.join(missing)}"
            )
        for doc in manifests:
            meta = doc.get("metadata") or {}
            if meta.get("namespace") != ns:
                raise ValueError(f"Refused manifest outside tenant namespace {ns!r}: {meta.get('namespace')!r}")
            labels = meta.get("labels") or {}
            if labels.get("app.kubernetes.io/managed-by") != FIELD_MANAGER:
                raise ValueError(f"Refused manifest without {MANAGED_SELECTOR}")
        for doc in tenant_namespace_manifests(org_id, project_id, quota=quota):
            self._server_side_apply(doc)
        for doc in manifests:
            self._server_side_apply(doc)
        return list(manifests)

    def verify(self, resource):
        api_version, kind = PRIMARY_OBJECT[resource["kind"]]
        if not self._api_available(api_version):
            return False
        plural, namespaced = RESOURCE_TYPES[(api_version, kind)]
        ns = tenant_namespace(resource["org_id"], resource["project_id"]) if namespaced else None
        path = f"{_collection_path(api_version, plural, ns)}/{_k8s_name(resource['id'])}"
        try:
            obj = self.client._request("GET", path)
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "status_code", None) == 404:
                return False
            raise
        labels = ((obj or {}).get("metadata") or {}).get("labels") or {}
        return labels.get("swirl-cloud.io/resource-id") == resource["id"]

    def inspect_resource(self, resource):
        """Fetch live primary K8s object (and VMI secondary for VMs) for status/endpoint sync."""
        api_version, kind = PRIMARY_OBJECT[resource["kind"]]
        if not self._api_available(api_version):
            return None
        plural, namespaced = RESOURCE_TYPES[(api_version, kind)]
        ns = tenant_namespace(resource["org_id"], resource["project_id"]) if namespaced else None
        name = _k8s_name(resource["id"])
        path = f"{_collection_path(api_version, plural, ns)}/{name}"
        try:
            primary = self.client._request("GET", path)
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "status_code", None) == 404:
                return None
            raise
        if resource["kind"] != "vm":
            return {"primary": primary, "secondary": None}
        secondary = None
        vmi_path = f"{_collection_path('kubevirt.io/v1', 'virtualmachineinstances', ns)}/{name}"
        try:
            secondary = self.client._request("GET", vmi_path)
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "status_code", None) != 404:
                raise
        return {"primary": primary, "secondary": secondary}

    def list_cluster_nodes(self):
        """List Kubernetes cluster nodes for live host capacity synchronization."""
        return (self.client._request("GET", "/api/v1/nodes") or {}).get("items") or []

    def delete(self, resource_id):
        if not RESOURCE_ID_RE.fullmatch(str(resource_id or "")):
            raise ValueError(f"Invalid resource_id {resource_id!r}")
        selector = f"swirl-cloud.io/resource-id={resource_id}"
        for (api_version, kind), (plural, namespaced) in RESOURCE_TYPES.items():
            if kind in ("Namespace", "ResourceQuota") or not self._api_available(api_version):
                continue
            for item in self._list(api_version, plural, selector):
                meta = item.get("metadata") or {}
                labels = meta.get("labels") or {}
                # Skip controller-owned children (e.g. CDI-managed DataVolume/PVC or CNPG pods)
                # whose ownerReferences garbage-collect them automatically with the parent resource.
                if labels.get("app.kubernetes.io/managed-by") != FIELD_MANAGER:
                    continue
                ns = meta.get("namespace") if namespaced else None
                path = f"{_collection_path(api_version, plural, ns)}/{meta['name']}"
                try:
                    self.client._request("DELETE", path)
                except Exception as exc:  # noqa: BLE001
                    if getattr(exc, "status_code", None) != 404:
                        raise

    def live_resource_ids(self):
        ids = set()
        skip_kinds = (
            "Namespace", "ResourceQuota", "VirtualMachineSnapshot",
            "VolumeSnapshot", "VirtualMachineInstanceMigration",
            "Job", "LocalQueue",
        )
        for (api_version, kind), (plural, _namespaced) in RESOURCE_TYPES.items():
            if kind in skip_kinds or not self._api_available(api_version):
                continue
            for item in self._list(api_version, plural, MANAGED_SELECTOR):
                rid = ((item.get("metadata") or {}).get("labels") or {}).get("swirl-cloud.io/resource-id")
                if rid:
                    ids.add(rid)
        return ids
