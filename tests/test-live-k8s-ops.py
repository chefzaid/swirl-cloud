#!/usr/bin/env python3
"""Unit and HTTP API tests for real live Kubernetes, Argo CD, and Longhorn operations (TODO §67 B)."""

from __future__ import annotations

from http.server import ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import live_k8s_ops  # noqa: E402

SPEC = importlib.util.spec_from_file_location("cloud_api_live_test", ROOT / "scripts/cloud-api.py")
cloud_api = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(cloud_api)


def make_mock_k8s():
    calls: list[tuple[str, str, dict | None]] = []

    def transport(method: str, path: str, body: dict | None, content_type: str | None) -> tuple[int, str]:
        calls.append((method, path, body))
        if method == "GET" and path == "/api/v1/nodes":
            return 200, json.dumps({"items": [{
                "metadata": {"name": "node-01"},
                "status": {
                    "conditions": [{"type": "Ready", "status": "True"}],
                    "nodeInfo": {"kubeletVersion": "v1.36.6+k3s1", "osImage": "Ubuntu 26.04", "architecture": "amd64"},
                    "allocatable": {"cpu": "16", "memory": "128Gi"},
                },
            }]})
        if method == "GET" and path == "/apis/apps/v1/namespaces/apps/deployments/demo-api":
            return 200, json.dumps({
                "metadata": {"namespace": "apps", "name": "demo-api", "generation": 5, "creationTimestamp": "2026-12-01T00:00:00Z"},
                "spec": {
                    "replicas": 2,
                    "template": {"spec": {
                        "containers": [{
                            "name": "api",
                            "image": "registry.example.eu/swirl/demo:v1@sha256:abcdef",
                            "env": [
                                {"name": "SPRING_PROFILES_ACTIVE", "valueFrom": {"configMapKeyRef": {"name": "prod-cfg", "key": "profile"}}},
                                {"name": "PROD_ONLY_FLAG", "value": "SECRET-PROD-CANARY"},
                            ],
                        }],
                    }},
                },
                "status": {"observedGeneration": 5, "readyReplicas": 2, "updatedReplicas": 2},
            })
        if method == "GET" and path == "/apis/apps/v1/namespaces/apps-int/deployments/demo-api":
            return 200, json.dumps({
                "metadata": {"namespace": "apps-int", "name": "demo-api", "generation": 4, "creationTimestamp": "2026-12-01T00:00:00Z"},
                "spec": {
                    "replicas": 1,
                    "strategy": {"type": "RollingUpdate", "rollingUpdate": {"maxSurge": "25%", "maxUnavailable": "25%"}},
                    "template": {"spec": {
                        "serviceAccountName": "demo-sa",
                        "securityContext": {"runAsNonRoot": True},
                        "containers": [{
                            "name": "api",
                            "image": "registry.example.eu/swirl/demo:v1@sha256:abcdef",
                            "ports": [{"containerPort": 8080, "protocol": "TCP"}],
                            "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"cpu": "500m", "memory": "512Mi"}},
                            "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8080}},
                            "securityContext": {"runAsNonRoot": True, "readOnlyRootFilesystem": True, "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                            "env": [
                                {"name": "SPRING_PROFILES_ACTIVE", "value": "DO-NOT-LEAK-THIS-LITERAL-VALUE"},
                                {"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "demo-db", "key": "password"}}},
                            ],
                            "envFrom": [{"secretRef": {"name": "demo-env"}}],
                        }],
                        "volumes": [{"name": "tmp", "emptyDir": {}}],
                    }},
                },
                "status": {"observedGeneration": 4, "readyReplicas": 1, "updatedReplicas": 1},
            })
        if method == "GET" and path.startswith("/apis/apps/v1/") and "deployments" in path:
            return 200, json.dumps({"items": [
                {
                    "metadata": {"namespace": "apps-int", "name": "demo-api", "creationTimestamp": "2026-12-01T00:00:00Z"},
                    "spec": {"replicas": 1, "template": {"spec": {"containers": [{"image": "registry.local/demo:v1@sha256:abc"}]}}},
                    "status": {"readyReplicas": 1, "availableReplicas": 1},
                },
                {
                    "metadata": {"namespace": "apps", "name": "demo-prod", "creationTimestamp": "2026-12-01T00:00:00Z"},
                    "spec": {"replicas": 2, "template": {"spec": {"containers": [{"image": "registry.local/demo:v1@sha256:abc"}]}}},
                    "status": {"readyReplicas": 2, "availableReplicas": 2},
                },
            ]})
        if method == "GET" and path.startswith("/apis/apps/v1/") and "statefulsets" in path:
            return 200, json.dumps({"items": [{
                "metadata": {"namespace": "infra", "name": "postgres", "creationTimestamp": "2026-12-01T00:00:00Z"},
                "spec": {"replicas": 1, "template": {"spec": {"containers": [{"image": "docker.io/library/postgres:18@sha256:aaa"}]}}},
                "status": {"readyReplicas": 1},
            }]})
        if method == "GET" and path.startswith("/apis/apps/v1/") and "daemonsets" in path:
            return 200, json.dumps({"items": [{
                "metadata": {"namespace": "infra", "name": "node-exporter"},
                "spec": {"template": {"spec": {"containers": [{"image": "quay.io/prometheus/node-exporter:v1@sha256:bbb"}]}}},
                "status": {"desiredNumberScheduled": 1, "numberReady": 1},
            }]})
        if method == "GET" and path == "/apis/batch/v1/cronjobs":
            return 200, json.dumps({"items": [{
                "metadata": {"namespace": "infra", "name": "security-detection"},
                "spec": {"schedule": "*/5 * * * *", "suspend": False},
                "status": {"lastScheduleTime": "2026-12-14T18:00:00Z", "lastSuccessfulTime": "2026-12-14T18:00:10Z"},
            }]})
        if method == "GET" and path == "/apis/batch/v1/jobs":
            return 200, json.dumps({"items": [{
                "metadata": {"namespace": "infra", "name": "security-detection-123", "creationTimestamp": "2026-12-14T18:00:00Z", "ownerReferences": [{"kind": "CronJob", "name": "security-detection"}]},
                "status": {"succeeded": 1, "startTime": "2026-12-14T18:00:00Z", "completionTime": "2026-12-14T18:00:08Z"},
            }]})
        if method == "GET" and path == "/apis/batch/v1/namespaces/infra/cronjobs/security-detection":
            return 200, json.dumps({
                "metadata": {"namespace": "infra", "name": "security-detection"},
                "spec": {"jobTemplate": {"metadata": {"labels": {"app": "security-detection"}}, "spec": {"template": {"spec": {"containers": [{"name": "scan", "image": "busybox"}]}}}}},
            })
        if method == "POST" and path == "/apis/batch/v1/namespaces/infra/jobs":
            return 201, json.dumps({"metadata": {"name": body["metadata"]["name"]}})
        if method == "GET" and path == "/apis/networking.k8s.io/v1/ingresses":
            return 200, json.dumps({"items": [{
                "metadata": {"namespace": "infra", "name": "console"},
                "spec": {
                    "ingressClassName": "traefik",
                    "tls": [{"secretName": "wildcard-tls", "hosts": ["console.example.eu"]}],
                    "rules": [{"host": "console.example.eu", "http": {"paths": [{"path": "/", "backend": {"service": {"name": "cloud-control-plane", "port": {"number": 8090}}}}]}}],
                },
            }]})
        if method == "GET" and path == "/apis/cert-manager.io/v1/certificates":
            return 200, json.dumps({"items": [{
                "metadata": {"namespace": "infra", "name": "wildcard-cert"},
                "spec": {"secretName": "wildcard-tls", "issuerRef": {"name": "letsencrypt-prod"}, "dnsNames": ["*.example.eu"]},
                "status": {"notAfter": "2027-03-01T00:00:00Z", "conditions": [{"type": "Ready", "status": "True", "reason": "Ready"}]},
            }]})
        if method == "GET" and path == "/api/v1/namespaces/apps-int/pods/demo-api-0":
            return 200, json.dumps({
                "metadata": {
                    "namespace": "apps-int",
                    "name": "demo-api-0",
                    "creationTimestamp": "2026-12-01T00:00:00Z",
                    "ownerReferences": [{"kind": "ReplicaSet", "name": "demo-api-abc"}],
                },
                "spec": {
                    "nodeName": "node-01",
                    "serviceAccountName": "demo-sa",
                    "securityContext": {"runAsNonRoot": True},
                    "containers": [{
                        "name": "api",
                        "image": "registry.local/demo:v1@sha256:abc",
                        "env": [{"name": "DB_PASSWORD", "value": "SHOULD_NEVER_APPEAR"}],
                        "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"cpu": "500m", "memory": "512Mi"}},
                        "securityContext": {"readOnlyRootFilesystem": True, "allowPrivilegeEscalation": False},
                    }],
                    "volumes": [{"name": "sec", "secret": {"secretName": "demo-db-secret"}}, {"name": "cfg", "configMap": {"name": "demo-cfg"}}],
                },
                "status": {
                    "phase": "Running",
                    "qosClass": "Burstable",
                    "podIP": "10.42.0.55",
                    "conditions": [{"type": "Ready", "status": "True"}],
                    "containerStatuses": [{"name": "api", "ready": True, "restartCount": 0, "state": {"running": {"startedAt": "2026-12-01T00:00:05Z"}}}],
                },
            })
        if method == "GET" and path == "/api/v1/namespaces/apps-int/pods/standalone-pod":
            return 200, json.dumps({"metadata": {"namespace": "apps-int", "name": "standalone-pod"}})
        if method == "DELETE" and path == "/api/v1/namespaces/apps-int/pods/demo-api-0":
            return 200, json.dumps({"status": "Success"})
        if method == "GET" and path.startswith("/api/v1/namespaces/apps-int/events"):
            return 200, json.dumps({"items": [{"type": "Normal", "reason": "Started", "count": 1, "message": "Started container api"}]})
        if method == "GET" and path.startswith("/api/v1/") and "/pods" in path and "/log" not in path:
            return 200, json.dumps({"items": [{
                "metadata": {"namespace": "apps-int", "name": "demo-api-0"},
                "spec": {"nodeName": "node-01", "containers": [
                    {"name": "api", "image": "registry.example.eu/swirl/demo:v1@sha256:abcdef1234567890abcdef1234567890"},
                    {"name": "sidecar", "image": "nginx:1.27-alpine"},
                ]},
                "status": {"phase": "Running", "startTime": "2026-12-01T00:00:00Z", "containerStatuses": [
                    {"name": "api", "ready": True, "restartCount": 0, "imageID": "registry.example.eu/swirl/demo@sha256:abcdef1234567890abcdef1234567890"},
                    {"name": "sidecar", "ready": True, "restartCount": 0, "imageID": "docker.io/library/nginx@sha256:9999888877776666"},
                ]},
            }]})
        if method == "GET" and "/log?" in path:
            return 200, (
                "2026-12-14T15:00:00Z INFO server started on :8080\n"
                "2026-12-14T15:01:00Z ERROR failed db query req=11111111-2222-3333-4444-555555555555 from 10.42.0.15\n"
                "2026-12-14T15:02:00Z ERROR failed db query req=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee from 10.42.0.19\n"
            )
        if method == "GET" and path == "/apis/external-secrets.io/v1/externalsecrets":
            return 200, json.dumps({"items": [{"metadata": {"namespace": "infra", "name": "vault-es"}, "status": {"conditions": [{"type": "Ready", "status": "True", "reason": "SecretSynced"}]}}]})
        if method == "PATCH" and path == "/apis/external-secrets.io/v1/namespaces/apps-int/externalsecrets/demo-es":
            return 200, json.dumps({"metadata": {"namespace": "apps-int", "name": "demo-es"}})
        if method == "GET" and path.startswith("/api/v1/namespaces/") and path.endswith("/configmaps"):
            ns_cm = path.split("/")[4]
            items = [{"metadata": {"namespace": ns_cm, "name": "demo-config", "resourceVersion": "7"}, "data": {"LOG_LEVEL": "info"}}] if ns_cm == "apps-int" else []
            return 200, json.dumps({"items": items})
        if method == "PATCH" and path == "/api/v1/namespaces/apps-int/configmaps/demo-config":
            return 200, json.dumps({"metadata": {"namespace": "apps-int", "name": "demo-config", "resourceVersion": "8"}})
        if method == "GET" and path == "/api/v1/resourcequotas":
            return 200, json.dumps({"items": [{"metadata": {"namespace": "apps-int", "name": "apps-int-quota"}, "status": {"hard": {"pods": "20", "requests.cpu": "4", "requests.memory": "8Gi"}, "used": {"pods": "4", "requests.cpu": "500m", "requests.memory": "2Gi"}}}]})
        if method == "GET" and path.endswith("/replicasets"):
            return 200, json.dumps({"items": [{"metadata": {"name": "demo-api-7f9b", "namespace": "apps-int", "creationTimestamp": "2026-12-15T10:00:00Z", "annotations": {"deployment.kubernetes.io/revision": "3"}, "ownerReferences": [{"kind": "Deployment", "name": "demo-api"}]}, "spec": {"replicas": 1, "template": {"spec": {"containers": [{"name": "api", "image": "registry.example.eu/swirl/demo:v3"}]}}}, "status": {"readyReplicas": 1}}]})
        if method == "GET" and path.startswith("/api/v1/events"):
            return 200, json.dumps({"items": []})
        if method == "PATCH" and path.endswith("/deployments/demo-api"):
            return 200, json.dumps({"metadata": {"generation": 4}})
        if method == "PATCH" and "/deployments/" in path and path.endswith("/scale"):
            return 200, json.dumps({"spec": {"replicas": body["spec"]["replicas"]}})
        if method == "GET" and path == "/apis/argoproj.io/v1alpha1/namespaces/infra/applications":
            return 200, json.dumps({"items": [{
                "metadata": {"name": "swirl-cloud"},
                "spec": {"project": "default", "source": {"repoURL": "https://git.example.eu/swirl-cloud.git", "targetRevision": "main"}},
                "status": {
                    "sync": {"status": "Synced", "revision": "abcdef1234567890"},
                    "health": {"status": "Healthy"},
                    "operationState": {"phase": "Succeeded", "finishedAt": "2026-12-14T15:00:00Z"},
                    "history": [
                        {"id": 0, "revision": "1111222233334444", "deployedAt": "2026-12-13T15:00:00Z"},
                        {"id": 1, "revision": "abcdef1234567890", "deployedAt": "2026-12-14T15:00:00Z"},
                    ],
                },
            }]})
        if method == "GET" and path == "/apis/argoproj.io/v1alpha1/namespaces/infra/applications/swirl-cloud":
            return 200, json.dumps({
                "metadata": {"name": "swirl-cloud"},
                "spec": {"project": "default", "source": {"repoURL": "https://git.example.eu/swirl-cloud.git", "path": "k8s", "targetRevision": "main"}},
                "status": {
                    "sync": {"status": "OutOfSync", "revision": "abcdef1234567890"},
                    "health": {"status": "Degraded"},
                    "operationState": {"phase": "Succeeded", "message": "sync ok", "finishedAt": "2026-12-14T15:00:00Z"},
                    "conditions": [{"type": "SyncError", "message": "example warning", "lastTransitionTime": "2026-12-14T15:01:00Z"}],
                    "resources": [
                        {"group": "apps", "version": "v1", "kind": "Deployment", "namespace": "infra", "name": "healthy-dep", "status": "Synced", "health": {"status": "Healthy"}},
                        {"group": "apps", "version": "v1", "kind": "StatefulSet", "namespace": "infra", "name": "kafka", "status": "OutOfSync", "health": {"status": "Degraded", "message": "waiting for rollout"}},
                    ],
                    "history": [
                        {"id": 0, "revision": "1111222233334444", "deployedAt": "2026-12-13T15:00:00Z"},
                        {"id": 1, "revision": "abcdef1234567890", "deployedAt": "2026-12-14T15:00:00Z"},
                    ],
                },
            })
        if method == "PATCH" and path == "/apis/argoproj.io/v1alpha1/namespaces/infra/applications/swirl-cloud":
            return 200, json.dumps({"status": {"sync": {"status": "Synced"}, "health": {"status": "Healthy"}}})
        if method == "GET" and path == "/api/v1/namespaces":
            return 200, json.dumps({"items": [
                {"metadata": {"name": "infra", "labels": {"pod-security.kubernetes.io/enforce": "baseline"}, "creationTimestamp": "2026-01-01T00:00:00Z"}, "status": {"phase": "Active"}},
                {"metadata": {"name": "apps-int", "labels": {"pod-security.kubernetes.io/enforce": "restricted"}, "creationTimestamp": "2026-01-01T00:00:00Z"}, "status": {"phase": "Active"}},
            ]})
        if method == "GET" and path == "/apis/storage.k8s.io/v1/storageclasses":
            return 200, json.dumps({"items": [
                {"metadata": {"name": "longhorn", "annotations": {"storageclass.kubernetes.io/is-default-class": "true"}}, "provisioner": "driver.longhorn.io", "reclaimPolicy": "Delete", "volumeBindingMode": "Immediate", "allowVolumeExpansion": True},
            ]})
        if method == "GET" and path == "/apis/policy/v1/poddisruptionbudgets":
            return 200, json.dumps({"items": [
                {"metadata": {"namespace": "apps-int", "name": "demo-pdb"}, "spec": {"minAvailable": 1}, "status": {"currentHealthy": 2, "desiredHealthy": 1, "expectedPods": 2, "disruptionsAllowed": 1}},
            ]})
        if method == "GET" and path == "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes":
            return 200, json.dumps({"items": [
                {"metadata": {"name": "pvc-123"}, "spec": {"size": "5368709120", "numberOfReplicas": 1}, "status": {"state": "attached", "robustness": "healthy", "actualSize": 1073741824, "lastBackupAt": "2026-12-14T03:00:00Z", "kubernetesStatus": {"namespace": "apps-int", "pvcName": "demo-data"}}},
            ]})
        if method == "GET" and path == "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/snapshots":
            return 200, json.dumps({"items": [
                {"metadata": {"name": "snap-1"}, "spec": {"volume": "pvc-123"}, "status": {"size": 104857600, "userCreated": False}},
            ]})
        if method == "GET" and path == "/apis/apps/v1/replicasets":
            return 200, json.dumps({"items": [
                {"metadata": {"namespace": "apps-int", "name": "demo-rs-1", "ownerReferences": [{"name": "demo-app"}]}, "spec": {"replicas": 1}, "status": {"replicas": 1}},
                {"metadata": {"namespace": "apps-int", "name": "demo-rs-0", "ownerReferences": [{"name": "demo-app"}]}, "spec": {"replicas": 0}, "status": {"replicas": 0}},
            ]})
        if method == "GET" and path == "/apis/scheduling.k8s.io/v1/priorityclasses":
            return 200, json.dumps({"items": [
                {"metadata": {"name": "system-cluster-critical"}, "value": 2000000000, "globalDefault": False},
            ]})
        if method == "GET" and path == "/api/v1/limitranges":
            return 200, json.dumps({"items": [
                {"metadata": {"namespace": "apps-int", "name": "default-limits"}, "spec": {"limits": [{"type": "Container", "default": {"memory": "512Mi"}, "defaultRequest": {"memory": "128Mi"}}]}},
            ]})
        if method == "GET" and path == "/api/v1/services":
            return 200, json.dumps({"items": [
                {"metadata": {"namespace": "apps-int", "name": "demo-svc"}, "spec": {"type": "ClusterIP", "sessionAffinity": "None", "internalTrafficPolicy": "Cluster", "ipFamilies": ["IPv4"]}},
            ]})
        if method == "GET" and path == "/api/v1/endpoints":
            return 200, json.dumps({"items": [
                {"metadata": {"namespace": "apps-int", "name": "demo-svc"}, "subsets": [{"addresses": [{"ip": "10.42.0.10"}, {"ip": "10.42.0.11"}], "ports": [{"port": 8080}]}]},
            ]})
        if method == "GET" and path == "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/recurringjobs":
            return 200, json.dumps({"items": [
                {"metadata": {"name": "daily-backup"}, "spec": {"task": "backup", "cron": "0 5 * * *", "retain": 14, "concurrency": 2, "groups": ["default"]}},
                {"metadata": {"name": "daily-trim"}, "spec": {"task": "filesystem-trim", "cron": "30 2 * * *", "retain": 0, "concurrency": 2, "groups": ["default"]}},
            ]})
        if method == "GET" and path == "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backupvolumes":
            return 200, json.dumps({"items": [{"metadata": {"name": "pvc-123"}, "status": {"lastBackupName": "backup-1", "lastBackupAt": "2026-12-14T03:00:00Z", "dataStored": 10485760}}]})
        if method == "GET" and path == "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backups":
            return 200, json.dumps({"items": [{"metadata": {"name": "backup-1"}, "status": {"volumeName": "pvc-123", "state": "Completed", "backupCreatedAt": "2026-12-14T03:00:00Z", "size": 10485760}}]})
        if method == "GET" and path == "/apis/snapshot.storage.k8s.io/v1/volumesnapshots":
            return 200, json.dumps({"items": []})
        if method == "GET" and path == "/api/v1/persistentvolumeclaims":
            return 200, json.dumps({"items": [{"metadata": {"namespace": "apps-int", "name": "demo-data"}, "spec": {"storageClassName": "longhorn", "volumeName": "pvc-123"}, "status": {"capacity": {"storage": "5Gi"}, "phase": "Bound"}}]})
        if method == "GET" and path == "/api/v1/namespaces/apps-int/persistentvolumeclaims/demo-data":
            return 200, json.dumps({"metadata": {"namespace": "apps-int", "name": "demo-data", "labels": {}}, "spec": {"storageClassName": "longhorn", "volumeName": "pvc-123"}, "status": {"capacity": {"storage": "5Gi"}}})
        if method == "GET" and path == "/api/v1/namespaces/apps-int/persistentvolumeclaims/demo-data-restored-1":
            return 200, json.dumps({"metadata": {"namespace": "apps-int", "name": "demo-data-restored-1", "labels": {"swirl-cloud.io/restore-sandbox": "true"}}})
        if method == "POST" and path == "/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents":
            return 201, json.dumps({"metadata": {"name": body["metadata"]["name"]}})
        if method == "POST" and path == "/api/v1/namespaces/apps-int/persistentvolumeclaims":
            return 201, json.dumps({"metadata": {"name": body["metadata"]["name"]}})
        if method == "DELETE" and path == "/api/v1/namespaces/apps-int/persistentvolumeclaims/demo-data-restored-1":
            return 200, json.dumps({"status": "Success"})
        if method == "POST" and path == "/apis/snapshot.storage.k8s.io/v1/namespaces/apps-int/volumesnapshots":
            return 201, json.dumps({"metadata": {"name": body["metadata"]["name"]}})
        if method == "POST" and path == "/apis/batch/v1/namespaces/apps-int/cronjobs":
            return 201, json.dumps({"kind": "CronJob", "metadata": {"name": body["metadata"]["name"], "resourceVersion": "42"}})
        if method == "GET" and path.startswith("/apis/batch/v1/namespaces/apps-int/cronjobs?labelSelector="):
            return 200, json.dumps({"items": [{"metadata": {"name": "ok-job", "namespace": "apps-int", "labels": {"swirl-cloud.io/managed-by": "cloud-control-plane"}}, "spec": {"schedule": "0 3 * * *"}}]})
        if method == "GET" and path == "/apis/batch/v1/namespaces/apps-int/cronjobs/ok-job":
            return 200, json.dumps({"metadata": {"name": "ok-job", "namespace": "apps-int", "labels": {"swirl-cloud.io/managed-by": "cloud-control-plane"}}})
        if method == "GET" and path == "/apis/batch/v1/namespaces/apps-int/cronjobs/foreign-job":
            return 200, json.dumps({"metadata": {"name": "foreign-job", "namespace": "apps-int", "labels": {}}})
        if method == "DELETE" and path == "/apis/batch/v1/namespaces/apps-int/cronjobs/ok-job":
            return 200, json.dumps({"status": "Success"})
        if method == "GET" and path.startswith("/api/v1/namespaces?labelSelector="):
            return 200, json.dumps({"items": [{"metadata": {"name": "preview-shop-mr-7", "labels": {"swirl-cloud.io/ephemeral-preview": "true", "swirl-cloud.io/preview-app": "shop", "swirl-cloud.io/preview-mr": "7"}}, "status": {"phase": "Active"}}]})
        if method == "POST" and path == "/api/v1/namespaces":
            return 201, json.dumps({"metadata": {"name": body["metadata"]["name"]}})
        if method == "POST" and path.endswith("/resourcequotas"):
            return 201, json.dumps({"metadata": {"name": "preview-quota"}})
        if method == "GET" and path.endswith("/networkpolicies"):
            return 200, json.dumps({"items": [{"metadata": {"namespace": "infra", "name": "default-deny-ingress"}, "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}}]})
        if method == "POST" and path.endswith("/networkpolicies"):
            return 201, json.dumps({"metadata": {"name": "default-deny-ingress"}})
        if method == "GET" and path == "/api/v1/namespaces/preview-shop-mr-7":
            return 200, json.dumps({"metadata": {"name": "preview-shop-mr-7", "labels": {"swirl-cloud.io/ephemeral-preview": "true"}}})
        if method == "DELETE" and path == "/api/v1/namespaces/preview-shop-mr-7":
            return 200, json.dumps({"status": "Success"})
        return 404, json.dumps({"message": f"Unhandled mock path {method} {path}"})

    def exec_transport(ns: str, pod: str, argv: list[str], cont: str | None) -> dict:
        calls.append(("EXEC", f"{ns}/{pod}", {"argv": argv, "container": cont}))
        return {"stdout": f"uid=1000({pod}) cmd={' '.join(argv)}\n", "stderr": "", "exitCode": 0}

    return live_k8s_ops.LiveK8sClient(transport=transport, exec_transport=exec_transport), calls


class LiveK8sOpsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(Path(self.tmp.name) / "cloud.db")
        self.k8s, self.calls = make_mock_k8s()
        self.tokens = {
            "admin-tok": {"actor": "alice@example.eu", "role": "admin"},
            "dev-tok": {"actor": "bob@example.eu", "role": "developer"},
            "viewer-tok": {"actor": "eve@example.eu", "role": "viewer"},
        }
        handler = cloud_api.make_handler(self.plane, self.tokens, rate_limiter=cloud_api.RateLimiter(max_requests=0), live_k8s=self.k8s)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.srv.server_port
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.plane.close()
        self.tmp.cleanup()

    def req(self, method: str, path: str, body: dict | None = None, token: str = "admin-tok") -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {token}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        r = Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_live_reads_mutations_guards_and_release_freeze(self) -> None:
        code, me = self.req("GET", "/v1/me")
        self.assertEqual(200, code)
        self.assertTrue(me["live_k8s"])

        code, summ = self.req("GET", "/v1/live/cluster/summary")
        self.assertEqual(200, code, summ)
        self.assertEqual(summ["counts"]["nodesReady"], 1)
        self.assertEqual(summ["counts"]["deploymentsTotal"], 2)

        code, logs = self.req("GET", "/v1/live/pods/apps-int/demo-api-0/logs?tail=50&container=api")
        self.assertEqual(200, code, logs)
        self.assertIn("server started", logs["logs"])

        # Developer can restart and sleep apps-int, but CANNOT sleep prod (apps) or infra
        code, rst = self.req("POST", "/v1/live/workloads/apps-int/demo-api/restart", {}, token="dev-tok")
        self.assertEqual(200, code, rst)
        self.assertEqual(rst["generation"], 4)

        code, slp = self.req("POST", "/v1/live/workloads/apps-int/demo-api/scale", {"replicas": 0}, token="dev-tok")
        self.assertEqual(200, code, slp)
        self.assertEqual(slp["replicas"], 0)

        code, prod_slp = self.req("POST", "/v1/live/workloads/apps/demo-prod/scale", {"replicas": 0}, token="admin-tok")
        self.assertEqual(403, code, prod_slp)

        code, infra_rst = self.req("POST", "/v1/live/workloads/infra/postgres/restart", {}, token="admin-tok")
        self.assertEqual(403, code, infra_rst)

        code, viewer_rst = self.req("POST", "/v1/live/workloads/apps-int/demo-api/restart", {}, token="viewer-tok")
        self.assertEqual(403, code, viewer_rst)

        # Argo CD live list + admin-only sync
        code, argo = self.req("GET", "/v1/live/argocd/applications")
        self.assertEqual(200, code, argo)
        self.assertEqual(argo["applications"][0]["name"], "swirl-cloud")

        code, dev_sync = self.req("POST", "/v1/live/argocd/applications/swirl-cloud/sync", {}, token="dev-tok")
        self.assertEqual(403, code, dev_sync)

        code, ok_sync = self.req("POST", "/v1/live/argocd/applications/swirl-cloud/sync", {"sync": True}, token="admin-tok")
        self.assertEqual(200, code, ok_sync)
        self.assertEqual(ok_sync["refresh"], "hard")

        # Argo CD revision rollback verifies history membership
        code, bad_rb = self.req("POST", "/v1/live/argocd/applications/swirl-cloud/rollback", {"revision": "deadbeef0000"}, token="admin-tok")
        self.assertEqual(400, code, bad_rb)

        code, ok_rb = self.req("POST", "/v1/live/argocd/applications/swirl-cloud/rollback", {"revision": "1111222233334444"}, token="admin-tok")
        self.assertEqual(200, code, ok_rb)
        self.assertEqual(ok_rb["rolledBackTo"], "1111222233334444")

        # Longhorn backups + 1-click CSI snapshot + sandboxed backup restore + safe sandbox delete
        code, bks = self.req("GET", "/v1/live/backups")
        self.assertEqual(200, code, bks)
        self.assertEqual(len(bks["backupVolumes"]), 1)

        code, hist = self.req("GET", "/v1/live/backups/history?volume=pvc-123")
        self.assertEqual(200, code, hist)
        self.assertEqual(hist["backups"][0]["name"], "backup-1")

        code, sn = self.req("POST", "/v1/live/backups/snapshot", {"namespace": "apps-int", "pvc": "demo-data"}, token="admin-tok")
        self.assertEqual(201, code, sn)
        self.assertEqual(sn["sourcePvc"], "demo-data")

        code, infra_rst_bk = self.req("POST", "/v1/live/backups/restore", {"namespace": "infra", "pvc": "postgres", "backupName": "backup-1"}, token="admin-tok")
        self.assertEqual(403, code, infra_rst_bk)

        code, sb_rst = self.req("POST", "/v1/live/backups/restore", {"namespace": "apps-int", "pvc": "demo-data", "backupName": "backup-1"}, token="admin-tok")
        self.assertEqual(201, code, sb_rst)
        self.assertIn("demo-data-restored-", sb_rst["restoredPvc"])

        # Refuse deleting live PVC; allow deleting labeled sandbox PVC
        code, del_live = self.req("DELETE", "/v1/live/backups/sandbox/apps-int/demo-data", token="admin-tok")
        self.assertEqual(403, code, del_live)

        code, del_sb = self.req("DELETE", "/v1/live/backups/sandbox/apps-int/demo-data-restored-1", token="admin-tok")
        self.assertEqual(200, code, del_sb)
        self.assertTrue(del_sb["deleted"])

        # Live CronJob apply enforces PSS restricted
        bad_cj = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "bad-job"}, "spec": {"jobTemplate": {"spec": {"template": {"spec": {}}}}}}
        code, bad_res = self.req("POST", "/v1/live/apply/cronjob", {"namespace": "apps-int", "manifest": bad_cj})
        self.assertEqual(400, code, bad_res)

        good_cj = {
            "apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "ok-job"},
            "spec": {"jobTemplate": {"spec": {"template": {"spec": {"hostUsers": False, "securityContext": {"runAsNonRoot": True}}}}}},
        }
        code, ok_res = self.req("POST", "/v1/live/apply/cronjob", {"namespace": "apps-int", "manifest": good_cj})
        self.assertEqual(200, code, ok_res)
        self.assertEqual(ok_res["action"], "created")

        # List and delete console-managed CronJobs; refuse non-console-managed objects
        code, listed = self.req("GET", "/v1/live/apply/cronjob?namespace=apps-int")
        self.assertEqual(200, code, listed)
        self.assertEqual(listed["items"][0]["name"], "ok-job")

        code, refused_del = self.req("DELETE", "/v1/live/apply/cronjob/apps-int/foreign-job")
        self.assertEqual(403, code, refused_del)

        code, ok_del = self.req("DELETE", "/v1/live/apply/cronjob/apps-int/ok-job")
        self.assertEqual(200, code, ok_del)
        self.assertTrue(ok_del["deleted"])

        # Live ephemeral MR preview namespaces (create + list + delete; refuse non-preview)
        code, prv_c = self.req("POST", "/v1/live/previews", {"app_name": "shop", "mr_number": 7, "ttl_hours": 24}, token="dev-tok")
        self.assertEqual(201, code, prv_c)
        self.assertEqual(prv_c["namespace"], "preview-shop-mr-7")
        self.assertEqual(prv_c["pssProfile"], "restricted")

        code, prv_l = self.req("GET", "/v1/live/previews", token="dev-tok")
        self.assertEqual(200, code, prv_l)
        self.assertEqual(prv_l["previews"][0]["namespace"], "preview-shop-mr-7")

        code, bad_prv_d = self.req("DELETE", "/v1/live/previews/infra", token="admin-tok")
        self.assertEqual(403, code, bad_prv_d)

        code, ok_prv_d = self.req("DELETE", "/v1/live/previews/preview-shop-mr-7", token="dev-tok")
        self.assertEqual(200, code, ok_prv_d)
        self.assertTrue(ok_prv_d["deleted"])

        # Live audited container exec: non-prod allowed for dev; prod requires active dual-person JIT; infra refused
        code, ex_int = self.req("POST", "/v1/live/pods/apps-int/demo-api-0/exec", {"command": "id", "container": "api"}, token="dev-tok")
        self.assertEqual(200, code, ex_int)
        self.assertEqual(ex_int["exitCode"], 0)
        self.assertIn("uid=1000(demo-api-0)", ex_int["stdout"])

        code, ex_infra = self.req("POST", "/v1/live/pods/infra/kafka-0/exec", {"command": "id"}, token="admin-tok")
        self.assertEqual(403, code, ex_infra)

        code, ex_prod_no_jit = self.req("POST", "/v1/live/pods/apps/demo-prod-0/exec", {"command": "id"}, token="dev-tok")
        self.assertEqual(403, code, ex_prod_no_jit)

        # Admin issues dual-person JIT grant for bob (dev-tok) -> bob can now exec in prod!
        code, jit = self.req(
            "POST",
            "/v1/projects/acme/web/exec/jit-grant",
            {"grantee": "bob@example.eu", "reason": "Investigate prod latency", "ttl_minutes": 30},
            token="admin-tok",
        )
        self.assertEqual(201, code, jit)
        gid = jit["grant"]["grant_id"]

        code, ex_prod_ok = self.req(
            "POST",
            "/v1/live/pods/apps/demo-prod-0/exec",
            {"command": "uptime", "jit_grant_id": gid},
            token="dev-tok",
        )
        self.assertEqual(200, code, ex_prod_ok)
        self.assertEqual(ex_prod_ok["exitCode"], 0)

        # Release freeze blocks live mutations
        self.plane.set_release_freeze("acme", "web", env="int", frozen=True, reason="Maintenance", actor="alice@example.eu", role="admin")
        code, frozen = self.req("POST", "/v1/live/workloads/apps-int/demo-api/restart", {}, token="admin-tok")
        self.assertEqual(403, code, frozen)
        self.assertIn("Release Freeze", frozen["error"])

    def test_pod_logs_accept_header_avoids_k8s_406(self) -> None:
        captured: list[dict[str, str]] = []

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, amt: int = -1) -> bytes:
                data = b"2026-12-14T15:00:00Z INFO ready\n"
                return data if amt < 0 else data[:amt]

        orig = live_k8s_ops.urlopen

        def fake_urlopen(req, timeout=10, context=None):
            captured.append(dict(req.header_items()))
            return _FakeResp()

        live_k8s_ops.urlopen = fake_urlopen
        try:
            client = live_k8s_ops.LiveK8sClient(api_base="https://127.0.0.1:6443", token="tok")
            res = client.get_pod_logs("infra", "kafka-0", tail_lines=5)
            self.assertIn("ready", res["logs"])
            self.assertEqual(captured[0].get("Accept"), "text/plain, */*")
        finally:
            live_k8s_ops.urlopen = orig

    def test_live_finops_invoices_and_office_hours_cronjobs(self) -> None:
        # 1. Sealed monthly metered invoice (offline snapshot fallback + persistence + audit)
        code, inv_res = self.req(
            "POST",
            "/v1/live/finops/invoices",
            {
                "billing_period": "2026-12",
                "namespaces": [
                    {"namespace": "apps", "pods": 6, "cpuCores": 2.0, "memoryGiB": 4.0, "storageGiB": 50.0},
                    {"namespace": "apps-int", "pods": 3, "cpuCores": 1.0, "memoryGiB": 2.0, "storageGiB": 10.0},
                ],
            },
            token="admin-tok",
        )
        self.assertEqual(201, code, inv_res)
        inv = inv_res["invoice"]
        self.assertTrue(inv["invoice_id"].startswith("INV-202612-"))
        self.assertEqual(inv["total_eur"], 33.0)
        self.assertEqual(len(inv["sha256"]), 64)
        self.assertIn("InvoiceId,BillingPeriod,Namespace", inv_res["csv"])

        code, inv_list = self.req("GET", "/v1/live/finops/invoices", token="viewer-tok")
        self.assertEqual(200, code, inv_list)
        self.assertEqual(inv_list["count"], 1)
        self.assertEqual(inv_list["invoices"][0]["invoice_id"], inv["invoice_id"])

        # Viewer cannot seal an invoice
        code, denied = self.req("POST", "/v1/live/finops/invoices", {"billing_period": "2026-12"}, token="viewer-tok")
        self.assertEqual(403, code, denied)

        # 2. Office-hours CronJob apply/list/delete + strict prod protection
        # Prod namespace apps MUST be refused 403
        code, prod_deny = self.req(
            "POST",
            "/v1/live/finops/office-hours/apply",
            {"namespace": "apps", "deployment": "demo-prod", "start_hour": 8, "end_hour": 19, "wake_replicas": 2},
            token="admin-tok",
        )
        self.assertEqual(403, code, prod_deny)
        self.assertIn("permanently protected", prod_deny["error"])

        # Non-prod apps-int succeeds and creates wake + sleep PSS-restricted CronJobs
        self.k8s.created_cronjobs = {}

        def _fake_req(method, path, body=None, **_kwargs):
            if method == "POST" and "/cronjobs" in path:
                name = body["metadata"]["name"]
                self.k8s.created_cronjobs[name] = body
                return {"kind": "CronJob", "metadata": {"name": name, "resourceVersion": "42"}}
            if method == "GET" and "labelSelector=swirl-cloud.io%2Foffice-hours%3Dtrue" in path:
                ns = path.split("/namespaces/")[1].split("/")[0]
                return {"items": [c for c in self.k8s.created_cronjobs.values() if c["metadata"]["namespace"] == ns]}
            if method == "GET" and "/cronjobs/" in path:
                name = path.rsplit("/", 1)[1]
                return self.k8s.created_cronjobs[name]
            if method == "DELETE" and "/cronjobs/" in path:
                name = path.rsplit("/", 1)[1]
                self.k8s.created_cronjobs.pop(name, None)
                return {"status": "Success"}
            raise AssertionError(f"Unexpected {method} {path}")

        orig_req = self.k8s._request
        self.k8s._request = _fake_req
        try:
            code, applied = self.req(
                "POST",
                "/v1/live/finops/office-hours/apply",
                {
                    "namespace": "apps-int",
                    "deployment": "demo-api",
                    "start_hour": 8,
                    "end_hour": 19,
                    "weekdays": [0, 1, 2, 3, 4],
                    "wake_replicas": 2,
                    "timezone": "Europe/Paris",
                },
                token="admin-tok",
            )
            self.assertEqual(200, code, applied)
            self.assertEqual(applied["wake"]["schedule"], "0 8 * * 1,2,3,4,5")
            self.assertEqual(applied["sleep"]["schedule"], "0 19 * * 1,2,3,4,5")
            self.assertEqual(applied["wake"]["name"], "swirl-oh-demo-api-wake")
            self.assertEqual(applied["sleep"]["name"], "swirl-oh-demo-api-sleep")

            code, listed = self.req("GET", "/v1/live/finops/office-hours", token="viewer-tok")
            self.assertEqual(200, code, listed)
            self.assertEqual(len(listed["items"]), 2)

            code, deleted = self.req("DELETE", "/v1/live/finops/office-hours/apps-int/swirl-oh-demo-api-sleep", token="admin-tok")
            self.assertEqual(200, code, deleted)
            self.assertTrue(deleted["deleted"])

            # Prod delete refused 403
            code, del_prod = self.req("DELETE", "/v1/live/finops/office-hours/apps/swirl-oh-demo-prod-sleep", token="admin-tok")
            self.assertEqual(403, code, del_prod)
        finally:
            self.k8s._request = orig_req

    def test_live_database_restore_verification_jobs(self) -> None:
        jobs_store: dict[str, dict] = {}

        def _fake_db_req(method, path, body=None, **_kwargs):
            if method == "POST" and path == "/apis/batch/v1/namespaces/infra/jobs":
                name = body["metadata"]["name"]
                # Verify PSS restricted & secretKeyRef (zero hardcoded secrets)
                ps = body["spec"]["template"]["spec"]
                self.assertFalse(ps["hostUsers"])
                self.assertFalse(ps["automountServiceAccountToken"])
                self.assertTrue(ps["securityContext"]["runAsNonRoot"])
                jobs_store[name] = body
                return {"metadata": {"name": name}}
            if method == "GET" and "labelSelector=swirl-cloud.io%2Fdb-restore-job%3Dtrue" in path and "/jobs" in path:
                return {"items": list(jobs_store.values())}
            if method == "GET" and "/pods" in path:
                return {"items": []}
            if method == "GET" and "/jobs/" in path:
                name = path.rsplit("/", 1)[1]
                return jobs_store[name]
            if method == "DELETE" and "/jobs/" in path:
                name = path.split("/jobs/")[1].split("?")[0]
                jobs_store.pop(name, None)
                return {"status": "Success"}
            raise AssertionError(f"Unexpected {method} {path}")

        orig_req = self.k8s._request
        self.k8s._request = _fake_db_req
        try:
            # System database refused 400
            code, bad = self.req("POST", "/v1/live/backups/database-restore", {"engine": "postgresql", "database": "postgres"}, token="admin-tok")
            self.assertEqual(400, code, bad)

            # Injection attempt refused 400
            code, inj = self.req("POST", "/v1/live/backups/database-restore", {"engine": "postgresql", "database": "app;drop"}, token="admin-tok")
            self.assertEqual(400, code, inj)

            # PostgreSQL verify job created cleanly
            code, created = self.req("POST", "/v1/live/backups/database-restore", {"engine": "postgresql", "database": "keycloak", "mode": "verify"}, token="admin-tok")
            self.assertEqual(201, code, created)
            self.assertTrue(created["name"].startswith("swirl-dbrestore-po-keycloak-"))

            # MongoDB clone job created cleanly
            code, m_created = self.req("POST", "/v1/live/backups/database-restore", {"engine": "mongodb", "database": "analytics", "mode": "clone"}, token="admin-tok")
            self.assertEqual(201, code, m_created)
            self.assertTrue(m_created["sandboxDatabase"].startswith("analytics_sandbox_"))

            code, lst = self.req("GET", "/v1/live/backups/database-jobs", token="viewer-tok")
            self.assertEqual(200, code, lst)
            self.assertEqual(len(lst["jobs"]), 2)

            code, d = self.req("DELETE", f"/v1/live/backups/database-jobs/{created['name']}", token="admin-tok")
            self.assertEqual(200, code, d)
            self.assertTrue(d["deleted"])
        finally:
            self.k8s._request = orig_req

    def test_live_apply_alert_rule_and_log_drain(self) -> None:
        cms: dict[str, dict] = {}

        def _fake_cm(method, path, body=None, **_kwargs):
            if method == "POST" and path.endswith("/configmaps"):
                name = body["metadata"]["name"]
                cms[name] = body
                return {"kind": "ConfigMap", "metadata": {"name": name, "resourceVersion": "7"}}
            if method == "GET" and "/configmaps?" in path:
                want_kind = path.split("apply-kind%3D")[1]
                return {"items": [c for c in cms.values() if c["metadata"]["labels"].get("swirl-cloud.io/apply-kind") == want_kind]}
            if method == "GET" and "/configmaps/" in path:
                name = path.rsplit("/", 1)[1]
                return cms[name]
            if method == "DELETE" and "/configmaps/" in path:
                name = path.rsplit("/", 1)[1]
                cms.pop(name, None)
                return {"status": "Success"}
            raise AssertionError(f"Unexpected {method} {path}")

        orig_req = self.k8s._request
        self.k8s._request = _fake_cm
        try:
            # Insecure http:// log drain rejected 400
            code, bad = self.req(
                "POST", "/v1/live/apply/log-drain",
                {"namespace": "apps-int", "manifest": {"metadata": {"name": "siem"}, "spec": {"endpoint_url": "http://plain.example/logs"}}},
                token="admin-tok",
            )
            self.assertEqual(400, code, bad)

            # Valid alert-rule & log-drain apply -> list -> delete
            code, ar = self.req(
                "POST", "/v1/live/apply/alert-rule",
                {"namespace": "apps-int", "manifest": {"metadata": {"name": "job-missed"}, "spec": {"groups": [{"name": "jobs"}]}}},
                token="admin-tok",
            )
            self.assertEqual(200, code, ar)
            self.assertEqual(ar["name"], "swirl-alert-job-missed")

            code, dr = self.req(
                "POST", "/v1/live/apply/log-drain",
                {"namespace": "apps-int", "manifest": {"metadata": {"name": "siem"}, "spec": {"endpoint_url": "https://siem.example.eu/v1/logs"}}},
                token="admin-tok",
            )
            self.assertEqual(200, code, dr)
            self.assertEqual(dr["name"], "swirl-drain-siem")

            code, lst_a = self.req("GET", "/v1/live/apply/alert-rule?namespace=apps-int", token="viewer-tok")
            self.assertEqual(200, code, lst_a)
            self.assertEqual(len(lst_a["items"]), 1)

            code, dl_a = self.req("DELETE", "/v1/live/apply/alert-rule/apps-int/swirl-alert-job-missed", token="admin-tok")
            self.assertEqual(200, code, dl_a)
            code, dl_d = self.req("DELETE", "/v1/live/apply/log-drain/apps-int/swirl-drain-siem", token="admin-tok")
            self.assertEqual(200, code, dl_d)
        finally:
            self.k8s._request = orig_req

    def test_live_export_readiness_lists_all_11_domains(self) -> None:
        code, res = self.req("GET", "/v1/live/export/readiness", token="viewer-tok")
        self.assertEqual(200, code, res)
        self.assertEqual(res["totalDomains"], 11)
        self.assertIn("--export", res["cliCommand"])

    def test_live_statefulsets_cronjobs_trigger_and_routing(self) -> None:
        code, wl = self.req("GET", "/v1/live/workloads", token="viewer-tok")
        self.assertEqual(200, code, wl)
        self.assertEqual(wl["statefulSets"][0]["name"], "postgres")
        self.assertEqual(wl["daemonSets"][0]["name"], "node-exporter")

        code, cjs = self.req("GET", "/v1/live/cronjobs", token="viewer-tok")
        self.assertEqual(200, code, cjs)
        self.assertEqual(cjs["cronJobs"][0]["name"], "security-detection")
        self.assertEqual(cjs["cronJobs"][0]["lastJob"]["status"], "Complete")

        # Non-admin refused triggering infra CronJob; admin succeeds
        code, denied = self.req("POST", "/v1/live/cronjobs/infra/security-detection/trigger", {}, token="viewer-tok")
        self.assertEqual(403, code, denied)
        code, trig = self.req("POST", "/v1/live/cronjobs/infra/security-detection/trigger", {}, token="admin-tok")
        self.assertEqual(200, code, trig)
        self.assertTrue(trig["jobName"].startswith("security-detection-manual-"))

        code, rt = self.req("GET", "/v1/live/routing", token="viewer-tok")
        self.assertEqual(200, code, rt)
        self.assertEqual(rt["ingresses"][0]["routes"][0]["host"], "console.example.eu")
        self.assertTrue(rt["certificates"][0]["ready"])

        code, pd = self.req("GET", "/v1/live/pods/apps-int/demo-api-0/detail", token="viewer-tok")
        self.assertEqual(200, code, pd)
        self.assertEqual(pd["qosClass"], "Burstable")
        self.assertTrue(pd["containers"][0]["readOnlyRootFilesystem"])
        self.assertNotIn("SHOULD_NEVER_APPEAR", json.dumps(pd))
        self.assertNotIn("demo-db-secret", json.dumps(pd))

        code, hard = self.req("GET", "/v1/live/security/hardening", token="viewer-tok")
        self.assertEqual(200, code, hard)
        self.assertTrue(hard["available"])
        self.assertGreaterEqual(hard["summary"]["totalWorkloads"], 1)
        code, hard_forbid = self.req("GET", "/v1/live/security/hardening?namespace=kube-system", token="viewer-tok")
        self.assertEqual(403, code, hard_forbid)

        code, ds = self.req("GET", "/v1/live/datastores", token="viewer-tok")
        self.assertEqual(200, code, ds)
        self.assertIn("available", ds)

        code, cap = self.req("GET", "/v1/live/capacity", token="viewer-tok")
        self.assertEqual(200, code, cap)
        self.assertTrue(cap["available"])
        self.assertIn("headroomStatus", cap["totals"])

        code, evs = self.req("GET", "/v1/live/events?type=Warning", token="viewer-tok")
        self.assertEqual(200, code, evs)
        self.assertTrue(evs["available"])
        self.assertIn("events", evs)
        code, evs_forbid = self.req("GET", "/v1/live/events?namespace=kube-system", token="viewer-tok")
        self.assertEqual(403, code, evs_forbid)

        code, svcs = self.req("GET", "/v1/live/services", token="viewer-tok")
        self.assertEqual(200, code, svcs)
        self.assertTrue(svcs["available"])
        self.assertIn("services", svcs)
        code, svcs_forbid = self.req("GET", "/v1/live/services?namespace=kube-system", token="viewer-tok")
        self.assertEqual(403, code, svcs_forbid)

        code, diag = self.req("GET", "/v1/live/diagnostics/snapshot", token="viewer-tok")
        self.assertEqual(200, code, diag)
        self.assertTrue(diag["redacted"])
        self.assertEqual(len(diag["sha256"]), 64)
        self.assertIn("capacity", diag)
        self.assertIn("hardeningSummary", diag)

        code, probes = self.req("GET", "/v1/live/probes", token="viewer-tok")
        self.assertEqual(200, code, probes)
        self.assertIn("available", probes)

        code, argo_det = self.req("GET", "/v1/live/argocd/applications/swirl-cloud/details", token="viewer-tok")
        self.assertEqual(200, code, argo_det)
        self.assertTrue(argo_det["available"])
        self.assertEqual(argo_det["summary"]["resourcesTotal"], 2)
        self.assertEqual(argo_det["summary"]["resourcesOutOfSync"], 1)
        self.assertEqual(argo_det["resources"][0]["name"], "kafka")
        self.assertEqual(argo_det["summary"]["conditionsCount"], 1)

        code, imgs = self.req("GET", "/v1/live/images", token="viewer-tok")
        self.assertEqual(200, code, imgs)
        self.assertTrue(imgs["available"])
        self.assertEqual(imgs["summary"]["uniqueImages"], 2)
        self.assertEqual(imgs["summary"]["digestPinned"], 1)
        self.assertEqual(imgs["summary"]["tagOnly"], 1)
        self.assertEqual(imgs["summary"]["sovereignRegistry"], 1)
        self.assertEqual(imgs["summary"]["externalRegistry"], 1)

        code, prev_logs = self.req("GET", "/v1/live/pods/apps-int/demo-api-0/logs?tail=50&previous=true", token="viewer-tok")
        self.assertEqual(200, code, prev_logs)
        self.assertTrue(prev_logs["previous"])
        self.assertIn("server started", prev_logs["logs"])

        code, wspec = self.req("GET", "/v1/live/workloads/apps-int/deployment/demo-api", token="viewer-tok")
        self.assertEqual(200, code, wspec)
        self.assertEqual(wspec["kind"], "Deployment")
        self.assertNotIn("DO-NOT-LEAK-THIS-LITERAL-VALUE", json.dumps(wspec))
        self.assertEqual(wspec["containers"][0]["envKeys"][0]["source"], "literal (redacted)")
        self.assertEqual(wspec["containers"][0]["envKeys"][1]["source"], "secretKeyRef:demo-db/password")

        # ExternalSecret force-sync: refuses infra (403) and viewer (403), allows dev/admin on apps-int
        code, es_infra = self.req("POST", "/v1/live/externalsecrets/infra/vault-es/sync", {}, token="admin-tok")
        self.assertEqual(403, code, es_infra)
        code, es_view = self.req("POST", "/v1/live/externalsecrets/apps-int/demo-es/sync", {}, token="viewer-tok")
        self.assertEqual(403, code, es_view)
        code, es_ok = self.req("POST", "/v1/live/externalsecrets/apps-int/demo-es/sync", {}, token="dev-tok")
        self.assertEqual(200, code, es_ok)
        self.assertTrue(es_ok["forceSyncToken"].isdigit())

        code, apps360 = self.req("GET", "/v1/live/apps", token="viewer-tok")
        self.assertEqual(200, code, apps360)
        self.assertTrue(apps360["available"])
        self.assertIn("applications", apps360)
        self.assertIn("summary", apps360)

        code, rs = self.req("GET", "/v1/live/finops/rightsizing", token="viewer-tok")
        self.assertEqual(200, code, rs)
        self.assertTrue(rs["available"])
        self.assertGreaterEqual(rs["summary"]["totalContainers"], 1)

        # Live application ConfigMaps: lists apps-int, refuses infra (403), blocks secret-like keys (400), allows clean non-secret patch (200)
        code, cms = self.req("GET", "/v1/live/configmaps", token="viewer-tok")
        self.assertEqual(200, code, cms)
        self.assertTrue(cms["available"])
        self.assertEqual(cms["count"], 1)
        code, cm_inf = self.req("PATCH", "/v1/live/configmaps/infra/kube-root-ca.crt", {"data": {"A": "1"}}, token="admin-tok")
        self.assertEqual(403, code, cm_inf)
        code, cm_sec = self.req("PATCH", "/v1/live/configmaps/apps-int/demo-config", {"data": {"DB_PASSWORD": "nope"}}, token="dev-tok")
        self.assertEqual(400, code, cm_sec)
        code, cm_ok = self.req("PATCH", "/v1/live/configmaps/apps-int/demo-config", {"data": {"LOG_LEVEL": "debug"}}, token="dev-tok")
        self.assertEqual(200, code, cm_ok)
        self.assertEqual(cm_ok["updatedKeys"], ["LOG_LEVEL"])

        # Aggregated multi-pod Deployment logs
        code, dlogs = self.req("GET", "/v1/live/workloads/apps-int/demo-api/logs?tail=50", token="viewer-tok")
        self.assertEqual(200, code, dlogs)
        self.assertEqual(dlogs["podsScanned"], ["demo-api-0"])
        self.assertIn("[demo-api-0]", dlogs["logs"])

        code, tl = self.req("GET", "/v1/live/apps/swirl-cloud/timeline", token="admin-tok")
        self.assertEqual(200, code, tl)
        self.assertTrue(tl["available"])
        self.assertGreaterEqual(tl["summary"]["gitops"], 2)

        code, rtr = self.req("GET", "/v1/live/routing/trace?namespace=infra&host=console.example.eu", token="viewer-tok")
        self.assertEqual(200, code, rtr)
        self.assertTrue(rtr["available"])
        self.assertEqual(len(rtr["ingresses"]), 1)
        self.assertEqual(rtr["serviceName"], "cloud-control-plane")

        code, st = self.req("GET", "/v1/live/status", token="viewer-tok")
        self.assertEqual(200, code, st)
        self.assertTrue(st["available"])
        self.assertGreaterEqual(st["openapiPaths"], 220)
        self.assertTrue(st["backends"]["kubernetes"]["healthy"])

        code, mat = self.req("GET", "/v1/live/apps/environments", token="viewer-tok")
        self.assertEqual(200, code, mat)
        self.assertTrue(mat["available"])
        self.assertGreaterEqual(mat["summary"]["familiesTotal"], 1)

        code, pm = self.req("GET", "/v1/live/pods/apps-int/demo-api-abc/metrics?window=6h", token="viewer-tok")
        self.assertEqual(200, code, pm)
        self.assertEqual(pm["namespace"], "apps-int")
        self.assertEqual(pm["pod"], "demo-api-abc")
        code, pm_forbid = self.req("GET", "/v1/live/pods/kube-system/coredns-1/metrics", token="viewer-tok")
        self.assertEqual(403, code, pm_forbid)

        code, dr = self.req("GET", "/v1/live/dr/readiness", token="viewer-tok")
        self.assertEqual(200, code, dr)
        self.assertTrue(dr["available"])
        self.assertIn("drScore", dr)
        self.assertIn("backupVolumesExcludedEmpty", dr["summary"])
        self.assertGreaterEqual(len(dr["controls"]), 2)

        code, top = self.req("GET", "/v1/live/metrics/top?limit=5", token="viewer-tok")
        self.assertEqual(200, code, top)
        self.assertIn("topCpu", top)
        self.assertIn("topMemory", top)

        code, trf = self.req("GET", "/v1/live/routing/traffic?window=1h", token="viewer-tok")
        self.assertEqual(200, code, trf)
        self.assertIn("services", trf)

        code, gov = self.req("GET", "/v1/live/governance", token="viewer-tok")
        self.assertEqual(200, code, gov)
        self.assertTrue(gov["available"])
        self.assertIn("priorityClasses", gov)
        self.assertIn("podDisruptionBudgets", gov)
        self.assertIn("storageClasses", gov)

        code, pt = self.req("GET", "/v1/live/prometheus/targets", token="viewer-tok")
        self.assertEqual(200, code, pt)
        self.assertIn("targets", pt)

        code, hs = self.req("GET", "/v1/live/host/storage", token="viewer-tok")
        self.assertEqual(200, code, hs)
        self.assertIn("filesystems", hs)
        self.assertIn("nvmeDrives", hs)

        code, srch = self.req("GET", "/v1/live/search?q=demo", token="viewer-tok")
        self.assertEqual(200, code, srch)
        self.assertTrue(srch["available"])
        self.assertGreaterEqual(srch["total"], 1)

        code, ltel = self.req("GET", "/v1/live/observability/logging", token="viewer-tok")
        self.assertEqual(200, code, ltel)
        self.assertIn("elasticsearch", ltel)
        self.assertIn("fluentbit", ltel)

        code, vst = self.req("GET", "/v1/live/vault/status", token="viewer-tok")
        self.assertEqual(200, code, vst)
        self.assertTrue(vst["available"])
        self.assertIn("vault", vst)
        self.assertIn("eso", vst)

        code, am = self.req("GET", "/v1/live/argocd/metrics", token="viewer-tok")
        self.assertEqual(200, code, am)
        self.assertIn("summary", am)

        code, gr = self.req("GET", "/v1/live/gitlab/runners", token="viewer-tok")
        self.assertEqual(200, code, gr)
        self.assertIn("runners", gr)

        code, cp_tel = self.req("GET", "/v1/live/cluster/controlplane", token="viewer-tok")
        self.assertEqual(200, code, cp_tel)
        self.assertIn("coredns", cp_tel)
        self.assertIn("apiserver", cp_tel)

        code, rst = self.req("GET", "/v1/live/workloads/restarts", token="viewer-tok")
        self.assertEqual(200, code, rst)
        self.assertTrue(rst["available"])
        self.assertIn("items", rst)

        code, slo = self.req("GET", "/v1/live/slo/budgets", token="viewer-tok")
        self.assertEqual(200, code, slo)
        self.assertIn("services", slo)

        code, net = self.req("GET", "/v1/live/network/telemetry", token="viewer-tok")
        self.assertEqual(200, code, net)
        self.assertIn("interfaces", net)

        code, pvcs = self.req("GET", "/v1/live/storage/pvcs", token="viewer-tok")
        self.assertEqual(200, code, pvcs)
        self.assertTrue(pvcs["available"])
        self.assertIn("pvcs", pvcs)

        code, rep = self.req("GET", "/v1/live/executive/report", token="viewer-tok")
        self.assertEqual(200, code, rep)
        self.assertTrue(rep["available"])
        self.assertIn("# Swirl Cloud", rep["markdown"])

        # Non-prod batch sleep/wake: refuses prod (403) and viewer (403), allows developer/admin on apps-int
        code, sl_prod = self.req("POST", "/v1/live/apps/sleep-env", token="admin-tok", body={"namespace": "apps", "action": "sleep"})
        self.assertEqual(403, code, sl_prod)
        code, sl_view = self.req("POST", "/v1/live/apps/sleep-env", token="viewer-tok", body={"namespace": "apps-int", "action": "sleep"})
        self.assertEqual(403, code, sl_view)
        code, sl_ok = self.req("POST", "/v1/live/apps/sleep-env", token="admin-tok", body={"namespace": "apps-int", "action": "sleep"})
        self.assertEqual(200, code, sl_ok)
        self.assertEqual(sl_ok["targetReplicas"], 0)
        self.assertGreaterEqual(sl_ok["scaledCount"], 1)

        code, ro = self.req("GET", "/v1/live/workloads/apps-int/demo-api/rollout", token="viewer-tok")
        self.assertEqual(200, code, ro)
        self.assertTrue(ro["available"])
        self.assertIn(ro["state"], ("complete", "progressing", "scaled-to-zero", "degraded"))

        code, cb = self.req("GET", "/v1/live/finops/chargeback?monthlyEur=200", token="viewer-tok")
        self.assertEqual(200, code, cb)
        self.assertIn("namespaces", cb)

        code, tg = self.req("GET", "/v1/live/topology/graph", token="viewer-tok")
        self.assertEqual(200, code, tg)
        self.assertTrue(tg["available"])
        self.assertGreaterEqual(tg["summary"]["nodesTotal"], 1)

        code, pf = self.req("GET", "/v1/live/deploy/preflight", token="viewer-tok")
        self.assertEqual(200, code, pf)
        self.assertTrue(pf["available"])
        self.assertGreaterEqual(pf["totalChecks"], 5)

        # SSRF guard on /v1/live/routing/check: non-Ingress hosts MUST return 403
        code, chk_ssrf = self.req("GET", "/v1/live/routing/check?host=169.254.169.254", token="viewer-tok")
        self.assertEqual(403, code, chk_ssrf)
        code, chk_ext = self.req("GET", "/v1/live/routing/check?host=not-in-cluster.example.com", token="viewer-tok")
        self.assertEqual(403, code, chk_ext)

        code, iam_ss = self.req("GET", "/v1/live/iam/sessions/summary", token="viewer-tok")
        self.assertEqual(200, code, iam_ss)
        self.assertIn("sessions", iam_ss)

        # Batch Argo CD sync-outofsync: refuses viewer (403), supports dryRun preview and live sync
        code, sync_v = self.req("POST", "/v1/live/argocd/sync-outofsync", token="viewer-tok", body={"dryRun": True})
        self.assertEqual(403, code, sync_v)
        code, sync_dry = self.req("POST", "/v1/live/argocd/sync-outofsync", token="admin-tok", body={"dryRun": True})
        self.assertEqual(200, code, sync_dry)
        self.assertTrue(sync_dry["dryRun"])
        self.assertIn("candidates", sync_dry)
        code, sync_run = self.req("POST", "/v1/live/argocd/sync-outofsync", token="admin-tok", body={"dryRun": False})
        self.assertEqual(200, code, sync_run)
        self.assertFalse(sync_run["dryRun"])
        self.assertIn("syncedCount", sync_run)

        # Live Deployment Log Error Pattern Analyzer: deduplicates UUID/IP variance into 1 signature with count=2
        code, derr = self.req("GET", "/v1/live/workloads/apps-int/demo-api/errors?tail=100", token="viewer-tok")
        self.assertEqual(200, code, derr)
        self.assertTrue(derr["available"])
        self.assertEqual(derr["summary"]["errorCount"], 2)
        self.assertEqual(derr["summary"]["uniqueSignatures"], 1)
        self.assertEqual(derr["signatures"][0]["count"], 2)
        self.assertIn("<UUID>", derr["signatures"][0]["signature"])
        code, derr_forb = self.req("GET", "/v1/live/workloads/kube-system/coredns/errors", token="viewer-tok")
        self.assertEqual(403, code, derr_forb)

        # Live Compliance & Sovereignty Audit Evidence Package (SHA-256 across 7 pillars)
        code, apack = self.req("GET", "/v1/live/compliance/audit-pack", token="viewer-tok")
        self.assertEqual(200, code, apack)
        self.assertTrue(apack["available"])
        self.assertEqual(len(apack["integritySha256"]), 64)
        self.assertEqual(len(apack["evidence"]["pillars"]), 7)
        self.assertIn("# Swirl Cloud", apack["markdown"])

        # Live Node Maintenance & Reboot Drain-Readiness Simulator
        code, drain = self.req("GET", "/v1/live/cluster/drain-readiness", token="viewer-tok")
        self.assertEqual(200, code, drain)
        self.assertTrue(drain["available"])
        self.assertIn(drain["verdict"], ("blocked-by-freeze", "maintenance-window-required", "caution-pdb-blockers", "ready-for-rolling-drain"))
        self.assertGreaterEqual(len(drain["checklist"]), 5)

        # Live Multi-Environment ConfigMap Drift Matrix & Prometheus Alert Rules Catalog
        code, cmdiff = self.req("GET", "/v1/live/configmaps/diff", token="viewer-tok")
        self.assertEqual(200, code, cmdiff)
        self.assertTrue(cmdiff["available"])
        self.assertIn("families", cmdiff)

        code, arules = self.req("GET", "/v1/live/alerts/rules", token="viewer-tok")
        self.assertEqual(200, code, arules)
        self.assertIn("rules", arules)

        # Live Container CPU CFS Throttling & Memory Pressure + Live DORA Engineering Metrics
        code, thr = self.req("GET", "/v1/live/workloads/throttling", token="viewer-tok")
        self.assertEqual(200, code, thr)
        self.assertIn("items", thr)

        code, dora = self.req("GET", "/v1/live/dora/metrics", token="viewer-tok")
        self.assertEqual(200, code, dora)
        self.assertTrue(dora["available"])
        self.assertIn(dora["overallTier"], ("Elite", "High", "Medium", "Low"))
        self.assertIn("deploymentFrequency", dora)
        self.assertIn("changeFailureRate", dora)

        code, hyg = self.req("GET", "/v1/live/workloads/hygiene", token="viewer-tok")
        self.assertEqual(200, code, hyg)
        self.assertTrue(hyg["available"])
        self.assertIn("avgHygieneScorePct", hyg["summary"])
        self.assertGreaterEqual(len(hyg["workloads"]), 1)

        # Console API runtime profiler, CronJobs SLA health, and Longhorn storage health
        code, apim = self.req("GET", "/v1/live/api/metrics", token="viewer-tok")
        self.assertEqual(200, code, apim)
        self.assertTrue(apim["available"])
        self.assertGreaterEqual(apim["requestsTotal"], 5)
        self.assertIn("topSlowest", apim)

        code, cjh = self.req("GET", "/v1/live/cronjobs/health", token="viewer-tok")
        self.assertEqual(200, code, cjh)
        self.assertTrue(cjh["available"])
        self.assertIn("items", cjh)

        code, sh = self.req("GET", "/v1/live/storage/health", token="viewer-tok")
        self.assertEqual(200, code, sh)
        self.assertIn("volumes", sh)

        # Pod-level Zero-Trust NetworkPolicy Coverage Audit & Multi-Source Incident Post-Mortem Timeline
        code, npa = self.req("GET", "/v1/live/networkpolicies/audit", token="viewer-tok")
        self.assertEqual(200, code, npa)
        self.assertTrue(npa["available"])
        self.assertIn("ingressCoveragePct", npa["summary"])

        code, pm_tl = self.req("GET", "/v1/live/incidents/postmortem?hours=24", token="viewer-tok")
        self.assertEqual(200, code, pm_tl)
        self.assertTrue(pm_tl["available"])
        self.assertEqual(pm_tl["windowHours"], 24)
        self.assertIn("# Swirl Cloud", pm_tl["markdown"])

        code, sa = self.req("GET", "/v1/live/services/audit", token="viewer-tok")
        self.assertEqual(200, code, sa)
        self.assertTrue(sa["available"])
        self.assertIn("meshHealthScorePct", sa["summary"])

        # 30d/90d Capacity Forecast, ExternalSecrets Audit, and GitLab Stale MR Radar
        code, fc = self.req("GET", "/v1/live/observability/capacity-forecast", token="viewer-tok")
        self.assertEqual(200, code, fc)
        self.assertIn("dimensions", fc)

        code, esa = self.req("GET", "/v1/live/vault/externalsecrets/audit", token="viewer-tok")
        self.assertEqual(200, code, esa)
        self.assertTrue(esa["available"])
        self.assertIn("externalSecrets", esa)

        code, mra = self.req("GET", "/v1/live/gitlab/mrs/audit", token="viewer-tok")
        self.assertEqual(200, code, mra)
        self.assertIn("mergeRequests", mra)

        # Pod QoS/Scheduling Diagnostics & 8-Pillar Sovereign Cloud Maturity Scorecard
        code, sch = self.req("GET", "/v1/live/workloads/scheduling", token="viewer-tok")
        self.assertEqual(200, code, sch)
        self.assertTrue(sch["available"])
        self.assertIn("activePods", sch["summary"])

        code, sov = self.req("GET", "/v1/live/sovereignty/scorecard", token="viewer-tok")
        self.assertEqual(200, code, sov)
        self.assertTrue(sov["available"])
        self.assertEqual(len(sov["pillars"]), 8)
        self.assertIn(sov["grade"], ("A+", "A", "B+", "B", "C"))

        code, rhyg = self.req("GET", "/v1/live/gitlab/registry/hygiene", token="viewer-tok")
        self.assertEqual(200, code, rhyg)
        self.assertIn("repositories", rhyg)

        code, rsp = self.req("GET", "/v1/live/finops/rightsizing/patches", token="viewer-tok")
        self.assertEqual(200, code, rsp)
        self.assertTrue(rsp["available"])
        self.assertIn("patches", rsp)

        code, age = self.req("GET", "/v1/live/workloads/age-audit", token="viewer-tok")
        self.assertEqual(200, code, age)
        self.assertTrue(age["available"])
        self.assertIn("oldestPods", age)

        code, saud = self.req("GET", "/v1/live/alerts/silences/audit", token="viewer-tok")
        self.assertEqual(200, code, saud)
        self.assertIn("longLivedSilences", saud)

        # Deployment Revision History, ResourceQuota Exhaustion Audit, and Weekly SLA Digest
        code, qa = self.req("GET", "/v1/live/quotas/audit", token="viewer-tok")
        self.assertEqual(200, code, qa)
        self.assertTrue(qa["available"])
        self.assertIn("hotDimensions", qa)

        code, wd = self.req("GET", "/v1/live/slo/weekly-digest", token="viewer-tok")
        self.assertEqual(200, code, wd)
        self.assertTrue(wd["available"])
        self.assertIn("# Swirl Cloud", wd["markdown"])

        code, dh_ok = self.req("GET", "/v1/live/workloads/apps-int/demo-api/history", token="viewer-tok")
        self.assertEqual(200, code, dh_ok)
        self.assertEqual(dh_ok["currentRevision"], 3)
        self.assertEqual(dh_ok["revisionCount"], 1)

        code, dh_forb = self.req("GET", "/v1/live/workloads/kube-system/coredns/history", token="viewer-tok")
        self.assertEqual(403, code, dh_forb)

        code, eff = self.req("GET", "/v1/live/workloads/efficiency", token="viewer-tok")
        self.assertEqual(200, code, eff)
        self.assertIn("namespaces", eff)

        code, hinfo = self.req("GET", "/v1/live/host/info", token="viewer-tok")
        self.assertEqual(200, code, hinfo)
        self.assertTrue(hinfo["available"])
        self.assertIn("host", hinfo)

        # Non-prod Deployment Rollback (refuses prod/viewer 403, allows dev on apps-int), Events Summary, Capabilities
        code, rb_prod = self.req("POST", "/v1/live/workloads/apps/demo-api/rollback", token="admin-tok", body={"revision": 3})
        self.assertEqual(403, code, rb_prod)
        code, rb_view = self.req("POST", "/v1/live/workloads/apps-int/demo-api/rollback", token="viewer-tok", body={"revision": 3})
        self.assertEqual(403, code, rb_view)
        code, rb_ok = self.req("POST", "/v1/live/workloads/apps-int/demo-api/rollback", token="dev-tok", body={"revision": 3})
        self.assertEqual(200, code, rb_ok)
        self.assertTrue(rb_ok["rolledBack"])
        self.assertEqual(rb_ok["targetRevision"], 3)

        code, evs = self.req("GET", "/v1/live/events/summary", token="viewer-tok")
        self.assertEqual(200, code, evs)
        self.assertTrue(evs["available"])
        self.assertIn("topReasons", evs)

        code, caps = self.req("GET", "/v1/live/capabilities", token="admin-tok")
        self.assertEqual(200, code, caps)
        self.assertTrue(caps["available"])
        self.assertFalse(caps["securityPosture"]["k8sSecretReadsAllowed"])
        self.assertTrue(caps["permissions"]["canRollbackNonProd"])

        code, hm = self.req("GET", "/v1/live/health/matrix", token="viewer-tok")
        self.assertEqual(200, code, hm)
        self.assertTrue(hm["available"])
        self.assertEqual(hm["totalComponents"], 10)
        self.assertIn(hm["overallStatus"], ("operational", "degraded", "outage"))

        code, rb = self.req("GET", "/v1/live/incidents/runbooks", token="viewer-tok")
        self.assertEqual(200, code, rb)
        self.assertTrue(rb["available"])
        self.assertGreaterEqual(len(rb["playbooks"]), 1)

        code, iam_a = self.req("GET", "/v1/live/iam/security-audit", token="viewer-tok")
        self.assertEqual(200, code, iam_a)
        self.assertIn("findings", iam_a)

        code, sp = self.req("GET", "/v1/live/workloads/stuck-pods", token="viewer-tok")
        self.assertEqual(200, code, sp)
        self.assertTrue(sp["available"])
        self.assertIn("pods", sp)

        code, drf = self.req("GET", "/v1/live/argocd/drift", token="viewer-tok")
        self.assertEqual(200, code, drf)
        self.assertTrue(drf["available"])
        self.assertIn("fleetSyncPct", drf["summary"])

        code, card = self.req("GET", "/v1/live/prometheus/cardinality", token="viewer-tok")
        self.assertEqual(200, code, card)
        self.assertIn("topMetricsBySeries", card)

        code, pa = self.req("GET", "/v1/live/workloads/probes-audit", token="viewer-tok")
        self.assertEqual(200, code, pa)
        self.assertTrue(pa["available"])
        self.assertIn("avgReliabilityScore", pa["summary"])

        code, an = self.req("GET", "/v1/live/alerts/noise", token="viewer-tok")
        self.assertEqual(200, code, an)
        self.assertIn("alerts", an)

        code, bka = self.req("GET", "/v1/live/storage/backups/audit", token="viewer-tok")
        self.assertEqual(200, code, bka)
        self.assertIn("volumes", bka)

        code, saa = self.req("GET", "/v1/live/security/serviceaccounts", token="viewer-tok")
        self.assertEqual(200, code, saa)
        self.assertTrue(saa["available"])
        self.assertIn("hygieneScore", saa["summary"])

        code, imgp = self.req("GET", "/v1/live/security/image-policy", token="viewer-tok")
        self.assertEqual(200, code, imgp)
        self.assertTrue(imgp["available"])
        self.assertIn("policyScore", imgp["summary"])

        code, rta = self.req("GET", "/v1/live/routing/audit", token="viewer-tok")
        self.assertEqual(200, code, rta)
        self.assertTrue(rta["available"])
        self.assertIn("postureScore", rta["summary"])
        self.assertGreaterEqual(rta["summary"]["tlsEnabledRoutes"], 1)

        code, dsat = self.req("GET", "/v1/live/datastores/saturation", token="viewer-tok")
        self.assertEqual(200, code, dsat)
        self.assertIn("signals", dsat)

        code, roa = self.req("GET", "/v1/live/workloads/rollouts-audit", token="viewer-tok")
        self.assertEqual(200, code, roa)
        self.assertTrue(roa["available"])
        self.assertIn("readyPct", roa["summary"])

        code, secp = self.req("GET", "/v1/live/security/posture", token="viewer-tok")
        self.assertEqual(200, code, secp)
        self.assertTrue(secp["available"])
        self.assertEqual(len(secp["pillars"]), 6)
        self.assertIn("# Swirl Cloud", secp["markdown"])

        code, fw = self.req("GET", "/v1/live/finops/waste", token="viewer-tok")
        self.assertEqual(200, code, fw)
        self.assertTrue(fw["available"])
        self.assertIn("opportunities", fw)

        code, la = self.req("GET", "/v1/live/workloads/limits-audit", token="viewer-tok")
        self.assertEqual(200, code, la)
        self.assertTrue(la["available"])
        self.assertIn("governanceScore", la["summary"])

        code, drr = self.req("GET", "/v1/live/dr/report", token="viewer-tok")
        self.assertEqual(200, code, drr)
        self.assertTrue(drr["available"])
        self.assertEqual(len(drr["integritySha256"]), 64)
        self.assertIn("# Swirl Cloud", drr["markdown"])

        code, cif = self.req("GET", "/v1/live/gitlab/ci/failures", token="viewer-tok")
        self.assertEqual(200, code, cif)
        self.assertIn("projects", cif)
        for rf in cif.get("recentFailures", []):
            self.assertIsNotNone(rf.get("id"), f"recentFailures entry missing pipeline id: {rf}")

        code, br = self.req("GET", "/v1/live/topology/blast-radius?namespace=apps-int", token="viewer-tok")
        self.assertEqual(200, code, br)
        self.assertTrue(br["available"])
        self.assertIn("blastTier", br)

        code, hsec = self.req("GET", "/v1/live/host/security", token="viewer-tok")
        self.assertEqual(200, code, hsec)
        self.assertIn("checks", hsec)

        code, ho = self.req("GET", "/v1/live/sre/handover", token="viewer-tok")
        self.assertEqual(200, code, ho)
        self.assertTrue(ho["available"])
        self.assertEqual(len(ho["integritySha256"]), 64)
        self.assertIn("# Swirl Cloud", ho["markdown"])

        code, pdba = self.req("GET", "/v1/live/cluster/pdb-audit", token="viewer-tok")
        self.assertEqual(200, code, pdba)
        self.assertTrue(pdba["available"])
        self.assertIn("pdbCoveragePct", pdba["summary"])

        code, cma = self.req("GET", "/v1/live/configmaps/audit", token="viewer-tok")
        self.assertEqual(200, code, cma)
        self.assertTrue(cma["available"])
        self.assertIn("largestConfigMaps", cma)

        code, asum = self.req("GET", "/v1/live/audit/summary", token="admin-tok")
        self.assertEqual(200, code, asum)
        self.assertTrue(asum["available"])
        self.assertIn("topActors", asum)

        code, eph = self.req("GET", "/v1/live/storage/ephemeral", token="viewer-tok")
        self.assertEqual(200, code, eph)
        self.assertIn("pods", eph)

        code, slw = self.req("GET", "/v1/live/routing/slow-endpoints?window=1h", token="viewer-tok")
        self.assertEqual(200, code, slw)
        self.assertIn("slowest", slw)

        code, nss = self.req("GET", "/v1/live/namespaces/summary", token="viewer-tok")
        self.assertEqual(200, code, nss)
        self.assertTrue(nss["available"])
        self.assertIn("namespaces", nss)

        code, glr = self.req("GET", "/v1/live/gitlab/releases", token="viewer-tok")
        self.assertEqual(200, code, glr)
        self.assertIn("projects", glr)

        code, nth = self.req("GET", "/v1/live/notifications/health", token="viewer-tok")
        self.assertEqual(200, code, nth)
        self.assertTrue(nth["available"])
        self.assertEqual(len(nth["channels"]), 3)

        code, bt = self.req("GET", "/v1/live/workloads/boot-times", token="viewer-tok")
        self.assertEqual(200, code, bt)
        self.assertTrue(bt["available"])
        self.assertIn("slowestPods", bt)

        code, rp = self.req("GET", "/v1/live/prometheus/rules-perf", token="viewer-tok")
        self.assertEqual(200, code, rp)
        self.assertIn("groups", rp)

        code, tlsa = self.req("GET", "/v1/live/routing/tls-audit", token="viewer-tok")
        self.assertEqual(200, code, tlsa)
        self.assertTrue(tlsa["available"])
        self.assertIn("conflicts", tlsa)

        code, par = self.req("GET", "/v1/live/apps/parity", token="viewer-tok")
        self.assertEqual(200, code, par)
        self.assertTrue(par["available"])
        self.assertIn("families", par)

        code, psc = self.req("GET", "/v1/live/platform/scorecard", token="viewer-tok")
        self.assertEqual(200, code, psc)
        self.assertTrue(psc["available"])
        self.assertEqual(len(psc["dimensions"]), 6)
        self.assertIn("# Swirl Cloud", psc["markdown"])

        code, wev = self.req("GET", "/v1/live/events/warnings", token="viewer-tok")
        self.assertEqual(200, code, wev)
        self.assertTrue(wev["available"])
        self.assertIn("warnings", wev)

        code, nd = self.req("GET", "/v1/live/network/drops", token="viewer-tok")
        self.assertEqual(200, code, nd)
        self.assertIn("pods", nd)

        code, si = self.req("GET", "/v1/live/storage/iops", token="viewer-tok")
        self.assertEqual(200, code, si)
        self.assertIn("devices", si)

        code, rc = self.req("GET", "/v1/live/security/rotation-calendar", token="viewer-tok")
        self.assertEqual(200, code, rc)
        self.assertIn("items", rc)

        code, ml = self.req("GET", "/v1/live/workloads/memory-leaks", token="viewer-tok")
        self.assertEqual(200, code, ml)
        self.assertIn("suspects", ml)

        code, hr = self.req("GET", "/v1/live/workloads/headroom", token="viewer-tok")
        self.assertEqual(200, code, hr)
        self.assertIn("containers", hr)

        code, pj = self.req("GET", "/v1/live/prometheus/jobs", token="viewer-tok")
        self.assertEqual(200, code, pj)
        self.assertIn("jobs", pj)

        code, cs = self.req("GET", "/v1/live/cronjobs/schedule", token="viewer-tok")
        self.assertEqual(200, code, cs)
        self.assertTrue(cs["available"])
        self.assertIn("overlaps", cs)

        code, ex = self.req("GET", "/v1/live/exit/checklist", token="viewer-tok")
        self.assertEqual(200, code, ex)
        self.assertTrue(ex["available"])
        self.assertEqual(len(ex["checks"]), 5)
        self.assertIn("# Swirl Cloud", ex["markdown"])

        code, pr = self.req("GET", "/v1/live/security/privileges", token="viewer-tok")
        self.assertEqual(200, code, pr)
        self.assertTrue(pr["available"])
        self.assertIn("privilegeScore", pr["summary"])

        code, gs = self.req("GET", "/v1/live/observability/golden-signals", token="viewer-tok")
        self.assertEqual(200, code, gs)
        self.assertIn("signals", gs)

        code, cl = self.req("GET", "/v1/live/workloads/cpu-limits", token="viewer-tok")
        self.assertEqual(200, code, cl)
        self.assertIn("containers", cl)

        code, ap = self.req("GET", "/v1/live/cluster/apiserver", token="viewer-tok")
        self.assertEqual(200, code, ap)
        self.assertIn("byVerb", ap)

        code, tc = self.req("GET", "/v1/live/security/tls-compliance", token="viewer-tok")
        self.assertEqual(200, code, tc)
        self.assertIn("endpoints", tc)

        code, fs = self.req("GET", "/v1/live/finops/savings-summary?monthlyEur=180", token="viewer-tok")
        self.assertEqual(200, code, fs)
        self.assertTrue(fs["available"])
        self.assertGreater(fs["summary"]["annualSavingsEur"], 0)

        code, cr = self.req("GET", "/v1/live/workloads/crash-rate", token="viewer-tok")
        self.assertEqual(200, code, cr)
        self.assertIn("containers", cr)

        code, sf = self.req("GET", "/v1/live/storage/forecast", token="viewer-tok")
        self.assertEqual(200, code, sf)
        self.assertIn("pvcs", sf)

        code, av = self.req("GET", "/v1/live/argocd/velocity", token="viewer-tok")
        self.assertEqual(200, code, av)
        self.assertTrue(av["available"])
        self.assertIn("applications", av)

        code, rtb = self.req("GET", "/v1/live/workloads/runtimes", token="viewer-tok")
        self.assertEqual(200, code, rtb)
        self.assertTrue(rtb["available"])
        self.assertIn("stacks", rtb)

        code, rsli = self.req("GET", "/v1/live/routing/sli", token="viewer-tok")
        self.assertEqual(200, code, rsli)
        self.assertIn("services", rsli)

        code, rsum = self.req("GET", "/v1/live/readiness/summary", token="viewer-tok")
        self.assertEqual(200, code, rsum)
        self.assertTrue(rsum["available"])
        self.assertGreaterEqual(rsum["surface"]["openapiPaths"], 340)

        # CLI argparse regression guard: verify swirl-cli.py --help and live --help parse cleanly (prevents unescaped % in help strings)
        import subprocess as _sp  # noqa: PLC0415
        for cli_args in (["--help"], ["live", "--help"]):
            res_cli = _sp.run([sys.executable, str(ROOT / "scripts/swirl-cli.py"), *cli_args], capture_output=True, text=True, check=False)
            self.assertEqual(0, res_cli.returncode, f"swirl-cli.py {cli_args} failed: {res_cli.stderr}")

        # Safe controller-owned pod delete/recreate: refuses infra (403), viewer (403), standalone pod (400), allows dev/admin on apps-int owned pod
        code, del_infra = self.req("DELETE", "/v1/live/pods/infra/vault-0", token="admin-tok")
        self.assertEqual(403, code, del_infra)
        code, del_viewer = self.req("DELETE", "/v1/live/pods/apps-int/demo-api-0", token="viewer-tok")
        self.assertEqual(403, code, del_viewer)
        code, del_orphan = self.req("DELETE", "/v1/live/pods/apps-int/standalone-pod", token="admin-tok")
        self.assertEqual(400, code, del_orphan)
        code, del_ok = self.req("DELETE", "/v1/live/pods/apps-int/demo-api-0", token="dev-tok")
        self.assertEqual(200, code, del_ok)
        self.assertTrue(del_ok["deleted"])

    def test_live_alertmanager_silences_crud_and_rbac(self) -> None:
        from http.server import BaseHTTPRequestHandler
        silences_db: dict[str, dict] = {}

        class FakeAM(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                body = json.dumps(list(silences_db.values())).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                ln = int(self.headers.get("Content-Length") or 0)
                data = json.loads(self.rfile.read(ln).decode("utf-8"))
                sid = "11111111-2222-3333-4444-555555555555"
                silences_db[sid] = {"id": sid, "status": {"state": "active"}, **data}
                body = json.dumps({"silenceID": sid}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_DELETE(self):
                sid = self.path.rsplit("/", 1)[-1]
                if sid in silences_db:
                    silences_db[sid]["status"]["state"] = "expired"
                self.send_response(200)
                self.end_headers()

        am_srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeAM)
        am_t = threading.Thread(target=am_srv.serve_forever, daemon=True)
        am_t.start()
        h = cloud_api.make_handler(
            self.plane,
            self.tokens,
            rate_limiter=cloud_api.RateLimiter(max_requests=0),
            alertmanager_url=f"http://127.0.0.1:{am_srv.server_port}",
            live_k8s=self.k8s,
        )
        srv2 = ThreadingHTTPServer(("127.0.0.1", 0), h)
        t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
        t2.start()
        try:
            def req2(method, path, payload=None, token="admin-tok"):
                data = json.dumps(payload).encode("utf-8") if payload is not None else None
                hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
                if data is not None:
                    hdrs["Content-Type"] = "application/json"
                r = Request(f"http://127.0.0.1:{srv2.server_port}{path}", data=data, headers=hdrs, method=method)
                try:
                    with urlopen(r, timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except HTTPError as err:
                    with err:
                        return err.code, json.loads(err.read().decode("utf-8"))

            # Viewer cannot create silence; invalid duration or missing comment refused
            code, denied = req2("POST", "/v1/live/alerts/silences", {"alertname": "DiskFull", "durationMinutes": 60, "comment": "maint"}, token="viewer-tok")
            self.assertEqual(403, code, denied)
            code, bad = req2("POST", "/v1/live/alerts/silences", {"alertname": "DiskFull", "durationMinutes": 60, "comment": ""}, token="admin-tok")
            self.assertEqual(400, code, bad)

            # Admin creates -> lists -> expires silence
            code, cr = req2("POST", "/v1/live/alerts/silences", {"alertname": "DiskFull", "namespace": "infra", "durationMinutes": 120, "comment": "Planned NVMe maintenance"}, token="admin-tok")
            self.assertEqual(201, code, cr)
            sid = cr["silenceId"]
            code, lst = req2("GET", "/v1/live/alerts/silences", token="viewer-tok")
            self.assertEqual(200, code, lst)
            self.assertEqual(lst["count"], 1)
            code, ex = req2("DELETE", f"/v1/live/alerts/silences/{sid}", token="admin-tok")
            self.assertEqual(200, code, ex)
            self.assertTrue(ex["expired"])
            code, lst2 = req2("GET", "/v1/live/alerts/silences", token="viewer-tok")
            self.assertEqual(lst2["count"], 0)
        finally:
            srv2.shutdown()
            srv2.server_close()
            am_srv.shutdown()
            am_srv.server_close()

    def test_live_certificates_and_host_maintenance_prometheus(self) -> None:
        import time
        from http.server import BaseHTTPRequestHandler
        from urllib.parse import parse_qs, urlparse

        now = int(time.time())
        prom_data = {
            "probe_ssl_earliest_cert_expiry": [
                {"metric": {"instance": "https://console.swirlit.dev/", "job": "availability-probes", "namespace": "infra"}, "value": [now, str(now + 60 * 86400)]},
                {"metric": {"instance": "https://expiring.swirlit.dev/", "job": "availability-probes", "namespace": "apps"}, "value": [now, str(now + 10 * 86400)]},
            ],
            "probe_tls_version_info": [
                {"metric": {"instance": "https://console.swirlit.dev/", "version": "TLS 1.3"}, "value": [now, "1"]},
                {"metric": {"instance": "https://expiring.swirlit.dev/", "version": "TLS 1.2"}, "value": [now, "1"]},
            ],
            "traefik_tls_certs_not_after": [
                {"metric": {"cn": "CloudFlare Origin Certificate", "sans": "*.swirlit.dev,swirlit.dev", "node": "swirl-node-01", "serial": "111"}, "value": [now, str(now + 900 * 86400)]},
            ],
            "swirl_cloud_k3s_certificate_expiry_timestamp_seconds": [
                {"metric": {"node": "swirl-node-01", "scope": "server", "file": "serving-kube-apiserver.crt", "ca": "false"}, "value": [now, str(now + 300 * 86400)]},
                {"metric": {"node": "swirl-node-01", "scope": "server", "file": "server-ca.crt", "ca": "true"}, "value": [now, str(now + 3000 * 86400)]},
            ],
            "swirl_cloud_systemd_unit_last_run_success": [
                {"metric": {"node": "swirl-node-01", "unit": "swirl-cloud-k3s-backup.service"}, "value": [now, "1"]},
                {"metric": {"node": "swirl-node-01", "unit": "swirl-cloud-postgres-dump.service"}, "value": [now, "0"]},
            ],
            "swirl_cloud_systemd_unit_last_run_timestamp_seconds": [
                {"metric": {"node": "swirl-node-01", "unit": "swirl-cloud-k3s-backup.service"}, "value": [now, str(now - 3600)]},
                {"metric": {"node": "swirl-node-01", "unit": "swirl-cloud-postgres-dump.service"}, "value": [now, str(now - 1800)]},
            ],
            "swirl_cloud_systemd_unit_last_success_timestamp_seconds": [
                {"metric": {"node": "swirl-node-01", "unit": "swirl-cloud-k3s-backup.service"}, "value": [now, str(now - 3600)]},
                {"metric": {"node": "swirl-node-01", "unit": "swirl-cloud-postgres-dump.service"}, "value": [now, str(now - 21600)]},
            ],
            "swirl_cloud_aide_entries": [
                {"metric": {"change": "added"}, "value": [now, "5"]},
                {"metric": {"change": "changed"}, "value": [now, "2"]},
            ],
            "swirl_cloud_aide_report_timestamp_seconds": [{"metric": {}, "value": [now, str(now - 7200)]}],
            "swirl_cloud_audit_seal_last_success_timestamp_seconds": [{"metric": {}, "value": [now, str(now - 14400)]}],
            "swirl_cloud_audit_seal_day_documents": [{"metric": {}, "value": [now, "420"]}],
            "swirl_cloud_evidence_pack_last_success_timestamp_seconds": [{"metric": {}, "value": [now, str(now - 3 * 86400)]}],
            "swirl_cloud_restore_check_last_success_timestamp_seconds": [{"metric": {"database": "swirl_demo_app_uat"}, "value": [now, str(now - 2 * 86400)]}],
            "swirl_cloud_restore_check_duration_seconds": [{"metric": {}, "value": [now, "12.4"]}],
            "swirl_cloud_mail_relay_up": [{"metric": {}, "value": [now, "1"]}],
            "swirl_cloud_mail_relay_queue_messages": [{"metric": {}, "value": [now, "0"]}],
            "swirl_cloud_mail_relay_configured_senders": [{"metric": {}, "value": [now, "4"]}],
        }

        class FakeProm(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                parsed_p = urlparse(self.path)
                q = parse_qs(parsed_p.query).get("query", [""])[0]
                if parsed_p.path.endswith("/query_range"):
                    vals = [[now - 600, "24.5"], [now - 300, "31.2"], [now, "28.0"]]
                    payload = {"status": "success", "data": {"resultType": "matrix", "result": [{"metric": {}, "values": vals}]}}
                else:
                    payload = {"status": "success", "data": {"resultType": "vector", "result": prom_data.get(q, [])}}
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        prom_srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeProm)
        threading.Thread(target=prom_srv.serve_forever, daemon=True).start()
        h = cloud_api.make_handler(
            self.plane,
            self.tokens,
            rate_limiter=cloud_api.RateLimiter(max_requests=0),
            prometheus_url=f"http://127.0.0.1:{prom_srv.server_port}",
            live_k8s=self.k8s,
        )
        srv2 = ThreadingHTTPServer(("127.0.0.1", 0), h)
        threading.Thread(target=srv2.serve_forever, daemon=True).start()
        try:
            def req2(path):
                r = Request(f"http://127.0.0.1:{srv2.server_port}{path}", headers={"Authorization": "Bearer viewer-tok", "Accept": "application/json"})
                with urlopen(r, timeout=5) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))

            code, certs = req2("/v1/live/certificates")
            self.assertEqual(200, code, certs)
            self.assertTrue(certs["available"])
            self.assertEqual(certs["summary"]["httpsTotal"], 2)
            self.assertEqual(certs["summary"]["tls13Count"], 1)
            self.assertEqual(certs["summary"]["traefikTotal"], 1)
            self.assertEqual(certs["summary"]["k3sTotal"], 2)
            self.assertEqual(certs["summary"]["expiringSoonCount"], 1)
            self.assertEqual(certs["httpsEndpoints"][0]["status"], "critical")

            code, maint = req2("/v1/live/host/maintenance")
            self.assertEqual(200, code, maint)
            self.assertTrue(maint["available"])
            self.assertEqual(maint["summary"]["systemdUnitsTotal"], 2)
            self.assertEqual(maint["summary"]["systemdUnitsHealthy"], 1)
            self.assertEqual(maint["summary"]["systemdUnitsFailed"], 1)
            self.assertTrue(maint["summary"]["mailRelayUp"])
            self.assertEqual(maint["systemdUnits"][0]["unit"], "swirl-cloud-postgres-dump.service")
            self.assertFalse(maint["systemdUnits"][0]["healthy"])
            self.assertEqual(maint["backups"]["restoreDrillDatabase"], "swirl_demo_app_uat")
            self.assertEqual(maint["integrity"]["aideEntries"]["added"], 5)

            code, tr = req2("/v1/live/metrics/trends?window=6h")
            self.assertEqual(200, code, tr)
            self.assertTrue(tr["available"])
            self.assertEqual(tr["window"], "6h")
            self.assertEqual(len(tr["series"]), 6)
            self.assertEqual(tr["series"][0]["current"], 28.0)
            self.assertEqual(tr["series"][0]["min"], 24.5)
            self.assertEqual(tr["series"][0]["max"], 31.2)

            code, pqi = req2("/v1/live/prometheus/query?query=swirl_cloud_mail_relay_up&mode=instant")
            self.assertEqual(200, code, pqi)
            self.assertTrue(pqi["available"])
            self.assertEqual(pqi["count"], 1)
            self.assertEqual(pqi["results"][0]["value"], 1.0)

            code, pqr = req2("/v1/live/prometheus/query?query=up&mode=range&window=6h")
            self.assertEqual(200, code, pqr)
            self.assertTrue(pqr["available"])
            self.assertEqual(pqr["mode"], "range")
            self.assertEqual(pqr["results"][0]["current"], 28.0)

            code, tri = req2("/v1/live/incidents/triage")
            self.assertEqual(200, code, tri)
            self.assertTrue(tri["available"])
            self.assertIn("healthScore", tri)
            self.assertGreaterEqual(tri["summary"]["warning"], 1)
            self.assertTrue(any(f["category"] == "host-maintenance" for f in tri["findings"]))
            self.assertGreater(tri["healthScore"], 50)

            code, rj = req2("/v1/live/storage/recurring-jobs")
            self.assertEqual(200, code, rj)
            self.assertTrue(rj["available"])
            self.assertEqual(rj["summary"]["totalJobs"], 2)
            self.assertEqual(rj["summary"]["backupJobs"], 1)
            self.assertEqual(rj["summary"]["trimJobs"], 1)

            code, ek = req2("/v1/live/workloads/apps-int/demo-api/env-keys?compareNamespace=apps")
            self.assertEqual(200, code, ek)
            self.assertTrue(ek["available"])
            self.assertTrue(ek["valuesRedacted"])
            self.assertNotIn("DO-NOT-LEAK-THIS-LITERAL-VALUE", json.dumps(ek))
            self.assertNotIn("SECRET-PROD-CANARY", json.dumps(ek))
            self.assertEqual(ek["summary"]["totalKeys"], 2)
            self.assertEqual(ek["summary"]["secretKeyRefs"], 1)
            self.assertTrue(ek["diff"]["found"])
            self.assertFalse(ek["diff"]["inParity"])
            self.assertIn("api:DB_PASSWORD", ek["diff"]["onlyInPrimary"])
            self.assertIn("api:PROD_ONLY_FLAG", ek["diff"]["onlyInCompare"])
            self.assertEqual(len(ek["diff"]["sourceChanged"]), 1)

            code, mnt = req2("/v1/live/storage/mounts")
            self.assertEqual(200, code, mnt)
            self.assertTrue(mnt["available"])
            self.assertIn("totalMounts", mnt["summary"])

            code, ph = req2("/v1/live/probes/history?target=https://example.eu&window=24h")
            self.assertEqual(200, code, ph)
            self.assertTrue(ph["available"])
            self.assertEqual(ph["target"], "https://example.eu")
            self.assertEqual(ph["window"], "24h")
            self.assertGreaterEqual(ph["summary"]["samples"], 1)

            code, chg = req2("/v1/live/workloads/changes?hours=72")
            self.assertEqual(200, code, chg)
            self.assertTrue(chg["available"])
            self.assertIn("totalChanges", chg["summary"])

            code, den = req2("/v1/live/cluster/density")
            self.assertEqual(200, code, den)
            self.assertTrue(den["available"])
            self.assertIn("namespacesCount", den["summary"])

            code, trm = req2("/v1/live/workloads/termination-reasons")
            self.assertEqual(200, code, trm)
            self.assertTrue(trm["available"])
            self.assertIn("findingsTotal", trm["summary"])

            code, orp = req2("/v1/live/routing/orphans")
            self.assertEqual(200, code, orp)
            self.assertTrue(orp["available"])
            self.assertIn("routingIntegrityPct", orp["summary"])

            code, krn = req2("/v1/live/host/kernel")
            self.assertEqual(200, code, krn)
            self.assertTrue(krn["available"])
            self.assertIn("metrics", krn)

            code, ed = req2("/v1/live/compliance/executive-digest")
            self.assertEqual(200, code, ed)
            self.assertTrue(ed["available"])
            self.assertEqual(len(ed["integritySha256"]), 64)
            self.assertIn("Executive Compliance", ed["markdown"])

            code, vem = req2("/v1/live/vault/externalsecrets/map")
            self.assertEqual(200, code, vem)
            self.assertIn("mappings", vem)

            code, sc = req2("/v1/live/storage/classes")
            self.assertEqual(200, code, sc)
            self.assertTrue(sc["available"])
            self.assertEqual(sc["summary"]["storageClassesTotal"], 1)
            self.assertGreater(sc["summary"]["totalAllocatedGiB"], 0)

            code, gb = req2("/v1/live/gitlab/branches")
            self.assertEqual(200, code, gb)
            self.assertIn("projects", gb)

            code, ar = req2("/v1/live/alerts/routing")
            self.assertEqual(200, code, ar)
            self.assertIn("receivers", ar)

            code, reg = req2("/v1/live/security/registries")
            self.assertEqual(200, code, reg)
            self.assertTrue(reg["available"])
            self.assertIn("registries", reg)

            code, pa = req2("/v1/live/prometheus/alerts-state")
            self.assertEqual(200, code, pa)
            self.assertIn("alerts", pa)

            code, re_err = req2("/v1/live/routing/errors")
            self.assertEqual(200, code, re_err)
            self.assertTrue(re_err["available"])
            self.assertIn("errors", re_err)

            code, un = req2("/v1/live/workloads/unready")
            self.assertEqual(200, code, un)
            self.assertTrue(un["available"])
            self.assertIn("unreadyPods", un)

            code, lhr = req2("/v1/live/storage/replicas")
            self.assertEqual(200, code, lhr)
            self.assertIn("volumes", lhr)

            code, sck = req2("/v1/live/control-plane/self-check")
            self.assertEqual(200, code, sck)
            self.assertTrue(sck["available"])
            self.assertEqual(sck["runtime"]["sqliteIntegrity"], "ok")
            self.assertGreaterEqual(sck["runtime"]["openapiPaths"], 515)
            self.assertEqual(sck["runtime"]["liveMcpTools"], 835)

            code, qh = req2("/v1/live/quotas/headroom")
            self.assertEqual(200, code, qh)
            self.assertTrue(qh["available"])
            self.assertGreaterEqual(qh["summary"]["quotasCount"], 1)

            code, lc = req2("/v1/live/security/capabilities")
            self.assertEqual(200, code, lc)
            self.assertTrue(lc["available"])
            self.assertIn("dropAllPct", lc["summary"])

            code, bf = req2("/v1/live/storage/backups/footprint")
            self.assertEqual(200, code, bf)
            self.assertTrue(bf["available"])
            self.assertEqual(bf["summary"]["backupVolumesTotal"], 1)

            code, irp = req2("/v1/live/iam/realm-policy")
            self.assertEqual(200, code, irp)
            self.assertIn("posture", irp)

            code, pth = req2("/v1/live/prometheus/targets/health")
            self.assertEqual(200, code, pth)
            self.assertIn("issues", pth)

            code, inv = req2("/v1/live/inventory/export")
            self.assertEqual(200, code, inv)
            self.assertTrue(inv["available"])
            self.assertEqual(len(inv["integritySha256"]), 64)
            self.assertIn("Asset Register", inv["markdown"])

            code, wsa = req2("/v1/live/security/workloads-sa")
            self.assertEqual(200, code, wsa)
            self.assertTrue(wsa["available"])
            self.assertIn("cis515CompliancePct", wsa["summary"])

            code, tsdb = req2("/v1/live/prometheus/tsdb")
            self.assertEqual(200, code, tsdb)
            self.assertTrue(tsdb["available"])
            self.assertIn("headSeries", tsdb["summary"])

            code, nt = req2("/v1/live/network/top-talkers")
            self.assertEqual(200, code, nt)
            self.assertTrue(nt["available"])
            self.assertIn("pods", nt)

            code, wo = req2("/v1/live/reports/weekly-ops")
            self.assertEqual(200, code, wo)
            self.assertTrue(wo["available"])
            self.assertEqual(len(wo["integritySha256"]), 64)
            self.assertIn("Weekly SRE", wo["markdown"])

            code, evt = req2("/v1/live/events/timeline")
            self.assertEqual(200, code, evt)
            self.assertTrue(evt["available"])
            self.assertIn("events", evt)

            code, ima = req2("/v1/live/security/image-ages")
            self.assertEqual(200, code, ima)
            self.assertTrue(ima["available"])
            self.assertIn("containersScanned", ima["summary"])

            code, ping = req2("/v1/live/prometheus/ingestion")
            self.assertEqual(200, code, ping)
            self.assertTrue(ping["available"])
            self.assertIn("metrics", ping)

            code, svp = req2("/v1/live/routing/service-ports")
            self.assertEqual(200, code, svp)
            self.assertTrue(svp["available"])
            self.assertIn("zeroExternalBypass", svp["summary"])

            code, lat = req2("/v1/live/status/latency")
            self.assertEqual(200, code, lat)
            self.assertTrue(lat["available"])
            self.assertEqual(len(lat["backends"]), 6)

            code, dna = req2("/v1/live/network/dns-audit")
            self.assertEqual(200, code, dna)
            self.assertTrue(dna["available"])
            self.assertIn("byPolicy", dna)

            code, cmu = req2("/v1/live/configmaps/usage")
            self.assertEqual(200, code, cmu)
            self.assertTrue(cmu["available"])
            self.assertIn("unusedConfigMaps", cmu)

            code, hmb = req2("/v1/live/host/memory-breakdown")
            self.assertEqual(200, code, hmb)
            self.assertTrue(hmb["available"])
            self.assertIn("memory", hmb)

            code, agv = req2("/v1/live/argocd/governance")
            self.assertEqual(200, code, agv)
            self.assertTrue(agv["available"])
            self.assertIn("applications", agv)

            code, capd = req2("/v1/live/catalog/capabilities")
            self.assertEqual(200, code, capd)
            self.assertTrue(capd["available"])
            self.assertGreaterEqual(capd["summary"]["openapiPathsTotal"], 385)

            code, pss = req2("/v1/live/security/pss-labels")
            self.assertEqual(200, code, pss)
            self.assertIn("namespaces", pss)

            code, sil = req2("/v1/live/alerts/silences-audit")
            self.assertEqual(200, code, sil)
            self.assertIn("silences", sil)

            code, stg = req2("/v1/live/workloads/strategies")
            self.assertEqual(200, code, stg)
            self.assertTrue(stg["available"])
            self.assertIn("deployments", stg)

            code, cjd = req2("/v1/live/cronjobs/durations")
            self.assertEqual(200, code, cjd)
            self.assertIn("cronjobs", cjd)

            code, sls = req2("/v1/live/slo/summary")
            self.assertEqual(200, code, sls)
            self.assertTrue(sls["available"])
            self.assertIn("remainingMonthlyBudgetMin", sls["summary"])

            code, wls = req2("/v1/live/workloads/stability")
            self.assertEqual(200, code, wls)
            self.assertTrue(wls["available"])
            self.assertIn("avgStabilityScore", wls["summary"])

            code, hfs = req2("/v1/live/host/filesystems")
            self.assertEqual(200, code, hfs)
            self.assertTrue(hfs["available"])
            self.assertIn("filesystems", hfs)

            code, cis = req2("/v1/live/certificates/issuers")
            self.assertEqual(200, code, cis)
            self.assertIn("issuers", cis)

            code, acv = req2("/v1/live/alerts/coverage")
            self.assertEqual(200, code, acv)
            self.assertIn("domains", acv)

            code, ocv = req2("/v1/live/observability/coverage")
            self.assertEqual(200, code, ocv)
            self.assertTrue(ocv["available"])
            self.assertIn("pillars", ocv)

            code, inc = req2("/v1/live/workloads/init-containers")
            self.assertEqual(200, code, inc)
            self.assertTrue(inc["available"])
            self.assertIn("initContainers", inc)

            code, hnc = req2("/v1/live/host/nics")
            self.assertEqual(200, code, hnc)
            self.assertTrue(hnc["available"])
            self.assertIn("interfaces", hnc)

            code, unm = req2("/v1/live/argocd/unmanaged")
            self.assertEqual(200, code, unm)
            self.assertTrue(unm["available"])
            self.assertIn("gitopsCoveragePct", unm["summary"])

            code, vmnt = req2("/v1/live/vault/mounts")
            self.assertEqual(200, code, vmnt)
            self.assertTrue(vmnt["available"])
            self.assertIn("telemetry", vmnt)

            code, scov = req2("/v1/live/workloads/sidecars")
            self.assertEqual(200, code, scov)
            self.assertTrue(scov["available"])
            self.assertIn("multiContainerPods", scov)

            code, sa_p = req2("/v1/live/prometheus/scrape-annotations")
            self.assertEqual(200, code, sa_p)
            self.assertTrue(sa_p["available"])
            self.assertIn("targets", sa_p)

            code, ovc = req2("/v1/live/cluster/overcommit")
            self.assertEqual(200, code, ovc)
            self.assertTrue(ovc["available"])
            self.assertIn("cpuRequestPct", ovc["overcommit"])

            code, shd = req2("/v1/live/workloads/shutdown-safety")
            self.assertEqual(200, code, shd)
            self.assertTrue(shd["available"])
            self.assertIn("workloads", shd)

            code, glh = req2("/v1/live/gitlab/hygiene")
            self.assertEqual(200, code, glh)
            self.assertIn("projects", glh)

            code, pcert = req2("/v1/live/platform/certificate")
            self.assertEqual(200, code, pcert)
            self.assertTrue(pcert["available"])
            self.assertEqual(len(pcert["integritySha256"]), 64)
            self.assertGreaterEqual(pcert["surface"]["openapiPaths"], 404)

            code, ndt = req2("/v1/live/cluster/nodes/detail")
            self.assertEqual(200, code, ndt)
            self.assertTrue(ndt["available"])
            self.assertGreaterEqual(ndt["summary"]["nodesTotal"], 1)

            code, imt = req2("/v1/live/security/image-tags")
            self.assertEqual(200, code, imt)
            self.assertTrue(imt["available"])
            self.assertIn("immutablePct", imt["summary"])

            code, adl = req2("/v1/live/alerts/delivery")
            self.assertEqual(200, code, adl)
            self.assertTrue(adl["available"])
            self.assertIn("integrations", adl)

            code, hap = req2("/v1/live/workloads/ha-posture")
            self.assertEqual(200, code, hap)
            self.assertTrue(hap["available"])
            self.assertIn("avgHaScore", hap["summary"])

            code, eda = req2("/v1/live/storage/emptydir-audit")
            self.assertEqual(200, code, eda)
            self.assertTrue(eda["available"])
            self.assertIn("volumes", eda)

            code, rlr = req2("/v1/live/routing/rate-limits")
            self.assertEqual(200, code, rlr)
            self.assertTrue(rlr["available"])
            self.assertIn("services", rlr)

            code, ehg = req2("/v1/live/workloads/env-complexity")
            self.assertEqual(200, code, ehg)
            self.assertTrue(ehg["available"])
            self.assertTrue(ehg["valuesRedacted"])

            code, pch = req2("/v1/live/prometheus/churn")
            self.assertEqual(200, code, pch)
            self.assertTrue(pch["available"])
            self.assertIn("churn", pch)

            code, hts = req2("/v1/live/host/time-sync")
            self.assertEqual(200, code, hts)
            self.assertTrue(hts["available"])
            self.assertIn("clock", hts)

            code, exp = req2("/v1/live/executive/pulse")
            self.assertEqual(200, code, exp)
            self.assertTrue(exp["available"])
            self.assertGreaterEqual(exp["surface"]["openapiPaths"], 515)

            code, cpr = req2("/v1/live/routing/container-ports")
            self.assertEqual(200, code, cpr)
            self.assertTrue(cpr["available"])
            self.assertIn("hostPortCount", cpr["summary"])

            code, wlb = req2("/v1/live/workloads/labels-audit")
            self.assertEqual(200, code, wlb)
            self.assertTrue(wlb["available"])
            self.assertIn("appLabeledPct", wlb["summary"])

            code, hcb = req2("/v1/live/host/cpu-breakdown")
            self.assertEqual(200, code, hcb)
            self.assertTrue(hcb["available"])
            self.assertIn("modes", hcb)

            code, brt = req2("/v1/live/workloads/burst-ratios")
            self.assertEqual(200, code, brt)
            self.assertTrue(brt["available"])
            self.assertIn("highBurst", brt)

            code, av = req2("/v1/live/audit/velocity")
            self.assertEqual(200, code, av)
            self.assertTrue(av["available"])
            self.assertIn("totalEvents", av["summary"])

            code, pdb = req2("/v1/live/workloads/pdb-safety")
            self.assertEqual(200, code, pdb)
            self.assertTrue(pdb["available"])
            self.assertIn("drainSafe", pdb["summary"])

            code, att = req2("/v1/live/storage/attachments")
            self.assertEqual(200, code, att)
            self.assertTrue(att["available"])
            self.assertIn("volumesTotal", att["summary"])

            code, rl = req2("/v1/live/prometheus/rule-latency")
            self.assertEqual(200, code, rl)
            self.assertTrue(rl["available"])
            self.assertIn("groups", rl)

            code, tlsp = req2("/v1/live/routing/tls-posture")
            self.assertEqual(200, code, tlsp)
            self.assertTrue(tlsp["available"])
            self.assertIn("tlsCoveragePct", tlsp["summary"])

            code, rv = req2("/v1/live/workloads/restart-velocity")
            self.assertEqual(200, code, rv)
            self.assertTrue(rv["available"])
            self.assertIn("totalRestarts24h", rv["summary"])

            code, cdh = req2("/v1/live/network/coredns-health")
            self.assertEqual(200, code, cdh)
            self.assertTrue(cdh["available"])
            self.assertIn("qps", cdh["summary"])

            code, cjc = req2("/v1/live/cronjobs/collisions")
            self.assertEqual(200, code, cjc)
            self.assertTrue(cjc["available"])
            self.assertIn("collisionBuckets", cjc["summary"])

            code, rfs = req2("/v1/live/security/readonly-rootfs")
            self.assertEqual(200, code, rfs)
            self.assertTrue(rfs["available"])
            self.assertGreater(rfs["summary"]["containersScanned"], 0)

            code, dio = req2("/v1/live/host/disk-io")
            self.assertEqual(200, code, dio)
            self.assertTrue(dio["available"])
            self.assertIn("devices", dio)

            code, stp = req2("/v1/live/workloads/startup-probes")
            self.assertEqual(200, code, stp)
            self.assertTrue(stp["available"])
            self.assertGreater(stp["summary"]["containersScanned"], 0)

            code, tsc = req2("/v1/live/workloads/topology-spread")
            self.assertEqual(200, code, tsc)
            self.assertTrue(tsc["available"])
            self.assertIn("spreadCoveragePct", tsc["summary"])

            code, ami = req2("/v1/live/alerts/mute-intervals")
            self.assertEqual(200, code, ami)
            self.assertIn("intervals", ami)

            code, nsh = req2("/v1/live/cluster/namespaces-health")
            self.assertEqual(200, code, nsh)
            self.assertTrue(nsh["available"])
            self.assertTrue(nsh["summary"]["allActive"])

            code, tcps = req2("/v1/live/host/tcp-states")
            self.assertEqual(200, code, tcps)
            self.assertTrue(tcps["available"])
            self.assertIn("established", tcps["summary"])

            code, psc = req2("/v1/live/platform/domains-scorecard")
            self.assertEqual(200, code, psc)
            self.assertTrue(psc["available"])
            self.assertEqual(8, psc["summary"]["domainsCount"])
            self.assertGreaterEqual(psc["summary"]["openapiPaths"], 515)
            self.assertEqual(835, psc["summary"]["liveMcpTools"])

            code, unb = req2("/v1/live/workloads/unbounded")
            self.assertEqual(200, code, unb)
            self.assertTrue(unb["available"])
            self.assertGreater(unb["summary"]["containersScanned"], 0)

            code, snp = req2("/v1/live/storage/snapshots-audit")
            self.assertEqual(200, code, snp)
            self.assertTrue(snp["available"])
            self.assertIn("snapshotsTotal", snp["summary"])

            code, icf = req2("/v1/live/routing/ingress-conflicts")
            self.assertEqual(200, code, icf)
            self.assertTrue(icf["available"])
            self.assertIn("conflictFree", icf["summary"])

            code, psl = req2("/v1/live/prometheus/scrape-latency")
            self.assertEqual(200, code, psl)
            self.assertTrue(psl["available"])
            self.assertIn("targets", psl)

            code, hmp = req2("/v1/live/host/memory-pressure")
            self.assertEqual(200, code, hmp)
            self.assertTrue(hmp["available"])
            self.assertIn("dirtyMiB", hmp["summary"])

            code, rsd = req2("/v1/live/workloads/replicaset-debt")
            self.assertEqual(200, code, rsd)
            self.assertTrue(rsd["available"])
            self.assertIn("staleZeroReplicaSets", rsd["summary"])

            code, jhy = req2("/v1/live/workloads/job-hygiene")
            self.assertEqual(200, code, jhy)
            self.assertTrue(jhy["available"])
            self.assertIn("jobsTotal", jhy["summary"])

            code, ssl = req2("/v1/live/routing/service-selectors")
            self.assertEqual(200, code, ssl)
            self.assertTrue(ssl["available"])
            self.assertIn("servicesTotal", ssl["summary"])

            code, amh = req2("/v1/live/alerts/engine-health")
            self.assertEqual(200, code, amh)
            self.assertTrue(amh["available"])
            self.assertIn("configReloadOk", amh["summary"])

            code, sysd = req2("/v1/live/host/systemd-health")
            self.assertEqual(200, code, sysd)
            self.assertTrue(sysd["available"])
            self.assertIn("failedUnitsCount", sysd["summary"])

            code, pri = req2("/v1/live/workloads/priority-audit")
            self.assertEqual(200, code, pri)
            self.assertTrue(pri["available"])
            self.assertGreater(pri["summary"]["runningPodsScanned"], 0)

            code, lra = req2("/v1/live/cluster/limitranges-audit")
            self.assertEqual(200, code, lra)
            self.assertTrue(lra["available"])
            self.assertIn("limitRangesTotal", lra["summary"])

            code, hst = req2("/v1/live/host/storage")
            self.assertEqual(200, code, hst)
            self.assertTrue(hst["available"])
            self.assertIn("filesystemsTotal", hst["summary"])
            self.assertIsInstance(hst["filesystems"], list)

            code, gov = req2("/v1/live/governance")
            self.assertEqual(200, code, gov)
            self.assertTrue(gov["available"])
            self.assertIn("limitRanges", gov)
            for lr in gov["limitRanges"]:
                self.assertIn("limits", lr)

            code, qhr = req2("/v1/live/quotas/headroom")
            self.assertEqual(200, code, qhr)
            self.assertTrue(qhr["available"])
            self.assertIn("limitRanges", qhr)
            for lr in qhr["limitRanges"]:
                self.assertIn("rulesCount", lr)

            code, esf = req2("/v1/live/vault/es-freshness")
            self.assertEqual(200, code, esf)
            self.assertTrue(esf["available"])
            self.assertIn("syncHealthPct", esf["summary"])

            code, oom = req2("/v1/live/workloads/oom-radar")
            self.assertEqual(200, code, oom)
            self.assertTrue(oom["available"])
            self.assertIn("peakMemLimitPct", oom["summary"])

            code, hka = req2("/v1/live/host/kernel-activity")
            self.assertEqual(200, code, hka)
            self.assertTrue(hka["available"])
            self.assertIn("entropyBits", hka["summary"])

            code, isk = req2("/v1/live/workloads/image-skew")
            self.assertEqual(200, code, isk)
            self.assertTrue(isk["available"])
            self.assertIn("consistent", isk["summary"])

            code, pvc = req2("/v1/live/storage/pvc-health")
            self.assertEqual(200, code, pvc)
            self.assertTrue(pvc["available"])
            self.assertIn("pvcsTotal", pvc["summary"])

            code, ela = req2("/v1/live/routing/edge-latency")
            self.assertEqual(200, code, ela)
            self.assertTrue(ela["available"])
            self.assertIn("services", ela)

            code, prh = req2("/v1/live/prometheus/rules-health")
            self.assertEqual(200, code, prh)
            self.assertIn("unhealthyRules", prh)

            code, htf = req2("/v1/live/host/thermals-fds")
            self.assertEqual(200, code, htf)
            self.assertTrue(htf["available"])
            self.assertIn("fdUsedPct", htf["summary"])

            code, nsh2 = req2("/v1/live/workloads/node-share")
            self.assertEqual(200, code, nsh2)
            self.assertTrue(nsh2["available"])
            self.assertIn("topPods", nsh2)

            code, spn = req2("/v1/live/workloads/scheduling-pins")
            self.assertEqual(200, code, spn)
            self.assertTrue(spn["available"])
            self.assertIn("portable", spn["summary"])

            code, wal = req2("/v1/live/prometheus/wal-health")
            self.assertEqual(200, code, wal)
            self.assertTrue(wal["available"])
            self.assertIn("walCorruptions", wal["summary"])

            code, npm = req2("/v1/live/network/netpol-matrix")
            self.assertEqual(200, code, npm)
            self.assertTrue(npm["available"])
            self.assertIn("policiesTotal", npm["summary"])

            code, gcq = req2("/v1/live/gitlab/ci-queue")
            self.assertEqual(200, code, gcq)
            self.assertIn("active", gcq)

            code, hns = req2("/v1/live/security/host-namespaces")
            self.assertEqual(200, code, hns)
            self.assertTrue(hns["available"])
            self.assertIn("fullyIsolatedPct", hns["summary"])

            code, evc = req2("/v1/live/workloads/evictions")
            self.assertEqual(200, code, evc)
            self.assertTrue(evc["available"])
            self.assertIn("zeroEvictions", evc["summary"])

            code, tep = req2("/v1/live/routing/entrypoints")
            self.assertEqual(200, code, tep)
            self.assertTrue(tep["available"])
            self.assertIn("entrypoints", tep)

            code, pju = req2("/v1/live/prometheus/jobs-up")
            self.assertEqual(200, code, pju)
            self.assertTrue(pju["available"])
            self.assertIn("jobs", pju)

            code, nst = req2("/v1/live/host/net-stack")
            self.assertEqual(200, code, nst)
            self.assertTrue(nst["available"])
            self.assertIn("socketsUsed", nst["summary"])

            code, pls = req2("/v1/live/security/pull-secrets")
            self.assertEqual(200, code, pls)
            self.assertTrue(pls["available"])
            self.assertTrue(pls["valuesRedacted"])

            code, dsa = req2("/v1/live/workloads/daemonsets-audit")
            self.assertEqual(200, code, dsa)
            self.assertTrue(dsa["available"])
            self.assertIn("allHealthy", dsa["summary"])

            code, ssa = req2("/v1/live/workloads/statefulsets-audit")
            self.assertEqual(200, code, ssa)
            self.assertTrue(ssa["available"])
            self.assertIn("allReady", ssa["summary"])

            code, prt = req2("/v1/live/prometheus/runtime-health")
            self.assertEqual(200, code, prt)
            self.assertTrue(prt["available"])
            self.assertIn("rssMiB", prt["summary"])

            code, rom = req2("/v1/live/host/ro-mounts")
            self.assertEqual(200, code, rom)
            self.assertTrue(rom["available"])
            self.assertIn("readonlyRemountsCount", rom["summary"])

            code, tpd = req2("/v1/live/workloads/terminating-pods")
            self.assertEqual(200, code, tpd)
            self.assertTrue(tpd["available"])
            self.assertIn("clean", tpd["summary"])

            code, ipr = req2("/v1/live/routing/ingress-ports")
            self.assertEqual(200, code, ipr)
            self.assertTrue(ipr["available"])
            self.assertIn("pathRulesTotal", ipr["summary"])

            code, brp = req2("/v1/live/storage/backup-rpo")
            self.assertEqual(200, code, brp)
            self.assertTrue(brp["available"])
            self.assertIn("rpoCompliancePct", brp["summary"])

            code, prg = req2("/v1/live/prometheus/rule-groups")
            self.assertEqual(200, code, prg)
            self.assertIn("groups", prg)

            code, oow = req2("/v1/live/host/oom-watchdog")
            self.assertEqual(200, code, oow)
            self.assertTrue(oow["available"])
            self.assertIn("kernelOomKills7d", oow["summary"])

            code, cst = req2("/v1/live/workloads/container-states")
            self.assertEqual(200, code, cst)
            self.assertTrue(cst["available"])
            self.assertIn("runningContainers", cst["summary"])

            code, asp = req2("/v1/live/argocd/sync-policies")
            self.assertEqual(200, code, asp)
            self.assertTrue(asp["available"])
            self.assertIn("applicationsTotal", asp["summary"])

            code, saf = req2("/v1/live/routing/service-affinity")
            self.assertEqual(200, code, saf)
            self.assertTrue(saf["available"])
            self.assertIn("servicesTotal", saf["summary"])

            code, amr = req2("/v1/live/alerts/am-resources")
            self.assertEqual(200, code, amr)
            self.assertTrue(amr["available"])
            self.assertIn("rssMiB", amr["summary"])

            code, hcf = req2("/v1/live/host/cpu-freq")
            self.assertEqual(200, code, hcf)
            self.assertTrue(hcf["available"])
            self.assertIn("avgFreqMHz", hcf["summary"])

            code, ple = req2("/v1/live/workloads/pull-errors")
            self.assertEqual(200, code, ple)
            self.assertTrue(ple["available"])
            self.assertIn("failureEventsCount", ple["summary"])

            code, dph = req2("/v1/live/workloads/deployments-health")
            self.assertEqual(200, code, dph)
            self.assertTrue(dph["available"])
            self.assertIn("deploymentsTotal", dph["summary"])

            code, bki = req2("/v1/live/storage/backups-inventory")
            self.assertEqual(200, code, bki)
            self.assertTrue(bki["available"])
            self.assertIn("backupsTotal", bki["summary"])

            code, pqe = req2("/v1/live/prometheus/query-errors")
            self.assertEqual(200, code, pqe)
            self.assertTrue(pqe["available"])
            self.assertIn("http5xx24h", pqe["summary"])

            code, clk = req2("/v1/live/host/clocksource")
            self.assertEqual(200, code, clk)
            self.assertTrue(clk["available"])
            self.assertIn("clocksource", clk["summary"])

            code, ccu = req2("/v1/live/finops/cpu-utilization")
            self.assertEqual(200, code, ccu)
            self.assertTrue(ccu["available"])
            self.assertIn("containers", ccu)

            code, pne = req2("/v1/live/network/pod-errors")
            self.assertEqual(200, code, pne)
            self.assertTrue(pne["available"])
            self.assertIn("clean", pne["summary"])

            code, k3o = req2("/v1/live/cluster/k3s-overhead")
            self.assertEqual(200, code, k3o)
            self.assertTrue(k3o["available"])
            self.assertIn("storedObjectsTotal", k3o["summary"])

            code, nst2 = req2("/v1/live/network/ns-topology")
            self.assertEqual(200, code, nst2)
            self.assertTrue(nst2["available"])
            self.assertIn("namespacesTotal", nst2["summary"])

            code, hdh = req2("/v1/live/host/disk-headroom")
            self.assertEqual(200, code, hdh)
            self.assertTrue(hdh["available"])
            self.assertIn("mounts", hdh)

            code, mmu = req2("/v1/live/finops/mem-utilization")
            self.assertEqual(200, code, mmu)
            self.assertTrue(mmu["available"])
            self.assertIn("containers", mmu)

            code, vsn = req2("/v1/live/storage/volume-snapshots")
            self.assertEqual(200, code, vsn)
            self.assertTrue(vsn["available"])
            self.assertIn("snapshotsTotal", vsn["summary"])

            code, qst = req2("/v1/live/quotas/saturation")
            self.assertEqual(200, code, qst)
            self.assertTrue(qst["available"])
            self.assertIn("dimensionsTracked", qst["summary"])

            code, anl = req2("/v1/live/alerts/notify-latency")
            self.assertEqual(200, code, anl)
            self.assertTrue(anl["available"])
            self.assertIn("sent24h", anl["summary"])

            code, pmf = req2("/v1/live/platform/manifest")
            self.assertEqual(200, code, pmf)
            self.assertTrue(pmf["available"])
            self.assertEqual(835, pmf["surface"]["liveMcpTools"])
            self.assertGreaterEqual(pmf["surface"]["openapiPaths"], 1025)

            code, uid = req2("/v1/live/security/uid-audit")
            self.assertEqual(200, code, uid)
            self.assertTrue(uid["available"])
            self.assertIn("explicitRootUid0Count", uid["summary"])

            code, pt = req2("/v1/live/workloads/probe-timeouts")
            self.assertEqual(200, code, pt)
            self.assertTrue(pt["available"])
            self.assertIn("resilientTimeoutPct", pt["summary"])

            code, sev = req2("/v1/live/storage/engine-versions")
            self.assertEqual(200, code, sev)
            self.assertTrue(sev["available"])
            self.assertIn("consistentEngineVersion", sev["summary"])

            code, pmf2 = req2("/v1/live/prometheus/metric-families")
            self.assertEqual(200, code, pmf2)
            self.assertTrue(pmf2["available"])
            self.assertIn("families", pmf2)

            code, hep = req2("/v1/live/host/ephemeral-ports")
            self.assertEqual(200, code, hep)
            self.assertTrue(hep["available"])
            self.assertIn("conntrackUsedPct", hep["summary"])

            code, pps = req2("/v1/live/workloads/pull-policy-summary")
            self.assertEqual(200, code, pps)
            self.assertTrue(pps["available"])
            self.assertIn("cacheFriendlyPct", pps["summary"])

            code, wch = req2("/v1/live/routing/wildcard-hosts")
            self.assertEqual(200, code, wch)
            self.assertTrue(wch["available"])
            self.assertIn("explicitHostsOnly", wch["summary"])

            code, psp = req2("/v1/live/prometheus/scrape-pools")
            self.assertEqual(200, code, psp)
            self.assertTrue(psp["available"])
            self.assertIn("pools", psp)

            code, hcr = req2("/v1/live/host/commit-ratio")
            self.assertEqual(200, code, hcr)
            self.assertTrue(hcr["available"])
            self.assertIn("commitRatioPct", hcr["summary"])

            code, s500 = req2("/v1/live/platform/seal-500")
            self.assertEqual(200, code, s500)
            self.assertTrue(s500["available"])
            self.assertGreaterEqual(s500["openapiPaths"], 1025)
            self.assertEqual(835, s500["liveMcpTools"])

            code, wq = req2("/v1/live/cluster/workqueues")
            self.assertEqual(200, code, wq)
            self.assertTrue(wq["available"])
            self.assertIn("queues", wq)

            code, scm = req2("/v1/live/security/seccomp-audit")
            self.assertEqual(200, code, scm)
            self.assertTrue(scm["available"])
            self.assertIn("enforcedPct", scm["summary"])

            code, cjf = req2("/v1/live/cronjobs/freshness")
            self.assertEqual(200, code, cjf)
            self.assertTrue(cjf["available"])
            self.assertIn("activeCronJobs", cjf["summary"])

            code, rsm = req2("/v1/live/routing/status-mix")
            self.assertEqual(200, code, rsm)
            self.assertTrue(rsm["available"])
            self.assertIn("non5xxAvailabilityPct", rsm["summary"])

            code, swa = req2("/v1/live/host/swap-activity")
            self.assertEqual(200, code, swa)
            self.assertTrue(swa["available"])
            self.assertIn("thrashFree", swa["summary"])

            code, epl = req2("/v1/live/storage/ephemeral-limits")
            self.assertEqual(200, code, epl)
            self.assertTrue(epl["available"])
            self.assertIn("ephemeralLimitPct", epl["summary"])

            code, asa = req2("/v1/live/security/automount-sa")
            self.assertEqual(200, code, asa)
            self.assertTrue(asa["available"])
            self.assertIn("disabledPct", asa["summary"])

            code, rlp = req2("/v1/live/workloads/rollout-params")
            self.assertEqual(200, code, rlp)
            self.assertTrue(rlp["available"])
            self.assertIn("deploymentsTotal", rlp["summary"])

            code, slf = req2("/v1/live/alerts/silences-forecast")
            self.assertEqual(200, code, slf)
            self.assertIn("expiringSoon", slf)

            code, hir = req2("/v1/live/host/interrupts")
            self.assertEqual(200, code, hir)
            self.assertTrue(hir["available"])
            self.assertIn("vectors", hir)

            code, lch = req2("/v1/live/workloads/lifecycle-hooks")
            self.assertEqual(200, code, lch)
            self.assertTrue(lch["available"])
            self.assertIn("withPreStopCount", lch["summary"])

            code, hal = req2("/v1/live/network/host-aliases")
            self.assertEqual(200, code, hal)
            self.assertTrue(hal["available"])
            self.assertIn("byDnsPolicy", hal["summary"])

            code, sts2 = req2("/v1/live/storage/volume-security")
            self.assertEqual(200, code, sts2)
            self.assertTrue(sts2["available"])
            self.assertIn("encryptedPct", sts2["summary"])

            code, ctt = req2("/v1/live/finops/cpu-throttling-top")
            self.assertEqual(200, code, ctt)
            self.assertTrue(ctt["available"])
            self.assertIn("containers", ctt)

            code, hdl = req2("/v1/live/host/disk-latency")
            self.assertEqual(200, code, hdl)
            self.assertTrue(hdl["available"])
            self.assertIn("devices", hdl)

            code, naf = req2("/v1/live/workloads/node-affinity")
            self.assertEqual(200, code, naf)
            self.assertTrue(naf["available"])
            self.assertIn("hardRequiredCount", naf["summary"])

            code, ian = req2("/v1/live/network/ingress-annotations")
            self.assertEqual(200, code, ian)
            self.assertTrue(ian["available"])
            self.assertIn("middlewareCoveragePct", ian["summary"])

            code, prr = req2("/v1/live/storage/pvc-resize-readiness")
            self.assertEqual(200, code, prr)
            self.assertTrue(prr["available"])
            self.assertIn("expandablePct", prr["summary"])

            code, mst = req2("/v1/live/finops/mem-saturation-top")
            self.assertEqual(200, code, mst)
            self.assertTrue(mst["available"])
            self.assertIn("containers", mst)

            code, hte = req2("/v1/live/host/tcp-errors")
            self.assertEqual(200, code, hte)
            self.assertTrue(hte["available"])
            self.assertIn("counters", hte)

            code, evs = req2("/v1/live/workloads/env-sources")
            self.assertEqual(200, code, evs)
            self.assertTrue(evs["available"])
            self.assertIn("secretRefsTotal", evs["summary"])

            code, eph = req2("/v1/live/network/endpoints-health")
            self.assertEqual(200, code, eph)
            self.assertTrue(eph["available"])
            self.assertIn("endpointsTotal", eph["summary"])

            code, pvu = req2("/v1/live/storage/pvc-utilization")
            self.assertEqual(200, code, pvu)
            self.assertTrue(pvu["available"])
            self.assertIn("pvcs", pvu)

            code, omh = req2("/v1/live/observability/metrics-health")
            self.assertEqual(200, code, omh)
            self.assertTrue(omh["available"])
            self.assertIn("components", omh)

            code, hiob = req2("/v1/live/host/io-bandwidth")
            self.assertEqual(200, code, hiob)
            self.assertTrue(hiob["available"])
            self.assertIn("devices", hiob)

            code, ipt = req2("/v1/live/workloads/image-pull-times")
            self.assertEqual(200, code, ipt)
            self.assertTrue(ipt["available"])
            self.assertIn("cacheHitPct", ipt["summary"])

            code, pcs = req2("/v1/live/security/pod-capabilities-summary")
            self.assertEqual(200, code, pcs)
            self.assertTrue(pcs["available"])
            self.assertIn("full5HardenedPct", pcs["summary"])

            code, pvr = req2("/v1/live/storage/pv-reclaim-audit")
            self.assertEqual(200, code, pvr)
            self.assertTrue(pvr["available"])
            self.assertIn("volumesTotal", pvr["summary"])

            code, scd = req2("/v1/live/observability/scrape-cardinality")
            self.assertEqual(200, code, scd)
            self.assertTrue(scd["available"])
            self.assertIn("jobs", scd)

            code, htb = req2("/v1/live/host/tcp-buffers")
            self.assertEqual(200, code, htb)
            self.assertTrue(htb["available"])
            self.assertIn("metrics", htb)

            code, pqm = req2("/v1/live/workloads/pod-qos-matrix")
            self.assertEqual(200, code, pqm)
            self.assertTrue(pqm["available"])
            self.assertIn("protectedFromFirstEvictionPct", pqm["summary"])

            code, pcm = req2("/v1/live/workloads/probe-coverage-matrix")
            self.assertEqual(200, code, pcm)
            self.assertTrue(pcm["available"])
            self.assertIn("readinessPct", pcm["summary"])

            code, its = req2("/v1/live/network/ingress-tls-secrets")
            self.assertEqual(200, code, its)
            self.assertTrue(its["available"])
            self.assertIn("tlsCoveredPct", its["summary"])

            code, cst = req2("/v1/live/finops/cpu-saturation-top")
            self.assertEqual(200, code, cst)
            self.assertTrue(cst["available"])
            self.assertIn("containers", cst)

            code, clb = req2("/v1/live/host/cpu-load-balance")
            self.assertEqual(200, code, clb)
            self.assertTrue(clb["available"])
            self.assertIn("cores", clb)

            code, pag = req2("/v1/live/workloads/pod-ages")
            self.assertEqual(200, code, pag)
            self.assertTrue(pag["available"])
            self.assertIn("oldestPodDays", pag["summary"])

            code, cii = req2("/v1/live/workloads/container-images-inventory")
            self.assertEqual(200, code, cii)
            self.assertTrue(cii["available"])
            self.assertIn("uniqueImagesTotal", cii["summary"])

            code, iba = req2("/v1/live/network/ingress-backends-audit")
            self.assertEqual(200, code, iba)
            self.assertTrue(iba["available"])
            self.assertIn("routeHealthPct", iba["summary"])

            code, ncs = req2("/v1/live/finops/namespace-cost-split")
            self.assertEqual(200, code, ncs)
            self.assertTrue(ncs["available"])
            self.assertIn("namespaces", ncs)

            code, hkp = req2("/v1/live/host/kernel-pressure")
            self.assertEqual(200, code, hkp)
            self.assertTrue(hkp["available"])
            self.assertIn("dimensions", hkp)

            code, crg = req2("/v1/live/workloads/container-resources-gap")
            self.assertEqual(200, code, crg)
            self.assertTrue(crg["available"])
            self.assertIn("all4CompletePct", crg["summary"])

            code, hpv = req2("/v1/live/security/hostpath-volumes")
            self.assertEqual(200, code, hpv)
            self.assertTrue(hpv["available"])
            self.assertIn("hostPathMountsTotal", hpv["summary"])

            code, spm = req2("/v1/live/network/service-ports-matrix")
            self.assertEqual(200, code, spm)
            self.assertTrue(spm["available"])
            self.assertIn("servicesTotal", spm["summary"])

            code, ptl = req2("/v1/live/observability/prom-targets-latency")
            self.assertEqual(200, code, ptl)
            self.assertTrue(ptl["available"])
            self.assertIn("jobs", ptl)

            code, hne = req2("/v1/live/host/network-errors")
            self.assertEqual(200, code, hne)
            self.assertTrue(hne["available"])
            self.assertIn("interfaces", hne)

            code, pdc = req2("/v1/live/workloads/pod-dns-config")
            self.assertEqual(200, code, pdc)
            self.assertTrue(pdc["available"])
            self.assertIn("runningPodsScanned", pdc["summary"])

            code, pug = req2("/v1/live/security/pod-user-groups")
            self.assertEqual(200, code, pug)
            self.assertTrue(pug["available"])
            self.assertIn("explicitRootGid0Count", pug["summary"])

            code, pam = req2("/v1/live/storage/pvc-access-modes")
            self.assertEqual(200, code, pam)
            self.assertTrue(pam["available"])
            self.assertIn("totalClaimedGiB", pam["summary"])

            code, pwc = req2("/v1/live/observability/prom-wal-compactions")
            self.assertEqual(200, code, pwc)
            self.assertTrue(pwc["available"])
            self.assertIn("metrics", pwc)

            code, s550 = req2("/v1/live/platform/seal-550")
            self.assertEqual(200, code, s550)
            self.assertTrue(s550["available"])
            self.assertGreaterEqual(s550["openapiPaths"], 1025)
            self.assertEqual(835, s550["liveMcpTools"])

            code, prh = req2("/v1/live/workloads/pod-restart-history")
            self.assertEqual(200, code, prh)
            self.assertTrue(prh["available"])
            self.assertIn("cleanZeroRestartPct", prh["summary"])

            code, pvt = req2("/v1/live/workloads/pod-volume-types")
            self.assertEqual(200, code, pvt)
            self.assertTrue(pvt["available"])
            self.assertIn("volumesTotal", pvt["summary"])

            code, prg = req2("/v1/live/security/pod-readiness-gates")
            self.assertEqual(200, code, prg)
            self.assertTrue(prg["available"])
            self.assertIn("lifecycleReadinessPct", prg["summary"])

            code, pmh = req2("/v1/live/finops/pod-memory-headroom")
            self.assertEqual(200, code, pmh)
            self.assertTrue(pmh["available"])
            self.assertIn("containers", pmh)

            code, hma = req2("/v1/live/host/memory-allocator")
            self.assertEqual(200, code, hma)
            self.assertTrue(hma["available"])
            self.assertIn("buckets", hma)

            code, cpd = req2("/v1/live/workloads/container-probes-detail")
            self.assertEqual(200, code, cpd)
            self.assertTrue(cpd["available"])
            self.assertIn("probesTotal", cpd["summary"])

            code, psi2 = req2("/v1/live/security/pod-sysctls-ipc")
            self.assertEqual(200, code, psi2)
            self.assertTrue(psi2["available"])
            self.assertIn("cleanKernelBoundary", psi2["summary"])

            code, icl = req2("/v1/live/network/ingress-classes")
            self.assertEqual(200, code, icl)
            self.assertTrue(icl["available"])
            self.assertIn("ingressesTotal", icl["summary"])

            code, pch = req2("/v1/live/finops/pod-cpu-headroom")
            self.assertEqual(200, code, pch)
            self.assertTrue(pch["available"])
            self.assertIn("containers", pch)

            code, hcs = req2("/v1/live/host/context-switches")
            self.assertEqual(200, code, hcs)
            self.assertTrue(hcs["available"])
            self.assertIn("metrics", hcs)

            code, caa = req2("/v1/live/workloads/container-args-audit")
            self.assertEqual(200, code, caa)
            self.assertTrue(caa["available"])
            self.assertIn("directExecPct", caa["summary"])

            code, npd = req2("/v1/live/security/networkpolicy-coverage-detail")
            self.assertEqual(200, code, npd)
            self.assertTrue(npd["available"])
            self.assertIn("defaultDenyIngressPct", npd["summary"])

            code, ljh = req2("/v1/live/storage/longhorn-jobs-health")
            self.assertEqual(200, code, ljh)
            self.assertTrue(ljh["available"])
            self.assertIn("backupVolumesTotal", ljh["summary"])

            code, pth = req2("/v1/live/observability/prom-targets-health-summary")
            self.assertEqual(200, code, pth)
            self.assertTrue(pth["available"])
            self.assertIn("jobs", pth)

            code, hdt = req2("/v1/live/host/disk-space-trends")
            self.assertEqual(200, code, hdt)
            self.assertTrue(hdt["available"])
            self.assertIn("mounts", hdt)

            code, ptg = req2("/v1/live/workloads/pod-termination-grace")
            self.assertEqual(200, code, ptg)
            self.assertTrue(ptg["available"])
            self.assertIn("zeroSecondSigkillCount", ptg["summary"])

            code, dra = req2("/v1/live/workloads/deployment-replicas-audit")
            self.assertEqual(200, code, dra)
            self.assertTrue(dra["available"])
            self.assertIn("deploymentsTotal", dra["summary"])

            code, poc = req2("/v1/live/storage/pvc-orphan-claims")
            self.assertEqual(200, code, poc)
            self.assertTrue(poc["available"])
            self.assertIn("mountedPct", poc["summary"])

            code, psc2 = req2("/v1/live/observability/prom-series-churn")
            self.assertEqual(200, code, psc2)
            self.assertTrue(psc2["available"])
            self.assertIn("metrics", psc2)

            code, hub2 = req2("/v1/live/host/uptime-boot-audit")
            self.assertEqual(200, code, hub2)
            self.assertTrue(hub2["available"])
            self.assertIn("details", hub2)

            code, pps2 = req2("/v1/live/workloads/pod-phase-summary")
            self.assertEqual(200, code, pps2)
            self.assertTrue(pps2["available"])
            self.assertIn("containerReadyPct", pps2["summary"])

            code, pid2 = req2("/v1/live/security/pod-image-digests")
            self.assertEqual(200, code, pid2)
            self.assertTrue(pid2["available"])
            self.assertIn("digestPinnedPct", pid2["summary"])

            code, ihi = req2("/v1/live/network/ingress-hosts-inventory")
            self.assertEqual(200, code, ihi)
            self.assertTrue(ihi["available"])
            self.assertIn("uniqueHostsTotal", ihi["summary"])

            code, pars = req2("/v1/live/observability/prom-alert-rules-summary")
            self.assertEqual(200, code, pars)
            self.assertTrue(pars["available"])
            self.assertIn("severities", pars)

            code, hcsi = req2("/v1/live/host/cpu-steal-iowait")
            self.assertEqual(200, code, hcsi)
            self.assertTrue(hcsi["available"])
            self.assertIn("modes", hcsi)

            code, paa = req2("/v1/live/workloads/pod-annotations-audit")
            self.assertEqual(200, code, paa)
            self.assertTrue(paa["available"])
            self.assertIn("runningPodsScanned", paa["summary"])

            code, ssa = req2("/v1/live/workloads/statefulset-storage-audit")
            self.assertEqual(200, code, ssa)
            self.assertTrue(ssa["available"])
            self.assertIn("statefulSetsTotal", ssa["summary"])

            code, ess = req2("/v1/live/security/externalsecrets-stores")
            self.assertEqual(200, code, ess)
            self.assertTrue(ess["available"])
            self.assertIn("storesReferencedCount", ess["summary"])

            code, nrl = req2("/v1/live/finops/namespace-requests-vs-limits")
            self.assertEqual(200, code, nrl)
            self.assertTrue(nrl["available"])
            self.assertIn("namespaces", nrl)

            code, hdi = req2("/v1/live/host/disk-inodes-detail")
            self.assertEqual(200, code, hdi)
            self.assertTrue(hdi["available"])
            self.assertIn("mounts", hdi)

            code, dst = req2("/v1/live/workloads/daemonset-tolerations")
            self.assertEqual(200, code, dst)
            self.assertTrue(dst["available"])
            self.assertIn("daemonSetsTotal", dst["summary"])

            code, psu = req2("/v1/live/security/pod-serviceaccount-usage")
            self.assertEqual(200, code, psu)
            self.assertTrue(psu["available"])
            self.assertIn("dedicatedSaPct", psu["summary"])

            code, ipt2 = req2("/v1/live/network/ingress-path-types")
            self.assertEqual(200, code, ipt2)
            self.assertTrue(ipt2["available"])
            self.assertIn("portablePathTypesPct", ipt2["summary"])

            code, pns = req2("/v1/live/observability/prom-scrape-targets-by-ns")
            self.assertEqual(200, code, pns)
            self.assertTrue(pns["available"])
            self.assertIn("namespaces", pns)

            code, hnt = req2("/v1/live/host/network-throughput-1h")
            self.assertEqual(200, code, hnt)
            self.assertTrue(hnt["available"])
            self.assertIn("interfaces", hnt)

            code, chl = req2("/v1/live/workloads/cronjob-history-limits")
            self.assertEqual(200, code, chl)
            self.assertTrue(chl["available"])
            self.assertIn("cronJobsTotal", chl["summary"])

            code, pas = req2("/v1/live/security/pod-apparmor-selinux")
            self.assertEqual(200, code, pas)
            self.assertTrue(pas["available"])
            self.assertIn("unprivilegedPct", pas["summary"])

            code, scp = req2("/v1/live/storage/storageclass-parameters")
            self.assertEqual(200, code, scp)
            self.assertTrue(scp["available"])
            self.assertIn("storageClassesTotal", scp["summary"])

            code, cus = req2("/v1/live/finops/cluster-utilization-summary")
            self.assertEqual(200, code, cus)
            self.assertTrue(cus["available"])
            self.assertIn("funnel", cus)

            code, s400 = req2("/v1/live/platform/seal-400-mcp")
            self.assertEqual(200, code, s400)
            self.assertTrue(s400["available"])
            self.assertGreaterEqual(s400["openapiPaths"], 1025)
            self.assertEqual(835, s400["liveMcpTools"])

            code, pic = req2("/v1/live/workloads/pod-init-containers")
            self.assertEqual(200, code, pic)
            self.assertTrue(pic["available"])
            self.assertIn("initContainersTotal", pic["summary"])

            code, nql = req2("/v1/live/security/namespace-quotas-limitranges")
            self.assertEqual(200, code, nql)
            self.assertTrue(nql["available"])
            self.assertIn("bothGuardrailsPct", nql["summary"])

            code, sci = req2("/v1/live/network/service-clusterips")
            self.assertEqual(200, code, sci)
            self.assertTrue(sci["available"])
            self.assertIn("allocatedClusterIps", sci["summary"])

            code, pdh = req2("/v1/live/observability/prom-targets-down-history")
            self.assertEqual(200, code, pdh)
            self.assertTrue(pdh["available"])
            self.assertIn("jobs", pdh)

            code, hkl = req2("/v1/live/host/kernel-limits")
            self.assertEqual(200, code, hkl)
            self.assertTrue(hkl["available"])
            self.assertIn("ceilings", hkl)

            code, pec = req2("/v1/live/workloads/pod-ephemeral-containers")
            self.assertEqual(200, code, pec)
            self.assertTrue(pec["available"])
            self.assertIn("activeDebugShellsCount", pec["summary"])

            code, phn = req2("/v1/live/security/pod-host-ipc-pid-net")
            self.assertEqual(200, code, phn)
            self.assertTrue(phn["available"])
            self.assertIn("isolatedPct", phn["summary"])

            code, lss = req2("/v1/live/storage/longhorn-snapshot-sizes")
            self.assertEqual(200, code, lss)
            self.assertTrue(lss["available"])
            self.assertIn("snapshotsTotal", lss["summary"])

            code, pws = req2("/v1/live/observability/prom-wal-size")
            self.assertEqual(200, code, pws)
            self.assertTrue(pws["available"])
            self.assertIn("metrics", pws)

            code, s600 = req2("/v1/live/platform/seal-600")
            self.assertEqual(200, code, s600)
            self.assertTrue(s600["available"])
            self.assertGreaterEqual(s600["openapiPaths"], 1025)
            self.assertEqual(835, s600["liveMcpTools"])

            code, pnd = req2("/v1/live/workloads/pod-node-distribution")
            self.assertEqual(200, code, pnd)
            self.assertTrue(pnd["available"])
            self.assertIn("peakNodeDensityPct", pnd["summary"])

            code, ppe = req2("/v1/live/security/pod-privileged-escalation")
            self.assertEqual(200, code, ppe)
            self.assertTrue(ppe["available"])
            self.assertIn("hardenedPct", ppe["summary"])

            code, nps = req2("/v1/live/network/networkpolicy-selectors")
            self.assertEqual(200, code, nps)
            self.assertTrue(nps["available"])
            self.assertIn("policiesTotal", nps["summary"])

            code, npd2 = req2("/v1/live/finops/namespace-pod-density")
            self.assertEqual(200, code, npd2)
            self.assertTrue(npd2["available"])
            self.assertIn("namespaces", npd2)

            code, hvp = req2("/v1/live/host/vmstat-paging")
            self.assertEqual(200, code, hvp)
            self.assertTrue(hvp["available"])
            self.assertIn("metrics", hvp)

            code, prp = req2("/v1/live/workloads/pod-restart-policies")
            self.assertEqual(200, code, prp)
            self.assertTrue(prp["available"])
            self.assertIn("controllerManagedPct", prp["summary"])

            code, prm = req2("/v1/live/security/pod-readonly-mounts")
            self.assertEqual(200, code, prm)
            self.assertTrue(prm["available"])
            self.assertIn("readOnlyPct", prm["summary"])

            code, lvf = req2("/v1/live/storage/longhorn-volume-frontends")
            self.assertEqual(200, code, lvf)
            self.assertTrue(lvf["available"])
            self.assertIn("thinSavingsGiB", lvf["summary"])

            code, pas2 = req2("/v1/live/observability/prom-alertmanager-status")
            self.assertEqual(200, code, pas2)
            self.assertTrue(pas2["available"])
            self.assertIn("alertmanagers", pas2)

            code, hdq = req2("/v1/live/host/disk-queue-utilization")
            self.assertEqual(200, code, hdq)
            self.assertTrue(hdq["available"])
            self.assertIn("devices", hdq)

            code, pat = req2("/v1/live/workloads/pod-automount-tokens")
            self.assertEqual(200, code, pat)
            self.assertTrue(pat["available"])
            self.assertIn("zeroTokenPct", pat["summary"])

            code, ras = req2("/v1/live/workloads/replicaset-active-summary")
            self.assertEqual(200, code, ras)
            self.assertTrue(ras["available"])
            self.assertIn("replicaSetsTotal", ras["summary"])

            code, itv = req2("/v1/live/network/ingress-tls-versions")
            self.assertEqual(200, code, itv)
            self.assertTrue(itv["available"])
            self.assertIn("ingressesTotal", itv["summary"])

            code, pni = req2("/v1/live/finops/pod-network-io-top")
            self.assertEqual(200, code, pni)
            self.assertTrue(pni["available"])
            self.assertIn("pods", pni)

            code, hct = req2("/v1/live/host/cpu-temperatures-power")
            self.assertEqual(200, code, hct)
            self.assertTrue(hct["available"])
            self.assertIn("sensors", hct)

            code, jca = req2("/v1/live/workloads/job-completions-audit")
            self.assertEqual(200, code, jca)
            self.assertTrue(jca["available"])
            self.assertIn("jobsTotal", jca["summary"])

            code, prn = req2("/v1/live/security/pod-runas-nonroot")
            self.assertEqual(200, code, prn)
            self.assertTrue(prn["available"])
            self.assertIn("nonRootPct", prn["summary"])

            code, idb = req2("/v1/live/network/ingress-default-backends")
            self.assertEqual(200, code, idb)
            self.assertTrue(idb["available"])
            self.assertIn("sharedFqdnsCount", idb["summary"])

            code, phr = req2("/v1/live/observability/prom-http-requests")
            self.assertEqual(200, code, phr)
            self.assertTrue(phr["available"])
            self.assertIn("handlers", phr)

            code, hnd = req2("/v1/live/host/time-ntp-drift")
            self.assertEqual(200, code, hnd)
            self.assertTrue(hnd["available"])
            self.assertIn("metrics", hnd)

            code, pps3 = req2("/v1/live/workloads/pod-pull-secrets-audit")
            self.assertEqual(200, code, pps3)
            self.assertTrue(pps3["available"])
            self.assertIn("uniquePullSecretsCount", pps3["summary"])

            code, pcd = req2("/v1/live/security/pod-capabilities-drop-all")
            self.assertEqual(200, code, pcd)
            self.assertTrue(pcd["available"])
            self.assertIn("dropAllPct", pcd["summary"])

            code, psu2 = req2("/v1/live/storage/pvc-storageclass-usage")
            self.assertEqual(200, code, psu2)
            self.assertTrue(psu2["available"])
            self.assertIn("totalClaimedGiB", psu2["summary"])

            code, nle = req2("/v1/live/finops/namespace-limits-efficiency")
            self.assertEqual(200, code, nle)
            self.assertTrue(nle["available"])
            self.assertIn("namespaces", nle)

            code, hfg = req2("/v1/live/host/cpu-frequency-governor")
            self.assertEqual(200, code, hfg)
            self.assertTrue(hfg["available"])
            self.assertIn("cores", hfg)

            code, sl500 = req2("/v1/live/platform/seal-loop-500")
            self.assertEqual(200, code, sl500)
            self.assertTrue(sl500["available"])
            self.assertGreaterEqual(sl500["openapiPaths"], 1025)
            self.assertEqual(835, sl500["liveMcpTools"])

            code, psr = req2("/v1/live/workloads/pod-startup-readiness")
            self.assertEqual(200, code, psr)
            self.assertTrue(psr["available"])
            self.assertIn("p95StartupSec", psr["summary"])

            code, psrd = req2("/v1/live/security/pod-seccomp-runtime-default")
            self.assertEqual(200, code, psrd)
            self.assertTrue(psrd["available"])
            self.assertIn("effectiveEnforcedPct", psrd["summary"])

            code, lrl = req2("/v1/live/storage/longhorn-replica-locality")
            self.assertEqual(200, code, lrl)
            self.assertTrue(lrl["available"])
            self.assertIn("volumesTotal", lrl["summary"])

            code, pte = req2("/v1/live/observability/prom-tsdb-head-efficiency")
            self.assertEqual(200, code, pte)
            self.assertTrue(pte["available"])
            self.assertIn("metrics", pte)

            code, ptm = req2("/v1/live/workloads/pod-termination-message-audit")
            self.assertEqual(200, code, ptm)
            self.assertTrue(ptm["available"])
            self.assertIn("fallbackPct", ptm["summary"])

            code, prr2 = req2("/v1/live/security/pod-readonly-rootfs-by-ns")
            self.assertEqual(200, code, prr2)
            self.assertTrue(prr2["available"])
            self.assertIn("readOnlyPct", prr2["summary"])

            code, seb = req2("/v1/live/network/service-endpoints-balance")
            self.assertEqual(200, code, seb)
            self.assertTrue(seb["available"])
            self.assertIn("servicesAudited", seb["summary"])

            code, pdio = req2("/v1/live/finops/pod-disk-io-top")
            self.assertEqual(200, code, pdio)
            self.assertTrue(pdio["available"])
            self.assertIn("pods", pdio)

            code, hmfn = req2("/v1/live/host/memory-fragmentation-numa")
            self.assertEqual(200, code, hmfn)
            self.assertTrue(hmfn["available"])
            self.assertIn("regions", hmfn)

            code, prre = req2("/v1/live/workloads/pod-resource-requests-efficiency")
            self.assertEqual(200, code, prre)
            self.assertTrue(prre["available"])
            self.assertIn("totalCpuReqCores", prre["summary"])

            code, phpa = req2("/v1/live/security/pod-host-ports-audit")
            self.assertEqual(200, code, phpa)
            self.assertTrue(phpa["available"])
            self.assertIn("zeroAppHostPorts", phpa["summary"])

            code, pvma = req2("/v1/live/storage/pvc-volume-modes-audit")
            self.assertEqual(200, code, pvma)
            self.assertTrue(pvma["available"])
            self.assertIn("pvcsTotal", pvma["summary"])

            code, pref = req2("/v1/live/observability/prom-rule-eval-failures")
            self.assertEqual(200, code, pref)
            self.assertTrue(pref["available"])
            self.assertIn("groups", pref)

            code, hfre = req2("/v1/live/host/filesystem-readonly-errors")
            self.assertEqual(200, code, hfre)
            self.assertTrue(hfre["available"])
            self.assertIn("mounts", hfre)

            code, dpd = req2("/v1/live/workloads/deployment-progress-deadlines")
            self.assertEqual(200, code, dpd)
            self.assertTrue(dpd["available"])
            self.assertIn("deploymentsTotal", dpd["summary"])

            code, ppca = req2("/v1/live/security/pod-privileged-containers-audit")
            self.assertEqual(200, code, ppca)
            self.assertTrue(ppca["available"])
            self.assertIn("zeroAppPrivileged", ppca["summary"])

            code, ibp = req2("/v1/live/network/ingress-backend-ports")
            self.assertEqual(200, code, ibp)
            self.assertTrue(ibp["available"])
            self.assertIn("totalPaths", ibp["summary"])

            code, nmrc = req2("/v1/live/finops/namespace-memory-rss-vs-cache")
            self.assertEqual(200, code, nmrc)
            self.assertTrue(nmrc["available"])
            self.assertIn("namespaces", nmrc)

            code, hntd = req2("/v1/live/host/network-tcp-retransmits-detail")
            self.assertEqual(200, code, hntd)
            self.assertTrue(hntd["available"])
            self.assertIn("metrics", hntd)

            code, pevd = req2("/v1/live/workloads/pod-env-var-density")
            self.assertEqual(200, code, pevd)
            self.assertTrue(pevd["available"])
            self.assertIn("totalEnvKeys", pevd["summary"])

            code, ppmu = req2("/v1/live/security/pod-proc-mount-and-umask")
            self.assertEqual(200, code, ppmu)
            self.assertTrue(ppmu["available"])
            self.assertIn("cleanProcIsolation", ppmu["summary"])

            code, lbfs = req2("/v1/live/storage/longhorn-backup-freshness-sla")
            self.assertEqual(200, code, lbfs)
            self.assertTrue(lbfs["available"])
            self.assertIn("slaCompliancePct", lbfs["summary"])

            code, pssl = req2("/v1/live/observability/prom-scrape-sample-limits")
            self.assertEqual(200, code, pssl)
            self.assertTrue(pssl["available"])
            self.assertIn("jobs", pssl)

            code, s650 = req2("/v1/live/platform/seal-650")
            self.assertEqual(200, code, s650)
            self.assertTrue(s650["available"])
            self.assertGreaterEqual(s650["openapiPaths"], 1025)
            self.assertEqual(835, s650["liveMcpTools"])

            code, pirb = req2("/v1/live/workloads/pod-image-registries-breakdown")
            self.assertEqual(200, code, pirb)
            self.assertTrue(pirb["available"])
            self.assertIn("registriesCount", pirb["summary"])

            code, esri = req2("/v1/live/security/externalsecrets-refresh-intervals")
            self.assertEqual(200, code, esri)
            self.assertTrue(esri["available"])
            self.assertIn("externalSecretsTotal", esri["summary"])

            code, std = req2("/v1/live/network/service-type-distribution")
            self.assertEqual(200, code, std)
            self.assertTrue(std["available"])
            self.assertIn("servicesTotal", std["summary"])

            code, ncts = req2("/v1/live/finops/namespace-cpu-throttling-share")
            self.assertEqual(200, code, ncts)
            self.assertTrue(ncts["available"])
            self.assertIn("namespaces", ncts)

            code, hdips = req2("/v1/live/host/disk-inode-pressure-summary")
            self.assertEqual(200, code, hdips)
            self.assertTrue(hdips["available"])
            self.assertIn("mounts", hdips)

            code, csc = req2("/v1/live/workloads/cronjob-schedule-catalog")
            self.assertEqual(200, code, csc)
            self.assertTrue(csc["available"])
            self.assertIn("cronJobsTotal", csc["summary"])

            code, pvpa = req2("/v1/live/security/pod-volumes-projected-audit")
            self.assertEqual(200, code, pvpa)
            self.assertTrue(pvpa["available"])
            self.assertIn("projectedVolumesTotal", pvpa["summary"])

            code, pnd3 = req2("/v1/live/storage/pvc-namespace-density")
            self.assertEqual(200, code, pnd3)
            self.assertTrue(pnd3["available"])
            self.assertIn("statefulPodsTotal", pnd3["summary"])

            code, ptre = req2("/v1/live/observability/prom-targets-relabel-efficiency")
            self.assertEqual(200, code, ptre)
            self.assertTrue(ptre["available"])
            self.assertIn("jobs", ptre)

            code, hccr = req2("/v1/live/host/cpu-context-switch-rate")
            self.assertEqual(200, code, hccr)
            self.assertTrue(hccr["available"])
            self.assertIn("metrics", hccr)

            code, pscc = req2("/v1/live/workloads/pod-security-context-coverage")
            self.assertEqual(200, code, pscc)
            self.assertTrue(pscc["available"])
            self.assertIn("fleetSecurityScorePct", pscc["summary"])

            code, ithm = req2("/v1/live/network/ingress-tls-hosts-matrix")
            self.assertEqual(200, code, ithm)
            self.assertTrue(ithm["available"])
            self.assertIn("tlsHostCoveragePct", ithm["summary"])

            code, lvei = req2("/v1/live/storage/longhorn-volume-engine-images")
            self.assertEqual(200, code, lvei)
            self.assertTrue(lvei["available"])
            self.assertIn("zeroEngineDrift", lvei["summary"])

            code, npe = req2("/v1/live/finops/namespace-pvc-efficiency")
            self.assertEqual(200, code, npe)
            self.assertTrue(npe["available"])
            self.assertIn("namespaces", npe)

            code, hnib = req2("/v1/live/host/network-interface-bandwidth")
            self.assertEqual(200, code, hnib)
            self.assertTrue(hnib["available"])
            self.assertIn("interfaces", hnib)

            code, pqer = req2("/v1/live/workloads/pod-qos-eviction-risk")
            self.assertEqual(200, code, pqer)
            self.assertTrue(pqer["available"])
            self.assertIn("protectedPct", pqer["summary"])

            code, nper = req2("/v1/live/security/networkpolicy-egress-rules")
            self.assertEqual(200, code, nper)
            self.assertTrue(nper["available"])
            self.assertIn("egressCoveragePct", nper["summary"])

            code, prc = req2("/v1/live/storage/pvc-resize-conditions")
            self.assertEqual(200, code, prc)
            self.assertTrue(prc["available"])
            self.assertIn("allSizesConverged", prc["summary"])

            code, ptsi = req2("/v1/live/observability/prom-targets-scrape-intervals")
            self.assertEqual(200, code, ptsi)
            self.assertTrue(ptsi["available"])
            self.assertIn("jobs", ptsi)

            code, hkel = req2("/v1/live/host/kernel-entropy-and-load")
            self.assertEqual(200, code, hkel)
            self.assertTrue(hkel["available"])
            self.assertIn("metrics", hkel)

            code, prvn = req2("/v1/live/workloads/pod-restart-velocity-by-ns")
            self.assertEqual(200, code, prvn)
            self.assertTrue(prvn["available"])
            self.assertIn("zeroRestartPct", prvn["summary"])

            code, phpin = req2("/v1/live/security/pod-host-pid-ipc-net-summary")
            self.assertEqual(200, code, phpin)
            self.assertTrue(phpin["available"])
            self.assertIn("zeroAppLeaks", phpin["summary"])

            code, itcem = req2("/v1/live/network/ingress-tls-cert-expiry-map")
            self.assertEqual(200, code, itcem)
            self.assertTrue(itcem["available"])
            self.assertIn("certificatesTotal", itcem["summary"])

            code, nmls = req2("/v1/live/finops/namespace-memory-limits-slack")
            self.assertEqual(200, code, nmls)
            self.assertTrue(nmls["available"])
            self.assertIn("namespaces", nmls)

            code, hdils = req2("/v1/live/host/disk-io-latency-summary")
            self.assertEqual(200, code, hdils)
            self.assertTrue(hdils["available"])
            self.assertIn("devices", hdils)

            code, sl550 = req2("/v1/live/platform/seal-loop-550")
            self.assertEqual(200, code, sl550)
            self.assertTrue(sl550["available"])
            self.assertGreaterEqual(sl550["openapiPaths"], 1025)
            self.assertEqual(835, sl550["liveMcpTools"])

            code, spr = req2("/v1/live/workloads/statefulset-pod-readiness")
            self.assertEqual(200, code, spr)
            self.assertTrue(spr["available"])
            self.assertIn("statefulSetsTotal", spr["summary"])

            code, pippa = req2("/v1/live/security/pod-image-pull-policy-audit")
            self.assertEqual(200, code, pippa)
            self.assertTrue(pippa["available"])
            self.assertIn("antiPatternCount", pippa["summary"])

            code, btv = req2("/v1/live/observability/blackbox-tls-versions")
            self.assertEqual(200, code, btv)
            self.assertTrue(btv["available"])
            self.assertIn("endpoints", btv)

            code, hsba = req2("/v1/live/host/systemd-and-boot-age")
            self.assertEqual(200, code, hsba)
            self.assertTrue(hsba["available"])
            self.assertIn("details", hsba)

            code, dpr = req2("/v1/live/workloads/daemonset-pod-readiness")
            self.assertEqual(200, code, dpr)
            self.assertTrue(dpr["available"])
            self.assertIn("daemonSetsTotal", dpr["summary"])

            code, psag = req2("/v1/live/security/pod-seccomp-and-apparmor-gap")
            self.assertEqual(200, code, psag)
            self.assertTrue(psag["available"])
            self.assertIn("compliantPct", psag["summary"])

            code, irlc = req2("/v1/live/network/ingress-rate-limit-coverage")
            self.assertEqual(200, code, irlc)
            self.assertTrue(irlc["available"])
            self.assertIn("middlewareCoveragePct", irlc["summary"])

            code, bplt = req2("/v1/live/observability/blackbox-probe-latency-top")
            self.assertEqual(200, code, bplt)
            self.assertTrue(bplt["available"])
            self.assertIn("probes", bplt)

            code, hmsz = req2("/v1/live/host/memory-swap-and-zram")
            self.assertEqual(200, code, hmsz)
            self.assertTrue(hmsz["available"])
            self.assertIn("metrics", hmsz)

            code, pspa = req2("/v1/live/workloads/pod-startup-probes-audit")
            self.assertEqual(200, code, pspa)
            self.assertTrue(pspa["available"])
            self.assertIn("startupProbeCount", pspa["summary"])

            code, pwrg = req2("/v1/live/security/pod-writable-rootfs-gaps")
            self.assertEqual(200, code, pwrg)
            self.assertTrue(pwrg["available"])
            self.assertIn("immutablePct", pwrg["summary"])

            code, lsct = req2("/v1/live/storage/longhorn-snapshot-count-top")
            self.assertEqual(200, code, lsct)
            self.assertTrue(lsct["available"])
            self.assertIn("snapshotsTotal", lsct["summary"])

            code, pggm = req2("/v1/live/observability/prom-go-goroutines-mem")
            self.assertEqual(200, code, pggm)
            self.assertTrue(pggm["available"])
            self.assertIn("services", pggm)

            code, sm500 = req2("/v1/live/platform/seal-500-mcp")
            self.assertEqual(200, code, sm500)
            self.assertTrue(sm500["available"])
            self.assertGreaterEqual(sm500["openapiPaths"], 1025)
            self.assertEqual(835, sm500["liveMcpTools"])

            code, pnsa = req2("/v1/live/workloads/pod-node-selector-audit")
            self.assertEqual(200, code, pnsa)
            self.assertTrue(pnsa["available"])
            self.assertIn("runningPodsScanned", pnsa["summary"])

            code, prug = req2("/v1/live/security/pod-runas-user-gaps")
            self.assertEqual(200, code, prug)
            self.assertTrue(prug["available"])
            self.assertIn("compliantPct", prug["summary"])

            code, itsr = req2("/v1/live/network/ingress-tls-secret-refs")
            self.assertEqual(200, code, itsr)
            self.assertTrue(itsr["available"])
            self.assertIn("tlsBlocksTotal", itsr["summary"])

            code, nnbs = req2("/v1/live/finops/namespace-network-bandwidth-split")
            self.assertEqual(200, code, nnbs)
            self.assertTrue(nnbs["available"])
            self.assertIn("namespaces", nnbs)

            code, hdft = req2("/v1/live/host/disk-filesystem-types")
            self.assertEqual(200, code, hdft)
            self.assertTrue(hdft["available"])
            self.assertIn("fstypes", hdft)

            code, ptgs = req2("/v1/live/workloads/pod-termination-grace-summary")
            self.assertEqual(200, code, ptgs)
            self.assertTrue(ptgs["available"])
            self.assertIn("zeroSecondCount", ptgs["summary"])

            code, pcag = req2("/v1/live/security/pod-capabilities-added-gaps")
            self.assertEqual(200, code, pcag)
            self.assertTrue(pcag["available"])
            self.assertIn("cleanNoAddedCapsPct", pcag["summary"])

            code, lvam = req2("/v1/live/storage/longhorn-volume-access-modes")
            self.assertEqual(200, code, lvam)
            self.assertTrue(lvam["available"])
            self.assertIn("volumesTotal", lvam["summary"])

            code, ptjh = req2("/v1/live/observability/prom-targets-by-job-health")
            self.assertEqual(200, code, ptjh)
            self.assertTrue(ptjh["available"])
            self.assertIn("jobs", ptjh)

            code, s700 = req2("/v1/live/platform/seal-700")
            self.assertEqual(200, code, s700)
            self.assertTrue(s700["available"])
            self.assertGreaterEqual(s700["openapiPaths"], 1025)
            self.assertEqual(835, s700["liveMcpTools"])

            code, pesr = req2("/v1/live/workloads/pod-env-secret-refs-audit")
            self.assertEqual(200, code, pesr)
            self.assertTrue(pesr["available"])
            self.assertIn("totalSecretKeyRefs", pesr["summary"])

            code, pasg = req2("/v1/live/security/pod-automount-sa-gaps")
            self.assertEqual(200, code, pasg)
            self.assertTrue(pasg["available"])
            self.assertIn("zeroTokenHardenedPct", pasg["summary"])

            code, iai = req2("/v1/live/network/ingress-annotations-inventory")
            self.assertEqual(200, code, iai)
            self.assertTrue(iai["available"])
            self.assertIn("uniqueAnnotationKeys", iai["summary"])

            code, pcut = req2("/v1/live/finops/pod-cpu-usage-top")
            self.assertEqual(200, code, pcut)
            self.assertTrue(pcut["available"])
            self.assertIn("pods", pcut)

            code, hdtit = req2("/v1/live/host/disk-throughput-iops-top")
            self.assertEqual(200, code, hdtit)
            self.assertTrue(hdtit["available"])
            self.assertIn("devices", hdtit)

            code, pics = req2("/v1/live/workloads/pod-init-container-status")
            self.assertEqual(200, code, pics)
            self.assertTrue(pics["available"])
            self.assertIn("initContainersTotal", pics["summary"])

            code, phmg = req2("/v1/live/security/pod-hostpath-mount-gaps")
            self.assertEqual(200, code, phmg)
            self.assertTrue(phmg["available"])
            self.assertIn("zeroAppHostPaths", phmg["summary"])

            code, pplg = req2("/v1/live/storage/pvc-pending-or-lost-guard")
            self.assertEqual(200, code, pplg)
            self.assertTrue(pplg["available"])
            self.assertIn("allBound", pplg["summary"])

            code, pmut = req2("/v1/live/finops/pod-memory-usage-top")
            self.assertEqual(200, code, pmut)
            self.assertTrue(pmut["available"])
            self.assertIn("pods", pmut)

            code, hnss = req2("/v1/live/host/network-socket-states")
            self.assertEqual(200, code, hnss)
            self.assertTrue(hnss["available"])
            self.assertIn("states", hnss)

            code, pcra = req2("/v1/live/workloads/pod-configmap-refs-audit")
            self.assertEqual(200, code, pcra)
            self.assertTrue(pcra["available"])
            self.assertIn("uniqueConfigMapsTotal", pcra["summary"])

            code, ppeg = req2("/v1/live/security/pod-privilege-escalation-gaps")
            self.assertEqual(200, code, ppeg)
            self.assertTrue(ppeg["available"])
            self.assertIn("compliantPct", ppeg["summary"])

            code, shi = req2("/v1/live/network/service-headless-inventory")
            self.assertEqual(200, code, shi)
            self.assertTrue(shi["available"])
            self.assertIn("headlessServicesTotal", shi["summary"])

            code, pwrh = req2("/v1/live/observability/prom-wal-replay-and-head")
            self.assertEqual(200, code, pwrh)
            self.assertTrue(pwrh["available"])
            self.assertIn("metrics", pwrh)

            code, hcur = req2("/v1/live/host/cpu-user-sys-iowait-ratio")
            self.assertEqual(200, code, hcur)
            self.assertTrue(hcur["available"])
            self.assertIn("modes", hcur)

            code, prlg = req2("/v1/live/workloads/pod-resource-limits-gaps")
            self.assertEqual(200, code, prlg)
            self.assertTrue(prlg["available"])
            self.assertIn("boundedPct", prlg["summary"])

            code, esse = req2("/v1/live/security/externalsecrets-sync-errors")
            self.assertEqual(200, code, esse)
            self.assertTrue(esse["available"])
            self.assertIn("syncHealthPct", esse["summary"])

            code, lvrc = req2("/v1/live/storage/longhorn-volume-replica-count")
            self.assertEqual(200, code, lvrc)
            self.assertTrue(lvrc["available"])
            self.assertIn("allHealthy", lvrc["summary"])

            code, pafl = req2("/v1/live/observability/prom-alert-rules-firing-list")
            self.assertEqual(200, code, pafl)
            self.assertTrue(pafl["available"])
            self.assertIn("alerts", pafl)

            code, hdsf = req2("/v1/live/host/disk-space-free-gib")
            self.assertEqual(200, code, hdsf)
            self.assertTrue(hdsf["available"])
            self.assertIn("mounts", hdsf)

            code, prrg = req2("/v1/live/workloads/pod-resource-requests-gaps")
            self.assertEqual(200, code, prrg)
            self.assertTrue(prrg["available"])
            self.assertIn("requestedPct", prrg["summary"])

            code, pdsu = req2("/v1/live/security/pod-default-sa-usage")
            self.assertEqual(200, code, pdsu)
            self.assertTrue(pdsu["available"])
            self.assertIn("dedicatedSaPct", pdsu["summary"])

            code, ihpc = req2("/v1/live/network/ingress-host-paths-count")
            self.assertEqual(200, code, ihpc)
            self.assertTrue(ihpc["available"])
            self.assertIn("totalPaths", ihpc["summary"])

            code, ncus = req2("/v1/live/finops/namespace-cpu-usage-share")
            self.assertEqual(200, code, ncus)
            self.assertTrue(ncus["available"])
            self.assertIn("namespaces", ncus)

            code, hmais = req2("/v1/live/host/memory-active-inactive-split")
            self.assertEqual(200, code, hmais)
            self.assertTrue(hmais["available"])
            self.assertIn("buckets", hmais)

            code, sl600 = req2("/v1/live/platform/seal-loop-600")
            self.assertEqual(200, code, sl600)
            self.assertTrue(sl600["available"])
            self.assertGreaterEqual(sl600["openapiPaths"], 1025)
            self.assertEqual(835, sl600["liveMcpTools"])

            code, pesl = req2("/v1/live/workloads/pod-ephemeral-storage-limits")
            self.assertEqual(200, code, pesl)
            self.assertTrue(pesl["available"])
            self.assertIn("limitCoveragePct", pesl["summary"])

            code, npse = req2("/v1/live/security/namespace-pss-enforcement")
            self.assertEqual(200, code, npse)
            self.assertTrue(npse["available"])
            self.assertIn("labeledPct", npse["summary"])

            code, scda = req2("/v1/live/storage/storageclass-default-audit")
            self.assertEqual(200, code, scda)
            self.assertTrue(scda["available"])
            self.assertIn("storageClassesTotal", scda["summary"])

            code, crat = req2("/v1/live/observability/coredns-rcodes-and-types")
            self.assertEqual(200, code, crat)
            self.assertTrue(crat["available"])
            self.assertIn("breakdown", crat)

            code, dusa = req2("/v1/live/workloads/deployment-update-strategy-audit")
            self.assertEqual(200, code, dusa)
            self.assertTrue(dusa["available"])
            self.assertIn("zeroDowntimeStrategyPct", dusa["summary"])

            code, pugs = req2("/v1/live/security/pod-uid-gid-summary")
            self.assertEqual(200, code, pugs)
            self.assertTrue(pugs["available"])
            self.assertIn("byNamespace", pugs)

            code, sso = req2("/v1/live/network/service-selector-orphans")
            self.assertEqual(200, code, sso)
            self.assertTrue(sso["available"])
            self.assertIn("zeroReadyOrphansCount", sso["summary"])

            code, te24 = req2("/v1/live/observability/traefik-entrypoint-24h-codes")
            self.assertEqual(200, code, te24)
            self.assertTrue(te24["available"])
            self.assertIn("codes", te24)

            code, hcss = req2("/v1/live/host/cpu-softirq-steal-watch")
            self.assertEqual(200, code, hcss)
            self.assertTrue(hcss["available"])
            self.assertIn("signals", hcss)

            code, sm550 = req2("/v1/live/platform/seal-550-mcp")
            self.assertEqual(200, code, sm550)
            self.assertTrue(sm550["available"])
            self.assertGreaterEqual(sm550["openapiPaths"], 1025)
            self.assertEqual(835, sm550["liveMcpTools"])

            code, jtac = req2("/v1/live/workloads/job-ttl-and-completions")
            self.assertEqual(200, code, jtac)
            self.assertTrue(jtac["available"])
            self.assertIn("ttlConfiguredPct", jtac["summary"])

            code, phad = req2("/v1/live/security/pod-host-aliases-and-dns")
            self.assertEqual(200, code, phad)
            self.assertTrue(phad["available"])
            self.assertIn("zeroAppDnsBypass", phad["summary"])

            code, pouw = req2("/v1/live/storage/pvc-orphan-unbound-watch")
            self.assertEqual(200, code, pouw)
            self.assertTrue(pouw["available"])
            self.assertIn("activeMountPct", pouw["summary"])

            code, pcbj = req2("/v1/live/observability/prom-cardinality-by-job")
            self.assertEqual(200, code, pcbj)
            self.assertTrue(pcbj["available"])
            self.assertIn("jobs", pcbj)

            code, stus = req2("/v1/live/workloads/statefulset-update-strategy")
            self.assertEqual(200, code, stus)
            self.assertTrue(stus["available"])
            self.assertIn("automatedRolloutPct", stus["summary"])

            code, paaa = req2("/v1/live/security/pod-apparmor-annotations-audit")
            self.assertEqual(200, code, paaa)
            self.assertTrue(paaa["available"])
            self.assertIn("byNamespace", paaa)

            code, ibsv = req2("/v1/live/network/ingress-backend-services-verify")
            self.assertEqual(200, code, ibsv)
            self.assertTrue(ibsv["available"])
            self.assertIn("danglingRefsCount", ibsv["summary"])

            code, ptdw = req2("/v1/live/observability/prom-targets-down-watch")
            self.assertEqual(200, code, ptdw)
            self.assertTrue(ptdw["available"])
            self.assertIn("availabilityPct", ptdw["summary"])

            code, hdq = req2("/v1/live/host/disk-queue-in-flight-watch")
            self.assertEqual(200, code, hdq)
            self.assertTrue(hdq["available"])
            self.assertIn("devices", hdq)

            code, s750 = req2("/v1/live/platform/seal-750")
            self.assertEqual(200, code, s750)
            self.assertTrue(s750["available"])
            self.assertGreaterEqual(s750["openapiPaths"], 1025)
            self.assertEqual(835, s750["liveMcpTools"])

            code, dsus = req2("/v1/live/workloads/daemonset-update-strategy")
            self.assertEqual(200, code, dsus)
            self.assertTrue(dsus["available"])
            self.assertIn("automatedRolloutPct", dsus["summary"])

            code, pipn = req2("/v1/live/security/pod-ipc-pid-net-matrix")
            self.assertEqual(200, code, pipn)
            self.assertTrue(pipn["available"])
            self.assertIn("zeroAppHostNamespaces", pipn["summary"])

            code, nmus = req2("/v1/live/finops/namespace-memory-usage-share")
            self.assertEqual(200, code, nmus)
            self.assertTrue(nmus["available"])
            self.assertIn("namespaces", nmus)

            code, hnie = req2("/v1/live/host/network-interface-errors-watch")
            self.assertEqual(200, code, hnie)
            self.assertTrue(hnie["available"])
            self.assertIn("interfaces", hnie)

            code, ppca = req2("/v1/live/workloads/pod-priority-class-audit")
            self.assertEqual(200, code, ppca)
            self.assertTrue(ppca["available"])
            self.assertIn("classes", ppca)

            code, pvti = req2("/v1/live/security/pod-volume-types-inventory")
            self.assertEqual(200, code, pvti)
            self.assertTrue(pvti["available"])
            self.assertIn("volumeTypes", pvti)

            code, setp = req2("/v1/live/network/service-external-traffic-policy")
            self.assertEqual(200, code, setp)
            self.assertTrue(setp["available"])
            self.assertIn("clientIpPreservedPct", setp["summary"])

            code, pscr = req2("/v1/live/observability/prom-series-churn-rate")
            self.assertEqual(200, code, pscr)
            self.assertTrue(pscr["available"])
            self.assertIn("metrics", pscr)

            code, hmps = req2("/v1/live/host/memory-page-cache-and-slab")
            self.assertEqual(200, code, hmps)
            self.assertTrue(hmps["available"])
            self.assertIn("buckets", hmps)

            code, pdca = req2("/v1/live/workloads/pod-dns-config-audit")
            self.assertEqual(200, code, pdca)
            self.assertTrue(pdca["available"])
            self.assertIn("customDnsConfigPods", pdca["summary"])

            code, pspn = req2("/v1/live/security/pod-share-process-ns-audit")
            self.assertEqual(200, code, pspn)
            self.assertTrue(pspn["available"])
            self.assertIn("cleanProcessIsolation", pspn["summary"])

            code, pcut = req2("/v1/live/storage/pvc-capacity-utilization-top")
            self.assertEqual(200, code, pcut)
            self.assertTrue(pcut["available"])
            self.assertIn("pvcs", pcut)

            code, psbw = req2("/v1/live/observability/prom-storage-blocks-watch")
            self.assertEqual(200, code, psbw)
            self.assertTrue(psbw["available"])
            self.assertIn("metrics", psbw)

            code, hcif = req2("/v1/live/host/cpu-interrupts-and-forks-rate")
            self.assertEqual(200, code, hcif)
            self.assertTrue(hcif["available"])
            self.assertIn("signals", hcif)

            code, pasa = req2("/v1/live/workloads/pod-affinity-and-spread-audit")
            self.assertEqual(200, code, pasa)
            self.assertTrue(pasa["available"])
            self.assertIn("spreadCoveragePct", pasa["summary"])

            code, saip = req2("/v1/live/security/serviceaccount-image-pull-secrets")
            self.assertEqual(200, code, saip)
            self.assertTrue(saip["available"])
            self.assertIn("byNamespace", saip)

            code, npde = req2("/v1/live/network/networkpolicy-default-deny-egress")
            self.assertEqual(200, code, npde)
            self.assertTrue(npde["available"])
            self.assertIn("coveragePct", npde["summary"])

            code, prgd = req2("/v1/live/observability/prom-rule-groups-duration")
            self.assertEqual(200, code, prgd)
            self.assertTrue(prgd["available"])
            self.assertIn("groups", prgd)

            code, hfsp = req2("/v1/live/host/filesystem-space-pressure-top")
            self.assertEqual(200, code, hfsp)
            self.assertTrue(hfsp["available"])
            self.assertIn("mounts", hfsp)

            code, plha = req2("/v1/live/workloads/pod-lifecycle-hooks-audit")
            self.assertEqual(200, code, plha)
            self.assertTrue(plha["available"])
            self.assertIn("preStopCoveragePct", plha["summary"])

            code, pevs = req2("/v1/live/security/pod-env-valuefrom-sources")
            self.assertEqual(200, code, pevs)
            self.assertTrue(pevs["available"])
            self.assertIn("sources", pevs)

            code, ipta = req2("/v1/live/network/ingress-path-types-audit")
            self.assertEqual(200, code, ipta)
            self.assertTrue(ipta["available"])
            self.assertIn("pathTypes", ipta)

            code, bhsm = req2("/v1/live/observability/blackbox-http-status-matrix")
            self.assertEqual(200, code, bhsm)
            self.assertTrue(bhsm["available"])
            self.assertIn("probes", bhsm)

            code, hntw = req2("/v1/live/host/network-tcp-established-and-tw")
            self.assertEqual(200, code, hntw)
            self.assertTrue(hntw["available"])
            self.assertIn("sockets", hntw)

            code, prpa = req2("/v1/live/workloads/pod-restart-policy-audit")
            self.assertEqual(200, code, prpa)
            self.assertTrue(prpa["available"])
            self.assertIn("policies", prpa)

            code, pfsg = req2("/v1/live/security/pod-fsgroup-and-supplemental-gids")
            self.assertEqual(200, code, pfsg)
            self.assertTrue(pfsg["available"])
            self.assertIn("fastMountOptPct", pfsg["summary"])

            code, piut = req2("/v1/live/storage/pvc-inode-utilization-top")
            self.assertEqual(200, code, piut)
            self.assertTrue(piut["available"])
            self.assertIn("pvcs", piut)

            code, phrr = req2("/v1/live/observability/prom-http-requests-rate")
            self.assertEqual(200, code, phrr)
            self.assertTrue(phrr["available"])
            self.assertIn("handlers", phrr)

            code, hdrw = req2("/v1/live/host/disk-read-write-bytes-rate")
            self.assertEqual(200, code, hdrw)
            self.assertTrue(hdrw["available"])
            self.assertIn("devices", hdrw)

            code, sl650 = req2("/v1/live/platform/seal-loop-650")
            self.assertEqual(200, code, sl650)
            self.assertTrue(sl650["available"])
            self.assertGreaterEqual(sl650["openapiPaths"], 1025)
            self.assertEqual(835, sl650["liveMcpTools"])

            code, pici = req2("/v1/live/workloads/pod-init-container-images")
            self.assertEqual(200, code, pici)
            self.assertTrue(pici["available"])
            self.assertIn("limitsCoveragePct", pici["summary"])

            code, pcdm = req2("/v1/live/security/pod-capabilities-drop-matrix")
            self.assertEqual(200, code, pcdm)
            self.assertTrue(pcdm["available"])
            self.assertIn("byNamespace", pcdm)

            code, sppa = req2("/v1/live/network/service-ports-protocol-audit")
            self.assertEqual(200, code, sppa)
            self.assertTrue(sppa["available"])
            self.assertIn("protocols", sppa)

            code, psew = req2("/v1/live/observability/prom-scrape-errors-watch")
            self.assertEqual(200, code, psew)
            self.assertTrue(psew["available"])
            self.assertIn("jobs", psew)

            code, ptgd = req2("/v1/live/workloads/pod-termination-grace-distribution")
            self.assertEqual(200, code, ptgd)
            self.assertTrue(ptgd["available"])
            self.assertIn("buckets", ptgd)

            code, prma = req2("/v1/live/security/pod-readonly-mounts-audit")
            self.assertEqual(200, code, prma)
            self.assertTrue(prma["available"])
            self.assertIn("byNamespace", prma)

            code, ithc = req2("/v1/live/network/ingress-tls-hosts-coverage")
            self.assertEqual(200, code, ithc)
            self.assertTrue(ithc["available"])
            self.assertIn("tlsCoveragePct", ithc["summary"])

            code, pggw = req2("/v1/live/observability/prom-go-gc-pause-watch")
            self.assertEqual(200, code, pggw)
            self.assertTrue(pggw["available"])
            self.assertIn("jobs", pggw)

            code, hclp = req2("/v1/live/host/cpu-load-per-core-ratio")
            self.assertEqual(200, code, hclp)
            self.assertTrue(hclp["available"])
            self.assertIn("windows", hclp)

            code, sm600 = req2("/v1/live/platform/seal-600-mcp")
            self.assertEqual(200, code, sm600)
            self.assertTrue(sm600["available"])
            self.assertGreaterEqual(sm600["openapiPaths"], 1025)
            self.assertEqual(835, sm600["liveMcpTools"])

            code, plrm = req2("/v1/live/workloads/pod-liveness-readiness-matrix")
            self.assertEqual(200, code, plrm)
            self.assertTrue(plrm["available"])
            self.assertIn("byNamespace", plrm)

            code, pape = req2("/v1/live/security/pod-allow-priv-esc-matrix")
            self.assertEqual(200, code, pape)
            self.assertTrue(pape["available"])
            self.assertIn("enforcedPct", pape["summary"])

            code, pscd = req2("/v1/live/storage/pvc-storageclass-distribution")
            self.assertEqual(200, code, pscd)
            self.assertTrue(pscd["available"])
            self.assertIn("classes", pscd)

            code, ppfm = req2("/v1/live/observability/prom-process-fds-and-mem")
            self.assertEqual(200, code, ppfm)
            self.assertTrue(ppfm["available"])
            self.assertIn("jobs", ppfm)

            code, prro = req2("/v1/live/workloads/pod-resource-ratio-overcommit")
            self.assertEqual(200, code, prro)
            self.assertTrue(prro["available"])
            self.assertIn("byNamespace", prro)

            code, prnm = req2("/v1/live/security/pod-runas-nonroot-matrix")
            self.assertEqual(200, code, prnm)
            self.assertTrue(prnm["available"])
            self.assertIn("enforcedPct", prnm["summary"])

            code, itsr = req2("/v1/live/network/ingress-tls-secret-refs-audit")
            self.assertEqual(200, code, itsr)
            self.assertTrue(itsr["available"])
            self.assertIn("tlsConfiguredPct", itsr["summary"])

            code, ptsp = req2("/v1/live/observability/prom-targets-scrape-pool-sizes")
            self.assertEqual(200, code, ptsp)
            self.assertTrue(ptsp["available"])
            self.assertIn("pools", ptsp)

            code, hnsm = req2("/v1/live/host/network-interface-speed-and-mtu")
            self.assertEqual(200, code, hnsm)
            self.assertTrue(hnsm["available"])
            self.assertIn("interfaces", hnsm)

            code, s800 = req2("/v1/live/platform/seal-800")
            self.assertEqual(200, code, s800)
            self.assertTrue(s800["available"])
            self.assertGreaterEqual(s800["openapiPaths"], 1025)
            self.assertEqual(835, s800["liveMcpTools"])

            code, pqcm = req2("/v1/live/workloads/pod-qos-class-matrix")
            self.assertEqual(200, code, pqcm)
            self.assertTrue(pqcm["available"])
            self.assertIn("byNamespace", pqcm)

            code, pspm = req2("/v1/live/security/pod-seccomp-profile-matrix")
            self.assertEqual(200, code, pspm)
            self.assertTrue(pspm["available"])
            self.assertIn("hardenedPct", pspm["summary"])

            code, ndis = req2("/v1/live/finops/namespace-disk-io-share")
            self.assertEqual(200, code, ndis)
            self.assertTrue(ndis["available"])
            self.assertIn("namespaces", ndis)

            code, hmvf = req2("/v1/live/host/memory-vmstat-page-faults")
            self.assertEqual(200, code, hmvf)
            self.assertTrue(hmvf["available"])
            self.assertIn("signals", hmvf)

            code, pefi = req2("/v1/live/workloads/pod-env-from-inventory")
            self.assertEqual(200, code, pefi)
            self.assertTrue(pefi["available"])
            self.assertIn("refs", pefi)

            code, phpb = req2("/v1/live/security/pod-hostpath-paths-breakdown")
            self.assertEqual(200, code, phpb)
            self.assertTrue(phpb["available"])
            self.assertIn("zeroAppHostPaths", phpb["summary"])

            code, ssaa = req2("/v1/live/network/service-session-affinity-audit")
            self.assertEqual(200, code, ssaa)
            self.assertTrue(ssaa["available"])
            self.assertIn("statelessPct", ssaa["summary"])

            code, ptrw = req2("/v1/live/observability/prom-tsdb-retention-watch")
            self.assertEqual(200, code, ptrw)
            self.assertTrue(ptrw["available"])
            self.assertIn("metrics", ptrw)

            code, hpcb = req2("/v1/live/host/cpu-per-core-balance")
            self.assertEqual(200, code, hpcb)
            self.assertTrue(hpcb["available"])
            self.assertIn("cores", hpcb)

            code, drha = req2("/v1/live/workloads/deployment-revision-history-audit")
            self.assertEqual(200, code, drha)
            self.assertTrue(drha["available"])
            self.assertIn("hygienePct", drha["summary"])

            code, pidp = req2("/v1/live/security/pod-image-digest-pinned-matrix")
            self.assertEqual(200, code, pidp)
            self.assertTrue(pidp["available"])
            self.assertIn("byNamespace", pidp)

            code, lhsa = req2("/v1/live/storage/longhorn-volume-size-and-actual")
            self.assertEqual(200, code, lhsa)
            self.assertTrue(lhsa["available"])
            self.assertIn("volumes", lhsa)

            code, pwss = req2("/v1/live/observability/prom-wal-size-and-samples")
            self.assertEqual(200, code, pwss)
            self.assertTrue(pwss["available"])
            self.assertIn("metrics", pwss)

            code, hdio = req2("/v1/live/host/disk-iops-read-write-top")
            self.assertEqual(200, code, hdio)
            self.assertTrue(hdio["available"])
            self.assertIn("devices", hdio)

            code, pnaa = req2("/v1/live/workloads/pod-node-affinity-audit")
            self.assertEqual(200, code, pnaa)
            self.assertTrue(pnaa["available"])
            self.assertIn("byNamespace", pnaa)

            code, prrm = req2("/v1/live/security/pod-readonly-rootfs-matrix")
            self.assertEqual(200, code, prrm)
            self.assertTrue(prrm["available"])
            self.assertIn("readOnlyPct", prrm["summary"])

            code, icds = req2("/v1/live/network/ingress-class-distribution")
            self.assertEqual(200, code, icds)
            self.assertTrue(icds["available"])
            self.assertIn("classes", icds)

            code, ptth = req2("/v1/live/observability/prom-targets-scrape-timeout-headroom")
            self.assertEqual(200, code, ptth)
            self.assertTrue(ptth["available"])
            self.assertIn("jobs", ptth)

            code, hmdw = req2("/v1/live/host/memory-dirty-writeback-watch")
            self.assertEqual(200, code, hmdw)
            self.assertTrue(hmdw["available"])
            self.assertIn("buckets", hmdw)

            code, pcpi = req2("/v1/live/workloads/pod-container-ports-inventory")
            self.assertEqual(200, code, pcpi)
            self.assertTrue(pcpi["available"])
            self.assertIn("ports", pcpi)

            code, patm = req2("/v1/live/security/pod-automount-token-matrix")
            self.assertEqual(200, code, patm)
            self.assertTrue(patm["available"])
            self.assertIn("hardenedPct", patm["summary"])

            code, pvbm = req2("/v1/live/storage/pvc-volume-binding-modes")
            self.assertEqual(200, code, pvbm)
            self.assertTrue(pvbm["available"])
            self.assertIn("storageClasses", pvbm)

            code, ptbn = req2("/v1/live/observability/prom-targets-by-namespace")
            self.assertEqual(200, code, ptbn)
            self.assertTrue(ptbn["available"])
            self.assertIn("namespaces", ptbn)

            code, hntr = req2("/v1/live/host/network-tcp-retransmits-rate")
            self.assertEqual(200, code, hntr)
            self.assertTrue(hntr["available"])
            self.assertIn("signals", hntr)

            code, pppm = req2("/v1/live/workloads/pod-pull-policy-matrix")
            self.assertEqual(200, code, pppm)
            self.assertTrue(pppm["available"])
            self.assertIn("cacheFriendlyPct", pppm["summary"])

            code, phpm = req2("/v1/live/security/pod-host-ports-matrix")
            self.assertEqual(200, code, phpm)
            self.assertTrue(phpm["available"])
            self.assertIn("zeroAppHostPorts", phpm["summary"])

            code, sctm = req2("/v1/live/network/service-clusterip-types-matrix")
            self.assertEqual(200, code, sctm)
            self.assertTrue(sctm["available"])
            self.assertIn("byNamespace", sctm)

            code, ptst = req2("/v1/live/observability/prom-targets-scrape-samples-top")
            self.assertEqual(200, code, ptst)
            self.assertTrue(ptst["available"])
            self.assertIn("targets", ptst)

            code, hmsc = req2("/v1/live/host/memory-swap-and-committed-watch")
            self.assertEqual(200, code, hmsc)
            self.assertTrue(hmsc["available"])
            self.assertIn("metrics", hmsc)

            code, sl700 = req2("/v1/live/platform/seal-loop-700")
            self.assertEqual(200, code, sl700)
            self.assertTrue(sl700["available"])
            self.assertGreaterEqual(sl700["openapiPaths"], 1025)
            self.assertEqual(835, sl700["liveMcpTools"])

            code, pecw = req2("/v1/live/workloads/pod-ephemeral-containers-watch")
            self.assertEqual(200, code, pecw)
            self.assertTrue(pecw["available"])
            self.assertIn("cleanProductionPods", pecw["summary"])

            code, ppmx = req2("/v1/live/security/pod-privileged-matrix")
            self.assertEqual(200, code, ppmx)
            self.assertTrue(ppmx["available"])
            self.assertIn("zeroAppPrivileged", ppmx["summary"])

            code, lhrm = req2("/v1/live/storage/longhorn-volume-robustness-matrix")
            self.assertEqual(200, code, lhrm)
            self.assertTrue(lhrm["available"])
            self.assertIn("volumes", lhrm)

            code, amnr = req2("/v1/live/observability/prom-alertmanager-notifications-rate")
            self.assertEqual(200, code, amnr)
            self.assertTrue(amnr["available"])
            self.assertIn("integrations", amnr)

            code, ptlp = req2("/v1/live/workloads/pod-termination-log-paths")
            self.assertEqual(200, code, ptlp)
            self.assertTrue(ptlp["available"])
            self.assertIn("paths", ptlp)

            code, pssa = req2("/v1/live/security/pod-selinux-and-sysctls-audit")
            self.assertEqual(200, code, pssa)
            self.assertTrue(pssa["available"])
            self.assertIn("cleanKernelDefaults", pssa["summary"])

            code, enrw = req2("/v1/live/network/endpoints-notready-watch")
            self.assertEqual(200, code, enrw)
            self.assertTrue(enrw["available"])
            self.assertIn("readyPct", enrw["summary"])

            code, ptss = req2("/v1/live/observability/prom-targets-scrape-series-added")
            self.assertEqual(200, code, ptss)
            self.assertTrue(ptss["available"])
            self.assertIn("jobs", ptss)

            code, hdal = req2("/v1/live/host/disk-await-latency-top")
            self.assertEqual(200, code, hdal)
            self.assertTrue(hdal["available"])
            self.assertIn("devices", hdal)

            code, sm650 = req2("/v1/live/platform/seal-650-mcp")
            self.assertEqual(200, code, sm650)
            self.assertTrue(sm650["available"])
            self.assertGreaterEqual(sm650["openapiPaths"], 1025)
            self.assertEqual(835, sm650["liveMcpTools"])

            code, pvel = req2("/v1/live/workloads/pod-volume-emptydir-limits")
            self.assertEqual(200, code, pvel)
            self.assertTrue(pvel["available"])
            self.assertIn("boundedPct", pvel["summary"])

            code, psum = req2("/v1/live/security/pod-serviceaccount-usage-matrix")
            self.assertEqual(200, code, psum)
            self.assertTrue(psum["available"])
            self.assertIn("byNamespace", psum)

            code, itcn = req2("/v1/live/network/ingress-tls-certs-count-by-ns")
            self.assertEqual(200, code, itcn)
            self.assertTrue(itcn["available"])
            self.assertIn("byNamespace", itcn)

            code, ptpr = req2("/v1/live/observability/prom-targets-post-relabel-top")
            self.assertEqual(200, code, ptpr)
            self.assertTrue(ptpr["available"])
            self.assertIn("targets", ptpr)

            code, pspm2 = req2("/v1/live/workloads/pod-startup-probe-matrix")
            self.assertEqual(200, code, pspm2)
            self.assertTrue(pspm2["available"])
            self.assertIn("byNamespace", pspm2)

            code, phpi = req2("/v1/live/security/pod-host-pid-ipc-matrix")
            self.assertEqual(200, code, phpi)
            self.assertTrue(phpi["available"])
            self.assertIn("zeroAppHostPidIpc", phpi["summary"])

            code, pamm = req2("/v1/live/storage/pvc-access-modes-matrix")
            self.assertEqual(200, code, pamm)
            self.assertTrue(pamm["available"])
            self.assertIn("byNamespace", pamm)

            code, ptrd = req2("/v1/live/observability/prom-targets-scrape-relabel-drops")
            self.assertEqual(200, code, ptrd)
            self.assertTrue(ptrd["available"])
            self.assertIn("jobs", ptrd)

            code, hnmb = req2("/v1/live/host/network-interface-rx-tx-mbps")
            self.assertEqual(200, code, hnmb)
            self.assertTrue(hnmb["available"])
            self.assertIn("interfaces", hnmb)

            code, s850 = req2("/v1/live/platform/seal-850")
            self.assertEqual(200, code, s850)
            self.assertTrue(s850["available"])
            self.assertGreaterEqual(s850["openapiPaths"], 1025)
            self.assertEqual(835, s850["liveMcpTools"])
            self.assertEqual(682, s850["diagnosticsHubAudits"])

            code, ptgp = req2("/v1/live/workloads/pod-termination-grace-period-audit")
            self.assertEqual(200, code, ptgp)
            self.assertTrue(ptgp["available"])
            self.assertIn("byNamespace", ptgp)

            code, phnm = req2("/v1/live/security/pod-host-network-matrix")
            self.assertEqual(200, code, phnm)
            self.assertTrue(phnm["available"])
            self.assertIn("isolatedPct", phnm["summary"])

            code, pvmm = req2("/v1/live/storage/pvc-volume-mode-matrix")
            self.assertEqual(200, code, pvmm)
            self.assertTrue(pvmm["available"])
            self.assertIn("byNamespace", pvmm)

            code, hcsp = req2("/v1/live/host/cpu-context-switches-and-procs")
            self.assertEqual(200, code, hcsp)
            self.assertTrue(hcsp["available"])
            self.assertIn("metrics", hcsp)

            code, pdpm = req2("/v1/live/workloads/pod-dns-policy-matrix")
            self.assertEqual(200, code, pdpm)
            self.assertTrue(pdpm["available"])
            self.assertIn("byNamespace", pdpm)

            code, paam = req2("/v1/live/security/pod-apparmor-profile-matrix")
            self.assertEqual(200, code, paam)
            self.assertTrue(paam["available"])
            self.assertIn("zeroUnconfined", paam["summary"])

            code, sppm = req2("/v1/live/network/service-port-protocols-matrix")
            self.assertEqual(200, code, sppm)
            self.assertTrue(sppm["available"])
            self.assertIn("byNamespace", sppm)

            code, ptsd = req2("/v1/live/observability/prom-targets-scrape-duration-top")
            self.assertEqual(200, code, ptsd)
            self.assertTrue(ptsd["available"])
            self.assertIn("targets", ptsd)

            code, hnss = req2("/v1/live/host/network-socket-states-summary")
            self.assertEqual(200, code, hnss)
            self.assertTrue(hnss["available"])
            self.assertIn("sockets", hnss)

            code, ptcm = req2("/v1/live/workloads/pod-tolerations-coverage-matrix")
            self.assertEqual(200, code, ptcm)
            self.assertTrue(ptcm["available"])
            self.assertIn("byNamespace", ptcm)

            code, phrm = req2("/v1/live/security/pod-hostpath-readonly-matrix")
            self.assertEqual(200, code, phrm)
            self.assertTrue(phrm["available"])
            self.assertIn("readOnlyPct", phrm["summary"])

            code, ppas = req2("/v1/live/storage/pvc-phase-and-age-summary")
            self.assertEqual(200, code, ppas)
            self.assertTrue(ppas["available"])
            self.assertIn("boundPct", ppas["summary"])

            code, ptur = req2("/v1/live/observability/prom-targets-up-ratio-by-job")
            self.assertEqual(200, code, ptur)
            self.assertTrue(ptur["available"])
            self.assertIn("jobs", ptur)

            code, hmbc = req2("/v1/live/host/memory-buffers-and-cached-ratio")
            self.assertEqual(200, code, hmbc)
            self.assertTrue(hmbc["available"])
            self.assertIn("breakdown", hmbc)

            code, pitl = req2("/v1/live/workloads/pod-image-tag-latest-matrix")
            self.assertEqual(200, code, pitl)
            self.assertTrue(pitl["available"])
            self.assertIn("pinnedPct", pitl["summary"])

            code, piuu = req2("/v1/live/security/pod-ipc-uts-userns-matrix")
            self.assertEqual(200, code, piuu)
            self.assertTrue(piuu["available"])
            self.assertIn("userNsAdoptionPct", piuu["summary"])

            code, seiw = req2("/v1/live/network/service-external-ips-watch")
            self.assertEqual(200, code, seiw)
            self.assertTrue(seiw["available"])
            self.assertIn("zeroExternalIPs", seiw["summary"])

            code, ptsp = req2("/v1/live/observability/prom-targets-scrape-pool-targets")
            self.assertEqual(200, code, ptsp)
            self.assertTrue(ptsp["available"])
            self.assertIn("pools", ptsp)

            code, hdub = req2("/v1/live/host/disk-utilization-busy-pct-top")
            self.assertEqual(200, code, hdub)
            self.assertTrue(hdub["available"])
            self.assertIn("devices", hdub)

            code, pevc = req2("/v1/live/workloads/pod-env-vars-count-top")
            self.assertEqual(200, code, pevc)
            self.assertTrue(pevc["available"])
            self.assertIn("containers", pevc)

            code, pcaw = req2("/v1/live/security/pod-capabilities-add-watch")
            self.assertEqual(200, code, pcaw)
            self.assertTrue(pcaw["available"])
            self.assertIn("zeroAppRiskyCaps", pcaw["summary"])

            code, pscr = req2("/v1/live/storage/pvc-storageclass-reclaim-watch")
            self.assertEqual(200, code, pscr)
            self.assertTrue(pscr["available"])
            self.assertIn("storageClasses", pscr)

            code, ptsi = req2("/v1/live/observability/prom-targets-scrape-interval-audit")
            self.assertEqual(200, code, ptsi)
            self.assertTrue(ptsi["available"])
            self.assertIn("jobs", ptsi)

            code, hcss = req2("/v1/live/host/cpu-softirq-and-steal-watch")
            self.assertEqual(200, code, hcss)
            self.assertTrue(hcss["available"])
            self.assertIn("modes", hcss)

            code, ptmp = req2("/v1/live/workloads/pod-termination-message-policy-audit")
            self.assertEqual(200, code, ptmp)
            self.assertTrue(ptmp["available"])
            self.assertIn("fallbackPct", ptmp["summary"])

            code, ppmp = req2("/v1/live/security/pod-proc-mount-and-masked-paths")
            self.assertEqual(200, code, ppmp)
            self.assertTrue(ppmp["available"])
            self.assertIn("zeroUnmasked", ppmp["summary"])

            code, iasm = req2("/v1/live/network/ingress-annotations-security-matrix")
            self.assertEqual(200, code, iasm)
            self.assertTrue(iasm["available"])
            self.assertIn("middlewareCoveragePct", iasm["summary"])

            code, pthc = req2("/v1/live/observability/prom-tsdb-head-series-and-chunks")
            self.assertEqual(200, code, pthc)
            self.assertTrue(pthc["available"])
            self.assertIn("metrics", pthc)

            code, hned = req2("/v1/live/host/network-interface-errors-and-drops")
            self.assertEqual(200, code, hned)
            self.assertTrue(hned["available"])
            self.assertIn("interfaces", hned)

            code, sl750 = req2("/v1/live/platform/seal-loop-750")
            self.assertEqual(200, code, sl750)
            self.assertTrue(sl750["available"])
            self.assertGreaterEqual(sl750["openapiPaths"], 1025)
            self.assertEqual(835, sl750["liveMcpTools"])
            self.assertEqual(682, sl750["diagnosticsHubAudits"])

            code, pwda = req2("/v1/live/workloads/pod-working-dir-and-args-audit")
            self.assertEqual(200, code, pwda)
            self.assertTrue(pwda["available"])
            self.assertIn("byNamespace", pwda)

            code, pruz = req2("/v1/live/security/pod-runas-user-zero-watch")
            self.assertEqual(200, code, pruz)
            self.assertTrue(pruz["available"])
            self.assertIn("zeroAppUid0", pruz["summary"])

            code, lrhr = req2("/v1/live/storage/longhorn-replica-health-ratio")
            self.assertEqual(200, code, lrhr)
            self.assertTrue(lrhr["available"])
            self.assertIn("nodes", lrhr)

            code, hfip = req2("/v1/live/host/filesystem-inode-pressure-top")
            self.assertEqual(200, code, hfip)
            self.assertTrue(hfip["available"])
            self.assertIn("mounts", hfip)

            code, prrm = req2("/v1/live/workloads/pod-resource-requests-ratio-matrix")
            self.assertEqual(200, code, prrm)
            self.assertTrue(prrm["available"])
            self.assertIn("bothRequestsPct", prrm["summary"])

            code, phaa = req2("/v1/live/security/pod-host-aliases-audit")
            self.assertEqual(200, code, phaa)
            self.assertTrue(phaa["available"])
            self.assertIn("cleanDnsOnly", phaa["summary"])

            code, shcm = req2("/v1/live/network/service-headless-vs-clusterip-matrix")
            self.assertEqual(200, code, shcm)
            self.assertTrue(shcm["available"])
            self.assertIn("headlessPct", shcm["summary"])

            code, ptst = req2("/v1/live/observability/prom-targets-scrape-timeout-pct")
            self.assertEqual(200, code, ptst)
            self.assertTrue(ptst["available"])
            self.assertIn("jobs", ptst)

            code, hmas = req2("/v1/live/host/memory-anon-and-shmem-watch")
            self.assertEqual(200, code, hmas)
            self.assertTrue(hmas["available"])
            self.assertIn("segments", hmas)

            code, sm700 = req2("/v1/live/platform/seal-700-mcp")
            self.assertEqual(200, code, sm700)
            self.assertTrue(sm700["available"])
            self.assertGreaterEqual(sm700["openapiPaths"], 1025)
            self.assertEqual(835, sm700["liveMcpTools"])
            self.assertEqual(682, sm700["diagnosticsHubAudits"])

            code, pird = req2("/v1/live/workloads/pod-image-registry-domains")
            self.assertEqual(200, code, pird)
            self.assertTrue(pird["available"])
            self.assertIn("registries", pird)

            code, prsm = req2("/v1/live/security/pod-readonly-secret-mounts")
            self.assertEqual(200, code, prsm)
            self.assertTrue(prsm["available"])
            self.assertIn("readOnlyPct", prsm["summary"])

            code, pcbh = req2("/v1/live/storage/pvc-capacity-buckets-histogram")
            self.assertEqual(200, code, pcbh)
            self.assertTrue(pcbh["available"])
            self.assertIn("buckets", pcbh)

            code, pter = req2("/v1/live/observability/prom-targets-scrape-errors-rate")
            self.assertEqual(200, code, pter)
            self.assertTrue(pter["available"])
            self.assertIn("jobs", pter)

            code, pslt = req2("/v1/live/workloads/pod-startup-and-liveness-thresholds")
            self.assertEqual(200, code, pslt)
            self.assertTrue(pslt["available"])
            self.assertIn("byNamespace", pslt)

            code, phre = req2("/v1/live/security/pod-hostpath-root-exposure")
            self.assertEqual(200, code, phre)
            self.assertTrue(phre["available"])
            self.assertIn("zeroAppSensitiveHostPaths", phre["summary"])

            code, ibpt = req2("/v1/live/network/ingress-backend-port-types")
            self.assertEqual(200, code, ibpt)
            self.assertTrue(ibpt["available"])
            self.assertIn("tlsSecretPct", ibpt["summary"])

            code, ptss2 = req2("/v1/live/observability/prom-targets-scrape-staleness-watch")
            self.assertEqual(200, code, ptss2)
            self.assertTrue(ptss2["available"])
            self.assertIn("jobs", ptss2)

            code, hdwt = req2("/v1/live/host/disk-read-write-throughput-mbs")
            self.assertEqual(200, code, hdwt)
            self.assertTrue(hdwt["available"])
            self.assertIn("devices", hdwt)

            code, s900 = req2("/v1/live/platform/seal-900")
            self.assertEqual(200, code, s900)
            self.assertTrue(s900["available"])
            self.assertGreaterEqual(s900["openapiPaths"], 1025)
            self.assertEqual(835, s900["liveMcpTools"])
            self.assertEqual(682, s900["diagnosticsHubAudits"])

            code, pcch = req2("/v1/live/workloads/pod-container-count-histogram")
            self.assertEqual(200, code, pcch)
            self.assertTrue(pcch["available"])
            self.assertIn("byNamespace", pcch)

            code, pfpm = req2("/v1/live/security/pod-fsgroup-policy-matrix")
            self.assertEqual(200, code, pfpm)
            self.assertTrue(pfpm["available"])
            self.assertIn("fastMountPct", pfpm["summary"])

            code, plah = req2("/v1/live/storage/pvc-labels-and-annotations-hygiene")
            self.assertEqual(200, code, plah)
            self.assertTrue(plah["available"])
            self.assertIn("labeledPct", plah["summary"])

            code, hcla = req2("/v1/live/host/cpu-load-average-per-core")
            self.assertEqual(200, code, hcla)
            self.assertTrue(hcla["available"])
            self.assertIn("windows", hcla)

            code, dmsu = req2("/v1/live/workloads/deployment-max-surge-unavailable-audit")
            self.assertEqual(200, code, dmsu)
            self.assertTrue(dmsu["available"])
            self.assertIn("rollingPct", dmsu["summary"])

            code, prgf = req2("/v1/live/security/pod-runas-group-and-fsgroup-audit")
            self.assertEqual(200, code, prgf)
            self.assertTrue(prgf["available"])
            self.assertIn("byNamespace", prgf)

            code, sebr = req2("/v1/live/network/service-endpoints-balance-ratio")
            self.assertEqual(200, code, sebr)
            self.assertTrue(sebr["available"])
            self.assertIn("haBalancedPct", sebr["summary"])

            code, ptsj = req2("/v1/live/observability/prom-targets-scrape-series-per-job")
            self.assertEqual(200, code, ptsj)
            self.assertTrue(ptsj["available"])
            self.assertIn("jobs", ptsj)

            code, htel = req2("/v1/live/host/network-tcp-estab-and-listen-watch")
            self.assertEqual(200, code, htel)
            self.assertTrue(htel["available"])
            self.assertIn("metrics", htel)

            code, svct = req2("/v1/live/workloads/statefulset-volume-claim-templates")
            self.assertEqual(200, code, svct)
            self.assertTrue(svct["available"])
            self.assertIn("byNamespace", svct)

            code, ppvs = req2("/v1/live/security/pod-projected-volume-sources")
            self.assertEqual(200, code, ppvs)
            self.assertTrue(ppvs["available"])
            self.assertIn("boundSaTokenSources", ppvs["summary"])

            code, ihts = req2("/v1/live/network/ingress-host-tls-san-coverage")
            self.assertEqual(200, code, ihts)
            self.assertTrue(ihts["available"])
            self.assertIn("sanCoveragePct", ihts["summary"])

            code, pslh = req2("/v1/live/observability/prom-targets-scrape-sample-limit-headroom")
            self.assertEqual(200, code, pslh)
            self.assertTrue(pslh["available"])
            self.assertIn("jobs", pslh)

            code, hmsr = req2("/v1/live/host/memory-slab-reclaimable-ratio")
            self.assertEqual(200, code, hmsr)
            self.assertTrue(hmsr["available"])
            self.assertIn("segments", hmsr)

            code, dusa = req2("/v1/live/workloads/daemonset-update-strategy-audit")
            self.assertEqual(200, code, dusa)
            self.assertTrue(dusa["available"])
            self.assertIn("rollingPct", dusa["summary"])

            code, pvts = req2("/v1/live/security/pod-volume-types-security-audit")
            self.assertEqual(200, code, pvts)
            self.assertTrue(pvts["available"])
            self.assertIn("types", pvts)

            code, npsc = req2("/v1/live/network/networkpolicy-pod-selector-coverage")
            self.assertEqual(200, code, npsc)
            self.assertTrue(npsc["available"])
            self.assertIn("byNamespace", npsc)

            code, ptjh = req2("/v1/live/observability/prom-targets-by-scrape-job-health")
            self.assertEqual(200, code, ptjh)
            self.assertTrue(ptjh["available"])
            self.assertIn("jobs", ptjh)

            code, huir = req2("/v1/live/host/network-udp-and-icmp-rate")
            self.assertEqual(200, code, huir)
            self.assertTrue(huir["available"])
            self.assertIn("metrics", huir)

            code, cjsa = req2("/v1/live/workloads/cronjob-schedule-and-suspend-audit")
            self.assertEqual(200, code, cjsa)
            self.assertTrue(cjsa["available"])
            self.assertIn("byNamespace", cjsa)

            code, phns = req2("/v1/live/security/pod-host-ipc-pid-net-summary")
            self.assertEqual(200, code, phns)
            self.assertTrue(phns["available"])
            self.assertIn("zeroAppHostNs", phns["summary"])

            code, putw = req2("/v1/live/storage/pvc-unbound-and-terminating-watch")
            self.assertEqual(200, code, putw)
            self.assertTrue(putw["available"])
            self.assertIn("allHealthy", putw["summary"])

            code, ptbm = req2("/v1/live/observability/prom-targets-scrape-body-and-meta")
            self.assertEqual(200, code, ptbm)
            self.assertTrue(ptbm["available"])
            self.assertIn("jobs", ptbm)

            code, hceb = req2("/v1/live/host/cpu-entropy-and-boot-uptime")
            self.assertEqual(200, code, hceb)
            self.assertTrue(hceb["available"])
            self.assertIn("metrics", hceb)

            code, pips = req2("/v1/live/workloads/pod-image-pull-secrets-coverage")
            self.assertEqual(200, code, pips)
            self.assertTrue(pips["available"])
            self.assertIn("byNamespace", pips)

            code, prcm = req2("/v1/live/security/pod-readonly-configmap-mounts")
            self.assertEqual(200, code, prcm)
            self.assertTrue(prcm["available"])
            self.assertIn("readOnlyPct", prcm["summary"])

            code, sitp = req2("/v1/live/network/service-internal-traffic-policy")
            self.assertEqual(200, code, sitp)
            self.assertTrue(sitp["available"])
            self.assertIn("byNamespace", sitp)

            code, pref = req2("/v1/live/observability/prom-rule-eval-failures-watch")
            self.assertEqual(200, code, pref)
            self.assertTrue(pref["available"])
            self.assertIn("groups", pref)

            code, hmhv = req2("/v1/live/host/memory-hugepages-and-vmalloc-watch")
            self.assertEqual(200, code, hmhv)
            self.assertTrue(hmhv["available"])
            self.assertIn("segments", hmhv)

            code, sl800 = req2("/v1/live/platform/seal-loop-800")
            self.assertEqual(200, code, sl800)
            self.assertTrue(sl800["available"])
            self.assertGreaterEqual(sl800["openapiPaths"], 1025)
            self.assertEqual(835, sl800["liveMcpTools"])
            self.assertEqual(682, sl800["diagnosticsHubAudits"])

            code, prct = req2("/v1/live/workloads/pod-restart-count-top")
            self.assertEqual(200, code, prct)
            self.assertTrue(prct["available"])
            self.assertIn("containers", prct)

            code, phne = req2("/v1/live/security/pod-host-pid-ipc-net-exemptions")
            self.assertEqual(200, code, phne)
            self.assertTrue(phne["available"])
            self.assertIn("zeroAppViolations", phne["summary"])

            code, lvap = req2("/v1/live/storage/longhorn-volume-actual-vs-provisioned")
            self.assertEqual(200, code, lvap)
            self.assertTrue(lvap["available"])
            self.assertIn("volumes", lvap)

            code, hdqm = req2("/v1/live/host/disk-queue-depth-and-merged-io")
            self.assertEqual(200, code, hdqm)
            self.assertTrue(hdqm["available"])
            self.assertIn("devices", hdqm)

            code, pppa = req2("/v1/live/workloads/pod-priority-and-preemption-audit")
            self.assertEqual(200, code, pppa)
            self.assertTrue(pppa["available"])
            self.assertIn("byNamespace", pppa)

            code, psaa = req2("/v1/live/security/pod-sysctls-allowlist-audit")
            self.assertEqual(200, code, psaa)
            self.assertTrue(psaa["available"])
            self.assertIn("zeroUnsafeSysctls", psaa["summary"])

            code, idbw = req2("/v1/live/network/ingress-default-backend-watch")
            self.assertEqual(200, code, idbw)
            self.assertTrue(idbw["available"])
            self.assertIn("byNamespace", idbw)

            code, ptun = req2("/v1/live/observability/prom-targets-scrape-up-by-namespace")
            self.assertEqual(200, code, ptun)
            self.assertTrue(ptun["available"])
            self.assertIn("namespaces", ptun)

            code, hsps = req2("/v1/live/host/network-softnet-processed-and-squeezed")
            self.assertEqual(200, code, hsps)
            self.assertTrue(hsps["available"])
            self.assertIn("metrics", hsps)

            code, sm750 = req2("/v1/live/platform/seal-750-mcp")
            self.assertEqual(200, code, sm750)
            self.assertTrue(sm750["available"])
            self.assertGreaterEqual(sm750["openapiPaths"], 1025)
            self.assertEqual(835, sm750["liveMcpTools"])
            self.assertEqual(682, sm750["diagnosticsHubAudits"])

            code, ptgl = req2("/v1/live/workloads/pod-termination-grace-over-60s-list")
            self.assertEqual(200, code, ptgl)
            self.assertTrue(ptgl["available"])
            self.assertIn("pods", ptgl)

            code, psul = req2("/v1/live/security/pod-seccomp-unconfined-list")
            self.assertEqual(200, code, psul)
            self.assertTrue(psul["available"])
            self.assertIn("enforcedPct", psul["summary"])

            code, psct = req2("/v1/live/storage/pvc-storage-capacity-top")
            self.assertEqual(200, code, psct)
            self.assertTrue(psct["available"])
            self.assertIn("pvcs", psct)

            code, ptdl = req2("/v1/live/observability/prom-targets-scrape-up-by-job-down-list")
            self.assertEqual(200, code, ptdl)
            self.assertTrue(ptdl["available"])
            self.assertIn("downTargets", ptdl)

            code, pohw = req2("/v1/live/workloads/pod-oomkilled-history-watch")
            self.assertEqual(200, code, pohw)
            self.assertTrue(pohw["available"])
            self.assertIn("zeroOomHistory", pohw["summary"])

            code, pnem = req2("/v1/live/security/pod-nonroot-effective-matrix")
            self.assertEqual(200, code, pnem)
            self.assertTrue(pnem["available"])
            self.assertIn("effectiveNonRootPct", pnem["summary"])

            code, ssat = req2("/v1/live/network/service-session-affinity-timeout-audit")
            self.assertEqual(200, code, ssat)
            self.assertTrue(ssat["available"])
            self.assertIn("statelessPct", ssat["summary"])

            code, pwct = req2("/v1/live/observability/prom-tsdb-wal-corruptions-and-truncations")
            self.assertEqual(200, code, pwct)
            self.assertTrue(pwct["available"])
            self.assertIn("metrics", pwct)

            code, hcit = req2("/v1/live/host/cpu-irq-and-steal-top-cores")
            self.assertEqual(200, code, hcit)
            self.assertTrue(hcit["available"])
            self.assertIn("cores", hcit)

            code, s950 = req2("/v1/live/platform/seal-950")
            self.assertEqual(200, code, s950)
            self.assertTrue(s950["available"])
            self.assertEqual(64, len(s950["sha256"]))
            self.assertGreaterEqual(s950["openapiPaths"], 1025)
            self.assertEqual(835, s950["liveMcpTools"])

            code, ptlf = req2("/v1/live/workloads/pod-termination-log-fallback-list")
            self.assertEqual(200, code, ptlf)
            self.assertTrue(ptlf["available"])
            self.assertIn("fallbackCoveragePct", ptlf["summary"])

            code, psea = req2("/v1/live/security/pod-seccomp-explicit-audit")
            self.assertEqual(200, code, psea)
            self.assertTrue(psea["available"])
            self.assertIn("explicitSafePct", psea["summary"])

            code, pbvm = req2("/v1/live/storage/pvc-bound-volume-modes-summary")
            self.assertEqual(200, code, pbvm)
            self.assertTrue(pbvm["available"])
            self.assertIn("totalBoundGiB", pbvm["summary"])

            code, hctr = req2("/v1/live/host/network-conntrack-ratio-watch")
            self.assertEqual(200, code, hctr)
            self.assertTrue(hctr["available"])
            self.assertIn("metrics", hctr)

            code, pefw = req2("/v1/live/workloads/pod-evicted-and-failed-watch")
            self.assertEqual(200, code, pefw)
            self.assertTrue(pefw["available"])
            self.assertIn("totalFailedOrEvicted", pefw["summary"])

            code, pipb = req2("/v1/live/workloads/pod-image-pull-backoff-watch")
            self.assertEqual(200, code, pipb)
            self.assertTrue(pipb["available"])
            self.assertIn("totalWaitingErrors", pipb["summary"])

            code, npng = req2("/v1/live/network/networkpolicy-namespace-gaps-list")
            self.assertEqual(200, code, npng)
            self.assertTrue(npng["available"])
            self.assertIn("coveragePct", npng["summary"])

            code, pams = req2("/v1/live/observability/prom-alertmanager-silences-summary")
            self.assertEqual(200, code, pams)
            self.assertTrue(pams["available"])
            self.assertIn("states", pams)

            code, hctt = req2("/v1/live/host/cpu-thermal-and-throttle-watch")
            self.assertEqual(200, code, hctt)
            self.assertTrue(hctt["available"])
            self.assertIn("sensors", hctt)

            code, dprw = req2("/v1/live/workloads/deployment-paused-rollouts-watch")
            self.assertEqual(200, code, dprw)
            self.assertTrue(dprw["available"])
            self.assertIn("healthyPct", dprw["summary"])

            code, pcda = req2("/v1/live/security/pod-capabilities-drop-all-audit")
            self.assertEqual(200, code, pcda)
            self.assertTrue(pcda["available"])
            self.assertIn("dropAllPct", pcda["summary"])

            code, slbw = req2("/v1/live/network/service-loadbalancer-ingress-watch")
            self.assertEqual(200, code, slbw)
            self.assertTrue(slbw["available"])
            self.assertIn("pendingLoadBalancers", slbw["summary"])

            code, ptcs = req2("/v1/live/observability/prom-tsdb-compactions-summary")
            self.assertEqual(200, code, ptcs)
            self.assertTrue(ptcs["available"])
            self.assertIn("metrics", ptcs)

            code, hmpf = req2("/v1/live/host/memory-page-faults-rate-watch")
            self.assertEqual(200, code, hmpf)
            self.assertTrue(hmpf["available"])
            self.assertIn("metrics", hmpf)

            code, sopa = req2("/v1/live/workloads/statefulset-ordered-vs-parallel-audit")
            self.assertEqual(200, code, sopa)
            self.assertTrue(sopa["available"])
            self.assertIn("readyPct", sopa["summary"])

            code, pate = req2("/v1/live/security/pod-automount-token-explicit-audit")
            self.assertEqual(200, code, pate)
            self.assertTrue(pate["available"])
            self.assertIn("disabledPct", pate["summary"])

            code, itsp = req2("/v1/live/network/ingress-tls-secret-presence-audit")
            self.assertEqual(200, code, itsp)
            self.assertTrue(itsp["available"])
            self.assertIn("tlsCoveragePct", itsp["summary"])

            code, prgm = req2("/v1/live/observability/prom-rule-group-missed-iterations")
            self.assertEqual(200, code, prgm)
            self.assertTrue(prgm["available"])
            self.assertIn("ruleGroups", prgm)

            code, hmkp = req2("/v1/live/host/memory-kernel-pagetables-overhead")
            self.assertEqual(200, code, hmkp)
            self.assertTrue(hmkp["available"])
            self.assertIn("metrics", hmkp)

            code, cjcp = req2("/v1/live/workloads/cronjob-concurrency-policy-audit")
            self.assertEqual(200, code, cjcp)
            self.assertTrue(cjcp["available"])
            self.assertIn("safeConcurrencyPct", cjcp["summary"])

            code, prpc = req2("/v1/live/workloads/pod-readiness-probe-coverage-audit")
            self.assertEqual(200, code, prpc)
            self.assertTrue(prpc["available"])
            self.assertIn("readinessCoveragePct", prpc["summary"])

            code, pamb = req2("/v1/live/storage/pvc-access-modes-breakdown-audit")
            self.assertEqual(200, code, pamb)
            self.assertTrue(pamb["available"])
            self.assertIn("rwoCount", pamb["summary"])

            code, phhs = req2("/v1/live/observability/prom-http-requests-handler-summary")
            self.assertEqual(200, code, phhs)
            self.assertTrue(phhs["available"])
            self.assertIn("handlers", phhs)

            code, hpnt = req2("/v1/live/host/network-physical-nic-throughput")
            self.assertEqual(200, code, hpnt)
            self.assertTrue(hpnt["available"])
            self.assertIn("interfaces", hpnt)

            code, plpc = req2("/v1/live/workloads/pod-liveness-probe-coverage-audit")
            self.assertEqual(200, code, plpc)
            self.assertTrue(plpc["available"])
            self.assertIn("livenessCoveragePct", plpc["summary"])

            code, ppcw = req2("/v1/live/security/pod-privileged-containers-watch")
            self.assertEqual(200, code, ppcw)
            self.assertTrue(ppcw["available"])
            self.assertIn("privilegedAppViolations", ppcw["summary"])

            code, sepm = req2("/v1/live/network/service-endpoint-port-mismatch-watch")
            self.assertEqual(200, code, sepm)
            self.assertTrue(sepm["available"])
            self.assertIn("zeroReadyBlackholes", sepm["summary"])

            code, pthg = req2("/v1/live/observability/prom-tsdb-head-series-growth-watch")
            self.assertEqual(200, code, pthg)
            self.assertTrue(pthg["available"])
            self.assertIn("metrics", pthg)

            code, hcsr = req2("/v1/live/host/cpu-context-switch-rate-watch")
            self.assertEqual(200, code, hcsr)
            self.assertTrue(hcsr["available"])
            self.assertIn("metrics", hcsr)

            code, sl850 = req2("/v1/live/platform/seal-loop-850")
            self.assertEqual(200, code, sl850)
            self.assertTrue(sl850["available"])
            self.assertEqual(64, len(sl850["sha256"]))
            self.assertGreaterEqual(sl850["openapiPaths"], 1025)
            self.assertEqual(835, sl850["liveMcpTools"])
            self.assertEqual(682, sl850["diagnosticsHubAudits"])

            code, dstc = req2("/v1/live/workloads/daemonset-tolerations-coverage-audit")
            self.assertEqual(200, code, dstc)
            self.assertTrue(dstc["available"])
            self.assertIn("readyPct", dstc["summary"])

            code, phpm = req2("/v1/live/security/pod-hostpath-mount-paths-audit")
            self.assertEqual(200, code, phpm)
            self.assertTrue(phpm["available"])
            self.assertIn("workloadHostPaths", phpm["summary"])

            code, ppca = req2("/v1/live/storage/pvc-pending-claims-age-watch")
            self.assertEqual(200, code, ppca)
            self.assertTrue(ppca["available"])
            self.assertIn("allBound", ppca["summary"])

            code, htwo = req2("/v1/live/host/network-tcp-tw-and-orphan-watch")
            self.assertEqual(200, code, htwo)
            self.assertTrue(htwo["available"])
            self.assertIn("metrics", htwo)

            code, pspc = req2("/v1/live/workloads/pod-startup-probe-coverage-audit")
            self.assertEqual(200, code, pspc)
            self.assertTrue(pspc["available"])
            self.assertIn("startupCoveragePct", pspc["summary"])

            code, prre = req2("/v1/live/security/pod-readonly-rootfs-explicit-audit")
            self.assertEqual(200, code, prre)
            self.assertTrue(prre["available"])
            self.assertIn("readOnlyPct", prre["summary"])

            code, scna = req2("/v1/live/network/service-clusterip-none-audit")
            self.assertEqual(200, code, scna)
            self.assertTrue(scna["available"])
            self.assertIn("headlessServicesCount", scna["summary"])

            code, pant = req2("/v1/live/observability/prom-alertmanager-notifications-total")
            self.assertEqual(200, code, pant)
            self.assertTrue(pant["available"])
            self.assertIn("integrations", pant)

            code, hdtw = req2("/v1/live/host/disk-io-time-weighted-watch")
            self.assertEqual(200, code, hdtw)
            self.assertTrue(hdtw["available"])
            self.assertIn("devices", hdtw)

            code, sm800 = req2("/v1/live/platform/seal-800-mcp")
            self.assertEqual(200, code, sm800)
            self.assertTrue(sm800["available"])
            self.assertEqual(64, len(sm800["sha256"]))
            self.assertGreaterEqual(sm800["openapiPaths"], 1025)
            self.assertEqual(835, sm800["liveMcpTools"])
            self.assertEqual(682, sm800["diagnosticsHubAudits"])

            code, pces = req2("/v1/live/workloads/pod-container-envfrom-sources-audit")
            self.assertEqual(200, code, pces)
            self.assertTrue(pces["available"])
            self.assertIn("containersWithEnvFrom", pces["summary"])

            code, phne2 = req2("/v1/live/security/pod-hostnetwork-exemptions-list")
            self.assertEqual(200, code, phne2)
            self.assertTrue(phne2["available"])
            self.assertIn("workloadHostNetwork", phne2["summary"])

            code, prpd = req2("/v1/live/storage/pvc-reclaim-policy-distribution")
            self.assertEqual(200, code, prpd)
            self.assertTrue(prpd["available"])
            self.assertIn("retainPct", prpd["summary"])

            code, hcir = req2("/v1/live/host/cpu-iowait-ratio-watch")
            self.assertEqual(200, code, hcir)
            self.assertTrue(hcir["available"])
            self.assertIn("modes", hcir)

            code, dmrs = req2("/v1/live/workloads/deployment-min-ready-seconds-audit")
            self.assertEqual(200, code, dmrs)
            self.assertTrue(dmrs["available"])
            self.assertIn("soakCoveragePct", dmrs["summary"])

            code, psga = req2("/v1/live/security/pod-supplemental-groups-audit")
            self.assertEqual(200, code, psga)
            self.assertTrue(psga["available"])
            self.assertIn("withFsGroupCount", psga["summary"])

            code, iptd = req2("/v1/live/network/ingress-path-type-distribution")
            self.assertEqual(200, code, iptd)
            self.assertTrue(iptd["available"])
            self.assertIn("explicitPathTypePct", iptd["summary"])

            code, psdp = req2("/v1/live/observability/prom-scrape-duration-p95-watch")
            self.assertEqual(200, code, psdp)
            self.assertTrue(psdp["available"])
            self.assertIn("metrics", psdp)

            code, hmar = req2("/v1/live/host/memory-available-ratio-watch")
            self.assertEqual(200, code, hmar)
            self.assertTrue(hmar["available"])
            self.assertIn("metrics", hmar)

            code, s1000 = req2("/v1/live/platform/seal-1000")
            self.assertEqual(200, code, s1000)
            self.assertTrue(s1000["available"])
            self.assertEqual(64, len(s1000["sha256"]))
            self.assertGreaterEqual(s1000["openapiPaths"], 1025)
            self.assertEqual(835, s1000["liveMcpTools"])
            self.assertEqual(682, s1000["diagnosticsHubAudits"])

            code, pqcb = req2("/v1/live/workloads/pod-qos-class-breakdown-audit")
            self.assertEqual(200, code, pqcb)
            self.assertTrue(pqcb["available"])
            self.assertIn("oomProtectedPct", pqcb["summary"])

            code, pici = req2("/v1/live/workloads/pod-init-container-images-audit")
            self.assertEqual(200, code, pici)
            self.assertTrue(pici["available"])
            self.assertIn("limitsCoveragePct", pici["summary"])

            code, pmvu = req2("/v1/live/storage/pvc-mounted-vs-unmounted-audit")
            self.assertEqual(200, code, pmvu)
            self.assertTrue(pmvu["available"])
            self.assertIn("mountedPct", pmvu["summary"])

            code, pthc = req2("/v1/live/observability/prom-tsdb-head-chunks-ratio")
            self.assertEqual(200, code, pthc)
            self.assertTrue(pthc["available"])
            self.assertIn("metrics", pthc)

            code, pvsu = req2("/v1/live/workloads/pod-volume-subpath-usage-audit")
            self.assertEqual(200, code, pvsu)
            self.assertTrue(pvsu["available"])
            self.assertIn("subPathMountsTotal", pvsu["summary"])

            code, pidt = req2("/v1/live/security/pod-image-digest-vs-tag-audit")
            self.assertEqual(200, code, pidt)
            self.assertTrue(pidt["available"])
            self.assertIn("digestPinnedPct", pidt["summary"])

            code, nper = req2("/v1/live/network/networkpolicy-egress-rules-audit")
            self.assertEqual(200, code, nper)
            self.assertTrue(nper["available"])
            self.assertIn("egressAdoptionPct", nper["summary"])

            code, psdc = req2("/v1/live/observability/prom-sd-discovered-targets-by-config")
            self.assertEqual(200, code, psdc)
            self.assertTrue(psdc["available"])
            self.assertIn("configs", psdc)

            code, hfdh = req2("/v1/live/host/filefd-headroom-watch")
            self.assertEqual(200, code, hfdh)
            self.assertTrue(hfdh["available"])
            self.assertIn("metrics", hfdh)

            code, pclh = req2("/v1/live/workloads/pod-container-lifecycle-hooks-list")
            self.assertEqual(200, code, pclh)
            self.assertTrue(pclh["available"])
            self.assertIn("preStopCoveragePct", pclh["summary"])

            code, prnl = req2("/v1/live/security/pod-runas-nonroot-explicit-list")
            self.assertEqual(200, code, prnl)
            self.assertTrue(prnl["available"])
            self.assertIn("enforcedPct", prnl["summary"])

            code, psda = req2("/v1/live/storage/pvc-storageclass-default-audit")
            self.assertEqual(200, code, psda)
            self.assertTrue(psda["available"])
            self.assertIn("storageClassesTotal", psda["summary"])

            code, peqc = req2("/v1/live/observability/prom-engine-queries-concurrency")
            self.assertEqual(200, code, peqc)
            self.assertTrue(peqc["available"])
            self.assertIn("metrics", peqc)

            code, harn = req2("/v1/live/host/network-arp-and-neigh-watch")
            self.assertEqual(200, code, harn)
            self.assertTrue(harn["available"])
            self.assertIn("interfaces", harn)

            code, pevf = req2("/v1/live/workloads/pod-env-valuefrom-fieldref-audit")
            self.assertEqual(200, code, pevf)
            self.assertTrue(pevf["available"])
            self.assertIn("envVarsTotal", pevf["summary"])

            code, pape = req2("/v1/live/security/pod-allow-priv-escalation-list")
            self.assertEqual(200, code, pape)
            self.assertTrue(pape["available"])
            self.assertIn("hardenedPct", pape["summary"])

            code, sena = req2("/v1/live/network/service-external-name-audit")
            self.assertEqual(200, code, sena)
            self.assertTrue(sena["available"])
            self.assertIn("externalNameCount", sena["summary"])

            code, peql = req2("/v1/live/observability/prom-engine-query-log-status")
            self.assertEqual(200, code, peql)
            self.assertTrue(peql["available"])
            self.assertIn("slices", peql)

            code, hdrw = req2("/v1/live/host/disk-reads-writes-completed-watch")
            self.assertEqual(200, code, hdrw)
            self.assertTrue(hdrw["available"])
            self.assertIn("devices", hdrw)

            code, pcia = req2("/v1/live/workloads/pod-container-imagepull-always-list")
            self.assertEqual(200, code, pcia)
            self.assertTrue(pcia["available"])
            self.assertIn("cacheFriendlyPct", pcia["summary"])

            code, pedm = req2("/v1/live/security/pod-empty-dir-memory-medium-watch")
            self.assertEqual(200, code, pedm)
            self.assertTrue(pedm["available"])
            self.assertIn("allTmpfsBounded", pedm["summary"])

            code, idhw = req2("/v1/live/network/ingress-duplicate-hosts-watch")
            self.assertEqual(200, code, idhw)
            self.assertTrue(idhw["available"])
            self.assertIn("collisionsCount", idhw["summary"])

            code, ptbl = req2("/v1/live/observability/prom-tsdb-blocks-loaded-summary")
            self.assertEqual(200, code, ptbl)
            self.assertTrue(ptbl["available"])
            self.assertIn("metrics", ptbl)

            code, hlvc = req2("/v1/live/host/cpu-load-vs-cores-watch")
            self.assertEqual(200, code, hlvc)
            self.assertTrue(hlvc["available"])
            self.assertIn("metrics", hlvc)

            code, ptgz = req2("/v1/live/workloads/pod-termination-grace-zero-list")
            self.assertEqual(200, code, ptgz)
            self.assertTrue(ptgz["available"])
            self.assertIn("shortGraceUnder10s", ptgz["summary"])

            code, prge = req2("/v1/live/security/pod-runas-group-explicit-list")
            self.assertEqual(200, code, prge)
            self.assertTrue(prge["available"])
            self.assertIn("explicitNonRootGidPct", prge["summary"])

            code, pbws = req2("/v1/live/storage/pvc-bound-without-storageclass-watch")
            self.assertEqual(200, code, pbws)
            self.assertTrue(pbws["available"])
            self.assertIn("explicitClassPct", pbws["summary"])

            code, ptst = req2("/v1/live/observability/prom-tsdb-symbol-table-watch")
            self.assertEqual(200, code, ptst)
            self.assertTrue(ptst["available"])
            self.assertIn("metrics", ptst)

            code, hier = req2("/v1/live/host/network-icmp-errors-rate-watch")
            self.assertEqual(200, code, hier)
            self.assertTrue(hier["available"])
            self.assertIn("metrics", hier)
        finally:
            srv2.shutdown()
            srv2.server_close()
            prom_srv.shutdown()
            prom_srv.server_close()

    def test_audit_routing_posture_accepts_external_name_and_flags_empty_clusterip(self):
        client = live_k8s_ops.LiveK8sClient(api_base="https://127.0.0.1:6443", token="tok")
        client.list_ingresses_and_certs = lambda: {
            "available": True,
            "ingresses": [
                {
                    "namespace": "infra",
                    "name": "longhorn-ingress",
                    "ingressClass": "traefik",
                    "tlsSecrets": ["origin-tls"],
                    "routes": [
                        {"host": "longhorn.example.eu", "path": "/", "service": "longhorn-frontend", "tls": True},
                        {"host": "dead.example.eu", "path": "/", "service": "dead-svc", "tls": True},
                    ],
                }
            ],
        }
        client.list_services = lambda: {
            "available": True,
            "services": [
                {"namespace": "infra", "name": "longhorn-frontend", "type": "ExternalName", "externalName": "longhorn.internal", "readyEndpoints": 0, "healthy": True},
                {"namespace": "infra", "name": "dead-svc", "type": "ClusterIP", "externalName": "", "readyEndpoints": 0, "healthy": False},
            ],
        }
        res = client.audit_routing_posture()
        self.assertTrue(res["available"])
        by_host = {r["host"]: r for r in res["routes"]}
        self.assertEqual("healthy", by_host["longhorn.example.eu"]["status"])
        self.assertEqual([], by_host["longhorn.example.eu"]["issues"])
        self.assertEqual("critical", by_host["dead.example.eu"]["status"])
        self.assertIn("zero-endpoints", by_host["dead.example.eu"]["issues"])
        self.assertEqual(1, res["summary"]["healthyRoutes"])
        self.assertEqual(1, res["summary"]["zeroEndpointRoutes"])

    def test_security_guards_on_apply_overwrite_ssrf_css_and_support_rbac(self):
        # 1. Refuses overwriting existing non-console-managed resource on 409 Conflict
        def tx_409_foreign(method, path, body, ctype):
            if method == "POST" and path == "/apis/batch/v1/namespaces/apps-int/cronjobs":
                return 409, json.dumps({"message": "already exists"})
            if method == "GET" and path == "/apis/batch/v1/namespaces/apps-int/cronjobs/argocd-job":
                return 200, json.dumps({"metadata": {"name": "argocd-job", "labels": {"app.kubernetes.io/managed-by": "argocd"}}})
            return 500, json.dumps({"message": f"unexpected {method} {path}"})

        k8s_foreign = live_k8s_ops.LiveK8sClient(transport=tx_409_foreign)
        valid_cj = {
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "argocd-job"},
            "spec": {"jobTemplate": {"spec": {"template": {"spec": {"hostUsers": False, "securityContext": {"runAsNonRoot": True}}}}}},
        }
        with self.assertRaises(live_k8s_ops.LiveK8sError) as ctx:
            k8s_foreign.apply_namespaced_resource("cronjob", "apps-int", valid_cj)
        self.assertEqual(ctx.exception.status_code, 403)

        # 2. Refuses hostNetwork / privileged CronJob
        priv_cj = {
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "priv-job"},
            "spec": {
                "jobTemplate": {
                    "spec": {
                        "template": {
                            "spec": {
                                "hostUsers": False,
                                "hostNetwork": True,
                                "securityContext": {"runAsNonRoot": True},
                            }
                        }
                    }
                }
            },
        }
        with self.assertRaises(live_k8s_ops.LiveK8sError) as ctx2:
            k8s_foreign.apply_namespaced_resource("cronjob", "apps-int", priv_cj)
        self.assertEqual(ctx2.exception.status_code, 400)

        # 3. Refuses SSRF / internal cluster log-drain endpoint_url
        for bad_ep in (
            "https://127.0.0.1/logs",
            "https://169.254.169.254/latest/meta-data",
            "https://vault.infra.svc.cluster.local:8200/v1/sys",
            "tls://10.43.0.1:6514",
        ):
            with self.assertRaises(live_k8s_ops.LiveK8sError, msg=bad_ep):
                k8s_foreign.apply_namespaced_resource(
                    "log-drain",
                    "apps-int",
                    {"metadata": {"name": "ssrf"}, "spec": {"endpoint_url": bad_ep}},
                )

        # 4. Refuses obfuscated CSS injection in Keycloak partner theme
        for bad_css in (
            "body { background: url (https://evil.example/x.png); }",
            "body { width: expression(alert(1)); }",
            "</STYLE><script>alert(1)</script>",
            "body { background: data:text/html;base64,abc; }",
        ):
            with self.assertRaises(live_k8s_ops.LiveK8sError, msg=bad_css):
                k8s_foreign.update_keycloak_partner_theme_css(bad_css)

        # 5. Refuses system:* or non-email RBAC User subjects in support-access bindings
        for bad_subj in ("system:anonymous", "system:authenticated", "system:masters", "not-an-email", ""):
            with self.assertRaises(live_k8s_ops.LiveK8sError, msg=bad_subj):
                k8s_foreign.create_support_access_rolebinding(
                    "grant-1", "apps-int", bad_subj, expires_at="2026-12-20T00:00:00Z"
                )

        # 6. Refuses embedded PEM private keys and provider/platform tokens inside ConfigMap values
        pem_snippet = "key: -----BEGIN EC " + "PRIVATE KEY-----\nMIGH..."
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.patch_app_configmap("apps-int", "demo-cfg", {"APP_CONFIG": pem_snippet}, actor="alice@example.eu")
        for tok in (
            "cfut_" + "A" * 24,
            "glrt-" + "B" * 20,
            "tskey-auth-" + "C" * 20,
            "swirl_ak_" + "D" * 16,
            "hvb." + "E" * 16,
        ):
            with self.assertRaises(live_k8s_ops.LiveK8sError, msg=tok):
                k8s_foreign.patch_app_configmap("apps-int", "demo-cfg", {"APP_CONFIG": f"val={tok}"}, actor="alice@example.eu")

        # 7. Refuses non-HTTP(S) api_base, boolean integer params, weak digest pins, credentialed log-drain URLs, and CRLF WS subprotocols
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            live_k8s_ops.LiveK8sClient(api_base="file:///etc/passwd", token="tok")
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.scale_deployment("apps-int", "demo-api", False)
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.rollback_nonprod_deployment("apps-int", "demo-api", True, actor="alice")
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.apply_office_hours_schedule(
                "apps-int", "demo-api", start_hour=8, end_hour=19, wake_replicas=True
            )
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.apply_office_hours_schedule(
                "apps-int", "demo-api", start_hour=8, end_hour=19, runtime_image="python:3.14@sha256:not64hex"
            )
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.create_ephemeral_preview_namespace("demo", True)
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.apply_namespaced_resource(
                "log-drain",
                "apps-int",
                {"metadata": {"name": "creds"}, "spec": {"endpoint_url": "https://user:pass@logs.example.eu/ingest"}},
            )
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.open_websocket_subresource(
                "/apis/subresources.kubevirt.io/v1/namespaces/tenant-acme-web/virtualmachineinstances/vm-1/console",
                subprotocols=("plain.kubevirt.io\r\nX-Injected: 1",),
            )

        # 7. PSS Restricted CronJob guards: omitted allowPrivilegeEscalation, hostPath, runAsUser=0
        omitted_ape_cj = {
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "omit-ape"},
            "spec": {"jobTemplate": {"spec": {"template": {"spec": {
                "hostUsers": False,
                "securityContext": {"runAsNonRoot": True},
                "containers": [{"name": "c", "image": "alpine@sha256:" + "0" * 64}],
            }}}}},
        }
        with self.assertRaises(live_k8s_ops.LiveK8sError) as ctx_ape:
            k8s_foreign.apply_namespaced_resource("cronjob", "apps-int", omitted_ape_cj)
        self.assertEqual(ctx_ape.exception.status_code, 400)

        hostpath_cj = {
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "hp-job"},
            "spec": {"jobTemplate": {"spec": {"template": {"spec": {
                "hostUsers": False,
                "securityContext": {"runAsNonRoot": True},
                "volumes": [{"name": "v", "hostPath": {"path": "/etc"}}],
                "containers": [{"name": "c", "securityContext": {"allowPrivilegeEscalation": False}}],
            }}}}},
        }
        with self.assertRaises(live_k8s_ops.LiveK8sError) as ctx_hp:
            k8s_foreign.apply_namespaced_resource("cronjob", "apps-int", hostpath_cj)
        self.assertEqual(ctx_hp.exception.status_code, 400)

        root_uid_cj = {
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "root-job"},
            "spec": {"jobTemplate": {"spec": {"template": {"spec": {
                "hostUsers": False,
                "securityContext": {"runAsNonRoot": True, "runAsUser": 0},
            }}}}},
        }
        with self.assertRaises(live_k8s_ops.LiveK8sError) as ctx_uid:
            k8s_foreign.apply_namespaced_resource("cronjob", "apps-int", root_uid_cj)
        self.assertEqual(ctx_uid.exception.status_code, 400)

        # 8. Strict bool / iterable / exec argument & timeout guards
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.sync_argocd_application("swirl-cloud", actor="admin", trigger_sync="false")  # type: ignore[arg-type]
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.apply_office_hours_schedule("apps-int", "demo", start_hour=8, end_hour=19, weekdays="01234")  # type: ignore[arg-type]
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.get_pod_logs("apps-int", "demo-1", previous="false")  # type: ignore[arg-type]
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.get_pod_logs("apps-int", "demo-1", tail_lines=True)  # type: ignore[arg-type]
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.exec_in_pod("apps-int", "demo-1", ["ls", 123])  # type: ignore[list-item]
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.exec_in_pod("apps-int", "demo-1", ["echo", "a\x00b"])
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s_foreign.exec_in_pod("apps-int", "demo-1", ["ls"], timeout=float("nan"))

        # 9. Non-dict manifest, dangerous CronJob capability, and YAML-embedded log-drain SSRF refused
        with self.assertRaises(live_k8s_ops.LiveK8sError) as ctx_nd:
            k8s_foreign.apply_namespaced_resource("middleware", "apps-int", ["not-a-dict"])  # type: ignore[arg-type]
        self.assertEqual(ctx_nd.exception.status_code, 400)

        cap_cj = {
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "cap-job"},
            "spec": {"jobTemplate": {"spec": {"template": {"spec": {
                "hostUsers": False,
                "securityContext": {"runAsNonRoot": True},
                "containers": [{
                    "name": "c",
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "capabilities": {"add": ["SYS_ADMIN"]},
                    },
                }],
            }}}}},
        }
        with self.assertRaises(live_k8s_ops.LiveK8sError) as ctx_cap:
            k8s_foreign.apply_namespaced_resource("cronjob", "apps-int", cap_cj)
        self.assertEqual(ctx_cap.exception.status_code, 400)

        yaml_ssrf_drain = {
            "metadata": {"name": "drain-smuggle"},
            "yaml": "endpoint: https://169.254.169.254/latest/meta-data\n",
        }
        with self.assertRaises(live_k8s_ops.LiveK8sError) as ctx_ssrf:
            k8s_foreign.apply_namespaced_resource("log-drain", "apps-int", yaml_ssrf_drain)
        self.assertEqual(ctx_ssrf.exception.status_code, 400)

    def test_offline_client_returns_unavailable_for_all_zero_arg_audits(self) -> None:
        import inspect

        offline = live_k8s_ops.LiveK8sClient(api_base="", token="")
        self.assertFalse(offline.available)
        checked = 0
        for name in sorted(dir(offline)):
            if not name.startswith("audit_"):
                continue
            fn = getattr(offline, name)
            if not callable(fn):
                continue
            sig = inspect.signature(fn)
            if all(p.default is not inspect.Parameter.empty for p in sig.parameters.values()):
                res = fn()
                self.assertIsInstance(res, dict, f"{name}() did not return dict when offline")
                self.assertFalse(res.get("available"), f"{name}() returned available=True when offline")
                checked += 1
        self.assertGreaterEqual(checked, 350)


if __name__ == "__main__":
    unittest.main()
