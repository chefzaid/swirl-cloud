#!/usr/bin/env python3
"""PVC, Longhorn volume, snapshot, backup, and storage audits."""

from __future__ import annotations
import datetime as dt
import json
import os
import re
from typing import Any
from live_k8s.common import LiveK8sError, MUTABLE_WORKLOAD_NAMESPACES, PINNED_IMAGE_RE, READABLE_NAMESPACES, SNAPSHOTTABLE_NAMESPACES, _strict_int, _utc_now_iso, _valid_name


class StorageMixin:
    """PVC, Longhorn volume, snapshot, backup, and storage audits."""

    def list_longhorn_volumes_health(self) -> dict[str, Any]:
        """Inspect live Longhorn v1beta2 Volume robustness (healthy/degraded/faulted), attachment state, replicas, and actual vs nominal GiB."""
        if not self.available:
            return {"available": False, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        vols = []
        healthy = degraded = faulted = attached = detached = 0
        act_bytes_tot = nom_bytes_tot = 0
        for item in (raw.get("items") or []):
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            st = item.get("status") or {}
            ks = st.get("kubernetesStatus") or {}
            v_ns = str(ks.get("namespace") or "")
            v_pvc = str(ks.get("pvcName") or "")
            pvc_ref = f"{v_ns}/{v_pvc}" if (v_ns and v_pvc) else ""
            state = str(st.get("state") or "unknown").lower()
            rob = str(st.get("robustness") or "unknown").lower()
            if rob == "healthy":
                healthy += 1
            elif rob == "degraded":
                degraded += 1
            elif rob == "faulted":
                faulted += 1
            if state == "attached":
                attached += 1
            elif state == "detached":
                detached += 1
            act_b = int(st.get("actualSize") or 0)
            nom_b = int(spec.get("size") or 0)
            act_bytes_tot += act_b
            nom_bytes_tot += nom_b
            vols.append({
                "name": str(meta.get("name") or ""),
                "pvcRef": pvc_ref,
                "namespace": v_ns,
                "pvcName": v_pvc,
                "state": state,
                "robustness": rob,
                "replicas": int(spec.get("numberOfReplicas") or 0),
                "actualGiB": round(act_b / (1024 ** 3), 2),
                "nominalGiB": round(nom_b / (1024 ** 3), 2),
                "lastBackupAt": str(st.get("lastBackupAt") or ""),
            })
        rob_rank = {"faulted": 0, "degraded": 1, "unknown": 2, "healthy": 3}
        vols.sort(key=lambda x: (rob_rank.get(x["robustness"], 9), -x["actualGiB"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "total": len(vols),
                "healthy": healthy,
                "degraded": degraded,
                "faulted": faulted,
                "attached": attached,
                "detached": detached,
                "totalActualGiB": round(act_bytes_tot / (1024 ** 3), 2),
                "totalNominalGiB": round(nom_bytes_tot / (1024 ** 3), 2),
            },
            "volumes": vols,
        }

    def list_backups_and_snapshots(self) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "volumes": [], "snapshots": [], "pvcs": []}
        volumes = []
        try:
            bv_raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backupvolumes")
            for bv in bv_raw.get("items") or []:
                meta = bv.get("metadata") or {}
                st = bv.get("status") or {}
                k8s_lbl = ""
                try:
                    ks = json.loads((st.get("labels") or {}).get("KubernetesStatus") or "{}")
                    if ks.get("namespace") and ks.get("pvcName"):
                        k8s_lbl = f"{ks['namespace']}/{ks['pvcName']}"
                except Exception:
                    k8s_lbl = ""
                volumes.append({
                    "name": meta.get("name"),
                    "pvcRef": k8s_lbl,
                    "lastBackupName": st.get("lastBackupName", ""),
                    "lastBackupAt": st.get("lastBackupAt", ""),
                    "sizeBytes": int(st.get("dataStored") or st.get("size") or 0),
                    "lastSyncedAt": st.get("lastSyncedAt", ""),
                })
        except LiveK8sError:
            volumes = []

        snapshots = []
        try:
            vs_raw = self._request("GET", "/apis/snapshot.storage.k8s.io/v1/volumesnapshots")
            for vs in vs_raw.get("items") or []:
                meta = vs.get("metadata") or {}
                ns = meta.get("namespace", "")
                if ns not in SNAPSHOTTABLE_NAMESPACES:
                    continue
                spec = vs.get("spec") or {}
                st = vs.get("status") or {}
                snapshots.append({
                    "namespace": ns,
                    "name": meta.get("name"),
                    "sourcePvc": (spec.get("source") or {}).get("persistentVolumeClaimName", ""),
                    "snapshotClass": spec.get("volumeSnapshotClassName", ""),
                    "readyToUse": bool(st.get("readyToUse")),
                    "restoreSize": st.get("restoreSize", ""),
                    "creationTime": st.get("creationTime") or meta.get("creationTimestamp", ""),
                })
        except LiveK8sError:
            snapshots = []

        pvcs = []
        try:
            pvc_raw = self._request("GET", "/api/v1/persistentvolumeclaims")
            for p in pvc_raw.get("items") or []:
                meta = p.get("metadata") or {}
                ns = meta.get("namespace", "")
                if ns not in SNAPSHOTTABLE_NAMESPACES:
                    continue
                spec = p.get("spec") or {}
                st = p.get("status") or {}
                pvcs.append({
                    "namespace": ns,
                    "name": meta.get("name"),
                    "volumeName": spec.get("volumeName", ""),
                    "storageClass": spec.get("storageClassName", ""),
                    "capacity": (st.get("capacity") or {}).get("storage", ""),
                    "phase": st.get("phase", ""),
                    "canRestoreSandbox": ns in MUTABLE_WORKLOAD_NAMESPACES and bool(spec.get("volumeName")),
                    "isRestoreSandbox": (meta.get("labels") or {}).get("swirl-cloud.io/restore-sandbox") == "true",
                })
        except LiveK8sError:
            pvcs = []

        volumes.sort(key=lambda x: x["name"])
        snapshots.sort(key=lambda x: (x["namespace"], x["name"]))
        pvcs.sort(key=lambda x: (x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "backupVolumes": volumes,
            "snapshots": snapshots,
            "pvcs": pvcs,
        }

    def create_volume_snapshot(
        self,
        namespace: str,
        pvc_name: str,
        *,
        snapshot_name: str | None = None,
        snapshot_class: str = "longhorn-snapshot",
        actor: str = "admin",
    ) -> dict[str, Any]:
        ns = _valid_name(namespace, "namespace")
        pvc = _valid_name(pvc_name, "pvc")
        if ns not in SNAPSHOTTABLE_NAMESPACES:
            raise LiveK8sError(f"Snapshots not allowed in namespace {ns!r}", status_code=403)
        if snapshot_class not in ("longhorn-snapshot", "longhorn-backup"):
            raise LiveK8sError(f"Unsupported snapshot_class {snapshot_class!r}", status_code=400)
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        sname = _valid_name(snapshot_name or f"{pvc[:40]}-{stamp}", "snapshot_name")
        body = {
            "apiVersion": "snapshot.storage.k8s.io/v1",
            "kind": "VolumeSnapshot",
            "metadata": {
                "name": sname,
                "namespace": ns,
                "labels": {
                    "swirl-cloud.io/managed-by": "cloud-control-plane",
                },
                "annotations": {
                    "swirl-cloud.io/created-by": re.sub(r"[^a-zA-Z0-9_.@-]", "_", actor)[:63],
                },
            },
            "spec": {
                "volumeSnapshotClassName": snapshot_class,
                "source": {"persistentVolumeClaimName": pvc},
            },
        }
        res = self._request("POST", f"/apis/snapshot.storage.k8s.io/v1/namespaces/{ns}/volumesnapshots", body)
        return {
            "namespace": ns,
            "name": (res.get("metadata") or {}).get("name", sname),
            "sourcePvc": pvc,
            "snapshotClass": snapshot_class,
            "createdAt": _utc_now_iso(),
        }

    def list_backup_history(self, volume_name: str) -> dict[str, Any]:
        """Return completed off-site Longhorn backups for a Longhorn volume, newest first."""
        vol = _valid_name(volume_name, "volume")
        raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backups")
        items = []
        for b in raw.get("items") or []:
            st = b.get("status") or {}
            if st.get("volumeName") != vol or st.get("state") != "Completed":
                continue
            items.append({
                "name": (b.get("metadata") or {}).get("name", ""),
                "volumeName": vol,
                "createdAt": st.get("backupCreatedAt", ""),
                "sizeBytes": int(st.get("size") or 0),
                "compressionMethod": st.get("compressionMethod", ""),
            })
        items.sort(key=lambda x: x["createdAt"], reverse=True)
        return {"available": True, "volumeName": vol, "backups": items[:20]}

    def restore_backup_to_sandbox_pvc(
        self,
        namespace: str,
        pvc_name: str,
        backup_name: str,
        *,
        actor: str = "admin",
    ) -> dict[str, Any]:
        """Restore a completed Longhorn backup into a new sandbox PVC beside the live PVC (never touches live data)."""
        ns = _valid_name(namespace, "namespace")
        pvc = _valid_name(pvc_name, "pvc")
        bname = _valid_name(backup_name, "backup_name")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(
                f"Sandboxed backup restore via Console is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns!r}",
                status_code=403,
            )
        src_pvc = self._request("GET", f"/api/v1/namespaces/{ns}/persistentvolumeclaims/{pvc}")
        vol = ((src_pvc.get("spec") or {}).get("volumeName") or "").strip()
        if not vol:
            raise LiveK8sError(f"PVC {ns}/{pvc} is not bound to a volume", status_code=400)
        storage_size = ((src_pvc.get("status") or {}).get("capacity") or {}).get("storage") or "5Gi"
        storage_class = (src_pvc.get("spec") or {}).get("storageClassName") or "longhorn"
        access_modes = (src_pvc.get("spec") or {}).get("accessModes") or ["ReadWriteOnce"]

        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        restored = _valid_name(f"{pvc[:36]}-restored-{stamp}", "restored_pvc")
        vsc_name = _valid_name(f"restore-{ns}-{restored}"[:63].rstrip("-"), "snapshot_content")

        # 1. Retain-policy VolumeSnapshotContent pointing to bak://<vol>/<backup>
        vsc = {
            "apiVersion": "snapshot.storage.k8s.io/v1",
            "kind": "VolumeSnapshotContent",
            "metadata": {
                "name": vsc_name,
                "labels": {
                    "swirl-cloud.io/managed-by": "cloud-control-plane",
                    "swirl-cloud.io/restore-sandbox": "true",
                },
            },
            "spec": {
                "deletionPolicy": "Retain",
                "driver": "driver.longhorn.io",
                "source": {"snapshotHandle": f"bak://{vol}/{bname}"},
                "volumeSnapshotRef": {"name": restored, "namespace": ns},
            },
        }
        self._request("POST", "/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents", vsc)

        # 2. VolumeSnapshot referencing the VolumeSnapshotContent
        vs = {
            "apiVersion": "snapshot.storage.k8s.io/v1",
            "kind": "VolumeSnapshot",
            "metadata": {
                "name": restored,
                "namespace": ns,
                "labels": {
                    "swirl-cloud.io/managed-by": "cloud-control-plane",
                    "swirl-cloud.io/restore-sandbox": "true",
                },
            },
            "spec": {"source": {"volumeSnapshotContentName": vsc_name}},
        }
        self._request("POST", f"/apis/snapshot.storage.k8s.io/v1/namespaces/{ns}/volumesnapshots", vs)

        # 3. Sandbox PersistentVolumeClaim provisioned beside the live PVC
        new_pvc = {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {
                "name": restored,
                "namespace": ns,
                "labels": {
                    "swirl-cloud.io/managed-by": "cloud-control-plane",
                    "swirl-cloud.io/restore-sandbox": "true",
                },
                "annotations": {
                    "swirl-cloud.io/restored-from-pvc": pvc,
                    "swirl-cloud.io/restored-from-backup": bname,
                    "swirl-cloud.io/restored-by": re.sub(r"[^a-zA-Z0-9_.@-]", "_", actor)[:63],
                },
            },
            "spec": {
                "storageClassName": storage_class,
                "accessModes": access_modes,
                "resources": {"requests": {"storage": storage_size}},
                "dataSource": {
                    "apiGroup": "snapshot.storage.k8s.io",
                    "kind": "VolumeSnapshot",
                    "name": restored,
                },
            },
        }
        self._request("POST", f"/api/v1/namespaces/{ns}/persistentvolumeclaims", new_pvc)
        return {
            "namespace": ns,
            "sourcePvc": pvc,
            "volumeName": vol,
            "backupName": bname,
            "restoredPvc": restored,
            "storageSize": storage_size,
            "snapshotContent": vsc_name,
            "requestedAt": _utc_now_iso(),
        }

    def delete_sandbox_pvc(self, namespace: str, pvc_name: str) -> dict[str, Any]:
        """Delete a Console-created restore sandbox PVC (strictly refuses live PVCs)."""
        ns = _valid_name(namespace, "namespace")
        pvc = _valid_name(pvc_name, "pvc")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(f"Sandbox PVC delete denied in namespace {ns!r}", status_code=403)
        existing = self._request("GET", f"/api/v1/namespaces/{ns}/persistentvolumeclaims/{pvc}")
        labels = (existing.get("metadata") or {}).get("labels") or {}
        if labels.get("swirl-cloud.io/restore-sandbox") != "true":
            raise LiveK8sError(
                f"Refusing to delete live PVC {ns}/{pvc}: missing label swirl-cloud.io/restore-sandbox=true",
                status_code=403,
            )
        self._request("DELETE", f"/api/v1/namespaces/{ns}/persistentvolumeclaims/{pvc}")
        return {"deleted": True, "namespace": ns, "pvc": pvc}

    def list_database_restore_jobs(self) -> dict[str, Any]:
        """List Console-managed PostgreSQL/MongoDB sandboxed restore verification Jobs."""
        if not self.available:
            return {"available": False, "jobs": []}
        raw = self._request(
            "GET",
            "/apis/batch/v1/namespaces/infra/jobs?labelSelector=swirl-cloud.io%2Fdb-restore-job%3Dtrue",
        )
        pods_by_job: dict[str, str] = {}
        try:
            pods = self._request(
                "GET",
                "/api/v1/namespaces/infra/pods?labelSelector=swirl-cloud.io%2Fdb-restore-job%3Dtrue",
            )
            for p in pods.get("items") or []:
                pm = p.get("metadata") or {}
                jn = (pm.get("labels") or {}).get("job-name", "")
                if jn:
                    pods_by_job[jn] = pm.get("name", "")
        except LiveK8sError:
            pass
        jobs: list[dict[str, Any]] = []
        for j in raw.get("items") or []:
            meta = j.get("metadata") or {}
            labels = meta.get("labels") or {}
            st = j.get("status") or {}
            name = meta.get("name", "")
            status_str = "running"
            if int(st.get("succeeded") or 0) > 0:
                status_str = "succeeded"
            elif int(st.get("failed") or 0) > 0:
                status_str = "failed"
            start_s = st.get("startTime", "")
            comp_s = st.get("completionTime", "")
            dur = None
            if start_s and comp_s:
                try:
                    t0 = dt.datetime.fromisoformat(start_s.replace("Z", "+00:00"))
                    t1 = dt.datetime.fromisoformat(comp_s.replace("Z", "+00:00"))
                    dur = max(0, int((t1 - t0).total_seconds()))
                except ValueError:
                    dur = None
            jobs.append({
                "name": name,
                "engine": labels.get("swirl-cloud.io/db-engine", ""),
                "database": labels.get("swirl-cloud.io/db-target", ""),
                "sandboxDatabase": labels.get("swirl-cloud.io/db-sandbox", ""),
                "mode": labels.get("swirl-cloud.io/db-restore-mode", "verify"),
                "status": status_str,
                "startTime": start_s,
                "completionTime": comp_s,
                "durationSeconds": dur,
                "podName": pods_by_job.get(name, ""),
                "createdAt": meta.get("creationTimestamp", ""),
            })
        jobs.sort(key=lambda x: x.get("createdAt") or "", reverse=True)
        return {"available": True, "jobs": jobs}

    def create_database_restore_job(
        self,
        engine: str,
        database: str,
        *,
        mode: str = "verify",
        actor: str = "admin",
    ) -> dict[str, Any]:
        """Launch a PSS-restricted PostgreSQL or MongoDB sandboxed restore verification/clone Job."""
        eng = (engine or "").strip().lower()
        if eng not in ("postgresql", "mongodb"):
            raise LiveK8sError("engine must be 'postgresql' or 'mongodb'", status_code=400)
        db = (database or "").strip()
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", db):
            raise LiveK8sError(
                f"Invalid database name {db!r}: must match ^[a-z][a-z0-9_]{{0,31}}$",
                status_code=400,
            )
        if db in ("postgres", "template0", "template1", "admin", "local", "config"):
            raise LiveK8sError(f"System database {db!r} cannot be targeted by sandbox restore jobs", status_code=400)
        m = (mode or "verify").strip().lower()
        if m not in ("verify", "clone"):
            raise LiveK8sError("mode must be 'verify' (restore, compare & drop) or 'clone' (restore beside live)", status_code=400)

        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dt%H%M%S")
        suffix = "verify" if m == "verify" else "sandbox"
        sandbox_db = f"{db}_{suffix}_{stamp}"[:60]
        db_slug = re.sub(r"[^a-z0-9]+", "-", db).strip("-")[:20] or "db"
        job_name = f"swirl-dbrestore-{eng[:2]}-{db_slug}-{stamp}"[:58].rstrip("-")

        if eng == "postgresql":
            image = (
                os.environ.get("POSTGRES_RESTORE_IMAGE")
                or "docker.io/library/postgres:18.7-bookworm@sha256:ece55f7868da684e400f82f1030a050718adbdd65c23aa500c486f6e2950dc0f"
            ).strip()
            script = (
                "set -euo pipefail; set +x; "
                "export PGHOST=postgres PGPORT=5432 PGUSER=\"$POSTGRES_USER\" PGPASSWORD=\"$POSTGRES_PASSWORD\"; "
                "for _i in $(seq 1 15); do pg_isready -h postgres -p 5432 -U \"$POSTGRES_USER\" >/dev/null 2>&1 && break; sleep 1; done; "
                "t0=$(date +%s); "
                "cleanup() { if [ \"$RESTORE_MODE\" = \"verify\" ]; then psql -d postgres -v ON_ERROR_STOP=1 -c \"DROP DATABASE IF EXISTS \\\"${SANDBOX_DB}\\\" WITH (FORCE);\" >/dev/null 2>&1 || true; fi; }; "
                "trap cleanup EXIT; "
                "echo \"[swirl-db-restore] Dumping PostgreSQL database=${TARGET_DB} mode=${RESTORE_MODE} sandbox=${SANDBOX_DB}\"; "
                "pg_dump -Fc -d \"$TARGET_DB\" -f /tmp/db.dump; "
                "dump_bytes=$(wc -c < /tmp/db.dump); "
                "psql -d postgres -v ON_ERROR_STOP=1 -c \"CREATE DATABASE \\\"${SANDBOX_DB}\\\";\" >/dev/null; "
                "pg_restore --no-owner --no-privileges -d \"$SANDBOX_DB\" /tmp/db.dump; "
                "src_tables=$(psql -d \"$TARGET_DB\" -tAc \"SELECT count(*) FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema');\"); "
                "dst_tables=$(psql -d \"$SANDBOX_DB\" -tAc \"SELECT count(*) FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema');\"); "
                "t1=$(date +%s); "
                "echo \"[swirl-db-restore] PASS engine=postgresql database=${TARGET_DB} sandbox=${SANDBOX_DB} mode=${RESTORE_MODE} dump_bytes=${dump_bytes} src_tables=${src_tables} restored_tables=${dst_tables} rto_seconds=$((t1-t0))\"; "
                "test \"$src_tables\" = \"$dst_tables\""
            )
            env_vars = [
                {"name": "POSTGRES_USER", "valueFrom": {"secretKeyRef": {"name": "postgres-secret", "key": "POSTGRES_USER"}}},
                {"name": "POSTGRES_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "postgres-secret", "key": "POSTGRES_PASSWORD"}}},
                {"name": "TARGET_DB", "value": db},
                {"name": "SANDBOX_DB", "value": sandbox_db},
                {"name": "RESTORE_MODE", "value": m},
            ]
        else:
            image = (
                os.environ.get("MONGODB_RESTORE_IMAGE")
                or "docker.io/library/mongo:9.0.8-resolute@sha256:1c2e2674ed3adde7edcfe83f7a7a5cbe0204521161d4199ab34e9ec3da2db5c4"
            ).strip()
            script = (
                "set -euo pipefail; set +x; umask 077; "
                "quoted=$(printf '%s' \"$MONGO_PASS\" | sed \"s/'/''/g\"); "
                "printf \"password: '%s'\\n\" \"$quoted\" > /tmp/mongo.cfg; "
                "for _i in $(seq 1 15); do mongosh --quiet --host mongodb --port 27017 --eval "
                "'db.getSiblingDB(\"admin\").auth(process.env.MONGO_USER, process.env.MONGO_PASS); db.runCommand({ping:1}).ok' >/dev/null 2>&1 && break; sleep 1; done; "
                "t0=$(date +%s); "
                "cleanup() { rm -f /tmp/mongo.cfg; if [ \"$RESTORE_MODE\" = \"verify\" ]; then mongosh --quiet --host mongodb --port 27017 --eval "
                "'db.getSiblingDB(\"admin\").auth(process.env.MONGO_USER, process.env.MONGO_PASS); db.getSiblingDB(process.env.SANDBOX_DB).dropDatabase()' >/dev/null 2>&1 || true; fi; }; "
                "trap cleanup EXIT; "
                "echo \"[swirl-db-restore] Dumping MongoDB database=${TARGET_DB} mode=${RESTORE_MODE} sandbox=${SANDBOX_DB}\"; "
                "mongodump --host mongodb --port 27017 --username \"$MONGO_USER\" --config=/tmp/mongo.cfg --authenticationDatabase admin --db \"$TARGET_DB\" --archive=/tmp/db.archive --gzip; "
                "dump_bytes=$(wc -c < /tmp/db.archive); "
                "mongorestore --host mongodb --port 27017 --username \"$MONGO_USER\" --config=/tmp/mongo.cfg --authenticationDatabase admin --archive=/tmp/db.archive --gzip --nsFrom=\"${TARGET_DB}.*\" --nsTo=\"${SANDBOX_DB}.*\"; "
                "t1=$(date +%s); "
                "echo \"[swirl-db-restore] PASS engine=mongodb database=${TARGET_DB} sandbox=${SANDBOX_DB} mode=${RESTORE_MODE} dump_bytes=${dump_bytes} rto_seconds=$((t1-t0))\""
            )
            env_vars = [
                {"name": "MONGO_USER", "valueFrom": {"secretKeyRef": {"name": "mongodb-secret", "key": "MONGO_INITDB_ROOT_USERNAME"}}},
                {"name": "MONGO_PASS", "valueFrom": {"secretKeyRef": {"name": "mongodb-secret", "key": "MONGO_INITDB_ROOT_PASSWORD"}}},
                {"name": "TARGET_DB", "value": db},
                {"name": "SANDBOX_DB", "value": sandbox_db},
                {"name": "RESTORE_MODE", "value": m},
            ]

        if not PINNED_IMAGE_RE.fullmatch(image):
            raise LiveK8sError("Database restore image must be pinned by @sha256:<64-hex> digest", status_code=400)

        manifest = {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": job_name,
                "namespace": "infra",
                "labels": {
                    "swirl-cloud.io/managed-by": "cloud-control-plane",
                    "swirl-cloud.io/db-restore-job": "true",
                    "swirl-cloud.io/db-engine": eng,
                    "swirl-cloud.io/db-target": db,
                    "swirl-cloud.io/db-sandbox": sandbox_db,
                    "swirl-cloud.io/db-restore-mode": m,
                },
                "annotations": {
                    "swirl-cloud.io/requested-by": actor[:120],
                },
            },
            "spec": {
                "backoffLimit": 0,
                "activeDeadlineSeconds": 300,
                "ttlSecondsAfterFinished": 3600,
                "template": {
                    "metadata": {
                        "labels": {
                            "swirl-cloud.io/managed-by": "cloud-control-plane",
                            "swirl-cloud.io/db-restore-job": "true",
                        },
                    },
                    "spec": {
                        "restartPolicy": "Never",
                        "hostUsers": False,
                        "automountServiceAccountToken": False,
                        "securityContext": {
                            "runAsNonRoot": True,
                            "runAsUser": 999,
                            "runAsGroup": 999,
                            "seccompProfile": {"type": "RuntimeDefault"},
                        },
                        "containers": [{
                            "name": "db-restore",
                            "image": image,
                            "command": ["bash", "-c", script],
                            "env": env_vars,
                            "resources": {
                                "requests": {"cpu": "50m", "memory": "128Mi", "ephemeral-storage": "128Mi"},
                                "limits": {"cpu": "500m", "memory": "512Mi", "ephemeral-storage": "1Gi"},
                            },
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]},
                            },
                            "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
                        }],
                        "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "512Mi"}}],
                    },
                },
            },
        }
        created = self._request("POST", "/apis/batch/v1/namespaces/infra/jobs", manifest)
        return {
            "created": True,
            "name": (created.get("metadata") or {}).get("name", job_name),
            "namespace": "infra",
            "engine": eng,
            "database": db,
            "sandboxDatabase": sandbox_db,
            "mode": m,
        }

    def delete_database_restore_job(self, name: str) -> dict[str, Any]:
        """Delete a Console-managed database restore Job (refuses non-console Jobs)."""
        job_name = _valid_name(name, "job name")
        path = f"/apis/batch/v1/namespaces/infra/jobs/{job_name}"
        existing = self._request("GET", path)
        labels = (existing.get("metadata") or {}).get("labels") or {}
        if labels.get("swirl-cloud.io/db-restore-job") != "true" or labels.get("swirl-cloud.io/managed-by") != "cloud-control-plane":
            raise LiveK8sError(
                f"Refusing to delete job/infra/{job_name}: not a Console-managed database restore job",
                status_code=403,
            )
        self._request("DELETE", f"{path}?propagationPolicy=Background")
        return {"deleted": True, "namespace": "infra", "name": job_name}

    def list_ephemeral_preview_namespaces(self) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "previews": []}
        raw = self._request("GET", "/api/v1/namespaces?labelSelector=swirl-cloud.io%2Fephemeral-preview%3Dtrue")
        items = []
        for ns in raw.get("items") or []:
            meta = ns.get("metadata") or {}
            lbls = meta.get("labels") or {}
            ann = meta.get("annotations") or {}
            st = ns.get("status") or {}
            items.append({
                "namespace": meta.get("name", ""),
                "app": lbls.get("swirl-cloud.io/preview-app", ""),
                "mrNumber": lbls.get("swirl-cloud.io/preview-mr", ""),
                "phase": st.get("phase", ""),
                "expiresAt": ann.get("swirl-cloud.io/expires-at", ""),
                "createdBy": ann.get("swirl-cloud.io/created-by", ""),
                "createdAt": meta.get("creationTimestamp", ""),
            })
        items.sort(key=lambda x: x["createdAt"], reverse=True)
        return {"available": True, "previews": items}

    def create_ephemeral_preview_namespace(
        self,
        app_name: str,
        mr_number: int,
        *,
        ttl_hours: int = 48,
        actor: str = "developer",
    ) -> dict[str, Any]:
        app = _valid_name(app_name, "app_name")
        mr = _strict_int(mr_number, "mr_number")
        if mr < 1 or mr > 999999:
            raise LiveK8sError(f"Invalid MR number: {mr}", status_code=400)
        ttl = max(1, min(_strict_int(ttl_hours, "ttl_hours"), 168))
        ns_name = _valid_name(f"preview-{app[:36]}-mr-{mr}", "preview_namespace")
        expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=ttl)).strftime("%Y-%m-%dT%H:%M:%SZ")

        ns_manifest = {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": ns_name,
                "labels": {
                    "swirl-cloud.io/managed-by": "cloud-control-plane",
                    "swirl-cloud.io/ephemeral-preview": "true",
                    "swirl-cloud.io/preview-app": app[:63],
                    "swirl-cloud.io/preview-mr": str(mr),
                    "pod-security.kubernetes.io/enforce": "restricted",
                    "pod-security.kubernetes.io/audit": "restricted",
                    "pod-security.kubernetes.io/warn": "restricted",
                },
                "annotations": {
                    "swirl-cloud.io/expires-at": expires,
                    "swirl-cloud.io/created-by": re.sub(r"[^a-zA-Z0-9_.@-]", "_", actor)[:63],
                },
            },
        }
        try:
            self._request("POST", "/api/v1/namespaces", ns_manifest)
            action = "created"
        except LiveK8sError as exc:
            if exc.status_code != 409:
                raise
            action = "existing"

        # Enforce hard ResourceQuota & default-deny-ingress inside the preview namespace
        quota = {
            "apiVersion": "v1",
            "kind": "ResourceQuota",
            "metadata": {"name": "preview-quota", "namespace": ns_name},
            "spec": {"hard": {"pods": "10", "requests.cpu": "2", "requests.memory": "2Gi", "limits.cpu": "4", "limits.memory": "4Gi"}},
        }
        try:
            self._request("POST", f"/api/v1/namespaces/{ns_name}/resourcequotas", quota)
        except LiveK8sError as exc:
            if exc.status_code != 409:
                raise

        netpol = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "default-deny-ingress", "namespace": ns_name},
            "spec": {"podSelector": {}, "policyTypes": ["Ingress"]},
        }
        try:
            self._request("POST", f"/apis/networking.k8s.io/v1/namespaces/{ns_name}/networkpolicies", netpol)
        except LiveK8sError as exc:
            if exc.status_code != 409:
                raise

        return {
            "action": action,
            "namespace": ns_name,
            "app": app,
            "mrNumber": mr,
            "pssProfile": "restricted",
            "quotaEnforced": True,
            "defaultDenyIngress": True,
            "expiresAt": expires,
            "createdAt": _utc_now_iso(),
        }

    def delete_ephemeral_preview_namespace(self, ns_name: str) -> dict[str, Any]:
        ns = _valid_name(ns_name, "preview_namespace")
        if not ns.startswith("preview-"):
            raise LiveK8sError(f"Refusing to delete non-preview namespace {ns!r}", status_code=403)
        existing = self._request("GET", f"/api/v1/namespaces/{ns}")
        labels = (existing.get("metadata") or {}).get("labels") or {}
        if labels.get("swirl-cloud.io/ephemeral-preview") != "true":
            raise LiveK8sError(
                f"Refusing to delete namespace {ns!r}: missing label swirl-cloud.io/ephemeral-preview=true",
                status_code=403,
            )
        self._request("DELETE", f"/api/v1/namespaces/{ns}")
        return {"deleted": True, "namespace": ns}

    def audit_backup_freshness(self) -> dict[str, Any]:
        """Join live Longhorn volumes with off-site BackupVolumes & VolumeSnapshots to audit RPO freshness per volume."""
        if not self.available:
            return {"available": False, "summary": {}, "volumes": []}
        lh = self.list_longhorn_volumes_health()
        bk = self.list_backups_and_snapshots()
        if not lh.get("available"):
            return {"available": False, "reason": lh.get("reason", "Longhorn unavailable"), "summary": {}, "volumes": []}
        from datetime import datetime as _dt, timezone as _tz  # noqa: PLC0415
        now_dt = _dt.now(_tz.utc)
        bv_by_name = {str(b.get("name") or ""): b for b in (bk.get("volumes") or [])}
        snaps_by_pvc: dict[str, int] = {}
        for s in (bk.get("snapshots") or []):
            key = f"{s.get('namespace')}/{s.get('sourcePvc')}"
            snaps_by_pvc[key] = snaps_by_pvc.get(key, 0) + 1
        rows: list[dict[str, Any]] = []
        fresh = stale_24 = stale_72 = never = 0
        max_rpo_h = 0.0
        for v in (lh.get("volumes") or []):
            vname = str(v.get("name") or "")
            pvc_ref = str(v.get("pvcRef") or "")
            bv = bv_by_name.get(vname) or {}
            last_bk = str(v.get("lastBackupAt") or bv.get("lastBackupAt") or "")
            age_h = None
            status = "never"
            if last_bk:
                try:
                    age_h = round(max(0.0, (now_dt - _dt.fromisoformat(last_bk.replace("Z", "+00:00"))).total_seconds() / 3600.0), 1)
                    if age_h > max_rpo_h:
                        max_rpo_h = age_h
                    if age_h <= 26.0:
                        status = "fresh"
                        fresh += 1
                    elif age_h <= 72.0:
                        status = "stale-24h"
                        stale_24 += 1
                    else:
                        status = "stale-72h"
                        stale_72 += 1
                except ValueError:
                    status = "never"
                    never += 1
            else:
                never += 1
            rows.append({
                "volume": vname,
                "pvcRef": pvc_ref,
                "state": v.get("state", ""),
                "actualGiB": v.get("actualGiB", 0.0),
                "lastBackupAt": last_bk,
                "rpoAgeHours": age_h,
                "snapshotCount": snaps_by_pvc.get(pvc_ref, 0),
                "status": status,
            })
        st_ord = {"never": 0, "stale-72h": 1, "stale-24h": 2, "fresh": 3}
        rows.sort(key=lambda x: (st_ord.get(x["status"], 9), -(x["rpoAgeHours"] or 9999.0), x["pvcRef"] or x["volume"]))
        total = len(rows)
        backed_up = total - never
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": total,
                "backedUpCount": backed_up,
                "backupCoveragePct": round((backed_up / total) * 100.0, 1) if total else 100.0,
                "freshUnder26h": fresh,
                "staleOver24h": stale_24,
                "staleOver72h": stale_72,
                "neverBackedUp": never,
                "maxRpoAgeHours": max_rpo_h,
                "snapshotsTotal": len(bk.get("snapshots") or []),
            },
            "volumes": rows[:150],
        }

    def list_longhorn_recurring_jobs(self) -> dict[str, Any]:
        """Inspect Longhorn RecurringJob backup/snapshot/trim policies and live volume backup coverage."""
        if not self.available:
            return {"available": False, "summary": {}, "jobs": [], "uncoveredVolumes": []}
        try:
            rj_raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/recurringjobs")
        except LiveK8sError as exc:
            return {"available": False, "error": str(exc), "summary": {}, "jobs": [], "uncoveredVolumes": []}
        try:
            vol_raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
            vol_items = vol_raw.get("items") or []
        except LiveK8sError:
            vol_items = []

        jobs = []
        backup_groups: set[str] = set()
        backup_job_names: set[str] = set()
        for item in (rj_raw.get("items") or []):
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            name = str(meta.get("name") or spec.get("name") or "")
            task = str(spec.get("task") or "")
            groups = sorted(str(g) for g in (spec.get("groups") or []) if g)
            if task in ("backup", "backup-force-create"):
                backup_job_names.add(name)
                backup_groups.update(groups)
            jobs.append({
                "name": name,
                "task": task,
                "cron": str(spec.get("cron") or ""),
                "retain": int(spec.get("retain") or 0),
                "concurrency": int(spec.get("concurrency") or 1),
                "groups": groups,
                "matchedVolumes": 0,
            })

        uncovered = []
        covered_count = 0
        for v in vol_items:
            vmeta = v.get("metadata") or {}
            vspec = v.get("spec") or {}
            vstat = v.get("status") or {}
            vname = str(vmeta.get("name") or "")
            labels = vmeta.get("labels") or {}
            kstat = vstat.get("kubernetesStatus") or {}
            pvc_label = (
                f"{kstat.get('namespace', '')}/{kstat.get('pvcName', '')}"
                if kstat.get("pvcName")
                else vname
            )
            vol_groups = set()
            vol_jobs = set()
            for lk, lv in labels.items():
                if str(lv).lower() != "enabled":
                    continue
                if lk.startswith("recurring-job-group.longhorn.io/"):
                    vol_groups.add(lk.split("/", 1)[1])
                elif lk.startswith("recurring-job.longhorn.io/"):
                    vol_jobs.add(lk.split("/", 1)[1])
            # Longhorn implicitly attaches volumes with no explicit recurring-job labels to the 'default' group
            if not vol_groups and not vol_jobs:
                vol_groups.add("default")
            for j in jobs:
                if j["name"] in vol_jobs or (set(j["groups"]) & vol_groups):
                    j["matchedVolumes"] += 1
            has_backup = bool((vol_jobs & backup_job_names) or (vol_groups & backup_groups))
            if has_backup:
                covered_count += 1
            else:
                uncovered.append({
                    "volume": vname,
                    "pvc": pvc_label,
                    "state": str(vstat.get("state") or ""),
                    "sizeGiB": round(int(vspec.get("size") or 0) / (1024 ** 3), 2),
                    "groups": sorted(vol_groups),
                })

        jobs.sort(key=lambda x: (x["task"], x["name"]))
        uncovered.sort(key=lambda x: x["pvc"])
        tot_vols = len(vol_items)
        cov_pct = round(100.0 * covered_count / tot_vols, 1) if tot_vols else 100.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "totalJobs": len(jobs),
                "backupJobs": sum(1 for j in jobs if "backup" in j["task"]),
                "snapshotJobs": sum(1 for j in jobs if "snapshot" in j["task"]),
                "trimJobs": sum(1 for j in jobs if "trim" in j["task"]),
                "totalVolumes": tot_vols,
                "backupCoveredVolumes": covered_count,
                "uncoveredVolumes": len(uncovered),
                "coveragePct": cov_pct,
            },
            "jobs": jobs,
            "uncoveredVolumes": uncovered[:40],
        }

    def audit_storage_classes(self) -> dict[str, Any]:
        """Audit Kubernetes StorageClasses (provisioner, reclaimPolicy, expansion) joined with live PVC usage."""
        if not self.available:
            return {"available": False, "summary": {}, "storageClasses": []}
        try:
            sc_raw = self._request("GET", "/apis/storage.k8s.io/v1/storageclasses")
        except LiveK8sError as exc:
            return {"available": False, "error": str(exc), "summary": {}, "storageClasses": []}

        pvc_stats: dict[str, dict[str, Any]] = {}
        try:
            pvc_raw = self._request("GET", "/api/v1/persistentvolumeclaims")
            for p in (pvc_raw.get("items") or []):
                spec = p.get("spec") or {}
                st = p.get("status") or {}
                sc_name = str(spec.get("storageClassName") or "(default)")
                cap_str = str((st.get("capacity") or {}).get("storage") or (spec.get("resources") or {}).get("requests", {}).get("storage") or "0")
                gib = self._parse_mem_gib(cap_str)
                b = pvc_stats.setdefault(sc_name, {"count": 0, "gib": 0.0})
                b["count"] += 1
                b["gib"] += gib
        except LiveK8sError:
            pass

        rows = []
        default_cnt = 0
        delete_with_pvcs = 0
        for item in (sc_raw.get("items") or []):
            meta = item.get("metadata") or {}
            ann = meta.get("annotations") or {}
            name = str(meta.get("name") or "")
            is_def = str(ann.get("storageclass.kubernetes.io/is-default-class") or "").lower() == "true"
            if is_def:
                default_cnt += 1
            reclaim = str(item.get("reclaimPolicy") or "Delete")
            expand = bool(item.get("allowVolumeExpansion"))
            stat = pvc_stats.get(name, {"count": 0, "gib": 0.0})
            if reclaim == "Delete" and stat["count"] > 0:
                delete_with_pvcs += 1
            rows.append({
                "name": name,
                "provisioner": str(item.get("provisioner") or ""),
                "reclaimPolicy": reclaim,
                "volumeBindingMode": str(item.get("volumeBindingMode") or "Immediate"),
                "allowVolumeExpansion": expand,
                "isDefault": is_def,
                "pvcCount": stat["count"],
                "allocatedGiB": round(stat["gib"], 2),
                "risk": "watch" if (reclaim == "Delete" and stat["count"] > 0 and not expand) else "healthy",
            })
        rows.sort(key=lambda x: (-x["pvcCount"], not x["isDefault"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "storageClassesTotal": len(rows),
                "defaultClasses": default_cnt,
                "expandableClasses": sum(1 for r in rows if r["allowVolumeExpansion"]),
                "deletePolicyInUse": delete_with_pvcs,
                "totalAllocatedGiB": round(sum(r["allocatedGiB"] for r in rows), 2),
            },
            "storageClasses": rows,
        }

    def audit_longhorn_replicas(self) -> dict[str, Any]:
        """Audit Longhorn Volume thin-provisioning ratio (actualSize vs provisioned size), replica count, robustness, and encryption."""
        if not self.available:
            return {"available": False, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except LiveK8sError as exc:
            return {"available": False, "error": str(exc), "summary": {}, "volumes": []}
        rows = []
        tot_prov_gib = 0.0
        tot_act_gib = 0.0
        enc_cnt = 0
        deg_cnt = 0
        for v in (raw.get("items") or []):
            meta = v.get("metadata") or {}
            spec = v.get("spec") or {}
            st = v.get("status") or {}
            kstat = st.get("kubernetesStatus") or {}
            pvc = f"{kstat.get('namespace', '')}/{kstat.get('pvcName', '')}" if kstat.get("pvcName") else str(meta.get("name") or "")
            prov_g = round(int(spec.get("size") or 0) / (1024 ** 3), 2)
            act_g = round(int(st.get("actualSize") or 0) / (1024 ** 3), 2)
            tot_prov_gib += prov_g
            tot_act_gib += act_g
            rob = str(st.get("robustness") or "unknown")
            if rob in ("degraded", "faulted"):
                deg_cnt += 1
            enc = bool(spec.get("encrypted"))
            if enc:
                enc_cnt += 1
            rows.append({
                "volume": str(meta.get("name") or ""),
                "pvc": pvc,
                "state": str(st.get("state") or ""),
                "robustness": rob,
                "replicas": int(spec.get("numberOfReplicas") or 0),
                "dataLocality": str(spec.get("dataLocality") or "disabled"),
                "encrypted": enc,
                "provisionedGiB": prov_g,
                "actualGiB": act_g,
                "utilizationPct": round(100.0 * act_g / prov_g, 1) if prov_g > 0 else 0.0,
            })
        rows.sort(key=lambda x: (-x["actualGiB"], x["pvc"]))
        thin_pct = round(100.0 * tot_act_gib / tot_prov_gib, 1) if tot_prov_gib > 0 else 0.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "provisionedGiB": round(tot_prov_gib, 2),
                "actualUsedGiB": round(tot_act_gib, 2),
                "thinUsagePct": thin_pct,
                "encryptedVolumes": enc_cnt,
                "degradedOrFaulted": deg_cnt,
            },
            "volumes": rows[:100],
        }

    def audit_backup_footprint(self) -> dict[str, Any]:
        """Rank off-site Longhorn BackupVolumes & Backups by stored GiB, retention span days, and backup counts."""
        if not self.available:
            return {"available": False, "summary": {}, "volumes": []}
        try:
            bv_raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backupvolumes")
        except LiveK8sError as exc:
            return {"available": False, "error": str(exc), "summary": {}, "volumes": []}
        b_counts: dict[str, int] = {}
        oldest_at: dict[str, str] = {}
        try:
            b_raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backups")
            for b in (b_raw.get("items") or []):
                st = b.get("status") or {}
                vn = str(st.get("volumeName") or "")
                if not vn or st.get("state") != "Completed":
                    continue
                b_counts[vn] = b_counts.get(vn, 0) + 1
                ts = str(st.get("backupCreatedAt") or "")
                if ts and (vn not in oldest_at or ts < oldest_at[vn]):
                    oldest_at[vn] = ts
        except LiveK8sError:
            pass

        rows = []
        tot_bytes = 0
        tot_backups = 0
        for bv in (bv_raw.get("items") or []):
            vname = str((bv.get("metadata") or {}).get("name") or "")
            st = bv.get("status") or {}
            stored = int(st.get("dataStored") or 0)
            tot_bytes += stored
            cnt = b_counts.get(vname, 0)
            tot_backups += cnt
            last_at = str(st.get("lastBackupAt") or "")
            first_at = oldest_at.get(vname, last_at)
            span_d = 0.0
            if first_at and last_at:
                try:
                    t1 = dt.datetime.fromisoformat(first_at.replace("Z", "+00:00"))
                    t2 = dt.datetime.fromisoformat(last_at.replace("Z", "+00:00"))
                    span_d = round(max(0.0, (t2 - t1).total_seconds() / 86400.0), 1)
                except ValueError:
                    pass
            rows.append({
                "volume": vname,
                "storedGiB": round(stored / (1024 ** 3), 3),
                "completedBackups": cnt,
                "retentionSpanDays": span_d,
                "lastBackupAt": last_at,
                "lastBackupName": str(st.get("lastBackupName") or ""),
            })
        rows.sort(key=lambda x: (-x["storedGiB"], x["volume"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "backupVolumesTotal": len(rows),
                "completedBackupsTotal": tot_backups,
                "totalStoredGiB": round(tot_bytes / (1024 ** 3), 2),
                "largestVolume": rows[0]["volume"] if rows else "",
                "largestVolumeGiB": rows[0]["storedGiB"] if rows else 0.0,
            },
            "volumes": rows[:60],
        }

    def audit_emptydir_volumes(self) -> dict[str, Any]:
        """Audit every running Pod's emptyDir volumes for missing sizeLimit and RAM-backed (Memory) tmpfs risk."""
        if not self.available:
            return {"available": False, "summary": {}, "volumes": []}
        raw = self._request("GET", "/api/v1/pods")
        rows = []
        unbounded = mem_backed = 0
        for pod in (raw.get("items") or []):
            meta = pod.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if str((pod.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
                continue
            pname = str(meta.get("name") or "")
            for v in ((pod.get("spec") or {}).get("volumes") or []):
                if "emptyDir" not in v:
                    continue
                ed = v.get("emptyDir") or {}
                med = str(ed.get("medium") or "Disk")
                slim = str(ed.get("sizeLimit") or "")
                is_unb = not bool(slim)
                if is_unb:
                    unbounded += 1
                if med == "Memory":
                    mem_backed += 1
                rows.append({
                    "namespace": ns,
                    "pod": pname,
                    "volume": str(v.get("name") or ""),
                    "medium": med,
                    "sizeLimit": slim or "unbounded",
                    "bounded": not is_unb,
                })
        rows.sort(key=lambda x: (x["bounded"], x["medium"] != "Memory", x["namespace"], x["pod"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "emptyDirTotal": tot,
                "unboundedCount": unbounded,
                "boundedCount": tot - unbounded,
                "memoryTmpfsCount": mem_backed,
                "boundedPct": round(100.0 * (tot - unbounded) / tot, 1) if tot else 100.0,
            },
            "volumes": rows[:100],
        }

    def audit_storage_attachments(self) -> dict[str, Any]:
        """Audit Longhorn volume attachment states, robustness, and backup freshness."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        items = list(raw.get("items") or [])
        rows: list[dict[str, Any]] = []
        attached = detached = degraded = no_backup = 0
        for v in items:
            meta = v.get("metadata") or {}
            spec = v.get("spec") or {}
            st = v.get("status") or {}
            ks = st.get("kubernetesStatus") or {}
            state = str(st.get("state") or "unknown").lower()
            rob = str(st.get("robustness") or "unknown").lower()
            last_bk = str(st.get("lastBackupAt") or "")
            if state == "attached":
                attached += 1
            else:
                detached += 1
            if rob in ("degraded", "faulted"):
                degraded += 1
            if not last_bk:
                no_backup += 1
            size_b = int(spec.get("size") or 0)
            act_b = int(st.get("actualSize") or 0)
            rows.append({
                "name": str(meta.get("name") or ""),
                "namespace": str(ks.get("namespace") or ""),
                "pvc": str(ks.get("pvcName") or ""),
                "state": state,
                "robustness": rob,
                "replicas": int(spec.get("numberOfReplicas") or 0),
                "sizeGiB": round(size_b / (1024 ** 3), 2),
                "actualGiB": round(act_b / (1024 ** 3), 2),
                "lastBackupAt": last_bk or None,
            })
        rows.sort(key=lambda x: (x["robustness"] not in ("degraded", "faulted"), x["state"] == "attached", x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "attachedCount": attached,
                "detachedCount": detached,
                "degradedCount": degraded,
                "withoutBackupCount": no_backup,
            },
            "volumes": rows[:80],
        }

    def audit_longhorn_snapshots(self) -> dict[str, Any]:
        """Audit Longhorn snapshot tree depth and disk overhead per volume."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/snapshots")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        items = list(raw.get("items") or [])
        by_vol: dict[str, dict[str, Any]] = {}
        tot_bytes = 0
        for s in items:
            spec = s.get("spec") or {}
            st = s.get("status") or {}
            vol = str(spec.get("volume") or "unknown")
            sz = int(st.get("size") or 0)
            tot_bytes += sz
            rec = by_vol.setdefault(vol, {"volume": vol, "snapshotCount": 0, "userCreatedCount": 0, "sizeBytes": 0})
            rec["snapshotCount"] += 1
            if bool(st.get("userCreated")):
                rec["userCreatedCount"] += 1
            rec["sizeBytes"] += sz
        rows = [
            {
                "volume": r["volume"],
                "snapshotCount": r["snapshotCount"],
                "userCreatedCount": r["userCreatedCount"],
                "sizeGiB": round(r["sizeBytes"] / (1024 ** 3), 2),
                "deepChain": r["snapshotCount"] >= 10,
            }
            for r in by_vol.values()
        ]
        rows.sort(key=lambda x: (-x["snapshotCount"], -x["sizeGiB"], x["volume"]))
        deep = sum(1 for r in rows if r["deepChain"])
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "snapshotsTotal": len(items),
                "volumesWithSnapshots": len(rows),
                "totalSnapshotGiB": round(tot_bytes / (1024 ** 3), 2),
                "deepChainVolumesCount": deep,
            },
            "volumes": rows[:60],
        }

    def audit_pvc_health(self) -> dict[str, Any]:
        """Audit PersistentVolumeClaims for Pending/Lost phase, AccessModes, and claimed GiB per namespace."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": [], "issues": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": [], "issues": []}
        items = list(raw.get("items") or [])
        bound = pending = lost = rwx = 0
        tot_gib = 0.0
        ns_m: dict[str, dict[str, Any]] = {}
        issues: list[dict[str, Any]] = []
        for pvc in items:
            meta = pvc.get("metadata") or {}
            spec = pvc.get("spec") or {}
            st = pvc.get("status") or {}
            ns = str(meta.get("namespace") or "")
            name = str(meta.get("name") or "")
            phase = str(st.get("phase") or "Pending")
            modes = list(spec.get("accessModes") or [])
            cap_str = str((st.get("capacity") or {}).get("storage") or ((spec.get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = self._parse_mem_gib(cap_str)
            tot_gib += gib
            if "ReadWriteMany" in modes:
                rwx += 1
            if phase == "Bound":
                bound += 1
            elif phase == "Lost":
                lost += 1
                issues.append({"namespace": ns, "pvc": name, "phase": phase, "storageClass": str(spec.get("storageClassName") or ""), "sizeGiB": round(gib, 2)})
            else:
                pending += 1
                issues.append({"namespace": ns, "pvc": name, "phase": phase, "storageClass": str(spec.get("storageClassName") or ""), "sizeGiB": round(gib, 2)})
            rec = ns_m.setdefault(ns, {"namespace": ns, "pvcs": 0, "bound": 0, "claimedGiB": 0.0})
            rec["pvcs"] += 1
            if phase == "Bound":
                rec["bound"] += 1
            rec["claimedGiB"] = round(rec["claimedGiB"] + gib, 2)
        by_ns = sorted(ns_m.values(), key=lambda x: (-x["claimedGiB"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": len(items),
                "boundCount": bound,
                "pendingCount": pending,
                "lostCount": lost,
                "rwxCount": rwx,
                "totalClaimedGiB": round(tot_gib, 2),
                "allBound": (pending + lost) == 0,
            },
            "byNamespace": by_ns,
            "issues": issues[:50],
        }

    def audit_backup_rpo(self) -> dict[str, Any]:
        """Audit Longhorn BackupVolume freshness and flag volumes breaching 26-hour off-site backup RPO."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "backupVolumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backupvolumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "backupVolumes": []}
        from datetime import datetime as _dt, timezone as _tz
        now = _dt.now(_tz.utc)
        rows: list[dict[str, Any]] = []
        breaching = fresh = 0
        max_age_h = 0.0
        for bv in (raw.get("items") or []):
            meta = bv.get("metadata") or {}
            st = bv.get("status") or {}
            last_at = str(st.get("lastBackupAt") or "")
            age_h = None
            if last_at:
                try:
                    dt = _dt.fromisoformat(last_at.replace("Z", "+00:00"))
                    age_h = round(max(0.0, (now - dt).total_seconds() / 3600.0), 1)
                except Exception:
                    age_h = None
            is_stale = (age_h is None or age_h > 26.0)
            if is_stale:
                breaching += 1
            else:
                fresh += 1
            if age_h is not None and age_h > max_age_h:
                max_age_h = age_h
            rows.append({
                "volume": str(meta.get("name") or ""),
                "lastBackupName": str(st.get("lastBackupName") or ""),
                "lastBackupAt": last_at or None,
                "ageHours": age_h,
                "dataStoredGiB": round(int(st.get("dataStored") or 0) / (1024 ** 3), 2),
                "rpoBreach26h": is_stale,
            })
        rows.sort(key=lambda x: (not x["rpoBreach26h"], -(x["ageHours"] or 9999.0), x["volume"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "backupVolumesTotal": tot,
                "within26hRpoCount": fresh,
                "breaching26hRpoCount": breaching,
                "rpoCompliancePct": round((fresh / tot) * 100.0, 1) if tot else 100.0,
                "maxBackupAgeHours": max_age_h,
            },
            "backupVolumes": rows[:60],
        }

    def audit_backups_inventory(self) -> dict[str, Any]:
        """Audit all Longhorn Backup objects for Completed vs Error states and stored GiB per volume."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byVolume": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backups")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byVolume": []}
        items = list(raw.get("items") or [])
        completed = failed = in_prog = 0
        tot_b = 0
        by_vol: dict[str, dict[str, Any]] = {}
        for bk in items:
            st = bk.get("status") or {}
            state = str(st.get("state") or "Unknown")
            vol = str(st.get("volumeName") or "unknown")
            sz = int(st.get("size") or 0)
            tot_b += sz
            if state == "Completed":
                completed += 1
            elif state in ("Error", "Unknown"):
                failed += 1
            else:
                in_prog += 1
            rec = by_vol.setdefault(vol, {"volume": vol, "backupsCount": 0, "completedCount": 0, "latestAt": ""})
            rec["backupsCount"] += 1
            if state == "Completed":
                rec["completedCount"] += 1
            ts = str(st.get("backupCreatedAt") or "")
            if ts > rec["latestAt"]:
                rec["latestAt"] = ts
        rows = sorted(by_vol.values(), key=lambda x: (-x["backupsCount"], x["volume"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "backupsTotal": len(items),
                "completedCount": completed,
                "failedCount": failed,
                "inProgressCount": in_prog,
                "volumesBackedUp": len(rows),
                "totalBackupGiB": round(tot_b / (1024 ** 3), 2),
            },
            "byVolume": rows[:60],
        }

    def audit_volume_snapshots(self) -> dict[str, Any]:
        """Inventory CSI VolumeSnapshot objects across namespaces with readyToUse status and restoreSize."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "snapshots": []}
        try:
            raw = self._request("GET", "/apis/snapshot.storage.k8s.io/v1/volumesnapshots")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "snapshots": []}
        items = list(raw.get("items") or [])
        ready_c = not_ready = 0
        rows: list[dict[str, Any]] = []
        for vs in items:
            meta = vs.get("metadata") or {}
            spec = vs.get("spec") or {}
            st = vs.get("status") or {}
            is_rdy = bool(st.get("readyToUse"))
            if is_rdy:
                ready_c += 1
            else:
                not_ready += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "name": str(meta.get("name") or ""),
                "sourcePvc": str((spec.get("source") or {}).get("persistentVolumeClaimName") or ""),
                "snapshotClass": str(spec.get("volumeSnapshotClassName") or ""),
                "restoreSize": str(st.get("restoreSize") or ""),
                "readyToUse": is_rdy,
                "createdAt": str(meta.get("creationTimestamp") or ""),
            })
        rows.sort(key=lambda x: (x["readyToUse"], x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "snapshotsTotal": len(rows),
                "readyCount": ready_c,
                "notReadyCount": not_ready,
            },
            "snapshots": rows[:60],
        }

    def audit_longhorn_engines(self) -> dict[str, Any]:
        """Verify all Longhorn volumes run a consistent engine image version with zero upgrade skew."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "engines": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "engines": []}
        items = list(raw.get("items") or [])
        by_img: dict[str, int] = {}
        frontends: dict[str, int] = {}
        for v in items:
            spec = v.get("spec") or {}
            st = v.get("status") or {}
            img = str(st.get("currentImage") or spec.get("image") or spec.get("engineImage") or "unknown")
            fe = str(spec.get("frontend") or "blockdev")
            by_img[img] = by_img.get(img, 0) + 1
            frontends[fe] = frontends.get(fe, 0) + 1
        rows = [{"engineImage": k, "volumesCount": v} for k, v in sorted(by_img.items(), key=lambda kv: (-kv[1], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(items),
                "distinctEngineImages": len(rows),
                "consistentEngineVersion": len(rows) <= 1,
                "frontends": frontends,
            },
            "engines": rows,
        }

    def audit_ephemeral_limits(self) -> dict[str, Any]:
        """Audit running containers for explicit ephemeral-storage requests and limits."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = with_lim = with_req = 0
        ns_m: dict[str, dict[str, Any]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            rec = ns_m.setdefault(ns, {"namespace": ns, "containers": 0, "withLimit": 0, "withRequest": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                rec["containers"] += 1
                res = c.get("resources") or {}
                if (res.get("limits") or {}).get("ephemeral-storage"):
                    with_lim += 1
                    rec["withLimit"] += 1
                if (res.get("requests") or {}).get("ephemeral-storage"):
                    with_req += 1
                    rec["withRequest"] += 1
        by_ns = sorted(ns_m.values(), key=lambda x: (-x["containers"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "withEphemeralLimitCount": with_lim,
                "withEphemeralRequestCount": with_req,
                "ephemeralLimitPct": round((with_lim / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": by_ns,
        }

    def audit_storage_security(self) -> dict[str, Any]:
        """Audit Longhorn volumes for encryption-at-rest, accessMode, and dataLocality posture."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        items = list(raw.get("items") or [])
        enc_c = rwx_c = strict_loc = 0
        rows: list[dict[str, Any]] = []
        for v in items:
            meta = v.get("metadata") or {}
            spec = v.get("spec") or {}
            ks = (v.get("status") or {}).get("kubernetesStatus") or {}
            enc = bool(spec.get("encrypted"))
            am = str(spec.get("accessMode") or "rwo")
            loc = str(spec.get("dataLocality") or "disabled")
            if enc:
                enc_c += 1
            if am.lower() == "rwx":
                rwx_c += 1
            if loc in ("best-effort", "strict-local"):
                strict_loc += 1
            rows.append({
                "name": str(meta.get("name") or ""),
                "pvc": f"{ks.get('namespace', '')}/{ks.get('pvcName', '')}",
                "encrypted": enc,
                "accessMode": am.upper(),
                "dataLocality": loc,
            })
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": tot,
                "encryptedCount": enc_c,
                "encryptedPct": round((enc_c / tot) * 100.0, 1) if tot else 100.0,
                "rwxCount": rwx_c,
                "localityEnabledCount": strict_loc,
            },
            "volumes": rows[:60],
        }

    def audit_pvc_resize_readiness(self) -> dict[str, Any]:
        """Cross-join PVCs with StorageClass.allowVolumeExpansion and detect pending/active PVC filesystem resizes."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pvcs": []}
        try:
            pvc_raw = self._request("GET", "/api/v1/persistentvolumeclaims")
            sc_raw = self._request("GET", "/apis/storage.k8s.io/v1/storageclasses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pvcs": []}
        sc_expand: dict[str, bool] = {}
        default_sc = ""
        for sc in (sc_raw.get("items") or []):
            sm = sc.get("metadata") or {}
            sc_name = str(sm.get("name") or "")
            sc_expand[sc_name] = bool(sc.get("allowVolumeExpansion"))
            ann = sm.get("annotations") or {}
            if ann.get("storageclass.kubernetes.io/is-default-class") == "true":
                default_sc = sc_name
        expandable = non_expandable = resizing = 0
        rows: list[dict[str, Any]] = []
        for pvc in (pvc_raw.get("items") or []):
            meta = pvc.get("metadata") or {}
            spec = pvc.get("spec") or {}
            st = pvc.get("status") or {}
            sc_name = str(spec.get("storageClassName") or default_sc or "")
            can_exp = bool(sc_expand.get(sc_name, False))
            req = str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or "")
            cap = str((st.get("capacity") or {}).get("storage") or "")
            conds = [str(c.get("type") or "") for c in (st.get("conditions") or []) if str(c.get("status") or "") == "True"]
            is_resizing = any(c in ("Resizing", "FileSystemResizePending") for c in conds) or (bool(req) and bool(cap) and req != cap)
            if can_exp:
                expandable += 1
            else:
                non_expandable += 1
            if is_resizing:
                resizing += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "pvc": str(meta.get("name") or ""),
                "storageClass": sc_name or "default",
                "allowExpansion": can_exp,
                "requested": req or "—",
                "capacity": cap or "—",
                "resizePending": is_resizing,
                "conditions": conds,
            })
        tot = len(rows)
        rows.sort(key=lambda x: (not x["resizePending"], x["allowExpansion"], x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "expandableCount": expandable,
                "nonExpandableCount": non_expandable,
                "resizingOrPendingCount": resizing,
                "expandablePct": round((expandable / tot) * 100.0, 1) if tot else 100.0,
            },
            "pvcs": rows[:60],
        }

    def audit_pv_reclaim_audit(self) -> dict[str, Any]:
        """Audit Longhorn volumes for replica count redundancy, robustness health, detached orphans, and frontend type."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        items = list(raw.get("items") or [])
        single_rep = multi_rep = degraded = detached = 0
        rows: list[dict[str, Any]] = []
        for v in items:
            meta = v.get("metadata") or {}
            spec = v.get("spec") or {}
            st = v.get("status") or {}
            ks = st.get("kubernetesStatus") or {}
            reps = int(spec.get("numberOfReplicas") or 0)
            rob = str(st.get("robustness") or "unknown")
            state_v = str(st.get("state") or "unknown")
            if reps <= 1:
                single_rep += 1
            else:
                multi_rep += 1
            if rob not in ("healthy", "unknown"):
                degraded += 1
            if state_v == "detached":
                detached += 1
            rows.append({
                "name": str(meta.get("name") or ""),
                "pvc": f"{ks.get('namespace', '')}/{ks.get('pvcName', '')}",
                "replicas": reps,
                "state": state_v,
                "robustness": rob,
                "frontend": str(spec.get("frontend") or "blockdev"),
            })
        rows.sort(key=lambda x: (x["robustness"] == "healthy", x["state"] == "attached", x["replicas"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "singleReplicaCount": single_rep,
                "multiReplicaCount": multi_rep,
                "degradedOrFaultedCount": degraded,
                "detachedOrphanCount": detached,
            },
            "volumes": rows[:60],
        }

    def audit_hostpath_volumes(self) -> dict[str, Any]:
        """CIS 5.2.x scanner for Pod hostPath volumes, readOnly mount flags, and sensitive host path exposure."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "mounts": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "mounts": []}
        sens_prefixes = ("/etc", "/proc", "/sys", "/var/run", "/run/containerd", "/run/k3s", "/var/lib/kubelet", "/dev")
        pods_scanned = pods_with_hp = sens_cnt = rw_cnt = app_hp = 0
        app_ns = {"apps", "apps-int", "apps-uat", "corp"}
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            pods_scanned += 1
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pod = str(meta.get("name") or "")
            spec = p.get("spec") or {}
            ro_by_vol: dict[str, bool] = {}
            for c in (spec.get("containers") or []):
                for vm in (c.get("volumeMounts") or []):
                    vn = str(vm.get("name") or "")
                    if vn:
                        ro_by_vol[vn] = ro_by_vol.get(vn, True) and bool(vm.get("readOnly"))
            found_any = False
            for v in (spec.get("volumes") or []):
                hp = v.get("hostPath")
                if not hp:
                    continue
                found_any = True
                vn = str(v.get("name") or "")
                pth = str(hp.get("path") or "")
                ro = bool(ro_by_vol.get(vn, False))
                is_sens = pth == "/" or any(pth.startswith(sp) for sp in sens_prefixes)
                if is_sens:
                    sens_cnt += 1
                if not ro:
                    rw_cnt += 1
                if ns in app_ns:
                    app_hp += 1
                rows.append({
                    "namespace": ns,
                    "pod": pod,
                    "volume": vn,
                    "hostPath": pth,
                    "readOnly": ro,
                    "sensitive": is_sens,
                })
            if found_any:
                pods_with_hp += 1
        rows.sort(key=lambda x: (not x["sensitive"], x["readOnly"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": pods_scanned,
                "podsWithHostPathCount": pods_with_hp,
                "hostPathMountsTotal": len(rows),
                "writableMountsCount": rw_cnt,
                "sensitivePathMountsCount": sens_cnt,
                "appNamespaceHostPathCount": app_hp,
            },
            "mounts": rows[:60],
        }

    def audit_pvc_access_modes(self) -> dict[str, Any]:
        """Aggregate cluster PVCs by StorageClass, AccessMode (RWO/RWX/ROX), and VolumeMode (Filesystem/Block)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "groups": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "groups": []}
        def _gib(q_str: str) -> float:
            s = str(q_str or "").strip()
            if not s:
                return 0.0
            try:
                if s.endswith("Ti"):
                    return float(s[:-2]) * 1024.0
                if s.endswith("Gi"):
                    return float(s[:-2])
                if s.endswith("Mi"):
                    return float(s[:-2]) / 1024.0
                if s.endswith("G"):
                    return float(s[:-1]) * 0.9313
                return float(s) / (1024.0 ** 3)
            except ValueError:
                return 0.0
        grp: dict[tuple[str, str, str], dict[str, Any]] = {}
        tot = rwo = rwx = rox = block_c = 0
        tot_gib = 0.0
        for pvc in (raw.get("items") or []):
            tot += 1
            spec = pvc.get("spec") or {}
            sc = str(spec.get("storageClassName") or "default")
            ams = list(spec.get("accessModes") or ["ReadWriteOnce"])
            am = ",".join(str(a) for a in ams)
            vm = str(spec.get("volumeMode") or "Filesystem")
            g = _gib(str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or "0"))
            tot_gib += g
            if "ReadWriteMany" in ams:
                rwx += 1
            elif "ReadOnlyMany" in ams:
                rox += 1
            else:
                rwo += 1
            if vm == "Block":
                block_c += 1
            key = (sc, am, vm)
            ent = grp.setdefault(key, {"storageClass": sc, "accessMode": am, "volumeMode": vm, "pvcCount": 0, "claimedGiB": 0.0})
            ent["pvcCount"] += 1
            ent["claimedGiB"] = round(ent["claimedGiB"] + g, 2)
        rows = sorted(grp.values(), key=lambda x: (-x["claimedGiB"], -x["pvcCount"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "rwoCount": rwo,
                "rwxCount": rwx,
                "roxCount": rox,
                "blockModeCount": block_c,
                "totalClaimedGiB": round(tot_gib, 2),
            },
            "groups": rows,
        }

    def audit_longhorn_jobs_health(self) -> dict[str, Any]:
        """Audit Longhorn BackupVolume objects for stored GiB, lastBackupAt, and error message flags."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "backupVolumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backupvolumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "backupVolumes": []}
        rows: list[dict[str, Any]] = []
        tot_bytes = with_errs = missing_last = 0
        for bv in (raw.get("items") or []):
            meta = bv.get("metadata") or {}
            st = bv.get("status") or {}
            ds_raw = str(st.get("dataStored") or "0")
            try:
                ds_b = int(ds_raw)
            except ValueError:
                ds_b = 0
            tot_bytes += ds_b
            msgs = st.get("messages") or {}
            has_err = bool(msgs)
            if has_err:
                with_errs += 1
            last_bk = str(st.get("lastBackupName") or "")
            if not last_bk:
                missing_last += 1
            rows.append({
                "name": str(meta.get("name") or ""),
                "dataStoredGiB": round(ds_b / (1024.0 ** 3), 2),
                "lastBackupName": last_bk or "none",
                "lastBackupAt": str(st.get("lastBackupAt") or ""),
                "hasErrors": has_err,
            })
        rows.sort(key=lambda x: (not x["hasErrors"], -x["dataStoredGiB"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "backupVolumesTotal": len(rows),
                "totalStoredGiB": round(tot_bytes / (1024.0 ** 3), 2),
                "withErrorsCount": with_errs,
                "missingLastBackupCount": missing_last,
                "healthy": with_errs == 0,
            },
            "backupVolumes": rows[:60],
        }

    def audit_pvc_orphan_claims(self) -> dict[str, Any]:
        """Cross-join all PVCs against running/pending Pod mounts to detect unmounted/orphaned PVCs."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "unmountedPvcs": []}
        try:
            pvc_raw = self._request("GET", "/api/v1/persistentvolumeclaims")
            pod_raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "unmountedPvcs": []}
        mounted: set[tuple[str, str]] = set()
        for p in (pod_raw.get("items") or []):
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            for v in ((p.get("spec") or {}).get("volumes") or []):
                pc = v.get("persistentVolumeClaim") or {}
                cn = str(pc.get("claimName") or "")
                if cn:
                    mounted.add((ns, cn))
        tot = mounted_c = unmounted_c = 0
        rows: list[dict[str, Any]] = []
        for pvc in (pvc_raw.get("items") or []):
            meta = pvc.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            nm = str(meta.get("name") or "")
            tot += 1
            if (ns, nm) in mounted:
                mounted_c += 1
            else:
                unmounted_c += 1
                spec = pvc.get("spec") or {}
                st = pvc.get("status") or {}
                rows.append({
                    "namespace": ns,
                    "pvc": nm,
                    "phase": str(st.get("phase") or "Unknown"),
                    "storageClass": str(spec.get("storageClassName") or "default"),
                    "requested": str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or "—"),
                })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "mountedCount": mounted_c,
                "unmountedOrphanCount": unmounted_c,
                "mountedPct": round((mounted_c / tot) * 100.0, 1) if tot else 100.0,
            },
            "unmountedPvcs": rows[:50],
        }

    def audit_statefulset_storage_audit(self) -> dict[str, Any]:
        """Audit StatefulSets for podManagementPolicy, updateStrategy, headless serviceName, and volumeClaimTemplates."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "statefulsets": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/statefulsets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "statefulsets": []}
        rows: list[dict[str, Any]] = []
        ordered = parallel = on_del = with_vct = 0
        for sts in (raw.get("items") or []):
            meta = sts.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            spec = sts.get("spec") or {}
            st = sts.get("status") or {}
            pmp = str(spec.get("podManagementPolicy") or "OrderedReady")
            ustr = str(((spec.get("updateStrategy") or {}).get("type")) or "RollingUpdate")
            vcts = list(spec.get("volumeClaimTemplates") or [])
            if pmp == "Parallel":
                parallel += 1
            else:
                ordered += 1
            if ustr == "OnDelete":
                on_del += 1
            if vcts:
                with_vct += 1
            rows.append({
                "namespace": ns,
                "name": str(meta.get("name") or ""),
                "ready": f"{int(st.get('readyReplicas') or 0)}/{int(spec.get('replicas') if spec.get('replicas') is not None else 1)}",
                "serviceName": str(spec.get("serviceName") or "—"),
                "podManagement": pmp,
                "updateStrategy": ustr,
                "volumeTemplates": len(vcts),
            })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "statefulSetsTotal": len(rows),
                "orderedReadyCount": ordered,
                "parallelCount": parallel,
                "onDeleteStrategyCount": on_del,
                "withVolumeClaimTemplatesCount": with_vct,
            },
            "statefulsets": rows,
        }

    def audit_storageclass_parameters(self) -> dict[str, Any]:
        """Audit Kubernetes StorageClasses for provisioner, reclaimPolicy, volumeBindingMode, expansion & default-class."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "storageClasses": []}
        try:
            raw = self._request("GET", "/apis/storage.k8s.io/v1/storageclasses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "storageClasses": []}
        rows: list[dict[str, Any]] = []
        ret_c = exp_c = wffc_c = 0
        def_name = ""
        for sc in (raw.get("items") or []):
            meta = sc.get("metadata") or {}
            ann = meta.get("annotations") or {}
            nm = str(meta.get("name") or "")
            is_def = ann.get("storageclass.kubernetes.io/is-default-class") == "true"
            if is_def:
                def_name = nm
            rp = str(sc.get("reclaimPolicy") or "Delete")
            bm = str(sc.get("volumeBindingMode") or "Immediate")
            exp = bool(sc.get("allowVolumeExpansion"))
            if rp == "Retain":
                ret_c += 1
            if exp:
                exp_c += 1
            if bm == "WaitForFirstConsumer":
                wffc_c += 1
            rows.append({
                "name": nm,
                "provisioner": str(sc.get("provisioner") or ""),
                "reclaimPolicy": rp,
                "bindingMode": bm,
                "allowExpansion": exp,
                "isDefault": is_def,
            })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "storageClassesTotal": len(rows),
                "defaultClass": def_name or "none",
                "retainPolicyCount": ret_c,
                "expandableCount": exp_c,
                "waitForFirstConsumerCount": wffc_c,
            },
            "storageClasses": rows,
        }

    def audit_longhorn_snapshot_sizes(self) -> dict[str, Any]:
        """Aggregate Longhorn Snapshot CRDs by volume, total size GiB, userCreated vs system snapshots."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byVolume": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/snapshots")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byVolume": []}
        v_map: dict[str, dict[str, Any]] = {}
        tot_snaps = user_c = sys_c = tot_bytes = 0
        for sn in (raw.get("items") or []):
            tot_snaps += 1
            spec = sn.get("spec") or {}
            st = sn.get("status") or {}
            vol = str(spec.get("volume") or "unknown")
            sz = int(st.get("size") or 0)
            tot_bytes += sz
            is_user = bool(st.get("userCreated"))
            if is_user:
                user_c += 1
            else:
                sys_c += 1
            b = v_map.setdefault(vol, {"volume": vol, "snapshots": 0, "userCreated": 0, "systemCreated": 0, "sizeBytes": 0})
            b["snapshots"] += 1
            if is_user:
                b["userCreated"] += 1
            else:
                b["systemCreated"] += 1
            b["sizeBytes"] += sz
        rows = [
            {"volume": v["volume"], "snapshots": v["snapshots"], "userCreated": v["userCreated"], "systemCreated": v["systemCreated"], "sizeGiB": round(v["sizeBytes"] / (1024.0 ** 3), 2)}
            for v in sorted(v_map.values(), key=lambda x: (-x["sizeBytes"], -x["snapshots"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "snapshotsTotal": tot_snaps,
                "volumesWithSnapshots": len(rows),
                "userCreatedCount": user_c,
                "systemCreatedCount": sys_c,
                "totalSnapshotGiB": round(tot_bytes / (1024.0 ** 3), 2),
            },
            "byVolume": rows[:50],
        }

    def audit_longhorn_volume_frontends(self) -> dict[str, Any]:
        """Audit Longhorn volume provisioned vs actual thin-provisioned GiB savings and staleReplicaTimeout."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        rows: list[dict[str, Any]] = []
        tot_prov = tot_act = 0.0
        for v in (raw.get("items") or []):
            meta = v.get("metadata") or {}
            spec = v.get("spec") or {}
            st = v.get("status") or {}
            ks = st.get("kubernetesStatus") or {}
            prov_g = round(int(spec.get("size") or 0) / (1024.0 ** 3), 2)
            act_g = round(int(st.get("actualSize") or 0) / (1024.0 ** 3), 2)
            tot_prov += prov_g
            tot_act += act_g
            rows.append({
                "name": str(meta.get("name") or ""),
                "pvc": f"{ks.get('namespace', '')}/{ks.get('pvcName', '')}",
                "provisionedGiB": prov_g,
                "actualGiB": act_g,
                "savedGiB": round(max(0.0, prov_g - act_g), 2),
                "staleTimeoutMin": int(spec.get("staleReplicaTimeout") or 0),
            })
        rows.sort(key=lambda x: -x["actualGiB"])
        saved_tot = round(max(0.0, tot_prov - tot_act), 2)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "totalProvisionedGiB": round(tot_prov, 2),
                "totalActualGiB": round(tot_act, 2),
                "thinSavingsGiB": saved_tot,
                "thinEfficiencyPct": round((saved_tot / tot_prov) * 100.0, 1) if tot_prov > 0 else 0.0,
            },
            "volumes": rows[:50],
        }

    def audit_pvc_storageclass_usage(self) -> dict[str, Any]:
        """Per-namespace PVC claimed GiB and Bound/Pending storage chargeback matrix."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        def _to_gib(qs: str) -> float:
            s = str(qs or "").strip()
            try:
                if s.endswith("Ti"):
                    return float(s[:-2]) * 1024.0
                if s.endswith("Gi"):
                    return float(s[:-2])
                if s.endswith("Mi"):
                    return float(s[:-2]) / 1024.0
                if s.endswith("G"):
                    return float(s[:-1]) * 0.9313
                return float(s) / (1024.0 ** 3) if s else 0.0
            except ValueError:
                return 0.0
        ns_map: dict[str, dict[str, Any]] = {}
        tot_p = tot_b = 0
        tot_g = 0.0
        for pvc in (raw.get("items") or []):
            tot_p += 1
            ns = str((pvc.get("metadata") or {}).get("namespace") or "")
            ph = str((pvc.get("status") or {}).get("phase") or "")
            g = _to_gib(str((((pvc.get("spec") or {}).get("resources") or {}).get("requests") or {}).get("storage") or "0"))
            tot_g += g
            b = ns_map.setdefault(ns, {"namespace": ns, "pvcs": 0, "bound": 0, "claimedGiB": 0.0})
            b["pvcs"] += 1
            if ph == "Bound":
                tot_b += 1
                b["bound"] += 1
            b["claimedGiB"] = round(b["claimedGiB"] + g, 2)
        rows = sorted(ns_map.values(), key=lambda x: (-x["claimedGiB"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesWithPvcs": len(rows),
                "pvcsTotal": tot_p,
                "boundTotal": tot_b,
                "totalClaimedGiB": round(tot_g, 2),
            },
            "byNamespace": rows,
        }

    def audit_longhorn_replica_locality(self) -> dict[str, Any]:
        """Audit Longhorn volume dataLocality, frontend mode, auto-salvage & staleReplicaTimeout hygiene."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        loc_counts: dict[str, int] = {}
        fe_counts: dict[str, int] = {}
        rows: list[dict[str, Any]] = []
        healthy_c = 0
        for v in (raw.get("items") or []):
            sp = v.get("spec") or {}
            st = v.get("status") or {}
            loc = str(sp.get("dataLocality") or "disabled")
            fe = str(sp.get("frontend") or "blockdev")
            rob = str(st.get("robustness") or "unknown")
            state_v = str(st.get("state") or "unknown")
            loc_counts[loc] = loc_counts.get(loc, 0) + 1
            fe_counts[fe] = fe_counts.get(fe, 0) + 1
            if rob == "healthy" or state_v == "detached":
                healthy_c += 1
            rows.append({
                "volume": str((v.get("metadata") or {}).get("name") or ""),
                "pvc": str(((st.get("kubernetesStatus") or {}).get("pvcName")) or "—"),
                "namespace": str(((st.get("kubernetesStatus") or {}).get("namespace")) or "—"),
                "dataLocality": loc,
                "frontend": fe,
                "replicas": int(sp.get("numberOfReplicas") or 0),
                "staleTimeoutMin": int(sp.get("staleReplicaTimeout") or 0),
                "robustness": rob,
            })
        rows.sort(key=lambda x: (x["dataLocality"], x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "healthyOrDetachedCount": healthy_c,
                "byDataLocality": loc_counts,
                "byFrontend": fe_counts,
            },
            "volumes": rows[:40],
        }

    def audit_pvc_volume_modes_audit(self) -> dict[str, Any]:
        """Audit PVC volumeMode (Filesystem vs Block), storageClassName, and active resize conditions."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pvcs": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pvcs": []}
        fs_c = blk_c = resizing_c = 0
        rows: list[dict[str, Any]] = []
        for pvc in (raw.get("items") or []):
            m = pvc.get("metadata") or {}
            sp = pvc.get("spec") or {}
            st = pvc.get("status") or {}
            vm = str(sp.get("volumeMode") or "Filesystem")
            if vm == "Block":
                blk_c += 1
            else:
                fs_c += 1
            conds = [str(c.get("type") or "") for c in (st.get("conditions") or []) if str(c.get("status") or "") == "True"]
            if any("Resize" in c for c in conds):
                resizing_c += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "pvc": str(m.get("name") or ""),
                "storageClass": str(sp.get("storageClassName") or "default"),
                "volumeMode": vm,
                "capacity": str((st.get("capacity") or {}).get("storage") or ((sp.get("resources") or {}).get("requests") or {}).get("storage") or "—"),
                "phase": str(st.get("phase") or "Unknown"),
                "conditions": ", ".join(conds) or "none",
            })
        rows.sort(key=lambda x: (x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": len(rows),
                "filesystemModeCount": fs_c,
                "blockModeCount": blk_c,
                "resizingPendingCount": resizing_c,
            },
            "pvcs": rows[:50],
        }

    def audit_longhorn_backup_freshness_sla(self) -> dict[str, Any]:
        """Measure hours since lastBackupAt across Longhorn BackupVolumes vs 26h/48h RPO SLA."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "backupVolumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backupvolumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "backupVolumes": []}
        now_dt = dt.datetime.now(dt.timezone.utc)
        rows: list[dict[str, Any]] = []
        fresh_26 = stale_26 = never_bk = 0
        for bv in (raw.get("items") or []):
            m = bv.get("metadata") or {}
            st = bv.get("status") or {}
            last_at = str(st.get("lastBackupAt") or "").strip()
            age_h = None
            if last_at:
                try:
                    ts = dt.datetime.fromisoformat(last_at.replace("Z", "+00:00"))
                    age_h = round(max(0.0, (now_dt - ts).total_seconds() / 3600.0), 1)
                except ValueError:
                    age_h = None
            if age_h is None:
                never_bk += 1
                sla = "no-backup"
            elif age_h <= 26.0:
                fresh_26 += 1
                sla = "fresh"
            else:
                stale_26 += 1
                sla = "stale"
            sz_gib = round(float(st.get("dataStored") or 0) / (1024.0 ** 3), 2)
            rows.append({
                "backupVolume": str(m.get("name") or ""),
                "lastBackupAt": last_at or "—",
                "ageHours": age_h if age_h is not None else -1.0,
                "storedGiB": sz_gib,
                "slaStatus": sla,
            })
        rows.sort(key=lambda x: (x["slaStatus"] == "fresh", -(x["ageHours"] if x["ageHours"] >= 0 else 99999), x["backupVolume"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "backupVolumesTotal": tot,
                "freshWithin26hCount": fresh_26,
                "staleOver26hCount": stale_26,
                "noBackupCount": never_bk,
                "slaCompliancePct": round((fresh_26 / tot) * 100.0, 1) if tot else 100.0,
            },
            "backupVolumes": rows[:40],
        }

    def audit_pvc_namespace_density(self) -> dict[str, Any]:
        """Cross-join PVCs and Running Pods for per-namespace stateful storage density (avg GiB per stateful pod)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            pvcs = self._request("GET", "/api/v1/persistentvolumeclaims")
            pods = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        def _g(qs: str) -> float:
            s = str(qs or "").strip()
            try:
                if s.endswith("Ti"):
                    return float(s[:-2]) * 1024.0
                if s.endswith("Gi"):
                    return float(s[:-2])
                if s.endswith("Mi"):
                    return float(s[:-2]) / 1024.0
                return float(s) / (1024.0 ** 3) if s else 0.0
            except ValueError:
                return 0.0
        ns_map: dict[str, dict[str, Any]] = {}
        for pvc in (pvcs.get("items") or []):
            ns = str((pvc.get("metadata") or {}).get("namespace") or "")
            g = _g(str((((pvc.get("spec") or {}).get("resources") or {}).get("requests") or {}).get("storage") or "0"))
            b = ns_map.setdefault(ns, {"namespace": ns, "pvcs": 0, "claimedGiB": 0.0, "statefulPods": 0})
            b["pvcs"] += 1
            b["claimedGiB"] = round(b["claimedGiB"] + g, 2)
        tot_st_pods = 0
        for p in (pods.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            if any(v.get("persistentVolumeClaim") for v in ((p.get("spec") or {}).get("volumes") or [])):
                tot_st_pods += 1
                b = ns_map.setdefault(ns, {"namespace": ns, "pvcs": 0, "claimedGiB": 0.0, "statefulPods": 0})
                b["statefulPods"] += 1
        rows = []
        for v in sorted(ns_map.values(), key=lambda x: (-x["claimedGiB"], x["namespace"])):
            avg_g = round(v["claimedGiB"] / v["statefulPods"], 1) if v["statefulPods"] else 0.0
            rows.append({**v, "avgGiBPerStatefulPod": avg_g})
        tot_g = round(sum(x["claimedGiB"] for x in rows), 2)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "statefulNamespaces": len(rows),
                "statefulPodsTotal": tot_st_pods,
                "totalClaimedGiB": tot_g,
                "fleetAvgGiBPerStatefulPod": round(tot_g / tot_st_pods, 1) if tot_st_pods else 0.0,
            },
            "byNamespace": rows,
        }

    def audit_longhorn_volume_engine_images(self) -> dict[str, Any]:
        """Detect Longhorn volume engine image drift (spec.image vs status.currentImage) after upgrades."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        rows: list[dict[str, Any]] = []
        drifted = 0
        imgs: set[str] = set()
        for v in (raw.get("items") or []):
            sp = v.get("spec") or {}
            st = v.get("status") or {}
            want = str(sp.get("image") or "")
            cur = str(st.get("currentImage") or want)
            if cur:
                imgs.add(cur.split(":")[-1] if ":" in cur else cur)
            is_drift = bool(want and cur and want != cur)
            if is_drift:
                drifted += 1
            rows.append({
                "namespace": str(((st.get("kubernetesStatus") or {}).get("namespace")) or "—"),
                "pvc": str(((st.get("kubernetesStatus") or {}).get("pvcName")) or str((v.get("metadata") or {}).get("name") or "")),
                "desiredTag": want.split(":")[-1] if ":" in want else (want or "—"),
                "currentTag": cur.split(":")[-1] if ":" in cur else (cur or "—"),
                "drifted": is_drift,
            })
        rows.sort(key=lambda x: (not x["drifted"], x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "uniqueEngineTagsCount": len(imgs),
                "driftedCount": drifted,
                "zeroEngineDrift": drifted == 0,
            },
            "volumes": rows[:40],
        }

    def audit_pvc_resize_conditions(self) -> dict[str, Any]:
        """Compare PVC spec.resources.requests.storage vs status.capacity.storage to detect stuck expansions."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pvcs": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pvcs": []}
        rows: list[dict[str, Any]] = []
        mismatch = 0
        for pvc in (raw.get("items") or []):
            m = pvc.get("metadata") or {}
            sp = pvc.get("spec") or {}
            st = pvc.get("status") or {}
            req_s = str(((sp.get("resources") or {}).get("requests") or {}).get("storage") or "—")
            cap_s = str((st.get("capacity") or {}).get("storage") or "—")
            is_mis = bool(req_s != "—" and cap_s != "—" and req_s != cap_s)
            if is_mis:
                mismatch += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "pvc": str(m.get("name") or ""),
                "requested": req_s,
                "actualCapacity": cap_s,
                "phase": str(st.get("phase") or "Unknown"),
                "resizeMismatch": is_mis,
            })
        rows.sort(key=lambda x: (not x["resizeMismatch"], x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": len(rows),
                "resizeMismatchCount": mismatch,
                "allSizesConverged": mismatch == 0,
            },
            "pvcs": rows[:50],
        }

    def audit_longhorn_snapshot_count_top(self) -> dict[str, Any]:
        """Rank Longhorn volumes by live snapshot count & snapshot GiB footprint to catch deep snapshot chains."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/snapshots")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        vol_map: dict[str, dict[str, Any]] = {}
        tot_snaps = 0
        tot_b = 0.0
        for s in (raw.get("items") or []):
            sp = s.get("spec") or {}
            st = s.get("status") or {}
            vol = str(sp.get("volume") or "unknown")
            sz = float(st.get("size") or 0)
            tot_snaps += 1
            tot_b += sz
            b = vol_map.setdefault(vol, {"volume": vol, "snapshots": 0, "userCreated": 0, "sizeBytes": 0.0})
            b["snapshots"] += 1
            if bool(st.get("userCreated")):
                b["userCreated"] += 1
            b["sizeBytes"] += sz
        rows = [
            {
                "volume": v["volume"],
                "snapshots": v["snapshots"],
                "userCreated": v["userCreated"],
                "snapshotGiB": round(v["sizeBytes"] / (1024.0 ** 3), 2),
            }
            for v in sorted(vol_map.values(), key=lambda x: (-x["snapshots"], -x["sizeBytes"], x["volume"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesWithSnapshots": len(rows),
                "snapshotsTotal": tot_snaps,
                "totalSnapshotGiB": round(tot_b / (1024.0 ** 3), 2),
                "maxSnapshotsPerVolume": rows[0]["snapshots"] if rows else 0,
            },
            "volumes": rows[:40],
        }

    def audit_longhorn_volume_access_modes(self) -> dict[str, Any]:
        """Audit Longhorn volume accessMode (rwo/rwx), encrypted flag & migratable readiness."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        rwo = rwx = enc = mig = 0
        rows: list[dict[str, Any]] = []
        for v in (raw.get("items") or []):
            sp = v.get("spec") or {}
            st = v.get("status") or {}
            am = str(sp.get("accessMode") or "rwo").lower()
            is_enc = bool(sp.get("encrypted") is True)
            is_mig = bool(sp.get("migratable") is True)
            if am == "rwx":
                rwx += 1
            else:
                rwo += 1
            if is_enc:
                enc += 1
            if is_mig:
                mig += 1
            ks = st.get("kubernetesStatus") or {}
            rows.append({
                "namespace": str(ks.get("namespace") or "—"),
                "pvc": str(ks.get("pvcName") or str((v.get("metadata") or {}).get("name") or "")),
                "accessMode": am.upper(),
                "encrypted": is_enc,
                "migratable": is_mig,
                "state": str(st.get("state") or "unknown"),
            })
        rows.sort(key=lambda x: (x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "rwoCount": rwo,
                "rwxCount": rwx,
                "encryptedCount": enc,
                "migratableCount": mig,
            },
            "volumes": rows[:40],
        }

    def audit_pvc_pending_or_lost_guard(self) -> dict[str, Any]:
        """Instant storage availability watchdog checking every PVC phase (Bound vs Pending vs Lost)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pvcs": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pvcs": []}
        bound = pend = lost = 0
        rows: list[dict[str, Any]] = []
        for pvc in (raw.get("items") or []):
            m = pvc.get("metadata") or {}
            sp = pvc.get("spec") or {}
            st = pvc.get("status") or {}
            ph = str(st.get("phase") or "Unknown")
            if ph == "Bound":
                bound += 1
            elif ph == "Pending":
                pend += 1
            elif ph == "Lost":
                lost += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "pvc": str(m.get("name") or ""),
                "phase": ph,
                "storageClass": str(sp.get("storageClassName") or "default"),
                "capacity": str((st.get("capacity") or {}).get("storage") or "—"),
            })
        rows.sort(key=lambda x: (x["phase"] == "Bound", x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": len(rows),
                "boundCount": bound,
                "pendingCount": pend,
                "lostCount": lost,
                "allBound": pend == 0 and lost == 0,
            },
            "pvcs": rows[:50],
        }

    def audit_longhorn_volume_replica_count(self) -> dict[str, Any]:
        """Audit Longhorn volume numberOfReplicas, robustness & attached/detached operational state."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        att = det = deg = 0
        rows: list[dict[str, Any]] = []
        for v in (raw.get("items") or []):
            sp = v.get("spec") or {}
            st = v.get("status") or {}
            state_v = str(st.get("state") or "unknown")
            rob = str(st.get("robustness") or "unknown")
            if state_v == "attached":
                att += 1
            elif state_v == "detached":
                det += 1
            if rob in ("degraded", "faulted"):
                deg += 1
            ks = st.get("kubernetesStatus") or {}
            rows.append({
                "namespace": str(ks.get("namespace") or "—"),
                "pvc": str(ks.get("pvcName") or str((v.get("metadata") or {}).get("name") or "")),
                "replicas": int(sp.get("numberOfReplicas") or 0),
                "state": state_v,
                "robustness": rob,
            })
        rows.sort(key=lambda x: (x["robustness"] not in ("degraded", "faulted"), x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "attachedCount": att,
                "detachedCount": det,
                "degradedOrFaultedCount": deg,
                "allHealthy": deg == 0,
            },
            "volumes": rows[:40],
        }

    def audit_storageclass_default_audit(self) -> dict[str, Any]:
        """Audit cluster StorageClasses verifying exactly 1 default class, reclaimPolicy, bindingMode & expansion."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "storageClasses": []}
        try:
            raw = self._request("GET", "/apis/storage.k8s.io/v1/storageclasses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "storageClasses": []}
        rows: list[dict[str, Any]] = []
        defs = exp_c = 0
        for sc in (raw.get("items") or []):
            m = sc.get("metadata") or {}
            anns = m.get("annotations") or {}
            is_def = str(anns.get("storageclass.kubernetes.io/is-default-class") or "").lower() == "true"
            can_exp = bool(sc.get("allowVolumeExpansion") is True)
            if is_def:
                defs += 1
            if can_exp:
                exp_c += 1
            rows.append({
                "storageClass": str(m.get("name") or ""),
                "provisioner": str(sc.get("provisioner") or ""),
                "isDefault": is_def,
                "reclaimPolicy": str(sc.get("reclaimPolicy") or "Delete"),
                "bindingMode": str(sc.get("volumeBindingMode") or "Immediate"),
                "allowExpansion": can_exp,
            })
        rows.sort(key=lambda x: (not x["isDefault"], x["storageClass"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "storageClassesTotal": len(rows),
                "defaultClassesCount": defs,
                "expandableCount": exp_c,
                "singleDefaultValid": defs == 1,
            },
            "storageClasses": rows,
        }

    def audit_pvc_orphan_unbound_watch(self) -> dict[str, Any]:
        """Detect Bound PersistentVolumeClaims currently mounted by ZERO active Pods (storage cost leak)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "orphans": []}
        try:
            pvcs = self._request("GET", "/api/v1/persistentvolumeclaims")
            pods = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "orphans": []}
        mounted: set[tuple[str, str]] = set()
        for p in (pods.get("items") or []):
            phase = str((p.get("status") or {}).get("phase") or "")
            if phase in ("Succeeded", "Failed"):
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            for v in ((p.get("spec") or {}).get("volumes") or []):
                pvc_ref = (v.get("persistentVolumeClaim") or {}).get("claimName")
                if pvc_ref:
                    mounted.add((ns, str(pvc_ref)))
        bound_total = 0
        orphan_gib = 0.0
        orphans: list[dict[str, Any]] = []
        for c in (pvcs.get("items") or []):
            m = c.get("metadata") or {}
            st = c.get("status") or {}
            sp = c.get("spec") or {}
            if str(st.get("phase") or "") != "Bound":
                continue
            bound_total += 1
            ns = str(m.get("namespace") or "")
            nm = str(m.get("name") or "")
            if (ns, nm) not in mounted:
                cap_str = str((st.get("capacity") or {}).get("storage") or ((sp.get("resources") or {}).get("requests") or {}).get("storage") or "0")
                gib = round(self._parse_mem_gib(cap_str), 2)
                orphan_gib += gib
                orphans.append({
                    "namespace": ns,
                    "pvc": nm,
                    "storageClass": str(sp.get("storageClassName") or "default"),
                    "capacityGiB": gib,
                    "accessModes": ",".join(sp.get("accessModes") or []),
                })
        orphans.sort(key=lambda x: (-x["capacityGiB"], x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "boundPvcsChecked": bound_total,
                "unmountedOrphanPvcs": len(orphans),
                "unmountedCapacityGiB": round(orphan_gib, 2),
                "activeMountPct": round(((bound_total - len(orphans)) / bound_total) * 100.0, 1) if bound_total else 100.0,
            },
            "orphans": orphans[:50],
        }

    def audit_pvc_storageclass_distribution(self) -> dict[str, Any]:
        """Aggregate PVC counts & claimed GiB capacity grouped by StorageClass."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "classes": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "classes": []}
        sc_map: dict[str, dict[str, Any]] = {}
        tot_pvcs = 0
        tot_gib = 0.0
        for c in (raw.get("items") or []):
            sp = c.get("spec") or {}
            st = c.get("status") or {}
            sc = str(sp.get("storageClassName") or "(default)")
            cap_str = str((st.get("capacity") or {}).get("storage") or ((sp.get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = round(self._parse_mem_gib(cap_str), 2)
            tot_pvcs += 1
            tot_gib += gib
            rec = sc_map.setdefault(sc, {"storageClass": sc, "pvcs": 0, "claimedGiB": 0.0})
            rec["pvcs"] += 1
            rec["claimedGiB"] = round(rec["claimedGiB"] + gib, 2)
        rows = [
            {
                **v,
                "capacitySharePct": round((v["claimedGiB"] / tot_gib) * 100.0, 1) if tot_gib else 0.0,
            }
            for v in sorted(sc_map.values(), key=lambda x: (-x["claimedGiB"], -x["pvcs"], x["storageClass"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "storageClassesActive": len(rows),
                "pvcsTotal": tot_pvcs,
                "totalClaimedGiB": round(tot_gib, 2),
                "dominantClass": rows[0]["storageClass"] if rows else "none",
            },
            "classes": rows,
        }

    def audit_pvc_volume_binding_modes(self) -> dict[str, Any]:
        """Audit StorageClass volumeBindingMode (WaitForFirstConsumer vs Immediate) & allowVolumeExpansion readiness."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "storageClasses": []}
        try:
            raw = self._request("GET", "/apis/storage.k8s.io/v1/storageclasses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "storageClasses": []}
        rows: list[dict[str, Any]] = []
        wffc = exp = 0
        for sc in (raw.get("items") or []):
            m = sc.get("metadata") or {}
            bm = str(sc.get("volumeBindingMode") or "Immediate")
            ae = bool(sc.get("allowVolumeExpansion"))
            if bm == "WaitForFirstConsumer":
                wffc += 1
            if ae:
                exp += 1
            rows.append({
                "storageClass": str(m.get("name") or ""),
                "provisioner": str(sc.get("provisioner") or ""),
                "bindingMode": bm,
                "reclaimPolicy": str(sc.get("reclaimPolicy") or "Delete"),
                "allowExpansion": ae,
            })
        rows.sort(key=lambda x: x["storageClass"])
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "storageClassesTotal": tot,
                "waitForFirstConsumerCount": wffc,
                "expandableCount": exp,
                "expandablePct": round((exp / tot) * 100.0, 1) if tot else 100.0,
            },
            "storageClasses": rows,
        }

    def audit_pvc_access_modes_matrix(self) -> dict[str, Any]:
        """Per-namespace PVC accessModes (ReadWriteOnce / ReadWriteMany / ReadOnlyMany) distribution matrix."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = rwo = rwx = rox = 0
        for c in (raw.get("items") or []):
            ns = str((c.get("metadata") or {}).get("namespace") or "")
            modes = set((c.get("spec") or {}).get("accessModes") or [])
            b = ns_map.setdefault(ns, {"pvcs": 0, "rwo": 0, "rwx": 0, "rox": 0})
            tot += 1
            b["pvcs"] += 1
            if "ReadWriteMany" in modes:
                rwx += 1
                b["rwx"] += 1
            elif "ReadOnlyMany" in modes:
                rox += 1
                b["rox"] += 1
            else:
                rwo += 1
                b["rwo"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["pvcs"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "rwoCount": rwo,
                "rwxCount": rwx,
                "roxCount": rox,
            },
            "byNamespace": rows,
        }

    def audit_pvc_volume_mode_matrix(self) -> dict[str, Any]:
        """Audit PVC volumeMode (Filesystem vs Block) and requested capacity across namespaces."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, Any]] = {}
        tot = fs_cnt = blk_cnt = 0
        tot_gib = 0.0
        for c in (raw.get("items") or []):
            ns = str((c.get("metadata") or {}).get("namespace") or "")
            spec = c.get("spec") or {}
            vm = str(spec.get("volumeMode") or "Filesystem")
            req_str = str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = self._parse_mem_gib(req_str)
            b = ns_map.setdefault(ns, {"pvcs": 0, "filesystem": 0, "block": 0, "requestedGiB": 0.0})
            tot += 1
            b["pvcs"] += 1
            tot_gib += gib
            b["requestedGiB"] = round(b["requestedGiB"] + gib, 2)
            if vm == "Block":
                blk_cnt += 1
                b["block"] += 1
            else:
                fs_cnt += 1
                b["filesystem"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["requestedGiB"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "filesystemCount": fs_cnt,
                "blockCount": blk_cnt,
                "totalRequestedGiB": round(tot_gib, 2),
            },
            "byNamespace": rows,
        }

    def audit_pvc_phase_and_age_summary(self) -> dict[str, Any]:
        """Audit PersistentVolumeClaim phases (Bound/Pending/Lost) and age in days per namespace."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        from datetime import datetime, timezone  # noqa: PLC0415
        now_dt = datetime.now(timezone.utc)
        ns_map: dict[str, dict[str, Any]] = {}
        tot = bound = pending = lost = 0
        oldest_all = 0.0
        for c in (raw.get("items") or []):
            meta = c.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            phase = str((c.get("status") or {}).get("phase") or "Unknown")
            ts_str = str(meta.get("creationTimestamp") or "")
            age_d = 0.0
            if ts_str:
                try:
                    dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    age_d = round(max(0.0, (now_dt - dt).total_seconds() / 86400.0), 1)
                except Exception:
                    age_d = 0.0
            b = ns_map.setdefault(ns, {"pvcs": 0, "bound": 0, "pending": 0, "lost": 0, "oldestDays": 0.0})
            tot += 1
            b["pvcs"] += 1
            if age_d > b["oldestDays"]:
                b["oldestDays"] = age_d
            if age_d > oldest_all:
                oldest_all = age_d
            if phase == "Bound":
                bound += 1
                b["bound"] += 1
            elif phase == "Pending":
                pending += 1
                b["pending"] += 1
            elif phase == "Lost":
                lost += 1
                b["lost"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["pending"], -kv[1]["pvcs"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "boundCount": bound,
                "pendingCount": pending,
                "lostCount": lost,
                "boundPct": round((bound / tot) * 100.0, 1) if tot else 100.0,
                "oldestPvcDays": oldest_all,
            },
            "byNamespace": rows,
        }

    def audit_pvc_storageclass_reclaim_watch(self) -> dict[str, Any]:
        """Group PVCs by StorageClass with PVC count, Bound count & total requested GiB."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "storageClasses": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "storageClasses": []}
        sc_map: dict[str, dict[str, Any]] = {}
        tot = bound = 0
        tot_gib = 0.0
        for c in (raw.get("items") or []):
            spec = c.get("spec") or {}
            sc = str(spec.get("storageClassName") or "(default)")
            phase = str((c.get("status") or {}).get("phase") or "")
            req_str = str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = self._parse_mem_gib(req_str)
            b = sc_map.setdefault(sc, {"pvcs": 0, "bound": 0, "requestedGiB": 0.0})
            tot += 1
            b["pvcs"] += 1
            tot_gib += gib
            b["requestedGiB"] = round(b["requestedGiB"] + gib, 2)
            if phase == "Bound":
                bound += 1
                b["bound"] += 1
        rows = [
            {"storageClass": k, **v}
            for k, v in sorted(sc_map.items(), key=lambda kv: (-kv[1]["requestedGiB"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "storageClassesUsed": len(rows),
                "pvcsTotal": tot,
                "boundTotal": bound,
                "totalRequestedGiB": round(tot_gib, 2),
                "primaryStorageClass": rows[0]["storageClass"] if rows else "none",
            },
            "storageClasses": rows,
        }

    def audit_pvc_capacity_buckets_histogram(self) -> dict[str, Any]:
        """Histogram of cluster PVCs grouped by requested capacity tier."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "buckets": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "buckets": []}
        tiers = ["<=1Gi", "2-10Gi", "11-50Gi", "51-200Gi", ">200Gi"]
        b_map = {t: {"bucket": t, "pvcs": 0, "totalGiB": 0.0} for t in tiers}
        tot = 0
        tot_gib = 0.0
        for c in (raw.get("items") or []):
            req_str = str((((c.get("spec") or {}).get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = self._parse_mem_gib(req_str)
            tot += 1
            tot_gib += gib
            if gib <= 1.0:
                tk = "<=1Gi"
            elif gib <= 10.0:
                tk = "2-10Gi"
            elif gib <= 50.0:
                tk = "11-50Gi"
            elif gib <= 200.0:
                tk = "51-200Gi"
            else:
                tk = ">200Gi"
            b_map[tk]["pvcs"] += 1
            b_map[tk]["totalGiB"] = round(b_map[tk]["totalGiB"] + gib, 2)
        rows = [b_map[t] for t in tiers]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "totalRequestedGiB": round(tot_gib, 2),
                "largePvcsOver50Gi": b_map["51-200Gi"]["pvcs"] + b_map[">200Gi"]["pvcs"],
            },
            "buckets": rows,
        }

    def audit_pvc_labels_and_annotations_hygiene(self) -> dict[str, Any]:
        """Audit PersistentVolumeClaim ownership labels & provisioner annotations per namespace."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = labeled = unlab = with_ann = 0
        for c in (raw.get("items") or []):
            meta = c.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            lbls = meta.get("labels") or {}
            anns = meta.get("annotations") or {}
            b = ns_map.setdefault(ns, {"pvcs": 0, "appLabeled": 0, "unlabeled": 0, "withAnnotations": 0})
            tot += 1
            b["pvcs"] += 1
            has_app = any(k in lbls for k in ("app", "app.kubernetes.io/name", "app.kubernetes.io/instance", "app.kubernetes.io/part-of"))
            if has_app:
                labeled += 1
                b["appLabeled"] += 1
            else:
                unlab += 1
                b["unlabeled"] += 1
            if anns:
                with_ann += 1
                b["withAnnotations"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["unlabeled"], -kv[1]["pvcs"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "appLabeledCount": labeled,
                "unlabeledCount": unlab,
                "withAnnotationsCount": with_ann,
                "labeledPct": round((labeled / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_statefulset_volume_claim_templates(self) -> dict[str, Any]:
        """Audit StatefulSets volumeClaimTemplates, requested GiB & podManagementPolicy."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/statefulsets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, Any]] = {}
        tot_sts = tot_vct = par_cnt = 0
        tot_gib = 0.0
        for s in (raw.get("items") or []):
            ns = str((s.get("metadata") or {}).get("namespace") or "")
            spec = s.get("spec") or {}
            vcts = spec.get("volumeClaimTemplates") or []
            pmp = str(spec.get("podManagementPolicy") or "OrderedReady")
            reps = max(1, int(spec.get("replicas") or 1))
            b = ns_map.setdefault(ns, {"statefulSets": 0, "vctCount": 0, "parallelPolicy": 0, "projectedGiB": 0.0})
            tot_sts += 1
            b["statefulSets"] += 1
            if pmp == "Parallel":
                par_cnt += 1
                b["parallelPolicy"] += 1
            for vc in vcts:
                tot_vct += 1
                b["vctCount"] += 1
                req_s = str((((vc.get("spec") or {}).get("resources") or {}).get("requests") or {}).get("storage") or "0")
                g = self._parse_mem_gib(req_s) * reps
                tot_gib += g
                b["projectedGiB"] = round(b["projectedGiB"] + g, 2)
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["projectedGiB"], -kv[1]["statefulSets"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "statefulSetsTotal": tot_sts,
                "volumeClaimTemplatesTotal": tot_vct,
                "parallelPolicyCount": par_cnt,
                "projectedTotalGiB": round(tot_gib, 2),
            },
            "byNamespace": rows,
        }

    def audit_pvc_unbound_and_terminating_watch(self) -> dict[str, Any]:
        """Watch for PVCs stuck in Pending/Lost phase or Terminating with deletionTimestamp."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "pvcs": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pvcs": []}
        tot = bound = unbound = term = 0
        alerts: list[dict[str, Any]] = []
        for c in (raw.get("items") or []):
            meta = c.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            nm = str(meta.get("name") or "")
            phase = str((c.get("status") or {}).get("phase") or "Unknown")
            del_ts = str(meta.get("deletionTimestamp") or "")
            tot += 1
            if del_ts:
                term += 1
                alerts.append({"namespace": ns, "name": nm, "phase": phase, "issue": "Terminating"})
            elif phase == "Bound":
                bound += 1
            else:
                unbound += 1
                alerts.append({"namespace": ns, "name": nm, "phase": phase, "issue": f"Phase={phase}"})
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "boundCount": bound,
                "unboundCount": unbound,
                "terminatingCount": term,
                "allHealthy": unbound == 0 and term == 0,
            },
            "pvcs": alerts,
        }

    def audit_pvc_storage_capacity_top(self) -> dict[str, Any]:
        """Rank top 25 cluster PersistentVolumeClaims by requested capacity GiB."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "pvcs": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pvcs": []}
        rows: list[dict[str, Any]] = []
        tot_gib = 0.0
        for c in (raw.get("items") or []):
            meta = c.get("metadata") or {}
            spec = c.get("spec") or {}
            req_s = str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = round(self._parse_mem_gib(req_s), 2)
            tot_gib += gib
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "name": str(meta.get("name") or ""),
                "storageClass": str(spec.get("storageClassName") or "(default)"),
                "phase": str((c.get("status") or {}).get("phase") or "Unknown"),
                "requestedGiB": gib,
            })
        rows.sort(key=lambda r: (-r["requestedGiB"], r["namespace"], r["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": len(rows),
                "totalRequestedGiB": round(tot_gib, 2),
                "largestPvcGiB": rows[0]["requestedGiB"] if rows else 0.0,
                "largestPvc": f"{rows[0]['namespace']}/{rows[0]['name']}" if rows else "none",
            },
            "pvcs": rows[:25],
        }

    def audit_pvc_bound_volume_modes_summary(self) -> dict[str, Any]:
        """Per-StorageClass breakdown of Bound PVCs by volumeMode (Filesystem vs Block) and total GiB."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byStorageClass": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byStorageClass": []}
        sc_map: dict[str, dict[str, Any]] = {}
        tot = fs_cnt = blk_cnt = rwx_cnt = 0
        tot_gib = 0.0
        for pvc in (raw.get("items") or []):
            if str((pvc.get("status") or {}).get("phase") or "") != "Bound":
                continue
            spec = pvc.get("spec") or {}
            sc = str(spec.get("storageClassName") or "(default)")
            vm = str(spec.get("volumeMode") or "Filesystem")
            modes = spec.get("accessModes") or []
            qty = str(((pvc.get("status") or {}).get("capacity") or {}).get("storage") or ((spec.get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = round(self._parse_mem_gib(qty), 2)
            b = sc_map.setdefault(sc, {"boundPvcs": 0, "filesystem": 0, "block": 0, "rwxCount": 0, "totalGiB": 0.0})
            tot += 1
            b["boundPvcs"] += 1
            tot_gib += gib
            b["totalGiB"] = round(b["totalGiB"] + gib, 2)
            if vm == "Block":
                blk_cnt += 1
                b["block"] += 1
            else:
                fs_cnt += 1
                b["filesystem"] += 1
            if "ReadWriteMany" in modes:
                rwx_cnt += 1
                b["rwxCount"] += 1
        rows = [
            {"storageClass": k, **v}
            for k, v in sorted(sc_map.items(), key=lambda kv: (-kv[1]["totalGiB"], -kv[1]["boundPvcs"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "boundPvcsTotal": tot,
                "filesystemCount": fs_cnt,
                "blockCount": blk_cnt,
                "rwxCount": rwx_cnt,
                "totalBoundGiB": round(tot_gib, 2),
            },
            "byStorageClass": rows,
        }

    def audit_pvc_access_modes_breakdown_audit(self) -> dict[str, Any]:
        """Breakdown of all PVCs by access mode (RWO / RWX / ROX / RWOP) with counts and requested GiB."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "modes": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "modes": []}
        mode_map: dict[str, dict[str, Any]] = {}
        tot_pvcs = 0
        tot_gib = 0.0
        for pvc in (raw.get("items") or []):
            tot_pvcs += 1
            spec = pvc.get("spec") or {}
            qty = str(((pvc.get("status") or {}).get("capacity") or {}).get("storage") or ((spec.get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = round(self._parse_mem_gib(qty), 2)
            tot_gib += gib
            modes = spec.get("accessModes") or ["Unspecified"]
            for m in modes:
                b = mode_map.setdefault(str(m), {"pvcCount": 0, "totalGiB": 0.0})
                b["pvcCount"] += 1
                b["totalGiB"] = round(b["totalGiB"] + gib, 2)
        rows = [
            {"accessMode": k, **v}
            for k, v in sorted(mode_map.items(), key=lambda kv: (-kv[1]["pvcCount"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot_pvcs,
                "distinctModes": len(rows),
                "rwoCount": mode_map.get("ReadWriteOnce", {}).get("pvcCount", 0),
                "rwxCount": mode_map.get("ReadWriteMany", {}).get("pvcCount", 0),
                "totalGiB": round(tot_gib, 2),
            },
            "modes": rows,
        }

    def audit_pvc_pending_claims_age_watch(self) -> dict[str, Any]:
        """Watchdog scanning all PVCs for Pending or Lost claims with creation age in hours."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "pendingClaims": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pendingClaims": []}
        from datetime import datetime, timezone
        now_dt = datetime.now(timezone.utc)
        tot = bound = pending = lost = 0
        rows: list[dict[str, Any]] = []
        for pvc in (raw.get("items") or []):
            tot += 1
            meta = pvc.get("metadata") or {}
            spec = pvc.get("spec") or {}
            phase = str((pvc.get("status") or {}).get("phase") or "Unknown")
            if phase == "Bound":
                bound += 1
                continue
            if phase == "Pending":
                pending += 1
            elif phase == "Lost":
                lost += 1
            ts = str(meta.get("creationTimestamp") or "")
            age_h = 0.0
            if ts:
                try:
                    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    age_h = round(max((now_dt - dt).total_seconds(), 0.0) / 3600.0, 1)
                except Exception:
                    age_h = 0.0
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "pvc": str(meta.get("name") or ""),
                "phase": phase,
                "storageClass": str(spec.get("storageClassName") or "(default)"),
                "ageHours": age_h,
            })
        rows.sort(key=lambda x: (-x["ageHours"], x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "boundCount": bound,
                "pendingCount": pending,
                "lostCount": lost,
                "allBound": len(rows) == 0,
            },
            "pendingClaims": rows,
        }

    def audit_pvc_reclaim_policy_distribution(self) -> dict[str, Any]:
        """Join PVCs against StorageClasses to audit effective Retain vs Delete data-loss reclaim policies."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byPolicy": []}
        try:
            pvc_raw = self._request("GET", "/api/v1/persistentvolumeclaims")
            sc_raw = self._request("GET", "/apis/storage.k8s.io/v1/storageclasses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byPolicy": []}
        sc_pol: dict[str, str] = {}
        for sc in (sc_raw.get("items") or []):
            name = str((sc.get("metadata") or {}).get("name") or "")
            sc_pol[name] = str(sc.get("reclaimPolicy") or "Delete")
        pol_map: dict[str, dict[str, Any]] = {}
        tot = retain = delete_cnt = 0
        for pvc in (pvc_raw.get("items") or []):
            tot += 1
            spec = pvc.get("spec") or {}
            sc_name = str(spec.get("storageClassName") or "")
            pol = sc_pol.get(sc_name, "Unknown")
            qty = str(((pvc.get("status") or {}).get("capacity") or {}).get("storage") or ((spec.get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = round(self._parse_mem_gib(qty), 2)
            b = pol_map.setdefault(pol, {"pvcCount": 0, "totalGiB": 0.0})
            b["pvcCount"] += 1
            b["totalGiB"] = round(b["totalGiB"] + gib, 2)
            if pol == "Retain":
                retain += 1
            elif pol == "Delete":
                delete_cnt += 1
        rows = [{"reclaimPolicy": k, **v} for k, v in sorted(pol_map.items(), key=lambda kv: (-kv[1]["pvcCount"], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "retainPolicyCount": retain,
                "deletePolicyCount": delete_cnt,
                "retainPct": round((retain / tot) * 100.0, 1) if tot else 0.0,
            },
            "byPolicy": rows,
        }

    def audit_pvc_mounted_vs_unmounted_audit(self) -> dict[str, Any]:
        """Cross-join cluster PVCs against Pod volume mounts to detect unmounted/orphaned PVCs."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "unmountedPvcs": []}
        try:
            pvc_raw = self._request("GET", "/api/v1/persistentvolumeclaims")
            pod_raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "unmountedPvcs": []}
        mounted: set[tuple[str, str]] = set()
        for p in (pod_raw.get("items") or []):
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            for v in ((p.get("spec") or {}).get("volumes") or []):
                claim = (v.get("persistentVolumeClaim") or {}).get("claimName")
                if claim:
                    mounted.add((ns, str(claim)))
        tot = mnt_cnt = 0
        unmounted_gib = 0.0
        rows: list[dict[str, Any]] = []
        for pvc in (pvc_raw.get("items") or []):
            tot += 1
            meta = pvc.get("metadata") or {}
            spec = pvc.get("spec") or {}
            ns = str(meta.get("namespace") or "")
            name = str(meta.get("name") or "")
            if (ns, name) in mounted:
                mnt_cnt += 1
                continue
            qty = str(((pvc.get("status") or {}).get("capacity") or {}).get("storage") or ((spec.get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = round(self._parse_mem_gib(qty), 2)
            unmounted_gib += gib
            rows.append({
                "namespace": ns,
                "pvc": name,
                "phase": str((pvc.get("status") or {}).get("phase") or "Unknown"),
                "storageClass": str(spec.get("storageClassName") or "(default)"),
                "capacityGiB": gib,
            })
        rows.sort(key=lambda x: (-x["capacityGiB"], x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "mountedCount": mnt_cnt,
                "unmountedCount": len(rows),
                "unmountedGiB": round(unmounted_gib, 2),
                "mountedPct": round((mnt_cnt / tot) * 100.0, 1) if tot else 100.0,
            },
            "unmountedPvcs": rows,
        }

    def audit_pvc_storageclass_default_audit(self) -> dict[str, Any]:
        """Audit StorageClasses for single-default hygiene, provisioner, binding mode, reclaim & expansion."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "storageClasses": []}
        try:
            raw = self._request("GET", "/apis/storage.k8s.io/v1/storageclasses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "storageClasses": []}
        defaults = expandable = 0
        rows: list[dict[str, Any]] = []
        for sc in (raw.get("items") or []):
            meta = sc.get("metadata") or {}
            anns = meta.get("annotations") or {}
            is_def = str(anns.get("storageclass.kubernetes.io/is-default-class") or "").lower() == "true"
            exp = bool(sc.get("allowVolumeExpansion"))
            if is_def:
                defaults += 1
            if exp:
                expandable += 1
            rows.append({
                "storageClass": str(meta.get("name") or ""),
                "provisioner": str(sc.get("provisioner") or ""),
                "isDefault": is_def,
                "reclaimPolicy": str(sc.get("reclaimPolicy") or "Delete"),
                "bindingMode": str(sc.get("volumeBindingMode") or "Immediate"),
                "allowExpansion": exp,
            })
        rows.sort(key=lambda x: (not x["isDefault"], x["storageClass"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "storageClassesTotal": len(rows),
                "defaultClassesCount": defaults,
                "singleDefaultClean": defaults == 1,
                "expandableCount": expandable,
            },
            "storageClasses": rows,
        }

    def audit_pvc_bound_without_storageclass_watch(self) -> dict[str, Any]:
        """Detect cluster PVCs missing an explicit storageClassName (static/legacy PV bindings)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "missingClassPvcs": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "missingClassPvcs": []}
        tot = explicit = 0
        rows: list[dict[str, Any]] = []
        for pvc in (raw.get("items") or []):
            tot += 1
            meta = pvc.get("metadata") or {}
            spec = pvc.get("spec") or {}
            sc = str(spec.get("storageClassName") or "").strip()
            if sc:
                explicit += 1
            else:
                rows.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pvc": str(meta.get("name") or ""),
                    "phase": str((pvc.get("status") or {}).get("phase") or "Unknown"),
                    "volumeName": str(spec.get("volumeName") or ""),
                })
        rows.sort(key=lambda x: (x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "explicitClassCount": explicit,
                "missingClassCount": len(rows),
                "explicitClassPct": round((explicit / tot) * 100.0, 1) if tot else 100.0,
            },
            "missingClassPvcs": rows,
        }
